// Package guardrail implements the synchronous outbound webhook client that
// policy guardrail rules delegate decisions to. The endpoint receives the
// full JSON-RPC envelope; the verdict maps to allow/redact/deny in the proxy.
//
// The package performs I/O by design: the policy engine stays pure, and the
// proxy resolves a rule's guardrail name to a client held in a Registry
// behind atomic.Pointer (SwapEngine pattern) for hot reload.
package guardrail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

// ErrBreakerOpen is returned by Check when the endpoint's circuit breaker is
// open, so no callout was made. Callers apply their fail posture to it exactly
// as they would to a callout failure — the breaker is decision-preserving — and
// may match it with errors.Is to report the short-circuit distinctly.
var ErrBreakerOpen = errors.New("circuit breaker open")

// ErrBodyTooLarge is returned by Check when the envelope exceeds the endpoint's
// max_body_bytes, so no callout was made. The body is never truncated to fit: a
// verdict rendered on a partial envelope would approve content the guardrail
// never saw. Callers apply their fail posture to it as they would to a callout
// failure — except that an envelope fault never fails open; see ShouldFailOpen.
var ErrBodyTooLarge = errors.New("body exceeds the endpoint's max_body_bytes")

// IsEnvelopeFault reports whether err is a LOCAL refusal about the caller's
// envelope rather than a signal about the endpoint's health. The distinction
// matters at the fail-posture decision: an endpoint that never saw the request
// has not become unreachable, so "fail open for availability" would let a
// caller deterministically skip inspection by padding a request past
// max_body_bytes.
func IsEnvelopeFault(err error) bool {
	return errors.Is(err, ErrBodyTooLarge)
}

// ShouldFailOpen reports whether a failed Check should be resolved as
// "continue" under the endpoint's fail posture. It is the decision callers
// should use instead of EffectiveFailOpen() alone:
//
//   - err == nil → false (there is a verdict to apply).
//   - an envelope fault (ErrBodyTooLarge) → false. The request is denied
//     regardless of fail_open; the operator's remedy is raising
//     max_body_bytes or narrowing the rule's matchers, never accepting an
//     uninspected request.
//   - otherwise the endpoint's configured posture decides.
//
// Keeping the rule here (rather than at each call site) means the two are
// decided once, together, and cannot drift.
func ShouldFailOpen(ep config.GuardrailEndpoint, err error) bool {
	if err == nil || IsEnvelopeFault(err) {
		return false
	}
	return ep.EffectiveFailOpen()
}

// Request is the JSON-RPC envelope context POSTed to the webhook. Body is the
// full envelope — the first mcpgw feature that ships bodies off-box (audit is
// metadata-only), so endpoint operators must be trusted with request content.
type Request struct {
	Direction string          `json:"direction"`
	Method    string          `json:"method"`
	ToolName  string          `json:"tool_name,omitempty"`
	Principal string          `json:"principal"`
	Body      json.RawMessage `json:"body"`
}

// Verdict is the webhook's decision. Action is exactly "pass", "mask", or
// "reject"; "mask" carries the mutated JSON-RPC envelope in Body. Reason is
// audit-only and never reaches the MCP client (rejections stay generic
// client-side, per the repo's data-hygiene posture).
type Verdict struct {
	Action string          `json:"action"` // pass | mask | reject
	Body   json.RawMessage `json:"body,omitempty"`
	Reason string          `json:"reason,omitempty"`
}

// Registry is the hot-reloadable set of named guardrail clients. It is
// immutable after construction — callers swap the whole Registry pointer on
// config reload rather than mutating it (SwapEngine pattern).
type Registry struct {
	clients map[string]*endpoint
}

// FailOpen reports whether the named endpoint is configured to fail open.
// Unknown endpoints and a nil registry return false (fail closed).
func (r *Registry) FailOpen(name string) bool {
	if r == nil {
		return false
	}
	ep, ok := r.clients[name]
	if !ok {
		return false
	}
	return ep.cfg.EffectiveFailOpen()
}

type endpoint struct {
	cfg     config.GuardrailEndpoint
	client  *http.Client
	breaker *breaker
}

// breaker is the per-endpoint circuit breaker. It exists because the callout is
// synchronous on the request hot path: without it, an endpoint that hangs costs
// every matched request its full timeout before the fail posture applies, so
// endpoint availability becomes gateway availability for matched traffic.
//
// States: closed (calls flow) → open after threshold consecutive failures
// (calls short-circuit for openFor) → half-open once openFor elapses (exactly
// one probe is admitted; success closes, failure re-opens for another window).
//
// Modeled on ratelimit.RedisStore's flap window (internal/ratelimit/redis.go),
// extended with a failure threshold and single-probe half-open state because a
// guardrail's budget is 1s rather than Redis's 50ms — one blip should not
// short-circuit a healthy endpoint.
type breaker struct {
	threshold int // <= 0 disables the breaker entirely
	openFor   time.Duration
	name      string
	now       func() time.Time

	mu           sync.Mutex
	generation   uint64 // incremented on every state transition (closed↔open↔half-open)
	consecutive  int
	openedAtNs   int64 // 0 = closed
	probing      bool  // a half-open probe is in flight
	loggedOpenNs int64 // last trip log, for rate-limiting the warn
}

func newBreaker(cfg config.GuardrailEndpoint) *breaker {
	return &breaker{
		threshold: cfg.Breaker.EffectiveFailureThreshold(),
		openFor:   cfg.Breaker.EffectiveOpenDuration(),
		name:      cfg.Name,
		now:       time.Now,
	}
}

// allow reports whether this call may reach the endpoint, along with the
// breaker generation and whether this call claimed the half-open probe slot.
// Every caller that receives allowed=true MUST follow with exactly one record*
// call passing the returned (gen, isProbe) pair.
func (b *breaker) allow() (allowed bool, gen uint64, isProbe bool) {
	if b.threshold <= 0 {
		return true, 0, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openedAtNs == 0 {
		return true, b.generation, false
	}
	if b.now().UnixNano()-b.openedAtNs < int64(b.openFor) {
		return false, 0, false
	}
	// Half-open: admit one probe. Concurrent callers keep short-circuiting
	// until it resolves, so a sick endpoint sees one request, not a herd.
	if b.probing {
		return false, 0, false
	}
	b.probing = true
	b.generation++
	return true, b.generation, true
}

// recordSuccess closes the breaker and clears the failure run. Stale calls
// from an earlier generation (started before a state transition) are ignored.
func (b *breaker) recordSuccess(gen uint64, isProbe bool) {
	if b.threshold <= 0 {
		return
	}
	b.mu.Lock()
	if gen != b.generation {
		b.mu.Unlock()
		return
	}
	recovered := b.openedAtNs != 0
	b.consecutive = 0
	b.openedAtNs = 0
	if isProbe {
		b.probing = false
	}
	// Clear the log throttle with the state: the next trip is a fresh
	// transition and must always produce a line, however soon it follows.
	b.loggedOpenNs = 0
	if recovered {
		b.generation++
	}
	b.mu.Unlock()
	if recovered {
		slog.Info("guardrail endpoint recovered; circuit breaker closed", "guardrail", b.name)
	}
}

// recordFailure counts a callout failure, opening the breaker at the threshold
// and re-opening for a fresh window when a half-open probe fails. Stale calls
// from an earlier generation are ignored.
func (b *breaker) recordFailure(gen uint64, isProbe bool, err error) {
	if b.threshold <= 0 {
		return
	}
	now := b.now().UnixNano()
	b.mu.Lock()
	if gen != b.generation {
		b.mu.Unlock()
		return
	}
	if isProbe {
		b.probing = false
	}
	b.consecutive++
	opened := b.openedAtNs != 0
	if opened || b.consecutive >= b.threshold {
		b.openedAtNs = now
		b.generation++
	}
	// Log the trip, then at most once per open window while it stays open, so a
	// long outage does not flood the log with one line per short-circuit.
	warn := b.openedAtNs != 0 && (b.loggedOpenNs == 0 || now-b.loggedOpenNs >= int64(b.openFor))
	if warn {
		b.loggedOpenNs = now
	}
	failures, reopened := b.consecutive, opened
	b.mu.Unlock()
	if warn {
		slog.Warn("guardrail endpoint failing; circuit breaker open — calls short-circuit to the endpoint's fail posture",
			"guardrail", b.name, "consecutive_failures", failures, "open_for", b.openFor,
			"reopened", reopened, "err", err)
	}
}

// recordAbandoned releases a claimed probe slot without counting the call
// against the endpoint. Used when the caller's context ended (client
// disconnect, shutdown) — that says nothing about endpoint health, and counting
// it would let a burst of client cancellations trip a healthy guardrail. Only
// the active half-open probe may release b.probing.
func (b *breaker) recordAbandoned(gen uint64, isProbe bool) {
	if b.threshold <= 0 {
		return
	}
	b.mu.Lock()
	if isProbe && gen == b.generation {
		b.probing = false
		b.generation++
	}
	b.mu.Unlock()
}

// maxVerdictBytes caps the webhook's verdict response. A mask verdict carries
// a full JSON-RPC envelope, so the cap matches the gateway's 16 MiB request
// body limit (proxy.maxRequestBodyBytes, internal/proxy/proxy.go:140). That
// constant is unexported and this package must not import proxy, so the value
// is duplicated here with this comment as the link.
const maxVerdictBytes = 16 * 1024 * 1024

// NewRegistry builds one HTTP client per endpoint. A nil or empty eps yields
// a valid Registry with no clients (Check then reports unknown endpoint), so
// the proxy can hold it behind atomic.Pointer without a nil special-case.
// Duplicate names are prevented by config validation; the last one wins here.
// Note the MaxGuardrailTimeout cap is enforced by config validation at load
// only — programmatic callers get the default for Timeout <= 0 but no ceiling.
func NewRegistry(eps []config.GuardrailEndpoint) (*Registry, error) {
	r := &Registry{clients: make(map[string]*endpoint, len(eps))}
	for _, cfg := range eps {
		if cfg.Timeout <= 0 {
			// Config validation applies this default at load; repeat it so a
			// programmatically-built endpoint cannot create an instantly
			// expired (0) or unbounded (negative) per-call deadline.
			cfg.Timeout = config.DefaultGuardrailTimeout
		}
		client, err := buildClient(cfg)
		if err != nil {
			return nil, fmt.Errorf("guardrails[%s]: %w", cfg.Name, err)
		}
		r.clients[cfg.Name] = &endpoint{cfg: cfg, client: client, breaker: newBreaker(cfg)}
	}
	return r, nil
}

// Check posts req to the named endpoint and parses the verdict. It makes a
// single attempt — guardrails are synchronous on the request hot path, so
// retrying would double latency on a sick endpoint (unlike the async audit
// webhook sink, which retries). Consecutive failures open the endpoint's
// circuit breaker, after which calls short-circuit with ErrBreakerOpen instead
// of paying the timeout; see breaker.
//
// The returned GuardrailEndpoint is the endpoint's config so the caller can
// resolve the fail posture with ShouldFailOpen(ep, err); this package is
// posture-agnostic. Callers must NOT use ep.EffectiveFailOpen() alone: an
// envelope fault (ErrBodyTooLarge) has to be denied even when the endpoint is
// configured fail-open. The returned struct shares state with the registry (the
// struct is a copy but Headers aliases the registry's map, credentials
// included) — treat it as read-only. An unknown name is a programming error
// (config validation prevents it) and returns a zero endpoint plus error.
func (r *Registry) Check(ctx context.Context, name string, req Request) (Verdict, config.GuardrailEndpoint, error) {
	if r == nil {
		return Verdict{}, config.GuardrailEndpoint{}, errors.New("guardrail registry is nil")
	}
	ep, ok := r.clients[name]
	if !ok {
		return Verdict{}, config.GuardrailEndpoint{}, fmt.Errorf("guardrail endpoint %q is not registered", name)
	}
	// Size check first: an oversize envelope is the caller's traffic, not the
	// endpoint's health, so it must not reach the breaker's failure count — and
	// the whole point is to spend neither the bandwidth nor the deadline.
	if max := ep.cfg.EffectiveMaxBodyBytes(); max > 0 && int64(len(req.Body)) > max {
		return Verdict{}, ep.cfg, fmt.Errorf("guardrail %q: %w (%d > %d bytes)", name, ErrBodyTooLarge, len(req.Body), max)
	}
	// Marshal before consulting the breaker: a local encoding failure is not an
	// endpoint-health signal, and returning early after allow() had claimed the
	// half-open probe slot would strand it.
	payload, err := json.Marshal(req)
	if err != nil {
		return Verdict{}, ep.cfg, fmt.Errorf("guardrail %q: marshal request: %w", name, err)
	}
	allowed, gen, isProbe := ep.breaker.allow()
	if !allowed {
		return Verdict{}, ep.cfg, fmt.Errorf("guardrail %q: %w", name, ErrBreakerOpen)
	}
	v, err := ep.call(ctx, name, payload)
	switch {
	case err == nil:
		ep.breaker.recordSuccess(gen, isProbe)
	case ctx.Err() != nil:
		ep.breaker.recordAbandoned(gen, isProbe)
	default:
		ep.breaker.recordFailure(gen, isProbe, err)
	}
	return v, ep.cfg, err
}

// call performs one callout and decodes the verdict. Every failure it returns
// is an endpoint-health signal the breaker counts (the caller filters out
// caller-context cancellation, which is not).
func (ep *endpoint) call(ctx context.Context, name string, payload []byte) (Verdict, error) {
	// The per-call bound is a context deadline, not http.Client.Timeout: the
	// proxy's request context must bound the call as well (e.g. client
	// disconnect), and one deadline covers the whole round trip including the
	// verdict body read.
	callCtx, cancel := context.WithTimeout(ctx, ep.cfg.Timeout)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(callCtx, http.MethodPost, ep.cfg.URL, bytes.NewReader(payload))
	if err != nil {
		return Verdict{}, fmt.Errorf("guardrail %q: build request: %w", name, err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range ep.cfg.Headers {
		httpReq.Header.Set(k, v)
	}
	resp, err := ep.client.Do(httpReq)
	if err != nil {
		return Verdict{}, fmt.Errorf("guardrail %q: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Drain (bounded) before close so the TCP connection can be reused —
		// worth it exactly here, when the endpoint is sick and the next call
		// follows soon. Mirrors the audit sink's drain (sinks/webhook.go).
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return Verdict{}, fmt.Errorf("guardrail %q: unexpected status %s", name, resp.Status)
	}
	// Read maxVerdictBytes+1 so an oversize verdict is detected without
	// buffering an unbounded body (same pattern as oauth/cimd.go).
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxVerdictBytes+1))
	if err != nil {
		return Verdict{}, fmt.Errorf("guardrail %q: read verdict: %w", name, err)
	}
	if len(raw) > maxVerdictBytes {
		return Verdict{}, fmt.Errorf("guardrail %q: verdict exceeds %d byte limit", name, maxVerdictBytes)
	}
	var v Verdict
	if err := json.Unmarshal(raw, &v); err != nil {
		return Verdict{}, fmt.Errorf("guardrail %q: decode verdict: %w", name, err)
	}
	switch v.Action {
	case "pass", "reject":
	case "mask":
		if len(v.Body) == 0 {
			return Verdict{}, fmt.Errorf("guardrail %q: mask verdict missing body", name)
		}
	default:
		return Verdict{}, fmt.Errorf("guardrail %q: unknown verdict action %q", name, v.Action)
	}
	return v, nil
}

// buildClient returns the per-endpoint HTTP client, modeled on the audit
// webhook sink's buildWebhookClient (internal/audit/sinks/webhook.go:84) with
// two deliberate differences: no client-level Timeout (each call is bounded
// by a context deadline) and the TLS knobs come from config.GuardrailTLS.
// When no TLS fields are configured the client uses the stdlib default
// transport and system cert pool.
//
// cmd/mcpgw/doctor.go's guardrailProbeClient mirrors this builder for the
// doctor probe — keep the two in sync when the TLS knobs change.
func buildClient(cfg config.GuardrailEndpoint) (*http.Client, error) {
	transport := newTransport()
	t := cfg.TLS
	tlsConfigured := t.Enabled || t.CAFile != "" || t.CertFile != "" || t.KeyFile != "" || t.SkipVerify
	if !tlsConfigured {
		return &http.Client{Transport: transport, CheckRedirect: netsec.RejectRedirect}, nil
	}
	if t.SkipVerify {
		slog.Warn("guardrail webhook: TLS certificate verification is DISABLED (skip_verify) — verdicts may come from an impersonated endpoint, silently disabling the guardrail; never use in production",
			"endpoint", cfg.Name, "url", cfg.URL)
	}
	tlsCfg, err := netsec.ClientTLSConfig(t.CAFile, t.CertFile, t.KeyFile, t.SkipVerify)
	if err != nil {
		// netsec names the field ("ca_file"); prefix the section so the operator
		// gets the full YAML path once NewRegistry adds guardrails[name].
		return nil, fmt.Errorf("tls: %w", err)
	}
	transport.TLSClientConfig = tlsCfg
	return &http.Client{Transport: transport, CheckRedirect: netsec.RejectRedirect}, nil
}

// idleConnsPerGuardrail sizes the per-endpoint idle connection pool. All
// traffic for one endpoint targets a single host, so http.Transport's default
// MaxIdleConnsPerHost of 2 would cap reuse at two connections and force a fresh
// TCP — and, for the https URLs this package requires, TLS — handshake on every
// further concurrent call. That is an extra round trip or more on a path
// budgeted at one second and measured in microseconds elsewhere, so the
// per-host pool is sized for real request concurrency instead.
const idleConnsPerGuardrail = 64

// newTransport returns the pooled transport shared by both the plain and TLS
// paths. Cloning http.DefaultTransport keeps the stdlib's dial, proxy, and
// HTTP/2 defaults; only the idle-pool sizing is overridden. Every endpoint gets
// its own transport (and so its own pool), which also keeps one endpoint's TLS
// configuration and connection churn out of another's.
//
// No netsec.DenyPrivateControl dial guard here, deliberately: the URL is
// operator config, and private is the normal case (the documented quickstart
// endpoint is loopback; an in-cluster one is RFC1918). See the scope note in
// the netsec package doc.
func newTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConns = idleConnsPerGuardrail
	t.MaxIdleConnsPerHost = idleConnsPerGuardrail
	return t
}
