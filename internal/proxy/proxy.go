package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/mcp"
	"github.com/seanfraserio/rivano-gateway/internal/oauth"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/telemetry"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

// Deps groups the external dependencies required to construct a Handler.
// Used only by NewHandler; callers do not retain it.
type Deps struct {
	// RuntimeCleanup owns background workers for the initial runtime generation.
	RuntimeCleanup  func()
	Engine          *policy.Engine
	Audit           *audit.Logger
	Tracer          trace.Tracer
	Upstreams       map[string]string
	Routes          []config.Route
	DefaultUpstream string // logical upstream name for tool-less MCP methods
	// Guardrails resolves the endpoint names that policy rules with
	// action: guardrail reference. Hot-reloadable via SwapGuardrails; nil
	// means no guardrail endpoints configured.
	Guardrails    *guardrail.Registry
	AuthStore     *auth.KeyStore
	AuthHeader    string
	AuthScheme    string
	AuthSchemeSet bool
	InputLimiter  *InputLimiter
	OAuthVerifier *oauth.Verifier
	CIMDFetcher   *oauth.CIMDFetcher
	// MetadataURL is the full URL of the RFC 9728 protected-resource metadata
	// document. When non-empty it is advertised in WWW-Authenticate Bearer
	// challenges so MCP clients can discover the authorization server without
	// preconfiguration. Empty means no advertisement (auth disabled or operator
	// has not configured PublicURL/Listen-derived URL).
	MetadataURL string
	// ToolIndex is the tool search index used in synthesize mode. When nil,
	// tool-search synthesis is disabled regardless of ToolSearchMode.
	ToolIndex *toolindex.Index
	// ToolSearchMode is "passthrough" (default) or "synthesize". Empty string
	// means passthrough — no behavior change vs. a gateway without tool-search.
	ToolSearchMode string
	// ToolSearchRefresh is the tool-index refresh interval; synthesized
	// stateless-dialect tools/list results advertise it as ttlMs. Zero →
	// the 60s refresher default.
	ToolSearchRefresh time.Duration
	// AllowedProtocolVersions restricts which MCP revisions clients may
	// declare (via _meta or the MCP-Protocol-Version header). Empty means
	// all versions pass. Requests declaring a version outside the list are
	// rejected with -32022 unsupported_protocol_version; requests declaring
	// no version at all always pass (legacy clients predate declaration).
	AllowedProtocolVersions []string
	// ToolSearchMax caps the limit parameter in tools/call mcp_search. 0 = no cap.
	ToolSearchMax int
	// SSEMaxFrameBytes caps the data bytes of a single SSE response frame.
	// 0 → 1 MiB default. Operator-configurable so large legitimate frames are
	// not silently dropped (COR-2).
	SSEMaxFrameBytes int
	// TaskAffinityMaxEntries bounds the task-handle → upstream affinity map
	// (Tasks extension, SEP-2663). 0 → 16384. The map only exists for
	// multi-upstream deployments; single-upstream skips it entirely.
	TaskAffinityMaxEntries int
	// TaskAffinityTTL evicts affinity entries after this duration. 0 → 24h.
	TaskAffinityTTL time.Duration
	// SubscriptionsMaxFrames caps frames on a subscriptions/listen stream.
	// 0 → 1,000,000. Ordinary request streams keep the 10k default.
	SubscriptionsMaxFrames int
	// SubscriptionsIdleTimeout cuts a listen stream when no frame arrives for
	// this long. 0 → 5m. The listen path has no overall client timeout.
	SubscriptionsIdleTimeout time.Duration
	// TrustIncomingTraceContext, when true, lets a client's _meta traceparent
	// (SEP-414) parent the gateway span, joining the caller's trace. Default
	// false: clients could otherwise forge trace lineage in your telemetry
	// backend. Gateway→upstream injection is independent of this flag.
	TrustIncomingTraceContext bool
	// TrustedProxies are reverse-proxy CIDRs allowed to supply the client IP
	// used by pre-auth and anonymous rate-limit buckets.
	TrustedProxies []string
	// SessionBindingKey is the HMAC key (>= 32 bytes, validated by config) that
	// binds Mcp-Session-Id values to the caller and upstream. Empty → a random
	// per-process key is generated and a warning logged. Hot-reloadable via
	// SwapRuntime / SwapSessionBindingKey.
	SessionBindingKey []byte
}

// Handler is an http.Handler that proxies MCP JSON-RPC requests to upstream
// servers after applying policy evaluation, telemetry, and audit logging.
type Handler struct {
	audit           *audit.Logger
	tracer          trace.Tracer
	upstreams       map[string]string
	defaultUpstream string
	authHeader      string
	authScheme      string
	metadataURL     string
	routeMatchers   []routeMatcher
	// runtimeMu synchronizes leases with atomic publication and retirement.
	runtimeMu        sync.Mutex
	runtime          atomic.Pointer[runtimeSnapshot]
	toolSearchMode   string
	toolSearchMax    int
	sseMaxFrameBytes int
	// toolSearchTTL is the tool-index refresh interval, advertised as ttlMs
	// in synthesized stateless-dialect tools/list results.
	toolSearchTTL time.Duration
	// allowedProtocolVersions is a set built from Deps.AllowedProtocolVersions;
	// nil means no restriction.
	allowedProtocolVersions map[string]bool
	// taskAffinity pins Tasks-extension handles to the upstream that minted
	// them so tasks/get|update|cancel reach the task's owner. It is nil until
	// it is needed: multi-upstream and already-authenticated deployments get it
	// at construction, and a handler constructed anonymously creates it on the
	// first request whose runtime authenticates callers. Callers must resolve it
	// with taskAffinityFor, never read the pointer directly.
	taskAffinity atomic.Pointer[taskAffinity]
	// affinityMu serializes lazy creation of taskAffinity (hot reload can
	// enable authentication on an anonymously constructed handler).
	affinityMu sync.Mutex
	// affinityCapacity/affinityTTL are the resolved bounds used for both eager
	// and lazy construction, so a lazily created map behaves identically.
	affinityCapacity int
	affinityTTL      time.Duration
	// writeStallTimeout bounds each downstream write (and flush) so a client
	// that stops reading cannot pin the handler. 0 → sseWriteStallTimeout;
	// tests shorten it.
	writeStallTimeout time.Duration
	// Listen-stream bounds (subscriptions/listen); zero values resolved to
	// defaults in NewHandler.
	subsMaxFrames             int
	subsIdleTimeout           time.Duration
	trustIncomingTraceContext bool
	trustedProxies            trustedProxySet
	// generatedSessionKey is the random per-process fallback used whenever the
	// live runtime carries no session_binding_key; generatedKeyWarn logs the
	// "set the key" warning once per handler.
	generatedSessionKey []byte
	generatedKeyWarn    sync.Once
}

const (
	maxRequestBodyBytes    = 16 * 1024 * 1024
	cimdEnrichmentWaitTime = 100 * time.Millisecond
	// sseWriteStallTimeout is how long a single downstream write+flush may block
	// on a client that has stopped reading. The server's WriteTimeout is 0 on
	// purpose (SSE streams are long-lived, so no whole-response deadline), which
	// leaves a stalled reader free to pin the handler goroutine and the upstream
	// stream forever. The deadline is re-armed before every write, so a healthy
	// stream of any length is unaffected; only a single write that makes no
	// progress for this long is cut.
	sseWriteStallTimeout = 30 * time.Second
)

// upstreamHTTPClient is the singleton client used to forward MCP JSON-RPC
// calls to upstream servers. The Transport is sized for one mcpgw instance
// fronting a small fan-out (filesystem, git, custom MCP servers) — not a
// general-purpose internet client. Tunings:
//
//   - DialContext 5s: upstreams should be on a private network; connect
//     should be near-zero. 5s catches DNS/iptables breakage without hanging.
//   - TLSHandshakeTimeout 10s: defensive cap for HTTPS upstreams.
//   - ResponseHeaderTimeout 30s: upstreams must start the response within
//     30s; covers slow tools (file scans, git clones) without unbounded wait.
//   - IdleConnTimeout 90s: keep warm pools to each upstream alive between calls.
//   - MaxIdleConnsPerHost 32: one mcpgw is unlikely to need more than this
//     to a single upstream. Default of 2 caused unnecessary reconnects.
//   - MaxConnsPerHost 0 (unlimited): a slow upstream should not throttle the
//     gateway; backpressure is enforced by the upstream's own concurrency.
//   - DisableCompression true: upstream payloads are JSON-RPC over loopback or
//     private network; gzip CPU is wasted on every hop.
//   - Client Timeout 60s: hard ceiling — wraps body read; upstream MUST finish
//     streaming the full response within 60s of dial.
var upstreamHTTPClient = &http.Client{
	Timeout: 60 * time.Second,
	// An upstream redirect is not an MCP response. Following it would let an
	// upstream choose a second origin (including a downgraded one) behind the
	// gateway's back. http.ErrUseLastResponse surfaces the 3xx to ServeHTTP,
	// which refuses it, instead of turning it into an opaque client error.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   32,
		DisableCompression:    true,
	},
}

// listenHTTPClient serves subscriptions/listen (2026-07-28): a single
// long-lived POST-response stream that is expected to outlive any fixed
// deadline. It shares the standard client's transport (connection pool, dial
// and header timeouts) but drops the 60s overall Timeout — stream lifetime is
// bounded by the subscriptions idle timeout instead, enforced per frame gap.
var listenHTTPClient = &http.Client{
	Timeout:       0,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport:     upstreamHTTPClient.Transport,
}

// upstreamClientFor picks the HTTP client by method: subscriptions/listen
// gets the deadline-free listen client, everything else the 60s hard-timeout
// client.
func upstreamClientFor(method string) *http.Client {
	if method == "subscriptions/listen" {
		return listenHTTPClient
	}
	return upstreamHTTPClient
}

// NewHandler constructs a Handler from the given dependencies.
func NewHandler(d Deps) *Handler {
	h := &Handler{
		audit:           d.Audit,
		tracer:          d.Tracer,
		upstreams:       d.Upstreams,
		defaultUpstream: d.DefaultUpstream,
		authHeader:      defaultString(d.AuthHeader, "Authorization"),
		authScheme:      effectiveAuthScheme(d.AuthScheme, d.AuthSchemeSet),
		metadataURL:     d.MetadataURL,
		routeMatchers:   compileRouteMatchers(d.Routes),
		toolSearchTTL:   d.ToolSearchRefresh,
	}
	if h.toolSearchTTL <= 0 {
		h.toolSearchTTL = 60 * time.Second
	}
	h.trustIncomingTraceContext = d.TrustIncomingTraceContext
	h.generatedSessionKey = newSessionBindingKey()
	h.trustedProxies = newTrustedProxySet(d.TrustedProxies)
	h.subsMaxFrames = d.SubscriptionsMaxFrames
	if h.subsMaxFrames <= 0 {
		h.subsMaxFrames = 1_000_000
	}
	h.subsIdleTimeout = d.SubscriptionsIdleTimeout
	if h.subsIdleTimeout <= 0 {
		h.subsIdleTimeout = 5 * time.Minute
	}
	// The affinity map is also an ownership map: an authenticated caller may
	// only follow task handles minted in a response to one of its own requests
	// (unknown handles are refused, see ServeHTTP). That guarantee applies even
	// with a single upstream, where every caller shares the gateway's upstream
	// credential and the upstream cannot tell two tenants apart. Anonymous
	// deployments without auth keep the historical best-effort routing-map
	// behavior, since there is no principal to bind a handle to.
	//
	// The bounds are recorded even when the map is not created here: a handler
	// constructed anonymously can have authentication enabled by a hot reload,
	// and taskAffinityFor creates the map then with the same settings.
	h.affinityCapacity = d.TaskAffinityMaxEntries
	if h.affinityCapacity <= 0 {
		h.affinityCapacity = 16384
	}
	h.affinityTTL = d.TaskAffinityTTL
	if h.affinityTTL <= 0 {
		h.affinityTTL = 24 * time.Hour
	}
	if len(d.Upstreams) > 1 || d.AuthStore != nil || d.OAuthVerifier != nil {
		h.taskAffinity.Store(newTaskAffinity(h.affinityCapacity, h.affinityTTL, time.Now))
	}
	if len(d.AllowedProtocolVersions) > 0 {
		h.allowedProtocolVersions = make(map[string]bool, len(d.AllowedProtocolVersions))
		for _, v := range d.AllowedProtocolVersions {
			h.allowedProtocolVersions[v] = true
		}
	}
	h.SwapRuntime(Runtime{Engine: d.Engine, AuthStore: d.AuthStore, OAuthVerifier: d.OAuthVerifier,
		CIMDFetcher: d.CIMDFetcher, InputLimiter: d.InputLimiter, Guardrails: d.Guardrails,
		ToolIndex: d.ToolIndex, SessionBindingKey: d.SessionBindingKey}, d.RuntimeCleanup)
	h.toolSearchMode = d.ToolSearchMode
	h.toolSearchMax = d.ToolSearchMax
	h.sseMaxFrameBytes = d.SSEMaxFrameBytes
	return h
}

// writeJSONRPCError sends a JSON-RPC error envelope with status code and
// Content-Type: application/json (rather than http.Error's text/plain default).
func writeJSONRPCError(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// ServeHTTP is the hot path. Every MCP tool call passes through here.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	runtime, release := h.acquireRuntime()
	defer release()
	if runtime == nil {
		writeJSONRPCError(w, http.StatusServiceUnavailable, `{"jsonrpc":"2.0","error":{"code":-32002,"message":"shutting_down"}}`)
		return
	}

	body, handled := h.readRequestBody(w, r, start, runtime)
	if handled {
		return
	}

	ai, handled := h.authenticate(w, r, start, runtime)
	if handled {
		return
	}

	env, err := mcp.Parse(body)
	if err != nil {
		writeJSONRPCError(w, 400, `{"jsonrpc":"2.0","error":{"code":-32700,"message":"parse_error"}}`)
		h.auditReject(start, "parse_error")
		return
	}

	principal := rateLimitSubkey(h.principalKey(ai, r), env)

	// Anti-smuggling: the 2026-07-28 routing headers (Mcp-Method, Mcp-Name)
	// let intermediaries route without reading the body. If a client sends
	// them, they MUST agree with the parsed body — otherwise a header-routing
	// hop and a body-parsing hop (like this gateway) would govern different
	// requests. Disagreement or duplicate headers are rejected, never
	// reconciled. Mcp-Name is only cross-checked on tools/call: on
	// prompts/resources methods it names an entity mcpgw does not model, so it
	// is forwarded verbatim instead.
	if len(r.Header.Values("Mcp-Method")) > 1 || len(r.Header.Values("Mcp-Name")) > 1 || len(r.Header.Values("MCP-Protocol-Version")) > 1 {
		h.rejectHeaderMismatch(w, start, env, principal, ai)
		return
	}
	if hm := r.Header.Get("Mcp-Method"); hm != "" && hm != env.Method {
		h.rejectHeaderMismatch(w, start, env, principal, ai)
		return
	}
	if hn := r.Header.Get("Mcp-Name"); hn != "" && env.Method == "tools/call" && mcp.DecodeHeaderValue(hn) != env.ToolName() {
		h.rejectHeaderMismatch(w, start, env, principal, ai)
		return
	}

	dialect := mcp.ResolveDialect(env.MetaProtocolVersion, r.Header.Get("MCP-Protocol-Version"))
	if dialect.Version != "" && h.allowedProtocolVersions != nil && !h.allowedProtocolVersions[dialect.Version] {
		writeJSONRPCError(w, 400, `{"jsonrpc":"2.0","error":{"code":-32022,"message":"unsupported_protocol_version"}}`)
		h.audit.Write(audit.Entry{
			Principal:       principal,
			Method:          env.Method,
			ToolName:        env.ToolName(),
			ProtocolVersion: dialect.Version,
			AuthKeyID:       ai.keyID,
			AuthResult:      ai.result,
			OAuthClientID:   ai.oauthClientID,
			OAuthClientName: ai.oauthClientName,
			Scopes:          ai.scopes,
			Action:          "reject",
			ErrorKind:       "unsupported_protocol_version",
			LatencyMS:       time.Since(start).Milliseconds(),
		})
		return
	}

	// The client's Mcp-Session-Id is a gateway-issued token bound to the caller
	// and upstream (sessionbinding.go), not the upstream's id. It is opaque
	// until its MAC verifies against this caller and routed upstream, so no
	// value derived from it — not even the id inside a structurally valid
	// token — reaches audit or telemetry before that check. A forged token
	// must not be able to choose the session_id recorded for the request.
	sessionToken := r.Header.Get(sessionHeader)
	bindPrincipal := sessionBindingPrincipal(ai)
	bindKey := h.sessionBindingKey(runtime)

	// SEP-414: a client may propagate W3C trace context via _meta. Only an
	// operator opt-in lets it parent the gateway span — otherwise any client
	// could forge trace lineage in the telemetry backend.
	traceCtx := r.Context()
	if h.trustIncomingTraceContext {
		if tp, ts := mcp.TraceMeta(env.Params); tp != "" {
			carrier := propagation.MapCarrier{"traceparent": tp}
			if ts != "" {
				carrier["tracestate"] = ts
			}
			traceCtx = (propagation.TraceContext{}).Extract(traceCtx, carrier)
		}
	}
	ctx, span := h.tracer.Start(traceCtx, "mcp."+strings.ReplaceAll(env.Method, "/", "."))
	defer span.End()
	setRequestSpanAttrs(span, env, principal, len(body), ai)
	if dialect.Version != "" {
		span.SetAttributes(attribute.String(telemetry.AttrProtocolVersion, dialect.Version))
	}

	// Base audit entry shared by every termination path. SessionID stays empty
	// until the session token's MAC verifies (see the unwrap below); an
	// unverified client-supplied value must never become an audit field.
	base := audit.Entry{
		Principal:       principal,
		Method:          env.Method,
		ToolName:        env.ToolName(),
		ProtocolVersion: dialect.Version,
		AuthKeyID:       ai.keyID,
		AuthResult:      ai.result,
		OAuthClientID:   ai.oauthClientID,
		OAuthClientName: ai.oauthClientName,
		Scopes:          ai.scopes,
	}

	// auditStripped carries the count of UI blocks removed by strip_app through
	// to the finish call. It is only non-zero when strip_app fires and actually
	// finds UI blocks in the upstream response.
	var auditStripped int

	// finish writes a single audit line and stamps the elapsed latency.
	// Used by every exit branch to keep "audit exactly once" trivial to verify.
	finish := func(action, ruleID, errKind string) {
		e := base
		e.Action = action
		e.RuleID = ruleID
		e.ErrorKind = errKind
		e.LatencyMS = time.Since(start).Milliseconds()
		e.Stripped = auditStripped
		h.audit.Write(e)
	}

	dec := runtime.Engine.Evaluate(principal, env, "client_to_server", ai.identity)
	span.SetAttributes(attribute.String(telemetry.AttrPolicyDecision, dec.Action))
	if dec.RuleID != "" {
		span.SetAttributes(attribute.String(telemetry.AttrPolicyRuleID, dec.RuleID))
	}

	// auditAction / auditRuleID carry the policy decision through the rest
	// of the request so downstream termination paths (no_route,
	// upstream_invalid, upstream_unreachable, success) can audit it
	// faithfully. Previously these all emitted action="allow" — which
	// silently relabelled redact decisions as plain allow and lost the
	// rule_id for explicit allow rules.
	auditAction, auditRuleID := "allow", dec.RuleID

	// bodyMutated records that policy or a guardrail mask replaced the body
	// about to be forwarded. Mcp-Param-* headers mirror body params, so once
	// the body is rewritten the header copy is no longer a faithful mirror of
	// the governed values: forwarding it would smuggle the pre-redaction value
	// past the control that just ran. The body is the source of truth.
	bodyMutated := false

	switch dec.Action {
	case "deny":
		writeJSONRPCError(w, 403, `{"jsonrpc":"2.0","error":{"code":-32001,"message":"policy_denied"}}`)
		finish("deny", dec.RuleID, "")
		return
	case "rate_limit_blocked":
		writeJSONRPCError(w, 429, `{"jsonrpc":"2.0","error":{"code":-32003,"message":"rate_limited"}}`)
		finish("rate_limit_blocked", dec.RuleID, "")
		return
	case "redact":
		body = dec.MutatedBody
		bodyMutated = true
		auditAction = "redact"
	case "strip_app":
		auditAction = "strip_app"
	case "guardrail":
		gout := executeGuardrail(ctx, runtime.Guardrails, dec, guardrail.Request{
			Direction: "client_to_server",
			Method:    env.Method,
			ToolName:  env.ToolName(),
			Principal: principal,
			Body:      env.RawBody,
		})
		if gout.attempted {
			// The guardrail marker rides the base entry so every termination
			// path below (deny here, or no_route/upstream/success later)
			// audits it on the request's single line.
			base.GuardrailName = dec.Guardrail
			base.GuardrailVerdict = gout.verdict
			base.GuardrailLatency = gout.latencyMS
			setGuardrailSpanAttrs(span, dec.Guardrail, gout)
		}
		switch {
		case gout.deny:
			writeJSONRPCError(w, 403, `{"jsonrpc":"2.0","error":{"code":-32001,"message":"policy_denied"}}`)
			finish("deny", dec.RuleID, gout.errKind)
			return
		case gout.newBody != nil:
			// A mask may rewrite params/arguments only. Routing, the
			// Mcp-Method/Mcp-Name headers, audit and later policy all use the
			// original envelope, so a mask that changes the method, tool name
			// or id would let the webhook swap the governed operation. Fail
			// closed exactly like a guardrail deny.
			if !maskedRequestKeepsOperation(env, gout.newBody) {
				slog.Warn("guardrail mask changed the governed operation; denying",
					"guardrail", dec.Guardrail, "method", env.Method, "tool", env.ToolName())
				span.SetAttributes(attribute.String(telemetry.AttrErrorKind, errGuardrailMaskChangedOperation))
				writeJSONRPCError(w, 403, `{"jsonrpc":"2.0","error":{"code":-32001,"message":"policy_denied"}}`)
				finish("deny", dec.RuleID, errGuardrailMaskChangedOperation)
				return
			}
			body = gout.newBody
			bodyMutated = true
			auditAction = "redact"
		}
	}
	if bodyMutated {
		if reparsed, err := mcp.Parse(body); err == nil {
			env = reparsed
		}
	}

	// Tool-search synthesis: when enabled, the gateway builds tools/list with
	// a single virtual mcp_search tool, and resolves tools/call mcp_search
	// against the index. All other methods continue to upstream unchanged.
	// Runs AFTER policy evaluation so explicit deny/rate_limit rules on
	// discovery apply to synthesized responses too (security review L1) —
	// but BEFORE routing, since synthesized responses need no upstream.
	// Both synthesized and upstream responses share outbound policy below.
	var resp *http.Response
	if h.toolSearchMode == "synthesize" {
		if idx := runtime.ToolIndex; idx != nil {
			switch env.Method {
			case "tools/list":
				span.SetAttributes(attribute.String(telemetry.AttrSynthesized, "tools_list"))
				resp = listStub(env.ID, dialect, h.toolSearchTTL)
				auditAction = "synthesize_list"
			case "tools/call":
				if env.ToolName() == "mcp_search" {
					var searchErr error
					resp, searchErr = searchResponse(env, idx, h.toolSearchMax, span, dialect,
						runtime.Engine, ai.identity)
					if searchErr != nil {
						// Malformed arguments are refused, never reinterpreted
						// as an empty query: an empty query lists the whole
						// catalog, so a broken request must not silently become
						// the most revealing one.
						span.SetAttributes(attribute.String(telemetry.AttrErrorKind, "invalid_params"))
						writeJSONRPCError(w, 400, jsonRPCErrorBody(env.ID, -32602, "invalid_params"))
						finish("reject", "", "invalid_params")
						return
					}
					auditAction = "synthesize_search"
				}
			}
		}
	}

	var upstreamName string
	if resp == nil {
		// Tasks-extension affinity (SEP-2663): tasks/get|update|cancel carry only
		// params.taskId, so route matchers can never place them. When the handle
		// was learned from an earlier response, override routing to the minting
		// upstream.
		//
		// Affinity is routing, not ownership. All callers share the gateway's
		// upstream credential, so the upstream cannot distinguish tenants; a
		// handle that this gateway never minted to THIS principal may name
		// another tenant's task. When authentication is active the map is an
		// ownership check: an unknown handle is refused rather than default-
		// routed. Anonymous deployments keep the historical best-effort
		// fallback because there is no authenticated principal to bind to.
		//
		// The map is resolved from the LIVE runtime, not from construction-
		// time dependencies: a hot reload can enable authentication on a
		// handler that was built anonymously, and the ownership checks below
		// must not be skipped merely because the map did not exist yet.
		affinity := h.taskAffinityFor(runtime)
		handle := taskMethodHandle(env)
		if handle != "" {
			base.TaskHandle = handle
			span.SetAttributes(attribute.String(telemetry.AttrTaskHandle, handle))
		} else if isTaskMethod(env.Method) && authenticationEnabled(runtime) {
			// A task method without a usable params.taskId cannot be attributed
			// to an owner or routed; fail closed on the malformed request.
			span.SetAttributes(attribute.String(telemetry.AttrErrorKind, "invalid_params"))
			writeJSONRPCError(w, 400, jsonRPCErrorBody(env.ID, -32602, "invalid_params"))
			finish("reject", "", "invalid_params")
			return
		}
		var upstreamURL string
		upstreamName, upstreamURL = h.routeUpstreamNamed(env.ToolName())
		if base.TaskHandle != "" {
			name, u, refused := h.routeTaskAffinity(runtime, affinity, principal, base.TaskHandle)
			if refused {
				// The handle is not bound to this principal: it was never
				// minted to it by this gateway (or its pin expired, or the
				// pinned upstream is no longer configured). Do not hand the
				// upstream a foreign handle to resolve.
				span.SetAttributes(attribute.String(telemetry.AttrErrorKind, "task_handle_unknown"))
				writeJSONRPCError(w, http.StatusNotFound, jsonRPCErrorBody(env.ID, -32004, "task_not_found"))
				finish("reject", "", "task_handle_unknown")
				return
			}
			if name != "" {
				upstreamName, upstreamURL = name, u
			}
		}
		if upstreamURL == "" {
			writeJSONRPCError(w, 404, `{"jsonrpc":"2.0","error":{"code":-32601,"message":"no_route"}}`)
			finish(auditAction, auditRuleID, "no_route")
			return
		}

		// Session binding: only a token minted for THIS caller by THIS upstream
		// is accepted, and only its inner id travels upstream. Everything else
		// is an unknown session (404) and is never forwarded.
		var upstreamSessionID string
		if sessionToken != "" {
			sid, ok := unwrapSessionID(bindKey, bindPrincipal, upstreamName, sessionToken)
			if !ok {
				// Neither the token nor the id it carries may reach logs or
				// telemetry from a request that failed verification.
				base.SessionID = ""
				span.SetAttributes(
					attribute.String(telemetry.AttrSessionID, ""),
					attribute.String(telemetry.AttrErrorKind, errSessionBindingMismatch),
				)
				writeJSONRPCError(w, http.StatusNotFound, sessionNotFoundBody)
				finish("reject", "", errSessionBindingMismatch)
				return
			}
			upstreamSessionID = sid
			// Only now is the session id trustworthy enough to record: the
			// token's MAC verified against this principal and this upstream.
			base.SessionID = sid
			span.SetAttributes(attribute.String(telemetry.AttrSessionID, sid))
		}
		// Inject the gateway's span context into the forwarded body's _meta
		// (SEP-414) so the upstream's spans parent under this one — end-to-end
		// client→gateway→server traces. Only when tracing is actually recording
		// (noop tracers yield an invalid span context) so a telemetry-disabled
		// gateway forwards bodies byte-identical.
		if sc := span.SpanContext(); sc.IsValid() {
			carrier := propagation.MapCarrier{}
			(propagation.TraceContext{}).Inject(ctx, carrier)
			body = mcp.InjectTraceMeta(body, carrier.Get("traceparent"), carrier.Get("tracestate"))
		}

		req, err := http.NewRequestWithContext(ctx, "POST", upstreamMCPURL(upstreamURL), bytes.NewReader(body))
		if err != nil {
			span.SetAttributes(attribute.String(telemetry.AttrErrorKind, "upstream_invalid"))
			writeJSONRPCError(w, 502, `{"jsonrpc":"2.0","error":{"code":-32002,"message":"upstream_invalid"}}`)
			finish(auditAction, auditRuleID, "upstream_invalid")
			return
		}
		req.Header.Set("Content-Type", "application/json")
		// Streamable HTTP servers answer 406 to a POST without an Accept header
		// that admits both JSON and SSE. The gateway handles either reply, so
		// forward the client's ranges and append whichever of the pair they
		// do not already admit; default to the pair when the client sent none.
		req.Header.Set("Accept", upstreamAccept(r.Header.Get("Accept")))
		if upstreamSessionID != "" {
			req.Header.Set(sessionHeader, upstreamSessionID)
		}
		// 2026-07-28 routing headers, derived from the validated body (or, for
		// Mcp-Name on non-tool methods, forwarded verbatim after the consistency
		// check above). Always injected: harmless to legacy upstreams, REQUIRED
		// by stateless-dialect ones.
		req.Header.Set("Mcp-Method", env.Method)
		if name := env.ToolName(); name != "" {
			// Non-ASCII names must go out sentinel-encoded — raw non-ASCII
			// bytes are not valid in an HTTP header value.
			req.Header.Set("Mcp-Name", mcp.EncodeHeaderValue(name))
		} else if hn := r.Header.Get("Mcp-Name"); hn != "" {
			req.Header.Set("Mcp-Name", hn)
		}
		if dialect.Version != "" {
			req.Header.Set("MCP-Protocol-Version", dialect.Version)
		}
		// Mcp-Param-{Name} headers mirror tool params flagged x-mcp-header in the
		// tool's schema; intermediaries MUST forward unrecognized ones
		// (2026-07-28). mcpgw does not interpret them — the governed source of
		// truth is the body param they mirror. When the body was rewritten by
		// redact or a guardrail mask, the inbound headers no longer mirror the
		// governed values (they still carry the pre-mutation secret), so they
		// are dropped rather than forwarded alongside a redacted body.
		if bodyMutated {
			// Local span key: this is a proxy-internal signal, so it does not
			// add a name to the telemetry semconv package.
			span.SetAttributes(attribute.Bool("mcp.request.param_mirrors_dropped", true))
		} else {
			for name, vals := range r.Header {
				if strings.HasPrefix(name, "Mcp-Param-") {
					for _, v := range vals {
						req.Header.Add(name, v)
					}
				}
			}
		}

		resp, err = upstreamClientFor(env.Method).Do(req)
		if err != nil {
			span.SetAttributes(attribute.String(telemetry.AttrErrorKind, "upstream_unreachable"))
			writeJSONRPCError(w, 504, `{"jsonrpc":"2.0","error":{"code":-32002,"message":"upstream_unreachable"}}`)
			finish(auditAction, auditRuleID, "upstream_unreachable")
			return
		}
	}
	defer resp.Body.Close()

	streamErrKind := ""
	sseResponse := isEventStream(resp.Header.Get("Content-Type"))
	// A redirect from an upstream is not a protocol response. Forwarding the
	// status would put a gateway-origin resource under the upstream's control
	// (and the Location header is elsewhere dropped); refuse it outright.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		span.SetAttributes(attribute.String(telemetry.AttrErrorKind, "upstream_redirect"))
		writeJSONRPCError(w, 502, `{"jsonrpc":"2.0","error":{"code":-32002,"message":"upstream_redirect"}}`)
		finish(auditAction, auditRuleID, "upstream_redirect")
		return
	}
	// The upstream client never asks for compression, so an encoded response is
	// non-compliant. Buffered JSON tolerates gzip because readUpstreamBody
	// decodes it before policy sees the bytes. An SSE stream is governed as
	// clear text: treating compressed bytes as SSE would parse (and forward)
	// opaque content that no per-frame policy or audit can classify, so refuse
	// it instead of pretending it is text. No Content-Encoding survives to the
	// client on either path (see forwardedResponseHeaders).
	if encoding := upstreamContentEncoding(resp.Header); encoding != "" && (sseResponse || encoding != "gzip") {
		slog.Warn("upstream response encoding is not supported", "encoding", encoding, "stream", sseResponse, "principal", principal)
		span.SetAttributes(attribute.String(telemetry.AttrErrorKind, "upstream_encoding_unsupported"))
		writeJSONRPCError(w, 502, `{"jsonrpc":"2.0","error":{"code":-32002,"message":"upstream_encoding_unsupported"}}`)
		finish(auditAction, auditRuleID, "upstream_encoding_unsupported")
		return
	}
	if sseResponse {
		auditFrame := func(action, ruleID, errKind, method, subscriptionID string, stripped int) {
			e := base
			e.Direction = "server_to_client"
			e.Method = method
			e.Action = action
			e.RuleID = ruleID
			e.ErrorKind = errKind
			e.SubscriptionID = subscriptionID
			e.Stripped = stripped
			// Frame lines are server_to_client-scoped; any guardrail marker on
			// base documents a client_to_server callout, and no callout happens
			// per frame (SSE frames are not intercepted in v1). Clear it so
			// frame lines don't inherit — and multiply — the request's marker.
			e.GuardrailName = ""
			e.GuardrailVerdict = ""
			e.GuardrailLatency = 0
			h.audit.Write(e)
		}
		stripApp := dec.Action == "strip_app"
		// A streamed reply is a RESPONSE frame (result/error, no method); the
		// scanner only synthesizes that classification from a validated
		// response body. Progress notifications carry a method, so they are
		// never treated as the request's reply, never correlated against the
		// inbound id, and never learned as a task handle here.
		affinity := h.taskAffinityFor(runtime)
		learnTask := func(response *mcp.Response) {
			learnTaskHandle(affinity, &base, span, response, upstreamName)
		}
		opts := sseStreamOpts{
			eng:           runtime.Engine,
			guardrails:    runtime.Guardrails,
			principal:     principal,
			identity:      ai.identity,
			auditFrame:    auditFrame,
			span:          span,
			stripApp:      stripApp,
			stripRuleID:   dec.RuleID,
			maxFrameBytes: h.sseMaxFrameBytes,
			inboundMethod: env.Method,
			inboundParams: env.Params,
			inboundID:     env.ID,
			learnTask:     learnTask,
			wrapHeaders: func(hdr http.Header) {
				wrapSessionHeader(hdr, bindKey, bindPrincipal, upstreamName)
			},

			writeStallTimeout: h.writeStallTimeout,
		}
		// subscriptions/listen is a long-lived channel: raise the frame cap
		// and bound its lifetime by frame-gap idle timeout instead of the
		// request-stream defaults.
		if env.Method == "subscriptions/listen" {
			opts.maxFrames = h.subsMaxFrames
			opts.idleTimeout = h.subsIdleTimeout
		}
		streamErrKind = streamSSEWithPolicy(w, resp, opts)
		span.SetAttributes(
			attribute.String(telemetry.AttrTransport, "sse"),
			attribute.String(telemetry.AttrDirection, "server_to_client"),
		)
	} else {
		// Read the full body so we can inspect/strip UI blocks if needed.
		// The default upstream client has a 60 s hard timeout so unbounded wait
		// is already capped — but subscriptions/listen uses listenHTTPClient
		// (Timeout: 0), and its idle watchdog lives only on the SSE branch. An
		// upstream that answers a listen request with non-SSE headers and then
		// dribbles bytes forever would otherwise pin this goroutine and up to
		// 16 MiB indefinitely; bound the read with the same side-close pattern.
		if env.Method == "subscriptions/listen" {
			guard := time.AfterFunc(h.subsIdleTimeout, func() { _ = resp.Body.Close() })
			defer guard.Stop()
		}
		// We apply the same 16 MiB cap as inbound requests.
		//
		// Read maxRequestBodyBytes+1 bytes: if we get more than maxRequestBodyBytes
		// the response is too large and we must not forward truncated (and likely
		// unparseable) JSON. Return 502 upstream_too_large instead.
		// readUpstreamBody enforces the 16 MiB cap and transparently decodes
		// gzip. The upstream client sends no Accept-Encoding (DisableCompression),
		// but a non-compliant upstream may still emit Content-Encoding: gzip; left
		// untouched the body would be an opaque deflate stream that strip_app and
		// redaction silently cannot inspect, and a gzip body that we mutate would
		// corrupt. Decoding yields plain JSON so policy stays honest, and lets us
		// drop the now-untruthful Content-Encoding header (see below).
		upstreamBody, err := readUpstreamBody(resp)
		if err != nil {
			kind := "upstream_read"
			if errors.Is(err, errUpstreamTooLarge) {
				kind = "upstream_too_large"
			}
			span.SetAttributes(attribute.String(telemetry.AttrErrorKind, kind))
			writeJSONRPCError(w, 502, `{"jsonrpc":"2.0","error":{"code":-32002,"message":"`+kind+`"}}`)
			finish(auditAction, auditRuleID, kind)
			return
		}

		response, err := mcp.ParseResponse(upstreamBody)
		// Notifications have no JSON-RPC response. An empty transport
		// acknowledgement carries no protocol data to classify or learn from.
		if len(env.ID) == 0 && len(upstreamBody) == 0 &&
			(resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent) {
			response, err = &mcp.Response{}, nil
		}
		// A request with an id is answered only by a response carrying that
		// same id. Missing, null or foreign ids are invalid upstream protocol:
		// forwarding them would leave the client's real request pending (or
		// hand it another call's result). Checked here, not in ParseResponse,
		// which also serves paths where id-less frames are legitimate.
		if err == nil && len(env.ID) > 0 && !responseCorrelates(env.ID, upstreamBody) {
			err = errors.New("upstream response id does not match request id")
		}
		if err != nil {
			span.SetAttributes(attribute.String(telemetry.AttrErrorKind, "invalid_upstream_protocol"))
			writeJSONRPCError(w, 502, `{"jsonrpc":"2.0","error":{"code":-32002,"message":"invalid_upstream_protocol"}}`)
			finish("reject", "", "invalid_upstream_protocol")
			return
		}
		learnTaskHandle(h.taskAffinityFor(runtime), &base, span, response, upstreamName)

		out := upstreamBody

		// strip_app is decided by the inbound evaluation and strips UI blocks
		// from the response. Applied first so subsequent response-direction
		// redaction sees the final content sent to the client.
		if dec.Action == "strip_app" {
			out, auditStripped = stripUIBlocks(upstreamBody)
		}

		// Evaluate server_to_client policy on the non-SSE response body,
		// mirroring the SSE frame path (sse.go:201). A JSON-RPC response has
		// no method field (it carries result/error), so we carry the request's
		// method/tool context for rule matching, with the response bytes as
		// RawBody so redaction rewrites the actual response content. Without
		// this, a server_to_client redact/deny rule silently does nothing on
		// the common application/json path — the operator believes secrets are
		// stripped from tool results when they are not.
		respEnv := response.Envelope(env.Method, env.Params, out)
		respDec := runtime.Engine.Evaluate(principal, respEnv, "server_to_client", ai.identity)
		switch respDec.Action {
		case "strip_app":
			var count int
			out, count = stripUIBlocks(out)
			auditStripped += count
			auditAction = "strip_app"
			auditRuleID = respDec.RuleID
		case "deny":
			span.SetAttributes(attribute.String(telemetry.AttrPolicyDecision, "deny_s2c"))
			writeJSONRPCError(w, 403, `{"jsonrpc":"2.0","error":{"code":-32001,"message":"policy_denied"}}`)
			finish("deny", respDec.RuleID, "policy_denied")
			return
		case "rate_limit_blocked":
			span.SetAttributes(attribute.String(telemetry.AttrPolicyDecision, "rate_limit_blocked_s2c"))
			writeJSONRPCError(w, 429, `{"jsonrpc":"2.0","error":{"code":-32003,"message":"rate_limited"}}`)
			finish("rate_limit_blocked", respDec.RuleID, "")
			return
		case "redact":
			out = respDec.MutatedBody
			auditAction = "redact"
			auditRuleID = respDec.RuleID
		case "guardrail":
			// The webhook sees the same body the response-direction policy
			// evaluated: the buffered upstream response (post strip_app) that
			// is about to be sent to the client. SSE frames never reach this
			// branch — guardrails apply to buffered JSON responses only (v1).
			gout := executeGuardrail(ctx, runtime.Guardrails, respDec, guardrail.Request{
				Direction: "server_to_client",
				Method:    env.Method,
				ToolName:  env.ToolName(),
				Principal: principal,
				Body:      out,
			})
			if gout.attempted {
				base.GuardrailName = respDec.Guardrail
				base.GuardrailVerdict = gout.verdict
				base.GuardrailLatency = gout.latencyMS
				setGuardrailSpanAttrs(span, respDec.Guardrail, gout)
			}
			if gout.deny {
				// Terminate exactly like the branch's policy deny above
				// (generic 403 envelope, action=deny, error_kind
				// policy_denied) — except a fail-closed callout failure,
				// which carries its own kind from guardrailErrKind.
				errKind := gout.errKind
				if errKind == "" {
					errKind = "policy_denied"
				}
				span.SetAttributes(attribute.String(telemetry.AttrPolicyDecision, "deny_s2c"))
				writeJSONRPCError(w, 403, `{"jsonrpc":"2.0","error":{"code":-32001,"message":"policy_denied"}}`)
				finish("deny", respDec.RuleID, errKind)
				return
			}
			if gout.newBody != nil {
				// The mask must still be a valid response to the same
				// request: a different or missing id would strand the
				// client's pending request (or answer another one), and a
				// non-response body is not something to hand back as one.
				// Fail closed like the deny branch above.
				if !maskedResponseKeepsIdentity(out, gout.newBody) {
					slog.Warn("guardrail mask changed the response identity; denying",
						"guardrail", respDec.Guardrail, "method", env.Method)
					span.SetAttributes(
						attribute.String(telemetry.AttrPolicyDecision, "deny_s2c"),
						attribute.String(telemetry.AttrErrorKind, errGuardrailMaskChangedResponse),
					)
					writeJSONRPCError(w, 403, `{"jsonrpc":"2.0","error":{"code":-32001,"message":"policy_denied"}}`)
					finish("deny", respDec.RuleID, errGuardrailMaskChangedResponse)
					return
				}
				// Mask replaces the body sent to the client; audited as
				// redact with the guardrail rule id, mirroring
				// response-direction redact above.
				out = gout.newBody
				auditAction = "redact"
				auditRuleID = respDec.RuleID
			}
		}

		// Forward only end-to-end headers. Hop-by-hop headers (Connection,
		// Transfer-Encoding, ...) must not be forwarded by a re-buffering proxy
		// (RFC 7230 §6.1) — Transfer-Encoding: chunked in particular would
		// collide with the Content-Length we set below. When the body was
		// gunzipped we now emit plain bytes, so the Content-Encoding claim no
		// longer matches what we send and is dropped.
		// Only protocol metadata crosses back to the client. The upstream can
		// set cookies, Location/redirect targets, caching directives or an
		// HTML/active Content-Type; forwarding any of those would let it act
		// under the gateway's origin. The body we send is validated JSON-RPC,
		// so the Content-Type is ours, not the upstream's.
		fwd := forwardedResponseHeaders(resp.Header)
		// The upstream's session id never reaches the client raw: it is
		// replaced by a token bound to this caller and upstream.
		wrapSessionHeader(fwd, bindKey, bindPrincipal, upstreamName)
		for k, vs := range fwd {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Content-Length must reflect the (possibly modified) body length.
		w.Header().Set("Content-Length", strconv.Itoa(len(out)))
		w.WriteHeader(resp.StatusCode)
		// Same stall bound as the SSE path, then cleared: the server never
		// resets it for the next request on a keep-alive connection. The explicit
		// flush makes the deadline cover the whole body, not just the part that
		// bypasses the response buffer.
		rc := http.NewResponseController(w)
		armWriteDeadline(rc, h.writeStallTimeout)
		n, writeErr := w.Write(out)
		if writeErr != nil || n != len(out) || flushWithDeadline(rc) != nil {
			streamErrKind = "client_write_error"
			span.SetAttributes(attribute.String(telemetry.AttrErrorKind, streamErrKind))
		}
		_ = rc.SetWriteDeadline(time.Time{})
		span.SetAttributes(attribute.Int(telemetry.AttrBytesOut, n))
		if auditStripped > 0 {
			span.SetAttributes(attribute.Int(telemetry.AttrAppStripped, auditStripped))
		}
	}

	finish(auditAction, auditRuleID, streamErrKind)
}

// guardrailOutcome is executeGuardrail's folded result, shared by the
// client_to_server and server_to_client call sites:
//
//   - pass verdict:   {verdict: "pass"}            — the original body continues
//   - mask verdict:   {newBody, verdict: "mask"}   — caller substitutes the mask body
//   - reject verdict: {deny, verdict: "reject"}    — caller denies per its branch's
//     error_kind convention (request path: ""; response path: policy_denied)
//   - callout error, fail_open=true:  {verdict: "error_failopen"} — logged loudly,
//     body continues; the verdict is the audit/span signal that a security
//     control was bypassed (design contract: error + fail_open=true ⇒ allow)
//   - callout error, fail_open=false (default): {deny, errKind: guardrailErrKind(err)
//     — "guardrail_unreachable", or "guardrail_body_too_large" when the
//     envelope exceeded the endpoint's max_body_bytes and was never sent}
//   - nil registry (impossible via validated config): {deny, errKind:
//     "guardrail_unreachable"} with attempted=false
//
// attempted reports whether a webhook callout actually ran; it is false only
// for the nil-registry defensive deny, so verdict/latencyMS are meaningful
// exactly when attempted. verdict is empty on a fail-closed callout failure —
// errKind carries that signal, keeping the audited verdict vocabulary to
// pass|mask|reject|error_failopen. latencyMS is the wall time of the webhook
// Check call alone (not the local mask-body validation).
type guardrailOutcome struct {
	newBody   []byte
	deny      bool
	errKind   string
	attempted bool
	verdict   string
	latencyMS int64
}

// Audit error kinds for a guardrail mask that escapes its remit: the verdict
// itself is well-formed, but the rewritten body no longer is the governed
// request (client_to_server) or a response to it (server_to_client).
const (
	errGuardrailMaskChangedOperation = "guardrail_mask_changed_operation"
	errGuardrailMaskChangedResponse  = "guardrail_mask_changed_response"
)

// guardrailErrKind maps a failed callout to its audit tag. Everything the
// endpoint could be blamed for — timeout, non-200, malformed verdict, an open
// breaker standing in for those — is guardrail_unreachable. An envelope refused
// for exceeding max_body_bytes is not: the endpoint is healthy and was never
// called, and the operator's remedy is raising the cap or narrowing the rule's
// matchers, not fixing the webhook. Both still take the fail posture.
func guardrailErrKind(err error) string {
	if guardrail.IsEnvelopeFault(err) {
		return "guardrail_body_too_large"
	}
	return "guardrail_unreachable"
}

// setGuardrailSpanAttrs stamps a guardrail callout outcome on the request
// span, shared by both directions' call sites so traces stay consistent.
// errKind (fail-closed callout failure) additionally lands as mcp.error.kind,
// mirroring the upstream_unreachable pattern, so a callout-failure deny is
// distinguishable from a verdict deny (which carries mcp.guardrail.verdict).
func setGuardrailSpanAttrs(span trace.Span, name string, out guardrailOutcome) {
	attrs := []attribute.KeyValue{
		attribute.String(telemetry.AttrGuardrailName, name),
		attribute.Int64(telemetry.AttrGuardrailLatency, out.latencyMS),
	}
	if out.verdict != "" {
		attrs = append(attrs, attribute.String(telemetry.AttrGuardrailVerdict, out.verdict))
	}
	if out.errKind != "" {
		attrs = append(attrs, attribute.String(telemetry.AttrErrorKind, out.errKind))
	}
	span.SetAttributes(attrs...)
}

// executeGuardrail performs the synchronous webhook callout behind a guardrail
// policy decision and folds the verdict — or a callout failure — into a
// guardrailOutcome shared by the client_to_server and server_to_client call
// sites. Deny termination (HTTP status, envelope, audit action) differs per
// branch, so it stays at the call sites; everything else — the nil-registry
// defensive deny, mask-body validation, and the fail-posture funnel — lives
// here so both directions share one enforcement path. The registry comes from
// the same request snapshot as the engine that selected the decision.
func executeGuardrail(ctx context.Context, reg *guardrail.Registry, dec policy.Decision, req guardrail.Request) guardrailOutcome {
	// A guardrail decision with no registry is impossible via validated
	// config (rule references are checked at load); fail closed anyway.
	if reg == nil {
		return guardrailOutcome{deny: true, errKind: "guardrail_unreachable"}
	}
	checkStart := time.Now()
	v, ep, err := reg.Check(ctx, dec.Guardrail, req)
	latencyMS := time.Since(checkStart).Milliseconds()
	// Registry.Check accepts any non-empty mask body, but only a JSON
	// object can replace the envelope — "body": null decodes to the
	// 4-byte literal `null` (rejected below), and a scalar/array would
	// forward a body the peer cannot parse. Require valid JSON AND
	// the object shape; the wire can't deliver invalid JSON (verdict
	// decoding fails first), so json.Valid is defense-in-depth against
	// programmatic Verdict construction. Anything failing the check is
	// treated as a callout error and applies the endpoint's fail
	// posture below.
	if err == nil && v.Action == "mask" {
		if b := bytes.TrimSpace(v.Body); len(b) == 0 || b[0] != '{' || !json.Valid(b) {
			err = errors.New("guardrail mask body is not a JSON object")
		}
	}
	switch {
	case err != nil && guardrail.ShouldFailOpen(ep, err):
		// Operator opted into availability over enforcement: continue as
		// allow, but log loudly — a security control was just bypassed. The
		// error_failopen verdict makes the bypass visible in audit and
		// traces (design contract: error + fail_open=true ⇒ allow with the
		// signal); a plain allow would hide it. ShouldFailOpen is the
		// guardrail package's single decision call so an envelope fault (the
		// caller padded the body past max_body_bytes) can never be resolved
		// as fail-open here while the package says otherwise.
		slog.Warn("guardrail check failed; failing open per endpoint policy",
			"guardrail", dec.Guardrail, "direction", req.Direction, "err", err)
		return guardrailOutcome{attempted: true, verdict: "error_failopen", latencyMS: latencyMS}
	case err != nil:
		// Includes an envelope fault (oversize body) regardless of fail_open:
		// that refusal describes caller traffic, not endpoint health.
		slog.Debug("guardrail check failed; denying per fail-closed policy",
			"guardrail", dec.Guardrail, "direction", req.Direction, "err", err)
		return guardrailOutcome{deny: true, errKind: guardrailErrKind(err), attempted: true, latencyMS: latencyMS}
	case v.Action == "reject":
		// The webhook's reason is deliberately not sent to the client;
		// rejections stay generic (data-hygiene posture).
		slog.Debug("guardrail rejected", "guardrail", dec.Guardrail, "direction", req.Direction, "reason", v.Reason)
		return guardrailOutcome{deny: true, attempted: true, verdict: "reject", latencyMS: latencyMS}
	case v.Action == "mask":
		return guardrailOutcome{newBody: v.Body, attempted: true, verdict: "mask", latencyMS: latencyMS}
	default: // pass
		return guardrailOutcome{attempted: true, verdict: "pass", latencyMS: latencyMS}
	}
}

// errUpstreamTooLarge signals the upstream response body (or its gunzipped
// expansion) exceeded maxRequestBodyBytes. readUpstreamBody returns it so the
// caller maps the condition to the upstream_too_large error kind without
// re-checking lengths inline.
var errUpstreamTooLarge = errors.New("upstream response too large")

// forwardedResponseHeaderNames is the exhaustive set of upstream response
// headers that cross the gateway's origin boundary. Everything else the
// upstream sends is dropped: Set-Cookie (session/cookie injection under the
// gateway origin), Location/Refresh (redirects), Cache-Control/Expires
// (caching of another tenant's response), CSP/X-Frame-Options and an HTML
// Content-Type (active browser content), plus all hop-by-hop headers and any
// header named by Connection. The caller sets Content-Type from the body it
// actually writes, and Content-Length from the bytes it actually sends.
var forwardedResponseHeaderNames = []string{
	sessionHeader,          // rewritten by wrapSessionHeader before copying
	"MCP-Protocol-Version", // negotiated protocol metadata
	"Retry-After",          // rate-limit/retry hint for the client
}

// forwardedResponseHeaders returns a private copy of the protocol metadata in
// src. It is an allowlist: a header not named here never reaches a client, so
// a compromised or malicious upstream cannot acquire the gateway origin or
// inject state into the browser/MCP client. A header named by any Connection
// field line is hop-by-hop even when its name is allowlisted (RFC 7230 §6.1),
// so an upstream cannot make Mcp-Session-Id connection-scoped and still have it
// forwarded.
func forwardedResponseHeaders(src http.Header) http.Header {
	drop := make(map[string]struct{})
	for _, c := range src.Values("Connection") {
		for _, tok := range strings.Split(c, ",") {
			if t := strings.TrimSpace(tok); t != "" {
				drop[strings.ToLower(t)] = struct{}{}
			}
		}
	}
	dst := make(http.Header, len(forwardedResponseHeaderNames))
	for _, name := range forwardedResponseHeaderNames {
		if _, ok := drop[strings.ToLower(name)]; ok {
			continue
		}
		vs := src.Values(name)
		if len(vs) == 0 {
			continue
		}
		cp := make([]string, len(vs))
		copy(cp, vs)
		dst[http.CanonicalHeaderKey(name)] = cp
	}
	return dst
}

// upstreamContentEncoding returns the non-identity codings an upstream declared
// on a response, normalized and comma-joined ("" when the body is clear text).
// Multiple field lines and comma lists are both considered.
func upstreamContentEncoding(h http.Header) string {
	var encodings []string
	for _, v := range h.Values("Content-Encoding") {
		for _, part := range strings.Split(v, ",") {
			enc := strings.ToLower(strings.TrimSpace(part))
			if enc == "" || enc == "identity" {
				continue
			}
			encodings = append(encodings, enc)
		}
	}
	return strings.Join(encodings, ", ")
}

// readUpstreamBody reads the upstream response body, enforcing the same 16 MiB
// cap as inbound requests. If the upstream advertises Content-Encoding: gzip —
// possible even though the client never requests compression (DisableCompression
// means no Accept-Encoding is sent) — it decodes it so the returned body is
// plain JSON that strip_app/redact can inspect. A non-gzip Content-Encoding was
// already refused by the caller before this read. Invalid gzip is treated as
// "not gzip" and passed through rather than failing the whole request on a
// malformed upstream.
func readUpstreamBody(resp *http.Response) (body []byte, err error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRequestBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxRequestBodyBytes {
		return nil, errUpstreamTooLarge
	}
	if upstreamContentEncoding(resp.Header) != "gzip" {
		return raw, nil
	}
	gz, gzErr := gzip.NewReader(bytes.NewReader(raw))
	if gzErr != nil {
		return raw, nil // claims gzip but isn't — forward untouched
	}
	defer gz.Close()
	dec, err := io.ReadAll(io.LimitReader(gz, maxRequestBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(dec)) > maxRequestBodyBytes {
		return nil, errUpstreamTooLarge
	}
	return dec, nil
}

// upstreamAccept builds the Accept value sent upstream from the client's. The
// client's ranges are kept first and unchanged; application/json and
// text/event-stream are appended when the client's ranges do not already admit
// them (*/* admits both, application/* and text/* admit their own type).
// Media ranges compare case-insensitively and parameters such as q are ignored.
func upstreamAccept(client string) string {
	const jsonType, sseType = "application/json", "text/event-stream"
	if strings.TrimSpace(client) == "" {
		return jsonType + ", " + sseType
	}
	var hasJSON, hasSSE bool
	for _, rng := range strings.Split(client, ",") {
		mt, _, _ := strings.Cut(rng, ";")
		switch strings.ToLower(strings.TrimSpace(mt)) {
		case "*/*":
			hasJSON, hasSSE = true, true
		case "application/*", jsonType:
			hasJSON = true
		case "text/*", sseType:
			hasSSE = true
		}
	}
	out := client
	if !hasJSON {
		out += ", " + jsonType
	}
	if !hasSSE {
		out += ", " + sseType
	}
	return out
}

// authInfo is the resolved caller identity after authentication. The zero
// value means "anonymous" (auth disabled); fields are populated only when a
// credential was presented and verified.
type authInfo struct {
	keyID           string
	result          string
	oauthClientID   string
	oauthClientName string
	scopes          string
	identity        *policy.Identity // matchable claim view for when.claims; nil for api-key/anon
	principal       string           // namespaced OAuth principal from the verifier; "" for api-key/anon
}

// auditReject writes the audit line for a request rejected before its JSON-RPC
// envelope was parsed (rate limit, oversize/unreadable body, parse error).
// Method/tool/session are absent — action=reject plus error_kind say why.
// rejectHeaderMismatch writes the -32020 HeaderMismatch error and audits it.
func (h *Handler) rejectHeaderMismatch(w http.ResponseWriter, start time.Time, env *mcp.Envelope, principal string, ai authInfo) {
	writeJSONRPCError(w, 400, `{"jsonrpc":"2.0","error":{"code":-32020,"message":"header_mismatch"}}`)
	h.audit.Write(audit.Entry{
		Principal:       principal,
		Method:          env.Method,
		ToolName:        env.ToolName(),
		AuthKeyID:       ai.keyID,
		AuthResult:      ai.result,
		OAuthClientID:   ai.oauthClientID,
		OAuthClientName: ai.oauthClientName,
		Scopes:          ai.scopes,
		Action:          "reject",
		ErrorKind:       "header_mismatch",
		LatencyMS:       time.Since(start).Milliseconds(),
	})
}

func (h *Handler) auditReject(start time.Time, errKind string) {
	h.audit.Write(audit.Entry{
		Action:    "reject",
		ErrorKind: errKind,
		LatencyMS: time.Since(start).Milliseconds(),
	})
}

// readRequestBody enforces the input rate limit and the 16 MiB body cap, then
// reads the request body. On any pre-parse rejection it writes the JSON-RPC
// error, audits it, and returns handled=true; the caller must return.
func (h *Handler) readRequestBody(w http.ResponseWriter, r *http.Request, start time.Time, runtime *runtimeSnapshot) (body []byte, handled bool) {
	if limiter := runtime.InputLimiter; limiter != nil && !limiter.Allow(h.rateLimitIdentity(r)) {
		writeJSONRPCError(w, http.StatusTooManyRequests, `{"jsonrpc":"2.0","error":{"code":-32003,"message":"rate_limited"}}`)
		h.auditReject(start, "input_rate_limited")
		return nil, true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if errors.As(err, new(*http.MaxBytesError)) {
			writeJSONRPCError(w, http.StatusRequestEntityTooLarge, `{"jsonrpc":"2.0","error":{"code":-32700,"message":"body_too_large"}}`)
			h.auditReject(start, "body_too_large")
			return nil, true
		}
		writeJSONRPCError(w, 400, `{"jsonrpc":"2.0","error":{"code":-32700,"message":"read_body"}}`)
		h.auditReject(start, "read_body")
		return nil, true
	}
	return body, false
}

// authenticate resolves the caller identity. When auth is configured and the
// credential is missing/invalid it writes the 401 (with WWW-Authenticate),
// audits the rejection, and returns handled=true; the caller must return. When
// auth is disabled or the credential verifies, it returns the identity and
// handled=false. Behavior mirrors the prior inline block exactly, including the
// "mcp.auth" sub-span emitted only on failure.
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request, start time.Time, runtime *runtimeSnapshot) (authInfo, bool) {
	verifier := runtime.OAuthVerifier
	store := runtime.AuthStore
	if verifier == nil && store == nil {
		return authInfo{}, false
	}

	var ai authInfo
	raw, present := extractAuthHeader(r, h.authHeader, h.authScheme)
	switch {
	case !present || raw == "":
		ai.result = "missing"
	case verifier != nil && looksLikeJWT(raw):
		id, err := verifier.Verify(r.Context(), raw)
		if err != nil {
			ai.result = oauthErrToResult(err)
		} else {
			ai.result = "ok"
			ai.oauthClientID = id.ClientID
			ai.scopes = strings.Join(id.Scopes, " ")
			ai.identity = &policy.Identity{
				Subject:  id.Subject,
				ClientID: id.ClientID,
				Scopes:   id.Scopes,
				Groups:   id.Groups,
			}
			ai.principal = id.Principal
			// CIMD: when client_id is an https:// URL, spend a small bounded
			// enrichment budget resolving a human-readable client name. Fetch
			// failures and slow endpoints fail open; the shared backend request is
			// independently timeout-bounded and may populate the cache for a later
			// request.
			if fetcher := runtime.CIMDFetcher; fetcher != nil &&
				strings.HasPrefix(ai.oauthClientID, "https://") {
				cimdCtx, cancel := context.WithTimeout(r.Context(), cimdEnrichmentWaitTime)
				md, cimdErr := fetcher.Fetch(cimdCtx, ai.oauthClientID)
				cancel()
				if cimdErr == nil {
					ai.oauthClientName = md.ClientName
				} else {
					slog.Debug("cimd fetch failed", "client_id", ai.oauthClientID, "err", cimdErr)
				}
			}
		}
	case store != nil:
		var err error
		ai.keyID, err = store.VerifyContext(r.Context(), raw)
		if err != nil {
			ai.result = authResultFromErr(err)
		} else {
			ai.result = "ok"
		}
	default:
		ai.result = "invalid"
	}

	if ai.result != "ok" {
		_, span := h.tracer.Start(r.Context(), "mcp.auth")
		span.SetAttributes(attribute.String(telemetry.AttrAuthResult, ai.result))
		span.End()
		status := authFailureHTTPStatus(ai.result)
		errKind := "unauthorized"
		body := `{"jsonrpc":"2.0","error":{"code":-32005,"message":"unauthorized"}}`
		if status == http.StatusTooManyRequests {
			errKind = "auth_busy"
			body = `{"jsonrpc":"2.0","error":{"code":-32003,"message":"rate_limited"}}`
		} else {
			w.Header().Set("WWW-Authenticate", buildWWWAuthenticate(h.metadataURL, ai.result))
		}
		writeJSONRPCError(w, status, body)
		h.audit.Write(audit.Entry{
			Action:     "reject",
			ErrorKind:  errKind,
			AuthResult: ai.result,
			LatencyMS:  time.Since(start).Milliseconds(),
		})
		return ai, true
	}
	return ai, false
}

// setRequestSpanAttrs stamps the per-request attributes on the proxy span,
// including auth identity attributes when authentication succeeded. Session id
// is stamped later, only after the token's MAC verifies (see ServeHTTP).
func setRequestSpanAttrs(span trace.Span, env *mcp.Envelope, principal string, bytesIn int, ai authInfo) {
	span.SetAttributes(
		attribute.String(telemetry.AttrMethod, env.Method),
		attribute.String(telemetry.AttrToolName, env.ToolName()),
		attribute.String(telemetry.AttrPrincipal, principal),
		attribute.String(telemetry.AttrTransport, "http+sse"),
		attribute.Int(telemetry.AttrBytesIn, bytesIn),
	)
	if ai.result == "ok" {
		span.SetAttributes(
			attribute.String(telemetry.AttrAuthKeyID, ai.keyID),
			attribute.String(telemetry.AttrAuthResult, ai.result),
		)
		if ai.oauthClientID != "" {
			span.SetAttributes(attribute.String(telemetry.AttrOAuthClientID, ai.oauthClientID))
		}
		if ai.oauthClientName != "" {
			span.SetAttributes(attribute.String(telemetry.AttrOAuthClientName, ai.oauthClientName))
		}
		if ai.scopes != "" {
			span.SetAttributes(attribute.String(telemetry.AttrAuthScopes, ai.scopes))
		}
	}
}

// learnTaskHandle learns Tasks-extension affinity from an upstream response
// body: a CreateTaskResult (resultType:"task") pins its taskId to the
// upstream that minted it for follow-up tasks/* calls. Audited/spanned even
// when the affinity map is nil (single upstream) — the correlation value of
// mcp.task.handle is independent of routing. Shared by the JSON response
// path and the per-frame SSE path.
//
// affinity is resolved by the caller from the request's live runtime
// (taskAffinityFor), so a map created after construction still learns.
func learnTaskHandle(affinity *taskAffinity, base *audit.Entry, span trace.Span, response *mcp.Response, upstream string) {
	id := response.TaskID
	if id == "" {
		return
	}
	base.TaskHandle = id
	span.SetAttributes(attribute.String(telemetry.AttrTaskHandle, id))
	if affinity != nil && !affinity.Put(base.Principal, id, upstream) {
		// A different upstream tried to claim an unexpired handle it did not
		// mint — routing keeps the original owner; surface the conflict.
		slog.Warn("task affinity pin conflict; keeping original owner",
			"task_id", id, "claiming_upstream", upstream)
		span.SetAttributes(attribute.Bool(telemetry.AttrTaskPinConflict, true))
	}
}

// taskAffinityFor returns the affinity/ownership map for this request
// generation, creating it on first use when the live runtime authenticates
// callers.
//
// Construction-time dependencies only describe the deployment as it was when
// the handler was built; SIGHUP can enable authentication (SwapRuntime /
// SwapAuthStore) on a handler that started anonymously. Ownership checks are
// keyed on the live runtime, so the map must exist by the time they run —
// otherwise a nil map silently skipped every check and an authenticated
// caller could follow (or probe) a handle the gateway never minted to it.
// Anonymous runtimes keep returning nil: there is no principal to bind a
// handle to, and creating the map would only spend memory.
func (h *Handler) taskAffinityFor(rt *runtimeSnapshot) *taskAffinity {
	if a := h.taskAffinity.Load(); a != nil {
		return a
	}
	if !authenticationEnabled(rt) {
		return nil
	}
	h.affinityMu.Lock()
	defer h.affinityMu.Unlock()
	if a := h.taskAffinity.Load(); a != nil {
		return a
	}
	a := newTaskAffinity(h.affinityCapacity, h.affinityTTL, time.Now)
	h.taskAffinity.Store(a)
	return a
}

// routeTaskAffinity resolves Tasks-extension ownership for handle. It returns
// the pinned upstream and its URL when the handle belongs to principal, and
// refused=true when routing must be denied instead of falling through.
//
// With authentication active, ownership is mandatory: a nil map (impossible
// through taskAffinityFor, but defended here), an unbound handle, or a pin
// naming an upstream no longer in the routing table all refuse. Forwarding any
// of those would hand a possibly foreign handle to an upstream that does not
// own it — the exact cross-tenant confusion the map exists to prevent. Without
// authentication the map is a best-effort routing hint and a miss reproduces
// pre-affinity behavior.
func (h *Handler) routeTaskAffinity(rt *runtimeSnapshot, affinity *taskAffinity, principal, handle string) (name, url string, refused bool) {
	authed := authenticationEnabled(rt)
	if affinity == nil {
		return "", "", authed
	}
	pinned, ok := affinity.Get(principal, handle)
	if !ok {
		return "", "", authed
	}
	url = h.upstreams[pinned]
	if url == "" {
		// The minting upstream is no longer configured (reload removed or
		// renamed it). Anonymous deployments keep the historical fallback;
		// authenticated requests fail closed rather than reach another
		// tenant's upstream with this handle.
		return "", "", authed
	}
	return pinned, url, false
}

// routeUpstreamNamed returns the logical upstream name and base URL for the
// given tool name. The name lets callers that learn task-handle affinity
// record which upstream minted a handle.
//
//   - Non-empty tool: first matching route wins (ToolPrefix before ToolName).
//   - Empty tool (initialize, tools/list, resources/*, prompts/*, ping):
//     route to defaultUpstream if configured. Without it, MCP clients
//     cannot complete the initialize handshake — they would see a 404
//     no_route on the very first message they send.
//   - No match and no default: returns "" (caller emits 404 no_route).
func (h *Handler) routeUpstreamNamed(tool string) (string, string) {
	if tool != "" {
		for _, r := range h.routeMatchers {
			if r.matches(tool) {
				return r.upstream, h.upstreams[r.upstream]
			}
		}
	}
	if h.defaultUpstream != "" {
		return h.defaultUpstream, h.upstreams[h.defaultUpstream]
	}
	return "", ""
}

// taskMethodHandle returns params.taskId for the Tasks-extension polling
// methods, "" for everything else. Only these methods use the handle for
// routing — a taskId embedded in an unrelated request's params is ignored.
func taskMethodHandle(env *mcp.Envelope) string {
	switch env.Method {
	case "tasks/get", "tasks/update", "tasks/cancel":
		return mcp.ParamsTaskID(env.Params)
	}
	return ""
}

// isTaskMethod reports whether method is one of the Tasks-extension polling
// methods, which are addressed solely by params.taskId.
func isTaskMethod(method string) bool {
	switch method {
	case "tasks/get", "tasks/update", "tasks/cancel":
		return true
	}
	return false
}

// authenticationEnabled reports whether the request generation verifies
// credentials. It gates the task-handle ownership check: with no authenticated
// principal there is nothing to bind a handle to, so unknown handles retain the
// historical default_upstream fallback.
func authenticationEnabled(rt *runtimeSnapshot) bool {
	return rt.AuthStore != nil || rt.OAuthVerifier != nil
}

type routeMatcher struct {
	upstream string
	name     string
	prefix   string
	glob     string
	regex    *regexp.Regexp
	nameIn   map[string]struct{}
	invalid  bool
}

func compileRouteMatchers(routes []config.Route) []routeMatcher {
	out := make([]routeMatcher, 0, len(routes))
	for _, r := range routes {
		m := routeMatcher{
			upstream: r.Upstream,
			name:     r.Match.ToolName,
			prefix:   r.Match.ToolPrefix,
			glob:     r.Match.ToolGlob,
		}
		if r.Match.ToolRegex != "" {
			if re, err := config.CompileToolRegex(r.Match.ToolRegex); err == nil {
				m.regex = re
			} else {
				m.invalid = true
			}
		}
		if len(r.Match.ToolNameIn) > 0 {
			m.nameIn = make(map[string]struct{}, len(r.Match.ToolNameIn))
			for _, name := range r.Match.ToolNameIn {
				m.nameIn[name] = struct{}{}
			}
		}
		out = append(out, m)
	}
	return out
}

func (m routeMatcher) matches(tool string) bool {
	if m.invalid {
		return false
	}
	if m.name != "" && m.name != tool && m.name != "*" {
		return false
	}
	if m.prefix != "" && !strings.HasPrefix(tool, m.prefix) {
		return false
	}
	if m.glob != "" {
		if !policy.MatchGlob(m.glob, tool) {
			return false
		}
	}
	if m.regex != nil && !m.regex.MatchString(tool) {
		return false
	}
	if m.nameIn != nil {
		if _, ok := m.nameIn[tool]; !ok {
			return false
		}
	}
	return true
}

func isEventStream(contentType string) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return strings.EqualFold(strings.TrimSpace(contentType), "text/event-stream")
	}
	return strings.EqualFold(mediaType, "text/event-stream")
}

func rateLimitIdentity(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown-client"
}

// principalKey returns the effective namespaced principal used as the keying
// primitive for policy rate-limiting and audit (SEP-2567). OAuth principals
// arrive pre-namespaced from the verifier; API keys and the anonymous IP
// fallback are namespaced here. Prefixes are owned by the gateway so caller
// values can never collide across namespaces.
func principalKey(ai authInfo, r *http.Request) string {
	switch {
	case ai.principal != "":
		return ai.principal
	case ai.keyID != "":
		return "key:" + ai.keyID
	default:
		return "ip:" + rateLimitIdentity(r)
	}
}

// rateLimitSubkey is the single extension point for SEP-2567 explicit state
// handles. It returns the principal unchanged today; a future opt-in could fold
// a per-tool handle extracted from env into the key. Handles are not
// protocol-visible, so no extraction ships now.
func rateLimitSubkey(principal string, env *mcp.Envelope) string {
	return principal
}

func upstreamMCPURL(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base + "/mcp"
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/mcp"
	return u.String()
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func effectiveAuthScheme(value string, set bool) string {
	if !set && value == "" {
		return "Bearer"
	}
	return value
}

func extractAuthHeader(r *http.Request, header, scheme string) (string, bool) {
	value := strings.TrimSpace(r.Header.Get(header))
	if value == "" {
		return "", false
	}
	if scheme == "" {
		return value, true
	}
	gotScheme, token, ok := strings.Cut(value, " ")
	if !ok || !strings.EqualFold(gotScheme, scheme) {
		return "", true
	}
	return strings.TrimSpace(token), true
}

func authResultFromErr(err error) string {
	// auth.ErrMissing is filtered by the outer dispatch (empty token → "missing" before this path is reached).
	switch {
	case errors.Is(err, auth.ErrBusy):
		return "busy"
	case errors.Is(err, auth.ErrExpired):
		return "expired"
	default:
		return "invalid"
	}
}

func authFailureHTTPStatus(result string) int {
	if result == "busy" {
		return http.StatusTooManyRequests
	}
	return http.StatusUnauthorized
}

// looksLikeJWT identifies whether a bearer credential is a JWT (3 dot-
// separated segments with a decodable JSON JOSE header) versus an opaque API
// key. Tighter than dot-counting: API keys may contain dots and base64url-ish
// text, but they should not accidentally parse as compact JWS headers.
func looksLikeJWT(s string) bool {
	if len(s) < 100 { // header.payload.signature must be long
		return false
	}
	parts := strings.SplitN(s, ".", 4)
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, c := range p {
			if !(c == '-' || c == '_' ||
				(c >= 'A' && c <= 'Z') ||
				(c >= 'a' && c <= 'z') ||
				(c >= '0' && c <= '9')) {
				return false
			}
		}
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var header struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return false
	}
	return header.Alg != ""
}

func oauthErrToResult(err error) string {
	// oauth.ErrNoToken is filtered by the outer dispatch (empty token → "missing" before this path is reached).
	switch {
	case errors.Is(err, oauth.ErrExpired):
		return "expired"
	case errors.Is(err, oauth.ErrAudience):
		return "bad_audience"
	case errors.Is(err, oauth.ErrIssuer):
		return "bad_issuer"
	case errors.Is(err, oauth.ErrInsufficient):
		return "insufficient_scope"
	case errors.Is(err, oauth.ErrInvalidToken):
		return "invalid"
	default:
		return "invalid"
	}
}

// buildWWWAuthenticate emits an RFC 9728-aware Bearer challenge. When a
// resource_metadata URL is configured, it's appended so MCP clients can
// discover the authorization server without preconfiguration. The error
// hint follows RFC 6750 §3 (`error="..."`) so SDKs can dispatch on it.
// Note: metadataURL is interpolated into the quoted-string without escaping.
// RFC 3986 forbids bare '"' and '\' in URI characters, so the result is safe
// for any well-formed URL. Operators with malformed PublicURL values get a
// malformed header — that's acceptable since malformed URLs would also break
// the discovery flow itself.
// listStub builds a tools/list response with a single virtual mcp_search tool.
// The agent sees one tool name instead of N upstream tools, dramatically
// reducing tool-definition tokens in the prompt. Callers must set span
// attributes before calling (the span is not touched here).
func listStub(id json.RawMessage, dialect mcp.Dialect, ttl time.Duration) *http.Response {
	result := map[string]any{
		"tools": []map[string]any{{
			"name":        "mcp_search",
			"description": "Search available tools by keyword. Returns ranked matches with full definitions. Call this with {query: \"...\"} before tools/call when you don't know the exact tool name.",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"query": map[string]any{"type": "string", "description": "Keyword query"},
					"limit": map[string]any{"type": "integer", "description": "Max results (default 10)", "default": 10},
				},
				"required": []string{"query"},
			},
		}},
	}
	// SEP-2322/SEP-2549: stateless-dialect results carry resultType, and
	// list results carry the REQUIRED CacheableResult fields. cacheScope is
	// private because synthesized lists are policy/principal-shaped. Legacy
	// callers get the v0.6.0 byte shape — no new fields.
	if dialect.Stateless {
		result["resultType"] = "complete"
		result["ttlMs"] = ttl.Milliseconds()
		result["cacheScope"] = "private"
	}
	stub := map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}
	return synthesizedResponse(stub)
}

// Bounds on caller-controlled tool-search arguments. The query is keyword text,
// not a payload: a few hundred bytes is generous and keeps per-request
// tokenization bounded. The result cap keeps an uncapped configuration from
// turning one search into a bulk catalog dump.
const (
	maxToolSearchQueryBytes   = 512
	maxToolSearchResultsLimit = 100
	defaultToolSearchResults  = 10
)

type toolSearchArgs struct {
	query string
	limit int
}

// parseToolSearchArguments strictly decodes tools/call params for the
// synthesized mcp_search tool. The previous best-effort decode ignored errors,
// so malformed arguments collapsed to the zero value — an empty query — and
// Search then returned the ENTIRE catalog. A malformed or ambiguous request
// must fail closed instead of becoming the most revealing one:
//
//   - params.arguments must be a JSON object;
//   - duplicate/aliased query or limit keys are rejected (a duplicate could be
//     read one way by policy and another here);
//   - query is required, non-blank and bounded;
//   - limit, when supplied, must be an integer (json decoding enforces it).
func parseToolSearchArguments(params json.RawMessage) (toolSearchArgs, error) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(params) == 0 || json.Unmarshal(params, &p) != nil {
		return toolSearchArgs{}, errors.New("tools/call params must be an object")
	}
	if p.Name != "mcp_search" {
		return toolSearchArgs{}, errors.New("not a tool-search call")
	}
	raw := bytes.TrimSpace(p.Arguments)
	if len(raw) == 0 || raw[0] != '{' {
		return toolSearchArgs{}, errors.New("arguments must be a JSON object")
	}
	if err := mcp.CheckUniqueKeys(raw, "query", "limit"); err != nil {
		return toolSearchArgs{}, err
	}
	var a struct {
		Query *string `json:"query"`
		Limit *int    `json:"limit"`
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return toolSearchArgs{}, err
	}
	if a.Query == nil {
		return toolSearchArgs{}, errors.New("query is required")
	}
	query := strings.TrimSpace(*a.Query)
	if query == "" {
		return toolSearchArgs{}, errors.New("query must be non-empty")
	}
	if len(query) > maxToolSearchQueryBytes {
		return toolSearchArgs{}, errors.New("query too long")
	}
	limit := defaultToolSearchResults
	if a.Limit != nil && *a.Limit > 0 {
		limit = *a.Limit
	}
	return toolSearchArgs{query: query, limit: limit}, nil
}

// discoverableTools drops catalog entries the caller is not authorized to call.
// Synthesized search reads one shared index, so without this the description
// and schema of a denied tool would leak through the catalog even though the
// call itself is refused. Only a deny decision is treated as a discovery
// boundary.
//
// Classification is effect-free on purpose (policy.ClassifyVisibility): asking
// policy whether a tool may be discovered must not consume a rate-limit token
// or reach a guardrail webhook. Metering and guardrails are call-time controls
// — a search neither spends the caller's real tool budget nor needs a body for
// a verdict — and the previous implementation's Evaluate call spent a token
// from a per-search bucket for every hit even though its outcome was ignored.
func discoverableTools(eng *policy.Engine, identity *policy.Identity, hits []toolindex.Tool) []toolindex.Tool {
	if eng == nil || len(hits) == 0 {
		return hits
	}
	out := hits[:0]
	for _, hit := range hits {
		if eng.ClassifyVisibility(discoveryEnvelope(hit.Name), "client_to_server", identity).Denied {
			continue
		}
		out = append(out, hit)
	}
	return out
}

// discoveryEnvelope builds the minimal tools/call request used to ask policy
// whether a catalog entry is callable. Matchers are tool/method/claims-scoped,
// so empty arguments do not change the outcome.
func discoveryEnvelope(name string) *mcp.Envelope {
	params, _ := json.Marshal(map[string]any{
		"name":      name,
		"arguments": map[string]any{},
	})
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  json.RawMessage(params),
	})
	return &mcp.Envelope{JSONRPC: "2.0", Method: "tools/call", Params: params, RawBody: body}
}

// jsonRPCErrorBody builds a JSON-RPC error envelope carrying the request's id
// so the client can correlate (and complete) the pending call, rather than
// leaving it stranded on an id-less error.
func jsonRPCErrorBody(id json.RawMessage, code int, message string) string {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	body, _ := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		JSONRPC: "2.0",
		ID:      id,
		Error: struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}{Code: code, Message: message},
	})
	return string(body)
}

// searchResponse executes a search against the index and builds the result as a
// JSON-RPC tools/call response with content[0].text containing the JSON
// representation of the matched tools. A parse error is returned to the caller
// so the request is refused rather than answered with a catalog dump.
func searchResponse(env *mcp.Envelope, idx *toolindex.Index, maxResults int, span trace.Span, dialect mcp.Dialect,
	eng *policy.Engine, identity *policy.Identity) (*http.Response, error) {
	args, err := parseToolSearchArguments(env.Params)
	if err != nil {
		return nil, err
	}
	limit := args.limit
	if maxResults > 0 && limit > maxResults {
		limit = maxResults
	}
	if maxResults <= 0 && limit > maxToolSearchResultsLimit {
		limit = maxToolSearchResultsLimit
	}

	hits := idx.Search(args.query, limit)
	visible := discoverableTools(eng, identity, hits)
	if filtered := len(hits) - len(visible); filtered > 0 {
		span.SetAttributes(attribute.Int("mcp.tool_search.filtered", filtered))
	}

	// Encode as tools/call result. Per MCP spec, content is an array of typed
	// blocks; we return one text block whose text is a JSON array of tool objects.
	tools := make([]map[string]any, len(visible))
	for i, h := range visible {
		tools[i] = map[string]any{"name": h.Name, "description": h.Description}
		if len(h.InputSchema) > 0 {
			tools[i]["inputSchema"] = json.RawMessage(h.InputSchema)
		}
	}
	inner, _ := json.Marshal(tools)
	result := map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(inner)}},
	}
	if dialect.Stateless {
		result["resultType"] = "complete"
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      env.ID,
		"result":  result,
	}
	span.SetAttributes(
		attribute.String(telemetry.AttrSynthesized, "tools_call_search"),
		attribute.Int(telemetry.AttrToolSearchHits, len(visible)),
	)
	return synthesizedResponse(resp), nil
}

// synthesizedResponse feeds gateway-generated JSON through the same bounded
// response reader, policy evaluation, and audit handling as upstream results.
func synthesizedResponse(envelope map[string]any) *http.Response {
	body, _ := json.Marshal(envelope) // constructed from JSON-compatible values
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(append(body, '\n'))),
	}
}

func buildWWWAuthenticate(metadataURL, authResult string) string {
	var b strings.Builder
	b.WriteString(`Bearer realm="mcpgw"`)
	if metadataURL != "" {
		b.WriteString(`, resource_metadata="`)
		b.WriteString(metadataURL)
		b.WriteString(`"`)
	}
	// RFC 6750 §3.1 collapses signature/issuer/audience/expiry failures into
	// invalid_token; only insufficient_scope gets its own code.
	switch authResult {
	case "expired", "invalid", "bad_audience", "bad_issuer":
		b.WriteString(`, error="invalid_token"`)
	case "insufficient_scope":
		b.WriteString(`, error="insufficient_scope"`)
	}
	return b.String()
}
