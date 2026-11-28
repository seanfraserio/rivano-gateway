package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// assertGuardrailOutcome pins the Task 8 guardrail marker on the request's
// single audit line and on the recorded span: guardrail_name and
// guardrail_verdict on the audit line (latency only asserted non-negative —
// loopback webhooks routinely complete in sub-millisecond time, which
// truncates to 0 and omitempty drops from the JSON), and the matching
// mcp.guardrail.* attributes on the span. An empty wantName pins the
// no-callout case (nil registry defensive deny): no guardrail fields or span
// attributes at all. wantSpanErr pins mcp.error.kind on the span for
// fail-closed callout failures, distinguishing them from verdict denies in
// traces; verdict denies carry mcp.guardrail.verdict instead.
func assertGuardrailOutcome(t *testing.T, line audit.Entry, rec *tracetest.SpanRecorder, wantName, wantVerdict, wantSpanErr string) {
	t.Helper()
	if line.GuardrailName != wantName || line.GuardrailVerdict != wantVerdict {
		t.Errorf("audit guardrail=(name %q, verdict %q), want (%q, %q)",
			line.GuardrailName, line.GuardrailVerdict, wantName, wantVerdict)
	}
	if line.GuardrailLatency < 0 {
		t.Errorf("audit guardrail_latency_ms=%d, want >= 0", line.GuardrailLatency)
	}
	ended := rec.Ended()
	if len(ended) != 1 {
		t.Fatalf("recorded spans=%d, want 1", len(ended))
	}
	attrs := map[string]attribute.Value{}
	for _, kv := range ended[0].Attributes() {
		attrs[string(kv.Key)] = kv.Value
	}
	if wantName == "" {
		if v, ok := attrs[telemetry.AttrGuardrailName]; ok {
			t.Errorf("span %s=%q without a callout, want absent", telemetry.AttrGuardrailName, v.AsString())
		}
		return
	}
	if got := attrs[telemetry.AttrGuardrailName].AsString(); got != wantName {
		t.Errorf("span %s=%q, want %q", telemetry.AttrGuardrailName, got, wantName)
	}
	if wantVerdict == "" {
		if v, ok := attrs[telemetry.AttrGuardrailVerdict]; ok {
			t.Errorf("span %s=%q, want absent (fail-closed error keeps the verdict vocabulary clean)",
				telemetry.AttrGuardrailVerdict, v.AsString())
		}
	} else if got := attrs[telemetry.AttrGuardrailVerdict].AsString(); got != wantVerdict {
		t.Errorf("span %s=%q, want %q", telemetry.AttrGuardrailVerdict, got, wantVerdict)
	}
	if v, ok := attrs[telemetry.AttrGuardrailLatency]; !ok || v.AsInt64() < 0 {
		t.Errorf("span %s missing or negative (ok=%v)", telemetry.AttrGuardrailLatency, ok)
	}
	if wantSpanErr == "" {
		if v, ok := attrs[telemetry.AttrErrorKind]; ok {
			t.Errorf("span %s=%q, want absent (a verdict is not an error)", telemetry.AttrErrorKind, v.AsString())
		}
	} else if got := attrs[telemetry.AttrErrorKind].AsString(); got != wantSpanErr {
		t.Errorf("span %s=%q, want %q", telemetry.AttrErrorKind, got, wantSpanErr)
	}
}

// recordingTracer returns a tracer whose spans a test can inspect, plus the
// recorder. Guardrail rigs use it to pin the mcp.guardrail.* span attributes.
func recordingTracer(t *testing.T) (trace.Tracer, *tracetest.SpanRecorder) {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	t.Cleanup(func() { _ = tp.Shutdown(t.Context()) })
	return tp.Tracer("test"), rec
}

// canonicalWithoutTraceMeta normalizes a JSON-RPC body for comparison: the
// gateway injects its span context as params._meta.traceparent toward the
// upstream whenever the request span is recording (SEP-414), which a
// recording-tracer rig always triggers. Stripping _meta and re-marshaling
// (maps marshal with sorted keys) lets guardrail tests compare the content a
// verdict produced without pinning a random trace id.
func canonicalWithoutTraceMeta(t *testing.T, body []byte) string {
	t.Helper()
	var env map[string]any
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("body unparseable: %v\n%s", err, body)
	}
	if params, ok := env["params"].(map[string]any); ok {
		delete(params, "_meta")
	}
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("body re-marshal: %v", err)
	}
	return string(out)
}

// guardrailTestEndpoint starts a webhook server that counts Check calls and
// always answers pass.
func guardrailTestEndpoint(t *testing.T, hits *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"action":"pass"}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func guardrailRegistryFor(t *testing.T, url string) *guardrail.Registry {
	t.Helper()
	reg, err := guardrail.NewRegistry([]config.GuardrailEndpoint{{Name: "g", URL: url, Timeout: 2 * time.Second}})
	if err != nil {
		t.Fatalf("guardrail.NewRegistry: %v", err)
	}
	return reg
}

// TestSwapGuardrails_LiveRegistry proves the swap semantics Task 5 adds:
// NewHandler stores Deps.Guardrails as the handler's live registry (startup
// wiring), and SwapGuardrails atomically replaces it (SIGHUP wiring). It is
// observable here — pre-Task-6 — by which webhook endpoint a Check through
// the handler's registry reaches. The staging sequence that feeds
// SwapGuardrails on reload is covered in cmd/mcpgw
// (TestReloadSwapsGuardrails); the request path that will call Load().Check
// lands in Task 6.
func TestSwapGuardrails_LiveRegistry(t *testing.T) {
	var hitsA, hitsB atomic.Int64
	srvA := guardrailTestEndpoint(t, &hitsA)
	srvB := guardrailTestEndpoint(t, &hitsB)
	regA := guardrailRegistryFor(t, srvA.URL)
	regB := guardrailRegistryFor(t, srvB.URL)

	h := NewHandler(Deps{Guardrails: regA})
	if got := h.runtime.Load().Guardrails; got != regA {
		t.Fatalf("live registry = %p, want startup registry %p", got, regA)
	}
	req := guardrail.Request{Direction: "client_to_server", Method: "tools/call", ToolName: "x"}
	if _, _, err := h.runtime.Load().Guardrails.Check(t.Context(), "g", req); err != nil {
		t.Fatalf("Check via startup registry: %v", err)
	}
	if a, b := hitsA.Load(), hitsB.Load(); a != 1 || b != 0 {
		t.Fatalf("hits=(%d,%d), want (1,0) — startup registry must reach endpoint A", a, b)
	}

	h.SwapGuardrails(regB)
	if got := h.runtime.Load().Guardrails; got != regB {
		t.Fatalf("post-swap registry = %p, want %p", got, regB)
	}
	if _, _, err := h.runtime.Load().Guardrails.Check(t.Context(), "g", req); err != nil {
		t.Fatalf("Check via swapped registry: %v", err)
	}
	if a, b := hitsA.Load(), hitsB.Load(); a != 1 || b != 1 {
		t.Fatalf("hits=(%d,%d), want (1,1) — swap did not move the live registry to endpoint B", a, b)
	}
}

// TestSwapGuardrails_Concurrent hammers SwapGuardrails against concurrent
// Load+Check pairs so -race proves the atomic-pointer contract: a Load always
// yields one whole registry (never a torn pointer), and in-flight Checks
// complete with the registry they loaded.
func TestSwapGuardrails_Concurrent(t *testing.T) {
	var hitsA, hitsB atomic.Int64
	srvA := guardrailTestEndpoint(t, &hitsA)
	srvB := guardrailTestEndpoint(t, &hitsB)
	regA := guardrailRegistryFor(t, srvA.URL)
	regB := guardrailRegistryFor(t, srvB.URL)

	h := NewHandler(Deps{Guardrails: regA})
	req := guardrail.Request{Direction: "client_to_server", Method: "tools/call", ToolName: "x"}
	ctx := t.Context()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				reg := h.runtime.Load().Guardrails
				if reg == nil {
					t.Error("Load returned nil registry")
					return
				}
				if _, _, err := reg.Check(ctx, "g", req); err != nil {
					t.Errorf("Check: %v", err)
					return
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 50; j++ {
			if j%2 == 0 {
				h.SwapGuardrails(regB)
			} else {
				h.SwapGuardrails(regA)
			}
		}
	}()
	wg.Wait()
	if total := hitsA.Load() + hitsB.Load(); total != 8*25 {
		t.Fatalf("endpoint hits=%d, want %d (every Check must reach a real endpoint)", total, 8*25)
	}
}

// TestProxy_GuardrailVerdicts covers the client_to_server guardrail callout
// (Task 6): a policy rule with action "guardrail" makes the proxy POST the
// envelope to the named webhook and map its verdict — pass forwards the
// request verbatim, mask forwards the mutated body (audited as redact),
// reject denies with the generic -32001 envelope — and any callout failure
// applies the endpoint's fail posture (default fail-closed: deny with
// error_kind guardrail_unreachable). Each subtest pins observable behavior on
// both sides of the gateway: what the upstream received (or that it was never
// hit) and the single audit line.
func TestProxy_GuardrailVerdicts(t *testing.T) {
	const (
		reqBody       = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/etc/passwd"}}}`
		policyDenied  = `{"jsonrpc":"2.0","error":{"code":-32001,"message":"policy_denied"}}`
		guardrailRule = "g-rule"
	)

	// rig is one proxy wired with a single client_to_server guardrail rule in
	// front of a recording upstream.
	type rig struct {
		handler      *Handler
		logger       *audit.Logger
		auditPath    string
		spans        *tracetest.SpanRecorder
		upstreamHits *atomic.Int64
		upstreamBody *atomic.Value // []byte the upstream received
	}
	// newRig builds the rig. installRegistry=false leaves Deps.Guardrails nil
	// (webhook unused) to exercise the nil-registry defensive deny.
	newRig := func(t *testing.T, webhook http.HandlerFunc, ep config.GuardrailEndpoint, ruleGuardrail string, installRegistry bool) rig {
		t.Helper()
		hits := &atomic.Int64{}
		gotBody := &atomic.Value{}
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			b, _ := io.ReadAll(r.Body)
			gotBody.Store(b)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		}))
		t.Cleanup(upstream.Close)

		eng, err := policy.NewEngine([]config.Rule{{
			ID: guardrailRule, Action: "guardrail", Guardrail: ruleGuardrail,
			When: config.Match{ToolPrefix: "fs_", Direction: "client_to_server"},
		}})
		if err != nil {
			t.Fatalf("policy.NewEngine: %v", err)
		}
		auditPath := filepath.Join(t.TempDir(), "a.jsonl")
		logger, err := audit.NewLogger(auditPath, 1, false)
		if err != nil {
			t.Fatalf("audit.NewLogger: %v", err)
		}
		t.Cleanup(func() { _ = logger.Close() })

		tracer, spans := recordingTracer(t)
		d := Deps{
			Engine: eng, Audit: logger, Tracer: tracer,
			Upstreams: map[string]string{"fs": upstream.URL},
			Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		}
		if installRegistry {
			wh := httptest.NewServer(webhook)
			t.Cleanup(wh.Close)
			ep.URL = wh.URL
			reg, err := guardrail.NewRegistry([]config.GuardrailEndpoint{ep})
			if err != nil {
				t.Fatalf("guardrail.NewRegistry: %v", err)
			}
			d.Guardrails = reg
		}
		return rig{NewHandler(d), logger, auditPath, spans, hits, gotBody}
	}

	call := func(t *testing.T, r rig) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		r.handler.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(reqBody)))
		return rec
	}

	// auditLine returns the single audit line the request must have produced.
	auditLine := func(t *testing.T, r rig) audit.Entry {
		t.Helper()
		r.logger.Sync()
		lines := readAuditLines(t, r.auditPath)
		if len(lines) != 1 {
			t.Fatalf("audit lines=%d, want 1", len(lines))
		}
		return lines[0]
	}

	// assertDenied pins a fail-closed outcome: exact generic 403 envelope (the
	// webhook's reason never reaches the client), upstream untouched, and one
	// deny audit line with the expected error_kind. Returns the audit line so
	// the subtest can pin the guardrail marker fields on it.
	assertDenied := func(t *testing.T, r rig, rec *httptest.ResponseRecorder, wantErrKind string) audit.Entry {
		t.Helper()
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d, want 403; body=%s", rec.Code, rec.Body)
		}
		if rec.Body.String() != policyDenied {
			t.Errorf("body=%s, want exact %s (rejections stay generic)", rec.Body, policyDenied)
		}
		if n := r.upstreamHits.Load(); n != 0 {
			t.Errorf("upstream hits=%d, want 0 — denied request must not reach upstream", n)
		}
		line := auditLine(t, r)
		if line.Action != "deny" || line.RuleID != guardrailRule || line.ErrorKind != wantErrKind {
			t.Errorf("audit=(action %q, rule_id %q, error_kind %q), want (deny, %q, %q)",
				line.Action, line.RuleID, line.ErrorKind, guardrailRule, wantErrKind)
		}
		return line
	}

	// assertForwarded pins an allow outcome: upstream received exactly
	// wantBody (verbatim original, or the mask body) and one audit line with
	// the expected action ("allow" or "redact"). Returns the audit line so
	// the subtest can pin the guardrail marker fields on it.
	assertForwarded := func(t *testing.T, r rig, rec *httptest.ResponseRecorder, wantBody, wantAction string) audit.Entry {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d, want 200; body=%s", rec.Code, rec.Body)
		}
		if n := r.upstreamHits.Load(); n != 1 {
			t.Fatalf("upstream hits=%d, want 1", n)
		}
		if b := r.upstreamBody.Load().([]byte); canonicalWithoutTraceMeta(t, b) != canonicalWithoutTraceMeta(t, []byte(wantBody)) {
			t.Errorf("upstream body=%s, want %s (compared without the injected _meta.traceparent)", b, wantBody)
		}
		line := auditLine(t, r)
		if line.Action != wantAction || line.RuleID != guardrailRule || line.ErrorKind != "" {
			t.Errorf("audit=(action %q, rule_id %q, error_kind %q), want (%q, %q, \"\")",
				line.Action, line.RuleID, line.ErrorKind, wantAction, guardrailRule)
		}
		return line
	}

	passWebhook := func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"action":"pass"}`)
	}
	// slowWebhook outlives the 50ms endpoint timeout configured below, so
	// Check always fails with a deadline error; t.Cleanup absorbs the wait.
	slowWebhook := func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		fmt.Fprint(w, `{"action":"pass"}`)
	}

	t.Run("pass forwards request verbatim", func(t *testing.T) {
		r := newRig(t, passWebhook, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second}, "g", true)
		rec := call(t, r)
		line := assertForwarded(t, r, rec, reqBody, "allow")
		assertGuardrailOutcome(t, line, r.spans, "g", "pass", "")
	})

	t.Run("mask forwards mutated body", func(t *testing.T) {
		masked := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"[MASKED]"}}}`
		wh := func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"action":"mask","body":%s}`, masked)
		}
		r := newRig(t, wh, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second}, "g", true)
		rec := call(t, r)
		line := assertForwarded(t, r, rec, masked, "redact")
		assertGuardrailOutcome(t, line, r.spans, "g", "mask", "")
	})

	t.Run("reject denies with generic envelope", func(t *testing.T) {
		wh := func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"action":"reject","reason":"pii detected"}`)
		}
		r := newRig(t, wh, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second}, "g", true)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "")
		assertGuardrailOutcome(t, line, r.spans, "g", "reject", "")
	})

	t.Run("timeout fail_open=false denies", func(t *testing.T) {
		r := newRig(t, slowWebhook, config.GuardrailEndpoint{Name: "g", Timeout: 50 * time.Millisecond}, "g", true)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_unreachable")
		// Fail-closed callout failure: error_kind carries the signal; the
		// verdict field stays empty so the audited vocabulary remains exactly
		// pass|mask|reject|error_failopen. The span additionally pins
		// mcp.error.kind so the deny is distinguishable from a verdict deny.
		assertGuardrailOutcome(t, line, r.spans, "g", "", "guardrail_unreachable")
	})

	t.Run("timeout fail_open=true forwards", func(t *testing.T) {
		open := true
		r := newRig(t, slowWebhook, config.GuardrailEndpoint{Name: "g", Timeout: 50 * time.Millisecond, FailOpen: &open}, "g", true)
		rec := call(t, r)
		line := assertForwarded(t, r, rec, reqBody, "allow")
		// Task 8 closes the fail-open audit marker: the fall-through is no
		// longer an anonymous allow — guardrail_verdict=error_failopen
		// surfaces that a security control was bypassed (error_kind stays
		// empty; the verdict is the signal).
		assertGuardrailOutcome(t, line, r.spans, "g", "error_failopen", "")
	})

	// An envelope over max_body_bytes is refused before the callout: the body
	// never leaves the gateway, and the deny carries its own error_kind because
	// the operator's remedy (raise the cap / narrow the matcher) differs from a
	// broken endpoint's.
	t.Run("body over max_body_bytes denies without shipping the body", func(t *testing.T) {
		var whHits atomic.Int64
		counting := func(w http.ResponseWriter, _ *http.Request) {
			whHits.Add(1)
			fmt.Fprint(w, `{"action":"pass"}`)
		}
		tiny := int64(10) // reqBody is ~115 bytes
		r := newRig(t, counting, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second, MaxBodyBytes: &tiny}, "g", true)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_body_too_large")
		assertGuardrailOutcome(t, line, r.spans, "g", "", "guardrail_body_too_large")
		if n := whHits.Load(); n != 0 {
			t.Errorf("webhook hits=%d, want 0 — an oversize envelope must not ship off-box", n)
		}
	})

	// The cap is a property of the caller's traffic, not endpoint health:
	// fail_open (an availability posture for an outage) must NOT turn an
	// oversized envelope into an uninspected pass.
	t.Run("body over max_body_bytes denies despite fail_open", func(t *testing.T) {
		var whHits atomic.Int64
		counting := func(w http.ResponseWriter, _ *http.Request) {
			whHits.Add(1)
			fmt.Fprint(w, `{"action":"pass"}`)
		}
		tiny, open := int64(10), true
		r := newRig(t, counting, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second, MaxBodyBytes: &tiny, FailOpen: &open}, "g", true)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_body_too_large")
		assertGuardrailOutcome(t, line, r.spans, "g", "", "guardrail_body_too_large")
		if n := whHits.Load(); n != 0 {
			t.Errorf("webhook hits=%d, want 0", n)
		}
	})

	t.Run("unknown endpoint name denies defensively", func(t *testing.T) {
		// Rule references "ghost" but only "g" is registered. Config validation
		// makes this unreachable in production; Check's error plus the zero
		// endpoint's fail-closed posture must still deny.
		r := newRig(t, passWebhook, config.GuardrailEndpoint{Name: "g", Timeout: time.Second}, "ghost", true)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_unreachable")
		assertGuardrailOutcome(t, line, r.spans, "ghost", "", "guardrail_unreachable")
	})

	t.Run("nil registry denies defensively", func(t *testing.T) {
		// A guardrail decision with no registry is impossible via validated
		// config; the request path must fail closed, not panic or allow. No
		// callout happens, so no guardrail fields land on the audit line.
		r := newRig(t, nil, config.GuardrailEndpoint{}, "g", false)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_unreachable")
		assertGuardrailOutcome(t, line, r.spans, "", "", "")
	})

	t.Run("mask null body fail-closed denies", func(t *testing.T) {
		// "body": null decodes to the 4-byte literal `null`, which passes
		// Registry.Check's non-empty check; the proxy must refuse to
		// substitute a non-object for the envelope and apply the fail posture.
		wh := func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"action":"mask","body":null}`)
		}
		r := newRig(t, wh, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second}, "g", true)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_unreachable")
		assertGuardrailOutcome(t, line, r.spans, "g", "", "guardrail_unreachable")
	})

	t.Run("mask null body fail-open forwards original", func(t *testing.T) {
		open := true
		wh := func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"action":"mask","body":null}`)
		}
		r := newRig(t, wh, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second, FailOpen: &open}, "g", true)
		rec := call(t, r)
		line := assertForwarded(t, r, rec, reqBody, "allow")
		assertGuardrailOutcome(t, line, r.spans, "g", "error_failopen", "")
	})

	t.Run("mask invalid JSON body fail-closed denies", func(t *testing.T) {
		// A mask body of `{garbage` is not valid JSON, let alone a JSON
		// object. The wire cannot actually deliver it inside Verdict.Body —
		// verdict decoding in Registry.Check fails first — so this pins the
		// fail-closed outcome through the decode-error funnel; the proxy's
		// own json.Valid re-check is defense-in-depth on top.
		wh := func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"action":"mask","body":{garbage}}`)
		}
		r := newRig(t, wh, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second}, "g", true)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_unreachable")
		assertGuardrailOutcome(t, line, r.spans, "g", "", "guardrail_unreachable")
	})

	t.Run("malformed verdict fail-closed denies", func(t *testing.T) {
		// HTTP 200 with a non-JSON verdict body is a callout error like any
		// other (non-200, timeout, unknown action); the endpoint's fail
		// posture applies — default fail-closed.
		wh := func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `not json`)
		}
		r := newRig(t, wh, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second}, "g", true)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_unreachable")
		assertGuardrailOutcome(t, line, r.spans, "g", "", "guardrail_unreachable")
	})
}

// TestProxy_GuardrailResponseVerdicts covers the server_to_client guardrail
// callout (Task 7) on the buffered JSON response path. A rule with
// direction server_to_client does not match the inbound evaluation, so the
// request always reaches the upstream; the buffered upstream response body
// is then POSTed to the webhook and the verdict maps to the client-visible
// response: pass forwards the upstream body verbatim, mask replaces the body
// sent to the client (audited as redact), reject terminates exactly like the
// branch's policy deny (generic -32001 envelope, error_kind policy_denied),
// and callout failures apply the endpoint's fail posture (default
// fail-closed: error_kind guardrail_unreachable). SSE frames are out of
// scope (v1 deferral) — nothing here touches the streaming path.
func TestProxy_GuardrailResponseVerdicts(t *testing.T) {
	const (
		reqBody       = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/etc/passwd"}}}`
		upstreamBody  = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"SSN 123-45-6789"}]}}`
		policyDenied  = `{"jsonrpc":"2.0","error":{"code":-32001,"message":"policy_denied"}}`
		guardrailRule = "g-rule"
	)

	// rig is one proxy wired with a single server_to_client guardrail rule in
	// front of an upstream that always answers upstreamBody.
	type rig struct {
		handler      *Handler
		logger       *audit.Logger
		auditPath    string
		spans        *tracetest.SpanRecorder
		upstreamHits *atomic.Int64
		webhookReq   *atomic.Value // guardrail.Request the webhook received
	}
	// newRig builds the rig. installRegistry=false leaves Deps.Guardrails nil
	// (webhook unused) to exercise the nil-registry defensive deny.
	newRig := func(t *testing.T, webhook http.HandlerFunc, ep config.GuardrailEndpoint, installRegistry bool) rig {
		t.Helper()
		hits := &atomic.Int64{}
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(upstreamBody))
		}))
		t.Cleanup(upstream.Close)

		eng, err := policy.NewEngine([]config.Rule{{
			ID: guardrailRule, Action: "guardrail", Guardrail: "g",
			When: config.Match{ToolPrefix: "fs_", Direction: "server_to_client"},
		}})
		if err != nil {
			t.Fatalf("policy.NewEngine: %v", err)
		}
		auditPath := filepath.Join(t.TempDir(), "a.jsonl")
		logger, err := audit.NewLogger(auditPath, 1, false)
		if err != nil {
			t.Fatalf("audit.NewLogger: %v", err)
		}
		t.Cleanup(func() { _ = logger.Close() })

		tracer, spans := recordingTracer(t)
		d := Deps{
			Engine: eng, Audit: logger, Tracer: tracer,
			Upstreams: map[string]string{"fs": upstream.URL},
			Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		}
		gotReq := &atomic.Value{}
		if installRegistry {
			wh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				var req guardrail.Request
				if err := json.Unmarshal(b, &req); err == nil {
					gotReq.Store(req)
				}
				webhook(w, r)
			}))
			t.Cleanup(wh.Close)
			ep.URL = wh.URL
			reg, err := guardrail.NewRegistry([]config.GuardrailEndpoint{ep})
			if err != nil {
				t.Fatalf("guardrail.NewRegistry: %v", err)
			}
			d.Guardrails = reg
		}
		return rig{NewHandler(d), logger, auditPath, spans, hits, gotReq}
	}

	call := func(t *testing.T, r rig) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		r.handler.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(reqBody)))
		return rec
	}

	// auditLine returns the single audit line the request must have produced.
	auditLine := func(t *testing.T, r rig) audit.Entry {
		t.Helper()
		r.logger.Sync()
		lines := readAuditLines(t, r.auditPath)
		if len(lines) != 1 {
			t.Fatalf("audit lines=%d, want 1", len(lines))
		}
		return lines[0]
	}

	// assertDenied pins a fail-closed or reject outcome on the response path:
	// exact generic 403 envelope (the webhook's reason never reaches the
	// client), the upstream WAS hit (a response-direction rule can only fire
	// after the upstream answered), and one deny audit line with the
	// guardrail rule id and expected error_kind. Returns the audit line so
	// the subtest can pin the guardrail marker fields on it.
	assertDenied := func(t *testing.T, r rig, rec *httptest.ResponseRecorder, wantErrKind string) audit.Entry {
		t.Helper()
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d, want 403; body=%s", rec.Code, rec.Body)
		}
		if rec.Body.String() != policyDenied {
			t.Errorf("body=%s, want exact %s (rejections stay generic)", rec.Body, policyDenied)
		}
		if n := r.upstreamHits.Load(); n != 1 {
			t.Errorf("upstream hits=%d, want 1 — response-path guardrail denies after the upstream call", n)
		}
		line := auditLine(t, r)
		if line.Action != "deny" || line.RuleID != guardrailRule || line.ErrorKind != wantErrKind {
			t.Errorf("audit=(action %q, rule_id %q, error_kind %q), want (deny, %q, %q)",
				line.Action, line.RuleID, line.ErrorKind, guardrailRule, wantErrKind)
		}
		return line
	}

	// assertClientBody pins a pass-through outcome: status 200 with exactly
	// wantBody delivered to the client (verbatim upstream body, or the mask
	// body), one upstream hit, and one audit line with the expected action
	// and rule (pass/fail-open keep the inbound default-allow entry: action
	// "allow", no rule id; mask is audited as redact with the guardrail rule
	// id, matching response-direction redact). Returns the audit line so the
	// subtest can pin the guardrail marker fields on it.
	assertClientBody := func(t *testing.T, r rig, rec *httptest.ResponseRecorder, wantBody, wantAction, wantRuleID string) audit.Entry {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d, want 200; body=%s", rec.Code, rec.Body)
		}
		if rec.Body.String() != wantBody {
			t.Errorf("client body=%s, want %s", rec.Body, wantBody)
		}
		if n := r.upstreamHits.Load(); n != 1 {
			t.Fatalf("upstream hits=%d, want 1", n)
		}
		line := auditLine(t, r)
		if line.Action != wantAction || line.RuleID != wantRuleID || line.ErrorKind != "" {
			t.Errorf("audit=(action %q, rule_id %q, error_kind %q), want (%q, %q, \"\")",
				line.Action, line.RuleID, line.ErrorKind, wantAction, wantRuleID)
		}
		return line
	}

	passWebhook := func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"action":"pass"}`)
	}
	// slowWebhook outlives the 50ms endpoint timeout configured below, so
	// Check always fails with a deadline error; t.Cleanup absorbs the wait.
	slowWebhook := func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		fmt.Fprint(w, `{"action":"pass"}`)
	}

	t.Run("pass forwards upstream body verbatim", func(t *testing.T) {
		r := newRig(t, passWebhook, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second}, true)
		rec := call(t, r)
		line := assertClientBody(t, r, rec, upstreamBody, "allow", "")
		assertGuardrailOutcome(t, line, r.spans, "g", "pass", "")

		// The webhook must have seen the response-direction context carrying
		// the buffered upstream response body (not the request body).
		got, ok := r.webhookReq.Load().(guardrail.Request)
		if !ok {
			t.Fatal("webhook was never called")
		}
		if got.Direction != "server_to_client" || got.Method != "tools/call" || got.ToolName != "fs_read" {
			t.Errorf("webhook request=(direction %q, method %q, tool %q), want (server_to_client, tools/call, fs_read)",
				got.Direction, got.Method, got.ToolName)
		}
		if string(got.Body) != upstreamBody {
			t.Errorf("webhook body=%s, want the buffered upstream response %s", got.Body, upstreamBody)
		}
	})

	t.Run("mask replaces the body sent to the client", func(t *testing.T) {
		masked := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"SSN [MASKED]"}]}}`
		wh := func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"action":"mask","body":%s}`, masked)
		}
		r := newRig(t, wh, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second}, true)
		rec := call(t, r)
		line := assertClientBody(t, r, rec, masked, "redact", guardrailRule)
		assertGuardrailOutcome(t, line, r.spans, "g", "mask", "")
	})

	t.Run("reject denies with generic envelope", func(t *testing.T) {
		wh := func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"action":"reject","reason":"pii detected"}`)
		}
		r := newRig(t, wh, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second}, true)
		rec := call(t, r)
		// Response-direction guardrail reject terminates exactly like the
		// branch's policy deny: error_kind policy_denied. The span stays free
		// of mcp.error.kind — the verdict attribute disambiguates this deny
		// from a callout failure.
		line := assertDenied(t, r, rec, "policy_denied")
		assertGuardrailOutcome(t, line, r.spans, "g", "reject", "")
	})

	t.Run("timeout fail_open=false denies", func(t *testing.T) {
		r := newRig(t, slowWebhook, config.GuardrailEndpoint{Name: "g", Timeout: 50 * time.Millisecond}, true)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_unreachable")
		assertGuardrailOutcome(t, line, r.spans, "g", "", "guardrail_unreachable")
	})

	t.Run("timeout fail_open=true forwards upstream body verbatim", func(t *testing.T) {
		open := true
		r := newRig(t, slowWebhook, config.GuardrailEndpoint{Name: "g", Timeout: 50 * time.Millisecond, FailOpen: &open}, true)
		rec := call(t, r)
		line := assertClientBody(t, r, rec, upstreamBody, "allow", "")
		// Task 8 closes the fail-open audit marker: guardrail_verdict=
		// error_failopen replaces the anonymous plain allow.
		assertGuardrailOutcome(t, line, r.spans, "g", "error_failopen", "")
	})

	t.Run("nil registry denies defensively", func(t *testing.T) {
		// A guardrail decision with no registry is impossible via validated
		// config; the response path must fail closed, not panic or pass the
		// body through. No callout happens, so no guardrail fields land on
		// the audit line.
		r := newRig(t, nil, config.GuardrailEndpoint{}, false)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_unreachable")
		assertGuardrailOutcome(t, line, r.spans, "", "", "")
	})

	t.Run("mask null body fail-closed denies", func(t *testing.T) {
		// "body": null decodes to the 4-byte literal `null`, which passes
		// Registry.Check's non-empty check; the proxy must refuse to
		// substitute a non-object for the client-bound body and apply the
		// fail posture — default fail-closed, guardrail_unreachable (a
		// callout failure, not a reject verdict, so no policy_denied
		// mapping).
		wh := func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"action":"mask","body":null}`)
		}
		r := newRig(t, wh, config.GuardrailEndpoint{Name: "g", Timeout: 2 * time.Second}, true)
		rec := call(t, r)
		line := assertDenied(t, r, rec, "guardrail_unreachable")
		assertGuardrailOutcome(t, line, r.spans, "g", "", "guardrail_unreachable")
	})
}

// TestProxy_GuardrailDualDirection_LastWriteWins pins the audit.go disclosure:
// when guardrail rules fire in BOTH directions on one request, the single
// audit line's guardrail_* fields (and the span's mcp.guardrail.* attributes)
// reflect the response-direction callout — last write wins, consistent with
// OTel span attribute semantics. Here the request-direction guardrail masks
// the upstream-bound body while the response-direction guardrail rejects, so
// both callouts are independently observable (the upstream received the
// masked request; the client got the reject's generic 403) and the marker
// must name the response-direction endpoint with verdict reject — not the
// request-direction mask.
func TestProxy_GuardrailDualDirection_LastWriteWins(t *testing.T) {
	const (
		reqBody      = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/etc/passwd"}}}`
		maskedReq    = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"[MASKED]"}}}`
		upstreamBody = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"SSN 123-45-6789"}]}}`
		policyDenied = `{"jsonrpc":"2.0","error":{"code":-32001,"message":"policy_denied"}}`
	)

	var upstreamHits atomic.Int64
	gotBody := &atomic.Value{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		b, _ := io.ReadAll(r.Body)
		gotBody.Store(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(upstreamBody))
	}))
	t.Cleanup(upstream.Close)

	// g-req masks the client_to_server envelope; g-resp rejects the buffered
	// server_to_client response.
	whReq := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"action":"mask","body":%s}`, maskedReq)
	}))
	t.Cleanup(whReq.Close)
	whResp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"action":"reject","reason":"pii detected"}`)
	}))
	t.Cleanup(whResp.Close)

	eng, err := policy.NewEngine([]config.Rule{
		{ID: "g-req-rule", Action: "guardrail", Guardrail: "g-req",
			When: config.Match{ToolPrefix: "fs_", Direction: "client_to_server"}},
		{ID: "g-resp-rule", Action: "guardrail", Guardrail: "g-resp",
			When: config.Match{ToolPrefix: "fs_", Direction: "server_to_client"}},
	})
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	reg, err := guardrail.NewRegistry([]config.GuardrailEndpoint{
		{Name: "g-req", URL: whReq.URL, Timeout: 2 * time.Second},
		{Name: "g-resp", URL: whResp.URL, Timeout: 2 * time.Second},
	})
	if err != nil {
		t.Fatalf("guardrail.NewRegistry: %v", err)
	}
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(auditPath, 1, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	tracer, spans := recordingTracer(t)
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: tracer, Guardrails: reg,
		Upstreams: map[string]string{"fs": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(reqBody)))

	// The response-direction reject terminates the request: generic 403.
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status=%d, want 403; body=%s", rec.Code, rec.Body)
	}
	if rec.Body.String() != policyDenied {
		t.Errorf("body=%s, want exact %s (rejections stay generic)", rec.Body, policyDenied)
	}
	// Both callouts happened: the upstream was hit exactly once, and it
	// received the request-direction guardrail's masked body (compared
	// without the injected _meta.traceparent).
	if n := upstreamHits.Load(); n != 1 {
		t.Fatalf("upstream hits=%d, want 1", n)
	}
	if got, want := canonicalWithoutTraceMeta(t, gotBody.Load().([]byte)), canonicalWithoutTraceMeta(t, []byte(maskedReq)); got != want {
		t.Errorf("upstream body=%s, want request-direction mask %s", got, want)
	}

	// The single audit line terminates as the response-direction deny, and
	// its guardrail marker names the response-direction callout.
	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("audit lines=%d, want 1", len(lines))
	}
	line := lines[0]
	if line.Action != "deny" || line.RuleID != "g-resp-rule" || line.ErrorKind != "policy_denied" {
		t.Errorf("audit=(action %q, rule_id %q, error_kind %q), want (deny, g-resp-rule, policy_denied)",
			line.Action, line.RuleID, line.ErrorKind)
	}
	assertGuardrailOutcome(t, line, spans, "g-resp", "reject", "")
}

// TestProxy_GuardrailSSEFramesDoNotInheritMarker pins the final-review fix:
// when a client_to_server guardrail callout fires and the upstream answers
// with SSE, governed-frame audit lines (deny_frame/redact_frame/…) are
// server_to_client-scoped and must NOT inherit the request-direction marker —
// no callout happens per frame (SSE frames are not intercepted in v1), so
// carrying guardrail_* there would multiply one callout across N frame lines
// and mislead replay's guardrail_skipped accounting. The request's own audit
// line keeps the marker.
func TestProxy_GuardrailSSEFramesDoNotInheritMarker(t *testing.T) {
	// One governed frame: a sampling/createMessage envelope matching the
	// server_to_client redact rule, producing a redact_frame audit line.
	sseBody := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"text":"Bearer sk-secret-leak"}}` + "\n\n"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, sseBody)
	}))
	t.Cleanup(upstream.Close)

	hits := &atomic.Int64{}
	wh := guardrailTestEndpoint(t, hits) // always pass
	eng, err := policy.NewEngine([]config.Rule{
		{ID: "g-rule", Action: "guardrail", Guardrail: "g",
			When: config.Match{ToolPrefix: "fs_", Direction: "client_to_server"}},
		{ID: "redact-bearer", Action: "redact",
			When:   config.Match{Direction: "server_to_client"},
			Redact: []config.RedactRule{{Regex: `Bearer sk-[A-Za-z0-9-]+`, Replacement: "[REDACTED]"}},
		},
	})
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	reg := guardrailRegistryFor(t, wh.URL)
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(auditPath, 1, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	tracer, _ := recordingTracer(t)
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: tracer, Guardrails: reg,
		Upstreams: map[string]string{"fs": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/x"}}}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d, want 200; body=%s", rec.Code, rec.Body)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("webhook hits=%d, want 1 (request-direction callout only)", n)
	}

	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 2 {
		t.Fatalf("audit lines=%d, want 2 (redact_frame + request); got %+v", len(lines), lines)
	}
	var frame, req *audit.Entry
	for i := range lines {
		switch lines[i].Action {
		case "redact_frame":
			frame = &lines[i]
		case "allow":
			req = &lines[i]
		}
	}
	if frame == nil || req == nil {
		t.Fatalf("want one redact_frame and one allow line; got %+v", lines)
	}
	if frame.GuardrailName != "" || frame.GuardrailVerdict != "" || frame.GuardrailLatency != 0 {
		t.Errorf("frame line guardrail=(name %q, verdict %q, latency %d), want all empty — frame lines are server_to_client-scoped",
			frame.GuardrailName, frame.GuardrailVerdict, frame.GuardrailLatency)
	}
	if req.GuardrailName != "g" || req.GuardrailVerdict != "pass" {
		t.Errorf("request line guardrail=(name %q, verdict %q), want (g, pass)",
			req.GuardrailName, req.GuardrailVerdict)
	}
}
