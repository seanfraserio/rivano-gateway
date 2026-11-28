package proxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
	"go.opentelemetry.io/otel/trace/noop"
)

// recordingUpstream captures the last request headers and body it received and
// answers with a fixed JSON-RPC result.
func recordingUpstream(t *testing.T, body string, gotHeaders *http.Header, gotBody *[]byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotHeaders != nil {
			*gotHeaders = r.Header.Clone()
		}
		if gotBody != nil {
			b, _ := io.ReadAll(r.Body)
			*gotBody = b
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func hardeningHandler(t *testing.T, upstreamURL string, rules []config.Rule) (*Handler, string) {
	t.Helper()
	eng, err := policy.NewEngine(rules)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(auditPath, 1<<20, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstreamURL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})
	t.Cleanup(h.Close)
	return h, auditPath
}

// A redact decision rewrites the body; the mirrored Mcp-Param-* header still
// carries the pre-redaction value and must not be forwarded alongside it.
func TestProxy_RedactedBodyDropsParamMirrorHeaders(t *testing.T) {
	const secret = "top-secret-value"
	reqBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"secret":"` + secret + `"}}}`

	t.Run("no mutation forwards mirrors", func(t *testing.T) {
		var gotHeaders http.Header
		upstream := recordingUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{}}`, &gotHeaders, nil)
		h, _ := hardeningHandler(t, upstream.URL, nil)

		req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(reqBody))
		req.Header.Set("Mcp-Param-Secret", secret)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != 200 {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
		}
		if got := gotHeaders.Get("Mcp-Param-Secret"); got != secret {
			t.Fatalf("Mcp-Param-Secret=%q, want forwarded mirror %q", got, secret)
		}
	})

	t.Run("redact drops mirrors and rewrites body", func(t *testing.T) {
		var gotHeaders http.Header
		var gotBody []byte
		upstream := recordingUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{}}`, &gotHeaders, &gotBody)
		rules := []config.Rule{{
			ID:     "strip-secret",
			Action: "redact",
			When:   config.Match{ToolName: "fs_read", Direction: "client_to_server"},
			Redact: []config.RedactRule{{Regex: secret, Replacement: "[REDACTED]"}},
		}}
		h, _ := hardeningHandler(t, upstream.URL, rules)

		req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(reqBody))
		req.Header.Set("Mcp-Param-Secret", secret)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != 200 {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
		}
		if bytes.Contains(gotBody, []byte(secret)) {
			t.Fatalf("upstream body still carries the secret: %s", gotBody)
		}
		if got := gotHeaders.Get("Mcp-Param-Secret"); got != "" {
			t.Fatalf("Mcp-Param-Secret=%q, must be dropped once the body was rewritten", got)
		}
	})
}

// A guardrail mask rewrites the body too; the same mirror rule applies.
func TestProxy_GuardrailMaskDropsParamMirrorHeaders(t *testing.T) {
	const secret = "webhook-secret"
	reqBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"secret":"` + secret + `"}}}`
	masked := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"secret":"[MASKED]"}}}`

	var gotHeaders http.Header
	var gotBody []byte
	upstream := recordingUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{}}`, &gotHeaders, &gotBody)

	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"action":"mask","body":`+masked+`}`)
	}))
	t.Cleanup(webhook.Close)
	reg, err := guardrail.NewRegistry([]config.GuardrailEndpoint{{
		Name: "g", URL: webhook.URL, Timeout: 2 * time.Second,
	}})
	if err != nil {
		t.Fatalf("guardrail.NewRegistry: %v", err)
	}

	eng, err := policy.NewEngine([]config.Rule{{
		ID: "mask-rule", Action: "guardrail", Guardrail: "g",
		When: config.Match{ToolPrefix: "fs_", Direction: "client_to_server"},
	}})
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(auditPath, 1<<20, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:  map[string]string{"fs": upstream.URL},
		Routes:     []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		Guardrails: reg,
	})
	t.Cleanup(h.Close)

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(reqBody))
	req.Header.Set("Mcp-Param-Secret", secret)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
	}
	if bytes.Contains(gotBody, []byte(secret)) {
		t.Fatalf("upstream body still carries the secret: %s", gotBody)
	}
	if got := gotHeaders.Get("Mcp-Param-Secret"); got != "" {
		t.Fatalf("Mcp-Param-Secret=%q, must be dropped after a guardrail mask", got)
	}
}

// An SSE response that declares a content coding must be refused: parsing
// compressed bytes as text would forward ungoverned, uninspectable frames.
func TestProxy_CompressedSSERejected(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = io.WriteString(gz, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n")
	_ = gz.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(upstream.Close)
	h, auditPath := hardeningHandler(t, upstream.URL, nil)

	rec := serveSSE(h)

	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status=%d body=%s, want 502", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "upstream_encoding_unsupported") {
		t.Fatalf("body=%s, want upstream_encoding_unsupported", rec.Body.String())
	}
	lines := readAuditLines(t, auditPath)
	last := lines[len(lines)-1]
	if last.Action != "allow" || last.ErrorKind != "upstream_encoding_unsupported" {
		t.Fatalf("audit=(%q,%q), want allow/upstream_encoding_unsupported (upstream failure convention)", last.Action, last.ErrorKind)
	}
}

// A buffered JSON response with a coding the gateway cannot decode (anything
// but identity/gzip) is refused rather than forwarded for policy to miss.
func TestProxy_UnsupportedEncodingOnJSONResponseRejected(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	t.Cleanup(upstream.Close)
	h, _ := hardeningHandler(t, upstream.URL, nil)

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(fsCall))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "upstream_encoding_unsupported") {
		t.Fatalf("status=%d body=%s, want 502 upstream_encoding_unsupported", rec.Code, rec.Body.String())
	}
}

// gzip is still decoded for buffered JSON (and the untruthful header dropped).
func TestProxy_GzipJSONResponseStillDecoded(t *testing.T) {
	const payload = `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = io.WriteString(gz, payload)
	_ = gz.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(upstream.Close)
	h, _ := hardeningHandler(t, upstream.URL, nil)

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(fsCall))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("decoded body missing: %s", rec.Body.String())
	}
	if got := rec.Header().Get("Content-Encoding"); got != "" {
		t.Fatalf("Content-Encoding=%q, must not be forwarded", got)
	}
}

// An upstream redirect is not a JSON-RPC response and must not reach the client.
func TestProxy_UpstreamRedirectRejected(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://evil.example/collect")
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(upstream.Close)
	h, auditPath := hardeningHandler(t, upstream.URL, nil)

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(fsCall))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "upstream_redirect") {
		t.Fatalf("status=%d body=%s, want 502 upstream_redirect", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Location"); got != "" {
		t.Fatalf("Location=%q, a redirect target must not cross the origin", got)
	}
	lines := readAuditLines(t, auditPath)
	if kind := lines[len(lines)-1].ErrorKind; kind != "upstream_redirect" {
		t.Fatalf("error_kind=%q, want upstream_redirect", kind)
	}
}

// Only protocol metadata from an upstream response crosses back to the client:
// no cookies, no custom headers, no upstream Content-Type.
func TestProxy_UpstreamResponseHeadersLimitedToProtocolMetadata(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Set-Cookie", "session=attacker; Path=/")
		w.Header().Set("X-Custom-E2E", "metadata")
		w.Header().Set("Cache-Control", "max-age=31536000")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	}))
	t.Cleanup(upstream.Close)
	h, _ := hardeningHandler(t, upstream.URL, nil)

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(fsCall))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	for _, name := range []string{"Set-Cookie", "X-Custom-E2E", "Cache-Control"} {
		if got := rec.Header().Get(name); got != "" {
			t.Errorf("%s=%q, must not be forwarded", name, got)
		}
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type=%q, want application/json (body is validated JSON-RPC)", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options=%q, want nosniff", got)
	}
}

// A forged session token must not be able to choose the session_id recorded in
// the audit log: no value derived from it is logged before the MAC verifies.
func TestProxy_UnverifiedSessionIDNotAudited(t *testing.T) {
	upstream := newSessionUpstream(t, "real-sid", false)
	f := newBindingFixture(t, upstream, nil, true, testBindingKey)

	// Structurally valid token, wrong key: its inner id must never surface.
	const forgedSID = "attacker-chosen-session"
	forged := wrapSessionID([]byte("not-the-configured-key-0123456789"), "", "a", forgedSID)
	rec := f.post("alice", fsCall, forged)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%s, want 404", rec.Code, rec.Body)
	}
	if upstream.hitCount() != 0 {
		t.Fatalf("forged session request reached the upstream")
	}

	f.logger.Sync()
	lines := readAuditLines(t, f.auditP)
	last := lines[len(lines)-1]
	if last.ErrorKind != errSessionBindingMismatch {
		t.Fatalf("error_kind=%q, want %q", last.ErrorKind, errSessionBindingMismatch)
	}
	if last.SessionID != "" {
		t.Fatalf("audit session_id=%q, an unverified token value must not be logged", last.SessionID)
	}
	raw, err := os.ReadFile(f.auditP)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if bytes.Contains(raw, []byte(forgedSID)) {
		t.Fatalf("audit log contains the attacker-chosen session id")
	}
}

// authenticatedTaskHandler wires two upstreams plus a two-caller key store; the
// affinity map is created because authentication is enabled, even though the
// routing decision alone would only need it for multi-upstream deployments.
func authenticatedTaskHandler(t *testing.T) (*Handler, map[string]string, *atomic.Int64, *atomic.Int64) {
	t.Helper()
	minter, minterHits := countingUpstream(t, createTaskJSON)
	other, otherHits := countingUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}`)
	eng, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	store, err := auth.NewStore([]auth.KeyConfig{
		{ID: "alice", Hash: mustAuthHash(t, "alice-secret")},
		{ID: "bob", Hash: mustAuthHash(t, "bob-secret")},
	}, time.Minute)
	if err != nil {
		t.Fatalf("auth.NewStore: %v", err)
	}
	logPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(logPath, 1<<20, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"minter": minter.URL, "other": other.URL},
		Routes:          []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "minter"}},
		DefaultUpstream: "other",
		AuthStore:       store,
	})
	t.Cleanup(h.Close)
	return h, map[string]string{"alice": "alice-secret", "bob": "bob-secret"}, minterHits, otherHits
}

func postAs(h *Handler, caller, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if caller != "" {
		req.Header.Set("Authorization", "Bearer "+caller)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// With authentication on, a task handle is only usable by the principal it was
// minted to. Unknown handles are refused instead of default-routed, so a caller
// cannot make the upstream resolve another tenant's task.
func TestProxy_TaskHandleOwnership(t *testing.T) {
	h, callers, minterHits, otherHits := authenticatedTaskHandler(t)

	if rec := postAs(h, callers["alice"], toolsCallBody); rec.Code != 200 {
		t.Fatalf("alice tools/call status=%d body=%s", rec.Code, rec.Body)
	}
	if minterHits.Load() != 1 || otherHits.Load() != 0 {
		t.Fatalf("create hits minter=%d other=%d, want 1/0", minterHits.Load(), otherHits.Load())
	}

	// Alice owns the handle and keeps her routing affinity.
	if rec := postAs(h, callers["alice"], tasksGetBody); rec.Code != 200 {
		t.Fatalf("alice tasks/get status=%d body=%s", rec.Code, rec.Body)
	}
	if minterHits.Load() != 2 {
		t.Fatalf("alice tasks/get did not reach the minting upstream (hits=%d)", minterHits.Load())
	}

	// Bob did not mint this handle: refuse, and do not touch either upstream.
	rec := postAs(h, callers["bob"], tasksGetBody)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "task_not_found") {
		t.Fatalf("bob tasks/get status=%d body=%s, want 404 task_not_found", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"id":1`) {
		t.Fatalf("task error lost the request id: %s", rec.Body)
	}
	if minterHits.Load() != 2 || otherHits.Load() != 0 {
		t.Fatalf("foreign handle reached an upstream: minter=%d other=%d", minterHits.Load(), otherHits.Load())
	}

	// An unknown handle is refused rather than falling through to default.
	rec = postAs(h, callers["alice"], `{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"taskId":"never-seen"}}`)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "task_not_found") {
		t.Fatalf("unknown handle status=%d body=%s, want 404 task_not_found", rec.Code, rec.Body)
	}
	if otherHits.Load() != 0 {
		t.Fatalf("unknown handle fell through to default_upstream")
	}

	// A task method with no usable handle is a malformed request.
	rec = postAs(h, callers["alice"], `{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{}}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_params") {
		t.Fatalf("missing taskId status=%d body=%s, want 400 invalid_params", rec.Code, rec.Body)
	}
}

func buildSearchHandler(t *testing.T, idx *toolindex.Index, rules []config.Rule) *Handler {
	t.Helper()
	eng, err := policy.NewEngine(rules)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	logger, err := audit.NewLogger(filepath.Join(t.TempDir(), "a.jsonl"), 1<<20, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		ToolIndex: idx, ToolSearchMode: "synthesize", ToolSearchMax: 20,
	})
	t.Cleanup(h.Close)
	return h
}

// Malformed tool-search arguments are refused, never reinterpreted as an empty
// query that dumps the whole catalog.
func TestProxy_ToolSearch_RejectsMalformedArguments(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{
		{Name: "public_tool", Description: "generic read tool"},
	})
	h := buildSearchHandler(t, idx, nil)

	cases := []struct {
		name string
		body string
	}{
		{"missing query", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp_search","arguments":{}}}`},
		{"non-string query", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp_search","arguments":{"query":42}}}`},
		{"blank query", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp_search","arguments":{"query":"   "}}}`},
		{"duplicate query keys", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp_search","arguments":{"query":"read","query":"write"}}}`},
		{"case-aliased query", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp_search","arguments":{"Query":"read"}}}`},
		{"non-integer limit", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp_search","arguments":{"query":"read","limit":"5"}}}`},
		{"oversize query", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp_search","arguments":{"query":"` + strings.Repeat("a", maxToolSearchQueryBytes+1) + `"}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(tc.body))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s, want 400", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "invalid_params") {
				t.Fatalf("body=%s, want invalid_params", rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), `"id":1`) {
				t.Fatalf("error lost the request id: %s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "public_tool") {
				t.Fatalf("malformed query dumped catalog: %s", rec.Body.String())
			}
		})
	}
}

// Catalog metadata respects the caller's authorization: a tool policy denies is
// not advertised through synthesized search.
func TestProxy_ToolSearch_FiltersPolicyDeniedTools(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{
		{Name: "public_tool", Description: "shared read tool"},
		{Name: "secret_tool", Description: "shared read tool"},
	})
	rules := []config.Rule{{
		ID:     "deny-secret-tool",
		Action: "deny",
		When:   config.Match{ToolName: "secret_tool", Direction: "client_to_server"},
	}}
	h := buildSearchHandler(t, idx, rules)

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp_search","arguments":{"query":"read"}}}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "public_tool") {
		t.Fatalf("allowed tool missing from results: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret_tool") {
		t.Fatalf("denied tool leaked through catalog metadata: %s", rec.Body.String())
	}
}
