package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

// sseUpstream returns a test server that serves a fixed SSE body.
func sseUpstream(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		io.WriteString(w, body) //nolint:errcheck
	}))
	t.Cleanup(srv.Close)
	return srv
}

// buildHandlerWithSSE constructs a handler wired to the given upstream URL and rules.
// auditPath (optional) is an absolute path for the audit log; pass "" to use a temp dir.
func buildHandlerWithSSE(t *testing.T, upstreamURL string, rules []config.Rule) (*Handler, string) {
	t.Helper()
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(auditPath, 1, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { logger.Close() })
	eng, err := policy.NewEngine(rules)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	h := NewHandler(Deps{
		Engine:          eng,
		Audit:           logger,
		Tracer:          noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"up": upstreamURL},
		Routes:          []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "up"}},
		DefaultUpstream: "up",
	})
	return h, auditPath
}

// serveSSE issues a tools/call request and captures the response.
func serveSSE(h *Handler) *httptest.ResponseRecorder {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/x"}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

// readAuditLinesFromPath parses JSONL audit entries from a file.
func readAuditLinesFromPath(t *testing.T, path string) []audit.Entry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open audit %q: %v", path, err)
	}
	defer f.Close()
	var out []audit.Entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e audit.Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("audit json: %v line=%s", err, sc.Bytes())
		}
		out = append(out, e)
	}
	return out
}

// TestProxy_SSE_AllowsByDefault verifies that a frame passing no deny/redact rules
// is forwarded verbatim.
func TestProxy_SSE_AllowsByDefault(t *testing.T) {
	body := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n\n"
	upstream := sseUpstream(t, body)
	h, _ := buildHandlerWithSSE(t, upstream.URL, nil)
	rr := serveSSE(h)

	if rr.Code != 200 {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"method":"ping"`) {
		t.Fatalf("expected forwarded frame, got: %q", rr.Body.String())
	}
}

// TestProxy_SSE_DeniesElicitationFrame verifies that a deny rule targeting
// elicitation/create in server_to_client direction drops that frame while
// subsequent frames still pass.
func TestProxy_SSE_DeniesElicitationFrame(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":{"prompt":"ssn?"}}` + "\n\n" +
		"event: message\n" +
		`data: {"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "no-elicit",
		Action: "deny",
		When:   config.Match{Method: "elicitation/create", Direction: "server_to_client"},
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)

	out := rr.Body.String()
	if strings.Contains(out, "ssn?") {
		t.Fatalf("denied frame leaked into response: %q", out)
	}
	if !strings.Contains(out, "ping") {
		t.Fatalf("subsequent allowed frame missing from response: %q", out)
	}
}

// TestProxy_SSE_DenyRuleClientToServerDoesNotDropSSEFrame verifies that a deny
// rule scoped to client_to_server does NOT drop SSE frames — direction scoping
// must work correctly.
func TestProxy_SSE_DenyRuleClientToServerDoesNotDropSSEFrame(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":{"prompt":"test"}}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "deny-inbound-only",
		Action: "deny",
		When:   config.Match{Method: "elicitation/create", Direction: "client_to_server"},
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)

	out := rr.Body.String()
	// The deny rule is scoped to client_to_server; SSE frame must pass through.
	if !strings.Contains(out, "elicitation/create") {
		t.Fatalf("frame should pass when deny rule is client_to_server only: %q", out)
	}
}

// TestProxy_SSE_RedactsFrame verifies that a redact rule rewrites the data: line
// and the original sensitive content no longer appears.
func TestProxy_SSE_RedactsFrame(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"text":"Bearer sk-secret-leak"}}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "redact-bearer",
		Action: "redact",
		When:   config.Match{Direction: "server_to_client"},
		Redact: []config.RedactRule{{Regex: `Bearer sk-[A-Za-z0-9-]+`, Replacement: "[REDACTED]"}},
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)

	out := rr.Body.String()
	if strings.Contains(out, "sk-secret") {
		t.Fatalf("token not redacted in response: %q", out)
	}
	if !strings.Contains(out, "REDACTED") {
		t.Fatalf("redact replacement missing from response: %q", out)
	}
}

// Invalid data is rejected independently of policy; genuine SSE controls pass.
func TestProxy_SSE_InvalidDataRejected(t *testing.T) {
	body := "data: not json at all\n\n" +
		"event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"method":"hi"}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "deny-all",
		Action: "deny",
		When:   config.Match{Direction: "server_to_client"},
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)

	out := rr.Body.String()
	if strings.Contains(out, "not json at all") {
		t.Fatalf("invalid data was forwarded: %q", out)
	}
	// JSON-RPC frame matched by deny rule → must be dropped.
	if strings.Contains(out, `"method":"hi"`) {
		t.Fatalf("deny rule did not fire on JSON-RPC frame: %q", out)
	}
}

// TestProxy_SSE_AuditLineEmittedForDeniedFrame verifies that a deny_frame audit
// entry with direction=server_to_client is written when a frame is dropped.
func TestProxy_SSE_AuditLineEmittedForDeniedFrame(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":{"prompt":"ssn?"}}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "no-elicit-audit",
		Action: "deny",
		When:   config.Match{Method: "elicitation/create", Direction: "server_to_client"},
	}}
	h, auditPath := buildHandlerWithSSE(t, upstream.URL, rules)

	// Retrieve the audit logger so we can sync it before reading.
	// We can't reach the internal logger, but we can write via the handler and
	// then sync by looking at the internal audit.Logger — instead, just call
	// ServeHTTP and then open the file (the Logger writes synchronously).
	serveSSE(h)

	lines := readAuditLinesFromPath(t, auditPath)

	// We expect at least one audit line with action=deny_frame and direction=server_to_client.
	var found bool
	for _, e := range lines {
		if e.Action == "deny_frame" && e.Direction == "server_to_client" && e.RuleID == "no-elicit-audit" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no deny_frame audit line with direction=server_to_client; got: %+v", lines)
	}
}

// TestProxy_SSE_AuditLineEmittedForRedactedFrame verifies that a redact_frame
// audit entry with direction=server_to_client is written when a frame is rewritten.
func TestProxy_SSE_AuditLineEmittedForRedactedFrame(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"method":"sampling/createMessage","params":{"text":"Bearer sk-abc"}}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "redact-bearer-audit",
		Action: "redact",
		When:   config.Match{Direction: "server_to_client"},
		Redact: []config.RedactRule{{Regex: `Bearer sk-[A-Za-z0-9-]+`, Replacement: "[REDACTED]"}},
	}}
	h, auditPath := buildHandlerWithSSE(t, upstream.URL, rules)
	serveSSE(h)

	lines := readAuditLinesFromPath(t, auditPath)

	var found bool
	for _, e := range lines {
		if e.Action == "redact_frame" && e.Direction == "server_to_client" && e.RuleID == "redact-bearer-audit" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no redact_frame audit line with direction=server_to_client; got: %+v", lines)
	}
}

// TestProxy_SSE_NoPolicyMatchBehavesLikePassthrough verifies that with no policy
// rules, an SSE response is forwarded identically to the original byte-passthrough
// (correct Content-Type, status, and body content).
func TestProxy_SSE_NoPolicyMatchBehavesLikePassthrough(t *testing.T) {
	frames := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n\n" +
		"event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hello"}]}}` + "\n\n"

	upstream := sseUpstream(t, frames)
	h, _ := buildHandlerWithSSE(t, upstream.URL, nil)
	rr := serveSSE(h)

	if rr.Code != 200 {
		t.Fatalf("status=%d", rr.Code)
	}
	if got := rr.Header().Get("Content-Type"); !strings.Contains(got, "text/event-stream") {
		t.Errorf("Content-Type=%q want text/event-stream", got)
	}
	out := rr.Body.String()
	if !strings.Contains(out, `"method":"ping"`) {
		t.Errorf("ping frame missing: %q", out)
	}
	if !strings.Contains(out, "hello") {
		t.Errorf("result frame missing: %q", out)
	}
}

// TestProxy_SSE_RateLimitBlocked verifies that a rate_limit rule targeting
// elicitation/create in server_to_client direction drops frames once the burst
// is exhausted, while frames within the burst are forwarded.
func TestProxy_SSE_RateLimitBlocked(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":{"prompt":"name?"}}` + "\n\n" +
		"event: message\n" +
		`data: {"jsonrpc":"2.0","id":2,"method":"elicitation/create","params":{"prompt":"again?"}}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "limit-elicit",
		Action: "rate_limit",
		When:   config.Match{Method: "elicitation/create", Direction: "server_to_client"},
		// burst=1, refill ~never: first frame passes, second is blocked.
		TokensPerSecond: 0.0001, Burst: 1,
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)
	out := rr.Body.String()

	// First frame is within burst — must be forwarded.
	if !strings.Contains(out, `"id":1`) {
		t.Fatalf("first elicitation should have passed, got: %q", out)
	}
	// Second frame exhausts the bucket — must be dropped.
	if strings.Contains(out, `"id":2`) {
		t.Fatalf("second elicitation should have been rate-limited, got: %q", out)
	}
}

// ---- strip_app SSE tests ----

// TestProxy_SSE_StripApp_RemovesUIFromFrame verifies that when a strip_app rule
// matches the inbound tools/call request, UI blocks are stripped from each SSE
// frame before forwarding while non-UI blocks are preserved.
func TestProxy_SSE_StripApp_RemovesUIFromFrame(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hi"},{"type":"ui","data":{}}]}}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "strip-apps",
		Action: "strip_app",
		When:   config.Match{ToolName: "*"},
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)

	out := rr.Body.String()
	if strings.Contains(out, `"type":"ui"`) {
		t.Fatalf("ui block leaked into SSE response: %s", out)
	}
	if !strings.Contains(out, `"text":"hi"`) {
		t.Fatalf("text block missing from SSE response: %s", out)
	}
}

// TestProxy_SSE_StripApp_PassthroughWhenNoRule verifies that without a strip_app
// rule, UI blocks are forwarded verbatim in SSE frames.
func TestProxy_SSE_StripApp_PassthroughWhenNoRule(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"ui","data":{}}]}}` + "\n\n"

	upstream := sseUpstream(t, body)
	h, _ := buildHandlerWithSSE(t, upstream.URL, nil) // no rules
	rr := serveSSE(h)

	if !strings.Contains(rr.Body.String(), `"type":"ui"`) {
		t.Fatal("ui block should pass through when no strip_app rule is configured")
	}
}

// TestProxy_SSE_StripApp_NoopWhenNoUIBlocks verifies that when a strip_app rule is
// active but a frame contains no UI blocks, the frame is forwarded unmodified and
// a zero-count strip_app audit line records the matched rule.
func TestProxy_SSE_StripApp_NoopWhenNoUIBlocks(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"plain"}]}}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "strip-apps-noop",
		Action: "strip_app",
		When:   config.Match{ToolName: "*"},
	}}
	h, auditPath := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)

	if !strings.Contains(rr.Body.String(), `"text":"plain"`) {
		t.Fatal("text block should be forwarded when no UI blocks present")
	}

	// Matching a strip rule is auditable even when no blocks were removed.
	lines := readAuditLinesFromPath(t, auditPath)
	var found bool
	for _, e := range lines {
		if e.Action == "strip_app" && e.Direction == "server_to_client" {
			found = true
			if e.Stripped != 0 || e.RuleID != "strip-apps-noop" {
				t.Fatalf("incorrect no-op audit: %+v", e)
			}
		}
	}
	if !found {
		t.Fatal("missing zero-count strip audit")
	}
}

// TestProxy_SSE_StripApp_AuditEntryWrittenPerFrame verifies that when a frame has
// UI blocks stripped, a per-frame audit line with action=strip_app and
// direction=server_to_client is emitted.
func TestProxy_SSE_StripApp_AuditEntryWrittenPerFrame(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"keep"},{"type":"ui","data":{}}]}}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "strip-apps-audit",
		Action: "strip_app",
		When:   config.Match{ToolName: "*"},
	}}
	h, auditPath := buildHandlerWithSSE(t, upstream.URL, rules)
	serveSSE(h)

	lines := readAuditLinesFromPath(t, auditPath)

	var found bool
	for _, e := range lines {
		if e.Action == "strip_app" && e.Direction == "server_to_client" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("no per-frame strip_app audit line with direction=server_to_client; got: %+v", lines)
	}
}

// TestProxy_SSE_StripApp_MultipleFrames verifies that strip_app fires on each
// frame independently: frames with UI blocks are rewritten; frames without are
// forwarded intact.
func TestProxy_SSE_StripApp_MultipleFrames(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"first"},{"type":"ui","data":{}}]}}` + "\n\n" +
		"event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"second"}]}}` + "\n\n"

	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "strip-apps-multi",
		Action: "strip_app",
		When:   config.Match{ToolName: "*"},
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)

	out := rr.Body.String()
	if strings.Contains(out, `"type":"ui"`) {
		t.Fatalf("ui block leaked from first frame: %s", out)
	}
	if !strings.Contains(out, `"text":"first"`) {
		t.Fatalf("first frame text block missing: %s", out)
	}
	if !strings.Contains(out, `"text":"second"`) {
		t.Fatalf("second frame missing: %s", out)
	}
}

// TestRewriteFrameData_ReplacesDataLine is a unit test for the rewriteFrameData helper.
func TestRewriteFrameData_ReplacesDataLine(t *testing.T) {
	raw := []byte("event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n\n")
	newData := []byte(`{"jsonrpc":"2.0","method":"ping","redacted":true}`)
	got := rewriteFrameData(raw, newData)

	if !bytes.Contains(got, []byte("event: message")) {
		t.Errorf("event: line missing: %q", got)
	}
	if !bytes.Contains(got, []byte("redacted")) {
		t.Errorf("new data missing: %q", got)
	}
	// Ensure original data is replaced, not duplicated.
	if bytes.Count(got, []byte("data:")) != 1 {
		t.Errorf("expected exactly 1 data: line, got:\n%q", got)
	}
	// Ensure trailing blank line is present (SSE frame terminator).
	if !bytes.HasSuffix(got, []byte("\n\n")) {
		t.Errorf("missing trailing blank line: %q", got)
	}
}
