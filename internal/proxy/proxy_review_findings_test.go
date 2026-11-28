package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace"
)

// Spec-compliant Streamable HTTP servers answer 406 to a POST that carries no
// Accept header, so the gateway must always send one upstream.
func TestProxy_upstreamAcceptDefaultsWhenClientOmitsIt(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	h := headersTestHandler(t, upstream.URL, t.TempDir()+"/a.jsonl")

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	if got := upstreamHeaders.Get("Accept"); got != "application/json, text/event-stream" {
		t.Fatalf("upstream Accept=%q, want application/json, text/event-stream", got)
	}
}

func TestProxy_upstreamAcceptForwardsClientValue(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	h := headersTestHandler(t, upstream.URL, t.TempDir()+"/a.jsonl")

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	req.Header.Set("Accept", "text/event-stream")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	// The client's range stays first and unchanged; the missing JSON range is
	// appended so a strict Streamable HTTP upstream does not answer 406.
	if got := upstreamHeaders.Get("Accept"); got != "text/event-stream, application/json" {
		t.Fatalf("upstream Accept=%q, want text/event-stream, application/json", got)
	}
}

func TestProxy_upstreamAcceptKeepsClientValueWhenComplete(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	h := headersTestHandler(t, upstream.URL, t.TempDir()+"/a.jsonl")

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	req.Header.Set("Accept", "text/event-stream;q=0.9, application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	if got := upstreamHeaders.Get("Accept"); got != "text/event-stream;q=0.9, application/json" {
		t.Fatalf("upstream Accept=%q, want client value unchanged", got)
	}
}

func TestProxy_upstreamAcceptJSONOnlyGainsEventStream(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	h := headersTestHandler(t, upstream.URL, t.TempDir()+"/a.jsonl")

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	if got := upstreamHeaders.Get("Accept"); got != "application/json, text/event-stream" {
		t.Fatalf("upstream Accept=%q, want application/json, text/event-stream", got)
	}
}

func Test_upstreamAccept(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", "application/json, text/event-stream"},
		{"   ", "application/json, text/event-stream"},
		{"application/json", "application/json, text/event-stream"},
		{"text/event-stream", "text/event-stream, application/json"},
		{"application/json, text/event-stream", "application/json, text/event-stream"},
		{"text/event-stream, application/json", "text/event-stream, application/json"},
		{"*/*", "*/*"},
		{"application/*, text/*", "application/*, text/*"},
		{"application/*", "application/*, text/event-stream"},
		{"text/*", "text/*, application/json"},
		{"text/*, application/json", "text/*, application/json"},
		{"APPLICATION/JSON; q=0.5, Text/Event-Stream", "APPLICATION/JSON; q=0.5, Text/Event-Stream"},
		{"Application/JSON", "Application/JSON, text/event-stream"},
		{"text/html", "text/html, application/json, text/event-stream"},
		{"text/html;q=0.8, application/json;charset=utf-8", "text/html;q=0.8, application/json;charset=utf-8, text/event-stream"},
		{"*/*;q=0.1", "*/*;q=0.1"},
	}
	for _, tc := range cases {
		if got := upstreamAccept(tc.in); got != tc.want {
			t.Errorf("upstreamAccept(%q)=%q, want %q", tc.in, got, tc.want)
		}
	}
}

// The SSE path must forward the upstream's protocol metadata (notably
// Mcp-Session-Id) like the buffered JSON path does, while keeping the
// normalized stream Content-Type / Cache-Control and never forwarding the
// upstream's Content-Length / Content-Encoding / hop-by-hop headers. Response
// headers that are not protocol metadata — cookies, custom headers — are
// dropped: they must not act under the gateway origin.
func TestProxy_SSE_ForwardsUpstreamEndToEndHeaders(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{}}` + "\n\n"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("Mcp-Session-Id", "upstream-sess-1")
		w.Header().Set("Set-Cookie", "sid=attacker; Path=/")
		w.Header().Set("X-Custom-E2E", "dropped")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Content-Encoding", "identity")
		w.Header().Set("Keep-Alive", "timeout=5")
		w.WriteHeader(200)
		io.WriteString(w, body) //nolint:errcheck
	}))
	t.Cleanup(upstream.Close)
	h, _ := buildHandlerWithSSE(t, upstream.URL, nil)
	rr := serveSSE(h)

	if rr.Code != 200 {
		t.Fatalf("status=%d", rr.Code)
	}
	hdr := rr.Header()
	// The session id is forwarded, but as a gateway-bound token — never raw.
	if got := hdr.Get("Mcp-Session-Id"); got == "" || got == "upstream-sess-1" || !strings.HasPrefix(got, "v1.") {
		t.Errorf("Mcp-Session-Id=%q, want a wrapped v1. token (not the raw upstream id)", got)
	}
	if got := hdr.Get("X-Custom-E2E"); got != "" {
		t.Errorf("X-Custom-E2E=%q, non-protocol headers must not be forwarded", got)
	}
	if got := hdr.Get("Set-Cookie"); got != "" {
		t.Errorf("Set-Cookie=%q, upstream cookies must not reach the gateway origin", got)
	}
	if got := hdr.Values("Content-Type"); len(got) != 1 || got[0] != "text/event-stream" {
		t.Errorf("Content-Type=%q, want exactly text/event-stream", got)
	}
	if got := hdr.Values("Cache-Control"); len(got) != 1 || got[0] != "no-cache" {
		t.Errorf("Cache-Control=%q, want exactly no-cache", got)
	}
	if got := hdr.Get("Content-Length"); got != "" {
		t.Errorf("Content-Length=%q, must not be forwarded on SSE path", got)
	}
	if got := hdr.Get("Content-Encoding"); got != "" {
		t.Errorf("Content-Encoding=%q, must not be forwarded on SSE path", got)
	}
	if got := hdr.Get("Keep-Alive"); got != "" {
		t.Errorf("Keep-Alive=%q, hop-by-hop must not be forwarded", got)
	}
}

// A denied/rate-limited JSON-RPC RESPONSE frame must not leave the client
// waiting forever: it is replaced by a JSON-RPC error carrying the same id.
func sseErrorFrameData(t *testing.T, out string, id int) (code int, message string) {
	t.Helper()
	for _, frame := range strings.Split(out, "\n\n") {
		for _, line := range strings.Split(frame, "\n") {
			data, ok := strings.CutPrefix(line, "data: ")
			if !ok {
				continue
			}
			var m struct {
				ID    int `json:"id"`
				Error *struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal([]byte(data), &m); err != nil || m.Error == nil || m.ID != id {
				continue
			}
			return m.Error.Code, m.Error.Message
		}
	}
	t.Fatalf("no JSON-RPC error frame with id=%d in %q", id, out)
	return 0, ""
}

func TestProxy_SSE_DeniedResponseFrameBecomesJSONRPCError(t *testing.T) {
	body := "event: message\nid: ev-7\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"top-secret"}]}}` + "\n\n"
	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "deny-all-responses",
		Action: "deny",
		When:   config.Match{Direction: "server_to_client"},
	}}
	h, auditPath := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)
	out := rr.Body.String()

	if strings.Contains(out, "top-secret") {
		t.Fatalf("denied response leaked: %q", out)
	}
	code, msg := sseErrorFrameData(t, out, 1)
	if code != -32001 || msg != "policy_denied" {
		t.Fatalf("error=%d/%q, want -32001/policy_denied", code, msg)
	}
	// event:/id: lines of the original frame are preserved.
	if !strings.Contains(out, "event: message\n") || !strings.Contains(out, "id: ev-7\n") {
		t.Fatalf("event/id lines not preserved: %q", out)
	}
	// Audit still records the dropped frame.
	found := false
	for _, e := range readAuditLinesFromPath(t, auditPath) {
		if e.Action == "deny_frame" && e.RuleID == "deny-all-responses" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing deny_frame audit line")
	}
}

func TestProxy_SSE_RateLimitedResponseFrameBecomesJSONRPCError(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"ok":1}}` + "\n\n" +
		"event: message\n" +
		`data: {"jsonrpc":"2.0","id":1,"result":{"ok":2}}` + "\n\n"
	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:              "limit-responses",
		Action:          "rate_limit",
		When:            config.Match{Direction: "server_to_client"},
		TokensPerSecond: 0.0001, Burst: 1,
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)
	out := rr.Body.String()

	if !strings.Contains(out, `"result":{"ok":1}`) {
		t.Fatalf("first frame should pass: %q", out)
	}
	if strings.Contains(out, `"ok":2`) {
		t.Fatalf("blocked frame leaked: %q", out)
	}
	code, msg := sseErrorFrameData(t, out, 1)
	if code != -32003 || msg != "rate_limited" {
		t.Fatalf("error=%d/%q, want -32003/rate_limited", code, msg)
	}
}

// Server-initiated requests/notifications have no client waiting on them and
// stay silently dropped.
func TestProxy_SSE_DeniedServerRequestFrameStaysSilent(t *testing.T) {
	body := "event: message\n" +
		`data: {"jsonrpc":"2.0","id":9,"method":"elicitation/create","params":{"prompt":"ssn?"}}` + "\n\n" +
		"event: message\n" +
		`data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}` + "\n\n"
	upstream := sseUpstream(t, body)
	rules := []config.Rule{{
		ID:     "deny-s2c-requests",
		Action: "deny",
		When:   config.Match{Direction: "server_to_client", Method: "elicitation/create"},
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)
	rr := serveSSE(h)
	out := rr.Body.String()

	if strings.Contains(out, "policy_denied") || strings.Contains(out, "ssn?") {
		t.Fatalf("server-initiated denied frame must be dropped silently: %q", out)
	}
	if !strings.Contains(out, "notifications/progress") {
		t.Fatalf("unrelated frame missing: %q", out)
	}
}

// rewriteFrameData must not cap line length: max_sse_frame_bytes is
// operator-configurable above 4 MiB and the replacement must not vanish.
func TestRewriteFrameData_LineLargerThan4MiB(t *testing.T) {
	big := strings.Repeat("a", 5<<20)
	raw := []byte("event: message\nid: 3\ndata: " + big + "\n\n")
	got := rewriteFrameData(raw, []byte(`{"x":1}`))
	want := "event: message\nid: 3\ndata: {\"x\":1}\n\n"
	if string(got) != want {
		t.Fatalf("rewrite = %.120q (len %d), want %q", got, len(got), want)
	}
}

// End to end: a >4 MiB redacted frame survives the stream path.
func TestStreamSSEWithPolicy_RedactsFrameLargerThan4MiB(t *testing.T) {
	big := strings.Repeat("a", 5<<20)
	upstream := `data: {"jsonrpc":"2.0","id":1,"result":{"v":"` + big + `SECRET"}}` + "\n\n"
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(upstream)),
	}
	eng, err := policy.NewEngine([]config.Rule{{
		ID:     "redact-secret",
		Action: "redact",
		When:   config.Match{Direction: "server_to_client"},
		Redact: []config.RedactRule{{Regex: `SECRET`, Replacement: "[R]"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	errKind := streamSSEWithPolicy(rec, resp, sseStreamOpts{
		eng: eng, principal: "sess",
		auditFrame:    func(action, ruleID, ek, method, subID string, stripped int) {},
		span:          trace.SpanFromContext(context.Background()),
		maxFrameBytes: 8 << 20,
		inboundMethod: "tools/call",
	})
	if errKind != "" {
		t.Fatalf("errKind=%q", errKind)
	}
	out := rec.Body.String()
	if !strings.HasSuffix(out, `[R]"}}`+"\n\n") || strings.Contains(out, "SECRET") {
		t.Fatalf("redacted large frame missing/leaked: len=%d tail=%q", len(out), out[max(0, len(out)-60):])
	}
}
