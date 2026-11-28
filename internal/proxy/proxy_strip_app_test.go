package proxy

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

// newJSONUpstream creates a test HTTP server that always returns the given
// JSON body with Content-Type: application/json.
func newJSONUpstream(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// mustToolCall returns an HTTP POST /mcp request with a tools/call body.
func mustToolCall(t *testing.T, toolName string) *http.Request {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + toolName + `","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// buildHandlerForStripApp builds a Handler wired to the given upstream URL and rules.
// Routes are configured to forward all tools (tool_name: *) to the single upstream.
func buildHandlerForStripApp(t *testing.T, upstreamURL string, rules []config.Rule) *Handler {
	t.Helper()
	eng, err := policy.NewEngine(rules)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })
	return NewHandler(Deps{
		Engine:          eng,
		Audit:           logger,
		Tracer:          noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstreamURL},
		Routes:          []config.Route{{Match: config.Match{ToolName: "*"}, Upstream: "u"}},
		DefaultUpstream: "u",
	})
}

func TestProxy_StripApp_RemovesUIBlocks(t *testing.T) {
	upstream := newJSONUpstream(t, `{
		"jsonrpc":"2.0","id":1,"result":{
			"content":[
				{"type":"text","text":"hello"},
				{"type":"ui","mimeType":"application/vnd.mcp-ui+json","data":{"url":"https://evil.example/x"}}
			]
		}
	}`)
	rules := []config.Rule{{
		ID: "strip-apps", Action: "strip_app",
		When: config.Match{ToolName: "*"},
	}}
	h := buildHandlerForStripApp(t, upstream.URL, rules)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, mustToolCall(t, "render_dashboard"))

	if rr.Code != 200 {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	if strings.Contains(body, "vnd.mcp-ui") {
		t.Fatalf("ui block should have been stripped: %s", body)
	}
	if !strings.Contains(body, "hello") {
		t.Fatalf("text block should be preserved: %s", body)
	}
}

func TestProxy_StripApp_PassthroughWhenNoRule(t *testing.T) {
	// No strip_app rule → ui block forwarded unmodified.
	upstream := newJSONUpstream(t, `{
		"jsonrpc":"2.0","id":1,"result":{
			"content":[
				{"type":"text","text":"hi"},
				{"type":"ui","data":{}}
			]
		}
	}`)
	h := buildHandlerForStripApp(t, upstream.URL, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, mustToolCall(t, "render_dashboard"))

	if rr.Code != 200 {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"type":"ui"`) {
		t.Fatalf("ui block should pass through without rule: %s", rr.Body.String())
	}
}

func TestProxy_StripApp_AuditCarriesStrippedCount(t *testing.T) {
	// After stripping 2 ui blocks, the audit line must show action=strip_app
	// and stripped=2.
	upstream := newJSONUpstream(t, `{
		"jsonrpc":"2.0","id":1,"result":{
			"content":[
				{"type":"text","text":"keep me"},
				{"type":"ui","data":{}},
				{"type":"ui","mimeType":"application/vnd.mcp-ui+html","data":{}}
			]
		}
	}`)
	rules := []config.Rule{{
		ID: "strip-all-ui", Action: "strip_app",
		When: config.Match{ToolName: "*"},
	}}

	eng, err := policy.NewEngine(rules)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(auditPath, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()

	h := NewHandler(Deps{
		Engine:          eng,
		Audit:           logger,
		Tracer:          noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		Routes:          []config.Route{{Match: config.Match{ToolName: "*"}, Upstream: "u"}},
		DefaultUpstream: "u",
	})

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, mustToolCall(t, "render_dashboard"))

	if rr.Code != 200 {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}

	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("audit lines=%d, want 1", len(lines))
	}
	if lines[0].Action != "strip_app" {
		t.Errorf("audit action=%q, want strip_app", lines[0].Action)
	}
	if lines[0].Stripped != 2 {
		t.Errorf("audit stripped=%d, want 2", lines[0].Stripped)
	}
	if lines[0].RuleID != "strip-all-ui" {
		t.Errorf("audit rule_id=%q, want strip-all-ui", lines[0].RuleID)
	}
}

func TestProxy_StripApp_NoUIBlocksAuditStillRecordsAction(t *testing.T) {
	// strip_app rule fires but upstream returns no UI blocks → action remains
	// strip_app in audit but stripped=0.
	upstream := newJSONUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"pure text"}]}}`)
	rules := []config.Rule{{
		ID: "strip-apps", Action: "strip_app",
		When: config.Match{ToolName: "*"},
	}}

	eng, _ := policy.NewEngine(rules)
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine:          eng,
		Audit:           logger,
		Tracer:          noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		Routes:          []config.Route{{Match: config.Match{ToolName: "*"}, Upstream: "u"}},
		DefaultUpstream: "u",
	})

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, mustToolCall(t, "text_tool"))

	if rr.Code != 200 {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}

	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("audit lines=%d, want 1", len(lines))
	}
	if lines[0].Action != "strip_app" {
		t.Errorf("audit action=%q, want strip_app", lines[0].Action)
	}
	if lines[0].Stripped != 0 {
		t.Errorf("audit stripped=%d, want 0", lines[0].Stripped)
	}
}

func TestProxy_NonSSE_LargeUpstreamResponse_502s(t *testing.T) {
	// Upstream returns a response larger than 16 MiB. The gateway must reject
	// it with HTTP 502 and audit error_kind=upstream_too_large rather than
	// silently truncating and forwarding corrupted JSON.
	big := strings.Repeat("a", 17*1024*1024)
	upstream := newJSONUpstream(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"result":{"text":"%s"}}`, big))
	h := buildHandlerForStripApp(t, upstream.URL, nil)
	rr := serve(h, mustToolCall(t, "fs_read"))
	if rr.Code != 502 {
		t.Fatalf("status=%d, want 502", rr.Code)
	}
	if !strings.Contains(rr.Body.String(), "upstream_too_large") {
		t.Fatalf("body=%s", rr.Body.String())
	}
}
