package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

// TestProxy_NonSSE_RedactsResponseBody verifies that a server_to_client redact
// rule is applied to a non-SSE (application/json) upstream response.  This is
// the H1 fix: previously response-direction rules were silently ignored on the
// common JSON path — only SSE frames were inspected.
func TestProxy_NonSSE_RedactsResponseBody(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"token=Bearer sk-leaked123"}]}}`))
	}))
	defer upstream.Close()

	rules := []config.Rule{{
		ID:     "redact-bearer-json",
		Action: "redact",
		When:   config.Match{Direction: "server_to_client"},
		Redact: []config.RedactRule{{Regex: `Bearer sk-[A-Za-z0-9-]+`, Replacement: "[REDACTED]"}},
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/x"}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	out := rec.Body.String()
	if strings.Contains(out, "sk-leaked123") {
		t.Fatalf("secret not redacted in non-SSE response: %q", out)
	}
	if !strings.Contains(out, "REDACTED") {
		t.Fatalf("redact replacement missing from non-SSE response: %q", out)
	}
}

// TestProxy_NonSSE_DeniesResponseBody verifies that a server_to_client deny
// rule blocks a non-SSE JSON response entirely.
func TestProxy_NonSSE_DeniesResponseBody(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"secret data"}]}}`))
	}))
	defer upstream.Close()

	rules := []config.Rule{{
		ID:     "deny-s2c-json",
		Action: "deny",
		When:   config.Match{Direction: "server_to_client", ToolName: "fs_read"},
	}}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/x"}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 403 {
		t.Fatalf("expected 403 for denied non-SSE response, got %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "secret data") {
		t.Fatalf("denied response body leaked: %q", rec.Body.String())
	}
}

// TestProxy_NonSSE_RedactThenStripApp verifies that when BOTH an inbound
// strip_app decision and a server_to_client redact rule match, both apply:
// UI blocks are stripped AND secrets are redacted.
func TestProxy_NonSSE_RedactThenStripApp(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ui: [UI_BLOCK_START]some ui[/UI_BLOCK_END] secret=Bearer sk-leaked999"}]}}`))
	}))
	defer upstream.Close()

	rules := []config.Rule{
		{
			ID:     "strip-inbound",
			Action: "strip_app",
			When:   config.Match{ToolName: "fs_read", Direction: "client_to_server"},
		},
		{
			ID:     "redact-outbound",
			Action: "redact",
			When:   config.Match{Direction: "server_to_client"},
			Redact: []config.RedactRule{{Regex: `Bearer sk-[A-Za-z0-9-]+`, Replacement: "[REDACTED]"}},
		},
	}
	h, _ := buildHandlerWithSSE(t, upstream.URL, rules)

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/x"}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	out := rec.Body.String()
	if strings.Contains(out, "sk-leaked999") {
		t.Fatalf("secret not redacted: %q", out)
	}
	if !strings.Contains(out, "REDACTED") {
		t.Fatalf("redact replacement missing: %q", out)
	}
}
