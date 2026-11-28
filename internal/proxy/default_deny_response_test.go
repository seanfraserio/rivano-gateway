package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
)

// Under default_action: deny, a request-scoped allow rule authorizes the
// request; the upstream's response to it must reach the client rather than be
// replaced with policy_denied after the side effects already happened.
func defaultDenyRequestScopedAllow(t *testing.T, h *Handler) {
	t.Helper()
	eng, err := policy.NewEngineWithPolicy(config.PolicyConfig{
		DefaultAction: "deny",
		Rules: []config.Rule{{
			ID:     "allow-fs-read",
			Action: "allow",
			When:   config.Match{ToolName: "fs_read", Direction: "client_to_server"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.SwapEngine(eng)
}

func TestProxy_DefaultDeny_RequestScopedAllowReturnsJSONResult(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"file-contents-ok"}]}}`))
	}))
	defer upstream.Close()
	h, _ := buildHandlerWithSSE(t, upstream.URL, nil)
	defaultDenyRequestScopedAllow(t, h)

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/x"}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "file-contents-ok") || strings.Contains(rec.Body.String(), "policy_denied") {
		t.Fatalf("status=%d body=%s, want upstream result", rec.Code, rec.Body.String())
	}
}

func TestProxy_DefaultDeny_RequestScopedAllowReturnsSSEResult(t *testing.T) {
	up := sseUpstream(t, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"sse-contents-ok\"}]}}\n\n")
	h, _ := buildHandlerWithSSE(t, up.URL, nil)
	defaultDenyRequestScopedAllow(t, h)

	rr := serveSSE(h)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "sse-contents-ok") || strings.Contains(rr.Body.String(), "policy_denied") {
		t.Fatalf("status=%d body=%s, want upstream SSE result", rr.Code, rr.Body.String())
	}
}

// Control: without the allow rule the request is still denied before upstream.
func TestProxy_DefaultDeny_NoAllowStillDeniesRequest(t *testing.T) {
	hit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()
	h, _ := buildHandlerWithSSE(t, upstream.URL, nil)
	eng, err := policy.NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	h.SwapEngine(eng)

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 || hit {
		t.Fatalf("status=%d upstreamHit=%v, want 403 and no upstream call", rec.Code, hit)
	}
}
