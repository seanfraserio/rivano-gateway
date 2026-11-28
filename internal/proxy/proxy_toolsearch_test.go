package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
	"go.opentelemetry.io/otel/trace/noop"
)

// buildToolSearchHandler creates a Handler wired with the given index and
// mode but with no upstream configured. Used for synthesize-mode tests where
// no upstream call should occur.
func buildToolSearchHandler(t *testing.T, idx *toolindex.Index, mode string, maxResults int) *Handler {
	t.Helper()
	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	t.Cleanup(func() { logger.Close() })
	return NewHandler(Deps{
		Engine:         eng,
		Audit:          logger,
		Tracer:         noop.NewTracerProvider().Tracer("noop"),
		Upstreams:      map[string]string{},
		Routes:         []config.Route{},
		ToolIndex:      idx,
		ToolSearchMode: mode,
		ToolSearchMax:  maxResults,
	})
}

// buildToolSearchHandlerWithUpstream creates a Handler with a single upstream
// named "primary" using the given upstream URL.
func buildToolSearchHandlerWithUpstream(t *testing.T, idx *toolindex.Index, mode string, upstreamURL string) *Handler {
	t.Helper()
	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	t.Cleanup(func() { logger.Close() })
	return NewHandler(Deps{
		Engine:          eng,
		Audit:           logger,
		Tracer:          noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"primary": upstreamURL},
		Routes:          []config.Route{},
		DefaultUpstream: "primary",
		ToolIndex:       idx,
		ToolSearchMode:  mode,
		ToolSearchMax:   20,
	})
}

// mcpRPC returns a JSON-RPC request for the given method and params.
// toolsListRPC is provided by proxy_oauth_test.go (same package).
func mcpRPC(t *testing.T, method string, params any) *http.Request {
	t.Helper()
	var paramsJSON json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			t.Fatalf("marshal params: %v", err)
		}
		paramsJSON = b
	}
	env := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
	}
	if paramsJSON != nil {
		env["params"] = json.RawMessage(paramsJSON)
	}
	body, _ := json.Marshal(env)
	req := httptest.NewRequest("POST", "/mcp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

// serve sends the request to h and returns the recorded response.
func serve(h *Handler, req *http.Request) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

// newToolsListUpstream creates a test upstream server that responds to
// tools/list with the given tool names.
func newToolsListUpstream(t *testing.T, names []string) *httptest.Server {
	t.Helper()
	tools := make([]map[string]any, len(names))
	for i, n := range names {
		tools[i] = map[string]any{"name": n}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result":  map[string]any{"tools": tools},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// newGenericEchoUpstream creates a test upstream that returns a 200 JSON-RPC
// result for any method (useful for verifying passthrough behavior).
func newGenericEchoUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestProxy_ToolSearch_SynthesizesList verifies that in synthesize mode,
// tools/list returns exactly one tool named "mcp_search" regardless of index
// contents.
func TestProxy_ToolSearch_SynthesizesList(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{
		{Name: "fs_read", Upstream: "fs"},
		{Name: "fs_write", Upstream: "fs"},
	})
	h := buildToolSearchHandler(t, idx, "synthesize", 20)
	rr := serve(h, toolsListRPC(t))

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}

	var resp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v (body=%s)", err, rr.Body.String())
	}
	if len(resp.Result.Tools) != 1 {
		t.Fatalf("expected 1 tool (mcp_search stub), got %d: %+v", len(resp.Result.Tools), resp.Result.Tools)
	}
	if resp.Result.Tools[0].Name != "mcp_search" {
		t.Fatalf("expected mcp_search stub, got %q", resp.Result.Tools[0].Name)
	}
}

// TestProxy_ToolSearch_ResolvesCall verifies that tools/call mcp_search is
// intercepted and returns matching tools from the index.
func TestProxy_ToolSearch_ResolvesCall(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{
		{Name: "fs_read", Description: "Read a file"},
		{Name: "git_log", Description: "Show commit log"},
	})
	h := buildToolSearchHandler(t, idx, "synthesize", 20)

	rpc := mcpRPC(t, "tools/call", map[string]any{
		"name":      "mcp_search",
		"arguments": map[string]any{"query": "read", "limit": 5},
	})
	rr := serve(h, rpc)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "fs_read") {
		t.Fatalf("expected fs_read in response: %s", rr.Body.String())
	}
}

// TestProxy_ToolSearch_ResolvesCall_DefaultLimit verifies that when no limit
// is provided, the default of 10 is used (no crash, valid response).
func TestProxy_ToolSearch_ResolvesCall_DefaultLimit(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{
		{Name: "fs_read", Description: "Read a file"},
	})
	h := buildToolSearchHandler(t, idx, "synthesize", 20)

	rpc := mcpRPC(t, "tools/call", map[string]any{
		"name":      "mcp_search",
		"arguments": map[string]any{"query": "read"},
	})
	rr := serve(h, rpc)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	// Response must be a valid tools/call result with content array.
	if !strings.Contains(rr.Body.String(), `"content"`) {
		t.Fatalf("missing content in response: %s", rr.Body.String())
	}
}

// TestProxy_ToolSearch_MaxResultsCap verifies that the maxResults config
// parameter caps the limit parameter.
func TestProxy_ToolSearch_MaxResultsCap(t *testing.T) {
	idx := toolindex.New()
	tools := make([]toolindex.Tool, 15)
	for i := range tools {
		tools[i] = toolindex.Tool{Name: "tool_", Description: "generic"}
		tools[i].Name = "tool_" + string(rune('a'+i))
	}
	idx.Replace(tools)
	h := buildToolSearchHandler(t, idx, "synthesize", 3) // maxResults=3

	rpc := mcpRPC(t, "tools/call", map[string]any{
		"name":      "mcp_search",
		"arguments": map[string]any{"query": "generic", "limit": 100},
	})
	rr := serve(h, rpc)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	// Extract the text content and parse the inner JSON array.
	var resp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, rr.Body.String())
	}
	if len(resp.Result.Content) == 0 {
		t.Fatalf("no content in response: %s", rr.Body.String())
	}
	var hits []map[string]any
	if err := json.Unmarshal([]byte(resp.Result.Content[0].Text), &hits); err != nil {
		t.Fatalf("unmarshal hits: %v", err)
	}
	if len(hits) > 3 {
		t.Fatalf("maxResults=3 not enforced, got %d hits", len(hits))
	}
}

// TestProxy_ToolSearch_PassthroughMode verifies that in passthrough mode,
// tools/list is NOT synthesized — it falls through to the upstream.
func TestProxy_ToolSearch_PassthroughMode(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{{Name: "fs_read"}})

	upstream := newToolsListUpstream(t, []string{"upstream_real"})
	h := buildToolSearchHandlerWithUpstream(t, idx, "passthrough", upstream.URL)

	rr := serve(h, toolsListRPC(t))

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "upstream_real") {
		t.Fatalf("expected passthrough to upstream (upstream_real), got: %s", rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "mcp_search") {
		t.Fatalf("passthrough mode should not synthesize mcp_search, got: %s", rr.Body.String())
	}
}

// TestProxy_ToolSearch_OtherMethodsPassthrough verifies that even in
// synthesize mode, methods other than tools/list and tools/call mcp_search
// pass through to the upstream.
func TestProxy_ToolSearch_OtherMethodsPassthrough(t *testing.T) {
	idx := toolindex.New()
	idx.Replace(nil)

	upstream := newGenericEchoUpstream(t)
	h := buildToolSearchHandlerWithUpstream(t, idx, "synthesize", upstream.URL)

	rpc := mcpRPC(t, "resources/list", nil)
	rr := serve(h, rpc)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	// The echo upstream returns `"ok":true` — confirms the request was proxied.
	if !strings.Contains(rr.Body.String(), `"ok"`) {
		t.Fatalf("expected upstream echo response, got: %s", rr.Body.String())
	}
}

// TestProxy_ToolSearch_ToolsCallNonSearch verifies that tools/call for a
// non-mcp_search tool is NOT intercepted in synthesize mode; it falls through
// to the upstream routing (404 no_route in this case because no routes are
// configured).
func TestProxy_ToolSearch_ToolsCallNonSearch(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{{Name: "fs_read"}})
	h := buildToolSearchHandler(t, idx, "synthesize", 20) // no upstreams configured

	rpc := mcpRPC(t, "tools/call", map[string]any{
		"name":      "fs_read",
		"arguments": map[string]any{"path": "/etc/hosts"},
	})
	rr := serve(h, rpc)

	// Should not be intercepted — falls to routing which returns 404 (no routes).
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 (no route), got %d body=%s", rr.Code, rr.Body.String())
	}
}

// TestProxy_ToolSearch_DisabledMode verifies that with nil ToolIndex and empty
// mode, behavior is identical to the baseline proxy — no synthesis occurs.
func TestProxy_ToolSearch_DisabledMode(t *testing.T) {
	upstream := newToolsListUpstream(t, []string{"real_tool"})

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine:          eng,
		Audit:           logger,
		Tracer:          noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"primary": upstream.URL},
		Routes:          []config.Route{},
		DefaultUpstream: "primary",
		// ToolIndex: nil (disabled), ToolSearchMode: "" (passthrough default)
	})

	rr := serve(h, toolsListRPC(t))

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "real_tool") {
		t.Fatalf("expected real_tool from upstream, got: %s", rr.Body.String())
	}
}
