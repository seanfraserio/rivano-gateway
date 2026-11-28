//go:build integration

package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

// Two real HTTP listeners, without Docker or external credentials. This is a
// local protocol regression harness, not independent MCP conformance testing.
func TestProxyHTTPProtocolHarness(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Arguments struct {
					Stream bool `json:"stream"`
				} `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		var result any
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "harness-session")
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "local-test-harness", "version": "1"}}
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{"name": "fs_read", "inputSchema": map[string]any{"type": "object"}}}}
		case "tools/call":
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "harness-result"}}}
		default:
			http.Error(w, "unknown method", 400)
			return
		}
		response, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		if err != nil {
			t.Error(err)
			return
		}
		if req.Params.Arguments.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, ": heartbeat\rdata: {\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"elicitation/create\",\"params\":{\"message\":\"HARNESS_FORBIDDEN\"}}\r\r")
			fmt.Fprintf(w, "data: %s\r\r", response)
			w.(http.Flusher).Flush()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(response)
	}))
	defer upstream.Close()
	eng, err := policy.NewEngine([]config.Rule{
		{ID: "deny-delete", Action: "deny", When: config.Match{ToolName: "fs_delete"}},
		{ID: "deny-elicitation", Action: "deny", When: config.Match{Direction: "server_to_client", Method: "elicitation/create"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	logger, err := audit.NewLogger(filepath.Join(t.TempDir(), "audit.jsonl"), 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	h := NewHandler(Deps{Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("harness"), Upstreams: map[string]string{"fs": upstream.URL}, DefaultUpstream: "fs", Routes: []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}}})
	defer h.Close()
	gateway := httptest.NewServer(h)
	defer gateway.Close()
	client := &http.Client{Timeout: 5 * time.Second}
	send := func(t *testing.T, payload string) (int, string, http.Header) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, gateway.URL+"/mcp", bytes.NewBufferString(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body), resp.Header
	}
	t.Run("initialize", func(t *testing.T) {
		status, body, headers := send(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"harness-client","version":"1"}}}`)
		if status != 200 || !strings.Contains(body, "local-test-harness") || !strings.HasPrefix(headers.Get("Mcp-Session-Id"), "v1.") || headers.Get("Mcp-Session-Id") == "harness-session" {
			t.Fatalf("status=%d headers=%v body=%s", status, headers, body)
		}
	})
	t.Run("notification", func(t *testing.T) {
		status, body, _ := send(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		if status != 202 || body != "" {
			t.Fatalf("status=%d body=%s", status, body)
		}
	})
	t.Run("tools-list", func(t *testing.T) {
		status, body, _ := send(t, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		if status != 200 || !strings.Contains(body, "fs_read") {
			t.Fatalf("status=%d body=%s", status, body)
		}
	})
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("tool-call-stream=%t", stream), func(t *testing.T) {
			status, body, headers := send(t, fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fs_read","arguments":{"stream":%t}}}`, stream))
			if status != 200 || !strings.Contains(body, "harness-result") || strings.Contains(body, "HARNESS_FORBIDDEN") {
				t.Fatalf("status=%d body=%s", status, body)
			}
			if stream && !strings.Contains(headers.Get("Content-Type"), "text/event-stream") {
				t.Fatalf("not streaming: %v", headers)
			}
		})
	}
	t.Run("denied-tool-never-reaches-upstream", func(t *testing.T) {
		before := calls.Load()
		status, body, _ := send(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fs_delete","arguments":{}}}`)
		if status == 200 || calls.Load() != before {
			t.Fatalf("status=%d upstream delta=%d body=%s", status, calls.Load()-before, body)
		}
	})
}
