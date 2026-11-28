package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
)

func TestProxy_StripAppBeforeResponseRedaction(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{false: "json", true: "sse"}[stream], func(t *testing.T) {
			payload := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"ui","text":"interactive"},{"type":"text","text":"SECRET"}]}}`
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if stream {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write([]byte("data: " + payload + "\n\n"))
				} else {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(payload))
				}
			}))
			defer up.Close()
			h, _ := buildHandlerWithSSE(t, up.URL, []config.Rule{
				{ID: "strip", Action: "strip_app", When: config.Match{Direction: "client_to_server"}},
				{ID: "redact", Action: "redact", When: config.Match{Direction: "server_to_client"}, Redact: []config.RedactRule{{Regex: "SECRET", Replacement: "MASKED"}}},
			})
			rr := serveSSE(h)
			if rr.Code != 200 || !strings.Contains(rr.Body.String(), "MASKED") || strings.Contains(rr.Body.String(), "SECRET") {
				t.Fatalf("incorrect redaction: %d %s", rr.Code, rr.Body.String())
			}
			if strings.Contains(rr.Body.String(), `"type":"ui"`) {
				t.Fatalf("UI content escaped stripping: %s", rr.Body.String())
			}
		})
	}
}

func TestProxy_SynthesizedResponseDeny(t *testing.T) {
	h, _ := buildHandlerWithSSE(t, "http://unused", []config.Rule{{ID: "deny-responses", Action: "deny", When: config.Match{Direction: "server_to_client"}}})
	h.toolSearchMode = "synthesize"
	h.SwapToolIndex(toolindex.New())
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	if rr.Code != 403 {
		t.Fatalf("response deny skipped: status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestProxy_RejectsCaseVariantMethod(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var obj map[string]any
		if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": obj["method"]})
	}))
	defer up.Close()
	h, _ := buildHandlerWithSSE(t, up.URL, nil)
	eng, err := policy.NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	h.SwapEngine(eng)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"ping","params":{"name":"fs_delete","arguments":{}}}`)))
	if rr.Code != 400 {
		t.Fatalf("default-deny bypass: status=%d upstream lowercase method=%s", rr.Code, rr.Body.String())
	}
}
