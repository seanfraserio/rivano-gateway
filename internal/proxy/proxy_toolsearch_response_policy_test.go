package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/mcp"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
)

func TestToolSearchOutboundPolicy(t *testing.T) {
	for _, version := range []string{"", mcp.StatelessRevision} {
		for _, method := range []string{"tools/list", "tools/call"} {
			for _, action := range []string{"deny", "redact", "rate_limit", "guardrail"} {
				t.Run(version+"/"+method+"/"+action, func(t *testing.T) {
					rule := config.Rule{ID: "outbound", Action: action, When: config.Match{Direction: "server_to_client"},
						Redact: []config.RedactRule{{Regex: "Search|SECRET", Replacement: "MASKED"}}, TokensPerSecond: 0.0001, Burst: 1, Guardrail: "g"}
					h, auditPath := buildHandlerWithSSE(t, "", []config.Rule{rule})
					h.upstreams = map[string]string{} // synthesis must not require a route or upstream
					idx := toolindex.New()
					idx.Replace([]toolindex.Tool{{Name: "fs_read", Description: "SECRET"}})
					h.toolSearchMode = "synthesize"
					h.SwapToolIndex(idx)
					if action == "guardrail" {
						webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							var got guardrail.Request
							if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
								t.Error(err)
							}
							if got.Direction != "server_to_client" || got.Method != method || !mcp.IsResponse(got.Body) {
								t.Errorf("wrong guardrail request: %+v", got)
							}
							w.Header().Set("Content-Type", "application/json")
							_, _ = w.Write([]byte(`{"action":"reject"}`))
						}))
						defer webhook.Close()
						reg, err := guardrail.NewRegistry([]config.GuardrailEndpoint{{Name: "g", URL: webhook.URL, Timeout: time.Second}})
						if err != nil {
							t.Fatal(err)
						}
						h.SwapGuardrails(reg)
					}
					send := func() *httptest.ResponseRecorder {
						var params any
						if method == "tools/call" {
							params = map[string]any{"name": "mcp_search", "arguments": map[string]any{"query": "SECRET"}}
						}
						req := mcpRPC(t, method, params)
						req.Header.Set("MCP-Protocol-Version", version)
						return serve(h, req)
					}
					rr := send()
					wantStatus := http.StatusForbidden
					wantAction := "deny"
					switch action {
					case "redact":
						wantStatus = http.StatusOK
						wantAction = "redact"
						if !strings.Contains(rr.Body.String(), "MASKED") || strings.Contains(rr.Body.String(), "SECRET") {
							t.Errorf("redaction missing: %s", rr.Body.String())
						}
					case "rate_limit":
						if rr.Code != http.StatusOK {
							t.Fatalf("first metered response: %d %s", rr.Code, rr.Body.String())
						}
						rr = send()
						wantStatus = http.StatusTooManyRequests
						wantAction = "rate_limit_blocked"
					}
					if rr.Code != wantStatus {
						t.Errorf("status=%d want=%d body=%s", rr.Code, wantStatus, rr.Body.String())
					}
					entries := readAuditLinesFromPath(t, auditPath)
					if len(entries) == 0 {
						t.Fatal("missing audit")
					}
					entry := entries[len(entries)-1]
					if entry.Action != wantAction || entry.RuleID != "outbound" {
						t.Errorf("wrong audit: %+v", entry)
					}
					if action == "guardrail" && (entry.GuardrailName != "g" || entry.GuardrailVerdict != "reject") {
						t.Errorf("missing guardrail audit: %+v", entry)
					}
				})
			}
		}
	}
}

func TestToolSearchOutboundGuardrailMask(t *testing.T) {
	h, _ := buildHandlerWithSSE(t, "", nil)
	eng, err := policy.NewEngine([]config.Rule{{ID: "mask", Action: "guardrail", Guardrail: "g", When: config.Match{Direction: "server_to_client"}}})
	if err != nil {
		t.Fatal(err)
	}
	h.SwapEngine(eng)
	h.toolSearchMode = "synthesize"
	h.SwapToolIndex(toolindex.New())
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"mask","body":{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}}`))
	}))
	defer webhook.Close()
	reg, err := guardrail.NewRegistry([]config.GuardrailEndpoint{{Name: "g", URL: webhook.URL, Timeout: time.Second}})
	if err != nil {
		t.Fatal(err)
	}
	h.SwapGuardrails(reg)
	rr := serve(h, toolsListRPC(t))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"tools":[]`) {
		t.Fatalf("mask not applied: %d %s", rr.Code, rr.Body.String())
	}
}
