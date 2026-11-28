package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestResponseValidationPreservesEmptyNotificationAcknowledgement(t *testing.T) {
	for _, status := range []int{http.StatusAccepted, http.StatusNoContent} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
			t.Cleanup(up.Close)
			h, _ := buildHandlerWithSSE(t, up.URL, nil)
			rr := httptest.NewRecorder()
			req := httptest.NewRequestWithContext(t.Context(), "POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","method":"notifications/initialized"}`))
			h.ServeHTTP(rr, req)
			if rr.Code != status || rr.Body.Len() != 0 {
				t.Fatalf("notification ack: status=%d body=%s", rr.Code, rr.Body.String())
			}
			// A call requiring a response must not use the notification exception.
			if call := serveSSE(h); call.Code != http.StatusBadGateway {
				t.Fatalf("missing call response accepted: %d", call.Code)
			}
		})
	}
}

func TestResponseValidationAcrossTransports(t *testing.T) {
	cases := []struct {
		name, payload string
		valid, denied bool
	}{
		{"canonical input required", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":[{"method":"elicitation/create"}]}}`, true, true},
		{"canonical task", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","taskId":"a"}}`, true, false},
		{"error", `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"failed","data":{"ResultType":1,"resultType":2}}}`, true, false},
		{"legacy content", `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}],"structuredContent":{"resultType":1,"ResultType":2,"taskId":3,"TaskId":4}}}`, true, false},
		{"opaque content data", `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","mimeType":"application/json","data":{"resultType":"input_required","ResultType":"complete","taskId":"a","TaskId":"b","x":1,"x":2}}]}}`, true, false},
		{"cacheable", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":60000,"cacheScope":"public","tools":[]}}`, true, false},
		{"resultType alias", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","ResultType":"complete","inputRequests":[]}}`, false, false},
		{"resultType duplicate", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","resultType":"complete"}}`, false, false},
		{"taskId alias", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","taskId":"a","TaskId":"b"}}`, false, false},
		{"taskId duplicate", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","taskId":"a","taskId":"b"}}`, false, false},
		{"result alias", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required"},"Result":{"resultType":"complete"}}`, false, false},
		{"result duplicate", `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required"},"result":{"resultType":"complete"}}`, false, false},
		{"id alias", `{"jsonrpc":"2.0","id":1,"ID":2,"result":{}}`, false, false},
		{"jsonrpc alias", `{"jsonrpc":"2.0","JSONRPC":"2.0","id":1,"result":{}}`, false, false},
		{"result and error", `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1}}`, false, false},
		{"content alias", `{"jsonrpc":"2.0","id":1,"result":{"content":[],"Content":[]}}`, false, false},
		{"request response hybrid", `{"jsonrpc":"2.0","id":1,"method":"ping","result":{"resultType":"input_required"}}`, false, false},
		{"block type alias", `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"ui","Type":"text"}]}}`, false, false},
		{"block mime alias", `{"jsonrpc":"2.0","id":1,"result":{"content":[{"mimeType":"application/vnd.mcp-ui","MimeType":"text/plain"}]}}`, false, false},
		{"cache scope alias", `{"jsonrpc":"2.0","id":1,"result":{"cacheScope":"private","CacheScope":"public"}}`, false, false},
	}
	for _, transport := range []string{"json", "sse"} {
		for _, tc := range cases {
			t.Run(transport+"/"+tc.name, func(t *testing.T) {
				up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if transport == "sse" {
						w.Header().Set("Content-Type", "text/event-stream")
						_, _ = w.Write([]byte("data: " + tc.payload + "\n\n"))
					} else {
						w.Header().Set("Content-Type", "application/json")
						_, _ = w.Write([]byte(tc.payload))
					}
				}))
				t.Cleanup(up.Close)
				h, auditPath := buildHandlerWithSSE(t, up.URL, []config.Rule{{ID: "deny-input", Action: "deny", When: config.Match{Direction: "server_to_client", ResultType: "input_required"}}})
				h.taskAffinity.Store(newTaskAffinity(10, time.Hour, time.Now))
				rr := serveSSE(h)
				if tc.valid && !tc.denied {
					if !strings.Contains(rr.Body.String(), tc.payload) {
						t.Fatalf("valid response changed: %s", rr.Body.String())
					}
				} else {
					if strings.Contains(rr.Body.String(), tc.payload) {
						t.Errorf("unsafe response forwarded: %s", rr.Body.String())
					}
					if transport == "json" && !tc.valid && rr.Code != http.StatusBadGateway {
						t.Errorf("invalid JSON status=%d want 502", rr.Code)
					}
				}
				if !tc.valid {
					found := false
					for _, e := range readAuditLinesFromPath(t, auditPath) {
						if e.ErrorKind == "invalid_upstream_protocol" {
							found = true
						}
						if e.TaskHandle != "" {
							t.Errorf("invalid response learned task handle: %s", e.TaskHandle)
						}
					}
					if !found {
						t.Error("missing protocol rejection audit")
					}
				}
			})
		}
	}
}
