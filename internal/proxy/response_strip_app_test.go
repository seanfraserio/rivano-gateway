package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/telemetry"
)

func TestResponseStripAppAcrossTransports(t *testing.T) {
	for _, transport := range []string{"json", "sse"} {
		for _, mode := range []string{"outbound", "inbound", "both", "inbound then redact"} {
			for _, ui := range []bool{true, false} {
				t.Run(transport+"/"+mode+"/ui="+map[bool]string{true: "yes", false: "no"}[ui], func(t *testing.T) {
					content := `{"type":"text","text":"safe SECRET"}`
					wantCount := 0
					if ui {
						content += `,{"type":"ui","text":"forbidden-ui"},{"type":"resource","mimeType":"application/vnd.mcp-ui+html","data":{}}`
						wantCount = 2
					}
					payload := `{"jsonrpc":"2.0","id":1,"result":{"content":[` + content + `]}}`
					up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if transport == "sse" {
							w.Header().Set("Content-Type", "text/event-stream")
							_, _ = w.Write([]byte("data: " + payload + "\n\n"))
						} else {
							w.Header().Set("Content-Type", "application/json")
							_, _ = w.Write([]byte(payload))
						}
					}))
					t.Cleanup(up.Close)
					var rules []config.Rule
					if mode != "outbound" {
						rules = append(rules, config.Rule{ID: "strip-in", Action: "strip_app", When: config.Match{Direction: "client_to_server"}})
					}
					if mode == "outbound" || mode == "both" {
						rules = append(rules, config.Rule{ID: "strip-out", Action: "strip_app", When: config.Match{Direction: "server_to_client"}})
					}
					if mode == "inbound then redact" {
						rules = append(rules, config.Rule{ID: "redact-out", Action: "redact", When: config.Match{Direction: "server_to_client"}, Redact: []config.RedactRule{{Regex: "SECRET", Replacement: "MASKED"}}})
					}
					h, auditPath := buildHandlerWithSSE(t, up.URL, rules)
					tracer, spans := recordingTracer(t)
					h.tracer = tracer
					rr := serveSSE(h)
					out := rr.Body.String()
					if strings.Contains(out, "forbidden-ui") || strings.Contains(out, "vnd.mcp-ui") || !strings.Contains(out, "safe") {
						t.Errorf("strip output: %s", out)
					}
					if mode == "inbound then redact" && (strings.Contains(out, "SECRET") || !strings.Contains(out, "MASKED")) {
						t.Errorf("redact output: %s", out)
					}
					count, stripEntries := 0, 0
					outbound := false
					for _, e := range readAuditLinesFromPath(t, auditPath) {
						count += e.Stripped
						if e.Action == "strip_app" && (transport == "json" || e.Direction == "server_to_client") {
							stripEntries++
						}
						if e.Action == "strip_app" && e.RuleID == "strip-out" {
							outbound = true
						}
					}
					if count != wantCount {
						t.Errorf("audit stripped=%d want %d (count each removed block once)", count, wantCount)
					}
					if mode != "inbound then redact" && stripEntries != 1 {
						t.Errorf("strip audit entries=%d want 1", stripEntries)
					}
					if (mode == "outbound" || mode == "both") && !outbound {
						t.Error("missing outbound strip rule audit")
					}
					spanCount := int64(0)
					for _, s := range spans.Ended() {
						for _, a := range s.Attributes() {
							if string(a.Key) == telemetry.AttrAppStripped {
								spanCount += a.Value.AsInt64()
							}
						}
					}
					if spanCount != int64(wantCount) {
						t.Errorf("span stripped=%d want %d", spanCount, wantCount)
					}
				})
			}
		}
	}
}
