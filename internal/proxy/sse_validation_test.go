package proxy

import (
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestSSERejectsMalformedProtocolData(t *testing.T) {
	for name, payload := range map[string]string{
		"case alias":      `{"jsonrpc":"2.0","id":2,"method":"elicitation/create","Method":"ping","params":{"message":"forbidden"}}`,
		"duplicate":       `{"jsonrpc":"2.0","id":2,"method":"elicitation/create","method":"ping","params":{"message":"forbidden"}}`,
		"malformed":       `{"jsonrpc":"2.0","method":"elicitation/create","params":"forbidden"`,
		"invalid version": `{"jsonrpc":"1.0","method":"elicitation/create","params":{"message":"forbidden"}}`,
		"non protocol":    `forbidden`,
	} {
		t.Run(name, func(t *testing.T) {
			for _, ending := range []string{"\n\n", ""} {
				up := sseUpstream(t, "data: "+payload+ending)
				h, auditPath := buildHandlerWithSSE(t, up.URL, nil)
				rr := serveSSE(h)
				if strings.Contains(rr.Body.String(), "forbidden") {
					t.Errorf("malformed protocol data forwarded: %s", rr.Body.String())
				}
				found := false
				for _, e := range readAuditLinesFromPath(t, auditPath) {
					if e.Action == "deny_frame" && e.ErrorKind == "invalid_upstream_protocol" && e.Direction == "server_to_client" {
						found = true
					}
				}
				if !found {
					t.Error("missing malformed-frame rejection audit")
				}
			}
		})
	}
}

func TestSSEProtocolAndControlFrames(t *testing.T) {
	body := ": keepalive\n\nid: 42\n\nretry: 1000\n\n" +
		"data: {\"jsonrpc\":\"2.0\",\"method\":\"elicitation/create\",\"params\":{\"message\":\"forbidden\"}}\n\n" +
		"data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[]}}\n\n"
	up := sseUpstream(t, body)
	h, _ := buildHandlerWithSSE(t, up.URL, []config.Rule{{ID: "deny-elicitation", Action: "deny", When: config.Match{Direction: "server_to_client", Method: "elicitation/create"}}})
	out := serveSSE(h).Body.String()
	for _, want := range []string{": keepalive\n\n", "id: 42\n\n", "retry: 1000\n\n", `"result":{"content":[]}`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing control %q in %q", want, out)
		}
	}
	if strings.Contains(out, "forbidden") {
		t.Errorf("canonical denied request forwarded: %s", out)
	}
}
