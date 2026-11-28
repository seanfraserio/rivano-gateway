package proxy

import (
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
)

func TestSSEGuardrailUnsupportedPosture(t *testing.T) {
	for _, tc := range []struct {
		name   string
		open   bool
		action string
	}{
		{"closed", false, "deny_frame"},
		{"open", true, "allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := sseUpstream(t, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"sample\"}\n\n")
			h, path := buildHandlerWithSSE(t, up.URL, []config.Rule{{ID: "inspect", Action: "guardrail", Guardrail: "g", When: config.Match{Direction: "server_to_client"}}})
			reg, err := guardrail.NewRegistry([]config.GuardrailEndpoint{{Name: "g", FailOpen: &tc.open}})
			if err != nil {
				t.Fatal(err)
			}
			h.SwapGuardrails(reg)
			body := serveSSE(h).Body.String()
			if strings.Contains(body, "sample") != tc.open || (!tc.open && (!strings.Contains(body, "policy_denied") || !strings.Contains(body, `"id":1`))) {
				t.Fatalf("unexpected response: %s", body)
			}
			entries := readAuditLinesFromPath(t, path)
			if len(entries) != 2 || entries[0].Action != tc.action || entries[0].ErrorKind != "guardrail_unsupported_sse" || entries[0].RuleID != "inspect" {
				t.Fatalf("unexpected audit: %+v", entries)
			}
		})
	}
}
