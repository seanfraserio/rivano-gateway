package policy

import (
	"encoding/json"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/mcp"
)

func TestToolRegexGroupBreakoutDoesNotWidenAllow(t *testing.T) {
	eng, err := NewEngineWithPolicy(config.PolicyConfig{
		DefaultAction: "deny",
		Rules: []config.Rule{{
			ID:     "read-only",
			Action: "allow",
			When:   config.Match{ToolRegex: `)|read|(`},
		}},
	})
	// Rejection is the safe outcome: the pattern is not a valid regex until it
	// is spliced into the anchor wrapper.
	if err != nil {
		return
	}
	params, err := json.Marshal(map[string]string{"name": "zzzz"})
	if err != nil {
		t.Fatal(err)
	}
	env := mcp.ResponseEnvelope("tools/call", params, nil)
	if dec := eng.Evaluate("user", env, "client_to_server", nil); dec.Action != "deny" {
		t.Fatalf("group-closing tool regex allowed %q with action %s", "zzzz", dec.Action)
	}
}

func TestToolRegexRequiresFullName(t *testing.T) {
	for _, pattern := range []string{`read|list`, `^read|list$`, `^read|list`, `read|list$`, `(?m)^read|list$`, `(?i)read|list`, `(?:read|list)`} {
		t.Run(pattern, func(t *testing.T) {
			eng, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny", Rules: []config.Rule{{ID: "read-only", Action: "allow", When: config.Match{ToolRegex: pattern}}}})
			if err != nil {
				t.Fatal(err)
			}
			for _, tool := range []string{"read", "list", "read_and_delete", "delete_list", "read\nother"} {
				params, err := json.Marshal(map[string]string{"name": tool})
				if err != nil {
					t.Fatal(err)
				}
				env := mcp.ResponseEnvelope("tools/call", params, nil)
				want := "deny"
				if tool == "read" || tool == "list" {
					want = "allow"
				}
				if dec := eng.Evaluate("user", env, "client_to_server", nil); dec.Action != want {
					t.Errorf("tool %q: got %s want %s", tool, dec.Action, want)
				}
			}
		})
	}
}
