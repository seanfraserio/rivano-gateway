package policy

import (
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

// M1 defense-in-depth: an engine constructed with no explicit default_action
// must fail closed, matching the config-load default. Only config.Load's
// explicit "deny" default should be load-bearing, but if any future call site
// bypasses Load, the engine itself must not silently become an open proxy.
func TestNewEngineWithPolicy_EmptyDefaultActionFailsClosed(t *testing.T) {
	eng, err := NewEngineWithPolicy(config.PolicyConfig{})
	if err != nil {
		t.Fatal(err)
	}
	d := eng.Evaluate("s1", envelope(t, "tools/call", "fs_read"), "client_to_server", nil)
	if d.Action != "deny" {
		t.Fatalf("Action=%q, want deny (empty default_action must fail closed)", d.Action)
	}
}

// NewEngine is the documented allow-everything test convenience; its contract
// must survive the fail-closed change above by setting allow explicitly.
func TestNewEngine_NilRulesStillAllowsEverything(t *testing.T) {
	eng, err := NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	d := eng.Evaluate("s1", envelope(t, "tools/call", "fs_read"), "client_to_server", nil)
	if d.Action != "allow" {
		t.Fatalf("Action=%q, want allow (NewEngine contract)", d.Action)
	}
}

// A matched guardrail rule must yield a pure Decision: the endpoint name from
// the rule and nothing else — the engine performs no I/O and no mutation, so
// MutatedBody must stay empty. Executing the webhook callout is the proxy's
// job; the engine only carries the endpoint reference. Before the guardrail
// case existed this fell through to the default action, a silent allow under
// NewEngine's allow default.
func TestEngine_GuardrailDecision(t *testing.T) {
	eng, err := NewEngine([]config.Rule{{
		ID: "g1", Action: "guardrail", Guardrail: "pii",
		When: config.Match{ToolPrefix: "fs_"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	d := eng.Evaluate("s1", envelope(t, "tools/call", "fs_write"), "client_to_server", nil)
	if d.Action != "guardrail" {
		t.Fatalf("Action=%q, want guardrail", d.Action)
	}
	if d.RuleID != "g1" {
		t.Errorf("RuleID=%q, want g1", d.RuleID)
	}
	if d.Guardrail != "pii" {
		t.Errorf("Guardrail=%q, want pii", d.Guardrail)
	}
	if len(d.MutatedBody) != 0 {
		t.Errorf("MutatedBody=%q, want empty (engine performs no mutation)", d.MutatedBody)
	}
}

func TestEngine_ToolGlobWithSlashes(t *testing.T) {
	cases := []struct {
		name       string
		glob       string
		tool       string
		wantAction string
	}{
		{name: "contains_with_slash", glob: "*delete*", tool: "github/delete_repo", wantAction: "deny"},
		{name: "contains_no_match", glob: "*delete*", tool: "github/list_repos", wantAction: "allow"},
		{name: "star_matches_slash", glob: "*", tool: "fs/read", wantAction: "deny"},
		{name: "prefix_star_matches_nested_slashes", glob: "github/*", tool: "github/repos/delete", wantAction: "deny"},
		{name: "prefix_star_mismatch", glob: "github/*", tool: "gitlab/delete_repo", wantAction: "allow"},
		{name: "question_mark_matches_slash", glob: "a?b", tool: "a/b", wantAction: "deny"},
		{name: "negated_char_class_matches_slash", glob: "a[^x]b", tool: "a/b", wantAction: "deny"},
		{name: "char_class_includes_slash", glob: `a[/\-]b`, tool: "a/b", wantAction: "deny"},
		{name: "char_range_includes_slash", glob: "a[.-0]b", tool: "a/b", wantAction: "deny"},
		{name: "escaped_star_does_not_match_slash", glob: `a\*b`, tool: "a/b", wantAction: "allow"},
		{name: "escaped_star_matches_literal", glob: `a\*b`, tool: "a*b", wantAction: "deny"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := NewEngine([]config.Rule{{
				ID: "r1", Action: "deny", When: config.Match{ToolGlob: tc.glob},
			}})
			if err != nil {
				t.Fatalf("NewEngine(glob=%q): %v", tc.glob, err)
			}
			d := eng.Evaluate("s1", envelope(t, "tools/call", tc.tool), "client_to_server", nil)
			if d.Action != tc.wantAction {
				t.Fatalf("glob=%q tool=%q: Action=%q, want %q", tc.glob, tc.tool, d.Action, tc.wantAction)
			}
		})
	}

	if _, err := NewEngine([]config.Rule{{ID: "bad", Action: "deny", When: config.Match{ToolGlob: "["}}}); err == nil {
		t.Fatal("NewEngine with invalid tool_glob: want error, got nil")
	}
}
