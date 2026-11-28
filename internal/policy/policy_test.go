package policy

import (
	"fmt"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/mcp"
)

func envelope(t *testing.T, method, tool string) *mcp.Envelope {
	t.Helper()
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{"name":"` + tool + `","arguments":{}}}`)
	e, err := mcp.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestEngine_deny(t *testing.T) {
	rules := []config.Rule{{ID: "deny-shell", Action: "deny", When: config.Match{ToolName: "shell_exec"}}}
	e, err := NewEngine(rules)
	if err != nil {
		t.Fatal(err)
	}
	d := e.Evaluate("sess1", envelope(t, "tools/call", "shell_exec"), "client_to_server", nil)
	if d.Action != "deny" || d.RuleID != "deny-shell" {
		t.Errorf("decision=%+v", d)
	}
}

func TestEngine_defaultAllow(t *testing.T) {
	e, _ := NewEngine(nil)
	d := e.Evaluate("sess1", envelope(t, "tools/call", "anything"), "client_to_server", nil)
	if d.Action != "allow" {
		t.Errorf("decision=%+v", d)
	}
}

func TestEngine_defaultDenyBlocksUnmatched(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	d := e.Evaluate("sess1", envelope(t, "tools/call", "fs_write"), "client_to_server", nil)
	if d.Action != "deny" || d.RuleID != "default_deny" {
		t.Errorf("decision=%+v, want deny/default_deny", d)
	}
}

func TestEngine_defaultDenyAllowsUnmatchedProtocolMethods(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny"})
	if err != nil {
		t.Fatal(err)
	}

	for _, method := range []string{"initialize", "tools/list", "resources/list", "prompts/list", "ping"} {
		raw := []byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{}}`)
		env, parseErr := mcp.Parse(raw)
		if parseErr != nil {
			t.Fatalf("mcp.Parse(%q): %v", method, parseErr)
		}
		if dec := e.Evaluate("sess1", env, "client_to_server", nil); dec.Action != "allow" || dec.RuleID != "" {
			t.Fatalf("%s decision=%+v, want implicit allow", method, dec)
		}
	}
}

func TestEngine_defaultDenyBlocksDataAccessMethods(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny"})
	if err != nil {
		t.Fatal(err)
	}

	// Non-tools/call data-access methods must be fail-closed under default-deny:
	// they can read or exfiltrate data just like tools/call. Previously only
	// tools/call was denied, so these leaked through (SEC-1).
	for _, method := range []string{"resources/read", "resources/subscribe", "prompts/get", "completion/complete"} {
		raw := []byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{}}`)
		env, parseErr := mcp.Parse(raw)
		if parseErr != nil {
			t.Fatalf("mcp.Parse(%q): %v", method, parseErr)
		}
		if dec := e.Evaluate("sess1", env, "client_to_server", nil); dec.Action != "deny" || dec.RuleID != "default_deny" {
			t.Fatalf("%s decision=%+v, want deny/default_deny", method, dec)
		}
	}
}

func TestEngine_defaultDenyAllowsKnownProtocolNotificationsOnly(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny"})
	if err != nil {
		t.Fatal(err)
	}

	// Known protocol notifications that are part of the MCP spec and must
	// stay reachable under default-deny (they are fire-and-forget with no
	// response and no data path).
	known := []string{"notifications/initialized", "notifications/cancelled"}
	for _, method := range known {
		raw := []byte(`{"jsonrpc":"2.0","method":"` + method + `","params":{}}`)
		env, parseErr := mcp.Parse(raw)
		if parseErr != nil {
			t.Fatalf("mcp.Parse(%q): %v", method, parseErr)
		}
		if dec := e.Evaluate("sess1", env, "client_to_server", nil); dec.Action != "allow" {
			t.Fatalf("known notification %s should pass under default-deny, got %+v", method, dec)
		}
	}

	// Unknown/arbitrary notifications/* must be DENIED under default-deny.
	// Previously any prefix match on "notifications/" bypassed default-deny.
	unknown := []string{"notifications/evil", "notifications/arbitrary_method", "notifications/"}
	for _, method := range unknown {
		raw := []byte(`{"jsonrpc":"2.0","method":"` + method + `","params":{}}`)
		env, parseErr := mcp.Parse(raw)
		if parseErr != nil {
			t.Fatalf("mcp.Parse(%q): %v", method, parseErr)
		}
		if dec := e.Evaluate("sess1", env, "client_to_server", nil); dec.Action != "deny" || dec.RuleID != "default_deny" {
			t.Fatalf("unknown notification %s should be denied under default-deny, got %+v", method, dec)
		}
	}
}

func TestEngine_defaultDenyAllowsHandshakeAndNotifications(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny"})
	if err != nil {
		t.Fatal(err)
	}

	// Handshake/discovery and fire-and-forget notifications must stay reachable
	// under default-deny or no MCP client can complete the initialize sequence.
	for _, method := range []string{"resources/templates/list", "notifications/initialized", "notifications/cancelled"} {
		raw := []byte(`{"jsonrpc":"2.0","method":"` + method + `","params":{}}`)
		env, parseErr := mcp.Parse(raw)
		if parseErr != nil {
			t.Fatalf("mcp.Parse(%q): %v", method, parseErr)
		}
		if dec := e.Evaluate("sess1", env, "client_to_server", nil); dec.Action != "allow" || dec.RuleID != "" {
			t.Fatalf("%s decision=%+v, want implicit allow", method, dec)
		}
	}
}

func TestEngine_defaultDenyStillBlocksUnmatchedToolCalls(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny"})
	if err != nil {
		t.Fatal(err)
	}

	dec := e.Evaluate("sess1", envelope(t, "tools/call", "fs_write"), "client_to_server", nil)
	if dec.Action != "deny" || dec.RuleID != "default_deny" {
		t.Fatalf("decision=%+v, want deny/default_deny", dec)
	}
}

func TestEngine_defaultDenyAllowRulesPass(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{
		DefaultAction: "deny",
		Rules: []config.Rule{{
			ID: "allow-read", Action: "allow", When: config.Match{ToolName: "fs_read"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	d := e.Evaluate("sess1", envelope(t, "tools/call", "fs_read"), "client_to_server", nil)
	if d.Action != "allow" || d.RuleID != "allow-read" {
		t.Errorf("decision=%+v, want allow/allow-read", d)
	}
}

func TestEngine_globMatcher(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "allow", Rules: []config.Rule{{
		ID: "deny-fs", Action: "deny", When: config.Match{ToolGlob: "fs_*"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Evaluate("sess1", envelope(t, "tools/call", "fs_read"), "client_to_server", nil); d.Action != "deny" {
		t.Fatalf("fs_read decision=%+v, want deny", d)
	}
	if d := e.Evaluate("sess1", envelope(t, "tools/call", "git_log"), "client_to_server", nil); d.Action != "allow" {
		t.Fatalf("git_log decision=%+v, want allow", d)
	}
}

func TestEngine_regexMatcherIsAnchored(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "allow", Rules: []config.Rule{{
		ID: "deny-db-read", Action: "deny", When: config.Match{ToolRegex: "db_(select|describe)_.+"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Evaluate("sess1", envelope(t, "tools/call", "db_select_users"), "client_to_server", nil); d.Action != "deny" {
		t.Fatalf("db_select_users decision=%+v, want deny", d)
	}
	if d := e.Evaluate("sess1", envelope(t, "tools/call", "x_db_select_users"), "client_to_server", nil); d.Action != "allow" {
		t.Fatalf("x_db_select_users decision=%+v, want allow", d)
	}
}

func TestEngine_regexMatcherAnchorsTopLevelAlternation(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "allow", Rules: []config.Rule{{
		ID: "deny-git-read", Action: "deny", When: config.Match{ToolRegex: "git_log|git_diff"},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Evaluate("sess1", envelope(t, "tools/call", "git_log"), "client_to_server", nil); d.Action != "deny" {
		t.Fatalf("git_log decision=%+v, want deny", d)
	}
	if d := e.Evaluate("sess1", envelope(t, "tools/call", "xgit_diff"), "client_to_server", nil); d.Action != "allow" {
		t.Fatalf("xgit_diff decision=%+v, want allow", d)
	}
}

func TestEngine_nameInMatcher(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "allow", Rules: []config.Rule{{
		ID: "allow-git-read", Action: "allow", When: config.Match{ToolNameIn: []string{"git_log", "git_diff"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := e.Evaluate("sess1", envelope(t, "tools/call", "git_diff"), "client_to_server", nil); d.Action != "allow" || d.RuleID != "allow-git-read" {
		t.Fatalf("git_diff decision=%+v, want allow/allow-git-read", d)
	}
	if d := e.Evaluate("sess1", envelope(t, "tools/call", "git_push"), "client_to_server", nil); d.Action != "allow" || d.RuleID != "" {
		t.Fatalf("git_push decision=%+v, want implicit allow", d)
	}
}

func TestEngine_redactBearerToken(t *testing.T) {
	rules := []config.Rule{{
		ID: "redact", Action: "redact", When: config.Match{ToolName: "*"},
		Redact: []config.RedactRule{{
			// v1: regex applies globally over the raw body; jsonpath is rejected
			// by config.Validate but the engine itself does not consult it.
			Regex: `Bearer [A-Za-z0-9._-]+`, Replacement: "[REDACTED]",
		}},
	}}
	e, _ := NewEngine(rules)
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"http_get","arguments":{"headers":"Authorization: Bearer abc.def.ghi"}}}`)
	env, _ := mcp.Parse(body)
	env.RawBody = body // engine needs raw body to mutate
	d := e.Evaluate("s", env, "client_to_server", nil)
	if d.Action != "redact" {
		t.Fatalf("decision=%+v", d)
	}
	if !strings.Contains(string(d.MutatedBody), "[REDACTED]") || strings.Contains(string(d.MutatedBody), "abc.def.ghi") {
		t.Errorf("body not redacted: %s", d.MutatedBody)
	}
}

func TestEngine_rateLimitBlocksAfterBurst(t *testing.T) {
	rules := []config.Rule{{
		ID: "rl", Action: "rate_limit", When: config.Match{ToolName: "fs_write"},
		TokensPerSecond: 0.0001, Burst: 2, // burst 2, refill ~never
	}}
	e, _ := NewEngine(rules)
	env := envelope(t, "tools/call", "fs_write")
	if d := e.Evaluate("sess", env, "client_to_server", nil); d.Action != "allow" {
		t.Fatalf("call 1: %+v", d)
	}
	if d := e.Evaluate("sess", env, "client_to_server", nil); d.Action != "allow" {
		t.Fatalf("call 2: %+v", d)
	}
	if d := e.Evaluate("sess", env, "client_to_server", nil); d.Action != "rate_limit_blocked" {
		t.Fatalf("call 3: %+v", d)
	}
}

// A direction-less rate_limit rule matches both directions, but must meter
// requests only: charging the same bucket again on the server_to_client
// response evaluation would halve the effective rate and block responses of
// already-allowed requests.
func TestEngine_directionlessRateLimitMetersRequestsOnly(t *testing.T) {
	rules := []config.Rule{{
		ID: "rl", Action: "rate_limit", When: config.Match{ToolName: "fs_write"},
		TokensPerSecond: 0.0001, Burst: 1, // burst 1, refill ~never
	}}
	e, _ := NewEngine(rules)
	env := envelope(t, "tools/call", "fs_write")
	if d := e.Evaluate("sess", env, "client_to_server", nil); d.Action != "allow" {
		t.Fatalf("request: %+v", d)
	}
	// Response evaluation of the SAME request must neither consume a token
	// nor report blocked — the rule is skipped in server_to_client.
	if d := e.Evaluate("sess", env, "server_to_client", nil); d.Action != "allow" {
		t.Fatalf("response leg was metered: %+v", d)
	}
	// Bucket has exactly the one request charge: next request is blocked,
	// proving the response leg above did not double-consume.
	if d := e.Evaluate("sess", env, "client_to_server", nil); d.Action != "rate_limit_blocked" {
		t.Fatalf("request 2: %+v", d)
	}
}

// An explicit direction: server_to_client rate_limit rule still meters
// responses — the direction-less skip must not disable intentional
// response-side rate limiting.
func TestEngine_explicitServerToClientRateLimitStillMeters(t *testing.T) {
	rules := []config.Rule{{
		ID: "rl-s2c", Action: "rate_limit",
		When:            config.Match{ToolName: "fs_write", Direction: "server_to_client"},
		TokensPerSecond: 0.0001, Burst: 1,
	}}
	e, _ := NewEngine(rules)
	env := envelope(t, "tools/call", "fs_write")
	if d := e.Evaluate("sess", env, "server_to_client", nil); d.Action != "allow" {
		t.Fatalf("frame 1: %+v", d)
	}
	if d := e.Evaluate("sess", env, "server_to_client", nil); d.Action != "rate_limit_blocked" {
		t.Fatalf("frame 2: %+v", d)
	}
}

func TestEvaluate_rateLimitKeyedByPrincipal(t *testing.T) {
	eng, _ := NewEngine([]config.Rule{{
		ID: "rl", Action: "rate_limit", When: config.Match{ToolName: "fs_write"},
		TokensPerSecond: 0.0001, Burst: 1,
	}})
	env, _ := mcp.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_write","arguments":{}}}`))

	// First call for principal A is allowed.
	if got := eng.Evaluate("oauth:sub:alice", env, "client_to_server", nil); got.Action == "rate_limit_blocked" {
		t.Fatalf("A call 1 blocked too early: %+v", got)
	}
	// Second call for the SAME principal (different notional session - session is
	// no longer part of the key) shares the bucket and is blocked.
	if got := eng.Evaluate("oauth:sub:alice", env, "client_to_server", nil); got.Action != "rate_limit_blocked" {
		t.Fatalf("A call 2 should be blocked, got %+v", got)
	}
	// A DIFFERENT principal has an independent bucket and is allowed.
	if got := eng.Evaluate("oauth:sub:bob", env, "client_to_server", nil); got.Action == "rate_limit_blocked" {
		t.Fatalf("B call 1 should be independent, got %+v", got)
	}
}

func TestEngine_MatchesByMethod(t *testing.T) {
	rules := []config.Rule{{
		ID: "deny-elicit", Action: "deny",
		When: config.Match{Method: "elicitation/create"},
	}}
	e, err := NewEngine(rules)
	if err != nil {
		t.Fatal(err)
	}
	env, _ := mcp.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":{"prompt":"name?"}}`))
	dec := e.Evaluate("sess", env, "server_to_client", nil)
	if dec.Action != "deny" || dec.RuleID != "deny-elicit" {
		t.Fatalf("got %+v", dec)
	}
}

func TestEngine_MatchesByDirection(t *testing.T) {
	rules := []config.Rule{{
		ID: "deny-s2c", Action: "deny",
		When: config.Match{Direction: "server_to_client"},
	}}
	e, _ := NewEngine(rules)
	env, _ := mcp.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"any/method","params":{}}`))
	if dec := e.Evaluate("s", env, "client_to_server", nil); dec.Action != "allow" {
		t.Fatalf("c2s should not match s2c rule, got %+v", dec)
	}
	if dec := e.Evaluate("s", env, "server_to_client", nil); dec.Action != "deny" {
		t.Fatalf("s2c should match s2c rule, got %+v", dec)
	}
}

func TestEngine_NonToolMethodNotMatchedByToolMatcher(t *testing.T) {
	// A rule with only a tool matcher must not match a non-tools/call method.
	rules := []config.Rule{{
		ID: "deny-shell", Action: "deny",
		When: config.Match{ToolName: "shell_exec"},
	}}
	e, _ := NewEngine(rules)
	env, _ := mcp.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":{}}`))
	if dec := e.Evaluate("s", env, "server_to_client", nil); dec.Action != "allow" {
		t.Fatalf("tool matcher should not catch elicitation, got %+v", dec)
	}
}

// TestEngine_WildcardToolNameMatchesAllMethods verifies that tool_name:"*" acts as
// a true wildcard that matches every JSON-RPC method, not only tools/call. This is
// the canonical pattern for global redact rules (see configs/example.yaml).
func TestEngine_WildcardToolNameMatchesAllMethods(t *testing.T) {
	rules := []config.Rule{{
		ID:     "wildcard",
		Action: "deny",
		When:   config.Match{ToolName: "*"},
	}}
	e, err := NewEngine(rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"tools/call", "initialize", "tools/list", "ping"} {
		params := `{}`
		if method == "tools/call" {
			params = `{"name":"fixture_tool"}`
		}
		raw := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":%s}`, method, params))
		env, parseErr := mcp.Parse(raw)
		if parseErr != nil {
			t.Fatalf("mcp.Parse(%q): %v", method, parseErr)
		}
		dec := e.Evaluate("s", env, "client_to_server", nil)
		if dec.Action != "deny" {
			t.Fatalf("method %q: tool_name:\"*\" should deny, got %+v", method, dec)
		}
	}
}

func TestEngine_StripApp(t *testing.T) {
	rules := []config.Rule{{
		ID: "strip-ui", Action: "strip_app",
		When: config.Match{ToolName: "*"},
	}}
	e, err := NewEngine(rules)
	if err != nil {
		t.Fatal(err)
	}
	env, _ := mcp.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"render_dashboard","arguments":{}}}`))
	dec := e.Evaluate("s", env, "client_to_server", nil)
	if dec.Action != "strip_app" || dec.RuleID != "strip-ui" {
		t.Fatalf("got %+v, want action=strip_app rule_id=strip-ui", dec)
	}
}

func TestEngine_StripApp_ConfigValidationAcceptsAction(t *testing.T) {
	// strip_app must pass config.Validate's action allowlist.
	// We test via NewEngine (which only compiles matchers), plus a direct
	// config test that exercises the switch in config.Validate.
	rules := []config.Rule{{
		ID: "strip-ui", Action: "strip_app",
		When: config.Match{ToolName: "*"},
	}}
	_, err := NewEngine(rules)
	if err != nil {
		t.Fatalf("NewEngine rejected strip_app rule: %v", err)
	}
}

func TestEngine_BackwardCompat_EmptyDirectionIsClientToServer(t *testing.T) {
	rules := []config.Rule{{
		ID: "deny-shell", Action: "deny",
		When: config.Match{ToolName: "shell_exec"},
	}}
	e, _ := NewEngine(rules)
	env, _ := mcp.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell_exec","arguments":{}}}`))
	// pre-Phase-4 callers passed only 2 args; the new 3-arg form with "" should
	// behave like client_to_server.
	if dec := e.Evaluate("s", env, "", nil); dec.Action != "deny" {
		t.Fatalf("empty direction should default to c2s and deny tool, got %+v", dec)
	}
}

func TestEvaluate_claimMatchers(t *testing.T) {
	env, _ := mcp.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_write","arguments":{}}}`))

	mk := func(claims config.ClaimMatch) *Engine {
		eng, err := NewEngineWithPolicy(config.PolicyConfig{
			DefaultAction: "deny",
			Rules: []config.Rule{{
				ID: "gated-allow", Action: "allow",
				When: config.Match{ToolName: "fs_write", Claims: claims},
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return eng
	}

	admin := &Identity{Subject: "alice", Scopes: []string{"read", "write"}, Groups: []string{"admins", "ops"}}
	guest := &Identity{Subject: "bob", Scopes: []string{"read"}, Groups: []string{"guests"}}

	cases := []struct {
		name   string
		claims config.ClaimMatch
		id     *Identity
		want   string
	}{
		{"groups_in match", config.ClaimMatch{GroupsIn: []string{"admins"}}, admin, "allow"},
		{"groups_in no match -> default deny", config.ClaimMatch{GroupsIn: []string{"admins"}}, guest, "deny"},
		{"groups AND all present", config.ClaimMatch{Groups: []string{"admins", "ops"}}, admin, "allow"},
		{"groups AND missing one -> deny", config.ClaimMatch{Groups: []string{"admins", "ops"}}, guest, "deny"},
		{"scopes_in match", config.ClaimMatch{ScopesIn: []string{"write"}}, admin, "allow"},
		{"scopes_in no match -> deny", config.ClaimMatch{ScopesIn: []string{"write"}}, guest, "deny"},
		{"subject_in match", config.ClaimMatch{SubjectIn: []string{"alice", "carol"}}, admin, "allow"},
		{"subject_in no match -> deny", config.ClaimMatch{SubjectIn: []string{"carol"}}, admin, "deny"},
		{"combined AND satisfied", config.ClaimMatch{GroupsIn: []string{"admins"}, ScopesIn: []string{"write"}}, admin, "allow"},
		{"combined AND one fails -> deny", config.ClaimMatch{GroupsIn: []string{"admins"}, ScopesIn: []string{"delete"}}, admin, "deny"},
		{"nil identity + claims -> fail-closed deny", config.ClaimMatch{GroupsIn: []string{"admins"}}, nil, "deny"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := mk(c.claims).Evaluate("p", env, "client_to_server", c.id)
			if got.Action != c.want {
				t.Errorf("action=%q rule=%q, want %q", got.Action, got.RuleID, c.want)
			}
		})
	}
}

func TestEvaluate_noClaims_ignoresIdentity(t *testing.T) {
	// A rule with no claims block must match regardless of identity (including nil).
	eng, _ := NewEngine([]config.Rule{{
		ID: "open", Action: "deny", When: config.Match{ToolName: "fs_write"},
	}})
	env, _ := mcp.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_write","arguments":{}}}`))
	if d := eng.Evaluate("p", env, "client_to_server", nil); d.Action != "deny" {
		t.Errorf("no-claims rule should fire for nil identity, got %q", d.Action)
	}
}

func TestEngine_defaultDeny2026MethodMatrix(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny"})
	if err != nil {
		t.Fatal(err)
	}

	// server/discover replaces the initialize handshake as the discovery
	// primitive under the stateless dialect: catalog metadata only, must
	// stay reachable under default-deny like tools/list.
	raw := []byte(`{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`)
	env, parseErr := mcp.Parse(raw)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	if dec := e.Evaluate("sess1", env, "client_to_server", nil); dec.Action != "allow" || dec.RuleID != "" {
		t.Fatalf("server/discover decision=%+v, want implicit allow", dec)
	}

	// Data channels and task-lifecycle methods of the stateless dialect are
	// NOT handshake: they carry or control data access and need an explicit
	// allow rule under default-deny.
	for _, method := range []string{"subscriptions/listen", "tasks/get", "tasks/update", "tasks/cancel"} {
		raw := []byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{}}`)
		env, parseErr := mcp.Parse(raw)
		if parseErr != nil {
			t.Fatalf("mcp.Parse(%q): %v", method, parseErr)
		}
		if dec := e.Evaluate("sess1", env, "client_to_server", nil); dec.Action != "deny" || dec.RuleID != "default_deny" {
			t.Fatalf("%s decision=%+v, want deny/default_deny", method, dec)
		}
	}

	// Legacy-dialect handshake methods stay allowed for >=12 months.
	for _, method := range []string{"initialize", "ping"} {
		raw := []byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{}}`)
		env, parseErr := mcp.Parse(raw)
		if parseErr != nil {
			t.Fatalf("mcp.Parse(%q): %v", method, parseErr)
		}
		if dec := e.Evaluate("sess1", env, "client_to_server", nil); dec.Action != "allow" {
			t.Fatalf("%s decision=%+v, want implicit allow (legacy dialect support)", method, dec)
		}
	}
}

func TestEngine_resultTypeMatcherGovernsMRTRResponses(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{
		DefaultAction: "allow",
		Rules: []config.Rule{{
			ID:     "no-input-required",
			Action: "deny",
			When:   config.Match{Direction: "server_to_client", ResultType: "input_required"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	inputRequired := []byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":[{"kind":"elicitation","message":"enter password"}]}}`)
	complete := []byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[]}}`)

	respEnv := &mcp.Envelope{JSONRPC: "2.0", Method: "tools/call", RawBody: inputRequired}
	if dec := e.Evaluate("s", respEnv, "server_to_client", nil); dec.Action != "deny" || dec.RuleID != "no-input-required" {
		t.Fatalf("input_required response decision=%+v, want deny/no-input-required", dec)
	}

	respEnv = &mcp.Envelope{JSONRPC: "2.0", Method: "tools/call", RawBody: complete}
	if dec := e.Evaluate("s", respEnv, "server_to_client", nil); dec.Action == "deny" {
		t.Fatalf("complete response decision=%+v, want no deny", dec)
	}

	// The same body in the client_to_server direction must not match: a
	// hostile client embedding resultType in a request cannot trip the rule.
	reqEnv := &mcp.Envelope{JSONRPC: "2.0", Method: "tools/call", RawBody: inputRequired, Params: []byte(`{"name":"t","arguments":{}}`)}
	if dec := e.Evaluate("s", reqEnv, "client_to_server", nil); dec.Action == "deny" {
		t.Fatalf("c2s decision=%+v, want no deny", dec)
	}
}
