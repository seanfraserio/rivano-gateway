package policy

import (
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/mcp"
)

// responseEnvelope builds the envelope the proxy evaluates for an upstream
// response: the inbound request's method/params plus a validated Response.
func responseEnvelope(t *testing.T, method, tool, respBody string) *mcp.Envelope {
	t.Helper()
	req := envelope(t, method, tool)
	return mcp.ResponseEnvelope(req.Method, req.Params, []byte(respBody))
}

const okResult = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hi"}]}}`

func requestScopedAllowEngine(t *testing.T) *Engine {
	t.Helper()
	e, err := NewEngineWithPolicy(config.PolicyConfig{
		DefaultAction: "deny",
		Rules: []config.Rule{{
			ID:     "allow-read-file",
			Action: "allow",
			When:   config.Match{ToolName: "read_file", Direction: "client_to_server"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// (a) A request-scoped allow authorizes the request; its response must not be
// default-denied.
func TestDefaultDeny_ResponseToAllowedRequestIsAllowed(t *testing.T) {
	e := requestScopedAllowEngine(t)
	req := envelope(t, "tools/call", "read_file")
	if d := e.Evaluate("p", req, "client_to_server", nil); d.Action != "allow" || d.RuleID != "allow-read-file" {
		t.Fatalf("request decision=%+v, want allow/allow-read-file", d)
	}
	for name, body := range map[string]string{
		"result": okResult,
		"error":  `{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}`,
	} {
		resp := responseEnvelope(t, "tools/call", "read_file", body)
		if d := e.Evaluate("p", resp, "server_to_client", nil); d.Action != "allow" || d.RuleID != "" {
			t.Fatalf("%s response decision=%+v, want implicit allow", name, d)
		}
	}
}

// (b) No allow rule: the request itself is still default-denied.
func TestDefaultDeny_RequestWithoutAllowStillDenied(t *testing.T) {
	e := requestScopedAllowEngine(t)
	req := envelope(t, "tools/call", "write_file")
	if d := e.Evaluate("p", req, "client_to_server", nil); d.Action != "deny" || d.RuleID != "default_deny" {
		t.Fatalf("decision=%+v, want deny/default_deny", d)
	}
}

// (c) Explicit server_to_client rules still govern responses under default deny.
func TestDefaultDeny_ExplicitResponseDenyStillApplies(t *testing.T) {
	e, err := NewEngineWithPolicy(config.PolicyConfig{
		DefaultAction: "deny",
		Rules: []config.Rule{
			{ID: "deny-s2c-read", Action: "deny", When: config.Match{ToolName: "read_file", Direction: "server_to_client"}},
			{ID: "allow-read-file", Action: "allow", When: config.Match{ToolName: "read_file", Direction: "client_to_server"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp := responseEnvelope(t, "tools/call", "read_file", okResult)
	if d := e.Evaluate("p", resp, "server_to_client", nil); d.Action != "deny" || d.RuleID != "deny-s2c-read" {
		t.Fatalf("decision=%+v, want deny/deny-s2c-read", d)
	}
}

// (d) Server-initiated requests and notifications (no Response) keep
// default-deny behavior in the server_to_client direction.
func TestDefaultDeny_ServerInitiatedMessagesStillDenied(t *testing.T) {
	e := requestScopedAllowEngine(t)
	for name, body := range map[string]string{
		"sampling request":        `{"jsonrpc":"2.0","id":9,"method":"sampling/createMessage","params":{"messages":[]}}`,
		"custom notification":     `{"jsonrpc":"2.0","method":"notifications/custom","params":{}}`,
		"list_changed notif":      `{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`,
		"resources/read from srv": `{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"file:///x"}}`,
		"initialize from srv":     `{"jsonrpc":"2.0","id":4,"method":"initialize","params":{}}`,
		"ping from srv":           `{"jsonrpc":"2.0","id":5,"method":"ping"}`,
		"tools/list from srv":     `{"jsonrpc":"2.0","id":6,"method":"tools/list"}`,
		"initialized from srv":    `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
	} {
		env, err := mcp.Parse([]byte(body))
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if env.Response != nil {
			t.Fatalf("%s: parsed envelope unexpectedly carries a Response", name)
		}
		if d := e.Evaluate("p", env, "server_to_client", nil); d.Action != "deny" || d.RuleID != "default_deny" {
			t.Fatalf("%s decision=%+v, want deny/default_deny", name, d)
		}
	}
}

// A synthesized envelope whose body failed ParseResponse has a nil Response;
// it must stay fail-closed rather than be treated as an authorized response.
func TestDefaultDeny_UnvalidatedResponseEnvelopeStaysDenied(t *testing.T) {
	e := requestScopedAllowEngine(t)
	req := envelope(t, "tools/call", "read_file")
	bad := mcp.ResponseEnvelope(req.Method, req.Params, []byte(`{"jsonrpc":"2.0","id":1,"method":"x","result":{}}`))
	if bad.Response != nil {
		t.Fatal("expected nil Response for an invalid response body")
	}
	if d := e.Evaluate("p", bad, "server_to_client", nil); d.Action != "deny" || d.RuleID != "default_deny" {
		t.Fatalf("decision=%+v, want deny/default_deny", d)
	}
}

func TestMatchGlob_MatchesAcrossSlashes(t *testing.T) {
	if !MatchGlob("github/*", "github/delete_repo") {
		t.Fatal("expected github/* to match github/delete_repo")
	}
	if !MatchGlob("*delete*", "org/github/delete_repo") {
		t.Fatal("expected *delete* to match org/github/delete_repo")
	}
	if MatchGlob("[invalid", "a") {
		t.Fatal("expected invalid glob pattern to return false")
	}
}
