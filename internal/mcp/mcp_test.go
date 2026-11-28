package mcp

import (
	"strings"
	"testing"
)

func TestParse_toolsCall(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/hosts"}}}`)
	env, err := Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	if env.Method != "tools/call" {
		t.Errorf("method=%q", env.Method)
	}
	if env.ToolName() != "read_file" {
		t.Errorf("tool=%q", env.ToolName())
	}
}

func TestParse_rejectsToolsCallWithoutParamsName(t *testing.T) {
	_, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{}}}`))
	if err == nil {
		t.Fatal("expected error for missing params.name")
	}
	if !strings.Contains(err.Error(), "params.name") {
		t.Fatalf("err=%v, want params.name", err)
	}
}

func TestParse_rejectsToolsCallWithoutParams(t *testing.T) {
	_, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))
	if err == nil {
		t.Fatal("expected error for missing params")
	}
	if !strings.Contains(err.Error(), "params") {
		t.Fatalf("err=%v, want params", err)
	}
}

func TestParse_rejectsToolsCallWithNullParams(t *testing.T) {
	_, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":null}`))
	if err == nil {
		t.Fatal("expected error for null params")
	}
	if !strings.Contains(err.Error(), "params must be object") {
		t.Fatalf("err=%v, want params must be object", err)
	}
}

func TestParse_rejectsToolsCallWithNonStringName(t *testing.T) {
	_, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":42,"arguments":{}}}`))
	if err == nil {
		t.Fatal("expected error for non-string params.name")
	}
	if !strings.Contains(err.Error(), "params.name") {
		t.Fatalf("err=%v, want params.name", err)
	}
}

func TestParse_rejectsToolsCallWithEmptyName(t *testing.T) {
	_, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"","arguments":{}}}`))
	if err == nil {
		t.Fatal("expected error for empty params.name")
	}
	if !strings.Contains(err.Error(), "params.name") {
		t.Fatalf("err=%v, want params.name", err)
	}
}

func TestParse_rejectsToolsCallWithNonObjectArguments(t *testing.T) {
	_, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":"bad"}}`))
	if err == nil {
		t.Fatal("expected error for non-object params.arguments")
	}
	if !strings.Contains(err.Error(), "params.arguments") {
		t.Fatalf("err=%v, want params.arguments", err)
	}
}

func TestParse_rejectsToolsCallWithNullArguments(t *testing.T) {
	_, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":null}}`))
	if err == nil {
		t.Fatal("expected error for null params.arguments")
	}
	if !strings.Contains(err.Error(), "params.arguments") {
		t.Fatalf("err=%v, want params.arguments", err)
	}
}

func TestParse_allowsToolsCallWithoutArguments(t *testing.T) {
	env, err := Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read"}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if env.ToolName() != "fs_read" {
		t.Fatalf("ToolName=%q, want fs_read", env.ToolName())
	}
}

func TestParse_invalidJSON(t *testing.T) {
	if _, err := Parse([]byte("not json")); err == nil {
		t.Fatal("expected error")
	}
}

func TestParse_missingMethod(t *testing.T) {
	if _, err := Parse([]byte(`{"jsonrpc":"2.0","id":1}`)); err == nil {
		t.Fatal("expected error")
	}
}

func TestParse_rejectsNullAndNonScalarID(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"ping"}`},
		{"bool true id", `{"jsonrpc":"2.0","id":true,"method":"ping"}`},
		{"bool false id", `{"jsonrpc":"2.0","id":false,"method":"ping"}`},
		{"object id", `{"jsonrpc":"2.0","id":{},"method":"ping"}`},
		{"array id", `{"jsonrpc":"2.0","id":[1],"method":"ping"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.body)); err == nil {
				t.Fatalf("expected error for %s: %s", tc.name, tc.body)
			}
		})
	}

	for _, tc := range []struct {
		name string
		body string
	}{
		{"string id", `{"jsonrpc":"2.0","id":"req-1","method":"ping"}`},
		{"number id", `{"jsonrpc":"2.0","id":42,"method":"ping"}`},
		{"notification without id", `{"jsonrpc":"2.0","method":"notifications/initialized"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.body)); err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}
