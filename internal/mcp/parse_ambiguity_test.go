package mcp

import "testing"

func TestParseRejectsAmbiguousProtocolFields(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","method":"tools/call","Method":"ping","params":{"name":"delete"}}`,
		`{"jsonrpc":"2.0","Method":"ping","method":"tools/call","params":{"name":"delete"}}`,
		`{"jsonrpc":"2.0","method":"tools/call","method":"ping"}`,
		`{"jsonrpc":"2.0","method":"tools/call","meth\u006fd":"ping"}`,
		`{"jsonrpc":"2.0","method":"ping","Params":{}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete"},"params":{"name":"read"}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete"},"Params":{"name":"read"}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete","Name":"read"}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"delete","name":"read"}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"read","arguments":{},"Arguments":{}}}`,
		`{"jsonrpc":"2.0","method":"tasks/get","params":{"taskId":"a","TaskId":"b"}}`,
		`{"jsonrpc":"2.0","method":"ping","params":{"_meta":{},"_Meta":{}}}`,
	} {
		t.Run(body, func(t *testing.T) {
			if _, err := Parse([]byte(body)); err == nil {
				t.Fatal("accepted ambiguous protocol fields")
			}
		})
	}
}

func TestParsePreservesApplicationKeys(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","method":"tools/call","extension":{"Method":"custom"},"params":{"name":"read","custom":true,"arguments":{"Name":"upper","name":"lower","Method":"custom"}}}`)
	env, err := Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	if env.ToolName() != "read" || string(env.RawBody) != string(body) {
		t.Fatalf("changed application payload: %+v", env)
	}
}

// CheckUniqueKeys guards sub-objects a consumer interprets on its own (the
// synthesized tool-search arguments). Duplicate or case-aliased spellings could
// be read one way by policy and another by the consumer, so they are rejected;
// unknown extension keys are preserved.
func TestCheckUniqueKeys(t *testing.T) {
	valid := []string{
		`{"query":"read","limit":5}`,
		`{"query":"read","extra":{"nested":1}}`,
	}
	for _, body := range valid {
		t.Run("valid "+body, func(t *testing.T) {
			if err := CheckUniqueKeys([]byte(body), "query", "limit"); err != nil {
				t.Fatalf("rejected valid object: %v", err)
			}
		})
	}

	invalid := []string{
		`{"query":"read","query":"write"}`,
		`{"query":"read","Query":"write"}`,
		`{"query":"read","limit":1,"Limit":2}`,
		`["not","an","object"]`,
		``,
	}
	for _, body := range invalid {
		t.Run("invalid "+body, func(t *testing.T) {
			if err := CheckUniqueKeys([]byte(body), "query", "limit"); err == nil {
				t.Fatalf("accepted ambiguous object: %s", body)
			}
		})
	}
}
