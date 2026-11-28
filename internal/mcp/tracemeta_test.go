package mcp

import (
	"encoding/json"
	"testing"
)

const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

// SEP-414: clients propagate W3C trace context via params._meta keys
// traceparent / tracestate.
func TestTraceMeta_Extract(t *testing.T) {
	params := []byte(`{"name":"fs_read","_meta":{"traceparent":"` + tp + `","tracestate":"dd=s:1"}}`)
	gotTP, gotTS := TraceMeta(params)
	if gotTP != tp || gotTS != "dd=s:1" {
		t.Fatalf("TraceMeta=%q,%q want %q,dd=s:1", gotTP, gotTS, tp)
	}
	if gotTP, gotTS := TraceMeta([]byte(`{"name":"fs_read"}`)); gotTP != "" || gotTS != "" {
		t.Fatalf("absent _meta should yield empty, got %q %q", gotTP, gotTS)
	}
	if gotTP, _ := TraceMeta(nil); gotTP != "" {
		t.Fatalf("nil params should yield empty, got %q", gotTP)
	}
}

// InjectTraceMeta rewrites a JSON-RPC request body so params._meta carries
// the gateway's trace context toward the upstream.
func TestTraceMeta_Inject(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`)
	out := InjectTraceMeta(body, tp, "dd=s:1")

	var env struct {
		Method string `json:"method"`
		ID     any    `json:"id"`
		Params struct {
			Name string                     `json:"name"`
			Meta map[string]json.RawMessage `json:"_meta"`
		} `json:"params"`
	}
	if err := json.Unmarshal(out, &env); err != nil {
		t.Fatalf("injected body unparseable: %v\n%s", err, out)
	}
	if env.Method != "tools/call" || env.Params.Name != "fs_read" {
		t.Fatalf("injection corrupted request: %s", out)
	}
	var gotTP string
	json.Unmarshal(env.Params.Meta["traceparent"], &gotTP)
	if gotTP != tp {
		t.Fatalf("traceparent=%q want %q", gotTP, tp)
	}
	var gotVer string
	json.Unmarshal(env.Params.Meta["io.modelcontextprotocol/protocolVersion"], &gotVer)
	if gotVer != "2026-07-28" {
		t.Fatal("existing _meta keys must be preserved")
	}
}

// Bodies without params (or without _meta) get them created.
func TestTraceMeta_InjectCreatesMeta(t *testing.T) {
	out := InjectTraceMeta([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), tp, "")
	if gotTP, gotTS := TraceMeta(paramsOf(t, out)); gotTP != tp || gotTS != "" {
		t.Fatalf("got %q,%q want %q,empty", gotTP, gotTS, tp)
	}
}

// Unparseable bodies are returned unchanged — injection must never break a
// request the gateway was otherwise going to forward.
func TestTraceMeta_InjectGarbagePassthrough(t *testing.T) {
	in := []byte(`not json`)
	if out := InjectTraceMeta(in, tp, ""); string(out) != string(in) {
		t.Fatalf("garbage body must pass through unchanged, got %s", out)
	}
}

func paramsOf(t *testing.T, body []byte) json.RawMessage {
	t.Helper()
	var env struct {
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("parse: %v", err)
	}
	return env.Params
}
