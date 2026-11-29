package mcp

import "testing"

func TestResponseHelpersRejectAmbiguity(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","ResultType":"complete","taskId":"a"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","resultType":"task","taskId":"a"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","taskId":"a","TaskId":"b"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","taskId":"a","taskId":"b"}}`,
		`{"jsonrpc":"2.0","id":1,"Result":{"resultType":"task","taskId":"a"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{},"result":{"resultType":"task","taskId":"a"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","taskId":"a"},"error":{"code":-1}}`,
		`{"jsonrpc":"2.0","id":1,"method":"","result":{"resultType":"task","taskId":"a"}}`,
	} {
		if IsResponse([]byte(body)) || ResultType([]byte(body)) != "" || TaskID([]byte(body)) != "" {
			t.Errorf("ambiguous response accepted: %s", body)
		}
	}
	for _, params := range []string{`{"taskId":"a","TaskId":"b"}`, `{"taskId":"a","taskId":"b"}`, `{"TaskId":"a"}`} {
		if id := ParamsTaskID([]byte(params)); id != "" {
			t.Errorf("ambiguous task params accepted: %s -> %s", params, id)
		}
	}
}

func TestParseResponseRejectsAmbiguousContentResourceKeys(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"uri":"ui://panel","URI":"https://safe"}}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"uri":"ui://panel","uri":"https://safe"}}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"uri":"https://x","mimeType":"application/vnd.mcp-ui+json","MimeType":"text/plain"}}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"uri":"https://x","mimeType":"application/vnd.mcp-ui+json","mimeType":"text/plain"}}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"uri":"https://x","text":"a","Text":"b"}}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"uri":"https://x","blob":"a","Blob":"b"}}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"uri":"https://x","_meta":{},"_Meta":{}}}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource_link","uri":"ui://panel","URI":"https://safe"}]}}`,
		`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource_link","uri":"ui://panel","uri":"https://safe"}]}}`,
	} {
		if _, err := ParseResponse([]byte(body)); err == nil {
			t.Errorf("accepted ambiguous content[].resource keys: %s", body)
		}
	}

	valid := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"uri":"file:///a.txt","mimeType":"text/plain","text":"ok"}}]}}`
	if _, err := ParseResponse([]byte(valid)); err != nil {
		t.Fatalf("rejected valid content[].resource: %v", err)
	}
}
