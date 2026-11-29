package proxy

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestStripUIBlocks_RemovesUITypeBlocks(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[
        {"type":"text","text":"hello"},
        {"type":"ui","data":{"url":"https://x"}}
    ]}}`)
	out, n := stripUIBlocks(body)
	if n != 1 {
		t.Fatalf("stripped=%d, want 1", n)
	}
	if strings.Contains(string(out), `"type":"ui"`) {
		t.Fatalf("ui block leaked: %s", out)
	}
	if !strings.Contains(string(out), `"text":"hello"`) {
		t.Fatalf("text block missing: %s", out)
	}
}

func TestStripUIBlocks_RemovesMCPUIMimeType(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[
        {"type":"text","text":"hi"},
        {"type":"resource","mimeType":"application/vnd.mcp-ui+json","data":{}}
    ]}}`)
	out, n := stripUIBlocks(body)
	if n != 1 {
		t.Fatalf("stripped=%d, want 1", n)
	}
	if strings.Contains(string(out), "vnd.mcp-ui") {
		t.Fatalf("mcp-ui mimeType leaked: %s", out)
	}
}

func TestStripUIBlocks_NoUIBlocksReturnsOriginal(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hi"}]}}`)
	out, n := stripUIBlocks(body)
	if n != 0 {
		t.Fatalf("stripped=%d, want 0", n)
	}
	// identity: same bytes returned
	if string(out) != string(body) {
		t.Fatalf("body changed unexpectedly")
	}
}

func TestStripUIBlocks_NotAJSONRPCResponse(t *testing.T) {
	body := []byte(`not json`)
	out, n := stripUIBlocks(body)
	if n != 0 {
		t.Fatalf("stripped=%d, want 0", n)
	}
	if string(out) != string(body) {
		t.Fatalf("body changed")
	}
}

func TestStripUIBlocks_NoContentField(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"value":42}}`)
	out, n := stripUIBlocks(body)
	if n != 0 {
		t.Fatalf("stripped=%d, want 0", n)
	}
	if string(out) != string(body) {
		t.Fatalf("body changed")
	}
}

func TestStripUIBlocks_AllBlocksStripped(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[
        {"type":"ui","data":{}},
        {"type":"ui","data":{}}
    ]}}`)
	out, n := stripUIBlocks(body)
	if n != 2 {
		t.Fatalf("stripped=%d, want 2", n)
	}
	var parsed struct {
		Result struct {
			Content []json.RawMessage `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Result.Content) != 0 {
		t.Fatalf("expected empty content, got %d blocks", len(parsed.Result.Content))
	}
}

func TestStripUIBlocks_PreservesEnvelope(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":42,"result":{"content":[
        {"type":"text","text":"hi"},
        {"type":"ui","data":{}}
    ],"otherKey":"keep"}}`)
	out, _ := stripUIBlocks(body)
	var parsed struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Result  struct {
			OtherKey string            `json:"otherKey"`
			Content  []json.RawMessage `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.JSONRPC != "2.0" || parsed.ID != 42 || parsed.Result.OtherKey != "keep" {
		t.Fatalf("envelope mutated: %s", out)
	}
}

// UI payloads can ride inside an embedded resource: a "resource" block whose
// nested resource object carries the ui:// URI or the mcp-ui/mcp-app MIME type.
func TestStripUIBlocks_RemovesEmbeddedResourceUIBlocks(t *testing.T) {
	cases := map[string]string{
		"ui scheme uri": `{"type":"resource","resource":{"uri":"ui://widget/1","mimeType":"text/html","text":"<b>x</b>"}}`,
		"mcp-ui mime":   `{"type":"resource","resource":{"uri":"https://x/y","mimeType":"application/vnd.mcp-ui+json","text":"{}"}}`,
		"mcp-app param": `{"type":"resource","resource":{"uri":"https://x/z","mimeType":"text/html;profile=mcp-app","text":"<b>x</b>"}}`,
	}
	for name, block := range cases {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"keep"},` + block + `]}}`)
			out, n := stripUIBlocks(body)
			if n != 1 {
				t.Fatalf("stripped=%d, want 1; out=%s", n, out)
			}
			if strings.Contains(string(out), `"type":"resource"`) {
				t.Fatalf("embedded UI resource leaked: %s", out)
			}
			if !strings.Contains(string(out), `"text":"keep"`) {
				t.Fatalf("text block missing: %s", out)
			}
		})
	}
}

func TestStripUIBlocks_KeepsNonUIEmbeddedResource(t *testing.T) {
	body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource","resource":{"uri":"file:///a.txt","mimeType":"text/plain","text":"hi"}}]}}`)
	out, n := stripUIBlocks(body)
	if n != 0 || string(out) != string(body) {
		t.Fatalf("stripped=%d out=%s, want untouched", n, out)
	}
}

// URI schemes and MIME types/parameter names are case-insensitive, so a
// strip_app rule must not be bypassable by varying case or quoting.
func TestStripUIBlocks_CaseAndQuotingVariants(t *testing.T) {
	cases := map[string]string{
		"upper scheme":            `{"type":"resource","resource":{"uri":"UI://panel","mimeType":"text/plain"}}`,
		"mixed scheme":            `{"type":"resource","resource":{"uri":"Ui://panel","mimeType":"text/plain"}}`,
		"resource mime mixed":     `{"type":"resource","resource":{"uri":"https://x","mimeType":"Application/Vnd.MCP-UI+json"}}`,
		"top-level mime mixed":    `{"type":"resource","mimeType":"Application/Vnd.MCP-UI+json"}`,
		"quoted profile":          `{"type":"resource","resource":{"uri":"https://x","mimeType":"text/html; profile=\"mcp-app\""}}`,
		"spaced mixed-case param": `{"type":"resource","resource":{"uri":"https://x","mimeType":"text/html;Profile=MCP-App"}}`,
		"profile among params":    `{"type":"resource","resource":{"uri":"https://x","mimeType":"text/html; charset=utf-8; profile=mcp-app"}}`,
		"top-level profile":       `{"type":"resource","mimeType":"text/html;profile=\"MCP-App\""}`,
		"malformed mime fallback": `{"type":"resource","resource":{"uri":"https://x","mimeType":"text/html; ;;profile=mcp-app;;="}}`,
		"malformed mcp-ui prefix": `{"type":"resource","resource":{"uri":"https://x","mimeType":"APPLICATION/VND.MCP-UI;;;="}}`,
	}
	for name, block := range cases {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"keep"},` + block + `]}}`)
			out, n := stripUIBlocks(body)
			if n != 1 {
				t.Fatalf("stripped=%d, want 1; out=%s", n, out)
			}
			if strings.Contains(string(out), `"type":"resource"`) {
				t.Fatalf("UI block leaked: %s", out)
			}
		})
	}
}

func TestStripUIBlocks_KeepsLookalikeNonUI(t *testing.T) {
	cases := map[string]string{
		"plain html":      `{"type":"resource","resource":{"uri":"https://x","mimeType":"text/html"}}`,
		"other profile":   `{"type":"resource","resource":{"uri":"https://x","mimeType":"text/html; profile=\"other\""}}`,
		"ui in path only": `{"type":"resource","resource":{"uri":"https://x/ui://y","mimeType":"text/plain"}}`,
		"json mime":       `{"type":"resource","mimeType":"application/json"}`,
	}
	for name, block := range cases {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[` + block + `]}}`)
			out, n := stripUIBlocks(body)
			if n != 0 || string(out) != string(body) {
				t.Fatalf("stripped=%d out=%s, want untouched", n, out)
			}
		})
	}
}

func TestStripUIBlocks_FailClosedOnAmbiguousResourceKeys(t *testing.T) {
	cases := map[string]string{
		"duplicate uri":          `{"type":"resource","resource":{"uri":"ui://panel","uri":"https://safe"}}`,
		"case-aliased URI":       `{"type":"resource","resource":{"uri":"ui://panel","URI":"https://safe"}}`,
		"duplicate mimeType":     `{"type":"resource","resource":{"uri":"https://safe","mimeType":"application/vnd.mcp-ui+json","mimeType":"text/plain"}}`,
		"case-aliased MimeType":  `{"type":"resource","resource":{"uri":"https://safe","mimeType":"application/vnd.mcp-ui+json","MimeType":"text/plain"}}`,
		"case-aliased block key": `{"type":"resource","Type":"text","resource":{"uri":"ui://panel"}}`,
	}
	for name, block := range cases {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"keep"},` + block + `]}}`)
			out, n := stripUIBlocks(body)
			if n != 1 {
				t.Fatalf("stripped=%d, want 1 (fail-closed); out=%s", n, out)
			}
			if strings.Contains(string(out), `"resource"`) {
				t.Fatalf("ambiguous resource block leaked: %s", out)
			}
			if !strings.Contains(string(out), `"text":"keep"`) {
				t.Fatalf("text block missing: %s", out)
			}
		})
	}
}

func TestStripUIBlocks_ResourceLinkAndMalformedBlockFailClosed(t *testing.T) {
	cases := map[string]string{
		"resource_link ui scheme":    `{"type":"resource_link","uri":"ui://widget/1","name":"w"}`,
		"resource_link upper scheme": `{"type":"resource_link","uri":"UI://panel"}`,
		"resource_link aliased URI":  `{"type":"resource_link","uri":"https://safe","URI":"ui://panel"}`,
		"malformed non-object block": `"not-an-object"`,
		"malformed non-string uri":   `{"type":"resource_link","uri":123}`,
		"malformed non-string type":  `{"type":123}`,
	}
	for name, block := range cases {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"keep"},` + block + `]}}`)
			out, n := stripUIBlocks(body)
			if n != 1 {
				t.Fatalf("stripped=%d, want 1; out=%s", n, out)
			}
			if !strings.Contains(string(out), `"text":"keep"`) {
				t.Fatalf("text block missing: %s", out)
			}
		})
	}

	safe := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"resource_link","uri":"https://example.com/doc","mimeType":"text/plain"}]}}`)
	out, n := stripUIBlocks(safe)
	if n != 0 || string(out) != string(safe) {
		t.Fatalf("safe resource_link stripped: n=%d out=%s", n, out)
	}
}
