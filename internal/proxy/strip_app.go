package proxy

import (
	"bytes"
	"encoding/json"
	"mime"
	"strings"

	"github.com/seanfraserio/rivano-gateway/internal/mcp"
)

// stripUIBlocks walks a JSON-RPC response body and removes UI content blocks
// from result.content[]. A block is considered UI if either:
//   - "type" is "ui"
//   - "mimeType" is a UI MIME type (see isUIMimeType)
//   - "type" is "resource" and its nested resource has a "ui://" uri (scheme
//     matched case-insensitively) or a UI mimeType
//
// A UI MIME type has the media type prefix "application/vnd.mcp-ui" or the
// parameter profile=mcp-app; type, parameter names and the profile value are
// compared case-insensitively and a quoted profile value is accepted.
//
// Returns the rewritten body and the count of blocks removed.
// On any parse error, returns the original body unchanged with stripped=0.
func stripUIBlocks(body []byte) ([]byte, int) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return body, 0
	}
	resultBytes, ok := raw["result"]
	if !ok {
		return body, 0
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(resultBytes, &result); err != nil {
		return body, 0
	}
	contentBytes, ok := result["content"]
	if !ok {
		return body, 0
	}
	var content []json.RawMessage
	if err := json.Unmarshal(contentBytes, &content); err != nil {
		return body, 0
	}

	kept := make([]json.RawMessage, 0, len(content))
	stripped := 0
	for _, block := range content {
		if isUIBlock(block) {
			stripped++
			continue
		}
		kept = append(kept, block)
	}
	if stripped == 0 {
		return body, 0
	}
	keptBytes, err := json.Marshal(kept)
	if err != nil {
		return body, 0
	}
	result["content"] = keptBytes
	rebuiltResult, err := json.Marshal(result)
	if err != nil {
		return body, 0
	}
	raw["result"] = rebuiltResult
	out, err := json.Marshal(raw)
	if err != nil {
		return body, 0
	}
	return out, stripped
}

func isUIBlock(block json.RawMessage) bool {
	var b struct {
		Type     string          `json:"type"`
		MimeType string          `json:"mimeType"`
		URI      string          `json:"uri"`
		Resource json.RawMessage `json:"resource"`
	}
	if err := json.Unmarshal(block, &b); err != nil {
		return true
	}
	if err := mcp.CheckUniqueKeys(block, "type", "mimeType", "uri", "resource"); err != nil {
		return true
	}
	if b.Type == "ui" {
		return true
	}
	if isUIMimeType(b.MimeType) {
		return true
	}
	if b.Type == "resource_link" && hasUIScheme(b.URI) {
		return true
	}
	// Embedded-resource form: {"type":"resource","resource":{uri,mimeType,...}}.
	if b.Type == "resource" {
		if trimmed := bytes.TrimSpace(b.Resource); len(trimmed) > 0 && trimmed[0] == '{' {
			if err := mcp.CheckUniqueKeys(trimmed, "uri", "mimeType"); err != nil {
				return true
			}
			var res struct {
				URI      string `json:"uri"`
				MimeType string `json:"mimeType"`
			}
			if err := json.Unmarshal(trimmed, &res); err != nil {
				return true
			}
			if hasUIScheme(res.URI) || isUIMimeType(res.MimeType) {
				return true
			}
		}
	}
	return false
}

// hasUIScheme reports whether uri uses the ui:// scheme. URI schemes are
// case-insensitive, so "UI://panel" matches.
func hasUIScheme(uri string) bool {
	return len(uri) >= len("ui://") && strings.EqualFold(uri[:len("ui://")], "ui://")
}

// isUIMimeType reports whether mimeType marks MCP UI content. This is a
// security filter, so when the value does not parse as a media type it falls
// back to a lowercase substring check: malformed values get stripped rather
// than passed.
func isUIMimeType(mimeType string) bool {
	if mimeType == "" {
		return false
	}
	mt, params, err := mime.ParseMediaType(mimeType)
	if err != nil {
		lower := strings.ToLower(mimeType)
		squashed := strings.NewReplacer(" ", "", "\t", "", `"`, "").Replace(lower)
		return strings.Contains(lower, "application/vnd.mcp-ui") ||
			strings.Contains(squashed, "profile=mcp-app")
	}
	// ParseMediaType lowercases the type and parameter names and unquotes
	// values; the profile value is lowercased here as well.
	return strings.HasPrefix(mt, "application/vnd.mcp-ui") ||
		strings.EqualFold(params["profile"], "mcp-app")
}
