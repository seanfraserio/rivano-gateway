package policy

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

// compiledRedact holds a pre-compiled regex and its replacement string.
//
// Field-scoped redaction (jsonPath != ""):
//   - The body is parsed as JSON and the regex is applied ONLY to the decoded
//     string values at the specified dot-notation path. This defeats the
//     JSON-escape bypass that affects raw-byte redaction: a secret split by a
//     \uXXXX escape (e.g. \u002d for "-") is reassembled in the decoded value
//     and matches correctly.
//   - Path syntax: dot-separated keys with "[]" for array iteration.
//     Example: result.content[].text visits every element of the content
//     array and applies the regex to its "text" field.
//   - When the body is not valid JSON, field-scoped rules fall back to raw-byte
//     application so redaction is never silently lost on a malformed body.
//
// Raw-byte redaction (jsonPath == "", the v1 default):
//   - Each rule's regex is applied globally over the raw JSON-RPC body bytes
//     using regexp.ReplaceAll. JSON string escapes can split a secret across an
//     escape boundary, causing a match miss. Operators relying on exact secret
//     patterns should use field-scoped redaction (set jsonpath) or verify
//     against real upstream payloads.
type compiledRedact struct {
	re          *regexp.Regexp
	replacement string
	jsonPath    string
}

func compileRedact(rs []config.RedactRule) ([]compiledRedact, error) {
	out := make([]compiledRedact, 0, len(rs))
	for _, r := range rs {
		re, err := regexp.Compile(r.Regex)
		if err != nil {
			return nil, err
		}
		out = append(out, compiledRedact{re: re, replacement: r.Replacement, jsonPath: r.JSONPath})
	}
	return out, nil
}

// applyRedact applies each compiled rule to body in order, returning the
// mutated bytes. Rules with a jsonPath use field-scoped redaction; rules
// without use raw-byte redaction (v1 behavior).
func applyRedact(body []byte, rules []compiledRedact) []byte {
	out := body
	for _, r := range rules {
		if r.jsonPath != "" {
			out = applyFieldScopedRedact(out, r)
		} else {
			out = r.re.ReplaceAll(out, []byte(r.replacement))
		}
	}
	return out
}

// applyFieldScopedRedact parses body as JSON, navigates to the values at the
// rule's path, applies the regex to each decoded string value, and re-encodes.
// If the body is not valid JSON, it falls back to raw-byte application so
// redaction is never silently lost.
func applyFieldScopedRedact(body []byte, r compiledRedact) []byte {
	root, err := decodeJSONPreservingNumbers(body)
	if err != nil {
		// Not valid JSON — fall back to raw-byte redaction so a malformed
		// upstream response still gets some protection rather than none.
		return r.re.ReplaceAll(body, []byte(r.replacement))
	}
	pathParts := parseJSONPath(r.jsonPath)
	visited := 0
	root = walkAndRedact(root, pathParts, r, &visited)
	if visited == 0 {
		// Path matched nothing; fall back to raw-byte to avoid silently
		// skipping a rule the operator expected to fire. This also covers
		// the case where the path shape doesn't match (e.g. content is an
		// object not an array).
		return r.re.ReplaceAll(body, []byte(r.replacement))
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(root); err != nil {
		// Re-encoding failed — return the original to avoid corruption.
		return body
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// decodeJSONPreservingNumbers decodes body as a single JSON value with
// UseNumber so numeric tokens stay as json.Number (their original text) and
// round-trip verbatim on re-encode. Decoding into float64 would silently
// change integers above 2^53 (including the JSON-RPC id) and reformat values
// such as 1.10 or 1E+2. Trailing data after the first value is an error, as
// with json.Unmarshal.
func decodeJSONPreservingNumbers(body []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		// Anything but a clean EOF means trailing data (or a syntax error).
		return nil, io.ErrUnexpectedEOF
	}
	return root, nil
}

// parseJSONPath splits a dot-notation path into segments. A segment ending
// in "[]" denotes array iteration. Example: "result.content[].text" →
// ["result", "content[]", "text"].
func parseJSONPath(path string) []string {
	return strings.Split(path, ".")
}

// walkAndRedact recursively navigates the parsed JSON tree following pathParts,
// applying the regex to string values at the terminal path. Returns the
// (possibly modified) tree. visited counts how many string values were
// evaluated by the regex, so the caller can detect a path miss.
func walkAndRedact(node any, pathParts []string, r compiledRedact, visited *int) any {
	if len(pathParts) == 0 {
		// Terminal: apply regex if this is a string.
		if s, ok := node.(string); ok {
			*visited++
			return string(r.re.ReplaceAll([]byte(s), []byte(r.replacement)))
		}
		return node
	}
	seg := pathParts[0]
	rest := pathParts[1:]

	isArray := strings.HasSuffix(seg, "[]")
	key := seg
	if isArray {
		key = strings.TrimSuffix(seg, "[]")
	}

	switch m := node.(type) {
	case map[string]any:
		val, ok := m[key]
		if !ok {
			return node
		}
		if isArray {
			if arr, ok := val.([]any); ok {
				for i, elem := range arr {
					arr[i] = walkAndRedact(elem, rest, r, visited)
				}
				m[key] = arr
			}
			return m
		}
		m[key] = walkAndRedact(val, rest, r, visited)
		return m
	case []any:
		// Path started with an array literal at root — iterate.
		for i, elem := range m {
			m[i] = walkAndRedact(elem, pathParts, r, visited)
		}
		return m
	default:
		return node
	}
}
