package policy

import (
	"regexp"
	"strings"
	"testing"
)

// TestApplyRedact_FieldScoped defeats the JSON-escape bypass that affects raw
// byte redaction. By decoding the JSON and applying the regex to the decoded
// string value at the given path, a secret split by \uXXXX escapes matches.
func TestApplyRedact_FieldScoped(t *testing.T) {
	// Body where the secret is split across a JSON unicode escape boundary.
	// Raw byte regex `Bearer sk-[A-Za-z0-9-]+` would NOT match because the
	// `\u002d` (dash) breaks the character run in the serialized bytes.
	body := []byte("{\"result\":{\"content\":[{\"text\":\"key=Bearer sk\\u002dleaked123\"}]}}")

	rules := []compiledRedact{
		{jsonPath: "result.content[].text", re: regexp.MustCompile(`Bearer sk-[A-Za-z0-9-]+`), replacement: "[REDACTED]"},
	}
	out := applyRedact(body, rules)
	if strings.Contains(string(out), "leaked123") {
		t.Fatalf("field-scoped redact missed escaped secret: %s", out)
	}
	if !strings.Contains(string(out), "[REDACTED]") {
		t.Fatalf("redact replacement missing: %s", out)
	}
}

// TestApplyRedact_FieldScoped_NestedPath checks path navigation through nested
// objects and arrays.
func TestApplyRedact_FieldScoped_NestedPath(t *testing.T) {
	body := []byte(`{"result":{"content":[{"text":"secret=AKIAABCDEFGHIJKLMNOP","type":"text"}]}}`)
	rules := []compiledRedact{
		{jsonPath: "result.content[].text", re: regexp.MustCompile(`AKIA[A-Z0-9]{16}`), replacement: "[KEY]"},
	}
	out := applyRedact(body, rules)
	if strings.Contains(string(out), "AKIAABCDEFGHIJKLMNOP") {
		t.Fatalf("nested-path redact missed: %s", out)
	}
}

// TestApplyRedact_FieldScoped_OnlyMatchesAtPath verifies that field-scoped
// redaction does NOT redact content outside the named path.
func TestApplyRedact_FieldScoped_OnlyMatchesAtPath(t *testing.T) {
	body := []byte(`{"result":{"content":[{"text":"AKIAABCDEFGHIJKLMNOP"}],"meta":"AKIAABCDEFGHIJKLMNOP"}}`)
	rules := []compiledRedact{
		{jsonPath: "result.content[].text", re: regexp.MustCompile(`AKIA[A-Z0-9]{16}`), replacement: "[KEY]"},
	}
	out := applyRedact(body, rules)
	s := string(out)
	if strings.Contains(s, `"text":"AKIA`) {
		t.Fatalf("text field not redacted: %s", s)
	}
	// The meta field should still contain the secret — not in scope.
	if !strings.Contains(s, "AKIAABCDEFGHIJKLMNOP") {
		t.Fatalf("redaction over-reached into meta field: %s", s)
	}
}

// TestApplyRedact_RawBytes_BackwardCompat verifies that a rule with no path
// still applies over raw bytes (v1 backward compatibility).
func TestApplyRedact_RawBytes_BackwardCompat(t *testing.T) {
	body := []byte(`{"text":"Bearer sk-secret123"}`)
	rules := []compiledRedact{
		{re: regexp.MustCompile(`Bearer sk-[A-Za-z0-9-]+`), replacement: "[REDACTED]"},
	}
	out := applyRedact(body, rules)
	if strings.Contains(string(out), "sk-secret123") {
		t.Fatalf("raw byte redact missed: %s", out)
	}
}

// TestApplyRedact_FieldScoped_UnparseableJSON_Passthrough verifies that when
// the body is not valid JSON, a field-scoped rule falls back to raw-byte
// application rather than failing the whole request.
func TestApplyRedact_FieldScoped_UnparseableJSON_Passthrough(t *testing.T) {
	body := []byte(`not json at all Bearer sk-secret123`)
	rules := []compiledRedact{
		{jsonPath: "result.content[].text", re: regexp.MustCompile(`Bearer sk-[A-Za-z0-9-]+`), replacement: "[REDACTED]"},
	}
	out := applyRedact(body, rules)
	if strings.Contains(string(out), "sk-secret123") {
		t.Fatalf("fallback raw-byte redact missed: %s", out)
	}
}

// TestApplyRedact_FieldScoped_PreservesNumbersExactly verifies that the
// decode/re-encode round trip does not alter numeric tokens. Keys are in
// sorted order so the re-encoded body is comparable byte-for-byte.
func TestApplyRedact_FieldScoped_PreservesNumbersExactly(t *testing.T) {
	rules := []compiledRedact{
		{jsonPath: "params.arguments.text", re: regexp.MustCompile(`Bearer sk-[A-Za-z0-9-]+`), replacement: "[REDACTED]"},
	}
	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "large integer in arguments",
			body: `{"params":{"arguments":{"big":9007199254740993,"text":"Bearer sk-abc123"}}}`,
			want: `{"params":{"arguments":{"big":9007199254740993,"text":"[REDACTED]"}}}`,
		},
		{
			name: "large numeric id",
			body: `{"id":9007199254740993,"params":{"arguments":{"text":"Bearer sk-abc123"}}}`,
			want: `{"id":9007199254740993,"params":{"arguments":{"text":"[REDACTED]"}}}`,
		},
		{
			name: "int64 max id",
			body: `{"id":9223372036854775807,"params":{"arguments":{"text":"Bearer sk-abc123"}}}`,
			want: `{"id":9223372036854775807,"params":{"arguments":{"text":"[REDACTED]"}}}`,
		},
		{
			name: "trailing zero float",
			body: `{"params":{"arguments":{"f":1.10,"text":"Bearer sk-abc123"}}}`,
			want: `{"params":{"arguments":{"f":1.10,"text":"[REDACTED]"}}}`,
		},
		{
			name: "exponent beyond float64 range",
			body: `{"params":{"arguments":{"huge":1e400,"text":"Bearer sk-abc123"}}}`,
			want: `{"params":{"arguments":{"huge":1e400,"text":"[REDACTED]"}}}`,
		},
		{
			name: "exponent form kept verbatim",
			body: `{"params":{"arguments":{"e":1E+2,"text":"Bearer sk-abc123"}}}`,
			want: `{"params":{"arguments":{"e":1E+2,"text":"[REDACTED]"}}}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out := applyRedact([]byte(tt.body), rules)
			if string(out) != tt.want {
				t.Fatalf("numbers not preserved\n got: %s\nwant: %s", out, tt.want)
			}
		})
	}
}

// TestApplyRedact_FieldScoped_TrailingDataIsInvalidJSON verifies that data
// after the first JSON value is treated as invalid JSON (raw-byte fallback),
// matching json.Unmarshal semantics.
func TestApplyRedact_FieldScoped_TrailingDataIsInvalidJSON(t *testing.T) {
	body := []byte(`{"text":"Bearer sk-abc123"} trailing`)
	rules := []compiledRedact{
		{jsonPath: "text", re: regexp.MustCompile(`Bearer sk-[A-Za-z0-9-]+`), replacement: "[REDACTED]"},
	}
	got := string(applyRedact(body, rules))
	want := `{"text":"[REDACTED]"} trailing`
	if got != want {
		t.Fatalf("trailing data must use raw-byte fallback\n got: %s\nwant: %s", got, want)
	}
}

func TestApplyRedact_FieldScoped_DoesNotHTMLEscape(t *testing.T) {
	body := []byte(`{"result":{"content":[{"text":"token=sk-secret"}],"note":"a<b&c>d"}}`)
	rules := []compiledRedact{
		{jsonPath: "result.content[].text", re: regexp.MustCompile(`sk-secret`), replacement: "[REDACTED]"},
		{re: regexp.MustCompile(`a<b&c>d`), replacement: "[MATCHED]"},
	}
	got := string(applyRedact(body, rules))
	if strings.Contains(got, `\u003c`) || strings.Contains(got, `\u0026`) || strings.Contains(got, `\u003e`) {
		t.Fatalf("field-scoped redact HTML-escaped output: %s", got)
	}
	if !strings.Contains(got, `"[MATCHED]"`) {
		t.Fatalf("subsequent raw-byte redact missed unescaped < & >: %s", got)
	}
}
