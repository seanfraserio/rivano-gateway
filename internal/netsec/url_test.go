package netsec

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestRedactURL(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "plain url unchanged",
			in:   "https://mcp.example.com/mcp?v=1",
			want: "https://mcp.example.com/mcp?v=1",
		},
		{
			name: "userinfo password redacted",
			in:   "rediss://alice:s3cr3t@redis.internal:6379/0",
			want: "rediss://REDACTED:REDACTED@redis.internal:6379/0",
		},
		{
			name: "sensitive query params including hyphenated",
			in:   "https://gw.example.com/mcp?api-key=abc&access-token=xyz&foo=bar&x-custom-secret=123",
			want: "https://gw.example.com/mcp?api-key=REDACTED&access-token=REDACTED&foo=bar&x-custom-secret=REDACTED",
		},
		{
			name: "invalid url",
			in:   "://bad\x7furl",
			want: "<invalid-url>",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := RedactURL(tc.in); got != tc.want {
				t.Fatalf("RedactURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSanitizeURLError(t *testing.T) {
	inner := errors.New("connection refused")
	err := &url.Error{
		Op:  "Post",
		URL: "https://user:topsecret@upstream.internal/mcp?api-key=mykey&ok=1",
		Err: inner,
	}
	sanitized := SanitizeURLError(err)
	got := sanitized.Error()
	if strings.Contains(got, "topsecret") || strings.Contains(got, "mykey") {
		t.Fatalf("sanitized error leaked secret: %q", got)
	}
	if !strings.Contains(got, "connection refused") || !strings.Contains(got, "ok=1") {
		t.Fatalf("sanitized error lost diagnostic detail: %q", got)
	}
	if !errors.Is(sanitized, inner) {
		t.Fatalf("sanitized error broke errors.Is chain")
	}
}
