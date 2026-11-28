package mcp

import (
	"encoding/base64"
	"strings"
)

// Non-ASCII values in MCP routing headers (Mcp-Name, Mcp-Param-*) are carried
// base64-sentinel-encoded: =?base64?<std-base64>?= (2026-07-28). Servers and
// intermediaries MUST decode the sentinel before comparing a header against
// the body, and MUST encode when emitting a non-ASCII value.
//
// RC-verified 2026-07-08; re-verify the exact alphabet against the final
// spec text week of 2026-07-28.
const (
	sentinelPrefix = "=?base64?"
	sentinelSuffix = "?="
)

// DecodeHeaderValue returns the decoded form of a possibly sentinel-encoded
// header value. Values without the sentinel — and sentinels that fail to
// decode — are returned unchanged, so a raw comparison against the body
// still governs.
func DecodeHeaderValue(v string) string {
	if len(v) < len(sentinelPrefix)+len(sentinelSuffix) || !strings.HasPrefix(v, sentinelPrefix) || !strings.HasSuffix(v, sentinelSuffix) {
		return v
	}
	inner := v[len(sentinelPrefix) : len(v)-len(sentinelSuffix)]
	decoded, err := base64.StdEncoding.DecodeString(inner)
	if err != nil {
		return v
	}
	return string(decoded)
}

// EncodeHeaderValue returns v sentinel-encoded when it contains bytes not
// valid in an HTTP header value (anything outside printable ASCII), and v
// unchanged otherwise.
func EncodeHeaderValue(v string) string {
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return sentinelPrefix + base64.StdEncoding.EncodeToString([]byte(v)) + sentinelSuffix
		}
	}
	return v
}
