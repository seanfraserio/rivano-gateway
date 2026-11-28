package mcp

import "testing"

func TestHeaderCodec(t *testing.T) {
	cases := []struct{ name, raw, encoded string }{
		{"ascii passthrough", "fs_read", "fs_read"},
		{"non-ascii round-trips", "fs_lésen", "=?base64?ZnNfbMOpc2Vu?="},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := EncodeHeaderValue(c.raw); got != c.encoded {
				t.Fatalf("Encode(%q)=%q, want %q", c.raw, got, c.encoded)
			}
			if got := DecodeHeaderValue(c.encoded); got != c.raw {
				t.Fatalf("Decode(%q)=%q, want %q", c.encoded, got, c.raw)
			}
		})
	}
	// Malformed sentinel: returned unchanged so raw comparison governs.
	if got := DecodeHeaderValue("=?base64?not!!valid?="); got != "=?base64?not!!valid?=" {
		t.Fatalf("malformed sentinel mutated: %q", got)
	}

	// Short / overlapping sentinels must not panic.
	for _, s := range []string{
		"",
		"?=",
		"=?base64?",
		"=?base64?=",
		"=?base64?a?=",
	} {
		if got := DecodeHeaderValue(s); got != s {
			t.Fatalf("DecodeHeaderValue(%q)=%q, want unchanged", s, got)
		}
	}
	if got := DecodeHeaderValue("=?base64??="); got != "" {
		t.Fatalf("DecodeHeaderValue(%q)=%q, want empty string", "=?base64??=", got)
	}
}
