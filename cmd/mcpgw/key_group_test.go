package main

import (
	"os"
	"strings"
	"testing"
)

func TestKeyList_AuthDisabled(t *testing.T) {
	cfg := writeMinimalConfig(t)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"key", "list", "--config=" + cfg})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "auth disabled") {
		t.Fatalf("expected 'auth disabled' message, got: %s", out)
	}
}

func TestKeyList_WithKeys(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withKeys := string(body) + `
auth:
  enabled: true
  keys:
    - id: key-a
      hash: "` + mustHash(t, "raw-a") + `"
      scopes: ["*"]
    - id: key-b
      hash: "` + mustHash(t, "raw-b") + `"
      scopes: ["read", "write"]
`
	if err := os.WriteFile(cfg, []byte(withKeys), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"key", "list", "--config=" + cfg})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	for _, want := range []string{"key-a", "key-b", "read,write"} {
		if !strings.Contains(out, want) {
			t.Errorf("key list output missing %q\ngot:\n%s", want, out)
		}
	}
	if strings.Contains(out, "argon2id") {
		t.Fatalf("key list leaked hash:\n%s", out)
	}
}

func TestKeyRevoke_RemovesKey(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withKeys := string(body) + `
auth:
  enabled: true
  keys:
    - id: keep
      hash: "` + mustHash(t, "keep") + `"
    - id: drop
      hash: "` + mustHash(t, "drop") + `"
`
	if err := os.WriteFile(cfg, []byte(withKeys), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"key", "revoke", "--config=" + cfg, "--id=drop"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "keep") {
		t.Errorf("expected stanza to retain 'keep' key: %s", out)
	}
	if strings.Contains(out, "id: drop") {
		t.Errorf("revoked key still in output: %s", out)
	}
}

func TestKeyRevoke_NotFound(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withKeys := string(body) + `
auth:
  enabled: true
  keys:
    - id: alpha
      hash: "` + mustHash(t, "alpha") + `"
`
	if err := os.WriteFile(cfg, []byte(withKeys), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	stderr := captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"key", "revoke", "--config=" + cfg, "--id=ghost"})
		if code == exitOK {
			t.Fatalf("expected non-zero exit code")
		}
	})
	if !strings.Contains(stderr, "no key with id") {
		t.Fatalf("expected not-found error, got: %s", stderr)
	}
}
