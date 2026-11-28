package main

import (
	"os"
	"strings"
	"testing"
)

func TestKeyRotate_EmitsBothKeys(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withKeys := string(body) + `
auth:
  enabled: true
  keys:
    - id: prod
      hash: "` + mustHash(t, "old-raw") + `"
      scopes: ["*"]
`
	if err := os.WriteFile(cfg, []byte(withKeys), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{
			"key", "rotate", "--config=" + cfg,
			"--id=prod", "--grace=2h",
		})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	for _, want := range []string{
		"NEW KEY",
		"mcpgw_live_",
		"id: prod",
		"id: prod-next",
		"expires_at:", // old key got an expiry
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rotate output missing %q\nfull output:\n%s", want, out)
		}
	}
}

func TestKeyRotate_NotFound(t *testing.T) {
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
		code := rootCommand().dispatch([]string{"key", "rotate", "--config=" + cfg, "--id=ghost"})
		if code == exitOK {
			t.Fatalf("expected non-zero exit")
		}
	})
	if !strings.Contains(stderr, "no key with id") {
		t.Fatalf("expected not-found error, got: %s", stderr)
	}
}

func TestKeyRotate_RejectsDuplicateNewID(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withKeys := string(body) + `
auth:
  enabled: true
  keys:
    - id: prod
      hash: "` + mustHash(t, "old") + `"
    - id: prod-next
      hash: "` + mustHash(t, "already-there") + `"
`
	if err := os.WriteFile(cfg, []byte(withKeys), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	stderr := captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"key", "rotate", "--config=" + cfg, "--id=prod"})
		if code == exitOK {
			t.Fatalf("expected non-zero exit")
		}
	})
	if !strings.Contains(stderr, "already exists") {
		t.Fatalf("expected duplicate-id error, got: %s", stderr)
	}
}
