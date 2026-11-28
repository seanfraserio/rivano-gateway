package config

import (
	"strings"
	"testing"
)

// goodSessionKey is exactly 32 bytes; low-entropy on purpose so secret
// scanners do not mistake it for a credential.
var goodSessionKey = strings.Repeat("k", 32)

func TestSessionBindingKey_UnsetIsAllowed(t *testing.T) {
	c, err := loadRLSConfig(t, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.SessionBindingKey != "" {
		t.Errorf("unset key should stay empty (the proxy generates one), got %q", c.SessionBindingKey)
	}
}

func TestSessionBindingKey_Literal32BytesAccepted(t *testing.T) {
	c, err := loadRLSConfig(t, "session_binding_key: "+goodSessionKey+"\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.SessionBindingKey != goodSessionKey {
		t.Errorf("key=%q", c.SessionBindingKey)
	}
}

func TestSessionBindingKey_ShortKeyRejected(t *testing.T) {
	_, err := loadRLSConfig(t, "session_binding_key: too-short\n")
	if err == nil {
		t.Fatal("expected error for a key shorter than 32 bytes")
	}
	for _, want := range []string{"session_binding_key", "32"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q should mention %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "too-short") {
		t.Errorf("error must not echo the key: %v", err)
	}
}

func TestSessionBindingKey_EnvExpansion(t *testing.T) {
	t.Setenv("MCPGW_TEST_SESSION_KEY", goodSessionKey)
	c, err := loadRLSConfig(t, "session_binding_key: ${MCPGW_TEST_SESSION_KEY}\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.SessionBindingKey != goodSessionKey {
		t.Errorf("expanded key=%q, want the env value", c.SessionBindingKey)
	}
}

func TestSessionBindingKey_ExpandedShortKeyRejected(t *testing.T) {
	t.Setenv("MCPGW_TEST_SESSION_KEY", "short")
	_, err := loadRLSConfig(t, "session_binding_key: ${MCPGW_TEST_SESSION_KEY}\n")
	if err == nil || !strings.Contains(err.Error(), "32") {
		t.Fatalf("want a 32-byte minimum error after expansion, got %v", err)
	}
}

func TestSessionBindingKey_UnsetEnvReferenceRejected(t *testing.T) {
	// A key that names an env var which is unset/empty must fail loudly rather
	// than silently fall back to a random per-process key (which would break
	// multi-replica deployments in a hard-to-diagnose way).
	t.Setenv("MCPGW_TEST_SESSION_KEY_UNSET", "")
	_, err := loadRLSConfig(t, "session_binding_key: ${MCPGW_TEST_SESSION_KEY_UNSET}\n")
	if err == nil {
		t.Fatal("expected an error when session_binding_key expands to empty")
	}
	if !strings.Contains(err.Error(), "session_binding_key") {
		t.Errorf("error %q should name the field", err)
	}
}
