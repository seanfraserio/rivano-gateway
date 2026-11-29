package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// oauthBase enables OAuth with a valid required-field set so a test can vary
// one field (metadata_path) at a time.
func oauthBase(metadataPath string) string {
	body := `
auth:
  enabled: true
  oauth:
    enabled: true
    issuer: https://idp.test
    audience: mcpgw
    jwks_url: https://idp.test/jwks
`
	if metadataPath != "" {
		body += "    metadata_path: " + metadataPath + "\n"
	}
	return body
}

func TestTrustedProxies_RejectsUniversalCIDR(t *testing.T) {
	for _, cidr := range []string{"0.0.0.0/0", "::/0", "::ffff:0:0/0"} {
		t.Run(cidr, func(t *testing.T) {
			_, err := loadRLSConfig(t, "trusted_proxies:\n  - "+cidr+"\n")
			if err == nil {
				t.Fatalf("want error for %s: a /0 trusts every peer and makes forwarded identity attacker-chosen", cidr)
			}
			if !strings.Contains(err.Error(), "trusted_proxies[0]") {
				t.Fatalf("err=%v, want it to name the offending entry", err)
			}
		})
	}
}

func TestTrustedProxies_AcceptsBroadButFiniteCIDR(t *testing.T) {
	if _, err := loadRLSConfig(t, "trusted_proxies:\n  - 10.0.0.0/8\n  - 2001:db8::/32\n"); err != nil {
		t.Fatalf("Load: %v (a finite, non-zero prefix must still be accepted)", err)
	}
}

func TestOAuthMetadataPath(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{name: "default omitted", path: ""},
		{name: "rfc 9728 default", path: "/.well-known/oauth-protected-resource"},
		{name: "custom well-known", path: "/.well-known/oauth-protected-resource/mcp"},
		{name: "custom segment", path: "/oauth/metadata"},
		{name: "missing leading slash", path: ".well-known/oauth-protected-resource", wantErr: true},
		{name: "scheme and host", path: "https://idp.test/metadata", wantErr: true},
		{name: "query string", path: "/metadata?x=1", wantErr: true},
		{name: "fragment", path: "/metadata#frag", wantErr: true},
		{name: "dot-dot traversal", path: "/a/../mcp", wantErr: true},
		{name: "duplicate slash", path: "//metadata", wantErr: true},
		{name: "duplicate interior slash", path: "/a//b", wantErr: true},
		{name: "trailing slash", path: "/metadata/", wantErr: true},
		{name: "whitespace", path: "/meta data", wantErr: true},
		{name: "root", path: "/", wantErr: true},
		{name: "percent-encoded slash", path: "/oauth%2Fmetadata", wantErr: true},
		{name: "percent-encoded dot segment", path: "/%2e%2e/mcp", wantErr: true},
		{name: "percent-encoded hyphen", path: "/.well-known/oauth%2Dprotected-resource", wantErr: true},
		{name: "backslash", path: `/oauth\metadata`, wantErr: true},
		{name: "serve mux wildcard", path: "/oauth/{id}", wantErr: true},
		{name: "serve mux wildcard tail", path: "/oauth/{path...}", wantErr: true},
		{name: "serve mux end anchor", path: "/oauth/{$}", wantErr: true},
		{name: "collides with mcp", path: "/mcp", wantErr: true},
		{name: "collides with healthz", path: "/healthz", wantErr: true},
		{name: "collides with readyz", path: "/readyz", wantErr: true},
		{name: "collides case-insensitively with mcp", path: "/MCP", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadRLSConfig(t, oauthBase(tc.path))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Load accepted metadata_path %q", tc.path)
				}
				if !strings.Contains(err.Error(), "metadata_path") {
					t.Fatalf("err=%v, want it to name auth.oauth.metadata_path", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Load(%q): %v", tc.path, err)
			}
		})
	}
}

// ValidateMetadataPath is the single validator shared by config.Load and the
// server's startup/SIGHUP paths. Control characters and percent-encoding are
// exercised directly here because a tab in a YAML plain scalar would make the
// fixture invalid for reasons unrelated to the validator.
func TestValidateMetadataPath_RejectsControlAndEncodedForms(t *testing.T) {
	valid := []string{
		"",
		DefaultMetadataPath,
		"/oauth/metadata",
		"/a/b/c.json",
	}
	for _, p := range valid {
		if err := ValidateMetadataPath(p); err != nil {
			t.Errorf("ValidateMetadataPath(%q) = %v, want nil", p, err)
		}
	}
	invalid := []string{
		"/oauth	metadata",
		"/oauth\nmetadata",
		"/oauth\x00metadata",
		"/oauth\x7fmetadata",
		"/oauth%20metadata",
		"/oauth/%zz",
		`/oauth\metadata`,
		"/oauth/{id}",
		"/oauth/{$}",
		"/a/./b",
		"/a/../b",
		"/a//b",
		"/a/",
		"/a?x=1",
		"/a#frag",
		"//a",
		"a",
		"/",
		"/mcp",
		"/healthz",
		"/readyz",
	}
	for _, p := range invalid {
		if err := ValidateMetadataPath(p); err == nil {
			t.Errorf("ValidateMetadataPath(%q) = nil, want error", p)
		}
	}
}

// loadKafkaSink loads a minimal config whose only audit sink is a Kafka sink
// with the given trailing (indented) sink fields.
func loadKafkaSink(t *testing.T, sinkFields string) (*Config, error) {
	t.Helper()
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  sinks:
    - type: kafka
      brokers: [kafka-1:9092]
      topic: mcpgw-audit
` + sinkFields
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestKafkaSASL_RequiresTLSForPlain(t *testing.T) {
	_, err := loadKafkaSink(t, `      sasl:
        mechanism: plain
        username_env: KAFKA_USER
        password_env: KAFKA_PASS
`)
	if err == nil {
		t.Fatal("plain SASL without TLS accepted; the password would go over the wire in cleartext")
	}
	if !strings.Contains(err.Error(), "tls.enabled") {
		t.Fatalf("err=%v, want it to name tls.enabled as the remedy", err)
	}
}

func TestKafkaSASL_PlainWithTLSIsAccepted(t *testing.T) {
	if _, err := loadKafkaSink(t, `      tls:
        enabled: true
      sasl:
        mechanism: plain
        username_env: KAFKA_USER
        password_env: KAFKA_PASS
`); err != nil {
		t.Fatalf("plain SASL over TLS should load: %v", err)
	}
}

func TestKafkaSASL_ScramWithoutTLSCountsAsWarningNotError(t *testing.T) {
	// SCRAM does not transmit the password, so this stays a warning; the point
	// of the test is that it is not a hard error (which would break documented
	// in-cluster deployments that terminate TLS elsewhere).
	if _, err := loadKafkaSink(t, `      sasl:
        mechanism: scram-sha-512
        username_env: KAFKA_USER
        password_env: KAFKA_PASS
`); err != nil {
		t.Fatalf("scram without TLS should load with a warning: %v", err)
	}
}

func TestKafkaSASL_RequiresEnvNames(t *testing.T) {
	for _, fields := range []string{
		`      sasl:
        mechanism: scram-sha-512
        password_env: KAFKA_PASS
`,
		`      sasl:
        mechanism: scram-sha-512
        username_env: KAFKA_USER
`,
	} {
		if _, err := loadKafkaSink(t, fields); err == nil {
			t.Fatalf("sasl without both username_env/password_env accepted:\n%s", fields)
		} else if !strings.Contains(err.Error(), "username_env") {
			t.Fatalf("err=%v, want it to name username_env/password_env", err)
		}
	}
}

func TestKafkaSASL_WithoutMechanismNeedsNoCredentials(t *testing.T) {
	if _, err := loadKafkaSink(t, ""); err != nil {
		t.Fatalf("a Kafka sink without SASL should load: %v", err)
	}
}

func TestKafkaSASL_PlainWithCAFileOnlyIsAccepted(t *testing.T) {
	caPath := writeTestCAPEM(t)
	if _, err := loadKafkaSink(t, `      tls:
        ca_file: `+caPath+`
      sasl:
        mechanism: plain
        username_env: KAFKA_USER
        password_env: KAFKA_PASS
`); err != nil {
		t.Fatalf("plain SASL with tls.ca_file (implicitly enabling TLS) should load: %v", err)
	}
}

func TestAuditSink_RetentionDaysCapped(t *testing.T) {
	writeAndLoad := func(retention int) error {
		body := `listen: 127.0.0.1:7332
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
default_upstream: fs
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/audit.jsonl
  sinks:
    - type: s3
      bucket: b
      region: us-east-1
      retention_days: ` + strconv.Itoa(retention) + "\n"
		p := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(p)
		return err
	}
	if err := writeAndLoad(36501); err == nil || !strings.Contains(err.Error(), "retention_days") {
		t.Fatalf("err=%v, want retention_days upper-bound error", err)
	}
	if err := writeAndLoad(36500); err != nil {
		t.Fatalf("retention_days=36500 should be accepted: %v", err)
	}
}

func TestValidate_IdempotentAfterHeaderEnvExpansion(t *testing.T) {
	// A secret containing "$OTHER" must not be re-expanded on subsequent Validate() calls.
	t.Setenv("MCPGW_TEST_SECRET", "tok-$MCPGW_TEST_OTHER-end")
	t.Setenv("MCPGW_TEST_OTHER", "SHOULD_NOT_EXPAND")
	body := `listen: 127.0.0.1:7332
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
default_upstream: fs
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
guardrails:
  - name: g1
    url: https://guard.example/check
    headers:
      Authorization: "Bearer ${MCPGW_TEST_SECRET}"
audit:
  path: /tmp/audit.jsonl
  sinks:
    - type: webhook
      url: https://hooks.example/ingest
      headers:
        Authorization: "Bearer ${MCPGW_TEST_SECRET}"
`
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := "Bearer tok-$MCPGW_TEST_OTHER-end"
	if got := c.Guardrails[0].Headers["Authorization"]; got != want {
		t.Fatalf("guardrail header after Load = %q, want %q", got, want)
	}
	if got := c.Audit.Sinks[0].Headers["Authorization"]; got != want {
		t.Fatalf("webhook header after Load = %q, want %q", got, want)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("second Validate(): %v", err)
	}
	if got := c.Guardrails[0].Headers["Authorization"]; got != want {
		t.Fatalf("guardrail header mutated by Validate() = %q, want %q", got, want)
	}
	if got := c.Audit.Sinks[0].Headers["Authorization"]; got != want {
		t.Fatalf("webhook header mutated by Validate() = %q, want %q", got, want)
	}
}
