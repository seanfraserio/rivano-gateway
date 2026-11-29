package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestConfigValidate_OK(t *testing.T) {
	cfg := writeMinimalConfig(t)
	code := exitInternal
	out := captureStdout(t, func() {
		code = rootCommand().dispatch([]string{"config", "validate", "--config=" + cfg})
	})
	if code != exitOK {
		t.Fatalf("expected exitOK, got %d", code)
	}
	if !strings.Contains(out, "ok:") {
		t.Fatalf("expected ok message, got: %s", out)
	}
}

func TestConfigValidate_AcceptsPositionalPath(t *testing.T) {
	cfg := writeMinimalConfig(t)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"config", "validate", cfg})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "ok: "+cfg) {
		t.Fatalf("expected positional config path to be validated, got: %s", out)
	}
}

func TestConfigValidate_BadConfig(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.yaml")
	// Missing required `listen` field.
	if err := os.WriteFile(bad, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	stderr := captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"config", "validate", "--config=" + bad})
		if code != exitConfig {
			t.Fatalf("expected exitConfig=%d, got %d", exitConfig, code)
		}
	})
	if !strings.Contains(stderr, "listen is required") {
		t.Fatalf("expected listen error, got: %s", stderr)
	}
}

func TestConfigShow_MasksSecrets(t *testing.T) {
	cfg := writeMinimalConfig(t)
	// Add an auth key with a hash to verify masking.
	body, _ := os.ReadFile(cfg)
	hash := mustHash(t, "mcpgw_live_test")
	withKey := string(body) + `
auth:
  enabled: true
  keys:
    - id: example
      hash: "` + hash + `"
`
	if err := os.WriteFile(cfg, []byte(withKey), 0o600); err != nil {
		t.Fatalf("rewrite config: %v", err)
	}
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"config", "show", "--config=" + cfg})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "<redacted>") {
		t.Fatalf("expected hash to be masked, got: %s", out)
	}
	if strings.Contains(out, "argon2id$v=") {
		t.Fatalf("hash leaked through in masked output: %s", out)
	}
}

func TestConfigShow_Unmask(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	hash := mustHash(t, "mcpgw_live_test")
	withKey := string(body) + `
auth:
  enabled: true
  keys:
    - id: example
      hash: "` + hash + `"
`
	if err := os.WriteFile(cfg, []byte(withKey), 0o600); err != nil {
		t.Fatalf("rewrite config: %v", err)
	}
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"config", "show", "--config=" + cfg, "--unmask"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "argon2id$v=") {
		t.Fatalf("--unmask did not include hash: %s", out)
	}
}

func TestConfigInit_Stdout(t *testing.T) {
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"config", "init"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	for _, want := range []string{"listen:", "upstreams:", "policy:", "audit:"} {
		if !strings.Contains(out, want) {
			t.Errorf("starter config missing %q\nfull output:\n%s", want, out)
		}
	}
}

func TestConfigInit_RefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "exists.yaml")
	if err := os.WriteFile(path, []byte("# already here"), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	stderr := captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"config", "init", "--out=" + path})
		if code != exitUsage {
			t.Fatalf("expected exitUsage, got %d", code)
		}
	})
	if !strings.Contains(stderr, "refusing to overwrite") {
		t.Fatalf("expected refuse-overwrite error, got: %s", stderr)
	}
}

// URLs are operator config but commonly embed credentials. `config show` must
// not print them by default, while --unmask keeps full fidelity.
func TestMaskSecretsMasksURLUserinfo(t *testing.T) {
	c := &config.Config{
		Upstreams:      []config.Upstream{{Name: "u", URL: "https://alice:s3cr3t-upstream@upstream.internal:8443/mcp"}},
		RateLimitStore: config.RateLimitStoreConfig{URL: "redis://:s3cr3t-redis@redis:6379/0"},
		Auth: config.AuthConfig{OAuth: config.OAuthConfig{
			JWKSURL: "https://idp.example.com/jwks",
		}},
		Audit: config.AuditConfig{Sinks: []config.AuditSink{{
			Type: "webhook", URL: "https://token:s3cr3t-hook@hooks.example/ingest?batch=1",
		}}},
		Guardrails: []config.GuardrailEndpoint{{
			Name: "g", URL: "https://bob:s3cr3t-guard@guard.example/check",
		}},
		Telemetry: config.TelemetryConfig{
			Customer: config.ExporterConfig{Enabled: true, Endpoint: "https://otel:s3cr3t-otel@collector.example:4318"},
		},
	}
	maskSecrets(c)

	urls := []string{
		c.Upstreams[0].URL,
		c.RateLimitStore.URL,
		c.Audit.Sinks[0].URL,
		c.Guardrails[0].URL,
		c.Telemetry.Customer.Endpoint,
	}
	for _, got := range urls {
		if !strings.Contains(got, "redacted@") {
			t.Errorf("URL userinfo not masked: %q", got)
		}
		for _, secret := range []string{"s3cr3t-upstream", "s3cr3t-redis", "s3cr3t-hook", "s3cr3t-guard", "s3cr3t-otel"} {
			if strings.Contains(got, secret) {
				t.Errorf("secret %q leaked in masked URL %q", secret, got)
			}
		}
	}
	if !strings.Contains(c.Audit.Sinks[0].URL, "/ingest?batch=1") {
		t.Errorf("masking lost non-secret URL components: %q", c.Audit.Sinks[0].URL)
	}
	if c.Auth.OAuth.JWKSURL != "https://idp.example.com/jwks" {
		t.Errorf("credential-free URL was rewritten: %q", c.Auth.OAuth.JWKSURL)
	}
}

// maskURLUserinfo historically preserved the whole query string, so a webhook
// token or signed-URL signature passed to `config show` verbatim. Sensitive
// query values are now redacted while non-sensitive parameters survive, and
// guardrail headers get the same treatment as audit-sink headers.
func TestMaskSecretsMasksSensitiveQueryAndGuardrailHeaders(t *testing.T) {
	c := &config.Config{
		Upstreams: []config.Upstream{{Name: "u", URL: "https://up.example/mcp?api_key=up-secret&region=us"}},
		RateLimitStore: config.RateLimitStoreConfig{
			URL: "rediss://redis:6379/0?sasl_password=redis-secret",
		},
		Auth: config.AuthConfig{OAuth: config.OAuthConfig{
			JWKSURL: "https://idp.example/jwks?tenant=acme&signature=jwks-secret",
		}},
		Audit: config.AuditConfig{Sinks: []config.AuditSink{{
			Type:    "webhook",
			URL:     "https://hooks.example/ingest?batch=1&access_token=hook-secret",
			Headers: map[string]string{"Authorization": "Bearer hook-header-secret"},
		}}},
		Guardrails: []config.GuardrailEndpoint{{
			Name: "g",
			URL:  "https://guard.example/check?token=guard-secret",
			Headers: map[string]string{
				"Authorization": "Bearer guard-header-secret",
				"X-Api-Key":     "guard-key-secret",
			},
		}},
		Telemetry: config.TelemetryConfig{
			Customer: config.ExporterConfig{Enabled: true, Endpoint: "https://otel.example:4318/v1/traces?token=otel-secret"},
		},
	}
	maskSecrets(c)

	urls := map[string]string{
		"upstream":  c.Upstreams[0].URL,
		"redis":     c.RateLimitStore.URL,
		"jwks":      c.Auth.OAuth.JWKSURL,
		"audit":     c.Audit.Sinks[0].URL,
		"guardrail": c.Guardrails[0].URL,
		"otel":      c.Telemetry.Customer.Endpoint,
	}
	secrets := []string{
		"up-secret", "redis-secret", "jwks-secret", "hook-secret",
		"guard-secret", "otel-secret", "hook-header-secret",
		"guard-header-secret", "guard-key-secret",
	}
	for name, u := range urls {
		for _, secret := range secrets {
			if strings.Contains(u, secret) {
				t.Errorf("%s URL leaked %q: %q", name, secret, u)
			}
		}
	}
	// Non-sensitive query parameters and header names stay readable.
	for name, want := range map[string]string{
		"upstream":  "region=us",
		"jwks":      "tenant=acme",
		"audit":     "batch=1",
		"guardrail": "token=redacted",
		"otel":      "token=redacted",
	} {
		if !strings.Contains(urls[name], want) {
			t.Errorf("%s URL lost %q: %q", name, want, urls[name])
		}
	}

	if got := c.Audit.Sinks[0].Headers["Authorization"]; got != "<redacted>" {
		t.Errorf("audit header not masked: %q", got)
	}
	for k, got := range c.Guardrails[0].Headers {
		if got != "<redacted>" {
			t.Errorf("guardrail header %q not masked: %q", k, got)
		}
	}
	if len(c.Guardrails[0].Headers) != 2 {
		t.Errorf("guardrail header keys changed: %v", c.Guardrails[0].Headers)
	}
}

func TestMaskSensitiveQuery_PreservesNonSensitiveAndEncoding(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", ""},
		{"batch=1&region=us", "batch=1&region=us"},
		{"token=abc&batch=1", "token=redacted&batch=1"},
		{"batch=1&TOKEN=abc&region=us", "batch=1&TOKEN=redacted&region=us"},
		{"client_secret=abc", "client_secret=redacted"},
		{"custom_access_token=abc", "custom_access_token=redacted"},
		{"x-amz-signature=abc&x-amz-date=20260101", "x-amz-signature=redacted&x-amz-date=20260101"},
		{"monkey=banana", "monkey=banana"}, // suffix match must not overreach
		{"token", "token"},                 // no value to redact
	}
	for _, tc := range cases {
		if got := maskSensitiveQuery(tc.in); got != tc.want {
			t.Errorf("maskSensitiveQuery(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMaskSensitiveQuery_HyphenatedAndAdditionalKeys(t *testing.T) {
	cases := []struct{ in, want string }{
		{"api-key=secret1&region=us", "api-key=redacted&region=us"},
		{"access-token=secret2", "access-token=redacted"},
		{"jwt=secret3&bearer=secret4", "jwt=redacted&bearer=redacted"},
		{"pass=secret5&pwd=secret6&sas=secret7", "pass=redacted&pwd=redacted&sas=redacted"},
	}
	for _, tc := range cases {
		if got := maskSensitiveQuery(tc.in); got != tc.want {
			t.Errorf("maskSensitiveQuery(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestConfigInit_LoopbackDefaultAndRejectsSymlink(t *testing.T) {
	out := captureStdout(t, func() {
		if code := rootCommand().dispatch([]string{"config", "init"}); code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, `listen: "127.0.0.1:7332"`) {
		t.Fatalf("starter config should bind loopback by default, got:\n%s", out)
	}

	dir := t.TempDir()
	target := filepath.Join(dir, "nonexistent-target.yaml")
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	stderr := captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"config", "init", "--out=" + link})
		if code != exitUsage {
			t.Fatalf("expected exitUsage when --out is a dangling symlink, got %d", code)
		}
	})
	if !strings.Contains(stderr, "refusing to overwrite") {
		t.Fatalf("expected refuse-overwrite error for symlink, got: %s", stderr)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("symlink target should not have been created: err=%v", err)
	}
}
