package config

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"gopkg.in/yaml.v3"
)

func TestLoad_minimal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams:
  - name: fs
    url: http://mcp-fs:9000
routes:
  - match: { tool_prefix: "fs_" }
    upstream: fs
telemetry:
  customer:
    enabled: true
    endpoint: http://datadog-agent:4318
    service_name: mcpgw
audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
  compress_rotated: true
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Listen != "0.0.0.0:7332" {
		t.Errorf("Listen=%q", c.Listen)
	}
	if len(c.Upstreams) != 1 || c.Upstreams[0].Name != "fs" {
		t.Errorf("upstreams=%+v", c.Upstreams)
	}
	if !c.Telemetry.Customer.Enabled {
		t.Errorf("customer telemetry disabled")
	}
}

func TestApplyIdentityDefaults(t *testing.T) {
	c := &Config{}
	c.applyIdentityDefaults()
	if c.Identity.PrincipalClaim != "sub" {
		t.Errorf("default principal_claim = %q, want sub", c.Identity.PrincipalClaim)
	}

	c2 := &Config{Identity: IdentityConfig{PrincipalClaim: "client_id"}}
	c2.applyIdentityDefaults()
	if c2.Identity.PrincipalClaim != "client_id" {
		t.Errorf("explicit principal_claim overwritten: %q", c2.Identity.PrincipalClaim)
	}
}

func TestApplyIdentityDefaults_groupsClaim(t *testing.T) {
	c := &Config{}
	c.applyIdentityDefaults()
	if c.Identity.GroupsClaim != "groups" {
		t.Errorf("default groups_claim = %q, want groups", c.Identity.GroupsClaim)
	}

	c2 := &Config{Identity: IdentityConfig{GroupsClaim: "roles"}}
	c2.applyIdentityDefaults()
	if c2.Identity.GroupsClaim != "roles" {
		t.Errorf("explicit groups_claim overwritten: %q", c2.Identity.GroupsClaim)
	}
}

func TestMatch_claimsRoundTrip(t *testing.T) {
	var m Match
	y := []byte(`
tool_prefix: "fs_"
claims:
  groups: [a, b]
  groups_in: [admins]
  scopes_in: [write]
  subject_in: [alice, bob]
`)
	if err := yaml.Unmarshal(y, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(m.Claims.Groups) != 2 || len(m.Claims.GroupsIn) != 1 ||
		len(m.Claims.ScopesIn) != 1 || len(m.Claims.SubjectIn) != 2 {
		t.Fatalf("claims not decoded: %+v", m.Claims)
	}
	if m.Claims.isEmpty() {
		t.Error("isEmpty() true for populated claims")
	}
	if (ClaimMatch{}).isEmpty() != true {
		t.Error("isEmpty() false for zero claims")
	}
}

func TestMatch_rejectsUnknownClaimKey(t *testing.T) {
	var m Match
	err := yaml.Unmarshal([]byte("claims:\n  group: [a]\n"), &m)
	if err == nil {
		t.Fatal("expected error for unknown claim key 'group'")
	}
}

func TestValidateRouteMatch_rejectsClaims(t *testing.T) {
	err := validateRouteMatch(Match{
		ToolPrefix: "fs_",
		Claims:     ClaimMatch{GroupsIn: []string{"admins"}},
	})
	if err == nil {
		t.Fatal("expected route validation to reject claims block")
	}
}

func TestLoad_rejectsUnknownKeys(t *testing.T) {
	// Misspelled / unsupported keys must fail at load time rather than being
	// silently dropped (CFG-4). The base is an otherwise-valid config so the
	// ONLY reason Load can error is the injected unknown key. Each case is a
	valid := `
listen: :7332

upstreams:
  - name: fs
    url: http://mcp-fs:9000
routes:
  - match: { tool_prefix: "fs_" }
    upstream: fs
audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
`
	// Sanity: the base must load cleanly, or the cases below would pass for the
	// wrong reason.
	t.Run("valid base loads", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err != nil {
			t.Fatalf("valid base must load, got: %v", err)
		}
	})

	cases := map[string]string{
		"top-level unknown": valid + "proxy_protocol: true\n",
		"upstream unknown": `
listen: :7332

upstreams:
  - name: fs
    url: http://mcp-fs:9000
    timeout: 30s
routes:
  - match: { tool_prefix: "fs_" }
    upstream: fs
audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
`,
		"route match unknown": `
listen: :7332

upstreams:
  - name: fs
    url: http://mcp-fs:9000
routes:
  - match: { tool_prefix: "fs_", typo: true }
    upstream: fs
audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
`,
		"auth unknown": `
listen: :7332

upstreams:
  - name: fs
    url: http://mcp-fs:9000
routes:
  - match: { tool_prefix: "fs_" }
    upstream: fs
auth:
  enabled: true
  keys:
    - id: k
      hash: "argon2id$v=19$m=65536,t=3,p=2$c2FsdHNhbHRzYWx0MTIzNA$CTx+UsYmBH6OM8UWE0MpN93fvxHdc34guKZ9xdYRqzg"
  typo: true
audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
`,
		"audit unknown": `
listen: :7332

upstreams:
  - name: fs
    url: http://mcp-fs:9000
routes:
  - match: { tool_prefix: "fs_" }
    upstream: fs
audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
  typo: true
`,
		"audit sink unknown": `
listen: :7332

upstreams:
  - name: fs
    url: http://mcp-fs:9000
routes:
  - match: { tool_prefix: "fs_" }
    upstream: fs
audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
  sinks:
    - type: webhook
      url: https://siem.example.com/ingest
      typo: true
`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "c.yaml")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err == nil {
				t.Fatalf("expected error for unknown key, got nil")
			}
		})
	}
}

func TestLoad_fileNotFound(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yaml"))
	if err == nil {
		t.Fatal("expected error for missing file")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err should wrap os.ErrNotExist, got %v", err)
	}
}

func TestLoad_invalidYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(path, []byte(": invalid: [yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid yaml")
	}
	if !strings.Contains(err.Error(), "parse yaml") {
		t.Errorf("err should mention parse yaml, got %v", err)
	}
}

func TestLoad_rejectsMissingListen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(path, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for missing listen")
	}
	if !strings.Contains(err.Error(), "listen") {
		t.Errorf("err should mention listen, got %v", err)
	}
}

func TestLoad_rejectsUnknownUpstreamInRoute(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: ghost }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for ghost upstream")
	}
	if !strings.Contains(err.Error(), "ghost") {
		t.Errorf("err should mention the offending upstream name, got %v", err)
	}
}

func TestLoad_rejectsRouteWithoutToolMatcher(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: {}, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy: { rules: [] }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected route matcher error")
	}
	if !strings.Contains(err.Error(), "route[0].match") {
		t.Fatalf("err=%v, want route[0].match", err)
	}
}

func TestLoad_rejectsRouteWithMultipleToolMatchers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes:
  - match: { tool_name: fs_read, tool_prefix: fs_ }
    upstream: fs
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy: { rules: [] }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected multiple matcher error")
	}
	if !strings.Contains(err.Error(), "at most one tool matcher") {
		t.Fatalf("err=%v, want at most one tool matcher", err)
	}
}

func TestLoad_rejectsRouteInvalidRegex(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes:
  - match: { tool_regex: "[" }
    upstream: fs
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy: { rules: [] }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected invalid route regex error")
	}
	if !strings.Contains(err.Error(), "route[0].match") || !strings.Contains(err.Error(), "tool_regex") {
		t.Fatalf("err=%v, want route[0].match tool_regex", err)
	}
}

func TestLoad_rejectsRouteInvalidGlob(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes:
  - match: { tool_glob: "[" }
    upstream: fs
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy: { rules: [] }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected invalid route glob error")
	}
	if !strings.Contains(err.Error(), "route[0].match") || !strings.Contains(err.Error(), "tool_glob") {
		t.Fatalf("err=%v, want route[0].match tool_glob", err)
	}
}

func TestLoad_rejectsRouteMethodMatcher(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes:
  - match: { tool_name: fs_read, method: tools/call }
    upstream: fs
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy: { rules: [] }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected route method matcher error")
	}
	if !strings.Contains(err.Error(), "route[0].match") || !strings.Contains(err.Error(), "method") {
		t.Fatalf("err=%v, want route[0].match method", err)
	}
}

func TestLoad_rejectsRouteDirectionMatcher(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes:
  - match: { tool_name: fs_read, direction: client_to_server }
    upstream: fs
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy: { rules: [] }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected route direction matcher error")
	}
	if !strings.Contains(err.Error(), "route[0].match") || !strings.Contains(err.Error(), "direction") {
		t.Fatalf("err=%v, want route[0].match direction", err)
	}
}

func TestLoad_rejectsInvalidUpstreamURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: "://bad" }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid upstream URL")
	}
	if !strings.Contains(err.Error(), "upstream[0].url") {
		t.Errorf("err should mention upstream URL, got %v", err)
	}
}

func TestLoad_rejectsJSONPathInRedactRule(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy:
  rules:
    - id: r
      action: redact
      when: { tool_name: "*" }
      redact:
        - jsonpath: "$.params"
          regex: 'secret'
          replacement: '[X]'
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for jsonpath in redact rule")
	}
	if !strings.Contains(err.Error(), "jsonpath") {
		t.Errorf("err should mention jsonpath, got %v", err)
	}
}

func TestLoad_rejectsUnknownDefaultUpstream(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

default_upstream: ghost
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for unknown default_upstream")
	}
	if !strings.Contains(err.Error(), "default_upstream") {
		t.Errorf("err should mention default_upstream, got %v", err)
	}
}

func TestParseConfig_defaultsPolicyActionToDenyWhenOmitted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy:
  rules: []
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Policy.DefaultAction != "deny" {
		t.Errorf("DefaultAction=%q, want deny (secure default when omitted)", c.Policy.DefaultAction)
	}
}

func TestParseConfig_keepsExplicitPolicyActionAllow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy:
  default_action: allow
  rules: []
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Policy.DefaultAction != "allow" {
		t.Errorf("DefaultAction=%q, want allow (explicit value preserved)", c.Policy.DefaultAction)
	}
}

func TestLoad_acceptsPolicyDefaultActionDeny(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy:
  default_action: deny
  rules:
    - id: allow-fs-read
      action: allow
      when: { tool_glob: "fs_*read*" }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Policy.DefaultAction != "deny" {
		t.Errorf("DefaultAction=%q, want deny", c.Policy.DefaultAction)
	}
	if c.Policy.Rules[0].When.ToolGlob != "fs_*read*" {
		t.Errorf("ToolGlob=%q", c.Policy.Rules[0].When.ToolGlob)
	}
}

func TestLoad_rejectsBogusPolicyDefaultAction(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy: { default_action: block }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for bad policy.default_action")
	}
	if !strings.Contains(err.Error(), "policy.default_action") {
		t.Errorf("err should mention policy.default_action, got %v", err)
	}
}

func TestLoad_rejectsMissingPolicyRuleID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy:
  rules:
    - action: deny
      when: { tool_name: fs_write }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected missing rule id error")
	}
	if !strings.Contains(err.Error(), "policy.rules[0].id") {
		t.Fatalf("err=%v, want policy.rules[0].id", err)
	}
}

func TestLoad_rejectsDuplicatePolicyRuleIDs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy:
  rules:
    - id: duplicate
      action: deny
      when: { tool_name: fs_write }
    - id: duplicate
      action: redact
      when: { tool_name: fs_read }
      redact:
        - regex: "Bearer [A-Za-z0-9._-]+"
          replacement: "[REDACTED]"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected duplicate rule id error")
	}
	if !strings.Contains(err.Error(), "duplicate policy rule id") {
		t.Fatalf("err=%v, want duplicate policy rule id", err)
	}
}

func TestLoad_rejectsRateLimitMissingTokensPerSecond(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy:
  rules:
    - id: rl
      action: rate_limit
      when: { tool_name: fs_write }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for rate_limit without tokens_per_second")
	}
	if !strings.Contains(err.Error(), "tokens_per_second") {
		t.Fatalf("err=%v, want tokens_per_second", err)
	}
}

func TestLoad_rejectsRateLimitZeroBurst(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy:
  rules:
    - id: rl
      action: rate_limit
      tokens_per_second: 1.0
      burst: 0
      when: { tool_name: fs_write }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for rate_limit with burst=0")
	}
	if !strings.Contains(err.Error(), "burst") {
		t.Fatalf("err=%v, want burst", err)
	}
}

func TestLoad_rejectsRateLimitNegativeTokensPerSecond(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
policy:
  rules:
    - id: rl
      action: rate_limit
      tokens_per_second: -1
      burst: 5
      when: { tool_name: fs_write }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for rate_limit with negative tokens_per_second")
	}
	if !strings.Contains(err.Error(), "tokens_per_second") {
		t.Fatalf("err=%v, want tokens_per_second", err)
	}
}

func TestLoad_rejectsNegativeToolSearchRefreshInterval(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
tool_search:
  enabled: true
  mode: synthesize
  refresh_interval: -1s
policy: { default_action: allow, rules: [] }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for negative refresh_interval")
	}
	if !strings.Contains(err.Error(), "refresh_interval") {
		t.Fatalf("err=%v, want refresh_interval", err)
	}
}

func TestLoad_rejectsNegativeToolSearchMaxResults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
tool_search:
  enabled: true
  mode: synthesize
  max_results: -1
policy: { default_action: allow, rules: [] }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for negative max_results")
	}
	if !strings.Contains(err.Error(), "max_results") {
		t.Fatalf("err=%v, want max_results", err)
	}
}

func TestLoad_rejectsMixedPolicyMatchers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy:
  rules:
    - id: mixed
      action: deny
      when: { tool_name: "fs_read", tool_glob: "fs_*" }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for mixed matchers")
	}
	if !strings.Contains(err.Error(), "at most one tool matcher") {
		t.Errorf("err should mention mixed matchers, got %v", err)
	}
}

func TestLoad_rejectsBadPolicyGlob(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy:
  rules:
    - id: bad-glob
      action: deny
      when: { tool_glob: "[" }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for bad glob")
	}
	if !strings.Contains(err.Error(), "tool_glob") {
		t.Errorf("err should mention tool_glob, got %v", err)
	}
}

func TestLoad_rejectsBadPolicyRegex(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy:
  rules:
    - id: bad-regex
      action: deny
      when: { tool_regex: "[" }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for bad regex")
	}
	if !strings.Contains(err.Error(), "tool_regex") {
		t.Errorf("err should mention tool_regex, got %v", err)
	}
}

func TestLoad_rejectsEmptyToolNameIn(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy:
  rules:
    - id: empty-in
      action: deny
      when: { tool_name_in: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for empty tool_name_in")
	}
	if !strings.Contains(err.Error(), "tool_name_in") {
		t.Errorf("err should mention tool_name_in, got %v", err)
	}
}

func TestLoad_acceptsKnownDefaultUpstream(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

default_upstream: fs
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: []
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.DefaultUpstream != "fs" {
		t.Errorf("DefaultUpstream=%q, want fs", c.DefaultUpstream)
	}
}

func TestLoad_acceptsTLSConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

tls:
  cert_file: /etc/mcpgw/tls/fullchain.pem
  key_file: /etc/mcpgw/tls/privkey.pem
  client_ca: /etc/mcpgw/tls/client-ca.pem
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.TLS.Enabled() {
		t.Fatal("TLS.Enabled=false, want true")
	}
	if c.TLS.CertFile != "/etc/mcpgw/tls/fullchain.pem" {
		t.Fatalf("cert_file=%q", c.TLS.CertFile)
	}
}

func TestLoad_acceptsInputRateLimitConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

input_rate_limit:
  enabled: true
  requests_per_second: 50
  burst: 100
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.InputRateLimit.Enabled {
		t.Fatal("input_rate_limit.enabled=false, want true")
	}
	if c.InputRateLimit.RequestsPerSecond != 50 {
		t.Fatalf("requests_per_second=%v, want 50", c.InputRateLimit.RequestsPerSecond)
	}
	if c.InputRateLimit.Burst != 100 {
		t.Fatalf("burst=%d, want 100", c.InputRateLimit.Burst)
	}
}

func TestLoad_rejectsEnabledInputRateLimitWithoutPositiveRate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

input_rate_limit:
  enabled: true
  burst: 100
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected input_rate_limit.requests_per_second error")
	}
	if !strings.Contains(err.Error(), "input_rate_limit.requests_per_second") {
		t.Fatalf("err=%v, want input_rate_limit.requests_per_second", err)
	}
}

func TestLoad_rejectsEnabledInputRateLimitWithoutPositiveBurst(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

input_rate_limit:
  enabled: true
  requests_per_second: 50
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected input_rate_limit.burst error")
	}
	if !strings.Contains(err.Error(), "input_rate_limit.burst") {
		t.Fatalf("err=%v, want input_rate_limit.burst", err)
	}
}

func TestLoad_rejectsTLSCertWithoutKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

tls:
  cert_file: /etc/mcpgw/tls/fullchain.pem
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected TLS key_file error")
	}
	if !strings.Contains(err.Error(), "tls.key_file") {
		t.Fatalf("err=%v, want tls.key_file", err)
	}
}

func TestLoad_rejectsTLSKeyWithoutCert(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

tls:
  key_file: /etc/mcpgw/tls/privkey.pem
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected TLS cert_file error")
	}
	if !strings.Contains(err.Error(), "tls.cert_file") {
		t.Fatalf("err=%v, want tls.cert_file", err)
	}
}

func TestLoad_rejectsTLSClientCAWithoutServerCert(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

tls:
  client_ca: /etc/mcpgw/tls/client-ca.pem
upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected TLS client_ca error")
	}
	if !strings.Contains(err.Error(), "tls.client_ca") {
		t.Fatalf("err=%v, want tls.client_ca", err)
	}
}

func TestLoad_rejectsRedactRuleWithoutRegex(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy:
  rules:
    - id: r
      action: redact
      when: { tool_name: "*" }
      redact:
        - replacement: '[X]'
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for missing regex")
	}
	if !strings.Contains(err.Error(), "regex is required") {
		t.Errorf("err should mention regex required, got %v", err)
	}
}

func TestLoad_appliesAuditDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
policy: { rules: [] }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Audit.MaxSizeMB != 100 {
		t.Fatalf("MaxSizeMB=%d, want 100", c.Audit.MaxSizeMB)
	}
	if !c.Audit.CompressRotated {
		t.Fatal("CompressRotated=false, want true default")
	}
}

func TestLoad_rejectsMissingAuditPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
policy: { rules: [] }
audit: { max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected missing audit.path error")
	}
	if !strings.Contains(err.Error(), "audit.path") {
		t.Fatalf("err=%v, want audit.path", err)
	}
}

func TestLoad_rejectsNegativeAuditMaxSize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
policy: { rules: [] }
audit: { path: /tmp/audit.jsonl, max_size_mb: -1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected negative audit.max_size_mb error")
	}
	if !strings.Contains(err.Error(), "audit.max_size_mb") {
		t.Fatalf("err=%v, want audit.max_size_mb", err)
	}
}

func TestLoad_preservesExplicitAuditCompressFalse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
policy: { rules: [] }
audit:
  path: /tmp/audit.jsonl
  compress_rotated: false
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Audit.CompressRotated {
		t.Fatal("CompressRotated=true, want explicit false preserved")
	}
}

func TestLoad_acceptsWebhookAuditSinkAndExpandsHeaders(t *testing.T) {
	t.Setenv("SIEM_TOKEN", "secret-token")
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: webhook
      url: https://siem.example.com/ingest
      headers:
        Authorization: "Bearer ${SIEM_TOKEN}"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := c.Audit.Sinks[0].Headers["Authorization"]; got != "Bearer secret-token" {
		t.Fatalf("header=%q", got)
	}
}

func TestLoad_rejectsInvalidWebhookRetryBackoff(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: webhook
      url: https://siem.example.com/ingest
      retry:
        backoff: jitter
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected invalid retry backoff error")
	}
	if !strings.Contains(err.Error(), "retry.backoff") {
		t.Fatalf("err=%v, want retry.backoff", err)
	}
}

func TestLoad_rejectsInsecureWebhookAuditSinkByDefault(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: webhook
      url: http://siem.example.com/ingest
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected insecure webhook error")
	}
	if !strings.Contains(err.Error(), "allow_insecure") {
		t.Fatalf("err=%v, want allow_insecure hint", err)
	}
}

func TestLoad_acceptsGCSAuditSink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: gcs
      bucket: acme-audit
      prefix: prod/
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Audit.Sinks[0].Bucket != "acme-audit" {
		t.Fatalf("sinks=%+v", c.Audit.Sinks)
	}
}

func TestLoad_acceptsS3AuditSink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: s3
      bucket: acme-audit
      region: us-east-1
      prefix: prod/
      object_lock: true
      retention_days: 90
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Audit.Sinks[0].Bucket != "acme-audit" || c.Audit.Sinks[0].Region != "us-east-1" {
		t.Fatalf("sinks=%+v", c.Audit.Sinks)
	}
}

func TestLoad_acceptsKafkaAuditSink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: kafka
      brokers: [kafka-1:9092, kafka-2:9092]
      topic: mcpgw-audit
      partition_strategy: hash
      partition_key: session_id
      acks: all
      compression: zstd
      flush_interval: 5s
      flush_batch_lines: 5000
      flush_batch_bytes: 1000000
      tls:
        enabled: true
        skip_verify: true
      sasl:
        mechanism: scram-sha-512
        username_env: KAFKA_USERNAME
        password_env: KAFKA_PASSWORD
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	s := c.Audit.Sinks[0]
	if s.Type != "kafka" || s.Topic != "mcpgw-audit" || len(s.Brokers) != 2 {
		t.Fatalf("sink=%+v", s)
	}
	if s.SinkTLS.Enabled != true || !s.SinkTLS.SkipVerify {
		t.Fatalf("tls=%+v", s.SinkTLS)
	}
	if s.SASL.Mechanism != "scram-sha-512" || s.SASL.UsernameEnv != "KAFKA_USERNAME" {
		t.Fatalf("sasl=%+v", s.SASL)
	}
}

func TestLoad_rejectsKafkaAuditSinkWithoutBrokers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: kafka
      topic: mcpgw-audit
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected kafka brokers error")
	}
	if !strings.Contains(err.Error(), "brokers") {
		t.Fatalf("err=%v, want brokers", err)
	}
}

func TestLoad_rejectsKafkaAuditSinkWithInvalidEnums(t *testing.T) {
	for name, field := range map[string]string{
		"partition_strategy": "partition_strategy: random",
		"partition_key":      "partition_key: tenant_id",
		"acks":               "acks: quorum",
		"compression":        "compression: brotli",
		"sasl":               "sasl: { mechanism: oauth }",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "c.yaml")
			body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: kafka
      brokers: [kafka-1:9092]
      topic: mcpgw-audit
      ` + field + `
`
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil {
				t.Fatal("expected kafka validation error")
			}
			if !strings.Contains(err.Error(), name) {
				t.Fatalf("err=%v, want %s", err, name)
			}
		})
	}
}

func TestLoad_rejectsKafkaAuditSinkWithTLSCertWithoutKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: kafka
      brokers: [kafka-1:9092]
      topic: mcpgw-audit
      tls:
        enabled: true
        cert_file: /tmp/client.pem
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected kafka tls key_file error")
	}
	if !strings.Contains(err.Error(), "tls.key_file") {
		t.Fatalf("err=%v, want tls.key_file", err)
	}
}

func TestLoad_rejectsWebhookAuditSinkWithTLSCertWithoutKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: webhook
      url: https://siem.example.com/ingest
      tls:
        enabled: true
        cert_file: /tmp/client.pem
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected webhook tls key_file error")
	}
	if !strings.Contains(err.Error(), "tls.key_file") {
		t.Fatalf("err=%v, want tls.key_file", err)
	}
}

func TestLoad_DefaultsRetentionOnlyForS3ObjectLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: gcs
      bucket: acme-audit-gcs
    - type: s3
      bucket: acme-audit-s3
      region: us-east-1
    - type: s3
      bucket: acme-audit-lock
      region: us-east-1
      object_lock: true
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Audit.Sinks[0].RetentionDays != 0 {
		t.Fatalf("gcs retention_days=%d, want 0", c.Audit.Sinks[0].RetentionDays)
	}
	if c.Audit.Sinks[1].RetentionDays != 0 {
		t.Fatalf("s3 retention_days without object_lock=%d, want 0", c.Audit.Sinks[1].RetentionDays)
	}
	if c.Audit.Sinks[2].RetentionDays != 2555 {
		t.Fatalf("s3 object-lock retention_days=%d, want 2555", c.Audit.Sinks[2].RetentionDays)
	}
}

func TestLoad_rejectsS3AuditSinkWithoutRegion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: s3
      bucket: acme-audit
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected missing region error")
	}
	if !strings.Contains(err.Error(), "region") {
		t.Fatalf("err=%v, want region", err)
	}
}

func TestLoad_acceptsAuthKeysWhenEnabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
auth:
  enabled: true
  keys:
    - id: client-a
      hash: "` + mustAuthHash(t, "secret") + `"
      scopes: ["*"]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.Auth.Enabled || len(c.Auth.Keys) != 1 || c.Auth.Keys[0].ID != "client-a" {
		t.Fatalf("auth=%+v", c.Auth)
	}
}

func TestLoad_authSchemeEmptyMeansRawHeader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
auth:
  enabled: true
  header: X-MCPGW-Key
  scheme: ""
  keys:
    - id: client-a
      hash: "` + mustAuthHash(t, "secret") + `"
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.Auth.SchemeSet {
		t.Fatal("SchemeSet=false, want true for explicit empty scheme")
	}
	if got := c.Auth.EffectiveScheme(); got != "" {
		t.Fatalf("EffectiveScheme=%q, want raw-header empty scheme", got)
	}
}

func TestLoad_authSchemeDefaultsToBearerWhenOmitted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
auth:
  enabled: true
  keys:
    - id: client-a
      hash: "` + mustAuthHash(t, "secret") + `"
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Auth.SchemeSet {
		t.Fatal("SchemeSet=true, want false when omitted")
	}
	if got := c.Auth.EffectiveScheme(); got != "Bearer" {
		t.Fatalf("EffectiveScheme=%q, want Bearer", got)
	}
}

func TestLoad_rejectsAuthEnabledWithoutKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
auth: { enabled: true }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for auth without keys")
	}
	if !strings.Contains(err.Error(), "auth.keys") {
		t.Errorf("err should mention auth.keys, got %v", err)
	}
}

func TestLoad_rejectsDuplicateAuthKeyID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	hash := mustAuthHash(t, "secret")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
auth:
  enabled: true
  keys:
    - { id: client-a, hash: "` + hash + `" }
    - { id: client-a, hash: "` + hash + `" }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected duplicate auth id error")
	}
	if !strings.Contains(err.Error(), "duplicate auth key id") {
		t.Errorf("err should mention duplicate id, got %v", err)
	}
}

func TestLoad_rejectsInvalidAuthHash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
auth:
  enabled: true
  keys:
    - { id: client-a, hash: "not-a-hash" }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected invalid hash error")
	}
	if !strings.Contains(err.Error(), "auth.keys[0].hash") {
		t.Errorf("err should mention auth hash, got %v", err)
	}
}

func TestValidate_RejectsTooManyKeys(t *testing.T) {
	// Each request runs one argon2id verification per key, so the key set must be
	// bounded. validateAuth is called in-package; the cap check runs before the
	// per-key ParseHash loop, so the over-cap case never parses a hash.
	hash, err := auth.HashKey("secret")
	if err != nil {
		t.Fatal(err)
	}

	overCap := make([]AuthKey, maxAuthKeys+1)
	for i := range overCap {
		overCap[i] = AuthKey{ID: "client-" + strconv.Itoa(i), Hash: hash}
	}
	err = validateAuth(AuthConfig{Enabled: true, Keys: overCap})
	if err == nil {
		t.Fatal("expected error for too many auth keys")
	}
	if !strings.Contains(err.Error(), "auth.keys") {
		t.Errorf("err should mention auth.keys, got %v", err)
	}

	atCap := make([]AuthKey, maxAuthKeys)
	for i := range atCap {
		atCap[i] = AuthKey{ID: "client-" + strconv.Itoa(i), Hash: hash}
	}
	if err := validateAuth(AuthConfig{Enabled: true, Keys: atCap}); err != nil {
		t.Fatalf("exactly maxAuthKeys (%d) keys must be allowed, got %v", maxAuthKeys, err)
	}
}

func TestParseOAuthConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
default_upstream: fs
auth:
  enabled: true
  oauth:
    enabled: true
    issuer: https://idp.example.com
    audience: mcpgw-prod
    jwks_url: https://idp.example.com/.well-known/jwks.json
    required_scopes: ["mcp:read"]
    jwks_cache_ttl: 5m
    leeway: 30s
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Auth.OAuth.Enabled {
		t.Fatal("oauth not enabled")
	}
	if c.Auth.OAuth.Issuer != "https://idp.example.com" {
		t.Fatalf("issuer=%q", c.Auth.OAuth.Issuer)
	}
	if c.Auth.OAuth.JWKSCacheTTL != 5*time.Minute {
		t.Fatalf("jwks_cache_ttl=%v, want 5m", c.Auth.OAuth.JWKSCacheTTL)
	}
	if c.Auth.OAuth.Leeway != 30*time.Second {
		t.Fatalf("leeway=%v, want 30s", c.Auth.OAuth.Leeway)
	}
	if c.Auth.OAuth.Audience != "mcpgw-prod" {
		t.Fatalf("audience=%q", c.Auth.OAuth.Audience)
	}
	if len(c.Auth.OAuth.RequiredScopes) != 1 || c.Auth.OAuth.RequiredScopes[0] != "mcp:read" {
		t.Fatalf("required_scopes=%v", c.Auth.OAuth.RequiredScopes)
	}
}

// TestParseOAuthConfig_zero_when_omitted verifies that omitted jwks_cache_ttl and
// leeway fields remain zero after Load — defaults are applied by the verifier, not
// the config layer, so the config faithfully reflects what the operator wrote.
func TestParseOAuthConfig_zero_when_omitted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
default_upstream: fs
auth:
  enabled: true
  oauth:
    enabled: true
    issuer: https://idp.example.com
    audience: mcpgw-prod
    jwks_url: https://idp.example.com/.well-known/jwks.json
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	// Defaults now live in the verifier (oauth.NewVerifier), not the config layer.
	if c.Auth.OAuth.JWKSCacheTTL != 0 {
		t.Fatalf("jwks_cache_ttl=%v, want 0 (verifier owns the default)", c.Auth.OAuth.JWKSCacheTTL)
	}
	if c.Auth.OAuth.Leeway != 0 {
		t.Fatalf("leeway=%v, want 0 (verifier owns the default)", c.Auth.OAuth.Leeway)
	}
}

func TestParseOAuthConfig_rejectsMissingIssuer(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
auth:
  enabled: true
  oauth:
    enabled: true
    audience: mcpgw-prod
    jwks_url: https://idp.example.com/.well-known/jwks.json
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for missing oauth.issuer")
	}
	if !strings.Contains(err.Error(), "auth.oauth.issuer") {
		t.Fatalf("err=%v, want auth.oauth.issuer", err)
	}
}

func TestParseOAuthConfig_rejectsMissingAudience(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
auth:
  enabled: true
  oauth:
    enabled: true
    issuer: https://idp.example.com
    jwks_url: https://idp.example.com/.well-known/jwks.json
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for missing oauth.audience")
	}
	if !strings.Contains(err.Error(), "auth.oauth.audience") {
		t.Fatalf("err=%v, want auth.oauth.audience", err)
	}
}

func TestParseOAuthConfig_rejectsMissingJWKSURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
auth:
  enabled: true
  oauth:
    enabled: true
    issuer: https://idp.example.com
    audience: mcpgw-prod
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for missing oauth.jwks_url")
	}
	if !strings.Contains(err.Error(), "auth.oauth.jwks_url") {
		t.Fatalf("err=%v, want auth.oauth.jwks_url", err)
	}
}

func TestParseOAuthConfig_rejectsPlaintextHTTPJWKSURL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
auth:
  enabled: true
  oauth:
    enabled: true
    issuer: https://idp.example.com
    audience: mcpgw-prod
    jwks_url: http://idp.example.com/.well-known/jwks.json
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for plaintext http jwks_url")
	}
	if !strings.Contains(err.Error(), "jwks_url") {
		t.Fatalf("err=%v, want jwks_url mention", err)
	}
	if !strings.Contains(err.Error(), "https") {
		t.Fatalf("err=%v, want https guidance", err)
	}
}

func TestParseOAuthConfig_acceptsLoopbackHTTPJWKSURL(t *testing.T) {
	for _, u := range []string{
		"http://127.0.0.1:8080/.well-known/jwks.json",
		"http://localhost:8080/.well-known/jwks.json",
		"http://[::1]:8080/.well-known/jwks.json",
	} {
		t.Run(u, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "c.yaml")
			body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
auth:
  enabled: true
  oauth:
    enabled: true
    issuer: https://idp.example.com
    audience: mcpgw-prod
    jwks_url: ` + u + `
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err != nil {
				t.Fatalf("loopback http jwks_url should be accepted, got err=%v", err)
			}
		})
	}
}

func TestParseOAuthConfig_rejectsOAuthEnabledWithoutAuthEnabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
auth:
  enabled: false
  oauth:
    enabled: true
    issuer: https://idp.example.com
    audience: mcpgw-prod
    jwks_url: https://idp.example.com/.well-known/jwks.json
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for oauth.enabled without auth.enabled")
	}
	if !strings.Contains(err.Error(), "auth.enabled") {
		t.Fatalf("err=%v, want auth.enabled mention", err)
	}
}

func TestParseConfig_AcceptsBaselineWithoutAuthOrOAuth(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
default_upstream: fs
auth:
  enabled: false
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("expected no error for baseline config without auth or oauth: %v", err)
	}
	if c.Auth.Enabled {
		t.Fatal("auth.enabled should be false")
	}
	if c.Auth.OAuth.Enabled {
		t.Fatal("auth.oauth.enabled should be false")
	}
}

func TestParsePolicy_AcceptsMethodAndDirection(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
default_upstream: fs
policy:
  rules:
    - id: deny-elicit
      action: deny
      when:
        method: elicitation/create
        direction: server_to_client
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy.Rules[0].When.Method != "elicitation/create" {
		t.Fatalf("method=%q", c.Policy.Rules[0].When.Method)
	}
	if c.Policy.Rules[0].When.Direction != "server_to_client" {
		t.Fatalf("direction=%q", c.Policy.Rules[0].When.Direction)
	}
}

func TestParsePolicy_RejectsInvalidDirection(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	body := `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
default_upstream: fs
policy:
  rules:
    - id: bad-direction
      action: deny
      when: { direction: sideways }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("want validation error for direction=sideways")
	}
}

func mustAuthHash(t *testing.T, raw string) string {
	t.Helper()
	hash, err := auth.HashKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestValidateJSONPath(t *testing.T) {
	valid := []string{"result", "result.content[].text", "params.arguments.query", "a[]"}
	for _, p := range valid {
		if err := validateJSONPath(p); err != nil {
			t.Errorf("validateJSONPath(%q) = %v, want nil", p, err)
		}
	}
	invalid := []string{"", "$.params", "$", "a..b", ".a", "a.", "[]", "a.[].b", "a[0]", "a]b"}
	for _, p := range invalid {
		if err := validateJSONPath(p); err == nil {
			t.Errorf("validateJSONPath(%q) = nil, want error", p)
		}
	}
}

func TestLoad_allowedProtocolVersions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	base := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(base+`allowed_protocol_versions: ["2026-07-28", "2025-11-25"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.AllowedProtocolVersions) != 2 || c.AllowedProtocolVersions[0] != "2026-07-28" {
		t.Fatalf("AllowedProtocolVersions = %v", c.AllowedProtocolVersions)
	}

	if err := os.WriteFile(path, []byte(base+`allowed_protocol_versions: ["2026-07-28", ""]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "allowed_protocol_versions") {
		t.Fatalf("want error mentioning allowed_protocol_versions for empty entry, got %v", err)
	}
}

// TestLoad_resultTypeMatcherParsesFromYAML locks down that the strict-key
// allowlist in Match.UnmarshalYAML accepts result_type. Constructing the Match
// struct directly (as TestValidate_resultTypeMatcher does) bypasses YAML
// decoding entirely — this test goes through Load so a drift between the
// struct tags and the allowlist can't silently brick documented configs again.
func TestLoad_resultTypeMatcherParsesFromYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy:
  rules:
    - id: no-mrtr
      action: deny
      when: { direction: server_to_client, result_type: input_required }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load rejected documented result_type matcher: %v", err)
	}
	if got := c.Policy.Rules[0].When.ResultType; got != "input_required" {
		t.Fatalf("ResultType=%q want input_required", got)
	}
}

func TestValidate_resultTypeMatcher(t *testing.T) {
	ok := Match{Direction: "server_to_client", ResultType: "input_required"}
	if err := validateMatch(ok); err != nil {
		t.Fatalf("valid result_type match rejected: %v", err)
	}
	for name, m := range map[string]Match{
		"bad value":         {Direction: "server_to_client", ResultType: "partial"},
		"missing direction": {ResultType: "input_required"},
		"wrong direction":   {Direction: "client_to_server", ResultType: "input_required"},
	} {
		if err := validateMatch(m); err == nil {
			t.Errorf("%s: want error, got nil", name)
		}
	}
}

func TestLoad_tasksAffinity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	base := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	// Omitted block → defaults.
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := c.TaskAffinity.MaxEntries; got != 0 {
		t.Fatalf("omitted task_affinity max_entries=%d, want 0 (handler owns the 16384 default)", got)
	}
	if got := c.TaskAffinity.TTL; got != 0 {
		t.Fatalf("omitted task_affinity ttl=%v, want 0 (handler owns the 24h default)", got)
	}

	// Explicit values parse.
	if err := os.WriteFile(path, []byte(base+"task_affinity: { max_entries: 100, ttl: 1h }"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.TaskAffinity.MaxEntries != 100 || c.TaskAffinity.TTL != time.Hour {
		t.Fatalf("got max=%d ttl=%v, want 100/1h", c.TaskAffinity.MaxEntries, c.TaskAffinity.TTL)
	}

	// Negative values rejected.
	for _, bad := range []string{
		"task_affinity: { max_entries: -1 }",
		"task_affinity: { ttl: -5s }",
	} {
		if err := os.WriteFile(path, []byte(base+bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "task_affinity") {
			t.Fatalf("want error mentioning task_affinity for %q, got %v", bad, err)
		}
	}
}

func TestLoad_subscriptions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	base := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	// Omitted block → defaults.
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := c.Subscriptions.MaxFrames; got != 0 {
		t.Fatalf("omitted subscriptions max_frames=%d, want 0 (handler owns the 1M default)", got)
	}
	if got := c.Subscriptions.IdleTimeout; got != 0 {
		t.Fatalf("omitted subscriptions idle_timeout=%v, want 0 (handler owns the 5m default)", got)
	}

	// Explicit values parse.
	if err := os.WriteFile(path, []byte(base+"subscriptions: { max_frames: 500, idle_timeout: 30s }"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Subscriptions.MaxFrames != 500 || c.Subscriptions.IdleTimeout != 30*time.Second {
		t.Fatalf("got frames=%d idle=%v, want 500/30s", c.Subscriptions.MaxFrames, c.Subscriptions.IdleTimeout)
	}

	// Negative values rejected.
	for _, bad := range []string{
		"subscriptions: { max_frames: -1 }",
		"subscriptions: { idle_timeout: -5s }",
	} {
		if err := os.WriteFile(path, []byte(base+bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "subscriptions") {
			t.Fatalf("want error mentioning subscriptions for %q, got %v", bad, err)
		}
	}
}

func TestLoad_trustIncomingTraceContext(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	base := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
policy: { rules: [] }
audit: { path: /tmp/a, max_size_mb: 1 }
`
	// Default false.
	if err := os.WriteFile(path, []byte(base+"telemetry: { customer: { enabled: false }, operator: { enabled: false } }"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Telemetry.TrustIncomingTraceContext {
		t.Fatal("trust_incoming_trace_context must default to false")
	}

	if err := os.WriteFile(path, []byte(base+"telemetry: { trust_incoming_trace_context: true, customer: { enabled: false }, operator: { enabled: false } }"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.Telemetry.TrustIncomingTraceContext {
		t.Fatal("trust_incoming_trace_context: true did not parse")
	}
}

// M3: the JWKS URL sources the keys that verify every bearer token; plaintext
// http would let a MITM substitute keys → full auth bypass. HTTPS is
// required, with a loopback-only exception for local IdPs/tests.
func TestValidateJWKSURL(t *testing.T) {
	valid := []string{
		"https://idp.example.com/.well-known/jwks.json",
		"http://localhost:8080/jwks.json",
		"http://127.0.0.1/jwks.json",
		"http://[::1]:9000/jwks.json",
	}
	for _, u := range valid {
		if err := validateJWKSURL(u); err != nil {
			t.Errorf("validateJWKSURL(%q) = %v, want nil", u, err)
		}
	}
	invalid := []string{
		"http://idp.example.com/jwks.json", // plaintext over the network
		"http://169.254.169.254/jwks.json", // link-local is not loopback
		"http://localhost.evil.com/jwks",   // suffix trick is not localhost
		"ftp://idp.example.com/jwks.json",  // non-http scheme
		"https://",                         // no host
	}
	for _, u := range invalid {
		if err := validateJWKSURL(u); err == nil {
			t.Errorf("validateJWKSURL(%q) = nil, want error", u)
		}
	}
}

// Guardrail endpoints delegate matched-request decisions to an outbound
// webhook, so their config fails closed at load: names are restricted and
// unique, URLs are https unless loopback (jwks_url M3 precedent), and the
// synchronous-call timeout is bounded.
func TestConfig_GuardrailValidation(t *testing.T) {
	base := `
listen: :7332

upstreams:
  - name: fs
    url: http://mcp-fs:9000
routes:
  - match: { tool_prefix: "fs_" }
    upstream: fs
audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
`
	load := func(t *testing.T, body string) error {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		return err
	}

	// Sanity: a valid endpoint must load, or the cases below could pass for
	// the wrong reason.
	t.Run("valid endpoint loads", func(t *testing.T) {
		body := base + "guardrails: [{name: pii-scanner, url: https://scanner.example.com/check}]\n"
		if err := load(t, body); err != nil {
			t.Fatalf("valid guardrail endpoint must load, got: %v", err)
		}
	})

	cases := map[string]struct {
		section string
		wantErr string
	}{
		"duplicate name": {
			"guardrails: [{name: g, url: https://a.example}, {name: g, url: https://b.example}]\n",
			"duplicate guardrail name",
		},
		"http non-loopback": {
			"guardrails: [{name: g, url: http://scanner.internal/check}]\n",
			"guardrails[0].url",
		},
		"timeout too big": {
			"guardrails: [{name: g, url: https://a.example, timeout: 30s}]\n",
			"guardrails[0].timeout",
		},
		"negative timeout": {
			"guardrails: [{name: g, url: https://a.example, timeout: -1s}]\n",
			"guardrails[0].timeout",
		},
		"bad name chars": {
			"guardrails: [{name: 'Bad Name', url: https://a.example}]\n",
			"guardrails[0].name",
		},
		"missing url": {
			"guardrails: [{name: g}]\n",
			"guardrails[0].url",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := load(t, base+tc.section)
			if err == nil {
				t.Fatalf("expected validation error for %s, got nil", name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

// Mirrors the jwks_url M3 lock (TestParseOAuthConfig_acceptsLoopbackHTTPJWKSURL):
// a guardrail verdict can veto or mutate every matched request, so plaintext
// http is permitted only where no network MITM path exists — loopback.
func TestConfig_GuardrailRequiresHTTPS(t *testing.T) {
	base := `
listen: :7332

upstreams:
  - name: fs
    url: http://mcp-fs:9000
routes:
  - match: { tool_prefix: "fs_" }
    upstream: fs
audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
`
	for _, u := range []string{
		"https://scanner.example.com/check",
		"http://127.0.0.1:8080/check",
		"http://localhost:8080/check",
		"http://[::1]:8080/check",
	} {
		t.Run(u, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "c.yaml")
			body := base + "guardrails: [{name: g, url: \"" + u + "\"}]\n"
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(path); err != nil {
				t.Fatalf("guardrail url %q should be accepted, got err=%v", u, err)
			}
		})
	}
}

func TestConfig_GuardrailDefaults(t *testing.T) {
	base := `
listen: :7332

upstreams:
  - name: fs
    url: http://mcp-fs:9000
routes:
  - match: { tool_prefix: "fs_" }
    upstream: fs
audit:
  path: /var/log/mcpgw/audit.jsonl
  max_size_mb: 100
`
	load := func(t *testing.T, section string) *Config {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(path, []byte(base+section), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		return c
	}

	t.Run("timeout defaults to 1s and fail posture closed", func(t *testing.T) {
		c := load(t, "guardrails: [{name: g, url: https://a.example}]\n")
		g := c.Guardrails[0]
		if g.Timeout != time.Second {
			t.Errorf("timeout=%v, want 1s default", g.Timeout)
		}
		if g.EffectiveFailOpen() {
			t.Error("EffectiveFailOpen()=true with fail_open unset, want false (fail-closed)")
		}
	})

	t.Run("explicit timeout and fail_open respected", func(t *testing.T) {
		c := load(t, "guardrails: [{name: g, url: https://a.example, timeout: 5s, fail_open: true}]\n")
		g := c.Guardrails[0]
		if g.Timeout != 5*time.Second {
			t.Errorf("timeout=%v, want 5s", g.Timeout)
		}
		if !g.EffectiveFailOpen() {
			t.Error("EffectiveFailOpen()=false with fail_open: true, want true")
		}
	})

	t.Run("timeout boundary 10s accepted", func(t *testing.T) {
		c := load(t, "guardrails: [{name: g, url: https://a.example, timeout: 10s}]\n")
		if c.Guardrails[0].Timeout != 10*time.Second {
			t.Errorf("timeout=%v, want 10s", c.Guardrails[0].Timeout)
		}
	})

	t.Run("explicit fail_open false stays closed", func(t *testing.T) {
		c := load(t, "guardrails: [{name: g, url: https://a.example, fail_open: false}]\n")
		if c.Guardrails[0].EffectiveFailOpen() {
			t.Error("EffectiveFailOpen()=true with fail_open: false, want false")
		}
	})

	t.Run("breaker defaults when the section is omitted", func(t *testing.T) {
		g := load(t, "guardrails: [{name: g, url: https://a.example}]\n").Guardrails[0]
		if got := g.Breaker.EffectiveFailureThreshold(); got != DefaultGuardrailBreakerThreshold {
			t.Errorf("failure_threshold=%d, want %d", got, DefaultGuardrailBreakerThreshold)
		}
		if got := g.Breaker.EffectiveOpenDuration(); got != DefaultGuardrailBreakerOpen {
			t.Errorf("open_duration=%v, want %v", got, DefaultGuardrailBreakerOpen)
		}
	})

	t.Run("explicit breaker knobs respected", func(t *testing.T) {
		g := load(t, "guardrails: [{name: g, url: https://a.example, breaker: {failure_threshold: 2, open_duration: 30s}}]\n").Guardrails[0]
		if got := g.Breaker.EffectiveFailureThreshold(); got != 2 {
			t.Errorf("failure_threshold=%d, want 2", got)
		}
		if got := g.Breaker.EffectiveOpenDuration(); got != 30*time.Second {
			t.Errorf("open_duration=%v, want 30s", got)
		}
	})

	t.Run("max_body_bytes defaults to 1 MiB", func(t *testing.T) {
		g := load(t, "guardrails: [{name: g, url: https://a.example}]\n").Guardrails[0]
		if got := g.EffectiveMaxBodyBytes(); got != DefaultGuardrailMaxBody {
			t.Errorf("max_body_bytes=%d, want %d", got, DefaultGuardrailMaxBody)
		}
	})

	// 0 is the documented opt-out: only the gateway's inbound limit applies.
	t.Run("max_body_bytes 0 removes the cap rather than defaulting", func(t *testing.T) {
		g := load(t, "guardrails: [{name: g, url: https://a.example, max_body_bytes: 0}]\n").Guardrails[0]
		if got := g.EffectiveMaxBodyBytes(); got != 0 {
			t.Errorf("max_body_bytes=%d, want 0 (cap removed)", got)
		}
	})

	t.Run("explicit max_body_bytes respected", func(t *testing.T) {
		g := load(t, "guardrails: [{name: g, url: https://a.example, max_body_bytes: 4096}]\n").Guardrails[0]
		if got := g.EffectiveMaxBodyBytes(); got != 4096 {
			t.Errorf("max_body_bytes=%d, want 4096", got)
		}
	})

	// 0 is the documented opt-out and must survive as 0 — the pointer field
	// exists precisely so it is distinguishable from an omitted section.
	t.Run("failure_threshold 0 disables rather than defaults", func(t *testing.T) {
		g := load(t, "guardrails: [{name: g, url: https://a.example, breaker: {failure_threshold: 0}}]\n").Guardrails[0]
		if got := g.Breaker.EffectiveFailureThreshold(); got != 0 {
			t.Errorf("failure_threshold=%d, want 0 (breaker disabled)", got)
		}
	})
}

// The open window is capped so a typo cannot convert one blip into a silent
// multi-hour denial of every request matching a fail-closed guardrail rule.
func TestConfig_GuardrailBreakerRejectsOutOfRange(t *testing.T) {
	base := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
audit: { path: /tmp/a.jsonl, max_size_mb: 10 }
`
	cases := []struct {
		name    string
		section string
		wantErr string
	}{
		{
			name:    "negative threshold",
			section: "guardrails: [{name: g, url: https://a.example, breaker: {failure_threshold: -1}}]\n",
			wantErr: "failure_threshold must be >= 0",
		},
		{
			name:    "open_duration over the cap",
			section: "guardrails: [{name: g, url: https://a.example, breaker: {open_duration: 6m}}]\n",
			wantErr: "open_duration must be >= 0 and <= 5m0s",
		},
		{
			name:    "negative open_duration",
			section: "guardrails: [{name: g, url: https://a.example, breaker: {open_duration: -1s}}]\n",
			wantErr: "open_duration must be >= 0 and <= 5m0s",
		},
		{
			name:    "negative max_body_bytes",
			section: "guardrails: [{name: g, url: https://a.example, max_body_bytes: -1}]\n",
			wantErr: "max_body_bytes must be >= 0",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "c.yaml")
			if err := os.WriteFile(path, []byte(base+tc.section), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil {
				t.Fatal("Load: want error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err=%v, want it to contain %q", err, tc.wantErr)
			}
		})
	}

	t.Run("cap boundary accepted", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "c.yaml")
		section := "guardrails: [{name: g, url: https://a.example, breaker: {open_duration: 5m}}]\n"
		if err := os.WriteFile(path, []byte(base+section), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if got := c.Guardrails[0].Breaker.EffectiveOpenDuration(); got != MaxGuardrailBreakerOpen {
			t.Errorf("open_duration=%v, want %v", got, MaxGuardrailBreakerOpen)
		}
	})
}

// action: guardrail delegates the decision to a named endpoint from the
// top-level guardrails: section. The reference is validated fail-closed at
// load: a rule that names no endpoint — or one that is not defined — must be
// a hard error, and the guardrail key is rejected on any other action so a
// stray ref cannot silently pretend to gate a rule.
func TestConfig_GuardrailRuleRef(t *testing.T) {
	base := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
guardrails: [{ name: pii-scanner, url: https://scanner.example.com/check }]
`
	load := func(t *testing.T, body string) (*Config, error) {
		t.Helper()
		dir := t.TempDir()
		path := filepath.Join(dir, "c.yaml")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return Load(path)
	}
	rule := func(action, extra string) string {
		return "policy:\n  rules:\n    - id: g1\n      action: " + action + "\n" + extra + "      when: { tool_name: fs_write }\n"
	}

	t.Run("defined ref loads and binds", func(t *testing.T) {
		c, err := load(t, base+rule("guardrail", "      guardrail: pii-scanner\n"))
		if err != nil {
			t.Fatalf("guardrail rule with defined ref must load, got: %v", err)
		}
		if got := c.Policy.Rules[0].Guardrail; got != "pii-scanner" {
			t.Fatalf("Rule.Guardrail=%q, want %q", got, "pii-scanner")
		}
	})

	cases := map[string]struct {
		body    string
		wantErr string
	}{
		"undefined ref": {
			rule("guardrail", "      guardrail: nope\n"),
			`policy.rules[0].guardrail`,
		},
		"missing guardrail field": {
			rule("guardrail", ""),
			`policy.rules[0].guardrail`,
		},
		"empty guardrail ref": {
			rule("guardrail", `      guardrail: ""`+"\n"),
			`policy.rules[0].guardrail`,
		},
		"guardrail key on allow action": {
			rule("allow", "      guardrail: pii-scanner\n"),
			`policy.rules[0].guardrail`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := load(t, base+tc.body)
			if err == nil {
				t.Fatalf("expected validation error for %s, got nil", name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

// Guardrail endpoint headers carry webhook credentials, so they get the same
// os.ExpandEnv treatment as audit webhook sink headers and
// rate_limit_store.url: ${VAR}/$VAR is expanded at config load time, letting
// secrets come from the environment instead of the config file. Without it
// the client would send the literal "${GUARDRAIL_TOKEN}".
func TestConfig_GuardrailHeaderEnvExpansion(t *testing.T) {
	t.Setenv("GUARDRAIL_TOKEN", "secret-token")
	dir := t.TempDir()
	path := filepath.Join(dir, "c.yaml")
	body := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/a, max_size_mb: 1 }
guardrails:
  - name: pii
    url: https://scanner.example.com/check
    headers:
      Authorization: "Bearer ${GUARDRAIL_TOKEN}"
      X-Static: literal
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := c.Guardrails[0].Headers["Authorization"]; got != "Bearer secret-token" {
		t.Fatalf("Authorization header=%q, want %q", got, "Bearer secret-token")
	}
	if got := c.Guardrails[0].Headers["X-Static"]; got != "literal" {
		t.Fatalf("X-Static header=%q, want unexpanded literal", got)
	}
}

func TestConfig_TelemetryEndpointValidation(t *testing.T) {
	base := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
audit: { path: /tmp/a, max_size_mb: 1 }
`
	load := func(t *testing.T, telemetryYAML string) error {
		t.Helper()
		path := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(path, []byte(base+telemetryYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		return err
	}

	valid := []string{
		"telemetry: { customer: { enabled: true, endpoint: https://otel.example.com:4318 }, operator: { enabled: false } }\n",
		"telemetry: { customer: { enabled: false }, operator: { enabled: true, endpoint: http://127.0.0.1:4318/v1/traces } }\n",
		"telemetry: { customer: { enabled: false, endpoint: '' }, operator: { enabled: false, endpoint: 'ftp://ignored' } }\n",
	}
	for _, y := range valid {
		if err := load(t, y); err != nil {
			t.Fatalf("expected valid telemetry config %q, got %v", y, err)
		}
	}

	invalid := []struct {
		name string
		yaml string
		want string
	}{
		{"customer empty", "telemetry: { customer: { enabled: true, endpoint: '' } }\n", "telemetry.customer.endpoint"},
		{"customer non-http", "telemetry: { customer: { enabled: true, endpoint: grpc://otel:4317 } }\n", "telemetry.customer.endpoint"},
		{"customer no host", "telemetry: { customer: { enabled: true, endpoint: https:///v1/traces } }\n", "telemetry.customer.endpoint"},
		{"operator empty", "telemetry: { operator: { enabled: true } }\n", "telemetry.operator.endpoint"},
		{"operator non-http", "telemetry: { operator: { enabled: true, endpoint: ftp://otel:4317 } }\n", "telemetry.operator.endpoint"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			err := load(t, tc.yaml)
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want %q", err, tc.want)
			}
		})
	}
}

func TestConfig_RejectsNegativeBounds(t *testing.T) {
	base := `
listen: :7332

upstreams: [{ name: fs, url: http://x }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
`
	defaultAudit := "audit: { path: /tmp/a, max_size_mb: 1 }\n"
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			"negative max_sse_frame_bytes",
			defaultAudit + "max_sse_frame_bytes: -1\n",
			"max_sse_frame_bytes",
		},
		{
			"negative jwks_cache_ttl",
			defaultAudit + "auth: { enabled: true, oauth: { enabled: true, issuer: https://idp.example, audience: mcpgw, jwks_url: https://idp.example/jwks, jwks_cache_ttl: -1s } }\n",
			"auth.oauth.jwks_cache_ttl",
		},
		{
			"negative leeway",
			defaultAudit + "auth: { enabled: true, oauth: { enabled: true, issuer: https://idp.example, audience: mcpgw, jwks_url: https://idp.example/jwks, leeway: -5s } }\n",
			"auth.oauth.leeway",
		},
		{
			"negative cimd timeout",
			defaultAudit + "auth: { enabled: true, oauth: { enabled: true, issuer: https://idp.example, audience: mcpgw, jwks_url: https://idp.example/jwks, cimd: { enabled: true, timeout: -1s } } }\n",
			"auth.oauth.cimd.timeout",
		},
		{
			"negative cimd max_body_bytes",
			defaultAudit + "auth: { enabled: true, oauth: { enabled: true, issuer: https://idp.example, audience: mcpgw, jwks_url: https://idp.example/jwks, cimd: { enabled: true, max_body_bytes: -10 } } }\n",
			"auth.oauth.cimd.max_body_bytes",
		},
		{
			"negative cimd cache_ttl",
			defaultAudit + "auth: { enabled: true, oauth: { enabled: true, issuer: https://idp.example, audience: mcpgw, jwks_url: https://idp.example/jwks, cimd: { enabled: true, cache_ttl: -1m } } }\n",
			"auth.oauth.cimd.cache_ttl",
		},
		{
			"negative sink flush_interval",
			"audit: { path: /tmp/a, max_size_mb: 1, sinks: [{ type: gcs, bucket: b, flush_interval: -1s }] }\n",
			"flush_interval",
		},
		{
			"negative sink flush_batch_lines",
			"audit: { path: /tmp/a, max_size_mb: 1, sinks: [{ type: kafka, brokers: ['k:9092'], topic: t, flush_batch_lines: -1 }] }\n",
			"flush_batch_lines",
		},
		{
			"negative sink flush_batch_bytes",
			"audit: { path: /tmp/a, max_size_mb: 1, sinks: [{ type: s3, bucket: b, region: us-east-1, flush_batch_bytes: -1 }] }\n",
			"flush_batch_bytes",
		},
		{
			"negative sink retention_days",
			"audit: { path: /tmp/a, max_size_mb: 1, sinks: [{ type: s3, bucket: b, region: us-east-1, retention_days: -1 }] }\n",
			"retention_days",
		},
		{
			"negative sink retry.max_attempts",
			"audit: { path: /tmp/a, max_size_mb: 1, sinks: [{ type: webhook, url: https://hook.example/a, retry: { max_attempts: -1 } }] }\n",
			"retry.max_attempts",
		},
		{
			"negative sink retry.initial_interval",
			"audit: { path: /tmp/a, max_size_mb: 1, sinks: [{ type: webhook, url: https://hook.example/a, retry: { initial_interval: -1ms } }] }\n",
			"retry.initial_interval",
		},
		{
			"negative sink retry.max_interval",
			"audit: { path: /tmp/a, max_size_mb: 1, sinks: [{ type: webhook, url: https://hook.example/a, retry: { max_interval: -1s } }] }\n",
			"retry.max_interval",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "c.yaml")
			if err := os.WriteFile(path, []byte(base+tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(path)
			if err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want %q", err, tc.want)
			}
		})
	}
}

func TestLoad_acceptsKafkaEventIDPartitionKey(t *testing.T) {
	for _, pk := range []string{"event_id", "request_id"} {
		t.Run(pk, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "c.yaml")
			body := `
listen: :7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: "fs_" }, upstream: fs }]
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit:
  path: /tmp/a
  max_size_mb: 1
  sinks:
    - type: kafka
      brokers: [kafka-1:9092]
      topic: mcpgw-audit
      partition_key: ` + pk + `
`
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := Load(path)
			if err != nil {
				t.Fatalf("Load(%q): %v", pk, err)
			}
			if c.Audit.Sinks[0].PartitionKey != pk {
				t.Fatalf("partition_key=%q, want %q", c.Audit.Sinks[0].PartitionKey, pk)
			}
		})
	}
}
