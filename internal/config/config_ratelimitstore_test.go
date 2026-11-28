package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

const rlsBase = `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
default_upstream: fs
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`

func loadRLSConfig(t *testing.T, extra string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte(rlsBase+extra), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestRateLimitStore_DefaultsInMemory(t *testing.T) {
	c, err := loadRLSConfig(t, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.RateLimitStore.IsRedis() {
		t.Errorf("default store should not be redis: %+v", c.RateLimitStore)
	}
}

func TestRateLimitStore_ParsesRedis(t *testing.T) {
	c, err := loadRLSConfig(t, `rate_limit_store:
  type: redis
  url: redis://localhost:6379/0
  key_prefix: "myapp:rl:"
  operation_timeout: 100ms
  fail_open: false
  tls:
    enabled: true
    ca_file: /etc/mcpgw/redis-ca.pem
`)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rl := c.RateLimitStore
	if !rl.IsRedis() {
		t.Fatalf("IsRedis() = false, want true")
	}
	if rl.URL != "redis://localhost:6379/0" {
		t.Errorf("url = %q", rl.URL)
	}
	if rl.KeyPrefix != "myapp:rl:" {
		t.Errorf("key_prefix = %q", rl.KeyPrefix)
	}
	if rl.OperationTimeout != 100*time.Millisecond {
		t.Errorf("operation_timeout = %v", rl.OperationTimeout)
	}
	if rl.EffectiveFailOpen() {
		t.Errorf("fail_open = true, want false (explicitly set)")
	}
	if !rl.TLS.Enabled {
		t.Errorf("tls.enabled = false, want true")
	}
}

func TestRateLimitStore_FailOpenDefaultsFalse(t *testing.T) {
	c, err := loadRLSConfig(t, "rate_limit_store:\n  type: redis\n  url: redis://localhost:6379/0\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.RateLimitStore.EffectiveFailOpen() {
		t.Error("fail_open should default to false when unset")
	}
}

func TestRateLimitStore_ExplicitFailOpenTrueIsPreserved(t *testing.T) {
	c, err := loadRLSConfig(t, "rate_limit_store:\n  type: redis\n  url: redis://localhost:6379/0\n  fail_open: true\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !c.RateLimitStore.EffectiveFailOpen() {
		t.Error("fail_open should remain true when explicitly enabled")
	}
}

func TestRateLimitStore_ExpandsEnvInURL(t *testing.T) {
	t.Setenv("MCPGW_TEST_REDIS_PW", "s3cret")
	c, err := loadRLSConfig(t, "rate_limit_store:\n  type: redis\n  url: redis://:${MCPGW_TEST_REDIS_PW}@redis:6379/0\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := "redis://:s3cret@redis:6379/0"
	if c.RateLimitStore.URL != want {
		t.Errorf("url = %q, want %q (env expanded so the password stays out of the ConfigMap)", c.RateLimitStore.URL, want)
	}
}

func TestRateLimitStore_RejectsUnknownType(t *testing.T) {
	_, err := loadRLSConfig(t, "rate_limit_store:\n  type: memcached\n")
	if err == nil {
		t.Fatal("want error for unknown rate_limit_store.type")
	}
}

func TestRateLimitStore_RedisRequiresURL(t *testing.T) {
	_, err := loadRLSConfig(t, "rate_limit_store:\n  type: redis\n")
	if err == nil {
		t.Fatal("want error: redis store requires url")
	}
}

func TestTrustedProxies_AcceptsCIDRs(t *testing.T) {
	c, err := loadRLSConfig(t, "trusted_proxies:\n  - 10.0.0.0/8\n  - 2001:db8::/32\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(c.TrustedProxies) != 2 {
		t.Fatalf("trusted_proxies=%v, want two entries", c.TrustedProxies)
	}
}

func TestTrustedProxies_RejectsInvalidCIDR(t *testing.T) {
	_, err := loadRLSConfig(t, "trusted_proxies:\n  - not-a-cidr\n")
	if err == nil {
		t.Fatal("want error for invalid trusted_proxies CIDR")
	}
}
