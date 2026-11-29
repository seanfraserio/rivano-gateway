package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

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
	caPath := writeTestCAPEM(t)
	c, err := loadRLSConfig(t, `rate_limit_store:
  type: redis
  url: redis://localhost:6379/0
  key_prefix: "myapp:rl:"
  operation_timeout: 100ms
  fail_open: false
  tls:
    enabled: true
    ca_file: `+caPath+`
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

func TestRateLimitStore_ValidatesRedisURLAndRedactsCredentials(t *testing.T) {
	cases := []struct {
		name      string
		url       string
		wantSub   string
		forbidSub string
	}{
		{
			name:      "bad scheme redacts userinfo",
			url:       "http://user:supersecretpw@redis.internal:6379/0",
			wantSub:   "scheme must be redis or rediss",
			forbidSub: "supersecretpw",
		},
		{
			name:      "missing host redacts query secret",
			url:       "redis:///0?password=supersecretpw",
			wantSub:   "host is required",
			forbidSub: "supersecretpw",
		},
		{
			name:      "unparseable url redacts secret",
			url:       "redis://user:supersecretpw@bad host:6379",
			wantSub:   "rate_limit_store.url",
			forbidSub: "supersecretpw",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadRLSConfig(t, "rate_limit_store:\n  type: redis\n  url: \""+tc.url+"\"\n")
			if err == nil {
				t.Fatalf("want error for url %q", tc.url)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("err=%q, want substring %q", err.Error(), tc.wantSub)
			}
			if strings.Contains(err.Error(), tc.forbidSub) {
				t.Errorf("err=%q leaked secret %q", err.Error(), tc.forbidSub)
			}
		})
	}
}

func TestRateLimitStore_ValidatesTLSCAFile(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		_, err := loadRLSConfig(t, "rate_limit_store:\n  type: redis\n  url: rediss://redis:6379/0\n  tls:\n    ca_file: /nonexistent/ca.pem\n")
		if err == nil || !strings.Contains(err.Error(), "rate_limit_store.tls.ca_file") {
			t.Fatalf("err=%v, want ca_file read error", err)
		}
	})
	t.Run("invalid PEM", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad.pem")
		if err := os.WriteFile(bad, []byte("not a cert"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := loadRLSConfig(t, "rate_limit_store:\n  type: redis\n  url: rediss://redis:6379/0\n  tls:\n    ca_file: "+bad+"\n")
		if err == nil || !strings.Contains(err.Error(), "PEM certificate") {
			t.Fatalf("err=%v, want PEM parse error", err)
		}
	})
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
