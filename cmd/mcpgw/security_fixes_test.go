package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestPingToolsList_RejectsRedirectsAndSanitizesErrors(t *testing.T) {
	hitTarget := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitTarget = true
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/mcp", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	if _, _, err := pingToolsList(context.Background(), redirector.URL); err == nil {
		t.Fatal("expected error when upstream redirects")
	}
	if hitTarget {
		t.Fatal("pingToolsList followed HTTP redirect")
	}

	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	withCreds := strings.Replace(deadURL, "http://", "http://alice:supersecretpw@", 1) + "?api-key=tokensecret"
	_, _, err := pingToolsList(context.Background(), withCreds)
	if err == nil {
		t.Fatal("expected error from dead upstream")
	}
	for _, secret := range []string{"supersecretpw", "tokensecret"} {
		if strings.Contains(err.Error(), secret) {
			t.Errorf("secret %q leaked in pingToolsList error: %q", secret, err.Error())
		}
	}
}

func TestUpstreamList_RedactsURLCredentials(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcpgw.yaml")
	body := `listen: 127.0.0.1:7332
upstreams:
  - name: u1
    url: http://alice:supersecretpw@127.0.0.1:9999?token=tokensecret
default_upstream: u1
policy: { default_action: deny, rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: ` + filepath.Join(dir, "audit.jsonl") + ` }
`
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"upstream", "list", "--config=" + cfgPath},
		{"upstream", "list", "--config=" + cfgPath, "--json"},
	} {
		out := captureStdout(t, func() {
			if code := rootCommand().dispatch(args); code != exitOK {
				t.Fatalf("dispatch %v = %d, want exitOK", args, code)
			}
		})
		for _, secret := range []string{"supersecretpw", "tokensecret"} {
			if strings.Contains(out, secret) {
				t.Errorf("upstream list (%v) leaked %q in output:\n%s", args, secret, out)
			}
		}
	}
}

func TestRunHealthcheck_RejectsRedirects(t *testing.T) {
	hitTarget := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitTarget = true
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/healthz", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	if err := runHealthcheck([]string{"--url=" + redirector.URL + "/healthz"}); err == nil {
		t.Fatal("expected runHealthcheck to reject HTTP redirect")
	}
	if hitTarget {
		t.Fatal("runHealthcheck followed HTTP redirect")
	}
}

func TestDoctor_CheckUpstreamsAndOAuthRedactURLs(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()

	var msgs []string
	add := func(_, _, msg string, _ time.Duration) { msgs = append(msgs, msg) }

	withCreds := strings.Replace(deadURL, "http://", "http://bob:upsecret@", 1) + "?api-key=upquery"
	checkUpstreams(context.Background(), []config.Upstream{{Name: "u1", URL: withCreds}}, add)

	jwksCreds := strings.Replace(deadURL, "http://", "http://bob:jwkssecret@", 1) + "/jwks?token=jwksquery"
	checkOAuth(context.Background(), config.OAuthConfig{
		Enabled:  true,
		Issuer:   "https://idp.example",
		Audience: "mcpgw",
		JWKSURL:  jwksCreds,
	}, add)

	joined := strings.Join(msgs, "\n")
	for _, secret := range []string{"upsecret", "upquery", "jwkssecret", "jwksquery"} {
		if strings.Contains(joined, secret) {
			t.Errorf("doctor output leaked %q:\n%s", secret, joined)
		}
	}
}

func TestDoctor_CheckAuditDirUsesUniqueTempFile(t *testing.T) {
	dir := t.TempDir()
	// Pre-place a read-only file at the old predictable probe name to ensure
	// checkAuditDir does not touch it and succeeds using os.CreateTemp.
	legacy := filepath.Join(dir, ".mcpgw_doctor_probe")
	if err := os.WriteFile(legacy, []byte("keep"), 0o400); err != nil {
		t.Fatal(err)
	}
	var gotStatus string
	checkAuditDir(config.AuditConfig{Path: filepath.Join(dir, "audit.jsonl")}, func(_, status, _ string, _ time.Duration) {
		gotStatus = status
	})
	if gotStatus != "ok" {
		t.Fatalf("checkAuditDir status = %q, want ok", gotStatus)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("pre-existing legacy file should remain untouched: %v", err)
	}
}

func TestBuildRateLimitStores_AppliesCAFileWithoutTLSEnabled(t *testing.T) {
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badCA, []byte("not-a-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := buildRateLimitStores(config.RateLimitStoreConfig{
		Type: "redis",
		URL:  "rediss://127.0.0.1:6379/0",
		TLS: config.RateLimitStoreTLS{
			Enabled: false,
			CAFile:  badCA,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "rate_limit_store.tls.ca_file") {
		t.Fatalf("err=%v, want ca_file error even when tls.enabled is false", err)
	}
}
