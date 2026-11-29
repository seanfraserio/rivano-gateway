package main

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRunHealthcheckSucceedsOn2xx(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	if err := runHealthcheck([]string{"--url=" + server.URL}); err != nil {
		t.Fatalf("runHealthcheck: %v", err)
	}
}

func TestRunHealthcheckFailsOnNon2xx(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	if err := runHealthcheck([]string{"--url=" + server.URL}); err == nil {
		t.Fatal("expected healthcheck error")
	}
}

func TestRunHealthcheckLoopbackBypassesHTTPProxy(t *testing.T) {
	var proxyHits atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxySrv.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	t.Setenv("HTTP_PROXY", proxySrv.URL)
	t.Setenv("HTTPS_PROXY", proxySrv.URL)
	t.Setenv("http_proxy", proxySrv.URL)
	t.Setenv("https_proxy", proxySrv.URL)
	t.Setenv("NO_PROXY", "")

	if err := runHealthcheck([]string{"--url=" + target.URL}); err != nil {
		t.Fatalf("loopback healthcheck failed with HTTP_PROXY set: %v", err)
	}
	if proxyHits.Load() != 0 {
		t.Fatalf("proxy received %d requests; loopback healthcheck must bypass HTTP_PROXY", proxyHits.Load())
	}
}

func TestRunHealthcheckHTTPSWithCAFileAndSkipVerify(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	if err := runHealthcheck([]string{"--url=" + server.URL}); err == nil {
		t.Fatal("expected untrusted self-signed TLS healthcheck to fail without --ca-file or --insecure-skip-verify")
	}

	if err := runHealthcheck([]string{"--url=" + server.URL, "--insecure-skip-verify"}); err != nil {
		t.Fatalf("--insecure-skip-verify failed: %v", err)
	}

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runHealthcheck([]string{"--url=" + server.URL, "--ca-file=" + caPath}); err != nil {
		t.Fatalf("--ca-file failed: %v", err)
	}
}

func TestRunHealthcheckDerivesTLSFromConfig(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	u, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, []byte("dummy-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("dummy-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "mcpgw.yaml")
	body := strings.Join([]string{
		"listen: 0.0.0.0:" + u.Port(),
		"tls:",
		"  cert_file: " + certPath,
		"  key_file: " + keyPath,
		"upstreams: [{ name: fs, url: http://localhost:8001 }]",
		"routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]",
		"audit: { path: " + filepath.Join(dir, "audit.jsonl") + ", max_size_mb: 1 }",
	}, "\n")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := runHealthcheck([]string{"--config=" + cfgPath}); err != nil {
		t.Fatalf("healthcheck --config with TLS failed: %v", err)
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
