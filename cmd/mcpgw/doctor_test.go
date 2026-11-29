package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

// TestDoctor_OfflinePasses runs the full preflight in --offline mode against
// a minimal valid config. This proves the local-side checks (config parse,
// audit dir writable, auth/tls skipped) compose cleanly. Network
// checks are explicitly out of scope here — they are exercised in the
// upstream/oauth/otlp unit tests directly.
func TestDoctor_OfflinePasses(t *testing.T) {
	cfg := writeMinimalConfig(t)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"doctor", "--config=" + cfg, "--offline"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d (output above)", code)
		}
	})
	for _, want := range []string{
		"[OK ] config.load",
		"audit.path",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor offline output missing %q\nfull output:\n%s", want, out)
		}
	}
}

func TestDoctor_JSONOutput(t *testing.T) {
	cfg := writeMinimalConfig(t)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"doctor", "--config=" + cfg, "--offline", "--json"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	for _, want := range []string{`"results"`, `"name"`, `"status"`, `"exit_code"`} {
		if !strings.Contains(out, want) {
			t.Errorf("doctor --json missing %q\nfull output:\n%s", want, out)
		}
	}
}

func TestDoctor_BadConfigReturnsError(t *testing.T) {
	dir := t.TempDir()
	bad := dir + "/missing.yaml"
	_ = os.WriteFile(bad, []byte("listen: :7332\n"), 0o600) // missing audit path
	stderr := captureStderr(t, func() {
		out := captureStdout(t, func() {
			code := rootCommand().dispatch([]string{"doctor", "--config=" + bad, "--offline"})
			if code != exitConfig {
				t.Fatalf("expected exitConfig=%d, got %d", exitConfig, code)
			}
		})
		_ = out
	})
	_ = stderr // doctor surfaces the error in the result list, not stderr
}

// writeGuardrailDoctorConfig drops a minimal valid config without upstreams
// (the upstream check then degrades to a warning, isolating the guardrail
// probe's effect on the exit code) and with the given guardrails: YAML block.
func writeGuardrailDoctorConfig(t *testing.T, guardrailsYAML string) string {
	t.Helper()
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "audit")
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		t.Fatalf("mkdir audit: %v", err)
	}
	configPath := filepath.Join(dir, "mcpgw.yaml")
	yaml := `
listen: ":7332"

policy:
  default_action: allow
  rules: []
telemetry:
  customer:
    enabled: false
    service_name: mcpgw
  operator:
    enabled: false
audit:
  path: ` + auditDir + `/audit.jsonl
  max_size_mb: 10
  compress_rotated: true
` + guardrailsYAML
	if err := os.WriteFile(configPath, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return configPath
}

// closedPortURL returns a loopback URL that is guaranteed to refuse
// connections: a just-closed httptest server.
func closedPortURL(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	url := srv.URL
	srv.Close()
	return url
}

// TestDoctor_GuardrailProbe pins the guardrails check: doctor GETs every
// configured endpoint, any status < 500 counts as reachable, and the result
// carries the probed status plus TLS validity and round-trip latency.
func TestDoctor_GuardrailProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	cfg := writeGuardrailDoctorConfig(t, `guardrails:
  - name: pii-scanner
    url: `+srv.URL+`/check
`)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"doctor", "--config=" + cfg})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "[OK ] guardrail.pii-scanner") {
		t.Fatalf("expected reachable guardrail OK, got:\n%s", out)
	}
	if !strings.Contains(out, "200") {
		t.Fatalf("expected probed status in message, got:\n%s", out)
	}
}

// TLS endpoints honor the endpoint's tls config: skip_verify probes a
// self-signed server successfully, and the message flags that the chain was
// NOT verified so nobody reads OK as "certificate validated".
func TestDoctor_GuardrailProbeTLSSkipVerify(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	cfg := writeGuardrailDoctorConfig(t, `guardrails:
  - name: tls-scanner
    url: `+srv.URL+`/check
    tls:
      skip_verify: true
`)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"doctor", "--config=" + cfg})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "[OK ] guardrail.tls-scanner") || !strings.Contains(out, "NOT verified") {
		t.Fatalf("expected skip_verify TLS note, got:\n%s", out)
	}
}

// TestDoctor_GuardrailProbeFailPosture pins FAIL-vs-WARN on the fail posture:
// unreachable (or 5xx) with fail_open=false errors doctor (exit 78); with
// fail_open=true it warns (exit 0).
func TestDoctor_GuardrailProbeFailPosture(t *testing.T) {
	// Unreachable endpoint, fail-closed default → ERR + exit 78.
	// captureStderr swallows doctor's "one or more checks errored" trailer so
	// it doesn't leak into `go test` output (TestDoctor_BadConfigReturnsError
	// precedent).
	cfgClosed := writeGuardrailDoctorConfig(t, `guardrails:
  - name: pii-scanner
    url: `+closedPortURL(t)+`/check
`)
	var out string
	_ = captureStderr(t, func() {
		out = captureStdout(t, func() {
			code := rootCommand().dispatch([]string{"doctor", "--config=" + cfgClosed})
			if code != exitConfig {
				t.Fatalf("fail_open=false: expected exitConfig=%d, got %d", exitConfig, code)
			}
		})
	})
	if !strings.Contains(out, "[ERR] guardrail.pii-scanner") {
		t.Fatalf("fail_open=false: expected ERR, got:\n%s", out)
	}

	// Same unreachable endpoint, fail-open → WRN, exit stays 0.
	cfgOpen := writeGuardrailDoctorConfig(t, `guardrails:
  - name: pii-scanner
    url: `+closedPortURL(t)+`/check
    fail_open: true
`)
	_ = captureStderr(t, func() {
		out = captureStdout(t, func() {
			code := rootCommand().dispatch([]string{"doctor", "--config=" + cfgOpen})
			if code != exitOK {
				t.Fatalf("fail_open=true: expected exitOK, got %d", code)
			}
		})
	})
	if !strings.Contains(out, "[WRN] guardrail.pii-scanner") {
		t.Fatalf("fail_open=true: expected WRN, got:\n%s", out)
	}

	// 5xx also counts as unreachable (only <500 is reachable).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	cfg5xx := writeGuardrailDoctorConfig(t, `guardrails:
  - name: sick-scanner
    url: `+srv.URL+`/check
    fail_open: true
`)
	_ = captureStderr(t, func() {
		out = captureStdout(t, func() {
			code := rootCommand().dispatch([]string{"doctor", "--config=" + cfg5xx})
			if code != exitOK {
				t.Fatalf("5xx fail_open=true: expected exitOK, got %d", code)
			}
		})
	})
	if !strings.Contains(out, "[WRN] guardrail.sick-scanner") {
		t.Fatalf("5xx: expected WRN, got:\n%s", out)
	}
}

// TestDoctor_GuardrailNoneSkipped pins the no-config case: the guardrails
// check reports skipped instead of vanishing from the output.
func TestDoctor_GuardrailNoneSkipped(t *testing.T) {
	cfg := writeGuardrailDoctorConfig(t, "")
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"doctor", "--config=" + cfg})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "[--] guardrails") || !strings.Contains(out, "no guardrails configured") {
		t.Fatalf("expected guardrails skipped line, got:\n%s", out)
	}
}

// TestOTLPReachStatus pins doctor's plaintext posture: http to a non-loopback
// host warns (with the exporter's own warning as the runtime counterpart),
// loopback plaintext is called out as node-local, and https is plain OK.
func TestOTLPReachStatus(t *testing.T) {
	cases := []struct {
		name       string
		scheme     string
		hostname   string
		hostport   string
		wantStatus string
		wantSubstr string
	}{
		{"remote plaintext", "http", "collector.example.com", "collector.example.com:4318", "warning", "plaintext HTTP to a non-loopback collector"},
		{"v4 loopback plaintext", "http", "127.0.0.1", "127.0.0.1:4318", "ok", "loopback only"},
		{"v6 loopback plaintext", "http", "::1", "[::1]:4318", "ok", "loopback only"},
		{"localhost plaintext", "http", "localhost", "localhost:4318", "ok", "loopback only"},
		{"tls", "https", "collector.example.com", "collector.example.com:4318", "ok", "reachable https://collector.example.com:4318"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, msg := otlpReachStatus(tc.scheme, tc.hostname, tc.hostport)
			if status != tc.wantStatus {
				t.Errorf("status=%q, want %q (msg=%q)", status, tc.wantStatus, msg)
			}
			if !strings.Contains(msg, tc.wantSubstr) {
				t.Errorf("msg=%q, want it to contain %q", msg, tc.wantSubstr)
			}
		})
	}
}

// TestDialOTLPEndpoint_HidesEndpointComponents proves the probe result never
// echoes a path, query token, or userinfo — even though the endpoint is
// dialed as configured.
func TestDialOTLPEndpoint_HidesEndpointComponents(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var gotStatus, gotMsg string
	add := func(_, status, msg string, _ time.Duration) {
		gotStatus, gotMsg = status, msg
	}
	endpoint := strings.Replace(srv.URL, "http://", "http://user:password@", 1) + "/v1/traces?token=otel-secret"
	dialOTLPEndpoint(context.Background(), endpoint, "telemetry.customer", add, time.Now())

	if gotStatus != "ok" {
		t.Fatalf("status=%q, want ok (msg=%q)", gotStatus, gotMsg)
	}
	for _, leak := range []string{"otel-secret", "/v1/traces", "user:password", "password@"} {
		if strings.Contains(gotMsg, leak) {
			t.Errorf("probe message leaked %q: %q", leak, gotMsg)
		}
	}
	if !strings.Contains(gotMsg, "loopback only") {
		t.Errorf("message=%q, want loopback plaintext callout", gotMsg)
	}
}

func TestDialOTLPEndpoint_ParseErrorHidesEndpoint(t *testing.T) {
	var gotStatus, gotMsg string
	add := func(_, status, msg string, _ time.Duration) {
		gotStatus, gotMsg = status, msg
	}
	// An invalid port makes url.Parse fail with a *url.Error that embeds the
	// raw endpoint (userinfo, query); the diagnostic must report only the cause.
	dialOTLPEndpoint(context.Background(), "http://user:password@collector.example:bad-port/v1/traces?token=otel-secret", "telemetry.customer", add, time.Now())
	if gotStatus != "error" {
		t.Fatalf("status=%q, want error", gotStatus)
	}
	for _, leak := range []string{"otel-secret", "collector.example", "/v1/traces"} {
		if strings.Contains(gotMsg, leak) {
			t.Errorf("parse error leaked %q: %q", leak, gotMsg)
		}
	}
}

func TestCheckTLS_ExpiredLessThan24HoursIsError(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "expired.example"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-1 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotStatus, gotMsg string
	checkTLS(config.TLSConfig{CertFile: certPath, KeyFile: keyPath}, func(name, status, msg string, _ time.Duration) {
		if name == "tls.keypair" {
			gotStatus, gotMsg = status, msg
		}
	})
	if gotStatus != "error" {
		t.Fatalf("status=%q, want error for cert expired <24h ago (msg=%q)", gotStatus, gotMsg)
	}
	if !strings.Contains(gotMsg, "EXPIRED") {
		t.Fatalf("msg=%q, want EXPIRED", gotMsg)
	}
}

func TestDialHostPort_IPv6PortlessURL(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"https://[::1]/v1/traces", "[::1]:443"},
		{"http://[::1]/ingest", "[::1]:80"},
		{"https://[::1]:8443/v1/traces", "[::1]:8443"},
		{"http://collector:4318/v1/traces", "collector:4318"},
	}
	for _, tc := range cases {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := dialHostPort(u); got != tc.want {
			t.Errorf("dialHostPort(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	// Ensure dialOTLPEndpoint and checkWebhookSink actually resolve the default
	// port for a portless IPv6 literal rather than failing with "missing port".
	var otlpMsg, webhookMsg string
	dialOTLPEndpoint(context.Background(), "https://[::1]/v1/traces", "telemetry.customer", func(_, _, msg string, _ time.Duration) {
		otlpMsg = msg
	}, time.Now())
	if strings.Contains(otlpMsg, "missing port") {
		t.Fatalf("dialOTLPEndpoint failed with missing port on IPv6 URL: %q", otlpMsg)
	}

	checkWebhookSink(context.Background(), "audit.sinks[0].webhook", config.AuditSink{
		Type: "webhook",
		URL:  "https://[::1]/ingest",
	}, func(_, _, msg string, _ time.Duration) {
		webhookMsg = msg
	}, time.Now())
	if strings.Contains(webhookMsg, "missing port") {
		t.Fatalf("checkWebhookSink failed with missing port on IPv6 URL: %q", webhookMsg)
	}
}

func TestProbeGuardrail_RedactsCredentialsAndQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	okURL := strings.Replace(srv.URL, "http://", "http://alice:super-secret@", 1) + "/check?token=guard-secret&env=prod"
	var okMsg string
	probeGuardrail(context.Background(), config.GuardrailEndpoint{Name: "g", URL: okURL}, func(_, _, msg string, _ time.Duration) {
		okMsg = msg
	})
	for _, leak := range []string{"alice", "super-secret", "guard-secret", "env=prod"} {
		if strings.Contains(okMsg, leak) {
			t.Errorf("ok guardrail message leaked %q: %q", leak, okMsg)
		}
	}
	if !strings.Contains(okMsg, "/check") {
		t.Errorf("ok guardrail message dropped path: %q", okMsg)
	}

	badURL := strings.Replace(closedPortURL(t), "http://", "http://alice:super-secret@", 1) + "/check?token=guard-secret"
	var errMsg string
	probeGuardrail(context.Background(), config.GuardrailEndpoint{Name: "g", URL: badURL}, func(_, _, msg string, _ time.Duration) {
		errMsg = msg
	})
	for _, leak := range []string{"alice", "super-secret", "guard-secret"} {
		if strings.Contains(errMsg, leak) {
			t.Errorf("error guardrail message leaked %q: %q", leak, errMsg)
		}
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
