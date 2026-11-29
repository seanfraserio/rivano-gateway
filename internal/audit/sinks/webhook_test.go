package sinks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

func TestBuffer_DropsWhenFull(t *testing.T) {
	b := newBuffer(2, 100)
	if err := b.push([]byte("one\n")); err != nil {
		t.Fatal(err)
	}
	if err := b.push([]byte("two\n")); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"three\n", "four\n"} {
		if err := b.push([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.push([]byte("five\n")); err == nil {
		t.Fatal("expected full buffer error")
	}
}

func TestWebhook_PostsBatch(t *testing.T) {
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
		if r.Header.Get("Content-Type") != "application/x-ndjson" {
			t.Errorf("Content-Type=%q", r.Header.Get("Content-Type"))
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	s, err := NewWebhookSink(WebhookConfig{
		URL:             server.URL,
		Method:          http.MethodPost,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
		Retry:           RetryConfig{MaxAttempts: 1, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Push([]byte(`{"b":2}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got != "{\"a\":1}\n{\"b\":2}\n" {
		t.Fatalf("body=%q", got)
	}
}

func TestWebhook_RetriesOn5xx(t *testing.T) {
	attempts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	s, err := NewWebhookSink(WebhookConfig{
		URL:             server.URL,
		Method:          http.MethodPost,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
		Retry:           RetryConfig{MaxAttempts: 2, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 {
		t.Fatalf("attempts=%d, want 2", attempts)
	}
}

func TestWebhookSink_NoTLSConfigUnchanged(t *testing.T) {
	// Zero-regression guard: a plain HTTP server with no TLS fields set must
	// still deliver with the historical 30s timeout and the system cert pool.
	// The transport is now explicit (so the ambient proxy can be excluded and
	// redirects refused), but it must be a stock *http.Transport clone.
	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	s, err := NewWebhookSink(WebhookConfig{
		URL:             server.URL,
		Method:          http.MethodPost,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
		Retry:           RetryConfig{MaxAttempts: 1, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr, ok := s.client.Transport.(*http.Transport)
	if !ok || tr == nil {
		t.Fatalf("Transport=%#v, want an *http.Transport clone", s.client.Transport)
	}
	// Clone() of http.DefaultTransport carries the stdlib's default
	// TLSClientConfig (ALPN). With no TLS knobs configured it must not carry a
	// custom root pool or skip verification.
	if tlsCfg := tr.TLSClientConfig; tlsCfg != nil && (tlsCfg.RootCAs != nil || tlsCfg.InsecureSkipVerify) {
		t.Errorf("TLSClientConfig has %#v; want system roots with verification when no TLS knobs are set", tlsCfg)
	}
	if s.client.CheckRedirect == nil {
		t.Error("CheckRedirect=nil; audit delivery must refuse redirects")
	}
	if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got != "{\"a\":1}\n" {
		t.Fatalf("body=%q", got)
	}
}

// TestWebhookSink_RefusesRedirect binds delivery to the configured endpoint:
// a receiver that answers 3xx must not be able to replay audit records to a
// second host (or downgrade https to http).
func TestWebhookSink_RefusesRedirect(t *testing.T) {
	var targetHits int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&targetHits, 1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer target.Close()

	var sourceHits int32
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&sourceHits, 1)
		http.Redirect(w, r, target.URL+"/ingest", http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	s, err := NewWebhookSink(WebhookConfig{
		URL:             source.URL,
		Method:          http.MethodPost,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
		Retry:           RetryConfig{MaxAttempts: 1, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Push([]byte(`{"secret":"session-id"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	err = s.Flush(context.Background())
	if err == nil {
		t.Fatal("Flush succeeded; a redirect must be a delivery failure")
	}
	if !strings.Contains(err.Error(), "redirect") {
		t.Errorf("err=%v; want a redirect-specific message", err)
	}
	if got := atomic.LoadInt32(&targetHits); got != 0 {
		t.Fatalf("redirect target received %d requests; audit records must never follow a redirect", got)
	}
	if got := atomic.LoadInt32(&sourceHits); got != 1 {
		t.Fatalf("configured endpoint saw %d requests, want 1", got)
	}
}

// TestWebhookSink_warningsLogHostOnly: the sink URL can carry userinfo or a
// query token (e.g. a Siemens/Splunk HEC-style token). Startup warnings must
// stay correlatable by host without echoing those credentials.
func TestWebhookSink_warningsLogHostOnly(t *testing.T) {
	buf, restore := captureSinkLogs(t)
	defer restore()
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:3128")

	const secret = "s3cr3t-webhook-token"
	s, err := NewWebhookSink(WebhookConfig{
		URL:             "https://svc:" + secret + "@siem.example.com/ingest?token=" + secret,
		Method:          http.MethodPost,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
		TLS:             netsec.TLSOptions{Enabled: true, SkipVerify: true},
		Retry:           RetryConfig{MaxAttempts: 1, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	logged := buf.String()
	if !strings.Contains(logged, "skip_verify") {
		t.Fatalf("skip-verify warning missing: %q", logged)
	}
	if !strings.Contains(logged, "ambient proxy") {
		t.Fatalf("proxy warning missing: %q", logged)
	}
	if strings.Contains(logged, secret) || strings.Contains(logged, "svc:") {
		t.Fatalf("warning leaked endpoint credentials: %q", logged)
	}
	if !strings.Contains(logged, "siem.example.com") {
		t.Fatalf("warning should name the host: %q", logged)
	}
}

// TestWebhookSink_transportErrorOmitsURL: a failed flush is logged, and the
// sink URL may carry a query token. The returned error must name the cause
// without replaying the URL.
func TestWebhookSink_transportErrorOmitsURL(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	base := server.URL
	server.Close() // nothing is listening

	const secret = "s3cr3t-query-token"
	s, err := NewWebhookSink(WebhookConfig{
		URL:             base + "/ingest?token=" + secret,
		Method:          http.MethodPost,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
		Retry:           RetryConfig{MaxAttempts: 1, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	err = s.Flush(context.Background())
	if err == nil {
		t.Fatal("expected a transport error against a closed listener")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "/ingest") {
		t.Fatalf("flush error leaked the sink URL: %v", err)
	}
	if !strings.Contains(err.Error(), "connection refused") && !strings.Contains(err.Error(), "connect") {
		t.Errorf("err=%v; want the underlying transport cause", err)
	}
}

// TestWebhookSink_IgnoresAmbientProxy pins the deliberate decision not to
// inherit HTTP_PROXY/HTTPS_PROXY/ALL_PROXY for audit delivery: an inherited
// proxy variable must not silently reroute security telemetry.
func TestWebhookSink_IgnoresAmbientProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("ALL_PROXY", "http://127.0.0.1:9")

	var got string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	s, err := NewWebhookSink(WebhookConfig{
		URL:             server.URL,
		Method:          http.MethodPost,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
		Retry:           RetryConfig{MaxAttempts: 1, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr, ok := s.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Transport=%T, want *http.Transport", s.client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("Transport.Proxy is set; audit delivery must not consult ambient proxy settings")
	}
	if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if got != "{\"a\":1}\n" {
		t.Fatalf("body=%q", got)
	}
}

func TestWebhookSink_TLSVerificationFailsWithoutCAButSkipVerifyWorks(t *testing.T) {
	// Proves the TLSClientConfig is actually wired into the webhook client.
	// (a) Against a self-signed TLS server with no CAFile, the post must fail
	//     with a certificate-verification error.
	// (b) With TLSSkipVerify=true, the same post must succeed.
	var got string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	// (a) No CAFile, no skip — verification must fail.
	deny, err := NewWebhookSink(WebhookConfig{
		URL:             server.URL,
		Method:          http.MethodPost,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
		Retry:           RetryConfig{MaxAttempts: 1, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
		TLS:             netsec.TLSOptions{Enabled: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer deny.Close()
	if deny.client.Transport == nil {
		t.Fatal("Transport=nil, want a Transport carrying TLSClientConfig")
	}
	if err := deny.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := deny.Flush(context.Background()); err == nil {
		t.Fatal("expected TLS certificate verification error, got nil")
	}

	// (b) TLSSkipVerify=true — the handshake must succeed and the post lands.
	allow, err := NewWebhookSink(WebhookConfig{
		URL:             server.URL,
		Method:          http.MethodPost,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
		Retry:           RetryConfig{MaxAttempts: 1, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
		TLS:             netsec.TLSOptions{Enabled: true, SkipVerify: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer allow.Close()
	if err := allow.Push([]byte(`{"b":2}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := allow.Flush(context.Background()); err != nil {
		t.Fatalf("Flush with TLSSkipVerify: %v", err)
	}
	if got != "{\"b\":2}\n" {
		t.Fatalf("body=%q", got)
	}
}

func TestWebhookSink_MutualTLS(t *testing.T) {
	// Full mTLS proof, exercising all three knobs end-to-end:
	//   - CAFile: the client trusts the in-test CA that signed the server cert.
	//   - CertFile/KeyFile: the client presents a cert the server verifies.
	// The server is configured with RequireAndVerifyClientCert, so the handshake
	// only succeeds if the client cert reaches and validates against the server's
	// trust pool — i.e. CertFile/KeyFile are genuinely wired in. The server cert
	// carries a 127.0.0.1 IP SAN so the client's CAFile-based verification passes.
	dir := t.TempDir()
	caCert, caKey := newTestCA(t)
	caFile := writePEM(t, dir, "ca.pem", "CERTIFICATE", caCert.Raw)

	serverCertFile, serverKeyFile := issueLeaf(t, dir, "server", caCert, caKey, []net.IP{net.IPv4(127, 0, 0, 1)})
	clientCertFile, clientKeyFile := issueLeaf(t, dir, "client", caCert, caKey, nil)

	serverCert, err := tls.LoadX509KeyPair(serverCertFile, serverKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(caCert)

	var got string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = string(body)
		w.WriteHeader(http.StatusAccepted)
	}))
	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    clientCAs,
		MinVersion:   tls.VersionTLS12,
	}
	server.StartTLS()
	defer server.Close()

	s, err := NewWebhookSink(WebhookConfig{
		URL:             server.URL,
		Method:          http.MethodPost,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
		Retry:           RetryConfig{MaxAttempts: 1, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
		TLS: netsec.TLSOptions{
			Enabled:  true,
			CAFile:   caFile,
			CertFile: clientCertFile,
			KeyFile:  clientKeyFile,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Push([]byte(`{"c":3}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatalf("mTLS Flush: %v", err)
	}
	if got != "{\"c\":3}\n" {
		t.Fatalf("body=%q", got)
	}
}

// newTestCA generates a self-signed CA usable to sign leaf certs in-test.
func newTestCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mcpgw-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// issueLeaf signs a leaf cert (server or client) with the given CA and writes
// the cert and key to temp PEM files, returning their paths.
func issueLeaf(t *testing.T, dir, name string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, ips []net.IP) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile = writePEM(t, dir, name+".pem", "CERTIFICATE", der)
	keyFile = writePEM(t, dir, name+".key", "PRIVATE KEY", keyDER)
	return certFile, keyFile
}

// writePEM PEM-encodes der under blockType and writes it to dir/file, returning the path.
func writePEM(t *testing.T, dir, file, blockType string, der []byte) string {
	t.Helper()
	path := filepath.Join(dir, file)
	body := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestWebhook_LinearBackoffDoesNotDoubleDelay(t *testing.T) {
	current := 20 * time.Millisecond
	if got := nextRetryInterval(current, time.Second, "linear"); got != current {
		t.Fatalf("linear interval=%s, want %s", got, current)
	}
}

func TestWebhook_ExponentialBackoffDoublesUntilMax(t *testing.T) {
	if got := nextRetryInterval(20*time.Millisecond, time.Second, "exponential"); got != 40*time.Millisecond {
		t.Fatalf("first interval=%s, want 40ms", got)
	}
	if got := nextRetryInterval(800*time.Millisecond, time.Second, "exponential"); got != time.Second {
		t.Fatalf("capped interval=%s, want 1s", got)
	}
}

func TestWebhook_DoesNotRetryPermanent4xx(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts.Add(1)
				w.WriteHeader(code)
			}))
			defer server.Close()

			s, err := NewWebhookSink(WebhookConfig{
				URL:             server.URL,
				Method:          http.MethodPost,
				FlushBatchLines: 10,
				FlushBatchBytes: 1024,
				Retry:           RetryConfig{MaxAttempts: 3, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
				t.Fatal(err)
			}
			if err := s.Flush(context.Background()); err == nil {
				t.Fatalf("expected error for HTTP %d", code)
			}
			if got := attempts.Load(); got != 1 {
				t.Fatalf("attempts=%d for HTTP %d, want 1 (permanent 4xx must not be retried)", got, code)
			}
		})
	}
}

func TestWebhook_Retries408And429(t *testing.T) {
	for _, code := range []int{http.StatusRequestTimeout, http.StatusTooManyRequests} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if attempts.Add(1) == 1 {
					w.WriteHeader(code)
					return
				}
				w.WriteHeader(http.StatusAccepted)
			}))
			defer server.Close()

			s, err := NewWebhookSink(WebhookConfig{
				URL:             server.URL,
				Method:          http.MethodPost,
				FlushBatchLines: 10,
				FlushBatchBytes: 1024,
				Retry:           RetryConfig{MaxAttempts: 2, InitialInterval: time.Millisecond, MaxInterval: time.Millisecond},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
				t.Fatal(err)
			}
			if err := s.Flush(context.Background()); err != nil {
				t.Fatalf("Flush(%d) failed: %v", code, err)
			}
			if got := attempts.Load(); got != 2 {
				t.Fatalf("attempts=%d for HTTP %d, want 2", got, code)
			}
		})
	}
}
