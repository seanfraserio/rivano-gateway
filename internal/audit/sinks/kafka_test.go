package sinks

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

// captureSinkLogs redirects slog into a buffer for the duration of the test.
func captureSinkLogs(t *testing.T) (*bytes.Buffer, func()) {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return &buf, func() { slog.SetDefault(prev) }
}

// TestNewKafkaSink_warnsOnSASLWithoutTLS pins the operational warning for the
// configuration the review flagged: credentials configured, encryption off.
// Construction must still succeed (the sink is usable, just insecure).
func TestNewKafkaSink_warnsOnSASLWithoutTLS(t *testing.T) {
	buf, restore := captureSinkLogs(t)
	defer restore()

	sink, err := NewKafkaSink(KafkaConfig{
		Brokers:       []string{"kafka-1:9092"},
		Topic:         "mcpgw-audit",
		SASLMechanism: "plain",
		SASLUsername:  "svc",
		SASLPassword:  "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	if !strings.Contains(buf.String(), "SASL is configured without TLS") {
		t.Fatalf("no insecure-SASL warning logged: %q", buf.String())
	}
}

func TestNewKafkaSink_doesNotWarnOnSASLWithTLS(t *testing.T) {
	buf, restore := captureSinkLogs(t)
	defer restore()

	sink, err := NewKafkaSink(KafkaConfig{
		Brokers:       []string{"kafka-1:9092"},
		Topic:         "mcpgw-audit",
		TLS:           netsec.TLSOptions{Enabled: true},
		SASLMechanism: "scram-sha-512",
		SASLUsername:  "svc",
		SASLPassword:  "secret",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()

	if strings.Contains(buf.String(), "SASL is configured without TLS") {
		t.Fatalf("unexpected warning with TLS enabled: %q", buf.String())
	}
}

func TestKeyExtractor_FindsSessionID(t *testing.T) {
	extract, err := newKeyExtractor("session_id")
	if err != nil {
		t.Fatal(err)
	}
	key, err := extract([]byte(`{"ts":"2026-05-07T00:00:00Z","session_id":"sess-123","action":"allow"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, []byte("sess-123")) {
		t.Fatalf("key=%q, want sess-123", key)
	}
}

func TestKeyExtractor_ReturnsNilOnAbsentField(t *testing.T) {
	extract, err := newKeyExtractor("auth_key_id")
	if err != nil {
		t.Fatal(err)
	}
	key, err := extract([]byte(`{"session_id":"sess-123","action":"allow"}`))
	if err != nil {
		t.Fatal(err)
	}
	if key != nil {
		t.Fatalf("key=%q, want nil", key)
	}
}

func TestKeyExtractor_ReturnsErrorOnMalformedLine(t *testing.T) {
	extract, err := newKeyExtractor("session_id")
	if err != nil {
		t.Fatal(err)
	}
	_, err = extract([]byte(`{"session_id":"unterminated}`))
	if err == nil {
		t.Fatal("expected malformed audit line error")
	}
}

func TestBuildTLSConfig_LoadsClientCertAndCA(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, caFile := writeTestCertFiles(t, dir)

	cfg, err := (netsec.TLSOptions{
		Enabled:  true,
		CAFile:   caFile,
		CertFile: certFile,
		KeyFile:  keyFile,
	}).ClientConfig()
	if err != nil {
		t.Fatalf("ClientConfig: %v", err)
	}
	if cfg.RootCAs == nil {
		t.Fatal("RootCAs=nil, want loaded CA pool")
	}
	if len(cfg.Certificates) != 1 {
		t.Fatalf("certificates=%d, want 1", len(cfg.Certificates))
	}
}

func TestBuildTransport_EnablesTLSWhenAnyTLSFieldIsSet(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, caFile := writeTestCertFiles(t, dir)

	cases := map[string]KafkaConfig{
		"ca_file only":     {TLS: netsec.TLSOptions{CAFile: caFile}},
		"cert+key only":    {TLS: netsec.TLSOptions{CertFile: certFile, KeyFile: keyFile}},
		"skip_verify only": {TLS: netsec.TLSOptions{SkipVerify: true}},
		"tls_enabled":      {TLS: netsec.TLSOptions{Enabled: true}},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			tr, err := buildTransport(cfg)
			if err != nil {
				t.Fatalf("buildTransport: %v", err)
			}
			if tr.TLS == nil {
				t.Fatalf("Transport.TLS=nil for %s, want TLS enabled", name)
			}
		})
	}
}

func TestBuildSASLMechanism(t *testing.T) {
	for _, mechanism := range []string{"plain", "scram-sha-256", "scram-sha-512"} {
		t.Run(mechanism, func(t *testing.T) {
			mech, err := buildSASLMechanism(KafkaConfig{
				SASLMechanism: mechanism,
				SASLUsername:  "user",
				SASLPassword:  "pass",
			})
			if err != nil {
				t.Fatalf("buildSASLMechanism: %v", err)
			}
			if mech == nil {
				t.Fatal("mechanism=nil")
			}
		})
	}
}

func TestBuildSASLMechanismRejectsUnknown(t *testing.T) {
	_, err := buildSASLMechanism(KafkaConfig{SASLMechanism: "oauth"})
	if err == nil {
		t.Fatal("expected unknown mechanism error")
	}
}

func TestNewKafkaSinkDefaults(t *testing.T) {
	sink, err := NewKafkaSink(KafkaConfig{
		Brokers: []string{"localhost:9092"},
		Topic:   "mcpgw-audit",
	})
	if err != nil {
		t.Fatalf("NewKafkaSink: %v", err)
	}
	defer sink.Close()
	if sink.Name() != "kafka" {
		t.Fatalf("Name=%q, want kafka", sink.Name())
	}
	if sink.writer == nil {
		t.Fatal("writer=nil")
	}
	if len(sink.headers) == 0 {
		t.Fatal("headers empty")
	}
}

func TestNewKafkaWriter_ShortBatchTimeoutAndBatchBytesHeadroom(t *testing.T) {
	w := newKafkaWriter(KafkaConfig{
		Brokers:         []string{"localhost:9092"},
		Topic:           "mcpgw-audit",
		FlushInterval:   5 * time.Second,
		FlushBatchLines: 100,
		FlushBatchBytes: 1024,
	}, nil)
	defer w.Close()

	if w.BatchTimeout <= 0 || w.BatchTimeout > 100*time.Millisecond {
		t.Fatalf("BatchTimeout=%v, want > 0 and <= 100ms (independent of FlushInterval)", w.BatchTimeout)
	}
	if w.BatchBytes <= 1024 {
		t.Fatalf("BatchBytes=%d, want > FlushBatchBytes (1024) for key/header framing headroom", w.BatchBytes)
	}
}

func TestKeyExtractor_EventIDAndLegacyRequestID(t *testing.T) {
	line := []byte(`{"event_id":"evt-42","session_id":"sess-1","action":"allow"}`)
	for _, field := range []string{"event_id", "request_id"} {
		extract, err := newKeyExtractor(field)
		if err != nil {
			t.Fatalf("newKeyExtractor(%q): %v", field, err)
		}
		key, err := extract(line)
		if err != nil {
			t.Fatalf("extract(%q): %v", field, err)
		}
		if !bytes.Equal(key, []byte("evt-42")) {
			t.Fatalf("field=%q key=%q, want evt-42", field, key)
		}
	}
}

func writeTestCertFiles(t *testing.T, dir string) (certFile, keyFile, caFile string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mcpgw-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	certFile = filepath.Join(dir, "client.pem")
	keyFile = filepath.Join(dir, "client.key")
	caFile = filepath.Join(dir, "ca.pem")
	for _, file := range []struct {
		path string
		body []byte
	}{
		{certFile, certPEM},
		{keyFile, keyPEM},
		{caFile, certPEM},
	} {
		if err := os.WriteFile(file.path, file.body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile, caFile
}
