package netsec

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

// selfSigned writes a CA-ish self-signed cert (and its key) to dir and returns
// the two paths, so the tests exercise real PEM parsing rather than fixtures.
func selfSigned(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "netsec-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

// Every operator-configured egress shares this builder, so the TLS floor and
// the private-CA/mTLS wiring are pinned once here rather than per call site.
func TestClientTLSConfig(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := selfSigned(t, dir)

	t.Run("defaults to TLS 1.2 floor with verification on", func(t *testing.T) {
		cfg, err := ClientTLSConfig("", "", "", false)
		if err != nil {
			t.Fatalf("ClientTLSConfig: %v", err)
		}
		if cfg.MinVersion != tls.VersionTLS12 {
			t.Errorf("MinVersion=%x, want %x", cfg.MinVersion, tls.VersionTLS12)
		}
		if cfg.InsecureSkipVerify {
			t.Error("InsecureSkipVerify=true without skipVerify")
		}
		if cfg.RootCAs != nil || cfg.Certificates != nil {
			t.Error("no CA or key pair configured, want stdlib defaults untouched")
		}
	})

	t.Run("ca_file is added to the system pool", func(t *testing.T) {
		cfg, err := ClientTLSConfig(certPath, "", "", false)
		if err != nil {
			t.Fatalf("ClientTLSConfig: %v", err)
		}
		if cfg.RootCAs == nil {
			t.Fatal("RootCAs=nil, want the custom CA trusted")
		}
		// A private CA is additive: the pool must be the system pool plus the
		// custom root, not a bare pool holding only it, or public endpoints
		// stop verifying.
		sys, err := x509.SystemCertPool()
		if err != nil || sys == nil {
			t.Skip("no system cert pool on this host")
		}
		if cfg.RootCAs.Equal(sys) {
			t.Error("RootCAs equals the untouched system pool; the CA was not added")
		}
		bare := x509.NewCertPool()
		if cfg.RootCAs.Equal(bare) {
			t.Error("RootCAs is a bare pool; the CA replaced the system roots instead of extending them")
		}
	})

	t.Run("skip_verify is honored", func(t *testing.T) {
		cfg, err := ClientTLSConfig("", "", "", true)
		if err != nil {
			t.Fatalf("ClientTLSConfig: %v", err)
		}
		if !cfg.InsecureSkipVerify {
			t.Error("InsecureSkipVerify=false with skipVerify set")
		}
	})

	t.Run("client key pair loads for mTLS", func(t *testing.T) {
		cfg, err := ClientTLSConfig("", certPath, keyPath, false)
		if err != nil {
			t.Fatalf("ClientTLSConfig: %v", err)
		}
		if len(cfg.Certificates) != 1 {
			t.Fatalf("Certificates=%d, want 1", len(cfg.Certificates))
		}
	})

	// Failures must name the field so each caller can prefix its own YAML path
	// without producing a doubled one.
	t.Run("errors name the field", func(t *testing.T) {
		cases := []struct {
			name              string
			ca, cert, key     string
			wantErrContaining string
		}{
			{name: "missing ca", ca: filepath.Join(dir, "nope.pem"), wantErrContaining: "ca_file"},
			{name: "ca without PEM", ca: keyPathWithGarbage(t, dir), wantErrContaining: "at least one PEM certificate"},
			{name: "half a key pair", cert: certPath, wantErrContaining: "client key pair"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := ClientTLSConfig(tc.ca, tc.cert, tc.key, false)
				if err == nil {
					t.Fatal("want error")
				}
				if !strings.Contains(err.Error(), tc.wantErrContaining) {
					t.Errorf("err=%v, want it to mention %q", err, tc.wantErrContaining)
				}
			})
		}
	})
}

func keyPathWithGarbage(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(p, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write garbage: %v", err)
	}
	return p
}
