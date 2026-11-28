package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestNewListenerTLSReloaderLoadsCertificate(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeSelfSignedCert(t, dir, "localhost")

	reloader, err := newListenerTLSReloader(config.TLSConfig{CertFile: certFile, KeyFile: keyFile})
	if err != nil {
		t.Fatalf("newListenerTLSReloader: %v", err)
	}
	tlsCfg := reloader.ServerConfig()
	if tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion=%x, want TLS 1.2", tlsCfg.MinVersion)
	}
	active, err := tlsCfg.GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetConfigForClient: %v", err)
	}
	if len(active.Certificates) != 1 {
		t.Fatalf("certificates=%d, want 1", len(active.Certificates))
	}
	if active.ClientAuth != tls.NoClientCert {
		t.Fatalf("ClientAuth=%v, want NoClientCert", active.ClientAuth)
	}
}

func TestNewListenerTLSReloaderEnablesClientCA(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeSelfSignedCert(t, dir, "localhost")

	reloader, err := newListenerTLSReloader(config.TLSConfig{CertFile: certFile, KeyFile: keyFile, ClientCA: certFile})
	if err != nil {
		t.Fatalf("newListenerTLSReloader: %v", err)
	}
	active, err := reloader.ServerConfig().GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetConfigForClient: %v", err)
	}
	if active.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("ClientAuth=%v, want RequireAndVerifyClientCert", active.ClientAuth)
	}
	if active.ClientCAs == nil {
		t.Fatal("ClientCAs=nil, want pool")
	}
}

func TestListenerTLSReloaderReloadReplacesCertificate(t *testing.T) {
	dir := t.TempDir()
	certFileA, keyFileA := writeSelfSignedCert(t, dir, "a.local")
	certFileB, keyFileB := writeSelfSignedCert(t, dir, "b.local")

	reloader, err := newListenerTLSReloader(config.TLSConfig{CertFile: certFileA, KeyFile: keyFileA})
	if err != nil {
		t.Fatalf("newListenerTLSReloader: %v", err)
	}
	before := currentLeafCommonName(t, reloader)
	if err := reloader.Reload(config.TLSConfig{CertFile: certFileB, KeyFile: keyFileB}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	after := currentLeafCommonName(t, reloader)
	if before == after || after != "b.local" {
		t.Fatalf("before=%q after=%q, want replaced b.local cert", before, after)
	}
}

func TestNewListenerTLSReloaderFailsOnMissingCertificate(t *testing.T) {
	_, err := newListenerTLSReloader(config.TLSConfig{
		CertFile: filepath.Join(t.TempDir(), "missing.crt"),
		KeyFile:  filepath.Join(t.TempDir(), "missing.key"),
	})
	if err == nil {
		t.Fatal("expected missing certificate error")
	}
}

func currentLeafCommonName(t *testing.T, reloader *listenerTLSReloader) string {
	t.Helper()
	active, err := reloader.ServerConfig().GetConfigForClient(&tls.ClientHelloInfo{})
	if err != nil {
		t.Fatalf("GetConfigForClient: %v", err)
	}
	if len(active.Certificates) != 1 || active.Certificates[0].Leaf == nil {
		t.Fatalf("missing active leaf certificate")
	}
	return active.Certificates[0].Leaf.Subject.CommonName
}

func writeSelfSignedCert(t *testing.T, dir, commonName string) (string, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(dir, commonName+".crt")
	keyFile := filepath.Join(dir, commonName+".key")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}
