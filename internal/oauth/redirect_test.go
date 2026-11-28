package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestJWKSRejectsRedirect(t *testing.T) {
	_, _, jwks := newTestJWKS(t)
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, jwks.URL, http.StatusTemporaryRedirect)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	if _, err := NewVerifier(t.Context(), Config{Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: source.URL}); err == nil {
		t.Error("redirected JWKS accepted")
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("redirect destination contacted %d times", n)
	}
}

// TestCIMDRejectsRedirect: the CIMD fetcher is request-driven (the URL comes
// from a verified token's client_id), so it must not follow redirects even
// though the post-DNS SSRF guard would run on each hop. A redirect buys an
// https→http downgrade and fan-out to arbitrary hosts.
func TestCIMDRejectsRedirect(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":"https://client.example/app"}`))
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer source.Close()

	f := NewCIMDFetcher(CIMDConfig{AllowPrivateTargets: true, CacheTTL: time.Minute})
	if _, err := f.Fetch(context.Background(), source.URL); err == nil {
		t.Fatal("CIMD fetch followed a redirect, want refusal")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("redirect destination contacted %d times, want 0", n)
	}
}

// TestCIMDAllowsDirectFetch is the control: the same fetcher configuration
// still returns a document when no redirect is involved.
func TestCIMDAllowsDirectFetch(t *testing.T) {
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"client_id":"http://` + r.Host + `","client_name":"Example"}`))
	}))
	defer src.Close()

	f := NewCIMDFetcher(CIMDConfig{AllowPrivateTargets: true, CacheTTL: time.Minute})
	md, err := f.Fetch(context.Background(), src.URL)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if md.ClientName != "Example" {
		t.Fatalf("client_name=%q", md.ClientName)
	}
}
