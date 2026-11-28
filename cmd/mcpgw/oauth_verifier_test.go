package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestNewOAuthVerifierUsesIdentityGroupsClaim(t *testing.T) {
	priv, jwks := newJWKSForMainTest(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(jwks); err != nil {
			t.Fatal(err)
		}
	}))
	t.Cleanup(srv.Close)

	v, err := newOAuthVerifier(context.Background(), config.OAuthConfig{
		Enabled:  true,
		Issuer:   "https://issuer.test",
		Audience: "mcpgw",
		JWKSURL:  srv.URL,
	}, "sub", "roles")
	if err != nil {
		t.Fatal(err)
	}

	id, err := v.Verify(context.Background(), mintMainTestToken(t, priv, map[string]any{
		"iss":   "https://issuer.test",
		"aud":   "mcpgw",
		"sub":   "alice",
		"roles": []any{"admins"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(id.Groups) != 1 || id.Groups[0] != "admins" {
		t.Fatalf("groups=%v, want [admins]", id.Groups)
	}
}

func newJWKSForMainTest(t *testing.T) (*rsa.PrivateKey, jwk.Set) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.FromRaw(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	pub.Set(jwk.KeyIDKey, "main-test-1")
	pub.Set(jwk.AlgorithmKey, jwa.RS256)
	set := jwk.NewSet()
	set.AddKey(pub)
	return priv, set
}

func mintMainTestToken(t *testing.T, priv *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	tok := jwt.New()
	tok.Set("exp", time.Now().Add(time.Hour).Unix())
	tok.Set("iat", time.Now().Unix())
	for k, v := range claims {
		tok.Set(k, v)
	}
	signKey, err := jwk.FromRaw(priv)
	if err != nil {
		t.Fatal(err)
	}
	signKey.Set(jwk.KeyIDKey, "main-test-1")
	signKey.Set(jwk.AlgorithmKey, jwa.RS256)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, signKey))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}
