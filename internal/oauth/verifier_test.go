package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

func newTestJWKS(t *testing.T) (*rsa.PrivateKey, jwk.Set, *httptest.Server) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := jwk.FromRaw(priv.Public())
	pub.Set(jwk.KeyIDKey, "test-1")
	pub.Set(jwk.AlgorithmKey, jwa.RS256)
	set := jwk.NewSet()
	set.AddKey(pub)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(srv.Close)
	return priv, set, srv
}

func mintToken(t *testing.T, priv *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	tok := jwt.New()
	for k, v := range claims {
		if err := tok.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	signKey, _ := jwk.FromRaw(priv)
	signKey.Set(jwk.KeyIDKey, "test-1")
	signKey.Set(jwk.AlgorithmKey, jwa.RS256)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, signKey))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

func TestVerifier_AcceptsValidToken(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL,
		JWKSCacheTTL: time.Minute, Leeway: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := mintToken(t, priv, map[string]any{
		"iss": "https://idp.test", "aud": "mcpgw", "sub": "user-42",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"scope": "mcp:read mcp:tools", "client_id": "claude-desktop",
	})
	id, err := v.Verify(context.Background(), tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if id.Subject != "user-42" {
		t.Fatalf("sub=%q", id.Subject)
	}
	if id.ClientID != "claude-desktop" {
		t.Fatalf("client=%q", id.ClientID)
	}
	if !id.HasScope("mcp:tools") {
		t.Fatal("scope mcp:tools missing")
	}
}

func TestVerifier_RejectsBadAudience(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL, JWKSCacheTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tok := mintToken(t, priv, map[string]any{
		"iss": "https://idp.test", "aud": "other", "sub": "u",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	if _, err := v.Verify(context.Background(), tok); err == nil {
		t.Fatal("want audience error")
	}
}

func TestVerifier_RejectsExpired(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL, JWKSCacheTTL: time.Minute, Leeway: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	tok := mintToken(t, priv, map[string]any{
		"iss": "https://idp.test", "aud": "mcpgw", "sub": "u",
		"exp": time.Now().Add(-time.Hour).Unix(),
	})
	if _, err := v.Verify(context.Background(), tok); err == nil {
		t.Fatal("want expired error")
	}
}

func TestVerifier_RequiresScope(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL,
		RequiredScopes: []string{"mcp:write"}, JWKSCacheTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := mintToken(t, priv, map[string]any{
		"iss": "https://idp.test", "aud": "mcpgw", "sub": "u",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"scope": "mcp:read",
	})
	if _, err := v.Verify(context.Background(), tok); err == nil {
		t.Fatal("want scope error")
	}
}

func TestVerifier_NoToken(t *testing.T) {
	_, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(context.Background(), "")
	if !errors.Is(err, ErrNoToken) {
		t.Fatalf("want ErrNoToken, got %v", err)
	}
}

func TestVerifier_MalformedToken(t *testing.T) {
	_, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(context.Background(), "not.a.jwt")
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("want ErrInvalidToken, got %v", err)
	}
}

func TestVerifier_AZPFallback(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := mintToken(t, priv, map[string]any{
		"iss": "https://idp.test", "aud": "mcpgw", "sub": "u",
		"exp": time.Now().Add(time.Hour).Unix(),
		"azp": "keycloak-client",
		// no client_id claim
	})
	id, err := v.Verify(context.Background(), tok)
	if err != nil {
		t.Fatal(err)
	}
	if id.ClientID != "keycloak-client" {
		t.Fatalf("client=%q (azp fallback failed)", id.ClientID)
	}
}

func TestVerify_principalResolution(t *testing.T) {
	priv, _, srv := newTestJWKS(t)

	verify := func(t *testing.T, claim string, tokClaims map[string]any) Identity {
		t.Helper()
		v, err := NewVerifier(t.Context(), Config{
			Issuer:         "https://issuer.test",
			Audience:       "mcpgw",
			JWKSURL:        srv.URL,
			PrincipalClaim: claim,
		})
		if err != nil {
			t.Fatal(err)
		}
		base := map[string]any{"iss": "https://issuer.test", "aud": "mcpgw", "exp": time.Now().Add(time.Hour).Unix()}
		for k, val := range tokClaims {
			base[k] = val
		}
		id, err := v.Verify(context.Background(), mintToken(t, priv, base))
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		return id
	}

	t.Run("default sub claim", func(t *testing.T) {
		id := verify(t, "sub", map[string]any{"sub": "alice"})
		if id.Principal != "oauth:sub:alice" {
			t.Errorf("principal=%q, want oauth:sub:alice", id.Principal)
		}
	})
	t.Run("custom claim", func(t *testing.T) {
		id := verify(t, "email", map[string]any{"sub": "alice", "email": "a@b.co"})
		if id.Principal != "oauth:email:a@b.co" {
			t.Errorf("principal=%q, want oauth:email:a@b.co", id.Principal)
		}
	})
	t.Run("claim absent falls back to client_id", func(t *testing.T) {
		id := verify(t, "email", map[string]any{"sub": "alice", "client_id": "app1"})
		if id.Principal != "oauth:client:app1" {
			t.Errorf("principal=%q, want oauth:client:app1", id.Principal)
		}
	})
	t.Run("no claim and no client_id is rejected", func(t *testing.T) {
		v, err := NewVerifier(t.Context(), Config{
			Issuer: "https://issuer.test", Audience: "mcpgw", JWKSURL: srv.URL, PrincipalClaim: "email",
		})
		if err != nil {
			t.Fatal(err)
		}
		tok := mintToken(t, priv, map[string]any{
			"iss": "https://issuer.test", "aud": "mcpgw", "sub": "alice",
			"exp": time.Now().Add(time.Hour).Unix(),
		})
		_, err = v.Verify(context.Background(), tok)
		if !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("err=%v, want ErrInvalidToken (a principal-less token must not authenticate)", err)
		}
	})
}

func TestVerify_groupsExtraction(t *testing.T) {
	priv, _, srv := newTestJWKS(t)

	verify := func(t *testing.T, groupsClaim string, tokClaims map[string]any) Identity {
		t.Helper()
		v, err := NewVerifier(context.Background(), Config{
			Issuer:      "https://issuer.test",
			Audience:    "mcpgw",
			JWKSURL:     srv.URL,
			GroupsClaim: groupsClaim,
		})
		if err != nil {
			t.Fatal(err)
		}
		base := map[string]any{"iss": "https://issuer.test", "aud": "mcpgw", "sub": "alice", "exp": time.Now().Add(time.Hour).Unix()}
		for k, val := range tokClaims {
			base[k] = val
		}
		id, err := v.Verify(context.Background(), mintToken(t, priv, base))
		if err != nil {
			t.Fatalf("verify: %v", err)
		}
		return id
	}

	t.Run("array of strings (Okta/Azure shape)", func(t *testing.T) {
		id := verify(t, "groups", map[string]any{"groups": []any{"admins", "ops"}})
		if len(id.Groups) != 2 || id.Groups[0] != "admins" || id.Groups[1] != "ops" {
			t.Errorf("groups=%v, want [admins ops]", id.Groups)
		}
	})
	t.Run("custom claim name", func(t *testing.T) {
		id := verify(t, "roles", map[string]any{"roles": []any{"writer"}})
		if len(id.Groups) != 1 || id.Groups[0] != "writer" {
			t.Errorf("groups=%v, want [writer]", id.Groups)
		}
	})
	t.Run("single string is one group (may contain spaces)", func(t *testing.T) {
		id := verify(t, "groups", map[string]any{"groups": "Domain Admins"})
		if len(id.Groups) != 1 || id.Groups[0] != "Domain Admins" {
			t.Errorf("groups=%v, want [\"Domain Admins\"]", id.Groups)
		}
	})
	t.Run("claim absent yields nil", func(t *testing.T) {
		id := verify(t, "groups", map[string]any{})
		if id.Groups != nil {
			t.Errorf("groups=%v, want nil", id.Groups)
		}
	})
}

// mintTokenWithType signs claims with an explicit JOSE `typ` header, so tests
// can cover the token-profile check independently of jwx's default (JWT).
func mintTokenWithType(t *testing.T, priv *rsa.PrivateKey, claims map[string]any, typ string) string {
	t.Helper()
	tok := jwt.New()
	for k, v := range claims {
		if err := tok.Set(k, v); err != nil {
			t.Fatal(err)
		}
	}
	hdrs := jws.NewHeaders()
	if typ != "" {
		if err := hdrs.Set(jws.TypeKey, typ); err != nil {
			t.Fatal(err)
		}
	}
	signKey, _ := jwk.FromRaw(priv)
	signKey.Set(jwk.KeyIDKey, "test-1")
	signKey.Set(jwk.AlgorithmKey, jwa.RS256)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, signKey, jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

func baseClaims() map[string]any {
	return map[string]any{
		"iss": "https://idp.test", "aud": "mcpgw",
		"exp": time.Now().Add(time.Hour).Unix(),
	}
}

// A verified token with no principal at all must be refused: admitting it would
// share rate-limit buckets, task affinity and audit identity with every other
// principal-less caller.
func TestVerifier_RejectsTokenWithoutPrincipal(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	tok := mintToken(t, priv, baseClaims())
	_, err = v.Verify(context.Background(), tok)
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err=%v, want ErrInvalidToken", err)
	}
	if !strings.Contains(err.Error(), "principal") {
		t.Fatalf("err=%v, want it to name the principal", err)
	}
}

// An empty configured principal claim plus a present client_id still yields a
// usable (per-client) principal, which must keep working.
func TestVerifier_FallsBackToClientIDPrincipal(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	claims := baseClaims()
	claims["client_id"] = "svc-a"
	id, err := v.Verify(context.Background(), mintToken(t, priv, claims))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if id.Principal != "oauth:client:svc-a" {
		t.Fatalf("principal=%q, want oauth:client:svc-a", id.Principal)
	}
}

// A token that names a non-access-token JOSE media type is refused. The
// accepted set is deliberately broad (at+jwt, jwt, bearer, absent) because
// non-RFC-9068 IdPs use the legacy types for access tokens too.
func TestVerifier_RejectsNonAccessTokenType(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	claims := baseClaims()
	claims["sub"] = "u"
	_, err = v.Verify(context.Background(), mintTokenWithType(t, priv, claims, "jose"))
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err=%v, want ErrInvalidToken", err)
	}
	if !strings.Contains(err.Error(), "token type") {
		t.Fatalf("err=%v, want it to name the token type", err)
	}
}

func TestVerifier_AcceptsAccessTokenTypes(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"at+jwt", "JWT", "Bearer", "jwt"} {
		t.Run(typ, func(t *testing.T) {
			claims := baseClaims()
			claims["sub"] = "u"
			if _, err := v.Verify(context.Background(), mintTokenWithType(t, priv, claims, typ)); err != nil {
				t.Fatalf("typ %q: %v", typ, err)
			}
		})
	}
}

// Symmetric and "none" algorithms are rejected from the header alone, before
// the keyset is consulted.
func TestVerifier_RejectsSymmetricAlgorithm(t *testing.T) {
	_, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	tok := jwt.New()
	tok.Set("iss", "https://idp.test")
	tok.Set("aud", "mcpgw")
	tok.Set("sub", "u")
	tok.Set("exp", time.Now().Add(time.Hour).Unix())
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256, []byte("attacker-controlled-secret-material")))
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(context.Background(), string(signed))
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err=%v, want ErrInvalidToken", err)
	}
	if !strings.Contains(err.Error(), "algorithm") {
		t.Fatalf("err=%v, want it to name the algorithm", err)
	}
}

// TestVerifier_ContextCancelStopsRefresh verifies that cancelling the
// context passed to NewVerifier stops the background JWKS refresh
// goroutine. This is the contract the SIGHUP reload path in main.go
// relies on: each verifier gets its own cancellable child context, and
// cancelling the old one after the swap prevents a goroutine leak.
func TestVerifier_ContextCancelStopsRefresh(t *testing.T) {
	_, _, srv := newTestJWKS(t)

	ctx, cancel := context.WithCancel(context.Background())
	_, err := NewVerifier(ctx, Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL,
		JWKSCacheTTL: 100 * time.Millisecond, // short so refresh ticks frequently
		Leeway:       30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	// Give the refresh goroutine time to start and do at least one tick.
	time.Sleep(300 * time.Millisecond)

	// Snapshot goroutine count, cancel, then verify the count drops.
	before := runtime.NumGoroutine()
	cancel()

	// Allow time for the refresh goroutine to notice the cancellation.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() < before {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	after := runtime.NumGoroutine()
	if after >= before {
		t.Errorf("goroutine count did not decrease after cancel: before=%d after=%d", before, after)
	}
}

func TestVerifier_RejectsOversizedJWKSResponse(t *testing.T) {
	bigBody := `{"keys":[]}` + strings.Repeat(" ", maxJWKSBodyBytes+64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(bigBody))
	}))
	defer srv.Close()

	_, err := NewVerifier(t.Context(), Config{
		Issuer:   "https://idp.test",
		Audience: "mcpgw",
		JWKSURL:  srv.URL,
	})
	if err == nil {
		t.Fatal("expected NewVerifier to reject oversized JWKS response")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err=%v, want body limit error", err)
	}
}

func TestVerifier_RejectsNonCompactJWS(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	compact := mintToken(t, priv, map[string]any{
		"iss": "https://idp.test", "aud": "mcpgw", "sub": "user-42",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 compact parts, got %d", len(parts))
	}
	flattenedJSON := `{"protected":"` + parts[0] + `","payload":"` + parts[1] + `","signature":"` + parts[2] + `"}`
	generalJSON := `{"payload":"` + parts[1] + `","signatures":[{"protected":"` + parts[0] + `","signature":"` + parts[2] + `"}]}`

	for name, raw := range map[string]string{
		"flattened JSON JWS": flattenedJSON,
		"general JSON JWS":   generalJSON,
		"JWE 5 segments":     "a.b.c.d.e",
		"empty signature":    parts[0] + "." + parts[1] + ".",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), raw); !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("Verify(%s) err=%v, want ErrInvalidToken", name, err)
			}
		})
	}
}

func TestVerifier_EmptyScopeFallsThroughToScp(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL,
		RequiredScopes: []string{"mcp:tools"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := mintToken(t, priv, map[string]any{
		"iss":   "https://idp.test",
		"aud":   "mcpgw",
		"sub":   "user-42",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"scope": "",
		"scp":   []string{"mcp:read", "mcp:tools"},
	})
	id, err := v.Verify(context.Background(), tok)
	if err != nil {
		t.Fatalf("Verify failed when scope is empty and scp has required scope: %v", err)
	}
	if !id.HasScope("mcp:tools") || !id.HasScope("mcp:read") {
		t.Fatalf("scopes=%v, want [mcp:read mcp:tools]", id.Scopes)
	}
}

func TestVerifier_RefreshWindowUsesJWKSCacheTTL(t *testing.T) {
	_, set, _ := newTestJWKS(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	defer srv.Close()

	_, err := NewVerifier(t.Context(), Config{
		Issuer:       "https://idp.test",
		Audience:     "mcpgw",
		JWKSURL:      srv.URL,
		JWKSCacheTTL: time.Second,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	// With WithRefreshWindow(1s), background refresh should run within ~2.5s
	// (whereas httprc's 15m default would never re-fetch during this test).
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if hits.Load() >= 2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("JWKS hits=%d after 3s with JWKSCacheTTL=1s, want >= 2", hits.Load())
}
