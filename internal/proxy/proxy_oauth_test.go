package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/oauth"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

// newTestJWKSForProxy mirrors the helper in internal/oauth/verifier_test.go
// but lives here so we don't cross package boundaries.
func newTestJWKSForProxy(t *testing.T) (*rsa.PrivateKey, jwk.Set, *httptest.Server) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := jwk.FromRaw(priv.Public())
	pub.Set(jwk.KeyIDKey, "test-proxy-1")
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

// mintTokenForProxy mints a signed JWT for proxy integration tests.
// exp defaults to +1h; pass claims overrides via extra map if needed.
func mintTokenForProxy(t *testing.T, priv *rsa.PrivateKey, clientID string) string {
	t.Helper()
	tok := jwt.New()
	tok.Set("iss", "https://idp.test")
	tok.Set("aud", "mcpgw")
	tok.Set("sub", "user-1")
	tok.Set("exp", time.Now().Add(time.Hour).Unix())
	tok.Set("iat", time.Now().Unix())
	tok.Set("scope", "mcp:read mcp:tools")
	tok.Set("client_id", clientID)

	signKey, _ := jwk.FromRaw(priv)
	signKey.Set(jwk.KeyIDKey, "test-proxy-1")
	signKey.Set(jwk.AlgorithmKey, jwa.RS256)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, signKey))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

// mintExpiredTokenForProxy mints a JWT that is already expired.
func mintExpiredTokenForProxy(t *testing.T, priv *rsa.PrivateKey) string {
	t.Helper()
	tok := jwt.New()
	tok.Set("iss", "https://idp.test")
	tok.Set("aud", "mcpgw")
	tok.Set("sub", "user-1")
	tok.Set("exp", time.Now().Add(-time.Hour).Unix())
	tok.Set("iat", time.Now().Add(-2*time.Hour).Unix())
	tok.Set("scope", "mcp:read")
	tok.Set("client_id", "test-client")

	signKey, _ := jwk.FromRaw(priv)
	signKey.Set(jwk.KeyIDKey, "test-proxy-1")
	signKey.Set(jwk.AlgorithmKey, jwa.RS256)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, signKey))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

// newEchoUpstreamForOAuth returns a test server that echoes a minimal
// tools/list response. Named differently to avoid collision with any
// future helper of the same name in proxy_test.go.
func newEchoUpstreamForOAuth(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// toolsListRPC returns an HTTP request with the tools/list JSON-RPC body.
func toolsListRPC(t *testing.T) *http.Request {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

func TestProxy_OAuth_AcceptsValidToken(t *testing.T) {
	priv, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: idp.URL,
		JWKSCacheTTL: time.Minute, Leeway: 30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		Routes:          []config.Route{{Match: config.Match{ToolPrefix: ""}, Upstream: "u"}},
		DefaultUpstream: "u",
		OAuthVerifier:   v,
	})

	tok := mintTokenForProxy(t, priv, "claude-desktop")
	req := toolsListRPC(t)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestProxy_rateLimitKeysOnPrincipalAcrossSessionsAndIPs(t *testing.T) {
	priv, _, jwks := newTestJWKSForProxy(t)
	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer:         "https://issuer.test",
		Audience:       "mcpgw",
		JWKSURL:        jwks.URL,
		PrincipalClaim: "sub",
	})
	if err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
	}))
	defer upstream.Close()

	eng, _ := policy.NewEngine([]config.Rule{{
		ID: "rl", Action: "rate_limit", When: config.Match{ToolName: "fs_write"},
		TokensPerSecond: 0.0001, Burst: 1,
	}})
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1<<20, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		OAuthVerifier: v,
		Upstreams:     map[string]string{"fs": upstream.URL},
		Routes:        []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	mkTok := func(sub string) string {
		tok := jwt.New()
		tok.Set("iss", "https://issuer.test")
		tok.Set("aud", "mcpgw")
		tok.Set("sub", sub)
		tok.Set("exp", time.Now().Add(time.Hour).Unix())
		tok.Set("iat", time.Now().Unix())
		tok.Set("scope", "mcp:read mcp:tools")

		signKey, _ := jwk.FromRaw(priv)
		signKey.Set(jwk.KeyIDKey, "test-proxy-1")
		signKey.Set(jwk.AlgorithmKey, jwa.RS256)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, signKey))
		if err != nil {
			t.Fatal(err)
		}
		return string(signed)
	}
	call := func(sub, session, addr string) int {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_write","arguments":{}}}`
		req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
		req.RemoteAddr = addr
		req.Header.Set("Authorization", "Bearer "+mkTok(sub))
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// alice, session s1 - first call allowed (not 429).
	if code := call("alice", "s1", "203.0.113.1:1"); code == http.StatusTooManyRequests {
		t.Fatalf("alice/s1 throttled too early: %d", code)
	}
	// alice, DIFFERENT session s2, SAME principal - shares bucket -> 429.
	// Proves the session is no longer part of the key.
	if code := call("alice", "s2", "203.0.113.1:1"); code != http.StatusTooManyRequests {
		t.Fatalf("alice/s2 should be throttled (same principal), got %d", code)
	}
	// bob, SAME IP as alice, different principal - independent bucket -> allowed.
	// Proves the key is the principal, not the IP.
	if code := call("bob", "s1", "203.0.113.1:1"); code == http.StatusTooManyRequests {
		t.Fatalf("bob should have an independent bucket, got %d", code)
	}
}

func TestProxy_claimGatedAllow(t *testing.T) {
	priv, _, jwks := newTestJWKSForProxy(t)
	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer:      "https://issuer.test",
		Audience:    "mcpgw",
		JWKSURL:     jwks.URL,
		GroupsClaim: "groups",
	})
	if err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
	}))
	defer upstream.Close()

	eng, err := policy.NewEngineWithPolicy(config.PolicyConfig{
		DefaultAction: "deny",
		Rules: []config.Rule{{
			ID: "admins-write", Action: "allow",
			When: config.Match{
				ToolName: "fs_write",
				Claims:   config.ClaimMatch{GroupsIn: []string{"admins"}},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1<<20, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		OAuthVerifier: v,
		Upstreams:     map[string]string{"fs": upstream.URL},
		Routes:        []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	mkTok := func(groups []any) string {
		tok := jwt.New()
		tok.Set("iss", "https://issuer.test")
		tok.Set("aud", "mcpgw")
		tok.Set("sub", "u")
		tok.Set("exp", time.Now().Add(time.Hour).Unix())
		tok.Set("iat", time.Now().Unix())
		tok.Set("scope", "mcp:read mcp:tools")
		tok.Set("client_id", "claims-client")
		tok.Set("groups", groups)

		signKey, _ := jwk.FromRaw(priv)
		signKey.Set(jwk.KeyIDKey, "test-proxy-1")
		signKey.Set(jwk.AlgorithmKey, jwa.RS256)
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, signKey))
		if err != nil {
			t.Fatal(err)
		}
		return string(signed)
	}
	call := func(groups []any) int {
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_write","arguments":{}}}`
		req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
		req.RemoteAddr = "203.0.113.5:5"
		req.Header.Set("Authorization", "Bearer "+mkTok(groups))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := call([]any{"admins"}); code == http.StatusForbidden {
		t.Fatalf("admin caller denied, got %d", code)
	}
	if code := call([]any{"guests"}); code != http.StatusForbidden {
		t.Fatalf("non-admin caller should be denied, got %d", code)
	}
}

func TestProxy_OAuth_AuditsClientIDAndScopes(t *testing.T) {
	priv, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: idp.URL,
		JWKSCacheTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	eng, _ := policy.NewEngine(nil)
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		DefaultUpstream: "u",
		OAuthVerifier:   v,
	})

	tok := mintTokenForProxy(t, priv, "claude-desktop")
	req := toolsListRPC(t)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}

	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("want 1 audit line, got %d", len(lines))
	}
	e := lines[0]
	if e.OAuthClientID != "claude-desktop" {
		t.Errorf("audit oauth_client_id=%q want claude-desktop", e.OAuthClientID)
	}
	if !strings.Contains(e.Scopes, "mcp:read") {
		t.Errorf("audit scopes=%q want mcp:read", e.Scopes)
	}
	if e.AuthResult != "ok" {
		t.Errorf("audit auth_result=%q want ok", e.AuthResult)
	}
}

func TestProxy_OAuth_RejectsExpiredToken(t *testing.T) {
	priv, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer:       "https://idp.test",
		Audience:     "mcpgw",
		JWKSURL:      idp.URL,
		JWKSCacheTTL: time.Minute,
		Leeway:       time.Second, // tight leeway so -1h is definitely expired
	})
	if err != nil {
		t.Fatal(err)
	}

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		DefaultUpstream: "u",
		OAuthVerifier:   v,
	})

	tok := mintExpiredTokenForProxy(t, priv)
	req := toolsListRPC(t)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d want 401", rr.Code)
	}
	if got := rr.Header().Get("WWW-Authenticate"); got != `Bearer realm="mcpgw", error="invalid_token"` {
		t.Errorf("WWW-Authenticate=%q", got)
	}
}

func TestProxy_OAuth_RejectsMissingToken(t *testing.T) {
	_, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: idp.URL,
		JWKSCacheTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		DefaultUpstream: "u",
		OAuthVerifier:   v,
	})

	// No Authorization header
	req := toolsListRPC(t)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d want 401", rr.Code)
	}
	if got := rr.Header().Get("WWW-Authenticate"); got != `Bearer realm="mcpgw"` {
		t.Errorf("WWW-Authenticate=%q", got)
	}
}

func TestProxy_DualPath_APIKeyStillWorks(t *testing.T) {
	_, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: idp.URL,
		JWKSCacheTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	raw := "mcpgw_live_dual_path_key"
	store, err := auth.NewStore([]auth.KeyConfig{{ID: "dual-client", Hash: mustAuthHash(t, raw)}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	eng, _ := policy.NewEngine(nil)
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		DefaultUpstream: "u",
		AuthStore:       store,
		OAuthVerifier:   v,
	})

	// Send opaque API key — should NOT be sent to OAuth verifier
	req := toolsListRPC(t)
	req.Header.Set("Authorization", "Bearer "+raw)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}

	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("want 1 audit line, got %d", len(lines))
	}
	e := lines[0]
	if e.AuthKeyID != "dual-client" {
		t.Errorf("audit auth_key_id=%q want dual-client", e.AuthKeyID)
	}
	if e.OAuthClientID != "" {
		t.Errorf("audit oauth_client_id=%q want empty for API key path", e.OAuthClientID)
	}
}

func TestProxy_DualPath_OAuthTokenWhenBothConfigured(t *testing.T) {
	priv, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: idp.URL,
		JWKSCacheTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	raw := "mcpgw_live_dual_oauth_key"
	store, err := auth.NewStore([]auth.KeyConfig{{ID: "fallback-client", Hash: mustAuthHash(t, raw)}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	eng, _ := policy.NewEngine(nil)
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		DefaultUpstream: "u",
		AuthStore:       store,
		OAuthVerifier:   v,
	})

	// JWT-shaped Bearer token should go to OAuth verifier
	tok := mintTokenForProxy(t, priv, "jwt-client")
	req := toolsListRPC(t)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}

	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("want 1 audit line, got %d", len(lines))
	}
	e := lines[0]
	if e.OAuthClientID != "jwt-client" {
		t.Errorf("audit oauth_client_id=%q want jwt-client", e.OAuthClientID)
	}
	if e.AuthKeyID != "" {
		t.Errorf("audit auth_key_id=%q want empty for OAuth path", e.AuthKeyID)
	}
}

func TestProxy_OAuth_OnlyMode_RejectsOpaqueToken(t *testing.T) {
	_, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: idp.URL,
		JWKSCacheTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		Routes:          []config.Route{{Match: config.Match{ToolPrefix: ""}, Upstream: "u"}},
		DefaultUpstream: "u",
		OAuthVerifier:   v,
		// no AuthStore — OAuth-only mode
	})

	// Opaque key (dot-free, under 100 chars) — should be rejected with 401
	req := toolsListRPC(t)
	req.Header.Set("Authorization", "Bearer mcpgw_live_abc123def456")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d, want 401", rr.Code)
	}
	if got := rr.Header().Get("WWW-Authenticate"); got == "" {
		t.Fatal("missing WWW-Authenticate header")
	}
}

func TestBuildWWWAuthenticate(t *testing.T) {
	cases := []struct {
		name        string
		metadataURL string
		authResult  string
		want        string
	}{
		{
			name:        "no_metadata_missing",
			metadataURL: "",
			authResult:  "missing",
			want:        `Bearer realm="mcpgw"`,
		},
		{
			name:        "no_metadata_expired",
			metadataURL: "",
			authResult:  "expired",
			want:        `Bearer realm="mcpgw", error="invalid_token"`,
		},
		{
			name:        "no_metadata_invalid",
			metadataURL: "",
			authResult:  "invalid",
			want:        `Bearer realm="mcpgw", error="invalid_token"`,
		},
		{
			name:        "no_metadata_bad_audience",
			metadataURL: "",
			authResult:  "bad_audience",
			want:        `Bearer realm="mcpgw", error="invalid_token"`,
		},
		{
			name:        "no_metadata_bad_issuer",
			metadataURL: "",
			authResult:  "bad_issuer",
			want:        `Bearer realm="mcpgw", error="invalid_token"`,
		},
		{
			name:        "no_metadata_insufficient_scope",
			metadataURL: "",
			authResult:  "insufficient_scope",
			want:        `Bearer realm="mcpgw", error="insufficient_scope"`,
		},
		{
			name:        "metadata_missing",
			metadataURL: "https://gw.test/.well-known/oauth-protected-resource",
			authResult:  "missing",
			want:        `Bearer realm="mcpgw", resource_metadata="https://gw.test/.well-known/oauth-protected-resource"`,
		},
		{
			name:        "metadata_expired",
			metadataURL: "https://gw.test/.well-known/oauth-protected-resource",
			authResult:  "expired",
			want:        `Bearer realm="mcpgw", resource_metadata="https://gw.test/.well-known/oauth-protected-resource", error="invalid_token"`,
		},
		{
			name:        "metadata_insufficient_scope",
			metadataURL: "https://gw.test/.well-known/oauth-protected-resource",
			authResult:  "insufficient_scope",
			want:        `Bearer realm="mcpgw", resource_metadata="https://gw.test/.well-known/oauth-protected-resource", error="insufficient_scope"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := buildWWWAuthenticate(tc.metadataURL, tc.authResult)
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestProxy_OAuth_CIMD_PopulatesAuditClientName(t *testing.T) {
	// Use a TLS server so client_id starts with "https://" — the proxy's
	// HasPrefix("https://") gate requires it. httptest.NewTLSServer serves
	// on a self-signed cert; we pass its Client to CIMDFetcher so it trusts it.
	var cimdClientID string
	cimdSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		doc := map[string]string{
			"client_id":   cimdClientID,
			"client_name": "Claude Desktop",
		}
		json.NewEncoder(w).Encode(doc) //nolint:errcheck
	}))
	t.Cleanup(cimdSrv.Close)
	cimdClientID = cimdSrv.URL + "/cimd.json"

	priv, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: idp.URL,
		JWKSCacheTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	// cimdSrv.Client() is pre-configured to trust the TLS server's self-signed cert.
	cimd := oauth.NewCIMDFetcher(oauth.CIMDConfig{
		Timeout:      2 * time.Second,
		MaxBodyBytes: 64 * 1024,
		CacheTTL:     time.Minute,
	})
	cimd.SetHTTPClient(cimdSrv.Client())

	eng, _ := policy.NewEngine(nil)
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		DefaultUpstream: "u",
		OAuthVerifier:   v,
		CIMDFetcher:     cimd,
	})

	// Mint token where client_id is the CIMD URL (https:// triggers fetch).
	tok := mintTokenForProxy(t, priv, cimdClientID)
	req := toolsListRPC(t)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}

	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("want 1 audit line, got %d", len(lines))
	}
	e := lines[0]
	if e.OAuthClientID != cimdClientID {
		t.Errorf("audit oauth_client_id=%q want %q", e.OAuthClientID, cimdClientID)
	}
	if e.OAuthClientName != "Claude Desktop" {
		t.Errorf("audit oauth_client_name=%q want \"Claude Desktop\"", e.OAuthClientName)
	}
	if e.AuthResult != "ok" {
		t.Errorf("audit auth_result=%q want ok", e.AuthResult)
	}
}

func TestProxy_OAuth_CIMD_NonURLClientIDSkips(t *testing.T) {
	// cimdSrv should never be reached when client_id is opaque (non-URL).
	cimdReached := false
	cimdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cimdReached = true
		w.WriteHeader(500)
	}))
	defer cimdSrv.Close()

	priv, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: idp.URL,
		JWKSCacheTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	cimd := oauth.NewCIMDFetcher(oauth.CIMDConfig{
		Timeout:      2 * time.Second,
		MaxBodyBytes: 64 * 1024,
		CacheTTL:     time.Minute,
	})

	eng, _ := policy.NewEngine(nil)
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		DefaultUpstream: "u",
		OAuthVerifier:   v,
		CIMDFetcher:     cimd,
	})

	// Opaque client_id — no https:// prefix; CIMD must NOT be fetched.
	tok := mintTokenForProxy(t, priv, "claude-desktop")
	req := toolsListRPC(t)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if cimdReached {
		t.Error("CIMD server was contacted for opaque (non-URL) client_id")
	}

	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("want 1 audit line, got %d", len(lines))
	}
	e := lines[0]
	if e.OAuthClientID != "claude-desktop" {
		t.Errorf("audit oauth_client_id=%q want claude-desktop", e.OAuthClientID)
	}
	if e.OAuthClientName != "" {
		t.Errorf("audit oauth_client_name=%q want empty for opaque client_id", e.OAuthClientName)
	}
}

func TestProxy_OAuth_CIMD_FetchErrorDoesNotBlockRequest(t *testing.T) {
	// CIMD endpoint (TLS so client_id starts with https://) that always returns 500.
	cimdSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
	}))
	defer cimdSrv.Close()
	cimdClientID := cimdSrv.URL + "/cimd.json"

	priv, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: idp.URL,
		JWKSCacheTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	cimd := oauth.NewCIMDFetcher(oauth.CIMDConfig{
		Timeout:      2 * time.Second,
		MaxBodyBytes: 64 * 1024,
		CacheTTL:     time.Minute,
	})
	cimd.SetHTTPClient(cimdSrv.Client())

	eng, _ := policy.NewEngine(nil)
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		DefaultUpstream: "u",
		OAuthVerifier:   v,
		CIMDFetcher:     cimd,
	})

	// Token with URL client_id pointing to a failing CIMD endpoint.
	tok := mintTokenForProxy(t, priv, cimdClientID)
	req := toolsListRPC(t)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	// Request must succeed despite CIMD failure.
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s — CIMD failure must not block authenticated requests", rr.Code, rr.Body.String())
	}

	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("want 1 audit line, got %d", len(lines))
	}
	e := lines[0]
	if e.OAuthClientID != cimdClientID {
		t.Errorf("audit oauth_client_id=%q want %q", e.OAuthClientID, cimdClientID)
	}
	// Name must be absent — CIMD fetch failed, so omitempty should apply.
	if e.OAuthClientName != "" {
		t.Errorf("audit oauth_client_name=%q want empty when CIMD fetch fails", e.OAuthClientName)
	}
	if e.AuthResult != "ok" {
		t.Errorf("audit auth_result=%q want ok", e.AuthResult)
	}
}

func TestProxy_OAuth_CIMD_SlowEndpointDoesNotStallAuth(t *testing.T) {
	cimdSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"client_id":   "https://slow.example/cimd.json",
			"client_name": "Slow Client",
		})
	}))
	t.Cleanup(cimdSrv.Close)
	cimdClientID := cimdSrv.URL + "/cimd.json"

	priv, _, idp := newTestJWKSForProxy(t)
	upstream := newEchoUpstreamForOAuth(t)

	v, err := oauth.NewVerifier(context.Background(), oauth.Config{
		Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: idp.URL,
		JWKSCacheTTL: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	cimd := oauth.NewCIMDFetcher(oauth.CIMDConfig{
		Timeout:      2 * time.Second,
		MaxBodyBytes: 64 * 1024,
		CacheTTL:     time.Minute,
	})
	hc := cimdSrv.Client()
	hc.Timeout = 2 * time.Second
	cimd.SetHTTPClient(hc)

	eng, _ := policy.NewEngine(nil)
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"u": upstream.URL},
		DefaultUpstream: "u",
		OAuthVerifier:   v,
		CIMDFetcher:     cimd,
	})

	tok := mintTokenForProxy(t, priv, cimdClientID)
	req := toolsListRPC(t)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()

	start := time.Now()
	h.ServeHTTP(rr, req)
	elapsed := time.Since(start)

	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s — slow CIMD must not block authenticated requests", rr.Code, rr.Body.String())
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("authenticated request stalled %s on slow CIMD; want < 500ms (well below 2s backend timeout)", elapsed)
	}
}

func TestLooksLikeJWT(t *testing.T) {
	long := func(n int, c byte) string { return strings.Repeat(string(c), n) }
	jwtHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	cases := map[string]bool{
		"":                               false,
		"short.token":                    false,
		"header.payload.sig":             false, // too short and header is not JSON
		"mcpgw.live.abc123def456_xyz789": false, // opaque API key with dots
		"two.parts":                      false,
		"four.parts.too.many.segments":   false,
		// Long opaque token with single dot — not 3 parts
		long(150, 'a'): false,
		// 3 long base64url segments with non-JSON header — opaque, not JWT
		long(40, 'a') + "." + long(100, 'b') + "." + long(50, 'c'): false,
		// 3 long base64url segments with a decodable JOSE header — should be true
		jwtHeader + "." + long(100, 'b') + "." + long(50, 'c'): true,
		// Contains non-base64url character (space)
		long(40, 'a') + "." + long(99, 'b') + " " + "." + long(50, 'c'): false,
		// Contains non-base64url character (=) — base64 padding not valid in base64url compact form
		jwtHeader + "." + long(99, 'b') + "=" + "." + long(50, 'c'): false,
	}
	for in, want := range cases {
		got := looksLikeJWT(in)
		if got != want {
			t.Errorf("looksLikeJWT(%q len=%d)=%v want %v", in, len(in), got, want)
		}
	}
}

func TestOAuthErrToResult(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{name: "expired", err: oauth.ErrExpired, want: "expired"},
		{name: "bad audience", err: oauth.ErrAudience, want: "bad_audience"},
		{name: "bad issuer", err: oauth.ErrIssuer, want: "bad_issuer"},
		{name: "insufficient scope", err: oauth.ErrInsufficient, want: "insufficient_scope"},
		{name: "invalid token", err: oauth.ErrInvalidToken, want: "invalid"},
		{name: "wrapped bad audience", err: fmt.Errorf("verify failed: %w", oauth.ErrAudience), want: "bad_audience"},
		{name: "unknown error", err: fmt.Errorf("unexpected verifier failure"), want: "invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := oauthErrToResult(tc.err)
			if got != tc.want {
				t.Fatalf("oauthErrToResult(%v)=%q want %q", tc.err, got, tc.want)
			}
		})
	}
}
