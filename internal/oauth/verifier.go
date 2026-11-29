// Package oauth implements an OAuth 2.1 Resource Server for mcpgw.
// It verifies JWT bearer tokens against a remote JWKS and enforces issuer,
// audience, expiry, and required scopes. The package surface is small:
// NewVerifier + Verify.
package oauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

// Errors returned by Verify. Callers compare with errors.Is to map to HTTP
// responses (e.g., 401 with WWW-Authenticate "invalid_token" vs
// "insufficient_scope").
var (
	ErrInvalidToken = errors.New("oauth: invalid token")
	ErrExpired      = errors.New("oauth: token expired")
	ErrAudience     = errors.New("oauth: bad audience")
	ErrIssuer       = errors.New("oauth: bad issuer")
	ErrInsufficient = errors.New("oauth: insufficient_scope")
	ErrNoToken      = errors.New("oauth: no token")
)

// Config holds all settings required to create a Verifier.
type Config struct {
	Issuer         string
	Audience       string
	JWKSURL        string
	RequiredScopes []string
	JWKSCacheTTL   time.Duration
	Leeway         time.Duration
	PrincipalClaim string // JWT claim used as the principal; default "sub"
	GroupsClaim    string // JWT claim carrying the caller's groups; default "groups"
}

// Identity is the subject + claims a verified token represents. It is the
// only output the proxy needs from the verifier.
type Identity struct {
	Subject   string
	ClientID  string
	Principal string // namespaced principal key: oauth:<claim>:<value> or oauth:client:<id>; "" if neither
	Scopes    []string
	Groups    []string // caller's group memberships, extracted from GroupsClaim
	Raw       jwt.Token
}

// HasScope reports whether the identity holds the given scope string.
func (i Identity) HasScope(s string) bool {
	for _, x := range i.Scopes {
		if x == s {
			return true
		}
	}
	return false
}

// Verifier verifies JWT bearer tokens using a cached JWKS.
type Verifier struct {
	cfg    Config
	cache  *jwk.Cache
	keyset jwk.Set
}

const maxJWKSBodyBytes = 1 << 20 // 1 MiB

// limitedReadCloser bounds response-body reads so a malicious or broken JWKS
// server cannot trigger unbounded memory allocation via io.ReadAll.
type limitedReadCloser struct {
	rc        io.ReadCloser
	remaining int64
	limit     int64
}

func (l *limitedReadCloser) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		var one [1]byte
		n, err := l.rc.Read(one[:])
		if n > 0 {
			return 0, fmt.Errorf("oauth: jwks response body exceeds %d byte limit", l.limit)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.rc.Read(p)
	l.remaining -= int64(n)
	return n, err
}

func (l *limitedReadCloser) Close() error {
	return l.rc.Close()
}

// The JWKS cache's HTTPClient interface exposes Get without a context. Its
// fetch worker otherwise uses http.DefaultClient.Get, which can outlive a
// cancelled staging attempt or retired runtime. Bind the actual network fetch
// (including response-body reads) to this verifier's lifetime, with a timeout.
type jwksHTTPClient struct {
	ctx    context.Context
	client *http.Client
}

func (c jwksHTTPClient) Get(url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		resp.Body = &limitedReadCloser{
			rc:        resp.Body,
			remaining: maxJWKSBodyBytes,
			limit:     maxJWKSBodyBytes,
		}
	}
	return resp, nil
}

// NewVerifier primes the JWKS cache with one synchronous fetch so the first
// Verify call doesn't block on network. After that, jwk.Cache refreshes on its
// own goroutine at CacheTTL cadence.
//
// The provided ctx bounds the cache refresh goroutine's lifetime: cancel it
// (or let a test's t.Context() expire) to stop background refreshes. This
// prevents goroutine leaks when the verifier is hot-reloaded.
func NewVerifier(ctx context.Context, cfg Config) (*Verifier, error) {
	switch {
	case cfg.Issuer == "":
		return nil, fmt.Errorf("oauth: issuer required")
	case cfg.Audience == "":
		return nil, fmt.Errorf("oauth: audience required")
	case cfg.JWKSURL == "":
		return nil, fmt.Errorf("oauth: jwks_url required")
	}
	if cfg.JWKSCacheTTL == 0 {
		cfg.JWKSCacheTTL = 5 * time.Minute
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = 30 * time.Second
	}
	if cfg.PrincipalClaim == "" {
		cfg.PrincipalClaim = "sub"
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = "groups"
	}
	refreshWindow := cfg.JWKSCacheTTL
	if refreshWindow < time.Second {
		refreshWindow = time.Second
	}
	c := jwk.NewCache(ctx, jwk.WithRefreshWindow(refreshWindow))
	client := jwksHTTPClient{ctx: ctx, client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: netsec.RejectRedirect}}
	if err := c.Register(cfg.JWKSURL, jwk.WithMinRefreshInterval(cfg.JWKSCacheTTL), jwk.WithHTTPClient(client)); err != nil {
		return nil, fmt.Errorf("oauth: register jwks: %w", err)
	}
	if _, err := c.Refresh(ctx, cfg.JWKSURL); err != nil {
		return nil, fmt.Errorf("oauth: prime jwks: %w", err)
	}
	return &Verifier{cfg: cfg, cache: c, keyset: jwk.NewCachedSet(c, cfg.JWKSURL)}, nil
}

// allowedSignatureAlgorithms is the asymmetric-only signature allowlist for
// bearer tokens. A JWKS holds public keys, so an attacker cannot mint an
// HMAC-signed token that verifies with them, but naming the algorithms
// explicitly is cheap defense in depth: it rejects any symmetric or
// "none"-flavoured header before the verifier is consulted, independent of how
// the keyset provider reacts to an unexpected alg.
var allowedSignatureAlgorithms = map[jwa.SignatureAlgorithm]bool{
	jwa.RS256: true, jwa.RS384: true, jwa.RS512: true,
	jwa.PS256: true, jwa.PS384: true, jwa.PS512: true,
	jwa.ES256: true, jwa.ES384: true, jwa.ES512: true,
	jwa.EdDSA: true,
}

// tokenTypeAllowed reports whether the JOSE `typ` header is an acceptable
// bearer-token media type. An absent header passes: not every IdP emits one.
//
// "at+jwt" is the RFC 9068 access-token type. "jwt" and "bearer" are accepted
// because they are what non-RFC-9068 IdPs actually emit for ACCESS tokens
// (jwx and Okta use typ=JWT; Keycloak uses typ=Bearer) and OIDC ID tokens use
// typ=JWT too — so the header alone cannot separate ID tokens from access
// tokens, and requiring at+jwt would reject every IdP that does not follow
// RFC 9068. What this check does buy: a token that declares some other JOSE
// media type (e.g. "jose", "id+jwt", "at+json") is refused rather than
// silently treated as a bearer token.
func tokenTypeAllowed(typ string) bool {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "", "at+jwt", "jwt", "bearer":
		return true
	default:
		return false
	}
}

func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return len(s) > 0
}

// IsCompactJWS reports whether raw has the three-segment base64url structure
// of a compact JWS serialization (header.payload.signature).
func IsCompactJWS(raw string) bool {
	p1, rest, ok := strings.Cut(raw, ".")
	if !ok {
		return false
	}
	p2, p3, ok := strings.Cut(rest, ".")
	if !ok || strings.Contains(p3, ".") {
		return false
	}
	return isBase64URL(p1) && isBase64URL(p2) && isBase64URL(p3)
}

// validateTokenProfile enforces the JOSE-header half of the token profile:
// compact JWS serialization, an asymmetric signature algorithm, and an
// acceptable `typ`. It runs on the raw compact serialization before signature
// verification, so a rejected profile costs no keyset work.
func validateTokenProfile(raw string) error {
	if !IsCompactJWS(raw) {
		return fmt.Errorf("token must be a compact JWS")
	}
	msg, err := jws.Parse([]byte(raw))
	if err != nil {
		return fmt.Errorf("parse jws: %w", err)
	}
	sigs := msg.Signatures()
	if len(sigs) != 1 {
		return fmt.Errorf("expected exactly one signature, got %d", len(sigs))
	}
	hdr := sigs[0].ProtectedHeaders()
	if !allowedSignatureAlgorithms[hdr.Algorithm()] {
		return fmt.Errorf("signature algorithm %q is not allowed", hdr.Algorithm())
	}
	if !tokenTypeAllowed(hdr.Type()) {
		return fmt.Errorf("token type %q is not an access-token media type", hdr.Type())
	}
	return nil
}

// Verify parses and validates the raw JWT string, enforcing issuer, audience,
// expiry, signature, and required scopes. Returns a typed error wrapping one of
// the Err* sentinels so callers can dispatch on errors.Is.
func (v *Verifier) Verify(ctx context.Context, raw string) (Identity, error) {
	if raw == "" {
		return Identity{}, ErrNoToken
	}
	if err := validateTokenProfile(raw); err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	tok, err := jwt.Parse([]byte(raw),
		jwt.WithKeySet(v.keyset),
		jwt.WithIssuer(v.cfg.Issuer),
		jwt.WithAudience(v.cfg.Audience),
		jwt.WithAcceptableSkew(v.cfg.Leeway),
		jwt.WithValidate(true),
		jwt.WithRequiredClaim(jwt.ExpirationKey),
	)
	if err != nil {
		// jwx v2 returns typed ValidationError sentinels — use errors.Is
		// to map them to our public Err* values rather than string matching.
		switch {
		case errors.Is(err, jwt.ErrTokenExpired()):
			// ErrExpired covers both exp and nbf violations.
			return Identity{}, fmt.Errorf("%w: %v", ErrExpired, err)
		case errors.Is(err, jwt.ErrTokenNotYetValid()):
			// ErrExpired covers both exp and nbf violations.
			return Identity{}, fmt.Errorf("%w: %v", ErrExpired, err)
		case errors.Is(err, jwt.ErrInvalidAudience()):
			return Identity{}, fmt.Errorf("%w: %v", ErrAudience, err)
		case errors.Is(err, jwt.ErrInvalidIssuer()):
			return Identity{}, fmt.Errorf("%w: %v", ErrIssuer, err)
		default:
			return Identity{}, fmt.Errorf("%w: %v", ErrInvalidToken, err)
		}
	}
	scopes := extractScopes(tok)
	for _, req := range v.cfg.RequiredScopes {
		if !slices.Contains(scopes, req) {
			return Identity{}, fmt.Errorf("%w: missing %q", ErrInsufficient, req)
		}
	}
	id := Identity{Subject: tok.Subject(), Scopes: scopes, Raw: tok}
	// client_id is the RFC 9068 claim; azp (authorized party) is a common
	// alternative used by some IdPs (e.g., Keycloak).
	if cid, ok := tok.Get("client_id"); ok {
		if s, ok := cid.(string); ok {
			id.ClientID = s
		}
	}
	if id.ClientID == "" {
		if azp, ok := tok.Get("azp"); ok {
			if s, ok := azp.(string); ok {
				id.ClientID = s
			}
		}
	}
	if pv, ok := stringClaim(tok, v.cfg.PrincipalClaim); ok && pv != "" {
		id.Principal = "oauth:" + v.cfg.PrincipalClaim + ":" + pv
	} else if id.ClientID != "" {
		id.Principal = "oauth:client:" + id.ClientID
	}
	// A verified token that yields NO principal is rejected rather than
	// admitted anonymously. An empty principal collapses identity downstream:
	// the session MAC would bind to the upstream only, and rate-limit buckets,
	// task affinity, and the audit `principal` field would be shared by every
	// such caller behind one IP. Requiring a usable principal keeps every
	// verified caller distinguishable and auditable.
	if id.Principal == "" {
		return Identity{}, fmt.Errorf("%w: token carries no principal claim %q and no client_id/azp", ErrInvalidToken, v.cfg.PrincipalClaim)
	}
	id.Groups = extractGroups(tok, v.cfg.GroupsClaim)
	return id, nil
}

// extractScopes handles both "scope" (space-separated string, RFC 9068) and
// "scp" (string or JSON array, used by Azure AD / Okta).
//
// scp claim arrives as either a single string (rare) or a JSON array of
// strings. JSON arrays decode as []interface{}, never []string, so we don't
// handle the latter — a caller hand-constructing a token with []string would
// be unusual and is not a documented IdP shape.
func extractScopes(tok jwt.Token) []string {
	if v, ok := tok.Get("scope"); ok {
		if s, ok := v.(string); ok {
			if scopes := strings.Fields(s); len(scopes) > 0 {
				return scopes
			}
		}
	}
	if v, ok := tok.Get("scp"); ok {
		switch t := v.(type) {
		case string:
			return strings.Fields(t)
		case []interface{}:
			out := make([]string, 0, len(t))
			for _, x := range t {
				if s, ok := x.(string); ok {
					out = append(out, s)
				}
			}
			return out
		}
	}
	return nil
}

// stringClaim returns the named claim as a string. The "sub" claim is exposed
// via tok.Subject(); all others via tok.Get. A non-string value yields ok=false
// so the caller falls back to client_id.
func stringClaim(tok jwt.Token, name string) (string, bool) {
	if name == "sub" {
		s := tok.Subject()
		return s, s != ""
	}
	v, ok := tok.Get(name)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

// extractGroups reads the caller's groups from the named claim. IdPs encode
// groups as a JSON array of strings (Okta, Azure AD, Keycloak) - the common
// case. A bare string is treated as a SINGLE group value (not whitespace-split,
// unlike scopes) because group names frequently contain spaces ("Domain
// Admins"). Any other shape yields nil.
func extractGroups(tok jwt.Token, claim string) []string {
	v, ok := tok.Get(claim)
	if !ok {
		return nil
	}
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}
	return nil
}
