package oauth

import (
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
)

func TestVerifierRequiresExpiry(t *testing.T) {
	priv, _, srv := newTestJWKS(t)
	v, err := NewVerifier(t.Context(), Config{Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.FromRaw(priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := key.Set(jwk.KeyIDKey, "test-1"); err != nil {
		t.Fatal(err)
	}
	for _, expiry := range []string{"", `,"exp":null`, `,"exp":"never"`, `,"exp":false`, `,"exp":[]`, `,"exp":{}`} {
		t.Run(expiry, func(t *testing.T) {
			body := []byte(`{"iss":"https://idp.test","aud":"mcpgw","sub":"user"` + expiry + `}`)
			raw, err := jws.Sign(body, jws.WithKey(jwa.RS256, key))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := v.Verify(t.Context(), string(raw)); err == nil {
				t.Fatal("accepted missing or malformed expiry")
			}
		})
	}
}
