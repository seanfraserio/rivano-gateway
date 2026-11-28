package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestProtectedResourceMetadata(t *testing.T) {
	cfg := &config.Config{
		Listen: "127.0.0.1:0",
		Auth: config.AuthConfig{
			Enabled: true,
			OAuth: config.OAuthConfig{
				Enabled:        true,
				Issuer:         "https://idp.test",
				Audience:       "mcpgw-test",
				JWKSURL:        "https://idp.test/jwks",
				RequiredScopes: []string{"mcp:read"},
			},
		},
	}
	mux := http.NewServeMux()
	if cfg.Auth.OAuth.Enabled {
		mux.HandleFunc("GET "+metadataPath(cfg), func(w http.ResponseWriter, r *http.Request) {
			doc := map[string]any{
				"resource":                 publicResourceURL(cfg),
				"authorization_servers":    []string{cfg.Auth.OAuth.Issuer},
				"bearer_methods_supported": []string{"header"},
			}
			if scopes := cfg.Auth.OAuth.RequiredScopes; len(scopes) > 0 {
				doc["scopes_supported"] = scopes
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "public, max-age=3600")
			_ = json.NewEncoder(w).Encode(doc)
		})
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/.well-known/oauth-protected-resource")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type=%q", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "public, max-age=3600" {
		t.Errorf("cache-control=%q", cc)
	}

	var doc map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if v, ok := doc["resource"]; !ok || v == "" {
		t.Fatal("missing or empty resource field")
	}
	if _, ok := doc["authorization_servers"]; !ok {
		t.Fatal("missing authorization_servers")
	}
	as, ok := doc["authorization_servers"].([]any)
	if !ok || len(as) != 1 || as[0] != "https://idp.test" {
		t.Fatalf("authorization_servers=%v", doc["authorization_servers"])
	}
	scopes, ok := doc["scopes_supported"].([]any)
	if !ok || len(scopes) != 1 || scopes[0] != "mcp:read" {
		t.Fatalf("scopes_supported=%v", doc["scopes_supported"])
	}
	if bm, ok := doc["bearer_methods_supported"].([]any); !ok || len(bm) != 1 || bm[0] != "header" {
		t.Fatalf("bearer_methods_supported=%v", doc["bearer_methods_supported"])
	}
}

func TestMetadataURL_Composition(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.Config
		want string
	}{
		{
			name: "defaults_no_tls",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth:   config.AuthConfig{OAuth: config.OAuthConfig{Enabled: true}},
			},
			want: "http://0.0.0.0:7332/.well-known/oauth-protected-resource",
		},
		{
			name: "public_url_strips_mcp_suffix",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth: config.AuthConfig{OAuth: config.OAuthConfig{
					Enabled:   true,
					PublicURL: "https://gw.acme.com/mcp",
				}},
			},
			want: "https://gw.acme.com/.well-known/oauth-protected-resource",
		},
		{
			name: "public_url_no_mcp_suffix",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth: config.AuthConfig{OAuth: config.OAuthConfig{
					Enabled:   true,
					PublicURL: "https://gw.acme.com",
				}},
			},
			want: "https://gw.acme.com/.well-known/oauth-protected-resource",
		},
		{
			name: "custom_metadata_path",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth: config.AuthConfig{OAuth: config.OAuthConfig{
					Enabled:      true,
					MetadataPath: "/oauth/metadata",
				}},
			},
			want: "http://0.0.0.0:7332/oauth/metadata",
		},
		{
			name: "public_url_plus_custom_path",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth: config.AuthConfig{OAuth: config.OAuthConfig{
					Enabled:      true,
					PublicURL:    "https://gw.acme.com/mcp",
					MetadataPath: "/oauth/discovery",
				}},
			},
			want: "https://gw.acme.com/oauth/discovery",
		},
		{
			name: "oauth_disabled_returns_empty",
			cfg:  config.Config{Listen: "0.0.0.0:7332"},
			want: "",
		},
		// Regression: url.Parse replaces the full path, so a subpath in PublicURL
		// is discarded and the metadata path is used verbatim — the old TrimSuffix
		// approach would have left /api in the result.
		{
			name: "public_url_with_subpath_and_custom_metadata_path",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth: config.AuthConfig{OAuth: config.OAuthConfig{
					Enabled:      true,
					PublicURL:    "https://gw.acme.com/api/mcp",
					MetadataPath: "/oauth/metadata",
				}},
			},
			want: "https://gw.acme.com/oauth/metadata",
		},
		// Regression: trailing slash on PublicURL — TrimSuffix("/mcp") would not
		// strip "/mcp/" so the result would have been "https://gw.acme.com/mcp/"+path.
		// url.Parse replaces the path cleanly regardless of the trailing slash.
		{
			name: "public_url_trailing_slash",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth: config.AuthConfig{OAuth: config.OAuthConfig{
					Enabled:   true,
					PublicURL: "https://gw.acme.com/mcp/",
				}},
			},
			want: "https://gw.acme.com/.well-known/oauth-protected-resource",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := metadataURL(&tc.cfg)
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestPublicResourceURL(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.Config
		want string
	}{
		{
			name: "derived_from_listen",
			cfg:  config.Config{Listen: "0.0.0.0:7332"},
			want: "http://0.0.0.0:7332/mcp",
		},
		{
			name: "public_url_wins",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth:   config.AuthConfig{OAuth: config.OAuthConfig{PublicURL: "https://gw.acme.com/mcp"}},
			},
			want: "https://gw.acme.com/mcp",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := publicResourceURL(&tc.cfg)
			if got != tc.want {
				t.Errorf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestShouldWarnPublicURL(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.Config
		want bool
	}{
		{
			name: "warn_on_0000",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth:   config.AuthConfig{OAuth: config.OAuthConfig{Enabled: true}},
			},
			want: true,
		},
		{
			name: "warn_on_bare_colon",
			cfg: config.Config{
				Listen: ":7332",
				Auth:   config.AuthConfig{OAuth: config.OAuthConfig{Enabled: true}},
			},
			want: true,
		},
		{
			name: "no_warn_when_public_url_set",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth: config.AuthConfig{OAuth: config.OAuthConfig{
					Enabled:   true,
					PublicURL: "https://gw.acme.com/mcp",
				}},
			},
			want: false,
		},
		{
			name: "no_warn_when_oauth_disabled",
			cfg: config.Config{
				Listen: "0.0.0.0:7332",
				Auth:   config.AuthConfig{OAuth: config.OAuthConfig{Enabled: false}},
			},
			want: false,
		},
		{
			name: "no_warn_on_loopback",
			cfg: config.Config{
				Listen: "127.0.0.1:7332",
				Auth:   config.AuthConfig{OAuth: config.OAuthConfig{Enabled: true}},
			},
			want: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shouldWarnPublicURL(&tc.cfg)
			if got != tc.want {
				t.Errorf("shouldWarnPublicURL=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestMetadataPath(t *testing.T) {
	defaultCfg := &config.Config{}
	if got := metadataPath(defaultCfg); got != config.DefaultMetadataPath {
		t.Errorf("default path=%q", got)
	}
	customCfg := &config.Config{Auth: config.AuthConfig{OAuth: config.OAuthConfig{MetadataPath: "/custom/path"}}}
	if got := metadataPath(customCfg); got != "/custom/path" {
		t.Errorf("custom path=%q", got)
	}
}

// TestMetadataPathValidatorMatchesServeMux pins the contract between the shared
// config validator (config.ValidateMetadataPath, also called by runServer) and
// the literal path registration runServer performs: every accepted path
// registers without panicking alongside the gateway's own routes, and ServeMux
// wildcard syntax, percent-encoding, and reserved routes are rejected instead
// of being registered as a route the operator did not intend.
func TestMetadataPathValidatorMatchesServeMux(t *testing.T) {
	accepted := []string{
		config.DefaultMetadataPath,
		"/oauth/metadata",
		"/a/b/c.json",
	}
	for _, p := range accepted {
		if err := config.ValidateMetadataPath(p); err != nil {
			t.Fatalf("ValidateMetadataPath(%q) = %v, want nil", p, err)
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("accepted metadata path %q panics mux registration: %v", p, r)
				}
			}()
			mux := http.NewServeMux()
			mux.Handle("POST /mcp", http.NotFoundHandler())
			mux.HandleFunc("GET "+p, func(http.ResponseWriter, *http.Request) {})
			mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
			mux.HandleFunc("GET /readyz", func(http.ResponseWriter, *http.Request) {})
		}()
	}
	for _, p := range []string{
		"/oauth/{id}",
		"/oauth/{path...}",
		"/oauth/{$}",
		"/oauth%2Fmetadata",
		"/mcp",
		"/healthz",
		"/readyz",
	} {
		if err := config.ValidateMetadataPath(p); err == nil {
			t.Errorf("ValidateMetadataPath(%q) = nil; the server would register it as a mux pattern or shadow a built-in route", p)
		}
	}
}
