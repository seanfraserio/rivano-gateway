package main

import (
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestRestartOnlyChanges(t *testing.T) {
	base := func() *config.Config {
		return &config.Config{
			Listen: ":7332",

			Upstreams: []config.Upstream{{Name: "fs", URL: "http://fs:9000"}},
			Audit:     config.AuditConfig{Path: "/var/log/a.jsonl", MaxSizeMB: 100},
		}
	}

	if got := restartOnlyChanges(base(), base()); len(got) != 0 {
		t.Fatalf("identical configs: got %v, want none", got)
	}

	cases := []struct {
		name   string
		field  string
		mutate func(c *config.Config)
	}{
		{"listen", "listen", func(c *config.Config) { c.Listen = ":9999" }},
		{"upstreams", "upstreams", func(c *config.Config) {
			c.Upstreams = append(c.Upstreams, config.Upstream{Name: "git", URL: "http://git:9000"})
		}},
		{"audit path", "audit.path", func(c *config.Config) { c.Audit.Path = "/other.jsonl" }},
		{"sse cap", "max_sse_frame_bytes", func(c *config.Config) { c.MaxSSEFrameBytes = 4 << 20 }},
		{"auth header", "auth.header", func(c *config.Config) { c.Auth.Header = "X-Key" }},
		{"trusted proxies", "trusted_proxies", func(c *config.Config) { c.TrustedProxies = []string{"10.0.0.0/8"} }},
		{"rate-limit store", "rate_limit_store", func(c *config.Config) { c.RateLimitStore.Type = "redis" }},
		{"shutdown", "shutdown", func(c *config.Config) { c.Shutdown.Grace = 45 * time.Second }},
		{"allowed protocol versions", "allowed_protocol_versions", func(c *config.Config) {
			c.AllowedProtocolVersions = []string{"2026-07-28"}
		}},
		{"task affinity", "task_affinity", func(c *config.Config) {
			c.TaskAffinity.MaxEntries = 1024
		}},
		{"subscriptions", "subscriptions", func(c *config.Config) {
			c.Subscriptions.MaxFrames = 2048
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old, nw := base(), base()
			tc.mutate(nw)
			got := restartOnlyChanges(old, nw)
			if !containsStr(got, tc.field) {
				t.Fatalf("%s change not detected; got %v", tc.field, got)
			}
		})
	}

	// Hot-swappable fields (policy, auth keys, sinks) must NOT be flagged.
	old, nw := base(), base()
	nw.Policy.DefaultAction = "deny"
	nw.Auth.Keys = []config.AuthKey{{ID: "k1", Hash: "h"}}
	if got := restartOnlyChanges(old, nw); len(got) != 0 {
		t.Fatalf("hot-swappable changes wrongly flagged as restart-only: %v", got)
	}
}

func TestRestartOnlyChangesTracksLiveStateAcrossRepeatedReloads(t *testing.T) {
	base := func() *config.Config {
		return &config.Config{
			Listen: ":7332",

			Upstreams:       []config.Upstream{{Name: "fs", URL: "http://fs:9000"}},
			Routes:          []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
			DefaultUpstream: "fs",
			Audit:           config.AuditConfig{Path: "/var/log/a.jsonl", MaxSizeMB: 100},
		}
	}

	live := base()
	loadedWithRouteChange := base()
	loadedWithRouteChange.Routes = []config.Route{{Match: config.Match{ToolPrefix: "git_"}, Upstream: "fs"}}
	live, pending := appliedConfigAfterReload(live, loadedWithRouteChange)
	if !containsStr(pending, "routes") {
		t.Fatalf("first reload pending=%v, want routes", pending)
	}

	loadedReverted := base()
	loadedReverted.Policy.DefaultAction = "deny" // hot-swappable change on the revert reload
	live, pending = appliedConfigAfterReload(live, loadedReverted)
	if len(pending) != 0 {
		t.Fatalf("reverted restart-only field should clear pending list; got %v", pending)
	}
	if live.Policy.DefaultAction != "deny" {
		t.Fatalf("hot-swappable policy field was not reflected in live view")
	}
}

func TestAppliedConfigAfterReloadPreservesRestartOnlyRateLimitAndShutdown(t *testing.T) {
	live := &config.Config{
		RateLimitStore: config.RateLimitStoreConfig{Type: "in_memory"},
		Shutdown:       config.ShutdownConfig{Grace: 30 * time.Second},
	}
	loaded := &config.Config{
		RateLimitStore: config.RateLimitStoreConfig{Type: "redis", URL: "redis://redis:6379"},
		Shutdown:       config.ShutdownConfig{Grace: 60 * time.Second},
	}

	applied, pending := appliedConfigAfterReload(live, loaded)
	if !containsStr(pending, "rate_limit_store") || !containsStr(pending, "shutdown") {
		t.Fatalf("pending=%v, want rate_limit_store and shutdown", pending)
	}
	if applied.RateLimitStore.Type != "in_memory" {
		t.Fatalf("rate-limit store was incorrectly applied on reload: %+v", applied.RateLimitStore)
	}
	if applied.Shutdown.Grace != 30*time.Second {
		t.Fatalf("shutdown was incorrectly applied on reload: %+v", applied.Shutdown)
	}
}

func TestAppliedConfigAfterReloadPreservesProtocolTaskAndSubscriptionLimits(t *testing.T) {
	live := &config.Config{
		AllowedProtocolVersions: []string{"2025-11-25"},
		TaskAffinity:            config.TaskAffinityConfig{MaxEntries: 128, TTL: time.Hour},
		Subscriptions:           config.SubscriptionsConfig{MaxFrames: 1000, IdleTimeout: time.Minute},
	}
	loaded := &config.Config{
		AllowedProtocolVersions: []string{"2026-07-28"},
		TaskAffinity:            config.TaskAffinityConfig{MaxEntries: 256, TTL: 2 * time.Hour},
		Subscriptions:           config.SubscriptionsConfig{MaxFrames: 2000, IdleTimeout: 2 * time.Minute},
	}

	applied, pending := appliedConfigAfterReload(live, loaded)
	for _, field := range []string{"allowed_protocol_versions", "task_affinity", "subscriptions"} {
		if !containsStr(pending, field) {
			t.Fatalf("pending=%v, want %s", pending, field)
		}
	}
	if len(applied.AllowedProtocolVersions) != 1 || applied.AllowedProtocolVersions[0] != "2025-11-25" {
		t.Fatalf("allowed protocol versions incorrectly applied: %v", applied.AllowedProtocolVersions)
	}
	if applied.TaskAffinity != live.TaskAffinity {
		t.Fatalf("task affinity incorrectly applied: %+v", applied.TaskAffinity)
	}
	if applied.Subscriptions != live.Subscriptions {
		t.Fatalf("subscriptions incorrectly applied: %+v", applied.Subscriptions)
	}
}

func TestAppliedConfigAfterReloadPreservesOAuthDiscoveryFields(t *testing.T) {
	// RFC 9728 metadata and Handler.metadataURL are fixed at startup from
	// enabled/issuer/required_scopes. A SIGHUP that applied those to the
	// verifier would advertise a different discovery document than the
	// process actually serves.
	cases := []struct {
		name  string
		field string
		live  config.OAuthConfig
		next  config.OAuthConfig
		kept  func(*testing.T, config.OAuthConfig)
	}{
		{
			name:  "enabled",
			field: "auth.oauth.enabled",
			live:  config.OAuthConfig{Enabled: true, Issuer: "https://idp.example.com", RequiredScopes: []string{"mcp:read"}},
			next:  config.OAuthConfig{Enabled: false, Issuer: "https://idp.example.com", RequiredScopes: []string{"mcp:read"}},
			kept: func(t *testing.T, got config.OAuthConfig) {
				t.Helper()
				if !got.Enabled {
					t.Fatalf("oauth enabled was applied on reload; discovery would stop matching the live metadata route")
				}
			},
		},
		{
			name:  "issuer",
			field: "auth.oauth.issuer",
			live:  config.OAuthConfig{Enabled: true, Issuer: "https://idp.example.com", RequiredScopes: []string{"mcp:read"}},
			next:  config.OAuthConfig{Enabled: true, Issuer: "https://other.example.com", RequiredScopes: []string{"mcp:read"}},
			kept: func(t *testing.T, got config.OAuthConfig) {
				t.Helper()
				if got.Issuer != "https://idp.example.com" {
					t.Fatalf("oauth issuer was applied on reload: %q", got.Issuer)
				}
			},
		},
		{
			name:  "required_scopes",
			field: "auth.oauth.required_scopes",
			live:  config.OAuthConfig{Enabled: true, Issuer: "https://idp.example.com", RequiredScopes: []string{"mcp:read"}},
			next:  config.OAuthConfig{Enabled: true, Issuer: "https://idp.example.com", RequiredScopes: []string{"mcp:write"}},
			kept: func(t *testing.T, got config.OAuthConfig) {
				t.Helper()
				if len(got.RequiredScopes) != 1 || got.RequiredScopes[0] != "mcp:read" {
					t.Fatalf("oauth required_scopes were applied on reload: %v", got.RequiredScopes)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			live := &config.Config{Auth: config.AuthConfig{OAuth: tc.live}}
			loaded := &config.Config{Auth: config.AuthConfig{OAuth: tc.next}}
			// Other verifier settings stay hot-reloadable even when a
			// discovery field is frozen.
			loaded.Auth.OAuth.Audience = "reloaded-aud"
			loaded.Auth.OAuth.JWKSURL = "https://idp.example.com/jwks"
			loaded.Auth.OAuth.Leeway = time.Minute

			applied, pending := appliedConfigAfterReload(live, loaded)
			if !containsStr(pending, tc.field) {
				t.Fatalf("pending=%v, want %s reported restart-pending", pending, tc.field)
			}
			tc.kept(t, applied.Auth.OAuth)
			if applied.Auth.OAuth.Audience != "reloaded-aud" || applied.Auth.OAuth.JWKSURL != "https://idp.example.com/jwks" || applied.Auth.OAuth.Leeway != time.Minute {
				t.Fatalf("hot-reloadable oauth verifier settings were not applied: %+v", applied.Auth.OAuth)
			}
		})
	}
}

// A SIGHUP must never silently switch the authentication mode. A config that
// disables auth (or a copy/paste that omits the auth section) keeps the live
// enabled state, and if the same reload drops the key set the live keys are
// retained so the pinned-enabled gateway remains usable rather than locking
// every client out.
func TestAppliedConfigAfterReloadPreservesAuthEnabledMode(t *testing.T) {
	live := &config.Config{Auth: config.AuthConfig{
		Enabled: true,
		Keys:    []config.AuthKey{{ID: "live", Hash: "$argon2id$live"}},
	}}
	loaded := &config.Config{Auth: config.AuthConfig{Enabled: false}}

	applied, pending := appliedConfigAfterReload(live, loaded)
	if !containsStr(pending, "auth.enabled") {
		t.Fatalf("pending=%v, want auth.enabled", pending)
	}
	if !applied.Auth.Enabled {
		t.Fatal("reload disabled authentication; security mode must be pinned until restart")
	}
	if len(applied.Auth.Keys) != 1 || applied.Auth.Keys[0].ID != "live" {
		t.Fatalf("live keys were dropped alongside the pinned auth mode: %+v", applied.Auth.Keys)
	}

	// Enabling auth on the fly is also a mode change: it is deferred so the
	// startup auth-disabled warning (and 200-readiness contract) stays truthful.
	live = &config.Config{Auth: config.AuthConfig{Enabled: false}}
	loaded = &config.Config{Auth: config.AuthConfig{
		Enabled: true,
		Keys:    []config.AuthKey{{ID: "new", Hash: "$argon2id$new"}},
	}}
	applied, pending = appliedConfigAfterReload(live, loaded)
	if !containsStr(pending, "auth.enabled") {
		t.Fatalf("pending=%v, want auth.enabled", pending)
	}
	if applied.Auth.Enabled {
		t.Fatal("reload enabled authentication; mode changes require restart")
	}

	// Key rotation with the mode unchanged stays hot-swappable.
	live = &config.Config{Auth: config.AuthConfig{
		Enabled: true,
		Keys:    []config.AuthKey{{ID: "old", Hash: "$argon2id$old"}},
	}}
	loaded = &config.Config{Auth: config.AuthConfig{
		Enabled: true,
		Keys:    []config.AuthKey{{ID: "new", Hash: "$argon2id$new"}},
	}}
	applied, pending = appliedConfigAfterReload(live, loaded)
	if len(pending) != 0 {
		t.Fatalf("key rotation flagged restart-only: %v", pending)
	}
	if len(applied.Auth.Keys) != 1 || applied.Auth.Keys[0].ID != "new" {
		t.Fatalf("rotated keys not applied: %+v", applied.Auth.Keys)
	}
}

// Dropping tls.client_ca while keeping cert/key would leave TLS enabled but
// stop requiring client certificates — a silent mTLS downgrade. The live
// client_ca is pinned; changing the CA file path while mTLS stays enabled is
// still a hot reload (the new file contents are read).
func TestAppliedConfigAfterReloadPreservesMTLSMode(t *testing.T) {
	live := &config.Config{TLS: config.TLSConfig{
		CertFile: "server.pem", KeyFile: "server.key", ClientCA: "old-ca.pem",
	}}
	loaded := &config.Config{TLS: config.TLSConfig{
		CertFile: "server.pem", KeyFile: "server.key",
	}}

	applied, pending := appliedConfigAfterReload(live, loaded)
	if !containsStr(pending, "tls.client_ca") {
		t.Fatalf("pending=%v, want tls.client_ca", pending)
	}
	if applied.TLS.ClientCA != "old-ca.pem" {
		t.Fatalf("client_ca was removed on reload (mTLS downgrade): %+v", applied.TLS)
	}

	rotated := &config.Config{TLS: config.TLSConfig{
		CertFile: "server.pem", KeyFile: "server.key", ClientCA: "new-ca.pem",
	}}
	applied, pending = appliedConfigAfterReload(live, rotated)
	if len(pending) != 0 {
		t.Fatalf("CA rotation flagged restart-only: %v", pending)
	}
	if applied.TLS.ClientCA != "new-ca.pem" {
		t.Fatalf("rotated client_ca not applied: %+v", applied.TLS)
	}

	// Turning mTLS on where it was off is deferred too, matching the auth
	// mode rule: the listener's pre-start config decides whether it is required.
	applied, pending = appliedConfigAfterReload(loaded, live)
	if !containsStr(pending, "tls.client_ca") {
		t.Fatalf("pending=%v, want tls.client_ca when enabling mTLS", pending)
	}
	if applied.TLS.ClientCA != "" {
		t.Fatalf("mTLS was enabled on reload: %+v", applied.TLS)
	}
}

// When live gateway runs with API-key auth and OAuth disabled, a SIGHUP reload
// that attempts to switch to OAuth (enabling auth.oauth.enabled and dropping
// auth.keys) freezes auth.oauth.enabled=false and must retain live auth.keys
// so clients are not locked out until restart.
func TestAppliedConfigAfterReloadPreservesKeysWhenOAuthEnableDeferred(t *testing.T) {
	live := &config.Config{Auth: config.AuthConfig{
		Enabled: true,
		Keys:    []config.AuthKey{{ID: "live-api-key", Hash: "$argon2id$live"}},
		OAuth:   config.OAuthConfig{Enabled: false},
	}}
	loaded := &config.Config{Auth: config.AuthConfig{
		Enabled: true,
		Keys:    nil,
		OAuth: config.OAuthConfig{
			Enabled:  true,
			Issuer:   "https://idp.example.com",
			Audience: "mcpgw",
			JWKSURL:  "https://idp.example.com/jwks",
		},
	}}

	applied, pending := appliedConfigAfterReload(live, loaded)
	if !containsStr(pending, "auth.oauth.enabled") {
		t.Fatalf("pending=%v, want auth.oauth.enabled", pending)
	}
	if applied.Auth.OAuth.Enabled {
		t.Fatal("oauth.enabled must stay false until restart")
	}
	if len(applied.Auth.Keys) != 1 || applied.Auth.Keys[0].ID != "live-api-key" {
		t.Fatalf("live API keys were dropped while OAuth enable was deferred: %+v", applied.Auth.Keys)
	}
}
