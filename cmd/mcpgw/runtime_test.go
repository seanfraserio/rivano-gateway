package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/mcp"
	"github.com/seanfraserio/rivano-gateway/internal/ratelimit"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
)

func TestReloadRetainsPopulatedToolIndex(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{{Name: "calendar"}})
	cfg := &config.Config{ToolSearch: config.ToolSearchConfig{Enabled: true, Mode: "synthesize", RefreshInterval: time.Hour}}
	next, cleanup, err := stageProxyRuntimeWithToolIndex(t.Context(), t.Context(), cfg, nil, idx)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if next.ToolIndex != idx || next.ToolIndex.Len() != 1 {
		t.Fatal("reload replaced the populated startup index")
	}
}

func waitRuntimeSignal(t *testing.T, ctx context.Context, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-ctx.Done():
		t.Fatal("runtime worker did not signal:", ctx.Err())
	}
}

func TestStageProxyRuntimeCleanupStopsRefresher(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reached, stopped := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(reached)
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
		close(stopped)
	}))
	t.Cleanup(up.Close)
	cfg := &config.Config{ToolSearch: config.ToolSearchConfig{Enabled: true, Mode: "synthesize", RefreshInterval: time.Hour}, Upstreams: []config.Upstream{{Name: "up", URL: up.URL}}}
	stageCtx, stageCancel := context.WithCancel(ctx)
	defer stageCancel()
	next, cleanup, err := stageProxyRuntime(stageCtx, ctx, cfg, ratelimit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if next.Engine == nil || next.Guardrails == nil || next.ToolIndex == nil {
		t.Fatal("staging returned incomplete runtime")
	}
	waitRuntimeSignal(t, ctx, reached)
	stageCancel() // a completed stage must not own the live worker's lifetime
	select {
	case <-stopped:
		t.Fatal("staging context killed published-generation worker")
	default:
	}
	cleanup()
	waitRuntimeSignal(t, ctx, stopped)
}

func TestStageProxyRuntimeCancellationRollsBackJWKSFetch(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reached, stopped := make(chan struct{}), make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(reached)
		select {
		case <-r.Context().Done():
		case <-ctx.Done():
		}
		close(stopped)
	}))
	t.Cleanup(up.Close)
	cfg := &config.Config{Auth: config.AuthConfig{OAuth: config.OAuthConfig{Enabled: true, Issuer: "https://idp.test", Audience: "mcpgw", JWKSURL: up.URL}}}
	stageCtx, stageCancel := context.WithCancel(ctx)
	defer stageCancel()
	done := make(chan error, 1)
	go func() {
		_, cleanup, err := stageProxyRuntime(stageCtx, ctx, cfg, ratelimit.NewStore())
		if cleanup != nil {
			cleanup()
		}
		done <- err
	}()
	waitRuntimeSignal(t, ctx, reached)
	stageCancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled stage unexpectedly succeeded")
		}
	case <-ctx.Done():
		t.Fatal("staging did not roll back:", ctx.Err())
	}
	waitRuntimeSignal(t, ctx, stopped)
}

func TestRateLimitStoreIsolation(t *testing.T) {
	policyMem, inputMem, closer, err := buildRateLimitStores(config.RateLimitStoreConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if closer != nil {
		t.Fatal("in-memory stores should not return a closer")
	}
	if policyMem == inputMem {
		t.Fatal("in-memory policy store and input store must be distinct instances")
	}

	policyRedis, inputRedis, redisCloser, err := buildRateLimitStores(config.RateLimitStoreConfig{
		Type: "redis",
		URL:  "redis://127.0.0.1:6379/0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer redisCloser.Close() //nolint:errcheck
	if policyRedis != inputRedis {
		t.Fatal("redis policy store and input store must share one distributed RedisStore")
	}

	// Behavioral check: exhausting InputLimiter on the exact key format used by
	// policy rate_limit rules ("<rule>\x00<principal>") must not consume tokens
	// in policy.Engine's MemoryStore.
	cfg := &config.Config{
		InputRateLimit: config.InputRateLimitConfig{
			Enabled:           true,
			RequestsPerSecond: 0.001,
			Burst:             1,
		},
		Policy: config.PolicyConfig{
			DefaultAction: "deny",
			Rules: []config.Rule{{
				ID:              "r1",
				Action:          "rate_limit",
				When:            config.Match{ToolName: "fs_read"},
				TokensPerSecond: 0.001,
				Burst:           1,
			}},
		},
	}
	rt, cleanup, err := stageProxyRuntime(t.Context(), t.Context(), cfg, ratelimit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()

	if !rt.InputLimiter.Allow("r1\x00alice") {
		t.Fatal("first inputLimiter Allow unexpectedly failed")
	}
	if rt.InputLimiter.Allow("r1\x00alice") {
		t.Fatal("second inputLimiter Allow should be rate-limited")
	}
	dec := rt.Engine.Evaluate("alice", &mcp.Envelope{
		Method:  "tools/call",
		RawBody: []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read"}}`),
		Params:  []byte(`{"name":"fs_read"}`),
	}, "client_to_server", nil)
	if dec.Action != "allow" || dec.RuleID != "r1" {
		t.Fatalf("policy rate_limit bucket was polluted by InputLimiter: %+v", dec)
	}
}

func TestBuildRateLimitStores_AppliesCAFileWithoutTLSEnabled(t *testing.T) {
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badCA, []byte("not-a-cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, _, err := buildRateLimitStores(config.RateLimitStoreConfig{
		Type: "redis",
		URL:  "rediss://127.0.0.1:6379/0",
		TLS: config.RateLimitStoreTLS{
			Enabled: false,
			CAFile:  badCA,
		},
	})
	if err == nil || !strings.Contains(err.Error(), "rate_limit_store.tls.ca_file") {
		t.Fatalf("err=%v, want ca_file error even when tls.enabled is false", err)
	}
}
