package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/proxy"
	"github.com/seanfraserio/rivano-gateway/internal/ratelimit"
	"go.opentelemetry.io/otel/trace/noop"
)

// wiringKey is a 32-byte fixture key; low-entropy on purpose so secret
// scanners do not mistake it for a credential.
var wiringKey = strings.Repeat("k", 32)

func TestStageProxyRuntimeCarriesSessionBindingKey(t *testing.T) {
	cfg := &config.Config{SessionBindingKey: wiringKey}
	next, cleanup, err := stageProxyRuntime(t.Context(), t.Context(), cfg, ratelimit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if string(next.SessionBindingKey) != wiringKey {
		t.Errorf("staged runtime key=%q, want the configured key", next.SessionBindingKey)
	}
	// Unset stays empty: the handler supplies its process-lifetime key.
	next2, cleanup2, err := stageProxyRuntime(t.Context(), t.Context(), &config.Config{}, ratelimit.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup2()
	if len(next2.SessionBindingKey) != 0 {
		t.Errorf("unset config produced key %q", next2.SessionBindingKey)
	}
}

// A reload that swaps in a staged runtime with a different key must invalidate
// sessions minted under the old one; the same key must keep them.
func TestReloadSwapRuntimeSessionKey(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Mcp-Session-Id") == "" {
			w.Header().Set("Mcp-Session-Id", "up-sid")
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	}))
	t.Cleanup(up.Close)
	eng, _ := policy.NewEngine(nil)
	logger, err := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer logger.Close()
	h := proxy.NewHandler(proxy.Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("t"),
		Upstreams: map[string]string{"u": up.URL}, DefaultUpstream: "u",
		SessionBindingKey: []byte(wiringKey),
	})
	defer h.Close()
	do := func(session string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	token := do("").Header().Get("Mcp-Session-Id")
	if !strings.HasPrefix(token, "v1.") {
		t.Fatalf("token=%q", token)
	}
	swap := func(key string) {
		next, cleanup, err := stageProxyRuntime(t.Context(), t.Context(), &config.Config{SessionBindingKey: key}, ratelimit.NewStore())
		if err != nil {
			t.Fatal(err)
		}
		h.SwapRuntime(next, cleanup)
	}
	swap(wiringKey)
	if rec := do(token); rec.Code != 200 {
		t.Errorf("same key after reload: status=%d", rec.Code)
	}
	swap("fedcba9876543210fedcba9876543210")
	if rec := do(token); rec.Code != 404 {
		t.Errorf("changed key after reload: status=%d, want 404", rec.Code)
	}
}

func TestMaskSecretsMasksSessionBindingKey(t *testing.T) {
	c := &config.Config{SessionBindingKey: wiringKey}
	maskSecrets(c)
	if c.SessionBindingKey == wiringKey || c.SessionBindingKey == "" {
		t.Errorf("session_binding_key not masked: %q", c.SessionBindingKey)
	}
	empty := &config.Config{}
	maskSecrets(empty)
	if empty.SessionBindingKey != "" {
		t.Errorf("unset key should stay unset, got %q", empty.SessionBindingKey)
	}
}
