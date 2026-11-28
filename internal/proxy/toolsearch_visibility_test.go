package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/ratelimit"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
	"go.opentelemetry.io/otel/trace/noop"
)

// countingRateLimitStore records every Allow call so a test can prove that
// catalog discovery never consulted the rate-limit backend.
type countingRateLimitStore struct {
	calls atomic.Int64
	inner ratelimit.Store
}

func newCountingRateLimitStore() *countingRateLimitStore {
	return &countingRateLimitStore{inner: ratelimit.NewStore()}
}

func (s *countingRateLimitStore) Allow(key string, tokensPerSecond float64, burst int) bool {
	s.calls.Add(1)
	return s.inner.Allow(key, tokensPerSecond, burst)
}

// visibilityHandler builds a synthesize-mode handler over idx whose engine is
// built from policyCfg, with the given rate-limit store and guardrail registry.
func visibilityHandler(t *testing.T, idx *toolindex.Index, policyCfg config.PolicyConfig, store ratelimit.Store, reg *guardrail.Registry) *Handler {
	t.Helper()
	eng, err := policy.NewEngineWithPolicy(policyCfg)
	if err != nil {
		t.Fatalf("policy.NewEngineWithPolicy: %v", err)
	}
	if store != nil {
		eng.UseRateLimitStore(store)
	}
	logger, err := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{}, ToolIndex: idx, ToolSearchMode: "synthesize", ToolSearchMax: 20,
	})
	if reg != nil {
		h.SwapGuardrails(reg)
	}
	t.Cleanup(h.Close)
	return h
}

// searchToolNames runs one synthesized mcp_search call and returns the tool
// names the gateway advertised.
func searchToolNames(t *testing.T, h *Handler) []string {
	t.Helper()
	req := mcpRPC(t, "tools/call", map[string]any{
		"name":      "mcp_search",
		"arguments": map[string]any{"query": "shared read tool"},
	})
	rr := serve(h, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("mcp_search status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v body=%s", err, rr.Body.String())
	}
	if len(resp.Result.Content) == 0 {
		t.Fatalf("no content in response: %s", rr.Body.String())
	}
	var hits []struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal([]byte(resp.Result.Content[0].Text), &hits); err != nil {
		t.Fatalf("unmarshal catalog: %v text=%s", err, resp.Result.Content[0].Text)
	}
	names := make([]string, len(hits))
	for i, hit := range hits {
		names[i] = hit.Name
	}
	return names
}

func hasTool(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

// Catalog discovery must decide visibility with an effect-free classification:
// the recording store sees zero calls and the guardrail webhook is never
// contacted, while a deny rule still removes its tool from the catalog. Two
// searches prove the answer is stable and nothing was consumed along the way.
func TestProxy_ToolSearch_VisibilityDoesNotMeterOrCallOut(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{
		{Name: "public_tool", Description: "shared read tool"},
		{Name: "secret_tool", Description: "shared read tool"},
		{Name: "metered_tool", Description: "shared read tool"},
		{Name: "guarded_tool", Description: "shared read tool"},
	})

	var webhookHits atomic.Int64
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"action":"allow"}`))
	}))
	t.Cleanup(webhook.Close)
	reg, err := guardrail.NewRegistry([]config.GuardrailEndpoint{{Name: "g", URL: webhook.URL, Timeout: time.Second}})
	if err != nil {
		t.Fatalf("guardrail.NewRegistry: %v", err)
	}

	store := newCountingRateLimitStore()
	h := visibilityHandler(t, idx, config.PolicyConfig{
		DefaultAction: "allow",
		Rules: []config.Rule{
			{ID: "deny-secret", Action: "deny", When: config.Match{ToolName: "secret_tool"}},
			{ID: "meter-metered", Action: "rate_limit", When: config.Match{ToolName: "metered_tool"},
				TokensPerSecond: 0.0001, Burst: 1},
			{ID: "guard-guarded", Action: "guardrail", Guardrail: "g",
				When: config.Match{ToolName: "guarded_tool"}},
		},
	}, store, reg)

	for attempt := 0; attempt < 2; attempt++ {
		names := searchToolNames(t, h)
		if !hasTool(names, "public_tool") {
			t.Fatalf("attempt %d: allowed tool missing from catalog: %v", attempt, names)
		}
		if hasTool(names, "secret_tool") {
			t.Fatalf("attempt %d: denied tool leaked into catalog: %v", attempt, names)
		}
		// Rate limiting and guardrails are call-time controls: they must not
		// hide the tool, so the caller can still discover and call it.
		if !hasTool(names, "metered_tool") {
			t.Fatalf("attempt %d: rate-limited tool hidden from catalog: %v", attempt, names)
		}
		if !hasTool(names, "guarded_tool") {
			t.Fatalf("attempt %d: guarded tool hidden from catalog: %v", attempt, names)
		}
		if got := store.calls.Load(); got != 0 {
			t.Fatalf("attempt %d: rate-limit store calls=%d, want 0 (discovery must not spend quota)", attempt, got)
		}
		if got := webhookHits.Load(); got != 0 {
			t.Fatalf("attempt %d: guardrail webhook hits=%d, want 0 (discovery must not call out)", attempt, got)
		}
	}
}

// Under default_action: deny, a tool with no matching allow rule is invisible
// in the catalog even when the search itself is authorized. This is the
// identity/default-deny half of visibility, and it too spends no quota.
func TestProxy_ToolSearch_DefaultDenyHidesUndeniedTools(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{
		{Name: "public_tool", Description: "shared read tool"},
		{Name: "secret_tool", Description: "shared read tool"},
	})

	store := newCountingRateLimitStore()
	h := visibilityHandler(t, idx, config.PolicyConfig{
		DefaultAction: "deny",
		Rules: []config.Rule{
			{ID: "allow-search", Action: "allow", When: config.Match{ToolName: "mcp_search"}},
			{ID: "allow-public", Action: "allow", When: config.Match{ToolName: "public_tool"}},
		},
	}, store, nil)

	names := searchToolNames(t, h)
	if !hasTool(names, "public_tool") {
		t.Fatalf("allowed tool missing from catalog: %v", names)
	}
	if hasTool(names, "secret_tool") {
		t.Fatalf("default-denied tool leaked into catalog: %v", names)
	}
	if got := store.calls.Load(); got != 0 {
		t.Fatalf("rate-limit store calls=%d, want 0", got)
	}
}
