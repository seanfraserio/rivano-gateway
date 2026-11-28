package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
	"go.opentelemetry.io/otel/trace/noop"
)

const statelessMeta = `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}`

func statelessRPC(t *testing.T, method, params string) *http.Request {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{` + params + `}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	return req
}

type cacheableResult struct {
	Result struct {
		ResultType string `json:"resultType"`
		TTLMs      int64  `json:"ttlMs"`
		CacheScope string `json:"cacheScope"`
	} `json:"result"`
}

// Stateless-dialect callers must receive the required 2026-07-28 result
// envelope fields on synthesized tools/list: resultType (SEP-2322) plus
// ttlMs/cacheScope (SEP-2549, CacheableResult is REQUIRED on list results).
func TestProxy_ToolSearch_StatelessListCarriesCacheableResult(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{{Name: "fs_read", Upstream: "fs"}})
	h := buildToolSearchHandler(t, idx, "synthesize", 20)

	rr := serve(h, statelessRPC(t, "tools/list", statelessMeta))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp cacheableResult
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Result.ResultType != "complete" {
		t.Errorf("resultType=%q, want complete", resp.Result.ResultType)
	}
	if resp.Result.TTLMs <= 0 {
		t.Errorf("ttlMs=%d, want > 0", resp.Result.TTLMs)
	}
	if resp.Result.CacheScope != "private" {
		t.Errorf("cacheScope=%q, want private (synthesized lists are policy/principal-shaped)", resp.Result.CacheScope)
	}
}

// Legacy callers must get byte-identical behavior to v0.6.0 — no new fields
// that could confuse strict old clients.
func TestProxy_ToolSearch_LegacyListUnchanged(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{{Name: "fs_read", Upstream: "fs"}})
	h := buildToolSearchHandler(t, idx, "synthesize", 20)

	rr := serve(h, toolsListRPC(t))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	for _, field := range []string{"resultType", "ttlMs", "cacheScope"} {
		if strings.Contains(rr.Body.String(), field) {
			t.Errorf("legacy response must not contain %q: %s", field, rr.Body.String())
		}
	}
}

func TestProxy_ToolSearch_StatelessSearchCarriesResultType(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{{Name: "fs_read", Description: "read files", Upstream: "fs"}})
	h := buildToolSearchHandler(t, idx, "synthesize", 20)

	rr := serve(h, statelessRPC(t, "tools/call",
		`"name":"mcp_search","arguments":{"query":"read"},`+statelessMeta))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var resp cacheableResult
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Result.ResultType != "complete" {
		t.Errorf("resultType=%q, want complete", resp.Result.ResultType)
	}
}

// L1 (security review): synthesized discovery responses previously bypassed
// policy entirely. An explicit deny rule on tools/list or on the mcp_search
// tool must now block synthesis.
func TestProxy_ToolSearch_PolicyDeniesSynthesizedResponses(t *testing.T) {
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{{Name: "fs_read", Upstream: "fs"}})

	eng, err := policy.NewEngineWithPolicy(config.PolicyConfig{
		Rules: []config.Rule{
			{ID: "no-list", Action: "deny", When: config.Match{Method: "tools/list"}},
			{ID: "no-search", Action: "deny", When: config.Match{ToolName: "mcp_search"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	t.Cleanup(func() { logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{}, Routes: []config.Route{},
		ToolIndex: idx, ToolSearchMode: "synthesize", ToolSearchMax: 20,
	})

	rr := serve(h, toolsListRPC(t))
	if rr.Code != 403 || !strings.Contains(rr.Body.String(), "policy_denied") {
		t.Fatalf("tools/list: status=%d body=%s, want 403 policy_denied", rr.Code, rr.Body.String())
	}

	rr = serve(h, statelessRPC(t, "tools/call", `"name":"mcp_search","arguments":{"query":"x"}`))
	if rr.Code != 403 || !strings.Contains(rr.Body.String(), "policy_denied") {
		t.Fatalf("mcp_search: status=%d body=%s, want 403 policy_denied", rr.Code, rr.Body.String())
	}
}
