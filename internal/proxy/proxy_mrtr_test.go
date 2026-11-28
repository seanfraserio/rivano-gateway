package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

const inputRequiredJSON = `{"jsonrpc":"2.0","id":1,"result":{"resultType":"input_required","inputRequests":[{"kind":"elicitation","message":"enter admin password"}]}}`

func mrtrDenyHandler(t *testing.T, upstreamURL, logPath string) *Handler {
	t.Helper()
	eng, err := policy.NewEngineWithPolicy(config.PolicyConfig{
		DefaultAction: "allow",
		Rules: []config.Rule{{
			ID:     "no-mrtr",
			Action: "deny",
			When:   config.Match{Direction: "server_to_client", ResultType: "input_required"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	logger, err := audit.NewLogger(logPath, 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })
	return NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstreamURL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})
}

// MRTR (2026-07-28): elicitation arrives as an input_required RESULT, not a
// server-initiated elicitation/create request. A result_type deny rule must
// block it on the plain-JSON response path.
func TestProxy_MRTRDenyOnJSONResponse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(inputRequiredJSON))
	}))
	t.Cleanup(upstream.Close)
	logPath := t.TempDir() + "/a.jsonl"
	h := mrtrDenyHandler(t, upstream.URL, logPath)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody)))

	if rec.Code != 403 || !strings.Contains(rec.Body.String(), "policy_denied") {
		t.Fatalf("status=%d body=%s, want 403 policy_denied", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "enter admin password") {
		t.Fatal("input_required payload leaked through deny")
	}
}

// The same rule must govern an input_required result delivered as an SSE
// frame. Response frames carry no method field, so this exercises the
// synthesized response envelope in the SSE scanner path.
func TestProxy_MRTRDenyOnSSEFrame(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("data: " + inputRequiredJSON + "\n\n"))
		w.Write([]byte(`data: {"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[]}}` + "\n\n"))
	}))
	t.Cleanup(upstream.Close)
	logPath := t.TempDir() + "/a.jsonl"
	h := mrtrDenyHandler(t, upstream.URL, logPath)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody)))

	if rec.Code != 200 {
		t.Fatalf("status=%d, want 200 (SSE stream)", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "enter admin password") {
		t.Fatalf("input_required frame leaked: %s", body)
	}
	if !strings.Contains(body, `"resultType":"complete"`) {
		t.Fatalf("complete frame should still be forwarded: %s", body)
	}
	lines := readAuditLines(t, logPath)
	var sawDenyFrame bool
	for _, l := range lines {
		if l.Action == "deny_frame" && l.RuleID == "no-mrtr" {
			sawDenyFrame = true
		}
	}
	if !sawDenyFrame {
		t.Fatalf("audit=%+v, want a deny_frame entry for rule no-mrtr", lines)
	}
}
