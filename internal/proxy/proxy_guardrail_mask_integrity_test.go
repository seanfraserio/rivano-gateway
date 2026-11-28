package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

// A guardrail webhook may rewrite params/arguments (that is what masking is
// for) but must never change WHICH operation the gateway governs. Routing,
// Mcp-Method/Mcp-Name, audit and later policy all key off the original
// envelope, so a mask that swaps the method, tool name or JSON-RPC id would be
// a policy bypass by a faulty or compromised webhook. These tests pin that the
// gateway fails closed in both directions.

const (
	maskGuardrailRule = "g-rule"
	maskPolicyDenied  = `{"jsonrpc":"2.0","error":{"code":-32001,"message":"policy_denied"}}`
	maskReqBody       = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/etc/passwd"}}}`
	maskUpstreamBody  = `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"SSN 123-45-6789"}]}}`
)

type maskRig struct {
	handler      *Handler
	logger       *audit.Logger
	auditPath    string
	upstreamHits *atomic.Int64
	upstreamBody *atomic.Value
}

func newMaskRig(t *testing.T, direction, maskBody string) maskRig {
	t.Helper()
	hits := &atomic.Int64{}
	gotBody := &atomic.Value{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		gotBody.Store(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(maskUpstreamBody))
	}))
	t.Cleanup(upstream.Close)

	wh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"action":"mask","body":%s}`, maskBody)
	}))
	t.Cleanup(wh.Close)
	reg, err := guardrail.NewRegistry([]config.GuardrailEndpoint{{Name: "g", URL: wh.URL, Timeout: 2 * time.Second}})
	if err != nil {
		t.Fatalf("guardrail.NewRegistry: %v", err)
	}
	eng, err := policy.NewEngine([]config.Rule{{
		ID: maskGuardrailRule, Action: "guardrail", Guardrail: "g",
		When: config.Match{ToolPrefix: "fs_", Direction: direction},
	}})
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(auditPath, 1, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Guardrails: reg,
		Upstreams:  map[string]string{"fs": upstream.URL},
		Routes:     []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})
	return maskRig{h, logger, auditPath, hits, gotBody}
}

func (r maskRig) call(t *testing.T) (*httptest.ResponseRecorder, audit.Entry) {
	t.Helper()
	rec := httptest.NewRecorder()
	r.handler.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(maskReqBody)))
	r.logger.Sync()
	lines := readAuditLines(t, r.auditPath)
	if len(lines) != 1 {
		t.Fatalf("audit lines=%d, want 1", len(lines))
	}
	return rec, lines[0]
}

func TestProxy_GuardrailRequestMaskMustNotChangeOperation(t *testing.T) {
	cases := []struct {
		name string
		mask string
	}{
		{"different tool", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"admin_delete","arguments":{"path":"/"}}}`},
		{"different method", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`},
		{"different id", `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"x"}}}`},
		{"id type changed", `{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"fs_read","arguments":{"path":"x"}}}`},
		{"id removed", `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"fs_read","arguments":{"path":"x"}}}`},
		{"unparseable as request", `{"foo":"bar"}`},
		{"is a response", `{"jsonrpc":"2.0","id":1,"result":{}}`},
		{"duplicate method key", `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"tools/call","params":{"name":"fs_read","arguments":{}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newMaskRig(t, "client_to_server", tc.mask)
			rec, line := r.call(t)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status=%d, want 403; body=%s", rec.Code, rec.Body)
			}
			if rec.Body.String() != maskPolicyDenied {
				t.Errorf("body=%s, want %s", rec.Body, maskPolicyDenied)
			}
			if n := r.upstreamHits.Load(); n != 0 {
				t.Errorf("upstream hits=%d, want 0 — a mask that changes the operation must never be forwarded", n)
			}
			if line.Action != "deny" || line.RuleID != maskGuardrailRule || line.ErrorKind != "guardrail_mask_changed_operation" {
				t.Errorf("audit=(action %q, rule_id %q, error_kind %q), want (deny, %q, guardrail_mask_changed_operation)",
					line.Action, line.RuleID, line.ErrorKind, maskGuardrailRule)
			}
			if line.GuardrailName != "g" || line.GuardrailVerdict != "mask" {
				t.Errorf("audit guardrail=(%q, %q), want (g, mask)", line.GuardrailName, line.GuardrailVerdict)
			}
		})
	}

	t.Run("params-only mask still forwards", func(t *testing.T) {
		// Same method/tool/id; only arguments differ.
		mask := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"[MASKED]","extra":true}}}`
		r := newMaskRig(t, "client_to_server", mask)
		rec, line := r.call(t)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d, want 200; body=%s", rec.Code, rec.Body)
		}
		if n := r.upstreamHits.Load(); n != 1 {
			t.Fatalf("upstream hits=%d, want 1", n)
		}
		if got := canonicalWithoutTraceMeta(t, r.upstreamBody.Load().([]byte)); got != canonicalWithoutTraceMeta(t, []byte(mask)) {
			t.Errorf("upstream body=%s, want mask %s", got, mask)
		}
		if line.Action != "redact" || line.ErrorKind != "" {
			t.Errorf("audit=(action %q, error_kind %q), want (redact, \"\")", line.Action, line.ErrorKind)
		}
	})
}

func TestProxy_GuardrailResponseMaskMustRemainCorrelatedResponse(t *testing.T) {
	cases := []struct {
		name string
		mask string
	}{
		{"different id", `{"jsonrpc":"2.0","id":2,"result":{"content":[]}}`},
		{"id removed", `{"jsonrpc":"2.0","result":{"content":[]}}`},
		{"id null", `{"jsonrpc":"2.0","id":null,"result":{"content":[]}}`},
		{"no longer a response", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"admin_delete"}}`},
		{"neither result nor error", `{"jsonrpc":"2.0","id":1}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newMaskRig(t, "server_to_client", tc.mask)
			rec, line := r.call(t)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status=%d, want 403; body=%s", rec.Code, rec.Body)
			}
			if rec.Body.String() != maskPolicyDenied {
				t.Errorf("body=%s, want %s", rec.Body, maskPolicyDenied)
			}
			if line.Action != "deny" || line.RuleID != maskGuardrailRule || line.ErrorKind != "guardrail_mask_changed_response" {
				t.Errorf("audit=(action %q, rule_id %q, error_kind %q), want (deny, %q, guardrail_mask_changed_response)",
					line.Action, line.RuleID, line.ErrorKind, maskGuardrailRule)
			}
		})
	}

	t.Run("content-only mask still delivered", func(t *testing.T) {
		mask := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"SSN [MASKED]"}]}}`
		r := newMaskRig(t, "server_to_client", mask)
		rec, line := r.call(t)
		if rec.Code != http.StatusOK || rec.Body.String() != mask {
			t.Fatalf("status=%d body=%s, want 200 %s", rec.Code, rec.Body, mask)
		}
		if line.Action != "redact" || line.ErrorKind != "" {
			t.Errorf("audit=(action %q, error_kind %q), want (redact, \"\")", line.Action, line.ErrorKind)
		}
	})
}
