package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/mcp"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
	"go.opentelemetry.io/otel/trace/noop"
)

func TestProxy_StripAppBeforeResponseRedaction(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{false: "json", true: "sse"}[stream], func(t *testing.T) {
			payload := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"ui","text":"interactive"},{"type":"text","text":"SECRET"}]}}`
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if stream {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write([]byte("data: " + payload + "\n\n"))
				} else {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(payload))
				}
			}))
			defer up.Close()
			h, _ := buildHandlerWithSSE(t, up.URL, []config.Rule{
				{ID: "strip", Action: "strip_app", When: config.Match{Direction: "client_to_server"}},
				{ID: "redact", Action: "redact", When: config.Match{Direction: "server_to_client"}, Redact: []config.RedactRule{{Regex: "SECRET", Replacement: "MASKED"}}},
			})
			rr := serveSSE(h)
			if rr.Code != 200 || !strings.Contains(rr.Body.String(), "MASKED") || strings.Contains(rr.Body.String(), "SECRET") {
				t.Fatalf("incorrect redaction: %d %s", rr.Code, rr.Body.String())
			}
			if strings.Contains(rr.Body.String(), `"type":"ui"`) {
				t.Fatalf("UI content escaped stripping: %s", rr.Body.String())
			}
		})
	}
}

func TestProxy_SynthesizedResponseDeny(t *testing.T) {
	h, _ := buildHandlerWithSSE(t, "http://unused", []config.Rule{{ID: "deny-responses", Action: "deny", When: config.Match{Direction: "server_to_client"}}})
	h.toolSearchMode = "synthesize"
	h.SwapToolIndex(toolindex.New())
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	if rr.Code != 403 {
		t.Fatalf("response deny skipped: status=%d body=%s", rr.Code, rr.Body.String())
	}
}

func TestProxy_RejectsCaseVariantMethod(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var obj map[string]any
		if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": obj["method"]})
	}))
	defer up.Close()
	h, _ := buildHandlerWithSSE(t, up.URL, nil)
	eng, err := policy.NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny"})
	if err != nil {
		t.Fatal(err)
	}
	h.SwapEngine(eng)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","Method":"ping","params":{"name":"fs_delete","arguments":{}}}`)))
	if rr.Code != 400 {
		t.Fatalf("default-deny bypass: status=%d upstream lowercase method=%s", rr.Code, rr.Body.String())
	}
}

func TestProxy_RejectsDuplicateRoutingAndProtocolHeaders(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer up.Close()

	for _, hdr := range []struct {
		name string
		vals []string
	}{
		{"Mcp-Method", []string{"tools/call", "tools/call"}},
		{"Mcp-Name", []string{"fs_read", "fs_read"}},
		{"MCP-Protocol-Version", []string{"2025-11-25", "2026-07-28"}},
	} {
		t.Run("duplicate "+hdr.name, func(t *testing.T) {
			h, _ := buildHandlerWithSSE(t, up.URL, nil)
			req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`))
			for _, v := range hdr.vals {
				req.Header.Add(hdr.name, v)
			}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, req)
			if rr.Code != 400 || !strings.Contains(rr.Body.String(), "header_mismatch") {
				t.Fatalf("duplicate %s: status=%d body=%s, want 400 header_mismatch", hdr.name, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestProxy_EarlyPostAuthRejectionsAuditAuthFields(t *testing.T) {
	eng, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	logger, err := audit.NewLogger(auditPath, 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logger.Close() })

	h := NewHandler(Deps{
		Engine:                  eng,
		Audit:                   logger,
		Tracer:                  noop.NewTracerProvider().Tracer("noop"),
		Upstreams:               map[string]string{"u": "http://unused"},
		DefaultUpstream:         "u",
		AuthStore:               runtimeAuthStore(t),
		AllowedProtocolVersions: []string{"2025-11-25"},
	})
	t.Cleanup(h.Close)

	// 1. header_mismatch after auth
	req1 := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req1.Header.Set("Authorization", "Bearer alice-secret")
	req1.Header.Set("Mcp-Method", "tools/call")
	rr1 := httptest.NewRecorder()
	h.ServeHTTP(rr1, req1)
	if rr1.Code != 400 {
		t.Fatalf("header_mismatch status=%d", rr1.Code)
	}

	// 2. unsupported_protocol_version after auth
	req2 := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req2.Header.Set("Authorization", "Bearer alice-secret")
	req2.Header.Set("MCP-Protocol-Version", "1999-01-01")
	rr2 := httptest.NewRecorder()
	h.ServeHTTP(rr2, req2)
	if rr2.Code != 400 {
		t.Fatalf("unsupported_protocol_version status=%d", rr2.Code)
	}

	_ = logger.Close()
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d audit lines, want 2:\n%s", len(lines), data)
	}
	for i, wantKind := range []string{"header_mismatch", "unsupported_protocol_version"} {
		var entry audit.Entry
		if err := json.Unmarshal([]byte(lines[i]), &entry); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		if entry.ErrorKind != wantKind || entry.Principal != "key:alice" || entry.AuthKeyID != "alice" || entry.AuthResult != "ok" {
			t.Fatalf("line %d: got %+v, want error_kind=%s principal=key:alice auth_key_id=alice auth_result=ok", i, entry, wantKind)
		}
	}
}

func TestMaskedRequestKeepsOperation_RejectsTaskIDRewrite(t *testing.T) {
	orig, err := mcp.Parse([]byte(`{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"taskId":"task-a"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if maskedRequestKeepsOperation(orig, []byte(`{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"taskId":"task-b"}}`)) {
		t.Fatal("mask that rewrote params.taskId must be rejected")
	}
	if !maskedRequestKeepsOperation(orig, []byte(`{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"taskId":"task-a","extra":1}}`)) {
		t.Fatal("mask that preserved params.taskId should be accepted")
	}
}

func TestProxy_ReparsesEnvAfterRedactBeforeSynthesizedSearch(t *testing.T) {
	h, _ := buildHandlerWithSSE(t, "http://unused", []config.Rule{
		{
			ID:     "redact-query",
			Action: "redact",
			When:   config.Match{ToolName: "mcp_search", Direction: "client_to_server"},
			Redact: []config.RedactRule{{Regex: "alpha_secret", Replacement: "omega_public"}},
		},
	})
	idx := toolindex.New()
	idx.Replace([]toolindex.Tool{
		{Name: "alpha_secret", Description: "alpha_secret", Upstream: "u"},
		{Name: "omega_public", Description: "omega_public", Upstream: "u"},
	})
	h.toolSearchMode = "synthesize"
	h.SwapToolIndex(idx)

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest("POST", "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mcp_search","arguments":{"query":"alpha_secret"}}}`)))
	if rr.Code != 200 {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "omega_public") || strings.Contains(rr.Body.String(), "alpha_secret") {
		t.Fatalf("synthesized search did not use post-redaction params: %s", rr.Body.String())
	}
}

func TestProxy_RouteMatcherGlobMatchesSlashes(t *testing.T) {
	m := compileRouteMatchers([]config.Route{{
		Match:    config.Match{ToolGlob: "github/*"},
		Upstream: "gh",
	}})
	if !m[0].matches("github/delete_repo") {
		t.Fatal("route glob github/* must match github/delete_repo")
	}
	if !m[0].matches("github/org/delete_repo") {
		t.Fatal("route glob github/* must match github/org/delete_repo")
	}
}

func TestProxy_NormalizesOutboundContentType(t *testing.T) {
	var gotCT string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer up.Close()

	h, _ := buildHandlerWithSSE(t, up.URL, nil)
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	req.Header.Set("Content-Type", "application/json; charset=utf-16")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if gotCT != "application/json" {
		t.Fatalf("upstream Content-Type=%q, want application/json", gotCT)
	}
}

func TestSSE_ControlFrameFloodTruncated(t *testing.T) {
	var sb strings.Builder
	for i := 0; i < 6; i++ {
		sb.WriteString(": keepalive\n\n")
	}
	eng, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader(sb.String())),
	}
	rr := httptest.NewRecorder()
	_, sp := noop.NewTracerProvider().Tracer("noop").Start(t.Context(), "test")
	errKind := streamSSEWithPolicy(rr, resp, sseStreamOpts{
		eng:        eng,
		principal:  "p",
		auditFrame: func(string, string, string, string, string, int) {},
		span:       sp,
		maxFrames:  3,
	})
	if errKind != "sse_truncated" {
		t.Fatalf("errKind=%q, want sse_truncated", errKind)
	}
	if !strings.Contains(rr.Body.String(), "sse_truncated") {
		t.Fatalf("expected sse_truncated event in body: %s", rr.Body.String())
	}
}

func TestSSE_StripAppNotDoubleAuditedWhenFrameDenied(t *testing.T) {
	eng, err := policy.NewEngine([]config.Rule{
		{ID: "deny-s2c", Action: "deny", When: config.Match{Direction: "server_to_client"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"ui","data":{}},{"type":"text","text":"hi"}]}}`
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": {"text/event-stream"}},
		Body:       io.NopCloser(strings.NewReader("data: " + payload + "\n\n")),
	}
	var actions []string
	var strippedSum int
	rr := httptest.NewRecorder()
	_, sp := noop.NewTracerProvider().Tracer("noop").Start(t.Context(), "test")
	streamSSEWithPolicy(rr, resp, sseStreamOpts{
		eng:       eng,
		principal: "p",
		stripApp:  true,
		auditFrame: func(action, _ string, _ string, _ string, _ string, stripped int) {
			actions = append(actions, action)
			strippedSum += stripped
		},
		span:          sp,
		inboundMethod: "tools/call",
	})
	if len(actions) != 1 || actions[0] != "deny_frame" || strippedSum != 0 {
		t.Fatalf("actions=%v strippedSum=%d, want [deny_frame] and 0", actions, strippedSum)
	}
}
