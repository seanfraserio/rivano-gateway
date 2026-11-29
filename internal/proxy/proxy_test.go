package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

// readAuditLines parses every JSONL entry written so far. Tests use it to
// assert audit fidelity — that the action/error_kind on disk matches the
// policy decision the engine actually made.
func readAuditLines(t *testing.T, path string) []audit.Entry {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open audit: %v", err)
	}
	defer f.Close()
	var out []audit.Entry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e audit.Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("audit json: %v line=%s", err, sc.Bytes())
		}
		out = append(out, e)
	}
	return out
}

func mustAuthHash(t *testing.T, raw string) string {
	t.Helper()
	hash, err := auth.HashKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestPrincipalKey(t *testing.T) {
	mkReq := func(addr string) *http.Request {
		r := httptest.NewRequest("POST", "/mcp", nil)
		r.RemoteAddr = addr
		return r
	}
	cases := []struct {
		name string
		ai   authInfo
		addr string
		want string
	}{
		{"oauth principal preset", authInfo{principal: "oauth:sub:alice"}, "192.0.2.1:9", "oauth:sub:alice"},
		{"api key", authInfo{keyID: "k1"}, "192.0.2.1:9", "key:k1"},
		{"anon falls back to ip", authInfo{}, "192.0.2.7:55", "ip:192.0.2.7"},
		{"oauth wins over keyID", authInfo{principal: "oauth:sub:a", keyID: "k1"}, "192.0.2.1:9", "oauth:sub:a"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := (&Handler{}).principalKey(c.ai, mkReq(c.addr)); got != c.want {
				t.Errorf("principalKey = %q, want %q", got, c.want)
			}
		})
	}
}

func TestRateLimitSubkey_isIdentityToday(t *testing.T) {
	if got := rateLimitSubkey("oauth:sub:alice", nil); got != "oauth:sub:alice" {
		t.Errorf("rateLimitSubkey = %q, want passthrough", got)
	}
}

func TestProxy_auditCarriesPrincipalAndOmitsSessionWhenAnon(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
	}))
	defer upstream.Close()

	eng, _ := policy.NewEngine(nil)
	logPath := t.TempDir() + "/a.jsonl"
	logger, _ := audit.NewLogger(logPath, 1<<20, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.RemoteAddr = "198.51.100.4:33333" // no Mcp-Session-Id, no auth
	h.ServeHTTP(httptest.NewRecorder(), req)
	logger.Sync()

	lines := readAuditLines(t, logPath)
	if len(lines) != 1 {
		t.Fatalf("audit lines=%d, want 1", len(lines))
	}
	if lines[0].Principal != "ip:198.51.100.4" {
		t.Errorf("principal=%q, want ip:198.51.100.4", lines[0].Principal)
	}
	if lines[0].SessionID != "" {
		t.Errorf("session_id should be empty for sessionless client, got %q", lines[0].SessionID)
	}
}

func TestProxy_forwardsToolsCall(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(`"method":"tools/call"`)) {
			t.Errorf("upstream got: %s", body)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer upstream.Close()

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()

	h := NewHandler(Deps{
		Engine:    eng,
		Audit:     logger,
		Tracer:    noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/x"}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"text":"ok"`)) {
		t.Errorf("response body: %s", rec.Body)
	}
}

func TestProxy_deniesPolicyViolation(t *testing.T) {
	eng, _ := policy.NewEngine([]config.Rule{{ID: "deny-x", Action: "deny", When: config.Match{ToolName: "fs_write"}}})
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine:    eng,
		Audit:     logger,
		Tracer:    noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": "http://unused"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_write","arguments":{"path":"/x","data":"y"}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Mcp-Session-Id", "s1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
}

func TestProxy_authMissingReturns401(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()
	store, err := auth.NewStore([]auth.KeyConfig{{ID: "client-a", Hash: mustAuthHash(t, "secret")}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	eng, _ := policy.NewEngine(nil)
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": "http://unused"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		AuthStore: store,
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s, want 401", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != `Bearer realm="mcpgw"` {
		t.Fatalf("WWW-Authenticate=%q", got)
	}
	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 || lines[0].Action != "reject" || lines[0].AuthResult != "missing" {
		t.Fatalf("audit=%+v, want reject/missing", lines)
	}
}

func TestProxy_authValidAuditsKeyID(t *testing.T) {
	raw := "mcpgw_live_valid_proxy"
	var upstreamCalled bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()
	store, err := auth.NewStore([]auth.KeyConfig{{ID: "client-a", Hash: mustAuthHash(t, raw)}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	eng, _ := policy.NewEngine(nil)
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		AuthStore: store,
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+raw)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !upstreamCalled {
		t.Fatal("upstream was not called")
	}
	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 || lines[0].AuthKeyID != "client-a" || lines[0].AuthResult != "ok" {
		t.Fatalf("audit=%+v, want auth key client-a/ok", lines)
	}
}

func TestProxy_authRawHeaderScheme(t *testing.T) {
	raw := "mcpgw_live_raw_proxy"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	store, err := auth.NewStore([]auth.KeyConfig{{ID: "client-a", Hash: mustAuthHash(t, raw)}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	eng, _ := policy.NewEngine(nil)
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:     map[string]string{"fs": upstream.URL},
		Routes:        []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		AuthStore:     store,
		AuthHeader:    "X-MCPGW-Key",
		AuthScheme:    "",
		AuthSchemeSet: true,
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("X-MCPGW-Key", raw)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestProxy_authExpiredReturns401(t *testing.T) {
	raw := "mcpgw_live_expired_proxy"
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()
	store, err := auth.NewStore([]auth.KeyConfig{{
		ID:        "client-a",
		Hash:      mustAuthHash(t, raw),
		ExpiresAt: time.Now().Add(-time.Minute),
	}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	eng, _ := policy.NewEngine(nil)
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": "http://unused"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		AuthStore: store,
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer "+raw)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s, want 401", rec.Code, rec.Body.String())
	}
	logger.Sync()
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 || lines[0].AuthResult != "expired" {
		t.Fatalf("audit=%+v, want expired", lines)
	}
}

func TestProxy_rejectsOversizedBody(t *testing.T) {
	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine:    eng,
		Audit:     logger,
		Tracer:    noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": "http://unused"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	req := httptest.NewRequest("POST", "/mcp", bytes.NewReader(bytes.Repeat([]byte("x"), 17*1024*1024)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d body=%s", rec.Code, rec.Body.String())
	}
}

// TestProxy_redactsPayloadBeforeForwarding verifies that the upstream
// receives the redacted body, not the original. This is the core promise
// of the redact action — a regression here is a data-leak, not a feature
// bug, so it gets its own test.
func TestProxy_redactsPayloadBeforeForwarding(t *testing.T) {
	var upstreamSaw []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamSaw, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	eng, _ := policy.NewEngine([]config.Rule{{
		ID: "redact-bearer", Action: "redact", When: config.Match{ToolName: "*"},
		Redact: []config.RedactRule{{Regex: `Bearer [A-Za-z0-9._-]+`, Replacement: "[REDACTED]"}},
	}})
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine:    eng,
		Audit:     logger,
		Tracer:    noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"auth":"Bearer abc.def.ghi"}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if bytes.Contains(upstreamSaw, []byte("abc.def.ghi")) {
		t.Errorf("upstream received unredacted token: %s", upstreamSaw)
	}
	if !bytes.Contains(upstreamSaw, []byte("[REDACTED]")) {
		t.Errorf("upstream did not receive redacted marker: %s", upstreamSaw)
	}
}

// TestProxy_routesNonToolMethodsToDefaultUpstream verifies that MCP protocol
// messages without a tool name (initialize, tools/list, ping) reach the
// default upstream. Pre-fix the gateway returned 404 no_route on these —
// breaking the very first message a spec-compliant client sends.
func TestProxy_routesNonToolMethodsToDefaultUpstream(t *testing.T) {
	var saw string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		saw = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05"}}`))
	}))
	defer upstream.Close()

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"primary": upstream.URL},
		Routes:          []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "primary"}},
		DefaultUpstream: "primary",
	})

	for _, method := range []string{"initialize", "tools/list", "ping"} {
		body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{}}`
		req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 {
			t.Fatalf("method=%q status=%d body=%s", method, rec.Code, rec.Body.String())
		}
		if saw == "" || !bytes.Contains([]byte(saw), []byte(method)) {
			t.Errorf("method=%q upstream did not receive request: saw=%s", method, saw)
		}
	}
}

// TestProxy_noDefaultUpstreamPreservesNoRoute verifies that without a
// default_upstream configured, behavior matches v0.1.0 — non-tool methods
// still 404. (Otherwise we'd silently break the implicit "explicit-routes-only"
// contract for operators who never set default_upstream.)
func TestProxy_noDefaultUpstreamPreservesNoRoute(t *testing.T) {
	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"primary": "http://unused"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "primary"}},
		// no DefaultUpstream
	})
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 (no default), got %d", rec.Code)
	}
}

func TestProxy_returns404WhenNoRouteMatches(t *testing.T) {
	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine:    eng,
		Audit:     logger,
		Tracer:    noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": "http://unused"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"git_status","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("no_route")) {
		t.Errorf("expected no_route in body, got %s", rec.Body)
	}
}

func TestProxy_routesWithGlobMatcher(t *testing.T) {
	var upstreamCalled bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"git": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolGlob: "git_*"}, Upstream: "git"}},
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"git_status","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !upstreamCalled {
		t.Fatal("upstream was not called")
	}
}

func TestProxy_routesWithToolNameInMatcher(t *testing.T) {
	var upstreamCalled bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled = true
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"tools": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolNameIn: []string{"fs_read", "git_status"}}, Upstream: "tools"}},
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"git_status","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !upstreamCalled {
		t.Fatal("upstream was not called")
	}
}

func TestProxy_upstreamUnreachableReturns504(t *testing.T) {
	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		// 127.0.0.1:1 is "TCP port multiplexer" — almost never bound; connect
		// fails fast. Avoids relying on DNS.
		Upstreams: map[string]string{"fs": "http://127.0.0.1:1"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("expected 504, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("upstream_unreachable")) {
		t.Errorf("expected upstream_unreachable error, got %s", rec.Body)
	}
}

func TestProxy_passesThroughSSE(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		f, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("event: msg\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"text\":\"hello\"}}\n\n"))
		if f != nil {
			f.Flush()
		}
	}))
	defer upstream.Close()

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_watch","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/event-stream" {
		t.Errorf("Content-Type=%q", got)
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"text":"hello"`)) {
		t.Errorf("body missing SSE data: %s", rec.Body)
	}
}

func TestProxy_passesThroughSSEWithContentTypeParameters(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("event: msg\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"text\":\"hello\"}}\n\n"))
	}))
	defer upstream.Close()

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_watch","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/event-stream" {
		t.Errorf("Content-Type=%q", got)
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"text":"hello"`)) {
		t.Errorf("body missing SSE data: %s", rec.Body)
	}
}

// TestProxy_auditRecordsRedactNotAllow guards the audit-fidelity fix. Before
// the fix, the redact path fell through to finish("allow", "", "") and
// silently relabelled redacted requests as plain allow — making redaction
// invisible to compliance pipelines that only consume audit.jsonl.
func TestProxy_auditRecordsRedactNotAllow(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()
	eng, _ := policy.NewEngine([]config.Rule{{
		ID: "redact-bearer", Action: "redact", When: config.Match{ToolName: "*"},
		Redact: []config.RedactRule{{Regex: `Bearer [A-Za-z0-9._-]+`, Replacement: "[REDACTED]"}},
	}})
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"auth":"Bearer abc.def.ghi"}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status=%d", rec.Code)
	}
	logger.Sync()

	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("audit lines=%d, want 1", len(lines))
	}
	if lines[0].Action != "redact" {
		t.Errorf("audit action=%q, want \"redact\"", lines[0].Action)
	}
	if lines[0].RuleID != "redact-bearer" {
		t.Errorf("audit rule_id=%q, want \"redact-bearer\"", lines[0].RuleID)
	}
	if lines[0].ToolName != "fs_read" {
		t.Errorf("audit tool_name=%q, want \"fs_read\"", lines[0].ToolName)
	}
}

// TestProxy_auditRecordsOversizedBodyRejection guards the second half of the
// audit-fidelity fix. Before the fix, requests rejected pre-parse (413,
// parse_error, read_body) had no audit line at all — request-level abuse was
// invisible to audit consumers. The post-fix shape is action="reject" with
// error_kind set; method/tool are empty since the body never parsed.
func TestProxy_auditRecordsOversizedBodyRejection(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()
	eng, _ := policy.NewEngine(nil)
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": "http://unused"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	req := httptest.NewRequest("POST", "/mcp", bytes.NewReader(bytes.Repeat([]byte("x"), 17*1024*1024)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d", rec.Code)
	}
	logger.Sync()

	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("audit lines=%d, want 1", len(lines))
	}
	if lines[0].Action != "reject" {
		t.Errorf("audit action=%q, want \"reject\"", lines[0].Action)
	}
	if lines[0].ErrorKind != "body_too_large" {
		t.Errorf("audit error_kind=%q, want \"body_too_large\"", lines[0].ErrorKind)
	}
}

// TestProxy_auditRecordsParseErrorRejection covers the third pre-parse path:
// malformed JSON-RPC envelope. Same shape as oversize: action="reject" +
// error_kind="parse_error".
func TestProxy_auditRecordsParseErrorRejection(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()
	eng, _ := policy.NewEngine(nil)
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": "http://unused"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(`{not valid json`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 400 {
		t.Fatalf("status=%d", rec.Code)
	}
	logger.Sync()

	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("audit lines=%d, want 1", len(lines))
	}
	if lines[0].Action != "reject" || lines[0].ErrorKind != "parse_error" {
		t.Errorf("audit=%+v, want action=reject error_kind=parse_error", lines[0])
	}
}

func TestProxy_inputRateLimitBlocksBeforeParseAndAudits(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()
	eng, _ := policy.NewEngine(nil)
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:    map[string]string{"fs": "http://unused"},
		Routes:       []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		InputLimiter: NewInputLimiter(config.InputRateLimitConfig{Enabled: true, RequestsPerSecond: 0.0001, Burst: 1}),
	})

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(`{not valid json`))
	req.RemoteAddr = "192.0.2.10:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("first status=%d body=%s, want parse failure", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(`{not valid json`))
	req.RemoteAddr = "192.0.2.10:12345"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second status=%d body=%s, want 429", rec.Code, rec.Body.String())
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("rate_limited")) {
		t.Fatalf("second body=%s, want rate_limited", rec.Body.String())
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("parse_error")) {
		t.Fatalf("second body=%s, limiter did not run before parse", rec.Body.String())
	}
	logger.Sync()

	lines := readAuditLines(t, auditPath)
	if len(lines) != 2 {
		t.Fatalf("audit lines=%d, want 2", len(lines))
	}
	if lines[0].Action != "reject" || lines[0].ErrorKind != "parse_error" {
		t.Fatalf("first audit=%+v, want parse_error reject", lines[0])
	}
	if lines[1].Action != "reject" || lines[1].ErrorKind != "input_rate_limited" {
		t.Fatalf("second audit=%+v, want input_rate_limited reject", lines[1])
	}
}

func TestProxy_inputRateLimitUsesRemoteAddrBuckets(t *testing.T) {
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	eng, _ := policy.NewEngine(nil)
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:    map[string]string{"fs": "http://unused"},
		Routes:       []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		InputLimiter: NewInputLimiter(config.InputRateLimitConfig{Enabled: true, RequestsPerSecond: 0.0001, Burst: 1}),
	})

	for _, remoteAddr := range []string{"192.0.2.10:12345", "198.51.100.20:12345"} {
		req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(`{not valid json`))
		req.RemoteAddr = remoteAddr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			t.Fatalf("remoteAddr=%s got 429; want independent bucket", remoteAddr)
		}
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("remoteAddr=%s status=%d body=%s, want parse failure", remoteAddr, rec.Code, rec.Body.String())
		}
	}
}

// TestProxy_auditRecordsRedactWithUpstreamError verifies the policy decision
// survives even when the upstream hop fails — a redact'd request that hits
// upstream_unreachable must still record action="redact" + error_kind set,
// not action="allow" as the pre-fix code did.
func TestProxy_auditRecordsRedactWithUpstreamError(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, _ := audit.NewLogger(auditPath, 1, false)
	defer logger.Close()
	eng, _ := policy.NewEngine([]config.Rule{{
		ID: "redact-bearer", Action: "redact", When: config.Match{ToolName: "*"},
		Redact: []config.RedactRule{{Regex: `Bearer [A-Za-z0-9._-]+`, Replacement: "[REDACTED]"}},
	}})
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		// Port 1 = TCPMUX, almost never bound — fast connect-refused.
		Upstreams: map[string]string{"fs": "http://127.0.0.1:1"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{"auth":"Bearer xyz"}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("status=%d", rec.Code)
	}
	logger.Sync()

	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("audit lines=%d, want 1", len(lines))
	}
	if lines[0].Action != "redact" || lines[0].RuleID != "redact-bearer" || lines[0].ErrorKind != "upstream_unreachable" {
		t.Errorf("audit=%+v, want action=redact rule=redact-bearer error_kind=upstream_unreachable", lines[0])
	}
}

func TestProxy_rateLimitUsesClientAddressNotSessionHeader(t *testing.T) {
	eng, _ := policy.NewEngine([]config.Rule{{
		ID: "rl", Action: "rate_limit", When: config.Match{ToolName: "fs_write"},
		TokensPerSecond: 0.0001, Burst: 2,
	}})
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine:    eng,
		Audit:     logger,
		Tracer:    noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": "http://unused"},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_write","arguments":{}}}`
	for i, session := range []string{"s1", "s2", "s3"} {
		req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
		req.RemoteAddr = "192.0.2.10:12345"
		req.Header.Set("Mcp-Session-Id", session)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if i < 2 && rec.Code == http.StatusTooManyRequests {
			t.Fatalf("call %d was rate limited early: %s", i+1, rec.Body.String())
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected call 3 to be rate limited, got %d body=%s", rec.Code, rec.Body.String())
		}
	}
}

// TestProxy_decodesGzipUpstreamAndStripsContentEncoding verifies the re-buffered
// JSON response path: a non-compliant upstream that emits Content-Encoding:
// gzip (despite the gateway never sending Accept-Encoding) must be decoded so
// strip_app/redact could inspect real JSON, and the forwarded response must be
// self-consistent — plain bytes, no stale Content-Encoding, and a Content-Length
// matching the decoded (not compressed) length. Regression for the gzip/header
// corruption finding in docs/analysis.md.
func TestProxy_decodesGzipUpstreamAndStripsContentEncoding(t *testing.T) {
	payload := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		gz.Write([]byte(payload))
		gz.Close()
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
		w.Header().Set("X-Upstream-Trace", "keep-me")
		w.WriteHeader(200)
		w.Write(buf.Bytes())
	}))
	defer upstream.Close()

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1, false)
	defer logger.Close()
	h := NewHandler(Deps{
		Engine:    eng,
		Audit:     logger,
		Tracer:    noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstream.URL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Body must be DECODED plain JSON, not the raw deflate stream.
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"text":"ok"`)) {
		t.Fatalf("expected decoded JSON body, got %q", rec.Body.String())
	}
	// Content-Encoding must be stripped: we emit plain bytes, so advertising
	// gzip would make the client try to gunzip already-decoded JSON (corruption).
	if ce := rec.Header().Get("Content-Encoding"); ce != "" {
		t.Errorf("Content-Encoding should be stripped, got %q", ce)
	}
	// Content-Length must match the decoded body length, not the compressed one.
	if cl := rec.Header().Get("Content-Length"); cl != strconv.Itoa(len(payload)) {
		t.Errorf("Content-Length=%s want %d (decoded len)", cl, len(payload))
	}
	// Non-protocol response headers do not cross the origin boundary.
	if v := rec.Header().Get("X-Upstream-Trace"); v != "" {
		t.Errorf("X-Upstream-Trace=%q, must not be forwarded", v)
	}
}

func TestAuthBusyMapsToRateLimitedResponse(t *testing.T) {
	result := authResultFromErr(auth.ErrBusy)
	if result != "busy" {
		t.Fatalf("authResultFromErr(ErrBusy)=%q want busy", result)
	}
	if status := authFailureHTTPStatus(result); status != http.StatusTooManyRequests {
		t.Fatalf("authFailureHTTPStatus(busy)=%d want %d", status, http.StatusTooManyRequests)
	}
}

// Test_forwardedResponseHeaders pins the response-header allowlist: protocol
// metadata survives; cookies, redirects, caching directives, active content and
// hop-by-hop headers never cross the gateway origin.
func Test_forwardedResponseHeaders(t *testing.T) {
	src := http.Header{}
	src.Set("Content-Type", "text/html")
	src.Set("Content-Encoding", "gzip")
	src.Set("Content-Length", "123")
	src.Set("Transfer-Encoding", "chunked")
	src.Set("Connection", "keep-alive, X-Per-Hop")
	src.Set("X-Per-Hop", "drop-me")
	src.Set("Set-Cookie", "sid=attacker; Path=/")
	src.Set("Location", "https://evil.example/")
	src.Set("Refresh", "0; url=https://evil.example/")
	src.Set("Cache-Control", "max-age=31536000")
	src.Set("Content-Security-Policy", "default-src *")
	src.Set("X-Custom-E2E", "not-protocol-metadata")
	src.Set("Mcp-Session-Id", "upstream-sid")
	src.Set("MCP-Protocol-Version", "2025-11-25")
	src.Set("Retry-After", "7")

	got := forwardedResponseHeaders(src)
	for _, h := range []string{
		"Content-Type", "Content-Encoding", "Content-Length", "Transfer-Encoding",
		"Connection", "X-Per-Hop", "Set-Cookie", "Location", "Refresh",
		"Cache-Control", "Content-Security-Policy", "X-Custom-E2E",
	} {
		if v := got.Get(h); v != "" {
			t.Errorf("non-protocol header %q must not be forwarded, got %q", h, v)
		}
	}
	if v := got.Get("Mcp-Session-Id"); v != "upstream-sid" {
		t.Errorf("Mcp-Session-Id=%q, want upstream-sid (caller rewrites it)", v)
	}
	if v := got.Get("MCP-Protocol-Version"); v != "2025-11-25" {
		t.Errorf("MCP-Protocol-Version=%q", v)
	}
	if v := got.Get("Retry-After"); v != "7" {
		t.Errorf("Retry-After=%q", v)
	}

	t.Run("Connection-nominated allowlisted headers are dropped", func(t *testing.T) {
		scoped := http.Header{}
		scoped.Set("Mcp-Session-Id", "upstream-sid")
		scoped.Set("Retry-After", "7")
		scoped.Set("MCP-Protocol-Version", "2025-11-25")
		scoped.Add("Connection", "close")
		scoped.Add("Connection", "mcp-session-id, retry-after")
		got := forwardedResponseHeaders(scoped)
		if v := got.Get("Mcp-Session-Id"); v != "" {
			t.Errorf("Mcp-Session-Id=%q, a Connection-nominated header must be dropped", v)
		}
		if v := got.Get("Retry-After"); v != "" {
			t.Errorf("Retry-After=%q, a Connection-nominated header must be dropped", v)
		}
		if v := got.Get("MCP-Protocol-Version"); v != "2025-11-25" {
			t.Errorf("MCP-Protocol-Version=%q, an unnamed protocol header should survive", v)
		}
	})

	t.Run("does not mutate source", func(t *testing.T) {
		_ = forwardedResponseHeaders(src)
		if src.Get("Set-Cookie") == "" || src.Get("Location") == "" {
			t.Errorf("must not mutate its input: %+v", src)
		}
	})
}

func TestUpstreamContentEncoding(t *testing.T) {
	cases := []struct {
		name string
		hdr  http.Header
		want string
	}{
		{"none", http.Header{}, ""},
		{"identity", http.Header{"Content-Encoding": {"identity"}}, ""},
		{"gzip", http.Header{"Content-Encoding": {"gzip"}}, "gzip"},
		{"case and spaces", http.Header{"Content-Encoding": {" GZip "}}, "gzip"},
		{"multiple lines", http.Header{"Content-Encoding": {"gzip", "br"}}, "gzip, br"},
		{"comma list", http.Header{"Content-Encoding": {"identity, deflate"}}, "deflate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := upstreamContentEncoding(tc.hdr); got != tc.want {
				t.Fatalf("upstreamContentEncoding=%q, want %q", got, tc.want)
			}
		})
	}
}
