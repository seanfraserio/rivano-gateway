package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"

	"go.opentelemetry.io/otel/trace/noop"
)

const toolsCallBody = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`

// headerCapturingUpstream records the headers of the last request it served.
func headerCapturingUpstream(t *testing.T, got *http.Header) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
	}))
	t.Cleanup(s.Close)
	return s
}

func headersTestHandler(t *testing.T, upstreamURL, logPath string) *Handler {
	t.Helper()
	eng, _ := policy.NewEngine(nil)
	logger, err := audit.NewLogger(logPath, 1<<20, false)
	if err != nil {
		t.Fatalf("audit logger: %v", err)
	}
	t.Cleanup(func() { logger.Close() })
	return NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: map[string]string{"fs": upstreamURL},
		Routes:    []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
	})
}

func TestProxy_headerBodyMethodMismatchRejected(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	logPath := t.TempDir() + "/a.jsonl"
	h := headersTestHandler(t, upstream.URL, logPath)

	// Smuggling shape: benign header, hostile body. The gateway must refuse
	// to let the two disagree rather than govern one and forward the other.
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	req.Header.Set("Mcp-Method", "ping")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 400 {
		t.Fatalf("status=%d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "-32020") || !strings.Contains(rec.Body.String(), "header_mismatch") {
		t.Fatalf("body=%s, want -32020 header_mismatch", rec.Body.String())
	}
	if upstreamHeaders != nil {
		t.Fatal("request must not reach upstream on header mismatch")
	}
	lines := readAuditLines(t, logPath)
	if len(lines) != 1 || lines[0].ErrorKind != "header_mismatch" || lines[0].Action != "reject" {
		t.Fatalf("audit=%+v, want reject/header_mismatch", lines)
	}
}

func TestProxy_headerBodyToolNameMismatchRejected(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	logPath := t.TempDir() + "/a.jsonl"
	h := headersTestHandler(t, upstream.URL, logPath)

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "admin_delete") // body says fs_read
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "header_mismatch") {
		t.Fatalf("status=%d body=%s, want 400 header_mismatch", rec.Code, rec.Body.String())
	}
	if upstreamHeaders != nil {
		t.Fatal("request must not reach upstream on tool-name mismatch")
	}
}

func TestProxy_matchingHeadersPassThrough(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	logPath := t.TempDir() + "/a.jsonl"
	h := headersTestHandler(t, upstream.URL, logPath)

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "fs_read")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
}

func TestProxy_injectsRoutingHeadersUpstream(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	logPath := t.TempDir() + "/a.jsonl"
	h := headersTestHandler(t, upstream.URL, logPath)

	// Legacy client sends no MCP headers at all — the gateway derives them
	// from the validated body so spec-2026 upstreams can route on headers.
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	if got := upstreamHeaders.Get("Mcp-Method"); got != "tools/call" {
		t.Fatalf("upstream Mcp-Method=%q, want tools/call", got)
	}
	if got := upstreamHeaders.Get("Mcp-Name"); got != "fs_read" {
		t.Fatalf("upstream Mcp-Name=%q, want fs_read", got)
	}
}

func TestProxy_forwardsVersionAndMcpParamHeaders(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	logPath := t.TempDir() + "/a.jsonl"
	h := headersTestHandler(t, upstream.URL, logPath)

	// Mcp-Param-{Name} headers mirror tool params flagged x-mcp-header in
	// the tool's schema. Intermediaries MUST forward unrecognized
	// Mcp-Param-* headers (2026-07-28).
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	req.Header.Set("Mcp-Param-Region", "eu-west-1")
	req.Header.Set("Mcp-Param-Tenant", "acme")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	if got := upstreamHeaders.Get("MCP-Protocol-Version"); got != "2025-11-25" {
		t.Fatalf("upstream MCP-Protocol-Version=%q, want 2025-11-25", got)
	}
	if got := upstreamHeaders.Get("Mcp-Param-Region"); got != "eu-west-1" {
		t.Fatalf("upstream Mcp-Param-Region=%q, want eu-west-1", got)
	}
	if got := upstreamHeaders.Get("Mcp-Param-Tenant"); got != "acme" {
		t.Fatalf("upstream Mcp-Param-Tenant=%q, want acme", got)
	}
}

func TestProxy_mcpNameIgnoredOnNonToolMethods(t *testing.T) {
	// Mcp-Name names prompts/resources on their methods too; mcpgw only
	// models tool names, so it must not false-reject a prompts/get carrying
	// a prompt name it cannot cross-check.
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	logPath := t.TempDir() + "/a.jsonl"
	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(logPath, 1<<20, false)
	t.Cleanup(func() { logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"fs": upstream.URL},
		Routes:          []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		DefaultUpstream: "fs",
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"prompts/get","params":{"name":"greeting"}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Mcp-Method", "prompts/get")
	req.Header.Set("Mcp-Name", "greeting")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if got := upstreamHeaders.Get("Mcp-Name"); got != "greeting" {
		t.Fatalf("upstream Mcp-Name=%q, want greeting forwarded verbatim", got)
	}
}

// Non-ASCII header values arrive base64-sentinel-encoded (=?base64?...?=,
// 2026-07-28); the gateway MUST decode before comparing against the body.
// A raw compare would 400 a legitimate non-ASCII tool name as
// header_mismatch. Sentinel-encoded values must also round-trip to the
// upstream in decoded-then-re-derived form (mcpgw injects from the body).
func TestProxy_mcpNameBase64SentinelDecodedBeforeCompare(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	logPath := t.TempDir() + "/a.jsonl"
	h := headersTestHandler(t, upstream.URL, logPath)

	// Tool name with a non-ASCII rune; header carries the sentinel form.
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_lésen","arguments":{}}}`
	sentinel := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("fs_lésen")) + "?="

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Mcp-Name", sentinel)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s, want 200 (sentinel must decode before compare)", rec.Code, rec.Body.String())
	}

	// A sentinel that decodes to a DIFFERENT name is still a mismatch.
	wrong := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("other_tool")) + "?="
	req = httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Mcp-Name", wrong)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "header_mismatch") {
		t.Fatalf("status=%d body=%s, want 400 header_mismatch", rec.Code, rec.Body.String())
	}
}

// When mcpgw derives Mcp-Name from the body and the name is non-ASCII, the
// injected header must use the sentinel encoding — raw non-ASCII bytes are
// not valid in an HTTP header value.
func TestProxy_injectsSentinelEncodedMcpNameForNonASCII(t *testing.T) {
	var upstreamHeaders http.Header
	upstream := headerCapturingUpstream(t, &upstreamHeaders)
	logPath := t.TempDir() + "/a.jsonl"
	h := headersTestHandler(t, upstream.URL, logPath)

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_lésen","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d, want 200", rec.Code)
	}
	want := "=?base64?" + base64.StdEncoding.EncodeToString([]byte("fs_lésen")) + "?="
	if got := upstreamHeaders.Get("Mcp-Name"); got != want {
		t.Fatalf("upstream Mcp-Name=%q, want sentinel %q", got, want)
	}
}

func TestProxy_decodesIdentityGzipContentEncoding(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		_, _ = gz.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
		_ = gz.Close()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "identity, gzip")
		_, _ = w.Write(buf.Bytes())
	}))
	t.Cleanup(upstream.Close)

	logPath := t.TempDir() + "/a.jsonl"
	h := headersTestHandler(t, upstream.URL, logPath)
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s, want 200 for Content-Encoding: identity, gzip", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"text":"ok"`) {
		t.Fatalf("expected gunzipped JSON response, got %s", rec.Body.String())
	}
}
