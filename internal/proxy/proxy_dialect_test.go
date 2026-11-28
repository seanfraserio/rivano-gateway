package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"

	"go.opentelemetry.io/otel/trace/noop"
)

const metaVersionBody = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"%VER%"}}}`

func dialectTestHandler(t *testing.T, upstreamURL, logPath string, allowed []string) *Handler {
	t.Helper()
	eng, _ := policy.NewEngine(nil)
	logger, err := audit.NewLogger(logPath, 1<<20, false)
	if err != nil {
		t.Fatalf("audit logger: %v", err)
	}
	t.Cleanup(func() { logger.Close() })
	return NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:               map[string]string{"fs": upstreamURL},
		Routes:                  []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		AllowedProtocolVersions: allowed,
	})
}

func okUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`))
	}))
	t.Cleanup(s.Close)
	return s
}

func TestProxy_rejectsDisallowedProtocolVersion(t *testing.T) {
	upstream := okUpstream(t)
	logPath := t.TempDir() + "/a.jsonl"
	h := dialectTestHandler(t, upstream.URL, logPath, []string{"2026-07-28"})

	body := strings.ReplaceAll(metaVersionBody, "%VER%", "2025-11-25")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body)))

	if rec.Code != 400 {
		t.Fatalf("status=%d, want 400", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "-32022") || !strings.Contains(rec.Body.String(), "unsupported_protocol_version") {
		t.Fatalf("body=%s, want -32022 unsupported_protocol_version", rec.Body.String())
	}
	lines := readAuditLines(t, logPath)
	if len(lines) != 1 || lines[0].ErrorKind != "unsupported_protocol_version" {
		t.Fatalf("audit=%+v, want 1 line with error_kind=unsupported_protocol_version", lines)
	}
	if lines[0].ProtocolVersion != "2025-11-25" {
		t.Fatalf("audit protocol_version=%q, want 2025-11-25", lines[0].ProtocolVersion)
	}
}

func TestProxy_allowsListedProtocolVersion(t *testing.T) {
	upstream := okUpstream(t)
	logPath := t.TempDir() + "/a.jsonl"
	h := dialectTestHandler(t, upstream.URL, logPath, []string{"2026-07-28"})

	body := strings.ReplaceAll(metaVersionBody, "%VER%", "2026-07-28")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body)))

	if rec.Code != 200 {
		t.Fatalf("status=%d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	lines := readAuditLines(t, logPath)
	if len(lines) != 1 || lines[0].ProtocolVersion != "2026-07-28" {
		t.Fatalf("audit=%+v, want protocol_version=2026-07-28", lines)
	}
}

func TestProxy_noAllowlistAcceptsAnyVersionAndRecordsIt(t *testing.T) {
	upstream := okUpstream(t)
	logPath := t.TempDir() + "/a.jsonl"
	h := dialectTestHandler(t, upstream.URL, logPath, nil)

	body := strings.ReplaceAll(metaVersionBody, "%VER%", "2025-03-26")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body)))

	if rec.Code != 200 {
		t.Fatalf("status=%d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if lines := readAuditLines(t, logPath); lines[0].ProtocolVersion != "2025-03-26" {
		t.Fatalf("audit protocol_version=%q, want 2025-03-26", lines[0].ProtocolVersion)
	}
}

func TestProxy_headerVersionFallbackAndOmittedWhenAbsent(t *testing.T) {
	upstream := okUpstream(t)
	logPath := t.TempDir() + "/a.jsonl"
	h := dialectTestHandler(t, upstream.URL, logPath, nil)

	// Header-only client (legacy negotiation): version comes from the header.
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	h.ServeHTTP(httptest.NewRecorder(), req)

	// No version anywhere: field stays empty (omitted in JSONL).
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body)))

	lines := readAuditLines(t, logPath)
	if len(lines) != 2 {
		t.Fatalf("audit lines=%d, want 2", len(lines))
	}
	if lines[0].ProtocolVersion != "2025-11-25" {
		t.Fatalf("header fallback: protocol_version=%q, want 2025-11-25", lines[0].ProtocolVersion)
	}
	if lines[1].ProtocolVersion != "" {
		t.Fatalf("versionless: protocol_version=%q, want empty", lines[1].ProtocolVersion)
	}
}

func TestProxy_toollessStatelessMethodsRouteToDefaultUpstream(t *testing.T) {
	var gotMethods []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var env struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(b, &env)
		gotMethods = append(gotMethods, env.Method)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(upstream.Close)

	eng, _ := policy.NewEngine(nil)
	logger, _ := audit.NewLogger(t.TempDir()+"/a.jsonl", 1<<20, false)
	t.Cleanup(func() { logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"fs": upstream.URL},
		Routes:          []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "fs"}},
		DefaultUpstream: "fs",
	})

	for _, method := range []string{"server/discover", "subscriptions/listen", "tasks/get", "tasks/update", "tasks/cancel"} {
		body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":{}}`
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body)))
		if rec.Code != 200 {
			t.Fatalf("%s: status=%d body=%s, want 200 via default_upstream", method, rec.Code, rec.Body.String())
		}
	}
	if len(gotMethods) != 5 || gotMethods[0] != "server/discover" {
		t.Fatalf("upstream saw %v, want all 5 tool-less methods", gotMethods)
	}
}
