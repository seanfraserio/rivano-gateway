package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

// An upstream response must answer the request the client actually sent: its
// id has to be present and equal to the request id. Otherwise the client's
// real request stays pending while it receives somebody else's result.

func TestSameJSONRPCID(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"1", "1", true},
		{"1", "1.0", true},
		{"1", "1e0", true},
		{"1", " 1 ", true},
		{"1", "2", false},
		{"1", "1.5", false},
		{"1", `"1"`, false}, // number vs string differ
		{`"1"`, `"1"`, true},
		{`"a"`, `"a"`, true}, // escape spellings decode to one string
		{`"a"`, `"b"`, false},
		{"null", "null", true},
		{"null", "0", false},
		{"null", `"null"`, false},
		{"", "", true}, // both absent (notification)
		{"", "1", false},
		{"1", "", false},
		{"9007199254740993", "9007199254740992", false}, // no float64 merging
		{"1e999999999999", "1", false},                  // pathological exponent stays cheap
		{"true", "true", false},                         // not a valid id scalar
		{"{}", "{}", false},
		{"-", "-", false},
	}
	for _, tc := range cases {
		if got := sameJSONRPCID(json.RawMessage(tc.a), json.RawMessage(tc.b)); got != tc.want {
			t.Errorf("sameJSONRPCID(%q, %q)=%v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func idRig(t *testing.T, upstreamHandler http.HandlerFunc) (*Handler, *audit.Logger, string) {
	t.Helper()
	up := httptest.NewServer(upstreamHandler)
	t.Cleanup(up.Close)
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(auditPath, 1, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	eng, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"up": up.URL},
		DefaultUpstream: "up",
	})
	return h, logger, auditPath
}

func postBody(h *Handler, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	return rec
}

func TestProxy_JSONResponseIDMustMatchRequest(t *testing.T) {
	const req = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	invalid := `{"jsonrpc":"2.0","error":{"code":-32002,"message":"invalid_upstream_protocol"}}`
	for _, tc := range []struct {
		name, resp string
		ok         bool
	}{
		{"matching id", `{"jsonrpc":"2.0","id":7,"result":{}}`, true},
		{"numerically equal id", `{"jsonrpc":"2.0","id":7.0,"result":{}}`, true},
		{"different id", `{"jsonrpc":"2.0","id":8,"result":{}}`, false},
		{"string id vs number", `{"jsonrpc":"2.0","id":"7","result":{}}`, false},
		{"missing id", `{"jsonrpc":"2.0","result":{}}`, false},
		{"null id", `{"jsonrpc":"2.0","id":null,"result":{}}`, false},
		{"missing id error", `{"jsonrpc":"2.0","error":{"code":-32000,"message":"x"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, logger, auditPath := idRig(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.resp)
			})
			rec := postBody(h, req)
			logger.Sync()
			lines := readAuditLines(t, auditPath)
			if len(lines) != 1 {
				t.Fatalf("audit lines=%d, want 1", len(lines))
			}
			if tc.ok {
				if rec.Code != 200 || rec.Body.String() != tc.resp {
					t.Fatalf("status=%d body=%s, want 200 %s", rec.Code, rec.Body, tc.resp)
				}
				return
			}
			if rec.Code != http.StatusBadGateway || rec.Body.String() != invalid {
				t.Fatalf("status=%d body=%s, want 502 %s", rec.Code, rec.Body, invalid)
			}
			if lines[0].Action != "reject" || lines[0].ErrorKind != "invalid_upstream_protocol" {
				t.Errorf("audit=(%q, %q), want (reject, invalid_upstream_protocol)", lines[0].Action, lines[0].ErrorKind)
			}
		})
	}

	t.Run("notification needs no response id", func(t *testing.T) {
		h, _, _ := idRig(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusAccepted)
		})
		rec := postBody(h, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status=%d, want 202; body=%s", rec.Code, rec.Body)
		}
	})
}

func TestProxy_SSEResponseFrameIDMustMatchRequest(t *testing.T) {
	const req = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	frame := func(data string) string { return "event: message\ndata: " + data + "\n\n" }
	notification := `{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"progress"}}`
	serverRequest := `{"jsonrpc":"2.0","id":99,"method":"ping"}`

	for _, bad := range []struct{ name, data string }{
		{"different id", `{"jsonrpc":"2.0","id":8,"result":{"leak":"other-result"}}`},
		{"missing id", `{"jsonrpc":"2.0","result":{"leak":"other-result"}}`},
		{"null id", `{"jsonrpc":"2.0","id":null,"result":{"leak":"other-result"}}`},
		{"string id vs number", `{"jsonrpc":"2.0","id":"7","result":{"leak":"other-result"}}`},
	} {
		t.Run(bad.name, func(t *testing.T) {
			stream := frame(notification) + frame(bad.data) + frame(serverRequest)
			h, logger, auditPath := idRig(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, stream)
			})
			rec := postBody(h, req)
			logger.Sync()
			out := rec.Body.String()
			if strings.Contains(out, "other-result") {
				t.Fatalf("uncorrelated response frame was forwarded: %q", out)
			}
			// Server-initiated notifications and requests are unaffected.
			if !strings.Contains(out, "notifications/message") || !strings.Contains(out, `"method":"ping"`) {
				t.Fatalf("notification/request frames must still pass: %q", out)
			}
			var denied []audit.Entry
			for _, e := range readAuditLines(t, auditPath) {
				if e.Action == "deny_frame" {
					denied = append(denied, e)
				}
			}
			if len(denied) != 1 || denied[0].ErrorKind != "invalid_upstream_protocol" {
				t.Fatalf("deny_frame audit lines=%+v, want exactly one invalid_upstream_protocol", denied)
			}
		})
	}

	t.Run("matching response frame is forwarded", func(t *testing.T) {
		resp := `{"jsonrpc":"2.0","id":7,"result":{"ok":"yes"}}`
		stream := frame(notification) + frame(resp)
		h, _, _ := idRig(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, stream)
		})
		out := postBody(h, req).Body.String()
		if !strings.Contains(out, resp) {
			t.Fatalf("matching response frame missing: %q", out)
		}
	})

	t.Run("wrong id then right id", func(t *testing.T) {
		// A rejected frame is not "the" response: a later correct one still
		// completes the request.
		good := `{"jsonrpc":"2.0","id":7,"result":{"ok":"yes"}}`
		stream := frame(`{"jsonrpc":"2.0","id":8,"result":{"leak":"other-result"}}`) + frame(good)
		h, _, _ := idRig(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, stream)
		})
		out := postBody(h, req).Body.String()
		if strings.Contains(out, "other-result") || !strings.Contains(out, good) {
			t.Fatalf("want only the correlated response, got %q", out)
		}
	})
}
