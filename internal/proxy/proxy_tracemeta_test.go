package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

const incomingTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
const bodyWithTraceparent = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{},"_meta":{"traceparent":"00-` + incomingTraceID + `-00f067aa0ba902b7-01"}}}`

func traceMetaHandler(t *testing.T, upstreamURL string, trust bool) (*Handler, *tracetest.SpanRecorder) {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	t.Cleanup(func() { tp.Shutdown(t.Context()) })
	eng, _ := policy.NewEngine(nil)
	logger, err := audit.NewLogger(t.TempDir()+"/a.jsonl", 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: tp.Tracer("test"),
		Upstreams:                 map[string]string{"fs": upstreamURL},
		DefaultUpstream:           "fs",
		TrustIncomingTraceContext: trust,
	})
	return h, rec
}

func jsonUpstream(t *testing.T) (*httptest.Server, *[]byte) {
	t.Helper()
	var captured []byte
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","content":[]}}`))
	}))
	t.Cleanup(s.Close)
	return s, &captured
}

// SEP-414 + telemetry.trust_incoming_trace_context=true: the client's _meta
// traceparent parents the gateway's SERVER span, joining the caller's trace.
func TestProxy_TrustedTraceContextParentsSpan(t *testing.T) {
	upstream, _ := jsonUpstream(t)
	h, spans := traceMetaHandler(t, upstream.URL, true)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(bodyWithTraceparent)))
	if rec.Code != 200 {
		t.Fatalf("status=%d", rec.Code)
	}
	ended := spans.Ended()
	if len(ended) == 0 {
		t.Fatal("no spans recorded")
	}
	if got := ended[0].SpanContext().TraceID().String(); got != incomingTraceID {
		t.Fatalf("span trace id=%s, want incoming %s (client context trusted)", got, incomingTraceID)
	}
	if !ended[0].Parent().IsValid() {
		t.Fatal("span should have the client's span as remote parent")
	}
}

// Default (trust off): a client-supplied traceparent must NOT forge the
// gateway's trace lineage.
func TestProxy_UntrustedTraceContextIgnored(t *testing.T) {
	upstream, _ := jsonUpstream(t)
	h, spans := traceMetaHandler(t, upstream.URL, false)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(bodyWithTraceparent)))
	ended := spans.Ended()
	if len(ended) == 0 {
		t.Fatal("no spans recorded")
	}
	if got := ended[0].SpanContext().TraceID().String(); got == incomingTraceID {
		t.Fatal("client-supplied trace id must be ignored when trust is off")
	}
}

// The gateway injects ITS span context into the upstream body's _meta so the
// upstream's spans parent under the gateway (client→gateway→server traces).
func TestProxy_InjectsTraceMetaTowardUpstream(t *testing.T) {
	upstream, captured := jsonUpstream(t)
	h, spans := traceMetaHandler(t, upstream.URL, false)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody)))
	if rec.Code != 200 {
		t.Fatalf("status=%d", rec.Code)
	}
	var env struct {
		Params struct {
			Name string `json:"name"`
			Meta struct {
				Traceparent string `json:"traceparent"`
			} `json:"_meta"`
		} `json:"params"`
	}
	if err := json.Unmarshal(*captured, &env); err != nil {
		t.Fatalf("upstream body unparseable: %v\n%s", err, *captured)
	}
	if env.Params.Meta.Traceparent == "" {
		t.Fatalf("upstream body missing injected _meta.traceparent: %s", *captured)
	}
	ended := spans.Ended()
	if len(ended) == 0 {
		t.Fatal("no spans recorded")
	}
	wantTrace := ended[0].SpanContext().TraceID().String()
	if got := env.Params.Meta.Traceparent; len(got) < 35 || got[3:35] != wantTrace {
		t.Fatalf("injected traceparent %q does not carry gateway trace id %s", got, wantTrace)
	}
	if env.Params.Name != "fs_read" {
		t.Fatalf("injection corrupted params: %s", *captured)
	}
}
