package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

const listenBody = `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"subscribe":{"resourceSubscriptions":["file:///a"]}}}`

// subscriptions/listen response streams share the per-frame policy path.
// A deny rule drops matching notification frames, and audit lines carry the
// stream's subscription_id for correlation.
func TestProxy_ListenStreamFramesGovernedAndTagged(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte(`data: {"jsonrpc":"2.0","method":"notifications/resources/updated","params":{"uri":"file:///a","_meta":{"io.modelcontextprotocol/subscriptionId":"sub-1"}}}` + "\n\n"))
		w.Write([]byte(`data: {"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":"sub-1"}}}` + "\n\n"))
	}))
	t.Cleanup(upstream.Close)

	eng, err := policy.NewEngineWithPolicy(config.PolicyConfig{
		DefaultAction: "allow",
		Rules: []config.Rule{{
			ID:     "no-resource-updates",
			Action: "deny",
			When:   config.Match{Direction: "server_to_client", Method: "notifications/resources/updated"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	logPath := t.TempDir() + "/a.jsonl"
	logger, err := audit.NewLogger(logPath, 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"fs": upstream.URL},
		DefaultUpstream: "fs",
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(listenBody)))
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "resources/updated") {
		t.Fatalf("denied notification leaked: %s", body)
	}
	if !strings.Contains(body, "tools/list_changed") {
		t.Fatalf("allowed notification missing: %s", body)
	}

	lines := readAuditLines(t, logPath)
	var sawTaggedDeny bool
	for _, l := range lines {
		if l.Action == "deny_frame" && l.RuleID == "no-resource-updates" && l.SubscriptionID == "sub-1" {
			sawTaggedDeny = true
		}
	}
	if !sawTaggedDeny {
		t.Fatalf("no deny_frame with subscription_id=sub-1 in %+v", lines)
	}
}

// A listen request answered with NON-SSE headers falls to the buffered path,
// where listenHTTPClient's Timeout: 0 means io.ReadAll has no deadline of its
// own. The idle-timeout guard must cut an upstream that sends JSON headers
// and then hangs — otherwise the goroutine and connection are pinned forever.
func TestProxy_ListenNonSSEResponseBoundedByIdleTimeout(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		w.Write([]byte(`{"jsonrpc":`)) // partial body...
		w.(http.Flusher).Flush()
		select { // ...then hang, keeping the connection open
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(upstream.Close)

	eng, _ := policy.NewEngine(nil)
	logPath := t.TempDir() + "/a.jsonl"
	logger, err := audit.NewLogger(logPath, 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:                map[string]string{"fs": upstream.URL},
		DefaultUpstream:          "fs",
		SubscriptionsIdleTimeout: 150 * time.Millisecond,
	})

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(listenBody)))
		done <- rec
	}()
	select {
	case rec := <-done:
		if rec.Code != 502 || !strings.Contains(rec.Body.String(), "upstream_read") {
			t.Fatalf("status=%d body=%s, want 502 upstream_read", rec.Code, rec.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("hanging non-SSE listen response was not cut by the idle-timeout guard")
	}
}

// The listen stream must not run under the 60s general upstream client — it
// is long-lived by design. Everything else keeps the hard-timeout client.
func TestUpstreamClientFor(t *testing.T) {
	if c := upstreamClientFor("subscriptions/listen"); c != listenHTTPClient {
		t.Fatal("subscriptions/listen must use the no-overall-timeout listen client")
	}
	if c := upstreamClientFor("tools/call"); c != upstreamHTTPClient {
		t.Fatal("tools/call must use the standard 60s-timeout client")
	}
	if listenHTTPClient.Timeout != 0 {
		t.Fatalf("listen client Timeout=%v, want 0 (stream lifetime bounded by idle timeout instead)", listenHTTPClient.Timeout)
	}
}
