package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace"
)

// A mid-stream scanner error (here: a frame exceeding the configured cap) must
// not silently truncate a 200 response. The client should receive a terminal
// "event: error" frame and the call should report error_kind=sse_truncated so
// the final audit line records the truncation (COR-1). The cap is honored from
// the maxFrameBytes argument rather than a hardcoded 1 MiB (COR-2).
func TestStreamSSEWithPolicy_TruncationSurfacesErrorEvent(t *testing.T) {
	oversize := strings.Repeat("x", 4096)
	upstream := "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n" +
		"data: " + oversize + "\n\n"
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(upstream)),
	}
	eng, _ := policy.NewEngine(nil)
	rec := httptest.NewRecorder()
	span := trace.SpanFromContext(context.Background()) // non-recording, safe

	errKind := streamSSEWithPolicy(rec, resp, sseStreamOpts{
		eng: eng, principal: "sess",
		auditFrame:    func(action, ruleID, ek, method, subID string, stripped int) {},
		span:          span,
		maxFrameBytes: 1024, // 1 KiB per-frame cap → the 4 KiB frame trips it
		inboundMethod: "tools/call",
	})

	if errKind != "sse_truncated" {
		t.Fatalf("errKind=%q, want sse_truncated", errKind)
	}
	if !strings.Contains(rec.Body.String(), "event: error") {
		t.Fatalf("client stream missing terminal error event; body=%q", rec.Body.String())
	}
}

// A clean stream returns an empty error_kind and forwards frames untouched.
func TestStreamSSEWithPolicy_CleanStreamNoError(t *testing.T) {
	upstream := "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n"
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(upstream)),
	}
	eng, _ := policy.NewEngine(nil)
	rec := httptest.NewRecorder()
	span := trace.SpanFromContext(context.Background())

	errKind := streamSSEWithPolicy(rec, resp, sseStreamOpts{
		eng: eng, principal: "sess",
		auditFrame:    func(action, ruleID, ek, method, subID string, stripped int) {},
		span:          span, // maxFrameBytes 0 → default cap
		inboundMethod: "tools/call",
	})

	if errKind != "" {
		t.Fatalf("errKind=%q, want empty (clean stream)", errKind)
	}
	if strings.Contains(rec.Body.String(), "event: error") {
		t.Fatalf("clean stream should not emit an error event; body=%q", rec.Body.String())
	}
}

// subscriptions/listen streams are long-lived: the 10k default frame cap that
// protects request streams would kill a healthy subscription channel. maxFrames
// overrides it per stream.
func TestStreamSSEWithPolicy_MaxFramesOverride(t *testing.T) {
	frame := "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/updated\",\"params\":{}}\n\n"
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(frame + frame + frame)),
	}
	eng, _ := policy.NewEngine(nil)
	rec := httptest.NewRecorder()
	span := trace.SpanFromContext(context.Background())

	errKind := streamSSEWithPolicy(rec, resp, sseStreamOpts{
		eng: eng, principal: "sess",
		auditFrame:    func(action, ruleID, ek, method, subID string, stripped int) {},
		span:          span,
		inboundMethod: "subscriptions/listen",
		maxFrames:     2,
	})
	if errKind != "sse_truncated" {
		t.Fatalf("errKind=%q, want sse_truncated (3 frames > cap 2)", errKind)
	}
}

// A listen stream whose upstream goes silent for longer than idleTimeout is
// cut: the body is closed, the client gets the terminal error event, and the
// outcome is reported as sse_truncated. Without this, an upstream that stops
// producing (but keeps the TCP connection open) pins a goroutine and an SSE
// response forever — the listen path deliberately has no overall client
// timeout.
func TestStreamSSEWithPolicy_IdleTimeoutCutsSilentStream(t *testing.T) {
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       pr,
	}
	eng, _ := policy.NewEngine(nil)
	rec := httptest.NewRecorder()
	span := trace.SpanFromContext(context.Background())

	go func() {
		pw.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/updated\",\"params\":{}}\n\n"))
		// ...then go silent forever. The idle watchdog must cut the stream.
	}()

	done := make(chan string, 1)
	go func() {
		done <- streamSSEWithPolicy(rec, resp, sseStreamOpts{
			eng: eng, principal: "sess",
			auditFrame:    func(action, ruleID, ek, method, subID string, stripped int) {},
			span:          span,
			inboundMethod: "subscriptions/listen",
			idleTimeout:   100 * time.Millisecond,
		})
	}()
	select {
	case errKind := <-done:
		if errKind != "sse_truncated" {
			t.Fatalf("errKind=%q, want sse_truncated (idle timeout)", errKind)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stream not cut by idle timeout within 5s")
	}
	if !strings.Contains(rec.Body.String(), "event: error") {
		t.Fatalf("client missing terminal error event; body=%q", rec.Body.String())
	}
}

// SSE comment keepalives (": ping") are consumed inside Scanner.Next without
// returning a frame. They must still count as liveness: an upstream with no
// events for longer than idleTimeout but heartbeating comments the whole time
// is healthy, and cutting it hands the client a spurious sse_truncated.
func TestStreamSSEWithPolicy_KeepaliveCommentsResetIdleWatchdog(t *testing.T) {
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       pr,
	}
	eng, _ := policy.NewEngine(nil)
	rec := httptest.NewRecorder()
	span := trace.SpanFromContext(context.Background())

	go func() {
		// Heartbeat comments every 50ms for 500ms — well past the 150ms idle
		// timeout — then a real frame, then a clean close.
		for i := 0; i < 10; i++ {
			if _, err := pw.Write([]byte(": keepalive\n")); err != nil {
				return // body was closed — the watchdog fired (test will fail)
			}
			time.Sleep(50 * time.Millisecond)
		}
		pw.Write([]byte("data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/resources/updated\",\"params\":{}}\n\n"))
		pw.Close()
	}()

	done := make(chan string, 1)
	go func() {
		done <- streamSSEWithPolicy(rec, resp, sseStreamOpts{
			eng: eng, principal: "sess",
			auditFrame:    func(action, ruleID, ek, method, subID string, stripped int) {},
			span:          span,
			inboundMethod: "subscriptions/listen",
			idleTimeout:   150 * time.Millisecond,
		})
	}()
	select {
	case errKind := <-done:
		if errKind != "" {
			t.Fatalf("errKind=%q, want clean end — keepalive comments must reset the idle watchdog", errKind)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stream did not finish within 5s")
	}
	if !strings.Contains(rec.Body.String(), "notifications/resources/updated") {
		t.Fatalf("frame after keepalives not forwarded; body=%q", rec.Body.String())
	}
}

// Synthesized response envelopes must carry the inbound request's params —
// mirroring the JSON response path — so params-dependent behavior
// (subscription-id audit tagging, claims/params matchers) is congruent
// across the two paths. Result frames have no params of their own; the
// request's params are the only source.
func TestStreamSSEWithPolicy_SynthesizedEnvelopeCarriesInboundParams(t *testing.T) {
	upstream := "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"resultType\":\"complete\"}}\n\n"
	resp := &http.Response{
		StatusCode: 200,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(upstream)),
	}
	// Deny the result frame so auditFrame fires (allowed frames audit only
	// at request scope) and the subscription-id tag is observable.
	eng, err := policy.NewEngineWithPolicy(config.PolicyConfig{
		DefaultAction: "allow",
		Rules: []config.Rule{{
			ID: "no-results", Action: "deny",
			When: config.Match{Direction: "server_to_client", Method: "subscriptions/listen"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	span := trace.SpanFromContext(context.Background())

	var gotSubID string
	errKind := streamSSEWithPolicy(rec, resp, sseStreamOpts{
		eng: eng, principal: "sess",
		auditFrame:    func(action, ruleID, ek, method, subID string, stripped int) { gotSubID = subID },
		span:          span,
		maxFrameBytes: 1 << 20,
		inboundMethod: "subscriptions/listen",
		inboundParams: []byte(`{"_meta":{"io.modelcontextprotocol/subscriptionId":"sub-1"}}`),
	})
	if errKind != "" {
		t.Fatalf("errKind=%q, want clean stream", errKind)
	}
	if gotSubID != "sub-1" {
		t.Fatalf("audited subscription_id=%q, want sub-1 (synthesized envelope must carry inbound params)", gotSubID)
	}
}
