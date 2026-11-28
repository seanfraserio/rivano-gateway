package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"github.com/seanfraserio/rivano-gateway/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// A barrier has a bounded wait on both sides, and cleanup always releases it.
type requestBarrier struct {
	reached, release chan struct{}
	once             sync.Once
}

func newRequestBarrier(t *testing.T) *requestBarrier {
	t.Helper()
	b := &requestBarrier{reached: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(b.open)
	return b
}
func (b *requestBarrier) open() { b.once.Do(func() { close(b.release) }) }
func (b *requestBarrier) pause(ctx context.Context) {
	close(b.reached)
	select {
	case <-b.release:
	case <-ctx.Done():
	}
}
func (b *requestBarrier) wait(t *testing.T, ctx context.Context) {
	t.Helper()
	select {
	case <-b.reached:
	case <-ctx.Done():
		t.Fatal("request did not reach barrier:", ctx.Err())
	}
}
func asyncRequest(h *Handler, req *http.Request) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { rr := httptest.NewRecorder(); h.ServeHTTP(rr, req); done <- rr }()
	return done
}
func awaitResponse(t *testing.T, ctx context.Context, done <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case rr := <-done:
		return rr
	case <-ctx.Done():
		t.Fatal("request did not complete:", ctx.Err())
		return nil
	}
}
func snapshotEngine(t *testing.T, rules []config.Rule) *policy.Engine {
	t.Helper()
	e, err := policy.NewEngine(rules)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRuntimeSnapshotPinsResponsePolicy(t *testing.T) {
	for _, transport := range []string{"json", "sse"} {
		t.Run(transport, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			barrier := newRequestBarrier(t)
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				barrier.pause(r.Context())
				payload := `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"PRIVATE_MARKER"}]}}`
				if transport == "sse" {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "data: "+payload+"\n\n")
				} else {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, payload)
				}
			}))
			t.Cleanup(up.Close)
			// Release before server cleanup even if a test assertion fails.
			t.Cleanup(barrier.open)
			h, _ := buildHandlerWithSSE(t, up.URL, []config.Rule{{ID: "old-redact", Action: "redact", When: config.Match{Direction: "server_to_client"}, Redact: []config.RedactRule{{Regex: "PRIVATE_MARKER", Replacement: "MASKED"}}}})
			req := mustToolCall(t, "fs_read").WithContext(ctx)
			done := asyncRequest(h, req)
			barrier.wait(t, ctx)
			h.SwapEngine(snapshotEngine(t, nil))
			barrier.open()
			rr := awaitResponse(t, ctx, done)
			if strings.Contains(rr.Body.String(), "PRIVATE_MARKER") || !strings.Contains(rr.Body.String(), "MASKED") {
				t.Fatalf("in-flight response lost old policy: %s", rr.Body.String())
			}
		})
	}
}

type barrierTracer struct {
	trace.Tracer
	barrier    *requestBarrier
	onDecision bool
}

func (t barrierTracer) Start(ctx context.Context, name string, opts ...trace.SpanStartOption) (context.Context, trace.Span) {
	ctx, span := t.Tracer.Start(ctx, name, opts...)
	if !t.onDecision {
		t.barrier.pause(ctx)
		return ctx, span
	}
	return ctx, &barrierSpan{Span: span, barrier: t.barrier, ctx: ctx}
}

type barrierSpan struct {
	trace.Span
	barrier *requestBarrier
	ctx     context.Context
	once    sync.Once
}

func (s *barrierSpan) SetAttributes(attrs ...attribute.KeyValue) {
	for _, a := range attrs {
		if string(a.Key) == telemetry.AttrPolicyDecision {
			s.once.Do(func() { s.barrier.pause(s.ctx) })
		}
	}
	s.Span.SetAttributes(attrs...)
}

func TestRuntimeSnapshotPinsGuardrailRegistry(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var oldHits, newHits atomic.Int64
	oldEndpoint := guardrailTestEndpoint(t, &oldHits)
	newEndpoint := guardrailTestEndpoint(t, &newHits)
	up := newJSONUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	h, _ := buildHandlerWithSSE(t, up.URL, []config.Rule{{ID: "old-guardrail", Action: "guardrail", Guardrail: "g", When: config.Match{Direction: "client_to_server"}}})
	h.SwapGuardrails(guardrailRegistryFor(t, oldEndpoint.URL))
	barrier := newRequestBarrier(t)
	h.tracer = barrierTracer{Tracer: h.tracer, barrier: barrier, onDecision: true}
	done := asyncRequest(h, mustToolCall(t, "fs_read").WithContext(ctx))
	barrier.wait(t, ctx) // the old engine has selected its guardrail
	h.SwapRuntime(Runtime{Engine: snapshotEngine(t, nil), Guardrails: guardrailRegistryFor(t, newEndpoint.URL)}, nil)
	barrier.open()
	rr := awaitResponse(t, ctx, done)
	if rr.Code != 200 || oldHits.Load() != 1 || newHits.Load() != 0 {
		t.Fatalf("guardrail/engine mixed: status=%d old=%d new=%d", rr.Code, oldHits.Load(), newHits.Load())
	}
}

func TestRuntimeSnapshotPinsAuthenticationAndPolicy(t *testing.T) {
	up := newJSONUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	h, _ := buildHandlerWithSSE(t, up.URL, []config.Rule{{ID: "old-deny", Action: "deny"}})
	oldStore, err := auth.NewStore([]auth.KeyConfig{{ID: "old-key", Hash: mustAuthHash(t, "test-key")}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	h.SwapAuthStore(oldStore)
	barrier := newRequestBarrier(t)
	h.tracer = barrierTracer{Tracer: h.tracer, barrier: barrier}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := mustToolCall(t, "fs_read").WithContext(ctx)
	req.Header.Set("Authorization", "Bearer test-key")
	done := asyncRequest(h, req)
	barrier.wait(t, ctx) // old authentication has succeeded, before policy
	h.SwapRuntime(Runtime{Engine: snapshotEngine(t, nil)}, nil)
	barrier.open()
	rr := awaitResponse(t, ctx, done)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("old authentication combined with new policy: status=%d body=%s", rr.Code, rr.Body.String())
	}
}

type barrierBody struct {
	io.Reader
	barrier *requestBarrier
	ctx     context.Context
	once    sync.Once
}

func (r *barrierBody) Read(p []byte) (int, error) {
	r.once.Do(func() { r.barrier.pause(r.ctx) })
	return r.Reader.Read(p)
}
func (*barrierBody) Close() error { return nil }

func TestRuntimeSnapshotCapturedBeforeBodyRead(t *testing.T) {
	up := newJSONUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	h, _ := buildHandlerWithSSE(t, up.URL, nil)
	oldStore, err := auth.NewStore([]auth.KeyConfig{{ID: "old", Hash: mustAuthHash(t, "test-key")}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	newStore, err := auth.NewStore([]auth.KeyConfig{{ID: "new", Hash: mustAuthHash(t, "new-test-key")}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	var oldCleaned, newCleaned atomic.Int64
	h.SwapRuntime(Runtime{Engine: snapshotEngine(t, nil), AuthStore: oldStore}, func() { oldCleaned.Add(1) })
	t.Cleanup(h.Close)
	barrier := newRequestBarrier(t)
	// Bound the exchange, not the setup of two production-cost Argon2 hashes.
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req := mustToolCall(t, "fs_read").WithContext(ctx)
	req.Body = &barrierBody{Reader: req.Body, barrier: barrier, ctx: ctx}
	req.Header.Set("Authorization", "Bearer test-key")
	done := asyncRequest(h, req)
	barrier.wait(t, ctx)
	h.SwapRuntime(Runtime{Engine: snapshotEngine(t, nil), AuthStore: newStore}, func() { newCleaned.Add(1) })
	if oldCleaned.Load() != 0 {
		t.Error("old workers retired while request still needs authentication")
	}
	barrier.open()
	rr := awaitResponse(t, ctx, done)
	if rr.Code != 200 {
		t.Errorf("old request used replacement credentials: status=%d", rr.Code)
	}
	if oldCleaned.Load() != 1 || newCleaned.Load() != 0 {
		t.Errorf("cleanup old=%d new=%d", oldCleaned.Load(), newCleaned.Load())
	}
	next := httptest.NewRecorder()
	h.ServeHTTP(next, mustToolCall(t, "fs_read").WithContext(ctx))
	if next.Code != 401 {
		t.Errorf("replacement auth is not live: status=%d", next.Code)
	}
	h.Close()
	h.Close()
	if newCleaned.Load() != 1 {
		t.Errorf("new workers cleaned %d times", newCleaned.Load())
	}
}

func TestRuntimePublicationCannotMixAuthAndPolicy(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	up := newJSONUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	h, _ := buildHandlerWithSSE(t, up.URL, nil)
	store, err := auth.NewStore([]auth.KeyConfig{{ID: "required", Hash: mustAuthHash(t, "test-key")}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// Both generations deny an unauthenticated caller. A torn publication
	// combining the allow engine with disabled auth would allow that caller.
	a := Runtime{Engine: snapshotEngine(t, []config.Rule{{ID: "deny", Action: "deny"}})}
	b := Runtime{Engine: snapshotEngine(t, nil), AuthStore: store}
	h.SwapRuntime(a, nil)
	t.Cleanup(h.Close)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			h.SwapRuntime(b, nil)
			h.SwapRuntime(a, nil)
		}
	})
	for range 4 {
		wg.Go(func() {
			for range 50 {
				req := httptest.NewRequestWithContext(ctx, "POST", "/mcp", strings.NewReader(toolsCallBody))
				rr := httptest.NewRecorder()
				h.ServeHTTP(rr, req)
				if rr.Code != 401 && rr.Code != 403 {
					t.Errorf("mixed generation allowed caller: status=%d", rr.Code)
				}
			}
		})
	}
	wg.Wait()
}

func TestRuntimeIndividualSwapRetainsWorkerOwnership(t *testing.T) {
	var cleaned atomic.Int64
	h := NewHandler(Deps{Engine: snapshotEngine(t, nil), RuntimeCleanup: func() { cleaned.Add(1) }})
	_, release := h.acquireRuntime()
	h.SwapEngine(snapshotEngine(t, nil))
	h.Close()
	if cleaned.Load() != 0 {
		t.Fatal("individual swap lost in-flight resource ownership")
	}
	release()
	if cleaned.Load() != 1 {
		t.Fatalf("cleanup count=%d want 1", cleaned.Load())
	}
}
