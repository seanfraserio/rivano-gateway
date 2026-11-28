package toolindex

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// flappingServer returns an httptest.Server that fails the first N requests
// then succeeds with an empty tools list. Used to drive the negative cache
// through a failure → backoff → recovery cycle.
func flappingServer(t *testing.T, failFirst int) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := calls.Add(1)
		if int64(n) <= int64(failFirst) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`))
	}))
	t.Cleanup(s.Close)
	return s, &calls
}

func TestRefresher_NegativeCacheSkipsAfterFailure(t *testing.T) {
	srv, calls := flappingServer(t, 1000) // always fails for this test
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "flap", URL: srv.URL}}, time.Hour)
	// Shorten backoff so we don't sleep forever in tests; explicitly pin
	// the clock so we can advance it.
	frozen := time.Unix(1_700_000_000, 0)
	r.failureInitialBackoff = 1 * time.Second
	r.failureMaxBackoff = 10 * time.Second
	r.now = func() time.Time { return frozen }

	ctx := context.Background()
	// First call: tries the upstream, records failure (all-fail → error).
	if err := r.RefreshOnce(ctx); err == nil {
		t.Fatalf("expected error on all-fail cycle")
	}
	first := calls.Load()
	if first != 1 {
		t.Fatalf("expected 1 server call, got %d", first)
	}
	// Second call (still within backoff window): should skip → no new
	// server call, no error (nothing was attempted, previous data stands).
	if err := r.RefreshOnce(ctx); err != nil {
		t.Fatalf("expected nil err when everything is backed off, got %v", err)
	}
	if calls.Load() != first {
		t.Fatalf("expected backed-off upstream to be skipped; server call count moved %d -> %d", first, calls.Load())
	}
	stats := r.Stats()
	if stats.Skipped != 1 {
		t.Fatalf("expected Stats.Skipped=1, got %d", stats.Skipped)
	}
	if len(stats.Backoffs) != 1 || stats.Backoffs[0].Name != "flap" {
		t.Fatalf("expected one backoff entry for 'flap', got %+v", stats.Backoffs)
	}
}

func TestRefresher_NegativeCacheBackoffExponential(t *testing.T) {
	srv, _ := flappingServer(t, 1000)
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "flap", URL: srv.URL}}, time.Hour)
	frozen := time.Unix(1_700_000_000, 0)
	r.failureInitialBackoff = 10 * time.Second
	r.failureMaxBackoff = 5 * time.Minute
	r.now = func() time.Time { return frozen }

	ctx := context.Background()
	// First failure → backoff 10s.
	_ = r.RefreshOnce(ctx)
	b1 := r.Stats().Backoffs[0].NextAttempt.Sub(frozen)
	// Advance past first backoff so the next refresh actually attempts.
	frozen = frozen.Add(11 * time.Second)
	_ = r.RefreshOnce(ctx)
	b2 := r.Stats().Backoffs[0].NextAttempt.Sub(frozen)
	frozen = frozen.Add(b2 + time.Second)
	_ = r.RefreshOnce(ctx)
	b3 := r.Stats().Backoffs[0].NextAttempt.Sub(frozen)

	if !(b1 < b2 && b2 < b3) {
		t.Fatalf("expected exponential growth b1<b2<b3, got %s, %s, %s", b1, b2, b3)
	}
}

func TestRefresher_SuccessClearsBackoff(t *testing.T) {
	srv, _ := flappingServer(t, 1) // fail once, then succeed forever
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "flap", URL: srv.URL}}, time.Hour)
	r.failureInitialBackoff = 1 * time.Millisecond // so we don't have to advance the clock for retry
	r.failureMaxBackoff = 1 * time.Millisecond

	ctx := context.Background()
	_ = r.RefreshOnce(ctx) // failure → backoff
	if len(r.Stats().Backoffs) == 0 {
		t.Fatalf("expected backoff after first-cycle failure")
	}
	time.Sleep(5 * time.Millisecond)
	if err := r.RefreshOnce(ctx); err != nil {
		t.Fatalf("expected second cycle to succeed: %v", err)
	}
	if len(r.Stats().Backoffs) != 0 {
		t.Fatalf("expected backoff cleared after success, got %+v", r.Stats().Backoffs)
	}
}

func TestRefresher_BackoffCappedAtMax(t *testing.T) {
	srv, _ := flappingServer(t, 1000)
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "flap", URL: srv.URL}}, time.Hour)
	frozen := time.Unix(1_700_000_000, 0)
	r.failureInitialBackoff = 10 * time.Second
	r.failureMaxBackoff = 30 * time.Second
	r.now = func() time.Time { return frozen }

	ctx := context.Background()
	// Hammer the failure path; backoff should saturate at 30s.
	for i := 0; i < 10; i++ {
		_ = r.RefreshOnce(ctx)
		// Advance past the current backoff so the next call actually tries.
		frozen = frozen.Add(r.Stats().Backoffs[0].NextAttempt.Sub(frozen) + time.Second)
	}
	final := r.Stats().Backoffs[0].NextAttempt.Sub(frozen.Add(-time.Second))
	if final > r.failureMaxBackoff+time.Second {
		t.Fatalf("backoff exceeded cap: got %s, cap %s", final, r.failureMaxBackoff)
	}
}

// TestRefresher_PartialFailureKeepsHealthyUpstream proves that one upstream
// failing doesn't block the healthy one — the merged index gets the healthy
// upstream's tools, and the failed upstream goes into backoff.
func TestRefresher_PartialFailureKeepsHealthyUpstream(t *testing.T) {
	bad, _ := flappingServer(t, 1000)
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"healthy_tool"}]}}`))
	}))
	defer good.Close()

	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{
		{Name: "bad", URL: bad.URL},
		{Name: "good", URL: good.URL},
	}, time.Hour)
	r.failureInitialBackoff = 100 * time.Millisecond
	r.failureMaxBackoff = 100 * time.Millisecond

	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatalf("expected nil err on partial success: %v", err)
	}
	if idx.Len() != 1 {
		t.Fatalf("expected 1 tool from healthy upstream, got %d", idx.Len())
	}
	stats := r.Stats()
	if len(stats.Backoffs) != 1 || stats.Backoffs[0].Name != "bad" {
		t.Fatalf("expected one backoff entry for 'bad', got %+v", stats.Backoffs)
	}
}

func TestRefresher_NextDelayRespectsBackoffAfterFreshUpstreamFails(t *testing.T) {
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ttlMs":5000,"tools":[{"name":"t1"}]}}`))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	idx := New()
	const interval = time.Minute
	r := NewRefresher(idx, []UpstreamSpec{{Name: "flap", URL: srv.URL}}, interval)
	frozen := time.Unix(1_700_000_000, 0)
	r.failureInitialBackoff = 30 * time.Second
	r.failureMaxBackoff = 5 * time.Minute
	r.now = func() time.Time { return frozen }

	ctx := context.Background()
	if err := r.RefreshOnce(ctx); err != nil {
		t.Fatalf("initial RefreshOnce: %v", err)
	}
	if d := r.nextDelay(); d != 5*time.Second {
		t.Fatalf("nextDelay while fresh=%v, want 5s", d)
	}

	// Advance past the 5s ttl so the next cycle attempts a fetch and fails.
	frozen = frozen.Add(6 * time.Second)
	if err := r.RefreshOnce(ctx); err == nil {
		t.Fatalf("expected error when upstream failed")
	}

	// Stale freshUntil must not clamp nextDelay to 1s while in backoff.
	if d := r.nextDelay(); d != interval {
		t.Fatalf("nextDelay in backoff=%v, want %v (must not busy-loop at 1s)", d, interval)
	}
}
