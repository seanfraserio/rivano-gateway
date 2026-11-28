package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// fakeShutdowner simulates http.Server.Shutdown: it records whether the drain
// flag was already set when called, and blocks for blockFor unless the grace
// context expires first (in which case it returns the context error, mirroring
// http.Server.Shutdown's behavior when in-flight work outlives the deadline).
type fakeShutdowner struct {
	drain       *atomic.Bool
	called      bool
	drainAtCall bool
	blockFor    time.Duration
}

func (f *fakeShutdowner) Shutdown(ctx context.Context) error {
	f.called = true
	f.drainAtCall = f.drain.Load()
	select {
	case <-time.After(f.blockFor):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TestShutdown_TwoStageDrainPreservesInFlight verifies the drain flag is set
// (so the LB removes the replica) BEFORE Shutdown is called, and that in-flight
// work completing within grace yields a clean (nil) shutdown.
func TestShutdown_TwoStageDrainPreservesInFlight(t *testing.T) {
	var drain atomic.Bool
	f := &fakeShutdowner{drain: &drain, blockFor: 10 * time.Millisecond}

	if err := drainAndShutdown(f, &drain, 0, time.Second); err != nil {
		t.Fatalf("drainAndShutdown: %v", err)
	}
	if !f.called {
		t.Fatal("Shutdown was not called")
	}
	if !f.drainAtCall {
		t.Error("drain flag must be set before Shutdown so /readyz fails first and the LB stops routing")
	}
	if !drain.Load() {
		t.Error("drain flag should remain set after drain")
	}
}

// TestShutdown_CutsOffAfterGraceTimeout verifies that in-flight work outliving
// the grace deadline surfaces context.DeadlineExceeded (the connection is cut).
func TestShutdown_CutsOffAfterGraceTimeout(t *testing.T) {
	var drain atomic.Bool
	f := &fakeShutdowner{drain: &drain, blockFor: time.Second}

	err := drainAndShutdown(f, &drain, 0, 10*time.Millisecond)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
}

// TestShutdown_DrainWindowElapses verifies the drain-signal window branch runs
// and still completes cleanly.
func TestShutdown_DrainWindowElapses(t *testing.T) {
	var drain atomic.Bool
	f := &fakeShutdowner{drain: &drain, blockFor: 0}

	if err := drainAndShutdown(f, &drain, 20*time.Millisecond, time.Second); err != nil {
		t.Fatalf("drainAndShutdown: %v", err)
	}
	if !f.drainAtCall {
		t.Error("drain flag must be set during the drain window, before Shutdown")
	}
}

// TestReadyz_503DuringDrain verifies a draining gateway reports not-ready even
// during shutdown, so the LB removes it from rotation.
func TestReadyz_503DuringDrain(t *testing.T) {
	rec := httptest.NewRecorder()
	writeReadyz(rec, true, nil, 0)
	if rec.Code != 503 {
		t.Errorf("status = %d, want 503 while draining", rec.Code)
	}
}
