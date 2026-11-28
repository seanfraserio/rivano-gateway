package main

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type lifecycleServer struct {
	closed bool
	drain  *atomic.Bool
}

func (s *lifecycleServer) Shutdown(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
func (s *lifecycleServer) Close() error                       { s.closed = true; return nil }
func TestShutdownLifecycleSharesDeadlineWithReloadAndAudit(t *testing.T) {
	var draining atomic.Bool
	srv := &lifecycleServer{drain: &draining}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	reloadDone := make(chan struct{}) // simulate reload blocked by a destination
	finalized := false
	start := time.Now()
	err := shutdownLifecycle(ctx, srv, &draining, 5*time.Millisecond, 10*time.Millisecond, reloadDone, func(finalCtx context.Context) {
		finalized = true
		if finalCtx != ctx {
			t.Error("cleanup received a fresh budget instead of shared deadline")
		}
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error=%v, want deadline", err)
	}
	if !srv.closed || !draining.Load() || !finalized {
		t.Fatalf("closed=%v draining=%v finalized=%v", srv.closed, draining.Load(), finalized)
	}
	if time.Since(start) > 300*time.Millisecond {
		t.Fatal("shutdown was not bounded")
	}
}
