package main

import (
	"context"
	"errors"
	"sync/atomic"
	"time"
)

// auditCleanupBudget is shared by reload/runtime teardown and audit/telemetry
// finalization after HTTP draining, not a separate allowance per component.
const auditCleanupBudget = 30 * time.Second

type shutdownServer interface {
	shutdowner
	Close() error
}

// shutdownLifecycle uses one caller-owned deadline for every shutdown stage.
// finalize must honor that context; no phase receives a fresh cleanup budget.
func shutdownLifecycle(ctx context.Context, srv shutdownServer, drain *atomic.Bool, window, grace time.Duration, reloadDone <-chan struct{}, finalize func(context.Context)) error {
	drain.Store(true)
	timer := time.NewTimer(window)
	select {
	case <-timer.C:
	case <-ctx.Done():
	}
	timer.Stop()
	httpCtx, cancel := context.WithTimeout(ctx, grace)
	err := srv.Shutdown(httpCtx)
	cancel()
	if err != nil {
		err = errors.Join(err, srv.Close())
	}
	select {
	case <-reloadDone:
	case <-ctx.Done():
		err = errors.Join(err, ctx.Err())
	}
	finalize(ctx)
	return err
}

// shutdowner is the subset of *http.Server used by the drain path, extracted so
// the two-stage drain is unit-testable without binding a real listener.
type shutdowner interface {
	Shutdown(ctx context.Context) error
}

// drainAndShutdown performs the two-stage graceful drain on SIGTERM/SIGINT:
//
//	Stage 1 — flip drain to true so /readyz returns 503 and the load balancer
//	          stops routing new traffic, then wait window for it to observe that.
//	Stage 2 — call srv.Shutdown with a grace deadline to drain in-flight
//	          requests (notably long-lived SSE streams).
//
// It returns the Shutdown error: nil on a clean drain, or context.DeadlineExceeded
// if in-flight work outlived grace. window=0 skips the wait, preserving the
// historical single-stage behavior.
func drainAndShutdown(srv shutdowner, drain *atomic.Bool, window, grace time.Duration) error {
	drain.Store(true)
	if window > 0 {
		time.Sleep(window)
	}
	ctx, cancel := context.WithTimeout(context.Background(), grace)
	defer cancel()
	return srv.Shutdown(ctx)
}
