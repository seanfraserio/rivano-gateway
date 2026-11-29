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
	Shutdown(ctx context.Context) error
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
