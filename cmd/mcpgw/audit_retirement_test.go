package main

import (
	"context"
	"github.com/seanfraserio/rivano-gateway/internal/audit/sinks"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type changingDropReporter struct{ n atomic.Uint64 }

type asyncDropReporter struct {
	changingDropReporter
	done chan struct{}
}

func (r *asyncDropReporter) ShutdownDone() <-chan struct{} { return r.done }

func TestReadinessCompactsLateRetirementWithoutLosingConcurrentReload(t *testing.T) {
	old := &asyncDropReporter{done: make(chan struct{})}
	completed := func(n uint64) *asyncDropReporter {
		r := &asyncDropReporter{done: make(chan struct{})}
		r.n.Store(n)
		close(r.done)
		return r
	}
	var state atomic.Pointer[auditSinkReadiness]
	state.Store((&auditSinkReadiness{active: old}).withActive(completed(3)))
	watchAuditRetirement(&state, old.done)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 64 {
			next := completed(1)
			for {
				current := state.Load()
				if state.CompareAndSwap(current, current.withActive(next)) {
					break
				}
			}
		}
	}()
	old.n.Store(7)
	close(old.done)
	wg.Wait()
	deadline := time.After(time.Second)
	for len(state.Load().retiring) != 0 {
		select {
		case <-deadline:
			t.Fatal("completed reporter retained without another reload")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if got := state.Load().total(); got != 7+3+64 {
		t.Fatalf("total=%d, want late drops plus concurrent reload totals", got)
	}
}

func TestReadinessReleasesCompletedManagers(t *testing.T) {
	state := &auditSinkReadiness{}
	for range 128 {
		m, err := sinks.NewManager(nil)
		if err != nil {
			t.Fatal(err)
		}
		state = state.withActive(m)
		if err := m.Shutdown(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	state = state.withActive(fixedDropReporter(0))
	if len(state.retiring) != 0 {
		t.Fatalf("retained %d completed managers", len(state.retiring))
	}
	if got := state.total(); got != 0 {
		t.Fatalf("total=%d", got)
	}
}

func (r *changingDropReporter) DroppedRecords() uint64 { return r.n.Load() }
func TestReadinessIncludesDropsDuringRetirement(t *testing.T) {
	old := &changingDropReporter{}
	state := (&auditSinkReadiness{active: old}).withActive(fixedDropReporter(3))
	old.n.Add(7) // final failed flush/Close happens after publication
	if got := state.total(); got != 10 {
		t.Fatalf("lifetime drops=%d, want 10 including final retired drops", got)
	}
	state = state.withActive(fixedDropReporter(2))
	if got := state.total(); got != 12 {
		t.Fatalf("second retirement drops=%d, want 12", got)
	}
}
