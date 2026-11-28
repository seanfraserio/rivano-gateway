package sinks

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestShutdownUnavailableDestinationIsBoundedAndCountsLoss(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	sink, err := NewWebhookSink(WebhookConfig{URL: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	m := &Manager{ctx: context.Background(), cancel: func() {}, sinks: []Sink{sink}}
	m.Push([]byte("record\n"))
	shutdown, ok := any(m).(interface{ Shutdown(context.Context) error })
	if !ok {
		t.Fatal("Manager lacks bounded Shutdown(context.Context)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_ = shutdown.Shutdown(ctx)
	if time.Since(start) > 300*time.Millisecond {
		t.Fatal("shutdown exceeded deadline")
	}
	// Allow the cancellation-aware HTTP client to finish the rejected batch.
	deadline := time.Now().Add(time.Second)
	for m.DroppedRecords() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if got := m.DroppedRecords(); got != 1 {
		t.Fatalf("abandoned records=%d, want 1", got)
	}
}
