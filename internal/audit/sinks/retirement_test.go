package sinks

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestRetirementCountsAbandonedRecords(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer server.Close()
	webhook, err := NewWebhookSink(WebhookConfig{URL: server.URL, Retry: RetryConfig{MaxAttempts: 1}})
	if err != nil {
		t.Fatal(err)
	}
	kafka, err := NewKafkaSink(KafkaConfig{Brokers: []string{"127.0.0.1:1"}, Topic: "audit"})
	if err != nil {
		t.Fatal(err)
	}
	for _, sink := range []Sink{webhook, newObjectSink("gcs", ObjectSinkConfig{}, &failingUploader{errors.New("offline")}), newObjectSink("s3", ObjectSinkConfig{}, &failingUploader{errors.New("offline")}), kafka} {
		t.Run(sink.Name(), func(t *testing.T) {
			if err := sink.Push([]byte("record\n")); err != nil {
				t.Fatal(err)
			}
			if sink.Name() != "kafka" {
				_ = sink.Flush(context.Background())
			}
			if err := sink.Close(); err != nil {
				t.Fatal(err)
			}
			if got := sink.(DropReporter).DroppedRecords(); got != 1 {
				t.Errorf("abandoned drops=%d, want 1", got)
			}
			if err := sink.Push([]byte("late\n")); err == nil {
				t.Error("closed sink accepted late push")
			}
			_ = sink.Close()
			if got := sink.(DropReporter).DroppedRecords(); got != 2 {
				t.Errorf("drops after late push and repeated close=%d, want 2", got)
			}
		})
	}
}

// A periodic delivery must inherit manager cancellation, not Background.
type cancellationSink struct {
	started chan struct{}
	once    sync.Once
}

func (*cancellationSink) Name() string      { return "blocked" }
func (*cancellationSink) Push([]byte) error { return nil }
func (s *cancellationSink) Flush(ctx context.Context) error {
	s.once.Do(func() { close(s.started) })
	<-ctx.Done()
	return ctx.Err()
}
func (*cancellationSink) Close() error { return nil }
func TestManagerCloseCancelsPeriodicDelivery(t *testing.T) {
	s := &cancellationSink{started: make(chan struct{})}
	m, err := newManagerWithFactory([]config.AuditSink{{}}, func(config.AuditSink) (Sink, time.Duration, error) { return s, time.Second, nil })
	if err != nil {
		t.Fatal(err)
	}
	<-s.started
	done := make(chan struct{})
	go func() { m.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("Close waits for periodic background-context flush")
	}
}
