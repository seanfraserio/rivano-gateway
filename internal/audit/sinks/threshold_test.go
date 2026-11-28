package sinks

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestManagerFlushOnBatchThreshold(t *testing.T) {
	for _, tc := range []struct {
		name         string
		lines, bytes int
		want         []string
	}{
		{"lines", 2, 100, []string{"aa\nbb\n"}},
		{"bytes", 100, 6, []string{"aa\nbb\n"}},
		{"crosses_bytes", 100, 5, []string{"aa\n", "bb\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			received := make(chan string, 4)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				received <- string(b)
			}))
			defer srv.Close()
			m, err := NewManager([]config.AuditSink{{Type: "webhook", URL: srv.URL, FlushInterval: time.Hour, FlushBatchLines: tc.lines, FlushBatchBytes: tc.bytes}})
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()
			m.Push([]byte("aa\n"))
			m.Push([]byte("bb\n"))
			for _, want := range tc.want {
				select {
				case got := <-received:
					if got != want {
						t.Fatalf("got %q, want %q", got, want)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("threshold did not wake delivery worker")
				}
			}
			if n := m.DroppedRecords(); n != 0 {
				t.Fatalf("lost %d records", n)
			}
		})
	}
}

// A failing sink must not be re-flushed on every Push: after a failed
// delivery, threshold wakeups wait for the next flush_interval tick.
func TestManagerFailingSinkNotFlushedPerPush(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	m, err := NewManager([]config.AuditSink{{
		Type: "webhook", URL: srv.URL, FlushInterval: time.Hour,
		FlushBatchLines: 1, FlushBatchBytes: 1000,
		Retry: config.RetryConfig{MaxAttempts: 1},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for range 200 {
		m.Push([]byte("x\n"))
		time.Sleep(time.Millisecond)
	}
	if n := hits.Load(); n > 3 {
		t.Fatalf("failing sink flushed %d times within one interval; want <= 3", n)
	}
}
