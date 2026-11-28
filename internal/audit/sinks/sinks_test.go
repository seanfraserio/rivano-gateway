package sinks

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

type fakeManagedSink struct {
	name      string
	closeSeen bool
	pushErr   error
	dropped   uint64
}

func (s *fakeManagedSink) Name() string { return s.name }

func (s *fakeManagedSink) Push(line []byte) error { return s.pushErr }

func (s *fakeManagedSink) DroppedRecords() uint64 { return s.dropped }

func (s *fakeManagedSink) Flush(ctx context.Context) error { return nil }

func (s *fakeManagedSink) Close() error {
	s.closeSeen = true
	return nil
}

func TestNewManagerClosesStartedSinksWhenLaterSinkFails(t *testing.T) {
	first := &fakeManagedSink{name: "first"}
	factoryErr := errors.New("factory failed")

	_, err := newManagerWithFactory([]config.AuditSink{
		{Type: "webhook", URL: "https://siem.example.com/ingest"},
		{Type: "s3", Bucket: "audit-bucket", Region: "us-east-1"},
	}, func(s config.AuditSink) (Sink, time.Duration, error) {
		if s.Type == "webhook" {
			return first, time.Millisecond, nil
		}
		return nil, 0, factoryErr
	})

	if !errors.Is(err, factoryErr) {
		t.Fatalf("err=%v, want %v", err, factoryErr)
	}
	if !first.closeSeen {
		t.Fatal("first sink was not closed after later sink failed")
	}
}

func TestManagerDroppedRecordsCountsPushOverflow(t *testing.T) {
	sink := &fakeManagedSink{name: "bounded", pushErr: errBufferFull, dropped: 1}
	m, err := newManagerWithFactory([]config.AuditSink{{Type: "webhook"}}, func(config.AuditSink) (Sink, time.Duration, error) {
		return sink, time.Hour, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()

	m.Push([]byte("lost\n"))
	if got := m.DroppedRecords(); got != 1 {
		t.Fatalf("DroppedRecords=%d, want 1", got)
	}
}

func TestNewManagerAcceptsKafkaSink(t *testing.T) {
	m, err := NewManager([]config.AuditSink{{
		Type:    "kafka",
		Brokers: []string{"localhost:9092"},
		Topic:   "mcpgw-audit",
	}})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer m.Close()
	if len(m.sinks) != 1 || m.sinks[0].Name() != "kafka" {
		t.Fatalf("sinks=%+v, want one kafka sink", m.sinks)
	}
}
