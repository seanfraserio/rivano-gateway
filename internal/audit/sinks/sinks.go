package sinks

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

type Sink interface {
	Name() string
	Push(line []byte) error
	Flush(ctx context.Context) error
	Close() error
}

type DropReporter interface {
	DroppedRecords() uint64
}

type Manager struct {
	ctx          context.Context
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	sinks        []Sink
	flushChs     []chan struct{}
	shutdownOnce sync.Once
	shutdownInit sync.Once
	shutdownDone chan struct{}
}

func NewManager(cfg []config.AuditSink) (*Manager, error) {
	return newManagerWithFactory(cfg, defaultSinkFactory)
}

type sinkFactory func(config.AuditSink) (Sink, time.Duration, error)

func newManagerWithFactory(cfg []config.AuditSink, factory sinkFactory) (*Manager, error) {
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{ctx: ctx, cancel: cancel}
	for _, s := range cfg {
		sink, interval, err := factory(s)
		if err != nil {
			m.Close()
			return nil, err
		}
		m.add(sink, interval)
	}
	return m, nil
}

func defaultSinkFactory(s config.AuditSink) (Sink, time.Duration, error) {
	switch s.Type {
	case "webhook":
		sink, err := NewWebhookSink(WebhookConfig{
			URL:             s.URL,
			Method:          s.Method,
			Headers:         s.Headers,
			FlushBatchLines: s.FlushBatchLines,
			FlushBatchBytes: s.FlushBatchBytes,
			TLSEnabled:      s.SinkTLS.Enabled,
			CAFile:          s.SinkTLS.CAFile,
			CertFile:        s.SinkTLS.CertFile,
			KeyFile:         s.SinkTLS.KeyFile,
			TLSSkipVerify:   s.SinkTLS.SkipVerify,
			Retry: RetryConfig{
				MaxAttempts:     s.Retry.MaxAttempts,
				Backoff:         s.Retry.Backoff,
				InitialInterval: s.Retry.InitialInterval,
				MaxInterval:     s.Retry.MaxInterval,
			},
		})
		return sink, defaultInterval(s.FlushInterval, 30*time.Second), err
	case "gcs":
		sink, err := NewGCSSink(GCSConfig{
			Bucket:          s.Bucket,
			Prefix:          s.Prefix,
			Compress:        s.Compress,
			FlushBatchLines: s.FlushBatchLines,
			FlushBatchBytes: s.FlushBatchBytes,
		})
		return sink, defaultInterval(s.FlushInterval, time.Minute), err
	case "s3":
		sink, err := NewS3Sink(S3Config{
			Bucket:          s.Bucket,
			Region:          s.Region,
			Prefix:          s.Prefix,
			Compress:        s.Compress,
			ObjectLock:      s.ObjectLock,
			RetentionDays:   s.RetentionDays,
			FlushBatchLines: s.FlushBatchLines,
			FlushBatchBytes: s.FlushBatchBytes,
		})
		return sink, defaultInterval(s.FlushInterval, time.Minute), err
	case "kafka":
		sink, err := NewKafkaSink(KafkaConfig{
			Brokers:           s.Brokers,
			Topic:             s.Topic,
			PartitionStrategy: s.PartitionStrategy,
			PartitionKey:      s.PartitionKey,
			Acks:              s.Acks,
			Compression:       s.Compression,
			FlushInterval:     s.FlushInterval,
			FlushBatchLines:   s.FlushBatchLines,
			FlushBatchBytes:   s.FlushBatchBytes,
			TLSEnabled:        s.SinkTLS.Enabled,
			CAFile:            s.SinkTLS.CAFile,
			CertFile:          s.SinkTLS.CertFile,
			KeyFile:           s.SinkTLS.KeyFile,
			TLSSkipVerify:     s.SinkTLS.SkipVerify,
			SASLMechanism:     s.SASL.Mechanism,
			SASLUsername:      os.Getenv(s.SASL.UsernameEnv),
			SASLPassword:      os.Getenv(s.SASL.PasswordEnv),
			Retry: RetryConfig{
				MaxAttempts:     s.Retry.MaxAttempts,
				Backoff:         s.Retry.Backoff,
				InitialInterval: s.Retry.InitialInterval,
				MaxInterval:     s.Retry.MaxInterval,
			},
		})
		return sink, defaultInterval(s.FlushInterval, 5*time.Second), err
	default:
		return nil, 0, fmt.Errorf("unknown audit sink type %q", s.Type)
	}
}

func (m *Manager) add(s Sink, interval time.Duration) {
	flushCh := make(chan struct{}, 1)
	m.sinks = append(m.sinks, s)
	m.flushChs = append(m.flushChs, flushCh)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		t := time.NewTicker(interval)
		defer t.Stop()
		flush := func() bool {
			ctx, cancel := context.WithTimeout(m.ctx, interval)
			defer cancel()
			if err := flushQueued(ctx, s); err != nil {
				slog.Error("audit sink flush", "sink", s.Name(), "err", err)
				return false
			}
			return true
		}
		// After a failed delivery, threshold wakeups are ignored until the next
		// tick: otherwise every Push against a full buffer would re-run the
		// retry loop back to back against an endpoint that is down.
		failing := false
		for {
			select {
			case <-m.ctx.Done():
				return
			case <-t.C:
				failing = !flush()
			case <-flushCh:
				if failing {
					continue
				}
				failing = !flush()
			}
		}
	}()
}

func (m *Manager) Push(line []byte) {
	for i, s := range m.sinks {
		err := s.Push(line)
		if err != nil {
			slog.Error("audit sink push", "sink", s.Name(), "err", err)
		}
		trigger := errors.Is(err, errBufferFull)
		if !trigger {
			if sf, ok := s.(interface{ shouldFlush() bool }); ok && sf.shouldFlush() {
				trigger = true
			}
		}
		if trigger && i < len(m.flushChs) {
			select {
			case m.flushChs[i] <- struct{}{}:
			default:
			}
		}
	}
}

func (m *Manager) DroppedRecords() uint64 {
	var total uint64
	for _, s := range m.sinks {
		if reporter, ok := s.(DropReporter); ok {
			total += reporter.DroppedRecords()
		}
	}
	return total
}

// Each buffer holds at most one completed batch and one current batch. Stop
// on the first error: failed deliveries requeue their records for a later tick.
func flushQueued(ctx context.Context, s Sink) error {
	b, buffered := s.(interface{ shouldFlush() bool })
	another := buffered && b.shouldFlush()
	if err := s.Flush(ctx); err != nil || !another {
		return err
	}
	return s.Flush(ctx)
}

func (m *Manager) Flush(ctx context.Context) {
	for _, s := range m.sinks {
		if err := flushQueued(ctx, s); err != nil {
			slog.Error("audit sink flush", "sink", s.Name(), "err", err)
		}
	}
}

func (m *Manager) Close() {
	m.cancel()
	m.wg.Wait()
	for _, s := range m.sinks {
		if err := s.Close(); err != nil {
			slog.Error("audit sink close", "sink", s.Name(), "err", err)
		}
	}
}

// ShutdownDone closes only after workers, final delivery, and sink closing
// finish. Detach the manager from its producer before Shutdown; after Done the
// drop count is stable and lifetime accounting can release the manager graph.
func (m *Manager) ShutdownDone() <-chan struct{} {
	m.shutdownInit.Do(func() { m.shutdownDone = make(chan struct{}) })
	return m.shutdownDone
}

// Shutdown cancels and joins periodic deliveries before the final flush. The
// caller's context bounds the entire operation, including SDK Close methods
// without a context. Cleanup may finish asynchronously after deadline expiry;
// drop reporters remain live and include failures requeued during cancellation.
// The first call owns the finalization context; repeated calls only wait.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.shutdownOnce.Do(func() {
		_ = m.ShutdownDone()
		m.cancel()
		go func() {
			defer close(m.shutdownDone)
			m.wg.Wait()
			m.Flush(ctx)
			m.Close()
		}()
	})
	select {
	case <-m.shutdownDone:
		return nil
	case <-ctx.Done():
		for _, s := range m.sinks {
			if s, ok := s.(interface{ seal() }); ok {
				s.seal()
			}
		}
		return ctx.Err()
	}
}

func defaultInterval(value, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}
	return value
}
