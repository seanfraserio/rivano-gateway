package sinks

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"sync"
	"time"

	kafka "github.com/segmentio/kafka-go"
	_ "github.com/segmentio/kafka-go/compress/gzip"
	_ "github.com/segmentio/kafka-go/compress/lz4"
	_ "github.com/segmentio/kafka-go/compress/snappy"
	_ "github.com/segmentio/kafka-go/compress/zstd"
	"github.com/segmentio/kafka-go/sasl"
	"github.com/segmentio/kafka-go/sasl/plain"
	"github.com/segmentio/kafka-go/sasl/scram"

	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

type KafkaConfig struct {
	Brokers           []string
	Topic             string
	PartitionStrategy string
	PartitionKey      string
	Acks              string
	Compression       string
	FlushInterval     time.Duration
	FlushBatchLines   int
	FlushBatchBytes   int

	TLSEnabled    bool
	CAFile        string
	CertFile      string
	KeyFile       string
	TLSSkipVerify bool

	SASLMechanism string
	SASLUsername  string
	SASLPassword  string

	Retry RetryConfig
}

type partitionKeyExtractor func([]byte) ([]byte, error)

type KafkaSink struct {
	name      string
	buffer    *buffer
	writer    *kafka.Writer
	keyPath   partitionKeyExtractor
	headers   []kafka.Header
	closeOnce sync.Once
	closeErr  error
}

func NewKafkaSink(cfg KafkaConfig) (*KafkaSink, error) {
	if cfg.TLSSkipVerify {
		slog.Warn("kafka audit sink: TLS certificate verification is DISABLED (skip_verify) — audit records may be sent to an impersonated broker; never use in production",
			"brokers", cfg.Brokers)
	}
	// SASL without TLS hands broker credentials to anything on the path and
	// sends audit records in clear text. "plain" transmits the password
	// itself; SCRAM protects the password exchange but not the records. Ship
	// it, but make the exposure explicit at construction.
	if cfg.SASLMechanism != "" && !kafkaTLSConfigured(cfg) {
		slog.Warn("kafka audit sink: SASL is configured without TLS; broker credentials and audit records traverse the network unencrypted — set tls.enabled with a trusted ca_file",
			"brokers", cfg.Brokers, "mechanism", cfg.SASLMechanism)
	}
	transport, err := buildTransport(cfg)
	if err != nil {
		return nil, fmt.Errorf("kafka transport: %w", err)
	}
	extractor, err := newKeyExtractor(defaultString(cfg.PartitionKey, "session_id"))
	if err != nil {
		return nil, err
	}
	if cfg.FlushBatchLines <= 0 {
		cfg.FlushBatchLines = 5000
	}
	if cfg.FlushBatchBytes <= 0 {
		cfg.FlushBatchBytes = 1_000_000
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 5 * time.Second
	}
	return &KafkaSink{
		name:    "kafka",
		buffer:  newBuffer(cfg.FlushBatchLines, cfg.FlushBatchBytes),
		writer:  newKafkaWriter(cfg, transport),
		keyPath: extractor,
		headers: defaultKafkaHeaders(),
	}, nil
}

func (s *KafkaSink) Name() string {
	return s.name
}

func (s *KafkaSink) Push(line []byte) error {
	return s.buffer.push(line)
}

func (s *KafkaSink) DroppedRecords() uint64 {
	return s.buffer.droppedRecords()
}

func (s *KafkaSink) shouldFlush() bool {
	return s.buffer.shouldFlush()
}

func (s *KafkaSink) Flush(ctx context.Context) error {
	lines := s.buffer.drainLines()
	if len(lines) == 0 {
		return nil
	}

	msgs := make([]kafka.Message, 0, len(lines))
	for _, line := range lines {
		key, err := s.keyPath(line)
		if err != nil {
			slog.Error("kafka extract key", "err", err)
			key = nil
		}
		msgs = append(msgs, kafka.Message{
			Key:     cloneBytes(key),
			Value:   cloneBytes(line),
			Headers: s.headers,
			Time:    time.Now(),
		})
	}
	if err := s.writer.WriteMessages(ctx, msgs...); err != nil {
		requeue(s.buffer, s.name, lines)
		return err
	}
	return nil
}

func (s *KafkaSink) seal() { s.buffer.close() }

func (s *KafkaSink) Close() error {
	s.buffer.close()
	s.closeOnce.Do(func() { s.closeErr = s.writer.Close() })
	return s.closeErr
}

const (
	// kafkaWriterBatchTimeout bounds kafka-go's internal batching delay.
	// KafkaSink.buffer already batches by FlushInterval/FlushBatchLines/
	// FlushBatchBytes, so flushed batches should dispatch immediately rather
	// than waiting for Manager's FlushInterval context deadline.
	kafkaWriterBatchTimeout = 10 * time.Millisecond
	// kafkaBatchBytesHeadroom reserves space above FlushBatchBytes for Kafka
	// record framing, partition key, and default headers so a single record
	// near FlushBatchBytes does not fail with MessageTooLargeError.
	kafkaBatchBytesHeadroom = 64 * 1024
)

func newKafkaWriter(cfg KafkaConfig, transport *kafka.Transport) *kafka.Writer {
	batchBytes := int64(defaultIntPositive(cfg.FlushBatchBytes, 1_000_000)) + kafkaBatchBytesHeadroom
	return &kafka.Writer{
		Addr:         kafka.TCP(cfg.Brokers...),
		Topic:        cfg.Topic,
		Balancer:     pickBalancer(cfg.PartitionStrategy, cfg.FlushBatchLines),
		RequiredAcks: pickAcks(cfg.Acks),
		Compression:  pickCompression(cfg.Compression),
		BatchSize:    defaultIntPositive(cfg.FlushBatchLines, 5000),
		BatchBytes:   batchBytes,
		BatchTimeout: kafkaWriterBatchTimeout,
		MaxAttempts:  defaultIntPositive(cfg.Retry.MaxAttempts, 5),
		Transport:    transport,
		Async:        false,
		Logger:       kafkaDebugLogger{},
		ErrorLogger:  kafkaErrorLogger{},
	}
}

func newKeyExtractor(field string) (partitionKeyExtractor, error) {
	if field == "" {
		return func([]byte) ([]byte, error) { return nil, nil }, nil
	}
	if field == "request_id" {
		field = "event_id"
	}
	needle := []byte(`"` + field + `":"`)
	return func(line []byte) ([]byte, error) {
		i := bytes.Index(line, needle)
		if i < 0 {
			return nil, nil
		}
		i += len(needle)
		end := bytes.IndexByte(line[i:], '"')
		if end < 0 {
			return nil, fmt.Errorf("malformed audit line for %q", field)
		}
		return line[i : i+end], nil
	}, nil
}

func kafkaTLSConfigured(cfg KafkaConfig) bool {
	return cfg.TLSEnabled || cfg.CAFile != "" || cfg.CertFile != "" || cfg.KeyFile != "" || cfg.TLSSkipVerify
}

func buildTransport(cfg KafkaConfig) (*kafka.Transport, error) {
	t := &kafka.Transport{ClientID: "mcpgw"}
	if kafkaTLSConfigured(cfg) {
		tlsCfg, err := buildTLSConfig(cfg)
		if err != nil {
			return nil, err
		}
		t.TLS = tlsCfg
	}
	if cfg.SASLMechanism != "" {
		mech, err := buildSASLMechanism(cfg)
		if err != nil {
			return nil, err
		}
		t.SASL = mech
	}
	return t, nil
}

func buildTLSConfig(cfg KafkaConfig) (*tls.Config, error) {
	return netsec.ClientTLSConfig(cfg.CAFile, cfg.CertFile, cfg.KeyFile, cfg.TLSSkipVerify)
}

func buildSASLMechanism(cfg KafkaConfig) (sasl.Mechanism, error) {
	switch cfg.SASLMechanism {
	case "plain":
		return plain.Mechanism{Username: cfg.SASLUsername, Password: cfg.SASLPassword}, nil
	case "scram-sha-256":
		return scram.Mechanism(scram.SHA256, cfg.SASLUsername, cfg.SASLPassword)
	case "scram-sha-512":
		return scram.Mechanism(scram.SHA512, cfg.SASLUsername, cfg.SASLPassword)
	default:
		return nil, fmt.Errorf("unknown sasl mechanism %q", cfg.SASLMechanism)
	}
}

func pickBalancer(strategy string, batchLines int) kafka.Balancer {
	switch strategy {
	case "round_robin":
		return &kafka.RoundRobin{}
	case "sticky":
		return &kafka.RoundRobin{ChunkSize: defaultIntPositive(batchLines, 5000)}
	default:
		return &kafka.Hash{}
	}
}

func pickAcks(value string) kafka.RequiredAcks {
	switch value {
	case "0":
		return kafka.RequireNone
	case "1":
		return kafka.RequireOne
	default:
		return kafka.RequireAll
	}
}

func pickCompression(value string) kafka.Compression {
	switch value {
	case "none":
		return 0
	case "gzip":
		return kafka.Gzip
	case "snappy":
		return kafka.Snappy
	case "lz4":
		return kafka.Lz4
	default:
		return kafka.Zstd
	}
}

func defaultKafkaHeaders() []kafka.Header {
	hostname, _ := os.Hostname()
	return []kafka.Header{
		{Key: "mcpgw-version", Value: []byte(buildVersion())},
		{Key: "mcpgw-schema", Value: []byte("1")},
		{Key: "mcpgw-host", Value: []byte(hostname)},
		{Key: "Content-Type", Value: []byte("application/json")},
	}
}

func buildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" || info.Main.Version == "(devel)" {
		return "dev"
	}
	return info.Main.Version
}

func defaultIntPositive(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return value
}

func defaultString(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	return append([]byte(nil), in...)
}

type kafkaDebugLogger struct{}

func (kafkaDebugLogger) Printf(format string, args ...interface{}) {
	slog.Debug(fmt.Sprintf(format, args...))
}

type kafkaErrorLogger struct{}

func (kafkaErrorLogger) Printf(format string, args ...interface{}) {
	slog.Error(fmt.Sprintf(format, args...))
}
