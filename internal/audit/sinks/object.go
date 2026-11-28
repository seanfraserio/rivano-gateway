package sinks

import (
	"bytes"
	"compress/gzip"
	"context"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

type ObjectSinkConfig struct {
	Bucket          string
	Prefix          string
	Compress        bool
	ObjectLock      bool
	RetentionDays   int
	FlushBatchLines int
	FlushBatchBytes int
}

type objectUploadRequest struct {
	Bucket      string
	Key         string
	Body        []byte
	ContentType string
	ObjectLock  bool
	RetainUntil time.Time
}

type objectUploader interface {
	UploadObject(ctx context.Context, req objectUploadRequest) error
	Close() error
}

type objectSink struct {
	name      string
	cfg       ObjectSinkConfig
	buffer    *buffer
	uploader  objectUploader
	closeOnce sync.Once
	closeErr  error
}

func newObjectSink(name string, cfg ObjectSinkConfig, uploader objectUploader) *objectSink {
	if cfg.FlushBatchLines <= 0 {
		cfg.FlushBatchLines = 10000
	}
	if cfg.FlushBatchBytes <= 0 {
		cfg.FlushBatchBytes = 5_000_000
	}
	if cfg.ObjectLock && cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 2555
	}
	return &objectSink{
		name:     name,
		cfg:      cfg,
		buffer:   newBuffer(cfg.FlushBatchLines, cfg.FlushBatchBytes),
		uploader: uploader,
	}
}

func (s *objectSink) Name() string {
	return s.name
}

func (s *objectSink) Push(line []byte) error {
	return s.buffer.push(line)
}

func (s *objectSink) DroppedRecords() uint64 {
	return s.buffer.droppedRecords()
}

func (s *objectSink) shouldFlush() bool {
	return s.buffer.shouldFlush()
}

func (s *objectSink) Flush(ctx context.Context) error {
	lines := s.buffer.drainLines()
	if len(lines) == 0 {
		return nil
	}
	raw := bytes.Join(lines, nil)

	body := raw
	contentType := "application/x-ndjson"
	suffix := ".jsonl"
	if s.cfg.Compress {
		compressed, err := gzipBytes(raw)
		if err != nil {
			requeue(s.buffer, s.name, lines)
			return err
		}
		body = compressed
		contentType = "application/gzip"
		suffix = ".jsonl.gz"
	}

	now := time.Now().UTC()
	req := objectUploadRequest{
		Bucket:      s.cfg.Bucket,
		Key:         s.objectKey(now, suffix),
		Body:        body,
		ContentType: contentType,
		ObjectLock:  s.cfg.ObjectLock,
	}
	if s.cfg.ObjectLock {
		req.RetainUntil = now.Add(time.Duration(s.cfg.RetentionDays) * 24 * time.Hour)
	}
	if err := s.uploader.UploadObject(ctx, req); err != nil {
		requeue(s.buffer, s.name, lines)
		return err
	}
	return nil
}

func (s *objectSink) seal() { s.buffer.close() }

func (s *objectSink) Close() error {
	s.buffer.close()
	s.closeOnce.Do(func() { s.closeErr = s.uploader.Close() })
	return s.closeErr
}

func (s *objectSink) objectKey(now time.Time, suffix string) string {
	prefix := strings.Trim(s.cfg.Prefix, "/")
	datePath := now.Format("2006/01/02/15")
	name := uuid.NewString() + suffix
	if prefix == "" {
		return path.Join(datePath, name)
	}
	return path.Join(prefix, datePath, name)
}

func gzipBytes(body []byte) ([]byte, error) {
	var out bytes.Buffer
	gw := gzip.NewWriter(&out)
	if _, err := gw.Write(body); err != nil {
		return nil, err
	}
	if err := gw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
