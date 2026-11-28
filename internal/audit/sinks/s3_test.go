package sinks

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeS3Uploader struct {
	bucket      string
	key         string
	body        string
	contentType string
	objectLock  bool
	retainUntil time.Time
	closeCalled bool
	err         error
}

func (f *fakeS3Uploader) UploadObject(ctx context.Context, req objectUploadRequest) error {
	if f.err != nil {
		return f.err
	}
	f.bucket = req.Bucket
	f.key = req.Key
	f.body = string(req.Body)
	f.contentType = req.ContentType
	f.objectLock = req.ObjectLock
	f.retainUntil = req.RetainUntil
	return nil
}

func TestS3_HandlesUploadError(t *testing.T) {
	uploader := &fakeS3Uploader{err: errors.New("upload failed")}
	s := newS3SinkWithUploader(S3Config{
		Bucket:          "audit-bucket",
		Region:          "us-east-1",
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
	}, uploader)

	if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background()); err == nil {
		t.Fatal("expected upload error")
	}
	uploader.err = nil
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if uploader.body != "{\"a\":1}\n" {
		t.Fatalf("body=%q, want buffered line after retry", uploader.body)
	}
}

func (f *fakeS3Uploader) Close() error {
	f.closeCalled = true
	return nil
}

func TestS3_FlushesBatch(t *testing.T) {
	uploader := &fakeS3Uploader{}
	s := newS3SinkWithUploader(S3Config{
		Bucket:          "audit-bucket",
		Region:          "us-east-1",
		Prefix:          "prod/",
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
	}, uploader)

	if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Push([]byte(`{"b":2}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if uploader.bucket != "audit-bucket" {
		t.Fatalf("bucket=%q", uploader.bucket)
	}
	if !strings.HasPrefix(uploader.key, "prod/") || !strings.HasSuffix(uploader.key, ".jsonl") {
		t.Fatalf("object key=%q", uploader.key)
	}
	if uploader.body != "{\"a\":1}\n{\"b\":2}\n" {
		t.Fatalf("body=%q", uploader.body)
	}
	if uploader.contentType != "application/x-ndjson" {
		t.Fatalf("contentType=%q", uploader.contentType)
	}
}

func TestS3_CompressesBatch(t *testing.T) {
	uploader := &fakeS3Uploader{}
	s := newS3SinkWithUploader(S3Config{
		Bucket:          "audit-bucket",
		Region:          "us-east-1",
		Prefix:          "prod/",
		Compress:        true,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
	}, uploader)

	if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(uploader.key, ".jsonl.gz") {
		t.Fatalf("object key=%q", uploader.key)
	}
	if uploader.contentType != "application/gzip" {
		t.Fatalf("contentType=%q", uploader.contentType)
	}
	if uploader.body == "{\"a\":1}\n" {
		t.Fatal("body was not compressed")
	}
}

func TestS3_CompressedRetryKeepsRawBatch(t *testing.T) {
	uploader := &fakeS3Uploader{err: errors.New("upload failed")}
	s := newS3SinkWithUploader(S3Config{
		Bucket:          "audit-bucket",
		Region:          "us-east-1",
		Compress:        true,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
	}, uploader)

	if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background()); err == nil {
		t.Fatal("expected upload error")
	}
	uploader.err = nil
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := gunzipString(t, []byte(uploader.body))
	if got != "{\"a\":1}\n" {
		t.Fatalf("decompressed body=%q, want raw batch after retry", got)
	}
}

func TestS3_ObjectLockRetention(t *testing.T) {
	uploader := &fakeS3Uploader{}
	s := newS3SinkWithUploader(S3Config{
		Bucket:          "audit-bucket",
		Region:          "us-east-1",
		ObjectLock:      true,
		RetentionDays:   90,
		FlushBatchLines: 10,
		FlushBatchBytes: 1024,
	}, uploader)

	if err := s.Push([]byte(`{"a":1}` + "\n")); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !uploader.objectLock {
		t.Fatal("objectLock=false, want true")
	}
	if uploader.retainUntil.Before(time.Now().Add(89 * 24 * time.Hour)) {
		t.Fatalf("retainUntil=%s, want about 90 days in future", uploader.retainUntil)
	}
}
