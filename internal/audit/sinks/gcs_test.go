package sinks

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
)

type fakeGCSUploader struct {
	bucket      string
	name        string
	body        string
	contentType string
	err         error
}

func (f *fakeGCSUploader) UploadObject(ctx context.Context, req objectUploadRequest) error {
	if f.err != nil {
		return f.err
	}
	f.bucket = req.Bucket
	f.name = req.Key
	f.body = string(req.Body)
	f.contentType = req.ContentType
	return nil
}

func (f *fakeGCSUploader) Close() error { return nil }

func TestGCS_FlushesBatch(t *testing.T) {
	uploader := &fakeGCSUploader{}
	s := newGCSSinkWithUploader(GCSConfig{
		Bucket:          "audit-bucket",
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
	if !strings.HasPrefix(uploader.name, "prod/") || !strings.HasSuffix(uploader.name, ".jsonl") {
		t.Fatalf("object name=%q", uploader.name)
	}
	if uploader.body != "{\"a\":1}\n{\"b\":2}\n" {
		t.Fatalf("body=%q", uploader.body)
	}
	if uploader.contentType != "application/x-ndjson" {
		t.Fatalf("contentType=%q", uploader.contentType)
	}
}

func TestGCS_CompressesBatch(t *testing.T) {
	uploader := &fakeGCSUploader{}
	s := newGCSSinkWithUploader(GCSConfig{
		Bucket:          "audit-bucket",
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
	if !strings.HasSuffix(uploader.name, ".jsonl.gz") {
		t.Fatalf("object name=%q", uploader.name)
	}
	if uploader.contentType != "application/gzip" {
		t.Fatalf("contentType=%q", uploader.contentType)
	}
	if uploader.body == "{\"a\":1}\n" {
		t.Fatal("body was not compressed")
	}
}

func TestGCS_CompressedRetryKeepsRawBatch(t *testing.T) {
	uploader := &fakeGCSUploader{err: errors.New("upload failed")}
	s := newGCSSinkWithUploader(GCSConfig{
		Bucket:          "audit-bucket",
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

func gunzipString(t *testing.T, body []byte) string {
	t.Helper()
	gr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gr.Close()
	out, err := io.ReadAll(gr)
	if err != nil {
		t.Fatalf("gzip read: %v", err)
	}
	return string(out)
}
