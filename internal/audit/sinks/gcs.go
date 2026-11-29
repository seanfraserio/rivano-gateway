package sinks

import (
	"bytes"
	"context"
	"fmt"
	"io"

	"cloud.google.com/go/storage"
)

type GCSConfig struct {
	Bucket          string
	Prefix          string
	Compress        bool
	FlushBatchLines int
	FlushBatchBytes int
}

type GCSSink struct {
	*objectSink
}

func NewGCSSink(cfg GCSConfig) (*GCSSink, error) {
	client, err := storage.NewClient(context.Background())
	if err != nil {
		return nil, err
	}
	return newGCSSinkWithUploader(cfg, &storageUploader{client: client}), nil
}

func newGCSSinkWithUploader(cfg GCSConfig, uploader objectUploader) *GCSSink {
	return &GCSSink{
		objectSink: newObjectSink("gcs", ObjectSinkConfig{
			Bucket:          cfg.Bucket,
			Prefix:          cfg.Prefix,
			Compress:        cfg.Compress,
			FlushBatchLines: cfg.FlushBatchLines,
			FlushBatchBytes: cfg.FlushBatchBytes,
		}, uploader),
	}
}

type storageUploader struct {
	client *storage.Client
}

func (u *storageUploader) UploadObject(ctx context.Context, req objectUploadRequest) error {
	uploadCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	w := u.client.Bucket(req.Bucket).Object(req.Key).NewWriter(uploadCtx)
	w.ContentType = req.ContentType
	if _, err := io.Copy(w, bytes.NewReader(req.Body)); err != nil {
		cancel()
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("gcs upload: %w", err)
	}
	return nil
}

func (u *storageUploader) Close() error {
	return u.client.Close()
}
