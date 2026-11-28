package sinks

import (
	"bytes"
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

type S3Config struct {
	Bucket          string
	Region          string
	Prefix          string
	Compress        bool
	ObjectLock      bool
	RetentionDays   int
	FlushBatchLines int
	FlushBatchBytes int
}

type S3Sink struct {
	*objectSink
}

func NewS3Sink(cfg S3Config) (*S3Sink, error) {
	awsCfg, err := awsconfig.LoadDefaultConfig(context.Background(), awsconfig.WithRegion(cfg.Region))
	if err != nil {
		return nil, err
	}
	return newS3SinkWithUploader(cfg, &awsS3Uploader{client: s3.NewFromConfig(awsCfg)}), nil
}

func newS3SinkWithUploader(cfg S3Config, uploader objectUploader) *S3Sink {
	return &S3Sink{
		objectSink: newObjectSink("s3", ObjectSinkConfig{
			Bucket:          cfg.Bucket,
			Prefix:          cfg.Prefix,
			Compress:        cfg.Compress,
			ObjectLock:      cfg.ObjectLock,
			RetentionDays:   cfg.RetentionDays,
			FlushBatchLines: cfg.FlushBatchLines,
			FlushBatchBytes: cfg.FlushBatchBytes,
		}, uploader),
	}
}

type awsS3Uploader struct {
	client *s3.Client
}

func (u *awsS3Uploader) UploadObject(ctx context.Context, req objectUploadRequest) error {
	input := &s3.PutObjectInput{
		Bucket:      aws.String(req.Bucket),
		Key:         aws.String(req.Key),
		Body:        bytes.NewReader(req.Body),
		ContentType: aws.String(req.ContentType),
	}
	if req.ObjectLock {
		input.ObjectLockMode = types.ObjectLockModeGovernance
		input.ObjectLockRetainUntilDate = aws.Time(req.RetainUntil)
	}
	if _, err := u.client.PutObject(ctx, input); err != nil {
		return fmt.Errorf("s3 upload: %w", err)
	}
	return nil
}

func (u *awsS3Uploader) Close() error {
	return nil
}
