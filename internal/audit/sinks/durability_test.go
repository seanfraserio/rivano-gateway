package sinks

import (
	"context"
	"errors"
	"testing"
)

type failingUploader struct{ err error }

func (f *failingUploader) UploadObject(ctx context.Context, req objectUploadRequest) error {
	return f.err
}
func (f *failingUploader) Close() error { return nil }

func TestRequeue_DropsCountedWhenBufferFull(t *testing.T) {
	b := newBuffer(1, 0) // maxLines=1
	if err := b.push([]byte("existing\n")); err != nil {
		t.Fatalf("seed push: %v", err)
	}
	if err := b.push([]byte("second batch\n")); err != nil {
		t.Fatal(err)
	}
	// Buffer is full; both re-queued lines must be reported as dropped rather
	// than silently swallowed (DUR-2).
	dropped := requeue(b, "test", [][]byte{[]byte("a\n"), []byte("b\n")})
	if dropped != 2 {
		t.Fatalf("dropped=%d, want 2 (buffer full, both lines lost)", dropped)
	}
}

func TestObjectSink_RequeuePreservesLineAccounting(t *testing.T) {
	up := &failingUploader{err: errors.New("upload boom")}
	s := newObjectSink("obj", ObjectSinkConfig{Bucket: "b", FlushBatchLines: 3}, up)

	for i := 0; i < 3; i++ {
		if err := s.Push([]byte("line\n")); err != nil {
			t.Fatalf("push %d: %v", i, err)
		}
	}
	// Flush fails: the 3 drained lines must be re-queued as 3 distinct lines,
	// not one concatenated blob (DUR-1). The buffer is therefore full again.
	if err := s.Flush(context.Background()); err == nil {
		t.Fatal("flush against a failing uploader should error")
	}
	// Fill the second batch. The requeued entries must occupy three slots in
	// the first one, not a single concatenated blob.
	for range 3 {
		if err := s.Push([]byte("next\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Push([]byte("overflow\n")); err == nil {
		t.Fatal("expected errBufferFull after requeue; line accounting is broken")
	}
}
