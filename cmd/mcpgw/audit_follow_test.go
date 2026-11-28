package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestFollowAudit_PicksUpAppends seeds an empty file, fires followAudit in
// a goroutine, then appends two valid records + one malformed line. We
// expect the two valid records to surface via the writer; the malformed one
// is silently skipped (same as the one-shot tail).
func TestFollowAudit_PicksUpAppends(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, []byte(""), 0o600); err != nil {
		t.Fatalf("seed: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var buf bytes.Buffer
	var mu sync.Mutex
	bufWriter := &lockedBuffer{buf: &buf, mu: &mu}

	done := make(chan error, 1)
	go func() {
		done <- followAudit(ctx, path, tailFilter{}, false, bufWriter, 25*time.Millisecond)
	}()

	// Give follow a moment to seek to EOF.
	time.Sleep(75 * time.Millisecond)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	defer f.Close() //nolint:errcheck
	lines := []string{
		`{"ts":"2026-05-11T12:00:00Z","action":"allow","method":"tools/call","tool":"a"}` + "\n",
		`not-json` + "\n",
		`{"ts":"2026-05-11T12:00:01Z","action":"deny","method":"tools/call","tool":"b","rule_id":"r1"}` + "\n",
	}
	for _, l := range lines {
		if _, err := f.WriteString(l); err != nil {
			t.Fatalf("write: %v", err)
		}
		// Small gap so the polling loop has a chance to scan between writes
		// — without it, we'd be racing the bufio scanner which may consume
		// all three at once and the rotation-check loop wouldn't matter.
		time.Sleep(50 * time.Millisecond)
	}
	// Allow one more tick to flush.
	time.Sleep(75 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("follow returned: %v", err)
	}
	mu.Lock()
	got := buf.String()
	mu.Unlock()
	for _, want := range []string{"allow", "deny", "tools/call"} {
		if !strings.Contains(got, want) {
			t.Errorf("follow output missing %q\ngot:\n%s", want, got)
		}
	}
	if strings.Contains(got, "not-json") {
		t.Errorf("malformed line leaked: %s", got)
	}
}

// lockedBuffer protects a bytes.Buffer for cross-goroutine reads — the test
// asserts on its contents after the follow goroutine exits.
type lockedBuffer struct {
	buf *bytes.Buffer
	mu  *sync.Mutex
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}
