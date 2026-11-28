package sinks

import (
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
)

var errBufferFull = fmt.Errorf("audit sink buffer full")

// buffer holds at most two batches: one completed batch waiting for delivery
// and one being filled. maxLines/maxBytes (flush_batch_lines/bytes) bound each
// batch, so a sink's in-memory footprint is up to 2× those limits.
type buffer struct {
	mu       sync.Mutex
	closed   bool
	ready    [][]byte // completed batch waiting for the delivery worker
	lines    [][]byte // batch currently being filled
	bytes    int
	maxLines int
	maxBytes int
	dropped  atomic.Uint64
}

func newBuffer(maxLines, maxBytes int) *buffer {
	return &buffer{maxLines: maxLines, maxBytes: maxBytes}
}

func (b *buffer) push(line []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		b.dropped.Add(1)
		return fmt.Errorf("audit sink closed")
	}
	if b.maxBytes > 0 && len(line) > b.maxBytes {
		b.dropped.Add(1)
		return errBufferFull
	}
	if (b.maxLines > 0 && len(b.lines) >= b.maxLines) || (b.maxBytes > 0 && len(line) > b.maxBytes-b.bytes) {
		if b.ready != nil {
			b.dropped.Add(1)
			return errBufferFull
		}
		b.ready, b.lines, b.bytes = b.lines, nil, 0
	}
	b.lines = append(b.lines, append([]byte(nil), line...))
	b.bytes += len(line)
	return nil
}

func (b *buffer) drainLines() [][]byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ready != nil {
		out := b.ready
		b.ready = nil
		return out
	}
	if len(b.lines) == 0 {
		return nil
	}
	out := b.lines
	b.lines = nil
	b.bytes = 0
	return out
}

// close seals the buffer. In-flight failures requeued after sealing are counted
// by push, while successful in-flight deliveries are never counted as lost.
func (b *buffer) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	n := len(b.ready) + len(b.lines)
	b.ready = nil
	b.dropped.Add(uint64(n))
	b.lines = nil
	b.bytes = 0
	if n > 0 {
		slog.Error("audit sink abandoned buffered records; recover from local audit log", "dropped", n)
	}
}

func (b *buffer) droppedRecords() uint64 {
	return b.dropped.Load()
}

func (b *buffer) shouldFlush() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ready != nil {
		return true
	}
	if b.closed || len(b.lines) == 0 {
		return false
	}
	if b.maxLines > 0 && len(b.lines) >= b.maxLines {
		return true
	}
	if b.maxBytes > 0 && b.bytes >= b.maxBytes {
		return true
	}
	return false
}

// requeue re-buffers lines that failed to flush, preserving per-line accounting
// so the maxLines/maxBytes back-pressure still works (DUR-1). Lines that no
// longer fit are counted and logged rather than silently dropped (DUR-2), so
// audit loss is observable. Returns the number of dropped lines.
func requeue(b *buffer, sinkName string, lines [][]byte) int {
	dropped := 0
	for _, line := range lines {
		if err := b.push(line); err != nil {
			dropped++
		}
	}
	if dropped > 0 {
		slog.Error("audit sink dropped records on requeue (buffer full)",
			"sink", sinkName, "dropped", dropped, "of", len(lines))
	}
	return dropped
}
