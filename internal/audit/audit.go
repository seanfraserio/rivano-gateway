package audit

import (
	"compress/gzip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type Entry struct {
	EventID         string    `json:"event_id"`
	TS              time.Time `json:"ts"`
	SessionID       string    `json:"session_id,omitempty"`
	Principal       string    `json:"principal,omitempty"`
	Method          string    `json:"method"`
	ToolName        string    `json:"tool_name,omitempty"`
	Direction       string    `json:"direction,omitempty"` // "server_to_client" for SSE frame audits; omitted for inbound
	Action          string    `json:"action"`
	RuleID          string    `json:"rule_id,omitempty"`
	AuthKeyID       string    `json:"auth_key_id,omitempty"`
	AuthResult      string    `json:"auth_result,omitempty"`
	OAuthClientID   string    `json:"oauth_client_id,omitempty"`
	OAuthClientName string    `json:"oauth_client_name,omitempty"`
	Scopes          string    `json:"scopes,omitempty"`           // space-separated
	ProtocolVersion string    `json:"protocol_version,omitempty"` // MCP revision the client declared (_meta or header); omitted when undeclared
	TaskHandle      string    `json:"task_handle,omitempty"`      // Tasks-extension taskId (minted in the response, or params.taskId on tasks/*) for cross-RPC correlation
	SubscriptionID  string    `json:"subscription_id,omitempty"`  // _meta subscriptionId tag on subscriptions/listen notification frames
	LatencyMS       int64     `json:"latency_ms"`
	ErrorCode       int       `json:"error_code,omitempty"`
	ErrorKind       string    `json:"error_kind,omitempty"`
	Stripped        int       `json:"stripped,omitempty"` // count of UI blocks stripped from response by strip_app
	// Guardrail marker: set when a policy guardrail rule triggered a webhook
	// callout (either direction). Metadata only — never the webhook's reason
	// or any body. Verdict vocabulary is pass|mask|reject|error_failopen; a
	// fail-closed callout failure leaves the verdict empty and keeps
	// error_kind=guardrail_unreachable as the signal. When callouts occur in
	// both directions on one request, the marker reflects the
	// response-direction callout (last write wins, consistent with OTel span
	// attribute semantics).
	GuardrailName    string `json:"guardrail_name,omitempty"`
	GuardrailVerdict string `json:"guardrail_verdict,omitempty"`
	GuardrailLatency int64  `json:"guardrail_latency_ms,omitempty"` // wall time of the webhook Check call
}

type Logger struct {
	mu         sync.Mutex
	f          *os.File
	path       string
	isRegular  bool
	closed     bool
	maxBytes   int64
	size       int64 // bytes in the active file; tracked in-process to avoid a Stat syscall per write
	compress   bool
	compressWG sync.WaitGroup
	sink       Sink
}

var fallbackEventSeq atomic.Uint64

type Sink interface {
	Push(line []byte)
}

type Option func(*Logger)

func WithSink(s Sink) Option {
	return func(l *Logger) {
		l.sink = s
	}
}

func (l *Logger) SetSink(s Sink) Sink {
	l.mu.Lock()
	defer l.mu.Unlock()
	old := l.sink
	l.sink = s
	return old
}

func NewLogger(path string, maxSizeMB int, compress bool, opts ...Option) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- audit path is operator-configured, not request input.
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	// O_CREATE's mode only applies to a new inode. A log created by an earlier
	// run (or by a packaging step) can be group/world readable, and appending
	// to it would keep exposing every record written since. Tighten the
	// existing file instead of trusting its inherited mode; refuse to start if
	// it cannot be tightened.
	if err := tightenMode(f, path); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("audit log %s: %w", path, err)
	}
	l := &Logger{f: f, path: path, maxBytes: int64(maxSizeMB) * 1024 * 1024, compress: compress}
	// Seed size from the existing file so rotation accounts for content written
	// before this process opened it (O_APPEND reopens an existing log).
	if fi, statErr := f.Stat(); statErr == nil {
		l.size = fi.Size()
		l.isRegular = fi.Mode().IsRegular()
	}
	for _, opt := range opts {
		opt(l)
	}
	return l, nil
}

// tightenMode forces an open audit file to mode 0600. Directories, devices,
// and pipes (an operator may point audit.path at /dev/stdout) are left alone:
// chmod there would either fail or change something the gateway does not own.
//
// A failure is returned, never swallowed: an audit file that stays readable by
// other users is a confidentiality regression, so the caller decides. NewLogger
// treats it as fatal (refuse to start with a world-readable audit path);
// rotation and compression log it, because those files are created by this
// process with 0600 and only an adversarial race can widen them.
func tightenMode(f *os.File, path string) error {
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil
	}
	if fi.Mode().Perm() == 0o600 {
		return nil
	}
	before := fi.Mode().Perm()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("existing mode %s could not be tightened to 0600: %w", before, err)
	}
	slog.Warn("audit file permissions tightened to 0600", "path", path, "previous_mode", before.String())
	return nil
}

// Write appends one JSONL audit entry. Write failures are logged (slog.Error)
// but do not propagate: the proxy hot path must continue serving even if the
// audit volume is full or read-only. Operators should monitor for "audit write"
// errors in stderr/journald — silent loss would be a compliance footgun.
func (l *Logger) Write(e Entry) {
	if e.EventID == "" {
		e.EventID = newEventID()
	}
	if e.TS.IsZero() {
		e.TS = time.Now().UTC()
	}
	b, err := json.Marshal(e)
	if err != nil {
		slog.Error("audit marshal", "err", err)
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	_, writeErr := l.f.Write(b)
	if writeErr != nil {
		slog.Error("audit write", "err", writeErr, "path", l.path)
	} else {
		l.size += int64(len(b))
	}
	if l.sink != nil {
		l.sink.Push(b)
	}
	// Rotate based on an in-process byte counter rather than Stat-ing the file
	// on every request, which kept a syscall inside the global write lock.
	// Non-regular targets (e.g. /dev/stdout, /dev/null, FIFOs) are never rotated.
	if writeErr == nil && l.isRegular && !l.closed && l.size >= l.maxBytes {
		l.rotateLocked()
	}
}

func newEventID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err == nil {
		return hex.EncodeToString(b[:])
	}
	return fmt.Sprintf("fallback-%d-%d", time.Now().UnixNano(), fallbackEventSeq.Add(1))
}

// rotateLocked rolls the current audit file to <path>.<ns> and opens a new
// one at the original path. Failure-handling rules (post-Codex review):
//
//  1. If rename fails (e.g. parent dir gone), abort rotation entirely and
//     keep writing through l.f. The unrotated file will keep growing past
//     maxBytes until the operator notices in slog.Error.
//  2. If reopen at the original path fails, undo the rename so l.f's still-
//     open descriptor continues writing to a sensibly-named file. l.f is
//     never set to nil — the next Write/Sync/Close must not be allowed to
//     panic on a missing file descriptor.
//
// Pre-fix, ` l.f, _ = os.OpenFile(...) ` silently set l.f to nil on failure
// and the next call panicked. Hot path stability beats neat rotation.
func (l *Logger) rotateLocked() {
	if !l.isRegular || l.closed {
		return
	}
	rotated := fmt.Sprintf("%s.%d", l.path, time.Now().UnixNano())
	if err := os.Rename(l.path, rotated); err != nil {
		slog.Error("audit rename failed; rotation skipped", "err", err, "path", l.path)
		return
	}
	// l.f is still open against the renamed inode (POSIX); writes continue
	// to land in `rotated` until we swap l.f below.
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- audit path is operator-configured.
	if err != nil {
		slog.Error("audit reopen after rotate failed; restoring previous file", "err", err, "path", l.path)
		if undoErr := os.Rename(rotated, l.path); undoErr != nil {
			slog.Error("audit rename undo failed", "err", undoErr)
		}
		return
	}
	// A racing creator can win the O_CREATE race with a wider mode; re-apply
	// the private mode to whatever is now at the active path. A failure is
	// logged, not fatal: this file was created by us moments ago, so a wider
	// mode means an external race, and killing the hot path over it would be
	// the worse outcome.
	if err := tightenMode(f, l.path); err != nil {
		slog.Error("audit file permissions could not be verified after rotation", "err", err, "path", l.path)
	}
	old := l.f
	l.f = f
	l.size = 0 // fresh file; only reset once the new fd is in place
	if err := old.Close(); err != nil {
		slog.Error("audit close after rotate", "err", err)
	}
	if l.compress && !l.closed {
		// Compression runs on a small, bounded queue. A rotation burst (small
		// max_size_mb plus a large write rate) must not spawn one goroutine
		// and one in-flight gzip per rotated file: that unbounded fan-out is
		// how a log volume turns into an OOM. When the queue is full the file
		// is left as plain JSONL — no data is lost, only the gzip saving, and
		// the warning names the file for offline compression.
		l.compressWG.Add(1)
		if !defaultRotationCompressor.enqueueJob(rotated, l.compressWG.Done) {
			l.compressWG.Done()
			slog.Warn("audit compression backlog full; rotated file left uncompressed", "path", rotated)
		}
	}
}

// Rotation compression is deliberately serialized: gzip is CPU-bound and the
// audit write path must never wait on it. One worker plus a small backlog
// bounds both goroutines and resident buffers under a rotation burst.
const (
	compressionWorkers = 1
	compressionBacklog = 8
)

var defaultRotationCompressor = newRotationCompressor(compressionWorkers, compressionBacklog, gzipFile)

type compressionJob struct {
	path   string
	onDone func()
}

// rotationCompressor is a bounded work queue for post-rotation gzip. enqueue
// never blocks the caller and reports false when the backlog is full, leaving
// the rotated file in place uncompressed.
type rotationCompressor struct {
	queue  chan compressionJob
	fn     func(string)
	mu     sync.Mutex
	wg     sync.WaitGroup
	closed bool
}

func newRotationCompressor(workers, backlog int, fn func(string)) *rotationCompressor {
	if workers < 1 {
		workers = 1
	}
	if backlog < 1 {
		backlog = 1
	}
	c := &rotationCompressor{queue: make(chan compressionJob, backlog), fn: fn}
	for i := 0; i < workers; i++ {
		go c.worker()
	}
	return c
}

func (c *rotationCompressor) worker() {
	for job := range c.queue {
		c.fn(job.path)
		if job.onDone != nil {
			job.onDone()
		}
		c.wg.Done()
	}
}

func (c *rotationCompressor) enqueue(path string) bool {
	return c.enqueueJob(path, nil)
}

func (c *rotationCompressor) enqueueJob(path string, onDone func()) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.wg.Add(1)
	select {
	case c.queue <- compressionJob{path: path, onDone: onDone}:
		return true
	default:
		c.wg.Done()
		return false
	}
}

// wait blocks until every queued file has been compressed. It is a test and
// diagnostic hook: callers must not enqueue concurrently with it (sync.WaitGroup
// requires Add to happen before Wait).
func (c *rotationCompressor) wait() { c.wg.Wait() }

// close stops accepting work, drains the backlog, and waits for the workers.
func (c *rotationCompressor) close() {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.queue)
	}
	c.mu.Unlock()
	c.wg.Wait()
}

func (l *Logger) Sync() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Sync()
}

// Drain blocks until all rotation compression jobs enqueued by this Logger
// have completed. Callers must not invoke Write concurrently with Drain.
func (l *Logger) Drain() {
	l.compressWG.Wait()
}

func (l *Logger) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		l.compressWG.Wait()
		return nil
	}
	l.closed = true
	err := l.f.Close()
	l.mu.Unlock()
	l.compressWG.Wait()
	return err
}

func gzipFile(path string) {
	in, err := os.Open(path) // #nosec G304 -- rotated audit path is derived from the operator-configured audit path.
	if err != nil {
		slog.Error("audit gzip open", "err", err)
		return
	}
	defer in.Close()
	out, err := os.OpenFile(path+".gz", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- compressed path is derived from the rotated audit path.
	if err != nil {
		slog.Error("audit gzip create", "err", err)
		return
	}
	outClosed := false
	defer func() {
		if !outClosed {
			_ = out.Close()
		}
	}()
	// O_TRUNC keeps an existing archive's mode; force 0600 in case a previous
	// run or a packaging step created it world-readable. A failure is logged:
	// the plain rotated file is still on disk until the gzip completes, so
	// aborting here would not improve confidentiality.
	if err := tightenMode(out, path+".gz"); err != nil {
		slog.Error("audit archive permissions could not be verified", "err", err, "path", path+".gz")
	}
	gw := gzip.NewWriter(out)
	if _, err := io.Copy(gw, in); err != nil {
		slog.Error("audit gzip copy", "err", err)
		return
	}
	if err := gw.Close(); err != nil {
		slog.Error("audit gzip close", "err", err)
		return
	}
	outClosed = true
	if err := out.Close(); err != nil {
		slog.Error("audit gzip output close", "err", err)
		return
	}
	if err := os.Remove(path); err != nil {
		slog.Error("audit gzip remove", "err", err)
	}
}
