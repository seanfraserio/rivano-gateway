package audit

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type captureSink struct {
	lines [][]byte
}

func (s *captureSink) Push(line []byte) {
	s.lines = append(s.lines, append([]byte(nil), line...))
}

func TestEntry_principalSerialized_sessionOmittedWhenEmpty(t *testing.T) {
	b, err := json.Marshal(Entry{Principal: "key:abc"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"principal":"key:abc"`) {
		t.Errorf("principal not serialized: %s", s)
	}
	if strings.Contains(s, "session_id") {
		t.Errorf("empty session_id should be omitted: %s", s)
	}
}

func TestEntry_sessionSerializedWhenPresent(t *testing.T) {
	b, _ := json.Marshal(Entry{SessionID: "s1", Principal: "oauth:sub:alice"})
	if !strings.Contains(string(b), `"session_id":"s1"`) {
		t.Errorf("session_id should serialize when present: %s", b)
	}
}

// TestEntry_guardrailFieldsSerialized pins the Task 8 guardrail marker:
// name/verdict/latency serialize when set and vanish when empty/zero, so a
// request that never triggered a guardrail callout carries no trace of them.
func TestEntry_guardrailFieldsSerialized(t *testing.T) {
	b, err := json.Marshal(Entry{GuardrailName: "pii-filter", GuardrailVerdict: "error_failopen", GuardrailLatency: 12})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`"guardrail_name":"pii-filter"`, `"guardrail_verdict":"error_failopen"`, `"guardrail_latency_ms":12`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in serialized entry: %s", want, s)
		}
	}

	b, _ = json.Marshal(Entry{Action: "allow"})
	if s := string(b); strings.Contains(s, "guardrail_") {
		t.Errorf("unset guardrail fields must be omitted: %s", s)
	}
}

func TestLogger_writesJSONL(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	l, err := NewLogger(path, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	for i := 0; i < 3; i++ {
		l.Write(Entry{SessionID: "s", Method: "tools/call", ToolName: "x", Action: "allow", LatencyMS: int64(i)})
	}
	l.Sync()

	f, _ := os.Open(path)
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("invalid JSONL: %v", err)
		}
		n++
	}
	if n != 3 {
		t.Errorf("lines=%d", n)
	}
}

func TestLogger_assignsStableEventID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	l, err := NewLogger(path, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	l.Write(Entry{SessionID: "s", Method: "tools/call", ToolName: "x", Action: "allow"})
	l.Write(Entry{EventID: "operator-supplied", SessionID: "s", Method: "tools/call", ToolName: "x", Action: "deny"})
	l.Sync()

	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	var got []Entry
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("invalid JSONL: %v", err)
		}
		got = append(got, e)
	}
	if len(got) != 2 {
		t.Fatalf("entries=%d, want 2", len(got))
	}
	if got[0].EventID == "" {
		t.Fatal("logger must assign event_id when caller leaves it empty")
	}
	if got[1].EventID != "operator-supplied" {
		t.Fatalf("explicit event_id=%q, want preserved operator-supplied", got[1].EventID)
	}
	if got[0].EventID == got[1].EventID {
		t.Fatalf("event_id values must be unique; both were %q", got[0].EventID)
	}
}

func TestLogger_forwardsLineToSinkAfterLocalWrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	sink := &captureSink{}
	l, err := NewLogger(path, 1, false, WithSink(sink))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	l.Write(Entry{SessionID: "s", Method: "tools/call", ToolName: "x", Action: "allow"})
	l.Sync()

	if len(sink.lines) != 1 {
		t.Fatalf("sink lines=%d, want 1", len(sink.lines))
	}
	if got := string(sink.lines[0]); got == "" || got[len(got)-1] != '\n' {
		t.Fatalf("sink line should be JSONL with newline, got %q", got)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("local audit missing: %v", err)
	}
}

func TestLoggerLocalWriteFailureStillFansOut(t *testing.T) {
	sink := &captureSink{}
	l, err := NewLogger(filepath.Join(t.TempDir(), "audit.jsonl"), 1, false, WithSink(sink))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.f.Close(); err != nil {
		t.Fatal(err)
	}
	l.Write(Entry{EventID: "disk-failure", Action: "deny"})
	var entry Entry
	if len(sink.lines) != 1 || json.Unmarshal(sink.lines[0], &entry) != nil || entry.EventID != "disk-failure" || l.size != 0 {
		t.Fatalf("remote records=%q local bytes=%d", sink.lines, l.size)
	}
}

func TestLogger_setSinkSwapsFanout(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	first := &captureSink{}
	second := &captureSink{}
	l, err := NewLogger(path, 1, false, WithSink(first))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	old := l.SetSink(second)
	if old != first {
		t.Fatalf("old sink=%T, want first", old)
	}
	l.Write(Entry{SessionID: "s", Method: "tools/call", ToolName: "x", Action: "allow"})

	if len(first.lines) != 0 {
		t.Fatalf("first sink lines=%d, want 0", len(first.lines))
	}
	if len(second.lines) != 1 {
		t.Fatalf("second sink lines=%d, want 1", len(second.lines))
	}
}

// TestLogger_doesNotPanicOnWriteAfterClose proves that a write to a closed
// underlying file does not propagate (the proxy hot path keeps serving) and
// that the post-edit slog.Error path is reached without crashing. We can't
// observe the slog output without rewiring the default handler, but the
// regression risk is "Write panics or blocks forever," which this guards.
func TestLogger_doesNotPanicOnWriteAfterClose(t *testing.T) {
	dir := t.TempDir()
	l, err := NewLogger(filepath.Join(dir, "a.jsonl"), 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	// must not panic, must not block
	l.Write(Entry{SessionID: "s", Method: "tools/call", Action: "allow"})
}

// TestLogger_rotatesAtMaxBytes characterizes successful size-based rotation:
// once cumulative bytes reach maxBytes, the active file is rolled to
// <path>.<ns> and a fresh file is opened. Guards the in-process size counter.
func TestLogger_rotatesAtMaxBytes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	l, err := NewLogger(path, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()  //nolint:errcheck
	l.maxBytes = 200 // small cap so a handful of entries trips rotation

	for i := 0; i < 30; i++ {
		l.Write(Entry{Action: "allow", Method: "tools/call", SessionID: "s"})
	}

	matches, _ := filepath.Glob(path + ".*")
	if len(matches) == 0 {
		t.Fatal("expected at least one rotated file after exceeding maxBytes")
	}
	// The live file must still exist and be small (post-rotation, mid-batch).
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("active audit file missing after rotation: %v", err)
	}
}

// TestLogger_rotationReopenFailureDoesNotPanic guards Codex finding #3.
// Pre-fix, when reopen at the original path failed after rotation, l.f was
// silently set to nil and the next Write/Sync/Close panicked. Post-fix, we
// undo the rename and keep the old file descriptor live. This test removes
// the parent directory between rotation triggers to make reopen fail.
func TestLogger_rotationReopenFailureDoesNotPanic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "subdir", "a.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	// maxSize=1 byte so first Write triggers rotation.
	l, err := NewLogger(path, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// Force rotation maxBytes to 1 byte (NewLogger set maxBytes=0 above).
	l.mu.Lock()
	l.maxBytes = 1
	l.mu.Unlock()

	// Remove the parent directory so the post-rename OpenFile fails.
	if err := os.RemoveAll(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}

	// Must not panic; behavior is "log error, keep going on old fd".
	l.Write(Entry{Action: "allow", Method: "tools/call"})
	l.Write(Entry{Action: "allow", Method: "tools/call"}) // second write also OK
	if err := l.Sync(); err != nil {
		t.Logf("Sync returned: %v (expected on missing dir, must not panic)", err)
	}
}

func TestGzipFile_createsPrivateArchive(t *testing.T) {
	oldUmask := syscall.Umask(0)
	defer syscall.Umask(oldUmask)

	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl.1")
	if err := os.WriteFile(path, []byte(`{"action":"allow"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gzipFile(path)

	fi, err := os.Stat(path + ".gz")
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("archive permissions=%#o, want 0600", got)
	}
}

// TestLogger_tightensExistingFilePermissions covers the case O_CREATE cannot:
// an audit file left behind by an earlier run (or a packaging step) with a
// group- or world-readable mode. Appending to it would keep exposing every
// record, so opening the logger must force 0600 without discarding content.
func TestLogger_tightensExistingFilePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	if err := os.WriteFile(path, []byte(`{"action":"allow"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}

	l, err := NewLogger(path, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o600 {
		t.Fatalf("audit mode=%#o, want 0600 after opening an existing log", got)
	}

	l.Write(Entry{Action: "allow", Method: "tools/call"})
	l.Sync()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"action":"allow"`) {
		t.Fatalf("existing content/append lost: %q", body)
	}
	if strings.Count(string(body), "\n") != 2 {
		t.Fatalf("lines=%d, want 2 (existing + appended): %q", strings.Count(string(body), "\n"), body)
	}
}

// TestNewLogger_allowsNonRegularTarget pins the exemption in tightenMode: an
// operator may send the audit stream to /dev/stdout or a FIFO, where a chmod
// would be meaningless or harmful. Such a target must open cleanly.
func TestNewLogger_allowsNonRegularTarget(t *testing.T) {
	l, err := NewLogger("/dev/null", 1, false)
	if err != nil {
		t.Fatalf("NewLogger(/dev/null): %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

// TestLogger_compressesRotatedFiles proves the bounded compressor actually
// drains: a rotation burst leaves .gz archives with the original JSONL content
// and removes the intermediate plain file.
func TestLogger_compressesRotatedFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.jsonl")
	l, err := NewLogger(path, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	// Drain the shared compressor before TempDir's cleanup removes the files
	// (defers run LIFO: Close, then wait, then RemoveAll).
	defer defaultRotationCompressor.wait()
	defer l.Close()
	l.mu.Lock()
	l.maxBytes = 160 // force several rotations
	l.mu.Unlock()

	for i := 0; i < 60; i++ {
		l.Write(Entry{Action: "allow", Method: "tools/call", SessionID: "s"})
	}
	defaultRotationCompressor.wait()

	archives, _ := filepath.Glob(path + ".*.gz")
	if len(archives) == 0 {
		t.Fatal("no compressed archive produced")
	}

	f, err := os.Open(archives[0])
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("archive is not gzip: %v", err)
	}
	defer zr.Close()
	data, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("decompress: %v", err)
	}
	if len(data) == 0 || !strings.Contains(string(data), `"action":"allow"`) {
		t.Fatalf("archive content=%q, want JSONL audit records", data)
	}
}

// TestRotationCompressor_backlogIsBounded pins that enqueue never blocks and
// refuses work once the backlog is full, so a rotation burst cannot spawn one
// gzip per file.
func TestRotationCompressor_backlogIsBounded(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	c := newRotationCompressor(1, 1, func(string) {
		started <- struct{}{}
		<-release
	})

	if !c.enqueue("a") {
		t.Fatal("first enqueue rejected")
	}
	<-started // worker is busy with "a"
	if !c.enqueue("b") {
		t.Fatal("second enqueue rejected; backlog should hold one item")
	}
	if c.enqueue("c") {
		t.Fatal("third enqueue accepted; backlog must be bounded")
	}

	close(release)
	c.wait()
	c.close()
	if c.enqueue("d") {
		t.Fatal("enqueue accepted after close")
	}
}

func TestRotationCompressor_workerCountIsBounded(t *testing.T) {
	var active, peak int32
	var mu sync.Mutex
	gate := make(chan struct{})
	c := newRotationCompressor(1, 4, func(string) {
		n := atomic.AddInt32(&active, 1)
		mu.Lock()
		if n > peak {
			peak = n
		}
		mu.Unlock()
		<-gate
		atomic.AddInt32(&active, -1)
	})
	for _, p := range []string{"a", "b", "c", "d"} {
		if !c.enqueue(p) {
			t.Fatalf("enqueue(%q) rejected", p)
		}
	}
	time.Sleep(50 * time.Millisecond) // let the worker pick up a file
	mu.Lock()
	gotPeak := peak
	mu.Unlock()
	close(gate)
	c.wait()
	c.close()
	if gotPeak > 1 {
		t.Fatalf("peak concurrent compression=%d, want 1", gotPeak)
	}
}

func TestLogger_doesNotRotateNonRegularTarget(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "audit.pipe")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	// Open a reader in the background so O_WRONLY open and writes do not block.
	rdReady := make(chan *os.File, 1)
	rdDone := make(chan struct{})
	go func() {
		defer close(rdDone)
		rf, err := os.OpenFile(fifo, os.O_RDONLY, 0)
		rdReady <- rf
		if err != nil {
			return
		}
		defer rf.Close()
		_, _ = io.Copy(io.Discard, rf)
	}()

	l, err := NewLogger(fifo, 0, true)
	if err != nil {
		t.Fatalf("NewLogger(fifo): %v", err)
	}
	rf := <-rdReady
	if rf == nil {
		t.Fatal("failed to open fifo reader")
	}
	l.mu.Lock()
	l.maxBytes = 10
	isReg := l.isRegular
	l.mu.Unlock()
	if isReg {
		t.Fatal("FIFO wrongly marked isRegular=true")
	}

	for i := 0; i < 10; i++ {
		l.Write(Entry{Action: "allow", Method: "tools/call", SessionID: "s"})
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	<-rdDone

	matches, _ := filepath.Glob(fifo + ".*")
	if len(matches) != 0 {
		t.Fatalf("non-regular target must never be rotated, found %v", matches)
	}
}

func TestLogger_closeDrainsCompressionAndAllowsSubsequentLoggers(t *testing.T) {
	dir := t.TempDir()
	p1 := filepath.Join(dir, "first.jsonl")
	l1, err := NewLogger(p1, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	l1.mu.Lock()
	l1.maxBytes = 160
	l1.mu.Unlock()
	for i := 0; i < 30; i++ {
		l1.Write(Entry{Action: "allow", Method: "tools/call", SessionID: "s1"})
	}
	// Close alone (without calling defaultRotationCompressor.wait()) must
	// drain l1's queued compressions before returning.
	if err := l1.Close(); err != nil {
		t.Fatal(err)
	}
	archives1, _ := filepath.Glob(p1 + ".*.gz")
	if len(archives1) == 0 {
		t.Fatal("l1.Close() returned before rotated files were compressed")
	}

	// Closing l1 must not shut down defaultRotationCompressor for later loggers.
	p2 := filepath.Join(dir, "second.jsonl")
	l2, err := NewLogger(p2, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	l2.mu.Lock()
	l2.maxBytes = 160
	l2.mu.Unlock()
	for i := 0; i < 30; i++ {
		l2.Write(Entry{Action: "allow", Method: "tools/call", SessionID: "s2"})
	}
	if err := l2.Close(); err != nil {
		t.Fatal(err)
	}
	archives2, _ := filepath.Glob(p2 + ".*.gz")
	if len(archives2) == 0 {
		t.Fatal("second logger failed to compress after first logger closed")
	}
}

func TestLogger_WriteAfterCloseIsNoOp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "closed.jsonl")
	sink := &captureSink{}
	l, err := NewLogger(path, 1, false, WithSink(sink))
	if err != nil {
		t.Fatal(err)
	}
	l.Write(Entry{Method: "tools/call", Action: "allow"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	beforeInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Writing after Close must return early without touching the closed file or sink.
	l.Write(Entry{Method: "tools/call", Action: "deny"})
	afterInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if afterInfo.Size() != beforeInfo.Size() {
		t.Fatalf("file size changed after Close: before=%d after=%d", beforeInfo.Size(), afterInfo.Size())
	}
	if len(sink.lines) != 1 {
		t.Fatalf("sink received %d lines, want 1 (post-close write must not forward to sink)", len(sink.lines))
	}
}

func TestGzipFile_KeepsOriginalWhenArchiveCannotBeCreated(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "audit.jsonl.1")
	if err := os.WriteFile(src, []byte(`{"action":"allow"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Create a directory at src+".gz" so os.OpenFile fails; original must survive.
	if err := os.Mkdir(src+".gz", 0o700); err != nil {
		t.Fatal(err)
	}
	gzipFile(src)
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("original uncompressed audit file was removed despite gzip failure: %v", err)
	}
}
