package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

const createTaskJSON = `{"jsonrpc":"2.0","id":1,"result":{"resultType":"task","taskId":"task-abc-123","status":"working"}}`
const tasksGetBody = `{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"taskId":"task-abc-123"}}`

// countingUpstream returns a server that answers every POST with body and
// counts hits.
func countingUpstream(t *testing.T, body string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s, &hits
}

func taskAffinityHandler(t *testing.T, logPath string, minterURL, otherURL string) *Handler {
	t.Helper()
	eng, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	logger, err := audit.NewLogger(logPath, 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })
	return NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"minter": minterURL, "other": otherURL},
		Routes:          []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "minter"}},
		DefaultUpstream: "other",
	})
}

// SEP-2663: tasks/get|update|cancel carry only params.taskId. After an
// upstream answers tools/call with a CreateTaskResult, follow-up tasks/*
// calls for that handle must reach the SAME upstream, not default_upstream.
func TestProxy_TaskAffinityRoutesToMintingUpstream(t *testing.T) {
	minter, minterHits := countingUpstream(t, createTaskJSON)
	other, otherHits := countingUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}`)
	h := taskAffinityHandler(t, t.TempDir()+"/a.jsonl", minter.URL, other.URL)

	// tools/call fs_read routes to minter, which mints task-abc-123.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody)))
	if rec.Code != 200 {
		t.Fatalf("tools/call status=%d body=%s", rec.Code, rec.Body.String())
	}

	// tasks/get for that handle must go back to minter, not default (other).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(tasksGetBody)))
	if rec.Code != 200 {
		t.Fatalf("tasks/get status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := minterHits.Load(); got != 2 {
		t.Fatalf("minter hits=%d, want 2 (tools/call + affinity-routed tasks/get)", got)
	}
	if got := otherHits.Load(); got != 0 {
		t.Fatalf("other hits=%d, want 0", got)
	}
}

// An unknown handle falls back to default_upstream — affinity is best-effort
// and a miss must reproduce pre-affinity behavior exactly.
func TestProxy_TaskAffinityMissFallsBackToDefault(t *testing.T) {
	minter, minterHits := countingUpstream(t, createTaskJSON)
	other, otherHits := countingUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}`)
	h := taskAffinityHandler(t, t.TempDir()+"/a.jsonl", minter.URL, other.URL)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(
		`{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"taskId":"never-seen"}}`)))
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if minterHits.Load() != 0 || otherHits.Load() != 1 {
		t.Fatalf("hits minter=%d other=%d, want 0/1", minterHits.Load(), otherHits.Load())
	}
}

// A CreateTaskResult delivered as an SSE frame must create affinity too.
func TestProxy_TaskAffinityLearnsFromSSEFrame(t *testing.T) {
	var minterHits atomic.Int64
	minter := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		minterHits.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte("data: " + createTaskJSON + "\n\n"))
	}))
	t.Cleanup(minter.Close)
	other, otherHits := countingUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}`)
	h := taskAffinityHandler(t, t.TempDir()+"/a.jsonl", minter.URL, other.URL)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody)))
	if rec.Code != 200 {
		t.Fatalf("tools/call status=%d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(tasksGetBody)))
	if minterHits.Load() != 2 || otherHits.Load() != 0 {
		t.Fatalf("hits minter=%d other=%d, want 2/0", minterHits.Load(), otherHits.Load())
	}
}

// Single-upstream deployments bypass the map entirely — no memory spent on
// affinity that cannot change a routing decision.
func TestProxy_TaskAffinityBypassedSingleUpstream(t *testing.T) {
	minter, _ := countingUpstream(t, createTaskJSON)
	eng, _ := policy.NewEngine(nil)
	logger, err := audit.NewLogger(t.TempDir()+"/a.jsonl", 1<<20, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"minter": minter.URL},
		DefaultUpstream: "minter",
	})
	if h.taskAffinity.Load() != nil {
		t.Fatal("taskAffinity should be nil for a single-upstream anonymous deployment")
	}
}

// The routed handle is auditable: tasks/* audit lines carry task_handle so
// one logical task correlates across its create/poll/cancel RPCs.
func TestProxy_TaskHandleInAudit(t *testing.T) {
	minter, _ := countingUpstream(t, createTaskJSON)
	other, _ := countingUpstream(t, `{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}`)
	logPath := t.TempDir() + "/a.jsonl"
	h := taskAffinityHandler(t, logPath, minter.URL, other.URL)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody)))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(tasksGetBody)))

	lines := readAuditLines(t, logPath)
	var sawCreate, sawGet bool
	for _, l := range lines {
		if l.Method == "tools/call" && l.TaskHandle == "task-abc-123" {
			sawCreate = true
		}
		if l.Method == "tasks/get" && l.TaskHandle == "task-abc-123" {
			sawGet = true
		}
	}
	if !sawCreate || !sawGet {
		t.Fatalf("audit lines missing task_handle: create=%v get=%v lines=%+v", sawCreate, sawGet, lines)
	}
}
