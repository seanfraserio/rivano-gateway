package proxy

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

// runtimeAuthHandler builds a single-upstream handler with NO authentication,
// exactly like an anonymous deployment. The affinity/ownership map is
// deliberately absent until a live runtime authenticates callers. It returns
// the audit log path for assertions.
func runtimeAuthHandler(t *testing.T, upstreamURL string) (*Handler, string) {
	t.Helper()
	eng, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatalf("policy.NewEngine: %v", err)
	}
	auditPath := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(auditPath, 1<<20, false)
	if err != nil {
		t.Fatalf("audit.NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	h := NewHandler(Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams:       map[string]string{"only": upstreamURL},
		DefaultUpstream: "only",
	})
	t.Cleanup(h.Close)
	return h, auditPath
}

func runtimeAuthStore(t *testing.T) *auth.KeyStore {
	t.Helper()
	store, err := auth.NewStore([]auth.KeyConfig{
		{ID: "alice", Hash: mustAuthHash(t, "alice-secret")},
		{ID: "bob", Hash: mustAuthHash(t, "bob-secret")},
	}, time.Minute)
	if err != nil {
		t.Fatalf("auth.NewStore: %v", err)
	}
	return store
}

// A handler constructed anonymously can have authentication enabled by a hot
// reload. Task ownership is decided from the live runtime, so the checks must
// not be skipped because the affinity map did not exist at construction time:
// an authenticated caller may only follow a handle minted to it.
func TestProxy_TaskOwnershipAfterRuntimeAuthEnabled(t *testing.T) {
	upstream, hits := countingUpstream(t, createTaskJSON)
	h, _ := runtimeAuthHandler(t, upstream.URL)
	if h.taskAffinity.Load() != nil {
		t.Fatal("affinity map must not exist for an anonymous single-upstream handler")
	}

	// Enable authentication exactly as a reload would.
	h.SwapAuthStore(runtimeAuthStore(t))
	if h.taskAffinity.Load() != nil {
		t.Fatal("affinity map must be created lazily, not by the swap itself")
	}

	// Alice mints a task; learning the handle must create the map now that the
	// live runtime authenticates.
	if rec := postAs(h, "alice-secret", toolsCallBody); rec.Code != http.StatusOK {
		t.Fatalf("alice tools/call status=%d body=%s", rec.Code, rec.Body)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits=%d, want 1", hits.Load())
	}
	affinity := h.taskAffinity.Load()
	if affinity == nil {
		t.Fatal("affinity map was not created for an authenticated runtime")
	}
	if _, ok := affinity.Get("key:alice", "task-abc-123"); !ok {
		t.Fatal("alice's minted handle was not learned")
	}

	// Alice owns it and keeps her routing.
	if rec := postAs(h, "alice-secret", tasksGetBody); rec.Code != http.StatusOK {
		t.Fatalf("alice tasks/get status=%d body=%s", rec.Code, rec.Body)
	}
	if hits.Load() != 2 {
		t.Fatalf("upstream hits=%d, want 2", hits.Load())
	}

	// Bob never minted it. Before the runtime-aware map this fell through to
	// default_upstream and handed the upstream a foreign handle.
	rec := postAs(h, "bob-secret", tasksGetBody)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "task_not_found") {
		t.Fatalf("bob tasks/get status=%d body=%s, want 404 task_not_found", rec.Code, rec.Body)
	}
	if hits.Load() != 2 {
		t.Fatalf("foreign handle reached the upstream: hits=%d", hits.Load())
	}

	// An unknown handle is refused rather than default-routed.
	rec = postAs(h, "alice-secret", `{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"taskId":"never-seen"}}`)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "task_not_found") {
		t.Fatalf("unknown handle status=%d body=%s, want 404 task_not_found", rec.Code, rec.Body)
	}

	// A task method with no usable handle is malformed, not routable.
	rec = postAs(h, "alice-secret", `{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{}}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_params") {
		t.Fatalf("missing taskId status=%d body=%s, want 400 invalid_params", rec.Code, rec.Body)
	}
	if hits.Load() != 2 {
		t.Fatalf("rejected task requests reached the upstream: hits=%d", hits.Load())
	}
}

// A streamed progress notification is a notification, not the request's
// reply. It must be forwarded verbatim, must not be correlated against the
// inbound id, and must not bind a task handle to the caller: a taskId carried
// in progress params is data the upstream echoed, not proof of ownership.
func TestProxy_SSEProgressNotificationNotBoundToRequest(t *testing.T) {
	const progress = `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progressToken":1,"progress":50,"taskId":"task-foreign"}}`
	const reply = `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`

	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("event: message\ndata: " + progress + "\n\n" +
			"event: message\ndata: " + reply + "\n\n"))
	}))
	t.Cleanup(upstream.Close)

	h, auditPath := runtimeAuthHandler(t, upstream.URL)
	h.SwapAuthStore(runtimeAuthStore(t))

	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(toolsCallBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer alice-secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
	}
	out := rec.Body.String()
	if !strings.Contains(out, "notifications/progress") || !strings.Contains(out, `"progress":50`) {
		t.Fatalf("progress notification was not forwarded verbatim: %q", out)
	}
	if !strings.Contains(out, `"ok":true`) {
		t.Fatalf("correlated reply missing: %q", out)
	}
	if strings.Contains(out, "policy_denied") {
		t.Fatalf("progress notification was treated as an uncorrelated response: %q", out)
	}

	// The streamed notification must not bind a task handle to the request or
	// to the caller's affinity map.
	if affinity := h.taskAffinity.Load(); affinity == nil {
		t.Fatal("affinity map missing for an authenticated runtime")
	} else if _, ok := affinity.Get("key:alice", "task-foreign"); ok {
		t.Fatal("progress notification bound a task handle to the caller")
	}
	for _, line := range readAuditLinesFromPath(t, auditPath) {
		if line.TaskHandle != "" {
			t.Fatalf("audit bound a task handle from a progress notification: %+v", line)
		}
	}

	// A later tasks/* call for the echoed value is not owned and is refused.
	if rec := postAs(h, "alice-secret", `{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"taskId":"task-foreign"}}`); rec.Code != http.StatusNotFound {
		t.Fatalf("foreign handle status=%d body=%s, want 404", rec.Code, rec.Body)
	}
	if hits.Load() != 1 {
		t.Fatalf("upstream hits=%d, want 1 (only the original tools/call)", hits.Load())
	}
}
