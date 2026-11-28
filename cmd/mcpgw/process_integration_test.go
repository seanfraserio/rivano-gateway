//go:build integration

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/auth"
)

// This is process wiring coverage, not Docker or independent MCP conformance.
func TestProcessTrafficReloadAndPendingAuditShutdown(t *testing.T) {
	dir := t.TempDir()
	rawKey := "process-auth-test-key"
	hash, err := auth.HashKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}

	// Build exactly once per test, inheriting the caller's GOTOOLCHAIN. Race
	// instrumentation covers the child too, not just the HTTP fixtures.
	binary := filepath.Join(dir, "mcpgw")
	buildCtx, cancelBuild := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancelBuild()
	build := exec.CommandContext(buildCtx, "go", "build", "-race", "-p=1", "-o", binary, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build gateway: %v\n%s", err, output)
	}

	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		upstreamCalls.Add(1)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params struct {
				Arguments struct {
					Stream bool `json:"stream"`
				} `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var result any
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "process-session")
			result = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "process-upstream", "version": "1"}}
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		case "tools/list":
			result = map[string]any{"tools": []any{map[string]any{"name": "fs_read", "inputSchema": map[string]any{"type": "object"}}}}
		case "tools/call":
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "process-result"}}}
		default:
			http.Error(w, "unexpected method", 400)
			return
		}
		response, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
		if err != nil {
			t.Error(err)
			return
		}
		if req.Params.Arguments.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "data: %s\n\n", response)
			w.(http.Flusher).Flush()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(response)
	}))
	t.Cleanup(upstream.Close)

	// First delivery fails. Later attempts remain pending until the test has
	// observed SIGTERM's readiness transition; then permit a successful flush.
	failed := make(chan struct{})
	pending := make(chan struct{})
	release := make(chan struct{})
	delivered := make(chan string, 16)
	var failOnce, pendingOnce, releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		first := false
		failOnce.Do(func() { first = true; close(failed) })
		if first {
			http.Error(w, "coordinated failure", http.StatusServiceUnavailable)
			return
		}
		pendingOnce.Do(func() { close(pending) })
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		w.WriteHeader(http.StatusNoContent)
		select {
		case delivered <- string(body):
		default:
		}
	}))
	t.Cleanup(webhook.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "gateway.yaml")
	auditPath := filepath.Join(dir, "audit.jsonl")
	const window = 500 * time.Millisecond
	const grace = 100 * time.Millisecond
	writeConfig := func(reload bool) {
		t.Helper()
		policy, sinks, extra := "rules: []", "", ""
		if reload {
			policy = "rules: [{id: process-deny-read, action: deny, when: {tool_name: fs_read}}]"
			// A restart-only change proves /readyz reflects this actual reload.
			extra = "max_sse_frame_bytes: 2097152\n"
			sinks = fmt.Sprintf(`
  sinks:
    - type: webhook
      url: %q
      allow_insecure: true
      flush_interval: 200ms
      flush_batch_lines: 100
      retry: {max_attempts: 1, initial_interval: 1ms, max_interval: 1ms}
`, webhook.URL)
		}
		contents := fmt.Sprintf(`listen: %q
upstreams: [{name: local, url: "%s"}]
default_upstream: local
routes: [{match: {tool_prefix: fs_}, upstream: local}]
auth:
  enabled: true
  keys: [{id: process-key, hash: %q, scopes: ["*"]}]
telemetry: {customer: {enabled: false}, operator: {enabled: false}}
shutdown: {drain_signal_window: 500ms, grace: 100ms}
policy: {default_action: allow, %s}
%saudit:
  path: %q
  max_size_mb: 1
%s`, addr, upstream.URL, hash, policy, extra, auditPath, sinks)
		tmp := configPath + ".next"
		if err := os.WriteFile(tmp, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, configPath); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(false)

	logPath := filepath.Join(dir, "process.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logFile.Close() })
	cmd := exec.Command(binary, "--config", configPath)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() { waitErr = cmd.Wait(); close(done) }()
	// Always kill AND reap on failure, and only signal this test-owned process.
	t.Cleanup(func() {
		unblock()
		select {
		case <-done:
		default:
			_ = cmd.Process.Kill()
			<-done
		}
		if t.Failed() {
			output, _ := os.ReadFile(logPath)
			t.Logf("gateway subprocess output:\n%s", output)
		}
	})
	client := &http.Client{Timeout: 2 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	baseURL := "http://" + addr
	request := func(method, path, payload, key string) (int, string, http.Header, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, method, baseURL+path, strings.NewReader(payload))
		if err != nil {
			return 0, "", nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), resp.Header, err
	}
	eventually := func(label string, budget time.Duration, check func() bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			if check() {
				return
			}
			select {
			case <-done:
				t.Fatalf("%s: gateway exited: %v", label, waitErr)
			case <-ctx.Done():
				t.Fatalf("%s did not happen within %s", label, budget)
			case <-ticker.C:
			}
		}
	}
	eventually("startup readyz", 10*time.Second, func() bool {
		status, body, _, err := request("GET", "/readyz", "", "")
		return err == nil && status == 200 && strings.Contains(body, `"status":"ok"`)
	})
	const call = `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fs_read","arguments":{"stream":false}}}`
	before := upstreamCalls.Load()
	status, body, _, err := request("POST", "/mcp", call, "")
	if err != nil || status != 401 || upstreamCalls.Load() != before {
		t.Fatalf("unauthenticated request: status=%d body=%s err=%v", status, body, err)
	}
	cases := []struct {
		name, payload, want, contentType string
		status                           int
	}{
		{"initialize", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"process-client","version":"1"}}}`, "process-upstream", "application/json", 200},
		{"initialized", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, "", "", 202},
		{"tools/list", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, "fs_read", "application/json", 200},
		{"JSON tool call", call, "process-result", "application/json", 200},
		{"SSE tool call", strings.Replace(call, `"stream":false`, `"stream":true`, 1), "data: ", "text/event-stream", 200},
	}
	for _, tc := range cases {
		status, body, headers, err := request("POST", "/mcp", tc.payload, rawKey)
		if err != nil || status != tc.status || !strings.Contains(body, tc.want) || !strings.Contains(headers.Get("Content-Type"), tc.contentType) {
			t.Fatalf("%s: status=%d headers=%v body=%s err=%v", tc.name, status, headers, body, err)
		}
		if tc.name == "initialize" && (!strings.HasPrefix(headers.Get("Mcp-Session-Id"), "v1.") || strings.Contains(headers.Get("Mcp-Session-Id"), "process-session")) {
			t.Fatalf("want a wrapped (not raw upstream) session header: %v", headers)
		}
		if tc.name == "SSE tool call" && !strings.Contains(body, "process-result") {
			t.Fatalf("SSE result missing: %s", body)
		}
	}
	writeConfig(true)
	if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	eventually("SIGHUP policy publication", 10*time.Second, func() bool {
		status, body, _, err := request("POST", "/mcp", call, rawKey)
		return err == nil && status == 403 && strings.Contains(body, "policy_denied")
	})
	eventually("SIGHUP readiness publication", 10*time.Second, func() bool {
		status, body, _, err := request("GET", "/readyz", "", "")
		return err == nil && status == 200 && strings.Contains(body, `"restart_pending"`) && strings.Contains(body, `"max_sse_frame_bytes"`)
	})
	before = upstreamCalls.Load()
	status, body, _, err = request("POST", "/mcp", call, rawKey)
	if err != nil || status != 403 || upstreamCalls.Load() != before {
		t.Fatalf("reloaded deny reached upstream: status=%d body=%s err=%v", status, body, err)
	}
	await := func(label string, ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-done:
			t.Fatalf("%s: early exit: %v", label, waitErr)
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %s", label)
		}
	}
	await("failed webhook delivery", failed)
	await("pending webhook retry", pending)
	started := time.Now()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	eventually("SIGTERM draining readiness", window, func() bool {
		status, _, _, err := request("GET", "/readyz", "", "")
		return err == nil && status == http.StatusServiceUnavailable
	})
	// Keep delivery blocked beyond the load-balancer window, until HTTP has
	// stopped accepting. Pending audit must survive into final cleanup rather
	// than merely completing during the readiness delay.
	eventually("HTTP listener stopped with audit pending", 3*time.Second, func() bool {
		_, _, _, err := request("GET", "/readyz", "", "")
		return err != nil
	})
	unblock()
	// Configured HTTP window + grace + the documented 30s cleanup budget.
	budget := window + grace + 30*time.Second
	select {
	case <-done:
		if waitErr != nil {
			t.Fatalf("gateway exit: %v", waitErr)
		}
	case <-time.After(time.Until(started.Add(budget))):
		t.Fatalf("SIGTERM did not exit within %s with audit pending", budget)
	}
	select {
	case body := <-delivered:
		if !strings.Contains(body, "process-deny-read") {
			t.Fatalf("delivery omitted pending denied record: %s", body)
		}
	default:
		t.Fatal("gateway exited before pending audit delivery completed")
	}
	audit, err := os.ReadFile(auditPath)
	if err != nil || !strings.Contains(string(audit), "process-deny-read") {
		t.Fatalf("local audit missing reload decision: %s err=%v", audit, err)
	}
	t.Logf("compiled gateway served authenticated JSON/SSE, applied SIGHUP, and exited in %s with pending audit delivered (budget %s)", time.Since(started), budget)
}
