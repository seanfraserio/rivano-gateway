package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestRequestIsLoopback(t *testing.T) {
	cases := []struct {
		remoteAddr string
		want       bool
	}{
		{"127.0.0.1:1234", true},
		{"[::1]:1234", true},
		{"localhost:1234", true},
		{"192.0.2.10:1234", false},
		{"10.0.0.7:443", false},
		{"", false},
	}
	for _, tc := range cases {
		r := httptest.NewRequest(http.MethodGet, "/readyz", nil)
		r.RemoteAddr = tc.remoteAddr
		if got := requestIsLoopback(r); got != tc.want {
			t.Errorf("requestIsLoopback(%q) = %v, want %v", tc.remoteAddr, got, tc.want)
		}
	}
}

// /readyz is unauthenticated. Remote callers get status only; same-host
// callers keep the documented diagnostic detail.
func TestWriteReadyzForRequestHidesDetailFromRemote(t *testing.T) {
	remote := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	remote.RemoteAddr = "192.0.2.10:5555"
	rec := httptest.NewRecorder()
	writeReadyzForRequest(rec, remote, false, []string{"routes"}, 9)

	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d, want 200", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("cache-control=%q, want no-store", cc)
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["status"] != "ok" {
		t.Fatalf("status=%v, want ok", body["status"])
	}
	if _, ok := body["restart_pending"]; ok {
		t.Fatalf("remote response leaked restart_pending: %v", body)
	}
	if _, ok := body["audit_sink_dropped_records"]; ok {
		t.Fatalf("remote response leaked audit drop count: %v", body)
	}

	local := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	local.RemoteAddr = "127.0.0.1:5555"
	rec = httptest.NewRecorder()
	writeReadyzForRequest(rec, local, false, []string{"routes"}, 9)
	body = nil
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if _, ok := body["restart_pending"]; !ok {
		t.Fatalf("loopback response missing restart_pending: %v", body)
	}
	if got := body["audit_sink_dropped_records"]; got != float64(9) {
		t.Fatalf("audit_sink_dropped_records=%v, want 9", got)
	}

	// Draining still yields 503 for every caller, with the same no-store rule.
	rec = httptest.NewRecorder()
	writeReadyzForRequest(rec, remote, true, nil, 0)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("draining code=%d, want 503", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("draining cache-control=%q, want no-store", cc)
	}
}

// Startup failures after the pidfile write used to call os.Exit, bypassing the
// deferred removePidfile and leaving a stale file that blocks the next start.
func TestRunServerRemovesPidfileWhenStartupFails(t *testing.T) {
	configPath := writeMinimalConfig(t)
	if err := os.Remove(filepath.Join(filepath.Dir(configPath), "audit")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(configPath), "audit"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(t.TempDir(), "mcpgw.pid")

	if code := runServer([]string{"-config", configPath, "-pidfile", pidPath}); code != exitCantCreate {
		t.Fatalf("runServer exit=%d, want %d", code, exitCantCreate)
	}
	if _, err := os.Stat(pidPath); !os.IsNotExist(err) {
		t.Fatalf("pidfile survived failed startup: %v", err)
	}
}
