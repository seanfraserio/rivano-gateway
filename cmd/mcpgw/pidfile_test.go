package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestWritePidfile_WritesCurrentPid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpgw.pid")
	if err := writePidfile(path); err != nil {
		t.Fatalf("write: %v", err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	got, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got != os.Getpid() {
		t.Fatalf("expected pid %d, got %d", os.Getpid(), got)
	}
}

func TestWritePidfile_RefusesExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpgw.pid")
	if err := os.WriteFile(path, []byte("999999\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	err := writePidfile(path)
	if err == nil {
		t.Fatalf("expected refusal to overwrite existing pidfile")
	}
}

func TestReadPidfile_OK(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpgw.pid")
	if err := os.WriteFile(path, []byte("4242\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	got, err := readPidfile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if got != 4242 {
		t.Fatalf("expected 4242, got %d", got)
	}
}

func TestReadPidfile_BadContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpgw.pid")
	if err := os.WriteFile(path, []byte("not-a-pid"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := readPidfile(path); err == nil {
		t.Fatalf("expected error on non-integer body")
	}
}

func TestRemovePidfile_Idempotent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "missing.pid")
	// Should not panic or error even though file doesn't exist.
	removePidfile(path)
	if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	removePidfile(path)
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected file to be gone")
	}
}

// A corrupt pidfile must not be able to direct SIGHUP at pid 0 or a negative
// pid, both of which signal a process group on Unix.
func TestReadPidfile_RejectsUnsafePids(t *testing.T) {
	for _, body := range []string{"0\n", "-5\n"} {
		dir := t.TempDir()
		path := filepath.Join(dir, "mcpgw.pid")
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatalf("seed: %v", err)
		}
		if _, err := readPidfile(path); err == nil {
			t.Fatalf("readPidfile accepted unsafe pid %q", body)
		}
	}

	// PID 1 is legitimate in a container (mcpgw runs as PID 1), so it is
	// accepted; the reload command warns about the host-init reading.
	dir := t.TempDir()
	path := filepath.Join(dir, "mcpgw.pid")
	if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if got, err := readPidfile(path); err != nil || got != 1 {
		t.Fatalf("readPidfile(1) = %d, %v; want 1, nil", got, err)
	}
}
