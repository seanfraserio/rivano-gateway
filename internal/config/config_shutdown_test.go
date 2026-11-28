package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const shutdownBase = `
listen: 0.0.0.0:7332

upstreams: [{ name: fs, url: http://fs:9000 }]
routes: [{ match: { tool_prefix: fs_ }, upstream: fs }]
default_upstream: fs
policy: { rules: [] }
telemetry: { customer: { enabled: false }, operator: { enabled: false } }
audit: { path: /tmp/audit.jsonl }
`

func loadShutdownConfig(t *testing.T, extra string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(path, []byte(shutdownBase+extra), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestShutdownConfig_ParsesDurations(t *testing.T) {
	c, err := loadShutdownConfig(t, "shutdown:\n  grace: 45s\n  drain_signal_window: 7s\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Shutdown.Grace != 45*time.Second {
		t.Errorf("grace = %v, want 45s", c.Shutdown.Grace)
	}
	if c.Shutdown.DrainSignalWindow != 7*time.Second {
		t.Errorf("drain_signal_window = %v, want 7s", c.Shutdown.DrainSignalWindow)
	}
}

func TestShutdownConfig_DefaultGraceWhenOmitted(t *testing.T) {
	c, err := loadShutdownConfig(t, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Shutdown.Grace != 30*time.Second {
		t.Errorf("default grace = %v, want 30s", c.Shutdown.Grace)
	}
	if c.Shutdown.DrainSignalWindow != 0 {
		t.Errorf("default drain_signal_window = %v, want 0 (preserves current behavior)", c.Shutdown.DrainSignalWindow)
	}
}

func TestShutdownConfig_RejectsNegativeGrace(t *testing.T) {
	_, err := loadShutdownConfig(t, "shutdown:\n  grace: -1s\n")
	if err == nil {
		t.Fatal("Load: want error for negative grace, got nil")
	}
	if !strings.Contains(err.Error(), "shutdown.grace") {
		t.Errorf("error = %q, want it to mention shutdown.grace", err)
	}
}
