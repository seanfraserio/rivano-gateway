package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sampleAuditJSONL = `{"ts":"2026-05-11T12:00:00Z","action":"allow","method":"tools/call","tool":"read","rule_id":""}
{"ts":"2026-05-11T12:01:00Z","action":"deny","method":"tools/call","tool":"rm","rule_id":"block_rm"}
{"ts":"2026-05-11T12:02:00Z","action":"allow","method":"initialize"}
not-json
{"ts":"2026-05-11T12:03:00Z","action":"redact","method":"tools/call","tool":"read","rule_id":"scrub"}
`

func writeSampleAudit(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, []byte(sampleAuditJSONL), 0o600); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	return path
}

func TestAuditTail_FilterByAction(t *testing.T) {
	path := writeSampleAudit(t)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"audit", "tail", "--path=" + path, "--action=deny"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "rm") || strings.Contains(out, "read") {
		t.Fatalf("filter by action=deny did not isolate rm:\n%s", out)
	}
}

func TestAuditTail_BadLineSkipped(t *testing.T) {
	path := writeSampleAudit(t)
	stderr := captureStderr(t, func() {
		out := captureStdout(t, func() {
			code := rootCommand().dispatch([]string{"audit", "tail", "--path=" + path})
			if code != exitOK {
				t.Fatalf("expected exitOK, got %d", code)
			}
		})
		_ = out
	})
	if !strings.Contains(stderr, "unparseable") {
		t.Fatalf("expected warning about unparseable line, got: %s", stderr)
	}
}

func TestAuditStats_Aggregates(t *testing.T) {
	// Make the file recent enough to land within the default 1h window.
	path := writeSampleAudit(t)
	// Rewrite with `now`-relative timestamps so the test isn't time-bombed.
	now := time.Now().UTC()
	lines := []string{
		`{"ts":"` + now.Add(-30*time.Minute).Format(time.RFC3339Nano) + `","action":"allow","method":"tools/call","tool":"read"}`,
		`{"ts":"` + now.Add(-29*time.Minute).Format(time.RFC3339Nano) + `","action":"deny","method":"tools/call","tool":"rm","rule_id":"block_rm"}`,
		`{"ts":"` + now.Add(-28*time.Minute).Format(time.RFC3339Nano) + `","action":"deny","method":"tools/call","tool":"rm","rule_id":"block_rm"}`,
		`{"ts":"` + now.Add(-2*time.Hour).Format(time.RFC3339Nano) + `","action":"allow","method":"old"}`,
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"audit", "stats", "--path=" + path, "--since=1h"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "total:      3") {
		t.Fatalf("expected 3 records in last hour, got: %s", out)
	}
	if !strings.Contains(out, "rm") {
		t.Fatalf("top-tools should include rm: %s", out)
	}
}

// TestScanAudit_ParseDirect locks down the scanner's per-line skip behavior
// independent of stdout capture, so an internal change to the line-too-big
// path is easy to spot.
func TestScanAudit_ParseDirect(t *testing.T) {
	in := strings.NewReader(sampleAuditJSONL)
	var w bytes.Buffer
	scanAudit(in, tailFilter{action: "redact"}, false, &w)
	got := w.String()
	if !strings.Contains(got, "redact") {
		t.Fatalf("expected redact line in output: %s", got)
	}
	if strings.Contains(got, "allow") {
		t.Fatalf("non-redact lines leaked: %s", got)
	}
}
