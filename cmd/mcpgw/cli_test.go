package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/auth"
)

// mustHash returns an argon2id hash of raw, suitable for embedding in test
// config YAML. Argon2id is intentionally slow; tests that need many keys
// should share the same hash via a sync.Once.
func mustHash(t *testing.T, raw string) string {
	t.Helper()
	h, err := auth.HashKey(raw)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	return h
}

// captureStdout temporarily redirects os.Stdout so we can assert on a
// command's output. It returns whatever the command wrote, plus any error
// from the pipe plumbing. Tests must not run in parallel because os.Stdout
// is a process-global.
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	done := make(chan struct{})
	var buf bytes.Buffer
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()
	fn()
	_ = w.Close()
	<-done
	return buf.String()
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stderr = w
	defer func() { os.Stderr = old }()
	done := make(chan struct{})
	var buf bytes.Buffer
	go func() {
		_, _ = io.Copy(&buf, r)
		close(done)
	}()
	fn()
	_ = w.Close()
	<-done
	return buf.String()
}

// writeMinimalConfig drops a self-contained valid mcpgw.yaml in t.TempDir
func writeMinimalConfig(t *testing.T) (configPath string) {
	t.Helper()
	dir := t.TempDir()
	auditDir := filepath.Join(dir, "audit")
	if err := os.MkdirAll(auditDir, 0o700); err != nil {
		t.Fatalf("mkdir audit: %v", err)
	}
	configPath = filepath.Join(dir, "mcpgw.yaml")
	yaml := `
listen: ":7332"

upstreams:
  - name: fs
    url: http://localhost:8001
default_upstream: fs
policy:
  default_action: allow
  rules: []
telemetry:
  customer:
    enabled: false
    service_name: mcpgw
  operator:
    enabled: false
audit:
  path: ` + auditDir + `/audit.jsonl
  max_size_mb: 10
  compress_rotated: true
`
	if err := os.WriteFile(configPath, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return configPath
}

func TestRootCommand_DispatchHelp(t *testing.T) {
	root := rootCommand()
	out := captureStdout(t, func() {
		code := root.dispatch([]string{"help"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "subcommands:") {
		t.Fatalf("help output missing subcommands listing:\n%s", out)
	}
	for _, name := range []string{"doctor", "config", "key", "policy", "upstream", "tools", "trace", "audit"} {
		if !strings.Contains(out, name) {
			t.Errorf("help output missing subcommand %q", name)
		}
	}
}

func TestLeafHelpListsCommandFlags(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{args: []string{"config", "validate", "--help"}, want: []string{"--config"}},
		{args: []string{"upstream", "list", "--help"}, want: []string{"--config", "--json"}},
	} {
		out := captureStdout(t, func() {
			code := rootCommand().dispatch(tc.args)
			if code != exitOK {
				t.Fatalf("%v: expected exitOK, got %d", tc.args, code)
			}
		})
		for _, want := range tc.want {
			if !strings.Contains(out, want) {
				t.Errorf("%v help missing %q\n%s", tc.args, want, out)
			}
		}
	}
}

func TestVersionCommand_JSON(t *testing.T) {
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"version", "--json"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	for _, want := range []string{`"version"`, `"go_version"`, `"goos"`, `"goarch"`} {
		if !strings.Contains(out, want) {
			t.Errorf("version --json output missing %s\ngot: %s", want, out)
		}
	}
}

func TestVersionCommand_Plain(t *testing.T) {
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"version"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.HasPrefix(out, "mcpgw ") {
		t.Fatalf("unexpected plain output: %q", out)
	}
}

func TestDispatch_UnknownSubcommandFallsToServer(t *testing.T) {
	// The root command falls through to runServer for any args that don't
	// start with a known subcommand. We can't actually boot the server in
	// a unit test (it would block on listen). What we can verify is that
	// passing an unknown subcommand goes into root.run rather than usage.
	// We do that by checking the dispatch path doesn't print "unknown".
	root := rootCommand()
	// Replace the root.run with a no-op for the duration of the test.
	called := false
	origRun := root.run
	root.run = func(args []string) int {
		called = true
		return exitOK
	}
	defer func() { root.run = origRun }()
	root.dispatch([]string{"--not-a-known-subcommand"})
	if !called {
		t.Fatalf("expected root.run to be invoked for unknown-subcommand fallthrough")
	}
}

func TestPrintUsage_Group(t *testing.T) {
	g := &command{name: "x", short: "test group"}
	g.addSub(&command{name: "a", short: "alpha"})
	g.addSub(&command{name: "b", short: "bravo"})
	var buf bytes.Buffer
	g.printUsage(&buf)
	got := buf.String()
	if !strings.Contains(got, "alpha") || !strings.Contains(got, "bravo") {
		t.Fatalf("group usage missing children:\n%s", got)
	}
}
