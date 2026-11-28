package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/guardrail"
	"github.com/seanfraserio/rivano-gateway/internal/proxy"
)

func TestReload_NoTargetIsUsageError(t *testing.T) {
	stderr := captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"reload"})
		if code != exitUsage {
			t.Fatalf("expected exitUsage=%d, got %d", exitUsage, code)
		}
	})
	if !strings.Contains(stderr, "--pid or --pidfile") {
		t.Fatalf("expected usage hint, got: %s", stderr)
	}
}

func TestReload_BothFlagsIsUsageError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "test.pid")
	if err := os.WriteFile(path, []byte("1\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	stderr := captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"reload", "--pid=1", "--pidfile=" + path})
		if code != exitUsage {
			t.Fatalf("expected exitUsage, got %d", code)
		}
	})
	if !strings.Contains(stderr, "not both") {
		t.Fatalf("expected 'not both' error, got: %s", stderr)
	}
}

// TestReload_SendsSIGHUP installs a SIGHUP handler in the current test
// process, then asks `reload --pid=<self>` to fire SIGHUP at us. We assert
// the signal arrived to confirm end-to-end plumbing without needing a
// separate child process. Limits: assumes Unix (Windows doesn't support
// SIGHUP); skipped there.
func TestReload_SendsSIGHUP(t *testing.T) {
	if syscall.SIGHUP == 0 {
		t.Skip("SIGHUP not supported on this platform")
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	defer signal.Stop(ch)

	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"reload", "--pid=" + strconv.Itoa(os.Getpid())})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "sent SIGHUP") {
		t.Fatalf("missing confirmation: %s", out)
	}
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatalf("SIGHUP not received within timeout")
	}
}

// TestReloadSwapsGuardrails exercises the production runtime staging helper
// with effective config, then the same atomic publication used by SIGHUP.
// Invalid config or failed resource construction must preserve the live registry.
func TestReloadSwapsGuardrails(t *testing.T) {
	var hitsA, hitsB atomic.Int64
	passEndpoint := func(hits *atomic.Int64) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			fmt.Fprint(w, `{"action":"pass"}`)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	srvA, srvB := passEndpoint(&hitsA), passEndpoint(&hitsB)

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcpgw.yaml")
	cfgWith := func(guardrailsYAML string) string {
		return "listen: 127.0.0.1:0\naudit: {path: " + filepath.Join(dir, "audit.jsonl") + "}\n" + guardrailsYAML
	}
	writeCfg := func(body string) {
		t.Helper()
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(reg *guardrail.Registry) {
		t.Helper()
		_, _, err := reg.Check(t.Context(), "g", guardrail.Request{
			Direction: "client_to_server",
			Method:    "tools/call",
			ToolName:  "x",
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
	}

	// Startup, mirroring main.go: build the registry from the startup config
	// and hand it to the handler via Deps.
	writeCfg(cfgWith("guardrails: [{name: g, url: \"" + srvA.URL + "\"}]\n"))
	startCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("startup config load: %v", err)
	}
	regA, err := guardrail.NewRegistry(startCfg.Guardrails)
	if err != nil {
		t.Fatalf("startup registry build: %v", err)
	}
	h := proxy.NewHandler(proxy.Deps{Guardrails: regA})
	t.Cleanup(h.Close)
	check(regA)
	if a := hitsA.Load(); a != 1 {
		t.Fatalf("endpoint A hits=%d, want 1", a)
	}

	// SIGHUP #1 — valid config pointing at endpoint B: stage from the
	// effective applied config (never the raw loaded one), then swap.
	writeCfg(cfgWith("guardrails: [{name: g, url: \"" + srvB.URL + "\"}]\n"))
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("reload config load: %v", err)
	}
	nextApplied, pending := appliedConfigAfterReload(startCfg, loaded)
	if containsStr(pending, "guardrails") {
		t.Fatalf("guardrails flagged restart-only (%v) — it must be hot-swappable", pending)
	}
	if len(nextApplied.Guardrails) != 1 || nextApplied.Guardrails[0].URL != srvB.URL {
		t.Fatalf("effective applied guardrails=%+v, want endpoint B", nextApplied.Guardrails)
	}
	nextRuntime, cleanupRuntime, err := stageProxyRuntime(t.Context(), t.Context(), nextApplied, nil)
	if err != nil {
		t.Fatalf("reloaded registry build: %v", err)
	}
	h.SwapRuntime(nextRuntime, cleanupRuntime) // same publication as main.go
	regB := nextRuntime.Guardrails
	check(regB)
	if a, b := hitsA.Load(), hitsB.Load(); a != 1 || b != 1 {
		t.Fatalf("hits=(%d,%d), want (1,1) — staged registry must reach endpoint B", a, b)
	}

	// SIGHUP #2 — invalid guardrails: section (timeout above the 10s cap):
	// config.Load validation rejects it — the reload loop's first `continue`,
	// so nothing is staged or swapped and the last-good registry is untouched.
	writeCfg(cfgWith("guardrails: [{name: g, url: \"" + srvA.URL + "\", timeout: 30s}]\n"))
	if _, err := config.Load(cfgPath); err == nil {
		t.Fatal("invalid guardrails section must fail config.Load")
	} else if !strings.Contains(err.Error(), "guardrails") {
		t.Fatalf("load error=%v, want it to name the guardrails section", err)
	}
	check(regB)
	if a, b := hitsA.Load(), hitsB.Load(); a != 1 || b != 2 {
		t.Fatalf("hits=(%d,%d), want (1,2) — rejected reload must not disturb the live registry", a, b)
	}

	// SIGHUP #3 — valid YAML whose registry build fails (unreadable TLS
	// ca_file): config.Load succeeds, staging rejects before any swap.
	missingCA := filepath.Join(dir, "no-such-ca.pem")
	writeCfg(cfgWith("guardrails: [{name: g, url: \"" + srvA.URL + "\", tls: {ca_file: \"" + missingCA + "\"}}]\n"))
	loadedBad, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load with ca_file entry should succeed (file readability is a staging concern): %v", err)
	}
	nextAppliedBad, _ := appliedConfigAfterReload(startCfg, loadedBad)
	if _, cleanup, err := stageProxyRuntime(t.Context(), t.Context(), nextAppliedBad, nil); err == nil {
		cleanup()
		t.Fatal("registry build with unreadable ca_file must fail staging")
	}
	check(regB)
	if a, b := hitsA.Load(), hitsB.Load(); a != 1 || b != 3 {
		t.Fatalf("hits=(%d,%d), want (1,3) — failed staging must leave the live registry alone", a, b)
	}
}

func TestValidateSignalTarget(t *testing.T) {
	for _, pid := range []int{-1, 0} {
		if err := validateSignalTarget(pid); err == nil {
			t.Fatalf("validateSignalTarget(%d) = nil, want error", pid)
		}
	}
	// 1 is mcpgw itself in a container; the command warns rather than refuses.
	for _, pid := range []int{1, 2, 999999} {
		if err := validateSignalTarget(pid); err != nil {
			t.Fatalf("validateSignalTarget(%d) = %v, want nil", pid, err)
		}
	}
}

// --pid is operator-trusted, but process-group values must never reach
// os.FindProcess (kill(-N)/kill(0,N) signal more than the gateway).
func TestReload_RejectsUnsafePIDs(t *testing.T) {
	for _, arg := range []string{"--pid=-1", "--pid=0"} {
		t.Run(arg, func(t *testing.T) {
			stderr := captureStderr(t, func() {
				code := rootCommand().dispatch([]string{"reload", arg})
				if code != exitUsage {
					t.Fatalf("expected exitUsage=%d, got %d", exitUsage, code)
				}
			})
			if arg == "--pid=0" {
				// Zero means "unset" and falls through to the missing-target
				// usage error rather than a signal attempt.
				return
			}
			if !strings.Contains(stderr, "refusing to signal") {
				t.Fatalf("expected refusal in stderr, got: %s", stderr)
			}
		})
	}
}
