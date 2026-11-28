package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// SIGZERO is the POSIX "null signal" used to test process existence without
// actually delivering a signal. We name it locally so the call site reads
// "Signal(SIGZERO)" rather than the cryptic literal "Signal(syscall.Signal(0))".
var SIGZERO = syscall.Signal(0)

// writePidfile writes the current process PID to path with 0o644 perms (the
// file is non-secret — readable by ops tools is the whole point) and a
// trailing newline so `cat` output is shell-friendly. Refuses to overwrite
// an existing pidfile so a misconfigured restart can't silently clobber
// another running instance's pidfile and leave a stale PID behind.
func writePidfile(path string) error {
	// O_EXCL on the create — if another mcpgw is already running with the
	// same pidfile, we want a hard error, not a silent overwrite.
	// #nosec G304 G302 -- pidfile path is operator-provided; 0o644 is the
	// standard pidfile convention so monitoring tools can read it.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o644)
	if err != nil {
		// If the existing pidfile names a process that's already dead,
		// surface that in the error so the operator can clean it up
		// without guessing.
		if os.IsExist(err) {
			if hint := stalePidHint(path); hint != "" {
				return fmt.Errorf("%w (%s)", err, hint)
			}
		}
		return err
	}
	defer f.Close() //nolint:errcheck
	if _, err := fmt.Fprintf(f, "%d\n", os.Getpid()); err != nil {
		// Do not leave a truncated pidfile behind: a failed startup would
		// otherwise leave a file that blocks the next start and names a PID
		// that may not exist.
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return nil
}

// stalePidHint inspects the on-disk pidfile and reports whether it appears to
// reference a dead process. Best-effort: any read/parse error returns "".
func stalePidHint(path string) string {
	body, err := os.ReadFile(path) // #nosec G304 -- pidfile path was just refused, this is diagnostic-only.
	if err != nil {
		return ""
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil {
		return ""
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return ""
	}
	// os.FindProcess always succeeds on Unix; Signal(0) is the standard
	// liveness probe. Note this only works for processes the current user
	// owns; mismatched-uid cases will fall back to a generic message.
	if err := proc.Signal(SIGZERO); err != nil {
		return fmt.Sprintf("existing pidfile references dead pid %d — remove %s and retry", pid, path)
	}
	return ""
}

// removePidfile deletes the pidfile, swallowing the "already gone" case.
// Called from the server shutdown path; failures here should not affect the
// already-completed shutdown.
func removePidfile(path string) {
	_ = os.Remove(path)
}

// readPidfile returns the integer PID stored in path. Trims whitespace so the
// file format is tolerant of trailing newlines from `echo`.
//
// Zero and negative values are rejected before they reach os.FindProcess,
// where kill(0,N) and kill(-N) broadcast to a process group instead of a single
// process. A literal 1 is accepted: it is mcpgw itself in a container.
func readPidfile(path string) (int, error) {
	body, err := os.ReadFile(path) // #nosec G304 -- pidfile path is an operator-provided flag.
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(body)))
	if err != nil {
		return 0, fmt.Errorf("pidfile %s: not an integer (%w)", path, err)
	}
	if pid < 1 {
		return 0, fmt.Errorf("pidfile %s: invalid pid %d (must be >= 1)", path, pid)
	}
	return pid, nil
}
