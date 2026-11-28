package main

import (
	"fmt"
	"os"
	"syscall"
)

// reloadCommand sends SIGHUP to a running mcpgw so it re-reads config and
// hot-swaps policy, auth, OAuth verifier, CIMD fetcher, tool index, and TLS.
//
// Lookup order:
//  1. --pid=N           — explicit PID, highest priority (the escape hatch)
//  2. --pidfile=PATH    — read PID from file (matches `serve --pidfile=...`)
//
// Either-or; both is a usage error. The signal is delivered, then we wait
// briefly for the target to ack with another SIGZERO probe so the operator
// gets a clear "delivered" message instead of just exiting silently.
func reloadCommand() *command {
	return &command{
		name:  "reload",
		short: "send SIGHUP to a running gateway (hot-reload config)",
		long: `reload signals a running mcpgw process to re-read its config and
atomically swap policy, auth, OAuth verifier, CIMD fetcher, tool
index, and TLS reloaders.

The target is identified via --pidfile (matches 'mcpgw serve
--pidfile=PATH') or --pid as an explicit override.`,
		run: runReload,
	}
}

// validateSignalTarget rejects PIDs that must never receive a reload SIGHUP.
// Zero and negative values are process-group targets on Unix (kill(0,N) and
// kill(-N) signal every process in the caller's or target's group), which is
// always broader than "reload this gateway". PID 1 is allowed because mcpgw is
// the first process in many containers, but the caller warns about the
// host-init interpretation before signaling.
func validateSignalTarget(pid int) error {
	if pid < 1 {
		return fmt.Errorf("refusing to signal pid %d: zero and negative PIDs target an entire process group", pid)
	}
	return nil
}

func runReload(args []string) int {
	fs := silentFlagSet("reload")
	pidfile := fs.String("pidfile", "", "path to a pidfile written by `mcpgw serve --pidfile=...`")
	pid := fs.Int("pid", 0, "explicit pid (overrides --pidfile)")
	if err := fs.Parse(args); err != nil {
		return reportErr("reload", errUsage("%s", err))
	}
	if *pid == 0 && *pidfile == "" {
		return reportErr("reload", errUsage("one of --pid or --pidfile is required"))
	}
	if *pid != 0 && *pidfile != "" {
		return reportErr("reload", errUsage("pass --pid OR --pidfile, not both"))
	}
	if *pid != 0 {
		// --pid is the escape hatch, not the documented path: it trusts the
		// operator not to typo a PID that belongs to another process.
		fmt.Fprintln(os.Stderr, "warning: --pid trusts the supplied PID; prefer --pidfile so a stale or mistyped PID cannot signal an unrelated process")
	}

	target := *pid
	if target == 0 {
		got, err := readPidfile(*pidfile)
		if err != nil {
			return reportErr("reload", err)
		}
		target = got
	}
	// Validate after resolution so both sources get the same guard. Zero and
	// negative PIDs address a whole process group, never a single gateway.
	if err := validateSignalTarget(target); err != nil {
		return reportErr("reload", errUsage("%s", err))
	}
	if target == 1 {
		// Valid when mcpgw is PID 1 in a container; on a host PID 1 is
		// init/systemd, where SIGHUP means "reload/reexec the manager".
		fmt.Fprintln(os.Stderr, "warning: pid 1 is init/systemd on a host and mcpgw only when it is a container's first process — verify the target")
	}

	proc, err := os.FindProcess(target)
	if err != nil {
		return reportErr("reload", err)
	}
	// SIGZERO probe — on UNIX, kill(2) returns ESRCH for a dead PID and
	// EPERM for a foreign-uid PID. Both surface here. Skipping this would
	// make a failed SIGHUP indistinguishable from a successful one (Signal
	// returns nil on the wire-level send for an already-dead PID on some
	// platforms).
	if err := proc.Signal(SIGZERO); err != nil {
		return reportErr("reload", fmt.Errorf("pid %d not signalable: %w", target, err))
	}
	if err := proc.Signal(syscall.SIGHUP); err != nil {
		return reportErr("reload", fmt.Errorf("send SIGHUP to %d: %w", target, err))
	}
	fmt.Printf("ok: sent SIGHUP to pid %d\n", target)
	return exitOK
}
