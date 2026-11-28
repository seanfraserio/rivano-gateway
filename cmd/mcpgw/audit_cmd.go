package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"syscall"
	"time"
)

// auditGroup is the audit-log inspector. Both subcommands operate on the
// JSONL file directly — no live gateway needed. tail is for live-ops debugging
// ("what just happened to this call?"); stats is for after-the-fact triage
// ("which tools are being denied most?").
func auditGroup() *command {
	g := &command{
		name:  "audit",
		short: "tail or aggregate the audit log",
	}
	g.addSub(&command{
		name:  "tail",
		short: "pretty-print the audit log; supports filters",
		run:   runAuditTail,
	})
	g.addSub(&command{
		name:  "stats",
		short: "summarize calls/min, top tools, top denials over a window",
		run:   runAuditStats,
	})
	g.addSub(&command{
		name:  "follow",
		short: "tail -f equivalent: stream new audit records as they're appended",
		run:   runAuditFollow,
	})
	return g
}

// auditRecord is intentionally permissive — the audit package emits a
// rich shape that grows over time. Only fields the CLI consumes are typed;
// fields the audit logger writes but the CLI doesn't read are decoded into
// json.RawMessage-equivalent (i.e. ignored). Direction is read by
// `policy replay` so it can re-evaluate SSE-frame rules accurately.
type auditRecord struct {
	Timestamp  time.Time `json:"timestamp,omitempty"`
	TimestampF string    `json:"ts,omitempty"`
	Action     string    `json:"action,omitempty"`
	RuleID     string    `json:"rule_id,omitempty"`
	Method     string    `json:"method,omitempty"`
	Tool       string    `json:"tool,omitempty"`
	ToolName   string    `json:"tool_name,omitempty"`
	Direction  string    `json:"direction,omitempty"`
	AuthKeyID  string    `json:"auth_key_id,omitempty"`
	SessionID  string    `json:"session_id,omitempty"`
	Principal  string    `json:"principal,omitempty"`
	Outcome    string    `json:"outcome,omitempty"`
}

func (r auditRecord) when() time.Time {
	if !r.Timestamp.IsZero() {
		return r.Timestamp
	}
	if r.TimestampF != "" {
		if t, err := time.Parse(time.RFC3339Nano, r.TimestampF); err == nil {
			return t
		}
	}
	return time.Time{}
}

func (r auditRecord) toolName() string {
	if r.Tool != "" {
		return r.Tool
	}
	return r.ToolName
}

func runAuditTail(args []string) int {
	fs := silentFlagSet("audit tail")
	path := fs.String("path", "/var/log/mcpgw/audit.jsonl", "path to audit JSONL")
	tool := fs.String("tool", "", "filter: only show records with this tool name")
	method := fs.String("method", "", "filter: only show records with this JSON-RPC method")
	action := fs.String("action", "", "filter: allow|deny|redact|rate_limit_blocked|strip_app")
	since := fs.Duration("since", 0, "filter: only show records newer than now-<duration> (e.g. 5m, 1h). 0 disables.")
	asJSON := fs.Bool("json", false, "pass-through JSONL instead of pretty text")
	if err := fs.Parse(args); err != nil {
		return reportErr("audit tail", errUsage("%s", err))
	}
	f, err := os.Open(*path) // #nosec G304 -- operator-provided file path.
	if err != nil {
		return reportErr("audit tail", err)
	}
	defer f.Close() //nolint:errcheck

	cutoff := time.Time{}
	if *since > 0 {
		cutoff = time.Now().Add(-*since)
	}
	filt := tailFilter{tool: *tool, method: *method, action: *action, cutoff: cutoff}
	return scanAudit(f, filt, *asJSON, os.Stdout)
}

type tailFilter struct {
	tool   string
	method string
	action string
	cutoff time.Time
}

func (f tailFilter) keep(r auditRecord, raw []byte) bool {
	if f.tool != "" && r.toolName() != f.tool {
		return false
	}
	if f.method != "" && r.Method != f.method {
		return false
	}
	if f.action != "" && r.Action != f.action {
		return false
	}
	if !f.cutoff.IsZero() {
		w := r.when()
		if !w.IsZero() && w.Before(f.cutoff) {
			return false
		}
	}
	_ = raw
	return true
}

// scanAudit reads JSONL records, applies filt, and emits either the original
// raw line (--json) or a human-readable summary. Bad lines are skipped with a
// stderr warning rather than aborting the tail — the audit file is append-
// only and a single torn write should not derail an entire investigation.
func scanAudit(r io.Reader, filt tailFilter, asJSON bool, w io.Writer) int {
	scanner := bufio.NewScanner(r)
	// Audit lines can be large when redact payloads or schemas are dense;
	// 1 MiB is comfortably above the audit logger's default record size.
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	bad := 0
	for scanner.Scan() {
		line := scanner.Bytes()
		var rec auditRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			bad++
			continue
		}
		if !filt.keep(rec, line) {
			continue
		}
		if asJSON {
			_, _ = w.Write(line)
			_, _ = w.Write([]byte{'\n'})
			continue
		}
		ts := rec.when().Format(time.RFC3339)
		if ts == "0001-01-01T00:00:00Z" {
			ts = "-"
		}
		fmt.Fprintf(w, "%s %-8s %-20s %-20s %s\n",
			ts, defaultStr(rec.Action, "-"),
			defaultStr(rec.Method, "-"),
			defaultStr(rec.toolName(), "-"),
			defaultStr(rec.RuleID, ""),
		)
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "mcpgw audit tail: scan: %s\n", err.Error())
		return exitIOErr
	}
	if bad > 0 {
		fmt.Fprintf(os.Stderr, "warning: %d unparseable lines skipped\n", bad)
	}
	return exitOK
}

func defaultStr(s, dflt string) string {
	if s == "" {
		return dflt
	}
	return s
}

func runAuditStats(args []string) int {
	fs := silentFlagSet("audit stats")
	path := fs.String("path", "/var/log/mcpgw/audit.jsonl", "path to audit JSONL")
	window := fs.Duration("since", time.Hour, "aggregate over records newer than now-<duration>")
	asJSON := fs.Bool("json", false, "emit JSON instead of text")
	if err := fs.Parse(args); err != nil {
		return reportErr("audit stats", errUsage("%s", err))
	}
	f, err := os.Open(*path) // #nosec G304 -- operator-provided file path.
	if err != nil {
		return reportErr("audit stats", err)
	}
	defer f.Close() //nolint:errcheck

	cutoff := time.Now().Add(-*window)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	total := 0
	actions := map[string]int{}
	tools := map[string]int{}
	denyTools := map[string]int{}
	for scanner.Scan() {
		var rec auditRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			continue
		}
		w := rec.when()
		if !w.IsZero() && w.Before(cutoff) {
			continue
		}
		total++
		actions[defaultStr(rec.Action, "-")]++
		if t := rec.toolName(); t != "" {
			tools[t]++
			if rec.Action == "deny" || rec.Action == "rate_limit_blocked" {
				denyTools[t]++
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return reportErr("audit stats", err)
	}

	rate := float64(total) / window.Minutes()
	if *asJSON {
		emitJSON(map[string]any{
			"window":         window.String(),
			"total":          total,
			"per_minute":     rate,
			"actions":        actions,
			"top_tools":      topN(tools, 10),
			"top_deny_tools": topN(denyTools, 10),
		})
		return exitOK
	}
	fmt.Printf("window:     last %s\n", window)
	fmt.Printf("total:      %d records  (%.2f/min)\n", total, rate)
	fmt.Println("by action:")
	for _, p := range topN(actions, 0) {
		fmt.Printf("  %-20s %d\n", p.Key, p.Count)
	}
	if len(tools) > 0 {
		fmt.Println("top tools:")
		for _, p := range topN(tools, 10) {
			fmt.Printf("  %-30s %d\n", p.Key, p.Count)
		}
	}
	if len(denyTools) > 0 {
		fmt.Println("top denied tools:")
		for _, p := range topN(denyTools, 10) {
			fmt.Printf("  %-30s %d\n", p.Key, p.Count)
		}
	}
	return exitOK
}

// kv is one (key, count) pair; used by topN for both YAML and human output.
type kv struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// topN returns the n largest entries by count, ties broken by key. n ≤ 0
// returns everything sorted.
func topN(m map[string]int, n int) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	return out
}

// runAuditFollow is `tail -f` for the audit log. It seeks to EOF, then polls
// for new bytes on a short interval and emits lines as they appear. fsnotify
// would be lower-latency but adds a transitive dependency and doesn't work on
// bind-mounted volumes inside containers (see
// experiences/exp_fs-watch-docker-bind-mounts.md). Polling at 200ms is well
// below interactive perception and avoids the bind-mount footgun entirely.
func runAuditFollow(args []string) int {
	fs := silentFlagSet("audit follow")
	path := fs.String("path", "/var/log/mcpgw/audit.jsonl", "path to audit JSONL")
	tool := fs.String("tool", "", "filter: only show records with this tool name")
	method := fs.String("method", "", "filter: only show records with this JSON-RPC method")
	action := fs.String("action", "", "filter: allow|deny|redact|rate_limit_blocked|strip_app")
	asJSON := fs.Bool("json", false, "pass-through JSONL instead of pretty text")
	if err := fs.Parse(args); err != nil {
		return reportErr("audit follow", errUsage("%s", err))
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	filt := tailFilter{tool: *tool, method: *method, action: *action}
	if err := followAudit(ctx, *path, filt, *asJSON, os.Stdout, 200*time.Millisecond); err != nil {
		return reportErr("audit follow", err)
	}
	return exitOK
}

// followAudit implements the polling loop. It is package-level so tests can
// drive it with a fast tick + cancelable context.
//
// Read strategy: bufio.Reader.ReadBytes('\n') reads one line at a time, but
// crucially returns io.EOF on a *partial* read so we can re-enter on the
// next tick once more bytes have been appended. bufio.Scanner gets sticky
// at EOF and was the reason an earlier draft missed appends.
func followAudit(ctx context.Context, path string, filt tailFilter, asJSON bool, w io.Writer, tick time.Duration) error {
	f, err := os.Open(path) // #nosec G304 -- operator-provided file path.
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	prevInode, prevSize := statKey(f)
	br := bufio.NewReaderSize(f, 64*1024)

	t := time.NewTicker(tick)
	defer t.Stop()
	var pending []byte
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		// Rotation detection — see comment above. Important to refresh the
		// reader along with the fd, otherwise we read from the old (and
		// now-closed) file descriptor.
		inode, size := statKey(path)
		if inode != prevInode || (inode == prevInode && size != 0 && size < prevSize) {
			_ = f.Close()
			nf, err := os.Open(path) // #nosec G304 -- already-validated path.
			if err != nil {
				continue
			}
			f = nf
			br = bufio.NewReaderSize(f, 64*1024)
			prevInode = inode
			prevSize = 0
			pending = pending[:0]
		}
		for {
			chunk, err := br.ReadBytes('\n')
			if len(chunk) > 0 {
				pending = append(pending, chunk...)
				if pending[len(pending)-1] == '\n' {
					line := pending[:len(pending)-1]
					emitFollowLine(line, filt, asJSON, w)
					pending = pending[:0]
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
		if cur, cerr := f.Seek(0, io.SeekCurrent); cerr == nil {
			prevSize = cur
		}
	}
}

// emitFollowLine parses one JSONL record and writes the human or raw-JSON
// form to w. Malformed lines are silently skipped to match the tail
// (one-shot) command's behavior — a torn write in the audit logger should
// not abort a live monitoring session.
func emitFollowLine(line []byte, filt tailFilter, asJSON bool, w io.Writer) {
	var rec auditRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return
	}
	if !filt.keep(rec, line) {
		return
	}
	if asJSON {
		_, _ = w.Write(line)
		_, _ = w.Write([]byte{'\n'})
		return
	}
	ts := rec.when().Format(time.RFC3339)
	if ts == "0001-01-01T00:00:00Z" {
		ts = "-"
	}
	fmt.Fprintf(w, "%s %-8s %-20s %-20s %s\n",
		ts, defaultStr(rec.Action, "-"),
		defaultStr(rec.Method, "-"),
		defaultStr(rec.toolName(), "-"),
		defaultStr(rec.RuleID, ""),
	)
}

// statKey returns (inode, size) for either a *os.File or a path string,
// dispatching on the argument type. Used by the rotation detector. On
// platforms without inode info (Windows), inode is always 0 and rotation
// detection falls back to size-only — acceptable because mcpgw's audit
// rotation always grows then renames, never truncates in-place on Windows.
func statKey(v any) (uint64, int64) {
	var fi os.FileInfo
	var err error
	switch x := v.(type) {
	case *os.File:
		fi, err = x.Stat()
	case string:
		fi, err = os.Stat(x)
	default:
		return 0, 0
	}
	if err != nil {
		return 0, 0
	}
	return inodeFromStat(fi), fi.Size()
}
