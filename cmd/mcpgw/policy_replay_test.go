package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
)

const sampleReplayJSONL = `{"ts":"2026-05-12T10:00:00Z","action":"allow","method":"tools/call","tool":"read","session_id":"s1"}
{"ts":"2026-05-12T10:01:00Z","action":"allow","method":"tools/call","tool":"rm","session_id":"s2"}
{"ts":"2026-05-12T10:02:00Z","action":"deny","method":"tools/call","tool":"rm","session_id":"s3","rule_id":"existing"}
{"ts":"2026-05-12T10:03:00Z","action":"allow","method":"initialize","session_id":"s4"}
garbage line
`

func writeSampleReplayAudit(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, []byte(sampleReplayJSONL), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

func TestPolicyReplay_DivergenceDetected(t *testing.T) {
	cfg := writeMinimalConfig(t)
	// Add a rule that denies tools/call rm. This should make the
	// "rm allow" record diverge to a "rm deny" replay decision.
	body, _ := os.ReadFile(cfg)
	withRules := strings.Replace(string(body), `policy:
  default_action: allow
  rules: []`, `policy:
  default_action: allow
  rules:
    - id: block_rm
      action: deny
      when:
        tool_name: rm
`, 1)
	if err := os.WriteFile(cfg, []byte(withRules), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	auditPath := writeSampleReplayAudit(t)

	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{
			"policy", "replay", "--config=" + cfg, "--audit=" + auditPath,
		})
		// Divergences exist → exit 1 (for CI/CD gating).
		if code != exitGeneric {
			t.Fatalf("expected exitGeneric=%d, got %d", exitGeneric, code)
		}
	})
	for _, want := range []string{
		"replayed:",
		"by recorded action",
		"by replayed action",
		"rule firing counts",
		"block_rm",
		"divergences:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("replay output missing %q\nfull:\n%s", want, out)
		}
	}
}

func TestPolicyReplay_NoDivergenceUnderDefaultAllow(t *testing.T) {
	cfg := writeMinimalConfig(t)
	auditPath := writeSampleReplayAudit(t)
	// Default-allow policy + sampleReplayJSONL has one record with
	// action=deny (the rm record with rule_id=existing). That should
	// diverge: the empty policy here would replay it as allow.
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{
			"policy", "replay", "--config=" + cfg, "--audit=" + auditPath,
		})
		if code != exitGeneric {
			t.Fatalf("expected exitGeneric (one divergence), got %d", code)
		}
	})
	if !strings.Contains(out, "divergences:") {
		t.Fatalf("expected divergences in output: %s", out)
	}
}

func TestPolicyReplay_JSONOutput(t *testing.T) {
	cfg := writeMinimalConfig(t)
	auditPath := writeSampleReplayAudit(t)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{
			"policy", "replay", "--config=" + cfg, "--audit=" + auditPath, "--json",
		})
		// One divergence (rm deny in input vs default-allow in policy)
		// → exit 1 in JSON mode too.
		if code != exitGeneric {
			t.Fatalf("expected exitGeneric, got %d", code)
		}
	})
	for _, want := range []string{
		`"total"`,
		`"replayed"`,
		`"unparseable"`,
		`"divergences"`,
		`"actions_recorded"`,
		`"actions_replayed"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("JSON output missing %q\nfull:\n%s", want, out)
		}
	}
}

func TestPolicyReplay_Limit(t *testing.T) {
	cfg := writeMinimalConfig(t)
	auditPath := writeSampleReplayAudit(t)
	// --limit=2 → only first two records replayed; third record's deny
	// (which would diverge under default-allow) is skipped, so no diff.
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{
			"policy", "replay", "--config=" + cfg, "--audit=" + auditPath, "--limit=2",
		})
		if code != exitOK {
			t.Fatalf("expected exitOK (no divergences under limit=2), got %d", code)
		}
	})
	// The zero-guardrail summary line stays byte-stable (no guardrail clause).
	if !strings.Contains(out, "replayed:     2 records (skipped 0 unparseable)\n") {
		t.Fatalf("expected '2 records replayed', got: %s", out)
	}
}

func TestPolicyReplay_FlagsValidate(t *testing.T) {
	stderr := captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"policy", "replay"})
		if code != exitUsage {
			t.Fatalf("expected exitUsage, got %d", code)
		}
	})
	if !strings.Contains(stderr, "--audit or --stdin") {
		t.Fatalf("expected usage hint, got: %s", stderr)
	}
}

// TestReplayPolicy_PrincipalKeyedRateLimit verifies that rate_limit rules
// in replay use the recorded principal (not session_id) to key token
// buckets, matching the live gateway's principal-based keying
// (proxy.go principalKey). Two records with the same session_id but
// different principals must each get their own burst allowance.
func TestReplayPolicy_PrincipalKeyedRateLimit(t *testing.T) {
	rules := []config.Rule{{
		ID: "rl", Action: "rate_limit", When: config.Match{ToolName: "fs_write"},
		TokensPerSecond: 0.0001, Burst: 1,
	}}
	eng, err := policy.NewEngine(rules)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	// Same session_id, different principals — each gets its own bucket.
	input := `{"ts":"2026-06-27T00:00:00Z","action":"allow","method":"tools/call","tool":"fs_write","session_id":"same-session","principal":"key:a"}
{"ts":"2026-06-27T00:00:01Z","action":"allow","method":"tools/call","tool":"fs_write","session_id":"same-session","principal":"key:b"}
`
	sum, diffs, err := replayPolicy(strings.NewReader(input), eng, 0)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if sum.replayed != 2 {
		t.Fatalf("expected 2 replayed, got %d", sum.replayed)
	}
	// Both records recorded allow; with per-principal buckets (burst=1),
	// both should replay as allow. Under the old session-keyed code, the
	// second would have been rate_limit_blocked (false divergence).
	if len(diffs) != 0 {
		t.Fatalf("expected 0 divergences with per-principal keying, got %d: %+v", len(diffs), diffs)
	}
}

// TestReplayPolicy_SessionFallbackForOldLogs verifies that records
// without a principal field (older audit logs) still fall back to
// session_id so replay doesn't crash or behave differently for them.
func TestReplayPolicy_SessionFallbackForOldLogs(t *testing.T) {
	rules := []config.Rule{{
		ID: "rl", Action: "rate_limit", When: config.Match{ToolName: "fs_write"},
		TokensPerSecond: 0.0001, Burst: 1,
	}}
	eng, err := policy.NewEngine(rules)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	// No principal field — replay should key on session_id.
	input := `{"ts":"2026-06-27T00:00:00Z","action":"allow","method":"tools/call","tool":"fs_write","session_id":"s1"}
{"ts":"2026-06-27T00:00:01Z","action":"rate_limit_blocked","method":"tools/call","tool":"fs_write","session_id":"s1"}
`
	sum, diffs, err := replayPolicy(strings.NewReader(input), eng, 0)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if sum.replayed != 2 {
		t.Fatalf("expected 2 replayed, got %d", sum.replayed)
	}
	// Second call exhausts the shared session bucket → rate_limit_blocked,
	// matching the recorded action. No divergence.
	if len(diffs) != 0 {
		t.Fatalf("expected 0 divergences for session-keyed fallback, got %d: %+v", len(diffs), diffs)
	}
}

// TestReplayPolicy_DirectInvocation locks down the replay loop's behavior
// without going through the CLI, so refactors of the dispatch layer don't
// silently change semantics.
func TestReplayPolicy_DirectInvocation(t *testing.T) {
	rules := []config.Rule{
		{ID: "block_rm", Action: "deny", When: config.Match{ToolName: "rm"}},
	}
	eng, err := policy.NewEngine(rules)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	sum, diffs, err := replayPolicy(strings.NewReader(sampleReplayJSONL), eng, 0)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if sum.replayed == 0 {
		t.Fatalf("expected at least one replayed record")
	}
	if sum.unparseable != 1 {
		t.Fatalf("expected 1 unparseable (the 'garbage line'), got %d", sum.unparseable)
	}
	if len(diffs) == 0 {
		t.Fatalf("expected at least one divergence (rm allow→deny)")
	}
	if sum.ruleHits["block_rm"] == 0 {
		t.Fatalf("expected block_rm to fire at least once: %+v", sum.ruleHits)
	}
}
