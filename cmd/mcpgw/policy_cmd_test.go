package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestPolicyLint_UniversalRuleHidesLater(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withRules := strings.Replace(string(body), `policy:
  default_action: allow
  rules: []`, `policy:
  default_action: allow
  rules:
    - id: catch_all
      action: allow
      when:
        tool_name: "*"
    - id: shadowed
      action: deny
      when:
        tool_name: dangerous
`, 1)
	if err := os.WriteFile(cfg, []byte(withRules), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "lint", "--config=" + cfg})
		// Unreachable is a warning, not an error, so exit is 0.
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "shadowed") {
		t.Fatalf("expected unreachable warning on 'shadowed', got: %s", out)
	}
}

func TestPolicyLint_NoFindings(t *testing.T) {
	cfg := writeMinimalConfig(t)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "lint", "--config=" + cfg})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "no policy lint findings") {
		t.Fatalf("expected clean lint, got: %s", out)
	}
}

func TestPolicyLint_MissingRuleIDExitsConfig(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withRules := strings.Replace(string(body), `policy:
  default_action: allow
  rules: []`, `policy:
  default_action: allow
  rules:
    - action: deny
      when:
        tool_name: rm
`, 1)
	if err := os.WriteFile(cfg, []byte(withRules), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	stderr := captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"policy", "lint", "--config=" + cfg})
		if code != exitConfig {
			t.Fatalf("expected exitConfig=%d, got %d", exitConfig, code)
		}
	})
	if !strings.Contains(stderr, "policy.rules[0].id") {
		t.Fatalf("expected missing rule id error, got: %s", stderr)
	}
}

func TestPolicyLint_DuplicateRuleIDsExitConfig(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withRules := strings.Replace(string(body), `policy:
  default_action: allow
  rules: []`, `policy:
  default_action: allow
  rules:
    - id: duplicate
      action: deny
      when:
        tool_name: rm
    - id: duplicate
      action: allow
      when:
        tool_name: ls
`, 1)
	if err := os.WriteFile(cfg, []byte(withRules), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	stderr := captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"policy", "lint", "--config=" + cfg})
		if code != exitConfig {
			t.Fatalf("expected exitConfig=%d, got %d", exitConfig, code)
		}
	})
	if !strings.Contains(stderr, "duplicate policy rule id") {
		t.Fatalf("expected duplicate rule id error, got: %s", stderr)
	}
}

func TestPolicyTest_Deny(t *testing.T) {
	cfg := writeMinimalConfig(t)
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
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "test", "--config=" + cfg, "--tool=rm"})
		// deny → non-zero exit so scripts can branch on it.
		if code != exitGeneric {
			t.Fatalf("expected exitGeneric=%d, got %d", exitGeneric, code)
		}
	})
	if !strings.Contains(out, "deny") || !strings.Contains(out, "block_rm") {
		t.Fatalf("expected deny+block_rm, got: %s", out)
	}
}

func TestPolicyTest_ClaimsFlags(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withRules := strings.Replace(string(body), `policy:
  default_action: allow
  rules: []`, `policy:
  default_action: deny
  rules:
    - id: admins_write
      action: allow
      when:
        tool_name: fs_write
        claims:
          groups_in: [admins]
`, 1)
	if err := os.WriteFile(cfg, []byte(withRules), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "test", "--config=" + cfg, "--tool=fs_write", "--json"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, `"action": "deny"`) {
		t.Fatalf("without groups expected deny, got: %s", out)
	}

	out = captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "test", "--config=" + cfg, "--tool=fs_write", "--groups=admins", "--json"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, `"action": "allow"`) {
		t.Fatalf("with --groups=admins expected allow, got: %s", out)
	}
}

func TestPolicyExplain_LabelsWinnerAndShadows(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withRules := strings.Replace(string(body), `policy:
  default_action: allow
  rules: []`, `policy:
  default_action: allow
  rules:
    - id: deny_first
      action: deny
      when:
        tool_name: rm
    - id: also_matches
      action: deny
      when:
        tool_name: rm
`, 1)
	if err := os.WriteFile(cfg, []byte(withRules), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "explain", "--config=" + cfg, "--tool=rm"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "WINS") || !strings.Contains(out, "SHADOW") {
		t.Fatalf("expected WINS/SHADOW markers, got: %s", out)
	}
}

// TestLintPolicy_DirectInvocation locks down the linter's behavior independent
// of the CLI wrapper, so internal refactors of the rule-walking code do not
// silently change reported findings.
// Under the 2026-07-28 dialect (MRTR), elicitation/sampling/roots are no
// longer server-initiated requests — they arrive as resultType:"input_required"
// results. A rule matching only the legacy method silently stops governing
// that traffic; lint must flag it unless a result_type counterpart exists.
func TestLintPolicy_LegacyMRTRMethodWithoutResultTypeCounterpart(t *testing.T) {
	rules := []config.Rule{
		{ID: "no-elicit", Action: "deny", When: config.Match{Method: "elicitation/create", Direction: "server_to_client"}},
	}
	findings := lintPolicy(config.PolicyConfig{Rules: rules})
	var hit bool
	for _, f := range findings {
		if f.kind == "legacy-mrtr-method" && f.ruleID == "no-elicit" && f.severity == "warning" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("expected legacy-mrtr-method warning for no-elicit, got %+v", findings)
	}
}

func TestLintPolicy_LegacyMRTRMethodWithCounterpartIsQuiet(t *testing.T) {
	rules := []config.Rule{
		{ID: "no-elicit", Action: "deny", When: config.Match{Method: "elicitation/create", Direction: "server_to_client"}},
		{ID: "no-mrtr", Action: "deny", When: config.Match{Direction: "server_to_client", ResultType: "input_required"}},
	}
	findings := lintPolicy(config.PolicyConfig{Rules: rules})
	for _, f := range findings {
		if f.kind == "legacy-mrtr-method" {
			t.Fatalf("unexpected legacy-mrtr-method warning when counterpart exists: %+v", f)
		}
	}
}

// A wildcard rule scoped by claims is NOT universal — it must not flag later
// rules as unreachable (it only fires for the matching identity group).
func TestLintPolicy_ClaimsScopedWildcardIsNotUniversal(t *testing.T) {
	rules := []config.Rule{
		{ID: "admins-all", Action: "allow", When: config.Match{ToolName: "*", Claims: config.ClaimMatch{GroupsIn: []string{"admins"}}}},
		{ID: "deny-rm", Action: "deny", When: config.Match{ToolName: "rm"}},
	}
	for _, f := range lintPolicy(config.PolicyConfig{Rules: rules}) {
		if f.kind == "unreachable" {
			t.Fatalf("claims-scoped wildcard falsely subsumed later rule: %+v", f)
		}
	}
}

// Rules identical except for result_type or claims govern different traffic —
// they are not conflicting duplicates.
func TestLintPolicy_ResultTypeAndClaimsDistinguishRules(t *testing.T) {
	rules := []config.Rule{
		{ID: "deny-mrtr", Action: "deny", When: config.Match{Direction: "server_to_client", ResultType: "input_required"}},
		{ID: "allow-s2c", Action: "allow", When: config.Match{Direction: "server_to_client"}},
		{ID: "ops-write", Action: "allow", When: config.Match{ToolName: "fs_write", Claims: config.ClaimMatch{GroupsIn: []string{"ops"}}}},
		{ID: "deny-write", Action: "deny", When: config.Match{ToolName: "fs_write"}},
	}
	for _, f := range lintPolicy(config.PolicyConfig{Rules: rules}) {
		if f.kind == "conflict" {
			t.Fatalf("distinct matchers falsely reported as conflict: %+v", f)
		}
	}
}

func TestLintPolicy_DirectInvocation(t *testing.T) {
	rules := []config.Rule{
		{ID: "a", Action: "allow", When: config.Match{ToolName: "*"}},
		{ID: "b", Action: "deny", When: config.Match{ToolName: "rm"}},
		{ID: "", Action: "allow"},
	}
	findings := lintPolicy(config.PolicyConfig{Rules: rules})
	if len(findings) < 2 {
		t.Fatalf("expected at least 2 findings (unreachable + missing-id), got %d: %+v", len(findings), findings)
	}
}

// --- Guardrail webhook CLI coverage ---

// writeGuardrailPolicyConfig rewrites the minimal config with a guardrails:
// section (one endpoint; url must be https or loopback-http per config
// validation) and a single guardrail rule matching fs_* client_to_server.
func writeGuardrailPolicyConfig(t *testing.T, url string) string {
	t.Helper()
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withGuardrail := strings.Replace(string(body), `policy:
  default_action: allow
  rules: []`, `guardrails:
  - name: pii-scanner
    url: `+url+`
policy:
  default_action: allow
  rules:
    - id: guard-pii-on-writes
      action: guardrail
      guardrail: pii-scanner
      when:
        tool_prefix: "fs_"
        direction: client_to_server
`, 1)
	if err := os.WriteFile(cfg, []byte(withGuardrail), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return cfg
}

// TestPolicyTest_GuardrailStub pins the offline stub: --guardrail-stub forces
// the effective outcome of a guardrail decision (pass→allow, mask→redact with
// the body unchanged, reject→deny) without any network call to the endpoint.
func TestPolicyTest_GuardrailStub(t *testing.T) {
	var hit atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	cfg := writeGuardrailPolicyConfig(t, srv.URL+"/check")

	// reject → deny semantics + non-zero exit, exactly like a deny decision.
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "test", "--config=" + cfg, "--tool=fs_write", "--guardrail-stub=reject"})
		if code != exitGeneric {
			t.Fatalf("stub=reject: expected exitGeneric=%d, got %d", exitGeneric, code)
		}
	})
	if !strings.Contains(out, "deny") || !strings.Contains(out, "guard-pii-on-writes") {
		t.Fatalf("stub=reject: expected deny + rule id, got: %s", out)
	}

	// JSON mode reports the effective action plus the guardrail provenance.
	// (The --json branch always exits 0 — the deny→exit-1 mapping is a
	// text-mode convention; see TestPolicyTest_ClaimsFlags.)
	out = captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "test", "--config=" + cfg, "--tool=fs_write", "--guardrail-stub=reject", "--json"})
		if code != exitOK {
			t.Fatalf("stub=reject --json: expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, `"action": "deny"`) || !strings.Contains(out, `"guardrail": "pii-scanner"`) {
		t.Fatalf("stub=reject --json: expected deny + guardrail name, got: %s", out)
	}
	// Stub provenance must be explicit — otherwise a stubbed outcome is
	// indistinguishable from an engine-derived decision in JSON output.
	if !strings.Contains(out, `"guardrail_stub": "reject"`) {
		t.Fatalf("stub=reject --json: expected guardrail_stub provenance, got: %s", out)
	}

	// pass → allow semantics, zero exit.
	out = captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "test", "--config=" + cfg, "--tool=fs_write", "--guardrail-stub=pass"})
		if code != exitOK {
			t.Fatalf("stub=pass: expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "allow") {
		t.Fatalf("stub=pass: expected allow, got: %s", out)
	}

	// mask → redact semantics with the body passed through unchanged; the
	// assumption is noted on stderr so nobody mistakes it for a real mask.
	var maskOut string
	stderr := captureStderr(t, func() {
		maskOut = captureStdout(t, func() {
			code := rootCommand().dispatch([]string{"policy", "test", "--config=" + cfg, "--tool=fs_write", "--guardrail-stub=mask"})
			if code != exitOK {
				t.Fatalf("stub=mask: expected exitOK, got %d", code)
			}
		})
	})
	if !strings.Contains(maskOut, "redact") {
		t.Fatalf("stub=mask: expected redact action, got: %s", maskOut)
	}
	if !strings.Contains(stderr, "unchanged") {
		t.Fatalf("stub=mask: expected stderr note about unchanged body, got: %s", stderr)
	}

	// Unknown stub value → usage error (EX_USAGE 64).
	stderr = captureStderr(t, func() {
		code := rootCommand().dispatch([]string{"policy", "test", "--config=" + cfg, "--tool=fs_write", "--guardrail-stub=bogus"})
		if code != exitUsage {
			t.Fatalf("stub=bogus: expected exitUsage=%d, got %d", exitUsage, code)
		}
	})
	if !strings.Contains(stderr, "--guardrail-stub") {
		t.Fatalf("stub=bogus: expected flag name in usage error, got: %s", stderr)
	}

	if hit.Load() {
		t.Fatalf("--guardrail-stub made a network call to the guardrail endpoint")
	}
}

// TestPolicyTest_GuardrailNoStubHintsOffline pins the default: without
// --guardrail-stub a guardrail decision is reported as-is (the CLI cannot
// resolve the verdict offline) with a hint line, and exits 0.
func TestPolicyTest_GuardrailNoStubHintsOffline(t *testing.T) {
	cfg := writeGuardrailPolicyConfig(t, "http://127.0.0.1:9/check")
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "test", "--config=" + cfg, "--tool=fs_write"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "not resolved offline") || !strings.Contains(out, "pii-scanner") {
		t.Fatalf("expected offline hint naming the endpoint, got: %s", out)
	}
}

// TestPolicyLint_GuardrailWarnsOnSSEDirection pins the v1 SSE deferral
// warning: a guardrail rule with direction: server_to_client only fires on
// buffered JSON responses — SSE frames bypass it, and lint must say so.
func TestPolicyLint_GuardrailWarnsOnSSEDirection(t *testing.T) {
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withRules := strings.Replace(string(body), `policy:
  default_action: allow
  rules: []`, `guardrails:
  - name: pii-scanner
    url: http://127.0.0.1:9/check
policy:
  default_action: allow
  rules:
    - id: guard-pii-on-responses
      action: guardrail
      guardrail: pii-scanner
      when:
        direction: server_to_client
`, 1)
	if err := os.WriteFile(cfg, []byte(withRules), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "lint", "--config=" + cfg})
		// The SSE-direction finding is a warning, not an error → exit 0.
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, "does not apply to SSE frames in v1") {
		t.Fatalf("expected SSE-direction warning, got: %s", out)
	}
	if !strings.Contains(out, "guard-pii-on-responses") {
		t.Fatalf("expected warning to name the rule, got: %s", out)
	}
}

// A client_to_server guardrail rule is fully supported in v1 — no warning.
func TestLintPolicy_GuardrailClientToServerIsQuiet(t *testing.T) {
	rules := []config.Rule{
		{ID: "guard-writes", Action: "guardrail", Guardrail: "pii-scanner", When: config.Match{ToolPrefix: "fs_", Direction: "client_to_server"}},
	}
	for _, f := range lintPolicy(config.PolicyConfig{Rules: rules}) {
		if f.kind == "guardrail-sse-direction" {
			t.Fatalf("client_to_server guardrail rule falsely warned: %+v", f)
		}
	}
}

// writeDenyFsWriteConfig rewrites the minimal config with one deny rule on
// fs_write so replay of an fs_write allow-record would diverge — unless the
// record is guardrail-sourced and therefore skipped.
func writeDenyFsWriteConfig(t *testing.T) string {
	t.Helper()
	cfg := writeMinimalConfig(t)
	body, _ := os.ReadFile(cfg)
	withRules := strings.Replace(string(body), `policy:
  default_action: allow
  rules: []`, `policy:
  default_action: allow
  rules:
    - id: block_writes
      action: deny
      when:
        tool_name: fs_write
`, 1)
	if err := os.WriteFile(cfg, []byte(withRules), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return cfg
}

// TestPolicyReplay_GuardrailSkipped pins the offline-replay deferral: a
// record whose audited decision came from a guardrail webhook callout cannot
// be re-derived (the verdict is not in the log and bodies are never audited),
// so replay skips it, reports the skip count on stderr, and excludes it from
// the divergence gate.
func TestPolicyReplay_GuardrailSkipped(t *testing.T) {
	cfg := writeDenyFsWriteConfig(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	input := `{"ts":"2026-07-01T00:00:00Z","action":"allow","method":"tools/call","tool":"fs_write","session_id":"g1","guardrail_name":"pii-scanner","guardrail_verdict":"pass"}
{"ts":"2026-07-01T00:00:01Z","action":"allow","method":"tools/call","tool":"fs_read","session_id":"n1"}
`
	if err := os.WriteFile(auditPath, []byte(input), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	var out string
	stderr := captureStderr(t, func() {
		out = captureStdout(t, func() {
			code := rootCommand().dispatch([]string{"policy", "replay", "--config=" + cfg, "--audit=" + auditPath})
			// The guardrail record would diverge (allow → deny) if evaluated;
			// skipping it leaves zero divergences → exit 0.
			if code != exitOK {
				t.Fatalf("expected exitOK, got %d", code)
			}
		})
	})
	if !strings.Contains(out, "replayed:     1 records (skipped 0 unparseable, 1 guardrail)") {
		t.Fatalf("expected summary line with guardrail skip count, got: %s", out)
	}
	if !strings.Contains(stderr, "guardrail") || !strings.Contains(stderr, "1") {
		t.Fatalf("expected guardrail skip count on stderr, got: %s", stderr)
	}

	// JSON mode exposes the count for scripting.
	out = captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"policy", "replay", "--config=" + cfg, "--audit=" + auditPath, "--json"})
		if code != exitOK {
			t.Fatalf("--json: expected exitOK, got %d", code)
		}
	})
	if !strings.Contains(out, `"guardrail_skipped": 1`) {
		t.Fatalf("--json: expected guardrail_skipped count, got: %s", out)
	}
}

// TestPolicyReplay_GuardrailSkippedGateStillFails proves the skip is narrow:
// divergences on non-guardrail records still fail the gate.
func TestPolicyReplay_GuardrailSkippedGateStillFails(t *testing.T) {
	cfg := writeDenyFsWriteConfig(t)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	input := `{"ts":"2026-07-01T00:00:00Z","action":"allow","method":"tools/call","tool":"fs_write","session_id":"g1","guardrail_name":"pii-scanner"}
{"ts":"2026-07-01T00:00:02Z","action":"allow","method":"tools/call","tool":"fs_write","session_id":"n2"}
`
	if err := os.WriteFile(auditPath, []byte(input), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	var out string
	stderr := captureStderr(t, func() {
		out = captureStdout(t, func() {
			code := rootCommand().dispatch([]string{"policy", "replay", "--config=" + cfg, "--audit=" + auditPath})
			if code != exitGeneric {
				t.Fatalf("expected exitGeneric (plain record diverges), got %d", code)
			}
		})
	})
	if !strings.Contains(out, "divergences:  1 records") {
		t.Fatalf("expected exactly 1 divergence (guardrail record excluded), got: %s", out)
	}
	if !strings.Contains(stderr, "guardrail") {
		t.Fatalf("expected guardrail skip note on stderr, got: %s", stderr)
	}
}
