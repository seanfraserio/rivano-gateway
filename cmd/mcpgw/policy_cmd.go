package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/mcp"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
)

// policyGroup is the offline policy debugger:
//
//   - lint:    structural sanity over rules (unreachable, duplicate ids,
//     conflicting actions for the same matcher).
//   - test:    feed one request through the engine, print the decision.
//   - explain: pick a tool+method+direction and list every matching rule, plus
//     the final decision and why earlier rules didn't win.
//
// Together these let an operator iterate on policy without restart loops
// against a live gateway. Engine evaluation here uses the same code path as
// the proxy — no shadow rule engine.
func policyGroup() *command {
	g := &command{
		name:  "policy",
		short: "offline policy debugger (lint, test, explain)",
	}
	g.addSub(&command{
		name:  "lint",
		short: "structural sanity over policy rules",
		run:   runPolicyLint,
	})
	g.addSub(&command{
		name:  "test",
		short: "simulate one request through the engine; prints the decision",
		run:   runPolicyTest,
	})
	g.addSub(&command{
		name:  "explain",
		short: "list every rule that matches a tool/method/direction and why",
		run:   runPolicyExplain,
	})
	g.addSub(&command{
		name:  "replay",
		short: "re-evaluate captured audit records against the current policy; report divergences",
		run:   runPolicyReplay,
	})
	return g
}

func runPolicyLint(args []string) int {
	fs := silentFlagSet("policy lint")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	if err := fs.Parse(args); err != nil {
		return reportErr("policy lint", errUsage("%s", err))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcpgw policy lint: %s\n", err.Error())
		return exitConfig
	}

	findings := lintPolicy(cfg.Policy)
	if len(findings) == 0 {
		fmt.Println("ok: no policy lint findings")
		return exitOK
	}
	exit := exitOK
	for _, f := range findings {
		fmt.Println(f.format())
		if f.severity == "error" {
			exit = exitConfig
		}
	}
	return exit
}

type lintFinding struct {
	severity string // "error" | "warning"
	ruleID   string
	kind     string
	message  string
}

func (f lintFinding) format() string {
	return fmt.Sprintf("[%s] %s (%s): %s", strings.ToUpper(f.severity), f.ruleID, f.kind, f.message)
}

// lintPolicy looks for these classes of issue:
//
//  1. Duplicate rule IDs — confusing in audit logs since RuleID is what
//     surfaces there. Surfaced as error.
//  2. Legacy MRTR methods — rules matching elicitation/sampling/roots methods
//     removed in the 2026-07-28 dialect. Surfaced as warning unless a
//     result_type: input_required counterpart exists.
//  3. Guardrail on the SSE direction — a direction: server_to_client
//     guardrail rule does not apply to SSE frames in v1. Surfaced as warning.
//  4. Unreachable rules — an earlier rule with a strict-superset match
//     and the same action class would short-circuit this one. We're
//     conservative: only flag pairs where the earlier match is clearly
//     looser (empty matchers > specific matchers).
//  5. Conflicting rules — two rules with the same matcher but different
//     actions. The later one is dead; surfaced as warning.
func lintPolicy(p config.PolicyConfig) []lintFinding {
	var out []lintFinding
	ids := map[string]int{}
	for i, r := range p.Rules {
		if r.ID == "" {
			out = append(out, lintFinding{"error", fmt.Sprintf("rules[%d]", i), "missing-id", "rule has no id"})
			continue
		}
		if prev, dup := ids[r.ID]; dup {
			out = append(out, lintFinding{
				"error", r.ID, "duplicate-id",
				fmt.Sprintf("duplicate of rule at index %d", prev),
			})
		}
		ids[r.ID] = i
	}

	// Legacy MRTR methods: under the 2026-07-28 dialect, elicitation/sampling/
	// roots are no longer server-initiated requests — they arrive as
	// resultType:"input_required" results. A rule matching only the legacy
	// method silently stops governing that traffic for stateless clients, so
	// warn unless a result_type: input_required rule exists alongside it.
	hasInputRequiredRule := false
	for _, r := range p.Rules {
		if r.When.ResultType == "input_required" {
			hasInputRequiredRule = true
			break
		}
	}
	if !hasInputRequiredRule {
		legacyMRTRMethods := map[string]bool{
			"elicitation/create":     true,
			"sampling/createMessage": true,
			"roots/list":             true,
		}
		for _, r := range p.Rules {
			if legacyMRTRMethods[r.When.Method] {
				out = append(out, lintFinding{
					"warning", r.ID, "legacy-mrtr-method",
					fmt.Sprintf("method %q is removed in the 2026-07-28 dialect (MRTR); add a counterpart rule with result_type: input_required (direction: server_to_client) or stateless clients bypass this rule", r.When.Method),
				})
			}
		}
	}

	// Guardrail callouts fire on client_to_server requests and buffered JSON
	// responses only — SSE frames never reach the response-path callout in v1
	// (proxy.go), so a server_to_client guardrail rule silently does not
	// govern SSE traffic. Warn so operators don't believe SSE is covered;
	// deterministic regex redact/deny rules remain the SSE mechanism.
	for _, r := range p.Rules {
		if r.Action == "guardrail" && r.When.Direction == "server_to_client" {
			out = append(out, lintFinding{
				"warning", r.ID, "guardrail-sse-direction",
				"direction: server_to_client does not apply to SSE frames in v1 — the guardrail fires on buffered JSON responses only",
			})
		}
	}

	for i, r := range p.Rules {
		for j := 0; j < i; j++ {
			prev := p.Rules[j]
			if matchSubsumes(prev.When, r.When) {
				out = append(out, lintFinding{
					"warning", r.ID, "unreachable",
					fmt.Sprintf("rule at index %d (%q) has a strictly-looser match and would fire first", j, prev.ID),
				})
			} else if matchEquivalent(prev.When, r.When) && prev.Action != r.Action {
				out = append(out, lintFinding{
					"warning", r.ID, "conflict",
					fmt.Sprintf("same matcher as %q (index %d) but action %q vs %q; earlier rule wins", prev.ID, j, prev.Action, r.Action),
				})
			}
		}
	}
	return out
}

// matchSubsumes is true when matcher a is strictly more permissive than b
// for the cases the linter is confident about — it deliberately under-reports
// rather than fabricating false positives.
//
// We only return true when a is the universal matcher and b is not. Anything
// more nuanced (prefix-of, regex-superset) requires solving language-equality
// which we punt on.
func matchSubsumes(a, b config.Match) bool {
	aUniversal := a.ToolName == "*" && a.ToolPrefix == "" && a.ToolGlob == "" && a.ToolRegex == "" && len(a.ToolNameIn) == 0 && a.Method == "" && a.Direction == "" && a.ResultType == "" && claimsEmpty(a.Claims)
	bUniversal := b.ToolName == "*" && b.ToolPrefix == "" && b.ToolGlob == "" && b.ToolRegex == "" && len(b.ToolNameIn) == 0 && b.Method == "" && b.Direction == "" && b.ResultType == "" && claimsEmpty(b.Claims)
	return aUniversal && !bUniversal
}

func matchEquivalent(a, b config.Match) bool {
	if a.ToolName != b.ToolName || a.ToolPrefix != b.ToolPrefix || a.ToolGlob != b.ToolGlob || a.ToolRegex != b.ToolRegex {
		return false
	}
	if a.Method != b.Method || a.Direction != b.Direction || a.ResultType != b.ResultType {
		return false
	}
	if !reflect.DeepEqual(a.Claims, b.Claims) {
		return false
	}
	if len(a.ToolNameIn) != len(b.ToolNameIn) {
		return false
	}
	as := append([]string(nil), a.ToolNameIn...)
	bs := append([]string(nil), b.ToolNameIn...)
	for i, s := range as {
		if s != bs[i] {
			return false
		}
	}
	return true
}

func claimsEmpty(c config.ClaimMatch) bool {
	return len(c.Groups) == 0 && len(c.GroupsIn) == 0 && len(c.ScopesIn) == 0 && len(c.SubjectIn) == 0
}

func runPolicyTest(args []string) int {
	fs := silentFlagSet("policy test")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	method := fs.String("method", "tools/call", "JSON-RPC method")
	tool := fs.String("tool", "", "tool name (only meaningful for method=tools/call)")
	direction := fs.String("direction", "client_to_server", "client_to_server | server_to_client")
	session := fs.String("session", "test-session", "synthetic session id (used by rate_limit rules)")
	bodyPath := fs.String("body", "", "optional path to raw JSON body (otherwise synthesized from method+tool)")
	groups := fs.String("groups", "", "comma-separated caller groups (for when.claims testing)")
	scopes := fs.String("scopes", "", "comma-separated caller scopes")
	subject := fs.String("subject", "", "caller subject (sub claim)")
	clientID := fs.String("client-id", "", "caller client_id")
	guardrailStub := fs.String("guardrail-stub", "", "force every guardrail decision to this verdict offline: pass|mask|reject (no network calls)")
	asJSON := fs.Bool("json", false, "emit JSON instead of text")
	if err := fs.Parse(args); err != nil {
		return reportErr("policy test", errUsage("%s", err))
	}
	switch *guardrailStub {
	case "", "pass", "mask", "reject":
	default:
		return reportErr("policy test", errUsage("--guardrail-stub must be pass, mask, or reject (got %q)", *guardrailStub))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return reportErr("policy test", err)
	}
	eng, err := policy.NewEngineWithPolicy(cfg.Policy)
	if err != nil {
		return reportErr("policy test", err)
	}

	env, err := synthEnvelope(*method, *tool, *bodyPath)
	if err != nil {
		return reportErr("policy test", err)
	}
	id := synthIdentity(*subject, *clientID, *scopes, *groups)
	d := eng.Evaluate(*session, env, *direction, id)
	stubbed := false
	if d.Action == "guardrail" && *guardrailStub != "" {
		d = applyGuardrailStub(d, env, *guardrailStub)
		stubbed = true
		if *guardrailStub == "mask" {
			fmt.Fprintf(os.Stderr, "mcpgw policy test: note: guardrail %q stubbed to mask — the webhook's mutated body is unknowable offline, so the request body passes through unchanged\n", d.Guardrail)
		}
	}
	if *asJSON {
		out := map[string]any{
			"action":  d.Action,
			"rule_id": d.RuleID,
		}
		if d.Guardrail != "" {
			out["guardrail"] = d.Guardrail
		}
		if stubbed {
			// Provenance: without this, a stub-forced outcome is
			// indistinguishable from an engine-derived decision in JSON.
			out["guardrail_stub"] = *guardrailStub
		}
		if d.MutatedBody != nil {
			out["mutated_body_bytes"] = len(d.MutatedBody)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			return reportErr("policy test", err)
		}
		return exitOK
	}
	fmt.Printf("action:  %s\n", d.Action)
	if d.RuleID != "" {
		fmt.Printf("rule:    %s\n", d.RuleID)
	}
	if d.Guardrail != "" {
		if stubbed {
			fmt.Printf("guardrail: %s (stub verdict: %s)\n", d.Guardrail, *guardrailStub)
		} else {
			fmt.Printf("guardrail: %s (not resolved offline; pass --guardrail-stub to force a verdict)\n", d.Guardrail)
		}
	}
	if d.MutatedBody != nil {
		fmt.Printf("mutated: %d bytes (redacted)\n", len(d.MutatedBody))
	}
	if d.Action == "deny" || d.Action == "rate_limit_blocked" {
		return exitGeneric
	}
	return exitOK
}

// applyGuardrailStub folds a guardrail decision into the effective outcome
// the --guardrail-stub verdict would produce at runtime, mirroring the
// proxy's guardrailOutcome mapping (pass→allow, mask→redact, reject→deny).
// This is the CLI's execution-layer stand-in for the proxy's webhook callout:
// the engine stays pure (it only returns Action="guardrail" plus the endpoint
// name) and no network call is made. mask substitutes the original body
// because the webhook's mutated body cannot be known offline.
func applyGuardrailStub(d policy.Decision, env *mcp.Envelope, stub string) policy.Decision {
	out := d
	switch stub {
	case "pass":
		out.Action = "allow"
	case "mask":
		out.Action = "redact"
		out.MutatedBody = env.RawBody
	case "reject":
		out.Action = "deny"
	}
	return out
}

// synthIdentity builds a policy.Identity from policy test CLI flags. It
// returns nil when no identity flag is set, preserving the fail-closed path
// for claim-gated rules and existing behavior for claim-free rules.
func synthIdentity(subject, clientID, scopes, groups string) *policy.Identity {
	if subject == "" && clientID == "" && scopes == "" && groups == "" {
		return nil
	}
	split := func(s string) []string {
		if s == "" {
			return nil
		}
		parts := strings.Split(s, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return &policy.Identity{
		Subject:  subject,
		ClientID: clientID,
		Scopes:   split(scopes),
		Groups:   split(groups),
	}
}

// synthEnvelope builds an mcp.Envelope from CLI flags or a raw-body file. The
// engine doesn't care which path we take — it inspects Method, ToolName,
// RawBody. The synthesized form is enough for matcher-level evaluation;
// loading from --body is the escape hatch when an operator wants to test
// redact patterns against a real captured request.
func synthEnvelope(method, tool, bodyPath string) (*mcp.Envelope, error) {
	if bodyPath != "" {
		body, err := os.ReadFile(bodyPath) // #nosec G304 -- operator-provided file path.
		if err != nil {
			return nil, err
		}
		return mcp.Parse(body)
	}
	params := json.RawMessage("null")
	if method == "tools/call" {
		if tool == "" {
			return nil, errUsage("--tool is required when --method=tools/call")
		}
		p, _ := json.Marshal(mcp.ToolCallParams{Name: tool, Arguments: map[string]any{}})
		params = p
	}
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      "test",
		"method":  method,
		"params":  json.RawMessage(params),
	})
	return mcp.Parse(body)
}

func runPolicyExplain(args []string) int {
	fs := silentFlagSet("policy explain")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	method := fs.String("method", "tools/call", "JSON-RPC method")
	tool := fs.String("tool", "", "tool name")
	direction := fs.String("direction", "client_to_server", "client_to_server | server_to_client")
	if err := fs.Parse(args); err != nil {
		return reportErr("policy explain", errUsage("%s", err))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return reportErr("policy explain", err)
	}

	env, err := synthEnvelope(*method, *tool, "")
	if err != nil {
		return reportErr("policy explain", err)
	}

	// Walk rules manually with single-rule engines so we can report each
	// rule's match status independently. The full engine's Evaluate stops at
	// the first match, which is exactly what proxy uses — explain shows what
	// would happen AND what was shadowed.
	winner := -1
	matches := make([]bool, len(cfg.Policy.Rules))
	for i, r := range cfg.Policy.Rules {
		single, err := policy.NewEngineWithPolicy(config.PolicyConfig{Rules: []config.Rule{r}})
		if err != nil {
			return reportErr("policy explain", fmt.Errorf("rule %q: %w", r.ID, err))
		}
		d := single.Evaluate("explain-session", env, *direction, nil)
		// A rule "matches" when the engine's decision references it. Default-
		// allow with empty rule list returns Action=allow + RuleID="" so the
		// presence of a RuleID is the clean signal.
		if d.RuleID == r.ID {
			matches[i] = true
			if winner == -1 {
				winner = i
			}
		}
	}

	fmt.Printf("request: method=%s tool=%s direction=%s\n", *method, *tool, *direction)
	fmt.Println("rules:")
	for i, r := range cfg.Policy.Rules {
		mark := "      "
		switch {
		case i == winner:
			mark = " WINS "
		case matches[i]:
			mark = "SHADOW"
		}
		fmt.Printf("  [%s] %s — action=%s\n", mark, r.ID, r.Action)
	}
	if winner == -1 {
		dflt := cfg.Policy.DefaultAction
		if dflt == "" {
			dflt = "allow"
		}
		fmt.Printf("decision: default-%s\n", dflt)
	} else {
		fmt.Printf("decision: %s (rule %q)\n", cfg.Policy.Rules[winner].Action, cfg.Policy.Rules[winner].ID)
	}
	return exitOK
}

// runPolicyReplay re-evaluates a JSONL audit log against the current policy
// and reports two things:
//
//  1. How many records each rule would now fire on (a histogram).
//  2. The divergences — records whose recorded action differs from what the
//     current policy would produce.
//
// The replayed envelope is reconstructed from the audit record's method +
// tool name + session id; redact rules are evaluated at the matcher level
// only because the original request body is not part of the audit record
// (and storing it would be a privacy problem). Rate-limit rules count
// against a fresh token bucket per replay, so the histogram of rate_limit
// firings reflects matcher hits rather than wire-accurate throttling.
//
// Records whose audited decision came from a guardrail webhook callout
// (guardrail_name is set on the entry) cannot be re-derived offline: the
// verdict is not in the log and request bodies are never audited. They are
// counted as guardrail_skipped, reported on stderr, and excluded from the
// divergence gate; divergences on any other record still fail the gate.
//
// Two scenarios this is designed for:
//
//   - "I'm about to swap my policy. What would change against last hour of
//     traffic?" → run against an exported audit slice, eyeball divergences.
//   - "Did anything slip through my deny rules?" → filter the audit for
//     allow-records, replay against a stricter policy candidate, look for
//     records that now deny.
func runPolicyReplay(args []string) int {
	fs := silentFlagSet("policy replay")
	configPath := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	auditPath := fs.String("audit", "", "path to audit JSONL (required unless --stdin)")
	fromStdin := fs.Bool("stdin", false, "read JSONL records from stdin instead of --audit")
	limit := fs.Int("limit", 0, "max records to replay; 0 means no limit")
	diffOnly := fs.Bool("diff-only", false, "print only records whose recorded action differs from the replayed action")
	asJSON := fs.Bool("json", false, "emit JSON summary + divergence list")
	if err := fs.Parse(args); err != nil {
		return reportErr("policy replay", errUsage("%s", err))
	}
	if *auditPath == "" && !*fromStdin {
		return reportErr("policy replay", errUsage("one of --audit or --stdin is required"))
	}
	if *auditPath != "" && *fromStdin {
		return reportErr("policy replay", errUsage("pass --audit OR --stdin, not both"))
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return reportErr("policy replay", err)
	}
	eng, err := policy.NewEngineWithPolicy(cfg.Policy)
	if err != nil {
		return reportErr("policy replay", err)
	}

	var src io.Reader
	if *fromStdin {
		src = os.Stdin
	} else {
		f, err := os.Open(*auditPath) // #nosec G304 -- operator-provided audit path.
		if err != nil {
			return reportErr("policy replay", err)
		}
		defer f.Close() //nolint:errcheck
		src = f
	}

	summary, diffs, err := replayPolicy(src, eng, *limit)
	if err != nil {
		return reportErr("policy replay", err)
	}
	if summary.guardrailSkipped > 0 {
		fmt.Fprintf(os.Stderr, "mcpgw policy replay: note: %d record(s) audited via a guardrail webhook decision were skipped — verdicts cannot be re-derived offline\n", summary.guardrailSkipped)
	}

	if *asJSON {
		out := map[string]any{
			"total":             summary.total,
			"replayed":          summary.replayed,
			"unparseable":       summary.unparseable,
			"guardrail_skipped": summary.guardrailSkipped,
			"actions_recorded":  summary.recorded,
			"actions_replayed":  summary.replayed_actions,
			"rule_hits":         summary.ruleHits,
			"divergences":       diffs,
		}
		emitJSON(out)
		if len(diffs) > 0 {
			// Non-zero exit when divergences exist makes this scriptable as
			// "block deploys if replay finds any changes" in CI/CD.
			return exitGeneric
		}
		return exitOK
	}

	// The guardrail clause is omitted when zero so the line stays byte-stable
	// for audit logs that predate guardrails.
	guardrailNote := ""
	if summary.guardrailSkipped > 0 {
		guardrailNote = fmt.Sprintf(", %d guardrail", summary.guardrailSkipped)
	}
	fmt.Printf("replayed:     %d records (skipped %d unparseable%s)\n", summary.replayed, summary.unparseable, guardrailNote)
	if !*diffOnly {
		fmt.Println()
		fmt.Println("by recorded action (in input):")
		for _, kv := range sortedKV(summary.recorded) {
			fmt.Printf("  %-22s %d\n", kv.k, kv.v)
		}
		fmt.Println()
		fmt.Println("by replayed action (current policy):")
		for _, kv := range sortedKV(summary.replayed_actions) {
			fmt.Printf("  %-22s %d\n", kv.k, kv.v)
		}
		if len(summary.ruleHits) > 0 {
			fmt.Println()
			fmt.Println("rule firing counts (current policy):")
			for _, kv := range sortedKV(summary.ruleHits) {
				fmt.Printf("  %-30s %d\n", kv.k, kv.v)
			}
		}
	}
	fmt.Println()
	if len(diffs) == 0 {
		fmt.Println("no divergences — current policy would have produced the same action on every replayed record")
		return exitOK
	}
	fmt.Printf("divergences:  %d records would now produce a different action\n", len(diffs))
	fmt.Println()
	tableHeader := func() {
		fmt.Printf("  %-25s %-12s %-12s %-15s %s\n", "TS", "WAS", "NOW", "NEW_RULE", "METHOD/TOOL")
	}
	tableHeader()
	for i, d := range diffs {
		if i >= 50 && len(diffs) > 50 {
			fmt.Printf("  … and %d more (use --json for the full list)\n", len(diffs)-i)
			break
		}
		fmt.Printf("  %-25s %-12s %-12s %-15s %s\n",
			d.TS, d.RecordedAction, d.ReplayedAction,
			defaultStr(d.NewRuleID, "-"),
			d.Method+"/"+defaultStr(d.Tool, "-"))
	}
	return exitGeneric
}

// replaySummary aggregates statistics across a replay run. Fields are
// lowercase because they're never marshalled directly — runPolicyReplay
// wraps them in a json-friendly map for the --json output.
type replaySummary struct {
	total            int
	replayed         int
	unparseable      int
	guardrailSkipped int            // records whose audited decision came from a guardrail webhook callout; skipped, not replayed
	recorded         map[string]int // recorded action → count
	replayed_actions map[string]int // replayed action → count
	ruleHits         map[string]int // rule id → count (current policy)
}

// replayRecord is auditRecord plus the guardrail marker the proxy stamps on
// entries whose decision involved a webhook callout (internal/audit
// Entry.GuardrailName). Records carrying it cannot be re-derived offline —
// the verdict is not in the log and bodies are never audited — so replay
// counts and skips them rather than fabricating a divergence.
type replayRecord struct {
	auditRecord
	GuardrailName string `json:"guardrail_name,omitempty"`
}

// replayDivergence is one record where the recorded action differs from
// what the current policy would now produce.
type replayDivergence struct {
	TS             string `json:"ts"`
	Method         string `json:"method"`
	Tool           string `json:"tool,omitempty"`
	Direction      string `json:"direction,omitempty"`
	SessionID      string `json:"session_id,omitempty"`
	RecordedAction string `json:"recorded_action"`
	RecordedRule   string `json:"recorded_rule,omitempty"`
	ReplayedAction string `json:"replayed_action"`
	NewRuleID      string `json:"new_rule_id,omitempty"`
}

// replayPolicy walks the JSONL input, reconstructs a synthetic envelope per
// record, and feeds it through eng.Evaluate. The engine itself is the same
// instance the proxy uses — no shadow re-implementation.
//
// Records without a method are skipped silently because they're ambiguous
// (could be from a non-mcp audit context); same for malformed JSON.
// Unparseable lines are counted in the summary so the operator knows the
// input wasn't 100% consumed. Records with a guardrail_name marker are
// counted as guardrailSkipped and excluded from replay entirely.
func replayPolicy(r io.Reader, eng *policy.Engine, limit int) (replaySummary, []replayDivergence, error) {
	sum := replaySummary{
		recorded:         map[string]int{},
		replayed_actions: map[string]int{},
		ruleHits:         map[string]int{},
	}
	var diffs []replayDivergence

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 1<<20)
	for scanner.Scan() {
		sum.total++
		if limit > 0 && sum.replayed >= limit {
			break
		}
		var rec replayRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			sum.unparseable++
			continue
		}
		if rec.Method == "" {
			sum.unparseable++
			continue
		}
		if rec.GuardrailName != "" {
			// The audited decision came from a webhook callout whose verdict
			// is unknowable offline. Skipping keeps it out of the divergence
			// gate; the count is surfaced to the operator by the caller.
			sum.guardrailSkipped++
			continue
		}
		tool := rec.toolName()
		// Rate-limit buckets are keyed by principal in the live gateway
		// (proxy.go principalKey). Prefer the recorded principal so the
		// replay apportions across the same buckets; fall back to
		// session_id for older logs that predate the principal field.
		rateKey := rec.Principal
		if rateKey == "" {
			rateKey = rec.SessionID
		}
		if rateKey == "" {
			rateKey = "replay-session"
		}
		direction := rec.Direction
		if direction == "" {
			direction = "client_to_server"
		}
		env, err := synthEnvelope(rec.Method, tool, "")
		if err != nil {
			sum.unparseable++
			continue
		}
		d := eng.Evaluate(rateKey, env, direction, nil)
		sum.replayed++
		sum.recorded[defaultStr(rec.Action, "-")]++
		sum.replayed_actions[d.Action]++
		if d.RuleID != "" {
			sum.ruleHits[d.RuleID]++
		}
		if d.Action != rec.Action {
			ts := rec.when().Format(time.RFC3339)
			if ts == "0001-01-01T00:00:00Z" {
				ts = "-"
			}
			diffs = append(diffs, replayDivergence{
				TS:             ts,
				Method:         rec.Method,
				Tool:           tool,
				Direction:      direction,
				SessionID:      rec.SessionID,
				RecordedAction: defaultStr(rec.Action, "-"),
				RecordedRule:   rec.RuleID,
				ReplayedAction: d.Action,
				NewRuleID:      d.RuleID,
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return sum, diffs, err
	}
	return sum, diffs, nil
}

// sortedKV returns a deterministic key/value pair list from a map. Sort is
// by descending value, then ascending key — same convention as audit
// stats' topN — so output diffs stably between runs.
type stringKV struct {
	k string
	v int
}

func sortedKV(m map[string]int) []stringKV {
	out := make([]stringKV, 0, len(m))
	for k, v := range m {
		out = append(out, stringKV{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].v != out[j].v {
			return out[i].v > out[j].v
		}
		return out[i].k < out[j].k
	})
	return out
}
