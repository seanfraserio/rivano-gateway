package policy

import (
	"sync/atomic"
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/ratelimit"
)

// recordingStore counts every Allow call and delegates to a real store, so a
// test can prove that a code path never consulted the rate-limit backend while
// still proving the backend itself is live.
type recordingStore struct {
	calls atomic.Int64
	inner ratelimit.Store
}

func newRecordingStore() *recordingStore {
	return &recordingStore{inner: ratelimit.NewStore()}
}

func (s *recordingStore) Allow(key string, tokensPerSecond float64, burst int) bool {
	s.calls.Add(1)
	return s.inner.Allow(key, tokensPerSecond, burst)
}

// Catalog visibility must be an effect-free classification: asking policy
// whether a tool is discoverable may not consume a rate-limit token. The
// recording store stays at zero through repeated classification, and a bucket
// already drained by a real call does not change the answer either — quota is
// a call-time control, not a discovery boundary.
func TestEngine_ClassifyVisibilityNeverConsumesRateLimit(t *testing.T) {
	eng, err := NewEngine([]config.Rule{{
		ID: "metered", Action: "rate_limit",
		When:            config.Match{ToolName: "metered_tool"},
		TokensPerSecond: 0.0001, Burst: 1,
	}})
	if err != nil {
		t.Fatal(err)
	}
	store := newRecordingStore()
	eng.UseRateLimitStore(store)

	env := envelope(t, "tools/call", "metered_tool")
	for i := 0; i < 10; i++ {
		vis := eng.ClassifyVisibility(env, "client_to_server", nil)
		if vis.Denied {
			t.Fatalf("classification %d: rate_limit rule must not hide the tool", i)
		}
		if vis.RuleID != "metered" {
			t.Fatalf("classification %d: RuleID=%q, want metered", i, vis.RuleID)
		}
	}
	if got := store.calls.Load(); got != 0 {
		t.Fatalf("rate-limit store calls=%d, want 0: classification must not meter", got)
	}

	// The store is live: real evaluation spends the single-token burst and
	// then blocks. Classification still reports the tool as visible and still
	// does not touch the store, even now that the bucket is exhausted.
	if d := eng.Evaluate("s1", env, "client_to_server", nil); d.Action != "allow" {
		t.Fatalf("first Evaluate Action=%q, want allow", d.Action)
	}
	if d := eng.Evaluate("s1", env, "client_to_server", nil); d.Action != "rate_limit_blocked" {
		t.Fatalf("second Evaluate Action=%q, want rate_limit_blocked", d.Action)
	}
	callsAfterMetering := store.calls.Load()
	if callsAfterMetering != 2 {
		t.Fatalf("store calls=%d after two Evaluate calls, want 2", callsAfterMetering)
	}
	if vis := eng.ClassifyVisibility(env, "client_to_server", nil); vis.Denied {
		t.Fatal("exhausted quota must not hide the tool from catalog discovery")
	}
	if got := store.calls.Load(); got != callsAfterMetering {
		t.Fatalf("store calls grew from %d to %d during classification", callsAfterMetering, got)
	}
}

// ClassifyVisibility must agree with Evaluate on every path that decides
// denial — first-match order, claim matchers, handshake exemption and
// default-deny — while treating non-deny actions as call-time controls.
func TestEngine_ClassifyVisibilityMatchesEvaluateDenials(t *testing.T) {
	rules := []config.Rule{
		{ID: "allow-public", Action: "allow", When: config.Match{ToolName: "public_tool"}},
		{ID: "deny-secret", Action: "deny", When: config.Match{ToolName: "secret_tool"}},
		{ID: "allow-admin", Action: "allow", When: config.Match{
			ToolName: "admin_tool", Claims: config.ClaimMatch{ScopesIn: []string{"admin"}},
		}},
		{ID: "redact-tool", Action: "redact", When: config.Match{ToolName: "redact_tool"},
			Redact: []config.RedactRule{{Regex: "SECRET", Replacement: "[R]"}}},
		{ID: "strip-tool", Action: "strip_app", When: config.Match{ToolName: "strip_tool"}},
		{ID: "metered-tool", Action: "rate_limit", When: config.Match{ToolName: "metered_tool"},
			TokensPerSecond: 1, Burst: 1},
		{ID: "guarded-tool", Action: "guardrail", Guardrail: "g",
			When: config.Match{ToolName: "guarded_tool"}},
	}
	admin := &Identity{Subject: "alice", Scopes: []string{"admin"}}

	cases := []struct {
		name     string
		method   string
		tool     string
		identity *Identity
		denied   bool
		ruleID   string
	}{
		{"explicit allow", "tools/call", "public_tool", nil, false, "allow-public"},
		{"explicit deny", "tools/call", "secret_tool", nil, true, "deny-secret"},
		{"default deny", "tools/call", "unknown_tool", nil, true, "default_deny"},
		{"claim miss falls to default deny", "tools/call", "admin_tool", nil, true, "default_deny"},
		{"claim hit allows", "tools/call", "admin_tool", admin, false, "allow-admin"},
		{"redact is not a denial", "tools/call", "redact_tool", nil, false, "redact-tool"},
		{"strip_app is not a denial", "tools/call", "strip_tool", nil, false, "strip-tool"},
		{"rate_limit is not a denial", "tools/call", "metered_tool", nil, false, "metered-tool"},
		{"guardrail is not a denial", "tools/call", "guarded_tool", nil, false, "guarded-tool"},
		{"handshake exempt from default deny", "tools/list", "", nil, false, ""},
		{"server/discover exempt", "server/discover", "", nil, false, ""},
		{"non-handshake method default denied", "resources/read", "", nil, true, "default_deny"},
		{"tasks are default denied", "tasks/get", "", nil, true, "default_deny"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Fresh engine per case so Evaluate's metering cannot leak state
			// between cases and the parity comparison is exact.
			eng, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny", Rules: rules})
			if err != nil {
				t.Fatal(err)
			}
			eng.UseRateLimitStore(newRecordingStore())
			vis := eng.ClassifyVisibility(envelope(t, tc.method, tc.tool), "client_to_server", tc.identity)
			if vis.Denied != tc.denied {
				t.Fatalf("ClassifyVisibility.Denied=%v, want %v (%+v)", vis.Denied, tc.denied, vis)
			}
			if vis.RuleID != tc.ruleID {
				t.Fatalf("ClassifyVisibility.RuleID=%q, want %q", vis.RuleID, tc.ruleID)
			}
			d := eng.Evaluate("s1", envelope(t, tc.method, tc.tool), "client_to_server", tc.identity)
			if got := d.Action == "deny"; got != tc.denied {
				t.Fatalf("Evaluate.Action=%q, denial=%v, want denial=%v (classification drifted)", d.Action, got, tc.denied)
			}
		})
	}
}

// A first-match rate_limit rule keeps the tool discoverable even when a later
// rule would deny it: Evaluate returns that first rule's allow, so a deny rule
// never governs a call to that tool. Classification must not invert that.
func TestEngine_ClassifyVisibilityHonoursFirstMatchOrder(t *testing.T) {
	eng, err := NewEngineWithPolicy(config.PolicyConfig{DefaultAction: "deny", Rules: []config.Rule{
		{ID: "meter-first", Action: "rate_limit", When: config.Match{ToolPrefix: "fs_"},
			TokensPerSecond: 1, Burst: 1},
		{ID: "deny-fs-write", Action: "deny", When: config.Match{ToolName: "fs_write"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	store := newRecordingStore()
	eng.UseRateLimitStore(store)

	if vis := eng.ClassifyVisibility(envelope(t, "tools/call", "fs_write"), "client_to_server", nil); vis.Denied {
		t.Fatalf("first-match rate_limit must win over a later deny: %+v", vis)
	}
	if d := eng.Evaluate("s1", envelope(t, "tools/call", "fs_write"), "client_to_server", nil); d.Action != "allow" {
		t.Fatalf("Evaluate.Action=%q, want allow (parity)", d.Action)
	}
	if got := store.calls.Load(); got != 1 {
		t.Fatalf("store calls=%d, want 1 (only the real Evaluate may meter)", got)
	}
}

// A redact rule must classify without building a mutated body: classification
// reports no denial and performs no redaction work.
func TestEngine_ClassifyVisibilityPerformsNoRedaction(t *testing.T) {
	eng, err := NewEngine([]config.Rule{{
		ID: "redact", Action: "redact", When: config.Match{ToolName: "fs_read"},
		Redact: []config.RedactRule{{Regex: "SECRET", Replacement: "[R]"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	env := envelope(t, "tools/call", "fs_read")
	if vis := eng.ClassifyVisibility(env, "client_to_server", nil); vis.Denied {
		t.Fatalf("redact rule must not deny: %+v", vis)
	}
	// Sanity: the same rule does mutate under Evaluate, so the classification
	// path is demonstrably skipping work rather than the rule being inert.
	d := eng.Evaluate("s1", env, "client_to_server", nil)
	if d.Action != "redact" || len(d.MutatedBody) == 0 {
		t.Fatalf("Evaluate=%+v, want a redact decision with a body", d)
	}
}
