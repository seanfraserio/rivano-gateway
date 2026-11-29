package policy

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/mcp"
)

// Decision is the result of evaluating policy rules against an MCP envelope.
type Decision struct {
	Action      string // allow | deny | redact | rate_limit_blocked | strip_app | guardrail
	RuleID      string
	MutatedBody []byte // populated when action=redact
	Guardrail   string // endpoint name when action=guardrail
}

// Identity is the subset of the authenticated caller's verified claims that
// policy rules match on. A nil *Identity means no authenticated identity
// (auth disabled or API-key auth); claim matchers never match a nil identity.
// This type is intentionally JWT-free so the policy package stays decoupled
// from the oauth/jwx packages - the proxy maps oauth.Identity into it.
type Identity struct {
	Subject  string
	ClientID string
	Scopes   []string
	Groups   []string
}

// Engine evaluates policy rules against MCP envelopes.
// It is immutable post-construction; swap atomically for hot-reload (Task 17).
type Engine struct {
	rules         []config.Rule
	defaultAction string
	redacts       map[string][]compiledRedact
	matchers      []compiledMatcher
	claims        []compiledClaim
	rl            *rlStore
}

type compiledMatcher struct {
	name       string
	prefix     string
	glob       string
	regex      *regexp.Regexp
	nameIn     map[string]struct{}
	method     string
	direction  string
	resultType string
}

// NewEngine constructs an Engine from the given rule slice.
// A nil or empty slice produces an engine that allows everything —
// default_action is set to allow explicitly, so this constructor is for
// tests and tooling, not the proxy data path.
// Returns an error if any redact rule contains an invalid regex.
func NewEngine(rules []config.Rule) (*Engine, error) {
	return NewEngineWithPolicy(config.PolicyConfig{Rules: rules, DefaultAction: "allow"})
}

func NewEngineWithPolicy(p config.PolicyConfig) (*Engine, error) {
	defaultAction := p.DefaultAction
	if defaultAction == "" {
		// Fail closed (M1 defense-in-depth). config.Load always sets an
		// explicit default_action, so this only fires for call sites that
		// bypass Load — they must not silently become an open proxy.
		defaultAction = "deny"
	}
	e := &Engine{
		rules:         p.Rules,
		defaultAction: defaultAction,
		redacts:       map[string][]compiledRedact{},
		matchers:      make([]compiledMatcher, 0, len(p.Rules)),
		rl:            newRLStore(),
	}
	for _, r := range p.Rules {
		m, err := compileMatcher(r.When)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.ID, err)
		}
		e.matchers = append(e.matchers, m)
		e.claims = append(e.claims, compileClaim(r.When.Claims))
	}
	for _, r := range p.Rules {
		if r.Action == "redact" {
			cr, err := compileRedact(r.Redact)
			if err != nil {
				return nil, err
			}
			e.redacts[r.ID] = cr
		}
	}
	return e, nil
}

// Evaluate returns the first matching rule's Decision, or a default-allow
// Decision if no rule matches. direction must be "client_to_server" or
// "server_to_client" — the empty string is treated as "client_to_server"
// for backward compatibility, but new callers should pass it explicitly.
//
// Evaluate executes a rule's effect: a rate_limit rule consumes a token, a
// redact rule builds a mutated body, and a guardrail rule names an endpoint the
// caller must call out to. Callers that only need to know whether policy would
// deny a request (catalog visibility) must use ClassifyVisibility instead.
func (e *Engine) Evaluate(principal string, env *mcp.Envelope, direction string, identity *Identity) Decision {
	if direction == "" {
		direction = "client_to_server"
	}
	if i := e.firstMatch(env, direction, identity); i >= 0 {
		r := e.rules[i]
		switch r.Action {
		case "deny":
			return Decision{Action: "deny", RuleID: r.ID}
		case "allow":
			return Decision{Action: "allow", RuleID: r.ID}
		case "redact":
			body := applyRedact(env.RawBody, e.redacts[r.ID])
			return Decision{Action: "redact", RuleID: r.ID, MutatedBody: body}
		case "rate_limit":
			if e.rl.allow(r.ID, principal, r.TokensPerSecond, r.Burst) {
				return Decision{Action: "allow", RuleID: r.ID}
			}
			return Decision{Action: "rate_limit_blocked", RuleID: r.ID}
		case "strip_app":
			return Decision{Action: "strip_app", RuleID: r.ID}
		case "guardrail":
			return Decision{Action: "guardrail", RuleID: r.ID, Guardrail: r.Guardrail}
		}
	}
	if e.deniesByDefault(env, direction) {
		return Decision{Action: "deny", RuleID: "default_deny"}
	}
	return Decision{Action: "allow"}
}

// Visibility is the effect-free answer to "would policy deny this request?".
// Denied is the classification that governs access; RuleID names the first
// matching rule (or "default_deny") for diagnostics.
type Visibility struct {
	Denied bool
	RuleID string
}

// ClassifyVisibility answers whether policy denies env for this caller using
// the same first-match rule order, compiled matchers, claim matchers,
// handshake exemptions and default-deny posture as Evaluate — but without
// executing any rule's effect. It is the classification catalog discovery
// (synthesized mcp_search) uses before advertising a tool:
//
//   - deny hides the entry;
//   - allow/redact/strip_app keep it: redaction changes a call's bytes, not
//     whether the caller may make it;
//   - rate_limit keeps it and never touches a token bucket — metering is a
//     call-time control, so a discovery question must not spend (or fail on)
//     the caller's quota;
//   - guardrail keeps it and never reaches a webhook — a verdict needs a body
//     to inspect and is a call-time control.
//
// No rule's effect means no side effect: this method performs no I/O, no
// mutation and no metering, so a nil or hostile store cannot influence it.
func (e *Engine) ClassifyVisibility(env *mcp.Envelope, direction string, identity *Identity) Visibility {
	if direction == "" {
		direction = "client_to_server"
	}
	if i := e.firstMatch(env, direction, identity); i >= 0 {
		r := e.rules[i]
		if r.Action == "deny" {
			return Visibility{Denied: true, RuleID: r.ID}
		}
		return Visibility{RuleID: r.ID}
	}
	if e.deniesByDefault(env, direction) {
		return Visibility{Denied: true, RuleID: "default_deny"}
	}
	return Visibility{}
}

// firstMatch returns the index of the first rule whose matchers and claim
// conditions accept the request, or -1. It is the single ordering primitive
// shared by Evaluate and ClassifyVisibility so the two cannot drift: a rule
// that Evaluate would act on is exactly the rule ClassifyVisibility classifies.
func (e *Engine) firstMatch(env *mcp.Envelope, direction string, identity *Identity) int {
	for i := range e.rules {
		if !e.matchers[i].matches(env, direction) {
			continue
		}
		if !e.claims[i].matches(identity) {
			continue
		}
		switch e.rules[i].Action {
		case "deny", "allow", "redact", "rate_limit", "strip_app", "guardrail":
		default:
			// Unknown actions are inert: Evaluate has no case for them, so
			// they must not stop the search for a rule that does act.
			continue
		}
		// A direction-less rate_limit rule meters requests only. Its matcher
		// satisfies both directions, so without this guard the same bucket
		// (rule+principal) is charged a second time when the response is
		// evaluated server_to_client — halving the effective rate and dropping
		// response frames of already-allowed requests. Metering responses
		// requires an explicit direction: server_to_client.
		if e.rules[i].Action == "rate_limit" && direction == "server_to_client" && e.matchers[i].direction == "" {
			continue
		}
		return i
	}
	return -1
}

// deniesByDefault is the default_action posture shared by Evaluate and
// ClassifyVisibility. default_action governs requests and server-initiated
// messages. A validated server_to_client RESPONSE (env.Response != nil, built
// by Response.Envelope) answers a request that was already authorized
// inbound; default-denying it would run the upstream side effects and then
// hand the client a denial. Responses are filtered only by explicit
// server_to_client rules (matched by the caller first). Server-initiated
// requests and notifications carry no Response and stay default-denied. An
// envelope whose body failed ParseResponse has a nil Response and also stays
// fail-closed.
func (e *Engine) deniesByDefault(env *mcp.Envelope, direction string) bool {
	return e.defaultAction == "deny" &&
		!(direction == "client_to_server" && isHandshakeMethod(env.Method)) &&
		!(direction == "server_to_client" && env.Response != nil)
}

// handshakeMethods are the MCP discovery/handshake primitives that must stay
// reachable even under default_action: deny — otherwise no client could
// complete the initialize sequence or enumerate what it is allowed to call.
// They expose only catalog metadata (names/descriptions), never resource or
// tool-result content. Every other method — tools/call, resources/read,
// resources/subscribe, prompts/get, completion/complete, sampling/*,
// elicitation/*, subscriptions/listen, tasks/*, and any future method — is
// denied unless an explicit allow rule matches. This is fail-closed: unknown
// methods default to deny.
var handshakeMethods = map[string]bool{
	"initialize":               true, // legacy dialect (removed in 2026-07-28; kept >=12 months)
	"ping":                     true, // legacy dialect (removed in 2026-07-28; kept >=12 months)
	"server/discover":          true, // stateless-dialect replacement for the initialize handshake
	"tools/list":               true,
	"resources/list":           true,
	"resources/templates/list": true,
	"prompts/list":             true,
}

// protocolNotifications are the fire-and-forget notifications defined by the
// MCP spec. They carry no response and no data-access path, so they are
// permitted to pass under default_action: deny. Only these exact method names
// bypass default-deny — the prior broad "notifications/*" prefix check allowed
// any client-controlled "notifications/<anything>" method through, weakening
// the default-deny posture (M2).
var protocolNotifications = map[string]bool{
	"notifications/initialized": true,
	"notifications/cancelled":   true,
}

// isHandshakeMethod reports whether method is a discovery/handshake primitive
// or a known protocol notification, both of which bypass default-deny.
func isHandshakeMethod(method string) bool {
	if handshakeMethods[method] {
		return true
	}
	// Only the specific protocol notifications in the allowlist bypass
	// default-deny. Arbitrary "notifications/<x>" methods are NOT permitted
	// — they route to the upstream and may have upstream side effects.
	return protocolNotifications[method]
}

func compileMatcher(m config.Match) (compiledMatcher, error) {
	out := compiledMatcher{
		name:       m.ToolName,
		prefix:     m.ToolPrefix,
		glob:       m.ToolGlob,
		method:     m.Method,
		direction:  m.Direction,
		resultType: m.ResultType,
	}
	if m.ToolGlob != "" {
		if _, err := matchGlob(m.ToolGlob, ""); err != nil {
			return compiledMatcher{}, fmt.Errorf("tool_glob: %w", err)
		}
	}
	if m.ToolRegex != "" {
		re, err := config.CompileToolRegex(m.ToolRegex)
		if err != nil {
			return compiledMatcher{}, err
		}
		out.regex = re
	}
	if len(m.ToolNameIn) > 0 {
		out.nameIn = make(map[string]struct{}, len(m.ToolNameIn))
		for _, name := range m.ToolNameIn {
			out.nameIn[name] = struct{}{}
		}
	}
	return out, nil
}

// matches reports whether the given envelope satisfies the match clause,
// taking direction into account. ToolName "*" is a wildcard. Empty matchers
// are catch-alls for the applicable scope.
func (m compiledMatcher) matches(env *mcp.Envelope, direction string) bool {
	if m.direction != "" && m.direction != direction {
		return false
	}
	if m.method != "" && m.method != env.Method {
		return false
	}
	// result_type is a response-body condition (MRTR input_required results,
	// which replaced server-initiated elicitation/sampling/roots). It never
	// matches the client_to_server direction — a hostile client embedding
	// resultType in a request body must not be able to trip response rules.
	if m.resultType != "" {
		resultType := ""
		if env.Response != nil {
			resultType = env.Response.ResultType
		} else {
			resultType = mcp.ResultType(env.RawBody)
		}
		if direction != "server_to_client" || resultType != m.resultType {
			return false
		}
	}

	// tool_name: "*" is a special wildcard that matches every method.
	// Other tool matchers (prefix, glob, regex, name_in, or an exact non-"*" name)
	// are only meaningful for tools/call; applying them to non-tools/call methods
	// like initialize or tools/list is a non-match.
	if m.name == "*" {
		return true // method + direction already checked above
	}
	hasOtherToolMatchers := m.prefix != "" || m.glob != "" || m.regex != nil || m.nameIn != nil || m.name != ""
	if env.Method == "tools/call" {
		return m.matchesTool(env.ToolName())
	}
	// Non-tools/call method: tool matchers must be empty for this to match.
	if hasOtherToolMatchers {
		return false
	}
	return true
}

// matchesTool applies the tool-level matchers against the given tool name.
// This is only called when the envelope method is "tools/call".
func (m compiledMatcher) matchesTool(tool string) bool {
	if m.name != "" && m.name != tool && m.name != "*" {
		return false
	}
	if m.prefix != "" && !strings.HasPrefix(tool, m.prefix) {
		return false
	}
	if m.glob != "" {
		ok, err := matchGlob(m.glob, tool)
		if err != nil || !ok {
			return false
		}
	}
	if m.regex != nil && !m.regex.MatchString(tool) {
		return false
	}
	if m.nameIn != nil {
		if _, ok := m.nameIn[tool]; !ok {
			return false
		}
	}
	return true
}

// MatchGlob reports whether s matches pattern using the policy engine's glob
// semantics (where '*' and '?' match '/'). Invalid patterns return false.
func MatchGlob(pattern, s string) bool {
	ok, err := matchGlob(pattern, s)
	return err == nil && ok
}

// matchGlob reports whether name matches a shell-like glob pattern ('*', '?',
// '[...]', and '\' escapes). Unlike path.Match, '*' and '?' match '/' as well,
// because MCP tool names (e.g. "github/delete_repo") are not filesystem paths.
func matchGlob(pattern, name string) (bool, error) {
Pattern:
	for len(pattern) > 0 {
		var star bool
		var chunk string
		star, chunk, pattern = scanGlobChunk(pattern)
		if star && chunk == "" {
			return true, nil
		}
		t, ok, err := matchGlobChunk(chunk, name)
		if err != nil {
			return false, err
		}
		if ok && (len(t) == 0 || len(pattern) > 0) {
			name = t
			continue
		}
		if star {
			for len(name) > 0 {
				_, size := utf8.DecodeRuneInString(name)
				name = name[size:]
				t, ok, err := matchGlobChunk(chunk, name)
				if err != nil {
					return false, err
				}
				if ok && (len(t) == 0 || len(pattern) > 0) {
					name = t
					continue Pattern
				}
			}
		}
		return false, nil
	}
	return len(name) == 0, nil
}

func scanGlobChunk(pattern string) (star bool, chunk, rest string) {
	for len(pattern) > 0 && pattern[0] == '*' {
		pattern = pattern[1:]
		star = true
	}
	inRange := false
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			if i+1 < len(pattern) {
				i++
			}
		case '[':
			inRange = true
		case ']':
			inRange = false
		case '*':
			if !inRange {
				return star, pattern[:i], pattern[i:]
			}
		}
	}
	return star, pattern, ""
}

func matchGlobChunk(chunk, s string) (rest string, ok bool, err error) {
	failed := false
	for len(chunk) > 0 {
		if !failed && len(s) == 0 {
			failed = true
		}
		switch chunk[0] {
		case '[':
			var r rune
			if !failed {
				var n int
				r, n = utf8.DecodeRuneInString(s)
				s = s[n:]
			}
			chunk = chunk[1:]
			negated := false
			if len(chunk) > 0 && chunk[0] == '^' {
				negated = true
				chunk = chunk[1:]
			}
			match := false
			nrange := 0
			for {
				if len(chunk) > 0 && chunk[0] == ']' && nrange > 0 {
					chunk = chunk[1:]
					break
				}
				var lo, hi rune
				lo, chunk, err = globEsc(chunk)
				if err != nil {
					return "", false, err
				}
				hi = lo
				if len(chunk) > 0 && chunk[0] == '-' {
					chunk = chunk[1:]
					if len(chunk) == 0 {
						return "", false, path.ErrBadPattern
					}
					hi, chunk, err = globEsc(chunk)
					if err != nil {
						return "", false, err
					}
				}
				if lo <= r && r <= hi {
					match = true
				}
				nrange++
			}
			if match == negated {
				failed = true
			}
		case '?':
			if !failed {
				_, n := utf8.DecodeRuneInString(s)
				s = s[n:]
			}
			chunk = chunk[1:]
		case '\\':
			chunk = chunk[1:]
			if len(chunk) == 0 {
				return "", false, path.ErrBadPattern
			}
			fallthrough
		default:
			cr, cn := utf8.DecodeRuneInString(chunk)
			chunk = chunk[cn:]
			if !failed {
				sr, sn := utf8.DecodeRuneInString(s)
				if cr != sr {
					failed = true
				}
				s = s[sn:]
			}
		}
	}
	if failed {
		return "", false, nil
	}
	return s, true, nil
}

func globEsc(chunk string) (r rune, nchunk string, err error) {
	if len(chunk) == 0 || chunk[0] == '-' || chunk[0] == ']' {
		return 0, "", path.ErrBadPattern
	}
	if chunk[0] == '\\' {
		chunk = chunk[1:]
		if len(chunk) == 0 {
			return 0, "", path.ErrBadPattern
		}
	}
	r, n := utf8.DecodeRuneInString(chunk)
	return r, chunk[n:], nil
}

// compiledClaim is the precompiled form of config.ClaimMatch. Set membership
// for the ANY/set conditions is precompiled to maps for O(1) lookup; groupsAll
// stays a slice checked against the caller's group set.
type compiledClaim struct {
	groupsAll  []string
	groupsAny  map[string]struct{}
	scopesAny  map[string]struct{}
	subjectAny map[string]struct{}
	active     bool
}

func compileClaim(c config.ClaimMatch) compiledClaim {
	out := compiledClaim{
		groupsAll:  c.Groups,
		groupsAny:  toSet(c.GroupsIn),
		scopesAny:  toSet(c.ScopesIn),
		subjectAny: toSet(c.SubjectIn),
	}
	out.active = len(c.Groups) > 0 || out.groupsAny != nil || out.scopesAny != nil || out.subjectAny != nil
	return out
}

// matches reports whether the identity satisfies every set claim condition.
// No conditions means always matches. Any condition plus nil identity means
// never matches (fail-closed).
func (c compiledClaim) matches(id *Identity) bool {
	if !c.active {
		return true
	}
	if id == nil {
		return false
	}
	if len(c.groupsAll) > 0 {
		have := toSet(id.Groups)
		for _, g := range c.groupsAll {
			if _, ok := have[g]; !ok {
				return false
			}
		}
	}
	if c.groupsAny != nil && !anyInSet(id.Groups, c.groupsAny) {
		return false
	}
	if c.scopesAny != nil && !anyInSet(id.Scopes, c.scopesAny) {
		return false
	}
	if c.subjectAny != nil {
		if _, ok := c.subjectAny[id.Subject]; !ok {
			return false
		}
	}
	return true
}

func toSet(xs []string) map[string]struct{} {
	if len(xs) == 0 {
		return nil
	}
	s := make(map[string]struct{}, len(xs))
	for _, x := range xs {
		s[x] = struct{}{}
	}
	return s
}

func anyInSet(xs []string, set map[string]struct{}) bool {
	for _, x := range xs {
		if _, ok := set[x]; ok {
			return true
		}
	}
	return false
}
