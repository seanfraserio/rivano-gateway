package proxy

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/audit"
	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/policy"
	"go.opentelemetry.io/otel/trace/noop"
)

var testBindingKey = []byte("0123456789abcdef0123456789abcdef-test-key")

// sessionUpstream is a fake MCP upstream that mints a session id on
// `initialize` and records the Mcp-Session-Id header of every request.
type sessionUpstream struct {
	*httptest.Server
	mu   sync.Mutex
	seen []string // Mcp-Session-Id of each request, in order ("" when absent)
	hits int
}

func newSessionUpstream(t *testing.T, mintedSID string, sse bool) *sessionUpstream {
	t.Helper()
	u := &sessionUpstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.hits++
		u.seen = append(u.seen, r.Header.Get("Mcp-Session-Id"))
		u.mu.Unlock()
		if bytes.Contains(body, []byte(`"method":"initialize"`)) {
			w.Header().Set("Mcp-Session-Id", mintedSID)
		}
		const rpc = `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`
		if sse {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			io.WriteString(w, "data: "+rpc+"\n\n") //nolint:errcheck
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, rpc) //nolint:errcheck
	}))
	t.Cleanup(u.Server.Close)
	return u
}

func (u *sessionUpstream) hitCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits
}

func (u *sessionUpstream) lastSeen() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.seen) == 0 {
		return "<no request>"
	}
	return u.seen[len(u.seen)-1]
}

type bindingFixture struct {
	h       *Handler
	auditP  string
	logger  *audit.Logger
	callers map[string]string // name -> bearer secret
}

// newBindingFixture wires a handler with two upstreams ("a" for fs_ and the
// tool-less default, "b" for other_) and, when withAuth, two api-key callers.
func newBindingFixture(t *testing.T, upA, upB *sessionUpstream, withAuth bool, key []byte) *bindingFixture {
	t.Helper()
	eng, err := policy.NewEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	auditP := filepath.Join(t.TempDir(), "a.jsonl")
	logger, err := audit.NewLogger(auditP, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { logger.Close() })
	ups := map[string]string{"a": upA.URL}
	routes := []config.Route{{Match: config.Match{ToolPrefix: "fs_"}, Upstream: "a"}}
	if upB != nil {
		ups["b"] = upB.URL
		routes = append(routes, config.Route{Match: config.Match{ToolPrefix: "other_"}, Upstream: "b"})
	}
	d := Deps{
		Engine: eng, Audit: logger, Tracer: noop.NewTracerProvider().Tracer("noop"),
		Upstreams: ups, Routes: routes, DefaultUpstream: "a",
		SessionBindingKey: key,
	}
	f := &bindingFixture{auditP: auditP, logger: logger, callers: map[string]string{"alice": "alice-secret", "bob": "bob-secret"}}
	if withAuth {
		store, err := auth.NewStore([]auth.KeyConfig{
			{ID: "alice", Hash: mustAuthHash(t, "alice-secret")},
			{ID: "bob", Hash: mustAuthHash(t, "bob-secret")},
		}, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		d.AuthStore = store
	}
	f.h = NewHandler(d)
	t.Cleanup(f.h.Close)
	return f
}

const (
	initBody  = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	fsCall    = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fs_read","arguments":{}}}`
	otherCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"other_read","arguments":{}}}`
)

// post sends a request as the named caller ("" = no credentials) with an
// optional Mcp-Session-Id and returns the recorder.
func (f *bindingFixture) post(caller, body, session string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	if caller != "" {
		req.Header.Set("Authorization", "Bearer "+f.callers[caller])
	}
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func requireVisibleASCII(t *testing.T, s string) {
	t.Helper()
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			t.Fatalf("token %q has non-visible-ASCII byte 0x%02x at %d", s, s[i], i)
		}
	}
}

func TestSessionBinding_RoundTrip(t *testing.T) {
	up := newSessionUpstream(t, "upstream-sid-123", false)
	f := newBindingFixture(t, up, nil, true, testBindingKey)

	rec := f.post("alice", initBody, "")
	if rec.Code != 200 {
		t.Fatalf("initialize status=%d body=%s", rec.Code, rec.Body)
	}
	token := rec.Header().Get("Mcp-Session-Id")
	if token == "" {
		t.Fatal("client got no Mcp-Session-Id")
	}
	if token == "upstream-sid-123" || strings.Contains(token, "upstream-sid-123") {
		t.Fatalf("client sees the raw upstream sid: %q", token)
	}
	if !strings.HasPrefix(token, "v1.") {
		t.Errorf("token %q lacks v1. prefix", token)
	}
	requireVisibleASCII(t, token)
	if len(rec.Header().Values("Mcp-Session-Id")) != 1 {
		t.Errorf("want exactly one Mcp-Session-Id, got %v", rec.Header().Values("Mcp-Session-Id"))
	}

	rec = f.post("alice", fsCall, token)
	if rec.Code != 200 {
		t.Fatalf("follow-up status=%d body=%s", rec.Code, rec.Body)
	}
	if got := up.lastSeen(); got != "upstream-sid-123" {
		t.Errorf("upstream saw session %q, want the original upstream-sid-123", got)
	}

	f.logger.Sync()
	var sawSid bool
	for _, e := range readAuditLines(t, f.auditP) {
		if strings.Contains(e.SessionID, "v1.") {
			t.Errorf("audit session_id carries a token: %q", e.SessionID)
		}
		if e.SessionID == "upstream-sid-123" {
			sawSid = true
		}
	}
	if !sawSid {
		t.Error("audit should keep recording the unwrapped upstream sid for continuity")
	}
}

func TestSessionBinding_OtherPrincipalReplayRejected(t *testing.T) {
	up := newSessionUpstream(t, "upstream-sid-123", false)
	f := newBindingFixture(t, up, nil, true, testBindingKey)

	token := f.post("alice", initBody, "").Header().Get("Mcp-Session-Id")
	hitsBefore := up.hitCount()

	rec := f.post("bob", fsCall, token)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("bob replaying alice's token: status=%d, want 404; body=%s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"jsonrpc":"2.0"`) || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Errorf("want JSON-RPC error body, got %s", rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type=%q", ct)
	}
	if strings.Contains(rec.Body.String(), token) || strings.Contains(rec.Body.String(), "upstream-sid-123") {
		t.Errorf("error body leaks token/sid: %s", rec.Body)
	}
	if up.hitCount() != hitsBefore {
		t.Errorf("rejected request was forwarded upstream (hits %d -> %d)", hitsBefore, up.hitCount())
	}

	f.logger.Sync()
	lines := readAuditLines(t, f.auditP)
	last := lines[len(lines)-1]
	if last.ErrorKind != "session_binding_mismatch" {
		t.Errorf("error_kind=%q, want session_binding_mismatch", last.ErrorKind)
	}
	if last.Action != "reject" {
		t.Errorf("action=%q, want reject", last.Action)
	}
	if last.SessionID != "" {
		t.Errorf("rejected request audit must not carry the session id/token, got %q", last.SessionID)
	}
	raw, _ := os.ReadFile(f.auditP)
	if strings.Contains(string(raw), token) {
		t.Error("audit log contains the session token")
	}

	// The legitimate owner is unaffected.
	if rec := f.post("alice", fsCall, token); rec.Code != 200 {
		t.Errorf("alice after bob's rejected replay: status=%d", rec.Code)
	}
}

func TestSessionBinding_OtherUpstreamReplayRejected(t *testing.T) {
	upA := newSessionUpstream(t, "sid-from-a", false)
	upB := newSessionUpstream(t, "sid-from-b", false)
	f := newBindingFixture(t, upA, upB, true, testBindingKey)

	token := f.post("alice", initBody, "").Header().Get("Mcp-Session-Id") // default_upstream = a
	if token == "" {
		t.Fatal("no token")
	}
	if rec := f.post("alice", fsCall, token); rec.Code != 200 {
		t.Fatalf("same-upstream use: status=%d", rec.Code)
	}
	bHits := upB.hitCount()
	rec := f.post("alice", otherCall, token) // routes to b
	if rec.Code != http.StatusNotFound {
		t.Fatalf("token minted by a replayed to b: status=%d, want 404", rec.Code)
	}
	if upB.hitCount() != bHits {
		t.Error("request with foreign-upstream token reached upstream b")
	}
	f.logger.Sync()
	lines := readAuditLines(t, f.auditP)
	if got := lines[len(lines)-1].ErrorKind; got != "session_binding_mismatch" {
		t.Errorf("error_kind=%q", got)
	}
}

func TestSessionBinding_InvalidTokensRejected(t *testing.T) {
	up := newSessionUpstream(t, "upstream-sid-123", false)
	f := newBindingFixture(t, up, nil, true, testBindingKey)
	token := f.post("alice", initBody, "").Header().Get("Mcp-Session-Id")
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q: want 3 dot-separated parts", token)
	}
	flip := func(s string) string {
		b := []byte(s)
		if b[0] == 'A' {
			b[0] = 'B'
		} else {
			b[0] = 'A'
		}
		return string(b)
	}
	cases := map[string]string{
		"raw legacy sid": "upstream-sid-123",
		"tampered mac":   parts[0] + "." + parts[1] + "." + flip(parts[2]),
		"tampered sid":   parts[0] + "." + flip(parts[1]) + "." + parts[2],
		"wrong version":  "v2." + parts[1] + "." + parts[2],
		"missing mac":    parts[0] + "." + parts[1],
		"extra part":     token + ".x",
		"empty mac":      parts[0] + "." + parts[1] + ".",
		"empty sid":      parts[0] + "..xxxx",
		"non base64 sid": parts[0] + ".!!!." + parts[2],
		"padded base64":  parts[0] + "." + parts[1] + "==." + parts[2],
		"upper version":  "V1." + parts[1] + "." + parts[2],
		"truncated mac":  token[:len(token)-4],
		"just prefix":    "v1.",
		"whitespace":     " " + token,
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			hits := up.hitCount()
			rec := f.post("alice", fsCall, bad)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status=%d, want 404; body=%s", rec.Code, rec.Body)
			}
			if up.hitCount() != hits {
				t.Error("invalid token was forwarded upstream")
			}
		})
	}
}

func TestSessionBinding_SSEResponseWrapsHeader(t *testing.T) {
	up := newSessionUpstream(t, "sse-sid-9", true)
	f := newBindingFixture(t, up, nil, true, testBindingKey)

	rec := f.post("alice", initBody, "")
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type=%q, expected the SSE path", ct)
	}
	token := rec.Header().Get("Mcp-Session-Id")
	if token == "" || strings.Contains(token, "sse-sid-9") || !strings.HasPrefix(token, "v1.") {
		t.Fatalf("SSE response Mcp-Session-Id=%q, want a wrapped token", token)
	}
	if rec := f.post("alice", fsCall, token); rec.Code != 200 {
		t.Fatalf("follow-up status=%d", rec.Code)
	}
	if got := up.lastSeen(); got != "sse-sid-9" {
		t.Errorf("upstream saw %q, want sse-sid-9", got)
	}
	if rec := f.post("bob", fsCall, token); rec.Code != 404 {
		t.Errorf("bob replay on SSE-minted token: status=%d, want 404", rec.Code)
	}
}

func TestSessionBinding_AuthDisabledBindsToUpstreamOnly(t *testing.T) {
	upA := newSessionUpstream(t, "sid-from-a", false)
	upB := newSessionUpstream(t, "sid-from-b", false)
	f := newBindingFixture(t, upA, upB, false, testBindingKey)

	token := f.post("", initBody, "").Header().Get("Mcp-Session-Id")
	if token == "" || strings.Contains(token, "sid-from-a") {
		t.Fatalf("auth-disabled token=%q, want wrapped", token)
	}
	// Works across client IPs: the binding principal is empty, not the IP.
	req := httptest.NewRequest("POST", "/mcp", bytes.NewBufferString(fsCall))
	req.RemoteAddr = "198.51.100.77:4000"
	req.Header.Set("Mcp-Session-Id", token)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("auth-disabled follow-up from another IP: status=%d body=%s", rec.Code, rec.Body)
	}
	if got := upA.lastSeen(); got != "sid-from-a" {
		t.Errorf("upstream saw %q", got)
	}
	// Still bound to the upstream.
	if rec := f.post("", otherCall, token); rec.Code != 404 {
		t.Errorf("cross-upstream replay with auth disabled: status=%d, want 404", rec.Code)
	}
}

func TestSessionBinding_AuthTokenNotValidWithoutAuth(t *testing.T) {
	// A token minted for an authenticated principal must not verify for the
	// empty principal (same key, same upstream).
	up := newSessionUpstream(t, "sid-x", false)
	f := newBindingFixture(t, up, nil, true, testBindingKey)
	token := f.post("alice", initBody, "").Header().Get("Mcp-Session-Id")
	h2 := newBindingFixture(t, up, nil, false, testBindingKey)
	if rec := h2.post("", fsCall, token); rec.Code != 404 {
		t.Errorf("status=%d, want 404", rec.Code)
	}
}

func TestSessionBinding_NoSessionHeaderUntouched(t *testing.T) {
	up := newSessionUpstream(t, "sid-x", false)
	f := newBindingFixture(t, up, nil, true, testBindingKey)
	// tools/call: upstream mints no session id -> none added, none forwarded.
	rec := f.post("alice", fsCall, "")
	if rec.Code != 200 || rec.Header().Get("Mcp-Session-Id") != "" {
		t.Errorf("status=%d session=%q", rec.Code, rec.Header().Get("Mcp-Session-Id"))
	}
	if got := up.lastSeen(); got != "" {
		t.Errorf("upstream saw session %q on a sessionless request", got)
	}
}

func TestSessionBinding_KeyChangeInvalidatesSessions(t *testing.T) {
	up := newSessionUpstream(t, "sid-x", false)
	f := newBindingFixture(t, up, nil, true, testBindingKey)
	token := f.post("alice", initBody, "").Header().Get("Mcp-Session-Id")
	if rec := f.post("alice", fsCall, token); rec.Code != 200 {
		t.Fatalf("pre-reload: %d", rec.Code)
	}
	f.h.SwapSessionBindingKey([]byte("another-key-another-key-another-key-123"))
	if rec := f.post("alice", fsCall, token); rec.Code != 404 {
		t.Errorf("after key change: status=%d, want 404", rec.Code)
	}
	// SwapRuntime carrying the same key keeps sessions valid.
	f.h.SwapSessionBindingKey(testBindingKey)
	if rec := f.post("alice", fsCall, token); rec.Code != 200 {
		t.Errorf("after restoring key: status=%d, want 200", rec.Code)
	}
}

func TestSessionBinding_GeneratedKeyWhenUnset(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	up := newSessionUpstream(t, "sid-gen", false)
	f := newBindingFixture(t, up, nil, true, nil)
	token := f.post("alice", initBody, "").Header().Get("Mcp-Session-Id")
	if !strings.HasPrefix(token, "v1.") || strings.Contains(token, "sid-gen") {
		t.Fatalf("token=%q with generated key", token)
	}
	if rec := f.post("alice", fsCall, token); rec.Code != 200 {
		t.Fatalf("round trip with generated key: %d", rec.Code)
	}
	// Reload without a configured key keeps the process-lifetime key.
	f.h.SwapSessionBindingKey(nil)
	f.h.SwapSessionBindingKey(nil)
	if rec := f.post("alice", fsCall, token); rec.Code != 200 {
		t.Errorf("reload with key still unset invalidated sessions: %d", rec.Code)
	}
	n := 0
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "session_binding_key") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("want exactly 1 warning mentioning session_binding_key, got %d:\n%s", n, logs.String())
	}
	// A different handler generates a different key.
	f2 := newBindingFixture(t, up, nil, true, nil)
	if rec := f2.post("alice", fsCall, token); rec.Code != 404 {
		t.Errorf("token from another process-key accepted: %d", rec.Code)
	}
}

func TestSessionBinding_ConfiguredKeyNoWarning(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	up := newSessionUpstream(t, "sid", false)
	newBindingFixture(t, up, nil, false, testBindingKey)
	if strings.Contains(logs.String(), "session_binding_key") {
		t.Errorf("unexpected warning with configured key: %s", logs.String())
	}
}

func TestSessionToken_MACInputIsUnambiguous(t *testing.T) {
	key := testBindingKey
	// Shifting bytes between adjacent fields must change the MAC.
	a := wrapSessionID(key, "ab", "c", "sid")
	b := wrapSessionID(key, "a", "bc", "sid")
	c := wrapSessionID(key, "a", "b", "csid")
	if a == b || a == c || b == c {
		t.Errorf("field-boundary collisions: %q %q %q", a, b, c)
	}
	for _, tok := range []string{a, b, c} {
		requireVisibleASCII(t, tok)
	}
	if sid, ok := unwrapSessionID(key, "ab", "c", a); !ok || sid != "sid" {
		t.Errorf("round trip: %q %v", sid, ok)
	}
	if _, ok := unwrapSessionID(key, "a", "bc", a); ok {
		t.Error("token for (ab,c) verified for (a,bc)")
	}
	// An sid with arbitrary bytes still yields a visible-ASCII token.
	weird := wrapSessionID(key, "p", "u", "id with spaces \xff\x00 ünï")
	requireVisibleASCII(t, weird)
	if sid, ok := unwrapSessionID(key, "p", "u", weird); !ok || sid != "id with spaces \xff\x00 ünï" {
		t.Errorf("weird sid round trip: %q %v", sid, ok)
	}
	// Different keys do not interoperate.
	if _, ok := unwrapSessionID([]byte("a-completely-different-32-byte-key!!"), "ab", "c", a); ok {
		t.Error("token verified under a different key")
	}
}
