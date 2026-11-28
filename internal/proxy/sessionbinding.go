package proxy

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
)

// Session binding.
//
// The caller's credential is not forwarded upstream, so the upstream's
// Mcp-Session-Id is the only thing tying a session to a user. Left alone, any
// authenticated caller who learns another caller's session id could join that
// upstream session. The gateway therefore never hands the upstream's id to a
// client: it wraps it in a stateless token bound (by HMAC) to the authenticated
// principal and to the upstream that minted it, and unwraps it — after
// verification — on the way back in.
//
//	token = "v1." || b64url(sid) || "." || b64url(HMAC-SHA256(key, macInput))
//	macInput = "mcpgw.session.v1" || lp(principal) || lp(upstream) || lp(sid)
//	lp(x)    = decimal(len(x)) || ":" || x
//
// b64url is unpadded base64url, so a token is visible ASCII (the spec's
// requirement for session ids) whatever bytes the upstream used. The length
// prefixes make the MAC input unambiguous: bytes cannot be shifted between
// adjacent fields without changing it.

const (
	sessionTokenVersion = "v1"
	sessionMACLabel     = "mcpgw.session.v1"
	// maxSessionTokenBytes bounds work on an attacker-supplied header before it
	// is decoded. Upstream session ids are short; 8 KiB is far past any real one.
	maxSessionTokenBytes = 8192

	// errSessionBindingMismatch is the audit error_kind for an inbound
	// Mcp-Session-Id that is malformed, carries a bad MAC, or was minted for a
	// different principal or upstream.
	errSessionBindingMismatch = "session_binding_mismatch"

	sessionHeader = "Mcp-Session-Id"
)

// sessionNotFoundBody is the 404 body for a rejected session id. Per the MCP
// spec a 404 means the session is unknown and the client must re-initialize.
// It deliberately says nothing about WHY (bad MAC vs wrong principal vs wrong
// upstream) and never echoes the token or the upstream id.
const sessionNotFoundBody = `{"jsonrpc":"2.0","error":{"code":-32004,"message":"session_not_found"}}`

// lengthPrefixed appends s as a netstring-style field: its decimal byte
// length, ':', then s. The explicit length keeps adjacent fields unambiguous
// without a fixed-width integer conversion.
func lengthPrefixed(b []byte, s string) []byte {
	b = strconv.AppendInt(b, int64(len(s)), 10)
	b = append(b, ':')
	return append(b, s...)
}

func sessionMAC(key []byte, principal, upstream, sid string) []byte {
	in := make([]byte, 0, len(sessionMACLabel)+3*21+len(principal)+len(upstream)+len(sid))
	in = append(in, sessionMACLabel...)
	in = lengthPrefixed(in, principal)
	in = lengthPrefixed(in, upstream)
	in = lengthPrefixed(in, sid)
	m := hmac.New(sha256.New, key)
	m.Write(in)
	return m.Sum(nil)
}

// wrapSessionID returns the client-facing token for an upstream session id.
func wrapSessionID(key []byte, principal, upstream, sid string) string {
	enc := base64.RawURLEncoding
	return sessionTokenVersion + "." + enc.EncodeToString([]byte(sid)) + "." +
		enc.EncodeToString(sessionMAC(key, principal, upstream, sid))
}

// splitSessionToken parses the token structure without checking the MAC.
func splitSessionToken(token string) (sid string, mac []byte, ok bool) {
	if token == "" || len(token) > maxSessionTokenBytes {
		return "", nil, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != sessionTokenVersion {
		return "", nil, false
	}
	enc := base64.RawURLEncoding.Strict()
	rawSid, err := enc.DecodeString(parts[1])
	if err != nil || len(rawSid) == 0 {
		return "", nil, false
	}
	mac, err = enc.DecodeString(parts[2])
	if err != nil || len(mac) != sha256.Size {
		return "", nil, false
	}
	return string(rawSid), mac, true
}

// unwrapSessionID verifies token against the current principal and the
// upstream the request routes to, and returns the upstream's original id. The
// MAC comparison is constant-time.
func unwrapSessionID(key []byte, principal, upstream, token string) (string, bool) {
	sid, mac, ok := splitSessionToken(token)
	if !ok {
		return "", false
	}
	if !hmac.Equal(mac, sessionMAC(key, principal, upstream, sid)) {
		return "", false
	}
	return sid, true
}

// sessionBindingPrincipal is the identity a session is bound to: the stable
// authenticated principal, or "" when auth is disabled. It is deliberately
// NOT principalKey — that falls back to the client IP for anonymous callers,
// and binding to an IP would break sessions across NAT or proxy changes. With
// auth disabled a session is bound to the upstream only.
func sessionBindingPrincipal(ai authInfo) string {
	switch {
	case ai.principal != "":
		return ai.principal
	case ai.keyID != "":
		return "key:" + ai.keyID
	default:
		return ""
	}
}

// wrapSessionHeader rewrites the Mcp-Session-Id of an upstream response header
// set (already a private copy) into its client-facing token. Every path that
// copies upstream headers to the client must pass them through here so the
// upstream's raw id is never exposed. With no upstream (synthesized responses)
// the header is dropped.
func wrapSessionHeader(hdr http.Header, key []byte, principal, upstream string) {
	vals := hdr.Values(sessionHeader)
	if len(vals) == 0 {
		return
	}
	hdr.Del(sessionHeader)
	if upstream == "" || vals[0] == "" {
		return
	}
	hdr.Set(sessionHeader, wrapSessionID(key, principal, upstream, vals[0]))
}

// newSessionBindingKey returns 32 random bytes.
func newSessionBindingKey() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		// crypto/rand failing means the platform entropy source is broken; a
		// predictable binding key would silently void the guarantee.
		panic("mcpgw: cannot generate session binding key: " + err.Error())
	}
	return k
}

// sessionBindingKey returns the HMAC key for a runtime generation: the
// configured key when set, otherwise this handler's process-lifetime random key
// (the single warning is logged when such a generation is published). The fallback outlives reloads so that a config with no key
// keeps its sessions across SIGHUP.
func (h *Handler) sessionBindingKey(rt *runtimeSnapshot) []byte {
	if len(rt.SessionBindingKey) > 0 {
		return rt.SessionBindingKey
	}
	return h.generatedSessionKey
}

func (h *Handler) warnGeneratedKey() {
	h.generatedKeyWarn.Do(func() {
		slog.Warn("session_binding_key is not set: generated a random key for this process. "+
			"Mcp-Session-Id values will not survive a restart, and multi-replica deployments MUST set session_binding_key (same value on every replica)",
			"field", "session_binding_key")
	})
}
