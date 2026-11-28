package proxy

import (
	"net/http/httptest"
	"testing"
)

func TestRateLimitIdentityIgnoresForwardingHeadersFromUntrustedPeer(t *testing.T) {
	h := NewHandler(Deps{TrustedProxies: []string{"10.0.0.0/8"}})
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.RemoteAddr = "198.51.100.10:4321"
	r.Header.Set("Forwarded", "for=192.0.2.10")
	r.Header.Set("X-Forwarded-For", "192.0.2.11")

	if got := h.rateLimitIdentity(r); got != "198.51.100.10" {
		t.Fatalf("rateLimitIdentity=%q, want direct untrusted peer", got)
	}
}

func TestRateLimitIdentityUsesXForwardedForFromTrustedProxy(t *testing.T) {
	h := NewHandler(Deps{TrustedProxies: []string{"10.0.0.0/8"}})
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.RemoteAddr = "10.0.0.3:4321"
	r.Header.Set("X-Forwarded-For", "198.51.100.22, 10.0.0.2")

	if got := h.rateLimitIdentity(r); got != "198.51.100.22" {
		t.Fatalf("rateLimitIdentity=%q, want first untrusted client from right", got)
	}
}

func TestRateLimitIdentityUsesRFCForwardedFromTrustedProxy(t *testing.T) {
	h := NewHandler(Deps{TrustedProxies: []string{"10.0.0.0/8", "2001:db8:cafe::/48"}})
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.RemoteAddr = "10.0.0.3:4321"
	r.Header.Set("Forwarded", `for=192.0.2.60;proto=https, for="[2001:db8:cafe::17]:4711"`)

	if got := h.rateLimitIdentity(r); got != "192.0.2.60" {
		t.Fatalf("rateLimitIdentity=%q, want RFC Forwarded client", got)
	}
}

func TestRateLimitIdentityFallsBackToPeerForMalformedForwardingHeader(t *testing.T) {
	h := NewHandler(Deps{TrustedProxies: []string{"10.0.0.0/8"}})
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.RemoteAddr = "10.0.0.3:4321"
	r.Header.Set("Forwarded", "for=not-an-ip")
	r.Header.Set("X-Forwarded-For", "also-not-an-ip")

	if got := h.rateLimitIdentity(r); got != "10.0.0.3" {
		t.Fatalf("rateLimitIdentity=%q, want trusted peer fallback", got)
	}
}

// A proxy that only appends X-Forwarded-For passes a client-forged Forwarded
// header straight through; the forged value must not choose the identity.
func TestRateLimitIdentityDisagreeingForwardingHeadersFallBackToPeer(t *testing.T) {
	h := NewHandler(Deps{TrustedProxies: []string{"10.0.0.0/8"}})
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.RemoteAddr = "10.0.0.3:4321"
	r.Header.Set("Forwarded", "for=203.0.113.200") // forged by the client
	r.Header.Set("X-Forwarded-For", "198.51.100.22")

	if got := h.rateLimitIdentity(r); got != "10.0.0.3" {
		t.Fatalf("rateLimitIdentity=%q, want direct peer when headers disagree", got)
	}
}

func TestRateLimitIdentityAgreeingForwardingHeadersUsed(t *testing.T) {
	h := NewHandler(Deps{TrustedProxies: []string{"10.0.0.0/8"}})
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.RemoteAddr = "10.0.0.3:4321"
	r.Header.Set("Forwarded", "for=198.51.100.22, for=10.0.0.2")
	r.Header.Set("X-Forwarded-For", "198.51.100.22, 10.0.0.2")

	if got := h.rateLimitIdentity(r); got != "198.51.100.22" {
		t.Fatalf("rateLimitIdentity=%q, want agreed client address", got)
	}
}

func TestRateLimitIdentityXForwardedForUsedWhenForwardedAbsent(t *testing.T) {
	h := NewHandler(Deps{TrustedProxies: []string{"10.0.0.0/8"}})
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.RemoteAddr = "10.0.0.3:4321"
	r.Header.Set("X-Forwarded-For", "198.51.100.22")

	if got := h.rateLimitIdentity(r); got != "198.51.100.22" {
		t.Fatalf("rateLimitIdentity=%q, want XFF client", got)
	}
}
