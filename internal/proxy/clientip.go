package proxy

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// trustedProxySet resolves a client address only across explicitly trusted
// reverse proxies. Forwarding headers from any other peer are ignored.
type trustedProxySet []netip.Prefix

func newTrustedProxySet(cidrs []string) trustedProxySet {
	set := make(trustedProxySet, 0, len(cidrs))
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue // config.Validate rejects this on the production path
		}
		set = append(set, prefix.Masked())
	}
	return set
}

func (s trustedProxySet) contains(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, prefix := range s {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// rateLimitIdentity returns the effective client IP used by the pre-auth input
// limiter and anonymous policy buckets. It walks a trusted proxy chain from
// right to left and returns the first untrusted address, preventing a client
// from selecting an arbitrary leftmost X-Forwarded-For value. Forwarded and
// X-Forwarded-For are each resolved independently; if both are present and
// disagree, neither is trusted and the direct peer is returned.
func (h *Handler) rateLimitIdentity(r *http.Request) string {
	peer, err := parseForwardedAddr(rateLimitIdentity(r))
	if err != nil || !h.trustedProxies.contains(peer) {
		return rateLimitIdentity(r)
	}

	// Resolve each forwarding header independently. A proxy that only appends
	// X-Forwarded-For passes a client-forged Forwarded header through (and vice
	// versa), so neither header is preferred: one present header is used as-is,
	// two must agree, and a disagreement means one of them is attacker-controlled
	// so neither is trusted.
	fwd, hasFwd := h.resolveForwardedChain(parseForwardedHeader(r.Header.Values("Forwarded")))
	xff, hasXFF := h.resolveForwardedChain(parseXForwardedFor(r.Header.Values("X-Forwarded-For")))
	switch {
	case hasFwd && hasXFF:
		if fwd != xff {
			return peer.String()
		}
		return fwd.String()
	case hasFwd:
		return fwd.String()
	case hasXFF:
		return xff.String()
	default:
		return peer.String()
	}
}

// resolveForwardedChain walks a trusted proxy chain from right to left and
// returns the first untrusted address. ok is false for an empty chain.
func (h *Handler) resolveForwardedChain(chain []netip.Addr) (addr netip.Addr, ok bool) {
	if len(chain) == 0 {
		return netip.Addr{}, false
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if !h.trustedProxies.contains(chain[i]) {
			return chain[i], true
		}
	}
	// Every hop is trusted. Preserve the original leftmost address rather than
	// collapsing all such clients back onto the directly connected proxy.
	return chain[0], true
}

func (h *Handler) principalKey(ai authInfo, r *http.Request) string {
	switch {
	case ai.principal != "":
		return ai.principal
	case ai.keyID != "":
		return "key:" + ai.keyID
	default:
		return "ip:" + h.rateLimitIdentity(r)
	}
}

func parseForwardedHeader(values []string) []netip.Addr {
	var out []netip.Addr
	for _, value := range values {
		for _, element := range strings.Split(value, ",") {
			for _, parameter := range strings.Split(element, ";") {
				key, raw, ok := strings.Cut(parameter, "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(key), "for") {
					continue
				}
				addr, err := parseForwardedAddr(raw)
				if err == nil {
					out = append(out, addr)
				}
				break
			}
		}
	}
	return out
}

func parseXForwardedFor(values []string) []netip.Addr {
	var out []netip.Addr
	for _, value := range values {
		for _, raw := range strings.Split(value, ",") {
			addr, err := parseForwardedAddr(raw)
			if err == nil {
				out = append(out, addr)
			}
		}
	}
	return out
}

func parseForwardedAddr(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if unquoted, err := strconv.Unquote(raw); err == nil {
		raw = unquoted
	}
	if strings.HasPrefix(raw, "[") {
		if end := strings.IndexByte(raw, ']'); end >= 0 {
			raw = raw[1:end]
		}
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return addr.Unmap(), nil
	}
	addrPort, err := netip.ParseAddrPort(raw)
	if err != nil {
		return netip.Addr{}, err
	}
	return addrPort.Addr().Unmap(), nil
}
