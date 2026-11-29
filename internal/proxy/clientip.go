package proxy

import (
	"errors"
	"net"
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
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, prefix := range s {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func directPeerIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown-client"
}

// rateLimitIdentity returns the effective client IP used by the pre-auth input
// limiter and anonymous policy buckets. It walks a trusted proxy chain from
// right to left and returns the first untrusted address, preventing a client
// from selecting an arbitrary leftmost X-Forwarded-For value. Forwarded and
// X-Forwarded-For are each resolved independently; if both are present and
// disagree, neither is trusted and the direct peer is returned.
func (h *Handler) rateLimitIdentity(r *http.Request) string {
	rawPeer := directPeerIP(r)
	peer, err := netip.ParseAddr(rawPeer)
	if err != nil || !h.trustedProxies.contains(peer) {
		return rawPeer
	}
	peer = peer.Unmap().WithZone("")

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
// returns the first untrusted address. An invalid sentinel (unparseable hop)
// terminates traversal and returns ok=false so the caller fails closed to the
// direct peer. ok is also false for an empty chain.
func (h *Handler) resolveForwardedChain(chain []netip.Addr) (addr netip.Addr, ok bool) {
	if len(chain) == 0 {
		return netip.Addr{}, false
	}
	for i := len(chain) - 1; i >= 0; i-- {
		if !chain[i].IsValid() {
			return netip.Addr{}, false
		}
		if !h.trustedProxies.contains(chain[i]) {
			return chain[i], true
		}
	}
	// Every hop is trusted. Preserve the original leftmost address rather than
	// collapsing all such clients back onto the directly connected proxy.
	return chain[0], true
}

// principalKey returns the effective namespaced principal used as the keying
// primitive for policy rate-limiting and audit (SEP-2567). OAuth principals
// arrive pre-namespaced from the verifier; API keys and the anonymous IP
// fallback are namespaced here. Prefixes are owned by the gateway so caller
// values can never collide across namespaces.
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
		for _, element := range splitQuoted(value, ',') {
			for _, parameter := range splitQuoted(element, ';') {
				key, raw, ok := strings.Cut(parameter, "=")
				if !ok || !strings.EqualFold(strings.TrimSpace(key), "for") {
					continue
				}
				addr, err := parseForwardedAddr(raw)
				if err != nil {
					out = append(out, netip.Addr{})
				} else {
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
			if err != nil {
				out = append(out, netip.Addr{})
				continue
			}
			out = append(out, addr)
		}
	}
	return out
}

// splitQuoted splits s on sep outside double-quoted strings, respecting
// backslash escapes inside quotes (RFC 7230 §3.2.6 quoted-pair).
func splitQuoted(s string, sep byte) []string {
	var parts []string
	start := 0
	inQuotes := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuotes {
			switch c {
			case '\\':
				escaped = true
			case '"':
				inQuotes = false
			}
			continue
		}
		switch c {
		case '"':
			inQuotes = true
		case sep:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func parseForwardedAddr(raw string) (netip.Addr, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		unquoted, err := strconv.Unquote(raw)
		if err != nil {
			return netip.Addr{}, err
		}
		raw = unquoted
	}
	var (
		addr netip.Addr
		err  error
	)
	if strings.HasPrefix(raw, "[") {
		if strings.HasSuffix(raw, "]") {
			addr, err = netip.ParseAddr(raw[1 : len(raw)-1])
		} else {
			var addrPort netip.AddrPort
			addrPort, err = netip.ParseAddrPort(raw)
			addr = addrPort.Addr()
		}
		if err != nil {
			return netip.Addr{}, err
		}
		if !addr.Is6() {
			return netip.Addr{}, errors.New("invalid bracketed IPv6 address")
		}
	} else {
		addr, err = netip.ParseAddr(raw)
		if err != nil {
			var addrPort netip.AddrPort
			addrPort, err = netip.ParseAddrPort(raw)
			if err != nil {
				return netip.Addr{}, err
			}
			addr = addrPort.Addr()
		}
	}
	if addr.Zone() != "" {
		return netip.Addr{}, errors.New("IPv6 zone ID not allowed")
	}
	return addr.Unmap(), nil
}
