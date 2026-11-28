// Package netsec provides the shared network-security primitives for outbound
// connections made by the gateway: SSRF dial guards and the client TLS builder
// (see tls.go) used by every operator-configured egress.
//
// The gateway dereferences attacker-influenced URLs (notably the OAuth
// client_id metadata document, whose URL comes from a JWT claim). Without a
// guard, a client could point the gateway at internal services or the cloud
// metadata endpoint. DenyPrivateControl is a net.Dialer.Control hook that
// rejects connections to non-public addresses; because Control runs after DNS
// resolution on the concrete dial target, it also defends against DNS
// rebinding (a hostname that resolves public at validation time but private at
// connect time).
//
// # Scope: request-derived destinations only
//
// DenyPrivateControl is wired into exactly one egress — the CIMD fetcher
// (internal/oauth/cimd.go) — because that is the only one whose destination
// comes from request input. It is deliberately NOT wired into the operator-
// configured egresses: MCP upstreams, audit sinks, and guardrail webhooks.
//
// Those destinations are chosen by the operator in config, and private is the
// normal case for them — the guardrail quickstart uses a loopback URL, and an
// in-cluster webhook or broker resolves to RFC1918 space. Applying the guard
// there would reject the documented deployments while defending against nothing
// an attacker controls: editing the gateway's config already implies control of
// the gateway. Reviewers periodically flag the asymmetry as a coverage gap; it
// is the design, and this paragraph is the answer.
package netsec

import (
	"fmt"
	"net"
	"syscall"
)

// specialUseNets are the IANA special-purpose ranges that are NOT globally
// reachable but that net.IP's classifiers still call global unicast (240/4 and
// the documentation blocks, for example). Blocking them explicitly is what
// turns IsDisallowed from "known-bad denylist" into "global unicast, minus
// every reservation we know of" — a future reservation is still denied by the
// IsGlobalUnicast requirement only if the registry stops calling it unicast,
// so this list is dated, not omniscient; extend it when IANA adds ranges.
//
// IPv4-mapped IPv6 (::ffff:0:0/96) is handled by the To4() branch, so it needs
// no entry here.
var specialUseNets = mustParseCIDRs(
	// IPv4 special-purpose (IANA registry).
	"0.0.0.0/8",       // "this network"
	"10.0.0.0/8",      // RFC1918
	"100.64.0.0/10",   // CGNAT (RFC6598)
	"127.0.0.0/8",     // loopback
	"169.254.0.0/16",  // link-local, incl. cloud metadata
	"172.16.0.0/12",   // RFC1918
	"192.0.0.0/24",    // IETF assignments, incl. NAT64 discovery 192.0.0.170/171
	"192.0.2.0/24",    // TEST-NET-1
	"192.88.99.0/24",  // 6to4 relay anycast (deprecated)
	"192.168.0.0/16",  // RFC1918
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved, incl. 255.255.255.255
	// IPv6 special-purpose.
	"::/96",           // deprecated IPv4-compatible (e.g. ::127.0.0.1)
	"::ffff:0:0:0/96", // SIIT IPv4-translated
	"64:ff9b::/96",    // NAT64 translation prefix (not globally routed)
	"64:ff9b:1::/48",  // local-use NAT64
	"100::/64",        // discard-only
	"2001::/23",       // IETF protocol assignments: Teredo 2001::/32, benchmarking 2001:2::/48, ORCHID
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4
	"3fff::/20",       // documentation (RFC9637)
	"5f00::/16",       // SRv6 SIDs (RFC9602)
	"fc00::/7",        // unique local
	"fe80::/10",       // link-local
	"fec0::/10",       // deprecated site-local
	"ff00::/8",        // multicast
)

func mustParseCIDRs(cidrs ...string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(fmt.Sprintf("netsec: bad special-use CIDR %q: %v", c, err))
		}
		nets = append(nets, n)
	}
	return nets
}

// IsDisallowed reports whether ip must not be the target of an outbound
// connection from the gateway. The rule is an allowlist: the address must be
// global unicast AND outside every IANA special-purpose range (loopback,
// RFC1918/ULA, link-local incl. the cloud metadata address, unspecified,
// multicast, CGNAT, benchmarking, documentation, 6to4/Teredo/NAT64 transition
// prefixes, and the reserved 240/4 block). A nil ip is disallowed so an
// unresolvable host fails closed.
func IsDisallowed(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if !ip.IsGlobalUnicast() {
		// Covers loopback, unspecified, link-local, multicast, and IPv6
		// multicast in one standard-library classifier.
		return true
	}
	// Normalize IPv4 and IPv4-mapped IPv6 to the 4-byte form so both hit the
	// same range list.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range specialUseNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// DenyPrivateControl is a net.Dialer.Control hook. address is the post-DNS
// "ip:port" the dialer is about to connect to; it refuses the dial when the
// resolved IP is disallowed. Wire it via:
//
//	&net.Dialer{Control: netsec.DenyPrivateControl}
func DenyPrivateControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("netsec: cannot parse dial address %q: %w", address, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("netsec: unresolved dial host %q", host)
	}
	if IsDisallowed(ip) {
		return fmt.Errorf("netsec: blocked outbound dial to non-public address %s", ip)
	}
	return nil
}
