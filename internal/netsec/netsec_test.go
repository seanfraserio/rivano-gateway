package netsec

import (
	"net"
	"testing"
)

func TestIsDisallowed(t *testing.T) {
	blocked := []string{
		"127.0.0.1",       // IPv4 loopback
		"::1",             // IPv6 loopback
		"10.0.0.1",        // RFC1918
		"192.168.1.1",     // RFC1918
		"172.16.0.1",      // RFC1918
		"169.254.169.254", // link-local (cloud metadata)
		"fd00::1",         // IPv6 ULA
		"fe80::1",         // IPv6 link-local
		"0.0.0.0",         // unspecified
		"::",              // unspecified
		"100.64.0.1",      // CGNAT (RFC6598)
		"224.0.0.1",       // multicast
		// Special-purpose ranges that net.IP still classifies as global
		// unicast: the allowlist must deny them explicitly.
		"0.1.2.3",            // 0.0.0.0/8 "this network"
		"198.18.0.1",         // benchmarking
		"198.19.255.254",     // benchmarking
		"192.0.0.170",        // NAT64 discovery
		"192.0.2.10",         // TEST-NET-1
		"192.88.99.1",        // 6to4 relay anycast
		"198.51.100.7",       // TEST-NET-2
		"203.0.113.9",        // TEST-NET-3
		"240.0.0.1",          // reserved
		"255.255.255.255",    // limited broadcast
		"::ffff:192.168.0.1", // IPv4-mapped private
		"::ffff:198.18.0.1",  // IPv4-mapped benchmarking
		"64:ff9b::1",         // NAT64 translation prefix
		"100::1",             // discard-only
		"2001::1",            // Teredo
		"2001:2::1",          // benchmarking
		"2001:db8::1",        // documentation
		"2002::1",            // 6to4
		"3fff::1",            // documentation (RFC9637)
		"5f00::1",            // SRv6 SIDs (RFC9602)
		"::127.0.0.1",        // deprecated IPv4-compatible
		"::ffff:0:127.0.0.1", // SIIT IPv4-translated
		"fec0::1",            // deprecated site-local
		"ff02::1",            // IPv6 multicast
	}
	allowed := []string{
		"8.8.8.8",
		"1.1.1.1",
		"93.184.216.34",
		"2606:2800:220:1:248:1893:25c8:1946",
		"::ffff:8.8.8.8", // IPv4-mapped public stays allowed
	}
	for _, s := range blocked {
		if !IsDisallowed(net.ParseIP(s)) {
			t.Errorf("IsDisallowed(%s)=false, want true (must block)", s)
		}
	}
	for _, s := range allowed {
		if IsDisallowed(net.ParseIP(s)) {
			t.Errorf("IsDisallowed(%s)=true, want false (public, must allow)", s)
		}
	}
	if !IsDisallowed(nil) {
		t.Error("IsDisallowed(nil)=false, want true (unparseable host must be blocked)")
	}
}

func TestDenyPrivateControl(t *testing.T) {
	if err := DenyPrivateControl("tcp", "127.0.0.1:443", nil); err == nil {
		t.Error("DenyPrivateControl(loopback)=nil, want blocked error")
	}
	if err := DenyPrivateControl("tcp", "169.254.169.254:80", nil); err == nil {
		t.Error("DenyPrivateControl(metadata)=nil, want blocked error")
	}
	if err := DenyPrivateControl("tcp", "8.8.8.8:443", nil); err != nil {
		t.Errorf("DenyPrivateControl(public)=%v, want nil", err)
	}
}
