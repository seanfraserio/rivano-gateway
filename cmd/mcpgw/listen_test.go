package main

import "testing"

func TestListenIsExposed(t *testing.T) {
	cases := map[string]bool{
		"0.0.0.0:7332":     true,  // IPv4 wildcard — all interfaces
		":7332":            true,  // empty host — all interfaces
		"[::]:7332":        true,  // IPv6 wildcard
		"192.168.1.5:7332": true,  // specific LAN interface
		"10.0.0.1:7332":    true,  // specific private interface
		"127.0.0.1:7332":   false, // IPv4 loopback
		"localhost:7332":   false, // loopback name
		"[::1]:7332":       false, // IPv6 loopback
	}
	for addr, want := range cases {
		if got := listenIsExposed(addr); got != want {
			t.Errorf("listenIsExposed(%q)=%v, want %v", addr, got, want)
		}
	}
}
