package main

import (
	"net/http"
	"testing"
)

func TestGatewayServerTimeouts(t *testing.T) {
	s := newGatewayServer(":0", http.NewServeMux())

	if s.ReadHeaderTimeout == 0 {
		t.Error("ReadHeaderTimeout must be set (slow-header DoS)")
	}
	if s.ReadTimeout == 0 {
		t.Error("ReadTimeout must be set (slow-body DoS)")
	}
	if s.IdleTimeout == 0 {
		t.Error("IdleTimeout must be set (connection-hold DoS)")
	}
	// WriteTimeout MUST stay zero: /mcp serves long-lived SSE streams and a
	// write deadline would truncate them mid-stream (SEC-7).
	if s.WriteTimeout != 0 {
		t.Errorf("WriteTimeout=%v, must be 0 so SSE streams are not truncated", s.WriteTimeout)
	}
}
