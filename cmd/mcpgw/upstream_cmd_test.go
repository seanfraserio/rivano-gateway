package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestUpstreamList_Prints(t *testing.T) {
	cfg := writeMinimalConfig(t)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"upstream", "list", "--config=" + cfg})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	for _, want := range []string{"fs", "http://localhost:8001", "yes"} {
		if !strings.Contains(out, want) {
			t.Errorf("upstream list missing %q\nfull:\n%s", want, out)
		}
	}
}

func TestUpstreamList_JSON(t *testing.T) {
	cfg := writeMinimalConfig(t)
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"upstream", "list", "--config=" + cfg, "--json"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	var got struct {
		Upstreams []struct {
			Name    string `json:"name"`
			URL     string `json:"url"`
			Default bool   `json:"default"`
		} `json:"upstreams"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode upstream list JSON: %v\n%s", err, out)
	}
	if len(got.Upstreams) != 1 {
		t.Fatalf("expected 1 upstream, got %d: %#v", len(got.Upstreams), got.Upstreams)
	}
	if got.Upstreams[0].Name != "fs" || got.Upstreams[0].URL != "http://localhost:8001" || !got.Upstreams[0].Default {
		t.Fatalf("unexpected upstream JSON: %#v", got.Upstreams[0])
	}
}

// fakeMCPServer fakes a minimal tools/list response so pingToolsList can be
// exercised without booting a real MCP server. The handler is intentionally
// lax about request shape — pingToolsList is the unit under test, not the
// upstream contract.
func fakeMCPServer(tools []string) *httptest.Server {
	type tool struct {
		Name string `json:"name"`
	}
	resp := map[string]any{
		"jsonrpc": "2.0",
		"id":      "ping",
		"result": map[string]any{
			"tools": func() []tool {
				out := make([]tool, len(tools))
				for i, t := range tools {
					out[i] = tool{Name: t}
				}
				return out
			}(),
		},
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func TestPingToolsList_OK(t *testing.T) {
	srv := fakeMCPServer([]string{"read", "write", "delete"})
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tools, latency, err := pingToolsList(ctx, srv.URL)
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	if len(tools) != 3 {
		t.Fatalf("expected 3 tools, got %d: %v", len(tools), tools)
	}
	if latency <= 0 {
		t.Fatalf("expected positive latency, got %s", latency)
	}
}

func TestPingToolsList_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := pingToolsList(ctx, srv.URL); err == nil {
		t.Fatalf("expected error on 500")
	}
}
