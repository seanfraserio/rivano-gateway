package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

// upstreamGroup is `mcpgw upstream list|ping`. ping is the operational tool —
// it issues a real tools/list to confirm the upstream is reachable, MCP-
// compliant, and responsive, without standing up the full gateway.
func upstreamGroup() *command {
	g := &command{
		name:  "upstream",
		short: "inspect configured MCP upstreams",
	}
	g.addSub(&command{
		name:  "list",
		short: "print configured upstreams",
		run:   runUpstreamList,
	})
	g.addSub(&command{
		name:  "ping",
		short: "POST tools/list to one upstream; prints latency + tool count",
		run:   runUpstreamPing,
	})
	return g
}

func runUpstreamList(args []string) int {
	fs := silentFlagSet("upstream list")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	asJSON := fs.Bool("json", false, "emit JSON instead of a human-readable table")
	if err := fs.Parse(args); err != nil {
		return reportErr("upstream list", errUsage("%s", err))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return reportErr("upstream list", err)
	}
	if *asJSON {
		type upstreamEntry struct {
			Name    string `json:"name"`
			URL     string `json:"url"`
			Default bool   `json:"default"`
		}
		entries := make([]upstreamEntry, 0, len(cfg.Upstreams))
		for _, u := range cfg.Upstreams {
			entries = append(entries, upstreamEntry{
				Name:    u.Name,
				URL:     netsec.RedactURL(u.URL),
				Default: u.Name == cfg.DefaultUpstream,
			})
		}
		emitJSON(map[string]any{"upstreams": entries})
		return exitOK
	}
	if len(cfg.Upstreams) == 0 {
		fmt.Println("(no upstreams configured)")
		return exitOK
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tURL\tDEFAULT")
	for _, u := range cfg.Upstreams {
		def := ""
		if u.Name == cfg.DefaultUpstream {
			def = "yes"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", u.Name, netsec.RedactURL(u.URL), def)
	}
	if err := tw.Flush(); err != nil {
		return reportErr("upstream list", err)
	}
	return exitOK
}

func runUpstreamPing(args []string) int {
	fs := silentFlagSet("upstream ping")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	name := fs.String("name", "", "upstream name to ping (required)")
	timeout := fs.Duration("timeout", 5*time.Second, "per-request timeout")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return reportErr("upstream ping", errUsage("%s", err))
	}
	if *name == "" {
		return reportErr("upstream ping", errUsage("--name is required"))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return reportErr("upstream ping", err)
	}
	var url string
	for _, u := range cfg.Upstreams {
		if u.Name == *name {
			url = u.URL
			break
		}
	}
	if url == "" {
		return reportErr("upstream ping", fmt.Errorf("no upstream named %q (run `mcpgw upstream list`)", *name))
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	safeURL := netsec.RedactURL(url)
	tools, latency, err := pingToolsList(ctx, url)
	if err != nil {
		safeErr := netsec.SanitizeURLError(err).Error()
		if *asJSON {
			emitJSON(map[string]any{"name": *name, "url": safeURL, "ok": false, "error": safeErr})
			return exitGeneric
		}
		fmt.Fprintf(os.Stderr, "mcpgw upstream ping: %s: %s\n", safeURL, safeErr)
		return exitGeneric
	}
	if *asJSON {
		emitJSON(map[string]any{
			"name":         *name,
			"url":          safeURL,
			"ok":           true,
			"tools_count":  len(tools),
			"latency_ms":   latency.Milliseconds(),
			"sample_tools": firstN(tools, 5),
		})
		return exitOK
	}
	fmt.Printf("ok: %s (%s) — %d tools in %s\n", *name, safeURL, len(tools), latency)
	if len(tools) > 0 {
		fmt.Println("first tools:")
		for _, t := range firstN(tools, 5) {
			fmt.Println("  -", t)
		}
	}
	return exitOK
}

// pingToolsList issues an MCP tools/list request. The path resolution mirrors
// the upstream URL convention used by toolindex.Refresher — appending /mcp
// when the base URL has no path. Returns tool names + measured RTT.
func pingToolsList(ctx context.Context, baseURL string) ([]string, time.Duration, error) {
	url := upstreamMCPURL(baseURL)
	body := []byte(`{"jsonrpc":"2.0","id":"ping","method":"tools/list"}`)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, netsec.SanitizeURLError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	start := time.Now()
	hc := &http.Client{Timeout: 0, CheckRedirect: netsec.RejectRedirect} // ctx governs
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, netsec.SanitizeURLError(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	latency := time.Since(start)
	if resp.StatusCode != http.StatusOK {
		return nil, latency, fmt.Errorf("http %d", resp.StatusCode)
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, latency, err
	}
	var env struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(respBody, &env); err != nil {
		return nil, latency, fmt.Errorf("decode: %w", err)
	}
	names := make([]string, 0, len(env.Result.Tools))
	for _, t := range env.Result.Tools {
		names = append(names, t.Name)
	}
	return names, latency, nil
}

// upstreamMCPURL mirrors the path-appending rule used by the runtime
// refresher: if the configured URL has no path (or just "/"), append /mcp.
// Duplicated here rather than imported because the toolindex helper is
// unexported.
func upstreamMCPURL(base string) string {
	switch {
	case strings.HasSuffix(base, "/mcp"):
		return base
	case strings.HasSuffix(base, "/"):
		return base + "mcp"
	default:
		return base + "/mcp"
	}
}

func firstN(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func emitJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
