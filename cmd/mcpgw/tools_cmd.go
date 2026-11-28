package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/toolindex"
)

// toolsGroup exposes the tool-index offline:
//
//   - list:   show every synthesized tool (from every upstream).
//   - search: exercise the mcp_search ranker against a query string.
//
// Both work without standing up the proxy. They issue one synchronous
// tools/list to each upstream, build the index, and answer locally. Useful
// for confirming that the tool-search feature would behave as expected with
// the current upstream lineup.
func toolsGroup() *command {
	g := &command{
		name:  "tools",
		short: "offline tool-index inspection",
	}
	g.addSub(&command{
		name:  "list",
		short: "list every tool exposed by configured upstreams",
		run:   runToolsList,
	})
	g.addSub(&command{
		name:  "search",
		short: "run the mcp_search ranker offline against a query",
		run:   runToolsSearch,
	})
	return g
}

func runToolsList(args []string) int {
	fs := silentFlagSet("tools list")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	timeout := fs.Duration("timeout", 10*time.Second, "total refresh timeout")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return reportErr("tools list", errUsage("%s", err))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return reportErr("tools list", err)
	}
	idx, errs, err := refreshIndexOnce(cfg, *timeout)
	if err != nil {
		return reportErr("tools list", err)
	}

	tools := idx.Search("", 0)
	if *asJSON {
		emitJSON(map[string]any{
			"tools":           tools,
			"upstream_errors": errs,
		})
		return exitOK
	}
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "warning: %s\n", e)
		}
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tUPSTREAM\tDESCRIPTION")
	for _, t := range tools {
		desc := t.Description
		if len(desc) > 60 {
			desc = desc[:57] + "..."
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", t.Name, t.Upstream, desc)
	}
	if err := tw.Flush(); err != nil {
		return reportErr("tools list", err)
	}
	return exitOK
}

func runToolsSearch(args []string) int {
	fs := silentFlagSet("tools search")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	timeout := fs.Duration("timeout", 10*time.Second, "total refresh timeout")
	limit := fs.Int("limit", 10, "max results")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return reportErr("tools search", errUsage("%s", err))
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return reportErr("tools search", errUsage("usage: mcpgw tools search [flags] <query>"))
	}
	query := joinArgs(rest)
	cfg, err := config.Load(*path)
	if err != nil {
		return reportErr("tools search", err)
	}
	idx, errs, err := refreshIndexOnce(cfg, *timeout)
	if err != nil {
		return reportErr("tools search", err)
	}
	results := idx.Search(query, *limit)
	if *asJSON {
		emitJSON(map[string]any{
			"query":           query,
			"results":         results,
			"upstream_errors": errs,
		})
		return exitOK
	}
	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(os.Stderr, "warning: %s\n", e)
		}
	}
	if len(results) == 0 {
		fmt.Printf("no matches for %q\n", query)
		return exitOK
	}
	for i, t := range results {
		fmt.Printf("%d. %s (%s)\n", i+1, t.Name, t.Upstream)
		if t.Description != "" {
			fmt.Printf("   %s\n", t.Description)
		}
	}
	return exitOK
}

// refreshIndexOnce calls toolindex.Refresher.RefreshOnce against every
// configured upstream and returns the populated index plus any per-upstream
// errors (best-effort, partial-failure tolerant — same as the proxy).
func refreshIndexOnce(cfg *config.Config, timeout time.Duration) (*toolindex.Index, []string, error) {
	upspec := make([]toolindex.UpstreamSpec, 0, len(cfg.Upstreams))
	for _, u := range cfg.Upstreams {
		upspec = append(upspec, toolindex.UpstreamSpec{Name: u.Name, URL: u.URL})
	}
	idx := toolindex.New()
	r := toolindex.NewRefresher(idx, upspec, time.Hour)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := r.RefreshOnce(ctx); err != nil {
		return idx, nil, err
	}
	stats := r.Stats()
	return idx, stats.LastErrors, nil
}

func joinArgs(args []string) string {
	out := args[0]
	for _, a := range args[1:] {
		out += " " + a
	}
	return out
}

// tools rendered with JSON output (default) should not contain internal-only
// fields. Tool's Upstream field is `json:"-"` already, so this is just a
// reminder via assertion.
var _ = json.Marshal
