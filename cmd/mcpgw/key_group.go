package main

import (
	"fmt"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"gopkg.in/yaml.v3"
)

// keyGroup is the `mcpgw key ...` namespace.
//
//   - generate: mint a new API key (existing behavior from key.go).
//   - list:     show configured keys (no secrets — hashes are never printed).
//   - revoke:   emit a YAML stanza with the given key removed. We don't mutate
//     the config file in place; that's the operator's job to apply. This
//     keeps the CLI safe to run on a production config without surprise edits.
func keyGroup() *command {
	g := &command{
		name:  "key",
		short: "manage API keys",
	}
	g.addSub(&command{
		name:  "generate",
		short: "mint a new API key and emit a YAML stanza for it",
		run: func(args []string) int {
			if err := runKeyGenerate(args, os.Stdout, time.Now()); err != nil {
				return reportErr("key generate", err)
			}
			return exitOK
		},
	})
	g.addSub(&command{
		name:  "list",
		short: "list configured key ids, scopes, created_at, expires_at",
		run:   runKeyList,
	})
	g.addSub(&command{
		name:  "revoke",
		short: "emit a YAML stanza with one key removed (does not mutate the file)",
		run:   runKeyRevoke,
	})
	g.addSub(&command{
		name:  "rotate",
		short: "mint a new key, mark the old one expiring; emit the combined YAML stanza",
		run:   runKeyRotate,
	})
	return g
}

func runKeyList(args []string) int {
	fs := silentFlagSet("key list")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	if err := fs.Parse(args); err != nil {
		return reportErr("key list", errUsage("%s", err))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return reportErr("key list", err)
	}
	if !cfg.Auth.Enabled {
		fmt.Println("auth disabled — no keys are evaluated")
		return exitOK
	}
	if len(cfg.Auth.Keys) == 0 {
		fmt.Println("auth enabled but no keys configured")
		return exitOK
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSCOPES\tCREATED\tEXPIRES\tSTATUS")
	now := time.Now()
	for _, k := range cfg.Auth.Keys {
		scopes := "*"
		if len(k.Scopes) > 0 {
			scopes = stringsJoin(k.Scopes, ",")
		}
		created := "-"
		if !k.CreatedAt.IsZero() {
			created = k.CreatedAt.Format(time.RFC3339)
		}
		expires := "never"
		status := "active"
		if !k.ExpiresAt.IsZero() {
			expires = k.ExpiresAt.Format(time.RFC3339)
			if now.After(k.ExpiresAt) {
				status = "EXPIRED"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", k.ID, scopes, created, expires, status)
	}
	if err := tw.Flush(); err != nil {
		return reportErr("key list", err)
	}
	return exitOK
}

func runKeyRevoke(args []string) int {
	fs := silentFlagSet("key revoke")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	id := fs.String("id", "", "key id to remove (required)")
	if err := fs.Parse(args); err != nil {
		return reportErr("key revoke", errUsage("%s", err))
	}
	if *id == "" {
		return reportErr("key revoke", errUsage("--id is required"))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return reportErr("key revoke", err)
	}
	kept := make([]config.AuthKey, 0, len(cfg.Auth.Keys))
	found := false
	for _, k := range cfg.Auth.Keys {
		if k.ID == *id {
			found = true
			continue
		}
		kept = append(kept, k)
	}
	if !found {
		return reportErr("key revoke", fmt.Errorf("no key with id %q in %s", *id, *path))
	}
	cfg.Auth.Keys = kept
	// Emit just the auth.keys block so operators can paste it back into the
	// config without re-rendering the entire file (which would reformat
	// comments and field order). Mirrors what `mcpgw key generate` does.
	fmt.Fprintf(os.Stdout, "# Removed key id=%s from %s. Replace your auth.keys block with:\n\n", *id, *path)
	wrap := struct {
		Keys []config.AuthKey `yaml:"keys"`
	}{Keys: kept}
	enc := yaml.NewEncoder(os.Stdout)
	enc.SetIndent(2)
	defer enc.Close() //nolint:errcheck
	if err := enc.Encode(wrap); err != nil {
		return reportErr("key revoke", err)
	}
	return exitOK
}

// runKeyRotate is the canonical rotation flow: mint a fresh key with the
// requested label, set the old key's expires_at to now+grace so clients have
// a window to switch over, and emit the combined auth.keys stanza. As with
// `revoke`, the config file is NOT mutated — the operator applies the diff.
//
// The new raw key is printed once. The old key keeps its hash (so existing
// clients still authenticate during the grace window) and gets an
// expires_at; once that's passed, run `mcpgw key revoke --id=<old>` to drop
// it entirely.
func runKeyRotate(args []string) int {
	fs := silentFlagSet("key rotate")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	id := fs.String("id", "", "id of the key to rotate (required)")
	newID := fs.String("new-id", "", "id for the new key (defaults to <old>-next)")
	grace := fs.Duration("grace", 24*time.Hour, "how long the old key remains valid after rotation")
	newExpires := fs.Duration("new-expires", 90*24*time.Hour, "lifetime of the new key; 0 = no expiry")
	if err := fs.Parse(args); err != nil {
		return reportErr("key rotate", errUsage("%s", err))
	}
	if *id == "" {
		return reportErr("key rotate", errUsage("--id is required"))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return reportErr("key rotate", err)
	}
	idx := -1
	for i, k := range cfg.Auth.Keys {
		if k.ID == *id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return reportErr("key rotate", fmt.Errorf("no key with id %q in %s", *id, *path))
	}
	if *newID == "" {
		*newID = *id + "-next"
	}
	for _, k := range cfg.Auth.Keys {
		if k.ID == *newID {
			return reportErr("key rotate", fmt.Errorf("--new-id %q already exists; pick another", *newID))
		}
	}

	raw, err := generateAPIKey()
	if err != nil {
		return reportErr("key rotate", err)
	}
	hash, err := auth.HashKey(raw)
	if err != nil {
		return reportErr("key rotate", err)
	}

	now := time.Now().UTC()
	cfg.Auth.Keys[idx].ExpiresAt = now.Add(*grace)
	newKey := config.AuthKey{
		ID:        *newID,
		Hash:      hash,
		Scopes:    cfg.Auth.Keys[idx].Scopes, // inherit scopes — common case
		CreatedAt: now,
	}
	if *newExpires > 0 {
		newKey.ExpiresAt = now.Add(*newExpires)
	}

	fmt.Fprintln(os.Stdout, "Rotation summary:")
	fmt.Fprintf(os.Stdout, "  old key %q now expires at %s (grace = %s)\n", *id, cfg.Auth.Keys[idx].ExpiresAt.Format(time.RFC3339), *grace)
	fmt.Fprintf(os.Stdout, "  new key %q created\n", *newID)
	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, "  NEW KEY (share once, do not commit):")
	fmt.Fprintf(os.Stdout, "  %s\n", raw)
	fmt.Fprintln(os.Stdout)
	fmt.Fprintf(os.Stdout, "# Replace your auth.keys block in %s with:\n\n", *path)

	merged := append([]config.AuthKey(nil), cfg.Auth.Keys...)
	// Insert the new key right after the rotated one so reviewers see the
	// pair together in diff output.
	merged = append(merged[:idx+1], append([]config.AuthKey{newKey}, merged[idx+1:]...)...)
	wrap := struct {
		Keys []config.AuthKey `yaml:"keys"`
	}{Keys: merged}
	enc := yaml.NewEncoder(os.Stdout)
	enc.SetIndent(2)
	defer enc.Close() //nolint:errcheck
	if err := enc.Encode(wrap); err != nil {
		return reportErr("key rotate", err)
	}
	fmt.Fprintln(os.Stdout)
	fmt.Fprintf(os.Stdout, "# Once clients have switched, run: mcpgw key revoke --id=%s --config=%s\n", *id, *path)
	return exitOK
}

// stringsJoin avoids a strings import here (the tabwriter format already
// formats fields). Inlining a tiny join keeps the import surface smaller.
func stringsJoin(parts []string, sep string) string {
	if len(parts) == 0 {
		return ""
	}
	// Sorted output makes diffs stable when the same key shows up twice.
	cp := append([]string(nil), parts...)
	sort.Strings(cp)
	out := cp[0]
	for _, p := range cp[1:] {
		out += sep + p
	}
	return out
}
