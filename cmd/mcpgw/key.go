package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/auth"
)

func runKeyGenerate(args []string, out io.Writer, now time.Time) error {
	fs := flag.NewFlagSet("key generate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	label := fs.String("label", "key-1", "human-readable key id")
	expires := fs.Duration("expires", 90*24*time.Hour, "key lifetime; 0 = never")
	if err := fs.Parse(args); err != nil {
		return err
	}
	raw, err := generateAPIKey()
	if err != nil {
		return err
	}
	hash, err := auth.HashKey(raw)
	if err != nil {
		return err
	}
	created := now.UTC()
	fmt.Fprintln(out, "Generated API key. Share with the client; do not commit.")
	fmt.Fprintf(out, "\n  KEY: %s\n\n", raw)
	fmt.Fprintln(out, "Add this entry to mcpgw.yaml under auth.keys:")
	fmt.Fprintln(out)
	fmt.Fprintf(out, "  - id: %q\n", *label)
	fmt.Fprintf(out, "    hash: %q\n", hash)
	fmt.Fprintln(out, `    scopes: ["*"]`)
	fmt.Fprintf(out, "    created_at: %q\n", created.Format(time.RFC3339))
	if *expires > 0 {
		fmt.Fprintf(out, "    expires_at: %q\n", created.Add(*expires).Format(time.RFC3339))
	}
	return nil
}

func generateAPIKey() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "mcpgw_live_" + hex.EncodeToString(b), nil
}
