package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestRunKeyGenerateOutputsRawKeyAndYAML(t *testing.T) {
	var out bytes.Buffer
	now := time.Date(2026, 5, 1, 14, 23, 1, 0, time.UTC)
	if err := runKeyGenerate([]string{"--label=client-a", "--expires=24h"}, &out, now); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"Generated API key",
		"KEY: mcpgw_live_",
		`id: "client-a"`,
		`hash: "argon2id$`,
		`scopes: ["*"]`,
		`created_at: "2026-05-01T14:23:01Z"`,
		`expires_at: "2026-05-02T14:23:01Z"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("output missing %q:\n%s", want, got)
		}
	}
}

func TestRunKeyGenerateOmitExpiresWhenZero(t *testing.T) {
	var out bytes.Buffer
	now := time.Date(2026, 5, 1, 14, 23, 1, 0, time.UTC)
	if err := runKeyGenerate([]string{"--label=client-a", "--expires=0"}, &out, now); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "expires_at") {
		t.Fatalf("expires_at should be omitted for --expires=0:\n%s", out.String())
	}
}
