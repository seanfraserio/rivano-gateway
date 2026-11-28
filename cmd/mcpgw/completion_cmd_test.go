package main

import (
	"strings"
	"testing"
)

func TestCompletionBash_Contains(t *testing.T) {
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"completion", "bash"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	for _, want := range []string{
		"_mcpgw()",
		"complete -F _mcpgw mcpgw",
		"mcpgw doctor", // path arm
		"mcpgw key generate",
		"--config",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("bash completion missing %q", want)
		}
	}
}

func TestCompletionZsh_Contains(t *testing.T) {
	out := captureStdout(t, func() {
		code := rootCommand().dispatch([]string{"completion", "zsh"})
		if code != exitOK {
			t.Fatalf("expected exitOK, got %d", code)
		}
	})
	for _, want := range []string{
		"#compdef mcpgw",
		"_mcpgw()",
		"_values 'subcommand'",
		"doctor[",
		"key[",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("zsh completion missing %q", want)
		}
	}
}

func TestCollectFlags_PolicyReplay(t *testing.T) {
	// collectFlags is a hand-maintained switch that drifts from the real flag
	// sets; `policy replay` was registered as a leaf but had no flag entry (UX-1).
	flags := flagsForCommand(t, "mcpgw policy replay")
	for _, want := range []string{"--config", "--audit", "--stdin", "--limit", "--diff-only", "--json"} {
		if !containsStr(flags, want) {
			t.Errorf("policy replay completion missing %q flag (drift); got %v", want, flags)
		}
	}
}

func TestCollectFlags_UpstreamListIncludesJSON(t *testing.T) {
	flags := flagsForCommand(t, "mcpgw upstream list")
	for _, want := range []string{"--config", "--json"} {
		if !containsStr(flags, want) {
			t.Errorf("upstream list completion missing %q flag (drift); got %v", want, flags)
		}
	}
}

func flagsForCommand(t *testing.T, name string) []string {
	t.Helper()
	for _, c := range flattenCommands(rootCommand()) {
		if c.name == name {
			return c.flags
		}
	}
	t.Fatalf("%q not present in command tree", name)
	return nil
}

func containsStr(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

func TestFlattenCommands_StableOrder(t *testing.T) {
	a := flattenCommands(rootCommand())
	b := flattenCommands(rootCommand())
	if len(a) != len(b) {
		t.Fatalf("len mismatch %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].name != b[i].name {
			t.Fatalf("ordering not stable at %d: %s vs %s", i, a[i].name, b[i].name)
		}
	}
}
