package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var digestPin = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

func TestSourceImagePins(t *testing.T) {
	assertImagesPinned(t, filepath.Join("..", "..", "Dockerfile"))
}

func assertImagesPinned(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stages := map[string]bool{}
	asRe := regexp.MustCompile(`(?i)\s+as\s+(\S+)\s*$`)
	for i, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			if strings.HasPrefix(trimmed, "# syntax=") && !digestPin.MatchString(trimmed) {
				t.Fatalf("%s:%d: Dockerfile frontend is not digest-pinned", path, i+1)
			}
			continue
		}
		if !strings.HasPrefix(strings.ToUpper(trimmed), "FROM ") {
			continue
		}
		fields := strings.Fields(trimmed[len("FROM "):])
		var image string
		for _, field := range fields {
			if !strings.HasPrefix(field, "--") {
				image = field
				break
			}
		}
		if image == "" {
			t.Fatalf("%s:%d: FROM without an image", path, i+1)
		}
		if strings.EqualFold(image, "scratch") || stages[image] {
			continue
		}
		if alias := asRe.FindStringSubmatch(trimmed); alias != nil {
			stages[alias[1]] = true
		}
		if !digestPin.MatchString(image) {
			t.Fatalf("%s:%d: base image %q is not digest-pinned", path, i+1, image)
		}
	}
}
