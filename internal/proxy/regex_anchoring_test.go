package proxy

import (
	"testing"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

func TestRouteRegexGroupBreakoutDoesNotMatchArbitraryNames(t *testing.T) {
	matchers := compileRouteMatchers([]config.Route{{
		Match:    config.Match{ToolRegex: `)|read|(`},
		Upstream: "read-only",
	}})
	if matchers[0].matches("zzzz") {
		t.Fatal("group-closing tool regex matched an arbitrary tool name")
	}
}

func TestRouteRegexRequiresFullName(t *testing.T) {
	for _, pattern := range []string{`read|list`, `^read|list$`, `^read|list`, `read|list$`, `(?m)^read|list$`, `(?:read|list)`} {
		matchers := compileRouteMatchers([]config.Route{{Match: config.Match{ToolRegex: pattern}, Upstream: "read-only"}})
		for _, tool := range []string{"read", "list", "read_and_delete", "delete_list", "read\nother"} {
			want := tool == "read" || tool == "list"
			if got := matchers[0].matches(tool); got != want {
				t.Errorf("pattern %q tool %q: got %t want %t", pattern, tool, got, want)
			}
		}
	}
}
