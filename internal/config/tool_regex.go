package config

import "regexp"

// CompileToolRegex matches the entire tool name, even when the expression has
// alternation, partial anchors, or multiline flags. Shared by policy and routes.
//
// The pattern is compiled on its own before it is wrapped. Splicing straight
// into `\A(?:` + pattern + `)\z` accepts expressions that are not valid regexes
// by themselves: `)|read|(` closes the wrapper group early, and the resulting
// expression matches every tool name.
func CompileToolRegex(pattern string) (*regexp.Regexp, error) {
	if _, err := regexp.Compile(pattern); err != nil {
		return nil, err
	}
	return regexp.Compile(`\A(?:` + pattern + `)\z`)
}
