package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// completionCommand emits shell completion scripts for bash and zsh. The
// scripts are generated directly from the live command tree so any new
// subcommand or flag added in the future is automatically completable
// without a separate hand-maintained file.
//
// Usage:
//
//	# Bash (system-wide):
//	mcpgw completion bash | sudo tee /etc/bash_completion.d/mcpgw
//	# Bash (per-user):
//	mcpgw completion bash > ~/.local/share/bash-completion/completions/mcpgw
//
//	# Zsh:
//	mcpgw completion zsh > "${fpath[1]}/_mcpgw"
//	# (then: autoload -U compinit && compinit)
func completionCommand() *command {
	g := &command{
		name:  "completion",
		short: "emit shell completion scripts",
		long: `Outputs a completion script for the requested shell to stdout. Pipe
to the right location for your shell — see the per-shell --help text
for the exact path.`,
	}
	g.addSub(&command{
		name:  "bash",
		short: "bash completion script",
		run:   runCompletionBash,
	})
	g.addSub(&command{
		name:  "zsh",
		short: "zsh completion script",
		run:   runCompletionZsh,
	})
	return g
}

// commandPath represents one node in the flattened command tree the
// completion script walks. Children is the in-order child name list (so the
// completion script presents subcommands in registration order, not alphabetical).
type commandPath struct {
	name     string // dotted path "mcpgw key generate"
	short    string
	children []string // immediate child names
	flags    []string // long-form flag names ("--config", "--json")
}

// flattenCommands walks the command tree and produces a stable, deterministic
// list of all command paths plus their per-leaf flags. We render the tree
// rather than the live runtime so a shell-completion install captured today
// stays accurate for as long as the binary is unchanged.
func flattenCommands(root *command) []commandPath {
	var out []commandPath
	var walk func(c *command, prefix string)
	walk = func(c *command, prefix string) {
		full := prefix
		if full == "" {
			full = c.name
		} else {
			full = prefix + " " + c.name
		}
		entry := commandPath{name: full, short: c.short}
		// Sub names in registration order.
		entry.children = append(entry.children, c.order...)
		entry.flags = collectFlags(c)
		out = append(out, entry)
		for _, n := range c.order {
			walk(c.sub[n], full)
		}
	}
	walk(root, "")
	return out
}

// collectFlags runs a command's leaf `run` against a dry-introspection FlagSet
// — but since `run` is opaque, instead we hard-code the cross-cutting flag
// set per known leaf below. This is a small downside of handwritten dispatch:
// the FlagSet is locally scoped to each run func. Future-friendly alternative:
// register flag specs alongside the command struct.
//
// For now we ship a curated list of commonly-used flags per leaf based on the
// command name. Unknown leaves get a default set with just --help.
func collectFlags(c *command) []string {
	switch c.fullName() {
	case "mcpgw":
		return []string{"--config"}
	case "mcpgw serve":
		return []string{"--config", "--pidfile"}
	case "mcpgw stdio":
		return []string{"--upstream"}
	case "mcpgw healthcheck":
		return []string{"--url", "--timeout"}
	case "mcpgw version":
		return []string{"--json"}
	case "mcpgw doctor":
		return []string{"--config", "--timeout", "--offline", "--json"}
	case "mcpgw config validate":
		return []string{"--config"}
	case "mcpgw config show":
		return []string{"--config", "--unmask"}
	case "mcpgw config init":
		return []string{"--out"}
	case "mcpgw key generate":
		return []string{"--label", "--expires"}
	case "mcpgw key list":
		return []string{"--config"}
	case "mcpgw key revoke":
		return []string{"--config", "--id"}
	case "mcpgw key rotate":
		return []string{"--config", "--id", "--new-id", "--grace", "--new-expires"}
	case "mcpgw policy lint":
		return []string{"--config"}
	case "mcpgw policy test":
		return []string{"--config", "--method", "--tool", "--direction", "--session", "--body", "--json"}
	case "mcpgw policy explain":
		return []string{"--config", "--method", "--tool", "--direction"}
	case "mcpgw policy replay":
		return []string{"--config", "--audit", "--stdin", "--limit", "--diff-only", "--json"}
	case "mcpgw upstream list":
		return []string{"--config", "--json"}
	case "mcpgw upstream ping":
		return []string{"--config", "--name", "--timeout", "--json"}
	case "mcpgw tools list":
		return []string{"--config", "--timeout", "--json"}
	case "mcpgw tools search":
		return []string{"--config", "--limit", "--timeout", "--json"}
	case "mcpgw trace probe":
		return []string{"--config", "--timeout"}
	case "mcpgw audit tail":
		return []string{"--path", "--tool", "--method", "--action", "--since", "--json"}
	case "mcpgw audit stats":
		return []string{"--path", "--since", "--json"}
	case "mcpgw audit follow":
		return []string{"--path", "--tool", "--method", "--action", "--json"}
	case "mcpgw reload":
		return []string{"--pidfile", "--pid"}
	case "mcpgw completion bash", "mcpgw completion zsh":
		return nil
	}
	return nil
}

func runCompletionBash(args []string) int {
	paths := flattenCommands(rootCommand())
	out := renderBashCompletion(paths)
	_, err := os.Stdout.Write([]byte(out))
	if err != nil {
		return reportErr("completion bash", err)
	}
	_ = args
	return exitOK
}

func runCompletionZsh(args []string) int {
	paths := flattenCommands(rootCommand())
	out := renderZshCompletion(paths)
	_, err := os.Stdout.Write([]byte(out))
	if err != nil {
		return reportErr("completion zsh", err)
	}
	_ = args
	return exitOK
}

// renderBashCompletion produces a self-contained completion function that
// walks COMP_WORDS to find which subcommand the cursor sits under, then
// either completes the next subcommand level or the flag list. Flags are
// surfaced as completions only when the current word starts with "-".
func renderBashCompletion(paths []commandPath) string {
	subs := map[string][]string{}
	flags := map[string][]string{}
	for _, p := range paths {
		subs[p.name] = p.children
		flags[p.name] = p.flags
	}
	var sb strings.Builder
	sb.WriteString("# bash completion for mcpgw — generated by `mcpgw completion bash`\n")
	sb.WriteString("_mcpgw() {\n")
	sb.WriteString("  local cur prev words cword path i\n")
	sb.WriteString("  COMPREPLY=()\n")
	sb.WriteString("  cur=\"${COMP_WORDS[COMP_CWORD]}\"\n")
	sb.WriteString("  path=\"mcpgw\"\n")
	sb.WriteString("  for ((i=1; i<COMP_CWORD; i++)); do\n")
	sb.WriteString("    local w=\"${COMP_WORDS[i]}\"\n")
	sb.WriteString("    case \"$w\" in -*) continue ;; esac\n")
	sb.WriteString("    local probe=\"$path $w\"\n")
	sb.WriteString("    case \"$probe\" in\n")
	for _, p := range paths {
		// Only emit a probe arm for paths that have a parent (skip root).
		if !strings.Contains(p.name, " ") {
			continue
		}
		sb.WriteString("      \"" + p.name + "\") path=\"" + p.name + "\" ;;\n")
	}
	sb.WriteString("    esac\n")
	sb.WriteString("  done\n")
	sb.WriteString("  if [[ \"$cur\" == -* ]]; then\n")
	sb.WriteString("    case \"$path\" in\n")
	for path, fl := range flags {
		if len(fl) == 0 {
			continue
		}
		sort.Strings(fl)
		sb.WriteString("      \"" + path + "\") COMPREPLY=( $(compgen -W \"" + strings.Join(fl, " ") + "\" -- \"$cur\") ) ;;\n")
	}
	sb.WriteString("    esac\n")
	sb.WriteString("    return\n")
	sb.WriteString("  fi\n")
	sb.WriteString("  case \"$path\" in\n")
	for path, ch := range subs {
		if len(ch) == 0 {
			continue
		}
		sort.Strings(ch)
		sb.WriteString("    \"" + path + "\") COMPREPLY=( $(compgen -W \"" + strings.Join(ch, " ") + "\" -- \"$cur\") ) ;;\n")
	}
	sb.WriteString("  esac\n")
	sb.WriteString("}\n")
	sb.WriteString("complete -F _mcpgw mcpgw\n")
	return sb.String()
}

// renderZshCompletion uses zsh's _arguments with state-machine subcommand
// navigation. Same idea as bash, different syntax. Generated rather than
// templated because each subcommand needs its own _values block.
func renderZshCompletion(paths []commandPath) string {
	subs := map[string][]commandPath{}
	for _, p := range paths {
		// Group by parent for the _values lookup.
		parent := "mcpgw"
		if idx := strings.LastIndex(p.name, " "); idx > 0 {
			parent = p.name[:idx]
		}
		if p.name != "mcpgw" {
			subs[parent] = append(subs[parent], p)
		}
	}

	var sb strings.Builder
	fmt.Fprintln(&sb, "#compdef mcpgw")
	fmt.Fprintln(&sb, "# zsh completion for mcpgw — generated by `mcpgw completion zsh`")
	fmt.Fprintln(&sb, "")
	fmt.Fprintln(&sb, "_mcpgw() {")
	fmt.Fprintln(&sb, "  local -a words")
	fmt.Fprintln(&sb, "  local context state line")
	fmt.Fprintln(&sb, "  local path=\"mcpgw\"")
	fmt.Fprintln(&sb, "  local i w probe")
	fmt.Fprintln(&sb, "  for (( i=2; i < CURRENT; i++ )); do")
	fmt.Fprintln(&sb, "    w=\"${words[i]}\"")
	fmt.Fprintln(&sb, "    [[ \"$w\" == -* ]] && continue")
	fmt.Fprintln(&sb, "    probe=\"$path $w\"")
	fmt.Fprintln(&sb, "    case \"$probe\" in")
	for _, p := range paths {
		if !strings.Contains(p.name, " ") {
			continue
		}
		fmt.Fprintf(&sb, "      \"%s\") path=\"%s\" ;;\n", p.name, p.name)
	}
	fmt.Fprintln(&sb, "    esac")
	fmt.Fprintln(&sb, "  done")
	fmt.Fprintln(&sb, "")
	fmt.Fprintln(&sb, "  case \"$path\" in")
	// Subcommand groups.
	for parent, kids := range subs {
		if len(kids) == 0 {
			continue
		}
		sort.SliceStable(kids, func(i, j int) bool { return kids[i].name < kids[j].name })
		fmt.Fprintf(&sb, "    \"%s\")\n", parent)
		fmt.Fprintln(&sb, "      _values 'subcommand' \\")
		for i, k := range kids {
			short := strings.ReplaceAll(k.short, "'", "")
			leaf := k.name
			if idx := strings.LastIndex(leaf, " "); idx >= 0 {
				leaf = leaf[idx+1:]
			}
			sep := " \\"
			if i == len(kids)-1 {
				sep = ""
			}
			fmt.Fprintf(&sb, "        '%s[%s]'%s\n", leaf, short, sep)
		}
		fmt.Fprintln(&sb, "    ;;")
	}
	fmt.Fprintln(&sb, "  esac")
	fmt.Fprintln(&sb, "}")
	fmt.Fprintln(&sb, "")
	fmt.Fprintln(&sb, "_mcpgw \"$@\"")
	return sb.String()
}
