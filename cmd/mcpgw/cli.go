package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
)

// Exit codes are a stable contract — scripts depend on them.
// Match sysexits.h so ops tooling can treat us like a UNIX daemon. runServer
// already uses 70/73/78 for the same classes; mirror them in CLI commands so
// behavior is uniform across the surface.
const (
	exitOK         = 0
	exitGeneric    = 1
	exitUsage      = 64 // EX_USAGE
	exitInternal   = 70 // EX_SOFTWARE
	exitCantCreate = 73 // EX_CANTCREAT
	exitIOErr      = 74 // EX_IOERR
	exitConfig     = 78 // EX_CONFIG
)

// command describes one CLI command or command group.
//
// Leaf commands set run; groups set sub. The root command sets both: known
// sub-names dispatch to sub-commands, anything else falls through to run
// (this is what keeps `mcpgw --config=...` invoking the server).
type command struct {
	name   string
	short  string                  // one-line summary
	long   string                  // optional extended help
	run    func(args []string) int // leaf entrypoint
	sub    map[string]*command
	order  []string // sub names in canonical listing order
	parent *command
}

// addSub registers a child command. Names must be unique within a group.
func (c *command) addSub(child *command) {
	if c.sub == nil {
		c.sub = map[string]*command{}
	}
	if _, exists := c.sub[child.name]; exists {
		panic(fmt.Sprintf("cli: duplicate subcommand %q under %q", child.name, c.name))
	}
	child.parent = c
	c.sub[child.name] = child
	c.order = append(c.order, child.name)
}

// dispatch walks the command tree until a leaf runs. args is everything
// after the current command's name. Returns the exit code.
//
// Help is handled here so every node honors -h/--help uniformly:
// "mcpgw help", "mcpgw key --help", "mcpgw doctor -h" all work.
func (c *command) dispatch(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "help", "-h", "--help":
			c.printUsage(os.Stdout)
			return exitOK
		}
		if c.sub != nil {
			if next, ok := c.sub[args[0]]; ok {
				return next.dispatch(args[1:])
			}
		}
	}
	if c.run != nil {
		return c.run(args)
	}
	c.printUsage(os.Stderr)
	return exitUsage
}

// printUsage emits a usage block in a grep-friendly format.
func (c *command) printUsage(w io.Writer) {
	fmt.Fprintf(w, "%s — %s\n\n", c.fullName(), c.short)
	if c.long != "" {
		fmt.Fprintln(w, c.long)
		fmt.Fprintln(w)
	}
	if len(c.sub) > 0 {
		fmt.Fprintf(w, "usage: %s <subcommand> [flags]\n\n", c.fullName())
		fmt.Fprintln(w, "subcommands:")
		names := append([]string(nil), c.order...)
		sort.Strings(names)
		width := 0
		for _, n := range names {
			if len(n) > width {
				width = len(n)
			}
		}
		for _, n := range names {
			child := c.sub[n]
			fmt.Fprintf(w, "  %-*s  %s\n", width, n, child.short)
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "run `%s <subcommand> --help` for command-specific flags\n", c.fullName())
		return
	}
	if c.run != nil {
		fmt.Fprintf(w, "usage: %s [flags]\n", c.fullName())
		if flags := collectFlags(c); len(flags) > 0 {
			fmt.Fprintln(w, "\nflags:")
			for _, f := range flags {
				fmt.Fprintf(w, "  %s\n", f)
			}
			return
		}
		fmt.Fprintln(w, "run with --help for command-specific flags")
	}
}

// fullName returns the space-joined path from the root command to this one.
func (c *command) fullName() string {
	if c.parent == nil {
		return c.name
	}
	return c.parent.fullName() + " " + c.name
}

// silentFlagSet returns a FlagSet that does not auto-print usage on parse
// error. Each leaf formats its own error so we get consistent
// "mcpgw <cmd>: ..." prefixes.
func silentFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// reportErr writes a "mcpgw <cmd>: <err>" line and returns the appropriate
// exit code. Used by every leaf command to keep error formatting uniform.
func reportErr(cmd string, err error) int {
	fmt.Fprintf(os.Stderr, "mcpgw %s: %s\n", cmd, err.Error())
	if _, ok := err.(*usageError); ok {
		return exitUsage
	}
	return exitGeneric
}

// usageError signals an invalid flag combination so reportErr maps it to
// exitUsage instead of exitGeneric.
type usageError struct{ msg string }

func (e *usageError) Error() string { return e.msg }

func errUsage(format string, args ...any) error {
	return &usageError{msg: fmt.Sprintf(format, args...)}
}
