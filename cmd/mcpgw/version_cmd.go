package main

import (
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
)

func versionCommand() *command {
	return &command{
		name:  "version",
		short: "print build version",
		run: func(args []string) int {
			fs := silentFlagSet("version")
			asJSON := fs.Bool("json", false, "emit machine-readable JSON with go runtime + VCS info")
			if err := fs.Parse(args); err != nil {
				return reportErr("version", errUsage("%s", err))
			}
			if *asJSON {
				return printVersionJSON()
			}
			fmt.Printf("mcpgw %s\n", version)
			return exitOK
		},
	}
}

func printVersionJSON() int {
	info := map[string]any{
		"version":    version,
		"go_version": runtime.Version(),
		"goos":       runtime.GOOS,
		"goarch":     runtime.GOARCH,
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				info["vcs_commit"] = s.Value
			case "vcs.time":
				info["vcs_time"] = s.Value
			case "vcs.modified":
				info["vcs_dirty"] = s.Value == "true"
			}
		}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(info); err != nil {
		return reportErr("version", err)
	}
	return exitOK
}
