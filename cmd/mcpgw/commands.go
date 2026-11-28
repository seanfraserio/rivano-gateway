package main

// rootCommand returns the fully-wired CLI tree for `mcpgw`. Registration is
// centralized here so adding a new subcommand is a one-line edit alongside
// its siblings rather than a search across files.
//
// The root command both groups subcommands and falls through to runServer
// when no subcommand matches — that's how `mcpgw --config=...` continues to
// boot the server without an explicit `serve` argument.
func rootCommand() *command {
	root := &command{
		name:  "mcpgw",
		short: "self-hosted MCP gateway with policy, audit, and OTel tracing",
		long: `mcpgw sits inline between MCP clients and MCP servers. It authenticates,
applies policy, emits OpenTelemetry spans, and ships audit logs to local
disk plus optional remote sinks (GCS, S3, Kafka, SIEM webhook).

Run with no arguments (or 'serve') to start the gateway. Use the
subcommands below for diagnostics, key management, policy
debugging, and offline tool-index exploration.`,
		run: runServer,
	}

	root.addSub(serveCommand())
	root.addSub(stdioCommand())
	root.addSub(versionCommand())
	root.addSub(healthcheckCommand())

	root.addSub(doctorCommand())
	root.addSub(configGroup())
	root.addSub(keyGroup())
	root.addSub(policyGroup())
	root.addSub(upstreamGroup())
	root.addSub(toolsGroup())
	root.addSub(traceGroup())
	root.addSub(auditGroup())
	root.addSub(reloadCommand())
	root.addSub(completionCommand())

	return root
}

// serveCommand is the explicit form of the default action. Useful in shell
// scripts that want to be unambiguous and in usage strings.
func serveCommand() *command {
	return &command{
		name:  "serve",
		short: "run the gateway (default action)",
		run:   runServer,
	}
}

// stdioCommand wraps the existing stdio bridge entrypoint.
func stdioCommand() *command {
	return &command{
		name:  "stdio",
		short: "stdio MCP client bridge (Claude Desktop, Cursor)",
		run: func(args []string) int {
			runStdioBridge(args)
			return exitOK
		},
	}
}

// healthcheckCommand wraps the existing healthcheck entrypoint.
func healthcheckCommand() *command {
	return &command{
		name:  "healthcheck",
		short: "probe a running gateway's /healthz",
		run: func(args []string) int {
			if err := runHealthcheck(args); err != nil {
				return reportErr("healthcheck", err)
			}
			return exitOK
		},
	}
}
