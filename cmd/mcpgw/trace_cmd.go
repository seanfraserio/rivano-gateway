package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/telemetry"
	"go.opentelemetry.io/otel/attribute"
)

// traceGroup is for `mcpgw trace probe` — emits a single synthetic span via
// the configured OTLP exporter so an operator can confirm end-to-end that
// their collector is wired up. Returns non-zero if the exporter setup itself
// fails. Successful span emission is async (BatchSpanProcessor), so we
// explicitly Shutdown to force a flush.
func traceGroup() *command {
	g := &command{
		name:  "trace",
		short: "telemetry helpers",
	}
	g.addSub(&command{
		name:  "probe",
		short: "emit one synthetic span via configured OTLP exporter",
		run:   runTraceProbe,
	})
	return g
}

func runTraceProbe(args []string) int {
	fs := silentFlagSet("trace probe")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	timeout := fs.Duration("timeout", 10*time.Second, "flush timeout")
	if err := fs.Parse(args); err != nil {
		return reportErr("trace probe", errUsage("%s", err))
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return reportErr("trace probe", err)
	}
	if !cfg.Telemetry.Customer.Enabled && !cfg.Telemetry.Operator.Enabled {
		return reportErr("trace probe", fmt.Errorf("no OTLP exporter is enabled in config (telemetry.customer or telemetry.operator)"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	tp, err := telemetry.SetupWithVersion(ctx, cfg.Telemetry, version)
	if err != nil {
		return reportErr("trace probe", err)
	}
	tracer := tp.Tracer("mcpgw-cli")
	_, span := tracer.Start(ctx, "mcpgw.cli.trace_probe") // Mark this span clearly so it doesn't pollute production dashboards
	// or trip alerting that watches for the regular mcp.* operations.

	span.SetAttributes(
		attribute.String("mcpgw.probe", "true"),
		attribute.String("mcpgw.version", version),
	)
	span.End()

	// Shutdown blocks on a flush of pending batches. If the OTLP collector
	// is unreachable, Shutdown will return an error AFTER its internal retry
	// budget is exhausted — that's the signal we surface to the operator.
	if err := tp.Shutdown(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "mcpgw trace probe: shutdown/flush returned: %s\n", err.Error())
		return exitGeneric
	}
	fmt.Println("ok: emitted span mcpgw.cli.trace_probe and flushed exporter(s)")
	return exitOK
}
