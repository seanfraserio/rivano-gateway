package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

func Setup(ctx context.Context, cfg config.TelemetryConfig) (*sdktrace.TracerProvider, error) {
	return SetupWithVersion(ctx, cfg, "dev")
}

// SetupWithVersion configures tracing and stamps every span with the gateway
// build version. Setup remains for callers that do not have the ldflags value.
func SetupWithVersion(ctx context.Context, cfg config.TelemetryConfig, version string) (*sdktrace.TracerProvider, error) {
	var opts []sdktrace.TracerProviderOption

	addExporter := func(label string, ec config.ExporterConfig) error {
		if !ec.Enabled {
			return nil
		}
		exp, err := buildExporter(ctx, ec)
		if err != nil {
			return fmt.Errorf("%s exporter: %w", label, err)
		}
		opts = append(opts, sdktrace.WithBatcher(exp))
		return nil
	}

	if err := addExporter("customer", cfg.Customer); err != nil {
		return nil, err
	}
	if err := addExporter("operator", cfg.Operator); err != nil {
		return nil, err
	}

	res, err := telemetryResource(cfg, version)
	if err != nil {
		return nil, fmt.Errorf("telemetry resource: %w", err)
	}
	opts = append(opts, sdktrace.WithResource(res))
	return sdktrace.NewTracerProvider(opts...), nil
}

// telemetryResource builds the single OTel Resource shared by both exporters.
// Customer is the primary resource config when enabled; operator is used for
// operator-only deployments. Canonical service fields override custom attrs.
func telemetryResource(cfg config.TelemetryConfig, version string) (*resource.Resource, error) {
	ec := cfg.Customer
	if !ec.Enabled {
		ec = cfg.Operator
	}
	serviceName := ec.ServiceName
	if serviceName == "" {
		serviceName = "mcpgw"
	}

	keys := make([]string, 0, len(ec.ResourceAttrs))
	for key := range ec.ResourceAttrs {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	attrs := make([]attribute.KeyValue, 0, len(keys)+2)
	for _, key := range keys {
		attrs = append(attrs, attribute.String(key, ec.ResourceAttrs[key]))
	}
	attrs = append(attrs, semconv.ServiceName(serviceName))
	if version != "" {
		attrs = append(attrs, semconv.ServiceVersion(version))
	}

	// resource.Default may carry a newer OTel schema URL than this package's
	// semconv import. The attributes themselves are stable keys; keep the custom
	// resource schemaless so Merge cannot fail solely on schema-version drift.
	return resource.Merge(resource.Default(), resource.NewSchemaless(attrs...))
}

// buildExporter wires up an OTLP/HTTP trace exporter to the operator-supplied
// endpoint. Behaviors worth documenting (Codex review surfaced #2):
//
//  1. otlptracehttp.WithEndpointURL takes the URL path verbatim — passing
//     "https://collector:4318" yields path="" and posts spans to "/"
//     rather than the OTLP standard "/v1/traces". We split host vs path
//     ourselves so the documented quickstart endpoint shape works out of the box.
//  2. The scheme in the configured URL is authoritative for transport
//     security: WithEndpointURL sets insecure = (scheme != "https") and is
//     applied after the SDK's env config, so `https://` forces certificate
//     verification even when the environment sets
//     OTEL_EXPORTER_OTLP_INSECURE=true. Env-provided trust material (CA
//     bundle, client certificate) is unaffected and still applies.
//  3. Any path the operator wrote (e.g. "/otlp/v1/traces" for proxies)
//     wins; we only inject "/v1/traces" when no path was given.
//  4. Trust for a private collector CA comes from the OTel SDK's standard
//     environment variables (OTEL_EXPORTER_OTLP_CERTIFICATE or the
//     trace-specific OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE, plus the
//     CLIENT_CERTIFICATE/CLIENT_KEY pair for mTLS). They are read inside
//     otlptracehttp.New and need no gateway schema field.
//
// Plaintext http to a non-loopback host is warned about instead of rejected:
// spans carry method, tool, session, and auth attributes, so an unencrypted
// hop is a real exposure, but sidecar collectors on the same host are a
// legitimate and common shape. Diagnostics log the host name only — the
// configured URL may carry userinfo or a query token.
func buildExporter(ctx context.Context, ec config.ExporterConfig) (*otlptrace.Exporter, error) {
	u, err := url.Parse(ec.Endpoint)
	if err != nil {
		// The url package's error embeds the raw endpoint (userinfo, query
		// token). Report the cause only.
		var uerr *url.Error
		if errors.As(err, &uerr) && uerr.Err != nil {
			err = uerr.Err
		} else {
			err = errors.New("malformed URL")
		}
		return nil, fmt.Errorf("parse endpoint: %w", err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("endpoint has no host; use an absolute URL like https://collector:4318")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("endpoint scheme must be http or https")
	}

	path := u.Path
	if path == "" || path == "/" {
		path = "/v1/traces"
	}

	if scheme == "http" && !isLoopbackHost(u.Hostname()) {
		slog.Warn("OTLP exporter endpoint uses plaintext HTTP; span attributes (method, tool, session, auth metadata) traverse the network unencrypted — prefer https:// or a loopback sidecar",
			"host", u.Hostname())
	}
	if scheme == "https" && insecureEnvSet() {
		slog.Warn("OTEL_EXPORTER_OTLP_INSECURE/OTEL_EXPORTER_OTLP_TRACES_INSECURE is set but the configured endpoint is https; the configured scheme wins and certificate verification stays enabled",
			"host", u.Hostname())
	}

	// Passing the full URL (host + resolved path) makes WithEndpointURL apply
	// both the path and the scheme-derived insecure flag after the SDK's env
	// config. Userinfo and query are deliberately dropped.
	endpointURL := url.URL{Scheme: scheme, Host: u.Host, Path: path}
	return otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(endpointURL.String()))
}

// isLoopbackHost reports whether host names the local machine, where plaintext
// OTLP never leaves the node.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// insecureEnvSet reports whether the SDK's insecure escape hatch is enabled
// through either the generic or trace-specific environment variable.
func insecureEnvSet() bool {
	for _, name := range []string{"OTEL_EXPORTER_OTLP_INSECURE", "OTEL_EXPORTER_OTLP_TRACES_INSECURE"} {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
		case "true", "1", "t", "yes", "y":
			return true
		}
	}
	return false
}
