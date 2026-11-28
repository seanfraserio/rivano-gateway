package telemetry

import (
	"bytes"
	"context"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"go.opentelemetry.io/otel/attribute"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

// TestGuardrailSemconvKeys pins the guardrail attribute key strings: the
// mcp.* semconv namespace is the public stability contract for downstream
// trace consumers, so an accidental rename must fail loudly here.
func TestGuardrailSemconvKeys(t *testing.T) {
	keys := map[string]string{
		AttrGuardrailName:    "mcp.guardrail.name",
		AttrGuardrailVerdict: "mcp.guardrail.verdict",
		AttrGuardrailLatency: "mcp.guardrail.latency_ms",
	}
	for got, want := range keys {
		if got != want {
			t.Errorf("semconv key=%q, want %q", got, want)
		}
	}
}

func TestTelemetryResourceAppliesConfiguredAttributesAndVersion(t *testing.T) {
	cfg := config.TelemetryConfig{
		Customer: config.ExporterConfig{
			Enabled:       true,
			ServiceName:   "mcpgw-prod",
			ResourceAttrs: map[string]string{"deployment.environment": "production", "team": "platform"},
		},
	}
	res, err := telemetryResource(cfg, "0.7.0")
	if err != nil {
		t.Fatal(err)
	}
	wants := map[attribute.Key]string{
		semconv.ServiceNameKey:    "mcpgw-prod",
		semconv.ServiceVersionKey: "0.7.0",
		"deployment.environment":  "production",
		"team":                    "platform",
	}
	for key, want := range wants {
		value, ok := res.Set().Value(key)
		if !ok || value.AsString() != want {
			t.Errorf("resource[%q]=%q,%v want %q,true", key, value.AsString(), ok, want)
		}
	}
}

func TestTelemetryResourceUsesOperatorConfigWhenCustomerDisabled(t *testing.T) {
	cfg := config.TelemetryConfig{
		Operator: config.ExporterConfig{Enabled: true, ResourceAttrs: map[string]string{"exporter": "operator"}},
	}
	res, err := telemetryResource(cfg, "dev")
	if err != nil {
		t.Fatal(err)
	}
	value, ok := res.Set().Value(semconv.ServiceNameKey)
	if !ok || value.AsString() != "mcpgw" {
		t.Fatalf("service.name=%q,%v want mcpgw,true", value.AsString(), ok)
	}
	value, ok = res.Set().Value("exporter")
	if !ok || value.AsString() != "operator" {
		t.Fatalf("exporter=%q,%v want operator,true", value.AsString(), ok)
	}
}

func TestSetup_customerExporterReceivesSpans(t *testing.T) {
	var hits int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	cfg := config.TelemetryConfig{
		Customer: config.ExporterConfig{Enabled: true, Endpoint: ts.URL, ServiceName: "mcpgw-test"},
	}
	tp, err := Setup(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Shutdown(context.Background())

	tracer := tp.Tracer("test")
	_, span := tracer.Start(context.Background(), "mcp.tools.call")
	span.SetAttributes(attribute.String(AttrToolName, "read_file"))
	span.End()
	tp.ForceFlush(context.Background())

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&hits) > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no spans received, hits=%d", hits)
}

// TestSetup_postsToV1TracesByDefault guards Codex finding #2: passing
// "http://collector:4318" used to result in spans posted to "/" because
// WithEndpointURL takes the URL path verbatim. The fix injects /v1/traces
// when the operator omits a path. This test asserts the fix lands by
// recording the path the exporter actually posts to.
func TestSetup_postsToV1TracesByDefault(t *testing.T) {
	var path atomic.Value // string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path.Store(r.URL.Path)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	// ts.URL is "http://127.0.0.1:NNNN" — no path component. Pre-fix this
	// posted to "/"; post-fix it should post to "/v1/traces".
	cfg := config.TelemetryConfig{
		Customer: config.ExporterConfig{Enabled: true, Endpoint: ts.URL, ServiceName: "mcpgw-test"},
	}
	tp, err := Setup(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Shutdown(context.Background())

	_, span := tp.Tracer("test").Start(context.Background(), "mcp.tools.call")
	span.End()
	tp.ForceFlush(context.Background())

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v := path.Load(); v != nil {
			if got := v.(string); got != "/v1/traces" {
				t.Fatalf("post path=%q, want /v1/traces", got)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no spans received")
}

// TestSetup_preservesExplicitPath verifies that operators who DO supply a
// path in their endpoint URL keep it — useful for OTLP-compatible proxies
// that mount the receiver under e.g. "/otlp/v1/traces".
func TestSetup_preservesExplicitPath(t *testing.T) {
	var path atomic.Value
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path.Store(r.URL.Path)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	cfg := config.TelemetryConfig{
		Customer: config.ExporterConfig{Enabled: true, Endpoint: ts.URL + "/otlp/v1/traces", ServiceName: "mcpgw-test"},
	}
	tp, err := Setup(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Shutdown(context.Background())

	_, span := tp.Tracer("test").Start(context.Background(), "mcp.tools.call")
	span.End()
	tp.ForceFlush(context.Background())

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if v := path.Load(); v != nil {
			if got := v.(string); got != "/otlp/v1/traces" {
				t.Fatalf("post path=%q, want /otlp/v1/traces", got)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no spans received")
}

type capturedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (c *capturedLog) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.Write(p)
}

func (c *capturedLog) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.String()
}

// captureSlog redirects the default slog output into a buffer for the
// duration of the test, restoring the previous logger afterwards.
func captureSlog(t *testing.T) (*capturedLog, func()) {
	t.Helper()
	var buf capturedLog
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	return &buf, func() { slog.SetDefault(prev) }
}

// TestBuildExporter_warnsOnPlaintextRemoteEndpoint: spans carry method, tool,
// session, and auth metadata, so http:// to a non-loopback collector must be
// visible in the log even though it stays permitted (sidecars, dev setups).
func TestBuildExporter_warnsOnPlaintextRemoteEndpoint(t *testing.T) {
	buf, restore := captureSlog(t)
	defer restore()

	exp, err := buildExporter(context.Background(), config.ExporterConfig{Endpoint: "http://192.0.2.10:4318"})
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Shutdown(context.Background())

	if !strings.Contains(buf.String(), "plaintext HTTP") {
		t.Fatalf("no plaintext warning logged: %q", buf.String())
	}
}

func TestBuildExporter_plaintextLoopbackDoesNotWarn(t *testing.T) {
	buf, restore := captureSlog(t)
	defer restore()

	for _, endpoint := range []string{"http://127.0.0.1:4318", "http://localhost:4318", "http://[::1]:4318"} {
		exp, err := buildExporter(context.Background(), config.ExporterConfig{Endpoint: endpoint})
		if err != nil {
			t.Fatalf("%s: %v", endpoint, err)
		}
		exp.Shutdown(context.Background())
	}
	if strings.Contains(buf.String(), "plaintext HTTP") {
		t.Fatalf("loopback endpoints must not warn: %q", buf.String())
	}
}

func TestBuildExporter_httpsDoesNotWarn(t *testing.T) {
	buf, restore := captureSlog(t)
	defer restore()

	exp, err := buildExporter(context.Background(), config.ExporterConfig{Endpoint: "https://collector.internal:4318"})
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Shutdown(context.Background())

	if strings.Contains(buf.String(), "plaintext HTTP") {
		t.Fatalf("https endpoint must not warn about plaintext: %q", buf.String())
	}
}

// TestBuildExporter_httpsForcesSecureTransportOverAmbientInsecureEnv is the
// regression guard for the env-precedence trap: the SDK applies
// OTEL_EXPORTER_OTLP_INSECURE before the explicit options, so an inherited
// "true" used to disable verification for an https:// endpoint the operator
// configured. With WithEndpointURL carrying the operator's scheme, the export
// must fail against a self-signed collector with no trust root configured.
func TestBuildExporter_httpsForcesSecureTransportOverAmbientInsecureEnv(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_INSECURE", "true")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_INSECURE", "true")

	var hits int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	buf, restore := captureSlog(t)
	defer restore()

	cfg := config.TelemetryConfig{
		Customer: config.ExporterConfig{Enabled: true, Endpoint: ts.URL, ServiceName: "mcpgw-test"},
	}
	tp, err := Setup(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Shutdown(context.Background())

	_, span := tp.Tracer("test").Start(context.Background(), "mcp.tools.call")
	span.End()
	flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tp.ForceFlush(flushCtx); err == nil {
		t.Fatal("ForceFlush succeeded; ambient OTEL_EXPORTER_OTLP_INSECURE must not disable verification for an https endpoint")
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("collector received %d requests; spans must not be sent over an unverified channel", got)
	}
	if !strings.Contains(buf.String(), "configured scheme wins") {
		t.Fatalf("no precedence warning logged: %q", buf.String())
	}
}

// TestBuildExporter_httpsKeepsEnvProvidedTrustRoot proves the forcing guard
// does not clobber the SDK's env trust material: with the self-signed cert as
// OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE, the same https endpoint must deliver.
func TestBuildExporter_httpsKeepsEnvProvidedTrustRoot(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_INSECURE", "true")

	var hits int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(200)
	}))
	defer ts.Close()
	certPath := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE", certPath)

	cfg := config.TelemetryConfig{
		Customer: config.ExporterConfig{Enabled: true, Endpoint: ts.URL, ServiceName: "mcpgw-test"},
	}
	tp, err := Setup(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Shutdown(context.Background())

	_, span := tp.Tracer("test").Start(context.Background(), "mcp.tools.call")
	span.End()
	tp.ForceFlush(context.Background())

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&hits) > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("spans did not arrive; explicit https with an env trust root must still export")
}

// TestBuildExporter_rejectsUnsupportedScheme keeps a typo from silently
// producing a client that speaks the wrong transport.
func TestBuildExporter_rejectsUnsupportedScheme(t *testing.T) {
	for _, endpoint := range []string{"grpc://collector:4317", "collector:4318"} {
		if _, err := buildExporter(context.Background(), config.ExporterConfig{Endpoint: endpoint}); err == nil {
			t.Errorf("endpoint %q accepted; want an error", endpoint)
		}
	}
}

// TestBuildExporter_warningsDoNotLogEndpointCredentials: a sink/collector URL
// can carry userinfo or a query token; diagnostics must log the host only.
func TestBuildExporter_warningsDoNotLogEndpointCredentials(t *testing.T) {
	buf, restore := captureSlog(t)
	defer restore()

	const secret = "s3cr3t-token"
	exp, err := buildExporter(context.Background(), config.ExporterConfig{
		Endpoint: "http://user:" + secret + "@192.0.2.10:4318/otlp?token=" + secret,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer exp.Shutdown(context.Background())

	logged := buf.String()
	if !strings.Contains(logged, "plaintext HTTP") {
		t.Fatalf("no plaintext warning: %q", logged)
	}
	if strings.Contains(logged, secret) || strings.Contains(logged, "user:") {
		t.Fatalf("warning leaked endpoint credentials: %q", logged)
	}
	if !strings.Contains(logged, "192.0.2.10") {
		t.Fatalf("warning should name the host: %q", logged)
	}
}

// TestBuildExporter_parseErrorOmitsEndpoint: startup errors are printed too.
// A malformed endpoint that still carries a secret must not echo it through the
// url package's error text.
func TestBuildExporter_parseErrorOmitsEndpoint(t *testing.T) {
	const secret = "s3cr3t-endpoint"
	_, err := buildExporter(context.Background(), config.ExporterConfig{
		Endpoint: "https://user:" + secret + "@bad host:4318",
	})
	if err == nil {
		t.Fatal("expected a parse error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("parse error leaked the endpoint credential: %v", err)
	}
}

func TestIsLoopbackHost(t *testing.T) {
	cases := map[string]bool{
		"localhost":   true,
		"LOCALHOST":   true,
		"127.0.0.1":   true,
		"::1":         true,
		"10.0.0.5":    false,
		"collector":   false,
		"192.0.2.10":  false,
		"":            false,
		"127.0.0.0.1": false,
	}
	for host, want := range cases {
		if got := isLoopbackHost(host); got != want {
			t.Errorf("isLoopbackHost(%q)=%v, want %v", host, got, want)
		}
	}
}

func TestSetup_httpsExporterUsesTLS(t *testing.T) {
	var hits int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(200)
	}))
	defer ts.Close()

	certPath := filepath.Join(t.TempDir(), "ca.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE", certPath)

	cfg := config.TelemetryConfig{
		Customer: config.ExporterConfig{Enabled: true, Endpoint: ts.URL, ServiceName: "mcpgw-test"},
	}
	tp, err := Setup(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Shutdown(context.Background())

	_, span := tp.Tracer("test").Start(context.Background(), "mcp.tools.call")
	span.End()
	tp.ForceFlush(context.Background())

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt32(&hits) > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no TLS spans received, hits=%d", hits)
}
