package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/auth"
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/netsec"
	"github.com/seanfraserio/rivano-gateway/internal/oauth"
)

// doctorCommand is the headline preflight tool. It does everything an
// operator manually checks before booting the server:
//
//   - parses + validates the config
//   - exercises every upstream with a tools/list ping
//   - resolves the OAuth JWKS URL and verifier (if enabled)
//   - resolves audit sink destinations (best-effort connectivity)
//   - parses TLS certificate files and reports days-to-expiry
//   - probes the OTLP exporter endpoint (TCP/TLS handshake, no spans sent)
//   - confirms the audit directory exists and is writable
//   - GETs every guardrail webhook endpoint (fail posture sets severity)
//
// Every check returns a structured result. The exit code reflects the worst
// severity seen (ok → 0, warning → 0, error → exitConfig). Use --json for
// scripting.
func doctorCommand() *command {
	return &command{
		name:  "doctor",
		short: "comprehensive preflight: config, upstreams, TLS, OTLP, audit",
		long: `doctor exercises every external dependency the gateway will touch at
startup, plus the local prerequisites (config, audit dir, TLS
files). It never starts the listener — safe to run repeatedly during
config iteration.

Exit codes:
  0   all checks passed (warnings allowed)
  78  one or more checks errored — see output for which`,
		run: runDoctor,
	}
}

// checkResult is one diagnostic line in doctor's output.
type checkResult struct {
	Name     string `json:"name"`
	Status   string `json:"status"`            // "ok" | "warning" | "error" | "skipped"
	Message  string `json:"message,omitempty"` // human-readable detail
	Duration string `json:"duration,omitempty"`
}

func runDoctor(args []string) int {
	fs := silentFlagSet("doctor")
	path := fs.String("config", "/etc/mcpgw/mcpgw.yaml", "path to config file")
	timeout := fs.Duration("timeout", 10*time.Second, "per-check network timeout")
	asJSON := fs.Bool("json", false, "emit JSON list of check results")
	skipNet := fs.Bool("offline", false, "skip checks that need network (upstreams, JWKS, OTLP)")
	if err := fs.Parse(args); err != nil {
		return reportErr("doctor", errUsage("%s", err))
	}

	var results []checkResult
	add := func(name, status, msg string, took time.Duration) {
		results = append(results, checkResult{
			Name:     name,
			Status:   status,
			Message:  msg,
			Duration: took.Round(time.Millisecond).String(),
		})
	}

	// 1. Config parses and validates.
	t0 := time.Now()
	cfg, err := config.Load(*path)
	if err != nil {
		add("config.load", "error", err.Error(), time.Since(t0))
		return finalizeDoctor(results, *asJSON)
	}
	add("config.load", "ok", fmt.Sprintf("parsed %s", *path), time.Since(t0))

	// 3. TLS certs (if configured).
	if cfg.TLS.Enabled() {
		checkTLS(cfg.TLS, add)
	} else {
		add("tls", "skipped", "tls block not configured", 0)
	}

	// 4. Auth store parses (hashes already verified by config.Validate;
	//    here we re-prime to catch the deterministic argon2id construct).
	checkAuthStore(cfg.Auth, add)

	// 5. Audit dir writable.
	checkAuditDir(cfg.Audit, add)

	if !*skipNet {
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()

		// 6. Upstream reachability.
		checkUpstreams(ctx, cfg.Upstreams, add)

		// 7. OAuth JWKS / verifier construct.
		if cfg.Auth.OAuth.Enabled {
			checkOAuth(ctx, cfg.Auth.OAuth, add)
		} else {
			add("oauth", "skipped", "oauth disabled in config", 0)
		}

		// 8. CIMD endpoint shape (no fetch — endpoints are per-token, not config).
		if cfg.Auth.OAuth.CIMD.Enabled {
			add("oauth.cimd", "ok", fmt.Sprintf("enabled (timeout=%s, cache_ttl=%s)",
				cfg.Auth.OAuth.CIMD.Timeout, cfg.Auth.OAuth.CIMD.CacheTTL), 0)
		}

		// 9. OTLP exporter endpoints (TCP/TLS handshake only).
		checkOTLP(ctx, cfg.Telemetry, add)

		// 10. Audit sinks (best-effort connectivity).
		checkAuditSinks(ctx, cfg.Audit.Sinks, add)

		// 11. Guardrail webhook endpoints (GET probe).
		checkGuardrails(ctx, cfg.Guardrails, add)
	} else {
		add("network", "skipped", "--offline set; network checks not run", 0)
	}

	return finalizeDoctor(results, *asJSON)
}

func finalizeDoctor(results []checkResult, asJSON bool) int {
	worst := exitOK
	for _, r := range results {
		if r.Status == "error" {
			worst = exitConfig
			break
		}
	}
	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"results":   results,
			"exit_code": worst,
		})
		return worst
	}
	maxName := 0
	for _, r := range results {
		if len(r.Name) > maxName {
			maxName = len(r.Name)
		}
	}
	for _, r := range results {
		mark := mapStatusMark(r.Status)
		fmt.Printf("%s %-*s  %s", mark, maxName, r.Name, r.Message)
		if r.Duration != "" && r.Duration != "0s" {
			fmt.Printf("  (%s)", r.Duration)
		}
		fmt.Println()
	}
	if worst != exitOK {
		fmt.Fprintln(os.Stderr, "\ndoctor: one or more checks errored — see [ERR] lines above")
	}
	return worst
}

func mapStatusMark(s string) string {
	switch s {
	case "ok":
		return "[OK ]"
	case "warning":
		return "[WRN]"
	case "error":
		return "[ERR]"
	case "skipped":
		return "[--]"
	}
	return "[?  ]"
}

func checkTLS(c config.TLSConfig, add func(string, string, string, time.Duration)) {
	t0 := time.Now()
	pair, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		add("tls.keypair", "error", err.Error(), time.Since(t0))
		return
	}
	if len(pair.Certificate) == 0 {
		add("tls.keypair", "error", "no certificates in cert_file", time.Since(t0))
		return
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		add("tls.keypair", "error", err.Error(), time.Since(t0))
		return
	}
	now := time.Now()
	d := int(leaf.NotAfter.Sub(now).Hours() / 24)
	msg := fmt.Sprintf("subject=%s not_after=%s (in %d days)",
		leaf.Subject.CommonName, leaf.NotAfter.Format("2006-01-02"), d)
	switch {
	case now.After(leaf.NotAfter):
		add("tls.keypair", "error", "EXPIRED — "+msg, time.Since(t0))
	case d < 30:
		add("tls.keypair", "warning", msg, time.Since(t0))
	default:
		add("tls.keypair", "ok", msg, time.Since(t0))
	}
	if c.ClientCA != "" {
		t1 := time.Now()
		body, err := os.ReadFile(c.ClientCA) // #nosec G304 -- operator-provided file path.
		if err != nil {
			add("tls.client_ca", "error", err.Error(), time.Since(t1))
			return
		}
		count := 0
		rest := body
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type == "CERTIFICATE" {
				count++
			}
		}
		if count == 0 {
			add("tls.client_ca", "error", "no PEM certificates parsed", time.Since(t1))
		} else {
			add("tls.client_ca", "ok", fmt.Sprintf("%d certificate(s) in %s", count, c.ClientCA), time.Since(t1))
		}
	}
}

func checkAuthStore(c config.AuthConfig, add func(string, string, string, time.Duration)) {
	if !c.Enabled {
		add("auth", "skipped", "auth disabled", 0)
		return
	}
	t0 := time.Now()
	keys := make([]auth.KeyConfig, 0, len(c.Keys))
	for _, k := range c.Keys {
		keys = append(keys, auth.KeyConfig{ID: k.ID, Hash: k.Hash, Scopes: k.Scopes, ExpiresAt: k.ExpiresAt})
	}
	if _, err := auth.NewStore(keys, 0); err != nil {
		add("auth.keys", "error", err.Error(), time.Since(t0))
		return
	}
	add("auth.keys", "ok", fmt.Sprintf("%d key(s) loadable", len(keys)), time.Since(t0))
}

func checkAuditDir(c config.AuditConfig, add func(string, string, string, time.Duration)) {
	t0 := time.Now()
	if c.Path == "" {
		add("audit.path", "error", "audit.path is empty", time.Since(t0))
		return
	}
	dir := filepath.Dir(c.Path)
	info, err := os.Stat(dir)
	if err != nil {
		add("audit.path", "error", fmt.Sprintf("audit dir %s: %s", dir, err.Error()), time.Since(t0))
		return
	}
	if !info.IsDir() {
		add("audit.path", "error", fmt.Sprintf("%s is not a directory", dir), time.Since(t0))
		return
	}
	// Probe writability with a unique temp file, then remove it. Using
	// CreateTemp avoids predictable-path symlink and concurrent-run races.
	f, err := os.CreateTemp(dir, ".mcpgw_doctor_probe_*")
	if err != nil {
		add("audit.path", "error", err.Error(), time.Since(t0))
		return
	}
	probe := f.Name()
	_ = f.Close()
	_ = os.Remove(probe)
	add("audit.path", "ok", fmt.Sprintf("%s is writable", dir), time.Since(t0))
}

func checkUpstreams(ctx context.Context, ups []config.Upstream, add func(string, string, string, time.Duration)) {
	if len(ups) == 0 {
		add("upstreams", "warning", "no upstreams configured", 0)
		return
	}
	for _, u := range ups {
		t0 := time.Now()
		safeURL := netsec.RedactURL(u.URL)
		tools, latency, err := pingToolsList(ctx, u.URL)
		name := "upstream." + u.Name
		if err != nil {
			add(name, "error", fmt.Sprintf("%s: %s", safeURL, netsec.SanitizeURLError(err).Error()), time.Since(t0))
			continue
		}
		add(name, "ok", fmt.Sprintf("%s → %d tools in %s", safeURL, len(tools), latency.Round(time.Millisecond)), time.Since(t0))
	}
}

func checkOAuth(ctx context.Context, c config.OAuthConfig, add func(string, string, string, time.Duration)) {
	t0 := time.Now()
	_, err := oauth.NewVerifier(ctx, oauth.Config{
		Issuer:         c.Issuer,
		Audience:       c.Audience,
		JWKSURL:        c.JWKSURL,
		RequiredScopes: c.RequiredScopes,
		JWKSCacheTTL:   c.JWKSCacheTTL,
		Leeway:         c.Leeway,
	})
	if err != nil {
		add("oauth.verifier", "error", netsec.SanitizeURLError(err).Error(), time.Since(t0))
		return
	}
	add("oauth.verifier", "ok", fmt.Sprintf("issuer=%s jwks=%s", netsec.RedactURL(c.Issuer), netsec.RedactURL(c.JWKSURL)), time.Since(t0))
}

func checkOTLP(ctx context.Context, c config.TelemetryConfig, add func(string, string, string, time.Duration)) {
	exporters := []struct {
		label string
		ec    config.ExporterConfig
	}{
		{"telemetry.customer", c.Customer},
		{"telemetry.operator", c.Operator},
	}
	any := false
	for _, e := range exporters {
		if !e.ec.Enabled {
			continue
		}
		any = true
		t0 := time.Now()
		dialOTLPEndpoint(ctx, e.ec.Endpoint, e.label, add, t0)
	}
	if !any {
		add("telemetry", "skipped", "no exporter enabled", 0)
	}
}

func dialOTLPEndpoint(ctx context.Context, endpoint, label string, add func(string, string, string, time.Duration), t0 time.Time) {
	u, err := url.Parse(endpoint)
	if err != nil {
		// Never echo the raw endpoint: it may carry userinfo or a query token.
		// url.Error embeds the URL, so report the underlying cause only.
		var uerr *url.Error
		if errors.As(err, &uerr) && uerr.Err != nil {
			err = uerr.Err
		}
		add(label, "error", fmt.Sprintf("endpoint parse failed: %s", err.Error()), time.Since(t0))
		return
	}
	if u.Host == "" {
		add(label, "error", "endpoint has no host", time.Since(t0))
		return
	}
	// The posture verdict depends only on scheme and hostname; the rendered
	// message omits path, query, and userinfo so a token-bearing endpoint
	// cannot leak.
	host := dialHostPort(u)
	postureStatus, postureMsg := otlpReachStatus(u.Scheme, u.Hostname(), host)
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		add(label, "error", fmt.Sprintf("tcp %s: %s", host, err.Error()), time.Since(t0))
		return
	}
	defer conn.Close() //nolint:errcheck
	if u.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: hostOnly(host), MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			add(label, "error", fmt.Sprintf("tls %s: %s", host, err.Error()), time.Since(t0))
			return
		}
	}
	add(label, postureStatus, postureMsg, time.Since(t0))
}

// otlpReachStatus renders the reachability result for an OTLP endpoint from
// its scheme and hostname only. Plaintext HTTP to a non-loopback collector is
// a warning: spans carry tool names plus session and auth metadata, so the hop
// is a real exposure. Path, query, and userinfo never appear in the message.
func otlpReachStatus(scheme, hostname, hostport string) (status, msg string) {
	plaintext := scheme == "http"
	switch {
	case plaintext && !doctorLoopbackHost(hostname):
		return "warning", fmt.Sprintf("reachable %s://%s — plaintext HTTP to a non-loopback collector: span attributes (tool names, session and auth metadata) traverse the network unencrypted; prefer https:// or a loopback sidecar", scheme, hostport)
	case plaintext:
		return "ok", fmt.Sprintf("reachable %s://%s — plaintext, loopback only (never leaves the host)", scheme, hostport)
	default:
		return "ok", fmt.Sprintf("reachable %s://%s", scheme, hostport)
	}
}

// doctorLoopbackHost reports whether host names the local machine, matching the
// loopback exception the telemetry exporter applies to plaintext HTTP.
func doctorLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hostOnly(hostport string) string {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return h
}

func checkAuditSinks(ctx context.Context, sinks []config.AuditSink, add func(string, string, string, time.Duration)) {
	if len(sinks) == 0 {
		add("audit.sinks", "skipped", "no remote sinks configured", 0)
		return
	}
	// Deterministic order in output regardless of map iteration elsewhere.
	sorted := append([]config.AuditSink(nil), sinks...)
	sort.SliceStable(sorted, func(i, j int) bool {
		return sorted[i].Type < sorted[j].Type
	})
	for i, s := range sorted {
		label := fmt.Sprintf("audit.sinks[%d].%s", i, s.Type)
		t0 := time.Now()
		switch s.Type {
		case "webhook":
			checkWebhookSink(ctx, label, s, add, t0)
		case "s3", "gcs":
			// We don't attempt to call cloud APIs from doctor — they need
			// credentials that may not even be set yet at preflight time.
			// Surface bucket+region so the operator can spot typos.
			msg := fmt.Sprintf("bucket=%s region=%s (cloud reachability not probed)", s.Bucket, s.Region)
			add(label, "ok", msg, time.Since(t0))
		case "kafka":
			checkKafkaSinkConnect(ctx, label, s, add, t0)
		default:
			add(label, "warning", "unknown sink type", time.Since(t0))
		}
	}
}

func checkWebhookSink(ctx context.Context, label string, s config.AuditSink, add func(string, string, string, time.Duration), t0 time.Time) {
	u, err := url.Parse(s.URL)
	if err != nil {
		add(label, "error", sanitizeURLError(err), time.Since(t0))
		return
	}
	if u.Host == "" {
		add(label, "error", "webhook URL has no host", time.Since(t0))
		return
	}
	host := dialHostPort(u)
	d := net.Dialer{Timeout: 5 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		add(label, "error", err.Error(), time.Since(t0))
		return
	}
	_ = conn.Close()
	add(label, "ok", fmt.Sprintf("tcp reachable %s", host), time.Since(t0))
}

func dialHostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func checkKafkaSinkConnect(ctx context.Context, label string, s config.AuditSink, add func(string, string, string, time.Duration), t0 time.Time) {
	if len(s.Brokers) == 0 {
		add(label, "error", "no brokers configured", time.Since(t0))
		return
	}
	d := net.Dialer{Timeout: 5 * time.Second}
	reached := 0
	for _, b := range s.Brokers {
		conn, err := d.DialContext(ctx, "tcp", b)
		if err == nil {
			reached++
			_ = conn.Close()
		}
	}
	if reached == 0 {
		add(label, "error", fmt.Sprintf("0/%d brokers reachable", len(s.Brokers)), time.Since(t0))
		return
	}
	if reached < len(s.Brokers) {
		add(label, "warning", fmt.Sprintf("%d/%d brokers reachable", reached, len(s.Brokers)), time.Since(t0))
		return
	}
	add(label, "ok", fmt.Sprintf("%d/%d brokers reachable", reached, len(s.Brokers)), time.Since(t0))
}

// checkGuardrails probes every configured guardrail webhook endpoint with a
// plain GET. Any HTTP status below 500 counts as reachable — the probe proves
// the service is up and the TLS handshake works, not that it answers
// guardrail verdicts (no verdict payload is sent, and configured static
// headers are not attached). An unreachable endpoint is reported per its fail
// posture: fail_open=false (the fail-closed default) is an error because
// every matched request would be denied at runtime; fail_open=true is a
// warning because traffic would flow with the guardrail bypassed.
func checkGuardrails(ctx context.Context, eps []config.GuardrailEndpoint, add func(string, string, string, time.Duration)) {
	if len(eps) == 0 {
		add("guardrails", "skipped", "no guardrails configured", 0)
		return
	}
	for _, ep := range eps {
		probeGuardrail(ctx, ep, add)
	}
}

func probeGuardrail(ctx context.Context, ep config.GuardrailEndpoint, add func(string, string, string, time.Duration)) {
	label := "guardrail." + ep.Name
	safeURL := redactEndpointURL(ep.URL)
	t0 := time.Now()
	fail := "error"
	if ep.EffectiveFailOpen() {
		fail = "warning"
	}
	client, err := guardrailProbeClient(ep)
	if err != nil {
		add(label, "error", err.Error(), time.Since(t0))
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.URL, nil)
	if err != nil {
		add(label, "error", fmt.Sprintf("%s: %s", safeURL, sanitizeURLError(err)), time.Since(t0))
		return
	}
	resp, err := client.Do(req)
	if err != nil {
		add(label, fail, fmt.Sprintf("%s unreachable: %s (fail_open=%t)", safeURL, sanitizeURLError(err), ep.EffectiveFailOpen()), time.Since(t0))
		return
	}
	defer resp.Body.Close() //nolint:errcheck
	// Drain (bounded) so the connection can be reused by the next probe.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 500 {
		add(label, fail, fmt.Sprintf("%s returned %s (fail_open=%t)", safeURL, resp.Status, ep.EffectiveFailOpen()), time.Since(t0))
		return
	}
	add(label, "ok", fmt.Sprintf("%s → %s; tls: %s", safeURL, resp.Status, guardrailProbeTLSInfo(ep, resp)), time.Since(t0))
}

func redactEndpointURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-url>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func sanitizeURLError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Err != nil {
		return uerr.Err.Error()
	}
	return err.Error()
}

// guardrailProbeTLSInfo describes the TLS posture of a completed probe. A
// non-nil resp.TLS with default verification means the chain validated — the
// stdlib transport aborts the handshake on any verification failure, so the
// response would not exist otherwise. skip_verify endpoints get an explicit
// NOT-verified marker so OK is never read as "certificate validated".
func guardrailProbeTLSInfo(ep config.GuardrailEndpoint, resp *http.Response) string {
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return "n/a (http)"
	}
	leaf := resp.TLS.PeerCertificates[0]
	days := int(time.Until(leaf.NotAfter).Hours() / 24)
	if ep.TLS.SkipVerify {
		return fmt.Sprintf("present, NOT verified (skip_verify); leaf %s expires in %d days", leaf.Subject.CommonName, days)
	}
	return fmt.Sprintf("valid; leaf %s expires in %d days", leaf.Subject.CommonName, days)
}

// guardrailProbeClient builds the probe's HTTP client. Its TLS behavior comes
// from netsec.ClientTLSConfig — the same builder the runtime callout uses — so
// the probe cannot drift from what it is meant to be checking. The per-endpoint
// Timeout bounds the probe with the same budget the hot path would give the
// callout.
//
// Deliberately NOT mirrored: the runtime client's idle-connection pool sizing
// and circuit breaker. Both exist for sustained concurrent traffic; a probe is
// one request against a config the operator is still validating, and a breaker
// would make doctor's answer depend on prior probe history.
func guardrailProbeClient(ep config.GuardrailEndpoint) (*http.Client, error) {
	t := ep.TLS
	timeout := ep.Timeout
	if timeout <= 0 {
		timeout = config.DefaultGuardrailTimeout
	}
	client := &http.Client{Timeout: timeout, CheckRedirect: netsec.RejectRedirect}
	if !(t.Enabled || t.CAFile != "" || t.CertFile != "" || t.KeyFile != "" || t.SkipVerify) {
		return client, nil
	}
	tlsCfg, err := netsec.ClientTLSConfig(t.CAFile, t.CertFile, t.KeyFile, t.SkipVerify)
	if err != nil {
		return nil, fmt.Errorf("tls: %w", err)
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsCfg
	client.Transport = transport
	return client, nil
}
