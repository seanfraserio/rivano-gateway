package sinks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

type RetryConfig struct {
	MaxAttempts     int
	Backoff         string
	InitialInterval time.Duration
	MaxInterval     time.Duration
}

type WebhookConfig struct {
	URL             string
	Method          string
	Headers         map[string]string
	FlushBatchLines int
	FlushBatchBytes int

	TLSEnabled    bool
	CAFile        string
	CertFile      string
	KeyFile       string
	TLSSkipVerify bool

	Retry RetryConfig
}

type WebhookSink struct {
	name      string
	cfg       WebhookConfig
	buffer    *buffer
	client    *http.Client
	closeOnce sync.Once
}

func NewWebhookSink(cfg WebhookConfig) (*WebhookSink, error) {
	if cfg.Method == "" {
		cfg.Method = http.MethodPost
	}
	if cfg.FlushBatchLines <= 0 {
		cfg.FlushBatchLines = 1000
	}
	if cfg.FlushBatchBytes <= 0 {
		cfg.FlushBatchBytes = 1_000_000
	}
	if cfg.Retry.MaxAttempts <= 0 {
		cfg.Retry.MaxAttempts = 3
	}
	if cfg.Retry.Backoff == "" {
		cfg.Retry.Backoff = "exponential"
	}
	if cfg.Retry.InitialInterval <= 0 {
		cfg.Retry.InitialInterval = time.Second
	}
	if cfg.Retry.MaxInterval <= 0 {
		cfg.Retry.MaxInterval = 30 * time.Second
	}
	client, err := buildWebhookClient(cfg)
	if err != nil {
		return nil, err
	}
	return &WebhookSink{
		name:   "webhook",
		cfg:    cfg,
		buffer: newBuffer(cfg.FlushBatchLines, cfg.FlushBatchBytes),
		client: client,
	}, nil
}

// buildWebhookClient returns the HTTP client used to deliver audit records.
//
// Delivery is bound to the configured endpoint, never to one the environment
// happens to prefer:
//
//   - Redirects are refused (netsec.RejectRedirect). Following one would let
//     the receiving server replay audit records — session ids, principals,
//     policy decisions — to an arbitrary host, and could downgrade an https
//     endpoint to plaintext. A 3xx is therefore a delivery failure, retried
//     against the same URL.
//   - Ambient proxy settings (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY) are
//     deliberately ignored: audit shipping is security egress, and an
//     inherited proxy variable must not silently reroute records through an
//     unconfigured intermediary. Operators behind a mandatory proxy need an
//     explicit egress path (network route or sidecar), not an env var that
//     every process on the host inherits. A warning is logged when such a
//     variable is set so the mismatch is visible at startup.
//
// The transport is always a clone of http.DefaultTransport, so the system
// cert pool and standard dialer stay in effect. TLS knobs (custom CA,
// mutual-TLS client cert, skip-verify) are applied only when configured.
func buildWebhookClient(cfg WebhookConfig) (*http.Client, error) {
	warnAmbientProxy(cfg.URL)

	tlsConfigured := cfg.TLSEnabled || cfg.CAFile != "" || cfg.CertFile != "" || cfg.KeyFile != "" || cfg.TLSSkipVerify
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil // intentional: see doc comment above

	if tlsConfigured {
		if cfg.TLSSkipVerify {
			slog.Warn("webhook audit sink: TLS certificate verification is DISABLED (skip_verify) — audit records may be sent to an impersonated endpoint; never use in production",
				"host", endpointHost(cfg.URL))
		}
		tlsCfg, err := netsec.ClientTLSConfig(cfg.CAFile, cfg.CertFile, cfg.KeyFile, cfg.TLSSkipVerify)
		if err != nil {
			return nil, err
		}
		transport.TLSClientConfig = tlsCfg
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		Transport:     transport,
		CheckRedirect: netsec.RejectRedirect,
	}, nil
}

// proxyEnvVars are the variables net/http's proxy resolver consults. Both the
// upper- and lower-case spellings are read on every platform for symmetry with
// net/http/httpproxy.
var proxyEnvVars = []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"}

// warnAmbientProxy reports that proxy environment variables are set but will
// not be used for audit delivery, so an operator who expected the sink to ride
// an environment proxy sees why delivery goes direct.
func warnAmbientProxy(endpoint string) {
	var set []string
	for _, name := range proxyEnvVars {
		if os.Getenv(name) != "" {
			set = append(set, name)
		}
	}
	if len(set) == 0 {
		return
	}
	slog.Warn("webhook audit sink: ambient proxy configuration is ignored for audit delivery; traffic goes directly to the configured endpoint",
		"host", endpointHost(endpoint), "env", strings.Join(set, ","))
}

// endpointHost reduces a configured endpoint to its host name for logging.
// The URL may carry userinfo or a query token; neither belongs in a log line,
// and the host is enough to correlate a warning with a sink definition.
func endpointHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<configured endpoint>"
	}
	return u.Hostname()
}

func (s *WebhookSink) Name() string {
	return s.name
}

func (s *WebhookSink) Push(line []byte) error {
	return s.buffer.push(line)
}

func (s *WebhookSink) DroppedRecords() uint64 {
	return s.buffer.droppedRecords()
}

func (s *WebhookSink) shouldFlush() bool {
	return s.buffer.shouldFlush()
}

func (s *WebhookSink) Flush(ctx context.Context) error {
	lines := s.buffer.drainLines()
	if len(lines) == 0 {
		return nil
	}
	body := bytes.Join(lines, nil)
	if err := s.postWithRetry(ctx, body); err != nil {
		requeue(s.buffer, s.name, lines)
		return err
	}
	return nil
}

func (s *WebhookSink) seal() { s.buffer.close() }

func (s *WebhookSink) Close() error {
	s.closeOnce.Do(func() { s.buffer.close(); s.client.CloseIdleConnections() })
	return nil
}

type permanentWebhookError struct {
	err error
}

func (e permanentWebhookError) Error() string { return e.err.Error() }
func (e permanentWebhookError) Unwrap() error { return e.err }

func (s *WebhookSink) postWithRetry(ctx context.Context, body []byte) error {
	var last error
	wait := s.cfg.Retry.InitialInterval
	for attempt := 1; attempt <= s.cfg.Retry.MaxAttempts; attempt++ {
		err := s.post(ctx, body)
		if err == nil {
			return nil
		}
		var perm permanentWebhookError
		if errors.As(err, &perm) {
			return err
		}
		last = err
		if attempt == s.cfg.Retry.MaxAttempts {
			break
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		wait = nextRetryInterval(wait, s.cfg.Retry.MaxInterval, s.cfg.Retry.Backoff)
	}
	return last
}

func nextRetryInterval(current, max time.Duration, backoff string) time.Duration {
	if backoff != "exponential" {
		return current
	}
	next := current * 2
	if next > max {
		return max
	}
	return next
}

func (s *WebhookSink) post(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, s.cfg.Method, s.cfg.URL, bytes.NewReader(body))
	if err != nil {
		return permanentWebhookError{err: err}
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	for k, v := range s.cfg.Headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		// net/http's *url.Error embeds the request URL (query tokens included).
		// Keep the operation and cause, drop the URL: the sink is already named
		// in the flush error's context.
		var uerr *url.Error
		if errors.As(err, &uerr) {
			return fmt.Errorf("webhook %s failed: %w", uerr.Op, uerr.Err)
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		// CheckRedirect refuses to follow, so a 3xx arrives here. Treat it as a
		// permanent delivery failure and name the cause: the endpoint must be final.
		return permanentWebhookError{err: fmt.Errorf("webhook %s: redirects are not followed; configure the final endpoint URL", resp.Status)}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	if resp.StatusCode == http.StatusRequestTimeout || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		return fmt.Errorf("webhook %s", resp.Status)
	}
	return permanentWebhookError{err: fmt.Errorf("webhook %s", resp.Status)}
}
