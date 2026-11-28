package netsec

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// ClientTLSConfig builds a *tls.Config for an outbound client from the TLS knobs
// every operator-configured egress in the gateway exposes: audit sinks (Kafka,
// webhook), guardrail webhooks, and the doctor probes that must behave exactly
// like the runtime clients they check.
//
// It is the single source of truth for that translation, so a change to how a
// custom CA is trusted — or to the TLS floor — cannot land on one egress and
// miss another. Callers own the YAML path in their error context; the messages
// here name the field only (e.g. "ca_file"), so a caller can wrap with "tls: "
// or a section prefix without producing a doubled path.
//
//   - skipVerify disables certificate verification (dev/test only). Callers are
//     expected to log a warning; this function stays quiet so it can be used in
//     probes and construction paths alike.
//   - caFile, when set, is appended to a copy of the system cert pool and used
//     as RootCAs, so a private CA is trusted in addition to the system roots.
//   - certFile/keyFile, when set, load a client key pair for mutual TLS.
func ClientTLSConfig(caFile, certFile, keyFile string, skipVerify bool) (*tls.Config, error) {
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// #nosec G402 -- operator-configured escape hatch for dev/test endpoints.
		InsecureSkipVerify: skipVerify,
	}
	if caFile != "" {
		body, err := os.ReadFile(caFile) // #nosec G304 -- CA bundle path is operator-configured, not request input.
		if err != nil {
			return nil, fmt.Errorf("ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(body) {
			return nil, fmt.Errorf("ca_file must contain at least one PEM certificate")
		}
		tlsCfg.RootCAs = pool
	}
	if certFile != "" || keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("client key pair: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return tlsCfg, nil
}
