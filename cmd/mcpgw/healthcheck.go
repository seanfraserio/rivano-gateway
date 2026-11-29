package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

func runHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	rawURL := fs.String("url", "http://127.0.0.1:7332/healthz", "health endpoint URL")
	timeout := fs.Duration("timeout", 2*time.Second, "request timeout")
	insecureSkipVerify := fs.Bool("insecure-skip-verify", false, "skip TLS certificate verification")
	caFile := fs.String("ca-file", "", "PEM CA bundle for HTTPS healthcheck")
	configPath := fs.String("config", "", "optional config file to derive local scheme and port when --url is omitted")
	if err := fs.Parse(args); err != nil {
		return err
	}

	urlSet := false
	skipVerifySet := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "url":
			urlSet = true
		case "insecure-skip-verify":
			skipVerifySet = true
		}
	})

	targetURL := *rawURL
	skipVerify := *insecureSkipVerify
	if *configPath != "" && !urlSet {
		cfg, err := config.Load(*configPath)
		if err == nil {
			targetURL = healthcheckURLFromConfig(cfg)
			if cfg.TLS.Enabled() && *caFile == "" && !skipVerifySet {
				skipVerify = true
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("load config %s: %w", *configPath, err)
		}
	}

	u, err := url.Parse(targetURL)
	if err != nil {
		return err
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	if isLoopbackHost(u.Hostname()) {
		// Bypass HTTP_PROXY/HTTPS_PROXY for loopback probes so proxy env vars
		// cannot hijack container or local healthchecks.
		transport.Proxy = nil
	}
	if *caFile != "" || skipVerify {
		tlsCfg := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: skipVerify, // #nosec G402 -- operator-configured --insecure-skip-verify or local loopback probe.
		}
		if *caFile != "" {
			pemBytes, err := os.ReadFile(*caFile) // #nosec G304 -- operator-provided CA path.
			if err != nil {
				return fmt.Errorf("read ca-file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return fmt.Errorf("ca-file %s: no certificates parsed", *caFile)
			}
			tlsCfg.RootCAs = pool
		}
		transport.TLSClientConfig = tlsCfg
	}

	client := &http.Client{Transport: transport, CheckRedirect: netsec.RejectRedirect}
	defer client.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("healthcheck status %s", resp.Status)
	}
	return nil
}

func healthcheckURLFromConfig(cfg *config.Config) string {
	scheme := schemeFor(cfg)
	port := "7332"
	if _, p, err := net.SplitHostPort(cfg.Listen); err == nil && p != "" {
		port = p
	}
	return scheme + "://127.0.0.1:" + port + "/healthz"
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
