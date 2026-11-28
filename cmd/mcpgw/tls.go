package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"sync/atomic"

	"github.com/seanfraserio/rivano-gateway/internal/config"
)

type listenerTLSReloader struct {
	current atomic.Pointer[tls.Config]
}

func newListenerTLSReloader(cfg config.TLSConfig) (*listenerTLSReloader, error) {
	r := &listenerTLSReloader{}
	if err := r.Reload(cfg); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *listenerTLSReloader) ServerConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			cfg := r.current.Load()
			if cfg == nil {
				return nil, fmt.Errorf("tls config not loaded")
			}
			return cfg.Clone(), nil
		},
	}
}

func (r *listenerTLSReloader) Reload(cfg config.TLSConfig) error {
	loaded, err := loadListenerTLSConfig(cfg)
	if err != nil {
		return err
	}
	r.Store(loaded)
	return nil
}

func (r *listenerTLSReloader) Store(cfg *tls.Config) {
	r.current.Store(cfg)
}

func loadListenerTLSConfig(cfg config.TLSConfig) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load tls certificate: %w", err)
	}
	if len(cert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse tls leaf certificate: %w", err)
		}
		cert.Leaf = leaf
	}
	out := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if cfg.ClientCA != "" {
		pool, err := loadClientCAPool(cfg.ClientCA)
		if err != nil {
			return nil, err
		}
		out.ClientAuth = tls.RequireAndVerifyClientCert
		out.ClientCAs = pool
	}
	return out, nil
}

func loadClientCAPool(path string) (*x509.CertPool, error) {
	pemBytes, err := os.ReadFile(path) // #nosec G304 -- client CA path is operator-configured.
	if err != nil {
		return nil, fmt.Errorf("read tls client_ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("parse tls client_ca: no certificates found")
	}
	return pool, nil
}
