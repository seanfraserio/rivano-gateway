package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"os"

	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/ratelimit"
)

// rateLimitStoreType is the human-readable backend name for startup logging.
func rateLimitStoreType(c config.RateLimitStoreConfig) string {
	if c.IsRedis() {
		return "redis"
	}
	return "in_memory"
}

// buildRateLimitStores returns the rate-limit backends for policy rate_limit
// rules and the pre-auth input limiter. For in_memory, each gets its own
// MemoryStore so unauthenticated IP floods cannot evict authenticated policy
// buckets. For redis, both share the same distributed RedisStore.
func buildRateLimitStores(c config.RateLimitStoreConfig) (policyStore, inputStore ratelimit.Store, closer io.Closer, err error) {
	if !c.IsRedis() {
		return ratelimit.NewStore(), ratelimit.NewStore(), nil, nil
	}
	var tlsCfg *tls.Config
	if c.TLS.Enabled || c.TLS.CAFile != "" {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		if c.TLS.CAFile != "" {
			pem, err := os.ReadFile(c.TLS.CAFile)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("rate_limit_store.tls.ca_file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, nil, nil, fmt.Errorf("rate_limit_store.tls.ca_file: no certificates parsed")
			}
			tlsCfg.RootCAs = pool
		}
	}
	rs, err := ratelimit.NewRedisStore(ratelimit.RedisStoreOptions{
		URL:              c.URL,
		KeyPrefix:        c.KeyPrefix,
		OperationTimeout: c.OperationTimeout,
		FailOpen:         c.EffectiveFailOpen(),
		TLSConfig:        tlsCfg,
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return rs, rs, rs, nil
}
