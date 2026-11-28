package proxy

import (
	"github.com/seanfraserio/rivano-gateway/internal/config"
	"github.com/seanfraserio/rivano-gateway/internal/ratelimit"
)

// InputLimiter protects gateway resources before body read, auth, parse, and
// policy evaluation. It is intentionally separate from policy rate limits.
type InputLimiter struct {
	tokensPerSecond float64
	burst           int
	store           ratelimit.Store
}

func NewInputLimiter(cfg config.InputRateLimitConfig) *InputLimiter {
	if !cfg.Enabled {
		return nil
	}
	return &InputLimiter{
		tokensPerSecond: cfg.RequestsPerSecond,
		burst:           cfg.Burst,
		store:           ratelimit.NewStore(),
	}
}

// UseStore swaps the backing store (e.g. a shared Redis store) so the input
// limiter enforces one global limit across replicas. A nil receiver (limiter
// disabled) or nil store is a no-op so callers can inject unconditionally.
func (l *InputLimiter) UseStore(s ratelimit.Store) {
	if l != nil && s != nil {
		l.store = s
	}
}

func (l *InputLimiter) Allow(identity string) bool {
	if l == nil {
		return true
	}
	return l.store.Allow(identity, l.tokensPerSecond, l.burst)
}
