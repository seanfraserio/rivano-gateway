package policy

import (
	"github.com/seanfraserio/rivano-gateway/internal/ratelimit"
)

type rlStore struct {
	store ratelimit.Store
}

func newRLStore() *rlStore {
	return &rlStore{store: ratelimit.NewStore()}
}

// use swaps the backing store (e.g. a shared Redis store). A nil store is
// ignored so callers can inject unconditionally.
func (s *rlStore) use(store ratelimit.Store) {
	if store != nil {
		s.store = store
	}
}

func (s *rlStore) allow(rule, principal string, tps float64, burst int) bool {
	return s.store.Allow(rule+"\x00"+principal, tps, burst)
}

// UseRateLimitStore swaps the engine's rate-limit backend in place of the
// default per-process memory store, so policy rate_limit rules share buckets
// across replicas via Redis. Injected after construction to avoid changing the
// signature of the widely-called NewEngineWithPolicy.
func (e *Engine) UseRateLimitStore(s ratelimit.Store) {
	e.rl.use(s)
}
