package ratelimit

import (
	"container/list"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// defaultMaxEntries bounds the number of distinct token buckets a Store will
// hold. Both consumers key buckets by caller-influenced identity (client IP for
// the input limiter; rule+session for policy rate limits), so without a cap a
// stream of distinct keys would grow the map without bound — a memory-growth
// DoS (ARCH-3/QUAL-3/SEC-2).
const defaultMaxEntries = 16384

type entry struct {
	key   string
	lim   *rate.Limiter
	rate  float64 // tokensPerSecond the limiter was last configured with
	burst int     // burst the limiter was last configured with
	elem  *list.Element
}

// Store is the rate-limit backend abstraction. The default MemoryStore keeps
// per-process token buckets; RedisStore (redis.go) shares buckets across replicas
// so a multi-replica deployment enforces one global limit instead of N×. Both the
// gateway input limiter and policy rate_limit rules share a single Store.
type Store interface {
	// Allow reports whether one token is available for key under the given
	// token-bucket parameters, consuming it if so.
	Allow(key string, tokensPerSecond float64, burst int) bool
}

// MemoryStore owns token buckets keyed by caller-provided identity strings. It is
// bounded: when the map reaches maxEntries on insert, idle (fully refilled)
// buckets are dropped first — recreating one later yields an identical fresh
// bucket, so this is behaviorally free — and if that is not enough, the
// least-recently-used buckets are evicted to enforce a hard memory ceiling.
type MemoryStore struct {
	mu         sync.Mutex
	limiters   map[string]*entry
	lru        *list.List // most-recently-used at front; least-recently-used at back
	maxEntries int
}

// NewStore returns a per-process in-memory Store (the default backend).
func NewStore() *MemoryStore {
	return NewStoreWithCap(defaultMaxEntries)
}

// NewStoreWithCap returns a MemoryStore bounded to at most maxEntries buckets. A
// non-positive maxEntries falls back to the default cap.
func NewStoreWithCap(maxEntries int) *MemoryStore {
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	return &MemoryStore{
		limiters:   map[string]*entry{},
		lru:        list.New(),
		maxEntries: maxEntries,
	}
}

func (s *MemoryStore) Allow(key string, tokensPerSecond float64, burst int) bool {
	now := time.Now()
	s.mu.Lock()
	e, ok := s.limiters[key]
	if !ok {
		if len(s.limiters) >= s.maxEntries {
			s.evictLocked(now)
		}
		e = &entry{
			key:   key,
			lim:   rate.NewLimiter(rate.Limit(tokensPerSecond), burst),
			rate:  tokensPerSecond,
			burst: burst,
		}
		e.elem = s.lru.PushFront(e)
		s.limiters[key] = e
	} else {
		if e.rate != tokensPerSecond || e.burst != burst {
			// Policy limits for this key changed since the bucket was created (e.g. a
			// rule's tokens_per_second/burst was edited, or a client moved tiers).
			// Apply them to the live bucket. SetLimit/SetBurst preserve the current
			// token count, so a tightened limit takes effect immediately without
			// silently persisting the stale rate until eviction, and without handing
			// out a fresh burst on every parameter change.
			e.lim.SetLimit(rate.Limit(tokensPerSecond))
			e.lim.SetBurst(burst)
			e.rate = tokensPerSecond
			e.burst = burst
		}
		s.lru.MoveToFront(e.elem)
	}
	lim := e.lim
	s.mu.Unlock()
	return lim.Allow()
}

// Len reports the current number of live buckets. Exposed for tests and ops
// introspection.
func (s *MemoryStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.limiters)
}

// evictLocked frees space when the map is at capacity. Caller holds s.mu.
func (s *MemoryStore) evictLocked(now time.Time) {
	// Phase 1: drop idle (fully refilled) buckets — a re-created limiter also
	// starts full, so dropping these changes nothing behaviorally.
	for k, e := range s.limiters {
		if e.lim.TokensAt(now) >= float64(e.lim.Burst()) {
			s.lru.Remove(e.elem)
			delete(s.limiters, k)
		}
	}
	if len(s.limiters) < s.maxEntries {
		return
	}
	// Phase 2: every remaining bucket is actively rate-limiting (under load or
	// attack). Enforce the hard ceiling by evicting the least-recently-used
	// buckets from the back of the LRU list down to 90% of cap so we don't
	// re-evict on every subsequent insert.
	target := s.maxEntries * 9 / 10
	for len(s.limiters) > target {
		oldest := s.lru.Back()
		if oldest == nil {
			break
		}
		e := oldest.Value.(*entry)
		s.lru.Remove(oldest)
		delete(s.limiters, e.key)
	}
}
