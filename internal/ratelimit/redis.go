package ratelimit

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/seanfraserio/rivano-gateway/internal/netsec"
)

// allowBucketLua is an atomic token-bucket evaluated server-side so all
// replicas sharing this Redis enforce one global limit. The wall-clock `now` is
// passed in (ARGV[3]) rather than read via Redis TIME so the algorithm is
// deterministic and testable; bucket state lives in a hash that self-expires
// once it would be fully refilled, keeping idle keys from accumulating.
//
//	KEYS[1] = bucket key
//	ARGV[1] = rate  (tokens/sec)
//	ARGV[2] = burst (capacity)
//	ARGV[3] = now   (unix-ms)
//	ARGV[4] = cost  (tokens to consume)
//	returns 1 if allowed, 0 if denied
const allowBucketLua = `
local rate  = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local now   = tonumber(ARGV[3])
local cost  = tonumber(ARGV[4])

local data = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local tokens = tonumber(data[1])
local ts = tonumber(data[2])
if tokens == nil or ts == nil then
  tokens = burst
  ts = now
end

local elapsed = now - ts
if elapsed < 0 then elapsed = 0 end
tokens = math.min(burst, tokens + (elapsed / 1000.0) * rate)

local allowed = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
end

redis.call('HSET', KEYS[1], 'tokens', tokens, 'ts', math.max(ts, now))
local ttl = 1000
if rate > 0 then ttl = math.min(math.ceil(burst / rate) * 1000 + 1000, 86400000) end
redis.call('PEXPIRE', KEYS[1], ttl)
return allowed
`

// flapWindow suppresses retries against a sick Redis: after a failed call,
// subsequent calls within this window short-circuit to the fail-open/close
// result instead of stacking up timeouts (thundering-herd on a broken Redis).
const flapWindow = time.Second

// RedisStore is a Store backed by a shared Redis token bucket, so N replicas
// enforce one global rate limit instead of N×. Redis errors degrade per
// failOpen: true allows the request (rate limit is defense-in-depth), false
// denies it. Each call is bounded by timeout to protect the request hot path.
type RedisStore struct {
	client    redis.UniversalClient
	script    *redis.Script
	keyPrefix string
	timeout   time.Duration
	failOpen  bool
	now       func() time.Time

	mu         sync.Mutex
	lastFailNs int64
	lastWarnNs int64
	degraded   bool
	gen        uint64
}

// RedisStoreOptions configures a RedisStore built from operator config.
type RedisStoreOptions struct {
	URL              string
	KeyPrefix        string
	OperationTimeout time.Duration
	FailOpen         bool
	TLSConfig        *tls.Config
}

const (
	defaultKeyPrefix = "mcpgw:rl:"
	defaultOpTimeout = 50 * time.Millisecond
)

// NewRedisStore dials Redis from a redis:// or rediss:// URL. The connection is
// lazy; an unreachable Redis at startup does not fail construction — it surfaces
// on the first Allow per failOpen.
func NewRedisStore(opts RedisStoreOptions) (*RedisStore, error) {
	ropts, err := redis.ParseURL(opts.URL)
	if err != nil {
		return nil, fmt.Errorf("rate_limit_store.url: %w", netsec.SanitizeURLError(err))
	}
	if opts.TLSConfig != nil {
		ropts.TLSConfig = opts.TLSConfig
	}
	prefix := opts.KeyPrefix
	if prefix == "" {
		prefix = defaultKeyPrefix
	}
	timeout := opts.OperationTimeout
	if timeout <= 0 {
		timeout = defaultOpTimeout
	}
	return newRedisStoreWithClient(redis.NewClient(ropts), prefix, timeout, opts.FailOpen), nil
}

func newRedisStoreWithClient(client redis.UniversalClient, keyPrefix string, timeout time.Duration, failOpen bool) *RedisStore {
	return &RedisStore{
		client:    client,
		script:    redis.NewScript(allowBucketLua),
		keyPrefix: keyPrefix,
		timeout:   timeout,
		failOpen:  failOpen,
		now:       time.Now,
	}
}

// Close releases the underlying Redis connection pool.
func (r *RedisStore) Close() error { return r.client.Close() }

func (r *RedisStore) Allow(key string, tokensPerSecond float64, burst int) bool {
	now := r.now()
	flapping, gen := r.beforeCall(now)
	if flapping {
		return r.failOpen
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()
	res, err := r.script.Run(ctx, r.client,
		[]string{r.keyPrefix + key},
		tokensPerSecond, burst, now.UnixMilli(), 1,
	).Int()
	if err != nil {
		r.markFailure(gen, err)
		return r.failOpen
	}
	r.markHealthy()
	return res == 1
}

// beforeCall reports whether a recent failure should short-circuit this call
// and returns the current recovery generation so a slow failure cannot override
// a newer recovery.
func (r *RedisStore) beforeCall(now time.Time) (bool, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	flapping := r.lastFailNs != 0 && now.UnixNano()-r.lastFailNs < int64(flapWindow)
	return flapping, r.gen
}

func (r *RedisStore) markFailure(gen uint64, err error) {
	failNow := r.now()
	failNs := failNow.UnixNano()
	r.mu.Lock()
	if gen != r.gen {
		r.mu.Unlock()
		return
	}
	r.lastFailNs = failNs
	warn := !r.degraded || failNs-r.lastWarnNs >= int64(time.Minute)
	if warn {
		r.lastWarnNs = failNs
	}
	r.degraded = true
	r.mu.Unlock()
	if warn {
		slog.Warn("rate-limit store unreachable; degrading per fail_open",
			"store", "redis", "fail_open", r.failOpen, "err", err)
	}
}

func (r *RedisStore) markHealthy() {
	r.mu.Lock()
	r.gen++
	recovered := r.degraded
	r.degraded = false
	r.lastFailNs = 0
	r.mu.Unlock()
	if recovered {
		slog.Info("rate-limit store recovered", "store", "redis")
	}
}
