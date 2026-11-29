package ratelimit

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

// newTestRedisStore spins an in-process miniredis (real Lua, no Docker) and a
// RedisStore pointed at it with a frozen clock so refill is deterministic.
func newTestRedisStore(t *testing.T, failOpen bool) (*RedisStore, *miniredis.Miniredis, *time.Time) {
	t.Helper()
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })

	clock := time.Unix(1_000_000, 0)
	s := newRedisStoreWithClient(client, "test:", 200*time.Millisecond, failOpen)
	s.now = func() time.Time { return clock }
	return s, mr, &clock
}

func TestRedisStore_AllowsWithinBudget(t *testing.T) {
	s, _, _ := newTestRedisStore(t, true)
	for i := 0; i < 5; i++ {
		if !s.Allow("k", 100, 5) {
			t.Fatalf("call %d: want allowed within burst", i)
		}
	}
}

func TestRedisStore_DeniesAfterBurst(t *testing.T) {
	s, _, _ := newTestRedisStore(t, true)
	// Negligible refill rate, frozen clock: exactly burst tokens then denied.
	for i := 0; i < 3; i++ {
		if !s.Allow("k", 0.0001, 3) {
			t.Fatalf("call %d: want allowed", i)
		}
	}
	if s.Allow("k", 0.0001, 3) {
		t.Fatal("4th call: want denied after burst exhausted")
	}
}

func TestRedisStore_RefillsOverTime(t *testing.T) {
	s, _, clock := newTestRedisStore(t, true)
	// burst 1, 10 tokens/sec → one token every 100ms.
	if !s.Allow("k", 10, 1) {
		t.Fatal("first call: want allowed")
	}
	if s.Allow("k", 10, 1) {
		t.Fatal("immediate second call: want denied (bucket empty)")
	}
	*clock = clock.Add(200 * time.Millisecond) // enough to refill > 1 token
	if !s.Allow("k", 10, 1) {
		t.Fatal("after refill window: want allowed again")
	}
}

func TestRedisStore_SharedAcrossInstances(t *testing.T) {
	s1, mr, clock := newTestRedisStore(t, true)
	// Second store = a different replica pointing at the same Redis + same clock.
	c2 := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = c2.Close() })
	s2 := newRedisStoreWithClient(c2, "test:", 200*time.Millisecond, true)
	s2.now = func() time.Time { return *clock }

	// burst 3 shared: any mix of the two replicas yields exactly 3 allows.
	allows := 0
	for _, s := range []*RedisStore{s1, s2, s1, s2, s1, s2} {
		if s.Allow("shared", 0.0001, 3) {
			allows++
		}
	}
	if allows != 3 {
		t.Fatalf("shared allows = %d, want 3 (global limit across replicas)", allows)
	}
}

func TestRedisStore_FailOpenOnUnreachable(t *testing.T) {
	s, mr, _ := newTestRedisStore(t, true)
	mr.Close() // Redis now unreachable
	if !s.Allow("k", 100, 5) {
		t.Fatal("fail_open=true: want allowed when Redis is unreachable")
	}
}

func TestRedisStore_FailCloseWhenConfigured(t *testing.T) {
	s, mr, _ := newTestRedisStore(t, false)
	mr.Close()
	if s.Allow("k", 100, 5) {
		t.Fatal("fail_open=false: want denied when Redis is unreachable")
	}
}

type funcHook struct {
	onProcess func(ctx context.Context, cmd redis.Cmder, next redis.ProcessHook) error
}

func (h *funcHook) DialHook(next redis.DialHook) redis.DialHook { return next }
func (h *funcHook) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		return h.onProcess(ctx, cmd, next)
	}
}
func (h *funcHook) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func TestRedisStore_FlapWindowUsesPostFailureTime(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)

	var mu sync.Mutex
	clock := time.Unix(1_000_000, 0)
	var calls atomic.Int32

	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	client.AddHook(&funcHook{
		onProcess: func(ctx context.Context, cmd redis.Cmder, next redis.ProcessHook) error {
			calls.Add(1)
			mu.Lock()
			clock = clock.Add(1500 * time.Millisecond) // simulate OperationTimeout >= flapWindow (1s)
			mu.Unlock()
			return errors.New("simulated timeout")
		},
	})

	s := newRedisStoreWithClient(client, "test:", 1500*time.Millisecond, true)
	s.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}

	if !s.Allow("k", 10, 5) {
		t.Fatal("first call: want fail-open allow")
	}
	// Advance slightly (still well inside flapWindow relative to post-failure timestamp).
	mu.Lock()
	clock = clock.Add(200 * time.Millisecond)
	mu.Unlock()

	if !s.Allow("k", 10, 5) {
		t.Fatal("second call: want fail-open allow via flapWindow")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("Redis calls = %d, want 1 (flapWindow must be measured from post-failure time)", got)
	}
}

func TestRedisStore_StaleFailureDoesNotOverrideRecovery(t *testing.T) {
	mr, err := miniredis.Run()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mr.Close)

	slowStarted := make(chan struct{})
	releaseSlow := make(chan struct{})
	var slowOnce sync.Once
	var mu sync.Mutex
	clock := time.Unix(1_000_000, 0)

	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = client.Close() })
	client.AddHook(&funcHook{
		onProcess: func(ctx context.Context, cmd redis.Cmder, next redis.ProcessHook) error {
			args := cmd.Args()
			// KEYS[1] is the 3rd arg of EVALSHA/EVAL (cmd, sha/script, numkeys, key, ...).
			if len(args) >= 4 && args[3] == "test:slow" {
				slowOnce.Do(func() { close(slowStarted) })
				<-releaseSlow
				return errors.New("stale slow timeout")
			}
			return next(ctx, cmd)
		},
	})

	s := newRedisStoreWithClient(client, "test:", 2*time.Second, true)
	s.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}

	// Start slow call that will fail after a newer call succeeds.
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		_ = s.Allow("slow", 10, 1)
	}()
	<-slowStarted

	// Newer call succeeds -> calls markHealthy(), advancing recovery generation.
	if !s.Allow("fast", 0.0001, 1) {
		t.Fatal("fast call: want allowed (burst 1)")
	}

	// Now let the stale slow call finish and fail.
	close(releaseSlow)
	<-slowDone

	s.mu.Lock()
	degraded := s.degraded
	lastFailNs := s.lastFailNs
	s.mu.Unlock()
	if degraded || lastFailNs != 0 {
		t.Fatalf("stale failure flipped recovery state: degraded=%v lastFailNs=%d", degraded, lastFailNs)
	}

	// Verify next call actually hits Redis (denies since burst=1 was consumed) instead of flapping.
	if s.Allow("fast", 0.0001, 1) {
		t.Fatal("subsequent call should hit Redis and deny exhausted bucket, not short-circuit as degraded")
	}
}

func TestRedisStore_BackwardClockSkewDoesNotRefill(t *testing.T) {
	s1, mr, clock1 := newTestRedisStore(t, true)
	c2 := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = c2.Close() })
	s2 := newRedisStoreWithClient(c2, "test:", 200*time.Millisecond, true)
	clock2 := clock1.Add(-500 * time.Millisecond) // 500ms behind replica 1
	s2.now = func() time.Time { return clock2 }

	// Replica 1 drains burst=1 at T.
	if !s1.Allow("skew", 10, 1) {
		t.Fatal("replica 1 initial call: want allowed")
	}
	// Replica 2 runs with backward-skewed clock (T - 500ms); denied and must not pull ts backward.
	if s2.Allow("skew", 10, 1) {
		t.Fatal("replica 2 skewed call: want denied")
	}
	// Replica 1 runs again at T (0 real elapsed time); must still be denied.
	if s1.Allow("skew", 10, 1) {
		t.Fatal("replica 1 follow-up at same timestamp T: want denied (backward clock skew must not refill)")
	}
}

func TestNewRedisStore_SanitizesParseURLError(t *testing.T) {
	const secret = "super-secret-redis-pass"
	_, err := NewRedisStore(RedisStoreOptions{
		URL: "redis://default:" + secret + "@redis.example.com:badport/0",
	})
	if err == nil {
		t.Fatal("expected ParseURL error for invalid port")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked Redis password: %v", err)
	}
}

func TestRedisStore_ClampsTTLForTinyRate(t *testing.T) {
	s, mr, _ := newTestRedisStore(t, false)
	// Tiny rate would overflow burst/rate to huge/inf without clamping.
	if !s.Allow("tiny-rate", 1e-320, 10) {
		t.Fatal("Allow with tiny rate failed (fail_open=false); PEXPIRE likely errored")
	}
	ttl := mr.TTL("test:tiny-rate")
	if ttl <= 0 || ttl > 24*time.Hour {
		t.Fatalf("TTL=%v, want (0, 24h]", ttl)
	}
}
