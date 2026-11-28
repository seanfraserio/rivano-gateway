package toolindex

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func countingListServer(t *testing.T, body string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s, &hits
}

// CacheableResult (SEP-2549): cacheScope:"private" means shared intermediaries
// MUST NOT cache the response. The gateway's tool index is a shared cache, so
// a private tools/list is excluded from it (that upstream effectively falls
// back to passthrough); public lists still merge.
func TestRefresher_PrivateCacheScopeExcludedFromSharedIndex(t *testing.T) {
	private, _ := countingListServer(t,
		`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":60000,"cacheScope":"private","tools":[{"name":"secret_tool"}]}}`)
	public, _ := countingListServer(t,
		`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":60000,"cacheScope":"public","tools":[{"name":"open_tool"}]}}`)

	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{
		{Name: "priv", URL: private.URL},
		{Name: "pub", URL: public.URL},
	}, time.Hour)

	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatalf("RefreshOnce: %v", err)
	}
	if idx.Len() != 1 {
		t.Fatalf("idx.Len()=%d, want 1 (private upstream excluded)", idx.Len())
	}
	for _, hit := range idx.Search("secret_tool", 5) {
		if hit.Name == "secret_tool" {
			t.Fatalf("private tool leaked into shared index: %+v", hit)
		}
	}
	stats := r.Stats()
	if len(stats.PrivateUpstreams) != 1 || stats.PrivateUpstreams[0] != "priv" {
		t.Fatalf("Stats.PrivateUpstreams=%v, want [priv]", stats.PrivateUpstreams)
	}
}

// ttlMs shorter than the configured interval must win: the upstream is
// refetched on the ttl cadence, not the slower interval. A ttl longer than
// the interval must NOT slow the configured cadence down.
func TestRefresher_TTLGovernsPerUpstreamFreshness(t *testing.T) {
	fast, fastHits := countingListServer(t,
		`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":5000,"cacheScope":"public","tools":[{"name":"fast_tool"}]}}`)
	slow, slowHits := countingListServer(t,
		`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":86400000,"cacheScope":"public","tools":[{"name":"slow_tool"}]}}`)

	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{
		{Name: "fast", URL: fast.URL},
		{Name: "slow", URL: slow.URL},
	}, time.Minute)
	frozen := time.Date(2026, 7, 8, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return frozen }

	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if idx.Len() != 2 {
		t.Fatalf("idx.Len()=%d, want 2", idx.Len())
	}

	// 6s later: fast's 5s ttl elapsed → refetch; slow (ttl 24h, capped by the
	// 60s interval) is still fresh → served from cache, no fetch, tools kept.
	frozen = frozen.Add(6 * time.Second)
	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := fastHits.Load(); got != 2 {
		t.Fatalf("fast hits=%d, want 2 (ttl 5s < 6s elapsed)", got)
	}
	if got := slowHits.Load(); got != 1 {
		t.Fatalf("slow hits=%d, want 1 (still fresh)", got)
	}
	if idx.Len() != 2 {
		t.Fatalf("idx.Len()=%d after partial refresh, want 2 (fresh upstream's tools retained)", idx.Len())
	}

	// 61s after start: the 60s interval caps slow's 24h ttl → refetch.
	frozen = frozen.Add(56 * time.Second)
	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := slowHits.Load(); got != 2 {
		t.Fatalf("slow hits=%d, want 2 (interval caps ttl)", got)
	}
}

// The refresh loop must wake for the earliest per-upstream deadline, not
// sleep a full interval past a short ttl.
func TestRefresher_NextDelayHonorsShortestTTL(t *testing.T) {
	fast, _ := countingListServer(t,
		`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":5000,"cacheScope":"public","tools":[{"name":"fast_tool"}]}}`)
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "fast", URL: fast.URL}}, time.Hour)
	frozen := time.Date(2026, 7, 8, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return frozen }

	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := r.nextDelay(); d > 5*time.Second {
		t.Fatalf("nextDelay=%v, want <= 5s (ttlMs 5000)", d)
	}
	if d := r.nextDelay(); d < time.Second {
		t.Fatalf("nextDelay=%v, want >= 1s floor", d)
	}
}

// Legacy upstreams (no ttlMs/cacheScope) keep exactly the configured cadence.
func TestRefresher_LegacyListKeepsIntervalCadence(t *testing.T) {
	legacy, hits := countingListServer(t,
		`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"old_tool"}]}}`)
	idx := New()
	r := NewRefresher(idx, []UpstreamSpec{{Name: "legacy", URL: legacy.URL}}, time.Minute)
	frozen := time.Date(2026, 7, 8, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return frozen }

	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	frozen = frozen.Add(30 * time.Second) // < interval → fresh
	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("hits=%d, want 1 (interval not yet elapsed)", got)
	}
	if d := r.nextDelay(); d > 30*time.Second {
		t.Fatalf("nextDelay=%v, want <= remaining 30s", d)
	}
	frozen = frozen.Add(31 * time.Second) // past interval
	if err := r.RefreshOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("hits=%d, want 2 (interval elapsed)", got)
	}
}

// The 1s anti-busy-loop floor must not override a deliberately short
// configured interval — flooring 30ms up to 1s silently slows the operator's
// cadence and makes Start-loop timing unpredictable.
func TestRefresher_NextDelayFloorNeverExceedsInterval(t *testing.T) {
	idx := New()
	r := NewRefresher(idx, nil, 30*time.Millisecond)
	if d := r.nextDelay(); d != 30*time.Millisecond {
		t.Fatalf("nextDelay=%v, want 30ms (floor must not exceed configured interval)", d)
	}
}
