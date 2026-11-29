package ratelimit

import (
	"strconv"
	"sync"
	"testing"
)

func TestStore_AllowsBurstThenBlocks(t *testing.T) {
	s := NewStore()
	// Tiny refill rate so the bucket can't refill within the test; burst=2.
	if !s.Allow("k", 0.001, 2) {
		t.Fatal("1st call must allow")
	}
	if !s.Allow("k", 0.001, 2) {
		t.Fatal("2nd call must allow (burst=2)")
	}
	if s.Allow("k", 0.001, 2) {
		t.Fatal("3rd call must block (burst exhausted)")
	}
}

func TestStore_BoundedUnderDistinctKeys(t *testing.T) {
	const capacity = 128
	s := NewStoreWithCap(capacity)
	// Simulate attacker-controlled key churn (distinct IPs / sessions). The map
	// must not grow without bound (ARCH-3/QUAL-3/SEC-2).
	for i := 0; i < 20*capacity; i++ {
		s.Allow("key-"+strconv.Itoa(i), 1000, 10)
	}
	if got := s.Len(); got > capacity {
		t.Fatalf("limiter map grew to %d, want <= cap %d (eviction not enforced)", got, capacity)
	}
}

func TestStore_ReuseAppliesUpdatedParams(t *testing.T) {
	// A bucket created with one rate/burst must adopt new params when the same
	// key is seen again with different limits — otherwise policy changes (tier
	// upgrade, edited rule) silently do nothing until the bucket is evicted.
	s := NewStore()
	s.Allow("k", 100, 10)
	s.Allow("k", 5, 2) // same key, tightened limits

	s.mu.Lock()
	e := s.limiters["k"]
	s.mu.Unlock()
	if e == nil {
		t.Fatal("entry missing after Allow")
	}
	if e.rate != 5 || e.burst != 2 {
		t.Fatalf("stored params rate=%v burst=%d, want 5/2 (not applied on reuse)", e.rate, e.burst)
	}
	if e.lim.Burst() != 2 {
		t.Fatalf("limiter burst=%d, want 2 (SetBurst not applied)", e.lim.Burst())
	}
	if float64(e.lim.Limit()) != 5 {
		t.Fatalf("limiter limit=%v, want 5 (SetLimit not applied)", float64(e.lim.Limit()))
	}
}

func TestStore_ConcurrentAllowSafe(t *testing.T) {
	s := NewStoreWithCap(64)
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				s.Allow("k-"+strconv.Itoa((id*500+i)%200), 1000, 5)
			}
		}(w)
	}
	wg.Wait()
	if got := s.Len(); got > 64 {
		t.Fatalf("Len=%d after concurrent churn, want <= 64", got)
	}
}

func TestStore_Phase2EvictsLeastRecentlyUsed(t *testing.T) {
	const capacity = 10
	s := NewStoreWithCap(capacity)

	// Fill all 10 active (non-idle) buckets with a tiny refill rate so Phase 1
	// cannot drop any of them.
	for i := 0; i < capacity; i++ {
		s.Allow("k-"+strconv.Itoa(i), 0.0001, 1)
	}
	// Promote k-0 to most-recently-used; k-1 is now least-recently-used.
	s.Allow("k-0", 0.0001, 1)

	// Inserting a new key triggers Phase 2 eviction down to 90% (9), then inserts k-new -> 10.
	s.Allow("k-new", 0.0001, 1)

	s.mu.Lock()
	_, hasK0 := s.limiters["k-0"]
	_, hasK1 := s.limiters["k-1"]
	_, hasNew := s.limiters["k-new"]
	listLen := s.lru.Len()
	mapLen := len(s.limiters)
	s.mu.Unlock()

	if !hasK0 {
		t.Fatal("most-recently-used key k-0 was evicted")
	}
	if hasK1 {
		t.Fatal("least-recently-used key k-1 was not evicted")
	}
	if !hasNew {
		t.Fatal("newly inserted key k-new missing")
	}
	if listLen != mapLen {
		t.Fatalf("lru.Len()=%d != len(limiters)=%d", listLen, mapLen)
	}
}
