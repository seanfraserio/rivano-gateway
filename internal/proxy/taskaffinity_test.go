package proxy

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func affinityAt(t *testing.T, capacity int, ttl time.Duration) (*taskAffinity, *time.Time) {
	t.Helper()
	now := time.Date(2026, 7, 8, 12, 0, 0, 0, time.UTC)
	a := newTaskAffinity(capacity, ttl, func() time.Time { return now })
	return a, &now
}

func TestTaskAffinity_PutGet(t *testing.T) {
	a, _ := affinityAt(t, 4, time.Hour)
	a.Put("alice", "t1", "fs")
	if got, ok := a.Get("alice", "t1"); !ok || got != "fs" {
		t.Fatalf("Get(t1)=%q,%v want fs,true", got, ok)
	}
	if _, ok := a.Get("alice", "missing"); ok {
		t.Fatal("Get(missing) should miss")
	}
}

func TestTaskAffinity_ScopesSameTaskIDByPrincipal(t *testing.T) {
	a, _ := affinityAt(t, 4, time.Hour)
	if !a.Put("alice", "shared-task", "fs") {
		t.Fatal("alice initial Put must succeed")
	}
	if !a.Put("bob", "shared-task", "git") {
		t.Fatal("bob must be able to pin the same task ID independently")
	}
	if got, ok := a.Get("alice", "shared-task"); !ok || got != "fs" {
		t.Fatalf("alice Get(shared-task)=%q,%v want fs,true", got, ok)
	}
	if got, ok := a.Get("bob", "shared-task"); !ok || got != "git" {
		t.Fatalf("bob Get(shared-task)=%q,%v want git,true", got, ok)
	}
}

func TestTaskAffinity_TTLExpiry(t *testing.T) {
	a, now := affinityAt(t, 4, time.Hour)
	a.Put("alice", "t1", "fs")
	*now = now.Add(59 * time.Minute)
	if _, ok := a.Get("alice", "t1"); !ok {
		t.Fatal("entry expired before TTL")
	}
	*now = now.Add(2 * time.Minute) // 61m total
	if _, ok := a.Get("alice", "t1"); ok {
		t.Fatal("entry survived past TTL")
	}
}

func TestTaskAffinity_CapacityEvictsOldest(t *testing.T) {
	a, _ := affinityAt(t, 2, time.Hour)
	a.Put("alice", "t1", "a")
	a.Put("alice", "t2", "b")
	a.Get("alice", "t1") // touch t1 → t2 is now least-recently-used
	a.Put("alice", "t3", "c")
	if _, ok := a.Get("alice", "t2"); ok {
		t.Fatal("t2 should have been evicted (LRU)")
	}
	if _, ok := a.Get("alice", "t1"); !ok {
		t.Fatal("t1 was touched and must survive")
	}
	if _, ok := a.Get("alice", "t3"); !ok {
		t.Fatal("t3 was just inserted and must survive")
	}
}

func TestTaskAffinity_FirstWriterWins(t *testing.T) {
	a, _ := affinityAt(t, 2, time.Hour)
	if !a.Put("alice", "t1", "a") {
		t.Fatal("initial Put must succeed")
	}
	// A different upstream cannot steal an unexpired pin.
	if a.Put("alice", "t1", "b") {
		t.Fatal("cross-upstream overwrite of unexpired pin must be refused")
	}
	if got, _ := a.Get("alice", "t1"); got != "a" {
		t.Fatalf("Get(t1)=%q want a (first writer wins)", got)
	}
	// The owning upstream re-announcing its handle refreshes it.
	if !a.Put("alice", "t1", "a") {
		t.Fatal("same-upstream refresh must succeed")
	}
}

func TestTaskAffinity_ExpiredPinCanBeReclaimed(t *testing.T) {
	a, now := affinityAt(t, 2, time.Hour)
	a.Put("alice", "t1", "a")
	*now = now.Add(2 * time.Hour)
	if !a.Put("alice", "t1", "b") {
		t.Fatal("expired pin must be claimable by a new upstream")
	}
	if got, _ := a.Get("alice", "t1"); got != "b" {
		t.Fatalf("Get(t1)=%q want b", got)
	}
}

func TestTaskAffinity_ConcurrentAccess(t *testing.T) {
	a, _ := affinityAt(t, 128, time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				k := fmt.Sprintf("t%d-%d", i, j)
				principal := fmt.Sprintf("p%d", i)
				a.Put(principal, k, "u")
				a.Get(principal, k)
			}
		}(i)
	}
	wg.Wait()
}

func TestTaskAffinity_PurgesExpiredBeforeEvictingActive(t *testing.T) {
	a, now := affinityAt(t, 2, time.Hour)
	a.Put("alice", "old", "u1")
	*now = now.Add(30 * time.Minute)
	a.Put("bob", "active", "u2")
	// Touch old? No, let old expire while active is still valid.
	*now = now.Add(31 * time.Minute) // old is 61m (expired), active is 31m (valid)
	a.Put("carol", "new", "u3")
	if _, ok := a.Get("bob", "active"); !ok {
		t.Fatal("active pin was evicted instead of purging expired entry")
	}
	if _, ok := a.Get("carol", "new"); !ok {
		t.Fatal("new pin missing")
	}
}

func TestTaskAffinity_PerPrincipalCapProtectsOtherTenants(t *testing.T) {
	a, _ := affinityAt(t, 8, time.Hour) // maxPerPrincipal = 2
	a.Put("victim", "v1", "u1")
	a.Put("victim", "v2", "u1")

	// Noisy tenant inserts far more than total capacity.
	for i := 0; i < 20; i++ {
		a.Put("noisy", fmt.Sprintf("n%d", i), "u2")
	}

	// Victim's pins must survive because noisy is capped at 2 entries.
	if _, ok := a.Get("victim", "v1"); !ok {
		t.Fatal("victim v1 was evicted by noisy tenant")
	}
	if _, ok := a.Get("victim", "v2"); !ok {
		t.Fatal("victim v2 was evicted by noisy tenant")
	}
	// Noisy keeps only its 2 most recent pins.
	if _, ok := a.Get("noisy", "n18"); !ok {
		t.Fatal("noisy n18 should be retained")
	}
	if _, ok := a.Get("noisy", "n19"); !ok {
		t.Fatal("noisy n19 should be retained")
	}
	if _, ok := a.Get("noisy", "n0"); ok {
		t.Fatal("noisy n0 should have been evicted by per-principal cap")
	}
}
