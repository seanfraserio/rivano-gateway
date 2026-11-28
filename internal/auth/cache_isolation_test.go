package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

// cheapParsed encodes a syntactically valid argon2id hash with minimal cost
// (m=8 KiB, t=1, p=1) as an ALREADY-PARSED entry, so tests can drive thousands
// of cache-miss scans without paying the production 64 MiB derivation per key.
// It bypasses ParseHash's strength floor deliberately by going through
// swapParsed; production config can never reach this shape.
func cheapParsed(raw string) parsedHash {
	salt := []byte("cheap-test-salt!")
	key := argon2.IDKey([]byte(raw), salt, 1, 8, 1, 32)
	return parsedHash{Memory: 8, Time: 1, Threads: 1, Salt: salt, Key: key, KeyLen: 32}
}

func cheapStore(t *testing.T, ttl time.Duration, keys ...KeyConfig) *KeyStore {
	t.Helper()
	store, err := NewStore(nil, ttl)
	if err != nil {
		t.Fatal(err)
	}
	entries := make([]keyEntry, 0, len(keys))
	for _, k := range keys {
		entries = append(entries, keyEntry{
			ID:        k.ID,
			Hash:      cheapParsed(k.Hash),
			Scopes:    k.Scopes,
			ExpiresAt: k.ExpiresAt,
		})
	}
	store.swapParsed(entries)
	return store
}

func fillAdmissions(store *KeyStore) (release func()) {
	for range cap(store.verifyAdmission) {
		store.verifyAdmission <- struct{}{}
	}
	return func() {
		for range cap(store.verifyAdmission) {
			<-store.verifyAdmission
		}
	}
}

func spray(t *testing.T, store *KeyStore, n int) {
	t.Helper()
	for i := range n {
		if _, err := store.Verify(fmt.Sprintf("unique-invalid-%d", i)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("spray %d err=%v, want ErrInvalid", i, err)
		}
	}
}

func TestPositiveCacheSurvivesInvalidKeySpray(t *testing.T) {
	const raw = "mcpgw_live_valid"
	store := cheapStore(t, time.Minute, KeyConfig{ID: "client-a", Hash: raw})
	if id, err := store.Verify(raw); err != nil || id != "client-a" {
		t.Fatalf("warm id=%q err=%v", id, err)
	}

	spray(t, store, maxCacheEntries+maxNegativeCacheEntries+100)

	if exists, invalid := store.cacheStateForTest(raw); !exists || invalid {
		t.Fatalf("valid key evicted by spray: exists=%v invalid=%v", exists, invalid)
	}
	// With every admission slot taken, only a cache hit can succeed; a miss
	// would return ErrBusy.
	release := fillAdmissions(store)
	defer release()
	before := verifyHashCalls.Load()
	id, err := store.VerifyContext(context.Background(), raw)
	if err != nil || id != "client-a" {
		t.Fatalf("valid key after spray id=%q err=%v, want cache hit", id, err)
	}
	if delta := verifyHashCalls.Load() - before; delta != 0 {
		t.Fatalf("cache hit ran %d argon2 verifications", delta)
	}
}

func TestNegativeCacheStaysBoundedUnderSpray(t *testing.T) {
	const raw = "mcpgw_live_valid"
	store := cheapStore(t, time.Minute, KeyConfig{ID: "client-a", Hash: raw})
	if _, err := store.Verify(raw); err != nil {
		t.Fatal(err)
	}
	for i := range 3*maxNegativeCacheEntries + 7 {
		if _, err := store.Verify(fmt.Sprintf("unique-invalid-%d", i)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("spray %d err=%v", i, err)
		}
		if i%257 == 0 {
			if _, neg := store.cacheLensForTest(); neg > maxNegativeCacheEntries {
				t.Fatalf("negative cache grew to %d (> %d)", neg, maxNegativeCacheEntries)
			}
		}
	}
	pos, neg := store.cacheLensForTest()
	if neg > maxNegativeCacheEntries || neg == 0 {
		t.Fatalf("negative size=%d, want 1..%d", neg, maxNegativeCacheEntries)
	}
	if pos != 1 {
		t.Fatalf("positive size=%d, want 1", pos)
	}
}

func TestExpiredKeyServedFromCacheOnRepeat(t *testing.T) {
	const raw = "mcpgw_live_expired"
	store := cheapStore(t, time.Minute, KeyConfig{
		ID: "client-a", Hash: raw, ExpiresAt: time.Now().Add(-time.Minute),
	})

	before := verifyHashCalls.Load()
	if _, err := store.Verify(raw); !errors.Is(err, ErrExpired) {
		t.Fatalf("first err=%v, want ErrExpired", err)
	}
	if verifyHashCalls.Load()-before == 0 {
		t.Fatal("first call did not scan")
	}

	// Second call must be a cache hit: no scan, and no admission slot needed.
	release := fillAdmissions(store)
	defer release()
	before = verifyHashCalls.Load()
	if _, err := store.VerifyContext(context.Background(), raw); !errors.Is(err, ErrExpired) {
		t.Fatalf("second err=%v, want ErrExpired from cache", err)
	}
	if delta := verifyHashCalls.Load() - before; delta != 0 {
		t.Fatalf("repeat expired key re-scanned: %d argon2 calls", delta)
	}
}

func TestExpiredCacheDoesNotEvictPositiveEntries(t *testing.T) {
	const valid, expired = "mcpgw_live_valid", "mcpgw_live_expired"
	store := cheapStore(t, time.Minute,
		KeyConfig{ID: "ok", Hash: valid},
		KeyConfig{ID: "old", Hash: expired, ExpiresAt: time.Now().Add(-time.Minute)},
	)
	if _, err := store.Verify(valid); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Verify(expired); !errors.Is(err, ErrExpired) {
		t.Fatalf("err=%v, want ErrExpired", err)
	}
	spray(t, store, maxNegativeCacheEntries+50)
	if exists, invalid := store.cacheStateForTest(valid); !exists || invalid {
		t.Fatalf("positive entry lost: exists=%v invalid=%v", exists, invalid)
	}
}

func TestExpiredNegativeEntryLapsesAfterTTL(t *testing.T) {
	const raw = "mcpgw_live_expired"
	store := cheapStore(t, 30*time.Millisecond, KeyConfig{
		ID: "client-a", Hash: raw, ExpiresAt: time.Now().Add(-time.Minute),
	})
	if _, err := store.Verify(raw); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	before := verifyHashCalls.Load()
	if _, err := store.Verify(raw); !errors.Is(err, ErrExpired) {
		t.Fatalf("err=%v, want ErrExpired", err)
	}
	if verifyHashCalls.Load()-before == 0 {
		t.Fatal("lapsed negative entry was served instead of rescanning")
	}
}

func TestExpiredKeyNotCachedWhenCacheDisabled(t *testing.T) {
	const raw = "mcpgw_live_expired"
	store := cheapStore(t, 0, KeyConfig{
		ID: "client-a", Hash: raw, ExpiresAt: time.Now().Add(-time.Minute),
	})
	for i := range 2 {
		before := verifyHashCalls.Load()
		if _, err := store.Verify(raw); !errors.Is(err, ErrExpired) {
			t.Fatalf("call %d err=%v", i, err)
		}
		if verifyHashCalls.Load()-before == 0 {
			t.Fatalf("call %d served from disabled cache", i)
		}
	}
	if pos, neg := store.cacheLensForTest(); pos != 0 || neg != 0 {
		t.Fatalf("cacheTTL<=0 stored entries: pos=%d neg=%d", pos, neg)
	}
}

func TestSwapClearsBothCaches(t *testing.T) {
	const valid, expired, invalid = "k_valid", "k_expired", "k_invalid"
	keys := []KeyConfig{
		{ID: "ok", Hash: valid},
		{ID: "old", Hash: expired, ExpiresAt: time.Now().Add(-time.Minute)},
	}
	store := cheapStore(t, time.Minute, keys...)
	if _, err := store.Verify(valid); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Verify(expired); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	if _, err := store.Verify(invalid); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if pos, neg := store.cacheLensForTest(); pos != 1 || neg != 2 {
		t.Fatalf("before swap pos=%d neg=%d, want 1/2", pos, neg)
	}
	// Re-publish the same parsed entries (Swap re-parses keys from config and
	// would reject these deliberately-cheap costs; see cheapStore).
	store.swapParsed([]keyEntry{
		{ID: "ok", Hash: cheapParsed(valid)},
		{ID: "old", Hash: cheapParsed(expired), ExpiresAt: time.Now().Add(-time.Minute)},
	})
	if pos, neg := store.cacheLensForTest(); pos != 0 || neg != 0 {
		t.Fatalf("after swap pos=%d neg=%d, want 0/0", pos, neg)
	}
}

func TestPositiveCacheBoundedAtCapEvictsOnlyOnPositiveInsert(t *testing.T) {
	store := cheapStore(t, time.Minute, KeyConfig{ID: "a", Hash: "x"})
	now := time.Now()
	for i := range maxCacheEntries + 10 {
		var k [32]byte
		k[0], k[1], k[2] = byte(i), byte(i>>8), 1
		store.remember(store.keys.Load(), k, cacheEntry{ID: "a", ValidTill: now.Add(time.Minute)})
	}
	pos, neg := store.cacheLensForTest()
	if pos != maxCacheEntries || neg != 0 {
		t.Fatalf("pos=%d neg=%d, want %d/0", pos, neg, maxCacheEntries)
	}
	// Overwriting an existing key at the cap must not evict anything.
	var k [32]byte
	k[2] = 1
	store.remember(store.keys.Load(), k, cacheEntry{ID: "a", ValidTill: now.Add(time.Minute)})
	if pos, _ := store.cacheLensForTest(); pos != maxCacheEntries {
		t.Fatalf("overwrite changed positive size to %d", pos)
	}
}

func TestNegativeInsertAtCapNeverTouchesPositive(t *testing.T) {
	store := cheapStore(t, time.Minute, KeyConfig{ID: "a", Hash: "x"})
	now := time.Now()
	var pk [32]byte
	pk[31] = 0xff
	store.remember(store.keys.Load(), pk, cacheEntry{ID: "a", ValidTill: now.Add(time.Minute)})
	for i := range 2*maxNegativeCacheEntries + 5 {
		var k [32]byte
		k[0], k[1], k[2] = byte(i), byte(i>>8), 2
		store.rememberNegative(store.keys.Load(), k, ErrInvalid, now.Add(time.Minute))
	}
	pos, neg := store.cacheLensForTest()
	if pos != 1 || neg == 0 || neg > maxNegativeCacheEntries {
		t.Fatalf("pos=%d neg=%d", pos, neg)
	}
}

// A verification that scanned the key set before a Swap must not cache its
// result afterwards: a key revoked by the Swap would otherwise keep
// authenticating from cache for a full cacheTTL.
func TestStaleScanResultNotCachedAfterSwap(t *testing.T) {
	const revoked = "k_revoked"
	store := cheapStore(t, time.Minute, KeyConfig{ID: "gone", Hash: revoked})
	scanned := store.keys.Load() // key set an in-flight verification scanned
	if err := store.Swap(nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	k := sha256.Sum256([]byte(revoked))
	store.remember(scanned, k, cacheEntry{ID: "gone", ValidTill: now.Add(time.Minute)})
	store.rememberNegative(scanned, sha256.Sum256([]byte("x")), ErrInvalid, now.Add(time.Minute))
	if pos, neg := store.cacheLensForTest(); pos != 0 || neg != 0 {
		t.Fatalf("stale scan cached: pos=%d neg=%d, want 0/0", pos, neg)
	}
	if _, err := store.Verify(revoked); !errors.Is(err, ErrInvalid) {
		t.Fatalf("revoked key after swap: err=%v, want ErrInvalid", err)
	}
}
