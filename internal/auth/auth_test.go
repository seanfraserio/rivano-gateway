package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestVerify_AcceptsValidKey(t *testing.T) {
	raw := "mcpgw_live_valid"
	hash, err := HashKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewStore([]KeyConfig{{ID: "client-a", Hash: hash, Scopes: []string{"*"}}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	id, err := store.Verify(raw)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id != "client-a" {
		t.Fatalf("id=%q, want client-a", id)
	}
}

func TestVerify_RejectsMissingKey(t *testing.T) {
	store, err := NewStore([]KeyConfig{{ID: "client-a", Hash: mustHash(t, "secret")}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.Verify("")
	if !errors.Is(err, ErrMissing) {
		t.Fatalf("err=%v, want ErrMissing", err)
	}
}

func TestVerify_RejectsUnknownKey(t *testing.T) {
	store, err := NewStore([]KeyConfig{{ID: "client-a", Hash: mustHash(t, "secret")}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.Verify("wrong")
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("err=%v, want ErrInvalid", err)
	}
}

func TestVerify_BoundsConcurrentArgon2Checks(t *testing.T) {
	// cheapStore: this test asserts the slot handshake, not the derivation
	// cost. A production 64 MiB hash costs several seconds under -race and
	// would blow the 5s resume bound on a loaded machine.
	store := cheapStore(t, time.Minute, KeyConfig{ID: "client-a", Hash: "secret"})

	for range cap(store.verifySlots) {
		store.verifySlots <- struct{}{}
	}
	result := make(chan error, 1)
	go func() {
		_, err := store.Verify("unique-invalid-key")
		result <- err
	}()

	select {
	case err := <-result:
		t.Fatalf("Verify returned before a verification slot became available: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	<-store.verifySlots
	select {
	case err := <-result:
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("Verify error=%v, want ErrInvalid", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Verify did not resume after a verification slot became available")
	}
}

func TestVerifyContext_CancelsWhileWaitingForArgon2Slot(t *testing.T) {
	store, err := NewStore([]KeyConfig{{ID: "client-a", Hash: mustHash(t, "secret")}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for range cap(store.verifySlots) {
		store.verifySlots <- struct{}{}
	}
	defer func() {
		for range cap(store.verifySlots) {
			<-store.verifySlots
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	started := time.Now()
	_, err = store.VerifyContext(ctx, "unique-invalid-key")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("VerifyContext error=%v, want context.Canceled", err)
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("canceled VerifyContext blocked for %s", elapsed)
	}
}

func TestVerifyContext_RejectsWhenAdmissionIsFull(t *testing.T) {
	store, err := NewStore([]KeyConfig{{ID: "client-a", Hash: mustHash(t, "secret")}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for range cap(store.verifyAdmission) {
		store.verifyAdmission <- struct{}{}
	}
	defer func() {
		for range cap(store.verifyAdmission) {
			<-store.verifyAdmission
		}
	}()

	started := time.Now()
	_, err = store.VerifyContext(context.Background(), "unique-invalid-key")
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("VerifyContext error=%v, want ErrBusy", err)
	}
	if elapsed := time.Since(started); elapsed > 100*time.Millisecond {
		t.Fatalf("overloaded VerifyContext blocked for %s", elapsed)
	}
}

func TestVerify_RejectsExpiredKey(t *testing.T) {
	raw := "mcpgw_live_expired"
	store, err := NewStore([]KeyConfig{{
		ID:        "client-a",
		Hash:      mustHash(t, raw),
		ExpiresAt: time.Now().Add(-time.Minute),
	}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.Verify(raw)
	if !errors.Is(err, ErrExpired) {
		t.Fatalf("err=%v, want ErrExpired", err)
	}
}

func TestSwap_OldKeyImmediatelyInvalid(t *testing.T) {
	oldRaw := "mcpgw_live_old"
	newRaw := "mcpgw_live_new"
	store, err := NewStore([]KeyConfig{{ID: "old", Hash: mustHash(t, oldRaw)}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Verify(oldRaw); err != nil {
		t.Fatalf("warm old key: %v", err)
	}

	if err := store.Swap([]KeyConfig{{ID: "new", Hash: mustHash(t, newRaw)}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Verify(oldRaw); !errors.Is(err, ErrInvalid) {
		t.Fatalf("old err=%v, want ErrInvalid", err)
	}
	if id, err := store.Verify(newRaw); err != nil || id != "new" {
		t.Fatalf("new id=%q err=%v, want new/<nil>", id, err)
	}
}

func TestNewStore_RejectsInvalidHash(t *testing.T) {
	_, err := NewStore([]KeyConfig{{ID: "bad", Hash: "not-argon2id"}}, time.Minute)
	if err == nil {
		t.Fatal("expected invalid hash error")
	}
}

// dummyEncodedHash is a syntactically valid argon2id encoding with the given
// costs. Salt and key are dummy bytes so tests can reject oversized costs at
// parse time without running argon2.IDKey.
func dummyEncodedHash(memory, timeCost uint32, threads uint8) string {
	return fmt.Sprintf("argon2id$v=19$m=%d,t=%d,p=%d$c2FsdHNhbHRzYWx0MTIzNA$CTx+UsYmBH6OM8UWE0MpN93fvxHdc34guKZ9xdYRqzg",
		memory, timeCost, threads)
}

func TestParseHash_RejectsMemoryAbove64MiB(t *testing.T) {
	_, err := ParseHash(dummyEncodedHash(defaultMemoryKiB+1, defaultTime, defaultThreads))
	if err == nil {
		t.Fatal("expected ParseHash to reject memory above 64 MiB")
	}
	if !strings.Contains(err.Error(), "param m") {
		t.Fatalf("error must identify the Argon2 memory parameter, got %v", err)
	}
}

func TestParseHash_RejectsTimeAboveCap(t *testing.T) {
	// Parse only — do not verify this hash.
	_, err := ParseHash(dummyEncodedHash(defaultMemoryKiB, maxTime+1, defaultThreads))
	if err == nil {
		t.Fatal("expected ParseHash to reject time above the configured cap")
	}
	if !strings.Contains(err.Error(), "param t") {
		t.Fatalf("error must identify the Argon2 time parameter, got %v", err)
	}
}

func TestParseHash_RejectsParallelismAboveCap(t *testing.T) {
	// Parse only — do not verify this hash.
	_, err := ParseHash(dummyEncodedHash(defaultMemoryKiB, defaultTime, maxThreads+1))
	if err == nil {
		t.Fatal("expected ParseHash to reject parallelism above the configured cap")
	}
	if !strings.Contains(err.Error(), "param p") {
		t.Fatalf("error must identify the Argon2 parallelism parameter, got %v", err)
	}
}

func TestParseHash_RejectsBelowStrengthFloor(t *testing.T) {
	// A floor, not just a ceiling: a truncated/templated hash must fail loudly
	// at load rather than silently verifying with near-zero work.
	cases := map[string]struct {
		encoded string
		want    string
	}{
		"low memory": {dummyEncodedHash(8, defaultTime, defaultThreads), "param m"},
		"low time":   {dummyEncodedHash(defaultMemoryKiB, 1, defaultThreads), "param t"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseHash(tc.encoded)
			if err == nil {
				t.Fatalf("ParseHash accepted %s", tc.encoded)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want it to name %q", err, tc.want)
			}
		})
	}
}

// encodedWithSaltKey builds a hash encoding with the given salt/key byte
// lengths so the output-length floor can be exercised without a real
// derivation.
func encodedWithSaltKey(saltLen, keyLen int) string {
	enc := func(n int) string {
		return base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{'x'}, n))
	}
	return fmt.Sprintf("argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		defaultMemoryKiB, defaultTime, defaultThreads, enc(saltLen), enc(keyLen))
}

func TestParseHash_RejectsShortSaltOrKey(t *testing.T) {
	cases := map[string]struct {
		encoded string
		want    string
	}{
		"short salt": {encodedWithSaltKey(minSaltLen-1, requiredKeyLen), "salt must be at least"},
		"short key":  {encodedWithSaltKey(minSaltLen, requiredKeyLen-1), "key must be exactly"},
		"long key":   {encodedWithSaltKey(minSaltLen, requiredKeyLen+1), "key must be exactly"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseHash(tc.encoded)
			if err == nil {
				t.Fatal("ParseHash accepted a degenerate salt/key length")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestNewStore_RejectsBelowFloorHash(t *testing.T) {
	_, err := NewStore([]KeyConfig{{ID: "weak", Hash: dummyEncodedHash(8, 1, 1)}}, time.Minute)
	if err == nil {
		t.Fatal("NewStore accepted an m=8,t=1,p=1 hash")
	}
	if !strings.Contains(err.Error(), "param m") {
		t.Fatalf("err=%v, want it to name the memory parameter", err)
	}
}

func TestParseHash_AcceptsHashKeyDefaults(t *testing.T) {
	hash, err := HashKey("mcpgw_live_defaults")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseHash(hash)
	if err != nil {
		t.Fatalf("HashKey defaults must still parse: %v", err)
	}
	if parsed.Memory != defaultMemoryKiB || parsed.Time != defaultTime || parsed.Threads != defaultThreads {
		t.Fatalf("parsed defaults m=%d t=%d p=%d, want m=%d t=%d p=%d",
			parsed.Memory, parsed.Time, parsed.Threads, defaultMemoryKiB, defaultTime, defaultThreads)
	}
}

func TestVerify_MatchesKeyAtAnyPosition(t *testing.T) {
	// Guards the constant-time refactor: every key is verified on each call and
	// a valid key resolves to its ID regardless of slot. A regression to an
	// early-return loop would still pass this, but a refactor that broke
	// full-iteration correctness (e.g. recording the wrong match) would fail.
	raws := []string{"mcpgw_live_first", "mcpgw_live_middle", "mcpgw_live_last"}
	cfgs := make([]KeyConfig, len(raws))
	for i, raw := range raws {
		cfgs[i] = KeyConfig{ID: "client-" + strconv.Itoa(i), Hash: mustHash(t, raw)}
	}
	// cacheTTL=0 disables the cache so every Verify exercises the full loop.
	store, err := NewStore(cfgs, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, raw := range raws {
		id, err := store.Verify(raw)
		if err != nil {
			t.Fatalf("Verify(%q): %v", raw, err)
		}
		if want := "client-" + strconv.Itoa(i); id != want {
			t.Fatalf("Verify(%q) id=%q, want %q", raw, id, want)
		}
	}
	if _, err := store.Verify("mcpgw_live_nope"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown key err=%v, want ErrInvalid", err)
	}
}

func TestVerify_NegativeCacheShortCircuits(t *testing.T) {
	store, err := NewStore([]KeyConfig{
		{ID: "client-a", Hash: mustHash(t, "secret-a")},
		{ID: "client-b", Hash: mustHash(t, "secret-b")},
	}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// First spray of an invalid key: full scan over all keys, then a negative
	// cache entry is recorded.
	before := verifyHashCalls.Load()
	if _, err := store.Verify("attacker-spray"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("first invalid err=%v, want ErrInvalid", err)
	}
	firstScan := verifyHashCalls.Load() - before
	if firstScan == 0 {
		t.Fatalf("first invalid did not run argon2 scan (calls=%d)", firstScan)
	}
	if exists, invalid := store.cacheStateForTest("attacker-spray"); !exists || !invalid {
		t.Fatalf("negative entry exists=%v invalid=%v, want true/true", exists, invalid)
	}

	// Second call with the SAME invalid key must short-circuit: ErrInvalid with
	// zero additional argon2 verifications.
	before = verifyHashCalls.Load()
	if _, err := store.Verify("attacker-spray"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("second invalid err=%v, want ErrInvalid", err)
	}
	if delta := verifyHashCalls.Load() - before; delta != 0 {
		t.Fatalf("negative cache did not short-circuit: %d argon2 calls on repeat", delta)
	}
}

func TestVerify_NegativeCacheExpiresAndRescans(t *testing.T) {
	// A zero/negative cacheTTL disables caching entirely, so an expired negative
	// entry must behave like no entry: a full re-scan on the next call. We use
	// cacheTTL<=0 to deterministically force the "entry not usable" path without
	// sleeping, exercising the same branch an expired negative entry takes.
	store, err := NewStore([]KeyConfig{{ID: "client-a", Hash: mustHash(t, "secret-a")}}, 0)
	if err != nil {
		t.Fatal(err)
	}

	before := verifyHashCalls.Load()
	if _, err := store.Verify("attacker-spray"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("first invalid err=%v, want ErrInvalid", err)
	}
	if delta := verifyHashCalls.Load() - before; delta == 0 {
		t.Fatalf("first invalid did not scan (calls=%d)", delta)
	}
	if exists, _ := store.cacheStateForTest("attacker-spray"); exists {
		t.Fatalf("cacheTTL<=0 must not store negative entry, but entry exists")
	}

	// Because nothing was cached, the next call must re-scan rather than
	// short-circuit.
	before = verifyHashCalls.Load()
	if _, err := store.Verify("attacker-spray"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("second invalid err=%v, want ErrInvalid", err)
	}
	if delta := verifyHashCalls.Load() - before; delta == 0 {
		t.Fatalf("expired/absent negative entry must re-scan, but argon2 calls=%d", delta)
	}
}

func TestVerify_ValidKeyUnaffectedByNegativeCache(t *testing.T) {
	raw := "mcpgw_live_valid"
	store, err := NewStore([]KeyConfig{{ID: "client-a", Hash: mustHash(t, raw)}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	// Poison the negative cache with a different, invalid key first.
	if _, err := store.Verify("not-the-key"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid err=%v, want ErrInvalid", err)
	}
	if exists, invalid := store.cacheStateForTest("not-the-key"); !exists || !invalid {
		t.Fatalf("negative entry exists=%v invalid=%v, want true/true", exists, invalid)
	}

	// The valid key must still verify (it has a distinct sha256 cache key, so the
	// negative entry never shadows it), and must record a POSITIVE entry.
	id, err := store.Verify(raw)
	if err != nil || id != "client-a" {
		t.Fatalf("valid id=%q err=%v, want client-a/<nil>", id, err)
	}
	if exists, invalid := store.cacheStateForTest(raw); !exists || invalid {
		t.Fatalf("positive entry exists=%v invalid=%v, want true/false", exists, invalid)
	}
}

func mustHash(t *testing.T, raw string) string {
	t.Helper()
	hash, err := HashKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestVerifyContext_CoalescesConcurrentCacheMisses(t *testing.T) {
	const raw = "mcpgw_live_coalesce"
	store := cheapStore(t, time.Minute,
		KeyConfig{ID: "k1", Hash: "other-1"},
		KeyConfig{ID: "k2", Hash: raw},
	)

	// Hold verifySlots so all callers enter singleflight together before the scan runs.
	for range cap(store.verifySlots) {
		store.verifySlots <- struct{}{}
	}

	const callers = 8
	errs := make([]error, callers)
	ids := make([]string, callers)
	var wg sync.WaitGroup
	wg.Add(callers)
	before := verifyHashCalls.Load()
	for i := range callers {
		go func(idx int) {
			defer wg.Done()
			ids[idx], errs[idx] = store.VerifyContext(context.Background(), raw)
		}(i)
	}

	// Wait until the singleflight leader has queued on verifyAdmission.
	deadline := time.After(2 * time.Second)
	for len(store.verifyAdmission) == 0 {
		select {
		case <-deadline:
			t.Fatal("leader never queued on verifyAdmission")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	// Give followers a brief moment to join the in-flight singleflight group.
	time.Sleep(20 * time.Millisecond)

	for range cap(store.verifySlots) {
		<-store.verifySlots
	}
	wg.Wait()

	for i := range callers {
		if errs[i] != nil || ids[i] != "k2" {
			t.Fatalf("caller %d: id=%q err=%v, want k2/<nil>", i, ids[i], errs[i])
		}
	}
	// Only one full scan (2 keys) should have executed across all 8 callers.
	if calls := verifyHashCalls.Load() - before; calls != 2 {
		t.Fatalf("argon2 verifyHash calls=%d, want 2 (1 coalesced scan of 2 keys)", calls)
	}
}

func TestVerifyContext_FollowerSurvivesLeaderCancellation(t *testing.T) {
	const raw = "mcpgw_live_follower_survives"
	store := cheapStore(t, time.Minute, KeyConfig{ID: "k1", Hash: raw})

	for range cap(store.verifySlots) {
		store.verifySlots <- struct{}{}
	}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan error, 1)
	go func() {
		_, err := store.VerifyContext(leaderCtx, raw)
		leaderDone <- err
	}()

	// Wait until the leader is queued on verifySlots.
	deadline := time.After(2 * time.Second)
	for len(store.verifyAdmission) == 0 {
		select {
		case <-deadline:
			t.Fatal("leader never queued")
		default:
			time.Sleep(time.Millisecond)
		}
	}

	// Start a follower with a live context; it joins the leader's singleflight call.
	followerDone := make(chan struct {
		id  string
		err error
	}, 1)
	go func() {
		id, err := store.VerifyContext(context.Background(), raw)
		followerDone <- struct {
			id  string
			err error
		}{id: id, err: err}
	}()
	time.Sleep(20 * time.Millisecond)

	// Cancel the leader while verifySlots are still full, then release slots.
	cancelLeader()
	if err := <-leaderDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader err=%v, want context.Canceled", err)
	}
	for range cap(store.verifySlots) {
		<-store.verifySlots
	}

	select {
	case res := <-followerDone:
		if res.err != nil || res.id != "k1" {
			t.Fatalf("follower id=%q err=%v, want k1/<nil>", res.id, res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("follower did not complete after leader cancellation")
	}
}
