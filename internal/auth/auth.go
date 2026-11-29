package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/sync/singleflight"
)

var (
	ErrMissing = errors.New("auth key missing")
	ErrInvalid = errors.New("auth key invalid")
	ErrExpired = errors.New("auth key expired")
	ErrBusy    = errors.New("auth verification busy")
)

const (
	defaultMemoryKiB = 64 * 1024
	defaultTime      = 3
	defaultThreads   = 2
	defaultKeyLen    = 32
	defaultSaltLen   = 16

	// maxMemoryKiB is the largest Argon2id memory cost ParseHash will accept.
	// verifyHash passes this value to argon2.IDKey, and the two-slot semaphore
	// assumes at most 64 MiB per active derivation so two concurrent checks
	// fit the Helm 256 MiB pod limit. A config-supplied hash above this would
	// break that resource model on a remote cache miss.
	maxMemoryKiB = defaultMemoryKiB

	// maxTime is the largest Argon2id iteration count ParseHash will accept.
	// HashKey uses t=3. A small finite cap still accepts that
	// default while preventing a hostile config hash from turning each
	// cache-miss verification into unbounded CPU work.
	maxTime = 4

	// maxThreads is the largest Argon2id parallelism ParseHash will accept.
	// HashKey uses p=2. Each verification can spawn this many workers inside
	// argon2.IDKey; a small cap keeps two concurrent verifications from
	// becoming an unbounded goroutine/CPU bomb.
	maxThreads = 4

	// minMemoryKiB, minTime, minSaltLen, and requiredKeyLen are the strength
	// FLOOR ParseHash enforces, not merely the absence of a ceiling. A hash is
	// a security parameter: a truncated or hand-edited value with m=8,t=1 and a
	// 1-byte key gives a near-zero work factor and near-zero output entropy
	// while `mcpgw config validate` would have reported success. 19456 KiB
	// (19 MiB) and t=2 are the OWASP Password Storage Cheat Sheet floor for
	// Argon2id; HashKey emits m=64 MiB,t=3,p=2, a 16-byte salt, and a 32-byte
	// key, so every hash this gateway produces passes. Weak hashes are
	// REJECTED rather than clamped: silently upgrading costs would change the
	// derived bytes and lock the operator out of their own key with no
	// explanation.
	minMemoryKiB   = 19456
	minTime        = 2
	minSaltLen     = 16
	requiredKeyLen = 32

	// maxCacheEntries bounds the POSITIVE verify cache (keys that verified
	// against a configured hash). An entry can only be created after a presented
	// secret matched a configured Argon2 hash, so the cache is naturally bounded
	// by the number of distinct valid secrets; this cap is defense in depth. When
	// a new positive entry is inserted at the cap, one arbitrary existing
	// positive entry is evicted. Negative outcomes never touch this cache, so an
	// unauthenticated unique-key spray cannot evict legitimate callers.
	maxCacheEntries = 4096

	// maxNegativeCacheEntries bounds the NEGATIVE verify cache (keys that scanned
	// as invalid or matched an expired key). It is attacker-fillable by design, so
	// it is isolated from the positive cache and bounded separately: 4096
	// sha256-keyed entries is a few hundred KiB worst case. Eviction is
	// clear-on-full of the negative map only: the sole cost of a flush is that a
	// previously cached bad key re-runs the (constant-time) scan, which is exactly
	// the pre-cache behavior and therefore always safe.
	maxNegativeCacheEntries = 4096

	// maxConcurrentVerifications limits simultaneous Argon2id derivations. Each
	// cache miss allocates 64 MiB (defaultMemoryKiB), so two concurrent checks
	// fit within the Helm chart's 256 MiB pod limit with room for normal gateway
	// work. Excess misses wait without allocating Argon2 memory.
	maxConcurrentVerifications = 2

	// maxVerificationAdmissions bounds active plus waiting cache misses. Without
	// an admission cap, a unique invalid-key spray can park an unbounded number
	// of request goroutines behind the two Argon2 workers even though Argon2
	// memory itself is bounded.
	maxVerificationAdmissions = 16
)

type KeyConfig struct {
	ID        string
	Hash      string
	Scopes    []string
	ExpiresAt time.Time
}

type KeyStore struct {
	keys            atomic.Pointer[[]keyEntry]
	cacheTTL        time.Duration
	mu              sync.Mutex
	cache           map[[32]byte]cacheEntry    // positive: valid, unexpired keys
	negative        map[[32]byte]negativeEntry // negative: invalid or expired keys
	verifySlots     chan struct{}
	verifyAdmission chan struct{}
	verifyGroup     singleflight.Group
}

type keyEntry struct {
	ID        string
	Hash      parsedHash
	Scopes    []string
	ExpiresAt time.Time
}

// cacheEntry is a POSITIVE cache entry: a key that verified against a
// configured hash.
type cacheEntry struct {
	ID        string
	ExpiresAt time.Time
	ValidTill time.Time
}

// negativeEntry is a NEGATIVE cache entry: a presented key whose full scan
// already completed with a rejection, either ErrInvalid (matched nothing) or
// ErrExpired (matched a key past its ExpiresAt). It lets a REPEATED presentation
// short-circuit in O(1) without re-running the argon2 scan. It only ever
// short-circuits a key already known to be rejected, so it reveals nothing about
// valid-key positions and introduces no timing oracle (see Verify's full-scan
// comment).
type negativeEntry struct {
	Err       error
	ValidTill time.Time
}

type parsedHash struct {
	Memory  uint32
	Time    uint32
	Threads uint8
	Salt    []byte
	Key     []byte
	KeyLen  uint32
}

func NewStore(keys []KeyConfig, cacheTTL time.Duration) (*KeyStore, error) {
	s := &KeyStore{
		cacheTTL:        cacheTTL,
		cache:           map[[32]byte]cacheEntry{},
		negative:        map[[32]byte]negativeEntry{},
		verifySlots:     make(chan struct{}, maxConcurrentVerifications),
		verifyAdmission: make(chan struct{}, maxVerificationAdmissions),
	}
	if err := s.Swap(keys); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *KeyStore) Swap(keys []KeyConfig) error {
	entries := make([]keyEntry, 0, len(keys))
	for _, k := range keys {
		hash, err := ParseHash(k.Hash)
		if err != nil {
			return fmt.Errorf("key %q hash: %w", k.ID, err)
		}
		entries = append(entries, keyEntry{
			ID:        k.ID,
			Hash:      hash,
			Scopes:    append([]string(nil), k.Scopes...),
			ExpiresAt: k.ExpiresAt,
		})
	}
	s.swapParsed(entries)
	return nil
}

// swapParsed publishes already-parsed entries and clears both caches. Swap is
// its only production caller (after ParseHash enforced the strength floor); the
// seam exists so white-box tests can drive the cache and scanning paths with
// deliberately cheap Argon2 costs without weakening ParseHash for real config.
func (s *KeyStore) swapParsed(entries []keyEntry) {
	s.keys.Store(&entries)
	s.mu.Lock()
	s.cache = map[[32]byte]cacheEntry{}
	s.negative = map[[32]byte]negativeEntry{}
	s.mu.Unlock()
}

func (s *KeyStore) Verify(presented string) (string, error) {
	return s.VerifyContext(context.Background(), presented)
}

// VerifyContext verifies an API key while bounding both active Argon2 work and
// the number of cache misses waiting for that work. Concurrent cache misses for
// the same key against the same keyset generation coalesce through singleflight
// so only one Argon2 scan runs. A full admission set fails fast with ErrBusy; a
// request canceled while queued returns its context error.
func (s *KeyStore) VerifyContext(ctx context.Context, presented string) (string, error) {
	if presented == "" {
		return "", ErrMissing
	}
	cacheKey := sha256.Sum256([]byte(presented))
	for {
		if id, err, ok := s.cached(cacheKey, time.Now()); ok {
			return id, err
		}
		entries := s.keys.Load()
		if entries == nil {
			return "", ErrInvalid
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		default:
		}

		// Key the singleflight group by both the live keyset snapshot pointer
		// and cacheKey so a Swap never coalesces with an in-flight pre-Swap scan.
		sfKey := fmt.Sprintf("%p:%x", entries, cacheKey)
		var isLeader atomic.Bool
		ch := s.verifyGroup.DoChan(sfKey, func() (any, error) {
			isLeader.Store(true)
			return s.verifyUncached(ctx, entries, cacheKey, presented)
		})

		select {
		case r := <-ch:
			if r.Err != nil {
				// If a coalesced leader's context was canceled while our own
				// context is still live, retry rather than failing this caller.
				if (errors.Is(r.Err, context.Canceled) || errors.Is(r.Err, context.DeadlineExceeded)) && ctx.Err() == nil {
					continue
				}
				return "", r.Err
			}
			id, _ := r.Val.(string)
			return id, nil
		case <-ctx.Done():
			if isLeader.Load() {
				<-ch
			}
			return "", ctx.Err()
		}
	}
}

func (s *KeyStore) verifyUncached(ctx context.Context, entries *[]keyEntry, cacheKey [32]byte, presented string) (string, error) {
	if id, err, ok := s.cached(cacheKey, time.Now()); ok {
		return id, err
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	default:
	}

	// Cache hits return above and never consume admission or a worker slot.
	select {
	case s.verifyAdmission <- struct{}{}:
		defer func() { <-s.verifyAdmission }()
	default:
		return "", ErrBusy
	}

	// Bound Argon2id memory/CPU before entering the full constant-time scan.
	// Waiting cache misses are bounded by verifyAdmission and stop waiting when
	// their request context is canceled.
	select {
	case s.verifySlots <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-s.verifySlots }()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if id, err, ok := s.cached(cacheKey, time.Now()); ok {
		return id, err
	}
	// Constant-time lookup over the key set: iterate ALL keys with no early
	// return on match, so the number of argon2 verifications does not depend on
	// the matched key's ordinal position. An early `return` on first match would
	// leak a valid key's position through response timing (a match at index N
	// costs N argon2 hashes; a miss costs len(keys)). verifyHash is called on its
	// own line for every key — do NOT fold it behind `&& !matched`, which would
	// let a reordering reintroduce the position-dependent timing leak. First hit
	// wins, preserving the prior first-match-wins semantics.
	var (
		matched       bool
		matchedID     string
		matchedExpiry time.Time
	)
	for _, k := range *entries {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		ok := verifyHash(k.Hash, presented)
		if ok && !matched {
			matched = true
			matchedID = k.ID
			matchedExpiry = k.ExpiresAt
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	// Queuing and Argon2 can outlast expiry; decide/cache against completion time.
	now := time.Now()
	if !matched {
		// Negative cache: a REPEATED spray of the same invalid key now returns
		// ErrInvalid in O(1) instead of forcing another full O(n_keys) argon2
		// scan. This only short-circuits keys ALREADY KNOWN-INVALID (we just
		// completed the full constant-time scan above and matched nothing), so
		// it cannot leak anything about valid-key positions — any key not in
		// either cache still takes the full constant-time path. The negative TTL
		// matches the positive cacheTTL.
		s.rememberNegative(entries, cacheKey, ErrInvalid, now.Add(s.cacheTTL))
		return "", ErrInvalid
	}
	if !matchedExpiry.IsZero() && now.After(matchedExpiry) {
		// Cache the expired outcome negatively (same TTL) so a client that keeps
		// presenting an expired key does not re-run the full scan every time.
		s.rememberNegative(entries, cacheKey, ErrExpired, now.Add(s.cacheTTL))
		return "", ErrExpired
	}
	s.remember(entries, cacheKey, cacheEntry{ID: matchedID, ExpiresAt: matchedExpiry, ValidTill: now.Add(s.cacheTTL)})
	return matchedID, nil
}

func (s *KeyStore) cached(key [32]byte, now time.Time) (string, error, bool) {
	if s.cacheTTL <= 0 {
		return "", nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.cache[key]; ok {
		if now.After(e.ValidTill) {
			delete(s.cache, key)
			return "", nil, false
		}
		if !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
			delete(s.cache, key)
			return "", ErrExpired, true
		}
		return e.ID, nil, true
	}
	if n, ok := s.negative[key]; ok {
		if now.After(n.ValidTill) {
			// A lapsed negative entry is dropped and forces a fresh full scan.
			delete(s.negative, key)
			return "", nil, false
		}
		return "", n.Err, true
	}
	return "", nil, false
}

// remember stores a POSITIVE entry. Positive entries are only created after a
// key verified against a configured hash, so the map is naturally bounded by
// the number of distinct valid secrets; maxCacheEntries is defense in depth.
// At the cap, inserting a NEW key evicts one arbitrary existing positive entry
// (Go map iteration order). Negative entries live in a separate map and can
// never trigger this eviction.
func (s *KeyStore) remember(scanned *[]keyEntry, key [32]byte, e cacheEntry) {
	if s.cacheTTL <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys.Load() != scanned {
		return // key set swapped during the scan; see staleScan
	}
	if _, exists := s.cache[key]; !exists && len(s.cache) >= maxCacheEntries {
		for victim := range s.cache {
			delete(s.cache, victim)
			break
		}
	}
	s.cache[key] = e
}

// rememberNegative stores a NEGATIVE entry (ErrInvalid or ErrExpired). It is
// bounded at maxNegativeCacheEntries with clear-on-full of the negative map
// only, so a unique-key spray can only ever flush other negative entries. Only
// flush when inserting a NEW key at the cap (overwriting keeps the count flat).
// staleScan: a verification that loaded the key set before a Swap may finish
// after Swap cleared the caches. Caching its result would let a key revoked by
// the Swap keep authenticating for a full cacheTTL. remember/rememberNegative
// therefore drop results whose scanned key set is no longer current. The check
// runs under mu, and Swap publishes the new set before taking mu to clear, so a
// result is either rejected here or cleared by Swap.
func (s *KeyStore) rememberNegative(scanned *[]keyEntry, key [32]byte, err error, validTill time.Time) {
	if s.cacheTTL <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.keys.Load() != scanned {
		return
	}
	if _, exists := s.negative[key]; !exists && len(s.negative) >= maxNegativeCacheEntries {
		s.negative = make(map[[32]byte]negativeEntry, maxNegativeCacheEntries)
	}
	s.negative[key] = negativeEntry{Err: err, ValidTill: validTill}
}

// cacheStateForTest reports the cache entry for a presented key: whether an
// entry exists in either cache, and if so whether it is a negative (invalid or
// expired) entry. It exists so white-box tests can assert cache behavior without
// timing argon2.
func (s *KeyStore) cacheStateForTest(presented string) (exists, invalid bool) {
	cacheKey := sha256.Sum256([]byte(presented))
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.cache[cacheKey]; ok {
		return true, false
	}
	if _, ok := s.negative[cacheKey]; ok {
		return true, true
	}
	return false, false
}

// cacheLensForTest reports the positive and negative cache sizes.
func (s *KeyStore) cacheLensForTest() (positive, negative int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cache), len(s.negative)
}

func HashKey(raw string) (string, error) {
	salt := make([]byte, defaultSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(raw), salt, defaultTime, defaultMemoryKiB, defaultThreads, defaultKeyLen)
	return fmt.Sprintf("argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		defaultMemoryKiB,
		defaultTime,
		defaultThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

func ParseHash(encoded string) (parsedHash, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "argon2id" || parts[1] != "v=19" {
		return parsedHash{}, fmt.Errorf("expected argon2id$v=19$m=...,t=...,p=...$salt$key")
	}
	params, err := parseParams(parts[2])
	if err != nil {
		return parsedHash{}, err
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return parsedHash{}, fmt.Errorf("salt: %w", err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return parsedHash{}, fmt.Errorf("key: %w", err)
	}
	if len(salt) < minSaltLen {
		return parsedHash{}, fmt.Errorf("salt must be at least %d bytes (got %d)", minSaltLen, len(salt))
	}
	// The stored key length IS the verification output length: a 1-byte key is
	// a 1-in-256 guess. Require exactly the 32 bytes HashKey emits.
	if len(key) != requiredKeyLen {
		return parsedHash{}, fmt.Errorf("key must be exactly %d bytes (got %d)", requiredKeyLen, len(key))
	}
	keyLen := uint32(len(key)) // #nosec G115 -- len(key) is exactly requiredKeyLen (32).
	return parsedHash{Memory: params.memory, Time: params.time, Threads: params.threads, Salt: salt, Key: key, KeyLen: keyLen}, nil
}

type hashParams struct {
	memory  uint32
	time    uint32
	threads uint8
}

func parseParams(encoded string) (hashParams, error) {
	var out hashParams
	for _, part := range strings.Split(encoded, ",") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return hashParams{}, fmt.Errorf("invalid argon2id params")
		}
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return hashParams{}, fmt.Errorf("invalid argon2id param %q: %w", k, err)
		}
		switch k {
		case "m":
			if n > uint64(maxMemoryKiB) {
				return hashParams{}, fmt.Errorf("argon2id param m too large")
			}
			if n < uint64(minMemoryKiB) {
				return hashParams{}, fmt.Errorf("argon2id param m too small: %d KiB < %d KiB minimum", n, minMemoryKiB)
			}
			out.memory = uint32(n)
		case "t":
			if n > uint64(maxTime) {
				return hashParams{}, fmt.Errorf("argon2id param t too large")
			}
			if n < uint64(minTime) {
				return hashParams{}, fmt.Errorf("argon2id param t too small: %d < %d minimum", n, minTime)
			}
			out.time = uint32(n)
		case "p":
			if n > uint64(maxThreads) {
				return hashParams{}, fmt.Errorf("argon2id param p too large")
			}
			out.threads = uint8(n)
		default:
			return hashParams{}, fmt.Errorf("unknown argon2id param %q", k)
		}
	}
	if out.memory == 0 || out.time == 0 || out.threads == 0 {
		return hashParams{}, fmt.Errorf("argon2id params m, t, and p are required")
	}
	return out, nil
}

// verifyHashCalls counts argon2 verifications performed by verifyHash. It is a
// test seam that lets white-box tests assert the negative cache prevented a
// re-scan without timing argon2. It adds one relaxed atomic increment per hash
// (negligible next to a 64 MiB argon2id derivation) and is otherwise unused.
var verifyHashCalls atomic.Uint64

func verifyHash(hash parsedHash, presented string) bool {
	verifyHashCalls.Add(1)
	key := argon2.IDKey([]byte(presented), hash.Salt, hash.Time, hash.Memory, hash.Threads, hash.KeyLen)
	return subtle.ConstantTimeCompare(key, hash.Key) == 1
}
