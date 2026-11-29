package proxy

import (
	"container/list"
	"sync"
	"time"
)

// taskAffinity pins Tasks-extension handles (SEP-2663) to the upstream that
// minted them, scoped by the authenticated principal. tasks/get|update|cancel
// carry only params.taskId — no tool name — so in a multi-upstream deployment
// they would otherwise fall to default_upstream and miss the task's real owner.
// Task IDs are not guaranteed globally unique across callers, so keying by the
// handle alone could route one tenant's follow-up to another tenant's upstream.
//
// Bounded LRU with TTL: capacity eviction protects memory against a hostile
// or chatty upstream minting unbounded handles; TTL eviction stops routing
// follow-ups for tasks the upstream has long since forgotten. Both are
// best-effort — a miss falls back to default_upstream, which is exactly the
// pre-affinity behavior, so eviction is never worse than not having the map.
type taskAffinity struct {
	mu              sync.Mutex
	capacity        int
	maxPerPrincipal int
	ttl             time.Duration
	now             func() time.Time
	entries         map[affinityKey]*list.Element
	order           *list.List // front = most recently used
	perPrincipal    map[string]int
}

type affinityKey struct {
	principal string
	taskID    string
}

type affinityEntry struct {
	key      affinityKey
	upstream string
	expires  time.Time
}

// newTaskAffinity returns a map bounded to capacity entries with the given
// TTL. now is injectable for tests; pass time.Now in production.
func newTaskAffinity(capacity int, ttl time.Duration, now func() time.Time) *taskAffinity {
	maxPerPrincipal := capacity
	if capacity >= 4 {
		maxPerPrincipal = capacity / 4
	}
	return &taskAffinity{
		capacity:        capacity,
		maxPerPrincipal: maxPerPrincipal,
		ttl:             ttl,
		now:             now,
		entries:         make(map[affinityKey]*list.Element, capacity),
		order:           list.New(),
		perPrincipal:    make(map[string]int),
	}
}

func (a *taskAffinity) removeLocked(el *list.Element) {
	a.order.Remove(el)
	e := el.Value.(*affinityEntry)
	delete(a.entries, e.key)
	if n := a.perPrincipal[e.key.principal] - 1; n <= 0 {
		delete(a.perPrincipal, e.key.principal)
	} else {
		a.perPrincipal[e.key.principal] = n
	}
}

func (a *taskAffinity) purgeExpiredLocked(now time.Time) {
	for el := a.order.Back(); el != nil; {
		prev := el.Prev()
		if now.After(el.Value.(*affinityEntry).expires) {
			a.removeLocked(el)
		}
		el = prev
	}
}

func (a *taskAffinity) evictOldestForPrincipalLocked(principal string) bool {
	for el := a.order.Back(); el != nil; el = el.Prev() {
		if el.Value.(*affinityEntry).key.principal == principal {
			a.removeLocked(el)
			return true
		}
	}
	return false
}

// Put records (principal, taskID) → upstream, refreshing the TTL and recency
// when the same upstream re-announces its handle. Pins are first-writer-wins
// within one principal: an unexpired pin is never moved to a different
// upstream, and Put returns false so the caller can log the conflict. An
// expired pin is dead — a new writer may claim the handle.
func (a *taskAffinity) Put(principal, taskID, upstream string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	key := affinityKey{principal: principal, taskID: taskID}
	if el, ok := a.entries[key]; ok {
		e := el.Value.(*affinityEntry)
		if e.upstream != upstream && !now.After(e.expires) {
			return false
		}
		e.upstream = upstream
		e.expires = now.Add(a.ttl)
		a.order.MoveToFront(el)
		return true
	}
	if a.order.Len() >= a.capacity || a.perPrincipal[principal] >= a.maxPerPrincipal {
		a.purgeExpiredLocked(now)
	}
	for a.perPrincipal[principal] >= a.maxPerPrincipal {
		if !a.evictOldestForPrincipalLocked(principal) {
			break
		}
	}
	for a.order.Len() >= a.capacity {
		oldest := a.order.Back()
		if oldest == nil {
			break
		}
		a.removeLocked(oldest)
	}
	a.entries[key] = a.order.PushFront(&affinityEntry{
		key:      key,
		upstream: upstream,
		expires:  now.Add(a.ttl),
	})
	a.perPrincipal[principal]++
	return true
}

// Get returns the upstream pinned to (principal, taskID). Expired entries are
// removed on access; a hit refreshes recency (not TTL).
func (a *taskAffinity) Get(principal, taskID string) (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := affinityKey{principal: principal, taskID: taskID}
	el, ok := a.entries[key]
	if !ok {
		return "", false
	}
	e := el.Value.(*affinityEntry)
	if a.now().After(e.expires) {
		a.removeLocked(el)
		return "", false
	}
	a.order.MoveToFront(el)
	return e.upstream, true
}
