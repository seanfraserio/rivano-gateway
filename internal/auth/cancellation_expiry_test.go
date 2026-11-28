package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// cancelOnCheck gives a deterministic cancellation boundary without sleeps or
// replacing Argon2: the live context is cancelled at its third error check.
type cancelOnCheck struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (c *cancelOnCheck) Err() error {
	c.checks++
	if c.checks == 3 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestVerifyContextStopsCancelledScan(t *testing.T) {
	hash := mustHash(t, "secret")
	store, err := NewStore([]KeyConfig{{ID: "a", Hash: hash}, {ID: "b", Hash: hash}, {ID: "c", Hash: hash}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := &cancelOnCheck{Context: base, cancel: cancel}
	if _, err := store.VerifyContext(ctx, "invalid-cancelled"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v, want cancelled scan", err)
	}
	if len(store.verifySlots) != 0 || len(store.verifyAdmission) != 0 {
		t.Fatal("verification resources not released")
	}
	if cached, _ := store.cacheStateForTest("invalid-cancelled"); cached {
		t.Fatal("incomplete scan cached")
	}
	if _, err := store.VerifyContext(context.Background(), "secret"); err != nil {
		t.Fatalf("next live request: %v", err)
	}
}

func TestVerifyContextRejectsExpiryDuringQueue(t *testing.T) {
	raw := "expiring-secret"
	hash := mustHash(t, raw)
	expiry := time.Now().Add(100 * time.Millisecond)
	store, err := NewStore([]KeyConfig{{ID: "a", Hash: hash, ExpiresAt: expiry}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	for range cap(store.verifySlots) {
		store.verifySlots <- struct{}{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { _, err := store.VerifyContext(ctx, raw); result <- err }()
	deadline := time.After(time.Second)
	for len(store.verifyAdmission) == 0 {
		select {
		case <-deadline:
			t.Fatal("verification never queued")
		default:
			time.Sleep(time.Millisecond)
		}
	}
	<-time.After(time.Until(expiry) + 5*time.Millisecond)
	for range cap(store.verifySlots) {
		<-store.verifySlots
	}
	select {
	case err := <-result:
		if !errors.Is(err, ErrExpired) {
			t.Fatalf("err=%v, want expired at final verification", err)
		}
	case <-ctx.Done():
		t.Fatal("verification did not finish")
	}
}
