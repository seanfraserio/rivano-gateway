package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestWriteReadyz_OK proves a healthy gateway returns 200 with status ok and no
// restart_pending key when nothing needs a restart.
func TestWriteReadyz_OK(t *testing.T) {
	rec := httptest.NewRecorder()
	writeReadyz(rec, false, nil, 0)

	if rec.Code != 200 {
		t.Fatalf("code=%d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["status"] != "ok" {
		t.Fatalf("status=%v, want ok", body["status"])
	}
	if _, present := body["restart_pending"]; present {
		t.Fatalf("restart_pending must be omitted when empty; body=%v", body)
	}
}

// TestWriteReadyz_RestartPending proves restart-only changes are surfaced in the
// /readyz body (still 200) so monitoring can see them.
func TestWriteReadyz_RestartPending(t *testing.T) {
	rec := httptest.NewRecorder()
	writeReadyz(rec, false, []string{"routes", "upstreams"}, 0)

	if rec.Code != 200 {
		t.Fatalf("code=%d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type=%q", ct)
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["status"] != "ok" {
		t.Fatalf("status=%v, want ok", body["status"])
	}
	rp, ok := body["restart_pending"].([]any)
	if !ok || len(rp) != 2 || rp[0] != "routes" || rp[1] != "upstreams" {
		t.Fatalf("restart_pending=%v, want [routes upstreams]", body["restart_pending"])
	}
}

func TestWriteReadyz_AuditSinkDrops(t *testing.T) {
	rec := httptest.NewRecorder()
	writeReadyz(rec, false, nil, 7)

	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d, want 200", rec.Code)
	}
	var body map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got := body["audit_sink_dropped_records"]; got != float64(7) {
		t.Fatalf("audit_sink_dropped_records=%v, want 7", got)
	}
}

type fixedDropReporter uint64

func (r fixedDropReporter) DroppedRecords() uint64 { return uint64(r) }

func TestAuditSinkReadinessPreservesRetiredDropsAcrossSwap(t *testing.T) {
	state := &auditSinkReadiness{active: fixedDropReporter(7)}
	state = state.withActive(fixedDropReporter(3))
	if got := state.total(); got != 10 {
		t.Fatalf("total drops after swap=%d want 10", got)
	}
}

// TestReadyz_503DuringDrain verifies a draining gateway reports not-ready even
// during shutdown, so the LB removes it from rotation.
func TestReadyz_503DuringDrain(t *testing.T) {
	rec := httptest.NewRecorder()
	writeReadyz(rec, true, nil, 0)
	if rec.Code != 503 {
		t.Errorf("status = %d, want 503 while draining", rec.Code)
	}
}
