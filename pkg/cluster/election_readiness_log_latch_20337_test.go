package cluster

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"
)

type captureReadinessLogHandler20337 struct {
	mu      sync.Mutex
	infos   int
	debugs  int
	records []slog.Record
}

func (h *captureReadinessLogHandler20337) Enabled(_ context.Context, _ slog.Level) bool { return true }

func (h *captureReadinessLogHandler20337) Handle(_ context.Context, r slog.Record) error {
	if r.Message != "cluster: election blocked by readiness gate" {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if r.Level == slog.LevelInfo {
		h.infos++
	} else if r.Level == slog.LevelDebug {
		h.debugs++
	}
	h.records = append(h.records, r.Clone())
	return nil
}

func (h *captureReadinessLogHandler20337) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureReadinessLogHandler20337) WithGroup(_ string) slog.Handler      { return h }

func (h *captureReadinessLogHandler20337) counts() (infos, debugs int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.infos, h.debugs
}

// TestReadinessGateBlockedLogTransitionLatched20337 pins #20337: repeated
// unchanged heartbeats while a preempt standby is blocked by the readiness
// gate behind a live PRIMARY peer must emit at most ONE Info record per
// blocked-state transition or blocker-reason change (not one Info per 100ms
// heartbeat), while a fresh blockage after clearing emits a new Info record.
//
// Fail-on-revert: logging slog.Info unconditionally on every blocked election
// produces 20 Info records for 20 unchanged heartbeats and fails below.
func TestReadinessGateBlockedLogTransitionLatched20337(t *testing.T) {
	h := &captureReadinessLogHandler20337{}
	prev := slog.Default()
	slog.SetDefault(slog.New(h))
	t.Cleanup(func() { slog.SetDefault(prev) })

	standbyH, primaryL := preemptPairFixture19265(t, 200, 100, 5*time.Second)

	// 20 identical heartbeats with unchanged readiness blocker -> exactly 1 Info.
	for range 20 {
		exchangeOnce19265(primaryL, standbyH)
	}
	infos, debugs := h.counts()
	if infos != 1 {
		t.Fatalf("#20337: after 20 identical blocked heartbeats, Info count = %d, want 1 (debug=%d)", infos, debugs)
	}
	if debugs < 19 {
		t.Fatalf("#20337: expected suppressed repeats to log at Debug, got debug=%d", debugs)
	}

	// Changing the blocker reasons emits one fresh Info record, then latches again.
	standbyH.SetRGReady(1, false, []string{"userspace XSK liveness not proven"})
	for range 10 {
		exchangeOnce19265(primaryL, standbyH)
	}
	infos2, _ := h.counts()
	if infos2 != 2 {
		t.Fatalf("#20337: after blocker reason change + 10 heartbeats, Info count = %d, want 2", infos2)
	}

	// Unblocking (standby becomes ready and promotes) clears the latch; a later
	// demotion + re-block emits one fresh Info record.
	standbyH.SetRGReady(1, true, nil)
	for range 4 {
		exchangeOnce19265(primaryL, standbyH)
	}
	if !standbyH.IsLocalPrimary(1) {
		t.Fatal("fixture: ready standbyH did not promote")
	}

	// Re-establish incumbent primaryL and unready standbyH to re-enter blocked state.
	primaryL.mu.Lock()
	primaryL.setLocalRGStateLocked(primaryL.groups[1], StatePrimary)
	primaryL.mu.Unlock()
	standbyH.mu.Lock()
	standbyH.setLocalRGStateLocked(standbyH.groups[1], StateSecondary)
	standbyH.groups[1].Ready = false
	standbyH.groups[1].ReadySince = time.Time{}
	standbyH.groups[1].ReadinessReasons = []string{"userspace XSK liveness not proven"}
	standbyH.mu.Unlock()

	for range 5 {
		exchangeOnce19265(primaryL, standbyH)
	}
	infos3, _ := h.counts()
	if infos3 != 3 {
		t.Fatalf("#20337: re-entering blocked state after clear emitted Info count = %d, want 3", infos3)
	}
}
