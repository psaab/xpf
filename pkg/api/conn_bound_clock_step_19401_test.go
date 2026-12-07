package api

import (
	"testing"
	"time"
)

func TestAPIConnGateRefusalLogSurvivesBackwardClockStep19401(t *testing.T) {
	t.Run("allowRefusalLog_boundaries_and_reanchor", func(t *testing.T) {
		g := newAPIConnGate(8, 2)
		t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

		if !g.allowRefusalLog(t0) {
			t.Fatal("first refusal log must be admitted")
		}
		if g.allowRefusalLog(t0.Add(500 * time.Millisecond)) {
			t.Fatal("control: refusal log within 1s must be suppressed")
		}

		// Backward wall-clock step must admit and re-anchor at the stepped-back time.
		tBack := t0.Add(-time.Hour)
		if !g.allowRefusalLog(tBack) {
			t.Fatal("#19401: backward wall-clock step must not silence REST refusal logs")
		}
		if g.allowRefusalLog(tBack.Add(500 * time.Millisecond)) {
			t.Fatal("control: refusal log within 1s of re-anchor must be suppressed")
		}
		if !g.allowRefusalLog(tBack.Add(time.Second)) {
			t.Fatal("control: refusal log after 1s post-reanchor must be admitted")
		}

		// Real monotonic time.Now() preserves monotonic ordering across offsets.
		g.lastRefusalLog.Store(nil)
		mono := time.Now()
		if !g.allowRefusalLog(mono) {
			t.Fatal("first monotonic refusal log must be admitted")
		}
		if g.allowRefusalLog(mono.Add(500 * time.Millisecond)) {
			t.Fatal("monotonic follow-up within 1s must be suppressed")
		}
		if !g.allowRefusalLog(mono.Add(time.Second)) {
			t.Fatal("monotonic call at 1s expiry must be admitted")
		}
	})

	t.Run("noteRefusal_reanchors_after_backward_step", func(t *testing.T) {
		g := newAPIConnGate(8, 2)
		futureWall := time.Now().Round(0).Add(time.Hour)
		g.lastRefusalLog.Store(&futureWall)

		g.noteRefusal(dummyAddr16081{})
		if got := g.refusalsCount(); got != 1 {
			t.Fatalf("refusals = %d, want 1", got)
		}
		after := g.lastRefusalLog.Load()
		if after == nil || after == &futureWall {
			t.Fatal("#19401: noteRefusal stayed pinned at pre-step timestamp after backward wall-clock step")
		}
	})
}
