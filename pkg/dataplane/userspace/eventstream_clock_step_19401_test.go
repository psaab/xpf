package userspace

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestEventStreamResyncRateLimitersSurviveBackwardClockStep19401(t *testing.T) {
	t.Run("allowRateLimitedResync_boundaries_and_reanchor", func(t *testing.T) {
		var slot atomic.Pointer[time.Time]
		const interval = 2 * time.Second
		t0 := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

		if !allowRateLimitedResync(&slot, t0, interval) {
			t.Fatal("first call must be admitted")
		}
		if allowRateLimitedResync(&slot, t0.Add(time.Second), interval) {
			t.Fatal("call within interval must be suppressed")
		}

		// Backward wall-clock step must admit and re-anchor at the stepped-back time.
		tBack := t0.Add(-time.Hour)
		if !allowRateLimitedResync(&slot, tBack, interval) {
			t.Fatal("#19401: backward wall-clock step must not suppress resync")
		}
		if allowRateLimitedResync(&slot, tBack.Add(time.Second), interval) {
			t.Fatal("call within interval after re-anchor must be suppressed")
		}
		if !allowRateLimitedResync(&slot, tBack.Add(interval), interval) {
			t.Fatal("call once interval elapsed after re-anchor must be admitted")
		}

		// Real monotonic time.Now() preserves monotonic ordering across offsets.
		slot.Store(nil)
		mono := time.Now()
		if !allowRateLimitedResync(&slot, mono, interval) {
			t.Fatal("first monotonic call must be admitted")
		}
		if allowRateLimitedResync(&slot, mono.Add(interval/2), interval) {
			t.Fatal("monotonic follow-up within interval must be suppressed")
		}
		if !allowRateLimitedResync(&slot, mono.Add(interval), interval) {
			t.Fatal("monotonic call at interval expiry must be admitted")
		}
	})

	t.Run("triggerRateLimitedResync_unblocks_and_reanchors", func(t *testing.T) {
		es := NewEventStream("/tmp/unused-19401.sock")
		var resyncCalls atomic.Int64
		es.SetOnFullResync(func() bool {
			resyncCalls.Add(1)
			return true
		})

		// Simulate a 1h backward wall-clock step after an earlier decode-failure resync.
		futureWall := time.Now().Round(0).Add(time.Hour)
		es.lastDecodeResyncAt.Store(&futureWall)

		es.triggerRateLimitedResync("undecodable session-sync frame", 42)
		if got := resyncCalls.Load(); got != 1 {
			t.Fatalf("#19401: onFullResync calls = %d, want 1 after backward clock step", got)
		}
		if got := es.SessionSyncResyncs.Load(); got != 1 {
			t.Fatalf("#19401: SessionSyncResyncs = %d, want 1", got)
		}
		if got := es.DecodeResyncSuppressed.Load(); got != 0 {
			t.Fatalf("#19401: DecodeResyncSuppressed = %d, want 0", got)
		}

		// Re-anchored limiter must still rate-limit immediate subsequent failures.
		es.triggerRateLimitedResync("undecodable session-sync frame", 43)
		if got := resyncCalls.Load(); got != 1 {
			t.Fatalf("control: immediate follow-up fired onFullResync (%d calls, want 1)", got)
		}
		if got := es.DecodeResyncSuppressed.Load(); got != 1 {
			t.Fatalf("control: DecodeResyncSuppressed = %d, want 1", got)
		}
	})

	t.Run("triggerTelemetryGapResync_unblocks_and_reanchors", func(t *testing.T) {
		es := NewEventStream("/tmp/unused-19401-tel.sock")
		var resyncCalls atomic.Int64
		es.SetOnFullResync(func() bool {
			resyncCalls.Add(1)
			return true
		})

		// Simulate a 1h backward wall-clock step after an earlier telemetry-gap resync.
		futureWall := time.Now().Round(0).Add(time.Hour)
		es.lastTelemetryGapResyncAt.Store(&futureWall)

		es.triggerTelemetryGapResync(99)
		if got := resyncCalls.Load(); got != 1 {
			t.Fatalf("#19401: telemetry-gap onFullResync calls = %d, want 1 after backward clock step", got)
		}
		if got := es.telemetryGapResyncs.Load(); got != 1 {
			t.Fatalf("#19401: telemetryGapResyncs = %d, want 1", got)
		}

		// Re-anchored limiter must still debounce immediate subsequent gaps.
		es.triggerTelemetryGapResync(100)
		if got := resyncCalls.Load(); got != 1 {
			t.Fatalf("control: immediate telemetry-gap follow-up fired onFullResync (%d calls, want 1)", got)
		}
		if got := es.telemetryGapResyncs.Load(); got != 1 {
			t.Fatalf("control: telemetryGapResyncs = %d, want 1", got)
		}
	})
}
