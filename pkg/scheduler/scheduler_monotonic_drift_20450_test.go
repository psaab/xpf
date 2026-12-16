package scheduler

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestSchedulerPreservesMonotonicClockAcrossLocationConversion20450 verifies
// that evaluate converts only a copy of now into s.loc for window matching,
// keeping the monotonic clock reading intact on s.lastEval and s.unsafeUntil
// so forward wall-clock drift triggers a recovery hold.
func TestSchedulerPreservesMonotonicClockAcrossLocationConversion20450(t *testing.T) {
	loc := time.FixedZone("UTC+5", 5*3600)
	start := time.Now()
	if !strings.Contains(start.String(), "m=") {
		t.Fatalf("precondition: time.Now() lacks monotonic reading: %s", start.String())
	}

	// Pick a non-local timezone where local hour < 22 so a same-day 2-hour
	// window cannot wrap midnight across the test's virtual ticks.
	if start.In(loc).Hour() >= 22 {
		loc = time.FixedZone("UTC-5", -5*3600)
	}
	inLoc := start.In(loc)
	hour := inLoc.Hour()
	winStart := fmt.Sprintf("%02d:00:00", hour)
	winStop := fmt.Sprintf("%02d:59:59", hour+1)
	schedCfg := map[string]*config.SchedulerConfig{
		"tz-window": {
			Name:      "tz-window",
			StartTime: winStart,
			StopTime:  winStop,
		},
	}

	var lastNotified map[string]bool
	s, initial := NewPrimedInLocation(schedCfg, func(_ context.Context, st map[string]bool) error {
		lastNotified = st
		return nil
	}, start, loc)
	if !initial["tz-window"] {
		t.Fatalf("expected tz-window active in %s (window %s..%s, local %s)", loc, winStart, winStop, inLoc.Format("15:04:05"))
	}

	s.mu.RLock()
	primedEval := s.lastEval
	s.mu.RUnlock()
	if !strings.Contains(primedEval.String(), "m=") {
		t.Fatalf("s.lastEval stripped monotonic reading during NewPrimedInLocation: %s", primedEval.String())
	}

	// Ordinary monotonic advance stays active and keeps monotonic reading.
	tick1 := start.Add(time.Second)
	s.evaluate(context.Background(), tick1, true)
	if !s.IsActive("tz-window") {
		t.Fatal("ordinary monotonic tick should stay active")
	}
	if s.PolicyFailClosed(tick1) {
		t.Fatal("ordinary monotonic tick should not enter fail-closed hold")
	}
	s.mu.RLock()
	eval1 := s.lastEval
	s.mu.RUnlock()
	if !strings.Contains(eval1.String(), "m=") {
		t.Fatalf("s.lastEval stripped monotonic reading during evaluate: %s", eval1.String())
	}

	// Simulate a forward wall-clock jump (+1h wall vs +1s monotonic): previous
	// wall timestamp was 1h earlier relative to the current wall sample while
	// lastEval's monotonic reading is only 1s behind tick2.
	tick2 := tick1.Add(time.Second)
	s.mu.Lock()
	s.lastWallUnixNano = tick1.Add(-time.Hour).UnixNano()
	s.mu.Unlock()

	s.evaluate(context.Background(), tick2, true)
	if lastNotified == nil || lastNotified["tz-window"] {
		t.Fatalf("forward wall-clock jump must fail closed, notified=%+v", lastNotified)
	}
	if s.IsActive("tz-window") {
		t.Fatal("scheduler must be inactive during forward-drift recovery hold")
	}
	if !s.InRecoveryHold(tick2) || !s.PolicyFailClosed(tick2) {
		t.Fatal("forward wall-clock jump must arm recovery hold and PolicyFailClosed")
	}
	s.mu.RLock()
	heldUntil := s.unsafeUntil
	s.mu.RUnlock()
	if !strings.Contains(heldUntil.String(), "m=") {
		t.Fatalf("s.unsafeUntil stripped monotonic reading: %s", heldUntil.String())
	}

	// Hold stays active 1 minute later and clears after 2 minutes.
	tickMid := tick2.Add(time.Minute)
	s.evaluate(context.Background(), tickMid, true)
	if s.IsActive("tz-window") || !s.InRecoveryHold(tickMid) {
		t.Fatal("recovery hold must remain active mid-hold")
	}
	tickAfter := tick2.Add(wallClockRecoveryHold + time.Second)
	s.evaluate(context.Background(), tickAfter, true)
	if s.InRecoveryHold(tickAfter) || s.PolicyFailClosed(tickAfter) {
		t.Fatal("recovery hold should clear once hold duration elapses")
	}
}

// TestCarryRecoveryStateFromPreservesMonotonicClock20450 verifies that carrying
// state across a scheduler replacement keeps monotonic readings on lastEval and
// detects a commit-time forward wall-clock jump.
func TestCarryRecoveryStateFromPreservesMonotonicClock20450(t *testing.T) {
	loc := time.FixedZone("UTC-4", -4*3600)
	start := time.Now()
	cfg := map[string]*config.SchedulerConfig{
		"always": {Name: "always", AllDay: true},
	}
	noop := func(context.Context, map[string]bool) error { return nil }

	prev, _ := NewPrimedInLocation(cfg, noop, start, loc)
	prev.mu.Lock()
	prev.lastWallUnixNano = start.Add(-time.Hour).UnixNano()
	prev.mu.Unlock()

	commitAt := start.Add(time.Second)
	repl, _ := NewPrimedInLocation(cfg, noop, commitAt, loc)
	repl.CarryRecoveryStateFrom(prev, commitAt)

	if repl.ActiveState()["always"] {
		t.Fatal("replacement should fail closed on commit-time forward wall-clock jump")
	}
	if !repl.InRecoveryHold(commitAt) {
		t.Fatal("replacement should arm recovery hold on commit-time forward jump")
	}
	repl.mu.RLock()
	evalStr := repl.lastEval.String()
	untilStr := repl.unsafeUntil.String()
	repl.mu.RUnlock()
	if !strings.Contains(evalStr, "m=") {
		t.Fatalf("carried lastEval lost monotonic reading: %s", evalStr)
	}
	if !strings.Contains(untilStr, "m=") {
		t.Fatalf("carried unsafeUntil lost monotonic reading: %s", untilStr)
	}
}

// TestRecomputeActiveLockedUsesCommittedLocationOnRecovery20450 verifies that
// recovering from republishFailClosed recomputes s.active in the committed
// s.loc timezone (matching evaluate) while keeping the monotonic clock reading
// intact on s.lastEval for unsafeUntil comparisons (#20450).
func TestRecomputeActiveLockedUsesCommittedLocationOnRecovery20450(t *testing.T) {
	start := time.Now()
	if !strings.Contains(start.String(), "m=") {
		t.Fatalf("precondition: time.Now() lacks monotonic reading: %s", start.String())
	}
	_, hostOffset := start.Zone()
	hostHour := start.Hour()
	// Choose a fixed committed timezone whose hour differs from hostHour by at
	// least 6 hours so a 1-hour window in s.loc strictly disagrees with
	// start.Location().
	targetHour := (hostHour + 6) % 24
	locOffset := hostOffset + (targetHour-hostHour)*3600
	loc := time.FixedZone("TEST-COMMITTED-TZ", locOffset)
	locHour := start.In(loc).Hour()
	if locHour == hostHour {
		t.Fatalf("precondition: committed hour %d must differ from host hour %d", locHour, hostHour)
	}

	schedCfg := map[string]*config.SchedulerConfig{
		"committed-loc": {
			Name:      "committed-loc",
			StartTime: fmt.Sprintf("%02d:00:00", locHour),
			StopTime:  fmt.Sprintf("%02d:59:59", locHour),
		},
		"host-loc": {
			Name:      "host-loc",
			StartTime: fmt.Sprintf("%02d:00:00", hostHour),
			StopTime:  fmt.Sprintf("%02d:59:59", hostHour),
		},
	}

	failUpdate := true
	s, initial := NewPrimedInLocation(schedCfg, func(context.Context, map[string]bool) error {
		if failUpdate {
			return errors.New("injected republish failure")
		}
		return nil
	}, start, loc)
	if !initial["committed-loc"] || initial["host-loc"] {
		t.Fatalf("initial active = %+v, want committed-loc=true host-loc=false", initial)
	}

	// Mark a pending republish so tick1 invokes updateFn, fails, and arms
	// republishPending/republishFirstFail; then advance past
	// RepublishFailClosedAge on tick2 so republishFailClosed latches and
	// forces s.active all-false.
	s.mu.Lock()
	s.republishPending = true
	s.mu.Unlock()
	tick1 := start.Add(time.Second)
	s.evaluate(context.Background(), tick1, true)
	s.mu.Lock()
	s.republishFirstFail = tick1.Add(-RepublishFailClosedAge - time.Second)
	s.mu.Unlock()
	tick2 := tick1.Add(time.Second)
	s.evaluate(context.Background(), tick2, true)
	if !s.RepublishFailClosed() {
		t.Fatal("expected republishFailClosed latch after sustained failures")
	}
	// Trigger evaluate once more while latched so s.active is forced all-false.
	tick3 := tick2.Add(time.Second)
	s.evaluate(context.Background(), tick3, true)
	if s.IsActive("committed-loc") || s.IsActive("host-loc") {
		t.Fatalf("latched state must be all-false, got %+v", s.ActiveState())
	}

	// Recover on the next tick: recordRepublishResultLocked clears the latch
	// and calls recomputeActiveLocked(), which must evaluate windows in s.loc.
	failUpdate = false
	tick4 := tick3.Add(time.Second)
	s.evaluate(context.Background(), tick4, true)
	if s.RepublishFailClosed() {
		t.Fatal("expected republishFailClosed to clear on recovery")
	}
	got := s.ActiveState()
	if !got["committed-loc"] || got["host-loc"] {
		t.Fatalf("recovered ActiveState() = %+v, want committed-loc=true host-loc=false (evaluated in s.loc, not host location)", got)
	}
	s.mu.RLock()
	evalStr := s.lastEval.String()
	s.mu.RUnlock()
	if !strings.Contains(evalStr, "m=") {
		t.Fatalf("s.lastEval lost monotonic reading across recovery: %s", evalStr)
	}
}
