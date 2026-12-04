package fabricsegment

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUnstampedIngressRaisesHoldsAndClearsOnce18775(t *testing.T) {
	link := testLink(t)
	type edge struct {
		raised bool
		detail string
	}
	var mu sync.Mutex
	var edges []edge
	tr := NewTracker(link, func(_ Link, raised bool, detail string) {
		mu.Lock()
		edges = append(edges, edge{raised: raised, detail: detail})
		mu.Unlock()
	})

	t0 := time.Unix(1_000_000, 0)
	// First observation seeds the baseline; no alarm.
	tr.ObserveUnstampedIngressDrops(0, t0)
	if got := tr.UnstampedAlarm(t0); got != "" {
		t.Fatalf("baseline sample raised alarm: %q", got)
	}

	// Monotonic increase raises once and names link, parent, reason, and delta.
	tr.ObserveUnstampedIngressDrops(5, t0.Add(time.Second))
	tr.ObserveUnstampedIngressDrops(12, t0.Add(2*time.Second))
	alarm := tr.UnstampedAlarm(t0.Add(3 * time.Second))
	for _, want := range []string{"fab0", "ge-0-0-0", "12 frame(s)", "unstamped fabric ingress", "last 1s ago", "#18775"} {
		if !strings.Contains(alarm, want) {
			t.Errorf("alarm %q lacks %q", alarm, want)
		}
	}

	// Quiet counter holds for the full AlarmHold window.
	tr.Tick(t0.Add(2*time.Second + AlarmHold))
	if got := tr.UnstampedAlarm(t0.Add(2*time.Second + AlarmHold)); got == "" {
		t.Fatal("alarm cleared inside the 15-minute hold window")
	}

	// Past AlarmHold, Tick clears once with ClearUnstampedHoldExpired.
	tr.Tick(t0.Add(2*time.Second + AlarmHold + time.Second))
	if got := tr.UnstampedAlarm(t0.Add(2*time.Second + AlarmHold + 2*time.Second)); got != "" {
		t.Fatalf("alarm not cleared after hold window: %q", got)
	}
	tr.Tick(t0.Add(2 * AlarmHold)) // no second clear edge

	// A new increase after clearing starts a fresh episode counting only the new delta,
	// and a quiet ObserveUnstampedIngressDrops past AlarmHold clears even without Tick.
	t2 := t0.Add(3 * AlarmHold)
	tr.ObserveUnstampedIngressDrops(15, t2)
	if got := tr.UnstampedAlarm(t2); !strings.Contains(got, "3 frame(s)") {
		t.Fatalf("new episode alarm = %q, want 3 frame(s)", got)
	}
	tr.ObserveUnstampedIngressDrops(15, t2.Add(AlarmHold+time.Second))
	if got := tr.UnstampedAlarm(t2.Add(AlarmHold + 2*time.Second)); got != "" {
		t.Fatalf("quiet sample past hold did not clear alarm: %q", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(edges) != 4 {
		t.Fatalf("edges = %+v, want 4 [raise clear raise clear]", edges)
	}
	if !edges[0].raised || !strings.Contains(edges[0].detail, "unstamped fabric ingress") {
		t.Fatalf("edge[0] = %+v, want unstamped raise", edges[0])
	}
	if edges[1].raised || edges[1].detail != ClearUnstampedHoldExpired {
		t.Fatalf("edge[1] = %+v, want clear with ClearUnstampedHoldExpired", edges[1])
	}
	if !edges[2].raised || !strings.Contains(edges[2].detail, "3 frame(s)") {
		t.Fatalf("edge[2] = %+v, want second episode raise with 3 frame(s)", edges[2])
	}
	if edges[3].raised || edges[3].detail != ClearUnstampedHoldExpired {
		t.Fatalf("edge[3] = %+v, want second clear with ClearUnstampedHoldExpired", edges[3])
	}
}

func TestUnstampedIngressCounterResetDoesNotWrapOrFalseAlarm18775(t *testing.T) {
	t0 := time.Unix(2_000_000, 0)

	// Case 1: Helper restart resets counter to 0 from non-zero baseline.
	t.Run("reset_to_zero", func(t *testing.T) {
		var edges []bool
		tr := NewTracker(testLink(t), func(_ Link, raised bool, _ string) {
			edges = append(edges, raised)
		})
		tr.ObserveUnstampedIngressDrops(100, t0)
		tr.ObserveUnstampedIngressDrops(0, t0.Add(time.Second))
		if got := tr.UnstampedAlarm(t0.Add(time.Second)); got != "" {
			t.Fatalf("counter reset to 0 wrapped or false-alarmed: %q", got)
		}
		if len(edges) != 0 {
			t.Fatalf("edges after reset = %v, want empty", edges)
		}
		// Subsequent increase from new baseline 0 raises cleanly.
		tr.ObserveUnstampedIngressDrops(4, t0.Add(2*time.Second))
		if got := tr.UnstampedAlarm(t0.Add(2 * time.Second)); !strings.Contains(got, "4 frame(s)") {
			t.Fatalf("post-reset increase alarm = %q, want 4 frame(s)", got)
		}
		if len(edges) != 1 || !edges[0] {
			t.Fatalf("edges = %v, want [true]", edges)
		}
	})

	// Case 2: Helper restart resets counter to small non-zero value < prev.
	t.Run("reset_to_nonzero_below_prev", func(t *testing.T) {
		var edges []bool
		tr := NewTracker(testLink(t), func(_ Link, raised bool, _ string) {
			edges = append(edges, raised)
		})
		tr.ObserveUnstampedIngressDrops(50, t0)
		tr.ObserveUnstampedIngressDrops(7, t0.Add(time.Second))
		if got := tr.UnstampedAlarm(t0.Add(time.Second)); got != "" {
			t.Fatalf("counter reset to 7 (< 50) wrapped or false-alarmed: %q", got)
		}
		tr.ObserveUnstampedIngressDrops(10, t0.Add(2*time.Second))
		if got := tr.UnstampedAlarm(t0.Add(2 * time.Second)); !strings.Contains(got, "3 frame(s)") {
			t.Fatalf("post-reset delta alarm = %q, want 3 frame(s)", got)
		}
		if len(edges) != 1 || !edges[0] {
			t.Fatalf("edges = %v, want [true]", edges)
		}
	})

	// Case 3: Counter reset while alarm is already held must not clear prematurely.
	t.Run("reset_while_alarm_held", func(t *testing.T) {
		var edges []bool
		tr := NewTracker(testLink(t), func(_ Link, raised bool, _ string) {
			edges = append(edges, raised)
		})
		tr.ObserveUnstampedIngressDrops(0, t0)
		tr.ObserveUnstampedIngressDrops(10, t0.Add(time.Second))
		tr.ObserveUnstampedIngressDrops(0, t0.Add(2*time.Second))
		if got := tr.UnstampedAlarm(t0.Add(2 * time.Second)); !strings.Contains(got, "10 frame(s)") {
			t.Fatalf("reset cleared an active held alarm: %q", got)
		}
		tr.ObserveUnstampedIngressDrops(3, t0.Add(3*time.Second))
		if got := tr.UnstampedAlarm(t0.Add(3 * time.Second)); !strings.Contains(got, "13 frame(s)") {
			t.Fatalf("post-reset accumulation = %q, want 13 frame(s)", got)
		}
		if len(edges) != 1 || !edges[0] {
			t.Fatalf("edges = %v, want single raise [true]", edges)
		}
		tr.Tick(t0.Add(3*time.Second + AlarmHold + time.Second))
		if got := tr.UnstampedAlarm(t0.Add(3*time.Second + AlarmHold + 2*time.Second)); got != "" {
			t.Fatalf("alarm did not clear after hold: %q", got)
		}
		if len(edges) != 2 || edges[1] {
			t.Fatalf("edges = %v, want [true false]", edges)
		}
	})
}

func TestUnstampedIngressCoexistsIndependentlyWithTapAlarm18775(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Unix(3_000_000, 0)
	mon := NewMonitor(nil)
	mon.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	setNow := func(ts time.Time) {
		clockMu.Lock()
		now = ts
		clockMu.Unlock()
	}
	defer mon.Stop()

	link := testLink(t)
	mon.Update([]Link{link})
	tr := mon.trackerFor(link)
	foreign := mac(t, "18:e8:29:2c:13:7a")

	// Seed baseline at t0, raise tap at t0, raise unstamped at t0 + 5m.
	mon.ObserveUnstampedIngressDrops(map[string]uint64{link.Parent: 0})
	tr.Observe(foreign, now)
	if alarms := mon.Alarms(); len(alarms) != 1 || !strings.Contains(alarms[0], "#18719") {
		t.Fatalf("Alarms() after tap raise = %v, want 1 tap alarm", alarms)
	}

	t5m := now.Add(5 * time.Minute)
	setNow(t5m)
	mon.ObserveUnstampedIngressDrops(map[string]uint64{link.Parent: 8})
	alarms := mon.Alarms()
	if len(alarms) != 2 || !strings.Contains(alarms[0], "#18719") || !strings.Contains(alarms[1], "unstamped fabric ingress") {
		t.Fatalf("Alarms() with both raised = %v, want tap + unstamped", alarms)
	}

	// At t0 + 15m + 1s: tap hold expired, unstamped still has ~5m left.
	t15m1s := time.Unix(3_000_000, 0).Add(AlarmHold + time.Second)
	setNow(t15m1s)
	tr.Tick(t15m1s)
	alarms = mon.Alarms()
	if len(alarms) != 1 || !strings.Contains(alarms[0], "unstamped fabric ingress") {
		t.Fatalf("Alarms() after tap hold expiry = %v, want only unstamped alarm", alarms)
	}

	// At t0 + 20m + 1s: unstamped hold expired.
	t20m1s := t5m.Add(AlarmHold + time.Second)
	setNow(t20m1s)
	tr.Tick(t20m1s)
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after both holds expired = %v, want empty", alarms)
	}

	// Reverse order: unstamped raises first, tap raises 5m later; clearing
	// unstamped must not prematurely clear tap.
	tStart := t20m1s.Add(time.Minute)
	setNow(tStart)
	mon.ObserveUnstampedIngressDrops(map[string]uint64{link.Parent: 11})
	tTap := tStart.Add(5 * time.Minute)
	setNow(tTap)
	tr.Observe(foreign, tTap)
	if alarms := mon.Alarms(); len(alarms) != 2 {
		t.Fatalf("Alarms() in reverse order = %v, want 2", alarms)
	}
	tUnstampedExpire := tStart.Add(AlarmHold + time.Second)
	setNow(tUnstampedExpire)
	tr.Tick(tUnstampedExpire)
	alarms = mon.Alarms()
	if len(alarms) != 1 || !strings.Contains(alarms[0], "#18719") {
		t.Fatalf("Alarms() after unstamped expiry = %v, want only tap alarm", alarms)
	}
	tTapExpire := tTap.Add(AlarmHold + time.Second)
	setNow(tTapExpire)
	tr.Tick(tTapExpire)
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after reverse-order expiry = %v, want empty", alarms)
	}
}

func TestUnstampedIngressRetirementAndPerLinkIsolation18775(t *testing.T) {
	var mu sync.Mutex
	var edges []string
	mon := NewMonitor(func(ctx context.Context, _ Link, _ *Tracker) error { <-ctx.Done(); return nil })
	mon.transition = func(l Link, raised bool, detail string) {
		mu.Lock()
		defer mu.Unlock()
		if raised {
			edges = append(edges, "raise "+l.Name)
			return
		}
		edges = append(edges, "clear "+l.Name+": "+detail)
	}
	defer mon.Stop()

	fab0 := testLink(t)
	fab1 := Link{
		Name:          "fab1",
		Parent:        "ge-0-0-3",
		ParentIfindex: 7,
		LocalMAC:      mac(t, "10:66:6a:00:00:03"),
		PeerMAC:       mac(t, "10:66:6a:00:00:04"),
	}
	mon.Update([]Link{fab0, fab1})

	// Seed baselines; non-fabric parent ge-0-0-1 is ignored.
	mon.ObserveUnstampedIngressDrops(map[string]uint64{
		"ge-0-0-0": 0,
		"ge-0-0-1": 100,
		"ge-0-0-3": 0,
	})
	mon.ObserveUnstampedIngressDrops(map[string]uint64{
		"ge-0-0-0": 6,
		"ge-0-0-1": 9999,
		"ge-0-0-3": 0,
	})
	alarms := mon.Alarms()
	if len(alarms) != 1 || !strings.Contains(alarms[0], "fab0 (ge-0-0-0)") || !strings.Contains(alarms[0], "6 frame(s)") {
		t.Fatalf("Alarms() = %v, want only fab0 with 6 frame(s)", alarms)
	}

	// Partial map omitting ge-0-0-0 must not reset fab0's baseline.
	mon.ObserveUnstampedIngressDrops(map[string]uint64{
		"ge-0-0-3": 0,
	})
	mon.ObserveUnstampedIngressDrops(map[string]uint64{
		"ge-0-0-0": 6,
		"ge-0-0-3": 0,
	})
	alarms = mon.Alarms()
	if len(alarms) != 1 || !strings.Contains(alarms[0], "6 frame(s)") {
		t.Fatalf("partial status reset baseline: %v", alarms)
	}

	// Re-keying fab0 retires the old tracker (logging its clear), removes its
	// alarm, and seeding the new tracker with the old cumulative count 6 must
	// not falsely re-raise.
	oldTracker := mon.trackerFor(fab0)
	moved := fab0
	moved.PeerMAC = mac(t, "10:66:6a:00:00:09")
	mon.Update([]Link{moved, fab1})
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after re-key = %v, want empty", alarms)
	}
	// Late sample on retired tracker must be ignored.
	oldTracker.ObserveUnstampedIngressDrops(99, time.Now())
	if got := oldTracker.UnstampedAlarm(time.Now()); got != "" {
		t.Fatalf("retired tracker re-raised alarm: %q", got)
	}
	// Feeding cumulative 6 to re-keyed fab0 seeds baseline without false alarm.
	mon.ObserveUnstampedIngressDrops(map[string]uint64{"ge-0-0-0": 6, "ge-0-0-3": 0})
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("re-keyed link false-alarmed on historical cumulative count: %v", alarms)
	}

	// Raise BOTH tap and unstamped on moved fab0, then tear down with Update(nil).
	mon.trackerFor(moved).Observe(mac(t, "18:e8:29:2c:13:7a"), time.Now())
	mon.ObserveUnstampedIngressDrops(map[string]uint64{"ge-0-0-0": 9, "ge-0-0-3": 0})
	if alarms := mon.Alarms(); len(alarms) != 2 {
		t.Fatalf("Alarms() before Update(nil) = %v, want 2", alarms)
	}
	mon.Update(nil)
	if alarms := mon.Alarms(); len(alarms) != 0 {
		t.Fatalf("Alarms() after Update(nil) = %v, want empty", alarms)
	}

	mu.Lock()
	defer mu.Unlock()
	// Expected edges:
	// 1. raise fab0 (unstamped)
	// 2. clear fab0 (re-key)
	// 3. raise fab0 (tap)
	// 4. raise fab0 (unstamped)
	// 5. clear fab0 (Update(nil) tap)
	// 6. clear fab0 (Update(nil) unstamped)
	if len(edges) != 6 {
		t.Fatalf("edges = %v, want 6 paired raise/clear transitions", edges)
	}
	raises, clears := 0, 0
	for _, e := range edges {
		if strings.HasPrefix(e, "raise ") {
			raises++
		} else if strings.HasPrefix(e, "clear ") {
			clears++
		}
	}
	if raises != 3 || clears != 3 {
		t.Fatalf("raises=%d clears=%d (edges=%v), want 3 raises and 3 clears", raises, clears, edges)
	}
}

type capturedSlogRecord struct {
	level  slog.Level
	msg    string
	reason string
}

type captureSlogHandler struct {
	mu      sync.Mutex
	records []capturedSlogRecord
}

func (h *captureSlogHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *captureSlogHandler) Handle(_ context.Context, r slog.Record) error {
	rec := capturedSlogRecord{level: r.Level, msg: r.Message}
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "reason" {
			rec.reason = a.Value.String()
		}
		return true
	})
	h.mu.Lock()
	h.records = append(h.records, rec)
	h.mu.Unlock()
	return nil
}

func (h *captureSlogHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *captureSlogHandler) WithGroup(string) slog.Handler      { return h }

func (h *captureSlogHandler) snapshot() []capturedSlogRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]capturedSlogRecord, len(h.records))
	copy(out, h.records)
	return out
}

func TestLogTransitionChannelsOnRetirement18775(t *testing.T) {
	link := testLink(t)
	foreign := mac(t, "18:e8:29:2c:13:7a")

	t.Run("unstamped_only_retirement", func(t *testing.T) {
		h := &captureSlogHandler{}
		prev := slog.Default()
		slog.SetDefault(slog.New(h))
		t.Cleanup(func() { slog.SetDefault(prev) })

		mon := NewMonitor(nil)
		mon.Update([]Link{link})
		mon.ObserveUnstampedIngressDrops(map[string]uint64{link.Parent: 0})
		mon.ObserveUnstampedIngressDrops(map[string]uint64{link.Parent: 4})
		mon.Update(nil)

		recs := h.snapshot()
		if len(recs) != 2 {
			t.Fatalf("records = %+v, want 2 (raise + clear)", recs)
		}
		if recs[0].level != slog.LevelWarn || !strings.Contains(recs[0].msg, "#18775") {
			t.Fatalf("record[0] = %+v, want #18775 WARN", recs[0])
		}
		if recs[1].level != slog.LevelInfo ||
			recs[1].msg != "fabric segment: unstamped fabric-ingress alarm cleared (#18775)" ||
			recs[1].reason != "fabric link identity changed or removed" {
			t.Fatalf("record[1] = %+v, want #18775 INFO clear with clean reason", recs[1])
		}
	})

	t.Run("dual_channel_retirement", func(t *testing.T) {
		h := &captureSlogHandler{}
		prev := slog.Default()
		slog.SetDefault(slog.New(h))
		t.Cleanup(func() { slog.SetDefault(prev) })

		mon := NewMonitor(nil)
		mon.Update([]Link{link})
		mon.ObserveUnstampedIngressDrops(map[string]uint64{link.Parent: 0})
		mon.trackerFor(link).Observe(foreign, time.Now())
		mon.ObserveUnstampedIngressDrops(map[string]uint64{link.Parent: 6})
		mon.Update(nil)

		recs := h.snapshot()
		var clear18719, clear18775 int
		for _, r := range recs {
			if r.level != slog.LevelInfo {
				continue
			}
			switch r.msg {
			case "fabric segment: alarm cleared (#18719)":
				clear18719++
			case "fabric segment: unstamped fabric-ingress alarm cleared (#18775)":
				clear18775++
			}
			if r.reason != "fabric link identity changed or removed" {
				t.Errorf("clear record %+v has unexpected reason %q", r, r.reason)
			}
		}
		if clear18719 != 1 || clear18775 != 1 {
			t.Fatalf("clears: #18719=%d #18775=%d (records=%+v), want 1 each", clear18719, clear18775, recs)
		}
	})
}

func TestUnstampedIngressDeltaAfterHoldStartsFreshEpisode18775(t *testing.T) {
	type edge struct {
		raised bool
		detail string
	}
	var edges []edge
	tr := NewTracker(testLink(t), func(_ Link, raised bool, detail string) {
		edges = append(edges, edge{raised: raised, detail: detail})
	})

	t0 := time.Unix(4_000_000, 0)
	tr.ObserveUnstampedIngressDrops(0, t0)
	tr.ObserveUnstampedIngressDrops(5, t0.Add(time.Second))
	if got := tr.UnstampedAlarm(t0.Add(time.Second)); !strings.Contains(got, "5 frame(s)") {
		t.Fatalf("episode 1 alarm = %q, want 5 frame(s)", got)
	}

	// No Tick or quiet poll runs for > AlarmHold; a fresh drop arrives at +17m.
	tNext := t0.Add(time.Second + AlarmHold + 2*time.Minute)
	tr.ObserveUnstampedIngressDrops(8, tNext)
	got := tr.UnstampedAlarm(tNext)
	if !strings.Contains(got, "3 frame(s)") || strings.Contains(got, "8 frame(s)") {
		t.Fatalf("episode 2 alarm = %q, want fresh 3 frame(s) (not stale merged 8)", got)
	}

	if len(edges) != 3 {
		t.Fatalf("edges = %+v, want [raise(5) clear(hold) raise(3)]", edges)
	}
	if !edges[0].raised || !strings.Contains(edges[0].detail, "5 frame(s)") {
		t.Fatalf("edge[0] = %+v, want raise(5)", edges[0])
	}
	if edges[1].raised || edges[1].detail != ClearUnstampedHoldExpired {
		t.Fatalf("edge[1] = %+v, want clear with ClearUnstampedHoldExpired", edges[1])
	}
	if !edges[2].raised || !strings.Contains(edges[2].detail, "3 frame(s)") {
		t.Fatalf("edge[2] = %+v, want raise(3)", edges[2])
	}
}
