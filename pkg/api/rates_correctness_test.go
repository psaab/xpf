package api

import (
	"fmt"
	"math"
	"testing"
	"time"
)

// TestRateHistoryPartialTotalRetainedOnRecoveryRebaseline20637 pins #20637:
// when an interface recovers from an unknown-source outage, its first known
// observation only re-establishes a baseline and does not contribute a delta to
// Total. While another interface contributes a valid delta on that tick, Total
// MUST remain marked PartialTotal=true until every uncovered contributor yields
// a valid delta (both in detailed and overflow tiers), while parent-covered
// VLAN rows remain exempt.
func TestRateHistoryPartialTotalRetainedOnRecoveryRebaseline20637(t *testing.T) {
	t.Run("detailed_tier", func(t *testing.T) {
		h := NewRateHistory()
		t0 := time.Unix(1_730_000_000, 0)

		// Tick 0: initial baseline.
		h.Observe(t0, []RateCounters{
			{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 1000},
			{Name: "ge-0/0/1", Source: RateSourceNetlink, RxBytes: 2000},
		}, 10)
		// Tick 1: both measured -> complete total (8000 + 8000 = 16000 bps).
		h.Observe(t0.Add(1*time.Second), []RateCounters{
			{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 2000},
			{Name: "ge-0/0/1", Source: RateSourceNetlink, RxBytes: 3000},
		}, 10)
		res1 := h.Query(10*time.Minute, "")
		if res1.PartialTotal {
			t.Fatalf("tick 1 (both measured): PartialTotal = true, want false")
		}
		if got := res1.Total[len(res1.Total)-1].RxBps; math.Abs(got-16000) > 1e-6 {
			t.Fatalf("tick 1 Total.RxBps = %v, want 16000", got)
		}

		// Tick 2: ge-0/0/1 goes unknown -> partial total.
		h.Observe(t0.Add(2*time.Second), []RateCounters{
			{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 3000},
			{Name: "ge-0/0/1", Source: RateSourceUnknown},
		}, 10)
		res2 := h.Query(10*time.Minute, "")
		if !res2.PartialTotal {
			t.Fatalf("tick 2 (unknown): PartialTotal = false, want true")
		}

		// Tick 3: ge-0/0/1 returns with a known source, re-establishing its
		// baseline only; ge-0/0/0 publishes a valid 8000 bps delta. Total only
		// includes ge-0/0/0, so PartialTotal MUST stay true.
		h.Observe(t0.Add(3*time.Second), []RateCounters{
			{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 4000},
			{Name: "ge-0/0/1", Source: RateSourceNetlink, RxBytes: 50000},
		}, 10)
		res3 := h.Query(10*time.Minute, "")
		if !res3.PartialTotal {
			t.Fatalf("tick 3 (recovery baseline): PartialTotal = false, want true")
		}
		if got := res3.Total[len(res3.Total)-1].RxBps; math.Abs(got-8000) > 1e-6 {
			t.Fatalf("tick 3 Total.RxBps = %v, want 8000 (ge-0/0/0 only)", got)
		}

		// Tick 4: both interfaces yield valid deltas -> complete again.
		h.Observe(t0.Add(4*time.Second), []RateCounters{
			{Name: "ge-0/0/0", Source: RateSourceNetlink, RxBytes: 5000},
			{Name: "ge-0/0/1", Source: RateSourceNetlink, RxBytes: 51000},
		}, 10)
		res4 := h.Query(10*time.Minute, "")
		if res4.PartialTotal {
			t.Fatalf("tick 4 (recovered measured): PartialTotal = true, want false")
		}
		if got := res4.Total[len(res4.Total)-1].RxBps; math.Abs(got-16000) > 1e-6 {
			t.Fatalf("tick 4 Total.RxBps = %v, want 16000", got)
		}
	})

	t.Run("overflow_tier_and_parent_covered_control", func(t *testing.T) {
		h := NewRateHistory()
		t0 := time.Unix(1_730_000_000, 0)
		mkRows := func(extra RateCounters) []RateCounters {
			rows := make([]RateCounters, 0, MaxRateInterfaces+2)
			for i := 0; i < MaxRateInterfaces-1; i++ {
				rows = append(rows, RateCounters{Name: fmt.Sprintf("if.%04d", i), Source: RateSourceNetlink, RxBytes: 100})
			}
			// Parent-covered VLAN child stays exempt from marking PartialTotal.
			rows = append(rows, RateCounters{Name: "if.0000.10", Source: RateSourceUnknown, CoveredByParent: true})
			rows = append(rows, extra)
			return rows
		}

		h.Observe(t0, mkRows(RateCounters{Name: "if.overflow", Source: RateSourceNetlink, RxBytes: 1000}), 0)
		h.Observe(t0.Add(1*time.Second), mkRows(RateCounters{Name: "if.overflow", Source: RateSourceNetlink, RxBytes: 2000}), 0)
		if h.Query(10*time.Minute, "").PartialTotal {
			t.Fatalf("tick 1 (measured + covered VLAN): PartialTotal = true, want false")
		}

		// Unknown outage on overflow interface.
		h.Observe(t0.Add(2*time.Second), mkRows(RateCounters{Name: "if.overflow", Source: RateSourceUnknown}), 0)
		if !h.Query(10*time.Minute, "").PartialTotal {
			t.Fatalf("tick 2 (overflow unknown): PartialTotal = false, want true")
		}

		// Recovery baseline tick on overflow interface: still partial!
		h.Observe(t0.Add(3*time.Second), mkRows(RateCounters{Name: "if.overflow", Source: RateSourceNetlink, RxBytes: 9000}), 0)
		if !h.Query(10*time.Minute, "").PartialTotal {
			t.Fatalf("tick 3 (overflow recovery baseline): PartialTotal = false, want true")
		}

		// Next valid delta clears PartialTotal even with parent-covered VLAN child.
		h.Observe(t0.Add(4*time.Second), mkRows(RateCounters{Name: "if.overflow", Source: RateSourceNetlink, RxBytes: 10000}), 0)
		res := h.Query(10*time.Minute, "")
		if res.PartialTotal {
			t.Fatalf("tick 4 (overflow recovered measured): PartialTotal = true, want false")
		}
		if got := res.Total[len(res.Total)-1].RxBps; math.Abs(got-8000) > 1e-6 {
			t.Fatalf("tick 4 Total.RxBps = %v, want 8000", got)
		}
	})
}

// TestRateSeriesMinuteSplitAcrossBoundary20644 pins #20644:
// a cross-minute interval (58s..62s at 600 bps bracketed by 58s of 0 bps on
// each side) splits its elapsed weight proportionally across minute 0 and
// minute 1 (20 bps each) while preserving exact-boundary placement, last-valid
// session-gauge semantics, and bounded retention work for huge gaps.
func TestRateSeriesMinuteSplitAcrossBoundary20644(t *testing.T) {
	se := newRateSeries()
	// Minute 0 covers (0, 60]; minute 1 covers (60, 120].
	for sec := int64(1); sec <= 58; sec++ {
		se.add(RateSample{Time: sec, RxBps: 0, ActiveSessions: 11}, 1.0)
	}
	// Delayed 4-second sample spanning (58, 62] at 600 bps (2s in min 0, 2s in min 1).
	se.add(RateSample{Time: 62, RxBps: 600, ActiveSessions: 42}, 4.0)
	for sec := int64(63); sec <= 120; sec++ {
		se.add(RateSample{Time: sec, RxBps: 0, ActiveSessions: 42}, 1.0)
	}
	// Advance into minute 2 to flush minute 1.
	se.add(RateSample{Time: 121, RxBps: 0, ActiveSessions: 99}, 1.0)

	mins := se.minutes.last(10)
	if len(mins) != 2 {
		t.Fatalf("flushed minutes = %d, want 2: %+v", len(mins), mins)
	}
	if mins[0].Time != 60 || math.Abs(mins[0].RxBps-20.0) > 1e-6 {
		t.Fatalf("minute 0 = %+v, want Time=60 RxBps=20", mins[0])
	}
	if mins[0].ActiveSessions != 11 {
		t.Fatalf("minute 0 ActiveSessions = %d, want 11 (prior minute gauge preserved)", mins[0].ActiveSessions)
	}
	if mins[1].Time != 120 || math.Abs(mins[1].RxBps-20.0) > 1e-6 {
		t.Fatalf("minute 1 = %+v, want Time=120 RxBps=20", mins[1])
	}
	if mins[1].ActiveSessions != 42 {
		t.Fatalf("minute 1 ActiveSessions = %d, want 42", mins[1].ActiveSessions)
	}

	// Exact-boundary control: sample ending at second 60 stays in minute 0 and updates gauge.
	seBound := newRateSeries()
	for sec := int64(1); sec <= 59; sec++ {
		seBound.add(RateSample{Time: sec, RxBps: 0, ActiveSessions: 5}, 1.0)
	}
	seBound.add(RateSample{Time: 60, RxBps: 600, ActiveSessions: 17}, 1.0)
	seBound.add(RateSample{Time: 61, RxBps: 0, ActiveSessions: 25}, 1.0)
	bMins := seBound.minutes.last(10)
	if len(bMins) != 1 || bMins[0].Time != 60 || math.Abs(bMins[0].RxBps-10.0) > 1e-6 || bMins[0].ActiveSessions != 17 {
		t.Fatalf("exact boundary minute = %+v, want single minute Time=60 RxBps=10 ActiveSessions=17", bMins)
	}

	// Retention bound control: a 72-hour gap must stay bounded to RateMinuteSamples.
	seHuge := newRateSeries()
	seHuge.add(RateSample{Time: 60, RxBps: 100}, 1.0)
	seHuge.add(RateSample{Time: 60 + 72*3600, RxBps: 250}, float64(72*3600))
	seHuge.add(RateSample{Time: 60 + 72*3600 + 60, RxBps: 250}, 60.0)
	hMins := seHuge.minutes.last(RateMinuteSamples + 10)
	if len(hMins) != RateMinuteSamples {
		t.Fatalf("huge-gap flushed minutes = %d, want capped at %d", len(hMins), RateMinuteSamples)
	}
	lastMin := hMins[len(hMins)-1]
	if math.Abs(lastMin.RxBps-250.0) > 1e-6 {
		t.Fatalf("huge-gap last minute RxBps = %v, want 250", lastMin.RxBps)
	}
}

// TestRateHistoryOverflowResetParityAndPromotion20686 pins #20686:
// a counter reset on interface 513 (overflow tier) produces the exact same
// non-dipping Total as an identical reset on interface 512 (detailed tier),
// transfers its last valid contribution on promotion into detailed history,
// and still invalidates cleanly on RateSourceUnknown.
func TestRateHistoryOverflowResetParityAndPromotion20686(t *testing.T) {
	runResetScenario := func(activeIdx int) (steadyBps, resetBps, recoveredBps float64, resetPartial bool) {
		h := NewRateHistory()
		t0 := time.Unix(1_730_000_000, 0)
		n := MaxRateInterfaces + 1 // 513 interfaces
		mk := func(activeRx uint64) []RateCounters {
			rows := make([]RateCounters, n)
			for i := 0; i < n; i++ {
				rx := uint64(100)
				if i == activeIdx {
					rx = activeRx
				}
				rows[i] = RateCounters{Name: fmt.Sprintf("vlan.%04d", i), Source: RateSourceNetlink, RxBytes: rx}
			}
			return rows
		}
		h.Observe(t0, mk(1000), 1)
		h.Observe(t0.Add(1*time.Second), mk(2000), 1) // 8000 bps
		steady := h.Query(10*time.Minute, "")
		steadyBps = steady.Total[len(steady.Total)-1].RxBps

		// Counter reset on active interface while 512 siblings remain valid idle.
		h.Observe(t0.Add(2*time.Second), mk(10), 1)
		afterReset := h.Query(10*time.Minute, "")
		resetBps = afterReset.Total[len(afterReset.Total)-1].RxBps
		resetPartial = afterReset.PartialTotal

		// Next valid delta after reset: 10 -> 1010 = 8000 bps.
		h.Observe(t0.Add(3*time.Second), mk(1010), 1)
		recovered := h.Query(10*time.Minute, "")
		recoveredBps = recovered.Total[len(recovered.Total)-1].RxBps
		return
	}

	s512, r512, rec512, p512 := runResetScenario(MaxRateInterfaces - 1) // slot 512 (detailed)
	s513, r513, rec513, p513 := runResetScenario(MaxRateInterfaces)     // slot 513 (overflow)
	if math.Abs(s512-8000) > 1e-6 || math.Abs(r512-8000) > 1e-6 || math.Abs(rec512-8000) > 1e-6 || p512 {
		t.Fatalf("slot 512 control = (%v, %v, %v, partial=%v), want (8000, 8000, 8000, false)", s512, r512, rec512, p512)
	}
	if math.Abs(s513-s512) > 1e-6 || math.Abs(r513-r512) > 1e-6 || math.Abs(rec513-rec512) > 1e-6 || p513 != p512 {
		t.Fatalf("slot 513 diverged from slot 512: slot513=(%v, %v, %v, partial=%v) vs slot512=(%v, %v, %v, partial=%v)",
			s513, r513, rec513, p513, s512, r512, rec512, p512)
	}

	// Promotion on reset tick transfers overflowLast into detailed se.lastSample.
	h := NewRateHistory()
	t0 := time.Unix(1_730_000_000, 0)
	mkBase := func(includeZero bool, extraRx uint64) []RateCounters {
		rows := make([]RateCounters, 0, MaxRateInterfaces+1)
		start := 0
		if !includeZero {
			start = 1
		}
		for i := start; i < MaxRateInterfaces; i++ {
			rows = append(rows, RateCounters{Name: fmt.Sprintf("vlan.%04d", i), Source: RateSourceNetlink, RxBytes: 100})
		}
		rows = append(rows, RateCounters{Name: fmt.Sprintf("vlan.%04d", MaxRateInterfaces), Source: RateSourceNetlink, RxBytes: extraRx})
		return rows
	}
	h.Observe(t0, mkBase(true, 1000), 1)
	h.Observe(t0.Add(1*time.Second), mkBase(true, 2000), 1)
	// Evict vlan.0000 over rateInterfaceGraceTicks while overflow keeps 8000 bps.
	rx := uint64(2000)
	now := t0.Add(1 * time.Second)
	for tick := 0; tick < rateInterfaceGraceTicks; tick++ {
		now = now.Add(time.Second)
		rx += 1000
		h.Observe(now, mkBase(false, rx), 1)
	}
	// Next tick promotes vlan.0512 into detailed tier AND resets its counter simultaneously.
	now = now.Add(time.Second)
	h.Observe(now, mkBase(false, 5), 1)
	resPromo := h.Query(10*time.Minute, "")
	if _, ok := resPromo.Interfaces[fmt.Sprintf("vlan.%04d", MaxRateInterfaces)]; !ok {
		t.Fatalf("expected vlan.%04d to be promoted into detailed Interfaces", MaxRateInterfaces)
	}
	if got := resPromo.Total[len(resPromo.Total)-1].RxBps; math.Abs(got-8000) > 1e-6 {
		t.Fatalf("promotion+reset tick dropped Total.RxBps to %v, want 8000", got)
	}

	// Unknown source on overflow tier must invalidate overflowLast (no stale carry).
	hUnk := NewRateHistory()
	hUnk.Observe(t0, mkBase(true, 1000), 1)
	hUnk.Observe(t0.Add(1*time.Second), mkBase(true, 2000), 1)
	unkRows := mkBase(true, 0)
	unkRows[len(unkRows)-1].Source = RateSourceUnknown
	hUnk.Observe(t0.Add(2*time.Second), unkRows, 1)
	resUnk := hUnk.Query(10*time.Minute, "")
	if !resUnk.PartialTotal {
		t.Fatalf("overflow unknown tick must mark PartialTotal=true")
	}
	if got := resUnk.Total[len(resUnk.Total)-1].RxBps; math.Abs(got-0) > 1e-6 {
		t.Fatalf("overflow unknown tick must not carry stale 8000 bps into Total: got %v", got)
	}
}
