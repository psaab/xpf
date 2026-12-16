package api

import (
	"testing"
	"time"
)

// TestRateHistoryBackwardClockStepRejoinsWallClockAndPreservesCutoff20360 pins
// #20360: a backward wall-clock step must NOT turn into a persistent future
// timestamp offset under steady 1s ticks, must keep stored 1s and 1m series
// strictly monotonic, and must preserve #19773 window cutoff expiration.
func TestRateHistoryBackwardClockStepRejoinsWallClockAndPreservesCutoff20360(t *testing.T) {
	h := NewRateHistory()
	base := time.Unix(1_730_000_200, 0)

	// 1. Feed 5 normal 1s ticks (wall clock 200..204).
	rx := uint64(1000)
	h.Observe(base, []RateCounters{{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: rx}}, 5)
	for sec := 1; sec <= 4; sec++ {
		rx += 1000
		h.Observe(base.Add(time.Duration(sec)*time.Second), []RateCounters{
			{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: rx},
		}, 5)
	}

	// 2. Step wall clock backward by 30s (to 174), then tick steadily 5 more seconds (175..179).
	stepped := base.Add(-26 * time.Second) // 204 - 30 = 174
	rx += 1000
	h.Observe(stepped, []RateCounters{{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: rx}}, 5)
	for sec := 1; sec <= 5; sec++ {
		rx += 1000
		h.Observe(stepped.Add(time.Duration(sec)*time.Second), []RateCounters{
			{Name: "ge-0/0/0", Source: RateSourceDataplane, RxBytes: rx},
		}, 5)
	}

	finalNow := stepped.Add(5 * time.Second) // 179
	res := h.QueryAt(finalNow, 10*time.Minute, "ge-0/0/0")
	samples := res.Interfaces["ge-0/0/0"]
	if len(samples) < 5 {
		t.Fatalf("expected >= 5 samples after backward step, got %d (%+v)", len(samples), samples)
	}
	for i := 1; i < len(samples); i++ {
		if samples[i].Time <= samples[i-1].Time {
			t.Fatalf("non-monotonic 1s timestamps after backward clock step: [%d]=%d <= [%d]=%d",
				i, samples[i].Time, i-1, samples[i-1].Time)
		}
	}
	last := samples[len(samples)-1]
	if last.Time != finalNow.Unix() {
		t.Fatalf("latest sample timestamp = %d, want exact wall-clock %d (future offset persisted!)", last.Time, finalNow.Unix())
	}
	for i, s := range res.Total {
		if s.Time > finalNow.Unix() {
			t.Fatalf("Total[%d].Time = %d exceeds wall-clock asOf=%d", i, s.Time, finalNow.Unix())
		}
	}

	// 3. Window cutoff (#19773): if sampling stops at finalNow, querying 11s
	// later with a 10s window must expire ALL samples (not retain future-offset
	// samples past the window).
	expired := h.QueryAt(finalNow.Add(11*time.Second), 10*time.Second, "ge-0/0/0")
	if len(expired.Interfaces["ge-0/0/0"]) != 0 || len(expired.Total) != 0 {
		t.Fatalf("expired samples survived 10s cutoff after backward clock step: iface=%+v total=%+v",
			expired.Interfaces["ge-0/0/0"], expired.Total)
	}

	// 4. Direct monotonic-dt backward step on rateSeries.add (as happens with
	// Go time.Now() carrying a monotonic clock reading while NTP steps wall
	// clock back 30s): both 1s and flushed 1m rings stay strictly monotonic and
	// aligned with wall clock.
	se := newRateSeries()
	tWall := int64(1_730_000_120)
	for sec := int64(0); sec < 70; sec++ {
		se.add(RateSample{Time: tWall + sec, RxBps: 8000}, 1)
	}
	// Step wall clock back 30s while monotonic dt remains +1s for 5 ticks.
	steppedWall := tWall + 69 - 30
	for sec := int64(0); sec < 5; sec++ {
		se.add(RateSample{Time: steppedWall + sec, RxBps: 8000}, 1)
	}
	wantLast := steppedWall + 4
	secRing := se.seconds.last(80)
	if secRing[len(secRing)-1].Time != wantLast {
		t.Fatalf("monotonic-dt backward step last Time = %d, want %d", secRing[len(secRing)-1].Time, wantLast)
	}
	for i := 1; i < len(secRing); i++ {
		if secRing[i].Time <= secRing[i-1].Time {
			t.Fatalf("1s ring non-monotonic at %d: %+v", i, secRing[i-1:i+1])
		}
	}
	// Flush another minute and check minute ring monotonicity and non-future timestamps.
	se.add(RateSample{Time: wantLast + 65, RxBps: 8000}, 65)
	minRing := se.minutes.last(10)
	for i := 1; i < len(minRing); i++ {
		if minRing[i].Time <= minRing[i-1].Time {
			t.Fatalf("1m ring non-monotonic after backward step at %d: %+v", i, minRing)
		}
	}
	for i, m := range minRing {
		if m.Time > wantLast+65 {
			t.Fatalf("1m ring[%d].Time = %d exceeds latest wall clock %d", i, m.Time, wantLast+65)
		}
	}
}
