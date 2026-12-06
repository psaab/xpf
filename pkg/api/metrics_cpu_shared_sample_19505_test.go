package api

import (
	"math"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestUpdateCPUUtilizationCloselySpacedScrapesReuseCachedSample19505 is the
// primary #19505 regression guard. Multiple scrapers (e.g. HA Prometheus
// replicas or an ad-hoc `curl /metrics`) arriving 0-2 ticks apart share one
// *xpfCollector; previously each scrape unconditionally overwrote
// cpuSamplePrev, so closely spaced scrapes either omitted both CPU gauges
// (dTotal == 0) or emitted quantized {0, 50, 100} * NCPU percent spikes.
func TestUpdateCPUUtilizationCloselySpacedScrapesReuseCachedSample19505(t *testing.T) {
	const cpus = 8.0
	c := &xpfCollector{}

	// Scrape 1: baseline only (no predecessor yet).
	t0 := cpuSample{userNice: 10000, system: 2000, total: 100000}
	if _, _, emit := c.updateCPUUtilization(t0, cpus); emit {
		t.Fatal("first scrape must not emit CPU utilization")
	}

	// Scrape 2: normal 15s interval on 8 cores (12000 ticks at USER_HZ=100).
	// dUserNice = 1200 (10% of total -> 80% of 1 CPU), dSystem = 600 (5% -> 40%).
	t1 := cpuSample{userNice: 11200, system: 2600, total: 112000}
	userPct, sysPct, emit := c.updateCPUUtilization(t1, cpus)
	if !emit {
		t.Fatal("normal 15s scrape must emit CPU utilization")
	}
	if userPct != 80.0 || sysPct != 40.0 {
		t.Fatalf("normal 15s scrape = (%v, %v), want (80, 40)", userPct, sysPct)
	}

	// Closely spaced scrape A: 0 ticks elapsed (same instant). Must reuse
	// cached (80, 40) rather than omitting the gauges.
	userPct, sysPct, emit = c.updateCPUUtilization(t1, cpus)
	if !emit {
		t.Fatal("0-tick closely spaced scrape omitted CPU gauges; want cached sample")
	}
	if userPct != 80.0 || sysPct != 40.0 {
		t.Errorf("0-tick scrape = (%v, %v), want cached (80, 40)", userPct, sysPct)
	}

	// Closely spaced scrape B: 1 tick elapsed (all user). Must reuse cached
	// (80, 40) rather than emitting a 100*NCPU = 800% spike and stealing prev.
	plus1 := cpuSample{userNice: 11201, system: 2600, total: 112001}
	userPct, sysPct, emit = c.updateCPUUtilization(plus1, cpus)
	if !emit {
		t.Fatal("1-tick closely spaced scrape omitted CPU gauges; want cached sample")
	}
	if userPct != 80.0 || sysPct != 40.0 {
		t.Errorf("1-tick scrape = (%v, %v), want cached (80, 40)", userPct, sysPct)
	}

	// Closely spaced scrape C: 2 ticks elapsed (1 user, 1 idle -> 50*NCPU=400%
	// if computed directly). Must still reuse cached (80, 40).
	plus2 := cpuSample{userNice: 11201, system: 2600, total: 112002}
	userPct, sysPct, emit = c.updateCPUUtilization(plus2, cpus)
	if !emit {
		t.Fatal("2-tick closely spaced scrape omitted CPU gauges; want cached sample")
	}
	if userPct != 80.0 || sysPct != 40.0 {
		t.Errorf("2-tick scrape = (%v, %v), want cached (80, 40)", userPct, sysPct)
	}

	// Sub-window scrape right below the 50*NCPU=400 tick threshold.
	subWindow := cpuSample{userNice: 11599, system: 2600, total: 112399}
	userPct, sysPct, emit = c.updateCPUUtilization(subWindow, cpus)
	if !emit {
		t.Fatal("sub-window scrape omitted CPU gauges; want cached sample")
	}
	if userPct != 80.0 || sysPct != 40.0 {
		t.Errorf("sub-window scrape = (%v, %v), want cached (80, 40)", userPct, sysPct)
	}
	if c.cpuSamplePrev != t1 {
		t.Errorf("closely spaced scrapes stole cpuSamplePrev: got %+v, want %+v", c.cpuSamplePrev, t1)
	}

	// Next normal 15s scrape: delta must be computed cleanly against t1
	// (dTotal=12000, dUserNice=2400 -> 160%, dSystem=600 -> 40%).
	t2 := cpuSample{userNice: 13600, system: 3200, total: 124000}
	userPct, sysPct, emit = c.updateCPUUtilization(t2, cpus)
	if !emit {
		t.Fatal("next normal 15s scrape must emit refreshed utilization")
	}
	if userPct != 160.0 || sysPct != 40.0 {
		t.Errorf("next normal 15s scrape = (%v, %v), want (160, 40)", userPct, sysPct)
	}
}

// TestUpdateCPUUtilizationResetRebaselinesAndRecovers19505 verifies that a
// counter reset/wrap (dTotal < 0) or single-field backward regression
// (dUserNice < 0 || dSystem < 0) rebaselines cpuSamplePrev, omits that single
// reset scrape (rather than serving indefinitely frozen stale CPU%), anchors
// cpuSampleAt in sampleCPUUtilization, and recovers cleanly on the very next
// advancing window.
func TestUpdateCPUUtilizationResetRebaselinesAndRecovers19505(t *testing.T) {
	const cpus = 8.0
	c := &xpfCollector{}

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }
	var reads int
	curSample := cpuSample{userNice: 10000, system: 2000, total: 100000}
	readFn := func() (cpuSample, bool) {
		reads++
		return curSample, true
	}

	// Seed baseline and first normal 15s window -> (80, 40).
	c.sampleCPUUtilization(readFn, nowFn, cpus)
	now = now.Add(15 * time.Second)
	curSample = cpuSample{userNice: 11200, system: 2600, total: 112000}
	u, s, emit := c.sampleCPUUtilization(readFn, nowFn, cpus)
	if !emit || u != 80.0 || s != 40.0 {
		t.Fatalf("seed window = (%v, %v, %v), want (80, 40, true)", u, s, emit)
	}

	// Full counter wrap/reset (total drops sharply to 500): must omit once,
	// rebaseline cpuSamplePrev to wrapped, and anchor cpuSampleAt = now.
	now = now.Add(15 * time.Second)
	wrapped := cpuSample{userNice: 10, system: 5, total: 500}
	curSample = wrapped
	if _, _, emit := c.sampleCPUUtilization(readFn, nowFn, cpus); emit {
		t.Fatal("wrapped/reset sample must omit gauges rather than emit stale CPU%")
	}
	if c.cpuSamplePrev != wrapped {
		t.Fatalf("wrapped sample did not rebaseline cpuSamplePrev: got %+v, want %+v", c.cpuSamplePrev, wrapped)
	}
	readsAfterReset := reads

	// Closely spaced scrape right after reset: cpuSampleAt was anchored at the
	// reset, so /proc/stat is NOT reopened and gauges stay omitted until a new
	// window completes.
	now = now.Add(50 * time.Millisecond)
	if _, _, emit := c.sampleCPUUtilization(readFn, nowFn, cpus); emit {
		t.Fatal("closely spaced scrape right after reset must remain omitted")
	}
	if reads != readsAfterReset {
		t.Fatalf("post-reset scrape inside minInterval reopened /proc/stat: reads=%d, want %d", reads, readsAfterReset)
	}

	// Very next advancing post-wrap window recovers cleanly instead of wedging!
	// dTotal = 12500 - 500 = 12000, dUserNice = 990 -> 66%, dSystem = 495 -> 33%.
	now = now.Add(15 * time.Second)
	curSample = cpuSample{userNice: 1000, system: 500, total: 12500}
	u, s, emit = c.sampleCPUUtilization(readFn, nowFn, cpus)
	if !emit || u != 66.0 || s != 33.0 {
		t.Fatalf("post-wrap recovery = (%v, %v, %v), want (66, 33, true)", u, s, emit)
	}

	// Single-field backward regression (total advanced >= minTicks, userNice
	// regressed): must rebaseline and omit once, then recover on next window.
	now = now.Add(15 * time.Second)
	partialUserRegress := cpuSample{userNice: 900, system: 600, total: 24500}
	curSample = partialUserRegress
	if _, _, emit := c.sampleCPUUtilization(readFn, nowFn, cpus); emit {
		t.Fatal("userNice regression must rebaseline and omit once")
	}
	if c.cpuSamplePrev != partialUserRegress {
		t.Fatalf("userNice regression did not rebaseline cpuSamplePrev: got %+v, want %+v", c.cpuSamplePrev, partialUserRegress)
	}

	now = now.Add(15 * time.Second)
	curSample = cpuSample{userNice: 2100, system: 1200, total: 36500}
	u, s, emit = c.sampleCPUUtilization(readFn, nowFn, cpus)
	if !emit || u != 80.0 || s != 40.0 {
		t.Fatalf("post-userNice-regression recovery = (%v, %v, %v), want (80, 40, true)", u, s, emit)
	}

	// Single-field system regression: same clean rebaseline and recovery.
	now = now.Add(15 * time.Second)
	partialSysRegress := cpuSample{userNice: 2500, system: 1100, total: 48500}
	curSample = partialSysRegress
	if _, _, emit := c.sampleCPUUtilization(readFn, nowFn, cpus); emit {
		t.Fatal("system regression must rebaseline and omit once")
	}
	if c.cpuSamplePrev != partialSysRegress {
		t.Fatalf("system regression did not rebaseline cpuSamplePrev: got %+v, want %+v", c.cpuSamplePrev, partialSysRegress)
	}

	now = now.Add(15 * time.Second)
	curSample = cpuSample{userNice: 4900, system: 1700, total: 60500}
	u, s, emit = c.sampleCPUUtilization(readFn, nowFn, cpus)
	if !emit || u != 160.0 || s != 40.0 {
		t.Fatalf("post-system-regression recovery = (%v, %v, %v), want (160, 40, true)", u, s, emit)
	}
}

// TestUpdateCPUUtilizationFirstScrapeCloselySpacedKeepsBaseline19505 verifies
// that closely spaced scrapes arriving after the first baseline scrape (before
// any full window completes) omit the gauges and preserve the original baseline
// so the first full window computes cleanly.
func TestUpdateCPUUtilizationFirstScrapeCloselySpacedKeepsBaseline19505(t *testing.T) {
	const cpus = 4.0
	c := &xpfCollector{}

	t0 := cpuSample{userNice: 5000, system: 1000, total: 50000}
	if _, _, emit := c.updateCPUUtilization(t0, cpus); emit {
		t.Fatal("first scrape must not emit")
	}

	// Closely spaced scrape (1 tick later, all user): must omit and keep t0.
	if _, _, emit := c.updateCPUUtilization(cpuSample{userNice: 5001, system: 1000, total: 50001}, cpus); emit {
		t.Fatal("1-tick scrape before first valid window must not emit")
	}
	// Sub-window scrape right below 50*4 = 200 ticks: must omit and keep t0.
	if _, _, emit := c.updateCPUUtilization(cpuSample{userNice: 5199, system: 1000, total: 50199}, cpus); emit {
		t.Fatal("sub-window scrape before first valid window must not emit")
	}
	if c.cpuSamplePrev != t0 {
		t.Fatalf("sub-window scrape overwrote initial baseline: got %+v, want %+v", c.cpuSamplePrev, t0)
	}

	// Full minimum window on 4 cores (200 ticks): 50 user, 20 system -> 100%, 40%.
	t1 := cpuSample{userNice: 5050, system: 1020, total: 50200}
	userPct, sysPct, emit := c.updateCPUUtilization(t1, cpus)
	if !emit || userPct != 100.0 || sysPct != 40.0 {
		t.Fatalf("first full window = (%v, %v, %v), want (100, 40, true)", userPct, sysPct, emit)
	}
}

// TestUpdateCPUUtilizationIdleSaturationInvalidAndOverflowEdgeCases19505 covers
// 100% idle, 100% saturation over a full window, cpus<=0, non-finite inputs,
// and float64 overflow hardening in cpuUtilization.
func TestUpdateCPUUtilizationIdleSaturationInvalidAndOverflowEdgeCases19505(t *testing.T) {
	const cpus = 8.0
	c := &xpfCollector{}

	// 100% idle interval over a full window must emit (0, 0, true) and cache it.
	t0 := cpuSample{userNice: 1000, system: 500, total: 100000}
	t1 := cpuSample{userNice: 1000, system: 500, total: 112000}
	c.updateCPUUtilization(t0, cpus)
	userPct, sysPct, emit := c.updateCPUUtilization(t1, cpus)
	if !emit || userPct != 0.0 || sysPct != 0.0 {
		t.Fatalf("100%% idle window = (%v, %v, %v), want (0, 0, true)", userPct, sysPct, emit)
	}
	// Closely spaced scrape right after an idle window must still emit (0, 0),
	// not omit the gauges.
	userPct, sysPct, emit = c.updateCPUUtilization(t1, cpus)
	if !emit || userPct != 0.0 || sysPct != 0.0 {
		t.Fatalf("0-tick scrape after idle window = (%v, %v, %v), want (0, 0, true)", userPct, sysPct, emit)
	}

	// Genuine 100% user saturation over a full 15s window must still report 100*NCPU.
	t2 := cpuSample{userNice: 13000, system: 500, total: 124000}
	userPct, sysPct, emit = c.updateCPUUtilization(t2, cpus)
	if !emit || userPct != 800.0 || sysPct != 0.0 {
		t.Fatalf("full-window 100%% saturation = (%v, %v, %v), want (800, 0, true)", userPct, sysPct, emit)
	}

	// Invalid cpus <= 0: must skip without mutating predecessor.
	if _, _, emit := c.updateCPUUtilization(cpuSample{userNice: 14000, system: 600, total: 136000}, 0); emit {
		t.Error("cpus=0 must not emit")
	}
	if c.cpuSamplePrev != t2 {
		t.Fatalf("cpus=0 mutated cpuSamplePrev to %+v, want %+v", c.cpuSamplePrev, t2)
	}

	// Non-finite sample must never poison cpuSamplePrev or cached output.
	nanSample := cpuSample{userNice: math.NaN(), system: 500, total: math.NaN()}
	userPct, sysPct, emit = c.updateCPUUtilization(nanSample, cpus)
	if !emit || math.IsNaN(userPct) || math.IsNaN(sysPct) || userPct != 800.0 || sysPct != 0.0 {
		t.Fatalf("NaN sample = (%v, %v, %v), want cached (800, 0, true)", userPct, sysPct, emit)
	}
	if c.cpuSamplePrev != t2 {
		t.Fatalf("NaN sample poisoned cpuSamplePrev to %+v, want %+v", c.cpuSamplePrev, t2)
	}

	// Float64 overflow guards in cpuUtilization: huge busy sum or huge cpus
	// must return ok=false rather than +Inf or NaN.
	overflowPrev := cpuSample{userNice: 0, system: 0, total: 0}
	overflowBusy := cpuSample{userNice: math.MaxFloat64 * 0.75, system: math.MaxFloat64 * 0.75, total: math.MaxFloat64}
	if _, _, ok := cpuUtilization(overflowPrev, overflowBusy, 1.0); ok {
		t.Error("cpuUtilization must reject dUserNice+dSystem float64 overflow")
	}
	if _, _, ok := cpuUtilization(t0, t2, math.MaxFloat64); ok {
		t.Error("cpuUtilization must reject userPct/systemPct float64 overflow from huge cpus")
	}
}

// TestSampleCPUUtilizationCachesWithinMinIntervalAndRetriesTickJitter19505
// verifies the collectSystemMetrics sampling path:
//   - closely spaced scrapes within cpuUtilMinInterval reuse cached percentages
//     without re-opening /proc/stat;
//   - 1s scrapes with nsec_to_clock_t truncation (e.g. 796 ticks on 8 cores)
//     still refresh on the first try thanks to 50 ticks/CPU headroom;
//   - cpuSampleAt is stamped AFTER readFn completes so a slow /proc/stat read
//     does not shorten the next minimum interval;
//   - when cpuUtilMinInterval elapses but ticks are still < minTicks,
//     cpuSampleAt is not advanced so the next scrape retries and refreshes;
//   - a transient /proc/stat read error omits gauges without corrupting state,
//     and subsequent scrapes recover cleanly.
func TestSampleCPUUtilizationCachesWithinMinIntervalAndRetriesTickJitter19505(t *testing.T) {
	const cpus = 8.0
	c := &xpfCollector{}

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	var reads int
	var readDelay time.Duration
	curSample := cpuSample{userNice: 10000, system: 2000, total: 100000}
	readOK := true
	readFn := func() (cpuSample, bool) {
		reads++
		if readDelay > 0 {
			now = now.Add(readDelay)
		}
		return curSample, readOK
	}

	// Scrape 1 at t=0: records baseline, emits nothing.
	if _, _, emit := c.sampleCPUUtilization(readFn, nowFn, cpus); emit {
		t.Fatal("first scrape must not emit")
	}
	if reads != 1 {
		t.Fatalf("reads after baseline = %d, want 1", reads)
	}

	// Scrape 2 at t=50ms: inside cpuUtilMinInterval -> skips readFn, still omits.
	now = now.Add(50 * time.Millisecond)
	if _, _, emit := c.sampleCPUUtilization(readFn, nowFn, cpus); emit {
		t.Fatal("closely spaced scrape before first window must not emit")
	}
	if reads != 1 {
		t.Fatalf("reads inside minInterval = %d, want 1 (must not re-read)", reads)
	}

	// Scrape 3 at t=15s: normal window -> reads /proc/stat and emits (80, 40).
	now = now.Add(15 * time.Second)
	curSample = cpuSample{userNice: 11200, system: 2600, total: 112000}
	u, s, emit := c.sampleCPUUtilization(readFn, nowFn, cpus)
	if !emit || u != 80.0 || s != 40.0 {
		t.Fatalf("t=15s scrape = (%v, %v, %v), want (80, 40, true)", u, s, emit)
	}
	if reads != 2 {
		t.Fatalf("reads after normal 15s scrape = %d, want 2", reads)
	}

	// Scrape 4 at t=15.002s (HA replica / ad-hoc curl): inside cpuUtilMinInterval
	// -> skips readFn and returns cached (80, 40).
	now = now.Add(2 * time.Millisecond)
	u, s, emit = c.sampleCPUUtilization(readFn, nowFn, cpus)
	if !emit || u != 80.0 || s != 40.0 {
		t.Fatalf("closely spaced HA scrape = (%v, %v, %v), want cached (80, 40, true)", u, s, emit)
	}
	if reads != 2 {
		t.Fatalf("closely spaced HA scrape must not re-read /proc/stat: reads=%d, want 2", reads)
	}

	// Scrape 5 at t=16.002s: 1s elapsed with nsec_to_clock_t truncation giving
	// 796 ticks (< 800, >= 400 minTicks) AND readFn stalls for 500ms. Must
	// refresh cleanly and stamp cpuSampleAt at post-read completion (16.502s).
	now = now.Add(time.Second)
	readDelay = 500 * time.Millisecond
	curSample = cpuSample{userNice: 11399, system: 2600, total: 112796}
	u, s, emit = c.sampleCPUUtilization(readFn, nowFn, cpus)
	readDelay = 0
	if !emit || math.Abs(u-200.0) > 1e-6 || s != 0.0 {
		t.Fatalf("1s truncated-tick refresh = (%v, %v, %v), want (200, 0, true)", u, s, emit)
	}
	if reads != 3 {
		t.Fatalf("reads after 1s truncated-tick refresh = %d, want 3", reads)
	}

	// Scrape 6 at 900ms after readFn completed (1.4s after readFn started):
	// because cpuSampleAt was stamped AFTER readFn completed, this scrape must
	// still hit cache without reopening /proc/stat.
	now = now.Add(900 * time.Millisecond)
	u, s, emit = c.sampleCPUUtilization(readFn, nowFn, cpus)
	if !emit || math.Abs(u-200.0) > 1e-6 || s != 0.0 {
		t.Fatalf("post-slow-read cached scrape = (%v, %v, %v), want (200, 0, true)", u, s, emit)
	}
	if reads != 3 {
		t.Fatalf("post-slow-read scrape reopened /proc/stat early: reads=%d, want 3", reads)
	}

	// Scrape 7: wall time >= 1s, but tick delta is only 390 (< 400 minTicks).
	// Must serve cached (200, 0) AND NOT advance cpuSampleAt so a scrape 20ms
	// later retries instead of waiting another full second.
	now = now.Add(200 * time.Millisecond) // total 1.1s since post-read stamp
	curSample = cpuSample{userNice: 11500, system: 2650, total: 113186}
	u, s, emit = c.sampleCPUUtilization(readFn, nowFn, cpus)
	if !emit || math.Abs(u-200.0) > 1e-6 || s != 0.0 {
		t.Fatalf("sub-window tick-jitter scrape = (%v, %v, %v), want cached (200, 0, true)", u, s, emit)
	}
	if reads != 4 {
		t.Fatalf("reads after tick-jitter scrape = %d, want 4", reads)
	}

	// Scrape 8 (20ms later): ticks crossed >= 400 -> refreshes!
	// dTotal = 400 (113196 - 112796), dUserNice = 200 -> 400%, dSystem = 40 -> 80%.
	now = now.Add(20 * time.Millisecond)
	curSample = cpuSample{userNice: 11599, system: 2640, total: 113196}
	u, s, emit = c.sampleCPUUtilization(readFn, nowFn, cpus)
	if !emit || u != 400.0 || s != 80.0 {
		t.Fatalf("post-jitter refresh = (%v, %v, %v), want (400, 80, true)", u, s, emit)
	}
	if reads != 5 {
		t.Fatalf("reads after post-jitter refresh = %d, want 5", reads)
	}

	// Scrape 9: transient read failure omits gauges without corrupting state.
	now = now.Add(15 * time.Second)
	readOK = false
	if _, _, emit := c.sampleCPUUtilization(readFn, nowFn, cpus); emit {
		t.Fatal("failed /proc/stat read must omit gauges")
	}
	if c.cpuSamplePrev != curSample {
		t.Fatalf("failed read mutated cpuSamplePrev: got %+v, want %+v", c.cpuSamplePrev, curSample)
	}

	// Scrape 10 immediately recovers once /proc/stat is readable again.
	readOK = true
	curSample = cpuSample{userNice: 12799, system: 3240, total: 125196}
	u, s, emit = c.sampleCPUUtilization(readFn, nowFn, cpus)
	if !emit || u != 80.0 || s != 40.0 {
		t.Fatalf("post-error recovery = (%v, %v, %v), want (80, 40, true)", u, s, emit)
	}
}

// TestSampleCPUUtilizationSerializesConcurrentProcReads19505 verifies that
// parallel scrape lanes invoking sampleCPUUtilization strictly serialize readFn
// executions (making out-of-order /proc/stat reads impossible in production)
// and that every post-interval call actually executes readFn.
func TestSampleCPUUtilizationSerializesConcurrentProcReads19505(t *testing.T) {
	const (
		cpus          = 4.0
		workers       = 8
		itersPerWork  = 10
		wantTotalRead = 1 + workers*itersPerWork
	)
	c := &xpfCollector{}

	var (
		activeReaders atomic.Int32
		maxOverlap    atomic.Int32
		step          atomic.Int64
		sampleSeq     atomic.Int64
	)

	// Each nowFn call advances by 2s (>= cpuUtilMinInterval) so every goroutine
	// enters readFn rather than hitting the interval cache.
	base := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		n := step.Add(1)
		return base.Add(time.Duration(n) * 2 * time.Second)
	}

	readFn := func() (cpuSample, bool) {
		curActive := activeReaders.Add(1)
		for {
			prev := maxOverlap.Load()
			if curActive <= prev || maxOverlap.CompareAndSwap(prev, curActive) {
				break
			}
		}
		time.Sleep(100 * time.Microsecond)
		k := float64(sampleSeq.Add(1))
		activeReaders.Add(-1)
		// Each step adds 400 ticks on 4 cores: 100 user (100%), 40 sys (40%).
		return cpuSample{
			userNice: 10000 + k*100,
			system:   2000 + k*40,
			total:    100000 + k*400,
		}, true
	}

	// Seed baseline.
	if _, _, emit := c.sampleCPUUtilization(readFn, nowFn, cpus); emit {
		t.Fatal("baseline scrape must not emit")
	}

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range itersPerWork {
				u, s, emit := c.sampleCPUUtilization(readFn, nowFn, cpus)
				if !emit {
					t.Errorf("concurrent serialized scrape got emit=false")
					return
				}
				if math.Abs(u-100.0) > 1e-6 || math.Abs(s-40.0) > 1e-6 {
					t.Errorf("concurrent serialized scrape = (%v, %v), want (100, 40)", u, s)
					return
				}
			}
		}()
	}
	wg.Wait()

	if got := maxOverlap.Load(); got != 1 {
		t.Errorf("max concurrent readFn executions = %d, want 1 (must be serialized)", got)
	}
	if got := sampleSeq.Load(); got != wantTotalRead {
		t.Errorf("total serialized readFn executions = %d, want %d", got, wantTotalRead)
	}
}

// TestSampleCPUUtilizationConcurrentMixedCloselySpacedScrapes19505 drives
// concurrent advancing and 0-2ms closely spaced scrapes through
// sampleCPUUtilization under -race against a shared monotonic kernel clock,
// verifying spike-free non-omitted utilization and monotonic predecessor state.
func TestSampleCPUUtilizationConcurrentMixedCloselySpacedScrapes19505(t *testing.T) {
	const cpus = 8.0
	c := &xpfCollector{}

	var (
		clockMu  sync.Mutex
		now      = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		curTotal = 100000.0
		curUser  = 10000.0
		curSys   = 4000.0
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	readFn := func() (cpuSample, bool) {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cpuSample{userNice: curUser, system: curSys, total: curTotal}, true
	}
	advance := func(dt time.Duration, ticks float64, userFrac, sysFrac float64) {
		clockMu.Lock()
		now = now.Add(dt)
		curTotal += ticks
		curUser += ticks * userFrac
		curSys += ticks * sysFrac
		clockMu.Unlock()
	}

	// Seed baseline + first valid 25% user / 10% system (200% / 80% summed) window.
	c.sampleCPUUtilization(readFn, nowFn, cpus)
	advance(15*time.Second, 12000, 0.25, 0.10)
	if u, s, emit := c.sampleCPUUtilization(readFn, nowFn, cpus); !emit || u != 200.0 || s != 80.0 {
		t.Fatalf("seed window = (%v, %v, %v), want (200, 80, true)", u, s, emit)
	}

	var wg sync.WaitGroup
	// Scraper 1: steady 15s intervals (25% user / 10% system).
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 25 {
			advance(15*time.Second, 12000, 0.25, 0.10)
			u, s, emit := c.sampleCPUUtilization(readFn, nowFn, cpus)
			if !emit {
				t.Errorf("steady scraper got emit=false")
				return
			}
			if u < 0 || s < 0 || u > 800 || s > 800 || math.Abs(u-200.0) > 1e-6 || math.Abs(s-80.0) > 1e-6 {
				t.Errorf("steady scraper got unexpected (%v, %v), want (200, 80)", u, s)
				return
			}
		}
	}()

	// Scrapers 2 & 3: closely spaced HA replica / ad-hoc curl hits (0ms apart).
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				u, s, emit := c.sampleCPUUtilization(readFn, nowFn, cpus)
				if !emit {
					t.Errorf("closely spaced scraper got emit=false")
					return
				}
				if math.Abs(u-200.0) > 1e-6 || math.Abs(s-80.0) > 1e-6 {
					t.Errorf("closely spaced scraper got spike (%v, %v), want (200, 80)", u, s)
					return
				}
			}
		}()
	}
	wg.Wait()

	// Verify final predecessor never regressed below the seeded window.
	if c.cpuSamplePrev.total < 112000 {
		t.Errorf("cpuSamplePrev.total regressed to %v (< 112000)", c.cpuSamplePrev.total)
	}
}

// TestCPUUtilizationIdleJitterBoundedTo100TimesCPUs19505 verifies that rare
// tickless-kernel idle backward jitter (where dUserNice+dSystem slightly
// exceeds dTotal) never emits > 100*cpus.
func TestCPUUtilizationIdleJitterBoundedTo100TimesCPUs19505(t *testing.T) {
	prev := cpuSample{userNice: 1000, system: 200, total: 10000}
	cur := cpuSample{userNice: 1101, system: 200, total: 10100} // -1 idle jitter
	u, s, ok := cpuUtilization(prev, cur, 1.0)
	if !ok {
		t.Fatal("expected ok=true")
	}
	if u+s > 100.0+1e-9 || u != 100.0 || s != 0.0 {
		t.Errorf("jittered utilization = (%v, %v), want (100, 0) bounded to 100*cpus", u, s)
	}
}
