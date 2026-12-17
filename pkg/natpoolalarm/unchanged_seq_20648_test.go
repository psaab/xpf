package natpoolalarm

import (
	"testing"
	"time"
)

func TestUnchangedStatusSequenceRetainsUtilizationLastSampleAndStaleness20648(t *testing.T) {
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	now := t0
	m, _, vb := newMon()
	m.nowFn = func() time.Time { return now }

	cfg := cfgWith(80, 70, false)
	highPool := PoolStatus{
		PoolName:        "p1",
		AddressCount:    1,
		PortLow:         1,
		PortHigh:        100,
		UsedPorts:       85,
		ExhaustionTotal: 5,
		AllocatorID:     1,
	}

	// Tick 1 (seq 1): raises utilization alarm and establishes exhaustion baseline.
	setExhView9902(vb, cfg, 1, 1, highPool)
	m.evaluate()

	// Tick 2 (seq 2): raises exhaustion alarm too (delta +3) and refreshes utilization.
	now = t0.Add(10 * time.Second)
	highPool.ExhaustionTotal = 8
	setExhView9902(vb, cfg, 2, 1, highPool)
	m.evaluate()

	tRaised := now
	utilAlarms := m.ActiveAlarms()
	exhAlarms := m.ActiveExhaustionAlarms()
	if len(utilAlarms) != 1 || len(exhAlarms) != 1 {
		t.Fatalf("expected 1 util + 1 exh alarm, got util=%d exh=%d", len(utilAlarms), len(exhAlarms))
	}
	if !utilAlarms[0].LastSample.Equal(tRaised) || !exhAlarms[0].LastSample.Equal(tRaised) {
		t.Fatalf("initial LastSample mismatch: util=%v exh=%v want=%v", utilAlarms[0].LastSample, exhAlarms[0].LastSample, tRaised)
	}

	// Tick 3: repeated nonzero StatusSequence (seq 2) at later clock -> neither
	// utilization nor exhaustion LastSample may advance.
	now = t0.Add(30 * time.Second)
	m.evaluate()
	utilAlarms = m.ActiveAlarms()
	exhAlarms = m.ActiveExhaustionAlarms()
	if !utilAlarms[0].LastSample.Equal(tRaised) {
		t.Fatalf("unchanged StatusSequence advanced utilization LastSample: got %v, want %v", utilAlarms[0].LastSample, tRaised)
	}
	if !exhAlarms[0].LastSample.Equal(tRaised) {
		t.Fatalf("unchanged StatusSequence advanced exhaustion LastSample: got %v, want %v", exhAlarms[0].LastSample, tRaised)
	}

	// Mark stale via an unavailable tick, then return a coherent view with the
	// SAME seq 2: must NOT clear stale flag falsely.
	now = t0.Add(40 * time.Second)
	vb.set(View{Available: false})
	m.evaluate()
	if !m.ActiveAlarms()[0].Stale {
		t.Fatal("expected stale=true after unavailable tick")
	}
	now = t0.Add(50 * time.Second)
	setExhView9902(vb, cfg, 2, 1, highPool)
	m.evaluate()
	if !m.ActiveAlarms()[0].Stale {
		t.Fatal("repeated StatusSequence falsely cleared stale flag")
	}
	if !m.ActiveAlarms()[0].LastSample.Equal(tRaised) {
		t.Fatalf("repeated StatusSequence after stale advanced LastSample to %v, want %v", m.ActiveAlarms()[0].LastSample, tRaised)
	}

	// Tick 4: new StatusSequence (seq 3) with equal counters -> clears stale
	// and advances both utilization and exhaustion LastSample.
	now = t0.Add(60 * time.Second)
	setExhView9902(vb, cfg, 3, 1, highPool)
	m.evaluate()
	utilAlarms = m.ActiveAlarms()
	exhAlarms = m.ActiveExhaustionAlarms()
	if utilAlarms[0].Stale {
		t.Fatal("fresh StatusSequence must clear stale flag")
	}
	if !utilAlarms[0].LastSample.Equal(now) {
		t.Fatalf("fresh StatusSequence did not advance utilization LastSample: got %v, want %v", utilAlarms[0].LastSample, now)
	}
	if !exhAlarms[0].LastSample.Equal(now) {
		t.Fatalf("fresh StatusSequence did not advance exhaustion LastSample: got %v, want %v", exhAlarms[0].LastSample, now)
	}

	// Legacy StatusSequence==0 control still advances LastSample.
	now = t0.Add(70 * time.Second)
	setExhView9902(vb, cfg, 0, 1, highPool)
	m.evaluate()
	if !m.ActiveAlarms()[0].LastSample.Equal(now) {
		t.Fatalf("legacy seq=0 did not advance utilization LastSample: got %v, want %v", m.ActiveAlarms()[0].LastSample, now)
	}
}
