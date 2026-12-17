package monitoriface

import (
	"bytes"
	"strings"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestRenderTrafficSummaryInvalidatesChangedKernelMapping20634 verifies #20634:
// when a stable display alias (e.g. fab0) moves from backing device A to B
// whose cumulative counters are larger, the transition frame must render n/a
// (not a cross-device spike) for that row and aggregate totals, while the
// following stable B interval measures normally and an unchanged mapping
// control computes normal rates.
func TestRenderTrafficSummaryInvalidatesChangedKernelMapping20634(t *testing.T) {
	t0 := time.Now().Add(-2 * time.Second)
	t1 := t0.Add(time.Second)
	t2 := t1.Add(time.Second)

	names := []string{"fab0", "ge-0/0/0"}
	prev := map[string]*Snapshot{
		"fab0": {
			KernelName: "enp1s0f0",
			RxPkts:     100, TxPkts: 50,
			RxBytes: 10_000, TxBytes: 5_000,
			Timestamp: t0,
		},
		"ge-0/0/0": {
			KernelName: "ge-0-0-0",
			RxPkts:     200, TxPkts: 100,
			RxBytes: 20_000, TxBytes: 10_000,
			Timestamp: t0,
		},
	}

	// Transition frame: fab0 remaps to enp1s0f1 with much larger counters.
	currTransition := map[string]*Snapshot{
		"fab0": {
			KernelName: "enp1s0f1",
			RxPkts:     100_100, TxPkts: 50_050,
			RxBytes: 10_010_000, TxBytes: 5_005_000,
			Timestamp: t1,
		},
		"ge-0/0/0": {
			KernelName: "ge-0-0-0",
			RxPkts:     210, TxPkts: 105,
			RxBytes: 21_000, TxBytes: 10_500,
			Timestamp: t1,
		},
	}

	for _, mode := range []SummaryMode{
		SummaryModeCombined,
		SummaryModePackets,
		SummaryModeBytes,
		SummaryModeDelta,
		SummaryModeRate,
	} {
		var buf bytes.Buffer
		RenderTrafficSummary(&buf, "fw", names, map[string]string{"fab0": "enp1s0f1", "ge-0/0/0": "ge-0-0-0"}, currTransition, prev, mode, t0)
		out := buf.String()

		var fabLine, geLine, totalLine string
		for _, ln := range strings.Split(out, "\n") {
			trimmed := strings.TrimSpace(ln)
			switch {
			case strings.HasPrefix(trimmed, "fab0:"):
				fabLine = trimmed
			case strings.HasPrefix(trimmed, "ge-0/0/0:"):
				geLine = trimmed
			case strings.HasPrefix(trimmed, "total:"):
				totalLine = trimmed
			}
		}
		if !strings.Contains(fabLine, "n/a") {
			t.Errorf("mode=%s transition fab0 row must render n/a, got %q", SummaryModeLabel(mode), fabLine)
		}
		if strings.Contains(fabLine, "100.00K") || strings.Contains(fabLine, "100000") {
			t.Errorf("mode=%s transition fab0 row leaked cross-device spike: %q", SummaryModeLabel(mode), fabLine)
		}
		if strings.Contains(geLine, "n/a") {
			t.Errorf("mode=%s unchanged ge-0/0/0 control must remain numeric, got %q", SummaryModeLabel(mode), geLine)
		}
		if !strings.Contains(totalLine, "n/a") {
			t.Errorf("mode=%s transition total row must reflect invalidated member, got %q", SummaryModeLabel(mode), totalLine)
		}
	}

	// Following stable interval on enp1s0f1 measures normally.
	currStable := map[string]*Snapshot{
		"fab0": {
			KernelName: "enp1s0f1",
			RxPkts:     100_120, TxPkts: 50_060,
			RxBytes: 10_012_000, TxBytes: 5_006_000,
			Timestamp: t2,
		},
		"ge-0/0/0": {
			KernelName: "ge-0-0-0",
			RxPkts:     220, TxPkts: 110,
			RxBytes: 22_000, TxBytes: 11_000,
			Timestamp: t2,
		},
	}
	var stableBuf bytes.Buffer
	RenderTrafficSummary(&stableBuf, "fw", names, map[string]string{"fab0": "enp1s0f1", "ge-0/0/0": "ge-0-0-0"}, currStable, currTransition, SummaryModeDelta, t0)
	if strings.Contains(stableBuf.String(), "n/a") {
		t.Fatalf("following stable interval must measure normally, got:\n%s", stableBuf.String())
	}
	if !strings.Contains(stableBuf.String(), "20") || !strings.Contains(stableBuf.String(), "30") {
		t.Fatalf("following stable delta missing expected counts (20 rx, 30 total):\n%s", stableBuf.String())
	}
}

// TestRenderTrafficSummaryMarksRepeatedDataplaneReadFailures20640 verifies #20640:
// two consecutive snapshots with DataplaneCountersNote set and identical kernel
// fallback counters must render n/a + note in every summary mode rather than
// presenting kernel fallback diffs as measured zero traffic, while healthy idle
// and authoritative kernel-only controls still render measured zero.
func TestRenderTrafficSummaryMarksRepeatedDataplaneReadFailures20640(t *testing.T) {
	t0 := time.Now().Add(-2 * time.Second)
	t1 := t0.Add(time.Second)

	names := []string{"ge-0/0/0"}
	knames := map[string]string{"ge-0/0/0": "ge-0-0-0"}

	erroredPrev := map[string]*Snapshot{
		"ge-0/0/0": {
			KernelName: "ge-0-0-0",
			RxPkts:     50, TxPkts: 50,
			RxBytes: 5000, TxBytes: 5000,
			DataplaneCountersNote: "helper status unavailable",
			Timestamp:             t0,
		},
	}
	erroredCurr := map[string]*Snapshot{
		"ge-0/0/0": {
			KernelName: "ge-0-0-0",
			RxPkts:     50, TxPkts: 50,
			RxBytes: 5000, TxBytes: 5000,
			DataplaneCountersNote: "helper status unavailable",
			Timestamp:             t1,
		},
	}

	modes := []SummaryMode{
		SummaryModeCombined,
		SummaryModePackets,
		SummaryModeBytes,
		SummaryModeDelta,
		SummaryModeRate,
	}
	for _, mode := range modes {
		var buf bytes.Buffer
		RenderTrafficSummary(&buf, "fw", names, knames, erroredCurr, erroredPrev, mode, t0)
		out := buf.String()
		if !strings.Contains(out, "n/a") {
			t.Errorf("mode=%s repeated dataplane error must render n/a:\n%s", SummaryModeLabel(mode), out)
		}
		if !strings.Contains(out, "dataplane counters unavailable") {
			t.Errorf("mode=%s repeated dataplane error must include unavailability note:\n%s", SummaryModeLabel(mode), out)
		}
	}

	// Healthy idle + authoritative unbound kernel controls must still render measured zero.
	healthyPrev := map[string]*Snapshot{
		"ge-0/0/0": {KernelName: "ge-0-0-0", RxPkts: 50, TxPkts: 50, RxBytes: 5000, TxBytes: 5000, Timestamp: t0},
	}
	healthyCurr := map[string]*Snapshot{
		"ge-0/0/0": {KernelName: "ge-0-0-0", RxPkts: 50, TxPkts: 50, RxBytes: 5000, TxBytes: 5000, Timestamp: t1},
	}
	for _, mode := range modes {
		var buf bytes.Buffer
		RenderTrafficSummary(&buf, "fw", names, knames, healthyCurr, healthyPrev, mode, t0)
		out := buf.String()
		if strings.Contains(out, "n/a") || strings.Contains(out, "unavailable") {
			t.Errorf("mode=%s healthy idle / kernel-only control must render measured zero:\n%s", SummaryModeLabel(mode), out)
		}
	}
}

// TestBuildUserspaceSummaryIndexSingleTraversalAndParity20875 verifies #20875:
// building one UserspaceSummaryIndex traverses ProcessStatus.Bindings exactly
// once regardless of interface count and produces byte-identical traffic sums
// compared to per-interface AggregateUserspaceSnapshot across helper-backed,
// disjoint-source, and unbound interfaces.
func TestBuildUserspaceSummaryIndexSingleTraversalAndParity20875(t *testing.T) {
	status := dpuserspace.ProcessStatus{
		Enabled:                true,
		ForwardingArmed:        true,
		NeighborGeneration:     12,
		LastSnapshotGeneration: 34,
		Bindings: []dpuserspace.BindingStatus{
			{Interface: "ge-0-0-0", Ready: true, Bound: true, XSKRegistered: true, ZeroCopy: true, RXPackets: 100, RXBytes: 6400, TXPackets: 80, TXBytes: 5120},
			{Interface: "ge-0-0-0", Ready: true, Bound: true, XSKRegistered: true, ZeroCopy: false, RXPackets: 50, RXBytes: 3200, TXPackets: 20, TXBytes: 1280},
			{Interface: "ge-0-0-1", Ready: true, Bound: true, XSKRegistered: true, ZeroCopy: true, RXPackets: 300, RXBytes: 19200, TXPackets: 200, TXBytes: 12800},
			{Interface: "ge-0-0-2", Ready: false, Bound: true, RXPackets: 10, RXBytes: 640, TXPackets: 5, TXBytes: 320},
		},
	}

	idx := BuildUserspaceSummaryIndex(status)
	if idx.bindingsVisited != len(status.Bindings) {
		t.Fatalf("bindingsVisited = %d, want exactly one pass (%d)", idx.bindingsVisited, len(status.Bindings))
	}

	// Look up 4 interfaces (3 bound + 1 unbound) and compare against AggregateUserspaceSnapshot.
	ifaces := []string{"ge-0-0-0", "ge-0-0-1", "ge-0-0-2", "fxp0"}
	for _, kn := range ifaces {
		got := idx.Lookup(kn)
		want := AggregateUserspaceSnapshot(kn, status)
		if got.Bindings != want.Bindings ||
			got.ReadyBindings != want.ReadyBindings ||
			got.BoundBindings != want.BoundBindings ||
			got.XSKRegistered != want.XSKRegistered ||
			got.ZeroCopyBindings != want.ZeroCopyBindings ||
			got.RxPackets != want.RxPackets ||
			got.RxBytes != want.RxBytes ||
			got.TxPackets != want.TxPackets ||
			got.TxBytes != want.TxBytes ||
			hasUserspaceTrafficSource(got) != hasUserspaceTrafficSource(want) {
			t.Fatalf("iface %s index mismatch:\ngot:  %+v\nwant: %+v", kn, got, want)
		}
	}

	// Verify byte-identical RenderTrafficSummary output for both helper-backed
	// (DataplaneCountersIncludeUserspace=true) and disjoint-source (=false) modes.
	t0 := time.Now().Add(-time.Second)
	t1 := t0.Add(time.Second)
	for _, includeUserspace := range []bool{false, true} {
		var indexedOut, directOut bytes.Buffer
		knames := map[string]string{"ge-0/0/0": "ge-0-0-0", "ge-0/0/1": "ge-0-0-1", "fxp0": "fxp0"}
		names := []string{"ge-0/0/0", "ge-0/0/1", "fxp0"}
		makeSnaps := func(lookup func(string) *UserspaceSnapshot, mult uint64, ts time.Time) map[string]*Snapshot {
			m := make(map[string]*Snapshot, len(names))
			for _, name := range names {
				u := lookup(knames[name])
				uCopy := *u
				uCopy.RxPackets *= mult
				uCopy.RxBytes *= mult
				uCopy.TxPackets *= mult
				uCopy.TxBytes *= mult
				m[name] = &Snapshot{
					KernelName:                        knames[name],
					RxPkts:                            10 * mult,
					TxPkts:                            5 * mult,
					RxBytes:                           1000 * mult,
					TxBytes:                           500 * mult,
					Userspace:                         &uCopy,
					DataplaneCountersIncludeUserspace: includeUserspace && hasUserspaceTrafficSource(&uCopy),
					Timestamp:                         ts,
				}
			}
			return m
		}
		RenderTrafficSummary(&indexedOut, "fw", names, knames, makeSnaps(idx.Lookup, 2, t1), makeSnaps(idx.Lookup, 1, t0), SummaryModeCombined, t0)
		RenderTrafficSummary(&directOut, "fw", names, knames,
			makeSnaps(func(kn string) *UserspaceSnapshot { return AggregateUserspaceSnapshot(kn, status) }, 2, t1),
			makeSnaps(func(kn string) *UserspaceSnapshot { return AggregateUserspaceSnapshot(kn, status) }, 1, t0),
			SummaryModeCombined, t0)
		if indexedOut.String() != directOut.String() {
			t.Fatalf("includeUserspace=%v summary diverged:\nindexed:\n%s\ndirect:\n%s", includeUserspace, indexedOut.String(), directOut.String())
		}
	}
}

// TestRenderSingleInterfaceRecoversBaselineAfterDataplaneFailure20640 verifies
// #20640 single-interface baseline recovery:
//  1. When tick 0 captures a failed dataplane snapshot (DataplaneCountersNote != ""),
//     tick 1 recovery rebaselines cleanly ([n/a]) and clears the poisoned baseline
//     note so tick 2 renders real numeric [delta] values instead of staying stuck
//     at [n/a].
//  2. When tick 0 is healthy, tick 1 suffers a transient dataplane read failure
//     whose fallback counters differ in magnitude and domain, and tick 2 recovers,
//     tick 2 preserves the healthy tick 0 baseline instead of spuriously
//     rebaselining against the failed prev frame.
func TestRenderSingleInterfaceRecoversBaselineAfterDataplaneFailure20640(t *testing.T) {
	t0 := time.Now().Add(-3 * time.Second)
	t1 := t0.Add(time.Second)
	t2 := t1.Add(time.Second)

	t.Run("tick0_failed_then_recovers", func(t *testing.T) {
		snap0 := Snapshot{
			KernelName:            "ge-0-0-0",
			RxPkts:                50,
			TxPkts:                25,
			RxBytes:               5000,
			TxBytes:               2500,
			DataplaneCountersNote: "helper status unavailable",
			Timestamp:             t0,
		}
		baseline := snap0

		var buf0 bytes.Buffer
		RenderSingleInterface(&buf0, "fw", "ge-0/0/0", "ge-0-0-0", &snap0, nil, &baseline, t0, "")
		if !strings.Contains(buf0.String(), "[n/a]") {
			t.Fatalf("tick 0 failed frame must render [n/a], got:\n%s", buf0.String())
		}

		// Tick 1 recovers: must rebaseline ([n/a]) and clear baseline.DataplaneCountersNote.
		snap1 := Snapshot{
			KernelName:                        "ge-0-0-0",
			RxPkts:                            100,
			TxPkts:                            50,
			RxBytes:                           10000,
			TxBytes:                           5000,
			DataplaneCountersIncludeUserspace: true,
			Timestamp:                         t1,
		}
		var buf1 bytes.Buffer
		RenderSingleInterface(&buf1, "fw", "ge-0/0/0", "ge-0-0-0", &snap1, &snap0, &baseline, t0, "")
		out1 := buf1.String()
		for _, label := range []string{"Input  bytes:", "Output bytes:", "Input  packets:", "Output packets:"} {
			if !lineContains(out1, label, "[n/a]") {
				t.Errorf("tick 1 recovery must rebaseline %q to [n/a], got:\n%s", label, out1)
			}
		}
		if baseline.DataplaneCountersNote != "" {
			t.Fatalf("tick 1 recovery must clear baseline.DataplaneCountersNote, got %q", baseline.DataplaneCountersNote)
		}

		// Tick 2 advances counters: must render real numeric deltas against tick 1.
		snap2 := Snapshot{
			KernelName:                        "ge-0-0-0",
			RxPkts:                            140,
			TxPkts:                            75,
			RxBytes:                           14000,
			TxBytes:                           7500,
			DataplaneCountersIncludeUserspace: true,
			Timestamp:                         t2,
		}
		var buf2 bytes.Buffer
		RenderSingleInterface(&buf2, "fw", "ge-0/0/0", "ge-0-0-0", &snap2, &snap1, &baseline, t0, "")
		out2 := buf2.String()
		wantDeltas := map[string]string{
			"Input  bytes:":   "[4000]",
			"Output bytes:":   "[2500]",
			"Input  packets:": "[40]",
			"Output packets:": "[25]",
		}
		for label, want := range wantDeltas {
			if !lineContains(out2, label, want) {
				t.Errorf("tick 2 %q expected %s, got:\n%s", label, want, out2)
			}
			if lineContains(out2, label, "[n/a]") {
				t.Errorf("tick 2 %q stuck at [n/a], got:\n%s", label, out2)
			}
		}
	})

	t.Run("transient_tick1_failure_preserves_healthy_baseline", func(t *testing.T) {
		snap0 := Snapshot{
			KernelName:                        "ge-0-0-0",
			RxPkts:                            100,
			TxPkts:                            50,
			RxBytes:                           10000,
			TxBytes:                           5000,
			DataplaneCountersIncludeUserspace: true,
			Timestamp:                         t0,
		}
		baseline := snap0

		// Tick 1 fails with larger kernel-fallback counters and flipped domain.
		snap1 := Snapshot{
			KernelName:                        "ge-0-0-0",
			RxPkts:                            9999,
			TxPkts:                            9999,
			RxBytes:                           999999,
			TxBytes:                           999999,
			DataplaneCountersIncludeUserspace: false,
			DataplaneCountersNote:             "helper status unavailable",
			Timestamp:                         t1,
		}
		var buf1 bytes.Buffer
		RenderSingleInterface(&buf1, "fw", "ge-0/0/0", "ge-0-0-0", &snap1, &snap0, &baseline, t0, "")
		if !strings.Contains(buf1.String(), "[n/a]") {
			t.Fatalf("tick 1 failed frame must render [n/a], got:\n%s", buf1.String())
		}

		// Tick 2 recovers above tick 0: must preserve tick 0 baseline, not rebaseline against failed prev.
		snap2 := Snapshot{
			KernelName:                        "ge-0-0-0",
			RxPkts:                            140,
			TxPkts:                            75,
			RxBytes:                           14000,
			TxBytes:                           7500,
			DataplaneCountersIncludeUserspace: true,
			Timestamp:                         t2,
		}
		var buf2 bytes.Buffer
		RenderSingleInterface(&buf2, "fw", "ge-0/0/0", "ge-0-0-0", &snap2, &snap1, &baseline, t0, "")
		out2 := buf2.String()
		wantDeltas := map[string]string{
			"Input  bytes:":   "[4000]",
			"Output bytes:":   "[2500]",
			"Input  packets:": "[40]",
			"Output packets:": "[25]",
		}
		for label, want := range wantDeltas {
			if !lineContains(out2, label, want) {
				t.Errorf("tick 2 %q expected preserved tick-0 delta %s, got:\n%s", label, want, out2)
			}
			if lineContains(out2, label, "[n/a]") {
				t.Errorf("tick 2 %q spuriously rebaselined to [n/a], got:\n%s", label, out2)
			}
		}
	})
}

func lineContains(output, prefix, needle string) bool {
	for _, ln := range strings.Split(output, "\n") {
		if strings.Contains(ln, prefix) {
			return strings.Contains(ln, needle)
		}
	}
	return false
}
