package monitoriface

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/vishvananda/netlink"
)

// processStatusCounterReader19373 mirrors dpuserspace.Manager.ReadInterfaceCounters
// on a single ProcessStatus using only the plain 2-method CounterReader surface
// (without implementing userspaceCounterSource).
type processStatusCounterReader19373 struct {
	status *dpuserspace.ProcessStatus
}

func (r *processStatusCounterReader19373) IsLoaded() bool { return true }

func (r *processStatusCounterReader19373) ReadInterfaceCounters(ifindex int) (InterfaceCounters, error) {
	if r.status == nil || r.status.PID == 0 {
		return InterfaceCounters{}, errors.New("userspace interface counters unavailable: helper status not available")
	}
	var out InterfaceCounters
	matched := false
	for _, b := range r.status.Bindings {
		if b.Ifindex != ifindex {
			continue
		}
		matched = true
		out.RxPackets += b.RXPackets
		out.RxBytes += b.RXBytes
		out.TxPackets += b.TXPackets
		out.TxBytes += b.TXBytes
	}
	if !matched {
		return InterfaceCounters{}, fmt.Errorf("%w: no AF_XDP binding covers ifindex %d", ErrInterfaceCountersNotApplicable, ifindex)
	}
	return out, nil
}

// loadedUserspaceAdapter19373 adapts a real dpuserspace.LegacyDataPlaneAdapter
// (with IsLoaded forced true so no BPF shim load is needed) to CounterReader.
type loadedUserspaceAdapter19373 struct {
	adapter *dpuserspace.LegacyDataPlaneAdapter
}

func (a loadedUserspaceAdapter19373) IsLoaded() bool { return true }

func (a loadedUserspaceAdapter19373) ReadInterfaceCounters(ifindex int) (InterfaceCounters, error) {
	ctrs, err := a.adapter.ReadInterfaceCounters(ifindex)
	if err != nil {
		return InterfaceCounters{}, err
	}
	return InterfaceCounters{
		RxPackets: ctrs.RxPackets,
		RxBytes:   ctrs.RxBytes,
		TxPackets: ctrs.TxPackets,
		TxBytes:   ctrs.TxBytes,
	}, nil
}

func (a loadedUserspaceAdapter19373) InterfaceCountersIncludeUserspace() bool { return true }

type explicitUserspaceSourceReader19373 struct {
	counters         InterfaceCounters
	err              error
	includeUserspace bool
}

func (r *explicitUserspaceSourceReader19373) IsLoaded() bool { return true }

func (r *explicitUserspaceSourceReader19373) ReadInterfaceCounters(int) (InterfaceCounters, error) {
	return r.counters, r.err
}

func (r *explicitUserspaceSourceReader19373) InterfaceCountersIncludeUserspace() bool {
	return r.includeUserspace
}

func mustLoopback19373(t *testing.T) *net.Interface {
	t.Helper()
	iface, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("net.InterfaceByName(lo): %v", err)
	}
	return iface
}

func findLine19373(t *testing.T, output, prefix string) string {
	t.Helper()
	for _, line := range strings.Split(output, "\n") {
		if strings.Contains(line, prefix) {
			return line
		}
	}
	t.Fatalf("output missing line containing %q:\n%s", prefix, output)
	return ""
}

// TestReadSnapshotSingleProcessStatusReports1xAcrossSingleAndSummary19373 feeds
// one ProcessStatus (with two queues for the same interface) through BOTH
// CounterReader.ReadInterfaceCounters and StatusReader, proving that
// RenderSingleInterface and all five RenderTrafficSummary modes report exact 1x
// totals, deltas, and rates matching the Userspace dataplane breakdown (#19373).
//
// Fail-on-revert: without DataplaneCountersIncludeUserspace, displayTrafficCounters
// and snapshotTrafficDeltas add snap.Userspace on top of snap.Rx*/Tx*, producing
// 2x totals/deltas/rates everywhere while Userspace dataplane stays 1x.
func TestReadSnapshotSingleProcessStatusReports1xAcrossSingleAndSummary19373(t *testing.T) {
	lo := mustLoopback19373(t)
	baseTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	st1 := dpuserspace.ProcessStatus{
		PID:             4242,
		Enabled:         true,
		ForwardingArmed: true,
		Bindings: []dpuserspace.BindingStatus{
			{
				Interface:     lo.Name,
				Ifindex:       lo.Index,
				Ready:         true,
				Bound:         true,
				XSKRegistered: true,
				RXPackets:     60,
				RXBytes:       60_000,
				TXPackets:     40,
				TXBytes:       40_000,
			},
			{
				Interface:     lo.Name,
				Ifindex:       lo.Index,
				Ready:         true,
				Bound:         true,
				XSKRegistered: true,
				RXPackets:     40,
				RXBytes:       40_000,
				TXPackets:     60,
				TXBytes:       60_000,
			},
		},
	}
	st2 := dpuserspace.ProcessStatus{
		PID:             4242,
		Enabled:         true,
		ForwardingArmed: true,
		Bindings: []dpuserspace.BindingStatus{
			{
				Interface:     lo.Name,
				Ifindex:       lo.Index,
				Ready:         true,
				Bound:         true,
				XSKRegistered: true,
				RXPackets:     1_260,
				RXBytes:       1_260_000,
				TXPackets:     2_040,
				TXBytes:       2_040_000,
			},
			{
				Interface:     lo.Name,
				Ifindex:       lo.Index,
				Ready:         true,
				Bound:         true,
				XSKRegistered: true,
				RXPackets:     840,
				RXBytes:       840_000,
				TXPackets:     1_060,
				TXBytes:       1_060_000,
			},
		},
	}
	// Tick 1 sums: rxPkts=100, rxBytes=100_000, txPkts=100, txBytes=100_000.
	// Tick 2 sums: rxPkts=2100, rxBytes=2_100_000, txPkts=3100, txBytes=3_100_000.
	// Exact 1s 1x deltas: rxPkts=2000, rxBytes=2_000_000 (2.00 MB/s, 16_000_000 bps = 16.00 Mb/s),
	//                     txPkts=3000, txBytes=3_000_000 (3.00 MB/s, 24_000_000 bps = 24.00 Mb/s).

	current := st1
	dp := &processStatusCounterReader19373{status: &current}
	statusReader := func() (dpuserspace.ProcessStatus, error) { return current, nil }

	snap1, err := ReadSnapshot(dp, statusReader, lo.Name)
	if err != nil {
		t.Fatalf("ReadSnapshot tick 1: %v", err)
	}
	snap1.Timestamp = baseTime

	current = st2
	snap2, err := ReadSnapshot(dp, statusReader, lo.Name)
	if err != nil {
		t.Fatalf("ReadSnapshot tick 2: %v", err)
	}
	snap2.Timestamp = baseTime.Add(time.Second)

	if !snap1.DataplaneCountersIncludeUserspace || !snap2.DataplaneCountersIncludeUserspace {
		t.Errorf("DataplaneCountersIncludeUserspace = (%v, %v), want (true, true)",
			snap1.DataplaneCountersIncludeUserspace, snap2.DataplaneCountersIncludeUserspace)
	}
	if snap1.DataplaneCountersNote != "" || snap2.DataplaneCountersNote != "" {
		t.Errorf("unexpected DataplaneCountersNote: tick1=%q tick2=%q",
			snap1.DataplaneCountersNote, snap2.DataplaneCountersNote)
	}

	gotCounters := displayTrafficCounters(&snap2)
	wantCounters := trafficCounters{
		rxBytes: 2_100_000,
		txBytes: 3_100_000,
		rxPkts:  2_100,
		txPkts:  3_100,
	}
	if gotCounters != wantCounters {
		t.Errorf("displayTrafficCounters() = %+v, want exact 1x %+v (double-count regression)", gotCounters, wantCounters)
	}

	gotDeltas := snapshotTrafficDeltas(&snap2, &snap1)
	if gotDeltas.rxBytes != 2_000_000 || gotDeltas.txBytes != 3_000_000 ||
		gotDeltas.rxPkts != 2_000 || gotDeltas.txPkts != 3_000 ||
		gotDeltas.userspaceDropped || gotDeltas.rxBytesReset || gotDeltas.txBytesReset ||
		gotDeltas.rxPktsReset || gotDeltas.txPktsReset {
		t.Errorf("snapshotTrafficDeltas() = %+v, want exact 1x deltas 2000000/3000000/2000/3000 with no drops/resets", gotDeltas)
	}

	// RenderSingleInterface must report exact 1x in Traffic statistics AND match
	// the Userspace dataplane breakdown directly below.
	baseline := snap1
	baselineUS := *snap1.Userspace
	baseline.Userspace = &baselineUS
	var single bytes.Buffer
	RenderSingleInterface(&single, "fw0", "ge-0/0/0", lo.Name, &snap2, &snap1, &baseline, baseTime, "")
	out := single.String()
	if strings.Contains(out, "NOT a measurement") || strings.Contains(out, "rate EXCLUDES userspace") {
		t.Fatalf("healthy bound interface rendered false warning:\n%s", out)
	}
	for prefix, wantParts := range map[string][]string{
		"Input  bytes:":   {"2100000", "(16000000 bps)", "[2000000]"},
		"Output bytes:":   {"3100000", "(24000000 bps)", "[3000000]"},
		"Input  packets:": {"2100", "(2000 pps)", "[2000]"},
		"Output packets:": {"3100", "(3000 pps)", "[3000]"},
		"RX bytes:":       {"2100000", "(16000000 bps)", "[2000000]"},
		"TX bytes:":       {"3100000", "(24000000 bps)", "[3000000]"},
		"RX packets:":     {"2100", "(2000 pps)", "[2000]"},
		"TX packets:":     {"3100", "(3000 pps)", "[3000]"},
	} {
		line := findLine19373(t, out, prefix)
		for _, want := range wantParts {
			if !strings.Contains(line, want) {
				t.Errorf("RenderSingleInterface %q = %q, want substring %q (1x parity)\n%s", prefix, line, want, out)
			}
		}
	}

	// All five RenderTrafficSummary modes must report exact 1x rates/deltas.
	names := []string{"ge-0/0/0"}
	kernelNames := map[string]string{"ge-0/0/0": lo.Name}
	snaps := map[string]*Snapshot{"ge-0/0/0": &snap2}
	prevSnaps := map[string]*Snapshot{"ge-0/0/0": &snap1}

	modeChecks := []struct {
		mode      SummaryMode
		wantRow   []string
		forbidRow []string
	}{
		{
			mode:      SummaryModeCombined,
			wantRow:   []string{"2.00 MB/s", "3.00 MB/s", "5.00 MB/s", "2.00K", "3.00K", "5.00K"},
			forbidRow: []string{"4.00 MB/s", "6.00 MB/s", "10.00 MB/s", "4.00K", "6.00K", "10.00K"},
		},
		{
			mode:      SummaryModePackets,
			wantRow:   []string{"2.00K", "3.00K", "5.00K"},
			forbidRow: []string{"4.00K", "6.00K", "10.00K"},
		},
		{
			mode:      SummaryModeBytes,
			wantRow:   []string{"2.00 MB/s", "3.00 MB/s", "5.00 MB/s"},
			forbidRow: []string{"4.00 MB/s", "6.00 MB/s", "10.00 MB/s"},
		},
		{
			mode:      SummaryModeDelta,
			wantRow:   []string{"2000", "3000", "5000"},
			forbidRow: []string{"4000", "6000", "10000"},
		},
		{
			mode:      SummaryModeRate,
			wantRow:   []string{"16.00 Mb/s", "24.00 Mb/s", "40.00 Mb/s", "2.00K", "3.00K", "5.00K"},
			forbidRow: []string{"32.00 Mb/s", "48.00 Mb/s", "80.00 Mb/s", "4.00K", "6.00K", "10.00K"},
		},
	}
	for _, tc := range modeChecks {
		var buf bytes.Buffer
		RenderTrafficSummary(&buf, "fw0", names, kernelNames, snaps, prevSnaps, tc.mode, baseTime)
		summary := buf.String()
		row := findLine19373(t, summary, "ge-0/0/0:")
		total := findLine19373(t, summary, "total:")
		for _, want := range tc.wantRow {
			if !strings.Contains(row, want) {
				t.Errorf("summary mode %s row = %q, want %q", SummaryModeLabel(tc.mode), row, want)
			}
			if !strings.Contains(total, want) {
				t.Errorf("summary mode %s total = %q, want %q", SummaryModeLabel(tc.mode), total, want)
			}
		}
		for _, bad := range tc.forbidRow {
			if strings.Contains(row, bad) || strings.Contains(total, bad) {
				t.Errorf("summary mode %s contains 2x doubled value %q:\n%s", SummaryModeLabel(tc.mode), bad, summary)
			}
		}
	}
}

// TestReadSnapshotIdleBoundUserspacePreservesAuthoritativeZero19373 verifies
// that an AF_XDP-bound interface with 0 RX/TX bytes does not overwrite its
// authoritative zero with kernel link stats, and transitions smoothly to 1x
// once helper traffic starts without a false reset.
func TestReadSnapshotIdleBoundUserspacePreservesAuthoritativeZero19373(t *testing.T) {
	lo := mustLoopback19373(t)
	baseTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	stIdle := dpuserspace.ProcessStatus{
		PID:             4242,
		Enabled:         true,
		ForwardingArmed: true,
		Bindings: []dpuserspace.BindingStatus{
			{Interface: lo.Name, Ifindex: lo.Index, Ready: true, Bound: true, XSKRegistered: true},
		},
	}
	stActive := dpuserspace.ProcessStatus{
		PID:             4242,
		Enabled:         true,
		ForwardingArmed: true,
		Bindings: []dpuserspace.BindingStatus{
			{
				Interface: lo.Name, Ifindex: lo.Index, Ready: true, Bound: true, XSKRegistered: true,
				RXPackets: 10, RXBytes: 1200, TXPackets: 5, TXBytes: 600,
			},
		},
	}
	current := stIdle
	dp := &processStatusCounterReader19373{status: &current}
	statusReader := func() (dpuserspace.ProcessStatus, error) { return current, nil }

	snap1, err := ReadSnapshot(dp, statusReader, lo.Name)
	if err != nil {
		t.Fatalf("ReadSnapshot idle: %v", err)
	}
	snap1.Timestamp = baseTime
	if !snap1.DataplaneCountersIncludeUserspace {
		t.Fatal("idle bound interface did not set DataplaneCountersIncludeUserspace")
	}
	if snap1.RxBytes != 0 || snap1.TxBytes != 0 || snap1.RxPkts != 0 || snap1.TxPkts != 0 {
		t.Fatalf("idle bound interface leaked kernel fallback counters: rx=%d/%d tx=%d/%d",
			snap1.RxPkts, snap1.RxBytes, snap1.TxPkts, snap1.TxBytes)
	}

	current = stActive
	snap2, err := ReadSnapshot(dp, statusReader, lo.Name)
	if err != nil {
		t.Fatalf("ReadSnapshot active: %v", err)
	}
	snap2.Timestamp = baseTime.Add(time.Second)
	deltas := snapshotTrafficDeltas(&snap2, &snap1)
	if deltas.rxBytesReset || deltas.txBytesReset || deltas.rxPktsReset || deltas.txPktsReset {
		t.Fatalf("idle->active transition produced false reset: %+v", deltas)
	}
	if deltas.rxBytes != 1200 || deltas.txBytes != 600 || deltas.rxPkts != 10 || deltas.txPkts != 5 {
		t.Fatalf("idle->active deltas = %+v, want 1200/600/10/5", deltas)
	}
}

// TestReadSnapshotUnboundKernelPathUsesKernelStatsWithoutFalseBanner19373
// exercises the real dpuserspace.Manager -> LegacyDataPlaneAdapter ->
// ReadInterfaceCounters path for an unbound kernel-path interface (e.g. fxp0,
// em0, lo, fabric, or logical VLAN child) returning
// ErrInterfaceCountersNotApplicable. ReadSnapshot must populate authoritative
// kernel netlink counters, leave DataplaneCountersNote empty, omit the false
// "NOT a measurement" banner, and allow rebaselineInterfaceTrafficCounters to
// run normally (#19373).
func TestReadSnapshotUnboundKernelPathUsesKernelStatsWithoutFalseBanner19373(t *testing.T) {
	lo := mustLoopback19373(t)
	link, err := netlink.LinkByName(lo.Name)
	if err != nil {
		t.Fatalf("netlink.LinkByName(lo): %v", err)
	}
	if link.Attrs().Statistics == nil {
		t.Fatal("loopback link carries no netlink statistics")
	}

	m := dpuserspace.New()
	status := dpuserspace.ProcessStatus{
		PID:             4242,
		Enabled:         true,
		ForwardingArmed: true,
		Bindings: []dpuserspace.BindingStatus{
			{
				Interface:     "ge-0-0-0",
				Ifindex:       lo.Index + 100,
				Ready:         true,
				Bound:         true,
				XSKRegistered: true,
				RXPackets:     999,
				RXBytes:       999_000,
			},
		},
	}

	cases := []struct {
		name        string
		displayName string
		snapshot    *dpuserspace.ConfigSnapshot
	}{
		{
			name:        "unbound management netdev",
			displayName: "fxp0",
			snapshot: &dpuserspace.ConfigSnapshot{
				Interfaces: []dpuserspace.InterfaceSnapshot{
					{Name: "ge-0/0/0.0", Zone: "trust", LinuxName: "ge-0-0-0", Ifindex: lo.Index + 100},
					{Name: "fxp0.0", LinuxName: lo.Name, Ifindex: lo.Index},
				},
			},
		},
		{
			name:        "logical VLAN child",
			displayName: "ge-0/0/0.100",
			snapshot: &dpuserspace.ConfigSnapshot{
				Interfaces: []dpuserspace.InterfaceSnapshot{
					{Name: "ge-0/0/0.0", Zone: "trust", LinuxName: "ge-0-0-0", Ifindex: lo.Index + 100},
					{
						Name:            "ge-0/0/0.100",
						Zone:            "trust",
						LinuxName:       lo.Name,
						Ifindex:         lo.Index,
						ParentLinuxName: "ge-0-0-0",
						ParentIfindex:   lo.Index + 100,
						VLANID:          100,
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m.SeedInterfaceCountersStateForTest(&status, tc.snapshot)

			adapter := dpuserspace.NewLegacyDataPlaneAdapter(m)
			dp := loadedUserspaceAdapter19373{adapter: adapter}

			snap, err := ReadSnapshot(dp, adapter.Status, lo.Name)
			if err != nil {
				t.Fatalf("ReadSnapshot %s: %v", tc.name, err)
			}
			if snap.DataplaneCountersNote != "" {
				t.Errorf("%s got false DataplaneCountersNote = %q", tc.name, snap.DataplaneCountersNote)
			}
			if snap.DataplaneCountersIncludeUserspace {
				t.Errorf("%s unexpectedly set DataplaneCountersIncludeUserspace", tc.name)
			}
			afterLink, err := netlink.LinkByName(lo.Name)
			if err != nil {
				t.Fatalf("netlink.LinkByName(lo) after: %v", err)
			}
			if snap.RxBytes < link.Attrs().Statistics.RxBytes || snap.RxBytes > afterLink.Attrs().Statistics.RxBytes {
				t.Fatalf("%s snap.RxBytes = %d outside kernel stats range [%d, %d]",
					tc.name, snap.RxBytes, link.Attrs().Statistics.RxBytes, afterLink.Attrs().Statistics.RxBytes)
			}

			baseTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
			snap.Timestamp = baseTime.Add(time.Second)
			baseline := &Snapshot{
				RxBytes:   snap.RxBytes + 5000,
				TxBytes:   snap.TxBytes + 5000,
				RxPkts:    snap.RxPkts + 50,
				TxPkts:    snap.TxPkts + 50,
				Timestamp: baseTime,
			}
			prev := *baseline
			var buf bytes.Buffer
			RenderSingleInterface(&buf, "fw0", tc.displayName, lo.Name, &snap, &prev, baseline, baseTime, "")
			out := buf.String()
			if strings.Contains(out, "NOT a measurement") || strings.Contains(out, "dataplane counters unavailable") {
				t.Fatalf("%s rendered false unavailable banner:\n%s", tc.name, out)
			}
			if baseline.RxBytes != snap.RxBytes || baseline.TxBytes != snap.TxBytes ||
				baseline.RxPkts != snap.RxPkts || baseline.TxPkts != snap.TxPkts {
				t.Fatalf("rebaselineInterfaceTrafficCounters was skipped on %s: baseline=%+v snap=%+v",
					tc.name, baseline, snap)
			}
		})
	}
}

// TestReadSnapshotRealDataplaneErrorStillWarnsAndSkipsRebaseline19373 verifies
// that genuine dataplane counter read errors (e.g. helper unavailable, missing
// expected AF_XDP binding, snapshot not ready, BPF map error) still set
// DataplaneCountersNote, render the "NOT a measurement" banner, and skip
// baseline rebaselining.
func TestReadSnapshotRealDataplaneErrorStillWarnsAndSkipsRebaseline19373(t *testing.T) {
	lo := mustLoopback19373(t)
	m := dpuserspace.New()
	// Snapshot expects an AF_XDP binding for lo.Index, but helper status has no
	// binding for it -> genuine non-sentinel read failure.
	status := dpuserspace.ProcessStatus{
		PID:             4242,
		Enabled:         true,
		ForwardingArmed: true,
	}
	snapshot := &dpuserspace.ConfigSnapshot{
		Interfaces: []dpuserspace.InterfaceSnapshot{
			{Name: "ge-0/0/0.0", Zone: "trust", LinuxName: lo.Name, Ifindex: lo.Index},
		},
	}
	m.SeedInterfaceCountersStateForTest(&status, snapshot)

	adapter := dpuserspace.NewLegacyDataPlaneAdapter(m)
	dp := loadedUserspaceAdapter19373{adapter: adapter}

	snap, err := ReadSnapshot(dp, adapter.Status, lo.Name)
	if err != nil {
		t.Fatalf("ReadSnapshot: %v", err)
	}
	if snap.DataplaneCountersNote == "" {
		t.Fatal("missing expected AF_XDP binding did not set DataplaneCountersNote")
	}
	if snap.DataplaneCountersIncludeUserspace {
		t.Fatal("failed dataplane read unexpectedly set DataplaneCountersIncludeUserspace")
	}

	baseTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	snap.Timestamp = baseTime.Add(time.Second)
	wantBaselineRx := snap.RxBytes + 5000
	baseline := &Snapshot{RxBytes: wantBaselineRx, Timestamp: baseTime}
	prev := *baseline
	var buf bytes.Buffer
	RenderSingleInterface(&buf, "fw0", "ge-0/0/0", lo.Name, &snap, &prev, baseline, baseTime, "")
	out := buf.String()
	if !strings.Contains(out, "dataplane counters unavailable") || !strings.Contains(out, "NOT a measurement") {
		t.Fatalf("real dataplane counter error did not render warning banner:\n%s", out)
	}
	if baseline.RxBytes != wantBaselineRx {
		t.Fatalf("real dataplane counter error unexpectedly rebaselined baseline.RxBytes from %d to %d",
			wantBaselineRx, baseline.RxBytes)
	}
}

// TestSourceDomainSwitchResetsAndRebaselinesCleanly19373 verifies that
// transitioning between kernel/BPF fallback (DataplaneCountersIncludeUserspace=false)
// and userspace helper counters (DataplaneCountersIncludeUserspace=true) never
// subtracts across unrelated cumulative epochs, renders n/a for the transition
// tick, rebaselines baseline without mutating baseline.Userspace, and measures
// exact 1x on the following tick.
func TestSourceDomainSwitchResetsAndRebaselinesCleanly19373(t *testing.T) {
	baseTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	origUS := &UserspaceSnapshot{StatusNote: "helper down"}
	baseline := &Snapshot{
		RxBytes:                           50,
		TxBytes:                           60,
		RxPkts:                            1,
		TxPkts:                            2,
		Timestamp:                         baseTime,
		Userspace:                         origUS,
		DataplaneCountersIncludeUserspace: false,
	}
	prev := *baseline

	// Helper starts and reports cumulative 10_000 bytes (larger than kernel 50,
	// so naive subtraction would fabricate a +9950 spike).
	curr := &Snapshot{
		RxBytes:                           10_000,
		TxBytes:                           20_000,
		RxPkts:                            100,
		TxPkts:                            200,
		Timestamp:                         baseTime.Add(time.Second),
		DataplaneCountersIncludeUserspace: true,
		Userspace: &UserspaceSnapshot{
			Bindings:  1,
			RxBytes:   10_000,
			TxBytes:   20_000,
			RxPackets: 100,
			TxPackets: 200,
		},
	}

	window := snapshotTrafficDeltas(curr, &prev)
	if !window.rxBytesReset || !window.txBytesReset || !window.rxPktsReset || !window.txPktsReset {
		t.Fatalf("source-domain switch did not mark window deltas reset: %+v", window)
	}
	if window.rxBytes != 0 || window.txBytes != 0 || window.rxPkts != 0 || window.txPkts != 0 {
		t.Fatalf("source-domain switch returned non-zero cross-epoch deltas: %+v", window)
	}

	baseDeltas := snapshotTrafficDeltas(curr, baseline)
	rebaselineInterfaceTrafficCounters(curr, &prev, baseline, &baseDeltas)
	if !baseDeltas.rxBytesReset || !baseDeltas.txBytesReset || !baseDeltas.rxPktsReset || !baseDeltas.txPktsReset {
		t.Fatalf("source-domain switch did not mark baseline deltas reset: %+v", baseDeltas)
	}
	if !baseline.DataplaneCountersIncludeUserspace || baseline.RxBytes != 10_000 || baseline.TxBytes != 20_000 {
		t.Fatalf("rebaselineInterfaceTrafficCounters did not rebaseline to new domain: %+v", baseline)
	}
	if baseline.Userspace != origUS {
		t.Fatal("rebaselineInterfaceTrafficCounters mutated baseline.Userspace pointer")
	}

	// Next tick in the same domain measures exact 1x delta.
	next := &Snapshot{
		RxBytes:                           12_500,
		TxBytes:                           24_000,
		RxPkts:                            125,
		TxPkts:                            240,
		Timestamp:                         baseTime.Add(2 * time.Second),
		DataplaneCountersIncludeUserspace: true,
		Userspace: &UserspaceSnapshot{
			Bindings:  1,
			RxBytes:   12_500,
			TxBytes:   24_000,
			RxPackets: 125,
			TxPackets: 240,
		},
	}
	nextWindow := snapshotTrafficDeltas(next, curr)
	if nextWindow.rxBytesReset || nextWindow.rxBytes != 2_500 || nextWindow.txBytes != 4_000 ||
		nextWindow.rxPkts != 25 || nextWindow.txPkts != 40 || nextWindow.userspaceDropped {
		t.Fatalf("post-rebaseline window deltas = %+v, want exact 1x 2500/4000/25/40", nextWindow)
	}
}

// TestTransientStatusFailureWithUserspaceBackedCounterReaderStays1x19373 proves
// that when CounterReader explicitly advertises InterfaceCountersIncludeUserspace()
// (CLI/gRPC production adapters), a transient StatusReader error does not drop
// DataplaneCountersIncludeUserspace or trigger false resets / under-report notes.
func TestTransientStatusFailureWithUserspaceBackedCounterReaderStays1x19373(t *testing.T) {
	lo := mustLoopback19373(t)
	baseTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	dp := &explicitUserspaceSourceReader19373{
		counters:         InterfaceCounters{RxPackets: 100, RxBytes: 10_000, TxPackets: 50, TxBytes: 5_000},
		includeUserspace: true,
	}
	statusOK := func() (dpuserspace.ProcessStatus, error) {
		return dpuserspace.ProcessStatus{
			PID: 4242, Enabled: true,
			Bindings: []dpuserspace.BindingStatus{
				{Interface: lo.Name, Ifindex: lo.Index, Bound: true, RXPackets: 100, RXBytes: 10_000, TXPackets: 50, TXBytes: 5_000},
			},
		}, nil
	}
	statusErr := func() (dpuserspace.ProcessStatus, error) {
		return dpuserspace.ProcessStatus{}, errors.New("transient status timeout")
	}

	snap1, err := ReadSnapshot(dp, statusOK, lo.Name)
	if err != nil {
		t.Fatalf("ReadSnapshot tick 1: %v", err)
	}
	snap1.Timestamp = baseTime

	dp.counters = InterfaceCounters{RxPackets: 150, RxBytes: 15_000, TxPackets: 75, TxBytes: 7_500}
	snap2, err := ReadSnapshot(dp, statusErr, lo.Name)
	if err != nil {
		t.Fatalf("ReadSnapshot tick 2: %v", err)
	}
	snap2.Timestamp = baseTime.Add(time.Second)

	if !snap2.DataplaneCountersIncludeUserspace {
		t.Fatal("userspace-backed CounterReader lost DataplaneCountersIncludeUserspace on transient status failure")
	}
	deltas := snapshotTrafficDeltas(&snap2, &snap1)
	if deltas.rxBytesReset || deltas.txBytesReset || deltas.userspaceDropped ||
		deltas.rxBytes != 5_000 || deltas.txBytes != 2_500 || deltas.rxPkts != 50 || deltas.txPkts != 25 {
		t.Fatalf("transient status failure deltas = %+v, want smooth 1x 5000/2500/50/25", deltas)
	}
}

// TestExplicitNonUserspaceCounterReaderPreservesDisjointPath19373 verifies that
// a non-userspace/eBPF CounterReader (InterfaceCountersIncludeUserspace() == false)
// retains disjoint counter semantics and kernel fallback behavior.
func TestExplicitNonUserspaceCounterReaderPreservesDisjointPath19373(t *testing.T) {
	lo := mustLoopback19373(t)
	dp := &explicitUserspaceSourceReader19373{
		counters:         InterfaceCounters{RxPackets: 10, RxBytes: 1_000, TxPackets: 20, TxBytes: 2_000},
		includeUserspace: false,
	}
	statusReader := func() (dpuserspace.ProcessStatus, error) {
		return dpuserspace.ProcessStatus{}, errors.New("userspace status unavailable")
	}
	snap, err := ReadSnapshot(dp, statusReader, lo.Name)
	if err != nil {
		t.Fatalf("ReadSnapshot: %v", err)
	}
	if snap.DataplaneCountersIncludeUserspace {
		t.Fatal("non-userspace CounterReader set DataplaneCountersIncludeUserspace")
	}
	got := displayTrafficCounters(&snap)
	if got != (trafficCounters{rxBytes: 1_000, txBytes: 2_000, rxPkts: 10, txPkts: 20}) {
		t.Fatalf("displayTrafficCounters() = %+v, want 1000/2000/10/20", got)
	}
}
