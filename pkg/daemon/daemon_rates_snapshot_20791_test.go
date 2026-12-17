package daemon

import (
	"fmt"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/api"
)

func TestRatesSnapshotAdapterZeroDuplicateCopiesAndDetached20791(t *testing.T) {
	// 1. Full-day worst-case synthetic snapshot (512 interfaces x 1439 minute
	// samples): ratesSnapshotFromResponse must reuse the detached backing arrays
	// directly with zero second per-interface sample allocations.
	const numIfaces = api.MaxRateInterfaces
	const numSamples = api.RateMinuteSamples - 1

	total := make([]api.RateSample, numSamples)
	for i := range total {
		total[i] = api.RateSample{Time: int64(1_730_000_000 + i*60), RxBps: float64(i * 1000)}
	}
	ifaces := make(map[string][]api.RateSample, numIfaces)
	for i := range numIfaces {
		s := make([]api.RateSample, numSamples)
		s[0] = api.RateSample{Time: 1_730_000_000, RxBps: float64(i + 1)}
		s[numSamples-1] = api.RateSample{Time: int64(1_730_000_000 + (numSamples-1)*60), TxBps: float64(i + 2)}
		ifaces[fmt.Sprintf("ge-0/0/%d", i)] = s
	}
	resp := api.RatesResponse{
		Sampled:               true,
		AsOf:                  total[len(total)-1].Time,
		Window:                (24 * time.Hour).String(),
		StepSec:               60,
		Total:                 total,
		Interfaces:            ifaces,
		UnavailableInterfaces: []string{"ge-0/0/0"},
		PartialTotal:          true,
		OmittedInterfaces:     3,
	}

	allocs := testing.AllocsPerRun(5, func() {
		snap := ratesSnapshotFromResponse(resp)
		if len(snap.Interfaces) != numIfaces {
			t.Fatalf("len(snap.Interfaces) = %d, want %d", len(snap.Interfaces), numIfaces)
		}
	})
	if allocs != 0 {
		t.Fatalf("ratesSnapshotFromResponse allocated %.0f times per call on %dx%d snapshot, want 0",
			allocs, numIfaces, numSamples)
	}

	snap := ratesSnapshotFromResponse(resp)
	if &snap.Total[0] != &resp.Total[0] {
		t.Fatal("ratesSnapshotFromResponse copied Total slice instead of reusing detached backing array")
	}
	for k, orig := range resp.Interfaces {
		got := snap.Interfaces[k]
		if len(got) != len(orig) || &got[0] != &orig[0] {
			t.Fatalf("ratesSnapshotFromResponse copied interface %q slice instead of reusing detached backing array", k)
		}
	}

	// 2. End-to-end detachment against a live api.Server RateHistory: subsequent
	// ring writes must NOT mutate samples in previously returned cli/grpc snapshots.
	srv := api.NewServer(api.Config{})
	h := srv.RateHistory()
	d := &Daemon{}
	d.mgmt.Store(&managementReconciler{srv: srv})

	t0 := time.Unix(1_730_000_000, 0)
	h.Observe(t0, []api.RateCounters{
		{Name: "ge-0/0/0", Source: api.RateSourceNetlink, RxBytes: 1000, TxBytes: 500},
	}, 10)
	h.Observe(t0.Add(time.Second), []api.RateCounters{
		{Name: "ge-0/0/0", Source: api.RateSourceNetlink, RxBytes: 2000, TxBytes: 1500},
	}, 12)

	cliSnap := d.cliRatesSnapshot(10*time.Minute, "")
	grpcSnap := d.grpcRatesSnapshot(10*time.Minute, "")
	if len(cliSnap.Interfaces["ge-0/0/0"]) != 1 || len(grpcSnap.Interfaces["ge-0/0/0"]) != 1 {
		t.Fatalf("unexpected initial snapshot lengths: cli=%d grpc=%d",
			len(cliSnap.Interfaces["ge-0/0/0"]), len(grpcSnap.Interfaces["ge-0/0/0"]))
	}
	origCLI := cliSnap.Interfaces["ge-0/0/0"][0]
	origGRPC := grpcSnap.Interfaces["ge-0/0/0"][0]
	origCLITotal := cliSnap.Total[0]
	origGRPCTotal := grpcSnap.Total[0]

	// Overwrite the entire 1s ring (> RateSecondSamples ticks) with drastically
	// different values and verify both earlier snapshots remain completely intact.
	var rx, tx uint64 = 2000, 1500
	for i := 2; i <= api.RateSecondSamples+10; i++ {
		rx += 50_000
		tx += 25_000
		h.Observe(t0.Add(time.Duration(i)*time.Second), []api.RateCounters{
			{Name: "ge-0/0/0", Source: api.RateSourceNetlink, RxBytes: rx, TxBytes: tx},
		}, 999)
	}

	if got := cliSnap.Interfaces["ge-0/0/0"][0]; got != origCLI {
		t.Fatalf("cliRatesSnapshot sample mutated after later ring writes: got=%+v want=%+v", got, origCLI)
	}
	if got := grpcSnap.Interfaces["ge-0/0/0"][0]; got != origGRPC {
		t.Fatalf("grpcRatesSnapshot sample mutated after later ring writes: got=%+v want=%+v", got, origGRPC)
	}
	if got := cliSnap.Total[0]; got != origCLITotal {
		t.Fatalf("cliRatesSnapshot Total mutated after later ring writes: got=%+v want=%+v", got, origCLITotal)
	}
	if got := grpcSnap.Total[0]; got != origGRPCTotal {
		t.Fatalf("grpcRatesSnapshot Total mutated after later ring writes: got=%+v want=%+v", got, origGRPCTotal)
	}
}
