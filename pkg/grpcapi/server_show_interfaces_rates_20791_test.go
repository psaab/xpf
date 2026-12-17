package grpcapi

import (
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cliterm"
)

func TestShowInterfacesRatesRowsAndSparklineParity20791(t *testing.T) {
	// Verify bounded sparkline bucketing matches cliterm.RenderRateSparkline
	// across short, exact-width, and full-24h (1440-sample) series.
	for _, n := range []int{0, 1, 5, 24, 25, 600, 1439, 1440} {
		samples := make([]RateSample, n)
		totals := make([]float64, n)
		for i := range samples {
			rx := float64((i*37)%1000) * 1e3
			tx := float64((i*53)%1000) * 1e3
			samples[i] = RateSample{Time: int64(1_730_000_000 + i*60), RxBps: rx, TxBps: tx}
			totals[i] = rx + tx
		}
		got := renderRateSparkline19588(samples, 24)
		want := cliterm.RenderRateSparkline(totals, 24)
		if got != want {
			t.Fatalf("n=%d sparkline = %q, want %q", n, got, want)
		}
	}

	// Verify fresh, stale, unavailable, and partial total rows render identically.
	asOf := int64(1_730_086_400)
	snap := RatesSnapshot{
		Sampled: true,
		AsOf:    asOf,
		Window:  (24 * time.Hour).String(),
		StepSec: 60,
		Interfaces: map[string][]RateSample{
			"ge-0/0/0": {
				{Time: asOf - 60, RxBps: 1_500_000, TxBps: 500_000, RxPps: 1200, TxPps: 400, DropPps: 2},
				{Time: asOf, RxBps: 2_500_000, TxBps: 1_000_000, RxPps: 2000, TxPps: 800, DropPps: 0},
			},
			"ge-0/0/1": {
				{Time: asOf - 300, RxBps: 800_000, TxBps: 200_000},
			},
		},
		UnavailableInterfaces: []string{"ge-0/0/2"},
		Total: []RateSample{
			{Time: asOf, RxBps: 2_500_000, TxBps: 1_000_000, RxPps: 2000, TxPps: 800, ActiveSessions: 42},
		},
		PartialTotal:      true,
		OmittedInterfaces: 4,
	}

	s := &Server{
		ratesFn: func(window time.Duration, iface string) RatesSnapshot {
			if window != 24*time.Hour || iface != "" {
				t.Errorf("ratesFn(%s, %q), want (24h, \"\")", window, iface)
			}
			return snap
		},
	}
	var buf strings.Builder
	s.showInterfacesRates("1m", &buf)
	out := buf.String()

	for _, want := range []string{
		"Interface rates (24h @ 1m, step 60s):",
		"ge-0/0/0",
		"2.50 Mbps",
		"1.00 Mbps",
		"ge-0/0/1",
		"stale",
		"ge-0/0/2",
		"unavailable",
		"Total (partial)",
		"Note: 4 interface(s) omitted from per-interface history",
		"Active sessions: 42",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("showInterfacesRates output missing %q:\n%s", want, out)
		}
	}
}
