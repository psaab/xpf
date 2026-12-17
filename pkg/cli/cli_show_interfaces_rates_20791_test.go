package cli

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cliterm"
)

func TestCLIShowInterfacesRatesSparklineAndRowsParity20791(t *testing.T) {
	for _, n := range []int{0, 1, 5, 24, 25, 600, 1439, 1440} {
		samples := make([]RateSample, n)
		totals := make([]float64, n)
		for i := range samples {
			rx := float64((i*29)%1000) * 1e3
			tx := float64((i*41)%1000) * 1e3
			samples[i] = RateSample{Time: int64(1_730_000_000 + i*60), RxBps: rx, TxBps: tx}
			totals[i] = rx + tx
		}
		if got, want := renderRateSparkline(samples, 24), cliterm.RenderRateSparkline(totals, 24); got != want {
			t.Fatalf("n=%d sparkline = %q, want %q", n, got, want)
		}
	}

	asOf := int64(1_730_086_400)
	c := &CLI{
		ratesFn: func(window time.Duration, iface string) RatesSnapshot {
			return RatesSnapshot{
				Sampled: true,
				AsOf:    asOf,
				Window:  window.String(),
				StepSec: 60,
				Interfaces: map[string][]RateSample{
					"ge-0/0/0": {{Time: asOf, RxBps: 2_500_000, TxBps: 1_000_000, RxPps: 2000, TxPps: 800}},
					"ge-0/0/1": {{Time: asOf - 300, RxBps: 500_000, TxBps: 100_000}},
				},
				UnavailableInterfaces: []string{"ge-0/0/2"},
				Total: []RateSample{
					{Time: asOf, RxBps: 2_500_000, TxBps: 1_000_000, ActiveSessionsUnavailable: true},
				},
				PartialTotal:      true,
				OmittedInterfaces: 1,
			}
		},
	}

	oldStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	runErr := c.showInterfacesRates("1m")
	_ = w.Close()
	os.Stdout = oldStdout
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	if runErr != nil {
		t.Fatalf("showInterfacesRates(1m): %v", runErr)
	}
	out := buf.String()

	for _, want := range []string{
		"Interface rates (24h @ 1m, step 60s):",
		"ge-0/0/0",
		"2.50 Mbps",
		"ge-0/0/1",
		"stale",
		"ge-0/0/2",
		"unavailable",
		"Total (partial)",
		"Note: 1 interface(s) omitted from per-interface history",
		"Active sessions: unavailable",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("CLI showInterfacesRates output missing %q:\n%s", want, out)
		}
	}
}
