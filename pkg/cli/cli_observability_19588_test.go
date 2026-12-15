package cli

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cmdtree"
	"github.com/psaab/xpf/pkg/flowexport"
	"github.com/psaab/xpf/pkg/nicstats"
)

func captureStdout19588(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = orig
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String(), runErr
}

func TestShowInterfacesRatesCLI_19588(t *testing.T) {
	c := &CLI{}
	var gotWindow time.Duration
	c.SetRatesFn(func(window time.Duration, iface string) RatesSnapshot {
		gotWindow = window
		step := 1
		if window > 10*time.Minute {
			step = 60
		}
		return RatesSnapshot{
			Sampled: true,
			Window:  window.String(),
			StepSec: step,
			Total: []RateSample{
				{Time: 100, RxBps: 1_000_000, TxBps: 500_000, RxPps: 1000, TxPps: 500, DropPps: 2, ActiveSessions: 42},
				{Time: 101, RxBps: 2_000_000, TxBps: 1_000_000, RxPps: 2000, TxPps: 1000, DropPps: 0, ActiveSessions: 45},
			},
			Interfaces: map[string][]RateSample{
				"ge-0/0/0": {
					{Time: 100, RxBps: 1_000_000, TxBps: 500_000, RxPps: 1000, TxPps: 500, DropPps: 2},
					{Time: 101, RxBps: 2_000_000, TxBps: 1_000_000, RxPps: 2000, TxPps: 1000, DropPps: 0},
				},
			},
		}
	})

	out, err := captureStdout19588(t, func() error {
		return c.showInterfaces([]string{"rates"})
	})
	if err != nil {
		t.Fatalf("show interfaces rates: %v", err)
	}
	if gotWindow != 10*time.Minute {
		t.Errorf("default window = %v, want 10m", gotWindow)
	}
	if !strings.Contains(out, "ge-0/0/0") || !strings.Contains(out, "2.00 Mbps") || !strings.Contains(out, "Active sessions: 45") {
		t.Errorf("unexpected output:\n%s", out)
	}

	out1m, err := captureStdout19588(t, func() error {
		return c.showInterfaces([]string{"rates", "1m"})
	})
	if err != nil {
		t.Fatalf("show interfaces rates 1m: %v", err)
	}
	if gotWindow != 24*time.Hour {
		t.Errorf("1m window = %v, want 24h", gotWindow)
	}
	if !strings.Contains(out1m, "24h @ 1m") {
		t.Errorf("expected 24h @ 1m header, got:\n%s", out1m)
	}

	// Grammar alignment (#19588): arbitrary durations and interface selectors are rejected.
	if err := c.showInterfaces([]string{"rates", "5m"}); err == nil {
		t.Errorf("show interfaces rates 5m should be rejected")
	}
	if err := c.showInterfaces([]string{"ge-0/0/0", "rates"}); err == nil {
		t.Errorf("show interfaces ge-0/0/0 rates should be rejected")
	}

	// End-to-end dispatchOperational + cmdtree.ValidateOperationalGate checks.
	for _, valid := range []string{
		"show interfaces rates",
		"show interfaces rates 1s",
		"show interfaces rates 1m",
	} {
		if err := cmdtree.ValidateOperationalGate(strings.Fields(valid)); err != nil {
			t.Errorf("ValidateOperationalGate(%q) = %v, want nil", valid, err)
		}
		if _, err := captureStdout19588(t, func() error {
			return c.dispatchOperational(valid)
		}); err != nil {
			t.Errorf("dispatchOperational(%q) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []string{
		"show interfaces rates 5m",
		"show interfaces rates bogus",
		"show interfaces rates 1s extra",
		"show interfaces ge-0/0/0 rates",
	} {
		if _, err := captureStdout19588(t, func() error {
			return c.dispatchOperational(invalid)
		}); err == nil {
			t.Errorf("dispatchOperational(%q) = nil, want rejection", invalid)
		}
	}
	if err := cmdtree.ValidateOperationalGate([]string{"show", "interfaces", "rates", "1s", "extra"}); err == nil {
		t.Errorf("ValidateOperationalGate(show interfaces rates 1s extra) = nil, want rejection")
	}
}

func TestRequestServicesFlowMonitoringTestExportCLI_19588(t *testing.T) {
	c := &CLI{}
	called := false
	c.SetFlowExportTestFn(func() ([]flowexport.TestExportResult, error) {
		called = true
		return []flowexport.TestExportResult{
			{Protocol: "ipfix", Family: "inet", Instance: "default", Collectors: 1, Sent: true},
		}, nil
	})
	out, err := captureStdout19588(t, func() error {
		return c.dispatchOperational("request services flow-monitoring test-export")
	})
	if err != nil {
		t.Fatalf("dispatchOperational(request services flow-monitoring test-export): %v", err)
	}
	if !called {
		t.Fatalf("flowExportTestFn was not called")
	}
	if !strings.Contains(out, "protocol=ipfix") || !strings.Contains(out, "status=sent") {
		t.Errorf("unexpected output:\n%s", out)
	}

	if err := cmdtree.ValidateOperationalGate([]string{"request", "services", "flow-monitoring", "test-export"}); err != nil {
		t.Errorf("ValidateOperationalGate(test-export) = %v, want nil", err)
	}
	if err := cmdtree.ValidateOperationalGate([]string{"request", "services", "flow-monitoring", "test-export", "extra"}); err == nil {
		t.Errorf("ValidateOperationalGate(test-export extra) = nil, want rejection")
	}

	// View-only login class must be denied PermControl command via dispatchOperational.
	c.SetUserClass("read-only")
	if err := c.dispatchOperational("request services flow-monitoring test-export"); err == nil {
		t.Errorf("view-only class must be denied request services flow-monitoring test-export")
	}
}

func TestPrintExtensiveHWDrops_19588(t *testing.T) {
	out, err := captureStdout19588(t, func() error {
		printExtensiveHWDrops(nicstats.HWDrops{
			Driver:         "mlx5_core",
			Supported:      true,
			RxOutOfBuffer:  11,
			RxDiscardsPhy:  22,
			RxMissedErrors: 33,
			RxCRCErrors:    44,
			TxDropped:      55,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	for _, want := range []string{"mlx5_core", "RX out-of-buffer: 11", "RX PHY discards: 22", "RX missed: 33", "RX CRC errors: 44", "TX dropped: 55"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in output:\n%s", want, out)
		}
	}

	// Unsupported driver prints nothing.
	outEmpty, _ := captureStdout19588(t, func() error {
		printExtensiveHWDrops(nicstats.HWDrops{Supported: false})
		return nil
	})
	if outEmpty != "" {
		t.Errorf("expected empty output for unsupported NIC, got %q", outEmpty)
	}
}

func TestShowInterfacesRatesMidWindowBurstVisible_19777(t *testing.T) {
	for _, tc := range []struct {
		arg  string
		n    int
		step int
	}{
		{arg: "1s", n: 600, step: 1},
		{arg: "1m", n: 1440, step: 60},
	} {
		t.Run(tc.arg, func(t *testing.T) {
			series := make([]RateSample, tc.n)
			for i := range series {
				series[i] = RateSample{Time: int64(1000 + i*tc.step)}
			}
			series[tc.n/2].RxBps = 50_000_000 // mid-window burst, latest remains idle 0 bps
			c := &CLI{}
			c.SetRatesFn(func(window time.Duration, iface string) RatesSnapshot {
				return RatesSnapshot{
					Sampled:    true,
					Window:     window.String(),
					StepSec:    tc.step,
					Total:      series,
					Interfaces: map[string][]RateSample{"ge-0/0/0": series},
				}
			})
			out, err := captureStdout19588(t, func() error {
				return c.showInterfaces([]string{"rates", tc.arg})
			})
			if err != nil {
				t.Fatalf("show interfaces rates %s: %v", tc.arg, err)
			}
			wantGraph := "............#..........."
			if !strings.Contains(out, wantGraph) {
				t.Fatalf("local CLI %s graph dropped mid-window burst; want %q in:\n%s", tc.arg, wantGraph, out)
			}
			if !strings.Contains(out, "0 bps") {
				t.Fatalf("local CLI %s lost exact latest 0 bps:\n%s", tc.arg, out)
			}
		})
	}
}

func TestShowInterfacesRatesUnavailableStalePartialAndEmptyWindow_19772_19776(t *testing.T) {
	// 1. Unavailable interface, stale interface + stale Total + stale active sessions + partial + omitted note.
	c := &CLI{}
	c.SetRatesFn(func(window time.Duration, iface string) RatesSnapshot {
		return RatesSnapshot{
			Sampled:               true,
			AsOf:                  1000,
			Window:                window.String(),
			StepSec:               1,
			PartialTotal:          true,
			OmittedInterfaces:     3,
			UnavailableInterfaces: []string{"ge-0/0/2"},
			Total: []RateSample{
				{Time: 980, RxBps: 8000, TxBps: 4000, RxPps: 10, TxPps: 5, DropPps: 0, ActiveSessions: 42},
			},
			Interfaces: map[string][]RateSample{
				"ge-0/0/0": {{Time: 1000, RxBps: 8000, TxBps: 4000, RxPps: 10, TxPps: 5}},
				"ge-0/0/1": {{Time: 980, RxBps: 999000, TxBps: 999000, RxPps: 100, TxPps: 100}},
				"ge-0/0/2": nil,
			},
		}
	})
	out, err := captureStdout19588(t, func() error {
		return c.showInterfaces([]string{"rates", "1s"})
	})
	if err != nil {
		t.Fatalf("show interfaces rates 1s: %v", err)
	}
	for _, want := range []string{
		"ge-0/0/0", "8.0 kbps",
		"ge-0/0/1", "stale",
		"ge-0/0/2", "unavailable",
		"Total (partial)",
		"Note: 3 interface(s) omitted from per-interface history",
		"Active sessions: 42 (stale)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("local CLI output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "999.0 kbps") {
		t.Errorf("stale interface rate rendered as fresh:\n%s", out)
	}

	// 2. ActiveSessionsUnavailable renders "Active sessions: unavailable".
	c.SetRatesFn(func(window time.Duration, iface string) RatesSnapshot {
		return RatesSnapshot{
			Sampled: true,
			AsOf:    1000,
			Window:  window.String(),
			StepSec: 1,
			Total:   []RateSample{{Time: 1000, RxBps: 8000, ActiveSessionsUnavailable: true}},
		}
	})
	outUnavailSess, err := captureStdout19588(t, func() error {
		return c.showInterfaces([]string{"rates", "1s"})
	})
	if err != nil {
		t.Fatalf("show interfaces rates 1s (unavail sess): %v", err)
	}
	if !strings.Contains(outUnavailSess, "Active sessions: unavailable") {
		t.Fatalf("expected unavailable active sessions, got:\n%s", outUnavailSess)
	}

	// 3. All samples expired out of window: no bare table header, prints no-fresh-samples notice.
	c.SetRatesFn(func(window time.Duration, iface string) RatesSnapshot {
		return RatesSnapshot{
			Sampled:    true,
			AsOf:       5000,
			Window:     window.String(),
			StepSec:    1,
			Total:      nil,
			Interfaces: map[string][]RateSample{"ge-0/0/0": {}},
		}
	})
	outExpired, err := captureStdout19588(t, func() error {
		return c.showInterfaces([]string{"rates", "1s"})
	})
	if err != nil {
		t.Fatalf("show interfaces rates 1s (expired): %v", err)
	}
	if !strings.Contains(outExpired, "no fresh samples in requested window") {
		t.Fatalf("expected no-fresh-samples message, got:\n%s", outExpired)
	}
	if strings.Contains(outExpired, "History (RX+TX)") {
		t.Fatalf("must not emit bare table header for empty expired window:\n%s", outExpired)
	}
}
