package cli

import (
	"fmt"
	"sort"
	"time"

	"github.com/psaab/xpf/pkg/cliterm"
	"github.com/psaab/xpf/pkg/grpcapi"
)

// RateSample aliases grpcapi.RateSample so local CLI, gRPC, and REST share
// detached rate history slices without duplicating sample arrays (#19588, #20791).
type RateSample = grpcapi.RateSample

// RatesSnapshot aliases grpcapi.RatesSnapshot for local `show interfaces rates` (#19588, #20791).
type RatesSnapshot = grpcapi.RatesSnapshot

func (c *CLI) showInterfacesRates(arg string) error {
	window := 10 * time.Minute
	resolutionLabel := "10m @ 1s"
	switch arg {
	case "", "1s":
		window = 10 * time.Minute
		resolutionLabel = "10m @ 1s"
	case "1m":
		window = 24 * time.Hour
		resolutionLabel = "24h @ 1m"
	default:
		return fmt.Errorf("invalid resolution %q: expected 1s (10m) or 1m (24h)", arg)
	}

	if c.ratesFn == nil {
		fmt.Println("Rate history sampler not available")
		return nil
	}
	snap := c.ratesFn(window, "")
	if !snap.Sampled {
		fmt.Printf("Interface rates (%s): no samples collected yet\n", resolutionLabel)
		return nil
	}

	names := make([]string, 0, len(snap.Interfaces))
	for name := range snap.Interfaces {
		names = append(names, name)
	}

	unavail := make(map[string]bool, len(snap.UnavailableInterfaces))
	for _, name := range snap.UnavailableInterfaces {
		unavail[name] = true
		if _, ok := snap.Interfaces[name]; !ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	hasDisplayRow := len(snap.Total) > 0
	for _, name := range names {
		if unavail[name] || len(snap.Interfaces[name]) > 0 {
			hasDisplayRow = true
			break
		}
	}
	if !hasDisplayRow {
		fmt.Printf("Interface rates (%s): no fresh samples in requested window\n", resolutionLabel)
		return nil
	}

	fmt.Printf("Interface rates (%s, step %ds):\n", resolutionLabel, snap.StepSec)
	fmt.Printf("%-18s %12s %12s %11s %11s %10s  %s\n",
		"Interface", "RX bps", "TX bps", "RX pps", "TX pps", "Drops/s", "History (RX+TX)")

	for _, name := range names {
		ss := snap.Interfaces[name]
		if unavail[name] {
			fmt.Printf("%-18s %12s %12s %11s %11s %10s  %s\n",
				name, "unavailable", "unavailable", "unavailable", "unavailable", "—",
				renderRateSparkline(ss, 24))
			continue
		}
		if len(ss) == 0 {
			continue
		}
		last := ss[len(ss)-1]
		if snap.AsOf > 0 && (snap.AsOf-last.Time) > max(int64(3), int64(snap.StepSec)*2) {
			fmt.Printf("%-18s %12s %12s %11s %11s %10s  %s\n",
				name, "stale", "stale", "stale", "stale", "—",
				renderRateSparkline(ss, 24))
			continue
		}
		fmt.Printf("%-18s %12s %12s %11s %11s %10s  %s\n",
			name,
			formatHumanRate(last.RxBps, "bps"),
			formatHumanRate(last.TxBps, "bps"),
			formatHumanRate(last.RxPps, "pps"),
			formatHumanRate(last.TxPps, "pps"),
			formatHumanRate(last.DropPps, "pps"),
			renderRateSparkline(ss, 24),
		)
	}

	if len(snap.Total) > 0 {
		last := snap.Total[len(snap.Total)-1]
		totLabel := "Total"
		if snap.PartialTotal {
			totLabel = "Total (partial)"
		}
		totStale := snap.AsOf > 0 && (snap.AsOf-last.Time) > max(int64(3), int64(snap.StepSec)*2)
		if totStale {
			fmt.Printf("%-18s %12s %12s %11s %11s %10s  %s\n",
				totLabel, "stale", "stale", "stale", "stale", "—",
				renderRateSparkline(snap.Total, 24))
		} else {
			fmt.Printf("%-18s %12s %12s %11s %11s %10s  %s\n",
				totLabel,
				formatHumanRate(last.RxBps, "bps"),
				formatHumanRate(last.TxBps, "bps"),
				formatHumanRate(last.RxPps, "pps"),
				formatHumanRate(last.TxPps, "pps"),
				formatHumanRate(last.DropPps, "pps"),
				renderRateSparkline(snap.Total, 24),
			)
		}
		if snap.OmittedInterfaces > 0 {
			fmt.Printf("Note: %d interface(s) omitted from per-interface history\n", snap.OmittedInterfaces)
		}
		if last.ActiveSessionsUnavailable {
			fmt.Println("Active sessions: unavailable")
		} else if totStale {
			fmt.Printf("Active sessions: %d (stale)\n", last.ActiveSessions)
		} else {
			fmt.Printf("Active sessions: %d\n", last.ActiveSessions)
		}
	}
	return nil
}

func formatHumanRate(v float64, unit string) string {
	switch {
	case v >= 1e9:
		return fmt.Sprintf("%.2f G%s", v/1e9, unit)
	case v >= 1e6:
		return fmt.Sprintf("%.2f M%s", v/1e6, unit)
	case v >= 1e3:
		return fmt.Sprintf("%.1f k%s", v/1e3, unit)
	default:
		return fmt.Sprintf("%.0f %s", v, unit)
	}
}

// renderRateSparkline compresses the full sample window into a fixed-width
// ASCII sparkline using max-per-bucket aggregation without allocating an
// intermediate full-history scalar slice (#19777, #20791).
func renderRateSparkline(samples []RateSample, width int) string {
	n := len(samples)
	if n == 0 || width <= 0 {
		return ""
	}
	var stackBuf [32]float64
	outLen := n
	if n > width {
		outLen = width
	}
	var buckets []float64
	if outLen <= len(stackBuf) {
		buckets = stackBuf[:outLen]
	} else {
		buckets = make([]float64, outLen)
	}
	if n <= width {
		for i, s := range samples {
			buckets[i] = s.RxBps + s.TxBps
		}
	} else {
		for i := range width {
			start := (i * n) / width
			end := ((i + 1) * n) / width
			if end <= start {
				end = start + 1
			}
			var bMax float64
			for j := start; j < end && j < n; j++ {
				if v := samples[j].RxBps + samples[j].TxBps; v > bMax {
					bMax = v
				}
			}
			buckets[i] = bMax
		}
	}
	return cliterm.RenderRateSparkline(buckets, width)
}
