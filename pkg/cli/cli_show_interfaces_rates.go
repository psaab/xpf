package cli

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// RateSample mirrors api.RateSample so pkg/cli stays decoupled from pkg/api (#19588).
type RateSample struct {
	Time                      int64
	RxBps                     float64
	TxBps                     float64
	RxPps                     float64
	TxPps                     float64
	DropPps                   float64
	ActiveSessions            int
	ActiveSessionsUnavailable bool
}

// RatesSnapshot mirrors api.RatesResponse for `show interfaces rates` (#19588).
type RatesSnapshot struct {
	Sampled               bool
	AsOf                  int64
	Window                string
	StepSec               int
	Total                 []RateSample
	Interfaces            map[string][]RateSample
	UnavailableInterfaces []string
	PartialTotal          bool
	OmittedInterfaces     int
}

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
	if !snap.Sampled || (len(snap.Interfaces) == 0 && len(snap.Total) == 0) {
		fmt.Printf("Interface rates (%s): no samples collected yet\n", resolutionLabel)
		return nil
	}

	fmt.Printf("Interface rates (%s, step %ds):\n", resolutionLabel, snap.StepSec)
	fmt.Printf("%-18s %12s %12s %11s %11s %10s  %s\n",
		"Interface", "RX bps", "TX bps", "RX pps", "TX pps", "Drops/s", "History (RX+TX)")

	names := make([]string, 0, len(snap.Interfaces))
	for name := range snap.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)

	unavail := make(map[string]bool, len(snap.UnavailableInterfaces))
	for _, name := range snap.UnavailableInterfaces {
		unavail[name] = true
	}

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
		fmt.Printf("%-18s %12s %12s %11s %11s %10s  %s\n",
			totLabel,
			formatHumanRate(last.RxBps, "bps"),
			formatHumanRate(last.TxBps, "bps"),
			formatHumanRate(last.RxPps, "pps"),
			formatHumanRate(last.TxPps, "pps"),
			formatHumanRate(last.DropPps, "pps"),
			renderRateSparkline(snap.Total, 24),
		)
		if snap.OmittedInterfaces > 0 {
			fmt.Printf("Note: %d interface(s) omitted from per-interface history\n", snap.OmittedInterfaces)
		}
		if last.ActiveSessionsUnavailable {
			fmt.Println("Active sessions: unavailable")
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

// renderRateSparkline compresses samples into a fixed-width ASCII sparkline.
func renderRateSparkline(samples []RateSample, width int) string {
	if len(samples) == 0 || width <= 0 {
		return ""
	}
	const levels = "._-:=+*#"
	n := len(samples)
	if n > width {
		samples = samples[n-width:]
		n = width
	}
	var peak float64
	for _, s := range samples {
		if total := s.RxBps + s.TxBps; total > peak {
			peak = total
		}
	}
	var b strings.Builder
	b.Grow(n)
	for _, s := range samples {
		total := s.RxBps + s.TxBps
		if peak <= 0 || total <= 0 {
			b.WriteByte(levels[0])
			continue
		}
		idx := int(math.Round((total / peak) * float64(len(levels)-1)))
		if idx < 0 {
			idx = 0
		}
		if idx >= len(levels) {
			idx = len(levels) - 1
		}
		b.WriteByte(levels[idx])
	}
	return b.String()
}
