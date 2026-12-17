package grpcapi

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/cliterm"
	"github.com/psaab/xpf/pkg/nicstats"
)

// RateSample is a single point-in-time traffic rate and active session sample,
// shared via type aliases by pkg/api and pkg/cli so daemon snapshot adapters
// reuse already-detached ring slices without copying a full day's history (#19588, #20791).
type RateSample struct {
	Time                      int64   `json:"t"`
	RxBps                     float64 `json:"rx_bps"`
	TxBps                     float64 `json:"tx_bps"`
	RxPps                     float64 `json:"rx_pps"`
	TxPps                     float64 `json:"tx_pps"`
	DropPps                   float64 `json:"drop_pps"`
	ActiveSessions            int     `json:"active_sessions,omitempty"`
	ActiveSessionsUnavailable bool    `json:"active_sessions_unavailable,omitempty"`
}

// RatesSnapshot mirrors api.RatesResponse for remote `show interfaces rates` (#19588).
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

func (s *Server) showInterfacesRates(resolution string, buf *strings.Builder) {
	window := 10 * time.Minute
	resolutionLabel := "10m @ 1s"
	if resolution == "1m" {
		window = 24 * time.Hour
		resolutionLabel = "24h @ 1m"
	}
	if s.ratesFn == nil {
		fmt.Fprintln(buf, "Rate history sampler not available")
		return
	}
	snap := s.ratesFn(window, "")
	if !snap.Sampled {
		fmt.Fprintf(buf, "Interface rates (%s): no samples collected yet\n", resolutionLabel)
		return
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
		fmt.Fprintf(buf, "Interface rates (%s): no fresh samples in requested window\n", resolutionLabel)
		return
	}

	fmt.Fprintf(buf, "Interface rates (%s, step %ds):\n", resolutionLabel, snap.StepSec)
	fmt.Fprintf(buf, "%-18s %12s %12s %11s %11s %10s  %s\n",
		"Interface", "RX bps", "TX bps", "RX pps", "TX pps", "Drops/s", "History (RX+TX)")

	for _, name := range names {
		ss := snap.Interfaces[name]
		if unavail[name] {
			fmt.Fprintf(buf, "%-18s %12s %12s %11s %11s %10s  %s\n",
				name, "unavailable", "unavailable", "unavailable", "unavailable", "—",
				renderRateSparkline19588(ss, 24))
			continue
		}
		if len(ss) == 0 {
			continue
		}
		last := ss[len(ss)-1]
		if snap.AsOf > 0 && (snap.AsOf-last.Time) > max(int64(3), int64(snap.StepSec)*2) {
			fmt.Fprintf(buf, "%-18s %12s %12s %11s %11s %10s  %s\n",
				name, "stale", "stale", "stale", "stale", "—",
				renderRateSparkline19588(ss, 24))
			continue
		}
		fmt.Fprintf(buf, "%-18s %12s %12s %11s %11s %10s  %s\n",
			name,
			formatHumanRate19588(last.RxBps, "bps"),
			formatHumanRate19588(last.TxBps, "bps"),
			formatHumanRate19588(last.RxPps, "pps"),
			formatHumanRate19588(last.TxPps, "pps"),
			formatHumanRate19588(last.DropPps, "pps"),
			renderRateSparkline19588(ss, 24),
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
			fmt.Fprintf(buf, "%-18s %12s %12s %11s %11s %10s  %s\n",
				totLabel, "stale", "stale", "stale", "stale", "—",
				renderRateSparkline19588(snap.Total, 24))
		} else {
			fmt.Fprintf(buf, "%-18s %12s %12s %11s %11s %10s  %s\n",
				totLabel,
				formatHumanRate19588(last.RxBps, "bps"),
				formatHumanRate19588(last.TxBps, "bps"),
				formatHumanRate19588(last.RxPps, "pps"),
				formatHumanRate19588(last.TxPps, "pps"),
				formatHumanRate19588(last.DropPps, "pps"),
				renderRateSparkline19588(snap.Total, 24),
			)
		}
		if snap.OmittedInterfaces > 0 {
			fmt.Fprintf(buf, "Note: %d interface(s) omitted from per-interface history\n", snap.OmittedInterfaces)
		}
		if last.ActiveSessionsUnavailable {
			fmt.Fprintln(buf, "Active sessions: unavailable")
		} else if totStale {
			fmt.Fprintf(buf, "Active sessions: %d (stale)\n", last.ActiveSessions)
		} else {
			fmt.Fprintf(buf, "Active sessions: %d\n", last.ActiveSessions)
		}
	}
}

func formatHumanRate19588(v float64, unit string) string {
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

func renderRateSparkline19588(samples []RateSample, width int) string {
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

// writeExtensiveHWDrops formats normalized ETHTOOL_GSTATS hardware NIC drop
// counters byte-identically to the local CLI `show interfaces extensive` (#19588).
func writeExtensiveHWDrops(buf *strings.Builder, hw nicstats.HWDrops) {
	if !hw.Supported {
		return
	}
	fmt.Fprintf(buf, "  Hardware NIC drop statistics (ethtool -S, driver %s):\n", hw.Driver)
	fmt.Fprintf(buf, "    RX out-of-buffer: %d, RX PHY discards: %d, RX missed: %d\n",
		hw.RxOutOfBuffer, hw.RxDiscardsPhy, hw.RxMissedErrors)
	fmt.Fprintf(buf, "    RX CRC errors: %d, TX dropped: %d\n",
		hw.RxCRCErrors, hw.TxDropped)
}
