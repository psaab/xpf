package cliterm

import (
	"math"
	"strings"
)

// RenderRateSparkline compresses the entire totals series into a fixed-width
// ASCII sparkline of at most width characters (#19777). When len(totals) >
// width, the full series is partitioned into width contiguous buckets and each
// bucket takes the maximum value in its range so transient mid-window bursts
// remain visible across both 10m (600 samples) and 24h (1440 samples) windows.
func RenderRateSparkline(totals []float64, width int) string {
	if len(totals) == 0 || width <= 0 {
		return ""
	}
	const levels = "._-:=+*#"
	n := len(totals)

	buckets := totals
	if n > width {
		buckets = make([]float64, width)
		for i := range width {
			start := (i * n) / width
			end := ((i + 1) * n) / width
			if end <= start {
				end = start + 1
			}
			var bMax float64
			for j := start; j < end && j < n; j++ {
				if totals[j] > bMax {
					bMax = totals[j]
				}
			}
			buckets[i] = bMax
		}
	}

	var peak float64
	for _, v := range buckets {
		if v > peak {
			peak = v
		}
	}

	var b strings.Builder
	b.Grow(len(buckets))
	for _, v := range buckets {
		if peak <= 0 || v <= 0 {
			b.WriteByte(levels[0])
			continue
		}
		idx := int(math.Round((v / peak) * float64(len(levels)-1)))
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
