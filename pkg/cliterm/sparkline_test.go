package cliterm

import (
	"strings"
	"testing"
)

func TestRenderRateSparklineFullWindowBucketing_19777(t *testing.T) {
	for _, tc := range []struct {
		name      string
		n         int
		burstIdx  int
		wantWidth int
		wantBkt   int
	}{
		{name: "10m_600_mid_burst", n: 600, burstIdx: 300, wantWidth: 24, wantBkt: 12},
		{name: "24h_1440_mid_burst", n: 1440, burstIdx: 720, wantWidth: 24, wantBkt: 12},
		{name: "early_burst_preserved", n: 600, burstIdx: 0, wantWidth: 24, wantBkt: 0},
		{name: "short_series_uncompressed", n: 5, burstIdx: 2, wantWidth: 5, wantBkt: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			totals := make([]float64, tc.n)
			totals[tc.burstIdx] = 10_000_000
			got := RenderRateSparkline(totals, 24)
			if len(got) != tc.wantWidth {
				t.Fatalf("len(sparkline) = %d, want %d (%q)", len(got), tc.wantWidth, got)
			}
			if got[tc.wantBkt] != '#' {
				t.Fatalf("sparkline[%d] = %q, want '#' in %q (mid-window burst lost)", tc.wantBkt, got[tc.wantBkt], got)
			}
			for i := 0; i < len(got); i++ {
				if i == tc.wantBkt {
					continue
				}
				if got[i] != '.' {
					t.Errorf("sparkline[%d] = %q, want '.' in %q", i, got[i], got)
				}
			}
		})
	}

	if got := RenderRateSparkline(nil, 24); got != "" {
		t.Errorf("empty totals = %q, want empty", got)
	}
	if got := RenderRateSparkline([]float64{1, 2}, 0); got != "" {
		t.Errorf("zero width = %q, want empty", got)
	}
	if got := RenderRateSparkline(make([]float64, 600), 24); got != strings.Repeat(".", 24) {
		t.Errorf("all-zero 600 = %q, want 24 dots", got)
	}
}
