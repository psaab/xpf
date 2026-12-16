package routing

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestAnchorDesiredMTUChargesSequenceNumbers20101 verifies that
// anchorDesiredMTU mirrors Rust's native_gre_inner_mtu across all combinations
// of outer family (IPv4/IPv6), GRE key, and GRE sequence numbers while
// preserving explicit MTU overrides (#20101).
func TestAnchorDesiredMTUChargesSequenceNumbers20101(t *testing.T) {
	cases := []struct {
		name    string
		tc      *config.TunnelConfig
		wantMTU int
		wantOK  bool
	}{
		{
			name:    "v4 unkeyed no-seq",
			tc:      &config.TunnelConfig{Mode: config.TunnelModeGRE, Source: "198.51.100.1", Destination: "198.51.100.2"},
			wantMTU: 1476,
			wantOK:  true,
		},
		{
			name:    "v4 unkeyed seq",
			tc:      &config.TunnelConfig{Mode: config.TunnelModeGRE, Source: "198.51.100.1", Destination: "198.51.100.2", SequenceNumbers: true},
			wantMTU: 1472,
			wantOK:  true,
		},
		{
			name:    "v4 keyed no-seq",
			tc:      &config.TunnelConfig{Mode: config.TunnelModeGRE, Source: "198.51.100.1", Destination: "198.51.100.2", Key: 42},
			wantMTU: 1472,
			wantOK:  true,
		},
		{
			name:    "v4 keyed seq",
			tc:      &config.TunnelConfig{Mode: config.TunnelModeGRE, Source: "198.51.100.1", Destination: "198.51.100.2", Key: 42, SequenceNumbers: true},
			wantMTU: 1468,
			wantOK:  true,
		},
		{
			name:    "v6 unkeyed no-seq",
			tc:      &config.TunnelConfig{Mode: config.TunnelModeIP6GRE, Source: "2001:db8::1", Destination: "2001:db8::2"},
			wantMTU: 1456,
			wantOK:  true,
		},
		{
			name:    "v6 unkeyed seq",
			tc:      &config.TunnelConfig{Mode: config.TunnelModeIP6GRE, Source: "2001:db8::1", Destination: "2001:db8::2", SequenceNumbers: true},
			wantMTU: 1452,
			wantOK:  true,
		},
		{
			name:    "v6 keyed no-seq",
			tc:      &config.TunnelConfig{Mode: config.TunnelModeIP6GRE, Source: "2001:db8::1", Destination: "2001:db8::2", Key: 99},
			wantMTU: 1452,
			wantOK:  true,
		},
		{
			name:    "v6 keyed seq",
			tc:      &config.TunnelConfig{Mode: config.TunnelModeIP6GRE, Source: "2001:db8::1", Destination: "2001:db8::2", Key: 99, SequenceNumbers: true},
			wantMTU: 1448,
			wantOK:  true,
		},
		{
			name:    "explicit MTU override preserved",
			tc:      &config.TunnelConfig{Mode: config.TunnelModeGRE, Source: "198.51.100.1", Destination: "198.51.100.2", Key: 42, SequenceNumbers: true, MTU: 1400},
			wantMTU: 1400,
			wantOK:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotMTU, gotOK := anchorDesiredMTU(tc.tc)
			if gotMTU != tc.wantMTU || gotOK != tc.wantOK {
				t.Fatalf("anchorDesiredMTU(%+v) = (%d, %v), want (%d, %v)", tc.tc, gotMTU, gotOK, tc.wantMTU, tc.wantOK)
			}
		})
	}
}
