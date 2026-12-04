package cli

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/hostinbound"
)

// #17323: console `show security zones` AND `show security zones detail` must
// render the #7181 host-inbound applied state next to the desired posture,
// and render NOTHING when unwired or unknown.
func TestShowZonesConsoleHostInboundApplied17323(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"untrust": {
					Name:       "untrust",
					Interfaces: []string{"ge-0/0/0.0"},
				},
			},
		},
	}

	// Acceptance case: Applied{Established: true, LastApplyFailed: true, Generation: 3}
	// renders "stale" on BOTH non-detail and detail console views.
	for _, detail := range []bool{false, true} {
		c := &CLI{}
		c.SetHostInboundAppliedFn(func() hostinbound.Applied {
			return hostinbound.Applied{
				Established:          true,
				LastApplyFailed:      true,
				Generation:           3,
				GapFenceActive:       true,
				BarrierRetained:      true,
				BarrierPendingDetail: "untrust/ge-0-0-0.0 inet6",
			}
		})
		out := captureStdout(t, func() {
			if err := c.showZonesDisplay(cfg, detail, ""); err != nil {
				t.Fatalf("showZonesDisplay(detail=%v): %v", detail, err)
			}
		})
		for _, want := range []string{
			"Host-inbound applied: stale (generation 3)",
			"Host-inbound gap fence: ACTIVE",
			"Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections; pending: untrust/ge-0-0-0.0 inet6)",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("console show security zones (detail=%v) missing %q:\n%s", detail, want, out)
			}
		}
	}

	// Tri-state coverage on console: not-established and current.
	for _, tc := range []struct {
		name string
		ap   hostinbound.Applied
		want string
	}{
		{
			name: "not-established cold boot",
			ap:   hostinbound.Applied{Known: true},
			want: "Host-inbound applied: not-established (generation 0)",
		},
		{
			name: "current",
			ap:   hostinbound.Applied{Known: true, Established: true, Generation: 4},
			want: "Host-inbound applied: current (generation 4)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &CLI{}
			c.SetHostInboundAppliedFn(func() hostinbound.Applied { return tc.ap })
			out := captureStdout(t, func() {
				if err := c.showZonesDisplay(cfg, false, ""); err != nil {
					t.Fatalf("showZonesDisplay: %v", err)
				}
			})
			if !strings.Contains(out, tc.want) {
				t.Errorf("missing %q:\n%s", tc.want, out)
			}
		})
	}

	// Unwired callback and zero-value (unknown) callback must render NOTHING.
	for _, tc := range []struct {
		name string
		fn   func() hostinbound.Applied
	}{
		{name: "unwired nil callback", fn: nil},
		{name: "unknown zero value", fn: func() hostinbound.Applied { return hostinbound.Applied{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, detail := range []bool{false, true} {
				c := &CLI{}
				c.SetHostInboundAppliedFn(tc.fn)
				out := captureStdout(t, func() {
					if err := c.showZonesDisplay(cfg, detail, ""); err != nil {
						t.Fatalf("showZonesDisplay(detail=%v): %v", detail, err)
					}
				})
				if strings.Contains(out, "Host-inbound applied:") {
					t.Errorf("%s (detail=%v) rendered applied state when absence must claim nothing:\n%s", tc.name, detail, out)
				}
			}
		})
	}
}
