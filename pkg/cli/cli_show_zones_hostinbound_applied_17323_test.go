package cli

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/hostinbound"
)

// #17323: console `show security zones` AND `show security zones detail` must
// render the #7181 host-inbound applied state next to the desired posture
// across every zone (including multi-zone + screen-profile configs), guard
// empty BarrierPendingDetail cleanly, omit gap/barrier lines when false, and
// render NOTHING when unwired or unknown.
func TestShowZonesConsoleHostInboundApplied17323(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			Screen: map[string]*config.ScreenProfile{
				"corp": {Name: "corp", TCP: config.TCPScreen{SynFlood: &config.SynFloodConfig{AttackThreshold: 500}}},
			},
			Zones: map[string]*config.ZoneConfig{
				"trust": {
					Name:          "trust",
					ScreenProfile: "corp",
					Interfaces:    []string{"ge-0/0/1.0"},
					HostInboundTraffic: &config.HostInboundTraffic{
						SystemServices: []string{"ssh"},
					},
				},
				"untrust": {
					Name:       "untrust",
					Interfaces: []string{"ge-0/0/0.0"},
				},
			},
		},
	}

	// Acceptance case: Applied{Established: true, LastApplyFailed: true, Generation: 3}
	// renders "stale" on BOTH non-detail and detail console views for every zone.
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
		if got := strings.Count(out, "Host-inbound applied: stale (generation 3)"); got != 2 {
			t.Errorf("console detail=%v rendered stale line %d times, want 2 (one per zone):\n%s", detail, got, out)
		}
		for _, want := range []string{
			"Screen: corp",
			"Host-inbound gap fence: ACTIVE",
			"Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections; pending: untrust/ge-0-0-0.0 inet6)",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("console show security zones (detail=%v) missing %q:\n%s", detail, want, out)
			}
		}
	}

	// Empty BarrierPendingDetail must not emit an awkward trailing "pending: )".
	t.Run("barrier retained with empty detail", func(t *testing.T) {
		c := &CLI{}
		c.SetHostInboundAppliedFn(func() hostinbound.Applied {
			return hostinbound.Applied{
				Established:     true,
				LastApplyFailed: true,
				Generation:      3,
				BarrierRetained: true,
			}
		})
		out := captureStdout(t, func() {
			if err := c.showZonesDisplay(cfg, false, "untrust"); err != nil {
				t.Fatalf("showZonesDisplay: %v", err)
			}
		})
		if !strings.Contains(out, "Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections)\n") {
			t.Errorf("missing clean barrier line without pending detail:\n%s", out)
		}
		if strings.Contains(out, "pending: )") {
			t.Errorf("rendered awkward empty pending detail:\n%s", out)
		}
		if strings.Contains(out, "Host-inbound gap fence:") {
			t.Errorf("unexpected gap fence line when GapFenceActive==false:\n%s", out)
		}
	})

	// Tri-state coverage on console (both detail=false and detail=true), with
	// negative flag-absence assertions when gap fence / barrier are false.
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
			for _, detail := range []bool{false, true} {
				c := &CLI{}
				c.SetHostInboundAppliedFn(func() hostinbound.Applied { return tc.ap })
				out := captureStdout(t, func() {
					if err := c.showZonesDisplay(cfg, detail, ""); err != nil {
						t.Fatalf("showZonesDisplay(detail=%v): %v", detail, err)
					}
				})
				if !strings.Contains(out, tc.want) {
					t.Errorf("detail=%v missing %q:\n%s", detail, tc.want, out)
				}
				if strings.Contains(out, "Host-inbound gap fence:") {
					t.Errorf("detail=%v unexpectedly rendered gap fence:\n%s", detail, out)
				}
				if strings.Contains(out, "Host-inbound barrier:") {
					t.Errorf("detail=%v unexpectedly rendered barrier:\n%s", detail, out)
				}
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
