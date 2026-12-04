package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/hostinbound"
)

// #17323: BOTH structured GetZones AND ShowText `zones-detail` must surface
// the canonical hostinbound.Applied state (including the stale middle row,
// not-established, current, multi-zone + screen-profile, and empty barrier
// detail), omit gap/barrier lines when false, and MUST omit applied state
// completely when the callback is unwired or returns the zero value.
func TestGetZonesAndShowTextHostInboundApplied17323(t *testing.T) {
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
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	store.SetCompiledForTesting(cfg)

	srv := NewServer("", Config{
		Store: store,
		HostInboundAppliedFn: func() hostinbound.Applied {
			return hostinbound.Applied{
				Established:          true,
				LastApplyFailed:      true,
				Generation:           3,
				LastFailureAt:        time.Unix(1690000000, 0),
				GapFenceActive:       true,
				BarrierRetained:      true,
				BarrierPendingDetail: "untrust/ge-0-0-0.0 inet6",
			}
		},
	})

	// Structured GetZones (both zones receive the applied-state snapshot)
	resp, err := srv.GetZones(context.Background(), &pb.GetZonesRequest{})
	if err != nil {
		t.Fatalf("GetZones: %v", err)
	}
	for _, zName := range []string{"trust", "untrust"} {
		zi := getGRPCZone(t, resp, zName)
		ap := zi.GetHostInboundApplied()
		if ap == nil {
			t.Fatalf("%s: GetZones omitted host_inbound_applied", zName)
		}
		if ap.GetState() != "stale" {
			t.Errorf("%s: GetZones state = %q, want %q", zName, ap.GetState(), "stale")
		}
		if ap.GetGeneration() != 3 {
			t.Errorf("%s: GetZones generation = %d, want 3", zName, ap.GetGeneration())
		}
		if ap.GetLastFailureUnixSec() != 1690000000 {
			t.Errorf("%s: GetZones last_failure_unix_sec = %d, want 1690000000", zName, ap.GetLastFailureUnixSec())
		}
		if !ap.GetGapFenceActive() {
			t.Errorf("%s: GetZones lost gap_fence_active", zName)
		}
		if !ap.GetBarrierRetained() || ap.GetBarrierPendingDetail() != "untrust/ge-0-0-0.0 inet6" {
			t.Errorf("%s: GetZones lost barrier state: retained=%v detail=%q",
				zName, ap.GetBarrierRetained(), ap.GetBarrierPendingDetail())
		}
	}

	// ShowText zones-detail
	stResp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "zones-detail"})
	if err != nil {
		t.Fatalf("ShowText zones-detail: %v", err)
	}
	out := stResp.GetOutput()
	if got := strings.Count(out, "Host-inbound applied: stale (generation 3)"); got != 2 {
		t.Errorf("ShowText rendered stale line %d times, want 2:\n%s", got, out)
	}
	for _, want := range []string{
		"Screen: corp",
		"Host-inbound gap fence: ACTIVE",
		"Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections; pending: untrust/ge-0-0-0.0 inet6)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ShowText zones-detail missing %q:\n%s", want, out)
		}
	}

	// Empty BarrierPendingDetail when BarrierRetained==true renders cleanly.
	t.Run("barrier retained with empty detail", func(t *testing.T) {
		s := NewServer("", Config{
			Store: store,
			HostInboundAppliedFn: func() hostinbound.Applied {
				return hostinbound.Applied{
					Established:     true,
					LastApplyFailed: true,
					Generation:      3,
					BarrierRetained: true,
				}
			},
		})
		st, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "zones-detail"})
		if err != nil {
			t.Fatalf("ShowText: %v", err)
		}
		if !strings.Contains(st.GetOutput(), "Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections)\n") {
			t.Errorf("missing clean barrier line:\n%s", st.GetOutput())
		}
		if strings.Contains(st.GetOutput(), "pending: )") {
			t.Errorf("rendered awkward empty pending detail:\n%s", st.GetOutput())
		}
	})

	// Tri-state checks: cold-boot not-established and current on BOTH GetZones and ShowText.
	for _, tc := range []struct {
		name      string
		ap        hostinbound.Applied
		wantState string
		wantGen   uint64
		wantLine  string
	}{
		{
			name:      "not-established",
			ap:        hostinbound.Applied{Known: true},
			wantState: "not-established",
			wantGen:   0,
			wantLine:  "Host-inbound applied: not-established (generation 0)",
		},
		{
			name:      "current",
			ap:        hostinbound.Applied{Known: true, Established: true, Generation: 4},
			wantState: "current",
			wantGen:   4,
			wantLine:  "Host-inbound applied: current (generation 4)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer("", Config{
				Store:                store,
				HostInboundAppliedFn: func() hostinbound.Applied { return tc.ap },
			})
			r, err := s.GetZones(context.Background(), &pb.GetZonesRequest{})
			if err != nil {
				t.Fatalf("GetZones: %v", err)
			}
			got := getGRPCZone(t, r, "untrust").GetHostInboundApplied()
			if got == nil || got.GetState() != tc.wantState || got.GetGeneration() != tc.wantGen ||
				got.GetGapFenceActive() || got.GetBarrierRetained() {
				t.Errorf("GetZones = %+v, want state=%q gen=%d gap=false barrier=false", got, tc.wantState, tc.wantGen)
			}
			st, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "zones-detail"})
			if err != nil {
				t.Fatalf("ShowText: %v", err)
			}
			if !strings.Contains(st.GetOutput(), tc.wantLine) {
				t.Errorf("ShowText missing %q:\n%s", tc.wantLine, st.GetOutput())
			}
			if strings.Contains(st.GetOutput(), "Host-inbound gap fence:") {
				t.Errorf("ShowText unexpectedly rendered gap fence:\n%s", st.GetOutput())
			}
			if strings.Contains(st.GetOutput(), "Host-inbound barrier:") {
				t.Errorf("ShowText unexpectedly rendered barrier:\n%s", st.GetOutput())
			}
		})
	}

	// Unwired and unknown (zero value) must omit host_inbound_applied and text.
	for _, tc := range []struct {
		name string
		fn   func() hostinbound.Applied
	}{
		{name: "unwired nil", fn: nil},
		{name: "unknown zero value", fn: func() hostinbound.Applied { return hostinbound.Applied{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer("", Config{Store: store, HostInboundAppliedFn: tc.fn})
			r, err := s.GetZones(context.Background(), &pb.GetZonesRequest{})
			if err != nil {
				t.Fatalf("GetZones: %v", err)
			}
			if got := getGRPCZone(t, r, "untrust").GetHostInboundApplied(); got != nil {
				t.Errorf("%s: GetZones emitted %+v, want nil", tc.name, got)
			}
			st, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "zones-detail"})
			if err != nil {
				t.Fatalf("ShowText: %v", err)
			}
			if strings.Contains(st.GetOutput(), "Host-inbound applied:") {
				t.Errorf("%s: ShowText emitted applied line:\n%s", tc.name, st.GetOutput())
			}
		})
	}
}
