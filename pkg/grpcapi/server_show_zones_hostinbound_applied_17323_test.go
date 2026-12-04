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
// the canonical hostinbound.Applied state (including the stale middle row),
// and MUST omit it when the callback is unwired or returns the zero value.
func TestGetZonesAndShowTextHostInboundApplied17323(t *testing.T) {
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

	// Structured GetZones
	resp, err := srv.GetZones(context.Background(), &pb.GetZonesRequest{})
	if err != nil {
		t.Fatalf("GetZones: %v", err)
	}
	zi := getGRPCZone(t, resp, "untrust")
	ap := zi.GetHostInboundApplied()
	if ap == nil {
		t.Fatal("GetZones omitted host_inbound_applied")
	}
	if ap.GetState() != "stale" {
		t.Errorf("GetZones state = %q, want %q", ap.GetState(), "stale")
	}
	if ap.GetGeneration() != 3 {
		t.Errorf("GetZones generation = %d, want 3", ap.GetGeneration())
	}
	if ap.GetLastFailureUnixSec() != 1690000000 {
		t.Errorf("GetZones last_failure_unix_sec = %d, want 1690000000", ap.GetLastFailureUnixSec())
	}
	if !ap.GetGapFenceActive() {
		t.Error("GetZones lost gap_fence_active")
	}
	if !ap.GetBarrierRetained() || ap.GetBarrierPendingDetail() != "untrust/ge-0-0-0.0 inet6" {
		t.Errorf("GetZones lost barrier state: retained=%v detail=%q",
			ap.GetBarrierRetained(), ap.GetBarrierPendingDetail())
	}

	// ShowText zones-detail
	stResp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "zones-detail"})
	if err != nil {
		t.Fatalf("ShowText zones-detail: %v", err)
	}
	out := stResp.GetOutput()
	for _, want := range []string{
		"Host-inbound applied: stale (generation 3)",
		"Host-inbound gap fence: ACTIVE",
		"Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections; pending: untrust/ge-0-0-0.0 inet6)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("ShowText zones-detail missing %q:\n%s", want, out)
		}
	}

	// Tri-state checks: cold-boot not-established and current.
	for _, tc := range []struct {
		name      string
		ap        hostinbound.Applied
		wantState string
		wantGen   uint64
	}{
		{
			name:      "not-established",
			ap:        hostinbound.Applied{Known: true},
			wantState: "not-established",
			wantGen:   0,
		},
		{
			name:      "current",
			ap:        hostinbound.Applied{Known: true, Established: true, Generation: 4},
			wantState: "current",
			wantGen:   4,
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
			if got == nil || got.GetState() != tc.wantState || got.GetGeneration() != tc.wantGen {
				t.Errorf("GetZones = %+v, want state=%q gen=%d", got, tc.wantState, tc.wantGen)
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
