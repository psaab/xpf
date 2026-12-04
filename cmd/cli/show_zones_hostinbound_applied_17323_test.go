package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/grpcapi"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/hostinbound"
)

type directZoneClient17323 struct {
	pb.BpfrxServiceClient
	srv *grpcapi.Server
}

func (d *directZoneClient17323) GetZones(ctx context.Context, in *pb.GetZonesRequest, _ ...grpc.CallOption) (*pb.GetZonesResponse, error) {
	return d.srv.GetZones(ctx, in)
}

func (d *directZoneClient17323) GetPolicies(ctx context.Context, in *pb.GetPoliciesRequest, _ ...grpc.CallOption) (*pb.GetPoliciesResponse, error) {
	return d.srv.GetPolicies(ctx, in)
}

func (d *directZoneClient17323) ShowText(ctx context.Context, in *pb.ShowTextRequest, _ ...grpc.CallOption) (*pb.ShowTextResponse, error) {
	return d.srv.ShowText(ctx, in)
}

// #17323: remote `show security zones` (via structured GetZones) AND remote
// `show security zones detail` (via ShowText zones-detail) MUST both render
// "stale" for Applied{Established: true, LastApplyFailed: true, Generation: 3}
// (as well as not-established and current, multi-zone + screen-profile, and
// clean empty barrier detail), omit gap/barrier lines when false, and render
// nothing when host_inbound_applied is absent or unknown.
func TestRemoteShowZonesHostInboundApplied17323(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	store.SetCompiledForTesting(&config.Config{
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
	})

	srv := grpcapi.NewServer("", grpcapi.Config{
		Store: store,
		HostInboundAppliedFn: func() hostinbound.Applied {
			return hostinbound.Applied{
				Established:          true,
				LastApplyFailed:      true,
				Generation:           3,
				GapFenceActive:       true,
				BarrierRetained:      true,
				BarrierPendingDetail: "untrust/ge-0-0-0.0 inet6",
			}
		},
	})
	c := &ctl{client: &directZoneClient17323{srv: srv}}

	// Remote non-detail (`show security zones` -> GetZones)
	nonDetailOut := captureStdout(t, func() {
		if err := c.showZones(""); err != nil {
			t.Fatalf("showZones: %v", err)
		}
	})
	if got := strings.Count(nonDetailOut, "Host-inbound applied: stale (generation 3)"); got != 2 {
		t.Errorf("remote show security zones rendered stale line %d times, want 2:\n%s", got, nonDetailOut)
	}
	for _, want := range []string{
		"Screen: corp",
		"Host-inbound: default deny (no stanza)",
		"Host-inbound gap fence: ACTIVE",
		"Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections; pending: untrust/ge-0-0-0.0 inet6)",
	} {
		if !strings.Contains(nonDetailOut, want) {
			t.Errorf("remote show security zones missing %q:\n%s", want, nonDetailOut)
		}
	}

	// Remote detail (`show security zones detail` -> ShowText zones-detail)
	detailOut := captureStdout(t, func() {
		if err := c.showTextFiltered("zones-detail", ""); err != nil {
			t.Fatalf("showTextFiltered zones-detail: %v", err)
		}
	})
	if got := strings.Count(detailOut, "Host-inbound applied: stale (generation 3)"); got != 2 {
		t.Errorf("remote show security zones detail rendered stale line %d times, want 2:\n%s", got, detailOut)
	}
	for _, want := range []string{
		"Screen: corp",
		"Host-inbound gap fence: ACTIVE",
		"Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections; pending: untrust/ge-0-0-0.0 inet6)",
	} {
		if !strings.Contains(detailOut, want) {
			t.Errorf("remote show security zones detail missing %q:\n%s", want, detailOut)
		}
	}

	// Empty BarrierPendingDetail renders cleanly without trailing "pending: )".
	t.Run("barrier retained with empty detail", func(t *testing.T) {
		bSrv := grpcapi.NewServer("", grpcapi.Config{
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
		bCtl := &ctl{client: &directZoneClient17323{srv: bSrv}}
		out := captureStdout(t, func() {
			if err := bCtl.showZones("untrust"); err != nil {
				t.Fatalf("showZones: %v", err)
			}
		})
		if !strings.Contains(out, "Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections)\n") {
			t.Errorf("missing clean barrier line:\n%s", out)
		}
		if strings.Contains(out, "pending: )") {
			t.Errorf("rendered awkward empty pending detail:\n%s", out)
		}
	})

	// Tri-state coverage (not-established, current) with negative flag-absence checks.
	for _, tc := range []struct {
		name string
		ap   hostinbound.Applied
		want string
	}{
		{
			name: "not-established",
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
			tSrv := grpcapi.NewServer("", grpcapi.Config{
				Store:                store,
				HostInboundAppliedFn: func() hostinbound.Applied { return tc.ap },
			})
			tCtl := &ctl{client: &directZoneClient17323{srv: tSrv}}
			for _, mode := range []string{"non-detail", "detail"} {
				out := captureStdout(t, func() {
					var runErr error
					if mode == "non-detail" {
						runErr = tCtl.showZones("")
					} else {
						runErr = tCtl.showTextFiltered("zones-detail", "")
					}
					if runErr != nil {
						t.Fatalf("%s: %v", mode, runErr)
					}
				})
				if !strings.Contains(out, tc.want) {
					t.Errorf("%s missing %q:\n%s", mode, tc.want, out)
				}
				if strings.Contains(out, "Host-inbound gap fence:") {
					t.Errorf("%s unexpectedly rendered gap fence:\n%s", mode, out)
				}
				if strings.Contains(out, "Host-inbound barrier:") {
					t.Errorf("%s unexpectedly rendered barrier:\n%s", mode, out)
				}
			}
		})
	}

	// Unwired server AND unknown zero-value callback omit applied state on BOTH views.
	for _, tc := range []struct {
		name string
		fn   func() hostinbound.Applied
	}{
		{name: "unwired nil", fn: nil},
		{name: "unknown zero value", fn: func() hostinbound.Applied { return hostinbound.Applied{} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uSrv := grpcapi.NewServer("", grpcapi.Config{Store: store, HostInboundAppliedFn: tc.fn})
			uCtl := &ctl{client: &directZoneClient17323{srv: uSrv}}
			for _, mode := range []string{"non-detail", "detail"} {
				out := captureStdout(t, func() {
					var runErr error
					if mode == "non-detail" {
						runErr = uCtl.showZones("")
					} else {
						runErr = uCtl.showTextFiltered("zones-detail", "")
					}
					if runErr != nil {
						t.Fatalf("%s (%s): %v", tc.name, mode, runErr)
					}
				})
				if strings.Contains(out, "Host-inbound applied:") {
					t.Errorf("%s (%s) must render no applied line:\n%s", tc.name, mode, out)
				}
			}
		})
	}
}
