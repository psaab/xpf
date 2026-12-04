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
// "stale" for Applied{Established: true, LastApplyFailed: true, Generation: 3},
// and MUST render nothing when host_inbound_applied is absent.
func TestRemoteShowZonesHostInboundApplied17323(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	store.SetCompiledForTesting(&config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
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
	for _, want := range []string{
		"Host-inbound: default deny (no stanza)",
		"Host-inbound applied: stale (generation 3)",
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
	for _, want := range []string{
		"Host-inbound applied: stale (generation 3)",
		"Host-inbound gap fence: ACTIVE",
		"Host-inbound barrier: RETAINED (early input barrier still dropping new host-bound connections; pending: untrust/ge-0-0-0.0 inet6)",
	} {
		if !strings.Contains(detailOut, want) {
			t.Errorf("remote show security zones detail missing %q:\n%s", want, detailOut)
		}
	}

	// Unwired server / older server omitting host_inbound_applied renders nothing.
	unwiredSrv := grpcapi.NewServer("", grpcapi.Config{Store: store})
	unwiredCtl := &ctl{client: &directZoneClient17323{srv: unwiredSrv}}
	unwiredOut := captureStdout(t, func() {
		if err := unwiredCtl.showZones(""); err != nil {
			t.Fatalf("showZones (unwired): %v", err)
		}
	})
	if strings.Contains(unwiredOut, "Host-inbound applied:") {
		t.Errorf("unwired remote show security zones must render no applied line:\n%s", unwiredOut)
	}
}
