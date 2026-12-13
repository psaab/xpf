package grpcapi

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

type fakeVxlanGRPCDataPlane19576 struct {
	dataplane.DataPlane
	vteps   []dpuserspace.VxlanVtepStatus
	vtepErr error
	evpn    []dpuserspace.EvpnDatabaseEntryStatus
	evpnErr error
}

func (f *fakeVxlanGRPCDataPlane19576) ReadVxlanVteps() ([]dpuserspace.VxlanVtepStatus, error) {
	return f.vteps, f.vtepErr
}

func (f *fakeVxlanGRPCDataPlane19576) ReadEvpnDatabase(string) ([]dpuserspace.EvpnDatabaseEntryStatus, error) {
	return f.evpn, f.evpnErr
}

func TestShowEvpnDatabaseAndVxlanVteps19576(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"bridge-domains bd100 vlan-id 100",
		"bridge-domains bd100 vxlan vni 10100",
		"bridge-domains bd100 vxlan source-address 10.255.0.1",
		"bridge-domains bd100 vxlan static-remote-vtep 10.255.0.2",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// 1. Full ShowText dispatch with config fallback when no userspace helper is attached.
	srv := NewServer("", Config{Store: store})
	resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "ethernet-switching-vxlan-vtep"})
	if err != nil {
		t.Fatalf("ShowText(ethernet-switching-vxlan-vtep): %v", err)
	}
	if !strings.Contains(resp.Output, "bd100") || !strings.Contains(resp.Output, "10100") || !strings.Contains(resp.Output, "10.255.0.2") {
		t.Fatalf("unexpected ShowText(ethernet-switching-vxlan-vtep) output:\n%s", resp.Output)
	}

	evResp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "evpn-database:bd100"})
	if err != nil {
		t.Fatalf("ShowText(evpn-database:bd100): %v", err)
	}
	if !strings.Contains(evResp.Output, "EVPN database:") || !strings.Contains(evResp.Output, "bd100") {
		t.Fatalf("unexpected ShowText(evpn-database:bd100) output:\n%s", evResp.Output)
	}

	// 2. Real ANSI ESC / control-byte sanitization through ShowText with live dataplane rows.
	fakeDP := &fakeVxlanGRPCDataPlane19576{
		vteps: []dpuserspace.VxlanVtepStatus{
			{
				BridgeDomain:            "bd100\x1b[31m",
				VNI:                     10100,
				LocalVtep:               "10.255.0.1",
				RemoteVtep:              "10.255.0.2\x1b[0m",
				DstPort:                 4789,
				Source:                  "evpn",
				UnderlayRoutingInstance: "underlay\x07",
			},
		},
		evpn: []dpuserspace.EvpnDatabaseEntryStatus{
			{
				BridgeDomain: "bd100\x1b[31m",
				VNI:          10100,
				MAC:          "02:aa:bb:cc:dd:ee",
				RemoteVtep:   "10.255.0.2\x1b[0m",
				Origin:       "evpn-type2\x1b[2J",
			},
		},
	}
	srvLive := NewServer("", Config{Store: store, DP: fakeDP})
	vtepOut, err := srvLive.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "ethernet-switching-vxlan-vtep"})
	if err != nil {
		t.Fatalf("ShowText live vtep: %v", err)
	}
	if strings.Contains(vtepOut.Output, "\x1b") || strings.Contains(vtepOut.Output, "\x07") {
		t.Fatalf("ShowText(ethernet-switching-vxlan-vtep) leaked control/ANSI bytes: %q", vtepOut.Output)
	}
	evpnOut, err := srvLive.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "evpn-database"})
	if err != nil {
		t.Fatalf("ShowText live evpn-database: %v", err)
	}
	if strings.Contains(evpnOut.Output, "\x1b") || !strings.Contains(evpnOut.Output, "02:aa:bb:cc:dd:ee") {
		t.Fatalf("ShowText(evpn-database) leaked ANSI or missed MAC: %q", evpnOut.Output)
	}

	// 3. Helper IPC errors propagate cleanly instead of returning empty output.
	vtepIPCErr := errors.New("vtep helper socket broken")
	evpnIPCErr := errors.New("evpn helper socket broken")
	srvErr := NewServer("", Config{
		Store: store,
		DP: &fakeVxlanGRPCDataPlane19576{
			vtepErr: vtepIPCErr,
			evpnErr: evpnIPCErr,
		},
	})
	if _, err := srvErr.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "ethernet-switching-vxlan-vtep"}); err == nil || !strings.Contains(err.Error(), "vtep helper socket broken") {
		t.Fatalf("expected vtep IPC error propagation, got %v", err)
	}
	if _, err := srvErr.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "evpn-database"}); err == nil || !strings.Contains(err.Error(), "evpn helper socket broken") {
		t.Fatalf("expected evpn IPC error propagation, got %v", err)
	}
}

func TestVxlanEvpnGRPCAuthZArgumentForms19576(t *testing.T) {
	cfg := &config.Config{}
	cfg.System.Login = &config.LoginConfig{
		Classes: []*config.LoginClass{
			{
				Name:              "ops",
				DenyCommands:      `(^show evpn database bridge-domain secret$)`,
				DenyLeavesPresent: []string{"deny-commands"},
			},
		},
	}

	denyCases := []struct {
		name string
		req  *pb.ShowTextRequest
	}{
		{"evpn-database via Filter", &pb.ShowTextRequest{Topic: "evpn-database", Filter: " secret "}},
		{"evpn-database packed colon", &pb.ShowTextRequest{Topic: "evpn-database:secret"}},
		{"evpn-database malformed multi-token fails closed", &pb.ShowTextRequest{Topic: "evpn-database", Filter: "bd100 extra"}},
	}
	for _, tc := range denyCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := gateDecide7172(t, cfg, "ShowText", tc.req); err == nil {
				t.Fatalf("expected deny-commands to reject %s", tc.name)
			}
		})
	}

	allowCases := []struct {
		name string
		req  *pb.ShowTextRequest
	}{
		{"evpn-database bd100 via Filter", &pb.ShowTextRequest{Topic: "evpn-database", Filter: "bd100"}},
		{"evpn-database bd100 packed", &pb.ShowTextRequest{Topic: "evpn-database:bd100"}},
		{"ethernet-switching-vxlan-vtep", &pb.ShowTextRequest{Topic: "ethernet-switching-vxlan-vtep"}},
	}
	for _, tc := range allowCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := gateDecide7172(t, cfg, "ShowText", tc.req); err != nil {
				t.Fatalf("expected deny-commands to allow %s, got: %v", tc.name, err)
			}
		})
	}
}
