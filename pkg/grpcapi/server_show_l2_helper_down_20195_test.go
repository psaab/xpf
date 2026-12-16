package grpcapi

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type fakeL2HelperDownDataPlane20195 struct {
	dataplane.DataPlane
	err error
}

func (f *fakeL2HelperDownDataPlane20195) ReadBridgeMACTable(string) ([]dpuserspace.L2MacEntryStatus, error) {
	return nil, f.err
}

func (f *fakeL2HelperDownDataPlane20195) ClearBridgeMACTable(string) (uint64, error) {
	return 0, f.err
}

func (f *fakeL2HelperDownDataPlane20195) ReadBridgeDomains(string) ([]dpuserspace.L2BridgeDomainStatus, error) {
	return nil, f.err
}

func (f *fakeL2HelperDownDataPlane20195) ReadVxlanVteps() ([]dpuserspace.VxlanVtepStatus, error) {
	return nil, f.err
}

func (f *fakeL2HelperDownDataPlane20195) ReadEvpnDatabase(string) ([]dpuserspace.EvpnDatabaseEntryStatus, error) {
	return nil, f.err
}

// TestBridgeVxlanEvpnHelperDownReturnsUnavailable20195 verifies that when the
// userspace dataplane provider reports ErrUserspaceHelperNotRunning, bridge,
// VXLAN, and EVPN ShowText handlers return codes.Unavailable rather than
// swallowing the outage into "(no MAC entries learned)", "(no VXLAN tunnel
// endpoints configured)", or unlabeled config-only rows (#20195).
func TestBridgeVxlanEvpnHelperDownReturnsUnavailable20195(t *testing.T) {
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

	srvDown := NewServer("", Config{
		Store: store,
		DP:    &fakeL2HelperDownDataPlane20195{err: dpuserspace.ErrUserspaceHelperNotRunning},
	})

	topics := []string{
		"bridge-mac-table",
		"ethernet-switching-table",
		"bridge-domains",
		"ethernet-switching-vxlan-vtep",
		"evpn-database",
	}
	for _, topic := range topics {
		resp, err := srvDown.ShowText(context.Background(), &pb.ShowTextRequest{Topic: topic})
		if err == nil {
			t.Fatalf("ShowText(%q) with helper down succeeded unexpectedly:\n%s", topic, resp.GetOutput())
		}
		if got := status.Code(err); got != codes.Unavailable {
			t.Errorf("ShowText(%q) code = %v, want %v (err=%v)", topic, got, codes.Unavailable, err)
		}
		if !strings.Contains(err.Error(), "helper not running") {
			t.Errorf("ShowText(%q) error = %q, want mention of helper not running", topic, err.Error())
		}
	}

	// Offline/provider-absent mode (DP == nil) keeps config fallback and labels its provenance.
	srvOffline := NewServer("", Config{Store: store})
	for _, topic := range []string{"bridge-domains", "ethernet-switching-vxlan-vtep"} {
		resp, err := srvOffline.ShowText(context.Background(), &pb.ShowTextRequest{Topic: topic})
		if err != nil {
			t.Fatalf("offline ShowText(%q) error = %v", topic, err)
		}
		if !strings.Contains(resp.GetOutput(), "showing configuration only") {
			t.Errorf("offline ShowText(%q) missing provenance banner:\n%s", topic, resp.GetOutput())
		}
	}
}
