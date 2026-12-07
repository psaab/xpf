package daemon

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestNatScopeFoldStructuralNonRethVlanUnit19437 verifies that a structural
// RETH owner not spelled reth* (bond0 + ge-0/0/1 redundant-parent bond0) with
// a VLAN-tagged unit activates buildNatScopeFoldFnWithIfaces and folds both a
// real kernel VLAN child ifindex and a logical-only synthetic ifindex identically
// to the ingress fold of (parent, vlan). A plain non-RETH bond1 with a VLAN
// unit must NOT activate the RETH VLAN fold (preserving legacy vlan-0 behavior).
func TestNatScopeFoldStructuralNonRethVlanUnit19437(t *testing.T) {
	cfg := &config.Config{
		Chassis: config.ChassisConfig{Cluster: &config.ClusterConfig{NodeID: 0}},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "bond0"},
				"bond0": {
					Name:            "bond0",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						50: {Number: 50, VlanID: 50},
					},
				},
			},
		},
	}

	if !snapshotHasRethVlanUnit(cfg) {
		t.Fatal("snapshotHasRethVlanUnit(bond0 structural RETH with vlan 50) = false, want true")
	}

	wantFold := config.StableIfaceID("bond0.50")

	// Case 1: logical-only parent-bound VLAN unit (no ge-0-0-1.50 netdev).
	devsParentOnly := []net.Interface{{Index: 24, Name: "ge-0-0-1"}}
	natFold := buildNatScopeFoldFnWithIfaces(cfg, devsParentOnly)
	if natFold == nil {
		t.Fatal("buildNatScopeFoldFnWithIfaces(parent-only bond0.50) = nil, want non-nil")
	}
	used := make(map[int]struct{})
	syn := dpuserspace.SyntheticLogicalIfindexForUnit("bond0.50", 50, used)
	if got := natFold(int32(syn)); got != wantFold {
		t.Errorf("logical-only natFold(syn=%d) = %#x, want %#x (StableIfaceID(bond0.50))",
			syn, got, wantFold)
	}

	// Case 2: kernel VLAN child netdev ge-0-0-1.50 exists at ifindex 25.
	devsWithChild := []net.Interface{
		{Index: 24, Name: "ge-0-0-1"},
		{Index: 25, Name: "ge-0-0-1.50"},
	}
	natFoldChild := buildNatScopeFoldFnWithIfaces(cfg, devsWithChild)
	if natFoldChild == nil {
		t.Fatal("buildNatScopeFoldFnWithIfaces(child bond0.50) = nil, want non-nil")
	}
	if got := natFoldChild(25); got != wantFold {
		t.Errorf("kernel-child natFold(25) = %#x, want %#x (StableIfaceID(bond0.50))",
			got, wantFold)
	}

	// Negative control: plain non-RETH bond1 with a VLAN unit keeps legacy nil.
	plainCfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"bond1": {
					Name: "bond1",
					Units: map[int]*config.InterfaceUnit{
						50: {Number: 50, VlanID: 50},
					},
				},
			},
		},
	}
	if snapshotHasRethVlanUnit(plainCfg) {
		t.Fatal("snapshotHasRethVlanUnit(plain non-RETH bond1) = true, want false")
	}
	if fn := buildNatScopeFoldFnWithIfaces(plainCfg, []net.Interface{{Index: 30, Name: "bond1"}}); fn != nil {
		t.Fatalf("buildNatScopeFoldFnWithIfaces(plain non-RETH bond1) = non-nil, want nil")
	}
}
