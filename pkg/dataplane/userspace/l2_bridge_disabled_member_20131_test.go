package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestDisabledExplicitBridgeMemberOmittedFromL2Ingress20131 pins #20131:
//   - An admin-disabled logical unit (or disabled physical/RETH parent)
//     explicitly listed under `bridge-domains <bd> interface` is omitted from
//     BridgeDomainSnapshot.Members and contributes neither an L2 ingress_map
//     binding nor a bridge-domain steering ifindex.
//   - Enabled sibling members in the same bridge domain remain active.
func TestDisabledExplicitBridgeMemberOmittedFromL2Ingress20131(t *testing.T) {
	up := true
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						100: {Number: 100, VlanID: 100, Disable: true},  // quarantined unit
						200: {Number: 200, VlanID: 200, Disable: false}, // enabled sibling
					},
				},
				"ge-0/0/2": {
					Name:    "ge-0/0/2",
					Disable: true, // disabled parent interface
					Units: map[int]*config.InterfaceUnit{
						100: {Number: 100, VlanID: 100, Disable: false},
					},
				},
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						100: {Number: 100, VlanID: 100, Disable: false},
					},
				},
				"ge-0/0/4": {
					Name: "ge-0/0/4",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Disable: true}, // bare ref disables via unit 0
					},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name:    "bd-quarantine",
				VlanIDs: []int{100, 200},
				Members: []string{"ge-0/0/1.100", "ge-0/0/1.200", "ge-0/0/2.100", "ge-0/0/3.100", "ge-0/0/4"},
			},
		},
	}

	ifaces := []InterfaceSnapshot{
		{Name: "ge-0/0/1", LinuxName: "ge-0-0-1", Ifindex: 11, LinkUp: &up},
		{Name: "ge-0/0/1.100", LinuxName: "ge-0-0-1.100", ParentLinuxName: "ge-0-0-1", Ifindex: 110, ParentIfindex: 11, VLANID: 100, AdminDisabled: true, LinkUp: &up},
		{Name: "ge-0/0/1.200", LinuxName: "ge-0-0-1.200", ParentLinuxName: "ge-0-0-1", Ifindex: 120, ParentIfindex: 11, VLANID: 200, LinkUp: &up},
		{Name: "ge-0/0/2", LinuxName: "ge-0-0-2", Ifindex: 12, AdminDisabled: true, LinkUp: &up},
		{Name: "ge-0/0/2.100", LinuxName: "ge-0-0-2.100", ParentLinuxName: "ge-0-0-2", Ifindex: 210, ParentIfindex: 12, VLANID: 100, LinkUp: &up},
		{Name: "ge-0/0/3", LinuxName: "ge-0-0-3", Ifindex: 13, LinkUp: &up},
		{Name: "ge-0/0/3.100", LinuxName: "ge-0-0-3.100", ParentLinuxName: "ge-0-0-3", Ifindex: 310, ParentIfindex: 13, VLANID: 100, LinkUp: &up},
		{Name: "ge-0/0/4", LinuxName: "ge-0-0-4", Ifindex: 14, LinkUp: &up},
		{Name: "ge-0/0/4.0", LinuxName: "ge-0-0-4", ParentLinuxName: "ge-0-0-4", Ifindex: 14, ParentIfindex: 14, AdminDisabled: true, LinkUp: &up},
	}

	bds := buildBridgeDomainSnapshots(cfg, ifaces)
	if len(bds) != 1 {
		t.Fatalf("len(bds) = %d, want 1", len(bds))
	}
	gotNames := make(map[string]bool, len(bds[0].Members))
	for _, m := range bds[0].Members {
		gotNames[m.Name] = true
	}
	if gotNames["ge-0/0/1.100"] {
		t.Fatal("disabled explicit unit ge-0/0/1.100 must NOT be emitted as a bridge member")
	}
	if gotNames["ge-0/0/2.100"] {
		t.Fatal("unit ge-0/0/2.100 on disabled parent ge-0/0/2 must NOT be emitted as a bridge member")
	}
	if gotNames["ge-0/0/4"] {
		t.Fatal("bare explicit member ge-0/0/4 with disabled unit 0 must NOT be emitted as a bridge member")
	}
	if !gotNames["ge-0/0/1.200"] || !gotNames["ge-0/0/3.100"] {
		t.Fatalf("enabled sibling members missing: got %v", gotNames)
	}

	// Verify disabled parent ge-0/0/2 (ifindex 12) does NOT receive bridge-domain steering.
	snap := &ConfigSnapshot{
		Interfaces:    ifaces,
		BridgeDomains: bds,
	}
	bdIfindexes := buildUserspaceBridgeDomainIngressIfindexes(snap)
	if _, ok := bdIfindexes[12]; ok {
		t.Fatal("disabled parent ifindex 12 must NOT be in bridge-domain ingress ifindexes")
	}
	if _, ok := bdIfindexes[11]; !ok {
		t.Fatal("parent ifindex 11 (owning enabled sibling .200) must stay in bridge-domain ingress ifindexes")
	}
	if _, ok := bdIfindexes[13]; !ok {
		t.Fatal("parent ifindex 13 (owning enabled member ge-0/0/3.100) must stay in bridge-domain ingress ifindexes")
	}
}
