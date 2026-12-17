package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestIRBBridgeVRRPNonCollidingMACAndMemberLinkUp20934(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name:  "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, FamilyBridge: true, BridgeMode: "access", BridgeVLANMembers: []int{100}}},
				},
				"ge-0/0/2": {
					Name:  "ge-0/0/2",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, FamilyBridge: true, BridgeMode: "access", BridgeVLANMembers: []int{100}}},
				},
				"irb": {
					Name: "irb",
					Units: map[int]*config.InterfaceUnit{
						100: {
							Number:    100,
							Addresses: []string{"10.100.0.2/24"},
							VRRPGroups: map[string]*config.VRRPGroup{
								"10.100.0.2/24_grp10": {
									ID:               10,
									Priority:         150,
									AcceptData:       false,
									AcceptDataSet:    true,
									VirtualAddresses: []string{"10.100.0.1/24"},
								},
							},
						},
					},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{Name: "bd100", VlanIDs: []int{100}, RoutingInterface: "irb.100"},
		},
	}

	up, down := true, false
	// Router A: both members down -> IRB LinkUp must be false.
	rowsDown := ensureIRBInterfaceSnapshots19575(cfg, []InterfaceSnapshot{
		{Name: "ge-0/0/1.0", HardwareAddr: "02:aa:bb:cc:dd:01", LinkUp: &down},
		{Name: "ge-0/0/2.0", HardwareAddr: "02:aa:bb:cc:dd:02", LinkUp: &down},
		{Name: "irb.100"},
	})
	if rowsDown[2].LinkUp == nil || *rowsDown[2].LinkUp {
		t.Fatalf("IRB LinkUp with all members down = %v, want false", rowsDown[2].LinkUp)
	}

	// Router A: one member up -> IRB LinkUp must be true; MAC seeded from router A's member.
	rowsA := ensureIRBInterfaceSnapshots19575(cfg, []InterfaceSnapshot{
		{Name: "ge-0/0/1.0", HardwareAddr: "02:aa:bb:cc:dd:01", LinkUp: &down},
		{Name: "ge-0/0/2.0", HardwareAddr: "02:aa:bb:cc:dd:02", LinkUp: &up},
		{Name: "irb.100"},
	})
	if rowsA[2].LinkUp == nil || !*rowsA[2].LinkUp {
		t.Fatalf("IRB LinkUp with one member up = %v, want true", rowsA[2].LinkUp)
	}

	// Router B: identical BD config, different physical NIC MAC -> distinct BVI MAC!
	rowsB := ensureIRBInterfaceSnapshots19575(cfg, []InterfaceSnapshot{
		{Name: "ge-0/0/1.0", HardwareAddr: "02:ee:ff:00:11:01", LinkUp: &up},
		{Name: "ge-0/0/2.0", HardwareAddr: "02:ee:ff:00:11:02", LinkUp: &up},
		{Name: "irb.100"},
	})
	if rowsA[2].HardwareAddr == rowsB[2].HardwareAddr {
		t.Fatalf("two routers with identical BD config collided on BVI MAC %q", rowsA[2].HardwareAddr)
	}

	// Without live MASTER state, BridgeVrrpGroupSnapshot.Active MUST default to false (fail-closed BACKUP).
	SetLiveActiveVRRPProvider20933(nil)
	bdsBackup := buildBridgeDomainSnapshots(cfg, rowsA)
	if len(bdsBackup) != 1 || len(bdsBackup[0].VRRPGroups) != 1 {
		t.Fatalf("expected 1 VRRP group on BridgeDomainSnapshot, got %+v", bdsBackup)
	}
	vgBackup := bdsBackup[0].VRRPGroups[0]
	if vgBackup.Active {
		t.Fatalf("BACKUP BridgeVrrpGroupSnapshot.Active must be false, got %+v", vgBackup)
	}

	// With live MASTER state for irb.100 / br-bd100 VRID 10, Active flips to true.
	SetLiveActiveVRRPProvider20933(func() map[VRRPActiveKey]bool {
		return map[VRRPActiveKey]bool{
			{LinuxIf: "br-bd100", GroupID: 10, Family: "inet"}: true,
		}
	})
	defer SetLiveActiveVRRPProvider20933(nil)
	bdsA := buildBridgeDomainSnapshots(cfg, rowsA)
	vg := bdsA[0].VRRPGroups[0]
	if vg.VRID != 10 || vg.IsIPv6 || !vg.Active || vg.AcceptData || vg.VirtualMAC != "00:00:5e:00:01:0a" {
		t.Fatalf("unexpected MASTER BridgeVrrpGroupSnapshot: %+v", vg)
	}
	if len(vg.VIPs) != 1 || vg.VIPs[0] != "10.100.0.1" {
		t.Fatalf("unexpected BridgeVrrpGroupSnapshot VIPs: %+v", vg.VIPs)
	}
}
