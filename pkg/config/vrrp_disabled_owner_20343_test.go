package config

import (
	"fmt"
	"testing"
)

func oversizedVRRPVIPs20343(count int) []string {
	vips := make([]string, 0, count)
	for i := 1; i <= count; i++ {
		vips = append(vips, fmt.Sprintf("10.20.%d.%d/16", i/250, (i%250)+1))
	}
	return vips
}

func TestVRRPVIPCountSkipsDisabledInterfacesAndUnits20343(t *testing.T) {
	// Over-budget VIP list (300 > 255 RFC max and > 1500 MTU budget).
	tooMany := oversizedVRRPVIPs20343(300)

	// 1. Disabled unit with oversized explicit vrrp-group must pass.
	disabledUnitCfg := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*InterfaceUnit{
						0: {
							Number:  0,
							Disable: true,
							VRRPGroups: map[string]*VRRPGroup{
								"1": {ID: 1, VirtualAddresses: tooMany},
							},
						},
					},
				},
			},
		},
	}
	if err := validateVRRPVIPCountStrict(disabledUnitCfg); err != nil {
		t.Fatalf("disabled unit explicit vrrp-group must be skipped: %v", err)
	}

	// 2. Disabled interface with oversized explicit vrrp-group must pass.
	disabledIfaceCfg := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ge-0/0/0": {
					Name:    "ge-0/0/0",
					Disable: true,
					Units: map[int]*InterfaceUnit{
						0: {
							Number: 0,
							VRRPGroups: map[string]*VRRPGroup{
								"1": {ID: 1, VirtualAddresses: tooMany},
							},
						},
					},
				},
			},
		},
	}
	if err := validateVRRPVIPCountStrict(disabledIfaceCfg); err != nil {
		t.Fatalf("disabled interface explicit vrrp-group must be skipped: %v", err)
	}

	// 3. Disabled RETH interface with oversized addresses must pass.
	disabledRethCfg := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"reth0": {
					Name:            "reth0",
					Disable:         true,
					RedundancyGroup: 1,
					Units: map[int]*InterfaceUnit{
						0: {Number: 0, Addresses: tooMany},
					},
				},
			},
		},
	}
	if err := validateVRRPVIPCountStrict(disabledRethCfg); err != nil {
		t.Fatalf("disabled RETH interface must be skipped: %v", err)
	}

	// 4. Enabled controls MUST still reject.
	disabledUnitCfg.Interfaces.Interfaces["ge-0/0/0"].Units[0].Disable = false
	if err := validateVRRPVIPCountStrict(disabledUnitCfg); err == nil {
		t.Fatal("enabled unit oversized vrrp-group must still reject")
	}
	disabledRethCfg.Interfaces.Interfaces["reth0"].Disable = false
	if err := validateVRRPVIPCountStrict(disabledRethCfg); err == nil {
		t.Fatal("enabled RETH oversized addresses must still reject")
	}
}

func TestVRRPIdentityAndCrossGroupSkipDisabledOwners20343(t *testing.T) {
	// Explicit vrrp-group on ge-0/0/0.20 shares kernel device ge-0-0-0.20 and
	// VIP 10.0.20.1/24 with tagged RETH reth0 unit 20 (RG 1 -> VRID 101, vlan 20)
	// whose local member is ge-0/0/0. Using expVRID=101 tests identity collision;
	// using expVRID=50 (distinct VRID, same VIP) tests cross-group VIP collision.
	buildCollisionCfg := func(expVRID int, rethDisable, rethUnitDisable, expUnitDisable bool) *Config {
		return &Config{
			Interfaces: InterfacesConfig{
				Interfaces: map[string]*InterfaceConfig{
					"ge-0/0/0": {
						Name:            "ge-0/0/0",
						RedundantParent: "reth0",
						VlanTagging:     true,
						Units: map[int]*InterfaceUnit{
							20: {
								Number:  20,
								VlanID:  20,
								Disable: expUnitDisable,
								VRRPGroups: map[string]*VRRPGroup{
									fmt.Sprintf("%d", expVRID): {ID: expVRID, VirtualAddresses: []string{"10.0.20.1/24"}},
								},
							},
						},
					},
					"reth0": {
						Name:            "reth0",
						Disable:         rethDisable,
						RedundancyGroup: 1,
						VlanTagging:     true,
						Units: map[int]*InterfaceUnit{
							20: {
								Number:    20,
								VlanID:    20,
								Disable:   rethUnitDisable,
								Addresses: []string{"10.0.20.1/24"},
							},
						},
					},
				},
			},
		}
	}

	// Control: both enabled -> BOTH identity (same VRID 101) and cross-group
	// (distinct VRID 50 vs 101, same VIP) gates must reject.
	if err := validateVRRPInstanceIdentityStrict(buildCollisionCfg(101, false, false, false)); err == nil {
		t.Fatal("enabled collision must reject in validateVRRPInstanceIdentityStrict")
	}
	if err := validateVRRPVIPCrossGroupStrict(buildCollisionCfg(50, false, false, false)); err == nil {
		t.Fatal("enabled collision must reject in validateVRRPVIPCrossGroupStrict")
	}

	// Disabled RETH unit -> neither identity nor cross-group may reject.
	if err := validateVRRPInstanceIdentityStrict(buildCollisionCfg(101, false, true, false)); err != nil {
		t.Fatalf("disabled RETH unit must not collide in identity gate: %v", err)
	}
	if err := validateVRRPVIPCrossGroupStrict(buildCollisionCfg(50, false, true, false)); err != nil {
		t.Fatalf("disabled RETH unit must not collide in cross-group gate: %v", err)
	}

	// Disabled RETH interface -> neither identity nor cross-group may reject.
	if err := validateVRRPInstanceIdentityStrict(buildCollisionCfg(101, true, false, false)); err != nil {
		t.Fatalf("disabled RETH interface must not collide in identity gate: %v", err)
	}
	if err := validateVRRPVIPCrossGroupStrict(buildCollisionCfg(50, true, false, false)); err != nil {
		t.Fatalf("disabled RETH interface must not collide in cross-group gate: %v", err)
	}

	// Disabled explicit unit -> neither identity nor cross-group may reject.
	if err := validateVRRPInstanceIdentityStrict(buildCollisionCfg(101, false, false, true)); err != nil {
		t.Fatalf("disabled explicit unit must not collide in identity gate: %v", err)
	}
	if err := validateVRRPVIPCrossGroupStrict(buildCollisionCfg(50, false, false, true)); err != nil {
		t.Fatalf("disabled explicit unit must not collide in cross-group gate: %v", err)
	}
}
