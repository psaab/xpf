package dataplane

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// TestDisabledInterfacePlansEmptyAddresses20353 pins #20353: when an interface
// is administratively disabled at the interface stanza level, planPhysDesired
// must plan an empty address/primary/keep set with skipAddrs=false so kernel
// address reconciliation withdraws existing addresses instead of re-adding or
// retaining them — converging with networkd and the userspace snapshot.
func TestDisabledInterfacePlansEmptyAddresses20353(t *testing.T) {
	t.Parallel()

	mkCfg := func(ifDisable bool, dhcp bool) *config.Config {
		cfg := &config.Config{}
		cfg.Security.Zones = map[string]*config.ZoneConfig{
			"trust": {Name: "trust", Interfaces: []string{"ge-0/0/1.0", "ge-0/0/2.0"}},
		}
		cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
			"ge-0/0/1": {
				Name:    "ge-0/0/1",
				Disable: ifDisable,
				Units: map[int]*config.InterfaceUnit{
					0: {
						Number:           0,
						DHCP:             dhcp,
						Addresses:        []string{"10.0.1.10/24", "2001:db8:1::10/64"},
						PrimaryAddress:   "10.0.1.10/24",
						PrimaryAddressV6: "2001:db8:1::10/64",
						MTU:              1400,
					},
				},
			},
			"ge-0/0/2": {
				Name: "ge-0/0/2",
				Units: map[int]*config.InterfaceUnit{
					0: {
						Number:         0,
						Addresses:      []string{"10.0.2.10/24"},
						PrimaryAddress: "10.0.2.10/24",
					},
				},
			},
		}
		return cfg
	}

	t.Run("disabled plain zoned interface plans no addresses and reconciles stale ones away", func(t *testing.T) {
		t.Parallel()
		plan := planPhysDesired(mkCfg(true, false))
		pd := plan["ge-0-0-1"]
		if pd == nil {
			t.Fatal("disabled interface must still produce a physDesired entry for reconciliation")
		}
		if pd.skipAddrs {
			t.Fatal("disabled interface must not set skipAddrs=true (stale addresses would be retained)")
		}
		if len(pd.addrs) != 0 {
			t.Fatalf("disabled interface addrs = %v, want empty", pd.addrs)
		}
		if len(pd.keepAddrs) != 0 {
			t.Fatalf("disabled interface keepAddrs = %v, want empty", pd.keepAddrs)
		}
		if pd.primaryV4 != "" || pd.primaryV6 != "" {
			t.Fatalf("disabled interface primaries = (%q, %q), want empty", pd.primaryV4, pd.primaryV6)
		}

		// Reconcile against pre-existing addresses on the kernel device: must delete, not add.
		existing := []netlink.Addr{
			mustParseAddr20353(t, "10.0.1.10/24"),
			mustParseAddr20353(t, "2001:db8:1::10/64"),
		}
		del, add, _ := planAddressReconcile(existing, pd.addrs, pd.keepAddrs, "ge-0-0-1")
		if len(add) != 0 {
			t.Fatalf("disabled interface reconcile wanted to add %v, want none", add)
		}
		if len(del) != 2 {
			t.Fatalf("disabled interface reconcile deleted %d addrs (%v), want 2", len(del), del)
		}

		// Enabled sibling interface stays untouched.
		sib := plan["ge-0-0-2"]
		if sib == nil || len(sib.addrs) != 1 || sib.addrs[0] != "10.0.2.10/24" {
			t.Fatalf("enabled sibling plan = %+v, want [10.0.2.10/24]", sib)
		}
	})

	t.Run("disabled DHCP interface does not suppress reconciliation via skipAddrs", func(t *testing.T) {
		t.Parallel()
		pd := planPhysDesired(mkCfg(true, true))["ge-0-0-1"]
		if pd == nil {
			t.Fatal("missing physDesired for disabled DHCP interface")
		}
		if pd.skipAddrs {
			t.Fatal("disabled DHCP interface set skipAddrs=true, preventing stale address withdrawal")
		}
		if len(pd.addrs) != 0 {
			t.Fatalf("disabled DHCP interface addrs = %v, want empty", pd.addrs)
		}
	})

	t.Run("enabled control still plans addresses and primaries", func(t *testing.T) {
		t.Parallel()
		pd := planPhysDesired(mkCfg(false, false))["ge-0-0-1"]
		if pd == nil || len(pd.addrs) != 2 || pd.primaryV4 != "10.0.1.10/24" || pd.primaryV6 != "2001:db8:1::10/64" {
			t.Fatalf("enabled control plan = %+v, want both addrs and primaries", pd)
		}
		if !pd.hasEnabledUnit {
			t.Fatalf("enabled control hasEnabledUnit = false, want true")
		}
	})

	t.Run("disabled untagged interface withdraws DHCPv6-PD delegated keep addresses", func(t *testing.T) {
		t.Parallel()
		pdKeep := []string{"2001:db8:beef::1/64"}
		existing := []netlink.Addr{mustParseAddr20353(t, "2001:db8:beef::1/64")}

		// Interface-level disable: hasEnabledUnit=false -> pdKeep dropped -> PD addr deleted.
		pdDisabled := planPhysDesired(mkCfg(true, false))["ge-0-0-1"]
		if pdDisabled == nil || pdDisabled.hasEnabledUnit {
			t.Fatalf("interface-disabled plan = %+v, want hasEnabledUnit=false", pdDisabled)
		}
		keepOff := effectivePhysKeepAddrs(pdDisabled, pdKeep)
		if len(keepOff) != 0 {
			t.Fatalf("interface-disabled keepAddrs = %v, want empty", keepOff)
		}
		del, add, _ := planAddressReconcile(existing, pdDisabled.addrs, keepOff, "ge-0-0-1")
		if len(del) != 1 || len(add) != 0 {
			t.Fatalf("interface-disabled PD reconcile del=%v add=%v, want 1 delete and 0 adds", del, add)
		}

		// Unit-level disable (all untagged units disabled): hasEnabledUnit=false -> pdKeep dropped.
		cfgUnitOff := mkCfg(false, false)
		cfgUnitOff.Interfaces.Interfaces["ge-0/0/1"].Units[0].Disable = true
		pdUnitOff := planPhysDesired(cfgUnitOff)["ge-0-0-1"]
		if pdUnitOff == nil || pdUnitOff.hasEnabledUnit {
			t.Fatalf("unit-disabled plan = %+v, want hasEnabledUnit=false", pdUnitOff)
		}
		if got := effectivePhysKeepAddrs(pdUnitOff, pdKeep); len(got) != 0 {
			t.Fatalf("unit-disabled keepAddrs = %v, want empty", got)
		}

		// Enabled control preserves DHCPv6-PD delegated keep address.
		pdOn := planPhysDesired(mkCfg(false, false))["ge-0-0-1"]
		keepOn := effectivePhysKeepAddrs(pdOn, pdKeep)
		if len(keepOn) != 1 || keepOn[0] != "2001:db8:beef::1/64" {
			t.Fatalf("enabled control keepAddrs = %v, want [2001:db8:beef::1/64]", keepOn)
		}
	})

	t.Run("disabled DHCP and DHCPv6 VLAN sub-interfaces reconcile to empty instead of skipping", func(t *testing.T) {
		t.Parallel()
		pdMap := map[string][]string{"ge-0-0-1.100": {"2001:db8:beef::1/64"}}
		cases := []struct {
			name string
			unit *config.InterfaceUnit
		}{
			{
				name: "DHCPv4 VLAN sub-interface",
				unit: &config.InterfaceUnit{
					Number:    100,
					VlanID:    100,
					DHCP:      true,
					Addresses: []string{"10.100.0.10/24"},
				},
			},
			{
				name: "DHCPv6 VLAN sub-interface",
				unit: &config.InterfaceUnit{
					Number:       100,
					VlanID:       100,
					DHCPv6:       true,
					DHCPv6Client: &config.DHCPv6ClientConfig{ClientType: "autoconfig"},
					Addresses:    []string{"2001:db8:100::10/64"},
				},
			},
		}
		for _, tc := range cases {
			tc := tc
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				ifCfg := &config.InterfaceConfig{
					Name:        "ge-0/0/1",
					VlanTagging: true,
					Units:       map[int]*config.InterfaceUnit{100: tc.unit},
				}

				// Disabled (interface-level or unit-level): must NOT skip reconciliation.
				addrs, keep, p4, p6, skip := planVLANUnitReconcile(ifCfg, 100, "ge-0-0-1.100", true, pdMap)
				if skip {
					t.Fatalf("disabled %s set skipAddrs=true, preventing stale address withdrawal", tc.name)
				}
				if len(addrs) != 0 || len(keep) != 0 || p4 != "" || p6 != "" {
					t.Fatalf("disabled %s planned addrs=%v keep=%v p4=%q p6=%q, want all empty", tc.name, addrs, keep, p4, p6)
				}

				// Enabled control: DHCP/DHCPv6 sub-interface keeps skipAddrs=true.
				_, _, _, _, skipOn := planVLANUnitReconcile(ifCfg, 100, "ge-0-0-1.100", false, pdMap)
				if !skipOn {
					t.Fatalf("enabled %s control set skipAddrs=false, want true", tc.name)
				}
			})
		}
	})
}

func mustParseAddr20353(t *testing.T, cidr string) netlink.Addr {
	t.Helper()
	a, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("ParseAddr(%q): %v", cidr, err)
	}
	return *a
}
