package config

import (
	"strings"
	"testing"
)

func TestBridgeDomainsAndL2ACLs19575(t *testing.T) {
	setCfg := strings.Join([]string{
		"set interfaces ge-0/0/1 unit 0 family ethernet-switching port-mode access",
		"set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members 100",
		"set interfaces ge-0/0/1 unit 0 family ethernet-switching filter input l2-in",
		"set interfaces ge-0/0/2 unit 0 family bridge interface-mode trunk",
		"set interfaces ge-0/0/2 unit 0 family bridge vlan-id-list 100",
		"set interfaces ge-0/0/2 unit 0 family bridge native-vlan-id 10",
		"set interfaces irb unit 100 family inet address 10.100.0.1/24",
		"set security zones security-zone trust interfaces irb.100",
		"set bridge-domains bd100 vlan-id 100",
		"set bridge-domains bd100 routing-interface irb.100",
		"set bridge-domains bd100 bvi-mac 02:bf:bd:00:01:00",
		"set bridge-domains bd100 input-filter l2-in",
		"set bridge-domains bd100 output-filter l2-out",
		"set bridge-domains bd100 bridge-options mac-table-aging-time 600",
		"set bridge-domains bd100 bridge-options mac-table-size 2048",
		"set bridge-domains bd100 bridge-options static-mac 02:aa:bb:cc:dd:01 interface ge-0/0/1.0",
		"set bridge-domains bd100 bridge-options static-mac 02:aa:bb:cc:dd:01 vlan-id 100",
		"set firewall family bridge filter l2-in term drop-oui from source-mac-address 02:de:ad:00:00:00/24",
		"set firewall family bridge filter l2-in term drop-oui then count drop-cnt",
		"set firewall family bridge filter l2-in term drop-oui then discard",
		"set firewall family bridge filter l2-in term allow-arp from ether-type arp",
		"set firewall family bridge filter l2-in term allow-arp from vlan-id 100",
		"set firewall family bridge filter l2-in term allow-arp from dot1p 3",
		"set firewall family bridge filter l2-in term allow-arp then accept",
		"set firewall family ethernet-switching filter l2-out term allow-all then accept",
	}, "\n")

	tree := parseSetCommands(t, strings.Split(setCfg, "\n")...)
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	if len(cfg.BridgeDomains) != 1 {
		t.Fatalf("BridgeDomains len = %d, want 1", len(cfg.BridgeDomains))
	}
	bd := cfg.BridgeDomains[0]
	if bd.Name != "bd100" || bd.RoutingInterface != "irb.100" || bd.BviMAC != "02:bf:bd:00:01:00" {
		t.Fatalf("unexpected bd header: %+v", bd)
	}
	if bd.MacAgingSeconds != 600 || bd.MacTableSize != 2048 {
		t.Fatalf("unexpected bd aging/size: aging=%d size=%d", bd.MacAgingSeconds, bd.MacTableSize)
	}
	if bd.FilterInput != "l2-in" || bd.FilterOutput != "l2-out" {
		t.Fatalf("unexpected bd filters: in=%q out=%q", bd.FilterInput, bd.FilterOutput)
	}
	if len(bd.StaticMACs) != 1 || bd.StaticMACs[0].MAC != "02:aa:bb:cc:dd:01" || bd.StaticMACs[0].Interface != "ge-0/0/1.0" || bd.StaticMACs[0].VlanID != 100 {
		t.Fatalf("unexpected static macs: %+v", bd.StaticMACs)
	}

	u1 := cfg.Interfaces.Interfaces["ge-0/0/1"].Units[0]
	if !u1.FamilyBridge || u1.BridgeMode != "access" || u1.FilterInputBridge != "l2-in" {
		t.Fatalf("unexpected ge-0/0/1.0 L2 config: %+v", u1)
	}
	u2 := cfg.Interfaces.Interfaces["ge-0/0/2"].Units[0]
	if !u2.FamilyBridge || u2.BridgeMode != "trunk" || u2.BridgeNativeVLAN != 10 {
		t.Fatalf("unexpected ge-0/0/2.0 L2 config: %+v", u2)
	}

	fIn := cfg.Firewall.FiltersBridge["l2-in"]
	if fIn == nil || len(fIn.Terms) != 2 {
		t.Fatalf("expected l2-in bridge filter with 2 terms, got %+v", fIn)
	}
	if len(fIn.Terms[0].SourceMACs) != 1 || fIn.Terms[0].SourceMACs[0] != "02:de:ad:00:00:00/24" {
		t.Fatalf("unexpected term[0] SourceMACs: %+v", fIn.Terms[0].SourceMACs)
	}
	if len(fIn.Terms[1].EtherTypes) != 1 || fIn.Terms[1].EtherTypes[0] != "arp" || len(fIn.Terms[1].VlanPCPs) != 1 || fIn.Terms[1].VlanPCPs[0] != 3 {
		t.Fatalf("unexpected term[1] matches: %+v", fIn.Terms[1])
	}
	if cfg.Firewall.FiltersBridge["l2-out"] == nil {
		t.Fatalf("expected l2-out ethernet-switching filter in FiltersBridge")
	}
}

func TestBridgeDomainsAndL2ACLStrictValidation19575(t *testing.T) {
	rejectCases := []struct {
		name string
		cmds []string
	}{
		{
			name: "L3 from in family bridge must fail closed",
			cmds: []string{
				"set firewall family bridge filter bad term t1 from source-address 10.0.0.0/24",
				"set firewall family bridge filter bad term t1 then discard",
			},
		},
		{
			name: "invalid MAC in family bridge filter",
			cmds: []string{
				"set firewall family bridge filter bad term t1 from source-mac-address not-a-mac",
				"set firewall family bridge filter bad term t1 then discard",
			},
		},
		{
			name: "invalid EtherType in family bridge filter",
			cmds: []string{
				"set firewall family bridge filter bad term t1 from ether-type bogus",
				"set firewall family bridge filter bad term t1 then discard",
			},
		},
		{
			name: "out-of-range vlan-id in family bridge filter",
			cmds: []string{
				"set firewall family bridge filter bad term t1 from vlan-id 5000",
				"set firewall family bridge filter bad term t1 then discard",
			},
		},
		{
			name: "out-of-range dot1p in family bridge filter",
			cmds: []string{
				"set firewall family bridge filter bad term t1 from dot1p 9",
				"set firewall family bridge filter bad term t1 then discard",
			},
		},
		{
			name: "unresolved bridge-domain input-filter",
			cmds: []string{
				"set bridge-domains bd1 vlan-id 100",
				"set bridge-domains bd1 input-filter does-not-exist",
			},
		},
		{
			name: "unresolved interface bridge filter",
			cmds: []string{
				"set interfaces ge-0/0/1 unit 0 family bridge interface-mode access",
				"set interfaces ge-0/0/1 unit 0 family bridge vlan-id-list 100",
				"set interfaces ge-0/0/1 unit 0 family bridge filter input missing-l2",
			},
		},
		{
			name: "multicast bvi-mac rejected",
			cmds: []string{
				"set bridge-domains bd1 vlan-id 100",
				"set bridge-domains bd1 bvi-mac 01:00:5e:00:00:01",
			},
		},
		{
			name: "zero mac-table-aging-time rejected",
			cmds: []string{
				"set bridge-domains bd1 vlan-id 100",
				"set bridge-domains bd1 bridge-options mac-table-aging-time 0",
			},
		},
		{
			name: "zero mac-table-size rejected",
			cmds: []string{
				"set bridge-domains bd1 vlan-id 100",
				"set bridge-domains bd1 bridge-options mac-table-size 0",
			},
		},
		{
			name: "static-mac with unknown member interface rejected",
			cmds: []string{
				"set bridge-domains bd1 vlan-id 100",
				"set bridge-domains bd1 bridge-options static-mac 02:aa:bb:cc:dd:01 interface ge-0/0/9.0",
			},
		},
		{
			name: "invalid interface-mode rejected",
			cmds: []string{
				"set interfaces ge-0/0/1 unit 0 family bridge interface-mode hybrid",
				"set interfaces ge-0/0/1 unit 0 family bridge vlan-id-list 100",
			},
		},
		{
			name: "access port with native-vlan-id rejected",
			cmds: []string{
				"set interfaces ge-0/0/1 unit 0 family bridge interface-mode access",
				"set interfaces ge-0/0/1 unit 0 family bridge vlan-id-list 100",
				"set interfaces ge-0/0/1 unit 0 family bridge native-vlan-id 10",
			},
		},
		{
			name: "access port with multiple VLANs rejected",
			cmds: []string{
				"set interfaces ge-0/0/1 unit 0 family bridge interface-mode access",
				"set interfaces ge-0/0/1 unit 0 family bridge vlan-id-list 100",
				"set interfaces ge-0/0/1 unit 0 family bridge vlan-id-list 200",
			},
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseSetCommands(t, tc.cmds...)
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("expected CompileConfig to reject %s, but succeeded", tc.name)
			}
		})
	}

	// #3884: same filter name in family inet and family bridge must NOT collide.
	tree := parseSetCommands(t,
		"set firewall family inet filter shared term t1 then accept",
		"set firewall family bridge filter shared term t1 then accept",
	)
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("expected inet + bridge filter with same name to coexist, got: %v", err)
	}
	if cfg.Firewall.FiltersInet["shared"] == nil || cfg.Firewall.FiltersBridge["shared"] == nil {
		t.Fatalf("expected both FiltersInet and FiltersBridge to hold 'shared'")
	}

	// Verify cloneFirewallFilter16001 deep-copies L2 match slices.
	orig := &FirewallFilter{
		Name: "l2",
		Terms: []*FirewallFilterTerm{{
			Name:         "t1",
			SourceMACs:   []string{"02:00:00:00:00:01"},
			DestMACs:     []string{"02:00:00:00:00:02"},
			EtherTypes:   []string{"arp"},
			VlanIDs:      []int{100},
			InnerVlanIDs: []int{200},
			VlanPCPs:     []int{3},
		}},
	}
	cloned := cloneFirewallFilter16001(orig)
	cloned.Terms[0].SourceMACs[0] = "mutated"
	cloned.Terms[0].VlanIDs[0] = 999
	if orig.Terms[0].SourceMACs[0] != "02:00:00:00:00:01" || orig.Terms[0].VlanIDs[0] != 100 {
		t.Fatal("cloneFirewallFilter16001 aliased L2 slice backing storage")
	}
}

func TestBridgeStaticMACMemberVlanTupleValidation19657(t *testing.T) {
	// Tagged logical unit ge-0/0/1.10 carries only VLAN 10 while ge-0/0/2.20 carries VLAN 20.
	// A static-mac naming ge-0/0/1.10 with vlan-id 20 must be rejected (#19657).
	rejectTagged := parseSetCommands(t,
		"set interfaces ge-0/0/1 vlan-tagging",
		"set interfaces ge-0/0/1 unit 10 vlan-id 10",
		"set interfaces ge-0/0/2 vlan-tagging",
		"set interfaces ge-0/0/2 unit 20 vlan-id 20",
		"set bridge-domains bd-multi vlan-id-list 10",
		"set bridge-domains bd-multi vlan-id-list 20",
		"set bridge-domains bd-multi interface ge-0/0/1.10",
		"set bridge-domains bd-multi interface ge-0/0/2.20",
		"set bridge-domains bd-multi bridge-options static-mac 02:aa:bb:cc:dd:01 interface ge-0/0/1.10",
		"set bridge-domains bd-multi bridge-options static-mac 02:aa:bb:cc:dd:01 vlan-id 20",
	)
	if _, err := CompileConfig(rejectTagged); err == nil || !strings.Contains(err.Error(), "not carried by member interface") {
		t.Fatalf("expected tagged unit ge-0/0/1.10 mismatch error, got %v", err)
	}

	// Trunk member ge-0/0/1.0 carries only VLAN 10 while ge-0/0/2.0 carries VLAN 20.
	// Static-mac naming ge-0/0/1.0 with vlan-id 20 must be rejected.
	rejectTrunk := parseSetCommands(t,
		"set interfaces ge-0/0/1 unit 0 family bridge interface-mode trunk",
		"set interfaces ge-0/0/1 unit 0 family bridge vlan-id-list 10",
		"set interfaces ge-0/0/2 unit 0 family bridge interface-mode trunk",
		"set interfaces ge-0/0/2 unit 0 family bridge vlan-id-list 20",
		"set bridge-domains bd-multi vlan-id-list 10",
		"set bridge-domains bd-multi vlan-id-list 20",
		"set bridge-domains bd-multi bridge-options static-mac 02:aa:bb:cc:dd:01 interface ge-0/0/1.0",
		"set bridge-domains bd-multi bridge-options static-mac 02:aa:bb:cc:dd:01 vlan-id 20",
	)
	if _, err := CompileConfig(rejectTrunk); err == nil || !strings.Contains(err.Error(), "not carried by member interface") {
		t.Fatalf("expected trunk member ge-0/0/1.0 mismatch error, got %v", err)
	}

	// Matching tagged tuple (ge-0/0/1.10 + vlan-id 10) and access-port domain-VLAN fallback
	// (ge-0/0/3.0 access in VLAN 10 + vlan-id 10) must both be accepted.
	acceptValid := parseSetCommands(t,
		"set interfaces ge-0/0/1 vlan-tagging",
		"set interfaces ge-0/0/1 unit 10 vlan-id 10",
		"set interfaces ge-0/0/2 vlan-tagging",
		"set interfaces ge-0/0/2 unit 20 vlan-id 20",
		"set interfaces ge-0/0/3 unit 0 family bridge interface-mode access",
		"set interfaces ge-0/0/3 unit 0 family bridge vlan-id-list 10",
		"set bridge-domains bd-multi vlan-id-list 10",
		"set bridge-domains bd-multi vlan-id-list 20",
		"set bridge-domains bd-multi interface ge-0/0/1.10",
		"set bridge-domains bd-multi interface ge-0/0/2.20",
		"set bridge-domains bd-multi bridge-options static-mac 02:aa:bb:cc:dd:01 interface ge-0/0/1.10",
		"set bridge-domains bd-multi bridge-options static-mac 02:aa:bb:cc:dd:01 vlan-id 10",
		"set bridge-domains bd-multi bridge-options static-mac 02:aa:bb:cc:dd:02 interface ge-0/0/3.0",
		"set bridge-domains bd-multi bridge-options static-mac 02:aa:bb:cc:dd:02 vlan-id 10",
	)
	cfg, err := CompileConfig(acceptValid)
	if err != nil {
		t.Fatalf("expected valid tagged and access static-mac tuples to pass, got: %v", err)
	}
	if len(cfg.BridgeDomains) != 1 || len(cfg.BridgeDomains[0].StaticMACs) != 2 {
		t.Fatalf("unexpected compiled static MACs: %+v", cfg.BridgeDomains)
	}
}
