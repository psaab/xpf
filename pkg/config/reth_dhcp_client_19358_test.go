package config

import (
	"strings"
	"testing"
)

func clusterRethBase19358() []string {
	return []string{
		"set chassis cluster reth-count 2",
		"set chassis cluster authentication-key test-cluster-psk-19358",
		"set chassis cluster control-interface em0",
		"set chassis cluster peer-address 10.99.0.2",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/0 gigether-options redundant-parent reth0",
		"set interfaces ge-7/0/0 gigether-options redundant-parent reth0",
		"set interfaces reth0 redundant-ether-options redundancy-group 1",
	}
}

func TestLenientCompileOptsRegistersRethDHCPClient19358(t *testing.T) {
	if !lenientCompileOpts().lenientRethDHCPClient {
		t.Fatal("lenientRethDHCPClient must be true in lenientCompileOpts() (#1960/#16166)")
	}
}

func TestRethDHCPClientStrictRejectedAndLenientWarned19358(t *testing.T) {
	cases := []struct {
		name    string
		lines   []string
		wantSub []string
	}{
		{
			name: "reth0 unit 0 family inet dhcp",
			lines: append(clusterRethBase19358(),
				"set interfaces reth0 unit 0 family inet dhcp",
			),
			wantSub: []string{`"reth0"`, "unit 0", "`family inet dhcp`", "bondless RETH"},
		},
		{
			name: "reth0 unit 0 family inet dhcp with options",
			lines: append(clusterRethBase19358(),
				"set interfaces reth0 unit 0 family inet dhcp lease-time 3600",
			),
			wantSub: []string{`"reth0"`, "unit 0", "`family inet dhcp`"},
		},
		{
			name: "reth0 unit 0 family inet6 dhcpv6",
			lines: append(clusterRethBase19358(),
				"set interfaces reth0 unit 0 family inet6 dhcpv6",
			),
			wantSub: []string{`"reth0"`, "unit 0", "`family inet6 dhcpv6`"},
		},
		{
			name: "reth0 unit 0 family inet6 dhcpv6-client",
			lines: append(clusterRethBase19358(),
				"set interfaces reth0 unit 0 family inet6 dhcpv6-client client-type stateful",
			),
			wantSub: []string{`"reth0"`, "unit 0", "`family inet6 dhcpv6-client`"},
		},
		{
			name: "reth0 unit 0 both dhcp and dhcpv6",
			lines: append(clusterRethBase19358(),
				"set interfaces reth0 unit 0 family inet dhcp",
				"set interfaces reth0 unit 0 family inet6 dhcpv6",
			),
			wantSub: []string{`"reth0"`, "unit 0", "`family inet dhcp`", "`family inet6 dhcpv6`"},
		},
		{
			name: "reth0 tagged unit 50 family inet dhcp",
			lines: append(clusterRethBase19358(),
				"set interfaces reth0 vlan-tagging",
				"set interfaces reth0 unit 50 vlan-id 50",
				"set interfaces reth0 unit 50 family inet dhcp",
			),
			wantSub: []string{`"reth0"`, "unit 50", "`family inet dhcp`"},
		},
		{
			name: "reth0 tagged unit 50 family inet6 dhcpv6-client",
			lines: append(clusterRethBase19358(),
				"set interfaces reth0 vlan-tagging",
				"set interfaces reth0 unit 50 vlan-id 50",
				"set interfaces reth0 unit 50 family inet6 dhcpv6-client client-type stateless",
			),
			wantSub: []string{`"reth0"`, "unit 50", "`family inet6 dhcpv6-client`"},
		},
		{
			name: "nominal reth without cluster or members",
			lines: []string{
				"set interfaces reth1 unit 0 family inet dhcp",
			},
			wantSub: []string{`"reth1"`, "unit 0", "`family inet dhcp`"},
		},
		{
			name: "structural non-reth owner with local member",
			lines: append(clusterRethBase19358(),
				"set interfaces ge-0/0/1 gigether-options redundant-parent bond0",
				"set interfaces ge-7/0/1 gigether-options redundant-parent bond0",
				"set interfaces bond0 redundant-ether-options redundancy-group 1",
				"set interfaces bond0 unit 0 family inet dhcp",
			),
			wantSub: []string{`"bond0"`, "unit 0", "`family inet dhcp`"},
		},
		{
			name: "structural non-reth owner with peer-only member (locality-independent)",
			lines: append(clusterRethBase19358(),
				"set interfaces ge-7/0/1 gigether-options redundant-parent bond0",
				"set interfaces bond0 unit 0 family inet6 dhcpv6",
			),
			wantSub: []string{`"bond0"`, "unit 0", "`family inet6 dhcpv6`"},
		},
		{
			name: "disabled reth unit family inet dhcp still rejected",
			lines: append(clusterRethBase19358(),
				"set interfaces reth0 unit 0 disable",
				"set interfaces reth0 unit 0 family inet dhcp",
			),
			wantSub: []string{`"reth0"`, "unit 0", "`family inet dhcp`"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := buildTree(t, tc.lines)

			// Strict CompileConfig must reject.
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig unexpectedly accepted %s", tc.name)
			} else {
				for _, sub := range tc.wantSub {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("CompileConfig error missing %q: %v", sub, err)
					}
				}
			}

			// Strict CompileConfigForNode must reject on both node 0 and node 1.
			for _, nodeID := range []int{0, 1} {
				if _, err := CompileConfigForNode(tree, nodeID); err == nil {
					t.Fatalf("CompileConfigForNode(node=%d) unexpectedly accepted %s", nodeID, tc.name)
				} else {
					for _, sub := range tc.wantSub {
						if !strings.Contains(err.Error(), sub) {
							t.Errorf("CompileConfigForNode(node=%d) error missing %q: %v", nodeID, sub, err)
						}
					}
				}
			}

			// Lenient CompileConfigLenient and CompileConfigForNodeLenient must
			// downgrade to a warning so persisted configs still boot (#1960).
			assertLenientWarned := func(label string, cfg *Config, err error) {
				t.Helper()
				if err != nil {
					t.Fatalf("%s must downgrade to warning (#1960), got error: %v", label, err)
				}
				found := false
				for _, w := range cfg.Warnings {
					if strings.Contains(w, "reth DHCP client (downgraded to warning on tolerant path)") {
						found = true
						for _, sub := range tc.wantSub {
							if !strings.Contains(w, sub) {
								t.Errorf("%s warning missing %q: %s", label, sub, w)
							}
						}
					}
				}
				if !found {
					t.Errorf("%s missing reth DHCP client downgrade warning; got warnings=%v", label, cfg.Warnings)
				}
			}

			lcfg, lerr := CompileConfigLenient(tree)
			assertLenientWarned("CompileConfigLenient", lcfg, lerr)

			for _, nodeID := range []int{0, 1} {
				ncfg, nerr := CompileConfigForNodeLenient(tree, nodeID)
				assertLenientWarned("CompileConfigForNodeLenient", ncfg, nerr)
			}
		})
	}
}

func TestRethDHCPClientHierarchicalFormRejected19358(t *testing.T) {
	src := `
interfaces {
    reth0 {
        vlan-tagging;
        unit 50 {
            vlan-id 50;
            family inet { dhcp; }
            family inet6 { dhcpv6-client { client-type stateful; } }
        }
    }
}
`
	tree, perrs := NewParser(src).Parse()
	if len(perrs) > 0 {
		t.Fatalf("Parse: %v", perrs)
	}
	if _, err := CompileConfig(tree); err == nil {
		t.Fatal("CompileConfig accepted hierarchical reth0 unit 50 dhcp/dhcpv6-client")
	} else if !strings.Contains(err.Error(), "`family inet dhcp`") || !strings.Contains(err.Error(), "`family inet6 dhcpv6-client`") {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg, err := CompileConfigLenient(tree); err != nil {
		t.Fatalf("CompileConfigLenient failed: %v", err)
	} else if len(cfg.Warnings) == 0 {
		t.Fatal("CompileConfigLenient produced no warnings")
	}
}

func TestNonRethDHCPClientAndStaticRethStillCommit19358(t *testing.T) {
	lines := append(clusterRethBase19358(),
		"set interfaces reth0 unit 0 family inet address 192.0.2.1/24",
		"set interfaces reth0 unit 0 family inet6 address 2001:db8::1/64",
		"set interfaces fxp0 unit 0 family inet dhcp",
		"set interfaces ge-0/0/2 unit 0 family inet dhcp",
		"set interfaces ge-0/0/2 unit 0 family inet6 dhcpv6",
		"set interfaces ge-0/0/3 vlan-tagging",
		"set interfaces ge-0/0/3 unit 50 vlan-id 50",
		"set interfaces ge-0/0/3 unit 50 family inet dhcp",
		"set interfaces ge-0/0/3 unit 50 family inet6 dhcpv6-client client-type stateful",
		"set interfaces bondPlain unit 0 family inet dhcp",
	)
	tree := buildTree(t, lines)
	for _, nodeID := range []int{0, 1} {
		cfg, err := CompileConfigForNode(tree, nodeID)
		if err != nil {
			t.Fatalf("CompileConfigForNode(node=%d) rejected valid non-RETH DHCP + static RETH: %v", nodeID, err)
		}
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "reth DHCP client") {
				t.Errorf("unexpected reth DHCP client warning on valid config: %s", w)
			}
		}
	}
}

func TestRethMemberPortDHCPStillRejected19358(t *testing.T) {
	lines := append(clusterRethBase19358(),
		"set interfaces ge-0/0/0 unit 0 family inet dhcp",
	)
	tree := buildTree(t, lines)
	if _, err := CompileConfig(tree); err == nil {
		t.Fatal("CompileConfig accepted DHCP unit on RETH member port ge-0/0/0")
	}
}

func TestIsRethDHCPClientInterfaceAndDHCPOptionsOnly19358(t *testing.T) {
	// (a) Non-reth* interface with RedundancyGroup > 0 and no redundant members
	// must be classified as RETH by IsRethDHCPClientInterface and rejected by
	// validateRethDHCPClientStrict even when DHCP=false and only DHCPOptions is set.
	ifcRG := &InterfaceConfig{
		Name:            "bondrg",
		RedundancyGroup: 1,
		Units: map[int]*InterfaceUnit{
			0: {
				Number:      0,
				DHCP:        false,
				DHCPOptions: &DHCPInetOptions{LeaseTime: 3600},
			},
		},
	}
	cfgRG := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"bondrg": ifcRG,
			},
		},
	}
	if !IsRethDHCPClientInterface(cfgRG, "bondrg", ifcRG) {
		t.Fatal("IsRethDHCPClientInterface(bondrg with RedundancyGroup=1, no members) = false, want true")
	}
	if err := validateRethDHCPClientStrict(cfgRG); err == nil {
		t.Fatal("validateRethDHCPClientStrict accepted non-reth interface with RedundancyGroup > 0 and DHCPOptions != nil")
	} else if !strings.Contains(err.Error(), `"bondrg"`) || !strings.Contains(err.Error(), "`family inet dhcp`") {
		t.Fatalf("unexpected error for bondrg DHCPOptions-only: %v", err)
	}

	// (b) Nominal reth* with DHCP: false and DHCPOptions != nil must also be rejected.
	cfgOptsOnly := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"reth2": {
					Name: "reth2",
					Units: map[int]*InterfaceUnit{
						10: {
							Number:      10,
							VlanID:      10,
							DHCP:        false,
							DHCPOptions: &DHCPInetOptions{ForceDiscover: true},
						},
					},
				},
			},
		},
	}
	if err := validateRethDHCPClientStrict(cfgOptsOnly); err == nil {
		t.Fatal("validateRethDHCPClientStrict accepted reth2 unit with DHCP=false and DHCPOptions != nil")
	} else if !strings.Contains(err.Error(), `"reth2"`) || !strings.Contains(err.Error(), "unit 10") || !strings.Contains(err.Error(), "`family inet dhcp`") {
		t.Fatalf("unexpected error for reth2 DHCPOptions-only: %v", err)
	}

	// Sanity: plain non-reth interface without RedundancyGroup or members is not RETH.
	ifcPlain := &InterfaceConfig{
		Name: "bondplain",
		Units: map[int]*InterfaceUnit{
			0: {Number: 0, DHCP: false, DHCPOptions: &DHCPInetOptions{LeaseTime: 600}},
		},
	}
	cfgPlain := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{"bondplain": ifcPlain},
		},
	}
	if IsRethDHCPClientInterface(cfgPlain, "bondplain", ifcPlain) {
		t.Fatal("IsRethDHCPClientInterface(plain non-reth) = true, want false")
	}
	if err := validateRethDHCPClientStrict(cfgPlain); err != nil {
		t.Fatalf("validateRethDHCPClientStrict rejected plain non-reth: %v", err)
	}
}
