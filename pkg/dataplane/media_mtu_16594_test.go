package dataplane

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #16594 acceptance at the actuator: a compiled config with authored
// `mtu 1514` (already translated to L3 1500 by pkg/config) plans
// netdev 1500 in planPhysDesired — the value LinkSetMTU writes — and
// the networkd model carries 1500 (MTUBytes=1500). Tagged: 1496.
// These cells build the config through the real compiler so a revert
// of the compile-time translation reddens them end to end.

func compile16594(t *testing.T, sets ...string) *config.Config {
	t.Helper()
	// Reuse pkg/config's exported strict compile via a tiny tree built
	// from hierarchical text is not available here; construct through
	// config's parser the same way production does.
	tree, errs := config.NewParser(joinSets16594(sets)).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return cfg
}

func joinSets16594(sets []string) string {
	out := ""
	for _, s := range sets {
		out += s + "\n"
	}
	return out
}

func TestPlanPhysDesiredMediaMTU1514Yields1500_16594(t *testing.T) {
	cfg := compile16594(t,
		"interfaces { ge-0/0/1 { mtu 1514; unit 0 { family inet { address 10.0.1.1/24; } } } }",
		"security { zones { security-zone trust { interfaces { ge-0/0/1.0; } } } }",
	)
	if got := cfg.Interfaces.Interfaces["ge-0/0/1"].MTU; got != 1500 {
		t.Fatalf("compiled MTU = %d, want 1500", got)
	}
	pd := planPhysDesired(cfg)["ge-0-0-1"]
	if pd == nil || pd.mtu != 1500 || !pd.mtuExplicit {
		t.Fatalf("plan = %+v, want mtu 1500 explicit", pd)
	}
}

func TestPlanPhysDesiredMediaMTUTaggedYields1496_16594(t *testing.T) {
	cfg := compile16594(t,
		"interfaces { ge-0/0/1 { vlan-tagging; mtu 1514; unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } } } }",
		"security { zones { security-zone trust { interfaces { ge-0/0/1.50; } } } }",
	)
	pd := planPhysDesired(cfg)["ge-0-0-1"]
	if pd == nil || pd.mtu != 1496 {
		t.Fatalf("tagged plan = %+v, want parent mtu 1496 (1514-18)", pd)
	}
	// The VLAN child's own MTU still belongs to the child; a family
	// mtu 1500 on the child does not raise the parent.
	cfg2 := compile16594(t,
		"interfaces { ge-0/0/1 { vlan-tagging; mtu 1514; unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; mtu 1400; } } } }",
		"security { zones { security-zone trust { interfaces { ge-0/0/1.50; } } } }",
	)
	if pd := planPhysDesired(cfg2)["ge-0-0-1"]; pd == nil || pd.mtu != 1496 {
		t.Fatalf("tagged plan with child family mtu = %+v, want 1496", pd)
	}
}

func TestNetworkdModelMediaMTU1514Yields1500_16594(t *testing.T) {
	cfg := compile16594(t,
		"interfaces { ge-0/0/1 { mtu 1514; unit 0 { family inet { address 10.0.1.1/24; } } } }",
		"security { zones { security-zone trust { interfaces { ge-0/0/1.0; } } } }",
	)
	result := &CompileResult{ifCache: map[string]*net.Interface{
		"ge-0-0-1": {Index: 7, Name: "ge-0-0-1", HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, 7}},
	}}
	buildInterfaceNetworkdModels(cfg, result, map[string]bool{})
	found := false
	for _, m := range result.ManagedInterfaces {
		if m.Name == "ge-0-0-1" {
			found = true
			if m.MTU != 1500 {
				t.Fatalf("networkd model MTU = %d, want 1500 (MTUBytes=1500)", m.MTU)
			}
		}
		if m.MTU == 1514 {
			t.Fatalf("model %s carries untranslated 1514", m.Name)
		}
	}
	if !found {
		t.Fatalf("no networkd model for ge-0-0-1: %+v", result.ManagedInterfaces)
	}
}

func TestNetworkdModelTaggedParentAndChild_16594(t *testing.T) {
	cfg := compile16594(t,
		"interfaces { ge-0/0/1 { vlan-tagging; mtu 1518; unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; mtu 1400; } } } }",
		"security { zones { security-zone trust { interfaces { ge-0/0/1.50; } } } }",
	)
	result := &CompileResult{ifCache: map[string]*net.Interface{
		"ge-0-0-1": {Index: 7, Name: "ge-0-0-1", HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, 7}},
	}}
	buildInterfaceNetworkdModels(cfg, result, map[string]bool{})
	byName := map[string]int{}
	for _, m := range result.ManagedInterfaces {
		byName[m.Name] = m.MTU
	}
	if got := byName["ge-0-0-1"]; got != 1500 {
		t.Fatalf("tagged parent model MTU = %d, want 1500 (1518-18)", got)
	}
	if got := byName["ge-0-0-1.50"]; got != 1400 {
		t.Fatalf("VLAN child model MTU = %d, want family 1400 untranslated", got)
	}
}

// Direct-construction control: the dataplane trusts the compiled L3
// value verbatim (no second translation at the actuator). A hand-built
// MTU 1500 plans 1500 — pinning that translation happens once, at
// compile, not per writer.
func TestPlanPhysDesiredDoesNotRetranslate_16594(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{Zones: map[string]*config.ZoneConfig{
			"trust": {Name: "trust", Interfaces: []string{"ge-0/0/1.0"}},
		}},
		Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
			"ge-0/0/1": {
				Name: "ge-0/0/1", MTU: 1500,
				Units: map[int]*config.InterfaceUnit{
					0: {Number: 0, Addresses: []string{"10.0.1.1/24"}},
				},
			},
		}},
	}
	if pd := planPhysDesired(cfg)["ge-0-0-1"]; pd == nil || pd.mtu != 1500 {
		t.Fatalf("plan = %+v, want 1500 (no actuator retranslation)", pd)
	}
}

func compileForNode19477(t *testing.T, nodeID int, stanzas ...string) *config.Config {
	t.Helper()
	tree, errs := config.NewParser(joinSets16594(stanzas)).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	cfg, err := config.CompileConfigForNode(tree, nodeID)
	if err != nil {
		t.Fatalf("compile node %d: %v", nodeID, err)
	}
	return cfg
}

func requireNetworkdMTU(t *testing.T, result *CompileResult, name string, want int) {
	t.Helper()
	for _, m := range result.ManagedInterfaces {
		if m.Name == name {
			if m.MTU != want {
				t.Fatalf("networkd[%s].MTU = %d, want %d", name, m.MTU, want)
			}
			return
		}
	}
	t.Fatalf("no networkd model emitted for %s: %+v", name, result.ManagedInterfaces)
}

// #19477 acceptance end-to-end: compiling `reth0 mtu 1514` (untagged)
// and `reth0 vlan-tagging; mtu 1518` (tagged) with member `ge-0/0/2`
// (and node 1 member `ge-7/0/2`) must make compiled reth0.MTU,
// planPhysDesired[member].mtu, and networkd InterfaceConfig.MTU all
// agree on 1500 — and untagged unit-MTU overrides (both untagged and
// mixed tagged+untagged parents) as well as stale member-stanza MTUs
// must never split networkd from planPhysDesired.
//
// FAIL-ON-REVERT:
//   - restore `reth` in isMediaMTUExempt16594 -> planPhysDesired plans
//     1514 / 1518 instead of 1500.
//   - restore `ifCfg.MTU` / min-clamp in buildInterfaceNetworkdModels ->
//     networkd emits 0, stale member 1400, or clamped 1400 instead of 1500.
//   - bypass vlanParentMTU -> mixed tagged+untagged parent emits 1400
//     instead of unit 0's 1500.
func TestRethMediaMTUPlanAndNetworkdAgree_19477(t *testing.T) {
	clusterHeader := `
chassis {
    cluster {
        cluster-id 1;
        authentication-key "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        no-private-rg-election;
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}`
	t.Run("untagged reth0 mtu 1514 agrees on 1500 across node 0 and node 1", func(t *testing.T) {
		stanzas := []string{
			clusterHeader,
			`interfaces {
    ge-0/0/2 { gigether-options { redundant-parent reth0; } }
    ge-7/0/2 { gigether-options { redundant-parent reth0; } }
    reth0 {
        redundant-ether-options { redundancy-group 1; }
        mtu 1514;
        unit 0 { family inet { address 10.0.1.1/24; } }
    }
}`,
			`security { zones { security-zone trust { interfaces { reth0.0; } } } }`,
		}
		for nodeID, member := range map[int]string{0: "ge-0-0-2", 1: "ge-7-0-2"} {
			cfg := compileForNode19477(t, nodeID, stanzas...)
			if got := cfg.Interfaces.Interfaces["reth0"].MTU; got != 1500 {
				t.Fatalf("node %d compiled reth0.MTU = %d, want 1500", nodeID, got)
			}
			pd := planPhysDesired(cfg)[member]
			if pd == nil || pd.mtu != 1500 || !pd.mtuExplicit {
				t.Fatalf("node %d planPhysDesired[%s] = %+v, want mtu 1500 explicit", nodeID, member, pd)
			}
			result := &CompileResult{ifCache: map[string]*net.Interface{
				member: {Index: 7, Name: member, HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, byte(nodeID + 7)}},
			}}
			buildInterfaceNetworkdModels(cfg, result, map[string]bool{})
			requireNetworkdMTU(t, result, member, 1500)
			for _, m := range result.ManagedInterfaces {
				if m.MTU == 1514 {
					t.Fatalf("node %d networkd[%s] carries untranslated 1514", nodeID, m.Name)
				}
			}
		}
	})

	t.Run("untagged unit family mtu above interface mtu overrides both plan and networkd", func(t *testing.T) {
		cfg := compileForNode19477(t, 0,
			clusterHeader,
			`interfaces {
    ge-0/0/2 { gigether-options { redundant-parent reth0; } }
    ge-7/0/2 { gigether-options { redundant-parent reth0; } }
    reth0 {
        redundant-ether-options { redundancy-group 1; }
        mtu 1414;
        unit 0 { family inet { address 10.0.1.1/24; mtu 1500; } }
    }
}`,
			`security { zones { security-zone trust { interfaces { reth0.0; } } } }`,
		)
		if got := cfg.Interfaces.Interfaces["reth0"].MTU; got != 1400 {
			t.Fatalf("compiled reth0.MTU = %d, want 1400 (1414-14)", got)
		}
		pd := planPhysDesired(cfg)["ge-0-0-2"]
		if pd == nil || pd.mtu != 1500 || !pd.mtuExplicit {
			t.Fatalf("planPhysDesired[ge-0-0-2] = %+v, want unit override 1500", pd)
		}
		result := &CompileResult{ifCache: map[string]*net.Interface{
			"ge-0-0-2": {Index: 7, Name: "ge-0-0-2", HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, 7}},
		}}
		buildInterfaceNetworkdModels(cfg, result, map[string]bool{})
		requireNetworkdMTU(t, result, "ge-0-0-2", 1500)
	})

	t.Run("tagged reth0 mtu 1518 agrees on 1500 across node 0 and node 1", func(t *testing.T) {
		stanzas := []string{
			clusterHeader,
			`interfaces {
    ge-0/0/2 { gigether-options { redundant-parent reth0; } }
    ge-7/0/2 { gigether-options { redundant-parent reth0; } }
    reth0 {
        redundant-ether-options { redundancy-group 1; }
        vlan-tagging;
        mtu 1518;
        unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } }
        unit 80 { vlan-id 80; family inet { address 10.0.80.1/24; mtu 1400; } }
    }
}`,
			`security { zones { security-zone trust { interfaces { reth0.50; reth0.80; } } } }`,
		}
		for nodeID, member := range map[int]string{0: "ge-0-0-2", 1: "ge-7-0-2"} {
			cfg := compileForNode19477(t, nodeID, stanzas...)
			if got := cfg.Interfaces.Interfaces["reth0"].MTU; got != 1500 {
				t.Fatalf("node %d compiled tagged reth0.MTU = %d, want 1500 (1518-18)", nodeID, got)
			}
			pd := planPhysDesired(cfg)[member]
			if pd == nil || pd.mtu != 1500 || !pd.mtuExplicit {
				t.Fatalf("node %d tagged planPhysDesired[%s] = %+v, want mtu 1500 explicit", nodeID, member, pd)
			}
			result := &CompileResult{ifCache: map[string]*net.Interface{
				member: {Index: 7, Name: member, HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, byte(nodeID + 7)}},
			}}
			buildInterfaceNetworkdModels(cfg, result, map[string]bool{})
			requireNetworkdMTU(t, result, member, 1500)
			requireNetworkdMTU(t, result, member+".50", 0)
			requireNetworkdMTU(t, result, member+".80", 1400)
		}
	})

	t.Run("mixed tagged and untagged reth0 parent follows zoned untagged unit mtu", func(t *testing.T) {
		cfgBoth := compileForNode19477(t, 0,
			clusterHeader,
			`interfaces {
    ge-0/0/2 { gigether-options { redundant-parent reth0; } }
    ge-7/0/2 { gigether-options { redundant-parent reth0; } }
    reth0 {
        redundant-ether-options { redundancy-group 1; }
        vlan-tagging;
        mtu 1418;
        unit 0 { family inet { address 10.0.1.1/24; mtu 1500; } }
        unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } }
    }
}`,
			`security { zones { security-zone trust { interfaces { reth0.0; reth0.50; } } } }`,
		)
		if pd := planPhysDesired(cfgBoth)["ge-0-0-2"]; pd == nil || pd.mtu != 1500 || !pd.mtuExplicit {
			t.Fatalf("mixed zoned planPhysDesired[ge-0-0-2] = %+v, want 1500 from unit 0", pd)
		}
		resBoth := &CompileResult{ifCache: map[string]*net.Interface{
			"ge-0-0-2": {Index: 7, Name: "ge-0-0-2", HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, 7}},
		}}
		buildInterfaceNetworkdModels(cfgBoth, resBoth, map[string]bool{})
		requireNetworkdMTU(t, resBoth, "ge-0-0-2", 1500)
		requireNetworkdMTU(t, resBoth, "ge-0-0-2.50", 0)

		// When only the tagged unit is zoned, planPhysDesired ignores unzoned
		// unit 0 and keeps reth0's translated 1400; networkd must match 1400.
		cfgTaggedOnly := compileForNode19477(t, 0,
			clusterHeader,
			`interfaces {
    ge-0/0/2 { gigether-options { redundant-parent reth0; } }
    ge-7/0/2 { gigether-options { redundant-parent reth0; } }
    reth0 {
        redundant-ether-options { redundancy-group 1; }
        vlan-tagging;
        mtu 1418;
        unit 0 { family inet { address 10.0.1.1/24; mtu 1500; } }
        unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } }
    }
}`,
			`security { zones { security-zone trust { interfaces { reth0.50; } } } }`,
		)
		if pd := planPhysDesired(cfgTaggedOnly)["ge-0-0-2"]; pd == nil || pd.mtu != 1400 || !pd.mtuExplicit {
			t.Fatalf("tagged-only planPhysDesired[ge-0-0-2] = %+v, want 1400", pd)
		}
		resTaggedOnly := &CompileResult{ifCache: map[string]*net.Interface{
			"ge-0-0-2": {Index: 7, Name: "ge-0-0-2", HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, 7}},
		}}
		buildInterfaceNetworkdModels(cfgTaggedOnly, resTaggedOnly, map[string]bool{})
		requireNetworkdMTU(t, resTaggedOnly, "ge-0-0-2", 1400)
	})

	t.Run("tagged reth0 mtu 1514 agrees on 1496", func(t *testing.T) {
		cfg := compileForNode19477(t, 0,
			clusterHeader,
			`interfaces {
    ge-0/0/2 { gigether-options { redundant-parent reth0; } }
    ge-7/0/2 { gigether-options { redundant-parent reth0; } }
    reth0 {
        redundant-ether-options { redundancy-group 1; }
        vlan-tagging;
        mtu 1514;
        unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } }
    }
}`,
			`security { zones { security-zone trust { interfaces { reth0.50; } } } }`,
		)
		pd := planPhysDesired(cfg)["ge-0-0-2"]
		if pd == nil || pd.mtu != 1496 {
			t.Fatalf("tagged 1514 planPhysDesired[ge-0-0-2] = %+v, want 1496", pd)
		}
		result := &CompileResult{ifCache: map[string]*net.Interface{
			"ge-0-0-2": {Index: 7, Name: "ge-0-0-2", HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, 7}},
		}}
		buildInterfaceNetworkdModels(cfg, result, map[string]bool{})
		requireNetworkdMTU(t, result, "ge-0-0-2", 1496)
	})

	t.Run("member-stanza mtu cannot split networkd from planPhysDesired", func(t *testing.T) {
		// Authoring an MTU on the physical member while reth0 carries 1518
		// (or nothing): reth0 is the sole owner of the member netdev MTU.
		cfg := compileForNode19477(t, 0,
			clusterHeader,
			`interfaces {
    ge-0/0/2 {
        mtu 1414;
        gigether-options { redundant-parent reth0; }
    }
    ge-7/0/2 { gigether-options { redundant-parent reth0; } }
    reth0 {
        redundant-ether-options { redundancy-group 1; }
        vlan-tagging;
        mtu 1518;
        unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } }
    }
}`,
			`security { zones { security-zone trust { interfaces { reth0.50; } } } }`,
		)
		pd := planPhysDesired(cfg)["ge-0-0-2"]
		if pd == nil || pd.mtu != 1500 {
			t.Fatalf("planPhysDesired[ge-0-0-2] = %+v, want 1500 from reth0", pd)
		}
		result := &CompileResult{ifCache: map[string]*net.Interface{
			"ge-0-0-2": {Index: 7, Name: "ge-0-0-2", HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, 7}},
		}}
		buildInterfaceNetworkdModels(cfg, result, map[string]bool{})
		requireNetworkdMTU(t, result, "ge-0-0-2", 1500)

		// When reth0 omits mtu, networkd must not emit the member's stale MTU
		// either (planPhysDesired materializes the 1500 Linux default).
		cfgUnset := compileForNode19477(t, 0,
			clusterHeader,
			`interfaces {
    ge-0/0/2 {
        mtu 1414;
        gigether-options { redundant-parent reth0; }
    }
    ge-7/0/2 { gigether-options { redundant-parent reth0; } }
    reth0 {
        redundant-ether-options { redundancy-group 1; }
        unit 0 { family inet { address 10.0.1.1/24; } }
    }
}`,
			`security { zones { security-zone trust { interfaces { reth0.0; } } } }`,
		)
		pdUnset := planPhysDesired(cfgUnset)["ge-0-0-2"]
		if pdUnset == nil || pdUnset.mtu != 1500 || pdUnset.mtuExplicit {
			t.Fatalf("unset reth0 planPhysDesired[ge-0-0-2] = %+v, want default 1500 non-explicit", pdUnset)
		}
		resultUnset := &CompileResult{ifCache: map[string]*net.Interface{
			"ge-0-0-2": {Index: 7, Name: "ge-0-0-2", HardwareAddr: net.HardwareAddr{0x52, 0x54, 0, 0, 0, 7}},
		}}
		buildInterfaceNetworkdModels(cfgUnset, resultUnset, map[string]bool{})
		requireNetworkdMTU(t, resultUnset, "ge-0-0-2", 0)
	})
}

// #19477: canonical bare `irb` passes through untranslated into both
// planPhysDesired and buildBridgeDomainModels (`br-<bd>`), and an
// explicit `family inet mtu` on the IRB unit overrides `irb.MTU`
// without translation.
//
// FAIL-ON-REVERT: restore `ifNameNumericSuffix(base, "irb")` in
// isMediaMTUExempt16594 and `interfaces irb mtu 1500` shrinks to 1486
// on both `planPhysDesired["br-bd0"]` and networkd `br-bd0`.
func TestIRBMediaMTUPassThroughBridgeAndPlan_19477(t *testing.T) {
	t.Run("interface-level irb mtu passes through to bridge and plan", func(t *testing.T) {
		cfg := compile16594(t,
			`interfaces { irb { mtu 1500; unit 10 { family inet { address 10.10.0.1/24; } } } }`,
			`bridge-domains { bd0 { routing-interface irb.10; } }`,
			`security { zones { security-zone trust { interfaces { irb.10; } } } }`,
		)
		if got := cfg.Interfaces.Interfaces["irb"].MTU; got != 1500 {
			t.Fatalf("compiled irb.MTU = %d, want 1500 untranslated", got)
		}
		if pd := planPhysDesired(cfg)["br-bd0"]; pd == nil || pd.mtu != 1500 || !pd.mtuExplicit {
			t.Fatalf("planPhysDesired[br-bd0] = %+v, want mtu 1500 explicit", pd)
		}
		result := &CompileResult{}
		buildBridgeDomainModels(cfg, result, map[string]bool{})
		requireNetworkdMTU(t, result, "br-bd0", 1500)
	})

	t.Run("irb unit family mtu overrides irb mtu without translation", func(t *testing.T) {
		cfg := compile16594(t,
			`interfaces { irb { mtu 1500; unit 10 { family inet { address 10.10.0.1/24; mtu 1400; } } } }`,
			`bridge-domains { bd0 { routing-interface irb.10; } }`,
			`security { zones { security-zone trust { interfaces { irb.10; } } } }`,
		)
		if got := cfg.Interfaces.Interfaces["irb"].MTU; got != 1500 {
			t.Fatalf("compiled irb.MTU = %d, want 1500 untranslated", got)
		}
		if pd := planPhysDesired(cfg)["br-bd0"]; pd == nil || pd.mtu != 1400 || !pd.mtuExplicit {
			t.Fatalf("planPhysDesired[br-bd0] = %+v, want unit override 1400", pd)
		}
		result := &CompileResult{}
		buildBridgeDomainModels(cfg, result, map[string]bool{})
		requireNetworkdMTU(t, result, "br-bd0", 1400)
	})
}
