package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestAEBondSpecsAndLACPOptions_20932(t *testing.T) {
	cfg, err := CompileConfig(buildTree(t, []string{
		"set interfaces ae0 description uplink-lag",
		"set interfaces ae0 mtu 9000",
		"set interfaces ae0 aggregated-ether-options lacp active",
		"set interfaces ae0 aggregated-ether-options lacp periodic slow",
		"set interfaces ae0 aggregated-ether-options lacp system-priority 4096",
		"set interfaces ae0 aggregated-ether-options minimum-links 2",
		"set interfaces ae0 unit 0 family inet address 10.10.0.1/24",
		"set interfaces ge-0/0/2 gigether-options 802.3ad ae0",
		"set interfaces ge-0/0/1 gigether-options 802.3ad ae0",
		"set interfaces ae1 aggregated-ether-options lacp passive",
		"set interfaces ge-0/0/3 gigether-options 802.3ad ae1",
	}))
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	specs := cfg.AEBondSpecs()
	if len(specs) != 2 {
		t.Fatalf("len(AEBondSpecs) = %d, want 2: %+v", len(specs), specs)
	}

	ae0 := specs[0]
	if ae0.Name != "ae0" || ae0.LinuxName != "ae0" {
		t.Fatalf("ae0 name/linux = %q/%q", ae0.Name, ae0.LinuxName)
	}
	if ae0.BondMode != "802.3ad" || ae0.LACPMode != LACPModeActive || ae0.LACPRate != LACPRateSlow {
		t.Fatalf("ae0 mode/lacp/rate = %q/%q/%q", ae0.BondMode, ae0.LACPMode, ae0.LACPRate)
	}
	if ae0.LACPSystemPriority != 4096 {
		t.Fatalf("ae0 LACPSystemPriority = %d, want 4096", ae0.LACPSystemPriority)
	}
	if ae0.MinimumLinks != 2 {
		t.Fatalf("ae0 MinimumLinks = %d, want 2", ae0.MinimumLinks)
	}
	if ae0.MTU != 8986 { // Junos media MTU 9000 -> L3 MTU 8986 (#16594)
		t.Fatalf("ae0 MTU = %d, want 8986", ae0.MTU)
	}
	wantMembers := []string{"ge-0/0/1", "ge-0/0/2"}
	if !reflect.DeepEqual(ae0.Members, wantMembers) {
		t.Fatalf("ae0 Members = %v, want %v", ae0.Members, wantMembers)
	}
	wantLinux := []string{"ge-0-0-1", "ge-0-0-2"}
	if !reflect.DeepEqual(ae0.LinuxMembers, wantLinux) {
		t.Fatalf("ae0 LinuxMembers = %v, want %v", ae0.LinuxMembers, wantLinux)
	}
	if !reflect.DeepEqual(ae0.Addresses, []string{"10.10.0.1/24"}) {
		t.Fatalf("ae0 Addresses = %v", ae0.Addresses)
	}

	ae1 := specs[1]
	if ae1.Name != "ae1" || ae1.LACPMode != LACPModePassive || ae1.LACPRate != LACPRateFast {
		t.Fatalf("ae1 = %+v", ae1)
	}
	if ae1.LACPSystemPriority != DefaultLACPSystemPriority {
		t.Fatalf("ae1 default priority = %d, want %d", ae1.LACPSystemPriority, DefaultLACPSystemPriority)
	}
	if !reflect.DeepEqual(cfg.LAGMembersOf("ae1"), []string{"ge-0/0/3"}) {
		t.Fatalf("LAGMembersOf(ae1) = %v", cfg.LAGMembersOf("ae1"))
	}
}

func TestLACPPeriodicAndSystemPrioritySchemaValidation_20932(t *testing.T) {
	if err := SchemaValidate(buildTree(t, []string{
		"set interfaces ae0 aggregated-ether-options lacp periodic turbo",
	})); err == nil {
		t.Fatal("expected invalid lacp periodic value to be rejected by SchemaValidate")
	}
	if err := SchemaValidate(buildTree(t, []string{
		"set interfaces ae0 aggregated-ether-options lacp system-priority 0",
	})); err == nil {
		t.Fatal("expected lacp system-priority 0 to be rejected by SchemaValidate")
	}
	if err := SchemaValidate(buildTree(t, []string{
		"set interfaces ae0 aggregated-ether-options lacp system-priority 70000",
	})); err == nil {
		t.Fatal("expected lacp system-priority 70000 to be rejected by SchemaValidate")
	}
	if err := SchemaValidate(buildTree(t, []string{
		"set interfaces ae0 aggregated-ether-options lacp active",
		"set interfaces ae0 aggregated-ether-options lacp periodic fast",
		"set interfaces ae0 aggregated-ether-options lacp system-priority 32768",
	})); err != nil {
		t.Fatalf("valid LACP schema rejected: %v", err)
	}
}

func TestAEBondLifelineProtectionClusterAndDisable_20932(t *testing.T) {
	// 1. HA lifeline protection: non-ae* interfaces (fxp0, fab0, reth0, em0) MUST
	// NEVER become AEBondSpecs and MUST emit explicit warnings.
	cfg, err := CompileConfig(buildTree(t, []string{
		"set interfaces fxp0 aggregated-ether-options lacp active",
		"set interfaces ge-0/0/1 gigether-options 802.3ad fxp0",
		"set interfaces fab0 aggregated-ether-options lacp active",
		"set interfaces ae0 aggregated-ether-options lacp active",
		"set interfaces ae0 aggregated-ether-options link-speed 10g",
		"set interfaces ae0 aggregated-ether-options minimum-links 2",
		"set interfaces ge-0/0/2 gigether-options 802.3ad ae0",
		"set interfaces ge-0/0/3 gigether-options 802.3ad ae0",
		"set interfaces ge-0/0/3 disable",
	}))
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	specs := cfg.AEBondSpecs()
	if len(specs) != 1 || specs[0].Name != "ae0" {
		t.Fatalf("AEBondSpecs must include ONLY ae0 (never fxp0/fab0), got: %+v", specs)
	}
	// Disabled member ge-0/0/3 must be excluded from spec.Members.
	if !reflect.DeepEqual(specs[0].Members, []string{"ge-0/0/2"}) {
		t.Fatalf("expected disabled ge-0/0/3 excluded from Members, got: %v", specs[0].Members)
	}

	joinedWarn := strings.Join(cfg.Warnings, "\n")
	for _, want := range []string{"targets non-ae interface fxp0", "aggregated-ether-options is only valid on ae<N>", "link-speed 10g"} {
		if !strings.Contains(joinedWarn, want) {
			t.Errorf("expected warning containing %q, got:\n%s", want, joinedWarn)
		}
	}

	// 2. Kernel bond mode avoids split-brain with userspace-dp.
	if got := specs[0].EffectiveKernelBondMode(true); got != "balance-xor" {
		t.Fatalf("userspace-dp active LACP kernel mode = %q, want balance-xor", got)
	}
	if got := specs[0].EffectiveKernelBondMode(false); got != "802.3ad" {
		t.Fatalf("non-userspace active LACP kernel mode = %q, want 802.3ad", got)
	}
	staticSpec := AEBondSpec{Name: "ae1", LACPMode: ""}
	if got := staticSpec.EffectiveKernelBondMode(false); got != "balance-xor" {
		t.Fatalf("static LAG kernel mode = %q, want balance-xor", got)
	}
	passiveSpec := AEBondSpec{Name: "ae2", LACPMode: LACPModePassive}
	if got := passiveSpec.EffectiveKernelBondMode(false); got != "balance-xor" {
		t.Fatalf("passive LACP kernel mode = %q, want balance-xor", got)
	}

	// 3. Cluster local-node filtering: peer-only ae1 omitted; cross-node ae0 caps min-links.
	clusterCfg := &Config{
		Chassis: ChassisConfig{Cluster: &ClusterConfig{NodeID: 0}},
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"ae0": {
					Name:                "ae0",
					AggregatedEtherOpts: &AggregatedEtherOptions{LACPActive: true, MinimumLinks: 2},
				},
				"ge-0/0/1": {Name: "ge-0/0/1", LAGParent: "ae0"}, // node 0
				"ge-7/0/1": {Name: "ge-7/0/1", LAGParent: "ae0"}, // node 1
				"ae1": {
					Name:                "ae1",
					AggregatedEtherOpts: &AggregatedEtherOptions{LACPActive: true},
				},
				"ge-7/0/2": {Name: "ge-7/0/2", LAGParent: "ae1"}, // node 1 only
			},
		},
	}
	localSpecs := clusterCfg.AEBondSpecsForLocalNode()
	if len(localSpecs) != 1 || localSpecs[0].Name != "ae0" {
		t.Fatalf("node 0 local AEBondSpecs = %+v, want only ae0 (no ghost ae1)", localSpecs)
	}
	if !reflect.DeepEqual(localSpecs[0].Members, []string{"ge-0/0/1"}) {
		t.Fatalf("node 0 ae0 local members = %v, want [ge-0/0/1]", localSpecs[0].Members)
	}
	if localSpecs[0].MinimumLinks != 1 {
		t.Fatalf("cross-node ae0 local MinimumLinks = %d, want capped to 1", localSpecs[0].MinimumLinks)
	}
}
