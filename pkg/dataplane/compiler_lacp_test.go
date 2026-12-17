package dataplane

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/networkd"
)

func TestBuildAEBondModelsEmitsAndUpgradesNetworkdEntries_20932(t *testing.T) {
	cfg := &config.Config{
		System: config.SystemConfig{DataplaneType: "ebpf"},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ae0": {
					Name:        "ae0",
					Description: "core-uplink",
					MTU:         9000,
					AggregatedEtherOpts: &config.AggregatedEtherOptions{
						LACPActive:         true,
						LACPPeriodic:       "slow",
						LACPSystemPriority: 4096,
						MinimumLinks:       2,
					},
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"192.0.2.1/24"}},
					},
				},
				"ge-0/0/1": {Name: "ge-0/0/1", LAGParent: "ae0"},
				"ge-0/0/2": {Name: "ge-0/0/2", LAGParent: "ae0"},
				"ge-0/0/3": {Name: "ge-0/0/3", LAGParent: "ae0", Disable: true},
			},
		},
	}

	result := &CompileResult{
		ManagedInterfaces: []networkd.InterfaceConfig{
			// Simulate pre-existing entries from buildInterfaceNetworkdModels.
			{Name: "ae0", Addresses: []string{"192.0.2.1/24"}},
			{Name: "ge-0-0-1", Addresses: []string{"198.51.100.1/24"}},
		},
	}

	buildAEBondModels(cfg, result)

	byName := make(map[string]networkd.InterfaceConfig, len(result.ManagedInterfaces))
	for _, mi := range result.ManagedInterfaces {
		if _, dup := byName[mi.Name]; dup {
			t.Fatalf("duplicate ManagedInterfaces entry for %s", mi.Name)
		}
		byName[mi.Name] = mi
	}

	ae0, ok := byName["ae0"]
	if !ok {
		t.Fatal("missing ae0 ManagedInterfaces entry")
	}
	if !ae0.IsBond || ae0.BondMode != "802.3ad" || ae0.LACPRate != "slow" || ae0.LACPSystemPriority != 4096 || ae0.MinLinks != 2 {
		t.Fatalf("unexpected ae0 bond model: %+v", ae0)
	}
	if ae0.MTU != 9000 || len(ae0.Addresses) != 1 || ae0.Addresses[0] != "192.0.2.1/24" {
		t.Fatalf("ae0 lost MTU/addresses: %+v", ae0)
	}

	for _, member := range []string{"ge-0-0-1", "ge-0-0-2"} {
		m, ok := byName[member]
		if !ok {
			t.Fatalf("missing member entry %s", member)
		}
		if m.BondMaster != "ae0" {
			t.Fatalf("member %s BondMaster = %q, want ae0", member, m.BondMaster)
		}
		if len(m.Addresses) != 0 {
			t.Fatalf("member %s kept standalone addresses: %v", member, m.Addresses)
		}
	}
	if _, enslavedDisabled := byName["ge-0-0-3"]; enslavedDisabled {
		t.Fatalf("disabled member ge-0-0-3 must not be enslaved to ae0")
	}

	// Under userspace-dp, buildAEBondModels MUST emit balance-xor (zero kernel LACPDU TX).
	cfg.System.DataplaneType = "userspace"
	usRes := &CompileResult{}
	buildAEBondModels(cfg, usRes)
	var usAE0 networkd.InterfaceConfig
	for _, mi := range usRes.ManagedInterfaces {
		if mi.Name == "ae0" {
			usAE0 = mi
		}
	}
	if usAE0.BondMode != "balance-xor" {
		t.Fatalf("userspace-dp ae0 BondMode = %q, want balance-xor", usAE0.BondMode)
	}
}
