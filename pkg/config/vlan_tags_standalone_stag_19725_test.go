package config

import (
	"strings"
	"testing"
)

// Regression coverage for #19725 (PR36):
// Single-tag routed units only support IEEE 802.1Q (0x8100) on egress and XDP
// ingress (single S-TAG 0x88a8/0x9100 frames are fail-closed STAG_DROP /
// QINQ_DROP per #9888/#10655). Accepting standalone non-0x8100 outer TPIDs
// silently emitted 0x8100 on egress while dropping matching inbound frames.
func TestStandaloneNon8021QOuterTPIDRejected19725(t *testing.T) {
	rejectCases := map[string]*ConfigTree{
		"flat 0x88a8.100": flatTreeFromSets(t,
			"set interfaces ge-0/0/0 flexible-vlan-tagging",
			"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x88a8.100",
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
		),
		"flat 0x9100.100": flatTreeFromSets(t,
			"set interfaces ge-0/0/0 flexible-vlan-tagging",
			"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x9100.100",
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
		),
		"flat 0x88a8.0": flatTreeFromSets(t,
			"set interfaces ge-0/0/0 flexible-vlan-tagging",
			"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x88a8.0",
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
		),
		"hier packed 0x88a8.100": hierTree(t, `interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 0 {
            vlan-tags outer 0x88a8.100;
            family inet { address 10.0.1.1/24; }
        }
    }
}`),
		"hier block 0x9100.100": hierTree(t, `interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 0 {
            vlan-tags { outer 0x9100.100; }
            family inet { address 10.0.1.1/24; }
        }
    }
}`),
		"peer-only group node1 standalone 0x88a8.100": hierTree(t, `groups {
    node1 {
        interfaces {
            ge-0/0/0 {
                flexible-vlan-tagging;
                unit 0 {
                    vlan-tags outer 0x88a8.100;
                    family inet { address 10.0.1.1/24; }
                }
            }
        }
    }
}
apply-groups "${node}";`),
	}
	for name, tree := range rejectCases {
		t.Run(name, func(t *testing.T) {
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("%s: expected strict commit reject, got nil", name)
			}
			if !strings.Contains(err.Error(), "19725") || !strings.Contains(err.Error(), "vlan-tags") {
				t.Fatalf("%s: unexpected diagnostic %q (want #19725 and vlan-tags)", name, err.Error())
			}
		})
	}
}

func TestSingle8021QAndStackedQinQAccepted19725(t *testing.T) {
	acceptCases := map[string]struct {
		tree      *ConfigTree
		wantOuter int
		wantInner int
		wantTPID  uint16
	}{
		"standalone 0x8100.100": {
			tree: flatTreeFromSets(t,
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x8100.100",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			),
			wantOuter: 100, wantInner: 0, wantTPID: EtherType8021Q,
		},
		"stacked 0x88a8.100 inner 0x8100.200": {
			tree: flatTreeFromSets(t,
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x88a8.100 inner 0x8100.200",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			),
			wantOuter: 100, wantInner: 200, wantTPID: EtherType8021ad,
		},
		"stacked 0x9100.100 inner 200": {
			tree: flatTreeFromSets(t,
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x9100.100 inner 200",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			),
			wantOuter: 100, wantInner: 200, wantTPID: EtherTypeQinQLegacy,
		},
		"split vlan-tags outer 0x88a8.100 + vlan-tags inner 200": {
			tree: flatTreeFromSets(t,
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x88a8.100",
				"set interfaces ge-0/0/0 unit 0 vlan-tags inner 200",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			),
			wantOuter: 100, wantInner: 200, wantTPID: EtherType8021ad,
		},
		"split vlan-tags outer 0x88a8.100 + inner-vlan-id 200": {
			tree: flatTreeFromSets(t,
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x88a8.100",
				"set interfaces ge-0/0/0 unit 0 inner-vlan-id 200",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			),
			wantOuter: 100, wantInner: 200, wantTPID: EtherType8021ad,
		},
	}
	for name, tc := range acceptCases {
		t.Run(name, func(t *testing.T) {
			u := compileVlanUnit15035(t, tc.tree, "ge-0/0/0", 0)
			if u.VlanID != tc.wantOuter || u.InnerVlanID != tc.wantInner || u.OuterTPID != tc.wantTPID {
				t.Fatalf("%s: got VlanID=%d Inner=%d OuterTPID=0x%04x, want %d/%d/0x%04x",
					name, u.VlanID, u.InnerVlanID, u.OuterTPID, tc.wantOuter, tc.wantInner, tc.wantTPID)
			}
		})
	}
}

func TestStandaloneNon8021QOuterTPIDLenientQuarantine19725(t *testing.T) {
	cfg, err := CompileConfigLenient(flatTreeFromSets(t,
		"set interfaces ge-0/0/0 flexible-vlan-tagging",
		"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x88a8.100",
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
		"set interfaces ge-0/0/0 unit 1 vlan-tags outer 0x8100.100",
		"set interfaces ge-0/0/0 unit 1 family inet address 10.0.2.1/24",
	))
	if err != nil {
		t.Fatalf("lenient compile must not brick: %v", err)
	}
	found := false
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "19725") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected #19725 warning, got %v", cfg.Warnings)
	}
	if u := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]; u != nil {
		t.Fatalf("unit 0 with standalone 0x88a8 must be quarantined, got %+v", u)
	}
	if u := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[1]; u == nil || u.VlanID != 100 || u.OuterTPID != EtherType8021Q {
		t.Fatalf("sibling unit 1 must survive with 0x8100.100, got %+v", u)
	}
}
