package config

import (
	"strings"
	"testing"
)

func TestVlanTagsDuplicateSiblingsRejectedStrict20121(t *testing.T) {
	cases := []struct {
		name string
		tree *ConfigTree
		want string
	}{
		{
			name: "reset-combined-inner-changed",
			tree: flatTreeFromSets(t,
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 100 inner 10",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 100 inner 20",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			),
			want: "#20121",
		},
		{
			name: "reset-outer-only-changed",
			tree: flatTreeFromSets(t,
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 100",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 200",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			),
			want: "#20121",
		},
		{
			name: "combined-plus-second-inner",
			tree: flatTreeFromSets(t,
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 100 inner 10",
				"set interfaces ge-0/0/0 unit 0 vlan-tags inner 20",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			),
			want: "#20121",
		},
		{
			name: "vlan-id-plus-vlan-tags-outer",
			tree: flatTreeFromSets(t,
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-id 100",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 200",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			),
			want: "#20121",
		},
		{
			name: "hier-duplicate-vlan-tags",
			tree: hierTree(t, `interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 0 {
            vlan-tags outer 0x88a8.100 inner 10;
            vlan-tags outer 0x88a8.100 inner 20;
            family inet { address 10.0.1.1/24; }
        }
    }
}`),
			want: "#20121",
		},
	}

	// Split interfaces roots carrying duplicate vlan-tags must also trip
	// validateQinQVLANStackAST directly (and warn in lenient mode even when
	// #5180 duplicate-interface fires earlier on strict compile).
	splitRoots := hierTree(t, `interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 0 {
            vlan-tags outer 100 inner 10;
            family inet { address 10.0.1.1/24; }
        }
    }
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            vlan-tags outer 100 inner 20;
        }
    }
}`)
	if _, err := validateQinQVLANStackAST(splitRoots, false); err == nil || !strings.Contains(err.Error(), "#20121") {
		t.Fatalf("split-interfaces-roots-duplicate: expected #20121 from validateQinQVLANStackAST, got %v", err)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CompileConfig(tc.tree); err == nil {
				t.Fatalf("%s: expected strict compile rejection, got nil", tc.name)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s: expected error mentioning %s, got %v", tc.name, tc.want, err)
			}
		})
	}
}

func TestVlanTagsDuplicateLenientLastWinsAndControls20121(t *testing.T) {
	// Lenient mode must warn and apply the later vlan-tags statement (last-wins)
	// rather than silently keeping the superseded first tag.
	cfg, err := CompileConfigLenient(flatTreeFromSets(t,
		"set interfaces ge-0/0/0 flexible-vlan-tagging",
		"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x88a8.100 inner 10",
		"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x9100.200 inner 20",
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
	))
	if err != nil {
		t.Fatalf("lenient compile failed: %v", err)
	}
	foundWarn := false
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "#20121") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("lenient compile missing #20121 warning; warnings=%v", cfg.Warnings)
	}
	u := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]
	if u == nil || u.VlanID != 200 || u.InnerVlanID != 20 || u.OuterTPID != 0x9100 {
		t.Fatalf("lenient last-wins mismatch: got VlanID=%d Inner=%d TPID=0x%x, want 200/20/0x9100",
			u.VlanID, u.InnerVlanID, u.OuterTPID)
	}

	// Controls: valid single combined statement, exact duplicate set (deduped),
	// and valid split outer + inner statements must still pass strict compile.
	validCases := []struct {
		name      string
		sets      []string
		wantOuter int
		wantInner int
		wantTPID  uint16
	}{
		{
			name: "exact-duplicate-deduped",
			sets: []string{
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x88a8.100 inner 20",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x88a8.100 inner 20",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			},
			wantOuter: 100,
			wantInner: 20,
			wantTPID:  0x88a8,
		},
		{
			name: "valid-split-outer-and-inner",
			sets: []string{
				"set interfaces ge-0/0/0 flexible-vlan-tagging",
				"set interfaces ge-0/0/0 unit 0 vlan-tags outer 0x88a8.100",
				"set interfaces ge-0/0/0 unit 0 vlan-tags inner 20",
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
			},
			wantOuter: 100,
			wantInner: 20,
			wantTPID:  0x88a8,
		},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := CompileConfig(flatTreeFromSets(t, tc.sets...))
			if err != nil {
				t.Fatalf("%s: unexpected strict compile error: %v", tc.name, err)
			}
			u := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]
			if u == nil || u.VlanID != tc.wantOuter || u.InnerVlanID != tc.wantInner || u.OuterTPID != tc.wantTPID {
				t.Fatalf("%s: got %+v, want outer=%d inner=%d tpid=0x%x",
					tc.name, u, tc.wantOuter, tc.wantInner, tc.wantTPID)
			}
		})
	}
}
