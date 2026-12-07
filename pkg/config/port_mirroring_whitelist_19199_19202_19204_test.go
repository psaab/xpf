package config

import (
	"reflect"
	"strings"
	"testing"
)

// #19199: `forwarding-options port-mirroring instance <I> input ingress
// interface` must read ALL values across all 6 spellings — in particular
// block form `interface { A; B; }` previously fell back to nodeVal(child) and
// silently dropped B (fail-open). Duplicate-owner and undefined-interface
// gates must apply to every member in block form too.
func TestPortMirroringIngressAllSixSpellings19199(t *testing.T) {
	baseIfaces := `interfaces {
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
    ge-0/0/9 { unit 0 { family inet { address 10.0.9.1/24; } } }
}
`
	cases := []struct {
		name string
		body string
		want []string
	}{
		{"bracket_single", `interface [ ge-0/0/1.0 ];`, []string{"ge-0/0/1.0"}},
		{"bracket_pair", `interface [ ge-0/0/1.0 ge-0/0/2.0 ];`, []string{"ge-0/0/1.0", "ge-0/0/2.0"}},
		{"repeat_pair", `interface ge-0/0/1.0; interface ge-0/0/2.0;`, []string{"ge-0/0/1.0", "ge-0/0/2.0"}},
		{"packed_pair", `interface ge-0/0/1.0 ge-0/0/2.0;`, []string{"ge-0/0/1.0", "ge-0/0/2.0"}},
		{"block_single", `interface { ge-0/0/1.0; }`, []string{"ge-0/0/1.0"}},
		{"block_pair", `interface { ge-0/0/1.0; ge-0/0/2.0; }`, []string{"ge-0/0/1.0", "ge-0/0/2.0"}},
	}

	var pairRef *Config
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := baseIfaces + `forwarding-options {
    port-mirroring {
        instance pm1 {
            input {
                ingress {
                    ` + tc.body + `
                }
            }
            output {
                interface ge-0/0/9.0;
            }
        }
    }
}
`
			tree := parseHierText(t, text)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate(%s): %v", tc.name, err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig(%s): %v", tc.name, err)
			}
			inst := cfg.ForwardingOptions.PortMirroring.Instances["pm1"]
			if inst == nil {
				t.Fatalf("%s: instance pm1 missing", tc.name)
			}
			if !reflect.DeepEqual(inst.Input, tc.want) {
				t.Fatalf("%s: Input = %v, want %v", tc.name, inst.Input, tc.want)
			}
			if len(tc.want) == 2 {
				if pairRef == nil {
					pairRef = cfg
				} else if !reflect.DeepEqual(cfg.ForwardingOptions.PortMirroring, pairRef.ForwardingOptions.PortMirroring) {
					t.Fatalf("%s: compiled PortMirroring %+v != reference %+v", tc.name, cfg.ForwardingOptions.PortMirroring, pairRef.ForwardingOptions.PortMirroring)
				}
			}

			// Lenient path must also preserve every value.
			lcfg, err := CompileConfigLenient(parseHierText(t, text))
			if err != nil {
				t.Fatalf("CompileConfigLenient(%s): %v", tc.name, err)
			}
			if got := lcfg.ForwardingOptions.PortMirroring.Instances["pm1"].Input; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("%s lenient: Input = %v, want %v", tc.name, got, tc.want)
			}
		})
	}

	// Mutants: duplicate within block, cross-instance duplicate on 2nd block
	// member, and undefined 2nd block member must all be refused strict.
	t.Run("block_duplicate_same_instance_rejected", func(t *testing.T) {
		text := baseIfaces + `forwarding-options { port-mirroring { instance pm1 { input { ingress { interface { ge-0/0/1.0; ge-0/0/1.0; } } } output { interface ge-0/0/9.0; } } } }`
		_, err := CompileConfig(parseHierText(t, text))
		if err == nil || !strings.Contains(err.Error(), "duplicate ingress") {
			t.Fatalf("err = %v, want duplicate ingress rejection", err)
		}
	})
	t.Run("block_duplicate_cross_instance_second_member_rejected", func(t *testing.T) {
		text := baseIfaces + `forwarding-options { port-mirroring {
			instance pm1 { input { ingress { interface { ge-0/0/1.0; ge-0/0/2.0; } } } output { interface ge-0/0/8.0; } }
			instance pm2 { input { ingress { interface ge-0/0/2.0; } } output { interface ge-0/0/9.0; } }
		} }`
		_, err := CompileConfig(parseHierText(t, text))
		if err == nil || !strings.Contains(err.Error(), `"pm1"`) || !strings.Contains(err.Error(), `"pm2"`) {
			t.Fatalf("err = %v, want cross-instance duplicate rejection naming pm1 and pm2", err)
		}
	})
	t.Run("block_undefined_second_member_rejected", func(t *testing.T) {
		text := baseIfaces + `forwarding-options { port-mirroring { instance pm1 { input { ingress { interface { ge-0/0/1.0; ge-9/9/9.0; } } } output { interface ge-0/0/9.0; } } } }`
		_, err := CompileConfig(parseHierText(t, text))
		if err == nil || !strings.Contains(err.Error(), "ge-9/9/9.0") || !strings.Contains(err.Error(), "is not defined") {
			t.Fatalf("err = %v, want undefined interface rejection for 2nd block member", err)
		}
	})

	// #19199 malformed block / empty-token fail-closed checks: nested
	// sub-blocks (including empty `{ }`) are refused on both SchemaValidate
	// and CompileConfig/CompileConfigLenient via refuseNonLeafBlockChildren
	// (#17241); empty quoted tokens, empty blocks, and multi-token block
	// children are refused at strict SchemaValidate/CompileConfig and warn
	// without installing malformed entries on lenient load.
	malformedIngress := []struct {
		name              string
		body              string
		expectSchemaErr   bool
		expectLenientHard bool
		expectInputLength int
	}{
		{"nested_option_block", `interface { ge-0/0/1.0 { bogus-option; } }`, true, true, 0},
		{"nested_empty_block", `interface { ge-0/0/1.0 { } }`, true, true, 0},
		{"empty_quoted_block_child", `interface { ""; }`, false, false, 0},
		{"empty_block", `interface { }`, false, false, 0},
		{"empty_leaf", `interface;`, false, false, 0},
		{"empty_quoted_leaf", `interface "";`, false, false, 0},
		{"multi_token_block_child", `interface { ge-0/0/1.0 ge-0/0/2.0; }`, true, false, 0},
	}
	for _, mc := range malformedIngress {
		t.Run("malformed_"+mc.name, func(t *testing.T) {
			text := baseIfaces + `forwarding-options { port-mirroring { instance pm1 { input { ingress { ` + mc.body + ` } } output { interface ge-0/0/9.0; } } } }`
			schemaErr := SchemaValidate(parseHierText(t, text))
			if mc.expectSchemaErr && schemaErr == nil {
				t.Fatalf("SchemaValidate accepted malformed %s (%s)", mc.name, mc.body)
			}
			if _, err := CompileConfig(parseHierText(t, text)); err == nil {
				t.Fatalf("strict CompileConfig accepted malformed %s (%s)", mc.name, mc.body)
			}
			lcfg, err := CompileConfigLenient(parseHierText(t, text))
			if mc.expectLenientHard {
				if err == nil || !strings.Contains(err.Error(), "nested content") {
					t.Fatalf("lenient %s err = %v, want refuseNonLeafBlockChildren nested content error", mc.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("lenient CompileConfigLenient must boot (#1960): %v", err)
			}
			if inst := lcfg.ForwardingOptions.PortMirroring.Instances["pm1"]; inst == nil || len(inst.Input) != mc.expectInputLength {
				t.Fatalf("lenient %s installed Input=%v, want len %d", mc.name, inst, mc.expectInputLength)
			}
			foundWarn := false
			for _, w := range lcfg.Warnings {
				if strings.Contains(w, "port-mirroring") {
					foundWarn = true
					break
				}
			}
			if !foundWarn {
				t.Fatalf("lenient %s emitted no port-mirroring warning: %v", mc.name, lcfg.Warnings)
			}
		})
	}
}

// #19199: `security zones security-zone <Z> white-list` must accept all 6
// spellings — including block form `{ w1; }` and `{ w1; w2; }` — on both
// strict and lenient paths without poisoning the zone, while still failing
// closed on empty or nested-block malformed shapes.
func TestZoneWhiteListAllSixSpellings19199(t *testing.T) {
	cases := []struct {
		name string
		stmt string
		want []string
	}{
		{"bracket_single", `white-list [ w1 ];`, []string{"w1"}},
		{"bracket_pair", `white-list [ w1 w2 ];`, []string{"w1", "w2"}},
		{"repeat_pair", `white-list w1; white-list w2;`, []string{"w1", "w2"}},
		{"packed_pair", `white-list w1 w2;`, []string{"w1", "w2"}},
		{"block_single", `white-list { w1; }`, []string{"w1"}},
		{"block_pair", `white-list { w1; w2; }`, []string{"w1", "w2"}},
	}

	build := func(stmt string) string {
		return `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 192.0.2.1/24; } } }
}
security {
    address-book {
        global {
            address w1 192.0.2.10/32;
            address w2 192.0.2.20/32;
        }
    }
    zones {
        security-zone trust {
            interfaces { ge-0/0/0.0; }
            ` + stmt + `
        }
    }
}
`
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := build(tc.stmt)
			tree := parseHierText(t, text)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate(%s): %v", tc.name, err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig(%s): %v", tc.name, err)
			}
			z := cfg.Security.Zones["trust"]
			if z == nil || z.DroppedEnforcementChild {
				t.Fatalf("%s: zone missing or poisoned: %+v", tc.name, z)
			}
			if !reflect.DeepEqual(z.WhiteList, tc.want) {
				t.Fatalf("%s: WhiteList = %v, want %v", tc.name, z.WhiteList, tc.want)
			}

			lcfg, err := CompileConfigLenient(parseHierText(t, text))
			if err != nil {
				t.Fatalf("CompileConfigLenient(%s): %v", tc.name, err)
			}
			lz := lcfg.Security.Zones["trust"]
			if lz == nil || lz.DroppedEnforcementChild {
				t.Fatalf("%s lenient: zone missing or poisoned: %+v", tc.name, lz)
			}
			if !reflect.DeepEqual(lz.WhiteList, tc.want) {
				t.Fatalf("%s lenient: WhiteList = %v, want %v", tc.name, lz.WhiteList, tc.want)
			}
		})
	}

	// Malformed block shapes must still fail closed: nested sub-blocks are
	// hard-refused via refuseNonLeafBlockChildren (#17241), while empty /
	// multi-token block children reject strict and poison lenient.
	for _, mc := range []struct {
		name              string
		stmt              string
		expectSchemaErr   bool
		expectLenientHard bool
	}{
		{"empty_block", `white-list { }`, false, false},
		{"nested_block_child", `white-list { w1 { nested; } }`, true, true},
		{"nested_empty_block_child", `white-list { w1 { } }`, true, true},
		{"multi_token_block_child", `white-list { w1 w2; }`, true, false},
		{"empty_quoted_child", `white-list { ""; }`, false, false},
	} {
		t.Run("malformed_"+mc.name, func(t *testing.T) {
			text := build(mc.stmt)
			if mc.expectSchemaErr {
				if err := SchemaValidate(parseHierText(t, text)); err == nil {
					t.Fatalf("SchemaValidate accepted malformed %s (%s)", mc.name, mc.stmt)
				}
			}
			if _, err := CompileConfig(parseHierText(t, text)); err == nil {
				t.Fatalf("strict compile accepted malformed %s (%s)", mc.name, mc.stmt)
			}
			lcfg, err := CompileConfigLenient(parseHierText(t, text))
			if mc.expectLenientHard {
				if err == nil || !strings.Contains(err.Error(), "nested content") {
					t.Fatalf("lenient %s err = %v, want refuseNonLeafBlockChildren nested content error", mc.name, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("lenient must boot (#1960): %v", err)
			}
			if z := lcfg.Security.Zones["trust"]; z == nil || !z.DroppedEnforcementChild {
				t.Fatalf("lenient did not poison malformed %s: %+v", mc.name, z)
			}
		})
	}

	// #19199 + #19202: block form carrying a valid first entry and an
	// undefined second entry must reject the undefined second entry at strict.
	t.Run("block_undefined_second_member_rejected", func(t *testing.T) {
		text := build(`white-list { w1; nosuchaddr; }`)
		_, err := CompileConfig(parseHierText(t, text))
		if err == nil || !strings.Contains(err.Error(), "nosuchaddr") || !strings.Contains(err.Error(), "is not a defined address") {
			t.Fatalf("err = %v, want undefined address rejection for nosuchaddr in block form", err)
		}
	})
}

// #19202: `security-zone white-list` must reject undefined address/address-set
// names at strict commit (with defined-name TRUE twins across global address,
// global address-set, zone-local address, and attached named book) and
// downgrade to a warning on tolerant load (#1960).
func TestZoneWhiteListUndefinedRefRejected19202(t *testing.T) {
	t.Run("undefined_rejected_strict_warns_lenient", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
			"set security zones security-zone trust interfaces ge-0/0/0.0",
			"set security zones security-zone trust white-list nosuchaddr",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("CompileConfig accepted undefined white-list name nosuchaddr")
		}
		if !strings.Contains(err.Error(), "nosuchaddr") || !strings.Contains(err.Error(), "is not a defined address") {
			t.Fatalf("err = %v, want undefined address rejection naming nosuchaddr", err)
		}
		lcfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient must boot (#1960): %v", err)
		}
		foundWarn := false
		for _, w := range lcfg.Warnings {
			if strings.Contains(w, "nosuchaddr") && strings.Contains(w, "white-list") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("lenient warnings = %v, want warning naming white-list nosuchaddr", lcfg.Warnings)
		}
	})

	t.Run("multi_leaf_absorption_garbage_rejected", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
			"set security address-book global address a1 10.0.0.1/32",
			"set security zones security-zone trust interfaces ge-0/0/0.0",
			"set security zones security-zone trust white-list a1 xpfbogus9206 v1",
		})
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), "xpfbogus9206") {
			t.Fatalf("err = %v, want rejection naming absorbed garbage xpfbogus9206", err)
		}
	})

	t.Run("cross_zone_local_book_rejected", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
			"set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.2/24",
			"set security zones security-zone untrust interfaces ge-0/0/1.0",
			"set security zones security-zone untrust address-book address only_untrust 10.1.0.1/32",
			"set security zones security-zone trust interfaces ge-0/0/0.0",
			"set security zones security-zone trust white-list only_untrust",
		})
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), "only_untrust") {
			t.Fatalf("err = %v, want rejection for address defined only in another zone's local book", err)
		}
	})

	// #19202/#16554: direct synthetic `zone-local/<other-zone>/<name>` spelling
	// must NOT smuggle another zone's folded entry past either the early
	// #16554 reserved-prefix gate or validateZoneWhiteListDefinedStrict.
	t.Run("cross_zone_synthetic_zone_local_smuggling_rejected", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
			"set interfaces ge-0/0/1 unit 0 family inet address 192.0.2.2/24",
			"set security zones security-zone untrust interfaces ge-0/0/1.0",
			"set security zones security-zone untrust address-book address only_untrust 10.1.0.1/32",
			"set security zones security-zone trust interfaces ge-0/0/0.0",
			"set security zones security-zone trust white-list zone-local/untrust/only_untrust",
		})
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), "zone-local/untrust/only_untrust") {
			t.Fatalf("err = %v, want rejection for synthetic zone-local/ cross-zone smuggling", err)
		}
		lcfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("lenient must boot (#1960): %v", err)
		}
		if err := validateZoneWhiteListDefinedStrict(lcfg); err == nil || !strings.Contains(err.Error(), "zone-local/untrust/only_untrust") {
			t.Fatalf("direct validateZoneWhiteListDefinedStrict err = %v, want defense-in-depth rejection", err)
		}
	})

	// Defined-name TRUE twins.
	twins := []struct {
		name string
		cmds []string
		want []string
	}{
		{
			name: "global_address",
			cmds: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
				"set security address-book global address a1 10.0.0.1/32",
				"set security zones security-zone trust interfaces ge-0/0/0.0",
				"set security zones security-zone trust white-list a1",
			},
			want: []string{"a1"},
		},
		{
			name: "global_address_set",
			cmds: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
				"set security address-book global address a1 10.0.0.1/32",
				"set security address-book global address-set s1 address a1",
				"set security zones security-zone trust interfaces ge-0/0/0.0",
				"set security zones security-zone trust white-list s1",
			},
			want: []string{"s1"},
		},
		{
			name: "zone_local_address",
			cmds: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
				"set security zones security-zone trust interfaces ge-0/0/0.0",
				"set security zones security-zone trust address-book address zlocal 10.0.0.2/32",
				"set security zones security-zone trust white-list zlocal",
			},
			want: []string{"zlocal"},
		},
		{
			name: "attached_named_book_address",
			cmds: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
				"set security zones security-zone trust interfaces ge-0/0/0.0",
				"set security address-book book1 attach zone trust",
				"set security address-book book1 address nb1 10.0.0.3/32",
				"set security zones security-zone trust white-list nb1",
			},
			want: []string{"nb1"},
		},
	}
	for _, tc := range twins {
		t.Run("defined_twin_"+tc.name, func(t *testing.T) {
			tree := buildTree(t, tc.cmds)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate: %v", err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig rejected valid %s white-list: %v", tc.name, err)
			}
			if got := cfg.Security.Zones["trust"].WhiteList; !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("WhiteList = %v, want %v", got, tc.want)
			}
		})
	}
}

// #19202: `forwarding-options port-mirroring instance <I> input ingress
// interface <if>` must reject undefined interfaces and undefined logical units
// at strict commit (with defined-name TRUE twins across Junos unit, Linux dash
// spelling, bare interface, and lo0.0) and downgrade to a warning on tolerant
// load (#1960).
func TestPortMirroringIngressUndefinedRefRejected19202(t *testing.T) {
	t.Run("undefined_interface_rejected_strict_warns_lenient", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set forwarding-options port-mirroring instance pm1 input ingress interface ge-9/9/9.0",
			"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.0",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("CompileConfig accepted undefined ingress interface ge-9/9/9.0")
		}
		if !strings.Contains(err.Error(), "ge-9/9/9.0") || !strings.Contains(err.Error(), "is not defined") {
			t.Fatalf("err = %v, want undefined interface rejection naming ge-9/9/9.0", err)
		}
		lcfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient must boot (#1960): %v", err)
		}
		foundWarn := false
		for _, w := range lcfg.Warnings {
			if strings.Contains(w, "ge-9/9/9.0") && strings.Contains(w, "port-mirroring") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("lenient warnings = %v, want warning naming ge-9/9/9.0", lcfg.Warnings)
		}
	})

	t.Run("undefined_logical_unit_rejected", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.99",
			"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.0",
		})
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), "ge-0/0/0.99") || !strings.Contains(err.Error(), "is not defined") {
			t.Fatalf("err = %v, want undefined logical unit rejection for ge-0/0/0.99", err)
		}
	})

	t.Run("multi_leaf_absorption_garbage_rejected", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0 xpfbogus9206 v1",
			"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.0",
		})
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), "xpfbogus9206") {
			t.Fatalf("err = %v, want rejection naming absorbed garbage xpfbogus9206", err)
		}
	})

	// Defined-name TRUE twins.
	twins := []struct {
		name string
		ref  string
	}{
		{"junos_unit", "ge-0/0/0.0"},
		{"linux_dash_unit", "ge-0-0-0.0"},
		{"bare_interface", "ge-0/0/0"},
		{"materialized_lo0", "lo0.0"},
	}
	for _, tc := range twins {
		t.Run("defined_twin_"+tc.name, func(t *testing.T) {
			tree := buildTree(t, []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
				"set forwarding-options port-mirroring instance pm1 input ingress interface " + tc.ref,
				"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.0",
			})
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate: %v", err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig rejected valid %s (%s): %v", tc.name, tc.ref, err)
			}
			inst := cfg.ForwardingOptions.PortMirroring.Instances["pm1"]
			if inst == nil || len(inst.Input) != 1 || inst.Input[0] != tc.ref {
				t.Fatalf("instance = %+v, want Input=[%s]", inst, tc.ref)
			}
		})
	}
}

// #19204: elided `port-mirroring instance <I> input ingress interface <if>`
// and `port-mirroring instance <I> output interface <if>` chains must fold to
// the exact braced tree and compile identically, without dropping the ingress
// or output interface and without weakening validation gates.
func TestPortMirroringElidedChainFoldsToBraced19204(t *testing.T) {
	ifaces := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}
`
	braced := ifaces + `forwarding-options {
    port-mirroring {
        instance V {
            input {
                ingress {
                    interface ge-0/0/0.0;
                }
            }
            output {
                interface ge-0/0/1.0;
            }
        }
    }
}
`
	bracedTree := parseHierText(t, braced)
	if err := SchemaValidate(bracedTree); err != nil {
		t.Fatalf("braced SchemaValidate: %v", err)
	}
	wantCfg, err := CompileConfig(bracedTree)
	if err != nil {
		t.Fatalf("braced CompileConfig: %v", err)
	}

	elidedCases := []struct {
		name string
		body string
	}{
		{
			name: "full_chain_elided",
			body: `forwarding-options {
    port-mirroring instance V input ingress interface ge-0/0/0.0;
    port-mirroring instance V output interface ge-0/0/1.0;
}`,
		},
		{
			name: "instance_elided_braced_body",
			body: `forwarding-options {
    port-mirroring instance V {
        input { ingress { interface ge-0/0/0.0; } }
        output { interface ge-0/0/1.0; }
    }
}`,
		},
		{
			name: "input_and_output_elided_under_braced_instance",
			body: `forwarding-options {
    port-mirroring {
        instance V {
            input ingress interface ge-0/0/0.0;
            output interface ge-0/0/1.0;
        }
    }
}`,
		},
		{
			name: "top_level_forwarding_options_elided",
			body: `forwarding-options port-mirroring instance V input ingress interface ge-0/0/0.0;
forwarding-options port-mirroring instance V output interface ge-0/0/1.0;`,
		},
	}

	for _, tc := range elidedCases {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseHierText(t, ifaces+tc.body)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate(%s): %v", tc.name, err)
			}
			gotCfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig(%s): %v", tc.name, err)
			}
			if !reflect.DeepEqual(gotCfg.ForwardingOptions.PortMirroring, wantCfg.ForwardingOptions.PortMirroring) {
				t.Fatalf("%s: PortMirroring = %+v, want %+v", tc.name, gotCfg.ForwardingOptions.PortMirroring, wantCfg.ForwardingOptions.PortMirroring)
			}
		})
	}

	// Elided chain with rate + multi-interface block/bracket forms.
	t.Run("elided_multi_ingress_and_rate", func(t *testing.T) {
		text := ifaces + `forwarding-options {
    port-mirroring instance V input rate 10;
    port-mirroring instance V input ingress interface { ge-0/0/0.0; ge-0/0/2.0; }
    port-mirroring instance V output interface ge-0/0/1.0;
}`
		tree := parseHierText(t, text)
		if err := SchemaValidate(tree); err != nil {
			t.Fatalf("SchemaValidate: %v", err)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		inst := cfg.ForwardingOptions.PortMirroring.Instances["V"]
		if inst == nil || inst.InputRate != 10 || !reflect.DeepEqual(inst.Input, []string{"ge-0/0/0.0", "ge-0/0/2.0"}) || inst.Output != "ge-0/0/1.0" {
			t.Fatalf("instance V = %+v", inst)
		}
	})

	// Negative mutant: elided chain naming an undefined interface must still be rejected (#19202).
	t.Run("elided_undefined_interface_rejected", func(t *testing.T) {
		text := ifaces + `forwarding-options {
    port-mirroring instance V input ingress interface ge-9/9/9.0;
    port-mirroring instance V output interface ge-0/0/1.0;
}`
		_, err := CompileConfig(parseHierText(t, text))
		if err == nil || !strings.Contains(err.Error(), "ge-9/9/9.0") || !strings.Contains(err.Error(), "is not defined") {
			t.Fatalf("err = %v, want undefined interface rejection on elided chain", err)
		}
	})
}
