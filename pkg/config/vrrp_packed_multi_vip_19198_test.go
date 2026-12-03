package config

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// #19198 — a packed vrrp-group run with a bare multi-value VIP list
// (`vrrp-group 1 virtual-address A B;` or
// `vrrp-inet6-group 1 virtual-inet6-address A B;`) was falsely refused by
// strict CompileConfig since #15046: checkVRRPGroupChildren15046 only skipped
// bracketed tokens (`KeyBracketed`) after the first value, so the second bare
// VIP was misread as an unknown vrrp-group statement while every other
// spelling (packed bracket, braced bare, braced bracket, flat `set`) and the
// lenient compile accepted and compiled both VIPs.
//
// FAIL-ON-REVERT: reverting the bare-VIP continuation check in
// checkVRRPGroupChildren15046 makes the packed-bare cells below (and
// TestPackedBareLeftoverStillBails10055) fail strict CompileConfig with
// `"10.0.61.3/24" is not a vrrp-group statement` / `"2001:db8::3/64" is not a
// vrrp-group statement`.

func singleVRRPGroup19198(t *testing.T, cfg *Config) *VRRPGroup {
	t.Helper()
	var found *VRRPGroup
	for _, ifc := range cfg.Interfaces.Interfaces {
		for _, u := range ifc.Units {
			for _, g := range u.VRRPGroups {
				if found != nil {
					t.Fatalf("expected 1 VRRPGroup, found multiple")
				}
				found = g
			}
		}
	}
	if found == nil {
		t.Fatal("expected 1 VRRPGroup, found none")
	}
	return found
}

// TestVRRPPackedMultiVIPFiveSpellingParity19198 verifies that all five
// spellings (packed bare, packed bracket, braced bare, braced bracket, flat
// set) pass SchemaValidate and strict CompileConfig and compile to the exact
// same VRRPGroup carrying both VIPs, across IPv4 `virtual-address`, IPv6
// `vrrp-inet6-group` `virtual-inet6-address`, and IPv6 `vrrp-group`
// `virtual-address`, as well as bare Junos VIPs without /prefix (#16558).
func TestVRRPPackedMultiVIPFiveSpellingParity19198(t *testing.T) {
	families := []struct {
		name      string
		wantVIPs  []string
		spellings map[string]func(t *testing.T) *ConfigTree
	}{
		{
			name:     "inet-cidr",
			wantVIPs: []string{"10.0.61.1/24", "10.0.61.3/24"},
			spellings: map[string]func(t *testing.T) *ConfigTree{
				"packed-bare": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1/24 10.0.61.3/24; } } } } }`)
				},
				"packed-bracket": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address [ 10.0.61.1/24 10.0.61.3/24 ]; } } } } }`)
				},
				"braced-bare": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 { virtual-address 10.0.61.1/24 10.0.61.3/24; } } } } } }`)
				},
				"braced-bracket": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 { virtual-address [ 10.0.61.1/24 10.0.61.3/24 ]; } } } } } }`)
				},
				"flat-set": func(t *testing.T) *ConfigTree {
					return replaySetLines(t, []string{
						"set interfaces ge-0/0/0 unit 0 family inet address 10.0.61.2/24 vrrp-group 1 virtual-address 10.0.61.1/24",
						"set interfaces ge-0/0/0 unit 0 family inet address 10.0.61.2/24 vrrp-group 1 virtual-address 10.0.61.3/24",
					})
				},
			},
		},
		{
			name:     "inet-bare-junos",
			wantVIPs: []string{"10.0.61.1/24", "10.0.61.3/24"},
			spellings: map[string]func(t *testing.T) *ConfigTree{
				"packed-bare": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1 10.0.61.3; } } } } }`)
				},
				"packed-bracket": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address [ 10.0.61.1 10.0.61.3 ]; } } } } }`)
				},
				"braced-bare": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 { virtual-address 10.0.61.1 10.0.61.3; } } } } } }`)
				},
				"braced-bracket": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 { virtual-address [ 10.0.61.1 10.0.61.3 ]; } } } } } }`)
				},
				"flat-set": func(t *testing.T) *ConfigTree {
					return replaySetLines(t, []string{
						"set interfaces ge-0/0/0 unit 0 family inet address 10.0.61.2/24 vrrp-group 1 virtual-address 10.0.61.1",
						"set interfaces ge-0/0/0 unit 0 family inet address 10.0.61.2/24 vrrp-group 1 virtual-address 10.0.61.3",
					})
				},
			},
		},
		{
			name:     "inet6-junos-virtual-inet6-address",
			wantVIPs: []string{"2001:db8::1/64", "2001:db8::3/64"},
			spellings: map[string]func(t *testing.T) *ConfigTree{
				"packed-bare": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-inet6-address 2001:db8::1/64 2001:db8::3/64; } } } } }`)
				},
				"packed-bracket": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-inet6-address [ 2001:db8::1/64 2001:db8::3/64 ]; } } } } }`)
				},
				"braced-bare": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 { virtual-inet6-address 2001:db8::1/64 2001:db8::3/64; } } } } } }`)
				},
				"braced-bracket": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 { virtual-inet6-address [ 2001:db8::1/64 2001:db8::3/64 ]; } } } } } }`)
				},
				"flat-set": func(t *testing.T) *ConfigTree {
					return replaySetLines(t, []string{
						"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::2/64 vrrp-inet6-group 1 virtual-inet6-address 2001:db8::1/64",
						"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::2/64 vrrp-inet6-group 1 virtual-inet6-address 2001:db8::3/64",
					})
				},
			},
		},
		{
			name:     "inet6-junos-bare-virtual-inet6-address",
			wantVIPs: []string{"2001:db8::1/64", "2001:db8::3/64"},
			spellings: map[string]func(t *testing.T) *ConfigTree{
				"packed-bare": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-inet6-address 2001:db8::1 2001:db8::3; } } } } }`)
				},
				"packed-bracket": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-inet6-address [ 2001:db8::1 2001:db8::3 ]; } } } } }`)
				},
				"braced-bare": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 { virtual-inet6-address 2001:db8::1 2001:db8::3; } } } } } }`)
				},
				"braced-bracket": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 { virtual-inet6-address [ 2001:db8::1 2001:db8::3 ]; } } } } } }`)
				},
				"flat-set": func(t *testing.T) *ConfigTree {
					return replaySetLines(t, []string{
						"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::2/64 vrrp-inet6-group 1 virtual-inet6-address 2001:db8::1",
						"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::2/64 vrrp-inet6-group 1 virtual-inet6-address 2001:db8::3",
					})
				},
			},
		},
		{
			name:     "inet6-vrrp-group-virtual-address",
			wantVIPs: []string{"2001:db8::1/64", "2001:db8::3/64"},
			spellings: map[string]func(t *testing.T) *ConfigTree{
				"packed-bare": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-group 1 virtual-address 2001:db8::1/64 2001:db8::3/64; } } } } }`)
				},
				"packed-bracket": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-group 1 virtual-address [ 2001:db8::1/64 2001:db8::3/64 ]; } } } } }`)
				},
				"braced-bare": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-group 1 { virtual-address 2001:db8::1/64 2001:db8::3/64; } } } } } }`)
				},
				"braced-bracket": func(t *testing.T) *ConfigTree {
					return parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-group 1 { virtual-address [ 2001:db8::1/64 2001:db8::3/64 ]; } } } } } }`)
				},
				"flat-set": func(t *testing.T) *ConfigTree {
					return replaySetLines(t, []string{
						"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::2/64 vrrp-group 1 virtual-address 2001:db8::1/64",
						"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::2/64 vrrp-group 1 virtual-address 2001:db8::3/64",
					})
				},
			},
		},
	}

	spellingOrder := []string{"packed-bare", "packed-bracket", "braced-bare", "braced-bracket", "flat-set"}
	for _, fam := range families {
		t.Run(fam.name, func(t *testing.T) {
			var baseline *VRRPGroup
			for _, sp := range spellingOrder {
				t.Run(sp, func(t *testing.T) {
					tree := fam.spellings[sp](t)
					if err := SchemaValidate(tree); err != nil {
						t.Fatalf("SchemaValidate(%s): %v", sp, err)
					}
					cfg, err := CompileConfig(tree)
					if err != nil {
						t.Fatalf("CompileConfig(%s): %v", sp, err)
					}
					vg := singleVRRPGroup19198(t, cfg)
					if !slices.Equal(vg.VirtualAddresses, fam.wantVIPs) {
						t.Fatalf("strict VirtualAddresses = %v, want %v", vg.VirtualAddresses, fam.wantVIPs)
					}
					for _, w := range cfg.Warnings {
						if strings.Contains(w, "#15046") {
							t.Fatalf("strict %s produced unexpected #15046 warning: %v", sp, cfg.Warnings)
						}
					}

					// Lenient must also compile both VIPs with zero spurious #15046 warnings.
					lcfg, err := CompileConfigLenient(fam.spellings[sp](t))
					if err != nil {
						t.Fatalf("CompileConfigLenient(%s): %v", sp, err)
					}
					lvg := singleVRRPGroup19198(t, lcfg)
					if !slices.Equal(lvg.VirtualAddresses, fam.wantVIPs) {
						t.Fatalf("lenient VirtualAddresses = %v, want %v", lvg.VirtualAddresses, fam.wantVIPs)
					}
					for _, w := range lcfg.Warnings {
						if strings.Contains(w, "#15046") {
							t.Fatalf("lenient %s produced spurious #15046 warning: %v", sp, lcfg.Warnings)
						}
					}

					if baseline == nil {
						baseline = vg
					} else if !reflect.DeepEqual(vg, baseline) {
						t.Fatalf("%s diverged from packed-bare:\ngot:  %+v\nwant: %+v", sp, vg, baseline)
					}
				})
			}
		})
	}
}

// TestVRRPPackedBareMultiVIPWithTrailingProps19198 verifies that trailing
// sibling properties after a packed bare multi-value VIP run still compile
// identically to the braced spelling.
func TestVRRPPackedBareMultiVIPWithTrailingProps19198(t *testing.T) {
	packed := `interfaces {
		ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
		ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1/24 10.0.61.3/24 10.0.61.4/24 priority 200 no-preempt track interface ge-0/0/1 priority-cost 50; } } } }
	}`
	braced := `interfaces {
		ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
		ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 {
			vrrp-group 1 {
				virtual-address 10.0.61.1/24 10.0.61.3/24 10.0.61.4/24;
				priority 200;
				no-preempt;
				track { interface ge-0/0/1 { priority-cost 50; } }
			}
		} } } }
	}`
	pTree := parseHierText(t, packed)
	if err := SchemaValidate(pTree); err != nil {
		t.Fatalf("SchemaValidate(packed): %v", err)
	}
	pCfg, err := CompileConfig(pTree)
	if err != nil {
		t.Fatalf("CompileConfig(packed): %v", err)
	}
	bCfg, err := CompileConfig(parseHierText(t, braced))
	if err != nil {
		t.Fatalf("CompileConfig(braced): %v", err)
	}
	pVG := singleVRRPGroup19198(t, pCfg)
	bVG := singleVRRPGroup19198(t, bCfg)
	if !reflect.DeepEqual(pVG, bVG) {
		t.Fatalf("packed with trailing props diverged from braced:\npacked: %+v\nbraced: %+v", pVG, bVG)
	}
	wantVIPs := []string{"10.0.61.1/24", "10.0.61.3/24", "10.0.61.4/24"}
	if !slices.Equal(pVG.VirtualAddresses, wantVIPs) || pVG.Priority != 200 || pVG.Preempt || !pVG.PreemptSet || pVG.TrackInterface != "ge-0/0/1" || pVG.TrackPriorityDelta != 50 {
		t.Fatalf("unexpected compiled group: %+v", pVG)
	}

	// Preceding sibling property before a packed bare multi-value VIP run.
	preceding := `interfaces {
		ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 priority 200 virtual-address 10.0.61.1/24 10.0.61.3/24; } } } }
	}`
	precTree := parseHierText(t, preceding)
	if err := SchemaValidate(precTree); err != nil {
		t.Fatalf("SchemaValidate(preceding): %v", err)
	}
	precCfg, err := CompileConfig(precTree)
	if err != nil {
		t.Fatalf("CompileConfig(preceding): %v", err)
	}
	precVG := singleVRRPGroup19198(t, precCfg)
	if precVG.Priority != 200 || !slices.Equal(precVG.VirtualAddresses, []string{"10.0.61.1/24", "10.0.61.3/24"}) {
		t.Fatalf("preceding prop + packed bare VIPs compiled wrong: %+v", precVG)
	}
}

// TestVRRPPackedUnknownChildStillRejected19198 pins the negative controls:
// accepting bare VIP continuations must NOT weaken strict #15046 unknown-
// statement rejection or fail-closed rejection of invalid/cross-family tokens.
func TestVRRPPackedUnknownChildStillRejected19198(t *testing.T) {
	unknownCells := []struct {
		name      string
		text      string
		wantToken string
	}{
		{
			name:      "single-vip-then-unknown",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1/24 zzbogus 1; } } } } }`,
			wantToken: "zzbogus",
		},
		{
			name:      "multi-bare-vips-then-unknown",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1/24 10.0.61.3/24 zzbogus 1; } } } } }`,
			wantToken: "zzbogus",
		},
		{
			name:      "bracketed-vips-then-unknown",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address [ 10.0.61.1/24 10.0.61.3/24 ] zzbogus 1; } } } } }`,
			wantToken: "zzbogus",
		},
		{
			name:      "inet6-multi-bare-vips-then-unknown",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-inet6-address 2001:db8::1/64 2001:db8::3/64 zzbogus 1; } } } } }`,
			wantToken: "zzbogus",
		},
		{
			name:      "invalid-cidr-prefix-second-vip",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1/24 10.0.61.3/33; } } } } }`,
			wantToken: "10.0.61.3/33",
		},
		{
			name:      "v6-leaf-in-v4-vrrp-group",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-inet6-address 2001:db8::1/64 2001:db8::3/64; } } } } }`,
			wantToken: "virtual-inet6-address",
		},
		{
			name:      "ipv4-second-vip-in-virtual-inet6-address-dual-stack",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24; } family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-inet6-address 2001:db8::1/64 10.0.61.3/24; } } } } }`,
			wantToken: "10.0.61.3/24",
		},
		{
			name:      "first-pos-unknown-then-valid-vip",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address zzbogus 10.0.61.3/24; } } } } }`,
			wantToken: "zzbogus",
		},
		{
			name:      "first-pos-invalid-cidr-then-valid-vip",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.3/33 10.0.61.1/24; } } } } }`,
			wantToken: "10.0.61.3/33",
		},
		{
			name:      "first-pos-ipv4-in-virtual-inet6-address-dual-stack",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24; } family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-inet6-address 10.0.61.3/24 2001:db8::1/64; } } } } }`,
			wantToken: "10.0.61.3/24",
		},
		{
			name:      "ipv4-second-vip-in-vrrp-inet6-group-virtual-address-dual-stack",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24; } family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-address 2001:db8::1/64 10.0.61.3/24; } } } } }`,
			wantToken: "10.0.61.3/24",
		},
		// Bracketed invalid/unknown/wrong-family/keyword-in-brackets controls:
		// bracketed tokens must be validated symmetrically with bare tokens
		// and fail closed instead of bypassing or escaping to the outer loop.
		{
			name:      "bracketed-first-pos-unknown-then-valid-vip",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address [ zzbogus 10.0.61.3/24 ]; } } } } }`,
			wantToken: "zzbogus",
		},
		{
			name:      "bracketed-second-pos-unknown",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address [ 10.0.61.1/24 zzbogus ]; } } } } }`,
			wantToken: "zzbogus",
		},
		{
			name:      "bracketed-second-pos-invalid-cidr",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address [ 10.0.61.1/24 10.0.61.3/33 ]; } } } } }`,
			wantToken: "10.0.61.3/33",
		},
		{
			name:      "bracketed-keyword-inside-vip-list",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address [ 10.0.61.1/24 priority 200 ] 10.0.61.3/24; } } } } }`,
			wantToken: "priority",
		},
		{
			name:      "bracketed-keyword-at-group-level",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 [ priority ] 200 virtual-address 10.0.61.1/24; } } } } }`,
			wantToken: "priority",
		},
		{
			name:      "bracketed-ipv4-in-virtual-inet6-address-dual-stack",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24; } family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-inet6-address [ 2001:db8::1/64 10.0.61.3/24 ]; } } } } }`,
			wantToken: "10.0.61.3/24",
		},
		// Enclosing family inet / family inet6 enforcement on both single-stack
		// and dual-stack units, across both family AST shapes.
		{
			name:      "cross-family-v6-in-family-inet-single-stack",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1/24 2001:db8::3/64; } } } } }`,
			wantToken: "2001:db8::3/64",
		},
		{
			name:      "cross-family-v6-in-family-inet-dual-stack",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1/24 2001:db8::3/64; } } family inet6 { address 2001:db8::2/64; } } } }`,
			wantToken: "2001:db8::3/64",
		},
		{
			name:      "cross-family-v4-in-family-inet6-dual-stack",
			text:      `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24; } family inet6 { address 2001:db8::2/64 { vrrp-group 1 virtual-address 2001:db8::1/64 10.0.61.3/24; } } } } }`,
			wantToken: "10.0.61.3/24",
		},
		{
			name:      "cross-family-v6-in-nested-family-inet-dual-stack",
			text:      `interfaces { ge-0/0/0 { unit 0 { family { inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1/24 2001:db8::3/64; } } inet6 { address 2001:db8::2/64; } } } } }`,
			wantToken: "2001:db8::3/64",
		},
		{
			name:      "cross-family-v4-in-nested-family-inet6-dual-stack",
			text:      `interfaces { ge-0/0/0 { unit 0 { family { inet { address 10.0.61.2/24; } inet6 { address 2001:db8::2/64 { vrrp-group 1 virtual-address 2001:db8::1/64 10.0.61.3/24; } } } } } }`,
			wantToken: "10.0.61.3/24",
		},
	}

	for _, tc := range unknownCells {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileConfig(parseHierText(t, tc.text))
			if err == nil {
				t.Fatalf("strict CompileConfig must reject %q", tc.wantToken)
			}
			if !strings.Contains(err.Error(), tc.wantToken) ||
				!strings.Contains(err.Error(), "is not a vrrp-group statement") ||
				!strings.Contains(err.Error(), strictTail15046) {
				t.Fatalf("unexpected strict error: %v", err)
			}
			lcfg, err := CompileConfigLenient(parseHierText(t, tc.text))
			if err != nil {
				t.Fatalf("lenient must boot: %v", err)
			}
			if !hasWarningContaining(lcfg.Warnings, tc.wantToken) || !hasWarningContaining(lcfg.Warnings, lenientTail15046) {
				t.Fatalf("lenient must warn %q with #15046 lenient tail, got: %v", tc.wantToken, lcfg.Warnings)
			}
		})
	}

	// Valueless packed `virtual-address` / `virtual-inet6-address` (zero valid
	// VIP values before a sibling keyword, apply-statement, or end-of-keys)
	// must fail closed on strict compile and warn on lenient compile.
	valuelessCells := []struct {
		name     string
		text     string
		wantLeaf string
	}{
		{
			name:     "valueless-virtual-address-before-priority",
			text:     `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address priority 200 virtual-address 10.0.61.1/24; } } } } }`,
			wantLeaf: "virtual-address",
		},
		{
			name:     "valueless-virtual-address-before-no-preempt",
			text:     `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address no-preempt virtual-address 10.0.61.1/24; } } } } }`,
			wantLeaf: "virtual-address",
		},
		{
			name:     "trailing-valueless-virtual-address",
			text:     `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1/24 virtual-address; } } } } }`,
			wantLeaf: "virtual-address",
		},
		{
			name:     "valueless-virtual-inet6-address-before-priority",
			text:     `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-inet6-address priority 200 virtual-inet6-address 2001:db8::1/64; } } } } }`,
			wantLeaf: "virtual-inet6-address",
		},
		{
			name:     "trailing-valueless-virtual-inet6-address",
			text:     `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::2/64 { vrrp-inet6-group 1 virtual-inet6-address 2001:db8::1/64 virtual-inet6-address; } } } } }`,
			wantLeaf: "virtual-inet6-address",
		},
		{
			name:     "valueless-virtual-address-before-apply-groups",
			text:     `groups { G { interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 priority 200; } } } } } } } interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.61.2/24 { vrrp-group 1 virtual-address 10.0.61.1/24 virtual-address apply-groups G; } } } } }`,
			wantLeaf: "virtual-address",
		},
	}

	for _, tc := range valuelessCells {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileConfig(parseHierText(t, tc.text))
			if err == nil {
				t.Fatalf("strict CompileConfig must reject valueless %q", tc.wantLeaf)
			}
			if !strings.Contains(err.Error(), tc.wantLeaf) ||
				!strings.Contains(err.Error(), "missing value") ||
				!strings.Contains(err.Error(), strictTail15046) {
				t.Fatalf("unexpected strict error for valueless %q: %v", tc.wantLeaf, err)
			}
			lcfg, err := CompileConfigLenient(parseHierText(t, tc.text))
			if err != nil {
				t.Fatalf("lenient must boot: %v", err)
			}
			if !hasWarningContaining(lcfg.Warnings, tc.wantLeaf) ||
				!hasWarningContaining(lcfg.Warnings, "missing value") ||
				!hasWarningContaining(lcfg.Warnings, lenientTail15046) {
				t.Fatalf("lenient must warn missing value for %q with #15046 lenient tail, got: %v", tc.wantLeaf, lcfg.Warnings)
			}
		})
	}
}
