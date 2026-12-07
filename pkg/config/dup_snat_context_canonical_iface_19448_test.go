package config

import (
	"strings"
	"testing"
)

// #19448 (#16607 residual): validateSourceNATDuplicateContextExpandedAST
// compares raw AST scope tokens before canonicalizeNATInterfaceScopes(cfg)
// (#16827) folds unit-less and padded interface refs onto their canonical
// logical unit (`ge-0/0/1` -> `ge-0/0/1.0`, `lo0` -> `lo0.0`,
// `ge-0/0/1.00` -> `ge-0/0/1.0`, unitless tunnel / bound `st0` -> `.0`).
//
// RED-on-revert: remove the validateSourceNATDuplicateContextCanonicalized
// call from runUniformGates (and validateSourceNATDuplicateContextCompiled
// from validateSourceNATStrictView); every strict collision cell below then
// compiles clean and goes RED.

func baseIfaceCmds19448() []string {
	return []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
		"set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24",
		"set security zones security-zone trust interfaces ge-0/0/0.0",
		"set security zones security-zone untrust interfaces ge-0/0/1.0",
		"set security zones security-zone dmz interfaces ge-0/0/2.0",
		"set security nat source pool pool1 address 192.0.2.10/32",
	}
}

func TestSourceNATDuplicateContextCanonicalInterfaceRejected19448(t *testing.T) {
	cases := []struct {
		name      string
		cmds      []string
		bindIface bool
		want      []string
	}{
		{
			name: "from bare ge-0/0/1 vs ge-0/0/1.0 shadowing source-nat off",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set CATCHALL from interface ge-0/0/1",
				"set security nat source rule-set CATCHALL to zone untrust",
				"set security nat source rule-set CATCHALL rule NAT-ALL match source-address 0.0.0.0/0",
				"set security nat source rule-set CATCHALL rule NAT-ALL then source-nat interface",
				"set security nat source rule-set EXEMPT from interface ge-0/0/1.0",
				"set security nat source rule-set EXEMPT to zone untrust",
				"set security nat source rule-set EXEMPT rule NO-NAT match source-address 10.0.0.0/24",
				"set security nat source rule-set EXEMPT rule NO-NAT then source-nat off",
			),
			want: []string{`"CATCHALL"`, `"EXEMPT"`, "ge-0/0/1.0", "16607", "source-nat off"},
		},
		{
			name: "from lo0 vs lo0.0 without explicit lo0 stanza",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set RS-LO-BARE from interface lo0",
				"set security nat source rule-set RS-LO-BARE to zone untrust",
				"set security nat source rule-set RS-LO-BARE rule r1 then source-nat interface",
				"set security nat source rule-set RS-LO-UNIT from interface lo0.0",
				"set security nat source rule-set RS-LO-UNIT to zone untrust",
				"set security nat source rule-set RS-LO-UNIT rule r2 then source-nat off",
			),
			want: []string{`"RS-LO-BARE"`, `"RS-LO-UNIT"`, "lo0.0", "16607"},
		},
		{
			name: "to lo0 vs lo0.00",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set RS-A from zone trust",
				"set security nat source rule-set RS-A to interface lo0",
				"set security nat source rule-set RS-A rule r1 then source-nat pool pool1",
				"set security nat source rule-set RS-B from zone trust",
				"set security nat source rule-set RS-B to interface lo0.00",
				"set security nat source rule-set RS-B rule r2 then source-nat off",
			),
			want: []string{`"RS-A"`, `"RS-B"`, "lo0.0", "16607"},
		},
		{
			name: "padded numeric unit ge-0/0/1.00 vs ge-0/0/1.0",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set RS-PAD from interface ge-0/0/1.00",
				"set security nat source rule-set RS-PAD to zone untrust",
				"set security nat source rule-set RS-PAD rule r1 then source-nat interface",
				"set security nat source rule-set RS-CANON from interface ge-0/0/1.0",
				"set security nat source rule-set RS-CANON to zone untrust",
				"set security nat source rule-set RS-CANON rule r2 then source-nat off",
			),
			want: []string{`"RS-PAD"`, `"RS-CANON"`, "ge-0/0/1.0", "16607"},
		},
		{
			name: "padded non-zero VLAN unit ge-0/0/3.010 vs ge-0/0/3.10",
			cmds: append(baseIfaceCmds19448(),
				"set interfaces ge-0/0/3 vlan-tagging",
				"set interfaces ge-0/0/3 unit 10 vlan-id 10 family inet address 10.0.10.1/24",
				"set security nat source rule-set RS-PAD10 from interface ge-0/0/3.010",
				"set security nat source rule-set RS-PAD10 to zone untrust",
				"set security nat source rule-set RS-PAD10 rule r1 then source-nat interface",
				"set security nat source rule-set RS-CANON10 from interface ge-0/0/3.10",
				"set security nat source rule-set RS-CANON10 to zone untrust",
				"set security nat source rule-set RS-CANON10 rule r2 then source-nat off",
			),
			want: []string{`"RS-PAD10"`, `"RS-CANON10"`, "ge-0/0/3.10", "16607"},
		},
		{
			name: "to interface ge-0/0/1 vs ge-0/0/1.0",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set TO-BARE from zone trust",
				"set security nat source rule-set TO-BARE to interface ge-0/0/1",
				"set security nat source rule-set TO-BARE rule r1 then source-nat interface",
				"set security nat source rule-set TO-UNIT from zone trust",
				"set security nat source rule-set TO-UNIT to interface ge-0/0/1.0",
				"set security nat source rule-set TO-UNIT rule r2 then source-nat off",
			),
			want: []string{`"TO-BARE"`, `"TO-UNIT"`, "ge-0/0/1.0", "16607"},
		},
		{
			name: "both from and to bare vs unit-0",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set BOTH-BARE from interface ge-0/0/0",
				"set security nat source rule-set BOTH-BARE to interface ge-0/0/1",
				"set security nat source rule-set BOTH-BARE rule r1 then source-nat interface",
				"set security nat source rule-set BOTH-UNIT from interface ge-0/0/0.0",
				"set security nat source rule-set BOTH-UNIT to interface ge-0/0/1.0",
				"set security nat source rule-set BOTH-UNIT rule r2 then source-nat off",
			),
			want: []string{`"BOTH-BARE"`, `"BOTH-UNIT"`, "ge-0/0/0.0", "ge-0/0/1.0", "16607"},
		},
		{
			name: "reth0 vs reth0.0",
			cmds: append(baseIfaceCmds19448(),
				"set interfaces reth0 unit 0 family inet address 10.10.0.1/24",
				"set security nat source rule-set RETH-BARE from interface reth0",
				"set security nat source rule-set RETH-BARE to zone untrust",
				"set security nat source rule-set RETH-BARE rule r1 then source-nat interface",
				"set security nat source rule-set RETH-UNIT from interface reth0.0",
				"set security nat source rule-set RETH-UNIT to zone untrust",
				"set security nat source rule-set RETH-UNIT rule r2 then source-nat off",
			),
			want: []string{`"RETH-BARE"`, `"RETH-UNIT"`, "reth0.0", "16607"},
		},
		{
			name: "unitless tunnel gr-0/0/0 vs gr-0/0/0.0",
			cmds: append(baseIfaceCmds19448(),
				"set interfaces gr-0/0/0 tunnel source 198.51.100.1",
				"set interfaces gr-0/0/0 tunnel destination 198.51.100.2",
				"set security nat source rule-set TUN-BARE from interface gr-0/0/0",
				"set security nat source rule-set TUN-BARE to zone untrust",
				"set security nat source rule-set TUN-BARE rule r1 then source-nat interface",
				"set security nat source rule-set TUN-UNIT from interface gr-0/0/0.0",
				"set security nat source rule-set TUN-UNIT to zone untrust",
				"set security nat source rule-set TUN-UNIT rule r2 then source-nat off",
			),
			want: []string{`"TUN-BARE"`, `"TUN-UNIT"`, "gr-0/0/0.0", "16607"},
		},
		{
			name:      "bound-only st0 vs st0.0",
			bindIface: true,
			cmds: append(baseIfaceCmds19448(),
				"set security ipsec vpn vpn0 bind-interface st0.0",
				"set security nat source rule-set ST-BARE from interface st0",
				"set security nat source rule-set ST-BARE to zone untrust",
				"set security nat source rule-set ST-BARE rule r1 then source-nat interface",
				"set security nat source rule-set ST-UNIT from interface st0.0",
				"set security nat source rule-set ST-UNIT to zone untrust",
				"set security nat source rule-set ST-UNIT rule r2 then source-nat off",
			),
			want: []string{`"ST-BARE"`, `"ST-UNIT"`, "st0.0", "16607"},
		},
		{
			name: "multi-value bracket list reordered bare vs unit-0",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set LIST-A from interface ge-0/0/1",
				"set security nat source rule-set LIST-A from interface ge-0/0/2",
				"set security nat source rule-set LIST-A to zone untrust",
				"set security nat source rule-set LIST-A rule r1 then source-nat interface",
				"set security nat source rule-set LIST-B from interface ge-0/0/2.0",
				"set security nat source rule-set LIST-B from interface ge-0/0/1.0",
				"set security nat source rule-set LIST-B to zone untrust",
				"set security nat source rule-set LIST-B rule r2 then source-nat off",
			),
			want: []string{`"LIST-A"`, `"LIST-B"`, "ge-0/0/1.0", "ge-0/0/2.0", "16607"},
		},
		{
			name: "multi-value alias pair collapsing to single canonical unit",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set PAIR-A from interface ge-0/0/1",
				"set security nat source rule-set PAIR-A from interface ge-0/0/1.0",
				"set security nat source rule-set PAIR-A to zone untrust",
				"set security nat source rule-set PAIR-A rule r1 then source-nat interface",
				"set security nat source rule-set SINGLE-B from interface ge-0/0/1.0",
				"set security nat source rule-set SINGLE-B to zone untrust",
				"set security nat source rule-set SINGLE-B rule r2 then source-nat off",
			),
			want: []string{`"PAIR-A"`, `"SINGLE-B"`, "ge-0/0/1.0", "16607"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var tree *ConfigTree
			if tc.bindIface {
				tree = buildBindIfaceTree(t, tc.cmds...)
			} else {
				tree = buildTree(t, tc.cmds)
			}
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("strict CompileConfig must reject canonicalized duplicate source-NAT context")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Fatalf("error should mention %q, got: %v", w, err)
				}
			}
		})
	}
}

func TestSourceNATDuplicateContextCanonicalInterfaceApplyGroups19448(t *testing.T) {
	t.Run("scope inherited via apply-groups collides with inline unit-0", func(t *testing.T) {
		cfgText := `groups {
    NAT-SCOPES {
        security {
            nat {
                source {
                    rule-set A {
                        from interface ge-0/0/1;
                        to zone untrust;
                    }
                }
            }
        }
    }
}
interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet { address 10.0.1.1/24; }
        }
    }
}
security {
    zones {
        security-zone untrust {
            interfaces { ge-0/0/1.0; }
        }
    }
    nat {
        source {
            rule-set A {
                rule R1 { then { source-nat { interface; } } }
            }
            rule-set B {
                from interface ge-0/0/1.0;
                to zone untrust;
                rule R2 { then { source-nat { off; } } }
            }
        }
    }
}
apply-groups NAT-SCOPES;`
		_, err := CompileConfig(parseHierText(t, cfgText))
		if err == nil {
			t.Fatal("apply-groups bare scope colliding with inline unit-0 scope must reject")
		}
		for _, want := range []string{`"A"`, `"B"`, "ge-0/0/1.0", "16607"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error should mention %q, got: %v", want, err)
			}
		}
	})

	t.Run("interface unit 0 inherited via apply-groups enables bare fold collision", func(t *testing.T) {
		cfgText := `groups {
    IFACES {
        interfaces {
            ge-0/0/1 {
                unit 0 {
                    family inet { address 10.0.1.1/24; }
                }
            }
        }
    }
}
security {
    zones {
        security-zone untrust {
            interfaces { ge-0/0/1.0; }
        }
    }
    nat {
        source {
            rule-set A {
                from interface ge-0/0/1;
                to zone untrust;
                rule R1 { then { source-nat { interface; } } }
            }
            rule-set B {
                from interface ge-0/0/1.0;
                to zone untrust;
                rule R2 { then { source-nat { off; } } }
            }
        }
    }
}
apply-groups IFACES;`
		_, err := CompileConfig(parseHierText(t, cfgText))
		if err == nil {
			t.Fatal("bare scope folding via apply-groups interface must reject duplicate context")
		}
		for _, want := range []string{`"A"`, `"B"`, "ge-0/0/1.0", "16607"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error should mention %q, got: %v", want, err)
			}
		}
	})
}

func TestSourceNATDuplicateContextCanonicalInterfaceInactive19448(t *testing.T) {
	t.Run("inactive colliding rule-set is excluded", func(t *testing.T) {
		cfgText := `interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet { address 10.0.1.1/24; }
        }
    }
}
security {
    zones {
        security-zone untrust {
            interfaces { ge-0/0/1.0; }
        }
    }
    nat {
        source {
            rule-set ACTIVE {
                from interface ge-0/0/1;
                to zone untrust;
                rule R1 { then { source-nat { interface; } } }
            }
            inactive: rule-set DORMANT {
                from interface ge-0/0/1.0;
                to zone untrust;
                rule R2 { then { source-nat { off; } } }
            }
        }
    }
}`
		if _, err := CompileConfig(parseHierText(t, cfgText)); err != nil {
			t.Fatalf("inactive rule-set must not trigger duplicate context reject, got: %v", err)
		}
	})

	t.Run("inactive sibling unit leaves unit 0 sole active unit so bare folds and collides", func(t *testing.T) {
		cfgText := `interfaces {
    ge-0/0/1 {
        vlan-tagging;
        unit 0 {
            family inet { address 10.0.1.1/24; }
        }
        inactive: unit 1 {
            vlan-id 10;
            family inet { address 10.0.2.1/24; }
        }
    }
}
security {
    zones {
        security-zone untrust {
            interfaces { ge-0/0/1.0; }
        }
    }
    nat {
        source {
            rule-set A {
                from interface ge-0/0/1;
                to zone untrust;
                rule R1 { then { source-nat { interface; } } }
            }
            rule-set B {
                from interface ge-0/0/1.0;
                to zone untrust;
                rule R2 { then { source-nat { off; } } }
            }
        }
    }
}`
		_, err := CompileConfig(parseHierText(t, cfgText))
		if err == nil {
			t.Fatal("when sibling unit is inactive, bare ge-0/0/1 folds to ge-0/0/1.0 and must reject")
		}
		if !strings.Contains(err.Error(), "16607") {
			t.Fatalf("expected #16607 duplicate-context error, got: %v", err)
		}
	})
}

func TestSourceNATDuplicateContextCanonicalInterfaceLenientNoDoubleWarn19448(t *testing.T) {
	t.Run("canonicalized collision warns once and keeps both rule-sets", func(t *testing.T) {
		cmds := append(baseIfaceCmds19448(),
			"set security nat source rule-set CATCHALL from interface ge-0/0/1",
			"set security nat source rule-set CATCHALL to zone untrust",
			"set security nat source rule-set CATCHALL rule NAT-ALL then source-nat interface",
			"set security nat source rule-set EXEMPT from interface ge-0/0/1.0",
			"set security nat source rule-set EXEMPT to zone untrust",
			"set security nat source rule-set EXEMPT rule NO-NAT then source-nat off",
		)
		cfg, err := CompileConfigLenient(buildTree(t, cmds))
		if err != nil {
			t.Fatalf("lenient must not hard-fail, got: %v", err)
		}
		count := 0
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "16607") && strings.Contains(w, "CATCHALL") && strings.Contains(w, "EXEMPT") {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("want exactly 1 #16607 warning for CATCHALL/EXEMPT, got %d; warnings=%v", count, cfg.Warnings)
		}
		if len(cfg.Security.NAT.Source) != 2 {
			t.Fatalf("lenient must keep both rule-sets, got %d", len(cfg.Security.NAT.Source))
		}
	})

	t.Run("raw-equal bare duplicate warns once not twice", func(t *testing.T) {
		cmds := append(baseIfaceCmds19448(),
			"set security nat source rule-set A from interface ge-0/0/1",
			"set security nat source rule-set A to zone untrust",
			"set security nat source rule-set A rule r1 then source-nat interface",
			"set security nat source rule-set B from interface ge-0/0/1",
			"set security nat source rule-set B to zone untrust",
			"set security nat source rule-set B rule r2 then source-nat off",
		)
		cfg, err := CompileConfigLenient(buildTree(t, cmds))
		if err != nil {
			t.Fatalf("lenient must not hard-fail, got: %v", err)
		}
		count := 0
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "16607") {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("raw-equal bare duplicate must emit exactly 1 #16607 warning, got %d; warnings=%v", count, cfg.Warnings)
		}
	})

	t.Run("three-way chain reports raw pair and canonical pair without duplicates", func(t *testing.T) {
		cmds := append(baseIfaceCmds19448(),
			"set security nat source rule-set A from interface ge-0/0/1",
			"set security nat source rule-set A to zone untrust",
			"set security nat source rule-set A rule r1 then source-nat interface",
			"set security nat source rule-set B from interface ge-0/0/1",
			"set security nat source rule-set B to zone untrust",
			"set security nat source rule-set B rule r2 then source-nat pool pool1",
			"set security nat source rule-set C from interface ge-0/0/1.0",
			"set security nat source rule-set C to zone untrust",
			"set security nat source rule-set C rule r3 then source-nat off",
		)
		cfg, err := CompileConfigLenient(buildTree(t, cmds))
		if err != nil {
			t.Fatalf("lenient must not hard-fail, got: %v", err)
		}
		ab, ac := 0, 0
		for _, w := range cfg.Warnings {
			if !strings.Contains(w, "16607") {
				continue
			}
			if strings.Contains(w, `"A"`) && strings.Contains(w, `"B"`) {
				ab++
			}
			if strings.Contains(w, `"A"`) && strings.Contains(w, `"C"`) {
				ac++
			}
		}
		if ab != 1 || ac != 1 {
			t.Fatalf("want exactly 1 (A,B) and 1 (A,C) warning, got ab=%d ac=%d; warnings=%v", ab, ac, cfg.Warnings)
		}
	})
}

func TestSourceNATDuplicateContextCanonicalInterfaceControls19448(t *testing.T) {
	validCases := []struct {
		name string
		cmds []string
	}{
		{
			name: "distinct units ge-0/0/1.0 vs ge-0/0/1.100",
			cmds: append(baseIfaceCmds19448(),
				"set interfaces ge-0/0/3 vlan-tagging",
				"set interfaces ge-0/0/3 unit 0 family inet address 10.0.3.1/24",
				"set interfaces ge-0/0/3 unit 100 vlan-id 100 family inet address 10.0.100.1/24",
				"set security nat source rule-set U0 from interface ge-0/0/3.0",
				"set security nat source rule-set U0 to zone untrust",
				"set security nat source rule-set U0 rule r1 then source-nat interface",
				"set security nat source rule-set U100 from interface ge-0/0/3.100",
				"set security nat source rule-set U100 to zone untrust",
				"set security nat source rule-set U100 rule r2 then source-nat off",
			),
		},
		{
			name: "distinct bare physical interfaces ge-0/0/0 vs ge-0/0/1",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set IF0 from interface ge-0/0/0",
				"set security nat source rule-set IF0 to zone untrust",
				"set security nat source rule-set IF0 rule r1 then source-nat interface",
				"set security nat source rule-set IF1 from interface ge-0/0/1",
				"set security nat source rule-set IF1 to zone untrust",
				"set security nat source rule-set IF1 rule r2 then source-nat off",
			),
		},
		{
			name: "same interface on opposite sides (from vs to)",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set FROM-IF from interface ge-0/0/1",
				"set security nat source rule-set FROM-IF to zone untrust",
				"set security nat source rule-set FROM-IF rule r1 then source-nat interface",
				"set security nat source rule-set TO-IF from zone trust",
				"set security nat source rule-set TO-IF to interface ge-0/0/1.0",
				"set security nat source rule-set TO-IF rule r2 then source-nat off",
			),
		},
		{
			name: "same canonical from interface with distinct to zones",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set A from interface ge-0/0/1",
				"set security nat source rule-set A to zone untrust",
				"set security nat source rule-set A rule r1 then source-nat interface",
				"set security nat source rule-set B from interface ge-0/0/1.0",
				"set security nat source rule-set B to zone dmz",
				"set security nat source rule-set B rule r2 then source-nat off",
			),
		},
		{
			name: "single rule-set listing both ge-0/0/1 and ge-0/0/1.0 never self-collides",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set SOLO from interface ge-0/0/1",
				"set security nat source rule-set SOLO from interface ge-0/0/1.0",
				"set security nat source rule-set SOLO to zone untrust",
				"set security nat source rule-set SOLO rule r1 then source-nat interface",
			),
		},
		{
			name: "overlapping but not equal canonical interface scope sets (#16607 contract)",
			cmds: append(baseIfaceCmds19448(),
				"set security nat source rule-set MULTI from interface ge-0/0/1",
				"set security nat source rule-set MULTI from interface ge-0/0/2",
				"set security nat source rule-set MULTI to zone untrust",
				"set security nat source rule-set MULTI rule r1 then source-nat interface",
				"set security nat source rule-set SINGLE from interface ge-0/0/1.0",
				"set security nat source rule-set SINGLE to zone untrust",
				"set security nat source rule-set SINGLE rule r2 then source-nat off",
			),
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := CompileConfig(buildTree(t, tc.cmds)); err != nil {
				t.Fatalf("valid non-colliding config must commit, got: %v", err)
			}
		})
	}

	t.Run("multi-unit bare ref stays bare and does not falsely trigger #16607", func(t *testing.T) {
		cmds := append(baseIfaceCmds19448(),
			"set interfaces ge-0/0/7 vlan-tagging",
			"set interfaces ge-0/0/7 unit 0 family inet address 10.0.7.1/24",
			"set interfaces ge-0/0/7 unit 1 vlan-id 10 family inet address 10.0.8.1/24",
			"set security nat source rule-set BARE from interface ge-0/0/7",
			"set security nat source rule-set BARE to zone untrust",
			"set security nat source rule-set BARE rule r1 then source-nat interface",
			"set security nat source rule-set UNIT0 from interface ge-0/0/7.0",
			"set security nat source rule-set UNIT0 to zone untrust",
			"set security nat source rule-set UNIT0 rule r2 then source-nat off",
		)
		_, err := CompileConfig(buildTree(t, cmds))
		if err == nil || !strings.Contains(err.Error(), `source-nat rule-set "BARE": from interface "ge-0/0/7" not defined`) {
			t.Fatalf("multi-unit bare ref must fail with #15278 undefined-scope diagnostic, not #16607; got: %v", err)
		}
		cfg, err := CompileConfigLenient(buildTree(t, cmds))
		if err != nil {
			t.Fatalf("lenient must not hard-fail: %v", err)
		}
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "16607") {
				t.Fatalf("multi-unit bare ref must not fold to .0 or warn #16607; warnings=%v", cfg.Warnings)
			}
		}
	})
}

func TestSourceNATDuplicateContextCanonicalInterfacePeerEffective19448(t *testing.T) {
	cfgText := `groups {
    node0 {
        interfaces {
            ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
            ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
        }
        security {
            zones {
                security-zone untrust {
                    interfaces { ge-0/0/1.0; ge-0/0/2.0; }
                }
            }
            nat {
                source {
                    rule-set A {
                        from interface ge-0/0/1;
                        to zone untrust;
                        rule R1 { then { source-nat { interface; } } }
                    }
                    rule-set B {
                        from interface ge-0/0/2;
                        to zone untrust;
                        rule R2 { then { source-nat { off; } } }
                    }
                }
            }
        }
    }
    node1 {
        interfaces {
            ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
        }
        security {
            zones {
                security-zone untrust {
                    interfaces { ge-0/0/1.0; }
                }
            }
            nat {
                source {
                    rule-set A {
                        from interface ge-0/0/1;
                        to zone untrust;
                        rule R1 { then { source-nat { interface; } } }
                    }
                    rule-set B {
                        from interface ge-0/0/1.0;
                        to zone untrust;
                        rule R2 { then { source-nat { off; } } }
                    }
                }
            }
        }
    }
}
apply-groups "${node}";`

	tree := parseHierText(t, cfgText)
	if _, err := CompileConfigForNode(tree, 0); err != nil {
		t.Fatalf("node0 view has distinct contexts and must compile, got: %v", err)
	}
	if _, err := CompileConfigForNode(tree, 1); err == nil || !strings.Contains(err.Error(), "16607") {
		t.Fatalf("node1 view has canonicalized duplicate context and must reject with #16607, got: %v", err)
	}
	if err := ValidatePeerEffectiveStrict(tree, 0); err == nil || !strings.Contains(err.Error(), "16607") {
		t.Fatalf("ValidatePeerEffectiveStrict(node0) must reject node1 canonicalized duplicate context, got: %v", err)
	}
}
