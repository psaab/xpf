package config

import (
	"strings"
	"testing"
)

// #19260: validateRethMultiChildAST (#16586) left ExpandRanges off when
// calling effectiveNodeViews and did not skip the macro stanza
// "interface-range" in View 1 (collectRethMembersAST). As a result:
//   - a reth LAG declared via `interfaces interface-range` (member or
//     member-range, inline or group-inherited) committed strict-clean;
//   - a hierarchical `interface-range` stanza leaked a phantom
//     "interface-range" child into View 1's unknown-slot (-1) bucket.
//
// FAIL-ON-REVERT: reverting ExpandRanges: true (or Fallback: true) in
// validateRethMultiChildAST makes the reject subtests compile clean;
// reverting the "interface-range" skip in collectRethMembersAST makes
// no-phantom-interface-range-member-view1 fail with a bogus diagnostic
// naming "interface-range".

const rethLAGHierBase19260 = `
chassis {
    cluster {
        cluster-id 1;
        control-interface em0;
        peer-address 10.99.0.2;
        authentication-key test-cluster-psk-19260;
        reth-count 2;
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}
interfaces {
    reth1 {
        redundant-ether-options {
            redundancy-group 1;
        }
        unit 0 {
            family inet {
                address 10.0.61.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                reth1.0;
            }
        }
    }
}
`

func TestRethLAGInterfaceRangeRejected19260(t *testing.T) {
	cases := []struct {
		name    string
		treeFn  func(t *testing.T) *ConfigTree
		wantSub []string
	}{
		{
			name: "flat-member-same-node",
			treeFn: func(t *testing.T) *ConfigTree {
				return buildTree(t, rethLAGLines(
					"set interfaces interface-range reth1-links member ge-0/0/1",
					"set interfaces interface-range reth1-links member ge-0/0/2",
					"set interfaces interface-range reth1-links gigether-options redundant-parent reth1",
				))
			},
			wantSub: []string{"reth1", "node 0", "ge-0/0/1", "ge-0/0/2", "#16586"},
		},
		{
			name: "hier-member-same-node",
			treeFn: func(t *testing.T) *ConfigTree {
				return hierTree(t, rethLAGHierBase19260+`
interfaces {
    interface-range reth1-links {
        member ge-0/0/1;
        member ge-0/0/2;
        gigether-options {
            redundant-parent reth1;
        }
    }
}
`)
			},
			wantSub: []string{"reth1", "node 0", "ge-0/0/1", "ge-0/0/2", "#16586"},
		},
		{
			name: "flat-member-range-same-node",
			treeFn: func(t *testing.T) *ConfigTree {
				return buildTree(t, rethLAGLines(
					"set interfaces interface-range reth1-links member-range ge-0/0/1 to ge-0/0/2",
					"set interfaces interface-range reth1-links gigether-options redundant-parent reth1",
				))
			},
			wantSub: []string{"reth1", "node 0", "ge-0/0/1", "ge-0/0/2", "#16586"},
		},
		{
			name: "hier-member-range-same-node-node1",
			treeFn: func(t *testing.T) *ConfigTree {
				return hierTree(t, rethLAGHierBase19260+`
interfaces {
    interface-range reth1-links {
        member-range ge-7/0/1 to ge-7/0/3;
        gigether-options {
            redundant-parent reth1;
        }
    }
}
`)
			},
			wantSub: []string{"reth1", "node 1", "ge-7/0/2", "ge-7/0/3", "#16586"},
		},
		{
			name: "explicit-plus-range-same-node-flat",
			treeFn: func(t *testing.T) *ConfigTree {
				return buildTree(t, rethLAGLines(
					"set interfaces ge-0/0/1 gigether-options redundant-parent reth1",
					"set interfaces interface-range reth1-extra member ge-0/0/2",
					"set interfaces interface-range reth1-extra gigether-options redundant-parent reth1",
				))
			},
			wantSub: []string{"reth1", "node 0", "ge-0/0/1", "ge-0/0/2", "#16586"},
		},
		{
			name: "explicit-plus-range-same-node-hier",
			treeFn: func(t *testing.T) *ConfigTree {
				return hierTree(t, rethLAGHierBase19260+`
interfaces {
    ge-0/0/1 {
        gigether-options {
            redundant-parent reth1;
        }
    }
    interface-range reth1-extra {
        member ge-0/0/2;
        gigether-options {
            redundant-parent reth1;
        }
    }
}
`)
			},
			wantSub: []string{"reth1", "node 0", "ge-0/0/1", "ge-0/0/2", "#16586"},
		},
		{
			name: "apply-groups-plain-interface-range",
			treeFn: func(t *testing.T) *ConfigTree {
				return hierTree(t, rethLAGHierBase19260+`
groups {
    reth-members {
        interfaces {
            interface-range reth1-links {
                member ge-0/0/1;
                member ge-0/0/2;
                gigether-options {
                    redundant-parent reth1;
                }
            }
        }
    }
}
apply-groups reth-members;
`)
			},
			wantSub: []string{"reth1", "node 0", "ge-0/0/1", "ge-0/0/2", "#16586"},
		},
		{
			name: "literal-node-group-fallback-interface-range",
			treeFn: func(t *testing.T) *ConfigTree {
				return hierTree(t, litNodePrefix17222+rethLAGHierBase19260+`
interfaces {
    interface-range reth1-links {
        member ge-0/0/1;
        member ge-0/0/2;
        gigether-options {
            redundant-parent reth1;
        }
    }
}
`)
			},
			wantSub: []string{"reth1", "node 0", "ge-0/0/1", "ge-0/0/2", "#16586"},
		},
		{
			name: "literal-node-group-body-interface-range",
			treeFn: func(t *testing.T) *ConfigTree {
				return hierTree(t, rethLAGHierBase19260+`
groups {
    "${node}" {
        interfaces {
            interface-range reth1-links {
                member ge-0/0/1;
                member ge-0/0/2;
                gigether-options {
                    redundant-parent reth1;
                }
            }
        }
    }
}
apply-groups "${node}";
`)
			},
			wantSub: []string{"reth1", "node 0", "ge-0/0/1", "ge-0/0/2", "#16586"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := CompileConfig(tc.treeFn(t))
			if err == nil {
				t.Fatalf("expected strict reject of range-declared reth LAG, got nil (cfg=%v)", cfg != nil)
			}
			for _, sub := range tc.wantSub {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q missing %q", err.Error(), sub)
				}
			}
			if strings.Contains(err.Error(), "interface-range") {
				t.Errorf("error %q must name concrete members, not phantom interface-range", err.Error())
			}

			lcfg, lerr := CompileConfigLenient(tc.treeFn(t))
			if lerr != nil {
				t.Fatalf("lenient compile must not reject (no-brick), got %v", lerr)
			}
			if got := countRethLAGWarnings19260(lcfg.Warnings); got != 1 {
				t.Errorf("lenient #16586 warning count = %d, want 1; warnings=%v", got, lcfg.Warnings)
			}
			joined := strings.Join(lcfg.Warnings, "\n")
			for _, sub := range tc.wantSub {
				if !strings.Contains(joined, sub) {
					t.Errorf("lenient warnings missing %q; warnings=%v", sub, lcfg.Warnings)
				}
			}
			if strings.Contains(joined, "interface-range") {
				t.Errorf("lenient warnings must not name phantom interface-range; warnings=%v", lcfg.Warnings)
			}
		})
	}
}

func countRethLAGWarnings19260(warnings []string) int {
	n := 0
	for _, w := range warnings {
		if strings.Contains(w, "#16586") {
			n++
		}
	}
	return n
}

func TestRethLAGInterfaceRangeGroupedPerNodeHASymmetry19260(t *testing.T) {
	src := rethLAGHierBase19260 + `
groups {
    node0 {
        chassis {
            cluster {
                node 0;
            }
        }
        interfaces {
            interface-range reth1-links {
                member ge-0/0/1;
                gigether-options {
                    redundant-parent reth1;
                }
            }
        }
    }
    node1 {
        chassis {
            cluster {
                node 1;
            }
        }
        interfaces {
            interface-range reth1-links {
                member-range ge-7/0/1 to ge-7/0/2;
                gigether-options {
                    redundant-parent reth1;
                }
            }
        }
    }
}
apply-groups "${node}";
`
	wantSub := []string{"reth1", "node 1", "ge-7/0/1", "ge-7/0/2", "#16586"}

	if _, err := CompileConfig(hierTree(t, src)); err == nil {
		t.Fatal("generic CompileConfig accepted peer-node interface-range reth LAG")
	} else {
		for _, sub := range wantSub {
			if !strings.Contains(err.Error(), sub) {
				t.Errorf("generic error %q missing %q", err.Error(), sub)
			}
		}
		if strings.Contains(err.Error(), "interface-range") {
			t.Errorf("generic error %q must not name phantom interface-range", err.Error())
		}
	}

	for _, nid := range []int{0, 1} {
		if _, err := CompileConfigForNode(hierTree(t, src), nid); err == nil {
			t.Fatalf("CompileConfigForNode(%d) accepted peer-node interface-range reth LAG", nid)
		} else {
			for _, sub := range wantSub {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("node %d error %q missing %q", nid, err.Error(), sub)
				}
			}
			if strings.Contains(err.Error(), "interface-range") {
				t.Errorf("node %d error %q must not name phantom interface-range", nid, err.Error())
			}
		}

		lcfg, lerr := CompileConfigForNodeLenient(hierTree(t, src), nid)
		if lerr != nil {
			t.Fatalf("CompileConfigForNodeLenient(%d) bricked: %v", nid, lerr)
		}
		if got := countRethLAGWarnings19260(lcfg.Warnings); got != 1 {
			t.Errorf("node %d lenient #16586 warning count = %d, want 1; warnings=%v", nid, got, lcfg.Warnings)
		}
		joined := strings.Join(lcfg.Warnings, "\n")
		for _, sub := range wantSub {
			if !strings.Contains(joined, sub) {
				t.Errorf("node %d lenient warnings missing %q; warnings=%v", nid, sub, lcfg.Warnings)
			}
		}
		if strings.Contains(joined, "interface-range") {
			t.Errorf("node %d lenient warnings must not name phantom interface-range; warnings=%v", nid, lcfg.Warnings)
		}
	}
}

// TestRethLAGInterfaceRangeUnrelatedInterfaceError19260 pins that
// collectExpandedRethMembers compiles each expanded view with
// lenientCompileOpts(), so an unrelated interface error (such as
// invalid speed 999g on another port) cannot abort the view and
// silently drop #16586 lenient warnings or fail open on strict
// node0/generic commits when the peer group carries both defects.
func TestRethLAGInterfaceRangeUnrelatedInterfaceError19260(t *testing.T) {
	t.Run("lenient-retains-warning-with-invalid-speed", func(t *testing.T) {
		lines := rethLAGLines(
			"set interfaces ge-0/0/5 speed 999g",
			"set interfaces interface-range reth1-links member ge-0/0/1",
			"set interfaces interface-range reth1-links member ge-0/0/2",
			"set interfaces interface-range reth1-links gigether-options redundant-parent reth1",
		)
		lcfg, err := CompileConfigLenient(buildTree(t, lines))
		if err != nil {
			t.Fatalf("CompileConfigLenient must not brick, got %v", err)
		}
		if got := countRethLAGWarnings19260(lcfg.Warnings); got != 1 {
			t.Fatalf("lenient #16586 warning count = %d, want 1; warnings=%v", got, lcfg.Warnings)
		}
		joined := strings.Join(lcfg.Warnings, "\n")
		for _, sub := range []string{"reth1", "node 0", "ge-0/0/1", "ge-0/0/2", "#16586"} {
			if !strings.Contains(joined, sub) {
				t.Errorf("lenient warnings missing %q; warnings=%v", sub, lcfg.Warnings)
			}
		}
		if strings.Contains(joined, "interface-range") {
			t.Errorf("lenient warnings must not name phantom interface-range; warnings=%v", lcfg.Warnings)
		}
	})

	t.Run("strict-ha-symmetry-peer-invalid-speed-cannot-mask-range-lag", func(t *testing.T) {
		src := rethLAGHierBase19260 + `
groups {
    node0 {
        chassis { cluster { node 0; } }
        interfaces {
            interface-range reth1-links {
                member ge-0/0/1;
                gigether-options { redundant-parent reth1; }
            }
        }
    }
    node1 {
        chassis { cluster { node 1; } }
        interfaces {
            ge-7/0/5 {
                speed 999g;
            }
            interface-range reth1-links {
                member-range ge-7/0/1 to ge-7/0/2;
                gigether-options { redundant-parent reth1; }
            }
        }
    }
}
apply-groups "${node}";
`
		wantSub := []string{"reth1", "node 1", "ge-7/0/1", "ge-7/0/2", "#16586"}
		for _, tc := range []struct {
			name string
			fn   func(*ConfigTree) (*Config, error)
		}{
			{"generic", CompileConfig},
			{"node0", func(tr *ConfigTree) (*Config, error) { return CompileConfigForNode(tr, 0) }},
		} {
			if _, err := tc.fn(hierTree(t, src)); err == nil {
				t.Fatalf("%s strict compile failed open when peer node1 had invalid speed + range reth LAG", tc.name)
			} else {
				for _, sub := range wantSub {
					if !strings.Contains(err.Error(), sub) {
						t.Errorf("%s error %q missing %q", tc.name, err.Error(), sub)
					}
				}
				if strings.Contains(err.Error(), "interface-range") {
					t.Errorf("%s error %q must not name phantom interface-range", tc.name, err.Error())
				}
			}
		}
		lcfg, lerr := CompileConfigForNodeLenient(hierTree(t, src), 0)
		if lerr != nil {
			t.Fatalf("node0 lenient compile bricked: %v", lerr)
		}
		if got := countRethLAGWarnings19260(lcfg.Warnings); got != 1 {
			t.Fatalf("node0 lenient #16586 warning count = %d, want 1; warnings=%v", got, lcfg.Warnings)
		}
	})
}

func TestRethLAGInterfaceRangeAllowedControls19260(t *testing.T) {
	t.Run("cross-node-ha-pair-flat", func(t *testing.T) {
		lines := rethLAGLines(
			"set interfaces interface-range reth1-ha member ge-0/0/1",
			"set interfaces interface-range reth1-ha member ge-7/0/1",
			"set interfaces interface-range reth1-ha gigether-options redundant-parent reth1",
		)
		cfg, err := CompileConfig(buildTree(t, lines))
		if err != nil {
			t.Fatalf("valid cross-node HA pair via interface-range must commit, got %v", err)
		}
		if strings.Contains(strings.Join(cfg.Warnings, "\n"), "#16586") {
			t.Fatalf("valid cross-node HA pair must not emit #16586 warning; warnings=%v", cfg.Warnings)
		}
		if got := cfg.Interfaces.Interfaces["ge-0/0/1"].RedundantParent; got != "reth1" {
			t.Fatalf("ge-0/0/1 RedundantParent = %q, want reth1", got)
		}
		if got := cfg.Interfaces.Interfaces["ge-7/0/1"].RedundantParent; got != "reth1" {
			t.Fatalf("ge-7/0/1 RedundantParent = %q, want reth1", got)
		}
	})

	t.Run("cross-node-ha-pair-hier", func(t *testing.T) {
		src := rethLAGHierBase19260 + `
interfaces {
    interface-range reth1-ha {
        member ge-0/0/1;
        member ge-7/0/1;
        gigether-options {
            redundant-parent reth1;
        }
    }
}
`
		cfg, err := CompileConfig(hierTree(t, src))
		if err != nil {
			t.Fatalf("valid hier cross-node HA pair via interface-range must commit, got %v", err)
		}
		if strings.Contains(strings.Join(cfg.Warnings, "\n"), "#16586") {
			t.Fatalf("valid hier cross-node HA pair must not emit #16586 warning; warnings=%v", cfg.Warnings)
		}
		if got := cfg.Interfaces.Interfaces["ge-0/0/1"].RedundantParent; got != "reth1" {
			t.Fatalf("ge-0/0/1 RedundantParent = %q, want reth1", got)
		}
		if got := cfg.Interfaces.Interfaces["ge-7/0/1"].RedundantParent; got != "reth1" {
			t.Fatalf("ge-7/0/1 RedundantParent = %q, want reth1", got)
		}
	})

	t.Run("grouped-per-node-valid-1plus1", func(t *testing.T) {
		src := rethLAGHierBase19260 + `
groups {
    node0 {
        chassis { cluster { node 0; } }
        interfaces {
            interface-range reth1-links {
                member ge-0/0/1;
                gigether-options { redundant-parent reth1; }
            }
        }
    }
    node1 {
        chassis { cluster { node 1; } }
        interfaces {
            interface-range reth1-links {
                member ge-7/0/1;
                gigether-options { redundant-parent reth1; }
            }
        }
    }
}
apply-groups "${node}";
`
		wantMember := map[int]string{0: "ge-0/0/1", 1: "ge-7/0/1"}
		for _, nid := range []int{0, 1} {
			cfg, err := CompileConfigForNode(hierTree(t, src), nid)
			if err != nil {
				t.Fatalf("valid grouped 1+1 interface-range node %d must commit, got %v", nid, err)
			}
			if strings.Contains(strings.Join(cfg.Warnings, "\n"), "#16586") {
				t.Fatalf("valid grouped 1+1 node %d must not carry #16586; warnings=%v", nid, cfg.Warnings)
			}
			m := wantMember[nid]
			if ifc := cfg.Interfaces.Interfaces[m]; ifc == nil || ifc.RedundantParent != "reth1" {
				t.Fatalf("node %d %s RedundantParent = %v, want reth1", nid, m, ifc)
			}
		}
	})

	t.Run("inactive-interface-range", func(t *testing.T) {
		src := rethLAGHierBase19260 + `
interfaces {
    inactive: interface-range reth1-disabled {
        member ge-0/0/1;
        member ge-0/0/2;
        gigether-options {
            redundant-parent reth1;
        }
    }
    ge-0/0/1 {
        gigether-options {
            redundant-parent reth1;
        }
    }
}
`
		cfg, err := CompileConfig(hierTree(t, src))
		if err != nil {
			t.Fatalf("inactive interface-range must not trigger #16586, got %v", err)
		}
		if strings.Contains(strings.Join(cfg.Warnings, "\n"), "#16586") {
			t.Fatalf("inactive interface-range must not emit #16586 warning; warnings=%v", cfg.Warnings)
		}
		if got := cfg.Interfaces.Interfaces["ge-0/0/1"].RedundantParent; got != "reth1" {
			t.Fatalf("ge-0/0/1 RedundantParent = %q, want reth1", got)
		}
		if ifc := cfg.Interfaces.Interfaces["ge-0/0/2"]; ifc != nil && ifc.RedundantParent != "" {
			t.Fatalf("inactive range member ge-0/0/2 must not bind to reth, got %q", ifc.RedundantParent)
		}
	})

	t.Run("inactive-member-in-interface-range", func(t *testing.T) {
		src := rethLAGHierBase19260 + `
interfaces {
    interface-range reth1-links {
        member ge-0/0/1;
        inactive: member ge-0/0/2;
        gigether-options {
            redundant-parent reth1;
        }
    }
}
`
		cfg, err := CompileConfig(hierTree(t, src))
		if err != nil {
			t.Fatalf("inactive member in interface-range must not trigger #16586, got %v", err)
		}
		if strings.Contains(strings.Join(cfg.Warnings, "\n"), "#16586") {
			t.Fatalf("inactive member must not emit #16586 warning; warnings=%v", cfg.Warnings)
		}
		if got := cfg.Interfaces.Interfaces["ge-0/0/1"].RedundantParent; got != "reth1" {
			t.Fatalf("ge-0/0/1 RedundantParent = %q, want reth1", got)
		}
		if ifc := cfg.Interfaces.Interfaces["ge-0/0/2"]; ifc != nil && ifc.RedundantParent != "" {
			t.Fatalf("inactive member ge-0/0/2 must not bind to reth, got %q", ifc.RedundantParent)
		}
	})

	t.Run("apply-groups-except-excludes-range", func(t *testing.T) {
		src := rethLAGHierBase19260 + `
groups {
    reth-lag-group {
        interfaces {
            interface-range reth1-links {
                member ge-0/0/1;
                member ge-0/0/2;
                gigether-options {
                    redundant-parent reth1;
                }
            }
        }
    }
}
apply-groups reth-lag-group;
interfaces {
    apply-groups-except reth-lag-group;
    ge-0/0/1 {
        gigether-options {
            redundant-parent reth1;
        }
    }
}
`
		cfg, err := CompileConfig(hierTree(t, src))
		if err != nil {
			t.Fatalf("apply-groups-except excluding range group must commit, got %v", err)
		}
		if strings.Contains(strings.Join(cfg.Warnings, "\n"), "#16586") {
			t.Fatalf("apply-groups-except must not emit #16586 warning; warnings=%v", cfg.Warnings)
		}
		if got := cfg.Interfaces.Interfaces["ge-0/0/1"].RedundantParent; got != "reth1" {
			t.Fatalf("ge-0/0/1 RedundantParent = %q, want reth1", got)
		}
		if ifc := cfg.Interfaces.Interfaces["ge-0/0/2"]; ifc != nil && ifc.RedundantParent != "" {
			t.Fatalf("excluded group member ge-0/0/2 must not bind to reth, got %q", ifc.RedundantParent)
		}
	})

	t.Run("member-overrides-redundant-parent-flat", func(t *testing.T) {
		lines := rethLAGLines(
			"set interfaces reth0 redundant-ether-options redundancy-group 1",
			"set interfaces reth0 unit 0 family inet address 10.0.60.1/24",
			"set security zones security-zone trust interfaces reth0.0",
			"set interfaces interface-range reth-shared member ge-0/0/1",
			"set interfaces interface-range reth-shared member ge-0/0/2",
			"set interfaces interface-range reth-shared gigether-options redundant-parent reth1",
			"set interfaces ge-0/0/2 gigether-options redundant-parent reth0",
		)
		cfg, err := CompileConfig(buildTree(t, lines))
		if err != nil {
			t.Fatalf("member overriding redundant-parent to reth0 must commit, got %v", err)
		}
		if strings.Contains(strings.Join(cfg.Warnings, "\n"), "#16586") {
			t.Fatalf("overridden member must not carry #16586 warning; warnings=%v", cfg.Warnings)
		}
		if got := cfg.Interfaces.Interfaces["ge-0/0/1"].RedundantParent; got != "reth1" {
			t.Fatalf("ge-0/0/1 RedundantParent = %q, want reth1", got)
		}
		if got := cfg.Interfaces.Interfaces["ge-0/0/2"].RedundantParent; got != "reth0" {
			t.Fatalf("ge-0/0/2 RedundantParent = %q, want reth0", got)
		}
	})

	t.Run("member-overrides-redundant-parent-hier", func(t *testing.T) {
		src := rethLAGHierBase19260 + `
interfaces {
    reth0 {
        redundant-ether-options {
            redundancy-group 1;
        }
        unit 0 {
            family inet {
                address 10.0.60.1/24;
            }
        }
    }
    interface-range reth-shared {
        member ge-0/0/1;
        member ge-0/0/2;
        gigether-options {
            redundant-parent reth1;
        }
    }
    ge-0/0/2 {
        gigether-options {
            redundant-parent reth0;
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                reth0.0;
            }
        }
    }
}
`
		cfg, err := CompileConfig(hierTree(t, src))
		if err != nil {
			t.Fatalf("hier member overriding redundant-parent to reth0 must commit, got %v", err)
		}
		if strings.Contains(strings.Join(cfg.Warnings, "\n"), "#16586") {
			t.Fatalf("hier overridden member must not carry #16586 warning; warnings=%v", cfg.Warnings)
		}
		if got := cfg.Interfaces.Interfaces["ge-0/0/1"].RedundantParent; got != "reth1" {
			t.Fatalf("ge-0/0/1 RedundantParent = %q, want reth1", got)
		}
		if got := cfg.Interfaces.Interfaces["ge-0/0/2"].RedundantParent; got != "reth0" {
			t.Fatalf("ge-0/0/2 RedundantParent = %q, want reth0", got)
		}
	})

	t.Run("no-phantom-interface-range-member-view1", func(t *testing.T) {
		// Regression guard for View 1 (collectRethMembersAST):
		// without skipping child.Keys[0] == "interface-range", a
		// hierarchical interface-range carrying redundant-parent registers
		// a phantom "interface-range" child in the unknown-slot (-1) bucket
		// and falsely collides with an unslotted interface like eth0 even
		// though the range's real member (ge-0/0/1) belongs to node 0.
		src := rethLAGHierBase19260 + `
interfaces {
    interface-range reth1-node0 {
        member ge-0/0/1;
        gigether-options {
            redundant-parent reth1;
        }
    }
    eth0 {
        gigether-options {
            redundant-parent reth1;
        }
    }
}
`
		warnings, err := validateRethMultiChildAST(hierTree(t, src).cloneForExpansion(), false)
		if err != nil {
			t.Fatalf("valid single node0 range member + single unslotted member must not trigger phantom interface-range error: %v", err)
		}
		if len(warnings) != 0 {
			t.Fatalf("expected no warnings, got %v", warnings)
		}
		cfg, cerr := CompileConfig(hierTree(t, src))
		if cerr != nil {
			t.Fatalf("CompileConfig must accept single node0 range member + single unslotted eth0, got %v", cerr)
		}
		if strings.Contains(strings.Join(cfg.Warnings, "\n"), "#16586") {
			t.Fatalf("unexpected #16586 warning: %v", cfg.Warnings)
		}
	})
}
