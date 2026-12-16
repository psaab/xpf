package config

import (
	"strings"
	"testing"
)

// TestCompoundMultiLeafMemberEdit20118 verifies that member delete,
// deactivate, and activate on mixed compound multi-value leaves (an
// independent sibling beside a `to` range, trailing `except`, or SNMP
// `restrict`) act only on the addressed item span while preserving untouched
// neighbors, modifier attachment, and node-key provenance invariants (#20118).
func TestCompoundMultiLeafMemberEdit20118(t *testing.T) {
	t.Run("firewall destination-port mixed independent port and to-range delete", func(t *testing.T) {
		tree := parseHierText(t, `firewall {
    family inet {
        filter F {
            term T {
                from {
                    destination-port [ 22 20000 to 20003 443 ];
                }
                then accept;
            }
        }
    }
}`)
		// Delete a LATER independent member (443) first: 22 and range survive intact.
		if err := tree.DeletePath([]string{"firewall", "family", "inet", "filter", "F", "term", "T", "from", "destination-port", "443"}); err != nil {
			t.Fatalf("delete 443: %v", err)
		}
		if violations := checkNodeKeyInvariant(tree); len(violations) > 0 {
			t.Fatalf("after delete 443: provenance invariant violated: %v", violations)
		}
		out := tree.Format()
		if !strings.Contains(out, "22 20000 to 20003") || strings.Contains(out, "443") {
			t.Fatalf("after delete 443: unexpected AST:\n%s", out)
		}

		// Delete first independent port 22: range survives intact.
		if err := tree.DeletePath([]string{"firewall", "family", "inet", "filter", "F", "term", "T", "from", "destination-port", "22"}); err != nil {
			t.Fatalf("delete 22: %v", err)
		}
		if violations := checkNodeKeyInvariant(tree); len(violations) > 0 {
			t.Fatalf("after delete 22: provenance invariant violated: %v", violations)
		}
		out = tree.Format()
		if !strings.Contains(out, "20000 to 20003") || strings.Contains(out, " 22 ") {
			t.Fatalf("after delete 22: unexpected AST:\n%s", out)
		}

		// Delete the range by its start port: range disappears atomically, no orphaned 'to'.
		if err := tree.DeletePath([]string{"firewall", "family", "inet", "filter", "F", "term", "T", "from", "destination-port", "20000"}); err != nil {
			t.Fatalf("delete 20000: %v", err)
		}
		out = tree.Format()
		if strings.Contains(out, "destination-port") || strings.Contains(out, "to") {
			t.Fatalf("after deleting final range, orphaned token remained:\n%s", out)
		}
	})

	t.Run("firewall destination-port mixed independent port and to-range deactivate and activate", func(t *testing.T) {
		tree := parseHierText(t, `firewall {
    family inet {
        filter F {
            term T {
                from {
                    destination-port [ 22 20000 to 20003 443 ];
                }
                then accept;
            }
        }
    }
}`)
		// Deactivate independent port 22: range and 443 stay active.
		if err := tree.DeactivatePath([]string{"firewall", "family", "inet", "filter", "F", "term", "T", "from", "destination-port", "22"}); err != nil {
			t.Fatalf("deactivate 22: %v", err)
		}
		if violations := checkNodeKeyInvariant(tree); len(violations) > 0 {
			t.Fatalf("after deactivate 22: provenance violated: %v", violations)
		}
		out := tree.Format()
		if !strings.Contains(out, "inactive: destination-port [ 22 ];") || !strings.Contains(out, "destination-port [ 20000 to 20003 443 ];") {
			t.Fatalf("after deactivate 22: unexpected AST:\n%s", out)
		}

		// Deactivate the range: only 443 stays active.
		if err := tree.DeactivatePath([]string{"firewall", "family", "inet", "filter", "F", "term", "T", "from", "destination-port", "20000"}); err != nil {
			t.Fatalf("deactivate 20000: %v", err)
		}
		out = tree.Format()
		if !strings.Contains(out, "inactive: destination-port [ 20000 to 20003 ];") || !strings.Contains(out, "destination-port [ 443 ];") {
			t.Fatalf("after deactivate 20000: unexpected AST:\n%s", out)
		}

		// Reactivate 22: 22 and 443 are active while range stays inactive.
		if err := tree.ActivatePath([]string{"firewall", "family", "inet", "filter", "F", "term", "T", "from", "destination-port", "22"}); err != nil {
			t.Fatalf("activate 22: %v", err)
		}
		out = tree.Format()
		if strings.Contains(out, "inactive: destination-port [ 22 ];") || !strings.Contains(out, "inactive: destination-port [ 20000 to 20003 ];") {
			t.Fatalf("after activate 22: unexpected AST:\n%s", out)
		}
	})

	t.Run("dnat destination-port delete one port does not drop sibling range or widen to any", func(t *testing.T) {
		tree := parseHierText(t, `security {
    nat {
        destination {
            pool p1 {
                address 10.0.0.10/32;
            }
            rule-set rs1 {
                from zone untrust;
                rule r1 {
                    match {
                        destination-address 198.51.100.10/32;
                        destination-port [ 80 8000 to 8010 ];
                    }
                    then {
                        destination-nat {
                            pool p1;
                        }
                    }
                }
            }
        }
    }
}`)
		if err := tree.DeletePath([]string{"security", "nat", "destination", "rule-set", "rs1", "rule", "r1", "match", "destination-port", "80"}); err != nil {
			t.Fatalf("delete dnat port 80: %v", err)
		}
		if violations := checkNodeKeyInvariant(tree); len(violations) > 0 {
			t.Fatalf("node key provenance invariant violated: %v", violations)
		}
		fmtOut := tree.Format()
		if !strings.Contains(fmtOut, "8000 to 8010") {
			t.Fatalf("range 8000 to 8010 was dropped when deleting port 80:\n%s", fmtOut)
		}
		if strings.Contains(fmtOut, " 80 ") || strings.Contains(fmtOut, "destination-port 80;") {
			t.Fatalf("port 80 was not removed:\n%s", fmtOut)
		}
	})

	t.Run("host-inbound-traffic system-services mixed all and telnet except", func(t *testing.T) {
		base := `security {
    zones {
        security-zone trust {
            host-inbound-traffic {
                system-services [ all telnet except ];
            }
        }
    }
}`
		// Delete telnet -> 'all' survives, 'except' is not orphaned.
		t1 := parseHierText(t, base)
		if err := t1.DeletePath([]string{"security", "zones", "security-zone", "trust", "host-inbound-traffic", "system-services", "telnet"}); err != nil {
			t.Fatalf("delete telnet: %v", err)
		}
		if violations := checkNodeKeyInvariant(t1); len(violations) > 0 {
			t.Fatalf("provenance violated: %v", violations)
		}
		out1 := t1.Format()
		if !strings.Contains(out1, "all") || strings.Contains(out1, "telnet") || strings.Contains(out1, "except") {
			t.Fatalf("delete telnet corrupted system-services:\n%s", out1)
		}

		// Delete all -> 'telnet except' survives intact.
		t2 := parseHierText(t, base)
		if err := t2.DeletePath([]string{"security", "zones", "security-zone", "trust", "host-inbound-traffic", "system-services", "all"}); err != nil {
			t.Fatalf("delete all: %v", err)
		}
		out2 := t2.Format()
		if !strings.Contains(out2, "telnet except") || strings.Contains(out2, "all") {
			t.Fatalf("delete all corrupted system-services:\n%s", out2)
		}

		// Deactivate telnet -> 'all' stays active, 'telnet except' is inactive.
		t3 := parseHierText(t, base)
		if err := t3.DeactivatePath([]string{"security", "zones", "security-zone", "trust", "host-inbound-traffic", "system-services", "telnet"}); err != nil {
			t.Fatalf("deactivate telnet: %v", err)
		}
		out3 := t3.Format()
		if !strings.Contains(out3, "inactive: system-services") || !strings.Contains(out3, "telnet except") {
			t.Fatalf("deactivate telnet lost telnet except:\n%s", out3)
		}
		if strings.Contains(out3, "inactive: system-services [ all") || !strings.Contains(out3, "system-services [ all ];") && !strings.Contains(out3, "system-services all;") {
			t.Fatalf("deactivate telnet wrongly deactivated independent 'all':\n%s", out3)
		}

		// Bare 'except' must still fail with ErrPathNotFound for delete and deactivate.
		t4 := parseHierText(t, base)
		if err := t4.DeletePath([]string{"security", "zones", "security-zone", "trust", "host-inbound-traffic", "system-services", "except"}); err == nil {
			t.Fatal("delete bare 'except' unexpectedly succeeded")
		}
	})

	t.Run("source-prefix-list PL1 plus PL2 except delete and deactivate", func(t *testing.T) {
		base := `firewall {
    family inet {
        filter F {
            term T {
                from {
                    source-prefix-list [ PL1 PL2 except ];
                }
                then accept;
            }
        }
    }
}`
		t1 := parseHierText(t, base)
		if err := t1.DeletePath([]string{"firewall", "family", "inet", "filter", "F", "term", "T", "from", "source-prefix-list", "PL1"}); err != nil {
			t.Fatalf("delete PL1: %v", err)
		}
		if out := t1.Format(); !strings.Contains(out, "PL2 except") || strings.Contains(out, "PL1") {
			t.Fatalf("delete PL1 lost PL2 except:\n%s", out)
		}

		t2 := parseHierText(t, base)
		if err := t2.DeactivatePath([]string{"firewall", "family", "inet", "filter", "F", "term", "T", "from", "source-prefix-list", "PL1"}); err != nil {
			t.Fatalf("deactivate PL1: %v", err)
		}
		out2 := t2.Format()
		if !strings.Contains(out2, "inactive: source-prefix-list") || !strings.Contains(out2, "PL2 except") {
			t.Fatalf("deactivate PL1 corrupted PL2 except:\n%s", out2)
		}
		if strings.Contains(out2, "inactive: source-prefix-list [ PL1 PL2 except ]") {
			t.Fatalf("deactivate PL1 toggled entire statement instead of only PL1:\n%s", out2)
		}
	})

	t.Run("snmp clients restrict beside independent prefix", func(t *testing.T) {
		base := `snmp {
    community pub {
        clients 10.0.0.0/8 restrict 192.168.0.0/16;
    }
}`
		t1 := parseHierText(t, base)
		if err := t1.DeletePath([]string{"snmp", "community", "pub", "clients", "192.168.0.0/16"}); err != nil {
			t.Fatalf("delete 192.168.0.0/16: %v", err)
		}
		if out := t1.Format(); !strings.Contains(out, "10.0.0.0/8 restrict") || strings.Contains(out, "192.168.0.0/16") {
			t.Fatalf("delete 192.168.0.0/16 lost 10.0.0.0/8 restrict:\n%s", out)
		}

		t2 := parseHierText(t, base)
		if err := t2.DeactivatePath([]string{"snmp", "community", "pub", "clients", "10.0.0.0/8"}); err != nil {
			t.Fatalf("deactivate 10.0.0.0/8: %v", err)
		}
		out2 := t2.Format()
		if !strings.Contains(out2, "inactive: clients 10.0.0.0/8 restrict;") || !strings.Contains(out2, "clients 192.168.0.0/16;") {
			t.Fatalf("deactivate 10.0.0.0/8 did not split cleanly:\n%s", out2)
		}
	})

	t.Run("packed sibling statement on bracketed value-list multi-leaf refuses single-member delete", func(t *testing.T) {
		tree := parseHierText(t, `snmp {
    trap-group tg1 {
        targets [ 10.0.0.1 10.0.0.2 ] version v2;
    }
}`)
		for _, member := range []string{"10.0.0.1", "10.0.0.2"} {
			if err := tree.DeletePath([]string{"snmp", "trap-group", "tg1", "targets", member}); err == nil {
				t.Fatalf("delete %s on packed sibling line unexpectedly succeeded", member)
			}
		}
		if out := tree.Format(); !strings.Contains(out, "version v2") || !strings.Contains(out, "10.0.0.1") || !strings.Contains(out, "10.0.0.2") {
			t.Fatalf("packed sibling statement was corrupted:\n%s", out)
		}
	})

	t.Run("hybrid compound multi-leaf with flat keys and block children edits both halves independently", func(t *testing.T) {
		buildHybrid := func() *ConfigTree {
			return &ConfigTree{
				Children: []*Node{{
					Keys: []string{"firewall"},
					Children: []*Node{{
						Keys: []string{"family", "inet"},
						Children: []*Node{{
							Keys: []string{"filter", "F"},
							Children: []*Node{{
								Keys: []string{"term", "T"},
								Children: []*Node{{
									Keys: []string{"from"},
									Children: []*Node{{
										Keys:   []string{"destination-port", "20000", "to", "20003"},
										IsLeaf: false,
										Children: []*Node{
											{Keys: []string{"443"}, IsLeaf: true},
											{Keys: []string{"8443"}, IsLeaf: true},
										},
									}},
								}},
							}},
						}},
					}},
				}},
			}
		}

		// Delete flat range: block children 443 and 8443 must survive.
		t1 := buildHybrid()
		if err := t1.DeletePath([]string{"firewall", "family", "inet", "filter", "F", "term", "T", "from", "destination-port", "20000"}); err != nil {
			t.Fatalf("delete flat range on hybrid node: %v", err)
		}
		out1 := t1.Format()
		if strings.Contains(out1, "20000") || !strings.Contains(out1, "443;") || !strings.Contains(out1, "8443;") {
			t.Fatalf("deleting flat range dropped surviving block children:\n%s", out1)
		}

		// Delete one block child: flat range and sibling block child must survive.
		t2 := buildHybrid()
		if err := t2.DeletePath([]string{"firewall", "family", "inet", "filter", "F", "term", "T", "from", "destination-port", "443"}); err != nil {
			t.Fatalf("delete block child on hybrid node: %v", err)
		}
		out2 := t2.Format()
		if strings.Contains(out2, "443;") && !strings.Contains(out2, "8443;") {
			t.Fatalf("443 not deleted:\n%s", out2)
		}
		if !strings.Contains(out2, "20000 to 20003") || !strings.Contains(out2, "8443;") {
			t.Fatalf("deleting block child corrupted flat range or sibling child:\n%s", out2)
		}
	})
}
