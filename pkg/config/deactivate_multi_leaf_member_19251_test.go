package config

import (
	"slices"
	"strings"
	"testing"
)

// applyFlatReplay19251 replays FormatSet() or FormatSetForLoadMerge() output
// into a fresh (or existing) ConfigTree. When groupedMode is true it uses
// ParseSetVerbGrouped + *Grouped methods (the LoadMerge/configstore path);
// otherwise it uses plain ParseSetVerb + non-grouped methods.
func applyFlatReplay19251(t *testing.T, dst *ConfigTree, flat string, groupedMode bool) {
	t.Helper()
	for _, line := range strings.Split(flat, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if groupedMode {
			verb, path, quoted, grouped, closed, err := ParseSetVerbGroupedClosed(line)
			if err != nil {
				t.Fatalf("ParseSetVerbGroupedClosed(%q): %v", line, err)
			}
			switch verb {
			case "set":
				err = dst.SetPathQuotedGrouped(path, quoted, grouped, closed)
			case "deactivate":
				err = dst.DeactivatePathGrouped(path, grouped)
			case "activate":
				err = dst.ActivatePathGrouped(path, grouped)
			case "delete":
				err = dst.DeletePathGrouped(path, grouped)
			default:
				t.Fatalf("unexpected verb %q in %q", verb, line)
			}
			if err != nil {
				t.Fatalf("replay grouped %q: %v", line, err)
			}
			continue
		}
		verb, path, err := ParseSetVerb(line)
		if err != nil {
			t.Fatalf("ParseSetVerb(%q): %v", line, err)
		}
		switch verb {
		case "set":
			err = dst.SetPath(path)
		case "deactivate":
			err = dst.DeactivatePath(path)
		case "activate":
			err = dst.ActivatePath(path)
		case "delete":
			err = dst.DeletePath(path)
		default:
			t.Fatalf("unexpected verb %q in %q", verb, line)
		}
		if err != nil {
			t.Fatalf("replay flat %q: %v", line, err)
		}
	}
}

func toggleGrouped19251(t *testing.T, tree *ConfigTree, line string) {
	t.Helper()
	verb, path, _, grouped, err := ParseSetVerbGrouped(line)
	if err != nil {
		t.Fatalf("ParseSetVerbGrouped(%q): %v", line, err)
	}
	switch verb {
	case "deactivate":
		err = tree.DeactivatePathGrouped(path, grouped)
	case "activate":
		err = tree.ActivatePathGrouped(path, grouped)
	default:
		t.Fatalf("unexpected verb %q in %q", verb, line)
	}
	if err != nil {
		t.Fatalf("%s failed: %v", line, err)
	}
}

func compiledFilterTerm19251(t *testing.T, tree *ConfigTree, filter, term string) *FirewallFilterTerm {
	t.Helper()
	if violations := checkNodeKeyInvariant(tree); len(violations) > 0 {
		t.Fatalf("node key provenance invariant violated: %v", violations)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	f := cfg.Firewall.FiltersInet[filter]
	if f == nil {
		t.Fatalf("filter %q not found", filter)
	}
	for _, tm := range f.Terms {
		if tm.Name == term {
			return tm
		}
	}
	t.Fatalf("term %q not found in filter %q", term, filter)
	return nil
}

// TestDeactivateMultiLeafMember_FirewallSourceAddress19251 pins the core #19251
// fail-open defect: deactivating ONE member of `source-address [ 10.0.0.0/8
// 192.168.0.0/16 ]` (first OR later member, authored hierarchically, via
// grouped flat-set, or via unbracketed flat-set) MUST deactivate ONLY that
// member and keep the remaining active member constraining the filter term
// (never toggling the whole leaf and never widening the match to any).
func TestDeactivateMultiLeafMember_FirewallSourceAddress19251(t *testing.T) {
	builders := []struct {
		name  string
		build func(t *testing.T) *ConfigTree
	}{
		{
			name: "hierarchical-bracket",
			build: func(t *testing.T) *ConfigTree {
				return parseHierText(t, `firewall {
    family inet {
        filter F {
            term T {
                from {
                    source-address [ 10.0.0.0/8 192.168.0.0/16 ];
                }
                then accept;
            }
        }
    }
}`)
			},
		},
		{
			name: "flat-set-bracket",
			build: func(t *testing.T) *ConfigTree {
				return parseSetCommands(t,
					"set firewall family inet filter F term T from source-address [ 10.0.0.0/8 192.168.0.0/16 ]",
					"set firewall family inet filter F term T then accept",
				)
			},
		},
		{
			name: "flat-set-unbracketed-nil-mask",
			build: func(t *testing.T) *ConfigTree {
				return parseSetCommandsNilMask(t,
					"set firewall family inet filter F term T from source-address 10.0.0.0/8 192.168.0.0/16",
					"set firewall family inet filter F term T then accept",
				)
			},
		},
	}

	for _, b := range builders {
		t.Run(b.name, func(t *testing.T) {
			t.Run("deactivate-first-member-keeps-second-active", func(t *testing.T) {
				tree := b.build(t)
				toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from source-address 10.0.0.0/8")
				tm := compiledFilterTerm19251(t, tree, "F", "T")
				if want := []string{"192.168.0.0/16"}; !slices.Equal(tm.SourceAddresses, want) {
					t.Fatalf("after deactivate first member: SourceAddresses = %v, want %v (must not widen to any)", tm.SourceAddresses, want)
				}

				// Format() round-trip parity and explicit output checks.
				hier := tree.Format()
				if !strings.Contains(hier, "inactive: source-address") || !strings.Contains(hier, "192.168.0.0/16") {
					t.Fatalf("Format() missing inactive/active source-address split:\n%s", hier)
				}
				reparsed := parseHierText(t, hier)
				if got := compiledFilterTerm19251(t, reparsed, "F", "T").SourceAddresses; !slices.Equal(got, []string{"192.168.0.0/16"}) {
					t.Fatalf("Format() round-trip SourceAddresses = %v, want [192.168.0.0/16]\n%s", got, hier)
				}
				if reparsed.Format() != hier {
					t.Fatalf("Format() not idempotent:\nfirst:\n%s\nsecond:\n%s", hier, reparsed.Format())
				}

				// FormatSet() round-trip parity and explicit output checks.
				flat := tree.FormatSet()
				if !strings.Contains(flat, "deactivate firewall family inet filter F term T from source-address 10.0.0.0/8\n") {
					t.Fatalf("FormatSet() missing single-member deactivate line:\n%s", flat)
				}
				if strings.Contains(flat, "deactivate firewall family inet filter F term T from source-address 192.168.0.0/16") {
					t.Fatalf("FormatSet() wrongly deactivated 192.168.0.0/16:\n%s", flat)
				}
				replayed := &ConfigTree{}
				applyFlatReplay19251(t, replayed, flat, false)
				if got := compiledFilterTerm19251(t, replayed, "F", "T").SourceAddresses; !slices.Equal(got, []string{"192.168.0.0/16"}) {
					t.Fatalf("FormatSet() round-trip SourceAddresses = %v, want [192.168.0.0/16]\n%s", got, flat)
				}
				if replayed.FormatSet() != flat {
					t.Fatalf("FormatSet() not idempotent:\nfirst:\n%s\nsecond:\n%s", flat, replayed.FormatSet())
				}

				// FormatSetForLoadMerge() round-trip parity.
				mergeFlat := tree.FormatSetForLoadMerge()
				mergeReplayed := &ConfigTree{}
				applyFlatReplay19251(t, mergeReplayed, mergeFlat, true)
				if got := compiledFilterTerm19251(t, mergeReplayed, "F", "T").SourceAddresses; !slices.Equal(got, []string{"192.168.0.0/16"}) {
					t.Fatalf("FormatSetForLoadMerge() round-trip SourceAddresses = %v, want [192.168.0.0/16]\n%s", got, mergeFlat)
				}
			})

			t.Run("deactivate-later-member-keeps-first-active", func(t *testing.T) {
				tree := b.build(t)
				toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from source-address 192.168.0.0/16")
				tm := compiledFilterTerm19251(t, tree, "F", "T")
				if want := []string{"10.0.0.0/8"}; !slices.Equal(tm.SourceAddresses, want) {
					t.Fatalf("after deactivate later member: SourceAddresses = %v, want %v", tm.SourceAddresses, want)
				}
			})

			t.Run("deactivate-all-then-reactivate-one", func(t *testing.T) {
				tree := b.build(t)
				// Whole-list deactivate clears all compiled addresses.
				toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from source-address [ 10.0.0.0/8 192.168.0.0/16 ]")
				if got := compiledFilterTerm19251(t, tree, "F", "T").SourceAddresses; len(got) != 0 {
					t.Fatalf("after full deactivate: SourceAddresses = %v, want empty", got)
				}
				// Re-activating ONE member must NOT re-activate the other.
				toggleGrouped19251(t, tree, "activate firewall family inet filter F term T from source-address 192.168.0.0/16")
				if got, want := compiledFilterTerm19251(t, tree, "F", "T").SourceAddresses, []string{"192.168.0.0/16"}; !slices.Equal(got, want) {
					t.Fatalf("after single-member activate: SourceAddresses = %v, want %v", got, want)
				}
				// Re-activating the remaining member restores both in order.
				toggleGrouped19251(t, tree, "activate firewall family inet filter F term T from source-address 10.0.0.0/8")
				if got, want := compiledFilterTerm19251(t, tree, "F", "T").SourceAddresses, []string{"10.0.0.0/8", "192.168.0.0/16"}; !slices.Equal(got, want) {
					t.Fatalf("after second activate: SourceAddresses = %v, want %v", got, want)
				}
			})

			t.Run("partial-split-then-bare-deactivate-and-activate-all", func(t *testing.T) {
				tree := b.build(t)
				toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from source-address 10.0.0.0/8")
				// Bare keyword deactivate must deactivate every split sibling,
				// not stop at the already-inactive first sibling.
				toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from source-address")
				if got := compiledFilterTerm19251(t, tree, "F", "T").SourceAddresses; len(got) != 0 {
					t.Fatalf("after bare deactivate post-split: SourceAddresses = %v, want empty", got)
				}
				// Bare keyword activate must re-activate every split sibling.
				toggleGrouped19251(t, tree, "activate firewall family inet filter F term T from source-address")
				if got, want := compiledFilterTerm19251(t, tree, "F", "T").SourceAddresses, []string{"10.0.0.0/8", "192.168.0.0/16"}; !slices.Equal(got, want) {
					t.Fatalf("after bare activate post-split: SourceAddresses = %v, want %v", got, want)
				}
			})
		})
	}
}

// TestDeactivateMultiLeafMember_OrderAndNoOpActivate19251 verifies contiguous-
// run splitting preserves exact member order across deactivate + activate and
// avoids unnecessary splits when the node already has the requested state.
func TestDeactivateMultiLeafMember_OrderAndNoOpActivate19251(t *testing.T) {
	tree := parseHierText(t, `firewall {
    family inet {
        filter F {
            term T {
                from {
                    protocol [ tcp udp icmp ];
                }
                then accept;
            }
        }
    }
}`)
	before := tree.Format()
	// Activating an already-active member must be a no-op (no split).
	toggleGrouped19251(t, tree, "activate firewall family inet filter F term T from protocol udp")
	if got := tree.Format(); got != before {
		t.Fatalf("activating already-active member altered AST:\nbefore:\n%s\nafter:\n%s", before, got)
	}

	// Deactivate middle member -> tcp and icmp survive in order.
	toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from protocol udp")
	if got, want := compiledFilterTerm19251(t, tree, "F", "T").Protocols, []string{"tcp", "icmp"}; !slices.Equal(got, want) {
		t.Fatalf("after deactivate udp: Protocols = %v, want %v", got, want)
	}
	// Re-activate middle member -> exact original order [tcp udp icmp] restored.
	toggleGrouped19251(t, tree, "activate firewall family inet filter F term T from protocol udp")
	if got, want := compiledFilterTerm19251(t, tree, "F", "T").Protocols, []string{"tcp", "udp", "icmp"}; !slices.Equal(got, want) {
		t.Fatalf("after reactivate udp: Protocols = %v, want %v", got, want)
	}
}

// TestDeactivateMultiLeafMember_GlobalPolicyFromZone19251 verifies that
// deactivating one zone of a global policy's `from-zone [ trust dmz ]` keeps
// the remaining zone active instead of dropping `from-zone` and widening the
// global policy to match ALL zones.
func TestDeactivateMultiLeafMember_GlobalPolicyFromZone19251(t *testing.T) {
	tree := parseHierText(t, `security {
    zones {
        security-zone trust;
        security-zone dmz;
        security-zone untrust;
    }
    policies {
        global {
            policy gp1 {
                match {
                    from-zone [ trust dmz ];
                    source-address any;
                    destination-address any;
                    application any;
                }
                then {
                    permit;
                }
            }
        }
    }
}`)
	globalFromZones := func(t *testing.T, tr *ConfigTree) []string {
		t.Helper()
		cfg, err := CompileConfig(tr)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		for _, p := range cfg.Security.GlobalPolicies {
			if p.Name == "gp1" {
				return p.Match.FromZones
			}
		}
		t.Fatal("global policy gp1 not found")
		return nil
	}

	toggleGrouped19251(t, tree, "deactivate security policies global policy gp1 match from-zone trust")
	if got, want := globalFromZones(t, tree), []string{"dmz"}; !slices.Equal(got, want) {
		t.Fatalf("after deactivate from-zone trust: FromZones = %v, want %v (must not widen to all zones)", got, want)
	}

	// Round-trip through Format() and FormatSet().
	if got, want := globalFromZones(t, parseHierText(t, tree.Format())), []string{"dmz"}; !slices.Equal(got, want) {
		t.Fatalf("Format() round-trip FromZones = %v, want %v", got, want)
	}
	replayed := &ConfigTree{}
	applyFlatReplay19251(t, replayed, tree.FormatSet(), false)
	if got, want := globalFromZones(t, replayed), []string{"dmz"}; !slices.Equal(got, want) {
		t.Fatalf("FormatSet() round-trip FromZones = %v, want %v", got, want)
	}

	// Reactivate trust -> both zones active again (compiler sorts FromZones).
	toggleGrouped19251(t, tree, "activate security policies global policy gp1 match from-zone trust")
	if got, want := globalFromZones(t, tree), []string{"dmz", "trust"}; !slices.Equal(got, want) {
		t.Fatalf("after activate from-zone trust: FromZones = %v, want %v", got, want)
	}
}

// TestDeactivateMultiLeafMember_SourceNATAndCoS19251 verifies per-member
// deactivate/activate on source NAT `source-address [ ... ]` and CoS
// classifier `code-points [ ... ]`.
func TestDeactivateMultiLeafMember_SourceNATAndCoS19251(t *testing.T) {
	t.Run("source-nat-source-address", func(t *testing.T) {
		tree := parseHierText(t, `security {
    zones {
        security-zone trust;
        security-zone untrust;
    }
    nat {
        source {
            rule-set rs1 {
                from zone trust;
                to zone untrust;
                rule r1 {
                    match {
                        source-address [ 10.1.0.0/24 10.2.0.0/24 ];
                    }
                    then {
                        source-nat {
                            interface;
                        }
                    }
                }
            }
        }
    }
}`)
		toggleGrouped19251(t, tree, "deactivate security nat source rule-set rs1 rule r1 match source-address 10.1.0.0/24")
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		got := cfg.Security.NAT.Source[0].Rules[0].Match.SourceAddresses
		if want := []string{"10.2.0.0/24"}; !slices.Equal(got, want) {
			t.Fatalf("source NAT SourceAddresses = %v, want %v (must not widen to any)", got, want)
		}
	})

	t.Run("cos-dscp-classifier-code-points", func(t *testing.T) {
		tree := parseHierText(t, `class-of-service {
    forwarding-classes {
        queue 0 best-effort;
        queue 5 ef;
    }
    classifiers {
        dscp c1 {
            forwarding-class ef {
                loss-priority low {
                    code-points [ ef af11 cs6 ];
                }
            }
        }
    }
}`)
		codePoints := func(tr *ConfigTree) []uint8 {
			cfg, err := CompileConfig(tr)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			cls := cfg.ClassOfService.DSCPClassifiers["c1"]
			if cls == nil {
				t.Fatal("classifier c1 not found")
			}
			var out []uint8
			for _, e := range cls.Entries {
				out = append(out, e.DSCPValues...)
			}
			return out
		}
		// ef=46, af11=10, cs6=48.
		toggleGrouped19251(t, tree, "deactivate class-of-service classifiers dscp c1 forwarding-class ef loss-priority low code-points af11")
		if got, want := codePoints(tree), []uint8{46, 48}; !slices.Equal(got, want) {
			t.Fatalf("CoS code-points after deactivate af11 = %v, want %v", got, want)
		}
		replayed := &ConfigTree{}
		applyFlatReplay19251(t, replayed, tree.FormatSet(), false)
		if got, want := codePoints(replayed), []uint8{46, 48}; !slices.Equal(got, want) {
			t.Fatalf("CoS code-points after FormatSet round-trip = %v, want %v", got, want)
		}
	})
}

// TestDeactivateMultiLeafMember_StaticNextHopValueList19251 verifies a
// valueList leaf (`next-hop [ 10.0.0.1 10.0.0.2 ]`) splits per member on both
// first and later members without blackholing the route.
func TestDeactivateMultiLeafMember_StaticNextHopValueList19251(t *testing.T) {
	nextHops := func(t *testing.T, tr *ConfigTree) []string {
		t.Helper()
		cfg, err := CompileConfig(tr)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		r := findStaticRoute3871(t, cfg.RoutingOptions.StaticRoutes, "10.1.0.0/16")
		return nhAddrs3872(r.NextHops)
	}
	for _, tc := range []struct {
		name, deactivate, want string
	}{
		{"first-member", "10.0.0.1", "10.0.0.2"},
		{"later-member", "10.0.0.2", "10.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseHierText(t, `routing-options {
    static {
        route 10.1.0.0/16 {
            next-hop [ 10.0.0.1 10.0.0.2 ];
        }
    }
}`)
			toggleGrouped19251(t, tree, "deactivate routing-options static route 10.1.0.0/16 next-hop "+tc.deactivate)
			if got, want := nextHops(t, tree), []string{tc.want}; !slices.Equal(got, want) {
				t.Fatalf("after deactivate %s: next-hops = %v, want %v", tc.deactivate, got, want)
			}
		})
	}
}

// TestDeactivateMultiLeafMember_CompoundEntriesAndLoadMerge19251 verifies:
// (1) compound multi-leaf entries (`source-prefix-list PL1 except`, inline
// valueList modifiers, SNMP `client-list` / `clients ... restrict`,
// `host-inbound-traffic ... except`, `to` ranges, `archive-sites ... password`,
// destination NAT `address ... port`, `then community add`, and packed sibling
// runs) are never split into malformed syntax;
// (2) load-merge of `inactive: source-address 10.0.0.0/8;` onto an existing
// `source-address [ 10.0.0.0/8 192.168.0.0/16 ];` deactivates 10.0.0.0/8 across
// the existing bracket leaf while keeping 192.168.0.0/16 active;
// (3) activating one child inside an inactive block-shape multi-leaf activates
// only that child.
func TestDeactivateMultiLeafMember_CompoundEntriesAndLoadMerge19251(t *testing.T) {
	t.Run("compound-source-prefix-list-except", func(t *testing.T) {
		tree := parseHierText(t, `policy-options {
    prefix-list PL1 {
        10.0.0.0/8;
    }
}
firewall {
    family inet {
        filter F {
            term T {
                from {
                    source-prefix-list PL1 except;
                }
                then accept;
            }
        }
    }
}`)
		toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from source-prefix-list PL1")
		if got := compiledFilterTerm19251(t, tree, "F", "T").SourcePrefixLists; len(got) != 0 {
			t.Fatalf("compound source-prefix-list PL1 except should be deactivated whole, got %+v", got)
		}
		if strings.Contains(tree.Format(), "source-prefix-list except;") {
			t.Fatalf("modifier 'except' was orphaned onto a separate leaf:\n%s", tree.Format())
		}
	})

	t.Run("load-merge-inactive-member-onto-bracket-list", func(t *testing.T) {
		existing := parseHierText(t, `firewall {
    family inet {
        filter F {
            term T {
                from {
                    source-address [ 10.0.0.0/8 192.168.0.0/16 ];
                }
                then accept;
            }
        }
    }
}`)
		snippet := parseHierText(t, `firewall {
    family inet {
        filter F {
            term T {
                from {
                    inactive: source-address 10.0.0.0/8;
                }
            }
        }
    }
}`)
		applyFlatReplay19251(t, existing, snippet.FormatSetForLoadMerge(), true)
		if got, want := compiledFilterTerm19251(t, existing, "F", "T").SourceAddresses, []string{"192.168.0.0/16"}; !slices.Equal(got, want) {
			t.Fatalf("after load-merge of inactive member: SourceAddresses = %v, want %v", got, want)
		}
	})

	t.Run("inactive-block-shape-partial-activate", func(t *testing.T) {
		tree := parseHierText(t, `security {
    zones {
        security-zone trust {
            host-inbound-traffic {
                inactive: system-services {
                    ssh;
                    https;
                    ping;
                }
            }
        }
    }
}`)
		toggleGrouped19251(t, tree, "activate security zones security-zone trust host-inbound-traffic system-services ssh")
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		z := cfg.Security.Zones["trust"]
		if z == nil || z.HostInboundTraffic == nil {
			t.Fatalf("zone trust host-inbound-traffic missing: %+v", z)
		}
		if got, want := z.HostInboundTraffic.SystemServices, []string{"ssh"}; !slices.Equal(got, want) {
			t.Fatalf("after partial activate on inactive block: SystemServices = %v, want %v", got, want)
		}
	})
}

func tryToggleGrouped19251(t *testing.T, tree *ConfigTree, line string) error {
	t.Helper()
	verb, path, _, grouped, err := ParseSetVerbGrouped(line)
	if err != nil {
		t.Fatalf("ParseSetVerbGrouped(%q): %v", line, err)
	}
	switch verb {
	case "deactivate":
		return tree.DeactivatePathGrouped(path, grouped)
	case "activate":
		return tree.ActivatePathGrouped(path, grouped)
	default:
		t.Fatalf("unexpected verb %q in %q", verb, line)
		return nil
	}
}

// TestDeactivateMultiLeafMember_ContiguousRunsAndQuotedProvenance19251 pins:
// (1) contiguous multi-member runs stay grouped together on split (`end++`
// producing runs of length >= 2);
// (2) per-key quote provenance rebuilds in lockstep across split nodes;
// (3) grouped DeactivatePathGrouped/ActivatePathGrouped on an absent member
// returns path not found without mutating the tree;
// (4) bare-keyword `delete` after a split removes every sibling leaf.
func TestDeactivateMultiLeafMember_ContiguousRunsAndQuotedProvenance19251(t *testing.T) {
	t.Run("contiguous-multi-member-runs", func(t *testing.T) {
		tree := parseHierText(t, `firewall {
    family inet {
        filter F {
            term T {
                from {
                    protocol [ tcp udp icmp gre ];
                }
                then accept;
            }
        }
    }
}`)
		// Deactivate first member -> [inactive(tcp), active(udp icmp gre)].
		toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from protocol tcp")
		from := tree.FindChild("firewall").FindChild("family").FindChild("filter").FindChild("term").FindChild("from")
		protos := from.FindChildren("protocol")
		if len(protos) != 2 {
			t.Fatalf("want 2 contiguous run nodes, got %d:\n%s", len(protos), tree.Format())
		}
		if !protos[0].Inactive || !slices.Equal(protos[0].Keys, []string{"protocol", "tcp"}) {
			t.Fatalf("run[0] = (inactive=%v keys=%v), want (true [protocol tcp])", protos[0].Inactive, protos[0].Keys)
		}
		if protos[1].Inactive || !slices.Equal(protos[1].Keys, []string{"protocol", "udp", "icmp", "gre"}) {
			t.Fatalf("run[1] = (inactive=%v keys=%v), want (false [protocol udp icmp gre])", protos[1].Inactive, protos[1].Keys)
		}
		// Deactivate 2 contiguous members [ udp icmp ] -> [inactive(tcp), inactive(udp icmp), active(gre)].
		toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from protocol [ udp icmp ]")
		if got, want := compiledFilterTerm19251(t, tree, "F", "T").Protocols, []string{"gre"}; !slices.Equal(got, want) {
			t.Fatalf("after deactivate [udp icmp]: Protocols = %v, want %v", got, want)
		}
		protos = from.FindChildren("protocol")
		if len(protos) != 3 || !protos[1].Inactive || !slices.Equal(protos[1].Keys, []string{"protocol", "udp", "icmp"}) {
			t.Fatalf("expected contiguous inactive run [protocol udp icmp], got %+v", protos)
		}

		// Bare-keyword delete after split removes EVERY sibling leaf, not just the first.
		p, err := ParseSetCommand("delete firewall family inet filter F term T from protocol")
		if err != nil {
			t.Fatalf("ParseSetCommand: %v", err)
		}
		if err := tree.DeletePath(p); err != nil {
			t.Fatalf("bare DeletePath after split: %v", err)
		}
		if rem := from.FindChildren("protocol"); len(rem) != 0 {
			t.Fatalf("bare delete after split left sibling protocol nodes behind: %+v", rem)
		}
	})

	t.Run("quoted-provenance-lockstep", func(t *testing.T) {
		tree := parseHierText(t, `firewall {
    family inet {
        filter F {
            term T {
                from {
                    source-address [ "10.0.0.0/8" 192.168.0.0/16 ];
                }
                then accept;
            }
        }
    }
}`)
		toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from source-address 10.0.0.0/8")
		if violations := checkNodeKeyInvariant(tree); len(violations) > 0 {
			t.Fatalf("provenance invariant violated: %v", violations)
		}
		from := tree.FindChild("firewall").FindChild("family").FindChild("filter").FindChild("term").FindChild("from")
		addrs := from.FindChildren("source-address")
		if len(addrs) != 2 {
			t.Fatalf("want 2 split source-address nodes, got %d", len(addrs))
		}
		if !addrs[0].KeyQuoted(1) || addrs[1].KeyQuoted(1) {
			t.Fatalf("quote provenance shifted across split: node0.KeyQuoted(1)=%v (want true), node1.KeyQuoted(1)=%v (want false)",
				addrs[0].KeyQuoted(1), addrs[1].KeyQuoted(1))
		}
	})

	t.Run("grouped-absent-member-errors-without-mutation", func(t *testing.T) {
		tree := parseHierText(t, `firewall {
    family inet {
        filter F {
            term T {
                from {
                    protocol [ tcp udp ];
                }
                then accept;
            }
        }
    }
}`)
		before := tree.Format()
		if err := tryToggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from protocol gre"); err == nil || !strings.Contains(err.Error(), "path not found") {
			t.Fatalf("absent grouped deactivate err = %v, want path not found", err)
		}
		if err := tryToggleGrouped19251(t, tree, "activate firewall family inet filter F term T from protocol gre"); err == nil || !strings.Contains(err.Error(), "path not found") {
			t.Fatalf("absent grouped activate err = %v, want path not found", err)
		}
		if after := tree.Format(); after != before {
			t.Fatalf("failed grouped toggle mutated tree:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})
}

// TestDeactivateMultiLeafMember_ValueListBracedAndCompactModifiers19251 pins:
// (1) braced modifier children on a valueList leaf (`next-hop [ g1 g2 ] { interface ...; }`)
// clone per split member when toggling a member, descend to the modifier when
// naming the full group + modifier (`next-hop [ g1 g2 ] interface`,
// `server [ s1 s2 ] prefer`), and refuse single-member modifier paths (#9793/#9799);
// (2) compact inline modifier leaves (`next-hop fe80::1 interface reth0.50;`,
// `server 1.1.1.1 prefer;`, `interface ge-0/0/0.0 exclude;`) stay unsplittable
// so inline modifiers are never orphaned into bogus active leaves.
func TestDeactivateMultiLeafMember_ValueListBracedAndCompactModifiers19251(t *testing.T) {
	t.Run("braced-next-hop-member-split-clones-modifier", func(t *testing.T) {
		tree := parseHierText(t, `routing-options {
    static {
        route 2001:db8::/32 {
            next-hop [ fe80::1 fe80::2 ] {
                interface reth0.50;
            }
        }
    }
}`)
		toggleGrouped19251(t, tree, "deactivate routing-options static route 2001:db8::/32 next-hop fe80::1")
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		r := findStaticRoute3871(t, cfg.RoutingOptions.StaticRoutes, "2001:db8::/32")
		if len(r.NextHops) != 1 || r.NextHops[0].Address != "fe80::2" || r.NextHops[0].Interface != "reth0.50" {
			t.Fatalf("after split next-hop: got %+v, want [{fe80::2 reth0.50}]", r.NextHops)
		}
		// Mutating one split node's children must not alias the other.
		rt := tree.FindChild("routing-options").FindChild("static").FindChild("route")
		nhs := rt.FindChildren("next-hop")
		if len(nhs) != 2 || len(nhs[0].Children) != 1 || len(nhs[1].Children) != 1 || nhs[0].Children[0] == nhs[1].Children[0] {
			t.Fatalf("split next-hop nodes must carry independent cloned modifier children: %+v", nhs)
		}
	})

	t.Run("braced-valuelist-multi-member-modifier-path", func(t *testing.T) {
		tree := parseHierText(t, `system {
    ntp {
        server [ 192.0.2.1 192.0.2.2 ] {
            prefer;
        }
    }
}`)
		// Full group + modifier descends and deactivates ONLY `prefer`, NOT `server`.
		toggleGrouped19251(t, tree, "deactivate system ntp server [ 192.0.2.1 192.0.2.2 ] prefer")
		srv := tree.FindChild("system").FindChild("ntp").FindChild("server")
		if srv == nil || srv.Inactive {
			t.Fatalf("server container must remain active when deactivating modifier child: %+v", srv)
		}
		if pref := srv.FindChild("prefer"); pref == nil || !pref.Inactive {
			t.Fatalf("prefer child must be inactive: %+v", pref)
		}

		// Single-member modifier path on bracketed group is refused (#9793/#9799).
		for _, member := range []string{"192.0.2.1", "192.0.2.2"} {
			if err := tryToggleGrouped19251(t, tree, "deactivate system ntp server "+member+" prefer"); err == nil {
				t.Fatalf("single-member modifier toggle for %s on bracketed group must be refused", member)
			}
		}
	})

	t.Run("compact-inline-valuelist-modifiers-never-split", func(t *testing.T) {
		// 1. static next-hop fe80::1 interface reth0.50;
		nhTree := parseHierText(t, `routing-options {
    static {
        route 2001:db8::/32 {
            next-hop fe80::1 interface reth0.50;
        }
    }
}`)
		toggleGrouped19251(t, nhTree, "deactivate routing-options static route 2001:db8::/32 next-hop fe80::1")
		if strings.Contains(nhTree.Format(), "next-hop interface") {
			t.Fatalf("compact next-hop orphaned inline modifier:\n%s", nhTree.Format())
		}
		cfg, err := CompileConfig(nhTree)
		if err != nil {
			t.Fatalf("CompileConfig(nhTree): %v", err)
		}
		if r := findStaticRoute3871(t, cfg.RoutingOptions.StaticRoutes, "2001:db8::/32"); len(r.NextHops) != 0 {
			t.Fatalf("deactivated compact next-hop left active next-hops: %+v", r.NextHops)
		}

		// 2. ntp server 1.1.1.1 prefer;
		ntpTree := parseHierText(t, `system {
    ntp {
        server 1.1.1.1 prefer;
    }
}`)
		toggleGrouped19251(t, ntpTree, "deactivate system ntp server 1.1.1.1")
		if strings.Contains(ntpTree.Format(), "server prefer;") {
			t.Fatalf("compact ntp server orphaned inline 'prefer':\n%s", ntpTree.Format())
		}
		if srv := ntpTree.FindChild("system").FindChild("ntp").FindChild("server"); srv == nil || !srv.Inactive {
			t.Fatalf("compact ntp server should be inactive whole: %+v", srv)
		}

		// 3. dhcp-local-server group g1 interface ge-0/0/0.0 exclude;
		dhcpTree := parseHierText(t, `system {
    services {
        dhcp-local-server {
            group g1 {
                interface ge-0/0/0.0 exclude;
            }
        }
    }
}`)
		toggleGrouped19251(t, dhcpTree, "deactivate system services dhcp-local-server group g1 interface ge-0/0/0.0")
		if strings.Contains(dhcpTree.Format(), "interface exclude;") {
			t.Fatalf("compact dhcp interface orphaned inline 'exclude':\n%s", dhcpTree.Format())
		}
		if iface := dhcpTree.FindChild("system").FindChild("services").FindChild("dhcp-local-server").FindChild("group").FindChild("interface"); iface == nil || !iface.Inactive {
			t.Fatalf("compact dhcp interface should be inactive whole: %+v", iface)
		}
	})
}

// TestDeactivateMultiLeafMember_CompoundAndPackedSiblingGuards19251 pins every
// compound multi-value leaf and packed-sibling guard so no inline syntax token
// or sibling statement is ever orphaned or silently deactivated.
func TestDeactivateMultiLeafMember_CompoundAndPackedSiblingGuards19251(t *testing.T) {
	t.Run("snmp-client-list-not-split-and-group-refused", func(t *testing.T) {
		// Named client-list with inline prefix must toggle whole, never split
		// `10.0.0.0/8` into `client-list 10.0.0.0/8;`.
		tree := parseHierText(t, `snmp {
    client-list trusted 10.0.0.0/8;
}`)
		toggleGrouped19251(t, tree, "deactivate snmp client-list trusted")
		if strings.Contains(tree.Format(), "client-list 10.0.0.0/8;") {
			t.Fatalf("snmp client-list split prefix into bogus list:\n%s", tree.Format())
		}
		if cl := tree.FindChild("snmp").FindChild("client-list"); cl == nil || !cl.Inactive {
			t.Fatalf("client-list trusted should be inactive whole: %+v", cl)
		}

		// Bracketed client-list group refuses BOTH first and later members (#9793/#9799).
		grp := parseHierText(t, `snmp {
    client-list [ listA listB ] {
        10.0.0.0/8;
    }
}`)
		for _, member := range []string{"listA", "listB"} {
			if err := tryToggleGrouped19251(t, grp, "deactivate snmp client-list "+member); err == nil || !strings.Contains(err.Error(), "#9793") {
				t.Fatalf("client-list [ listA listB ] member %s: err = %v, want #9793 refusal", member, err)
			}
		}
	})

	t.Run("snmp-clients-restrict-multi-and-bracketed", func(t *testing.T) {
		for _, text := range []string{
			`snmp { community pub { clients 10.0.0.0/8 restrict 192.168.0.0/16; } }`,
			`snmp { community pub { clients [ 10.0.0.0/8 restrict ]; } }`,
		} {
			tree := parseHierText(t, text)
			// Bare modifier keyword must not match.
			if err := tryToggleGrouped19251(t, tree, "deactivate snmp community pub clients restrict"); err == nil {
				t.Fatalf("bare 'restrict' must not match %q", text)
			}
			toggleGrouped19251(t, tree, "deactivate snmp community pub clients 10.0.0.0/8")
			if strings.Contains(tree.Format(), "clients restrict") || strings.Contains(tree.Format(), "clients [ restrict ]") {
				t.Fatalf("restrict modifier orphaned in:\n%s", tree.Format())
			}
		}
	})

	t.Run("host-inbound-except-single-and-bracketed", func(t *testing.T) {
		for _, text := range []string{
			`security { zones { security-zone trust { host-inbound-traffic { system-services ssh except; } } } }`,
			`security { zones { security-zone trust { host-inbound-traffic { system-services [ all telnet except ]; } } } }`,
		} {
			tree := parseHierText(t, text)
			if err := tryToggleGrouped19251(t, tree, "deactivate security zones security-zone trust host-inbound-traffic system-services except"); err == nil {
				t.Fatalf("bare 'except' must not match %q", text)
			}
			member := "ssh"
			if strings.Contains(text, "telnet") {
				member = "telnet"
			}
			toggleGrouped19251(t, tree, "deactivate security zones security-zone trust host-inbound-traffic system-services "+member)
			if strings.Contains(tree.Format(), "system-services except") || strings.Contains(tree.Format(), "system-services [ except ]") {
				t.Fatalf("except modifier orphaned in:\n%s", tree.Format())
			}
		}
	})

	t.Run("to-ranges-ports-inet6-and-proxy-arp", func(t *testing.T) {
		cases := []struct {
			name, text, bareTo, toggle, badSub string
		}{
			{
				name:   "inet-destination-port-range",
				text:   `firewall { family inet { filter F { term T { from { destination-port 20000 to 20003; } then accept; } } } }`,
				bareTo: "deactivate firewall family inet filter F term T from destination-port to",
				toggle: "deactivate firewall family inet filter F term T from destination-port 20000",
				badSub: "destination-port to",
			},
			{
				name:   "inet-destination-port-bracketed-range",
				text:   `firewall { family inet { filter F { term T { from { destination-port [ 20000 to 20003 ]; } then accept; } } } }`,
				bareTo: "deactivate firewall family inet filter F term T from destination-port to",
				toggle: "deactivate firewall family inet filter F term T from destination-port 20000",
				badSub: "destination-port [ to 20003 ]",
			},
			{
				name:   "inet6-source-port-except-range",
				text:   `firewall { family inet6 { filter F6 { term T { from { source-port-except 1000 to 2000; } then accept; } } } }`,
				bareTo: "deactivate firewall family inet6 filter F6 term T from source-port-except to",
				toggle: "deactivate firewall family inet6 filter F6 term T from source-port-except 1000",
				badSub: "source-port-except to",
			},
			{
				name:   "proxy-arp-address-range",
				text:   `security { nat { proxy-arp { interface ge-0/0/0.0 { address 198.51.100.1 to 198.51.100.10; } } } }`,
				bareTo: "deactivate security nat proxy-arp interface ge-0/0/0.0 address to",
				toggle: "deactivate security nat proxy-arp interface ge-0/0/0.0 address 198.51.100.1",
				badSub: "address to",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tree := parseHierText(t, tc.text)
				if err := tryToggleGrouped19251(t, tree, tc.bareTo); err == nil {
					t.Fatalf("%s: bare 'to' must not match", tc.name)
				}
				toggleGrouped19251(t, tree, tc.toggle)
				if !strings.Contains(tree.Format(), "inactive:") {
					t.Fatalf("%s: leaf not deactivated:\n%s", tc.name, tree.Format())
				}
				if tc.badSub != "" && strings.Contains(tree.Format(), tc.badSub) {
					t.Fatalf("%s: range split (found %q):\n%s", tc.name, tc.badSub, tree.Format())
				}
				// Verify only one leaf exists (not split).
				lines := 0
				for _, l := range strings.Split(tree.Format(), "\n") {
					if strings.Contains(l, "20000") || strings.Contains(l, "20003") || strings.Contains(l, "1000") || strings.Contains(l, "2000") || strings.Contains(l, "198.51.100.") {
						lines++
					}
				}
				if lines != 1 {
					t.Fatalf("%s: range was split across %d lines:\n%s", tc.name, lines, tree.Format())
				}
			})
		}
	})

	t.Run("archive-sites-password-dnat-port-and-then-community", func(t *testing.T) {
		arch := parseHierText(t, `system { archival { configuration { archive-sites ftp://192.0.2.1/cfg password secret; } } }`)
		if err := tryToggleGrouped19251(t, arch, "deactivate system archival configuration archive-sites password"); err == nil {
			t.Fatal("bare 'password' must not match archive-sites")
		}
		toggleGrouped19251(t, arch, "deactivate system archival configuration archive-sites ftp://192.0.2.1/cfg")
		if strings.Contains(arch.Format(), "archive-sites password") {
			t.Fatalf("archive-sites detached password:\n%s", arch.Format())
		}

		dnat := parseHierText(t, `security { nat { destination { pool p1 { address 10.0.0.1 port 8080; } } } }`)
		if err := tryToggleGrouped19251(t, dnat, "deactivate security nat destination pool p1 address port"); err == nil {
			t.Fatal("bare 'port' must not match destination nat pool address")
		}
		toggleGrouped19251(t, dnat, "deactivate security nat destination pool p1 address 10.0.0.1")
		if strings.Contains(dnat.Format(), "address port") {
			t.Fatalf("destination nat pool detached port:\n%s", dnat.Format())
		}

		comm := parseHierText(t, `policy-options { policy-statement ps { term t1 { then { community add 65000:100; } } } }`)
		if err := tryToggleGrouped19251(t, comm, "deactivate policy-options policy-statement ps term t1 then community add"); err == nil {
			t.Fatal("bare 'add' must not match then community add")
		}
		toggleGrouped19251(t, comm, "deactivate policy-options policy-statement ps term t1 then community 65000:100")
		if strings.Contains(comm.Format(), "community add;") {
			t.Fatalf("then community split 'add':\n%s", comm.Format())
		}
	})

	t.Run("packed-sibling-run-refused-partial-and-allowed-whole", func(t *testing.T) {
		tree := parseHierText(t, `snmp {
    trap-group tg1 {
        targets 10.0.0.1 version v2;
    }
}`)
		before := tree.Format()
		if err := tryToggleGrouped19251(t, tree, "deactivate snmp trap-group tg1 targets 10.0.0.1"); err == nil || !strings.Contains(err.Error(), "#9793") {
			t.Fatalf("partial deactivate of packed sibling run: err = %v, want #9793 refusal", err)
		}
		if tree.Format() != before {
			t.Fatalf("refused packed-sibling toggle modified tree:\n%s", tree.Format())
		}
		// Full line replay toggles the whole packed statement cleanly.
		toggleGrouped19251(t, tree, "deactivate snmp trap-group tg1 targets 10.0.0.1 version v2")
		if n := tree.FindChild("snmp").FindChild("trap-group").FindChild("targets"); n == nil || !n.Inactive {
			t.Fatalf("full-line deactivate of packed sibling run failed: %+v", n)
		}
	})
}

// TestDeactivateMultiLeafMember_HybridFlatAndBlock19251 verifies a hybrid node
// carrying both Keys[1:] and Children handles all 4 deactivate/activate
// combinations without over-toggling untouched flat keys or block children.
func TestDeactivateMultiLeafMember_HybridFlatAndBlock19251(t *testing.T) {
	makeHybrid := func(inactive bool) *ConfigTree {
		return &ConfigTree{
			Children: []*Node{{
				Keys: []string{"firewall"},
				Children: []*Node{{
					Keys: []string{"family", "inet"},
					Children: []*Node{{
						Keys: []string{"filter", "F"},
						Children: []*Node{{
							Keys: []string{"term", "T"},
							Children: []*Node{
								{
									Keys: []string{"from"},
									Children: []*Node{{
										Keys:     []string{"source-address", "10.0.1.0/24"},
										Inactive: inactive,
										Children: []*Node{{Keys: []string{"10.0.2.0/24"}, IsLeaf: true}},
									}},
								},
								{Keys: []string{"then", "accept"}, IsLeaf: true},
							},
						}},
					}},
				}},
			}},
		}
	}

	t.Run("active-hybrid-deactivate-flat-keeps-child", func(t *testing.T) {
		tree := makeHybrid(false)
		toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from source-address 10.0.1.0/24")
		if got, want := compiledFilterTerm19251(t, tree, "F", "T").SourceAddresses, []string{"10.0.2.0/24"}; !slices.Equal(got, want) {
			t.Fatalf("SourceAddresses = %v, want %v", got, want)
		}
	})

	t.Run("active-hybrid-deactivate-child-keeps-flat", func(t *testing.T) {
		tree := makeHybrid(false)
		toggleGrouped19251(t, tree, "deactivate firewall family inet filter F term T from source-address 10.0.2.0/24")
		if got, want := compiledFilterTerm19251(t, tree, "F", "T").SourceAddresses, []string{"10.0.1.0/24"}; !slices.Equal(got, want) {
			t.Fatalf("SourceAddresses = %v, want %v", got, want)
		}
	})

	t.Run("inactive-hybrid-activate-child-keeps-flat-inactive", func(t *testing.T) {
		tree := makeHybrid(true)
		toggleGrouped19251(t, tree, "activate firewall family inet filter F term T from source-address 10.0.2.0/24")
		if got, want := compiledFilterTerm19251(t, tree, "F", "T").SourceAddresses, []string{"10.0.2.0/24"}; !slices.Equal(got, want) {
			t.Fatalf("SourceAddresses = %v, want %v", got, want)
		}
	})

	t.Run("inactive-hybrid-activate-flat-keeps-child-inactive", func(t *testing.T) {
		tree := makeHybrid(true)
		toggleGrouped19251(t, tree, "activate firewall family inet filter F term T from source-address 10.0.1.0/24")
		if got, want := compiledFilterTerm19251(t, tree, "F", "T").SourceAddresses, []string{"10.0.1.0/24"}; !slices.Equal(got, want) {
			t.Fatalf("SourceAddresses = %v, want %v", got, want)
		}
	})
}

// TestDeleteCompactValueListInlineModifiers19251 pins R2 fix 1: deleting a
// compact inline-modifier valueList leaf (`next-hop fe80::1 interface
// reth0.50;`, `ntp server 1.1.1.1 prefer;`, `ntp server 1.1.1.1 prefer version
// 4;`, `dhcp-local-server group g1 interface ge-0/0/0.0 exclude;`) removes the
// entire statement cleanly and never orphans the inline modifier onto a bogus
// active leaf.
func TestDeleteCompactValueListInlineModifiers19251(t *testing.T) {
	cases := []struct {
		name, text, delCmd, badSub string
	}{
		{
			name:   "static-next-hop-interface",
			text:   `routing-options { static { route 2001:db8::/32 { next-hop fe80::1 interface reth0.50; } } }`,
			delCmd: "delete routing-options static route 2001:db8::/32 next-hop fe80::1",
			badSub: "next-hop",
		},
		{
			name:   "ntp-server-prefer",
			text:   `system { ntp { server 1.1.1.1 prefer; } }`,
			delCmd: "delete system ntp server 1.1.1.1",
			badSub: "server",
		},
		{
			name:   "ntp-server-multi-modifier-prefer-version",
			text:   `system { ntp { server 1.1.1.1 prefer version 4; } }`,
			delCmd: "delete system ntp server 1.1.1.1",
			badSub: "server",
		},
		{
			name:   "dhcp-interface-exclude",
			text:   `system { services { dhcp-local-server { group g1 { interface ge-0/0/0.0 exclude; } } } }`,
			delCmd: "delete system services dhcp-local-server group g1 interface ge-0/0/0.0",
			badSub: "interface",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseHierText(t, tc.text)
			path, err := ParseSetCommand(tc.delCmd)
			if err != nil {
				t.Fatalf("ParseSetCommand(%q): %v", tc.delCmd, err)
			}
			if err := tree.DeletePath(path); err != nil {
				t.Fatalf("DeletePath(%q): %v", tc.delCmd, err)
			}
			if out := tree.Format(); strings.Contains(out, tc.badSub) {
				t.Fatalf("%s: delete left orphaned modifier behind:\n%s", tc.name, out)
			}
		})
	}
}

// TestDeactivateMultiLeafMember_BracedModifierChildren19251 pins R2 fix 2:
// plain multi-value leaves carrying braced modifier children (`system-services
// ssh { except; }`, `protocols bgp { except; }`, `source-prefix-list PL1 {
// except; }`, `destination-port 20000 { to 20003; }`, `archive-sites
// "sftp://host/dir" { password "secret"; }`, `clients 10.0.0.0/8 { restrict; }`)
// toggle atomically in place without splitting an active modifier block away
// from its key, compile cleanly, and reject bare-modifier toggles.
func TestDeactivateMultiLeafMember_BracedModifierChildren19251(t *testing.T) {
	cases := []struct {
		name, text, deactCmd, actCmd, bareModCmd, orphanSub string
		skipActCmp                                          bool
	}{
		{
			name:       "host-inbound-system-services-except",
			text:       `security { zones { security-zone trust { host-inbound-traffic { system-services all; system-services ssh { except; } } } } }`,
			deactCmd:   "deactivate security zones security-zone trust host-inbound-traffic system-services ssh",
			actCmd:     "activate security zones security-zone trust host-inbound-traffic system-services ssh",
			bareModCmd: "deactivate security zones security-zone trust host-inbound-traffic system-services except",
			orphanSub:  "system-services {",
		},
		{
			name:       "host-inbound-protocols-except",
			text:       `security { zones { security-zone trust { host-inbound-traffic { protocols all; protocols bgp { except; } } } } }`,
			deactCmd:   "deactivate security zones security-zone trust host-inbound-traffic protocols bgp",
			actCmd:     "activate security zones security-zone trust host-inbound-traffic protocols bgp",
			bareModCmd: "deactivate security zones security-zone trust host-inbound-traffic protocols except",
			orphanSub:  "protocols {",
		},
		{
			name:       "firewall-source-prefix-list-except",
			text:       `policy-options { prefix-list PL1 { 10.0.0.0/8; } } firewall { family inet { filter F { term T { from { source-prefix-list PL1 { except; } } then accept; } } } }`,
			deactCmd:   "deactivate firewall family inet filter F term T from source-prefix-list PL1",
			actCmd:     "activate firewall family inet filter F term T from source-prefix-list PL1",
			bareModCmd: "deactivate firewall family inet filter F term T from source-prefix-list except",
			orphanSub:  "source-prefix-list {",
			skipActCmp: true,
		},
		{
			name:       "dnat-destination-port-to",
			text:       `security { zones { security-zone untrust; } nat { destination { pool p1 { address 10.0.0.10/32; } rule-set rs1 { from zone untrust; rule r1 { match { destination-address 198.51.100.1/32; destination-port 20000 { to 20003; } } then { destination-nat { pool p1; } } } } } } }`,
			deactCmd:   "deactivate security nat destination rule-set rs1 rule r1 match destination-port 20000",
			actCmd:     "activate security nat destination rule-set rs1 rule r1 match destination-port 20000",
			bareModCmd: "deactivate security nat destination rule-set rs1 rule r1 match destination-port to",
			orphanSub:  "destination-port {",
		},
		{
			name:       "archive-sites-password",
			text:       `system { archival { configuration { transfer-on-commit; archive-sites "scp://host/dir" { password "secret"; } } } }`,
			deactCmd:   `deactivate system archival configuration archive-sites "scp://host/dir"`,
			actCmd:     `activate system archival configuration archive-sites "scp://host/dir"`,
			bareModCmd: "deactivate system archival configuration archive-sites password",
			orphanSub:  "archive-sites {",
		},
		{
			name:       "snmp-clients-restrict",
			text:       `snmp { community pub { clients 10.0.0.0/8 { restrict; } } }`,
			deactCmd:   "deactivate snmp community pub clients 10.0.0.0/8",
			actCmd:     "activate snmp community pub clients 10.0.0.0/8",
			bareModCmd: "deactivate snmp community pub clients restrict",
			orphanSub:  "clients {",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := parseHierText(t, tc.text)
			orig := tree.Format()
			// Bare modifier keyword must not match or toggle the modifier child.
			if err := tryToggleGrouped19251(t, tree, tc.bareModCmd); err == nil {
				t.Fatalf("%s: bare modifier toggle %q must fail", tc.name, tc.bareModCmd)
			}
			// Deactivate toggles the braced-modifier node atomically without splitting.
			toggleGrouped19251(t, tree, tc.deactCmd)
			out := tree.Format()
			if !strings.Contains(out, "inactive:") {
				t.Fatalf("%s: expected inactive node in:\n%s", tc.name, out)
			}
			if strings.Contains(out, tc.orphanSub) {
				t.Fatalf("%s: braced modifier was split away (%q found):\n%s", tc.name, tc.orphanSub, out)
			}
			if _, err := CompileConfig(tree); err != nil {
				t.Fatalf("%s: CompileConfig after deactivate failed: %v\n%s", tc.name, err, out)
			}
			// Re-activate restores the node cleanly (byte-for-byte identical).
			toggleGrouped19251(t, tree, tc.actCmd)
			outAfter := tree.Format()
			if outAfter != orig {
				t.Fatalf("%s: activate did not restore original AST:\nwant:\n%s\ngot:\n%s", tc.name, orig, outAfter)
			}
			if !tc.skipActCmp {
				if _, err := CompileConfig(tree); err != nil {
					t.Fatalf("%s: CompileConfig after activate failed: %v\n%s", tc.name, err, outAfter)
				}
			}
		})
	}
}
