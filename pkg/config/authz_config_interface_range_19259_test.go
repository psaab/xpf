package config

import (
	"strings"
	"testing"
)

// #19259: `interfaces interface-range` expansion was never run by the #14981
// expanded-tree authorization gate, allowing restricted classes to mutate or
// remove configuration on denied (or out-of-allowlist) member interfaces via
// `member` / `member-range`, including group-inherited ranges and unmasked
// range scalars when deleting a member's explicit override.

func ifaceRangeAuthzCfg19259(t *testing.T, classBody string) *Config {
	t.Helper()
	text := "system {\n    login {\n        class limited {\n" + classBody + "\n        }\n    }\n}\n"
	tree, errs := NewParser(text).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse fixture: %v", errs)
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("compile fixture: %v", err)
	}
	if _, restricted, err := ConfigurationLoginRegexesFor(cfg, "limited"); err != nil || !restricted {
		t.Fatalf("fixture class not restricted (restricted=%v err=%v)", restricted, err)
	}
	return cfg
}

func denyGe2Cfg19259(t *testing.T) *Config {
	t.Helper()
	return ifaceRangeAuthzCfg19259(t, `
            permissions [ configure view ];
            deny-configuration "interfaces ge-0/0/2";`)
}

func allowGe1AndRangeCfg19259(t *testing.T) *Config {
	t.Helper()
	return ifaceRangeAuthzCfg19259(t, `
            permissions [ configure view ];
            allow-configuration "(interfaces interface-range|interfaces ge-0/0/1)";`)
}

// Premise + expansion control: the literal interface-range line does not match
// `deny-configuration "interfaces ge-0/0/2"`, so only expanded-tree
// adjudication catches it. Non-overlapping ranges stay permitted.
func TestInterfaceRangeExpandedDenyAndControl19259(t *testing.T) {
	cfg := denyGe2Cfg19259(t)

	// Premise: direct mutation on ge-0/0/2 is denied, literal range line is not.
	if err := AuthorizeConfigMutation(cfg, "limited", nil, "set interfaces ge-0/0/2 disable"); err == nil {
		t.Fatal("premise failed: direct denied set on ge-0/0/2 was allowed")
	}
	if err := AuthorizeConfigMutation(cfg, "limited", nil, "set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3"); err != nil {
		t.Fatalf("premise failed: literal interface-range line unexpectedly denied: %v", err)
	}

	// Denied: hierarchical, flat-set, and brace-elided interface-range spanning ge-0/0/2.
	for name, tree := range map[string]*ConfigTree{
		"hierarchical": parseHierText(t, `interfaces { interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; } }`),
		"flat-set": parseSetCommands(t,
			"set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
			"set interfaces interface-range R disable",
		),
		"brace-elided": parseHierText(t, `interfaces interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; }`),
	} {
		t.Run(name, func(t *testing.T) {
			lines, err := ExpandedMutationLines(tree)
			if err != nil {
				t.Fatalf("ExpandedMutationLines: %v", err)
			}
			if !strings.Contains(strings.Join(lines, "\n"), "set interfaces ge-0/0/2 disable") {
				t.Fatalf("ExpandedMutationLines did not materialize ge-0/0/2 disable: %v", lines)
			}
			if err := AuthorizeExpandedTree(cfg, "limited", tree); err == nil {
				t.Errorf("%s: interface-range expanding to denied ge-0/0/2 was ALLOWED (#19259)", name)
			}
		})
	}

	// Control: non-overlapping allowed range (ge-0/0/1 only) must be permitted,
	// even on a candidate carrying active system login and ge-0/0/2 stanzas.
	active := parseHierText(t, `
system {
    login {
        class limited {
            permissions [ configure view ];
            deny-configuration "interfaces ge-0/0/2";
        }
    }
}
interfaces {
    ge-0/0/2 {
        description admin-owned;
    }
}
`)
	allowedCand := active.Clone()
	if err := allowedCand.SetPath([]string{"interfaces", "interface-range", "OK", "member", "ge-0/0/1"}); err != nil {
		t.Fatalf("set member: %v", err)
	}
	if err := allowedCand.SetPath([]string{"interfaces", "interface-range", "OK", "disable"}); err != nil {
		t.Fatalf("set disable: %v", err)
	}
	if err := AuthorizeExpandedCandidate(cfg, "limited", allowedCand, active); err != nil {
		t.Fatalf("allowed non-overlapping interface-range refused at commit: %v", err)
	}
}

// allow-configuration: class allows only interface-range syntax + ge-0/0/1.
// A range spanning ge-0/0/1 to ge-0/0/3 must be refused on Set, Load, Commit,
// and Removal, while a ge-0/0/1-only range must be permitted.
func TestInterfaceRangeAllowConfiguration19259(t *testing.T) {
	cfg := allowGe1AndRangeCfg19259(t)

	// Denied load (flat + hierarchical).
	deniedFlat := "set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3\nset interfaces interface-range R disable"
	deniedHier := "interfaces { interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; } }"
	for name, body := range map[string]string{"flat": deniedFlat, "hier": deniedHier} {
		if err := AuthorizeConfigLoad(cfg, "limited", "merge", body); err == nil {
			t.Errorf("allow-configuration load merge (%s) spanning out-of-scope ge-0/0/2..3 was ALLOWED (#19259)", name)
		}
		if err := AuthorizeConfigLoad(cfg, "limited", "set", body); err == nil {
			t.Errorf("allow-configuration load set (%s) spanning out-of-scope ge-0/0/2..3 was ALLOWED (#19259)", name)
		}
	}

	// Allowed load (ge-0/0/1 only).
	allowedFlat := "set interfaces interface-range R member ge-0/0/1\nset interfaces interface-range R disable"
	if err := AuthorizeConfigLoad(cfg, "limited", "merge", allowedFlat); err != nil {
		t.Fatalf("allow-configuration load merge (ge-0/0/1 only) refused: %v", err)
	}

	// Set-time expanded gate: adding disable to staged range spanning ge-0/0/1..3.
	staged := parseSetCommands(t, "set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3")
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "set interfaces interface-range R disable", staged); err == nil {
		t.Fatal("allow-configuration Set-time gate allowed range expanding to ge-0/0/2..3 (#19259)")
	}
	// Allowed Set-time control (ge-0/0/1 only).
	stagedOK := parseSetCommands(t, "set interfaces interface-range R member ge-0/0/1")
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "set interfaces interface-range R disable", stagedOK); err != nil {
		t.Fatalf("allow-configuration Set-time gate refused ge-0/0/1-only range: %v", err)
	}

	// Commit + removal direction.
	activeWide := parseHierText(t, deniedHier)
	empty := &ConfigTree{}
	if err := AuthorizeExpandedCandidate(cfg, "limited", activeWide, empty); err == nil {
		t.Fatal("allow-configuration Commit allowed adding out-of-scope range (#19259)")
	}
	if err := AuthorizeExpandedCandidate(cfg, "limited", empty, activeWide); err == nil {
		t.Fatal("allow-configuration Commit allowed removing out-of-scope range (#19259)")
	}
	activeOK := parseHierText(t, `interfaces { interface-range R { member ge-0/0/1; disable; } }`)
	if err := AuthorizeExpandedCandidate(cfg, "limited", activeOK, empty); err != nil {
		t.Fatalf("allow-configuration Commit refused adding ge-0/0/1-only range: %v", err)
	}
	if err := AuthorizeExpandedCandidate(cfg, "limited", empty, activeOK); err != nil {
		t.Fatalf("allow-configuration Commit refused removing ge-0/0/1-only range: %v", err)
	}
}

// Load: flat and hierarchical bodies carrying denied interface-ranges (direct
// and group-inherited) must be rejected; allowed ranges remain permitted.
func TestLoadInterfaceRangeDenied19259(t *testing.T) {
	cfg := denyGe2Cfg19259(t)

	deniedBodies := map[string]string{
		"flat":         "set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3\nset interfaces interface-range R disable",
		"hierarchical": "interfaces { interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; } }",
		"group-hier":   "groups { G { interfaces { interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; } } } }\napply-groups G;",
		"group-flat":   "set groups G interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3\nset groups G interfaces interface-range R disable\nset apply-groups G",
		"node-group":   `groups { node0 { interfaces { interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; } } } } apply-groups "${node}";`,
	}
	for name, body := range deniedBodies {
		t.Run(name, func(t *testing.T) {
			if err := AuthorizeConfigLoad(cfg, "limited", "merge", body); err == nil {
				t.Errorf("load merge (%s) carrying denied interface-range was ALLOWED (#19259)", name)
			}
			if err := AuthorizeConfigLoad(cfg, "limited", "set", body); err == nil {
				t.Errorf("load set (%s) carrying denied interface-range was ALLOWED (#19259)", name)
			}
		})
	}

	// Control: allowed non-overlapping range (direct + group-inherited).
	for name, body := range map[string]string{
		"direct-ok": "set interfaces interface-range OK member ge-0/0/1\nset interfaces interface-range OK disable",
		"group-ok":  "groups { G { interfaces { interface-range OK { member ge-0/0/1; disable; } } } }\napply-groups G;",
	} {
		if err := AuthorizeConfigLoad(cfg, "limited", "merge", body); err != nil {
			t.Errorf("allowed load merge (%s) refused: %v", name, err)
		}
	}
}

// Removal direction (#16784 + #19259): deleting/deactivating an interface-range,
// shrinking its member-range, or deleting a group linker that applied a range
// removes effective config on ge-0/0/2 and must be refused at both Set/Delete
// time and Commit time.
func TestInterfaceRangeRemovalDenied19259(t *testing.T) {
	cfg := denyGe2Cfg19259(t)
	active := parseSetCommands(t,
		"set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
		"set interfaces interface-range R disable",
	)

	// Set/Delete/Deactivate preview gate refuses every executable removal shape.
	for name, cmd := range map[string]string{
		"delete-range":     "delete interfaces interface-range",
		"deactivate-range": "deactivate interfaces interface-range",
		"deactivate-leaf":  "deactivate interfaces interface-range R disable",
		"deactivate-mbr":   "deactivate interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
	} {
		t.Run("cmd/"+name, func(t *testing.T) {
			if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, cmd, active); err == nil {
				t.Errorf("%s removing denied ge-0/0/2 effective config was ALLOWED (#19259)", cmd)
			}
		})
	}

	// Commit gate refuses shrunk member-range and deleted/deactivated range.
	shrunk := parseSetCommands(t,
		"set interfaces interface-range R member ge-0/0/1",
		"set interfaces interface-range R disable",
	)
	if err := AuthorizeExpandedCandidate(cfg, "limited", shrunk, active); err == nil {
		t.Fatal("Commit allowed shrinking member-range to drop denied ge-0/0/2 (#19259)")
	}
	deactivated := active.Clone()
	if err := deactivated.DeactivatePath([]string{"interfaces", "interface-range"}); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	if err := AuthorizeExpandedCandidate(cfg, "limited", deactivated, active); err == nil {
		t.Fatal("Commit allowed deactivating interface-range covering denied ge-0/0/2 (#19259)")
	}
	// Hierarchical range removal at Commit too.
	hierActive := parseHierText(t, `interfaces { interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; } }`)
	hierDeleted := parseHierText(t, `interfaces { interface-range R { member ge-0/0/1; disable; } }`)
	if err := AuthorizeExpandedCandidate(cfg, "limited", hierDeleted, hierActive); err == nil {
		t.Fatal("Commit allowed shrinking hierarchical interface-range to drop denied ge-0/0/2 (#19259)")
	}

	// Group-inherited range removal via deleting apply-groups linker.
	groupActive := parseHierText(t, `groups { G { interfaces { interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; } } } } apply-groups G;`)
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "delete apply-groups G", groupActive); err == nil {
		t.Fatal("delete apply-groups G removing group-inherited range on ge-0/0/2 was ALLOWED (#19259)")
	}
	groupCand := parseHierText(t, `groups { G { interfaces { interface-range R { member-range ge-0/0/1 to ge-0/0/3; disable; } } } }`)
	if err := AuthorizeExpandedCandidate(cfg, "limited", groupCand, groupActive); err == nil {
		t.Fatal("Commit allowed removing apply-groups G for group-inherited range on ge-0/0/2 (#19259)")
	}
}

// Deleting a member's explicit scalar override unmasks the range's shared
// scalar on that member. Even when the literal delete is allowed (class denies
// only the range's shared value on ge-0/0/2), the expanded gate must reject it
// at both Delete time and Commit time.
func TestInterfaceRangeDeleteMemberOverrideUnmasksDeniedScalar19259(t *testing.T) {
	cfg := ifaceRangeAuthzCfg19259(t, `
            permissions [ configure view ];
            deny-configuration "interfaces ge-0/0/2 mtu 9000";`)

	active := parseSetCommands(t,
		"set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
		"set interfaces interface-range R mtu 9000",
		"set interfaces ge-0/0/1 mtu 1500",
		"set interfaces ge-0/0/2 mtu 1500",
	)

	// Premise: literal delete of ge-0/0/2's explicit mtu 1500 is NOT denied by
	// `deny-configuration "interfaces ge-0/0/2 mtu 9000"`.
	if err := AuthorizeConfigMutationOnCandidate(cfg, "limited", nil, "delete interfaces ge-0/0/2 mtu", active); err != nil {
		t.Fatalf("premise failed: literal/subtree delete of mtu 1500 unexpectedly denied: %v", err)
	}

	// Delete-time expanded gate catches the newly unmasked `interfaces ge-0/0/2 mtu 9000`.
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "delete interfaces ge-0/0/2 mtu", active); err == nil {
		t.Fatal("delete interfaces ge-0/0/2 mtu unmasking denied range mtu 9000 was ALLOWED (#19259)")
	}
	// Cursor-relative delete under `edit interfaces ge-0/0/2` and `top delete`.
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", []string{"interfaces", "ge-0/0/2"}, "delete mtu", active); err == nil {
		t.Fatal("cursor-relative delete mtu unmasking denied range mtu 9000 was ALLOWED (#19259)")
	}
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", []string{"system"}, "top delete interfaces ge-0/0/2 mtu", active); err == nil {
		t.Fatal("top delete interfaces ge-0/0/2 mtu unmasking denied range mtu 9000 was ALLOWED (#19259)")
	}

	// Commit gate catches the same override deletion.
	afterDeleteGe2 := active.Clone()
	if err := afterDeleteGe2.DeletePath([]string{"interfaces", "ge-0/0/2", "mtu"}); err != nil {
		t.Fatalf("delete ge-0/0/2 mtu: %v", err)
	}
	if err := AuthorizeExpandedCandidate(cfg, "limited", afterDeleteGe2, active); err == nil {
		t.Fatal("Commit allowed deleting ge-0/0/2 mtu override unmasking denied range mtu 9000 (#19259)")
	}

	// Control: deleting ge-0/0/1's explicit override (unmasking ge-0/0/1 mtu 9000) is ALLOWED.
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "delete interfaces ge-0/0/1 mtu", active); err != nil {
		t.Fatalf("allowed delete interfaces ge-0/0/1 mtu refused: %v", err)
	}
	afterDeleteGe1 := active.Clone()
	if err := afterDeleteGe1.DeletePath([]string{"interfaces", "ge-0/0/1", "mtu"}); err != nil {
		t.Fatalf("delete ge-0/0/1 mtu: %v", err)
	}
	if err := AuthorizeExpandedCandidate(cfg, "limited", afterDeleteGe1, active); err != nil {
		t.Fatalf("Commit refused allowed delete of ge-0/0/1 mtu override: %v", err)
	}
}

// Fail-closed budget + malformed member-range safety: an interface-range whose
// expansion exceeds interfaceRangeMaxExpansion (4096 statement applications)
// must fail closed without panicking or OOMing (directly and inside ${node}
// groups), and malformed / >4096 single member-range bounds must not panic.
func TestInterfaceRangeBudgetAndMalformedFailClosed19259(t *testing.T) {
	cfg := denyGe2Cfg19259(t)

	// 2001 members x 3 shared statements = 6003 > 4096 -> expandInterfaceRanges error.
	overBudget := parseHierText(t, `
interfaces {
    interface-range HUGE {
        member-range ge-0/0/0 to ge-0/0/2000;
        disable;
        mtu 9000;
        description huge;
    }
}
`)
	if _, err := ExpandedMutationLines(overBudget); err == nil {
		t.Fatal("ExpandedMutationLines did not error on over-budget interface-range (#19259)")
	}
	if err := AuthorizeExpandedTree(cfg, "limited", overBudget); err == nil {
		t.Fatal("AuthorizeExpandedTree failed open on over-budget interface-range (#19259)")
	}
	if err := AuthorizeExpandedCandidate(cfg, "limited", overBudget, &ConfigTree{}); err == nil {
		t.Fatal("AuthorizeExpandedCandidate failed open on over-budget interface-range (#19259)")
	}
	overBudgetBody := `interfaces { interface-range HUGE { member-range ge-0/0/0 to ge-0/0/2000; disable; mtu 9000; description huge; } }`
	if err := AuthorizeConfigLoad(cfg, "limited", "merge", overBudgetBody); err == nil {
		t.Fatal("AuthorizeConfigLoad failed open on over-budget interface-range (#19259)")
	}

	// Over-budget interface-range inside a ${node} group must also fail closed.
	overBudgetNode := parseHierText(t, `
groups {
    node0 {
        interfaces {
            interface-range HUGE {
                member-range ge-0/0/0 to ge-0/0/2000;
                disable;
                mtu 9000;
                description huge;
            }
        }
    }
}
apply-groups "${node}";
`)
	if _, err := ExpandedMutationLines(overBudgetNode); err == nil {
		t.Fatal("ExpandedMutationLines did not fail closed on over-budget ${node} interface-range (#19259)")
	}
	if err := AuthorizeExpandedTree(cfg, "limited", overBudgetNode); err == nil {
		t.Fatal("AuthorizeExpandedTree failed open on over-budget ${node} interface-range (#19259)")
	}

	// Malformed and over-cap single member-range must not panic or OOM.
	for name, text := range map[string]string{
		"inverted":  `interfaces { interface-range BAD { member-range ge-0/0/5 to ge-0/0/1; disable; } }`,
		"huge-span": `interfaces { interface-range BAD { member-range ge-0/0/0 to ge-0/0/999999; disable; } }`,
		"bad-arity": `interfaces { interface-range BAD { member-range ge-0/0/1 ge-0/0/3; disable; } }`,
	} {
		t.Run(name, func(t *testing.T) {
			tree := parseHierText(t, text)
			if _, err := ExpandedMutationLines(tree); err != nil {
				t.Fatalf("unexpected error for ignored malformed range %s: %v", name, err)
			}
		})
	}
}

// Seat 1 BLOCKER: `inactive:` nodes must NEVER poison activeSet (addition leg)
// or candSet (removal leg).
func TestInterfaceRangeInactiveDoesNotMaskAddOrRemove19259(t *testing.T) {
	cfg := denyGe2Cfg19259(t)

	// Direction 1 (addition over inactive: denied leaf):
	// Active has `interfaces { inactive: ge-0/0/2 { disable; } }`. Adding an
	// active interface-range that materializes LIVE `ge-0/0/2 disable` must be
	// refused at both Set time and Commit time.
	activeWithInactive := parseHierText(t, `
interfaces {
    inactive: ge-0/0/2 {
        disable;
    }
}
`)
	stagedRange := activeWithInactive.Clone()
	if err := stagedRange.SetPath([]string{"interfaces", "interface-range", "R", "member", "ge-0/0/2"}); err != nil {
		t.Fatalf("seed range member: %v", err)
	}
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "set interfaces interface-range R disable", stagedRange); err == nil {
		t.Fatal("Set-time gate allowed live interface-range disable over inactive: ge-0/0/2 disable (#19259)")
	}
	candLive := stagedRange.Clone()
	if err := candLive.SetPath([]string{"interfaces", "interface-range", "R", "disable"}); err != nil {
		t.Fatalf("seed range disable: %v", err)
	}
	if err := AuthorizeExpandedCandidate(cfg, "limited", candLive, activeWithInactive); err == nil {
		t.Fatal("Commit allowed live interface-range disable over inactive: ge-0/0/2 disable (#19259)")
	}

	// Direction 2 (removal while inactive: denied leaf exists):
	// Active has active `interface-range R { member ge-0/0/2; disable; }` AND
	// `ge-0/0/2 { inactive: disable; }`. Deleting/deactivating R removes the
	// LIVE effective `ge-0/0/2 disable` even though the inactive leaf remains.
	activeBoth := parseHierText(t, `
interfaces {
    interface-range R {
        member ge-0/0/2;
        disable;
    }
    ge-0/0/2 {
        inactive: disable;
    }
}
`)
	candRemovedRange := parseHierText(t, `
interfaces {
    ge-0/0/2 {
        inactive: disable;
    }
}
`)
	if err := AuthorizeExpandedCandidate(cfg, "limited", candRemovedRange, activeBoth); err == nil {
		t.Fatal("Commit allowed removing active interface-range while inactive: ge-0/0/2 disable remained (#19259)")
	}
	// Also at Delete/Deactivate preview time on flat-set tree.
	flatActiveBoth := parseSetCommands(t,
		"set interfaces interface-range R member ge-0/0/2",
		"set interfaces interface-range R disable",
		"set interfaces ge-0/0/2 disable",
		"deactivate interfaces ge-0/0/2 disable",
	)
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "delete interfaces interface-range", flatActiveBoth); err == nil {
		t.Fatal("Delete-time gate allowed deleting active interface-range while inactive: ge-0/0/2 disable remained (#19259)")
	}
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "deactivate interfaces interface-range", flatActiveBoth); err == nil {
		t.Fatal("Deactivate-time gate allowed deactivating active interface-range while inactive: ge-0/0/2 disable remained (#19259)")
	}
}

// Seat 1 MAJOR: `insert` reordering overlapping interface-ranges changes which
// range's scalar wins on a member interface, and copy/rename/insert preview
// must never mutate the caller's candidate tree.
func TestInterfaceRangeInsertCopyRenameAndNonMutation19259(t *testing.T) {
	cfg := ifaceRangeAuthzCfg19259(t, `
            permissions [ configure view ];
            deny-configuration "interfaces ge-0/0/2 mtu 9000";`)

	// R2 (mtu 9000) is BEFORE R1 (mtu 1500), so R1 wins on ge-0/0/2 (effective mtu 1500).
	cand := parseHierText(t, `
interfaces {
    interface-range R2 {
        member ge-0/0/2;
        mtu 9000;
    }
    interface-range R1 {
        member ge-0/0/2;
        mtu 1500;
    }
}
`)
	beforeText := cand.FormatSet()

	// Reordering R2 after R1 makes R2 win -> effective `interfaces ge-0/0/2 mtu 9000` -> DENIED!
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "insert interfaces interface-range R2 after interface-range R1", cand); err == nil {
		t.Fatal("insert reordering interface-range R2 after R1 to expose denied ge-0/0/2 mtu 9000 was ALLOWED (#19259)")
	}
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", []string{"interfaces"}, "insert interface-range R2 after interface-range R1", cand); err == nil {
		t.Fatal("cursor-relative insert reordering interface-range R2 after R1 was ALLOWED (#19259)")
	}
	// Candidate must not have been mutated by preview adjudication.
	if got := cand.FormatSet(); got != beforeText {
		t.Fatalf("AuthorizeConfigMutationExpanded mutated caller's candidate tree:\nbefore:\n%s\nafter:\n%s", beforeText, got)
	}

	// Copy/rename preview: renaming ge-0/0/2 (which holds explicit mtu 1500)
	// to ge-0/0/9 unmasks R's mtu 9000 on ge-0/0/2 -> DENIED!
	candRename := parseSetCommands(t,
		"set interfaces interface-range R member ge-0/0/2",
		"set interfaces interface-range R mtu 9000",
		"set interfaces ge-0/0/2 mtu 1500",
	)
	renameBefore := candRename.FormatSet()
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "rename interfaces ge-0/0/2 to ge-0/0/9", candRename); err == nil {
		t.Fatal("rename interfaces ge-0/0/2 to ge-0/0/9 unmasking denied range mtu 9000 was ALLOWED (#19259)")
	}
	if got := candRename.FormatSet(); got != renameBefore {
		t.Fatalf("rename preview mutated caller's candidate tree")
	}

	// Copy preview: copying a group body into an already-applied group name
	// that carries a denied interface-range is caught immediately.
	cfgGe2 := denyGe2Cfg19259(t)
	candCopy := parseHierText(t, `
groups {
    SRC {
        interfaces {
            interface-range R {
                member ge-0/0/2;
                disable;
            }
        }
    }
}
`)
	if err := AuthorizeConfigMutationExpanded(cfgGe2, "limited", nil, "copy groups SRC to DST", candCopy); err != nil {
		t.Fatalf("copying unapplied group should be allowed: %v", err)
	}
}

// Seat 1 MAJOR: candidate-aware load authorization catches two-step loads and
// loads deleting a member override against a pre-existing candidate.
func TestAuthorizeConfigLoadOnCandidate19259(t *testing.T) {
	cfg := denyGe2Cfg19259(t)

	// Two-step load: candidate already has member-range ge-0/0/1..3; second
	// load adds only `disable` (harmless in isolation, denied once merged).
	staged := parseSetCommands(t, "set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3")
	if err := AuthorizeConfigLoadOnCandidate(cfg, "limited", staged, "set", "set interfaces interface-range R disable"); err == nil {
		t.Fatal("two-step load set adding disable to staged range spanning ge-0/0/2 was ALLOWED (#19259)")
	}
	if err := AuthorizeConfigLoadOnCandidate(cfg, "limited", staged, "merge", "interfaces { interface-range R { disable; } }"); err == nil {
		t.Fatal("two-step hierarchical load merge adding disable to staged range spanning ge-0/0/2 was ALLOWED (#19259)")
	}

	// Single-step load deleting member scalar override against pre-existing candidate.
	cfgMtu := ifaceRangeAuthzCfg19259(t, `
            permissions [ configure view ];
            deny-configuration "interfaces ge-0/0/2 mtu 9000";`)
	candOverride := parseSetCommands(t,
		"set interfaces interface-range R member-range ge-0/0/1 to ge-0/0/3",
		"set interfaces interface-range R mtu 9000",
		"set interfaces ge-0/0/2 mtu 1500",
	)
	if err := AuthorizeConfigLoadOnCandidate(cfgMtu, "limited", candOverride, "set", "delete interfaces ge-0/0/2 mtu"); err == nil {
		t.Fatal("load set deleting ge-0/0/2 mtu override unmasking denied range mtu 9000 was ALLOWED (#19259)")
	}
}

// Seat 2 MAJOR: trailing `;` on flat verbs must not bypass expanded preview
// adjudication for a surcharged-only (!PermAll, no-regex) class.
func TestTrailingSemicolonSurchargedExpandedPreview19259(t *testing.T) {
	tree, errs := NewParser(`
system {
    login {
        class limited {
            permissions [ configure view ];
        }
    }
}
`).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse fixture: %v", errs)
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("compile fixture: %v", err)
	}
	if _, restricted, err := ConfigurationLoginRegexesFor(cfg, "limited"); err != nil || restricted {
		t.Fatalf("expected no-regex class (restricted=%v err=%v)", restricted, err)
	}
	if fenced, err := CredentialSurchargeCheck16080(cfg, "limited"); err != nil || !fenced {
		t.Fatalf("expected surcharged class (fenced=%v err=%v)", fenced, err)
	}
	cand := parseSetCommands(t, "set groups G system root-authentication plain-text-password hunter2")
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "set apply-groups G;", cand); err == nil {
		t.Fatal("trailing semicolon `set apply-groups G;` bypassed surcharged expanded preview (#19259)")
	}
	candArch := parseSetCommands(t, "set groups G system archival configuration transfer-on-commit")
	if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, "set apply-groups G;", candArch); err == nil {
		t.Fatal("trailing semicolon `set apply-groups G;` bypassed archival surcharge expanded preview (#19259)")
	}
}

// Seat 2 MAJOR: symmetric empty-interfaces pruning prevents allow-configuration
// false positives with groups + inactive: child, and preserves annotated
// interfaces containers.
func TestSymmetricEmptyInterfacesPruningAndAnnotations19259(t *testing.T) {
	cfg := ifaceRangeAuthzCfg19259(t, `
            permissions [ configure view ];
            allow-configuration "(interfaces interface-range|interfaces ge-0/0/1|system host-name)";`)

	active := parseHierText(t, `
groups {
    G {
        system {
            host-name ok;
        }
    }
}
apply-groups G;
interfaces {
    inactive: ge-0/0/2 {
        description d;
    }
}
`)
	cand := active.Clone()
	if err := cand.SetPath([]string{"interfaces", "interface-range", "OK", "member", "ge-0/0/1"}); err != nil {
		t.Fatalf("set member: %v", err)
	}
	if err := AuthorizeExpandedCandidate(cfg, "limited", cand, active); err != nil {
		t.Fatalf("allow-configuration + groups + inactive child falsely refused member-only range: %v (#19259)", err)
	}

	// Annotated empty interfaces container must not be pruned by expansion.
	annotated := parseHierText(t, `
/* keep-interfaces-comment */
interfaces {
    interface-range OK {
        member ge-0/0/1;
    }
}
`)
	lines, err := ExpandedMutationLines(annotated)
	if err != nil {
		t.Fatalf("ExpandedMutationLines annotated: %v", err)
	}
	if !strings.Contains(strings.Join(lines, "\n"), "annotate interfaces") {
		t.Fatalf("annotated interfaces container was erroneously pruned: %v", lines)
	}
}

// Seat 3 MAJOR: pre-existing active interface-range + unrelated edits on an
// allowed interface and an unrelated hierarchy must stay ALLOWED at both
// Set-time and Commit-time.
func TestPreExistingActiveRangeUnrelatedEditsAllowed19259(t *testing.T) {
	cfg := denyGe2Cfg19259(t)
	active := parseHierText(t, `
system {
    login {
        class limited {
            permissions [ configure view ];
            deny-configuration "interfaces ge-0/0/2";
        }
    }
}
interfaces {
    interface-range ADMIN {
        member-range ge-0/0/1 to ge-0/0/3;
        disable;
    }
}
`)
	for _, cmd := range []string{
		"set interfaces ge-0/0/1 description ok",
		"set system host-name ok",
	} {
		if err := AuthorizeConfigMutationExpanded(cfg, "limited", nil, cmd, active); err != nil {
			t.Errorf("Set-time gate falsely refused unrelated %q with active ADMIN range: %v", cmd, err)
		}
	}
	cand := active.Clone()
	if err := cand.SetPath([]string{"interfaces", "ge-0/0/1", "description", "ok"}); err != nil {
		t.Fatalf("set ge-0/0/1 description: %v", err)
	}
	if err := cand.SetPath([]string{"system", "host-name", "ok"}); err != nil {
		t.Fatalf("set host-name: %v", err)
	}
	if err := AuthorizeExpandedCandidate(cfg, "limited", cand, active); err != nil {
		t.Fatalf("Commit gate falsely refused unrelated edits with active ADMIN range: %v", err)
	}
}
