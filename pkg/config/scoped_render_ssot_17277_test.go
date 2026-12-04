package config

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// #17277 (R4-Q26-05): All scoped show render surfaces (hierarchical, set,
// JSON, XML, inheritance, compare) share ONE format-independent pipeline
// (selectScoped -> renderScoped<Format>) for both cleartext and redacted
// modes. These tests pin:
//   1. Context-gated and URL secret masking across all 6 surfaces × {cleartext,
//      redacted} × the #15979/#15942/#15973 secret shapes (including
//      apply-groups inherited secrets and deep scopes where gating ancestors
//      are consumed into parentPrefix).
//   2. Exact byte-for-byte parity between cleartext and redacted renders on
//      non-secret configs (including annotations, inactive flags, multi-match,
//      closed `from prefix-list [ ... ]` authored quotes, ordered policy JSON,
//      and empty/whole-tree paths).
//   3. Edge cases: nil tree, empty tree, missing/partial paths, and one-sided
//      compare (added/deleted secret subtrees).
//   4. Static SSOT guard: exactly one parent-prefix calculation and one
//      navigateWalk call across ast_format.go / ast_redact.go, inside
//      selectScoped, with every redacted entry point delegating to the shared
//      pipeline.

func TestScopedRenderMatrixContextGatedSecrets17277(t *testing.T) {
	const (
		leakSNMP      = "LEAK-SNMP-COMM-17277"
		leakSNMP2     = "LEAK-SNMP-ALT-17277"
		leakOSPF      = "LEAK-OSPF-MD5-17277"
		leakOSPFNew   = "LEAK-OSPF-MD5-NEW-17277"
		leakArchivePW = "LEAK-ARCHIVE-PW-17277"
		leakArchiveU  = "LEAK-ARCHIVE-URLPW-17277"
		leakDDNSPW    = "LEAK-DDNS-PW-17277"
		leakDDNSU     = "LEAK-DDNS-URLPW-17277"
		leakGroupSNMP = "LEAK-GROUP-SNMP-17277"
	)

	type matrixCase struct {
		name            string
		oldTree         *ConfigTree
		newTree         *ConfigTree
		path            []string
		canaries        []string // every canary must appear in cleartext and NEVER in redacted
		wantMask        string   // required placeholder/marker in redacted output
		wantKeep        string   // non-secret structural content that must survive in redacted output
		onlyInheritance bool     // true for apply-groups expanded subtree absent from unexpanded tree
		skipInheritance bool     // true for `groups` template path stripped by expandForInheritance
	}

	snmpBase := buildRedactTree(t, []string{
		"set snmp community " + leakSNMP + " authorization read-only",
		"set snmp community " + leakSNMP2 + " authorization read-only",
		"set system host-name fw-17277",
	})
	snmpChanged := snmpBase.Clone()
	if err := snmpChanged.SetPath([]string{"snmp", "community", leakSNMP, "authorization", "read-write"}); err != nil {
		t.Fatalf("SetPath snmp: %v", err)
	}

	ospfBase := buildRedactTree(t, []string{
		"set protocols ospf area 0.0.0.0 interface ge-0-0-1 authentication md5 1 key " + leakOSPF,
	})
	ospfChanged := buildRedactTree(t, []string{
		"set protocols ospf area 0.0.0.0 interface ge-0-0-1 authentication md5 1 key " + leakOSPFNew,
	})

	archiveBase := buildRedactTree(t, []string{
		`set system archival configuration archive-sites "scp://user:` + leakArchiveU + `@host/dir" password "` + leakArchivePW + `"`,
		"set system archival configuration transfer-on-commit",
	})
	archiveChanged := archiveBase.Clone()
	if err := archiveChanged.SetPath([]string{"system", "archival", "configuration", "transfer-interval", "60"}); err != nil {
		t.Fatalf("SetPath archive: %v", err)
	}

	ddnsBase := buildRedactTree(t, []string{
		"set system services dynamic-dns provider dy backend dyndns2",
		`set system services dynamic-dns provider dy server "https://user:` + leakDDNSU + `@ddns.example/nic/update"`,
		"set system services dynamic-dns provider dy password " + leakDDNSPW,
	})
	ddnsChanged := ddnsBase.Clone()
	if err := ddnsChanged.SetPath([]string{"system", "services", "dynamic-dns", "provider", "dy", "backend", "noip"}); err != nil {
		t.Fatalf("SetPath ddns: %v", err)
	}

	groupTree := parseHierText(t, `groups {
    g-secrets {
        snmp {
            community `+leakGroupSNMP+` {
                authorization read-only;
            }
        }
    }
}
apply-groups g-secrets;
system { host-name fw-17277; }
`)
	groupTreeChanged := parseHierText(t, `groups {
    g-secrets {
        snmp {
            community `+leakGroupSNMP+` {
                authorization read-write;
            }
        }
    }
}
apply-groups g-secrets;
system { host-name fw-17277; }
`)

	cases := []matrixCase{
		{
			name:     "snmp_community_bare_keyword",
			oldTree:  snmpBase,
			newTree:  snmpChanged,
			path:     []string{"snmp", "community"},
			canaries: []string{leakSNMP},
			wantMask: SecretDataPlaceholder,
			wantKeep: "read-only",
		},
		{
			name:     "snmp_community_secret_identity",
			oldTree:  snmpBase,
			newTree:  snmpChanged,
			path:     []string{"snmp", "community", leakSNMP},
			canaries: []string{leakSNMP},
			wantMask: SecretDataPlaceholder,
			wantKeep: "read-only",
		},
		{
			name:     "ospf_md5_interface_scope",
			oldTree:  ospfBase,
			newTree:  ospfChanged,
			path:     []string{"protocols", "ospf", "area", "0.0.0.0", "interface", "ge-0-0-1"},
			canaries: []string{leakOSPF},
			wantMask: SecretDataPlaceholder,
			wantKeep: "md5",
		},
		{
			name:     "ospf_md5_deep_key_leaf_scope",
			oldTree:  ospfBase,
			newTree:  ospfChanged,
			path:     []string{"protocols", "ospf", "area", "0.0.0.0", "interface", "ge-0-0-1", "authentication", "md5", "1", "key"},
			canaries: []string{leakOSPF},
			wantMask: SecretDataPlaceholder,
			wantKeep: "key",
		},
		{
			name:     "archive_sites_configuration_scope",
			oldTree:  archiveBase,
			newTree:  archiveChanged,
			path:     []string{"system", "archival", "configuration"},
			canaries: []string{leakArchivePW, leakArchiveU},
			wantMask: SecretDataPlaceholder,
			wantKeep: "host/dir",
		},
		{
			name:     "ddns_provider_scope",
			oldTree:  ddnsBase,
			newTree:  ddnsChanged,
			path:     []string{"system", "services", "dynamic-dns", "provider", "dy"},
			canaries: []string{leakDDNSPW, leakDDNSU},
			wantMask: SecretDataPlaceholder,
			wantKeep: "ddns.example/nic/update",
		},
		{
			name:            "groups_stanza_snmp_community",
			oldTree:         groupTree,
			newTree:         groupTreeChanged,
			path:            []string{"groups", "g-secrets", "snmp", "community"},
			canaries:        []string{leakGroupSNMP},
			wantMask:        SecretDataPlaceholder,
			wantKeep:        "read-only",
			skipInheritance: true,
		},
		{
			name:            "apply_groups_inherited_snmp_community",
			oldTree:         groupTree,
			newTree:         groupTreeChanged,
			path:            []string{"snmp", "community"},
			canaries:        []string{leakGroupSNMP},
			wantMask:        SecretDataPlaceholder,
			wantKeep:        "was inherited from group 'g-secrets'",
			onlyInheritance: true,
		},
		{
			name:            "apply_groups_whole_tree_inheritance",
			oldTree:         groupTree,
			newTree:         groupTreeChanged,
			path:            nil,
			canaries:        []string{leakGroupSNMP},
			wantMask:        SecretDataPlaceholder,
			wantKeep:        "was inherited from group 'g-secrets'",
			onlyInheritance: true,
		},
	}

	type surfaceSpec struct {
		name      string
		cleartext func(oldTree, newTree *ConfigTree, path []string) (string, error)
		redacted  func(oldTree, newTree *ConfigTree, path []string) (string, error)
		// compare diffs oldTree vs newTree; if a leaf was unchanged on both sides
		// it appears as collapsed/omitted in diffNodes, so canaries on unchanged
		// leaves aren't guaranteed to appear in cleartext compare output.
		isCompare bool
	}

	surfaces := []surfaceSpec{
		{
			name: "hierarchical",
			cleartext: func(oldTree, _ *ConfigTree, path []string) (string, error) {
				return oldTree.FormatPath(path), nil
			},
			redacted: func(oldTree, _ *ConfigTree, path []string) (string, error) {
				return oldTree.FormatPathRedacted(path), nil
			},
		},
		{
			name: "set",
			cleartext: func(oldTree, _ *ConfigTree, path []string) (string, error) {
				return oldTree.FormatPathSet(path), nil
			},
			redacted: func(oldTree, _ *ConfigTree, path []string) (string, error) {
				return oldTree.FormatPathSetRedacted(path), nil
			},
		},
		{
			name: "json",
			cleartext: func(oldTree, _ *ConfigTree, path []string) (string, error) {
				return oldTree.FormatPathJSON(path), nil
			},
			redacted: func(oldTree, _ *ConfigTree, path []string) (string, error) {
				return oldTree.FormatPathJSONRedacted(path), nil
			},
		},
		{
			name: "xml",
			cleartext: func(oldTree, _ *ConfigTree, path []string) (string, error) {
				return oldTree.FormatPathXML(path), nil
			},
			redacted: func(oldTree, _ *ConfigTree, path []string) (string, error) {
				return oldTree.FormatPathXMLRedacted(path), nil
			},
		},
		{
			name: "inheritance",
			cleartext: func(oldTree, _ *ConfigTree, path []string) (string, error) {
				return oldTree.FormatPathInheritanceForNode(path, -1)
			},
			redacted: func(oldTree, _ *ConfigTree, path []string) (string, error) {
				return oldTree.FormatPathInheritanceRedactedForNode(path, -1)
			},
		},
		{
			name: "compare",
			cleartext: func(oldTree, newTree *ConfigTree, path []string) (string, error) {
				return FormatCompareAtPath(oldTree, newTree, path), nil
			},
			redacted: func(oldTree, newTree *ConfigTree, path []string) (string, error) {
				return FormatCompareRedactedAtPath(oldTree, newTree, path), nil
			},
			isCompare: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origBefore := tc.oldTree.Format()
			for _, sf := range surfaces {
				if tc.onlyInheritance && sf.name != "inheritance" {
					continue
				}
				if tc.skipInheritance && sf.name == "inheritance" {
					t.Run(sf.name, func(t *testing.T) {
						// expandForInheritance strips the `groups` stanza, so both
						// cleartext and redacted scoped inheritance render empty.
						clearOut, err := sf.cleartext(tc.oldTree, tc.newTree, tc.path)
						if err != nil || clearOut != "" {
							t.Errorf("cleartext inheritance(%v) = (%q, %v), want empty/nil", tc.path, clearOut, err)
						}
						redOut, err := sf.redacted(tc.oldTree, tc.newTree, tc.path)
						if err != nil || redOut != "" {
							t.Errorf("redacted inheritance(%v) = (%q, %v), want empty/nil", tc.path, redOut, err)
						}
					})
					continue
				}
				t.Run(sf.name, func(t *testing.T) {
					clearOut, err := sf.cleartext(tc.oldTree, tc.newTree, tc.path)
					if err != nil {
						t.Fatalf("cleartext %s(%v): %v", sf.name, tc.path, err)
					}
					if clearOut == "" {
						t.Fatalf("cleartext %s(%v) returned empty output", sf.name, tc.path)
					}
					if strings.Contains(clearOut, SecretDataPlaceholder) {
						t.Errorf("cleartext %s(%v) unexpectedly contained placeholder:\n%s", sf.name, tc.path, clearOut)
					}
					if !sf.isCompare {
						for _, canary := range tc.canaries {
							if !strings.Contains(clearOut, canary) {
								t.Errorf("cleartext %s(%v) positive control lost canary %q:\n%s", sf.name, tc.path, canary, clearOut)
							}
						}
					} else {
						// Compare positive control: at least one canary appears in cleartext diff
						// when the secret or its context changed.
						if tc.name == "snmp_community_bare_keyword" || tc.name == "snmp_community_secret_identity" ||
							tc.name == "ospf_md5_interface_scope" || tc.name == "ospf_md5_deep_key_leaf_scope" ||
							tc.name == "groups_stanza_snmp_community" {
							if !strings.Contains(clearOut, tc.canaries[0]) {
								t.Errorf("cleartext compare(%v) positive control lost canary %q:\n%s", tc.path, tc.canaries[0], clearOut)
							}
						}
					}

					redOut, err := sf.redacted(tc.oldTree, tc.newTree, tc.path)
					if err != nil {
						t.Fatalf("redacted %s(%v): %v", sf.name, tc.path, err)
					}
					if redOut == "" {
						t.Fatalf("redacted %s(%v) returned empty output", sf.name, tc.path)
					}
					for _, canary := range tc.canaries {
						if strings.Contains(redOut, canary) {
							t.Errorf("redacted %s(%v) LEAKED secret canary %q:\n%s", sf.name, tc.path, canary, redOut)
						}
					}
					if strings.Contains(redOut, leakOSPFNew) {
						t.Errorf("redacted %s(%v) LEAKED new secret canary %q:\n%s", sf.name, tc.path, leakOSPFNew, redOut)
					}
					if !sf.isCompare {
						if !strings.Contains(redOut, tc.wantMask) {
							t.Errorf("redacted %s(%v) omitted mask %q:\n%s", sf.name, tc.path, tc.wantMask, redOut)
						}
						if tc.wantKeep != "" && !strings.Contains(redOut, tc.wantKeep) {
							t.Errorf("redacted %s(%v) lost non-secret content %q:\n%s", sf.name, tc.path, tc.wantKeep, redOut)
						}
					}
				})
			}
			if after := tc.oldTree.Format(); after != origBefore {
				t.Errorf("scoped renders mutated source tree:\nbefore:\n%s\nafter:\n%s", origBefore, after)
			}
		})
	}

	// Descendant scope passing THROUGH a secret identity token (#15973):
	// displayPrefix must mask the ancestor identity in set, JSON, and compare.
	t.Run("descendant_scope_masks_display_prefix", func(t *testing.T) {
		path := []string{"snmp", "community", leakSNMP, "authorization"}
		clearSet := snmpBase.FormatPathSet(path)
		if !strings.Contains(clearSet, leakSNMP) {
			t.Fatalf("cleartext descendant set lost canary:\n%s", clearSet)
		}
		redSet := snmpBase.FormatPathSetRedacted(path)
		if strings.Contains(redSet, leakSNMP) || !strings.Contains(redSet, SecretDataPlaceholder) || !strings.Contains(redSet, "read-only") {
			t.Errorf("redacted descendant set = %q, want masked prefix + read-only", redSet)
		}

		clearDiff := FormatCompareAtPath(snmpBase, snmpChanged, path)
		if !strings.Contains(clearDiff, leakSNMP) {
			t.Fatalf("cleartext descendant compare lost canary:\n%s", clearDiff)
		}
		redDiff := FormatCompareRedactedAtPath(snmpBase, snmpChanged, path)
		if strings.Contains(redDiff, leakSNMP) || !strings.Contains(redDiff, SecretDataPlaceholder) || !strings.Contains(redDiff, "read-write") {
			t.Errorf("redacted descendant compare = %q, want masked [edit] prefix + read-write", redDiff)
		}

		redJSON := snmpBase.FormatPathJSONRedacted(path)
		if strings.Contains(redJSON, leakSNMP) || !strings.Contains(redJSON, "read-only") {
			t.Errorf("redacted descendant JSON = %q, want no canary + read-only", redJSON)
		}
	})
}

func TestScopedRenderCleartextRedactedParity17277(t *testing.T) {
	// Non-secret config exercising annotations, inactive markers, multi-key
	// containers, repeated keywords, ordered security policies, apply-groups
	// inheritance, and a closed `from prefix-list [ PL2 "then" ]` leaf whose
	// formatting depends on formatNodeKeyPath (previously drifted in
	// renderScopedHierarchical15942 / FormatPathInheritanceRedactedForNode).
	base := parseHierText(t, `groups {
    g-base {
        system {
            domain-name example.com;
        }
    }
}
apply-groups g-base;
/* system note */
system {
    host-name fw-parity;
    inactive: services {
        ssh;
    }
}
policy-options {
    policy-statement ps1 {
        term t1 {
            from prefix-list [ PL2 "then" ];
            then accept;
        }
    }
}
security {
    policies {
        from-zone trust to-zone untrust {
            policy p-second {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
            policy p-first {
                match { source-address any; destination-address any; application any; }
                then { deny; }
            }
        }
    }
}
`)
	modified := base.Clone()
	if err := modified.SetPath([]string{"system", "host-name", "fw-parity-2"}); err != nil {
		t.Fatalf("SetPath: %v", err)
	}

	paths := [][]string{
		nil,
		{},
		{"system"},
		{"system", "services"},
		{"policy-options", "policy-statement", "ps1", "term", "t1", "from"},
		{"security", "policies", "from-zone", "trust", "to-zone", "untrust"},
		{"security", "policies", "from-zone", "trust"},
	}

	for _, path := range paths {
		label := strings.Join(path, "/")
		if label == "" {
			label = "<root>"
		}
		t.Run(label, func(t *testing.T) {
			if got, want := base.FormatPathRedacted(path), base.FormatPath(path); got != want {
				t.Errorf("FormatPath parity mismatch:\nredacted:\n%s\ncleartext:\n%s", got, want)
			}
			if got, want := base.FormatPathSetRedacted(path), base.FormatPathSet(path); got != want {
				t.Errorf("FormatPathSet parity mismatch:\nredacted:\n%s\ncleartext:\n%s", got, want)
			}
			if got, want := base.FormatPathJSONRedacted(path), base.FormatPathJSON(path); got != want {
				t.Errorf("FormatPathJSON parity mismatch:\nredacted:\n%s\ncleartext:\n%s", got, want)
			}
			if got, want := base.FormatPathXMLRedacted(path), base.FormatPathXML(path); got != want {
				t.Errorf("FormatPathXML parity mismatch:\nredacted:\n%s\ncleartext:\n%s", got, want)
			}
			clearInh, err := base.FormatPathInheritanceForNode(path, -1)
			if err != nil {
				t.Fatalf("FormatPathInheritanceForNode: %v", err)
			}
			redInh, err := base.FormatPathInheritanceRedactedForNode(path, -1)
			if err != nil {
				t.Fatalf("FormatPathInheritanceRedactedForNode: %v", err)
			}
			if redInh != clearInh {
				t.Errorf("FormatPathInheritance parity mismatch:\nredacted:\n%s\ncleartext:\n%s", redInh, clearInh)
			}
			if got, want := FormatCompareRedactedAtPath(base, modified, path), FormatCompareAtPath(base, modified, path); got != want {
				t.Errorf("FormatCompareAtPath parity mismatch:\nredacted:\n%s\ncleartext:\n%s", got, want)
			}
		})
	}

	// Whole-tree redacted scoped calls with nil path must match RedactedClone().Format*().
	withSecret := buildRedactTree(t, []string{
		"set snmp community TOP-SECRET-17277 authorization read-only",
		"set system host-name fw-whole",
	})
	cloned := withSecret.RedactedClone()
	if got, want := withSecret.FormatPathRedacted(nil), cloned.Format(); got != want {
		t.Errorf("FormatPathRedacted(nil) != RedactedClone().Format():\ngot:\n%s\nwant:\n%s", got, want)
	}
	if got, want := withSecret.FormatPathSetRedacted(nil), cloned.FormatSet(); got != want {
		t.Errorf("FormatPathSetRedacted(nil) != RedactedClone().FormatSet():\ngot:\n%s\nwant:\n%s", got, want)
	}
	if got, want := withSecret.FormatPathJSONRedacted(nil), cloned.FormatJSON(); got != want {
		t.Errorf("FormatPathJSONRedacted(nil) != RedactedClone().FormatJSON():\ngot:\n%s\nwant:\n%s", got, want)
	}
	if got, want := withSecret.FormatPathXMLRedacted(nil), cloned.FormatXML(); got != want {
		t.Errorf("FormatPathXMLRedacted(nil) != RedactedClone().FormatXML():\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestScopedRenderEdgeCases17277(t *testing.T) {
	t.Run("nil_tree", func(t *testing.T) {
		var nilTree *ConfigTree
		for _, path := range [][]string{nil, {"system"}} {
			if out := nilTree.FormatPath(path); out != "" {
				t.Errorf("nil.FormatPath(%v) = %q, want empty", path, out)
			}
			if out := nilTree.FormatPathRedacted(path); out != "" {
				t.Errorf("nil.FormatPathRedacted(%v) = %q, want empty", path, out)
			}
			if out := nilTree.FormatPathSet(path); out != "" {
				t.Errorf("nil.FormatPathSet(%v) = %q, want empty", path, out)
			}
			if out := nilTree.FormatPathSetRedacted(path); out != "" {
				t.Errorf("nil.FormatPathSetRedacted(%v) = %q, want empty", path, out)
			}
			if out := nilTree.FormatPathJSON(path); out != "" {
				t.Errorf("nil.FormatPathJSON(%v) = %q, want empty", path, out)
			}
			if out := nilTree.FormatPathJSONRedacted(path); out != "" {
				t.Errorf("nil.FormatPathJSONRedacted(%v) = %q, want empty", path, out)
			}
			if out := nilTree.FormatPathXML(path); out != "" {
				t.Errorf("nil.FormatPathXML(%v) = %q, want empty", path, out)
			}
			if out := nilTree.FormatPathXMLRedacted(path); out != "" {
				t.Errorf("nil.FormatPathXMLRedacted(%v) = %q, want empty", path, out)
			}
			if out, err := nilTree.FormatPathInheritanceForNode(path, -1); err != nil || out != "" {
				t.Errorf("nil.FormatPathInheritanceForNode(%v) = (%q, %v), want empty/nil", path, out, err)
			}
			if out, err := nilTree.FormatPathInheritanceRedactedForNode(path, -1); err != nil || out != "" {
				t.Errorf("nil.FormatPathInheritanceRedactedForNode(%v) = (%q, %v), want empty/nil", path, out, err)
			}
			if out := FormatCompareAtPath(nilTree, nilTree, path); out != "" {
				t.Errorf("FormatCompareAtPath(nil, nil, %v) = %q, want empty", path, out)
			}
			if out := FormatCompareRedactedAtPath(nilTree, nilTree, path); out != "" {
				t.Errorf("FormatCompareRedactedAtPath(nil, nil, %v) = %q, want empty", path, out)
			}
		}
	})

	t.Run("empty_tree_empty_path_parity", func(t *testing.T) {
		empty := &ConfigTree{}
		if got, want := empty.FormatPathRedacted(nil), empty.FormatPath(nil); got != want {
			t.Errorf("empty hierarchical mismatch: %q vs %q", got, want)
		}
		if got, want := empty.FormatPathSetRedacted(nil), empty.FormatPathSet(nil); got != want {
			t.Errorf("empty set mismatch: %q vs %q", got, want)
		}
		if got, want := empty.FormatPathJSONRedacted(nil), empty.FormatPathJSON(nil); got != want || got != "{}\n" {
			t.Errorf("empty JSON mismatch: redacted=%q cleartext=%q want={}\\n", got, want)
		}
		if got, want := empty.FormatPathXMLRedacted(nil), empty.FormatPathXML(nil); got != want || !strings.Contains(got, "<configuration>") {
			t.Errorf("empty XML mismatch: redacted=%q cleartext=%q", got, want)
		}
		clearInh, err := empty.FormatPathInheritanceForNode(nil, -1)
		if err != nil {
			t.Fatalf("empty cleartext inheritance: %v", err)
		}
		redInh, err := empty.FormatPathInheritanceRedactedForNode(nil, -1)
		if err != nil {
			t.Fatalf("empty redacted inheritance: %v", err)
		}
		if redInh != clearInh || redInh != "" {
			t.Errorf("empty inheritance mismatch: %q vs %q", redInh, clearInh)
		}
	})

	t.Run("missing_and_partial_paths", func(t *testing.T) {
		tree := buildRedactTree(t, []string{
			"set snmp community SECRET-17277 authorization read-only",
			"set system host-name fw-1",
		})
		for _, miss := range [][]string{
			{"nonexistent"},
			{"snmp", "community", "wrong"},
			{"system", "host-name", "fw-1", "extra"},
		} {
			if out := tree.FormatPath(miss); out != "" {
				t.Errorf("FormatPath(%v) = %q, want empty", miss, out)
			}
			if out := tree.FormatPathRedacted(miss); out != "" {
				t.Errorf("FormatPathRedacted(%v) = %q, want empty", miss, out)
			}
			if out := tree.FormatPathSet(miss); out != "" {
				t.Errorf("FormatPathSet(%v) = %q, want empty", miss, out)
			}
			if out := tree.FormatPathSetRedacted(miss); out != "" {
				t.Errorf("FormatPathSetRedacted(%v) = %q, want empty", miss, out)
			}
			if out := tree.FormatPathJSON(miss); out != "" {
				t.Errorf("FormatPathJSON(%v) = %q, want empty", miss, out)
			}
			if out := tree.FormatPathJSONRedacted(miss); out != "" {
				t.Errorf("FormatPathJSONRedacted(%v) = %q, want empty", miss, out)
			}
			if out := tree.FormatPathXML(miss); out != "" {
				t.Errorf("FormatPathXML(%v) = %q, want empty", miss, out)
			}
			if out := tree.FormatPathXMLRedacted(miss); out != "" {
				t.Errorf("FormatPathXMLRedacted(%v) = %q, want empty", miss, out)
			}
			if out, err := tree.FormatPathInheritanceForNode(miss, -1); err != nil || out != "" {
				t.Errorf("FormatPathInheritanceForNode(%v) = (%q, %v), want empty/nil", miss, out, err)
			}
			if out, err := tree.FormatPathInheritanceRedactedForNode(miss, -1); err != nil || out != "" {
				t.Errorf("FormatPathInheritanceRedactedForNode(%v) = (%q, %v), want empty/nil", miss, out, err)
			}
			if out := FormatCompareAtPath(tree, tree, miss); out != "" {
				t.Errorf("FormatCompareAtPath(%v) = %q, want empty", miss, out)
			}
			if out := FormatCompareRedactedAtPath(tree, tree, miss); out != "" {
				t.Errorf("FormatCompareRedactedAtPath(%v) = %q, want empty", miss, out)
			}
		}
	})

	t.Run("one_sided_compare_added_and_deleted_secret", func(t *testing.T) {
		empty := &ConfigTree{}
		withSecret := buildRedactTree(t, []string{
			"set snmp community ONE-SIDED-17277 authorization read-only",
		})
		path := []string{"snmp", "community", "ONE-SIDED-17277"}

		added := FormatCompareRedactedAtPath(empty, withSecret, path)
		if added == "" || strings.Contains(added, "ONE-SIDED-17277") || !strings.Contains(added, SecretDataPlaceholder) {
			t.Errorf("added one-sided redacted compare = %q, want masked non-empty", added)
		}
		deleted := FormatCompareRedactedAtPath(withSecret, empty, path)
		if deleted == "" || strings.Contains(deleted, "ONE-SIDED-17277") || !strings.Contains(deleted, SecretDataPlaceholder) {
			t.Errorf("deleted one-sided redacted compare = %q, want masked non-empty", deleted)
		}
	})
}

// TestScopedRenderSingleKeyDescentNoLeak17277 pins the P0 security invariant
// from Round-1 review: when a caller's selector omits an `args: 1` container's
// instance token (e.g. `api-auth user password`, `api-auth key secret`,
// `dynamic-dns provider password`), navigateWalk still descends by single-key
// matching. selectScoped must redact/fingerprint each cloned match under its
// own full unshifted AST ancestor prefix from navigateWalk(..., true) rather
// than the shortened selector prefix, so credentialShapePositionWalker17806
// never shifts left and leaks cleartext on ANY of the 6 redacted surfaces.
func TestScopedRenderSingleKeyDescentNoLeak17277(t *testing.T) {
	const (
		leakUserAlice    = "LEAK-APIAUTH-ALICE-17277"
		leakUserAliceNew = "LEAK-APIAUTH-ALICE-NEW-17277"
		leakUserBob      = "LEAK-APIAUTH-BOB-17277"
		leakAPIKey       = "LEAK-APIAUTH-KEY-17277"
		leakAPIKeyNew    = "LEAK-APIAUTH-KEY-NEW-17277"
		leakDDNSPW       = "LEAK-DDNS-SINGLEKEY-PW-17277"
		leakDDNSPWNew    = "LEAK-DDNS-SINGLEKEY-PW-NEW-17277"
		leakArchiveURL   = "LEAK-ARCHIVE-DEEP-URLPW-17277"
		leakArchivePW    = "LEAK-ARCHIVE-DEEP-PW-17277"
		leakArchivePWNew = "LEAK-ARCHIVE-DEEP-PW-NEW-17277"
	)

	apiUserOld := buildRedactTree(t, []string{
		"set system services web-management api-auth user alice password " + leakUserAlice,
		"set system services web-management api-auth user bob password " + leakUserBob,
	})
	apiUserNew := buildRedactTree(t, []string{
		"set system services web-management api-auth user alice password " + leakUserAliceNew,
		"set system services web-management api-auth user bob password " + leakUserBob,
	})

	apiKeyOld := buildRedactTree(t, []string{
		"set system services web-management api-auth key k1 secret " + leakAPIKey,
	})
	apiKeyNew := buildRedactTree(t, []string{
		"set system services web-management api-auth key k1 secret " + leakAPIKeyNew,
	})

	ddnsOld := buildRedactTree(t, []string{
		"set system services dynamic-dns provider dy password " + leakDDNSPW,
	})
	ddnsNew := buildRedactTree(t, []string{
		"set system services dynamic-dns provider dy password " + leakDDNSPWNew,
	})

	archiveSiteURL := "scp://user:" + leakArchiveURL + "@host/dir"
	archiveFlatOld := buildRedactTree(t, []string{
		`set system archival configuration archive-sites "` + archiveSiteURL + `" password "` + leakArchivePW + `"`,
	})
	archiveFlatNew := buildRedactTree(t, []string{
		`set system archival configuration archive-sites "` + archiveSiteURL + `" password "` + leakArchivePWNew + `"`,
	})
	archiveHierOld := parseHierText(t, `system {
    archival {
        configuration {
            archive-sites {
                "`+archiveSiteURL+`" {
                    password "`+leakArchivePW+`";
                }
            }
        }
    }
}
`)
	archiveHierNew := parseHierText(t, `system {
    archival {
        configuration {
            archive-sites {
                "`+archiveSiteURL+`" {
                    password "`+leakArchivePWNew+`";
                }
            }
        }
    }
}
`)

	cases := []struct {
		name         string
		oldTree      *ConfigTree
		newTree      *ConfigTree
		path         []string
		oldCanaries  []string
		allCanaries  []string
		wantNoPrefix []string // tokens that must never leak in set/json/compare displayPrefix
	}{
		{
			name:        "api_auth_user_password_omitted_instance",
			oldTree:     apiUserOld,
			newTree:     apiUserNew,
			path:        []string{"system", "services", "web-management", "api-auth", "user", "password"},
			oldCanaries: []string{leakUserAlice, leakUserBob},
			allCanaries: []string{leakUserAlice, leakUserAliceNew, leakUserBob},
		},
		{
			name:        "api_auth_key_secret_omitted_instance",
			oldTree:     apiKeyOld,
			newTree:     apiKeyNew,
			path:        []string{"system", "services", "web-management", "api-auth", "key", "secret"},
			oldCanaries: []string{leakAPIKey},
			allCanaries: []string{leakAPIKey, leakAPIKeyNew},
		},
		{
			name:        "ddns_provider_password_omitted_instance",
			oldTree:     ddnsOld,
			newTree:     ddnsNew,
			path:        []string{"system", "services", "dynamic-dns", "provider", "password"},
			oldCanaries: []string{leakDDNSPW},
			allCanaries: []string{leakDDNSPW, leakDDNSPWNew},
		},
		{
			name:         "archive_sites_url_leaf_scope",
			oldTree:      archiveFlatOld,
			newTree:      archiveFlatNew,
			path:         []string{"system", "archival", "configuration", "archive-sites", archiveSiteURL},
			oldCanaries:  []string{leakArchivePW, leakArchiveURL},
			allCanaries:  []string{leakArchivePW, leakArchivePWNew, leakArchiveURL},
			wantNoPrefix: []string{leakArchiveURL},
		},
		{
			name:         "archive_sites_deep_url_password_scope",
			oldTree:      archiveHierOld,
			newTree:      archiveHierNew,
			path:         []string{"system", "archival", "configuration", "archive-sites", archiveSiteURL, "password"},
			oldCanaries:  []string{leakArchivePW},
			allCanaries:  []string{leakArchivePW, leakArchivePWNew, leakArchiveURL},
			wantNoPrefix: []string{leakArchiveURL},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearInh, err := tc.oldTree.FormatPathInheritanceForNode(tc.path, -1)
			if err != nil {
				t.Fatalf("cleartext FormatPathInheritanceForNode: %v", err)
			}
			redInh, err := tc.oldTree.FormatPathInheritanceRedactedForNode(tc.path, -1)
			if err != nil {
				t.Fatalf("redacted FormatPathInheritanceRedactedForNode: %v", err)
			}

			surfaces := []struct {
				name      string
				cleartext string
				redacted  string
				isCompare bool
			}{
				{"hierarchical", tc.oldTree.FormatPath(tc.path), tc.oldTree.FormatPathRedacted(tc.path), false},
				{"set", tc.oldTree.FormatPathSet(tc.path), tc.oldTree.FormatPathSetRedacted(tc.path), false},
				{"json", tc.oldTree.FormatPathJSON(tc.path), tc.oldTree.FormatPathJSONRedacted(tc.path), false},
				{"xml", tc.oldTree.FormatPathXML(tc.path), tc.oldTree.FormatPathXMLRedacted(tc.path), false},
				{"inheritance", clearInh, redInh, false},
				{"compare", FormatCompareAtPath(tc.oldTree, tc.newTree, tc.path), FormatCompareRedactedAtPath(tc.oldTree, tc.newTree, tc.path), true},
			}

			for _, sf := range surfaces {
				t.Run(sf.name, func(t *testing.T) {
					if sf.cleartext == "" {
						t.Fatalf("cleartext %s returned empty", sf.name)
					}
					if !sf.isCompare {
						for _, c := range tc.oldCanaries {
							if !strings.Contains(sf.cleartext, c) {
								t.Errorf("cleartext %s positive control lost %q:\n%s", sf.name, c, sf.cleartext)
							}
						}
					} else if !strings.Contains(sf.cleartext, tc.oldCanaries[0]) {
						t.Errorf("cleartext compare positive control lost %q:\n%s", tc.oldCanaries[0], sf.cleartext)
					}

					if sf.redacted == "" {
						t.Fatalf("redacted %s returned empty", sf.name)
					}
					for _, c := range tc.allCanaries {
						if strings.Contains(sf.redacted, c) {
							t.Errorf("redacted %s LEAKED %q:\n%s", sf.name, c, sf.redacted)
						}
					}
					for _, c := range tc.wantNoPrefix {
						if strings.Contains(sf.redacted, c) {
							t.Errorf("redacted %s LEAKED display-prefix token %q:\n%s", sf.name, c, sf.redacted)
						}
					}
					if !strings.Contains(sf.redacted, SecretDataPlaceholder) {
						t.Errorf("redacted %s omitted %s:\n%s", sf.name, SecretDataPlaceholder, sf.redacted)
					}
					if sf.isCompare {
						if !strings.Contains(sf.redacted, "[secret fingerprint removed:") {
							t.Errorf("redacted compare missing removed fingerprint metadata:\n%s", sf.redacted)
						}
						if !strings.Contains(sf.redacted, "[secret fingerprint added:") {
							t.Errorf("redacted compare missing added fingerprint metadata:\n%s", sf.redacted)
						}
					}
				})
			}

			// Equal-secret compare must yield "" (no false diff, no leak).
			if same := FormatCompareRedactedAtPath(tc.oldTree, tc.oldTree.Clone(), tc.path); same != "" {
				t.Errorf("equal-secret FormatCompareRedactedAtPath = %q, want empty", same)
			}
		})
	}
}

// TestScopedRenderClusterNodeInheritance17277 verifies explicit cluster nodeID
// (>= 0) inheritance expansion with `${node}` and `apply-groups-except` through
// the shared formatPathInheritance -> selectScoped pipeline.
func TestScopedRenderClusterNodeInheritance17277(t *testing.T) {
	const (
		leakNode0 = "LEAK-NODE0-SNMP-17277"
		leakNode1 = "LEAK-NODE1-SNMP-17277"
		leakBase  = "LEAK-BASE-SNMP-17277"
	)
	tree := parseHierText(t, `groups {
    node0 {
        system { host-name fw-node0; }
        snmp {
            community `+leakNode0+` {
                authorization read-only;
            }
        }
    }
    node1 {
        system { host-name fw-node1; }
        snmp {
            community `+leakNode1+` {
                authorization read-only;
            }
        }
    }
    g-base {
        snmp {
            community `+leakBase+` {
                authorization read-only;
            }
        }
    }
}
apply-groups [ "${node}" g-base ];
snmp {
    apply-groups-except g-base;
}
`)

	for _, tc := range []struct {
		nodeID       int
		wantHost     string
		wantGroup    string
		wantClearSec string
		forbidClear  []string
	}{
		{
			nodeID:       0,
			wantHost:     "fw-node0",
			wantGroup:    "was inherited from group 'node0'",
			wantClearSec: leakNode0,
			forbidClear:  []string{leakNode1, leakBase},
		},
		{
			nodeID:       1,
			wantHost:     "fw-node1",
			wantGroup:    "was inherited from group 'node1'",
			wantClearSec: leakNode1,
			forbidClear:  []string{leakNode0, leakBase},
		},
	} {
		t.Run(fmt.Sprintf("node%d", tc.nodeID), func(t *testing.T) {
			sysRed, err := tree.FormatPathInheritanceRedactedForNode([]string{"system"}, tc.nodeID)
			if err != nil {
				t.Fatalf("system inheritance node%d: %v", tc.nodeID, err)
			}
			if !strings.Contains(sysRed, tc.wantHost) || !strings.Contains(sysRed, tc.wantGroup) {
				t.Errorf("node%d system inheritance missing %q / %q:\n%s", tc.nodeID, tc.wantHost, tc.wantGroup, sysRed)
			}

			snmpClear, err := tree.FormatPathInheritanceForNode([]string{"snmp", "community"}, tc.nodeID)
			if err != nil {
				t.Fatalf("cleartext snmp inheritance node%d: %v", tc.nodeID, err)
			}
			if !strings.Contains(snmpClear, tc.wantClearSec) {
				t.Fatalf("cleartext node%d snmp lost %q:\n%s", tc.nodeID, tc.wantClearSec, snmpClear)
			}
			for _, f := range tc.forbidClear {
				if strings.Contains(snmpClear, f) {
					t.Errorf("cleartext node%d snmp unexpectedly included %q (apply-groups-except or wrong node):\n%s", tc.nodeID, f, snmpClear)
				}
			}

			snmpRed, err := tree.FormatPathInheritanceRedactedForNode([]string{"snmp", "community"}, tc.nodeID)
			if err != nil {
				t.Fatalf("redacted snmp inheritance node%d: %v", tc.nodeID, err)
			}
			if !strings.Contains(snmpRed, SecretDataPlaceholder) || !strings.Contains(snmpRed, tc.wantGroup) {
				t.Errorf("redacted node%d snmp missing placeholder or inheritance annotation:\n%s", tc.nodeID, snmpRed)
			}
			for _, sec := range []string{leakNode0, leakNode1, leakBase} {
				if strings.Contains(snmpRed, sec) {
					t.Errorf("redacted node%d snmp LEAKED %q:\n%s", tc.nodeID, sec, snmpRed)
				}
			}
		})
	}
}

// TestScopedRenderSingleSourceOfTruth17277 enforces the #17277 structural
// acceptance criteria so duplicated scoped pipelines cannot creep back in:
//   - Exactly 1 `len(path)-width` / `len(path)-consumed` parent-prefix slice
//     across all pkg/config/ast_*.go files, inside selectScoped.
//   - Exactly 1 navigateWalk call (and 0 navigatePathWidth / navigatePath calls)
//     across ast_format.go and ast_redact.go, inside selectScoped.
//   - Every redacted scoped entry point in ast_redact.go delegates directly to
//     the shared renderScoped* / formatPathInheritance / formatCompareAtPath
//     helpers without calling navigateWalk / navigatePath*, redactNodes,
//     fingerprintCompareNodes, maskDisplayPrefix, or
//     maskSecretPathComponents15942 directly.
func TestScopedRenderSingleSourceOfTruth17277(t *testing.T) {
	prefixRe := regexp.MustCompile(`len\(path\)\s*-\s*(?:width|consumed)`)

	astFiles, err := filepath.Glob("ast_*.go")
	if err != nil {
		t.Fatalf("glob ast_*.go: %v", err)
	}
	if len(astFiles) == 0 {
		t.Fatal("glob ast_*.go matched no files")
	}

	var prefixHits []string
	for _, name := range astFiles {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			if prefixRe.MatchString(line) {
				prefixHits = append(prefixHits, fmt.Sprintf("%s:%d: %s", name, i+1, strings.TrimSpace(line)))
			}
		}
	}
	if len(prefixHits) != 1 {
		t.Fatalf("parent-prefix slice count across ast_*.go = %d, want exactly 1 (inside selectScoped):\n%s",
			len(prefixHits), strings.Join(prefixHits, "\n"))
	}

	fset := token.NewFileSet()
	var navWalkCallers, navWidthCallers, navCallers []string
	redactedEntrypoints := map[string]bool{
		"FormatPathRedacted":                   true,
		"FormatPathSetRedacted":                true,
		"FormatPathJSONRedacted":               true,
		"FormatPathXMLRedacted":                true,
		"FormatPathInheritanceRedactedForNode": true,
		"FormatCompareRedacted":                true,
		"FormatCompareRedactedAtPath":          true,
	}
	forbiddenDirectCalls := map[string]bool{
		"navigateWalk":                  true,
		"navigatePath":                  true,
		"navigatePathWidth":             true,
		"redactNodes":                   true,
		"fingerprintCompareNodes":       true,
		"maskDisplayPrefix":             true,
		"maskSecretPathComponents15942": true,
	}
	seenEntrypoints := make(map[string]bool)

	for _, file := range []string{"ast_format.go", "ast_redact.go"} {
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			fnName := fn.Name.Name
			if file == "ast_redact.go" && redactedEntrypoints[fnName] {
				seenEntrypoints[fnName] = true
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				ident, ok := call.Fun.(*ast.Ident)
				if !ok {
					return true
				}
				switch ident.Name {
				case "navigateWalk":
					navWalkCallers = append(navWalkCallers, file+":"+fnName)
				case "navigatePathWidth":
					navWidthCallers = append(navWidthCallers, file+":"+fnName)
				case "navigatePath":
					navCallers = append(navCallers, file+":"+fnName)
				}
				if file == "ast_redact.go" && redactedEntrypoints[fnName] && forbiddenDirectCalls[ident.Name] {
					t.Errorf("%s:%s must delegate through selectScoped + shared render helper, not call %s directly",
						file, fnName, ident.Name)
				}
				return true
			})
		}
	}

	if len(navWalkCallers) != 1 || navWalkCallers[0] != "ast_format.go:selectScoped" {
		t.Errorf("navigateWalk callers in ast_format.go/ast_redact.go = %v, want [ast_format.go:selectScoped]", navWalkCallers)
	}
	if len(navWidthCallers) != 0 {
		t.Errorf("navigatePathWidth callers in ast_format.go/ast_redact.go = %v, want none (use selectScoped)", navWidthCallers)
	}
	if len(navCallers) != 0 {
		t.Errorf("navigatePath callers in ast_format.go/ast_redact.go = %v, want none (use selectScoped)", navCallers)
	}
	for ep := range redactedEntrypoints {
		if !seenEntrypoints[ep] {
			t.Errorf("expected redacted entry point %s in ast_redact.go", ep)
		}
	}
}
