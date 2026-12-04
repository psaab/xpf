package config

import (
	"strings"
	"testing"
)

// #18998: control-char validation (validateNodesControlCharsAt) and tolerant
// sanitization (sanitizeNodesControlCharsAt) previously ran only
// secretValueIndicesFlat over the outer flattened path, missing credentials
// embedded inside `event-options ... change-configuration commands` (quoted,
// joined, block, set/delete verbs, and URLs) as well as credentialed direct
// URL leaves. Both walks now reuse the canonical #17270/#18997 classifiers
// (forEachEmbeddedPayload, redactEmbeddedCommand, embeddedJudgedTokens16726,
// urlLeafIndices, RedactURL) before rendering errors or sanitizer warnings.
func TestControlCharEmbeddedCommandsNeverLeak18998(t *testing.T) {
	type testCase struct {
		name    string
		build   func(t *testing.T) *ConfigTree
		secrets []string
		wantLoc string
	}

	parseSet := func(cmds ...string) func(t *testing.T) *ConfigTree {
		return func(t *testing.T) *ConfigTree {
			t.Helper()
			tree := &ConfigTree{}
			for _, cmd := range cmds {
				path, err := ParseSetCommand(cmd)
				if err != nil {
					t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
				}
				if err := tree.SetPath(path); err != nil {
					t.Fatalf("SetPath(%q): %v", cmd, err)
				}
			}
			return tree
		}
	}

	parseHier := func(src string) func(t *testing.T) *ConfigTree {
		return func(t *testing.T) *ConfigTree {
			t.Helper()
			tree, errs := NewParser(src).Parse()
			if len(errs) != 0 {
				t.Fatalf("NewParser errors: %v", errs)
			}
			return tree
		}
	}

	cases := []testCase{
		{
			name:    "quoted set PSK with newline",
			build:   parseSet(`set event-options policy p1 then change-configuration commands "set security ike policy pol1 pre-shared-key ascii-text CONTROL-quoted-set-SECRET\n"`),
			secrets: []string{"CONTROL-quoted-set-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "quoted delete PSK with newline",
			build:   parseSet(`set event-options policy p1 then change-configuration commands "delete security ike policy pol1 pre-shared-key ascii-text CONTROL-quoted-del-SECRET\n"`),
			secrets: []string{"CONTROL-quoted-del-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "quoted set quoted-URL userinfo with newline",
			build:   parseSet(`set event-options policy p1 then change-configuration commands "set security dynamic-address feed-server fs1 url \"https://user:CONTROL-quoted-url-SECRET@feeds.example/list\n\""`),
			secrets: []string{"CONTROL-quoted-url-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "quoted set bare-URL with newline splitting password",
			build:   parseSet(`set event-options policy p1 then change-configuration commands "set security dynamic-address feed-server fs1 url https://user:CONTROL-bare-url\nTAILSECRET18998@feeds.example/list"`),
			secrets: []string{"CONTROL-bare-url", "TAILSECRET18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "quoted delete feed path query token with newline",
			build:   parseSet(`set event-options policy p1 then change-configuration commands "delete security dynamic-address feed-server fs1 feed-name f1 path \"/list.txt?token=CONTROL-del-path-SECRET\n\""`),
			secrets: []string{"CONTROL-del-path-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "quoted set control char in prefix with later secret",
			build:   parseSet(`set event-options policy p1 then change-configuration commands "set security ike policy pol1\n pre-shared-key ascii-text CONTROL-later-SECRET"`),
			secrets: []string{"CONTROL-later-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "quoted set non-whitespace BEL control char inside secret",
			build: func(t *testing.T) *ConfigTree {
				t.Helper()
				tree := parseSet(`set event-options policy p1 then change-configuration commands "set security ike policy pol1 pre-shared-key ascii-text PLACEHOLDER"`)(t)
				// Inject raw 0x07 byte into the quoted command key.
				var inject func([]*Node)
				inject = func(nodes []*Node) {
					for _, n := range nodes {
						for i, k := range n.Keys {
							if strings.Contains(k, "PLACEHOLDER") {
								n.Keys[i] = strings.Replace(k, "PLACEHOLDER", "CONTROL-bell\x07SECRET18998", 1)
							}
						}
						inject(n.Children)
					}
				}
				inject(tree.Children)
				return tree
			},
			secrets: []string{"CONTROL-bell", "SECRET18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "joined set PSK with newline",
			build:   parseSet(`set event-options policy p1 then change-configuration commands set security ike policy pol1 pre-shared-key ascii-text "CONTROL-joined-set-SECRET\n"`),
			secrets: []string{"CONTROL-joined-set-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "joined delete PSK with newline",
			build:   parseSet(`set event-options policy p1 then change-configuration commands delete security ike policy pol1 pre-shared-key ascii-text "CONTROL-joined-del-SECRET\n"`),
			secrets: []string{"CONTROL-joined-del-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "joined set URL userinfo with newline",
			build:   parseSet(`set event-options policy p1 then change-configuration commands set security dynamic-address feed-server fs1 url "https://user:CONTROL-joined-url-SECRET@feeds.example/list\n"`),
			secrets: []string{"CONTROL-joined-url-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "joined delete feed path query token with newline",
			build:   parseSet(`set event-options policy p1 then change-configuration commands delete security dynamic-address feed-server fs1 feed-name f1 path "/list.txt?token=CONTROL-joined-path-SECRET\n"`),
			secrets: []string{"CONTROL-joined-path-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "joined set control char in earlier token with later secret",
			build:   parseSet(`set event-options policy p1 then change-configuration commands set security ike policy "pol1\n" pre-shared-key ascii-text CONTROL-joined-later-SECRET`),
			secrets: []string{"CONTROL-joined-later-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "block quoted set PSK with newline",
			build: parseHier(`
event-options {
    policy p1 {
        then {
            change-configuration {
                commands {
                    "set security ike policy pol1 pre-shared-key ascii-text CONTROL-block-quoted-set-SECRET\n";
                }
            }
        }
    }
}
`),
			secrets: []string{"CONTROL-block-quoted-set-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "block quoted delete PSK with newline",
			build: parseHier(`
event-options {
    policy p1 {
        then {
            change-configuration {
                commands {
                    "delete security ike policy pol1 pre-shared-key ascii-text CONTROL-block-quoted-del-SECRET\n";
                }
            }
        }
    }
}
`),
			secrets: []string{"CONTROL-block-quoted-del-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "block quoted set URL with newline",
			build: parseHier(`
event-options {
    policy p1 {
        then {
            change-configuration {
                commands {
                    "set security dynamic-address feed-server fs1 url \"https://user:CONTROL-block-quoted-url-SECRET@feeds.example/list\n\"";
                }
            }
        }
    }
}
`),
			secrets: []string{"CONTROL-block-quoted-url-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "block joined set PSK with newline",
			build: parseHier(`
event-options {
    policy p1 {
        then {
            change-configuration {
                commands {
                    set security ike policy pol1 pre-shared-key ascii-text "CONTROL-block-joined-set-SECRET\n";
                }
            }
        }
    }
}
`),
			secrets: []string{"CONTROL-block-joined-set-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "block joined delete PSK with newline",
			build: parseHier(`
event-options {
    policy p1 {
        then {
            change-configuration {
                commands {
                    delete security ike policy pol1 pre-shared-key ascii-text "CONTROL-block-joined-del-SECRET\n";
                }
            }
        }
    }
}
`),
			secrets: []string{"CONTROL-block-joined-del-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "block joined set URL with newline",
			build: parseHier(`
event-options {
    policy p1 {
        then {
            change-configuration {
                commands {
                    set security dynamic-address feed-server fs1 url "https://user:CONTROL-block-joined-url-SECRET@feeds.example/list\n";
                }
            }
        }
    }
}
`),
			secrets: []string{"CONTROL-block-joined-url-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "bracket list quoted delete PSK with newline",
			build: parseHier(`
event-options {
    policy p1 {
        then {
            change-configuration {
                commands [ "set system host-name ok" "delete security ike policy pol1 pre-shared-key ascii-text CONTROL-bracket-del-SECRET\n" ];
            }
        }
    }
}
`),
			secrets: []string{"CONTROL-bracket-del-SECRET"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "direct URL leaf with newline",
			build:   parseSet(`set security dynamic-address feed-server fs1 url "https://user:CONTROL-direct-url-SECRET@feeds.example/list\n"`),
			secrets: []string{"CONTROL-direct-url-SECRET"},
			wantLoc: "feed-server fs1 url",
		},
		{
			name:    "quoted set bare missing-at URL split by newline (lexOK true)",
			build:   parseSet(`set event-options policy p1 then change-configuration commands "set security dynamic-address feed-server fs1 url https://user:PART1SPLIT18998\nPART2SPLIT18998/list"`),
			secrets: []string{"PART1SPLIT18998", "PART2SPLIT18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "quoted set bare missing-at URL split by BEL control char",
			build: func(t *testing.T) *ConfigTree {
				t.Helper()
				tree := parseSet(`set event-options policy p1 then change-configuration commands "set security dynamic-address feed-server fs1 url PLACEHOLDER"`)(t)
				var inject func([]*Node)
				inject = func(nodes []*Node) {
					for _, n := range nodes {
						for i, k := range n.Keys {
							if strings.Contains(k, "PLACEHOLDER") {
								n.Keys[i] = strings.Replace(k, "PLACEHOLDER", "https://user:BELPART118998\x07BELPART218998/list", 1)
							}
						}
						inject(n.Children)
					}
				}
				inject(tree.Children)
				return tree
			},
			secrets: []string{"BELPART118998", "BELPART218998"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "joined tail control char inside secret keyword",
			build:   parseSet(`set event-options policy p1 then change-configuration commands set security ike policy pol1 "pre-shared-key\n" ascii-text JOINEDKWSECRET18998`),
			secrets: []string{"JOINEDKWSECRET18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "joined tail multi-word quoted keyword token",
			build:   parseSet(`set event-options policy p1 then change-configuration commands set security ike policy pol1 "pre-shared-key ascii-text" "JOINEDMULTISECRET18998\n"`),
			secrets: []string{"JOINEDMULTISECRET18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name:    "joined tail unterminated comment prefix after verb",
			build:   parseSet(`set event-options policy p1 then change-configuration commands set "/* unclosed" "JOINEDCOMMENTSECRET18998\n"`),
			secrets: []string{"JOINEDCOMMENTSECRET18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "joined tail unterminated comment prefix at tail start",
			build: func(t *testing.T) *ConfigTree {
				t.Helper()
				// Unquoted leading "/*unclosed" token starts a joined tail
				// whose site.command() is an unterminated block comment.
				leaf := &Node{
					Keys:       []string{"commands", "/*unclosed", "JOINEDCOMMENTSTART18998\n"},
					KeysQuoted: []bool{false, false, true},
					IsLeaf:     true,
				}
				return &ConfigTree{Children: []*Node{{
					Keys: []string{"event-options"},
					Children: []*Node{{
						Keys: []string{"policy", "p1"},
						Children: []*Node{{
							Keys: []string{"then"},
							Children: []*Node{{
								Keys:     []string{"change-configuration"},
								Children: []*Node{leaf},
							}},
						}},
					}},
				}}}
			},
			secrets: []string{"JOINEDCOMMENTSTART18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "provenance-less single-key node with BEL control bytes",
			build: func(t *testing.T) *ConfigTree {
				t.Helper()
				// Hand-constructed AST with no quote provenance and no spaces,
				// only 0x07 control bytes separating tokens.
				leaf := &Node{
					Keys:   []string{"commands", "set\x07security\x07ike\x07policy\x07pol1\x07pre-shared-key\x07ascii-text\x07PROVLESSECRET18998"},
					IsLeaf: true,
				}
				return &ConfigTree{Children: []*Node{{
					Keys: []string{"event-options"},
					Children: []*Node{{
						Keys: []string{"policy", "p1"},
						Children: []*Node{{
							Keys: []string{"then"},
							Children: []*Node{{
								Keys:     []string{"change-configuration"},
								Children: []*Node{leaf},
							}},
						}},
					}},
				}}}
			},
			secrets: []string{"PROVLESSECRET18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "grandchild under commands block does not leak ancestor embedded command",
			build: func(t *testing.T) *ConfigTree {
				t.Helper()
				grandchild := &Node{
					Keys:   []string{"nested-bad\n"},
					IsLeaf: true,
				}
				cmdChild := &Node{
					Keys:       []string{"set security ike policy pol1 pre-shared-key ascii-text GRANDCHILDANCESTOR18998"},
					KeysQuoted: []bool{true},
					Children:   []*Node{grandchild},
				}
				return &ConfigTree{Children: []*Node{{
					Keys: []string{"event-options"},
					Children: []*Node{{
						Keys: []string{"policy", "p1"},
						Children: []*Node{{
							Keys: []string{"then"},
							Children: []*Node{{
								Keys: []string{"change-configuration"},
								Children: []*Node{{
									Keys:     []string{"commands"},
									Children: []*Node{cmdChild},
								}},
							}},
						}},
					}},
				}}}
			},
			secrets: []string{"GRANDCHILDANCESTOR18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "grandchild bad annotation under commands block does not leak ancestor embedded command",
			build: func(t *testing.T) *ConfigTree {
				t.Helper()
				grandchild := &Node{
					Keys:       []string{"nested-ok"},
					Annotation: "bad */ comment",
					IsLeaf:     true,
				}
				cmdChild := &Node{
					Keys:       []string{"set security ike policy pol1 pre-shared-key ascii-text GRANDCHILDANNOT18998"},
					KeysQuoted: []bool{true},
					Children:   []*Node{grandchild},
				}
				return &ConfigTree{Children: []*Node{{
					Keys: []string{"event-options"},
					Children: []*Node{{
						Keys: []string{"policy", "p1"},
						Children: []*Node{{
							Keys: []string{"then"},
							Children: []*Node{{
								Keys: []string{"change-configuration"},
								Children: []*Node{{
									Keys:     []string{"commands"},
									Children: []*Node{cmdChild},
								}},
							}},
						}},
					}},
				}}}
			},
			secrets: []string{"GRANDCHILDANNOT18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "commands node with BOTH inline payload and children redacts inline payload",
			build: func(t *testing.T) *ConfigTree {
				t.Helper()
				cmdNode := &Node{
					Keys:       []string{"commands", "set security ike policy pol1 pre-shared-key ascii-text INLINEWITHCHILD18998\n"},
					KeysQuoted: []bool{false, true},
					Children:   []*Node{{Keys: []string{"dummy"}, IsLeaf: true}},
				}
				return &ConfigTree{Children: []*Node{{
					Keys: []string{"event-options"},
					Children: []*Node{{
						Keys: []string{"policy", "p1"},
						Children: []*Node{{
							Keys: []string{"then"},
							Children: []*Node{{
								Keys:     []string{"change-configuration"},
								Children: []*Node{cmdNode},
							}},
						}},
					}},
				}}}
			},
			secrets: []string{"INLINEWITHCHILD18998"},
			wantLoc: "change-configuration commands",
		},
		{
			name: "commands node with clean inline payload and bad child redacts ancestor inline payload",
			build: func(t *testing.T) *ConfigTree {
				t.Helper()
				cmdNode := &Node{
					Keys:       []string{"commands", "set security ike policy pol1 pre-shared-key ascii-text CLEANINLINEBADCHILD18998"},
					KeysQuoted: []bool{false, true},
					Children:   []*Node{{Keys: []string{"dummy\n"}, IsLeaf: true}},
				}
				return &ConfigTree{Children: []*Node{{
					Keys: []string{"event-options"},
					Children: []*Node{{
						Keys: []string{"policy", "p1"},
						Children: []*Node{{
							Keys: []string{"then"},
							Children: []*Node{{
								Keys:     []string{"change-configuration"},
								Children: []*Node{cmdNode},
							}},
						}},
					}},
				}}}
			},
			secrets: []string{"CLEANINLINEBADCHILD18998"},
			wantLoc: "change-configuration commands",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Surface 1: strict CompileConfig pre-walk (compiler_prewalk.go:53-54).
			strictTree := tc.build(t)
			_, err := CompileConfig(strictTree)
			if err == nil {
				t.Fatalf("CompileConfig must reject control char (%s)", tc.name)
			}
			msg := err.Error()
			for _, sec := range tc.secrets {
				if strings.Contains(msg, sec) {
					t.Fatalf("CompileConfig error leaked secret %q (#18998): %s", sec, msg)
				}
			}
			if !strings.Contains(msg, tc.wantLoc) {
				t.Fatalf("CompileConfig error lost location %q: %s", tc.wantLoc, msg)
			}

			// Surface 2a: lenient CompileConfigLenient pre-walk warnings.
			lenientTree := tc.build(t)
			cfg, lerr := CompileConfigLenient(lenientTree)
			if lerr != nil {
				t.Fatalf("CompileConfigLenient must sanitize control chars instead of failing: %v", lerr)
			}
			joined := strings.Join(cfg.Warnings, "\n")
			if !strings.Contains(joined, "#1798") {
				t.Fatalf("CompileConfigLenient missing #1798 sanitize warning, got: %v", cfg.Warnings)
			}
			for _, sec := range tc.secrets {
				if strings.Contains(joined, sec) {
					t.Fatalf("CompileConfigLenient warning leaked secret %q (#18998): %s", sec, joined)
				}
			}

			// Surface 2b: direct SanitizeTreeControlChars (used by Store.Load & Store.SyncApply).
			sanTree := tc.build(t)
			paths := SanitizeTreeControlChars(sanTree)
			if len(paths) == 0 {
				t.Fatalf("SanitizeTreeControlChars returned no modified paths (%s)", tc.name)
			}
			joinedPaths := strings.Join(paths, "\n")
			if !strings.Contains(joinedPaths, tc.wantLoc) {
				t.Fatalf("SanitizeTreeControlChars path lost location %q: %v", tc.wantLoc, paths)
			}
			for _, sec := range tc.secrets {
				if strings.Contains(joinedPaths, sec) {
					t.Fatalf("SanitizeTreeControlChars path leaked secret %q (#18998): %v", sec, paths)
				}
			}
			// Positive verification: control chars were actually scrubbed in place.
			if again := SanitizeTreeControlChars(sanTree); len(again) != 0 {
				t.Fatalf("SanitizeTreeControlChars did not scrub tree cleanly; second pass returned %v", again)
			}
		})
	}
}

func TestControlCharEmbeddedPositiveControls18998(t *testing.T) {
	const plain = "PLAIN-EMBED-18998"

	t.Run("non-secret quoted command stays rejected and legible", func(t *testing.T) {
		tree := buildTree5183(t, []string{
			`set event-options policy p1 then change-configuration commands "set system host-name ` + plain + `\n"`,
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("CompileConfig must reject non-secret embedded command containing newline")
		}
		if !strings.Contains(err.Error(), plain) {
			t.Fatalf("non-secret embedded command diagnostic lost %q: %v", plain, err)
		}
		paths := SanitizeTreeControlChars(tree)
		if len(paths) != 1 || !strings.Contains(paths[0], plain) {
			t.Fatalf("SanitizeTreeControlChars must keep non-secret token %q legible, got: %v", plain, paths)
		}
	})

	t.Run("non-secret joined command stays rejected and legible", func(t *testing.T) {
		tree := buildTree5183(t, []string{
			`set event-options policy p1 then change-configuration commands set system host-name "` + plain + `\n"`,
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("CompileConfig must reject joined non-secret embedded command containing newline")
		}
		if !strings.Contains(err.Error(), plain) {
			t.Fatalf("joined non-secret embedded command diagnostic lost %q: %v", plain, err)
		}
		paths := SanitizeTreeControlChars(tree)
		if len(paths) != 1 || !strings.Contains(paths[0], plain) {
			t.Fatalf("SanitizeTreeControlChars must keep joined non-secret token %q legible, got: %v", plain, paths)
		}
	})

	t.Run("non-secret block command stays rejected and legible", func(t *testing.T) {
		tree, errs := NewParser(`
event-options {
    policy p1 {
        then {
            change-configuration {
                commands {
                    "set system host-name ` + plain + `\n";
                }
            }
        }
    }
}
`).Parse()
		if len(errs) != 0 {
			t.Fatalf("NewParser: %v", errs)
		}
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("CompileConfig must reject block non-secret embedded command containing newline")
		}
		if !strings.Contains(err.Error(), plain) {
			t.Fatalf("block non-secret embedded command diagnostic lost %q: %v", plain, err)
		}
		paths := SanitizeTreeControlChars(tree)
		if len(paths) != 1 || !strings.Contains(paths[0], plain) {
			t.Fatalf("SanitizeTreeControlChars must keep block non-secret token %q legible, got: %v", plain, paths)
		}
	})

	t.Run("clean credentialed embedded command still compiles cleanly", func(t *testing.T) {
		tree := buildTree5183(t, []string{
			`set event-options policy p1 events ping_test_failed`,
			`set event-options policy p1 then change-configuration commands "set security ike policy pol1 pre-shared-key ascii-text CLEAN-18998-OK"`,
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("clean embedded credential command must compile, got: %v", err)
		}
	})
}
