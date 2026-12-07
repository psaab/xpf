package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestLenientCompileOptsRegistersEventChangeConfigCommands19459(t *testing.T) {
	if !lenientCompileOpts().lenientEventChangeConfigCommands {
		t.Fatal("lenientEventChangeConfigCommands must be true in lenientCompileOpts() (#1960/#16166)")
	}
}

func buildEventCommandsConfig19459(t *testing.T, cmds []string) *ConfigTree {
	t.Helper()
	var b strings.Builder
	b.WriteString("event-options {\n    policy p1 {\n        events ping_test_failed;\n        then {\n            change-configuration {\n                commands {\n")
	for _, cmd := range cmds {
		fmt.Fprintf(&b, "                    %q;\n", cmd)
	}
	b.WriteString("                }\n            }\n        }\n    }\n}\n")
	tree, errs := NewParser(b.String()).Parse()
	if len(errs) != 0 {
		t.Fatalf("NewParser(%s) errors = %v", b.String(), errs)
	}
	return tree
}

func TestEventChangeConfigCommandsStrictRejectAndLenientWarn19459(t *testing.T) {
	eightValid := []string{
		"set system host-name r1",
		"set system host-name r2",
		"set system host-name r3",
		"set system host-name r4",
		"set system host-name r5",
		"set system host-name r6",
		"set system host-name r7",
		"delete system domain-name",
	}
	nineValid := append(append([]string(nil), eightValid...), "set system host-name r9")
	eightPlusEmpty := append(append([]string(nil), eightValid...), "")
	sevenPlusEmpty := append(append([]string(nil), eightValid[:7]...), "   ")

	cases := []struct {
		name       string
		cmds       []string
		wantReject bool
		wantSubstr string
	}{
		// Positive controls
		{
			name:       "single valid set",
			cmds:       []string{"set system host-name foo"},
			wantReject: false,
		},
		{
			name:       "single valid delete",
			cmds:       []string{"delete system domain-name"},
			wantReject: false,
		},
		{
			name:       "bracketed grouped delete",
			cmds:       []string{"delete security zones security-zone trust interfaces [ ge-0/0/0 ge-0/0/1 ]"},
			wantReject: false,
		},
		{
			name:       "leading and trailing whitespace around valid set",
			cmds:       []string{"  set system host-name foo  "},
			wantReject: false,
		},
		{
			name:       "valid set with trailing semicolon",
			cmds:       []string{"set system host-name foo;"},
			wantReject: false,
		},
		{
			name:       "valid set with double space after verb",
			cmds:       []string{"set  system host-name foo"},
			wantReject: false,
		},
		{
			name:       "exactly 8 commands accepted",
			cmds:       eightValid,
			wantReject: false,
		},
		{
			name:       "7 valid plus 1 whitespace-only entry accepted (8 raw entries)",
			cmds:       sevenPlusEmpty,
			wantReject: false,
		},
		{
			name:       "single empty entry accepted (skipped by classifyPlan #6673)",
			cmds:       []string{""},
			wantReject: false,
		},

		// Count boundary rejections
		{
			name:       "9 commands rejected",
			cmds:       nineValid,
			wantReject: true,
			wantSubstr: "exceeding maximum of 8",
		},
		{
			name:       "8 valid plus 1 empty command (9 raw entries) rejected",
			cmds:       eightPlusEmpty,
			wantReject: true,
			wantSubstr: "exceeding maximum of 8",
		},

		// Unsupported verbs
		{
			name:       "deactivate verb rejected",
			cmds:       []string{"deactivate interfaces ge-0/0/0"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "activate verb rejected",
			cmds:       []string{"activate interfaces ge-0/0/0"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "rename verb rejected",
			cmds:       []string{"rename interfaces ge-0/0/0 to ge-0/0/1"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "insert verb rejected",
			cmds:       []string{"insert security policies from-zone trust to-zone untrust policy p2 before policy p1"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "copy verb rejected",
			cmds:       []string{"copy system host-name to system domain-name"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "annotate verb rejected",
			cmds:       []string{`annotate system host-name "note"`},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "unknown verb rejected",
			cmds:       []string{"frobnicate system host-name foo"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "mis-cased Set rejected",
			cmds:       []string{"Set system host-name foo"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "mis-cased DELETE rejected",
			cmds:       []string{"DELETE system host-name"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "escaped backslash-t after set verb rejected",
			cmds:       []string{"set\tsystem host-name foo"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "escaped backslash-t after delete verb rejected",
			cmds:       []string{"delete\tsystem host-name"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "bare set without arguments rejected",
			cmds:       []string{"set"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "bare set with trailing spaces rejected",
			cmds:       []string{"set   "},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "bare delete without arguments rejected",
			cmds:       []string{"delete"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
		{
			name:       "comment-only command rejected",
			cmds:       []string{"# set system host-name foo"},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},

		// Unparseable set / delete syntax
		{
			name:       "set with empty path before semicolon rejected",
			cmds:       []string{"set ;"},
			wantReject: true,
			wantSubstr: "invalid change-configuration set command",
		},
		{
			name:       "delete with empty path before semicolon rejected",
			cmds:       []string{"delete ;"},
			wantReject: true,
			wantSubstr: "invalid change-configuration delete command",
		},
		{
			name:       "set with comment-only body rejected",
			cmds:       []string{"set /* comment */"},
			wantReject: true,
			wantSubstr: "invalid change-configuration set command",
		},
		{
			name:       "set with unterminated quote rejected",
			cmds:       []string{`set system host-name "unterminated`},
			wantReject: true,
			wantSubstr: "invalid change-configuration set command",
		},
		{
			name:       "delete with unterminated quote rejected",
			cmds:       []string{`delete system host-name "unterminated`},
			wantReject: true,
			wantSubstr: "invalid change-configuration delete command",
		},
		{
			name:       "set with brace token rejected",
			cmds:       []string{"set system { host-name foo; }"},
			wantReject: true,
			wantSubstr: "invalid change-configuration set command",
		},
		{
			name:       "delete with brace token rejected",
			cmds:       []string{"delete system { host-name foo; }"},
			wantReject: true,
			wantSubstr: "invalid change-configuration delete command",
		},
		{
			name:       "set with chained statements after semicolon rejected",
			cmds:       []string{"set system host-name foo; set system domain-name bar"},
			wantReject: true,
			wantSubstr: "invalid change-configuration set command",
		},
		{
			name:       "delete with chained statements after semicolon rejected",
			cmds:       []string{"delete system host-name; delete system domain-name"},
			wantReject: true,
			wantSubstr: "invalid change-configuration delete command",
		},
		{
			name:       "set with pipe token rejected",
			cmds:       []string{"set system host-name foo | display set"},
			wantReject: true,
			wantSubstr: "invalid change-configuration set command",
		},
		{
			name:       "set with unterminated block comment rejected",
			cmds:       []string{"set system host-name foo /* unterminated"},
			wantReject: true,
			wantSubstr: "invalid change-configuration set command",
		},

		// Mixed valid + invalid batch
		{
			name: "multi-command mix with one invalid command rejected",
			cmds: []string{
				"set system host-name foo",
				"deactivate interfaces ge-0/0/0",
				"delete system domain-name",
			},
			wantReject: true,
			wantSubstr: "unsupported change-configuration command",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := buildEventCommandsConfig19459(t, tc.cmds)

			strictCfg, strictErr := CompileConfig(tree)
			if tc.wantReject {
				if strictErr == nil {
					t.Fatalf("CompileConfig(strict) accepted invalid commands %q, want error", tc.cmds)
				}
				if !strings.Contains(strictErr.Error(), "p1") {
					t.Errorf("strict error %q does not name policy p1", strictErr)
				}
				if tc.wantSubstr != "" && !strings.Contains(strictErr.Error(), tc.wantSubstr) {
					t.Errorf("strict error %q missing substring %q", strictErr, tc.wantSubstr)
				}
			} else if strictErr != nil {
				t.Fatalf("CompileConfig(strict) rejected valid commands %q: %v", tc.cmds, strictErr)
			} else if len(strictCfg.Warnings) != 0 {
				t.Errorf("CompileConfig(strict) emitted unexpected warnings for valid commands %q: %v", tc.cmds, strictCfg.Warnings)
			}

			lenientCfg, lenientErr := CompileConfigLenient(tree)
			if lenientErr != nil {
				t.Fatalf("CompileConfigLenient must never fail (#1960 no-brick), got: %v", lenientErr)
			}
			if tc.wantReject {
				joined := strings.Join(lenientCfg.Warnings, "\n")
				if !strings.Contains(joined, "p1") || (tc.wantSubstr != "" && !strings.Contains(joined, tc.wantSubstr)) {
					t.Errorf("CompileConfigLenient warnings = %q, want policy p1 and %q", joined, tc.wantSubstr)
				}
			} else if len(lenientCfg.Warnings) != 0 {
				t.Errorf("CompileConfigLenient emitted unexpected warnings for valid commands %q: %v", tc.cmds, lenientCfg.Warnings)
			}
		})
	}
}

func TestEventChangeConfigCommandsMultiStanzaMergedAndGroups19459(t *testing.T) {
	// Two same-named policy stanzas contributing 5 + 4 = 9 commands must be
	// rejected on the merged policy.
	mergedNine := `
event-options {
    policy p-merged {
        events ping_test_failed;
        then {
            change-configuration {
                commands {
                    "set system host-name h1";
                    "set system host-name h2";
                    "set system host-name h3";
                    "set system host-name h4";
                    "set system host-name h5";
                }
            }
        }
    }
    policy p-merged {
        then {
            change-configuration {
                commands {
                    "set system host-name h6";
                    "set system host-name h7";
                    "set system host-name h8";
                    "set system host-name h9";
                }
            }
        }
    }
}
`
	tree, errs := NewParser(mergedNine).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse mergedNine: %v", errs)
	}
	if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "exceeding maximum of 8") {
		t.Fatalf("merged 5+4=9 policy strict err = %v, want exceeding maximum of 8", err)
	}
	if cfg, err := CompileConfigLenient(tree); err != nil || len(cfg.Warnings) == 0 {
		t.Fatalf("merged 5+4=9 policy lenient = (%v, warnings=%v), want nil error + warning", err, cfg.Warnings)
	}

	// Control: 5 + 3 = 8 commands across two merged policy stanzas succeeds.
	mergedEight := strings.Replace(mergedNine, `"set system host-name h9";`, "", 1)
	tree8, errs := NewParser(mergedEight).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse mergedEight: %v", errs)
	}
	if _, err := CompileConfig(tree8); err != nil {
		t.Fatalf("merged 5+3=8 policy strict err = %v, want nil", err)
	}

	// Two separate top-level `event-options` blocks carrying the same policy
	// name (5 + 4 = 9 commands) must ALSO merge before validation (#19459).
	twoRootsNine := `
event-options {
    policy p-two-root {
        events ping_test_failed;
        then {
            change-configuration {
                commands {
                    "set system host-name h1";
                    "set system host-name h2";
                    "set system host-name h3";
                    "set system host-name h4";
                    "set system host-name h5";
                }
            }
        }
    }
}
event-options {
    policy p-two-root {
        then {
            change-configuration {
                commands {
                    "set system host-name h6";
                    "set system host-name h7";
                    "set system host-name h8";
                    "set system host-name h9";
                }
            }
        }
    }
}
`
	tr9, errs := NewParser(twoRootsNine).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse twoRootsNine: %v", errs)
	}
	if _, err := CompileConfig(tr9); err == nil || !strings.Contains(err.Error(), "exceeding maximum of 8") {
		t.Fatalf("two-root 5+4=9 policy strict err = %v, want exceeding maximum of 8", err)
	}
	if cfg, err := CompileConfigLenient(tr9); err != nil || len(cfg.Warnings) == 0 {
		t.Fatalf("two-root 5+4=9 policy lenient = (%v, warnings=%v), want nil error + warning", err, cfg.Warnings)
	} else if len(cfg.EventOptions) != 1 || len(cfg.EventOptions[0].ThenCommands) != 9 {
		t.Fatalf("two-root merged policy = %d policies (%v), want 1 policy with 9 commands", len(cfg.EventOptions), cfg.EventOptions)
	}

	// Control: two top-level event-options blocks with 5 + 3 = 8 commands pass.
	twoRootsEight := strings.Replace(twoRootsNine, `"set system host-name h9";`, "", 1)
	tr8, errs := NewParser(twoRootsEight).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse twoRootsEight: %v", errs)
	}
	if cfg, err := CompileConfig(tr8); err != nil {
		t.Fatalf("two-root 5+3=8 policy strict err = %v, want nil", err)
	} else if len(cfg.EventOptions) != 1 || len(cfg.EventOptions[0].ThenCommands) != 8 {
		t.Fatalf("two-root 8-cmd policy = %d policies, want 1 policy with 8 commands", len(cfg.EventOptions))
	}

	// apply-groups inheriting a deactivate command must be rejected on strict
	// commit and warned on lenient load.
	groupInherited := `
groups {
    g-ev {
        event-options {
            policy p-grp {
                events ping_test_failed;
                then {
                    change-configuration {
                        commands "deactivate interfaces ge-0/0/0";
                    }
                }
            }
        }
    }
}
apply-groups g-ev;
`
	gtree, errs := NewParser(groupInherited).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse groupInherited: %v", errs)
	}
	if _, err := CompileConfig(gtree); err == nil || !strings.Contains(err.Error(), "p-grp") {
		t.Fatalf("apply-groups inherited deactivate strict err = %v, want rejection naming p-grp", err)
	}
	if cfg, err := CompileConfigLenient(gtree); err != nil || len(cfg.Warnings) == 0 {
		t.Fatalf("apply-groups inherited deactivate lenient = (%v, warnings=%v), want nil error + warning", err, cfg.Warnings)
	}
}

func TestEventChangeConfigCommandsInactivePruned19459(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "inactive policy with deactivate command",
			src: `
event-options {
    inactive: policy p-off {
        events ping_test_failed;
        then {
            change-configuration {
                commands "deactivate interfaces ge-0/0/0";
            }
        }
    }
}
`,
		},
		{
			name: "inactive then block with invalid command",
			src: `
event-options {
    policy p-then-off {
        events ping_test_failed;
        inactive: then {
            change-configuration {
                commands "deactivate interfaces ge-0/0/0";
            }
        }
    }
}
`,
		},
		{
			name: "inactive change-configuration block with invalid command",
			src: `
event-options {
    policy p-cc-off {
        events ping_test_failed;
        then {
            inactive: change-configuration {
                commands "deactivate interfaces ge-0/0/0";
            }
        }
    }
}
`,
		},
		{
			name: "inactive commands statement beside valid commands",
			src: `
event-options {
    policy p-cmd-off {
        events ping_test_failed;
        then {
            change-configuration {
                inactive: commands "deactivate interfaces ge-0/0/0";
                commands "set system host-name ok";
            }
        }
    }
}
`,
		},
		{
			name: "unapplied group template with invalid command",
			src: `
groups {
    g-unused {
        event-options {
            policy p-unused {
                events ping_test_failed;
                then {
                    change-configuration {
                        commands "deactivate interfaces ge-0/0/0";
                    }
                }
            }
        }
    }
}
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, errs := NewParser(tc.src).Parse()
			if len(errs) != 0 {
				t.Fatalf("parse: %v", errs)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig(strict) falsely rejected inactive/unapplied payload: %v", err)
			}
			if len(cfg.Warnings) != 0 {
				t.Errorf("unexpected warnings for inactive/unapplied payload: %v", cfg.Warnings)
			}
		})
	}
}

func TestEventChangeConfigCommandsRedactsSecretsInDiagnostics19459(t *testing.T) {
	const secret = "SECRET-CANARY-19459"
	cases := []struct {
		name            string
		cmd             string
		wantPlaceholder string
	}{
		{"deactivate with PSK", "deactivate security ike policy p1 pre-shared-key ascii-text " + secret, SecretDataPlaceholder},
		{"unparseable set with PSK", `set security ike policy p1 pre-shared-key ascii-text "` + secret, SecretDataPlaceholder},
		{"unparseable delete with PSK", `delete security ike policy p1 pre-shared-key ascii-text "` + secret, SecretDataPlaceholder},
		{"comment-only with PSK", "# set security ike policy p1 pre-shared-key ascii-text " + secret, SecretDataPlaceholder},
		{"bare URL split across space before @", "set security dynamic-address feed-server fs1 url https://user:HEAD " + secret + "@feeds.example/list", SecretDataPlaceholder},
		{"verb-omitted snmp community", "snmp community " + secret + " authorization read-only", SecretDataPlaceholder},
		{"verb-omitted snmp trap-group", "snmp trap-group " + secret + " targets 192.0.2.1", SecretDataPlaceholder},
		{"verb-omitted groups snmp trap-group", "groups g1 snmp trap-group " + secret, SecretDataPlaceholder},
		{"verb-omitted AD user-password", "services user-identification active-directory-access domain d1 user-password " + secret, SecretDataPlaceholder},
		{"verb-omitted rpm target URL", "rpm probe p1 test t1 target https://user:" + secret + "@probe.example/list", SecretDataPlaceholder},
		{"verb-omitted dynamic-dns update-server URL", "dynamic-dns provider cf update-server https://user:" + secret + "@ddns.example/update", SecretDataPlaceholder},
		{"verb-omitted feed-server path URL", "feed-server fs1 feed-name f1 path /list?token=" + secret, SecretDataPlaceholder},
		{"verb-omitted wireguard endpoint URL", "wireguard peer p1 endpoint https://user:" + secret + "@wg.example:51820", SecretDataPlaceholder},
		{"verb-omitted quoted rpm target URL", `rpm probe p1 test t1 target "https://user:` + secret + `@probe.example/list"`, SecretDataPlaceholder},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := buildEventCommandsConfig19459(t, []string{tc.cmd})

			_, strictErr := CompileConfig(tree)
			if strictErr == nil {
				t.Fatalf("strict compile accepted %q", tc.cmd)
			}
			if strings.Contains(strictErr.Error(), secret) {
				t.Errorf("strict compile error leaked raw secret: %s", strictErr.Error())
			}
			if !strings.Contains(strictErr.Error(), tc.wantPlaceholder) {
				t.Errorf("strict compile error missing %q: %s", tc.wantPlaceholder, strictErr.Error())
			}

			lenientCfg, lenientErr := CompileConfigLenient(tree)
			if lenientErr != nil {
				t.Fatalf("lenient compile failed: %v", lenientErr)
			}
			joined := strings.Join(lenientCfg.Warnings, "\n")
			if strings.Contains(joined, secret) {
				t.Errorf("lenient compile warning leaked raw secret: %s", joined)
			}
			if !strings.Contains(joined, tc.wantPlaceholder) {
				t.Errorf("lenient compile warning missing %q: %s", tc.wantPlaceholder, joined)
			}
		})
	}

	// Non-false-positive control: mutation-verb command with a login user
	// literally named "password" in a schema value slot keeps its args unmasked.
	nonSecret := "deactivate system login user password class super-user"
	if got := RedactEventChangeConfigCommandForDiag(nonSecret); got != nonSecret {
		t.Errorf("RedactEventChangeConfigCommandForDiag(%q) = %q, want unchanged", nonSecret, got)
	}
}

func TestParseEventChangeConfigCommandsDirectControlCharRedaction19459(t *testing.T) {
	const secret = "CTRL-SECRET-19459"
	cmd := "deactivate security ike policy p1 \"pre-shared-key\n\" ascii-text " + secret
	_, err := ParseEventChangeConfigCommands("p1", []string{cmd})
	if err == nil {
		t.Fatal("ParseEventChangeConfigCommands unexpectedly accepted deactivate with control char")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("diagnostic leaked raw secret across quoted control-char keyword: %s", err.Error())
	}
	if !strings.Contains(err.Error(), SecretDataPlaceholder) {
		t.Fatalf("diagnostic missing %q: %s", SecretDataPlaceholder, err.Error())
	}

	// Non-secret direct command with raw control byte must scrub the control byte.
	nonSecret := "deactivate system host-name \"foo\nbar\""
	_, err = ParseEventChangeConfigCommands("p1", []string{nonSecret})
	if err == nil {
		t.Fatal("ParseEventChangeConfigCommands unexpectedly accepted deactivate")
	}
	if strings.ContainsAny(err.Error(), "\n\r\x00\x07") {
		t.Fatalf("diagnostic retained raw control byte: %q", err.Error())
	}
}

func TestParseEventChangeConfigCommandsDirectRawWhitespace19459(t *testing.T) {
	cases := []struct {
		name     string
		cmd      string
		wantPass bool
		wantOps  int
	}{
		{"raw tab after set rejected", "set\tsystem host-name foo", false, 0},
		{"raw tab after delete rejected", "delete\tsystem host-name", false, 0},
		{"raw CR after set rejected", "set\rsystem host-name foo", false, 0},
		{"raw LF after set rejected", "set\nsystem host-name foo", false, 0},
		{"NBSP after set rejected", "set\u00a0system host-name foo", false, 0},
		{"leading and trailing raw tabs around valid set accepted", "\tset system host-name foo\t", true, 1},
		{"raw tab-only entry skipped as empty", "\t\t", true, 0},
		{"raw tab inside valid set path accepted", "set system\thost-name foo", true, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ops, err := ParseEventChangeConfigCommands("p1", []string{tc.cmd})
			if tc.wantPass {
				if err != nil {
					t.Fatalf("ParseEventChangeConfigCommands(%q) err = %v, want nil", tc.cmd, err)
				}
				if len(ops) != tc.wantOps {
					t.Fatalf("ParseEventChangeConfigCommands(%q) ops = %d, want %d", tc.cmd, len(ops), tc.wantOps)
				}
			} else if err == nil {
				t.Fatalf("ParseEventChangeConfigCommands(%q) accepted, want error", tc.cmd)
			}
		})
	}
}

func TestEventChangeConfigCommandsLenientMultipleBadPolicies19459(t *testing.T) {
	src := `
event-options {
    policy p-verb {
        events ping_test_failed;
        then {
            change-configuration {
                commands "deactivate interfaces ge-0/0/0";
            }
        }
    }
    policy p-many {
        events ping_test_failed;
        then {
            change-configuration {
                commands {
                    "set system host-name h1";
                    "set system host-name h2";
                    "set system host-name h3";
                    "set system host-name h4";
                    "set system host-name h5";
                    "set system host-name h6";
                    "set system host-name h7";
                    "set system host-name h8";
                    "set system host-name h9";
                }
            }
        }
    }
}
`
	tree, errs := NewParser(src).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse: %v", errs)
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient failed: %v", err)
	}
	joined := strings.Join(cfg.Warnings, "\n")
	if !strings.Contains(joined, "p-verb") || !strings.Contains(joined, "p-many") {
		t.Fatalf("lenient warnings should surface both bad policies, got:\n%s", joined)
	}
}
