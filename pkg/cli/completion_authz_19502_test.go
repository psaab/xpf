package cli

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// #19502: CLI completion authorization previously canonicalised operational
// words only up to the first value word while cmdtree.CompleteFromTreeWithDesc
// kept consuming values and expanding post-value abbreviated keywords.

const completion19502Config = `system {
    login {
        class deny-pair-cmd {
            permissions [ view configure ];
            deny-commands "^show security policies from-zone trust to-zone untrust";
        }
        class deny-pair-cfg {
            permissions [ view configure ];
            deny-configuration "^security policies from-zone trust to-zone untrust";
        }
        class deny-ping-ri {
            permissions [ view ];
            deny-commands "^ping h routing-instance";
        }
        class deny-flow-nat {
            permissions [ view ];
            deny-commands "^show security flow session zone trust source-nat-pool";
        }
        class deny-show-cfg-sec-exact {
            permissions [ view ];
            deny-commands "^show configuration security$";
        }
        class deny-show-cfg-pair-exact {
            permissions [ view ];
            deny-commands "^show configuration security policies from-zone trust to-zone untrust$";
        }
        class deny-sec-cfg {
            permissions [ view configure ];
            deny-configuration "^security";
        }
        class deny-route-instance {
            permissions [ view ];
            deny-commands "^show route (instance|table)";
        }
        class open-view {
            permissions [ view configure ];
        }
        user denypaircmd { class deny-pair-cmd; }
        user denypaircfg { class deny-pair-cfg; }
        user denypingri { class deny-ping-ri; }
        user denyflownat { class deny-flow-nat; }
        user openuser { class open-view; }
    }
}
class-of-service {
    classifiers {
        dscp secret-clf {
            forwarding-class ef {
                loss-priority low {
                    code-points ef;
                }
            }
        }
    }
}
routing-instances {
    secret-vrf {
        instance-type forwarding;
    }
}
security {
    zones {
        security-zone trust {
            interfaces [ ge-0/0/0.0 ];
        }
        security-zone untrust {
            interfaces [ ge-0/0/1.0 ];
        }
        security-zone dmz {
            interfaces [ ge-0/0/2.0 ];
        }
    }
    nat {
        source {
            pool secret-nat-pool {
                address { 10.1.0.0/24; }
            }
            rule-set snat-rs {
                from zone trust;
                to zone untrust;
                rule secret-snat-rule {
                    match { source-address 0.0.0.0/0; }
                    then { source-nat { pool secret-nat-pool; } }
                }
            }
        }
    }
    policies {
        from-zone trust to-zone untrust {
            policy allow-secret-web {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
        from-zone dmz to-zone untrust {
            policy allow-dmz-web {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
    }
}
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}
`

func completion19502CLI(t *testing.T, class string, configMode bool) (*CLI, *cliCompleter) {
	t.Helper()
	st := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := st.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := st.LoadOverride(completion19502Config); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := st.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	st.ExitConfigure()
	if st.ActiveConfig() == nil {
		t.Fatal("no active config")
	}
	if configMode {
		if err := st.EnterConfigureSession(localConfigSessionID); err != nil {
			t.Fatalf("EnterConfigureSession: %v", err)
		}
	}
	c := &CLI{store: st, userClass: class}
	return c, &cliCompleter{cli: c}
}

func TestCanonicalOperationalWordsPostValue19502(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{
			in:   []string{"show", "security", "policies", "from-zone", "trust", "to", "untrust", "pol"},
			want: []string{"show", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"},
		},
		{
			in:   []string{"sh", "sec", "pol", "from", "trust", "to", "untrust", "pol"},
			want: []string{"show", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"},
		},
		{
			in:   []string{"ping", "h", "rou"},
			want: []string{"ping", "h", "routing-instance"},
		},
		{
			in:   []string{"ping", "h", "cou"},
			want: []string{"ping", "h", "count"},
		},
		{
			in:   []string{"show", "security", "flow", "session", "zone", "trust", "source-n"},
			want: []string{"show", "security", "flow", "session", "zone", "trust", "source-nat-pool"},
		},
		{
			in:   []string{"show", "security", "flow", "session", "zone", "trust", "source-pr"},
			want: []string{"show", "security", "flow", "session", "zone", "trust", "source-prefix"},
		},
	}
	for _, tc := range cases {
		got := canonicalOperationalWords(tc.in)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("canonicalOperationalWords(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestCompletionPostValueAbbreviationAuthz19502(t *testing.T) {
	// Non-vacuity positive controls: unrestricted open-view gets live values
	// on the exact post-value abbreviated paths.
	openCLI, openCC := completion19502CLI(t, "open-view", false)
	if cands := openCLI.completeForHelp(strings.Fields("show security policies from-zone trust to untrust pol"), ""); !hasCandNamed(cands, "allow-secret-web") {
		t.Fatalf("open-view policy control missing allow-secret-web (vacuous): %v", candNames(cands))
	}
	if suffixes, _ := openCC.Do([]rune("show security policies from-zone trust to untrust pol "), len("show security policies from-zone trust to untrust pol ")); len(suffixes) == 0 {
		t.Fatal("open-view TAB control returned no suffix (vacuous)")
	}
	if cands := openCLI.completeForHelp(strings.Fields("ping h rou"), ""); !hasCandNamed(cands, "secret-vrf") {
		t.Fatalf("open-view ping control missing secret-vrf (vacuous): %v", candNames(cands))
	}
	if cands := openCLI.completeForHelp(strings.Fields("show security flow session zone trust source-n"), ""); !hasCandNamed(cands, "secret-nat-pool") {
		t.Fatalf("open-view flow-session control missing secret-nat-pool (vacuous): %v", candNames(cands))
	}
	// #19502 (R1 Seat 2 MAJOR): abbreviated leading verbs (`sh`, `pi`) with
	// post-value tokens must stay permitted through operationalCandidateAllowed.
	if cands := openCLI.completeForHelp(strings.Fields("sh sec pol from dmz to untrust pol"), ""); !hasCandNamed(cands, "allow-dmz-web") {
		t.Fatalf("open-view abbreviated-verb control missing allow-dmz-web: %v", candNames(cands))
	}
	if cands := openCLI.completeForHelp(strings.Fields("pi h rou"), ""); !hasCandNamed(cands, "secret-vrf") {
		t.Fatalf("open-view abbreviated-ping control missing secret-vrf: %v", candNames(cands))
	}

	// Anchored deny-commands AND deny-configuration on trust->untrust:
	// - trust->untrust post-value abbreviations return ZERO policy candidates
	//   (with trailing space, partial policy name, and config-mode `run`)
	// - permitted dmz->untrust pair STILL returns allow-dmz-web (both full
	//   and abbreviated leading verb `sh`)!
	for _, class := range []string{"deny-pair-cmd", "deny-pair-cfg"} {
		cliOp, ccOp := completion19502CLI(t, class, false)
		auth := cliOp.completionAuthz()

		// Direct operationalLiveAllowed gate assertion on post-value forms.
		for _, words := range [][]string{
			strings.Fields("show security policies from-zone trust to untrust pol"),
			strings.Fields("sh sec pol from trust to untrust pol"),
		} {
			if auth.operationalLiveAllowed(words) {
				t.Errorf("%s: operationalLiveAllowed(%q) = true, want false", class, words)
			}
		}

		// Positive controls: permitted zone pair still completes (full and
		// abbreviated leading verb `sh`).
		for _, line := range []string{
			"show security policies from-zone dmz to untrust pol",
			"sh sec pol from dmz to untrust pol",
		} {
			if cands := cliOp.completeForHelp(strings.Fields(line), ""); !hasCandNamed(cands, "allow-dmz-web") {
				t.Errorf("%s: permitted zone pair %q lost allow-dmz-web: %v", class, line, candNames(cands))
			}
		}

		// Denied zone pair: trailing space -> zero candidates.
		for _, words := range [][]string{
			strings.Fields("show security policies from-zone trust to untrust pol"),
			strings.Fields("sh sec pol from trust to untrust pol"),
		} {
			if cands := cliOp.completeForHelp(words, ""); len(cands) != 0 {
				t.Errorf("%s: completeForHelp(%q, \"\") = %v, want zero policy candidates", class, words, candNames(cands))
			}
			if cands := cliOp.completeForHelp(words, "allow"); len(cands) != 0 {
				t.Errorf("%s: completeForHelp(%q, \"allow\") = %v, want zero policy candidates", class, words, candNames(cands))
			}
		}

		// Without trailing space (`pol` partial): never leaks policy names.
		noTrail := cliOp.completeForHelp(strings.Fields("show security policies from-zone trust to untrust"), "pol")
		if hasCandNamed(noTrail, "allow-secret-web") {
			t.Errorf("%s: non-trailing-space pol leaked allow-secret-web: %v", class, candNames(noTrail))
		}

		// Real TAB entry point (cliCompleter.Do): trailing space AND partial
		// policy name must yield zero completion suffixes.
		for _, line := range []string{
			"show security policies from-zone trust to untrust pol ",
			"show security policies from-zone trust to untrust pol allow",
		} {
			if suffixes, _ := ccOp.Do([]rune(line), len([]rune(line))); len(suffixes) != 0 {
				t.Errorf("%s: TAB Do(%q) leaked suffix %q", class, line, suffixes)
			}
		}

		// Config-mode `run` must enforce the same post-value canonicalization.
		cliCfg, _ := completion19502CLI(t, class, true)
		if cands := cliCfg.completeForHelp(strings.Fields("run show security policies from-zone trust to untrust pol"), ""); len(cands) != 0 {
			t.Errorf("%s: config-mode run leaked policy candidates: %v", class, candNames(cands))
		}
	}

	// Options node after value word: `ping h rou ` under anchored deny-commands.
	pingCLI, pingCC := completion19502CLI(t, "deny-ping-ri", false)
	if cands := pingCLI.completeForHelp(strings.Fields("ping h rou"), ""); hasCandNamed(cands, "secret-vrf") || len(cands) != 0 {
		t.Errorf("deny-ping-ri: ping h rou returned %v, want zero candidates", candNames(cands))
	}
	if suffixes, _ := pingCC.Do([]rune("ping h rou "), len("ping h rou ")); len(suffixes) != 0 {
		t.Errorf("deny-ping-ri: TAB Do(\"ping h rou \") leaked %q", suffixes)
	}
	if suffixes, _ := pingCC.Do([]rune("ping h rou secret"), len("ping h rou secret")); len(suffixes) != 0 {
		t.Errorf("deny-ping-ri: TAB Do(\"ping h rou secret\") leaked %q", suffixes)
	}
	// Positive control: different host still gets secret-vrf (both full `ping`
	// and abbreviated leading verb `pi`).
	for _, line := range []string{"ping other rou", "pi other rou"} {
		if cands := pingCLI.completeForHelp(strings.Fields(line), ""); !hasCandNamed(cands, "secret-vrf") {
			t.Errorf("deny-ping-ri: permitted host %q missing secret-vrf: %v", line, candNames(cands))
		}
	}

	// Options node after dynamic value word: `show security flow session zone
	// trust source-n ` under anchored deny-commands.
	flowCLI, flowCC := completion19502CLI(t, "deny-flow-nat", false)
	if cands := flowCLI.completeForHelp(strings.Fields("show security flow session zone trust source-n"), ""); hasCandNamed(cands, "secret-nat-pool") || len(cands) != 0 {
		t.Errorf("deny-flow-nat: source-n returned %v, want zero candidates", candNames(cands))
	}
	if suffixes, _ := flowCC.Do([]rune("show security flow session zone trust source-n "), len("show security flow session zone trust source-n ")); len(suffixes) != 0 {
		t.Errorf("deny-flow-nat: TAB Do leaked %q", suffixes)
	}

	// #19502 (R1 Seat 2 BLOCKER): `$`-anchored ancestor denies on
	// `show configuration` must block deeper sub-paths via showConfigPathAllowed.
	for _, class := range []string{"deny-show-cfg-sec-exact", "deny-show-cfg-pair-exact"} {
		cfgCLI, cfgCC := completion19502CLI(t, class, false)
		for _, line := range []string{
			"show configuration sec polici from-zone trust to-zone untrust pol ",
			"sh conf sec polici from-zone trust to-zone untrust pol ",
		} {
			if cands := cfgCLI.completeForHelp(strings.Fields(line), ""); len(cands) != 0 {
				t.Errorf("%s: completeForHelp(%q) = %v, want zero candidates", class, line, candNames(cands))
			}
			if suffixes, _ := cfgCC.Do([]rune(line), len([]rune(line))); len(suffixes) != 0 {
				t.Errorf("%s: TAB Do(%q) leaked %q", class, line, suffixes)
			}
		}
		if cands := cfgCLI.completeForHelp(strings.Fields("show configuration interfaces"), ""); !hasCandNamed(cands, "ge-0/0/0") {
			t.Errorf("%s: permitted show configuration interfaces missing ge-0/0/0: %v", class, candNames(cands))
		}
	}

	// #19502 (R1 Seat 2 MAJOR/MINOR): ambiguous trailing token (`sec po`)
	// expands leading `sec` -> `security`, and `[edit security]` prepends
	// editPath before resolving `polici`.
	secOpCLI, _ := completion19502CLI(t, "deny-sec-cfg", false)
	if cands := secOpCLI.completeForHelp(strings.Fields("show configuration sec po"), ""); len(cands) != 0 {
		t.Errorf("deny-sec-cfg: show configuration sec po returned %v, want empty", candNames(cands))
	}
	secCfgCLI, _ := completion19502CLI(t, "deny-sec-cfg", true)
	if cands := secCfgCLI.completeForHelp(strings.Fields("set sec po"), ""); len(cands) != 0 {
		t.Errorf("deny-sec-cfg: set sec po returned %v, want empty", candNames(cands))
	}

	editCLI, _ := completion19502CLI(t, "deny-pair-cfg", true)
	editCLI.store.SetEditPath([]string{"security"})
	for _, line := range []string{
		"set polici from-zone trust to-zone untrust",
		"set polici from-zone trust to-zone untrust pol",
	} {
		if cands := editCLI.completeForHelp(strings.Fields(line), ""); len(cands) != 0 {
			t.Errorf("deny-pair-cfg @[edit security]: %q returned %v, want empty", line, candNames(cands))
		}
	}
	if cands := editCLI.completeForHelp(strings.Fields("set polici from-zone dmz to-zone untrust pol"), ""); !hasCandNamed(cands, "allow-dmz-web") {
		t.Errorf("deny-pair-cfg @[edit security]: permitted dmz->untrust missing allow-dmz-web: %v", candNames(cands))
	}

	// #19502 (R1 Seat 1 BLOCKER): childless dynamic leaves must not jump
	// sideways to sibling providers via CLI completion.
	if cands := openCLI.completeForHelp(strings.Fields("show route instance"), ""); !hasCandNamed(cands, "secret-vrf") {
		t.Fatalf("open-view show route instance control missing secret-vrf: %v", candNames(cands))
	}
	if cands := openCLI.completeForHelp(strings.Fields("show security nat source rule"), ""); !hasCandNamed(cands, "secret-snat-rule") {
		t.Fatalf("open-view show security nat source rule control missing secret-snat-rule: %v", candNames(cands))
	}
	if cands := openCLI.completeForHelp(strings.Fields("show class-of-service classifier"), ""); !hasCandNamed(cands, "secret-clf") {
		t.Fatalf("open-view show class-of-service classifier control missing secret-clf: %v", candNames(cands))
	}
	routeCLI, _ := completion19502CLI(t, "deny-route-instance", false)
	for _, tc := range []struct {
		cli  *CLI
		line string
	}{
		{routeCLI, "show route protocol ins"},
		{routeCLI, "show route protocol tab"},
		{openCLI, "show security nat source pool r"},
		{openCLI, "show class-of-service scheduler-map cl"},
	} {
		if cands := tc.cli.completeForHelp(strings.Fields(tc.line), ""); len(cands) != 0 {
			t.Errorf("completeForHelp(%q) jumped sideways to sibling provider: got %v, want empty", tc.line, candNames(cands))
		}
	}
}
