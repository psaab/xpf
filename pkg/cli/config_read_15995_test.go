package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// #15995 (A8-01, CLI arm): deny-configuration "^security ipsec" was
// evaluated only on the requested path, so `show configuration security`
// (operational), config-mode `show security`, scoped compares and scoped
// rollback renders all disclosed the denied ipsec descendant. The gates
// now price every rendered descendant of the active/candidate/slot trees.

const cli15995Config = `
system {
    host-name cli-15995;
    login {
        class ancestor-view {
            permissions [ view configure ];
            deny-configuration "^security ipsec";
        }
        user ancuser { class ancestor-view; }
    }
}
security {
    zones {
        security-zone trust {
            description "ZONE-DESC-15995";
            interfaces [ ge-0/0/0.0 ];
        }
    }
    ipsec {
        vpn vpn1 { bind-interface st0.0; ike { gateway 192.0.2.1; } pre-shared-key ascii-text dummy15995; }
    }
}
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
}
`

func cli15995Store(t *testing.T) *configstore.Store {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	commit := func(text string) {
		t.Helper()
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.LoadOverride(text); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		store.ExitConfigure()
	}
	commit(cli15995Config)
	commit(strings.Replace(cli15995Config, "cli-15995", "cli-15995-b", 1))
	if store.ActiveConfig() == nil {
		t.Fatal("no active config")
	}
	return store
}

func TestCLIShowAncestorDeniedDescendant15995(t *testing.T) {
	store := cli15995Store(t)
	c := &CLI{store: store, userClass: "ancestor-view"}

	// Operational show configuration: ancestor refused, siblings admitted.
	if err := c.dispatchOperational("show configuration security"); err == nil {
		t.Error("operational `show configuration security` was ALLOWED though it renders denied ipsec (#15995)")
	}
	if err := c.dispatchOperational("show configuration security ipsec"); err == nil {
		t.Error("operational `show configuration security ipsec` was ALLOWED (control)")
	}
	for _, line := range []string{
		"show configuration security zones",
		"show configuration interfaces",
	} {
		out := captureStdout(t, func() {
			if err := c.dispatchOperational(line); err != nil {
				t.Errorf("operational %q must stay admitted: %v", line, err)
			}
		})
		if strings.Contains(out, "ipsec") {
			t.Errorf("operational %q disclosed ipsec:\n%s", line, out)
		}
	}

	// Scoped rollback renders/compares: ancestor refused, sibling admitted.
	if err := c.dispatchOperational("show system rollback 1 security"); err == nil {
		t.Error("`show system rollback 1 security` was ALLOWED though it renders denied ipsec (#15995)")
	}
	if err := c.dispatchOperational("show system rollback 1 security | compare"); err == nil {
		t.Error("`show system rollback 1 security | compare` was ALLOWED though it diffs denied ipsec (#15995)")
	}
	if err := c.dispatchOperational("show system rollback 1 security | display set"); err == nil {
		t.Error("`show system rollback 1 security | display set` was ALLOWED though it renders denied ipsec (#15995)")
	}
	out := captureStdout(t, func() {
		if err := c.dispatchOperational("show system rollback 1 security zones"); err != nil {
			t.Errorf("scoped rollback [security zones] must stay admitted: %v", err)
		}
	})
	if !strings.Contains(out, "ZONE-DESC-15995") {
		t.Errorf("scoped rollback zones lost content:\n%s", out)
	}
}

func TestCLIConfigModeShowAncestorDeniedDescendant15995(t *testing.T) {
	store := cli15995Store(t)
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	defer store.ExitConfigure()
	c := &CLI{store: store, userClass: "ancestor-view"}

	if err := c.dispatchConfig("show security"); err == nil {
		t.Error("config-mode `show security` was ALLOWED though it renders denied ipsec (#15995)")
	}
	if err := c.dispatchConfig("show security | compare"); err == nil {
		t.Error("config-mode `show security | compare` was ALLOWED though it diffs denied ipsec (#15995)")
	}
	if err := c.dispatchConfig("show security zones"); err != nil {
		t.Errorf("config-mode `show security zones` must stay admitted: %v", err)
	}
	// Edit-path form: [edit security] show renders the same subtree.
	store.SetEditPath([]string{"security"})
	if err := c.dispatchConfig("show"); err == nil {
		t.Error("config-mode [edit security] `show` was ALLOWED though it renders denied ipsec (#15995)")
	}
	store.SetEditPath(nil)
}

// Fold C2: abbreviated operational commands resolve in the handler;
// the gate must resolve them the same way or `show conf` slips past.
func TestCLIAbbreviatedShowConfiguration15995(t *testing.T) {
	store := cli15995Store(t)
	c := &CLI{store: store, userClass: "ancestor-view"}
	for _, line := range []string{
		"show conf security",
		"show configur security",
		"show conf",
	} {
		if err := c.dispatchOperational(line); err == nil {
			t.Errorf("operational %q was ALLOWED (#15995 C2 abbreviation bypass)", line)
		}
	}
	out := captureStdout(t, func() {
		if err := c.dispatchOperational("show conf security zones"); err != nil {
			t.Errorf("abbreviated allowed sibling refused: %v", err)
		}
	})
	if !strings.Contains(out, "ZONE-DESC-15995") || strings.Contains(out, "ipsec") {
		t.Errorf("abbreviated zones render wrong:\n%s", out)
	}
}

// Fold C5: `show system login` / `show system root-authentication`
// render whole subtrees; a denied strict descendant refuses them.
func TestCLIShowSystemSubtreeDescendant15995(t *testing.T) {
	text := `
system {
    host-name cli-15995-sys;
    root-authentication { encrypted-password "$6$CLILEAK00$ROOTPWHASH0000000000000000000000000000000000000000000000000000000000000000000000000000"; }
    login {
        class login-view {
            permissions [ view configure ];
            deny-configuration "^system login user alice$";
        }
        class root-view {
            permissions [ view configure ];
            deny-configuration "^system root-authentication encrypted-password";
        }
        user alice { class login-view; }
        user bob { class login-view; }
    }
}
`
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := store.LoadOverride(text); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatal(err)
	}
	store.ExitConfigure()

	c := &CLI{store: store, userClass: "login-view"}
	if err := c.dispatchOperational("show system login"); err == nil {
		t.Error("`show system login` ALLOWED though it renders denied user alice (#15995 C5)")
	}
	// Allowed control: bob's subtree via show configuration is not the
	// denied alice node — the [system login user bob] path renders bob.
	out := captureStdout(t, func() {
		if err := c.dispatchOperational("show configuration system login user bob"); err != nil {
			t.Errorf("allowed user bob read refused: %v", err)
		}
	})
	if !strings.Contains(out, "bob") || strings.Contains(out, "alice") {
		t.Errorf("user bob render wrong:\n%s", out)
	}
	c2 := &CLI{store: store, userClass: "root-view"}
	if err := c2.dispatchOperational("show system root-authentication"); err == nil {
		t.Error("`show system root-authentication` ALLOWED though it renders denied encrypted-password (#15995 C5)")
	}
}

// Fold C3 (CLI): group-supplied denied descendant under
// `display inheritance` must refuse; ordinary render is the control.
func TestCLIInheritanceGroupDescendant15995(t *testing.T) {
	text := `
system {
    host-name cli-15995-inh;
    login {
        class ancestor-view {
            permissions [ view configure ];
            deny-configuration "^security ipsec";
        }
        user ancuser { class ancestor-view; }
    }
}
groups {
    G {
        security {
            ipsec { vpn vpn1 { bind-interface st0.0; ike { gateway 192.0.2.1; } pre-shared-key ascii-text dummy15995; } }
        }
    }
}
apply-groups G;
security {
    zones { security-zone trust { description "ZONE-DESC-15995"; } }
}
`
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := store.LoadOverride(text); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatal(err)
	}
	store.ExitConfigure()
	c := &CLI{store: store, userClass: "ancestor-view"}
	if err := c.dispatchOperational("show configuration security | display inheritance"); err == nil {
		t.Error("inheritance [security] ALLOWED though expanded render carries ipsec (#15995 C3)")
	}
	out := captureStdout(t, func() {
		if err := c.dispatchOperational("show configuration security zones | display inheritance"); err != nil {
			t.Errorf("expanded zones refused: %v", err)
		}
	})
	if !strings.Contains(out, "ZONE-DESC-15995") {
		t.Errorf("expanded zones render lost content:\n%s", out)
	}
}

// Fold 2 twin: config-mode `show … | display inheritance` renders the
// candidate's apply-groups expansion (cli_config.go), so the gate must
// price the EXPANDED candidate, exactly as the operational helper does.
// Pre-fold this arm priced the raw candidate unconditionally.
func TestCLIConfigModeInheritanceGroupDescendant15995(t *testing.T) {
	text := `
system {
    host-name cli-15995-inh-cm;
    login {
        class ancestor-view {
            permissions [ view configure ];
            deny-configuration "^security ipsec";
        }
        user ancuser { class ancestor-view; }
    }
}
groups {
    G {
        security {
            ipsec { vpn vpn1 { bind-interface st0.0; ike { gateway 192.0.2.1; } pre-shared-key ascii-text dummy15995; } }
        }
    }
}
apply-groups G;
security {
    zones { security-zone trust { description "ZONE-DESC-15995"; } }
}
`
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := store.LoadOverride(text); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatal(err)
	}
	store.ExitConfigure()
	// Re-enter config mode: config-mode show renders the candidate
	// (initially the just-committed tree).
	if err := store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	defer store.ExitConfigure()
	c := &CLI{store: store, userClass: "ancestor-view"}

	// Ordinary config-mode render is the control: raw candidate has
	// no security ipsec child, so it renders (zones only).
	out := captureStdout(t, func() {
		if err := c.dispatchConfig("show security"); err != nil {
			t.Errorf("config-mode raw [security] refused: %v", err)
		}
	})
	if strings.Contains(out, "ipsec") {
		t.Fatalf("premise broken: raw config-mode render carries ipsec:\n%s", out)
	}
	// The inheritance arm expands the group into security: refused.
	if err := c.dispatchConfig("show security | display inheritance"); err == nil {
		t.Error("config-mode inheritance [security] ALLOWED though expanded candidate carries ipsec (#15995 Fold2)")
	}
	// Allowed sibling still renders expanded.
	out = captureStdout(t, func() {
		if err := c.dispatchConfig("show security zones | display inheritance"); err != nil {
			t.Errorf("config-mode expanded zones refused: %v", err)
		}
	})
	if !strings.Contains(out, "ZONE-DESC-15995") || strings.Contains(out, "ipsec") {
		t.Errorf("config-mode expanded zones render wrong:\n%s", out)
	}
}

// Fold 3 PATH-TOCTOU + stash-key: the config-mode gate folds the edit
// cursor into the priced path and stashes the priced candidate; the
// handler must render THAT path from THAT candidate even if the cursor
// moves and the live candidate changes after the gate. Pre-fold the
// candidate was stashed under "other" while the handler read
// "candidate" (live render), and the handler re-read GetEditPath.
func TestCLIConfigModePricedPathAndSnapshot15995(t *testing.T) {
	store := cli15995Store(t)
	if err := store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	defer store.ExitConfigure()
	c := &CLI{store: store, userClass: "ancestor-view"}

	// Price at cursor [security] with typed zones: allowed.
	store.SetEditPath([]string{"security"})
	if err := c.checkConfigShowRegex([]string{"zones"}); err != nil {
		t.Fatalf("gate zones at [security]: %v", err)
	}
	// Move the cursor to the denied ipsec subtree and edit the live
	// candidate AFTER pricing. Rendering must stay on the priced
	// path/snapshot: zones content, no ipsec, no post-price marker.
	store.SetEditPath([]string{"security", "ipsec"})
	if err := store.SetFromInput("security zones security-zone trust description POST-PRICE-CLI-15995"); err != nil {
		t.Fatalf("post-price edit: %v", err)
	}
	out := captureStdout(t, func() {
		if err := c.handleConfigShow([]string{"zones"}); err != nil {
			t.Fatalf("handleConfigShow: %v", err)
		}
	})
	if !strings.Contains(out, "ZONE-DESC-15995") {
		t.Errorf("priced-path render lost zones content:\n%s", out)
	}
	if strings.Contains(out, "ipsec") || strings.Contains(out, "POST-PRICE-CLI-15995") {
		t.Errorf("handler rendered re-read cursor / live candidate instead of priced path+snapshot:\n%s", out)
	}
	store.SetEditPath(nil)
}

// #19053 (local CLI twin): restricted-class config-mode scoped show when no
// candidate exists must be priced as captured absence ([nil]) and render empty
// (both hierarchical and display inheritance), while denied paths stay refused
// and an uncaptured empty slice still fails closed per #17158.
func TestCLIShowAbsentCandidateRendersAbsent19053(t *testing.T) {
	store := cli15995Store(t)
	cfg := store.ActiveConfig()
	// Ensure no candidate is staged.
	store.ExitConfigure()
	c := &CLI{store: store, userClass: "ancestor-view"}

	// 1. Allowed path (hierarchical + display inheritance) on absent candidate
	// is admitted and stashes the priced absence.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"hierarchical", []string{"security", "zones"}},
		{"inheritance", []string{"security", "zones", "|", "display", "inheritance"}},
	} {
		c.renderSnapshots15995 = nil
		c.renderPath15995 = nil
		if err := c.checkConfigShowRegex(tc.args); err != nil {
			t.Fatalf("checkConfigShowRegex absent candidate (%s): %v", tc.name, err)
		}
		if !c.snapshotsCaptured15995() || c.renderSnapshot15995("candidate") != nil {
			t.Fatalf("absent candidate (%s) captured=%v snap=%v, want captured=true snap=nil",
				tc.name, c.snapshotsCaptured15995(), c.renderSnapshot15995("candidate"))
		}
		// Stage a late candidate AFTER pricing; handleConfigShow must render the
		// priced absence (empty), never the live candidate.
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("enter configure: %v", err)
		}
		if err := store.SetFromInput("security zones security-zone trust description LATE-CLI-19053"); err != nil {
			store.ExitConfigure()
			t.Fatalf("stage late candidate: %v", err)
		}
		out := captureStdout(t, func() {
			if err := c.handleConfigShow(tc.args); err != nil {
				t.Errorf("handleConfigShow absent snapshot (%s): %v", tc.name, err)
			}
		})
		store.ExitConfigure()
		if strings.Contains(out, "LATE-CLI-19053") || strings.Contains(out, "ZONE-DESC-15995") {
			t.Errorf("handleConfigShow (%s) rendered live candidate after absent pricing:\n%s", tc.name, out)
		}
	}

	// 2. Denied path on absent candidate is STILL refused.
	if err := c.checkConfigShowRegex([]string{"security", "ipsec"}); err == nil {
		t.Error("checkConfigShowRegex absent candidate [security ipsec] was ALLOWED; want denial")
	}

	// 3. Whole-tree config-mode show with absent candidate (#19053): must pass
	// [nil] and return the #14707 whole-tree refusal, NOT #17158 unpriced read.
	c.renderSnapshots15995 = nil
	if err := c.checkConfigShowRegex(nil); err == nil {
		t.Fatal("checkConfigShowRegex(nil) absent candidate was ALLOWED; want #14707 whole-tree refusal")
	} else if !strings.Contains(err.Error(), "#14707") || strings.Contains(err.Error(), "#17158") {
		t.Errorf("checkConfigShowRegex(nil) absent candidate err = %q, want #14707 whole-tree refusal (not #17158)", err)
	}

	// 4. All operational absent-active arms (#19053): store with active == nil
	// and compiled restricted cfg installed.
	absentActive := &configstore.Store{}
	absentActive.SetCompiledForTesting(cfg)
	if scfg, tree, _, _ := absentActive.ShowConfigSnapshot("active"); scfg != cfg || tree != nil {
		t.Fatalf("fixture sanity: ShowConfigSnapshot(active) = (%v, %v), want (cfg, nil)", scfg != nil, tree)
	}
	cAbsent := &CLI{store: absentActive, userClass: "ancestor-view"}

	// 4a. show system rollback 0 <path> | display set|inheritance
	for _, args := range [][]string{
		{"system", "rollback", "0", "security", "zones", "|", "display", "set"},
		{"system", "rollback", "0", "security", "zones", "|", "display", "inheritance"},
		{"system", "rollback", "0", "security", "zones"},
	} {
		cAbsent.renderSnapshots15995 = nil
		if err := cAbsent.checkShowSystemConfigRead(args); err != nil {
			t.Errorf("checkShowSystemConfigRead(%v) on absent active: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"system", "rollback", "0", "security", "ipsec", "|", "display", "set"},
		{"system", "rollback", "0", "security", "ipsec"},
	} {
		if err := cAbsent.checkShowSystemConfigRead(args); err == nil {
			t.Errorf("checkShowSystemConfigRead(%v) denied path was ALLOWED on absent active", args)
		}
	}

	// 4b. show system login / root-authentication on absent active
	for _, args := range [][]string{
		{"system", "login"},
		{"system", "root-authentication"},
	} {
		cAbsent.renderSnapshots15995 = nil
		if err := cAbsent.checkShowSystemConfigRead(args); err != nil {
			t.Errorf("checkShowSystemConfigRead(%v) on absent active: %v", args, err)
		}
	}

	// 4c. show configuration whole-tree on absent active: #14707, NOT #17158
	cAbsent.renderSnapshots15995 = nil
	if err := cAbsent.checkShowConfigurationRead(nil); err == nil {
		t.Fatal("checkShowConfigurationRead(nil) absent active was ALLOWED; want #14707 whole-tree refusal")
	} else if !strings.Contains(err.Error(), "#14707") || strings.Contains(err.Error(), "#17158") {
		t.Errorf("checkShowConfigurationRead(nil) absent active err = %q, want #14707 whole-tree refusal (not #17158)", err)
	}

	// 4d. show configuration <path> (raw + display inheritance) on absent active
	for _, args := range [][]string{
		{"security", "zones"},
		{"security", "zones", "|", "display", "inheritance"},
	} {
		cAbsent.renderSnapshots15995 = nil
		if err := cAbsent.checkShowConfigurationRead(args); err != nil {
			t.Errorf("checkShowConfigurationRead(%v) on absent active: %v", args, err)
		}
	}
	if err := cAbsent.checkShowConfigurationRead([]string{"security", "ipsec"}); err == nil {
		t.Error("checkShowConfigurationRead([security ipsec]) denied path was ALLOWED on absent active")
	}

	// 5. Positive control (#17158): c.store == nil fails closed across every
	// CLI config-read gate, and an uncaptured empty tree slice fails closed at
	// the shared pkg/config gate.
	noStore := &CLI{store: nil, userClass: "ancestor-view"}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"config-show path", noStore.checkConfigShowRegex([]string{"security", "zones"})},
		{"config-show inheritance", noStore.checkConfigShowRegex([]string{"security", "zones", "|", "display", "inheritance"})},
		{"show configuration path", noStore.checkShowConfigurationRead([]string{"security", "zones"})},
		{"show configuration inheritance", noStore.checkShowConfigurationRead([]string{"security", "zones", "|", "display", "inheritance"})},
		{"show system rollback path", noStore.checkShowSystemConfigRead([]string{"system", "rollback", "0", "security", "zones"})},
		{"show system rollback display", noStore.checkShowSystemConfigRead([]string{"system", "rollback", "0", "security", "zones", "|", "display", "set"})},
		{"show system login", noStore.checkShowSystemConfigRead([]string{"system", "login"})},
		{"show system root-authentication", noStore.checkShowSystemConfigRead([]string{"system", "root-authentication"})},
	} {
		if tc.err == nil {
			t.Fatalf("c.store==nil %s was ALLOWED; want #17158 unpriced-read refusal", tc.name)
		}
		if !strings.Contains(tc.err.Error(), "refusing the unpriced read (#17158)") {
			t.Errorf("c.store==nil %s err = %q, want #17158 unpriced-read refusal", tc.name, tc.err)
		}
	}
	if err := config.AuthorizeConfigShowPathRendered(cfg, "ancestor-view", []string{"security", "zones"}, "", nil); err == nil ||
		!strings.Contains(err.Error(), "refusing the unpriced read (#17158)") {
		t.Errorf("empty slice raw err = %v, want #17158 unpriced-read refusal", err)
	}
	if err := config.AuthorizeExpandedConfigShowPathRendered(cfg, "ancestor-view", []string{"security", "zones"}, "display inheritance", -1, nil); err == nil ||
		!strings.Contains(err.Error(), "refusing the unpriced read (#17158)") {
		t.Errorf("empty slice inheritance err = %v, want #17158 unpriced-read refusal", err)
	}
}
