package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
)

// #19500: CLI completion parity with gRPC Complete.
//   1. Operational `show configuration <path>` (including `run show
//      configuration <path>` and `run show security ...` from inside config
//      mode) must ALWAYS draw from ActiveConfig, never an uncommitted candidate.
//   2. A foreign session's uncommitted candidate must never leak to any CLI
//      class (read-only, configurator, super-user, or no-RBAC) through
//      completeForHelp, cliCompleter.Do, completeConfigWithDesc, or valueProvider.
//   3. Own-session `local-cli` config-mode completion for PermConfig classes
//      continues to offer own uncommitted candidate objects.

const completion19500Config = `system {
    login {
        class view-only {
            permissions [ view ];
        }
        class configurator {
            permissions [ view configure ];
        }
        user viewer { class view-only; }
        user cfger { class configurator; }
    }
}
security {
    zones {
        security-zone active-trust {
            description "ACTIVE-TRUST-CLI-19500";
            interfaces [ ge-0/0/0.0 ];
        }
        security-zone active-del-zone {
            description "ACTIVE-DEL-CLI-19500";
        }
    }
    address-book {
        global {
            address active-host 10.0.0.1/32;
        }
    }
}
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.2/24; } } }
}
`

const (
	cliStagedZone19500 = "cli-staged-zone-19500"
	cliStagedDesc19500 = "CLI-STAGED-DESC-19500"
	cliStagedAddr19500 = "cli-staged-addr-19500"
	cliStagedCIDR19500 = "198.51.100.88/32"
)

func completion19500Store(t *testing.T) *configstore.Store {
	t.Helper()
	st := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := st.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := st.LoadOverride(completion19500Config); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := st.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	st.ExitConfigure()
	return st
}

func stageCLICandidate19500(t *testing.T, st *configstore.Store, sessionID string) {
	t.Helper()
	if err := st.EnterConfigureSession(sessionID); err != nil {
		t.Fatalf("EnterConfigureSession(%q): %v", sessionID, err)
	}
	for _, cmd := range []string{
		"security zones security-zone " + cliStagedZone19500 + " description \"" + cliStagedDesc19500 + "\"",
		"security address-book global address " + cliStagedAddr19500 + " " + cliStagedCIDR19500,
	} {
		if err := st.SetFromInputAs(sessionID, cmd); err != nil {
			t.Fatalf("SetFromInputAs(%q): %v", cmd, err)
		}
	}
	if err := st.DeleteFromInputAs(sessionID, "security zones security-zone active-del-zone"); err != nil {
		t.Fatalf("DeleteFromInputAs: %v", err)
	}
}

func assertNoCLIStaged19500(t *testing.T, what string, cands []completionCandidate) {
	t.Helper()
	var sb strings.Builder
	for _, c := range cands {
		sb.WriteString(c.name)
		sb.WriteByte(' ')
		sb.WriteString(c.desc)
		sb.WriteByte(' ')
	}
	joined := sb.String()
	for _, secret := range []string{cliStagedZone19500, cliStagedDesc19500, cliStagedAddr19500, cliStagedCIDR19500} {
		if strings.Contains(joined, secret) {
			t.Errorf("%s: leaked uncommitted candidate %q in %v (#19500)", what, secret, cands)
		}
	}
}

func TestCLICompletionForeignCandidateNeverLeaks19500(t *testing.T) {
	st := completion19500Store(t)
	stageCLICandidate19500(t, st, "conn-foreign-19500")
	defer st.ExitConfigureSession("conn-foreign-19500")

	for _, class := range []string{"view-only", "configurator", "super-user", ""} {
		t.Run("class="+class, func(t *testing.T) {
			c := &CLI{store: st, userClass: class}
			cc := &cliCompleter{cli: c}

			// Operational show configuration <path> via completeForHelp.
			zones := c.completeForHelp([]string{"show", "configuration", "security", "zones", "security-zone"}, "")
			assertNoCLIStaged19500(t, "show config zones", zones)
			if !hasCandNamed(zones, "active-trust") || !hasCandNamed(zones, "active-del-zone") {
				t.Errorf("show config zones missing active controls: %v", candNames(zones))
			}

			addrs := c.completeForHelp([]string{"show", "configuration", "security", "address-book", "global", "address-set"}, "")
			assertNoCLIStaged19500(t, "show config addrs", addrs)
			if !hasCandNamed(addrs, "active-host") {
				t.Errorf("show config addrs missing active-host: %v", candNames(addrs))
			}

			// TAB completion on unique prefix of staged zone must produce no suffix.
			line := []rune("show configuration security zones security-zone cli-staged-")
			if suffixes, _ := cc.Do(line, len(line)); len(suffixes) != 0 {
				t.Errorf("TAB leaked foreign staged zone suffix: %q", suffixes)
			}

			// Direct completeConfigWithDesc & valueProvider must also stay on ActiveConfig.
			cfgZones := c.completeConfigWithDesc([]string{"set", "security", "zones", "security-zone"}, "")
			assertNoCLIStaged19500(t, "completeConfigWithDesc zones", cfgZones)
			if !hasCandNamed(cfgZones, "active-trust") {
				t.Errorf("completeConfigWithDesc zones missing active-trust: %v", candNames(cfgZones))
			}
			vp := c.valueProvider(config.ValueHintZoneName, []string{"security", "zones", "security-zone"})
			for _, v := range vp {
				if v.Name == cliStagedZone19500 {
					t.Errorf("valueProvider leaked foreign staged zone: %v", vp)
				}
			}
		})
	}
}

func TestCLIRunOperationalStaysActiveWhileOwnConfigSeesCandidate19500(t *testing.T) {
	st := completion19500Store(t)
	stageCLICandidate19500(t, st, localConfigSessionID)
	defer st.ExitConfigureSession(localConfigSessionID)

	for _, class := range []string{"configurator", "super-user", ""} {
		t.Run("own-holder/class="+class, func(t *testing.T) {
			c := &CLI{store: st, userClass: class}
			c.setConfigOwned(true)

			// Positive control: config-mode `set` sees own candidate and hides
			// candidate-deleted active-del-zone.
			setZones := c.completeForHelp([]string{"set", "security", "zones", "security-zone"}, "")
			if !hasCandNamed(setZones, cliStagedZone19500) {
				t.Errorf("own-holder config-mode `set` missing own staged zone: %v", candNames(setZones))
			}
			if hasCandNamed(setZones, "active-del-zone") {
				t.Errorf("own-holder config-mode `set` still offered deleted active-del-zone: %v", candNames(setZones))
			}

			// Operational `run show configuration <path>` from inside config mode
			// renders ActiveConfig, so it must NOT offer uncommitted staged objects
			// and MUST offer active-del-zone.
			runCfgZones := c.completeForHelp([]string{"run", "show", "configuration", "security", "zones", "security-zone"}, "")
			assertNoCLIStaged19500(t, "run show configuration zones", runCfgZones)
			if !hasCandNamed(runCfgZones, "active-trust") || !hasCandNamed(runCfgZones, "active-del-zone") {
				t.Errorf("run show configuration zones missing active controls: %v", candNames(runCfgZones))
			}

			// Operational `run show security policies from-zone ...` (cmdtree) must
			// also draw from ActiveConfig only.
			runTreeZones := c.completeForHelp([]string{"run", "show", "security", "policies", "from-zone"}, "")
			assertNoCLIStaged19500(t, "run show security policies from-zone", runTreeZones)
			if !hasCandNamed(runTreeZones, "active-del-zone") {
				t.Errorf("run show security policies from-zone missing active-del-zone: %v", candNames(runTreeZones))
			}
		})
	}

	// Mid-session downgraded view-only user while local-cli lock is still held:
	// `run show configuration` stays active-only, never candidate.
	downgraded := &CLI{store: st, userClass: "view-only"}
	downgraded.setConfigOwned(true)
	runZones := downgraded.completeForHelp([]string{"run", "show", "configuration", "security", "zones", "security-zone"}, "")
	assertNoCLIStaged19500(t, "downgraded run show configuration", runZones)
	if !hasCandNamed(runZones, "active-trust") {
		t.Errorf("downgraded run show configuration missing active-trust: %v", candNames(runZones))
	}
}
