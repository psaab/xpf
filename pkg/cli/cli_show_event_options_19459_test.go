package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestShowEventOptionsWarnsOnNonExecutableCommands19459(t *testing.T) {
	const (
		secretDeactivate = "SHOW-SECRET-DEACT-19459"
		secretSplitURL   = "SHOW-SECRET-SPLITURL-19459"
		secretSNMPComm   = "SHOW-SECRET-SNMPCOMM-19459"
		secretSNMPTrap   = "SHOW-SECRET-SNMPTRAP-19459"
		secretGroupTrap  = "SHOW-SECRET-GRPTRAP-19459"
		secretADPass     = "SHOW-SECRET-ADPASS-19459"
		secretRPMURL     = "SHOW-SECRET-RPMURL-19459"
	)
	src := `
event-options {
    policy p-bad {
        events ping_test_failed;
        then {
            change-configuration {
                commands {
                    "deactivate security ike policy p1 pre-shared-key ascii-text ` + secretDeactivate + `";
                    "set security dynamic-address feed-server fs1 url https://user:HEAD ` + secretSplitURL + `@feeds.example/list";
                    "snmp community ` + secretSNMPComm + ` authorization read-only";
                    "snmp trap-group ` + secretSNMPTrap + ` targets 192.0.2.1";
                    "groups g1 snmp trap-group ` + secretGroupTrap + `";
                    "services user-identification active-directory-access domain d1 user-password ` + secretADPass + `";
                    "rpm probe p1 test t1 target \"https://user:` + secretRPMURL + `@probe.example/list\"";
                }
            }
        }
    }
    policy p-ok {
        events ping_test_failed;
        then {
            change-configuration {
                commands "set system host-name ok";
            }
        }
    }
}
`
	tree, errs := config.NewParser(src).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse: %v", errs)
	}
	if _, err := config.CompileConfig(tree); err == nil {
		t.Fatal("strict CompileConfig unexpectedly accepted invalid commands")
	}

	storePath := filepath.Join(t.TempDir(), "xpf.conf")
	store := newConfigStore(t, storePath)
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(src); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err == nil {
		t.Fatal("store.Commit() unexpectedly accepted invalid commands")
	}
	store.ExitConfigure()

	// SyncApply uses the tolerant compile path (peer-sync compatibility).
	if _, err := store.SyncApply(src, nil); err != nil {
		t.Fatalf("SyncApply(tolerant) failed (#1960 no-brick): %v", err)
	}
	c := &CLI{store: store}
	out := captureStdout(t, func() {
		if err := c.showEventOptions(); err != nil {
			t.Fatalf("showEventOptions: %v", err)
		}
	})
	for _, secret := range []string{
		secretDeactivate, secretSplitURL, secretSNMPComm,
		secretSNMPTrap, secretGroupTrap, secretADPass, secretRPMURL,
	} {
		if strings.Contains(out, secret) {
			t.Errorf("CLI show event-options leaked secret %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "Warning: remediation non-executable") {
		t.Errorf("CLI show event-options missing non-executable warning:\n%s", out)
	}
	if !strings.Contains(out, config.SecretDataPlaceholder) {
		t.Errorf("CLI show event-options missing redacted placeholder:\n%s", out)
	}
	parts := strings.Split(out, "Policy: p-ok")
	if len(parts) != 2 {
		t.Fatalf("expected Policy: p-ok section in output:\n%s", out)
	}
	if strings.Contains(parts[1], "Warning: remediation non-executable") {
		t.Errorf("CLI show event-options printed non-executable warning for valid p-ok:\n%s", parts[1])
	}
}
