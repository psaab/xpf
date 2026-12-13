package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

func TestCLIShowCompareImpactAndCommitCheckImpact(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	baseCfg := `
system {
    host-name impact-cli;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
}
`
	if err := store.LoadOverride(baseCfg); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()

	c := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	if err := store.EnterConfigureSession(localConfigSessionID); err != nil {
		t.Fatalf("EnterConfigureSession: %v", err)
	}
	if err := store.SetFromInputAs(localConfigSessionID, "interfaces ge-0/0/0 mtu 9000"); err != nil {
		t.Fatalf("Set mtu: %v", err)
	}
	if err := store.SetFromInputAs(localConfigSessionID, "system host-name impact-cli-v2"); err != nil {
		t.Fatalf("Set host-name: %v", err)
	}

	out := captureStdout(t, func() {
		if err := c.handleConfigShow([]string{"|", "compare", "impact"}); err != nil {
			t.Errorf("show | compare impact: %v", err)
		}
	})
	if !strings.Contains(out, "port-restart") || !strings.Contains(out, "port mtu changed") || !strings.Contains(out, "system host-name") {
		t.Fatalf("show | compare impact output missing expected restart reason:\n%s", out)
	}

	// Scoped `show interfaces | compare impact` must NOT leak out-of-scope system edits.
	outScoped := captureStdout(t, func() {
		if err := c.handleConfigShow([]string{"interfaces", "|", "compare", "impact"}); err != nil {
			t.Errorf("show interfaces | compare impact: %v", err)
		}
	})
	if !strings.Contains(outScoped, "port mtu changed") {
		t.Fatalf("scoped output missing interfaces mtu change:\n%s", outScoped)
	}
	if strings.Contains(outScoped, "system host-name") {
		t.Fatalf("scoped output leaked out-of-scope system host-name change:\n%s", outScoped)
	}

	outCheck := captureStdout(t, func() {
		if err := c.handleCommit([]string{"check", "--impact"}); err != nil {
			t.Errorf("commit check --impact: %v", err)
		}
	})
	if !strings.Contains(outCheck, "port mtu changed") || !strings.Contains(outCheck, "configuration check succeeds") {
		t.Fatalf("commit check --impact output missing expected lines:\n%s", outCheck)
	}
}
