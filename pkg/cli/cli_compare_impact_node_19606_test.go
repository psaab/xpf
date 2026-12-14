package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// #19606: local CLI `show [path] | compare impact` and `commit check impact`
// must expand `${node}` groups for the store's actual cluster node ID.
func TestCLICompareImpactUsesStoreNodeIDOnNode1_19606(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	store.SetNodeID(1)
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	baseCfg := `
groups {
    node0 {
        system {
            host-name fw-n0;
        }
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
    node1 {
        system {
            host-name fw-n1;
        }
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
}
apply-groups "${node}";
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

	// 1. Node1-only MTU change must surface port-restart on global, scoped, and commit check impact.
	if err := store.SetFromInputAs(localConfigSessionID, "groups node1 interfaces ge-0/0/0 mtu 9000"); err != nil {
		t.Fatalf("Set node1 mtu: %v", err)
	}
	outGlobal := captureStdout(t, func() {
		if err := c.handleConfigShow([]string{"|", "compare", "impact"}); err != nil {
			t.Errorf("show | compare impact: %v", err)
		}
	})
	if !strings.Contains(outGlobal, "port-restart") || !strings.Contains(outGlobal, "port mtu changed") {
		t.Fatalf("#19606: node1 show | compare impact missed node1 MTU change:\n%s", outGlobal)
	}
	outScoped := captureStdout(t, func() {
		if err := c.handleConfigShow([]string{"interfaces", "|", "compare", "impact"}); err != nil {
			t.Errorf("show interfaces | compare impact: %v", err)
		}
	})
	if !strings.Contains(outScoped, "port-restart") || !strings.Contains(outScoped, "port mtu changed") {
		t.Fatalf("#19606: node1 show interfaces | compare impact missed node1 MTU change:\n%s", outScoped)
	}
	outCheck := captureStdout(t, func() {
		if err := c.handleCommit([]string{"check", "impact"}); err != nil {
			t.Errorf("commit check impact: %v", err)
		}
	})
	if !strings.Contains(outCheck, "port-restart") || !strings.Contains(outCheck, "port mtu changed") {
		t.Fatalf("#19606: node1 commit check impact missed node1 MTU change:\n%s", outCheck)
	}

	// 2. Node0-only MTU change must report no changes on node1.
	if err := store.RollbackAs(localConfigSessionID, 0); err != nil {
		t.Fatalf("RollbackAs(0): %v", err)
	}
	if err := store.SetFromInputAs(localConfigSessionID, "groups node0 interfaces ge-0/0/0 mtu 9000"); err != nil {
		t.Fatalf("Set node0 mtu: %v", err)
	}
	outNode0Edit := captureStdout(t, func() {
		if err := c.handleConfigShow([]string{"|", "compare", "impact"}); err != nil {
			t.Errorf("show | compare impact: %v", err)
		}
	})
	if !strings.Contains(outNode0Edit, "impact: none") {
		t.Fatalf("#19606: node1 reported false impact for node0-only MTU change:\n%s", outNode0Edit)
	}
}
