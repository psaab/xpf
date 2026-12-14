package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// #19607: local CLI `show <path> | compare impact` must authorize expanded
// descendants under path (allowing permitted inherited changes while denying
// group-injected forbidden descendants) and reuse the captured nodeID.
func TestCLIScopedCompareImpactExpandedDescendantAuthz_19607(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	baseCfg := `
groups {
    iface-defaults {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
}
system {
    host-name cli-authz-box;
    login {
        class iface-ops {
            permissions [ view configure ];
            deny-configuration "^system";
        }
        class deny-ge1 {
            permissions [ view configure ];
            deny-configuration "^interfaces ge-0/0/1";
        }
    }
}
interfaces {
    apply-groups iface-defaults;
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

	if err := store.EnterConfigureSession(localConfigSessionID); err != nil {
		t.Fatalf("EnterConfigureSession: %v", err)
	}
	if err := store.SetFromInputAs(localConfigSessionID, "groups iface-defaults interfaces ge-0/0/0 mtu 9000"); err != nil {
		t.Fatalf("Set group mtu: %v", err)
	}
	if err := store.SetFromInputAs(localConfigSessionID, "system host-name cli-authz-box-v2"); err != nil {
		t.Fatalf("Set host-name: %v", err)
	}

	args := []string{"interfaces", "|", "compare", "impact"}

	// 1. Class `iface-ops` (deny-configuration "^system") is authorized for
	// `show interfaces | compare impact` and renders the inherited MTU change
	// without leaking out-of-scope system edits.
	cAllow := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	cAllow.SetUserClass("iface-ops")
	if err := cAllow.checkConfigShowRegex(args); err != nil {
		t.Fatalf("#19607: iface-ops checkConfigShowRegex denied allowed scoped impact: %v", err)
	}
	out := captureStdout(t, func() {
		if err := cAllow.handleConfigShow(args); err != nil {
			t.Errorf("handleConfigShow: %v", err)
		}
	})
	if !strings.Contains(out, "port-restart") || !strings.Contains(out, "port mtu changed") {
		t.Fatalf("#19607: iface-ops scoped impact missing inherited MTU change:\n%s", out)
	}
	if strings.Contains(out, "system host-name") {
		t.Fatalf("#19607: iface-ops scoped impact leaked out-of-scope system edit:\n%s", out)
	}

	// 2. Inject a forbidden interface (`ge-0/0/1`) via top-level `groups`;
	// class `deny-ge1` MUST be denied by checkConfigShowRegex for scoped impact.
	if err := store.SetFromInputAs(localConfigSessionID, "groups iface-defaults interfaces ge-0/0/1 mtu 1500"); err != nil {
		t.Fatalf("Set group ge-0/0/1: %v", err)
	}
	cDeny := New(store, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	cDeny.SetUserClass("deny-ge1")
	if err := cDeny.checkConfigShowRegex(args); err == nil {
		t.Fatal("#19607: deny-ge1 checkConfigShowRegex allowed scoped impact when top-level group injected ge-0/0/1")
	}
}
