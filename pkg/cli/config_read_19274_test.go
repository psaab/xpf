package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
)

// #19274: on-box CLI parity for `show system users` and
// `show system internet-options` (including apply-groups expanded descendants,
// allow-commands allowlists, wildcard allow + anchored show-configuration deny,
// TOCTOU snapshot pinning, and #17158 fail-closed on compiled-only store).

const cli19274Config = `
groups {
    G {
        system {
            login {
                user alice { uid 2001; class read-only; }
            }
            internet-options {
                no-ipv6-reject-zero-hop-limit;
            }
        }
    }
}
apply-groups G;
system {
    host-name cli-19274;
    login {
        class deny-sec {
            permissions [ view ];
            deny-configuration "^security";
        }
        class allow-if {
            permissions [ view ];
            allow-configuration "^interfaces";
        }
        class deny-login {
            permissions [ view ];
            deny-configuration "^system login";
        }
        class deny-alice {
            permissions [ view ];
            deny-configuration "^system login user alice$";
        }
        class deny-inet-leaf {
            permissions [ view ];
            deny-configuration "^system internet-options no-ipv6-reject-zero-hop-limit";
        }
        class deny-showcfg {
            permissions [ view ];
            deny-commands "^show configuration$";
        }
        class allow-cmd-users {
            permissions [ view ];
            allow-commands "^show system users$";
        }
        class allow-sys-deny-cfg {
            permissions [ view ];
            allow-commands "^show system.*";
            deny-commands "^show configuration$";
        }
        user viewer { class deny-sec; }
    }
}
`

func cli19274Store(t *testing.T, text string) *configstore.Store {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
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
	return store
}

func TestCLIShowSystemUsersAndInternetOptionsParity19274(t *testing.T) {
	store := cli19274Store(t, cli19274Config)

	// Denied matrix (including apply-groups-materialized descendants and
	// wildcard allow + anchored deny ^show configuration$).
	for _, tc := range []struct {
		class string
		cmd   string
		leak  string
	}{
		{"allow-if", "show system users", "alice"},
		{"deny-login", "show system users", "alice"},
		{"deny-alice", "show system users", "alice"},
		{"deny-showcfg", "show system users", "alice"},
		{"allow-sys-deny-cfg", "show system users", "alice"},
		{"allow-if", "show system internet-options", "no-ipv6-reject-zero-hop-limit"},
		{"deny-inet-leaf", "show system internet-options", "no-ipv6-reject-zero-hop-limit"},
		{"deny-showcfg", "show system internet-options", "no-ipv6-reject-zero-hop-limit"},
		{"allow-sys-deny-cfg", "show system internet-options", "no-ipv6-reject-zero-hop-limit"},
	} {
		c := &CLI{store: store, userClass: tc.class}
		var err error
		out := captureStdout(t, func() { err = c.dispatchOperational(tc.cmd) })
		if err == nil {
			t.Errorf("class %q: %q was ALLOWED (#19274)", tc.class, tc.cmd)
		}
		if strings.Contains(out, tc.leak) {
			t.Errorf("class %q: %q leaked %q:\n%s", tc.class, tc.cmd, tc.leak, out)
		}
	}

	// Allowed controls (including pure allow-commands "^show system users$").
	for _, tc := range []struct {
		class string
		cmd   string
		want  string
	}{
		{"deny-sec", "show system users", "alice"},
		{"allow-cmd-users", "show system users", "alice"},
		{"super-user", "show system users", "alice"},
		{"deny-sec", "show system internet-options", "no-ipv6-reject-zero-hop-limit: enabled"},
		{"super-user", "show system internet-options", "no-ipv6-reject-zero-hop-limit: enabled"},
	} {
		c := &CLI{store: store, userClass: tc.class}
		var err error
		out := captureStdout(t, func() { err = c.dispatchOperational(tc.cmd) })
		if err != nil {
			t.Errorf("class %q: %q refused: %v", tc.class, tc.cmd, err)
		}
		if !strings.Contains(out, tc.want) {
			t.Errorf("class %q: %q missing %q:\n%s", tc.class, tc.cmd, tc.want, out)
		}
	}

	// #17158 fail-closed on compiled-only store (tree == nil && scfg != nil).
	compiledOnly := &configstore.Store{}
	compiledOnly.SetCompiledForTesting(store.ActiveConfig())
	cDegraded := &CLI{store: compiledOnly, userClass: "deny-alice"}
	for _, args := range [][]string{
		{"system", "users"},
		{"system", "internet-options"},
	} {
		if err := cDegraded.checkShowSystemConfigRead(args); err == nil || !strings.Contains(err.Error(), "#17158") {
			t.Errorf("compiled-only checkShowSystemConfigRead(%v) err = %v, want #17158 refusal", args, err)
		}
	}
}

func TestCLIShowSystemUsersSnapshotPinning19274(t *testing.T) {
	withoutAlice := strings.Replace(cli19274Config, "user alice { uid 2001; class read-only; }", "", 1)
	store := cli19274Store(t, withoutAlice)
	c := &CLI{store: store, userClass: "deny-alice"}

	if err := c.checkShowSystemConfigRead([]string{"system", "users"}); err != nil {
		t.Fatalf("checkShowSystemConfigRead(users) before alice committed: %v", err)
	}
	// Commit alice after pricing and before rendering.
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.SetFromInput("system login user alice uid 9876"); err != nil {
		t.Fatalf("SetFromInput: %v", err)
	}
	if err := store.SetFromInput("system login user alice class read-only"); err != nil {
		t.Fatalf("SetFromInput class: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	store.ExitConfigure()

	out := captureStdout(t, func() {
		if err := c.showSystemUsers(); err != nil {
			t.Fatalf("showSystemUsers: %v", err)
		}
	})
	if strings.Contains(out, "alice") || strings.Contains(out, "9876") {
		t.Errorf("showSystemUsers rendered post-price commit containing denied user alice:\n%s", out)
	}
	// Subsequent dispatch must deny.
	if err := c.dispatchOperational("show system users"); err == nil {
		t.Error("post-commit `show system users` was ALLOWED for deny-alice")
	}
}
