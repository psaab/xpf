package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestShowConfigurationCompletionCoarsePermissionGate20374 verifies #20374:
// the on-box `show configuration <path>` (and config-mode `run show
// configuration <path>`) schema-completion arm must enforce coarse PermView via
// checkPermission before offering live configuration values. The built-in
// `unauthorized` class and custom classes lacking `view` (such as clear-only)
// must receive no live values or descriptions (e.g. address-book CIDRs), while
// classes with `view` (`read-only`, `super-user`) keep normal completion.
func TestShowConfigurationCompletionCoarsePermissionGate20374(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
}
system {
    login {
        class clear-only {
            permissions [ clear ];
        }
    }
}
security {
    address-book {
        global {
            address secret-db 10.99.88.77/32;
        }
    }
    zones {
        security-zone dmz {
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	paths := [][]string{
		{"show", "configuration", "security", "address-book", "global", "address-set"},
		{"show", "configuration", "security", "zones", "security-zone"},
		{"sh", "conf", "security", "address-book", "global", "address-set"},
	}

	for _, class := range []string{"unauthorized", "clear-only"} {
		t.Run("denied_class_"+class, func(t *testing.T) {
			c := &CLI{store: store, userClass: class}
			for _, words := range paths {
				cands := c.completeForHelp(words, "")
				if len(cands) != 0 {
					t.Fatalf("class %q completeForHelp(%v) leaked %d candidates: %+v", class, words, len(cands), cands)
				}
			}
			// Also cover `run show configuration ...` in config mode.
			auth := c.completionAuthz()
			runCands := c.completeConfigGated(&auth, []string{"run", "show", "configuration", "security", "address-book", "global", "address-set"}, "")
			if len(runCands) != 0 {
				t.Fatalf("class %q run show configuration leaked %d candidates: %+v", class, len(runCands), runCands)
			}
		})
	}

	t.Run("allowed_view_class_control", func(t *testing.T) {
		c := &CLI{store: store, userClass: "read-only"}
		cands := c.completeForHelp([]string{"show", "configuration", "security", "address-book", "global", "address-set"}, "")
		found := false
		for _, cand := range cands {
			if cand.name == "secret-db" && strings.Contains(cand.desc, "10.99.88.77/32") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("read-only control class missing live address-book candidate secret-db (10.99.88.77/32); got %+v", cands)
		}
		zoneCands := c.completeForHelp([]string{"show", "configuration", "security", "zones", "security-zone"}, "")
		foundZone := false
		for _, cand := range zoneCands {
			if cand.name == "dmz" {
				foundZone = true
				break
			}
		}
		if !foundZone {
			t.Fatalf("read-only control class missing live zone candidate dmz; got %+v", zoneCands)
		}
	})
}
