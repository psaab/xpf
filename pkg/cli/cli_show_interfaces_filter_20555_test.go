package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestShowInterfacesSummaryFilterAnchored20555 verifies #20555 on the console:
//   - `show interfaces reth0.5` when only `reth0.50` exists must return a
//     not-found error instead of rendering `reth0.50`;
//   - `show interfaces ge-0/0/1` must render only `ge-0/0/1.0` and NOT
//     `ge-0/0/10.0`;
//   - dash-form kernel spelling (`ge-0-0-1`, `ge-0-0-1.0`) matches `ge-0/0/1.0`
//     consistently with detail/extensive.
func TestShowInterfacesSummaryFilterAnchored20555(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 10.0.1.1/24;
            }
        }
    }
    ge-0/0/10 {
        unit 0 {
            family inet {
                address 10.0.10.1/24;
            }
        }
    }
    ge-0/0/2 {
        gigether-options {
            redundant-parent reth0;
        }
    }
    reth0 {
        vlan-tagging;
        unit 50 {
            vlan-id 50;
            family inet {
                address 10.0.50.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/1.0;
                ge-0/0/10.0;
                reth0.50;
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

	c := &CLI{store: store}

	t.Run("nonexistent_reth0_5_errors_instead_of_rendering_reth0_50", func(t *testing.T) {
		err := c.showInterfaces([]string{"reth0.5"})
		if err == nil {
			t.Fatal("showInterfaces(reth0.5) = nil, want not-found error")
		}
		if !strings.Contains(err.Error(), "not found") {
			t.Fatalf("showInterfaces(reth0.5) err = %v, want not found", err)
		}
	})

	t.Run("ge_0_0_1_excludes_ge_0_0_10", func(t *testing.T) {
		out := captureStdout(t, func() {
			if err := c.showInterfaces([]string{"ge-0/0/1"}); err != nil {
				t.Fatalf("showInterfaces(ge-0/0/1): %v", err)
			}
		})
		if !strings.Contains(out, "Physical interface: ge-0/0/1") {
			t.Fatalf("output missing ge-0/0/1:\n%s", out)
		}
		if strings.Contains(out, "ge-0/0/10") {
			t.Fatalf("output overmatched ge-0/0/10 for filter ge-0/0/1:\n%s", out)
		}
	})

	t.Run("dash_kernel_spelling_matches_authored", func(t *testing.T) {
		for _, q := range []string{"ge-0-0-1", "ge-0-0-1.0"} {
			out := captureStdout(t, func() {
				if err := c.showInterfaces([]string{q}); err != nil {
					t.Fatalf("showInterfaces(%q): %v", q, err)
				}
			})
			if !strings.Contains(out, "Physical interface: ge-0/0/1") {
				t.Fatalf("showInterfaces(%q) missing ge-0/0/1:\n%s", q, out)
			}
			if strings.Contains(out, "ge-0/0/10") {
				t.Fatalf("showInterfaces(%q) overmatched ge-0/0/10:\n%s", q, out)
			}
		}
	})

	t.Run("physical_parent_reth0_and_exact_unit_reth0_50_succeed", func(t *testing.T) {
		for _, q := range []string{"reth0", "reth0.50"} {
			out := captureStdout(t, func() {
				if err := c.showInterfaces([]string{q}); err != nil {
					t.Fatalf("showInterfaces(%q): %v", q, err)
				}
			})
			if !strings.Contains(out, "Logical interface reth0.50") {
				t.Fatalf("showInterfaces(%q) missing reth0.50:\n%s", q, out)
			}
		}
	})
}
