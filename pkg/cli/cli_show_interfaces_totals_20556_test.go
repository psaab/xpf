package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestShowInterfacesLabelsCumulativeTotalsNotRates20556 verifies #20556:
// console `show interfaces` must label cumulative kernel packet/byte counts as
// totals (`Input total` / `Output total`), never as `Input rate` / `Output rate`,
// and must not emit fabricated zero statistics for an absent reth member.
func TestShowInterfacesLabelsCumulativeTotalsNotRates20556(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
interfaces {
    lo {
        unit 0 {
            family inet {
                address 127.0.0.1/8;
            }
        }
    }
    ge-0/0/99 {
        gigether-options {
            redundant-parent reth0;
        }
    }
    reth0 {
        unit 0 {
            family inet {
                address 10.99.0.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                lo.0;
                reth0.0;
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

	t.Run("present_device_labels_cumulative_totals", func(t *testing.T) {
		out := captureStdout(t, func() {
			if err := c.showInterfaces([]string{"lo"}); err != nil {
				t.Fatalf("showInterfaces(lo): %v", err)
			}
		})
		if strings.Contains(out, "Input rate") || strings.Contains(out, "Output rate") {
			t.Fatalf("showInterfaces(lo) mislabeled cumulative totals as rates:\n%s", out)
		}
		if !strings.Contains(out, "Input total    :") || !strings.Contains(out, "Output total   :") {
			t.Fatalf("showInterfaces(lo) missing Input total / Output total labels:\n%s", out)
		}
	})

	t.Run("absent_reth_member_prints_no_fabricated_zero_stats", func(t *testing.T) {
		out := captureStdout(t, func() {
			if err := c.showInterfaces([]string{"reth0"}); err != nil {
				t.Fatalf("showInterfaces(reth0): %v", err)
			}
		})
		if strings.Contains(out, "Input rate") || strings.Contains(out, "Output rate") ||
			strings.Contains(out, "Input total") || strings.Contains(out, "Output total") {
			t.Fatalf("absent reth member unexpectedly emitted kernel stats:\n%s", out)
		}
	})
}
