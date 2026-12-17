package cli

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type turnoverEffectiveFilterDP20735 struct {
	*dataplane.Manager
	onStatus func(call int) (dpuserspace.ProcessStatus, *dataplane.ApplyResult)
	calls    int
	apply    *dataplane.ApplyResult
}

func (d *turnoverEffectiveFilterDP20735) IsLoaded() bool { return true }

func (d *turnoverEffectiveFilterDP20735) LastApplyResult() *dataplane.ApplyResult {
	return d.apply.Clone()
}

func (d *turnoverEffectiveFilterDP20735) Status() (dpuserspace.ProcessStatus, error) {
	d.calls++
	st, apply := d.onStatus(d.calls)
	d.apply = apply
	return st, nil
}

// TestShowEffectiveFirewallFiltersRejectsStaleGenerationOnConcurrentCommit20735
// verifies #20735: if a concurrent commit promotes and acknowledges config B
// between snapshot construction for config A and liveness acquisition, the
// effective view must NEVER print A's terms under B's dataplane-acknowledged
// generation banner — it retries to a coherent B view or marks output
// unverified under continuous churn.
func TestShowEffectiveFirewallFiltersRejectsStaleGenerationOnConcurrentCommit20735(t *testing.T) {
	t.Run("single_turnover_retries_to_coherent_B_view", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		applyFilter := func(name string) {
			if err := store.EnterConfigure(); err != nil {
				t.Fatalf("EnterConfigure: %v", err)
			}
			if err := store.LoadOverride(fmt.Sprintf(`
firewall {
    family inet {
        filter %s {
            term t1 { then accept; }
        }
    }
}
`, name)); err != nil {
				t.Fatalf("LoadOverride(%s): %v", name, err)
			}
			if _, err := store.Commit(); err != nil {
				t.Fatalf("Commit(%s): %v", name, err)
			}
			store.ExitConfigure()
			store.MarkActiveApplied()
		}

		applyFilter("filter-A")

		dp := &turnoverEffectiveFilterDP20735{
			Manager: dataplane.New(),
			onStatus: func(call int) (dpuserspace.ProcessStatus, *dataplane.ApplyResult) {
				if call == 1 {
					// Simulate concurrent commit B promoted + applied between
					// snapshot build for A and liveness check.
					applyFilter("filter-B")
				}
				st := dpuserspace.ProcessStatus{
					Enabled:                true,
					ForwardingArmed:        true,
					Capabilities:           dpuserspace.UserspaceCapabilities{ForwardingSupported: true},
					LastSnapshotGeneration: 2,
				}
				res := &dataplane.ApplyResult{
					Generation:   2,
					Capabilities: dataplane.Capabilities{ForwardingSupported: true},
				}
				return st, res
			},
		}
		c := &CLI{store: store, dp: dp}

		out := captureStdout(t, func() {
			if err := c.showEffectiveFirewallFilters(""); err != nil {
				t.Fatalf("showEffectiveFirewallFilters: %v", err)
			}
		})
		if dp.calls != 2 {
			t.Fatalf("expected 2 liveness checks (retry after turnover), got %d", dp.calls)
		}
		if strings.Contains(out, "Filter: filter-A") {
			t.Fatalf("stale filter-A rendered under generation 2 banner (#20735):\n%s", out)
		}
		if !strings.Contains(out, "Effective firewall filters — dataplane-acknowledged (generation 2).") {
			t.Fatalf("missing coherent generation 2 banner:\n%s", out)
		}
		if !strings.Contains(out, "Filter: filter-B (family inet) [effective]") {
			t.Fatalf("missing coherent filter-B body:\n%s", out)
		}
	})

	t.Run("continuous_churn_declines_certification", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		commitN := func(n int) {
			if err := store.EnterConfigure(); err != nil {
				t.Fatalf("EnterConfigure: %v", err)
			}
			if err := store.LoadOverride(fmt.Sprintf(`
firewall {
    family inet {
        filter filter-%d {
            term t1 { then accept; }
        }
    }
}
`, n)); err != nil {
				t.Fatalf("LoadOverride: %v", err)
			}
			if _, err := store.Commit(); err != nil {
				t.Fatalf("Commit: %v", err)
			}
			store.ExitConfigure()
			store.MarkActiveApplied()
		}
		commitN(1)

		dp := &turnoverEffectiveFilterDP20735{
			Manager: dataplane.New(),
			onStatus: func(call int) (dpuserspace.ProcessStatus, *dataplane.ApplyResult) {
				commitN(call + 1)
				gen := uint64(call + 1)
				st := dpuserspace.ProcessStatus{
					Enabled:                true,
					ForwardingArmed:        true,
					Capabilities:           dpuserspace.UserspaceCapabilities{ForwardingSupported: true},
					LastSnapshotGeneration: gen,
				}
				res := &dataplane.ApplyResult{
					Generation:   gen,
					Capabilities: dataplane.Capabilities{ForwardingSupported: true},
				}
				return st, res
			},
		}
		c := &CLI{store: store, dp: dp}

		out := captureStdout(t, func() {
			if err := c.showEffectiveFirewallFilters(""); err != nil {
				t.Fatalf("showEffectiveFirewallFilters: %v", err)
			}
		})
		if strings.Contains(out, "dataplane-acknowledged (generation") {
			t.Fatalf("continuous churn must never certify stale snapshots as dataplane-acknowledged (#20735):\n%s", out)
		}
		if !strings.Contains(out, "unverified") {
			t.Fatalf("continuous churn must mark output unverified:\n%s", out)
		}
	})
}
