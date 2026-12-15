package daemon

import (
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ra"
)

func commitClusterConfig19904(t *testing.T, store *configstore.Store, text string) {
	t.Helper()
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
}

// TestClusterUnchangedTickRetriesLateGoodbyeDebt_19904 reproduces #19904:
//  1. A cluster node advertises RA on a nonshared (node-local) interface "lo".
//  2. The interface is removed while its sender's Close() is wedged past
//     claimWaitTimeout. Apply returns nil (deferring to the detached reclaimer),
//     and reconcileClusterRAServices latches lastRAReconcileHash.
//  3. The wedged owner exits without a goodbye; the reclaimer's standalone
//     fallback fails and records goodbyeOwed asynchronously.
//  4. Transport recovers. An UNCHANGED periodic reconcileClusterRAServices tick
//     must bypass the digest gate via HasOwedGoodbyes(), retry the goodbye,
//     clear the debt, and then remain idle on subsequent unchanged ticks.
//  5. Control: when the late reclaimer goodbye succeeds on its first attempt,
//     subsequent unchanged ticks remain completely idle.
func TestClusterUnchangedTickRetriesLateGoodbyeDebt_19904(t *testing.T) {
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skip("lo interface unavailable")
	}

	const clusterWithRA = `
chassis {
    cluster {
        cluster-id 1;
        node 0;
        authentication-key "cyaLE6jUXcHqZBB6xSJP7CVc5S9dHRBAtF5vTBqFEss=";
    }
}
interfaces {
    lo {
        unit 0 {
            family inet6 {
                address 2001:db8:9904::1/64;
            }
        }
    }
}
protocols {
    router-advertisement {
        interface lo {
            prefix 2001:db8:9904::/64;
        }
    }
}
`
	const clusterWithoutRA = `
chassis {
    cluster {
        cluster-id 1;
        node 0;
        authentication-key "cyaLE6jUXcHqZBB6xSJP7CVc5S9dHRBAtF5vTBqFEss=";
    }
}
interfaces {
    lo {
        unit 0 {
            family inet6 {
                address 2001:db8:9904::1/64;
            }
        }
    }
}
`

	t.Run("late-failure-retried-on-unchanged-tick", func(t *testing.T) {
		rec, restoreListen := ra.InstallFakeListenForTesting()
		restoreTimeout := ra.SetClaimWaitTimeoutForTesting(80 * time.Millisecond)
		mgr := ra.New()
		t.Cleanup(func() {
			_ = mgr.Clear()
			restoreTimeout()
			restoreListen()
		})

		store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		commitClusterConfig19904(t, store, clusterWithRA)

		var applyCalls atomic.Int32
		d := &Daemon{
			store: store,
			ra:    mgr,
			raApplyFn: func(cfgs []*config.RAInterfaceConfig) error {
				applyCalls.Add(1)
				return mgr.Apply(cfgs)
			},
		}

		// Initial reconcile starts the sender on "lo".
		d.reconcileClusterRAServices("initial")
		if got := rec.WaitWrites("lo", 1, 2*time.Second); len(got) == 0 {
			t.Fatal("initial cluster RA sender never emitted an advertisement")
		}

		// Wedge Close() and fail lifetime-0 writes so the withdrawal times out
		// synchronously (returning nil and latching lastRAReconcileHash), then
		// the reclaimer fails the late standalone fallback asynchronously.
		wedge := make(chan struct{})
		reached := make(chan struct{}, 1)
		rec.SetCloseGate(wedge, reached)
		rec.SetFailGoodbyes(true)

		commitClusterConfig19904(t, store, clusterWithoutRA)
		d.reconcileClusterRAServices("remove")

		// Verify the digest latched the empty desired set after timeout.
		if d.lastRAReconcileHash != raDesiredHash(nil) {
			t.Fatalf("expected cluster digest to latch empty hash after join timeout, got %q", d.lastRAReconcileHash)
		}

		// Wait for the wedged owner to park in Close(), then release it so the
		// detached reclaimer runs and records late goodbye debt.
		select {
		case <-reached:
		case <-time.After(2 * time.Second):
			t.Fatal("draining sender never entered Close()")
		}
		close(wedge)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if mgr.HasOwedGoodbyes() && len(mgr.Status()) == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !mgr.HasOwedGoodbyes() || len(mgr.Status()) != 0 {
			t.Fatalf("expected reclaimer late goodbye debt with cleared tombstone, owed=%v status=%+v",
				mgr.HasOwedGoodbyes(), mgr.Status())
		}

		// Transport recovers. An UNCHANGED periodic tick must bypass the digest
		// gate, invoke Apply, send the goodbye, and clear the debt.
		rec.SetFailGoodbyes(false)
		beforeTick := applyCalls.Load()
		d.reconcileClusterRAServices("periodic-unchanged")
		if applyCalls.Load() <= beforeTick {
			t.Fatal("unchanged cluster tick skipped Apply despite outstanding late goodbye debt (#19904)")
		}
		if rec.GoodbyesSent("lo") == 0 {
			t.Fatal("unchanged cluster tick did not emit the owed goodbye")
		}
		if mgr.HasOwedGoodbyes() {
			t.Fatal("goodbye debt persisted after successful unchanged-tick retry")
		}

		// Next unchanged tick must be completely idle.
		settled := applyCalls.Load()
		d.reconcileClusterRAServices("periodic-idle")
		if applyCalls.Load() != settled {
			t.Fatalf("unchanged tick after debt cleared re-ran Apply (%d -> %d)", settled, applyCalls.Load())
		}
	})

	t.Run("late-success-remains-idle", func(t *testing.T) {
		rec, restoreListen := ra.InstallFakeListenForTesting()
		restoreTimeout := ra.SetClaimWaitTimeoutForTesting(80 * time.Millisecond)
		mgr := ra.New()
		t.Cleanup(func() {
			_ = mgr.Clear()
			restoreTimeout()
			restoreListen()
		})

		store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		commitClusterConfig19904(t, store, clusterWithRA)

		var applyCalls atomic.Int32
		d := &Daemon{
			store: store,
			ra:    mgr,
			raApplyFn: func(cfgs []*config.RAInterfaceConfig) error {
				applyCalls.Add(1)
				return mgr.Apply(cfgs)
			},
		}

		d.reconcileClusterRAServices("initial")
		if got := rec.WaitWrites("lo", 1, 2*time.Second); len(got) == 0 {
			t.Fatal("initial cluster RA sender never emitted an advertisement")
		}

		wedge := make(chan struct{})
		reached := make(chan struct{}, 1)
		rec.SetCloseGate(wedge, reached)
		// Do NOT fail goodbyes: owner/reclaimer completes cleanly.
		commitClusterConfig19904(t, store, clusterWithoutRA)
		d.reconcileClusterRAServices("remove")
		select {
		case <-reached:
		case <-time.After(2 * time.Second):
			t.Fatal("draining sender never entered Close()")
		}
		close(wedge)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if rec.GoodbyesSent("lo") > 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if rec.GoodbyesSent("lo") == 0 {
			t.Fatal("expected late goodbye to succeed")
		}
		if mgr.HasOwedGoodbyes() {
			t.Fatal("successful late goodbye must not leave goodbye debt")
		}

		settled := applyCalls.Load()
		d.reconcileClusterRAServices("periodic-idle")
		if applyCalls.Load() != settled {
			t.Fatalf("unchanged tick after clean late goodbye re-ran Apply (%d -> %d)", settled, applyCalls.Load())
		}
	})
}
