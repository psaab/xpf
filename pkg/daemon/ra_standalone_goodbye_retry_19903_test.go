package daemon

import (
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ra"
)

func commitStandaloneConfig19903(t *testing.T, store *configstore.Store, text string) {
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

// TestStandaloneRARemovalFailedGoodbyeRetriedWithoutEvents_19903 reproduces
// #19903 end-to-end on a standalone daemon with a real ra.Manager:
//  1. Commit a static standalone RA on "lo" and apply via applyServicesReconcile.
//  2. Inject transient goodbye write failure and remove the last RA via commit +
//     applyServicesReconcile. Both owner and standalone fallback goodbyes fail,
//     retaining goodbyeOwed.
//  3. Restore goodbye writes with NO further config commits and NO DHCP events.
//  4. Assert standaloneRARenewLoop retries the owed goodbye automatically via
//     the debt-aware Apply(nil) path and clears the debt.
//  5. Also verify re-adding RA before retry cancels the withdrawal debt.
func TestStandaloneRARemovalFailedGoodbyeRetriedWithoutEvents_19903(t *testing.T) {
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skip("lo interface unavailable")
	}

	const withRA = `
interfaces {
    lo {
        unit 0 {
            family inet6 {
                address 2001:db8:9903::1/64;
            }
        }
    }
}
protocols {
    router-advertisement {
        interface lo {
            prefix 2001:db8:9903::/64;
        }
    }
}
`
	const withoutRA = `
interfaces {
    lo {
        unit 0 {
            family inet6 {
                address 2001:db8:9903::1/64;
            }
        }
    }
}
`

	t.Run("retry-succeeds-without-further-events", func(t *testing.T) {
		rec, restore := ra.InstallFakeListenForTesting()
		mgr := ra.New()
		t.Cleanup(func() {
			_ = mgr.Clear()
			restore()
		})

		store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		commitStandaloneConfig19903(t, store, withRA)

		d := &Daemon{
			store:         store,
			applySem:      semaphore.NewWeighted(1),
			ra:            mgr,
			raRenewWakeCh: make(chan struct{}, 1),
		}

		// Start the standalone static RA sender.
		_, _ = d.applyServicesReconcile(store.ActiveConfig())
		if got := rec.WaitWrites("lo", 1, 2*time.Second); len(got) == 0 {
			t.Fatal("initial standalone RA sender never emitted an advertisement")
		}

		// Start the real standalone retry owner loop with a short retry cadence.
		ctx, cancel := context.WithCancel(context.Background())
		retryArmed := make(chan struct{}, 4)
		done := make(chan struct{})
		go func() {
			defer close(done)
			d.standaloneRARenewLoopWithRetryInterval(ctx, 20*time.Millisecond, retryArmed)
		}()
		t.Cleanup(func() {
			cancel()
			<-done
		})

		// Fail all lifetime-0 goodbye writes and remove the last static RA.
		rec.SetFailGoodbyes(true)
		commitStandaloneConfig19903(t, store, withoutRA)
		_, _ = d.applyServicesReconcile(store.ActiveConfig())

		if !mgr.HasOwedGoodbyes() {
			t.Fatal("expected retained goodbye debt after failed standalone RA removal")
		}
		if rec.GoodbyesSent("lo") != 0 {
			t.Fatalf("expected 0 goodbyes sent while writes fail, got %d", rec.GoodbyesSent("lo"))
		}

		// Wait until the retry loop has armed its periodic retry ticker.
		select {
		case <-retryArmed:
		case <-time.After(2 * time.Second):
			t.Fatal("standaloneRARenewLoop did not wake and arm retry after failed standalone RA removal (#19903)")
		}

		// Restore transport without any further config commit or DHCP event.
		rec.SetFailGoodbyes(false)

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if rec.GoodbyesSent("lo") > 0 && !mgr.HasOwedGoodbyes() {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if rec.GoodbyesSent("lo") == 0 {
			t.Fatal("owed goodbye was never retried after transport recovery (#19903)")
		}
		if mgr.HasOwedGoodbyes() {
			t.Fatal("goodbye debt remained after successful retry")
		}
	})

	t.Run("readdition-cancels-withdrawal-debt", func(t *testing.T) {
		rec, restore := ra.InstallFakeListenForTesting()
		mgr := ra.New()
		t.Cleanup(func() {
			_ = mgr.Clear()
			restore()
		})

		store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		commitStandaloneConfig19903(t, store, withRA)

		d := &Daemon{
			store:         store,
			applySem:      semaphore.NewWeighted(1),
			ra:            mgr,
			raRenewWakeCh: make(chan struct{}, 1),
		}

		_, _ = d.applyServicesReconcile(store.ActiveConfig())
		if got := rec.WaitWrites("lo", 1, 2*time.Second); len(got) == 0 {
			t.Fatal("initial standalone RA sender never emitted an advertisement")
		}

		rec.SetFailGoodbyes(true)
		commitStandaloneConfig19903(t, store, withoutRA)
		_, _ = d.applyServicesReconcile(store.ActiveConfig())
		if !mgr.HasOwedGoodbyes() {
			t.Fatal("expected retained goodbye debt after failed removal")
		}

		// Re-add RA before transport recovers: debt must be dropped immediately.
		rec.SetFailGoodbyes(false)
		commitStandaloneConfig19903(t, store, withRA)
		_, _ = d.applyServicesReconcile(store.ActiveConfig())
		if mgr.HasOwedGoodbyes() {
			t.Fatal("RA re-addition must cancel pending withdrawal debt (#19903)")
		}
		if rec.GoodbyesSent("lo") != 0 {
			t.Fatalf("re-added interface must not emit a stray goodbye, got %d", rec.GoodbyesSent("lo"))
		}
	})
}
