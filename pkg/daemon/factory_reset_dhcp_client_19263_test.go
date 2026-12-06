package daemon

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/fsatomic"
)

// TestFactoryResetFencesDHCPClientsBeforeWipe19263 pins #19263:
// Daemon.factoryReset must stop and fence d.dhcp clients and persistence BEFORE
// wipe() erases <config-root>/dhcp-lease-*, so active DHCPv4/DHCPv6 renewals
// or concurrent Renew RPCs racing zeroize cannot recreate lease files during
// or after the wipe.
func TestFactoryResetFencesDHCPClientsBeforeWipe19263(t *testing.T) {
	isolateFactoryResetOwnershipPaths(t)
	isolateFactoryResetIdentityPaths(t)
	isolateHandoffFlag(t)

	configDir := t.TempDir()
	var wroteLease atomic.Bool
	var mgr *dhcp.Manager
	mgr = dhcp.NewManagerForTesting(func(ctx context.Context, ifaceName string, af dhcp.AddressFamily) {
		lease := &dhcp.Lease{
			Interface: ifaceName,
			Family:    af,
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		if af == dhcp.AFInet {
			lease.Address = netip.MustParsePrefix("192.0.2.50/24")
			lease.Gateway = netip.MustParseAddr("192.0.2.1")
		}
		pds := []dhcp.DelegatedPrefix{{
			Interface:         ifaceName,
			Prefix:            netip.MustParsePrefix("2001:db8:4200::/56"),
			PreferredLifetime: time.Hour,
			ValidLifetime:     2 * time.Hour,
			Obtained:          time.Now(),
		}}
		for {
			select {
			case <-ctx.Done():
				return
			default:
				if af == dhcp.AFInet {
					if err := mgr.CommitLeaseForTesting(ifaceName, af, lease, nil); err == nil {
						wroteLease.Store(true)
					}
				} else {
					if err := mgr.CommitLeaseWithPDsForTesting(ifaceName, lease, nil, pds, nil); err == nil {
						wroteLease.Store(true)
					}
				}
				time.Sleep(time.Millisecond)
			}
		}
	})
	mgr.SetStateDirForTesting(configDir)
	mgr.Quiesce()
	t.Cleanup(func() { mgr.StopAll() })

	mgr.Reconcile([]dhcp.ClientSpec{
		{Iface: "wan0", Family: dhcp.AFInet},
		{Iface: "wan0", Family: dhcp.AFInet6, V6: &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}}},
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !wroteLease.Load() {
		time.Sleep(2 * time.Millisecond)
	}
	if !wroteLease.Load() {
		t.Fatal("precondition: active DHCP client never persisted initial lease")
	}

	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		dhcp:     mgr,
	}

	// Race concurrent Renew() calls against factoryReset.
	stopRenewRace := make(chan struct{})
	var raceWG sync.WaitGroup
	raceWG.Add(1)
	go func() {
		defer raceWG.Done()
		for {
			select {
			case <-stopRenewRace:
				return
			default:
				_ = mgr.Renew("wan0")
				time.Sleep(time.Millisecond)
			}
		}
	}()

	pending := fakePendingWipe(t)
	err := d.factoryReset(context.Background(), func() error {
		if handles := mgr.RunningClientHandlesForTesting(); len(handles) != 0 {
			t.Errorf("d.dhcp clients still running when wipe() began: %v", handles)
		}
		if err := configstore.FactoryResetConfigDirWithSync(configDir, "xpf.conf", fsatomic.SyncDir); err != nil {
			return err
		}
		return pending()
	})
	close(stopRenewRace)
	raceWG.Wait()

	if err != nil {
		t.Fatalf("factoryReset: %v", err)
	}

	// Post-wipe: no dhcp-lease-* files may exist, and further commits/starts
	// must stay fenced for the remainder of the daemon's lifetime.
	lateLease := &dhcp.Lease{
		Interface: "wan0",
		Family:    dhcp.AFInet,
		Address:   netip.MustParsePrefix("192.0.2.50/24"),
		LeaseTime: time.Hour,
		Obtained:  time.Now(),
	}
	_ = mgr.CommitLeaseForTesting("wan0", dhcp.AFInet, lateLease, nil)
	if err := mgr.Renew("wan0"); err == nil {
		t.Fatal("d.dhcp.Renew succeeded after completed factoryReset")
	}
	if mgr.Start(context.Background(), "wan0", dhcp.AFInet) {
		t.Fatal("d.dhcp.Start succeeded after completed factoryReset")
	}

	entries, err := os.ReadDir(configDir)
	if err != nil {
		t.Fatalf("readdir %s: %v", configDir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "dhcp-lease-") || strings.HasPrefix(e.Name(), ".dhcp-lease-") {
			t.Errorf("DHCP client lease artifact present in configDir after factoryReset: %s", e.Name())
		}
	}
}

// TestFactoryResetDHCPClientRecoveryAndTerminalFence19263 verifies that:
// (1) a failed factoryReset before any clean wipe unfences d.dhcp and restarts
// configured DHCP clients, and
// (2) once a factoryReset succeeds (resetWipeSucceeded), a subsequent failed
// invocation keeps d.dhcp permanently fenced (#12616 parity).
func TestFactoryResetDHCPClientRecoveryAndTerminalFence19263(t *testing.T) {
	isolateFactoryResetOwnershipPaths(t)
	isolateFactoryResetIdentityPaths(t)
	isolateHandoffFlag(t)

	configDir := t.TempDir()
	store, err := configstore.New(filepath.Join(configDir, "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"interfaces ge-0/0/0 unit 0 family inet dhcp",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	mgr := dhcp.NewManagerForTesting(func(ctx context.Context, _ string, _ dhcp.AddressFamily) {
		<-ctx.Done()
	})
	mgr.SetStateDirForTesting(configDir)
	mgr.Quiesce()
	t.Cleanup(func() { mgr.StopAll() })

	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    store,
		dhcp:     mgr,
	}
	d.reconcileDHCPClients(store.ActiveConfig())
	if handles := mgr.RunningClientHandlesForTesting(); len(handles) != 1 {
		t.Fatalf("precondition: want 1 running DHCP client, got %v", handles)
	}

	// (1) Failed wipe before any clean reset: d.dhcp must unfence and restart.
	wantErr := errors.New("simulated wipe failure")
	if err := d.factoryReset(context.Background(), func() error {
		if handles := mgr.RunningClientHandlesForTesting(); len(handles) != 0 {
			t.Errorf("clients must be stopped during wipe, got %v", handles)
		}
		return wantErr
	}); !errors.Is(err, wantErr) {
		t.Fatalf("failed factoryReset err = %v, want %v", err, wantErr)
	}
	if handles := mgr.RunningClientHandlesForTesting(); len(handles) != 1 {
		t.Fatalf("after failed reset want 1 restored DHCP client, got %v", handles)
	}

	// (2) Clean reset succeeds and keeps d.dhcp fenced.
	pending := fakePendingWipe(t)
	if err := d.factoryReset(context.Background(), pending); err != nil {
		t.Fatalf("clean factoryReset: %v", err)
	}
	if handles := mgr.RunningClientHandlesForTesting(); len(handles) != 0 {
		t.Fatalf("after clean reset want 0 running DHCP clients, got %v", handles)
	}

	// (3) Later failed retry after resetWipeSucceeded must NOT unfence d.dhcp.
	retryErr := errors.New("post-success retry failure")
	if err := d.factoryReset(context.Background(), func() error { return retryErr }); !errors.Is(err, retryErr) {
		t.Fatalf("retry factoryReset err = %v, want %v", err, retryErr)
	}
	if handles := mgr.RunningClientHandlesForTesting(); len(handles) != 0 {
		t.Fatalf("retry failure after clean reset must keep d.dhcp fenced, got %v", handles)
	}
	if mgr.Start(context.Background(), "ge-0-0-0", dhcp.AFInet) {
		t.Fatal("d.dhcp must remain fenced after post-success retry failure")
	}
}

// TestFactoryResetKeepsDHCPClientsFencedAfterPostWipeFailure19263 pins the R1
// finding on #19263: once wipe() returns nil (<config-root> is already erased),
// a subsequent post-wipe verification error OR FlipResetHandoffClean failure
// (which leaves d.resetWipeSucceeded false) must NEVER unfence or restart
// d.dhcp clients and recreate dhcp-lease-* / dhcpv6-duid-* inside the wiped
// config root — neither during resetFailed nor on a later failed retry.
func TestFactoryResetKeepsDHCPClientsFencedAfterPostWipeFailure19263(t *testing.T) {
	setup := func(t *testing.T) (*Daemon, *dhcp.Manager, string) {
		t.Helper()
		isolateFactoryResetOwnershipPaths(t)
		isolateFactoryResetIdentityPaths(t)
		isolateHandoffFlag(t)

		configDir := t.TempDir()
		store, err := configstore.New(filepath.Join(configDir, "xpf.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.SetFromInput("interfaces ge-0/0/0 unit 0 family inet dhcp"); err != nil {
			t.Fatalf("SetFromInput: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}

		var mgr *dhcp.Manager
		mgr = dhcp.NewManagerForTesting(func(ctx context.Context, ifaceName string, af dhcp.AddressFamily) {
			_ = mgr.CommitLeaseForTesting(ifaceName, af, &dhcp.Lease{
				Interface: ifaceName,
				Family:    af,
				Address:   netip.MustParsePrefix("192.0.2.50/24"),
				LeaseTime: time.Hour,
				Obtained:  time.Now(),
			}, nil)
			<-ctx.Done()
		})
		mgr.SetStateDirForTesting(configDir)
		mgr.Quiesce()
		t.Cleanup(func() { mgr.StopAll() })

		d := &Daemon{
			applySem: semaphore.NewWeighted(1),
			store:    store,
			dhcp:     mgr,
		}
		d.reconcileDHCPClients(store.ActiveConfig())
		if handles := mgr.RunningClientHandlesForTesting(); len(handles) != 1 {
			t.Fatalf("precondition: want 1 running DHCP client, got %v", handles)
		}
		return d, mgr, configDir
	}

	assertStaysFenced := func(t *testing.T, d *Daemon, mgr *dhcp.Manager, configDir string) {
		t.Helper()
		if handles := mgr.RunningClientHandlesForTesting(); len(handles) != 0 {
			t.Fatalf("d.dhcp restarted clients after completed wipe: %v", handles)
		}
		if mgr.Start(context.Background(), "ge-0-0-0", dhcp.AFInet) {
			t.Fatal("d.dhcp.Start succeeded after completed wipe")
		}
		if err := mgr.Renew("ge-0-0-0"); err == nil {
			t.Fatal("d.dhcp.Renew succeeded after completed wipe")
		}
		entries, err := os.ReadDir(configDir)
		if err != nil {
			t.Fatalf("readdir %s: %v", configDir, err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), "dhcp-lease-") || strings.HasPrefix(e.Name(), "dhcpv6-duid-") {
				t.Errorf("DHCP client artifact recreated in wiped configDir: %s", e.Name())
			}
		}
		// A later failed retry before/during wipe must ALSO keep d.dhcp fenced.
		retryErr := errors.New("later failed retry")
		if err := d.factoryReset(context.Background(), func() error { return retryErr }); !errors.Is(err, retryErr) {
			t.Fatalf("later retry err = %v, want %v", err, retryErr)
		}
		if handles := mgr.RunningClientHandlesForTesting(); len(handles) != 0 {
			t.Fatalf("later failed retry unfenced d.dhcp after prior wipe succeeded: %v", handles)
		}
	}

	t.Run("post_wipe_verify_failure", func(t *testing.T) {
		d, mgr, configDir := setup(t)
		pending := fakePendingWipe(t)
		err := d.factoryReset(context.Background(), func() error {
			if err := configstore.FactoryResetConfigDirWithSync(configDir, "xpf.conf", fsatomic.SyncDir); err != nil {
				return err
			}
			if err := pending(); err != nil {
				return err
			}
			// Simulate a reappeared Kea lease file so verifyKeaLeasesErasedForReset fails.
			if err := os.MkdirAll(filepath.Dir(resetKeaLeaseCurrents[0]), 0o700); err != nil {
				return err
			}
			return os.WriteFile(resetKeaLeaseCurrents[0], []byte("stale-kea-lease"), 0o600)
		})
		if err == nil {
			t.Fatal("expected post-wipe verify error, got nil")
		}
		if d.resetWipeSucceeded.Load() {
			t.Fatal("precondition: resetWipeSucceeded must still be false after verify failure")
		}
		assertStaysFenced(t, d, mgr, configDir)
	})

	t.Run("flip_handoff_clean_failure", func(t *testing.T) {
		d, mgr, configDir := setup(t)
		// Wipe succeeds without writing a pending handoff flag, so
		// FlipResetHandoffClean() fails after wipeErr == nil.
		err := d.factoryReset(context.Background(), func() error {
			return configstore.FactoryResetConfigDirWithSync(configDir, "xpf.conf", fsatomic.SyncDir)
		})
		if err == nil {
			t.Fatal("expected FlipResetHandoffClean error, got nil")
		}
		if d.resetWipeSucceeded.Load() {
			t.Fatal("precondition: resetWipeSucceeded must still be false after handoff flip failure")
		}
		assertStaysFenced(t, d, mgr, configDir)
	})
}
