package ddns

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func TestDesiredLeasePairingIsLinearAndPreservesSameDevicePairing19913(t *testing.T) {
	orig := sameDeviceClientCheck
	t.Cleanup(func() { sameDeviceClientCheck = orig })

	var checks atomic.Int64
	sameDeviceClientCheck = func(a, b string) bool {
		checks.Add(1)
		return orig(a, b)
	}

	t.Run("SingleFamilyAndMixedUniqueNamesDoZeroCrossChecks", func(t *testing.T) {
		upd := newFakeUpdater()
		m := testDDNS(t, upd)
		pol := enabledPolicy()

		// 100 IPv4 leases with unique hostnames (no IPv6 siblings).
		leases := make([]Lease, 0, 100)
		for i := 0; i < 100; i++ {
			leases = append(leases, Lease{
				Family:   4,
				Address:  fmt.Sprintf("10.1.%d.%d", i/250, (i%250)+1),
				Identity: fmt.Sprintf("mac:aa:bb:cc:00:%02x:%02x", i/256, i%256),
				SubnetID: "1",
				HostName: fmt.Sprintf("host-%03d", i),
			})
		}
		checks.Store(0)
		driveReconcile(t, m, &reconcileEnv{
			pol:       [2]ddnsPolicy{pol, pol},
			updater:   [2]DNSUpdater{upd, upd},
			backendFP: [2]string{"fp1", "fp1"},
		}, leases)
		if got := checks.Load(); got != 0 {
			t.Fatalf("#19913: single-family sweep ran %d sameDeviceClient checks, want 0", got)
		}

		// Mixed unique names (100 v4 + 100 v6 with distinct hostnames).
		mixed := append([]Lease(nil), leases...)
		for i := 0; i < 100; i++ {
			mixed = append(mixed, Lease{
				Family:   6,
				Address:  fmt.Sprintf("2001:db8::%x", i+1),
				Identity: fmt.Sprintf("duid:00:03:00:01:aa:bb:cc:11:%02x:%02x", i/256, i%256),
				SubnetID: "1",
				HostName: fmt.Sprintf("v6-only-%03d", i),
			})
		}
		checks.Store(0)
		driveReconcile(t, m, &reconcileEnv{
			pol:       [2]ddnsPolicy{pol, pol},
			updater:   [2]DNSUpdater{upd, upd},
			backendFP: [2]string{"fp1", "fp1"},
		}, mixed)
		if got := checks.Load(); got != 0 {
			t.Fatalf("#19913: mixed-unique-name sweep ran %d sameDeviceClient checks, want 0", got)
		}
	})

	t.Run("SameDeviceDualStackPairsAndForeignClientDoesNot", func(t *testing.T) {
		upd := newFakeUpdater()
		m := testDDNS(t, upd)
		pol := enabledPolicy()

		leases := []Lease{
			// Same device (MAC aa:bb:cc:dd:ee:01 matches DUID-LL tail) -> MUST pair.
			{Family: 4, Address: "10.0.1.10", Identity: "mac:aa:bb:cc:dd:ee:01", SubnetID: "1", HostName: "dual"},
			{Family: 6, Address: "2001:db8::10", Identity: "duid:00:03:00:01:aa:bb:cc:dd:ee:01", SubnetID: "1", HostName: "dual"},
			// Foreign device at same hostname -> MUST NOT pair.
			{Family: 4, Address: "10.0.1.20", Identity: "mac:11:22:33:44:55:66", SubnetID: "1", HostName: "foreign"},
			{Family: 6, Address: "2001:db8::20", Identity: "duid:00:03:00:01:99:88:77:66:55:44", SubnetID: "1", HostName: "foreign"},
		}
		checks.Store(0)
		driveReconcile(t, m, &reconcileEnv{
			pol:       [2]ddnsPolicy{pol, pol},
			updater:   [2]DNSUpdater{upd, upd},
			backendFP: [2]string{"fp1", "fp1"},
		}, leases)
		if got := checks.Load(); got != 2 {
			t.Fatalf("#19913: expected exactly 2 candidate checks (1 per shared FQDN bucket), got %d", got)
		}

		upd.mu.Lock()
		upserts := append([]LeaseDNSRecord(nil), upd.upserts...)
		upd.mu.Unlock()
		pairedDual := 0
		for _, r := range upserts {
			switch r.FQDN {
			case "dual.example.com":
				if r.PairedClientID != "" {
					pairedDual++
				}
			case "foreign.example.com":
				if r.PairedClientID != "" {
					t.Fatalf("foreign device must not receive PairedClientID: %+v", r)
				}
			}
		}
		if pairedDual != 2 {
			t.Fatalf("expected both dual-stack same-device records paired, got %d", pairedDual)
		}
	})
}

func TestSurfaceAMassWithdrawalBoundsStoreSortsAndPreservesSiblingOrder19914(t *testing.T) {
	fu := newFakeUpdater()
	now := time.Unix(1_700_000_000, 0)
	m := newSurfaceATestManager(t, fu, func() time.Time { return now })

	const hostCount = 20
	scopes := make([]SurfaceAScope, 0, hostCount*2)
	for i := 0; i < hostCount; i++ {
		fqdn := fmt.Sprintf("host-%02d.example.net", i)
		scopes = append(scopes,
			SurfaceAScope{
				Key:  ScopeKey{Family: FamilyV4, Interface: fmt.Sprintf("wan%d", i), PolicyID: "corp-2136"},
				FQDN: fqdn, TTL: 300,
			},
			SurfaceAScope{
				Key:  ScopeKey{Family: FamilyV6, Interface: fmt.Sprintf("wan%d", i), PolicyID: "corp-2136"},
				FQDN: fqdn, TTL: 300,
			},
		)
	}
	obs := dualStackObserver("203.0.113.5", "2001:db8::5", 0)
	cat := map[string]*config.DDNSProvider{"corp-2136": {Name: "corp-2136"}}

	if err := m.Reconcile(context.Background(), scopes, obs, nil, cat); err != nil {
		t.Fatalf("initial publish of %d dual-stack hosts: %v", hostCount, err)
	}

	// Reset sort counter and withdraw ALL 40 records in a single Pass-2 sweep.
	m.mu.Lock()
	m.state.allSortCalls = 0
	m.mu.Unlock()
	now = now.Add(time.Minute)
	if err := m.Reconcile(context.Background(), nil, obs, nil, cat); err != nil {
		t.Fatalf("mass withdrawal: %v", err)
	}

	m.mu.Lock()
	sorts := m.state.allSortCalls
	remaining := len(m.state.records)
	m.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 remaining records after mass withdrawal, got %d", remaining)
	}
	// Exactly 1 sort for deterministic Pass-2 cursor ordering; NOT O(N) sorts from
	// sibling checks or end-of-pass aggregates.
	if sorts > 1 {
		t.Fatalf("#19914: mass withdrawal of %d records performed %d full-store sorts, want <= 1", hostCount*2, sorts)
	}

	// Verify live mutation-aware sibling flags: for every host, the FIRST
	// withdrawn family saw SiblingFamilyOwned=true and the LAST family saw false.
	fu.mu.Lock()
	deletes := append([]LeaseDNSRecord(nil), fu.deletes...)
	fu.mu.Unlock()
	if len(deletes) != hostCount*2 {
		t.Fatalf("expected %d deletes, got %d", hostCount*2, len(deletes))
	}
	seenFirst := make(map[string]bool, hostCount)
	seenLast := make(map[string]bool, hostCount)
	for _, d := range deletes {
		if !seenFirst[d.FQDN] {
			if !d.SiblingFamilyOwned {
				t.Fatalf("#19914: first withdrawn family for %s had SiblingFamilyOwned=false", d.FQDN)
			}
			seenFirst[d.FQDN] = true
		} else {
			if d.SiblingFamilyOwned {
				t.Fatalf("#19914: last withdrawn family for %s had stale SiblingFamilyOwned=true", d.FQDN)
			}
			seenLast[d.FQDN] = true
		}
	}
	if len(seenLast) != hostCount {
		t.Fatalf("expected %d hosts to complete final-family withdraw, got %d", hostCount, len(seenLast))
	}
}

func TestBothReconcilersSkipCleanSavesAndRetryFailedSaves19915(t *testing.T) {
	t.Run("SurfaceBLeaseManagerSkipsIdleWritesPersistsDeletesAndRetriesFailedConfirm", func(t *testing.T) {
		upd := newFakeUpdater()
		m := testDDNS(t, upd)
		pol := enabledPolicy()
		lease := leaseV4("10.0.1.5", "cid:aa", "laptop")

		var writes int
		var failWrites bool
		m.state.writeFile = func(path string, data []byte, perm os.FileMode) error {
			writes++
			if failWrites {
				return errors.New("injected disk full")
			}
			return os.WriteFile(path, data, perm)
		}

		// Pass 1: initial publish (write-ahead + confirm save, NO redundant third backstop write).
		driveReconcile(t, m, &reconcileEnv{
			pol:     [2]ddnsPolicy{pol, pol},
			updater: [2]DNSUpdater{upd, upd},
		}, []Lease{lease})
		if writes == 0 {
			t.Fatal("expected initial publish to write ownership state")
		}

		// Passes 2-4: fully converged unchanged passes -> ZERO durable writes!
		writes = 0
		for i := 0; i < 3; i++ {
			driveReconcile(t, m, &reconcileEnv{
				pol:     [2]ddnsPolicy{pol, pol},
				updater: [2]DNSUpdater{upd, upd},
			}, []Lease{lease})
		}
		if writes != 0 {
			t.Fatalf("#19915: Surface B wrote unchanged state %d times across 3 converged passes, want 0", writes)
		}

		// Pass 5: lease expires (removal in Pass 1) -> MUST durably persist removal!
		driveReconcile(t, m, &reconcileEnv{
			pol:     [2]ddnsPolicy{pol, pol},
			updater: [2]DNSUpdater{upd, upd},
		}, nil)
		if writes != 1 {
			t.Fatalf("#19915: removal pass write count = %d, want 1", writes)
		}

		// Failed save debt must remain dirty and retry on the next pass until write succeeds.
		m.state.put(ownedRecord{Family: 4, Identity: "cid:bb", Address: "10.0.1.6", FQDN: "retry.lan.example.net", ForwardType: "A"})
		failWrites = true
		writes = 0
		if err := m.state.saveIfDirty(); err == nil {
			t.Fatal("expected injected save error")
		}
		if writes != 1 {
			t.Fatalf("expected 1 failed write attempt, got %d", writes)
		}
		failWrites = false
		if err := m.state.saveIfDirty(); err != nil {
			t.Fatalf("retry saveIfDirty after prior failure: %v", err)
		}
		if writes != 2 {
			t.Fatalf("#19915: failed save debt was not retried (writes=%d, want 2)", writes)
		}
		// Now clean -> subsequent saveIfDirty is a no-op.
		if err := m.state.saveIfDirty(); err != nil {
			t.Fatalf("clean saveIfDirty: %v", err)
		}
		if writes != 2 {
			t.Fatalf("expected 0 extra writes after clean save, got %d", writes-2)
		}
	})

	t.Run("SurfaceAManagerSkipsIdleWritesPersistsDeletesAndRetriesFailedConfirm", func(t *testing.T) {
		fu := newFakeUpdater()
		now := time.Unix(1_700_000_000, 0)
		m := newSurfaceATestManager(t, fu, func() time.Time { return now })

		var writes int
		var failConfirm bool
		m.state.writeFile = func(path string, data []byte, perm os.FileMode) error {
			writes++
			if failConfirm && writes >= 2 {
				return errors.New("injected confirm save failure")
			}
			return os.WriteFile(path, data, perm)
		}

		sc := surfaceAScope("wan.example.net", FamilyV4, 0)
		obs := fixedObserver("203.0.113.5")
		cat := map[string]*config.DDNSProvider{"corp-2136": {Name: "corp-2136"}}

		// Pass 1 with injected failure on the confirm save (write #2 fails, end-of-pass backstop write #3 fails too).
		failConfirm = true
		err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, obs, nil, cat)
		if err == nil {
			t.Fatal("expected error when confirm + backstop save fail")
		}
		if writes < 2 {
			t.Fatalf("expected write-ahead + failed confirm attempts, got %d writes", writes)
		}

		// Pass 2: disk recovers -> dirty debt from failed confirm save MUST be retried and cleared!
		failConfirm = false
		writes = 0
		now = now.Add(time.Minute)
		if err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, obs, nil, cat); err != nil {
			t.Fatalf("recovery reconcile: %v", err)
		}
		if writes != 1 {
			t.Fatalf("#19915: expected 1 durable write to flush failed confirm debt, got %d", writes)
		}

		// Passes 3-5: fully converged unchanged passes -> ZERO durable writes!
		writes = 0
		for i := 0; i < 3; i++ {
			now = now.Add(time.Minute)
			if err := m.Reconcile(context.Background(), []SurfaceAScope{sc}, obs, nil, cat); err != nil {
				t.Fatalf("converged pass %d: %v", i, err)
			}
		}
		if writes != 0 {
			t.Fatalf("#19915: Surface A wrote unchanged state %d times across 3 converged passes, want 0", writes)
		}

		// Pass 6: removal -> MUST durably persist deletion!
		now = now.Add(time.Minute)
		if err := m.Reconcile(context.Background(), nil, obs, nil, cat); err != nil {
			t.Fatalf("removal pass: %v", err)
		}
		if writes != 1 {
			t.Fatalf("#19915: Surface A removal pass write count = %d, want 1", writes)
		}
		_ = filepath.Clean(m.state.path)
	})

	t.Run("AbandonForResetClearsDirtyDebtAndActiveSiblingIndexes", func(t *testing.T) {
		var leaseWrites int
		mgr := testDDNS(t, newFakeUpdater())
		mgr.state.writeFile = func(path string, data []byte, perm os.FileMode) error {
			leaseWrites++
			return os.WriteFile(path, data, perm)
		}
		mgr.state.put(ownedRecord{
			Family: 4, Identity: "cid:ab", Address: "10.0.1.9",
			FQDN: "abandoned.example.com", ForwardType: "A",
		})
		if mgr.state.mutationGen == mgr.state.persistedGen {
			t.Fatal("expected dirty lease state before AbandonForReset")
		}
		if got := mgr.AbandonForReset(); len(got) != 1 {
			t.Fatalf("Manager.AbandonForReset returned %d records, want 1", len(got))
		}
		if err := mgr.state.saveIfDirty(); err != nil {
			t.Fatalf("lease saveIfDirty after AbandonForReset: %v", err)
		}
		if leaseWrites != 0 {
			t.Fatalf("#19915: Manager.AbandonForReset left dirty debt (%d writes on saveIfDirty)", leaseWrites)
		}

		var surfWrites int
		now := time.Unix(1_700_000_000, 0)
		sm := newSurfaceATestManager(t, newFakeUpdater(), func() time.Time { return now })
		sm.state.writeFile = func(path string, data []byte, perm os.FileMode) error {
			surfWrites++
			return os.WriteFile(path, data, perm)
		}
		rec := ownedRecord{
			Family: 4, Identity: surfaceAIdentity, AddrText: "203.0.113.9",
			FQDN: "abandoned.example.net", ForwardType: "A",
		}.withScope(ScopeKey{Family: FamilyV4, Interface: "wan0", PolicyID: "corp-2136", FQDN: "abandoned.example.net"})
		sm.mu.Lock()
		sm.statePutLocked(rec)
		siblingIdx, unregister := sm.registerSiblingIndexLocked(nil)
		defer func() {
			sm.mu.Lock()
			unregister()
			sm.mu.Unlock()
		}()
		if len(siblingIdx.counts) == 0 {
			sm.mu.Unlock()
			t.Fatal("expected registered sibling index populated before AbandonForReset")
		}
		sm.mu.Unlock()

		if got := sm.AbandonForReset(); len(got) != 1 {
			t.Fatalf("SurfaceAManager.AbandonForReset returned %d records, want 1", len(got))
		}
		if err := sm.state.saveIfDirty(); err != nil {
			t.Fatalf("surface-a saveIfDirty after AbandonForReset: %v", err)
		}
		if surfWrites != 0 {
			t.Fatalf("#19915: SurfaceAManager.AbandonForReset left dirty debt (%d writes on saveIfDirty)", surfWrites)
		}
		sm.mu.Lock()
		remainingCounts := len(siblingIdx.counts)
		sm.mu.Unlock()
		if remainingCounts != 0 {
			t.Fatalf("#19912: SurfaceAManager.AbandonForReset did not clear active sibling index counts (%d left)", remainingCounts)
		}
	})
}
