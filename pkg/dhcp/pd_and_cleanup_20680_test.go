package dhcp

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// #20680: reacquiring the same parent delegated prefix on a new downstream RA
// interface (lan0 -> lan1) must preserve lan0's PreferredLifetime=0 deprecation
// row until expiry, while reacquisition on unchanged lan0 cancels it.
func TestDHCPv6PDReacquireOnNewLANPreservesOldLANDeprecation_20680(t *testing.T) {
	origNow := dhcpTimeNow
	now := time.Date(2026, 12, 16, 16, 0, 0, 0, time.UTC)
	dhcpTimeNow = func() time.Time { return now }
	t.Cleanup(func() { dhcpTimeNow = origNow })

	m := newTestManagerForCommit(t)
	defer m.StopAll()

	key := clientKey{iface: "wan0", family: AFInet6}
	parent := netip.MustParsePrefix("2001:db8:2068::/56")
	pd := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            parent,
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          now,
	}
	lease := &Lease{Interface: "wan0", Family: AFInet6, Obtained: now, LeaseTime: time.Hour}

	// 1. Acquire /56 targeting lan0 (/64).
	m.SetDHCPv6Options("wan0", &DHCPv6Options{RAIface: "lan0", PDSubLen: 64})
	if err := m.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("initial commitLease: %v", err)
	}

	// 2. Simulate client stop / option change moving RA target lan0 -> lan1.
	m.mu.Lock()
	m.recordDeprecatedPDsWithOptsLocked("wan0", []DelegatedPrefix{pd}, &DHCPv6Options{RAIface: "lan0", PDSubLen: 64}, now)
	delete(m.delegatedPDs, "wan0")
	m.mu.Unlock()

	m.SetDHCPv6Options("wan0", &DHCPv6Options{RAIface: "lan1", PDSubLen: 64})
	if err := m.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("re-commitLease on lan1: %v", err)
	}

	live, dep := m.DelegatedAndDeprecatedPrefixesForRA()
	if len(live) != 1 || live[0].RAIface != "lan1" || DeriveSubPrefix(live[0].Prefix, live[0].SubPrefLen) != netip.MustParsePrefix("2001:db8:2068::/64") {
		t.Fatalf("live PDs = %+v, want lan1 /64", live)
	}
	if len(dep) != 1 || dep[0].RAIface != "lan0" || dep[0].PreferredLifetime != 0 || DeriveSubPrefix(dep[0].Prefix, dep[0].SubPrefLen) != netip.MustParsePrefix("2001:db8:2068::/64") {
		t.Fatalf("deprecated PDs = %+v, want lan0 /64 with PreferredLifetime=0 (#20680)", dep)
	}

	// 3. Control: moving back to lan0 and reacquiring the same /56 cancels lan0's deprecation.
	m.SetDHCPv6Options("wan0", &DHCPv6Options{RAIface: "lan0", PDSubLen: 64})
	if err := m.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("re-commitLease back on lan0: %v", err)
	}
	live, dep = m.DelegatedAndDeprecatedPrefixesForRA()
	if len(live) != 1 || live[0].RAIface != "lan0" || len(dep) != 0 {
		t.Fatalf("after unchanged-target regrant on lan0: live=%+v dep=%+v, want 1 live / 0 deprecated", live, dep)
	}
}

// #20689: a staged cross-subnet address move whose post-install removal of the
// previous address returns addrRemoveUncertain must keep the working successor,
// retain bounded ownership-checked cleanup debt, retry until removed, retire
// immediately on addrRemoveAbsent, and cancel cleanup if the address is reissued.
func TestDHCPStagedMoveRetainsAndRetriesUncertainOldAddressCleanup_20689(t *testing.T) {
	origRetry := addrCleanupRetryInitial
	addrCleanupRetryInitial = 10 * time.Millisecond
	t.Cleanup(func() { addrCleanupRetryInitial = origRetry })

	key := clientKey{iface: "wan0", family: AFInet}
	oldAddr := netip.MustParsePrefix("198.51.100.10/24")
	newAddr := netip.MustParsePrefix("203.0.113.20/24")
	now := time.Date(2026, 12, 16, 16, 30, 0, 0, time.UTC)

	t.Run("fail once then succeed keeps successor and cleans up old address", func(t *testing.T) {
		addrCleanupRetryInitial = time.Hour
		m := newTestManagerForCommit(t)
		defer m.StopAll()

		var mu sync.Mutex
		attempts := 0
		removed := []netip.Prefix{}
		m.removeAddressResultForTest = func(_ string, l *Lease) (addrRemoveOutcome, error) {
			mu.Lock()
			defer mu.Unlock()
			attempts++
			if attempts == 1 {
				return addrRemoveUncertain, errors.New("injected: transient EAGAIN")
			}
			removed = append(removed, l.Address)
			return addrRemoveDeleted, nil
		}

		oldLease := &Lease{Interface: "wan0", Family: AFInet, Address: oldAddr, Obtained: now, LeaseTime: time.Hour}
		newLease := &Lease{Interface: "wan0", Family: AFInet, Address: newAddr, Obtained: now.Add(time.Minute), LeaseTime: time.Hour}
		if err := m.commitLease(key, oldLease, nil, nil, nil, false); err != nil {
			t.Fatalf("commit oldLease: %v", err)
		}
		if err := m.commitLease(key, newLease, oldLease, nil, nil, false); err != nil {
			t.Fatalf("staged commit newLease: %v", err)
		}
		// Successor must be published immediately and old address retained as debt.
		if cur := m.currentLease(key); cur == nil || cur.Address != newAddr {
			t.Fatalf("current lease = %+v, want successor %s", cur, newAddr)
		}
		if m.PendingAddrCleanupCount() != 1 {
			t.Fatalf("PendingAddrCleanupCount = %d, want 1 before retry", m.PendingAddrCleanupCount())
		}
		// Flush retry deterministically and verify old address is cleaned up.
		m.retryPendingAddrCleanups(0)
		if m.PendingAddrCleanupCount() != 0 {
			t.Fatalf("PendingAddrCleanupCount = %d, want 0 after retry succeeded", m.PendingAddrCleanupCount())
		}
		mu.Lock()
		gotRemoved := append([]netip.Prefix(nil), removed...)
		mu.Unlock()
		if len(gotRemoved) != 1 || gotRemoved[0] != oldAddr {
			t.Fatalf("removed = %v, want [%s]", gotRemoved, oldAddr)
		}
		if cur := m.currentLease(key); cur == nil || cur.Address != newAddr {
			t.Fatalf("successor changed after cleanup retry: %+v", cur)
		}
	})

	t.Run("confirmed absent retires immediately", func(t *testing.T) {
		m := newTestManagerForCommit(t)
		defer m.StopAll()
		calls := 0
		m.removeAddressResultForTest = func(_ string, _ *Lease) (addrRemoveOutcome, error) {
			calls++
			return addrRemoveAbsent, nil
		}
		oldLease := &Lease{Interface: "wan0", Family: AFInet, Address: oldAddr, Obtained: now, LeaseTime: time.Hour}
		newLease := &Lease{Interface: "wan0", Family: AFInet, Address: newAddr, Obtained: now.Add(time.Minute), LeaseTime: time.Hour}
		if err := m.commitLease(key, oldLease, nil, nil, nil, false); err != nil {
			t.Fatalf("commit old: %v", err)
		}
		if err := m.commitLease(key, newLease, oldLease, nil, nil, false); err != nil {
			t.Fatalf("commit new: %v", err)
		}
		if m.PendingAddrCleanupCount() != 0 || calls != 1 {
			t.Fatalf("absent outcome retained debt=%d calls=%d, want 0/1", m.PendingAddrCleanupCount(), calls)
		}
	})

	t.Run("reissued address cancels pending cleanup and is never removed", func(t *testing.T) {
		addrCleanupRetryInitial = time.Hour // keep timer from firing before re-issue
		m := newTestManagerForCommit(t)
		defer m.StopAll()

		var mu sync.Mutex
		fail := true
		removedOld := 0
		m.removeAddressResultForTest = func(_ string, l *Lease) (addrRemoveOutcome, error) {
			mu.Lock()
			defer mu.Unlock()
			if fail {
				return addrRemoveUncertain, errors.New("injected: EAGAIN")
			}
			if l.Address == oldAddr {
				removedOld++
			}
			return addrRemoveDeleted, nil
		}

		oldLease := &Lease{Interface: "wan0", Family: AFInet, Address: oldAddr, Obtained: now, LeaseTime: time.Hour}
		newLease := &Lease{Interface: "wan0", Family: AFInet, Address: newAddr, Obtained: now.Add(time.Minute), LeaseTime: time.Hour}
		reissued := &Lease{Interface: "wan0", Family: AFInet, Address: oldAddr, Obtained: now.Add(2 * time.Minute), LeaseTime: time.Hour}

		if err := m.commitLease(key, oldLease, nil, nil, nil, false); err != nil {
			t.Fatalf("commit old: %v", err)
		}
		if err := m.commitLease(key, newLease, oldLease, nil, nil, false); err != nil {
			t.Fatalf("commit new: %v", err)
		}
		if m.PendingAddrCleanupCount() != 1 {
			t.Fatalf("PendingAddrCleanupCount = %d, want 1", m.PendingAddrCleanupCount())
		}
		// Reissue oldAddr before cleanup retries: debt for oldAddr MUST cancel.
		mu.Lock()
		fail = false
		mu.Unlock()
		if err := m.commitLease(key, reissued, newLease, nil, nil, false); err != nil {
			t.Fatalf("commit reissued: %v", err)
		}
		m.retryPendingAddrCleanups(0)
		mu.Lock()
		gotRemovedOld := removedOld
		mu.Unlock()
		if gotRemovedOld != 0 {
			t.Fatalf("reissued address %s was erroneously removed %d times", oldAddr, gotRemovedOld)
		}
		if cur := m.currentLease(key); cur == nil || cur.Address != oldAddr {
			t.Fatalf("current lease = %+v, want reissued %s", cur, oldAddr)
		}
	})

	t.Run("concurrent reissue during retry cannot delete reissued address or different prefix len", func(t *testing.T) {
		addrCleanupRetryInitial = time.Hour
		m := newTestManagerForCommit(t)
		defer m.StopAll()

		var mu sync.Mutex
		fail := true
		removedOld := 0
		m.removeAddressResultForTest = func(_ string, l *Lease) (addrRemoveOutcome, error) {
			mu.Lock()
			defer mu.Unlock()
			if fail {
				return addrRemoveUncertain, errors.New("injected: EAGAIN")
			}
			if l.Address.Addr() == oldAddr.Addr() {
				removedOld++
			}
			return addrRemoveDeleted, nil
		}

		oldLease := &Lease{Interface: "wan0", Family: AFInet, Address: oldAddr, Obtained: now, LeaseTime: time.Hour}
		newLease := &Lease{Interface: "wan0", Family: AFInet, Address: newAddr, Obtained: now.Add(time.Minute), LeaseTime: time.Hour}
		// Reissue same IP with a different prefix length (/25 vs pending /24).
		reissuedDiffMask := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.10/25"),
			Obtained:  now.Add(2 * time.Minute),
			LeaseTime: time.Hour,
		}

		if err := m.commitLease(key, oldLease, nil, nil, nil, false); err != nil {
			t.Fatalf("commit old: %v", err)
		}
		if err := m.commitLease(key, newLease, oldLease, nil, nil, false); err != nil {
			t.Fatalf("commit new: %v", err)
		}
		if m.PendingAddrCleanupCount() != 1 {
			t.Fatalf("PendingAddrCleanupCount = %d, want 1", m.PendingAddrCleanupCount())
		}

		retryPaused := make(chan struct{})
		releaseRetry := make(chan struct{})
		m.beforeRetryRemoveAddrForTest = func(_ string, _ netip.Prefix) {
			close(retryPaused)
			<-releaseRetry
		}

		mu.Lock()
		fail = false
		mu.Unlock()

		retryDone := make(chan struct{})
		go func() {
			defer close(retryDone)
			m.retryPendingAddrCleanups(0)
		}()

		<-retryPaused
		if err := m.commitLease(key, reissuedDiffMask, newLease, nil, nil, false); err != nil {
			t.Fatalf("concurrent commitLease reissue: %v", err)
		}
		close(releaseRetry)
		<-retryDone

		mu.Lock()
		gotRemovedOld := removedOld
		mu.Unlock()
		if gotRemovedOld != 0 {
			t.Fatalf("concurrent retry deleted reissued IP %s (%d times) (#20689)", oldAddr.Addr(), gotRemovedOld)
		}
		if m.PendingAddrCleanupCount() != 0 {
			t.Fatalf("PendingAddrCleanupCount = %d, want 0 after same-IP different-mask cancel", m.PendingAddrCleanupCount())
		}

		// QuiesceBegin must stop any armed cleanup timer cleanly.
		m.beforeRetryRemoveAddrForTest = nil
		mu.Lock()
		fail = true
		mu.Unlock()
		if err := m.commitLease(key, newLease, reissuedDiffMask, nil, nil, false); err != nil {
			t.Fatalf("commit move back to newLease: %v", err)
		}
		m.QuiesceBegin()
		m.mu.Lock()
		timerAfterQuiesce := m.addrCleanupTimer
		m.mu.Unlock()
		if timerAfterQuiesce != nil {
			t.Fatal("QuiesceBegin left addrCleanupTimer armed (#20689)")
		}
	})
}

func newTestManagerForCommit(t *testing.T) *Manager {
	t.Helper()
	return &Manager{
		clients:             make(map[clientKey]*dhcpClient),
		leases:              make(map[clientKey]*Lease),
		delegatedPDs:        make(map[string][]DelegatedPrefix),
		deprecatedPDs:       make(map[string][]deprecatedPD),
		v4opts:              make(map[string]*DHCPv4Options),
		v6opts:              make(map[string]*DHCPv6Options),
		stateDir:            t.TempDir(),
		applyAddressForTest: func(string, *Lease) error { return nil },
	}
}
