package dhcp

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
)

func seedDUIDForTest19263(t *testing.T, m *Manager, iface string, duid dhcpv6.DUID) {
	t.Helper()
	if err := m.saveDUID(iface, duid); err != nil {
		t.Fatalf("saveDUID(%s): %v", iface, err)
	}
	m.mu.Lock()
	m.duids[iface] = duid
	m.mu.Unlock()
}

func makePDOnlyLease19263(now time.Time, serverDUID dhcpv6.DUID) (*Lease, []DelegatedPrefix) {
	lease := &Lease{
		Interface:    "wan0",
		Family:       AFInet6,
		LeaseTime:    2 * time.Hour,
		Obtained:     now.Add(-time.Minute),
		RenewAt:      time.Hour,
		RebindAt:     90 * time.Minute,
		DNS:          []netip.Addr{netip.MustParseAddr("2001:db8::53")},
		v6ServerDUID: serverDUID,
	}
	pds := []DelegatedPrefix{{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2001:db8:4200::/56"),
		PreferredLifetime: time.Hour,
		ValidLifetime:     2 * time.Hour,
		Obtained:          now.Add(-time.Minute),
		RenewAt:           time.Hour,
		RebindAt:          90 * time.Minute,
	}}
	return lease, pds
}

func withLeaseIdentitySeams19263(t *testing.T, bootID, machineID *string) {
	t.Helper()
	origBoot := leaseBootIDFn
	origMachine := leaseMachineIDFn
	leaseBootIDFn = func() string { return *bootID }
	leaseMachineIDFn = func() string { return *machineID }
	t.Cleanup(func() {
		leaseBootIDFn = origBoot
		leaseMachineIDFn = origMachine
	})
}

// TestPDOnlyPersistedLeaseIdentityBinding19263 pins #19263:
// An address-less PD-only DHCPv6 lease is re-adopted on a same-boot graceful
// restart when client DUID, boot ID, and machine ID all match, and is rejected
// (file deleted; client starts clean Solicit) whenever the DUID was erased,
// rotated, or changed, or boot/machine identity changed across a reset/reboot.
func TestPDOnlyPersistedLeaseIdentityBinding19263(t *testing.T) {
	srvMAC, _ := net.ParseMAC("02:00:00:0a:0b:0c")
	serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: srvMAC}
	tenant1MAC, _ := net.ParseMAC("02:11:22:33:44:55")
	tenant1DUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: tenant1MAC}
	tenant2MAC, _ := net.ParseMAC("02:aa:bb:cc:dd:ee")
	tenant2DUID := &dhcpv6.DUIDLLT{HWType: iana.HWTypeEthernet, Time: 12345678, LinkLayerAddr: tenant2MAC}

	setupPersisted := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		m1 := persistTestManager(t, dir)
		seedDUIDForTest19263(t, m1, "wan0", tenant1DUID)
		lease, pds := makePDOnlyLease19263(time.Now(), serverDUID)
		if err := m1.commitLease(clientKey{iface: "wan0", family: AFInet6}, lease, nil, pds, nil, true); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, "dhcp-lease-wan0-v6")); err != nil {
			t.Fatalf("expected persisted dhcp-lease-wan0-v6: %v", err)
		}
		return dir
	}

	startAndCaptureFirstMode := func(t *testing.T, dir string, duidType string, wantMode dhcpExchangeMode) *Manager {
		t.Helper()
		m2 := persistTestManager(t, dir)
		v6opts := &DHCPv6Options{IATypes: []string{"ia-pd"}, RAIface: "lan0", PDSubLen: 64}
		spec := ClientSpec{Iface: "wan0", Family: AFInet6, DUIDType: duidType, V6: v6opts}
		m2.AdoptPersistedLeases([]ClientSpec{spec})
		m2.SetDHCPv6Options("wan0", v6opts)
		if duidType != "" {
			m2.SetDUIDType("wan0", duidType)
		}

		var mu sync.Mutex
		var modes []dhcpExchangeMode
		firstSeen := make(chan struct{})
		var once sync.Once
		m2.afterForTest = immediateAfter
		m2.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
		m2.doV6ExchangeForTest = func(ctx context.Context, _ string, mode dhcpExchangeMode, _ *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			mu.Lock()
			modes = append(modes, mode)
			mu.Unlock()
			once.Do(func() { close(firstSeen) })
			<-ctx.Done()
			return nil, ctx.Err()
		}

		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		if !m2.Start(ctx, "wan0", AFInet6) {
			t.Fatal("Start refused")
		}
		t.Cleanup(m2.StopAll)

		select {
		case <-firstSeen:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for first DHCPv6 exchange")
		}
		mu.Lock()
		got := modes[0]
		mu.Unlock()
		if got != wantMode {
			t.Fatalf("first DHCPv6 exchange mode = %s, want %s", got, wantMode)
		}
		return m2
	}

	t.Run("same_identity_readopts_and_renews", func(t *testing.T) {
		bootID, machineID := "boot-1", "machine-1"
		withLeaseIdentitySeams19263(t, &bootID, &machineID)
		dir := setupPersisted(t)

		m2 := startAndCaptureFirstMode(t, dir, "duid-ll", exchangeRenew)
		if got := m2.DelegatedPrefixesForRA(); len(got) != 1 {
			t.Fatalf("DelegatedPrefixesForRA = %d, want 1 on same-identity restart", len(got))
		}
	})

	t.Run("duid_erased_rejects_and_solicits", func(t *testing.T) {
		bootID, machineID := "boot-1", "machine-1"
		withLeaseIdentitySeams19263(t, &bootID, &machineID)
		dir := setupPersisted(t)

		// Simulate factory reset / ClearDUID removing dhcpv6-duid-wan0 while a
		// stale dhcp-lease-wan0-v6 survived on disk.
		if err := os.Remove(filepath.Join(dir, "dhcpv6-duid-wan0")); err != nil {
			t.Fatalf("remove duid: %v", err)
		}
		m2 := startAndCaptureFirstMode(t, dir, "duid-ll", exchangeAcquire)
		if got := m2.DelegatedPrefixesForRA(); len(got) != 0 {
			t.Fatalf("prior tenant PD re-adopted after DUID erasure: %+v", got)
		}
		if _, err := os.Stat(filepath.Join(dir, "dhcp-lease-wan0-v6")); !os.IsNotExist(err) {
			t.Fatalf("stale dhcp-lease-wan0-v6 not discarded: err=%v", err)
		}
	})

	t.Run("duid_changed_rejects_and_solicits", func(t *testing.T) {
		bootID, machineID := "boot-1", "machine-1"
		withLeaseIdentitySeams19263(t, &bootID, &machineID)
		dir := setupPersisted(t)

		// New tenant has a different client DUID on disk.
		if err := os.WriteFile(filepath.Join(dir, "dhcpv6-duid-wan0"), tenant2DUID.ToBytes(), 0o644); err != nil {
			t.Fatalf("write new tenant duid: %v", err)
		}
		m2 := startAndCaptureFirstMode(t, dir, "duid-llt", exchangeAcquire)
		if got := m2.DelegatedPrefixesForRA(); len(got) != 0 {
			t.Fatalf("prior tenant PD re-adopted with different DUID: %+v", got)
		}
		if _, err := os.Stat(filepath.Join(dir, "dhcp-lease-wan0-v6")); !os.IsNotExist(err) {
			t.Fatalf("stale dhcp-lease-wan0-v6 not discarded: err=%v", err)
		}
	})

	t.Run("duid_type_rotated_rejects_and_solicits", func(t *testing.T) {
		bootID, machineID := "boot-1", "machine-1"
		withLeaseIdentitySeams19263(t, &bootID, &machineID)
		dir := setupPersisted(t)

		// Persisted DUID is duid-ll, but new config asks for duid-llt.
		m2 := startAndCaptureFirstMode(t, dir, "duid-llt", exchangeAcquire)
		if got := m2.DelegatedPrefixesForRA(); len(got) != 0 {
			t.Fatalf("prior tenant PD re-adopted across DUID-type rotation: %+v", got)
		}
	})

	t.Run("duid_type_rotated_to_default_duid_ll_rejects", func(t *testing.T) {
		bootID, machineID := "boot-1", "machine-1"
		withLeaseIdentitySeams19263(t, &bootID, &machineID)
		dir := t.TempDir()
		m1 := persistTestManager(t, dir)
		m1.SetDUIDType("wan0", "duid-llt")
		seedDUIDForTest19263(t, m1, "wan0", tenant2DUID)
		lease, pds := makePDOnlyLease19263(time.Now(), serverDUID)
		if err := m1.commitLease(clientKey{iface: "wan0", family: AFInet6}, lease, nil, pds, nil, true); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		// New config omits DUIDType ("" normalizes to duid-ll), mismatching duid-llt on disk.
		m2 := startAndCaptureFirstMode(t, dir, "", exchangeAcquire)
		if got := m2.DelegatedPrefixesForRA(); len(got) != 0 {
			t.Fatalf("prior duid-llt PD re-adopted under default duid-ll config: %+v", got)
		}
	})

	t.Run("boot_id_changed_rejects_and_solicits", func(t *testing.T) {
		bootID, machineID := "boot-1", "machine-1"
		withLeaseIdentitySeams19263(t, &bootID, &machineID)
		dir := setupPersisted(t)

		// Simulate reboot: kernel boot_id rotated.
		bootID = "boot-2"
		m2 := startAndCaptureFirstMode(t, dir, "duid-ll", exchangeAcquire)
		if got := m2.DelegatedPrefixesForRA(); len(got) != 0 {
			t.Fatalf("prior boot PD re-adopted across reboot: %+v", got)
		}
	})

	t.Run("unreadable_empty_boot_id_rejects", func(t *testing.T) {
		bootID, machineID := "boot-1", "machine-1"
		withLeaseIdentitySeams19263(t, &bootID, &machineID)
		dir := setupPersisted(t)

		// Unreadable/empty boot_id at load time must fail closed.
		bootID = ""
		m2 := startAndCaptureFirstMode(t, dir, "duid-ll", exchangeAcquire)
		if got := m2.DelegatedPrefixesForRA(); len(got) != 0 {
			t.Fatalf("PD re-adopted with empty boot_id at load: %+v", got)
		}

		// Even when boot_id was empty at BOTH persist and load time, address-less
		// leases must fail closed.
		dir2 := setupPersisted(t)
		m3 := startAndCaptureFirstMode(t, dir2, "duid-ll", exchangeAcquire)
		if got := m3.DelegatedPrefixesForRA(); len(got) != 0 {
			t.Fatalf("address-less PD re-adopted when boot_id absent at persist and load: %+v", got)
		}
	})

	t.Run("machine_id_rotated_rejects_and_solicits", func(t *testing.T) {
		bootID, machineID := "boot-1", "machine-1"
		withLeaseIdentitySeams19263(t, &bootID, &machineID)
		dir := setupPersisted(t)

		// Simulate zeroize machine-id rotation.
		machineID = "machine-2"
		m2 := startAndCaptureFirstMode(t, dir, "duid-ll", exchangeAcquire)
		if got := m2.DelegatedPrefixesForRA(); len(got) != 0 {
			t.Fatalf("prior tenant PD re-adopted across machine-id rotation: %+v", got)
		}
	})

	t.Run("unreadable_empty_machine_id_rejects", func(t *testing.T) {
		bootID, machineID := "boot-1", "machine-1"
		withLeaseIdentitySeams19263(t, &bootID, &machineID)
		dir := setupPersisted(t)

		machineID = ""
		m2 := startAndCaptureFirstMode(t, dir, "duid-ll", exchangeAcquire)
		if got := m2.DelegatedPrefixesForRA(); len(got) != 0 {
			t.Fatalf("PD re-adopted with empty machine_id at load: %+v", got)
		}
	})

	t.Run("legacy_addressless_without_identity_rejected", func(t *testing.T) {
		bootID, machineID := "boot-1", "machine-1"
		withLeaseIdentitySeams19263(t, &bootID, &machineID)
		dir := t.TempDir()

		// Pre-fix persisted PD-only lease (no client_duid, no boot_id).
		lease, pds := makePDOnlyLease19263(time.Now(), serverDUID)
		raw, err := json.Marshal(lease.toPersisted(pds))
		if err != nil {
			t.Fatalf("marshal legacy lease: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "dhcp-lease-wan0-v6"), raw, 0o644); err != nil {
			t.Fatalf("write legacy lease: %v", err)
		}
		m2 := startAndCaptureFirstMode(t, dir, "duid-ll", exchangeAcquire)
		if got := m2.DelegatedPrefixesForRA(); len(got) != 0 {
			t.Fatalf("legacy address-less PD lease re-adopted without identity binding: %+v", got)
		}

		// Pre-fix stateless v6 lease (LeaseTime == 0, no client_duid, no boot_id).
		stateless := &Lease{
			Interface: "wan0",
			Family:    AFInet6,
			DNS:       []netip.Addr{netip.MustParseAddr("2001:db8::53")},
			Obtained:  time.Now(),
		}
		rawStateless, err := json.Marshal(stateless.toPersisted(nil))
		if err != nil {
			t.Fatalf("marshal stateless lease: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "dhcp-lease-wan0-v6"), rawStateless, 0o644); err != nil {
			t.Fatalf("write stateless lease: %v", err)
		}
		m3 := persistTestManager(t, dir)
		m3.AdoptPersistedLeases([]ClientSpec{{Iface: "wan0", Family: AFInet6, V6: &DHCPv6Options{Stateless: true}}})
		if got := m3.Leases(); len(got) != 0 {
			t.Fatalf("legacy stateless v6 lease re-adopted without identity binding: %+v", got)
		}
	})
}

// TestFenceForResetStopsClientsAndBlocksPersistence19263 pins #19263:
// FenceForReset must stop active renewing DHCPv4/DHCPv6 clients without
// stripping kernel addresses, fence+drain persistLease and saveDUID so no
// dhcp-lease-* or dhcpv6-duid-* can be recreated post-wipe, reject concurrent
// Start/Renew/Reconcile/AdoptPersistedLeases, and UnfenceForReset must restore
// normal operation after a failed reset.
func TestFenceForResetStopsClientsAndBlocksPersistence19263(t *testing.T) {
	dir := t.TempDir()
	var removedAddrs atomic.Int32
	var v4Committed, v6Committed atomic.Bool
	var m *Manager
	m = NewManagerForTesting(func(ctx context.Context, ifaceName string, af AddressFamily) {
		lease := &Lease{
			Interface: ifaceName,
			Family:    af,
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		if af == AFInet {
			lease.Address = netip.MustParsePrefix("192.0.2.50/24")
			lease.Gateway = netip.MustParseAddr("192.0.2.1")
		} else {
			lease.Address = netip.MustParsePrefix("2001:db8::50/128")
		}
		for {
			select {
			case <-ctx.Done():
				return
			default:
				if err := m.commitLease(clientKey{iface: ifaceName, family: af}, lease, nil, nil, nil, false); err == nil {
					if af == AFInet {
						v4Committed.Store(true)
					} else {
						v6Committed.Store(true)
					}
				}
				time.Sleep(time.Millisecond)
			}
		}
	})
	m.SetStateDirForTesting(dir)
	m.removeAddressForTest = func(string, *Lease) { removedAddrs.Add(1) }
	disarmRecompile(m)
	defer m.StopAll()

	mac, _ := net.ParseMAC("02:11:22:33:44:55")
	seedDUIDForTest19263(t, m, "wan0", &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: mac})

	m.Reconcile([]ClientSpec{
		{Iface: "wan0", Family: AFInet},
		{Iface: "wan0", Family: AFInet6, V6: &DHCPv6Options{IATypes: []string{"ia-pd"}}},
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (!v4Committed.Load() || !v6Committed.Load()) {
		time.Sleep(2 * time.Millisecond)
	}
	if !v4Committed.Load() || !v6Committed.Load() {
		t.Fatalf("clients never committed initial leases: v4=%v v6=%v", v4Committed.Load(), v6Committed.Load())
	}

	// FenceForReset stops clients and drains any in-flight persistLease.
	m.FenceForReset()

	if handles := m.RunningClientHandlesForTesting(); len(handles) != 0 {
		t.Fatalf("clients still running after FenceForReset: %v", handles)
	}
	if got := removedAddrs.Load(); got != 0 {
		t.Fatalf("FenceForReset called removeAddress %d times, want 0 (keep management link reachable during RPC)", got)
	}
	// Non-vacuous precondition: both persisted lease files must exist on disk
	// before the wipe (FenceForReset skips deletePersistedLease).
	for _, fname := range []string{"dhcp-lease-wan0-v4", "dhcp-lease-wan0-v6"} {
		if _, err := os.Stat(filepath.Join(dir, fname)); err != nil {
			t.Fatalf("pre-wipe lease file %s missing: %v", fname, err)
		}
	}

	// AdoptPersistedLeases must be a no-op while fenced (even with valid lease
	// files still on disk).
	m.AdoptPersistedLeases([]ClientSpec{
		{Iface: "wan0", Family: AFInet},
		{Iface: "wan0", Family: AFInet6},
	})
	if got := m.Leases(); len(got) != 0 {
		t.Fatalf("AdoptPersistedLeases installed leases while fenced: %+v", got)
	}

	// Simulate wipe erasing all dhcp-lease-* and dhcpv6-duid-* files.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	for _, e := range entries {
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			t.Fatalf("remove %s: %v", e.Name(), err)
		}
	}

	// Every post-wipe write/start/renew attempt must be blocked while fenced.
	v4Lease := &Lease{
		Interface: "wan0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.50/24"),
		LeaseTime: time.Hour,
		Obtained:  time.Now(),
	}
	if err := m.commitLease(clientKey{iface: "wan0", family: AFInet}, v4Lease, nil, nil, nil, false); !errors.Is(err, errDHCPResetFenced) {
		t.Fatalf("commitLease while fenced = %v, want errDHCPResetFenced", err)
	}
	m.persistLease(clientKey{iface: "wan0", family: AFInet}, v4Lease)
	m.commitRouterAdvertisementState(clientKey{iface: "wan0", family: AFInet6}, &Lease{Interface: "wan0", Family: AFInet6, Obtained: time.Now()}, nil)

	if err := m.saveDUID("wan0", &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: mac}); !errors.Is(err, errDHCPResetFenced) {
		t.Fatalf("saveDUID while fenced = %v, want errDHCPResetFenced", err)
	}
	if err := m.Renew("wan0"); !errors.Is(err, errDHCPResetFenced) {
		t.Fatalf("Renew while fenced = %v, want errDHCPResetFenced", err)
	}
	if m.Start(context.Background(), "wan0", AFInet) {
		t.Fatal("Start must return false while fenced")
	}
	m.Reconcile([]ClientSpec{{Iface: "wan0", Family: AFInet}})
	if handles := m.RunningClientHandlesForTesting(); len(handles) != 0 {
		t.Fatalf("Reconcile started clients while fenced: %v", handles)
	}

	afterEntries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir after fenced attempts: %v", err)
	}
	if len(afterEntries) != 0 {
		t.Fatalf("fenced manager recreated files after wipe: %v", afterEntries)
	}

	// UnfenceForReset clears cached DUIDs (so a partial wipe that unlinked
	// dhcpv6-duid-* does not leave stale memory state) and restores normal
	// persistence after a failed reset.
	m.UnfenceForReset()
	m.mu.Lock()
	cachedDUIDs := len(m.duids)
	m.mu.Unlock()
	if cachedDUIDs != 0 {
		t.Fatalf("UnfenceForReset left %d cached DUIDs, want 0", cachedDUIDs)
	}
	if err := m.commitLease(clientKey{iface: "wan0", family: AFInet}, v4Lease, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease after UnfenceForReset: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "dhcp-lease-wan0-v4")); err != nil {
		t.Fatalf("lease not persisted after UnfenceForReset: %v", err)
	}
}
