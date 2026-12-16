package daemon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/dhcp"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/psaab/xpf/pkg/vipstamp"
)

type pdHostInboundSpy20001 struct {
	closeoutInstaller14356
	failHostInbound bool
	installed       []xnft.HostInboundSpec
}

func (s *pdHostInboundSpy20001) InstallHostInbound(spec xnft.HostInboundSpec) error {
	if s.failHostInbound {
		return errors.New("simulated nft host-inbound install failure")
	}
	s.installed = append(s.installed, spec)
	return nil
}

func hostInboundSpecCoversV620001(spec xnft.HostInboundSpec, zone, wantAddr string) bool {
	for _, v := range spec.Views {
		if v.Zone == zone && slices.Contains(v.V6Addrs, wantAddr) {
			return true
		}
	}
	return false
}

// TestDHCPv6PDPromotionRebuildsHostInboundDestinationSets20001 pins that
// installing a PD-derived LAN router address on HA RG promotion triggers a
// serialized applyHostInboundFilter rebuild covering the new IPv6 address in
// xpf_hostinbound, retries on transient nft install errors, and does not churn
// on steady subsequent ticks.
func TestDHCPv6PDPromotionRebuildsHostInboundDestinationSets20001(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	oldPDNow := pdAddrTimeNowFn
	pdAddrTimeNowFn = func() time.Time { return now }
	t.Cleanup(func() { pdAddrTimeNowFn = oldPDNow })
	oldTimeNowRA := timeNowForRA
	timeNowForRA = func() time.Time { return now }
	t.Cleanup(func() { timeNowForRA = oldTimeNowRA })

	origInst := nftInstallerImpl
	spy := &pdHostInboundSpy20001{}
	nftInstallerImpl = spy
	t.Cleanup(func() { nftInstallerImpl = origInst })

	store := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1 node 0",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster reth-count 2",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth1 redundant-ether-options redundancy-group 1",
		"set interfaces reth1 unit 0 family inet6",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface reth1.0",
		"set security zones security-zone lan interfaces reth1.0",
		"set security zones security-zone lan host-inbound-traffic system-services ping",
	})
	fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 20})

	// Model fresh kernel snapshots reading from fk.rows so promotion's
	// installed PD address appears in sampleHostInboundSnapshots(cfg).
	origSample := sampleHostInboundSnapshots
	t.Cleanup(func() { sampleHostInboundSnapshots = origSample })
	sampleHostInboundSnapshots = func(_ *config.Config) []dpuserspace.InterfaceSnapshot {
		var addrs []dpuserspace.InterfaceAddressSnapshot
		for _, r := range fk.rows {
			if r.LinkIndex == 20 {
				addrs = append(addrs, scriptedAddr10751("inet6", r.Prefix.String(), int(netlink.SCOPE_UNIVERSE)))
			}
		}
		return []dpuserspace.InterfaceSnapshot{
			scriptedSnap10751("ge-0-0-1", "lan", addrs...),
		}
	}

	mgr := dhcp.NewManagerForTesting(nil)
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})

	d := &Daemon{
		store:     store,
		dhcp:      mgr,
		rgStates:  make(map[int]*rgStateMachine),
		applySem:  semaphore.NewWeighted(1),
		raApplyFn: func(_ []*config.RAInterfaceConfig) error { return nil },
	}
	d.earlyInputHandoffDone.Store(true)

	// 1. Transient nft failure on promotion keeps host-inbound debt pending.
	spy.failHostInbound = true
	d.getOrCreateRGState(1).SetVRRP("reth1", true)
	d.reconcileClusterRAServices("promote")

	if !fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatal("premise: promotion did not install PD LAN address")
	}
	if !d.pdHostInboundNeedsRefresh() {
		t.Fatal("pdHostInboundNeedsRefresh must stay true after failed host-inbound rebuild")
	}

	// 2. Next periodic cluster tick retries and installs the PD address into
	//    the lan zone's xpf_hostinbound IPv6 destination set.
	spy.failHostInbound = false
	d.reconcileClusterRAServices("periodic-reconcile")

	if d.pdHostInboundNeedsRefresh() {
		t.Fatal("pdHostInboundNeedsRefresh must clear after successful host-inbound rebuild")
	}
	if len(spy.installed) != 1 {
		t.Fatalf("InstallHostInbound count = %d, want 1", len(spy.installed))
	}
	if !hostInboundSpecCoversV620001(spy.installed[0], "lan", "2600:1234:1000::1") {
		t.Fatalf("installed host-inbound spec missing PD LAN address 2600:1234:1000::1 in zone lan: %+v", spy.installed[0].Views)
	}

	// 3. Steady subsequent ticks must not churn InstallHostInbound.
	d.reconcileClusterRAServices("periodic-reconcile")
	if len(spy.installed) != 1 {
		t.Fatalf("steady tick re-ran InstallHostInbound (count=%d, want 1)", len(spy.installed))
	}
}

// TestDHCPv6PDHostInboundApplySemHeldPathsNoDeadlock20001 pins the #20001
// lock-ordering invariant: none of the three applySem-held RA reconcile paths
// (commit applyServicesReconcile, reassertDeadRASendersOnce, and
// reconcileStandaloneRAOnce) may re-acquire applySem when PD LAN addresses
// change and arm pdHostInboundNeedsRefresh().
func TestDHCPv6PDHostInboundApplySemHeldPathsNoDeadlock20001(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	oldPDNow := pdAddrTimeNowFn
	pdAddrTimeNowFn = func() time.Time { return now }
	t.Cleanup(func() { pdAddrTimeNowFn = oldPDNow })
	oldTimeNowRA := timeNowForRA
	timeNowForRA = func() time.Time { return now }
	t.Cleanup(func() { timeNowForRA = oldTimeNowRA })
	t.Cleanup(dhcp.SetClockForTesting(func() time.Time { return now }))

	origInst := nftInstallerImpl
	spy := &pdHostInboundSpy20001{}
	nftInstallerImpl = spy
	t.Cleanup(func() { nftInstallerImpl = origInst })

	origSample := sampleHostInboundSnapshots
	t.Cleanup(func() { sampleHostInboundSnapshots = origSample })

	runBounded := func(name string, fn func()) {
		t.Helper()
		done := make(chan struct{})
		go func() {
			defer close(done)
			fn()
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s deadlocked on applySem", name)
		}
	}

	// Path 1 & 2: cluster commit path (applySem held by caller) + reassertDeadRASendersOnce.
	clusterStore := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1 node 0",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster reth-count 2",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth1 redundant-ether-options redundancy-group 1",
		"set interfaces reth1 unit 0 family inet6",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface reth1.0",
		"set security zones security-zone lan interfaces reth1.0",
		"set security zones security-zone lan host-inbound-traffic system-services ping",
	})
	fkCluster, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 20})
	sampleHostInboundSnapshots = func(_ *config.Config) []dpuserspace.InterfaceSnapshot {
		var addrs []dpuserspace.InterfaceAddressSnapshot
		for _, r := range fkCluster.rows {
			if r.LinkIndex == 20 {
				addrs = append(addrs, scriptedAddr10751("inet6", r.Prefix.String(), int(netlink.SCOPE_UNIVERSE)))
			}
		}
		return []dpuserspace.InterfaceSnapshot{scriptedSnap10751("ge-0-0-1", "lan", addrs...)}
	}
	mgrC := dhcp.NewManagerForTesting(nil)
	mgrC.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
	mgrC.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})
	dc := &Daemon{
		store:     clusterStore,
		dhcp:      mgrC,
		rgStates:  make(map[int]*rgStateMachine),
		applySem:  semaphore.NewWeighted(1),
		raApplyFn: func(_ []*config.RAInterfaceConfig) error { return nil },
	}
	dc.earlyInputHandoffDone.Store(true)
	dc.getOrCreateRGState(1).SetVRRP("reth1", true)

	// Path 1: simulate applyServicesReconcile holding applySem.
	runBounded("commit applyServicesReconcile path", func() {
		if err := dc.applySem.Acquire(context.Background(), 1); err != nil {
			t.Errorf("acquire applySem: %v", err)
			return
		}
		defer dc.applySem.Release(1)
		dc.reconcileClusterRAServicesLocked("commit")
	})
	if !dc.pdHostInboundNeedsRefresh() {
		t.Fatal("commit locked path should leave pdHostInboundNeedsRefresh armed for commit tail")
	}
	if len(spy.installed) != 0 {
		t.Fatalf("commit locked path unexpectedly ran InstallHostInbound mid-commit (count=%d)", len(spy.installed))
	}

	// Path 2: reassertDeadRASendersOnce acquires applySem and drains pending host-inbound debt via reconcilePDHostInboundHeld.
	dc.raHasDeadSendersFn = func() bool { return true }
	runBounded("reassertDeadRASendersOnce", func() {
		dc.reassertDeadRASendersOnce(context.Background())
	})
	if dc.pdHostInboundNeedsRefresh() {
		t.Fatal("reassertDeadRASendersOnce left pdHostInboundNeedsRefresh armed")
	}
	if len(spy.installed) != 1 || !hostInboundSpecCoversV620001(spy.installed[0], "lan", "2600:1234:1000::1") {
		t.Fatalf("reassertDeadRASendersOnce did not rebuild host-inbound with PD addr: %+v", spy.installed)
	}

	// Path 3: reconcileStandaloneRAOnce acquires applySem and rebuilds host-inbound via reconcilePDHostInboundHeld.
	standaloneStore := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/1 unit 0 family inet6",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
		"set security zones security-zone lan interfaces ge-0/0/1.0",
		"set security zones security-zone lan host-inbound-traffic system-services ping",
	})
	fkStandalone, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 21})
	sampleHostInboundSnapshots = func(_ *config.Config) []dpuserspace.InterfaceSnapshot {
		var addrs []dpuserspace.InterfaceAddressSnapshot
		for _, r := range fkStandalone.rows {
			if r.LinkIndex == 21 {
				addrs = append(addrs, scriptedAddr10751("inet6", r.Prefix.String(), int(netlink.SCOPE_UNIVERSE)))
			}
		}
		return []dpuserspace.InterfaceSnapshot{scriptedSnap10751("ge-0-0-1", "lan", addrs...)}
	}
	mgrS := dhcp.NewManagerForTesting(nil)
	mgrS.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "ge-0/0/1.0"})
	mgrS.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "ge-0/0/1.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:2000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})
	ds := &Daemon{
		store:     standaloneStore,
		dhcp:      mgrS,
		applySem:  semaphore.NewWeighted(1),
		raApplyFn: func(_ []*config.RAInterfaceConfig) error { return nil },
	}
	ds.earlyInputHandoffDone.Store(true)

	var standaloneOK bool
	runBounded("reconcileStandaloneRAOnce", func() {
		standaloneOK = ds.reconcileStandaloneRAOnce(context.Background())
	})
	if !standaloneOK {
		t.Fatal("reconcileStandaloneRAOnce returned false")
	}
	if ds.pdHostInboundNeedsRefresh() {
		t.Fatal("reconcileStandaloneRAOnce left pdHostInboundNeedsRefresh armed")
	}
	if len(spy.installed) != 2 || !hostInboundSpecCoversV620001(spy.installed[1], "lan", "2600:1234:2000::1") {
		t.Fatalf("reconcileStandaloneRAOnce did not rebuild host-inbound with standalone PD addr: %+v", spy.installed)
	}
}
