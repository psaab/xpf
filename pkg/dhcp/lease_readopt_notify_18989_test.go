package dhcp

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
)

// #18989: when Start() re-adopts a persisted lease directly (without a prior
// AdoptPersistedLeases), runDHCPv4 / runDHCPv6 jumps straight into the T1
// renewal sleep without calling commitLease. Start() must therefore fire
// onGatewayChange + scheduleRecompile so the daemon installs the re-adopted
// lease's management-VRF/FRR routes, DNS, and PD-RA immediately rather than
// stranding them until T1 (~30 min). Conversely, when AdoptPersistedLeases
// already installed the lease before the startup apply, Start() must NOT
// re-adopt or fire a redundant post-boot recompile.

func waitAtomicAtLeast18989(t *testing.T, counter *atomic.Int32, want int32, label string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if counter.Load() >= want {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s = %d, want >= %d within timeout", label, counter.Load(), want)
}

func TestStartBackstopReadoptionNotifiesRecompileAndGatewayV4_18989(t *testing.T) {
	restore := SetRecompileDebounceForTesting(10 * time.Millisecond)
	defer restore()

	dir := t.TempDir()
	lease := &Lease{
		Interface: "fxp0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.50/24"),
		Gateway:   netip.MustParseAddr("192.0.2.1"),
		LeaseTime: time.Hour,
		Obtained:  time.Now(),
		serverID:  netip.MustParseAddr("192.0.2.1"),
	}
	m1 := persistTestManager(t, dir)
	if err := m1.commitLease(clientKey{iface: "fxp0", family: AFInet}, lease, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease: %v", err)
	}

	var addrChanges, gwChanges atomic.Int32
	m2 := NewManagerForTestingWithHooks(nil, func() { gwChanges.Add(1) })
	m2.SetStateDirForTesting(dir)
	m2.onAddressChange = func() { addrChanges.Add(1) }
	m2.v4opts["fxp0"] = &DHCPv4Options{}
	// Never-firing T1 wait models sleeping ~30 min until renewal.
	m2.afterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if !m2.Start(ctx, "fxp0", AFInet) {
		t.Fatal("Start refused")
	}
	defer func() {
		m2.Quiesce()
		m2.StopAll()
	}()

	waitAtomicAtLeast18989(t, &gwChanges, 1, "onGatewayChange")
	waitAtomicAtLeast18989(t, &addrChanges, 1, "onAddressChange")
}

func TestStartBackstopReadoptionNotifiesRecompileAndGatewayV6_18989(t *testing.T) {
	restore := SetRecompileDebounceForTesting(10 * time.Millisecond)
	defer restore()

	dir := t.TempDir()
	hw, _ := net.ParseMAC("02:00:00:0a:0b:0c")
	serverDUID := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: hw}
	lease := &Lease{
		Interface:    "fxp0",
		Family:       AFInet6,
		Address:      netip.MustParsePrefix("2001:db8::50/128"),
		Gateway:      netip.MustParseAddr("fe80::1"),
		LeaseTime:    time.Hour,
		Obtained:     time.Now(),
		v6ServerDUID: serverDUID,
	}
	pds := []DelegatedPrefix{{
		Interface:         "fxp0",
		Prefix:            netip.MustParsePrefix("2001:db8:1000::/48"),
		PreferredLifetime: 30 * time.Minute,
		ValidLifetime:     time.Hour,
		Obtained:          time.Now(),
	}}
	m1 := persistTestManager(t, dir)
	if err := m1.commitLease(clientKey{iface: "fxp0", family: AFInet6}, lease, nil, pds, nil, true); err != nil {
		t.Fatalf("commitLease: %v", err)
	}

	var addrChanges, gwChanges atomic.Int32
	m2 := NewManagerForTestingWithHooks(nil, func() { gwChanges.Add(1) })
	m2.SetStateDirForTesting(dir)
	m2.onAddressChange = func() { addrChanges.Add(1) }
	m2.v6opts["fxp0"] = &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}}
	m2.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
	m2.afterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }
	m2.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if !m2.Start(ctx, "fxp0", AFInet6) {
		t.Fatal("Start refused")
	}
	defer func() {
		m2.Quiesce()
		m2.StopAll()
	}()

	waitAtomicAtLeast18989(t, &gwChanges, 1, "onGatewayChange")
	waitAtomicAtLeast18989(t, &addrChanges, 1, "onAddressChange")
}

func TestStartAfterAdoptPersistedLeasesSkipsDuplicateRecompile_18989(t *testing.T) {
	restore := SetRecompileDebounceForTesting(10 * time.Millisecond)
	defer restore()

	dir := t.TempDir()
	lease := &Lease{
		Interface: "fxp0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.50/24"),
		Gateway:   netip.MustParseAddr("192.0.2.1"),
		LeaseTime: time.Hour,
		Obtained:  time.Now(),
		serverID:  netip.MustParseAddr("192.0.2.1"),
	}
	m1 := persistTestManager(t, dir)
	if err := m1.commitLease(clientKey{iface: "fxp0", family: AFInet}, lease, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease: %v", err)
	}

	var addrChanges, gwChanges atomic.Int32
	m2 := NewManagerForTestingWithHooks(nil, func() { gwChanges.Add(1) })
	m2.SetStateDirForTesting(dir)
	m2.onAddressChange = func() { addrChanges.Add(1) }
	m2.v4opts["fxp0"] = &DHCPv4Options{}
	m2.afterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

	// Startup apply adopts persisted leases before applyMgmtVRFRoutes.
	m2.AdoptPersistedLeases([]ClientSpec{{Iface: "fxp0", Family: AFInet}})
	if gwChanges.Load() != 1 {
		t.Fatalf("AdoptPersistedLeases onGatewayChange = %d, want 1", gwChanges.Load())
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if !m2.Start(ctx, "fxp0", AFInet) {
		t.Fatal("Start refused")
	}
	defer func() {
		m2.Quiesce()
		m2.StopAll()
	}()

	// Wait comfortably past the 10ms debounce: Start must NOT trigger a
	// redundant post-boot recompile or duplicate gateway notification when
	// AdoptPersistedLeases already adopted.
	time.Sleep(60 * time.Millisecond)
	if addrChanges.Load() != 0 {
		t.Fatalf("onAddressChange = %d after AdoptPersistedLeases + Start, want 0", addrChanges.Load())
	}
	if gwChanges.Load() != 1 {
		t.Fatalf("onGatewayChange = %d after AdoptPersistedLeases + Start, want 1 (no duplicate)", gwChanges.Load())
	}
}

// #18989 (review finding 2): removing a client from config (Reconcile(nil))
// while Start() has released m.mu for loadVerifiedPersistedLease must never
// leak or publish the persisted lease into m.leases / m.delegatedPDs.
func TestStartConcurrentRemovalDuringAdoptionNeverLeaksLease_18989(t *testing.T) {
	restore := SetRecompileDebounceForTesting(10 * time.Millisecond)
	defer restore()

	dir := t.TempDir()
	lease := &Lease{
		Interface: "fxp0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.50/24"),
		Gateway:   netip.MustParseAddr("192.0.2.1"),
		LeaseTime: time.Hour,
		Obtained:  time.Now(),
		serverID:  netip.MustParseAddr("192.0.2.1"),
	}
	m1 := persistTestManager(t, dir)
	if err := m1.commitLease(clientKey{iface: "fxp0", family: AFInet}, lease, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease: %v", err)
	}

	var addrChanges, gwChanges atomic.Int32
	m2 := NewManagerForTestingWithHooks(func(ctx context.Context, _ string, _ AddressFamily) {
		<-ctx.Done()
	}, func() { gwChanges.Add(1) })
	m2.SetStateDirForTesting(dir)
	m2.onAddressChange = func() { addrChanges.Add(1) }
	m2.v4opts["fxp0"] = &DHCPv4Options{}

	inAdopt := make(chan struct{})
	releaseAdopt := make(chan struct{})
	m2.SetKernelHasAddressForTesting(func(string, *Lease) bool {
		close(inAdopt)
		<-releaseAdopt
		return true
	})

	startResult := make(chan bool, 1)
	go func() {
		startResult <- m2.Start(context.Background(), "fxp0", AFInet)
	}()

	<-inAdopt
	// Concurrently remove fxp0 from desired config while Start is mid-adoption.
	m2.Reconcile(nil)
	// Lease map must never observe a transient publication during adoption I/O.
	if got := m2.Leases(); len(got) != 0 {
		t.Fatalf("lease transiently leaked during adoption I/O: %+v", got)
	}
	close(releaseAdopt)

	if started := <-startResult; started {
		m2.StopAll()
		t.Fatal("Start must refuse to register a client removed during adoption I/O")
	}
	defer func() {
		m2.Quiesce()
		m2.StopAll()
	}()

	time.Sleep(40 * time.Millisecond)
	if got := m2.Leases(); len(got) != 0 {
		t.Fatalf("removed client's persisted lease leaked into m.leases: %+v", got)
	}
	if handles := m2.RunningClientHandlesForTesting(); len(handles) != 0 {
		t.Fatalf("removed client registered in m.clients: %v", handles)
	}
	if gwChanges.Load() != 0 || addrChanges.Load() != 0 {
		t.Fatalf("removed client fired notifications: gw=%d addr=%d, want 0/0", gwChanges.Load(), addrChanges.Load())
	}
}

// #18989 (review finding 2): a newer lease installed while Start() is running
// loadVerifiedPersistedLease outside m.mu must NEVER be clobbered by the older
// persisted lease, and Start() must not emit a spurious adoption notification.
func TestStartConcurrentLeaseInstallDuringAdoptionNeverClobbers_18989(t *testing.T) {
	restore := SetRecompileDebounceForTesting(10 * time.Millisecond)
	defer restore()

	dir := t.TempDir()
	older := &Lease{
		Interface: "fxp0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.50/24"),
		Gateway:   netip.MustParseAddr("192.0.2.1"),
		LeaseTime: time.Hour,
		Obtained:  time.Now().Add(-5 * time.Minute),
		serverID:  netip.MustParseAddr("192.0.2.1"),
	}
	m1 := persistTestManager(t, dir)
	if err := m1.commitLease(clientKey{iface: "fxp0", family: AFInet}, older, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease: %v", err)
	}

	var addrChanges, gwChanges atomic.Int32
	m2 := NewManagerForTestingWithHooks(func(ctx context.Context, _ string, _ AddressFamily) {
		<-ctx.Done()
	}, func() { gwChanges.Add(1) })
	m2.SetStateDirForTesting(dir)
	m2.onAddressChange = func() { addrChanges.Add(1) }
	m2.v4opts["fxp0"] = &DHCPv4Options{}

	inAdopt := make(chan struct{})
	releaseAdopt := make(chan struct{})
	m2.SetKernelHasAddressForTesting(func(string, *Lease) bool {
		close(inAdopt)
		<-releaseAdopt
		return true
	})

	startResult := make(chan bool, 1)
	go func() {
		startResult <- m2.Start(context.Background(), "fxp0", AFInet)
	}()

	<-inAdopt
	newer := &Lease{
		Interface: "fxp0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.99/24"),
		Gateway:   netip.MustParseAddr("192.0.2.254"),
		LeaseTime: time.Hour,
		Obtained:  time.Now(),
		serverID:  netip.MustParseAddr("192.0.2.254"),
	}
	m2.SeedLeaseForTesting("fxp0", AFInet, newer)
	close(releaseAdopt)

	if started := <-startResult; !started {
		t.Fatal("Start refused despite desired option state")
	}
	defer func() {
		m2.Quiesce()
		m2.StopAll()
	}()

	got := m2.LeaseFor("fxp0", AFInet)
	if got == nil || got.Address != newer.Address || got.Gateway != newer.Gateway {
		t.Fatalf("concurrent lease was clobbered by persisted lease: got %+v, want %+v", got, newer)
	}
	time.Sleep(40 * time.Millisecond)
	if gwChanges.Load() != 0 || addrChanges.Load() != 0 {
		t.Fatalf("Start fired adoption notifications despite existing lease: gw=%d addr=%d, want 0/0",
			gwChanges.Load(), addrChanges.Load())
	}
}

// #18989 (review finding 1): defensive orphan pruning in Reconcile(nil) must
// remove leases, delegated PDs, staged RA options, and persisted files for
// keys adopted by AdoptPersistedLeases that never had a client started.
func TestReconcilePrunesOrphanAdoptedLeaseAndPD_18989(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	v4 := &Lease{
		Interface: "fxp0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.50/24"),
		Gateway:   netip.MustParseAddr("192.0.2.1"),
		LeaseTime: time.Hour,
		Obtained:  now.Add(-time.Minute),
	}
	v6 := &Lease{
		Interface: "ge-0-0-3",
		Family:    AFInet6,
		Address:   netip.MustParsePrefix("2001:db8::50/128"),
		LeaseTime: time.Hour,
		Obtained:  now.Add(-time.Minute),
	}
	pds := []DelegatedPrefix{{
		Interface:         "ge-0-0-3",
		Prefix:            netip.MustParsePrefix("2001:db8:1000::/48"),
		PreferredLifetime: 30 * time.Minute,
		ValidLifetime:     time.Hour,
		Obtained:          now.Add(-time.Minute),
	}}
	m1 := persistTestManager(t, dir)
	if err := m1.commitLease(clientKey{iface: "fxp0", family: AFInet}, v4, nil, nil, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := m1.commitLease(clientKey{iface: "ge-0-0-3", family: AFInet6}, v6, nil, pds, nil, true); err != nil {
		t.Fatal(err)
	}

	var gwChanges atomic.Int32
	m2 := NewManagerForTestingWithHooks(nil, func() { gwChanges.Add(1) })
	m2.SetStateDirForTesting(dir)
	disarmRecompile(m2)
	m2.AdoptPersistedLeases([]ClientSpec{
		{Iface: "fxp0", Family: AFInet},
		{Iface: "ge-0-0-3", Family: AFInet6, V6: &DHCPv6Options{RAIface: "lan0", PDSubLen: 64}},
	})
	if len(m2.Leases()) != 2 || len(m2.DelegatedPrefixesForRA()) != 1 {
		t.Fatalf("precondition: leases=%d raPDs=%d, want 2/1", len(m2.Leases()), len(m2.DelegatedPrefixesForRA()))
	}
	gwBefore := gwChanges.Load()

	// No client was ever started; Reconcile(nil) must still prune everything.
	m2.Reconcile(nil)

	if got := m2.Leases(); len(got) != 0 {
		t.Fatalf("orphan leases survived Reconcile(nil): %+v", got)
	}
	if got := m2.DelegatedPrefixes(); len(got) != 0 {
		t.Fatalf("orphan PDs survived Reconcile(nil): %+v", got)
	}
	if got := m2.DelegatedPrefixesForRA(); len(got) != 0 {
		t.Fatalf("orphan RA PDs survived Reconcile(nil): %+v", got)
	}
	if gwChanges.Load() <= gwBefore {
		t.Fatalf("Reconcile(nil) pruning gateway-bearing orphan lease must fire onGatewayChange (before=%d after=%d)",
			gwBefore, gwChanges.Load())
	}
	for _, fname := range []string{"dhcp-lease-fxp0-v4", "dhcp-lease-ge-0-0-3-v6"} {
		if _, err := os.Stat(filepath.Join(dir, fname)); !os.IsNotExist(err) {
			t.Fatalf("persisted file %s survived orphan prune, stat err=%v", fname, err)
		}
	}
}
