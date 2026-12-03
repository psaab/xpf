package dhcp

import (
	"context"
	"net"
	"net/netip"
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
	// redundant post-boot recompile when AdoptPersistedLeases already adopted.
	time.Sleep(60 * time.Millisecond)
	if addrChanges.Load() != 0 {
		t.Fatalf("onAddressChange = %d after AdoptPersistedLeases + Start, want 0", addrChanges.Load())
	}
}
