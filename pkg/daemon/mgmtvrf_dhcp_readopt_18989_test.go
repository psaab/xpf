package daemon

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/routing"
)

// #18989: on every xpfd restart / rolling upgrade, applyConfigLocked ran
// applyMgmtVRFRoutes (which calls reconcileMgmtVRFRouteDeletes) BEFORE
// reconcileDHCPClients called AdoptPersistedLeases. With d.dhcp.Leases() still
// empty, applyMgmtVRFRoutes deleted the existing RTPROT_DHCP default route(s)
// from table 999 (vrf-mgmt). ~1.2 s later reconcileDHCPClients re-adopted the
// persisted lease and resumed directly in the T1 renewal cycle without
// reinstalling the withdrawn route, stranding vrf-mgmt (and chrony NTP) for up
// to T1 (~30 min).
//
// Adopting persisted leases in applyConfigLocked BEFORE applyMgmtVRFRoutes
// preserves table-999 routes with zero blackhole window while still withdrawing
// stale RTPROT_DHCP routes whenever DHCP is removed from config or the
// persisted lease is expired (#5108 / #5867).

func setupReadoptApplyFixture18989(t *testing.T, stateDir string, mgmtFake *fakeMgmtProgrammer) *Daemon {
	t.Helper()

	f := newCredentialTailFixture6790(t)
	withRedirectSysctlRoot(t, "0")

	origICMP := icmpv6RatelimitPath
	icmpv6RatelimitPath = t.TempDir() + "/ratelimit"
	t.Cleanup(func() { icmpv6RatelimitPath = origICMP })

	origSysNet := sysClassNetRoot
	sysClassNetRoot = t.TempDir()
	t.Cleanup(func() { sysClassNetRoot = origSysNet })

	origNFT := nftInstaller
	nftInstaller = &fakeNftInstaller{}
	t.Cleanup(func() { nftInstaller = origNFT })

	d := f.d
	d.opts.NoDataplane = false
	d.earlyInputHandoffDone.Store(true)

	linkOps := newReconcileFakeLinkOps()
	linkOps.links["fxp0"] = &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "fxp0", Index: 2}}
	d.routing = routing.NewManagerWithLinkTermAndRuleOpsForTest(linkOps, &startupTerminator10421{}, startupRuleOps10421{})

	dhcpMgr := dhcp.NewManagerForTesting(func(ctx context.Context, _ string, _ dhcp.AddressFamily) {
		<-ctx.Done()
	})
	dhcpMgr.SetStateDirForTesting(stateDir)
	d.dhcp = dhcpMgr
	t.Cleanup(func() { dhcpMgr.StopAll() })

	prevRoutes, prevDNS := mgmtVRFRoutesApplyFn, mgmtDNSRulesApplyFn
	mgmtVRFRoutesApplyFn = func(d *Daemon, _ mgmtRouteProgrammer, leases []*dhcp.Lease) error {
		return d.applyMgmtVRFRoutesTo(mgmtFake, leases, d.mgmtVRFIfaceSet())
	}
	mgmtDNSRulesApplyFn = func(*Daemon, []*dhcp.Lease, *config.Config) error { return nil }
	t.Cleanup(func() { mgmtVRFRoutesApplyFn, mgmtDNSRulesApplyFn = prevRoutes, prevDNS })

	return d
}

func persistMgmtLeases18989(t *testing.T, stateDir string, v4, v6 *dhcp.Lease) {
	t.Helper()
	prior := dhcp.NewManagerForTesting(nil)
	prior.SetStateDirForTesting(stateDir)
	prior.Quiesce()
	if v4 != nil {
		if err := prior.CommitLeaseForTesting(v4.Interface, dhcp.AFInet, v4, nil); err != nil {
			t.Fatalf("persist v4 lease: %v", err)
		}
	}
	if v6 != nil {
		if err := prior.CommitLeaseForTesting(v6.Interface, dhcp.AFInet6, v6, nil); err != nil {
			t.Fatalf("persist v6 lease: %v", err)
		}
	}
}

func TestApplyConfigLocked_ReadoptsPersistedMgmtLeaseBeforeRouteReconcile_18989(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now()
	persistMgmtLeases18989(t, stateDir,
		&dhcp.Lease{
			Interface: "fxp0",
			Family:    dhcp.AFInet,
			Address:   netip.MustParsePrefix("192.0.2.50/24"),
			Gateway:   netip.MustParseAddr("192.0.2.1"),
			LeaseTime: time.Hour,
			Obtained:  now.Add(-time.Minute),
		},
		&dhcp.Lease{
			Interface: "fxp0",
			Family:    dhcp.AFInet6,
			Address:   netip.MustParsePrefix("2001:db8::50/128"),
			Gateway:   netip.MustParseAddr("fe80::1"),
			LeaseTime: time.Hour,
			Obtained:  now.Add(-time.Minute),
		},
	)

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number: 0,
							DHCP:   true,
							DHCPv6: true,
							DHCPv6Client: &config.DHCPv6ClientConfig{
								ClientType:    "stateful",
								ClientIATypes: []string{"ia-na"},
							},
						},
					},
				},
			},
		},
	}

	mgmtFake := &fakeMgmtProgrammer{
		links: map[string]int{"fxp0": 2},
		v4:    []netlink.Route{staleDefaultV4("192.0.2.1", 2)},
		v6: []netlink.Route{{
			Dst:       nil,
			Gw:        net.ParseIP("fe80::1"),
			LinkIndex: 2,
			Table:     mgmtVRFTableID,
			Protocol:  unix.RTPROT_DHCP,
			Family:    netlink.FAMILY_V6,
		}},
	}

	d := setupReadoptApplyFixture18989(t, stateDir, mgmtFake)

	if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
		t.Fatalf("applyConfigLocked: %v", err)
	}

	if len(mgmtFake.deleted) != 0 {
		t.Fatalf("startup apply withdrew persisted mgmt VRF DHCP route(s) %v — blackhole regression (#18989)", mgmtFake.deleted)
	}
	if len(mgmtFake.v4) != 1 || mgmtFake.v4[0].Gw.String() != "192.0.2.1" || mgmtFake.v4[0].LinkIndex != 2 {
		t.Fatalf("table-999 v4 default route lost or altered: %+v", mgmtFake.v4)
	}
	if len(mgmtFake.v6) != 1 || mgmtFake.v6[0].Gw.String() != "fe80::1" || mgmtFake.v6[0].LinkIndex != 2 {
		t.Fatalf("table-999 v6 default route lost or altered: %+v", mgmtFake.v6)
	}
	if got := d.dhcp.Leases(); len(got) != 2 {
		t.Fatalf("d.dhcp.Leases() = %d, want 2 (v4 + v6 re-adopted)", len(got))
	}
	handles := d.dhcp.RunningClientHandlesForTesting()
	if handles["fxp0/4"] == nil || handles["fxp0/6"] == nil {
		t.Fatalf("DHCP clients not running after apply: %v", handles)
	}
}

func TestApplyConfigLocked_RemovedMgmtDHCPStillWithdrawsTable999Route_18989(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now()
	persistMgmtLeases18989(t, stateDir,
		&dhcp.Lease{
			Interface: "fxp0",
			Family:    dhcp.AFInet,
			Address:   netip.MustParsePrefix("192.0.2.50/24"),
			Gateway:   netip.MustParseAddr("192.0.2.1"),
			LeaseTime: time.Hour,
			Obtained:  now.Add(-time.Minute),
		},
		nil,
	)

	// DHCP has been removed from fxp0 in config: the persisted lease on disk
	// must NOT be adopted, and the stale table-999 RTPROT_DHCP route MUST be
	// withdrawn (#5108 / #5867).
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"192.0.2.50/24"}},
					},
				},
			},
		},
	}

	mgmtFake := &fakeMgmtProgrammer{
		links: map[string]int{"fxp0": 2},
		v4:    []netlink.Route{staleDefaultV4("192.0.2.1", 2)},
	}

	d := setupReadoptApplyFixture18989(t, stateDir, mgmtFake)

	if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
		t.Fatalf("applyConfigLocked: %v", err)
	}

	if len(mgmtFake.v4) != 0 {
		t.Fatalf("stale RTPROT_DHCP default route survived DHCP removal: %+v", mgmtFake.v4)
	}
	if len(mgmtFake.deleted) != 1 || mgmtFake.deleted[0] != "0.0.0.0/0" {
		t.Fatalf("want stale 0.0.0.0/0 withdrawn on DHCP removal, got deleted=%v", mgmtFake.deleted)
	}
	if got := d.dhcp.Leases(); len(got) != 0 {
		t.Fatalf("persisted lease adopted despite DHCP removed from config: %+v", got)
	}
}

func TestApplyConfigLocked_ExpiredPersistedMgmtLeaseStillWithdrawsTable999Route_18989(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now()
	persistMgmtLeases18989(t, stateDir,
		&dhcp.Lease{
			Interface: "fxp0",
			Family:    dhcp.AFInet,
			Address:   netip.MustParsePrefix("192.0.2.50/24"),
			Gateway:   netip.MustParseAddr("192.0.2.1"),
			LeaseTime: time.Hour,
			Obtained:  now.Add(-2 * time.Hour), // expired
		},
		nil,
	)

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true},
					},
				},
			},
		},
	}

	mgmtFake := &fakeMgmtProgrammer{
		links: map[string]int{"fxp0": 2},
		v4:    []netlink.Route{staleDefaultV4("192.0.2.1", 2)},
	}

	d := setupReadoptApplyFixture18989(t, stateDir, mgmtFake)

	if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
		t.Fatalf("applyConfigLocked: %v", err)
	}

	if len(mgmtFake.v4) != 0 {
		t.Fatalf("stale RTPROT_DHCP default route survived with expired persisted lease: %+v", mgmtFake.v4)
	}
	if len(mgmtFake.deleted) != 1 || mgmtFake.deleted[0] != "0.0.0.0/0" {
		t.Fatalf("want stale 0.0.0.0/0 withdrawn for expired lease, got deleted=%v", mgmtFake.deleted)
	}
	if got := d.dhcp.Leases(); len(got) != 0 {
		t.Fatalf("expired persisted lease must not be adopted: %+v", got)
	}
}
