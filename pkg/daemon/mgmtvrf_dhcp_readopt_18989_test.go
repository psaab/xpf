package daemon

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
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

	origNFT := nftInstallerImpl
	nftInstallerImpl = &fakeNftInstaller{}
	t.Cleanup(func() { nftInstallerImpl = origNFT })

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

// #18989 (review finding 1): if an initial apply adopts a persisted lease and
// then aborts before reconcileDHCPClients/Start registers a client in
// m.clients, a subsequent commit that removes DHCP from that interface MUST
// prune the orphan lease BEFORE applyMgmtVRFRoutes runs and withdraw the stale
// table-999 route (#5108/#5867).
func TestApplyConfigLocked_AbortedFirstApplyThenRemovedMgmtDHCPPrunesOrphanLease_18989(t *testing.T) {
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

	cfgWithDHCP := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name:  "fxp0",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, DHCP: true}},
				},
			},
		},
	}
	cfgWithoutDHCP := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name:  "fxp0",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"192.0.2.50/24"}}},
				},
			},
		},
	}

	mgmtFake := &fakeMgmtProgrammer{
		links: map[string]int{"fxp0": 2},
		v4:    []netlink.Route{staleDefaultV4("192.0.2.1", 2)},
	}

	d := setupReadoptApplyFixture18989(t, stateDir, mgmtFake)

	// Force apply 1 to abort at applyDataplaneAndHACore AFTER
	// adoptPersistedDHCPLeases ran and BEFORE reconcileDHCPClients starts any
	// DHCP client.
	d.setDataplane(&runtimeOnlyApplyTestDP{applyErr: dpuserspace.ErrPolicySchedulerProtocolIncompatible})
	if err := d.applyConfigLocked(context.Background(), cfgWithDHCP); err == nil {
		t.Fatal("precondition: first apply should abort on protocol-gate error")
	}
	if got := d.dhcp.Leases(); len(got) != 1 {
		t.Fatalf("precondition: expected 1 orphan adopted lease after aborted apply, got %d", len(got))
	}
	if handles := d.dhcp.RunningClientHandlesForTesting(); len(handles) != 0 {
		t.Fatalf("precondition: expected 0 running clients after aborted apply, got %v", handles)
	}

	// Apply 2 succeeds with DHCP removed from fxp0: orphan lease must be
	// pruned BEFORE applyMgmtVRFRoutes so table 999 withdraws immediately.
	d.setDataplane(&runtimeOnlyApplyTestDP{})
	if err := d.applyConfigLocked(context.Background(), cfgWithoutDHCP); err != nil {
		t.Fatalf("second applyConfigLocked: %v", err)
	}

	if got := d.dhcp.Leases(); len(got) != 0 {
		t.Fatalf("orphan adopted lease survived DHCP removal after aborted apply: %+v", got)
	}
	if len(mgmtFake.v4) != 0 {
		t.Fatalf("stale RTPROT_DHCP route survived after orphan lease should have been pruned: %+v", mgmtFake.v4)
	}
	if len(mgmtFake.deleted) != 1 || mgmtFake.deleted[0] != "0.0.0.0/0" {
		t.Fatalf("want stale 0.0.0.0/0 withdrawn after orphan prune, got deleted=%v", mgmtFake.deleted)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "dhcp-lease-fxp0-v4")); !os.IsNotExist(err) {
		t.Fatalf("persisted lease file survived orphan prune, stat err=%v", err)
	}
}

// #18989 (review finding 3): on startup, buildRAConfigs runs inside
// applyServicesReconcile BEFORE reconcileDHCPClients populates m.v6opts.
// adoptPersistedDHCPLeases must stage the DHCPv6 RA/PD metadata (RAIface,
// PDSubLen, PinnedPrefixes) so DelegatedPrefixesForRA and PinnedPrefixesForRA
// expose re-adopted IA_PD prefixes on the primary startup apply without
// overloading m.v6opts (Reconcile/Start's desired-client guard).
func TestApplyConfigLocked_PrimaryPathReadoptsDHCPv6PDForRA_18989(t *testing.T) {
	stateDir := t.TempDir()
	now := time.Now()
	prior := dhcp.NewManagerForTesting(nil)
	prior.SetStateDirForTesting(stateDir)
	prior.Quiesce()
	v6Lease := &dhcp.Lease{
		Interface: "ge-0-0-3",
		Family:    dhcp.AFInet6,
		Address:   netip.MustParsePrefix("2001:db8::50/128"),
		LeaseTime: time.Hour,
		Obtained:  now.Add(-time.Minute),
	}
	pds := []dhcp.DelegatedPrefix{{
		Interface:         "ge-0-0-3",
		Prefix:            netip.MustParsePrefix("2001:db8:1000::/48"),
		PreferredLifetime: 30 * time.Minute,
		ValidLifetime:     time.Hour,
		Obtained:          now.Add(-time.Minute),
		Pinned:            true,
	}}
	if err := prior.CommitLeaseWithPDsForTesting("ge-0-0-3", v6Lease, nil, pds, nil); err != nil {
		t.Fatalf("persist v6 PD lease: %v", err)
	}

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/3": {
					Name: "ge-0/0/3",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number: 0,
							DHCPv6: true,
							DHCPv6Client: &config.DHCPv6ClientConfig{
								ClientType:                 "stateful",
								ClientIATypes:              []string{"ia-na", "ia-pd"},
								UpdateRAInterface:          "lan0",
								PrefixDelegatingSubPrefLen: 64,
								PinnedPrefixes:             []string{"2001:db8:1000::/48"},
							},
						},
					},
				},
			},
		},
	}

	dhcpMgr := dhcp.NewManagerForTesting(func(ctx context.Context, _ string, _ dhcp.AddressFamily) {
		<-ctx.Done()
	})
	dhcpMgr.SetStateDirForTesting(stateDir)
	t.Cleanup(func() { dhcpMgr.StopAll() })
	d := &Daemon{dhcp: dhcpMgr}

	// Step 1: pre-route adoption runs before buildRAConfigs and before
	// reconcileDHCPClients.
	d.adoptPersistedDHCPLeases(cfg)

	if d.dhcp.HasOptionStateForTesting("ge-0-0-3", dhcp.AFInet6) {
		t.Fatal("adoptPersistedDHCPLeases must not populate m.v6opts directly (Start/Renew membership guard)")
	}

	assertRAPrefixAndPin := func(phase string) {
		t.Helper()
		ras := d.buildRAConfigs(cfg)
		if len(ras) != 1 || ras[0].Interface != "lan0" {
			t.Fatalf("%s: buildRAConfigs = %+v, want 1 RA config for lan0", phase, ras)
		}
		if len(ras[0].Prefixes) != 1 || ras[0].Prefixes[0].Prefix != "2001:db8:1000::/64" {
			t.Fatalf("%s: RA prefixes = %+v, want [2001:db8:1000::/64]", phase, ras[0].Prefixes)
		}
		if len(ras[0].PinnedPrefixes) != 1 || ras[0].PinnedPrefixes[0] != "2001:db8:1000::/48" {
			t.Fatalf("%s: RA pinned prefixes = %+v, want [2001:db8:1000::/48]", phase, ras[0].PinnedPrefixes)
		}
	}

	// Pre-Reconcile (the startup buildRAConfigs slot at daemon_apply_routing.go:37).
	assertRAPrefixAndPin("pre-Reconcile")

	// Post-Reconcile (daemon_apply_routing.go:194): m.v6opts is now authoritative
	// and RA projection stays identical.
	d.reconcileDHCPClients(cfg)
	if !d.dhcp.HasOptionStateForTesting("ge-0-0-3", dhcp.AFInet6) {
		t.Fatal("reconcileDHCPClients must populate m.v6opts")
	}
	assertRAPrefixAndPin("post-Reconcile")
}

// #18989 (seat-3 item 4): switching a running management-VRF interface (fxp0)
// from DHCP to static in a day-2 commit (Apply 2) MUST withdraw the stale
// RTPROT_DHCP default route from table 999 synchronously before Apply 2
// returns, rather than leaving it live until the 2 s debounced
// onDHCPAddressChange callback fires.
func TestApplyConfigLocked_RunningMgmtDHCPToStaticWithdrawsTable999RouteSynchronously_18989(t *testing.T) {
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

	cfgDHCP := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name:  "fxp0",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, DHCP: true}},
				},
			},
		},
	}
	cfgStatic := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fxp0": {
					Name:  "fxp0",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"192.0.2.50/24"}}},
				},
			},
		},
	}

	mgmtFake := &fakeMgmtProgrammer{
		links: map[string]int{"fxp0": 2},
		v4:    []netlink.Route{staleDefaultV4("192.0.2.1", 2)},
	}

	d := setupReadoptApplyFixture18989(t, stateDir, mgmtFake)

	// Apply 1: fxp0 DHCP re-adopted and client started; table-999 route kept.
	if err := d.applyConfigLocked(context.Background(), cfgDHCP); err != nil {
		t.Fatalf("apply 1 (DHCP): %v", err)
	}
	if len(mgmtFake.v4) != 1 || len(mgmtFake.deleted) != 0 {
		t.Fatalf("after apply 1: v4=%+v deleted=%v, want 1 route and 0 deletes", mgmtFake.v4, mgmtFake.deleted)
	}
	if handles := d.dhcp.RunningClientHandlesForTesting(); handles["fxp0/4"] == nil {
		t.Fatalf("precondition: fxp0/4 client not running after apply 1: %v", handles)
	}

	// Apply 2: fxp0 switches from DHCP to static. Even without waiting for any
	// debounced callback, table 999 must be cleaned up before apply 2 returns.
	if err := d.applyConfigLocked(context.Background(), cfgStatic); err != nil {
		t.Fatalf("apply 2 (static): %v", err)
	}
	if len(d.dhcp.Leases()) != 0 {
		t.Fatalf("fxp0 DHCP lease survived switch to static: %+v", d.dhcp.Leases())
	}
	if len(mgmtFake.v4) != 0 {
		t.Fatalf("stale RTPROT_DHCP route remained in table 999 when apply 2 returned: %+v", mgmtFake.v4)
	}
	if len(mgmtFake.deleted) != 1 || mgmtFake.deleted[0] != "0.0.0.0/0" {
		t.Fatalf("want synchronous withdrawal of 0.0.0.0/0 on DHCP->static apply, got deleted=%v", mgmtFake.deleted)
	}
}
