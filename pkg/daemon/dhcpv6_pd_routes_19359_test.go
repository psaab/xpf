package daemon

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/vipstamp"
)

// TestDHCPv6PDInstallAndWithdrawDiscardRoute19359 verifies RFC 7084 WPD-5:
// a live DHCPv6-PD delegation must produce a blackhole/Null0 discard route for
// the entire delegated block in collectDHCPRoutes -> assembleFRRConfig, scoped
// to the WAN interface's routing instance (and excluded for mgmt VRF), and must
// withdraw cleanly when the delegation is removed or expires.
//
// FAIL-ON-REVERT: on base 3bea159582 collectDHCPRoutes reads only lease.Gateway
// and lease.ClasslessRoutes, never DelegatedPrefixes, so zero discard route is
// emitted and this test fails RED.
func TestDHCPv6PDInstallAndWithdrawDiscardRoute19359(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-ia-type ia-pd",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating sub-prefix-length 64",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
		"set interfaces ge-0/0/1 unit 0 family inet address 192.168.10.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet6",
		"set interfaces ge-0/0/2 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/2 unit 0 family inet6 dhcpv6-client client-ia-type ia-pd",
		"set interfaces ge-0/0/2 unit 0 family inet6 dhcpv6-client prefix-delegating sub-prefix-length 64",
		"set interfaces ge-0/0/2 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/3.0",
		"set interfaces ge-0/0/3 unit 0 family inet6",
		"set routing-instances isp-vrf instance-type virtual-router",
		"set routing-instances isp-vrf interface ge-0/0/2.0",
		"set routing-instances isp-vrf interface ge-0/0/3.0",
	})

	mgr := dhcp.NewManagerForTesting(nil)
	now := time.Now()
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{
		IATypes:  []string{"ia-pd"},
		PDSubLen: 64,
		RAIface:  "ge-0/0/1.0",
	})
	mgr.SetDHCPv6Options("ge-0-0-2", &dhcp.DHCPv6Options{
		IATypes:  []string{"ia-pd"},
		PDSubLen: 64,
		RAIface:  "ge-0/0/3.0",
	})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "ge-0/0/1.0", []dhcp.DelegatedPrefix{{
		Interface:         "ge-0-0-0",
		Prefix:            netip.MustParsePrefix("2600:1234:1000::/56"),
		PreferredLifetime: time.Hour,
		ValidLifetime:     2 * time.Hour,
		Obtained:          now,
	}})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-2", "ge-0/0/3.0", []dhcp.DelegatedPrefix{{
		Interface:         "ge-0-0-2",
		Prefix:            netip.MustParsePrefix("2600:1234:2000::/56"),
		PreferredLifetime: time.Hour,
		ValidLifetime:     2 * time.Hour,
		Obtained:          now,
	}})

	d := &Daemon{store: store, dhcp: mgr}
	cfg := store.ActiveConfig()

	fc := d.assembleFRRConfigForActiveConfig(cfg, nil)
	foundDefault := false
	foundVRF := false
	for _, dr := range fc.DHCPRoutes {
		if dr.Destination == "2600:1234:1000::/56" && dr.IsIPv6 && dr.Discard && dr.VRF == "" {
			foundDefault = true
		}
		if dr.Destination == "2600:1234:2000::/56" && dr.IsIPv6 && dr.Discard && dr.VRF == "isp-vrf" {
			foundVRF = true
		}
	}
	if !foundDefault {
		t.Errorf("default VRF FRR DHCPRoutes missing RFC 7084 WPD-5 discard route for 2600:1234:1000::/56; got %+v", fc.DHCPRoutes)
	}
	if !foundVRF {
		t.Errorf("isp-vrf FRR DHCPRoutes missing VRF-scoped WPD-5 discard route for 2600:1234:2000::/56; got %+v", fc.DHCPRoutes)
	}

	// Withdraw both delegated prefixes and verify both discard routes vanish.
	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-0", nil)
	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-2", nil)

	fcAfter := d.assembleFRRConfigForActiveConfig(cfg, nil)
	for _, dr := range fcAfter.DHCPRoutes {
		if dr.Destination == "2600:1234:1000::/56" || dr.Destination == "2600:1234:2000::/56" {
			t.Errorf("withdrawn PD discard route still present in FRR DHCPRoutes: %+v", dr)
		}
	}
}

// TestDHCPv6PDDiscardRouteSafetyAndMgmtExclusion19359 verifies:
//   - unpinned blocked-class (ULA / RFC 3849) or configured-overlap PDs emit
//     NO WPD-5 discard route (#10856),
//   - #12533 pinned PDs DO emit a WPD-5 discard route,
//   - management-VRF PDs are excluded from FRR collectDHCPRoutes,
//   - live PD LAN sub-prefixes feed the #10762 connected set so a learned
//     classless route inside the LAN /64 is suppressed.
func TestDHCPv6PDDiscardRouteSafetyAndMgmtExclusion19359(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set interfaces fxp0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-ia-type ia-pd",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating sub-prefix-length 64",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating pinned-prefix fd00:1234::/48",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
		"set interfaces ge-0/0/1 unit 0 family inet6",
		"set interfaces ge-0/0/2 unit 0 family inet6 address 2600:5555:0:1::1/64",
	})

	mgr := dhcp.NewManagerForTesting(nil)
	now := time.Now()
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{
		IATypes:        []string{"ia-pd"},
		PDSubLen:       64,
		RAIface:        "ge-0/0/1.0",
		PinnedPrefixes: []string{"fd00:1234::/48"},
	})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "ge-0/0/1.0", []dhcp.DelegatedPrefix{
		// Valid global unicast
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now},
		// Unpinned ULA: refused by #10856
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("fd00:9999::/48"), ValidLifetime: time.Hour, Obtained: now},
		// Unpinned overlap with ge-0/0/2's static 2600:5555:0:1::/64: refused by #10856
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:5555::/48"), ValidLifetime: time.Hour, Obtained: now},
		// #12533 pinned ULA: allowed
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("fd00:1234::/48"), ValidLifetime: time.Hour, Obtained: now, Pinned: true},
	})
	// Management VRF delegation: must be excluded from FRR
	mgr.SeedDelegatedPrefixesForRATesting("fxp0", "ge-0/0/1.0", []dhcp.DelegatedPrefix{
		{Interface: "fxp0", Prefix: netip.MustParsePrefix("2600:7777::/56"), ValidLifetime: time.Hour, Obtained: now},
	})
	// Adversarial RIO/classless route targeting inside the live LAN /64 (2600:1234:1000::/64)
	mgr.SeedLeaseForTesting("ge-0-0-0", dhcp.AFInet6, &dhcp.Lease{
		Interface: "ge-0-0-0",
		Family:    dhcp.AFInet6,
		Gateway:   netip.MustParseAddr("fe80::1"),
		ClasslessRoutes: []dhcp.LeaseRoute{
			{Destination: netip.MustParsePrefix("2600:1234:1000::/80"), Gateway: netip.MustParseAddr("fe80::1")},
		},
	})

	d := &Daemon{store: store, dhcp: mgr}
	d.publishMgmtVRFIfaces(map[string]bool{"fxp0": true})
	routes := d.collectDHCPRoutes()

	gotDiscards := map[string]bool{}
	for _, r := range routes {
		if r.Discard {
			gotDiscards[r.Destination] = true
		}
		if r.Destination == "2600:1234:1000::/80" {
			t.Errorf("classless route %s inside live PD LAN /64 was not suppressed by connected gate (#10762)", r.Destination)
		}
	}
	if !gotDiscards["2600:1234:1000::/56"] {
		t.Errorf("valid GUA PD missing WPD-5 discard route; got %v", gotDiscards)
	}
	if !gotDiscards["fd00:1234::/48"] {
		t.Errorf("#12533 pinned ULA PD missing WPD-5 discard route; got %v", gotDiscards)
	}
	for _, forbidden := range []string{"fd00:9999::/48", "2600:5555::/48", "2600:7777::/56"} {
		if gotDiscards[forbidden] {
			t.Errorf("forbidden PD %s unexpectedly emitted WPD-5 discard route", forbidden)
		}
	}
}

// fakePDKernelState simulates the kernel address table for deterministic
// non-root unit tests of reconcileDHCPv6PDAddresses.
type fakePDKernelState struct {
	links            map[string]int
	idxToName        map[int]string
	rows             []vipstamp.Row
	lifetimes        map[string][2]uint32 // "netdev|prefix" -> {valid, pref}
	addCalls         int
	addReplaceFlags  []bool
	adoptStaticCalls int
	delCalls         int
	dumpErr          error
	addErr           error
	adoptErr         error
	delErr           error
}

func newFakePDKernelState(t *testing.T, links map[string]int) (*fakePDKernelState, chan string) {
	t.Helper()
	st := &fakePDKernelState{
		links:     links,
		idxToName: make(map[int]string, len(links)),
		lifetimes: make(map[string][2]uint32),
	}
	for name, idx := range links {
		st.idxToName[idx] = name
	}

	oldDump, oldAdd, oldAdopt, oldDel := pdAddrDumpFn, pdAddrAddFn, pdAddrAdoptStaticFn, pdAddrDelFn
	oldByName, oldByIdx, oldNow := pdAddrLinkByNameFn, pdAddrLinkByIndexFn, pdAddrTimeNowFn
	oldWake := wakeInterfaceLinkSnapshotFn
	t.Cleanup(func() {
		pdAddrDumpFn, pdAddrAddFn, pdAddrAdoptStaticFn, pdAddrDelFn = oldDump, oldAdd, oldAdopt, oldDel
		pdAddrLinkByNameFn, pdAddrLinkByIndexFn, pdAddrTimeNowFn = oldByName, oldByIdx, oldNow
		wakeInterfaceLinkSnapshotFn = oldWake
	})

	pdAddrDumpFn = func() ([]vipstamp.Row, error) {
		if st.dumpErr != nil {
			return nil, st.dumpErr
		}
		return append([]vipstamp.Row(nil), st.rows...), nil
	}
	pdAddrLinkByNameFn = func(name string) (netlink.Link, error) {
		if idx, ok := st.links[name]; ok {
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: idx, Name: name}}, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	pdAddrLinkByIndexFn = func(idx int) (netlink.Link, error) {
		if name, ok := st.idxToName[idx]; ok {
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: idx, Name: name}}, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	pdAddrAddFn = func(ifindex int, p netip.Prefix, validLft, prefLft uint32, replace bool) error {
		st.addCalls++
		st.addReplaceFlags = append(st.addReplaceFlags, replace)
		if st.addErr != nil {
			return st.addErr
		}
		name := st.idxToName[ifindex]
		for i := range st.rows {
			if st.rows[i].LinkIndex == ifindex && st.rows[i].Prefix.Addr() == p.Addr() {
				if !replace {
					return syscall.EEXIST
				}
				st.rows[i].Prefix = p
				st.rows[i].Proto = vipstamp.ProtoDHCPv6PD
				st.lifetimes[name+"|"+p.String()] = [2]uint32{validLft, prefLft}
				return nil
			}
		}
		st.rows = append(st.rows, vipstamp.Row{LinkIndex: ifindex, Prefix: p, Proto: vipstamp.ProtoDHCPv6PD})
		st.lifetimes[name+"|"+p.String()] = [2]uint32{validLft, prefLft}
		return nil
	}
	pdAddrAdoptStaticFn = func(ifindex int, p netip.Prefix) error {
		st.adoptStaticCalls++
		if st.adoptErr != nil {
			return st.adoptErr
		}
		name := st.idxToName[ifindex]
		for i := range st.rows {
			if st.rows[i].LinkIndex == ifindex && st.rows[i].Prefix == p {
				st.rows[i].Proto = 0
				st.lifetimes[name+"|"+p.String()] = [2]uint32{^uint32(0), ^uint32(0)}
				return nil
			}
		}
		return syscall.ENOENT
	}
	pdAddrDelFn = func(row vipstamp.Row) error {
		st.delCalls++
		if st.delErr != nil {
			return st.delErr
		}
		kept := st.rows[:0]
		for _, r := range st.rows {
			if r.LinkIndex == row.LinkIndex && r.Prefix == row.Prefix {
				continue
			}
			kept = append(kept, r)
		}
		st.rows = kept
		return nil
	}

	wakes := make(chan string, 16)
	wakeInterfaceLinkSnapshotFn = func(_ chan string, linuxName string) {
		wakes <- linuxName
	}
	return st, wakes
}

func (st *fakePDKernelState) has(netdev, cidr string, proto uint8) bool {
	idx := st.links[netdev]
	want := netip.MustParsePrefix(cidr)
	for _, r := range st.rows {
		if r.LinkIndex == idx && r.Prefix == want && r.Proto == proto {
			return true
		}
	}
	return false
}

// TestDHCPv6PDLANAddressLifecycleAndSafety19359 tests the full PD LAN address
// lifecycle: exclusive create on install, no #10856 self-refusal, non-vacuous
// T1 renewal lifetime refresh via replace=true without snapshot wake churn,
// renumbering, withdrawal/expiry, #12533 pinned with/without static LAN
// address, disabled interface, and preservation of non-PD addresses.
func TestDHCPv6PDLANAddressLifecycleAndSafety19359(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-ia-type ia-pd",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating sub-prefix-length 64",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating pinned-prefix fd00:1234::/48",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating pinned-prefix fd00:5678::/48",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
		"set interfaces ge-0/0/1 unit 0 family inet address 192.168.10.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet6 address fd00:5678::face/64",
		"set security zones security-zone trust interfaces ge-0/0/1.0",
	})

	fk, wakes := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 10})
	// Pre-existing static and direct-VIP rows on ge-0-0-1 must never be touched.
	fk.rows = append(fk.rows,
		vipstamp.Row{LinkIndex: 10, Prefix: netip.MustParsePrefix("192.168.10.1/24"), Proto: 0},
		vipstamp.Row{LinkIndex: 10, Prefix: netip.MustParsePrefix("fd00:5678::face/64"), Proto: 0},
		vipstamp.Row{LinkIndex: 10, Prefix: netip.MustParsePrefix("2600:9999::1/64"), Proto: vipstamp.Proto},
	)

	t0 := time.Now().Add(-1800 * time.Second).Truncate(time.Second)
	pdAddrTimeNowFn = func() time.Time { return t0 }
	oldTimeNowRA := timeNowForRA
	timeNowForRA = func() time.Time { return t0 }
	t.Cleanup(func() { timeNowForRA = oldTimeNowRA })

	mgr := dhcp.NewManagerForTesting(nil)
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{
		IATypes:        []string{"ia-pd"},
		PDSubLen:       64,
		RAIface:        "ge-0/0/1.0",
		PinnedPrefixes: []string{"fd00:1234::/48", "fd00:5678::/48"},
	})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "ge-0/0/1.0", []dhcp.DelegatedPrefix{
		// Standard GUA delegation -> installs 2600:1234:1000::1/64
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), PreferredLifetime: 1800 * time.Second, ValidLifetime: 3600 * time.Second, Obtained: t0},
		// #12533 pinned ULA with NO static address on ge-0-0-1 -> installs fd00:1234::1/64
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("fd00:1234::/48"), PreferredLifetime: 1800 * time.Second, ValidLifetime: 3600 * time.Second, Obtained: t0, Pinned: true},
		// #12533 pinned ULA WITH static fd00:5678::face/64 already on ge-0-0-1 -> MUST NOT install/overwrite
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("fd00:5678::/48"), PreferredLifetime: 1800 * time.Second, ValidLifetime: 3600 * time.Second, Obtained: t0, Pinned: true},
		// Unpinned ULA -> refused by #10856
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("fd00:aaaa::/48"), PreferredLifetime: 1800 * time.Second, ValidLifetime: 3600 * time.Second, Obtained: t0},
	})

	wakeCh := make(chan string, 4)
	d := &Daemon{store: store, dhcp: mgr}
	d.interfaceLinkRefreshWake.Store(&wakeCh)
	cfg := store.ActiveConfig()

	// 1. Initial install (must use exclusive create replace=false).
	if !d.reconcileDHCPv6PDAddresses(cfg) {
		t.Fatal("initial reconcileDHCPv6PDAddresses returned converged=false")
	}
	if fk.addCalls != 2 || len(fk.addReplaceFlags) != 2 || fk.addReplaceFlags[0] || fk.addReplaceFlags[1] {
		t.Fatalf("initial adds = %d replaceFlags=%v, want 2 exclusive creates (replace=false)", fk.addCalls, fk.addReplaceFlags)
	}
	if !fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("missing installed GUA PD LAN address; rows=%+v", fk.rows)
	}
	if !fk.has("ge-0-0-1", "fd00:1234::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("missing installed pinned ULA PD LAN address; rows=%+v", fk.rows)
	}
	if fk.has("ge-0-0-1", "fd00:5678::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("pinned prefix already statically numbered on ge-0-0-1 must not install dynamic PD address")
	}
	if fk.has("ge-0-0-1", "fd00:aaaa::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("unpinned ULA must not install PD LAN address (#10856)")
	}
	if lft := fk.lifetimes["ge-0-0-1|2600:1234:1000::1/64"]; lft != [2]uint32{3600, 1800} {
		t.Fatalf("initial kernel lifetimes = %v, want [3600 1800]", lft)
	}
	select {
	case gotWake := <-wakes:
		if gotWake != "ge-0-0-1" {
			t.Fatalf("snapshot wake = %q, want ge-0-0-1", gotWake)
		}
	default:
		t.Fatal("expected interface-link snapshot refresh wake on initial PD LAN address install")
	}

	// Verify #10856 no self-refusal: buildRAConfigs still emits the PIO and
	// ProtectedPrefixes does NOT include 2600:1234:1000::/64.
	raCfgs := d.buildRAConfigs(cfg)
	foundPIO := false
	for _, rc := range raCfgs {
		if rc.Interface != "ge-0-0-1" {
			continue
		}
		for _, prot := range rc.ProtectedPrefixes {
			if prot == "2600:1234:1000::/64" || prot == "2600:1234:1000::/56" {
				t.Fatalf("PD-derived LAN address polluted ProtectedPrefixes (%s) -> #10856 self-refusal", prot)
			}
		}
		for _, pfx := range rc.Prefixes {
			if pfx.Prefix == "2600:1234:1000::/64" && pfx.OnLink && pfx.Autonomous && pfx.Delegated {
				foundPIO = true
			}
		}
	}
	if !foundPIO {
		t.Fatalf("buildRAConfigs missing delegated PIO 2600:1234:1000::/64; raCfgs=%+v", raCfgs)
	}

	// 2. Non-vacuous T1 renewal via reconcileStandaloneRAServices:
	// seed lastStandaloneRAHash from t0, renew with DISTINCT lifetimes (7200s/3600s),
	// and assert addCalls advances by +2 with replace=true and updated lifetimes.
	d.raApplyFn = func(_ []*config.RAInterfaceConfig) error { return nil }
	d.syncStandaloneRAHash(raCfgs)

	t1 := t0.Add(1800 * time.Second)
	pdAddrTimeNowFn = func() time.Time { return t1 }
	timeNowForRA = func() time.Time { return t1 }

	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), PreferredLifetime: 3600 * time.Second, ValidLifetime: 7200 * time.Second, Obtained: t1},
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("fd00:1234::/48"), PreferredLifetime: 3600 * time.Second, ValidLifetime: 7200 * time.Second, Obtained: t1, Pinned: true},
	})
	addCallsBefore := fk.addCalls
	if !d.reconcileStandaloneRAServices("pd-renewal") {
		t.Fatal("reconcileStandaloneRAServices returned false")
	}
	if fk.addCalls != addCallsBefore+2 {
		t.Fatalf("renewal addCalls = %d, want %d (+2 in-place refreshes)", fk.addCalls, addCallsBefore+2)
	}
	if !fk.addReplaceFlags[addCallsBefore] || !fk.addReplaceFlags[addCallsBefore+1] {
		t.Fatalf("renewal refreshes must use replace=true, got %v", fk.addReplaceFlags[addCallsBefore:])
	}
	if lft := fk.lifetimes["ge-0-0-1|2600:1234:1000::1/64"]; lft != [2]uint32{7200, 3600} {
		t.Fatalf("renewed kernel lifetimes = %v, want [7200 3600]", lft)
	}
	if lft := fk.lifetimes["ge-0-0-1|fd00:1234::1/64"]; lft != [2]uint32{7200, 3600} {
		t.Fatalf("renewed pinned ULA kernel lifetimes = %v, want [7200 3600]", lft)
	}
	select {
	case extraWake := <-wakes:
		t.Fatalf("unexpected snapshot wake %q on in-place lifetime refresh", extraWake)
	default:
	}

	// 3. Renumbering: old prefix replaced by 2600:1234:3000::/56.
	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:3000::/56"), PreferredLifetime: 1800 * time.Second, ValidLifetime: 3600 * time.Second, Obtained: t1},
	})
	d.reconcileDHCPv6PDAddresses(cfg)
	if fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) ||
		fk.has("ge-0-0-1", "fd00:1234::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("old PD LAN addresses survived renumbering; rows=%+v", fk.rows)
	}
	if !fk.has("ge-0-0-1", "2600:1234:3000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("new renumbered PD LAN address missing; rows=%+v", fk.rows)
	}
	<-wakes // drain wake

	// 4. Withdrawal: PD address removed, static & direct-VIP rows untouched!
	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-0", nil)
	d.reconcileDHCPv6PDAddresses(cfg)
	if fk.has("ge-0-0-1", "2600:1234:3000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("withdrawn PD LAN address not removed; rows=%+v", fk.rows)
	}
	if !fk.has("ge-0-0-1", "192.168.10.1/24", 0) ||
		!fk.has("ge-0-0-1", "fd00:5678::face/64", 0) ||
		!fk.has("ge-0-0-1", "2600:9999::1/64", vipstamp.Proto) {
		t.Fatalf("non-PD addresses were damaged during PD withdrawal; rows=%+v", fk.rows)
	}
	select {
	case gotWake := <-wakes:
		if gotWake != "ge-0-0-1" {
			t.Fatalf("withdrawal snapshot wake = %q, want ge-0-0-1", gotWake)
		}
	default:
		t.Fatal("expected snapshot wake on PD LAN address withdrawal")
	}

	// 5. Disabled interface (including slash/dash cross-spelling) must not receive PD LAN address.
	disabledStore := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0-0-1.0",
		"set interfaces ge-0/0/1 unit 0 disable",
		"set interfaces ge-0/0/1 unit 0 family inet6",
	})
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "ge-0-0-1.0"})
	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:4000::/56"), ValidLifetime: 3600 * time.Second, Obtained: t1},
	})
	d.reconcileDHCPv6PDAddresses(disabledStore.ActiveConfig())
	if fk.has("ge-0-0-1", "2600:1234:4000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatal("disabled RA unit (cross-spelled ge-0-0-1.0) must not receive PD LAN address")
	}
}

// TestDHCPv6PDForeignCollisionAndExclusiveCreate19359 pins Seat 1 finding #1:
//   - a pre-existing foreign/manual/VRRP/direct-VIP IPv6 address occupying the
//     derived LAN host IP (same or different prefixlen) MUST skip plan.Add and
//     never have its IFA_PROTO overwritten or be deleted on PD withdrawal;
//   - a racing EEXIST on exclusive create (replace=false) MUST NOT retry with
//     replace=true.
func TestDHCPv6PDForeignCollisionAndExclusiveCreate19359(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating sub-prefix-length 64",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
		"set interfaces ge-0/0/1 unit 0 family inet6",
	})
	fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 10})
	// Foreign direct-VIP /128 occupying the exact derived host address 2600:1234:1000::1.
	fk.rows = append(fk.rows,
		vipstamp.Row{LinkIndex: 10, Prefix: netip.MustParsePrefix("2600:1234:1000::1/128"), Proto: vipstamp.Proto},
	)

	now := time.Now().Truncate(time.Second)
	pdAddrTimeNowFn = func() time.Time { return now }

	mgr := dhcp.NewManagerForTesting(nil)
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "ge-0/0/1.0"})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "ge-0/0/1.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})

	d := &Daemon{store: store, dhcp: mgr}
	cfg := store.ActiveConfig()

	if !d.reconcileDHCPv6PDAddresses(cfg) {
		t.Fatal("foreign collision reconcile should preserve foreign address and return converged=true")
	}
	if fk.addCalls != 0 {
		t.Fatalf("expected 0 addCalls when foreign row already occupies target IP, got %d", fk.addCalls)
	}
	if !fk.has("ge-0-0-1", "2600:1234:1000::1/128", vipstamp.Proto) {
		t.Fatalf("foreign direct-VIP row was modified or removed; rows=%+v", fk.rows)
	}

	// Withdraw PD: foreign row must stay intact (0 deletes).
	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-0", nil)
	d.reconcileDHCPv6PDAddresses(cfg)
	if fk.delCalls != 0 || !fk.has("ge-0-0-1", "2600:1234:1000::1/128", vipstamp.Proto) {
		t.Fatalf("foreign direct-VIP row damaged on PD withdrawal: delCalls=%d rows=%+v", fk.delCalls, fk.rows)
	}

	// Racing EEXIST: clear foreign row from dump, inject EEXIST on Add -> must use replace=false and NOT overwrite.
	fk.rows = nil
	fk.addErr = syscall.EEXIST
	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:2000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})
	d.reconcileDHCPv6PDAddresses(cfg)
	if fk.addCalls != 1 || fk.addReplaceFlags[0] {
		t.Fatalf("racing EEXIST addCalls=%d replaceFlags=%v, want single exclusive create (replace=false)", fk.addCalls, fk.addReplaceFlags)
	}
}

// TestDHCPv6PDStaticTakeoverHandover19359 pins Seat 2 finding #2:
// when a live ProtoDHCPv6PD-stamped address (2600:1234:1000::1/64) is
// subsequently configured as a static IPv6 address on the same interface
// (either under #12533 pinned-prefix or while removing update-router-advertisement),
// reconcileDHCPv6PDAddresses MUST NOT delete it — it hands it over in place via
// AdoptAsStatic (IFA_PROTO=0, permanent 0xffffffff/0xffffffff lifetimes).
func TestDHCPv6PDStaticTakeoverHandover19359(t *testing.T) {
	fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 10})
	// Pre-populate a live 0xbe address with finite lifetimes.
	fk.rows = append(fk.rows,
		vipstamp.Row{LinkIndex: 10, Prefix: netip.MustParsePrefix("2600:1234:1000::1/64"), Proto: vipstamp.ProtoDHCPv6PD},
	)
	fk.lifetimes["ge-0-0-1|2600:1234:1000::1/64"] = [2]uint32{3600, 1800}

	now := time.Now().Truncate(time.Second)
	pdAddrTimeNowFn = func() time.Time { return now }

	// Case A: operator commits static 2600:1234:1000::1/64 with #12533 pinned-prefix.
	storePinned := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating sub-prefix-length 64",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating pinned-prefix 2600:1234:1000::/56",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
		"set interfaces ge-0/0/1 unit 0 family inet6 address 2600:1234:1000::1/64",
	})
	mgr := dhcp.NewManagerForTesting(nil)
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{
		IATypes:        []string{"ia-pd"},
		PDSubLen:       64,
		RAIface:        "ge-0/0/1.0",
		PinnedPrefixes: []string{"2600:1234:1000::/56"},
	})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "ge-0/0/1.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now, Pinned: true},
	})

	d := &Daemon{store: storePinned, dhcp: mgr}
	d.pdAddrActive.Store(true)
	if !d.reconcileDHCPv6PDAddresses(storePinned.ActiveConfig()) {
		t.Fatal("static takeover returned converged=false")
	}
	if fk.delCalls != 0 {
		t.Fatalf("static takeover deleted newly-configured static address! delCalls=%d", fk.delCalls)
	}
	if fk.adoptStaticCalls != 1 {
		t.Fatalf("adoptStaticCalls = %d, want 1", fk.adoptStaticCalls)
	}
	if !fk.has("ge-0-0-1", "2600:1234:1000::1/64", 0) {
		t.Fatalf("handed-over static address missing Proto=0; rows=%+v", fk.rows)
	}
	if lft := fk.lifetimes["ge-0-0-1|2600:1234:1000::1/64"]; lft != [2]uint32{^uint32(0), ^uint32(0)} {
		t.Fatalf("handed-over static lifetimes = %v, want permanent [MaxUint32 MaxUint32]", lft)
	}
}

// TestDHCPv6PDStandbyRethDoesNotAdoptStatic19359 pins Seat 1 Fold Cycle 2:
// cfg.AddressIdentitiesByNetdev() includes RethVIPsByRG() regardless of RG
// ownership. A standby node holding a stale ProtoDHCPv6PD (0xbe) row on an
// RG-scoped RETH netdev whose static VIP matches in cfg MUST delete it
// (plan.Del) rather than adopting it into a permanent IFA_PROTO=0 VIP on
// standby (which would cause HA dual-primary VIP split-brain).
func TestDHCPv6PDStandbyRethDoesNotAdoptStatic19359(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1 node 0",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster reth-count 2",
		"set chassis cluster redundancy-group 1 node 0 priority 100",
		"set chassis cluster redundancy-group 1 node 1 priority 200",
		"set interfaces ge-0/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth1 redundant-ether-options redundancy-group 1",
		"set interfaces reth1 unit 0 family inet6 address 2600:1234:1000::1/64",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating sub-prefix-length 64",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating pinned-prefix 2600:1234:1000::/56",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface reth1.0",
	})
	fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 20})
	// Stale 0xbe row on standby RETH member ge-0-0-1 matching reth1's configured static VIP.
	fk.rows = append(fk.rows,
		vipstamp.Row{LinkIndex: 20, Prefix: netip.MustParsePrefix("2600:1234:1000::1/64"), Proto: vipstamp.ProtoDHCPv6PD},
	)

	now := time.Now().Truncate(time.Second)
	pdAddrTimeNowFn = func() time.Time { return now }

	mgr := dhcp.NewManagerForTesting(nil)
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{
		IATypes:        []string{"ia-pd"},
		PDSubLen:       64,
		RAIface:        "reth1.0",
		PinnedPrefixes: []string{"2600:1234:1000::/56"},
	})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now, Pinned: true},
	})

	d := &Daemon{
		store:    store,
		dhcp:     mgr,
		rgStates: make(map[int]*rgStateMachine),
	}
	d.getOrCreateRGState(1).SetVRRP("reth1", false) // STANDBY
	d.pdAddrActive.Store(true)

	if !d.reconcileDHCPv6PDAddresses(store.ActiveConfig()) {
		t.Fatal("standby RETH reconcile returned converged=false")
	}
	if fk.adoptStaticCalls != 0 {
		t.Fatalf("standby RETH wrongly adopted 0xbe row into permanent static VIP (adoptStaticCalls=%d, want 0)", fk.adoptStaticCalls)
	}
	if fk.delCalls != 1 {
		t.Fatalf("standby RETH delCalls = %d, want 1", fk.delCalls)
	}
	if len(fk.rows) != 0 {
		t.Fatalf("standby RETH left stale address on kernel: rows=%+v", fk.rows)
	}
}

// TestDHCPv6PDTransientErrorKeepsRADigestUnlatchedAndRetries19359 pins Seat 1 &
// Seat 2 finding #3: transient netlink errors (e.g. NLM_F_DUMP_INTR or Add
// failure) MUST return converged=false and keep lastRAReconcileHash /
// lastStandaloneRAHash unlatched so the next tick retries and converges.
func TestDHCPv6PDTransientErrorKeepsRADigestUnlatchedAndRetries19359(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	oldPDNow := pdAddrTimeNowFn
	pdAddrTimeNowFn = func() time.Time { return now }
	t.Cleanup(func() { pdAddrTimeNowFn = oldPDNow })
	oldTimeNowRA := timeNowForRA
	timeNowForRA = func() time.Time { return now }
	t.Cleanup(func() { timeNowForRA = oldTimeNowRA })

	// Cluster mode: dump fails transiently on promotion -> hash unlatched -> next tick installs & latches.
	t.Run("cluster", func(t *testing.T) {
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
		})
		fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 20})
		fk.dumpErr = errors.New("simulated NLM_F_DUMP_INTR")

		mgr := dhcp.NewManagerForTesting(nil)
		mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
		mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "reth1.0", []dhcp.DelegatedPrefix{
			{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now},
		})
		d := &Daemon{
			store:     store,
			dhcp:      mgr,
			rgStates:  make(map[int]*rgStateMachine),
			raApplyFn: func(_ []*config.RAInterfaceConfig) error { return nil },
		}
		d.getOrCreateRGState(1).SetVRRP("reth1", true)

		d.reconcileClusterRAServices("promote-transient-err")
		if !d.pdAddrDirty.Load() {
			t.Fatal("pdAddrDirty stayed false despite failed PD dump; 2s tick would never retry")
		}
		if d.lastRAReconcileHash == "" {
			t.Fatal("lastRAReconcileHash stayed empty after successful RA apply; 2s tick would re-apply and log Info every tick (#20350)")
		}
		if fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
			t.Fatal("unexpected install while dump failed")
		}

		// Clear transient error -> next 2s tick retries PD via pdAddrDirty and converges.
		fk.dumpErr = nil
		d.reconcileClusterRAServices("reconcile-retry")
		if d.pdAddrDirty.Load() {
			t.Fatal("pdAddrDirty remained true after retry converged")
		}
		if !fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
			t.Fatal("retry tick did not install PD LAN address")
		}
	})

	// Standalone mode: lifetime refresh fails transiently -> returns false & leaves hash unlatched -> retry succeeds.
	t.Run("standalone", func(t *testing.T) {
		store := testStoreWithSetConfig(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
			"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
			"set interfaces ge-0/0/1 unit 0 family inet6",
		})
		fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 10})
		fk.rows = append(fk.rows, vipstamp.Row{LinkIndex: 10, Prefix: netip.MustParsePrefix("2600:1234:1000::1/64"), Proto: vipstamp.ProtoDHCPv6PD})
		fk.addErr = errors.New("simulated transient netlink error")

		mgr := dhcp.NewManagerForTesting(nil)
		mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "ge-0/0/1.0"})
		mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "ge-0/0/1.0", []dhcp.DelegatedPrefix{
			{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), PreferredLifetime: 1800 * time.Second, ValidLifetime: 3600 * time.Second, Obtained: now},
		})
		d := &Daemon{
			store:     store,
			dhcp:      mgr,
			raApplyFn: func(_ []*config.RAInterfaceConfig) error { return nil },
		}

		if d.reconcileStandaloneRAServices("pd-renewal") {
			t.Fatal("reconcileStandaloneRAServices returned true despite failed PD refresh")
		}
		if d.lastStandaloneRAHash != "" {
			t.Fatalf("lastStandaloneRAHash latched %q despite failed PD refresh", d.lastStandaloneRAHash)
		}

		fk.addErr = nil
		if !d.reconcileStandaloneRAServices("pd-renewal-retry") {
			t.Fatal("reconcileStandaloneRAServices retry returned false after transient error cleared")
		}
		if d.lastStandaloneRAHash == "" {
			t.Fatal("lastStandaloneRAHash stayed empty after retry converged")
		}
	})
}

// TestDHCPv6PDShutdownTOCTOUAndVRRPModeCleanup19359 pins Seat 1 finding #4:
//   - pre-first-reconcile shutdown (!pdAddrActive && !pdAddrBootCleaned) still
//     sweeps inherited 0xbe rows on RG RETH netdevs;
//   - VRRP-mode (!isNoRethVRRP()) HA shutdown cleans RG PD addresses;
//   - re-checking directVIPShuttingDown under pdAddrReconcileMu closes the
//     TOCTOU window against a racing reconcileDHCPv6PDAddresses.
func TestDHCPv6PDShutdownTOCTOUAndVRRPModeCleanup19359(t *testing.T) {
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
	})
	fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 20})
	// Inherited 0xbe row from a crashed prior daemon (pdAddrActive=false, pdAddrBootCleaned=false).
	fk.rows = append(fk.rows, vipstamp.Row{LinkIndex: 20, Prefix: netip.MustParsePrefix("2600:1234:1000::1/64"), Proto: vipstamp.ProtoDHCPv6PD})

	d := &Daemon{store: store}
	if d.isNoRethVRRP() {
		t.Fatal("expected VRRP mode (!isNoRethVRRP) for no-private-rg-election config")
	}
	// Pre-first-reconcile shutdown must NOT skip cleanup.
	d.removeDHCPv6PDAddressesForRG(1)
	if fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("pre-first-reconcile removeDHCPv6PDAddressesForRG(1) skipped inherited 0xbe row; rows=%+v", fk.rows)
	}

	// TOCTOU race: goroutine enters reconcileDHCPv6PDAddresses before shutdown
	// flag is set, blocks on pdAddrReconcileMu, shutdown latches while waiting ->
	// after lock release, zero adds must occur.
	now := time.Now().Truncate(time.Second)
	pdAddrTimeNowFn = func() time.Time { return now }
	mgr := dhcp.NewManagerForTesting(nil)
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.0"})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "reth1.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})
	d.dhcp = mgr
	d.rgStates = map[int]*rgStateMachine{}
	d.getOrCreateRGState(1).SetVRRP("reth1", true)

	d.pdAddrReconcileMu.Lock()
	done := make(chan struct{})
	go func() {
		d.reconcileDHCPv6PDAddresses(store.ActiveConfig())
		close(done)
	}()
	// Give goroutine time to pass the pre-lock check and park on pdAddrReconcileMu.
	time.Sleep(20 * time.Millisecond)
	d.directVIPShuttingDown.Store(true)
	d.pdAddrReconcileMu.Unlock()
	<-done

	if fk.addCalls != 0 {
		t.Fatalf("racing reconcileDHCPv6PDAddresses installed %d addresses after shutdown latched under mutex", fk.addCalls)
	}
}

// TestDHCPv6PDParentSafetyAndZeroPrefixRefusal19359 pins Seat 1 & Seat 2 finding #5:
//   - unpinned wide parent 2000::/3 (overlapping 2001:db8::/32 doc space) is
//     refused even though its first /64 (2000::/64) is clean GUA;
//   - unpinned parent 2600:5555::/48 overlapping a configured prefix on another
//     sub-/64 (2600:5555:0:1::/64) is refused even though its first /64
//     (2600:5555::/64) does not overlap;
//   - ::/0 is refused unconditionally even when pinned.
func TestDHCPv6PDParentSafetyAndZeroPrefixRefusal19359(t *testing.T) {
	protected := []netip.Prefix{netip.MustParsePrefix("2600:5555:0:1::/64")}
	wideDocParent := netip.MustParsePrefix("2000::/3")
	wideDocSub := netip.MustParsePrefix("2000::/64")
	if dhcpv6PDAllowedBySafety(wideDocParent, wideDocSub, false, nil, protected) {
		t.Fatal("unpinned wide parent 2000::/3 spanning documentation space must be refused")
	}

	overlapParent := netip.MustParsePrefix("2600:5555::/48")
	disjointFirstSub := netip.MustParsePrefix("2600:5555::/64")
	if dhcpv6PDAllowedBySafety(overlapParent, disjointFirstSub, false, nil, protected) {
		t.Fatal("unpinned parent 2600:5555::/48 overlapping configured 2600:5555:0:1::/64 must be refused even when first /64 is disjoint")
	}

	zeroPfx := netip.MustParsePrefix("::/0")
	if dhcpv6PDAllowedBySafety(zeroPfx, zeroPfx, true, []netip.Prefix{zeroPfx}, nil) {
		t.Fatal("::/0 must be refused unconditionally even with matching pin")
	}
}

// TestDHCPv6PDDedupeByNetdevAddrAndConfigTargetFilter19359 pins Seat 1 & 3 finding #7:
//   - two delegations deriving the same host IP with different prefix lengths on
//     one netdev deduplicate deterministically to the longest prefix length;
//   - removing update-router-advertisement from cfg withdraws the PD LAN address
//     on the first reconcile pass before reconcileDHCPClients runs.
func TestDHCPv6PDDedupeByNetdevAddrAndConfigTargetFilter19359(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
		"set interfaces ge-0/0/1 unit 0 family inet6",
	})
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	live := []dhcp.PDRAMapping{
		{
			DelegatedPrefix: dhcp.DelegatedPrefix{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: 2 * time.Hour, Obtained: now},
			RAIface:         "ge-0/0/1.0",
			SubPrefLen:      56,
		},
		{
			DelegatedPrefix: dhcp.DelegatedPrefix{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now},
			RAIface:         "ge-0/0/1.0",
			SubPrefLen:      64,
		},
	}
	got := desiredDHCPv6PDAddresses(store.ActiveConfig(), live, nil, nil, now)
	if len(got) != 1 || got[0].Prefix.String() != "2600:1234:1000::1/64" {
		t.Fatalf("deduped desired = %+v, want single longest-prefix 2600:1234:1000::1/64", got)
	}

	// Config with update-router-advertisement removed: desired must be empty immediately
	// even while dhcp.Manager still holds live PDs (pre-reconcileDHCPClients).
	removedStore := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/1 unit 0 family inet6",
	})
	if after := desiredDHCPv6PDAddresses(removedStore.ActiveConfig(), live, nil, nil, now); len(after) != 0 {
		t.Fatalf("after removing update-router-advertisement, desired = %+v, want empty", after)
	}
}

// TestDHCPv6PDLANAddressClusterRGOwnership19359 verifies HA failover safety:
//   - On a standby node for RG 1, a PD targeting reth1.50 (RG 1) MUST NOT
//     install an active PD LAN address on local member ge-0-0-1.50.
//   - On promotion to RG 1 active owner (via reconcileClusterRAServices),
//     ge-0-0-1.50 gains 2600:1234:1000::1/64.
//   - On demotion back to standby, ge-0-0-1.50 removes 2600:1234:1000::1/64.
//   - On cluster shutdown (directShutdownRemoveVIPs), RG 1's PD LAN address is
//     removed.
//   - Node-local ge-0-0-2 stays active regardless of RG 1 state, while peer-slot
//     ge-7-0-2 is skipped on node 0.
func TestDHCPv6PDLANAddressClusterRGOwnership19359(t *testing.T) {
	store := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1 node 0",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster reth-count 2",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth1 redundant-ether-options redundancy-group 1",
		"set interfaces reth1 vlan-tagging",
		"set interfaces reth1 unit 50 vlan-id 50",
		"set interfaces reth1 unit 50 family inet6",
		"set interfaces ge-0/0/2 unit 0 family inet6",
		"set interfaces ge-7/0/2 unit 0 family inet6",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface reth1.50",
		"set interfaces ge-0/0/3 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/3 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/2.0",
		"set interfaces ge-0/0/4 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/4 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-7/0/2.0",
	})

	fk, _ := newFakePDKernelState(t, map[string]int{
		"ge-0-0-1.50": 20,
		"ge-0-0-2":    21,
		"ge-7-0-2":    22,
	})
	now := time.Now().Truncate(time.Second)
	pdAddrTimeNowFn = func() time.Time { return now }

	mgr := dhcp.NewManagerForTesting(nil)
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "reth1.50"})
	mgr.SetDHCPv6Options("ge-0-0-3", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "ge-0/0/2.0"})
	mgr.SetDHCPv6Options("ge-0-0-4", &dhcp.DHCPv6Options{IATypes: []string{"ia-pd"}, PDSubLen: 64, RAIface: "ge-7/0/2.0"})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", "reth1.50", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-0", Prefix: netip.MustParsePrefix("2600:1234:1000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-3", "ge-0/0/2.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-3", Prefix: netip.MustParsePrefix("2600:1234:2000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-4", "ge-7/0/2.0", []dhcp.DelegatedPrefix{
		{Interface: "ge-0-0-4", Prefix: netip.MustParsePrefix("2600:1234:3000::/56"), ValidLifetime: time.Hour, Obtained: now},
	})

	d := &Daemon{
		store:     store,
		dhcp:      mgr,
		rgStates:  make(map[int]*rgStateMachine),
		raApplyFn: func(_ []*config.RAInterfaceConfig) error { return nil },
	}
	d.getOrCreateRGState(1).SetVRRP("reth1", false)
	// 1. Standby for RG 1: reth1.50 must NOT get address; local ge-0-0-2 MUST; peer ge-7-0-2 MUST NOT.
	d.reconcileClusterRAServices("standby")
	if fk.has("ge-0-0-1.50", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatal("STANDBY RG 1 node must not install PD LAN address on reth1.50 member ge-0-0-1.50")
	}
	if !fk.has("ge-0-0-2", "2600:1234:2000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatal("node-local ge-0-0-2 must receive its PD LAN address even when RG 1 is standby")
	}
	if fk.has("ge-7-0-2", "2600:1234:3000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatal("peer-slot interface ge-7-0-2 must be skipped on node 0")
	}

	// 2. Promote RG 1 to active owner -> ge-0-0-1.50 gains 2600:1234:1000::1/64.
	d.getOrCreateRGState(1).SetVRRP("reth1", true)
	d.reconcileClusterRAServices("promote-rg1")
	if !fk.has("ge-0-0-1.50", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("ACTIVE RG 1 node missing PD LAN address on ge-0-0-1.50; rows=%+v", fk.rows)
	}

	// 3. Demote RG 1 back to standby -> ge-0-0-1.50 removes 2600:1234:1000::1/64.
	d.getOrCreateRGState(1).SetVRRP("reth1", false)
	d.reconcileClusterRAServices("demote-rg1")
	if fk.has("ge-0-0-1.50", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("DEMOTED RG 1 node leaked PD LAN address on ge-0-0-1.50; rows=%+v", fk.rows)
	}
	if !fk.has("ge-0-0-2", "2600:1234:2000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatal("demoting RG 1 must not remove node-local ge-0-0-2's PD LAN address")
	}

	// 4. Promote again and verify directShutdownRemoveVIPs(1) cleans RG 1 PD address.
	d.getOrCreateRGState(1).SetVRRP("reth1", true)
	d.reconcileClusterRAServices("re-promote-rg1")
	if !fk.has("ge-0-0-1.50", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatal("re-promoted RG 1 missing PD LAN address")
	}
	d.directShutdownRemoveVIPs(1)
	if fk.has("ge-0-0-1.50", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("directShutdownRemoveVIPs(1) left RG 1 PD LAN address behind; rows=%+v", fk.rows)
	}
}

// TestDHCPv6PDKernelNetnsEndToEnd19359 is a real Linux kernel integration test
// (isolated via enterPrivateNetns9813) verifying that committing an IA_PD lease
// with update-router-advertisement:
//   - installs 2600:1234:1000::1/64 on the real dummy LAN netdev with
//     IFA_PROTO=ProtoDHCPv6PD and kernel valid/preferred lifetimes,
//   - causes the Linux kernel to install the connected 2600:1234:1000::/64
//     route on that LAN netdev,
//   - emits the RFC 7084 WPD-5 discard route for 2600:1234:1000::/56,
//   - updates kernel lifetimes in place on renewal,
//   - withdraws BOTH the LAN address/connected route AND the discard route on
//     withdrawal while leaving unstamped static and direct-VIP addresses intact,
//   - and hands a live 0xbe address cleanly over to static ownership (IFA_PROTO=0,
//     permanent lifetimes) without deletion when configured statically.
func TestDHCPv6PDKernelNetnsEndToEnd19359(t *testing.T) {
	enterPrivateNetns9813(t)

	const lanName = "pdlan19359"
	dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: lanName}}
	if err := netlink.LinkAdd(dummy); err != nil {
		t.Fatalf("LinkAdd(%s): %v", lanName, err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(dummy) })
	if err := netlink.LinkSetUp(dummy); err != nil {
		t.Fatalf("LinkSetUp(%s): %v", lanName, err)
	}
	link, err := netlink.LinkByName(lanName)
	if err != nil {
		t.Fatalf("LinkByName(%s): %v", lanName, err)
	}
	ifIdx := link.Attrs().Index

	// Pre-install an unstamped static IPv4 and a direct-VIP stamped IPv6 to
	// prove PD reconciliation never touches foreign or VIP-stamped addresses.
	staticV4, _ := netlink.ParseAddr("192.168.55.1/24")
	if err := netlink.AddrAdd(link, staticV4); err != nil {
		t.Fatalf("AddrAdd static v4: %v", err)
	}
	vipV6 := netip.MustParsePrefix("2600:9999::1/64")
	if err := vipstamp.Add(ifIdx, vipV6, false); err != nil {
		t.Fatalf("vipstamp.Add v6 VIP: %v", err)
	}

	store := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-ia-type ia-pd",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client prefix-delegating sub-prefix-length 64",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface " + lanName + ".0",
		"set interfaces " + lanName + " unit 0 family inet address 192.168.55.1/24",
		"set interfaces " + lanName + " unit 0 family inet6",
	})

	mgr := dhcp.NewManagerForTesting(nil)
	now := time.Now()
	mgr.SetDHCPv6Options("ge-0-0-0", &dhcp.DHCPv6Options{
		IATypes:  []string{"ia-pd"},
		PDSubLen: 64,
		RAIface:  lanName + ".0",
	})
	mgr.SeedDelegatedPrefixesForRATesting("ge-0-0-0", lanName+".0", []dhcp.DelegatedPrefix{{
		Interface:         "ge-0-0-0",
		Prefix:            netip.MustParsePrefix("2600:1234:1000::/56"),
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          now,
	}})

	d := &Daemon{store: store, dhcp: mgr}
	cfg := store.ActiveConfig()

	// 1. Reconcile PD LAN address on the REAL kernel!
	if !d.reconcileDHCPv6PDAddresses(cfg) {
		t.Fatal("initial kernel reconcileDHCPv6PDAddresses returned converged=false")
	}

	wantAddr := netip.MustParsePrefix("2600:1234:1000::1/64")
	findDumpRow := func(p netip.Prefix) (vipstamp.Row, bool) {
		rows, derr := vipstamp.Dump()
		if derr != nil {
			t.Fatalf("vipstamp.Dump: %v", derr)
		}
		for _, r := range rows {
			if r.LinkIndex == ifIdx && r.Prefix == p {
				return r, true
			}
		}
		return vipstamp.Row{}, false
	}
	if row, ok := findDumpRow(wantAddr); !ok || !row.DHCPv6PDStamped() {
		t.Fatalf("kernel missing %s stamped with ProtoDHCPv6PD on %s (row=%+v ok=%v)", wantAddr, lanName, row, ok)
	}

	// Verify kernel ValidLft/PreferedLft were set and connected /64 route exists.
	findKernelAddr := func(target string) *netlink.Addr {
		addrs, aerr := netlink.AddrList(link, netlink.FAMILY_V6)
		if aerr != nil {
			t.Fatalf("AddrList: %v", aerr)
		}
		for i := range addrs {
			if addrs[i].IPNet.String() == target {
				return &addrs[i]
			}
		}
		return nil
	}
	gotAddr := findKernelAddr("2600:1234:1000::1/64")
	if gotAddr == nil {
		t.Fatalf("kernel AddrList missing 2600:1234:1000::1/64 on %s", lanName)
	}
	if gotAddr.ValidLft < 3500 || gotAddr.ValidLft > 3600 {
		t.Errorf("kernel ValidLft = %d, want ~3600", gotAddr.ValidLft)
	}
	if gotAddr.PreferedLft < 1700 || gotAddr.PreferedLft > 1800 {
		t.Errorf("kernel PreferedLft = %d, want ~1800", gotAddr.PreferedLft)
	}

	hasConnectedRoute := func(cidr string) bool {
		_, wantNet, _ := net.ParseCIDR(cidr)
		routes, rerr := netlink.RouteList(link, netlink.FAMILY_V6)
		if rerr != nil {
			t.Fatalf("RouteList: %v", rerr)
		}
		for _, r := range routes {
			if r.Dst != nil && r.Dst.String() == wantNet.String() &&
				r.LinkIndex == ifIdx && r.Type == unix.RTN_UNICAST {
				return true
			}
		}
		return false
	}
	if !hasConnectedRoute("2600:1234:1000::/64") {
		t.Fatalf("kernel missing connected IPv6 route 2600:1234:1000::/64 on %s", lanName)
	}

	// Verify WPD-5 discard route is emitted in collectDHCPRoutes.
	foundDiscard := false
	for _, r := range d.collectDHCPRoutes() {
		if r.Destination == "2600:1234:1000::/56" && r.IsIPv6 && r.Discard && r.VRF == "" {
			foundDiscard = true
		}
	}
	if !foundDiscard {
		t.Fatalf("collectDHCPRoutes missing WPD-5 discard route for 2600:1234:1000::/56")
	}

	// 2. Renewal extends kernel ValidLft in place!
	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-0", []dhcp.DelegatedPrefix{{
		Interface:         "ge-0-0-0",
		Prefix:            netip.MustParsePrefix("2600:1234:1000::/56"),
		PreferredLifetime: 7200 * time.Second,
		ValidLifetime:     14400 * time.Second,
		Obtained:          time.Now(),
	}})
	if !d.reconcileDHCPv6PDAddresses(cfg) {
		t.Fatal("renewal kernel reconcileDHCPv6PDAddresses returned converged=false")
	}
	gotRenewed := findKernelAddr("2600:1234:1000::1/64")
	if gotRenewed == nil || gotRenewed.ValidLft < 14300 {
		t.Fatalf("kernel ValidLft after renewal = %+v, want ~14400", gotRenewed)
	}

	// 3. Static takeover on REAL kernel: operator adds static 2600:1234:1000::1/64
	// and removes update-router-advertisement -> address must survive with IFA_PROTO=0
	// and permanent (infinite) kernel lifetimes!
	staticTakeoverStore := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces " + lanName + " unit 0 family inet address 192.168.55.1/24",
		"set interfaces " + lanName + " unit 0 family inet6 address 2600:1234:1000::1/64",
	})
	if !d.reconcileDHCPv6PDAddresses(staticTakeoverStore.ActiveConfig()) {
		t.Fatal("static takeover kernel reconcile returned converged=false")
	}
	if row, ok := findDumpRow(wantAddr); !ok || row.Proto != 0 {
		t.Fatalf("after static takeover on kernel: row=%+v ok=%v, want present with Proto=0", row, ok)
	}
	gotStatic := findKernelAddr("2600:1234:1000::1/64")
	if gotStatic == nil || gotStatic.Flags&unix.IFA_F_PERMANENT == 0 {
		t.Fatalf("after static takeover on kernel: addr=%+v, want IFA_F_PERMANENT set", gotStatic)
	}

	// Re-install a fresh dynamic PD (2600:1234:2000::/56) and verify clean withdrawal!
	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-0", []dhcp.DelegatedPrefix{{
		Interface:         "ge-0-0-0",
		Prefix:            netip.MustParsePrefix("2600:1234:2000::/56"),
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          time.Now(),
	}})
	if !d.reconcileDHCPv6PDAddresses(cfg) {
		t.Fatal("second PD install returned converged=false")
	}
	wantAddr2 := netip.MustParsePrefix("2600:1234:2000::1/64")
	if row, ok := findDumpRow(wantAddr2); !ok || !row.DHCPv6PDStamped() {
		t.Fatalf("kernel missing %s stamped with ProtoDHCPv6PD", wantAddr2)
	}
	if !hasConnectedRoute("2600:1234:2000::/64") {
		t.Fatalf("kernel missing connected IPv6 route 2600:1234:2000::/64")
	}

	// 4. Withdrawal removes BOTH LAN address/connected route AND WPD-5 discard route,
	// while keeping unstamped static IPv4, handed-over static IPv6, and direct-VIP IPv6 intact!
	mgr.ReplaceDelegatedPrefixesForTesting("ge-0-0-0", nil)
	if !d.reconcileDHCPv6PDAddresses(cfg) {
		t.Fatal("withdrawal kernel reconcile returned converged=false")
	}
	if _, ok := findDumpRow(wantAddr2); ok || findKernelAddr("2600:1234:2000::1/64") != nil {
		t.Fatalf("PD LAN address %s still present on kernel after withdrawal", wantAddr2)
	}
	if hasConnectedRoute("2600:1234:2000::/64") {
		t.Fatalf("connected route 2600:1234:2000::/64 still present on kernel after withdrawal")
	}
	for _, r := range d.collectDHCPRoutes() {
		if r.Destination == "2600:1234:2000::/56" {
			t.Fatalf("WPD-5 discard route still present after withdrawal: %+v", r)
		}
	}
	if findKernelAddr("2600:1234:1000::1/64") == nil {
		t.Fatal("handed-over static IPv6 address was wrongly deleted on subsequent PD withdrawal")
	}
	if findKernelAddr("2600:9999::1/64") == nil {
		t.Fatal("direct-VIP stamped IPv6 address was wrongly deleted by PD withdrawal")
	}
	v4Addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil || len(v4Addrs) != 1 || v4Addrs[0].IPNet.String() != "192.168.55.1/24" {
		t.Fatalf("static IPv4 address damaged by PD withdrawal: addrs=%+v err=%v", v4Addrs, err)
	}
}
