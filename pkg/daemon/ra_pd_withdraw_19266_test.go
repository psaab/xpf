package daemon

import (
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/ra"
)

// #19266 end-to-end hermetic tests driving dhcp.Manager -> buildRAConfigs ->
// ra.Manager.Apply over the fake ndpConn seam:
//   (a1) PD replacement on a LAN interface emits PreferredLifetime=0 and
//        ValidLifetime <= min(remaining, 7200s) for the old prefix alongside
//        the live replacement prefix.
//   (a2) PD withdrawal alongside a static prefix keeps the static prefix and
//        RouterLifetime=1800s while deprecating the withdrawn PD prefix.
//   (b)  PD-only all-withdrawn emits RouterLifetime=0 and PreferredLifetime=0
//        (ValidLifetime <= min(remaining, 7200s)) instead of re-affirming the
//        withdrawn prefix with positive remaining lifetimes, then cleanly
//        stops once the deprecation window expires.
//   (c)  Re-delegation un-deprecates the prefix immediately.
//   (d)  Pinned PD withdrawal preserves pin provenance so the PreferredLifetime=0
//        PIO reaches the wire.
//   (e)  raDesiredHash stays stable across ticks during the deprecation window.
//   (f)  Standalone lifeline recompile predicate triggers on withdrawal and
//        again when the deprecation window expires.

type atomicTestClock19266 struct {
	unixNano atomic.Int64
}

func (c *atomicTestClock19266) now() time.Time {
	return time.Unix(0, c.unixNano.Load())
}

func (c *atomicTestClock19266) set(t time.Time) {
	c.unixNano.Store(t.UnixNano())
}

func pinAllRAClocks19266(t *testing.T, initial time.Time) *atomicTestClock19266 {
	t.Helper()
	clk := &atomicTestClock19266{}
	clk.set(initial)
	origDaemon := timeNowForRA
	timeNowForRA = clk.now
	restoreDHCP := dhcp.SetClockForTesting(clk.now)
	restoreRA := ra.SetClockForTesting(clk.now)
	t.Cleanup(func() {
		timeNowForRA = origDaemon
		restoreDHCP()
		restoreRA()
	})
	return clk
}

func findDaemonWirePIO19266(msg *ndp.RouterAdvertisement, cidr string) (*ndp.PrefixInformation, bool) {
	want := netip.MustParsePrefix(cidr).Masked()
	for _, opt := range msg.Options {
		pi, ok := opt.(*ndp.PrefixInformation)
		if !ok {
			continue
		}
		if netip.PrefixFrom(pi.Prefix, int(pi.PrefixLength)).Masked() == want {
			return pi, true
		}
	}
	return nil, false
}

func TestBuildRAConfigsAndApplyPDReplacementAndStaticWithdraw19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	now := pinAllRAClocks19266(t, t0)

	rec, restoreListen := ra.InstallFakeListenForTesting()
	raMgr := ra.New()
	t.Cleanup(func() {
		_ = raMgr.Clear()
		restoreListen()
	})

	dhcpMgr := dhcp.NewManagerForTesting(nil)
	dhcpMgr.SetDHCPv6Options("wan0", &dhcp.DHCPv6Options{
		IATypes:  []string{"ia-na", "ia-pd"},
		RAIface:  "lo",
		PDSubLen: 64,
	})
	d := &Daemon{dhcp: dhcpMgr, ra: raMgr}

	// Static RA config on lo with a co-resident ULA static prefix.
	cfg := &config.Config{
		Protocols: config.ProtocolsConfig{
			RouterAdvertisement: []*config.RAInterfaceConfig{{
				Interface: "lo",
				Prefixes: []*config.RAPrefix{{
					Prefix:     "fd00:10::/64",
					OnLink:     true,
					Autonomous: true,
				}},
			}},
		},
	}

	lease := &dhcp.Lease{
		Interface: "wan0",
		Family:    dhcp.AFInet6,
		Address:   netip.MustParsePrefix("2001:db8::5/128"),
		LeaseTime: 24 * time.Hour,
		Obtained:  t0,
	}
	pd1 := dhcp.DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2606:4700:1000::/56"),
		PreferredLifetime: 14400 * time.Second,
		ValidLifetime:     86400 * time.Second,
		Obtained:          t0,
	}
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("wan0", lease, nil, []dhcp.DelegatedPrefix{pd1}, nil); err != nil {
		t.Fatalf("initial commit: %v", err)
	}
	if err := raMgr.Apply(d.buildRAConfigs(cfg)); err != nil {
		t.Fatalf("initial ra.Apply: %v", err)
	}
	if initRAs := rec.WaitWrites("lo", 3, 2*time.Second); len(initRAs) < 3 {
		t.Fatalf("initial RAs = %d, want >= 3", len(initRAs))
	}

	// (a1) Replace pd1 with pd2 (short valid lifetime 3600s) at t1 = t0 + 60s.
	t1 := t0.Add(60 * time.Second)
	now.set(t1)
	pd2 := dhcp.DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2606:4700:2000::/56"),
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          t1,
	}
	rec.Reset()
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("wan0", lease, lease, []dhcp.DelegatedPrefix{pd2}, []dhcp.DelegatedPrefix{pd1}); err != nil {
		t.Fatalf("replace commit: %v", err)
	}
	cfgsAfterReplace := d.buildRAConfigs(cfg)
	if err := raMgr.Apply(cfgsAfterReplace); err != nil {
		t.Fatalf("replace ra.Apply: %v", err)
	}
	replaceRAs := rec.WaitWrites("lo", 3, 2*time.Second)
	if len(replaceRAs) < 3 {
		t.Fatalf("replacement RAs = %d, want >= 3", len(replaceRAs))
	}
	for i, got := range replaceRAs {
		if got.RouterLifetime != 1800*time.Second {
			t.Errorf("replace RA[%d] RouterLifetime = %v, want 1800s", i, got.RouterLifetime)
		}
		if _, ok := findDaemonWirePIO19266(got, "fd00:10::/64"); !ok {
			t.Errorf("replace RA[%d] missing static prefix fd00:10::/64", i)
		}
		if pi, ok := findDaemonWirePIO19266(got, "2606:4700:2000::/64"); !ok || pi.PreferredLifetime != 1800*time.Second || pi.ValidLifetime != 3600*time.Second {
			t.Errorf("replace RA[%d] live pd2 PIO = %+v (ok=%v), want 1800s/3600s", i, pi, ok)
		}
		oldPI, ok := findDaemonWirePIO19266(got, "2606:4700:1000::/64")
		if !ok {
			t.Fatalf("replace RA[%d] missing deprecated old PIO 2606:4700:1000::/64", i)
		}
		if oldPI.PreferredLifetime != 0 {
			t.Errorf("replace RA[%d] old PIO PreferredLifetime = %v, want 0", i, oldPI.PreferredLifetime)
		}
		if oldPI.ValidLifetime <= 0 || oldPI.ValidLifetime > 7200*time.Second {
			t.Errorf("replace RA[%d] old PIO ValidLifetime = %v, want (0, 7200s]", i, oldPI.ValidLifetime)
		}
	}

	// (e) Desired hash must stay stable across wall-clock advances inside the
	//     deprecation window (#15057 no-churn invariant).
	h1 := raDesiredHash(cfgsAfterReplace)
	now.set(t1.Add(30 * time.Second))
	h2 := raDesiredHash(d.buildRAConfigs(cfg))
	if h1 != h2 {
		t.Fatalf("raDesiredHash churned during deprecation window: %q -> %q", h1, h2)
	}

	// (a2) Withdraw pd2 completely at t2 = t1 + 600s (remaining 3000s < 7200s),
	//      leaving only the static prefix on lo.
	t2 := t1.Add(600 * time.Second)
	now.set(t2)
	rec.Reset()
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("wan0", lease, lease, nil, []dhcp.DelegatedPrefix{pd2}); err != nil {
		t.Fatalf("withdraw pd2 commit: %v", err)
	}
	if err := raMgr.Apply(d.buildRAConfigs(cfg)); err != nil {
		t.Fatalf("withdraw pd2 ra.Apply: %v", err)
	}
	withdrawRAs := rec.WaitWrites("lo", 1, 2*time.Second)
	if len(withdrawRAs) == 0 {
		t.Fatal("no RA written after pd2 withdrawal")
	}
	for i, got := range withdrawRAs {
		if got.RouterLifetime != 1800*time.Second {
			t.Errorf("withdraw RA[%d] RouterLifetime = %v, want 1800s (static RA remains)", i, got.RouterLifetime)
		}
		if _, ok := findDaemonWirePIO19266(got, "fd00:10::/64"); !ok {
			t.Errorf("withdraw RA[%d] missing static prefix fd00:10::/64", i)
		}
		pi2, ok := findDaemonWirePIO19266(got, "2606:4700:2000::/64")
		if !ok {
			t.Fatalf("withdraw RA[%d] missing deprecated pd2 PIO 2606:4700:2000::/64", i)
		}
		if pi2.PreferredLifetime != 0 {
			t.Errorf("withdraw RA[%d] deprecated pd2 PreferredLifetime = %v, want 0", i, pi2.PreferredLifetime)
		}
		if pi2.ValidLifetime != 3000*time.Second {
			t.Errorf("withdraw RA[%d] deprecated pd2 ValidLifetime = %v, want 3000s (min(remaining 3000s, 7200s))", i, pi2.ValidLifetime)
		}
	}
}

func TestBuildRAConfigsAndApplyPDOnlyAllWithdrawnAndRedelegation19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	now := pinAllRAClocks19266(t, t0)

	rec, restoreListen := ra.InstallFakeListenForTesting()
	raMgr := ra.New()
	t.Cleanup(func() {
		_ = raMgr.Clear()
		restoreListen()
	})

	dhcpMgr := dhcp.NewManagerForTesting(nil)
	dhcpMgr.SetDHCPv6Options("wan0", &dhcp.DHCPv6Options{
		IATypes:        []string{"ia-na", "ia-pd"},
		RAIface:        "lo",
		PDSubLen:       64,
		PinnedPrefixes: []string{"fd12:3456:1000::/48"},
	})
	d := &Daemon{dhcp: dhcpMgr, ra: raMgr}
	// PD-only LAN interface: no static router-advertisement stanza at all.
	cfg := &config.Config{}

	lease := &dhcp.Lease{
		Interface: "wan0",
		Family:    dhcp.AFInet6,
		Address:   netip.MustParsePrefix("2001:db8::5/128"),
		LeaseTime: 24 * time.Hour,
		Obtained:  t0,
	}
	// Include both a normal GUA PD and a pinned ULA PD (#12533) to verify
	// pin provenance survives withdrawal.
	guaPD := dhcp.DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2606:4700:1000::/56"),
		PreferredLifetime: 14400 * time.Second,
		ValidLifetime:     86400 * time.Second,
		Obtained:          t0,
	}
	pinnedPD := dhcp.DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("fd12:3456:1000::/56"),
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          t0,
		Pinned:            true,
	}
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("wan0", lease, nil, []dhcp.DelegatedPrefix{guaPD, pinnedPD}, nil); err != nil {
		t.Fatalf("initial commit: %v", err)
	}
	if err := raMgr.Apply(d.buildRAConfigs(cfg)); err != nil {
		t.Fatalf("initial ra.Apply: %v", err)
	}
	initRAs := rec.WaitWrites("lo", 3, 2*time.Second)
	if len(initRAs) < 3 {
		t.Fatalf("initial RAs = %d, want >= 3", len(initRAs))
	}
	if initRAs[0].RouterLifetime != 1800*time.Second {
		t.Fatalf("initial RouterLifetime = %v, want 1800s", initRAs[0].RouterLifetime)
	}

	// (b) All-withdrawn on PD-only interface at t1 = t0 + 60s:
	//     every post-withdrawal RA must advertise RouterLifetime=0 and
	//     PreferredLifetime=0 (clamped ValidLifetime) — never positive
	//     remaining PreferredLifetime.
	t1 := t0.Add(60 * time.Second)
	now.set(t1)
	rec.Reset()
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("wan0", lease, lease, nil, []dhcp.DelegatedPrefix{guaPD, pinnedPD}); err != nil {
		t.Fatalf("all-withdrawn commit: %v", err)
	}
	depConfigs := d.buildRAConfigs(cfg)
	if len(depConfigs) != 1 {
		t.Fatalf("buildRAConfigs after all-withdrawn = %+v, want 1 deprecation config", depConfigs)
	}
	if !depConfigs[0].DefaultLifetimeSet || depConfigs[0].DefaultLifetime != 0 {
		t.Fatalf("PD-only all-withdrawn DefaultLifetime = (%d, set=%v), want (0, true)",
			depConfigs[0].DefaultLifetime, depConfigs[0].DefaultLifetimeSet)
	}
	if err := raMgr.Apply(depConfigs); err != nil {
		t.Fatalf("all-withdrawn ra.Apply: %v", err)
	}
	postRAs := rec.WaitWrites("lo", 3, 2*time.Second)
	if len(postRAs) < 3 {
		t.Fatalf("post-withdrawal RAs = %d, want >= 3", len(postRAs))
	}
	for i, got := range postRAs {
		if got.RouterLifetime != 0 {
			t.Errorf("all-withdrawn RA[%d] RouterLifetime = %v, want 0", i, got.RouterLifetime)
		}
		piGUA, ok := findDaemonWirePIO19266(got, "2606:4700:1000::/64")
		if !ok {
			t.Fatalf("all-withdrawn RA[%d] missing deprecated GUA PIO", i)
		}
		if piGUA.PreferredLifetime != 0 {
			t.Errorf("all-withdrawn RA[%d] re-affirmed GUA PreferredLifetime = %v, want 0", i, piGUA.PreferredLifetime)
		}
		if piGUA.ValidLifetime != 7200*time.Second {
			t.Errorf("all-withdrawn RA[%d] GUA ValidLifetime = %v, want 7200s (clamped from 86340s)", i, piGUA.ValidLifetime)
		}
		// (d) Pinned ULA prefix must still pass sink pin check to emit PreferredLifetime=0.
		piPin, ok := findDaemonWirePIO19266(got, "fd12:3456:1000::/64")
		if !ok {
			t.Fatalf("all-withdrawn RA[%d] missing deprecated pinned ULA PIO (pin provenance lost)", i)
		}
		if piPin.PreferredLifetime != 0 {
			t.Errorf("all-withdrawn RA[%d] pinned PIO PreferredLifetime = %v, want 0", i, piPin.PreferredLifetime)
		}
		if piPin.ValidLifetime != 3540*time.Second {
			t.Errorf("all-withdrawn RA[%d] pinned PIO ValidLifetime = %v, want 3540s (remaining < 7200s)", i, piPin.ValidLifetime)
		}
	}

	// (c) Re-delegation of guaPD before expiry un-deprecates it and restores
	//     normal RouterLifetime=1800s without emitting duplicate PIOs.
	t2 := t1.Add(30 * time.Second)
	now.set(t2)
	redelegated := dhcp.DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            guaPD.Prefix,
		PreferredLifetime: 14400 * time.Second,
		ValidLifetime:     86400 * time.Second,
		Obtained:          t2,
	}
	rec.Reset()
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("wan0", lease, lease, []dhcp.DelegatedPrefix{redelegated}, nil); err != nil {
		t.Fatalf("re-delegation commit: %v", err)
	}
	if err := raMgr.Apply(d.buildRAConfigs(cfg)); err != nil {
		t.Fatalf("re-delegation ra.Apply: %v", err)
	}
	reRAs := rec.WaitWrites("lo", 3, 2*time.Second)
	if len(reRAs) < 3 {
		t.Fatalf("re-delegation RAs = %d, want >= 3", len(reRAs))
	}
	if reRAs[0].RouterLifetime != 1800*time.Second {
		t.Errorf("re-delegated RouterLifetime = %v, want 1800s", reRAs[0].RouterLifetime)
	}
	guaPIOCount := 0
	for _, opt := range reRAs[0].Options {
		pi, ok := opt.(*ndp.PrefixInformation)
		if !ok {
			continue
		}
		if netip.PrefixFrom(pi.Prefix, int(pi.PrefixLength)).Masked() == netip.MustParsePrefix("2606:4700:1000::/64") {
			guaPIOCount++
			if pi.PreferredLifetime != 14400*time.Second || pi.ValidLifetime != 86400*time.Second {
				t.Errorf("re-delegated GUA PIO = %v/%v, want 14400s/86400s", pi.PreferredLifetime, pi.ValidLifetime)
			}
		}
	}
	if guaPIOCount != 1 {
		t.Errorf("re-delegated GUA PIO count = %d, want 1 (must not duplicate live+deprecated)", guaPIOCount)
	}

	// Withdraw again and advance past the deprecation window -> buildRAConfigs
	// returns empty and Apply(nil) stops the sender with no positive PIOs.
	t3 := t2.Add(60 * time.Second)
	now.set(t3)
	rec.Reset()
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("wan0", lease, lease, nil, []dhcp.DelegatedPrefix{redelegated}); err != nil {
		t.Fatalf("second withdrawal commit: %v", err)
	}
	if err := raMgr.Apply(d.buildRAConfigs(cfg)); err != nil {
		t.Fatalf("second withdrawal ra.Apply: %v", err)
	}
	// Wait for the full 3-packet deprecation burst to finish before advancing
	// the clock and resetting the recorder, so no pre-expiry burst packet
	// lands after Reset.
	rec.WaitWrites("lo", 3, 2*time.Second)

	now.set(t3.Add(7200 * time.Second))
	expiredConfigs := d.buildRAConfigs(cfg)
	if len(expiredConfigs) != 0 {
		t.Fatalf("buildRAConfigs after deprecation expiry = %+v, want empty", expiredConfigs)
	}
	rec.Reset()
	if err := raMgr.Apply(expiredConfigs); err != nil {
		t.Fatalf("post-expiry ra.Apply(nil): %v", err)
	}
	finalRAs := rec.WaitWrites("lo", 3, 2*time.Second)
	if len(finalRAs) < 3 {
		t.Fatalf("post-expiry goodbye RAs = %d, want >= 3", len(finalRAs))
	}
	for i, got := range finalRAs {
		if got.RouterLifetime != 0 {
			t.Errorf("post-expiry goodbye[%d] RouterLifetime = %v, want 0", i, got.RouterLifetime)
		}
		if pi, ok := findDaemonWirePIO19266(got, "2606:4700:1000::/64"); ok {
			t.Errorf("post-expiry goodbye[%d] still advertised expired PIO: %+v", i, pi)
		}
	}
	if status := raMgr.Status(); len(status) != 0 {
		t.Fatalf("ra.Status() after deprecation expiry = %+v, want empty", status)
	}
}

func TestDeprecatedPDLifelineRecompileLifecycle19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	now := pinAllRAClocks19266(t, t0)

	cfg := lifelineOnlyPDConfig()
	dhcpMgr := dhcp.NewManagerForTesting(nil)
	dhcpMgr.SetDHCPv6Options("fxp0", &dhcp.DHCPv6Options{
		IATypes: []string{"ia-na", "ia-pd"},
		RAIface: "ge-0/0/1",
	})
	d := &Daemon{dhcp: dhcpMgr}
	d.publishMgmtVRFIfaces(map[string]bool{"fxp0": true})

	lease := &dhcp.Lease{Interface: "fxp0", Family: dhcp.AFInet6, LeaseTime: time.Hour, Obtained: t0}
	pd := dhcp.DelegatedPrefix{
		Interface:         "fxp0",
		Prefix:            netip.MustParsePrefix("2001:db8:4000::/56"),
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          t0,
	}
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("fxp0", lease, nil, []dhcp.DelegatedPrefix{pd}, nil); err != nil {
		t.Fatalf("initial commit: %v", err)
	}
	// Withdraw at t0 + 60s -> deprecated PD present -> recompile MUST fire.
	now.set(t0.Add(60 * time.Second))
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("fxp0", lease, lease, nil, []dhcp.DelegatedPrefix{pd}); err != nil {
		t.Fatalf("withdraw commit: %v", err)
	}
	hadPrev := d.pdForRAPresent.Swap(
		len(d.dhcp.DelegatedPrefixesForRA()) > 0 || len(d.dhcp.DeprecatedDelegatedPrefixesForRA()) > 0)
	if !d.dhcpLeaseChangeRequiresRecompile(cfg, hadPrev) {
		t.Fatal("deprecated PD present must require recompile so RA emits PreferredLifetime=0")
	}

	// Expire deprecation window -> both sets empty, hadPrev=true -> recompile
	// MUST fire once to tear down the deprecation sender.
	now.set(t0.Add(60*time.Second + 3540*time.Second))
	hadPrev = d.pdForRAPresent.Swap(
		len(d.dhcp.DelegatedPrefixesForRA()) > 0 || len(d.dhcp.DeprecatedDelegatedPrefixesForRA()) > 0)
	if !hadPrev {
		t.Fatal("pdForRAPresent should have been true during deprecation window")
	}
	if !d.dhcpLeaseChangeRequiresRecompile(cfg, hadPrev) {
		t.Fatal("expiry of final deprecated PD must require one recompile to withdraw sender")
	}

	// Steady state after expiry -> no forced recompile.
	hadPrev = d.pdForRAPresent.Swap(
		len(d.dhcp.DelegatedPrefixesForRA()) > 0 || len(d.dhcp.DeprecatedDelegatedPrefixesForRA()) > 0)
	if d.dhcpLeaseChangeRequiresRecompile(cfg, hadPrev) {
		t.Fatal("steady state after deprecation expiry must not force recompile")
	}
}

// TestOnDHCPAddressChangeDrivesDeprecatedPDLifecycle19266 binds the production
// onDHCPAddressChange callback wiring across live -> withdrawn (deprecated) ->
// deprecation expiry -> steady state on a lifeline-only PD config.
func TestOnDHCPAddressChangeDrivesDeprecatedPDLifecycle19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	now := pinAllRAClocks19266(t, t0)

	s := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := s.LoadSet("set interfaces fxp0 unit 0 family inet dhcp\n" +
		"set interfaces fxp0 unit 0 family inet6 dhcpv6-client client-type stateful\n"); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	dhcpMgr := dhcp.NewManagerForTesting(nil)
	dhcpMgr.SetDHCPv6Options("fxp0", &dhcp.DHCPv6Options{
		IATypes: []string{"ia-na", "ia-pd"},
		RAIface: "ge-0/0/1",
	})
	d := &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    s,
		opts:     Options{NoDataplane: true},
		dhcp:     dhcpMgr,
	}
	var applied int
	d.preApplyHookForTest = func() { applied++ }
	pass := func() {
		d.publishMgmtVRFIfaces(map[string]bool{"fxp0": true})
		d.onDHCPAddressChange()
	}

	lease := &dhcp.Lease{Interface: "fxp0", Family: dhcp.AFInet6, LeaseTime: time.Hour, Obtained: t0}
	pd := dhcp.DelegatedPrefix{
		Interface:         "fxp0",
		Prefix:            netip.MustParsePrefix("2606:4700:4000::/56"),
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          t0,
	}
	// Pass 1: live PD present -> recompile fires.
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("fxp0", lease, nil, []dhcp.DelegatedPrefix{pd}, nil); err != nil {
		t.Fatalf("initial commit: %v", err)
	}
	pass()
	if applied != 1 {
		t.Fatalf("pass 1 (live PD): applied=%d, want 1", applied)
	}

	// Pass 2: PD withdrawn -> enters deprecatedPDs -> recompile fires.
	now.set(t0.Add(60 * time.Second))
	if err := dhcpMgr.CommitLeaseWithPDsForTesting("fxp0", lease, lease, nil, []dhcp.DelegatedPrefix{pd}); err != nil {
		t.Fatalf("withdraw commit: %v", err)
	}
	pass()
	if applied != 2 {
		t.Fatalf("pass 2 (withdrawn/deprecated PD): applied=%d, want 2", applied)
	}

	// Pass 3: deprecation window expires -> both sets empty, prior true ->
	// recompile fires once to tear down deprecation sender.
	now.set(t0.Add(60*time.Second + 3540*time.Second))
	pass()
	if applied != 3 {
		t.Fatalf("pass 3 (deprecation expired): applied=%d, want 3", applied)
	}

	// Pass 4: steady state -> must NOT force recompile.
	pass()
	if applied != 3 {
		t.Fatalf("pass 4 (steady state): applied=%d, want 3", applied)
	}
}
