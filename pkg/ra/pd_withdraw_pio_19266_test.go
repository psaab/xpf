package ra

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"

	"github.com/psaab/xpf/pkg/config"
)

// #19266: hermetic pkg/ra fake-ndpConn tests pinning wire-level PIO lifetimes
// across (a) PD replacement/withdrawal alongside remaining prefixes,
// (b) PD-only all-withdrawn goodbye (RouterLifetime=0, PreferredLifetime=0,
// ValidLifetime <= min(remaining, 7200s) decaying to omission), and
// (c) HA standby demotion control (live PD goodbye does not falsely zero
// PreferredLifetime for a prefix still owned by the peer).

func findWirePIO19266(ra *ndp.RouterAdvertisement, cidr string) (*ndp.PrefixInformation, bool) {
	want := netip.MustParsePrefix(cidr).Masked()
	for _, opt := range ra.Options {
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

func TestManagerApplyDeprecatedPDReplacementAndStatic19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	var nowNano atomic.Int64
	nowNano.Store(t0.UnixNano())
	restoreClock := SetClockForTesting(func() time.Time { return time.Unix(0, nowNano.Load()) })
	t.Cleanup(restoreClock)

	rec, restoreListen := InstallFakeListenForTesting()
	m := New()
	t.Cleanup(func() {
		_ = m.Clear()
		restoreListen()
	})

	// Initial state: static prefix + live delegated prefix on lo.
	initial := []*config.RAInterfaceConfig{{
		Interface: "lo",
		Prefixes: []*config.RAPrefix{
			{Prefix: "fd00:1::/64", OnLink: true, Autonomous: true},
			{
				Prefix:             "2606:4700:1000::/64",
				OnLink:             true,
				Autonomous:         true,
				Delegated:          true,
				ValidLifetime:      86400,
				PreferredLife:      14400,
				PreferredLifeSet:   true,
				ValidExpiresAt:     t0.Add(86400 * time.Second).UnixNano(),
				PreferredExpiresAt: t0.Add(14400 * time.Second).UnixNano(),
			},
		},
	}}
	if err := m.Apply(initial); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	initRAs := rec.WaitWrites("lo", startupBurstCount, 2*time.Second)
	if len(initRAs) < startupBurstCount {
		t.Fatalf("initial RAs = %d, want >= %d", len(initRAs), startupBurstCount)
	}
	if pi, ok := findWirePIO19266(initRAs[0], "2606:4700:1000::/64"); !ok || pi.PreferredLifetime != 14400*time.Second {
		t.Fatalf("initial delegated PIO = %+v (ok=%v), want PreferredLifetime=14400s", pi, ok)
	}

	// Replace delegated prefix at t1 = t0 + 60s with a new PD + deprecated old PD.
	t1 := t0.Add(60 * time.Second)
	nowNano.Store(t1.UnixNano())
	rec.Reset()
	replaced := []*config.RAInterfaceConfig{{
		Interface: "lo",
		Prefixes: []*config.RAPrefix{
			{Prefix: "fd00:1::/64", OnLink: true, Autonomous: true},
			{
				Prefix:             "2606:4700:2000::/64",
				OnLink:             true,
				Autonomous:         true,
				Delegated:          true,
				ValidLifetime:      86400,
				PreferredLife:      14400,
				PreferredLifeSet:   true,
				ValidExpiresAt:     t1.Add(86400 * time.Second).UnixNano(),
				PreferredExpiresAt: t1.Add(14400 * time.Second).UnixNano(),
			},
			{
				Prefix:           "2606:4700:1000::/64",
				OnLink:           true,
				Autonomous:       true,
				Delegated:        true,
				ValidLifetime:    7200,
				PreferredLife:    0,
				PreferredLifeSet: true,
				ValidExpiresAt:   t1.Add(7200 * time.Second).UnixNano(),
			},
		},
	}}
	if err := m.Apply(replaced); err != nil {
		t.Fatalf("replacement Apply: %v", err)
	}
	postRAs := rec.WaitWrites("lo", 1, 2*time.Second)
	if len(postRAs) == 0 {
		t.Fatal("no replacement RA written")
	}
	for i, got := range postRAs {
		if got.RouterLifetime != 1800*time.Second {
			t.Errorf("RA[%d] RouterLifetime = %v, want 1800s (remaining prefixes keep default router)", i, got.RouterLifetime)
		}
		if _, ok := findWirePIO19266(got, "fd00:1::/64"); !ok {
			t.Errorf("RA[%d] missing static prefix fd00:1::/64", i)
		}
		if pi, ok := findWirePIO19266(got, "2606:4700:2000::/64"); !ok || pi.PreferredLifetime != 14400*time.Second {
			t.Errorf("RA[%d] replacement PIO = %+v (ok=%v), want live 14400s", i, pi, ok)
		}
		oldPI, ok := findWirePIO19266(got, "2606:4700:1000::/64")
		if !ok {
			t.Fatalf("RA[%d] missing deprecated old PIO 2606:4700:1000::/64", i)
		}
		if oldPI.PreferredLifetime != 0 {
			t.Errorf("RA[%d] deprecated old PIO PreferredLifetime = %v, want 0", i, oldPI.PreferredLifetime)
		}
		if oldPI.ValidLifetime <= 0 || oldPI.ValidLifetime > 7200*time.Second {
			t.Errorf("RA[%d] deprecated old PIO ValidLifetime = %v, want (0, 7200s]", i, oldPI.ValidLifetime)
		}
	}
}

func TestManagerApplyPDOnlyAllWithdrawnGoodbyeAndHAStandbyControl19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	var nowNano atomic.Int64
	nowNano.Store(t0.UnixNano())
	restoreClock := SetClockForTesting(func() time.Time { return time.Unix(0, nowNano.Load()) })
	t.Cleanup(restoreClock)

	rec, restoreListen := InstallFakeListenForTesting()
	m := New()
	t.Cleanup(func() {
		_ = m.Clear()
		restoreListen()
	})

	// 1. PD-only live state on lo.
	liveCfg := []*config.RAInterfaceConfig{{
		Interface: "lo",
		Prefixes: []*config.RAPrefix{{
			Prefix:             "2606:4700:1000::/64",
			OnLink:             true,
			Autonomous:         true,
			Delegated:          true,
			ValidLifetime:      86400,
			PreferredLife:      14400,
			PreferredLifeSet:   true,
			ValidExpiresAt:     t0.Add(86400 * time.Second).UnixNano(),
			PreferredExpiresAt: t0.Add(14400 * time.Second).UnixNano(),
		}},
	}}
	if err := m.Apply(liveCfg); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	if got := rec.WaitWrites("lo", startupBurstCount, 2*time.Second); len(got) < startupBurstCount {
		t.Fatalf("initial RAs = %d, want >= %d", len(got), startupBurstCount)
	}

	// 2. All-withdrawn PD-only transition at t1 = t0 + 60s: RouterLifetime=0
	//    with PreferredLifetime=0 and ValidLifetime<=7200s. Zero RAs may
	//    re-affirm positive PreferredLifetime after withdrawal.
	t1 := t0.Add(60 * time.Second)
	nowNano.Store(t1.UnixNano())
	rec.Reset()
	depCfg := []*config.RAInterfaceConfig{{
		Interface:          "lo",
		DefaultLifetime:    0,
		DefaultLifetimeSet: true,
		Prefixes: []*config.RAPrefix{{
			Prefix:           "2606:4700:1000::/64",
			OnLink:           true,
			Autonomous:       true,
			Delegated:        true,
			ValidLifetime:    7200,
			PreferredLife:    0,
			PreferredLifeSet: true,
			ValidExpiresAt:   t1.Add(7200 * time.Second).UnixNano(),
		}},
	}}
	if err := m.Apply(depCfg); err != nil {
		t.Fatalf("deprecated Apply: %v", err)
	}
	postRAs := rec.WaitWrites("lo", startupBurstCount, 2*time.Second)
	if len(postRAs) < startupBurstCount {
		t.Fatalf("post-withdrawal RAs = %d, want >= %d", len(postRAs), startupBurstCount)
	}
	for i, got := range postRAs {
		if got.RouterLifetime != 0 {
			t.Errorf("post-withdrawal RA[%d] RouterLifetime = %v, want 0", i, got.RouterLifetime)
		}
		pi, ok := findWirePIO19266(got, "2606:4700:1000::/64")
		if !ok {
			t.Fatalf("post-withdrawal RA[%d] missing deprecated PIO", i)
		}
		if pi.PreferredLifetime != 0 {
			t.Errorf("post-withdrawal RA[%d] re-affirmed PreferredLifetime = %v, want 0", i, pi.PreferredLifetime)
		}
		if pi.ValidLifetime != 7200*time.Second {
			t.Errorf("post-withdrawal RA[%d] ValidLifetime = %v, want 7200s", i, pi.ValidLifetime)
		}
	}

	// 3. Once the deprecation window expires, final removal goodbye must omit
	//    the expired PIO rather than emitting positive lifetimes.
	nowNano.Store(t1.Add(7200 * time.Second).UnixNano())
	rec.Reset()
	if err := m.Apply(nil); err != nil {
		t.Fatalf("post-expiry Apply(nil): %v", err)
	}
	finalRAs := rec.WaitWrites("lo", goodbyeCount, 2*time.Second)
	if len(finalRAs) < goodbyeCount {
		t.Fatalf("post-expiry goodbye RAs = %d, want >= %d", len(finalRAs), goodbyeCount)
	}
	for i, got := range finalRAs {
		if got.RouterLifetime != 0 {
			t.Errorf("post-expiry goodbye[%d] RouterLifetime = %v, want 0", i, got.RouterLifetime)
		}
		if pi, ok := findWirePIO19266(got, "2606:4700:1000::/64"); ok {
			t.Errorf("post-expiry goodbye[%d] still advertised expired PIO: %+v", i, pi)
		}
	}

	// 4. HA standby demotion control: retiring a LIVE delegated sender directly
	//    via Apply(nil) without PD withdrawal (peer still owns the prefix) must
	//    NOT blindly zero PreferredLifetime on the delegated PIO.
	nowNano.Store(t0.UnixNano())
	rec.Reset()
	if err := m.Apply(liveCfg); err != nil {
		t.Fatalf("re-apply liveCfg for HA control: %v", err)
	}
	if got := rec.WaitWrites("lo", startupBurstCount, 2*time.Second); len(got) < startupBurstCount {
		t.Fatalf("HA control setup RAs = %d, want >= %d", len(got), startupBurstCount)
	}
	rec.Reset()
	if err := m.Apply(nil); err != nil {
		t.Fatalf("HA standby demotion Apply(nil): %v", err)
	}
	haGoodbyes := rec.WaitWrites("lo", goodbyeCount, 2*time.Second)
	if len(haGoodbyes) < goodbyeCount {
		t.Fatalf("HA demotion goodbyes = %d, want >= %d", len(haGoodbyes), goodbyeCount)
	}
	var sawGoodbyeWithLivePref bool
	for _, got := range haGoodbyes {
		if got.RouterLifetime != 0 {
			continue
		}
		if pi, ok := findWirePIO19266(got, "2606:4700:1000::/64"); ok && pi.PreferredLifetime == 14400*time.Second {
			sawGoodbyeWithLivePref = true
		}
	}
	if !sawGoodbyeWithLivePref {
		t.Fatal("HA standby demotion goodbye zeroed PreferredLifetime on a live peer-owned PD")
	}
}

// rsDepConn19266 is a fake ndpConn that both captures marshaled wire RAs and
// lets the test inject an on-link Router Solicitation during the deprecation
// window to assert solicited RAs carry PreferredLifetime=0 and real-time
// decayed ValidLifetime.
type rsDepConn19266 struct {
	*fakeConn
	raMu sync.Mutex
	ras  []*ndp.RouterAdvertisement
}

func (c *rsDepConn19266) WriteTo(m ndp.Message, cm *ipv6.ControlMessage, dst netip.Addr) error {
	if err := c.fakeConn.WriteTo(m, cm, dst); err != nil {
		return err
	}
	b, err := ndp.MarshalMessage(m)
	if err != nil {
		return err
	}
	parsed, err := ndp.ParseMessage(b)
	if err != nil {
		return err
	}
	if ra, ok := parsed.(*ndp.RouterAdvertisement); ok {
		c.raMu.Lock()
		c.ras = append(c.ras, ra)
		c.raMu.Unlock()
	}
	return nil
}

func (c *rsDepConn19266) snapshotRAs() []*ndp.RouterAdvertisement {
	c.raMu.Lock()
	defer c.raMu.Unlock()
	return append([]*ndp.RouterAdvertisement(nil), c.ras...)
}

func TestRSReplyDuringDeprecationWindowEmitsDecayedPrefZero19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	var nowNano atomic.Int64
	nowNano.Store(t0.UnixNano())
	restoreClock := SetClockForTesting(func() time.Time { return time.Unix(0, nowNano.Load()) })
	t.Cleanup(restoreClock)

	origListen := listenFn
	origEnsure := ensureLinkLocalFn
	conn := &rsDepConn19266{fakeConn: newFakeConn()}
	ensureLinkLocalFn = func(*net.Interface) error { return nil }
	listenFn = func(*net.Interface, ndp.Addr) (ndpConn, netip.Addr, error) {
		return conn, netip.MustParseAddr("fe80::1"), nil
	}
	m := New()
	t.Cleanup(func() {
		_ = m.Clear()
		listenFn = origListen
		ensureLinkLocalFn = origEnsure
	})

	depCfg := []*config.RAInterfaceConfig{{
		Interface:          "lo",
		DefaultLifetime:    0,
		DefaultLifetimeSet: true,
		Prefixes: []*config.RAPrefix{{
			Prefix:           "2606:4700:7000::/64",
			OnLink:           true,
			Autonomous:       true,
			Delegated:        true,
			ValidLifetime:    7200,
			PreferredLife:    0,
			PreferredLifeSet: true,
			ValidExpiresAt:   t0.Add(7200 * time.Second).UnixNano(),
		}},
	}}
	if err := m.Apply(depCfg); err != nil {
		t.Fatalf("Apply deprecated config: %v", err)
	}
	waitWrites(t, conn.fakeConn, startupBurstCount)

	// Advance clock 1800s into the deprecation window, reset sender's lastRA
	// past minRAMulticastDelay so the solicited reply is not rate-limited,
	// and inject a valid RFC 4861 §6.1.1 on-link Router Solicitation.
	nowNano.Store(t0.Add(1800 * time.Second).UnixNano())
	m.mu.Lock()
	s := m.senders["lo"]
	m.mu.Unlock()
	if s == nil {
		t.Fatal("sender missing for lo")
	}
	s.setLastRA(time.Now().Add(-minRAMulticastDelay - time.Second))
	beforeCount := len(conn.snapshotRAs())
	conn.injectRS(netip.MustParseAddr("fe80::200"))

	waitWrites(t, conn.fakeConn, beforeCount+1)
	all := conn.snapshotRAs()
	if len(all) <= beforeCount {
		t.Fatal("no solicited RA sent in response to RS during deprecation window")
	}
	solicited := all[len(all)-1]
	if solicited.RouterLifetime != 0 {
		t.Errorf("solicited RA RouterLifetime = %v, want 0", solicited.RouterLifetime)
	}
	pi, ok := findWirePIO19266(solicited, "2606:4700:7000::/64")
	if !ok {
		t.Fatal("solicited RA missing deprecated PIO")
	}
	if pi.PreferredLifetime != 0 {
		t.Errorf("solicited RA PreferredLifetime = %v, want 0", pi.PreferredLifetime)
	}
	if pi.ValidLifetime != 5400*time.Second {
		t.Errorf("solicited RA ValidLifetime = %v, want 5400s (7200s - 1800s)", pi.ValidLifetime)
	}
}
