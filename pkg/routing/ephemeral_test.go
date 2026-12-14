package routing

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

type recordingFIBApplier struct {
	mu      sync.Mutex
	ops     []EphemeralFIBOp
	failErr error
}

func (r *recordingFIBApplier) ApplyEphemeralRoute(op EphemeralFIBOp) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failErr != nil {
		return r.failErr
	}
	r.ops = append(r.ops, op)
	return nil
}

func (r *recordingFIBApplier) take() []EphemeralFIBOp {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := append([]EphemeralFIBOp(nil), r.ops...)
	r.ops = nil
	return out
}

func TestEphemeralRIBPreferenceSelectionAndFallback(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(d)
		return now
	}

	applier := &recordingFIBApplier{}
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:  time.Second,
		MaxTTL:  time.Hour,
		Now:     getNow,
		Applier: applier,
		TableResolver: func(table string) (int, error) {
			if table == "vrf-blue" || table == "vrf-blue.inet.0" {
				return 100, nil
			}
			return DefaultEphemeralTableResolver(table)
		},
	})
	defer rib.Close()

	// Register two sources: anycast (pref 120) and sdn (pref 150).
	if _, err := rib.RegisterSource("sdn", 150, 30*time.Second); err != nil {
		t.Fatalf("register sdn: %v", err)
	}
	if _, err := rib.RegisterSource("anycast", 120, 10*time.Second); err != nil {
		t.Fatalf("register anycast: %v", err)
	}

	pfx := netip.MustParsePrefix("198.51.100.10/32")
	nhSDN := netip.MustParseAddr("10.0.0.2")
	nhAnycast := netip.MustParseAddr("10.0.0.3")

	// sdn installs via "vrf-blue" -> wins FIB in table 100.
	sum, err := rib.UpsertRoutes("sdn", []EphemeralRoute{
		{Table: "vrf-blue", Prefix: pfx, NextHops: []EphemeralNextHop{{Address: nhSDN}}, Metric: 10, Tag: 42},
	})
	if err != nil {
		t.Fatalf("sdn upsert: %v", err)
	}
	if sum.Installed != 1 || sum.RouteCount != 1 {
		t.Fatalf("unexpected sdn summary: %+v", sum)
	}
	ops := applier.take()
	if len(ops) != 1 || ops[0].Kind != EphemeralOpInstall || ops[0].TableID != 100 || ops[0].Route.Source != "sdn" {
		t.Fatalf("unexpected FIB ops after sdn: %+v", ops)
	}

	// anycast installs same prefix via alias "vrf-blue.inet.0" (same TableID 100)
	// with better preference (120 < 150) -> withdraws old priority (150010) and installs new (120000)!
	if _, err := rib.UpsertRoutes("anycast", []EphemeralRoute{
		{Table: "vrf-blue.inet.0", Prefix: pfx, NextHops: []EphemeralNextHop{{Address: nhAnycast}}},
	}); err != nil {
		t.Fatalf("anycast upsert: %v", err)
	}
	ops = applier.take()
	if len(ops) != 2 || ops[0].Kind != EphemeralOpWithdraw || ops[0].Route.Source != "sdn" ||
		ops[1].Kind != EphemeralOpInstall || ops[1].Route.Source != "anycast" || ops[1].Route.NextHops[0].Address != nhAnycast {
		t.Fatalf("expected withdraw(sdn)+install(anycast) on priority change, got: %+v", ops)
	}

	// Re-registering sdn with a new default preference must preserve explicit per-route preference overrides.
	if _, err := rib.UpsertRoutes("sdn", []EphemeralRoute{
		{Table: "main", Prefix: netip.MustParsePrefix("198.51.100.99/32"), NextHops: []EphemeralNextHop{{Address: nhSDN}}, Preference: 77},
	}); err != nil {
		t.Fatalf("sdn explicit pref upsert: %v", err)
	}
	_ = applier.take()
	if _, err := rib.RegisterSource("sdn", 140, 30*time.Second); err != nil {
		t.Fatalf("re-register sdn: %v", err)
	}
	for _, rt := range rib.ActiveRoutes("main") {
		if rt.Prefix == netip.MustParsePrefix("198.51.100.99/32") && rt.Preference != 77 {
			t.Fatalf("explicit per-route preference clobbered: got %d, want 77", rt.Preference)
		}
	}

	// Advance clock 11s: anycast lease expires (dead-man-switch), sdn automatically promoted back to FIB!
	expired := rib.ExpireNow(advance(11 * time.Second))
	if len(expired) != 1 || expired[0] != "anycast" {
		t.Fatalf("expired = %v, want [anycast]", expired)
	}
	ops = applier.take()
	if len(ops) != 2 || ops[0].Kind != EphemeralOpWithdraw || ops[0].Route.Source != "anycast" ||
		ops[1].Kind != EphemeralOpInstall || ops[1].Route.Source != "sdn" || ops[1].Route.NextHops[0].Address != nhSDN {
		t.Fatalf("sdn fallback not promoted after anycast expiry: %+v", ops)
	}

	// Advance clock another 25s: sdn expires -> routes withdrawn from FIB completely.
	expired = rib.ExpireNow(advance(25 * time.Second))
	if len(expired) != 1 || expired[0] != "sdn" {
		t.Fatalf("expired = %v, want [sdn]", expired)
	}
	ops = applier.take()
	if len(ops) != 2 || ops[0].Kind != EphemeralOpWithdraw || ops[1].Kind != EphemeralOpWithdraw {
		t.Fatalf("expected 2 withdraw ops after sdn expiry: %+v", ops)
	}
	if active := rib.ActiveRoutes(""); len(active) != 0 {
		t.Fatalf("expected 0 active routes after all sources expired, got %d", len(active))
	}
}

func TestEphemeralRIBSyncCloseCleanupAndRollback(t *testing.T) {
	applier := &recordingFIBApplier{}
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        50 * time.Millisecond,
		MaxTTL:        time.Minute,
		MaxSources:    2,
		MaxRoutes:     3,
		SweepInterval: 20 * time.Millisecond,
		Applier:       applier,
	})

	if _, err := rib.RegisterSource("health-agent", 100, 10*time.Second); err != nil {
		t.Fatalf("register: %v", err)
	}

	p1 := netip.MustParsePrefix("203.0.113.1/32")
	p2 := netip.MustParsePrefix("2001:db8:1::/48")
	if _, err := rib.UpsertRoutes("health-agent", []EphemeralRoute{
		{Prefix: p1, NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Weight: 2}, {Address: netip.MustParseAddr("10.0.0.2"), Weight: 1}}},
		{Prefix: p2, Discard: true},
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	_ = applier.take()

	// FIB applier failure must roll back in-memory RIB state cleanly.
	applier.mu.Lock()
	applier.failErr = errors.New("netlink EPERM")
	applier.mu.Unlock()

	p3 := netip.MustParsePrefix("203.0.113.9/32")
	if _, err := rib.UpsertRoutes("health-agent", []EphemeralRoute{
		{Prefix: p3, Discard: true},
	}); !errors.Is(err, ErrEphemeralFIBApply) {
		t.Fatalf("expected ErrEphemeralFIBApply, got %v", err)
	}
	if got := len(rib.ActiveRoutes("main")); got != 2 {
		t.Fatalf("failed apply leaked route into RIB: got %d active routes, want 2", got)
	}

	applier.mu.Lock()
	applier.failErr = nil
	applier.mu.Unlock()

	// Close() must withdraw all installed winners and reject subsequent mutations.
	rib.Close()
	ops := applier.take()
	if len(ops) != 2 || ops[0].Kind != EphemeralOpWithdraw || ops[1].Kind != EphemeralOpWithdraw {
		t.Fatalf("Close() did not withdraw installed winners: %+v", ops)
	}
	if _, err := rib.UpsertRoutes("health-agent", []EphemeralRoute{{Prefix: p1, Discard: true}}); !errors.Is(err, ErrEphemeralClosed) {
		t.Fatalf("expected ErrEphemeralClosed after Close(), got %v", err)
	}
}

func TestEphemeralRIBValidationReservedTablesAndCaps(t *testing.T) {
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MaxSources: 1,
		MaxRoutes:  1,
	})
	defer rib.Close()

	// Protocol number must NOT be Linux RTPROT_BGP (186).
	if RTProtoEphemeral == 186 {
		t.Fatal("RTProtoEphemeral collides with Linux RTPROT_BGP (186)")
	}
	if prio := EphemeralRoutePriority(DefaultEphemeralPreference, 0); prio == 0 {
		t.Fatal("EphemeralRoutePriority returned 0, which clobbers connected/static routes")
	}

	for _, bad := range []string{"", "static", "direct", "kernel", "frr", "bad/name", "a b", ".."} {
		if _, err := rib.RegisterSource(bad, 100, 30*time.Second); err == nil {
			t.Errorf("RegisterSource(%q) succeeded, want error", bad)
		}
	}
	if _, err := rib.RegisterSource("agent1", 100, 30*time.Second); err != nil {
		t.Fatalf("valid register failed: %v", err)
	}
	// MaxSources cap enforced.
	if _, err := rib.RegisterSource("agent2", 100, 30*time.Second); !errors.Is(err, ErrEphemeralCapacityExceeded) {
		t.Fatalf("expected ErrEphemeralCapacityExceeded for 2nd source, got %v", err)
	}

	// Reserved kernel tables rejected.
	for _, badTbl := range []string{"0", "253", "255", "999"} {
		if _, err := rib.UpsertRoutes("agent1", []EphemeralRoute{
			{Table: badTbl, Prefix: netip.MustParsePrefix("10.1.0.0/24"), Discard: true},
		}); err == nil {
			t.Errorf("expected reserved table %q to be rejected", badTbl)
		}
	}

	// Weight > 256 rejected.
	if _, err := rib.UpsertRoutes("agent1", []EphemeralRoute{
		{Prefix: netip.MustParsePrefix("10.1.0.0/24"), NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Weight: 257}}},
	}); err == nil {
		t.Error("expected weight > 256 to be rejected")
	}

	// IPv4-mapped IPv6 rejected.
	if _, err := rib.UpsertRoutes("agent1", []EphemeralRoute{
		{Prefix: netip.MustParsePrefix("::ffff:10.1.0.0/120"), Discard: true},
	}); err == nil {
		t.Error("expected IPv4-mapped IPv6 prefix to be rejected")
	}
	if _, err := rib.UpsertRoutes("agent1", []EphemeralRoute{
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), NextHops: []EphemeralNextHop{{Address: netip.MustParseAddr("::ffff:10.0.0.1")}}},
	}); err == nil {
		t.Error("expected IPv4-mapped IPv6 next-hop to be rejected")
	}

	// MaxRoutes cap enforced.
	if _, err := rib.UpsertRoutes("agent1", []EphemeralRoute{
		{Prefix: netip.MustParsePrefix("10.1.0.0/24"), Discard: true},
		{Prefix: netip.MustParsePrefix("10.2.0.0/24"), Discard: true},
	}); !errors.Is(err, ErrEphemeralCapacityExceeded) {
		t.Fatalf("expected ErrEphemeralCapacityExceeded for >1 route, got %v", err)
	}
}

type fakeEphemeralNetlink struct {
	replaced []*netlink.Route
	deleted  []*netlink.Route
	links    map[string]int
	delErr   error
}

func (f *fakeEphemeralNetlink) RouteReplace(r *netlink.Route) error {
	f.replaced = append(f.replaced, r)
	return nil
}

func (f *fakeEphemeralNetlink) RouteDel(r *netlink.Route) error {
	f.deleted = append(f.deleted, r)
	return f.delErr
}

func (f *fakeEphemeralNetlink) LinkByName(name string) (netlink.Link, error) {
	if idx, ok := f.links[name]; ok {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name, Index: idx}}, nil
	}
	return nil, unix.ENODEV
}

func (f *fakeEphemeralNetlink) RouteListFiltered(int, *netlink.Route, uint64) ([]netlink.Route, error) {
	return nil, nil
}

func TestNetlinkEphemeralApplierProgramsProtocolAndPriority(t *testing.T) {
	fake := &fakeEphemeralNetlink{links: map[string]int{"eth0": 7}}
	applier := &netlinkEphemeralApplier{handle: fake}

	// Single-hop install.
	if err := applier.ApplyEphemeralRoute(EphemeralFIBOp{
		Kind:    EphemeralOpInstall,
		Table:   "main",
		TableID: 254,
		Route: EphemeralRouteCandidate{
			Prefix:     netip.MustParsePrefix("198.51.100.10/32"),
			Preference: 120,
			Metric:     15,
			NextHops:   []EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.1"), Interface: "eth0", Weight: 1}},
		},
	}); err != nil {
		t.Fatalf("single-hop install: %v", err)
	}
	if len(fake.replaced) != 1 {
		t.Fatalf("replaced = %d, want 1", len(fake.replaced))
	}
	r := fake.replaced[0]
	if int(r.Protocol) != RTProtoEphemeral || r.Priority != 120015 || r.LinkIndex != 7 || r.Table != 254 {
		t.Fatalf("unexpected netlink route: proto=%d prio=%d link=%d table=%d", r.Protocol, r.Priority, r.LinkIndex, r.Table)
	}

	// Multipath ECMP install.
	if err := applier.ApplyEphemeralRoute(EphemeralFIBOp{
		Kind:    EphemeralOpInstall,
		Table:   "main",
		TableID: 254,
		Route: EphemeralRouteCandidate{
			Prefix:     netip.MustParsePrefix("198.51.100.20/32"),
			Preference: 150,
			NextHops: []EphemeralNextHop{
				{Address: netip.MustParseAddr("10.0.0.1"), Weight: 3},
				{Address: netip.MustParseAddr("10.0.0.2"), Weight: 1},
			},
		},
	}); err != nil {
		t.Fatalf("multipath install: %v", err)
	}
	if mp := fake.replaced[1].MultiPath; len(mp) != 2 || mp[0].Hops != 2 || mp[1].Hops != 0 {
		t.Fatalf("unexpected multipath hops: %+v", mp)
	}

	// Blackhole discard install.
	if err := applier.ApplyEphemeralRoute(EphemeralFIBOp{
		Kind:    EphemeralOpInstall,
		Table:   "main",
		TableID: 254,
		Route: EphemeralRouteCandidate{
			Prefix:     netip.MustParsePrefix("2001:db8:99::/48"),
			Preference: 200,
			Discard:    true,
		},
	}); err != nil {
		t.Fatalf("discard install: %v", err)
	}
	if fake.replaced[2].Type != unix.RTN_BLACKHOLE {
		t.Fatalf("expected RTN_BLACKHOLE, got %d", fake.replaced[2].Type)
	}

	// Withdraw tolerates ESRCH.
	fake.delErr = unix.ESRCH
	if err := applier.ApplyEphemeralRoute(EphemeralFIBOp{
		Kind:    EphemeralOpWithdraw,
		Table:   "main",
		TableID: 254,
		Route:   EphemeralRouteCandidate{Prefix: netip.MustParsePrefix("198.51.100.10/32"), Preference: 120, Metric: 15},
	}); err != nil {
		t.Fatalf("withdraw ESRCH should succeed, got %v", err)
	}
}

func TestNetlinkEphemeralApplierNilHandleAndHasApplier19597(t *testing.T) {
	op := EphemeralFIBOp{
		Kind:    EphemeralOpInstall,
		Table:   "main",
		TableID: 254,
		Route:   EphemeralRouteCandidate{Prefix: netip.MustParsePrefix("198.51.100.10/32"), Discard: true},
	}
	if err := (&netlinkEphemeralApplier{}).ApplyEphemeralRoute(op); !errors.Is(err, ErrEphemeralFIBApply) {
		t.Fatalf("nil-handle applier error = %v, want ErrEphemeralFIBApply", err)
	}
	var nilApplier *netlinkEphemeralApplier
	if err := nilApplier.ApplyEphemeralRoute(op); !errors.Is(err, ErrEphemeralFIBApply) {
		t.Fatalf("typed-nil applier error = %v, want ErrEphemeralFIBApply", err)
	}

	ribNilHandle := NewEphemeralRIB(EphemeralRIBOptions{Applier: &netlinkEphemeralApplier{}})
	if ribNilHandle.HasApplier() {
		t.Fatal("HasApplier() = true for nil-handle netlinkEphemeralApplier, want false")
	}
	ribTypedNil := NewEphemeralRIB(EphemeralRIBOptions{Applier: nilApplier})
	if ribTypedNil.HasApplier() {
		t.Fatal("HasApplier() = true for typed-nil netlinkEphemeralApplier, want false")
	}
}
