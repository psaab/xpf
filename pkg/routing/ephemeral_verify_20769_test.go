package routing

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

type countingFakeNetlink struct {
	*statefulFakeNetlink
	hookMu      sync.Mutex
	listCalls   map[int]int
	listErrOnce map[int]error
	onList      func(family int)
}

func newCountingFakeNetlink(links map[string]int) *countingFakeNetlink {
	return &countingFakeNetlink{
		statefulFakeNetlink: newStatefulFakeNetlink(links),
		listCalls:           make(map[int]int),
		listErrOnce:         make(map[int]error),
	}
}

func (c *countingFakeNetlink) RouteListFiltered(family int, filter *netlink.Route, mask uint64) ([]netlink.Route, error) {
	c.hookMu.Lock()
	c.listCalls[family]++
	err := c.listErrOnce[family]
	if err != nil {
		delete(c.listErrOnce, family)
	}
	onList := c.onList
	c.hookMu.Unlock()
	if onList != nil {
		onList(family)
	}
	if err != nil {
		return nil, err
	}
	return c.statefulFakeNetlink.RouteListFiltered(family, filter, mask)
}

func (c *countingFakeNetlink) calls(family int) int {
	c.hookMu.Lock()
	defer c.hookMu.Unlock()
	return c.listCalls[family]
}

// #20769: an ephemeral route-list error for one family must retain bounded-retry
// verification debt for that family without losing concurrent requests or
// disturbing the unaffected family, and automatically repair once enumeration
// recovers without any API lease renewal.
func TestEphemeralKernelVerifyRetainsFailedFamilyDebt_20769(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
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

	fake := newCountingFakeNetlink(map[string]int{"veth0": 11})
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Minute,
		Now:           getNow,
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("pod-agent", 120, time.Hour); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	v4Pfx := netip.MustParsePrefix("10.244.20.1/32")
	v6Pfx := netip.MustParsePrefix("2001:db8:2076:9::1/128")
	if _, err := rib.UpsertRoutes("pod-agent", []EphemeralRoute{
		{Prefix: v4Pfx, NextHops: []EphemeralNextHop{{Interface: "veth0"}}},
		{Prefix: v6Pfx, NextHops: []EphemeralNextHop{{Interface: "veth0"}}},
	}); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}
	prio := EphemeralRoutePriority(120, 0)

	// Silently remove the IPv4 route from the fake kernel while IPv6 stays live.
	fake.mu.Lock()
	delete(fake.routes, statefulKernelRouteKey{table: mainTableID, dst: v4Pfx.String(), priority: prio})
	fake.mu.Unlock()

	// Fail ONLY the first IPv4 dump; IPv6 succeeds.
	fake.hookMu.Lock()
	fake.listErrOnce[netlink.FAMILY_V4] = errors.New("injected: transient ENOBUFS")
	fake.hookMu.Unlock()

	rib.RequestKernelVerify()
	rib.ExpireNow(advance(time.Second))

	// First sweep must NOT infer IPv4 absence on dump error, and IPv6 stays live.
	if _, ok := fake.get(mainTableID, v4Pfx.String(), prio); ok {
		t.Fatal("IPv4 route unexpectedly reinstalled while first dump failed")
	}
	if _, ok := fake.get(mainTableID, v6Pfx.String(), prio); !ok {
		t.Fatal("unaffected IPv6 route disappeared during IPv4 dump error")
	}
	v6CallsAfterFirst := fake.calls(netlink.FAMILY_V6)

	// Advance past backoff (sweepInterval = 1m) and sweep again without renewal:
	// IPv4 verification retries automatically and repairs the missing route,
	// while already-verified IPv6 is not needlessly re-dumped.
	rib.ExpireNow(advance(time.Minute))
	if _, ok := fake.get(mainTableID, v4Pfx.String(), prio); !ok {
		t.Fatal("IPv4 missing route was not automatically repaired on follow-up sweep")
	}
	if got := fake.calls(netlink.FAMILY_V6); got != v6CallsAfterFirst {
		t.Fatalf("already-verified IPv6 re-dumped on IPv4 retry: %d -> %d", v6CallsAfterFirst, got)
	}

	// Concurrent RequestKernelVerify arriving during an in-flight dump must not
	// be lost when the in-flight dump finishes.
	rearmed := false
	fake.hookMu.Lock()
	fake.onList = func(family int) {
		if family == netlink.FAMILY_V4 && !rearmed {
			rearmed = true
			rib.RequestKernelVerify()
		}
	}
	fake.hookMu.Unlock()
	rib.RequestKernelVerify()
	v4Before := fake.calls(netlink.FAMILY_V4)
	rib.ExpireNow(advance(time.Second))
	if fake.calls(netlink.FAMILY_V4) != v4Before+1 {
		t.Fatalf("expected 1 dump on first sweep, got %d", fake.calls(netlink.FAMILY_V4)-v4Before)
	}
	rib.ExpireNow(advance(time.Second))
	if fake.calls(netlink.FAMILY_V4) != v4Before+2 {
		t.Fatalf("concurrent RequestKernelVerify was lost; v4 dumps = %d, want %d",
			fake.calls(netlink.FAMILY_V4), v4Before+2)
	}
}

// #20796: a burst of distinct matching RTM_DELROUTE events must coalesce into
// one verification dump per touched family per batch (zero dumps inside
// HandleKernelRouteDelete), repairing all truly missing routes while keeping
// delayed self-deletes with live replacements untouched.
func TestEphemeralBatchKernelRouteDeletesCoalescePerFamily_20796(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 30, 0, 0, time.UTC)
	fake := newCountingFakeNetlink(map[string]int{"veth0": 11})
	rib := NewEphemeralRIB(EphemeralRIBOptions{
		MinTTL:        time.Second,
		MaxTTL:        time.Hour,
		SweepInterval: time.Minute,
		Now:           func() time.Time { return now },
		Applier:       &netlinkEphemeralApplier{handle: fake},
	})
	defer rib.Close()

	if _, err := rib.RegisterSource("pod-agent", 120, time.Hour); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}

	const totalPerFamily = 30
	const deletedPerFamily = 10
	var routes []EphemeralRoute
	var v4Pfxs, v6Pfxs []netip.Prefix
	for i := 1; i <= totalPerFamily; i++ {
		p4 := netip.MustParsePrefix(fmt.Sprintf("10.245.1.%d/32", i))
		p6 := netip.MustParsePrefix(fmt.Sprintf("2001:db8:2079:6::%x/128", i))
		v4Pfxs = append(v4Pfxs, p4)
		v6Pfxs = append(v6Pfxs, p6)
		routes = append(routes,
			EphemeralRoute{Prefix: p4, NextHops: []EphemeralNextHop{{Interface: "veth0"}}},
			EphemeralRoute{Prefix: p6, NextHops: []EphemeralNextHop{{Interface: "veth0"}}},
		)
	}
	if _, err := rib.UpsertRoutes("pod-agent", routes); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}
	prio := EphemeralRoutePriority(120, 0)

	// Delete 10 v4 and 10 v6 routes from fake kernel, leaving 20 surviving per family.
	fake.mu.Lock()
	for i := 0; i < deletedPerFamily; i++ {
		delete(fake.routes, statefulKernelRouteKey{table: mainTableID, dst: v4Pfxs[i].String(), priority: prio})
		delete(fake.routes, statefulKernelRouteKey{table: mainTableID, dst: v6Pfxs[i].String(), priority: prio})
	}
	fake.mu.Unlock()

	// Fire 10 real deletes + 1 delayed self-delete (still live in kernel!) per family.
	for i := 0; i <= deletedPerFamily; i++ {
		rib.HandleKernelRouteDelete(netlink.Route{
			Table:    mainTableID,
			Family:   netlink.FAMILY_V4,
			Dst:      prefixToIPNet(v4Pfxs[i]),
			Protocol: netlink.RouteProtocol(RTProtoEphemeral),
			Priority: prio,
		})
		rib.HandleKernelRouteDelete(netlink.Route{
			Table:    mainTableID,
			Family:   netlink.FAMILY_V6,
			Dst:      prefixToIPNet(v6Pfxs[i]),
			Protocol: netlink.RouteProtocol(RTProtoEphemeral),
			Priority: prio,
		})
	}

	if fake.calls(netlink.FAMILY_V4) != 0 || fake.calls(netlink.FAMILY_V6) != 0 {
		t.Fatalf("HandleKernelRouteDelete performed synchronous dumps: v4=%d v6=%d, want 0/0",
			fake.calls(netlink.FAMILY_V4), fake.calls(netlink.FAMILY_V6))
	}

	// Track installs during the batch sweep so we can verify the delayed
	// self-delete routes (index == deletedPerFamily) suffer zero churn.
	reinstalled := map[string]int{}
	fake.mu.Lock()
	fake.onAdd = func(r *netlink.Route) error {
		if r.Dst != nil {
			reinstalled[r.Dst.String()]++
		}
		return nil
	}
	fake.mu.Unlock()

	now = now.Add(time.Second)
	rib.ExpireNow(now)

	if fake.calls(netlink.FAMILY_V4) != 1 || fake.calls(netlink.FAMILY_V6) != 1 {
		t.Fatalf("batch sweep dump counts = (v4=%d, v6=%d), want (1, 1)",
			fake.calls(netlink.FAMILY_V4), fake.calls(netlink.FAMILY_V6))
	}
	for i := 0; i < deletedPerFamily; i++ {
		if _, ok := fake.get(mainTableID, v4Pfxs[i].String(), prio); !ok {
			t.Fatalf("missing v4 route %s not repaired", v4Pfxs[i])
		}
		if _, ok := fake.get(mainTableID, v6Pfxs[i].String(), prio); !ok {
			t.Fatalf("missing v6 route %s not repaired", v6Pfxs[i])
		}
	}
	if reinstalled[v4Pfxs[deletedPerFamily].String()] != 0 || reinstalled[v6Pfxs[deletedPerFamily].String()] != 0 {
		t.Fatalf("delayed self-delete caused churn on live routes: v4=%d v6=%d",
			reinstalled[v4Pfxs[deletedPerFamily].String()], reinstalled[v6Pfxs[deletedPerFamily].String()])
	}
}
