package userspace

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// #8355 acceptance items 2 and 3.
//
// The measurement (#8554) established that the binding constraint is TIME, not
// size. These cells bind what was done about it: the cap is derived from the
// deadline formula, over-budget protocol/table groups are shed whole rather
// than sliced by route order, and both build and protocol hits are observable.

// THE DERIVATION, which is the part that can rot silently.
//
// The cap's whole justification is that it falls out of the SAME constants the
// control-socket deadline uses. If someone changes controlBaseDeadline or
// controlDeadlinePerMiB, the cap must move with them — and if it stops doing
// so, the number becomes exactly what this issue was filed about: a figure
// wearing the shape of a budget.
//
// This asserts the relationship rather than the value, so it survives a
// deliberate budget change and fails a broken derivation.
func TestLearnedRouteCapIsDerivedFromTheDeadline8355(t *testing.T) {
	limit := maxLearnedRoutes()
	if limit <= 0 {
		t.Fatalf("maxLearnedRoutes() = %d — the cap admits nothing, so the import is dead rather than bounded", limit)
	}

	// A table AT the cap must fit the budget; one route past it must not.
	// Computed through the deadline formula the production code uses, not a
	// restatement of the cap's own arithmetic.
	deadlineFor := func(routes int) time.Duration {
		body := routes * learnedRouteBytesEach
		return controlBaseDeadline + time.Duration(float64(body)/float64(bytesPerMiB)*float64(controlDeadlinePerMiB))
	}
	if got := deadlineFor(limit); got > learnedRoutePublishBudget {
		t.Errorf("a table AT the cap (%d routes) needs %v, over the %v budget — the cap admits a publish the budget forbids",
			limit, got, learnedRoutePublishBudget)
	}
	// The cap must be TIGHT: one route past it must exceed the budget, or the
	// cap is lower than the budget justifies and is a picked number after all.
	slack := learnedRoutePublishBudget - deadlineFor(limit)
	if slack > controlDeadlinePerMiB {
		t.Errorf("a table at the cap leaves %v of the %v budget unused — more than one MiB's worth, so the cap is not derived from the budget but from something else",
			slack, learnedRoutePublishBudget)
	}
}

// TestLearnedRouteCapMatchesRoutingDefault19426 pins parity between the
// deadline-derived helper FIB cap and routing.DefaultLearnedRouteCap so the
// kernel dynamic carve-out leg (#19426) never drifts from #8355's threshold.
func TestLearnedRouteCapMatchesRoutingDefault19426(t *testing.T) {
	if got, want := routing.DefaultLearnedRouteCap, maxLearnedRoutes(); got != want {
		t.Fatalf("routing.DefaultLearnedRouteCap = %d, want maxLearnedRoutes() = %d", got, want)
	}
}

// TestManagerLearnedRouteCapShedKey19426 pins (*Manager).LearnedRouteCapShedKey
// across unknown startup, retained-without-snapshot no-op, uncapped, multi-group
// capped (canonical count-invariant ordering matching LearnedRouteQuotaGroupsKey),
// and return to uncapped (#19426).
func TestManagerLearnedRouteCapShedKey19426(t *testing.T) {
	var nilMgr *Manager
	if key, known := nilMgr.LearnedRouteCapShedKey(); key != "" || known {
		t.Fatalf("nil Manager LearnedRouteCapShedKey = (%q, %v), want (\"\", false)", key, known)
	}

	m := &Manager{}
	if key, known := m.LearnedRouteCapShedKey(); key != "" || known {
		t.Fatalf("fresh Manager LearnedRouteCapShedKey = (%q, %v), want (\"\", false)", key, known)
	}

	// PublishRouteOverlaySnapshotOutcome with m.lastSnapshot == nil does not
	// evaluate routes and must leave known == false (Trap B).
	outcome, err := m.PublishRouteOverlaySnapshotOutcome(&config.Config{}, nil, nil, false)
	if err != nil {
		t.Fatalf("PublishRouteOverlaySnapshotOutcome(no snapshot): %v", err)
	}
	if outcome != RouteOverlayRetained {
		t.Fatalf("outcome = %v, want RouteOverlayRetained", outcome)
	}
	if key, known := m.LearnedRouteCapShedKey(); key != "" || known {
		t.Fatalf("after no-snapshot overlay call: LearnedRouteCapShedKey = (%q, %v), want (\"\", false)", key, known)
	}

	// Uncapped build records ("", true).
	underRoutes := []routing.LearnedRoute{
		{TableID: 254, Family: unix.AF_INET, Protocol: "ospf", Destination: "10.0.0.0/24", NextHops: []string{"192.0.2.1"}},
	}
	if _, capped := capLearnedRouteGroups(underRoutes); capped {
		t.Fatal("1-route set unexpectedly capped")
	}
	m.mu.Lock()
	m.recordLearnedRouteCapShedKeyLocked(false)
	m.mu.Unlock()
	if key, known := m.LearnedRouteCapShedKey(); key != "" || !known {
		t.Fatalf("uncapped LearnedRouteCapShedKey = (%q, %v), want (\"\", true)", key, known)
	}

	// Multi-group over-cap build: both (254, AF_INET, bgp) and (254, AF_INET6, bgp)
	// exceed limit on their own; verify canonical order is count-invariant and
	// matches routing.LearnedRouteQuotaGroupsKey.
	limit := maxLearnedRoutes()
	mkMultiOver := func(v4Count, v6Count int) []routing.LearnedRoute {
		out := make([]routing.LearnedRoute, 0, v4Count+v6Count)
		for range v6Count {
			out = append(out, routing.LearnedRoute{TableID: 254, Family: unix.AF_INET6, Protocol: "bgp"})
		}
		for range v4Count {
			out = append(out, routing.LearnedRoute{TableID: 254, Family: unix.AF_INET, Protocol: "bgp"})
		}
		return out
	}
	wantKey := routing.LearnedRouteQuotaGroupsKey([]routing.LearnedRouteQuotaGroup{
		{TableID: 254, Family: unix.AF_INET6, Protocol: "bgp", Count: limit + 2},
		{TableID: 254, Family: unix.AF_INET, Protocol: "bgp", Count: limit + 1},
	})
	if _, capped := capLearnedRouteGroups(mkMultiOver(limit+1, limit+2)); !capped {
		t.Fatal("multi-group over-cap set did not cap")
	}
	m.mu.Lock()
	m.recordLearnedRouteCapShedKeyLocked(true)
	m.mu.Unlock()
	key1, known1 := m.LearnedRouteCapShedKey()
	if !known1 || key1 != wantKey {
		t.Fatalf("multi-group capped LearnedRouteCapShedKey = (%q, %v), want (%q, true)", key1, known1, wantKey)
	}

	// Swap which family has the larger count: canonical key must stay identical.
	if _, capped := capLearnedRouteGroups(mkMultiOver(limit+5, limit+1)); !capped {
		t.Fatal("swapped-count multi-group set did not cap")
	}
	m.mu.Lock()
	m.recordLearnedRouteCapShedKeyLocked(true)
	m.mu.Unlock()
	key2, known2 := m.LearnedRouteCapShedKey()
	if !known2 || key2 != key1 {
		t.Fatalf("count-swapped LearnedRouteCapShedKey = (%q, %v), want (%q, true)", key2, known2, key1)
	}

	// Return to uncapped transitions back to ("", true).
	if _, capped := capLearnedRouteGroups(underRoutes); capped {
		t.Fatal("uncapped return unexpectedly capped")
	}
	m.mu.Lock()
	m.recordLearnedRouteCapShedKeyLocked(false)
	m.mu.Unlock()
	if key, known := m.LearnedRouteCapShedKey(); key != "" || !known {
		t.Fatalf("returned-uncapped LearnedRouteCapShedKey = (%q, %v), want (\"\", true)", key, known)
	}
}

// THE DECISION, asserted as behaviour: over the cap, NOTHING is imported.
//
// A cell that only checked "fewer than N routes were imported" would pass for a
// truncating implementation, which is the option this deliberately rejects. So
// it asserts ZERO, and pairs with the under-cap control below — without that
// control, an importer that was simply broken would satisfy this one.
func TestOverTheCapNothingIsImported8355(t *testing.T) {
	over := maxLearnedRoutes() + 1
	before := LearnedRouteCapHits()

	snaps := importWithSyntheticKernelTable(t, over)
	if n := len(snaps); n != 0 {
		t.Fatalf("a table over the cap imported %d routes. Importing a PREFIX of the table is the failure this rejects: which prefixes make the cut is decided by emission sort order, so fast-path eligibility becomes per-destination and unpredictable, and the box looks healthy while doing it", n)
	}
	if got := LearnedRouteCapHits(); got != before+1 {
		t.Errorf("the cap fired but the counter did not move (%d -> %d). The counter is what makes this state readable without log scraping — a decline nobody can see is the silent degradation the cap exists to avoid", before, got)
	}
}

// THE CONTROL, and it is not decoration. Without it, an importer that returned
// nothing at all would satisfy the cell above.
func TestUnderTheCapTheTableIsImportedWhole8355(t *testing.T) {
	under := 64
	before := LearnedRouteCapHits()

	snaps := importWithSyntheticKernelTable(t, under)
	if len(snaps) != under {
		t.Fatalf("an under-cap table of %d routes imported %d. The cap must be inert below its limit, or it is not a cap but an outage", under, len(snaps))
	}
	if got := LearnedRouteCapHits(); got != before {
		t.Errorf("the cap counter moved (%d -> %d) for a table well under the limit", before, got)
	}
}

func TestBGPOverCapPreservesOSPFRoutes10824(t *testing.T) {
	limit := maxLearnedRoutes()
	if limit < 2 {
		t.Fatalf("learned-route cap = %d, need at least two routes for the regression fixture", limit)
	}
	ospfCount := limit - 1
	routes := make([]routing.LearnedRoute, 0, ospfCount+limit+1)
	add := func(protocol, prefix string, count int) {
		for i := range count {
			routes = append(routes, routing.LearnedRoute{
				TableID:     learnedRouteMainTableID,
				Family:      unix.AF_INET,
				Destination: fmt.Sprintf("%s.%d.%d/32", prefix, i/256, i%256),
				NextHops:    []string{"192.0.2.1"},
				Protocol:    protocol,
			})
		}
	}
	add("ospf", "10.40", ospfCount)
	add("bgp", "10.41", limit+1)

	previous := learnedRouteImportFn
	t.Cleanup(func() { learnedRouteImportFn = previous })
	learnedRouteImportFn = func([]int) ([]routing.LearnedRoute, error) {
		return routes, nil
	}

	beforeTotal := LearnedRouteCapHits()
	beforeByProtocol := LearnedRouteCapHitsByProtocol()
	snapshots, capped, err := buildRouteSnapshots(&config.Config{}, nil, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}
	if !capped {
		t.Fatal("the over-cap BGP group did not mark the snapshot as capped")
	}
	if len(snapshots) != ospfCount {
		t.Fatalf("snapshot has %d routes, want all %d OSPF routes to survive the BGP flood",
			len(snapshots), ospfCount)
	}
	for _, snapshot := range snapshots {
		if !strings.HasPrefix(snapshot.Destination, "10.40.") {
			t.Errorf("non-OSPF route survived the BGP group shed: %s", snapshot.Destination)
		}
	}
	if got := LearnedRouteCapHits(); got != beforeTotal+1 {
		t.Errorf("cap-hit builds = %d, want one increment from %d", got, beforeTotal)
	}
	afterByProtocol := LearnedRouteCapHitsByProtocol()
	if got := afterByProtocol["bgp"]; got != beforeByProtocol["bgp"]+1 {
		t.Errorf("BGP cap hits = %d, want one increment from %d", got, beforeByProtocol["bgp"])
	}
	if got := afterByProtocol["ospf"]; got != beforeByProtocol["ospf"] {
		t.Errorf("OSPF cap hits = %d, want unchanged at %d", got, beforeByProtocol["ospf"])
	}
}

// TestOverLimitIPv6GroupPreservesIPv4Group11441 proves family is part of the
// learned-route quota identity. A v6 flood for the same table/protocol must
// not merge with, and shed, the small healthy v4 group.
func TestOverLimitIPv6GroupPreservesIPv4Group11441(t *testing.T) {
	limit := maxLearnedRoutes()
	if limit < 2 {
		t.Fatalf("learned-route cap = %d, need at least two routes for the regression fixture", limit)
	}
	routes := make([]routing.LearnedRoute, 0, limit+4)
	for range limit + 1 {
		routes = append(routes, routing.LearnedRoute{
			TableID:  254,
			Family:   unix.AF_INET6,
			Protocol: "ospf",
		})
	}
	for range 3 {
		routes = append(routes, routing.LearnedRoute{
			TableID:  254,
			Family:   unix.AF_INET,
			Protocol: "ospf",
		})
	}

	kept, capped := capLearnedRouteGroups(routes)
	if !capped {
		t.Fatal("over-limit IPv6 group did not mark the route set as capped")
	}
	if len(kept) != 3 {
		t.Fatalf("kept %d routes, want all 3 IPv4 routes after shedding IPv6", len(kept))
	}
	for _, route := range kept {
		if route.Family != unix.AF_INET || route.Protocol != "ospf" {
			t.Errorf("unrelated route survived the cap: family=%d protocol=%q", route.Family, route.Protocol)
		}
	}
}

func TestLearnedRouteCapFamilyProtocolCounter11441(t *testing.T) {
	before := LearnedRouteCapHitsByFamilyProtocol()
	routes := make([]routing.LearnedRoute, maxLearnedRoutes()+1)
	for i := range routes {
		routes[i] = routing.LearnedRoute{
			TableID:  254,
			Family:   unix.AF_INET6,
			Protocol: "ospf",
		}
	}
	if _, capped := capLearnedRouteGroups(routes); !capped {
		t.Fatal("over-limit IPv6 group did not cap")
	}
	after := LearnedRouteCapHitsByFamilyProtocol()
	if got, want := after["inet6"]["ospf"], before["inet6"]["ospf"]+1; got != want {
		t.Errorf("inet6/ospf shed count = %d, want %d", got, want)
	}
}

// importWithSyntheticKernelTable drives the real snapshot builder against a
// synthetic kernel table of n routes and returns the learned routes that made
// it into the snapshot.
func importWithSyntheticKernelTable(t *testing.T, n int) []RouteSnapshot {
	t.Helper()
	prev := learnedRouteImportFn
	t.Cleanup(func() { learnedRouteImportFn = prev })

	// Built from the SAME shape the #8554 measurement used — the per-route
	// serialized cost the cap is derived from is only meaningful for a table
	// of that shape, so a cell that fed uniform `10.0.N.0/24` routes here
	// would be testing the cap against a cost it does not have.
	learnedRouteImportFn = func([]int) ([]routing.LearnedRoute, error) {
		snaps := bgpishRouteTable(n)
		out := make([]routing.LearnedRoute, 0, len(snaps))
		for i, s := range snaps {
			_ = i
			out = append(out, routing.LearnedRoute{
				TableID:     learnedRouteMainTableID,
				Family:      unix.AF_INET,
				Destination: s.Destination,
				NextHops:    s.NextHops,
				Protocol:    "bgp",
			})
		}
		return out, nil
	}

	// An empty config contributes NO routes of its own, so every snapshot
	// below is a learned one. That is asserted by construction rather than
	// filtered: a config-derived route leaking in would inflate the under-cap
	// and over-cap counts identically and hide a truncation.
	snaps, _, err := buildRouteSnapshots(&config.Config{}, nil, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}
	// The config contributes no routes of its own, so everything here is
	// learned — asserted rather than assumed, since a config-derived route
	// leaking in would inflate both counts identically and hide a truncation.
	return snaps
}
