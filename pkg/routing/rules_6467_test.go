package routing

import (
	"fmt"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// TestNextTableApplyInstallsBeyondLegacyWindow19587 verifies the post-#19587
// next-table contract (#20278): #19587 lifted the legacy 100-entry admission cap
// in lockstep across strict validation, userspace FIB publication, and the
// kernel applier, so >100 eligible leaks apply cleanly within the prefix-derived
// priority range.
func TestNextTableApplyInstallsBeyondLegacyWindow19587(t *testing.T) {
	mkRoutes := func(n int) []*config.StaticRoute {
		routes := make([]*config.StaticRoute, n)
		for i := 0; i < n; i++ {
			routes[i] = &config.StaticRoute{
				Destination: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
				NextTable:   "dmz-vr",
			}
		}
		return routes
	}
	instances := []*config.RoutingInstanceConfig{{Name: "dmz-vr", TableID: 101}}

	const over = 50
	ops := newFakeRuleOps()
	nt := &nextTableManager{ops: ops}
	// #19587 lifted the legacy 100-entry cap: all 150 leaks apply cleanly and
	// stay inside the prefix-derived priority range.
	wantLeaks := config.NextTableRuleWindow + over
	if err := nt.Apply(mkRoutes(wantLeaks), instances, testNextTableIifs); err != nil {
		t.Fatalf("Apply(%d) must succeed after #19587 lifted legacy cap: %v", wantLeaks, err)
	}
	if total := ops.count(unix.AF_INET) + ops.count(unix.AF_INET6); total != 2*wantLeaks {
		t.Errorf("expected all %d installed rules, got %d", 2*wantLeaks, total)
	}
	assertNextTableLookupsInRange16614(t, ops)
}

// TestNextTableApplyAtLegacyWindowInstallsAll verifies that exactly
// NextTableRuleWindow eligible leaks install cleanly with two rules per leak.
func TestNextTableApplyAtLegacyWindowInstallsAll(t *testing.T) {
	mkRoutes := func(n int) []*config.StaticRoute {
		routes := make([]*config.StaticRoute, n)
		for i := 0; i < n; i++ {
			routes[i] = &config.StaticRoute{
				Destination: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
				NextTable:   "dmz-vr",
			}
		}
		return routes
	}
	instances := []*config.RoutingInstanceConfig{{Name: "dmz-vr", TableID: 101}}

	ops := newFakeRuleOps()
	nt := &nextTableManager{ops: ops}
	if err := nt.Apply(mkRoutes(config.NextTableRuleWindow), instances, testNextTableIifs); err != nil {
		t.Fatalf("exactly %d next-table routes must apply without a degraded error, got %v",
			config.NextTableRuleWindow, err)
	}
	if total := ops.count(unix.AF_INET) + ops.count(unix.AF_INET6); total != 2*config.NextTableRuleWindow {
		t.Fatalf("expected all %d routes programmed at the limit, got %d",
			config.NextTableRuleWindow, total)
	}
}

// TestNextTableApplySkipsUnknownInstanceRoutesBeyondLegacyWindow verifies that
// >100 eligible leaks install cleanly while unknown-instance next-table routes
// are skipped without error (#19587, #20278).
func TestNextTableApplySkipsUnknownInstanceRoutesBeyondLegacyWindow(t *testing.T) {
	instances := []*config.RoutingInstanceConfig{{Name: "dmz-vr", TableID: 101}}

	var routes []*config.StaticRoute
	// Fill the window with valid routes.
	for i := 0; i < config.NextTableRuleWindow; i++ {
		routes = append(routes, &config.StaticRoute{
			Destination: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
			NextTable:   "dmz-vr",
		})
	}
	// Tail: 50 eligible (valid) next-table routes past the cap...
	for i := 0; i < 50; i++ {
		routes = append(routes, &config.StaticRoute{
			Destination: fmt.Sprintf("172.16.%d.0/24", i),
			NextTable:   "dmz-vr",
		})
	}
	// ...plus 30 dangling (unknown-instance) routes that would never install.
	for i := 0; i < 30; i++ {
		routes = append(routes, &config.StaticRoute{
			Destination: fmt.Sprintf("192.168.%d.0/24", i),
			NextTable:   "ghost-vr", // not a defined instance
		})
	}

	ops := newFakeRuleOps()
	nt := &nextTableManager{ops: ops}
	// #19587 lifted the legacy 100-entry cap: all 150 eligible leaks install
	// cleanly while all 30 dangling (unknown-instance) routes are skipped.
	if err := nt.Apply(routes, instances, testNextTableIifs); err != nil {
		t.Fatalf("Apply must succeed after #19587 lifted legacy cap: %v", err)
	}
	wantEligible := config.NextTableRuleWindow + 50
	if total := ops.count(unix.AF_INET) + ops.count(unix.AF_INET6); total != 2*wantEligible {
		t.Errorf("expected only the %d eligible pairs (%d rules), got %d", wantEligible, 2*wantEligible, total)
	}
}

// TestNextTableApplySkipsMalformedCIDRBeyondLegacyWindow verifies that
// >100 valid leaks install cleanly while a malformed-CIDR next-table route is
// skipped without breaking the valid routes (#19587, #20278).
func TestNextTableApplySkipsMalformedCIDRBeyondLegacyWindow(t *testing.T) {
	instances := []*config.RoutingInstanceConfig{{Name: "dmz-vr", TableID: 101}}

	var routes []*config.StaticRoute
	// Fill the window with valid routes.
	for i := 0; i < config.NextTableRuleWindow; i++ {
		routes = append(routes, &config.StaticRoute{
			Destination: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
			NextTable:   "dmz-vr",
		})
	}
	// Tail: 50 eligible (valid) routes past the cap...
	for i := 0; i < 50; i++ {
		routes = append(routes, &config.StaticRoute{
			Destination: fmt.Sprintf("172.16.%d.0/24", i),
			NextTable:   "dmz-vr",
		})
	}
	// ...plus one DEFINED-instance route with an unparseable destination, which
	// the applier skips (no ip rule) and must not count as a dropped leak.
	routes = append(routes, &config.StaticRoute{
		Destination: "10.2.0.0/99", // invalid mask — net.ParseCIDR fails
		NextTable:   "dmz-vr",
	})

	ops := newFakeRuleOps()
	nt := &nextTableManager{ops: ops}
	// #19587 lifted the legacy 100-entry cap: all 150 valid leaks install
	// cleanly while the malformed-CIDR route is skipped.
	if err := nt.Apply(routes, instances, testNextTableIifs); err != nil {
		t.Fatalf("Apply must succeed after #19587 lifted legacy cap: %v", err)
	}
	wantValid := config.NextTableRuleWindow + 50
	if total := ops.count(unix.AF_INET) + ops.count(unix.AF_INET6); total != 2*wantValid {
		t.Errorf("expected only the %d valid pairs (%d rules), got %d", wantValid, 2*wantValid, total)
	}
}

// #6583: the next-table priority window must be drawn down IPv4-FIRST
// regardless of the order the caller hands routes in.
//
// nextTableManager.Apply advances ONE family-blind `prio` in slice order, so
// before this the draw-down order was set entirely by two `append` lines in
// pkg/daemon/daemon_apply_routing.go (v4 statics, then v6 statics) — a
// cross-package convention bound by nothing on either side. The userspace FIB
// mirrors the same cap but draws it down in its OWN order
// (pkg/dataplane/userspace/routes.go: addRoutes("inet.0", ...) then
// addRoutes("inet6.0", ...)), so the two agreed only by coincidence of those
// appends.
//
// Swapping them would have installed 60 v6 + 40 v4 in the kernel against
// 60 v4 + 40 v6 in the FIB: 40 leaks present in the kernel and absent from the
// FIB, 40 the reverse. A leak in the FIB but not the kernel resolves into the
// target VRF on the AF_XDP fast path while a slow-path packet for the same flow
// resolves in the main table — the #6467 verdict split in a new shape.
//
// Nothing was red. The FIB-side test asserts the FIB only, and THIS file's
// kernel-side guard used a `10.%d.%d.0/24` generator, so its
// `count(AF_INET) + count(AF_INET6)` total always carried a zero v6 term and
// could not see a family reordering at all.
//
// The fix is structural rather than an assertion on the caller: Apply orders
// the slice itself, so no caller can get it wrong and the guard cannot rot into
// a check of one caller while a second is added elsewhere. This test therefore
// binds the PROPERTY (v4 draws down first) against a deliberately v6-FIRST
// input — the order the old code would have honoured.
//
// RED-on-revert: delete the `routes = nextTableFamilyOrdered(routes)` line in
// Apply and the v6-first input is honoured verbatim: v6 takes the low
// priorities and the surviving-family counts interchange.
func TestNextTableDrawsDownV4FirstRegardlessOfCallerOrder6583(t *testing.T) {
	instances := []*config.RoutingInstanceConfig{{Name: "dmz-vr", TableID: 101}}

	// Two thirds of a window per family, so the cap bites and exactly one
	// family can be fully installed — which is what makes the draw-down order
	// observable rather than cosmetic.
	perFamily := (config.NextTableRuleWindow * 2) / 3
	v4 := make([]*config.StaticRoute, 0, perFamily)
	v6 := make([]*config.StaticRoute, 0, perFamily)
	for i := 0; i < perFamily; i++ {
		v4 = append(v4, &config.StaticRoute{
			Destination: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
			NextTable:   "dmz-vr",
		})
		v6 = append(v6, &config.StaticRoute{
			Destination: fmt.Sprintf("2001:db8:%x::/64", i),
			NextTable:   "dmz-vr",
		})
	}

	// The caller hands them v6 FIRST — the shape a swapped append pair, or any
	// future second caller, would produce.
	routes := append(append([]*config.StaticRoute{}, v6...), v4...)

	ops := newFakeRuleOps()
	nt := &nextTableManager{ops: ops}
	// #19587 lifted the legacy 100-entry cap: both v4 and v6 sets install in
	// full while preserving deterministic IPv4-first stability and priority order.
	if err := nt.Apply(routes, instances, testNextTableIifs); err != nil {
		t.Fatalf("Apply must succeed after #19587 lifted legacy cap: %v", err)
	}

	gotV4, gotV6 := ops.count(unix.AF_INET), ops.count(unix.AF_INET6)
	if gotV4 != 2*perFamily {
		t.Errorf("v4 installed %d, want %d", gotV4, 2*perFamily)
	}
	if gotV6 != 2*perFamily {
		t.Errorf("v6 installed %d, want %d", gotV6, 2*perFamily)
	}

	// The families must not interleave in the window either: every v4 rule
	// takes a lower priority than every v6 rule. A count-only assertion would
	// pass on an alternating layout that still splits differently from the FIB.
	maxV4, minV6 := -1, 1<<30
	for _, r := range ops.rules[unix.AF_INET] {
		if isNextTableLegacyMainProbeShape(r) || isNextTableMainCarveoutShape(r) || isNextTableMissTerminatorShape(r) {
			continue
		}
		if r.Priority > maxV4 {
			maxV4 = r.Priority
		}
	}
	for _, r := range ops.rules[unix.AF_INET6] {
		if isNextTableLegacyMainProbeShape(r) || isNextTableMainCarveoutShape(r) || isNextTableMissTerminatorShape(r) {
			continue
		}
		if r.Priority < minV6 {
			minV6 = r.Priority
		}
	}
	if gotV6 > 0 && maxV4 >= minV6 {
		t.Errorf("families interleave in the priority window: highest v4 prio %d >= lowest "+
			"v6 prio %d. The FIB draws inet.0 down entirely before inet6.0, so an "+
			"interleaved kernel window splits from it even when the per-family COUNTS match",
			maxV4, minV6)
	}
	// STABILITY within the family. The partition must not reorder v4 among
	// itself: which v4 leaks survive the cap is decided by their relative
	// order, and the FIB's per-family pass walks the config slice in order. A
	// partition that grouped correctly but shuffled inside the group would
	// match on COUNTS and still install a different SET than the FIB.
	byPrio := make([]netlink.Rule, 0, len(ops.rules[unix.AF_INET])/2)
	for _, r := range ops.rules[unix.AF_INET] {
		if !isNextTableLegacyMainProbeShape(r) && !isNextTableMainCarveoutShape(r) && !isNextTableMissTerminatorShape(r) {
			byPrio = append(byPrio, r)
		}
	}
	if len(byPrio) != len(v4) {
		t.Fatalf("IPv4 lookups=%d, want %d", len(byPrio), len(v4))
	}
	for i, r := range byPrio {
		want := v4[i].Destination
		if got := r.Dst.String(); got != want {
			t.Fatalf("v4 rule at cap position %d is %s, want %s — the family partition is "+
				"not STABLE, so the surviving set differs from the FIB's even though the "+
				"per-family counts agree (#6583)", i, got, want)
		}
	}

	assertNextTableLookupsInRange16614(t, ops)
}

// TestNextTableCapHoldsOnMixedFamilyFixture6583 closes the fixture gap this
// file had: every pre-#6583 case here generated `10.%d.%d.0/24` only, so the
// `count(AF_INET) + count(AF_INET6)` totals always summed a real v4 term with a
// zero v6 term. The cap arithmetic was therefore never exercised across
// families at all.
func TestNextTableCapHoldsOnMixedFamilyFixture6583(t *testing.T) {
	instances := []*config.RoutingInstanceConfig{{Name: "dmz-vr", TableID: 101}}

	const over = 20
	n := config.NextTableRuleWindow + over
	routes := make([]*config.StaticRoute, 0, n)
	for i := 0; i < n; i++ {
		if i%2 == 0 {
			routes = append(routes, &config.StaticRoute{
				Destination: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
				NextTable:   "dmz-vr",
			})
			continue
		}
		routes = append(routes, &config.StaticRoute{
			Destination: fmt.Sprintf("2001:db8:%x::/64", i),
			NextTable:   "dmz-vr",
		})
	}

	ops := newFakeRuleOps()
	nt := &nextTableManager{ops: ops}
	// #19587 lifted the legacy 100-entry cap: all mixed-family leaks install.
	if err := nt.Apply(routes, instances, testNextTableIifs); err != nil {
		t.Fatalf("mixed-family Apply(%d) must succeed after #19587: %v", n, err)
	}
	gotV4, gotV6 := ops.count(unix.AF_INET), ops.count(unix.AF_INET6)
	if gotV4+gotV6 != 2*n {
		t.Errorf("mixed-family apply: installed v4=%d v6=%d (total %d), want %d",
			gotV4, gotV6, gotV4+gotV6, 2*n)
	}
	if gotV6 == 0 {
		t.Error("the mixed-family fixture installed ZERO v6 rules — the v6 term is still " +
			"absent, so this guard cannot see a family-ordering change (#6583)")
	}
	assertNextTableLookupsInRange16614(t, ops)
}
