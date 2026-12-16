package routing

import (
	"errors"
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// TestPerInstanceNextTablePriorityDisjointness20056 verifies that per-instance
// next-table lookup (+1) and shadow (+3) priorities stay strictly inside
// (1000, 2000), preserve longest-prefix order, and never collide with either
// LPM rib-group return rules (+0) or the legacy flat-1500 return rule (#20056).
func TestPerInstanceNextTablePriorityDisjointness20056(t *testing.T) {
	for _, bits := range []int{32, 128} {
		rgPrios := make(map[int]bool, bits+2)
		rgPrios[config.LegacyRibGroupReturnRulePriority] = true
		for pl := 0; pl <= bits; pl++ {
			rgPrios[config.RibGroupReturnRulePriority(pl, bits)] = true
		}

		prevLookup := 0
		prevShadow := 0
		for pl := bits; pl >= 0; pl-- {
			lookup := config.PerInstanceNextTableLookupPriority(pl, bits)
			shadow := config.PerInstanceNextTableShadowPriority(pl, bits)

			if lookup <= 1000 || lookup >= 2000 {
				t.Fatalf("bits=%d /%d lookup priority %d outside (1000, 2000)", bits, pl, lookup)
			}
			if shadow <= 1000 || shadow >= 2000 {
				t.Fatalf("bits=%d /%d shadow priority %d outside (1000, 2000)", bits, pl, shadow)
			}
			if lookup >= shadow {
				t.Fatalf("bits=%d /%d lookup %d must precede shadow %d", bits, pl, lookup, shadow)
			}
			if rgPrios[lookup] {
				t.Fatalf("bits=%d /%d lookup priority %d collides with rib-group return", bits, pl, lookup)
			}
			if rgPrios[shadow] {
				t.Fatalf("bits=%d /%d shadow priority %d collides with rib-group return", bits, pl, shadow)
			}
			if prevLookup > 0 && (lookup <= prevShadow || shadow <= prevShadow) {
				t.Fatalf("bits=%d /%d priorities (%d,%d) violate LPM order after previous shadow %d",
					bits, pl, lookup, shadow, prevShadow)
			}
			if !config.IsPerInstanceNextTableRulePriority(lookup, pl, bits) ||
				!config.IsPerInstanceNextTableRulePriority(shadow, pl, bits) {
				t.Fatalf("bits=%d /%d IsPerInstanceNextTableRulePriority false for own slots", bits, pl)
			}
			if config.IsPerInstanceNextTableRulePriority(config.RibGroupReturnRulePriority(pl, bits), pl, bits) {
				t.Fatalf("bits=%d /%d IsPerInstanceNextTableRulePriority matched rib-group slot +0", bits, pl)
			}
			if config.IsPerInstanceNextTableRulePriority(config.LegacyRibGroupReturnRulePriority, pl, bits) {
				t.Fatalf("bits=%d /%d IsPerInstanceNextTableRulePriority matched legacy 1500", bits, pl)
			}
			prevLookup, prevShadow = lookup, shadow
		}
	}

	// Default route (/0) has identical priorities across IPv4 and IPv6 so
	// nil-dst netlink RuleList decoding resolves unambiguously.
	if config.PerInstanceNextTableLookupPriority(0, 32) != config.PerInstanceNextTableLookupPriority(0, 128) {
		t.Fatalf("/0 lookup priority mismatch between v4 and v6")
	}
	if config.PerInstanceNextTableShadowPriority(0, 32) != config.PerInstanceNextTableShadowPriority(0, 128) {
		t.Fatalf("/0 shadow priority mismatch between v4 and v6")
	}
	if !IsPerInstanceNextTableRulePriority(config.PerInstanceNextTableLookupPriority(0, 32), nil) {
		t.Fatalf("nil dst did not match /0 lookup priority")
	}
	if !IsPerInstanceNextTableRulePriority(config.PerInstanceNextTableShadowPriority(0, 32), nil) {
		t.Fatalf("nil dst did not match /0 shadow priority")
	}
	if IsPerInstanceNextTableRulePriority(config.RibGroupReturnRulePriority(0, 32), nil) {
		t.Fatalf("nil dst falsely matched rib-group /0 priority")
	}
}

// TestPerInstanceNextTableApplyTwoVRFAndMainTarget20056 verifies that
// per-instance next-table routes install iif/oif vrf-<source> lookup and
// unreachable shadow rules for named target VRFs and main (inet.0 / inet6.0),
// work on a pure VRF router with no default-instance ingress interfaces, and
// skip forwarding instances, no-install routes, self-loops, and invalid
// suffixes (#20056).
func TestPerInstanceNextTableApplyTwoVRFAndMainTarget20056(t *testing.T) {
	instances := []*config.RoutingInstanceConfig{
		{
			Name:         "alpha",
			InstanceType: "virtual-router",
			TableID:      101,
			StaticRoutes: []*config.StaticRoute{
				{Destination: "10.20.0.0/16", NextTable: "beta", NextTableRaw: "beta.inet.0"},
				{Destination: "10.20.1.0/24", NextTable: "beta", NextTableRaw: "beta.inet.0"},
				{Destination: "198.51.100.0/24", NextTable: "inet.0", NextTableRaw: "inet.0"},
				{Destination: "10.99.0.0/24", NextTable: "beta", NoInstall: true},
				{Destination: "10.88.0.0/24", NextTable: "alpha"},
				{Destination: "10.77.0.0/24", NextTable: "beta", NextTableRaw: "beta.inet.2"},
			},
			Inet6StaticRoutes: []*config.StaticRoute{
				{Destination: "2001:db8:b::/48", NextTable: "beta", NextTableRaw: "beta.inet6.0"},
				{Destination: "2001:db8:ff::/48", NextTable: "inet6.0", NextTableRaw: "inet6.0"},
			},
		},
		{
			Name:         "beta",
			InstanceType: "virtual-router",
			TableID:      102,
		},
		{
			Name:         "gamma",
			InstanceType: "virtual-router",
			TableID:      103,
		},
		{
			Name:         "fwd-only",
			InstanceType: "forwarding",
			TableID:      104,
			StaticRoutes: []*config.StaticRoute{
				{Destination: "10.50.0.0/24", NextTable: "beta"},
			},
		},
	}

	ops := newFakeRuleOps()
	nt := &nextTableManager{ops: ops}

	// Pure VRF router: empty default-instance ingressIfaces must NOT fail.
	if err := nt.Apply(nil, instances, nil); err != nil {
		t.Fatalf("Apply with per-instance next-table routes failed: %v", err)
	}

	// Expected IPv4: 3 valid routes * 2 selectors (iif/oif) * 2 (shadow+lookup) = 12.
	// Expected IPv6: 2 valid routes * 2 selectors (iif/oif) * 2 (shadow+lookup) = 8.
	v4Rules := ops.rules[unix.AF_INET]
	v6Rules := ops.rules[unix.AF_INET6]
	if len(v4Rules) != 12 {
		t.Fatalf("v4 rules count = %d, want 12", len(v4Rules))
	}
	if len(v6Rules) != 8 {
		t.Fatalf("v6 rules count = %d, want 8", len(v6Rules))
	}

	type wantRule struct {
		dst   string
		prio  int
		iif   string
		oif   string
		table int
		typ   uint8
	}
	vrfAlpha := VRFDeviceName("alpha")
	checkHas := func(rules []netlink.Rule, want wantRule) {
		t.Helper()
		for _, r := range rules {
			dstStr := ""
			if r.Dst != nil {
				dstStr = r.Dst.String()
			}
			if dstStr == want.dst && r.Priority == want.prio &&
				r.IifName == want.iif && r.OifName == want.oif &&
				r.Table == want.table && r.Type == want.typ {
				return
			}
		}
		t.Fatalf("missing expected rule %+v in %d rules", want, len(rules))
	}

	// Verify /24 has strictly lower priority than /16, and both iif+oif exist.
	p24Lookup := config.PerInstanceNextTableLookupPriority(24, 32)
	p24Shadow := config.PerInstanceNextTableShadowPriority(24, 32)
	p16Lookup := config.PerInstanceNextTableLookupPriority(16, 32)
	if p24Shadow >= p16Lookup {
		t.Fatalf("/24 shadow %d must precede /16 lookup %d", p24Shadow, p16Lookup)
	}
	checkHas(v4Rules, wantRule{dst: "10.20.1.0/24", prio: p24Lookup, iif: vrfAlpha, table: 102, typ: unix.RTN_UNICAST})
	checkHas(v4Rules, wantRule{dst: "10.20.1.0/24", prio: p24Lookup, oif: vrfAlpha, table: 102, typ: unix.RTN_UNICAST})
	checkHas(v4Rules, wantRule{dst: "10.20.1.0/24", prio: p24Shadow, iif: vrfAlpha, table: -1, typ: nl.FR_ACT_UNREACHABLE})
	checkHas(v4Rules, wantRule{dst: "10.20.1.0/24", prio: p24Shadow, oif: vrfAlpha, table: -1, typ: nl.FR_ACT_UNREACHABLE})
	checkHas(v4Rules, wantRule{dst: "198.51.100.0/24", prio: p24Lookup, iif: vrfAlpha, table: mainTableID, typ: unix.RTN_UNICAST})
	checkHas(v4Rules, wantRule{dst: "198.51.100.0/24", prio: p24Lookup, oif: vrfAlpha, table: mainTableID, typ: unix.RTN_UNICAST})

	p48Lookup := config.PerInstanceNextTableLookupPriority(48, 128)
	p48Shadow := config.PerInstanceNextTableShadowPriority(48, 128)
	checkHas(v6Rules, wantRule{dst: "2001:db8:b::/48", prio: p48Lookup, iif: vrfAlpha, table: 102, typ: unix.RTN_UNICAST})
	checkHas(v6Rules, wantRule{dst: "2001:db8:b::/48", prio: p48Shadow, oif: vrfAlpha, table: -1, typ: nl.FR_ACT_UNREACHABLE})
	checkHas(v6Rules, wantRule{dst: "2001:db8:ff::/48", prio: p48Lookup, iif: vrfAlpha, table: mainTableID, typ: unix.RTN_UNICAST})

	// Ensure no rules leaked to gamma or fwd-only.
	for _, r := range append(v4Rules, v6Rules...) {
		if r.IifName != vrfAlpha && r.OifName != vrfAlpha {
			t.Fatalf("unexpected rule interface selector: iif=%q oif=%q", r.IifName, r.OifName)
		}
	}
}

// TestPerInstanceNextTableCrossManagerIsolation20056 verifies that
// ribGroupManager.clear() leaves per-instance next-table rules untouched and
// nextTableManager.clear() leaves rib-group return rules (LPM +0 and legacy
// 1500) untouched (#20056).
func TestPerInstanceNextTableCrossManagerIsolation20056(t *testing.T) {
	ops := newFakeRuleOps()
	nt := &nextTableManager{ops: ops}
	rg := &ribGroupManager{ops: ops}

	instances := []*config.RoutingInstanceConfig{
		{
			Name:         "alpha",
			InstanceType: "virtual-router",
			TableID:      101,
			StaticRoutes: []*config.StaticRoute{
				{Destination: "10.20.1.0/24", NextTable: "beta"},
			},
		},
		{Name: "beta", InstanceType: "virtual-router", TableID: 102},
	}

	if err := nt.Apply(nil, instances, nil); err != nil {
		t.Fatalf("nextTable Apply: %v", err)
	}

	// Pre-install an LPM rib-group return rule (+0) and a legacy 1500 return rule.
	_, dst24, _ := net.ParseCIDR("10.20.1.0/24")
	rgLPM := netlink.NewRule()
	rgLPM.Family = unix.AF_INET
	rgLPM.Priority = config.RibGroupReturnRulePriority(24, 32)
	rgLPM.Dst = dst24
	rgLPM.IifName = VRFDeviceName("alpha")
	rgLPM.Table = 102
	if err := ops.RuleAdd(rgLPM); err != nil {
		t.Fatalf("add rgLPM: %v", err)
	}

	rgLegacy := netlink.NewRule()
	rgLegacy.Family = unix.AF_INET
	rgLegacy.Priority = config.LegacyRibGroupReturnRulePriority
	rgLegacy.Dst = dst24
	rgLegacy.OifName = VRFDeviceName("alpha")
	rgLegacy.Table = 102
	if err := ops.RuleAdd(rgLegacy); err != nil {
		t.Fatalf("add rgLegacy: %v", err)
	}

	// ribGroupManager.clear() must delete the 2 rib-group return rules and
	// leave all 4 per-instance next-table rules intact.
	if err := rg.clear(); err != nil {
		t.Fatalf("ribGroup clear: %v", err)
	}
	if len(ops.rules[unix.AF_INET]) != 4 {
		t.Fatalf("after ribGroup clear: remaining rules = %d, want 4 per-instance rules", len(ops.rules[unix.AF_INET]))
	}
	for _, r := range ops.rules[unix.AF_INET] {
		if !isPerInstanceNextTableRuleShape(r) {
			t.Fatalf("unexpected non-per-instance rule survived ribGroup clear: %+v", r)
		}
	}

	// Re-add the 2 rib-group return rules, then run nextTableManager.clear():
	// all 4 per-instance next-table rules must be deleted while both rib-group
	// return rules survive.
	if err := ops.RuleAdd(rgLPM); err != nil {
		t.Fatalf("re-add rgLPM: %v", err)
	}
	if err := ops.RuleAdd(rgLegacy); err != nil {
		t.Fatalf("re-add rgLegacy: %v", err)
	}
	if err := nt.clear(); err != nil {
		t.Fatalf("nextTable clear: %v", err)
	}
	if len(ops.rules[unix.AF_INET]) != 2 {
		t.Fatalf("after nextTable clear: remaining rules = %d, want 2 rib-group return rules", len(ops.rules[unix.AF_INET]))
	}
	for _, r := range ops.rules[unix.AF_INET] {
		if isPerInstanceNextTableRuleShape(r) {
			t.Fatalf("per-instance next-table rule survived nextTable clear: %+v", r)
		}
	}
}

// linuxListingRuleOps20056 mirrors Linux netlink RuleList behavior where /0
// rules omit FRA_DST (r.Dst == nil) and fib-rule action (Type) is not decoded.
type linuxListingRuleOps20056 struct {
	*fakeRuleOps
}

func (l *linuxListingRuleOps20056) RuleList(family int) ([]netlink.Rule, error) {
	rules, err := l.fakeRuleOps.RuleList(family)
	if err != nil {
		return nil, err
	}
	out := make([]netlink.Rule, len(rules))
	for i, r := range rules {
		r.Type = 0
		if r.Dst != nil {
			if ones, _ := r.Dst.Mask.Size(); ones == 0 {
				r.Dst = nil
			}
		}
		out[i] = r
	}
	return out, nil
}

func (l *linuxListingRuleOps20056) RuleDel(r *netlink.Rule) error {
	// Match stored /0 rules whether the caller passed r.Dst == nil (from
	// RuleList) or explicit 0.0.0.0/0 / ::/0.
	if r.Dst == nil {
		clone := *r
		if clone.Family == unix.AF_INET6 {
			_, clone.Dst, _ = net.ParseCIDR("::/0")
		} else {
			_, clone.Dst, _ = net.ParseCIDR("0.0.0.0/0")
		}
		r = &clone
	}
	return l.fakeRuleOps.RuleDel(r)
}

// TestPerInstanceNextTableDefaultRouteReconcileAndTeardown20056 proves that /0
// per-instance next-table routes (where Linux RuleList omits FRA_DST and sets
// r.Dst = nil) short-circuit unchanged applies with zero RuleAdd/RuleDel churn
// (#20278) and tear down cleanly when removed (#20056).
func TestPerInstanceNextTableDefaultRouteReconcileAndTeardown20056(t *testing.T) {
	instances := []*config.RoutingInstanceConfig{
		{
			Name:         "alpha",
			InstanceType: "virtual-router",
			TableID:      101,
			StaticRoutes: []*config.StaticRoute{
				{Destination: "0.0.0.0/0", NextTable: "inet.0", NextTableRaw: "inet.0"},
			},
			Inet6StaticRoutes: []*config.StaticRoute{
				{Destination: "::/0", NextTable: "inet6.0", NextTableRaw: "inet6.0"},
			},
		},
	}

	base := newFakeRuleOps()
	ops := &linuxListingRuleOps20056{fakeRuleOps: base}
	nt := &nextTableManager{ops: ops}

	// Initial apply installs 4 v4 + 4 v6 = 8 rules.
	if err := nt.Apply(nil, instances, nil); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	if base.adds != 8 {
		t.Fatalf("initial adds = %d, want 8", base.adds)
	}

	// Unchanged second apply must perform 0 adds and 0 dels even with nil Dst.
	base.adds, base.dels = 0, 0
	if err := nt.Apply(nil, instances, nil); err != nil {
		t.Fatalf("unchanged Apply: %v", err)
	}
	if base.adds != 0 || base.dels != 0 {
		t.Fatalf("unchanged Apply churned rules: adds=%d dels=%d, want 0/0", base.adds, base.dels)
	}

	// Teardown must remove all 8 rules including /0 lookup and shadow rules.
	emptyInstances := []*config.RoutingInstanceConfig{
		{Name: "alpha", InstanceType: "virtual-router", TableID: 101},
	}
	if err := nt.Apply(nil, emptyInstances, nil); err != nil {
		t.Fatalf("teardown Apply: %v", err)
	}
	if len(base.rules[unix.AF_INET]) != 0 || len(base.rules[unix.AF_INET6]) != 0 {
		t.Fatalf("teardown left rules behind: v4=%d v6=%d",
			len(base.rules[unix.AF_INET]), len(base.rules[unix.AF_INET6]))
	}
}

// TestPerInstanceNextTableRollbackOnAddFailure20056 verifies that if adding
// the target lookup fails after installing the unreachable shadow, Apply
// returns an error and rolls back the paired shadows (#20056).
func TestPerInstanceNextTableRollbackOnAddFailure20056(t *testing.T) {
	instances := []*config.RoutingInstanceConfig{
		{
			Name:         "alpha",
			InstanceType: "virtual-router",
			TableID:      101,
			StaticRoutes: []*config.StaticRoute{
				{Destination: "10.20.1.0/24", NextTable: "beta"},
			},
		},
		{Name: "beta", InstanceType: "virtual-router", TableID: 102},
	}

	ops := newFakeRuleOps()
	ops.addErrType = map[uint8]error{unix.RTN_UNICAST: errors.New("injected lookup failure")}
	nt := &nextTableManager{ops: ops}

	if err := nt.Apply(nil, instances, nil); err == nil {
		t.Fatalf("expected Apply error when lookup RuleAdd fails")
	}
	if len(ops.rules[unix.AF_INET]) != 0 {
		t.Fatalf("failed lookup add left %d orphan rules behind, want 0", len(ops.rules[unix.AF_INET]))
	}
}

// TestPerInstanceNextTableSurvivesGlobalEmptyIngressGate20056 verifies that
// when a config has both a global next-table route (blocked by the #9420 empty
// ingress gate) and a per-instance next-table route, Apply still returns the
// #9420 error AND installs the source-VRF-scoped per-instance rules (#20056).
func TestPerInstanceNextTableSurvivesGlobalEmptyIngressGate20056(t *testing.T) {
	globalRoutes := []*config.StaticRoute{
		{Destination: "172.16.0.0/16", NextTable: "beta"},
	}
	instances := []*config.RoutingInstanceConfig{
		{
			Name:         "alpha",
			InstanceType: "virtual-router",
			TableID:      101,
			StaticRoutes: []*config.StaticRoute{
				{Destination: "10.20.1.0/24", NextTable: "beta"},
			},
		},
		{Name: "beta", InstanceType: "virtual-router", TableID: 102},
	}

	ops := newFakeRuleOps()
	nt := &nextTableManager{ops: ops}

	err := nt.Apply(globalRoutes, instances, nil)
	if err == nil {
		t.Fatalf("expected #9420 error for global route with empty ingress")
	}
	if len(ops.rules[unix.AF_INET]) != 4 {
		t.Fatalf("per-instance rules installed = %d, want 4", len(ops.rules[unix.AF_INET]))
	}
}

// TestDesiredPolicyRulePriorityCountsIncludesPerInstanceNextTable20056
// verifies that DesiredPolicyRulePriorityCounts accounts for per-instance
// next-table lookup and unreachable-shadow rules (2 per priority: iif + oif
// vrf-<source>) even when default-instance static routes and default-instance
// ingress interfaces are empty (#20056).
func TestDesiredPolicyRulePriorityCountsIncludesPerInstanceNextTable20056(t *testing.T) {
	cfg := &config.Config{
		RoutingInstances: []*config.RoutingInstanceConfig{
			{
				Name:         "alpha",
				InstanceType: "virtual-router",
				TableID:      101,
				StaticRoutes: []*config.StaticRoute{
					{Destination: "10.20.1.0/24", NextTable: "beta", NextTableRaw: "beta.inet.0"},
					{Destination: "0.0.0.0/0", NextTable: "inet.0", NextTableRaw: "inet.0"},
				},
				Inet6StaticRoutes: []*config.StaticRoute{
					{Destination: "2001:db8:b::/48", NextTable: "beta", NextTableRaw: "beta.inet6.0"},
				},
			},
			{
				Name:         "beta",
				InstanceType: "virtual-router",
				TableID:      102,
			},
		},
	}

	got := DesiredPolicyRulePriorityCounts(cfg)
	gotMap := make(map[policyRulePriorityKey]int, len(got))
	for _, entry := range got {
		gotMap[policyRulePriorityKey{family: entry.Family, priority: entry.Priority}] = entry.Count
	}

	want := map[policyRulePriorityKey]int{
		{family: unix.AF_INET, priority: config.PerInstanceNextTableLookupPriority(24, 32)}:   2,
		{family: unix.AF_INET, priority: config.PerInstanceNextTableShadowPriority(24, 32)}:   2,
		{family: unix.AF_INET, priority: config.PerInstanceNextTableLookupPriority(0, 32)}:    2,
		{family: unix.AF_INET, priority: config.PerInstanceNextTableShadowPriority(0, 32)}:    2,
		{family: unix.AF_INET6, priority: config.PerInstanceNextTableLookupPriority(48, 128)}: 2,
		{family: unix.AF_INET6, priority: config.PerInstanceNextTableShadowPriority(48, 128)}: 2,
	}
	if len(gotMap) != len(want) {
		t.Fatalf("DesiredPolicyRulePriorityCounts = %+v, want %+v", gotMap, want)
	}
	for k, wantCount := range want {
		if gotMap[k] != wantCount {
			t.Fatalf("count for %+v = %d, want %d (all=%+v)", k, gotMap[k], wantCount, gotMap)
		}
	}
}

// TestPerInstanceNextTableClearsStaleGlobalCarveoutWhenGlobalRemoved20056
// verifies that when all global next-table routes are removed while
// per-instance next-table routes remain, nextTableAlreadyInstalled20278 does
// not short-circuit past a stale global slot-0 main-table carve-out rule, so
// Apply clears the stale carve-out cleanly (#20056).
func TestPerInstanceNextTableClearsStaleGlobalCarveoutWhenGlobalRemoved20056(t *testing.T) {
	instances := []*config.RoutingInstanceConfig{
		{
			Name:         "alpha",
			InstanceType: "virtual-router",
			TableID:      101,
			StaticRoutes: []*config.StaticRoute{
				{Destination: "10.20.1.0/24", NextTable: "beta"},
			},
		},
		{Name: "beta", InstanceType: "virtual-router", TableID: 102},
	}

	ops := newFakeRuleOps()
	nt := &nextTableManager{ops: ops}

	// Install the per-instance next-table rules first.
	if err := nt.Apply(nil, instances, nil); err != nil {
		t.Fatalf("initial per-instance Apply: %v", err)
	}

	// Inject a stale global slot-0 main-table carve-out rule left behind from a
	// removed default-instance next-table leak.
	_, carveDst, _ := net.ParseCIDR("192.0.2.0/24")
	staleCarveout := netlink.NewRule()
	staleCarveout.Family = unix.AF_INET
	staleCarveout.Priority = config.RouteLeakNextTableCarveoutPriority(24, 32)
	staleCarveout.Dst = carveDst
	staleCarveout.Table = mainTableID
	staleCarveout.IifName = "ge-0-0-0"
	staleCarveout.SuppressPrefixlen = 23
	if err := ops.RuleAdd(staleCarveout); err != nil {
		t.Fatalf("inject stale carveout: %v", err)
	}

	// Apply with zero global routes and the same per-instance routes must NOT
	// short-circuit: it must sweep the stale carveout and leave only the 4
	// per-instance rules.
	ops.adds, ops.dels = 0, 0
	if err := nt.Apply(nil, instances, nil); err != nil {
		t.Fatalf("reconcile Apply with stale carveout: %v", err)
	}
	if ops.dels == 0 {
		t.Fatal("Apply short-circuited instead of clearing stale global main-table carveout")
	}
	if len(ops.rules[unix.AF_INET]) != 4 {
		t.Fatalf("remaining rules = %d, want only 4 per-instance rules", len(ops.rules[unix.AF_INET]))
	}
	for _, r := range ops.rules[unix.AF_INET] {
		if isNextTableMainCarveoutShape(r) {
			t.Fatalf("stale global main-table carveout survived Apply: %+v", r)
		}
	}
}
