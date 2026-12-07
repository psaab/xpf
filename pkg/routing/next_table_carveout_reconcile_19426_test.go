package routing

import (
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// #19426 hermetic RED-on-revert unit tests for next-table main-table carve-out
// make-before-break differential reconciliation, non-empty preservation on
// netlink errors, #8355 learned-route cap parity (including cross-table VRF
// parity), per-family bounded dynamic carve-out admission, zero-leak teardown
// + fast path, and route-event filtering.

type orderedRuleOps19426 struct {
	*fakeRuleOps
	opsLog    []string
	lists     int
	addFailOn func(*netlink.Rule) error
	delFailOn func(*netlink.Rule) error
}

func newOrderedRuleOps19426() *orderedRuleOps19426 {
	return &orderedRuleOps19426{fakeRuleOps: newFakeRuleOps()}
}

func (o *orderedRuleOps19426) resetLog() {
	o.opsLog = nil
	o.lists = 0
	o.fakeRuleOps.adds = 0
	o.fakeRuleOps.dels = 0
	o.fakeRuleOps.delTypes = nil
}

func (o *orderedRuleOps19426) RuleList(family int) ([]netlink.Rule, error) {
	o.lists++
	return o.fakeRuleOps.RuleList(family)
}

func (o *orderedRuleOps19426) RuleAdd(r *netlink.Rule) error {
	prefix := carveoutRulePrefix(r)
	o.opsLog = append(o.opsLog, fmt.Sprintf("add:%s|%s|sup=%d", prefix, r.IifName, r.SuppressPrefixlen))
	if o.addFailOn != nil {
		if err := o.addFailOn(r); err != nil {
			return err
		}
	}
	return o.fakeRuleOps.RuleAdd(r)
}

func (o *orderedRuleOps19426) RuleDel(r *netlink.Rule) error {
	prefix := carveoutRulePrefix(r)
	o.opsLog = append(o.opsLog, fmt.Sprintf("del:%s|%s|sup=%d|type=%d", prefix, r.IifName, r.SuppressPrefixlen, r.Type))
	if o.delFailOn != nil {
		if err := o.delFailOn(r); err != nil {
			return err
		}
	}
	return o.fakeRuleOps.RuleDel(r)
}

func TestNextTableCarveoutMakeBeforeBreakDifferential19426(t *testing.T) {
	routes := []*config.StaticRoute{
		{Destination: "10.0.0.0/8", NextTable: "red"},
		{Destination: "2001:db8::/32", NextTable: "red"},
		{Destination: "10.1.0.0/16", Discard: true}, // static carve-out
	}
	instances := []*config.RoutingInstanceConfig{{Name: "red", TableID: 100}}
	iifs := []string{"xwan", "xwan2"}

	learned := []LearnedRoute{
		learnedRow17971(mainTableID, unix.AF_INET, "10.2.0.0/16", []string{"192.0.2.1"}, false, false),
		learnedRow17971(mainTableID, unix.AF_INET, "10.3.0.0/16", []string{"192.0.2.1"}, false, false),
		learnedRow17971(mainTableID, unix.AF_INET6, "2001:db8:1::/48", []string{"2001:db8::1"}, false, false),
	}
	ops := newOrderedRuleOps19426()
	nt := &nextTableManager{
		ops:        ops,
		mainRoutes: func() ([]LearnedRoute, error) { return append([]LearnedRoute(nil), learned...), nil },
	}
	if err := nt.Apply(routes, instances, iifs); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// 1. Zero-diff refresh must issue ZERO RuleAdd and ZERO RuleDel calls.
	ops.resetLog()
	if err := nt.RefreshCarveouts(routes, instances, iifs); err != nil {
		t.Fatalf("zero-diff RefreshCarveouts: %v", err)
	}
	if ops.adds != 0 || ops.dels != 0 || len(ops.opsLog) != 0 {
		t.Fatalf("zero-diff refresh mutated rules: adds=%d dels=%d log=%v", ops.adds, ops.dels, ops.opsLog)
	}

	// 2. Delta refresh: withdraw 10.2.0.0/16, keep 10.1.0.0/16 + 10.3.0.0/16 +
	// 2001:db8:1::/48, add 10.4.0.0/16 + 2001:db8:2::/48.
	learned = []LearnedRoute{
		learnedRow17971(mainTableID, unix.AF_INET, "10.3.0.0/16", []string{"192.0.2.1"}, false, false),
		learnedRow17971(mainTableID, unix.AF_INET, "10.4.0.0/16", []string{"192.0.2.2"}, false, false),
		learnedRow17971(mainTableID, unix.AF_INET6, "2001:db8:1::/48", []string{"2001:db8::1"}, false, false),
		learnedRow17971(mainTableID, unix.AF_INET6, "2001:db8:2::/48", []string{"2001:db8::2"}, false, false),
	}
	ops.resetLog()
	if err := nt.RefreshCarveouts(routes, instances, iifs); err != nil {
		t.Fatalf("delta RefreshCarveouts: %v", err)
	}
	if ops.adds != 4 || ops.dels != 2 {
		t.Fatalf("delta refresh ops = (adds=%d, dels=%d), want (4, 2); log=%v", ops.adds, ops.dels, ops.opsLog)
	}
	// Every RuleAdd MUST precede the first RuleDel (make-before-break).
	seenDel := false
	for _, entry := range ops.opsLog {
		if strings.HasPrefix(entry, "del:") {
			seenDel = true
		} else if strings.HasPrefix(entry, "add:") && seenDel {
			t.Fatalf("break-before-make detected: add %q ran after del in log %v", entry, ops.opsLog)
		}
		if strings.Contains(entry, "10.1.0.0/16") ||
			strings.Contains(entry, "10.3.0.0/16") ||
			strings.Contains(entry, "2001:db8:1::/48") {
			t.Fatalf("unchanged carve-out was mutated during delta refresh: %q in %v", entry, ops.opsLog)
		}
	}

	// 3. Legacy unsuppressed rule (SuppressPrefixlen=-1) must be replaced
	// make-before-break by the current suppressed rule (SuppressPrefixlen=15).
	_, dst103, _ := net.ParseCIDR("10.3.0.0/16")
	legacyRule := netlink.NewRule()
	legacyRule.Dst = dst103
	legacyRule.Table = mainTableID
	legacyRule.Priority = config.RouteLeakNextTableCarveoutPriority(16, 32)
	legacyRule.Family = unix.AF_INET
	legacyRule.IifName = "xwan"
	legacyRule.SuppressPrefixlen = -1
	var filtered []netlink.Rule
	for _, r := range ops.rules[unix.AF_INET] {
		if isNextTableMainCarveoutShape(r) && carveoutRulePrefix(&r) == "10.3.0.0/16" && r.IifName == "xwan" {
			continue
		}
		filtered = append(filtered, r)
	}
	ops.rules[unix.AF_INET] = append(filtered, *legacyRule)
	ops.resetLog()
	if err := nt.RefreshCarveouts(routes, instances, iifs); err != nil {
		t.Fatalf("legacy-upgrade RefreshCarveouts: %v", err)
	}
	wantUpgrade := []string{
		"add:10.3.0.0/16|xwan|sup=15",
		fmt.Sprintf("del:10.3.0.0/16|xwan|sup=-1|type=%d", unix.RTN_UNICAST),
	}
	if !slices.Equal(ops.opsLog, wantUpgrade) {
		t.Fatalf("legacy upgrade ops = %v, want %v", ops.opsLog, wantUpgrade)
	}
}

func TestNextTableCarveoutErrorsPreservePriorBand19426(t *testing.T) {
	routes := []*config.StaticRoute{
		{Destination: "10.0.0.0/8", NextTable: "red"},
		{Destination: "2001:db8::/32", NextTable: "red"},
		{Destination: "10.1.0.0/16", Discard: true}, // static carve-out
	}
	instances := []*config.RoutingInstanceConfig{{Name: "red", TableID: 100}}
	iifs := []string{"xwan"}

	setup := func(t *testing.T) (*orderedRuleOps19426, *nextTableManager, *[]LearnedRoute) {
		t.Helper()
		learned := []LearnedRoute{
			learnedRow17971(mainTableID, unix.AF_INET, "10.2.0.0/16", []string{"192.0.2.1"}, false, false),
			learnedRow17971(mainTableID, unix.AF_INET, "10.3.0.0/16", []string{"192.0.2.1"}, false, false),
			learnedRow17971(mainTableID, unix.AF_INET6, "2001:db8:1::/48", []string{"2001:db8::1"}, false, false),
		}
		ops := newOrderedRuleOps19426()
		nt := &nextTableManager{
			ops:        ops,
			mainRoutes: func() ([]LearnedRoute, error) { return append([]LearnedRoute(nil), learned...), nil },
		}
		if err := nt.Apply(routes, instances, iifs); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		return ops, nt, &learned
	}

	t.Run("partial RuleAdd error rolls back only new delta with RTN_UNICAST and preserves prior band", func(t *testing.T) {
		ops, nt, learned := setup(t)
		prior := carveoutKeys17971(ops.fakeRuleOps)
		*learned = []LearnedRoute{
			learnedRow17971(mainTableID, unix.AF_INET, "10.3.0.0/16", []string{"192.0.2.1"}, false, false),
			learnedRow17971(mainTableID, unix.AF_INET, "10.4.0.0/16", []string{"192.0.2.4"}, false, false),
			learnedRow17971(mainTableID, unix.AF_INET, "10.5.0.0/16", []string{"192.0.2.5"}, false, false),
			learnedRow17971(mainTableID, unix.AF_INET6, "2001:db8:1::/48", []string{"2001:db8::1"}, false, false),
		}
		injErr := errors.New("injected netlink ENOBUFS on 10.5.0.0/16")
		ops.addFailOn = func(r *netlink.Rule) error {
			if carveoutRulePrefix(r) == "10.5.0.0/16" {
				return injErr
			}
			return nil
		}
		ops.resetLog()

		err := nt.RefreshCarveouts(routes, instances, iifs)
		if !errors.Is(err, injErr) {
			t.Fatalf("RefreshCarveouts err = %v, want wrapped %v", err, injErr)
		}
		if len(ops.delTypes) != 1 || ops.delTypes[0] != unix.RTN_UNICAST {
			t.Fatalf("rollback RuleDel types = %v, want [RTN_UNICAST]", ops.delTypes)
		}
		after := carveoutKeys17971(ops.fakeRuleOps)
		if len(after) != len(prior) {
			t.Fatalf("prior band was corrupted/emptied on RuleAdd failure: before=%v after=%v", prior, after)
		}
		for k := range prior {
			if !after[k] {
				t.Errorf("prior carve-out %q lost on RuleAdd failure: after=%v", k, after)
			}
		}
		if after["10.4.0.0/16|xwan"] || after["10.5.0.0/16|xwan"] {
			t.Errorf("partial new carve-out survived rollback: after=%v", after)
		}
	})

	t.Run("RuleAdd EEXIST tolerated and excluded from rollback on later add error", func(t *testing.T) {
		ops, nt, learned := setup(t)
		*learned = []LearnedRoute{
			learnedRow17971(mainTableID, unix.AF_INET, "10.3.0.0/16", []string{"192.0.2.1"}, false, false),
			learnedRow17971(mainTableID, unix.AF_INET, "10.4.0.0/16", []string{"192.0.2.4"}, false, false),
			learnedRow17971(mainTableID, unix.AF_INET, "10.5.0.0/16", []string{"192.0.2.5"}, false, false),
			learnedRow17971(mainTableID, unix.AF_INET6, "2001:db8:1::/48", []string{"2001:db8::1"}, false, false),
		}
		// Part A: EEXIST on 10.4.0.0/16 while 10.5.0.0/16 fails -> 10.4.0.0/16
		// MUST NOT be rolled back because RuleAdd reported EEXIST (already present).
		injErr := errors.New("injected ENOBUFS on 10.5.0.0/16")
		ops.addFailOn = func(r *netlink.Rule) error {
			switch carveoutRulePrefix(r) {
			case "10.4.0.0/16":
				return unix.EEXIST
			case "10.5.0.0/16":
				return injErr
			}
			return nil
		}
		ops.resetLog()
		if err := nt.RefreshCarveouts(routes, instances, iifs); !errors.Is(err, injErr) {
			t.Fatalf("RefreshCarveouts err = %v, want %v", err, injErr)
		}
		if ops.dels != 0 {
			t.Fatalf("EEXIST rule was rolled back (dels=%d, log=%v); want 0 dels", ops.dels, ops.opsLog)
		}

		// Part B: EEXIST on 10.4.0.0/16 while 10.5.0.0/16 succeeds -> overall nil.
		ops.addFailOn = func(r *netlink.Rule) error {
			if carveoutRulePrefix(r) == "10.4.0.0/16" {
				return unix.EEXIST
			}
			return nil
		}
		if err := nt.RefreshCarveouts(routes, instances, iifs); err != nil {
			t.Fatalf("RefreshCarveouts with EEXIST = %v, want nil", err)
		}
	})

	t.Run("RuleList error on one family leaves both families untouched", func(t *testing.T) {
		ops, nt, learned := setup(t)
		prior := carveoutKeys17971(ops.fakeRuleOps)
		*learned = nil
		injErr := errors.New("injected AF_INET6 RuleList failure")
		ops.failList(unix.AF_INET6, injErr)
		ops.resetLog()

		err := nt.RefreshCarveouts(routes, instances, iifs)
		if !errors.Is(err, injErr) {
			t.Fatalf("RefreshCarveouts err = %v, want wrapped %v", err, injErr)
		}
		if ops.adds != 0 || ops.dels != 0 {
			t.Fatalf("RuleList failure still mutated rules: adds=%d dels=%d log=%v", ops.adds, ops.dels, ops.opsLog)
		}
		after := carveoutKeys17971(ops.fakeRuleOps)
		if len(after) != len(prior) {
			t.Fatalf("prior band changed on RuleList failure: before=%v after=%v", prior, after)
		}
	})

	t.Run("RuleDel error on stale rule keeps converged adds and ENOENT is tolerated", func(t *testing.T) {
		ops, nt, learned := setup(t)
		*learned = []LearnedRoute{
			learnedRow17971(mainTableID, unix.AF_INET, "10.3.0.0/16", []string{"192.0.2.1"}, false, false),
			learnedRow17971(mainTableID, unix.AF_INET, "10.4.0.0/16", []string{"192.0.2.4"}, false, false),
			learnedRow17971(mainTableID, unix.AF_INET6, "2001:db8:1::/48", []string{"2001:db8::1"}, false, false),
		}
		injErr := errors.New("injected RuleDel EBUSY")
		ops.delFailOn = func(r *netlink.Rule) error {
			if carveoutRulePrefix(r) == "10.2.0.0/16" {
				return injErr
			}
			return nil
		}

		err := nt.RefreshCarveouts(routes, instances, iifs)
		if !errors.Is(err, injErr) {
			t.Fatalf("RefreshCarveouts err = %v, want wrapped %v", err, injErr)
		}
		after := carveoutKeys17971(ops.fakeRuleOps)
		for _, wantKey := range []string{"10.1.0.0/16|xwan", "10.3.0.0/16|xwan", "10.4.0.0/16|xwan", "2001:db8:1::/48|xwan"} {
			if !after[wantKey] {
				t.Errorf("RuleDel failure dropped desired carve-out %q: after=%v", wantKey, after)
			}
		}

		// ENOENT on stale rule delete must be tolerated as already converged.
		ops.delFailOn = func(r *netlink.Rule) error {
			if carveoutRulePrefix(r) == "10.2.0.0/16" {
				return unix.ENOENT
			}
			return nil
		}
		if err := nt.RefreshCarveouts(routes, instances, iifs); err != nil {
			t.Fatalf("RefreshCarveouts with ENOENT stale delete = %v, want nil", err)
		}
	})

	t.Run("duplicate desired deduped, unkeyable desired skipped, duplicate kernel rule pruned", func(t *testing.T) {
		ops := newOrderedRuleOps19426()
		nt := &nextTableManager{ops: ops}
		_, dst101, _ := net.ParseCIDR("10.1.0.0/16")
		mkRule := func() *netlink.Rule {
			r := netlink.NewRule()
			r.Dst = dst101
			r.Table = mainTableID
			r.Priority = config.RouteLeakNextTableCarveoutPriority(16, 32)
			r.Family = unix.AF_INET
			r.IifName = "xwan"
			r.SuppressPrefixlen = 15
			return r
		}
		badRule := netlink.NewRule()
		badRule.Dst = nil // unkeyable: carveoutRuleKey returns !ok
		badRule.Family = unix.AF_INET
		badRule.IifName = "xwan"

		// Duplicate entries in desired + unkeyable rule -> exactly 1 RuleAdd.
		if err := nt.reconcileDesiredMainCarveouts([]*netlink.Rule{mkRule(), mkRule(), badRule}); err != nil {
			t.Fatalf("reconcileDesiredMainCarveouts: %v", err)
		}
		if ops.adds != 1 || ops.dels != 0 {
			t.Fatalf("duplicate/bad desired ops = (adds=%d dels=%d), want (1, 0)", ops.adds, ops.dels)
		}

		// Inject a duplicate copy of the identical rule into kernel state ->
		// reconcile must prune the extra copy (1 RuleDel, 0 RuleAdd) and leave 1 copy.
		dup := *mkRule()
		dup.Type = unix.RTN_UNICAST
		ops.rules[unix.AF_INET] = append(ops.rules[unix.AF_INET], dup)
		ops.resetLog()
		if err := nt.reconcileDesiredMainCarveouts([]*netlink.Rule{mkRule()}); err != nil {
			t.Fatalf("reconcileDesiredMainCarveouts(dup kernel): %v", err)
		}
		if ops.adds != 0 || ops.dels != 1 {
			t.Fatalf("duplicate kernel prune ops = (adds=%d dels=%d), want (0, 1)", ops.adds, ops.dels)
		}
		remaining := 0
		for _, r := range ops.rules[unix.AF_INET] {
			if isNextTableMainCarveoutShape(r) && carveoutRulePrefix(&r) == "10.1.0.0/16" {
				remaining++
			}
		}
		if remaining != 1 {
			t.Fatalf("remaining copies after duplicate prune = %d, want 1", remaining)
		}
	})
}

func TestNextTableCarveoutZeroLeakTeardown19426(t *testing.T) {
	leakRoutes := []*config.StaticRoute{
		{Destination: "10.0.0.0/8", NextTable: "red"},
		{Destination: "10.1.0.0/16", Discard: true},
	}
	noLeakRoutes := []*config.StaticRoute{
		{Destination: "10.1.0.0/16", Discard: true},
	}
	instances := []*config.RoutingInstanceConfig{{Name: "red", TableID: 100}}
	iifs := []string{"xwan"}
	learned := []LearnedRoute{
		learnedRow17971(mainTableID, unix.AF_INET, "10.2.0.0/16", []string{"192.0.2.1"}, false, false),
	}

	t.Run("Apply(leaks) -> RefreshCarveouts(noLeaks) tears down once then fast-paths", func(t *testing.T) {
		dumps := 0
		ops := newOrderedRuleOps19426()
		nt := &nextTableManager{
			ops: ops,
			mainRoutes: func() ([]LearnedRoute, error) {
				dumps++
				return learned, nil
			},
		}
		if err := nt.Apply(leakRoutes, instances, iifs); err != nil {
			t.Fatalf("Apply(leaks): %v", err)
		}
		if got := len(carveoutKeys17971(ops.fakeRuleOps)); got != 2 {
			t.Fatalf("carve-outs after Apply = %d, want 2", got)
		}
		if !nt.CarveoutsMayExist() {
			t.Fatal("CarveoutsMayExist = false after installing carve-outs, want true")
		}

		// Transition to zero leaks via RefreshCarveouts: must delete lingering
		// carve-outs without dumping learned routes, then clear carveoutsMayExist.
		dumps = 0
		ops.resetLog()
		if err := nt.RefreshCarveouts(noLeakRoutes, instances, iifs); err != nil {
			t.Fatalf("RefreshCarveouts(noLeaks): %v", err)
		}
		if dumps != 0 {
			t.Fatalf("zero-leak teardown dumped mainRoutes %d times, want 0", dumps)
		}
		if got := len(carveoutKeys17971(ops.fakeRuleOps)); got != 0 {
			t.Fatalf("lingering carve-outs survived RefreshCarveouts(noLeaks): %v", carveoutKeys17971(ops.fakeRuleOps))
		}
		if nt.CarveoutsMayExist() {
			t.Fatal("CarveoutsMayExist still true after clean zero-leak teardown")
		}

		// Subsequent zero-leak RefreshCarveouts must issue ZERO netlink calls.
		ops.resetLog()
		if err := nt.RefreshCarveouts(noLeakRoutes, instances, iifs); err != nil {
			t.Fatalf("second RefreshCarveouts(noLeaks): %v", err)
		}
		if dumps != 0 || ops.lists != 0 || ops.adds != 0 || ops.dels != 0 {
			t.Fatalf("steady-state zero-leak refresh did work: dumps=%d lists=%d adds=%d dels=%d",
				dumps, ops.lists, ops.adds, ops.dels)
		}
	})

	t.Run("Apply(leaks) -> Apply(noLeaks) clears all rules with 0 dumps and exactly 2 RuleLists", func(t *testing.T) {
		dumps := 0
		ops := newOrderedRuleOps19426()
		nt := &nextTableManager{
			ops: ops,
			mainRoutes: func() ([]LearnedRoute, error) {
				dumps++
				return learned, nil
			},
		}
		if err := nt.Apply(leakRoutes, instances, iifs); err != nil {
			t.Fatalf("Apply(leaks): %v", err)
		}
		dumps = 0
		ops.resetLog()
		if err := nt.Apply(noLeakRoutes, instances, iifs); err != nil {
			t.Fatalf("Apply(noLeaks): %v", err)
		}
		if total := ops.count(unix.AF_INET) + ops.count(unix.AF_INET6); total != 0 {
			t.Fatalf("Apply(noLeaks) left %d rules, want 0", total)
		}
		if dumps != 0 {
			t.Fatalf("Apply(noLeaks) dumped mainRoutes %d times, want 0", dumps)
		}
		// Exactly 2 RuleList calls (AF_INET + AF_INET6 in clear()); a missing
		// len(admittedLeakRoutes) > 0 guard in Apply would issue 4.
		if ops.lists != 2 {
			t.Fatalf("Apply(noLeaks) RuleList calls = %d, want 2 (clear only, no redundant reconcile)", ops.lists)
		}
	})

	t.Run("Prepare+Reconcile zero-leak teardown and failed clear retains carveoutsMayExist", func(t *testing.T) {
		ops := newOrderedRuleOps19426()
		nt := &nextTableManager{
			ops:        ops,
			mainRoutes: func() ([]LearnedRoute, error) { return learned, nil },
		}
		if err := nt.Apply(leakRoutes, instances, iifs); err != nil {
			t.Fatalf("Apply(leaks): %v", err)
		}
		// Inject a clear() failure on Apply(noLeaks) -> carveoutsMayExist stays true.
		ops.failList(unix.AF_INET, errors.New("transient AF_INET list error"))
		if err := nt.Apply(noLeakRoutes, instances, iifs); err == nil {
			t.Fatal("Apply(noLeaks) with failing clear() returned nil, want error")
		}
		if !nt.CarveoutsMayExist() {
			t.Fatal("failed clear() cleared carveoutsMayExist despite surviving AF_INET carve-outs")
		}
		// Clear the list error: PrepareCarveouts(noLeaks) + ReconcilePreparedCarveouts
		// must tear down the surviving carve-outs!
		ops.listErr = nil
		prep, err := nt.PrepareCarveouts(noLeakRoutes, instances, iifs)
		if err != nil {
			t.Fatalf("PrepareCarveouts(noLeaks): %v", err)
		}
		if err := nt.ReconcilePreparedCarveouts(prep); err != nil {
			t.Fatalf("ReconcilePreparedCarveouts(noLeaks): %v", err)
		}
		if got := len(carveoutKeys17971(ops.fakeRuleOps)); got != 0 {
			t.Fatalf("ReconcilePreparedCarveouts(noLeaks) left %d carve-outs, want 0", got)
		}
		ops.resetLog()
		if err := nt.ReconcilePreparedCarveouts(prep); err != nil {
			t.Fatalf("second ReconcilePreparedCarveouts(noLeaks): %v", err)
		}
		if ops.lists != 0 || ops.dels != 0 {
			t.Fatalf("second zero-leak ReconcilePreparedCarveouts did work: lists=%d dels=%d", ops.lists, ops.dels)
		}
	})
}

func TestNextTableDynamicCarveoutCapAndDeterminism19426(t *testing.T) {
	routes := []*config.StaticRoute{
		{Destination: "0.0.0.0/0", NextTable: "red"},
		{Destination: "::/0", NextTable: "red"},
		{Destination: "10.0.0.0/24", Discard: true}, // static must NOT charge dynamic cap
	}
	instances := []*config.RoutingInstanceConfig{{Name: "red", TableID: 100}}
	iifs := []string{"xwan2", "xwan1"} // intentionally unsorted to prove deterministic sorting

	// Under-cap negative control: must NOT increment NextTableDynamicCarveoutCapHits.
	beforeUnder := NextTableDynamicCarveoutCapHits()
	underOps := newOrderedRuleOps19426()
	underNT := &nextTableManager{
		ops:                       underOps,
		maxDynamicCarveoutsPerFam: 10,
		mainRoutes: func() ([]LearnedRoute, error) {
			return []LearnedRoute{
				{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.1.0.0/24", NextHops: []string{"192.0.2.1"}, Protocol: "bgp"},
			}, nil
		},
	}
	if err := underNT.Apply(routes, instances, iifs); err != nil {
		t.Fatalf("under-cap Apply: %v", err)
	}
	if got := NextTableDynamicCarveoutCapHits(); got != beforeUnder {
		t.Fatalf("under-cap Apply incremented NextTableDynamicCarveoutCapHits: %d -> %d", beforeUnder, got)
	}

	// Build 1 multi-protocol prefix (bgp + ospf on 10.9.0.0/16 — must promote to
	// non-BGP tier regardless of order!), 1 static-dup v4, 4 BGP v4, and 2 BGP v6.
	baseLearned := []LearnedRoute{
		{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.0.0.0/24", NextHops: []string{"192.0.2.1"}, Protocol: "bgp"},
		{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.9.0.0/16", NextHops: []string{"192.0.2.8"}, Protocol: "bgp"},
		{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.1.0.0/16", NextHops: []string{"192.0.2.1"}, Protocol: "bgp"},
		{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.2.0.0/24", NextHops: []string{"192.0.2.1"}, Protocol: "bgp"},
		{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.3.0.1/32", NextHops: []string{"192.0.2.1"}, Protocol: "bgp"},
		{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.4.0.1/32", NextHops: []string{"192.0.2.1"}, Protocol: "bgp"},
		{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.9.0.0/16", NextHops: []string{"192.0.2.9"}, Protocol: "ospf"},
		{TableID: mainTableID, Family: unix.AF_INET6, Destination: "2001:db8:1::/48", NextHops: []string{"2001:db8::1"}, Protocol: "bgp"},
		{TableID: mainTableID, Family: unix.AF_INET6, Destination: "2001:db8:2::/64", NextHops: []string{"2001:db8::2"}, Protocol: "bgp"},
	}

	// Discarded PrepareCarveouts MUST NOT increment NextTableDynamicCarveoutCapHits.
	beforePrep := NextTableDynamicCarveoutCapHits()
	discardNT := &nextTableManager{
		ops:                       newOrderedRuleOps19426(),
		maxDynamicCarveoutsPerFam: 5,
		mainRoutes:                func() ([]LearnedRoute, error) { return baseLearned, nil },
	}
	if _, err := discardNT.PrepareCarveouts(routes, instances, iifs); err != nil {
		t.Fatalf("PrepareCarveouts: %v", err)
	}
	if got := NextTableDynamicCarveoutCapHits(); got != beforePrep {
		t.Fatalf("discarded PrepareCarveouts inflated NextTableDynamicCarveoutCapHits: %d -> %d", beforePrep, got)
	}

	// Cap = 5 rules per family with 2 iifs => prefix-atomic admission fits at most
	// 2 dynamic prefixes (4 rules) per family.
	beforeHits := NextTableDynamicCarveoutCapHits()
	runWithOrder := func(input []LearnedRoute) map[string]bool {
		ops := newOrderedRuleOps19426()
		nt := &nextTableManager{
			ops:                       ops,
			maxDynamicCarveoutsPerFam: 5,
			mainRoutes:                func() ([]LearnedRoute, error) { return input, nil },
		}
		if err := nt.Apply(routes, instances, iifs); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		return carveoutKeys17971(ops.fakeRuleOps)
	}

	got1 := runWithOrder(baseLearned)
	if NextTableDynamicCarveoutCapHits() <= beforeHits {
		t.Fatal("NextTableDynamicCarveoutCapHits did not increment when applied dynamic cap omitted prefixes")
	}
	reversed := slices.Clone(baseLearned)
	slices.Reverse(reversed)
	got2 := runWithOrder(reversed)
	if len(got1) != len(got2) {
		t.Fatalf("non-deterministic cap selection across input orders: %v vs %v", got1, got2)
	}
	for k := range got1 {
		if !got2[k] {
			t.Fatalf("non-deterministic cap selection: %q present in order 1 but missing in order 2", k)
		}
	}
	wantPrefixes := []string{"10.0.0.0/24", "10.9.0.0/16", "10.3.0.1/32", "2001:db8:1::/48", "2001:db8:2::/64"}
	if len(got1) != len(wantPrefixes)*2 {
		t.Fatalf("admitted carve-outs = %d (%v), want %d", len(got1), got1, len(wantPrefixes)*2)
	}
	for _, pfx := range wantPrefixes {
		for _, iif := range []string{"xwan1", "xwan2"} {
			if !got1[pfx+"|"+iif] {
				t.Errorf("missing expected carve-out %s|%s in %v", pfx, iif, got1)
			}
		}
	}
	for _, omitted := range []string{"10.4.0.1/32", "10.2.0.0/24", "10.1.0.0/16"} {
		if got1[omitted+"|xwan1"] || got1[omitted+"|xwan2"] {
			t.Errorf("over-cap BGP prefix %s leaked past cap: %v", omitted, got1)
		}
	}
}

func TestNextTableDynamicCarveoutLearnedCapParity8355And19426(t *testing.T) {
	routes := []*config.StaticRoute{{Destination: "0.0.0.0/0", NextTable: "red"}}
	instances := []*config.RoutingInstanceConfig{{Name: "red", TableID: 100}}

	t.Run("main BGP flood shed while healthy OSPF survives", func(t *testing.T) {
		learned := []LearnedRoute{
			{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.50.0.0/24", NextHops: []string{"192.0.2.1"}, Protocol: "ospf"},
			{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.51.0.0/24", NextHops: []string{"192.0.2.1"}, Protocol: "ospf"},
		}
		for i := range 20 {
			learned = append(learned, LearnedRoute{
				TableID:     mainTableID,
				Family:      unix.AF_INET,
				Destination: fmt.Sprintf("10.60.%d.0/24", i),
				NextHops:    []string{"192.0.2.2"},
				Protocol:    "bgp",
			})
		}
		ops := newOrderedRuleOps19426()
		nt := &nextTableManager{
			ops:             ops,
			learnedRouteCap: 10,
			mainRoutes:      func() ([]LearnedRoute, error) { return learned, nil },
		}
		if err := nt.Apply(routes, instances, []string{"xwan"}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		got := carveoutKeys17971(ops.fakeRuleOps)
		if len(got) != 2 || !got["10.50.0.0/24|xwan"] || !got["10.51.0.0/24|xwan"] {
			t.Fatalf("carve-outs after #8355 group shed = %v, want only the 2 OSPF prefixes", got)
		}
		if wantKey := fmt.Sprintf("%d:%d:bgp", mainTableID, unix.AF_INET); nt.LastLearnedCapShedKey() != wantKey {
			t.Fatalf("LastLearnedCapShedKey = %q, want %q", nt.LastLearnedCapShedKey(), wantKey)
		}
	})

	t.Run("cross-table parity: main BGP + VRF OSPF combined exceed cap", func(t *testing.T) {
		// Main table has 6 BGP + 1 OSPF (= 7, below cap=10 on its own).
		// VRF table 100 has 5 OSPF routes -> combined = 12 > cap=10!
		// CapLearnedRouteGroups sheds (254, AF_INET, bgp), leaving 1 main OSPF + 5 VRF OSPF.
		var dumpedTables []int
		learned := []LearnedRoute{
			{TableID: mainTableID, Family: unix.AF_INET, Destination: "10.70.0.0/24", NextHops: []string{"192.0.2.1"}, Protocol: "ospf"},
		}
		for i := range 6 {
			learned = append(learned, LearnedRoute{
				TableID:     mainTableID,
				Family:      unix.AF_INET,
				Destination: fmt.Sprintf("10.71.%d.0/24", i),
				NextHops:    []string{"192.0.2.2"},
				Protocol:    "bgp",
			})
		}
		for i := range 5 {
			learned = append(learned, LearnedRoute{
				TableID:     100,
				Family:      unix.AF_INET,
				Destination: fmt.Sprintf("10.72.%d.0/24", i),
				NextHops:    []string{"192.0.2.3"},
				Protocol:    "ospf",
			})
		}
		ops := newOrderedRuleOps19426()
		nt := &nextTableManager{
			ops:             ops,
			learnedRouteCap: 10,
			learnedRoutes: func(tableIDs []int) ([]LearnedRoute, error) {
				dumpedTables = append([]int(nil), tableIDs...)
				return learned, nil
			},
		}
		if err := nt.Apply(routes, instances, []string{"xwan"}); err != nil {
			t.Fatalf("Apply(cross-table): %v", err)
		}
		if !slices.Equal(dumpedTables, []int{mainTableID, 100}) {
			t.Fatalf("learnedRoutes dumped tables %v, want [%d 100]", dumpedTables, mainTableID)
		}
		got := carveoutKeys17971(ops.fakeRuleOps)
		if len(got) != 1 || !got["10.70.0.0/24|xwan"] {
			t.Fatalf("cross-table shed carve-outs = %v, want only main OSPF 10.70.0.0/24|xwan", got)
		}
	})
}

func TestNextTableCarveoutZeroLeakFastPath19426(t *testing.T) {
	dumpCalls := 0
	ops := newOrderedRuleOps19426()
	nt := &nextTableManager{
		ops: ops,
		mainRoutes: func() ([]LearnedRoute, error) {
			dumpCalls++
			return nil, errors.New("mainRoutes must not be called when zero next-table leaks are admitted")
		},
	}
	instances := []*config.RoutingInstanceConfig{{Name: "red", TableID: 100}}
	noLeakRoutes := []*config.StaticRoute{{Destination: "10.1.0.0/16", Discard: true}}

	if err := nt.RefreshCarveouts(noLeakRoutes, instances, []string{"xwan"}); err != nil {
		t.Fatalf("RefreshCarveouts (zero leaks): %v", err)
	}
	if dumpCalls != 0 || ops.lists != 0 || ops.adds != 0 || ops.dels != 0 {
		t.Fatalf("zero-leak RefreshCarveouts did work: dumps=%d lists=%d adds=%d dels=%d",
			dumpCalls, ops.lists, ops.adds, ops.dels)
	}

	unknownLeak := []*config.StaticRoute{{Destination: "10.0.0.0/8", NextTable: "missing"}}
	if err := nt.RefreshCarveouts(unknownLeak, instances, []string{"xwan"}); err != nil {
		t.Fatalf("RefreshCarveouts (unknown instance): %v", err)
	}
	if dumpCalls != 0 || ops.lists != 0 {
		t.Fatalf("unknown-instance RefreshCarveouts did work: dumps=%d lists=%d", dumpCalls, ops.lists)
	}

	if err := nt.Apply(noLeakRoutes, instances, []string{"xwan"}); err != nil {
		t.Fatalf("Apply (zero leaks): %v", err)
	}
	if dumpCalls != 0 {
		t.Fatalf("zero-leak Apply called mainRoutes %d times, want 0", dumpCalls)
	}
}

func TestRouteUpdateAffectsNextTableCarveouts19426(t *testing.T) {
	routes := []*config.StaticRoute{
		{Destination: "10.0.0.0/8", NextTable: "red"},
		{Destination: "2001:db8::/32", NextTable: "red"},
	}
	instances := []*config.RoutingInstanceConfig{{Name: "red", TableID: 100}}
	iifs := []string{"xwan"}
	mustCIDR := func(s string) *net.IPNet {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", s, err)
		}
		return n
	}

	cases := []struct {
		name    string
		routes  []*config.StaticRoute
		tableID int
		family  int
		dst     *net.IPNet
		want    bool
	}{
		{"main v4 strictly inside leak", routes, mainTableID, unix.AF_INET, mustCIDR("10.1.0.0/16"), true},
		{"main v4 family inferred from dst", routes, mainTableID, 0, mustCIDR("10.1.0.0/16"), true},
		{"main v6 strictly inside leak", routes, mainTableID, unix.AF_INET6, mustCIDR("2001:db8:1::/48"), true},
		{"main v6 family inferred from dst", routes, mainTableID, 0, mustCIDR("2001:db8:1::/48"), true},
		{"main v4 equal to leak", routes, mainTableID, unix.AF_INET, mustCIDR("10.0.0.0/8"), false},
		{"main v4 broader than leak", routes, mainTableID, unix.AF_INET, mustCIDR("10.0.0.0/7"), false},
		{"main v4 outside leak", routes, mainTableID, unix.AF_INET, mustCIDR("192.0.2.0/24"), false},
		{"main v6 equal to leak", routes, mainTableID, unix.AF_INET6, mustCIDR("2001:db8::/32"), false},
		{"main v6 broader than leak", routes, mainTableID, unix.AF_INET6, mustCIDR("2001:db8::/16"), false},
		{"main v6 outside leak", routes, mainTableID, unix.AF_INET6, mustCIDR("2001:db9::/48"), false},
		{"main default nil dst", routes, mainTableID, unix.AF_INET, nil, false},
		{"non-main VRF table inside leak prefix", routes, 100, unix.AF_INET, mustCIDR("10.1.0.0/16"), false},
		{"zero leaks configured", nil, mainTableID, unix.AF_INET, mustCIDR("10.1.0.0/16"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RouteUpdateAffectsNextTableCarveouts(tc.routes, instances, iifs, tc.tableID, tc.family, tc.dst)
			if got != tc.want {
				t.Errorf("RouteUpdateAffectsNextTableCarveouts = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNextTableCarveoutBoundedAt50kBGPRoutes19426(t *testing.T) {
	const numRoutes = 50000
	learned := make([]LearnedRoute, numRoutes)
	for i := range numRoutes {
		learned[i] = LearnedRoute{
			TableID:     mainTableID,
			Family:      unix.AF_INET,
			Destination: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
			NextHops:    []string{"192.0.2.1"},
			Protocol:    "bgp",
		}
	}
	routes := []*config.StaticRoute{{Destination: "0.0.0.0/0", NextTable: "red"}}
	instances := []*config.RoutingInstanceConfig{{Name: "red", TableID: 100}}
	iifs := []string{"xwan0", "xwan1", "xwan2", "xwan3"}

	ops := newOrderedRuleOps19426()
	nt := &nextTableManager{
		ops:        ops,
		mainRoutes: func() ([]LearnedRoute, error) { return learned, nil },
	}
	if err := nt.Apply(routes, instances, iifs); err != nil {
		t.Fatalf("Apply(50k): %v", err)
	}
	installed := len(carveoutKeys17971(ops.fakeRuleOps))
	if installed == 0 || installed > MaxNextTableDynamicCarveoutRulesPerFamily {
		t.Fatalf("installed dynamic carve-outs = %d, want in (0, %d]", installed, MaxNextTableDynamicCarveoutRulesPerFamily)
	}
	if installed%len(iifs) != 0 {
		t.Fatalf("installed dynamic carve-outs = %d, not a multiple of ingress count %d (must be prefix-atomic)", installed, len(iifs))
	}

	ops.resetLog()
	if err := nt.RefreshCarveouts(routes, instances, iifs); err != nil {
		t.Fatalf("steady-state RefreshCarveouts(50k): %v", err)
	}
	if ops.adds != 0 || ops.dels != 0 {
		t.Fatalf("steady-state 50k refresh mutated rules: adds=%d dels=%d", ops.adds, ops.dels)
	}

	learned = append(learned, LearnedRoute{
		TableID:     mainTableID,
		Family:      unix.AF_INET,
		Destination: "10.250.250.1/32",
		NextHops:    []string{"192.0.2.9"},
		Protocol:    "bgp",
	})
	ops.resetLog()
	if err := nt.RefreshCarveouts(routes, instances, iifs); err != nil {
		t.Fatalf("1-route churn RefreshCarveouts(50k): %v", err)
	}
	if ops.adds != len(iifs) || ops.dels != len(iifs) {
		t.Fatalf("1-route churn ops = (adds=%d, dels=%d), want (%d, %d)", ops.adds, ops.dels, len(iifs), len(iifs))
	}
	seenDel := false
	for _, entry := range ops.opsLog {
		if strings.HasPrefix(entry, "del:") {
			seenDel = true
		} else if strings.HasPrefix(entry, "add:") && seenDel {
			t.Fatalf("1-route churn broke make-before-break order: %v", ops.opsLog)
		}
	}
}

// BenchmarkNextTableCarveoutKernelScale19426 measures real-kernel netns
// PrepareCarveouts (outside applySem), ReconcilePreparedCarveouts (inside
// applySem), and kernel RPDB lookup latency at 5k / 20k / 50k BGP routes under
// a 0.0.0.0/0 next-table leak (#19426). Honors b.N properly so standard
// `go test -bench=BenchmarkNextTableCarveoutKernelScale19426 ./pkg/routing`
// terminates cleanly.
func BenchmarkNextTableCarveoutKernelScale19426(b *testing.B) {
	for _, count := range []int{5000, 20000, 50000} {
		b.Run(fmt.Sprintf("bgp_%d", count), func(b *testing.B) {
			if _, err := testguard.EnterNewNetns(b); err != nil {
				b.Fatalf("private netns unavailable (run under testguard-run.sh or unshare -rn): %v", err)
			}
			_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644)
			h, err := netlink.NewHandle()
			if err != nil {
				b.Fatalf("netlink.NewHandle: %v", err)
			}
			defer h.Close()

			iifs := []string{"xwan0", "xwan1", "xwan2", "xwan3"}
			for _, name := range append(slices.Clone(iifs), "xred") {
				la := netlink.NewLinkAttrs()
				la.Name = name
				if err := h.LinkAdd(&netlink.Dummy{LinkAttrs: la}); err != nil {
					b.Fatalf("LinkAdd(%s): %v", name, err)
				}
				link, err := h.LinkByName(name)
				if err != nil {
					b.Fatalf("LinkByName(%s): %v", name, err)
				}
				if err := h.LinkSetUp(link); err != nil {
					b.Fatalf("LinkSetUp(%s): %v", name, err)
				}
			}
			xwan0, err := h.LinkByName("xwan0")
			if err != nil {
				b.Fatalf("LinkByName(xwan0): %v", err)
			}
			xred, err := h.LinkByName("xred")
			if err != nil {
				b.Fatalf("LinkByName(xred): %v", err)
			}
			addr, err := netlink.ParseAddr("203.0.113.1/24")
			if err != nil {
				b.Fatalf("ParseAddr: %v", err)
			}
			if err := h.AddrAdd(xwan0, addr); err != nil {
				b.Fatalf("AddrAdd: %v", err)
			}
			_, defaultNet, _ := net.ParseCIDR("0.0.0.0/0")
			if err := h.RouteAdd(&netlink.Route{
				LinkIndex: xred.Attrs().Index,
				Dst:       defaultNet,
				Table:     100,
			}); err != nil {
				b.Fatalf("RouteAdd(table 100 default): %v", err)
			}

			gw := net.ParseIP("203.0.113.2")
			mask24 := net.CIDRMask(24, 32)
			for i := range count {
				dst := &net.IPNet{
					IP:   net.IPv4(10, byte(i/256), byte(i%256), 0),
					Mask: mask24,
				}
				if err := h.RouteAdd(&netlink.Route{
					LinkIndex: xwan0.Attrs().Index,
					Dst:       dst,
					Gw:        gw,
					Table:     mainTableID,
					Protocol:  netlink.RouteProtocol(unix.RTPROT_BGP),
				}); err != nil {
					b.Fatalf("RouteAdd(%s): %v", dst, err)
				}
			}

			routes := []*config.StaticRoute{{Destination: "0.0.0.0/0", NextTable: "red"}}
			instances := []*config.RoutingInstanceConfig{{Name: "red", TableID: 100}}
			mgr := &nextTableManager{ops: dscpRuleOps{h}, learnedRoutes: ImportLearnedRoutes}

			if err := mgr.Apply(routes, instances, iifs); err != nil {
				b.Fatalf("Apply(%d): %v", count, err)
			}
			rules, err := h.RuleList(unix.AF_INET)
			if err != nil {
				b.Fatalf("RuleList: %v", err)
			}
			carveouts := 0
			for _, r := range rules {
				if isNextTableMainCarveoutShape(r) {
					carveouts++
				}
			}
			if carveouts != MaxNextTableDynamicCarveoutRulesPerFamily {
				b.Fatalf("installed carve-outs = %d, want %d", carveouts, MaxNextTableDynamicCarveoutRulesPerFamily)
			}

			// Add one /32 route so carved-out lookup hits the highest-priority slot.
			if err := h.RouteAdd(&netlink.Route{
				LinkIndex: xwan0.Attrs().Index,
				Dst:       &net.IPNet{IP: net.IPv4(10, 250, 250, 1), Mask: net.CIDRMask(32, 32)},
				Gw:        gw,
				Table:     mainTableID,
				Protocol:  netlink.RouteProtocol(unix.RTPROT_BGP),
			}); err != nil {
				b.Fatalf("RouteAdd(delta /32): %v", err)
			}
			prepDelta, err := mgr.PrepareCarveouts(routes, instances, iifs)
			if err != nil {
				b.Fatalf("PrepareCarveouts(delta): %v", err)
			}
			tDelta := time.Now()
			if err := mgr.ReconcilePreparedCarveouts(prepDelta); err != nil {
				b.Fatalf("ReconcilePreparedCarveouts(delta): %v", err)
			}
			deltaUs := float64(time.Since(tDelta).Microseconds())

			carveDst := net.IPv4(10, 250, 250, 1)
			leakDst := net.IPv4(198, 51, 100, 1)
			opts := &netlink.RouteGetOptions{
				SrcAddr: net.IPv4(203, 0, 113, 99),
				Iif:     "xwan0",
			}

			var totalPrep, totalRec, totalCarveLookup, totalLeakLookup time.Duration
			b.ResetTimer()
			for range b.N {
				t0 := time.Now()
				prep, err := mgr.PrepareCarveouts(routes, instances, iifs)
				if err != nil {
					b.Fatalf("PrepareCarveouts: %v", err)
				}
				totalPrep += time.Since(t0)

				t1 := time.Now()
				if err := mgr.ReconcilePreparedCarveouts(prep); err != nil {
					b.Fatalf("ReconcilePreparedCarveouts: %v", err)
				}
				totalRec += time.Since(t1)

				t2 := time.Now()
				got, err := h.RouteGetWithOptions(carveDst, opts)
				if err != nil || len(got) == 0 || got[0].LinkIndex != xwan0.Attrs().Index {
					b.Fatalf("RouteGetWithOptions(carveDst): got=%+v err=%v", got, err)
				}
				totalCarveLookup += time.Since(t2)

				t3 := time.Now()
				got, err = h.RouteGetWithOptions(leakDst, opts)
				if err != nil || len(got) == 0 || got[0].LinkIndex != xred.Attrs().Index {
					b.Fatalf("RouteGetWithOptions(leakDst): got=%+v err=%v", got, err)
				}
				totalLeakLookup += time.Since(t3)
			}
			b.StopTimer()
			n := float64(b.N)
			b.ReportMetric(float64(carveouts), "carveouts")
			b.ReportMetric(float64(totalPrep.Microseconds())/n/1000.0, "prepare_ms/op")
			b.ReportMetric(float64(totalRec.Microseconds())/n, "applySem_rec_us/op")
			b.ReportMetric(deltaUs, "applySem_delta_us")
			b.ReportMetric(float64(totalCarveLookup.Microseconds())/n, "rpdb_carve_us/op")
			b.ReportMetric(float64(totalLeakLookup.Microseconds())/n, "rpdb_leak_us/op")
		})
	}
}
