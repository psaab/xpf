package routing

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"sync/atomic"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// #17971 / #19426: dynamic main-table carve-outs for next-table leaks.
//
// The static carve-out mechanism from #17684 only mints slot-0 main lookups
// for CONFIGURED static routes the FRR render admits. Every other main-table
// route the kernel actually holds — BGP/OSPF/RIP/ISIS learned routes, DHCP
// and zebra staticd installs, operator `ip route` entries, and kernel
// blackhole/unreachable negatives — had no exception, so the kernel's
// lookup-first RPDB sent the destination to the leak target while the Rust
// FIB's merged-walk LPM (junos_next_table_winner's SourceTable arm) selected
// the more-specific main route.
//
// Bounding & parity (#19426):
//   - Live learned rows are dumped across LearnedRouteTableIDs(instances) —
//     the exact same (main + routing-instance) table set the helper FIB uses —
//     and passed through CapLearnedRouteGroups with DefaultLearnedRouteCap so
//     an over-cap flood sheds the identical (table, family, protocol) groups on
//     both planes before filtering to table 254 for carve-out derivation.
//   - Dynamic carve-out rule count is independently bounded per address family
//     by MaxNextTableDynamicCarveoutRulesPerFamily (prefix-atomic across
//     ingress interfaces, non-BGP before BGP, longer prefix first, canonical
//     IP tie-break) so Linux's linear fib_rules walk and RTNL update latency
//     stay bounded even under a 0/0 next-table leak with a large BGP table.
//   - Reconciliation is make-before-break and O(delta): both families are
//     listed before any mutation, missing rules are added first, and stale
//     rules (including duplicate kernel copies and legacy unsuppressed rules)
//     are deleted only after all adds succeed. A RuleList or RuleAdd failure
//     preserves the entire prior band (rolling back only newly added rules)
//     instead of collapsing the exception band to empty.
//   - Zero-leak configs tear down any previously installed carve-outs once
//     (tracked via carveoutsMayExist) and thereafter short-circuit with zero
//     netlink calls. PrepareCarveouts lets callers run the read-only dump
//     outside applySem so HA transfer pre-activation's lock budget is never
//     starved, and defers cap-hit telemetry and edge-triggered warnings until
//     the prepared plan is actually applied.

// MaxNextTableDynamicCarveoutRulesPerFamily caps the number of dynamic
// learned main-table carve-out ip rules installed per address family (#19426).
// Linux walks fib_rules linearly per address family, so bounding each family
// independently prevents an IPv4 BGP table from starving IPv6 carve-outs
// (mirroring #11442 for rib-groups) while keeping kernel RPDB lookup latency
// and RTNL churn bounded regardless of ingress interface count.
const MaxNextTableDynamicCarveoutRulesPerFamily = 512

var nextTableDynamicCarveoutCapHits atomic.Uint64

// NextTableDynamicCarveoutCapHits reports how many applied dynamic carve-out
// reconciles reached MaxNextTableDynamicCarveoutRulesPerFamily and omitted one
// or more learned prefixes (#19426).
func NextTableDynamicCarveoutCapHits() uint64 {
	return nextTableDynamicCarveoutCapHits.Load()
}

// dynamicCarveoutWarnState records the last applied dynamic-cap summary so
// steady-state coalesced refreshes under a capped table emit edge-triggered
// warnings rather than repeating identical warn lines every 3s (#19426).
type dynamicCarveoutWarnState struct {
	capped          bool
	admittedRules   [2]int
	omittedPrefixes [2]int
	omittedRules    [2]int
	capPerFamily    int
	iifCount        int
}

// PreparedNextTableCarveouts holds a precomputed, read-only desired slot-0
// main-table carve-out set built outside applySem (#19426) so the caller can
// hold applySem only for the fast differential netlink reconciliation. Cap-hit
// telemetry and edge-triggered warnings are deferred until ReconcilePrepared-
// Carveouts applies the plan so discarded prepares never inflate counters.
type PreparedNextTableCarveouts struct {
	hasAdmittedLeaks bool
	desired          []*netlink.Rule
	shedGroups       []LearnedRouteQuotaGroup
	shedKey          string
	learnedCap       int
	capStats         dynamicCarveoutCapStats
	capPerFamily     int
	iifCount         int
}

// importMainLearnedRoutes is a table-254 learned-route dump helper retained
// for kernel tests that exercise single-table main dumps directly.
func importMainLearnedRoutes() ([]LearnedRoute, error) {
	return ImportLearnedRoutes([]int{mainTableID})
}

func learnedRouteTableIDsForInstances(instances []*config.RoutingInstanceConfig) []int {
	if len(instances) == 0 {
		return LearnedRouteTableIDs(nil)
	}
	instanceTableIDs := make([]int, 0, len(instances))
	for _, inst := range instances {
		if inst == nil || inst.TableID <= 0 {
			continue
		}
		instanceTableIDs = append(instanceTableIDs, inst.TableID)
	}
	sort.Ints(instanceTableIDs)
	return LearnedRouteTableIDs(instanceTableIDs)
}

func (n *nextTableManager) effectiveLearnedRouteCap() int {
	if n != nil && n.learnedRouteCap > 0 {
		return n.learnedRouteCap
	}
	return DefaultLearnedRouteCap
}

func (n *nextTableManager) effectiveMaxDynamicCarveoutsPerFamily() int {
	if n != nil && n.maxDynamicCarveoutsPerFam > 0 {
		return n.maxDynamicCarveoutsPerFam
	}
	return MaxNextTableDynamicCarveoutRulesPerFamily
}

func (n *nextTableManager) resetCarveoutCapState() {
	n.capStateMu.Lock()
	n.lastLearnedCapShedKey = ""
	n.lastWarnedCapState = dynamicCarveoutWarnState{}
	n.capStateMu.Unlock()
}

// CarveoutsMayExist reports whether any main-table carve-out rule may still be
// installed in the kernel (#19426).
func (n *nextTableManager) CarveoutsMayExist() bool {
	if n == nil {
		return false
	}
	return n.carveoutsMayExist.Load()
}

// LastLearnedCapShedKey returns the canonical #8355 shed-group key that the
// last applied carve-out reconciliation converged against (#19426).
func (n *nextTableManager) LastLearnedCapShedKey() string {
	if n == nil {
		return ""
	}
	n.capStateMu.Lock()
	defer n.capStateMu.Unlock()
	return n.lastLearnedCapShedKey
}

type dynamicCarveoutPrefixKey struct {
	family int
	prefix netip.Prefix
}

type dynamicCarveoutCandidate struct {
	family   int
	priority int
	prefix   netip.Prefix
	isBGP    bool
}

type dynamicCarveoutCapStats struct {
	admittedRules   [2]int
	omittedPrefixes [2]int
	omittedRules    [2]int
}

func (s dynamicCarveoutCapStats) capped() bool {
	return s.omittedPrefixes[0] > 0 || s.omittedPrefixes[1] > 0
}

func carveoutFamilyIndex(family int) int {
	if family == unix.AF_INET6 {
		return 1
	}
	return 0
}

// uniqueSortedIngressIfaces returns a deduplicated, sorted slice of non-empty
// ingress interface names so dynamic carve-out budgeting and rule ordering are
// deterministic even when callers pass unsorted or duplicate interface lists.
func uniqueSortedIngressIfaces(ingressIfaces []string) []string {
	if len(ingressIfaces) == 0 {
		return nil
	}
	alreadyClean := true
	for i, name := range ingressIfaces {
		if name == "" || (i > 0 && ingressIfaces[i-1] >= name) {
			alreadyClean = false
			break
		}
	}
	if alreadyClean {
		return ingressIfaces
	}
	out := make([]string, 0, len(ingressIfaces))
	for _, name := range ingressIfaces {
		if name != "" {
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	w := 1
	for i := 1; i < len(out); i++ {
		if out[i] != out[w-1] {
			out[w] = out[i]
			w++
		}
	}
	return out[:w]
}

// netipPrefixToIPNet converts a masked netip.Prefix to a *net.IPNet matching
// family without IPv4-mapped IPv6 folding (#19219).
func netipPrefixToIPNet(pfx netip.Prefix, family int) (*net.IPNet, bool) {
	pfx = pfx.Masked()
	switch family {
	case unix.AF_INET:
		if !pfx.Addr().Is4() {
			return nil, false
		}
		a := pfx.Addr().As4()
		return &net.IPNet{
			IP:   net.IP(a[:]),
			Mask: net.CIDRMask(pfx.Bits(), 32),
		}, true
	case unix.AF_INET6:
		if !pfx.Addr().Is6() {
			return nil, false
		}
		a := pfx.Addr().As16()
		return &net.IPNet{
			IP:   net.IP(a[:]),
			Mask: net.CIDRMask(pfx.Bits(), 128),
		}, true
	default:
		return nil, false
	}
}

func nextTableCarveoutPrefixMatchesLeak(pfx netip.Prefix, family int, leakPrefixes []nextTableLeakPrefix) bool {
	if !pfx.IsValid() {
		return false
	}
	for _, leak := range leakPrefixes {
		if leak.family == family && pfx.Bits() > leak.prefixLen &&
			leak.prefix.IsValid() && leak.prefix.Contains(pfx.Addr()) {
			return true
		}
	}
	return false
}

// nextTableDynamicCarveoutRules derives slot-0 main lookups for live
// learned main-table routes strictly more specific than an admitted
// next-table leak prefix, bounded by MaxNextTableDynamicCarveoutRulesPerFamily.
func nextTableDynamicCarveoutRules(
	learned []LearnedRoute,
	admittedLeakRoutes []*config.StaticRoute,
	ingressIfaces []string,
) []*netlink.Rule {
	rules, _ := nextTableDynamicCarveoutRulesBounded(
		learned, admittedLeakRoutes, nil, ingressIfaces, MaxNextTableDynamicCarveoutRulesPerFamily)
	return rules
}

// nextTableDynamicCarveoutRulesBounded derives bounded, deterministically
// ordered dynamic slot-0 main lookups. Static carve-outs already present in
// staticSeen are skipped without charging the dynamic budget. Remaining
// candidates are ordered per family with non-BGP protocols before BGP
// (matching #10824), longer/more-specific prefixes first, then canonical IP
// order, and admitted prefix-atomically across ingress interfaces up to
// capPerFamily rules per family.
func nextTableDynamicCarveoutRulesBounded(
	learned []LearnedRoute,
	admittedLeakRoutes []*config.StaticRoute,
	staticSeen map[nextTableCarveoutKey]struct{},
	ingressIfaces []string,
	capPerFamily int,
) ([]*netlink.Rule, dynamicCarveoutCapStats) {
	var stats dynamicCarveoutCapStats
	iifs := uniqueSortedIngressIfaces(ingressIfaces)
	if len(iifs) == 0 || len(learned) == 0 || len(admittedLeakRoutes) == 0 {
		return nil, stats
	}
	leakPrefixes := nextTableAdmittedLeakPrefixes(admittedLeakRoutes)
	if len(leakPrefixes) == 0 {
		return nil, stats
	}

	byPrefix := make(map[dynamicCarveoutPrefixKey]dynamicCarveoutCandidate)
	for i := range learned {
		route := &learned[i]
		if route.TableID != mainTableID {
			continue
		}
		pfx, err := netip.ParsePrefix(route.Destination)
		if err != nil {
			continue
		}
		pfx = pfx.Masked()
		var family, addressBits int
		switch {
		case pfx.Addr().Is4():
			family, addressBits = unix.AF_INET, 32
		case pfx.Addr().Is6():
			family, addressBits = unix.AF_INET6, 128
		default:
			continue
		}
		if family != route.Family {
			continue
		}
		// Terminal negatives carry no next-hops by construction; a unicast
		// row the importer adopted always has at least one live gateway
		// leg. Requiring one here keeps a future classifier change from
		// silently minting an exception for a next-hop-less row.
		if !route.Discard && !route.Reject && len(route.NextHops) == 0 {
			continue
		}
		if !nextTableCarveoutPrefixMatchesLeak(pfx, family, leakPrefixes) {
			continue
		}
		key := dynamicCarveoutPrefixKey{family: family, prefix: pfx}
		isBGP := route.Protocol == "bgp"
		if existing, ok := byPrefix[key]; ok {
			if existing.isBGP && !isBGP {
				existing.isBGP = false
				byPrefix[key] = existing
			}
			continue
		}
		byPrefix[key] = dynamicCarveoutCandidate{
			family:   family,
			priority: config.RouteLeakNextTableCarveoutPriority(pfx.Bits(), addressBits),
			prefix:   pfx,
			isBGP:    isBGP,
		}
	}
	if len(byPrefix) == 0 {
		return nil, stats
	}

	candidates := make([]dynamicCarveoutCandidate, 0, len(byPrefix))
	for _, cand := range byPrefix {
		candidates = append(candidates, cand)
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.family != b.family {
			return a.family < b.family
		}
		if a.isBGP != b.isBGP {
			return !a.isBGP
		}
		if a.priority != b.priority {
			return a.priority < b.priority
		}
		if cmp := a.prefix.Addr().Compare(b.prefix.Addr()); cmp != 0 {
			return cmp < 0
		}
		return a.prefix.Bits() > b.prefix.Bits()
	})

	seen := make(map[nextTableCarveoutKey]struct{}, len(staticSeen))
	for key := range staticSeen {
		seen[key] = struct{}{}
	}
	var rules []*netlink.Rule
	needed := make([]string, 0, len(iifs))
	for _, cand := range candidates {
		prefixStr := cand.prefix.String()
		needed = needed[:0]
		for _, iif := range iifs {
			key := nextTableCarveoutKey{family: cand.family, prefix: prefixStr, ifname: iif}
			if _, exists := seen[key]; !exists {
				needed = append(needed, iif)
			}
		}
		if len(needed) == 0 {
			continue
		}
		famIdx := carveoutFamilyIndex(cand.family)
		if capPerFamily > 0 && stats.admittedRules[famIdx]+len(needed) > capPerFamily {
			stats.omittedPrefixes[famIdx]++
			stats.omittedRules[famIdx] += len(needed)
			continue
		}
		dst, ok := netipPrefixToIPNet(cand.prefix, cand.family)
		if !ok {
			continue
		}
		stats.admittedRules[famIdx] += len(needed)
		rules = mintNextTableCarveout(rules, seen, dst, cand.family, needed)
	}

	// Deterministic add order (priority, then prefix, then iif) so the
	// installed band and audit logs stay stable across churn refreshes.
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority < rules[j].Priority
		}
		pi, pj := carveoutRulePrefix(rules[i]), carveoutRulePrefix(rules[j])
		if pi != pj {
			return pi < pj
		}
		return rules[i].IifName < rules[j].IifName
	})
	return rules, stats
}

func carveoutRulePrefix(rule *netlink.Rule) string {
	if rule == nil || rule.Dst == nil {
		return ""
	}
	if formatted, ok := FormatIPNetForFamily(rule.Dst, rule.Family); ok {
		return formatted
	}
	return rule.Dst.String()
}

// mainCarveoutRuleKey uniquely identifies one installed slot-0 main-table
// carve-out rule for make-before-break differential reconciliation (#19426).
// SuppressPrefixlen is part of the key so a legacy unsuppressed rule (-1) does
// not match a current suppressed rule (prefixLen-1) and is replaced cleanly.
type mainCarveoutRuleKey struct {
	family            int
	priority          int
	prefix            string
	ifname            string
	table             int
	suppressPrefixlen int
}

func carveoutRuleKey(r netlink.Rule, fallbackFamily int) (mainCarveoutRuleKey, bool) {
	family := r.Family
	if family == 0 {
		family = fallbackFamily
	}
	prefix, ok := FormatIPNetForFamily(r.Dst, family)
	if !ok {
		return mainCarveoutRuleKey{}, false
	}
	return mainCarveoutRuleKey{
		family:            family,
		priority:          r.Priority,
		prefix:            prefix,
		ifname:            r.IifName,
		table:             r.Table,
		suppressPrefixlen: r.SuppressPrefixlen,
	}, true
}

func (n *nextTableManager) dumpLearnedRoutesForCarveouts(instances []*config.RoutingInstanceConfig) ([]LearnedRoute, bool, error) {
	if n.mainRoutes != nil {
		learned, err := n.mainRoutes()
		return learned, true, err
	}
	if n.learnedRoutes != nil {
		learned, err := n.learnedRoutes(learnedRouteTableIDsForInstances(instances))
		return learned, true, err
	}
	return nil, false, nil
}

// prepareMainCarveouts computes the read-only desired carve-out plan and cap
// metadata without mutating kernel rules, counters, or warning state (#19426).
func (n *nextTableManager) prepareMainCarveouts(
	routes, admittedLeakRoutes []*config.StaticRoute,
	instances []*config.RoutingInstanceConfig,
	definedInstances map[string]struct{},
	ingressIfaces []string,
) (PreparedNextTableCarveouts, error) {
	if len(admittedLeakRoutes) == 0 || len(ingressIfaces) == 0 {
		return PreparedNextTableCarveouts{}, nil
	}
	desired := nextTableMainCarveoutRules(routes, admittedLeakRoutes, definedInstances, ingressIfaces)
	seenStatic := make(map[nextTableCarveoutKey]struct{}, len(desired))
	for _, rule := range desired {
		seenStatic[nextTableCarveoutKey{
			family: rule.Family,
			prefix: carveoutRulePrefix(rule),
			ifname: rule.IifName,
		}] = struct{}{}
	}
	learned, hasDump, err := n.dumpLearnedRoutesForCarveouts(instances)
	if err != nil {
		return PreparedNextTableCarveouts{}, fmt.Errorf(
			"next-table dynamic main-table carve-out: live main-table dump failed: %w", err)
	}
	if !hasDump {
		return PreparedNextTableCarveouts{
			hasAdmittedLeaks: true,
			desired:          desired,
		}, nil
	}

	// Parity with #8355: evaluate CapLearnedRouteGroups over the exact same
	// imported table set as the helper FIB snapshot so both planes shed the
	// identical (table, family, protocol) groups above DefaultLearnedRouteCap.
	learnedCap := n.effectiveLearnedRouteCap()
	learned, shedGroups := CapLearnedRouteGroups(learned, learnedCap)
	shedKey := LearnedRouteQuotaGroupsKey(shedGroups)

	capPerFamily := n.effectiveMaxDynamicCarveoutsPerFamily()
	dynamic, capStats := nextTableDynamicCarveoutRulesBounded(
		learned, admittedLeakRoutes, seenStatic, ingressIfaces, capPerFamily)
	desired = append(desired, dynamic...)
	return PreparedNextTableCarveouts{
		hasAdmittedLeaks: true,
		desired:          desired,
		shedGroups:       shedGroups,
		shedKey:          shedKey,
		learnedCap:       learnedCap,
		capStats:         capStats,
		capPerFamily:     capPerFamily,
		iifCount:         len(uniqueSortedIngressIfaces(ingressIfaces)),
	}, nil
}

// desiredMainCarveoutRules returns the desired slot-0 exception rule slice for
// callers/tests that inspect the derived rules directly.
func (n *nextTableManager) desiredMainCarveoutRules(
	routes, admittedLeakRoutes []*config.StaticRoute,
	definedInstances map[string]struct{},
	ingressIfaces []string,
) ([]*netlink.Rule, error) {
	prepared, err := n.prepareMainCarveouts(routes, admittedLeakRoutes, nil, definedInstances, ingressIfaces)
	if err != nil {
		return nil, err
	}
	return prepared.desired, nil
}

// recordAppliedCarveoutTelemetry records cap-hit counters and emits
// edge-triggered warnings once a prepared plan has actually been reconciled
// into the kernel (#19426). Discarded prepares never call this.
func (n *nextTableManager) recordAppliedCarveoutTelemetry(prepared PreparedNextTableCarveouts) {
	nextWarn := dynamicCarveoutWarnState{
		capped:          prepared.capStats.capped(),
		admittedRules:   prepared.capStats.admittedRules,
		omittedPrefixes: prepared.capStats.omittedPrefixes,
		omittedRules:    prepared.capStats.omittedRules,
		capPerFamily:    prepared.capPerFamily,
		iifCount:        prepared.iifCount,
	}

	n.capStateMu.Lock()
	shedChanged := prepared.shedKey != n.lastLearnedCapShedKey
	n.lastLearnedCapShedKey = prepared.shedKey
	warnChanged := nextWarn != n.lastWarnedCapState
	n.lastWarnedCapState = nextWarn
	n.capStateMu.Unlock()

	if shedChanged && len(prepared.shedGroups) > 0 {
		for _, group := range prepared.shedGroups {
			slog.Warn("next-table dynamic main-table carve-out: shed learned-route group to match helper FIB cap",
				"table_id", group.TableID,
				"family", familyName(group.Family),
				"protocol", group.Protocol,
				"learned_routes", group.Count,
				"cap", prepared.learnedCap)
		}
	}
	if nextWarn.capped {
		nextTableDynamicCarveoutCapHits.Add(1)
		if warnChanged {
			for famIdx, family := range [2]int{unix.AF_INET, unix.AF_INET6} {
				if prepared.capStats.omittedPrefixes[famIdx] == 0 {
					continue
				}
				slog.Warn("next-table dynamic main-table carve-out cap reached; remaining learned prefixes stay on leak path",
					"family", familyName(family),
					"admitted_rules", prepared.capStats.admittedRules[famIdx],
					"omitted_prefixes", prepared.capStats.omittedPrefixes[famIdx],
					"omitted_rules", prepared.capStats.omittedRules[famIdx],
					"cap_per_family", prepared.capPerFamily,
					"ingress_interfaces", prepared.iifCount)
			}
		}
	}
}

// reconcileDesiredMainCarveouts converges the kernel's slot-0 main-table
// exception band to desired using make-before-break differential reconciliation
// (#19426):
//   - Both AF_INET and AF_INET6 are listed before any mutation; a RuleList
//     failure aborts with zero changes, leaving the prior band intact.
//   - Unchanged rules are left untouched (zero-diff refresh issues zero
//     RuleAdd/RuleDel syscalls); duplicate identical kernel copies and legacy
//     unsuppressed rules are scheduled for deletion after adds succeed.
//   - Missing rules are added FIRST (deduplicated, skipping unkeyable rules).
//     On any non-EEXIST RuleAdd error, only the newly added delta rules are
//     rolled back (with RTN_UNICAST) and no stale rules are deleted, preserving
//     the entire pre-existing exception band instead of collapsing it to empty.
//   - Stale rules are deleted ONLY after every add succeeds; a non-ENOENT
//     RuleDel error is surfaced without rolling back the converged adds.
func (n *nextTableManager) reconcileDesiredMainCarveouts(desired []*netlink.Rule) error {
	families := [2]int{unix.AF_INET, unix.AF_INET6}
	var listed [2][]netlink.Rule
	var listErrs []error
	for idx, family := range families {
		rules, err := n.ops.RuleList(family)
		if err != nil {
			listErrs = append(listErrs, fmt.Errorf(
				"list next-table main-table carve-out rules family %d: %w", family, err))
			continue
		}
		listed[idx] = rules
	}
	if len(listErrs) != 0 {
		return errors.Join(listErrs...)
	}

	desiredKeys := make(map[mainCarveoutRuleKey]struct{}, len(desired))
	for _, rule := range desired {
		if rule == nil {
			continue
		}
		if key, ok := carveoutRuleKey(*rule, rule.Family); ok {
			desiredKeys[key] = struct{}{}
		}
	}

	existingKeys := make(map[mainCarveoutRuleKey]struct{})
	var stale []netlink.Rule
	for idx, family := range families {
		for _, r := range listed[idx] {
			if !isNextTableMainCarveoutShape(r) {
				continue
			}
			if r.Family == 0 {
				r.Family = family
			}
			key, ok := carveoutRuleKey(r, family)
			if !ok {
				stale = append(stale, r)
				continue
			}
			if _, want := desiredKeys[key]; !want {
				stale = append(stale, r)
				continue
			}
			if _, already := existingKeys[key]; already {
				stale = append(stale, r)
				continue
			}
			existingKeys[key] = struct{}{}
		}
	}

	queuedKeys := make(map[mainCarveoutRuleKey]struct{}, len(desiredKeys))
	var toAdd []*netlink.Rule
	for _, rule := range desired {
		if rule == nil {
			continue
		}
		key, ok := carveoutRuleKey(*rule, rule.Family)
		if !ok {
			continue
		}
		if _, present := existingKeys[key]; present {
			continue
		}
		if _, queued := queuedKeys[key]; queued {
			continue
		}
		queuedKeys[key] = struct{}{}
		toAdd = append(toAdd, rule)
	}
	if len(toAdd) == 0 && len(stale) == 0 {
		n.carveoutsMayExist.Store(len(existingKeys) > 0)
		return nil
	}

	// Phase 1 (make): add missing desired carve-outs before deleting anything.
	var added []*netlink.Rule
	var addErr error
	sawEEXIST := false
	for _, rule := range toAdd {
		if err := n.ops.RuleAdd(rule); err != nil {
			if isRuleAlreadyPresent(err) {
				sawEEXIST = true
				continue
			}
			addErr = fmt.Errorf(
				"add next-table main-table carve-out destination %s iif %s: %w",
				carveoutRulePrefix(rule), rule.IifName, err)
			break
		}
		added = append(added, rule)
	}
	if addErr != nil {
		// Roll back ONLY the rules newly added in this pass; every prior
		// carve-out (unchanged and stale) remains installed so a netlink error
		// never collapses the exception band to empty.
		errs := []error{addErr}
		rollbackFailed := false
		for _, rule := range added {
			candidate := *rule
			candidate.Type = unix.RTN_UNICAST
			if err := n.ops.RuleDel(&candidate); err != nil && !isRuleAlreadyGone(err) {
				rollbackFailed = true
				errs = append(errs, fmt.Errorf(
					"roll back next-table main-table carve-out destination %s iif %s: %w",
					carveoutRulePrefix(rule), rule.IifName, err))
			}
		}
		n.carveoutsMayExist.Store(len(existingKeys) > 0 || len(stale) > 0 || rollbackFailed || sawEEXIST)
		return errors.Join(errs...)
	}

	// Phase 2 (break): delete stale carve-outs only after all adds succeeded.
	var delErrs []error
	for _, r := range stale {
		// RuleList does not decode the fib-rule action; carve-outs are
		// installed under RTN_UNICAST, so delete under that action and accept
		// ENOENT as already-converged.
		candidate := r
		candidate.Type = unix.RTN_UNICAST
		if delErr := n.ops.RuleDel(&candidate); delErr != nil && !isRuleAlreadyGone(delErr) {
			prefix := carveoutRulePrefix(&r)
			slog.Warn("failed to delete stale next-table main-table carve-out",
				"priority", r.Priority, "destination", prefix, "err", delErr)
			delErrs = append(delErrs, fmt.Errorf(
				"delete stale next-table main-table carve-out destination %s iif %s: %w",
				prefix, r.IifName, delErr))
		}
	}
	if len(delErrs) != 0 {
		n.carveoutsMayExist.Store(true)
		return errors.Join(delErrs...)
	}
	n.carveoutsMayExist.Store(len(desiredKeys) > 0)
	return nil
}

// reconcileMainCarveoutsForInstances derives the desired slot-0 main-table
// exception set (including cross-table #8355 parity over instances) and
// converges the kernel band differentially without touching target lookups or
// unreachable shadows.
func (n *nextTableManager) reconcileMainCarveoutsForInstances(
	routes, admittedLeakRoutes []*config.StaticRoute,
	instances []*config.RoutingInstanceConfig,
	definedInstances map[string]struct{},
	ingressIfaces []string,
) error {
	prepared, err := n.prepareMainCarveouts(routes, admittedLeakRoutes, instances, definedInstances, ingressIfaces)
	if err != nil {
		return err
	}
	return n.ReconcilePreparedCarveouts(prepared)
}

func nextTableAdmissionContext(
	routes []*config.StaticRoute,
	instances []*config.RoutingInstanceConfig,
	ingressIfaces []string,
) ([]*config.StaticRoute, map[string]struct{}) {
	tableIDs := make(map[string]int, len(instances))
	for _, inst := range instances {
		if inst == nil {
			continue
		}
		tableIDs[inst.Name] = inst.TableID
	}
	definedInstances := make(map[string]struct{}, len(tableIDs))
	for name := range tableIDs {
		definedInstances[name] = struct{}{}
	}
	admitted := nextTableAdmittedRoutes(
		nextTableFamilyOrdered(routes), tableIDs, len(ingressIfaces))
	return admitted, definedInstances
}

// PrepareCarveouts performs the read-only live learned-route dump and derives
// the bounded desired carve-out plan without mutating kernel rules or cap
// telemetry (#19426). Callers may invoke it outside applySem and then pass the
// result to ReconcilePreparedCarveouts under applySem. When zero next-table
// leaks are admitted, it returns immediately without dumping routing tables.
func (n *nextTableManager) PrepareCarveouts(
	routes []*config.StaticRoute,
	instances []*config.RoutingInstanceConfig,
	ingressIfaces []string,
) (PreparedNextTableCarveouts, error) {
	admitted, definedInstances := nextTableAdmissionContext(routes, instances, ingressIfaces)
	if len(admitted) == 0 {
		return PreparedNextTableCarveouts{}, nil
	}
	return n.prepareMainCarveouts(routes, admitted, instances, definedInstances, ingressIfaces)
}

// ReconcilePreparedCarveouts reconciles a previously prepared carve-out plan
// against live kernel rules using make-before-break diffing (#19426). When
// prepared has zero admitted leaks, any previously installed carve-outs tracked
// by carveoutsMayExist are torn down once, after which zero-leak refreshes
// short-circuit with zero netlink calls.
func (n *nextTableManager) ReconcilePreparedCarveouts(prepared PreparedNextTableCarveouts) error {
	if !prepared.hasAdmittedLeaks {
		if !n.carveoutsMayExist.Load() {
			return nil
		}
		if err := n.reconcileDesiredMainCarveouts(nil); err != nil {
			return err
		}
		n.resetCarveoutCapState()
		return nil
	}
	if err := n.reconcileDesiredMainCarveouts(prepared.desired); err != nil {
		return err
	}
	n.recordAppliedCarveoutTelemetry(prepared)
	return nil
}

// RefreshCarveouts re-derives and reconciles only the main-table exception
// band from the current config plus the live learned-route dump. Target
// lookups and shadows are left installed; steady-state zero-leak configs
// short-circuit with zero netlink calls while tearing down any lingering
// carve-outs on the first zero-leak transition.
func (n *nextTableManager) RefreshCarveouts(
	routes []*config.StaticRoute,
	instances []*config.RoutingInstanceConfig,
	ingressIfaces []string,
) error {
	prepared, err := n.PrepareCarveouts(routes, instances, ingressIfaces)
	if err != nil {
		return err
	}
	return n.ReconcilePreparedCarveouts(prepared)
}

// HasAdmittedNextTableLeaks reports whether the given configuration admits at
// least one next-table leak under the shared admission window and ingress
// interface scope (#19426). Used by the daemon route listener to avoid
// re-arming carve-out refreshes when configured next-table routes admit zero
// leaks (e.g. unknown target instance or empty ingress interface set).
func HasAdmittedNextTableLeaks(
	routes []*config.StaticRoute,
	instances []*config.RoutingInstanceConfig,
	ingressIfaces []string,
) bool {
	admitted, _ := nextTableAdmissionContext(routes, instances, ingressIfaces)
	return len(admitted) > 0
}

// RouteUpdateAffectsNextTableCarveouts reports whether a kernel route event
// for (tableID, family, dst) can add, change, or withdraw a main-table
// carve-out under the given next-table configuration (#19426). Non-main tables,
// configs with zero admitted next-table leaks, default routes, and prefixes
// outside every admitted leak prefix return false so the route listener skips
// unnecessary main-table dumps and carve-out reconciles.
func RouteUpdateAffectsNextTableCarveouts(
	routes []*config.StaticRoute,
	instances []*config.RoutingInstanceConfig,
	ingressIfaces []string,
	tableID, family int,
	dst *net.IPNet,
) bool {
	if tableID != mainTableID || dst == nil || len(ingressIfaces) == 0 {
		return false
	}
	if family == 0 {
		_, bits := dst.Mask.Size()
		switch bits {
		case 32:
			family = unix.AF_INET
		case 128:
			family = unix.AF_INET6
		default:
			return false
		}
	}
	admitted, _ := nextTableAdmissionContext(routes, instances, ingressIfaces)
	if len(admitted) == 0 {
		return false
	}
	return nextTableCarveoutMatchesLeak(dst, family, nextTableAdmittedLeakPrefixes(admitted))
}
