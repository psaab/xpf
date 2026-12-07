package routing

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// ruleOps is the narrow netlink policy-routing surface the three rule
// reconcilers (next-table, rib-group, PBR) use. Satisfied by
// *netlink.Handle in production; tests substitute a fake. This is the
// interface that makes the rule domains unit-testable without netlink.
type ruleOps interface {
	RuleAdd(*netlink.Rule) error
	RuleDel(*netlink.Rule) error
	RuleList(family int) ([]netlink.Rule, error)
	// RuleAddDSCP installs a rule carrying a DSCP selector. It is separate from
	// RuleAdd because netlink's Rule cannot represent one: it has only the
	// legacy `Tos` byte, which the kernel masks to IPTOS_TOS_MASK and which
	// therefore rejects every DSCP >= 8 (#7796). See rule_dscp_linux.go.
	RuleAddDSCP(rule *netlink.Rule, dscp uint8) error
}

// nextTableRulePriority is the shared base for destination-scoped next-table
// and rib-group leak rules. Next-table reserves a target lookup and
// unreachable shadow before rib-group's equal-prefix slot; configured static
// main-table carve-outs use the next-table slot at their own prefix length.
const nextTableRulePriority = config.NextTableRulePriorityBase

// previousNextTableRulePriority is the post-#11319 next-table band retained
// only so clear() removes rules left by an in-place upgrade.
const previousNextTableRulePriority = 32000

// legacyNextTableRulePriority is the pre-#11319 next-table band.
const legacyNextTableRulePriority = 100

// maxNextTableRules caps admitted route/ingress pairs, not physical rule count.
// Each pair installs a target lookup and unreachable shadow; the cap is shared
// with config validation and the userspace FIB mirror.
const maxNextTableRules = config.NextTableRuleWindow

// ribGroupRulePriority is the LEGACY base priority for the pre-#3876
// rib-group `from all lookup <sourceTable>` blanket rules. It sat AFTER the
// main table (32766), so any main-table default route was matched first and
// the rule was never consulted. It is retained only for stale-rule cleanup.
const ribGroupRulePriority = 33000

// ribGroupLeakRulePriority shares the destination-leak priority range with
// next-table rules. RouteLeakRulePriority places longer prefixes first across
// both kinds and source tables; the kind offset applies only at equal prefix
// length.
const ribGroupLeakRulePriority = config.NextTableRulePriorityBase

// maxRibGroupLeakRules bounds the number of per-prefix rib-group leak rules
// installed per address family. The value is the shared config cap (#16203);
// the shared current leak-rule clear range is sized by
// config.RouteLeakRulePriorityWindow, independently of the cap.
const maxRibGroupLeakRules = config.MaxRibGroupLeakRules

// mainTableID is the Linux main routing table (RT_TABLE_MAIN). The #3876
// Phase-1 leak targets ONLY main: an interface-routes rib-group whose
// import-rib list resolves to this table has its source instance's
// connected prefixes leaked into main. Non-main (VRF→VRF) import targets are
// deferred to Phase 2 and warned at commit.
const mainTableID = 254

// pbrRulePriority is the base priority for policy-based routing ip rules.
// It is after the VRF miss terminator and before the shared route-leak range.
const pbrRulePriority = config.PBRRulePriorityBase

// Keep the complete shared leak range after PBR and before Linux's main rule,
// and ensure its maximum IPv6 prefix/kind offset fits inside the range. Leak
// priority space is independent of the managers' admission caps.
const (
	_ = uint(ribGroupLeakRulePriority - (pbrRulePriority + maxPBRRules))
	_ = uint(config.RouteLeakRulePriorityWindow - (config.RouteLeakRulePriorityStride*128 + 3 + 1))
	_ = uint(32766 - (nextTableRulePriority + config.RouteLeakRulePriorityWindow))
)

// nextTableManager reconciles next-table inter-VRF route-leak ip rules.
// Stateless apart from the borrowed ruleOps and the live main-table dump
// seam; it reconciles against live kernel ip-rule state.
type nextTableManager struct {
	ops ruleOps
	// mainRoutes dumps live main-table learned routes when explicitly wired by
	// tests (#17971). When nil, learnedRoutes is consulted with the full
	// LearnedRouteTableIDs(instanceTableIDs) set for #8355 cross-table parity.
	mainRoutes func() ([]LearnedRoute, error)
	// learnedRoutes dumps all imported routing tables (main + routing
	// instances) so CapLearnedRouteGroups evaluates the exact same combined
	// table set as the helper FIB snapshot (#19426). Wired to
	// ImportLearnedRoutes by routing.New().
	learnedRoutes func(tableIDs []int) ([]LearnedRoute, error)
	// learnedRouteCap overrides DefaultLearnedRouteCap when positive (#19426).
	learnedRouteCap int
	// maxDynamicCarveoutsPerFam overrides
	// MaxNextTableDynamicCarveoutRulesPerFamily when positive (#19426).
	maxDynamicCarveoutsPerFam int
	// carveoutsMayExist tracks whether any main-table carve-out rule may still
	// exist in the kernel so a transition to zero admitted leaks tears down
	// stale carve-outs before enabling the zero-netlink fast path (#19426).
	carveoutsMayExist atomic.Bool
	// capStateMu guards lastLearnedCapShedKey and lastWarnedCapState for
	// edge-triggered warning deduplication and #8355 cap-crossing detection.
	capStateMu            sync.Mutex
	lastLearnedCapShedKey string
	lastWarnedCapState    dynamicCarveoutWarnState
}

// Apply creates Linux policy routing rules (ip rule) for static routes
// with next-table directives. This implements inter-VRF route leaking:
// "route X/Y next-table Instance.inet.0" means traffic to X/Y should be
// looked up in Instance's routing table.
//
// #9420: every emitted rule is SCOPED to an ingress interface of the routing
// instance that authored the leak, exactly as #5117 scoped the PBR/FBF mirror
// in this same file. next-table statics are read from the DEFAULT instance's
// routing-options (daemon_apply_routing.go passes
// cfg.RoutingOptions.StaticRoutes + Inet6StaticRoutes), so `ingressIfaces` is
// the resolved kernel ifname set of the interfaces that are NOT assigned to
// any routing instance and are NOT management-class (fxp/em/fab, #12061)
// — see DefaultInstanceIngressIfaces.
//
// Before #9420 the rule carried Dst + Table + Priority + Family and nothing
// else, at priority 100-199 — AHEAD of the kernel's l3mdev rule at 1000. A
// packet ingressing ANY other VRF whose destination fell in the leaked prefix
// was therefore steered out of the TARGET instance's table, on the target
// instance's device, overriding the ingress VRF's own routing. Measured on a
// live kernel, with a control and with the sharper case where the ingress VRF
// has its OWN route for the same prefix and still loses; the measurements are
// reproduced in docs/log/9420.md and pinned by TestNextTableRulesIngressScope_9420.
//
// Fail-closed, matching BuildPBRRules: with no resolvable default-instance
// ingress interface, NOTHING is installed and a degraded error is returned,
// rather than installing a global iif-less rule. The fail-safe direction is an
// under-steer (the leak is not followed) — never a cross-VRF over-steer.
func (n *nextTableManager) Apply(routes []*config.StaticRoute, instances []*config.RoutingInstanceConfig, ingressIfaces []string) error {
	// Build instance name → table ID map.
	tableIDs := make(map[string]int)
	for _, inst := range instances {
		tableIDs[inst.Name] = inst.TableID
	}

	// Clear this manager's rules in the shared current LPM range, the prior
	// #11319 next-table range (32000-32099), and the pre-#11319 range
	// (100-199). The current shared range is ownership-filtered so it leaves
	// rib-group rules intact.
	// A failed per-family list does NOT abort the apply — we still re-add
	// every desired rule below so forward progress is preserved on the
	// common path. The clear error is captured and returned at the end so
	// the caller can observe (and a future caller retry) instead of leaving
	// orphaned rules in an unobservable window (#2273).
	clearErr := n.clear()
	if clearErr != nil {
		slog.Warn("failed to clear old next-table rules", "err", clearErr)
	}

	// Aggregate every failure (clear + per-rule add) and return it so the
	// commit/apply outcome reflects a half-installed leak instead of
	// reporting success after the up-front clear already removed the
	// previously-working next-table rules (#3731). A per-rule RuleAdd error
	// used to be logged and swallowed (Apply returned clearErr only), so a
	// transient netlink failure after clear() left inter-VRF leaking DOWN
	// with no signal to the daemon apply loop. This mirrors the #3430 PBR
	// pattern (aggregate + errors.Join) already used below. The clear error,
	// if any, is the first aggregated entry.
	var errs []error
	if clearErr != nil {
		errs = append(errs, clearErr)
	}

	// Preserve the established IPv4-first order for the next-table admission
	// cap. Rule priority itself is derived from prefix length below, so this
	// ordering only decides which leaks survive an over-cap configuration.
	routes = nextTableFamilyOrdered(routes)

	// #9420 fail-closed gate. An empty ingress set means we cannot scope the
	// rules to the instance that authored the leak; installing them unscoped is
	// the defect this issue is about, so install nothing and report degraded.
	// This runs AFTER clear() so a stale unscoped rule from a previous apply is
	// still removed — leaving it installed would preserve the cross-VRF steer
	// the gate exists to prevent.
	if hasEligibleNextTableRoute(routes, tableIDs) && len(ingressIfaces) == 0 {
		errs = append(errs, errors.New(
			"next-table leak: cannot resolve any ingress interface for the routing "+
				"instance that authored the leak; the leak is not installed "+
				"(fail-safe under-steer) rather than installing a global iif-less "+
				"rule that would steer traffic from every other routing instance "+
				"into the target table (#9420)"))
		return errors.Join(errs...)
	}

	// Admission counts rule slots reserved by each eligible leak. It is
	// independent of rule priority and install/rollback outcome.
	admitted := 0
	var installedLeakRoutes []*config.StaticRoute
	for i, sr := range routes {
		if sr == nil || sr.NoInstall || sr.NextTable == "" {
			continue
		}
		tableID, ok := tableIDs[sr.NextTable]
		if !ok {
			slog.Warn("next-table references unknown routing instance",
				"destination", sr.Destination, "instance", sr.NextTable)
			continue
		}

		_, dst, err := net.ParseCIDR(sr.Destination)
		if err != nil {
			slog.Warn("invalid next-table destination", "destination", sr.Destination, "err", err)
			continue
		}

		prefixLength, addressBits := dst.Mask.Size()
		family := unix.AF_INET
		if dst.IP.To4() == nil {
			family = unix.AF_INET6
		}
		priority := config.RouteLeakNextTableLookupPriority(prefixLength, addressBits)
		shadowPriority := config.RouteLeakNextTableShadowPriority(prefixLength, addressBits)

		// The cap limits admitted rule entries; the prefix-derived priority
		// remains within the shared next-table/rib-group range. Admission is
		// leak-atomic so every ingress interface shares the same verdict.
		if admitted+len(ingressIfaces) > maxNextTableRules {
			// Count only ELIGIBLE routes past the cap — those the applier WOULD
			// have installed (known instance + parseable CIDR). An
			// unknown-instance or unparseable route is skipped above (no
			// reservation), so it never consumes an admission-cap slot and is not a
			// "dropped leak"; the
			// tableIDs + net.ParseCIDR gates here mirror the per-route eligibility
			// checks at the top of this loop so the "N not leaked" count is
			// accurate rather than inflated by routes that would never install
			// (#6467).
			dropped := 0
			for _, rem := range routes[i:] {
				if rem == nil || rem.NextTable == "" {
					continue
				}
				if _, ok := tableIDs[rem.NextTable]; !ok {
					continue
				}
				if _, _, err := net.ParseCIDR(rem.Destination); err != nil {
					continue
				}
				dropped++
			}
			errs = append(errs, fmt.Errorf(
				"next-table rule limit (%d admission slots) reached; %d next-table route(s) beyond "+
					"the limit are not leaked — each leak costs one slot per default-instance "+
					"ingress interface (%d here) and installs a two-rule sequence, so reduce "+
					"the number of next-table routes",
				maxNextTableRules, dropped, len(ingressIfaces)))
			break
		}
		// The reservation is consumed here, before the install attempt, so a
		// later fault/rollback cannot admit a further leak past it (GPT-1).
		admitted += len(ingressIfaces)

		// Install the unreachable shadow before the lookup. If a target-table
		// miss occurs during reconciliation, the shadow already fails closed
		// instead of briefly falling through to main.
		leakFailed := false
		var leakRules []*netlink.Rule
		var shadowRules []*netlink.Rule
		for _, iif := range ingressIfaces {
			shadow := netlink.NewRule()
			shadow.Dst = dst
			shadow.Table = -1
			shadow.Type = nl.FR_ACT_UNREACHABLE
			shadow.Priority = shadowPriority
			shadow.Family = family
			shadow.IifName = iif
			if err := n.ops.RuleAdd(shadow); err != nil {
				if !isRuleAlreadyPresent(err) {
					errs = append(errs, fmt.Errorf(
						"add next-table miss terminator destination %s instance %s iif %s: %w",
						sr.Destination, sr.NextTable, iif, err))
					leakFailed = true
					break
				}
			} else {
				shadowRules = append(shadowRules, shadow)
			}

			rule := netlink.NewRule()
			rule.Dst = dst
			rule.Table = tableID
			rule.Priority = priority
			rule.Family = family
			rule.IifName = iif
			if err := n.ops.RuleAdd(rule); err != nil {
				if !isRuleAlreadyPresent(err) {
					errs = append(errs, fmt.Errorf(
						"add next-table rule destination %s instance %s table %d iif %s: %w",
						sr.Destination, sr.NextTable, tableID, iif, err))
					leakFailed = true
					break
				}
			} else {
				leakRules = append(leakRules, rule)
			}
		}
		if leakFailed {
			failedLookupIifs := make(map[string]struct{})
			for _, rule := range leakRules {
				if err := n.ops.RuleDel(rule); err != nil && !isRuleAlreadyGone(err) {
					failedLookupIifs[rule.IifName] = struct{}{}
					errs = append(errs, fmt.Errorf(
						"roll back next-table rule destination %s instance %s table %d iif %s: %w",
						sr.Destination, sr.NextTable, tableID, rule.IifName, err))
				}
			}
			// Retain the paired unreachable shadow whenever its target lookup
			// could not be removed. Otherwise remove shadows for lookups that
			// rolled back cleanly; an orphan shadow is fail-closed.
			for _, shadow := range shadowRules {
				if _, lookupRemains := failedLookupIifs[shadow.IifName]; lookupRemains {
					continue
				}
				if err := n.ops.RuleDel(shadow); err != nil && !isRuleAlreadyGone(err) {
					errs = append(errs, fmt.Errorf(
						"roll back next-table miss terminator destination %s instance %s iif %s: %w",
						sr.Destination, sr.NextTable, shadow.IifName, err))
				}
			}
			continue
		}
		installedLeakRoutes = append(installedLeakRoutes, sr)
		slog.Info("next-table rule added",
			"destination", sr.Destination, "instance", sr.NextTable, "table", tableID,
			"ingress_interfaces", len(ingressIfaces))
	}
	// Desired rules are re-added; surface any clear/add/return failure.
	// Install main-table exceptions (configured statics plus the dynamic
	// #17971 set enumerated from the live main-table dump) only after every
	// successfully installed unreachable-shadow/target-lookup pair. A failed
	// shadow add therefore cannot leave an earlier target or exception
	// lookup unguarded.
	definedInstances := make(map[string]struct{}, len(tableIDs))
	for name := range tableIDs {
		definedInstances[name] = struct{}{}
	}
	admittedLeakRoutes := nextTableAdmittedRoutes(installedLeakRoutes, tableIDs, len(ingressIfaces))
	if len(admittedLeakRoutes) > 0 {
		if err := n.reconcileMainCarveoutsForInstances(routes, admittedLeakRoutes, instances, definedInstances, ingressIfaces); err != nil {
			errs = append(errs, err)
			return errors.Join(errs...)
		}
	}

	return errors.Join(errs...)
}

// hasEligibleNextTableRoute reports whether any route would actually install a
// next-table ip rule — the same eligibility the Apply loop applies (non-nil,
// no-install clear, NextTable set, and a known target instance). It exists so the
// fail-closed gate stays SILENT for a config with no next-table leaks at all:
// without it, every commit on a box with zero leaks and zero resolvable
// interfaces would report a degraded next-table apply for a leak that does not
// exist.
//
// The CIDR parse is deliberately not re-checked here: an unparseable
// destination is skipped by the loop with a Warn and consumes no admission-cap
// slot, so treating it as eligible only risks arming the gate one config earlier —
// the fail-safe direction — and keeps this predicate cheap.
func hasEligibleNextTableRoute(routes []*config.StaticRoute, tableIDs map[string]int) bool {
	for _, sr := range routes {
		if sr == nil || sr.NoInstall || sr.NextTable == "" {
			continue
		}
		if _, ok := tableIDs[sr.NextTable]; ok {
			return true
		}
	}
	return false
}

// DefaultInstanceIngressIfaces returns the sorted, de-duplicated kernel ifnames
// of every configured interface unit that is NOT assigned to a routing
// instance and is NOT management-class (fxp/em/fab, #12061) — i.e. the
// ingress interfaces of the DEFAULT routing instance.
//
// This is the #9420 scoping set for next-table leak rules. next-table statics
// are authored in the default instance's routing-options
// (daemon_apply_routing.go reads cfg.RoutingOptions.StaticRoutes and
// Inet6StaticRoutes; a per-instance static's next-table is not passed to the
// applier), so the default instance IS the authoring instance and its ingress
// interfaces are the only ones whose traffic the leak may steer.
//
// The kernel ifname is resolved via cfg.ResolveKernelIfName — the same
// Junos-ref → Linux-name mapping #5117 already paid the cost of for unit-0
// collapse (ge-0/0/0 → ge-0-0-0), 802.1Q sub-units (ge-0/0/0.50) and RETH
// members. An unresolvable unit contributes nothing rather than an empty
// ifname, so a rule is never emitted with an empty FRA_IIFNAME.
//
// Loopback is deliberately EXCLUDED — and since #9810 actually excluded, in
// the shared implementation: an `iif lo` rule matches locally generated
// traffic — measured, including traffic from a socket bound to ANOTHER VRF,
// which is the first exposed path #9420 names. Including lo to keep
// host-originated default-instance traffic following the leak would therefore
// reintroduce the cross-VRF hijack for every VRF-bound daemon (FRR peering,
// DHCP relay, syslog, RPM probes, IPsec). The narrowing is recorded in
// docs/rib-group-route-leaking.md and pkg/routing/README.md.

func DefaultInstanceIngressIfaces(cfg *config.Config) []string {
	// #9810: the single shared implementation lives in pkg/config so the
	// strict commit gate and the FIB/show verdict count the same set the
	// applier installs per. This wrapper keeps the established call sites
	// (daemon apply, tests) stable.
	return config.DefaultInstanceIngressIfaces(cfg)
}

// nextTableAdmittedRoutes mirrors Apply's eligibility and IPv4-first cap
// accounting so main exceptions are derived only from leak prefixes that fit
// the same admission window.
func nextTableAdmittedRoutes(
	routes []*config.StaticRoute,
	tableIDs map[string]int,
	ingressCount int,
) []*config.StaticRoute {
	if ingressCount <= 0 {
		return nil
	}
	admitted := 0
	var out []*config.StaticRoute
	for _, route := range routes {
		if route == nil || route.NoInstall || route.NextTable == "" {
			continue
		}
		if _, ok := tableIDs[route.NextTable]; !ok {
			continue
		}
		if _, _, err := net.ParseCIDR(route.Destination); err != nil {
			continue
		}
		if admitted+ingressCount > maxNextTableRules {
			break
		}
		admitted += ingressCount
		out = append(out, route)
	}
	return out
}

// nextTableLeakPrefix is one admitted next-table leak destination the
// main-table exception derivations compete against.
type nextTableLeakPrefix struct {
	dst       *net.IPNet
	prefix    netip.Prefix
	family    int
	prefixLen int
}

// nextTableAdmittedLeakPrefixes parses the admitted leak routes into the
// family-scoped prefix set shared by the static and dynamic (#17971)
// main-table exception derivations.
func nextTableAdmittedLeakPrefixes(admittedLeakRoutes []*config.StaticRoute) []nextTableLeakPrefix {
	var leakPrefixes []nextTableLeakPrefix
	for _, route := range admittedLeakRoutes {
		if route == nil || route.NoInstall || route.NextTable == "" {
			continue
		}
		_, dst, err := net.ParseCIDR(route.Destination)
		if err != nil {
			continue
		}
		prefixLen, addressBits := dst.Mask.Size()
		family := unix.AF_INET
		if addressBits == 128 {
			family = unix.AF_INET6
		}
		pfx, ok := ipNetToPrefixForFamily(dst, family)
		if !ok {
			continue
		}
		leakPrefixes = append(leakPrefixes, nextTableLeakPrefix{
			dst:       dst,
			prefix:    pfx,
			family:    family,
			prefixLen: prefixLen,
		})
	}
	return leakPrefixes
}

// nextTableCarveoutKey deduplicates exception rules across the static and
// dynamic derivations: one slot-0 main lookup per (family, prefix, iif).
type nextTableCarveoutKey struct {
	family int
	prefix string
	ifname string
}

// mintNextTableCarveout appends the slot-0 main lookup for one eligible
// destination prefix, deduplicated by seen.
func mintNextTableCarveout(
	rules []*netlink.Rule, seen map[nextTableCarveoutKey]struct{},
	dst *net.IPNet, family int, ingressIfaces []string,
) []*netlink.Rule {
	prefixLen, addressBits := dst.Mask.Size()
	prefixStr, ok := FormatIPNetForFamily(dst, family)
	if !ok {
		return rules
	}
	for _, iif := range ingressIfaces {
		key := nextTableCarveoutKey{family: family, prefix: prefixStr, ifname: iif}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		rule := netlink.NewRule()
		rule.Dst = dst
		rule.Table = mainTableID
		rule.Priority = config.RouteLeakNextTableCarveoutPriority(prefixLen, addressBits)
		rule.Family = family
		rule.IifName = iif
		rule.SuppressPrefixlen = prefixLen - 1
		rules = append(rules, rule)
	}
	return rules
}

// nextTableMainCarveoutRules derives destination- and iif-scoped main lookups
// for configured non-next-table static routes which FRR actually installs and
// which are more specific than an admitted next-table leak prefix. If FRR or
// an operator withdraws a route outside Apply, a broad main-table terminal
// answer remains fail-closed within that destination prefix.
func nextTableMainCarveoutRules(
	routes, admittedLeakRoutes []*config.StaticRoute,
	definedInstances map[string]struct{},
	ingressIfaces []string,
) []*netlink.Rule {
	leakPrefixes := nextTableAdmittedLeakPrefixes(admittedLeakRoutes)

	var rules []*netlink.Rule
	seen := make(map[nextTableCarveoutKey]struct{})
	for _, route := range routes {
		if route == nil || route.NextTable != "" ||
			config.StaticRouteExcludedReason(route, false, definedInstances) != "" ||
			(!route.Discard && !route.Reject && !config.StaticRouteHasFRRRenderableNextHop(route)) {
			continue
		}
		dst, ok := staticRouteDestinationPrefix(route.Destination)
		if !ok {
			continue
		}
		_, addressBits := dst.Mask.Size()
		family := unix.AF_INET
		if addressBits == 128 {
			family = unix.AF_INET6
		}
		if !nextTableCarveoutMatchesLeak(dst, family, leakPrefixes) {
			continue
		}
		rules = mintNextTableCarveout(rules, seen, dst, family, ingressIfaces)
	}
	return rules
}

// nextTableCarveoutMatchesLeak reports whether a main-table destination
// prefix is strictly more specific than an admitted same-family leak prefix
// that contains it — the merged-walk condition under which the Rust FIB
// promotes the main-table outcome over the next-table candidate
// (junos_next_table_winner's SourceTable arm).
//
// Uses netip.Prefix.Contains rather than net.IPNet.Contains so IPv4-mapped
// IPv6 prefixes (::ffff:192.0.2.0/120) match IPv6 leaks such as ::/0 instead
// of failing Contains after IP.To4() shrinks them to 4 bytes (#19219).
func nextTableCarveoutMatchesLeak(dst *net.IPNet, family int, leakPrefixes []nextTableLeakPrefix) bool {
	dstPrefix, ok := ipNetToPrefixForFamily(dst, family)
	if !ok {
		return false
	}
	for _, leak := range leakPrefixes {
		if leak.family == family && dstPrefix.Bits() > leak.prefixLen &&
			leak.prefix.IsValid() && leak.prefix.Contains(dstPrefix.Addr()) {
			return true
		}
	}
	return false
}

// staticRouteDestinationPrefix mirrors StaticRouteExcludedReason's accepted
// destination forms for configured statics: CIDR prefixes and bare host IPs.
func staticRouteDestinationPrefix(destination string) (*net.IPNet, bool) {
	if _, dst, err := net.ParseCIDR(destination); err == nil {
		return dst, true
	}
	ip := net.ParseIP(destination)
	if ip == nil {
		return nil, false
	}
	bits := 128
	if !strings.Contains(destination, ":") {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
			bits = 32
		}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, true
}

// nextTableFamilyOrdered returns routes stably partitioned IPv4-first, so the
// next-table admission cap is applied in the same family order as the
// userspace FIB (#6583).
//
// A nil entry or an unparseable destination keeps its position in the FIRST
// group: both are skipped by Apply's own eligibility checks, so grouping them
// with v4 costs nothing and avoids inventing a third bucket whose ordering
// would itself be unspecified. It also preserves the pre-#6583 property that
// such an entry never consumes an admission-cap slot.
func nextTableFamilyOrdered(routes []*config.StaticRoute) []*config.StaticRoute {
	out := make([]*config.StaticRoute, 0, len(routes))
	var v6 []*config.StaticRoute
	for _, sr := range routes {
		if sr == nil {
			out = append(out, sr)
			continue
		}
		_, dst, err := net.ParseCIDR(sr.Destination)
		if err != nil || dst.IP.To4() != nil {
			out = append(out, sr)
			continue
		}
		v6 = append(v6, sr)
	}
	return append(out, v6...)
}

// isNonReservedRuleTable filters out kernel, management, and probe tables that
// the route-leak installers never target. The remaining table value is only one
// part of the stateless ownership shape; a foreign rule identical to an xpf rule
// in every field cannot be distinguished without the configured table allowlist.
func isNonReservedRuleTable(table int) bool {
	if table <= 0 || table == int(unix.RT_TABLE_DEFAULT) || table == mainTableID ||
		table == int(unix.RT_TABLE_LOCAL) || table == config.ManagementVRFTableID {
		return false
	}
	return table < config.ProbeTableBase || table >= config.ProbeTableBase+config.ProbeTableCount
}

// hasNoAdditionalRuleSelectors reports whether a listed rule carries only the
// selectors used by xpf leak and return rules. RuleList uses NewRule defaults
// for unset Goto/Flow/suppression fields.
func hasNoAdditionalRuleSelectors(r netlink.Rule) bool {
	return r.SuppressPrefixlen == -1 && hasNoAdditionalRuleSelectorsExceptPrefixlen(r)
}

// hasNoAdditionalRuleSelectorsExceptPrefixlen accepts only the selectors
// emitted by xpf rules other than the legacy main-table probe's suppression.
func hasNoAdditionalRuleSelectorsExceptPrefixlen(r netlink.Rule) bool {
	return r.Mark == 0 && r.Mask == nil && r.Tos == 0 && r.TunID == 0 &&
		r.Goto == -1 && r.Flow == -1 && r.SuppressIfgroup == -1 &&
		!r.Invert && r.Dport == nil &&
		r.Sport == nil && r.IPProto == 0 && r.UIDRange == nil && r.Protocol == 0
}

// hasPBRRuleShape matches the interface-scoped selectors emitted by the PBR
// installer. Address, TOS (the pre-#7796 DSCP encoding), protocol, and port
// selectors are valid; xpf never emits fwmark, output-interface, tunnel-id,
// goto/flow, suppression, UID, inversion, or rule-protocol selectors here.
func hasPBRRuleShape(r netlink.Rule) bool {
	return r.IifName != "" && r.OifName == "" &&
		r.Mark == 0 && r.Mask == nil && r.TunID == 0 &&
		r.Goto == -1 && r.Flow == -1 && r.SuppressIfgroup == -1 &&
		r.SuppressPrefixlen == -1 && !r.Invert && r.UIDRange == nil &&
		r.Protocol == 0
}

// hasExactlyOneVRFRuleInterface matches the iif- or oif-scoped selector emitted
// by the #9819 return-rule installer. A bare "vrf-" name and both selectors are
// not an xpf return-rule shape.
func hasExactlyOneVRFRuleInterface(r netlink.Rule) bool {
	return (r.IifName == "" && strings.HasPrefix(r.OifName, "vrf-") && len(r.OifName) > len("vrf-")) ||
		(r.OifName == "" && strings.HasPrefix(r.IifName, "vrf-") && len(r.IifName) > len("vrf-"))
}

// clear removes stale xpf-shaped next-table rules from its current, previous,
// and legacy priority windows.
//
// A per-family RuleList dump that fails transiently must NOT be silently
// swallowed: continuing past it means the rules in that family's window
// are left in place (orphaned) for this pass while the other family is
// cleaned, and the caller never learns it happened. We still best-effort
// delete every family whose dump DID succeed, but we aggregate the dump
// failures and return them so Apply (and ultimately the daemon apply
// loop) can observe — and a future caller could retry — instead of the
// brief, unobservable self-healing-orphan window described in #2273.

func (n *nextTableManager) clear() error {
	match := func(r netlink.Rule) bool {
		leakShape := isNonReservedRuleTable(r.Table) && r.Src == nil &&
			r.OifName == "" && hasNoAdditionalRuleSelectors(r)
		inCurrentWindow := r.Priority >= nextTableRulePriority &&
			r.Priority < nextTableRulePriority+config.RouteLeakRulePriorityWindow &&
			r.Dst != nil && r.IifName != ""
		inCurrent := inCurrentWindow && leakShape
		inCurrentProbe := inCurrentWindow && isNextTableLegacyMainProbeShape(r)
		inCurrentCarveout := inCurrentWindow && isNextTableMainCarveoutShape(r)
		inCurrentShadow := inCurrentWindow && isNextTableMissTerminatorShape(r)
		inPrevious := r.Priority >= previousNextTableRulePriority &&
			r.Priority < previousNextTableRulePriority+maxNextTableRules &&
			r.Dst != nil && r.IifName != "" && leakShape
		// Both pre-#9420 global and #9420 ingress-scoped legacy rules
		// carried a destination and target table; iif is intentionally not
		// part of this test so both stale generations are removed.
		inLegacy := r.Priority >= legacyNextTableRulePriority &&
			r.Priority < legacyNextTableRulePriority+maxNextTableRules &&
			r.Dst != nil && leakShape
		return inCurrent || inCurrentProbe || inCurrentCarveout || inCurrentShadow ||
			inPrevious || inLegacy || isNextTableMissTerminatorShape(r)
	}
	var errs []error
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := n.ops.RuleList(family)
		if err != nil {
			errs = append(errs, fmt.Errorf("list next-table rules family %d: %w", family, err))
			continue
		}
		for _, r := range rules {
			if !match(r) {
				continue
			}
			// RuleList does not decode the fib-rule action, so a shadow
			// delete must be attempted under the unreachable action; a
			// lookup/carve-out delete under RTN_UNICAST.
			firstAction, secondAction := uint8(unix.RTN_UNICAST), uint8(nl.FR_ACT_UNREACHABLE)
			if isNextTableMissTerminatorShape(r) {
				firstAction, secondAction = secondAction, firstAction
			}
			candidate := r
			candidate.Type = firstAction
			delErr := n.ops.RuleDel(&candidate)
			if isRuleAlreadyGone(delErr) {
				candidate.Type = secondAction
				delErr = n.ops.RuleDel(&candidate)
			}
			if delErr != nil && !isRuleAlreadyGone(delErr) {
				slog.Warn("failed to delete stale next-table rule",
					"priority", r.Priority, "err", delErr)
				errs = append(errs, fmt.Errorf(
					"delete stale next-table rule prio %d: %w", r.Priority, delErr))
			}
		}
	}
	if len(errs) == 0 {
		n.carveoutsMayExist.Store(false)
		n.resetCarveoutCapState()
	} else {
		n.carveoutsMayExist.Store(true)
	}
	return errors.Join(errs...)
}

// isNextTableLegacyMainProbeShape recognizes the old scoped main-table
// suppress-prefixlen lookup so clear() can remove it during upgrade cleanup.
func isNextTableLegacyMainProbeShape(r netlink.Rule) bool {
	if r.Dst == nil || r.IifName == "" || r.Src != nil || r.OifName != "" ||
		r.Table != mainTableID {
		return false
	}
	prefixLength, addressBits := r.Dst.Mask.Size()
	return prefixLength >= 0 && addressBits > 0 &&
		r.Priority == config.RouteLeakNextTableCarveoutPriority(prefixLength, addressBits) &&
		r.SuppressPrefixlen == prefixLength &&
		hasNoAdditionalRuleSelectorsExceptPrefixlen(r)
}

// isNextTableMainCarveoutShape recognizes the iif-scoped, slot-0 main lookup
// derived from a configured non-next-table static route. The suppression
// boundary excludes broader ordinary main routes, while Linux terminal
// blackhole/unreachable results still abort RPDB evaluation. If the configured
// main route is withdrawn outside xpf's apply path, the exception follows that
// current main-table terminal result and fails closed. An unsuppressed shape
// is also recognized so clear() removes the immediately preceding form.
func isNextTableMainCarveoutShape(r netlink.Rule) bool {
	if r.Dst == nil || r.IifName == "" || r.Src != nil || r.OifName != "" ||
		r.Table != mainTableID {
		return false
	}
	prefixLength, addressBits := r.Dst.Mask.Size()
	suppressed := r.SuppressPrefixlen == prefixLength-1
	legacy := r.SuppressPrefixlen == -1
	return prefixLength > 0 && addressBits > 0 &&
		r.Priority == config.RouteLeakNextTableCarveoutPriority(prefixLength, addressBits) &&
		(suppressed || legacy) && hasNoAdditionalRuleSelectorsExceptPrefixlen(r)
}

// isNextTableMissTerminatorShape reports a listed legacy or current shadow.
// RuleList does not decode the fib-rule action, so the delete path above
// retries under both actions.
func isNextTableMissTerminatorShape(r netlink.Rule) bool {
	if r.Dst == nil || r.IifName == "" || r.Src != nil || r.OifName != "" ||
		r.Table > 0 || !hasNoAdditionalRuleSelectors(r) {
		return false
	}
	if r.Priority == config.NextTableMissTerminatorPriority {
		return true
	}
	prefixLength, addressBits := r.Dst.Mask.Size()
	return prefixLength >= 0 && addressBits > 0 &&
		r.Priority == config.RouteLeakNextTableShadowPriority(prefixLength, addressBits)
}

// clearMatchingRules is the shared clear() skeleton retained for
// ribGroupManager (#16174). nextTableManager no longer calls it: its
// #16614 miss-terminator shadows need an action-aware delete (RuleList
// does not decode the fib-rule action), so its clear retries each delete
// under the expected action first. The per-family error and ordering
// contract is unchanged for the remaining caller: families are walked
// AF_INET then AF_INET6, every listed rule the predicate matches is
// deleted, and failures are aggregated in walk order with errors.Join.
//
// A per-family RuleList dump failure is aggregated and the walk
// continues with the next family (see the #2273 rationale on
// nextTableManager.clear). A RuleDel failure is likewise aggregated
// (#5118: a stale route-leak rule is an active cross-VRF forwarding
// instruction sitting BEFORE the main table, so a silent success would
// preserve an inter-VRF leak after a "successful" commit) — except
// ENOENT, where the rule is already absent and the desired end-state is
// reached, which is debug-logged only so an idempotent re-clear does
// not spuriously fail the apply.
//
// pbrManager.clear and probePinManager.clear are deliberately NOT
// callers: PBR first retries a delete under the other rule action on
// ENOENT, and probe-pin per-item deletes are Debug-only best-effort.
// Folding either in would change its failure semantics.
func clearMatchingRules(ops ruleOps, kind string, match func(netlink.Rule) bool) error {
	var errs []error
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := ops.RuleList(family)
		if err != nil {
			errs = append(errs, fmt.Errorf("list %s rules family %d: %w", kind, family, err))
			continue
		}
		for _, r := range rules {
			if !match(r) {
				continue
			}
			if err := ops.RuleDel(&r); err != nil {
				if isRuleAlreadyGone(err) {
					slog.Debug("stale "+kind+" rule already absent",
						"priority", r.Priority, "err", err)
					continue
				}
				slog.Warn("failed to delete stale "+kind+" rule",
					"priority", r.Priority, "err", err)
				errs = append(errs, fmt.Errorf(
					"delete stale %s rule prio %d: %w", kind, r.Priority, err))
			}
		}
	}
	return errors.Join(errs...)
}

// isRuleAlreadyGone reports whether a RuleDel error means the rule was
// already absent (ENOENT / "no such rule"). The next-table and rib-group
// clear() passes list-then-delete, so the kernel returning ENOENT means the
// rule vanished between the dump and the delete (e.g. a concurrent flush or
// an idempotent re-clear). Deleting an already-gone rule reaches the desired
// end-state, so this MUST NOT be aggregated as an apply failure; only a rule
// that exists but cannot be removed is a genuine stale-rule failure (#5118).
func isRuleAlreadyGone(err error) bool {
	return errors.Is(err, unix.ENOENT) || os.IsNotExist(err)
}

// isRuleAlreadyPresent reports whether a RuleAdd failure means the desired
// rule content is already in the kernel (EEXIST — a stale survivor of a
// failed clear). Symmetric to isRuleAlreadyGone for deletes (#9810
// SYN-C-LEAK-05): such content counts as installed, not as a fault.
func isRuleAlreadyPresent(err error) bool {
	return errors.Is(err, unix.EEXIST)
}

// ribGroupManager reconciles rib-group route-leak ip rules. Stateless
// apart from the borrowed ruleOps.
type ribGroupManager struct {
	ops ruleOps
}

// Apply creates Linux policy routing rules (ip rule) for rib-group route
// leaking. When a routing instance has interface-routes with a rib-group
// that imports the main table, the instance's CONNECTED (interface) routes
// are leaked into main so main-table lookups reach them.
//
// #3876: this is done PER CONNECTED PREFIX with a rule that sits BEFORE the
// main table (priority < 32766), so a specific imported prefix wins over a
// main-table default route. The shared route-leak mapping also orders these
// prefixes against next-table leaks:
//
//	ip rule to <connected-prefix> lookup <sourceTable> pref RouteLeakRulePriority(prefix)
//
// This replaces the pre-#3876 `from all lookup <sourceTable> pref 33000`
// blanket rule, which (a) sat AFTER main so any default route shadowed it —
// making the leak a silent no-op — and (b) leaked the WHOLE source table as
// a catch-all fall-through rather than just the interface routes Junos
// leaks. The per-prefix rules also carry a Dst, so the userspace FIB
// snapshot builder auto-captures them as NextTable leaks into main (see
// pkg/dataplane/userspace/routes.go) — the pre-#3876 Dst-less rule was
// skipped there too, so the leak was absent from BOTH FIBs.
//
// connectedPrefixes is keyed by routing-instance name and holds that
// instance's connected network prefixes (v4 and v6 mixed), derived from the
// config addresses on its member interface units via
// config.ConnectedNetworkPrefix — the SAME derivation the userspace FIB uses
// for connected routes, so the leaked prefix set matches the connected
// routes in the source table.
//
// Both IPv4 (InterfaceRoutesRibGroup) and IPv6 (InterfaceRoutesRibGroupV6)
// rib-groups are handled. Non-main (VRF→VRF) import targets are deferred to
// Phase 2 and warned at commit (pkg/config); this applier installs nothing
// for them.
//
// #11062/#16616/#17705: each leaking lookup source's return rules are
// destination-scoped to peer prefixes authorized by the peer's own
// interface-routes rib-group: if A imports A's routes into B's rib, B can
// return to A's leaked prefixes. The VRF→VRF forward leak itself remains
// deferred; unrelated VRF misses stay terminated.
func (rg *ribGroupManager) Apply(ribGroups map[string]*config.RibGroup, instances []*config.RoutingInstanceConfig, connectedPrefixes map[string][]string) error {
	// Clean up old rib-group rules. As with next-table, a failed per-family
	// list does not abort the apply; the clear error is captured and
	// returned at the end (or at the early-return below) so the caller can
	// observe it (#2273).
	clearErr := rg.clear()
	if clearErr != nil {
		slog.Warn("failed to clear old rib-group rules", "err", clearErr)
	}

	// Aggregate every failure (clear + per-rule add) and return it so a
	// dropped leak rule is surfaced instead of reporting success after the
	// up-front clear already removed the previously-working rules (#3731).
	// A per-rule RuleAdd error used to be logged and swallowed (Apply
	// returned clearErr only), so a transient netlink failure after clear()
	// left inter-VRF leaking DOWN with no signal. This mirrors the #3430 PBR
	// pattern (aggregate + errors.Join) already used below. The clear error,
	// if any, is the first aggregated entry.
	var errs []error
	if clearErr != nil {
		errs = append(errs, clearErr)
	}

	if len(ribGroups) == 0 || len(instances) == 0 {
		return errors.Join(errs...)
	}

	// Build instance name → table ID map.
	tableIDs := make(map[string]int)
	for _, inst := range instances {
		if inst != nil {
			tableIDs[inst.Name] = inst.TableID
		}
	}

	candidates, candidateErrs := ribGroupLeakCandidates(ribGroups, instances, connectedPrefixes, tableIDs, true)
	errs = append(errs, candidateErrs...)
	byInstance := make(map[*config.RoutingInstanceConfig][]ribGroupLeakCandidate)
	for _, candidate := range candidates {
		byInstance[candidate.instance] = append(byInstance[candidate.instance], candidate)
	}
	for _, inst := range instances {
		if inst == nil {
			continue
		}
		instanceCandidates := byInstance[inst]
		if len(instanceCandidates) == 0 {
			continue
		}
		installed := map[int][]*net.IPNet{}
		for _, candidate := range instanceCandidates {
			sourceTable := inst.TableID
			prefixLength, addressBits := candidate.prefix.Mask.Size()
			priority := config.RouteLeakRulePriority(prefixLength, addressBits, config.RouteLeakRibGroup)
			rule := netlink.NewRule()
			rule.Dst = candidate.prefix
			rule.Table = sourceTable
			rule.Priority = priority
			rule.Family = candidate.family
			familyStr := "inet"
			if candidate.family == unix.AF_INET6 {
				familyStr = "inet6"
			}
			if err := rg.ops.RuleAdd(rule); err != nil {
				errs = append(errs, fmt.Errorf(
					"add rib-group leak rule prefix %s instance %s table %d family %s: %w",
					candidate.prefix, inst.Name, sourceTable, familyStr, err))
				continue
			}
			installed[candidate.family] = append(installed[candidate.family], candidate.prefix)
			slog.Info("rib-group leak rule added",
				"instance", inst.Name, "prefix", candidate.prefix,
				"table", sourceTable, "family", familyStr, "pref", priority)
		}
		// Return only to prefixes whose owner peer's own import-rib
		// names this lookup source's rib for the family. For example,
		// A's group importing b.inet.0 designates A's routes for B,
		// authorizing a B-context return to A's prefixes, not A->B
		// reachability. Both instances still need their main leaks.
		peerPrefixes, peerErrs := ribGroupPeerReturnPrefixes(
			inst, instances, ribGroups, tableIDs, connectedPrefixes, installed, true)
		errs = append(errs, peerErrs...)
		errs = append(errs, rg.addRibGroupReturnRules(inst, peerPrefixes)...)
	}
	// Desired rules are re-added; surface any clear/add failure so a dropped
	// leak rule (or the orphaned-rule window) is observable rather than
	// silently nil (#3731 / #2273).
	return errors.Join(errs...)
}

// ribGroupPeerReturnPrefixes returns peer connected prefixes this lookup
// source is authorized to reach, restricted to address families in which it
// successfully installed its own leak.
//
// Authorization (#16616/#17705): a peer prefix qualifies only when the
// peer's own interface-routes rib-group for that family names this lookup
// source's rib in its import-rib list. For example, A's group importing
// b.inet.0 authorizes a B-context return to A's prefixes, not A->B. Both
// instances must also leak into main for that family; main->tenant continues
// to resolve via the per-prefix leak rules in the 30000 band.
func ribGroupPeerReturnPrefixes(
	instance *config.RoutingInstanceConfig,
	instances []*config.RoutingInstanceConfig,
	ribGroups map[string]*config.RibGroup,
	tableIDs map[string]int,
	connectedPrefixes map[string][]string,
	installed map[int][]*net.IPNet,
	warnUnknown bool,
) (map[int][]ribGroupPeerReturnPrefix, []error) {
	peers := map[int][]ribGroupPeerReturnPrefix{unix.AF_INET: {}, unix.AF_INET6: {}}
	seen := make(map[string]bool)
	var errs []error
	for _, peer := range instances {
		if peer == nil || peer.Name == "" || peer.Name == instance.Name || peer.TableID == instance.TableID {
			continue
		}
		families := []struct {
			family    int
			peerGroup string
			enabled   bool
		}{
			{unix.AF_INET, peer.InterfaceRoutesRibGroup, len(installed[unix.AF_INET]) > 0},
			{unix.AF_INET6, peer.InterfaceRoutesRibGroupV6, len(installed[unix.AF_INET6]) > 0},
		}
		for _, candidate := range families {
			if !candidate.enabled || !ribGroupLeaksIntoMainWithWarnings(candidate.peerGroup, ribGroups, tableIDs, peer.Name, candidate.family, warnUnknown) {
				continue
			}
			if !ribGroupImportsInstanceRib(candidate.peerGroup, ribGroups, instance.Name, candidate.family) {
				continue
			}
			for _, raw := range connectedPrefixes[peer.Name] {
				_, prefix, err := net.ParseCIDR(raw)
				if err != nil {
					errs = append(errs, fmt.Errorf("rib-group peer prefix %q instance %s: %w", raw, peer.Name, err))
					continue
				}
				isV4 := prefix.IP.To4() != nil
				if isV4 != (candidate.family == unix.AF_INET) {
					continue
				}
				key := fmt.Sprintf("%d:%s", candidate.family, prefix.String())
				if seen[key] {
					continue
				}
				seen[key] = true
				peers[candidate.family] = append(peers[candidate.family], ribGroupPeerReturnPrefix{
					prefix: prefix, tableID: peer.TableID,
				})
			}
		}
	}
	return peers, errs
}

// ribGroupImportsInstanceRib reports whether the named peer's rib-group
// import-rib list names the lookup-source instance's rib for family (for
// example "b.inet.0" when this source is b and the destination owner is a).
// Only the exact family-matching instance rib authorizes a return for that
// family; a sibling-family or main rib does not (#16616/#17705).
func ribGroupImportsInstanceRib(rgName string, ribGroups map[string]*config.RibGroup, instanceName string, family int) bool {
	if rgName == "" || instanceName == "" {
		return false
	}
	rgDef, ok := ribGroups[rgName]
	if !ok || rgDef == nil {
		return false
	}
	want := instanceName + ".inet.0"
	if family == unix.AF_INET6 {
		want = instanceName + ".inet6.0"
	}
	for _, ribName := range rgDef.ImportRibs {
		if ribName == want {
			return true
		}
	}
	return false
}

// ribGroupLeaksIntoMainWithWarnings reports whether the named interface-routes
// rib-group imports the main RIB for family. Unknown references may be logged
// by commit-time callers but stay quiet in the periodic inventory probe.
func ribGroupLeaksIntoMainWithWarnings(rgName string, ribGroups map[string]*config.RibGroup, tableIDs map[string]int, instName string, family int, warnUnknown bool) bool {
	if rgName == "" {
		return false
	}
	rgDef, ok := ribGroups[rgName]
	if !ok || rgDef == nil {
		if warnUnknown {
			slog.Warn("interface-routes references unknown rib-group",
				"instance", instName, "rib-group", rgName)
		}
		return false
	}
	for _, ribName := range rgDef.ImportRibs {
		targetTable, ok := resolveRibTable(ribName, tableIDs, family)
		if !ok {
			// A valid main RIB for the sibling family is not unknown; it just
			// cannot enable this family's leak.
			if warnUnknown && ribName != "inet.0" && ribName != "inet6.0" {
				slog.Warn("rib-group import-rib references unknown rib; skipping (not leaking)",
					"instance", instName, "rib-group", rgName, "import-rib", ribName)
			}
			continue
		}
		if targetTable == mainTableID {
			return true
		}
	}
	return false
}

// splitConnectedPrefixesByFamily partitions a mixed connected-prefix list
// (as carried in ApplyRibGroupRules' connectedPrefixes map) into v4 and v6
// by literal ':' presence — the same family test the userspace route
// snapshot uses.
func splitConnectedPrefixesByFamily(prefixes []string) (v4, v6 []string) {
	for _, p := range prefixes {
		if strings.Contains(p, ":") {
			v6 = append(v6, p)
		} else {
			v4 = append(v4, p)
		}
	}
	return v4, v6
}

// clear removes this manager's xpf-shaped rules from the shared leak range and
// the retained pre-#3876 blanket window. The original 200-299 sweep was retired
// in #12035: a selector-less foreign lookup there (charon's default rule) is
// indistinguishable from the old positional-table xpf blanket rule.
// Priority alone never grants ownership:
//   - current leak rules require a destination-only lookup into a
//     non-reserved routing table, leaving next-table rules (which have iif) intact;
//   - old blanket rules require the emitted `from all lookup <table>` shape;
//   - return rules require a peer-table destination and exactly one `vrf-*`
//     iif/oif selector. The #9819 installer uses a peer table, never main.
//
// Per-family RuleList dump failures are aggregated and returned rather
// than swallowed; see the rationale on nextTableManager.clear (#2273).
func (rg *ribGroupManager) clear() error {
	return clearMatchingRules(rg.ops, "rib-group", func(r netlink.Rule) bool {
		// Slot-0 main-table exceptions are owned by nextTableManager. Keep
		// them even if future rib-group ownership matching broadens.
		if isNextTableMainCarveoutShape(r) {
			return false
		}
		inCurrent := r.Priority >= ribGroupLeakRulePriority &&
			r.Priority < ribGroupLeakRulePriority+config.RouteLeakRulePriorityWindow &&
			r.Dst != nil && r.IifName == "" && r.OifName == "" &&
			r.Src == nil && isNonReservedRuleTable(r.Table) &&
			hasNoAdditionalRuleSelectors(r)
		legacyBlanketShape := r.Dst == nil && r.Src == nil &&
			r.IifName == "" && r.OifName == "" &&
			isNonReservedRuleTable(r.Table) && hasNoAdditionalRuleSelectors(r)
		inOldBlanket := r.Priority >= ribGroupRulePriority &&
			r.Priority < ribGroupRulePriority+100 && legacyBlanketShape
		inReturn := IsRibGroupReturnRulePriority(r.Priority) &&
			r.Dst != nil && r.Src == nil && isNonReservedRuleTable(r.Table) &&
			hasExactlyOneVRFRuleInterface(r) && hasNoAdditionalRuleSelectors(r)
		return inCurrent || inOldBlanket || inReturn
	})
}

// PBRRule describes a single policy-based routing rule derived from a
// firewall filter term with a routing-instance action.
type PBRRule struct {
	Family int   // unix.AF_INET or unix.AF_INET6
	DSCP   uint8 // raw 6-bit DiffServ code point (0-63); meaningful when DSCPSet
	// DSCPSet distinguishes "match DSCP 0" (be / cs0 / numeric 0) from
	// "no DSCP match" (#3430 H2). DSCP==0 is a perfectly valid code point
	// (best-effort / class-selector 0); without an explicit presence flag
	// the applier either skipped the rule (no address predicate) or widened
	// it to ALL DSCP values (address predicate present). The rule emits a
	// `dscp` selector iff DSCPSet is true.
	//
	// #7796: this used to be a TOS BYTE holding DSCP << 2, emitted as the
	// netlink rule's legacy `Tos`. The kernel masks that byte to
	// IPTOS_TOS_MASK (0x1E) and rejected every DSCP >= 8 with EINVAL, which
	// failed the whole commit. The field is the 6-bit DSCP now because the
	// selector it feeds (FRA_DSCP) is a DSCP, not a TOS — the shift was the
	// bug, so the type no longer carries a shifted value at all.
	DSCPSet bool
	Src     string // source CIDR, "" = any (no `from` selector)
	Dst     string // destination CIDR, "" = any (no `to` selector)
	// IPProto, Sport and Dport mirror the L4 predicates a kernel `ip rule` CAN
	// express (#3730): FRA_IP_PROTO, FRA_SPORT_RANGE and FRA_DPORT_RANGE. Before
	// #3730 the FBF mirror emitted only the address/DSCP selectors and silently
	// dropped every L4 predicate, so a port/protocol-constrained
	// `then routing-instance` term either over-steered ALL address-matching
	// traffic to the target VRF or no-opped — with no degraded signal. The
	// builder now honors these; predicates an ip rule cannot represent
	// (port-except, tcp-flags, icmp-type/code, is-fragment, flexible-match-range)
	// fail closed (the whole term is dropped and the build is marked degraded)
	// rather than widening the match.
	IPProto  int           // IP protocol number, 0 = no protocol selector
	Sport    *PBRPortRange // source-port range, nil = no source-port selector
	Dport    *PBRPortRange // destination-port range, nil = no dest-port selector
	TableID  int           // target routing table
	Instance string        // routing instance name (for logging)
	// IifName scopes the kernel FBF ip rule to the Linux ingress interface the
	// firewall filter is attached to (#5117). Junos filter-based-forwarding is
	// bound to a specific interface-unit input filter, so a `then
	// routing-instance` term only steers traffic INGRESSING that interface. The
	// pre-#5117 mirror set no iif selector, so a slow-path (XDP_PASS) packet
	// arriving on a DIFFERENT interface could match the rule and be steered into
	// the wrong VRF (cross-WAN / tenant route-leak). This carries the resolved
	// kernel ifname (e.g. "ge-0-0-0", "ge-0-0-0.50", a RETH member) so Apply
	// emits FRA_IIFNAME and the rule matches ONLY that interface. It is never
	// empty for a built rule: BuildPBRRules fails closed (drops the term +
	// degrades) rather than installing a global iif-less rule.
	IifName string
}

// PBRPortRange is a numeric [Lo,Hi] port range for the kernel FBF ip-rule
// mirror. A single port has Lo==Hi. It maps 1:1 onto netlink's RulePortRange
// (FRA_SPORT_RANGE / FRA_DPORT_RANGE) but stays netlink-free so the builder is
// unit-testable without the kernel.
type PBRPortRange struct {
	Lo uint16
	Hi uint16
}

// String renders the range as a single port ("443") or a low-high span
// ("1024-2048"). A nil receiver renders as "" so it is safe to log an unset
// selector directly.
func (r *PBRPortRange) String() string {
	if r == nil {
		return ""
	}
	if r.Lo == r.Hi {
		return strconv.Itoa(int(r.Lo))
	}
	return fmt.Sprintf("%d-%d", r.Lo, r.Hi)
}

// maxPBRRules is the size of the PBR priority window (clear() scans
// [pbrRulePriority, pbrRulePriority+maxPBRRules)). Window size is the SSOT in
// pkg/config (PBRRuleWindow) so the install window, the userspace snapshot
// skip band, and the applied counter cannot drift (#4479).
const maxPBRRules = config.PBRRuleWindow

// maxPBRSteeringRules bounds the number of PBR steering (lookup) rules the
// builder/applier will install. Each steering rule consumes TWO priorities —
// the lookup plus its immediately-following unreachable shadow (#11394) — so
// the steering cap is half the window. Any term exceeding the remaining cap
// is dropped whole and reported as degraded (#3430 M3).
const maxPBRSteeringRules = maxPBRRules / 2

// pbrTerminatorAction is the fib-rule action of a PBR miss terminator: a table
// miss in the steered VRF ends with ENETUNREACH instead of falling through to
// main, matching the userspace terminal-drop on explicit-table NoRoute (#10467,
// #11394). Same action as the #9819 VRF miss terminator.
const pbrTerminatorAction = nl.FR_ACT_UNREACHABLE

// pbrManager reconciles policy-based routing ip rules. Stateless apart
// from the borrowed ruleOps.
type pbrManager struct {
	ops ruleOps
}

// Apply creates Linux policy routing rules (ip rule) for firewall filter
// terms that use a routing-instance action. This implements
// policy-based routing: traffic matching DSCP/source/destination
// criteria is routed via the specified VRF's routing table.
func (p *pbrManager) Apply(rules []PBRRule) error {
	// Clean up old PBR rules first. As with next-table, a failed per-family
	// list does not abort the apply; the clear error is captured and
	// returned at the end (or at the early-return below) so the caller can
	// observe it (#2273).
	clearErr := p.clear()
	if clearErr != nil {
		slog.Warn("failed to clear old PBR rules", "err", clearErr)
	}

	// Aggregate every failure (clear, parse, add, overflow) and return it so
	// the commit/apply outcome reflects a half-installed policy instead of
	// reporting success after the up-front clear already removed the
	// previously-working steering (#3430 H3). The clear error, if any, is the
	// first aggregated entry.
	var errs []error
	if clearErr != nil {
		errs = append(errs, clearErr)
	}

	if len(rules) == 0 {
		return errors.Join(errs...)
	}

	prio := pbrRulePriority
	for _, pbr := range rules {
		// Every steering rule is immediately followed by an identical-selector
		// unreachable rule, so reserve both priorities inside the cleared window.
		if prio+1 >= pbrRulePriority+maxPBRRules {
			errs = append(errs, fmt.Errorf(
				"PBR rule limit (%d steering rules) reached; remaining rules dropped",
				maxPBRSteeringRules))
			break
		}
		rule := netlink.NewRule()
		rule.Type = unix.RTN_UNICAST
		rule.Table = pbr.TableID
		rule.Priority = prio
		rule.Family = pbr.Family

		// Scope the rule to the ingress interface the filter is attached to
		// (#5117) so a slow-path packet on a different interface cannot match a
		// global rule and be steered into the wrong VRF. BuildPBRRules guarantees
		// IifName is non-empty (it fails closed otherwise), but guard anyway so a
		// malformed rule never installs an unscoped (global) FRA-less rule.
		if pbr.IifName == "" {
			errs = append(errs, fmt.Errorf(
				"PBR rule instance %s table %d has no ingress interface; refusing to "+
					"install a global iif-less FBF rule (#5117)", pbr.Instance, pbr.TableID))
			continue
		}
		rule.IifName = pbr.IifName

		// The DSCP selector is NOT set on the netlink.Rule: it cannot represent
		// one (#7796). It is carried to RuleAddDSCP below instead. rule.Tos is
		// deliberately left zero — the encoder rejects a rule that sets both.
		if pbr.Src != "" {
			_, src, err := net.ParseCIDR(pbr.Src)
			if err != nil {
				errs = append(errs, fmt.Errorf("PBR source %q (instance %s): %w", pbr.Src, pbr.Instance, err))
				continue
			}
			rule.Src = src
		}
		if pbr.Dst != "" {
			_, dst, err := net.ParseCIDR(pbr.Dst)
			if err != nil {
				errs = append(errs, fmt.Errorf("PBR destination %q (instance %s): %w", pbr.Dst, pbr.Instance, err))
				continue
			}
			rule.Dst = dst
		}

		// Emit the L4 selectors the kernel ip rule supports (#3730). IPProto is
		// written only when > 0 (the netlink FRA_IP_PROTO emit condition; 0 =
		// "match any"). Sport/Dport map onto FRA_SPORT_RANGE / FRA_DPORT_RANGE.
		if pbr.IPProto > 0 {
			rule.IPProto = pbr.IPProto
		}
		if pbr.Sport != nil {
			rule.Sport = netlink.NewRulePortRange(pbr.Sport.Lo, pbr.Sport.Hi)
		}
		if pbr.Dport != nil {
			rule.Dport = netlink.NewRulePortRange(pbr.Dport.Lo, pbr.Dport.Hi)
		}

		// Install the shadow first so no lookup can become active before its
		// miss terminator. If the lookup add fails, remove the shadow; a failed
		// removal can only leave matching traffic safely unreachable.
		terminator := *rule
		terminator.Priority = prio + 1
		terminator.Table = -1
		terminator.Type = pbrTerminatorAction
		prio += 2
		var terminatorErr error
		if pbr.DSCPSet {
			terminatorErr = p.ops.RuleAddDSCP(&terminator, pbr.DSCP)
		} else {
			terminatorErr = p.ops.RuleAdd(&terminator)
		}
		if terminatorErr != nil {
			errs = append(errs, fmt.Errorf(
				"add PBR miss terminator instance %s table %d: %w",
				pbr.Instance, pbr.TableID, terminatorErr))
			continue
		}

		var addErr error
		if pbr.DSCPSet {
			addErr = p.ops.RuleAddDSCP(rule, pbr.DSCP)
		} else {
			addErr = p.ops.RuleAdd(rule)
		}
		if addErr != nil {
			errs = append(errs, fmt.Errorf("add PBR rule instance %s table %d: %w", pbr.Instance, pbr.TableID, addErr))
			if rollbackErr := p.ops.RuleDel(&terminator); rollbackErr != nil {
				errs = append(errs, fmt.Errorf(
					"remove PBR miss terminator without lookup instance %s table %d: %w",
					pbr.Instance, pbr.TableID, rollbackErr))
			}
			continue
		}
		slog.Info("PBR rule added",
			"instance", pbr.Instance, "iif", pbr.IifName,
			"dscp", pbr.DSCP, "dscp_set", pbr.DSCPSet,
			"src", pbr.Src, "dst", pbr.Dst, "ipproto", pbr.IPProto,
			"sport", pbr.Sport.String(), "dport", pbr.Dport.String(),
			"table", pbr.TableID)
	}
	// Desired rules are re-added; surface any clear/parse/add/return failure.
	return errors.Join(errs...)
}

// clear removes xpf-shaped current PBR rules and stale rules from the former
// 31000-31999 band (#11319). Rules must match the interface-scoped PBR shape;
// priority alone is not proof of ownership.
//
// Per-family RuleList dump failures are aggregated and returned rather
// than swallowed; see the rationale on nextTableManager.clear (#2273).
func (p *pbrManager) clear() error {
	var errs []error
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := p.ops.RuleList(family)
		if err != nil {
			errs = append(errs, fmt.Errorf("list PBR rules family %d: %w", family, err))
			continue
		}
		for _, r := range rules {
			inCurrent := r.Priority >= pbrRulePriority && r.Priority < pbrRulePriority+maxPBRRules
			inLegacy := r.Priority >= config.LegacyPBRRulePriorityBase &&
				r.Priority < config.LegacyPBRRulePriorityBase+maxPBRRules
			if (!inCurrent && !inLegacy) || !hasPBRRuleShape(r) {
				continue
			}

			// netlink v1.3.1 does not decode the rule action into Rule.Type.
			// Try the action expected for this priority first, then the other
			// PBR action on ENOENT so stale one-rule-per-priority installs from
			// before #11394 are still removed.
			firstAction, secondAction := uint8(unix.RTN_UNICAST), uint8(pbrTerminatorAction)
			if inCurrent && (r.Priority-pbrRulePriority)%2 == 1 {
				firstAction, secondAction = secondAction, firstAction
			}
			candidate := r
			candidate.Type = firstAction
			delErr := p.ops.RuleDel(&candidate)
			if isRuleAlreadyGone(delErr) {
				candidate.Type = secondAction
				delErr = p.ops.RuleDel(&candidate)
			}
			if delErr != nil && !isRuleAlreadyGone(delErr) {
				// #3430 H3: a RuleDel failure leaves a stale rule in the
				// kernel, so Apply must surface it rather than report success.
				errs = append(errs, fmt.Errorf("delete stale PBR rule prio %d: %w", r.Priority, delErr))
			}
		}
	}
	return errors.Join(errs...)
}

// BuildPBRRules extracts policy-based routing (filter-based-forwarding) ip
// rules from the firewall configuration, matching Junos FBF semantics.
//
// Junos FBF is realized by an INPUT firewall filter attached to an interface;
// a `then routing-instance <vr>` term steers matching ingress traffic to that
// instance's routing table. The builder therefore derives rules ONLY from
// filters actually attached as an interface-unit input filter (#3430 H1) — a
// defined-but-unattached filter has no dataplane effect in Junos and must not
// program a global ip rule. Output-attached filters are not FBF and are
// ignored.
//
// Each rule is scoped to the Linux ingress interface the filter is attached to
// (#5117): a filter bound to several interfaces is expanded once PER
// (filter, interface) attachment, and every emitted rule carries an IifName
// (FRA_IIFNAME) resolved via cfg.ResolveKernelIfName so it matches ONLY packets
// ingressing that interface. This mirrors per-interface Junos FBF, where a
// `then routing-instance` term only steers traffic ingressing the interface the
// filter is attached to. The pre-#5117 mirror emitted one iif-less rule per
// filter, so a slow-path (XDP_PASS) packet arriving on a DIFFERENT interface
// could match the global rule and be steered into the wrong VRF. An attachment
// whose ingress interface cannot be resolved fails CLOSED (the term is dropped
// and the build degraded) rather than installing a global iif-less rule. A
// loopback attachment carrying routing-instance terms is likewise dropped LOUD
// per attachment (`interfaces lo0 unit N` resolves detached; `lo` is the #9420
// hijack — #9810 LEAD-O4), while an ordinary accept/discard-only loopback
// filter is skipped silently (it builds no rule on any ingress).
//
// Kernel-mirror support matrix (#3730). An `ip rule` can only express a subset
// of a firewall-filter term's `from` predicates, so the mirror is exact for the
// representable ones and FAILS CLOSED for the rest:
//
//   - REPRESENTABLE (honored): source/destination address + prefix-list (FRA_SRC/
//     FRA_DST), DSCP — ANY value 0-63, carried in FRA_DSCP (#7796) — `protocol`
//     (FRA_IP_PROTO), `source-port` (FRA_SPORT_RANGE) and `destination-port`
//     (FRA_DPORT_RANGE). Multi-value protocol/port sets expand to one ip rule per
//     value; a port range maps to a single [lo,hi] rule range.
//   - UNREPRESENTABLE (fail-closed, whole term dropped + degraded): a non-empty
//     address `except` set or an unresolved `except` prefix-list (an unresolved
//     negative scope must not become an empty-set match-all), an unknown DSCP
//     name, `source-port-except` / `destination-port-except` (no negated port
//     selector), `tcp-flags`, `icmp-type` / `icmp-code`, `is-fragment`,
//     `flexible-match-range`, and any unresolved / unenforceable `from` leaf.
//     Emitting the address/protocol/port half while silently dropping these
//     would WIDEN the match and steer traffic the operator constrained away (the
//     #3730 over-steer); dropping the term is the fail-safe under-steer (steered
//     traffic falls back to the main table), and the userspace filter path still
//     enforces the term exactly.
//
// The returned error is non-nil when the build is DEGRADED: a term carries an
// ip-rule-unrepresentable predicate (per the matrix above), a later steer may
// overlap a preceding terminating term (#11325), an attachment is unresolvable
// or on loopback with routing-instance terms (#9810 LEAD-O4), a VRF-member FBF
// override is preempted by l3mdev and its miss terminator (#11589), or the
// expansion exceeds maxPBRSteeringRules. Successfully-built rules are still
// returned so the caller can install them and surface the degradation.
func BuildPBRRules(cfg *config.Config) ([]PBRRule, error) {
	if cfg == nil {
		return nil, nil
	}
	fw := &cfg.Firewall

	// Build instance name → table ID map.
	tableIDs := make(map[string]int)
	for _, inst := range cfg.RoutingInstances {
		tableIDs[inst.Name] = inst.TableID
	}
	// VRF-member ingress is consumed by l3mdev before the PBR band. Map the
	// shared member-device resolver's Linux names so the defensive builder also
	// refuses a preempted steer if called with an unsanitized config.
	memberDeviceOwners := make(map[string]string)
	tunnelNames := cfg.TunnelNameMap()
	for _, inst := range cfg.RoutingInstances {
		if inst == nil || inst.Name == "" || inst.InstanceType == "forwarding" ||
			config.IsReservedRoutingInstanceName(inst.Name) {
			continue
		}
		for _, member := range config.RoutingInstanceMemberDeviceKeysForInstance(cfg, tunnelNames, inst) {
			if member.LinuxName == "" {
				continue
			}
			if _, exists := memberDeviceOwners[member.LinuxName]; !exists {
				memberDeviceOwners[member.LinuxName] = inst.Name
			}
		}
	}

	inetAttached, inet6Attached := collectAttachedInputFilters(cfg)
	pls := cfg.PolicyOptions.PrefixLists
	var rules []PBRRule
	var errs []error
	// #5683: once the running steering-rule count reaches the number of
	// lookup/terminator pairs that fit in the PBR window, no further term can
	// be materialized. buildPBRFromFilter enforces the same remaining budget
	// before expanding a Cartesian product. overflowed is set only when a
	// build actually exhausted the window; on genuine exhaustion the
	// remaining terms are re-scanned so the degraded error names (and the
	// degraded count includes) every skipped term rather than only the
	// one that crossed (#15271 B21-02).
	overflowed := false
	build := func(atts []pbrAttachment, filters map[string]*config.FirewallFilter, family int) {
		for attIdx, att := range atts {
			if overflowed {
				return
			}
			filter := filters[att.Filter]
			if filter == nil {
				// Dangling attachment (filter named on an interface but not
				// defined). The strict commit gate rejects this
				// (validateFilterAttachmentReferences / warn path); skip here.
				continue
			}
			suppressedSource, suppressedTerms := filter.SuppressedMemberFBF11321()
			if suppressedSource != "" {
				for _, termName := range suppressedTerms {
					errs = append(errs, fmt.Errorf(
						"PBR filter %s term %s: lenient VRF-member FBF suppression from %s "+
							"drops steering preempted by l3mdev pref 1000 and the VRF miss "+
							"terminator pref 2000 before the PBR band (fail-safe native-table "+
							"fallback, #11589)",
						suppressedSource, termName, suppressedSource))
				}
				continue
			}
			if att.Iif == "" {
				// #5117: the ingress interface could not be resolved to a kernel
				// ifname. Fail closed — installing a global iif-less rule would
				// over-steer traffic on every interface into the target VRF. The
				// userspace filter path still enforces the term exactly.
				errs = append(errs, fmt.Errorf(
					"PBR filter %s: cannot resolve the ingress interface for FBF "+
						"scoping; steering for this attachment is dropped (fail-safe "+
						"under-steer) rather than installing a global iif-less rule",
					att.Filter))
				continue
			}
			if config.IsLoopbackIngress(att.Iif) {
				// #9810 LEAD-O4: a filter attached on loopback (`interfaces lo0
				// unit N`) resolves to the nonexistent `lo0`/`lo0.N`, whose rules
				// install detached and only burn PBR window slots — or, for a
				// literal `lo` unit, to the live kernel `lo`, the #9420
				// cross-VRF hijack.
				if !filterHasRoutingInstanceTerm(filter) {
					// An ordinary accept/discard-only filter (the protect-RE
					// idiom) builds no FBF rule on ANY ingress, so there is no
					// steering to drop — skip silently rather than falsely
					// reporting degraded PBR with nothing dropped (GPT-2).
					continue
				}
				// The attachment carries steering that cannot install: drop it
				// LOUD (fail-safe under-steer to the main table); the userspace
				// filter path still enforces the term exactly.
				errs = append(errs, fmt.Errorf(
					"PBR filter %s: attachment on loopback ingress %q carries a "+
						"routing-instance term, but loopback cannot steer kernel FBF "+
						"rules (detached `iif lo0`, or the `iif lo` cross-VRF "+
						"hijack); steering for this attachment is dropped (fail-safe "+
						"under-steer)",
					att.Filter, att.Iif))
				continue
			}
			if owner, isVRFMember := memberDeviceOwners[att.Iif]; isVRFMember &&
				filterHasRoutingInstanceTerm(filter) {
				for _, term := range filter.Terms {
					if term == nil || term.RoutingInstance == "" {
						continue
					}
					errs = append(errs, fmt.Errorf(
						"PBR filter %s term %s: `then routing-instance %s` on VRF-member "+
							"ingress %q (member of %q) is preempted by l3mdev pref 1000 "+
							"and the VRF miss terminator pref 2000 before the PBR band; "+
							"steering is dropped (fail-safe native-table fallback, #11589)",
						att.Filter, term.Name, term.RoutingInstance, att.Iif, owner))
				}
				continue
			}
			// Budget the remaining lookup/terminator pairs so a term whose
			// Cartesian product would overrun the PBR window is dropped before
			// it is expanded (#5683), not materialized-then-truncated.
			r, e, of := buildPBRFromFilter(filter, family, tableIDs, pls, maxPBRSteeringRules-len(rules))
			// Scope every rule this attachment produced to its ingress interface.
			for i := range r {
				r[i].IifName = att.Iif
			}
			rules = append(rules, r...)
			errs = append(errs, e...)
			if of {
				// #15271 B21-02: the window is genuinely full, so no
				// later term, attachment, or family can materialize a
				// rule. Account for every one of them as skipped so the
				// degraded error and count name all that is lost — not
				// only the term that crossed the budget. The rescan is
				// cheap: it reuses the same budget-0 accounting pass
				// (every steering term is over budget at once) without
				// expanding any Cartesian product.
				overflowed = true
				accountPBRWindowExhausted(&errs, atts[attIdx+1:], filters, family, tableIDs, pls)
				if family == unix.AF_INET {
					accountPBRWindowExhausted(&errs, inet6Attached, fw.FiltersInet6, unix.AF_INET6, tableIDs, pls)
				}
				return
			}
		}
	}
	build(inetAttached, fw.FiltersInet, unix.AF_INET)
	build(inet6Attached, fw.FiltersInet6, unix.AF_INET6)

	// #5683 defense-in-depth: buildPBRFromFilter's per-term budget guard already
	// guarantees len(rules) <= maxPBRSteeringRules, so this truncation is a no-op
	// belt (it can never allocate the pre-cap blow-up the guard prevents). The
	// per-offender overflow error is emitted by buildPBRFromFilter, naming the
	// filter and term whose product crossed the cap.
	if len(rules) > maxPBRSteeringRules {
		rules = rules[:maxPBRSteeringRules]
	}
	return rules, errors.Join(errs...)
}

// PBRBuildRulesAndStats returns the desired kernel FBF lookup rules and the
// number of routing-instance filter terms dropped from the mirror for the
// active config (#4422). It is a pure function of cfg (no netlink), safe to
// call on the Prometheus scrape path.
//
// The rules are the desired-install set. ApplyPBRRules installs exactly this
// set; a later netlink failure is separate from this config-derived result.
// `degraded` counts dropped terms for unrepresentable predicates, unknown DSCP,
// contradictory or overlapping terms, undefined/unconstrained routing-instance
// targets, loopback attachments, lenient VRF-member FBF suppression (#11589),
// or priority-window overflow. A non-zero value means one or more authored
// FBF steers were omitted from the kernel mirror. The lenient VRF-member case
// also strips the userspace override so both planes use the native VRF table.
// There is deliberately no "widened" count: BuildPBRRules refuses to widen an
// unrepresentable match.
func PBRBuildRulesAndStats(cfg *config.Config) (rules []PBRRule, degraded int) {
	rules, err := BuildPBRRules(cfg)
	if err == nil {
		return rules, 0
	}
	// BuildPBRRules returns errors.Join(errs...); its joinError exposes the
	// per-term error slice via Unwrap() []error, so the count is exact.
	if u, ok := err.(interface{ Unwrap() []error }); ok {
		return rules, len(u.Unwrap())
	}
	return rules, 1
}

// accountPBRWindowExhausted records one degraded (overflow) error for every
// routing-instance term that the full PBR window leaves unbuilt, so the
// degraded error and count name all that is lost rather than only the term
// that crossed the budget (#15271 B21-02). atts holds exactly the
// attachments after the triggering (filter, iif) attachment in build
// order: the triggering filter's own remaining terms were already each
// accounted by its partial build (an over-budget term there returns one
// error per remaining steering term when budget hits zero exactly), so
// accounting resumes strictly at the NEXT attachment (#16802 — keying
// the resume by filter name alone re-accounted every earlier attachment
// of a multi-attached filter, including the trigger itself). The
// accounting itself expands no Cartesian product: with budget 0 every
// steering term fails the size check immediately, and the returned rules
// are discarded. Loopback and VRF-member attachments are not
// special-cased here: their steering was already doomed by those arms,
// and the overflow error is an additional accurate description of why
// the window never reached them.
func accountPBRWindowExhausted(errs *[]error, atts []pbrAttachment, filters map[string]*config.FirewallFilter, family int, tableIDs map[string]int, pls map[string]*config.PrefixList) {
	for _, att := range atts {
		filter := filters[att.Filter]
		if filter == nil {
			continue
		}
		_, e, _ := buildPBRFromFilter(filter, family, tableIDs, pls, 0)
		*errs = append(*errs, e...)
	}
}

// pbrAttachment binds a firewall filter to the Linux ingress interface it is
// attached to as an interface-unit input filter. Carrying the interface
// identity (not just the filter name, #5117) lets BuildPBRRules scope each
// kernel FBF ip rule to the interface the filter is bound to — matching
// per-interface Junos FBF instead of steering matching traffic globally.
type pbrAttachment struct {
	Filter string // firewall filter name
	Iif    string // Linux ingress ifname (e.g. "ge-0-0-0", "ge-0-0-0.50")
}

// filterHasRoutingInstanceTerm reports whether any term of filter steers via
// `then routing-instance` — i.e. whether the filter can produce any kernel FBF
// rule at all (buildPBRFromFilter silently skips terms without one). The #9810
// LEAD-O4 loopback arm consults it so an ordinary accept/discard-only lo0
// filter (the protect-RE idiom) is skipped silently instead of falsely
// reporting degraded PBR with nothing dropped.
func filterHasRoutingInstanceTerm(filter *config.FirewallFilter) bool {
	if filter == nil {
		return false
	}
	for _, term := range filter.Terms {
		if term != nil && term.RoutingInstance != "" {
			return true
		}
	}
	return false
}

// collectAttachedInputFilters returns the ordered, de-duplicated set of
// (filter, ingress-interface) attachments for interface-unit INPUT filters,
// split by family. These are the only filters whose `then routing-instance`
// terms take effect as Junos FBF (#3430 H1).
//
// Unlike the pre-#5117 collector (which returned filter NAMES only and so
// deduplicated a filter attached to several interfaces into a single global
// rule), this preserves the ingress interface each attachment binds to. The
// kernel ifname is resolved canonically via cfg.ResolveKernelIfName — the same
// Junos-ref → Linux-name mapping the rest of routing uses, so a unit-0 collapse
// (ge-0/0/0 → ge-0-0-0), an 802.1Q VLAN unit (ge-0/0/0.50), and a RETH member
// (reth0 → local physical member) all resolve consistently. Entries are
// de-duplicated by (filter, iif) so the same filter on the same interface is
// not double-counted, and the result is sorted (filter, then iif) so emitted
// ip-rule priorities are stable across applies despite Go map-iteration order.
func collectAttachedInputFilters(cfg *config.Config) (inet, inet6 []pbrAttachment) {
	if cfg == nil {
		return nil, nil
	}
	seenV4 := make(map[pbrAttachment]struct{})
	seenV6 := make(map[pbrAttachment]struct{})
	add := func(seen map[pbrAttachment]struct{}, list *[]pbrAttachment, a pbrAttachment) {
		if _, dup := seen[a]; dup {
			return
		}
		seen[a] = struct{}{}
		*list = append(*list, a)
	}
	for _, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		for _, unit := range ifc.Units {
			if unit == nil {
				continue
			}
			if unit.FilterInputV4 == "" && unit.FilterInputV6 == "" {
				continue
			}
			// Resolve the kernel ingress ifname for this interface-unit, matching
			// how the filter binds (base / VLAN sub-interface / RETH member).
			iif := cfg.ResolveKernelIfName(fmt.Sprintf("%s.%d", ifc.Name, unit.Number))
			if unit.FilterInputV4 != "" {
				add(seenV4, &inet, pbrAttachment{Filter: unit.FilterInputV4, Iif: iif})
			}
			if unit.FilterInputV6 != "" {
				add(seenV6, &inet6, pbrAttachment{Filter: unit.FilterInputV6, Iif: iif})
			}
		}
	}
	sortAttachments(inet)
	sortAttachments(inet6)
	return inet, inet6
}

// sortAttachments orders attachments deterministically (filter name, then
// ingress ifname) so the emitted ip-rule priorities are stable across applies
// regardless of Go map-iteration order.
func sortAttachments(atts []pbrAttachment) {
	sort.Slice(atts, func(i, j int) bool {
		if atts[i].Filter != atts[j].Filter {
			return atts[i].Filter < atts[j].Filter
		}
		return atts[i].Iif < atts[j].Iif
	})
}

// buildPBRFromFilter extracts PBR rules from a single firewall filter.
// The returned error slice carries per-term DEGRADED conditions (an
// unrepresentable predicate, an unknown DSCP name, an undefined routing-
// instance target, an unconstrained routing-instance term, a shadowing
// preceding terminating term — #11325, or an ip-rule-unrepresentable L4
// predicate); buildable rules are still returned.
//
// budget is the number of steering rules the caller can still install before
// the paired-rule PBR priority window is full. Before expanding a term's
// six-dimensional Cartesian product (DSCP × protocol × source-port ×
// destination-port × source × destination), the term's product SIZE is computed
// from the resolved dimension lengths — O(dimensions), not O(product) — and a
// term that would push the running total past the remaining budget is DROPPED
// WHOLE (fail-safe under-steer to the main table) with a degraded error rather
// than materialized and then truncated (#5683). This makes the pre-cap
// memory/CPU blow-up impossible: the full product is never allocated. The
// returned bool is true only when the running total has actually reached the
// budget (len(rules) >= budget) after a drop, signalling the caller that the
// window is full; a term dropped while room remains returns false so later
// terms and families are still built (#15271 B21-02).

func buildPBRFromFilter(filter *config.FirewallFilter, family int, tableIDs map[string]int, pls map[string]*config.PrefixList, budget int) ([]PBRRule, []error, bool) {
	var rules []PBRRule
	var errs []error
	var precedingTerminating []*config.FirewallFilterTerm
	for _, term := range filter.Terms {
		if term == nil {
			continue
		}
		// The kernel mirror cannot encode the firewall filter's first-match
		// precedence. A prior terminating term that can match the same packet
		// must therefore suppress this later steer (or a preceding accept/
		// discard carve-out would still be sent to the routing instance).
		shadowed := false
		if term.RoutingInstance != "" {
			for _, prior := range precedingTerminating {
				if pbrTermsMayOverlap(prior, term, family) {
					shadowed = true
					break
				}
			}
		}
		// A term terminates unless it is an authored fall-through: only
		// `then next term` with no terminal action and no routing-instance
		// continues the userspace walk (#14632, matching the Rust
		// continue_term predicate). A modifier-only term (count/log/
		// forwarding-class/...) therefore terminates as implicit accept and
		// must shadow a later steer exactly like an explicit accept (#16623).
		// Record every terminating term even if its own mirror cannot be
		// emitted, so a later rule cannot bypass it.
		if !(term.NextTerm && term.Action == config.FilterActionUnset && term.RoutingInstance == "") {
			precedingTerminating = append(precedingTerminating, term)
		}
		if term.RoutingInstance == "" {
			continue
		}
		if shadowed {
			errs = append(errs, fmt.Errorf(
				"PBR filter %s term %s is shadowed by a preceding terminating term; "+
					"the kernel ip-rule mirror cannot preserve filter term order, so "+
					"steering for this term is dropped (fail-safe under-steer)",
				filter.Name, term.Name))
			continue
		}

		// #4534: a term that co-locates `then routing-instance <x>` with a
		// terminating `then discard` / `then reject` is CONTRADICTORY — it asks
		// the dataplane to BOTH steer the packet into <x> AND drop/reject it. The
		// deny wins: the userspace forwarding path (ingress_route_table_override,
		// userspace-dp/src/afxdp/forwarding/mod.rs) returns RouteOverride::Drop for
		// such a term (#4392). The kernel `ip rule` mirror must match that
		// disposition — building a steering rule here would fail OPEN, steering
		// slow-path / XDP_PASS traffic ingressing the attached interface (even
		// with the #5117 iif selector) into the target VRF that userspace drops.
		// The strict commit gate (validateFilterRoutingInstanceConflictStrict)
		// rejects this term, but is LENIENT on load / peer-sync (#1960 no-brick),
		// so a contradictory term can still reach here — skip it (do NOT steer).
		if term.Action == config.FilterActionDiscard || term.Action == config.FilterActionReject {
			errs = append(errs, fmt.Errorf(
				"PBR filter %s term %s co-locates routing-instance %q with a terminating "+
					"%q action; the deny wins (mirroring the userspace drop, #4392) — no "+
					"steering ip rule is built for this contradictory term",
				filter.Name, term.Name, term.RoutingInstance, term.Action))
			continue
		}

		var tableID int
		var ok bool
		if term.RoutingInstance == config.FBFDefaultRoutingInstance {
			// Juniper's literal `default` alias targets the global main table.
			tableID, ok = mainTableID, true
		} else {
			tableID, ok = tableIDs[term.RoutingInstance]
		}
		if !ok {
			slog.Warn("PBR: routing-instance not found",
				"filter", filter.Name, "term", term.Name,
				"instance", term.RoutingInstance)
			errs = append(errs, fmt.Errorf(
				"PBR filter %s term %s references undefined routing-instance %q; the "+
					"kernel mirror cannot resolve its target table, so steering is dropped "+
					"(fail-safe under-steer to the main table)",
				filter.Name, term.Name, term.RoutingInstance))
			continue
		}

		// Classify the term's L4/per-packet predicates against what a kernel ip
		// rule can express (#3730). A predicate an ip rule cannot represent
		// (port-except / tcp-flags / icmp / is-fragment / flex / unresolved from
		// leaf, or an unknown protocol / unparseable port) fails CLOSED: the whole
		// term is dropped so the mirror never widens a constrained steer to
		// address-only. The representable predicates (protocol, source/destination
		// port) are honored below via the cross-product.
		protos, sports, dports, unrep := pbrTermL4(term)
		if len(unrep) > 0 {
			errs = append(errs, fmt.Errorf(
				"PBR filter %s term %s carries filter predicate(s) [%s] that a kernel "+
					"ip rule cannot represent (the FBF mirror steers on address / DSCP / "+
					"protocol / port only); steering for this term is dropped (fail-safe "+
					"under-steer to the main table) rather than widening the match — enforce "+
					"it on the userspace filter path",
				filter.Name, term.Name, strings.Join(unrep, ", ")))
			continue
		}

		// DSCP presence-tracked values (#2545 multi-value, #3430 H2).
		// An ip rule carries a SINGLE dscp, so a term with several `from dscp`
		// values expands to one rule per DSCP (× the src/dst cross-product).
		//
		// #7796: DSCP 0 (be / cs0 / numeric 0) IS representable and is no longer
		// dropped. The old drop was correct only for the legacy tos selector,
		// where a zero byte is indistinguishable from "no selector" and therefore
		// matches ANY DSCP. The rule now carries FRA_DSCP, where the ATTRIBUTE'S
		// PRESENCE is the selector and its value is free to be 0 — the kernel
		// renders such a rule as "dscp default" and matches only DSCP 0. Keeping
		// the drop would have left `from dscp be` / `cs0` silently non-functional
		// after the crash for every OTHER value was fixed.
		//
		// An UNPARSEABLE dscp is a different failure from DSCP 0 and now says so.
		// dscpToTOS returned 0 both for `cs0`/`be` and for an unrecognised name, so
		// a typo was reported as "matches DSCP 0" — a misleading message about a
		// value the operator never wrote.
		type dscpEntry struct {
			dscp uint8
			set  bool
		}
		var dscps []dscpEntry
		hadDSCP := false
		for _, d := range term.DSCPs {
			if d == "" {
				continue
			}
			hadDSCP = true
			v, ok := dscpValue(d)
			if !ok {
				errs = append(errs, fmt.Errorf(
					"PBR filter %s term %s matches unknown DSCP %q (expected a DiffServ "+
						"name such as ef/af31/cs3/be, or a number 0-63); steering for this "+
						"match is dropped",
					filter.Name, term.Name, d))
				continue
			}
			dscps = append(dscps, dscpEntry{dscp: v, set: true})
		}
		if hadDSCP {
			if len(dscps) == 0 {
				// Every DSCP this term matched was unparseable (all dropped above).
				// Emitting an address-only sentinel rule here would over-match
				// ALL DSCP, so skip the term entirely — the degraded error is
				// already recorded.
				continue
			}
		} else {
			// No DSCP constraint: a single unset entry so the address-only case
			// still emits one rule (no dscp selector).
			dscps = []dscpEntry{{dscp: 0, set: false}}
		}

		// Resolve source / destination scope, expanding prefix-lists and
		// normalizing any/bare-host tokens (#3430 M1, M2). A direction that
		// matches NOTHING (constrained-but-empty positive set) skips the whole
		// term; an unrepresentable except set degrades the build.
		srcs, srcSkip, srcErr := resolvePBRDirection(
			term.SourceAddresses, term.SourcePrefixLists, pls, filter.Name, term.Name, "source")
		dsts, dstSkip, dstErr := resolvePBRDirection(
			term.DestAddresses, term.DestPrefixLists, pls, filter.Name, term.Name, "destination")
		if srcErr != nil {
			errs = append(errs, srcErr)
		}
		if dstErr != nil {
			errs = append(errs, dstErr)
		}
		if srcErr != nil || dstErr != nil || srcSkip || dstSkip {
			// Either unrepresentable (already recorded) or matches nothing —
			// emit no rule for this term in both cases (fail-safe: never widen).
			continue
		}

		hasDSCP := false
		for _, t := range dscps {
			if t.set {
				hasDSCP = true
				break
			}
		}
		srcConstrained := !(len(srcs) == 1 && srcs[0] == "")
		dstConstrained := !(len(dsts) == 1 && dsts[0] == "")
		// A protocol / source-port / destination-port constraint is now an
		// ip-rule-compatible criterion (#3730), so a term carrying only an L4
		// predicate is no longer a no-op under-steer — it emits an ip rule with
		// the L4 selector.
		hasL4 := len(protos) > 0 || len(sports) > 0 || len(dports) > 0
		if !hasDSCP && !srcConstrained && !dstConstrained && !hasL4 {
			// A truly unconstrained `then routing-instance` term (no dscp, no
			// address, no L4) would program `from all to all iif <if> lookup <vr>`.
			// Even with the #5117 iif selector scoping it to the attached
			// interface, xpf conservatively declines to emit an interface-wide
			// catch-all steer here (fail-safe under-steer), matching the pre-#3730
			// behavior; the userspace filter path still enforces the term exactly.
			slog.Warn("PBR: filter term has routing-instance but no ip-rule-compatible criteria (dscp, address, protocol, port)",
				"filter", filter.Name, "term", term.Name)
			errs = append(errs, fmt.Errorf(
				"PBR filter %s term %s has an unconstrained routing-instance %q; the "+
					"kernel mirror refuses an interface-wide catch-all ip rule, so "+
					"steering is dropped (fail-safe under-steer to the main table)",
				filter.Name, term.Name, term.RoutingInstance))
			continue
		}

		// Normalize each L4 dimension to a single "unset" entry when the term did
		// not constrain it, so the cross-product still emits one rule per
		// dscp × src × dst combination (IPProto 0 / nil port = no selector).
		if len(protos) == 0 {
			protos = []int{0}
		}
		if len(sports) == 0 {
			sports = []*PBRPortRange{nil}
		}
		if len(dports) == 0 {
			dports = []*PBRPortRange{nil}
		}

		// #5683: cap the expansion BEFORE materializing it. The term expands to
		// exactly len(dscps)×len(protos)×len(sports)×len(dports)×len(srcs)×len(dsts)
		// steering rules; computing that product from the dimension lengths is O(1)
		// and cannot overflow (pbrTermProduct saturates). A term whose product
		// would exhaust the remaining paired-priority budget is dropped WHOLE
		// (fail-safe under-steer, matching the unrepresentable/unknown-DSCP drops
		// above) rather than allocating millions of PBRRule structs and
		// truncating — the pre-cap memory/CPU exhaustion the paired-rule limit is
		// meant to prevent.
		remaining := budget - len(rules)
		product := pbrTermProduct(len(dscps), len(protos), len(sports), len(dports), len(srcs), len(dsts))
		if remaining < 0 || product > remaining {
			errs = append(errs, fmt.Errorf(
				"PBR filter %s term %s expands to %s policy-based-routing ip rules "+
					"(DSCP×protocol×source-port×destination-port×source×destination "+
					"cross-product), which exceeds the remaining %d-rule budget of the "+
					"%d-rule limit; steering for this term is dropped (fail-safe "+
					"under-steer to the main table) — tighten the match (fewer source/"+
					"destination addresses, DSCP values, protocols, or ports) so the "+
					"total stays within %d rules",
				filter.Name, term.Name, pbrProductString(product), max(remaining, 0),
				maxPBRSteeringRules, maxPBRSteeringRules))
			// #15271 B21-02: a single over-budget term does NOT mean the
			// window is full. If the rules built so far still leave room
			// (len(rules) < budget), later — smaller — terms can still
			// fit, so skip only this term and keep building. Dropped terms
			// were already appended to precedingTerminating above, so
			// first-match shadowing for later terms is preserved. Only a
			// genuinely exhausted window stops the build.
			if len(rules) >= budget {
				return rules, errs, true
			}
			continue
		}

		for _, t := range dscps {
			for _, proto := range protos {
				for _, sp := range sports {
					for _, dp := range dports {
						for _, src := range srcs {
							for _, dst := range dsts {
								rules = append(rules, PBRRule{
									Family:   family,
									DSCP:     t.dscp,
									DSCPSet:  t.set,
									IPProto:  proto,
									Sport:    sp,
									Dport:    dp,
									Src:      src,
									Dst:      dst,
									TableID:  tableID,
									Instance: term.RoutingInstance,
								})
							}
						}
					}
				}
			}
		}
	}
	return rules, errs, false
}

// pbrTermsMayOverlap is conservative: true means a preceding terminal term may
// match a packet that a later routing-instance term would steer. False is
// returned only when a positive selector proves the match sets disjoint. The
// ip-rule mirror cannot encode the full ordered filter walk, so uncertain
// predicates must suppress the later steer rather than risk bypassing a
// terminating accept/discard carve-out.
func pbrTermsMayOverlap(prior, candidate *config.FirewallFilterTerm, family int) bool {
	if prior == nil || candidate == nil {
		return true
	}
	// A preceding non-denying steer to the same instance cannot send this
	// packet to a different table, so retaining a later rule preserves the
	// candidate term's remaining (non-overlapping) traffic too.
	if prior.RoutingInstance != "" &&
		prior.RoutingInstance == candidate.RoutingInstance &&
		(prior.Action == config.FilterActionUnset || prior.Action == config.FilterActionAccept) {
		return false
	}
	if pbrDSCPsProveDisjoint(prior.DSCPs, candidate.DSCPs) ||
		pbrLiteralAddressesProveDisjoint(prior.SourceAddresses, prior.SourcePrefixLists,
			candidate.SourceAddresses, candidate.SourcePrefixLists, family) ||
		pbrLiteralAddressesProveDisjoint(prior.DestAddresses, prior.DestPrefixLists,
			candidate.DestAddresses, candidate.DestPrefixLists, family) ||
		pbrProtocolsProveDisjoint(prior.Protocols, candidate.Protocols) ||
		(len(prior.SourcePortsExcept) == 0 && len(candidate.SourcePortsExcept) == 0 &&
			pbrPortsProveDisjoint(prior.SourcePorts, candidate.SourcePorts)) ||
		(len(prior.DestPortsExcept) == 0 && len(candidate.DestPortsExcept) == 0 &&
			pbrPortsProveDisjoint(prior.DestinationPorts, candidate.DestinationPorts)) {
		return false
	}
	// Prefix-list matches, except sets, per-packet predicates, and unknown or
	// malformed selectors are intentionally not used to prove disjointness.
	return true
}

func pbrDSCPsProveDisjoint(a, b []string) bool {
	if !hasRealString(a) || !hasRealString(b) {
		return false
	}
	values := make(map[uint8]struct{}, len(a))
	for _, value := range a {
		if strings.TrimSpace(value) == "" {
			continue
		}
		dscp, ok := dscpValue(value)
		if !ok {
			return false
		}
		values[dscp] = struct{}{}
	}
	if len(values) == 0 {
		return false
	}
	otherCount := 0
	for _, value := range b {
		if strings.TrimSpace(value) == "" {
			continue
		}
		dscp, ok := dscpValue(value)
		if !ok {
			return false
		}
		otherCount++
		if _, ok := values[dscp]; ok {
			return false
		}
	}
	return otherCount > 0
}

func pbrLiteralAddressesProveDisjoint(a []string, aRefs []config.PrefixListRef, b []string, bRefs []config.PrefixListRef, family int) bool {
	if len(aRefs) != 0 || len(bRefs) != 0 {
		return false
	}
	aNets, aConstrained, aExact := pbrLiteralAddressNets(a)
	bNets, bConstrained, bExact := pbrLiteralAddressNets(b)
	if !aConstrained || !bConstrained || !aExact || !bExact {
		return false
	}
	for _, aNet := range aNets {
		for _, bNet := range bNets {
			if pbrCIDRsOverlap(aNet, bNet, family) {
				return false
			}
		}
	}
	return true
}

func pbrLiteralAddressNets(values []string) (nets []*net.IPNet, constrained, exact bool) {
	constrained = hasRealString(values)
	if !constrained {
		return nil, false, false
	}
	exact = true
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			continue
		}
		cidr, unconstrained, err := normalizePBRAddr(value)
		if err != nil || unconstrained {
			return nil, true, false
		}
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, true, false
		}
		nets = append(nets, network)
	}
	return nets, true, exact
}

func pbrCIDRsOverlap(a, b *net.IPNet, family int) bool {
	if a == nil || b == nil {
		return true
	}
	aV4, bV4 := a.IP.To4() != nil, b.IP.To4() != nil
	if aV4 != bV4 || (family == unix.AF_INET) != aV4 {
		return false
	}
	return a.Contains(b.IP) || b.Contains(a.IP)
}

func pbrProtocolsProveDisjoint(a, b []string) bool {
	if !hasRealString(a) || !hasRealString(b) {
		return false
	}
	values := make(map[uint8]struct{}, len(a))
	for _, value := range a {
		if strings.TrimSpace(value) == "" {
			continue
		}
		protocol, ok := appid.ProtocolNumber(value)
		if !ok || protocol == 0 {
			return false
		}
		values[protocol] = struct{}{}
	}
	if len(values) == 0 {
		return false
	}
	otherCount := 0
	for _, value := range b {
		if strings.TrimSpace(value) == "" {
			continue
		}
		protocol, ok := appid.ProtocolNumber(value)
		if !ok || protocol == 0 {
			return false
		}
		otherCount++
		if _, ok := values[protocol]; ok {
			return false
		}
	}
	return otherCount > 0
}

func pbrPortsProveDisjoint(a, b []string) bool {
	if !hasRealString(a) || !hasRealString(b) {
		return false
	}
	var rangesA []PBRPortRange
	for _, spec := range a {
		if strings.TrimSpace(spec) == "" {
			continue
		}
		lo, hi, ok := config.ResolveFilterPortRange(spec)
		if !ok {
			return false
		}
		rangesA = append(rangesA, PBRPortRange{Lo: lo, Hi: hi})
	}
	if len(rangesA) == 0 {
		return false
	}
	otherCount := 0
	for _, spec := range b {
		if strings.TrimSpace(spec) == "" {
			continue
		}
		lo, hi, ok := config.ResolveFilterPortRange(spec)
		if !ok {
			return false
		}
		otherCount++
		for _, aRange := range rangesA {
			if aRange.Lo <= hi && lo <= aRange.Hi {
				return false
			}
		}
	}
	return otherCount > 0
}

// pbrTermProduct returns the size of a routing-instance term's Cartesian
// expansion (the product of its per-dimension counts) SATURATED at
// maxPBRSteeringRules+1, so a pathological config whose dimensions multiply
// past the int range cannot overflow — the exact magnitude past the cap is
// irrelevant, only that it EXCEEDS the bound. Each dimension is normalized to
// at least 1 by the caller (an unconstrained dimension still contributes one
// rule), but a zero is treated as one defensively.
//
// The product is computed by checking `product > cap/d` before multiplying;
// it never allocates an intermediate product slice. This is O(dimensions): it
// multiplies the slice lengths, it never visits a tuple.
func pbrTermProduct(dims ...int) int {
	const ceil = maxPBRSteeringRules + 1
	product := 1
	for _, d := range dims {
		if d < 1 {
			d = 1
		}
		if d > ceil {
			return ceil
		}
		product *= d
		if product > maxPBRSteeringRules {
			return ceil
		}
	}
	return product
}

// pbrProductString renders a saturated pbrTermProduct count for an operator
// error: an exact count under the cap, or ">N" once the product saturated at
// the ceiling (the true magnitude was deliberately never computed).
func pbrProductString(product int) string {
	if product > maxPBRSteeringRules {
		return fmt.Sprintf(">%d", maxPBRSteeringRules)
	}
	return strconv.Itoa(product)
}

// pbrTermL4 classifies a routing-instance term's L4 / per-packet `from`
// predicates against what a kernel `ip rule` can express (#3730).
//
// It returns the REPRESENTABLE dimensions the caller folds into the ip-rule
// cross-product — protos (FRA_IP_PROTO values), sports and dports
// (FRA_SPORT_RANGE / FRA_DPORT_RANGE) — plus unrep, the list of predicates the
// term carries that an ip rule CANNOT represent. A non-empty unrep means the
// caller must FAIL CLOSED (drop the whole term + degrade); honoring the
// representable half while dropping the rest would widen the steer beyond what
// the operator authored (the #3730 over-steer). Unknown protocol names,
// protocol 0 (HOPOPT, which the netlink FRA_IP_PROTO>0 emit condition cannot
// express), and unparseable ports are also reported as unrep so they fail
// closed rather than silently narrowing/widening the match.
func pbrTermL4(term *config.FirewallFilterTerm) (protos []int, sports, dports []*PBRPortRange, unrep []string) {
	// Predicates an ip rule has no selector for at all.
	if hasRealString(term.SourcePortsExcept) {
		unrep = append(unrep, "source-port-except")
	}
	if hasRealString(term.DestPortsExcept) {
		unrep = append(unrep, "destination-port-except")
	}
	if len(term.TCPFlags) > 0 {
		unrep = append(unrep, "tcp-flags")
	}
	if term.IsFragment {
		unrep = append(unrep, "is-fragment")
	}
	if len(term.ICMPTypes) > 0 || len(term.UnknownICMPTypes) > 0 {
		unrep = append(unrep, "icmp-type")
	}
	if len(term.ICMPCodes) > 0 || len(term.UnknownICMPCodes) > 0 {
		unrep = append(unrep, "icmp-code")
	}
	if term.FlexMatch != nil || len(term.UnknownFlexMatch) > 0 {
		unrep = append(unrep, "flexible-match-range")
	}
	for _, f := range term.UnknownFrom {
		unrep = append(unrep, "unsupported from-match "+f)
	}
	// #9875: a value-bearing leaf written with NO operand (`from protocol;`,
	// #8480) compiles to the byte-identical empty match set the omitted form
	// produces, which the filter matchers read as match-ANY — the term
	// widens. Steering the surviving predicates would steer a different
	// packet set than the (fail-closed) filter enforces, so the term's
	// steering is dropped and the build degrades, like every other
	// unrepresentable predicate above.
	for _, f := range term.ValuelessFrom {
		unrep = append(unrep, "valueless from-match "+f)
	}

	// Representable: `from protocol` → one FRA_IP_PROTO value per protocol.
	for _, p := range term.Protocols {
		if strings.TrimSpace(p) == "" {
			continue
		}
		n, ok := appid.ProtocolNumber(p)
		if !ok || n == 0 {
			unrep = append(unrep, fmt.Sprintf("protocol %q", p))
			continue
		}
		protos = append(protos, int(n))
	}

	// Representable: `from source-port` / `from destination-port` → one
	// FRA_SPORT_RANGE / FRA_DPORT_RANGE per port spec (a range maps to [lo,hi]).
	for _, spec := range term.SourcePorts {
		if strings.TrimSpace(spec) == "" {
			continue
		}
		lo, hi, ok := config.ResolveFilterPortRange(spec)
		if !ok {
			unrep = append(unrep, fmt.Sprintf("source-port %q", spec))
			continue
		}
		sports = append(sports, &PBRPortRange{Lo: lo, Hi: hi})
	}
	for _, spec := range term.DestinationPorts {
		if strings.TrimSpace(spec) == "" {
			continue
		}
		lo, hi, ok := config.ResolveFilterPortRange(spec)
		if !ok {
			unrep = append(unrep, fmt.Sprintf("destination-port %q", spec))
			continue
		}
		dports = append(dports, &PBRPortRange{Lo: lo, Hi: hi})
	}
	return protos, sports, dports, unrep
}

// hasRealString reports whether the slice carries at least one non-empty
// (trimmed) entry — the "constrained" test for a firewall-filter match list.
func hasRealString(vals []string) bool {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// resolvePBRDirection resolves one direction (source or destination) of a
// firewall-filter term into the CIDR match strings for ip-rule generation,
// applying the same prefix-list + empty-set + except semantics as the
// userspace snapshot builder (resolvePrefixListAddrs) and then mapping them
// onto what an `ip rule from/to` selector can express (#3430 M1, M2).
//
// Returns:
//   - matches: the CIDRs to emit, one rule each. The single element "" means
//     "no selector" (match any).
//   - skip: the direction matches NOTHING (a constrained-but-empty positive
//     set, e.g. an empty / unresolved positive prefix-list). The caller emits
//     no rule for the term — omitting the rule is the correct realization of
//     "steer nothing" for FBF (an omitted rule cannot steer).
//   - err: the direction cannot be represented as an ip rule (a non-empty
//     address `except` set, or an unresolved `except` reference; ip rule has no
//     negated from/to and an unknown negative set cannot become match-all). The
//     caller skips the term (fail-safe: never steer the wrong traffic) and
//     reports degraded.
func resolvePBRDirection(
	literal []string,
	refs []config.PrefixListRef,
	pls map[string]*config.PrefixList,
	filterName, termName, direction string,
) (matches []string, skip bool, err error) {
	constrained := len(literal) > 0 || len(refs) > 0
	if !constrained {
		return []string{""}, false, nil
	}

	var positive []string
	hasExcept := false
	exceptCount := 0
	hasUnresolvedExcept := false
	var unresolvedExceptName string
	unconstrainedSeen := false

	addNorm := func(tok string) error {
		cidr, unc, e := normalizePBRAddr(tok)
		if e != nil {
			return e
		}
		if unc {
			unconstrainedSeen = true
			return nil
		}
		positive = append(positive, cidr)
		return nil
	}

	for _, tok := range literal {
		if e := addNorm(tok); e != nil {
			return nil, false, fmt.Errorf("PBR %s address %q (filter %s term %s): %w",
				direction, tok, filterName, termName, e)
		}
	}
	for _, ref := range refs {
		pl := pls[ref.Name]
		if pl == nil {
			// Unresolved reference. The strict gate rejects this at commit; on
			// the tolerant/peer-sync path it contributes no prefixes. An
			// unresolved except cannot be treated like a defined-empty except:
			// match-all would steer the very traffic the missing list may have
			// excluded. The term is dropped below with a degraded error.
			slog.Warn("PBR: filter prefix-list reference unresolved",
				"filter", filterName, "term", termName, "direction", direction,
				"prefix-list", ref.Name)
			if ref.Except {
				hasExcept = true
				hasUnresolvedExcept = true
				if unresolvedExceptName == "" {
					unresolvedExceptName = ref.Name
				}
			}
			continue
		}
		if ref.Except {
			hasExcept = true
			exceptCount += len(pl.Prefixes)
		} else {
			for _, p := range pl.Prefixes {
				if e := addNorm(p); e != nil {
					slog.Warn("PBR: skipping unparseable prefix-list entry",
						"filter", filterName, "term", termName, "direction", direction,
						"prefix-list", ref.Name, "prefix", p, "err", e)
				}
			}
		}
	}

	if hasUnresolvedExcept {
		return nil, false, fmt.Errorf(
			"PBR %s scope of filter %s term %s references unresolved `except` prefix-list %q; "+
				"steering for this term is dropped (fail-safe under-steer to the main table)",
			direction, filterName, termName, unresolvedExceptName)
	}

	if hasExcept {
		if exceptCount == 0 {
			// "match every source NOT in {}" = match ALL, regardless
			// of an accompanying positive or match-any scope: the
			// empty exclusion carves nothing out, so the direction
			// reduces to its positive set (or match-all when the
			// sole scope is the except, the match-any literal, or
			// a resolved-empty positive ref).
			if len(positive) > 0 {
				// Deduplicate: the positive set may carry the same
				// CIDR via both a literal and a prefix-list.
				seen := make(map[string]struct{}, len(positive))
				out := positive[:0]
				for _, p := range positive {
					if _, dup := seen[p]; dup {
						continue
					}
					seen[p] = struct{}{}
					out = append(out, p)
				}
				return out, false, nil
			}
			return []string{""}, false, nil
		}
		// A non-empty `except` set carves prefixes out of the
		// positive (or match-any) scope: (P \ E). An ip rule has
		// no negated from/to selector, so dropping the exclusion
		// would WIDEN (P \ E) to P — steering the very prefixes
		// Junos says to exclude (typically management/RFC1918).
		// Fail closed: drop the term (under-steer to the main
		// table) rather than steer excluded traffic. This covers
		// the pure-except shape, the strict-valid #4338 idiom
		// (`0.0.0.0/0` / `::/0` / `any` + except), an empty-positive
		// ref + except, and the tolerant-only specific-positive +
		// except shape — none can be represented faithfully.
		return nil, false, fmt.Errorf(
			"PBR %s scope of filter %s term %s uses a non-empty `except` prefix-list, "+
				"which an ip rule cannot represent (no negated from/to); steering for "+
				"this term is dropped — express the complement explicitly or use the "+
				"userspace filter path", direction, filterName, termName)
	}
	if unconstrainedSeen {
		// An `any` / 0.0.0.0/0 / ::/0 token widens the direction to match all.
		return []string{""}, false, nil
	}
	if len(positive) == 0 {
		// Constrained but resolved to no prefixes — matches nothing. For FBF
		// "steer nothing" is realized by emitting no rule (skip the term).
		return nil, true, nil
	}
	return positive, false, nil
}

// normalizePBRAddr maps a firewall-filter address token onto an ip-rule CIDR,
// mirroring the userspace filter compiler (#3430 M1):
//   - "any" (and 0.0.0.0/0 / ::/0) → unconstrained (no from/to selector).
//   - a bare host IP → /32 (IPv4) or /128 (IPv6).
//   - a literal CIDR → passed through unchanged.
//   - anything else → error (the caller fails closed instead of widening).
func normalizePBRAddr(tok string) (cidr string, unconstrained bool, err error) {
	t := strings.TrimSpace(tok)
	if t == "" || strings.EqualFold(t, "any") {
		return "", true, nil
	}
	if ip := net.ParseIP(t); ip != nil {
		if ip.To4() != nil {
			return ip.String() + "/32", false, nil
		}
		return ip.String() + "/128", false, nil
	}
	if _, n, e := net.ParseCIDR(t); e == nil {
		if ones, _ := n.Mask.Size(); ones == 0 {
			return "", true, nil // 0.0.0.0/0 or ::/0 — match all
		}
		return t, false, nil
	}
	return "", false, fmt.Errorf("unparseable address %q", tok)
}

// dscpToTOS converts a DSCP name or numeric value to a TOS byte.
// TOS byte = DSCP value << 2 (DSCP occupies the upper 6 bits of the TOS byte).
func dscpValue(dscp string) (uint8, bool) {
	// DSCP name → 6-bit code point (same values as dataplane.DSCPValues).
	//
	// #7796: this returns the RAW code point, not DSCP << 2. The shift existed
	// to build a legacy TOS byte, and that shift was the defect — the kernel
	// masks the tos byte to IPTOS_TOS_MASK and rejects everything from cs1 up.
	//
	// It also returns an explicit ok flag. The previous dscpToTOS returned 0
	// both for the legitimate zero code points (cs0 / be / "0") and for an
	// unrecognised name, so the caller could not tell "match best-effort" from
	// "the operator typed a DSCP that does not exist" and reported both as
	// "matches DSCP 0".
	dscpValues := map[string]uint8{
		"ef":   46,
		"af11": 10, "af12": 12, "af13": 14,
		"af21": 18, "af22": 20, "af23": 22,
		"af31": 26, "af32": 28, "af33": 30,
		"af41": 34, "af42": 36, "af43": 38,
		"cs0": 0, "cs1": 8, "cs2": 16, "cs3": 24,
		"cs4": 32, "cs5": 40, "cs6": 48, "cs7": 56,
		"be": 0,
	}

	name := strings.ToLower(dscp)
	if val, ok := dscpValues[name]; ok {
		return val, true
	}
	if v, err := strconv.Atoi(dscp); err == nil && v >= 0 && v <= maxDSCP {
		return uint8(v), true
	}
	return 0, false
}

// resolveRibTable maps a Junos rib name to its Linux routing-table ID. The
// family argument distinguishes inet.0 from inet6.0 although both map to
// mainTableID; named instance ribs share a Linux table ID across families.
//
// The boolean return distinguishes a resolvable import from an unknown rib or
// a valid main RIB belonging to the opposite family. Callers MUST treat
// ok=false as a no-match; it never represents table 0 (#2226). Before this
// split, the unknown case returned a bare 0, which Apply's needsLeak loop read
// as a real (non-source) target and spuriously installed a lookup rule for a
// typo'd/non-existent rib. Commit-time validation also rejects that dangling
// reference, but this guard protects tolerant-load/peer-sync configs.
func resolveRibTable(ribName string, tableIDs map[string]int, family int) (int, bool) {
	switch ribName {
	case "inet.0":
		if family == unix.AF_INET {
			return mainTableID, true
		}
		return 0, false
	case "inet6.0":
		if family == unix.AF_INET6 {
			return mainTableID, true
		}
		return 0, false
	}
	// Parse "<instance>.inet.0" or "<instance>.inet6.0" with an EXACT family
	// suffix — a loose ".inet" substring match would accept malformed names
	// like "<instance>.inetX.0" or "<instance>.inet.0.garbage" and resolve
	// them to the instance table (#2253). config.RibInstanceFromName returns
	// the instance only for the two valid unicast families.
	if instanceName, ok := config.RibInstanceFromName(ribName); ok {
		if tableID, ok := tableIDs[instanceName]; ok {
			return tableID, true
		}
	}
	return 0, false
}
