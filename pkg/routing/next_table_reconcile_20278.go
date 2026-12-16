package routing

import (
	"net"

	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/sys/unix"
)

type nextTableRuleKey20278 struct {
	family   int
	priority int
	dst      string
	iif      string
	table    int
}

// nextTableAlreadyInstalled20278 checks whether the kernel's currently
// installed next-table lookup/shadow rules already match the exact desired set
// with zero legacy or previous-window stale rules (#20278). When true,
// nextTableManager.Apply skips clear() and all per-rule RuleAdd/RuleDel calls
// so unchanged applies perform zero full-band netlink replacement churn.
//
// Any RuleList error or presence of a legacy/previous-window rule returns
// unchanged=false so Apply falls back to the existing clear()+install path and
// preserves its exact error-aggregation and upgrade-cleanup semantics.
func nextTableAlreadyInstalled20278(
	ops ruleOps,
	routes []*config.StaticRoute,
	tableIDs map[string]int,
	ingressIfaces []string,
) (bool, []*config.StaticRoute) {
	desired := make(map[nextTableRuleKey20278]struct{})
	var eligible []*config.StaticRoute
	for _, sr := range routes {
		if sr == nil || sr.NoInstall || sr.NextTable == "" {
			continue
		}
		tableID, ok := tableIDs[sr.NextTable]
		if !ok {
			continue
		}
		_, dst, err := net.ParseCIDR(sr.Destination)
		if err != nil {
			continue
		}
		prefixLen, addrBits := dst.Mask.Size()
		family := unix.AF_INET
		if dst.IP.To4() == nil {
			family = unix.AF_INET6
		}
		lookupPrio := config.RouteLeakNextTableLookupPriority(prefixLen, addrBits)
		shadowPrio := config.RouteLeakNextTableShadowPriority(prefixLen, addrBits)
		dstStr := dst.String()
		eligible = append(eligible, sr)
		for _, iif := range ingressIfaces {
			desired[nextTableRuleKey20278{
				family:   family,
				priority: shadowPrio,
				dst:      dstStr,
				iif:      iif,
				table:    0, // shadows normalize table<=0 to 0
			}] = struct{}{}
			desired[nextTableRuleKey20278{
				family:   family,
				priority: lookupPrio,
				dst:      dstStr,
				iif:      iif,
				table:    tableID,
			}] = struct{}{}
		}
	}

	// Zero eligible leaks (teardown) or empty ingress with eligible leaks
	// (#9420 fail-closed) take the clear() path directly with zero extra
	// RuleList calls (#19426).
	if len(eligible) == 0 || len(ingressIfaces) == 0 {
		return false, nil
	}

	installed := make(map[nextTableRuleKey20278]struct{}, len(desired))
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rules, err := ops.RuleList(family)
		if err != nil {
			return false, nil
		}
		for _, r := range rules {
			leakShape := isNonReservedRuleTable(r.Table) && r.Src == nil &&
				r.OifName == "" && hasNoAdditionalRuleSelectors(r)
			inPrevious := r.Priority >= previousNextTableRulePriority &&
				r.Priority < previousNextTableRulePriority+maxNextTableRules &&
				r.Dst != nil && r.IifName != "" && leakShape
			inLegacy := r.Priority >= legacyNextTableRulePriority &&
				r.Priority < legacyNextTableRulePriority+maxNextTableRules &&
				r.Dst != nil && leakShape
			if inPrevious || inLegacy || isNextTableLegacyMainProbeShape(r) ||
				(r.Priority == config.NextTableMissTerminatorPriority && isNextTableMissTerminatorShape(r)) {
				return false, nil
			}
			inCurrentWindow := r.Priority >= nextTableRulePriority &&
				r.Priority < nextTableRulePriority+config.RouteLeakRulePriorityWindow &&
				r.Dst != nil && r.IifName != ""
			if !inCurrentWindow {
				continue
			}
			if isNextTableMainCarveoutShape(r) {
				// If there are no eligible leaks at all, stale carve-outs must
				// be cleared by the full clear() path.
				if len(eligible) == 0 {
					return false, nil
				}
				continue
			}
			if isNextTableMissTerminatorShape(r) {
				installed[nextTableRuleKey20278{
					family:   family,
					priority: r.Priority,
					dst:      r.Dst.String(),
					iif:      r.IifName,
					table:    0,
				}] = struct{}{}
				continue
			}
			if leakShape {
				installed[nextTableRuleKey20278{
					family:   family,
					priority: r.Priority,
					dst:      r.Dst.String(),
					iif:      r.IifName,
					table:    r.Table,
				}] = struct{}{}
			}
		}
	}

	if len(installed) != len(desired) {
		return false, nil
	}
	for k := range desired {
		if _, ok := installed[k]; !ok {
			return false, nil
		}
	}
	return true, eligible
}
