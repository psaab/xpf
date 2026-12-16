package routing

import (
	"fmt"
	"log/slog"
	"net"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// perInstanceNextTableSpec describes one kernel ip-rule pair (lookup + shadow,
// each installed for both iif and oif on the source VRF device) implementing a
// per-instance `routing-instances <src> routing-options static route <dst>
// next-table <target>` directive (#20056).
type perInstanceNextTableSpec struct {
	sourceInst     string
	vrfName        string
	destination    string
	dst            *net.IPNet
	dstKey         string
	family         int
	targetInst     string
	targetTableID  int
	lookupPriority int
	shadowPriority int
}

// IsPerInstanceNextTableRulePriority reports whether priority belongs to a
// per-instance next-table lookup or shadow rule for dst (treating nil dst as
// /0, matching netlink RuleList's omission of FRA_DST for default routes)
// (#20056).
func IsPerInstanceNextTableRulePriority(priority int, dst *net.IPNet) bool {
	if dst == nil {
		return config.IsPerInstanceNextTableRulePriority(priority, 0, 32)
	}
	prefixLength, addressBits := dst.Mask.Size()
	return config.IsPerInstanceNextTableRulePriority(priority, prefixLength, addressBits)
}

func isPerInstanceNextTableLookupShape(r netlink.Rule) bool {
	if r.Src != nil ||
		!(isNonReservedRuleTable(r.Table) || r.Table == mainTableID) ||
		!hasExactlyOneVRFRuleInterface(r) || !hasNoAdditionalRuleSelectors(r) {
		return false
	}
	if r.Dst == nil {
		return r.Priority == config.PerInstanceNextTableLookupPriority(0, 32)
	}
	prefixLength, addressBits := r.Dst.Mask.Size()
	return prefixLength >= 0 && addressBits > 0 &&
		r.Priority == config.PerInstanceNextTableLookupPriority(prefixLength, addressBits)
}

func isPerInstanceNextTableShadowShape(r netlink.Rule) bool {
	if r.Src != nil || r.Table > 0 ||
		!hasExactlyOneVRFRuleInterface(r) || !hasNoAdditionalRuleSelectors(r) {
		return false
	}
	if r.Dst == nil {
		return r.Priority == config.PerInstanceNextTableShadowPriority(0, 32)
	}
	prefixLength, addressBits := r.Dst.Mask.Size()
	return prefixLength >= 0 && addressBits > 0 &&
		r.Priority == config.PerInstanceNextTableShadowPriority(prefixLength, addressBits)
}

func isPerInstanceNextTableRuleShape(r netlink.Rule) bool {
	return isPerInstanceNextTableLookupShape(r) || isPerInstanceNextTableShadowShape(r)
}

func resolvePerInstanceNextTableTarget(sr *config.StaticRoute, family int, tableIDs map[string]int) (int, bool) {
	if sr == nil || sr.NextTable == "" {
		return 0, false
	}
	raw := sr.NextTableRaw
	if raw == "" {
		raw = sr.NextTable
	}
	if family == unix.AF_INET && (raw == "inet.0" || sr.NextTable == "inet.0") {
		return mainTableID, true
	}
	if family == unix.AF_INET6 && (raw == "inet6.0" || sr.NextTable == "inet6.0") {
		return mainTableID, true
	}
	tid, ok := tableIDs[sr.NextTable]
	if !ok || tid <= 0 {
		return 0, false
	}
	return tid, true
}

func perInstanceRuleDstKey(dst *net.IPNet, family int) string {
	if dst != nil {
		return dst.String()
	}
	if family == unix.AF_INET6 {
		return "::/0"
	}
	return "0.0.0.0/0"
}

func collectPerInstanceNextTableSpecs(
	instances []*config.RoutingInstanceConfig,
	tableIDs map[string]int,
) []perInstanceNextTableSpec {
	var specs []perInstanceNextTableSpec
	definedInstances := make(map[string]struct{}, len(tableIDs))
	for name := range tableIDs {
		definedInstances[name] = struct{}{}
	}
	type dedupKey struct {
		vrfName string
		family  int
		dstKey  string
	}
	seen := make(map[dedupKey]struct{})

	for _, inst := range instances {
		if !ribGroupReturnAllowed(inst) {
			continue
		}
		vrfName := VRFDeviceName(inst.Name)
		if vrfName == "" {
			continue
		}
		combined := make([]*config.StaticRoute, 0, len(inst.StaticRoutes)+len(inst.Inet6StaticRoutes))
		combined = append(combined, inst.StaticRoutes...)
		combined = append(combined, inst.Inet6StaticRoutes...)
		ordered := nextTableFamilyOrdered(combined)
		for _, sr := range ordered {
			if sr == nil || sr.NoInstall || sr.NextTable == "" {
				continue
			}
			if config.StaticRouteExcludedReason(sr, true, definedInstances) != "" {
				continue
			}
			_, dst, err := net.ParseCIDR(sr.Destination)
			if err != nil {
				slog.Warn("invalid per-instance next-table destination",
					"instance", inst.Name, "destination", sr.Destination, "err", err)
				continue
			}
			prefixLength, addressBits := dst.Mask.Size()
			family := unix.AF_INET
			if addressBits == 128 {
				family = unix.AF_INET6
			}
			targetTableID, ok := resolvePerInstanceNextTableTarget(sr, family, tableIDs)
			if !ok {
				slog.Warn("per-instance next-table references unknown routing instance",
					"source_instance", inst.Name, "destination", sr.Destination, "target", sr.NextTable)
				continue
			}
			if inst.TableID > 0 && targetTableID == inst.TableID {
				continue
			}
			dstKey := dst.String()
			dk := dedupKey{vrfName: vrfName, family: family, dstKey: dstKey}
			if _, dup := seen[dk]; dup {
				continue
			}
			seen[dk] = struct{}{}
			specs = append(specs, perInstanceNextTableSpec{
				sourceInst:     inst.Name,
				vrfName:        vrfName,
				destination:    sr.Destination,
				dst:            dst,
				dstKey:         dstKey,
				family:         family,
				targetInst:     sr.NextTable,
				targetTableID:  targetTableID,
				lookupPriority: config.PerInstanceNextTableLookupPriority(prefixLength, addressBits),
				shadowPriority: config.PerInstanceNextTableShadowPriority(prefixLength, addressBits),
			})
		}
	}
	return specs
}

// applyPerInstanceNextTableRules installs source-VRF-scoped (iif/oif
// vrf-<source>) target-lookup and fail-closed unreachable-shadow ip rules in
// (1000, 2000) for every eligible per-instance next-table static route
// (#20056).
func (n *nextTableManager) applyPerInstanceNextTableRules(
	instances []*config.RoutingInstanceConfig,
	tableIDs map[string]int,
) []error {
	specs := collectPerInstanceNextTableSpecs(instances, tableIDs)
	if len(specs) == 0 {
		return nil
	}
	var errs []error
	for _, spec := range specs {
		leakFailed := false
		var addedLookups []*netlink.Rule
		var addedShadows []*netlink.Rule

		for _, selector := range []string{"iif", "oif"} {
			shadow := netlink.NewRule()
			shadow.Dst = spec.dst
			shadow.Table = -1
			shadow.Type = nl.FR_ACT_UNREACHABLE
			shadow.Priority = spec.shadowPriority
			shadow.Family = spec.family
			if selector == "iif" {
				shadow.IifName = spec.vrfName
			} else {
				shadow.OifName = spec.vrfName
			}
			if err := n.ops.RuleAdd(shadow); err != nil {
				if !isRuleAlreadyPresent(err) {
					errs = append(errs, fmt.Errorf(
						"add per-instance next-table miss terminator source %s destination %s target %s %s %s: %w",
						spec.sourceInst, spec.destination, spec.targetInst, selector, spec.vrfName, err))
					leakFailed = true
					break
				}
			} else {
				addedShadows = append(addedShadows, shadow)
			}

			rule := netlink.NewRule()
			rule.Dst = spec.dst
			rule.Table = spec.targetTableID
			rule.Priority = spec.lookupPriority
			rule.Family = spec.family
			if selector == "iif" {
				rule.IifName = spec.vrfName
			} else {
				rule.OifName = spec.vrfName
			}
			if err := n.ops.RuleAdd(rule); err != nil {
				if !isRuleAlreadyPresent(err) {
					errs = append(errs, fmt.Errorf(
						"add per-instance next-table rule source %s destination %s target %s table %d %s %s: %w",
						spec.sourceInst, spec.destination, spec.targetInst, spec.targetTableID, selector, spec.vrfName, err))
					leakFailed = true
					break
				}
			} else {
				addedLookups = append(addedLookups, rule)
			}
		}

		if leakFailed {
			failedLookupSel := make(map[string]struct{})
			for _, rule := range addedLookups {
				sel := rule.IifName + "|" + rule.OifName
				if err := n.ops.RuleDel(rule); err != nil && !isRuleAlreadyGone(err) {
					failedLookupSel[sel] = struct{}{}
					errs = append(errs, fmt.Errorf(
						"roll back per-instance next-table rule source %s destination %s table %d: %w",
						spec.sourceInst, spec.destination, spec.targetTableID, err))
				}
			}
			for _, shadow := range addedShadows {
				sel := shadow.IifName + "|" + shadow.OifName
				if _, lookupRemains := failedLookupSel[sel]; lookupRemains {
					continue
				}
				if err := n.ops.RuleDel(shadow); err != nil && !isRuleAlreadyGone(err) {
					errs = append(errs, fmt.Errorf(
						"roll back per-instance next-table miss terminator source %s destination %s: %w",
						spec.sourceInst, spec.destination, err))
				}
			}
			continue
		}

		slog.Info("per-instance next-table rule added",
			"source_instance", spec.sourceInst, "vrf", spec.vrfName,
			"destination", spec.destination, "target", spec.targetInst,
			"table", spec.targetTableID, "pref", spec.lookupPriority)
	}
	return errs
}
