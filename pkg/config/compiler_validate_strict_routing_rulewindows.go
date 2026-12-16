package config

import (
	"fmt"
	"strings"
)

// #19587 / #20278: next-table route leaking no longer enforces the legacy
// 100-pair admission cap (resolved directly in userspace FIB with commit-time
// cycle detection and a 4-hop recursion bound, and installed uncapped by the
// kernel applier). Only rib-group connected-prefix leaks retain the per-family
// MaxRibGroupLeakRules (1000) admission cap below.

// ribGroupImportsMain mirrors pkg/routing.ribGroupLeaksIntoMain and
// resolveRibTable: only an import that resolves to the selected main RIB
// family installs a Phase-1 leak. mainRIBName is "inet.0" for the IPv4 slot
// or "inet6.0" for the IPv6 slot. This resolver is duplicated to avoid an
// import cycle, so keep its table-ID and exact-suffix matching in sync. A
// sibling-family main RIB must not enable this slot; named-instance ribs still
// resolve to their shared Linux table ID as in the applier.
func ribGroupImportsMain(groupName string, groups map[string]*RibGroup, tableIDs map[string]int, mainRIBName string) bool {
	if groupName == "" {
		return false
	}
	group, ok := groups[groupName]
	if !ok || group == nil {
		return false
	}
	for _, ribName := range group.ImportRibs {
		if ribName == mainRIBName {
			return true
		}
		instance, ok := RibInstanceFromName(ribName)
		if !ok {
			continue
		}
		if tableID, ok := tableIDs[instance]; ok && tableID == mainRIBTableID {
			return true
		}
	}
	return false
}

// ribGroupLeakPrefixCount mirrors the forward leak set in
// ribGroupManager.Apply. RibGroupConnectedPrefixes returns a sorted, unique
// prefix set per leaking instance; counts are family-scoped to the
// corresponding import-rib and once per source table (the runtime's
// leakedTables guard).
func ribGroupLeakPrefixCount(cfg *Config) (inet, inet6 int) {
	if cfg == nil {
		return 0, 0
	}
	ribGroups := cfg.RoutingOptions.RibGroups
	tableIDs := make(map[string]int, len(cfg.RoutingInstances))
	for _, instance := range cfg.RoutingInstances {
		if instance != nil {
			tableIDs[instance.Name] = instance.TableID
		}
	}
	connected := RibGroupConnectedPrefixes(cfg)
	leakedTables := make(map[int]bool)
	for _, instance := range cfg.RoutingInstances {
		if instance == nil {
			continue
		}
		leakV4 := ribGroupImportsMain(instance.InterfaceRoutesRibGroup, ribGroups, tableIDs, "inet.0")
		leakV6 := ribGroupImportsMain(instance.InterfaceRoutesRibGroupV6, ribGroups, tableIDs, "inet6.0")
		if !leakV4 && !leakV6 {
			continue
		}
		if leakedTables[instance.TableID] {
			continue
		}
		leakedTables[instance.TableID] = true
		for _, prefix := range connected[instance.Name] {
			if strings.Contains(prefix, ":") {
				if leakV6 {
					inet6++
				}
			} else if leakV4 {
				inet++
			}
		}
	}
	return inet, inet6
}

// validateRoutingRuleWindowsStrict hard-rejects a config that would exceed the
// interface-routes rib-group per-family admission cap (MaxRibGroupLeakRules,
// 1000 connected-prefix rules per family; #5854, #11442, #16203).
//
// #19587 / #20278 lifted the legacy 100-pair next-table admission cap across
// strict validation, userspace FIB publication, and the kernel applier.
// Strict on commit / commit-check; downgraded to a warning on tolerant load /
// peer-sync (opts.lenientRoutingRuleWindows, #1960 no-brick). IPv4 is checked
// before IPv6 for a deterministic first error.
func validateRoutingRuleWindowsStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	// #19587: next-table route leaking is resolved directly in the userspace
	// FIB across global and per-instance VRFs with commit-time cycle detection
	// and a 4-hop recursion bound, lifting the legacy 100-pair cap.
	inetCount, inet6Count := ribGroupLeakPrefixCount(cfg)
	for _, family := range []struct {
		name  string
		count int
	}{
		{name: "inet", count: inetCount},
		{name: "inet6", count: inet6Count},
	} {
		if family.count > MaxRibGroupLeakRules {
			return fmt.Errorf(
				"routing-options: interface-routes rib-group would leak %d connected prefixes "+
					"in family %s as kernel ip rules, but only %d per family can be programmed; "+
					"prefixes beyond the limit would be dropped at apply time. Reduce the %s "+
					"rib-group-leaked interface prefixes to at most %d.",
				family.count, family.name, MaxRibGroupLeakRules, family.name, MaxRibGroupLeakRules)
		}
	}
	return nil
}
