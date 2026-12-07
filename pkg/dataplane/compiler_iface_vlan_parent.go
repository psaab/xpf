package dataplane

import (
	"sort"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// untaggedUnitAddressesFor resolves the planner view for one device:
// a missing plan entry means the planner owns nothing on it.
func untaggedUnitAddressesFor(cfg *config.Config, ifName, linuxName string, ifCfg *config.InterfaceConfig, isVRRPReth bool, physPlans map[string]*physDesired, zoned map[int]bool) []string {
	pd := physPlans[linuxName]
	if pd != nil && len(pd.addrs) == 0 && !pd.skipAddrs {
		// MTU-only entry (tagged refs only): the parent is never
		// address-reconciled, so this is the #16795 unzoned shape,
		// not a planned-address device. Fall through to the absent
		// branch by treating the plan as absent for addresses.
		pd = nil
	}
	if pd == nil {
		if len(zoned) == 0 && anyZoneRefForUntagged(cfg, ifName, ifCfg) {
			// #17841 quarantine leg: zone refs exist for untagged
			// units but every one is quarantined/excluded, so the
			// planner planned nothing. Rendering here would install
			// an address no reconciler owns.
			return nil
		}
		// Device absent from the plan and no untagged unit is
		// zone-referenced at all: #16795's unzoned acceptance leg
		// renders unit-0 addresses (no reconciler runs on an
		// unplanned device, so nothing deletes them).
		return untaggedUnitAddresses(ifCfg, isVRRPReth, nil, false, nil)
	}
	return untaggedUnitAddresses(ifCfg, isVRRPReth, pd.addrs, pd.skipAddrs, zoned)
}

// anyZoneRefForUntagged reports whether ANY zone (before quarantine
// filtering) references an untagged unit of ifName. Together with an
// empty zoned set it identifies the quarantined-only shape.
func anyZoneRefForUntagged(cfg *config.Config, ifName string, ifCfg *config.InterfaceConfig) bool {
	if cfg == nil || ifCfg == nil {
		return false
	}
	for _, zone := range cfg.Security.Zones {
		if zone == nil {
			continue
		}
		for _, ref := range zone.Interfaces {
			_, unit, vlanID, ok := splitZoneRefForParent(cfg, ref, ifName)
			if !ok || vlanID != 0 {
				continue
			}
			if unit < 0 {
				return true
			}
			if u := ifCfg.Units[unit]; u != nil && u.VlanID <= 0 {
				return true
			}
		}
	}
	return false
}

// zonedUntaggedUnits returns the unit numbers of ifCfg that a zone
// references (non-quarantined, non-excluded) with vlanID == 0 — the
// units planPhysDesired folds onto this device. A unit referenced only
// via a tagged sibling never appears here.
func zonedUntaggedUnits(cfg *config.Config, ifName string, ifCfg *config.InterfaceConfig) map[int]bool {
	out := map[int]bool{}
	if cfg == nil || ifCfg == nil {
		return out
	}
	quarantined := config.QuarantinedZoneInterfaceKeys(cfg)
	excludedZones := config.ZoneQuarantineExclusionsForConfig(cfg)
	for zoneName, zone := range cfg.Security.Zones {
		if zone == nil {
			continue
		}
		// Mirror planPhysDesired: an excluded zone (ID-collision
		// loser / reserved / poisoned) contributes nothing.
		if _, excluded := excludedZones[zoneName]; excluded {
			continue
		}
		for _, ref := range zone.Interfaces {
			_, unit, vlanID, ok := splitZoneRefForParent(cfg, ref, ifName)
			if !ok || vlanID != 0 {
				continue
			}
			if zoneInterfaceQuarantined13164(cfg, ref, quarantined) {
				continue
			}
			// A bare interface ref fans out to all its units; only
			// untagged units fold onto the parent device.
			if unit < 0 {
				for n, u := range ifCfg.Units {
					if u != nil && u.VlanID <= 0 {
						out[n] = true
					}
				}
				continue
			}
			out[unit] = true
		}
	}
	return out
}

// splitZoneRefForParent resolves a zone interface ref against the
// configured interface named ifName (config name, e.g. ge-0/0/1).
// Returns unit=-1 for a bare ref.
func splitZoneRefForParent(cfg *config.Config, ref, ifName string) (base string, unit int, vlanID int, ok bool) {
	s := cfg.SplitInterfaceUnitRef(ref)
	if s.Base != ifName {
		return "", 0, 0, false
	}
	if !s.HasUnit || s.UnitTok == "" {
		return s.Base, -1, 0, true
	}
	n, err := strconv.Atoi(s.UnitTok)
	if err != nil || n < 0 {
		return "", 0, 0, false
	}
	if ifc := cfg.Interfaces.Interfaces[ifName]; ifc != nil {
		if u := ifc.Units[n]; u != nil {
			return s.Base, n, u.VlanID, true
		}
	}
	return s.Base, n, 0, true
}

// untaggedUnitAddresses returns the addresses the netlink planner
// actually owns on a non-RETH VLAN parent device itself (#16795, #17841).
//
// It returns nil for anything else: a RETH member (its untagged unit's
// addresses are VIPs owned by VRRP, and the parent carries only the
// advert source via vlanParentVRRPSource), a disabled unit, a unit
// already holding a standalone vrrp-group (its addresses stay VIP-foreign
// exactly as on a non-VLAN row: the row keeps them via
// KeepAddresses/KeepForeignStatic but renders none of them), and any
// tagged unit (whose addresses belong to its sub-interface). Iteration
// is by ascending unit number so the rendered order is deterministic.
//
// #17841: the render MUST be gated by the planner, not by raw config.
// planPhysDesired folds an untagged unit's addresses onto the parent
// plan only when a zone references that unit (non-quarantined,
// non-excluded), and marks the whole netdev skipAddrs when any zoned
// untagged unit is DHCP/DHCPv6-managed or the interface is in a
// redundancy group / fabric. Rendering every untagged unit
// unconditionally made partially-zoned parents flap: networkd installed
// the unzoned unit's address as static and every later compile's
// reconcileInterfaceAddresses deleted it as stale. The caller passes
// the same planPhysDesired(cfg) map the reconciler consumes; when the
// plan says skipAddrs, the parent renders only static addresses in
// families not DHCP-managed by contributing units;
// when the device is absent from the plan, the render falls back to the
// #16795 unzoned shape UNLESS zone refs for untagged units exist but were
// all quarantined (then the planner deliberately owns nothing). The
// standalone-VRRP exclusion stays as a local guard because the planner
// includes such a unit's real address in pd.addrs while the render
// must keep it VIP-foreign (#15061).
func untaggedUnitAddresses(ifCfg *config.InterfaceConfig, isVRRPReth bool, planned []string, skipAddrs bool, zoned map[int]bool) []string {
	if isVRRPReth || ifCfg == nil {
		return nil
	}
	dhcpV4, dhcpV6 := false, false
	if skipAddrs {
		for _, unit := range ifCfg.Units {
			if unit == nil || unit.Disable || unit.VlanID > 0 {
				continue
			}
			dhcpV4 = dhcpV4 || unit.DHCP
			dhcpV6 = dhcpV6 || unitHasDHCPv6(unit)
		}
		if dhcpV4 && dhcpV6 {
			return nil
		}
	}
	// The set the planner folded onto THIS device. When the planner
	// planned this device at all, only addresses in this set may
	// render; a device with no zone-referenced untagged unit never
	// appears in the plan, and its configured unit-0 addresses render
	// exactly as #16795 required (the unzoned acceptance leg).
	plannedOnDevice := zoned != nil
	want := make(map[string]bool, len(planned))
	for _, a := range planned {
		want[a] = true
	}
	nums := make([]int, 0, len(ifCfg.Units))
	for n := range ifCfg.Units {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	var out []string
	seen := make(map[string]bool)
	for _, n := range nums {
		unit := ifCfg.Units[n]
		if unit == nil || unit.Disable || unit.VlanID > 0 || unitCarriesStandaloneVRRP(unit) {
			continue
		}
		for _, a := range unit.Addresses {
			if plannedOnDevice && !want[a] {
				continue
			}
			if skipAddrs {
				isV6 := strings.Contains(a, ":")
				if (isV6 && dhcpV6) || (!isV6 && dhcpV4) {
					continue
				}
			}
			if seen[a] {
				continue
			}
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// vlanParentVRRPSource returns addresses the VLAN parent carries ITSELF
// (networkd.InterfaceConfig.VLANParentAddresses): the RETH placeholder for
// an addressed untagged unit selected by the existing isVRRPReth predicate
// (#9721).
//
// A unit with no vlan-id has no sub-interface, so CollectRethInstances
// (pkg/vrrp) binds that unit's instance to the parent device. In native VRRP
// mode the cluster-scoped 169.254.<cluster-id>.<rg*2+node+1>/32 placeholder is
// its advertisement source; every other RETH device carries the same source
// (buildInterfaceNetworkdModels). Without it on the parent the instance found
// no IPv4 source and sent no IPv4 advertisement, so both nodes could become
// MASTER for the unit's VIPs.
//
// isVRRPReth does not classify election mode; its existing guard is intentionally
// preserved at the caller. The helper returns nil for anything else: a
// tagged-only parent, an untagged unit with no address (which builds no
// instance), or an interface that is not selected as a RETH member. clusterID
// and clusterNodeID are the caller's, so the parent is rendered under the same
// rule as every other RETH device.
//
// Split out of compiler_iface.go, which sits at the 2000 LOC [REFACTOR] floor.
// It is a pure function of the config, like planPhysDesired.
func vlanParentVRRPSource(ifCfg *config.InterfaceConfig, isVRRPReth bool, clusterID, clusterNodeID int) []string {
	if !isVRRPReth || ifCfg == nil {
		return nil
	}
	for _, unit := range ifCfg.Units {
		if unit != nil && !unit.Disable && unit.VlanID <= 0 && len(unit.Addresses) > 0 {
			return []string{config.RethPlaceholderAddress(clusterID, ifCfg.RedundancyGroup, clusterNodeID)}
		}
	}
	return nil
}

// vlanParentMTU returns the MTU for a VLAN parent networkd model so it
// agrees with planPhysDesired (#19477). When the planner owns this device,
// its explicit MTU already folds zoned untagged units (lowest unit number)
// over effectiveCfg.MTU, while a materialized default (mtuExplicit == false)
// maps to 0 (Linux default) so an unzoned untagged sibling cannot diverge
// from the planner. When the device is unzoned (no planner MTU), it uses
// effectiveCfg.MTU overridden by the lowest-numbered enabled untagged unit.
func vlanParentMTU(effectiveCfg *config.InterfaceConfig, linuxName string, physPlans map[string]*physDesired) int {
	if pd := physPlans[linuxName]; pd != nil {
		if pd.mtuExplicit {
			return pd.mtu
		}
		if pd.mtu > 0 {
			return 0
		}
	}
	if effectiveCfg == nil {
		return 0
	}
	mtu := effectiveCfg.MTU
	unitNums := make([]int, 0, len(effectiveCfg.Units))
	for n := range effectiveCfg.Units {
		unitNums = append(unitNums, n)
	}
	sort.Ints(unitNums)
	for _, n := range unitNums {
		u := effectiveCfg.Units[n]
		if u != nil && !u.Disable && u.VlanID <= 0 && u.MTU > 0 {
			return u.MTU
		}
	}
	return mtu
}
