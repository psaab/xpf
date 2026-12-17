package config

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

// RethVIPsByRG returns, for every redundancy group, the VIPs (CIDR strings)
// per Linux interface name owned by that group. It is the ONE walk that
// builds the RETH sub-interface name and collects unit addresses (#17140):
// the direct VIP mode, the VRRP collector and the cluster ip-monitor probe
// source all derive from it, so they can never drift.
//
// The walk skips present-but-nil and disabled interfaces (#6780/#16590) and
// disabled or nil units (#16590), resolves RETH->physical via
// RethToPhysical, applies VLAN sub-interface naming when tagging is
// enabled, and canonically dedupes each sub-interface's VIPs (#11482) so
// alias spellings (e.g. 2001:db8:61::1/64 vs 2001:DB8:61:0::1/64) yield
// one entry — the direct path must not feed a duplicate to AddrAdd or to
// a GARP/NA burst.
func (c *Config) RethVIPsByRG() map[int]map[string][]string {
	if c == nil {
		return nil
	}
	rethToPhys := c.RethToPhysical()

	// #6781: the same structural ownership predicate the VRRP-backed collector
	// uses. This replaces a `strings.HasPrefix(name, "reth")` filter whose
	// stated purpose — "skip fabric, control, and management interfaces that
	// default to RedundancyGroup 0" — is already served by the predicate (those
	// interfaces own no group), but which ALSO excluded a structurally valid
	// redundant pair whose owner is not spelled "reth*", leaving that group
	// with no VIPs installed at all.
	rgOwners := c.RethRGOwners()

	result := make(map[int]map[string][]string)
	for _, name := range sortedRethIfNames(c) {
		ifc := c.Interfaces.Interfaces[name]
		// #6780: skip a present-but-nil interface — this is the direct
		// (no-reth-vrrp / private-rg-election) ownership mode's collector, and
		// it carried the same raw deref as the VRRP-mode one above.
		if ifc == nil {
			continue
		}
		if ifc.Disable {
			continue
		}
		rgID, ok := rgOwners[name]
		if !ok {
			continue
		}

		physName := ifc.Name
		if phys, ok := rethToPhys[ifc.Name]; ok {
			physName = phys
		}
		linuxName := LinuxIfName(physName)

		unitNums := make([]int, 0, len(ifc.Units))
		for n := range ifc.Units {
			unitNums = append(unitNums, n)
		}
		sort.Ints(unitNums)

		rgMap := result[rgID]
		if ifc.TaggingEnabled() {
			for _, n := range unitNums {
				unit := ifc.Units[n]
				// #16590 (#14575 residual): a disabled unit owns no address.
				if unit == nil || unit.Disable || len(unit.Addresses) == 0 {
					continue
				}
				subIface := linuxName
				if unit.VlanID > 0 {
					subIface = fmt.Sprintf("%s.%d", linuxName, unit.VlanID)
				}
				if rgMap == nil {
					rgMap = make(map[string][]string)
					result[rgID] = rgMap
				}
				rgMap[subIface] = append(rgMap[subIface], unit.Addresses...)
			}
		} else {
			var vips []string
			for _, n := range unitNums {
				unit := ifc.Units[n]
				if unit == nil || unit.Disable { // #6780 / #16590
					continue
				}
				vips = append(vips, unit.Addresses...)
			}
			if len(vips) > 0 {
				if rgMap == nil {
					rgMap = make(map[string][]string)
					result[rgID] = rgMap
				}
				rgMap[linuxName] = append(rgMap[linuxName], vips...)
			}
		}
	}
	// #11482 canonical dedupe, applied once here so every consumer sees the
	// same one-entry-per-VIP set. Dedupe after merging all interfaces/units
	// that can land on the same sub-interface.
	for _, rgMap := range result {
		for subIface, vips := range rgMap {
			rgMap[subIface] = DedupeVRRPVIPs(vips)
		}
	}
	return result
}

// RethVIPsForRG returns the VIPs (CIDR strings) per Linux interface name for
// RETH interfaces belonging to the given redundancy group. Used by direct
// VIP mode (when no-reth-vrrp is set) where the daemon manages VIPs without
// VRRP, by the VRRP collector, and by the cluster ip-monitor probe source
// resolution (#15038) — one derivation (RethVIPsByRG) so the probe source
// can never drift from the installed set.
func (c *Config) RethVIPsForRG(rgID int) map[string][]string {
	if c == nil {
		return nil
	}
	return c.RethVIPsByRG()[rgID]
}

// AddressIdentitiesByNetdev returns, per kernel netdev, the identity set
// (PrefixIdentity) of every address the config assigns to that netdev
// (#18573): every RETH VIP of every redundancy group, under the SAME
// netdev naming RethVIPsByRG installs them with, plus every unit address
// of every enabled non-RETH interface, resolved through the
// ResolveKernelIfName rule the interface address reconcile and the
// userspace snapshot agree on (#8994). Disabled interfaces and units
// contribute nothing (they own no address, #14575/#16590). Unparseable
// addresses are skipped.
//
// It is the "configured ownership" set: an xpf-stamped direct-mode VIP
// whose (netdev, identity) is absent here is a leftover that no
// redundancy group and no plain interface wants, so the direct-VIP
// reconcile deletes it and the userspace snapshot never publishes it.
// The predicate is config-only — it does not depend on which node owns
// which group — so a non-owner and an owner reach the same verdict.
func (c *Config) AddressIdentitiesByNetdev() map[string]map[string]bool {
	if c == nil {
		return nil
	}
	out := make(map[string]map[string]bool)
	add := func(netdev, addr string) {
		p, ok := ParseVRRPVIP(addr)
		if !ok || netdev == "" {
			return
		}
		if out[netdev] == nil {
			out[netdev] = make(map[string]bool)
		}
		out[netdev][PrefixIdentity(p)] = true
	}
	for _, perNetdev := range c.RethVIPsByRG() {
		for netdev, vips := range perNetdev {
			for _, vip := range vips {
				add(netdev, vip)
			}
		}
	}
	owners := c.RethRGOwners()
	tunMap := tunnelNameMapFn(c)
	for _, name := range sortedRethIfNames(c) {
		ifc := c.Interfaces.Interfaces[name]
		if ifc == nil || ifc.Disable {
			continue
		}
		if _, isReth := owners[name]; isReth {
			continue // RethVIPsByRG above is the RETH derivation
		}
		for unitNum, unit := range ifc.Units {
			if unit == nil || unit.Disable || len(unit.Addresses) == 0 {
				continue
			}
			netdev := c.ResolveKernelIfNameWith(fmt.Sprintf("%s.%d", name, unitNum), tunMap)
			for _, addr := range unit.Addresses {
				add(netdev, addr)
			}
		}
	}
	return out
}

// sortedRethIfNames returns sorted interface names for deterministic iteration.
func sortedRethIfNames(c *Config) []string {
	names := make([]string, 0, len(c.Interfaces.Interfaces))
	for name := range c.Interfaces.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// DeriveBridgeDomainBVIMAC returns the deterministic locally-administered BVI
// MAC for bdName (`02:bf:bd:XX:YY:ZZ`) derived SOLELY from the bridge domain
// name via folded 24-bit FNV-1a (#20005, #20132). Deriving from bdName alone
// (ignoring slice ordinal) ensures inserting, deleting, reordering, or
// quarantining an unrelated bridge domain never shifts a surviving IRB
// gateway's MAC and blackholes hosts holding cached ARP/ND entries.
func DeriveBridgeDomainBVIMAC(bdName string, _ int) string {
	var h uint32 = 0x811c9dc5
	for i := 0; i < len(bdName); i++ {
		h ^= uint32(bdName[i])
		h *= 0x01000193
	}
	m := (h ^ (h >> 24)) & 0x00ffffff
	if m == 0 {
		m = 1
	}
	return fmt.Sprintf("02:bf:bd:%02x:%02x:%02x", byte((m>>16)&0xff), byte((m>>8)&0xff), byte(m&0xff))
}

// DeriveBridgeDomainBVIMACWithSeed returns a deterministic locally-administered
// BVI MAC (`02:bf:bd:XX:YY:ZZ`) incorporating both bdName and firstMemberMAC
// (#20934). Incorporating the first bridge member's hardware MAC guarantees
// that two redundant routers with identical bridge-domain configuration derive
// non-colliding BVI MACs while remaining stable across unrelated bridge-domain
// edits (#20132). When firstMemberMAC is empty or unparseable, it falls back to
// DeriveBridgeDomainBVIMAC(bdName, 0) for full compatibility with memberless BDs.
func DeriveBridgeDomainBVIMACWithSeed(bdName, firstMemberMAC string) string {
	hw, err := net.ParseMAC(strings.TrimSpace(firstMemberMAC))
	if err != nil || len(hw) != 6 {
		return DeriveBridgeDomainBVIMAC(bdName, 0)
	}
	var h uint32 = 0x811c9dc5
	for i := 0; i < len(bdName); i++ {
		h ^= uint32(bdName[i])
		h *= 0x01000193
	}
	h ^= 0xff
	h *= 0x01000193
	for i := 0; i < 6; i++ {
		h ^= uint32(hw[i])
		h *= 0x01000193
	}
	m := (h ^ (h >> 24)) & 0x00ffffff
	if m == 0 {
		m = 1
	}
	return fmt.Sprintf("02:bf:bd:%02x:%02x:%02x", byte((m>>16)&0xff), byte((m>>8)&0xff), byte(m&0xff))
}

// BridgeDomainEffectiveBVIMAC returns the deterministic BVI MAC for bd at
// bdOrdinal in cfg.BridgeDomains: bd.BviMAC if explicitly configured,
// otherwise DeriveBridgeDomainBVIMAC(bd.Name, bdOrdinal) (#20005).
func BridgeDomainEffectiveBVIMAC(bd *BridgeDomainConfig, bdOrdinal int) string {
	if bd == nil || bd.Name == "" {
		return ""
	}
	if bd.BviMAC != "" {
		return bd.BviMAC
	}
	return DeriveBridgeDomainBVIMAC(bd.Name, bdOrdinal)
}

// BridgeIRBGatewaysByRG returns, for every positive redundancy group, the IRB
// gateway addresses (CIDR strings) per Linux bridge device ("br-<bd>") whose
// bridge domain contains at least one enabled member owned by that RG (#20005).
//
// Membership is derived from both explicit `bridge-domains <bd> interface`
// entries and `family bridge` VLAN-member units whose VLAN intersects
// `bd.VlanIDs`, using RethRGOwners / RefRGFromOwners so RETH units, physical
// RETH members, and structurally owned redundant interfaces resolve through
// the single #17086 ownership predicate. Disabled IRB interfaces/units,
// disabled bridge members, and non-HA bridge domains contribute nothing.
//
// Kept separate from RethVIPsByRG because IRB gateway addresses live on the
// bridge device managed by networkd/interface reconcile rather than being
// added/deleted as VRRP or direct-mode RETH VIPs.
func (c *Config) BridgeIRBGatewaysByRG() map[int]map[string][]string {
	if c == nil || len(c.BridgeDomains) == 0 || c.Interfaces.Interfaces == nil {
		return nil
	}
	rgOwners := c.RethRGOwners()
	if len(rgOwners) == 0 {
		return nil
	}
	ifNames := sortedRethIfNames(c)

	var result map[int]map[string][]string
	for _, bd := range c.BridgeDomains {
		if bd == nil || bd.Name == "" || bd.RoutingInterface == "" {
			continue
		}
		irbAddrs := c.enabledIRBUnitAddresses(bd.RoutingInterface)
		if len(irbAddrs) == 0 {
			continue
		}
		rgs := c.bridgeDomainMemberRGs(bd, rgOwners, ifNames)
		if len(rgs) == 0 {
			continue
		}
		bridgeName := "br-" + bd.Name
		for _, rgID := range rgs {
			if result == nil {
				result = make(map[int]map[string][]string)
			}
			rgMap := result[rgID]
			if rgMap == nil {
				rgMap = make(map[string][]string)
				result[rgID] = rgMap
			}
			rgMap[bridgeName] = append(rgMap[bridgeName], irbAddrs...)
		}
	}
	for _, rgMap := range result {
		for bridgeName, addrs := range rgMap {
			rgMap[bridgeName] = DedupeVRRPVIPs(addrs)
		}
	}
	return result
}

// BridgeIRBGatewaysForRG returns the IRB gateway addresses (CIDR strings) per
// Linux bridge device ("br-<bd>") owned by rgID via its bridge-domain RETH
// members (#20005).
func (c *Config) BridgeIRBGatewaysForRG(rgID int) map[string][]string {
	if c == nil || rgID <= 0 {
		return nil
	}
	return c.BridgeIRBGatewaysByRG()[rgID]
}

func (c *Config) enabledIRBUnitAddresses(routingIface string) []string {
	ref := c.SplitInterfaceUnitRef(routingIface)
	if !ref.HasUnit {
		return nil
	}
	unitNum, _, err := CanonicalLogicalUnit(ref.UnitTok)
	if err != nil {
		return nil
	}
	irbIfc := c.Interfaces.Interfaces[ref.Base]
	if irbIfc == nil || irbIfc.Disable {
		return nil
	}
	unit := irbIfc.Units[unitNum]
	if unit == nil || unit.Disable || len(unit.Addresses) == 0 {
		return nil
	}
	return unit.Addresses
}

func (c *Config) bridgeMemberDisabled(memberRef string) bool {
	ref := c.SplitInterfaceUnitRef(memberRef)
	ifc := c.Interfaces.Interfaces[ref.Base]
	if ifc == nil {
		return false
	}
	if ifc.Disable {
		return true
	}
	var parent *InterfaceConfig
	if ifc.RedundantParent != "" {
		parent = c.Interfaces.Interfaces[ifc.RedundantParent]
		if parent != nil && parent.Disable {
			return true
		}
	}
	if !ref.HasUnit {
		return false
	}
	unitNum, _, err := CanonicalLogicalUnit(ref.UnitTok)
	if err != nil {
		return false
	}
	if u := ifc.Units[unitNum]; u != nil && u.Disable {
		return true
	}
	if parent != nil {
		if u := parent.Units[unitNum]; u != nil && u.Disable {
			return true
		}
	}
	return false
}

func (c *Config) bridgeDomainMemberRGs(bd *BridgeDomainConfig, rgOwners map[string]int, sortedIfNames []string) []int {
	rgSet := make(map[int]struct{})
	for _, memberRef := range bd.Members {
		if memberRef == "" || c.bridgeMemberDisabled(memberRef) {
			continue
		}
		if rg, owned := c.RefRGFromOwners(memberRef, rgOwners); owned && rg > 0 {
			rgSet[rg] = struct{}{}
		}
	}
	if len(bd.VlanIDs) > 0 {
		bdVlans := make(map[int]bool, len(bd.VlanIDs))
		for _, v := range bd.VlanIDs {
			bdVlans[v] = true
		}
		for _, ifName := range sortedIfNames {
			ifc := c.Interfaces.Interfaces[ifName]
			if ifc == nil || ifc.Disable {
				continue
			}
			rg, owned := c.RefRGFromOwners(ifName, rgOwners)
			if !owned || rg <= 0 {
				continue
			}
			if ifc.RedundantParent != "" {
				if parent := c.Interfaces.Interfaces[ifc.RedundantParent]; parent != nil && parent.Disable {
					continue
				}
			}
			for _, u := range ifc.Units {
				if u == nil || u.Disable || !u.FamilyBridge {
					continue
				}
				matched := false
				for _, vid := range u.BridgeVLANMembers {
					if bdVlans[vid] {
						matched = true
						break
					}
				}
				if matched {
					rgSet[rg] = struct{}{}
					break
				}
			}
		}
	}
	if len(rgSet) == 0 {
		return nil
	}
	rgs := make([]int, 0, len(rgSet))
	for rg := range rgSet {
		rgs = append(rgs, rg)
	}
	sort.Ints(rgs)
	return rgs
}
