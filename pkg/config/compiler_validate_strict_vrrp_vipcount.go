package config

import (
	"fmt"
	"sort"
)

// MaxVRRPVirtualAddressesIPv4 / MaxVRRPVirtualAddressesIPv6 bound the number of
// virtual addresses of ONE family that a single VRRP instance may carry.
//
// RFC 5798 §5.2.4 defines the advertisement's "Count IPvX Addr" field as a
// single byte, so at most 255 addresses can be expressed. The IPv6 budget is one
// lower because RFC 5798 §5.2.9 / §6.1 require the virtual router's link-local
// address to be listed FIRST: pkg/vrrp/instance_send.go sendPacketIPv6 prepends
// that link-local to the configured VIP slice immediately before Marshal, so it
// consumes one of the 255 slots and only 254 remain for configured addresses.
//
// Duplicated here rather than imported — pkg/vrrp imports pkg/config, so
// pkg/config validators must stay free of the reverse dependency (same rationale
// as RethVRRPGroupIDBase, #4826). The values are NOT independently maintained:
// pkg/vrrp/advert_capacity_agreement_6779_test.go asserts that each constant is
// exactly the largest count pkg/vrrp's real Marshal accepts for that family, so
// a change to the wire builder that these constants did not follow fails the
// pkg/vrrp suite rather than silently splitting the validator from the builder.
const (
	MaxVRRPVirtualAddressesIPv4 = 255
	MaxVRRPVirtualAddressesIPv6 = 254

	// DefaultVRRPEffectiveMTU is the assumed L3 MTU when neither the interface
	// nor the unit configures an explicit MTU (#19453). Standard Ethernet runs
	// at 1500 bytes, where IPv6 VRRPv3 adverts with >=90 configured VIPs
	// (40 + 8 + 16*91 = 1504 bytes) fragment with Next-Header 44 and are
	// unconditionally dropped by peers.
	DefaultVRRPEffectiveMTU = 1500

	vrrpIPv4HeaderLen = 20
	vrrpIPv6HeaderLen = 40
	vrrpHeaderLen     = 8
)

// maxVRRPVirtualAddresses returns the per-family configured-VIP ceiling.
func maxVRRPVirtualAddresses(isIPv6 bool) int {
	if isIPv6 {
		return MaxVRRPVirtualAddressesIPv6
	}
	return MaxVRRPVirtualAddressesIPv4
}

// VRRPAdvertPacketLen returns the L3 IP packet length (IP header + VRRPv3
// header + wire addresses, including the mandatory IPv6 link-local prepend)
// for configuredVIPs virtual addresses of the given family (#19453).
// Returns 0 when configuredVIPs <= 0.
func VRRPAdvertPacketLen(isIPv6 bool, configuredVIPs int) int {
	if configuredVIPs <= 0 {
		return 0
	}
	if isIPv6 {
		return vrrpIPv6HeaderLen + vrrpHeaderLen + (configuredVIPs+1)*16
	}
	return vrrpIPv4HeaderLen + vrrpHeaderLen + configuredVIPs*4
}

// MaxVRRPVirtualAddressesForMTU returns the largest number of configured
// virtual addresses of one family that fit in BOTH the VRRPv3 1-byte Count
// field and an unfragmented IP packet on a link with L3 MTU mtu (#19453).
// When mtu <= 0, only the wire-format limit applies.
func MaxVRRPVirtualAddressesForMTU(isIPv6 bool, mtu int) int {
	wireMax := maxVRRPVirtualAddresses(isIPv6)
	if mtu <= 0 {
		return wireMax
	}
	var mtuMax int
	if isIPv6 {
		avail := mtu - vrrpIPv6HeaderLen - vrrpHeaderLen
		if avail < 16 {
			return 0
		}
		mtuMax = avail/16 - 1
	} else {
		avail := mtu - vrrpIPv4HeaderLen - vrrpHeaderLen
		if avail < 0 {
			return 0
		}
		mtuMax = avail / 4
	}
	if mtuMax < 0 {
		return 0
	}
	if mtuMax < wireMax {
		return mtuMax
	}
	return wireMax
}

// countVRRPVIPFamilies counts distinct canonical address/prefix identities by
// family, accepting CIDRs or bare literals and skipping unparseable entries.
// The parse is ParseVRRPVIP (#17150), the same one pkg/vrrp's capacity guard
// and advert builder use, so a malformed entry such as "10.0.0.1/33" is
// skipped by every counter alike.
func countVRRPVIPFamilies(vips []string) (nV4, nV6 int) {
	seen := make(map[string]struct{}, len(vips))
	for _, vip := range vips {
		p, ok := ParseVRRPVIP(vip)
		if !ok {
			continue
		}
		id := VRRPVIPIdentity(vip)
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		if p.Addr().Is4() {
			nV4++
		} else {
			nV6++
		}
	}
	return nV4, nV6
}

// vrrpVIPCountErr builds the operator-facing rejection for an over-capacity
// family against the wire-format ceiling only, or nil when both families fit.
// `where` names the offending config object (interface/unit/group) and is
// prefixed onto the message.
func vrrpVIPCountErr(where string, vips []string) error {
	return vrrpVIPCountErrForMTU(where, vips, 0)
}

// vrrpVIPCountErrForMTU checks both the RFC 5798 1-byte Count field ceiling
// and, when mtu > 0, that the resulting IPv4/IPv6 VRRPv3 advertisement fits
// unfragmented in L3 MTU mtu (#19453).
func vrrpVIPCountErrForMTU(where string, vips []string, mtu int) error {
	nV4, nV6 := countVRRPVIPFamilies(vips)
	for _, fam := range []struct {
		isIPv6 bool
		n      int
		name   string
		extra  string
	}{
		{false, nV4, "IPv4", ""},
		{true, nV6, "IPv6", " (one of the 255 slots is reserved for the " +
			"mandatory link-local address RFC 5798 §6.1 requires first in an " +
			"IPv6 advertisement)"},
	} {
		limit := maxVRRPVirtualAddresses(fam.isIPv6)
		if fam.n > limit {
			return fmt.Errorf("%s carries %d %s virtual addresses, which exceeds the "+
				"maximum of %d that fit in a VRRPv3 advertisement%s — the "+
				"advertisement's address count is a single wire byte (RFC 5798 "+
				"§5.2.4), so every advert for this group would fail to build while "+
				"the node still claimed the virtual addresses: the peer stops "+
				"hearing this master, promotes itself, and both nodes answer for "+
				"the same addresses — reduce the virtual-address count or split the "+
				"addresses across additional groups",
				where, fam.n, fam.name, limit, fam.extra)
		}
		if mtu > 0 && fam.n > 0 {
			mtuLimit := MaxVRRPVirtualAddressesForMTU(fam.isIPv6, mtu)
			if fam.n > mtuLimit {
				pktLen := VRRPAdvertPacketLen(fam.isIPv6, fam.n)
				return fmt.Errorf("%s carries %d %s virtual addresses, which exceeds the "+
					"maximum of %d that fit unfragmented in the effective L3 MTU %d "+
					"(advertisement IP packet is %d bytes) — fragmented VRRP adverts "+
					"are dropped by peers, causing master-down expiry and dual-MASTER; "+
					"reduce the virtual-address count, split across additional groups, "+
					"or raise the L3 family MTU to at least %d (Ethernet media mtu "+
					"+14 untagged / +18 tagged)",
					where, fam.n, fam.name, mtuLimit, mtu, pktLen, pktLen)
			}
		}
	}
	return nil
}

// vrrpEffectiveParentMTU returns the compiled L3 MTU of ifc's physical/parent
// link using the same precedence as validateVlanUnitMTUStrict (#9837),
// validateIPv6UnitMTUStrict (#13936), and planPhysDesired, or 0 when unset.
// Disabled units are ignored (#16590), and canonical "irb" units are
// independent logical SVIs that do not share a physical parent link (#19453).
func vrrpEffectiveParentMTU(ifName string, ifc *InterfaceConfig, unitNums []int, referenced map[string]map[int]bool) int {
	if ifName == "irb" {
		return ifc.MTU
	}
	for _, un := range unitNums {
		sibling := ifc.Units[un]
		if sibling == nil || sibling.Disable || sibling.VlanID > 0 || sibling.Tunnel != nil ||
			sibling.MTU <= 0 || !referenced[ifName][un] {
			continue
		}
		return sibling.MTU
	}
	// Unzoned fallback: when no enabled untagged unit is zone-referenced, let
	// the lowest-numbered enabled untagged non-tunnel unit with MTU > 0
	// override ifc.MTU (matching planPhysDesired's unit-MTU override).
	hasRefUntagged := false
	for _, un := range unitNums {
		sibling := ifc.Units[un]
		if sibling != nil && !sibling.Disable && sibling.VlanID <= 0 &&
			sibling.Tunnel == nil && referenced[ifName][un] {
			hasRefUntagged = true
			break
		}
	}
	if !hasRefUntagged {
		for _, un := range unitNums {
			sibling := ifc.Units[un]
			if sibling == nil || sibling.Disable || sibling.VlanID > 0 ||
				sibling.Tunnel != nil || sibling.MTU <= 0 {
				continue
			}
			return sibling.MTU
		}
	}
	return ifc.MTU
}

// vrrpEffectiveUnitMTU returns the effective L3 MTU for a specific unit
// carrying VRRP adverts, defaulting to DefaultVRRPEffectiveMTU (1500) when
// neither the unit nor the interface configures an MTU (#19453).
// Tagged VLAN sub-interfaces are clamped to effectiveParent because Linux
// refuses a VLAN child MTU above its parent's (vlan_dev_change_mtu, #9837).
func vrrpEffectiveUnitMTU(ifName string, unitNum int, unit *InterfaceUnit, parentMTU int, referenced map[string]map[int]bool) int {
	if ifName == "irb" {
		if unit != nil && unit.MTU > 0 {
			return unit.MTU
		}
		if parentMTU > 0 {
			return parentMTU
		}
		return DefaultVRRPEffectiveMTU
	}
	effectiveParent := parentMTU
	if effectiveParent <= 0 {
		effectiveParent = DefaultVRRPEffectiveMTU
	}
	if unit == nil {
		return effectiveParent
	}
	mtu := unit.MTU
	if unit.VlanID > 0 {
		if mtu <= 0 || mtu > effectiveParent {
			mtu = effectiveParent
		}
		return mtu
	}
	if referenced[ifName][unitNum] || mtu <= 0 {
		return effectiveParent
	}
	return mtu
}

// vrrpEffectiveUntaggedRethMTU returns the effective L3 MTU for an untagged
// RETH whose unit addresses concatenate into a single VRRP instance (#19453).
func vrrpEffectiveUntaggedRethMTU(ifc *InterfaceConfig, unitNums []int, parentMTU int) int {
	if parentMTU > 0 {
		return parentMTU
	}
	for _, un := range unitNums {
		unit := ifc.Units[un]
		if unit != nil && !unit.Disable && unit.VlanID <= 0 && unit.Tunnel == nil && unit.MTU > 0 {
			return unit.MTU
		}
	}
	return DefaultVRRPEffectiveMTU
}

// vrrpOwnerInterfaceActive reports whether ifc can own runtime VRRP instances
// (explicit vrrp-group or RETH-derived). Mirrors pkg/vrrp.CollectInstances and
// RethVIPsByRG (#16590, #16834, #20343): a disabled interface owns no runtime
// VRRP instances.
func vrrpOwnerInterfaceActive(ifc *InterfaceConfig) bool {
	return ifc != nil && !ifc.Disable
}

// vrrpOwnerUnitActive reports whether unit can own runtime VRRP instances.
// Mirrors pkg/vrrp.CollectInstances and RethVIPsByRG (#16590, #16834, #20343):
// a disabled unit owns no runtime VRRP instances or RETH VIPs.
func vrrpOwnerUnitActive(unit *InterfaceUnit) bool {
	return unit != nil && !unit.Disable
}

// validateVRRPVIPCountStrict hard-rejects, at commit / commit-check, a VRRP
// virtual-address set whose per-family cardinality exceeds what a single VRRPv3
// advertisement can express (#6779).
//
// The failure this prevents is an ORDERING problem, not merely a malformed
// packet. pkg/vrrp becomeMaster claims the VIP set and publishes MASTER, and
// only then calls sendAdvert — which discards a Marshal failure at slog.Debug.
// Marshal refuses an out-of-range address count rather than truncating the u8
// Count byte (#5090), so an oversized family makes EVERY advert fail after the
// node has already taken ownership. The node then holds the addresses while
// emitting nothing: the peer's masterDownTimer expires and it promotes too
// (dual-master, duplicate addresses on the segment), or, when the peer shares
// the same synced config, no node can advertise and the addresses are stranded.
//
// Both VIP sources are covered, because both feed the same advert builder:
//
//   - explicit `vrrp-group <id> virtual-address <vip>` (CollectInstances)
//   - RETH-derived instances, where a redundancy-group RETH interface's own
//     unit addresses BECOME the advertised VIP set (CollectRethInstances). A
//     VLAN-tagged RETH builds one instance per unit, so each unit is counted
//     separately; an untagged RETH concatenates every unit's addresses into a
//     single instance, so those are counted together.
//
// On the tolerant load / peer-sync paths the call site downgrades this to a
// warning (opts.lenientVRRPVIPCount) so an already-persisted or peer-synced
// config an older binary accepted still BOOTS (#1960 no-brick); the pkg/vrrp
// runtime guards independently refuse to build the instance (UpdateInstances)
// and refuse to claim MASTER (becomeMaster), so a leniently-loaded oversized set
// is bounded — a WARN plus a group that stays out of the election — rather than
// a silent non-advertising owner. Same doctrine as lenientRethVRRPGroupID.
func validateVRRPVIPCountStrict(cfg *Config) error {
	if cfg == nil || cfg.Interfaces.Interfaces == nil {
		return nil
	}

	// Mirror CollectRethInstances' early return: when the cluster manages VIPs
	// directly (no-reth-vrrp) or elects over the control link only
	// (private-rg-election), no RETH-derived VRRP instance is synthesized, so a
	// RETH unit's address count has no advert consequence. Explicit vrrp-group
	// blocks are still checked — they are independent of cluster mode.
	rethVRRPActive := true
	if cc := cfg.Chassis.Cluster; cc != nil && !cc.UsesRethVRRP() {
		rethVRRPActive = false
	}

	// Deterministic walk so the first-error commit-check message is stable
	// across map-ordered runs, matching the sibling strict validators.
	referenced := vlanUnitMTUReferencedUnits9837(cfg)
	names := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, ifName := range names {
		ifc := cfg.Interfaces.Interfaces[ifName]
		if !vrrpOwnerInterfaceActive(ifc) {
			continue
		}
		unitNums := make([]int, 0, len(ifc.Units))
		for n := range ifc.Units {
			unitNums = append(unitNums, n)
		}
		sort.Ints(unitNums)
		parentMTU := vrrpEffectiveParentMTU(ifName, ifc, unitNums, referenced)

		// Explicit `vrrp-group` blocks: one instance per group, carrying that
		// group's own virtual-address list.
		for _, un := range unitNums {
			unit := ifc.Units[un]
			if !vrrpOwnerUnitActive(unit) || len(unit.VRRPGroups) == 0 {
				continue
			}
			unitMTU := vrrpEffectiveUnitMTU(ifName, un, unit, parentMTU, referenced)
			gkeys := make([]string, 0, len(unit.VRRPGroups))
			for k := range unit.VRRPGroups {
				gkeys = append(gkeys, k)
			}
			sort.Strings(gkeys)
			for _, gk := range gkeys {
				vg := unit.VRRPGroups[gk]
				if vg == nil {
					continue
				}
				where := fmt.Sprintf("interfaces %s unit %d vrrp-group %d",
					ifName, un, vg.ID)
				if err := vrrpVIPCountErrForMTU(where, vg.VirtualAddresses, unitMTU); err != nil {
					return err
				}
			}
		}

		// RETH-derived instances: the unit addresses themselves are the VIPs.
		if !rethVRRPActive || ifc.RedundancyGroup <= 0 {
			continue
		}
		if ifc.TaggingEnabled() {
			// Mirror RethVIPsByRG: each tagged unit (VlanID > 0) builds its own
			// sub-interface instance, while untagged units (VlanID == 0) share
			// the parent netdev and concatenate into one instance.
			var untagged []string
			for _, un := range unitNums {
				unit := ifc.Units[un]
				if !vrrpOwnerUnitActive(unit) || len(unit.Addresses) == 0 {
					continue
				}
				if unit.VlanID <= 0 {
					untagged = append(untagged, unit.Addresses...)
					continue
				}
				unitMTU := vrrpEffectiveUnitMTU(ifName, un, unit, parentMTU, referenced)
				where := fmt.Sprintf("interfaces %s unit %d (reth "+
					"redundancy-group %d VRRP)", ifName, un, ifc.RedundancyGroup)
				if err := vrrpVIPCountErrForMTU(where, unit.Addresses, unitMTU); err != nil {
					return err
				}
			}
			if len(untagged) > 0 {
				rethMTU := vrrpEffectiveUntaggedRethMTU(ifc, unitNums, parentMTU)
				where := fmt.Sprintf("interfaces %s (reth redundancy-group %d VRRP)",
					ifName, ifc.RedundancyGroup)
				if err := vrrpVIPCountErrForMTU(where, untagged, rethMTU); err != nil {
					return err
				}
			}
			continue
		}
		// Untagged: every enabled unit's addresses land in ONE instance.
		var all []string
		for _, un := range unitNums {
			if unit := ifc.Units[un]; vrrpOwnerUnitActive(unit) {
				all = append(all, unit.Addresses...)
			}
		}
		rethMTU := vrrpEffectiveUntaggedRethMTU(ifc, unitNums, parentMTU)
		where := fmt.Sprintf("interfaces %s (reth redundancy-group %d VRRP)",
			ifName, ifc.RedundancyGroup)
		if err := vrrpVIPCountErrForMTU(where, all, rethMTU); err != nil {
			return err
		}
	}
	return nil
}
