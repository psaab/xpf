package config

import (
	"fmt"
	"sort"
	"strings"
)

const (
	// DefaultLACPSystemPriority is the IEEE 802.1AX default actor system priority.
	DefaultLACPSystemPriority = 32768
	// LACPModeActive sends LACPDUs proactively.
	LACPModeActive = "active"
	// LACPModePassive responds to partner LACPDUs without initiating.
	LACPModePassive = "passive"
	// LACPRateFast requests 1s periodic LACPDUs (3s timeout).
	LACPRateFast = "fast"
	// LACPRateSlow requests 30s periodic LACPDUs (90s timeout).
	LACPRateSlow = "slow"
)

// AEBondSubifSpec describes one enabled VLAN subinterface (`aeX.<unit>` with
// vlan-id > 0) attached to an aggregated Ethernet bond (#20932).
type AEBondSubifSpec struct {
	Unit      int
	VlanID    int
	LinuxName string
}

// AEBondSpec is the normalized control-plane / dataplane specification for one
// aggregated Ethernet (`ae*`) 802.3ad LAG interface compiled from InterfacesConfig.
type AEBondSpec struct {
	Name               string
	LinuxName          string
	Description        string
	MTU                int
	Disable            bool
	BondMode           string // "802.3ad"
	LACPMode           string // "", "active", or "passive"
	LACPRate           string // "fast" or "slow"
	LACPSystemPriority int    // 1..65535 (default 32768)
	MinimumLinks       int
	Members            []string // enabled Junos member names, sorted deterministically
	LinuxMembers       []string // Linux member names aligned with Members
	Subinterfaces      []AEBondSubifSpec
	Addresses          []string
	PrimaryAddress     string
	PrimaryAddressV6   string
	PreferredAddress   string
	PreferredAddressV6 string
}

// IsAEInterfaceName reports whether name is a canonical aggregated-Ethernet
// interface (`ae<digits>`, e.g. `ae0`, `ae12`). HA lifelines (`fxp*`, `fab*`,
// `reth*`, `em*`, `lo*`, `st*`, `wg*`) and non-numeric suffixes are rejected so
// an aggregated-ether-options or 802.3ad stanza can never convert a non-ae
// interface into a bond device (#20932).
func IsAEInterfaceName(name string) bool {
	if len(name) < 3 || !strings.HasPrefix(name, "ae") {
		return false
	}
	for i := 2; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return false
		}
	}
	return true
}

// UsesUserspaceDataplane reports whether cfg resolves to the userspace
// AF_XDP dataplane (the default when dataplane-type is unset or "userspace").
func (c *Config) UsesUserspaceDataplane() bool {
	if c == nil {
		return false
	}
	return effectiveDataplaneType(c.System.DataplaneType) == dataplaneTypeUserspace
}

// EffectiveKernelBondMode returns the Linux kernel bonding.ko mode for this
// ae* aggregate (#20932):
//   - When userspace-dp owns LACP (`userspaceDP == true`), or for static LAG
//     (`LACPMode == ""`), or passive LACP (`LACPMode == "passive"`), use
//     `"balance-xor"` so Linux bonding.ko sends ZERO LACPDUs and never
//     intercepts 0x8809 slow-protocol frames while `ae*` stays a real Linux
//     netdev carrying IPs, routes, VLAN subifs, and XDP_PASS host traffic.
//   - Only use kernel `"802.3ad"` when NOT running userspace-dp AND
//     `LACPMode == "active"`.
func (s AEBondSpec) EffectiveKernelBondMode(userspaceDP bool) string {
	if !userspaceDP && s.LACPMode == LACPModeActive {
		return "802.3ad"
	}
	return "balance-xor"
}

// EffectiveLACPMode returns "active", "passive", or "" (static LAG).
// If both active and passive are set, active takes precedence.
func (o *AggregatedEtherOptions) EffectiveLACPMode() string {
	if o == nil {
		return ""
	}
	if o.LACPActive {
		return LACPModeActive
	}
	if o.LACPPassive {
		return LACPModePassive
	}
	return ""
}

// EffectiveLACPRate returns "slow" when configured slow, otherwise "fast".
func (o *AggregatedEtherOptions) EffectiveLACPRate() string {
	if o != nil && strings.EqualFold(strings.TrimSpace(o.LACPPeriodic), LACPRateSlow) {
		return LACPRateSlow
	}
	return LACPRateFast
}

// EffectiveLACPSystemPriority returns the configured LACP system priority or
// DefaultLACPSystemPriority (32768) when unset or out of range.
func (o *AggregatedEtherOptions) EffectiveLACPSystemPriority() int {
	if o != nil && o.LACPSystemPriority >= 1 && o.LACPSystemPriority <= 65535 {
		return o.LACPSystemPriority
	}
	return DefaultLACPSystemPriority
}

func compileLACPOptions(lacpNode *Node, opts *AggregatedEtherOptions, ifName string, warnings *[]string) {
	if lacpNode == nil || opts == nil {
		return
	}
	if lacpNode.FindChild("active") != nil {
		opts.LACPActive = true
	}
	if lacpNode.FindChild("passive") != nil {
		opts.LACPPassive = true
	}
	for _, periodicNode := range lacpNode.FindChildren("periodic") {
		opts.LACPPeriodic = nodeVal(periodicNode)
	}
	for _, spNode := range lacpNode.FindChildren("system-priority") {
		if v := nodeVal(spNode); v != "" {
			if n, ok := parseIntLeaf(warnings, "interfaces "+ifName+" aggregated-ether-options lacp system-priority", v); ok {
				opts.LACPSystemPriority = n
			}
		}
	}
}

// LAGMembersOf returns the sorted list of member interface names bound to
// parentAE via `gigether-options 802.3ad <parentAE>`.
func (c *Config) LAGMembersOf(parentAE string) []string {
	if c == nil || c.Interfaces.Interfaces == nil || parentAE == "" {
		return nil
	}
	var members []string
	for name, ifc := range c.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		if ifc.LAGParent == parentAE {
			members = append(members, name)
		}
	}
	sort.Strings(members)
	return members
}

// AEBondSpecs returns the sorted list of configured aggregated-ethernet (`ae\d+`)
// LAG interfaces ready for status display and standalone realization. Non-`ae*`
// interfaces (such as `fxp*`, `fab*`, `reth*`, `em*`) are never included, and
// administratively disabled member interfaces are excluded from Members (#20932).
func (c *Config) AEBondSpecs() []AEBondSpec {
	return c.aeBondSpecsFiltered(false, 0)
}

// AEBondSpecsForLocalNode returns AEBondSpecs filtered to members owned by the
// local chassis-cluster node when cfg has a chassis cluster configured. Bundles
// with zero local members on this node are omitted so peer nodes never create
// ghost kernel bonds or .netdev/.network units; split cross-node bundles cap
// local MinimumLinks to the local member count so the local kernel bond can
// come up once all local members are active (#20932).
func (c *Config) AEBondSpecsForLocalNode() []AEBondSpec {
	if c == nil {
		return nil
	}
	if c.Chassis.Cluster == nil {
		return c.aeBondSpecsFiltered(false, 0)
	}
	return c.aeBondSpecsFiltered(true, c.Chassis.Cluster.NodeID)
}

func (c *Config) aeBondSpecsFiltered(inCluster bool, nodeID int) []AEBondSpec {
	if c == nil || c.Interfaces.Interfaces == nil {
		return nil
	}
	membersByAE := make(map[string][]string)
	for name, ifc := range c.Interfaces.Interfaces {
		if ifc == nil || ifc.Disable || ifc.LAGParent == "" || !IsAEInterfaceName(ifc.LAGParent) {
			continue
		}
		membersByAE[ifc.LAGParent] = append(membersByAE[ifc.LAGParent], name)
	}
	for parent := range membersByAE {
		sort.Strings(membersByAE[parent])
	}

	var names []string
	for name, ifc := range c.Interfaces.Interfaces {
		if ifc == nil || !IsAEInterfaceName(name) {
			continue
		}
		if ifc.AggregatedEtherOpts != nil || len(membersByAE[name]) > 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	out := make([]AEBondSpec, 0, len(names))
	for _, name := range names {
		ifc := c.Interfaces.Interfaces[name]
		allMembers := membersByAE[name]
		members := allMembers
		if inCluster {
			local := make([]string, 0, len(allMembers))
			for _, m := range allMembers {
				slot := InterfaceSlot(m)
				if slot < 0 || SlotToNodeID(slot) == nodeID {
					local = append(local, m)
				}
			}
			if len(local) == 0 {
				continue
			}
			members = local
		}
		linuxMembers := make([]string, len(members))
		for i, m := range members {
			linuxMembers[i] = LinuxIfName(m)
		}
		opts := ifc.AggregatedEtherOpts
		minLinks := 0
		if opts != nil && opts.MinimumLinks > 0 {
			minLinks = opts.MinimumLinks
			if inCluster && len(members) < len(allMembers) && minLinks > len(members) {
				minLinks = len(members)
			}
		}
		var addrs []string
		var subifs []AEBondSubifSpec
		var primaryAddr, primaryAddrV6, preferredAddr, preferredAddrV6 string
		unitMTU := 0
		unitNums := make([]int, 0, len(ifc.Units))
		for num := range ifc.Units {
			unitNums = append(unitNums, num)
		}
		sort.Ints(unitNums)
		for _, num := range unitNums {
			unit := ifc.Units[num]
			if unit == nil || unit.Disable {
				continue
			}
			if unit.VlanID > 0 {
				subifs = append(subifs, AEBondSubifSpec{
					Unit:      num,
					VlanID:    unit.VlanID,
					LinuxName: fmt.Sprintf("%s.%d", LinuxIfName(name), unit.VlanID),
				})
				continue
			}
			addrs = append(addrs, unit.Addresses...)
			if unit.MTU > 0 && (unitMTU == 0 || unit.MTU < unitMTU) {
				unitMTU = unit.MTU
			}
			if v := unit.PrimaryAddressForFamily(false); v != "" && primaryAddr == "" {
				primaryAddr = v
			}
			if v := unit.PrimaryAddressForFamily(true); v != "" && primaryAddrV6 == "" {
				primaryAddrV6 = v
			}
			if v := unit.PreferredAddressForFamily(false); v != "" && preferredAddr == "" {
				preferredAddr = v
			}
			if v := unit.PreferredAddressForFamily(true); v != "" && preferredAddrV6 == "" {
				preferredAddrV6 = v
			}
		}
		bondMTU := ifc.MTU
		if unitMTU > 0 && (bondMTU == 0 || unitMTU < bondMTU) {
			bondMTU = unitMTU
		}
		out = append(out, AEBondSpec{
			Name:               name,
			LinuxName:          LinuxIfName(name),
			Description:        ifc.Description,
			MTU:                bondMTU,
			Disable:            ifc.Disable,
			BondMode:           "802.3ad",
			LACPMode:           opts.EffectiveLACPMode(),
			LACPRate:           opts.EffectiveLACPRate(),
			LACPSystemPriority: opts.EffectiveLACPSystemPriority(),
			MinimumLinks:       minLinks,
			Members:            members,
			LinuxMembers:       linuxMembers,
			Subinterfaces:      subifs,
			Addresses:          addrs,
			PrimaryAddress:     primaryAddr,
			PrimaryAddressV6:   primaryAddrV6,
			PreferredAddress:   preferredAddr,
			PreferredAddressV6: preferredAddrV6,
		})
	}
	return out
}
