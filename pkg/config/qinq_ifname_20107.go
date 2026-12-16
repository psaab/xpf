package config

import (
	"fmt"
	"hash/fnv"
	"sort"
)

const linuxIfNameMaxLen20107 = 15

func qinQParentHash16(parent string) uint16 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(parent))
	sum := h.Sum32()
	return uint16((sum >> 16) ^ (sum & 0xffff))
}

// QinQOuterCarrierName returns the deterministic Linux kernel device name for
// the outer S-VLAN carrier link of a stacked IEEE 802.1ad QinQ unit on parent
// (#20107). When "<parent>.<outer>" fits within Linux IFNAMSIZ-1 (15 bytes),
// that natural spelling is used; when longer (e.g. "enp129s0f0np0.4094", 18B),
// a deterministic 16-bit parent tag yields "q<4hex>.<outer>" (max 10 bytes).
func QinQOuterCarrierName(parent string, outerVID int) string {
	natural := fmt.Sprintf("%s.%d", parent, outerVID)
	if len(natural) <= linuxIfNameMaxLen20107 {
		return natural
	}
	return fmt.Sprintf("q%04x.%d", qinQParentHash16(parent), outerVID)
}

// QinQSubInterfaceName returns the deterministic Linux kernel device name for
// a stacked QinQ inner C-VLAN unit on (parent, outerVID, innerVID) (#20107).
//
// When "<parent>.<outer>.<inner>" fits within Linux IFNAMSIZ-1 (15 bytes),
// that natural spelling is used directly (for example "eth0.10.20"). When it
// exceeds 15 bytes (for example "ge-0-0-0.100.200", 16 bytes), a deterministic
// FNV-1a 16-bit parent tag produces "q<4hex>.<outer>.<inner>", whose worst-case
// length ("qffff.4094.4094") is exactly 15 bytes and remains distinct per
// (parent, outerVID, innerVID).
func QinQSubInterfaceName(parent string, outerVID, innerVID int) string {
	natural := fmt.Sprintf("%s.%d.%d", parent, outerVID, innerVID)
	if len(natural) <= linuxIfNameMaxLen20107 {
		return natural
	}
	return fmt.Sprintf("q%04x.%d.%d", qinQParentHash16(parent), outerVID, innerVID)
}

func effectiveQinQOuterTPID20107(u *InterfaceUnit) uint16 {
	if u == nil {
		return 0
	}
	if u.InnerVlanID <= 0 {
		return EtherType8021Q
	}
	if u.OuterTPID == 0 {
		return 0x88a8
	}
	return u.OuterTPID
}

// validateQinQDeviceCollisionsAndOuterProtocolStrict20107 validates two
// invariants for stacked QinQ units at strict commit (#20107):
//  1. Global Linux device-name uniqueness across ALL interfaces for derived
//     QinQ outer carriers ("<base>.<outer>" / "q<4hex>.<outer>") and stacked
//     inner children ("<base>.<outer>.<inner>" / "q<4hex>.<outer>.<inner>"),
//     catching cross-interface 16-bit hash collisions as well as collisions
//     against authored interfaces, per-unit tunnels, and single-tag VLANs.
//  2. Outer-protocol consistency per (physicalBase, outerVID): all units
//     sharing an outer carrier must agree on single-tag vs QinQ and on
//     effective outer TPID (e.g. 0x88a8 vs 0x8100).
func validateQinQDeviceCollisionsAndOuterProtocolStrict20107(
	cfg *Config,
	names []string,
	firstByLinux map[string]string,
	derivedOwner map[string]string,
) error {
	if cfg == nil {
		return nil
	}
	type outerCarrierClaim struct {
		base    string
		outerID int
		tpid    uint16
		isQinQ  bool
		ref     string
	}
	// globalDevOwner maps a derived Linux netdev name to the first claiming
	// (physicalBase, ref) pair so distinct parents hashing to the same q%04x
	// tag or colliding with single-tag sub-interfaces fail strict commit.
	type devClaim struct {
		base string
		ref  string
	}
	globalInnerOwner := make(map[string]devClaim)
	globalOuterOwner := make(map[string]outerCarrierClaim)
	carrierByParentOuter := make(map[string]outerCarrierClaim)

	for _, name := range names {
		ifc := cfg.Interfaces.Interfaces[name]
		if ifc == nil || len(ifc.Units) == 0 {
			continue
		}
		isReth := cfg.ResolveReth(name) != name
		base := LinuxIfName(name)
		if isReth {
			base = LinuxIfName(cfg.ResolveReth(name))
		}
		unitNums := make([]int, 0, len(ifc.Units))
		for uNum := range ifc.Units {
			unitNums = append(unitNums, uNum)
		}
		sort.Ints(unitNums)
		for _, uNum := range unitNums {
			unit := ifc.Units[uNum]
			if unit == nil || unit.VlanID <= 0 || (unit.Tunnel != nil && unit.Tunnel.Name != "") {
				continue
			}
			ref := fmt.Sprintf("%s.%d", name, uNum)
			isQinQ := unit.InnerVlanID > 0
			effTPID := effectiveQinQOuterTPID20107(unit)
			poKey := fmt.Sprintf("%s\x00%d", base, unit.VlanID)

			if prev, exists := carrierByParentOuter[poKey]; exists {
				if prev.isQinQ != isQinQ {
					return fmt.Errorf(
						"units %s and %s share outer VLAN %d on %q with conflicting single-tag vs stacked QinQ modes — use distinct outer VLAN IDs (#20107)",
						prev.ref, ref, unit.VlanID, base)
				}
				if isQinQ && prev.tpid != effTPID {
					return fmt.Errorf(
						"units %s and %s share outer VLAN %d on %q with conflicting outer TPIDs (0x%04x vs 0x%04x) — all QinQ units on one outer carrier must use the same outer TPID (#20107)",
						prev.ref, ref, unit.VlanID, base, prev.tpid, effTPID)
				}
			} else {
				carrierByParentOuter[poKey] = outerCarrierClaim{
					base:    base,
					outerID: unit.VlanID,
					tpid:    effTPID,
					isQinQ:  isQinQ,
					ref:     ref,
				}
			}

			if !isQinQ {
				continue
			}

			outerDev := QinQOuterCarrierName(base, unit.VlanID)
			if len(outerDev) > maxLinuxIfNameLen {
				return fmt.Errorf(
					"QinQ unit %s outer carrier device name %q (%d bytes) exceeds kernel IFNAMSIZ limit of %d bytes (#20107)",
					ref, outerDev, len(outerDev), maxLinuxIfNameLen)
			}
			if !isReth {
				if owner, ok := firstByLinux[outerDev]; ok {
					return fmt.Errorf(
						"interface %q and QinQ unit %s outer carrier both resolve to Linux device name %q — rename one of the two (#20107)",
						owner, ref, outerDev)
				}
				if owner, ok := derivedOwner[outerDev]; ok {
					return fmt.Errorf(
						"per-unit tunnel %s and QinQ unit %s outer carrier both resolve to Linux device name %q — rename one of the two (#20107)",
						owner, ref, outerDev)
				}
			}
			if prev, exists := globalOuterOwner[outerDev]; exists && (prev.base != base || prev.outerID != unit.VlanID) {
				return fmt.Errorf(
					"QinQ units %s (on %q) and %s (on %q) derive the same outer carrier Linux device name %q — rename one parent interface or use a distinct outer VLAN ID (#20107)",
					prev.ref, prev.base, ref, base, outerDev)
			}
			globalOuterOwner[outerDev] = outerCarrierClaim{
				base:    base,
				outerID: unit.VlanID,
				tpid:    effTPID,
				isQinQ:  true,
				ref:     ref,
			}

			innerDev := QinQSubInterfaceName(base, unit.VlanID, unit.InnerVlanID)
			if len(innerDev) > maxLinuxIfNameLen {
				return fmt.Errorf(
					"QinQ unit %s inner device name %q (%d bytes) exceeds kernel IFNAMSIZ limit of %d bytes (#20107)",
					ref, innerDev, len(innerDev), maxLinuxIfNameLen)
			}
			if !isReth {
				if owner, ok := firstByLinux[innerDev]; ok {
					return fmt.Errorf(
						"interface %q and QinQ unit %s both resolve to Linux device name %q — rename one of the two (#20107)",
						owner, ref, innerDev)
				}
				if owner, ok := derivedOwner[innerDev]; ok {
					return fmt.Errorf(
						"per-unit tunnel %s and QinQ unit %s both resolve to Linux device name %q — rename one of the two (#20107)",
						owner, ref, innerDev)
				}
			}
			if prev, exists := globalInnerOwner[innerDev]; exists {
				return fmt.Errorf(
					"QinQ units %s (on %q) and %s (on %q) derive the same stacked Linux device name %q — rename one parent interface or use distinct VLAN IDs (#20107)",
					prev.ref, prev.base, ref, base, innerDev)
			}
			globalInnerOwner[innerDev] = devClaim{base: base, ref: ref}
		}
	}
	return nil
}
