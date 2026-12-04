package config

import (
	"fmt"
	"sort"
	"strings"
)

// isManagementOrControlZone18793 reports whether zone is a management or
// control zone where host-only (unadjudicated) control-plane interfaces
// (fxp*/em*) legitimately live: either the Junos `functional-zone management`
// stanza (ZoneConfig.Functional == true, host-only by construction) or the
// traditional `mgmt`/`control` zones.
func isManagementOrControlZone18793(zoneName string, zone *ZoneConfig) bool {
	if zone != nil && zone.Functional {
		return true
	}
	return zoneName == "mgmt" || zoneName == "control"
}

// isManagementOrControlDeviceMapRole18793 reports whether a device-map entry
// named in the control-plane class (fxp*/em*) actually fills a management or
// cluster-control role:
//   - NOT a RETH member (`RedundantParent != ""`) or fabric member
//     (`FabricMembers` / `LocalFabricMember`), since those require XDP on the
//     underlying physical netdev,
//   - canonical out-of-band management `fxp0`,
//   - the explicitly configured cluster `control-interface`, or
//   - an interface whose zone membership is exclusively in management/control
//     zones (for example standalone `em0` in `functional-zone management`).
//
// Any other fxp*/em* device-map target (such as mapping a data NIC to `fxp1`
// or `em1`) has no management/control role, yet the userspace dataplane still
// excludes it by name via ControlPlaneNetdevNameClass (#18740/#18793).
func isManagementOrControlDeviceMapRole18793(cfg *Config, logicalName string, dataplaneMembers map[string]bool) bool {
	canon := LinuxIfName(strings.TrimSpace(logicalName))
	if dataplaneMembers[canon] {
		return false
	}
	if canon == "fxp0" {
		return true
	}
	if cfg.Chassis.Cluster != nil {
		if ctrl := strings.TrimSpace(cfg.Chassis.Cluster.ControlInterface); ctrl != "" {
			if LinuxIfName(ctrl) == canon || LinuxIfName(LifelineBaseName(ctrl)) == canon {
				return true
			}
		}
	}
	inMgmtZone := false
	for zoneName, zone := range cfg.Security.Zones {
		if zone == nil {
			continue
		}
		for _, member := range zone.Interfaces {
			if LinuxIfName(LifelineBaseName(member)) != canon {
				continue
			}
			if !isManagementOrControlZone18793(zoneName, zone) {
				return false
			}
			inMgmtZone = true
		}
	}
	return inMgmtZone
}

// validateControlPlaneNameDataPortWarnings18793 warns when an fxp*/em*-named
// interface (or a VLAN/unit child such as em0.100) is placed in a
// non-management security zone, serves as a RETH member of a non-management
// zone or as a fabric member (fab*), or is mapped in chassis device-map
// without a management/control role (#18793).
//
// The userspace dataplane excludes fxp*/em* by name (ControlPlaneNetdevNameClass)
// from both its XDP attach set (#18740) and its ingress set, so transit across
// such a port is silently blackholed by the forward fence. Warning (rather
// than hard rejection) preserves compatibility with legacy fixtures and
// persisted configs while surfacing the silent blackhole on commit and alarms.
func validateControlPlaneNameDataPortWarnings18793(cfg *Config) []string {
	if cfg == nil {
		return nil
	}
	var warnings []string

	// Track canonical base interface names referenced in any non-management
	// security zone (used by Arm 2a to catch RETH members whose parent RETH
	// sits in a data zone).
	nonMgmtZoneBases := make(map[string][]string)

	// Arm 1: fxp*/em* interface (or VLAN/unit child) directly in a non-management security zone.
	if len(cfg.Security.Zones) > 0 {
		zoneNames := make([]string, 0, len(cfg.Security.Zones))
		for name := range cfg.Security.Zones {
			zoneNames = append(zoneNames, name)
		}
		sort.Strings(zoneNames)
		for _, zoneName := range zoneNames {
			zone := cfg.Security.Zones[zoneName]
			if zone == nil || isManagementOrControlZone18793(zoneName, zone) || len(zone.Interfaces) == 0 {
				continue
			}
			members := append([]string(nil), zone.Interfaces...)
			sort.Strings(members)
			prev := ""
			for _, member := range members {
				if member == prev {
					continue
				}
				prev = member
				if base := LinuxIfName(LifelineBaseName(member)); base != "" {
					existing := nonMgmtZoneBases[base]
					if len(existing) == 0 || existing[len(existing)-1] != zoneName {
						nonMgmtZoneBases[base] = append(existing, zoneName)
					}
				}
				class, ok := ControlPlaneNetdevNameClass(strings.TrimSpace(member))
				if !ok {
					continue
				}
				warnings = append(warnings, fmt.Sprintf(
					"security zone %q member %q matches the control-plane interface name class (%s: fxp*/em*): "+
						"the userspace dataplane excludes fxp*/em* (and their VLAN children) from both its XDP "+
						"attach set and ingress set, so transit through %q is silently dropped by the forward "+
						"fence; rename the data port (e.g. ge-*) or move management/control interfaces to "+
						"functional-zone management (#18793)",
					zoneName, member, class, member))
			}
		}
	}

	// Arm 2: RETH members in non-management zones and fabric member-interfaces
	// whose physical netdev matches ControlPlaneNetdevNameClass. Also record
	// these canonical names so Arm 3 never excuses them in device-map.
	dataplaneMembers := make(map[string]bool)
	if len(cfg.Interfaces.Interfaces) > 0 {
		ifNames := make([]string, 0, len(cfg.Interfaces.Interfaces))
		for name := range cfg.Interfaces.Interfaces {
			ifNames = append(ifNames, name)
		}
		sort.Strings(ifNames)
		for _, ifName := range ifNames {
			ifc := cfg.Interfaces.Interfaces[ifName]
			if ifc == nil {
				continue
			}
			// (a) RETH member (checked across all members regardless of NodeID).
			if rp := strings.TrimSpace(ifc.RedundantParent); rp != "" {
				memberName := strings.TrimSpace(ifc.Name)
				if memberName == "" {
					memberName = strings.TrimSpace(ifName)
				}
				dataplaneMembers[LinuxIfName(memberName)] = true
				if zones := nonMgmtZoneBases[LinuxIfName(rp)]; len(zones) > 0 {
					if class, ok := ControlPlaneNetdevNameClass(memberName); ok {
						warnings = append(warnings, fmt.Sprintf(
							"interface %q (RETH member of %q in security zone %q) matches the control-plane "+
								"interface name class (%s: fxp*/em*): the userspace dataplane excludes fxp*/em* "+
								"from both its XDP attach set and ingress set, so transit through %q is silently "+
								"dropped by the forward fence; rename the RETH member to a data-port name "+
								"(e.g. ge-*) (#18793)",
							memberName, rp, strings.Join(zones, ", "), class, memberName))
					}
				}
			}

			// (b) Fabric member-interfaces (and resolved LocalFabricMember):
			// fab* redirect requires XDP on the member parent netdev even when
			// fab0 lives in the control zone.
			if len(ifc.FabricMembers) > 0 || strings.TrimSpace(ifc.LocalFabricMember) != "" {
				members := make([]string, 0, len(ifc.FabricMembers)+1)
				for _, m := range ifc.FabricMembers {
					if trimmed := strings.TrimSpace(m); trimmed != "" {
						members = append(members, trimmed)
					}
				}
				if local := strings.TrimSpace(ifc.LocalFabricMember); local != "" {
					members = append(members, local)
				}
				sort.Strings(members)
				prev := ""
				for _, member := range members {
					if member == prev {
						continue
					}
					prev = member
					if class, ok := ControlPlaneNetdevNameClass(member); ok {
						dataplaneMembers[LinuxIfName(member)] = true
						warnings = append(warnings, fmt.Sprintf(
							"interface %q fabric member %q matches the control-plane interface name class "+
								"(%s: fxp*/em*): the userspace dataplane excludes fxp*/em* from both its XDP "+
								"attach set and ingress set, so fabric redirect on %q cannot bind XDP and "+
								"transit is dropped by the forward fence; rename the fabric member to a "+
								"data-port name (e.g. ge-*) (#18793)",
							ifName, member, class, member))
					}
				}
			}
		}
	}

	// Arm 3: chassis device-map maps a NIC to an fxp*/em* logical name without a
	// management or cluster-control role.
	if cfg.Chassis.DeviceMap != nil && len(cfg.Chassis.DeviceMap.Entries) > 0 {
		type dmCandidate struct {
			name  string
			class string
		}
		candidates := make([]dmCandidate, 0, len(cfg.Chassis.DeviceMap.Entries))
		for _, entry := range cfg.Chassis.DeviceMap.Entries {
			name := strings.TrimSpace(entry.LogicalName)
			if name == "" {
				continue
			}
			class, ok := ControlPlaneNetdevNameClass(name)
			if !ok {
				continue
			}
			if isManagementOrControlDeviceMapRole18793(cfg, name, dataplaneMembers) {
				continue
			}
			candidates = append(candidates, dmCandidate{name: name, class: class})
		}
		sort.Slice(candidates, func(i, j int) bool {
			return candidates[i].name < candidates[j].name
		})
		prev := ""
		for _, c := range candidates {
			if c.name == prev {
				continue
			}
			prev = c.name
			warnings = append(warnings, fmt.Sprintf(
				"chassis device-map interface %q matches the control-plane interface name class (%s: fxp*/em*) "+
					"without a management or cluster control-interface role: the userspace dataplane excludes "+
					"fxp*/em* from both its XDP attach set and ingress set, so transit through %q will be "+
					"silently dropped by the forward fence; use a data-port name (e.g. ge-*) for data NICs "+
					"or configure %q as a management/control interface (#18793)",
				c.name, c.class, c.name, c.name))
		}
	}

	return warnings
}
