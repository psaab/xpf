package config

import (
	"fmt"
	"sort"
	"strings"
)

// IsRethDHCPClientInterface reports whether ifName/ifc is a redundant-ethernet
// interface (nominal `reth*`, carrying a positive `redundancy-group`, or
// structurally named by member ports via `gigether-options redundant-parent`,
// #19437). Bondless RETHs have no kernel netdev, so starting a DHCP/DHCPv6
// client on the logical RETH name spins forever on ENODEV (#19358).
func IsRethDHCPClientInterface(cfg *Config, ifName string, ifc *InterfaceConfig) bool {
	if ifc == nil {
		return false
	}
	return strings.HasPrefix(ifName, "reth") ||
		ifc.RedundancyGroup > 0 ||
		(cfg != nil && cfg.HasRedundantMembers(ifName))
}

// validateRethDHCPClientStrict rejects `family inet dhcp`, `family inet6
// dhcpv6`, and `family inet6 dhcpv6-client` on redundant-ethernet interfaces
// at commit / commit-check (#19358).
//
// xpf uses bondless RETHs: no `rethN` kernel netdev exists (ClearRethInterfaces
// deletes legacy bonds and interface compilation projects RETH config onto the
// physical member port), and the DHCP client manager has no HA RG-mastership
// gating or shared active/standby client identity for RETHs. Accepting DHCP or
// DHCPv6 clients on a RETH unit caused buildDHCPClientSpecs to launch clients
// on the nonexistent logical name (`reth0` / `reth0.50`), spinning forever on
// ENODEV while nothing reported the failure.
//
// Strict on commit / commit-check (hard reject so the unsupported combination
// is operator-visible immediately); downgraded to a warning on tolerant load /
// peer-sync paths via opts.lenientRethDHCPClient (#1960 no-brick), where
// buildDHCPClientSpecs skips RETH units defensively with a log warning.
func validateRethDHCPClientStrict(cfg *Config) error {
	if cfg == nil || len(cfg.Interfaces.Interfaces) == 0 {
		return nil
	}
	names := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		ifc, ok := LookupInterface(cfg, name)
		if !ok || !IsRethDHCPClientInterface(cfg, name, ifc) {
			continue
		}
		unitNums := make([]int, 0, len(ifc.Units))
		RangeUnits(ifc, func(unitNum int, _ *InterfaceUnit) {
			unitNums = append(unitNums, unitNum)
		})
		sort.Ints(unitNums)
		for _, unitNum := range unitNums {
			unit := ifc.Units[unitNum]
			var stanzas []string
			if unit.DHCP || unit.DHCPOptions != nil {
				stanzas = append(stanzas, "`family inet dhcp`")
			}
			if unit.DHCPv6Client != nil {
				stanzas = append(stanzas, "`family inet6 dhcpv6-client`")
			} else if unit.DHCPv6 {
				stanzas = append(stanzas, "`family inet6 dhcpv6`")
			}
			if len(stanzas) == 0 {
				continue
			}
			return fmt.Errorf(
				"interface %q unit %d configures %s on a redundant-ethernet "+
					"interface; xpf uses bondless RETHs (no kernel %q netdev "+
					"exists) and does not support HA RG-gated DHCP/DHCPv6 "+
					"clients on RETH units — configure static addresses on %q "+
					"or move the DHCP client to a non-RETH interface",
				name, unitNum, strings.Join(stanzas, " and "), name, name)
		}
	}
	return nil
}
