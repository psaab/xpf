package config

import (
	"fmt"
	"sort"
	"strings"
)

// IsLogicalTunnelInterface reports whether name is a Junos logical-tunnel
// (`lt-*`) virtual loopback pair interface (#19587).
func IsLogicalTunnelInterface(name string) bool {
	return strings.HasPrefix(name, "lt-")
}

// parseUnitLoopbackPeer extracts `peer-unit <n>` and unit-level `encapsulation`
// from a logical unit AST node.
func parseUnitLoopbackPeer(unit *InterfaceUnit, unitNode *Node) {
	if unit == nil || unitNode == nil {
		return
	}
	if puNode := unitNode.FindChild("peer-unit"); puNode != nil {
		if v := nodeVal(puNode); v != "" {
			if n, err := parseInterfaceNumeric9899(v, 0, 16385); err == nil {
				unit.PeerUnit = int(n)
				unit.HasPeerUnit = true
			}
		}
	}
	if encNode := unitNode.FindChild("encapsulation"); encNode != nil {
		if v := nodeVal(encNode); v != "" {
			unit.Encapsulation = v
		}
	}
}

// validateLogicalTunnelPairsStrictAST rejects malformed/out-of-range raw
// `peer-unit` values on any interface unit before compilation drops them.
func validateLogicalTunnelPairsStrictAST(tree *ConfigTree) error {
	if tree == nil {
		return nil
	}
	ifacesNode := tree.FindChild("interfaces")
	if ifacesNode == nil {
		return nil
	}
	for _, iface := range ifacesNode.Children {
		ifName := iface.Name()
		if ifName == "" {
			continue
		}
		for _, unitInst := range interfaceUnitsOf(iface) {
			unit := unitInst.node
			if body := packedBody(unit, refInterfaceUnit.resolve()); body != nil {
				unit = body
			}
			for _, puNode := range unit.FindChildren("peer-unit") {
				v := nodeVal(puNode)
				if _, err := parseInterfaceNumeric9899(v, 0, 16385); err != nil {
					return fmt.Errorf("interfaces %s unit %s: invalid peer-unit %q: %w", ifName, unitInst.name, v, err)
				}
			}
		}
	}
	return nil
}

// validateLogicalTunnelPairsStrict enforces commit-time reciprocity, pairing,
// Ethernet-only encapsulation, matching peer encapsulations, and non-self-
// pairing invariants on `interfaces lt-* unit <x> peer-unit <y>` (#19587).
func validateLogicalTunnelPairsStrict(cfg *Config) error {
	if cfg == nil || len(cfg.Interfaces.Interfaces) == 0 {
		return nil
	}
	ifNames := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		ifNames = append(ifNames, name)
	}
	sort.Strings(ifNames)
	for _, ifName := range ifNames {
		iface := cfg.Interfaces.Interfaces[ifName]
		if iface == nil || len(iface.Units) == 0 {
			continue
		}
		unitNums := make([]int, 0, len(iface.Units))
		for u := range iface.Units {
			unitNums = append(unitNums, u)
		}
		sort.Ints(unitNums)
		isLT := IsLogicalTunnelInterface(ifName)
		for _, uNum := range unitNums {
			unit := iface.Units[uNum]
			if unit == nil {
				continue
			}
			if !unit.HasPeerUnit {
				if isLT {
					return fmt.Errorf(
						"interfaces %s unit %d: logical-tunnel (lt-*) unit requires `peer-unit <n>`",
						ifName, uNum,
					)
				}
				if unit.Encapsulation != "" && unit.Encapsulation != "ethernet" {
					return fmt.Errorf(
						"interfaces %s unit %d: unsupported unit-level encapsulation %q on non-logical-tunnel interface (only `ethernet` is supported) (#20329)",
						ifName, uNum, unit.Encapsulation,
					)
				}
				continue
			}
			if !isLT {
				return fmt.Errorf(
					"interfaces %s unit %d: peer-unit is only supported on logical-tunnel (lt-*) interfaces",
					ifName, uNum,
				)
			}
			if unit.Encapsulation != "" && unit.Encapsulation != "ethernet" {
				return fmt.Errorf(
					"interfaces %s unit %d: unsupported encapsulation %q on logical-tunnel (lt-*) interface (only `ethernet` is supported)",
					ifName, uNum, unit.Encapsulation,
				)
			}
			if unit.PeerUnit == uNum {
				return fmt.Errorf(
					"interfaces %s unit %d: peer-unit %d cannot reference itself",
					ifName, uNum, unit.PeerUnit,
				)
			}
			peer := iface.Units[unit.PeerUnit]
			if peer == nil {
				return fmt.Errorf(
					"interfaces %s unit %d: peer-unit %d is not defined on %s",
					ifName, uNum, unit.PeerUnit, ifName,
				)
			}
			if !peer.HasPeerUnit || peer.PeerUnit != uNum {
				return fmt.Errorf(
					"interfaces %s unit %d: peer-unit %d does not reciprocally configure peer-unit %d",
					ifName, uNum, unit.PeerUnit, uNum,
				)
			}
			normEncap := func(e string) string {
				if e == "" {
					return "ethernet"
				}
				return e
			}
			if normEncap(unit.Encapsulation) != normEncap(peer.Encapsulation) {
				return fmt.Errorf(
					"interfaces %s unit %d and peer-unit %d have mismatched encapsulations (%q vs %q)",
					ifName, uNum, unit.PeerUnit, unit.Encapsulation, peer.Encapsulation,
				)
			}
		}
	}
	return nil
}
