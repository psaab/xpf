package config

import (
	"fmt"
	"net"
	"strings"
)

func validateStaticNeighborIPv4(raw string) error {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil || ip.To4() == nil {
		return fmt.Errorf("invalid IPv4 neighbor address %q", raw)
	}
	return nil
}

func validateStaticNeighborIPv6(raw string) error {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil || ip.To4() != nil {
		return fmt.Errorf("invalid IPv6 neighbor address %q", raw)
	}
	return nil
}

// ValidateStaticNeighborMAC validates a static ARP/ND MAC address (6-byte
// unicast Ethernet address; rejects zero, broadcast, and multicast MACs).
func ValidateStaticNeighborMAC(raw string) error {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hw) != 6 {
		return fmt.Errorf("invalid MAC address %q (want 6-octet Ethernet MAC, e.g. 00:11:22:33:44:55)", raw)
	}
	if hw[0]&1 != 0 {
		return fmt.Errorf("MAC address %q must be unicast (not broadcast/multicast)", raw)
	}
	allZero := true
	for _, b := range hw {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return fmt.Errorf("MAC address %q cannot be all-zero", raw)
	}
	return nil
}

// staticNeighborSchemaNode returns the config-mode schema subtree for
// `arp <ipv4> mac <mac>` (family inet) or `neighbor <ipv6> mac <mac>`
// (family inet6) under `interfaces <if> unit <u> family <af> address <cidr>`.
func staticNeighborSchemaNode(ipv6 bool) *schemaNode {
	if ipv6 {
		return &schemaNode{
			desc:             "Static IPv6 ND neighbor mapping",
			args:             1,
			placeholder:      "<ipv6-address>",
			keyValueType:     ValueIPAddress,
			keyValueDesc:     "Static IPv6 neighbor address (bare IPv6 address, no prefix length)",
			keyValueExamples: []string{"2001:db8::2"},
			keyValidator:     validateStaticNeighborIPv6,
			closedWorld:      true,
			children: map[string]*schemaNode{
				"mac": {
					desc:          "Link-layer MAC address",
					args:          1,
					placeholder:   "<mac-address>",
					valueType:     ValueIdentifier,
					valueDesc:     "6-octet unicast Ethernet MAC address",
					valueExamples: []string{"00:11:22:33:44:55"},
					validator:     ValidateStaticNeighborMAC,
					children:      nil,
				},
			},
		}
	}
	return &schemaNode{
		desc:             "Static IPv4 ARP mapping",
		args:             1,
		placeholder:      "<ipv4-address>",
		keyValueType:     ValueIPAddress,
		keyValueDesc:     "Static IPv4 neighbor address (bare IPv4 address, no prefix length)",
		keyValueExamples: []string{"10.0.1.2"},
		keyValidator:     validateStaticNeighborIPv4,
		closedWorld:      true,
		children: map[string]*schemaNode{
			"mac": {
				desc:          "Link-layer MAC address",
				args:          1,
				placeholder:   "<mac-address>",
				valueType:     ValueIdentifier,
				valueDesc:     "6-octet unicast Ethernet MAC address",
				valueExamples: []string{"00:11:22:33:44:55"},
				validator:     ValidateStaticNeighborMAC,
				children:      nil,
			},
		},
	}
}

// parseStaticNeighbors extracts static ARP (`arp <ip> mac <mac>`) for family
// "inet" and static ND (`neighbor <ip> mac <mac>`) for family "inet6" from a
// compiled interface address node (both packed flat-set and hierarchical
// brace forms) into unit.StaticNeighbors.
func parseStaticNeighbors(unit *InterfaceUnit, family string, addrNode *Node) {
	if unit == nil || addrNode == nil {
		return
	}
	kw := "arp"
	if family == "inet6" {
		kw = "neighbor"
	}
	for _, inst := range namedInstances(addrNode.FindChildren(kw)) {
		ipStr := strings.TrimSpace(inst.name)
		parsedIP := net.ParseIP(ipStr)
		if parsedIP == nil {
			continue
		}
		if family == "inet" && parsedIP.To4() == nil {
			continue
		}
		if family == "inet6" && parsedIP.To4() != nil {
			continue
		}
		macStr := ""
		// Inline packed keys: `arp <ip> mac <mac>` -> Keys=[arp, ip, mac, <mac>]
		// or `[ip, mac, <mac>]` under a bare `arp { ... }` container.
		for j := 0; j+1 < len(inst.node.Keys); j++ {
			if inst.node.Keys[j] == "mac" {
				macStr = inst.node.Keys[j+1]
			}
		}
		// Hierarchical / schema-structured child: `mac <mac>;`.
		if macNode := inst.node.FindChild("mac"); macNode != nil {
			if v := nodeVal(macNode); v != "" {
				macStr = v
			}
		}
		if err := ValidateStaticNeighborMAC(macStr); err != nil {
			continue
		}
		hw, _ := net.ParseMAC(strings.TrimSpace(macStr))
		canonicalIP := parsedIP.String()
		canonicalMAC := hw.String()
		replaced := false
		for i := range unit.StaticNeighbors {
			if unit.StaticNeighbors[i].Family == family && unit.StaticNeighbors[i].IP == canonicalIP {
				unit.StaticNeighbors[i].MAC = canonicalMAC
				replaced = true
				break
			}
		}
		if !replaced {
			unit.StaticNeighbors = append(unit.StaticNeighbors, StaticNeighborEntry{
				Family: family,
				IP:     canonicalIP,
				MAC:    canonicalMAC,
			})
		}
	}
}

// validateStaticNeighborsStrictAST enforces commit-time validation on all
// `interfaces <if> unit <u> family inet address <cidr> arp <ip> mac <mac>` and
// `family inet6 address <cidr> neighbor <ip> mac <mac>` entries (#19587).
func validateStaticNeighborsStrictAST(tree *ConfigTree) error {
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
			for _, famNode := range unit.FindChildren("family") {
				for _, famInst := range namedInstances([]*Node{famNode}) {
					fam := famInst.name
					if fam != "inet" && fam != "inet6" {
						continue
					}
					kw := "arp"
					if fam == "inet6" {
						kw = "neighbor"
					}
					for _, addrInst := range namedInstances(famInst.node.FindChildren("address")) {
						for _, nInst := range namedInstances(addrInst.node.FindChildren(kw)) {
							if fam == "inet" {
								if err := validateStaticNeighborIPv4(nInst.name); err != nil {
									return fmt.Errorf("interfaces %s unit %s family inet %s %q: %w", ifName, unitInst.name, kw, nInst.name, err)
								}
							} else {
								if err := validateStaticNeighborIPv6(nInst.name); err != nil {
									return fmt.Errorf("interfaces %s unit %s family inet6 %s %q: %w", ifName, unitInst.name, kw, nInst.name, err)
								}
							}
							macStr := ""
							for j := 0; j+1 < len(nInst.node.Keys); j++ {
								if nInst.node.Keys[j] == "mac" {
									macStr = nInst.node.Keys[j+1]
								}
							}
							if macNode := nInst.node.FindChild("mac"); macNode != nil {
								if v := nodeVal(macNode); v != "" {
									macStr = v
								}
							}
							if macStr == "" {
								return fmt.Errorf("interfaces %s unit %s family %s %s %s: missing required `mac` address", ifName, unitInst.name, fam, kw, nInst.name)
							}
							if err := ValidateStaticNeighborMAC(macStr); err != nil {
								return fmt.Errorf("interfaces %s unit %s family %s %s %s: %w", ifName, unitInst.name, fam, kw, nInst.name, err)
							}
						}
					}
				}
			}
		}
	}
	return nil
}
