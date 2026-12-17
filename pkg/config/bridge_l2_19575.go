package config

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

const (
	maxBridgeMacTableSize19575 = 24576
	minBridgeMacAgingSec19575  = 10
	maxBridgeMacAgingSec19575  = 1000000
)

// BridgeStaticMACEntry defines a configured static MAC pinned to a bridge-domain member (#19575).
type BridgeStaticMACEntry struct {
	MAC       string `json:"mac"`
	Interface string `json:"interface"`
	VlanID    int    `json:"vlan_id,omitempty"`
}

// compileBridgeDomainOptions19575 compiles extended bridge-domain properties
// (`bridge-options`, `bvi-mac`, `filter input|output`, `vlan-id`) into bd.
func compileBridgeDomainOptions19575(bdLeaves *Node, bd *BridgeDomainConfig, lenient bool, warnings *[]string) error {
	if bdLeaves == nil || bd == nil {
		return nil
	}
	if err := compileBridgeDomainVlanAndFilters19575(bdLeaves, bd, lenient, warnings); err != nil {
		return err
	}
	for _, optNode := range bdLeaves.FindChildren("bridge-options") {
		if err := compileBridgeOptionsNode19575(optNode, bd, lenient, warnings); err != nil {
			return err
		}
	}
	if err := compileBridgeDomainVXLAN19576(bdLeaves, bd, lenient, warnings); err != nil {
		return err
	}
	return nil
}

func compileBridgeDomainVlanAndFilters19575(bdLeaves *Node, bd *BridgeDomainConfig, lenient bool, warnings *[]string) error {
	for _, vidNode := range bdLeaves.FindChildren("vlan-id") {
		v := nodeVal(vidNode)
		if v == "" || v == "none" || v == "all" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 4094 {
			if err := recordOrRejectBridgeOpt19575(fmt.Sprintf("bridge-domain %s: invalid vlan-id %q (must be 1-4094)", bd.Name, v), lenient, warnings); err != nil {
				return err
			}
			continue
		}
		bd.VlanIDs = append(bd.VlanIDs, n)
	}
	for _, macNode := range bdLeaves.FindChildren("bvi-mac") {
		if v := strings.TrimSpace(nodeVal(macNode)); v != "" {
			bd.BviMAC = v
		}
	}
	for _, inNode := range bdLeaves.FindChildren("input-filter") {
		if v := nodeVal(inNode); v != "" {
			bd.FilterInput = v
		}
	}
	for _, outNode := range bdLeaves.FindChildren("output-filter") {
		if v := nodeVal(outNode); v != "" {
			bd.FilterOutput = v
		}
	}
	return nil
}

func compileBridgeOptionsNode19575(optNode *Node, bd *BridgeDomainConfig, lenient bool, warnings *[]string) error {
	if len(optNode.Keys) >= 2 {
		optKey := optNode.Keys[1]
		if optKey == "mac-table-aging-time" && len(optNode.Keys) >= 3 {
			if err := applyMacAgingOpt19575(bd, optNode.Keys[2], lenient, warnings); err != nil {
				return err
			}
		} else if optKey == "mac-table-size" && len(optNode.Keys) >= 3 {
			if err := applyMacTableSizeOpt19575(bd, optNode.Keys[2], lenient, warnings); err != nil {
				return err
			}
		} else if optKey == "static-mac" {
			if entry, errMsg, ok := parseStaticMacNode19575(&Node{Keys: optNode.Keys[1:], Children: optNode.Children}); ok {
				bd.StaticMACs = append(bd.StaticMACs, entry)
			} else if errMsg != "" {
				bd.invalidBridgeOptions = append(bd.invalidBridgeOptions, errMsg)
			}
		}
	}
	for _, ageNode := range optNode.FindChildren("mac-table-aging-time") {
		if v := nodeVal(ageNode); v != "" {
			if err := applyMacAgingOpt19575(bd, v, lenient, warnings); err != nil {
				return err
			}
		}
	}
	for _, szNode := range optNode.FindChildren("mac-table-size") {
		if v := nodeVal(szNode); v != "" {
			if err := applyMacTableSizeOpt19575(bd, v, lenient, warnings); err != nil {
				return err
			}
		}
	}
	for _, smNode := range optNode.FindChildren("static-mac") {
		if entry, errMsg, ok := parseStaticMacNode19575(smNode); ok {
			bd.StaticMACs = append(bd.StaticMACs, entry)
		} else if errMsg != "" {
			bd.invalidBridgeOptions = append(bd.invalidBridgeOptions, errMsg)
		}
	}
	return nil
}

func applyMacAgingOpt19575(bd *BridgeDomainConfig, raw string, lenient bool, warnings *[]string) error {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return recordOrRejectBridgeOpt19575(
			fmt.Sprintf("bridge-domain %s: invalid mac-table-aging-time %q", bd.Name, raw),
			lenient, warnings,
		)
	}
	bd.MacAgingSeconds = n
	bd.macAgingExplicit = true
	return nil
}

func applyMacTableSizeOpt19575(bd *BridgeDomainConfig, raw string, lenient bool, warnings *[]string) error {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return recordOrRejectBridgeOpt19575(
			fmt.Sprintf("bridge-domain %s: invalid mac-table-size %q", bd.Name, raw),
			lenient, warnings,
		)
	}
	bd.MacTableSize = n
	bd.macTableSizeExplicit = true
	return nil
}

func recordOrRejectBridgeOpt19575(msg string, lenient bool, warnings *[]string) error {
	if lenient {
		if warnings != nil {
			*warnings = append(*warnings, msg+" (ignored)")
		}
		return nil
	}
	return fmt.Errorf("%s", msg)
}

func parseStaticMacNode19575(n *Node) (BridgeStaticMACEntry, string, bool) {
	if n == nil {
		return BridgeStaticMACEntry{}, "", false
	}
	var entry BridgeStaticMACEntry
	var invalidMsg string
	if len(n.Keys) >= 2 {
		entry.MAC = n.Keys[1]
		for i := 2; i+1 < len(n.Keys); i++ {
			k := n.Keys[i]
			if k == "interface" {
				entry.Interface = n.Keys[i+1]
				i++
			} else if k == "vlan-id" {
				if v, err := strconv.Atoi(n.Keys[i+1]); err == nil && v >= 1 && v <= 4094 {
					entry.VlanID = v
				} else {
					invalidMsg = fmt.Sprintf("static-mac %q has invalid vlan-id %q (must be 1-4094)", entry.MAC, n.Keys[i+1])
				}
				i++
			}
		}
	}
	var staticMacSchema *schemaNode
	if schemaBridgeDomains != nil && schemaBridgeDomains.wildcard != nil {
		if bo := schemaBridgeDomains.wildcard.children["bridge-options"]; bo != nil {
			staticMacSchema = bo.children["static-mac"]
		}
	}
	children := n.Children
	if staticMacSchema != nil {
		children = hoistAndSplitRun8939(children, staticMacSchema)
	}
	for _, c := range children {
		if c == nil {
			continue
		}
		switch c.Name() {
		case "interface":
			if v := nodeVal(c); v != "" {
				entry.Interface = v
			}
		case "vlan-id":
			raw := nodeVal(c)
			if v, err := strconv.Atoi(raw); err == nil && v >= 1 && v <= 4094 {
				entry.VlanID = v
			} else {
				invalidMsg = fmt.Sprintf("static-mac %q has invalid vlan-id %q (must be 1-4094)", entry.MAC, raw)
			}
		default:
			if entry.MAC == "" && len(c.Keys) >= 1 {
				return parseStaticMacNode19575(&Node{
					Keys:     append([]string{"static-mac"}, c.Keys...),
					Children: c.Children,
				})
			}
		}
	}
	if invalidMsg != "" {
		return BridgeStaticMACEntry{}, invalidMsg, false
	}
	if entry.MAC == "" {
		return BridgeStaticMACEntry{}, "static-mac missing MAC address", false
	}
	return entry, "", true
}

// compileInterfaceL2Family19575 compiles `family bridge` / `family ethernet-switching`
// statements on an InterfaceUnit (#19575). Invalid values are recorded on
// `unit.InvalidBridgeOptions` for strict validation instead of being silently dropped.
func compileInterfaceL2Family19575(afNode *Node, unit *InterfaceUnit) {
	if afNode == nil || unit == nil {
		return
	}
	unit.FamilyBridge = true
	compileInterfaceL2InlineKeys19575(afNode, unit)
	for _, child := range afNode.Children {
		if child != nil {
			compileInterfaceL2Child19575(child, unit)
		}
	}
}

func compileInterfaceL2InlineKeys19575(afNode *Node, unit *InterfaceUnit) {
	start := 1
	if afNode.Name() == "family" && len(afNode.Keys) > 1 {
		start = 2
	}
	for i := start; i < len(afNode.Keys); i++ {
		tok := afNode.Keys[i]
		if (tok == "interface-mode" || tok == "port-mode") && i+1 < len(afNode.Keys) {
			unit.BridgeMode = afNode.Keys[i+1]
			i++
		} else if tok == "native-vlan-id" && i+1 < len(afNode.Keys) {
			parseBridgeVlanInto19575(afNode.Keys[i+1], "native-vlan-id", unit, func(v int) {
				unit.BridgeNativeVLAN = v
			})
			i++
		} else if tok == "vlan-id" && i+1 < len(afNode.Keys) {
			parseBridgeVlanInto19575(afNode.Keys[i+1], "vlan-id", unit, func(v int) {
				unit.BridgeVLANMembers = appendUniqueInt19575(unit.BridgeVLANMembers, v)
			})
			i++
		} else if tok == "vlan-id-list" && i+1 < len(afNode.Keys) {
			i = parseInlineBridgeVlanList19575(afNode.Keys, i+1, "vlan-id-list", unit)
		} else if tok == "vlan" && i+2 < len(afNode.Keys) && afNode.Keys[i+1] == "members" {
			i = parseInlineBridgeVlanList19575(afNode.Keys, i+2, "vlan members", unit)
		} else if tok == "vlan-rewrite" && i+1 < len(afNode.Keys) {
			act := afNode.Keys[i+1]
			if act == "pop" {
				unit.L2VlanRewriteAction = "pop"
				i++
			} else if act == "push" || act == "swap" {
				unit.L2VlanRewriteAction = act
				if i+2 < len(afNode.Keys) {
					parseBridgeVlanInto19575(afNode.Keys[i+2], "vlan-rewrite "+act, unit, func(v int) {
						unit.L2VlanRewriteVID = v
					})
					i += 2
				} else {
					unit.invalidBridgeOptions = append(unit.invalidBridgeOptions,
						fmt.Sprintf("vlan-rewrite %s requires a VLAN ID (1-4094)", act))
					i++
				}
			}
		} else if tok == "filter" && i+2 < len(afNode.Keys) {
			dir := afNode.Keys[i+1]
			if dir == "input" {
				unit.FilterInputBridge = afNode.Keys[i+2]
				i += 2
			} else if dir == "output" {
				unit.FilterOutputBridge = afNode.Keys[i+2]
				i += 2
			}
		}
	}
}

func parseInlineBridgeVlanList19575(keys []string, start int, field string, unit *InterfaceUnit) int {
	i := start
	for j := start; j < len(keys); j++ {
		raw := keys[j]
		if raw == "[" || raw == "]" {
			i = j
			continue
		}
		if isL2InterfaceKeyword19575(raw) {
			break
		}
		parseBridgeVlanInto19575(raw, field, unit, func(v int) {
			unit.BridgeVLANMembers = appendUniqueInt19575(unit.BridgeVLANMembers, v)
		})
		i = j
	}
	return i
}

func isL2InterfaceKeyword19575(tok string) bool {
	switch tok {
	case "interface-mode", "port-mode", "native-vlan-id", "vlan-id", "vlan-id-list", "vlan", "filter", "vlan-rewrite":
		return true
	}
	return false
}

func compileInterfaceL2Child19575(child *Node, unit *InterfaceUnit) {
	switch child.Name() {
	case "interface-mode", "port-mode":
		if v := nodeVal(child); v != "" {
			unit.BridgeMode = v
		}
	case "native-vlan-id":
		parseBridgeVlanInto19575(nodeVal(child), "native-vlan-id", unit, func(v int) {
			unit.BridgeNativeVLAN = v
		})
	case "vlan-id":
		parseBridgeVlanInto19575(nodeVal(child), "vlan-id", unit, func(v int) {
			unit.BridgeVLANMembers = appendUniqueInt19575(unit.BridgeVLANMembers, v)
		})
	case "vlan-id-list":
		for _, tok := range multiLeafAuthoredValues(child) {
			parseBridgeVlanInto19575(tok, "vlan-id-list", unit, func(v int) {
				unit.BridgeVLANMembers = appendUniqueInt19575(unit.BridgeVLANMembers, v)
			})
		}
	case "vlan":
		for _, mem := range child.FindChildren("members") {
			for _, tok := range multiLeafAuthoredValues(mem) {
				parseBridgeVlanInto19575(tok, "vlan members", unit, func(v int) {
					unit.BridgeVLANMembers = appendUniqueInt19575(unit.BridgeVLANMembers, v)
				})
			}
		}
		if len(child.Keys) >= 3 && child.Keys[1] == "members" {
			for _, tok := range child.Keys[2:] {
				parseBridgeVlanInto19575(tok, "vlan members", unit, func(v int) {
					unit.BridgeVLANMembers = appendUniqueInt19575(unit.BridgeVLANMembers, v)
				})
			}
		}
	case "filter":
		for _, inNode := range child.FindChildren("input") {
			if v := nodeVal(inNode); v != "" {
				unit.FilterInputBridge = v
			}
		}
		for _, outNode := range child.FindChildren("output") {
			if v := nodeVal(outNode); v != "" {
				unit.FilterOutputBridge = v
			}
		}
		if len(child.Keys) >= 3 {
			dir := child.Keys[1]
			if dir == "input" {
				unit.FilterInputBridge = child.Keys[2]
			} else if dir == "output" {
				unit.FilterOutputBridge = child.Keys[2]
			}
		}
	case "vlan-rewrite":
		compileInterfaceL2VlanRewrite19575(child, unit)
	}
}

func compileInterfaceL2VlanRewrite19575(child *Node, unit *InterfaceUnit) {
	for _, sub := range child.Children {
		if sub == nil {
			continue
		}
		switch sub.Name() {
		case "pop":
			unit.L2VlanRewriteAction = "pop"
		case "push", "swap":
			unit.L2VlanRewriteAction = sub.Name()
			parseBridgeVlanInto19575(nodeVal(sub), "vlan-rewrite "+sub.Name(), unit, func(v int) {
				unit.L2VlanRewriteVID = v
			})
		}
	}
	if len(child.Keys) >= 2 {
		act := child.Keys[1]
		if act == "pop" {
			unit.L2VlanRewriteAction = "pop"
		} else if act == "push" || act == "swap" {
			unit.L2VlanRewriteAction = act
			if len(child.Keys) >= 3 {
				parseBridgeVlanInto19575(child.Keys[2], "vlan-rewrite "+act, unit, func(v int) {
					unit.L2VlanRewriteVID = v
				})
			} else {
				unit.invalidBridgeOptions = append(unit.invalidBridgeOptions,
					fmt.Sprintf("vlan-rewrite %s requires a VLAN ID (1-4094)", act))
			}
		}
	}
}

func parseBridgeVlanInto19575(raw, field string, unit *InterfaceUnit, assign func(int)) {
	v, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || v < 1 || v > 4094 {
		unit.invalidBridgeOptions = append(unit.invalidBridgeOptions,
			fmt.Sprintf("invalid %s %q (must be 1-4094)", field, raw))
		return
	}
	assign(v)
}

func appendUniqueInt19575(slice []int, v int) []int {
	for _, existing := range slice {
		if existing == v {
			return slice
		}
	}
	return append(slice, v)
}

// isBridgeFirewallFamily19575 reports whether a firewall family token is L2 bridge/ethernet-switching.
func isBridgeFirewallFamily19575(family string) bool {
	return family == "bridge" || family == "ethernet-switching"
}

// compileFilterFromL2_19575 handles L2-specific `from` match leaves when compiling
// `firewall family bridge` / `family ethernet-switching` terms. Returns true if the
// leaf name is a valid L2 match key; invalid VALUES are recorded in `term.UnknownFrom`
// so strict validation rejects them fail-closed instead of silently falling open.
func compileFilterFromL2_19575(child *Node, term *FirewallFilterTerm, family string) bool {
	if child == nil || term == nil || !isBridgeFirewallFamily19575(family) {
		return false
	}
	switch child.Name() {
	case "source-mac-address":
		return compileL2MACMatchList19575(child, term, &term.SourceMACs)
	case "destination-mac-address":
		return compileL2MACMatchList19575(child, term, &term.DestMACs)
	case "ether-type":
		vals := firewallMatchValues(child)
		if len(vals) == 0 {
			term.ValuelessFrom = append(term.ValuelessFrom, child.Name())
			return true
		}
		for _, v := range vals {
			if !isValidL2EtherType19575(v) {
				term.UnknownFrom = append(term.UnknownFrom, fmt.Sprintf("ether-type %q", v))
				continue
			}
			term.EtherTypes = append(term.EtherTypes, v)
		}
		return true
	case "vlan-id", "outer-vlan-id":
		return compileL2IntRangeList19575(child, term, 1, 4094, &term.VlanIDs)
	case "inner-vlan-id":
		return compileL2IntRangeList19575(child, term, 1, 4094, &term.InnerVlanIDs)
	case "dot1p", "vlan-pcp", "user-priority":
		return compileL2IntRangeList19575(child, term, 0, 7, &term.VlanPCPs)
	default:
		return false
	}
}

func compileL2MACMatchList19575(child *Node, term *FirewallFilterTerm, dst *[]string) bool {
	vals := firewallMatchValues(child)
	if len(vals) == 0 {
		term.ValuelessFrom = append(term.ValuelessFrom, child.Name())
		return true
	}
	for _, v := range vals {
		if !isValidL2MACSpec19575(v) {
			term.UnknownFrom = append(term.UnknownFrom, fmt.Sprintf("%s %q", child.Name(), v))
			continue
		}
		*dst = append(*dst, v)
	}
	return true
}

func compileL2IntRangeList19575(child *Node, term *FirewallFilterTerm, lo, hi int, dst *[]int) bool {
	vals := firewallMatchValues(child)
	if len(vals) == 0 {
		term.ValuelessFrom = append(term.ValuelessFrom, child.Name())
		return true
	}
	for _, v := range vals {
		n, err := strconv.Atoi(v)
		if err != nil || n < lo || n > hi {
			term.UnknownFrom = append(term.UnknownFrom, fmt.Sprintf("%s %q (must be %d-%d)", child.Name(), v, lo, hi))
			continue
		}
		*dst = appendUniqueInt19575(*dst, n)
	}
	return true
}

func isValidUnicastMAC19575(raw string) bool {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hw) != 6 {
		return false
	}
	if hw[0]&0x01 != 0 {
		return false // multicast / broadcast
	}
	for _, b := range hw {
		if b != 0 {
			return true
		}
	}
	return false // all-zero MAC
}

func isValidL2MACSpec19575(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	addrPart, maskPart, hasMask := strings.Cut(s, "/")
	hw, err := net.ParseMAC(strings.TrimSpace(addrPart))
	if err != nil || len(hw) != 6 {
		return false
	}
	if !hasMask {
		return true
	}
	maskPart = strings.TrimSpace(maskPart)
	if mhw, err := net.ParseMAC(maskPart); err == nil && len(mhw) == 6 {
		return true
	}
	plen, err := strconv.Atoi(maskPart)
	return err == nil && plen >= 0 && plen <= 48
}

func isValidL2EtherType19575(raw string) bool {
	t := strings.ToLower(strings.TrimSpace(raw))
	switch t {
	case "ipv4", "ip", "inet", "arp", "rarp", "vlan", "802.1q", "dot1q",
		"ipv6", "inet6", "mpls", "mpls-unicast", "mpls-multicast",
		"lldp", "qinq", "802.1ad", "lacp", "slow-protocols", "eapol", "802.1x":
		return true
	}
	if hexStr, ok := strings.CutPrefix(t, "0x"); ok {
		v, err := strconv.ParseUint(hexStr, 16, 16)
		return err == nil && v <= 0xFFFF
	}
	v, err := strconv.ParseUint(t, 10, 16)
	return err == nil && v <= 0xFFFF
}

// validateBridgeDomainL2OptionsStrict19575 validates bridge-domain L2 options
// (`bvi-mac`, `mac-table-aging-time`, `mac-table-size`, `static-mac`) and
// `interfaces <if> unit <n> family bridge|ethernet-switching` options fail-closed (#19575).
func validateBridgeDomainL2OptionsStrict19575(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	for _, bd := range cfg.BridgeDomains {
		if bd == nil {
			continue
		}
		if err := validateOneBridgeDomainOptions19575(cfg, bd); err != nil {
			return err
		}
	}
	if err := validateVXLANEVPNStrict19576(cfg); err != nil {
		return err
	}
	if cfg.Interfaces.Interfaces == nil {
		return nil
	}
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
		unitNums := make([]int, 0, len(ifc.Units))
		for n := range ifc.Units {
			unitNums = append(unitNums, n)
		}
		sort.Ints(unitNums)
		for _, num := range unitNums {
			if err := validateInterfaceL2Unit19575(ifName, num, ifc.Units[num]); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateOneBridgeDomainOptions19575(cfg *Config, bd *BridgeDomainConfig) error {
	if len(bd.invalidBridgeOptions) > 0 {
		return fmt.Errorf("bridge-domain %s: %s", bd.Name, bd.invalidBridgeOptions[0])
	}
	if bd.BviMAC != "" && !isValidUnicastMAC19575(bd.BviMAC) {
		return fmt.Errorf("bridge-domain %s: invalid bvi-mac %q (must be a non-zero unicast MAC address)", bd.Name, bd.BviMAC)
	}
	if bd.BviMAC != "" && IsVRRPVirtualMAC(bd.BviMAC) {
		return fmt.Errorf("bridge-domain %s: bvi-mac %q is inside the reserved RFC VRRP virtual MAC range (00:00:5e:00:01:xx / 00:00:5e:00:02:xx) (#20934)", bd.Name, bd.BviMAC)
	}
	if bd.VXLAN != nil && bd.RoutingInterface != "" && cfg.irbHasVRRP20934(bd.RoutingInterface) {
		return fmt.Errorf("bridge-domain %s: VRRP on VXLAN bridge-domain routing-interface %s is not supported (#20934)", bd.Name, bd.RoutingInterface)
	}
	if bd.macAgingExplicit && (bd.MacAgingSeconds < minBridgeMacAgingSec19575 || bd.MacAgingSeconds > maxBridgeMacAgingSec19575) {
		return fmt.Errorf("bridge-domain %s: mac-table-aging-time %d out of range (%d-%d seconds)",
			bd.Name, bd.MacAgingSeconds, minBridgeMacAgingSec19575, maxBridgeMacAgingSec19575)
	}
	if bd.macTableSizeExplicit && (bd.MacTableSize < 1 || bd.MacTableSize > maxBridgeMacTableSize19575) {
		return fmt.Errorf("bridge-domain %s: mac-table-size %d out of range (1-%d)",
			bd.Name, bd.MacTableSize, maxBridgeMacTableSize19575)
	}
	if len(bd.StaticMACs) == 0 {
		return nil
	}
	memberVLANs := bridgeDomainConfiguredMemberVLANs19575(cfg, bd)
	bdVlanSet := make(map[int]bool, len(bd.VlanIDs))
	for _, v := range bd.VlanIDs {
		bdVlanSet[v] = true
	}
	for _, sm := range bd.StaticMACs {
		if !isValidUnicastMAC19575(sm.MAC) {
			return fmt.Errorf("bridge-domain %s: static-mac %q is not a valid non-zero unicast MAC address", bd.Name, sm.MAC)
		}
		if sm.Interface == "" {
			return fmt.Errorf("bridge-domain %s: static-mac %q requires a target member interface", bd.Name, sm.MAC)
		}
		vset, isMember := memberVLANs[sm.Interface]
		if !isMember {
			return fmt.Errorf("bridge-domain %s: static-mac %q references interface %q which is not a member of this bridge domain",
				bd.Name, sm.MAC, sm.Interface)
		}
		if sm.VlanID != 0 {
			if sm.VlanID < 1 || sm.VlanID > 4094 {
				return fmt.Errorf("bridge-domain %s: static-mac %q has invalid vlan-id %d (must be 1-4094)", bd.Name, sm.MAC, sm.VlanID)
			}
			if len(bdVlanSet) > 0 && !bdVlanSet[sm.VlanID] {
				return fmt.Errorf("bridge-domain %s: static-mac %q vlan-id %d is not in bridge-domain vlan-id-list", bd.Name, sm.MAC, sm.VlanID)
			}
			// Mirror Rust compile_bd_static_macs (#19657): tagged/trunk members must
			// carry sm.VlanID on the same effective member row; untagged/access
			// members (effective wire VLAN 0) accept any domain VLAN.
			if !vset[sm.VlanID] && !vset[0] {
				return fmt.Errorf("bridge-domain %s: static-mac %q vlan-id %d is not carried by member interface %q",
					bd.Name, sm.MAC, sm.VlanID, sm.Interface)
			}
		}
	}
	return nil
}

func bridgeDomainConfiguredMemberVLANs19575(cfg *Config, bd *BridgeDomainConfig) map[string]map[int]bool {
	memberVLANs := make(map[string]map[int]bool, len(bd.Members))
	addTuple := func(ref string, vid int) {
		if ref == "" {
			return
		}
		vset := memberVLANs[ref]
		if vset == nil {
			vset = make(map[int]bool)
			memberVLANs[ref] = vset
		}
		if vid > 0 && vset[0] {
			delete(vset, 0)
		}
		if vid == 0 && len(vset) > 0 && !vset[0] {
			return
		}
		vset[vid] = true
	}
	lookupUnit := func(ref string) *InterfaceUnit {
		if cfg.Interfaces.Interfaces == nil {
			return nil
		}
		base, unitStr, ok := strings.Cut(ref, ".")
		unitNum := 0
		if ok {
			n, err := strconv.Atoi(unitStr)
			if err != nil {
				return nil
			}
			unitNum = n
		}
		ifc := cfg.Interfaces.Interfaces[base]
		if ifc == nil || ifc.Units == nil {
			return nil
		}
		return ifc.Units[unitNum]
	}

	for _, m := range bd.Members {
		if m == "" {
			continue
		}
		u := lookupUnit(m)
		if u != nil && u.FamilyBridge && u.BridgeMode == "access" {
			addTuple(m, 0)
		} else if u != nil && u.VlanID > 0 {
			addTuple(m, u.VlanID)
		} else {
			addTuple(m, 0)
		}
	}
	if cfg.Interfaces.Interfaces == nil || len(bd.VlanIDs) == 0 {
		return memberVLANs
	}
	bdVlanSet := make(map[int]bool, len(bd.VlanIDs))
	for _, v := range bd.VlanIDs {
		bdVlanSet[v] = true
	}
	for ifName, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		for num, u := range ifc.Units {
			if u == nil || !u.FamilyBridge {
				continue
			}
			ref := fmt.Sprintf("%s.%d", ifName, num)
			for _, vid := range u.BridgeVLANMembers {
				if !bdVlanSet[vid] {
					continue
				}
				if u.BridgeMode == "access" {
					addTuple(ref, 0)
				} else {
					addTuple(ref, vid)
				}
			}
		}
	}
	return memberVLANs
}

func validateInterfaceL2Unit19575(ifName string, unitNum int, u *InterfaceUnit) error {
	if u == nil || !u.FamilyBridge {
		return nil
	}
	if len(u.invalidBridgeOptions) > 0 {
		return fmt.Errorf("interface %s unit %d family bridge: %s", ifName, unitNum, u.invalidBridgeOptions[0])
	}
	if u.BridgeMode != "" && u.BridgeMode != "access" && u.BridgeMode != "trunk" {
		return fmt.Errorf("interface %s unit %d family bridge: invalid interface-mode %q (must be \"access\" or \"trunk\")",
			ifName, unitNum, u.BridgeMode)
	}
	if u.BridgeMode == "access" {
		if len(u.BridgeVLANMembers) > 1 {
			return fmt.Errorf("interface %s unit %d family bridge: access mode cannot have multiple VLAN members (%d configured)",
				ifName, unitNum, len(u.BridgeVLANMembers))
		}
		if u.BridgeNativeVLAN != 0 {
			return fmt.Errorf("interface %s unit %d family bridge: native-vlan-id is only valid in trunk mode",
				ifName, unitNum)
		}
	}
	if (u.L2VlanRewriteAction == "push" || u.L2VlanRewriteAction == "swap") && (u.L2VlanRewriteVID < 1 || u.L2VlanRewriteVID > 4094) {
		return fmt.Errorf("interface %s unit %d family bridge: vlan-rewrite %s requires a valid VLAN ID (1-4094)",
			ifName, unitNum, u.L2VlanRewriteAction)
	}
	return nil
}

// irbHasVRRP20934 reports whether routingRef (e.g. "irb.100") has any
// configured VRRP group (#20934).
func (c *Config) irbHasVRRP20934(routingRef string) bool {
	if c == nil || c.Interfaces.Interfaces == nil {
		return false
	}
	base, unitStr, ok := strings.Cut(routingRef, ".")
	if !ok {
		return false
	}
	unitNum, err := strconv.Atoi(unitStr)
	if err != nil {
		return false
	}
	ifc := c.Interfaces.Interfaces[base]
	if ifc == nil || ifc.Disable {
		return false
	}
	u := ifc.Units[unitNum]
	if u == nil || u.Disable {
		return false
	}
	return len(u.VRRPGroups) > 0
}

// BridgeDomainForIRB returns the bridge domain whose routing-interface matches
// irbRef (e.g. "irb.100"), or nil if none (#20934).
func (c *Config) BridgeDomainForIRB(irbRef string) *BridgeDomainConfig {
	if c == nil || irbRef == "" {
		return nil
	}
	for _, bd := range c.BridgeDomains {
		if bd != nil && bd.RoutingInterface == irbRef {
			return bd
		}
	}
	return nil
}

// BridgeDomainEnabledMemberUnits returns sorted enabled member unit refs
// belonging to bd (explicit `bridge-domains <bd> interface` plus `family bridge`
// units intersecting `bd.VlanIDs`) (#20934).
func (c *Config) BridgeDomainEnabledMemberUnits(bd *BridgeDomainConfig) []string {
	if c == nil || bd == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(ref string) {
		if ref == "" {
			return
		}
		if _, ok := seen[ref]; ok {
			return
		}
		base, unitStr, hasDot := strings.Cut(ref, ".")
		unitNum := 0
		if hasDot {
			if n, err := strconv.Atoi(unitStr); err == nil {
				unitNum = n
			}
		}
		if ifc := c.Interfaces.Interfaces[base]; ifc != nil {
			if ifc.Disable {
				return
			}
			if u := ifc.Units[unitNum]; u != nil && u.Disable {
				return
			}
		}
		seen[ref] = struct{}{}
		out = append(out, ref)
	}
	for _, m := range bd.Members {
		add(m)
	}
	if len(bd.VlanIDs) > 0 && c.Interfaces.Interfaces != nil {
		bdVlans := make(map[int]bool, len(bd.VlanIDs))
		for _, v := range bd.VlanIDs {
			bdVlans[v] = true
		}
		ifNames := make([]string, 0, len(c.Interfaces.Interfaces))
		for name := range c.Interfaces.Interfaces {
			ifNames = append(ifNames, name)
		}
		sort.Strings(ifNames)
		for _, ifName := range ifNames {
			ifc := c.Interfaces.Interfaces[ifName]
			if ifc == nil || ifc.Disable {
				continue
			}
			unitNums := make([]int, 0, len(ifc.Units))
			for n := range ifc.Units {
				unitNums = append(unitNums, n)
			}
			sort.Ints(unitNums)
			for _, n := range unitNums {
				u := ifc.Units[n]
				if u == nil || u.Disable || !u.FamilyBridge {
					continue
				}
				for _, vid := range u.BridgeVLANMembers {
					if bdVlans[vid] {
						add(fmt.Sprintf("%s.%d", ifName, n))
						break
					}
				}
			}
		}
	}
	return out
}
