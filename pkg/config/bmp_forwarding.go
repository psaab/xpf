package config

// Configuration schema, typed models, compiler, and strict validators for:
//   - routing-options bmp { listen ...; table ...; allow ...; settle-ms ...; expiry-seconds ...; }
//   - forwarding-options forwarding-group <name> { ... }
//   - forwarding-options forwarding-policy <name> { ... }

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// EligMaxTargets matches forwarding.EligMaxTargets (31 targets per routing table).
const EligMaxTargets = 31

// BMPConfig configures the RFC 7854 BGP Monitoring Protocol receiver under
// `routing-options bmp`.
type BMPConfig struct {
	Listen           string   `json:"Listen,omitempty"`
	Table            string   `json:"Table,omitempty"`
	Allow            []string `json:"Allow,omitempty"`
	SettleMS         int      `json:"SettleMS,omitempty"`
	ExpirySeconds    int      `json:"ExpirySeconds,omitempty"`
	IdleSeconds      int      `json:"IdleSeconds,omitempty"`
	MaxRoutesPerPeer int      `json:"MaxRoutesPerPeer,omitempty"`
}

// ForwardingMemberConfig configures one weighted egress member inside a
// `forwarding-options forwarding-group <name>`.
type ForwardingMemberConfig struct {
	Name        string `json:"Name"`
	NextHop     string `json:"NextHop,omitempty"`
	Interface   string `json:"Interface,omitempty"`
	Weight      int    `json:"Weight,omitempty"`
	Drain       bool   `json:"Drain,omitempty"`
	BGPNeighbor string `json:"BGPNeighbor,omitempty"`
}

// ForwardingGroupConfig configures a named weighted egress forwarding group
// under `forwarding-options forwarding-group <name>`.
type ForwardingGroupConfig struct {
	Name           string                             `json:"Name"`
	RoutingTable   string                             `json:"RoutingTable,omitempty"`
	Fallback       string                             `json:"Fallback,omitempty"` // "fib" | "drop"
	BGPEligibility bool                               `json:"BGPEligibility,omitempty"`
	DegradedWeight int                                `json:"DegradedWeight,omitempty"` // 1..100, default 50
	Members        map[string]*ForwardingMemberConfig `json:"Members,omitempty"`
	MemberOrder    []string                           `json:"MemberOrder,omitempty"`
}

// ForwardingPolicyTermConfig configures one match/action term inside a
// `forwarding-options forwarding-policy <name>`.
type ForwardingPolicyTermConfig struct {
	Name                 string   `json:"Name"`
	SourceAddresses      []string `json:"SourceAddresses,omitempty"`
	DestinationAddresses []string `json:"DestinationAddresses,omitempty"`
	Protocols            []string `json:"Protocols,omitempty"`
	SourcePorts          []string `json:"SourcePorts,omitempty"`
	DestinationPorts     []string `json:"DestinationPorts,omitempty"`
	Applications         []string `json:"Applications,omitempty"`
	ForwardingGroup      string   `json:"ForwardingGroup,omitempty"`
	ForwardFIB           bool     `json:"ForwardFIB,omitempty"`
}

// ForwardingPolicyConfig configures a named forwarding policy under
// `forwarding-options forwarding-policy <name>`.
type ForwardingPolicyConfig struct {
	Name             string                        `json:"Name"`
	AttachInterfaces []string                      `json:"AttachInterfaces,omitempty"`
	Terms            []*ForwardingPolicyTermConfig `json:"Terms,omitempty"`
}

func schemaBMPNode() *schemaNode {
	return &schemaNode{
		desc:             "RFC 7854 BGP Monitoring Protocol (BMP) receiver",
		packedStatements: true,
		children: map[string]*schemaNode{
			"listen": {desc: "TCP listen address:port (e.g. 127.0.0.1:11019)", args: 1, placeholder: "<host:port>", children: nil},
			"table":  {desc: "Routing table served by this BMP feed (default inet.0)", args: 1, placeholder: "<table-name>", children: nil},
			"allow":  {desc: "Allowed BMP sender prefix (CIDR)", args: 1, multi: true, placeholder: "<prefix>", children: nil},
			"settle-ms": {desc: "Quiet settle window in milliseconds before publishing a dump (default 2000)", args: 1, placeholder: "<ms>",
				valueType: ValueInteger, valueDesc: "Settle duration in ms (50..600000)", validator: ValidateInteger(50, 600000), children: nil},
			"expiry-seconds": {desc: "Stale table expiry window in seconds after feed disconnect (default 300)", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "Expiry duration in seconds (5..86400)", validator: ValidateInteger(5, 86400), children: nil},
			"idle-seconds": {desc: "Pre-settle idle connection timeout in seconds", args: 1, placeholder: "<seconds>",
				valueType: ValueInteger, valueDesc: "Idle timeout in seconds (1..3600)", validator: ValidateInteger(1, 3600), children: nil},
			"max-routes-per-peer": {desc: "Maximum Adj-RIB-In prefixes tracked per peer (default 2000000)", args: 1, placeholder: "<count>",
				valueType: ValueInteger, valueDesc: "Max routes per peer (1..10000000)", validator: ValidateInteger(1, 10000000), children: nil},
		},
	}
}

func schemaForwardingGroupNode() *schemaNode {
	return &schemaNode{
		desc: "Named weighted forwarding group", args: 1, placeholder: "<group-name>", packedStatements: true,
		children: map[string]*schemaNode{
			"routing-table": {desc: "Routing table for BGP/BMP eligibility (default inet.0)", args: 1, placeholder: "<table>", children: nil},
			"fallback": {desc: "Fallback action when zero members are eligible (fib | drop)", args: 1, placeholder: "<fib|drop>",
				valueType: ValueEnumOf, valueDesc: "Fallback action (fib | drop)", valueExamples: []string{"fib", "drop"},
				validator: ValidateEnum([]string{"fib", "drop"}), children: nil},
			"bgp-eligibility": {desc: "Gate member selection on per-destination BGP/BMP route eligibility", children: nil},
			"degraded-weight": {desc: "Percentage of configured weight retained when a member is degraded (1..100, default 50)", args: 1, placeholder: "<percent>",
				valueType: ValueInteger, valueDesc: "Degraded weight percentage (1..100)", validator: ValidateInteger(1, 100), children: nil},
			"member": {
				desc: "Weighted egress member", args: 1, placeholder: "<member-name>", packedStatements: true,
				children: map[string]*schemaNode{
					"next-hop":     {desc: "Egress next-hop IP address", args: 1, placeholder: "<ip>", children: nil},
					"interface":    {desc: "Egress interface name", args: 1, placeholder: "<interface>", children: nil},
					"weight":       {desc: "Relative traffic weight (1..65535)", args: 1, placeholder: "<weight>", valueType: ValueInteger, valueDesc: "Member weight (1..65535)", validator: ValidateInteger(1, 65535), children: nil},
					"drain":        {desc: "Maintenance drain (keep existing flows, send new flows elsewhere)", children: nil},
					"bgp-neighbor": {desc: "Explicit BGP peer address for BMP/BGP eligibility binding", args: 1, placeholder: "<ip>", children: nil},
				},
			},
		},
	}
}

func schemaForwardingPolicyNode() *schemaNode {
	return &schemaNode{
		desc: "Intent-based forwarding policy", args: 1, placeholder: "<policy-name>", packedStatements: true,
		children: map[string]*schemaNode{
			"attach-interface": {desc: "Ingress interface to attach this forwarding policy to", args: 1, multi: true, placeholder: "<interface>", children: nil},
			"term": {
				desc: "Forwarding policy term", args: 1, placeholder: "<term-name>", packedStatements: true,
				children: map[string]*schemaNode{
					"from": {
						desc: "Match criteria",
						children: map[string]*schemaNode{
							"source-address":      {desc: "Source IP prefix (CIDR)", args: 1, multi: true, placeholder: "<prefix>", children: nil},
							"destination-address": {desc: "Destination IP prefix (CIDR)", args: 1, multi: true, placeholder: "<prefix>", children: nil},
							"protocol":            {desc: "IP protocol (tcp, udp, icmp, or 0..255)", args: 1, multi: true, placeholder: "<proto>", children: nil},
							"source-port":         {desc: "Source L4 port or start-end range", args: 1, multi: true, placeholder: "<port|min-max>", children: nil},
							"destination-port":    {desc: "Destination L4 port or start-end range", args: 1, multi: true, placeholder: "<port|min-max>", children: nil},
							"application":         {desc: "L7/DPI application name for late binding", args: 1, multi: true, placeholder: "<app-name>", children: nil},
						},
					},
					"then": {
						desc: "Forwarding action",
						children: map[string]*schemaNode{
							"forwarding-group": {desc: "Steer matching flows to named forwarding group", args: 1, placeholder: "<group-name>", children: nil},
							"fib":              {desc: "Forward matching flows via normal FIB", children: nil},
						},
					},
				},
			},
		},
	}
}

func compileBMPConfig(bmpNode *Node, ro *RoutingOptionsConfig) error {
	if bmpNode == nil {
		return nil
	}
	if ro.BMP == nil {
		ro.BMP = &BMPConfig{}
	}
	bm := ro.BMP
	if n := bmpNode.FindChild("listen"); n != nil {
		if v := nodeVal(n); v != "" {
			host, portStr, err := net.SplitHostPort(v)
			if err != nil {
				return fmt.Errorf("bmp listen %q: must be host:port (%w)", v, err)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 0 || port > 65535 {
				return fmt.Errorf("bmp listen %q: invalid port %q", v, portStr)
			}
			if host != "" {
				if _, err := netip.ParseAddr(host); err != nil {
					return fmt.Errorf("bmp listen %q: invalid listen IP %q", v, host)
				}
			}
			bm.Listen = v
		}
	}
	if n := bmpNode.FindChild("table"); n != nil {
		if v := nodeVal(n); v != "" {
			bm.Table = v
		}
	}
	for _, allowNode := range bmpNode.FindChildren("allow") {
		for _, v := range multiLeafAuthoredValues(allowNode) {
			v = strings.TrimSpace(v)
			if v == "" {
				continue
			}
			if _, err := netip.ParsePrefix(v); err != nil {
				return fmt.Errorf("bmp allow %q: invalid CIDR prefix (%w)", v, err)
			}
			bm.Allow = append(bm.Allow, v)
		}
	}
	if n := bmpNode.FindChild("settle-ms"); n != nil {
		if v := nodeVal(n); v != "" {
			ms, err := strconv.Atoi(v)
			if err != nil || ms < 50 || ms > 600000 {
				return fmt.Errorf("bmp settle-ms %q: must be 50..600000", v)
			}
			bm.SettleMS = ms
		}
	}
	if n := bmpNode.FindChild("expiry-seconds"); n != nil {
		if v := nodeVal(n); v != "" {
			sec, err := strconv.Atoi(v)
			if err != nil || sec < 5 || sec > 86400 {
				return fmt.Errorf("bmp expiry-seconds %q: must be 5..86400", v)
			}
			bm.ExpirySeconds = sec
		}
	}
	if n := bmpNode.FindChild("idle-seconds"); n != nil {
		if v := nodeVal(n); v != "" {
			sec, err := strconv.Atoi(v)
			if err != nil || sec < 1 || sec > 3600 {
				return fmt.Errorf("bmp idle-seconds %q: must be 1..3600", v)
			}
			bm.IdleSeconds = sec
		}
	}
	if n := bmpNode.FindChild("max-routes-per-peer"); n != nil {
		if v := nodeVal(n); v != "" {
			cnt, err := strconv.Atoi(v)
			if err != nil || cnt < 1 || cnt > 10000000 {
				return fmt.Errorf("bmp max-routes-per-peer %q: must be 1..10000000", v)
			}
			bm.MaxRoutesPerPeer = cnt
		}
	}
	// Security invariant: non-loopback BMP listen requires an explicit allow-list.
	if bm.Listen != "" && len(bm.Allow) == 0 {
		host, _, _ := net.SplitHostPort(bm.Listen)
		if host == "" {
			return fmt.Errorf("bmp listen %q: non-loopback listener requires at least one `allow <prefix>`", bm.Listen)
		}
		if addr, err := netip.ParseAddr(host); err == nil && !addr.IsLoopback() {
			return fmt.Errorf("bmp listen %q: non-loopback listener requires at least one `allow <prefix>`", bm.Listen)
		}
	}
	return nil
}

func compileForwardingGroupsAndPolicies(node *Node, fo *ForwardingOptionsConfig) error {
	for _, gNode := range node.FindChildren("forwarding-group") {
		if len(gNode.Keys) < 2 {
			return fmt.Errorf("forwarding-group requires a group name")
		}
		name := gNode.Keys[1]
		if fo.ForwardingGroups == nil {
			fo.ForwardingGroups = make(map[string]*ForwardingGroupConfig)
		}
		g := fo.ForwardingGroups[name]
		if g == nil {
			g = &ForwardingGroupConfig{
				Name:    name,
				Members: make(map[string]*ForwardingMemberConfig),
			}
			fo.ForwardingGroups[name] = g
		}
		if g.Members == nil {
			g.Members = make(map[string]*ForwardingMemberConfig)
		}
		for _, child := range hoistAndSplitRun8939(gNode.Children, schemaForwardingGroupNode()) {
			switch child.Name() {
			case "routing-table":
				g.RoutingTable = nodeVal(child)
			case "fallback":
				fb := strings.ToLower(nodeVal(child))
				if fb != "fib" && fb != "drop" {
					return fmt.Errorf("forwarding-group %q fallback %q: must be fib or drop", name, fb)
				}
				g.Fallback = fb
			case "bgp-eligibility":
				g.BGPEligibility = true
			case "degraded-weight":
				if v := nodeVal(child); v != "" {
					w, err := strconv.Atoi(v)
					if err != nil || w < 1 || w > 100 {
						return fmt.Errorf("forwarding-group %q degraded-weight %q: must be 1..100", name, v)
					}
					g.DegradedWeight = w
				}
			}
		}
		for _, mNode := range gNode.FindChildren("member") {
			if len(mNode.Keys) < 2 {
				return fmt.Errorf("forwarding-group %q member requires a name", name)
			}
			mName := mNode.Keys[1]
			m := g.Members[mName]
			if m == nil {
				m = &ForwardingMemberConfig{Name: mName}
				g.Members[mName] = m
				g.MemberOrder = append(g.MemberOrder, mName)
			}
			if n := mNode.FindChild("next-hop"); n != nil {
				nh := nodeVal(n)
				if nh != "" {
					if _, err := netip.ParseAddr(nh); err != nil {
						return fmt.Errorf("forwarding-group %q member %q next-hop %q: invalid IP (%w)", name, mName, nh, err)
					}
					m.NextHop = nh
				}
			}
			if n := mNode.FindChild("interface"); n != nil {
				m.Interface = nodeVal(n)
			}
			if n := mNode.FindChild("weight"); n != nil {
				if v := nodeVal(n); v != "" {
					w, err := strconv.Atoi(v)
					if err != nil || w < 1 || w > 65535 {
						return fmt.Errorf("forwarding-group %q member %q weight %q: must be 1..65535", name, mName, v)
					}
					m.Weight = w
				}
			}
			if mNode.FindChild("drain") != nil {
				m.Drain = true
			}
			if n := mNode.FindChild("bgp-neighbor"); n != nil {
				peer := nodeVal(n)
				if peer != "" {
					if _, err := netip.ParseAddr(peer); err != nil {
						return fmt.Errorf("forwarding-group %q member %q bgp-neighbor %q: invalid IP (%w)", name, mName, peer, err)
					}
					m.BGPNeighbor = peer
				}
			}
		}
	}

	for _, pNode := range node.FindChildren("forwarding-policy") {
		if len(pNode.Keys) < 2 {
			return fmt.Errorf("forwarding-policy requires a policy name")
		}
		pName := pNode.Keys[1]
		if fo.ForwardingPolicies == nil {
			fo.ForwardingPolicies = make(map[string]*ForwardingPolicyConfig)
		}
		p := fo.ForwardingPolicies[pName]
		if p == nil {
			p = &ForwardingPolicyConfig{Name: pName}
			fo.ForwardingPolicies[pName] = p
		}
		for _, ifNode := range pNode.FindChildren("attach-interface") {
			for _, v := range multiLeafAuthoredValues(ifNode) {
				if v != "" {
					p.AttachInterfaces = append(p.AttachInterfaces, v)
				}
			}
		}
		for _, tNode := range pNode.FindChildren("term") {
			if len(tNode.Keys) < 2 {
				return fmt.Errorf("forwarding-policy %q term requires a name", pName)
			}
			tName := tNode.Keys[1]
			var term *ForwardingPolicyTermConfig
			for _, existing := range p.Terms {
				if existing.Name == tName {
					term = existing
					break
				}
			}
			if term == nil {
				term = &ForwardingPolicyTermConfig{Name: tName}
				p.Terms = append(p.Terms, term)
			}
			if fromNode := tNode.FindChild("from"); fromNode != nil {
				for _, sa := range fromNode.FindChildren("source-address") {
					for _, v := range multiLeafAuthoredValues(sa) {
						if v == "" {
							continue
						}
						if _, err := netip.ParsePrefix(v); err != nil {
							return fmt.Errorf("forwarding-policy %q term %q source-address %q: invalid CIDR (%w)", pName, tName, v, err)
						}
						term.SourceAddresses = append(term.SourceAddresses, v)
					}
				}
				for _, da := range fromNode.FindChildren("destination-address") {
					for _, v := range multiLeafAuthoredValues(da) {
						if v == "" {
							continue
						}
						if _, err := netip.ParsePrefix(v); err != nil {
							return fmt.Errorf("forwarding-policy %q term %q destination-address %q: invalid CIDR (%w)", pName, tName, v, err)
						}
						term.DestinationAddresses = append(term.DestinationAddresses, v)
					}
				}
				for _, pr := range fromNode.FindChildren("protocol") {
					for _, v := range multiLeafAuthoredValues(pr) {
						if v == "" {
							continue
						}
						if _, ok := ParseForwardingProto(v); !ok {
							return fmt.Errorf("forwarding-policy %q term %q protocol %q: invalid protocol (expected tcp, udp, icmp, icmpv6, gre, esp, ah, sctp, ospf, or 0..255)", pName, tName, v)
						}
						term.Protocols = append(term.Protocols, v)
					}
				}
				for _, sp := range fromNode.FindChildren("source-port") {
					for _, v := range multiLeafAuthoredValues(sp) {
						if v == "" {
							continue
						}
						if _, _, ok := ParseForwardingPortRange(v); !ok {
							return fmt.Errorf("forwarding-policy %q term %q source-port %q: invalid port or range (expected 0..65535 or lo-hi)", pName, tName, v)
						}
						term.SourcePorts = append(term.SourcePorts, v)
					}
				}
				for _, dp := range fromNode.FindChildren("destination-port") {
					for _, v := range multiLeafAuthoredValues(dp) {
						if v == "" {
							continue
						}
						if _, _, ok := ParseForwardingPortRange(v); !ok {
							return fmt.Errorf("forwarding-policy %q term %q destination-port %q: invalid port or range (expected 0..65535 or lo-hi)", pName, tName, v)
						}
						term.DestinationPorts = append(term.DestinationPorts, v)
					}
				}
				for _, ap := range fromNode.FindChildren("application") {
					for _, v := range multiLeafAuthoredValues(ap) {
						if v != "" {
							term.Applications = append(term.Applications, v)
						}
					}
				}
			}
			if thenNode := tNode.FindChild("then"); thenNode != nil {
				if fg := thenNode.FindChild("forwarding-group"); fg != nil {
					term.ForwardingGroup = nodeVal(fg)
				}
				if thenNode.FindChild("fib") != nil {
					term.ForwardFIB = true
				}
			}
		}
	}
	return nil
}

// ParseForwardingProto parses a forwarding-policy protocol token (standard
// protocol name or numeric IP protocol 0..255) (#20042).
func ParseForwardingProto(s string) (uint8, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tcp":
		return 6, true
	case "udp":
		return 17, true
	case "icmp":
		return 1, true
	case "icmpv6", "icmp6":
		return 58, true
	case "gre":
		return 47, true
	case "esp":
		return 50, true
	case "ah":
		return 51, true
	case "ospf":
		return 89, true
	case "sctp":
		return 132, true
	default:
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n < 0 || n > 255 {
			return 0, false
		}
		return uint8(n), true
	}
}

// ParseForwardingPortRange parses a numeric port ("80") or inclusive port range
// ("8000-8080") for forwarding-policy match terms (#20042).
func ParseForwardingPortRange(s string) (uint16, uint16, bool) {
	s = strings.TrimSpace(s)
	if a, b, ok := strings.Cut(s, "-"); ok {
		lo, err1 := strconv.Atoi(strings.TrimSpace(a))
		hi, err2 := strconv.Atoi(strings.TrimSpace(b))
		if err1 != nil || err2 != nil || lo < 0 || hi > 65535 || lo > hi {
			return 0, 0, false
		}
		return uint16(lo), uint16(hi), true
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 65535 {
		return 0, 0, false
	}
	return uint16(n), uint16(n), true
}

func validateForwardingGroupsAndPolicies(fo *ForwardingOptionsConfig) error {
	if fo == nil {
		return nil
	}
	eligTargets := make(map[string]map[netip.Addr]struct{})
	for gName, g := range fo.ForwardingGroups {
		if g == nil {
			continue
		}
		tbl := g.RoutingTable
		if tbl == "" {
			tbl = "inet.0"
		}
		for mName, m := range g.Members {
			if m == nil {
				continue
			}
			if m.NextHop == "" && m.Interface == "" {
				return fmt.Errorf("forwarding-group %q member %q must specify next-hop or interface", gName, mName)
			}
			if g.BGPEligibility {
				tgtStr := m.BGPNeighbor
				if tgtStr == "" {
					tgtStr = m.NextHop
				}
				if tgtStr != "" {
					if a, err := netip.ParseAddr(tgtStr); err == nil {
						if eligTargets[tbl] == nil {
							eligTargets[tbl] = make(map[netip.Addr]struct{})
						}
						eligTargets[tbl][a.Unmap()] = struct{}{}
					}
				}
			}
		}
	}
	for tbl, set := range eligTargets {
		if len(set) > EligMaxTargets {
			return fmt.Errorf("forwarding-groups in table %q exceed maximum %d BGP eligibility targets (%d)",
				tbl, EligMaxTargets, len(set))
		}
	}
	attachedIfaceOwner := make(map[string]string)
	pNames := make([]string, 0, len(fo.ForwardingPolicies))
	for pName := range fo.ForwardingPolicies {
		pNames = append(pNames, pName)
	}
	sort.Strings(pNames)
	for _, pName := range pNames {
		p := fo.ForwardingPolicies[pName]
		if p == nil {
			continue
		}
		for _, iface := range p.AttachInterfaces {
			if prev, exists := attachedIfaceOwner[iface]; exists {
				if prev == pName {
					return fmt.Errorf("forwarding-policy %q attaches interface %q more than once", pName, iface)
				}
				return fmt.Errorf("forwarding-policy %q and %q both attach interface %q", prev, pName, iface)
			}
			attachedIfaceOwner[iface] = pName
		}
		for _, t := range p.Terms {
			if t == nil {
				continue
			}
			if t.ForwardingGroup != "" {
				if _, ok := fo.ForwardingGroups[t.ForwardingGroup]; !ok {
					return fmt.Errorf("forwarding-policy %q term %q references undefined forwarding-group %q",
						pName, t.Name, t.ForwardingGroup)
				}
			}
		}
	}
	return nil
}

// ForwardingInterfaceSpec describes one configured interface and its alias
// spellings (unit name, bare IFD name, Linux kernel name) that resolve to the
// same dataplane ifindex (#20371).
type ForwardingInterfaceSpec struct {
	Name    string
	Aliases []string
}

// ForwardingInterfaceSpecs builds the deterministic configured-interface alias
// inventory matching userspace-dp's resolve_forwarding_ifindex (#20371).
func ForwardingInterfaceSpecs(cfg *Config) []ForwardingInterfaceSpec {
	if cfg == nil || len(cfg.Interfaces.Interfaces) == 0 {
		return nil
	}
	tunMap := cfg.TunnelNameMap()
	ifNames := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		ifNames = append(ifNames, name)
	}
	sort.Strings(ifNames)

	// Emit standalone interfaces first, then RETH interfaces so RETH units
	// claim their backing kernel device name cleanly.
	var regular, reths []string
	for _, name := range ifNames {
		ifc := cfg.Interfaces.Interfaces[name]
		if ifc == nil {
			continue
		}
		if strings.HasPrefix(name, "reth") {
			reths = append(reths, name)
		} else {
			regular = append(regular, name)
		}
	}
	ordered := append(regular, reths...)

	var specs []ForwardingInterfaceSpec
	for _, ifName := range ordered {
		ifc := cfg.Interfaces.Interfaces[ifName]
		if ifc == nil || ifc.RedundantParent != "" {
			continue
		}
		if len(ifc.Units) == 0 {
			kern := cfg.ResolveKernelIfNameWith(ifName, tunMap)
			aliases := []string{LinuxIfName(ifName), kern, ifName + ".0", LinuxIfName(ifName) + ".0"}
			if kern != "" && !strings.Contains(kern, ".") {
				aliases = append(aliases, kern+".0")
			}
			specs = append(specs, ForwardingInterfaceSpec{
				Name:    ifName,
				Aliases: aliases,
			})
			continue
		}
		unitNums := make([]int, 0, len(ifc.Units))
		for u := range ifc.Units {
			unitNums = append(unitNums, u)
		}
		sort.Ints(unitNums)
		hasUntaggedUnit0 := false
		for _, u := range unitNums {
			unit := ifc.Units[u]
			unitName := fmt.Sprintf("%s.%d", ifName, u)
			kern := cfg.ResolveKernelIfNameWith(unitName, tunMap)
			aliases := []string{LinuxIfName(unitName), kern}
			if u == 0 && (unit == nil || unit.VlanID == 0) {
				hasUntaggedUnit0 = true
				aliases = append(aliases, ifName, LinuxIfName(ifName))
				if kern != "" && !strings.Contains(kern, ".") {
					aliases = append(aliases, kern+".0")
				}
			}
			specs = append(specs, ForwardingInterfaceSpec{
				Name:    unitName,
				Aliases: aliases,
			})
		}
		if !hasUntaggedUnit0 {
			kern := cfg.ResolveKernelIfNameWith(ifName, tunMap)
			aliases := []string{LinuxIfName(ifName), kern}
			if ifc.Units[0] == nil {
				aliases = append(aliases, ifName+".0", LinuxIfName(ifName)+".0")
				if kern != "" && !strings.Contains(kern, ".") {
					aliases = append(aliases, kern+".0")
				}
			}
			specs = append(specs, ForwardingInterfaceSpec{
				Name:    ifName,
				Aliases: aliases,
			})
		}
	}
	return specs
}

// ResolveForwardingInterface resolves iface against cfg's configured interface
// inventory using the same alias set as userspace-dp (#20371).
func ResolveForwardingInterface(cfg *Config, iface string) (string, bool) {
	if cfg == nil || iface == "" {
		return "", false
	}
	for _, spec := range ForwardingInterfaceSpecs(cfg) {
		if spec.Name == iface {
			return spec.Name, true
		}
		for _, alias := range spec.Aliases {
			if alias == iface {
				return spec.Name, true
			}
		}
	}
	return "", false
}
