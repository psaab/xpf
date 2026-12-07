package config

import (
	"fmt"
	"net"
	"sort"
)

// compileDHCPRelayV6 compiles the Junos DHCPv6 relay subtree into the shared
// DHCPRelayConfig, merging across repeated dhcp-relay/dhcpv6 sibling blocks
// and repeated forwarding-options roots (#9553, #19484). The v4 and v6
// families deliberately have separate typed maps: both use the Junos names
// `server-group` and `group`, but their address families and runtime agents
// are different. Semantic validation runs in finalizeForwardingOptions19484
// once all forwarding-options roots have merged.
func compileDHCPRelayV6(node *Node, fo *ForwardingOptionsConfig) {
	nodes := dhcpRelayV6Nodes9553(node)
	if len(nodes) == 0 {
		return
	}
	if fo.DHCPRelay == nil {
		fo.DHCPRelay = &DHCPRelayConfig{
			ServerGroups: make(map[string]*DHCPRelayServerGroup),
			Groups:       make(map[string]*DHCPRelayGroup),
		}
	}
	v6 := fo.DHCPRelay.V6
	if v6 == nil {
		v6 = &DHCPRelayV6Config{
			ServerGroups: make(map[string]*DHCPRelayV6ServerGroup),
			Groups:       make(map[string]*DHCPRelayV6Group),
		}
		fo.DHCPRelay.V6 = v6
	}
	if v6.ServerGroups == nil {
		v6.ServerGroups = make(map[string]*DHCPRelayV6ServerGroup)
	}
	if v6.Groups == nil {
		v6.Groups = make(map[string]*DHCPRelayV6Group)
	}
	for _, family := range nodes {
		if family == nil {
			continue
		}
		compileDHCPRelayV6Family9553(family, v6)
	}
}

// dhcpRelayGroupInterfaces returns every interface an `interface` statement
// of a dhcp-relay group names, in the shape both relay compilers read it:
// the statement's own value keys (Keys[1:]) plus every child key of a braced
// `interface { a; b; }` container, empty-filtered (#17205). It is the single
// source of truth for that member list: compileDHCPRelay (v4) and
// compileDHCPRelayV6Group9553 (v6) install from it, and
// validateDHCPRelayDHCPv6AST judges exactly the members it returns, so the
// gate can no longer disagree with either compiler about which tokens are
// interfaces — the bracket/flat-set/display-set spellings that used to be
// told apart by KeyBracketed provenance (which FormatSet does not carry)
// all land in this one list.
func dhcpRelayGroupInterfaces(prop *Node) []string {
	if prop == nil {
		return nil
	}
	var out []string
	for _, value := range prop.Keys[1:] {
		if value != "" {
			out = append(out, value)
		}
	}
	for _, child := range prop.Children {
		if child == nil {
			continue
		}
		for _, k := range child.Keys {
			if k != "" {
				out = append(out, k)
			}
		}
	}
	return out
}

// dhcpRelayInterfaceMemberValid reports whether one member of
// dhcpRelayGroupInterfaces is a plausible logical-interface reference.
// A relay group names LOGICAL interfaces (`ge-0/0/0.0`, `reth0.0` — see
// #9406): a member with a ".<unit>" suffix is valid only when its base
// is interface-shaped (ValidateInterfaceName) and the suffix a valid
// logical unit. A bare member must pass ValidateInterfaceName alone:
// digit-less bare names such as `uplink` and `vrf-mgmt` are legal
// interface names (validate_interface_name_6834_test.go census) and the
// pre-#17205 gate accepted any single bare member, so a digit
// requirement refuses strict configs that compile today. Packed
// remainders (`interface ge-0/0/0.0 disable`) are NOT refused here —
// `disable` is itself a legal bare name under this rule — but by the
// position-aware refusal in checkInterface, which reuses the old
// gate's mechanism: an unbracketed value tail behind the first value
// (Keys[2:], display-set replay carries no bracket provenance and
// folds that tail into one member run, so a multi-token unbracketed
// interface run IS the packed-remainder spelling).
func dhcpRelayInterfaceMemberValid(member string) bool {
	if member == "" {
		return false
	}
	s := splitInterfaceRefWithDeclared(nil, member)
	if !s.HasUnit {
		return ValidateInterfaceName(member) == nil
	}
	if err := ValidateInterfaceName(s.Base); err != nil {
		return false
	}
	if s.UnitTok == "" {
		return true // trailing-dot bare form, as the runtime treats it
	}
	return ValidateLogicalUnit(s.UnitTok) == nil
}

// dhcpRelayV6Nodes9553 handles both parser forms produced for this subtree:
// `dhcp-relay { dhcpv6 { ... } }` and the brace-elided
// `dhcp-relay dhcpv6 { ... }`. A fully elided packed path is normalized here as
// a final defensive measure for persisted trees that predate the schema entry.
func dhcpRelayV6Nodes9553(fo *Node) []*Node {
	if fo == nil {
		return nil
	}
	var out []*Node
	if len(fo.Keys) >= 3 && fo.Keys[1] == "dhcp-relay" && fo.Keys[2] == "dhcpv6" {
		out = append(out, dhcpRelayV6PackedNode9553(fo, 3))
	}
	for _, relay := range fo.FindChildren("dhcp-relay") {
		if relay == nil {
			continue
		}
		if len(relay.Keys) >= 2 && relay.Keys[1] == "dhcpv6" {
			family := &Node{Keys: []string{"dhcpv6"}, Children: relay.Children}
			if len(relay.Keys) > 2 {
				family = dhcpRelayV6PackedNode9553(relay, 2)
				family.Children = append(family.Children, relay.Children...)
			}
			out = append(out, family)
			continue
		}
		for _, child := range relay.Children {
			if child != nil && child.Name() == "dhcpv6" {
				family := child
				if len(child.Keys) > 1 {
					family = dhcpRelayV6PackedNode9553(child, 1)
					family.Children = append(family.Children, child.Children...)
				}
				out = append(out, family)
			}
		}
	}
	return out
}

// dhcpRelayV6PackedNode9553 turns a fully elided key tail into the same small
// Node shape used by the hierarchical compiler. Normal schema-walked input does
// not need this path, but retaining it prevents old persisted ASTs from being
// silently ignored after the schema gained the dhcpv6 family node.
func dhcpRelayV6PackedNode9553(src *Node, start int) *Node {
	keys := src.Keys[start:]
	family := &Node{Keys: []string{"dhcpv6"}}
	for i := 0; i < len(keys); {
		tok := keys[i]
		switch tok {
		case "server-group":
			if i+1 >= len(keys) {
				family.Children = append(family.Children, &Node{Keys: []string{tok}, IsLeaf: true})
				i++
				continue
			}
			n := &Node{Keys: []string{"server-group", keys[i+1]}}
			i += 2
			for i < len(keys) && !dhcpRelayV6TopKeyword9553(keys[i]) {
				n.Children = append(n.Children, &Node{Keys: []string{keys[i]}, IsLeaf: true})
				i++
			}
			family.Children = append(family.Children, n)
		case "group":
			if i+1 >= len(keys) {
				family.Children = append(family.Children, &Node{Keys: []string{tok}, IsLeaf: true})
				i++
				continue
			}
			n := &Node{Keys: []string{"group", keys[i+1]}}
			i += 2
			for i < len(keys) && keys[i] != "server-group" && keys[i] != "group" {
				switch keys[i] {
				case "active-server-group", "relay-agent-interface-id":
					if i+1 < len(keys) && !dhcpRelayV6GroupKeyword9553(keys[i+1]) {
						n.Children = append(n.Children, &Node{Keys: []string{keys[i], keys[i+1]}, IsLeaf: true})
						i += 2
					} else {
						n.Children = append(n.Children, &Node{Keys: []string{keys[i]}, IsLeaf: true})
						i++
					}
				case "interface":
					n.Children = append(n.Children, &Node{Keys: []string{"interface"}, IsLeaf: true})
					i++
					if i < len(keys) && !dhcpRelayV6GroupKeyword9553(keys[i]) {
						n.Children[len(n.Children)-1].appendKey(
							keys[i], src.KeyQuoted(start+i), src.KeyBracketed(start+i))
						i++
					}
				default:
					// Keep unsupported packed group children visible to the
					// #9553 AST gate. Dropping them here would make the strict
					// compiler accept a remainder that the schema walk could
					// not represent.
					n.Children = append(n.Children, &Node{Keys: []string{keys[i]}, IsLeaf: true})
					i++
				}
			}
			family.Children = append(family.Children, n)
		case "active-server-group", "relay-agent-interface-id":
			if i+1 < len(keys) && !dhcpRelayV6TopKeyword9553(keys[i+1]) {
				family.Children = append(family.Children, &Node{Keys: []string{tok, keys[i+1]}, IsLeaf: true})
				i += 2
			} else {
				family.Children = append(family.Children, &Node{Keys: []string{tok}, IsLeaf: true})
				i++
			}
		default:
			// Unknown direct family tokens must survive packed-shape
			// normalization so validateDHCPRelayDHCPv6AST can report them.
			family.Children = append(family.Children, &Node{Keys: []string{tok}, IsLeaf: true})
			i++
		}
	}
	return family
}

func dhcpRelayV6TopKeyword9553(s string) bool {
	switch s {
	case "server-group", "group", "active-server-group", "relay-agent-interface-id":
		return true
	default:
		return false
	}
}

func dhcpRelayV6GroupKeyword9553(s string) bool {
	switch s {
	case "interface", "active-server-group", "relay-agent-interface-id", "server-group", "group":
		return true
	default:
		return false
	}
}

// dhcpRelayV6InterfaceIDValue9553 reads only a true scalar Interface-ID value.
// The #9553 tolerant gate warns instead of rejecting unsupported modifiers, so
// it must not let nodeVal's child-name fallback arm a modifier as Option 18.
func dhcpRelayV6InterfaceIDValue9553(node *Node) string {
	if node == nil || len(node.Children) != 0 || len(node.Keys) != 2 || node.KeyBracketed(1) {
		return ""
	}
	value := node.Keys[1]
	if isUnsupportedDHCPRelayV6InterfaceIDSubOption9553(value) {
		return ""
	}
	return value
}

func dhcpRelayV6InterfaceIDIsBare9553(node *Node) bool {
	return node != nil && len(node.Children) == 0 && len(node.Keys) == 1
}

func compileDHCPRelayV6Family9553(family *Node, v6 *DHCPRelayV6Config) {
	for _, prop := range family.Children {
		if prop == nil {
			continue
		}
		switch prop.Name() {
		case "server-group":
			instances := namedInstances([]*Node{prop})
			for _, inst := range instances {
				sg := v6.ServerGroups[inst.name]
				if sg == nil {
					sg = &DHCPRelayV6ServerGroup{Name: inst.name}
					v6.ServerGroups[inst.name] = sg
				}
				sg.Servers = appendUniqueNonEmpty19484(sg.Servers, instanceValueTail(inst.node, inst.name)...)
				for _, child := range inst.node.Children {
					if child != nil {
						sg.Servers = appendUniqueNonEmpty19484(sg.Servers, child.Keys...)
					}
				}
			}
		case "group":
			instances := namedInstances([]*Node{prop})
			for _, inst := range instances {
				g := v6.Groups[inst.name]
				if g == nil {
					g = &DHCPRelayV6Group{Name: inst.name}
					v6.Groups[inst.name] = g
				}
				compileDHCPRelayV6Group9553(inst.node, g)
			}
		case "active-server-group":
			if v := nodeVal(prop); v != "" {
				v6.ActiveServerGroup = v
			}
		case "relay-agent-interface-id":
			if dhcpRelayV6InterfaceIDIsBare9553(prop) {
				v6.InterfaceIDOverride = ""
			} else if v := dhcpRelayV6InterfaceIDValue9553(prop); v != "" {
				v6.InterfaceIDOverride = v
			}
		}
	}
	// A packed family can carry its own properties in Keys after `dhcpv6`.
	for i := 1; i < len(family.Keys); i++ {
		switch family.Keys[i] {
		case "active-server-group":
			if i+1 < len(family.Keys) && !dhcpRelayV6TopKeyword9553(family.Keys[i+1]) {
				if v := family.Keys[i+1]; v != "" {
					v6.ActiveServerGroup = v
				}
				i++
			}
		case "relay-agent-interface-id":
			if i+1 < len(family.Keys) && !dhcpRelayV6TopKeyword9553(family.Keys[i+1]) {
				if !isUnsupportedDHCPRelayV6InterfaceIDSubOption9553(family.Keys[i+1]) {
					v6.InterfaceIDOverride = family.Keys[i+1]
				}
				i++
			} else {
				v6.InterfaceIDOverride = ""
			}
		}
	}
}

func compileDHCPRelayV6Group9553(node *Node, g *DHCPRelayV6Group) {
	tail := instanceValueTail(node, g.Name)
	for i := 0; i < len(tail); i++ {
		switch tail[i] {
		case "active-server-group":
			if i+1 < len(tail) && !dhcpRelayV6GroupKeyword9553(tail[i+1]) {
				if v := tail[i+1]; v != "" {
					g.ActiveServerGroup = v
				}
				i++
			}
		case "relay-agent-interface-id":
			if i+1 < len(tail) && !dhcpRelayV6GroupKeyword9553(tail[i+1]) {
				if !isUnsupportedDHCPRelayV6InterfaceIDSubOption9553(tail[i+1]) {
					g.InterfaceIDOverride = tail[i+1]
					g.InterfaceIDOverrideSet = true
				}
				i++
			} else {
				g.InterfaceIDOverride = ""
				g.InterfaceIDOverrideSet = true
			}
		case "interface":
			for i+1 < len(tail) && !dhcpRelayV6GroupKeyword9553(tail[i+1]) {
				i++
				g.Interfaces = appendUniqueNonEmpty19484(g.Interfaces, tail[i])
			}
		}
	}
	for _, prop := range node.Children {
		if prop == nil {
			continue
		}
		switch prop.Name() {
		case "interface":
			g.Interfaces = appendUniqueNonEmpty19484(g.Interfaces, dhcpRelayGroupInterfaces(prop)...)
		case "active-server-group":
			if v := nodeVal(prop); v != "" {
				g.ActiveServerGroup = v
			}
		case "relay-agent-interface-id":
			if dhcpRelayV6InterfaceIDIsBare9553(prop) {
				g.InterfaceIDOverride = ""
				g.InterfaceIDOverrideSet = true
			} else if v := dhcpRelayV6InterfaceIDValue9553(prop); v != "" {
				g.InterfaceIDOverride = v
				g.InterfaceIDOverrideSet = true
			}
		}
	}
}

func validateDHCPRelayV6Config9553(v6 *DHCPRelayV6Config) error {
	if v6 == nil || len(v6.Groups) == 0 {
		return fmt.Errorf("forwarding-options dhcp-relay dhcpv6: at least one group is required (#9553)")
	}
	sgNames := make([]string, 0, len(v6.ServerGroups))
	for name := range v6.ServerGroups {
		sgNames = append(sgNames, name)
	}
	sort.Strings(sgNames)
	for _, name := range sgNames {
		sg := v6.ServerGroups[name]
		if sg == nil || len(sg.Servers) == 0 {
			return fmt.Errorf("forwarding-options dhcp-relay dhcpv6 server-group %q: at least one IPv6 server is required (#9553)", name)
		}
		for _, raw := range sg.Servers {
			ip := net.ParseIP(raw)
			if ip == nil || ip.To4() != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				return fmt.Errorf("forwarding-options dhcp-relay dhcpv6 server-group %q: %q is not a usable global IPv6 server address (#9553)", name, raw)
			}
		}
	}
	groupNames := make([]string, 0, len(v6.Groups))
	for name := range v6.Groups {
		groupNames = append(groupNames, name)
	}
	sort.Strings(groupNames)
	for _, name := range groupNames {
		g := v6.Groups[name]
		if g == nil || len(g.Interfaces) == 0 {
			return fmt.Errorf("forwarding-options dhcp-relay dhcpv6 group %q: at least one interface is required (#9553)", name)
		}
		sgName := g.ActiveServerGroup
		if sgName == "" {
			sgName = v6.ActiveServerGroup
		}
		if sgName == "" {
			return fmt.Errorf("forwarding-options dhcp-relay dhcpv6 group %q: active-server-group is required (#9553)", name)
		}
		sg := v6.ServerGroups[sgName]
		if sg == nil || len(sg.Servers) == 0 {
			return fmt.Errorf("forwarding-options dhcp-relay dhcpv6 group %q: active server-group %q is undefined or empty (#9553)", name, sgName)
		}
	}
	return nil
}
