package config

import (
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/ipsecname"
)

// GatewayConnectionKeys assigns every non-nil VPN in ipsec its swanctl
// connection key as one config-wide set (#15024, #16676, #17731, #19562),
// delegating to ipsecname.ConnectionKeys so the commit-time SA-name collision
// gate and pkg/ipsec renderer share one canonical derivation.
func (ipsec *IPsecConfig) GatewayConnectionKeys() map[string]string {
	if ipsec == nil {
		return nil
	}
	resolved := make(map[string]string, len(ipsec.VPNs))
	for name, vpn := range ipsec.VPNs {
		if vpn == nil {
			continue
		}
		if gwName, gw, _ := ipsec.ResolveVPNGateway(vpn); gw != nil {
			resolved[name] = gwName
		} else {
			resolved[name] = ""
		}
	}
	return ipsecname.ConnectionKeys(resolved)
}

// SANameOwnership computes the swanctl SA names every configured VPN in ipsec
// renders (its connection name from GatewayConnectionKeys plus its child SA
// names from ipsecname.ChildSANames) and the subset that are collisions
// (#9624, #19562).
//
// Two or more VPNs referencing the SAME defined gateway object intentionally
// share that gateway's IKE connection name (#15024) and share one redundancy
// group, so a name contributed ONLY as that shared gateway connection (with no
// VPN rendering it as a child SA and no distinct gateway/inline contributor) is
// present in owners (for parity with BuildSANameIndex) and excluded from
// collisions. Every other multi-VPN SA name — child/child, gateway-vs-child,
// inline-vs-child, or distinct-gateway connection collision — is reported in
// collisions.
func (ipsec *IPsecConfig) SANameOwnership() (owners map[string][]string, collisions map[string][]string) {
	if ipsec == nil || len(ipsec.VPNs) == 0 {
		return nil, nil
	}
	vpnNames := make([]string, 0, len(ipsec.VPNs))
	for name := range ipsec.VPNs {
		vpnNames = append(vpnNames, name)
	}
	sort.Strings(vpnNames)

	type saEntry struct {
		vpns      []string
		hasChild  bool
		sameGW    bool
		sharedGW  string
		connCount int
	}
	addVPN := func(e *saEntry, vpn string) {
		for _, have := range e.vpns {
			if have == vpn {
				return
			}
		}
		e.vpns = append(e.vpns, vpn)
	}

	connKeys := ipsec.GatewayConnectionKeys()
	entries := make(map[string]*saEntry)
	entryFor := func(sa string) *saEntry {
		e := entries[sa]
		if e == nil {
			e = &saEntry{sameGW: true}
			entries[sa] = e
		}
		return e
	}

	for _, vpn := range vpnNames {
		v := ipsec.VPNs[vpn]
		var gwObj string
		if gwName, gw, _ := ipsec.ResolveVPNGateway(v); gw != nil {
			gwObj = gwName
		}
		connKey := connKeys[vpn]
		if connKey == "" {
			connKey = ipsecname.SwanctlValue(vpn)
		}
		ce := entryFor(connKey)
		addVPN(ce, vpn)
		ce.connCount++
		if gwObj == "" {
			ce.sameGW = false
		} else if ce.connCount == 1 {
			ce.sharedGW = gwObj
		} else if ce.sharedGW != gwObj {
			ce.sameGW = false
		}

		var selectors []string
		if v != nil {
			for sel := range v.TrafficSelectors {
				selectors = append(selectors, sel)
			}
		}
		for _, child := range ipsecname.ChildSANames(vpn, selectors) {
			ke := entryFor(child)
			addVPN(ke, vpn)
			ke.hasChild = true
		}
	}

	owners = make(map[string][]string, len(entries))
	for sa, e := range entries {
		owners[sa] = e.vpns
		if len(e.vpns) < 2 {
			continue
		}
		// Intentional #15024 sharing: every contributor uses this name ONLY as
		// the shared connection of one defined gateway object.
		if !e.hasChild && e.sameGW && e.sharedGW != "" && e.connCount == len(e.vpns) {
			continue
		}
		if collisions == nil {
			collisions = make(map[string][]string)
		}
		collisions[sa] = e.vpns
	}
	return owners, collisions
}

// validateIPsecSANameCollisionsStrict rejects a config in which two IPsec VPNs render the same
// swanctl SA name (#9624, #19562).
//
// The renderer keeps child names unique only WITHIN one VPN (#5122). Across VPNs, several
// ordinary-looking configs render one name twice:
//   - VPN `a` with selector `b-c`, and VPN `a-b` with selector `c`, both render child `a-b-c`;
//   - VPN `blue` with selector `red` renders child `blue-red`, and VPN `blue-red` with no
//     selector renders child `blue-red`;
//   - gateway `hq-dc` (VPN `dc1`) renders connection `hq-dc`, while VPN `hq` with selector `dc`
//     (gateway `gw-hq`) renders child `hq-dc` (#19562).
//
// `swanctl --initiate --child <name>` and `swanctl --list-sas` identify SAs by name alone, so HA
// IPsec SA sync publishes an ambiguous string that HA attribution (#9511) will neither re-initiate
// nor sweep on a per-RG failover, and a name-based terminate can target the wrong IKE SA.
//
// Two VPNs intentionally sharing the SAME defined gateway object (#15024) share that gateway's
// connection name (and one RG) and are NOT rejected unless a VPN also renders that name as a
// child SA. A named-gateway VPN with traffic selectors renders under its gateway name plus its
// `<vpn>-<selector>` children (never its bare VPN name), so it is never falsely rejected on an
// unrendered VPN name (#19562).
//
// The names come from IPsecConfig.SANameOwnership (backed by ipsecname.ConnectionKeys and
// ipsecname.ChildSANames), the same derivation the renderer uses, so the gate checks exactly what
// renders. Every configured VPN takes part, including one the renderer would skip: the commit-time
// gates already reject most skip causes, and a collision with a skipped VPN is still one rename
// away from a real one.
func validateIPsecSANameCollisionsStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	_, collisions := cfg.Security.IPsec.SANameOwnership()
	if len(collisions) == 0 {
		return nil
	}

	saNames := make([]string, 0, len(collisions))
	for sa := range collisions {
		saNames = append(saNames, sa)
	}
	sort.Strings(saNames)
	sa := saNames[0]
	vpns := collisions[sa]
	quoted := make([]string, len(vpns))
	for i, vpn := range vpns {
		quoted[i] = fmt.Sprintf("%q", vpn)
	}
	return fmt.Errorf("security ipsec vpns %s all render the swanctl SA name %q: swanctl "+
		"identifies an SA by name alone, so it cannot tell these tunnels apart and HA "+
		"failover or terminate could target the wrong one or none; rename a VPN, gateway, "+
		"or traffic-selector",
		strings.Join(quoted, ", "), sa)
}

// validateIPsecGatewayNameCollisionStrict rejects a config in which a
// VPN with an inline/empty endpoint (no gateway object) has the same
// (sanitized) name as a gateway object that at least one other VPN
// references (#16676, R3-A16-01).
//
// Since #15024 a VPN referencing a defined gateway renders under the
// gateway name, while an inline VPN renders under its own name. Both
// share one swanctl connection namespace. Before #16676, an inline VPN
// named "siteA" beside gateway "siteA" referenced by VPN "zzz" folded
// into one connection; the first sorted member supplied the peer and
// the other's children negotiated with the wrong endpoint. #16676
// introduced the tolerant-path inline escape; #17731 made it
// config-wide, reserving gateway keys and adding prefixes as needed so
// even a gateway named "inline-<name>" cannot collide. This gate still
// rejects the ambiguous naming at commit so the operator renames one
// object. VPNs sharing the SAME gateway object intentionally share a
// connection (#15024) and are not rejected; an unreferenced gateway,
// and a VPN whose name equals its OWN referenced gateway, fold without
// a second peer.
func validateIPsecGatewayNameCollisionStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	ipsec := &cfg.Security.IPsec
	if len(ipsec.VPNs) == 0 || len(ipsec.Gateways) == 0 {
		return nil
	}
	// Gateway names (sanitized, as rendered) referenced as a gateway
	// object by at least one VPN.
	referenced := make(map[string]string) // sanitized gateway name -> gateway name
	for _, vpn := range ipsec.VPNs {
		if vpn == nil {
			continue
		}
		if gwName, gw, _ := ipsec.ResolveVPNGateway(vpn); gw != nil {
			referenced[ipsecname.SwanctlValue(gwName)] = gwName
		}
	}
	if len(referenced) == 0 {
		return nil
	}
	names := make([]string, 0, len(ipsec.VPNs))
	for name := range ipsec.VPNs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		vpn := ipsec.VPNs[name]
		if vpn == nil {
			continue
		}
		// Named-gateway VPNs intentionally share their gateway's
		// connection; only inline/empty (non-gateway-object) VPNs
		// key by their own name and can fold into it.
		if _, gw, _ := ipsec.ResolveVPNGateway(vpn); gw != nil {
			continue
		}
		key := ipsecname.SwanctlValue(name)
		if gwName, clash := referenced[key]; clash {
			return fmt.Errorf("security ipsec vpn %q has an inline ike gateway endpoint but its name "+
				"collides with ike gateway %q referenced by another vpn: strict commit rejects this "+
				"ambiguous naming even though tolerant rendering assigns distinct connection keys "+
				"(#16676/#17731) — rename the vpn or the gateway",
				name, gwName)
		}
	}
	return nil
}
