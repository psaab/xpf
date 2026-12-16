package config

import (
	"sort"
	"strings"
)

// diffSecurityZonesImpact classifies `security zones` changes (#20190). The
// userspace AF_XDP binding-plan key includes an interface only when its Zone
// is non-empty, so moving an interface between unzoned and zoned (first zone
// added or last zone removed) changes the binding-plan key and triggers full
// worker teardown and rebind with quiesce. Edits that leave the set of zoned
// interfaces unchanged (zone rename moving an interface from one zone to
// another, host-inbound-traffic, screen, address-book, or description edits)
// remain hot-snapshot.
func diffSecurityZonesImpact(oNodes, nNodes []*Node) []ImpactChange {
	oZoned := collectZonedInterfacesForImpact(oNodes)
	nZoned := collectZonedInterfacesForImpact(nNodes)

	toggled := symmetricDiffSortedStrings(oZoned, nZoned)
	if len(toggled) == 0 {
		return []ImpactChange{makeHotChange("security-zones", "security zones", oNodes, nNodes)}
	}
	return []ImpactChange{
		{
			Kind:        "security-zones",
			Verb:        diffVerb(oNodes, nNodes),
			Path:        "security zones",
			Impact:      ImpactPortRestart,
			PortRestart: true,
			Ports:       basePortsFromIfacesForImpact(toggled),
			RestartWhy:  "zone interface binding membership changed (" + strings.Join(toggled, ", ") + ")",
			RestartCost: "AF_XDP bindings reconciled; dataplane workers quiesced and rebound",
		},
	}
}

func collectZonedInterfacesForImpact(nodes []*Node) map[string]struct{} {
	out := make(map[string]struct{})
	sec := &SecurityConfig{Zones: make(map[string]*ZoneConfig)}
	for _, n := range nodes {
		if n == nil {
			continue
		}
		_ = compileZones(n, sec)
	}
	for _, z := range sec.Zones {
		if z == nil {
			continue
		}
		for _, iface := range z.Interfaces {
			if iface != "" {
				out[iface] = struct{}{}
			}
		}
	}
	return out
}

// diffBridgeDomainsImpact classifies `bridge-domains` changes (#20190). Every
// bridge-domain member interface is hashed into the userspace AF_XDP
// binding-plan key (`bd_member=<bd>/<linux>/<ifindex>/<rx>`), so adding or
// removing a bridge-domain member (or adding/deleting a bridge domain with
// members) changes the binding plan and triggers full worker teardown/rebind.
// Non-member edits (such as vlan-id-list or bridge-options) remain hot-snapshot.
func diffBridgeDomainsImpact(oRoots, nRoots []*Node) []ImpactChange {
	oBDs := collectNamedChildren(oRoots)
	nBDs := collectNamedChildren(nRoots)
	oMembersByBD := collectBridgeDomainMembersForImpact(oRoots)
	nMembersByBD := collectBridgeDomainMembersForImpact(nRoots)

	names := sortedUnionKeys(oBDs, nBDs)
	var out []ImpactChange
	for _, bdName := range names {
		oNodes := oBDs[bdName]
		nNodes := nBDs[bdName]
		if canonicalNodesText(oNodes) == canonicalNodesText(nNodes) {
			continue
		}
		path := "bridge-domains " + bdName
		changedMembers := symmetricDiffSortedStrings(oMembersByBD[bdName], nMembersByBD[bdName])
		if len(changedMembers) > 0 {
			out = append(out, ImpactChange{
				Kind:        "bridge-domain",
				Verb:        diffVerb(oNodes, nNodes),
				Path:        path,
				Impact:      ImpactPortRestart,
				PortRestart: true,
				Ports:       basePortsFromIfacesForImpact(changedMembers),
				RestartWhy:  "bridge-domain member interfaces changed (" + strings.Join(changedMembers, ", ") + ")",
				RestartCost: "AF_XDP bindings reconciled; dataplane workers quiesced and rebound",
			})
		} else {
			out = append(out, makeHotChange("bridge-domain", path, oNodes, nNodes))
		}
	}
	if len(out) == 0 {
		return []ImpactChange{makeHotChange("bridge-domains", "bridge-domains", oRoots, nRoots)}
	}
	return out
}

func collectBridgeDomainMembersForImpact(roots []*Node) map[string]map[string]struct{} {
	var bds []*BridgeDomainConfig
	var warnings []string
	for _, r := range roots {
		if r == nil {
			continue
		}
		_ = compileBridgeDomains(r, &bds, true, &warnings)
	}
	out := make(map[string]map[string]struct{}, len(bds))
	for _, bd := range bds {
		if bd == nil || bd.Name == "" {
			continue
		}
		m := out[bd.Name]
		if m == nil {
			m = make(map[string]struct{}, len(bd.Members))
			out[bd.Name] = m
		}
		for _, member := range bd.Members {
			if member != "" {
				m[member] = struct{}{}
			}
		}
	}
	return out
}

func symmetricDiffSortedStrings(a, b map[string]struct{}) []string {
	var out []string
	for k := range a {
		if _, ok := b[k]; !ok {
			out = append(out, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func basePortsFromIfacesForImpact(ifaces []string) []string {
	seen := make(map[string]struct{}, len(ifaces))
	for _, iface := range ifaces {
		base, _, _ := strings.Cut(iface, ".")
		if base != "" {
			seen[base] = struct{}{}
		}
	}
	ports := make([]string, 0, len(seen))
	for p := range seen {
		ports = append(ports, p)
	}
	sort.Strings(ports)
	return ports
}
