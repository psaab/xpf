package frr

// bgp_default_export_15157.go — #15157 (B08-02).
//
// #14586 originates the routes a neighbour's export policy selects by
// emitting router-global `redistribute <proto> route-map
// <policy>-<proto>-xpf-redist`. Redistribution is router-global in FRR,
// so those routes enter the SHARED BGP RIB of the instance — every
// neighbour of the instance can then advertise them, not just the peer
// whose export originated them.
//
// Junos does not leak this way. A neighbour with NO export policy (or
// whose export chain falls off its end) advertises under the Junos
// default export policy, which permits only active routes in the BGP
// RIB itself — i.e. routes whose source-protocol is bgp — and denies
// everything else, including routes redistributed (originated) into
// the RIB by ANOTHER neighbour's export. This file restores that
// boundary without touching the per-peer gates that already exist:
//
//  1. When any #14586 origination exists in an instance, every
//     neighbour/AF whose effective export is EMPTY (no attachment
//     today) gets the generated `xpf-default-export-xpf-chain`
//     route-map: permit `match source-protocol bgp`, then deny. The
//     name ends in ReservedChainSuffix like the other generated chain
//     maps. It IS derivable by composedChainName —
//     composedChainName(["xpf","default-export"]) is byte-identical to
//     it (#16871) — so bgpComposedChainCollision consults
//     reservedGeneratedRouteMaps16871 and refuses the apply when a
//     legally named chain joins into it, and the collision belt below
//     refuses the apply if an operator policy forges the exact name.
//  2. The #2998 plain `permit` tail of EXPORT maps (single via
//     renderRouteMapForPolicyExport15157, composed via
//     renderComposedRouteMapExport15157) becomes, in an instance with
//     origination, the same carved pair — permit BGP-sourced, deny
//     the rest — so a redistributed route an export term did not
//     select cannot ride the tail out of a neighbour that DOES have
//     an export whose chain ends without a final reject. Import maps
//     keep the plain permit; explicit accept/reject defaults are
//     untouched; instances with no origination render byte-identically.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// bgpDefaultExportName15157 is the reserved generated route-map that
// carries the Junos default export (permit BGP-sourced, deny rest) for
// neighbours with an empty effective export in an instance that has
// #14586 origination. It ends in ReservedChainSuffix, the namespace the
// strict commit path forbids operator policy-statements from using;
// the render-side collision belt below covers the lenient path exactly
// as emptiedChainDenyCollision does for the #7625 deny.
const bgpDefaultExportName15157 = config.BGPDefaultExportName

// bgpInstanceHasOrigination15157 reports whether this BGP instance
// originates any non-self route from its effective export chains. The
// shared config predicate is used by both the strict #5701 gate and
// the renderer's #15157 carve trigger.
func bgpInstanceHasOrigination15157(bgp *config.BGPConfig, po *config.PolicyOptionsConfig) bool {
	return config.BGPHasOriginationForCarvedExport16890(bgp, po)
}

// bgpExportBGPOnlyDefault15157 is the per-instance trigger shared by
// every #15157 carve: origination exists in this instance.
func bgpExportBGPOnlyDefault15157(bgp *config.BGPConfig, po *config.PolicyOptionsConfig) bool {
	return bgpInstanceHasOrigination15157(bgp, po)
}

// bgpNeighborNeedsDefaultExport15157 reports whether neighbour n (in
// bgp) must attach the generated default-export map: origination
// exists in the instance AND the neighbour's effective export resolves
// to no attachment at all (empty authored chain, or an authored chain
// of bare protocol tokens only — those render as redistribute verbs,
// never as a route-map out, so the Junos default export still applies
// to what the peer advertises from the shared RIB; the bare-token
// redistribution itself is operator-authored and unchanged).
//
// A chain emptied by ghost policies resolves to the #7625 deny, which
// already denies everything — strictly stronger than the default
// export — so it does NOT need (and must not be overridden by) the
// default-export map.
func bgpNeighborNeedsDefaultExport15157(n *config.BGPNeighbor, bgp *config.BGPConfig, globalExportChain []string, po *config.PolicyOptionsConfig) bool {
	if n == nil || bgp == nil {
		return false
	}
	if !bgpExportBGPOnlyDefault15157(bgp, po) {
		return false
	}
	ref := bgpNeighborExportChainRef(n, bgp, globalExportChain, po)
	return ref == ""
}

// bgpGlobalBareExportProtocols20202 delegates to the shared pkg/config SSOT
// (#20202, #20113) so render-side default-export generation and commit-time
// collision gating always compute the exact same bare-token protocol list.
func bgpGlobalBareExportProtocols20202(bgp *config.BGPConfig, po *config.PolicyOptionsConfig) []string {
	return config.BGPGlobalBareExportProtocols20202(bgp, po)
}

// bgpBareDefaultExportName20202 delegates to config.BGPBareDefaultExportName20202
// so render and commit-time collision gates cannot drift on the generated name.
func bgpBareDefaultExportName20202(protos []string) string {
	return config.BGPBareDefaultExportName20202(protos)
}

// bgpNeighborDefaultExport20202 returns the generated #15157 default-export
// route-map name and any inherited global bare-token source protocols for
// neighbor n, or ("", nil) when n does not attach a default-export map.
//
// When another neighbor in the same BGP instance originates routes via a
// defined export policy (#15157), a neighbor inheriting a global bare-token
// export (e.g. `protocols bgp export static`) must keep advertising both BGP
// routes and those explicitly exported global bare-token source protocols,
// while still denying unrelated routes originated by other peers (#20202).
func bgpNeighborDefaultExport20202(n *config.BGPNeighbor, bgp *config.BGPConfig, globalExportChain []string, po *config.PolicyOptionsConfig) (string, []string) {
	if !bgpNeighborNeedsDefaultExport15157(n, bgp, globalExportChain, po) {
		return "", nil
	}
	if !hasNonEmptyPolicy(n.Export) {
		if protos := bgpGlobalBareExportProtocols20202(bgp, po); len(protos) > 0 {
			return bgpBareDefaultExportName20202(protos), protos
		}
	}
	return bgpDefaultExportName15157, nil
}

// bgpNeighborExportRef is what the neighbor export render sites in
// protocols_render_bgp.go call: the normal chain reference or the #7625
// emptied-chain deny (via bgpNeighborExportChainRef), else the generated
// default-export map when #15157/#20202 requires it, else "".
func bgpNeighborExportRef(n *config.BGPNeighbor, bgp *config.BGPConfig, globalExportChain []string, po *config.PolicyOptionsConfig) string {
	if ref := bgpNeighborExportChainRef(n, bgp, globalExportChain, po); ref != "" {
		return ref
	}
	if name, _ := bgpNeighborDefaultExport20202(n, bgp, globalExportChain, po); name != "" {
		return name
	}
	return ""
}

// bgpUsesDefaultExport15157 reports whether any neighbour in bgp
// attaches the plain BGP-only generated default-export map.
func bgpUsesDefaultExport15157(bgp *config.BGPConfig, po *config.PolicyOptionsConfig) bool {
	if bgp == nil {
		return false
	}
	globalExportChain := bgpGlobalExportChain(bgp, po)
	for _, n := range bgp.Neighbors {
		if name, _ := bgpNeighborDefaultExport20202(n, bgp, globalExportChain, po); name == bgpDefaultExportName15157 {
			return true
		}
	}
	return false
}

// collectBGPDefaultExportMaps20202 collects every generated #15157/#20202
// default-export route-map referenced across fc.BGP and every VRF instance,
// mapping route-map name -> extra bare-token source protocols (nil for the
// plain BGP-only xpf-default-export-xpf-chain map).
func collectBGPDefaultExportMaps20202(fc *FullConfig) map[string][]string {
	if fc == nil {
		return nil
	}
	maps := make(map[string][]string)
	visit := func(bgp *config.BGPConfig) {
		if bgp == nil {
			return
		}
		globalExportChain := bgpGlobalExportChain(bgp, fc.PolicyOptions)
		for _, n := range bgp.Neighbors {
			if name, protos := bgpNeighborDefaultExport20202(n, bgp, globalExportChain, fc.PolicyOptions); name != "" {
				if _, exists := maps[name]; !exists {
					maps[name] = protos
				}
			}
		}
	}
	visit(fc.BGP)
	for _, inst := range fc.Instances {
		visit(inst.BGP)
	}
	return maps
}

// renderBGPDefaultExport15157 emits the DEFINITION of every generated
// default-export map referenced in fc (default instance or any VRF), and ""
// when none is referenced — so a config with no #14586 origination, or where
// every neighbour carries its own export, renders byte-identically to before.
// Plain empty exports permit routes sourced from BGP itself and deny the rest;
// inherited global bare-token exports additionally permit their explicitly
// redistributed source protocol(s) while still denying unrelated peer
// originations (#20202).
func (m *Manager) renderBGPDefaultExport15157(fc *FullConfig) string {
	maps := collectBGPDefaultExportMaps20202(fc)
	if len(maps) == 0 {
		return ""
	}
	names := make([]string, 0, len(maps))
	for name := range maps {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		protos := maps[name]
		seq := 10
		fmt.Fprintf(&b, "route-map %s permit %d\n", frrName(name), seq)
		b.WriteString(" match source-protocol bgp\n")
		b.WriteString("exit\n")
		seq += 10
		for _, p := range protos {
			fmt.Fprintf(&b, "route-map %s permit %d\n", frrName(name), seq)
			fmt.Fprintf(&b, " match source-protocol %s\n", p)
			b.WriteString("exit\n")
			seq += 10
		}
		fmt.Fprintf(&b, "route-map %s deny %d\n", frrName(name), seq)
		b.WriteString("exit\n")
		b.WriteString("!\n")
	}
	return b.String()
}

// bgpDefaultExportCollision15157 is the render-side fail-closed guard
// for every generated default-export name (#15157, #20202), mirroring
// emptiedChainDenyCollision (#7625). FRR merges same-named route-map
// definitions, so an operator policy-statement of this exact name
// would fuse its (possibly permit) sequences into the default export
// and reopen the cross-neighbour leak. The strict commit path already
// forbids the ReservedChainSuffix namespace; this covers the lenient
// load / peer-sync path that reaches the renderer without that gate.
// It fires only when the map is actually referenced, exactly like the
// #7625 belt.
func bgpDefaultExportCollision15157(fc *FullConfig) error {
	if fc == nil || fc.PolicyOptions == nil {
		return nil
	}
	maps := collectBGPDefaultExportMaps20202(fc)
	if len(maps) == 0 {
		return nil
	}
	names := make([]string, 0, len(maps))
	for name := range maps {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := fc.PolicyOptions.PolicyStatements[name]; ok {
			return fmt.Errorf(
				"the reserved default-export route-map %q collides with an operator "+
					"policy-statement of that exact name; FRR merges same-named route-maps, so "+
					"the operator policy's sequences would fuse into the Junos default export "+
					"and could reopen the cross-neighbour route leak it closes — refusing to "+
					"render (rename the policy-statement, #15157)", name)
		}
	}
	return nil
}

// bgpExportOriginationInstances15157 returns the set of BGP instances
// (by pointer identity of their *config.BGPConfig) in fc that have
// #14586 origination. generatePolicyOptions renders ALL policies once
// for the whole section, but the #15157 carved tail is a per-instance
// property: a policy used as an export in an originating instance and
// only as an import (or in a non-originating instance) elsewhere must
// carve only where origination exists. The collectors below therefore
// key the carve by policy name over originating instances only.
func bgpAnyInstanceHasOrigination15157(fc *FullConfig) bool {
	if fc == nil {
		return false
	}
	if bgpInstanceHasOrigination15157(fc.BGP, fc.PolicyOptions) {
		return true
	}
	for _, inst := range fc.Instances {
		if bgpInstanceHasOrigination15157(inst.BGP, fc.PolicyOptions) {
			return true
		}
	}
	return false
}
