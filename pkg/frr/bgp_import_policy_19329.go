package frr

import (
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// bgp_import_policy_19329.go — #19329.
//
// FRR bgpd's bgp_input_modifier() evaluates inbound BGP route-maps
// (`neighbor <ip> route-map <name> in`) against a zero-initialized
// stack `struct bgp_path_info` whose `type` field is 0
// (ZEBRA_ROUTE_SYSTEM, never ZEBRA_ROUTE_BGP). Therefore
// `match source-protocol <proto>` NEVER matches on an inbound BGP
// route-map:
//
//   - An idiomatic Junos import reject term with `from protocol bgp`
//     never fires and falls through to the BGP default permit (a
//     fail-open route-filtering bypass).
//   - An import accept/set term with `from protocol bgp` and explicit
//     reject default drops every received route.
//   - A dual-use policy or composed chain carved on export under
//     #15157/#16869 (`permit: match source-protocol bgp` / `deny`)
//     shares that carved tail onto inbound attachments where
//     `match source-protocol bgp` fails to match and denies every
//     route reaching the tail/escape.
//
// Fix: emit a collision-guarded, direction-aware BGP import route-map
// alias ONLY when an inbound attachment differs from the shared map
// (any member has `from protocol`, or the shared map carries a #15157/
// #16869 carved export tail). Outbound `route-map ... out`, non-BGP
// route-maps, and import attachments with neither condition render
// byte-identically to before.

const (
	// bgpImportAliasSuffix19329 is inside the ReservedChainSuffix
	// namespace, so the strict policy-name gate already rejects any
	// operator policy-statement ending in it; bgpImportAliasCollision19329
	// and emittedRouteMapFinalCollision16867 guard tolerant loads and
	// cross-family collisions in final frrName space.
	bgpImportAliasSuffix19329         = config.BGPImportAliasSuffix
	bgpImportNarrowedAliasSuffix19329 = "-xpf-bgp-in-narrowed" + ReservedChainSuffix
)

func bgpImportAliasName19329(chain []string) string {
	return strings.Join(chain, "-") + bgpImportAliasSuffix19329
}

func bgpImportNarrowedAliasName19329(kept []string) string {
	return strings.Join(kept, "-") + bgpImportNarrowedAliasSuffix19329
}

// bgpImportChainHasFromProtocols19329 reports whether any member in
// chain carries a `from protocol` match clause that must be specialized
// for inbound BGP evaluation.
func bgpImportChainHasFromProtocols19329(chain []string, po *config.PolicyOptionsConfig) bool {
	if po == nil || po.PolicyStatements == nil {
		return false
	}
	for _, name := range chain {
		if config.BGPImportPolicyStatementNeedsSpecialization19329(po.PolicyStatements[name]) {
			return true
		}
	}
	return false
}

// bgpImportChainSharedMapIsCarved19329 reports whether the shared
// (non-import) route-map that chain would otherwise attach carries a
// #15157/#16869 carved export tail (`match source-protocol bgp` / `deny`).
func bgpImportChainSharedMapIsCarved19329(chain []string, po *config.PolicyOptionsConfig, carvedSingles, carvedComposed map[string]bool) bool {
	if len(chain) == 0 || po == nil || po.PolicyStatements == nil {
		return false
	}
	if len(chain) == 1 {
		name := chain[0]
		if !carvedSingles[name] {
			return false
		}
		ps := po.PolicyStatements[name]
		if ps == nil {
			return false
		}
		if ps.DefaultAction == "" {
			return true
		}
		return (ps.DefaultAction == "accept" || ps.DefaultAction == "reject") && policyHasNextPolicyTerm(ps)
	}
	cname := composedChainName(chain)
	if !carvedComposed[cname] {
		return false
	}
	return config.CarvedComposedExtraSequences16869(po, chain, true, "permit") > 0
}

// bgpImportChainNeedsAlias19329 reports whether an inbound BGP
// attachment for chain requires a direction-aware BGP import alias
// instead of sharing the base standalone/composed route-map.
func bgpImportChainNeedsAlias19329(chain []string, po *config.PolicyOptionsConfig, carvedSingles, carvedComposed map[string]bool) bool {
	if len(chain) == 0 || po == nil {
		return false
	}
	return bgpImportChainHasFromProtocols19329(chain, po) ||
		bgpImportChainSharedMapIsCarved19329(chain, po, carvedSingles, carvedComposed)
}

// bgpNeighborImportRefWithCarved19329 resolves a neighbor's inbound BGP
// route-map reference, swapping to the direction-aware BGP import alias
// whenever the chain needs inbound specialization (from protocol or
// carved export tail). Emptied-chain deny (#7625) takes precedence when
// every authored member is undefined.
func bgpNeighborImportRefWithCarved19329(n *config.BGPNeighbor, bgp *config.BGPConfig, globalImportChain []string, po *config.PolicyOptionsConfig, carvedSingles, carvedComposed map[string]bool) string {
	resolved := bgpNeighborImportChain(n, globalImportChain, po)
	if len(resolved) > 0 {
		if bgpImportChainNeedsAlias19329(resolved, po, carvedSingles, carvedComposed) {
			return bgpImportAliasName19329(resolved)
		}
		return bgpRouteMapRef(resolved)
	}
	return bgpChainRefOrEmptiedDeny(bgpNeighborAuthoredImport(n, bgp), resolved, po, false)
}

// collectAllBGPComposedExportCarved15157 builds the GLOBAL union
// (default instance + every VRF) of composed BGP export chain names
// whose fall-off tail carves under #15157. Shared by
// renderComposedBGPChains, protocols_render_bgp, and the #19329 BGP
// import alias collector/collision guard so none can drift.
func collectAllBGPComposedExportCarved15157(fc *FullConfig) map[string]bool {
	carved := make(map[string]bool)
	if fc == nil || fc.PolicyOptions == nil {
		return carved
	}
	mark := func(bgp *config.BGPConfig) {
		if !bgpExportBGPOnlyDefault15157(bgp, fc.PolicyOptions) {
			return
		}
		exportChains := make(map[string][]string)
		collectBGPComposedExportChains15157(bgp, fc.PolicyOptions, exportChains)
		for name := range exportChains {
			carved[name] = true
		}
	}
	mark(fc.BGP)
	for _, inst := range fc.Instances {
		mark(inst.BGP)
	}
	return carved
}

// collectInstanceCarvedMaps19329 computes single-instance carved single
// and composed export sets for direct generateProtocols callers that do
// not pass section-wide carved sets from buildManagedSection.
func collectInstanceCarvedMaps19329(bgp *config.BGPConfig, po *config.PolicyOptionsConfig) (map[string]bool, map[string]bool) {
	singles := make(map[string]bool)
	composed := make(map[string]bool)
	if bgp == nil || po == nil || !bgpExportBGPOnlyDefault15157(bgp, po) {
		return singles, composed
	}
	collectBGPExportCarved15157(bgp, po, singles)
	exportChains := make(map[string][]string)
	collectBGPComposedExportChains15157(bgp, po, exportChains)
	for name := range exportChains {
		composed[name] = true
	}
	return singles, composed
}

// visitBGPImportAliasSites19329 visits every non-narrowed BGP import
// attachment in fc that requires a direction-aware BGP import alias.
// Attachments overridden by a #10129 narrowed alias are skipped because
// they attach their own narrowed alias instead.
func visitBGPImportAliasSites19329(fc *FullConfig, visit func(alias string, chain []string)) {
	if fc == nil || fc.PolicyOptions == nil {
		return
	}
	po := fc.PolicyOptions
	carvedSingles := collectAllBGPExportCarved15157(fc)
	carvedComposed := collectAllBGPComposedExportCarved15157(fc)
	walk := func(bgp *config.BGPConfig) {
		if bgp == nil {
			return
		}
		globalImportChain := bgpGlobalImportChain(bgp, po)
		narrowedByWhere := make(map[string][]narrowedChainSite)
		for _, site := range narrowedChainSites(bgp, po) {
			if strings.HasSuffix(site.Where, " import") && narrowedAliasEligible10821(site, po) {
				narrowedByWhere[site.Where] = append(narrowedByWhere[site.Where], site)
			}
		}
		isNarrowedOverridden := func(n *config.BGPNeighbor, kept []string) bool {
			candidates := narrowedByWhere["neighbor "+n.Address+" import"]
			if len(candidates) == 0 {
				return false
			}
			authored := bgpNeighborAuthoredImport(n, bgp)
			for _, site := range candidates {
				if equalStringSlice(site.Authored, authored) && equalStringSlice(site.Kept, kept) {
					return true
				}
			}
			return false
		}
		for _, n := range bgp.Neighbors {
			if n == nil {
				continue
			}
			chain := bgpNeighborImportChain(n, globalImportChain, po)
			if len(chain) == 0 || isNarrowedOverridden(n, chain) {
				continue
			}
			if !bgpImportChainNeedsAlias19329(chain, po, carvedSingles, carvedComposed) {
				continue
			}
			visit(bgpImportAliasName19329(chain), chain)
		}
	}
	walk(fc.BGP)
	for _, inst := range fc.Instances {
		walk(inst.BGP)
	}
}

// collectBGPImportAliases19329 returns aliasName -> chain for every
// referenced direction-aware BGP import alias across fc (default
// instance + every VRF).
func collectBGPImportAliases19329(fc *FullConfig) map[string][]string {
	out := make(map[string][]string)
	visitBGPImportAliasSites19329(fc, func(alias string, chain []string) {
		if _, ok := out[alias]; ok {
			return
		}
		out[alias] = append([]string(nil), chain...)
	})
	return out
}

// renderBGPImportAlias19329 renders one direction-aware BGP import
// route-map alias (standalone or composed) using specialized inbound
// statements and plain BGP default-accept fall-through (never carved).
func (m *Manager) renderBGPImportAlias19329(po *config.PolicyOptionsConfig, aliasName string, chain []string) string {
	if po == nil || po.PolicyStatements == nil || len(chain) == 0 {
		return renderQuarantineDenyRouteMap(aliasName)
	}
	if len(chain) == 1 {
		ps := po.PolicyStatements[chain[0]]
		if ps == nil {
			return renderQuarantineDenyRouteMap(aliasName)
		}
		specialized := config.SpecializePolicyStatementForBGPImport19329(ps)
		if n := config.RouteMapSequenceCount(po, specialized); n > config.MaxRouteMapSequences {
			slog.Warn("oversized BGP import route-map alias: expansion would overflow FRR sequence numbers "+
				"and poison the reload; rendering an explicit DENY under this name instead — "+
				"inbound routes carrying this policy are rejected until the policy is reduced",
				"route-map", aliasName, "policy", chain[0], "sequences", n, "max", config.MaxRouteMapSequences)
			m.noteQuarantined(aliasName)
			return renderQuarantineDenyRouteMap(aliasName)
		}
		trailingAction := policyTrailingAction(chain[0], specialized, map[string]bool{chain[0]: true})
		return m.renderRouteMapForPolicyWithFallback(po, aliasName, specialized, trailingAction, "permit", false)
	}
	members := make([]namedPolicy, 0, len(chain))
	for _, memberName := range chain {
		ps := po.PolicyStatements[memberName]
		if ps == nil {
			continue
		}
		members = append(members, namedPolicy{
			name: memberName,
			stmt: config.SpecializePolicyStatementForBGPImport19329(ps),
		})
	}
	return m.composeChainRouteMap(po, aliasName, members, chainTail{
		fallbackAction: "permit",
		carvedBGPOnly:  false,
	})
}

// renderBGPImportAliases19329 emits every referenced direction-aware
// BGP import alias in deterministic sorted order.
func (m *Manager) renderBGPImportAliases19329(fc *FullConfig) string {
	aliases := collectBGPImportAliases19329(fc)
	if len(aliases) == 0 {
		return ""
	}
	names := make([]string, 0, len(aliases))
	for name := range aliases {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		b.WriteString(m.renderBGPImportAlias19329(fc.PolicyOptions, name, aliases[name]))
		b.WriteString("!\n")
	}
	return b.String()
}

// bgpImportAliasCollision19329 is the render-side fail-closed collision
// belt for direction-aware BGP import aliases (#19329). It checks
// collisions in final frrName space against operator policy-statements,
// fixed reserved generated maps (#16871), distinct import chains,
// composed BGP chains, and narrowed-chain aliases.
func bgpImportAliasCollision19329(fc *FullConfig) error {
	if fc == nil || fc.PolicyOptions == nil {
		return nil
	}
	operatorNames := make([]string, 0, len(fc.PolicyOptions.PolicyStatements))
	for name := range fc.PolicyOptions.PolicyStatements {
		operatorNames = append(operatorNames, name)
	}
	sort.Strings(operatorNames)
	opByFinal := make(map[string]string, len(operatorNames))
	for _, opName := range operatorNames {
		opFinal := frrName(opName)
		if _, exists := opByFinal[opFinal]; !exists {
			opByFinal[opFinal] = opName
		}
	}
	reservedByFinal := make(map[string]reservedGeneratedRouteMap16871, len(reservedGeneratedRouteMaps16871))
	for _, reserved := range reservedGeneratedRouteMaps16871 {
		rFinal := frrName(reserved.name)
		if _, exists := reservedByFinal[rFinal]; !exists {
			reservedByFinal[rFinal] = reserved
		}
	}

	type aliasIdentity struct {
		raw   string
		chain []string
	}
	seen := make(map[string]aliasIdentity)
	var firstErr error
	visitBGPImportAliasSites19329(fc, func(alias string, chain []string) {
		if firstErr != nil {
			return
		}
		final := frrName(alias)
		if prev, ok := seen[final]; ok {
			if !equalStringSlice(prev.chain, chain) {
				firstErr = fmt.Errorf(
					"BGP import policy chains %v and %v derive the same import alias "+
						"route-map name %q; FRR would merge them — rename a policy-statement "+
						"to disambiguate (#19329)", prev.chain, chain, final)
			}
			return
		}
		if opName, ok := opByFinal[final]; ok {
			firstErr = fmt.Errorf(
				"BGP import route-map alias %q (rendered %q, from chain %v) collides "+
					"with operator policy-statement %q; FRR merges same-named route-maps — "+
					"refusing to render (rename the policy-statement, #19329)",
				alias, final, chain, opName)
			return
		}
		if reserved, ok := reservedByFinal[final]; ok {
			firstErr = fmt.Errorf(
				"BGP import route-map alias %q (rendered %q, from chain %v) collides "+
					"with reserved %s route-map (%s); FRR merges same-named route-maps — "+
					"refusing to render (#19329)",
				alias, final, chain, reserved.kind, reserved.ref)
			return
		}
		seen[final] = aliasIdentity{raw: alias, chain: append([]string(nil), chain...)}
	})
	if firstErr != nil {
		return firstErr
	}
	if len(seen) == 0 {
		return nil
	}

	composed := make(map[string][]string)
	collectBGPComposedChains(fc.BGP, fc.PolicyOptions, composed)
	for _, inst := range fc.Instances {
		collectBGPComposedChains(inst.BGP, fc.PolicyOptions, composed)
	}
	composedNames := make([]string, 0, len(composed))
	for name := range composed {
		composedNames = append(composedNames, name)
	}
	sort.Strings(composedNames)
	for _, composedName := range composedNames {
		final := frrName(composedName)
		if alias, ok := seen[final]; ok {
			return fmt.Errorf(
				"BGP import route-map alias %q (rendered %q) collides with composed BGP chain %q (#19329)",
				alias.raw, final, strings.Join(composed[composedName], ","))
		}
	}

	narrowed := narrowedAliasSpecs19329(fc)
	narrowedNames := make([]string, 0, len(narrowed))
	for name := range narrowed {
		narrowedNames = append(narrowedNames, name)
	}
	sort.Strings(narrowedNames)
	for _, narrowedName := range narrowedNames {
		final := frrName(narrowedName)
		if alias, ok := seen[final]; ok {
			return fmt.Errorf(
				"BGP import route-map alias %q (rendered %q) collides with narrowed chain alias %q (#19329)",
				alias.raw, final, narrowedName)
		}
	}
	return nil
}

// narrowedAliasSpec19329 pairs a narrowed surviving chain with whether
// it is specialized for inbound BGP evaluation (#19329).
type narrowedAliasSpec19329 struct {
	kept      []string
	bgpImport bool
}

// narrowedSiteIsBGPImportSpecialized19329 reports whether a narrowed
// BGP attachment is an inbound site whose kept members carry `from
// protocol` clauses requiring inbound specialization.
func narrowedSiteIsBGPImportSpecialized19329(site narrowedChainSite, po *config.PolicyOptionsConfig) bool {
	return strings.HasSuffix(site.Where, " import") && bgpImportChainHasFromProtocols19329(site.Kept, po)
}

// narrowedSiteAliasName19329 returns the alias route-map name for an
// eligible narrowed chain site, keeping export and no-from-protocol
// import sites on the pre-#19329 name while giving specialized inbound
// sites their own direction-aware narrowed alias.
func narrowedSiteAliasName19329(site narrowedChainSite, po *config.PolicyOptionsConfig) string {
	if narrowedSiteIsBGPImportSpecialized19329(site, po) {
		return bgpImportNarrowedAliasName19329(site.Kept)
	}
	return narrowedAliasName10129(site.Kept)
}

// narrowedAliasSpecs19329 collects all eligible narrowed aliases across
// fc with their direction specialization bit.
func narrowedAliasSpecs19329(fc *FullConfig) map[string]narrowedAliasSpec19329 {
	out := make(map[string]narrowedAliasSpec19329)
	if fc == nil || fc.PolicyOptions == nil {
		return out
	}
	add := func(bgp *config.BGPConfig) {
		for _, site := range narrowedChainSites(bgp, fc.PolicyOptions) {
			if !narrowedAliasEligible10821(site, fc.PolicyOptions) {
				continue
			}
			bgpImport := narrowedSiteIsBGPImportSpecialized19329(site, fc.PolicyOptions)
			name := narrowedSiteAliasName19329(site, fc.PolicyOptions)
			out[name] = narrowedAliasSpec19329{
				kept:      append([]string(nil), site.Kept...),
				bgpImport: bgpImport,
			}
		}
	}
	add(fc.BGP)
	for _, inst := range fc.Instances {
		add(inst.BGP)
	}
	return out
}

// renderNarrowedChainAliasForDirection19329 renders a deny-terminated
// narrowed alias, specializing member statements for inbound BGP
// evaluation when bgpImport is true.
func (m *Manager) renderNarrowedChainAliasForDirection19329(po *config.PolicyOptionsConfig, kept []string, bgpImport bool) (string, string) {
	if !bgpImport || !bgpImportChainHasFromProtocols19329(kept, po) {
		return m.renderNarrowedChainAlias10129(po, kept)
	}
	name := bgpImportNarrowedAliasName19329(kept)
	if po == nil || po.PolicyStatements == nil || len(kept) == 0 {
		return name, renderQuarantineDenyRouteMap(name)
	}
	if len(kept) == 1 {
		ps := po.PolicyStatements[kept[0]]
		if ps == nil {
			return name, renderQuarantineDenyRouteMap(name)
		}
		specialized := config.SpecializePolicyStatementForBGPImport19329(ps)
		if n := config.RouteMapSequenceCount(po, specialized); n > config.MaxRouteMapSequences {
			slog.Warn("oversized narrowed BGP import route-map alias: expansion would overflow FRR "+
				"sequence numbers and poison the reload; rendering an explicit DENY under this name instead",
				"route-map", name, "policy", kept[0], "sequences", n, "max", config.MaxRouteMapSequences)
			m.noteQuarantined(name)
			return name, renderQuarantineDenyRouteMap(name)
		}
		return name, m.renderRouteMapForPolicyWithFallback(
			po, name, specialized, policyTrailingAction(kept[0], specialized, nil), "deny", false)
	}
	members := make([]namedPolicy, 0, len(kept))
	for _, memberName := range kept {
		ps := po.PolicyStatements[memberName]
		if ps == nil {
			continue
		}
		members = append(members, namedPolicy{
			name: memberName,
			stmt: config.SpecializePolicyStatementForBGPImport19329(ps),
		})
	}
	return name, m.composeChainRouteMap(po, name, members, chainTail{
		fallbackAction: "deny",
		carvedBGPOnly:  false,
	})
}
