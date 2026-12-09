package frr

import (
	"fmt"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
)

// narrowedAliasSuffix10129 is deliberately inside the existing reserved chain
// namespace. The strict policy-name gate already rejects operator names ending
// in ReservedChainSuffix; the render-side collision belt below additionally
// covers tolerant Load / peer-sync / rollback paths and collisions with
// generated composed and emptied-chain names.
const narrowedAliasSuffix10129 = "-xpf-narrowed" + ReservedChainSuffix

// narrowedAliasName10129 derives the per-surviving-chain route-map alias. It
// is injective only over policy names without the separator, so the collision
// belt must reject distinct chains that derive the same FRR name.
func narrowedAliasName10129(kept []string) string {
	return strings.Join(kept, "-") + narrowedAliasSuffix10129
}

// policyTermHasAuthoredMatch10129 mirrors every PolicyTerm field that can
// produce a rendered match clause. A term with any one of these fields is not
// treated as match-all by the rollout classifier, even if a lenient render
// later omits an invalid reference; that conservative result cannot authorize
// a behavior flip.
func policyTermHasAuthoredMatch10129(term *config.PolicyTerm) bool {
	return term != nil &&
		(len(term.FromProtocols) > 0 ||
			len(term.PrefixList) > 0 ||
			len(term.FromCommunity) > 0 ||
			len(term.FromASPath) > 0 ||
			len(term.RouteFilters) > 0)
}

// narrowedSurvivorShape10129 classifies the surviving member chain for
// measurement and rollout. The shape is intentionally separate from
// GhostsAreSuffix: member position decides whether synthesis deletes later
// survivors, while the survivor body decides whether a trailing deny is
// reachable.
func narrowedSurvivorShape10129(kept []string, po *config.PolicyOptionsConfig) string {
	return narrowedSurvivorShapeForDirection19329(kept, po, false)
}

// narrowedSurvivorShapeForDirection19329 classifies the surviving member chain
// for the actual direction being rendered. For BGP import sites whose kept
// members carry `from protocol` clauses (#19329), it evaluates sequence bounds
// and body shape against SpecializePolicyStatementForBGPImport19329 so an
// unspecialized overflow from omitted non-BGP terms cannot misclassify the
// survivor as "quarantined", drop the #10129 narrowed deny alias, and fall
// back fail-open to `<kept>-xpf-bgp-in-xpf-chain` with trailing permit.
func narrowedSurvivorShapeForDirection19329(kept []string, po *config.PolicyOptionsConfig, bgpImport bool) string {
	if len(kept) == 0 {
		return "empty"
	}
	if po == nil || po.PolicyStatements == nil {
		return "empty"
	}
	stmts := po.PolicyStatements
	if bgpImport && bgpImportChainHasFromProtocols19329(kept, po) {
		stmts = make(map[string]*config.PolicyStatement, len(kept))
		for _, name := range kept {
			if ps := po.PolicyStatements[name]; ps != nil {
				stmts[name] = config.SpecializePolicyStatementForBGPImport19329(ps)
			}
		}
	}
	// The renderer's #5701/#5732 quarantine uses these exact predicates and
	// emits a bounded deny; classify it separately so census and alias
	// eligibility never count an already-denied attachment as fall-through.
	if len(kept) == 1 {
		if ps := stmts[kept[0]]; ps != nil &&
			config.RouteMapSequenceCount(po, ps) > config.MaxRouteMapSequences {
			return "quarantined"
		}
	} else if config.ComposedChainSequenceCount(po, stmts, kept) > config.MaxRouteMapSequences {
		return "quarantined"
	}
	sawEmpty := false
	for _, name := range kept {
		ps := stmts[name]
		if ps == nil {
			continue
		}
		if (ps.DefaultAction == "accept" || ps.DefaultAction == "reject") &&
			!policyHasNextPolicyTerm(ps) {
			return "terminating-default"
		}
		if len(ps.Terms) == 0 && ps.DefaultThen == nil {
			sawEmpty = true
			continue
		}
		for _, term := range ps.Terms {
			if term == nil {
				continue
			}
			// `next policy` transfers every matching route around this
			// member's remaining terms and explicit default. Later
			// unconditional actions therefore cannot prove that the
			// survivor terminates before the next member / fallback.
			if term.NextPolicy && term.Action == "" && !term.NextTerm {
				break
			}
			if (term.NextPolicy && term.Action != "") || (term.NextTerm && term.Action != "") ||
				(term.NextTerm && term.NextPolicy) {
				// Contradictory continuations render as deny: matching routes
				// terminate while non-matching routes continue.
				if !policyTermHasAuthoredMatch10129(term) {
					return "match-all"
				}
				continue
			}
			// Any unconditional terminating term stops FRR/Junos
			// evaluation, even when later terms are present.
			if !policyTermHasAuthoredMatch10129(term) &&
				(term.Action == "accept" || term.Action == "reject") {
				return "match-all"
			}
		}
	}
	if sawEmpty {
		allEmpty := true
		for _, name := range kept {
			ps := stmts[name]
			if ps != nil && (len(ps.Terms) != 0 || ps.DefaultAction != "" || ps.DefaultThen != nil) {
				allEmpty = false
				break
			}
		}
		if allEmpty {
			return "empty"
		}
	}
	return "fall-through"
}

// narrowedAliasEligible10129 identifies the suffix-safe subset whose missing
// authored members can be closed without changing the surviving chain
// semantics. Explicit defaults and match-all terms with no `next policy`
// remain on the shared map because every route terminates before a fallback.
// Fall-through and empty survivors receive a private deny alias; a next-policy
// term also makes its private deny landing sequence reachable.
func narrowedAliasEligible10129(site narrowedChainSite, po *config.PolicyOptionsConfig) bool {
	if len(site.Kept) == 0 || !site.GhostsAreSuffix {
		return false
	}
	shape := narrowedSurvivorShapeForDirection19329(site.Kept, po, strings.HasSuffix(site.Where, " import"))
	return shape == "fall-through" || shape == "empty"
}

// narrowedAliasEligible10821 is the alias eligibility predicate. It is
// deliberately identical to the suffix-safe predicate: a trailing deny
// appended after all survivors cannot restore a ghost authored before or
// between survivors, because that ghost was ordered to preempt the
// survivors' permits. Refusing such sites in narrowedAliasCollision10129
// (unless every ghost follows a provable terminator) is the only
// fail-closed rendering; attaching survivors-then-trailing-deny would
// accept routes the ghost would have rejected (#14700).
func narrowedAliasEligible10821(site narrowedChainSite, po *config.PolicyOptionsConfig) bool {
	return narrowedAliasEligible10129(site, po)
}

// narrowedGhostsAfterTerminator10821 reports whether every ghost is after a
// kept prefix that provably terminates for every route. In that case the ghost
// is unreachable and the existing shared map is safe. A missing/unknown
// direction or any reachable ghost is not proof and must fail closed.
//
// A bare protocol token counts as a non-ghost only for a site whose authored
// list is the inherited GLOBAL export list (#15159); narrowedChainSites only
// reports global-scope sites with a dropped member when the neighbour has no
// own export, so an export site here is global exactly when no neighbour in
// the same render carries this authored list as its own — the caller cannot
// distinguish the two from the site alone, and treating the token as a ghost
// (the conservative reading) only ever makes this proof fail closed, never
// open: a global token after a terminator needs no proof, because the site
// is not reported at all in that scope.
func narrowedGhostsAfterTerminator10821(site narrowedChainSite, po *config.PolicyOptionsConfig) bool {
	if po == nil {
		return false
	}
	export := strings.HasSuffix(site.Where, " export")
	if !export && !strings.HasSuffix(site.Where, " import") {
		return false
	}
	var prefix []string
	sawGhost := false
	for _, name := range site.Authored {
		if name == "" {
			continue
		}
		if isDefinedPolicyStatement(name, po) {
			prefix = append(prefix, name)
			continue
		}
		sawGhost = true
		shape := narrowedSurvivorShapeForDirection19329(prefix, po, !export)
		if shape != "terminating-default" && shape != "match-all" {
			return false
		}
	}
	return sawGhost
}

// renderNarrowedChainAlias10129 renders a deny-terminated attached-map alias
// without mutating the shared standalone or composed map. Explicit member
// defaults still govern ordinary fall-through; `next policy` may bypass them
// and reaches the alias's fail-closed landing sequence.
func (m *Manager) renderNarrowedChainAlias10129(po *config.PolicyOptionsConfig, kept []string) (string, string) {
	name := narrowedAliasName10129(kept)
	if po == nil || po.PolicyStatements == nil {
		return name, renderQuarantineDenyRouteMap(name)
	}
	if len(kept) == 1 {
		ps := po.PolicyStatements[kept[0]]
		if ps == nil {
			return name, renderQuarantineDenyRouteMap(name)
		}
		// Standalone aliases use the fail-closed non-BGP default for a
		// no-default policy while preserving explicit accept/reject.
		return name, m.renderRouteMapForPolicyWithFallback(
			po, name, ps, policyTrailingAction(kept[0], ps, nil), "deny", false)
	}
	return name, m.renderComposedRouteMapWithDefault(po, name, kept, "deny", false)
}

// narrowedAliasCollision10129 is the render-side collision belt for the
// production narrowed alias attachment. It checks the same-name merge
// hazards: operator policy, every reserved generated name
// (reservedGeneratedRouteMaps16871, which includes the #7625 emptied deny),
// two distinct narrowed survivors, and composed chains (checked below).
func narrowedAliasCollision10129(fc *FullConfig) error {
	if fc == nil || fc.PolicyOptions == nil {
		return nil
	}
	var sites []narrowedChainSite
	add := func(bgp *config.BGPConfig) {
		sites = append(sites, narrowedChainSites(bgp, fc.PolicyOptions)...)
	}
	add(fc.BGP)
	for _, inst := range fc.Instances {
		add(inst.BGP)
	}

	type aliasIdentity struct {
		raw       string
		kept      []string
		bgpImport bool
	}
	aliases := make(map[string]aliasIdentity)
	operatorNames := make([]string, 0, len(fc.PolicyOptions.PolicyStatements))
	for name := range fc.PolicyOptions.PolicyStatements {
		operatorNames = append(operatorNames, name)
	}
	sort.Strings(operatorNames)
	for _, site := range sites {
		if !narrowedAliasEligible10821(site, fc.PolicyOptions) {
			if !site.GhostsAreSuffix &&
				!narrowedGhostsAfterTerminator10821(site, fc.PolicyOptions) {
				return fmt.Errorf("non-suffix narrowed BGP chain at %q has a reachable ghost with no safe trailing-deny rendering; refusing the fail-open surviving attachment", site.Where)
			}
			continue
		}
		bgpImport := narrowedSiteIsBGPImportSpecialized19329(site, fc.PolicyOptions)
		alias := narrowedSiteAliasName19329(site, fc.PolicyOptions)
		final := frrName(alias)
		// Policy names are rendered through frrName too. Compare final FRR
		// names, not only raw map keys, so a tolerant invalid alias cannot
		// sanitize into an operator-owned route-map.
		for _, operatorName := range operatorNames {
			if frrName(operatorName) == final {
				return fmt.Errorf("narrowed BGP policy-chain alias %q (rendered %q) collides with operator policy-statement %q", alias, final, operatorName)
			}
		}
		for _, reserved := range reservedGeneratedRouteMaps16871 {
			if final == frrName(reserved.name) {
				return fmt.Errorf("narrowed BGP policy-chain alias %q (rendered %q) collides with reserved %s route-map (%s)", alias, final, reserved.kind, reserved.ref)
			}
		}
		if prev, ok := aliases[final]; ok && (!equalStringSlice(prev.kept, site.Kept) || prev.bgpImport != bgpImport) {
			return fmt.Errorf("narrowed BGP policy-chain alias %q (rendered %q) collides for distinct surviving chains %q and %q", alias, final, strings.Join(prev.kept, ","), strings.Join(site.Kept, ","))
		}
		aliases[final] = aliasIdentity{raw: alias, kept: append([]string(nil), site.Kept...), bgpImport: bgpImport}
	}

	composed := make(map[string][]string)
	collectBGPComposedChains(fc.BGP, fc.PolicyOptions, composed)
	for _, inst := range fc.Instances {
		collectBGPComposedChains(inst.BGP, fc.PolicyOptions, composed)
	}
	for composedName, chain := range composed {
		final := frrName(composedName)
		if alias, ok := aliases[final]; ok {
			return fmt.Errorf("narrowed BGP policy-chain alias %q (rendered %q) collides with composed chain %q", alias.raw, final, strings.Join(chain, ","))
		}
	}
	return nil
}

// narrowedAliasNames10129 returns eligible aliases in deterministic order for
// managed-section emission and makes dedupe observable in tests.
func narrowedAliasNames10129(fc *FullConfig) []string {
	if fc == nil || fc.PolicyOptions == nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(bgp *config.BGPConfig) {
		for _, site := range narrowedChainSites(bgp, fc.PolicyOptions) {
			if !narrowedAliasEligible10821(site, fc.PolicyOptions) {
				continue
			}
			name := narrowedSiteAliasName19329(site, fc.PolicyOptions)
			if _, ok := seen[name]; !ok {
				seen[name] = struct{}{}
				out = append(out, name)
			}
		}
	}
	add(fc.BGP)
	for _, inst := range fc.Instances {
		add(inst.BGP)
	}
	sort.Strings(out)
	return out
}

// narrowedAliasRef10129 swaps one eligible (suffix) attachment to its
// prepared alias. Non-suffix chains are rejected by the collision/apply
// guard unless every ghost follows a terminating survivor (#14700).
func (m *Manager) narrowedAliasRef10129(n *config.BGPNeighbor, bgp *config.BGPConfig, global []string, po *config.PolicyOptionsConfig, export bool) string {
	if n == nil || bgp == nil || po == nil {
		return ""
	}
	var authored, kept []string
	whereSuffix := " import"
	if export {
		authored = bgpNeighborAuthoredExport(n, bgp)
		whereSuffix = " export"
	} else {
		authored = bgpNeighborAuthoredImport(n, bgp)
	}
	if export {
		kept = bgpNeighborExportChain(n, global, po)
	} else {
		kept = bgpNeighborImportChain(n, global, po)
	}
	suffix := "neighbor " + n.Address + whereSuffix
	for _, site := range narrowedChainSites(bgp, po) {
		if site.Where == suffix && equalStringSlice(site.Authored, authored) &&
			equalStringSlice(site.Kept, kept) && narrowedAliasEligible10821(site, po) {
			return narrowedSiteAliasName19329(site, po)
		}
	}
	return ""
}

// renderNarrowedAliases10129 emits every production narrowed alias definition
// beside the ordinary policy maps. The attachment and definition paths share
// narrowedAliasSpecs19329 / narrowedSiteAliasName19329, so references and
// definitions are emitted together by construction.
func (m *Manager) renderNarrowedAliases10129(fc *FullConfig) string {
	specs := narrowedAliasSpecs19329(fc)
	if len(specs) == 0 {
		return ""
	}
	names := make([]string, 0, len(specs))
	for name := range specs {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		spec := specs[name]
		_, rendered := m.renderNarrowedChainAliasForDirection19329(fc.PolicyOptions, spec.kept, spec.bgpImport)
		b.WriteString(rendered)
	}
	return b.String()
}
