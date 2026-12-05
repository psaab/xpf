package config

import "strings"

// bgp_import_policy_19329.go — #19329.
//
// In FRR bgpd, bgp_input_modifier() evaluates inbound route-maps
// (`neighbor <ip> route-map <name> in`) against a zero-initialized
// stack `struct bgp_path_info` whose `type` field is left 0
// (ZEBRA_ROUTE_SYSTEM, never ZEBRA_ROUTE_BGP). Consequently,
// `route_match_source_protocol()` always returns RMAP_NOMATCH on
// inbound BGP updates — `match source-protocol bgp` (or any other
// protocol) can NEVER match on a BGP import route-map.
//
// SpecializePolicyStatementForBGPImport19329 is the single source of
// truth shared by pkg/config (strict route-map sequence-bound gates)
// and pkg/frr (direction-aware BGP import alias rendering):
//
//   - A term with empty FromProtocols is kept unchanged.
//   - A term whose FromProtocols OR-set contains `bgp` (canonicalized
//     through FRRRoutingProtocolKeyword) is tautologically satisfied
//     for every inbound BGP route: drop FromProtocols so the remaining
//     match clauses and actions evaluate normally without emitting
//     `match source-protocol`.
//   - A term whose FromProtocols contains only known non-`bgp`
//     protocols (static, direct/connected, ospf/ospf2/ospf3/ospf6,
//     rip, ripng, isis, kernel) is unreachable for an inbound BGP
//     route: omit the term from the inbound view.
//   - A tolerant-loaded term with an unresolvable protocol token
//     (#16577) fails closed: deny terms are kept with FromProtocols
//     cleared (matching the #16577 bare-deny belt), while non-deny
//     terms without `bgp` are omitted so they never widen.

const (
	// BGPImportAliasSuffix is the route-map suffix for direction-aware BGP
	// import aliases (#19329). It ends in ReservedChainSuffix so the strict
	// commit gate (validatePolicyReservedChainNameStrict) already forbids
	// operator policy-statements from colliding with it.
	BGPImportAliasSuffix = "-xpf-bgp-in" + ReservedChainSuffix
)

// BGPImportPolicyStatementNeedsSpecialization19329 reports whether ps
// carries any `from protocol` match clause that must be specialized
// before rendering into a BGP inbound (`route-map ... in`) route-map.
func BGPImportPolicyStatementNeedsSpecialization19329(ps *PolicyStatement) bool {
	if ps == nil {
		return false
	}
	for _, term := range ps.Terms {
		if term != nil && len(term.FromProtocols) > 0 {
			return true
		}
	}
	return false
}

// policyTermRendersAsDeny19329 mirrors pkg/frr's term action mapping
// so tolerant-loaded unknown-protocol terms (#16577) keep their
// fail-closed deny semantics during BGP import specialization.
func policyTermRendersAsDeny19329(term *PolicyTerm) bool {
	if term == nil {
		return false
	}
	return (term.Action == "reject" && !term.NextPolicy) ||
		(term.NextPolicy && term.Action != "") ||
		(term.NextTerm && term.Action != "") ||
		(term.NextTerm && term.NextPolicy)
}

// SpecializePolicyStatementForBGPImport19329 returns a shallow copy of
// ps specialized for inbound BGP route-map evaluation (`route-map ...
// in`). The caller's PolicyStatement and PolicyTerm structs are never
// mutated.
func SpecializePolicyStatementForBGPImport19329(ps *PolicyStatement) *PolicyStatement {
	if ps == nil {
		return nil
	}
	out := *ps
	out.Terms = make([]*PolicyTerm, 0, len(ps.Terms))
	for _, term := range ps.Terms {
		if term == nil {
			continue
		}
		if len(term.FromProtocols) == 0 {
			cp := *term
			out.Terms = append(out.Terms, &cp)
			continue
		}
		hasBGP := false
		hasUnknown := false
		for _, raw := range term.FromProtocols {
			kw, ok := FRRRoutingProtocolKeyword(raw)
			if !ok {
				hasUnknown = true
				continue
			}
			if kw == "bgp" {
				hasBGP = true
			}
		}
		if hasBGP || (hasUnknown && policyTermRendersAsDeny19329(term)) {
			cp := *term
			cp.FromProtocols = nil
			out.Terms = append(out.Terms, &cp)
		}
	}
	return &out
}

// bgpSingleImportPolicies19329 collects policy-statement names attached
// as single-policy BGP import chains across the default instance and
// every routing instance. Mirrors pkg/frr's BGP import resolution so
// the strict sequence-bound gate checks specialized inbound counts.
func bgpSingleImportPolicies19329(cfg *Config) map[string]bool {
	out := make(map[string]bool)
	if cfg == nil {
		return out
	}
	pss := cfg.PolicyOptions.PolicyStatements
	collect := func(bgp *BGPConfig) {
		if bgp == nil {
			return
		}
		global := policyChainDefined(bgp.Import, pss)
		for _, n := range bgp.Neighbors {
			if n == nil {
				continue
			}
			chain := global
			if policyListHasNonEmpty(n.Import) {
				chain = policyChainDefined(n.Import, pss)
			}
			if len(chain) == 1 {
				out[chain[0]] = true
			}
		}
	}
	collect(cfg.Protocols.BGP)
	for _, ri := range cfg.RoutingInstances {
		if ri != nil {
			collect(ri.BGP)
		}
	}
	return out
}

// bgpImportChainNeedsSpecialization19329 reports whether any member in chain
// carries `from protocol` clauses requiring BGP import specialization.
func bgpImportChainNeedsSpecialization19329(chain []string, pss map[string]*PolicyStatement) bool {
	for _, name := range chain {
		if BGPImportPolicyStatementNeedsSpecialization19329(pss[name]) {
			return true
		}
	}
	return false
}

// bgpComposedImportChains19329 collects composed BGP import chains
// (length >= 2) across the default instance and every routing instance.
func bgpComposedImportChains19329(cfg *Config) map[string][]string {
	out := make(map[string][]string)
	if cfg == nil {
		return out
	}
	pss := cfg.PolicyOptions.PolicyStatements
	collect := func(bgp *BGPConfig) {
		if bgp == nil {
			return
		}
		global := policyChainDefined(bgp.Import, pss)
		for _, n := range bgp.Neighbors {
			if n == nil {
				continue
			}
			chain := global
			if policyListHasNonEmpty(n.Import) {
				chain = policyChainDefined(n.Import, pss)
			}
			if len(chain) < 2 {
				continue
			}
			name := strings.Join(chain, "-") + BGPImportAliasSuffix
			if _, seen := out[name]; !seen {
				out[name] = chain
			}
		}
	}
	collect(cfg.Protocols.BGP)
	for _, ri := range cfg.RoutingInstances {
		if ri != nil {
			collect(ri.BGP)
		}
	}
	return out
}
