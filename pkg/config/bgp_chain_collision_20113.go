package config

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// bgpImportChainNeedsAlias20113 mirrors pkg/frr.bgpImportChainNeedsAlias19329:
// an inbound BGP attachment requires a direction-aware import alias
// (`<joined>-xpf-bgp-in-xpf-chain`) whenever any member carries `from protocol`
// OR the shared standalone/composed map carries a #15157/#16869 carved export tail.
func bgpImportChainNeedsAlias20113(chain []string, po *PolicyOptionsConfig, carvedSingles map[string]bool, carvedComposed map[string][]string) bool {
	if len(chain) == 0 || po == nil || po.PolicyStatements == nil {
		return false
	}
	if bgpImportChainNeedsSpecialization19329(chain, po.PolicyStatements) {
		return true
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
		return (ps.DefaultAction == "accept" || ps.DefaultAction == "reject") && policyStatementHasNextPolicy(ps)
	}
	cname := strings.Join(chain, "-") + ReservedChainSuffix
	if _, ok := carvedComposed[cname]; !ok {
		return false
	}
	return CarvedComposedExtraSequences16869(po, chain, true, "permit") > 0
}

// validateBGPGeneratedChainCollisionStrict20113 hard-rejects collisions in
// final rendered route-map name space (`frrNameAlias16867`, matching
// pkg/frr.frrName) across effective BGP composed chains and direction-aware
// BGP import aliases (#20113).
//
// Hyphens are legal in policy-statement names, so `strings.Join(chain, "-")`
// is non-injective: distinct chains such as `[A B]` and `[A-B]` (import
// aliases) or `[A B-C]` and `[A-B C]` (composed chains) derive the exact same
// generated route-map name. Without this commit-time gate, both pass strict
// commit check and then pkg/frr's render-side collision belts refuse the whole
// managed section before write. Strict rejects at commit/commit-check;
// tolerant load downgrades to a warning (#1960), where the render belts remain
// the fail-closed backstop.
func validateBGPGeneratedChainCollisionStrict20113(cfg *Config) error {
	if cfg == nil || len(cfg.PolicyOptions.PolicyStatements) == 0 {
		return nil
	}
	po := &cfg.PolicyOptions
	pss := po.PolicyStatements

	opNames := make([]string, 0, len(pss))
	for name := range pss {
		opNames = append(opNames, name)
	}
	sort.Strings(opNames)
	opByFinal := make(map[string]string, len(opNames))
	for _, opName := range opNames {
		final := frrNameAlias16867(opName)
		if _, exists := opByFinal[final]; !exists {
			opByFinal[final] = opName
		}
	}

	reservedByFinal := make(map[string]string, len(ReservedGeneratedRouteMaps16871))
	for _, rName := range ReservedGeneratedRouteMaps16871 {
		final := frrNameAlias16867(rName)
		if _, exists := reservedByFinal[final]; !exists {
			reservedByFinal[final] = rName
		}
	}
	registerBareDefaultExport := func(bgp *BGPConfig) {
		if bgp == nil || !BGPHasOriginationForCarvedExport16890(bgp, po) {
			return
		}
		if len(policyChainDefined(bgp.Export, pss)) != 0 {
			return
		}
		protos := BGPGlobalBareExportProtocols20202(bgp, po)
		if len(protos) == 0 {
			return
		}
		rName := BGPBareDefaultExportName20202(protos)
		final := frrNameAlias16867(rName)
		if _, exists := reservedByFinal[final]; !exists {
			reservedByFinal[final] = rName
		}
	}
	registerBareDefaultExport(cfg.Protocols.BGP)
	for _, ri := range cfg.RoutingInstances {
		if ri != nil {
			registerBareDefaultExport(ri.BGP)
		}
	}

	carvedSingles, carvedComposed := carvedBGPExportShapes16890(cfg)

	type chainEntry struct {
		kind  string // "composed" or "import-alias"
		raw   string
		chain []string
	}
	seen := make(map[string]chainEntry)

	checkEntry := func(kind, raw string, chain []string) error {
		final := frrNameAlias16867(raw)
		if opName, ok := opByFinal[final]; ok {
			return fmt.Errorf(
				"BGP %s route-map %q (rendered %q, from chain [ %s ]) collides with "+
					"operator policy-statement %q; FRR merges same-named route-maps — "+
					"rename a policy-statement to disambiguate (#20113)",
				kind, raw, final, strings.Join(chain, " "), opName)
		}
		if rName, ok := reservedByFinal[final]; ok {
			return fmt.Errorf(
				"BGP %s route-map %q (rendered %q, from chain [ %s ]) collides with "+
					"reserved generated route-map %q; FRR merges same-named route-maps — "+
					"rename a chain member to disambiguate (#20113)",
				kind, raw, final, strings.Join(chain, " "), rName)
		}
		if prev, ok := seen[final]; ok {
			if prev.kind != kind || !slices.Equal(prev.chain, chain) {
				return fmt.Errorf(
					"BGP policy chains [ %s ] (%s) and [ %s ] (%s) derive the same "+
						"generated route-map name %q; FRR merges same-named route-maps — "+
						"rename a policy-statement to disambiguate (#20113)",
					strings.Join(prev.chain, " "), prev.kind,
					strings.Join(chain, " "), kind, final)
			}
			return nil
		}
		seen[final] = chainEntry{
			kind:  kind,
			raw:   raw,
			chain: append([]string(nil), chain...),
		}
		return nil
	}

	checkBGP := func(bgp *BGPConfig) error {
		if bgp == nil {
			return nil
		}
		globalImport := policyChainDefined(bgp.Import, pss)
		globalExport := policyChainDefined(bgp.Export, pss)
		if len(bgp.Neighbors) == 0 {
			if len(globalImport) >= 2 {
				if err := checkEntry("composed", strings.Join(globalImport, "-")+ReservedChainSuffix, globalImport); err != nil {
					return err
				}
			}
			if len(globalExport) >= 2 {
				if err := checkEntry("composed", strings.Join(globalExport, "-")+ReservedChainSuffix, globalExport); err != nil {
					return err
				}
			}
			return nil
		}
		for _, n := range bgp.Neighbors {
			if n == nil {
				continue
			}
			expChain := globalExport
			if policyListHasNonEmpty(n.Export) {
				expChain = policyChainDefined(n.Export, pss)
			}
			if len(expChain) >= 2 {
				if err := checkEntry("composed", strings.Join(expChain, "-")+ReservedChainSuffix, expChain); err != nil {
					return err
				}
			}
			impChain := globalImport
			if policyListHasNonEmpty(n.Import) {
				impChain = policyChainDefined(n.Import, pss)
			}
			if len(impChain) == 0 {
				continue
			}
			if bgpImportChainNeedsAlias20113(impChain, po, carvedSingles, carvedComposed) {
				if err := checkEntry("import-alias", strings.Join(impChain, "-")+BGPImportAliasSuffix, impChain); err != nil {
					return err
				}
			}
			if len(impChain) >= 2 && !bgpImportChainNeedsSpecialization19329(impChain, pss) {
				if err := checkEntry("composed", strings.Join(impChain, "-")+ReservedChainSuffix, impChain); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := checkBGP(cfg.Protocols.BGP); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		if err := checkBGP(ri.BGP); err != nil {
			return err
		}
	}
	return nil
}
