package config

import (
	"sort"
	"strings"
)

// BGPGlobalBareExportProtocols20202 returns the sorted, deduplicated FRR
// `match source-protocol` keywords (excluding "bgp", which is already
// permitted by the Junos default export) contributed by bare protocol tokens
// in bgp.Export (#20202). Shared by pkg/frr (default-export rendering) and
// pkg/config (commit-time collision gating, #20113) so the two cannot drift.
func BGPGlobalBareExportProtocols20202(bgp *BGPConfig, po *PolicyOptionsConfig) []string {
	if bgp == nil || len(bgp.Export) == 0 {
		return nil
	}
	var pss map[string]*PolicyStatement
	if po != nil {
		pss = po.PolicyStatements
	}
	seen := make(map[string]bool)
	for _, raw := range bgp.Export {
		if raw == "" || pss[raw] != nil {
			continue
		}
		if kw, ok := FRRRoutingProtocolKeyword(raw); ok && kw != "" && kw != "bgp" {
			seen[kw] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for kw := range seen {
		out = append(out, kw)
	}
	sort.Strings(out)
	return out
}

// BGPBareDefaultExportName20202 derives the reserved generated route-map name
// for a neighbor inheriting global bare-token redistribution(s) in a BGP
// instance that also has #15157 policy origination (#20202). Ends in
// ReservedChainSuffix so strict commit forbids operator policy-statements from
// forging it, while render-side collision belts cover the tolerant path.
func BGPBareDefaultExportName20202(protos []string) string {
	return "xpf-default-export-" + strings.Join(protos, "-") + ReservedChainSuffix
}
