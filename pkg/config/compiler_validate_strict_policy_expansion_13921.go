package config

import "fmt"

// MaxPolicyRulesPerSet is the per-set capacity in the runtime policy-ID
// namespace. Policy rule IDs are allocated as contiguous per-set ranges
// (#16560): each set's first expanded rule starts at the cumulative offset
// of all earlier (non-quarantined) sets, so a set is no longer confined to
// a fixed 256-ID block. The value is retained only as a compatibility
// alias for the legacy eBPF map geometry (MAX_RULES_PER_POLICY /
// MAX_POLICIES); it no longer limits how many expanded rules one set may
// contain. The binding limits are MaxTotalPolicyRuleExpansion below and
// MaxPolicySets (the legacy policy_counters / policy_rules map capacity).
const MaxPolicyRulesPerSet = 256

// MaxPolicySets bounds the number of non-quarantined policy sets (zone
// pairs plus the global set) whose contiguous ID ranges fit the legacy
// policy maps: policy_counters has MAX_POLICIES (4096) entries and
// policy_rules has MAX_POLICIES*MAX_RULES_PER_POLICY entries, so the
// injective slice-index counter handle (userspace.PolicyCounterID,
// (setOrdinal<<16)|sliceIndex, setOrdinal < 0xFFFF) and the
// span-accumulated runtime ID (bounded by MaxTotalPolicyRuleExpansion)
// both stay in range. dataplane.MaxPolicySets aliases this constant so
// commit and apply cannot diverge (#8317/#17328).
const MaxPolicySets = 4096

// MaxTotalPolicyRuleExpansion is the canonical cap on the TOTAL expanded
// rule count across all non-quarantined zone-pair sets and globals (#11081):
// the Rust evaluator scans pair + wildcard + global tiers linearly per new
// flow, so an unbounded expansion is per-packet CPU amplification.
// pkg/dataplane/userspace.MaxTotalPolicyRuleExpansion aliases this constant
// (the #8317 single-source direction) so commit and apply cannot diverge
// (#17328).
const MaxTotalPolicyRuleExpansion = 65536

// PolicyRuleExpansionSpan returns the number of expanded policy slots a
// single policy's match-application list consumes. Both the commit-time
// #14353 gate and the dataplane walker (walkPolicyRuleSlots) call this
// single source of truth so commit and apply can never diverge (#17328):
//   - empty apps list, empty token "", or "any" -> 1
//   - nil cfg (when apps contains any concrete non-empty, non-"any" name) -> 1
//   - a name resolving to an application -> adds that name to the dedup set
//   - a name resolving to an application-set -> expands members into the dedup
//     set; an expansion error or empty expansion collapses the whole policy to 1
//   - an unresolved name -> collapses the whole policy to 1 (matching
//     expandUserspacePolicyApplications, which refuses the whole policy on an
//     unresolved reference)
//   - otherwise len(seen) (or 1 if empty)
func PolicyRuleExpansionSpan(cfg *Config, apps []string) int {
	return policyRuleExpansionSpanMemo(cfg, nil, apps)
}

// policyRuleExpansionSpanMemo is the memoized core of PolicyRuleExpansionSpan
// (#8889), shared by validatePolicyExpandedRuleCountStrict so repeated
// references to nested application-sets across thousands of policies do not
// re-expand exponentially.
func policyRuleExpansionSpanMemo(cfg *Config, memo *appSetMemo, apps []string) int {
	if len(apps) == 0 {
		return 1
	}
	seen := make(map[string]struct{}, len(apps))
	for _, name := range apps {
		if name == "" || name == "any" {
			return 1
		}
		if cfg == nil {
			return 1
		}
		if _, ok := ResolveApplication(name, cfg.Applications.Applications); ok {
			seen[name] = struct{}{}
			continue
		}
		if _, ok := ResolveApplicationSet(name, cfg.Applications.ApplicationSets); ok {
			expanded, err := expandAppSetMemo(name, &cfg.Applications, 0, memo)
			if err != nil || len(expanded) == 0 {
				return 1
			}
			for _, app := range expanded {
				seen[app] = struct{}{}
			}
			continue
		}
		// An unresolved name collapses the whole policy to span 1 (matching
		// expandUserspacePolicyApplications' whole-policy refusal). The
		// undefined-name reject/warn itself belongs to
		// validatePolicyMatchApplicationsStrict (#3144).
		return 1
	}
	if len(seen) == 0 {
		return 1
	}
	return len(seen)
}

// PolicyQuarantineSet returns the zone names excluded from zone-pair policy
// accounting in both the commit-time #14353 gate and the dataplane walker
// (walkPolicyRuleSlots). It starts from ZoneQuarantineExclusionsForConfig(cfg)
// and unconditionally deletes the reserved policy sentinels (junos-global,
// any, junos-host) so dedicated poison paths govern them (#14329/#17328)
// rather than erasing global, wildcard, or host policies.
func PolicyQuarantineSet(cfg *Config) map[string]struct{} {
	quarantined := ZoneQuarantineExclusionsForConfig(cfg)
	for _, name := range []string{JunosGlobalZoneName, ReservedWildcardZoneName, "junos-host"} {
		delete(quarantined, name)
	}
	return quarantined
}

// validatePolicyExpandedRuleCountStrict rejects a config whose total
// expanded rule count across all sets exceeds MaxTotalPolicyRuleExpansion,
// or that has more than MaxPolicySets sets. Since #16560 there is no
// per-set expanded-rule cap: runtime IDs are contiguous per-set ranges, so
// a single zone pair (or the global set) may hold up to the total bound.
// The snapshot builder (walkPolicyRuleSlots) has the same guards, but
// reaching them only during apply makes commit report success while
// leaving the previous dataplane snapshot active.
//
// Accounting mirrors walkPolicyRuleSlots exactly so commit and apply
// cannot diverge: zone-pair sets touching a quarantined zone
// (ZoneQuarantineExclusionsForConfig, with the reserved sentinels
// junos-global / any / junos-host deleted — dedicated poison paths govern
// them, #14329) are skipped, and a global rule whose configured match
// side is fully quarantined (ScopedGlobalQuarantineDropped over the
// non-reserved quarantined set, as the walker's
// globalScopeFullyQuarantined computes it) is skipped. The set count
// counts every non-quarantined zone-pair stanza (even an empty one, as
// the walker advances its set ordinal for it) plus the global set when
// it holds at least one surviving rule.
func validatePolicyExpandedRuleCountStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	quarantined := PolicyQuarantineSet(cfg)
	// The walker's scoped-global test uses quarantinedZoneNamesForConfig:
	// collision losers + poisoned zones, reserved sentinels excluded.
	policyQuarantined := make(map[string]struct{}, len(quarantined))
	for name := range quarantined {
		if IsReservedZoneName(name) {
			continue
		}
		policyQuarantined[name] = struct{}{}
	}

	memo := newAppSetMemo()
	total := 0
	sets := 0
	countSet := func(policies []*Policy) {
		for _, pol := range policies {
			if pol == nil {
				continue
			}
			total += policyRuleExpansionSpanMemo(cfg, memo, pol.Match.Applications)
		}
	}
	for _, zpp := range cfg.Security.Policies {
		if zpp == nil {
			continue
		}
		if _, drop := quarantined[zpp.FromZone]; drop {
			continue
		}
		if _, drop := quarantined[zpp.ToZone]; drop {
			continue
		}
		sets++
		countSet(zpp.Policies)
	}
	globals := make([]*Policy, 0, len(cfg.Security.GlobalPolicies))
	for _, pol := range cfg.Security.GlobalPolicies {
		if pol == nil {
			continue
		}
		if ScopedGlobalQuarantineDropped(pol.Match.FromZones, pol.Match.ToZones, policyQuarantined) {
			continue
		}
		globals = append(globals, pol)
	}
	if len(globals) > 0 {
		sets++
		countSet(globals)
	}
	if sets > MaxPolicySets {
		return fmt.Errorf("policy: %d policy sets exceed MaxPolicySets (%d)", sets, MaxPolicySets)
	}
	if total > MaxTotalPolicyRuleExpansion {
		return fmt.Errorf("policy: total expanded rules %d exceed MaxTotalPolicyRuleExpansion (%d); the dataplane evaluates tiers linearly per new flow — split, prune, or collapse application expansions",
			total, MaxTotalPolicyRuleExpansion)
	}
	return nil
}
