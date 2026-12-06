package policymatch

import "github.com/psaab/xpf/pkg/config"

// FunctionalZoneTransitActionString is the operator-facing verdict rendered
// when a transit query names a Junos functional zone (`security zones
// functional-zone management`, ZoneConfig.Functional == true) on either side
// (#16831/#19294). Functional-zone interfaces are host-only and never match
// security policies: the dataplane denies any transit pair naming one BEFORE
// exact zone-pair, wildcard, global, default-policy, and unzoned gates
// (userspace-dp/src/policy.rs evaluate_policy_result_counted).
const FunctionalZoneTransitActionString = "deny (functional zone is host-only — traffic entering or leaving a functional zone does not match policies and cannot transit; wildcard/global/default-policy NOT applied)"

// FunctionalZoneTransitShowLine is the human-readable one-line explanation
// shared by CLI / gRPC-text match-policies surfaces for a functional-zone
// transit deny (#16831/#19294).
const FunctionalZoneTransitShowLine = "functional zone transit denied: a functional-zone (management) interface is host-only and its traffic cannot transit; all rule tiers and default-policy are bypassed (#16831)"

// FunctionalZonePolicySummaryLines returns the canonical `show security zones
// detail` policy-summary lines for a live (non-quarantined) Junos functional
// zone (#16831/#19294), shared by ZoneDetailPolicySummary (local CLI and gRPC
// text) and the remote CLI (`cmd/cli/show_security.go`) so the three surfaces
// cannot drift.
func FunctionalZonePolicySummaryLines() []string {
	return []string{
		"  Policy summary (functional zone — host-only, policy-exempt):",
		"    (functional-zone traffic does not match security policies; transit is denied unconditionally and host-inbound is governed by host-inbound-traffic)",
	}
}

// isFunctionalZone reports whether zone is a live (non-quarantined) Junos
// functional zone (`security zones functional-zone management`,
// ZoneConfig.Functional == true) in cfg (#16831/#19294). A quarantined zone is
// omitted from the dataplane snapshot (id 0, not in functional_zone_ids) so it
// keeps its unknown/quarantined posture rather than reporting functional.
func isFunctionalZone(cfg *config.Config, zone string) bool {
	if cfg == nil {
		return false
	}
	z := cfg.Security.Zones[zone]
	if z == nil || !z.Functional {
		return false
	}
	return isFunctionalZoneWithExcluded(cfg, zone, quarantinedZoneNames(cfg))
}

func isFunctionalZoneWithExcluded(cfg *config.Config, zone string, excluded map[string]struct{}) bool {
	if cfg == nil {
		return false
	}
	z := cfg.Security.Zones[zone]
	if z == nil || !z.Functional {
		return false
	}
	if _, quarantined := excluded[zone]; quarantined {
		return false
	}
	return true
}

func zoneKnownWithExcluded(cfg *config.Config, zone string, excluded map[string]struct{}) bool {
	if cfg == nil {
		return false
	}
	if _, ok := cfg.Security.Zones[zone]; !ok {
		return false
	}
	if _, quarantined := excluded[zone]; quarantined {
		return false
	}
	return true
}

// globalScopeOnlyFunctionalWithExcluded reports whether a non-wildcard global
// match-zone scope names at least one live functional zone and NO surviving
// non-functional zone (so the global rule can never fire for any transit or
// host flow).
func globalScopeOnlyFunctionalWithExcluded(cfg *config.Config, scope []string, excluded map[string]struct{}) bool {
	if cfg == nil || len(scope) == 0 || config.IsWildcardZoneSet(scope) {
		return false
	}
	hasFunctional := false
	for _, z := range scope {
		if isFunctionalZoneWithExcluded(cfg, z, excluded) {
			hasFunctional = true
			continue
		}
		if z == JunosHostZone || zoneKnownWithExcluded(cfg, z, excluded) {
			return false
		}
	}
	return hasFunctional
}

// GlobalPolicyAppliesToZonePairForConfig is GlobalPolicyAppliesToZonePairInZones
// with full config / functional-zone awareness (#19294):
//   - An unfiltered view (filterFrom == "" && filterTo == "") keeps every
//     authored global visible.
//   - When either filter axis names a live (non-quarantined) functional zone
//     (`ZoneConfig.Functional == true`), returns false unconditionally —
//     including `from-zone management to-zone junos-host` (#19240 host-inbound
//     policy exemption) — while preserving the #12895 carve-out for genuinely
//     unknown or quarantined ingress to `junos-host`.
//   - On non-quarantined filtered views (including single-axis regular-zone
//     filters like `from-zone trust`), globals whose non-wildcard match scope
//     names only functional zones can never fire and are excluded, matching
//     ZoneDetailPolicySummary.
func GlobalPolicyAppliesToZonePairForConfig(cfg *config.Config, matchFrom, matchTo []string, filterFrom, filterTo string) bool {
	if filterFrom == "" && filterTo == "" {
		return true
	}
	var excluded map[string]struct{}
	if cfg != nil {
		excluded = quarantinedZoneNames(cfg)
	}
	if isFunctionalZoneWithExcluded(cfg, filterFrom, excluded) || isFunctionalZoneWithExcluded(cfg, filterTo, excluded) {
		return false
	}
	_, qFrom := excluded[filterFrom]
	_, qTo := excluded[filterTo]
	if !qFrom && !qTo {
		if globalScopeOnlyFunctionalWithExcluded(cfg, matchFrom, excluded) ||
			globalScopeOnlyFunctionalWithExcluded(cfg, matchTo, excluded) {
			return false
		}
	}
	return GlobalPolicyAppliesToZonePairInZones(matchFrom, matchTo, filterFrom, filterTo, DefinedZoneNames(cfg))
}
