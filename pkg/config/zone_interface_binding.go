package config

import (
	"sort"
	"strings"
)

// InterfaceZoneQuarantineKind classifies whether an interface's security-zone
// binding was quarantined from dataplane enforcement (#19565).
type InterfaceZoneQuarantineKind uint8

const (
	// InterfaceZoneNotQuarantined means the interface's zone binding is not
	// quarantined (either cleanly bound to Zone or legitimately unzoned).
	InterfaceZoneNotQuarantined InterfaceZoneQuarantineKind = iota
	// InterfaceZoneQuarantinedDuplicateMembership means multiple security
	// zones claim the interface; the dataplane binds it to neither and fails
	// it closed (#3072, #16556).
	InterfaceZoneQuarantinedDuplicateMembership
	// InterfaceZoneQuarantinedZone means the interface's authored security
	// zone is quarantined (StableZoneID collision loser, reserved context
	// name, or DroppedEnforcementChild poison); the dataplane drops the zone
	// and leaves the interface unbound / failing closed.
	InterfaceZoneQuarantinedZone
)

// InterfaceZoneBinding is the resolved zone-binding verdict for one canonical
// interface row (unit-0 refs collapsed to bare base per #15726), shared across
// gRPC GetInterfaces and REST /api/v1/interfaces + /api/v1/statistics/interfaces
// (#19565).
type InterfaceZoneBinding struct {
	// Zone is the live bound security zone, or "" when unzoned or quarantined.
	Zone string
	// QuarantineKind distinguishes a clean binding/unzoned row from the two
	// quarantine causes that leave the interface unbound in the dataplane.
	QuarantineKind InterfaceZoneQuarantineKind
	// Claimants lists the sorted zone names responsible for quarantine:
	// contesting zones for duplicate membership, or the quarantined zone
	// name(s) for a quarantined zone. Empty when not quarantined.
	Claimants []string
	// Reason carries the operator-facing verdict from pkg/config
	// (ZoneInterfaceQuarantineReason or ZoneQuarantineExcludedReason). Empty
	// when not quarantined.
	Reason string
}

// CanonicalInterfaceRowName returns the canonical structured-inventory row
// identity for a config/zone interface reference (#15726, #19565). A unit-0
// reference ("reth0.0", "ge-0/0/0.0") collapses to its base ("reth0",
// "ge-0/0/0"); non-zero numeric units canonicalize via SplitInterfaceUnitRef's
// Literal (e.g. "ge-0/0/0.0100" -> "ge-0/0/0.100"); bare names and declared
// dotted interface names stay unchanged.
func CanonicalInterfaceRowName(cfg *Config, ref string) string {
	if cfg == nil {
		return ref
	}
	s := cfg.SplitInterfaceUnitRef(ref)
	if s.HasUnit {
		if n, _, err := CanonicalLogicalUnit(s.UnitTok); err == nil {
			if n == 0 {
				return s.Base
			}
			return s.Literal
		}
	}
	return ref
}

// InterfaceZoneBindings resolves the deterministic per-canonical-interface
// security-zone binding and quarantine verdict for cfg (#19565).
//
// It composes the two dataplane quarantine verdicts in one place (#7473):
//   - ZoneInterfaceQuarantineExclusions / ZoneInterfaceQuarantineReason
//     (duplicate zone membership, #3072/#16556); and
//   - ZoneQuarantineExclusionsForConfig / ZoneQuarantineExcludedReason
//     (StableZoneID collision losers, reserved context names, and
//     DroppedEnforcementChild-poisoned zones, #10490/#11575/#13099).
//
// Zones are walked in sorted order so results never depend on Go map iteration
// order. Non-poisoned excluded zones (collision losers, reserved names) do not
// participate in duplicate-membership conflict detection (matching
// zoneInterfaceMembershipConflicts), and healthy bare refs fan down via
// InterfaceUnitRefKeys onto non-conflicted unit rows (matching
// InterfaceZoneMap / authoredZoneRefs). For any quarantined interface, Zone is
// always empty (matching the dataplane's unbound / fail-closed state) and
// QuarantineKind, Claimants, and Reason carry the explicit verdict.
func InterfaceZoneBindings(cfg *Config) map[string]InterfaceZoneBinding {
	if cfg == nil || len(cfg.Security.Zones) == 0 {
		return nil
	}

	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)

	excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
	dupExclusions := ZoneInterfaceQuarantineExclusions(cfg)

	type rowAcc struct {
		boundZone          string
		dupClaimants       []string
		dupReason          string
		quarantinedZones   []string
		quarantinedReasons []string
	}
	acc := make(map[string]*rowAcc)
	getAcc := func(canon string) *rowAcc {
		r := acc[canon]
		if r == nil {
			r = &rowAcc{}
			acc[canon] = r
		}
		return r
	}

	for _, zoneName := range zoneNames {
		zone := cfg.Security.Zones[zoneName]
		if zone == nil { // #3493: tolerant/HA-sync path may carry a nil zone value
			continue
		}
		_, zoneExcluded := excludedZones[zoneName]
		poisoned := isPoisonedZoneForConfig(cfg, zoneName)
		interfaces := zone.Interfaces
		if zone.DroppedEnforcementChild && len(zone.DroppedEnforcementInterfaces) > 0 {
			// Lenient compile clears zone.Interfaces into
			// DroppedEnforcementInterfaces (#11575). Read the retained authored
			// membership so interfaces whose zone was poisoned report
			// quarantined_zone instead of appearing silently unzoned.
			interfaces = zone.DroppedEnforcementInterfaces
		}
		for _, rawRef := range interfaces {
			if rawRef == "" {
				continue
			}

			// #20331: compute duplicate-membership quarantine PER EXPANDED
			// logical key rather than collapsing any unit conflict onto the
			// bare base row. Only zones that participate in
			// zoneInterfaceMembershipConflicts (healthy zones and locally
			// poisoned zones) can trigger duplicate-membership quarantine;
			// non-poisoned excluded zones (collision losers / reserved names)
			// are skipped there and must never taint a healthy binding via
			// bare-ref fan-down.
			if (!zoneExcluded || poisoned) && len(dupExclusions) > 0 {
				for _, key := range zoneIfaceLogicalKeys(cfg, rawRef) {
					if claimants, conflicted := dupExclusions[key]; conflicted {
						kr := getAcc(CanonicalInterfaceRowName(cfg, key))
						if kr.dupClaimants == nil {
							kr.dupClaimants = append([]string(nil), claimants...)
							kr.dupReason = ZoneInterfaceQuarantineReason(cfg, zoneName, key)
						}
					}
				}
			}

			if zoneExcluded {
				reason := ZoneQuarantineExcludedReason(zoneName, cfg)
				for _, key := range InterfaceUnitRefKeys(cfg, rawRef) {
					kr := getAcc(CanonicalInterfaceRowName(cfg, key))
					if !sliceContainsString(kr.quarantinedZones, zoneName) {
						kr.quarantinedZones = append(kr.quarantinedZones, zoneName)
					}
					if reason != "" && !sliceContainsString(kr.quarantinedReasons, reason) {
						kr.quarantinedReasons = append(kr.quarantinedReasons, reason)
					}
				}
				continue
			}

			// Fan healthy bare refs down to every uncontested configured logical
			// unit row (matching InterfaceZoneMap / authoredZoneRefs), skipping
			// only individual conflicted keys (#20331).
			for _, key := range InterfaceUnitRefKeys(cfg, rawRef) {
				if _, conflicted := dupExclusions[key]; conflicted {
					continue
				}
				kr := getAcc(CanonicalInterfaceRowName(cfg, key))
				if kr.boundZone == "" {
					kr.boundZone = zoneName
				}
			}
		}
	}

	out := make(map[string]InterfaceZoneBinding, len(acc))
	for canon, r := range acc {
		switch {
		case len(r.dupClaimants) > 0:
			out[canon] = InterfaceZoneBinding{
				Zone:           "",
				QuarantineKind: InterfaceZoneQuarantinedDuplicateMembership,
				Claimants:      r.dupClaimants,
				Reason:         r.dupReason,
			}
		case r.boundZone != "":
			out[canon] = InterfaceZoneBinding{
				Zone:           r.boundZone,
				QuarantineKind: InterfaceZoneNotQuarantined,
			}
		case len(r.quarantinedZones) > 0:
			out[canon] = InterfaceZoneBinding{
				Zone:           "",
				QuarantineKind: InterfaceZoneQuarantinedZone,
				Claimants:      r.quarantinedZones,
				Reason:         strings.Join(r.quarantinedReasons, "; "),
			}
		}
	}
	return out
}

func sliceContainsString(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}
