package config

import (
	"fmt"
	"sort"
	"strings"
)

// reservedZoneNames is the set of tokens the dataplane / Junos grammar reserves
// for a special context and that therefore must NEVER be the name of an
// operator-defined `security zones security-zone <name>` (#3055). It is used
// ONLY by the zone-DEFINITION gate (validateReservedZoneNamesStrict).
//
// It is DELIBERATELY DISTINCT from policyZoneSpecialTokens (the zone-REFERENCE
// exemption set) — see that var's comment. The two gates are mutually
// reinforcing and must not be unified: a zone named "junos-global" is rejected
// at definition here, while a policy that REFERENCES `from-zone junos-global`
// against no defined zone stays hard-rejected by the reference gate (NOT made
// reference-exempt). Adding "junos-global" to the reference-exempt set would
// silently re-open the device-wide-permit class this gate closes, because the
// dataplane (userspace-dp/src/policy.rs:1021) classifies a "junos-global"
// reference as a device-wide global rule. Since #9570, a zone-pair rule naming
// it on either side is poisoned on the tolerant path
// (ZonePairGlobalSentinelSide). A tolerated zone definition named `any` is
// omitted from the zone snapshot; the policy builder poisons zone-pair rules
// naming that token so they cannot reach its wildcard tiers (#12249).
//
//   - "junos-global" — the device-wide global-policy sentinel. The userspace
//     dataplane (userspace-dp/src/policy.rs) string-matches a from-zone/to-zone
//     literally equal to "junos-global" and reclassifies the policy as a global
//     fallback (JUNOS_GLOBAL_ZONE_ID = u16::MAX) evaluated for EVERY flow. An
//     operator-defined zone of this name would silently turn its zone-scoped
//     rules into device-wide fallbacks that permit traffic for unrelated zone
//     pairs — a security-boundary escape.
//
//   - "any"         — Junos wildcard zone (`from-zone any`/`to-zone any`); a
//     reserved policy-context token, never a named zone-id lookup, so a real
//     zone named "any" would shadow the wildcard. Strict commit rejects that
//     definition; tolerant loads omit it and poison zone-pair references so the
//     helper cannot reinterpret a zone-scoped rule as a wildcard (#12249).
//
//   - "junos-host"  — Junos reserved self-traffic zone (host-inbound / host-
//     outbound policy context); it is never declared as a `security zone`.
//
// `mgmt` and `control` are intentionally NOT globally reserved here:
// canonical lifeline configs use those zone names, and rejecting them would
// brick valid vrf-mgmt deployments. Their userspace exemption is keyed on
// interface identity (the same class used by the daemon's vrf-mgmt apply),
// while a data member in either name receives the #10308 commit advisory.
var reservedZoneNames = map[string]struct{}{
	JunosGlobalZoneName:      {},
	ReservedWildcardZoneName: {},
	"junos-host":             {},
}

// policyZoneSpecialTokens is the set of reserved from-zone/to-zone tokens
// that name a context rather than an operator-defined security zone, and so
// must be exempt from the "zone must be defined" gate
// (validatePolicyZoneReferencesStrict, #2401):
//
//   - ""            — an empty token: a zone-pair with no name compiles to no
//     usable rule and is not an undefined-zone reference per se; leave it to
//     the structural compiler rather than reporting a confusing `""` error.
//   - "any"         — Junos wildcard zone (`from-zone any`/`to-zone any`); kept
//     exempt HERE so the undefined-zone gate does not emit a confusing "define
//     `security zones security-zone any`" error (such a zone definition is
//     itself rejected). Without a defined `any` zone, a from-zone/to-zone `any`
//     is fully enforced as of #3090 (indexed into the dedicated from-any,
//     to-any, and both-any tiers in userspace-dp/src/policy.rs), so it is
//     accepted here and is not an undefined-zone reference. A tolerated legacy
//     `any` definition instead poisons zone-pair policies naming it (#12249).
//   - "junos-host"  — Junos reserved self-traffic zone (host-inbound / host-
//     outbound policy context); it is never declared as a `security zone`.
//
// This set is DELIBERATELY NOT derived from reservedZoneNames and DELIBERATELY
// OMITS "junos-global" (#3055). The two gates serve opposite purposes: the
// definition gate rejects a reserved NAME, while this reference gate must keep
// hard-rejecting (+ warning) a policy that REFERENCES `from-zone junos-global`
// / `to-zone junos-global` when no such zone is defined — making junos-global
// reference-exempt would let that reference reach the dataplane, which then
// (policy.rs:1021) classifies it as a device-wide global rule: the exact
// fail-OPEN this PR closes. The definition gate already guarantees no zone
// named junos-global can exist, so an explicit junos-global reference is always
// the bug, never a legitimate named-zone use. Global policies (`security
// policies global { ... }`) keep the `junos-global` sentinel on their
// structural from/to-zone (mapped only when the dataplane snapshot is built,
// see pkg/dataplane/userspace/policies.go), so they never reference an
// undefined STRUCTURAL zone. As of #3148 a global policy MAY carry an optional
// `match from-zone`/`match to-zone` context, which validatePolicyZoneReferences
// Strict now validates against this same special-token + defined-zone gate
// (empty = all-zones, exempt via "").
var policyZoneSpecialTokens = map[string]struct{}{
	"":                       {},
	ReservedWildcardZoneName: {},
	"junos-host":             {},
}

// validateReservedZoneNamesStrict hard-rejects a `security zones security-zone
// <name>` DEFINITION whose name is a reserved sentinel token (#3055).
//
// The bug: compileZones accepts any zone name, and the userspace dataplane
// (userspace-dp/src/policy.rs) string-matches a from-zone/to-zone literally
// equal to "junos-global" (either side until #9570, both sides since) and
// reclassifies the policy as a device-wide global
// fallback (JUNOS_GLOBAL_ZONE_ID = u16::MAX) evaluated for every flow. So an
// operator-defined zone named "junos-global" turns its zone-scoped policies
// into device-wide fallbacks that can permit traffic for unrelated zone pairs —
// a silent security-boundary escape. "any" and "junos-host" are reserved policy
// context tokens that must likewise never be a real zone name (a zone the
// dataplane could never select, shadowing the wildcard / self-traffic context).
//
// Strict on the commit / commit-check path (CompileConfig — hard reject so the
// operator sees it); downgraded to a cfg.Warnings entry on the tolerant load /
// peer-sync paths (CompileConfigLenient / CompileConfigForNodeLenient, flag
// lenientReservedZoneNames) so an already-persisted or peer-synced config an
// older binary accepted still BOOTS (#1960 fail-closed-on-load doctrine).
// Iteration is over cfg.Security.Zones in sorted name order so the first-
// reported error is deterministic. Reserved tokens are reported in a fixed
// order for a stable message.
func validateReservedZoneNamesStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, reserved := reservedZoneNames[name]; reserved {
			return fmt.Errorf(
				"security zone %q uses a reserved name: %q (along with \"any\" "+
					"and \"junos-host\") is a reserved dataplane/Junos context "+
					"token and cannot be the name of a `security zones "+
					"security-zone` — the dataplane would reclassify the zone's "+
					"policies as device-wide global fallbacks (or never select "+
					"the zone), silently breaking zone isolation; rename the zone",
				name, name)
		}
	}
	return nil
}

// MaxUsableZoneID is the largest security-zone id the live AF_XDP userspace
// dataplane can carry, and therefore the maximum number of DISTINCT zones a
// config may define. #3075 widened the two same-host event-stream u8 chokepoints
// (event_stream/codec/session_sync.rs, forwarding_build/zones.rs + the fabric zone MAC) to
// u16 and replaced the sorted 1..N positional id assignment with a stable
// name-hash (config.StableZoneID, folded into [1, ZoneIDReservedMin-1]). The
// binding constraint is therefore no longer the old u8 wire field (#2391, now
// SUPERSEDED) but the reserved-sentinel range at the top of the u16 space:
// JUNOS_GLOBAL_ZONE_ID (u16::MAX) and the junos-host zone (u16::MAX-1 =
// ZoneIDReservedMin). The usable space is [1, ZoneIDReservedMin-1] = [1, 65533],
// so a config cannot define more than that many distinct zones (pigeonhole: a
// stable id is a 1:1 function of the name into 65533 slots). The fold guarantees
// no configured zone ever lands in the reserved range; the StableZoneID
// collision gate (validateZoneIDCollisionAST) is the PRIMARY duplicate-id guard.
const MaxUsableZoneID = int64(ZoneIDReservedMin) - 1 // 4294967293

// validateZoneCountStrict hard-rejects a configuration that defines more
// security zones than the u16 zone-id space can address. After #3075 zone ids
// are a stable name-hash folded into [1, ZoneIDReservedMin-1]; by the pigeonhole
// principle a config with more than MaxUsableZoneID distinct zones cannot be
// assigned distinct ids (and would in practice be rejected far sooner by the
// StableZoneID collision gate, which fires on the first hash collision). This
// validator is a cheap O(1) belt against that pathological count; the collision
// gate (validateZoneIDCollisionAST) is the real duplicate-id protection and the
// fold itself guarantees no reserved-sentinel id is ever produced. (#2391 is
// SUPERSEDED: the cap is no longer a 255-id u8 wire limit.)
//
// Strict on the commit / commit-check path (CompileConfig — hard-reject);
// downgraded to a cfg.Warnings entry on the tolerant load / peer-sync paths
// (CompileConfigLenient / CompileConfigForNodeLenient, flag lenientZoneCount) so
// an already-persisted or peer-synced config that an older binary accepted still
// BOOTS (#1960 fail-closed-on-load doctrine).
func validateZoneCountStrict(cfg *Config) error {
	return validateZoneCountWithCap(cfg, MaxUsableZoneID)
}

// validateZoneCountWithCap is validateZoneCountStrict with the cap taken as
// a parameter (#17928) so tests can exercise the over-cap branch with a
// CI-scale cap instead of materialising MaxUsableZoneID+1 zones. Production
// always validates against MaxUsableZoneID via validateZoneCountStrict;
// the error message names the cap passed in.
func validateZoneCountWithCap(cfg *Config, cap int64) error {
	if cfg == nil {
		return nil
	}
	n := int64(len(cfg.Security.Zones))
	if n > cap {
		return fmt.Errorf(
			"configuration defines %d security zones, but the dataplane can address at most %d distinct zones (zone ids are a stable name-hash in a u32 space, top two ids reserved); reduce the zone count to %d or fewer",
			n, cap, cap)
	}
	return nil
}

// zoneIfaceLogicalKeys returns the set of effective logical-interface keys a
// single `set security zones security-zone <z> interfaces <iface>` entry
// claims, mirroring how pkg/dataplane/userspace.buildInterfaceZoneMap expands a
// zone-interface entry into the userspace interface->zone lookup (#3072).
// Intersecting key sets are rejected by strict compilation and omitted from
// tolerant runtime maps, so neither claimant becomes a sorted-name winner.
//
//   - A unit-qualified entry (`base.unit`, e.g. `ge-0/0/0.0`) claims exactly the
//     one logical unit key `base.unit`. It deliberately does NOT claim the bare
//     `base` key: two DIFFERENT units of one physical interface in two zones
//     (`ge-0/0/0.0` in trust, `ge-0/0/0.1` in untrust) is a valid VLAN sub-
//     interface split and must not be rejected. (buildInterfaceZoneMap's bare
//     `base` fallback for untagged lookups is a coarse first-writer-wins
//     artifact, not an operator-visible second assignment.)
//   - A bare entry (`base`, no unit) claims the whole interface: the base
//     key plus every configured unit, or each noncolliding IPsec-bound unit
//     when the interface has no stanza. Listing the same interface bare in
//     two zones, or bare in one zone and a unit in another, is a genuine
//     multi-zone assignment.
//
// A trailing-dot form (`base.`) is treated as bare (no specific unit), matching
// buildInterfaceZoneMap which falls through to the unit-expansion branch when
// the unit token is empty.
func zoneIfaceLogicalKeys(cfg *Config, iface string) []string {
	// #9821: bare-vs-unit decided by the split (declared-first), so the
	// conflict detector claims the same keys the runtime binders bind: a
	// declared bare `p.0` fans down, a declared unit `p.0.1` claims its
	// canonical Literal. The trailing-dot-as-bare policy below is KEPT
	// (unit token empty → bare branch) — it differs deliberately from the
	// runtime maps' trailing-as-literal; see the plan's invariant list.
	s := cfg.SplitInterfaceUnitRef(iface)
	if s.HasUnit && s.UnitTok != "" {
		// #5878 phase 2: fold the .<unit> suffix onto its canonical identity
		// (see the v3 comment trail) — Literal carries it.
		return []string{s.Literal}
	}
	// Bare interface: claim the physical interface and all its configured units.
	base := s.Base
	if base == "" {
		base = iface
	}
	// Include daemon-materialized secure-tunnel units too, so strict commit
	// rejects a bare tunnel member in one zone and its unit in another.
	keys := InterfaceUnitRefKeys(cfg, base)
	sort.Strings(keys)
	return keys
}

type zoneInterfaceMembershipConflict struct {
	key        string
	iface      string
	firstZone  string
	secondZone string
}

// zoneInterfaceMembershipConflictsHook is an optional test-only observer
// invoked once per full membership-conflict analysis (#19813).
var zoneInterfaceMembershipConflictsHook func()

func zoneInterfaceMembershipConflicts(cfg *Config) []zoneInterfaceMembershipConflict {
	if zoneInterfaceMembershipConflictsHook != nil {
		zoneInterfaceMembershipConflictsHook()
	}
	if cfg == nil {
		return nil
	}
	type claim struct {
		zone string
	}
	owner := make(map[string]claim)
	conflicted := make(map[string]struct{})
	var conflicts []zoneInterfaceMembershipConflict
	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)
	// Recorded peer-node exclusions must not keep contesting local interfaces
	// (#13095). Locally poisoned zones are different: their authored bindings
	// must remain visible long enough to quarantine a conflict with a healthy
	// claimant, even though the poisoned zone itself will be omitted.
	excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
	for _, zoneName := range zoneNames {
		if _, excluded := excludedZones[zoneName]; excluded && !isPoisonedZoneForConfig(cfg, zoneName) {
			continue
		}
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		interfaces := zone.Interfaces
		if zone.DroppedEnforcementChild && zone.DroppedEnforcementInterfaces != nil {
			interfaces = zone.DroppedEnforcementInterfaces
		}
		for _, iface := range interfaces {
			if iface == "" {
				continue
			}
			for _, key := range zoneIfaceLogicalKeys(cfg, iface) {
				prev, exists := owner[key]
				if !exists {
					owner[key] = claim{zone: zoneName}
					continue
				}
				if prev.zone == zoneName {
					continue
				}
				if _, already := conflicted[key]; already {
					continue
				}
				conflicted[key] = struct{}{}
				conflicts = append(conflicts, zoneInterfaceMembershipConflict{
					key:        key,
					iface:      iface,
					firstZone:  prev.zone,
					secondZone: zoneName,
				})
			}
		}
	}
	return conflicts
}

// ZoneInterfaceQuarantineExclusions returns, for every logical interface key
// claimed by more than one security zone, the shared fail-closed verdict:
// the sorted names of the zones claiming that key. Tolerant loads omit these
// mappings so ambiguity fails closed instead of selecting a zone by
// sorted-name order (#3072). The snapshot builder and every operator surface
// consult this ONE verdict so the two halves cannot diverge (#16556, #6534).
func ZoneInterfaceQuarantineExclusions(cfg *Config) map[string][]string {
	conflicts := zoneInterfaceMembershipConflicts(cfg)
	if len(conflicts) == 0 {
		return nil
	}
	out := make(map[string][]string, len(conflicts))
	for _, conflict := range conflicts {
		// firstZone sorts before secondZone (the walk visits zones in
		// sorted order), so the pair is already deterministic.
		out[conflict.key] = []string{conflict.firstZone, conflict.secondZone}
	}
	return out
}

// QuarantinedZoneInterfaceKeys returns every logical interface key claimed by
// more than one security zone. Tolerant loads omit these mappings so ambiguity
// fails closed instead of selecting a zone by sorted-name order.
func QuarantinedZoneInterfaceKeys(cfg *Config) map[string]struct{} {
	exclusions := ZoneInterfaceQuarantineExclusions(cfg)
	if len(exclusions) == 0 {
		return nil
	}
	keys := make(map[string]struct{}, len(exclusions))
	for key := range exclusions {
		keys[key] = struct{}{}
	}
	return keys
}

// ZoneInterfaceQuarantineReason returns the operator-facing reason an
// authored zone member (zone, ref) is UNBOUND at runtime, or "" when the
// member's logical keys are claimed by that zone alone. The verdict expands
// ref exactly as zoneInterfaceMembershipConflicts does (bare refs fan down
// to every configured unit), so a bare claim contested on one unit is
// reported unbound rather than bound (#16556). Contesting zone names come
// from ZoneInterfaceQuarantineExclusions, the same set the builder omits.
func ZoneInterfaceQuarantineReason(cfg *Config, _ string, ref string) string {
	if cfg == nil || ref == "" {
		return ""
	}
	exclusions := ZoneInterfaceQuarantineExclusions(cfg)
	if len(exclusions) == 0 {
		return ""
	}
	for _, key := range zoneIfaceLogicalKeys(cfg, ref) {
		claimants, conflicted := exclusions[key]
		if !conflicted {
			continue
		}
		return fmt.Sprintf(
			"interface %s is claimed by security zones %s and is bound to neither (quarantined by duplicate membership, #3072) — it matches no zone policy and fails closed; remove it from all but one zone",
			ref, strings.Join(claimants, " and "))
	}
	return ""
}

// ZoneInterfaceQuarantineClaimants returns the sorted zones claiming the
// logical keys an authored member ref expands to, or nil when no expanded
// key is quarantined. It is the claimant half of
// ZoneInterfaceQuarantineReason for renderers that mark the member inline
// (the reason string stays the alarm / structured-wire form).
func ZoneInterfaceQuarantineClaimants(cfg *Config, ref string) []string {
	if cfg == nil || ref == "" {
		return nil
	}
	exclusions := ZoneInterfaceQuarantineExclusions(cfg)
	if len(exclusions) == 0 {
		return nil
	}
	for _, key := range zoneIfaceLogicalKeys(cfg, ref) {
		if claimants, conflicted := exclusions[key]; conflicted {
			return claimants
		}
	}
	return nil
}

// ZoneInterfaceQuarantineClaimantsForRows returns, for a renderer keyed by
// logical interface rows ("base.unit" plus bare bases), the claimant zones
// for every row key whose interface is quarantined. Rows are derived from
// the authored member refs themselves, so a bare member contested on one
// unit marks that unit's row and a unit member marks its own row. A
// renderer that resolves a row's zone through its own base/unit maps must
// consult this verdict instead of printing a map-order-chosen claimant
// (#16556).
func ZoneInterfaceQuarantineClaimantsForRows(cfg *Config) map[string][]string {
	exclusions := ZoneInterfaceQuarantineExclusions(cfg)
	if len(exclusions) == 0 {
		return nil
	}
	out := make(map[string][]string)
	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)
	for _, zoneName := range zoneNames {
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		for _, ref := range zone.Interfaces {
			if ref == "" {
				continue
			}
			for _, key := range zoneIfaceLogicalKeys(cfg, ref) {
				if claimants, conflicted := exclusions[key]; conflicted {
					out[key] = claimants
				}
			}
			// A unit ref also governs its base row in the extensive /
			// detail renderers (they key by base name): if the unit is
			// contested, the base row must not claim a single zone.
			if s := cfg.SplitInterfaceUnitRef(ref); s.HasUnit && s.Base != "" {
				if _, conflicted := exclusions[s.Literal]; conflicted {
					if _, exists := out[s.Base]; !exists {
						out[s.Base] = exclusions[s.Literal]
					}
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// ZoneInterfaceQuarantineAlarmWarnings returns one alarm line per logical
// interface key quarantined by duplicate zone membership. Unlike the
// downgraded cfg.Warnings entry (a compile-time advisory the alarm
// renderers deliberately do not surface wholesale), this is derived from
// the active config on every render, so `show system alarms` names the
// interface for as long as the tolerant config stays loaded (#16556).
func ZoneInterfaceQuarantineAlarmWarnings(cfg *Config) []string {
	exclusions := ZoneInterfaceQuarantineExclusions(cfg)
	if len(exclusions) == 0 {
		return nil
	}
	keys := make([]string, 0, len(exclusions))
	for key := range exclusions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	warnings := make([]string, 0, len(keys))
	for _, key := range keys {
		warnings = append(warnings, fmt.Sprintf(
			"interface %s is claimed by security zones %s and is bound to neither (quarantined by duplicate membership, #3072) — it matches no zone policy and fails closed; remove it from all but one zone",
			key, strings.Join(exclusions[key], " and ")))
	}
	return warnings
}

// ZoneAuthoredBoundSecureTunnelUnitRefs returns non-quarantined unit refs
// using the same logical-key expansion and quarantine rules as runtime zone
// mapping, then retains only refs that resolve to a secure-tunnel binding.
// Callers use these refs to recognize bind-only snapshot candidates.
func ZoneAuthoredBoundSecureTunnelUnitRefs(cfg *Config) map[string]struct{} {
	if cfg == nil || len(cfg.Security.Zones) == 0 {
		return nil
	}
	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)
	// #13095: same union-derived exclusion set as
	// zoneInterfaceMembershipConflicts above — the authorefs view must not
	// credit a cluster-quarantined zone with bound secure-tunnel units.
	excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
	quarantinedRefs := QuarantinedZoneInterfaceKeys(cfg)
	refs := make(map[string]struct{})
	for _, zoneName := range zoneNames {
		if _, excluded := excludedZones[zoneName]; excluded {
			continue
		}
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		for _, rawRef := range zone.Interfaces {
			for _, ref := range zoneIfaceLogicalKeys(cfg, rawRef) {
				split := cfg.SplitInterfaceUnitRef(ref)
				if !split.HasUnit || split.UnitTok == "" {
					continue
				}
				if _, quarantined := quarantinedRefs[split.Literal]; quarantined {
					continue
				}
				if _, bound := cfg.SecureTunnelNetdevForRef(split.Literal); !bound {
					continue
				}
				refs[split.Literal] = struct{}{}
			}
		}
	}
	return refs
}

// validateZoneInterfaceMembershipStrict hard-rejects a configuration that
// assigns the same interface to more than one security zone (#3072).
//
// pkg/dataplane/userspace.buildInterfaceZoneMap used to write duplicate
// interface claims first-writer-wins over sorted zone names. A packet that
// should be evaluated as `trust -> untrust` could instead be evaluated as
// `aaa -> untrust` purely because "aaa" < "trust", causing an unintended permit
// or deny. Junos rejects an interface in two zones; a security appliance must
// not silently choose one.

// The strict validator rejects any logical key claimed by two zones. On
// tolerant load / peer-sync paths the same key set is quarantined: neither
// zone claims that interface in the runtime map, so it matches no zone policy
// and fails closed. Listing an interface twice within one zone is harmless.
// Two distinct units of one physical interface in two zones (a valid VLAN split)
// are not flagged — see zoneIfaceLogicalKeys.
//
// Strict on the commit / commit-check path (CompileConfig — hard-reject);
// downgraded to a cfg.Warnings entry on tolerant load / peer-sync paths
// (CompileConfigLenient / CompileConfigForNodeLenient, flag
// lenientZoneInterfaceMembership) so an already-persisted or peer-synced config
// that an older binary accepted still BOOTS (#1960 fail-closed-on-load
// doctrine).
func validateZoneInterfaceMembershipStrict(cfg *Config) error {
	conflicts := zoneInterfaceMembershipConflicts(cfg)
	if len(conflicts) == 0 {
		return nil
	}
	first := conflicts[0]
	return fmt.Errorf(
		"interface %q is assigned to security zones %q and %q; an interface must belong to exactly one security zone (the dataplane must not resolve a multi-zone interface to a zone by sorted-name order, which can evaluate traffic against the wrong zone's policy) — remove it from one zone",
		first.iface, first.firstZone, first.secondZone)
}

// fabricZoneRoutingInstanceByInterface shares the exact membership decisions
// used by userspace snapshots, including tunnel stanzas and sibling rows.
func fabricZoneRoutingInstanceByInterface(cfg *Config) map[string]string {
	out := make(map[string]string)
	ForEachRoutingInstanceInterfaceMembership(cfg, func(instance, key string) {
		if key == "" {
			return
		}
		out[key] = instance
	})
	if len(out) == 0 {
		return nil
	}
	return out
}

// fabricZoneTrunkParentAliasRI returns the sole RI owner of a configured
// interface's zoned child units when the base itself has no RI owner. Runtime
// snapshots propagate a child's zone onto its trunk parent and inherit the
// child domain when the parent has no domain row; counting that synthetic
// parent alias as MAIN would incorrectly reject a single-RI zone.
func fabricZoneTrunkParentAliasRI(
	cfg *Config,
	baseKey string,
	zoneKeys map[string]map[string]struct{},
	riByInterface map[string]string,
) (string, bool) {
	split := cfg.SplitInterfaceUnitRef(baseKey)
	if split.HasUnit || split.Base == "" {
		return "", false
	}
	ifc := cfg.Interfaces.Interfaces[split.Base]
	if ifc == nil || len(ifc.Units) == 0 {
		return "", false
	}
	var owner string
	found := false
	for unitNum := range ifc.Units {
		unitKey := fmt.Sprintf("%s.%d", split.Base, unitNum)
		if _, inZone := zoneKeys[unitKey]; !inZone {
			continue
		}
		unitOwner := ""
		if riName, ok := riByInterface[unitKey]; ok {
			unitOwner = riName
		}
		if !found {
			owner = unitOwner
			found = true
		} else if owner != unitOwner {
			return "", false
		}
	}
	return owner, found && owner != ""
}

// validateFabricZoneRoutingInstanceAmbiguityStrict rejects a security zone
// whose member interfaces are split between routing instances or an RI and
// MAIN. Fabric ingress carries the adjudicated zone ID, not an RI identity, so
// the dataplane cannot select one native route table for such a zone.
func validateFabricZoneRoutingInstanceAmbiguityStrict(cfg *Config) error {
	if cfg == nil || len(cfg.RoutingInstances) == 0 || len(cfg.Security.Zones) == 0 {
		return nil
	}
	riByInterface := fabricZoneRoutingInstanceByInterface(cfg)
	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)
	excludedZones := ZoneQuarantineExclusionsForConfig(cfg)
	quarantinedInterfaces := QuarantinedZoneInterfaceKeys(cfg)
	for _, zoneName := range zoneNames {
		if _, excluded := excludedZones[zoneName]; excluded {
			continue
		}
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		type zoneRouteOwner struct {
			name            string
			defaultInstance bool
		}
		zoneKeys := make(map[string]map[string]struct{})
		for _, iface := range zone.Interfaces {
			if iface == "" {
				continue
			}
			for _, key := range zoneIfaceLogicalKeys(cfg, iface) {
				if _, quarantined := quarantinedInterfaces[key]; quarantined {
					continue
				}
				if zoneKeys[key] == nil {
					zoneKeys[key] = make(map[string]struct{})
				}
				zoneKeys[key][iface] = struct{}{}
			}
		}
		riInterfaces := make(map[zoneRouteOwner]map[string]struct{})
		for key, ifaces := range zoneKeys {
			owner := zoneRouteOwner{name: "MAIN", defaultInstance: true}
			if riName, ok := riByInterface[key]; ok {
				owner = zoneRouteOwner{name: riName}
			} else if riName, ok := fabricZoneTrunkParentAliasRI(cfg, key, zoneKeys, riByInterface); ok {
				owner = zoneRouteOwner{name: riName}
			}
			if riInterfaces[owner] == nil {
				riInterfaces[owner] = make(map[string]struct{})
			}
			for iface := range ifaces {
				riInterfaces[owner][iface] = struct{}{}
			}
		}
		if len(riInterfaces) < 2 {
			continue
		}
		owners := make([]zoneRouteOwner, 0, len(riInterfaces))
		for owner := range riInterfaces {
			owners = append(owners, owner)
		}
		sort.Slice(owners, func(i, j int) bool {
			if owners[i].name != owners[j].name {
				return owners[i].name < owners[j].name
			}
			return owners[i].defaultInstance
		})
		claims := make([]string, 0, len(owners))
		for _, owner := range owners {
			ownerName := owner.name
			if owner.defaultInstance {
				ownerName = "MAIN (default instance)"
			}
			ifaces := make([]string, 0, len(riInterfaces[owner]))
			for iface := range riInterfaces[owner] {
				ifaces = append(ifaces, iface)
			}
			sort.Strings(ifaces)
			claims = append(claims, fmt.Sprintf("%q interfaces [%s]", ownerName, strings.Join(ifaces, ", ")))
		}
		return fmt.Errorf(
			"security zone %q spans multiple routing contexts (%s); a fabric ingress zone stamp cannot identify which routing domain owns the packet",
			zoneName, strings.Join(claims, "; "))
	}
	return nil
}

// zoneReferenceableInterfaceBases returns the set of interface BASE names a
// `security zones security-zone <z> interfaces <if>` entry may legitimately
// reference. It is the union validateZoneInterfaceDefinedStrict checks a zone
// member against, and is DELIBERATELY GENEROUS to avoid the #4191
// over-rejection class: a false reject would brick an otherwise-valid commit,
// which is far worse than missing a typo (the daemon already brings an
// interface that is ABSENT from the config DOWN, so an unresolved zone member
// is fail-CLOSED for real traffic — a missed typo silently carries no packets,
// it never fails open).
//
// The union is:
//
//   - every explicitly-configured interface (cfg.Interfaces.Interfaces) — the
//     ordinary case; a zone member "ge-0/0/0.0" strips to base "ge-0/0/0".
//     GRE / IPIP / WireGuard tunnels (`set interfaces gr-0/0/0 tunnel ...`)
//     and VRF (routing-instance) member interfaces are covered by this term
//     for free: a tunnel device and a routing-instance member must both be
//     configured under `interfaces`, so they are already keys of this map.
//   - "lo0" — the loopback is a reserved, always-present interface in Junos
//     and is always materialized by the daemon, so a zone may reference it
//     (host-inbound self-traffic) even with no explicit `set interfaces lo0`.
//   - every secure-tunnel base derived from an IPsec `bind-interface`
//     (cfg.Security.IPsec.VPNs[*].BindInterface). `bind-interface st0.0`
//     materializes the st0 xfrmi device at apply time (daemon_apply
//     ApplyXfrmi -> routing.ApplyXfrmi) even when the config carries no
//     explicit `set interfaces st0 unit 0`, so a zone referencing st0.0 is a
//     valid, daemon-materialized dynamic interface. The base is the bind
//     string with any ".unit" stripped (st0.0 -> st0, st0 -> st0), so every
//     unit of a bound secure tunnel is admitted.
func zoneReferenceableInterfaceBases(cfg *Config) map[string]bool {
	known := make(map[string]bool, len(cfg.Interfaces.Interfaces)+1)
	for name := range cfg.Interfaces.Interfaces {
		known[name] = true
	}
	// lo0 is always materialized (loopback); reserved always-present in Junos.
	known["lo0"] = true
	// Secure-tunnel devices are materialized from IPsec bind-interface strings
	// at apply time even without an explicit `set interfaces stN`.
	for _, vpn := range cfg.Security.IPsec.VPNs {
		if vpn == nil || vpn.BindInterface == "" {
			continue
		}
		base := vpn.BindInterface
		if idx := strings.Index(base, "."); idx > 0 {
			base = base[:idx]
		}
		known[base] = true
	}
	return known
}

// validateZoneInterfaceDefinedStrict hard-rejects a `security zones
// security-zone <z> interfaces <if>` entry that names an interface which is
// neither configured under `interfaces` nor a daemon-materialized dynamic
// interface (loopback / IPsec secure-tunnel) — the ps-review-002 F6 parity gap
// (#4515). Junos hard-rejects a zone member that references an undefined
// interface; xpf previously only WARNED (compiler_validate_warn.go), then
// compiled and KEPT the zone. At runtime the referenced interface is absent, so
// the daemon brings it DOWN (fail-closed for real traffic) — safe, but silent:
// the operator's typo'd `ge-0/0/99` zone member carries no packets with no
// commit-time signal. This gate restores the Junos commit-time reject.
//
// The reference set is the GENEROUS union zoneReferenceableInterfaceBases
// builds (see its comment): the naive check that built the set only from
// cfg.Interfaces.Interfaces is why this gap was left warn-only — it would
// FALSE-REJECT a zone that legitimately references a daemon-materialized
// interface such as an IPsec `bind-interface st0.0` secure tunnel or lo0 (the
// #4191 over-rejection class). Unioning lo0 + the IPsec secure-tunnel bases in
// first is the safeguard that makes the promotion safe.
//
// Strict on the commit / commit-check path (CompileConfig — hard-reject so the
// operator sees the typo); downgraded to a cfg.Warnings entry on the tolerant
// load / peer-sync paths (CompileConfigLenient / CompileConfigForNodeLenient,
// flag lenientZoneInterfaceDefined) so an already-persisted or peer-synced
// config an older binary accepted still BOOTS (#1960 fail-closed-on-load
// doctrine) — the runtime keeps its existing behavior (the unresolved member
// carries no traffic), just with an operator-visible warning instead of a hard
// reject. Zones are walked in sorted name order so the first-reported error is
// deterministic. A bare reference resolves against its base; an explicit
// logical-unit suffix must be an authored unit or a daemon-materialized one
// (lo0.0, the exact bound secure-tunnel unit, or an interface-level tunnel's
// implicit unit 0) (#11433, #12827).
func validateZoneInterfaceDefinedStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	known := zoneReferenceableInterfaceBases(cfg)
	zoneNames := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		zoneNames = append(zoneNames, name)
	}
	sort.Strings(zoneNames)
	for _, zoneName := range zoneNames {
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		for _, ifName := range zone.Interfaces {
			if ifName == "" {
				continue
			}
			ref := cfg.SplitInterfaceUnitRef(ifName)
			base := ref.Base
			if base == "" {
				base = ifName
			}
			if !known[base] {
				return fmt.Errorf(
					"security zone %q references interface %q, which is not "+
						"defined under `interfaces` (nor materialized as the lo0 "+
						"loopback or an IPsec secure-tunnel bind-interface); Junos "+
						"rejects a zone member that names no configured interface — "+
						"define the interface or fix the typo (the daemon brings an "+
						"unconfigured interface DOWN, so the zone member silently "+
						"carries no traffic)",
					zoneName, ifName)
			}
			// A dotted bind materializes only its authored netdev (for
			// example, bind-interface st0.0 creates st0.0, not bare st0).
			// Do not let the base admitted above make that distinct bare
			// reference appear configured. Bare binds own bare refs, and lo0
			// is always present even without an authored interfaces stanza.
			if !ref.HasUnit && base != "lo0" && cfg.Interfaces.Interfaces[base] == nil {
				if _, bound := cfg.SecureTunnelNetdevForRef(ifName); !bound {
					if _, unitZeroBound := cfg.SecureTunnelNetdevForRef(ifName + ".0"); !unitZeroBound {
						return fmt.Errorf(
							"security zone %q references interface %q, which is not "+
								"defined under `interfaces` (nor materialized as the lo0 "+
								"loopback or an IPsec secure-tunnel bind-interface); Junos "+
								"rejects a zone member that names no configured interface — "+
								"define the interface or fix the typo (the daemon brings an "+
								"unconfigured interface DOWN, so the zone member silently "+
								"carries no traffic)",
							zoneName, ifName)
					}
				}
			}
			if ref.HasUnit && ref.UnitTok != "" {
				unitNum, _, err := CanonicalLogicalUnit(ref.UnitTok)
				if err != nil {
					continue // The unit-reference gate reports malformed suffixes.
				}
				ifCfg := cfg.Interfaces.Interfaces[ref.Base]
				unitExists := false
				implicitTunnelUnit := false
				if ifCfg != nil {
					unit := ifCfg.Units[unitNum]
					unitExists = unit != nil
					// An interface-level tunnel with no authored logical-unit
					// stanza is itself the implicit unit 0. In particular,
					// WireGuard's `wgN` TUN remains referenceable as `wgN.0`.
					implicitTunnelUnit = unitNum == 0 && ifCfg.Tunnel != nil && !ifCfg.AuthoredUnits
				}
				// lo0 is always materialized with unit 0. A secure-tunnel
				// unit is materialized only when this exact ref resolves to
				// a non-colliding IPsec bind; the generous base set above is
				// not sufficient to prove the unit exists.
				materializedUnit := ref.Base == "lo0" && unitNum == 0
				if _, bound := cfg.SecureTunnelNetdevForRef(ifName); bound {
					materializedUnit = true
				}
				if !unitExists && !implicitTunnelUnit && !materializedUnit {
					return fmt.Errorf(
						"security zone %q references interface %q with logical unit %q, "+
							"which is not configured under `interfaces`",
						zoneName, ifName, ref.UnitTok)
				}
			}
		}
	}
	return nil
}

// validateZoneWhiteListDefinedStrict (#19202) hard-rejects, at commit /
// commit-check, a `security zones security-zone <z> white-list <name>` entry
// that names no defined address or address-set in either the zone's address
// book (zone-local or attached named address book, already folded by
// resolveNamedAddressBooks15672) or the global address book. Without this gate,
// typos and absorbed multi-leaf tokens committed cleanly as references to
// nothing. Zones are walked in sorted name order so the first-reported error is
// deterministic.
func validateZoneWhiteListDefinedStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	ab := cfg.Security.AddressBook
	for _, zoneName := range sortedZoneNames(cfg) {
		zone := cfg.Security.Zones[zoneName]
		if zone == nil || len(zone.WhiteList) == 0 {
			continue
		}
		for _, name := range zone.WhiteList {
			if name == "" {
				continue
			}
			defined := false
			if zone.AddressBook != nil {
				if _, ok := zone.AddressBook.Addresses[name]; ok {
					defined = true
				} else if _, ok := zone.AddressBook.AddressSets[name]; ok {
					defined = true
				}
			}
			if !defined && !isReservedZoneLocalToken(name) && ab != nil {
				if _, ok := ab.Addresses[name]; ok {
					defined = true
				} else if _, ok := ab.AddressSets[name]; ok {
					defined = true
				}
			}
			if !defined {
				return fmt.Errorf("security zone %q white-list %q is not a defined address or address-set in the zone or global address book; define `security address-book global address %s <prefix>` (or in the zone's address book) in the same commit (#19202)",
					zoneName, name, name)
			}
		}
	}
	return nil
}

// validateHostInboundTokensStrict rejects an unknown / typo'd
// `security zones <z> host-inbound-traffic { system-services <tok>; protocols
// <tok>; }` token at commit (#3200). The schema models system-services /
// protocols as untyped containers and the compiler copies every child token
// verbatim, so before this gate a typo such as `system-services sssh` committed
// cleanly. At runtime the two enforcement layers then DISAGREED: the nftables
// kernel mirror emitted no match for the unknown token (and, for a stanza whose
// tokens were all unrecognized, fell OPEN), while the Rust AF_XDP classifier
// ignored the unknown token and denied everything else — fail CLOSED. One typo
// silently produced a split-brain posture.
//
// The recognized token sets are the shared SSOT in host_inbound_tokens.go
// (KnownHostInboundSystemServices / KnownHostInboundProtocols), the same sets
// the nft builder + Rust classifier understand. Matching is case-sensitive
// against the canonical lowercase spellings. Runtime normalizes case on both
// layers (nft via lowerTokens, Rust via to_ascii_lowercase), so wrong-case is
// not a runtime split-brain; we reject it at commit for Junos-parity/typo-
// hygiene (host-inbound keywords are lowercase-canonical). Zones are walked in
// sorted order so the first-reported error is deterministic.
func validateHostInboundTokensStrict(cfg *Config, lenient bool) error {
	names := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		zone := cfg.Security.Zones[name]
		if zone == nil {
			continue
		}
		if zone.HostInboundTraffic != nil {
			if err := validateHostInboundStanzaStrict(name, "", zone.HostInboundTraffic, lenient); err != nil {
				return err
			}
		}
		// #3362: the per-interface override carries the same token grammar and
		// MUST be validated identically — an unknown token on an interface-level
		// stanza would otherwise produce the same kernel-nft vs Rust-classifier
		// split-brain the zone-level gate exists to close. Interfaces are walked
		// in sorted order so the first-reported error is deterministic.
		ifNames := make([]string, 0, len(zone.InterfaceHostInbound))
		for ifName := range zone.InterfaceHostInbound {
			ifNames = append(ifNames, ifName)
		}
		sort.Strings(ifNames)
		for _, ifName := range ifNames {
			if err := validateHostInboundStanzaStrict(name, ifName, zone.InterfaceHostInbound[ifName], lenient); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateHostInboundFullAdmitExceptStrict reports known `except` tokens made
// inert by a retained `any-service`, both within one stanza and across the
// interface-level override scopes that runtime unions onto one unit. It is
// separate from validateHostInboundTokensStrict so tolerant compilation can
// preserve that gate's diagnostic and report every affected stanza or union
// pair. Strict compilation returns the first diagnostic; tolerant compilation
// downgrades every one to a warning.
func validateHostInboundFullAdmitExceptStrict(cfg *Config) []error {
	names := make([]string, 0, len(cfg.Security.Zones))
	for name := range cfg.Security.Zones {
		names = append(names, name)
	}
	sort.Strings(names)

	var diagnostics []error
	for _, name := range names {
		zone := cfg.Security.Zones[name]
		if zone == nil {
			continue
		}
		if err := validateHostInboundExceptWithoutBase(name, "", zone.HostInboundTraffic); err != nil {
			diagnostics = append(diagnostics, err)
		}
		if err := validateHostInboundFullAdmitExceptStanza(name, "", zone.HostInboundTraffic); err != nil {
			diagnostics = append(diagnostics, err)
		}
		for _, ifName := range zone.SortedInterfaceHostInboundRefs() {
			if err := validateHostInboundFullAdmitExceptStanza(name, ifName, zone.InterfaceHostInbound[ifName]); err != nil {
				diagnostics = append(diagnostics, err)
			}
		}
	}
	diagnostics = append(diagnostics, validateHostInboundExceptWithoutBaseRuntimeUnions(cfg)...)
	// Existing #12054/#12313 guard for inert exclusions beneath any-service.
	diagnostics = append(diagnostics, validateHostInboundFullAdmitExceptRuntimeUnions(cfg)...)
	return diagnostics
}

// validateHostInboundExceptWithoutBase rejects an exclusion that leaves the
// stanza with no admitted service/protocol tokens. That shape is an empty
// deny-all override, not a meaningful subtraction. A non-empty exclusion over
// a peer contribution is evaluated only after the runtime interface union.
func validateHostInboundExceptWithoutBase(zone, ifName string, hib *HostInboundTraffic) error {
	if hib == nil {
		return nil
	}
	scope := hostInboundFullAdmitExceptScope(ifName)
	if token := hostInboundExceptMetaToken(hib.systemServicesExcept); token != "" {
		return fmt.Errorf("security zone %q %s cannot exclude system-services %q; all and any-service are not subtractable except tokens", zone, scope, token)
	}
	knownServicesExcept := knownHostInboundExceptTokens(hib.systemServicesExcept, KnownHostInboundSystemServices)
	if len(knownServicesExcept) > 0 && !hib.systemServicesHasAll &&
		!hostInboundHasToken(hib.SystemServices, "any-service") {
		return fmt.Errorf("security zone %q %s has system-services except exclusion(s) %q without a positive all token", zone, scope, strings.Join(knownServicesExcept, ", "))
	}
	if token := hostInboundExceptMetaToken(hib.protocolsExcept); token != "" {
		return fmt.Errorf("security zone %q %s cannot exclude protocols %q; all and any-service are not subtractable except tokens", zone, scope, token)
	}
	knownProtocolsExcept := knownHostInboundExceptTokens(hib.protocolsExcept, KnownHostInboundProtocols)
	if len(knownProtocolsExcept) > 0 {
		if !hib.protocolsHasAll {
			return fmt.Errorf("security zone %q %s has protocols except exclusion(s) %q without a positive all token", zone, scope, strings.Join(knownProtocolsExcept, ", "))
		}
	}
	return nil
}

func hostInboundHasToken(tokens []string, want string) bool {
	for _, token := range tokens {
		if strings.EqualFold(token, want) {
			return true
		}
	}
	return false
}

func hostInboundExceptMetaToken(tokens []string) string {
	for _, token := range tokens {
		switch strings.ToLower(token) {
		case "all", "any-service":
			return token
		}
	}
	return ""
}

func validateHostInboundExceptWithoutBaseRuntimeUnions(cfg *Config) []error {
	if cfg == nil {
		return nil
	}
	hasExcept := false
	for _, zone := range cfg.Security.Zones {
		if zone == nil {
			continue
		}
		if zone.HostInboundTraffic != nil &&
			(len(zone.HostInboundTraffic.systemServicesExcept) > 0 || len(zone.HostInboundTraffic.protocolsExcept) > 0) {
			hasExcept = true
			break
		}
		for _, hib := range zone.InterfaceHostInbound {
			if hib != nil && (len(hib.systemServicesExcept) > 0 || len(hib.protocolsExcept) > 0) {
				hasExcept = true
				break
			}
		}
		if hasExcept {
			break
		}
	}
	if !hasExcept {
		return nil
	}
	// Validate every effective unit the resolver emits, not just unit 0:
	// a physical `ssh except` may be rescued on unit 0 by that unit's own
	// `all`, while unit 1 inheriting only the physical stanza still
	// collapses to an empty deny-all. Zone ownership comes from the
	// resolver's contributor walk (InterfaceZoneMap for zoned units, the
	// contributing zone otherwise), mirroring
	// validateHostInboundFullAdmitExceptRuntimeUnions.
	contributorZone := make(map[string]string)
	effective := resolveInterfaceHostInbound(cfg, func(key, zone, _ string, prev, hib *HostInboundTraffic) *HostInboundTraffic {
		if _, ok := contributorZone[key]; !ok {
			contributorZone[key] = zone
		}
		return MergeHostInboundTraffic(prev, hib)
	})
	// Bare physical keys are installed by the resolver without the merge
	// callback (first sorted zone wins); record their owners the same way.
	for _, zoneName := range sortedZoneNames(cfg) {
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		for _, ref := range zone.SortedInterfaceHostInboundRefs() {
			if s := cfg.SplitInterfaceUnitRef(ref); !s.HasUnit {
				if _, ok := contributorZone[s.Literal]; !ok {
					contributorZone[s.Literal] = zoneName
				}
			}
		}
	}
	zoneByIface := InterfaceZoneMap(cfg)
	keys := make([]string, 0, len(effective))
	for key := range effective {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var diagnostics []error
	for _, key := range keys {
		// A bare physical ref is only the source stanza when the interface
		// has units; validate the expanded effective units instead. This
		// allows a unit-specific `all` to rescue one unit while still
		// rejecting another unit that inherits only the physical exclusion.
		if !cfg.SplitInterfaceUnitRef(key).HasUnit && len(InterfaceUnitRefKeys(cfg, key)) > 1 {
			continue
		}
		zoneName := zoneByIface[key]
		if zoneName == "" {
			zoneName = contributorZone[key]
		}
		if zoneName == "" {
			continue
		}
		if err := validateHostInboundExceptWithoutBase(zoneName, key, effective[key]); err != nil {
			diagnostics = append(diagnostics, err)
		}
	}
	return diagnostics
}

// validateHostInboundFullAdmitExceptRuntimeUnions reports interface-level
// overrides that the resolver unions onto one unit (#3720) where one
// contributor retains a full-admit token and another carries a known `except`
// that the full admit makes inert. It replays the resolver walk
// (resolveInterfaceHostInbound) rather than pairing raw stanzas, so ownership,
// quarantine and canonicalization are the resolver's own: a physical override
// pairs with each unit override it fans down to, and two spellings of one unit
// (ge-0/0/0.0 and ge-0/0/0.00) pair on their canonical key. The zone-level
// stanza never contributes: #6515 makes an interface override replace, not
// union with, it. A contributor carrying its own full-admit token is left to
// the per-stanza #12054 check.
func validateHostInboundFullAdmitExceptRuntimeUnions(cfg *Config) []error {
	if cfg == nil {
		return nil
	}
	// A diagnostic needs an interface-level full-admit and an interface-level
	// exclusion; without both, skip the resolver walk.
	hasFullAdmit, hasExcept := false, false
	for _, zone := range cfg.Security.Zones {
		if zone == nil {
			continue
		}
		for _, hib := range zone.InterfaceHostInbound {
			if hib == nil {
				continue
			}
			hasFullAdmit = hasFullAdmit || hostInboundFullAdmitToken(hib) != ""
			hasExcept = hasExcept || len(hib.systemServicesExcept) > 0 || len(hib.protocolsExcept) > 0
		}
	}
	if !hasFullAdmit || !hasExcept {
		return nil
	}

	type contributor struct {
		zone, ref string
		hib       *HostInboundTraffic
	}
	contributors := make(map[string][]contributor)
	effective := resolveInterfaceHostInbound(cfg, func(key, zone, ref string, prev, hib *HostInboundTraffic) *HostInboundTraffic {
		contributors[key] = append(contributors[key], contributor{zone: zone, ref: ref, hib: hib})
		return MergeHostInboundTraffic(prev, hib)
	})
	keys := make([]string, 0, len(contributors))
	for key, unioned := range contributors {
		if len(unioned) > 1 && hostInboundFullAdmitToken(effective[key]) != "" {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)

	// The resolver's owner guard admits a unit's overrides only from the zone
	// that owns it, so the full-admit contributor's zone names the pair. A
	// physical pair can share several units; report it once.
	type pair struct{ zone, fullAdmitRef, exceptRef string }
	seen := make(map[pair]struct{})
	var diagnostics []error
	for _, key := range keys {
		for _, full := range contributors[key] {
			fullAdmit := hostInboundFullAdmitToken(full.hib)
			if fullAdmit == "" {
				continue
			}
			for _, except := range contributors[key] {
				if hostInboundFullAdmitToken(except.hib) != "" {
					continue
				}
				p := pair{zone: full.zone, fullAdmitRef: full.ref, exceptRef: except.ref}
				if _, duplicate := seen[p]; duplicate {
					continue
				}
				seen[p] = struct{}{}
				if err := validateHostInboundFullAdmitExceptCrossScope(
					full.zone, full.ref, except.ref, fullAdmit, except.hib); err != nil {
					diagnostics = append(diagnostics, err)
				}
			}
		}
	}
	return diagnostics
}

func validateHostInboundFullAdmitExceptCrossScope(
	zone, fullAdmitRef, exceptRef, fullAdmit string, except *HostInboundTraffic,
) error {
	exclusions := hostInboundFullAdmitExceptDescriptions(except)
	if len(exclusions) == 0 {
		return nil
	}
	return fmt.Errorf(
		"security zone %q runtime-unioned host-inbound-traffic scopes %s and %s "+
			"have inert except exclusion(s) %s under system-services %q: "+
			"any-service is a packet-wide full-admit, not a subtractable admission set",
		zone, hostInboundFullAdmitExceptScope(fullAdmitRef),
		hostInboundFullAdmitExceptScope(exceptRef), strings.Join(exclusions, "; "), fullAdmit)
}

func validateHostInboundFullAdmitExceptStanza(zone, ifName string, hib *HostInboundTraffic) error {
	fullAdmit := hostInboundFullAdmitToken(hib)
	if fullAdmit == "" {
		return nil
	}
	exclusions := hostInboundFullAdmitExceptDescriptions(hib)
	if len(exclusions) == 0 {
		return nil
	}
	return fmt.Errorf(
		"security zone %q %s has inert except exclusion(s) %s under system-services %q: "+
			"any-service is a packet-wide full-admit, not a subtractable admission set",
		zone, hostInboundFullAdmitExceptScope(ifName), strings.Join(exclusions, "; "), fullAdmit)
}

func hostInboundFullAdmitToken(hib *HostInboundTraffic) string {
	if hib == nil {
		return ""
	}
	for _, svc := range hib.SystemServices {
		if HostInboundFullAdmitService(svc) {
			return svc
		}
	}
	if hib.systemServicesHasFullAdmit {
		return "any-service"
	}
	return ""
}

func hostInboundFullAdmitExceptDescriptions(hib *HostInboundTraffic) []string {
	if hib == nil {
		return nil
	}
	servicesExcept := knownHostInboundExceptTokens(hib.systemServicesExcept, KnownHostInboundSystemServices)
	protocolsExcept := knownHostInboundExceptTokens(hib.protocolsExcept, KnownHostInboundProtocols)
	if len(servicesExcept) == 0 && len(protocolsExcept) == 0 {
		return nil
	}
	exclusions := make([]string, 0, 2)
	if len(servicesExcept) > 0 {
		exclusions = append(exclusions, fmt.Sprintf("system-services %q", strings.Join(servicesExcept, ", ")))
	}
	if len(protocolsExcept) > 0 {
		exclusions = append(exclusions, fmt.Sprintf("protocols %q", strings.Join(protocolsExcept, ", ")))
	}
	return exclusions
}

func hostInboundFullAdmitExceptScope(ifName string) string {
	scope := "host-inbound-traffic"
	if ifName != "" {
		scope = fmt.Sprintf("interfaces %q host-inbound-traffic", ifName)
	}
	return scope
}

// toleratedUnknownHostInboundChildWarnings returns deterministic diagnostics
// for unknown host-inbound-traffic children retained by the compiler. The
// warning names the discarded keyword and its scope-specific consequence.
func toleratedUnknownHostInboundChildWarnings(cfg *Config) []string {
	var warnings []string
	for _, zoneName := range sortedZoneNames(cfg) {
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		warnings = append(warnings, unknownHostInboundChildWarnings(zone, zoneName, "", zone.HostInboundTraffic)...)
		for _, ifName := range zone.SortedInterfaceHostInboundRefs() {
			warnings = append(warnings, unknownHostInboundChildWarnings(zone, zoneName, ifName, zone.InterfaceHostInbound[ifName])...)
		}
	}
	return warnings
}

func unknownHostInboundChildWarnings(zone *ZoneConfig, zoneName, ifName string, hib *HostInboundTraffic) []string {
	if hib == nil || len(hib.UnknownChildren) == 0 {
		return nil
	}
	scope := fmt.Sprintf("security zone %q host-inbound-traffic", zoneName)
	if ifName != "" {
		scope = fmt.Sprintf("security zone %q interfaces %q host-inbound-traffic", zoneName, ifName)
	}
	var overrideServices, overrideProtocols []string
	if ifName != "" {
		overrideServices, overrideProtocols, _ = zone.InterfaceHostInboundOverride(ifName)
	}
	emptyOverride := ifName != "" && !hasKnownHostInboundAdmission(overrideServices, overrideProtocols)

	warnings := make([]string, 0, len(hib.UnknownChildren))
	for _, keyword := range hib.UnknownChildren {
		if keyword == "" {
			continue
		}
		nested := strings.HasPrefix(keyword, nestedHostInboundChildMarker13106)
		if nested {
			keyword = hostInboundUnknownChildName13106(keyword)
		}
		warning := fmt.Sprintf("%s: unknown child keyword %q was discarded (tolerant path)", scope, keyword)
		if nested {
			warning = fmt.Sprintf("%s: unsupported nested child %q was discarded and this admission dimension was denied (tolerant path)", scope, keyword)
		} else if emptyOverride {
			warning = fmt.Sprintf("%s: unknown child keyword %q was discarded; no recognized admission remains, so this stanza replaces zone admission with deny-all (tolerant path)", scope, keyword)
		}
		warnings = append(warnings, warning)
	}
	return warnings
}

func hasKnownHostInboundAdmission(services, protocols []string) bool {
	for _, service := range services {
		if KnownHostInboundSystemServices[strings.ToLower(service)] {
			return true
		}
	}
	for _, protocol := range protocols {
		if KnownHostInboundProtocols[strings.ToLower(protocol)] {
			return true
		}
	}
	return false
}

func validateHostInboundUnknownChildrenStrict(cfg *Config) error {
	for _, zoneName := range sortedZoneNames(cfg) {
		zone := cfg.Security.Zones[zoneName]
		if zone == nil {
			continue
		}
		if hib := zone.HostInboundTraffic; hib != nil && len(hib.UnknownChildren) > 0 {
			return fmt.Errorf("security zone %q host-inbound-traffic has unknown child keyword %q, which would be discarded",
				zoneName, hostInboundUnknownChildName13106(hib.UnknownChildren[0]))
		}
		for _, ifName := range zone.SortedInterfaceHostInboundRefs() {
			hib := zone.InterfaceHostInbound[ifName]
			if hib == nil {
				continue
			}
			for _, child := range hib.UnknownChildren {
				if child == "" {
					continue
				}
				if strings.HasPrefix(child, nestedHostInboundChildMarker13106) {
					return fmt.Errorf("security zone %q interfaces %q host-inbound-traffic has unsupported nested child %q",
						zoneName, ifName, hostInboundUnknownChildName13106(child))
				}
				return fmt.Errorf("security zone %q interfaces %q host-inbound-traffic has unknown child keyword %q, which would be discarded",
					zoneName, ifName, child)
			}
		}
	}
	return nil
}

func hostInboundUnknownChildName13106(child string) string {
	return strings.TrimPrefix(child, nestedHostInboundChildMarker13106)
}

// knownHostInboundExceptTokens returns distinct, recognized exclusions in
// authored order. Unknown exclusions stay visible to the ordinary token gate,
// while repeated exclusions need only be named once in this diagnostic.
func knownHostInboundExceptTokens(tokens []string, known map[string]bool) []string {
	if len(tokens) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(tokens))
	out := make([]string, 0, len(tokens))
	for _, token := range tokens {
		if !known[token] {
			continue
		}
		if _, ok := seen[token]; ok {
			continue
		}
		seen[token] = struct{}{}
		out = append(out, token)
	}
	return out
}

// validateHostInboundStanzaStrict validates one host-inbound-traffic stanza's
// system-services / protocols tokens against the recognized SSOT sets. When
// ifName is non-empty the error message names the per-interface scope (#3362);
// when empty it names the zone-level stanza. lenient selects the truthful
// commit outcome (#18971); the caller still owns return-versus-warning behavior.
func validateHostInboundStanzaStrict(zone, ifName string, hib *HostInboundTraffic, lenient bool) error {
	if hib == nil {
		return nil
	}
	scope := "host-inbound-traffic"
	if ifName != "" {
		scope = fmt.Sprintf("interfaces %q host-inbound-traffic", ifName)
	}
	outcome := "the commit is refused"
	if lenient {
		outcome = "an unknown token commits but enforces inconsistently " +
			"(kernel nft path vs Rust dataplane disagree)"
	}
	if len(hib.nonCanonicalSystemServices) > 0 {
		svc := hib.nonCanonicalSystemServices[0]
		return fmt.Errorf(
			"security zone %q %s system-services %q "+
				"is not a recognized system-service; %s — fix the typo or remove it",
			zone, scope, svc, outcome)
	}
	if len(hib.nonCanonicalProtocols) > 0 {
		proto := hib.nonCanonicalProtocols[0]
		return fmt.Errorf(
			"security zone %q %s protocols %q is not a "+
				"recognized protocol; %s — fix the typo or remove it",
			zone, scope, proto, outcome)
	}
	for _, svc := range hib.SystemServices {
		if !KnownHostInboundSystemServices[svc] {
			return fmt.Errorf(
				"security zone %q %s system-services %q "+
					"is not a recognized system-service; %s — fix the typo or remove it",
				zone, scope, svc, outcome)
		}
	}
	for _, proto := range hib.Protocols {
		if !KnownHostInboundProtocols[proto] {
			return fmt.Errorf(
				"security zone %q %s protocols %q is not a "+
					"recognized protocol; %s — fix the typo or remove it",
				zone, scope, proto, outcome)
		}
	}
	return nil
}

// validateZoneInterfacesNonEmptyStrict rejects a `security zones security-zone
// <z> interfaces` stanza that CARRIES CONTENT yet contributes ZERO members to
// the zone (#6525). It is the fail-closed belt for the whole "restrictive-
// looking config compiles to something weaker" class in this stanza: whatever
// AST shape a future parser/schema change introduces, membership that the
// compiler cannot read becomes LOUD instead of silent.
//
// The defect it was written for: the hierarchical COMPACT-LEAF spelling
//
//	security { zones { security-zone untrust { interfaces ge-0/0/1.0; } } }
//
// put the member name on the STANZA's own Keys tail with nil Children, so
// compileZones — which iterated prop.Children — ran its body zero times and the
// zone compiled with NO interfaces, cleanly and without a warning. The two
// gates above then passed VACUOUSLY over the empty slice: the very gates that
// exist to protect zone membership are inert against a membership list that
// never arrives. Downstream the interface is left with Zone == "", which
// dataplane/userspace.UserspaceBoundLinuxInterfaces skips, so it is never
// AF_XDP-bound and every policy naming that zone never applies to its traffic.
// compileZones now normalizes the compact shape (zoneInterfaceMemberNodes); this
// gate makes the residue of the class impossible to ship silently.
//
// It asks the COMPILER'S OWN reader (zoneInterfaceStanzaMembers) whether the
// stanza named anything, deliberately — a gate that re-derived membership from
// the AST itself would be a second implementation, which is exactly how this
// defect class arises. It therefore runs on the group-expanded, inactive-pruned
// *ConfigTree rather than the compiled *Config: the compiled ZoneConfig cannot
// distinguish "no interfaces stanza" from "a stanza that compiled to nothing".
//
// A stanza that carries NOTHING AT ALL — no member token on its Keys tail and no
// child node — is NOT flagged. That is the residue `delete security zones
// security-zone <z> interfaces <if>` leaves behind when the last member goes
// (deletePath removes the member node but does not prune the now-empty
// container, ast_edit.go), and it is what a bare hand-authored `interfaces;`
// parses to. Neither declares a member, so neither can lose one; rejecting them
// would make an ordinary "remove the last interface from this zone" edit
// uncommittable, against a stanza that renders invisibly — the #4191
// over-rejection class.
//
// Strict on the commit / commit-check path (CompileConfig — hard-reject, same as
// the two zone-interface gates above, so the operator sees it while they are
// editing); downgraded to a cfg.Warnings entry on the tolerant load / peer-sync
// paths (CompileConfigLenient / CompileConfigForNodeLenient, flag
// lenientZoneInterfacesNonEmpty) so an already-persisted or peer-synced config
// that an older binary accepted still BOOTS (#1960 fail-closed-on-load
// doctrine). On that tolerant path behavior is unchanged: the stanza contributed
// no members before this gate existed and still contributes none, just with an
// operator-visible warning.
//
// Zones are walked in the tree's source order, which is deterministic for a
// given config, so the first-reported error is stable.
func validateZoneInterfacesNonEmptyStrict(tree *ConfigTree) error {
	if tree == nil {
		return nil
	}
	// Mirrors the compile walk exactly: compileSections dispatches every
	// top-level `security` node (duplicate roots merge in author order),
	// compileSecurity every `zones` child, compileZones every `security-zone`
	// instance via namedInstances.
	for _, root := range tree.Children {
		if root.Name() != "security" {
			continue
		}
		for _, zonesNode := range root.Children {
			if zonesNode.Name() != "zones" {
				continue
			}
			var zoneBodies []struct {
				name string
				node *Node
			}
			for _, inst := range bracketedGroupInstances8794(zonesNode.FindChildren("security-zone")) {
				zoneBodies = append(zoneBodies, struct {
					name string
					node *Node
				}{inst.name, inst.node})
			}
			// #15668: same gate for the management functional zone.
			for _, mgmt := range managementFunctionalZoneInstances15668(zonesNode) {
				zoneBodies = append(zoneBodies, struct {
					name string
					node *Node
				}{"management", mgmt})
			}
			for _, inst := range zoneBodies {
				for _, prop := range inst.node.Children {
					if prop.Name() != "interfaces" {
						continue
					}
					if len(prop.Keys) <= 1 && len(prop.Children) == 0 {
						// Declares nothing — see the doc above.
						continue
					}
					if len(zoneInterfaceStanzaMembers(prop)) > 0 {
						continue
					}
					return fmt.Errorf(
						"security zone %q has an `interfaces` stanza (%s) "+
							zoneInterfacesNonEmptyReason+
							"; the zone compiles with an EMPTY member set, so every "+
							"interface the stanza was meant to cover is left with no zone — the "+
							"dataplane never binds it and no policy naming this zone applies to "+
							"its traffic, while the zone-membership and zone-interface-defined "+
							"gates pass vacuously over the empty set — name a configured "+
							"interface or remove the stanza",
						inst.name, zoneInterfaceStanzaTokens(prop))
				}
			}
		}
	}
	return nil
}

// zoneInterfacePackedTailReason and zoneInterfacesNonEmptyReason are the
// distinguishing clause of each gate's reject message. They exist so a test can
// assert WHICH of the two rejected a stanza rather than matching prose that a
// later reword would silently unbind.
//
// This matters for exactly one shape. `interfaces host-inbound-traffic
// ge-0/0/1.0;` is rejectable by BOTH gates — the keyword is first, so nothing
// precedes it and the stanza also compiles to zero members — and
// validateZoneInterfacePackedTailStrict runs FIRST so the operator is told
// which token was dropped instead of "names no interface", which is true but
// misdirecting. Nothing about the ORDER is otherwise observable: both paths
// return a non-nil error, so a test that only asserted "rejected" would stay
// green with the two gates swapped and the operator would silently get the
// worse message. TestZoneInterfaces6735OverlapShapeReportsThePackedTailGate
// asserts on these markers in both directions and is what binds the order.
const (
	zoneInterfacePackedTailReason = "the bracket-list and packed-body readings of that statement disagree about zone membership"
	zoneInterfacesNonEmptyReason  = "that names no interface"
)

// validateZoneInterfacePackedTailStrict rejects a `security zones security-zone
// <z> interfaces` stanza in which a body keyword appears on a member's Keys with
// FURTHER TOKENS AFTER IT — the one shape whose two readings disagree about zone
// membership and which the compiler therefore cannot resolve (#6735).
//
// See zoneInterfaceMemberPackedTail for why the shape is irreducibly ambiguous
// (the lexer strips brackets, so a bracket member list and the packed-body
// spelling parse identically) and why refusing beats guessing. The concrete loss
// this closes:
//
//	interfaces [ ge-0/0/0.0 host-inbound-traffic ge-0/0/1.0 ];
//
// compiled membership as `[ge-0/0/0.0]` alone. `ge-0/0/1.0` — a valid, defined
// interface the operator put in this zone — was SILENTLY DROPPED, left with
// Zone == "" so the dataplane never bound it and no policy naming the zone ever
// applied to its traffic. The #6525 non-empty belt cannot see it: one member
// survived, so the stanza is not empty.
//
// This gate runs on the group-expanded *ConfigTree for the same reason the
// non-empty gate does — the compiled ZoneConfig has already lost the tokens.
//
// Strict on commit / commit-check; downgraded to a cfg.Warnings entry on the
// tolerant load / peer-sync paths (flag lenientZoneInterfacePackedTail) so an
// already-persisted or peer-synced config an older binary accepted still BOOTS
// (#1960 no-brick). On that path behavior is unchanged — the trailing tokens
// were dropped before this gate existed and still are, now with an
// operator-visible warning naming exactly what was lost.
//
// Ordering: runs BEFORE the non-empty gate. They overlap on exactly one shape —
// `interfaces host-inbound-traffic ge-0/0/1.0;`, where the keyword is FIRST, so
// the truncator keeps nothing and the stanza ALSO compiles to zero members.
// Both would fire; this one goes first because its message is the accurate one.
// Telling an operator who plainly wrote `ge-0/0/1.0` that the stanza "names no
// interface" sends them hunting the wrong defect. Everywhere else the two are
// disjoint: a keyword with NOTHING after it (`interfaces a
// host-inbound-traffic;`), or a NESTED-BLOCK body
// (`interfaces { host-inbound-traffic { system-services ssh; } }`, where the
// body's tokens are the keyword node's CHILDREN and its own Keys tail is empty),
// leaves this gate silent and still reaches the non-empty gate.
//
// Note the qualifier "nested-block". A body-only block is NOT silent by virtue
// of being body-only: the SAME-Keys spelling
// `interfaces { host-inbound-traffic system-services ssh; }` carries
// `system-services ssh` as a tail on the keyword's own Keys and therefore FIRES
// this gate. Both spellings are pinned —
// TestZoneInterfaces6735PackedTailRejectedAndPositiveControl rejects the
// same-Keys one, and the overlap test's sibling subtest holds the nested-block
// one on the non-empty gate — so the distinction is measured rather than
// asserted here.
func validateZoneInterfacePackedTailStrict(tree *ConfigTree) error {
	if tree == nil {
		return nil
	}
	for _, root := range tree.Children {
		if root.Name() != "security" {
			continue
		}
		for _, zonesNode := range root.Children {
			if zonesNode.Name() != "zones" {
				continue
			}
			var zoneBodies []struct {
				name string
				node *Node
			}
			for _, inst := range bracketedGroupInstances8794(zonesNode.FindChildren("security-zone")) {
				zoneBodies = append(zoneBodies, struct {
					name string
					node *Node
				}{inst.name, inst.node})
			}
			// #15668: the management functional zone compiles into zone
			// "management" through the same body compiler, so its
			// interfaces stanzas take the same packed-tail gate.
			for _, mgmt := range managementFunctionalZoneInstances15668(zonesNode) {
				zoneBodies = append(zoneBodies, struct {
					name string
					node *Node
				}{"management", mgmt})
			}
			for _, inst := range zoneBodies {
				if hasPackedZoneInterfaces13108(inst.node.Children) {
					return fmt.Errorf(
						"security zone %q has a packed `interfaces` resolving run; "+
							"the interface body is ambiguous with zone-level properties — "+
							"rewrite the stanza using explicit blocks",
						inst.name)
				}
				for _, prop := range inst.node.Children {
					if prop.Name() != "interfaces" {
						continue
					}
					keyword, tail, ok := zoneInterfaceStanzaPackedTail(prop)
					if !ok {
						continue
					}
					return fmt.Errorf(
						"security zone %q has an `interfaces` stanza (%s) with %q followed by %s; "+
							zoneInterfacePackedTailReason+
							" and the lexer has already stripped the brackets that would "+
							"tell them apart, so the compiler silently keeps only the names BEFORE the "+
							"keyword — a trailing interface is left with no zone (never dataplane-bound, "+
							"no policy naming this zone applies to it) and a trailing body is discarded "+
							"unapplied — rewrite in the block spelling, which is unambiguous: "+
							"`interfaces { a; b; }` for membership, "+
							"`interfaces { a { host-inbound-traffic { ... } } }` for a per-interface body",
						inst.name, zoneInterfaceStanzaTokens(prop),
						keyword, strings.Join(tail, " "))
				}
			}
		}
	}
	return nil
}

// zoneInterfaceStanzaTokens renders the tokens an `interfaces` stanza node
// actually carries, so the reject above quotes the operator's own text back at
// them. A stanza that names no interface is by definition one whose content the
// compiler could not read, so naming the offending tokens is the only way the
// message is actionable.
//
// It walks each child's whole SUBTREE (zoneInterfaceNodeTokens), not the child's
// own Keys. `set` builds this stanza by DESCENT — `set ... interfaces
// [ ge-0/0/0.0 host-inbound-traffic ge-0/0/1.0 ]` becomes the chain
// `interfaces -> ge-0/0/0.0 -> host-inbound-traffic -> ge-0/0/1.0` — so joining
// only the first child's Keys rendered the one-token echo `(ge-0/0/0.0)` for a
// message that then went on to discuss a keyword and a trailing token the
// operator could not see anywhere in it (#6735). Every flat-set-authored reject
// is affected, which is every reject an operator hits from the CLI.
func zoneInterfaceStanzaTokens(prop *Node) string {
	var toks []string
	toks = append(toks, prop.Keys[1:]...)
	for _, child := range prop.Children {
		toks = append(toks, zoneInterfaceNodeTokens(child)...)
	}
	if len(toks) == 0 {
		return "empty"
	}
	return strings.Join(toks, " ")
}
