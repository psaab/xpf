use crate::prefix::{PrefixV4, PrefixV6};
use crate::prefix_set::{PrefixSetV4, PrefixSetV6};
use crate::{
    AddressBookSnapshot, ConfigSnapshot, PolicyApplicationSnapshot, PolicyRuleCounterStatus,
    PolicyRuleSnapshot, ZoneSnapshot,
};
use ipnet::IpNet;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use std::borrow::Cow;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[path = "policy_snapshot_error.rs"]
mod snapshot_error;
pub(crate) use snapshot_error::SnapshotIntegrityError;

/// #3261: reserved address literal the Go capability gate emits for a policy
/// whose source/destination address it cannot represent. Detected in the
/// integrity preflight to reject the whole snapshot (fail closed). Must stay in
/// lock-step with the Go `unsupportedAddressSentinel`. It is deliberately not a
/// parseable CIDR/IP, so even an older helper that lacks the preflight arm
/// drops it to `MatchNone` and never matches real traffic.
pub(crate) const UNREPRESENTABLE_ADDRESS_SENTINEL: &str = "__unsupported_address__";

/// Go emits one of these application-term markers per DNS-unavailable address
/// side. Rust normalizes only that side and forces the containing rule to deny.
const DNS_UNAVAILABLE_SOURCE_QUARANTINE_SENTINEL: &str = "__dns_unavailable_source__";
const DNS_UNAVAILABLE_DESTINATION_QUARANTINE_SENTINEL: &str =
    "__dns_unavailable_destination__";

/// A scheduler publication remains authoritative for its window disposition
/// for at most five minutes without a dataplane heartbeat. On expiry, scheduled
/// permits become ineligible and scheduled denies/rejects remain eligible.
/// Version zero is reserved for helpers that have not yet received a heartbeat
/// (including rolling upgrades from older control planes) and never expires.
pub(crate) const SCHEDULER_HEARTBEAT_LEASE_NS: u64 = 300_000_000_000;

#[derive(Debug, Default)]
pub(crate) struct SchedulerHeartbeatLease {
    version: AtomicU64,
    received_at_ns: AtomicU64,
    /// #15093: whether the most recently published snapshot carried
    /// scheduled rules. A heartbeat's receipt stamp is only meaningful for
    /// the scheduled era it was sent in: Go sends no heartbeats while no
    /// snapshot carries scheduled policy (`heartbeatPolicySchedulerAt`
    /// returns early), so without this marker a stamp from an earlier era
    /// would make a snapshot that re-introduces scheduled rules publish
    /// already expired. Armed only on a no-schedule -> schedule transition
    /// so same-era republication cannot extend the window past the real
    /// heartbeat expiry.
    prev_snapshot_scheduled: std::sync::atomic::AtomicBool,
}

impl SchedulerHeartbeatLease {
    /// Record a scheduler heartbeat unless it rolls back the accepted version.
    /// Control requests are serialized by ServerState; packet workers only read
    /// the receipt stamp.
    pub(crate) fn apply(&self, version: u64, received_at_ns: u64) -> bool {
        if version == 0 {
            return false;
        }
        // ServerState serializes control requests. Publish the receipt stamp
        // before the version, which is the packet workers' indication that a
        // lease exists. The Release/Acquire pair makes the timestamp visible
        // to any reader that observes the newly-published version.
        let current = self.version.load(Ordering::Acquire);
        if version < current {
            return false;
        }
        self.received_at_ns
            .store(received_at_ns, Ordering::Relaxed);
        self.version.store(version, Ordering::Release);
        true
    }

    #[inline]
    pub(crate) fn expired_at(&self, now_ns: u64) -> bool {
        if self.version.load(Ordering::Acquire) == 0 {
            return false;
        }
        let received_at_ns = self.received_at_ns.load(Ordering::Acquire);
        // A worker may capture `now_ns` just before a concurrent heartbeat is
        // accepted, then observe that heartbeat's newer receipt stamp. That
        // does not mean the lease is expired: its timestamp proves a heartbeat
        // arrived after this evaluation time.
        now_ns >= received_at_ns
            && now_ns - received_at_ns > SCHEDULER_HEARTBEAT_LEASE_NS
    }

    /// #15093: record that a snapshot was published, rebasing the receipt
    /// stamp when scheduled rules return after a no-schedule era. Called at
    /// the publish commit point (after the worker-visible store), never at
    /// parse/preflight time, so a rejected snapshot cannot rebase the live
    /// lease. The swap makes the rebase fire exactly once per era
    /// transition; a second scheduled publication in the same era is a
    /// no-op and cannot extend the window. Version zero (no heartbeat ever
    /// received) is left untouched — `expired_at` already never expires it.
    /// When the lease is already fresh the stamp is not moved, so a
    /// heartbeat that landed during the apply keeps its earlier (more
    /// conservative) receipt time.
    pub(crate) fn note_snapshot_published(&self, has_scheduled_rules: bool) {
        let was_scheduled = self
            .prev_snapshot_scheduled
            .swap(has_scheduled_rules, Ordering::AcqRel);
        if has_scheduled_rules && !was_scheduled && self.version.load(Ordering::Acquire) != 0 {
            let now_ns = crate::afxdp::monotonic_nanos();
            if self.expired_at(now_ns) {
                // Same publish order as `apply`: stamp before any reader
                // can rely on it. The version is unchanged; only the
                // receipt time moves to the re-introduction instant.
                self.received_at_ns.store(now_ns, Ordering::Relaxed);
            }
        }
    }

    /// Test-only paired snapshot of the publication version and its receipt
    /// stamp, for the #13703 torn-publication regression tests.
    #[cfg(test)]
    pub(crate) fn snapshot_for_test(&self) -> (u64, u64) {
        (
            self.version.load(Ordering::Acquire),
            self.received_at_ns.load(Ordering::Acquire),
        )
    }
}

/// #3261: true iff any of the rule's address fields (v3 literals or the legacy
/// expanded lists, source or destination) carries the unrepresentable-address
/// sentinel. The Go side stamps it onto BOTH shapes for the failed side, so a
/// scan of all four lists catches it regardless of which shape the matcher uses.
fn rule_has_unrepresentable_address_sentinel(snap: &PolicyRuleSnapshot) -> bool {
    let hit = |list: &[String]| list.iter().any(|a| a == UNREPRESENTABLE_ADDRESS_SENTINEL);
    hit(&snap.source_literals)
        || hit(&snap.destination_literals)
        || hit(&snap.source_addresses)
        || hit(&snap.destination_addresses)
}

/// #1606: one row of the deduplicated address-book table.
#[derive(Clone, Debug, Default)]
pub(crate) struct BookEntry {
    pub(crate) v4: PrefixSetV4,
    pub(crate) v6: PrefixSetV6,
}

/// #922: zone-pair key packed as u32 (`from_id << 16 | to_id`).
/// Replaces the previous `(String, String)` key that allocated two
/// `String`s on every `evaluate_policy` call.
pub(crate) type ZonePairKey = u64;

#[inline]
pub(crate) fn zone_pair_key(from_id: u32, to_id: u32) -> ZonePairKey {
    ((from_id as u64) << 32) | (to_id as u64)
}

/// #919/#922: sentinel for `junos-global` policy rules. Reserved at
/// the top of the u32 space; `forwarding_build` rejects any zone
/// snapshot with id ≥ ZONE_ID_RESERVED_MIN.
pub(crate) const JUNOS_GLOBAL_ZONE_ID: u32 = u32::MAX;
pub(crate) const ZONE_ID_RESERVED_MIN: u32 = u32::MAX - 1;

/// #3019: synthetic reserved zone id for the Junos `junos-host` self-traffic
/// zone (`to-zone junos-host` / `from-zone junos-host` security policies). It
/// lives at the BOTTOM of the reserved range (`ZONE_ID_RESERVED_MIN`), so a
/// configured zone can never collide: `forwarding_build::populate_zones`
/// already skips any snapshot zone whose id is `>= ZONE_ID_RESERVED_MIN`, and
/// `configured_zone_pairs` excludes both sentinels from the cold-path
/// histogram. The id is never put on the wire (it sits in the reserved range a
/// configured zone can never occupy); it exists only as the in-runtime key so a `junos-host`
/// rule is INDEXED in `zone_pair_index` and reachable by the LocalDelivery
/// policy gate. The Go control plane emits the `junos-host` zone NAME string
/// in the rule snapshot; `parse_policy_state_with_counters` resolves that name
/// to this id (Go↔Rust agreement is on the reserved name, not a wire id).
pub(crate) const JUNOS_HOST_ZONE_ID: u32 = u32::MAX - 1;

/// #3402: build the policy-zone resolution map (`zone name → zone id`) from a
/// snapshot's zone list, applying the SAME #919/#922 validity rules
/// `forwarding_build::populate_zones` uses for the live forwarding table: an id
/// of 0, an empty name, or an id in the reserved range (`>= ZONE_ID_RESERVED_MIN`)
/// is not addressable and is skipped (silently — `populate_zones` emits the
/// per-reason diagnostics on the real build path). #3075 widened the
/// event-stream zone field to u32, so the former >u8::MAX skip is retired.
///
/// The apply-time snapshot-integrity preflight MUST resolve a rule's zones
/// against the INCOMING snapshot's own zones, NOT the live forwarding table.
/// On a fresh boot — and on a new-zone commit or an HA standby's first config
/// sync — the live table is empty/stale, and `populate_zones(snapshot)` only
/// runs LATER inside `build_forwarding_state`. Validating a concrete-zone policy
/// against the empty live table would flag it as `UnresolvableZoneReference`
/// (#3402) and reject the WHOLE snapshot, bricking essentially every real boot
/// config. This helper is the single source of truth for the map: the three
/// preflight sites (snapshot apply, reconcile, runtime refresh) call it on the
/// incoming snapshot, and `populate_zones` reuses it for `state.zone_name_to_id`
/// so the preflight and the real build resolve the identical set. A policy
/// referencing a zone genuinely ABSENT from `snapshot.zones` still fails closed
/// (the real #3402 fix).
pub(crate) fn zone_name_to_id_from_snapshot(zones: &[ZoneSnapshot]) -> FxHashMap<String, u32> {
    let mut map = FxHashMap::default();
    for zone in zones {
        if zone.id == 0 || zone.name.is_empty() {
            continue;
        }
        // Reserved-range ids are unaddressable (mirrors populate_zones; the
        // build path logs the diagnostic). #3075 widened the event-stream zone
        // field to u16, so the former >u8::MAX skip is retired and a stable
        // name-hash id in [1, ZONE_ID_RESERVED_MIN-1] is addressable.
        if zone.id >= ZONE_ID_RESERVED_MIN {
            continue;
        }
        map.insert(zone.name.clone(), zone.id);
    }
    map
}

/// #3019: reserved Junos self-traffic zone name, recognized in policy
/// from/to zone resolution and mapped to [`JUNOS_HOST_ZONE_ID`].
pub(crate) const JUNOS_HOST_ZONE_NAME: &str = "junos-host";

use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
#[cfg(test)]
use crate::ip_proto::{
    PROTO_AH, PROTO_EGP, PROTO_ESP, PROTO_GRE, PROTO_IGMP, PROTO_IPIP, PROTO_OSPF, PROTO_PIM,
    PROTO_SCTP, PROTO_VRRP,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyAction {
    Permit,
    Deny,
    Reject,
}

impl Default for PolicyAction {
    fn default() -> Self {
        Self::Deny
    }
}

/// #3057: reserved sentinel policy ID for the IMPLICIT default-policy
/// (deny-all / permit-all) result returned when a flow matches no configured
/// zone-pair or `junos-global` policy.
///
/// A real configured policy ID is `policy_set_id * MAX_RULES_PER_POLICY +
/// rule_index` (see `pkg/dataplane/userspace/policies.go`), where `rule_index`
/// is capped strictly below MAX_RULES_PER_POLICY (256) and `policy_set_id` is
/// the number of configured zone-pair policy blocks (plus one for the global
/// set) — far below 16,777,216 in any real config. Reaching `u32::MAX`
/// (=0xFFFF_FFFF) as a real ID would require ~16.7M zone-pair policy sets, which
/// is impossible, so this sentinel can never collide with a configured policy's
/// ID. Emitting it (instead of the old `0`, which aliased the FIRST configured
/// policy) lets the Go log/display planes render the implicit default as
/// `default-policy` rather than mis-attributing the deny to the first rule.
///
/// The value travels in the existing `policy_id` u32 field on the wire — NO
/// wire-layout/size change. The Go side mirrors it as
/// `dataplane.DefaultPolicySentinelID`; the two MUST stay byte-identical (pinned
/// by a cross-language contract test in pkg/dataplane/userspace).
pub(crate) const DEFAULT_POLICY_SENTINEL_ID: u32 = u32::MAX;

/// #9989: reserved policy ID for verdicts NO policy produced — the #6682
/// unzoned-ingress deny (the session path already stamps 0 for
/// non-policy-forwarded installs).
///
/// The Go log/display planes render this value as the fixed pseudo-policy
/// `unattributed` (`dataplane.ReservedPolicyName`, honored by
/// `SessionPolicyName` and `logging.EventReader.resolvePolicyName`) — and,
/// critically, never as `default-policy`. That is what separates it from
/// [`DEFAULT_POLICY_SENTINEL_ID`]: the sentinel says "the implicit default
/// decided", this says "no policy adjudicated at all".
///
/// A MAPPING change, not a new sentinel: 0 has always ridden the wire with
/// render support on every surface (#4626/#6851). MUST stay byte-identical
/// to Go `dataplane.UnattributedPolicyID`.
pub(crate) const UNATTRIBUTED_POLICY_ID: u32 = 0;

/// #6682: transit flows refused because their INGRESS interface is in no
/// security zone.
///
/// Zone id 0 is the "unknown / no zone" sentinel — `StableZoneID` folds every
/// CONFIGURED zone into [1, 65533], so 0 is never a real zone. The #3110 guard
/// below already refuses to match ANY rule tier for such a flow, including
/// `from-zone any to-zone any` and `junos-global`. What it did not do was stop
/// the flow from falling through to the IMPLICIT DEFAULT policy, and with
/// `set security policies default-policy permit-all` that default is a PERMIT —
/// so transit on an interface the operator never put in a zone was forwarded,
/// with screen/IDS checks already skipped (an unresolvable ingress zone returns
/// `ScreenCheckOutcome::Pass`, there being no per-zone screen profile to apply).
///
/// Junos does not forward transit on an unzoned interface at all, so the
/// disposition is a deny rather than a default.
///
/// It is counted separately from `default_counter` so the deny does not inflate
/// ordinary default-policy hit-counts. Each cause is exported through
/// `ProcessStatus`, Prometheus, and a stable row in policy counter snapshots.
/// The direction-specific atomics remain process-local, and
/// `PolicyHitCount::Never` suppresses increments during side-effect-free
/// session-policy re-derivation.
pub(crate) static UNZONED_INGRESS_DENIED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
/// #11067/#11503: the egress twin of `UNZONED_INGRESS_DENIED`; it is surfaced
/// independently through status, metrics, and policy counter snapshots.
pub(crate) static UNZONED_EGRESS_DENIED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Stable policy-counter snapshot identities for the two process-global cause
/// counters. They cannot collide with configured `from->to/name` rule ids.
pub(crate) const UNZONED_INGRESS_DENIED_RULE_ID: &str = "unzoned-ingress-denied";
pub(crate) const UNZONED_EGRESS_DENIED_RULE_ID: &str = "unzoned-egress-denied";

/// #3363: stable rule identity under which the IMPLICIT default-policy hit
/// counter is reported in [`PolicyState::counter_snapshots`] (and persisted in
/// the [`PolicyCounterStore`] across snapshot rebuilds). The real per-rule
/// identity format is `from->to/name` (`stable_policy_rule_id`); this reserved
/// name contains no `->` or `/`, so it can never collide with a configured
/// rule's id. This string MUST equal the Go `dataplane.DefaultPolicyName`
/// ("default-policy") — the Go control plane reads this counter by resolving
/// the reserved `DefaultPolicySentinelID` handle to that name (see
/// `pkg/dataplane/userspace/policycounters.go`).
pub(crate) const DEFAULT_POLICY_COUNTER_RULE_ID: &str = "default-policy";

/// #3363: reserved 1-based hit-counter handle for the IMPLICIT default-policy
/// result. The matched-rule path stamps `rule_index + 1` (1..=rules.len());
/// `0` means "no per-rule counter". This sentinel (`u32::MAX`) is distinct from
/// both — it routes [`PolicyState::hit_counter_by_idx`] to the reserved
/// `default_counter` so a default-PERMIT session re-counts every packet of the
/// flow on the established fast path (mirroring #3073 for configured rules). A
/// real handle can never reach it: that would require ~4.29e9 configured rules.
/// The default-DENY path counts on the cold path alone (a denied flow installs
/// no session), so this handle only ever does work for default-permit.
pub(crate) const DEFAULT_POLICY_COUNTER_IDX: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PolicyEvaluationResult {
    pub(crate) action: PolicyAction,
    pub(crate) policy_id: u32,
    /// #2508: the matched policy's per-policy RT_FLOW SYSLOG log
    /// selection, carried so the session-install path can stamp it onto
    /// the session metadata.
    pub(crate) log_session_init: bool,
    pub(crate) log_session_close: bool,
    /// #3227: the matched application term's per-application inactivity (idle)
    /// timeout in SECONDS, carried so the session-install path can stamp it so
    /// the helper's expiry ages the session out on the app's value instead of the
    /// global per-protocol timeout. `None` means "use the global timeout"
    /// (the default-action path and any non-app-timeout match), which is
    /// byte-identical to pre-#3227 behavior.
    pub(crate) inactivity_timeout: Option<u32>,
    /// #3073: a stable 1-based handle to the admitting rule's per-rule hit
    /// counter (`PolicyState::rules[idx-1].hit_counter`), carried so the
    /// session-install path can stamp it onto the session metadata. The
    /// established fast path then resolves the counter via
    /// [`PolicyState::hit_counter_by_idx`] and counts every packet of the
    /// flow (not just the first). `0` is reserved for "no counter" — every
    /// non-policy-forwarded session (firewall-local / neighbor-seed / fabric /
    /// tunnel) — so those flows keep counting nothing on the fast path. The
    /// implicit default-policy is NOT `0`: #3363 binds it to the reserved
    /// `DEFAULT_POLICY_COUNTER_IDX` (`u32::MAX`) sentinel, which
    /// `hit_counter_by_idx` resolves to `PolicyState::default_counter` so a
    /// default-PERMIT session re-counts every packet on the fast path. A
    /// 1-based handle is used so `0` is an unambiguous sentinel distinct from
    /// rule index 0 (the FIRST configured rule, which also carries `policy_id`
    /// 0).
    pub(crate) policy_counter_idx: u32,
    /// #19583: true when this initial L3/L4 policy match hit a rule carrying
    /// `dynamic-application` or `application-category` criteria and DPI is
    /// enabled — the session is provisionally admitted (`pending_appid`) and
    /// MUST be adjudicated atomically once L7 classification finalizes.
    pub(crate) pending_appid: bool,
}

/// #3148: the optional from-zone/to-zone match context of a GLOBAL policy.
/// A Junos global policy may narrow which zone pairs it applies to with
/// `match { from-zone <z>; to-zone <z>; }`. The rule stays in the global tier
/// (`PolicyState::global_indices`) and the global config order is preserved;
/// this scope is consulted as an extra predicate inside the global-tier loop
/// before `try_match_rule`. A non-global (zone-pair / wildcard) rule always
/// carries `Any` on both sides, so the scope check is a no-op for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GlobalZoneScope {
    /// No constraint — the global policy applies to every defined zone on this
    /// side (the historical all-zones behaviour, and the value for every
    /// non-global rule).
    Any,
    /// #4626 M03: constrained to a SET of resolved zone ids — the side matches
    /// only these zones. A Junos global policy scope is a zone LIST, so a side
    /// carries every configured zone. The inline capacity of 2 covers the
    /// common ≤2-zone scope with no heap allocation (a single-zone scope is a
    /// 1-element set, bit-identical to the pre-#4626 `Zone(id)`); a larger scope
    /// spills to the heap once at build time (a cold path). The Go compiler
    /// sorts + de-duplicates the set, so membership is order-insensitive.
    Zones(SmallVec<[u32; 2]>),
}

impl Default for GlobalZoneScope {
    fn default() -> Self {
        GlobalZoneScope::Any
    }
}

impl GlobalZoneScope {
    /// Whether a flow whose zone (ingress for from, egress for to) is `id`
    /// satisfies this scope. `Any` matches every zone; a `Zones` set matches iff
    /// `id` is a member (O(k), k = scope size ≈ 1-2, no allocation).
    #[inline]
    pub(crate) fn matches(&self, id: u32) -> bool {
        match self {
            GlobalZoneScope::Any => true,
            GlobalZoneScope::Zones(zs) => zs.contains(&id),
        }
    }

    /// #4626 M03/A6: whether this TO-zone scope is the reserved host-inbound
    /// scope — exactly the single junos-host id. `Any` is never a host scope;
    /// a `Zones` set is a host scope iff it is exactly `[JUNOS_HOST_ZONE_ID]`.
    /// This replaces the pre-#4626 `== Zone(JUNOS_HOST_ZONE_ID)` equality test
    /// (the Go strict commit gate rejects a to-zone list mixing junos-host with
    /// any other zone, so a host-inbound global always resolves to exactly this
    /// singleton).
    #[inline]
    pub(crate) fn is_host_scope(&self) -> bool {
        match self {
            GlobalZoneScope::Any => false,
            GlobalZoneScope::Zones(zs) => zs.as_slice() == [JUNOS_HOST_ZONE_ID],
        }
    }

    /// #19239: whether this TO-zone scope covers at least one transit zone
    /// (non-zero, below `ZONE_ID_RESERVED_MIN`, and not a host-only functional
    /// zone). Used on the NoRoute (`unresolved_egress`) global-tier walk so
    /// transit to-zone-scoped DENY/REJECT rules adjudicate fail-closed while
    /// `junos-host` and functional-zone-only scopes stay excluded from transit.
    #[inline]
    pub(crate) fn matches_any_transit_zone(&self, functional_zone_ids: &FxHashSet<u32>) -> bool {
        match self {
            GlobalZoneScope::Any => true,
            GlobalZoneScope::Zones(zs) => zs
                .iter()
                .any(|&id| is_transit_zone_id(id, functional_zone_ids)),
        }
    }
}

/// #19239: whether `id` is a concrete transit security zone (non-zero, below
/// `ZONE_ID_RESERVED_MIN` — excluding `junos-host`/`junos-global` — and not a
/// host-only functional zone). Shared across `concrete_zone_ids` and the
/// NoRoute deny-only indexes (`exact_pair_deny_by_from`, `from_any_deny_indices`,
/// and to-zone-scoped `junos-global` denies).
#[inline]
fn is_transit_zone_id(id: u32, functional_zone_ids: &FxHashSet<u32>) -> bool {
    id != 0
        && id < ZONE_ID_RESERVED_MIN
        && (functional_zone_ids.is_empty() || !functional_zone_ids.contains(&id))
}

/// #3148: resolve a global policy's `match from-zone`/`to-zone` name into a
/// [`GlobalZoneScope`].
///
///   - Empty (omitted list) → `Any` (all zones — the Junos implicit default).
///   - Any `"any"` element → `Any` as well: an explicit `match from-zone any` is
///     the Junos all-zones default, identical to omitting the leaf. This MUST
///     agree with the Go commit gate, which exempts `"any"` (a valid commit) —
///     resolving `"any"` through `resolve_policy_zone_id` would return `None`
///     (no zone is named `any`), so a `permit` global silently over-restricts
///     and a `deny` global silently no-ops. The contains-`any` short-circuit
///     eliminates that commit-vs-dataplane divergence AND acts as the tolerant
///     backstop for a corrupt/old-peer snapshot that mixes `any` with concrete
///     zones (the Go strict commit gate rejects such a mix, so it never emits
///     one, but a mixed set still degrades safely to all-zones here).
///   - Any other element resolves through [`resolve_policy_zone_id`]; an
///     unresolvable element fails the WHOLE snapshot closed
///     ([`SnapshotIntegrityError::UnresolvableZoneReference`], #3402) rather
///     than silently producing a matches-nothing scope, mirroring the
///     zone-pair path's reject. The Go commit gate
///     (`validatePolicyZoneReferencesStrict`, #2401) hard-rejects an undefined
///     match-zone, so a clean commit never reaches here; this is the
///     helper-boundary backstop for the lenient / upgrade-state / corrupt
///     snapshot path. (`from-zone junos-host` is hard-rejected at commit; a
///     tolerant-path `to-zone junos-host` resolves to the reserved host id,
///     which never matches a transit flow — inert fail-closed for transit and
///     the intended host-scope for the host-inbound tier.)
///   - #6464: an EMPTY-STRING element fails closed the same way
///     (`UnresolvableZoneReference`). The Go emit paths strip blanks
///     (`sortDedupZones`, `firewallMatchValues`), so only a corrupt /
///     hand-built / mixed-version-HA-peer snapshot can carry one — the same
///     reachability class the #3402 backstop covers. Before #6464 the empty
///     element took the `Any` short-circuit and silently WIDENED a scoped
///     PERMIT global to every zone pair (fail open); the identical corruption
///     with a garbage name rejects the snapshot. Empty is not `any`: the
///     `== "any"` token stays the genuine all-zones wildcard.
///
/// #4626 M03: `names` is the resolved scope LIST (the plural
/// `match_from_zones`/`match_to_zones`, or `[singular]` when only the legacy
/// field is present). Every element is resolved and collected into a sorted,
/// de-duplicated `Zones` set.
fn build_global_zone_scope(
    zone_name_to_id: &FxHashMap<String, u32>,
    names: &[String],
    rule_id: &str,
) -> Result<GlobalZoneScope, SnapshotIntegrityError> {
    if names.is_empty() || names.iter().any(|n| n == "any") {
        return Ok(GlobalZoneScope::Any);
    }
    let mut ids: SmallVec<[u32; 2]> = SmallVec::with_capacity(names.len());
    for name in names {
        // #6464: an empty scope element is not the `any` wildcard — the Go
        // emit paths strip blanks, so only a corrupt / hand-built /
        // mixed-version-HA-peer snapshot can carry one. Fail closed exactly
        // like an unresolvable zone name (#3402) instead of widening the
        // scope to all zones. (Explicit, rather than relying on
        // `resolve_policy_zone_id` missing "" — the map never holds an empty
        // name, but that invariant belongs to `zone_name_to_id_from_snapshot`
        // and must not be load-bearing here.)
        if name.is_empty() {
            return Err(SnapshotIntegrityError::UnresolvableZoneReference {
                rule_id: rule_id.to_string(),
                zone: name.clone(),
            });
        }
        match resolve_policy_zone_id(zone_name_to_id, name) {
            Some(id) => ids.push(id),
            None => {
                return Err(SnapshotIntegrityError::UnresolvableZoneReference {
                    rule_id: rule_id.to_string(),
                    zone: name.to_string(),
                });
            }
        }
    }
    ids.sort_unstable();
    ids.dedup();
    Ok(GlobalZoneScope::Zones(ids))
}

/// #4626 M03: resolve the EFFECTIVE scoped-global zone list from a snapshot's
/// additive wire fields — prefer the plural `match_*_zones` (the full set) and
/// fall back to the singular `match_*_zone` for an old-Go snapshot that omits
/// the plural (rolling-upgrade safety). An unscoped rule yields an empty slice.
fn effective_match_zones<'a>(plural: &'a [String], singular: &'a str) -> Cow<'a, [String]> {
    if !plural.is_empty() {
        Cow::Borrowed(plural)
    } else if !singular.is_empty() {
        Cow::Owned(vec![singular.to_string()])
    } else {
        Cow::Borrowed(&[])
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PolicyRule {
    pub(crate) rule_id: String,
    pub(crate) policy_id: u32,
    pub(crate) from_zone: String,
    pub(crate) to_zone: String,
    /// #3148: optional global-policy zone match context (Any for every
    /// non-global rule). See [`GlobalZoneScope`].
    pub(crate) global_from_zone: GlobalZoneScope,
    pub(crate) global_to_zone: GlobalZoneScope,
    pub(crate) scheduler_name: String,
    pub(crate) inactive: bool,
    /// #1606: literal CIDRs inlined in the rule (renamed from
    /// `source_v4`). For v3-shaped rules, built via
    /// `PrefixSetV4::from_v3_literals` (empty → MatchNone). For
    /// non-v3-shaped (legacy) rules, built via the legacy
    /// `from_prefixes` (empty → MatchAny).
    pub(crate) source_literal_v4: PrefixSetV4,
    pub(crate) source_literal_v6: PrefixSetV6,
    pub(crate) destination_literal_v4: PrefixSetV4,
    pub(crate) destination_literal_v6: PrefixSetV6,
    /// #1606: dense indices into `PolicyState::books`. Inline cap
    /// of 8 covers the realistic case (≤8 books per rule); spills
    /// to heap above that.
    pub(crate) source_book_idxs: SmallVec<[u32; 8]>,
    pub(crate) destination_book_idxs: SmallVec<[u32; 8]>,
    /// #1606: precomputed match-any short-circuit flags. True iff
    /// the union of literal + cited books matches every address.
    pub(crate) source_v4_match_any: bool,
    pub(crate) source_v6_match_any: bool,
    pub(crate) destination_v4_match_any: bool,
    pub(crate) destination_v6_match_any: bool,
    /// #2008 H2: invert the per-side address match. When set, the
    /// side matches iff the address is NOT in the configured set
    /// (Junos `source-address-excluded` / `destination-address-
    /// excluded`). The match-any short-circuit is intentionally NOT
    /// applied when excluded — see `try_match_rule`.
    pub(crate) source_excluded: bool,
    pub(crate) destination_excluded: bool,
    /// #2008 (fail-open hardening): per-side, per-family flag that is
    /// true iff the configured address set matches NOTHING for that
    /// family (literal is MatchNone, not match-any, and every cited
    /// book's family set is MatchNone). Used ONLY on the `*_excluded`
    /// path: inverting an empty excluded set would evaluate to
    /// match-ALL (a silent fail-open if a typo'd address was dropped),
    /// so when excluded AND empty the side is forced to NOT match
    /// (fail-closed). See `try_match_rule`.
    pub(crate) source_v4_empty: bool,
    pub(crate) source_v6_empty: bool,
    pub(crate) destination_v4_empty: bool,
    pub(crate) destination_v6_empty: bool,
    /// #19584: GeoIP country (packed u16) and 32-bit ASN match criteria.
    pub(crate) geo: crate::policy_geo::PolicyGeoMatch,
    pub(crate) applications: Vec<ApplicationMatch>,
    /// Precompiled application matcher (protocol-indexed, exact-port sets).
    compiled_apps: CompiledApplications,
    pub(crate) action: PolicyAction,
    /// #2508: per-policy Junos `then log session-init`/`session-close`
    /// selection. Stamped onto session metadata at install so the
    /// per-policy RT_FLOW SYSLOG records gate on the admitting policy.
    pub(crate) log_session_init: bool,
    pub(crate) log_session_close: bool,
    /// #19583: L7 dynamic-application & application-category match criteria.
    pub(crate) dynamic_applications: Vec<String>,
    pub(crate) application_categories: Vec<String>,
    /// #19583: pre-compiled zero-alloc L7 matchers bound against `DpiCatalog`.
    pub(crate) compiled_dpi: crate::policy_dpi::CompiledDynamicAppMatch,
    /// #19583: optional late-binding CoS forwarding-class / PBR steering overrides.
    pub(crate) cos_forwarding_class: Option<String>,
    pub(crate) pbr_routing_instance: Option<String>,
    /// Clones share the counter (#3322 carry-forward): a cloned rule
    /// keeps counting into the same `Arc<PolicyRuleCounter>` as the
    /// original, so an in-flight session bound to the handle keeps
    /// attributing hits to the admitting rule across snapshot rebuilds.
    pub(crate) hit_counter: Arc<PolicyRuleCounter>,
}

impl Default for PolicyRule {
    fn default() -> Self {
        Self {
            rule_id: String::new(),
            policy_id: 0,
            from_zone: String::new(),
            to_zone: String::new(),
            global_from_zone: GlobalZoneScope::Any,
            global_to_zone: GlobalZoneScope::Any,
            scheduler_name: String::new(),
            inactive: false,
            source_literal_v4: PrefixSetV4::default(),
            source_literal_v6: PrefixSetV6::default(),
            destination_literal_v4: PrefixSetV4::default(),
            destination_literal_v6: PrefixSetV6::default(),
            source_book_idxs: SmallVec::new(),
            destination_book_idxs: SmallVec::new(),
            source_v4_match_any: true,
            source_v6_match_any: true,
            destination_v4_match_any: true,
            destination_v6_match_any: true,
            source_excluded: false,
            destination_excluded: false,
            source_v4_empty: false,
            source_v6_empty: false,
            destination_v4_empty: false,
            destination_v6_empty: false,
            geo: crate::policy_geo::PolicyGeoMatch::default(),
            applications: Vec::new(),
            compiled_apps: CompiledApplications {
                match_any: true,
                by_protocol: FxHashMap::default(),
            },
            action: PolicyAction::Deny,
            log_session_init: false,
            log_session_close: false,
            dynamic_applications: Vec::new(),
            application_categories: Vec::new(),
            compiled_dpi: crate::policy_dpi::CompiledDynamicAppMatch::default(),
            cos_forwarding_class: None,
            pbr_routing_instance: None,
            hit_counter: Arc::new(PolicyRuleCounter::default()),
        }
    }
}

/// Per-rule policy hit counter: cumulative `packets`/`bytes` admitted (or
/// denied, for an explicit deny rule) under one security-policy rule, surfaced
/// by [`PolicyState::counter_snapshots`] for `show security policies
/// hit-count`, the REST `/metrics`-counter path, and Prometheus.
///
/// #3451 — relaxed-pair / eventual-consistency semantics (deliberate, do NOT
/// "fix" with a lock or seqcount). `packets` and `bytes` are two INDEPENDENT
/// relaxed [`AtomicU64`]s. Each [`add`](Self::add) / [`add_batch`](Self::add_batch)
/// accumulation is correct in isolation — a relaxed `fetch_add` never loses an
/// increment, so the running TOTAL of each field is always exact, even under
/// many concurrent worker threads sharing the same `Arc`. What is NOT atomic is
/// the *pair*: [`snapshot`](Self::snapshot) loads the two fields with separate
/// relaxed loads, and the hot path stores them with separate relaxed adds, so a
/// reader can observe `packets` and `bytes` taken at slightly different logical
/// instants (e.g. a freshly bumped packet count next to a byte count that has
/// not yet absorbed that packet's length). The skew is bounded by the in-flight
/// update(s) — at most one `add` per concurrent worker, or one coalesced
/// `add_batch` of up to `POLICY_HIT_FLUSH_PACKETS` per worker (#3073).
///
/// This matches the codebase-wide telemetry-counter convention
/// (`filter::FilterTermCounter`, `ThreeColorPolicerCounter`, the NAT and
/// WireGuard counters). It is intentional because the read side is a low-rate
/// poll (~1/s) while the write side is per-packet across every worker: a
/// seqcount or lock would reintroduce shared-cacheline contention on the write
/// side — exactly what the #3073 batched-`add_batch` design exists to avoid —
/// and a 128-bit combined atomic is not portably lock-free on the baseline
/// x86-64 target. Counters are advisory telemetry, so eventual consistency is
/// accepted. CONSUMER CONTRACT: monitoring code MUST treat a single snapshot's
/// `bytes/packets` ratio as approximate at sub-poll granularity; over any poll
/// interval the two fields reconcile (each total is exact). Do not assert an
/// exact `bytes == packets * frame_len` relationship on one instantaneous
/// snapshot.
#[repr(C, align(64))]
#[derive(Debug)]
pub(crate) struct PolicyRuleCounter {
    /// #3448: clear epoch isolated onto its own 64-byte read-mostly cache line
    /// so steady-state reads never false-share with counter writes.
    generation: crate::afxdp::CachePaddedAtomicU64,
    /// #3782: monotonic operator-clear baseline totals. `reset()` advances
    /// these rather than mutating worker shards, keeping dedicated worker
    /// shards strictly single-writer while preserving concurrent post-clear hits.
    baseline_packets: AtomicU64,
    baseline_bytes: AtomicU64,
    /// #3395: the stable rule identity (`stable_policy_rule_id`, the
    /// `from->to/name` string, or `DEFAULT_POLICY_COUNTER_RULE_ID` for the
    /// implicit default-policy counter) this counter belongs to.
    rule_id: Box<str>,
    /// Per-worker cache-line-isolated monotonic `(packets, bytes)` shards.
    shards: Box<[crate::afxdp::CachePaddedPacketsBytes; crate::afxdp::MAX_COUNTER_SHARDS]>,
}

const _: () = assert!(std::mem::align_of::<PolicyRuleCounter>() == 64);
const _: () = assert!(std::mem::offset_of!(PolicyRuleCounter, baseline_packets) >= 64);

impl Default for PolicyRuleCounter {
    fn default() -> Self {
        Self::with_rule_id("")
    }
}

impl PolicyRuleCounter {
    /// #3395: construct a counter that remembers the stable `rule_id` it
    /// belongs to. Used by `PolicyCounterStore::rule_hit_counter` at first
    /// creation; the store re-hands the same `Arc` for a surviving id across
    /// snapshot rebuilds, so the id stays valid for the life of any session
    /// that bound the handle.
    pub(crate) fn with_rule_id(rule_id: &str) -> Self {
        Self {
            generation: crate::afxdp::CachePaddedAtomicU64::new(0),
            baseline_packets: AtomicU64::new(0),
            baseline_bytes: AtomicU64::new(0),
            rule_id: Box::from(rule_id),
            shards: crate::afxdp::alloc_sharded_array(),
        }
    }

    #[inline]
    fn load_raw_packets(&self) -> u64 {
        let mut sum = 0u64;
        for shard in self.shards.iter() {
            sum = sum.wrapping_add(shard.packets.load(Ordering::Relaxed));
        }
        sum
    }

    #[inline]
    fn load_raw_bytes(&self) -> u64 {
        let mut sum = 0u64;
        for shard in self.shards.iter() {
            sum = sum.wrapping_add(shard.bytes.load(Ordering::Relaxed));
        }
        sum
    }

    #[inline]
    fn load_packets(&self) -> u64 {
        self.load_raw_packets()
            .saturating_sub(self.baseline_packets.load(Ordering::Relaxed))
    }

    #[inline]
    fn load_bytes(&self) -> u64 {
        self.load_raw_bytes()
            .saturating_sub(self.baseline_bytes.load(Ordering::Relaxed))
    }

    /// #5445 (test-only): the shared packet total, for asserting that the
    /// established-session hit-count still increments when the bound counter is
    /// resolved BY BORROW from the session table (`bound_policy_counter_for`)
    /// after the per-packet `SessionLookup` stopped cloning the counter `Arc`.
    #[cfg(test)]
    pub(crate) fn test_packet_count(&self) -> u64 {
        self.load_packets()
    }

    /// #6304 (test-only): the shared byte total. Needed to bind the `packet_bytes`
    /// ARGUMENT at a call site, not merely that some packet was counted — the
    /// flow-cache-hit replay passes `meta.pkt_len`, and a call site that passed a
    /// stripped or zero length would still advance `test_packet_count`.
    #[cfg(test)]
    pub(crate) fn test_byte_count(&self) -> u64 {
        self.load_bytes()
    }

    /// #3395: the stable rule identity this counter belongs to (empty for a
    /// `Default` placeholder). See the `rule_id` field doc.
    pub(crate) fn rule_id(&self) -> &str {
        &self.rule_id
    }

    pub(crate) fn add(&self, packet_len: u64) {
        self.add_batch(1, packet_len);
    }

    /// #9385: `add` with the count POLICY applied. Note the zero-length gate in
    /// `add` covers BYTES only — the packet increment is unconditional — so a
    /// caller passing `packet_len = 0` to mean "do not count me" was still
    /// bumping `packets`. That is the whole defect: `#6304`'s own doc relies on
    /// the zero-length-still-counts behaviour as a distinguisher, so `add` cannot
    /// be changed; the decision has to be threaded instead.
    #[inline]
    fn add_if(&self, packet_len: u64, hit_count: PolicyHitCount) {
        if hit_count.enabled() {
            self.add(packet_len);
        }
    }

    /// #3073: coalesced multi-packet add folded into this worker's own
    /// cache-line-isolated shard (plain single-writer load+add+store on
    /// dedicated worker slots; `fetch_add` on fallback slot 0).
    #[inline]
    fn add_batch(&self, packets: u64, bytes: u64) {
        let (slot_idx, single_writer) = crate::afxdp::current_worker_counter_slot();
        let shard = &self.shards[slot_idx];
        if packets != 0 {
            crate::afxdp::add_shard_counter_relaxed(&shard.packets, packets, single_writer);
        }
        if bytes != 0 {
            crate::afxdp::add_shard_counter_relaxed(&shard.bytes, bytes, single_writer);
        }
    }

    fn reset(&self) {
        // #3448: bump the clear epoch FIRST so any per-worker pending batch
        // still holding pre-clear counts (recorded under the previous
        // generation) is discarded at its next flush instead of replaying
        // onto the counter. The generation only ever increases.
        self.generation.fetch_add(1, Ordering::Release);
        // #3782: observe the current raw monotonic shard sums and advance the
        // monotonic baselines via `fetch_max` (idempotent under concurrent
        // resets, matching `ZoneTotalsAtomic` / `FloodTotalsAtomic`) so
        // concurrent post-clear increments survive and worker shard cache lines
        // are never dirtied.
        let raw_packets = self.load_raw_packets();
        let raw_bytes = self.load_raw_bytes();
        self.subtract_observed(raw_packets, raw_bytes);
    }

    /// #3782: advance the monotonic baselines to at least the observed raw
    /// pre-clear sums (`fetch_max`), so only the observed pre-clear totals are
    /// removed while concurrent post-clear increments survive intact and
    /// concurrent resets cannot double-subtract.
    #[inline]
    fn subtract_observed(&self, raw_packets: u64, raw_bytes: u64) {
        self.baseline_packets
            .fetch_max(raw_packets, Ordering::Relaxed);
        self.baseline_bytes.fetch_max(raw_bytes, Ordering::Relaxed);
    }

    /// #3448: current clear epoch. Stamped onto a per-worker pending batch
    /// when it is captured and re-checked at flush time to drop stale
    /// pre-clear counts.
    #[inline(always)]
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// #3451: loads the two fields by summing across worker shards and
    /// subtracting the operator-clear baseline. Each field's total is exact;
    /// the pair is eventual-consistent.
    fn snapshot(&self, rule_id: &str) -> PolicyRuleCounterStatus {
        PolicyRuleCounterStatus {
            rule_id: rule_id.to_string(),
            packets: self.load_packets(),
            bytes: self.load_bytes(),
        }
    }
}

type PolicyCounterRegistry = FxHashMap<String, Arc<PolicyRuleCounter>>;

#[derive(Clone, Debug, Default)]
pub(crate) struct PolicyCounterStore {
    counters: Arc<Mutex<PolicyCounterRegistry>>,
    #[cfg(test)]
    parse_calls: Arc<AtomicUsize>,
}

impl PolicyCounterStore {
    pub(crate) fn reconcile_rules(&self, rules: &[PolicyRuleSnapshot]) {
        let mut active_rule_ids: FxHashSet<String> =
            rules.iter().map(stable_policy_rule_id).collect();
        // #3363: the implicit default-policy counter has no PolicyRuleSnapshot,
        // so retain its reserved id explicitly — otherwise every reconcile
        // would evict it and reset the default-deny hit count to zero.
        active_rule_ids.insert(DEFAULT_POLICY_COUNTER_RULE_ID.to_string());
        crate::sync_util::lock_tolerant(&self.counters).retain(|rule_id, _| active_rule_ids.contains(rule_id));
    }

    pub(crate) fn clear(&self) {
        for counter in crate::sync_util::lock_tolerant(&self.counters).values() {
            counter.reset();
        }
    }

    /// #6995: the stored rule ids, for the rejected-build rollback in
    /// `forwarding_build`.
    ///
    /// `rule_hit_counter` below GET-OR-CREATES, and it runs inside the fallible
    /// builder AHEAD of the NPTv6, filter and CoS belts — so a build those
    /// belts reject used to leave a block per candidate-only rule behind in
    /// this live, `Arc`-shared store. The builder captures this set before it
    /// starts and hands it back to `retain_rule_ids` on the `Err` path.
    pub(crate) fn tracked_rule_ids(&self) -> Vec<String> {
        let counters = crate::sync_util::lock_tolerant(&self.counters);
        let mut ids: Vec<String> = counters.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// #6995: restore the registry to a previously captured id set.
    ///
    /// Deliberately NOT `clear()`. The rollback must leave every block that
    /// existed before the rejected build exactly where it was — those carry the
    /// cumulative totals of the RUNNING configuration, and dropping them would
    /// reset `show security policies detail` hit counts on a commit that never
    /// applied, which is the #5716 defect in a new place. Retaining a superset
    /// is the safe direction: it can only fail to evict, never destroy.
    pub(crate) fn retain_rule_ids(&self, keep: &[String]) {
        let keep: FxHashSet<&str> = keep.iter().map(String::as_str).collect();
        crate::sync_util::lock_tolerant(&self.counters).retain(|rule_id, _| keep.contains(rule_id.as_str()));
    }

    fn rule_hit_counter(&self, rule_id: &str) -> Arc<PolicyRuleCounter> {
        let mut counters = crate::sync_util::lock_tolerant(&self.counters);
        if let Some(counter) = counters.get(rule_id) {
            return counter.clone();
        }

        // #3395: stamp the stable rule id onto the counter at creation so a
        // session that binds this Arc can later recover its admitting rule's
        // identity from the handle alone (see PolicyRuleCounter::rule_id).
        let counter = Arc::new(PolicyRuleCounter::with_rule_id(rule_id));
        counters.insert(rule_id.to_string(), counter.clone());
        counter
    }

    /// #6832 fold r6: the stored rule ids, sorted. There is no production
    /// reader for this registry — `PolicyState::counter_snapshots` reads the
    /// PUBLISHED state's rules, not the store — so a rejected build's policy
    /// residue is invisible to operators and, until this accessor existed, to
    /// tests as well. Mirrors `NatCounterStore::snapshots()` in emitting an
    /// entry per stored id regardless of its value, which is what lets a test
    /// distinguish "block never created" from "store empty".
    #[cfg(test)]
    pub(crate) fn tracked_rule_ids_for_test(&self) -> Vec<String> {
        // #6995: an ALIAS of the production accessor, not a second
        // implementation. Single-sourcing it keeps the #6832 zone-era tests that
        // call this name guarding the SAME registry view the rollback uses; two
        // copies could drift and the older tests would silently stop covering
        // what their names claim.
        self.tracked_rule_ids()
    }
    #[cfg(test)]
    pub(crate) fn parse_calls_for_test(&self) -> usize {
        self.parse_calls.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn reset_parse_calls_for_test(&self) {
        self.parse_calls.store(0, Ordering::Relaxed);
    }
}

/// A validated policy state whose counter handles belong to a live counter
/// store. Dropping an uncommitted preparation restores the original ID set,
/// covering every reject between policy preflight and forwarding publish.
pub(crate) struct PreparedPolicyState {
    state: Option<PolicyState>,
    counter_store: PolicyCounterStore,
    tracked_ids_before: Vec<String>,
    committed: bool,
}

impl PreparedPolicyState {
    pub(crate) fn parse_snapshot(
        snapshot: &ConfigSnapshot,
        counter_store: &PolicyCounterStore,
        scheduler_lease: Arc<SchedulerHeartbeatLease>,
    ) -> Result<Self, SnapshotIntegrityError> {
        let tracked_ids_before = counter_store.tracked_rule_ids();
        let zones = zone_name_to_id_from_snapshot(&snapshot.zones);
        // #16831: thread this snapshot's functional (host-only) zone ids
        // so functional transit is denied and excluded from global scope.
        let functional = functional_zone_ids_from_snapshot(&snapshot.zones);
        match parse_policy_state_with_counters_and_functional(
            &snapshot.default_policy,
            &snapshot.policies,
            &zones,
            &snapshot.address_books,
            counter_store,
            &functional,
        ) {
            Ok(mut state) => {
                state.scheduler_lease = scheduler_lease;
                Ok(Self {
                    state: Some(state),
                    counter_store: counter_store.clone(),
                    tracked_ids_before,
                    committed: false,
                })
            }
            Err(err) => {
                counter_store.retain_rule_ids(&tracked_ids_before);
                Err(err)
            }
        }
    }

    pub(crate) fn set_geo_table(&mut self, handle: crate::geoip::GeoTableHandle) {
        if let Some(state) = self.state.as_mut() {
            state.set_geo_table(handle);
        }
    }

    pub(crate) fn take_state(&mut self) -> PolicyState {
        self.state
            .take()
            .expect("prepared policy state is consumed once")
    }

    pub(crate) fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for PreparedPolicyState {
    fn drop(&mut self) {
        if !self.committed {
            self.counter_store.retain_rule_ids(&self.tracked_ids_before);
        }
    }
}

// ── #3073: per-worker established-session policy hit-count coalescer ──
//
// Before #3073 the policy packet/byte hit counter was incremented exactly
// ONCE per flow — on the cold (session-miss) path inside `try_match_rule`.
// A permitted TCP session moving millions of packets therefore reported
// `packets=1` and only the first frame's bytes, defeating audits and vSRX
// parity. The established fast path (`poll_descriptor` session-hit and the
// flow-cache hit replay) now increments the admitting policy's counter on
// EVERY packet via `record_policy_hit_counter`.
//
// To keep the hot path off the shared counter cacheline, increments are
// coalesced in a thread-local (per-worker) accumulator and folded into the
// shared `PolicyRuleCounter` in batches — the SAME technique
// `filter::record_filter_counter` uses for `then count` term counters. The
// accumulator holds the current rule's counter `Arc`; a different rule (or
// RX batch) flushes the pending tally first. `Arc::ptr_eq` keeps the common
// run of same-flow packets on a pure thread-local add.
struct PendingPolicyHitRecord {
    counter: Option<Arc<PolicyRuleCounter>>,
    /// #3448: clear epoch the buffered `packets`/`bytes` were recorded under.
    /// Compared against the counter's current generation at flush time so a
    /// `clear` that happened after this batch was captured discards the
    /// pre-clear counts instead of replaying them.
    generation: u64,
    packets: u64,
    bytes: u64,
}

impl Default for PendingPolicyHitRecord {
    fn default() -> Self {
        Self {
            counter: None,
            generation: 0,
            packets: 0,
            bytes: 0,
        }
    }
}

const POLICY_HIT_FLUSH_PACKETS: u64 = 64;

/// #14656: the production policy-hit coalescer, compiled in EVERY build
/// (including `cfg(test)`). Before #14656 the thread-local coalescer lived
/// under `#[cfg(not(test))]` and test binaries substituted a write-through
/// `counter.add` twin, so no test ever exercised the shipped buffering,
/// counter-switch, generation-discard, or threshold-flush behaviour — a
/// mutant neutering the production body survived the whole suite. This
/// type is the single implementation both builds use; only the thin
/// thread-local wrapper below differs from a direct value in tests, and
/// tests drive this type (via the wrapper or directly) exactly as
/// production does.
const POLICY_HIT_COALESCER_SLOTS: usize = 4;

pub(crate) struct PolicyHitCoalescer {
    pending: [PendingPolicyHitRecord; POLICY_HIT_COALESCER_SLOTS],
    next_evict: usize,
    flush_packets: u64,
}

impl Default for PolicyHitCoalescer {
    fn default() -> Self {
        Self {
            pending: std::array::from_fn(|_| PendingPolicyHitRecord::default()),
            next_evict: 0,
            flush_packets: POLICY_HIT_FLUSH_PACKETS,
        }
    }
}

impl PolicyHitCoalescer {
    pub(crate) fn new(flush_packets: u64) -> Self {
        Self {
            pending: std::array::from_fn(|_| PendingPolicyHitRecord::default()),
            next_evict: 0,
            flush_packets,
        }
    }

    /// Record one established-session packet against `counter`, coalesced into
    /// a 4-slot inline buffer so interleaved rules (e.g. bidirectional flows)
    /// do not ping-pong `Arc::clone`/`drop` on every packet. A changed clear
    /// generation flushes (and discards) the stale slot first; reaching
    /// `flush_packets` flushes that slot immediately.
    #[inline(always)]
    pub(crate) fn record(&mut self, counter: &Arc<PolicyRuleCounter>, packet_bytes: u64) {
        let generation = counter.generation();
        let mut free_idx = None;
        for (idx, slot) in self.pending.iter_mut().enumerate() {
            if let Some(current) = slot.counter.as_ref() {
                if Arc::ptr_eq(current, counter) {
                    if slot.generation == generation {
                        slot.packets = slot.packets.saturating_add(1);
                        slot.bytes = slot.bytes.saturating_add(packet_bytes);
                    } else {
                        flush_pending_policy_hit_record(slot);
                        slot.counter = Some(counter.clone());
                        slot.generation = generation;
                        slot.packets = 1;
                        slot.bytes = packet_bytes;
                    }
                    if slot.packets >= self.flush_packets {
                        flush_pending_policy_hit_record(slot);
                    }
                    return;
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        let idx = match free_idx {
            Some(i) => i,
            None => {
                let e = self.next_evict;
                self.next_evict = (e + 1) % POLICY_HIT_COALESCER_SLOTS;
                flush_pending_policy_hit_record(&mut self.pending[e]);
                e
            }
        };
        let slot = &mut self.pending[idx];
        slot.counter = Some(counter.clone());
        slot.generation = generation;
        slot.packets = 1;
        slot.bytes = packet_bytes;
        if slot.packets >= self.flush_packets {
            flush_pending_policy_hit_record(slot);
        }
    }

    /// Fold all pending batches into their shared counters (discarding any
    /// whose clear generation is stale — #3448).
    #[inline(always)]
    pub(crate) fn flush(&mut self) {
        for slot in &mut self.pending {
            if slot.counter.is_some() {
                flush_pending_policy_hit_record(slot);
            }
        }
    }
}

thread_local! {
    static POLICY_HIT_COALESCER: std::cell::RefCell<PolicyHitCoalescer> =
        std::cell::RefCell::new(PolicyHitCoalescer::default());
}

// The generation-discard logic is the load-bearing part of the #3448 fix
// and is unit-tested directly through `PolicyHitCoalescer` (#14656).
#[inline(always)]
fn flush_pending_policy_hit_record(record: &mut PendingPolicyHitRecord) {
    let Some(counter) = record.counter.take() else {
        return;
    };
    // #3448: only fold the pending batch into the shared counter if it was
    // recorded under the counter's CURRENT clear epoch. If a
    // `clear security policies hit-count` bumped the generation between
    // capture and this flush, these are pre-clear hits — discard them so the
    // clear is durable and the freshly-zeroed counter does not snap back.
    if record.generation == counter.generation() {
        counter.add_batch(record.packets, record.bytes);
    }
    record.packets = 0;
    record.bytes = 0;
}

/// #3073: record one established-session packet against the admitting
/// policy's hit counter, coalesced per worker. Called from the
/// `poll_descriptor` session-hit fast path and the flow-cache hit replay —
/// NOT the cold path: `apply_frag_deny_override_and_count` counts the first
/// packet there, so each packet is counted exactly once.
#[inline(always)]
pub(crate) fn record_policy_hit_counter(counter: &Arc<PolicyRuleCounter>, packet_bytes: u64) {
    POLICY_HIT_COALESCER.with(|coalescer| {
        coalescer.borrow_mut().record(counter, packet_bytes);
    });
}

/// #3073: flush this worker's pending policy hit-count tally to the shared
/// counters. Called once per RX batch (alongside
/// `filter::flush_recorded_filter_counters`) so `show security policies
/// hit-count` converges within one poll tick.
pub(crate) fn flush_recorded_policy_hit_counters() {
    POLICY_HIT_COALESCER.with(|coalescer| {
        coalescer.borrow_mut().flush();
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PortRange {
    pub(crate) low: u16,
    pub(crate) high: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApplicationMatch {
    pub(crate) protocol: u8,
    pub(crate) source_ports: Vec<PortRange>,
    pub(crate) destination_ports: Vec<PortRange>,
    /// #3020: optional ICMP/ICMPv6 type constraint. `Some(t)` restricts the
    /// term to ICMP messages of type `t` (e.g. junos-icmp-ping = type 8); `None`
    /// leaves the term unconstrained on type (including protocol-only
    /// junos-ping/junos-pingv6, #11340). Only meaningful when `protocol` is
    /// ICMP/ICMPv6; ignored for TCP/UDP terms.
    pub(crate) icmp_type: Option<u8>,
    /// #3020: optional ICMP/ICMPv6 code constraint, paired with `icmp_type`.
    /// `None` matches any code of the constrained type.
    pub(crate) icmp_code: Option<u8>,
    /// #3227: optional per-application inactivity (idle) timeout in SECONDS.
    /// `Some(t)` (t > 0) overrides the global per-protocol session timeout for a
    /// flow admitted by this term; `None` (or 0) leaves the global timeout in
    /// effect (back-compat). Carried from the matched term into the session at
    /// install so the helper's expiry ages the session out on the app's value.
    pub(crate) inactivity_timeout: Option<u32>,
}

/// Pre-indexed application matcher: groups terms by protocol for O(1) lookup.
/// For exact single-port rules (the common case), stores them in a set
/// for O(1) hit instead of linear range scan.
#[derive(Clone, Debug)]
struct CompiledApplications {
    /// If true, matches any protocol/port (application "any").
    match_any: bool,
    /// Grouped by protocol for fast lookup. Key = protocol number.
    by_protocol: FxHashMap<u8, ProtoTerms>,
}

impl CompiledApplications {
    /// #14956: does this app set carry a PROTOCOL-ONLY term for some
    /// protocol — a term with no port and no ICMP type/code constraint
    /// (empty src AND dst ranges, compiled as a match-all `range_terms`
    /// entry)? Such a term matches on the known protocol alone, so
    /// `matches()` returns it even for a flowless packet once the
    /// protocol is known — but for the fragment-no-L4 sentinel
    /// (protocol `255`) the protocol is unknown, so the term can neither
    /// be confirmed nor excluded. `has_l4_constrained_term` uses this to
    /// fail closed on the sentinel against protocol-only DENY/REJECT
    /// rules without touching port-bearing or ICMP-typed terms.
    fn has_any_protocol_term(&self) -> bool {
        !self.match_any
            && self.by_protocol.values().any(|terms| {
                terms
                    .range_terms
                    .iter()
                    .any(|(_, src, dst, _)| src.is_empty() && dst.is_empty())
            })
    }
}

#[derive(Clone, Debug, Default)]
struct ProtoTerms {
    /// Exact destination port set (single-port terms compiled for O(1) lookup).
    /// #3227: the value carries the term's per-application inactivity timeout
    /// (`None` = use the global per-protocol timeout). #3346: the value also
    /// carries the term's CONFIG-ORDER index (`u32`) so cross-class precedence
    /// can honor Junos first-term-wins instead of always probing exact before
    /// range/icmp. First writer wins on an overlapping port (the lower config
    /// index, matching the catalog "first match wins" convention).
    exact_dst_ports: FxHashMap<u16, (u32, Option<u32>)>, // port -> (order, timeout)
    /// Port range terms that need linear scan (multi-port ranges). #3346: the
    /// leading `u32` is the term's config-order index; the trailing element is
    /// the #3227 inactivity timeout. Pushed in config order, so the first
    /// matching entry in the vector is the lowest-order matching range.
    range_terms: Vec<(u32, Vec<PortRange>, Vec<PortRange>, Option<u32>)>, // (order, src, dst, timeout)
    /// #3020: ICMP/ICMPv6 type[,code] constraints for icmp-constrained terms
    /// (e.g. junos-icmp-ping = type 8). #3346: each entry is `(config-order
    /// index, type, optional code, inactivity timeout)`. A packet matches this
    /// protocol via the icmp path iff its type (and code, when constrained)
    /// equals one of these entries. An UNCONSTRAINED ICMP term (`junos-ping`,
    /// `junos-icmp-all`) does NOT land here — it stays a `range_terms` entry
    /// with empty ranges, which matches every ICMP packet. Pushed in config
    /// order. #3227 added the timeout.
    icmp_constraints: Vec<(u32, u8, Option<u8>, Option<u32>)>, // (order, type, code, timeout)
}

impl CompiledApplications {
    fn from_matches(apps: &[ApplicationMatch]) -> Self {
        if apps.is_empty() {
            return Self {
                match_any: true,
                by_protocol: FxHashMap::default(),
            };
        }
        let mut by_protocol: FxHashMap<u8, ProtoTerms> = FxHashMap::default();
        // #3346: stamp each term with its CONFIG-ORDER index (the order the
        // operator listed the applications, preserved by the Go emit path —
        // capabilities.go resolveUserspaceApplicationNames, #3298). The index is
        // assigned across ALL terms of the rule; since matching is per-protocol,
        // the relative order WITHIN a protocol is what `matches` compares, and
        // that relative order is preserved by a single monotonic counter.
        for (order, app) in (0u32..).zip(apps.iter()) {
            let entry = by_protocol.entry(app.protocol).or_default();
            // #3020: an ICMP/ICMPv6 term with a type constraint (e.g.
            // junos-icmp-ping) is steered to `icmp_constraints` so it matches
            // ONLY that type (and code, when set) instead of every ICMP
            // message. A term with NO icmp_type constraint falls through to
            // the existing port path — protocol-only junos-ping and
            // junos-icmp-all have empty ports and land as `range_terms` entries
            // with empty ranges (match-all), so citing either also matches all
            // ICMP. (#14312: `parse_applications` now REJECTS any term
            // carrying ports on a non-TCP/UDP protocol — including a typed
            // ICMP term — at the snapshot boundary, so a port-bearing term
            // can no longer reach this steering and be silently dropped.)
            if app.icmp_type.is_some() {
                entry.icmp_constraints.push((
                    order,
                    app.icmp_type.expect("icmp_type is Some"),
                    app.icmp_code,
                    // #3227: carry the term's idle timeout onto the constraint.
                    app.inactivity_timeout,
                ));
            } else if app.source_ports.is_empty()
                && app.destination_ports.len() == 1
                && app.destination_ports[0].low == app.destination_ports[0].high
            {
                // #3227: store the term timeout keyed by exact port. #3346: also
                // store the config-order index. First writer wins on an
                // overlapping port (the lower order) so precedence is stable.
                entry
                    .exact_dst_ports
                    .entry(app.destination_ports[0].low)
                    .or_insert((order, app.inactivity_timeout));
            } else {
                entry.range_terms.push((
                    order,
                    app.source_ports.clone(),
                    app.destination_ports.clone(),
                    // #3227: carry the term's idle timeout onto the range entry.
                    app.inactivity_timeout,
                ));
            }
        }
        Self {
            match_any: false,
            by_protocol,
        }
    }

    /// #3020: `packet_icmp` carries the packet's ICMP/ICMPv6 `(type, code)` when
    /// the protocol is ICMP-family AND the bytes were safely readable (not a
    /// truncated frame or non-first fragment); `None` otherwise. It gates the
    /// icmp-type-constrained terms (for example, junos-icmp-ping): a constrained
    /// term matches only when the type/code is known and equal, so an unknown
    /// type/code (or a non-ICMP packet) fails closed for those terms. Port/range
    /// terms are unaffected, so non-ICMP applications and protocol-only
    /// junos-ping behave exactly as before.
    ///
    /// #3227: the return type carries the matched term's per-application
    /// inactivity timeout so the install path can stamp it on the session:
    ///   - `None`              → no application term matched (rule does not apply)
    ///   - `Some(None)`        → matched, no custom timeout (use the global one)
    ///   - `Some(Some(secs))`  → matched, use this per-app idle timeout
    /// #3346: precedence among a rule's terms is CONFIG ORDER — the FIRST term
    /// the operator listed that matches supplies the timeout (Junos
    /// first-term-wins), regardless of which class (exact-port / range / icmp)
    /// it lands in. Each term carries its config-order index; this gathers the
    /// best (lowest-index) match across all three classes. The O(1) exact-port
    /// map is retained purely as a lookup accelerator for the common
    /// single-port term, NOT as a precedence tier — before #3346 it always beat
    /// a range/icmp term listed earlier, which diverged from vSRX. The match-any
    /// short-circuit yields `Some(None)` (use-global), so an `application any`
    /// rule is byte-identical to today. The boolean "does the rule apply?"
    /// verdict (`Some` vs `None`) is unchanged — only WHICH matched term's
    /// timeout is returned.
    /// #3291: `l4_present` is `false` for a flowless / no-L4 packet (a non-first
    /// fragment, whose post-IP bytes are payload — #2344). With no L4 header the
    /// caller cannot supply real ports (`src_port`/`dst_port` are 0), so a
    /// PORT-BEARING application term MUST fail closed (it can neither be
    /// confirmed nor allowed to spuriously match `port == 0`, e.g. a custom
    /// `destination-port 0-1023` range). A PROTOCOL-ONLY term (empty port
    /// ranges, e.g. an `application any`-of-this-protocol alias / junos-icmp-all)
    /// still matches on the known protocol so legitimately-permitted protocol/
    /// address policy keeps forwarding the fragment. Every flow-backed caller
    /// passes `l4_present = true`, so the L4 path is byte-identical to before.
    #[inline]
    fn matches(
        &self,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        packet_icmp: Option<(u8, u8)>,
        l4_present: bool,
    ) -> Option<Option<u32>> {
        #[cfg(test)]
        test_match_counters::bump_app();
        if self.match_any {
            return Some(None);
        }
        let terms = self.by_protocol.get(&protocol)?;
        // #3346: track the lowest-config-order matching term across all classes.
        // `best` holds `(order, timeout)`; a smaller order wins (first listed).
        let mut best: Option<(u32, Option<u32>)> = None;
        // Exact dst-port term — O(1) accelerator for the common single-port case.
        // #3291: a known L4 port is required; a flowless packet (port 0) never
        // matches a port-specific term.
        if l4_present {
            if let Some(&(order, timeout)) = terms.exact_dst_ports.get(&dst_port) {
                best = Some((order, timeout));
            }
        }
        // Range terms (an unconstrained ICMP term, e.g. junos-icmp-all, lives
        // here as an empty-range entry → match-all). Pushed in config order, so
        // the first match in the vector is the lowest-order matching range.
        // #3291: an empty-range (protocol-only) term matches regardless of L4
        // presence — we know the protocol; a port-bearing range requires a known
        // L4 port and so fails closed for a flowless packet.
        if let Some(&(order, _, _, timeout)) =
            terms
                .range_terms
                .iter()
                .find(|(_, src_ranges, dst_ranges, _)| {
                    if src_ranges.is_empty() && dst_ranges.is_empty() {
                        true
                    } else {
                        l4_present
                            && port_ranges_match(src_ranges, src_port)
                            && port_ranges_match(dst_ranges, dst_port)
                    }
                })
        {
            if best.map_or(true, |(b, _)| order < b) {
                best = Some((order, timeout));
            }
        }
        // #3020: ICMP/ICMPv6 type[,code]-constrained terms (e.g. junos-icmp-ping).
        // Match only when the packet's type/code is known and equals a constraint.
        // When `packet_icmp` is None (non-ICMP packet, truncated frame, or
        // non-first fragment) the constrained term does NOT match — fail closed.
        if !terms.icmp_constraints.is_empty() {
            if let Some((ptype, pcode)) = packet_icmp {
                if let Some(&(order, _, _, timeout)) =
                    terms
                        .icmp_constraints
                        .iter()
                        .find(|&&(_, ctype, ccode, _)| {
                            ctype == ptype && ccode.map_or(true, |c| c == pcode)
                        })
                {
                    if best.map_or(true, |(b, _)| order < b) {
                        best = Some((order, timeout));
                    }
                }
            }
        }
        best.map(|(_, timeout)| timeout)
    }

    /// #4569: does this app set carry at least one term for `protocol` whose
    /// match is GATED by information a flowless packet lacks — i.e. a term that
    /// `matches(..)` fails closed for a flowless / no-L4 packet (a non-first
    /// fragment, l4_present == false) but that COULD match once the missing
    /// information arrives? These are: an exact destination-port term, a
    /// port-RANGE term (non-empty src or dst ranges) — the ports are unknown
    /// flowlessly — or, when the packet's ICMP type/code is UNKNOWN
    /// (`packet_icmp == None`), an ICMP/ICMPv6 type[,code] constraint.
    /// A PROTOCOL-ONLY term (empty ranges) and `application any` are NOT gated
    /// (they still match a flowless packet on the known protocol), so they
    /// return `false`.
    ///
    /// #10673: the ICMP arm is gated on `packet_icmp`, NOT on `l4_present` —
    /// `matches()` reads `packet_icmp` in exactly the `icmp_constraints` arm,
    /// decisively. With a KNOWN type that arm is not ambiguous: a constraint
    /// the type misses is "wrong type", a verdict that cannot change with L4,
    /// so it must NOT count as L4-need (a deny-ping DENY skipped on a type-3
    /// error is not shadowing that error). Only `None` — a truncated frame or
    /// a true non-first fragment — leaves the constrained term genuinely
    /// unclassifiable, i.e. L4-need.
    ///
    /// `try_match_rule` uses this to classify an L4 miss as
    /// `RuleMissReason::FragmentDenyOverlap` only when the same rule's L3
    /// check overlaps; `note_skipped_frag_deny` consumes that outcome without
    /// re-evaluating the application or address predicates. A DENY for a
    /// different protocol — or (#10673) a type-constrained term the packet's
    /// known ICMP type already misses — genuinely does not apply and lets the
    /// fragment proceed.
    /// #8618: does this app set carry an ICMP/ICMPv6 TYPE-constrained term for
    /// `protocol` — i.e. a term whose match depends on the PACKET's icmp
    /// type/code rather than on the flow's 5-tuple (#3020)?
    ///
    /// This is deliberately NARROWER than `has_l4_constrained_term`, which also
    /// answers true for port-bearing terms. The question here is specifically
    /// "can a verdict for this protocol change with the icmp type", because that
    /// is the only thing `packet_icmp` influences: `matches()` reads it in
    /// exactly one arm, the `icmp_constraints` arm below.
    ///
    /// `match_any` returns FALSE on purpose. `application any` matches every
    /// ICMP message regardless of type, so a verdict resting on it is a flow
    /// property, not a packet property.
    fn has_icmp_type_constrained_term(&self, protocol: u8) -> bool {
        if self.match_any {
            return false;
        }
        self.by_protocol
            .get(&protocol)
            .is_some_and(|terms| !terms.icmp_constraints.is_empty())
    }

    fn has_l4_constrained_term(&self, protocol: u8, packet_icmp: Option<(u8, u8)>) -> bool {
        if self.match_any {
            return false;
        }
        let has_l4_constraints = |terms: &ProtoTerms| {
            !terms.exact_dst_ports.is_empty()
                || terms
                    .range_terms
                    .iter()
                    .any(|(_, src, dst, _)| !(src.is_empty() && dst.is_empty()))
                // #10673: a type[,code] constraint is L4-need only while the
                // type is unknown — see the doc block above.
                || (packet_icmp.is_none() && !terms.icmp_constraints.is_empty())
        };
        if protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4 {
            // The native fragment sentinel has no protocol information, so any
            // protocol-specific L4 deny can be ambiguous and fail closed.
            self.by_protocol.values().any(has_l4_constraints)
        } else {
            self.by_protocol
                .get(&protocol)
                .is_some_and(has_l4_constraints)
        }
    }
}

/// #2008 M5: the L3/L4 application-identification catalog. Resolves a session's
/// 5-tuple to the numeric `app_id` the dataplane stamps on the conntrack
/// session so `show security flow session` reports a real application name. The
/// `app_id` values are assigned on the Go side (`appid.BuildCatalog`) in
/// lock-step with `CompileResult.AppNames`, which the show path consumes — so a
/// stamped id round-trips to the correct name.
///
/// This is the read-the-id sibling of [`CompiledApplications`] (which only
/// answers a boolean "does this 5-tuple match the policy's app set?"). Lookup is
/// grouped by protocol, with exact single-destination-port entries in an O(1)
/// map and everything else (ranges, port-0/"protocol-only" entries) in a
/// per-protocol scan list. On overlap the winner is chosen by SPECIFICITY first
/// (a port-constrained entry beats a bare protocol-only one), then by lowest
/// `app_id` within a tier (#3612). Lowest id == the alphabetically-first name
/// because the Go builder emits entries in sorted-name / ascending-id order, so
/// the result is deterministic and stable across reloads and matches the
/// AppID-disabled Go fallback (`resolveTupleFallback`, #2578).
#[derive(Clone, Debug, Default)]
pub(crate) struct AppCatalog {
    by_protocol: FxHashMap<u8, AppProtoEntries>,
    /// Fingerprint of the compiled entries, independent of snapshot ordering.
    /// Only compared inside this process; zero is reserved for unconfigured.
    epoch: u64,
}

#[derive(Clone, Debug, Default)]
struct AppProtoEntries {
    /// app_id keyed by exact destination port, for single-port entries with no
    /// source-port constraint (the common case).
    exact_dst: FxHashMap<u16, u16>,
    /// Entries needing a scan: a port range, a source-port constraint, or no
    /// destination-port constraint at all (port-0 protocol-only entries). Each
    /// entry is tagged `port_constrained` so `lookup_directional` can rank a
    /// port-constrained overlap above a protocol-only one before falling back to
    /// lowest app_id within a tier (#3612).
    scan: Vec<AppScanEntry>,
}

#[derive(Clone, Debug)]
struct AppScanEntry {
    app_id: u16,
    dst_low: u16,
    dst_high: u16,
    src_low: u16,
    src_high: u16,
    /// #3612: true iff this entry carries a destination AND/OR source port
    /// constraint (i.e. it is NOT a bare protocol-only entry). Mirrors the
    /// AppID-disabled Go fallback's `portBased` predicate
    /// (`resolveTupleFallback`: `DestinationPort != "" || SourcePort != ""`)
    /// so `lookup_directional` can rank a port-constrained overlap above a
    /// protocol-only one identically to that path.
    port_constrained: bool,
}

impl AppCatalog {
    pub(crate) fn from_snapshot(entries: &[crate::AppCatalogEntry]) -> Self {
        let mut by_protocol: FxHashMap<u8, AppProtoEntries> = FxHashMap::default();
        for e in entries {
            // app_id 0 is the reserved "unknown" sentinel; never index it.
            if e.app_id == 0 {
                continue;
            }
            let bucket = by_protocol.entry(e.protocol).or_default();
            let single_dst = e.dst_port_low != 0
                && e.dst_port_low == e.dst_port_high
                && e.src_port_low == 0
                && e.src_port_high == 0;
            if single_dst {
                // First writer wins (lowest app_id) — matches the scan-list
                // "first match wins" rule for overlapping configs.
                bucket.exact_dst.entry(e.dst_port_low).or_insert(e.app_id);
            } else {
                // #3612: a scan entry is port-constrained unless ALL four port
                // bounds are zero (a bare protocol-only entry). This is the wire
                // mirror of the Go fallback's `portBased` — a `source-port`-only
                // app (dst (0,0), src set) is port-constrained on both sides.
                let port_constrained = !(e.dst_port_low == 0
                    && e.dst_port_high == 0
                    && e.src_port_low == 0
                    && e.src_port_high == 0);
                bucket.scan.push(AppScanEntry {
                    app_id: e.app_id,
                    dst_low: e.dst_port_low,
                    dst_high: e.dst_port_high,
                    src_low: e.src_port_low,
                    src_high: e.src_port_high,
                    port_constrained,
                });
            }
        }
        // Derive the fingerprint from the compiled lookup representation, not
        // the raw snapshot: exact-port collisions are first-writer-wins, so
        // snapshot order can change the selected AppID. Scan ordering is
        // semantically irrelevant (lookup takes the minimum id per tier).
        let mut signature = Vec::new();
        for (&protocol, bucket) in &by_protocol {
            for (&dst_port, &app_id) in &bucket.exact_dst {
                signature.push((protocol, 0_u8, dst_port, dst_port, 0, 0, app_id, false));
            }
            for entry in &bucket.scan {
                signature.push((
                    protocol,
                    1,
                    entry.dst_low,
                    entry.dst_high,
                    entry.src_low,
                    entry.src_high,
                    entry.app_id,
                    entry.port_constrained,
                ));
            }
        }
        signature.sort_unstable();
        let mut hasher = DefaultHasher::new();
        signature.hash(&mut hasher);
        let epoch = hasher.finish().max(1);
        Self { by_protocol, epoch }
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.by_protocol.is_empty()
    }

    /// Resolve the app_id for a session 5-tuple, honouring flow DIRECTION.
    ///
    /// The well-known service port is the DESTINATION on a forward-keyed
    /// session and the SOURCE on a reverse-keyed session. `is_reverse` selects
    /// which slot carries the service port, so the catalog's destination-port
    /// constraint is matched against the real service side ONLY — the lookup
    /// does not probe both slots. Both directions of one session still resolve
    /// to the same app_id because the caller passes the matching `is_reverse`
    /// for each direction (and the publisher stamps the forward + reverse
    /// conntrack entries from one resolution). Returns 0 (unknown) when nothing
    /// matches; 0 is the existing default the show path treats as "no AppID".
    ///
    /// #3321: the previous directionless probe matched the service port on
    /// EITHER slot. A forward flow whose CLIENT source port coincidentally
    /// equalled a service port (e.g. tcp `src=443, dst=ephemeral`) was then
    /// mislabeled as that service in session display / RT_FLOW create+close /
    /// policy-deny / filter-log records — log-integrity pollution during
    /// incident response. Matching on the directional service slot fixes it.
    /// #14313: `l4_present` is `false` for a flowless packet (a non-first
    /// TCP/UDP fragment, whose post-IP bytes are payload — #2344). With no L4
    /// header the caller cannot supply real ports (`src_port`/`dst_port` are
    /// the synthetic 0,0), so every PORT-CONSTRAINED tier MUST be skipped —
    /// `exact_dst` and `port_constrained` scan entries — and only a bare
    /// protocol-only entry may resolve. Otherwise a `0..=N` entry (#13920)
    /// spuriously matches port 0 and mislabels the fragment. This mirrors the
    /// #3291 guard in `CompiledApplications::matches`. Every flow-backed
    /// caller passes `l4_present = true`, so the L4 path is byte-identical.
    #[inline]
    pub(crate) fn lookup_directional(
        &self,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        is_reverse: bool,
        l4_present: bool,
    ) -> u16 {
        let Some(bucket) = self.by_protocol.get(&protocol) else {
            return 0;
        };
        // Service port = destination on a forward flow, source on a reverse-
        // keyed flow; the client port is the other slot.
        let (service_port, client_port) = if is_reverse {
            (src_port, dst_port)
        } else {
            (dst_port, src_port)
        };
        // Exact single-port entries carry no source constraint by construction
        // (`from_snapshot` only routes src-unconstrained single-dst entries to
        // `exact_dst`), so an exact hit needs only the service port.
        // #14313: exact entries are port-constrained — a flowless packet has
        // no known service port, so it can never exact-match.
        let exact = if l4_present {
            bucket.exact_dst.get(&service_port).copied()
        } else {
            None
        };
        // Scan entries (ranges / source-constrained / protocol-only).
        //
        // #3612: resolve overlaps by SPECIFICITY TIER first — a port-constrained
        // entry (a destination and/or source port constraint) outranks a bare
        // protocol-only entry — then by lowest app_id WITHIN a tier. This is the
        // exact binary-specificity rule the AppID-disabled Go fallback already
        // uses (`resolveTupleFallback`, #2578: `portBased` beats protocol-only,
        // ties broken by the lowest assigned app_id), so the same
        // 5-tuple resolves to the same application label whether AppID is ON
        // (this catalog) or OFF (the Go fallback). `exact_dst` entries are always
        // port-constrained, so they participate in the port-constrained tier.
        //
        // Before #3612 the final tiebreak was a flat `exact.min(scan_hit)` —
        // lowest app_id regardless of tier. Because ids are assigned in
        // sorted-name order, that meant the alphabetically-first name won an
        // overlap, letting a broad protocol-only `aaa-tcp` shadow a specific
        // `zzz-https` on tcp/443. Within a single tier the result is unchanged
        // (still the lowest id), so this is strictly additive for same-tier
        // configs.
        let in_range = |low: u16, high: u16, p: u16| -> bool {
            // (0,0) means "no constraint".
            (low == 0 && high == 0) || (p >= low && p <= high)
        };
        let mut port_scan_hit: Option<u16> = None;
        let mut proto_only_scan_hit: Option<u16> = None;
        for s in &bucket.scan {
            // #14313: a port-constrained scan entry cannot match a flowless
            // packet — its ports are unknown, not 0.
            if s.port_constrained && !l4_present {
                continue;
            }
            // Destination constraint is matched against the service slot and
            // the source constraint against the client slot — directional, no
            // cross-slot probing.
            let dst_ok = in_range(s.dst_low, s.dst_high, service_port);
            let src_ok = in_range(s.src_low, s.src_high, client_port);
            if !(dst_ok && src_ok) {
                continue;
            }
            let slot = if s.port_constrained {
                &mut port_scan_hit
            } else {
                &mut proto_only_scan_hit
            };
            // Keep the lowest app_id per tier. The Go builder emits entries in
            // ascending-id order, but taking the min makes the tiebreak
            // independent of scan order.
            *slot = Some(slot.map_or(s.app_id, |cur| cur.min(s.app_id)));
        }
        // Port-constrained tier wins: combine the always-port-constrained exact
        // hit with the port-constrained scan hit and take the lowest id. Fall
        // back to the protocol-only tier only when no port-constrained entry
        // matched the flow.
        let port_based = match (exact, port_scan_hit) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        port_based.or(proto_only_scan_hit).unwrap_or(0)
    }

    /// Forward-keyed convenience wrapper: the service port is the destination.
    /// This is the common case for cold-path RT_FLOW / filter-log / policy-deny
    /// resolution where the 5-tuple is the received (forward) packet and there
    /// is no session-direction flag at the call site. Flow-backed only: the
    /// caller holds a real L4 tuple, so `l4_present = true`. Flowless
    /// (fragment) records pass app_id 0 at their emit sites and never resolve
    /// through here (#14313).
    #[inline]
    pub(crate) fn lookup_forward(&self, protocol: u8, src_port: u16, dst_port: u16) -> u16 {
        self.lookup_directional(protocol, src_port, dst_port, false, true)
    }

    /// #3416: resolve the AppID a session was ADMITTED under for the permit-side
    /// audit surfaces (RT_FLOW `SESSION_CREATE`/`SESSION_CLOSE` and the
    /// BPF-compatible conntrack publish). A forward DNAT / static-DNAT /
    /// inbound-NPTv6 flow has its policy evaluated against the POST-translation
    /// destination port (poll_descriptor `policy_dst_port`, #2345), so the
    /// permitted-flow audit AppID must use that same translated port — not the
    /// pre-NAT forward-key destination — or a port-forwarded service (public
    /// `:2222` -> internal `:22` admitted by `junos-ssh`) renders as
    /// UNKNOWN/the public-port app. This mirrors the deny-side fix that resolves
    /// from the post-translation `policy_dst_port` (`resolve_policy_deny_app_id`,
    /// #3058/#3185), making the permit side symmetric.
    ///
    /// `is_reverse` selects the service slot exactly as `lookup_directional`.
    /// The post-translation rewrite is applied ONLY to the FORWARD service slot
    /// (the destination). A reverse-keyed entry keeps its received service slot:
    /// the reverse key already carries the real internal service port, and the
    /// reverse NAT decision's `rewrite_dst_port` un-translates a destination
    /// back toward the client side, so applying it there would re-introduce the
    /// very mislabel this fixes. For a non-translated flow `rewrite_dst_port` is
    /// `None`, so the result is byte-identical to `lookup_directional`.
    #[inline]
    pub(crate) fn lookup_admitted(
        &self,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        is_reverse: bool,
        rewrite_dst_port: Option<u16>,
    ) -> u16 {
        let service_dst_port = if is_reverse {
            dst_port
        } else {
            rewrite_dst_port.unwrap_or(dst_port)
        };
        // Admitted sessions are flow-backed (a real L4 tuple installed them),
        // so `l4_present = true` (#14313).
        self.lookup_directional(protocol, src_port, service_dst_port, is_reverse, true)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct PolicyState {
    pub(crate) default_action: PolicyAction,
    /// All rules in original order (kept for hit-counter reporting).
    pub(crate) rules: Vec<PolicyRule>,
    /// Zone-pair index: maps `(from_id, to_id)` packed u32 →
    /// indices into `rules`. Avoids scanning unrelated zone-pairs.
    pub(crate) zone_pair_index: FxHashMap<ZonePairKey, Vec<usize>>,
    /// #16021 fold: exact-pair DENY/REJECT indices keyed by the concrete
    /// from-zone id, in config order. A NoRoute flow has no egress zone, so
    /// the exact pair cannot be looked up — but an explicit deny/reject
    /// written `from-zone <ingress> to-zone <z>` for the known ingress is
    /// still adjudicated on the packet's L3/L4 identity (the destination
    /// that would egress `<z>` is exactly the kernel-routable one being
    /// delegated). Permits are NOT indexed: an exact-pair permit names an
    /// egress the flow does not have and must not rescue a NoRoute flow.
    /// Host-scoped pairs (`to-zone junos-host`) are excluded — that is
    /// self traffic, not transit. Built once per snapshot; the resolved
    /// path never consults it.
    exact_pair_deny_by_from: FxHashMap<u32, Vec<usize>>,
    /// #3090: wildcard `from-zone any` index — key = the concrete to-zone id,
    /// value = indices (config order) of rules whose from-zone is the Junos
    /// wildcard `any` and whose to-zone is that concrete zone. Such a rule
    /// matches a flow into that to-zone REGARDLESS of ingress zone. Consulted
    /// in the single-wildcard precedence tier (after the exact zone pair,
    /// before both-any and global).
    pub(crate) from_any_index: FxHashMap<u32, Vec<usize>>,
    /// #19239: transit DENY/REJECT indices from `from-zone any to-zone <z>`
    /// in ascending config order, used by the NoRoute (`unresolved_egress`)
    /// single-wildcard tier merge with `to_any_index[from_id]`. Permits stay
    /// excluded (an egress-scoped permit must not rescue a NoRoute flow or
    /// shadow a lower-precedence deny). `junos-host` and functional zones are
    /// excluded because they are never transit egress zones. Built once per
    /// snapshot; the resolved-egress path never consults it.
    from_any_deny_indices: Vec<usize>,
    /// #3090: wildcard `to-zone any` index — key = the concrete from-zone id,
    /// value = indices (config order) of rules whose to-zone is `any` and whose
    /// from-zone is that concrete zone. Matches a flow OUT of that from-zone
    /// regardless of egress zone.
    pub(crate) to_any_index: FxHashMap<u32, Vec<usize>>,
    /// #3090: `from-zone any to-zone any` rules (the least-specific wildcard
    /// tier), in config order. Matches every defined zone pair. Consulted after
    /// the single-wildcard tier and before global rules.
    pub(crate) both_any_indices: Vec<usize>,
    /// Indices of global rules (from_zone AND to_zone = "junos-global"; #9570
    /// narrowed this from "or").
    pub(crate) global_indices: Vec<usize>,
    /// #3783: the concrete (interface-assignable) zone-id universe for THIS
    /// snapshot — every non-zero, non-reserved id in `zone_name_to_id`, sorted
    /// and deduplicated. A wildcard (`from-zone any` / `to-zone any`) or an
    /// unscoped `junos-global` policy has no EXACT `(from,to)` pair, so the
    /// concrete pair a packet actually traverses would have no cold-path
    /// latency histogram slot; `configured_zone_pairs` materializes those pairs
    /// from this universe constrained by each wildcard/global scope so the
    /// #1635 histogram is not dark for the common vSRX catch-all design.
    /// Config-derived and deterministic, so both HA nodes derive the identical
    /// slot map from the identical config (the histogram is local per-node
    /// telemetry — not wire-synced — but its slot layout stays symmetric).
    concrete_zone_ids: Vec<u32>,
    /// #16831/#19240: ids of Junos functional zones (`security zones
    /// functional-zone management`) in this snapshot. A functional zone is
    /// host-only and policy-exempt: traffic entering it does not match
    /// policies and cannot transit to another interface.
    /// `evaluate_policy_result_counted` denies any transit pair naming one of
    /// these ids on either side (before every rule tier and before the
    /// implicit default), and the ids are excluded from `concrete_zone_ids` so
    /// wildcard/global scopes never resolve to them. On the host-inbound path,
    /// `evaluate_junos_host_policy_l3_aware_at_with_hit_count` short-circuits
    /// to `None` (policy-exempt, zero hit counters incremented) so host-bound
    /// management traffic is governed solely by `host-inbound-traffic` + `lo0`
    /// filter and cannot be locked out by a device-wide `to-zone junos-host`
    /// DENY (matching the Go strict gate in
    /// `compiler_validate_strict_policy.go`). Empty for every pre-#16831
    /// snapshot.
    functional_zone_ids: FxHashSet<u32>,
    /// #1606: deduplicated address-book table. Rules reference
    /// books by dense `u32` index (`PolicyRule::source_book_idxs`).
    /// #15091: behind `Arc` so `ForwardingState::clone` in
    /// `publish_runtime_view` bumps a refcount instead of
    /// deep-cloning every feed-backed range vector on each publish.
    pub(crate) books: Arc<Vec<BookEntry>>,
    /// #1606: wire-ID → dense-index map used at parse time only.
    book_id_to_idx: FxHashMap<u32, u32>,
    /// #3019: true iff at least one rule names `junos-host` as its from OR to
    /// zone. The LocalDelivery junos-host policy gate is a NO-OP unless this is
    /// set, so a config with no junos-host policy keeps pre-#3019 host-bound
    /// behavior exactly (no risk of newly denying management traffic).
    has_junos_host_rules: bool,
    /// True when any rule is bound to a scheduler. Lets the packet path skip
    /// lease atomics for snapshots with no scheduled policies.
    has_scheduled_rules: bool,
    /// #19583: true iff any rule carries `dynamic-application` or
    /// `application-category` match conditions.
    pub(crate) has_dynamic_app_rules: bool,
    /// #20167 / #20177: true iff any rule carries `then forwarding-class` so
    /// established hits and HA-failover CoS rehydration skip work in O(1) when
    /// no policy CoS override is configured.
    pub(crate) has_policy_cos_overrides: bool,
    /// #19583: true iff L7 DPI is enabled in the paired `DpiCatalog` snapshot.
    /// When false, any rule carrying `dynamic-application` /
    /// `application-category` fails closed (never silently widens to match-all).
    pub(crate) dpi_enabled: bool,
    /// Shared across snapshot replacements so heartbeat freshness does not
    /// depend on config generation or invalidate the flow cache.
    pub(crate) scheduler_lease: Arc<SchedulerHeartbeatLease>,
    /// #19584: shared lock-free GeoIP lookup table handle (`ArcSwap<GeoTable>`),
    /// atomically updated on live GeoIP DB reloads without resetting sessions.
    pub(crate) geo_table: crate::geoip::GeoTableHandle,
    /// True iff at least one rule in this snapshot carries a GeoIP/ASN criterion.
    pub(crate) has_geo_rules: bool,
    /// #8618: does ANY active PERMIT rule in this snapshot carry an ICMP /
    /// ICMPv6 type-constrained application term? A type-blind policy
    /// re-derivation can only manufacture a false DENY when a constrained
    /// PERMIT is skipped, so this remains the permit-only revocation gate.
    icmp_type_constrained_permit: [bool; 2],
    /// #11064/#12860: does any rule that can be eligible under a fresh or
    /// expired scheduler lease (PERMIT, DENY, or REJECT) carry an ICMP/ICMPv6
    /// type/code-constrained term? Session hits use the packet's actual
    /// type/code and re-evaluate whenever either action can change the verdict.
    icmp_type_constrained_term: [bool; 2],
    /// #3363: reserved hit counter for the IMPLICIT default-policy verdict
    /// (the result returned when a flow matches no configured zone-pair,
    /// wildcard, or `junos-global` policy). Before #3363 the default path
    /// returned `policy_counter_idx: 0` and incremented nothing, so an
    /// operator could not answer "how many packets are hitting the implicit
    /// default deny?". The counter is incremented on the cold path for every
    /// default verdict and (for default-permit) re-counted on the established
    /// fast path via [`DEFAULT_POLICY_COUNTER_IDX`]. Persisted in the
    /// `PolicyCounterStore` under [`DEFAULT_POLICY_COUNTER_RULE_ID`] so it
    /// survives snapshot rebuilds, and reported as that rule id in
    /// [`PolicyState::counter_snapshots`].
    pub(crate) default_counter: Arc<PolicyRuleCounter>,
    /// #3534: RT_FLOW session-log selection for the IMPLICIT default-policy
    /// verdict (`security policies default-policy-log session-init|
    /// session-close`). Stamped onto the default-verdict
    /// [`PolicyEvaluationResult`] so a default-PERMIT session carries the flags
    /// in its metadata and emits RT_FLOW_SESSION_CREATE/CLOSE like a named
    /// policy. Inert for a default-DENY/REJECT verdict (no session installed —
    /// the deny is already logged via the policy-deny record). Sourced from the
    /// snapshot at build time (see `build_forwarding_state_*`); the parser does
    /// not read it, so the legacy infallible test helper keeps them false.
    pub(crate) default_log_session_init: bool,
    pub(crate) default_log_session_close: bool,
    /// #3395: O(1) re-resolution map from a rule's stable `rule_id`
    /// (`stable_policy_rule_id`, or `DEFAULT_POLICY_COUNTER_RULE_ID` for the
    /// implicit default policy) to its CURRENT positional `policy_id` (#3056)
    /// in THIS snapshot. Built ONCE per snapshot in
    /// `parse_policy_state_with_counters` (not per session), so
    /// `reresolve_session_policy_id` is O(1) per lookup — the CLAUDE.md
    /// control-socket-contention rule forbids an O(sessions × rules) refresh.
    /// A bound session whose admitting rule survives the edit re-resolves to
    /// that rule's NEW positional id; a rule that was DELETED is absent from the
    /// map and falls back to the unattributed default-policy sentinel (#3395 /
    /// AGY catch — never the frozen positional id a later reorder could reassign
    /// to a different rule).
    rule_id_to_policy_id: FxHashMap<String, u32>,
    /// Stable-rule-id to current rule-vector index. Rotation/rematch consumers
    /// use this binding map instead of scanning positional policy ids.
    rule_id_to_index: FxHashMap<String, usize>,
}

impl Default for PolicyState {
    fn default() -> Self {
        Self {
            default_action: PolicyAction::Deny,
            rules: Vec::new(),
            zone_pair_index: FxHashMap::default(),
            exact_pair_deny_by_from: FxHashMap::default(),
            from_any_index: FxHashMap::default(),
            from_any_deny_indices: Vec::new(),
            to_any_index: FxHashMap::default(),
            both_any_indices: Vec::new(),
            global_indices: Vec::new(),
            // #3783: the Default state carries no zones, so the wildcard/global
            // histogram-slot expansion has an empty concrete-zone universe.
            concrete_zone_ids: Vec::new(),
            functional_zone_ids: FxHashSet::default(),
            books: Arc::new(Vec::new()),
            book_id_to_idx: FxHashMap::default(),
            has_junos_host_rules: false,
            has_scheduled_rules: false,
            has_dynamic_app_rules: false,
            has_policy_cos_overrides: false,
            dpi_enabled: false,
            scheduler_lease: Arc::new(SchedulerHeartbeatLease::default()),
            geo_table: crate::geoip::GeoTableHandle::new(),
            has_geo_rules: false,
            // #8618: armed in the rule loop; Default carries no rules.
            icmp_type_constrained_permit: [false; 2],
            icmp_type_constrained_term: [false; 2],
            default_counter: Arc::new(PolicyRuleCounter::default()),
            default_log_session_init: false,
            default_log_session_close: false,
            // #3395: empty map — the Default state carries no rules, so there
            // is nothing to re-resolve.
            rule_id_to_policy_id: FxHashMap::default(),
            rule_id_to_index: FxHashMap::default(),
        }
    }
}

impl PolicyState {
    #[inline]
    pub(crate) fn scheduler_rules_expired_at(&self, now_ns: u64) -> bool {
        self.has_scheduled_rules && self.scheduler_lease.expired_at(now_ns)
    }

    /// #19584: attach a shared GeoIP table handle (used by `Coordinator` so
    /// live `update_geoip` swaps are immediately visible to policy evaluation).
    pub(crate) fn set_geo_table(&mut self, handle: crate::geoip::GeoTableHandle) {
        self.geo_table = handle;
    }

    /// #15093: whether this snapshot carries any scheduler-bound rule.
    /// The coordinator's publish commit points read this to drive the
    /// lease era marker (`SchedulerHeartbeatLease::note_snapshot_published`).
    #[inline]
    pub(crate) fn has_scheduled_rules(&self) -> bool {
        self.has_scheduled_rules
    }

    /// #19214: whether this snapshot carries any `junos-host` policy rule.
    /// Allows the LocalDelivery session-miss arm to skip the non-counting
    /// `junos-host` reply-delegation probe when no host rules are configured.
    #[inline]
    pub(crate) fn has_junos_host_rules(&self) -> bool {
        self.has_junos_host_rules
    }

    /// #19583 / #19977: L3 + L4 precondition check for late-binding
    /// dynamic-application re-evaluation (`policy_dpi.rs`).
    #[inline]
    pub(crate) fn rule_l3_l4_matches_for_dpi(
        &self,
        rule: &PolicyRule,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        packet_icmp: Option<(u8, u8)>,
    ) -> bool {
        if rule
            .compiled_apps
            .matches(protocol, src_port, dst_port, packet_icmp, true)
            .is_none()
        {
            return false;
        }
        rule_l3_matches(rule, self, src_ip, dst_ip)
    }

    /// #20167 (X05-F4): look up a matched non-dynamic rule's optional
    /// `then routing-instance` and `then forwarding-class` overrides by its
    /// 1-based `policy_counter_idx`. Dynamic-app rules are excluded so
    /// provisional L3/L4 hits cannot steal a dynamic rule's CoS/PBR override.
    #[inline]
    pub(crate) fn rule_overrides_by_counter_idx(
        &self,
        counter_idx: u32,
    ) -> (Option<&str>, Option<&str>) {
        let Some(idx) = counter_idx.checked_sub(1) else {
            return (None, None);
        };
        let Some(rule) = self.rules.get(idx as usize) else {
            return (None, None);
        };
        if rule.has_dynamic_app_match() {
            return (None, None);
        }
        (
            rule.pbr_routing_instance.as_deref(),
            rule.cos_forwarding_class.as_deref(),
        )
    }

    #[inline]
    pub(crate) fn is_scheduler_policy_counter_idx(&self, counter_idx: u32) -> bool {
        counter_idx
            .checked_sub(1)
            .and_then(|idx| self.rules.get(idx as usize))
            .is_some_and(|rule| !rule.scheduler_name.is_empty())
    }

    /// Whether lease expiry can make a new scheduled deny/reject eligible.
    /// Used by the worker-local flow cache to invalidate pre-expiry verdicts
    /// once at that phase transition; subsequent unscheduled cache entries
    /// retain the ordinary fast path.
    #[inline]
    pub(crate) fn has_scheduled_deny_or_reject(&self) -> bool {
        self.rules.iter().any(|rule| {
            !rule.scheduler_name.is_empty()
                && matches!(rule.action, PolicyAction::Deny | PolicyAction::Reject)
        })
    }

    /// Whether an expired lease can make a scheduled permit eligible again.
    /// Recovery must invalidate fail-closed cached denies produced while that
    /// permit was suppressed.
    #[inline]
    pub(crate) fn has_scheduled_permit(&self) -> bool {
        self.rules.iter().any(|rule| {
            !rule.scheduler_name.is_empty() && rule.action == PolicyAction::Permit
        })
    }
    /// #8618: may an ICMP-family zone-policy verdict for `protocol` depend on
    /// the PACKET's icmp type/code, rather than on the flow alone?
    ///
    /// True when some active PERMIT rule carries a type-constrained term
    /// (for example, junos-icmp-ping, #3020). A type-blind evaluation with
    /// `packet_icmp = None`, as used by frame-independent callers, cannot match
    /// such a term; a DENY may reflect the missing type rather than the policy's
    /// real answer, so a caller acting on DENY must decline when this is true.
    ///
    /// False is the common case and the useful one. #9386 CORRECTS WHAT IT
    /// GUARANTEES, because the previous wording claimed VERDICT EQUIVALENCE and
    /// that is false: it said that with no type-constrained permit anywhere,
    /// `None` "yields exactly the verdict a fully-informed evaluation would,
    /// because `packet_icmp` is read in exactly one arm of
    /// `CompiledApplications::matches` ... and that arm is inert when no term
    /// populates it". The arm is not action-scoped — a type-constrained term on a
    /// **DENY** rule populates it too, and `matches` then fails that term closed
    /// for `packet_icmp = None` exactly as it does for a permit. This predicate
    /// tests only for a constrained PERMIT, so a constrained DENY leaves it
    /// false and the type-blind walk SKIPS that deny.
    ///
    /// This predicate gates frame-independent policy revalidation, which
    /// deliberately has no packet bytes from which to recover ICMP type/code.
    /// A skipped constrained term can only make that walk fall through to a
    /// later, more permissive rule, so it cannot manufacture a false DENY.
    /// Conversely, a skipped constrained PERMIT can manufacture a false
    /// DENY, so only permits arm this conservative whole-snapshot gate.
    ///
    /// Session-hit forwarding has a separate packet-scoped check
    /// (`icmp_packet_verdict_may_depend_on_type`) that reads the actual
    /// type/code and enforces constrained DENYs by dropping that packet without
    /// treating its message type as a property of the typeless session.
    pub(crate) fn icmp_verdict_may_depend_on_type(&self, protocol: u8) -> bool {
        match protocol {
            PROTO_ICMP => self.icmp_type_constrained_permit[0],
            PROTO_ICMPV6 => self.icmp_type_constrained_permit[1],
            // Not an ICMP family protocol: `packet_icmp` cannot influence it.
            _ => false,
        }
    }

    /// #11064: whether this policy snapshot has a type/code-constrained rule
    /// for an ICMP-family protocol, irrespective of action. Session-hit paths
    /// call this only when they can provide the packet's actual type/code;
    /// unlike [`icmp_verdict_may_depend_on_type`], this must include DENYs.
    pub(crate) fn icmp_packet_verdict_may_depend_on_type(&self, protocol: u8) -> bool {
        match protocol {
            PROTO_ICMP => self.icmp_type_constrained_term[0],
            PROTO_ICMPV6 => self.icmp_type_constrained_term[1],
            _ => false,
        }
    }

    pub(crate) fn counter_snapshots(&self) -> Vec<PolicyRuleCounterStatus> {
        let mut snapshots: Vec<PolicyRuleCounterStatus> = self
            .rules
            .iter()
            .map(|rule| rule.hit_counter.snapshot(&rule.rule_id))
            .collect();
        // #3363: surface the implicit default-policy hit counter under its
        // reserved rule id so the Go control plane can read it (via the
        // reserved `DefaultPolicyCounterID` handle) and render a `Default
        // policy` row separated from the configured-rule totals.
        snapshots.push(
            self.default_counter
                .snapshot(DEFAULT_POLICY_COUNTER_RULE_ID),
        );
        // #11503: expose the process-global denial causes beside rule and
        // default-policy hit counters; byte counts do not apply to these
        // packet-only totals.
        snapshots.push(PolicyRuleCounterStatus {
            rule_id: UNZONED_INGRESS_DENIED_RULE_ID.to_string(),
            packets: UNZONED_INGRESS_DENIED.load(Ordering::Relaxed),
            bytes: 0,
        });
        snapshots.push(PolicyRuleCounterStatus {
            rule_id: UNZONED_EGRESS_DENIED_RULE_ID.to_string(),
            packets: UNZONED_EGRESS_DENIED.load(Ordering::Relaxed),
            bytes: 0,
        });
        snapshots
    }

    /// #3073: resolve the 1-based hit-counter handle stamped onto a session at
    /// install (`SessionMetadata::policy_counter_idx`) back to the admitting
    /// rule's shared counter, so the established fast path can re-count every
    /// packet of the flow. `0` (no counter) and any stale handle past the
    /// current rule table (a config reload shrank the policy set) resolve to
    /// `None` and are silently skipped — never a panic, never a wrong-rule
    /// increment past the table end. A handle that still points within the
    /// table after an unrelated config change may briefly attribute packets to
    /// whatever rule now sits at that index; counters are advisory and this
    /// only affects in-flight sessions across a live policy edit.
    pub(crate) fn hit_counter_by_idx(&self, idx: u32) -> Option<&Arc<PolicyRuleCounter>> {
        if idx == 0 {
            return None;
        }
        // #3363: the reserved default-policy handle routes to the reserved
        // counter (not into `rules`), so a default-PERMIT session binds it at
        // install and re-counts every packet on the established fast path.
        if idx == DEFAULT_POLICY_COUNTER_IDX {
            return Some(&self.default_counter);
        }
        self.rules
            .get((idx - 1) as usize)
            .map(|rule| &rule.hit_counter)
    }

    /// #3322: resolve the hit counter to increment for an ESTABLISHED-session
    /// packet. Prefers the reorder-stable BOUND handle stamped on the session
    /// at install (`SessionMetadata::policy_counter`) over re-resolving the
    /// positional `policy_counter_idx` against the CURRENT rule table.
    ///
    /// The positional index is only valid relative to the rule table that was
    /// live when the session was admitted. After a live policy insert/reorder
    /// the same index points at whatever rule now occupies that slot, so the
    /// pre-#3322 `hit_counter_by_idx(idx)` resolution attributed an in-flight
    /// session's packets to the wrong rule (the original admitting rule stopped
    /// counting). The bound Arc is captured once at install (when the index is
    /// still correct) and is the same instance the persistent
    /// `PolicyCounterStore` re-hands for the rule's stable `rule_id` across
    /// snapshot rebuilds, so it follows the admitting rule through reorders.
    ///
    /// `bound == None` (idx-0 sessions, peer-synced sessions carrying only the
    /// wire index) falls back to `hit_counter_by_idx`, preserving pre-#3322
    /// behavior. A `None` result (no per-rule counter / stale index past a
    /// shrunk table) is silently skipped by the caller — never a panic.
    #[inline]
    pub(crate) fn resolve_session_hit_counter<'a>(
        &'a self,
        bound: Option<&'a Arc<PolicyRuleCounter>>,
        idx: u32,
    ) -> Option<&'a Arc<PolicyRuleCounter>> {
        bound.or_else(|| self.hit_counter_by_idx(idx))
    }
    pub(crate) fn rule_for_policy_id(&self, policy_id: u32) -> Option<&PolicyRule> {
        self.rules.iter().find(|rule| rule.policy_id == policy_id)
    }

    pub(crate) fn rule_for_stable_id(&self, rule_id: &str) -> Option<&PolicyRule> {
        let index = *self.rule_id_to_index.get(rule_id)?;
        self.rules.get(index)
    }

    pub(crate) fn rule_binding_by_stable_id(&self, rule_id: &str) -> Option<(u32, &PolicyRule)> {
        let index = *self.rule_id_to_index.get(rule_id)?;
        // `index` is a live rule-table position: `rule_id_to_index` is built
        // by enumerating `self.rules` at snapshot build, so
        // `counter_handle(index)` cannot saturate onto the reserved
        // default-policy handle here (that would need ~4.29e9 live rules;
        // see `DEFAULT_POLICY_COUNTER_IDX`). The previous independent
        // fallible `index + 1` conversion's failure arm was therefore
        // unreachable for a live rule.
        Some((counter_handle(index), self.rules.get(index)?))
    }
    /// Resolve a stable rule ID to the CURRENT snapshot's counter and index.
    /// Unknown identities never fall back to a positional index.
    pub(crate) fn hit_counter_binding_by_stable_id(
        &self,
        rule_id: &str,
    ) -> Option<(u32, &Arc<PolicyRuleCounter>)> {
        if rule_id == DEFAULT_POLICY_COUNTER_RULE_ID {
            return Some((DEFAULT_POLICY_COUNTER_IDX, &self.default_counter));
        }
        let (idx, rule) = self.rule_binding_by_stable_id(rule_id)?;
        Some((idx, &rule.hit_counter))
    }

    /// #3395: re-resolve the CURRENT positional `policy_id` (#3056) for an
    /// ESTABLISHED session at a local publish surface (the ~1s live-row refresh
    /// and the RT_FLOW SESSION_CLOSE emit), so a live mid-list policy
    /// insert/delete no longer mis-attributes the session.
    ///
    /// `policy_id` is span-accumulated in config order (`walkPolicyRuleSlots`),
    /// frozen onto the session at install. A live policy edit that perturbs
    /// earlier positions renumbers every later rule, so the frozen id resolves
    /// to a DIFFERENT policy's name afterwards. This is the display/forensic
    /// sibling of the #3322 hit-counter misattribution, fixed by the same
    /// bound-handle re-resolution pattern — `policy_id` itself MUST stay
    /// positional (the #3063 `show security policies` Index contract), so
    /// stability comes from re-resolving at read time, NOT from making the
    /// scalar content-stable.
    ///
    /// Resolution:
    /// - `bound = Some(counter)` with a non-empty stable `rule_id` that is still
    ///   present in this snapshot → the rule's NEW current positional id (#3063
    ///   Index↔RT_FLOW equality preserved for the re-resolved value).
    /// - `bound = Some(counter)` whose admitting rule was DELETED (its `rule_id`
    ///   is absent from the current map) → the unattributed default-policy
    ///   sentinel ([`DEFAULT_POLICY_SENTINEL_ID`], rendered `default-policy` by
    ///   the Go log/display planes). Resolving to the FROZEN positional id here
    ///   would be unsafe: a later reorder can shift a different extant rule into
    ///   that index, so the session would log under the WRONG policy name (the
    ///   AGY correctness catch). An honest "no longer attributable to an extant
    ///   rule" beats a confidently-wrong name.
    /// - `bound = None` (idx-0 non-policy sessions: host-local / neighbor-seed /
    ///   fabric / tunnel; or a peer-synced session carrying only the wire
    ///   scalar) → keep the frozen `stamped` id. There is no local stable
    ///   identity to re-resolve from, so this preserves pre-#3395 behavior. For
    ///   a peer-synced session this is the documented, deferred HA-peer-after-
    ///   reorder residual (P2 — the #3322 "rule-id-on-wire" follow-up).
    /// - `bound = Some(counter)` with an EMPTY `rule_id` (a `Default`
    ///   placeholder that never flowed through `rule_hit_counter`; not produced
    ///   on any production path) → keep the frozen `stamped` id (safe guard).
    #[inline]
    pub(crate) fn reresolve_session_policy_id(
        &self,
        bound: Option<&Arc<PolicyRuleCounter>>,
        stamped: u32,
    ) -> u32 {
        match bound {
            Some(counter) => {
                let rule_id = counter.rule_id();
                if rule_id.is_empty() {
                    return stamped;
                }
                self.rule_id_to_policy_id
                    .get(rule_id)
                    .copied()
                    .unwrap_or(DEFAULT_POLICY_SENTINEL_ID)
            }
            None => stamped,
        }
    }

    /// #9526: the stable `rule_id` of the literal FIRST policy in this snapshot
    /// (the one rule holding positional `policy_id` 0), or `None` when no rule
    /// holds it or more than one does. Several rules at 0 is the all-zero shape
    /// of a snapshot whose producer never assigned ids (the pre-#3056 shape
    /// `DuplicatePolicyId` M01 tolerates), which names no first policy.
    ///
    /// The Go commit sweep cannot clear this policy's sessions: wire value 0 is
    /// also what host-local, neighbor-seed, fabric, tunnel and older-peer
    /// sessions carry, so `deletedPolicyRuntimeIDs` excludes it
    /// (pkg/daemon/daemon_policy_invalidate.go). The helper can, because a
    /// session this rule admitted binds the rule's counter handle and those
    /// sessions bind none (see `reresolve_session_policy_id`).
    pub(crate) fn first_policy_rule_id(&self) -> Option<&str> {
        let mut first = None;
        for rule in &self.rules {
            if rule.policy_id == 0 {
                if first.is_some() {
                    return None;
                }
                first = Some(rule.rule_id.as_str());
            }
        }
        first
    }
}

/// #15092: the configured zone pairs within the cold-path histogram's
/// assignable-slot budget, plus whether wildcard/global expansion had
/// more distinct pairs than the budget could hold.
///
/// `overflow` is true exactly when the distinct wildcard/global pairs
/// beyond the exact tier exceed the slots left after the exact tier
/// (capped at [`crate::afxdp::cold_path_hist::COLD_PATH_ASSIGNABLE_SLOTS`]).
/// The caller ORs it into `ColdPathSlotMap::overflow_active`: without it,
/// capping the input at 255 would make an over-capacity config
/// indistinguishable from an exactly-at-capacity one and the operator
/// starvation flag would never fire for the wildcard/global tier.
pub(crate) struct ConfiguredZonePairs {
    pub(crate) pairs: Vec<(u32, u32)>,
    pub(crate) overflow: bool,
}

impl PolicyState {
    /// #9526: whether this snapshot still contains the rule with stable id
    /// `rule_id`.
    pub(crate) fn has_rule_id(&self, rule_id: &str) -> bool {
        self.rules.iter().any(|rule| rule.rule_id == rule_id)
    }

    /// #1635/#3783: the set of concrete `(from_zone_id, to_zone_id)` pairs the
    /// configured policy can distinguish, used to build the cold-path
    /// histogram's direct slot map. The recording site
    /// (`poll_descriptor::lookup_slot`) keys on the CONCRETE ingress/egress
    /// zone-ids a packet traverses, so every concrete pair a configured policy
    /// can match MUST appear here or its first-packet latency sample is
    /// silently dropped on a slot-map miss.
    ///
    /// Two tiers, in slot-priority order:
    ///
    ///   1. EXACT `zone_pair_index` pairs (the historical set). Emitted FIRST
    ///      so a mixed config never starves an explicitly-named pair of its
    ///      slot behind a large wildcard expansion.
    ///   2. #3783 wildcard/global expansion — the concrete pairs implied by the
    ///      `from-zone any` / `to-zone any` / `from-zone any to-zone any`
    ///      tiers (#3090) and by `junos-global` rules (#3148), each constrained
    ///      by its scope and materialized against `concrete_zone_ids`. Without
    ///      this a catch-all-only deployment (`from-zone any to-zone <z>` /
    ///      `security policies global`) produced ZERO exact pairs, so the
    ///      histogram was dark for exactly the common vSRX catch-all design.
    ///
    /// Reserved sentinels (`junos-host` / `junos-global`, id
    /// `>= ZONE_ID_RESERVED_MIN`) and the id-0 unknown-zone are excluded on both
    /// tiers — they never form a transit zone-pair the histogram measures. The
    /// two tiers are each individually sorted and mutually disjoint, so slot
    /// assignment is deterministic (HA-symmetric — both nodes derive the
    /// identical slot map from the identical config). If the union exceeds the
    /// 255-slot capacity the surplus is dropped by `ColdPathSlotMap::build`
    /// (its `overflow_active` flag surfaces the starvation to operators) —
    /// exact pairs win because they are assigned first.
    ///
    /// Retained as the slot-budget view for small-config tests (every
    /// pre-#15092 test config fits in 255 pairs, so it equals the old
    /// unbounded set there); production builds the slot map via
    /// [`Self::configured_zone_pairs_bounded`] (#15092) for the
    /// `overflow` flag, which never materialises more than the budget.
    pub(crate) fn configured_zone_pairs(&self) -> Vec<(u32, u32)> {
        self.configured_zone_pairs_bounded(crate::afxdp::cold_path_hist::COLD_PATH_ASSIGNABLE_SLOTS)
            .pairs
    }

    /// #15092: bounded form of [`Self::configured_zone_pairs`]. Returns at
    /// most `limit` pairs — every exact pair first (slot priority), then
    /// wildcard/global pairs in ascending `(from, to)` order — and reports
    /// in `overflow` whether any distinct pair beyond the exact tier did
    /// not fit. `limit` is clamped to
    /// [`crate::afxdp::cold_path_hist::COLD_PATH_ASSIGNABLE_SLOTS`]: the
    /// histogram cannot assign more, so materialising more only stalls the
    /// snapshot build (at 8000 zones one both-any scope is 64M pairs).
    ///
    /// The wildcard/global tier is generated directly in ascending order
    /// without a materialised cross-product set: every scope contributes a
    /// sorted sub-stream of pairs (a `Zones` side contributes its concrete
    /// members sorted; `Any` contributes the concrete universe in order),
    /// the sub-streams are merged with dedup, and generation stops once
    /// `limit` output pairs are known plus one overflow probe. An
    /// `Any`x`Any` scope (both-any or an unscoped global) subsumes every
    /// other wildcard/global scope, so when one is present it is the only
    /// sub-stream needed. Pairs already in the exact tier are skipped
    /// without consuming budget (they are emitted by tier 1).
    pub(crate) fn configured_zone_pairs_bounded(&self, limit: usize) -> ConfiguredZonePairs {
        use std::collections::BTreeSet;

        // A concrete, addressable transit zone id: non-zero and outside the
        // reserved sentinel range.
        #[inline]
        fn is_concrete(id: u32) -> bool {
            id != 0 && id < ZONE_ID_RESERVED_MIN
        }

        let cap = crate::afxdp::cold_path_hist::COLD_PATH_ASSIGNABLE_SLOTS;
        let limit = limit.min(cap);

        // Tier 1: exact configured pairs (historical behavior).
        let exact: BTreeSet<(u32, u32)> = self
            .zone_pair_index
            .keys()
            .map(|&key| ((key >> 32) as u32, (key & 0xffff_ffff) as u32))
            .filter(|&(from, to)| is_concrete(from) && is_concrete(to))
            .collect();

        // The concrete-zone universe a wildcard `any` / unscoped-global side
        // can resolve to at runtime. `concrete_zone_ids` is sorted at parse
        // time; the filter preserves that order.
        let concrete: Vec<u32> = self
            .concrete_zone_ids
            .iter()
            .copied()
            .filter(|&z| is_concrete(z))
            .collect();

        // Tier 2 scopes as sorted (froms, tos) side lists. Each scope's pair
        // stream is its cross product in ascending (from, to) order. An
        // `Any` side borrows the concrete universe; a `Zones` side owns
        // its filtered, sorted members.
        enum Side<'a> {
            Universe(&'a [u32]),
            List(Vec<u32>),
        }
        impl Side<'_> {
            fn as_slice(&self) -> &[u32] {
                match self {
                    Side::Universe(s) => s,
                    Side::List(v) => v,
                }
            }
            fn is_empty(&self) -> bool {
                self.as_slice().is_empty()
            }
        }

        let scope_side = |scope: &GlobalZoneScope| -> Side<'_> {
            match scope {
                GlobalZoneScope::Any => Side::Universe(&concrete),
                GlobalZoneScope::Zones(zs) => {
                    let mut v: Vec<u32> = zs.iter().copied().filter(|&z| is_concrete(z)).collect();
                    v.sort_unstable();
                    v.dedup();
                    Side::List(v)
                }
            }
        };

        // One sorted sub-stream per wildcard/global scope.
        struct ScopeStream<'a> {
            froms: Side<'a>,
            tos: Side<'a>,
            fi: usize,
            ti: usize,
        }
        impl ScopeStream<'_> {
            fn peek(&self) -> Option<(u32, u32)> {
                let from = *self.froms.as_slice().get(self.fi)?;
                let to = *self.tos.as_slice().get(self.ti)?;
                Some((from, to))
            }
            fn advance(&mut self) {
                self.ti += 1;
                if self.ti >= self.tos.as_slice().len() {
                    self.ti = 0;
                    self.fi += 1;
                }
            }
        }

        let mut streams: Vec<ScopeStream<'_>> = Vec::new();
        let mut subsumes_all = false;

        // `from-zone any to-zone <Z>`: any concrete ingress zone -> Z.
        // Keys come from an FxHashMap (arbitrary order); sort for a
        // deterministic merge.
        let mut from_any_tos: Vec<u32> = self
            .from_any_index
            .keys()
            .copied()
            .filter(|&z| is_concrete(z))
            .collect();
        from_any_tos.sort_unstable();
        from_any_tos.dedup();
        for to_id in from_any_tos {
            streams.push(ScopeStream {
                froms: Side::Universe(&concrete),
                tos: Side::List(vec![to_id]),
                fi: 0,
                ti: 0,
            });
        }
        // `to-zone any from-zone <F>`: F -> any concrete egress zone.
        let mut to_any_froms: Vec<u32> = self
            .to_any_index
            .keys()
            .copied()
            .filter(|&z| is_concrete(z))
            .collect();
        to_any_froms.sort_unstable();
        to_any_froms.dedup();
        for from_id in to_any_froms {
            streams.push(ScopeStream {
                froms: Side::List(vec![from_id]),
                tos: Side::Universe(&concrete),
                fi: 0,
                ti: 0,
            });
        }
        // `from-zone any to-zone any` subsumes every other scope.
        if !self.both_any_indices.is_empty() {
            subsumes_all = true;
        }
        // `junos-global` rules, each scoped by its optional `match
        // from-zone` / `match to-zone` context (#3148/#4626).
        if !subsumes_all {
            for &idx in &self.global_indices {
                let rule = &self.rules[idx];
                if matches!(rule.global_from_zone, GlobalZoneScope::Any)
                    && matches!(rule.global_to_zone, GlobalZoneScope::Any)
                {
                    subsumes_all = true;
                    break;
                }
                let froms = scope_side(&rule.global_from_zone);
                let tos = scope_side(&rule.global_to_zone);
                if froms.is_empty() || tos.is_empty() {
                    continue;
                }
                streams.push(ScopeStream {
                    froms,
                    tos,
                    fi: 0,
                    ti: 0,
                });
            }
        }
        if subsumes_all {
            streams.clear();
            streams.push(ScopeStream {
                froms: Side::Universe(&concrete),
                tos: Side::Universe(&concrete),
                fi: 0,
                ti: 0,
            });
        }

        // K-way merge of the sorted sub-streams with dedup. Emits at most
        // `slots_left` wildcard pairs; one further distinct pair (skipping
        // exact-tier members, which consume no budget) proves overflow.
        // Cost is O((emitted + exact-skips) x streams): streams is bounded
        // by distinct wildcard keys + global rules, emitted by the budget.
        let slots_left = limit.saturating_sub(exact.len());
        let mut wildcard_pairs: Vec<(u32, u32)> =
            Vec::with_capacity(slots_left.min(concrete.len().saturating_mul(2)));
        let mut overflow = false;
        let mut last_emitted: Option<(u32, u32)> = None;
        loop {
            let mut best: Option<(u32, u32)> = None;
            for s in &streams {
                if let Some(p) = s.peek() {
                    best = Some(match best {
                        None => p,
                        Some(b) => b.min(p),
                    });
                }
            }
            let Some(pair) = best else { break };
            for s in &mut streams {
                while s.peek() == Some(pair) {
                    s.advance();
                }
            }
            if last_emitted == Some(pair) || exact.contains(&pair) {
                continue;
            }
            last_emitted = Some(pair);
            if wildcard_pairs.len() >= slots_left {
                overflow = true;
                break;
            }
            wildcard_pairs.push(pair);
        }

        // Exact pairs first (slot priority), then the additional
        // wildcard/global pairs. Both halves are sorted, so the whole
        // assignment is deterministic and HA-symmetric.
        let mut pairs: Vec<(u32, u32)> = Vec::with_capacity(exact.len() + wildcard_pairs.len());
        pairs.extend(exact.iter().copied());
        pairs.extend(wildcard_pairs);
        ConfiguredZonePairs { pairs, overflow }
    }
}

/// Legacy infallible wrapper used by unit tests with hand-built rules and a
/// matching zone table. It passes NO address books, so the book-ID integrity
/// errors cannot fire; but it CAN still panic on a rule-level integrity error
/// (an unknown action #3365, an unrepresentable address/application, or — since
/// #3402 — a zone name absent from `zone_name_to_id`). Tests that exercise those
/// rejection paths must call `parse_policy_state_with_counters` and match the
/// `Err`. Callers here are expected to pass only well-formed rules whose zones
/// resolve.
pub(crate) fn parse_policy_state(
    default_policy: &str,
    rules: &[PolicyRuleSnapshot],
    zone_name_to_id: &FxHashMap<String, u32>,
) -> PolicyState {
    let counter_store = PolicyCounterStore::default();
    parse_policy_state_with_counters(default_policy, rules, zone_name_to_id, &[], &counter_store)
        .expect("parse_policy_state: rules must be well-formed (no books; zones must resolve)")
}

/// #16831: functional-zone-aware variant of [`parse_policy_state`].
/// `functional_zone_ids` carries the ids of Junos functional zones
/// (`security zones functional-zone management`) in this snapshot; the
/// legacy entry point above delegates with an empty set so its callers
/// keep byte-identical pre-#16831 behavior.
pub(crate) fn parse_policy_state_with_functional(
    default_policy: &str,
    rules: &[PolicyRuleSnapshot],
    zone_name_to_id: &FxHashMap<String, u32>,
    functional_zone_ids: &FxHashSet<u32>,
) -> PolicyState {
    let counter_store = PolicyCounterStore::default();
    parse_policy_state_with_counters_and_functional(
        default_policy,
        rules,
        zone_name_to_id,
        &[],
        &counter_store,
        functional_zone_ids,
    )
    .expect("parse_policy_state_with_functional: rules must be well-formed (no books; zones must resolve)")
}

/// #16831: ids of the functional (host-only) zones in a snapshot's zone
/// list, under the SAME validity rules as
/// [`zone_name_to_id_from_snapshot`] (id 0, empty name, and reserved-range
/// ids are unaddressable and skipped). The Go control plane marks the
/// zone on the wire (`ZoneSnapshot.functional`); an old Go binary omits
/// the field and yields an empty set (pre-#16831 behavior).
pub(crate) fn functional_zone_ids_from_snapshot(zones: &[ZoneSnapshot]) -> FxHashSet<u32> {
    let mut set = FxHashSet::default();
    for zone in zones {
        if zone.id == 0 || zone.name.is_empty() || zone.id >= ZONE_ID_RESERVED_MIN {
            continue;
        }
        if zone.functional {
            set.insert(zone.id);
        }
    }
    set
}

/// #1606: fallible policy-state parser. Returns
/// `SnapshotIntegrityError` for duplicate/zero/unknown book IDs.
/// Callers MUST run this as a preflight before any side-effecting
/// snapshot mutation (see `server/handlers/snapshot.rs::apply`).
pub(crate) fn parse_policy_state_with_counters(
    default_policy: &str,
    rules: &[PolicyRuleSnapshot],
    zone_name_to_id: &FxHashMap<String, u32>,
    address_books: &[AddressBookSnapshot],
    counter_store: &PolicyCounterStore,
) -> Result<PolicyState, SnapshotIntegrityError> {
    parse_policy_state_with_counters_and_functional(
        default_policy,
        rules,
        zone_name_to_id,
        address_books,
        counter_store,
        &FxHashSet::default(),
    )
}

/// #16831: [`parse_policy_state_with_counters`] plus the functional
/// (host-only) zone ids of this snapshot. Functional ids are excluded
/// from the concrete zone universe and recorded on the state so transit
/// evaluation denies any pair naming one (see `functional_zone_ids`).
pub(crate) fn parse_policy_state_with_counters_and_functional(
    default_policy: &str,
    rules: &[PolicyRuleSnapshot],
    zone_name_to_id: &FxHashMap<String, u32>,
    address_books: &[AddressBookSnapshot],
    counter_store: &PolicyCounterStore,
    functional_zone_ids: &FxHashSet<u32>,
) -> Result<PolicyState, SnapshotIntegrityError> {
    #[cfg(test)]
    counter_store.parse_calls.fetch_add(1, Ordering::Relaxed);
    // #3365: an EMPTY default_policy is the legitimate `omitempty`/unspecified
    // wire state and decodes to the default-deny posture. A NON-EMPTY string
    // that is not permit/reject/deny is rejected (fail closed) rather than
    // silently collapsing to Deny.
    let default_action = if default_policy.is_empty() {
        PolicyAction::Deny
    } else {
        parse_action(default_policy).ok_or_else(|| SnapshotIntegrityError::UnknownPolicyAction {
            context: "default-policy".to_string(),
            action: default_policy.to_string(),
        })?
    };
    // #3713: preflight rule-identity uniqueness BEFORE allocating any per-rule
    // hit counter (`counter_store.rule_hit_counter`) or building a PolicyRule
    // entry. The Rust parser is the ONLY enforcement plane in the retired-eBPF
    // world; a corrupt / hand-built / mixed-version-HA-peer snapshot can carry
    // two rules that resolve to an identical stable `rule_id` (an identical
    // explicit wire rule_id, or an identical synthesized `from->to/name` key
    // from a duplicate policy name in a zone pair) or an identical positional
    // `policy_id`. Both alias the runtime identity: the rule_id is the
    // get-or-insert key for `rule_hit_counter` (two rules would SHARE one
    // `Arc<PolicyRuleCounter>` and collapse their totals onto one row), and the
    // policy_id is the RT_FLOW / SESSION_CLOSE / display join key AND the
    // last-writer-wins value in `rule_id_to_policy_id` (a duplicate lets an
    // existing session re-resolve to the WRONG policy). Rejecting the WHOLE
    // snapshot (this preflight is non-mutating, so the store keeps the previous
    // good state; a fresh boot keeps the default-deny PolicyState) mirrors
    // `DuplicateAddressBookId` and the #2124/#3261/#3367/#3711 fail-closed
    // family. Run FIRST so no transient counter is observed for a snapshot that
    // is then rejected (L14). The policy_id check (M01) excludes the reserved
    // implicit-default sentinel (`DEFAULT_POLICY_SENTINEL_ID`) and the
    // `omitempty` zero-value 0 (both the valid first-policy id AND the
    // "unspecified" value an older/pre-policy_id producer leaves on every rule);
    // see the per-value rationale at the check below.
    {
        let mut seen_rule_ids: FxHashSet<String> = FxHashSet::default();
        seen_rule_ids.reserve(rules.len());
        let mut seen_policy_ids: FxHashSet<u32> = FxHashSet::default();
        seen_policy_ids.reserve(rules.len());
        for snap in rules {
            let rule_id = stable_policy_rule_id(snap);
            if !seen_rule_ids.insert(rule_id.clone()) {
                return Err(SnapshotIntegrityError::DuplicateRuleId { rule_id });
            }
            // M01: only a real, ASSIGNED positional policy_id is checked for
            // uniqueness. Two values are excluded:
            //   - DEFAULT_POLICY_SENTINEL_ID (u32::MAX): the implicit default,
            //     never carried by a configured rule.
            //   - 0: the `omitempty` wire zero-value. It is simultaneously the
            //     valid FIRST-policy id AND the "unspecified" value a
            //     pre-policy_id (pre-#3056/#3057) producer or an older HA peer
            //     leaves on EVERY rule. Rejecting a duplicate 0 would fail-close
            //     a legitimate older-peer / hand-built snapshot that simply
            //     omits policy_id (all-zero) — an availability regression during
            //     a rolling upgrade, not the aliasing corruption this guards.
            // A genuine collision of two DISTINCT rules on a real assigned
            // (non-zero) positional policy_id is still caught: that is the
            // RT_FLOW / SESSION_CLOSE / display join-key aliasing M01 targets.
            if snap.policy_id != 0
                && snap.policy_id != DEFAULT_POLICY_SENTINEL_ID
                && !seen_policy_ids.insert(snap.policy_id)
            {
                return Err(SnapshotIntegrityError::DuplicatePolicyId {
                    policy_id: snap.policy_id,
                });
            }
        }
    }
    // #3783: capture the concrete (interface-assignable) zone-id universe from
    // the incoming snapshot's zone table so `configured_zone_pairs` can
    // materialize the concrete pairs that a wildcard/global-only policy will
    // actually match — otherwise those pairs get no cold-path histogram slot
    // and their first-packet latency samples are silently dropped. Reserved
    // sentinels (junos-host / junos-global, id >= ZONE_ID_RESERVED_MIN) and the
    // id-0 "unknown zone" are excluded — they never form a transit zone-pair.
    // #16831: functional (host-only) zones are excluded from the concrete
    // universe — traffic entering them does not match policies, so no
    // wildcard/global histogram pair may name one.
    let mut concrete_zone_ids: Vec<u32> = zone_name_to_id
        .values()
        .copied()
        .filter(|&id| is_transit_zone_id(id, functional_zone_ids))
        .collect();
    concrete_zone_ids.sort_unstable();
    concrete_zone_ids.dedup();

    let mut state = PolicyState {
        default_action,
        rules: Vec::with_capacity(rules.len()),
        zone_pair_index: FxHashMap::default(),
        exact_pair_deny_by_from: FxHashMap::default(),
        from_any_index: FxHashMap::default(),
        from_any_deny_indices: Vec::new(),
        to_any_index: FxHashMap::default(),
        both_any_indices: Vec::new(),
        global_indices: Vec::new(),
        // #3783: the concrete-zone universe backing the wildcard/global
        // histogram-slot expansion (computed above from `zone_name_to_id`).
        concrete_zone_ids,
        // #16831: functional (host-only) zone ids; transit evaluation
        // denies any pair naming one (see evaluate_policy_result_counted).
        functional_zone_ids: functional_zone_ids.clone(),
        books: Arc::new(Vec::with_capacity(address_books.len())),
        book_id_to_idx: FxHashMap::default(),
        // #3019: armed below if any rule names the `junos-host` self zone.
        has_junos_host_rules: false,
        has_scheduled_rules: false,
        has_dynamic_app_rules: false,
        has_policy_cos_overrides: false,
        dpi_enabled: false,
        scheduler_lease: Arc::new(SchedulerHeartbeatLease::default()),
        geo_table: crate::geoip::GeoTableHandle::new(),
        has_geo_rules: false,
        // #8618: armed in the same rule loop, same shape.
        icmp_type_constrained_permit: [false; 2],
        icmp_type_constrained_term: [false; 2],
        // #3363: persistent reserved counter for the implicit default-policy
        // verdict. Re-handed from the store under the reserved rule id so the
        // Arc instance is stable across snapshot rebuilds (an in-flight
        // default-permit session's bound counter keeps pointing at it).
        default_counter: counter_store.rule_hit_counter(DEFAULT_POLICY_COUNTER_RULE_ID),
        // #3534: set by the snapshot build site (build_forwarding_state_*) from
        // ConfigSnapshot.default_log_session_init/close. Not derived from the
        // policy rules, so the parser leaves them false here; the legacy
        // infallible test helper (parse_policy_state) therefore keeps them off.
        default_log_session_init: false,
        default_log_session_close: false,
        // #3395: populated after the rule loop below (the rules carry both the
        // stable rule_id and the positional policy_id).
        rule_id_to_policy_id: FxHashMap::default(),
        rule_id_to_index: FxHashMap::default(),
    };

    // #1606: build the dense book table first. Hard-fail on
    // integrity errors (id=0, duplicate ids).
    for snap in address_books {
        if snap.id == 0 {
            return Err(SnapshotIntegrityError::AddressBookIdZero);
        }
        if state.book_id_to_idx.contains_key(&snap.id) {
            return Err(SnapshotIntegrityError::DuplicateAddressBookId(snap.id));
        }
        // Parse v4 / v6 literals using the v3 factory: empty
        // collapses to MatchNone (NOT MatchAny). A v4-only book
        // gets entry.v6 = MatchNone, etc.
        //
        // #3711: fail the whole snapshot CLOSED on a malformed OR wrong-family
        // book prefix. The pre-fix builder used the family-agnostic
        // non-reporting parser, which (a) silently dropped an unparseable token
        // — an all-dropped family then collapsed to MatchNone via
        // `from_v3_literals`, so a book-backed `deny` matched nothing and fell
        // through to a later permit / default-permit (fail-OPEN, the v3 sibling
        // of #3367), and (b) routed a wrong-family token into the opposite
        // family's set (M02, contradicting the family-named wire contract).
        // `parse_book_prefix_into` enforces the declared family and reports
        // both failures. Checked in the book loop (before the rule loop) so the
        // whole preflight stays non-mutating and keeps the previous good state.
        let mut v4: Vec<PrefixV4> = Vec::with_capacity(snap.prefixes_v4.len());
        let mut v6: Vec<PrefixV6> = Vec::with_capacity(snap.prefixes_v6.len());
        for s in &snap.prefixes_v4 {
            if !parse_book_prefix_into(s, true, &mut v4, &mut v6) {
                return Err(SnapshotIntegrityError::UnrepresentableAddressBookPrefix {
                    book_id: snap.id,
                    book_name: snap.name.clone(),
                    family: "v4",
                    address: s.clone(),
                });
            }
        }
        for s in &snap.prefixes_v6 {
            if !parse_book_prefix_into(s, false, &mut v4, &mut v6) {
                return Err(SnapshotIntegrityError::UnrepresentableAddressBookPrefix {
                    book_id: snap.id,
                    book_name: snap.name.clone(),
                    family: "v6",
                    address: s.clone(),
                });
            }
        }
        // #15091: fallible factories — a book whose merged range
        // count exceeds the helper budget fails the whole snapshot
        // closed (typed error, previous good state retained)
        // instead of materialising an unbounded set.
        let entry = BookEntry {
            v4: PrefixSetV4::try_from_v3_literals(v4).map_err(|e| {
                SnapshotIntegrityError::AddressBookPrefixBudgetExceeded {
                    book_id: snap.id,
                    book_name: snap.name.clone(),
                    family: "v4",
                    ranges: e.ranges,
                    limit: e.limit,
                }
            })?,
            v6: PrefixSetV6::try_from_v3_literals(v6).map_err(|e| {
                SnapshotIntegrityError::AddressBookPrefixBudgetExceeded {
                    book_id: snap.id,
                    book_name: snap.name.clone(),
                    family: "v6",
                    ranges: e.ranges,
                    limit: e.limit,
                }
            })?,
        };
        let dense_idx = state.books.len() as u32;
        Arc::get_mut(&mut state.books)
            .expect("books Arc is uniquely owned during parse")
            .push(entry);
        state.book_id_to_idx.insert(snap.id, dense_idx);
    }

    for snap in rules {
        let source_is_v3_shaped =
            !snap.source_book_ids.is_empty() || !snap.source_literals.is_empty();
        let destination_is_v3_shaped =
            !snap.destination_book_ids.is_empty() || !snap.destination_literals.is_empty();

        // Build literal prefix sets per side using the appropriate
        // factory. #3367 (legacy path) / #3711 (v3 path): BOTH shapes report a
        // malformed literal (an unparseable token that is not `any` / a family
        // wildcard / the sentinel) so the rule can be failed closed below
        // instead of silently collapsing the side — MatchAny on the empty
        // legacy path (widening a deny), or MatchNone on the v3 path (letting a
        // deny fall through to default-permit).
        let mut legacy_malformed: Option<String> = None;
        let mut v3_malformed: Option<String> = None;
        let (mut source_literal_v4, mut source_literal_v6) = if source_is_v3_shaped {
            let (v4, v6, malformed) = parse_v3_literal_set(&snap.source_literals);
            if v3_malformed.is_none() {
                v3_malformed = malformed;
            }
            (v4, v6)
        } else {
            let (v4, v6, malformed) = parse_legacy_address_set(&snap.source_addresses);
            if legacy_malformed.is_none() {
                legacy_malformed = malformed;
            }
            (v4, v6)
        };
        let (mut destination_literal_v4, mut destination_literal_v6) = if destination_is_v3_shaped {
            let (v4, v6, malformed) = parse_v3_literal_set(&snap.destination_literals);
            if v3_malformed.is_none() {
                v3_malformed = malformed;
            }
            (v4, v6)
        } else {
            let (v4, v6, malformed) = parse_legacy_address_set(&snap.destination_addresses);
            if legacy_malformed.is_none() {
                legacy_malformed = malformed;
            }
            (v4, v6)
        };

        let rule_id = stable_policy_rule_id(snap);

        // #3261: reject the WHOLE snapshot if the rule carries the
        // unrepresentable-address sentinel (undefined book name, or a defined
        // book whose value is a non-literal dns-name/wildcard/range). Mirrors
        // the application-term `dropped_any` reject below. Without it the
        // address side would silently collapse to MatchNone and a
        // `deny <unrepresentable-address>` rule would fall through to a later
        // permit / default-permit (deny fail-open). Checked BEFORE book
        // resolution and the malformed-literal rejects below; the v3/legacy
        // literal parses above are non-mutating local scratch (#3729 review).
        //
        // #3367/#3711: checked BEFORE the malformed-literal rejects below — the
        // sentinel is the more specific cause (an undefined book / non-literal
        // value the Go gate already flagged), and it parses as malformed too on
        // the v3 path, so the sentinel diagnostic would otherwise be masked by
        // the generic unparseable-literal error.
        if rule_has_unrepresentable_address_sentinel(snap) {
            return Err(SnapshotIntegrityError::UnrepresentableAddress { rule_id });
        }

        // #3711: a malformed v3 address literal (an unparseable token on the
        // `source_literals`/`destination_literals` field that is not `any` / a
        // family wildcard / the sentinel) is a snapshot-integrity error. Without
        // this the side would silently drop the token and collapse to MatchNone
        // (the v3 factory), so a `deny <malformed>` rule would match nothing and
        // fall through to a later permit / default-permit (deny fail-OPEN).
        // Checked BEFORE book resolution so the preflight stays non-mutating.
        if let Some(address) = v3_malformed {
            return Err(SnapshotIntegrityError::UnrepresentableV3Address { rule_id, address });
        }

        // #3367: a malformed legacy address literal (an unparseable token on the
        // `source_addresses`/`destination_addresses` field that is not the
        // sentinel) is a snapshot-integrity error. Without this the side would
        // silently drop the token and collapse to MatchAny on the empty->match-any
        // legacy path, widening a deny rule. Checked BEFORE any book resolution so
        // the preflight stays non-mutating and keeps the previous good state.
        if let Some(address) = legacy_malformed {
            return Err(SnapshotIntegrityError::UnrepresentableLegacyAddress { rule_id, address });
        }

        // Resolve book IDs to dense indices. Sort + dedup + hard
        // fail on unknown.
        let mut source_book_idxs =
            resolve_book_idxs(&state.book_id_to_idx, &snap.source_book_ids, &rule_id)?;
        let mut destination_book_idxs =
            resolve_book_idxs(&state.book_id_to_idx, &snap.destination_book_ids, &rule_id)?;
        let mut dns_unavailable_source = false;
        let mut dns_unavailable_destination = false;
        let mut dns_quarantine_terms = 0;
        for term in &snap.application_terms {
            match dns_unavailable_quarantine_side(term) {
                Some(DnsUnavailableQuarantineSide::Source) => {
                    dns_unavailable_source = true;
                    dns_quarantine_terms += 1;
                }
                Some(DnsUnavailableQuarantineSide::Destination) => {
                    dns_unavailable_destination = true;
                    dns_quarantine_terms += 1;
                }
                None => {}
            }
        }
        let dns_unavailable_quarantine =
            dns_unavailable_source || dns_unavailable_destination;
        if dns_unavailable_source {
            // #17722: neutralize only the unavailable source side, including
            // its exclusion and book references. Preserve destination matches.
            source_literal_v4 = PrefixSetV4::MatchAny;
            source_literal_v6 = PrefixSetV6::MatchAny;
            source_book_idxs.clear();
        }
        if dns_unavailable_destination {
            // A DNS-unavailable destination side is symmetric; the source side
            // remains constrained unless it carries its own marker.
            destination_literal_v4 = PrefixSetV4::MatchAny;
            destination_literal_v6 = PrefixSetV6::MatchAny;
            destination_book_idxs.clear();
        }

        // Precompute match-any flags. True iff EITHER the literal
        // set OR any cited book's v4/v6 is MatchAny.
        let source_v4_match_any = source_literal_v4.is_match_any()
            || source_book_idxs
                .iter()
                .any(|&i| state.books[i as usize].v4.is_match_any());
        let source_v6_match_any = source_literal_v6.is_match_any()
            || source_book_idxs
                .iter()
                .any(|&i| state.books[i as usize].v6.is_match_any());
        let destination_v4_match_any = destination_literal_v4.is_match_any()
            || destination_book_idxs
                .iter()
                .any(|&i| state.books[i as usize].v4.is_match_any());
        let destination_v6_match_any = destination_literal_v6.is_match_any()
            || destination_book_idxs
                .iter()
                .any(|&i| state.books[i as usize].v6.is_match_any());

        // #2008 fail-open hardening: a side's family set is "empty"
        // (matches nothing) iff it is not match-any, its literal is
        // MatchNone, and every cited book's family set is MatchNone.
        // This is the structural complement used to fail-CLOSED an
        // empty *_excluded set (see try_match_rule) instead of
        // inverting it into match-all.
        let source_v4_empty = !source_v4_match_any
            && source_literal_v4.is_match_none()
            && source_book_idxs
                .iter()
                .all(|&i| state.books[i as usize].v4.is_match_none());
        let source_v6_empty = !source_v6_match_any
            && source_literal_v6.is_match_none()
            && source_book_idxs
                .iter()
                .all(|&i| state.books[i as usize].v6.is_match_none());
        let destination_v4_empty = !destination_v4_match_any
            && destination_literal_v4.is_match_none()
            && destination_book_idxs
                .iter()
                .all(|&i| state.books[i as usize].v4.is_match_none());
        let destination_v6_empty = !destination_v6_match_any
            && destination_literal_v6.is_match_none()
            && destination_book_idxs
                .iter()
                .all(|&i| state.books[i as usize].v6.is_match_none());

        // Pre-declare applications + compiled_apps as locals so the
        // struct literal can name every field explicitly — this
        // drops the `..PolicyRule::default()` tail entirely and
        // forces a compile error on any future field addition until
        // the constructor is updated, eliminating the silent-zero-
        // default hazard (originally raised by AGY r2 D on #1632).
        // #2124: parse the application terms and FAIL CLOSED if a rule cites
        // application terms and ANY of them is unrepresentable (unparseable
        // protocol or port). Dropping a term silently is the security fail-open
        // this fixes: an all-dropped rule would collapse to match-any (a permit
        // over-matching), and a PARTIALLY-dropped rule would NARROW the match —
        // for a deny rule that narrowing lets traffic the deny meant to block
        // fall through to a later permit / default-permit. Rejecting on
        // `dropped_any` (not just all-dropped) is action-agnostic for permit
        // and deny alike. The Go capability gate rejects any unrepresentable
        // term before publish (and emits a `__unsupported__` sentinel for the
        // failed-expansion case), so a normal Go snapshot never trips this; it
        // is the backstop for that sentinel and for any corrupt/non-Go
        // snapshot. Genuinely-empty terms (`application any`) drop nothing, so
        // `dropped_any == false` and the rule stays match-any.
        let parsed = parse_applications(&snap.application_terms, dns_quarantine_terms);
        if parsed.dropped_any {
            return Err(SnapshotIntegrityError::UnrepresentableApplicationProtocol {
                rule_id: rule_id.clone(),
            });
        }
        // #3712: fail the whole snapshot closed when an application term carries a
        // semantically-invalid ICMP field combination (icmp-code without
        // icmp-type → match-all-ICMP fail-open; icmp-type/code on a non-ICMP
        // protocol → never-match, letting a deny fall through to default-permit).
        // The Go strict commit gate (#3348) is the primary defense; this is the
        // helper-boundary backstop for the lenient / peer-sync / corrupt-snapshot
        // path, consistent with the #2124/#3367/#3711 fail-closed family.
        if let Some((application, reason)) = parsed.invalid_icmp {
            return Err(SnapshotIntegrityError::InvalidApplicationIcmpFields {
                rule_id: rule_id.clone(),
                application,
                reason,
            });
        }
        // #14312: fail the whole snapshot closed when an application term
        // carries a port on a non-port-bearing protocol (ports on an
        // ICMP-typed term are silently dropped → broadened permit; ports
        // on GRE/ESP/OSPF/SCTP/... never match → deny falls through). The
        // Go strict gate (#3373) and expansion drop detector (#9525) are
        // the primary defenses; this is the helper-boundary backstop for
        // the lenient / peer-sync / corrupt-snapshot path, consistent
        // with the #3712 backstop above and #3723 on the filter side.
        // Checked after `invalid_icmp` so a term violating both surfaces
        // the earlier #3712 diagnostic first.
        if let Some((application, reason, protocol)) = parsed.invalid_port_protocol {
            return Err(SnapshotIntegrityError::InvalidApplicationPortProtocol {
                rule_id: rule_id.clone(),
                application,
                reason,
                protocol,
            });
        }
        let applications = parsed.matches;
        let compiled_apps = CompiledApplications::from_matches(&applications);
        // #3365: validate the configured action before the DNS marker can
        // override it to Deny. Unknown/empty actions remain whole-snapshot
        // errors rather than silently taking a fail-closed default.
        let mut action = parse_action(&snap.action).ok_or_else(|| {
            SnapshotIntegrityError::UnknownPolicyAction {
                context: format!("rule {:?}", rule_id),
                action: snap.action.clone(),
            }
        })?;
        if dns_unavailable_quarantine {
            action = PolicyAction::Deny;
        }

        let geo = crate::policy_geo::PolicyGeoMatch::from_snapshot(&rule_id, snap)?;
        if geo.enabled {
            state.has_geo_rules = true;
        }

        let rule = PolicyRule {
            rule_id: rule_id.clone(),
            policy_id: snap.policy_id,
            from_zone: snap.from_zone.clone(),
            to_zone: snap.to_zone.clone(),
            // #3148/#4626 M03: resolve the optional global-policy zone SCOPE
            // SET. The effective list prefers the plural match_*_zones wire
            // field and falls back to the singular match_*_zone (rolling-upgrade
            // safety). Empty → Any (all zones). Inert for non-global rules (both
            // empty). #3402: an unresolvable element fails the whole snapshot
            // closed.
            global_from_zone: build_global_zone_scope(
                zone_name_to_id,
                &effective_match_zones(&snap.match_from_zones, &snap.match_from_zone),
                &rule_id,
            )?,
            global_to_zone: build_global_zone_scope(
                zone_name_to_id,
                &effective_match_zones(&snap.match_to_zones, &snap.match_to_zone),
                &rule_id,
            )?,
            scheduler_name: snap.scheduler_name.clone(),
            inactive: snap.inactive,
            source_literal_v4,
            source_literal_v6,
            destination_literal_v4,
            destination_literal_v6,
            source_book_idxs,
            destination_book_idxs,
            source_v4_match_any,
            source_v6_match_any,
            destination_v4_match_any,
            destination_v6_match_any,
            source_excluded: snap.source_address_excluded && !dns_unavailable_source,
            destination_excluded: snap.destination_address_excluded
                && !dns_unavailable_destination,
            source_v4_empty,
            source_v6_empty,
            destination_v4_empty,
            destination_v6_empty,
            geo,
            applications,
            compiled_apps,
            action,
            // #2508: carry the per-policy SYSLOG log selection.
            log_session_init: snap.log_session_init,
            log_session_close: snap.log_session_close,
            dynamic_applications: snap.dynamic_applications.clone(),
            application_categories: snap.application_categories.clone(),
            compiled_dpi: crate::policy_dpi::CompiledDynamicAppMatch::default(),
            cos_forwarding_class: if snap.cos_forwarding_class.is_empty() {
                None
            } else {
                Some(snap.cos_forwarding_class.clone())
            },
            pbr_routing_instance: if snap.pbr_routing_instance.is_empty() {
                None
            } else {
                Some(snap.pbr_routing_instance.clone())
            },
            hit_counter: counter_store.rule_hit_counter(&rule_id),
        };
        let idx = state.rules.len();
        state.has_dynamic_app_rules |= rule.has_dynamic_app_match();
        state.has_policy_cos_overrides |= rule.cos_forwarding_class.is_some();
        // #9570: a rule is GLOBAL only when BOTH structural sides carry the
        // `junos-global` sentinel, which is the only shape the Go builder emits
        // for a `security policies global` rule (walkPolicyRuleSlots). This was
        // `||`, so a HALF-sentinel rule (a leniently-loaded zone-pair stanza
        // `from-zone junos-global to-zone trust`, or its to-side mirror) was
        // indexed into the global tier with an `Any` scope and enforced for
        // EVERY zone pair, while the Go #9410 mirror, which already used `&&`,
        // reported the snapshot refused. A half-sentinel rule now takes the
        // zone-pair arm below, where `junos-global` resolves to no zone and the
        // snapshot fails closed with `UnresolvableZoneReference` (#3402), the
        // verdict the Go mirror already reported. The BOTH-sided zone-pair
        // spelling is wire-identical to a real global rule and cannot be told
        // apart here; the Go snapshot builder poisons it instead
        // (pkg/dataplane/userspace/policies_reject_global_sentinel_9570.go).
        let is_global = rule.from_zone == "junos-global" && rule.to_zone == "junos-global";
        state.has_scheduled_rules |= !rule.scheduler_name.is_empty();
        state.rules.push(rule);

        // #3019: arm the LocalDelivery junos-host policy gate iff a rule
        // actually names the reserved self zone on either side.
        //
        // #3639/#4626: a GLOBAL policy carries its junos-host context out-of-band
        // in the `match to-zone` SCOPE (its structural `to_zone` stays
        // "junos-global"), so a `global policy ... match to-zone junos-host` must
        // ALSO arm the gate — otherwise `evaluate_junos_host_policy_l3_aware`
        // short-circuits on `!has_junos_host_rules` and the global-tier host
        // consult below never runs. Read the gate from the RESOLVED
        // `global_to_zone` (`is_host_scope()`), NOT the raw singular
        // `snap.match_to_zone`: the scope build above PREFERS the plural
        // `match_to_zones`, so a plural-only snapshot (`match_to_zones =
        // ["junos-host"]`, empty singular) resolves to a host scope but the
        // singular field is empty — arming off the singular there would silently
        // fail the host-inbound global OPEN. `is_host_scope()` is Any-false, so a
        // plain zone-pair rule (empty scope → Any) can never fire it.
        if snap.from_zone == JUNOS_HOST_ZONE_NAME
            || snap.to_zone == JUNOS_HOST_ZONE_NAME
            || state.rules[idx].global_to_zone.is_host_scope()
        {
            state.has_junos_host_rules = true;
        }

        // #8618: the permit-only gate is used by frame-independent
        // revalidation; a type-blind skipped PERMIT can create a false DENY.
        // #11064: the owner/foreign session-hit path separately needs to know
        // about constrained DENYs too, because it evaluates this packet with
        // its actual ICMP type/code. (#11070: the PERMIT-only question — "could
        // a type-constrained term have ADMITTED a flow a type-blind eval
        // denies" — is answered by icmp_type_constrained_permit below; the
        // wider _term arm is correct for both consumers.)
        // #12860: the packet-scoped session-hit gate must cover every rule
        // that can be eligible under either a fresh or expired scheduler
        // lease. An inactive scheduled DENY/REJECT is skipped while fresh,
        // but becomes eligible when the lease expires; inactive PERMITs do
        // not (expired scheduled permits are skipped fail-closed).
        let scheduler_may_enable_deny = !state.rules[idx].scheduler_name.is_empty()
            && matches!(
                state.rules[idx].action,
                PolicyAction::Deny | PolicyAction::Reject
            );
        if !state.rules[idx].inactive || scheduler_may_enable_deny {
            for (slot, proto) in [PROTO_ICMP, PROTO_ICMPV6].into_iter().enumerate() {
                if state.rules[idx]
                    .compiled_apps
                    .has_icmp_type_constrained_term(proto)
                {
                    state.icmp_type_constrained_term[slot] = true;
                    if !state.rules[idx].inactive
                        && matches!(state.rules[idx].action, PolicyAction::Permit)
                    {
                        state.icmp_type_constrained_permit[slot] = true;
                    }
                }
            }
        }

        if is_global {
            state.global_indices.push(idx);
        } else {
            // #3090: classify the rule by its wildcard-zone shape. A from-zone
            // / to-zone literal `any` is the Junos wildcard; it is routed to a
            // dedicated index list so `evaluate_policy_result_with_icmp` can
            // consult it in most-specific-first precedence without an N×N
            // expansion. A concrete zone can never be named `any` (the Go
            // strict validator rejects such a zone definition), so the literal
            // is unambiguously the wildcard. `junos-global` is already handled
            // above; `junos-host` resolves to its reserved id via
            // `resolve_policy_zone_id`.
            let from_any = snap.from_zone == "any";
            let to_any = snap.to_zone == "any";
            match (from_any, to_any) {
                (true, true) => {
                    state.both_any_indices.push(idx);
                }
                (true, false) => match resolve_policy_zone_id(zone_name_to_id, &snap.to_zone) {
                    Some(to_id) => {
                        state.from_any_index.entry(to_id).or_default().push(idx);
                        // #19239: also index transit DENY/REJECT `from-zone
                        // any to-zone <z>` rules in config order for the
                        // NoRoute single-wildcard tier merge. Permits,
                        // `junos-host`, and functional zones stay excluded.
                        if is_transit_zone_id(to_id, functional_zone_ids)
                            && matches!(
                                state.rules[idx].action,
                                PolicyAction::Deny | PolicyAction::Reject
                            )
                        {
                            state.from_any_deny_indices.push(idx);
                        }
                    }
                    // #3402: an unresolvable to-zone fails the whole snapshot
                    // closed (was a stderr-only "rule kept, but not indexed"
                    // drop → silent fall-through to default-policy).
                    None => {
                        return Err(SnapshotIntegrityError::UnresolvableZoneReference {
                            rule_id: rule_id.clone(),
                            zone: snap.to_zone.clone(),
                        });
                    }
                },
                (false, true) => match resolve_policy_zone_id(zone_name_to_id, &snap.from_zone) {
                    Some(from_id) => {
                        state.to_any_index.entry(from_id).or_default().push(idx);
                    }
                    // #3402: an unresolvable from-zone fails closed (see above).
                    None => {
                        return Err(SnapshotIntegrityError::UnresolvableZoneReference {
                            rule_id: rule_id.clone(),
                            zone: snap.from_zone.clone(),
                        });
                    }
                },
                (false, false) => {
                    match (
                        resolve_policy_zone_id(zone_name_to_id, &snap.from_zone),
                        resolve_policy_zone_id(zone_name_to_id, &snap.to_zone),
                    ) {
                        (Some(from_id), Some(to_id)) => {
                            let key = zone_pair_key(from_id, to_id);
                            state.zone_pair_index.entry(key).or_default().push(idx);
                            // #16021 fold / #19239: also index transit
                            // DENY/REJECT pairs by from-zone for the NoRoute
                            // deny-only adjudication. Host-scoped (`junos-host`)
                            // and functional zones are never NoRoute transit.
                            if is_transit_zone_id(to_id, functional_zone_ids)
                                && matches!(
                                    state.rules[idx].action,
                                    PolicyAction::Deny | PolicyAction::Reject
                                )
                            {
                                state
                                    .exact_pair_deny_by_from
                                    .entry(from_id)
                                    .or_default()
                                    .push(idx);
                            }
                        }
                        // #3402: either side unresolvable → fail closed. Report
                        // the from-zone first (matches the Go strict gate order
                        // in validatePolicyZoneReferencesStrict).
                        (None, _) => {
                            return Err(SnapshotIntegrityError::UnresolvableZoneReference {
                                rule_id: rule_id.clone(),
                                zone: snap.from_zone.clone(),
                            });
                        }
                        (_, None) => {
                            return Err(SnapshotIntegrityError::UnresolvableZoneReference {
                                rule_id: rule_id.clone(),
                                zone: snap.to_zone.clone(),
                            });
                        }
                    }
                }
            }
        }
    }

    // #3395: build the O(1) `rule_id → current positional policy_id` map once
    // per snapshot. Each rule carries BOTH its stable `rule_id` and its
    // positional `policy_id` (#3056), so re-resolution at the live-row refresh
    // and the RT_FLOW SESSION_CLOSE emit is a single hash lookup per session
    // (never an O(sessions × rules) scan). The implicit default policy maps to
    // its reserved sentinel so a bound default-PERMIT session (#3363) re-resolves
    // stably to `default-policy` instead of falling into the deleted-rule arm.
    state.rule_id_to_policy_id.reserve(state.rules.len() + 1);
    for rule in &state.rules {
        state
            .rule_id_to_policy_id
            .insert(rule.rule_id.clone(), rule.policy_id);
    }
    state.rule_id_to_index.reserve(state.rules.len());
    for (index, rule) in state.rules.iter().enumerate() {
        state.rule_id_to_index.insert(rule.rule_id.clone(), index);
    }
    state.rule_id_to_policy_id.insert(
        DEFAULT_POLICY_COUNTER_RULE_ID.to_string(),
        DEFAULT_POLICY_SENTINEL_ID,
    );

    Ok(state)
}

/// #17114: single classification for every policy address token, mirroring
/// the Go single source `PolicyAddressWildcardFamilies`
/// (`pkg/config/policy_address_keyword_literal_9574.go`): `any` covers both
/// families, `any-ipv4`/`any4` IPv4 only, `any-ipv6`/`any6` IPv6 only. Every
/// Rust surface (legacy set, v3 literal set, address-book prefix) MUST ask
/// this classifier so a keyword cannot be recognised on one surface and not
/// another. The shapes differ only in empty-set semantics and, for the book,
/// in the declared-family check — parameters of the set builder / caller,
/// not of token classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddrToken {
    Any,
    AnyV4,
    AnyV6,
    Prefix(IpNet),
    Malformed,
}

/// Classify one address token. `""` and any non-keyword token that is
/// neither an IP/CIDR nor a bare IP are `Malformed`; callers fail the
/// snapshot closed on it (#3367/#3711/#13702).
fn classify_addr_token(tok: &str) -> AddrToken {
    match tok {
        "any" => AddrToken::Any,
        "any4" | "any-ipv4" => AddrToken::AnyV4,
        "any6" | "any-ipv6" => AddrToken::AnyV6,
        "" => AddrToken::Malformed,
        s => match s.parse::<IpNet>() {
            Ok(net) => AddrToken::Prefix(net),
            Err(_) => {
                if let Ok(ip) = s.parse::<Ipv4Addr>() {
                    AddrToken::Prefix(IpNet::V4(
                        ipnet::Ipv4Net::new(ip, 32).expect("v4 /32"),
                    ))
                } else if let Ok(ip) = s.parse::<Ipv6Addr>() {
                    AddrToken::Prefix(IpNet::V6(
                        ipnet::Ipv6Net::new(ip, 128).expect("v6 /128"),
                    ))
                } else {
                    AddrToken::Malformed
                }
            }
        },
    }
}

/// #17114: what an empty (no-prefix, no-wildcard) token list collapses to.
/// Legacy sides keep "empty = no constraint = MatchAny"; v3 sides use
/// "empty = MatchNone" (#1606).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyMeans {
    MatchAny,
    MatchNone,
}

/// #17114: build one literal side from its tokens via `classify_addr_token`.
/// Returns the per-family sets plus the FIRST malformed token (`Some("")`
/// for an empty element), on which the caller fails the snapshot closed.
///
/// A bare `any` is match-all for both families regardless of accompanying
/// literals (#3947). A family-scoped wildcard (`any4`/`any-ipv4`,
/// `any6`/`any-ipv6`) is match-all for its family and, under
/// `EmptyMeans::MatchAny`, MatchNone for the unnamed opposite family
/// (#2008 H11) instead of leaking via the legacy empty->MatchAny rule.
fn build_literal_side(
    tokens: &[String],
    empty: EmptyMeans,
) -> (PrefixSetV4, PrefixSetV6, Option<String>) {
    let mut any_v4 = false;
    let mut any_v6 = false;
    let mut v4: Vec<PrefixV4> = Vec::new();
    let mut v6: Vec<PrefixV6> = Vec::new();
    let mut malformed: Option<String> = None;
    for tok in tokens {
        match classify_addr_token(tok) {
            AddrToken::Any => {
                any_v4 = true;
                any_v6 = true;
            }
            AddrToken::AnyV4 => any_v4 = true,
            AddrToken::AnyV6 => any_v6 = true,
            AddrToken::Prefix(IpNet::V4(net)) => v4.push(PrefixV4::from_net(net)),
            AddrToken::Prefix(IpNet::V6(net)) => v6.push(PrefixV6::from_net(net)),
            AddrToken::Malformed => {
                if malformed.is_none() {
                    malformed = Some(tok.clone());
                }
            }
        }
    }
    let any_family_scoped = any_v4 || any_v6;
    let v4_set = if any_v4 {
        PrefixSetV4::MatchAny
    } else if any_family_scoped || empty == EmptyMeans::MatchNone {
        PrefixSetV4::from_v3_literals(v4)
    } else {
        PrefixSetV4::from_prefixes(v4)
    };
    let v6_set = if any_v6 {
        PrefixSetV6::MatchAny
    } else if any_family_scoped || empty == EmptyMeans::MatchNone {
        PrefixSetV6::from_v3_literals(v6)
    } else {
        PrefixSetV6::from_prefixes(v6)
    };
    (v4_set, v6_set, malformed)
}

/// #2008 H11: parse the legacy (non-v3-shaped) `source_addresses` /
/// `destination_addresses` field. Empty input = MatchAny; a family-scoped
/// wildcard excludes the unnamed opposite family. #3367/#3947/#13702:
/// malformed tokens are reported so the caller fails the snapshot closed.
fn parse_legacy_address_set(addresses: &[String]) -> (PrefixSetV4, PrefixSetV6, Option<String>) {
    build_literal_side(addresses, EmptyMeans::MatchAny)
}

/// #1606: parse the v3 `source_literals` / `destination_literals` field.
/// Empty input = MatchNone. #3711/#13702: malformed tokens are reported so
/// the caller fails the snapshot closed. The `__unsupported_address__`
/// sentinel is caught earlier.
fn parse_v3_literal_set(literals: &[String]) -> (PrefixSetV4, PrefixSetV6, Option<String>) {
    build_literal_side(literals, EmptyMeans::MatchNone)
}

/// #3711: parse an address-book prefix token that MUST belong to the declared
/// family (`expect_v4` selects the `prefixes_v4` vs `prefixes_v6` array).
/// Returns `true` iff the token is a same-family wildcard or a prefix of the
/// EXPECTED family; `false` if it is empty, malformed, family-ambiguous
/// (bare `any`), a wrong-family wildcard, OR belongs to the WRONG family
/// (M02). The book builder fails the whole snapshot CLOSED on `false`. The
/// Go side emits only concrete family-split CIDRs, so an empty token or bare
/// `any` is a wire-contract violation.
fn parse_book_prefix_into(
    prefix: &str,
    expect_v4: bool,
    out_v4: &mut Vec<PrefixV4>,
    out_v6: &mut Vec<PrefixV6>,
) -> bool {
    match classify_addr_token(prefix) {
        // #2008 H11: family-scoped wildcards expand to the concrete
        // all-addresses prefix of their family, only in the matching array.
        AddrToken::AnyV4 if expect_v4 => {
            out_v4.push(PrefixV4::from_net(
                ipnet::Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 0).expect("v4 /0"),
            ));
            true
        }
        AddrToken::AnyV6 if !expect_v4 => {
            out_v6.push(PrefixV6::from_net(
                ipnet::Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 0).expect("v6 /0"),
            ));
            true
        }
        AddrToken::Prefix(IpNet::V4(net)) if expect_v4 => {
            out_v4.push(PrefixV4::from_net(net));
            true
        }
        AddrToken::Prefix(IpNet::V6(net)) if !expect_v4 => {
            out_v6.push(PrefixV6::from_net(net));
            true
        }
        _ => false,
    }
}

fn resolve_book_idxs(
    book_id_to_idx: &FxHashMap<u32, u32>,
    ids: &[u32],
    rule_id: &str,
) -> Result<SmallVec<[u32; 8]>, SnapshotIntegrityError> {
    let mut sorted = ids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut out: SmallVec<[u32; 8]> = SmallVec::new();
    for id in sorted {
        let Some(&idx) = book_id_to_idx.get(&id) else {
            return Err(SnapshotIntegrityError::UnknownAddressBookId {
                rule_id: rule_id.to_string(),
                book_id: id,
            });
        };
        out.push(idx);
    }
    Ok(out)
}

pub(crate) fn evaluate_policy(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
) -> PolicyAction {
    evaluate_policy_result_with_len(
        state, from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port, 0,
    )
    .action
}

#[inline]
fn policy_scheduler_now_ns(state: &PolicyState) -> u64 {
    if state.has_scheduled_rules {
        crate::afxdp::monotonic_nanos()
    } else {
        0
    }
}
pub(crate) fn evaluate_policy_with_len(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_len: u64,
) -> PolicyAction {
    evaluate_policy_result_with_len(
        state, from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port, packet_len,
    )
    .action
}

/// Back-compat entry point with no ICMP type/code awareness (#3020): delegates
/// to [`evaluate_policy_result_with_icmp`] with `packet_icmp = None`, so an
/// icmp-type-constrained application term (for example, junos-icmp-ping) does
/// not match (fail closed) when the caller has no type/code. Non-ICMP flows are
/// unaffected.
pub(crate) fn evaluate_policy_result_with_len(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_len: u64,
) -> PolicyEvaluationResult {
    evaluate_policy_result_with_icmp(
        state, from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port, None, packet_len,
    )
}

/// #9385: whether a policy evaluation may BUMP the per-rule and
/// implicit-default hit counters it walks past.
///
/// The filter engine already carries this distinction as `NonRoutingCountPolicy`
/// (#2620/#7212) and the rationale transfers verbatim: a re-derivation on the
/// ESTABLISHED-session path is not a new arrival at the policy — it was counted
/// when the flow was admitted — so counting it again inflates
/// `show security policies hit-count` by up to one packet per live session per
/// config generation, and hit-count is exactly what an operator watches to
/// confirm a narrowing took effect.
///
/// An exhaustive `match` rather than a bare `bool`: a third variant added later
/// has to classify itself instead of inheriting whichever answer a negated
/// comparison happened to give it. That is the failure
/// `NonRoutingCountPolicy::counting` records for its own third variant.
/// #16129: by-value query for one policy evaluation. All fields are `Copy`
/// scalars / `IpAddr` (no cloned keys, no allocation) so the packet path pays
/// no copy beyond the registers it already held; the mode fields select the
/// counted / L3-aware / unresolved-egress behaviour previously threaded as
/// loose bools + a hit-count enum. Thin wrappers below remain the permanent
/// public constructors — they build this struct and delegate to
/// `evaluate_policy_query`, so existing callers and the query path cannot
/// diverge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PolicyQuery {
    pub(crate) from_id: u32,
    pub(crate) to_id: u32,
    pub(crate) src_ip: IpAddr,
    pub(crate) dst_ip: IpAddr,
    pub(crate) protocol: u8,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) packet_icmp: Option<(u8, u8)>,
    pub(crate) packet_len: u64,
    pub(crate) l4_present: bool,
    pub(crate) hit_count: PolicyHitCount,
    pub(crate) egress_resolved: bool,
    pub(crate) now_ns: u64,
}

impl PolicyQuery {
    /// Counted, L4-present, resolved-egress evaluation at `now_ns` — the
    /// `evaluate_policy_result_with_icmp_at` mode.
    pub(crate) fn counted_at(
        from_id: u32, to_id: u32, src_ip: IpAddr, dst_ip: IpAddr, protocol: u8,
        src_port: u16, dst_port: u16, packet_icmp: Option<(u8, u8)>,
        packet_len: u64, now_ns: u64,
    ) -> Self {
        Self {
            from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port,
            packet_icmp, packet_len, l4_present: true,
            hit_count: PolicyHitCount::Count, egress_resolved: true, now_ns,
        }
    }

    /// Counted, L3-aware evaluation at `now_ns` — the
    /// `evaluate_policy_result_l3_aware_at` mode.
    pub(crate) fn l3_aware_at(
        from_id: u32, to_id: u32, src_ip: IpAddr, dst_ip: IpAddr, protocol: u8,
        src_port: u16, dst_port: u16, packet_icmp: Option<(u8, u8)>,
        packet_len: u64, l4_present: bool, now_ns: u64,
    ) -> Self {
        Self {
            from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port,
            packet_icmp, packet_len, l4_present,
            hit_count: PolicyHitCount::Count, egress_resolved: true, now_ns,
        }
    }

    /// Counted, L3-aware, unresolved-egress evaluation at `now_ns` — the
    /// `evaluate_policy_result_l3_aware_unresolved_egress_at` mode.
    pub(crate) fn l3_aware_unresolved_egress_at(
        from_id: u32, to_id: u32, src_ip: IpAddr, dst_ip: IpAddr, protocol: u8,
        src_port: u16, dst_port: u16, packet_icmp: Option<(u8, u8)>,
        packet_len: u64, l4_present: bool, now_ns: u64,
    ) -> Self {
        Self {
            from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port,
            packet_icmp, packet_len, l4_present,
            hit_count: PolicyHitCount::Count, egress_resolved: false, now_ns,
        }
    }

    /// Side-effect-free evaluation at `now_ns` — the
    /// `evaluate_policy_result_without_counting_at` mode. `packet_len` is
    /// forced to 0, matching that wrapper: bytes are meaningless when
    /// nothing is counted.
    pub(crate) fn without_counting_at(
        from_id: u32, to_id: u32, src_ip: IpAddr, dst_ip: IpAddr, protocol: u8,
        src_port: u16, dst_port: u16, packet_icmp: Option<(u8, u8)>, now_ns: u64,
    ) -> Self {
        Self {
            from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port,
            packet_icmp, packet_len: 0, l4_present: true,
            hit_count: PolicyHitCount::Never, egress_resolved: true, now_ns,
        }
    }
}

/// #16129: evaluate one [`PolicyQuery`] against `state`.
pub(crate) fn evaluate_policy_query(
    state: &PolicyState,
    query: &PolicyQuery,
) -> PolicyEvaluationResult {
    evaluate_policy_result_counted(
        state,
        query.from_id,
        query.to_id,
        query.src_ip,
        query.dst_ip,
        query.protocol,
        query.src_port,
        query.dst_port,
        query.packet_icmp,
        query.packet_len,
        query.l4_present,
        query.hit_count,
        query.egress_resolved,
        query.now_ns,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyHitCount {
    /// The ordinary forwarding path: this packet is a new arrival at the policy
    /// and is counted exactly once, here or on the established fast path.
    Count,
    /// A side-effect-free derivation — #8356's established-session zone-policy
    /// re-derivation. Bumps nothing.
    Never,
}

impl PolicyHitCount {
    #[inline]
    fn enabled(self) -> bool {
        match self {
            Self::Count => true,
            Self::Never => false,
        }
    }
}

/// #3020: ICMP-aware policy evaluation. `packet_icmp` is the packet's
/// ICMP/ICMPv6 `(type, code)` for ICMP-family flows whose L4 header was safely
/// readable, else `None`. It gates the icmp-type-constrained application terms
/// (for example, junos-icmp-ping); non-ICMP flows pass `None` and are
/// unaffected. The forwarding path (poll_descriptor) calls this directly with
/// the per-packet type/code; the back-compat `evaluate_policy_result_with_len`
/// and the `evaluate_policy*` test/legacy wrappers pass `None`.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_policy_result_with_icmp(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
) -> PolicyEvaluationResult {
    evaluate_policy_result_with_icmp_at(
        state,
        from_id,
        to_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        packet_len,
        policy_scheduler_now_ns(state),
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_policy_result_with_icmp_at(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    now_ns: u64,
) -> PolicyEvaluationResult {
    evaluate_policy_query(
        state,
        &PolicyQuery::counted_at(
            from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port,
            packet_icmp, packet_len, now_ns,
        ),
    )
}

/// #3291: L4-presence-aware policy evaluation. `l4_present = false` marks a
/// flowless / no-L4 packet (a non-first IPv4/IPv6 fragment, #2344) whose post-IP
/// bytes are payload, so `src_port`/`dst_port` are 0 and MUST NOT be trusted:
/// port-bearing application terms fail closed (`try_match_rule` → `matches`),
/// while address/protocol/`any` terms still evaluate on the L3 identity the
/// fragment does carry. This is the zone-policy half of the flowless transit
/// enforcement gate (the input-filter and PBR halves live in the forwarding
/// path). The synthetic L3 tuple this is called with is used ONLY for evaluation
/// + logging and is NEVER installed as a session.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_policy_result_l3_aware(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    l4_present: bool,
) -> PolicyEvaluationResult {
    evaluate_policy_result_l3_aware_at(
        state,
        from_id,
        to_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        packet_len,
        l4_present,
        policy_scheduler_now_ns(state),
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_policy_result_l3_aware_at(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    l4_present: bool,
    now_ns: u64,
) -> PolicyEvaluationResult {
    evaluate_policy_query(
        state,
        &PolicyQuery::l3_aware_at(
            from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port,
            packet_icmp, packet_len, l4_present, now_ns,
        ),
    )
}

/// Evaluate a flow whose route lookup found no egress interface.
///
/// #16021 / #19239: a NoRoute flow still adjudicates, in normal Junos tier
/// precedence on its known ingress + L3/L4 identity:
///   * Tier 0 (deny-only): exact-pair DENY/REJECT rules `from-zone <from>
///     to-zone <z>` for transit zones `<z>`,
///   * Tier 1: transit `from-zone any to-zone <z>` DENY/REJECT rules (deny-only)
///     merged in config order with egress-unconstrained `from-zone <from>
///     to-zone any` rules (PERMIT/DENY/REJECT),
///   * Tier 2: `from-zone any to-zone any` rules (PERMIT/DENY/REJECT),
///   * Tier 3 (`junos-global`, `global_from_zone` matching `<from>`):
///     egress-unconstrained (`Any`) rules (PERMIT/DENY/REJECT) and transit
///     to-zone-scoped DENY/REJECT rules in global config order.
///
/// Egress-scoped PERMITs (exact-pair, `from-zone any to-zone <z>`, and
/// to-zone-scoped `junos-global`), host-only (`junos-host`), and
/// functional-zone-only rules stay ineligible. Only an unmatched NoRoute flow
/// reaches the default-policy decision, so default-permit can delegate the
/// packet to the kernel. A resolved egress in zone 0 is denied by
/// `evaluate_policy_result_l3_aware` instead.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_policy_result_l3_aware_unresolved_egress(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    l4_present: bool,
) -> PolicyEvaluationResult {
    evaluate_policy_result_l3_aware_unresolved_egress_at(
        state,
        from_id,
        to_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        packet_len,
        l4_present,
        policy_scheduler_now_ns(state),
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_policy_result_l3_aware_unresolved_egress_at(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    l4_present: bool,
    now_ns: u64,
) -> PolicyEvaluationResult {
    evaluate_policy_query(
        state,
        &PolicyQuery::l3_aware_unresolved_egress_at(
            from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port,
            packet_icmp, packet_len, l4_present, now_ns,
        ),
    )
}
/// #9385: evaluate WITHOUT bumping any hit counter.
///
/// The entry point for #8356's established-session zone-policy re-derivation,
/// whose contract is side-effect freedom. The module header used to claim that
/// freedom was STRUCTURAL — that `evaluate_policy_result_with_icmp` "takes
/// `&PolicyState` and RETURNS a counter handle ...; it cannot count, log or meter
/// by itself". That is true of the HANDLE and false of the EVALUATION: the
/// counters are atomics behind shared references, so `&PolicyState` is not a
/// guarantee, and the walk bumped `rule.hit_counter` / `state.default_counter`
/// internally on whatever it matched. The freedom is a property of the CALL, and
/// this is how the call expresses it.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_policy_result_without_counting(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
) -> PolicyEvaluationResult {
    evaluate_policy_result_without_counting_at(
        state,
        from_id,
        to_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        policy_scheduler_now_ns(state),
    )
}

/// Evaluate without hit-counter side effects at a caller-captured monotonic time.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_policy_result_without_counting_at(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    now_ns: u64,
) -> PolicyEvaluationResult {
    evaluate_policy_query(
        state,
        &PolicyQuery::without_counting_at(
            from_id, to_id, src_ip, dst_ip, protocol, src_port, dst_port,
            packet_icmp, now_ns,
        ),
    )
}

/// Apply the ordinary first-packet hit-count effect to a verdict that was
/// already evaluated with `PolicyHitCount::Never`. The result carries the
/// same counter handle as the counted query, so the session-miss path can
/// share its pure policy verdict without evaluating the rules twice.
pub(crate) fn count_policy_evaluation_result(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    result: PolicyEvaluationResult,
    packet_len: u64,
) -> PolicyEvaluationResult {
    // The counted evaluator returns the functional-zone Deny BEFORE
    // the unzoned gates and counts nothing there; mirror that order
    // (#17929 review): a functional-zone deny with the opposite zone
    // unzoned must not bump an UNZONED_* counter.
    if state.functional_zone_ids.contains(&from_id) || state.functional_zone_ids.contains(&to_id) {
        return result;
    }
    if from_id == 0 {
        UNZONED_INGRESS_DENIED.fetch_add(1, Ordering::Relaxed);
    } else if to_id == 0 {
        UNZONED_EGRESS_DENIED.fetch_add(1, Ordering::Relaxed);
    } else if result.policy_counter_idx == DEFAULT_POLICY_COUNTER_IDX {
        state.default_counter.add(packet_len);
    } else if let Some(counter) = state.hit_counter_by_idx(result.policy_counter_idx) {
        counter.add(packet_len);
    }
    result
}

/// #3073/#17100: the 1-based hit-counter handle for the rule at `idx`,
/// paired with the decoder in `PolicyState::hit_counter_by_idx` (which
/// resolves `handle - 1` back into `rules`). `0` stays reserved for "no
/// counter", so rule index 0 carries handle 1. This is the ONLY site that
/// encodes the handle: every tier of both policy walkers stamps it through
/// `TierWalk::step`, `note_skipped_frag_deny` records it through here, and
/// the stable-ID rebinding path (`rule_binding_by_stable_id`, used by HA
/// session import and worker reconcile) resolves it through here, so a
/// per-rule semantic change lands in exactly one place.
#[inline]
pub(crate) fn counter_handle(idx: usize) -> u32 {
    (idx as u32).saturating_add(1)
}

/// #17100: the shared per-rule tier step for both policy walkers
/// (`evaluate_policy_result_counted` and
/// `evaluate_junos_host_policy_l3_aware_at_with_hit_count`). The tiers
/// themselves still differ per walker — the index source (exact pair,
/// NoRoute deny-only, the from-any/to-any merge, both-any, global with its
/// scope pre-filter, and the host walker's exact/from-any/host-scoped
/// global tiers) and each walker's post-walk default posture stay at the
/// call sites — but the per-rule body is ONE semantics: try the match,
/// stamp the 1-based counter handle, apply the #4569 frag-deny override
/// and count (#12226 count-after-override), or note a skipped frag-deny.
/// Before this extraction that body was copy-pasted at 8 sites and every
/// per-rule change was an 8-site lockstep edit; the #4569 fix landing in
/// the transit walker only (host walker fail-open until #6465) is the
/// defect that structure shipped.
struct TierWalk<'a> {
    state: &'a PolicyState,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    l4_present: bool,
    hit_count: PolicyHitCount,
    scheduler_expired: bool,
    /// The first port-bearing DENY skipped only for `l4_present == false`,
    /// carried across tiers in precedence order (#4569/#6465). Read by the
    /// walker's post-walk fall-through once the tiers are exhausted.
    skipped_frag_deny: Option<SkippedFragDeny>,
}

impl TierWalk<'_> {
    /// One rule of a tier walk: `Some(result)` decides the flow (the caller
    /// returns it, wrapping in `Some(..)` on the host walker); `None`
    /// continues to the next rule/tier.
    #[inline(always)]
    fn step(&mut self, idx: usize) -> Option<PolicyEvaluationResult> {
        let rule = &self.state.rules[idx];
        match try_match_rule(
            rule,
            self.state,
            self.src_ip,
            self.dst_ip,
            self.protocol,
            self.src_port,
            self.dst_port,
            self.packet_icmp,
            self.l4_present,
            self.scheduler_expired,
            !self.l4_present && self.skipped_frag_deny.is_none(),
        ) {
            RuleMatchOutcome::Matched(mut result) => {
                result.policy_counter_idx = counter_handle(idx);
                Some(apply_frag_deny_override_and_count(
                    result,
                    self.skipped_frag_deny,
                    rule,
                    self.packet_len,
                    self.hit_count,
                ))
            }
            RuleMatchOutcome::Miss(reason) => {
                note_skipped_frag_deny(&mut self.skipped_frag_deny, rule, idx, reason);
                None
            }
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn evaluate_policy_result_counted(
    state: &PolicyState,
    from_id: u32,
    to_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    l4_present: bool,
    hit_count: PolicyHitCount,
    egress_resolved: bool,
    now_ns: u64,
) -> PolicyEvaluationResult {
    let scheduler_expired = state.scheduler_rules_expired_at(now_ns);
    // #3110: zone id 0 is the reserved "unknown / no zone" sentinel
    // (assigned to interfaces not bound to any security zone, and to the
    // over-cap-zone collapse-to-0 path, #2391). A flow whose ingress OR
    // egress zone is unknown does not belong to any DEFINED zone pair, so it
    // must NOT be eligible for zone-pair policies OR `junos-global` policies.
    // The gates after the tier walk reject an unzoned ingress or a resolved
    // unzoned egress.
    //
    // #16021 (ZP-07) / #19239: a NoRoute flow (`egress_resolved == false`,
    // hence `to_id == 0`) has no egress zone, but it is NOT policy-free. It is
    // adjudicated in normal Junos tier precedence on the ingress + L3/L4
    // identity the packet does carry:
    //   * Tier 0 (deny-only, most specific first): every transit exact-pair
    //     DENY/REJECT `from-zone <from> to-zone <z>` for the known ingress
    //     (deny-only because the fold acceptance is asymmetric — a deny
    //     written for the destination that would egress `<z>` covers the
    //     kernel-routable destination being delegated, while an exact-pair
    //     PERMIT names an egress the flow does not have and must not rescue
    //     it; cf. #7480),
    //   * Tier 1 (single-wildcard, merged in config order): transit
    //     `from-zone any to-zone <z>` DENY/REJECT rules (`from_any_deny_indices`,
    //     deny-only) merged with `from-zone <from> to-zone any` (`to_any_index`,
    //     keyed by `from_id`, PERMIT/DENY/REJECT). Preserving config-order
    //     merge ensures an earlier scoped deny blocks a lower-precedence
    //     `to-zone any` permit, while a higher-precedence `to-zone any` permit
    //     is never shadowed by a lower-precedence scoped deny,
    //   * Tier 2: `from-zone any to-zone any` (`both_any_indices`),
    //   * Tier 3 (`junos-global`, in global config order, with
    //     `global_from_zone` still matching `from_id`): rules whose
    //     `global_to_zone` is `Any` (PERMIT/DENY/REJECT) AND transit
    //     to-zone-scoped DENY/REJECT rules.
    // Egress-scoped PERMITs (exact-pair, `from-zone any to-zone <z>`, and
    // to-zone-scoped `junos-global`) stay ineligible (uncounted, never
    // rescuing or shadowing), and `junos-host`/functional-zone-only scopes
    // stay excluded from transit. With no match the default still decides. A
    // resolved unzoned egress (`egress_resolved && to_id == 0`) and a zone-0
    // ingress still deny unattributed below.
    //
    // #4569: fragment-association fail-closed. On the FLOWLESS path
    // (l4_present == false) a non-first fragment's post-IP bytes are payload,
    // not an L4 header, so a port-bearing DENY term is gated OFF (matches() ->
    // None, #3291) and the first-match walk can fall through to a LATER permit
    // -> the fragment is forwarded, bypassing a DENY the first fragment (with
    // the real port) WOULD hit. Junos associates a non-first fragment with the
    // first-fragment's verdict; approximate that secure default: while walking
    // rules in first-match precedence order below, remember the FIRST
    // port-bearing DENY whose L3 (zone fixed by the tier bucket + src/dst
    // address) OVERLAPS this fragment but was skipped ONLY because l4_present ==
    // false (`note_skipped_frag_deny`). If the walk then lands on a PERMIT (or a
    // default-permit), OVERRIDE it to DROP and attribute the drop to that DENY
    // (`apply_frag_deny_override_and_count`). Scoped narrowly: a fragment with NO
    // overlapping skipped DENY still forwards normally, and the L4 path
    // (l4_present == true) is byte-identical (the note/override are inert). The
    // documented trade-off is over-drop: a legitimate non-denied-port fragment
    // from the SAME L3 as an overlapping port-bearing DENY is dropped (the Junos
    // security-over-availability default). A fragment-association cache keyed on
    // (src, dst, frag-id) that remembers the first-fragment's exact verdict is
    // the deferred principled fix (#4569). On the NoRoute path the same
    // association applies within the eligible tiers above.
    let mut walk = TierWalk {
        state,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        packet_len,
        l4_present,
        hit_count,
        scheduler_expired,
        skipped_frag_deny: None,
    };
    // #16021: `to_id == 0` with an unresolved egress is the NoRoute shape;
    // every other `to_id == 0` caller is a resolved unzoned egress, denied
    // below without a walk.
    let unresolved_egress = !egress_resolved && to_id == 0;
    // #16831: a functional zone (`security zones functional-zone
    // management`) is host-only — Junos: "Traffic entering management
    // zones does not match policies; therefore, traffic cannot transit
    // out of any other interface if it was received in the management
    // interface." Any transit pair naming a functional zone on either
    // side is denied BEFORE every rule tier (a leniently-loaded
    // management->trust permit stays indexed but can never fire) and
    // before the implicit default (a default-permit cannot rescue it).
    // Host-inbound (LocalDelivery / to-zone junos-host) never reaches
    // this gate — `evaluate_junos_host_policy_*` short-circuits
    // functional zones to `None` (policy-exempt, #19240) so management
    // traffic is governed solely by `host-inbound-traffic` + `lo0`
    // filter without matching `to-zone junos-host` policies.
    // Placed before the tier gate so it also covers an unresolved-egress
    // (NoRoute) flow out of the functional zone.
    if state.functional_zone_ids.contains(&from_id) || state.functional_zone_ids.contains(&to_id) {
        return PolicyEvaluationResult {
            action: PolicyAction::Deny,
            policy_id: UNATTRIBUTED_POLICY_ID,
            ..PolicyEvaluationResult::default()
        };
    }
    if from_id != 0 && (to_id != 0 || unresolved_egress) {
        if to_id != 0 {
            let key = zone_pair_key(from_id, to_id);
            if let Some(indices) = state.zone_pair_index.get(&key) {
                for &idx in indices {
                    if let Some(result) = walk.step(idx) {
                        return result;
                    }
                }
            }
        }
        if unresolved_egress {
            // #16021 fold: deny-only exact-pair tier. Every configured
            // pair out of the known ingress is a candidate egress the
            // kernel may route to; a DENY/REJECT whose L3/L4 matches
            // adjudicates the flow. Permits are absent from this index —
            // they neither decide nor count (their egress was never
            // adjudicated), and the walk continues past them.
            if let Some(indices) = state.exact_pair_deny_by_from.get(&from_id) {
                for &idx in indices {
                    if let Some(result) = walk.step(idx) {
                        return result;
                    }
                }
            }
        }
        // #3090: wildcard-zone tiers, in Junos most-specific-first precedence
        // AFTER the exact zone pair and BEFORE global/default.
        //
        //  Tier 1 — single wildcard: `from-zone any` (keyed by to_id) and
        //  `to-zone any` (keyed by from_id). The two lists are merged in
        //  config (ascending rule-index) order so a rule's relative position
        //  is honored regardless of which wildcard side it used — e.g. a
        //  `from-zone any to-zone trust deny` configured before a `from-zone
        //  untrust to-zone any permit` wins for an untrust->trust flow.
        //
        //  Tier 2 — both-any: `from-zone any to-zone any` in config order.
        //
        // Each tier is a single FxHashMap O(1) lookup (or a Vec scan only when
        // such rules exist), so a config with no wildcard policy pays only two
        // empty-slice probes per cold-path evaluation — no N×N materialization.
        //
        // #19239 (residual of #16021): on a NoRoute flow, transit
        // `from-zone any to-zone <z>` DENY/REJECT rules (`from_any_deny_indices`,
        // ascending config order) merge with `to_any_index[from_id]` in global
        // config order. Egress-scoped `from-zone any` PERMITs are absent from
        // `from_any_deny_indices`, so they never rescue or shadow, while a
        // higher-precedence `to-zone any` PERMIT still beats a later scoped
        // deny and an earlier scoped deny blocks a lower-precedence permit.
        let from_any: &[usize] = if unresolved_egress {
            state.from_any_deny_indices.as_slice()
        } else {
            state
                .from_any_index
                .get(&to_id)
                .map(Vec::as_slice)
                .unwrap_or(&[])
        };
        let to_any = state
            .to_any_index
            .get(&from_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut i = 0usize;
        let mut j = 0usize;
        while i < from_any.len() || j < to_any.len() {
            // Both slices are ascending (rules are appended in config order),
            // so a two-pointer merge yields global config order. Indices are
            // unique across the buckets (each rule lands in exactly one), so no
            // dedup is needed.
            let idx = if j >= to_any.len() || (i < from_any.len() && from_any[i] <= to_any[j]) {
                let v = from_any[i];
                i += 1;
                v
            } else {
                let v = to_any[j];
                j += 1;
                v
            };
            if let Some(result) = walk.step(idx) {
                return result;
            }
        }
        for &idx in &state.both_any_indices {
            if let Some(result) = walk.step(idx) {
                return result;
            }
        }
        for &idx in &state.global_indices {
            let rule = &state.rules[idx];
            // #3148: a global policy may carry optional from-zone/to-zone match
            // context. When present it matches only the configured zone(s);
            // when absent (Any) it applies to every defined zone pair as
            // before. The scope check runs in the GLOBAL tier (after the exact
            // zone-pair and #3090 from-any/to-any/both-any wildcard tiers), in
            // global config order, so a zone-scoped global policy stays a
            // global policy — it does not get promoted ahead of the wildcard
            // tiers. A typo'd (unresolvable) match-zone never reaches here: it
            // fails the whole snapshot closed at parse time (#3402,
            // SnapshotIntegrityError::UnresolvableZoneReference), so a live
            // scope is only ever Any or a resolved Zone(id).
            //
            // #19239 (residual of #16021): on a NoRoute flow, `global_indices`
            // are NEVER indexed in `exact_pair_deny_by_from`. Unconstrained
            // (`Any`) to-zone globals remain eligible for both PERMIT and
            // DENY/REJECT, while concrete to-zone-scoped globals are eligible
            // deny-only when they cover at least one transit zone (excluding
            // `junos-host` and functional-zone-only rules). To-zone-scoped
            // global PERMITs stay ineligible, global config order is preserved,
            // and `global_from_zone` still gates on the known ingress.
            let to_ok = if unresolved_egress {
                match &rule.global_to_zone {
                    GlobalZoneScope::Any => true,
                    GlobalZoneScope::Zones(_) => {
                        matches!(rule.action, PolicyAction::Deny | PolicyAction::Reject)
                            && rule
                                .global_to_zone
                                .matches_any_transit_zone(&state.functional_zone_ids)
                    }
                }
            } else {
                rule.global_to_zone.matches(to_id)
            };
            if !rule.global_from_zone.matches(from_id) || !to_ok {
                continue;
            }
            if let Some(result) = walk.step(idx) {
                return result;
            }
        }
    }
    // #6682/#11067: after the #3110 tier gate, a resolved zone-0 ingress or
    // egress must not reach the implicit default policy. With default-policy
    // permit-all that default is a PERMIT, forwarding transit for which the
    // dataplane has no zone policy to adjudicate.
    //
    // #6713's MAC-less tunnel regression was caused by using the egress-row
    // table as the zone SSOT; `egress_zone_id` now reads the unambiguous zone
    // ledger instead, so correctly configured tunnels resolve to their actual
    // zone. The dedicated NoRoute entry point is the distinct no-egress case:
    // it evaluates the egress-unconstrained tiers (#16021) and only an
    // unmatched NoRoute flow reaches the default decision below, because no
    // egress interface exists. Host-inbound is NOT affected by these transit
    // gates: LocalDelivery adjudicates through
    // `evaluate_junos_host_policy_l3_aware`, which for `from_id == 0`
    // consults only the from-any/global tiers (#10644) — an unmatched zone-0
    // host-bound flow still delivers. Lifelines (fxp0/em0/fab*/lo0) are
    // unaffected throughout: `userspace_unbindable_netdev` excludes them by
    // name, so they never bind and their host traffic never reaches either
    // transit gate. UPGRADE NOTE (#10644 host-inbound half): a configured
    // from-any/global `to-zone junos-host` DENY now fires for zone-0
    // host-bound ingress; intended explicit-deny semantics.
    if from_id == 0 {
        // #9385: the unzoned cause counters obey the same count policy as the
        // per-rule and implicit-default counters — a side-effect-free
        // re-derivation (`PolicyHitCount::Never`) reports the deny without
        // bumping them.
        if hit_count.enabled() {
            UNZONED_INGRESS_DENIED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        return PolicyEvaluationResult {
            action: PolicyAction::Deny,
            policy_id: UNATTRIBUTED_POLICY_ID,
            ..PolicyEvaluationResult::default()
        };
    }
    if egress_resolved && to_id == 0 {
        // #9385: as above — the egress twin must not pollute the cause count
        // from a derivation that counts nothing.
        if hit_count.enabled() {
            UNZONED_EGRESS_DENIED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        return PolicyEvaluationResult {
            action: PolicyAction::Deny,
            policy_id: UNATTRIBUTED_POLICY_ID,
            ..PolicyEvaluationResult::default()
        };
    }
    // #4569: a flowless fragment that reaches the implicit default policy still
    // fails closed against a port-bearing DENY it skipped. If the default is
    // PERMIT and an overlapping DENY was skipped for l4_present == false, drop
    // and attribute to that DENY rather than counting a default-permit. A
    // default-DENY/REJECT already drops, so the override only matters for
    // default-permit; when no deny was skipped this is inert (the L4 path never
    // records one).
    if let Some(deny) = walk.skipped_frag_deny
        && matches!(state.default_action, PolicyAction::Permit)
    {
        return frag_associated_deny_result(deny);
    }
    // #3363: count the implicit default-policy verdict on the cold path. For
    // default-DENY this is the ONLY count (a denied flow installs no session,
    // so every dropped packet re-evaluates here); for default-PERMIT this is
    // the first-packet count and the established fast path re-counts the rest
    // via the reserved handle. Mirrors `matched_rule.hit_counter.add_if` in
    // `apply_frag_deny_override_and_count`.
    state.default_counter.add_if(packet_len, hit_count);
    PolicyEvaluationResult {
        action: state.default_action,
        // #3057: the implicit default-policy carries a reserved sentinel ID,
        // NOT 0. Emitting 0 here aliased the FIRST configured policy (also ID
        // 0), so a default-policy deny logged as that rule's name — actively
        // misleading when the first rule is a permit. The sentinel is rendered
        // as `default-policy` by the Go log/display planes.
        policy_id: DEFAULT_POLICY_SENTINEL_ID,
        // #3534 (was #2508 "no selection"): the implicit default policy now
        // carries the operator's `security policies default-policy-log
        // session-init|session-close` selection. For a default-PERMIT verdict
        // these flags are stamped onto the installed session's metadata (the
        // session-create hot path reads PolicyEvaluationResult.log_session_*),
        // so the default-permit session emits RT_FLOW_SESSION_CREATE/CLOSE like
        // a named policy's `then log`. A default-DENY/REJECT verdict installs no
        // session, so the flags are inert there (the deny is already logged via
        // the unconditional policy-deny RT_FLOW record). Stamping them
        // unconditionally is correct: the deny path never reads these fields.
        log_session_init: state.default_log_session_init,
        log_session_close: state.default_log_session_close,
        // #3227: the implicit default policy carries no per-app timeout; the
        // session ages on the global per-protocol timeout (today's behavior).
        inactivity_timeout: None,
        // #3363: reserved default-policy hit-counter handle (was 0 = "no
        // counter"). Stamped onto a default-PERMIT session at install so the
        // established fast path re-counts every packet against `default_counter`.
        policy_counter_idx: DEFAULT_POLICY_COUNTER_IDX,
        pending_appid: false,
    }
}

/// #3019: resolve a policy rule's from/to zone NAME to a numeric id, mapping
/// the reserved `junos-host` self zone to [`JUNOS_HOST_ZONE_ID`]. A configured
/// zone can never be named `junos-host` (the Go strict validator + definition
/// gate reject it), so this never shadows a real zone. All other names resolve
/// through `zone_name_to_id` exactly as before.
fn resolve_policy_zone_id(zone_name_to_id: &FxHashMap<String, u32>, name: &str) -> Option<u32> {
    if name == JUNOS_HOST_ZONE_NAME {
        Some(JUNOS_HOST_ZONE_ID)
    } else {
        zone_name_to_id.get(name).copied()
    }
}

/// #3019: evaluate a configured `to-zone junos-host` security policy for a
/// host-bound (LocalDelivery) flow whose ingress (from) zone id is `from_id`.
/// Consulted in Junos most-specific-first precedence: the exact `from-zone
/// <ingress> to-zone junos-host` pair, then the `from-zone any to-zone
/// junos-host` wildcard (#3090), then a GLOBAL policy `match to-zone
/// junos-host` (#3639, least-specific — a scoped global stays a global and is
/// never promoted ahead of a zone-pair rule).
///
/// Junos ordering: host-inbound-traffic admission runs FIRST in the caller; a
/// packet only reaches this gate after host-inbound has admitted it, so a
/// `then permit` here can never override a host-inbound reject.
///
/// CONSERVATIVE / FAIL-SAFE semantics, by design (#3019 brief): enforcement is
/// strictly MATCH-DRIVEN. Returns:
///   - `None` when no `junos-host` policy is configured at all
///     (`has_junos_host_rules == false`), when `from_id` is a Junos functional
///     zone (`state.functional_zone_ids.contains(&from_id)`, policy-exempt per
///     #19240 so `host-inbound-traffic` + `lo0` filter govern), or when no
///     `junos-host` rule MATCHES the flow. An unknown ingress zone (id 0)
///     skips only the exact-pair tier — no exact pair can name it — and still
///     consults the `from-zone any` and global tiers (#10644).
///   - `Some(result)` only when a `to-zone junos-host` rule MATCHES.
///
/// Crucially there is NO implicit default-deny here: an unmatched host-bound
/// flow falls through to today's behavior (local delivery proceeds). This is
/// the deliberate lifeline guarantee — configuring some junos-host policy
/// cannot silently brick management/host traffic that does not match a deny
/// rule. The stricter Junos "configured zone-pair implies default-deny"
/// posture is intentionally deferred (see docs/junos-cli-reference.md).
///
/// `from-zone junos-host` (host-ORIGINATED) rules — whether the zone-pair
/// `from-zone junos-host to-zone <z>` form or the GLOBAL
/// `match from-zone junos-host` form — are NOT consulted here: locally
/// generated traffic egresses via the kernel TX path and does not traverse the
/// ingress LocalDelivery path. BOTH forms are rejected at STRICT commit (the
/// global form since #3611 Piece A; the zone-pair form since #4230 — earlier it
/// committed clean and was silently inert); the lenient load / peer-sync path
/// downgrades either to a warning so an already-persisted config still boots.
/// Actually wiring host-originated policy against the kernel TX path is a
/// documented follow-up.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_junos_host_policy(
    state: &PolicyState,
    from_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
) -> Option<PolicyEvaluationResult> {
    // #3292: flow-backed and test callers carry a real L4 header — delegate
    // with `l4_present = true`, byte-identical to pre-#3292. Only the flowless
    // LocalDelivery arm calls `evaluate_junos_host_policy_l3_aware` directly
    // (mirrors the #3291 `evaluate_policy_result_with_icmp` wrapper split).
    evaluate_junos_host_policy_l3_aware(
        state,
        from_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        packet_len,
        true,
    )
}

/// #9385: this walker passes `PolicyHitCount::Count` to each
/// `apply_frag_deny_override_and_count` call deliberately. This is the
/// `to-zone junos-host` (host-inbound) evaluation; #3706 makes it the counting
/// site for a host-bound packet. The established-hit path SKIPS its own
/// re-count for LocalDelivery because this re-eval already counted the packet.
/// Only #8356's zone-policy re-derivation is side-effect-free, and it does not
/// come through here.
/// #3292: L4-presence-aware `junos-host` policy evaluation. `l4_present = false`
/// marks a flowless / no-L4 packet (a non-first fragment on the flowless
/// LocalDelivery arm); port-bearing application terms then fail closed while
/// `application any` / address / protocol terms still match. The
/// `evaluate_junos_host_policy` wrapper delegates here with `l4_present = true`,
/// so the L4 (flow-backed / test) path is byte-identical to before.
///
/// #6465: the #4569 fragment-association deny override applies here too. A
/// host-bound non-first fragment cannot be classified into a port-bearing
/// junos-host DENY (the term fails closed for `l4_present == false`, #3292),
/// so first-match could fall through to a LATER junos-host PERMIT — or to the
/// no-match `None` fall-through, which the caller treats as deliver — and the
/// fragment would reach the host stack even though the FIRST fragment (with
/// the real port) is denied. Mirror the transit gate: while walking the tiers
/// in precedence order, remember the FIRST port-bearing DENY whose L3 overlaps
/// the fragment but was skipped only for `l4_present == false`
/// (`note_skipped_frag_deny`); override a later PERMIT to that DROP
/// (`apply_frag_deny_override_and_count`), and convert the deliver-on-no-match
/// fall-through into `Some(frag_associated_deny_result)` when a deny was
/// skipped — the junos-host "no implicit default-deny" lifeline is a
/// deliver-on-no-match posture, i.e. permit-like, so it takes the same
/// override the transit default-PERMIT takes. The override can only fire when
/// an overlapping port-bearing DENY is actually configured, so the lifeline
/// guarantee (an unmatched host-bound flow is never newly denied) is
/// unaffected for every flow that does not overlap a deny. The L4 path never
/// records a skip, so it stays byte-identical.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_junos_host_policy_l3_aware(
    state: &PolicyState,
    from_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    l4_present: bool,
) -> Option<PolicyEvaluationResult> {
    evaluate_junos_host_policy_l3_aware_at(
        state,
        from_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        packet_len,
        l4_present,
        policy_scheduler_now_ns(state),
    )
}

/// Evaluate host-bound policy at a captured time and count the packet once.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_junos_host_policy_l3_aware_at(
    state: &PolicyState,
    from_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    l4_present: bool,
    now_ns: u64,
) -> Option<PolicyEvaluationResult> {
    evaluate_junos_host_policy_l3_aware_at_with_hit_count(
        state,
        from_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        packet_len,
        l4_present,
        now_ns,
        PolicyHitCount::Count,
    )
}

/// Re-derive host-bound policy without changing packet or rule counters.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_junos_host_policy_l3_aware_without_counting(
    state: &PolicyState,
    from_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    l4_present: bool,
) -> Option<PolicyEvaluationResult> {
    evaluate_junos_host_policy_l3_aware_without_counting_at(
        state,
        from_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        l4_present,
        policy_scheduler_now_ns(state),
    )
}

/// #15664: re-derive host-bound policy for an ESTABLISHED-session re-check
/// without counting the matched PERMIT. The session-hit gate only needs the
/// current verdict (a tightened deny/reject must still tear the session
/// down); a permitted packet is counted exactly once through the session's
/// admission-bound counter handle by the poll path, so counting the live
/// first-match here would re-attribute established traffic after an
/// `insert` reorder and would count foreign-arrival packets. The caller
/// counts a matched Deny/Reject itself (that rule was never the admitting
/// rule, so its counter is resolved positionally at re-check time).
/// Alias of the without-counting re-derivation, named for the
/// established-session call site.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn rederive_junos_host_policy_l3_aware_at(
    state: &PolicyState,
    from_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    l4_present: bool,
    now_ns: u64,
) -> Option<PolicyEvaluationResult> {
    evaluate_junos_host_policy_l3_aware_without_counting_at(
        state,
        from_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        l4_present,
        now_ns,
    )
}

/// Re-derive host-bound policy without changing packet or rule counters.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn evaluate_junos_host_policy_l3_aware_without_counting_at(
    state: &PolicyState,
    from_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    l4_present: bool,
    now_ns: u64,
) -> Option<PolicyEvaluationResult> {
    evaluate_junos_host_policy_l3_aware_at_with_hit_count(
        state,
        from_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        0,
        l4_present,
        now_ns,
        PolicyHitCount::Never,
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn evaluate_junos_host_policy_l3_aware_at_with_hit_count(
    state: &PolicyState,
    from_id: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    packet_len: u64,
    l4_present: bool,
    now_ns: u64,
    hit_count: PolicyHitCount,
) -> Option<PolicyEvaluationResult> {
    // #10644: NO `from_id == 0` early return here. The old entry guard
    // skipped the from-any/global tiers for unzoned ingress, so a `from-zone
    // any to-zone junos-host` deny-all — the operator's recourse against
    // unzoned (zone-0) host-bound ingress, and "enforced on the host-bound
    // path too" per the docs wildcard-tiers contract — never fired for zone
    // 0. The zone-0 carve-out now lives on the exact-pair tier only (below):
    // zone 0 can never match an exact pair, while the wildcard/global tiers
    // stay eligible for it. Unmatched zone-0 flows still return None
    // (deliver) — there is still no implicit default-deny.
    if !state.has_junos_host_rules {
        return None;
    }
    // #19240: a Junos functional zone (`security zones functional-zone
    // management`) is host-only and policy-exempt — matching the Go strict
    // commit gate (`compiler_validate_strict_policy.go`, #16831) which rejects
    // every zone-pair or scoped-global rule naming a functional zone ("a
    // functional-zone (management) interface is host-only and its traffic does
    // not match policies"). Short-circuit to `None` before every rule tier
    // (exact, `from-zone any`, global, and fragment-association fail-closed)
    // and before any hit-counter increment so host-bound management traffic is
    // governed solely by `host-inbound-traffic` + `lo0` filter and cannot be
    // locked out by a device-wide `to-zone junos-host` DENY.
    if state.functional_zone_ids.contains(&from_id) {
        return None;
    }
    let scheduler_expired = state.scheduler_rules_expired_at(now_ns);
    // #6465: fragment-association fail-closed, mirroring
    // `evaluate_policy_result_counted` (#4569) — inert on the L4 path.
    let mut walk = TierWalk {
        state,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        packet_len,
        l4_present,
        hit_count,
        scheduler_expired,
        skipped_frag_deny: None,
    };
    // Most-specific first: an exact `from-zone <ingress> to-zone junos-host`
    // pair before the `from-zone any to-zone junos-host` wildcard. The
    // `from_id != 0` conjunct is the remainder of the old entry guard: zone
    // 0 skips this tier only (the `zone_pair_key(0, _)` lookup would miss
    // anyway — no rule names the unzoned ingress) and still reaches the
    // from-any and global tiers below.
    let key = zone_pair_key(from_id, JUNOS_HOST_ZONE_ID);
    if from_id != 0
        && let Some(indices) = state.zone_pair_index.get(&key)
    {
        for &idx in indices {
            if let Some(result) = walk.step(idx) {
                return Some(result);
            }
        }
    }
    // #3090: a `from-zone any to-zone junos-host` wildcard governs host-bound
    // traffic from EVERY ingress zone. It MUST be consulted here — once the
    // #3018 interim commit reject is lifted such a rule commits, and leaving it
    // unindexed on the host path would re-introduce the exact silent fail-open
    // #3018 closed. `to-zone any` / `from-zone any to-zone any` are deliberately
    // NOT pulled into the host path: the junos-host gate stays conservative and
    // strictly match-driven (no implicit default-deny — see this function's doc
    // comment), mirroring the existing rule that global policies are not applied
    // to host-bound traffic, so a broad `to any` rule cannot silently brick the
    // management lifeline.
    if let Some(indices) = state.from_any_index.get(&JUNOS_HOST_ZONE_ID) {
        for &idx in indices {
            if let Some(result) = walk.step(idx) {
                return Some(result);
            }
        }
    }
    // #3639: a GLOBAL policy `match to-zone junos-host` (host-INBOUND) governs
    // host-bound traffic in the GLOBAL tier — evaluated LAST here, AFTER the
    // exact `from-zone <ingress> to-zone junos-host` pair and the `from-zone any
    // to-zone junos-host` wildcard, mirroring transit-policy precedence (a
    // global policy is least-specific and is never promoted ahead of a
    // zone-pair rule; see evaluate_policy_result_l3_aware). Only globals scoped
    // to the junos-host EGRESS side are consulted; the optional `match
    // from-zone` scope still restricts by ingress zone (Any = every zone, the
    // `from-zone any to-zone junos-host` global the #3639 commit-reject lift
    // enables). This is the enforcement half the reject lift is coupled with —
    // lifting the commit reject without consulting here would re-open the exact
    // silent fail-open the #3018/#3148 reject closed. A `from-zone junos-host`
    // global (host-ORIGINATED) is NOT consulted: that direction never traverses
    // the RX LocalDelivery gate and is rejected at commit (#3611 Piece A).
    for &idx in &state.global_indices {
        let rule = &state.rules[idx];
        if !rule.global_to_zone.is_host_scope() || !rule.global_from_zone.matches(from_id) {
            continue;
        }
        if let Some(result) = walk.step(idx) {
            return Some(result);
        }
    }
    // #6465: the junos-host fall-through is "no implicit default-deny" — an
    // unmatched host-bound flow returns None and the caller DELIVERS it (the
    // lifeline guarantee). That posture is permit-like, so a flowless fragment
    // that skipped an overlapping port-bearing DENY must fail closed exactly as
    // it would against a transit default-PERMIT (#4569): deliver the
    // fragment-associated DROP (attributed to the skipped DENY) instead of
    // None. When no deny was skipped this is inert — and the L4 path never
    // records one, so the lifeline is byte-identical there.
    if let Some(deny) = walk.skipped_frag_deny {
        return Some(frag_associated_deny_result(deny));
    }
    None
}

/// #11009: test-only match-predicate call counters. Each increments once per
/// call of the predicate it instruments (`CompiledApplications::matches` /
/// `rule_l3_matches`), letting the RED cell assert the one-app-one-L3
/// evaluation budget per walked rule for a flowless fragment. The
/// userspace-dp suite runs single-threaded (`RUST_TEST_THREADS=1` in
/// `.cargo/config.toml`), so process-global atomics are exact; production
/// builds carry no counter (`#[cfg(test)]` throughout).
#[cfg(test)]
pub(crate) mod test_match_counters {
    use std::sync::atomic::{AtomicU64, Ordering};

    static APP_MATCH_CALLS: AtomicU64 = AtomicU64::new(0);
    static L3_MATCH_CALLS: AtomicU64 = AtomicU64::new(0);

    pub(crate) fn reset() {
        APP_MATCH_CALLS.store(0, Ordering::Relaxed);
        L3_MATCH_CALLS.store(0, Ordering::Relaxed);
    }

    pub(crate) fn app_calls() -> u64 {
        APP_MATCH_CALLS.load(Ordering::Relaxed)
    }

    pub(crate) fn l3_calls() -> u64 {
        L3_MATCH_CALLS.load(Ordering::Relaxed)
    }

    pub(crate) fn bump_app() {
        APP_MATCH_CALLS.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn bump_l3() {
        L3_MATCH_CALLS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Does `rule`'s L3 source+destination address match evaluate to true for this
/// `(src_ip, dst_ip)` pair? Extracted from `try_match_rule` so the rule match
/// and its single fragment-overlap check use EXACTLY the same address logic.
/// A `FragmentDenyOverlap` miss is then passed to `note_skipped_frag_deny`;
/// that fragment-association path never repeats this predicate.
///
/// #2008 H2: when a side is `*-excluded`, the rule matches every address EXCEPT
/// those in the configured set, so the match-any short-circuit must NOT apply
/// (it would always-match and the inversion would always-FAIL the side).
/// Compute the raw "address is in the set" predicate, then XOR with the
/// excluded flag: matched != excluded.
///
/// #2008 fail-open hardening: an `*-excluded` side whose configured set is
/// EMPTY would invert into match-ALL — a silent security bypass (a rule meant
/// to exclude one address matches everything). Fail CLOSED only when the set is
/// empty across BOTH families: that is the genuine typo/parse-drop signal.
/// #3023: when the packet's family list is empty but the OTHER family is
/// populated, the operator legitimately listed only one family — an address in
/// the packet's family is then trivially NOT in the excluded set, so the side
/// matches. Fail-closing on the per-family empty flag alone over-blocked that
/// legitimate cross-family case (a v6-only exclusion silently dropped all v4
/// traffic on a permit rule).
#[inline]
fn rule_l3_matches(rule: &PolicyRule, state: &PolicyState, src_ip: IpAddr, dst_ip: IpAddr) -> bool {
    #[cfg(test)]
    test_match_counters::bump_l3();
    let (src_ok, dst_ok) = match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let src_ok = if rule.source_excluded {
                !(rule.source_v4_empty && rule.source_v6_empty)
                    && !(rule.source_literal_v4.contains(src)
                        || rule
                            .source_book_idxs
                            .iter()
                            .any(|&i| state.books[i as usize].v4.contains(src)))
            } else {
                rule.source_v4_match_any
                    || rule.source_literal_v4.contains(src)
                    || rule
                        .source_book_idxs
                        .iter()
                        .any(|&i| state.books[i as usize].v4.contains(src))
            };
            let dst_ok = if rule.destination_excluded {
                !(rule.destination_v4_empty && rule.destination_v6_empty)
                    && !(rule.destination_literal_v4.contains(dst)
                        || rule
                            .destination_book_idxs
                            .iter()
                            .any(|&i| state.books[i as usize].v4.contains(dst)))
            } else {
                rule.destination_v4_match_any
                    || rule.destination_literal_v4.contains(dst)
                    || rule
                        .destination_book_idxs
                        .iter()
                        .any(|&i| state.books[i as usize].v4.contains(dst))
            };
            (src_ok, dst_ok)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let src_ok = if rule.source_excluded {
                !(rule.source_v4_empty && rule.source_v6_empty)
                    && !(rule.source_literal_v6.contains(src)
                        || rule
                            .source_book_idxs
                            .iter()
                            .any(|&i| state.books[i as usize].v6.contains(src)))
            } else {
                rule.source_v6_match_any
                    || rule.source_literal_v6.contains(src)
                    || rule
                        .source_book_idxs
                        .iter()
                        .any(|&i| state.books[i as usize].v6.contains(src))
            };
            let dst_ok = if rule.destination_excluded {
                !(rule.destination_v4_empty && rule.destination_v6_empty)
                    && !(rule.destination_literal_v6.contains(dst)
                        || rule
                            .destination_book_idxs
                            .iter()
                            .any(|&i| state.books[i as usize].v6.contains(dst)))
            } else {
                rule.destination_v6_match_any
                    || rule.destination_literal_v6.contains(dst)
                    || rule
                        .destination_book_idxs
                        .iter()
                        .any(|&i| state.books[i as usize].v6.contains(dst))
            };
            (src_ok, dst_ok)
        }
        // #2358: cross-family NAT64 inbound tuple — IPv6 source (the v6
        // client) with the POST-translation IPv4 destination (the real
        // internal server the synthetic NAT64 address was extracted to).
        // Junos/SRX evaluates the inbound security policy AFTER destination
        // translation, so a NAT64 policy is authored against the real IPv4
        // host + its destination zone, with the source matched in the IPv6
        // ingress zone. The forwarding path (poll_descriptor) feeds this
        // mixed tuple ONLY for NAT64 (the source stays v6, the dst is the
        // extracted v4); no other flow produces a (V6 src, V4 dst) tuple,
        // so this arm is inert for non-NAT64 traffic. The source side
        // matches the rule's IPv6 source set; the destination side matches
        // the rule's IPv4 destination set. The `*-excluded` empty-set
        // fail-closed and per-family any-match semantics mirror the
        // same-family arms above.
        (IpAddr::V6(src), IpAddr::V4(dst)) => {
            let src_ok = if rule.source_excluded {
                !(rule.source_v4_empty && rule.source_v6_empty)
                    && !(rule.source_literal_v6.contains(src)
                        || rule
                            .source_book_idxs
                            .iter()
                            .any(|&i| state.books[i as usize].v6.contains(src)))
            } else {
                rule.source_v6_match_any
                    || rule.source_literal_v6.contains(src)
                    || rule
                        .source_book_idxs
                        .iter()
                        .any(|&i| state.books[i as usize].v6.contains(src))
            };
            let dst_ok = if rule.destination_excluded {
                !(rule.destination_v4_empty && rule.destination_v6_empty)
                    && !(rule.destination_literal_v4.contains(dst)
                        || rule
                            .destination_book_idxs
                            .iter()
                            .any(|&i| state.books[i as usize].v4.contains(dst)))
            } else {
                rule.destination_v4_match_any
                    || rule.destination_literal_v4.contains(dst)
                    || rule
                        .destination_book_idxs
                        .iter()
                        .any(|&i| state.books[i as usize].v4.contains(dst))
            };
            (src_ok, dst_ok)
        }
        // (V4 src, V6 dst) has no inbound translation that produces it
        // (NAT46 is not supported), so it never matches — fail closed.
        _ => return false,
    };
    if !(src_ok && dst_ok) {
        return false;
    }
    if rule.geo.enabled {
        let fail_closed_match = matches!(rule.action, PolicyAction::Deny | PolicyAction::Reject);
        return rule
            .geo
            .matches_for_action(&state.geo_table, src_ip, dst_ip, fail_closed_match);
    }
    true
}

/// #4569: a port-bearing DENY/REJECT that a flowless non-first fragment
/// SKIPPED, remembered while walking rules in first-match precedence order so a
/// later PERMIT verdict can be overridden to DROP. Preserve the skipped rule's
/// action and log selection along with its identity.
#[derive(Clone, Copy)]
struct SkippedFragDeny {
    action: PolicyAction,
    policy_id: u32,
    log_session_init: bool,
    log_session_close: bool,
    policy_counter_idx: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuleMissReason {
    Inactive,
    ApplicationNoMatch,
    AddressNoMatch,
    /// The first application evaluation established that this flowless
    /// fragment lacks a required L4 field, and one L3 check confirmed overlap.
    FragmentDenyOverlap,
}

enum RuleMatchOutcome {
    Matched(PolicyEvaluationResult),
    Miss(RuleMissReason),
}

/// #4569/#11009: reuse the structured miss outcome from `try_match_rule`.
/// `FragmentDenyOverlap` means the first app evaluation showed the flowless
/// packet cannot satisfy the deny's L4 term and the first L3 evaluation showed
/// its addresses overlap. No app or address predicate is repeated here.
#[inline]
fn note_skipped_frag_deny(
    skipped: &mut Option<SkippedFragDeny>,
    rule: &PolicyRule,
    idx: usize,
    miss: RuleMissReason,
) {
    if skipped.is_none() && miss == RuleMissReason::FragmentDenyOverlap {
        *skipped = Some(SkippedFragDeny {
            action: rule.action,
            policy_id: rule.policy_id,
            log_session_init: rule.log_session_init,
            log_session_close: rule.log_session_close,
            policy_counter_idx: counter_handle(idx),
        });
    }
}

/// #4569: build the fail-closed verdict a flowless fragment inherits from the
/// port-bearing DENY/REJECT it skipped. A dropped fragment installs no session,
/// but retaining the rule's action and logging metadata keeps the result
/// truthful and preserves parity with direct matches. The skipped rule's own
/// hit counter remains untouched — the fragment did not match its L4 criteria;
/// the drop is counted by the caller's `telemetry.dbg.policy_deny`.
fn frag_associated_deny_result(deny: SkippedFragDeny) -> PolicyEvaluationResult {
    PolicyEvaluationResult {
        action: deny.action,
        policy_id: deny.policy_id,
        log_session_init: deny.log_session_init,
        log_session_close: deny.log_session_close,
        inactivity_timeout: None,
        policy_counter_idx: deny.policy_counter_idx,
        pending_appid: false,
    }
}

/// Apply fragment-deny precedence before crediting a matched rule.
///
/// A flowless fragment overridden from PERMIT to DENY did not survive the
/// matched rule's verdict, so it must not increment that PERMIT's hit counter.
/// Explicit DENY/REJECT matches and permits without an override are still
/// counted once. A zero `packet_len` still counts the packet when enabled.
#[inline]
fn apply_frag_deny_override_and_count(
    result: PolicyEvaluationResult,
    skipped: Option<SkippedFragDeny>,
    matched_rule: &PolicyRule,
    packet_len: u64,
    hit_count: PolicyHitCount,
) -> PolicyEvaluationResult {
    match skipped {
        Some(deny) if matches!(result.action, PolicyAction::Permit) => {
            frag_associated_deny_result(deny)
        }
        _ => {
            matched_rule.hit_counter.add_if(packet_len, hit_count);
            result
        }
    }
}

/// Try to match a single policy rule against packet fields.
/// #1606: walks the literal set + every cited book's dense entry
/// via `state.books[idx]`. Match-any flags short-circuit the
/// common "any" case.
#[inline]
fn try_match_rule(
    rule: &PolicyRule,
    state: &PolicyState,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    l4_present: bool,
    scheduler_expired: bool,
    track_frag_deny: bool,
) -> RuleMatchOutcome {
    let scheduler_unknown = scheduler_expired && !rule.scheduler_name.is_empty();
    // A stale schedule has no trustworthy active/inactive disposition: keep
    // scheduled denies/rejects eligible and expire scheduled permits. Trust
    // the snapshot's inactive bit only while its scheduler lease is fresh.
    if (scheduler_unknown && rule.action == PolicyAction::Permit)
        || (!scheduler_unknown && rule.inactive)
    {
        return RuleMatchOutcome::Miss(RuleMissReason::Inactive);
    }
    // #3227: `matches` carries the matched term's optional inactivity timeout.
    // #3291: port-bearing terms fail closed when no L4 header is present.
    let Some(app_inactivity_timeout) =
        rule.compiled_apps
            .matches(protocol, src_port, dst_port, packet_icmp, l4_present)
    else {
        // #11009: the original app miss is sufficient to establish the
        // flowless-L4 skip. Only the corresponding L3 overlap check remains;
        // return that result so fragment-deny handling never re-evaluates app
        // matching or addresses for this rule.
        // #14956: a protocol-only term (no port, no ICMP constraint) matches
        // on the known protocol alone, so for a known protocol `matches()`
        // above already decided it — but for the fragment-no-L4 sentinel
        // (protocol 255) the protocol is unknown, the term can neither be
        // confirmed nor excluded, and a DENY/REJECT carrying it must fail
        // closed exactly like a port-bearing term. Without this arm a
        // protocol-only deny (e.g. `application junos-udp` / a bare
        // `protocol udp` term) is silently skipped for the sentinel and
        // the fragment falls through to a later permit / default-permit /
        // host deliver fall-through.
        if track_frag_deny
            && matches!(rule.action, PolicyAction::Deny | PolicyAction::Reject)
            && (rule
                .compiled_apps
                .has_l4_constrained_term(protocol, packet_icmp)
                || (protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4
                    && rule.compiled_apps.has_any_protocol_term()))
            && rule_l3_matches(rule, state, src_ip, dst_ip)
        {
            return RuleMatchOutcome::Miss(RuleMissReason::FragmentDenyOverlap);
        }
        return RuleMatchOutcome::Miss(RuleMissReason::ApplicationNoMatch);
    };
    // #19583: fail-closed when a dynamic-application rule exists while DPI is
    // disabled — never silently widen it to L3/L4 match-all!
    let is_dynamic_app = rule.has_dynamic_app_match();
    if is_dynamic_app && !state.dpi_enabled {
        return RuleMatchOutcome::Miss(RuleMissReason::ApplicationNoMatch);
    }
    // The rule's L3 (source + destination address) match, including
    // exclusions, per-family fail-closed, book membership, and NAT64.
    if rule_l3_matches(rule, state, src_ip, dst_ip) {
        // #19583: on the initial L3/L4 packet (e.g. TCP SYN / UDP packet 1), a
        // dynamic-application rule cannot yet be finalized because L7 payload
        // has not been classified. Provisionally admit the session as
        // `pending_appid = true` so L7 DPI inspects payload packets and
        // adjudicates the final permit/deny/reject/steering atomically once
        // classification completes (never hard-denying a TCP SYN before L7
        // arrives).
        let effective_action = if is_dynamic_app {
            PolicyAction::Permit
        } else {
            rule.action
        };
        RuleMatchOutcome::Matched(PolicyEvaluationResult {
            action: effective_action,
            policy_id: rule.policy_id,
            // #2508: surface the matched rule's per-policy SYSLOG log
            // selection so the install path can stamp the session.
            log_session_init: rule.log_session_init,
            log_session_close: rule.log_session_close,
            // #3227: surface the matched application term's idle timeout.
            inactivity_timeout: app_inactivity_timeout,
            // #3073: set by the caller, which knows this rule's stable index.
            policy_counter_idx: 0,
            pending_appid: is_dynamic_app,
        })
    } else {
        RuleMatchOutcome::Miss(RuleMissReason::AddressNoMatch)
    }
}

fn stable_policy_rule_id(snap: &PolicyRuleSnapshot) -> String {
    if !snap.rule_id.is_empty() {
        return snap.rule_id.clone();
    }
    format!("{}->{}/{}", snap.from_zone, snap.to_zone, snap.name)
}

/// #3365: parse a wire action token into a `PolicyAction`. Returns `None` for
/// any string that is not one of the three known tokens so the caller can fail
/// the snapshot closed instead of silently collapsing an unrecognized action
/// (e.g. a future `reject-*` variant, a typo, or a corrupt token) to Deny. The
/// empty string is intentionally NOT recognized here; callers decide whether an
/// empty value is a legitimate unspecified state (snapshot `default_policy`,
/// `omitempty` on the wire) or a hard error (a per-rule action).
fn parse_action(action: &str) -> Option<PolicyAction> {
    match action {
        "permit" => Some(PolicyAction::Permit),
        "reject" => Some(PolicyAction::Reject),
        "deny" => Some(PolicyAction::Deny),
        _ => None,
    }
}


/// #2124: outcome of parsing a rule's application terms. `dropped_any` records
/// whether at least one configured term failed to parse (unparseable protocol
/// or port). The caller fails the rule closed via `SnapshotIntegrityError`
/// whenever `dropped_any` is set, rather than letting a dropped term collapse
/// the rule to match-any (all-dropped) or silently narrow it (partial-drop).
/// A genuinely-empty input (`application any` / no match application) drops
/// nothing, so `dropped_any == false` and the rule stays match-any.
struct ParsedApplications {
    matches: Vec<ApplicationMatch>,
    dropped_any: bool,
    /// #3712: the FIRST application term found with a semantically-invalid ICMP
    /// field combination — `(application name, reason)`. `None` when every term
    /// is well-formed. The caller fails the whole snapshot closed via
    /// `SnapshotIntegrityError::InvalidApplicationIcmpFields`, naming the rule
    /// (which `parse_applications` does not have). Detected regardless of
    /// `dropped_any` so a rule mixing a bad-ICMP term with an unparseable one
    /// still surfaces the ICMP diagnostic when protocol/port parse.
    invalid_icmp: Option<(String, &'static str)>,
    /// #14312: the FIRST application term found with a port on a
    /// non-port-bearing protocol — `(application name, reason, protocol)`.
    /// `None` when every term is well-formed. The caller fails the whole
    /// snapshot closed via
    /// `SnapshotIntegrityError::InvalidApplicationPortProtocol`, naming the
    /// rule (which `parse_applications` does not have). Detected regardless
    /// of `dropped_any` / `invalid_icmp` so a rule mixing offenders still
    /// surfaces a diagnostic when protocol/port parse.
    invalid_port_protocol: Option<(String, &'static str, u8)>,
}

#[derive(Clone, Copy)]
enum DnsUnavailableQuarantineSide {
    Source,
    Destination,
}

fn dns_unavailable_quarantine_side(
    term: &PolicyApplicationSnapshot,
) -> Option<DnsUnavailableQuarantineSide> {
    if !term.source_port.is_empty()
        || !term.destination_port.is_empty()
        || term.icmp_type.is_some()
        || term.icmp_code.is_some()
        || term.inactivity_timeout.is_some()
    {
        return None;
    }
    match (term.name.as_str(), term.protocol.as_str()) {
        (
            DNS_UNAVAILABLE_SOURCE_QUARANTINE_SENTINEL,
            DNS_UNAVAILABLE_SOURCE_QUARANTINE_SENTINEL,
        ) => Some(DnsUnavailableQuarantineSide::Source),
        (
            DNS_UNAVAILABLE_DESTINATION_QUARANTINE_SENTINEL,
            DNS_UNAVAILABLE_DESTINATION_QUARANTINE_SENTINEL,
        ) => Some(DnsUnavailableQuarantineSide::Destination),
        _ => None,
    }
}

fn parse_applications(
    terms: &[PolicyApplicationSnapshot],
    quarantine_terms: usize,
) -> ParsedApplications {
    let mut out = Vec::with_capacity(terms.len().saturating_sub(quarantine_terms));
    let mut dropped_any = false;
    let mut invalid_icmp: Option<(String, &'static str)> = None;
    let mut invalid_port_protocol: Option<(String, &'static str, u8)> = None;
    for term in terms {
        // #17722: side-specific Go markers are control metadata, not
        // application matcher terms. Other unrepresentable terms still set
        // dropped_any and reject the whole snapshot.
        if dns_unavailable_quarantine_side(term).is_some() {
            continue;
        }
        let Some(protocol) = parse_protocol(&term.protocol) else {
            dropped_any = true;
            continue;
        };
        let Some(source_ports) = parse_port_spec(&term.source_port) else {
            dropped_any = true;
            continue;
        };
        let Some(destination_ports) = parse_port_spec(&term.destination_port) else {
            dropped_any = true;
            continue;
        };
        // #3712: reject the two semantically-invalid ICMP field combinations the
        // compiled matcher (`from_matches`/`matches`) would otherwise turn into a
        // wrong-behaving term. Record the FIRST offender; the caller rejects the
        // whole snapshot fail-closed (see `InvalidApplicationIcmpFields`). The
        // non-ICMP-protocol case is checked first because on a non-ICMP protocol
        // ANY icmp field is meaningless (the term can never match), whereas the
        // code-without-type case is only relevant once the protocol is ICMP.
        if invalid_icmp.is_none() {
            let icmp_family = protocol == PROTO_ICMP || protocol == PROTO_ICMPV6;
            if (term.icmp_type.is_some() || term.icmp_code.is_some()) && !icmp_family {
                invalid_icmp = Some((
                    term.name.clone(),
                    "icmp-type/icmp-code set on a non-ICMP protocol",
                ));
            } else if term.icmp_code.is_some() && term.icmp_type.is_none() {
                invalid_icmp = Some((term.name.clone(), "icmp-code set without icmp-type"));
            }
        }
        // #14312: reject any port on a protocol that presents no extracted
        // L4 ports. Uses the parsed ranges (not the raw strings) so named
        // ports (e.g. "dns") and ranges count exactly as the matcher sees
        // them. TCP/UDP are the only port-bearing protocols
        // (`ip_proto::has_l4_ports`); this also covers an ICMP-typed term
        // whose ports `from_matches` would silently discard, and SCTP
        // (wire ports never extracted). Destination is checked first to
        // mirror the Go `ApplicationMatchDrops` ordering.
        if invalid_port_protocol.is_none()
            && protocol != PROTO_TCP
            && protocol != PROTO_UDP
            && (!source_ports.is_empty() || !destination_ports.is_empty())
        {
            let reason = if !destination_ports.is_empty() {
                "destination-port set on a non-port-bearing protocol"
            } else {
                "source-port set on a non-port-bearing protocol"
            };
            invalid_port_protocol = Some((term.name.clone(), reason, protocol));
        }
        out.push(ApplicationMatch {
            protocol,
            source_ports,
            destination_ports,
            // #3020: carry the optional ICMP type/code constraint through to the
            // compiled matcher. A non-ICMP term simply has these as None.
            icmp_type: term.icmp_type,
            icmp_code: term.icmp_code,
            // #3227: carry the per-application inactivity timeout through to the
            // compiled matcher so a session admitted by this term can stamp it.
            // A 0 seconds value collapses to None (use-global) so the override
            // is only set when the operator configured a positive timeout.
            // #3714: the upper bound (86400 s, mirroring the Go `appTimeoutMax`
            // commit gate) is enforced at the single seconds→ns conversion
            // authority `session::app_inactivity_timeout_ns`, which every value
            // that persists on a session or rides the sync wire funnels through
            // — so a corrupt/mixed-version `4294967295` here is clamped before
            // it can stamp a never-expiring idle timeout.
            inactivity_timeout: term.inactivity_timeout.filter(|&t| t > 0),
        });
    }
    ParsedApplications {
        matches: out,
        dropped_any,
        invalid_icmp,
        invalid_port_protocol,
    }
}

/// Resolve a policy application term's protocol token to its IANA number.
///
/// #2124: extended to map the named IANA protocols Junos / the Go
/// `validateProtocol` accept (`sctp`/`esp`/`ah`/`vrrp`/`igmp`/`pim`/`egp`) to
/// their numbers, so a policy that matches only those protocols is honored
/// instead of silently failing OPEN to match-any. Returning `None` for an
/// unparseable token records a dropped term in `parse_applications`; a rule with
/// ANY dropped term is then rejected as a `SnapshotIntegrityError` (fail closed)
/// rather than collapsing to match-any (all-dropped) or silently narrowing
/// (partial-drop) — see `parse_applications` / `parse_policy_state_with_counters`.
///
/// The numeric `_ => parse::<u8>()` arm is preserved, so a config that names a
/// protocol numerically (e.g. `protocol 132`) still parses. Numbers MUST match
/// `crate::ip_proto` / the centralized Go `appid.ProtocolNumber` table.
fn parse_protocol(protocol: &str) -> Option<u8> {
    // #16134: delegate to the strict SSOT resolver so the policy carrier
    // cannot drift from the filter/DNAT carriers. proto_number rejects
    // "" (None — a protocol-less term drops and fails the snapshot closed,
    // exactly as the explicit "" arm did), resolves every Junos alias the
    // Go SSOT (appid.ProtocolNumber) resolves, and accepts ONLY canonical
    // raw ASCII-decimal numerics: the previous `parse::<u8>()` fallback
    // also accepted "+6", " 6" and "6 ", which ProtocolNumber rejects — a
    // corrupt/non-Go snapshot carrying such a token therefore decoded to a
    // real protocol here while the Go mirror reported it unrepresentable.
    // "0" still resolves to Some(0) (HOPOPT, distinct from unknown).
    crate::ip_proto::proto_number(protocol)
}

fn parse_port_spec(spec: &str) -> Option<Vec<PortRange>> {
    if spec.is_empty() {
        return Some(Vec::new());
    }
    let normalized = match spec {
        "http" => "80",
        "https" => "443",
        "ssh" => "22",
        "telnet" => "23",
        "ftp" => "21",
        "ftp-data" => "20",
        "smtp" => "25",
        "dns" => "53",
        "pop3" => "110",
        "imap" => "143",
        "snmp" => "161",
        "ntp" => "123",
        "bgp" => "179",
        "ldap" => "389",
        "syslog" => "514",
        other => other,
    };
    if let Some((low, high)) = normalized.split_once('-') {
        let low = parse_port_u16(low)?;
        let high = parse_port_u16(high)?;
        if low > high {
            return None;
        }
        return Some(vec![PortRange { low, high }]);
    }
    let port = parse_port_u16(normalized)?;
    if port == 0 {
        return None;
    }
    Some(vec![PortRange {
        low: port,
        high: port,
    }])
}

// parse_port_u16 parses a canonical unsigned decimal port token. Rust's u16
// FromStr accepts a leading '+' ("+80" -> Ok(80)), but Junos and the Go commit
// gate (validatePortSpec -> parseCanonicalPort) reject a signed / non-canonical
// port, and the Go capability gate userspacePortSpecRepresentable parses with
// strconv.ParseUint (which also rejects the sign). Accepting "+80" here left
// parse_port_spec MORE lenient than both Go gates — a parser divergence on a
// security leaf (#3606). Reject any token that is not a bare run of ASCII
// decimal digits so all three parsers agree.
//
// #6477: this is the SHARED digit-only helper — the firewall-filter compiler
// (filter/compiler.rs `parse_port_spec`) routes through it too, so all FOUR
// port parsers (Go commit gate, Go capability gate, policy-side Rust,
// filter-side Rust) agree on the same canonical-token acceptance set. Keep it
// the single source of truth for "is this token a canonical port number".
pub(crate) fn parse_port_u16(tok: &str) -> Option<u16> {
    if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    tok.parse::<u16>().ok()
}

fn port_ranges_match(ranges: &[PortRange], port: u16) -> bool {
    ranges.is_empty()
        || ranges
            .iter()
            .any(|range| port >= range.low && port <= range.high)
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;

// #9167: the Rust half of the shared policy-verdict corpus differential. Kept a
// sibling submodule of policy.rs (not of policy_tests.rs) so it reaches the
// pub(crate) evaluator directly, the same way policy_tests.rs does.
#[cfg(test)]
#[path = "policy_verdict_corpus_9167.rs"]
mod policy_verdict_corpus_9167;

#[cfg(test)]
#[path = "policy_junos_global_9570_tests.rs"]
mod policy_junos_global_9570_tests;

// #10587: generated policy-config/packet property and Go differential rows.
// Kept beside the existing shared-corpus test so it can reach the evaluator's
// crate-private `PolicyState` parser without exposing test-only APIs.
#[cfg(test)]
#[path = "policy_prop_tests/mod.rs"]
mod policy_prop_tests;

#[cfg(test)]
#[path = "policy_functional_zone_16831_tests.rs"]
mod policy_functional_zone_16831_tests;
