// NAT runtime module — split per #1542.
//
// The previous single-file `userspace-dp/src/nat.rs` (~1605 LOC)
// mixed six independent concerns: NatDecision (the cross-cutting
// output type), source NAT rule parsing/matching, pool-mode port
// allocator + persistent lease state machine, destination NAT
// table, static 1:1 NAT, and pool status aggregation. The split
// localizes the allocator's rollback/release/expiration invariants
// to `allocator/` (mod.rs facade + deterministic.rs + occupancy.rs,
// #16135), keeps DNAT and static NAT tables in their own
// files, and aggregates pool status alongside the cross-cutting
// type at the module root.
//
// Submodules are intentionally private; `mod.rs` is the curated
// public namespace and re-exports the `pub(crate)` symbols that
// external callers reach as `crate::nat::*`. Cross-submodule
// internal items use `pub(super)` and are NOT re-exported here.
//
// #6988: `source` is itself a directory now. It reached 3315 LOC —
// the [REFACTOR] tier is 2000 — so six clusters moved into
// `source/{failure,expand,release,synced,nat64_ports,match_rules}.rs`
// as pure code motion at the #7860 merge (22b9cb22d0, 2026-08-28),
// leaving `source/mod.rs` at 1367 at the split commit
// d85c20ffdf (1466 at the #7860 merge, which also brought master-side changes). The clusters were chosen by
// dependency COST, not by name: the whole split needed two
// visibility widenings and one respelling, all enumerated in
// `source/mod.rs` and verified at that merge by
// `scripts/verify-nat-source-split-6988.py`, which reconstructs the
// pre-split file byte-for-byte (pinned --base/--split refs; it
// checks the split merge, not the current tree).
//
// A CAUTION this split paid for: `pub(super)` means something
// different at each depth. `expand_pool_address` was `pub(super)` in
// `nat::source` — i.e. visible HERE — and moving it one level deeper
// silently narrowed it to `pub(in crate::nat::source)`, breaking
// `tests_aggregate_budget.rs` with E0603. Anything moved deeper that
// this module still names must be spelled `pub(in crate::nat)`.

use crate::protocol::NatRuleCounterStatus;
use rustc_hash::FxHashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

mod allocator;
mod destination;
#[cfg(test)]
pub(crate) mod gap_barrier_11478;
// #8121: idle persistent-NAT lease export/import — the population session
// sync provably cannot reach (a lease with zero flows has no session).
mod idle_lease_sync_8121;
pub(crate) use allocator::{
    NatAuditObjectKey, NatAuditViolation, NatLogEvent, NatLogKind, PbaBlockSyncRecord, PcpFilter,
    PcpPinError, PcpPinGrant, PcpPinRequest, PcpSyncRecord,
};
pub(crate) use idle_lease_sync_8121::{
    DeterministicPortedIdentity, DisplayLeaseRecord, IdleLeaseImport, IdleLeaseRecord,
};
// #6751 PR 2/3: the node-lifetime interface-mode translated-identity registry.
mod iface_registry;
mod source;
mod static_nat;
mod status;

// Tests split out of nat/tests.rs into per-subject sibling files
/// #7481: rewrite a tolerated prefix-length spelling to its canonical decimal
/// form — `/+24`, `/024` and `/0024` all become `/24`.
///
/// THE GRAMMAR IS STATED HERE RATHER THAN INHERITED, because no parser we build
/// on is self-consistent about it. Measured over one corpus:
///
/// | literal            | Go net.ParseCIDR | ipnet::IpNet | u8::from_str |
/// |--------------------|------------------|--------------|--------------|
/// | `10.0.0.0/024`     | accept           | **reject**   | accept       |
/// | `2001:db8::/064`   | accept           | **ACCEPT**   | accept       |
/// | `2001:db8::/0064`  | accept           | reject       | accept       |
/// | `10.0.0.0/+24`     | reject           | reject       | **accept**   |
///
/// `ipnet` disagrees with ITSELF across address families on zero padding — v6
/// takes a three-digit `064`, v4 refuses `024`. Nobody would choose that; it is
/// an artifact of two parse paths inside a dependency, and it means single-
/// sourcing the Rust side onto `IpNet` still would not have produced one
/// grammar.
///
/// NORMALIZE RATHER THAN REJECT. Refusing the odd spellings is the reject-only
/// direction and would normally win, but #7145's test says why it does not
/// here: a box committed with `match source-address 1.2.3.4/024` is forwarding
/// today, and a validator widened to refuse a working value bricks that
/// operator's next commit (#1960). Both spellings are UNAMBIGUOUS, so
/// normalizing loses no information and there is no wrong interpretation to
/// pick. The danger was never the spelling — it was the DISAGREEMENT.
///
/// `pkg/config`'s `normalizeNATPrefixLen` is the twin;
/// `testdata/nat_match_prefix_corpus.txt` is the shared corpus binding them.
pub(crate) fn normalize_nat_prefix_len(s: &str) -> String {
    let Some(i) = s.find('/') else {
        return s.to_string(); // bare host address; nothing to normalize
    };
    let (addr, rest) = s.split_at(i + 1);
    let mut mask = rest.strip_prefix('+').unwrap_or(rest);
    // Strip leading zeros but keep the last digit, so "/0" survives.
    while mask.len() > 1 && mask.starts_with('0') {
        mask = &mask[1..];
    }
    format!("{addr}{mask}")
}

// (#4409, pure code motion); each is a `#[path]` child module of `nat`.
#[cfg(test)]
#[path = "tests_destination.rs"]
mod tests_destination;
#[cfg(test)]
#[path = "tests_dnat_poison_14947.rs"]
mod tests_dnat_poison_14947;
#[cfg(test)]
#[path = "tests_idle_lease_sync_8121.rs"]
mod tests_idle_lease_sync_8121;
#[cfg(test)]
#[path = "tests_match_counters_8447.rs"]
mod tests_match_counters_8447;
#[cfg(test)]
#[path = "tests_persistent_admission_8447.rs"]
mod tests_persistent_admission_8447;
#[cfg(test)]
#[path = "tests_pool.rs"]
mod tests_pool;
#[cfg(test)]
#[path = "tests_source.rs"]
mod tests_source;
#[cfg(test)]
#[path = "tests_static.rs"]
mod tests_static;
// #7560 residual: the derived report gate (nat64 omitted a field from its own).
#[cfg(test)]
mod tests_reseed_report_gate_7560;
// #7481: the Rust half of the shared NAT match-prefix corpus differential.
#[cfg(test)]
#[path = "tests_aggregate_budget.rs"]
mod tests_aggregate_budget;
#[cfg(test)]
#[path = "tests_counter.rs"]
mod tests_counter;
#[cfg(test)]
#[path = "tests_dnat_proto.rs"]
mod tests_dnat_proto;
#[cfg(test)]
#[path = "tests_iface.rs"]
mod tests_iface;
#[cfg(test)]
#[path = "tests_iface_pool_drain_7717.rs"]
mod tests_iface_pool_drain_7717;
#[cfg(test)]
#[path = "tests_iface_pool_overlap_7717.rs"]
mod tests_iface_pool_overlap_7717;
#[cfg(test)]
#[path = "tests_l4_match.rs"]
mod tests_l4_match;
#[cfg(test)]
#[path = "tests_pool_overlap_6979.rs"]
mod tests_pool_overlap_6979;
#[cfg(test)]
#[path = "tests_pool_overlap_8115.rs"]
mod tests_pool_overlap_8115;
#[cfg(test)]
#[path = "tests_pool_shared_notrans_pat_10190.rs"]
mod tests_pool_shared_notrans_pat_10190;
#[cfg(test)]
#[path = "tests_prefix_corpus_7481.rs"]
mod tests_prefix_corpus_7481;
#[cfg(test)]
#[path = "tests_scope.rs"]
mod tests_scope;
// #15948: NAT allocator/scope regression cells (H31-01/02/03).
#[cfg(test)]
#[path = "tests_15948.rs"]
mod tests_15948;
// #16013: per-source fairness for persistent NAT leases.
#[cfg(test)]
#[path = "tests_persistent_per_source_16013.rs"]
mod tests_persistent_per_source_16013;

// #4800: SNAT pool allocator `live` map-mutex contention accounting.
#[cfg(test)]
#[path = "tests_newflow_lock.rs"]
mod tests_newflow_lock;

// #9130: the deterministic-CGNAT allocator's mutex SCOPE around the block probe.
#[cfg(test)]
#[path = "tests_det_lock_scope_9130.rs"]
mod tests_det_lock_scope_9130;
// #10721: deterministic PAT continues through address-only collisions.
#[cfg(test)]
#[path = "tests_deterministic_collision_10721.rs"]
mod tests_deterministic_collision_10721;
// #14091: deterministic NAPT64 BIB regression.
#[cfg(test)]
#[path = "tests_deterministic_bib_14091.rs"]
mod tests_deterministic_bib_14091;
// #14625: deterministic->PAT flip strands no-recycle frees in a reused allocator.
#[cfg(test)]
#[path = "tests_det_flip_14625.rs"]
mod tests_det_flip_14625;

// #9131: the address-only PERSISTENT allocator's sibling-address fallback.
#[cfg(test)]
#[path = "tests_addr_only_sibling_9131.rs"]
mod tests_addr_only_sibling_9131;
// #13690: round-robin address-only allocations retain the selected pool index.
#[cfg(test)]
#[path = "tests_addr_only_index_13690.rs"]
mod tests_addr_only_index_13690;
// #14622: address-only reseed carry + deterministic mint retain the pool index.
#[cfg(test)]
#[path = "tests_addr_only_reseed_14622.rs"]
mod tests_addr_only_reseed_14622;
// #14671: idle persistent address-only leases block duplicate (ip,port) mints.
#[cfg(test)]
#[path = "tests_addr_only_persistent_idle_14671.rs"]
mod tests_addr_only_persistent_idle_14671;
// #10018: PersistentSourceKey must include routing scope so overlapping
// subscribers in different VRFs cannot share a persistent NAT lease.
#[cfg(test)]
#[path = "tests_persistent_inbound_reader_15936.rs"]
mod tests_persistent_inbound_reader_15936;
#[cfg(test)]
#[path = "tests_persistent_nonzone_15133.rs"]
mod tests_persistent_nonzone_15133;
#[cfg(test)]
#[path = "tests_persistent_scope_10018.rs"]
mod tests_persistent_scope_10018;
#[cfg(test)]
#[path = "tests_persistent_zone_14322.rs"]
mod tests_persistent_zone_14322;
// #16017: persistent permit tightening revokes stored any-remote grants.
#[cfg(test)]
#[path = "tests_persistent_permit_16017.rs"]
mod tests_persistent_permit_16017;
#[cfg(test)]
#[path = "tests_synced_persistent_zones_15676.rs"]
mod tests_synced_persistent_zones_15676;
// #16011: RFC 6056 keyed PAT port selection.
#[cfg(test)]
#[path = "tests_16011.rs"]
mod tests_16011;
// #16035: freed PAT ports on small pools sit out a minimum reuse delay.
#[cfg(test)]
#[path = "tests_16035.rs"]
mod tests_16035;
// #18713: small-pool hold HA standby exemption, TCP exemption, per-remote
// keying, and 256 per-address threshold boundaries.
#[cfg(test)]
#[path = "tests_small_pool_hold_18713.rs"]
mod tests_small_pool_hold_18713;
// #19245: large pools retain zero recycle-ring tokens and free in O(1).
#[cfg(test)]
#[path = "tests_19245.rs"]
mod tests_19245;
// #19406: keyed PAT fresh-port probe word-skipping and small-pool quarantine mask.
#[cfg(test)]
#[path = "tests_19406.rs"]
mod tests_19406;
// #17028: persistent-lease join/retire parity across all six modes.
#[cfg(test)]
#[path = "tests_join_parity_17028.rs"]
mod tests_join_parity_17028;
// #9874: authored-but-empty source-NAT match poison (fail-closed drop).
#[cfg(test)]
#[path = "tests_empty_match_poison_9874.rs"]
mod tests_empty_match_poison_9874;
// #15110: persistent siblings must carry as lease joins on a pool reseed.
#[cfg(test)]
#[path = "tests_flowless_index_15116.rs"]
mod tests_flowless_index_15116;
#[cfg(test)]
#[path = "tests_flowless_dnat_scan_19246.rs"]
mod tests_flowless_dnat_scan_19246;
#[cfg(test)]
#[path = "tests_reseed_persistent_siblings_15110.rs"]
mod tests_reseed_persistent_siblings_15110;
// #15790 (G33-01): multi-port same-external-IP static NAT must keep
// every port key in the `dnat_by_dst` index (entry-extend, not
// insert), and the `snat` / `nat_local_match_possible` probes must be
// index-routed rather than whole-map scans.
#[cfg(test)]
#[path = "tests_static_multiport_index_15790.rs"]
mod tests_static_multiport_index_15790;
#[cfg(test)]
#[path = "tests_synced_det_v4_15267.rs"]
mod tests_synced_det_v4_15267;
// #16481: deterministic NAT64 reseed carries retained tuples on pool-length change.
#[cfg(test)]
#[path = "tests_det_reseed_16481.rs"]
mod tests_det_reseed_16481;
// #17033: synced PAT refresh counts as an idempotent reuse.
#[cfg(test)]
#[path = "tests_reenter_17033.rs"]
mod tests_reenter_17033;
// #19244: cross-allocator peer-ownership probes must not nest live locks.
#[cfg(test)]
#[path = "tests_cross_alloc_deadlock_19244.rs"]
mod tests_cross_alloc_deadlock_19244;
// #19314: live carry-successor propagation across pool-edit generations.
#[cfg(test)]
#[path = "tests_pool_edit_carry_race_19314.rs"]
mod tests_pool_edit_carry_race_19314;

const NAT_SCOPE_TIER_INTERFACE: u8 = 0;
const NAT_SCOPE_TIER_ZONE: u8 = 1;
const NAT_SCOPE_TIER_ROUTING_INSTANCE: u8 = 2;
const NAT_SCOPE_TIER_UNSCOPED: u8 = 3;

/// #16604/#17677: wire token for an explicit `routing-instance default`
/// master-instance scope, stamped by the Go snapshot builders only when no
/// routing-instance named `default` is declared.
pub(crate) const NAT_DEFAULT_ROUTING_INSTANCE_WIRE: &str = "\0xpf-default-routing-instance";

/// #16604/#17677: does a rule's routing-instance scope field match the
/// packet's resolved instance? "" = unscoped (matches any); the wire
/// token = explicit master (matches only ""). Every other value, including
/// a literal "default", matches only that named instance. Go stamps the wire
/// token only when no instance named `default` is declared.
#[inline]
pub(crate) fn nat_ri_matches(rule_ri: &str, packet_ri: &str) -> bool {
    if rule_ri.is_empty() {
        return true;
    }
    if rule_ri == NAT_DEFAULT_ROUTING_INSTANCE_WIRE {
        return packet_ri.is_empty();
    }
    rule_ri == packet_ri
}

/// #16604: is this scope field constrained at all (non-empty, counting
/// the explicit-master token)?
#[inline]
pub(crate) fn nat_ri_constrained(rule_ri: &str) -> bool {
    !rule_ri.is_empty()
}

/// #16604/#17677: normalize a rule's routing-instance scope for scope-KEY
/// purposes (allocator keys, off-supersets, identity). The explicit-master
/// token remains distinct from every named instance, including "default".
#[inline]
pub(crate) fn nat_ri_key(rule_ri: &str) -> &str {
    rule_ri
}

/// Junos NAT context precedence: interface > zone > routing-instance >
/// unscoped. For malformed multi-axis scopes, the most-specific set field
/// ranks first; the matchers still require every set field to match.
#[inline]
fn nat_scope_tier(from_interface: &str, from_zone: &str, from_ri: &str) -> u8 {
    if !from_interface.is_empty() {
        NAT_SCOPE_TIER_INTERFACE
    } else if !from_zone.is_empty() {
        NAT_SCOPE_TIER_ZONE
    } else if !from_ri.is_empty() {
        NAT_SCOPE_TIER_ROUTING_INSTANCE
    } else {
        NAT_SCOPE_TIER_UNSCOPED
    }
}

/// #3096: per-flow interface / routing-instance identity passed into the NAT
/// match path so an interface- or routing-instance-scoped rule-set matches
/// only its named traffic. The forwarding layer resolves each ifindex to its
/// config name and routing-instance (VRF) before matching; the strings are
/// borrowed for the duration of the lookup (no per-flow allocation). All
/// fields default to "" (the unscoped / default-VRF case), so a zone-only or
/// global rule-set is unaffected.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct NatScopeCtx<'a> {
    pub(crate) ingress_ifname: &'a str,
    pub(crate) egress_ifname: &'a str,
    pub(crate) ingress_routing_instance: &'a str,
    pub(crate) egress_routing_instance: &'a str,
    /// #9062: the flow's routing domain -- `SessionKey.routing_domain`, passed
    /// through rather than re-derived, so the flow key this scope builds is the
    /// same one the release and HA-sync paths compute from the SessionKey.
    ///
    /// The instance NAMES above scope which RULE matches; this scopes the
    /// flow's IDENTITY under that rule. They are different questions and the
    /// second one has to agree with the session layer.
    pub(crate) routing_domain: u32,
}

pub(crate) use allocator::allocator_capacity;
// #18698: tests outside `nat` that free and re-reserve a small-pool port must
// step past the #16035 quarantine; they read its length from here.
#[cfg(test)]
pub(crate) use allocator::PAT_PORT_QUARANTINE_NS_FOR_TEST;
pub(crate) use allocator::{
    DeterministicV4, DeterministicV6, MAX_NAT_HOLDER_WORKERS, MAX_PERSISTENT_NAT_LEASE_LIFETIME_NS,
    MIN_PERSISTENT_NAT_LEASE_TIMEOUT_NS, Nat64HolderSnapshot, NatHolder, PersistentInbound,
    PersistentLeaseHold, PersistentLeaseOwner, PersistentSourceKey, PortAllocator, ReseedOutcome,
    SourceNatReservationSnapshot, DETERMINISTIC_NAT64_BIB_TIMEOUT_NS,
    deterministic_indices_v4,
};
pub(crate) use destination::{DnatLookup, DnatTable};
pub(crate) use iface_registry::{
    INTERFACE_SNAT_IDENTITY_EXHAUSTION, INTERFACE_SNAT_PAT_COLLISIONS,
    INTERFACE_SNAT_REGISTRY_CAP_EXHAUSTION, INTERFACE_SNAT_SYNC_IDENTITY_CONFLICT_DROPS,
    InterfaceNatAllocators, conflicts_with_local_control_tuple,
};
pub(crate) use source::{
    MAX_POOL_PREFIX_HOSTS,
    PersistentNatPermit,
    // #8115 R3: the peer index type, the allocator-level query, and the
    // cross-feature wiring pass NAT64 needs.
    PoolAddressOwners,
    SourceNatFailure,
    SourceNatFailureReason,
    SourceNatFlowKey,
    SourceNatLookup,
    SourceNatRule,
    SyncedNatZones,
    SyncedSourceNatDomains,
    allocate_nat64_pool_port,
    allocate_nat64_pool_port_deterministic_v6,
    allocate_nat64_pool_port_excluding,
    flowless_source_nat_rule_possible,
    match_source_nat_result_for_tuple_with_icmp,
    iface_peer_idle_any_contended,
    nat64_identity_excluded,
    nat64_interface_owns,
    nat64_peer_or_interface_owns_idle_import,
    nat64_refuse_if_interface_owns,
    nat64_rollback_idle_import,
    nat64_refuse_if_peer_owns,
    nat64_refuse_if_static_owns,
    parse_source_nat_rules_with_previous_and_interfaces,
    peer_owns_identity_in,
    release_nat64_pool_port,
    acquire_recorded_persistent_inbound_hold, release_recorded_persistent_inbound_hold, release_source_nat_allocation_for_worker_with_hold,
    release_source_nat_allocation_for_worker_preserving_persistent_hold,
    release_source_nat_pool_allocation_for_worker_preserving_persistent_hold,
    rollback_source_nat_allocation_for_worker_preserving_persistent_hold,
    rollback_source_nat_pool_allocation_for_worker_preserving_persistent_hold,
    release_synced_source_nat_allocation_shared_authority_with_hold,
    release_synced_source_nat_allocation_shared_authority_preserving_persistent_hold,
    release_synced_source_nat_pool_allocation_shared_authority_preserving_persistent_hold,
    rollback_synced_source_nat_allocation_shared_authority_preserving_persistent_hold,
    rollback_recorded_persistent_inbound,
    release_synced_source_nat_allocation_untracked,
    check_nat64_pool_port_for_revalidation,
    reserve_nat64_pool_port,
    reserve_nat64_pool_port_capture_and_replace,
    reserve_nat64_pool_port_for_revalidation,
    reserve_synced_source_nat_allocation_for_worker_preserving_persistent_hold,
    reserve_synced_source_nat_allocation_untracked_preserving_persistent_hold,
    reserve_synced_source_nat_allocation_shared_authority_preserving_persistent_hold,
    reserve_synced_source_nat_allocation_shared_authority_with_hold,
    reserve_synced_source_nat_allocation_shared_authority_with_holder_snapshot_and_hold,
    persistent_inbound_hold_owner_for_synced,
    retained_pool_index_map_v4,
    rollback_source_nat_allocation_for_worker,
    static_owns_wire_identity,
    sync_interface_overlap_peers,
    wire_nat64_overlap_peers,
    wire_nptv6_overlap_peers,
    wire_static_overlap_peers,
};
// #17195: `parse_source_nat_rules` is dead in every build; source/mod.rs gates
// it `#[cfg(test)]`, so the re-export follows that gate.
#[cfg(test)]
pub(crate) use source::{parse_source_nat_rules, parse_source_nat_rules_with_previous};
// #6211 F2: test-only untracked entry points (see their doc comments).
// #9902 review: the address-only `match_source_nat*` wrappers allocate
// Untracked, so they ride the same gate — a production caller would silently
// mint single-holder allocations.
pub(crate) use source::retire_worker_from_pool_rules;
pub(crate) use source::{
    ChallengeSourceNat, RevalidationReserveMode, SourceNatRevalidationOutcome,
    challenge_source_nat_shape, pool_address_ranges_v4,
    revalidate_and_reserve_hairpin_source_nat_rule, revalidate_and_reserve_source_nat_translation,
    source_nat_tuple_translation_possible,
};
#[cfg(test)]
pub(crate) use source::source_nat_translation_matches;
pub(crate) use source::match_source_nat_for_single_rule;
#[cfg(test)]
pub(crate) use source::{
    match_source_nat, match_source_nat_result, match_source_nat_result_for_tuple,
    release_source_nat_allocation, reserve_synced_source_nat_allocation, rollback_source_nat_allocation,
};
// #7560 residual: nat64.rs is the third reseed call site and needs the same note.
pub(crate) use source::report_dropped_leases;
// #7799: the NAT64 mint path checks its precomputed draining-pool allocator list.
// #8447: rule-match outcome counters (process-global).
pub(crate) use source::process_source_nat_match_counters;
// #6979: reachable fro the afxdp coordinator test that binds the retirement
// wiring; the primitive itself stays covered by nat::tests_pool.
pub(crate) use allocator::{RetirePortQuarantine, TranslatedTuple};
pub(crate) use static_nat::{StaticExternalIdentities, StaticNatTable};
#[cfg(test)]
pub(crate) use status::source_nat_pool_statuses;
pub(crate) use status::source_nat_pool_statuses_with_nat64;

/// NatDecision is the cross-cutting output type for every NAT
/// concern (DNAT, SNAT, static, NAT64, NPTv6). It lives at the
/// `nat` module root because it is the only type all submodules
/// produce or consume. Wire-serialized over the HA fabric via
/// `SessionDecision`/`SessionDelta`; field shape and derive set
/// must be preserved bit-for-bit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NatDecision {
    pub(crate) rewrite_src: Option<IpAddr>,
    pub(crate) rewrite_dst: Option<IpAddr>,
    pub(crate) rewrite_src_port: Option<u16>,
    pub(crate) rewrite_dst_port: Option<u16>,
    /// Original ICMP type/code for a stateful source-NAT allocation. The
    /// standby uses this packet identity to select the same typed rule
    /// allocator when reserving the synced translation.
    pub(crate) source_nat_icmp: Option<(u8, u8)>,
    /// When true, this is a NAT64 cross-address-family translation.
    /// The forward session key is IPv6 and the reverse session key is IPv4
    /// (or vice versa for the return direction).
    pub(crate) nat64: bool,
    /// When true, this is an NPTv6 (RFC 6296) stateless prefix translation.
    /// No L4 checksum update is needed -- the prefix rewrite is checksum-neutral.
    pub(crate) nptv6: bool,
}

impl NatDecision {
    pub(crate) fn reverse(
        self,
        original_src: IpAddr,
        original_dst: IpAddr,
        original_src_port: u16,
        original_dst_port: u16,
    ) -> Self {
        Self {
            rewrite_src: self.rewrite_dst.map(|_| original_dst),
            rewrite_dst: self.rewrite_src.map(|_| original_src),
            rewrite_src_port: self.rewrite_dst_port.map(|_| original_dst_port),
            rewrite_dst_port: self.rewrite_src_port.map(|_| original_src_port),
            // #14128: preserve the forward packet's ICMP type/code across
            // the direction swap. `source_nat_icmp` is packet identity
            // (type/code), not direction-scoped translation state: the
            // reverse companion of an ICMP query flow must reconstruct the
            // same forward decision (including its typed rule selection)
            // when the forward half is absent locally. Dropping it made a
            // PAT ICMP mapping look portless on revalidation. The field is
            // only consumed as the forward decision's `packet_icmp` on the
            // reconstructed-forward path and in HA attribution of forward
            // rows (reverse rows are gated `!is_reverse` at import), so
            // carrying it on the reverse decision changes no wire rewrite.
            source_nat_icmp: self.source_nat_icmp,
            nat64: self.nat64,
            nptv6: self.nptv6,
        }
    }

    /// Merge two NAT decisions, preferring fields already set in `self`.
    /// Used to combine a pre-routing DNAT decision with a post-policy SNAT decision.
    pub(crate) fn merge(self, other: NatDecision) -> Self {
        Self {
            rewrite_src: self.rewrite_src.or(other.rewrite_src),
            rewrite_dst: self.rewrite_dst.or(other.rewrite_dst),
            rewrite_src_port: self.rewrite_src_port.or(other.rewrite_src_port),
            rewrite_dst_port: self.rewrite_dst_port.or(other.rewrite_dst_port),
            source_nat_icmp: self.source_nat_icmp.or(other.source_nat_icmp),
            nat64: self.nat64 || other.nat64,
            nptv6: self.nptv6 || other.nptv6,
        }
    }

    /// Semantic equivalence between two forward `NatDecision`s for the same
    /// forward tuple `(forward_src_port, forward_dst_port)`.
    ///
    /// HA session sync materializes `rewrite_src_port = Some(key.src_port)`
    /// (and symmetrically `rewrite_dst_port = Some(key.dst_port)`) for
    /// port-preserving interface SNAT whereas locally originated rows store
    /// `None`, and BPF-mirror sweeps may drop `source_nat_icmp` to `None`.
    /// Every translation-bearing address/family flag, every effective
    /// translated port (any actual PAT port != original port), and any
    /// conflicting `Some(a) != Some(b)` ICMP provenance are compared strictly.
    #[inline]
    pub(crate) fn semantically_eq_forward(
        self,
        other: Self,
        forward_src_port: u16,
        forward_dst_port: u16,
    ) -> bool {
        let Self {
            rewrite_src,
            rewrite_dst,
            rewrite_src_port,
            rewrite_dst_port,
            source_nat_icmp,
            nat64,
            nptv6,
        } = self;
        rewrite_src == other.rewrite_src
            && rewrite_dst == other.rewrite_dst
            && nat64 == other.nat64
            && nptv6 == other.nptv6
            && rewrite_src_port.unwrap_or(forward_src_port)
                == other.rewrite_src_port.unwrap_or(forward_src_port)
            && rewrite_dst_port.unwrap_or(forward_dst_port)
                == other.rewrite_dst_port.unwrap_or(forward_dst_port)
            && (source_nat_icmp.is_none()
                || other.source_nat_icmp.is_none()
                || source_nat_icmp == other.source_nat_icmp)
    }

    /// Semantic match between a forward `NatDecision` (`self`) and a local
    /// canonical reverse `NatDecision` (`reverse_nat`) for the forward tuple
    /// `(original_src, original_dst, original_src_port, original_dst_port)`.
    ///
    /// Compares against `expected_rev = self.reverse(...)` with exact checks on
    /// `rewrite_src`, `rewrite_dst`, `nat64`, and `nptv6`, while tolerating:
    /// - a local `R_canonical` carrying `rewrite_dst_port == None` against a
    ///   round-tripped port-preserving synced forward row carrying
    ///   `self.rewrite_src_port == Some(original_src_port)` (and symmetrically
    ///   `rewrite_src_port == None` against `self.rewrite_dst_port == Some(original_dst_port)`),
    ///   while rejecting any actual PAT translation (`self.rewrite_src_port == Some(p)`
    ///   with `p != original_src_port`), any mismatched explicit reverse port,
    ///   and any reverse `Some(orig)` against forward `None` (#18792 S3-F1);
    /// - one side dropping `source_nat_icmp` to `None` across a BPF-mirror
    ///   sweep, while rejecting conflicting `Some(a) != Some(b)`.
    #[inline]
    pub(crate) fn reverse_canonical_matches(
        self,
        original_src: IpAddr,
        original_dst: IpAddr,
        original_src_port: u16,
        original_dst_port: u16,
        reverse_nat: Self,
    ) -> bool {
        let expected_rev = self.reverse(
            original_src,
            original_dst,
            original_src_port,
            original_dst_port,
        );
        let Self {
            rewrite_src: rev_src,
            rewrite_dst: rev_dst,
            rewrite_src_port: rev_src_port,
            rewrite_dst_port: rev_dst_port,
            source_nat_icmp: rev_icmp,
            nat64: rev_nat64,
            nptv6: rev_nptv6,
        } = reverse_nat;
        let dst_port_matches = rev_dst_port == expected_rev.rewrite_dst_port
            || (rev_dst_port.is_none() && self.rewrite_src_port == Some(original_src_port));
        let src_port_matches = rev_src_port == expected_rev.rewrite_src_port
            || (rev_src_port.is_none() && self.rewrite_dst_port == Some(original_dst_port));
        let icmp_matches = rev_icmp.is_none()
            || expected_rev.source_nat_icmp.is_none()
            || rev_icmp == expected_rev.source_nat_icmp;
        rev_src == expected_rev.rewrite_src
            && rev_dst == expected_rev.rewrite_dst
            && rev_nat64 == expected_rev.nat64
            && rev_nptv6 == expected_rev.nptv6
            && dst_port_matches
            && src_port_matches
            && icmp_matches
    }
}

/// #2218: one per-rule NAT translation hit counter. Lock-free atomic
/// packets+bytes pair, captured at rule-build time as an `Arc` and
/// incremented from the cold (session-miss) path only — exactly the
/// `PolicyRuleCounter` pattern (policy.rs). `add` is the only mutation on
/// the increment side: a single `fetch_add(1)` for packets plus a
/// conditional bytes add, no allocation, no lock.
///
/// #3830 — `reset` (operator `clear` of NAT hit counters) removes the
/// observed pre-clear total with an atomic `fetch_sub` rather than a
/// `store(0)`. A `store(0)` unconditionally overwrites the field, so a
/// per-flow `add` (the cold-path relaxed `fetch_add`) landing in the same
/// instant as a `clear` would be clobbered — the clear silently ate a real
/// post-clear hit. `fetch_sub(observed)` subtracts only the amount `reset`
/// read: because both the increment and the subtraction are atomic RMWs on
/// the same location they serialize in the modification order (no lost
/// update), so a concurrent post-clear increment survives. This mirrors the
/// #3782 `PolicyRuleCounter::reset` fix; it is NARROWER here — the NAT
/// counter increments once per-flow on the cold path with no coalescer and
/// no generation/epoch guard, so there is no pending-batch replay to fence.
/// Like the policy counter it keeps the write side off a lock/seqcount
/// (#3451); the only residual is a bounded ns-scale attribution skew for a
/// count landing exactly at the clear instant, consistent with the
/// advisory-telemetry eventual-consistency contract these counters accept.
#[derive(Debug, Default)]
pub(crate) struct NatRuleCounter {
    packets: AtomicU64,
    bytes: AtomicU64,
}

impl NatRuleCounter {
    /// Count one committed translated flow: +1 packet and +packet_len bytes.
    /// Per-flow semantic (not per-packet) — fired once when a new translated
    /// session is installed, so the bytes are the trigger packet's length.
    #[inline]
    pub(crate) fn add(&self, packet_len: u64) {
        self.packets.fetch_add(1, Ordering::Relaxed);
        if packet_len != 0 {
            self.bytes.fetch_add(packet_len, Ordering::Relaxed);
        }
    }

    fn reset(&self) {
        // #3830: observe the current (pre-clear) totals, then remove EXACTLY
        // that amount with an atomic `fetch_sub` rather than `store(0)`.
        //
        // A `store(0)` unconditionally overwrites the field, so a legitimate
        // per-flow hit recorded by a worker on the cold path in the same
        // instant as this clear (a relaxed `fetch_add` via `add`) would be
        // clobbered — the clear silently ate a real post-clear packet.
        // `fetch_sub(observed)` subtracts only the pre-clear amount we read:
        // whatever a concurrent worker `fetch_add`s survives, because both
        // are atomic RMWs on the same location and serialize in the
        // modification order (no lost update). See the type doc and #3782
        // (`PolicyRuleCounter::reset`, the same clobber class).
        let observed_packets = self.packets.load(Ordering::Relaxed);
        let observed_bytes = self.bytes.load(Ordering::Relaxed);
        self.subtract_observed(observed_packets, observed_bytes);
    }

    /// #3830: remove exactly `observed_*` from the shared totals with atomic
    /// `fetch_sub`s rather than a `store(0)` (see [`reset`](Self::reset) for
    /// why). Split out as the clear's subtraction step so the reset/increment
    /// interleaving can be driven deterministically in tests: the invariant is
    /// that a concurrent post-clear `add` applied between the observation in
    /// `reset` and this call is preserved, not wiped.
    ///
    /// `observed_*` is always `<=` the current total — the cold-path increment
    /// only ever `fetch_add`s (monotonic) and `reset` is the sole subtractor,
    /// called from `NatCounterStore::clear` under the registry mutex so clears
    /// are serialized — therefore neither `fetch_sub` can underflow.
    #[inline]
    fn subtract_observed(&self, observed_packets: u64, observed_bytes: u64) {
        if observed_packets != 0 {
            self.packets.fetch_sub(observed_packets, Ordering::Relaxed);
        }
        if observed_bytes != 0 {
            self.bytes.fetch_sub(observed_bytes, Ordering::Relaxed);
        }
    }

    pub(crate) fn snapshot(&self, counter_id: u32) -> NatRuleCounterStatus {
        NatRuleCounterStatus {
            counter_id,
            packets: self.packets.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
        }
    }
}

type NatCounterRegistry = FxHashMap<u32, Arc<NatRuleCounter>>;

/// #2218: registry of per-rule NAT hit counters keyed by the
/// compiler-assigned `counter_id`. Cheaply cloneable (`Arc`), so the
/// coordinator owns one and threads `&self.nat_counters` into the
/// forwarding-state build, exactly mirroring `PolicyCounterStore`.
/// `counter_id == 0` is the "no per-rule counter" sentinel and is never
/// stored — `rule_counter(0)` returns `None`.
///
/// #2255: the `counter_id` is a STABLE key-derived hash (a function of the
/// rule's identity, not its config position), so a config reorder/removal can
/// no longer reuse a numeric id for a different rule. `reconcile_ids` retains
/// only the ids present in the new snapshot, and a retained id always refers to
/// the SAME rule it did before — no cross-rule mis-attribution by construction.
#[derive(Clone, Debug, Default)]
pub(crate) struct NatCounterStore {
    counters: Arc<Mutex<NatCounterRegistry>>,
    /// #4718: cumulative NAT reconcile parse/validation failures, partitioned
    /// by the builder that rejected or repaired the configured field. Shared
    /// behind `Arc`s so cloned stores update the coordinator-visible totals.
    source_parse_errors: Arc<AtomicU64>,
    destination_parse_errors: Arc<AtomicU64>,
    static_parse_errors: Arc<AtomicU64>,
    /// #6823: the `record_parse_error` DETAILS, captured in test builds so a
    /// test can bind what the operator is told and not merely how many drops
    /// happened. Two drops with different causes are indistinguishable by
    /// `parse_errors` alone, and the message is the whole operator-facing
    /// half of #4718's loud-skip doctrine — an actionless DNAT rule reported
    /// as an "unparseable pool address" sends someone hunting a
    /// serialization bug instead of the malformed config rule that
    /// `xpf_nat_rules_lenient_terminal_action` (#7640) is already flagging.
    /// Compiled out of production builds entirely.
    #[cfg(test)]
    parse_error_details: Arc<Mutex<Vec<String>>>,
}

impl NatCounterStore {
    /// Resolve (get-or-insert) the shared counter for `counter_id`. Returns
    /// `None` for the reserved id 0 so a rule without a per-rule counter
    /// carries `hit_counter: None` and the increment site skips it.
    pub(crate) fn rule_counter(&self, counter_id: u32) -> Option<Arc<NatRuleCounter>> {
        if counter_id == 0 {
            return None;
        }
        // #6568 (member 6): a poisoned lock must not PANIC here. This runs on
        // the NAT translation path, so `.expect` turned one unrelated panic
        // (whatever poisoned the mutex) into a panic on every subsequent
        // packet that consults a rule counter — panic amplification that
        // converts a single worker fault into a forwarding outage.
        //
        // A counter is DIAGNOSTIC state: losing an increment is a reporting
        // gap, never a forwarding decision. Recover the guard and carry on —
        // `PoisonError::into_inner` yields the map, which is structurally
        // intact (the poisoning thread panicked, it did not corrupt the
        // BTreeMap), so the counters keep working through the incident.
        let mut counters = match self.counters.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(counter) = counters.get(&counter_id) {
            return Some(counter.clone());
        }
        let counter = Arc::new(NatRuleCounter::default());
        counters.insert(counter_id, counter.clone());
        Some(counter)
    }

    /// #6995: the stored counter ids, for the rejected-build rollback in
    /// `forwarding_build`.
    ///
    /// `rule_counter` GET-OR-INSERTS, and the source / static / destination NAT
    /// reconcilers call it inside the fallible builder AHEAD of the NPTv6,
    /// filter and CoS belts — so a build those belts reject used to leave a row
    /// per candidate-only NAT rule behind here. Unlike the policy half that is
    /// NOT memory-only: `snapshots()` below emits one row per stored id
    /// regardless of value, and that feeds `ProcessStatus.nat_rule_counters`,
    /// so the residue reached the operator status surface. The builder captures
    /// this set before it starts and restores it via `reconcile_ids` on `Err`.
    pub(crate) fn tracked_ids(&self) -> Vec<u32> {
        let counters = crate::sync_util::lock_tolerant(&self.counters);
        let mut ids: Vec<u32> = counters.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// Retain only counters whose id is in `active_ids`, dropping the
    /// `Arc<NatRuleCounter>` for rules removed by a config change. Mirrors
    /// `PolicyCounterStore::reconcile_rules`.
    ///
    /// #6995 also uses this as the rejected-build ROLLBACK, passing the id set
    /// captured before the build. That reuse is sound because the operation is
    /// a retain: handing it the pre-build set can only evict ids the rejected
    /// build itself created, never a row carrying live cumulative totals.
    pub(crate) fn reconcile_ids(&self, active_ids: &[u32]) {
        let active: rustc_hash::FxHashSet<u32> =
            active_ids.iter().copied().filter(|&id| id != 0).collect();
        crate::sync_util::lock_tolerant(&self.counters).retain(|id, _| active.contains(id));
    }

    /// Reset every stored counter to zero (operator `clear` of NAT hit
    /// counters). Mirrors `PolicyCounterStore::clear`.
    pub(crate) fn clear(&self) {
        for counter in crate::sync_util::lock_tolerant(&self.counters).values() {
            counter.reset();
        }
    }

    /// One status row per stored counter_id, regardless of whether its
    /// packet/byte value is zero. Every stored id is non-zero: counter_id 0 is
    /// the "no per-rule counter" sentinel and is never stored (see
    /// `rule_counter`), so it never appears as a row. Matches
    /// `PolicyState::counter_snapshots`, which emits one row per rule.
    pub(crate) fn snapshots(&self) -> Vec<NatRuleCounterStatus> {
        let counters = crate::sync_util::lock_tolerant(&self.counters);
        counters
            .iter()
            .map(|(&id, counter)| counter.snapshot(id))
            .collect()
    }

    /// #4718: record one NAT reconcile PARSE failure and surface it LOUDLY.
    ///
    /// The three sibling NAT snapshot reconcilers — `DnatTable::from_snapshots`
    /// (destination.rs), `StaticNatTable::from_snapshots` (static_nat.rs), and
    /// `parse_source_nat_rules_with_previous` via `parse_match_prefix`
    /// (source.rs) — drop a rule or match prefix whose IP/prefix/pool field the
    /// Go control plane emitted but this helper cannot parse. That data path is
    /// an INTERNAL inconsistency: the Go commit-check already validates operator
    /// config, so an unparseable field here means a mixed-version peer-sync, a
    /// serialization bug, or a missed Go validation edge — never an
    /// operator-present commit. The correct posture is defense-in-depth: DROP
    /// ONLY the bad rule so the VALID rules in the same batch still install (a
    /// single malformed rule must not take down all NAT — that would be a worse
    /// availability outcome than one silently-absent translation), but make the
    /// drop OBSERVABLE.
    ///
    /// Pre-#4718 each of these skips was a bare `continue`/`{}` with no
    /// diagnostic, so an operator debugging a config/sync drift got ZERO signal
    /// that a NAT rule had vanished. This restores the loud-skip doctrine the
    /// NAT64 builder already documents and follows (nat64.rs #3888): the
    /// `eprintln!` reaches journald via stderr and NAMES the offending rule +
    /// field; the atomic counter is a cumulative metric and the testable seam
    /// the fail-on-revert test asserts. These reconcilers run only during
    /// control-plane config apply / peer-sync, never the packet hot path, so
    /// the log adds no forwarding latency.
    pub(crate) fn record_source_parse_error(&self, detail: &str) {
        self.record_parse_error(&self.source_parse_errors, detail);
    }

    pub(crate) fn record_destination_parse_error(&self, detail: &str) {
        self.record_parse_error(&self.destination_parse_errors, detail);
    }

    pub(crate) fn record_static_parse_error(&self, detail: &str) {
        self.record_parse_error(&self.static_parse_errors, detail);
    }

    fn record_parse_error(&self, counter: &AtomicU64, detail: &str) {
        counter.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        if let Ok(mut d) = self.parse_error_details.lock() {
            d.push(detail.to_string());
        }
        eprintln!("xpf nat reconcile: parse/validation failure: {detail}");
    }

    pub(crate) fn source_parse_errors(&self) -> u64 {
        self.source_parse_errors.load(Ordering::Relaxed)
    }

    pub(crate) fn destination_parse_errors(&self) -> u64 {
        self.destination_parse_errors.load(Ordering::Relaxed)
    }

    pub(crate) fn static_parse_errors(&self) -> u64 {
        self.static_parse_errors.load(Ordering::Relaxed)
    }

    /// #6823: the details recorded by [`record_parse_error`](Self::record_parse_error),
    /// in call order. The testable seam for the MESSAGE, alongside
    /// [`parse_errors`](Self::parse_errors) for the count.
    #[cfg(test)]
    pub(crate) fn parse_error_details(&self) -> Vec<String> {
        self.parse_error_details
            .lock()
            .map(|d| d.clone())
            .unwrap_or_default()
    }

    /// #4718: aggregate parse/validation failure count across all NAT builders.
    #[cfg(test)]
    pub(crate) fn parse_errors(&self) -> u64 {
        self.source_parse_errors() + self.destination_parse_errors() + self.static_parse_errors()
    }
}

#[cfg(test)]
mod tests_wave2_cgnat;
#[cfg(test)]
pub(crate) use source::{
    acquire_persistent_inbound_for_synced, nptv6_owns_wire_identity,
    release_persistent_inbound_for_session, release_recorded_persistent_inbound,
    release_source_nat_allocation_for_worker, reserve_synced_source_nat_allocation_for_worker,
    reserve_synced_source_nat_allocation_untracked, retained_pool_index_map,
    SourceNatMatchSnapshot,
};
