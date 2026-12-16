mod keys;
pub(crate) use keys::*;
mod lease_note_7560;
pub(crate) use lease_note_7560::report_dropped_leases;
#[cfg(test)]
pub(crate) use lease_note_7560::dropped_persistent_lease_note;
// Source NAT (SNAT) rules + matching + lookup.
//
// Owns rule parsing from snapshots, the address/port-pool match
// pipeline, and the public release/rollback entry points that
// drive the allocator. Pool ownership / persistent lease state
// machine lives in the sibling allocator/ directory (mod.rs facade).
//
// #3111: pool-mode SNAT only allocates/translates an L4 port for
// protocols that actually carry one (TCP/UDP, via
// `crate::ip_proto::has_l4_ports`). A port-less protocol
// (GRE/ESP/AH/OSPF/ICMP/...) gets IP-only translation — no pool port
// is consumed and `rewrite_src_port` is left unset, so the packet
// rewriters never overwrite its first two L4 bytes (GRE flags / ESP
// SPI). The out-of-band `None` protocol (#5687) is the "L4 tuple unknown"
// signal used by the address-only `match_source_nat` callers; it keeps its
// historical round-robin `try_next_port` behavior (never frame-written,
// because the rewriters gate every L4 write on `has_l4_ports`). A genuine
// IPv4 protocol 0 (HOPOPT) arrives as `Some(0)` and is NOT the sentinel —
// it takes the real port-less address-only path and its reverse tuple is
// matchable.
//
// #5269: the address-only branch (`port no-translation` on a port-bearing
// protocol, or a port-less protocol) selects a pool address but PRESERVES the
// source port on the wire, so — unlike PAT — it cannot make the translated
// `(pool_addr, port)` unique by handing out a fresh port. It therefore MINTS an
// occupancy token via `PortAllocator::reserve_address_only`, keyed on the
// translated REVERSE identity (protocol, pool address, preserved source port,
// remote endpoint). The first flow to claim an identity owns it; a genuinely-
// colliding second flow (same identity) is DENIED as exhaustion
// (`AllocatorExhausted` -> `SourceNatLookup::Unavailable` -> the same drop /
// `nat_alloc_fail` path a full port-translating pool takes) rather than
// receiving an unowned duplicate whose replies the reverse (1:N) index cannot
// disambiguate — the vSRX address-only / persistent capacity limit. A non-
// colliding flow (different preserved port, pool address, or remote) mints its
// own token and succeeds. The token is freed by the SAME teardown path as a PAT
// port (`release_source_nat_allocation`), which now derives the preserved port
// from the flow key when the decision carried no port rewrite. The
// tuple-unknown (`None`) wrapper mints NO token (never a real framed flow /
// reverse session entry).

use super::allocator::{
    AllocRequest, DeterministicV4, DeterministicV6, InterfaceDomainReserve, NS_PER_SEC, NatHolder,
    PbaConfig, PcpOutboundScope, PersistentParams, PersistentSourceKey, PoolAddressFamily,
    PortAllocator, TranslatedTuple, DETERMINISTIC_NAT64_BIB_TIMEOUT_NS, deterministic_indices_v4,
    persistent_egress_scope_v2,
};
use super::iface_registry::InterfaceNatAllocators;
use super::{NatCounterStore, NatDecision, NatRuleCounter, NatScopeCtx};
use crate::SourceNATRuleSnapshot;
use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6};
use crate::prefix::{PrefixV4, PrefixV6};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rustc_hash::{FxHashMap, FxHashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

// #6988: source.rs crossed the 2000-line REFACTOR tier and reached 3315.
// Six clusters moved out as pure code motion at the #7860 merge
// (22b9cb22d0, 2026-08-28; split commit d85c20ffdf). Each was chosen for its
// dependency cost, not its name: the ratio of lines moved to visibility
// widenings required. The whole split needed exactly TWO widenings, both in
// `failure.rs`:
//
//   SourceNatFailure::for_rule                -> pub(super)  (19 callers in match_rules)
//   source_nat_failure_reason_from_snapshot   -> pub(super)  (1 caller in parse_inner, here)
//
// Nothing else changed visibility, because a PRIVATE item is visible to its
// own module AND that module's descendants: everything that stayed here and is
// called from a submodule (SourceNatRule::matches, matches_ignoring_scope,
// address_has_draining_pool_occupancy, parse_match_prefix, port_in_ranges,
// `crate::prefix::nets_match`) needed no edit at all.
//
// DECLINED seam, recorded because it is the one the issue named first: the
// pending-allocator resolution pass (PreviousPool / PendingPoolAllocator /
// resolve_pool_allocators, ~360 lines). Moving it costs SEVENTEEN visibility
// widenings, including making two private structs and all six of their fields
// pub(super) because `parse_source_nat_rules_inner` CONSTRUCTS them. That is
// not a seam; it is a property scattered across two files. It stays here with
// the parse pipeline it is part of, along with the aggregate-budget cluster
// that shares `SourceNatAggregateUse::saturating_with` with it.
//
// Re-exported with `pub(crate) use <m>::*` per the nat/mod.rs contract, so
// every existing `crate::nat::X`, `super::source::X` and `nat::source::X` path
// resolves unchanged. The afxdp/forwarding/mod.rs split is the precedent.

mod expand;
mod failure;
mod match_rules;
mod nat64_ports;
mod overlap;
mod release;
mod shared_hold;
mod synced;
pub(crate) use expand::*;
pub(crate) use failure::*;
pub(crate) use match_rules::*;
pub(crate) use nat64_ports::*;
pub(crate) use overlap::*;
pub(crate) use shared_hold::*;
pub(crate) use release::*;
pub(crate) use synced::*;

const DEFAULT_PERSISTENT_NAT_TIMEOUT_SECS: i64 = 300;

/// #2823: remote-endpoint scope of a persistent NAT lease, the full
/// three-way Junos `persistent-nat permit` enum. Replaces the pre-#2823
/// binary `permit_any_remote_host` bool.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum PersistentNatPermit {
    /// `any-remote-host`: lease keyed by the local source tuple ONLY — any
    /// remote host reuses the same translated mapping.
    AnyRemoteHost,
    /// `target-host`: lease keyed by source tuple + remote destination IP
    /// (the destination PORT is dropped) — a second flow from the same
    /// source to a NEW port on the SAME remote host reuses the binding.
    TargetHost,
    /// `target-host-port`: lease keyed by source tuple + remote destination
    /// IP + destination port — a new remote port keys to a distinct lease
    /// and gets a fresh mapping. The pre-#2823 disabled-flag behavior, the
    /// default mode, and the fallback for an empty wire value.
    #[default]
    TargetHostPort,
}

impl PersistentNatPermit {
    /// Decode the wire fields. Prefer the explicit `persistent_nat_permit`
    /// string; when it is empty (an older control plane that predates the
    /// enum) fall back to the legacy `persistent_nat_permit_any_remote_host`
    /// bool: true => AnyRemoteHost, false => TargetHostPort (the pre-#2823
    /// disabled-flag (dst_ip, dst_port) keying).
    pub(crate) fn from_wire(permit: &str, permit_any_remote_host: bool) -> Self {
        match permit {
            "any-remote-host" => Self::AnyRemoteHost,
            "target-host" => Self::TargetHost,
            "target-host-port" => Self::TargetHostPort,
            _ if permit_any_remote_host => Self::AnyRemoteHost,
            _ => Self::TargetHostPort,
        }
    }

    /// Junos wire string for the status surface (#3193). The control plane
    /// renders this verbatim as `Permit:` in `show security nat source`, so
    /// the operator sees the actual three-way mode rather than a binary flag.
    pub(crate) fn as_wire(self) -> &'static str {
        match self {
            Self::AnyRemoteHost => "any-remote-host",
            Self::TargetHost => "target-host",
            Self::TargetHostPort => "target-host-port",
        }
    }
}

/// #3429: source-NAT `match application` protocol wildcard. 256 is outside the
/// 0-255 protocol range so it never aliases protocol 0 (HOPOPT); a term carrying
/// it matches any L4 protocol. The Go builder emits it for an application whose
/// protocol token is empty/unresolvable. A reserved 0xFFFF sentinel (any value
/// in 257..=65535 works) can never equal a real protocol and is not the
/// wildcard, so a term carrying it matches nothing — the fail-closed marker the
/// Go builder emits for a configured-but-unresolvable `match application`.
pub(crate) const SOURCE_NAT_PROTO_ANY: u16 = 256;

/// #3429/#3491/#11064: one resolved source-NAT `match application` term — an
/// L4 protocol (IANA number, or `SOURCE_NAT_PROTO_ANY` for any), inclusive
/// destination- and source-port ranges, and optional ICMP type/code. Every
/// configured axis is AND-ed; an empty range or absent ICMP field is
/// unconstrained on that axis.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SourceNatAppTerm {
    pub(crate) protocol: u16,
    pub(crate) ports: Vec<(u16, u16)>,
    pub(crate) src_ports: Vec<(u16, u16)>,
    pub(crate) icmp_type: Option<u8>,
    pub(crate) icmp_code: Option<u8>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SourceNatRule {
    pub(crate) rule_set: String,
    pub(crate) name: String,
    pub(crate) from_zone: String,
    pub(crate) to_zone: String,
    /// #3096: interface-/routing-instance-scoped rule-set matching. A
    /// non-empty value restricts the rule to flows whose ingress (`from_*`) or
    /// egress (`to_*`) interface config-name / routing-instance equals it.
    /// Empty = unscoped on that axis. Enforced in `scope_matches`.
    pub(crate) from_interface: String,
    pub(crate) to_interface: String,
    pub(crate) from_routing_instance: String,
    pub(crate) to_routing_instance: String,
    pub(crate) source_v4: Vec<PrefixV4>,
    pub(crate) source_v6: Vec<PrefixV6>,
    pub(crate) destination_v4: Vec<PrefixV4>,
    pub(crate) destination_v6: Vec<PrefixV6>,
    /// #2398: whether the rule carried a `match source-address` constraint at
    /// all (snapshot source list non-empty), independent of how many entries
    /// parsed. `false` = unscoped source -> match any source (unchanged
    /// behavior). `true` but BOTH `source_v4`/`source_v6` empty (every
    /// configured prefix failed to parse) => match NOTHING (fail closed), never
    /// the pre-#2398 collapse-to-match-any fail-open broadening.
    pub(crate) source_constrained: bool,
    /// #2398: whether the rule carried a `match destination-address`
    /// constraint at all. Same fail-closed semantics as `source_constrained`,
    /// for the destination match set.
    pub(crate) destination_constrained: bool,
    /// #9874/#12627: the fail-closed poison for a rule whose authored match
    /// is empty or whose address-name closure is poisoned. The match loop
    /// returns `Unavailable` for such a rule AFTER `matches()` but BEFORE the
    /// `off` short-circuit, so a poisoned rule — translating or exempting —
    /// drops in-scope flows (drop + count) instead of installing a catch-all
    /// its empty/cleared match set otherwise reads as. Governs NEW-flow lookup
    /// admission only: synced/established translation retention bypasses the
    /// lookup check by design (`synced.rs` matches ignoring scope), so an
    /// established session keeps its translation across the poisoning apply.
    pub(crate) lenient_match_dropped: bool,
    /// #3429: source-NAT `match destination-port` constraint as inclusive
    /// (low, high) ranges. Empty = port-unconstrained (match any destination
    /// port, the pre-#3429 behavior). Non-empty = the flow's destination port
    /// MUST fall in one range or the rule does not match. Enforced in
    /// `l4_matches`, before translation AND before an `off` exemption.
    pub(crate) match_dst_ports: Vec<(u16, u16)>,
    /// #3429: source-NAT `match application` constraint, pre-expanded by the Go
    /// builder to (protocol, port-range) terms. Empty = app-unconstrained.
    /// Non-empty = the flow MUST satisfy one term. Enforced in `l4_matches`.
    pub(crate) match_apps: Vec<SourceNatAppTerm>,
    pub(crate) interface_mode: bool,
    pub(crate) off: bool,
    pub(crate) pool_name: String,
    pub(crate) pool_mode: bool,
    /// #3906: `port no-translation` — translate the source ADDRESS but PRESERVE
    /// the original source port. When true a pool-mode rule takes the
    /// address-only path (pick a pool address, leave `rewrite_src_port` unset so
    /// the packet keeps its L4 source port); no pool port is allocated and
    /// `pool_allocator.port_low/high` are irrelevant. Default false = the
    /// pre-#3906 PAT behaviour (allocate a port from the pool range).
    pub(crate) no_translation: bool,
    pub(crate) pool_failure: Option<SourceNatFailureReason>,
    pub(crate) address_persistent: bool,
    pub(crate) persistent_nat: bool,
    /// #2823: the three-way persistent-NAT remote scope (was a binary
    /// `permit_any_remote_host` bool).
    pub(crate) persistent_nat_permit: PersistentNatPermit,
    /// #16017: reuse-allocator permit version (see `PortAllocator::sync_persistent_permit_scopes`).
    pub(crate) persistent_permit_epoch: u64,
    pub(crate) persistent_nat_inactivity_timeout_secs: i64,
    pub(crate) persistent_nat_timeout_ns: u64,
    pub(crate) pool_addresses_v4: Vec<Ipv4Addr>,
    pub(crate) pool_addresses_v6: Vec<Ipv6Addr>,
    /// #16537: contiguous (start, end) spans covering exactly
    /// `pool_addresses_v4` / `pool_addresses_v6`, computed once at parse
    /// time. The SYN-cookie challenge fence intersects these spans with
    /// selector ranges in O(spans x rows) instead of enumerating every
    /// pool address per challenged SYN.
    pub(crate) pool_ranges_v4: Vec<(Ipv4Addr, Ipv4Addr)>,
    pub(crate) pool_ranges_v6: Vec<(Ipv6Addr, Ipv6Addr)>,
    /// Address-to-position indexes for constant-time membership and allocator
    /// slot lookup. Keep Vec order authoritative; these maps only index it.
    pub(crate) pool_index_v4: Arc<FxHashMap<Ipv4Addr, usize>>,
    pub(crate) pool_index_v6: Arc<FxHashMap<Ipv6Addr, usize>>,
    /// The pool's CONFIGURED port range after snapshot defaulting (1024-65535
    /// when unset). Carried on the rule — config, not allocator state — so the
    /// pool status view (`source_nat_pool_statuses`) and the allocator key
    /// read the same values for a healthy pool AND keep reporting the
    /// configured range for a FAILED pool, whose `pool_allocator` is the
    /// empty default since #6812 (failed pools build no bitmap). The
    /// allocator of a healthy pool is always built with exactly these values
    /// (`resolve_pool_allocators`), so the two can never diverge.
    pub(crate) pool_port_low: u16,
    pub(crate) pool_port_high: u16,
    /// #4559: deterministic CGNAT (mode 1, IPv4 subscriber) block-allocation
    /// parameters. `Some` => this rule's pool maps each in-range subscriber IPv4
    /// to a fixed external IP + port block (`allocate_deterministic_v4`) instead
    /// of round-robin/sticky PAT. `None` => the pre-#4559 behaviour (unchanged).
    /// Mode 2 (IPv6 subscriber / NAT64) is deferred — the Go compiler does not
    /// set the snapshot fields for it, so it stays `None` and round-robins with
    /// the commit-time advisory still surfacing the gap.
    pub(crate) deterministic_v4: Option<DeterministicV4>,
    /// #19581: pool-level translation-target routing instance (cross-VRF pool routing).
    pub(crate) pool_routing_instance: String,
    /// #19581 M2: pre-computed canonical FIB table names for `pool_routing_instance`
    /// so cross-VRF routing performs zero per-flow `format!` String allocations.
    pub(crate) pool_routing_table_v4: Option<String>,
    pub(crate) pool_routing_table_v6: Option<String>,
    /// #19581: dynamic PBA + port-overloading-factor config for this pool.
    pub(crate) pba_config: PbaConfig,
    pub(crate) pool_allocator: PortAllocator,
    /// #2218: per-rule translation hit counter, shared from the
    /// coordinator's `NatCounterStore`. `None` when the rule carries no
    /// per-rule counter (`counter_id == 0`). Captured at build time; the
    /// cold-path commit site clones the `Arc` and calls `.add(len)` once
    /// per committed translated forward flow.
    pub(crate) hit_counter: Option<Arc<NatRuleCounter>>,
    /// #6979 F6: the apply-time index of pool addresses that more than one
    /// distinct allocator covers, shared by every rule that touches one. Wired
    /// by `wire_overlap_peers` (`source/overlap.rs`).
    ///
    /// The address relation is static (a property of the snapshot) so it is
    /// resolved once, at apply. The OCCUPANCY is not — it changes with every
    /// mint and release — so a peer's bit is read at mint time, never
    /// snapshotted.
    ///
    /// `None` for every rule of a config with no overlapping pools, which is
    /// every config a strict commit accepts (#5144). The mint-path cost there
    /// is one `Option::is_none`.
    pub(crate) overlap_owners: Option<Arc<PoolAddressOwners>>,
    /// #14367: combined pool+NAT64+interface index for interface-mode rules.
    /// Synced at forwarding-build from actual egress addresses + interface
    /// registry; None when no pool/NAT64 address equals an egress address.
    pub(crate) iface_overlap_owners: Option<Arc<PoolAddressOwners>>,
    /// #14368: the static table's external identities, shared by every pool
    /// rule whose addresses the static domain covers (and by NAT64 prefixes
    /// via their own field). The static publish is unconditional, so a pool
    /// mint landing on a covered `(address, port)` can duplicate a static
    /// session's wire tuple. `None` when no static external covers this
    /// rule's pool — every strict-accepted config — so the mint path pays
    /// one `Option::is_none`. Wired by `wire_static_overlap_peers`.
    pub(crate) static_externals: Option<Arc<crate::nat::StaticExternalIdentities>>,
    /// #16034 / #19247: per-build memoized static view for interface mints,
    /// sharing the same `Arc<StaticExternalIdentities>` built once in
    /// `StaticNatTable::from_snapshots` (zero duplicate clone). `None` when
    /// the static table is empty.
    pub(crate) iface_static_externals: Option<Arc<crate::nat::StaticExternalIdentities>>,
    /// #16015: installed NPTv6 external prefixes covering this
    /// rule's v6 pool (see `wire_nptv6_overlap_peers`). NPTv6 publishes
    /// statelessly with the port unchanged, so a mint inside the prefix
    /// can duplicate its wire tuple at the SAME port. `None` when no
    /// prefix covers this rule's pool — every strict-accepted config.
    /// #17067: carries the single shared `Nptv6State` externals view.
    pub(crate) nptv6_externals: Option<Arc<[crate::nptv6::Nptv6External]>>,
}

/// One source-NAT allocator identity: two rules sharing this key share one
/// `PortAllocator`.
///
/// #9428: the Go #5144 overlap gate (`validateNATPoolExternalTupleOverlapStrict`)
/// counts ONE allocator owner per referenced pool NAME, and is only sound while
/// every field here is a function of the pool that name selects.
/// `TestSourceNATOwnerKeyMatchesRustAllocatorKey9428`
/// (`pkg/dataplane/userspace`) derives these fields -- through
/// `allocator_key_for`, every call site, and the snapshot parse -- and fails
/// naming the field if one is not. Adding a field that is NOT pool-scoped
/// (#9062 added a routing instance) needs the Go owner key widened too.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub(crate) struct SourceNatPoolAllocatorKey {
    pool_name: String,
    pool_addresses_v4: Vec<Ipv4Addr>,
    pool_addresses_v6: Vec<Ipv6Addr>,
    port_low: u16,
    port_high: u16,
    // #9389: `from_routing_instance` was ADDED here by #9062 and is REMOVED
    // again. Its own rationale gave two reasons and only one was a defect:
    //
    //   - "a port handed to one tenant was unavailable to the other" -- that is
    //     a shared pool WORKING CORRECTLY. One (address, port) is one identity
    //     on the wire and can back exactly one flow, whatever routing instance
    //     the traffic came from.
    //   - "with the flow key also domain-blind, the second tenant's identical
    //     5-tuple was answered with the first's translation" -- THAT was the
    //     defect, and `SourceNatFlowKey::routing_scope` fixes it on its own.
    //     Two tenants with identical 5-tuples now hold two `live_by_flow`
    //     entries and are handed two DIFFERENT ports from the one allocator.
    //
    // Splitting the ALLOCATOR as well produced two pointer-distinct
    // `PortAllocator`s over identical pool addresses, either of which could mint
    // the same `(addr, port)` for a different tenant. The #6979/#8115 overlap
    // guard correctly refused that -- `same_allocator` is `Arc::ptr_eq` -- so
    // every mint whose candidate the peer already held came back
    // `PoolPeerAddressOverlap` and was dropped. Measured: five consecutive
    // refusals for the second instance on a pool with free capacity.
    //
    // THE GUARD WAS RIGHT AND THE SPLIT WAS WRONG. Two rule-sets naming one pool
    // must share one allocator, because the pool is one shared resource of wire
    // identities.
    //
    // Nothing is lost by removing it: `pool_addresses_v4`/`_v6` are already in
    // this key, so two genuinely different pools that happen to share a NAME are
    // still discriminated by the addresses they hand out. The routing instance
    // added no discrimination the addresses did not already provide.
}

impl SourceNatRule {
    #[cfg(test)]
    pub(crate) fn allocator_key(&self) -> Option<SourceNatPoolAllocatorKey> {
        let total_pool = self.pool_addresses_v4.len() + self.pool_addresses_v6.len();
        // #9874: leniently poisoned rules mint nothing and contribute no
        // allocator owner. `drain_allocator_key` below deliberately ignores
        // this marker so already-installed sessions can still release leases.
        (self.pool_mode
            && total_pool > 0
            && self.pool_failure.is_none()
            && !self.lenient_match_dropped)
            .then(|| self.allocator_key_for(self.pool_port_low, self.pool_port_high))
    }

    /// #7717: the carry-over key that IGNORES `pool_failure`.
    ///
    /// `allocator_key` refuses a failed pool, which is right for MINTING and
    /// wrong for RETENTION. A pool quarantined because its address overlaps an
    /// interface-SNAT egress still has live flows holding real identities; if
    /// its allocator is not carried into the next generation those flows lose
    /// the state that releases them, which is the stranding the merged config
    /// gate names as the reason the quarantine could not ship alone.
    ///
    /// Key a quarantined pool by configured identity, independent of the
    /// current translation mode. A no-translation allocator is built at 0/0,
    /// but a later PAT rule under the same config still needs its live tokens
    /// during quarantine. This index is retention-only; healthy PAT reuse
    /// continues to consult the actual-range `previous_allocators` index.
    fn quarantine_drain_allocator_key(&self) -> Option<SourceNatPoolAllocatorKey> {
        let total_pool = self.pool_addresses_v4.len() + self.pool_addresses_v6.len();
        (self.pool_mode && total_pool > 0)
            .then(|| self.allocator_key_for(self.pool_port_low, self.pool_port_high))
    }

    /// Index the previous generation by its actual allocator range. Newly
    /// parsed draining rules still hold the empty default allocator, so they
    /// use the separate configured-identity drain index instead.
    fn previous_drain_allocator_key(&self) -> Option<SourceNatPoolAllocatorKey> {
        let total_pool = self.pool_addresses_v4.len() + self.pool_addresses_v6.len();
        (self.pool_mode && total_pool > 0)
            .then(|| {
                self.allocator_key_for(self.pool_allocator.port_low, self.pool_allocator.port_high)
            })
    }

    /// #7717: is this rule a quarantined pool whose allocator is DRAINING —
    /// refusing new mints while live flows still release into it?
    fn is_draining_pool(&self) -> bool {
        self.pool_failure == Some(SourceNatFailureReason::PoolIfaceEgressOverlap)
            && self.pool_mode
            && (self.pool_addresses_v4.len() + self.pool_addresses_v6.len()) > 0
    }

    /// Does this rule's pool contain `addr` as a member address?
    pub(crate) fn pool_contains_address(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(v4) => self.pool_index_v4.contains_key(&v4),
            IpAddr::V6(v6) => self.pool_index_v6.contains_key(&v6),
        }
    }

    /// Return the allocator slot for a member address.
    pub(crate) fn pool_index_of(&self, addr: IpAddr) -> Option<usize> {
        match addr {
            IpAddr::V4(v4) => self.pool_index_v4.get(&v4).copied(),
            IpAddr::V6(v6) => self
                .pool_index_v6
                .get(&v6)
                .map(|index| self.pool_addresses_v4.len() + index),
        }
    }

    /// #19734: stable selector (`"<rule_set>/<name>"`, or `"<name>"` when
    /// `rule_set` is empty) matching `pcp.Subscriber.Rule`.
    pub(crate) fn pcp_rule_selector(&self) -> String {
        if self.rule_set.is_empty() {
            self.name.clone()
        } else {
            format!("{}/{}", self.rule_set, self.name)
        }
    }

    /// #19734: zero-allocation fast-path match against a PCP originating rule
    /// selector (`"<rule_set>/<name>"`, or `"<name>"` when `rule_set` is empty).
    #[inline]
    pub(crate) fn matches_pcp_rule_selector(&self, selector: &str) -> bool {
        if selector.is_empty() {
            return true;
        }
        if self.rule_set.is_empty() {
            return self.name == selector;
        }
        selector
            .strip_prefix(self.rule_set.as_str())
            .and_then(|rest| rest.strip_prefix('/'))
            == Some(self.name.as_str())
    }

    /// #19582: does this source-NAT rule admit an inbound packet arriving on
    /// `ingress_zone` for a PCP-pinned mapping owned by `internal_ip`?
    /// Enforces rule health, `to_zone`, and source-address prefix scoping so a
    /// PCP pin cannot be hijacked across rules, zones, or tenants.
    pub(crate) fn matches_pcp_inbound_rule(&self, ingress_zone: &str, internal_ip: IpAddr) -> bool {
        if self.lenient_match_dropped
            || self.off
            || !self.pool_mode
            || self.no_translation
            || self.deterministic_v4.is_some()
            || self.pool_failure.is_some()
        {
            return false;
        }
        if !self.to_zone.is_empty() && !ingress_zone.is_empty() && self.to_zone != ingress_zone {
            return false;
        }
        if self.source_constrained {
            let matched = match internal_ip {
                IpAddr::V4(v4) => self.source_v4.iter().any(|p| p.contains(v4)),
                IpAddr::V6(v6) => self.source_v6.iter().any(|p| p.contains(v6)),
            };
            if !matched {
                return false;
            }
        }
        true
    }

    /// #19582: cross-domain overlap probe for PCP external tuple candidates.
    /// Must be called WITHOUT holding `self.pool_allocator.live` (#19244).
    pub(crate) fn pcp_candidate_excluded(
        &self,
        protocol: u8,
        internal_ip: IpAddr,
        internal_port: u16,
        routing_scope: u32,
        translated: TranslatedTuple,
    ) -> bool {
        let probe_dst = match translated.ip {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let flow = SourceNatFlowKey {
            protocol,
            src_ip: internal_ip,
            src_port: internal_port,
            dst_ip: probe_dst,
            dst_port: 0,
            routing_scope,
        };
        let peer = peer_owns_wire_identity(self, flow, translated);
        let iface = self.iface_overlap_owners.as_deref().is_some_and(|o| {
            std::sync::atomic::fence(Ordering::SeqCst);
            o.interface_holds(flow, translated, &self.pool_allocator)
        });
        let static_owns = static_owns_wire_identity(
            self.static_externals.as_deref(),
            translated.ip,
            translated.port,
        );
        let nptv6_owns = nptv6_owns_wire_identity(
            self.nptv6_externals.as_deref().map(|v| &v[..]),
            translated.ip,
            (!self.to_zone.is_empty()).then_some(self.to_zone.as_str()),
        );
        peer || iface || static_owns || nptv6_owns
    }

    /// Build the allocator key with an EXPLICIT port range. The resolve pass
    /// (#6812) keys a rule BEFORE its allocator exists, so it cannot read the
    /// range back off `pool_allocator` (still the empty default there); the
    /// range must come from the snapshot defaulting the parse loop applied.
    fn allocator_key_for(&self, port_low: u16, port_high: u16) -> SourceNatPoolAllocatorKey {
        SourceNatPoolAllocatorKey {
            pool_name: self.pool_name.clone(),
            pool_addresses_v4: self.pool_addresses_v4.clone(),
            pool_addresses_v6: self.pool_addresses_v6.clone(),
            port_low,
            port_high,
        }
    }
}

/// #7717: does any QUARANTINED pool still hold live allocations on `addr`?
///
/// Scans the rule slice rather than consulting a precomputed set because the
/// answer is time-varying: the same rule flips from draining to drained when
/// its last flow closes, and a set computed at apply would pin the pre-drain
/// answer forever — a permanent quarantine wearing the shape of a working
/// drain. The scan is bounded by the rule count and runs only on the
/// interface-mode mint path (new flows), and the `is_draining_pool` test is a
/// cheap `Option::is_some` that is false for every rule in a healthy config, so
/// the common case never reaches the address comparison.
pub(crate) fn address_has_draining_pool_occupancy(rules: &[SourceNatRule], addr: IpAddr) -> bool {
    rules.iter().any(|candidate| {
        candidate.is_draining_pool()
            && candidate.pool_contains_address(addr)
            && candidate.pool_allocator.live_flow_count() > 0
    })
}

/// #6812: source-NAT AGGREGATE allocator budget at the apply boundary — the
/// Rust mirror of the Go #5877 strict commit gate
/// (`validateSourceNATAggregateCardinalityStrict`, pkg/config). The Go gate
/// rejects an over-budget config at strict commit, but the TOLERANT load /
/// peer-sync path only warns (#1960 no-brick), so an over-budget config can
/// still reach this apply boundary; before this gate the boundary expanded
/// every pool and built each address's occupancy bitmap EAGERLY — three
/// full-range /16 pools materialise 12,683,575,296 bitmap bits (~1.48 GiB)
/// and can stall or OOM the dataplane during an upgrade boot / HA convergence.
///
/// WHAT THIS BOUNDS, precisely, because the ordering invites a wrong reading:
/// the budget is checked in `resolve_pool_allocators`, which runs AFTER the
/// parse loop — so the pools' ADDRESS VECTORS (`pool_addresses_v4/v6`) are
/// already expanded when it runs, and only the per-address occupancy BITMAP is
/// gated (`PortAllocator::new` is reached solely from the `admitted_with(..) ==
/// Some` arm). That is deliberate and it is the right split: the bitmap is the
/// exhaustion vector by roughly three orders of magnitude. A full-range /16
/// pool costs 65536 x 4 B = ~262 KB as addresses against 65536 x 64512 bits =
/// ~528 MB as bitmap. Bounding the address vectors too would mean restructuring
/// the parse loop to defer expansion, for ~0.05% of the memory. Do not "fix"
/// the ordering on the theory that the guard sits downstream of the growth it
/// limits — for the quantity that matters it sits upstream (#6812).
/// The values MUST match the Go constants
/// (`MaxSourceNATPoolCount` / `MaxSourceNATAggregatePoolAddresses` /
/// `MaxSourceNATAggregatePortCapacity`); the parity is pinned by
/// `real_budget_matches_go_5877_constants` in tests_aggregate_budget.rs.
#[derive(Clone, Copy, Debug)]
pub(super) struct SourceNatAggregateBudget {
    /// Max DISTINCT pool allocator instances (one per referenced pool key).
    pub(super) max_pools: u64,
    /// Max SUM of every referenced pool's expanded address count.
    pub(super) max_addresses: u64,
    /// Max SUM of (addresses x port range) = occupancy bitmap SLOTS.
    pub(super) max_port_capacity: u64,
}

pub(super) const SOURCE_NAT_AGGREGATE_BUDGET: SourceNatAggregateBudget = SourceNatAggregateBudget {
    max_pools: 1024,
    max_addresses: 16 * MAX_POOL_PREFIX_HOSTS, // 1,048,576
    max_port_capacity: 1 << 33,                // 8,589,934,592
};

/// Running aggregate charge across the distinct allocator keys one apply will
/// hold live. u64 with saturating adds: a hand-crafted snapshot can claim
/// absurd cardinalities, and saturation (never wrap) keeps the over-budget
/// verdict fail-closed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SourceNatAggregateUse {
    pub(super) pools: u64,
    pub(super) addresses: u64,
    pub(super) port_capacity: u64,
}

impl SourceNatAggregateUse {
    /// Cumulative use UNCONDITIONALLY including `charge` (saturating adds —
    /// the one add formula). Used directly for keys that must be accepted
    /// regardless of budget (reused last-good state), and as the candidate
    /// inside `admitted_with`.
    fn saturating_with(self, charge: Self) -> Self {
        Self {
            pools: self.pools.saturating_add(charge.pools),
            addresses: self.addresses.saturating_add(charge.addresses),
            port_capacity: self.port_capacity.saturating_add(charge.port_capacity),
        }
    }

    /// Cumulative use IF `charge` is admitted. Returns None when admitting it
    /// would cross any budget — the caller then refuses the key WITHOUT
    /// committing the charge (first-fit: a later, smaller key may still fit).
    pub(super) fn admitted_with(
        self,
        charge: Self,
        budget: &SourceNatAggregateBudget,
    ) -> Option<Self> {
        let next = self.saturating_with(charge);
        (next.pools <= budget.max_pools
            && next.addresses <= budget.max_addresses
            && next.port_capacity <= budget.max_port_capacity)
            .then_some(next)
    }
}

/// Per-rule deferred allocator inputs, captured by the parse loop for every
/// rule that passes the `allocator_key()` gate (`pool_mode && total_pool > 0
/// && pool_failure.is_none()`). `total_pool` is the EXPANDED address count
/// (v4 + v6); `port_low`/`port_high` are the snapshot-defaulted range.
/// #6765: a previous generation's pool, kept so a PARTIAL-OVERLAP change can
/// carry live port ownership onto the addresses it retains. Held by pool NAME,
/// because the exact-match `SourceNatPoolAllocatorKey` cannot answer this
/// question — a changed address list is exactly what makes that key miss.
struct PreviousPool {
    addresses_v4: Vec<Ipv4Addr>,
    addresses_v6: Vec<Ipv6Addr>,
    allocator: PortAllocator,
}

/// v4-only wrapper for NAT64, whose pools carry no v6 addresses. It calls the
/// SAME formula rather than restating the positional rule — a second copy of
/// "which previous index is this address now at" is exactly the drift that makes
/// a position-indexed carry-over unsafe.
pub(crate) fn retained_pool_index_map_v4(
    prev_v4: &[Ipv4Addr],
    new_v4: &[Ipv4Addr],
) -> FxHashMap<usize, usize> {
    retained_pool_index_map(prev_v4, &[], new_v4, &[])
}

/// FIRST-occurrence index of every address in the PREVIOUS list.
///
/// #9163: this is the whole of the complexity fix, and `or_insert` is the whole
/// of its equivalence with what it replaced. The old shape asked
/// `prev.iter().position(|a| a == addr)` once per NEW address — a nested linear
/// scan, O(n·m) in a quantity the commit gate bounds at 1,048,576
/// (`MaxSourceNATAggregatePoolAddresses`, 16 × `MAX_POOL_PREFIX_HOSTS`), on the
/// snapshot-apply critical section under the same `state` mutex that serializes
/// the control socket. Measured at n = m = 65,536 (one `MAX_POOL_PREFIX_HOSTS`
/// prefix member): 1.2 s for one pool edit. The helper's 10 s per-RG forwarding
/// lease is refreshed only by `update_ha_state` on a 3 s cadence and queues
/// behind that apply, and `is_forwarding_active` is consulted per packet.
///
/// `position()` returns the FIRST match, so a previous list holding the same
/// address twice always resolved to its lower index. `or_insert` keeps that
/// exactly; a bare `insert` would record the LAST occurrence and silently move
/// which previous slot a duplicated address carries its live ownership from.
fn first_index_by_address<T: Copy + Eq + std::hash::Hash>(prev: &[T]) -> FxHashMap<T, usize> {
    let mut first: FxHashMap<T, usize> = FxHashMap::default();
    first.reserve(prev.len());
    for (i, addr) in prev.iter().enumerate() {
        first.entry(*addr).or_insert(i);
    }
    first
}

/// Map PREVIOUS pool-address indices to their index in the NEW pool, for the
/// addresses present in both.
///
/// The index model is positional and shared with the allocator: v4 addresses
/// occupy `0..v4.len()`, and a v6 address at position `i` is index
/// `v4.len() + i` (see `SourceNatRule::allocator_key` / the v6_offset arithmetic
/// on the match path). Both sides are re-derived here rather than assumed equal,
/// because the whole point is that the two lists differ.
///
/// Returns an empty map when nothing is retained — a fully-disjoint swap, which
/// must keep resetting.
///
/// #9163: takes the previous address lists as SLICES rather than a
/// `&PreviousPool`. The NAT64 wrapper used to synthesise a whole `PreviousPool`
/// — cloning the previous address vector and constructing a throwaway
/// `PortAllocator` — to reach one formula that never looked at either. Slices
/// also make the v6 arm reachable from a test, which the `PreviousPool` shape
/// (private to this module) did not.
pub(crate) fn retained_pool_index_map(
    prev_v4: &[Ipv4Addr],
    prev_v6: &[Ipv6Addr],
    new_v4: &[Ipv4Addr],
    new_v6: &[Ipv6Addr],
) -> FxHashMap<usize, usize> {
    let mut map = FxHashMap::default();
    let prev_v4_len = prev_v4.len();
    let new_v4_len = new_v4.len();
    let first_v4 = first_index_by_address(prev_v4);
    for (new_i, addr) in new_v4.iter().enumerate() {
        if let Some(&prev_i) = first_v4.get(addr) {
            map.insert(prev_i, new_i);
        }
    }
    let first_v6 = first_index_by_address(prev_v6);
    for (new_i, addr) in new_v6.iter().enumerate() {
        if let Some(&prev_i) = first_v6.get(addr) {
            map.insert(prev_v4_len + prev_i, new_v4_len + new_i);
        }
    }
    map
}

struct PendingPoolAllocator {
    port_low: u16,
    port_high: u16,
    total_pool: usize,
    /// #16840: every referencing rule is `port no-translation`. Such rules
    /// take the address-only path and never claim a port bit, so this
    /// allocator must carry no port bitmap and charge 0 port slots (the Go
    /// #15675 walk already charges 0). It is still built: address-only
    /// reverse-identity tokens, persistent leases and flow tracking live
    /// in it. Keyed/built with range 0/0 (see `key_for`/`build_range`).
    /// A pending shared with any PAT rule has this false and keeps the
    /// configured range, so the #10190 shared-allocator guard is unchanged.
    no_translation: bool,
}

impl PendingPoolAllocator {
    fn charge(&self) -> SourceNatAggregateUse {
        SourceNatAggregateUse {
            pools: 1,
            addresses: self.total_pool as u64,
            // One formula for "port slots this allocator materialises" —
            // shared with PortAllocator::new's own capacity arithmetic.
            // #16840: a pure no-translation pending materialises no bitmap.
            port_capacity: if self.no_translation {
                0
            } else {
                super::allocator::allocator_capacity(
                    self.total_pool,
                    self.port_low,
                    self.port_high,
                ) as u64
            },
        }
    }

    fn key_for(&self, rule: &SourceNatRule) -> SourceNatPoolAllocatorKey {
        if self.no_translation {
            rule.allocator_key_for(0, 0)
        } else {
            rule.allocator_key_for(self.port_low, self.port_high)
        }
    }

    fn build_range(&self) -> (u16, u16) {
        if self.no_translation {
            (0, 0)
        } else {
            (self.port_low, self.port_high)
        }
    }
}

/// #6765: carry live port ownership onto the addresses a changed pool RETAINS.
///
/// A no-op unless the previous generation had an UNAMBIGUOUS pool of this name
/// whose address list overlaps the new one. A fully-disjoint swap yields an
/// empty index map and re-seeds nothing, which is the reset the existing
/// `nat64_4518_pool_change_resets_allocator` behaviour depends on.
///
/// What could not be carried is logged ONCE per pool per apply — a config-apply
/// event, not a per-packet path. A silent drop here would be the same class of
/// defect as the reissue this exists to prevent.
fn reseed_retained_pool(
    pool_name: &str,
    allocator: &PortAllocator,
    previous_pools: &FxHashMap<String, Option<PreviousPool>>,
    rule: &SourceNatRule,
    now_ns: u64,
) {
    let Some(slot) = previous_pools.get(pool_name) else {
        return;
    };
    let Some(prev) = slot.as_ref() else {
        // Ambiguous: this name resolved to more than one address list in the
        // previous generation. Carrying from an arbitrary one of them could
        // move ownership between pools, so carry nothing and say so.
        eprintln!(
            "xpf-dp: source-nat pool {pool_name:?} changed but the previous generation had \
             more than one address list under that name; live translations are NOT carried \
             onto retained addresses (#6765)"
        );
        return;
    };
    let map = retained_pool_index_map(
        &prev.addresses_v4,
        &prev.addresses_v6,
        &rule.pool_addresses_v4,
        &rule.pool_addresses_v6,
    );
    if map.is_empty() {
        allocator.carry_pba_logs_and_abandon_from(&prev.allocator, now_ns);
        return;
    }
    let outcome = allocator.reseed_retained_from(&prev.allocator, &map, now_ns);
    // #7560: own condition, own population — see lease_note_7560.rs.
    report_dropped_leases(pool_name, &outcome);
    if outcome.needs_report() {
        eprintln!(
            "xpf-dp: source-nat pool {pool_name:?} changed: carried {} live translation(s) onto \
             {} retained address(es); {} not carried (port outside the new range), {} \
             address-only token(s) skipped, {} refused (#6765)",
            outcome.reseeded,
            map.len(),
            outcome.skipped_out_of_range,
            outcome.skipped_address_only,
            outcome.refused,
        );
    } else if outcome.reseeded > 0 {
        eprintln!(
            "xpf-dp: source-nat pool {pool_name:?} changed: carried {} live translation(s) onto \
             {} retained address(es) (#6765)",
            outcome.reseeded,
            map.len(),
        );
    }
}

/// #6979 F6: carry live reservations out of a previous allocator whose pool was
/// RENAMED into this generation's allocator for the same addresses and range.
///
/// THE DEFECT. `previous_allocators` is keyed by
/// `SourceNatPoolAllocatorKey` = pool NAME + address vectors + port range. Two
/// rules with identical addresses under DIFFERENT pool names are two keys; give
/// one of them a live flow and then rename it to the other's name, and both new
/// rules collapse onto the surviving name's key. The renamed pool's allocator is
/// simply dropped, so its live translated identity becomes free and reissuable
/// while the session that owns it is still in the table.
///
/// Measured on master: gen 1 with pools `a` (idle) and `b` (holding
/// `203.0.113.1:20000`); gen 2 renames `b` -> `a`; both rules come back with
/// ZERO live flows. The control — the same rebuild WITHOUT the rename — carries
/// the flow correctly, so the loss is caused by the collapse and not by the
/// rebuild.
///
/// WHY MERGING IS THE RIGHT ANSWER AND NOT A WIDER KEY. Two rules naming one
/// pool SHOULD share one allocator — that is the point of the key, and widening
/// it to keep them apart would hand the same address two independent occupancy
/// domains, which is the collision this whole structure exists to prevent. The
/// bug is not the sharing; it is that the OTHER generation's live state is
/// discarded rather than carried. Addresses and range are identical by
/// construction here (they are part of the key we matched on), so the index map
/// is the identity and every carried reservation stays on the address it was
/// minted for.
///
/// A conflict — two previous pools that each held the SAME (address, port) —
/// cannot be resolved by carrying both, and `reseed_retained_from` refuses the
/// loser and counts it. That is the conservative direction: one owner survives
/// and is logged, versus today's outcome where BOTH are freed.
fn carry_renamed_pool_reservations(
    key: &SourceNatPoolAllocatorKey,
    allocator: &PortAllocator,
    previous_allocators: &FxHashMap<SourceNatPoolAllocatorKey, PortAllocator>,
    live_pool_names: &FxHashSet<String>,
    now_ns: u64,
) {
    let total = key.pool_addresses_v4.len() + key.pool_addresses_v6.len();
    if total == 0 {
        return;
    }
    for (prev_key, prev) in previous_allocators.iter() {
        // The exact key is the allocator we already reused or reseeded from.
        if prev_key == key {
            continue;
        }
        // Only a RENAME: everything except the name must match, or the indices
        // would not line up and a carried reservation would land on a different
        // address than the one it was minted for.
        if prev_key.pool_addresses_v4 != key.pool_addresses_v4
            || prev_key.pool_addresses_v6 != key.pool_addresses_v6
            || prev_key.port_low != key.port_low
            || prev_key.port_high != key.port_high
        {
            continue;
        }
        // A RENAME, not two coexisting pools. If the previous name is STILL a
        // live pool in this generation, these are two distinct pools that
        // merely share an address, and carrying between them would be an
        // over-reach in the other direction: the source pool keeps its own
        // allocator, so the copy here is never released when the original is,
        // and it leaks a phantom reservation on an address the peer pool owns.
        // Measured while building this: without the check the control case (the
        // same rebuild WITHOUT a rename) cross-pollinated `a` and `b`.
        if live_pool_names.contains(&prev_key.pool_name) {
            continue;
        }
        // #19314: always run `reseed_retained_from` even when `prev` has 0
        // live flows at snapshot time so clear fences AND the live carry link
        // are installed atomically under `prev.live` (catching window mints on
        // `prev` before workers adopt the renamed pool).
        let map: FxHashMap<usize, usize> = (0..total).map(|i| (i, i)).collect();
        let outcome = allocator.reseed_retained_from(prev, &map, now_ns);
        // #7560 residual: see lease_note_7560.rs "THE RENAME SITE".
        report_dropped_leases(&key.pool_name, &outcome);
        if outcome.reseeded > 0 || outcome.needs_report() {
            eprintln!(
                "xpf-dp: source-nat pool {:?} appears to be pool {:?} renamed (same addresses and \
                 port range): carried {} live translation(s) across the rename; {} refused \
                 (another pool already owns the identity), {} out of range, {} address-only (#7560)",
                key.pool_name,
                prev_key.pool_name,
                outcome.reseeded,
                outcome.refused,
                outcome.skipped_out_of_range,
                outcome.skipped_address_only,
            );
        }
    }
}

/// #6812: assign pool allocators AFTER parsing, under the aggregate budget.
///
/// Three invariants the pre-#6812 inline block violated:
///
/// 1. REUSE BEFORE BUILD — the this-apply and previous-apply allocator maps
///    are consulted FIRST; only a miss constructs `PortAllocator::new`. The
///    old code built a full per-address occupancy bitmap per rule and THEN
///    discarded it on a reuse hit.
/// 2. FAILED POOLS BUILD NOTHING — a rule whose pool already failed
///    (missing/empty/invalid/Go-poisoned) keeps the empty default allocator;
///    the match path short-circuits on `pool_failure` before touching the
///    allocator and `reserve_flow` on an empty allocator returns false
///    gracefully, so no consumer can observe the difference.
/// 3. AGGREGATE BUDGET — distinct keys are charged (count / addresses /
///    port capacity). A REUSED key consumes budget but is ALWAYS accepted: a
///    no-op re-apply must not kill live state, and charging it stops a
///    two-step apply from creeping past the cap one generation at a time (two
///    full-range /16 pools, then the same two plus a third — the review's
///    1.48 GiB scenario via incremental applies). A NEW key is admitted only
///    if it fits the remaining budget (first-fit: a refused key consumes
///    nothing, so a later smaller key can still install); a refused key marks
///    every referencing rule `OverBudget` — fail-closed with a dataplane
///    diagnostic — and builds no bitmap.
///
/// # Reused keys are RESERVED before any new key is admitted (#6812 F2 round 4)
///
/// Invariant 3 above is order-sensitive if reuse is charged where it is met.
/// A single pass charging in snapshot order lets a NEW key be admitted against
/// a `used` total that does not yet include reused keys appearing LATER in the
/// slice — and those keys are then accepted unconditionally, so the live set
/// ends up over the cap. Measured, with two live pools A and B at 160 of a
/// 200-slot budget and a new C worth 80:
///
/// | snapshot order | C | live |
/// |---|---|---|
/// | `A, B, C` | refused | 160 |
/// | `C, A, B` | **admitted, bitmap built** | **240 — over the cap** |
///
/// Same pools, same reuse map, opposite outcome from ORDER alone; and it
/// repeats, one extra pool per apply. The Go-side poison hides it for
/// snapshots this control plane generates, which is precisely why it mattered:
/// this boundary exists as the INDEPENDENT backstop for a tolerated,
/// older-control-plane, or handcrafted snapshot, where no Go poison is coming.
///
/// Phase 1 therefore charges every DISTINCT key that will be reused, before
/// phase 2 admits anything. Reused keys are still always accepted and are
/// charged exactly once; new-key admission now sees the true live total
/// whatever order the snapshot arrives in.
fn resolve_pool_allocators(
    out: &mut [SourceNatRule],
    pendings: &[Option<PendingPoolAllocator>],
    previous_allocators: &FxHashMap<SourceNatPoolAllocatorKey, PortAllocator>,
    previous_drain_allocators: &FxHashMap<SourceNatPoolAllocatorKey, PortAllocator>,
    previous_pools: &FxHashMap<String, Option<PreviousPool>>,
    budget: &SourceNatAggregateBudget,
    now_ns: u64,
) {
    // #16840: honour the legacy port-bearing allocator from pre-fix applies
    // for a pure no-translation key: the first post-fix apply must reuse it,
    // not orphan its live tokens. Alias it under the new 0/0 key; an
    // already-0/0 key wins. Subsequent calls receive the shadowed map.
    let mut previous_allocators_owned;
    let previous_allocators = {
        let needs_alias = out.iter().zip(pendings.iter()).any(|(rule, pending)| {
            matches!(pending, Some(p) if p.no_translation)
                && !previous_allocators.contains_key(&rule.allocator_key_for(0, 0))
                && previous_allocators
                    .contains_key(&rule.allocator_key_for(rule.pool_port_low, rule.pool_port_high))
        });
        if needs_alias {
            previous_allocators_owned = previous_allocators.clone();
            for (rule, pending) in out.iter().zip(pendings.iter()) {
                let Some(p) = pending else { continue };
                if !p.no_translation {
                    continue;
                }
                let new_key = rule.allocator_key_for(0, 0);
                if previous_allocators_owned.contains_key(&new_key) {
                    continue;
                }
                let legacy_key =
                    rule.allocator_key_for(rule.pool_port_low, rule.pool_port_high);
                if let Some(existing) = previous_allocators.get(&legacy_key) {
                    previous_allocators_owned.insert(new_key, existing.clone());
                }
            }
            &previous_allocators_owned
        } else {
            previous_allocators
        }
    };
    let mut pool_allocators = FxHashMap::<SourceNatPoolAllocatorKey, PortAllocator>::default();
    let mut refused_keys = FxHashMap::<SourceNatPoolAllocatorKey, ()>::default();
    let mut used = SourceNatAggregateUse::default();

    // PHASE 1: reserve the reused keys. These are accepted unconditionally in
    // phase 2, so their charge is not a prediction — it is live state this
    // apply is already committed to holding.
    let mut reserved = FxHashMap::<SourceNatPoolAllocatorKey, ()>::default();
    for (rule, pending) in out.iter().zip(pendings.iter()) {
        let Some(pending) = pending else {
            continue;
        };
        let key = pending.key_for(rule);
        if !previous_allocators
            .get(&key)
            .is_some_and(|prev| prev.pba_config() == rule.pba_config)
            || reserved.contains_key(&key)
        {
            continue;
        }
        used = used.saturating_with(pending.charge());
        reserved.insert(key, ());
    }

    // PHASE 1b (#7717): DRAIN retention. A quarantined pool gets no pending, so
    // phase 2 never assigns it an allocator and its previous one would be
    // dropped — stranding the flows still holding identities from it. Reuse the
    // previous allocator for such a rule, REUSE-ONLY: never create one, because
    // a quarantined pool that never had live state has nothing to drain and
    // fabricating an allocator for it would just be a new occupancy domain on
    // an address we are quarantining precisely to stop that.
    //
    // Charged in phase 1 alongside the other reused keys: a draining allocator
    // holds real ports for as long as its flows live, and omitting it would let
    // the aggregate budget admit new keys against capacity that is still in use.
    for rule in out.iter() {
        if !rule.is_draining_pool() {
            continue;
        }
        let Some(key) = rule.quarantine_drain_allocator_key() else {
            continue;
        };
        let Some(existing) = previous_drain_allocators.get(&key) else {
            continue;
        };
        if reserved.contains_key(&key) {
            continue;
        }
        // Charge the retained allocator's actual range; no-translation may
        // have built a zero-range allocator despite its configured PAT key.
        used = used.saturating_with(
            PendingPoolAllocator {
                port_low: existing.port_low,
                port_high: existing.port_high,
                total_pool: rule.pool_addresses_v4.len() + rule.pool_addresses_v6.len(),
                no_translation: existing.port_low == 0 && existing.port_high == 0,
            }
            .charge(),
        );
        reserved.insert(key, ());
    }

    // PHASE 1c (#7717): hand the retained allocator to the draining rule. It
    // mints nothing — `pool_failure` is set, so the match path returns the
    // exception before it reaches the allocator — but releases from live flows
    // resolve through `rule.pool_allocator`, and the interface-side quarantine
    // reads its live count to know when the drain is done.
    for rule in out.iter_mut() {
        if !rule.is_draining_pool() {
            continue;
        }
        let Some(key) = rule.quarantine_drain_allocator_key() else {
            continue;
        };
        if let Some(existing) = previous_drain_allocators.get(&key) {
            rule.pool_allocator = existing.clone();
        }
    }


    // #6979 F6: the pool names this generation still has. A previous allocator
    // whose name is absent here was RENAMED (or removed); one whose name is
    // still present is a peer pool that merely shares an address.
    let live_pool_names: FxHashSet<String> = out
        .iter()
        .filter(|r| r.pool_mode && !r.pool_name.is_empty())
        .map(|r| r.pool_name.clone())
        .collect();

    // PHASE 2: assign. Reused keys were charged in phase 1 and must NOT be
    // charged again here.
    for (rule, pending) in out.iter_mut().zip(pendings.iter()) {
        let Some(pending) = pending else {
            continue;
        };
        let key = pending.key_for(rule);
        if refused_keys.contains_key(&key) {
            rule.pool_failure = Some(SourceNatFailureReason::OverBudget);
            rule.deterministic_v4 = None;
            continue;
        }
        if let Some(existing) = pool_allocators.get(&key) {
            rule.pool_allocator = existing.clone();
            // #16017: sibling already bumped this shared allocator; share its version.
            rule.persistent_permit_epoch = existing.persistent_permit_epoch();
            continue;
        }
        if previous_allocators.contains_key(&key) {
            // #16017: reuse-allocator permit version, shared across rules naming this pool.
            rule.persistent_permit_epoch =
                previous_allocators[&key].next_persistent_permit_epoch();
        }
        let charge = pending.charge();
        if let Some(existing) = previous_allocators
            .get(&key)
            .filter(|prev| prev.pba_config() == rule.pba_config)
        {
            // Reuse preserves last-good live state: always accepted. Its
            // budget was charged in PHASE 1 — charging it again here would
            // double-count, and charging it ONLY here is the #6812 F2 defect
            // (a new key earlier in the slice would be admitted against a
            // `used` that omits it). A reused key that alone overflows (legacy
            // pre-cap state) saturated `used` in phase 1, which only refuses
            // NEW keys.
            debug_assert!(
                reserved.contains_key(&key),
                "a previously-allocated key must have been reserved in phase 1",
            );
            // #6979 F6: a pool RENAMED onto this key brings its live state with
            // it. Without this the renamed pool's allocator is dropped and its
            // translated identities become free while their sessions live.
            carry_renamed_pool_reservations(
                &key,
                existing,
                previous_allocators,
                &live_pool_names,
                now_ns,
            );
            pool_allocators.insert(key, existing.clone());
            rule.pool_allocator = existing.clone();
            continue;
        }
        match used.admitted_with(charge, budget) {
            Some(next) => {
                used = next;
                let (build_low, build_high) = pending.build_range();
                let mut pool_ips_vec = Vec::with_capacity(
                    rule.pool_addresses_v4.len() + rule.pool_addresses_v6.len(),
                );
                pool_ips_vec.extend(rule.pool_addresses_v4.iter().copied().map(IpAddr::V4));
                pool_ips_vec.extend(rule.pool_addresses_v6.iter().copied().map(IpAddr::V6));
                let pool_ips: Arc<[IpAddr]> = pool_ips_vec.into();
                let allocator = PortAllocator::new_with_pba_ips(
                    pool_ips,
                    build_low,
                    build_high,
                    rule.pba_config,
                );
                // #6765: a FRESH allocator over a pool that RETAINS addresses
                // would reissue `(retained_addr, port_low)` — the occupancy
                // bitmap that was the sole ownership token is all-zero and the
                // cursor starts at 0. Carry the retained addresses' live port
                // ownership across before publishing.
                //
                // Only reached on this arm, so the two cases that must keep
                // resetting are untouched by construction: an exact-key match
                // returns above (full Arc share), and a cold start has no
                // `previous` at all, so `previous_pools` is empty.
                reseed_retained_pool(&key.pool_name, &allocator, previous_pools, rule, now_ns);
                // #6979 F6: the same carry for a key with no exact predecessor —
                // a rename onto a name that did not previously exist.
                carry_renamed_pool_reservations(
                    &key,
                    &allocator,
                    previous_allocators,
                    &live_pool_names,
                    now_ns,
                );
                pool_allocators.insert(key, allocator.clone());
                rule.pool_allocator = allocator;
            }
            None => {
                // One journald line per refused key per apply — a one-time
                // config-apply event, not a per-packet path.
                eprintln!(
                    "xpf-dp: source-nat pool {:?} refused at apply: aggregate allocator \
                     budget exceeded (count {}/{}, addresses {}/{}, port slots {}/{} would \
                     grow by {}/{}/{}); rule(s) referencing it fail closed (#6812)",
                    key.pool_name,
                    used.pools,
                    budget.max_pools,
                    used.addresses,
                    budget.max_addresses,
                    used.port_capacity,
                    budget.max_port_capacity,
                    charge.pools,
                    charge.addresses,
                    charge.port_capacity,
                );
                refused_keys.insert(key, ());
                rule.pool_failure = Some(SourceNatFailureReason::OverBudget);
                // Keep the parse-loop invariant `deterministic_v4.is_some() =>
                // pool_failure.is_none()` that the resolve-time refusal would
                // otherwise break (the match path is safe either way — it
                // short-circuits on pool_failure first).
                rule.deterministic_v4 = None;
            }
        }
    }

    // #16017: re-derive reused allocators' any-remote grants under the new permit.
    {
        let mut synced: Vec<usize> = Vec::new();
        for i in 0..out.len() {
            if !out[i].persistent_nat || !out[i].pool_mode {
                continue;
            }
            let alloc_ptr = out[i].pool_allocator.debug_shared_identity();
            if synced.contains(&alloc_ptr) {
                continue;
            }
            synced.push(alloc_ptr);
            let mut scopes: Vec<(u32, PersistentNatPermit, u64)> = Vec::new();
            for rule in out.iter() {
                if rule.pool_allocator.debug_shared_identity() != alloc_ptr {
                    continue;
                }
                if !rule.persistent_nat || !rule.pool_mode {
                    continue;
                }
                let from = rule.from_zone.clone();
                let to = rule.to_zone.clone();
                let scope = rule.persistent_rule_scope(&from, &to, &to, &NatScopeCtx::default());
                scopes.push((
                    scope,
                    rule.persistent_nat_permit,
                    rule.persistent_permit_epoch,
                ));
            }
            if !scopes.is_empty() {
                out[i].pool_allocator.sync_persistent_permit_scopes(&scopes);
            }
        }
    }

    // #6979 F6: record, per rule, which PEER pools cover the same addresses.
    // Runs last, after every allocator — retained, reused or freshly built —
    // has been assigned, because it captures the peers' handles.
    wire_overlap_peers(out);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum L4Match {
    NoMatch,
    Possible,
    Definite,
}

impl L4Match {
    fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::NoMatch, _) | (_, Self::NoMatch) => Self::NoMatch,
            (Self::Definite, Self::Definite) => Self::Definite,
            _ => Self::Possible,
        }
    }

    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Definite, _) | (_, Self::Definite) => Self::Definite,
            (Self::Possible, _) | (_, Self::Possible) => Self::Possible,
            _ => Self::NoMatch,
        }
    }
}

fn port_range_match(port: u16, ranges: &[(u16, u16)], unknown: bool) -> L4Match {
    if ranges.is_empty() {
        return L4Match::Definite;
    }
    if !unknown {
        return if port_in_ranges(port, ranges) {
            L4Match::Definite
        } else {
            L4Match::NoMatch
        };
    }
    if ranges
        .iter()
        .any(|&(low, high)| low == 0 && high == u16::MAX)
    {
        L4Match::Definite
    } else if ranges.iter().any(|&(low, high)| low <= high) {
        L4Match::Possible
    } else {
        L4Match::NoMatch
    }
}

mod cgnat;
pub(crate) use cgnat::revalidate_and_reserve_hairpin_source_nat_rule;

impl SourceNatRule {
    /// #3096: does the flow satisfy every non-empty interface /
    /// routing-instance scope on this rule? Empty scope fields are wildcards.
    /// All present scopes are AND-ed (Junos restricts a from/to clause to one
    /// kind, but a hostile multi-kind clause fails closed — it must match
    /// every set field).
    fn scope_matches(&self, scope: &NatScopeCtx) -> bool {
        if !self.from_interface.is_empty() && self.from_interface != scope.ingress_ifname {
            return false;
        }
        if !self.to_interface.is_empty() && self.to_interface != scope.egress_ifname {
            return false;
        }
        if !crate::nat::nat_ri_matches(
            &self.from_routing_instance,
            scope.ingress_routing_instance,
        ) {
            return false;
        }
        if !crate::nat::nat_ri_matches(
            &self.to_routing_instance,
            scope.egress_routing_instance,
        ) {
            return false;
        }
        true
    }

    /// #15133: the rule's normalized persistent-NAT scope key — the single
    /// key every mint and every inbound lookup for this rule must use, so
    /// the two can never disagree about which grant bucket a lease's
    /// permissions live in.
    ///
    /// The first four fields are the rule's AUTHORED scope (what Go
    /// stamped on the snapshot; two rules that differ on any of them are
    /// different grant scopes, even when both have empty zones). Authored
    /// empty zones are replaced by the packet's resolved zone — an
    /// interface-scoped rule inside `trust` must agree with a zone-scoped
    /// `trust` rule's bucket on the same (pool, source), so the
    /// normalized tuple, not the raw authored one, is the key. The
    /// packet pair is folded last so the same rule admitting two egress
    /// paths (global rule, multiple fabrics) keeps one bucket per path,
    /// exactly as the pre-#15133 (from, to) fold keyed zone-scoped rules.
    ///
    /// `ingress_zone` is the DATAPLANE-resolved arrival zone (the packet
    /// arrived on the egress side of the original flow); it is not part
    /// of the mint key — the mint's `packet_to_zone` plays that role —
    /// and is accepted here only so both call sites spell the lookup the
    /// same way. The `scope` context carries the packet's resolved
    /// interface / routing-instance identity for callers that resolved
    /// it; the key itself is rule-scoped, so it is deliberately not
    /// folded (two arrivals on different interfaces of the SAME rule
    /// must find the grants that rule minted).
    pub(crate) fn persistent_rule_scope(
        &self,
        packet_from_zone: &str,
        packet_to_zone: &str,
        _ingress_zone: &str,
        _scope: &NatScopeCtx<'_>,
    ) -> u32 {
        persistent_egress_scope_v2(
            &self.from_zone,
            &self.to_zone,
            &self.from_interface,
            &self.to_interface,
            crate::nat::nat_ri_key(&self.from_routing_instance),
            crate::nat::nat_ri_key(&self.to_routing_instance),
            packet_from_zone,
            packet_to_zone,
        )
    }

    /// Whether a flowless packet could match this rule with known protocol,
    /// addresses, and (when readable) ICMP type/code. Missing ICMP type/code
    /// leaves a typed term possible only when the packet's type is unknown.
    pub(crate) fn matches_scoped_l4_non_first_fragment(
        &self,
        scope: &NatScopeCtx<'_>,
        from_zone: &str,
        to_zone: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        protocol: u8,
        packet_icmp: Option<(u8, u8)>,
    ) -> bool {
        !self.off
            && (!self.match_dst_ports.is_empty() || !self.match_apps.is_empty())
            && self.matches(
                scope,
                from_zone,
                to_zone,
                src_ip,
                dst_ip,
                false,
                protocol,
                0,
                0,
                true,
                packet_icmp,
            ) != L4Match::NoMatch
    }

    /// #3429: classify whether a known tuple, or a fragment with missing L4
    /// fields, can satisfy this rule's L4 constraints. Empty constraints are a
    /// definite wildcard; destination-port and application clauses are AND-ed.
    ///
    /// #5687: `tuple_unknown` is the OUT-OF-BAND address-only caller, which has
    /// no tuple and still fails closed on every L4-constrained rule. A
    /// non-first fragment is different: decapsulation can preserve its real
    /// protocol, while native fragments carry the shim's 255 unknown-protocol
    /// sentinel. Its ports are absent in either shape. Preserve a known
    /// protocol, treat 255 as any real protocol, and classify missing ports as
    /// possible matches; the fragment probe then drops if translation could
    /// apply. It must not recover a protocol from fragment payload bytes.
    ///
    /// #3491: application source-port constraints are AND-ed with protocol and
    /// destination-port constraints within each application term.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn l4_matches(
        &self,
        tuple_unknown: bool,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        non_first_fragment: bool,
        packet_icmp: Option<(u8, u8)>,
        icmp_type_unknown: bool,
    ) -> L4Match {
        if self.match_dst_ports.is_empty() && self.match_apps.is_empty() {
            return L4Match::Definite;
        }

        if tuple_unknown {
            return L4Match::NoMatch;
        }

        let protocol_unknown =
            non_first_fragment && protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
        let ports_unknown = non_first_fragment;
        let destination_port_match =
            port_range_match(dst_port, &self.match_dst_ports, ports_unknown);
        if destination_port_match == L4Match::NoMatch {
            return L4Match::NoMatch;
        }
        if self.match_apps.is_empty() {
            return destination_port_match;
        }

        let proto16 = protocol as u16;
        let application_match = self.match_apps.iter().fold(L4Match::NoMatch, |best, term| {
            let protocol_match = if term.protocol == SOURCE_NAT_PROTO_ANY {
                L4Match::Definite
            } else if protocol_unknown {
                if term.protocol < crate::session::SHIM_PROTO_FRAGMENT_NO_L4 as u16 {
                    L4Match::Possible
                } else {
                    L4Match::NoMatch
                }
            } else if term.protocol == proto16 {
                L4Match::Definite
            } else {
                L4Match::NoMatch
            };
            let icmp_match = match (term.icmp_type, term.icmp_code, packet_icmp) {
                (None, None, _) => L4Match::Definite,
                (None, Some(_), _) => L4Match::NoMatch,
                (Some(want_type), want_code, Some((got_type, got_code))) => {
                    if got_type == want_type && want_code.is_none_or(|want| want == got_code) {
                        L4Match::Definite
                    } else {
                        L4Match::NoMatch
                    }
                }
                (Some(_), _, None) if icmp_type_unknown => L4Match::Possible,
                (Some(_), _, None) => L4Match::NoMatch,
            };
            let term_match = protocol_match
                .and(port_range_match(dst_port, &term.ports, ports_unknown))
                .and(port_range_match(src_port, &term.src_ports, ports_unknown))
                .and(icmp_match);
            best.or(term_match)
        });
        destination_port_match.and(application_match)
    }

    /// Does the flow satisfy this rule's `from zone` / `to zone` clause? An
    /// empty zone on the rule is a wildcard (unscoped rule-set).
    fn zone_matches(&self, from_zone: &str, to_zone: &str) -> bool {
        (self.from_zone.is_empty() || self.from_zone == from_zone)
            && (self.to_zone.is_empty() || self.to_zone == to_zone)
    }

    /// Does the flow satisfy this rule's `match source-address` /
    /// `match destination-address` sets? A cross-family (v4 source, v6
    /// destination or vice versa) tuple can never match a rule.
    ///
    /// #2398 + #16128: address membership is the shared
    /// `crate::prefix::nets_match` called with `except == false` on both
    /// axes. Constrained-but-empty therefore matches NOTHING (fail closed,
    /// never the pre-#2398 collapse to match-any), and NAT never inherits
    /// the filter's empty-except match-all arm (#2400/#2506) because
    /// `except` is an explicit `false` argument, not a shared default.
    fn address_matches(&self, src_ip: IpAddr, dst_ip: IpAddr) -> bool {
        match (src_ip, dst_ip) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                // #16128: shared `crate::prefix::nets_match` with `except`
                // EXPLICITLY `false` — NAT has no except polarity, so its
                // constrained-but-empty set stays fail-closed (#2398), never
                // the filter's empty-except match-all (#2400/#2506).
                crate::prefix::nets_match(self.source_constrained, false, &self.source_v4, src)
                    && crate::prefix::nets_match(
                        self.destination_constrained,
                        false,
                        &self.destination_v4,
                        dst,
                    )
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                crate::prefix::nets_match(self.source_constrained, false, &self.source_v6, src)
                    && crate::prefix::nets_match(
                        self.destination_constrained,
                        false,
                        &self.destination_v6,
                        dst,
                    )
            }
            _ => false,
        }
    }

    fn matches(
        &self,
        scope: &NatScopeCtx,
        from_zone: &str,
        to_zone: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        tuple_unknown: bool,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        non_first_fragment: bool,
        packet_icmp: Option<(u8, u8)>,
    ) -> L4Match {
        if !self.zone_matches(from_zone, to_zone) || !self.scope_matches(scope) {
            return L4Match::NoMatch;
        }
        let l4_match = self.l4_matches(
            tuple_unknown,
            protocol,
            src_port,
            dst_port,
            non_first_fragment,
            packet_icmp,
            non_first_fragment,
        );
        if l4_match == L4Match::NoMatch || !self.address_matches(src_ip, dst_ip) {
            L4Match::NoMatch
        } else {
            l4_match
        }
    }

    /// #6211: [`matches`] minus the #3096 interface / routing-instance
    /// `scope_matches` axis, for the HA STANDBY's synced-reservation rule
    /// selection ([`reserve_synced_source_nat_allocation`]).
    ///
    /// The standby re-derives which source-NAT rule the ACTIVE node matched
    /// from the synced session alone. Every axis except the scope is carried
    /// on (or derivable from) the HA session-sync wire: the zone pair rides as
    /// `ingress_zone_id`/`egress_zone_id`, and the 5-tuple is the session key
    /// itself. The scope axis is NOT: `NatScopeCtx` is built from the LOCAL
    /// `ifindex_to_config_name` / `ifindex_to_routing_instance` maps keyed on
    /// the ACTIVE node's ingress/egress ifindices, which the standby does not
    /// have (a synced entry's ifindices are the peer's and are re-resolved
    /// locally on import).
    ///
    /// So the scope is treated as UNCONSTRAINED here rather than as a
    /// mismatch. Rejecting an interface-scoped rule the standby cannot confirm
    /// would push the selection PAST the rule the active actually used and
    /// onto a later one — strictly worse than the pre-#6211 first-pool-match.
    /// Ignoring the axis only declines to narrow on it: every other axis still
    /// narrows, and the pre-#6211 selection narrowed on none of them.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn matches_ignoring_scope(
        &self,
        from_zone: &str,
        to_zone: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        tuple_unknown: bool,
        protocol: u8,
        src_port: u16,
        dst_port: u16,
        packet_icmp: Option<(u8, u8)>,
    ) -> bool {
        self.zone_matches(from_zone, to_zone)
            && self.l4_matches(
                tuple_unknown,
                protocol,
                src_port,
                dst_port,
                false,
                packet_icmp,
                packet_icmp.is_none(),
            ) != L4Match::NoMatch
            && self.address_matches(src_ip, dst_ip)
    }
}

/// Whether a flow-backed tuple would be translated by source NAT, without
/// allocating an interface identity or pool mapping. Preserve rule order and
/// `off` semantics from the production matcher; exact ports are available, so
/// unlike the flowless probe this does not widen L4 selectors to "possible".
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn source_nat_tuple_translation_possible(
    rules: &[SourceNatRule],
    scope: &NatScopeCtx<'_>,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
) -> bool {
    for rule in rules {
        if rule.matches(
            scope, from_zone, to_zone, src_ip, dst_ip, false, protocol, src_port, dst_port, false,
            None,
        ) == L4Match::NoMatch
        {
            continue;
        }
        if rule.lenient_match_dropped {
            return true;
        }
        if rule.off {
            return false;
        }
        if rule.interface_mode || rule.pool_mode {
            // Allocation exhaustion, interface identity pressure, and other
            // per-flow failures must also stay out of the kernel FIB.
            return true;
        }
    }
    false
}

/// #16537: collapse a pool address list into its contiguous spans.
pub(crate) fn pool_address_ranges_v4(addresses: &[Ipv4Addr]) -> Vec<(Ipv4Addr, Ipv4Addr)> {
    let mut sorted: Vec<Ipv4Addr> = addresses.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut ranges: Vec<(Ipv4Addr, Ipv4Addr)> = Vec::new();
    for addr in sorted {
        match ranges.last_mut() {
            Some((_, end)) if u32::from(*end).checked_add(1) == Some(u32::from(addr)) => {
                *end = addr;
            }
            _ => ranges.push((addr, addr)),
        }
    }
    ranges
}

/// #16537: v6 twin of [`pool_address_ranges_v4`].
pub(crate) fn pool_address_ranges_v6(addresses: &[Ipv6Addr]) -> Vec<(Ipv6Addr, Ipv6Addr)> {
    let mut sorted: Vec<Ipv6Addr> = addresses.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut ranges: Vec<(Ipv6Addr, Ipv6Addr)> = Vec::new();
    for addr in sorted {
        match ranges.last_mut() {
            Some((_, end)) if u128::from(*end).checked_add(1) == Some(u128::from(addr)) => {
                *end = addr;
            }
            _ => ranges.push((addr, addr)),
        }
    }
    ranges
}

/// #16537/#19005: result of the O(1)-in-pool-size challenge fence predicate.
/// Pool range spans borrow directly from the matched [`SourceNatRule`] so
/// pool-mode challenges never clone range vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChallengeSourceNat<'a> {
    NoTranslation,
    Single(NatDecision),
    Pool {
        ranges_v4: &'a [(Ipv4Addr, Ipv4Addr)],
        ranges_v6: &'a [(Ipv6Addr, Ipv6Addr)],
    },
}

/// #16537: predicate-only source-NAT shape mirroring
/// [`candidate_source_nat_translations`] without enumerating pool addresses.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn challenge_source_nat_shape<'a>(
    rules: &'a [SourceNatRule],
    scope: &NatScopeCtx<'_>,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    egress_v4: Option<Ipv4Addr>,
    egress_v6: Option<Ipv6Addr>,
) -> Result<ChallengeSourceNat<'a>, SourceNatFailure> {
    for rule in rules {
        if rule.matches(scope, from_zone, to_zone, src_ip, dst_ip, false, protocol, src_port, dst_port, false, packet_icmp) == L4Match::NoMatch {
            continue;
        }
        if rule.lenient_match_dropped {
            return Err(SourceNatFailure::for_rule(rule, SourceNatFailureReason::AuthoredMatchEmpty));
        }
        if rule.off {
            return Ok(ChallengeSourceNat::NoTranslation);
        }
        if rule.interface_mode {
            let rewrite_src = match src_ip {
                IpAddr::V4(_) => egress_v4.map(IpAddr::V4),
                IpAddr::V6(_) => egress_v6.map(IpAddr::V6),
            };
            return match rewrite_src {
                Some(rewrite_src) => Ok(ChallengeSourceNat::Single(NatDecision { rewrite_src: Some(rewrite_src), ..NatDecision::default() })),
                None => Err(SourceNatFailure::for_rule(rule, SourceNatFailureReason::InterfaceNoEgressAddress)),
            };
        }
        if rule.pool_mode {
            if let Some(reason) = rule.pool_failure {
                return Err(SourceNatFailure::for_rule(rule, reason));
            }
            match src_ip {
                IpAddr::V4(src_v4) => {
                    if rule.pool_addresses_v4.is_empty() {
                        return Err(SourceNatFailure::for_rule(rule, SourceNatFailureReason::WrongAddressFamily));
                    }
                    if let Some(det) = rule.deterministic_v4 {
                        let Some((ip_idx, _)) = crate::nat::deterministic_indices_v4(&det, src_v4) else {
                            return Err(SourceNatFailure::for_rule(rule, SourceNatFailureReason::DeterministicSubscriberOutOfRange));
                        };
                        let Some(addr) = rule.pool_addresses_v4.get(ip_idx) else {
                            return Err(SourceNatFailure::for_rule(rule, SourceNatFailureReason::AllocatorExhausted));
                        };
                        return Ok(ChallengeSourceNat::Single(NatDecision { rewrite_src: Some(IpAddr::V4(*addr)), ..NatDecision::default() }));
                    }
                    return Ok(ChallengeSourceNat::Pool {
                        ranges_v4: &rule.pool_ranges_v4,
                        ranges_v6: &[],
                    });
                }
                IpAddr::V6(_) => {
                    if rule.pool_addresses_v6.is_empty() {
                        return Err(SourceNatFailure::for_rule(rule, SourceNatFailureReason::WrongAddressFamily));
                    }
                    return Ok(ChallengeSourceNat::Pool {
                        ranges_v4: &[],
                        ranges_v6: &rule.pool_ranges_v6,
                    });
                }
            }
        }
    }
    Ok(ChallengeSourceNat::NoTranslation)
}

/// #19313: how lazy SNAT / NAT64 revalidation interacts with the live
/// generation's allocator. By construction, non-owning paths cannot express
/// `NatHolder::Untracked` mutations (eliminating `holders == 0` leaks).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RevalidationReserveMode {
    /// Skip allocator check/reservation (e.g. `!destination_valid` or
    /// translated forward-wire alias).
    Skip,
    /// Read-only conflict check for non-owning (`canonical_key.is_none()`)
    /// paths: refuses on any live conflict, never mutates or mints `holders == 0`.
    CheckOnly,
    /// Owning worker (`canonical_key.is_some()`): confirms or atomically
    /// re-reserves under `NatHolder::Worker(worker_id)`.
    ReserveForWorker(u32),
}

/// Outcome of lazy SNAT / NAT64 revalidation with live allocator ownership
/// verification and re-reservation (#19313).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SourceNatRevalidationOutcome {
    /// Live rule geometry permits this translation and live allocator ownership
    /// is confirmed/reserved for this flow (or no booking applies, e.g. a
    /// forward-wire alias).
    Valid,
    /// No live rule/geometry permits this translation.
    GeometryMismatch,
    /// Geometry matched, but the live allocator or an overlapping domain
    /// refused ownership (another live flow owns the tuple, a newer incumbent
    /// exists for this flow, the port is quarantined, or capacity/lease rules
    /// rejected it). Must fail closed and never be declined.
    AllocationConflict,
}

enum MatchedSourceNatTranslation<'a> {
    Interface,
    PoolPort {
        rule: &'a SourceNatRule,
        addr_index: usize,
        port: u16,
    },
    PoolAddressOnly {
        rule: &'a SourceNatRule,
        addr_index: usize,
    },
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn match_source_nat_translation_rule<'a>(
    rules: &'a [SourceNatRule],
    scope: &NatScopeCtx<'_>,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    translated_src: IpAddr,
    translated_src_port: Option<u16>,
    egress_v4: Option<Ipv4Addr>,
    egress_v6: Option<Ipv6Addr>,
) -> Option<MatchedSourceNatTranslation<'a>> {
    for rule in rules {
        let rule_match = rule.matches(
            scope,
            from_zone,
            to_zone,
            src_ip,
            dst_ip,
            false,
            protocol,
            src_port,
            dst_port,
            false,
            packet_icmp,
        );
        if rule_match == L4Match::NoMatch {
            continue;
        }
        if rule.lenient_match_dropped {
            return None;
        }
        if rule.off {
            if rule_match == L4Match::Possible {
                continue;
            }
            return None;
        }
        if rule.interface_mode {
            let expected = match src_ip {
                IpAddr::V4(_) => egress_v4.map(IpAddr::V4),
                IpAddr::V6(_) => egress_v6.map(IpAddr::V6),
            };
            return (expected == Some(translated_src)).then_some(MatchedSourceNatTranslation::Interface);
        }
        if rule.pool_mode {
            if rule.pool_failure.is_some() {
                return None;
            }
            let addr_index = rule.pool_index_of(translated_src)?;
            // #14128: `packet_icmp` is the ORIGINAL forward packet's ICMP
            // type/code (e.g. echo-request (8,0)), carried on the forward
            // decision as `source_nat_icmp`. It is NOT the ICMP echo
            // identifier — that lives in the session key's `src_port` and in
            // `translated_src_port` for a PAT allocation. A query ICMP flow
            // that allocated a translated identifier is a PAT translation
            // even though `has_l4_ports` is false for ICMP, so it must NOT
            // take the portless branch merely because a reconstructed
            // decision lost its type/code. The portless branch is only for
            // translations that never allocated an identifier/port.
            let icmp_query_pat =
                matches!(protocol, PROTO_ICMP | PROTO_ICMPV6) && translated_src_port.is_some();
            if rule.no_translation
                || (!icmp_query_pat
                    && !crate::ip_proto::has_l4_ports(protocol)
                    && packet_icmp.is_none())
            {
                if let Some(det) = rule.deterministic_v4 {
                    let IpAddr::V4(src_v4) = src_ip else {
                        return None;
                    };
                    let (ip_idx, _) = deterministic_indices_v4(&det, src_v4)?;
                    if rule.pool_addresses_v4.get(ip_idx).copied().map(IpAddr::V4)
                        != Some(translated_src)
                    {
                        return None;
                    }
                }
                return translated_src_port
                    .is_none()
                    .then_some(MatchedSourceNatTranslation::PoolAddressOnly { rule, addr_index });
            }
            if let Some(det) = rule.deterministic_v4 {
                let IpAddr::V4(src_v4) = src_ip else {
                    return None;
                };
                let (IpAddr::V4(translated_v4), Some(port)) = (translated_src, translated_src_port)
                else {
                    return None;
                };
                let (ip_idx, block_idx) = deterministic_indices_v4(&det, src_v4)?;
                let &expected_addr = rule.pool_addresses_v4.get(ip_idx)?;
                let port_start = rule.pool_port_low as u32 + block_idx * det.block_size as u32;
                let port_end =
                    (port_start + det.block_size as u32 - 1).min(rule.pool_port_high as u32);
                return (translated_v4 == expected_addr
                    && (port_start..=port_end).contains(&(port as u32)))
                .then_some(MatchedSourceNatTranslation::PoolPort {
                    rule,
                    addr_index,
                    port,
                });
            }
            // PAT (TCP/UDP port or ICMP identifier): the stored translation
            // must carry a translated port/identifier inside the live pool
            // range. A missing translated port means the session was
            // installed under a portless branch (`port no-translation` or a
            // port-less protocol); accepting it because the ORIGINAL
            // `src_port` happens to fall in the new PAT range would keep a
            // translation the current PAT rule never allocated (#14128).
            let port = translated_src_port?;
            return (rule.pool_port_low..=rule.pool_port_high)
                .contains(&port)
                .then_some(MatchedSourceNatTranslation::PoolPort {
                    rule,
                    addr_index,
                    port,
                });
        }
        return None;
    }
    None
}

/// Whether the translation already carried by an established flow remains
/// expressible by the first live source-NAT rule for its original tuple.
///
/// This is a read-only geometry probe: it does not allocate a new pool
/// address/port or mutate interface-NAT state. Production lazy revalidation
/// uses [`revalidate_and_reserve_source_nat_translation`] to also verify/claim
/// ownership in the live generation's allocator (#19313).
#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn source_nat_translation_matches(
    rules: &[SourceNatRule],
    scope: &NatScopeCtx<'_>,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    translated_src: IpAddr,
    translated_src_port: Option<u16>,
    egress_v4: Option<Ipv4Addr>,
    egress_v6: Option<Ipv6Addr>,
) -> bool {
    match_source_nat_translation_rule(
        rules,
        scope,
        from_zone,
        to_zone,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        translated_src,
        translated_src_port,
        egress_v4,
        egress_v6,
    )
    .is_some()
}

/// #19313: verify that an established flow's source-NAT translation matches
/// the live generation's rule geometry AND that the live generation's allocator
/// holds (or can atomically re-reserve) `(translated_src, translated_src_port)`
/// for this exact flow.
///
/// Closes the remove-then-restore (`rollback 1`, `commit confirmed` rollback,
/// `deactivate`/`activate`, failed-then-healed pool) and narrow-then-widen
/// generation-gap defect where generation `N` constructs a fresh allocator
/// lacking idle sessions' translations:
/// - If generation `N` already tracks `(flow, translated)`, idempotently
///   confirms ownership and records `holder` with zero bitmap/lease churn.
/// - If generation `N` does not yet track it and the identity is free across
///   the allocator and overlapping domains, atomically reserves it so new
///   flows cannot re-issue the live translated tuple.
/// - If another flow (or a newer different-tuple incarnation of the same flow,
///   or an overlapping domain / quarantine) owns the identity, fails closed
///   with [`SourceNatRevalidationOutcome::AllocationConflict`] without
///   modifying the incumbent.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn revalidate_and_reserve_source_nat_translation(
    iface_allocs: &InterfaceNatAllocators,
    rules: &[SourceNatRule],
    scope: &NatScopeCtx<'_>,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    routing_scope: u32,
    packet_icmp: Option<(u8, u8)>,
    translated_src: IpAddr,
    translated_src_port: Option<u16>,
    egress_v4: Option<Ipv4Addr>,
    egress_v6: Option<Ipv6Addr>,
    mode: RevalidationReserveMode,
    now_ns: u64,
) -> SourceNatRevalidationOutcome {
    let Some(matched) = match_source_nat_translation_rule(
        rules,
        scope,
        from_zone,
        to_zone,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        translated_src,
        translated_src_port,
        egress_v4,
        egress_v6,
    ) else {
        return SourceNatRevalidationOutcome::GeometryMismatch;
    };
    if mode == RevalidationReserveMode::Skip {
        return SourceNatRevalidationOutcome::Valid;
    }
    let flow = SourceNatFlowKey {
        protocol,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        routing_scope,
    };
    revalidate_matched_source_nat_translation(
        iface_allocs,
        rules,
        matched,
        flow,
        scope,
        from_zone,
        to_zone,
        translated_src,
        translated_src_port,
        src_port,
        mode,
        now_ns,
    )
}

#[expect(clippy::too_many_arguments, reason = "#19313/#20072: shared pool/interface revalidation reservation")]
fn revalidate_matched_source_nat_translation(
    iface_allocs: &InterfaceNatAllocators,
    rules: &[SourceNatRule],
    matched: MatchedSourceNatTranslation<'_>,
    flow: SourceNatFlowKey,
    scope: &NatScopeCtx<'_>,
    from_zone: &str,
    to_zone: &str,
    translated_src: IpAddr,
    translated_src_port: Option<u16>,
    src_port: u16,
    mode: RevalidationReserveMode,
    now_ns: u64,
) -> SourceNatRevalidationOutcome {
    match matched {
        MatchedSourceNatTranslation::PoolPort {
            rule,
            addr_index,
            port,
        } => {
            let translated = TranslatedTuple {
                ip: translated_src,
                port,
            };
            let cross_domain_conflict = || {
                peer_owns_wire_identity(rule, flow, translated)
                    || nat64_ports::iface_owns_for_pool(iface_allocs, flow, translated)
                    || static_owns_wire_identity(
                        rule.static_externals.as_deref(),
                        translated.ip,
                        translated.port,
                    )
                    || nptv6_owns_wire_identity(
                        rule.nptv6_externals.as_deref().map(|v| &v[..]),
                        translated.ip,
                        (!to_zone.is_empty()).then_some(to_zone),
                    )
            };
            if cross_domain_conflict() {
                return SourceNatRevalidationOutcome::AllocationConflict;
            }
            let persistent = rule.persistent_nat.then(|| {
                (
                    flow.persistent_source_key(rule.persistent_nat_permit),
                    rule.persistent_nat_timeout_ns,
                )
            });
            let worker_id = match mode {
                RevalidationReserveMode::Skip => unreachable!(),
                RevalidationReserveMode::CheckOnly => {
                    return if rule.pool_allocator.check_flow_for_revalidation(
                        flow,
                        translated,
                        addr_index,
                        now_ns,
                        persistent,
                    ) {
                        SourceNatRevalidationOutcome::Valid
                    } else {
                        SourceNatRevalidationOutcome::AllocationConflict
                    };
                }
                RevalidationReserveMode::ReserveForWorker(wid) => wid,
            };
            let holder = NatHolder::Worker(worker_id);
            let res = rule.pool_allocator.reserve_flow_for_revalidation(
                flow,
                translated,
                addr_index,
                rule.deterministic_v4.is_some(),
                now_ns,
                holder,
                persistent,
            );
            if !res.is_ok() {
                return SourceNatRevalidationOutcome::AllocationConflict;
            }
            if cross_domain_conflict() {
                if res.needs_rollback() {
                    rule.pool_allocator
                        .rollback_flow(flow, translated, now_ns, holder);
                }
                return SourceNatRevalidationOutcome::AllocationConflict;
            }
            if rule.persistent_nat {
                let flow_egress_scope = rule.persistent_rule_scope(from_zone, to_zone, to_zone, scope);
                rule.pool_allocator
                    .record_synced_persistent_permission_with_zones(
                        flow,
                        rule.persistent_nat_permit,
                        flow_egress_scope,
                        Some(from_zone),
                        rule.persistent_permit_epoch,
                    );
            }
            SourceNatRevalidationOutcome::Valid
        }
        MatchedSourceNatTranslation::PoolAddressOnly { rule, addr_index } => {
            let translated = TranslatedTuple {
                ip: translated_src,
                port: src_port,
            };
            let cross_domain_conflict = |tuple: TranslatedTuple| {
                peer_owns_wire_identity(rule, flow, tuple)
                    || nat64_ports::iface_owns_for_pool(iface_allocs, flow, tuple)
                    || static_owns_wire_identity(
                        rule.static_externals.as_deref(),
                        tuple.ip,
                        tuple.port,
                    )
                    || nptv6_owns_wire_identity(
                        rule.nptv6_externals.as_deref().map(|v| &v[..]),
                        tuple.ip,
                        (!to_zone.is_empty()).then_some(to_zone),
                    )
            };
            if cross_domain_conflict(translated) {
                return SourceNatRevalidationOutcome::AllocationConflict;
            }
            let persistent = rule.persistent_nat.then(|| {
                (
                    flow.persistent_source_key(rule.persistent_nat_permit),
                    rule.persistent_nat_timeout_ns,
                )
            });
            let worker_id = match mode {
                RevalidationReserveMode::Skip => unreachable!(),
                RevalidationReserveMode::CheckOnly => {
                    return if rule.pool_allocator.check_address_only_for_revalidation(
                        flow,
                        translated_src,
                        addr_index,
                        now_ns,
                        persistent,
                    ) {
                        SourceNatRevalidationOutcome::Valid
                    } else {
                        SourceNatRevalidationOutcome::AllocationConflict
                    };
                }
                RevalidationReserveMode::ReserveForWorker(wid) => wid,
            };
            let holder = NatHolder::Worker(worker_id);
            let Ok((reserved, res)) = rule.pool_allocator.reserve_address_only_for_revalidation(
                flow,
                translated_src,
                addr_index,
                now_ns,
                holder,
                persistent,
            ) else {
                return SourceNatRevalidationOutcome::AllocationConflict;
            };
            if cross_domain_conflict(reserved) {
                if res.needs_rollback() {
                    rule.pool_allocator
                        .rollback_flow(flow, reserved, now_ns, holder);
                }
                return SourceNatRevalidationOutcome::AllocationConflict;
            }
            if rule.persistent_nat {
                let flow_egress_scope = rule.persistent_rule_scope(from_zone, to_zone, to_zone, scope);
                rule.pool_allocator
                    .record_synced_persistent_permission_with_zones(
                        flow,
                        rule.persistent_nat_permit,
                        flow_egress_scope,
                        Some(from_zone),
                        rule.persistent_permit_epoch,
                    );
            }
            SourceNatRevalidationOutcome::Valid
        }
        MatchedSourceNatTranslation::Interface => {
            let translated_port = translated_src_port.unwrap_or(src_port);
            let cand = TranslatedTuple {
                ip: translated_src,
                port: translated_port,
            };
            let static_or_nptv6_conflict = || {
                rules.iter().any(|r| {
                    nptv6_owns_wire_identity(
                        r.nptv6_externals.as_deref().map(|v| &v[..]),
                        translated_src,
                        (!to_zone.is_empty()).then_some(to_zone),
                    )
                }) || rules.iter().any(|r| {
                    r.iface_static_externals
                        .as_deref()
                        .is_some_and(|v| v.owns(translated_src, translated_port))
                })
            };
            if static_or_nptv6_conflict() {
                return SourceNatRevalidationOutcome::AllocationConflict;
            }
            let iface_peer_owned = |alloc: Option<&PortAllocator>| {
                let iface_rule = rules.iter().find(|r| r.interface_mode);
                let owners_combined = iface_rule
                    .and_then(|r| r.iface_overlap_owners.clone())
                    .or_else(|| rules.iter().find_map(|r| r.overlap_owners.clone()));
                nat64_ports::peer_owns_for_interface_opt(
                    owners_combined.as_deref(),
                    alloc,
                    flow,
                    cand,
                ) || rules.iter().any(|r| {
                    r.overlap_owners.is_some()
                        && nat64_ports::peer_owns_for_interface_opt(
                            r.overlap_owners.as_deref(),
                            alloc,
                            flow,
                            cand,
                        )
                })
            };
            let worker_id = match mode {
                RevalidationReserveMode::Skip => unreachable!(),
                RevalidationReserveMode::CheckOnly => {
                    if crate::nat::iface_registry::conflicts_with_local_control_tuple(
                        flow.protocol,
                        translated_port,
                        flow.dst_port,
                    ) {
                        return SourceNatRevalidationOutcome::AllocationConflict;
                    }
                    let existing = iface_allocs.allocator_if_present(translated_src);
                    if iface_peer_owned(existing.as_deref()) {
                        return SourceNatRevalidationOutcome::AllocationConflict;
                    }
                    if let Some(alloc) = existing
                        && !alloc.check_interface_identity_for_revalidation(
                            flow,
                            translated_src,
                            translated_port,
                        )
                    {
                        return SourceNatRevalidationOutcome::AllocationConflict;
                    }
                    return SourceNatRevalidationOutcome::Valid;
                }
                RevalidationReserveMode::ReserveForWorker(wid) => wid,
            };
            let Some(alloc) = iface_allocs.allocator_for(translated_src) else {
                return SourceNatRevalidationOutcome::AllocationConflict;
            };
            if iface_peer_owned(Some(&alloc)) {
                return SourceNatRevalidationOutcome::AllocationConflict;
            }
            let holder = NatHolder::Worker(worker_id);
            let res = alloc.reserve_interface_identity_for_revalidation(
                flow,
                translated_src,
                translated_port,
                now_ns,
                holder,
            );
            if !res.is_ok() {
                return SourceNatRevalidationOutcome::AllocationConflict;
            }
            if iface_peer_owned(Some(&alloc)) || static_or_nptv6_conflict() {
                if res.needs_rollback() {
                    alloc.rollback_flow(flow, cand, now_ns, holder);
                }
                return SourceNatRevalidationOutcome::AllocationConflict;
            }
            SourceNatRevalidationOutcome::Valid
        }
    }
}

/// Does a flowless packet possibly match a translating source-NAT rule using
/// its known scope, addresses, protocol, and readable ICMP type/code? Protocol
/// 255 is the non-first fragment's unknown sentinel; it means possible, never a
/// cue to inspect packet bytes.
pub(crate) fn flowless_source_nat_rule_possible(
    rules: &[SourceNatRule],
    scope: &NatScopeCtx<'_>,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    packet_icmp: Option<(u8, u8)>,
    require_l4_selector: bool,
) -> bool {
    let protocol_unknown = protocol == u8::MAX;
    rules.iter().any(|rule| {
        let has_l4_selector = !rule.match_dst_ports.is_empty() || !rule.match_apps.is_empty();
        if rule.off
            || (require_l4_selector && !has_l4_selector)
            || !rule.zone_matches(from_zone, to_zone)
            || !rule.scope_matches(scope)
            || !rule.address_matches(src_ip, dst_ip)
        {
            return false;
        }
        flowless_source_nat_l4_possible(rule, protocol, packet_icmp, protocol_unknown)
    })
}

fn flowless_source_nat_l4_possible(
    rule: &SourceNatRule,
    protocol: u8,
    packet_icmp: Option<(u8, u8)>,
    protocol_unknown: bool,
) -> bool {
    let carries_ports = protocol_unknown || crate::ip_proto::has_l4_ports(protocol);
    if !rule.match_dst_ports.is_empty()
        && (!carries_ports || !has_valid_port_range(&rule.match_dst_ports))
    {
        return false;
    }
    if rule.match_apps.is_empty() {
        return true;
    }
    rule.match_apps.iter().any(|term| {
        if term.protocol != SOURCE_NAT_PROTO_ANY
            && (term.protocol > u8::MAX as u16
                || (!protocol_unknown && term.protocol != u16::from(protocol)))
        {
            return false;
        }
        let has_port_selector = !term.ports.is_empty() || !term.src_ports.is_empty();
        if (has_port_selector && !carries_ports)
            || !has_valid_port_range(&term.ports)
            || !has_valid_port_range(&term.src_ports)
        {
            return false;
        }
        let icmp_possible = match (term.icmp_type, term.icmp_code, packet_icmp) {
            (None, None, _) => true,
            (None, Some(_), _) => false,
            (Some(want_type), want_code, Some((got_type, got_code))) => {
                got_type == want_type && want_code.is_none_or(|want| want == got_code)
            }
            (Some(_), _, None) => protocol_unknown || matches!(protocol, PROTO_ICMP | PROTO_ICMPV6),
        };
        icmp_possible
            && (term.ports.is_empty()
                || rule.match_dst_ports.is_empty()
                || port_ranges_intersect(&term.ports, &rule.match_dst_ports))
    })
}

fn has_valid_port_range(ranges: &[(u16, u16)]) -> bool {
    ranges.is_empty() || ranges.iter().any(|(low, high)| low <= high)
}

fn port_ranges_intersect(left: &[(u16, u16)], right: &[(u16, u16)]) -> bool {
    left.iter().any(|(left_low, left_high)| {
        right.iter().any(|(right_low, right_high)| {
            left_low <= left_high
                && right_low <= right_high
                && (*left_low).max(*right_low) <= (*left_high).min(*right_high)
        })
    })
}

#[cfg(test)]
pub(crate) fn parse_source_nat_rules(snaps: &[SourceNATRuleSnapshot]) -> Vec<SourceNatRule> {
    parse_source_nat_rules_with_previous(snaps, None, &NatCounterStore::default(), 0)
}

/// `now_ns` is the caller's MONOTONIC clock, threaded through to the #6765
/// retained-address re-seed (`reseed_retained_from` -> `reserve_flow`, which
/// re-arms a persistent lease's idle expiry on the eviction path). The
/// production call site is `afxdp::forwarding_build`, which has
/// `monotonic_nanos()`; tests that do not exercise the re-seed pass 0.
#[cfg(test)]
pub(crate) fn parse_source_nat_rules_with_previous(
    snaps: &[SourceNATRuleSnapshot],
    previous: Option<&[SourceNatRule]>,
    nat_counters: &NatCounterStore,
    now_ns: u64,
) -> Vec<SourceNatRule> {
    parse_source_nat_rules_inner(
        snaps,
        previous,
        nat_counters,
        &SOURCE_NAT_AGGREGATE_BUDGET,
        now_ns,
        &[],
    )
}

/// #20439: production snapshot entry point that also provides configured
/// `interfaces` so SNAT pool expansion excludes connected-subnet IPv4 network
/// and directed-broadcast edges that `#19253` refuses to proxy-ARP/announce.
pub(crate) fn parse_source_nat_rules_with_previous_and_interfaces(
    snaps: &[SourceNATRuleSnapshot],
    previous: Option<&[SourceNatRule]>,
    nat_counters: &NatCounterStore,
    now_ns: u64,
    interfaces: &[crate::InterfaceSnapshot],
) -> Vec<SourceNatRule> {
    parse_source_nat_rules_inner(
        snaps,
        previous,
        nat_counters,
        &SOURCE_NAT_AGGREGATE_BUDGET,
        now_ns,
        interfaces,
    )
}

/// Test-only entry with an injectable aggregate budget: the production budget
/// (2^33 port slots) cannot be exercised end-to-end in a unit test without
/// materialising ~1 GiB of real bitmaps, so the budget-gate WIRING tests
/// scale the budget down and drive the identical resolve path. The budget
/// VALUES are pinned separately against the Go #5877 constants.
#[cfg(test)]
pub(crate) fn parse_source_nat_rules_with_budget(
    snaps: &[SourceNATRuleSnapshot],
    previous: Option<&[SourceNatRule]>,
    nat_counters: &NatCounterStore,
    budget: &SourceNatAggregateBudget,
) -> Vec<SourceNatRule> {
    parse_source_nat_rules_inner(snaps, previous, nat_counters, budget, 0, &[])
}

fn parse_source_nat_rules_inner(
    snaps: &[SourceNATRuleSnapshot],
    previous: Option<&[SourceNatRule]>,
    nat_counters: &NatCounterStore,
    budget: &SourceNatAggregateBudget,
    now_ns: u64,
    interfaces: &[crate::InterfaceSnapshot],
) -> Vec<SourceNatRule> {
    // Persistent SNAT allocator state is helper-local runtime state. A
    // compatible in-process refresh may reuse the previous allocator below,
    // but a helper cold start passes `None` here and intentionally resets live
    // tuple ownership, persistent leases, and allocator counters instead of
    // replaying unproven translated tuple ownership.
    let mut out = Vec::with_capacity(snaps.len());
    let mut pendings: Vec<Option<PendingPoolAllocator>> = Vec::with_capacity(snaps.len());
    let mut previous_allocators = FxHashMap::<SourceNatPoolAllocatorKey, PortAllocator>::default();
    let mut previous_drain_allocators =
        FxHashMap::<SourceNatPoolAllocatorKey, PortAllocator>::default();
    // #6765: the PARTIAL-OVERLAP index, keyed by pool NAME rather than by the
    // whole address list. `previous_allocators` above is the exact-match reuse
    // path and is unchanged; this one exists to answer a different question —
    // "was there a previous allocator for this same pool whose address list has
    // since changed?" — which the exact key can never answer, because a changed
    // list is precisely what makes it miss.
    //
    // A pool name that resolved to MORE THAN ONE distinct address list in the
    // previous generation is ambiguous, and re-seeding from an arbitrary one of
    // them would carry ownership from a pool the operator may not have meant.
    // Such a name is recorded as ambiguous and re-seeds nothing.
    let mut previous_pools = FxHashMap::<String, Option<PreviousPool>>::default();
    if let Some(prev_rules) = previous {
        for prev in prev_rules {
            // #17877: a failed pool has the never-built default allocator,
            // whose range fields can accidentally match a later healthy
            // configured key. Never index an allocator with no tracking
            // capacity. A genuinely built draining allocator (including a
            // no-translation 0/0 allocator) has positive `max_tracked_flows`
            // and remains eligible for both exact reuse and quarantine drain
            // retention.
            if prev.pool_allocator.snapshot().max_tracked_flows == 0 {
                continue;
            }
            // Normal reuse must match the allocator's ACTUAL range, so a
            // no-translation 0/0 allocator cannot become a healthy PAT match.
            if let Some(key) = prev.previous_drain_allocator_key() {
                previous_allocators
                    .entry(key)
                    .or_insert_with(|| prev.pool_allocator.clone());
            }
            // Quarantine retention follows configured identity instead, to
            // keep live tokens reachable when the rule changes mode while it
            // remains quarantined.
            if let Some(key) = prev.quarantine_drain_allocator_key() {
                previous_drain_allocators
                    .entry(key)
                    .or_insert_with(|| prev.pool_allocator.clone());
            }
            if prev.pool_name.is_empty() || !prev.pool_mode {
                continue;
            }
            let candidate = PreviousPool {
                addresses_v4: prev.pool_addresses_v4.clone(),
                addresses_v6: prev.pool_addresses_v6.clone(),
                allocator: prev.pool_allocator.clone(),
            };
            match previous_pools.get_mut(&prev.pool_name) {
                None => {
                    previous_pools.insert(prev.pool_name.clone(), Some(candidate));
                }
                Some(Some(existing))
                    if existing.addresses_v4 == candidate.addresses_v4
                        && existing.addresses_v6 == candidate.addresses_v6 => {}
                Some(slot) => *slot = None,
            }
        }
    }
    for snap in snaps {
        let timeout_secs = if snap.persistent_nat_inactivity_timeout > 0 {
            snap.persistent_nat_inactivity_timeout
        } else {
            DEFAULT_PERSISTENT_NAT_TIMEOUT_SECS
        };
        let mut rule = SourceNatRule {
            rule_set: snap.rule_set.clone(),
            name: snap.name.clone(),
            from_zone: snap.from_zone.clone(),
            to_zone: snap.to_zone.clone(),
            from_interface: snap.from_interface.clone(),
            to_interface: snap.to_interface.clone(),
            from_routing_instance: snap.from_routing_instance.clone(),
            to_routing_instance: snap.to_routing_instance.clone(),
            interface_mode: snap.interface_mode,
            off: snap.off,
            pool_name: snap.pool_name.clone(),
            pool_mode: !snap.pool_name.is_empty() || !snap.pool_addresses.is_empty(),
            // #3906: `port no-translation` preserves the source port.
            no_translation: snap.pool_no_translation,
            address_persistent: snap.address_persistent,
            persistent_nat: snap.persistent_nat,
            // #2823: prefer the enum string; fall back to the legacy bool.
            persistent_nat_permit: PersistentNatPermit::from_wire(
                &snap.persistent_nat_permit,
                snap.persistent_nat_permit_any_remote_host,
            ),
            persistent_nat_inactivity_timeout_secs: timeout_secs,
            persistent_nat_timeout_ns: (timeout_secs as u64).saturating_mul(NS_PER_SEC),
            // #2218: resolve the per-rule hit counter (None for counter_id 0).
            hit_counter: nat_counters.rule_counter(snap.counter_id),
            ..SourceNatRule::default()
        };
        // #2398: record whether each match set was scoped at all (snapshot list
        // non-empty), independent of how many prefixes parse. These flags drive
        // the fail-closed distinction in `crate::prefix::nets_match`: a rule that WAS scoped
        // but whose configured prefixes ALL fail to parse must match NOTHING,
        // not collapse to match-any (the pre-#2398 fail-open broadening). An
        // unscoped (empty) set keeps "match any" (anti-over-restrict).
        rule.source_constrained = !snap.source_addresses.is_empty();
        rule.destination_constrained = !snap.destination_addresses.is_empty();
        // #9874/#12627: carry the fail-closed poison for an empty authored
        // match or poisoned address-name closure. A marked rule installs but
        // never translates: the match loop drops every in-scope flow (drop +
        // count). Loud on purpose — without this marker an empty/cleared match
        // set would install as an unconstrained catch-all translator.
        rule.lenient_match_dropped = snap.lenient_match_dropped;
        if rule.lenient_match_dropped {
            eprintln!(
                "xpf-dp: source-nat rule {:?} has an empty match or poisoned address-name \
                 closure; matching flows are DROPPED instead of translated (a commit would \
                 reject the empty match, #9874; poisoned name closure, #12627)",
                snap.name,
            );
        }
        // #2398: parse each match prefix as a CIDR, falling back to a bare host
        // IP -> /32 (v4) or /128 (v6). Junos carries source/destination-address
        // verbatim and the Go compiler does NOT normalize it, so a bare host
        // reaches the wire with no `/prefix`; `IpNet::from_str` REQUIRES
        // `addr/prefix` and rejects a bare IP. Without the fallback a bare-host
        // match would skip its only entry, leave the list empty, and (pre-#2398)
        // silently match ANY address — the exact fail-open this fix closes (and
        // the same bare-IP live bug fixed for DNAT in #2394).
        for prefix in &snap.source_addresses {
            parse_match_prefix(
                prefix,
                &mut rule.source_v4,
                &mut rule.source_v6,
                nat_counters,
                &snap.name,
                "source-address",
            );
        }
        for prefix in &snap.destination_addresses {
            parse_match_prefix(
                prefix,
                &mut rule.destination_v4,
                &mut rule.destination_v6,
                nat_counters,
                &snap.name,
                "destination-address",
            );
        }
        // #3429: source-NAT L4 match constraints. `match destination-port`
        // ranges and the pre-expanded `match application` terms. Ranges are kept
        // VERBATIM — including a deliberately impossible `low > high` range,
        // which `port_in_ranges` can never satisfy. The Go builder emits exactly
        // such a range (natNeverMatchPortRange = {1,0}) as a fail-CLOSED sentinel
        // when a port constraint was configured but every value is out of range:
        // dropping it here would empty the list, and an empty list is read as
        // "unconstrained" by `l4_matches` (match any port) — re-opening the
        // fail-open this fix closes (AGY finding on PR #3471). A non-empty list
        // that is purely such sentinels therefore matches NOTHING; an empty list
        // (no constraint configured) leaves the rule unconstrained on that axis.
        for r in &snap.match_destination_ports {
            rule.match_dst_ports.push((r.low, r.high));
        }
        for term in &snap.match_applications {
            let ports = term.ports.iter().map(|r| (r.low, r.high)).collect();
            // #3491: source-port ranges are kept VERBATIM, same as the
            // destination-port ranges above — including a deliberately
            // impossible `low > high` never-match sentinel the Go builder emits
            // when the application configured a source-port that coalesced to
            // nothing. Dropping such a range would empty the list and re-open the
            // source-port over-match.
            let src_ports = term.src_ports.iter().map(|r| (r.low, r.high)).collect();
            rule.match_apps.push(SourceNatAppTerm {
                protocol: term.protocol,
                ports,
                src_ports,
                icmp_type: term.icmp_type,
                icmp_code: term.icmp_code,
            });
        }
        // Parse pool addresses and port range for pool-mode SNAT.
        let mut invalid_pool_address = false;
        let mut seen_pool_v4 = FxHashSet::default();
        let mut seen_pool_v6 = FxHashSet::default();
        for addr_str in &snap.pool_addresses {
            // #3049: a pool entry may be a bare IP, a host CIDR (/32, /128), or
            // a subnet CIDR. A subnet must enumerate the FULL prefix range — the
            // pre-#3049 code stripped the mask and kept only the network host, so
            // a `203.0.113.0/28` pool collapsed to a single address. A single-
            // host prefix still yields exactly one address.
            //
            // #10700: overlapping members (for example `/31` followed by a
            // contained `/32`) must not create duplicate pool positions: each
            // position previously got its own occupancy bitmap and could mint
            // the same reverse `(address, port)` tuple. These sets preserve
            // first-occurrence ordering while making each address one allocator
            // slot and one capacity/alarm denominator.
            if !expand_pool_address(
                addr_str,
                &mut rule.pool_addresses_v4,
                &mut rule.pool_addresses_v6,
                &mut seen_pool_v4,
                &mut seen_pool_v6,
            ) {
                invalid_pool_address = true;
            }
        }
        // #19581: enforce pool `exclude <prefix>`, cross-VRF `routing-instance`
        // table pre-computation, and `PbaConfig` (fail-closed on bad excludes).
        if cgnat::apply_cgnat_pool_snapshot(&mut rule, snap) {
            invalid_pool_address = true;
        }
        // #20439: reconcile SNAT pool membership with #19253 connected-subnet
        // edge proxy-ARP eligibility before building indices and allocators.
        expand::prune_connected_subnet_edges_for_rule(
            &mut rule,
            interfaces,
            snap.deterministic_mode == 1,
        );
        rule.pool_index_v4 = Arc::new(first_index_by_address(&rule.pool_addresses_v4));
        rule.pool_index_v6 = Arc::new(first_index_by_address(&rule.pool_addresses_v6));
        rule.pool_ranges_v4 = pool_address_ranges_v4(&rule.pool_addresses_v4);
        rule.pool_ranges_v6 = pool_address_ranges_v6(&rule.pool_addresses_v6);
        let total_pool = rule.pool_addresses_v4.len() + rule.pool_addresses_v6.len();
        let port_low = if snap.port_low > 0 {
            snap.port_low
        } else {
            1024
        };
        let port_high = if snap.port_high > 0 {
            snap.port_high
        } else {
            65535
        };
        // #6812: carry the configured (snapshot-defaulted) port range on the
        // rule itself — config, not allocator state — so the status view and
        // the allocator key keep reading it even when no allocator is built
        // (failed / over-budget pool).
        rule.pool_port_low = port_low;
        rule.pool_port_high = port_high;
        if snap.pool_unusable {
            rule.pool_failure = Some(source_nat_failure_reason_from_snapshot(
                &snap.pool_unusable_reason,
            ));
        } else if rule.pool_mode && invalid_pool_address {
            rule.pool_failure = Some(SourceNatFailureReason::InvalidPool);
        } else if rule.pool_mode && total_pool == 0 {
            rule.pool_failure = Some(if snap.pool_addresses.is_empty() {
                SourceNatFailureReason::EmptyPool
            } else {
                SourceNatFailureReason::MissingPool
            });
        } else if rule.pool_mode && port_low > port_high {
            rule.pool_failure = Some(SourceNatFailureReason::InvalidPortRange);
        }
        // #4559: deterministic CGNAT (mode 1, IPv4 subscriber). The Go compiler
        // precomputes block_size / blocks_per_ip / host_base / host_count against
        // the SAME defaulted port range this snapshot carries, so block
        // boundaries align. Only mode 1 is wired here; an unknown mode (2 = IPv6
        // subscriber / NAT64, deferred) leaves `deterministic_v4` None so the
        // pool round-robins as before (the commit-time advisory covers the gap).
        // Guard against a degenerate snapshot (blocks_per_ip 0 / block_size 0):
        // treat it as non-deterministic rather than build a pool that fails every
        // allocation.
        if snap.deterministic_mode == 1
            && snap.deterministic_block_size > 0
            && snap.deterministic_blocks_per_ip > 0
            && snap.deterministic_host_count > 0
            && !rule.pool_addresses_v4.is_empty()
            && rule.pool_failure.is_none()
        {
            rule.deterministic_v4 = Some(DeterministicV4 {
                block_size: snap.deterministic_block_size,
                blocks_per_ip: snap.deterministic_blocks_per_ip,
                host_base: snap.deterministic_host_base,
                host_count: snap.deterministic_host_count,
            });
        }
        // #6812: allocator construction is DEFERRED to `resolve_pool_allocators`
        // (reuse-before-build, nothing for a failed pool, aggregate budget
        // enforced). The parse loop only records the deferred inputs for rules
        // that pass the `allocator_key()` gate — a failed or pool-less rule
        // keeps the empty default allocator and never builds a bitmap.
        // #9874: a poisoned rule builds nothing either — the match loop drops
        // every flow it matches before reaching any allocator, so a pending
        // here would spend bitmap memory and #6812 budget on a rule that can
        // never mint (and could push a healthy pool over budget).
        pendings.push(
            (rule.pool_mode
                && total_pool > 0
                && rule.pool_failure.is_none()
                && !rule.lenient_match_dropped)
                .then_some(PendingPoolAllocator {
                    port_low,
                    port_high,
                    total_pool,
                    // Provisional: true only if this rule is no-translation.
                    // Downgraded below when a PAT sibling shares the key.
                    no_translation: snap.pool_no_translation,
                }),
        );
        out.push(rule);
    }
    // #16840: a pending stays pure no-translation only when EVERY rule that
    // will resolve under the same configured-range key is no-translation.
    // A PAT sibling downgrades the whole group to the port-bearing key /
    // bitmap / charge, preserving the #10190 shared allocator.
    {
        let mut groups: FxHashMap<SourceNatPoolAllocatorKey, bool> = FxHashMap::default();
        for (rule, pending) in out.iter().zip(pendings.iter()) {
            let Some(p) = pending else { continue };
            let key = rule.allocator_key_for(p.port_low, p.port_high);
            let entry = groups.entry(key).or_insert(true);
            *entry = *entry && p.no_translation;
        }
        for (rule, pending) in out.iter_mut().zip(pendings.iter_mut()) {
            let Some(p) = pending.as_mut() else { continue };
            if !p.no_translation {
                continue;
            }
            let key = rule.allocator_key_for(p.port_low, p.port_high);
            if groups.get(&key) == Some(&false) {
                p.no_translation = false;
            }
        }
    }
    resolve_pool_allocators(
        &mut out,
        &pendings,
        &previous_allocators,
        &previous_drain_allocators,
        &previous_pools,
        budget,
        now_ns,
    );
    out
}

#[expect(dead_code, reason = "#17195: dead in every build checked (release and --tests stripped probes in docs/log/17195.md); retained deliberately, so expect fires if a caller appears and the item should then lose this attribute instead of regaining allow(dead_code)")]
fn source_nat_runtime_compatible(new_rule: &SourceNatRule, old_rule: &SourceNatRule) -> bool {
    new_rule.name == old_rule.name
        && new_rule.pool_name == old_rule.pool_name
        && new_rule.pool_mode == old_rule.pool_mode
        && new_rule.no_translation == old_rule.no_translation
        && new_rule.pool_failure == old_rule.pool_failure
        && new_rule.address_persistent == old_rule.address_persistent
        && new_rule.persistent_nat == old_rule.persistent_nat
        && new_rule.persistent_nat_permit == old_rule.persistent_nat_permit
        && new_rule.persistent_nat_inactivity_timeout_secs
            == old_rule.persistent_nat_inactivity_timeout_secs
        && new_rule.pool_addresses_v4 == old_rule.pool_addresses_v4
        && new_rule.pool_addresses_v6 == old_rule.pool_addresses_v6
        && new_rule.pool_port_low == old_rule.pool_port_low
        && new_rule.pool_port_high == old_rule.pool_port_high
}

/// #2398: parse one match prefix into the family-appropriate prefix vec. A CIDR
/// (`10.0.0.0/24`) is parsed directly; a bare host IP (`10.0.0.5`) — which
/// `IpNet::from_str` rejects — falls back to a /32 (v4) or /128 (v6). A prefix
/// that parses as neither is dropped (it narrows the match rather than widening
/// it); the `*_constrained` flag, set from the snapshot list being non-empty,
/// makes an all-malformed set fail closed in `crate::prefix::nets_match` (with explicit `except == false`).
fn parse_match_prefix(
    prefix: &str,
    v4: &mut Vec<PrefixV4>,
    v6: &mut Vec<PrefixV6>,
    nat_counters: &NatCounterStore,
    rule_name: &str,
    axis: &str,
) {
    // #7481: normalize the prefix-length spelling before any parser sees it.
    // `ipnet` accepts `2001:db8::/064` but refuses `10.0.0.0/024` — it
    // disagrees with itself across families — and the Go gate accepts both,
    // so `/024` committed clean and was then DROPPED here, leaving a rule that
    // matched nothing. Normalizing makes every end answer the same way.
    let normalized = crate::nat::normalize_nat_prefix_len(prefix);
    let prefix: &str = &normalized;
    match prefix.parse::<IpNet>() {
        Ok(IpNet::V4(net)) => v4.push(PrefixV4::from_net(net)),
        Ok(IpNet::V6(net)) => v6.push(PrefixV6::from_net(net)),
        Err(_) => match prefix.parse::<IpAddr>() {
            Ok(IpAddr::V4(addr)) => {
                if let Ok(net) = Ipv4Net::new(addr, 32) {
                    v4.push(PrefixV4::from_net(net));
                }
            }
            Ok(IpAddr::V6(addr)) => {
                if let Ok(net) = Ipv6Net::new(addr, 128) {
                    v6.push(PrefixV6::from_net(net));
                }
            }
            // #4718: a prefix that parses as neither a CIDR nor a bare host IP
            // is dropped from the match set. The `*_constrained` flag keeps this
            // fail-closed (an all-malformed set matches NOTHING, never the
            // pre-#2398 fail-open collapse to match-any), but the drop was
            // SILENT — surface it loudly + count it so an operator sees the
            // configured match prefix that never reached the dataplane.
            Err(_) => nat_counters.record_source_parse_error(&format!(
                "source-NAT rule {rule_name:?}: unparseable {axis} match prefix {prefix:?}"
            )),
        },
    }
}

/// #3429: is `port` within any inclusive (low, high) range in `ranges`?
fn port_in_ranges(port: u16, ranges: &[(u16, u16)]) -> bool {
    ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi)
}
