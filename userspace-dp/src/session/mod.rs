use crate::afxdp::{ForwardingDisposition, ForwardingResolution};
use crate::nat::NatDecision;
use crate::nat64::Nat64ReverseInfo;
use rustc_hash::{FxHashMap, FxHashSet};
use crate::hot_hash_seed::HotPathSeededState;
use smallvec::SmallVec;
use std::collections::{BTreeSet, HashMap};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

/// #12603: attacker-keyed session indices use the keyed hash keyed by the
/// per-process seed. FxHasher's seed is additive, so key-pair deltas are
/// seed-independent and v6 address words permit fixed collision families.
/// A keyed hash builder with an explicit per-process seed preserves
/// stable bucket placement locally while preventing offline collisions.
type SeededKeyMap<V> = HashMap<SessionKey, V, HotPathSeededState>;
/// #10985: per-(ingress-zone, IP) session-limit counter map. Thresholds are
/// per-zone (`screen_profiles[zone]`), so the counts must be too — an IP-keyed
/// map lets sessions from other zones consume this zone's allowance
/// (cross-zone false drops). Mirrors the scan/sweep `ScanKey = (u32, IpAddr)`.
type SeededZoneIpMap<V> = HashMap<(u32, IpAddr), V, HotPathSeededState>;

/// #4399/#4438: the 1:N bucket type shared by ALL THREE NAT session lookup
/// indexes — `nat_reverse_index`, `forward_wire_index`, and
/// `reverse_translated_index`. Each is a multimap because NAT can be
/// non-bijective: one reverse / forward-wire / translated key legitimately maps
/// to more than one session under interface-mode SNAT with no port translation,
/// DNAT-to-shared-backend, NAT64, or non-bijective static NAT — the latent
/// #1758 collision (pool-mode SNAT is bijective, so its buckets stay length 1).
/// Inline capacity 2 keeps the common non-colliding case — one handle per key,
/// which most deployments never exceed — ZERO-alloc, and absorbs the typical
/// 2-way collision without spilling to the heap. Two inline `u32` slots cost
/// the same as one: the heap variant `(ptr, cap)` dominates the SmallVec union
/// size, so N=2 is free relative to N=1. Before #4399/#4438 each index was a
/// single-value `SeededKeyMap<u32>`: a colliding install DISPLACED the earlier
/// handle, so the displaced session's traffic was mis-delivered (a session
/// hijack) or (once the later session closed) dropped.
type NatIndexBucket = SmallVec<[u32; 2]>;
type SeededReverseIndex = HashMap<SessionKey, NatIndexBucket, HotPathSeededState>;
type SeededForwardWireIndex = HashMap<SessionKey, NatIndexBucket, HotPathSeededState>;
type SeededReverseTranslatedIndex = HashMap<SessionKey, NatIndexBucket, HotPathSeededState>;
/// #15087 (A62-01): the L3 reverse index maps one (family, src, dst) identity
/// to MANY forward sessions — interface/pool SNAT collapses every session to
/// one destination onto the same reversed (server, SNAT address) pair, and
/// ports/protocol are erased by construction (a non-first fragment has no
/// L4 header to key on). A linear `SmallVec` bucket therefore made insert
/// (`contains`), removal (`retain`), and every live fragment probe O(bucket)
/// — O(N) per op in the live same-destination session count. This aggregate
/// keeps the same outer key but stores hashed membership plus sparse
/// per-protocol live-candidate counts, so insert/remove are O(1) amortized
/// and a probe decides from counts alone (see
/// `reverse_nat_fragment_requires_translation`).
type SeededL3ReverseIndex = HashMap<L3ReverseKey, L3ReverseBucket, HotPathSeededState>;

/// #15087: one L3 address identity's forward-session membership.
///
/// `handles` is the hashed membership set (seeded with the same keyed
/// hasher as the outer index: handles are internal slab slots, but the SET
/// SIZE is attacker-influenced via session count, so placement stays keyed).
/// #16435: `protocol_counts` is the SPARSE set of `(protocol, count)` pairs
/// for protocols with at least one live member — real buckets carry 1-3
/// protocols, so the two inline slots cover the common case with no heap
/// allocation and no 1 KiB zero-fill per distinct identity (the pre-#16435
/// `[u32; 256]` array cost 1104 B per index slot). 255 is a real
/// IANA-reserved value here, never a stored session protocol — sessions
/// carry real protocols only, and the shim's 255 probe sentinel is matched
/// via `total()`, never by storing 255.
///
/// INVARIANT: `protocol_counts` holds exactly one `(p, n)` pair with
/// `n > 0` for each protocol `p` carried by `n` members of `handles`
/// (i.e. the multiset of `l3_reverse_key_for_forward(member).protocol`
/// over `handles`, with zero-count pairs removed), maintained at the
/// same insert/remove sites that mutate `handles`. Counts are only
/// as trustworthy as the slab record's CURRENT nat decision; the probe
/// re-derives each member's decision and cross-checks (see lookup.rs), so
/// a stale count can at worst cost a bounded scan, never a wrong verdict.
struct L3ReverseBucket {
    handles: std::collections::HashSet<u32, HotPathSeededState>,
    protocol_counts: SmallVec<[(u8, u32); 2]>,
}

impl L3ReverseBucket {
    fn new(hasher: HotPathSeededState) -> Self {
        Self {
            handles: std::collections::HashSet::with_hasher(hasher),
            protocol_counts: SmallVec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    #[cfg(debug_assertions)]
    fn contains(&self, handle: u32) -> bool {
        self.handles.contains(&handle)
    }

    /// Insert `handle` under its real reverse `protocol`. Returns true when
    /// the handle was newly added (false = idempotent re-assert, #1753).
    fn insert(&mut self, handle: u32, protocol: u8) -> bool {
        if !self.handles.insert(handle) {
            return false;
        }
        if let Some((_, count)) = self
            .protocol_counts
            .iter_mut()
            .find(|(p, _)| *p == protocol)
        {
            *count = count.saturating_add(1);
        } else {
            self.protocol_counts.push((protocol, 1));
        }
        true
    }

    /// Remove `handle` previously inserted under `protocol`. Returns true
    /// when the handle was present.
    fn remove(&mut self, handle: u32, protocol: u8) -> bool {
        if !self.handles.remove(&handle) {
            return false;
        }
        if let Some(pos) = self
            .protocol_counts
            .iter()
            .position(|(p, _)| *p == protocol)
        {
            self.protocol_counts[pos].1 = self.protocol_counts[pos].1.saturating_sub(1);
            if self.protocol_counts[pos].1 == 0 {
                self.protocol_counts.swap_remove(pos);
            }
        }
        true
    }

    /// Members carrying real protocol `protocol` (exact probes).
    fn count_for(&self, protocol: u8) -> u32 {
        self.protocol_counts
            .iter()
            .find(|(p, _)| *p == protocol)
            .map(|(_, count)| *count)
            .unwrap_or(0)
    }

    /// All members, any real protocol (255-sentinel probes).
    fn total(&self) -> u32 {
        self.handles.len() as u32
    }
}
/// S9.4 bounds the combined native/IPsec reply-alias population per tuple.
pub(crate) const IPSEC_INNER_ALIAS_BUCKET_BOUND: usize = 8;
/// The alias index stores only tunnel-scoped forward candidates. Native
/// candidates already live in `nat_reverse_index` and are merged at lookup.
type SeededReplyAliasIndex = HashMap<SessionKey, NatIndexBucket, HotPathSeededState>;

pub(crate) fn normalized_reply_alias_key(key: &SessionKey) -> SessionKey {
    SessionKey {
        discriminator: TunnelDiscriminator::None,
        routing_domain: 0,
        ..key.clone()
    }
}

pub(crate) fn ipsec_reply_alias_keys(
    key: &SessionKey,
    nat: NatDecision,
) -> SmallVec<[SessionKey; 2]> {
    let mut aliases = SmallVec::new();
    aliases.push(normalized_reply_alias_key(&reverse_wire_key(key, nat)));
    let canonical = normalized_reply_alias_key(&reverse_canonical_key(key, nat));
    if canonical != aliases[0] {
        aliases.push(canonical);
    }
    aliases
}
/// The slab scan order for a bare tuple is ascending handle order. Keep the
/// common one-session case allocation-free; only true scope collisions need a
/// tree so lookup and removal stay logarithmically bounded.
enum BareTupleHandleBucket {
    One(u32),
    Many(BTreeSet<u32>),
}

impl BareTupleHandleBucket {
    fn insert(&mut self, handle: u32) {
        let replacement = match self {
            Self::One(existing) if *existing == handle => return,
            Self::One(existing) => {
                let mut handles = BTreeSet::new();
                handles.insert(*existing);
                handles.insert(handle);
                Some(Self::Many(handles))
            }
            Self::Many(handles) => {
                handles.insert(handle);
                None
            }
        };
        if let Some(replacement) = replacement {
            *self = replacement;
        }
    }

    /// Remove this handle. Returns true when the outer tuple key is empty.
    fn remove(&mut self, handle: u32) -> bool {
        let (empty, collapse_to) = match self {
            Self::One(existing) => return *existing == handle,
            Self::Many(handles) => {
                if !handles.remove(&handle) {
                    return false;
                }
                (
                    handles.is_empty(),
                    (handles.len() == 1).then(|| *handles.first().expect("one handle remains")),
                )
            }
        };
        if let Some(only) = collapse_to {
            *self = Self::One(only);
        }
        empty
    }

    fn first(&self) -> Option<u32> {
        match self {
            Self::One(handle) => Some(*handle),
            Self::Many(handles) => handles.first().copied(),
        }
    }

    #[cfg(debug_assertions)]
    fn contains(&self, handle: u32) -> bool {
        match self {
            Self::One(existing) => *existing == handle,
            Self::Many(handles) => handles.contains(&handle),
        }
    }
}

type SeededBareTupleIndex = HashMap<BareSessionTuple, BareTupleHandleBucket, HotPathSeededState>;

// #1047 P2: SessionKey and the key-transform helpers (forward_wire_key,
// translated_session_key, reverse_canonical_key, reverse_wire_key,
// reply_matches_forward_session) live in session/key.rs. Re-exporting
// at pub(crate) keeps the existing crate::session::* surface intact.
mod discriminator;
mod key;
mod pmech_directory;
// #18562: node-wide read-only view of live #7770 punt seeds (embedded-ICMP
// matcher only); maintained at this table's insert/remove choke points.
mod punt_seed_directory;
// #19046: per-incarnation live packet-admission clocks for the #19063 restore
// close fence, maintained under `shared_sessions` and cached per slab handle.
mod live_served;
pub(crate) use live_served::{LiveServedRegistry, LiveServedSlot};
#[cfg(test)]
pub(crate) use live_served::LIVE_SERVED_THROTTLE_NS;
// #19318: single-writer per-worker atomic sibling counter registry for exact
// cross-worker RT_FLOW SESSION_CLOSE volume and TCP-flag harvest.
mod sibling_counters;
pub(crate) use sibling_counters::{SessionCounterRegistry, SiblingCounterSnapshot};
#[cfg(test)]
pub(crate) use sibling_counters::worker_counter_slot_layout_for_test;
pub(crate) mod pptp;
pub(crate) mod pptp_control;
pub(crate) mod pptp_liveness;
// #7188: `WireDiscriminator` is exported alongside the class enum because the
// HA session-sync receiver has to distinguish "the peer stated a class" from
// "the peer could not state one" — two answers a plain `TunnelDiscriminator`
// cannot carry.
pub(crate) use discriminator::{TunnelDiscriminator, WireDiscriminator};
// #7239: the routing domain's HA-wire encoding. Reserved-zero, three-state
// decode — #7188's shape, for #7188's reason.
mod routing_domain_wire;
pub(crate) use key::*;
pub(crate) use pmech_directory::*;
pub(crate) use punt_seed_directory::{
    PuntSeedDirectory, PuntSeedRow, PUNT_SEED_DIRECTORY_CONTENDED_TOTAL,
    PUNT_SEED_DIRECTORY_FULL_TOTAL,
};
#[cfg(test)]
pub(crate) use punt_seed_directory::PUNT_SEED_ROW_TTL_NS;
pub(crate) use routing_domain_wire::{
    AMBIGUOUS_FABRIC_DOMAIN_BASE, QUARANTINED_ROUTING_DOMAIN,
    // #9546: named at the crate level so the conntrack mirror states absence
    // with the codec's own constant rather than a bare literal.
    WIRE_ABSENT as ROUTING_DOMAIN_WIRE_ABSENT,
    WireRoutingDomain,
    install_table_identity, is_quarantined_routing_domain, routing_domain_from_wire,
    routing_domain_to_wire,
};
mod entry;
pub(crate) use entry::*;
mod ctx;
pub(crate) use ctx::*;

/// A forward worker row considered by the bounded node-evidence slice.
/// Shared-map evidence is filled in one batch after local evidence is
/// captured, so the worker acquires the shared-map pair once per slice.
pub(crate) struct NodeServedForwardCandidate {
    pub(crate) key: SessionKey,
    pub(crate) nat: NatDecision,
    pub(crate) local: NodeServedEvidence,
    pub(crate) shared: NodeServedEvidence,
    pub(crate) needs_shared: bool,
}
// #6949: the HA-carried policy attribution (policy_id, counter idx, app
// timeout, NAT64 pool source) derived ONCE for BOTH session-delta producers —
// the binary open frame and the JSON RPC-fallback delta.
mod sync_attribution;
pub(crate) use sync_attribution::*;
mod wheel;
use wheel::SessionWheel;

pub(crate) const SESSION_GC_INTERVAL_NS: u64 = 1_000_000_000;
/// #18742: default shared-evidence cadence bound at the default per-worker
/// session cap and its 2x HA-import population (12.8 s, rounded up). Production
/// expiry contexts compute the bound from their actual session-table slab so
/// larger imported populations cannot age out a live replica before restamping.
pub(crate) const NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS: u64 = 13_000_000_000;
/// #10591: test-only names for the production cadence constants. The window
/// harness must derive its MAX values from the same values that gate the real
/// worker sweep and advance the real timer wheel; a copied literal can make a
/// cadence drift silently green.
#[cfg(test)]
pub(crate) const SESSION_GC_INTERVAL_NS_FOR_TEST: u64 = SESSION_GC_INTERVAL_NS;
#[cfg(test)]
pub(crate) const WHEEL_TICK_NS_FOR_TEST: u64 = wheel::WHEEL_TICK_NS;
#[cfg(test)]
pub(crate) const HELD_RECHECK_HORIZON_NS_FOR_TEST: u64 = expire::HELD_RECHECK_HORIZON_NS;
#[cfg(test)]
pub(crate) const WHEEL_BUCKETS_FOR_TEST: usize = wheel::WHEEL_BUCKETS;
pub(crate) const DEFAULT_MAX_SESSIONS: usize = 131072;
/// #18687: the replicated node's per-table LOCAL admission ceiling, in entries.
///
/// Worker session tables are full replicas: locally-created sessions fan out
/// to every worker, and each table's local install cap counts those rows.
/// Therefore the node has one `DEFAULT_MAX_SESSIONS` local-admission ceiling,
/// never `worker_count * DEFAULT_MAX_SESSIONS`. This is not a hard cap on total
/// table occupancy because the sync-family `upsert_synced_with_origin` path is
/// intentionally uncapped. The coordinator's shared-map bound separately
/// allows N local rows plus 2N peer forward/reverse rows (3N total).
pub(crate) const REPLICATED_NODE_SESSION_CEILING: usize = DEFAULT_MAX_SESSIONS;

/// Default per-worker concurrent sessions per source IP and ingress zone.
/// A positive `limit-session source-ip-based` value overrides this ceiling.
pub(crate) const DEFAULT_MAX_SESSIONS_PER_SOURCE: u32 = 4096;
/// #9856: one page of deferred terminal removals per worker. Overflow is
/// counted and makes the active export fail closed rather than growing an
/// unbounded `ExpiredSession` queue.
pub(crate) const MAX_TOMBSTONES_FOR_EXPORT: usize = 8192;
/// #15127 (A93-02): Junos `tcp-session established-timeout` default — an
/// established TCP session with no configured established-timeout and no
/// per-application inactivity-timeout idles out after 1800 s. The old
/// 300 s fallback silently reaped idle SSH/DB/LDAP/SMB sessions at 5 min.
const DEFAULT_TCP_SESSION_TIMEOUT_NS: u64 = 1_800_000_000_000;
/// #3152: short half-open / opening timeout for a TCP session whose
/// three-way handshake has not completed. A session created by a bare SYN
/// (SYN set, ACK clear) starts in the OPENING state and is held only for
/// this window; it is promoted to the full `tcp_established_ns` idle window
/// once the handshake completes (the first ACK-bearing segment after the
/// SYN — the SYN-ACK on the reverse half and the handshake-completing ACK
/// on the forward half). Without this, a bare SYN landed on the full 300 s
/// established timeout, so a low-rate SYN flood (SYN with no follow-up ACK)
/// could pin half-open entries in the bounded `max_sessions` table far
/// longer than a legitimate incomplete handshake needs and eventually deny
/// new flows. 20 s matches the Junos `tcp-initial-timeout` default. This
/// is the SYN-flood/half-open sibling of the #3046 RST-reap window.
pub(crate) const DEFAULT_TCP_OPENING_TIMEOUT_NS: u64 = 20_000_000_000;
const TCP_CLOSING_TIMEOUT_NS: u64 = 30_000_000_000;
/// #3046: a session torn down by RST is reaped far faster than a graceful
/// FIN close. A RST abruptly aborts the socket — there is no half-closed /
/// delayed-ACK / retransmit window to keep state alive for, so holding the
/// entry for the full 30s `TCP_CLOSING_TIMEOUT_NS` only lets a reset-flood (or
/// any high-churn reset workload) saturate the session table with dead
/// connections and delay port reuse. 2s matches the "reap RST quickly"
/// posture of Junos and is well under Linux conntrack's CLOSE timeout while
/// still tolerating a stray reordered segment after the RST.
const TCP_RST_TIMEOUT_NS: u64 = 2_000_000_000;
#[cfg(test)]
pub(crate) const TCP_RST_TIMEOUT_NS_FOR_TEST: u64 = TCP_RST_TIMEOUT_NS;
#[cfg(test)]
thread_local! {
    /// #18520 test instrument: `served_here` stores made by packet hits on
    /// this thread. A hit stores only when the bit is clear, so a row is
    /// written once, not per packet.
    pub(crate) static SERVED_HERE_STORES_FOR_TEST: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}
const DEFAULT_UDP_SESSION_TIMEOUT_NS: u64 = 60_000_000_000;
const DEFAULT_ICMP_SESSION_TIMEOUT_NS: u64 = 60_000_000_000;
/// #16486: Junos protocol-based default timeout table (Security 10.2,
/// "Understanding Policy Application Timeout Configuration and Lookup",
/// Table 13, minutes): TCP 30, UDP 1, ICMP 1, OSPF 1, Other 30. OSPF (89)
/// therefore idles out after 60 s, and every other protocol without a
/// TCP/UDP/ICMP/OSPF arm (GRE 47, ESP 50, AH 51, SCTP 132, 6in4 41, ...)
/// after 1800 s — the last fallback after a configured application
/// `inactivity-timeout` and any predefined-application default. The old
/// 30 s value reaped such sessions 60x early (e.g. inbound ESP on an idle
/// non-NAT-T IPsec passthrough tunnel was policy-denied until the inside
/// peer sent again).
const OTHER_SESSION_TIMEOUT_NS: u64 = 1_800_000_000_000;
const OSPF_SESSION_TIMEOUT_NS: u64 = 60_000_000_000;

/// #2220: flow-cache keepalive divisor. A cache-served session is
/// re-stamped once its idle time reaches `expires_after_ns /
/// SESSION_KEEPALIVE_DIVISOR` (a quarter of its own timeout). An
/// actively-forwarding flow is therefore re-stamped each time its idle
/// time crosses `expires_after_ns / N`, so its age stays ~`T/N` in
/// steady state and it is NEVER reaped while its inter-packet gaps stay
/// below the full timeout `T` — independent of co-resident flow rates.
/// Four leaves three full refresh windows of
/// slack before natural expiry — far enough from the edge that ordinary
/// GC jitter (1 s `SESSION_GC_INTERVAL_NS`) never reaps an active flow,
/// yet large enough that the steady-state refresh only writes/re-buckets
/// a few times per timeout window rather than per packet.
const SESSION_KEEPALIVE_DIVISOR: u64 = 4;

/// #2120: stale-synced ceiling multiplier. A peer-synced session HELD
/// by the standby retention gate is reaped once it has been held longer
/// than `min(STALE_SYNCED_CEILING_MULT × expires_after_ns,
/// STALE_SYNCED_CEILING_ABS_NS)`. RELATIVE because configured timeouts
/// can reach `MaxDurationSeconds`, so a fixed ceiling would reap a live
/// long-timeout session on the standby before failover. Multiplier ≈ 3
/// gives the primary several full idle windows to deliver its Close
/// delta (or the journal/reconnect path to reconcile) before the
/// standby reaps on its own.
pub(crate) const STALE_SYNCED_CEILING_MULT: u64 = 3;

/// #2120: stale-synced ceiling absolute cap (≈7 days). Bounds the
/// pathological long-`inactivity-timeout` config (a 30-day-timeout flow
/// would otherwise allow a leaked held entry to be pinned for 90 days at
/// MULT×). 7 days is generously ≥ the largest realistic standby idle
/// window a legitimate failover could need, so the cap reaps only leaked
/// standby state, never a live local flow (a held entry is by definition
/// NOT forwarding on this node). See plan §4.4 / §6.5.
pub(crate) const STALE_SYNCED_CEILING_ABS_NS: u64 = 7 * 24 * 60 * 60 * 1_000_000_000;

/// Per-call statistics for `expire_stale_entries` pop work, used by
/// the timer-wheel unit tests to assert K-bounds and entry
/// classification under specific synthetic workloads. Fields are
/// accumulated from ordinary-wheel buckets, including held rechecks.
#[derive(Default, Debug, Clone, Copy)]
pub(crate) struct WheelPopStats {
    /// Total `WheelEntry`s scanned (popped from a bucket and classified)
    /// during the call.
    pub(crate) scanned: usize,
    /// Entries dropped because the canonical key is no longer in
    /// `sessions` (already removed by another path).
    pub(crate) dropped_gone: usize,
    /// Entries dropped because `wheel_tick != scheduled_tick` (a
    /// fresher entry has superseded this one).
    pub(crate) dropped_stale: usize,
    /// Entries that actually expired and were removed.
    pub(crate) expired: usize,
    /// Entries that were re-bucketed (kept on the wheel rather than
    /// removed). Covers the long-timeout / not-yet-expired Case-4 entries
    /// AND, since #2120, idle-crossed entries kept alive by the standby
    /// gate (HOLD and SELF-HEAL both re-bucket). Telemetry/tests must not
    /// read this as "long-timeout only".
    pub(crate) re_bucketed: usize,
    /// #2120: peer-synced (or whole-node-standby `owner_rg_id==0`)
    /// entries that crossed their idle timeout but were HELD instead of
    /// expired because this node does not currently forward their RG.
    /// Restores the dead Go-GC `IsLocalPrimary` retention contract into
    /// the userspace wheel — without it the standby silently reaps
    /// long-lived synced sessions and breaks them on failover (#131
    /// reintroduced by the eBPF→userspace migration).
    pub(crate) held_standby: usize,
    /// #2120: HELD entries reaped anyway because they have been held
    /// past the stale-synced ceiling (`min(MULT × timeout, ABS_CAP)`
    /// measured from `first_held_ns`). Bounds the lost-primary-delete
    /// leak — a held entry whose Close delta and journal entry were both
    /// lost cannot be pinned forever.
    pub(crate) reaped_stale_synced: usize,
    /// #2120: HELD entries re-stamped (kept alive with a fresh
    /// `last_seen_ns`) because this node has STARTED forwarding their RG
    /// but the entry's recorded epoch predates the activation — the
    /// edge-triggered self-heal that closes the promotion command-apply
    /// race (RefreshOwnerRGS may not have landed yet).
    pub(crate) healed_on_promote: usize,
    /// #2120: peer-synced `owner_rg_id==0` entries AGED on an
    /// otherwise-active node (one RG active, the entry belongs to a
    /// standby RG path). This is the known active/active under-retention
    /// residual (plan §4.4 / A2#4); counted so it is OBSERVABLE in the
    /// field rather than a silent drop.
    pub(crate) aged_owner_rg_zero_active_node: usize,
    /// #4380: idle-crossed entries KEPT ALIVE because their forward↔reverse
    /// companion is still within its idle window — Junos single-session
    /// semantics (a session's idle time is measured from the last activity
    /// in EITHER direction, so a flow active on only one direction must not
    /// reap its quiet half). Re-stamped from the companion and re-bucketed
    /// instead of removed; counted so the asymmetric-flow retention is
    /// observable rather than a silent divergence from the raw wheel.
    pub(crate) kept_alive_by_companion: usize,
    /// #18780: hints popped from the cursor's bucket and pushed back because
    /// they are scheduled for a later absolute tick (a long-timeout hint at
    /// cursor+256, or a catch-up visit). Each one spends one
    /// `EXPIRY_PASS_MAX_POPS` pop exactly like a `scanned` hint, so per call
    /// `scanned + rotated_future <= EXPIRY_PASS_MAX_POPS`.
    pub(crate) rotated_future: usize,
    /// #18780: calls that stopped at `EXPIRY_PASS_MAX_REAPS` /
    /// `EXPIRY_PASS_MAX_POPS` with due work left (the next call is a
    /// continuation). A call cuts at most once.
    pub(crate) budget_cuts: usize,
    /// #18780 (R7 F1) / #19037: idle-crossed companions of rows this call
    /// reaped, visited out of wheel order (at a budget cut or at pass end for
    /// straddling-tick pairs whose companion deadline already passed in
    /// `now_tick`). Passes and cuts are pair-atomic: without this, the reaped
    /// reverse half of a locally authored pair could resolve through its
    /// still-published shared copy until a later call reaped (and Closed) its
    /// forward.
    pub(crate) pair_completions: usize,
}

impl WheelPopStats {
    pub(crate) fn accumulate(&mut self, other: Self) {
        self.scanned = self.scanned.saturating_add(other.scanned);
        self.dropped_gone = self.dropped_gone.saturating_add(other.dropped_gone);
        self.dropped_stale = self.dropped_stale.saturating_add(other.dropped_stale);
        self.expired = self.expired.saturating_add(other.expired);
        self.re_bucketed = self.re_bucketed.saturating_add(other.re_bucketed);
        self.held_standby = self.held_standby.saturating_add(other.held_standby);
        self.reaped_stale_synced = self
            .reaped_stale_synced
            .saturating_add(other.reaped_stale_synced);
        self.healed_on_promote = self
            .healed_on_promote
            .saturating_add(other.healed_on_promote);
        self.aged_owner_rg_zero_active_node = self
            .aged_owner_rg_zero_active_node
            .saturating_add(other.aged_owner_rg_zero_active_node);
        self.kept_alive_by_companion = self
            .kept_alive_by_companion
            .saturating_add(other.kept_alive_by_companion);
        self.rotated_future = self.rotated_future.saturating_add(other.rotated_future);
        self.budget_cuts = self.budget_cuts.saturating_add(other.budget_cuts);
        self.pair_completions = self.pair_completions.saturating_add(other.pair_completions);
    }
}

/// #2441: largest configured session timeout (in seconds) that survives the
/// seconds→nanoseconds conversion without overflowing `u64`. This MUST stay in
/// lockstep with the Go commit-time gate `config.MaxDurationSeconds`
/// (`math.MaxInt64 / 1e9 = 9_223_372_036`, schema_validators.go) and the
/// build-time coercion `coerceWireSessionTimeout` (pkg/dataplane/userspace/
/// flow.go). The Go side is the operator-facing reject; this const is the
/// runtime saturation backstop so an out-of-band snapshot or a future caller
/// that bypasses the Go gate can NEVER wrap `secs * 1_000_000_000`.
///
/// `i64::MAX / 1_000_000_000`. Bound to the i64 (not u64) ceiling on purpose:
/// the wire field originates as a Go int64, and matching the Go bound exactly
/// means a value the Go gate accepts is one this boundary leaves unchanged, and
/// a value the Go gate would reject is one this boundary saturates rather than
/// wraps.
pub(crate) const MAX_SESSION_TIMEOUT_SECS: u64 = (i64::MAX / 1_000_000_000) as u64;

/// Maximum representable session timeout in nanoseconds — the saturation
/// ceiling for `from_seconds`. `MAX_SESSION_TIMEOUT_SECS * 1_000_000_000`
/// fits in `u64` by construction.
pub(crate) const MAX_SESSION_TIMEOUT_NS: u64 = MAX_SESSION_TIMEOUT_SECS * 1_000_000_000;

const _: () = assert!(
    MAX_SESSION_TIMEOUT_SECS
        .checked_mul(1_000_000_000)
        .is_some(),
    "MAX_SESSION_TIMEOUT_SECS * 1e9 must not overflow u64"
);

/// Convert a configured timeout in seconds to nanoseconds, SATURATING at
/// `MAX_SESSION_TIMEOUT_NS` instead of wrapping (#2441). A snapshot boundary
/// must never panic and must never silently shrink a huge timeout into a tiny
/// one (the wrap bug). Saturating fails toward a longer-lived session, the
/// opposite of premature expiry.
#[inline]
pub(crate) fn secs_to_ns_saturating(secs: u64) -> u64 {
    secs.checked_mul(1_000_000_000)
        .unwrap_or(MAX_SESSION_TIMEOUT_NS)
        .min(MAX_SESSION_TIMEOUT_NS)
}

/// #3714: upper bound (in SECONDS) on a per-application inactivity timeout,
/// mirroring the Go commit-time gate `appTimeoutMax = 86400`
/// (`pkg/config/compiler_applications.go`). Go rejects a custom
/// `set applications application <a> inactivity-timeout <n>` with `n > 86400`
/// at commit, so a well-formed snapshot never carries a larger value; this
/// const is the runtime backstop that clamps a corrupt / mixed-version wire
/// value (config-snapshot `PolicyApplicationSnapshot.inactivity_timeout` OR the
/// HA `SessionSyncRequest.inactivity_timeout`) so a bogus `4294967295` cannot
/// stamp an effectively never-expiring idle timeout — diverging session GC from
/// the commit-time contract. This is the per-application analogue of the
/// `MAX_SESSION_TIMEOUT_SECS` overflow backstop above: the Go side is the
/// operator-facing reject, this bound is the dataplane's clamp. Keep the two
/// values in lockstep with the Go `appTimeoutMax`.
pub(crate) const APP_INACTIVITY_TIMEOUT_MAX_SECS: u32 = 86400;
/// #15207: wire sentinel for Junos `inactivity-timeout never` (86401).
pub(crate) const APP_INACTIVITY_TIMEOUT_NEVER_SECS: u32 = 86401;
pub(crate) const APP_INACTIVITY_TIMEOUT_NEVER_NS: u64 = u64::MAX;

#[inline]
pub(crate) fn app_inactivity_timeout_ns(secs: Option<u32>) -> Option<u64> {
    match secs {
        Some(APP_INACTIVITY_TIMEOUT_NEVER_SECS) => Some(APP_INACTIVITY_TIMEOUT_NEVER_NS),
        Some(s) if s > 0 => Some(secs_to_ns_saturating(u64::from(
            s.min(APP_INACTIVITY_TIMEOUT_MAX_SECS),
        ))),
        _ => None,
    }
}

/// Configurable session timeout values (in nanoseconds).
#[derive(Clone, Copy, Debug)]
pub(crate) struct SessionTimeouts {
    pub(crate) tcp_established_ns: u64,
    /// #3152: short half-open timeout for a handshake-incomplete (OPENING)
    /// TCP session. Not operator-configurable yet — held at
    /// `DEFAULT_TCP_OPENING_TIMEOUT_NS` (the Junos `tcp-initial-timeout`
    /// default) on every construction path. A future config knob would set
    /// it here without touching the state machine.
    pub(crate) tcp_opening_ns: u64,
    /// #7342: `security flow tcp-session closing-timeout`, the Junos CLOSING
    /// window — a FIN has been seen in ONE direction and the close handshake has
    /// not completed. Held at `TCP_CLOSING_TIMEOUT_NS` when the operator has not
    /// set the leaf, which is the window this state has always reaped on.
    pub(crate) tcp_closing_ns: u64,
    /// #7342: `security flow tcp-session time-wait-timeout`, the Junos TIME_WAIT
    /// window — a FIN has been seen in BOTH directions.
    ///
    /// Before #7342 there was no such state: `session_timeout_ns` split a TCP
    /// close only into RST and not-RST, so a fully-closed session reaped on the
    /// same window as a half-closed one. That is why #6539 could annotate
    /// `time-wait-timeout` as "no TIME_WAIT state" rather than "no wire
    /// carrier" — there was nothing for a carrier to drive. The default is
    /// `TCP_CLOSING_TIMEOUT_NS`, so an operator who sets neither leaf sees
    /// byte-identical reaping to pre-#7342.
    pub(crate) tcp_time_wait_ns: u64,
    /// #15946: `time-wait-state session-ageout`.
    pub(crate) tcp_time_wait_session_ageout: bool,
    /// #15946: `time-wait-state apply-to-half-close-state`.
    pub(crate) tcp_time_wait_apply_to_half_closed: bool,
    /// #16581: `fin-invalidate-session` — FIN-closed (TIME_WAIT class)
    /// sessions tear down immediately instead of holding their window.
    pub(crate) tcp_fin_invalidate_session: bool,
    pub(crate) udp_ns: u64,
    pub(crate) icmp_ns: u64,
}

/// #7342: the three `security flow tcp-session` windows #6539 documented as
/// accepted-only, in seconds, as they arrive on the wire. `0` means "unset —
/// keep the dataplane default".
///
/// A named-field struct rather than three more positional `u64`s on
/// `from_seconds`: the three are same-typed and adjacent, so a transposition
/// would be silent, and it would be silent in the direction that matters —
/// closing and time-wait differ by 4s versus 150s of Junos default session
/// lifetime, not by a type error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TcpSessionWindowSecs {
    pub(crate) initial: u64,
    pub(crate) closing: u64,
    pub(crate) time_wait: u64,
    /// #15946: `time-wait-state session-ageout` — TIME_WAIT ages on the
    /// service-based established timeout.
    pub(crate) time_wait_session_ageout: bool,
    /// #15946: `time-wait-state apply-to-half-close-state` — TIME_WAIT
    /// window also governs half-closed (CLOSING) sessions.
    pub(crate) time_wait_apply_to_half_closed: bool,
    /// #16581: `fin-invalidate-session`.
    pub(crate) fin_invalidate_session: bool,
}

impl Default for SessionTimeouts {
    fn default() -> Self {
        Self {
            tcp_established_ns: DEFAULT_TCP_SESSION_TIMEOUT_NS,
            tcp_opening_ns: DEFAULT_TCP_OPENING_TIMEOUT_NS,
            tcp_closing_ns: TCP_CLOSING_TIMEOUT_NS,
            tcp_time_wait_ns: TCP_CLOSING_TIMEOUT_NS,
            tcp_time_wait_session_ageout: false,
            tcp_time_wait_apply_to_half_closed: false,
            tcp_fin_invalidate_session: false,
            udp_ns: DEFAULT_UDP_SESSION_TIMEOUT_NS,
            icmp_ns: DEFAULT_ICMP_SESSION_TIMEOUT_NS,
        }
    }
}

impl SessionTimeouts {
    /// Build from snapshot timeout values (in seconds). A value of 0 means use
    /// the default.
    pub(crate) fn from_seconds(tcp_secs: u64, udp_secs: u64, icmp_secs: u64) -> Self {
        Self {
            tcp_established_ns: if tcp_secs > 0 {
                secs_to_ns_saturating(tcp_secs)
            } else {
                DEFAULT_TCP_SESSION_TIMEOUT_NS
            },
            // #3152/#7342: the half-open window's own leaf
            // (`tcp-session initial-timeout`) arrives through
            // `with_tcp_session_windows`; this base keeps the Junos-parity
            // default, which is what an unset leaf leaves in place. The two
            // windows are independent — a configured established-timeout has
            // never governed the half-open state.
            tcp_opening_ns: DEFAULT_TCP_OPENING_TIMEOUT_NS,
            tcp_closing_ns: TCP_CLOSING_TIMEOUT_NS,
            tcp_time_wait_ns: TCP_CLOSING_TIMEOUT_NS,
            tcp_time_wait_session_ageout: false,
            tcp_time_wait_apply_to_half_closed: false,
            tcp_fin_invalidate_session: false,
            udp_ns: if udp_secs > 0 {
                secs_to_ns_saturating(udp_secs)
            } else {
                DEFAULT_UDP_SESSION_TIMEOUT_NS
            },
            icmp_ns: if icmp_secs > 0 {
                secs_to_ns_saturating(icmp_secs)
            } else {
                DEFAULT_ICMP_SESSION_TIMEOUT_NS
            },
        }
    }

    /// #7342: layer the three `security flow tcp-session` windows onto a base
    /// built by [`SessionTimeouts::from_seconds`].
    ///
    /// Separate from `from_seconds` so its existing three arguments keep their
    /// meaning and their call sites, and so the three new windows arrive as
    /// NAMED fields. `0` in any of them means unset and leaves that window at
    /// its dataplane default, which is the same `0 = default` convention the
    /// established / UDP / ICMP seconds already use on this wire — so a snapshot
    /// from a control plane that does not send them at all (`serde(default)`)
    /// produces byte-identical windows to pre-#7342.
    pub(crate) fn with_tcp_session_windows(mut self, secs: TcpSessionWindowSecs) -> Self {
        if secs.initial > 0 {
            self.tcp_opening_ns = secs_to_ns_saturating(secs.initial);
        }
        if secs.closing > 0 {
            self.tcp_closing_ns = secs_to_ns_saturating(secs.closing);
        }
        if secs.time_wait > 0 {
            self.tcp_time_wait_ns = secs_to_ns_saturating(secs.time_wait);
        }
        self.tcp_time_wait_session_ageout = secs.time_wait_session_ageout;
        self.tcp_time_wait_apply_to_half_closed = secs.time_wait_apply_to_half_closed;
        self.tcp_fin_invalidate_session = secs.fin_invalidate_session;
        self
    }
}

/// #7342: which close window a TCP session reaps on.
///
/// Junos distinguishes CLOSING (after the first FIN) from TIME_WAIT (after the
/// close handshake completes); before #7342 this dataplane had ONE post-FIN
/// window and so could express neither leaf. `Reset` is not a Junos leaf at all
/// — it is #3046's abort window, an xpf control that keeps a reset flood from
/// pinning table entries — and it is deliberately NOT operator-configurable
/// here: `rst-invalidate-session` is the Junos knob for that behaviour and is
/// tracked separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpCloseClass {
    /// #3046: a RST was observed. Sticky — a later graceful FIN cannot promote
    /// the entry back to a longer window.
    Reset,
    /// Junos CLOSING: a FIN in ONE direction; the close is in progress.
    Closing,
    /// Junos TIME_WAIT: a FIN in BOTH directions; the close completed.
    TimeWait,
}

impl TcpCloseClass {
    /// The class a SINGLE packet can establish on its own.
    ///
    /// Never `TimeWait`: one packet carries one direction's FIN, and TIME_WAIT
    /// is a statement about both. A session installed BY a closing packet is
    /// therefore CLOSING, which is also what it was before #7342.
    #[inline]
    fn from_packet(tcp_flags: u8) -> Self {
        if has_rst(tcp_flags) {
            Self::Reset
        } else {
            Self::Closing
        }
    }

    /// #9412: the HA wire encoding of a close class. `0` is reserved for "not
    /// carried / not closing", so an older peer's absent byte reads as today's
    /// behaviour and no class ever encodes to it.
    #[inline]
    pub(crate) fn to_wire(self) -> u8 {
        match self {
            Self::Closing => 1,
            Self::TimeWait => 2,
            Self::Reset => 3,
        }
    }

    /// #9412: decode a wire close class. `0`, and any value this build does not
    /// know, is `None` ("not carried"), so a class a newer peer invents imports
    /// as not-closing rather than on a guessed window.
    #[inline]
    pub(crate) fn from_wire(wire: u8) -> Option<Self> {
        match wire {
            1 => Some(Self::Closing),
            2 => Some(Self::TimeWait),
            3 => Some(Self::Reset),
            _ => None,
        }
    }

    /// #19175 fold 1: the order a shared row's close class may only rise in:
    /// open (and any unknown byte) < CLOSING < TIME_WAIT < RESET. That is
    /// the wire value for the known classes.
    #[inline]
    pub(crate) fn wire_rank(wire: u8) -> u8 {
        Self::from_wire(wire).map_or(0, Self::to_wire)
    }
}

/// #18530 / #19175: stack-only outcome of an Owner replay
/// (`SessionTable::apply_deferred_owner_hit_with_ack`). Carries both the
/// #18530 one-shot handshake completion forward key (for the BPF conntrack
/// timeout restamp) and the #19175 closed canonical key (for shared-map close
/// publication).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnerReplayOutcome {
    pub completed_forward_key: Option<SessionKey>,
    pub promoted_forward_key: Option<SessionKey>,
    pub closed_key: Option<SessionKey>,
    pub closed_forward_key: Option<SessionKey>,
}

/// #19175 fold 1: one row's close, as an Owner replay leaves it, for the
/// shared-map restamp (`shared_ops::restamp_shared_close_classes`). The
/// identity (`session_id`, `nat`) is the incarnation the restamp may write:
/// a shared row naming any other is left alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SharedClosePublication {
    pub(crate) key: SessionKey,
    pub(crate) session_id: u64,
    pub(crate) nat: NatDecision,
    /// The row's close class on the HA wire (nonzero: the row is closing).
    pub(crate) close_class: u8,
    /// A forward row also owns the shared NAT and forward-wire aliases.
    pub(crate) is_reverse: bool,
}

/// #19175 fold 1 (Codex P2-2): the close bits of a row a materialize is
/// about to replace with the same incarnation
/// (`SessionTable::same_incarnation_close_progress`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CarriedCloseProgress {
    pub(crate) reset: bool,
    pub(crate) fin_own: bool,
    pub(crate) fin_peer: bool,
}

/// #10888: the TCP handshake phase carried across HA independently of close
/// state. Zero is reserved for legacy peers, which import as established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TcpHandshakeState {
    Opening,
    HandshakePending,
    SynAckFirstPending,
    Established,
}

impl TcpHandshakeState {
    #[inline]
    pub(crate) fn to_wire(self) -> u8 {
        match self {
            Self::Opening => 1,
            Self::HandshakePending => 2,
            Self::SynAckFirstPending => 3,
            Self::Established => 4,
        }
    }

    #[inline]
    pub(crate) fn from_wire(wire: u8) -> Option<Self> {
        match wire {
            1 => Some(Self::Opening),
            2 => Some(Self::HandshakePending),
            3 => Some(Self::SynAckFirstPending),
            4 => Some(Self::Established),
            _ => None,
        }
    }

    /// #16223/#18520: the per-incarnation monotonic order of handshake
    /// wires. Unknown/legacy (0) ranks as Established, matching its import
    /// meaning. The ONE formula for every "never regress a same-incarnation
    /// stage" merge: the shared-map publish choke point
    /// (`publish_shared_session`, its forward-wire alias twin) and the
    /// worker import (`upsert_synced_with_origin`).
    #[inline]
    pub(crate) fn stage_rank(wire: u8) -> u8 {
        match Self::from_wire(wire) {
            Some(Self::Opening) => 1,
            Some(Self::HandshakePending) => 2,
            Some(Self::SynAckFirstPending) => 3,
            Some(Self::Established) | None => 4,
        }
    }
}

impl SessionEntry {
    /// #19301: effective activity timestamp governing idle-deadline liveness,
    /// wheel expiry, companion retention, and idle-time reporting.
    ///
    /// Flow-cache hits (`probe_hit_inner`, `touch_if_stale_with_ack`) throttle
    /// `last_seen_ns` re-stamping + wheel re-bucketing until idle time reaches
    /// `expires_after_ns / SESSION_KEEPALIVE_DIVISOR` (`T/4`, #2220), while
    /// recording the real admitted packet time in `last_packet_seen_ns`.
    /// Folding `last_seen_ns.max(last_packet_seen_ns)` prevents premature
    /// expiry/fail-closed drops after as little as `0.75 * T` without removing
    /// the hot-path `T/4` wheel-relink throttle.
    ///
    /// Closing entries (#10885/#14935):
    /// - RST (`reset`) and TIME_WAIT (`fin_own && fin_peer`) carry a fixed
    ///   close fuse and MUST ignore `last_packet_seen_ns`.
    /// - The FIN-owning side of a single-FIN half-close (`closing && fin_own`)
    ///   also keeps its fixed fuse on bare ACKs; `payload_progress` cache hits
    ///   re-stamp `last_seen_ns` directly.
    /// - The non-FINed side of a single-FIN half-close
    ///   (`closing && !reset && !fin_own`) is refresh-eligible on every hit,
    ///   so folding `last_packet_seen_ns` preserves its full closing window
    ///   while keeping the `T/4` throttle intact.
    #[inline]
    pub(super) fn effective_last_seen_ns(&self) -> u64 {
        if !self.closing || (!self.reset && !self.fin_own) {
            self.last_seen_ns.max(self.last_packet_seen_ns)
        } else {
            self.last_seen_ns
        }
    }

    /// True when `now_ns` has strictly crossed this entry's idle deadline
    /// (`now_ns - effective_last_seen_ns() > expires_after_ns`).
    #[inline]
    pub(super) fn is_idle_crossed(&self, now_ns: u64) -> bool {
        now_ns.saturating_sub(self.effective_last_seen_ns()) > self.expires_after_ns
    }

    /// #10888: encode only the states whose semantics are meaningful to TCP HA.
    /// The asymmetric SYN-ACK-first marker must survive failover so the
    /// completing reverse ACK remains distinguishable from a retransmission.
    #[inline]
    pub(crate) fn tcp_handshake_state_wire(&self, protocol: u8) -> u8 {
        if protocol != PROTO_TCP {
            return 0;
        }
        if self.syn_ack_first && self.handshake_pending {
            TcpHandshakeState::SynAckFirstPending
        } else if self.handshake_pending {
            TcpHandshakeState::HandshakePending
        } else if self.established {
            TcpHandshakeState::Established
        } else {
            TcpHandshakeState::Opening
        }
        .to_wire()
    }
}


impl SessionEntry {
    /// #7342: the close class this entry's accumulated state puts it in.
    ///
    /// Only meaningful once `closing` is set; the callers all check that first,
    /// because an OPEN session's window comes from `session_timeout_ns` instead.
    #[inline]
    fn tcp_close_class(&self) -> TcpCloseClass {
        if self.reset {
            TcpCloseClass::Reset
        } else if self.fin_own && self.fin_peer {
            TcpCloseClass::TimeWait
        } else {
            TcpCloseClass::Closing
        }
    }

    /// #9412: this entry's close class on the HA wire, `0` while it is open.
    #[inline]
    pub(crate) fn tcp_close_class_wire(&self) -> u8 {
        if self.closing {
            self.tcp_close_class().to_wire()
        } else {
            0
        }
    }

    /// #19372: derive the BPF conntrack mirror `SESS_STATE_*` byte from this
    /// entry's authoritative lifecycle fields.
    ///
    /// TCP maps `reset -> CLOSED`, both-FINs `-> TIME_WAIT`, direction-aware
    /// single-FIN `-> CLOSE_WAIT` (responder FIN only) / `FIN_WAIT` (initiator
    /// FIN or directionless wire `Closing`), `handshake_pending -> SYN_RECV`,
    /// `!established -> SYN_SENT`, and completed open `-> ESTABLISHED`.
    /// Non-TCP maps `counters.replied()` (`rev_packets > 0`) or a promoted
    /// custom-app-timeout entry (`inactivity_timeout_ns.is_some() && established`,
    /// `#19302`) `-> ESTABLISHED`, and unreplied `-> NEW`.
    #[inline]
    pub(crate) fn conntrack_state(&self, protocol: u8) -> u8 {
        if protocol == PROTO_TCP {
            if self.reset {
                return crate::afxdp::bpf_map::SESS_STATE_CLOSED;
            }
            if self.closing {
                if self.fin_own && self.fin_peer {
                    return crate::afxdp::bpf_map::SESS_STATE_TIME_WAIT;
                }
                let (client_fin, server_fin) = if self.metadata.is_reverse {
                    (self.fin_peer, self.fin_own)
                } else {
                    (self.fin_own, self.fin_peer)
                };
                if server_fin && !client_fin {
                    return crate::afxdp::bpf_map::SESS_STATE_CLOSE_WAIT;
                }
                return crate::afxdp::bpf_map::SESS_STATE_FIN_WAIT;
            }
            if self.handshake_pending {
                return crate::afxdp::bpf_map::SESS_STATE_SYN_RECV;
            }
            if !self.established {
                return crate::afxdp::bpf_map::SESS_STATE_SYN_SENT;
            }
            crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED
        } else if self.counters.replied()
            || (self.metadata.inactivity_timeout_ns.is_some() && self.established)
        {
            crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED
        } else {
            crate::afxdp::bpf_map::SESS_STATE_NEW
        }
    }
}

/// #19372: derive the BPF conntrack mirror `SESS_STATE_*` byte from HA wire
/// lifecycle metadata (`protocol`, `tcp_close_class`, `tcp_handshake_state`,
/// `rev_packets`). Mirrors Go `userspaceSessionState` in
/// `pkg/daemon/daemon_ha_userspace_convert.go`; legacy TCP wire `0`
/// (absent handshake/close) retains `SESS_STATE_ESTABLISHED`.
#[inline]
pub(crate) fn conntrack_state_from_wire(
    protocol: u8,
    tcp_close_class: u8,
    tcp_handshake_state: u8,
    rev_packets: u64,
) -> u8 {
    if protocol == PROTO_TCP {
        match TcpCloseClass::from_wire(tcp_close_class) {
            Some(TcpCloseClass::Reset) => return crate::afxdp::bpf_map::SESS_STATE_CLOSED,
            Some(TcpCloseClass::TimeWait) => return crate::afxdp::bpf_map::SESS_STATE_TIME_WAIT,
            Some(TcpCloseClass::Closing) => return crate::afxdp::bpf_map::SESS_STATE_FIN_WAIT,
            None => {}
        }
        match TcpHandshakeState::from_wire(tcp_handshake_state) {
            Some(TcpHandshakeState::Opening) => crate::afxdp::bpf_map::SESS_STATE_SYN_SENT,
            Some(TcpHandshakeState::HandshakePending | TcpHandshakeState::SynAckFirstPending) => {
                crate::afxdp::bpf_map::SESS_STATE_SYN_RECV
            }
            Some(TcpHandshakeState::Established) | None => {
                crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED
            }
        }
    } else if rev_packets > 0 {
        crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED
    } else {
        crate::afxdp::bpf_map::SESS_STATE_NEW
    }
}

/// #15753: wrapping TCP sequence helpers (RFC 1982 serial arithmetic).
#[inline]
pub(crate) fn tcp_seq_after(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}
#[inline]
pub(crate) fn tcp_seq_in_window(seq: u32, rcv_nxt: u32, rcv_wnd: u32) -> bool {
    if rcv_wnd == 0 {
        return seq == rcv_nxt;
    }
    // seq in [rcv_nxt, rcv_nxt+rcv_wnd)
    seq.wrapping_sub(rcv_nxt) < rcv_wnd
}

/// #19228: sentinel value for `SessionEntry::tcp_peer_ack_span` indicating no
/// SYN ACK interval has been observed/seeded for this direction.
pub(crate) const TCP_PEER_ACK_SPAN_NONE: u16 = u16::MAX;
/// #19228: maximum representable SYN payload span (`65_534`, strictly above
/// the maximum IPv4/IPv6 TCP segment payload of 65,495 / 65,515 bytes).
pub(crate) const TCP_PEER_ACK_MAX_SPAN: u16 = u16::MAX - 1;
/// #19228: packed bitflags in `SessionEntry::tcp_aux_flags` so adding
/// `tcp_peer_ack_span: u16` keeps `SessionEntry` pinned at 648 B (#18722).
const TCP_AUX_PEER_RCV_NXT_SEEN: u8 = 1 << 0;
const TCP_AUX_SYN_SEEN: u8 = 1 << 1;
/// #19583: L7 DPI per-session finalized / pending-AppID bits packed into
/// unused upper bits of `SessionEntry::tcp_aux_flags` so `SessionEntry` stays
/// pinned at 648 B (`SESSION_ENTRY_SIZE_18722`).
const DPI_AUX_FINALIZED: u8 = 1 << 6;
const DPI_AUX_PENDING_APPID: u8 = 1 << 7;

/// #19228: inclusive TCP serial-number interval `[start, start + span]`
/// accepted for a handshake ACK against a direction's SYN.
///
/// For a bare SYN (`payload_len == 0`), `span == 0` so only exact
/// `ack == ISN + 1` is valid (preserving `#16042`). For an RFC 7413 SYN
/// carrying `P` payload bytes, `start = ISN + 1` and `span = P` (capped at
/// `TCP_PEER_ACK_MAX_SPAN = 65_534`, above the maximum IPv4/IPv6 TCP segment
/// payload), accepting both TFO fallback (`ISN + 1`, RFC 7413 §4.2) and
/// accepted SYN data (`ISN + 1 + P` or partial acceptance) while still
/// rejecting `ISN`, `ISN + 2 + P`, and off-path ACKs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HandshakeAckRange {
    /// Lower edge: `ISN.wrapping_add(1)` (wrapping).
    pub(crate) start: u32,
    /// Payload span above `start` (`0` for a bare SYN). Upper edge is
    /// `start.wrapping_add(span as u32)`.
    pub(crate) span: u16,
}

impl HandshakeAckRange {
    #[inline]
    pub(crate) const fn exact(ack: u32) -> Self {
        Self {
            start: ack,
            span: 0,
        }
    }

    #[inline]
    pub(crate) const fn from_syn(seq: u32, payload_len: u32) -> Self {
        let span = if payload_len > TCP_PEER_ACK_MAX_SPAN as u32 {
            TCP_PEER_ACK_MAX_SPAN
        } else {
            payload_len as u16
        };
        Self {
            start: seq.wrapping_add(1),
            span,
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) const fn end(self) -> u32 {
        self.start.wrapping_add(self.span as u32)
    }

    /// Inclusive modular-interval membership in `[start, start + span]`.
    /// Because `span <= TCP_PEER_ACK_MAX_SPAN`, this is exact across
    /// `u32::MAX` wraparound and immune to 2 GiB serial-space inversion.
    #[inline]
    pub(crate) const fn contains(self, ack: u32) -> bool {
        ack.wrapping_sub(self.start) <= self.span as u32
    }
}

/// #19325: peer-direction sequence/window bounds supplied by
/// `SessionTable::note_tcp_seq_scaled` when a companion entry exists.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TcpSeqPeerBounds {
    pub(crate) peer_wnd: u32,
    pub(crate) peer_ws_max: u32,
    pub(crate) companion_sent: Option<u32>,
}

/// #19211 / #19325: hard ceiling (64 MiB) on single-segment sequence or
/// corroborated ACK jumps once tracking is initialized.
const TCP_SEQ_MAX_JUMP_CEILING: u32 = 64 * 1024 * 1024;
/// #19325 fold (Seat 2): window ceiling floor (4 MiB -> 8 MiB `max_jump`)
/// for established HA `SyncImport` / `SharedPromote` / mid-stream entries
/// whose handshake SYNs were never observed locally, so bilateral RFC 7323
/// WSOPT may be active even though `tcp_ws_negotiated == false`.
const TCP_UNKNOWN_WS_FLOOR: u32 = 4 * 1024 * 1024;

/// #19325 fold: single modular range check for `[seq, end)` against `rcv_nxt`
/// and `max_jump`. Returns `None` if `seq` is more than `max_jump` behind
/// `rcv_nxt` or `end` is more than `max_jump` ahead (including the
/// `0x8000_0000` antipode); otherwise `Some(end_is_after)` so the caller does
/// not re-evaluate `tcp_seq_after(end, rcv_nxt)`.
#[inline]
fn tcp_seq_range_check(seq: u32, end: u32, rcv_nxt: u32, max_jump: u32) -> Option<bool> {
    let end_ahead = end.wrapping_sub(rcv_nxt);
    let seq_behind = rcv_nxt.wrapping_sub(seq);
    let end_is_after = (end_ahead as i32) > 0;
    let out_of_range = if end_is_after {
        end_ahead > max_jump || ((seq_behind as i32) > 0 && seq_behind > max_jump)
    } else {
        seq_behind > max_jump
    };
    if out_of_range {
        None
    } else {
        Some(end_is_after)
    }
}

impl SessionEntry {
    /// #19211 / #19325: maximum representable receive window for this
    /// direction given bilateral RFC 7323 window-scale negotiation.
    #[inline]
    pub(crate) fn tcp_ws_max(&self) -> u32 {
        if self.tcp_ws_negotiated {
            let shift = self.tcp_window_scale.unwrap_or(0);
            65_535u32.saturating_mul(1u32 << shift)
        } else if self.established
            && !self.handshake_pending
            && !self.tcp_syn_seen()
            && self.tcp_peer_ack_span == TCP_PEER_ACK_SPAN_NONE
        {
            TCP_UNKNOWN_WS_FLOOR
        } else {
            65_535u32
        }
    }

    /// #19211 / #19325: single-segment TCP sequence/ACK jump ceiling once
    /// tracking is initialized. Uses 2x the largest plausible window
    /// (`cap`, tracked window, negotiated scale ceiling), clamped to 64 MiB
    /// so legitimate burst reordering passes while blind half-space probes
    /// (`+0x1000_0000`, `^ 0x8000_0000`) are rejected.
    #[inline]
    pub(crate) fn tcp_seq_max_jump(cap: u32, wnd: u32, ws_max: u32) -> u32 {
        cap.max(wnd)
            .max(ws_max)
            .saturating_mul(2)
            .min(TCP_SEQ_MAX_JUMP_CEILING)
    }

    /// #15947 (H29-02) / #19325: note TCP seq/ack/window (and optional SYN
    /// WSOPT) for an Owner-admitted slow-path segment.
    ///
    /// Returns `(seq_applied, ack_mirror)`:
    /// - `seq_applied == false`: rejected (SYN on an already-established
    ///   session, or `seq`/`end` outside `seq_max_jump` once tracking is
    ///   initialized). Leaves every field on `self` unchanged.
    /// - `ack_mirror == Some((tcp_ack_high_seen, tcp_ack_high))`: returned
    ///   when `has_ack(tcp_flags)` and `ack` was accepted (either corroborated
    ///   by `peer.companion_sent` up to 64 MiB, or within `ack_max_jump` and
    ///   not ahead of `peer.companion_sent`), so `SessionTable` can mirror
    ///   directly onto `companion.tcp_peer_rcv_nxt` without re-hashing
    ///   `canonical_key`.
    /// - Decouples `tcp_rcv_nxt` from `ack`-jump/reorder rejection so
    ///   `!tcp_ws_negotiated` `#18520` split-RSS and HA-failover flows never
    ///   freeze `tcp_rcv_nxt` across >128 KiB uploads or reordered old ACKs.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature")]
    #[inline]
    pub(crate) fn note_tcp_seq_scaled(
        &mut self,
        seq: u32,
        ack: u32,
        window: u16,
        window_scale: Option<u8>,
        payload_len: u32,
        tcp_flags: u8,
        max_window: u32,
        peer: TcpSeqPeerBounds,
    ) -> (bool, Option<(bool, u32)>) {
        let is_syn = has_syn(tcp_flags);
        let has_ack_flag = has_ack(tcp_flags);
        // #19325: defense-in-depth — once the 3-way handshake has completed
        // (`established && !handshake_pending`), a SYN-bearing segment (forged
        // SYN|ACK or bare SYN) MUST NEVER re-anchor sequence, window, WSOPT,
        // or handshake ISN state.
        if is_syn && self.established && !self.handshake_pending {
            return (false, None);
        }

        let cap = if max_window == 0 { 65_535 } else { max_window };
        // RFC 7323: scaling applies only after WSOPT is seen on SYNs in BOTH
        // directions, and a SYN segment's own window field is never scaled
        // (RFC 7323 §2.3).
        let shift = if is_syn || !self.tcp_ws_negotiated {
            0
        } else {
            self.tcp_window_scale.unwrap_or(0)
        };
        let scaled = (window as u32).saturating_mul(1u32 << shift);
        let wnd = scaled.min(cap);

        let own_ws_max = self.tcp_ws_max();
        let seq_max_jump = Self::tcp_seq_max_jump(
            cap,
            peer.peer_wnd.max(self.tcp_rcv_wnd),
            peer.peer_ws_max.max(own_ws_max),
        );
        let ack_max_jump = Self::tcp_seq_max_jump(cap, self.tcp_rcv_wnd, own_ws_max);

        // This direction's send stream: peer expects seq + payload (+SYN/+FIN).
        let mut end = seq.wrapping_add(payload_len);
        if is_syn {
            end = end.wrapping_add(1);
        }
        if has_fin(tcp_flags) {
            end = end.wrapping_add(1);
        }

        // #19325: validate `seq`/`end` against `seq_max_jump` BEFORE mutating
        // any field on `self` (mirroring `note_tcp_seq_cache_hit` #19211).
        let seq_advance = if self.tcp_seq_seen {
            let Some(end_is_after) = tcp_seq_range_check(seq, end, self.tcp_rcv_nxt, seq_max_jump)
            else {
                return (false, None);
            };
            end_is_after
        } else {
            true
        };

        // Sequence check passed — apply SYN/seq mutations.
        if is_syn {
            if let Some(scale) = window_scale {
                // RFC 7323 caps the shift at 14; learn once per direction's SYN.
                if !self.tcp_syn_seen() || self.tcp_window_scale.is_none() {
                    self.tcp_window_scale = Some(scale.min(14));
                }
            }
            let incoming = HandshakeAckRange::from_syn(seq, payload_len);
            // #16042 / #19228: remember this direction's SYN ACK interval
            // `[ISN + 1, ISN + 1 + payload]`. Under RFC 7413 §4.1.3 a client
            // that sent SYN+data may retransmit a bare SYN with the same ISN;
            // keep the wider span so a server SYN-ACK acknowledging the
            // original SYN data (`ISN + 1 + P`) still validates.
            //
            // Do not merge on a reverse entry's first real SYN-ACK:
            // `seed_tcp_isn` seeds the client's SYN range onto both halves at
            // install (`!tcp_syn_seen`), so the server's first SYN-ACK must
            // replace that seed cleanly even if `SERVER_ISN == CLIENT_ISN`.
            let preserve_same_syn = (self.tcp_syn_seen() || !self.metadata.is_reverse)
                && self.tcp_peer_ack_span != TCP_PEER_ACK_SPAN_NONE
                && self.tcp_peer_ack_start == incoming.start;
            let merged = if preserve_same_syn {
                HandshakeAckRange {
                    start: incoming.start,
                    span: self.tcp_peer_ack_span.max(incoming.span),
                }
            } else {
                incoming
            };
            self.set_tcp_syn_seen(true);
            self.set_tcp_peer_ack_range(Some(merged));
        }

        if seq_advance {
            self.tcp_rcv_nxt = end;
        }
        self.tcp_seq_seen = true;

        // #19325 fold (Seat 2): evaluate `ack` independently of `tcp_rcv_nxt`.
        // When `peer.companion_sent` proves the companion actually transmitted
        // through `ack` (within 64 MiB), let `tcp_ack_high` catch up even when
        // `!tcp_ws_negotiated` (HA failover / split-RSS). Otherwise bound
        // `tcp_ack_high` and `tcp_rcv_wnd` updates by `ack_max_jump` so a
        // spoofed out-of-window ACK cannot poison `tcp_ack_high`, shrink
        // `tcp_rcv_wnd`, or advance `companion.tcp_peer_rcv_nxt`.
        let mut ack_accepted = true;
        if has_ack_flag {
            let within_sent = peer
                .companion_sent
                .is_none_or(|sent| !tcp_seq_after(ack, sent));
            if !self.tcp_ack_high_seen {
                if within_sent {
                    self.tcp_ack_high = ack;
                    self.tcp_ack_high_seen = true;
                } else {
                    ack_accepted = false;
                }
            } else {
                let ack_ahead = ack.wrapping_sub(self.tcp_ack_high);
                if (ack_ahead as i32) > 0 {
                    let corroborated = peer.companion_sent.is_some()
                        && within_sent
                        && ack_ahead <= TCP_SEQ_MAX_JUMP_CEILING;
                    if corroborated || (within_sent && ack_ahead <= ack_max_jump) {
                        self.tcp_ack_high = ack;
                    } else {
                        ack_accepted = false;
                    }
                } else if self.tcp_ack_high.wrapping_sub(ack) > ack_max_jump {
                    ack_accepted = false;
                }
            }
        }
        if ack_accepted {
            self.tcp_rcv_wnd = wnd;
        }
        let ack_mirror =
            (has_ack_flag && ack_accepted).then_some((self.tcp_ack_high_seen, self.tcp_ack_high));
        (true, ack_mirror)
    }
    /// #19211: fast-path TCP sequence/ack/window update for an admitted
    /// non-SYN/non-FIN flow-cache hit. Mirrors `note_tcp_seq_scaled` for
    /// established ACK/PSH|ACK segments without SYN option handling or a
    /// companion lookup: this direction's `ack` is stored high-water in
    /// `tcp_ack_high` on THIS entry so a forward hit never hashes or probes
    /// the reverse companion (#18533). `tcp_closing_seq_verdict` treats
    /// `companion.tcp_ack_high` as authoritative on RST teardown.
    ///
    /// #19211 fold (Seat 1 MAJOR #2) / #19325 fold: `seq`/`end` is validated
    /// with a single modular check against `max_jump` before mutating any
    /// field. `ack` is evaluated independently so `!tcp_ws_negotiated`
    /// split-RSS / HA-failover flows never freeze `tcp_rcv_nxt` on >128 KiB
    /// uploads or ECMP-reordered old ACKs; out-of-window ACKs return `false`
    /// without advancing `tcp_ack_high`, overwriting `tcp_rcv_wnd`, or
    /// mirroring into `forward.tcp_peer_rcv_nxt`.
    #[inline]
    pub(crate) fn note_tcp_seq_cache_hit(
        &mut self,
        seq: u32,
        ack: u32,
        window: u16,
        payload_len: u32,
        tcp_flags: u8,
        max_window: u32,
    ) -> bool {
        let cap = if max_window == 0 { 65_535 } else { max_window };
        let shift = if !self.tcp_ws_negotiated {
            0
        } else {
            self.tcp_window_scale.unwrap_or(0)
        };
        let wnd = (window as u32).saturating_mul(1u32 << shift).min(cap);
        let max_jump = Self::tcp_seq_max_jump(cap, self.tcp_rcv_wnd, self.tcp_ws_max());
        let end = seq.wrapping_add(payload_len);
        let seq_advance = if self.tcp_seq_seen {
            let Some(end_is_after) = tcp_seq_range_check(seq, end, self.tcp_rcv_nxt, max_jump)
            else {
                return false;
            };
            end_is_after
        } else {
            true
        };
        if seq_advance {
            self.tcp_rcv_nxt = end;
        }
        self.tcp_seq_seen = true;
        let mut ack_accepted = true;
        if has_ack(tcp_flags) {
            if !self.tcp_ack_high_seen {
                self.tcp_ack_high = ack;
                self.tcp_ack_high_seen = true;
            } else {
                let ack_ahead = ack.wrapping_sub(self.tcp_ack_high);
                if (ack_ahead as i32) > 0 {
                    if ack_ahead <= max_jump {
                        self.tcp_ack_high = ack;
                    } else {
                        ack_accepted = false;
                    }
                } else if self.tcp_ack_high.wrapping_sub(ack) > max_jump {
                    ack_accepted = false;
                }
            }
        }
        if ack_accepted {
            self.tcp_rcv_wnd = wnd;
        }
        ack_accepted
    }
    /// Validate an incoming RST/FIN seq against the peer direction's window.
    /// Caller passes the companion (sender-direction) entry's tracked state
    /// via `tcp_rst_seq_valid_on` on the table; this is the per-entry check:
    /// `self` is the entry in the RST's direction, so its rcv_nxt is what
    /// the sender will send next — an RST seq must fall in the receiver's
    /// window which is mirrored from the companion. For simplicity the table
    /// method checks against the companion entry; see lookup.rs.
    /// #19211 / #19228: unpack the inline `(tcp_peer_ack_start,
    /// tcp_peer_ack_span)` representation (`TCP_PEER_ACK_SPAN_NONE` = absent)
    /// so `SessionEntry` stays pinned at 648 B (#18722).
    #[inline]
    pub(crate) fn tcp_peer_ack_range(&self) -> Option<HandshakeAckRange> {
        (self.tcp_peer_ack_span != TCP_PEER_ACK_SPAN_NONE).then_some(HandshakeAckRange {
            start: self.tcp_peer_ack_start,
            span: self.tcp_peer_ack_span,
        })
    }
    #[inline]
    pub(crate) fn set_tcp_peer_ack_range(&mut self, value: Option<HandshakeAckRange>) {
        match value {
            Some(range) => {
                self.tcp_peer_ack_start = range.start;
                self.tcp_peer_ack_span = range.span.min(TCP_PEER_ACK_MAX_SPAN);
            }
            None => {
                self.tcp_peer_ack_start = 0;
                self.tcp_peer_ack_span = TCP_PEER_ACK_SPAN_NONE;
            }
        }
    }
    #[inline]
    pub(crate) fn set_tcp_peer_ack_end(&mut self, value: Option<u32>) {
        self.set_tcp_peer_ack_range(value.map(HandshakeAckRange::exact));
    }
    #[inline]
    pub(crate) fn tcp_peer_rcv_nxt_seen(&self) -> bool {
        (self.tcp_aux_flags & TCP_AUX_PEER_RCV_NXT_SEEN) != 0
    }
    #[inline]
    pub(crate) fn set_tcp_peer_rcv_nxt_seen(&mut self, seen: bool) {
        if seen {
            self.tcp_aux_flags |= TCP_AUX_PEER_RCV_NXT_SEEN;
        } else {
            self.tcp_aux_flags &= !TCP_AUX_PEER_RCV_NXT_SEEN;
        }
    }
    #[inline]
    pub(crate) fn tcp_syn_seen(&self) -> bool {
        (self.tcp_aux_flags & TCP_AUX_SYN_SEEN) != 0
    }
    #[inline]
    pub(crate) fn set_tcp_syn_seen(&mut self, seen: bool) {
        if seen {
            self.tcp_aux_flags |= TCP_AUX_SYN_SEEN;
        } else {
            self.tcp_aux_flags &= !TCP_AUX_SYN_SEEN;
        }
    }
    #[inline]
    pub(crate) fn tcp_seq_valid(&self, seq: u32) -> bool {
        if !self.tcp_seq_seen {
            return true; // no state yet — cannot reject (mid-stream pickup)
        }
        tcp_seq_in_window(seq, self.tcp_rcv_nxt, self.tcp_rcv_wnd.max(1))
            || seq == self.tcp_rcv_nxt
    }
}

/// #7342: THE close-window formula. Four sites used to carry their own copy of
/// "RST → 2s, else 30s" — `session_timeout_ns`, the read path in `lookup.rs`,
/// the companion mirror in `propagate_tcp_state_to_companion`, and the HA
/// promote in `update_session` — and adding a third arm to each is exactly the
/// drift this repo's one-formula rule exists to prevent. They all call here.
#[inline]
pub(crate) fn tcp_close_window_ns(class: TcpCloseClass, timeouts: &SessionTimeouts) -> u64 {
    tcp_close_window_ns_with_app(class, timeouts, None)
}

/// #16303: production close-window entry point. Every caller that has a
/// session entry MUST use this form so `time-wait-state session-ageout`
/// receives the entry's service-based (per-application) inactivity
/// timeout instead of silently falling back to the global established
/// window. `session_timeout_ns` keeps using the no-app wrapper for its
/// packet-flag branch: a single closing packet cannot establish
/// TIME_WAIT, and #3227 forbids extending a closing reap from that path.
#[inline]
pub(crate) fn tcp_close_window_for_entry(
    entry: &SessionEntry,
    timeouts: &SessionTimeouts,
) -> u64 {
    tcp_close_window_ns_with_app(
        entry.tcp_close_class(),
        timeouts,
        entry.metadata.inactivity_timeout_ns,
    )
}

/// #15946: close window with the per-session service-based timeout.
/// `session-ageout` makes TIME_WAIT (and, with apply-to-half-close-state,
/// CLOSING) age on the established/app window. When both ageout and an
/// explicit TW `session-timeout` are configured, ageout wins:
/// `tcp_time_wait_ns` (which folds in the session-timeout override) is
/// not consulted on the ageout arm, so a session without a per-app
/// override reaps on `tcp_established_ns`, not on the session-timeout.
/// Strict commit rejects that combination (#16485); a leniently loaded
/// one enforces this ageout-wins precedence, which the show surface
/// reports.
#[inline]
pub(crate) fn tcp_close_window_ns_with_app(
    class: TcpCloseClass,
    timeouts: &SessionTimeouts,
    app_override_ns: Option<u64>,
) -> u64 {
    match class {
        TcpCloseClass::Reset => TCP_RST_TIMEOUT_NS,
        TcpCloseClass::Closing => {
            if timeouts.tcp_time_wait_apply_to_half_closed {
                if timeouts.tcp_time_wait_session_ageout {
                    app_override_ns.unwrap_or(timeouts.tcp_established_ns)
                } else {
                    timeouts.tcp_time_wait_ns
                }
            } else {
                timeouts.tcp_closing_ns
            }
        }
        TcpCloseClass::TimeWait => {
            // #16581: fin-invalidate-session — the FIN close handshake
            // has completed (both FINs seen), so Junos invalidates the
            // session immediately rather than holding the TIME_WAIT
            // window. Closing (one FIN) is unaffected.
            if timeouts.tcp_fin_invalidate_session {
                0
            } else if timeouts.tcp_time_wait_session_ageout {
                app_override_ns.unwrap_or(timeouts.tcp_established_ns)
            } else {
                timeouts.tcp_time_wait_ns
            }
        }
    }
}
pub(crate) const MAX_SESSION_DELTAS: usize = 4096;

/// #18780: the most rows one `expire_stale_entries_ha` call may REAP before it
/// cuts (plus the pair completions described below).
///
/// An RG activation re-stamps every HA-managed row to the activation instant
/// (`refresh_for_ha_transition`), so a whole table can cross its window in one
/// wheel tick (SELF-HEAL at T0+60, AGE at T0+120 for UDP). Before #18780 the
/// pass drained every due bucket in one call, and each reaped row then cost its
/// teardown in the same `worker_loop` iteration (BPF steering/conntrack
/// deletes, SNAT release, flow-cache eviction, the Close flush and its sibling
/// fan-out).
///
/// What that cost on THIS base (`b57a950e21`, measured on the udp lab, see
/// `docs/log/18780.md`): the T0+120 AGE wave stalled the workers for one
/// iteration of about 0.27-0.37 s at 34k-48k rows per worker (expiry-wave ping
/// max RTT 268-369 ms; 3-7 ms with this budget). The ~11 s heartbeat freeze and
/// the ~135 s RG loop in the issue were observed on `d199fe64b6`, before
/// #18663 removed the per-row O(N) shared-map scan, at ~600k-row tables. They
/// were NOT reproduced on this base, and this budget is not claimed to fix
/// them.
///
/// 256 is the `WORKER_COMMAND_DRAIN_BUDGET` slice for the same class of work
/// (map syscalls per item; `worker_queue.rs` sizes it against the ~2 ms fill
/// time of a 4096-slot RX ring at 25 Gb/s) and the `drain_deltas(256)` batch
/// this loop already flushes in, so one iteration's reap is one flush batch.
///
/// Pair completion (#18780 R7 F1 / #19037): before returning (whether cut by
/// the budget or after draining through `now_tick`), a pass also visits, out
/// of wheel order, the idle-crossed companion of each row it reaped whose
/// canonical hint has `wheel_tick <= now_tick`
/// (`WheelPopStats::pair_completions`). Neither a budget cut nor a straddling
/// tick boundary splits a dead forward/reverse pair, and one call reaps at
/// most `2 * EXPIRY_PASS_MAX_REAPS` rows.
pub(crate) const EXPIRY_PASS_MAX_REAPS: usize = 256;

/// #18780: the most wheel hints one `expire_stale_entries_ha` call may POP:
/// stale/gone drops, future-hint rotations (`WheelPopStats::rotated_future`,
/// a long-timeout hint at cursor+256 popped and pushed back), re-buckets,
/// SELF-HEAL, HOLD, companion keeps and reaps. Per call
/// `scanned + rotated_future <= EXPIRY_PASS_MAX_POPS`. Classification without
/// a reap is O(1), estimated at ~0.1-0.3 us, so 4096 bounds the non-reaping
/// share of an iteration to about a millisecond while still letting the
/// steady-state stale-hint stream (one per active flow per second) drain in a
/// handful of iterations. Pair completions are not pops; they are bounded by
/// the rows the call reaped.
pub(crate) const EXPIRY_PASS_MAX_POPS: usize = 4096;

// A reap is also a pop, so the reap cap can bind only below the pop cap.
const _: () = assert!(EXPIRY_PASS_MAX_REAPS <= EXPIRY_PASS_MAX_POPS);
// One call's Close deltas, pair completions included, fit an EMPTY delta ring
// (#10309): the overflow suffix path is then reachable from an expiry call only
// when other producers already filled the ring, never from the expiry cohort
// alone.
const _: () = assert!(2 * EXPIRY_PASS_MAX_REAPS < MAX_SESSION_DELTAS);

use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_OSPF, PROTO_TCP, PROTO_UDP};
// #2151: TCP flag bits from the shared crate::tcp_flags SSOT. Re-exported
// so the conntrack submodules (install, lookup, expire) keep referencing
// TCP_FIN/TCP_RST via `super::*`. The session-closing test is the shared
// `is_closing` predicate.
use crate::tcp_flags::{
    has_ack, has_fin, has_rst, has_syn, is_closing, is_initial_syn, is_syn_ack,
};
#[cfg(test)]
use crate::tcp_flags::{TCP_FIN, TCP_RST};

#[allow(unused_macros)]
macro_rules! debug_log {
    ($($arg:tt)*) => {
        #[cfg(feature = "debug-log")]
        eprintln!($($arg)*);
    };
}

// #2005 pure code-motion split: the conntrack fast path is split into
// focused submodules that all attach `impl SessionTable` blocks. These
// declarations sit AFTER `debug_log!` so the macro is in textual scope
// for the child modules that call it (`expire`, `lookup`). The
// coordinator/table definition and the #1752/#1855 in-place-refresh
// contract (update_session / refresh_for_ha_transition + the
// secondary-index re-assert + #964 eager cleanup helpers) stay in
// mod.rs. Submodule methods keep their original visibility; the only
// widening is `push_to_wheel` (module-private `fn` → `pub(in
// crate::session)`) because callers in mod.rs / install / lookup cross
// the module boundary into `expire`.
mod expire;
mod non_tcp_sibling;
use non_tcp_sibling::NonTcpSiblingAction;
#[cfg(test)]
pub(crate) use expire::PromoteFence;
mod install;
mod lookup;
// #18520: cross-worker TCP handshake relay (SYN on one worker, SYN-ACK on
// another). Producers queue into the table's bounded outbox; the worker loop
// fans it out to sibling command queues once per pass.
mod handshake_relay;
pub(crate) use handshake_relay::{
    HANDSHAKE_RELAY_OUTBOX_DROPS, HandshakeRelay, HandshakeRelayStage,
};
// Only the cross-worker tests name the outbox cap, close-bit constants, and
// per-thread drop mirror outside this module.
#[cfg(test)]
pub(crate) use handshake_relay::{
    HANDSHAKE_RELAY_OUTBOX_CAP as HANDSHAKE_RELAY_OUTBOX_CAP_FOR_TEST, RELAY_CLOSE_FIN_FORWARD,
    RELAY_CLOSE_FIN_REVERSE, RELAY_CLOSE_RESET, handshake_relay_outbox_drops_this_thread_for_test,
};
// #7342: the read path's close/promotion signal bundle, applied to the
// forward<->reverse companion by `propagate_tcp_state_to_companion` below.
pub(crate) use lookup::{ExportWalkOutcome, ForwardNatMatchLookup, SeqVerdict};
// #19191: the HA import handler's statement for `upsert_synced_import`.
pub(crate) use install::LocalHaRederivation;
#[cfg(test)]
pub(crate) use install::PMechInstallPlan;
#[cfg(test)]
pub(crate) use lookup::IpsecReplyAliasLookup;
use lookup::TcpStatePropagation;

/// #7212: the `(config generation, logical ingress interface)` pair a session's
/// static input-filter verdict was derived under.
///
/// Both halves are needed because the verdict is a function of BOTH: the
/// generation says WHICH filter snapshot judged it, the interface says WHOSE
/// filter did. A stamp carrying only the generation silently claims an
/// interface change was already adjudicated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FilterRevalidationStamp {
    generation: u64,
    logical_ingress_ifindex: i32,
}

impl FilterRevalidationStamp {
    /// "No static input-filter verdict has been derived for this entry."
    ///
    /// It can never collide with a live stamp: generation `0` is the value
    /// `SessionTable` holds before the first poll pass publishes one, and the Go
    /// control plane's snapshot generation is a monotone counter that starts at
    /// 1 — so no live packet is ever classified at generation 0
    /// (`classify_metadata` also requires `snapshot_installed`).
    pub(crate) const UNVALIDATED: Self = Self {
        generation: 0,
        logical_ingress_ifindex: 0,
    };

    fn live(generation: u64, logical_ingress_ifindex: i32) -> Self {
        Self {
            generation,
            logical_ingress_ifindex,
        }
    }
}

/// #8114 item 2: the three answers [`SessionTable::filter_revalidation_target`]
/// can give about a wire tuple.
///
/// It replaces an `Option<SessionKey>` in which TWO of these collapsed onto
/// `None`, and that collapse was the defect. `Fresh` means "this entry's static
/// input-filter verdict was already derived under the live (generation,
/// ingress) pair" — the answer for every packet but one per session per pair,
/// and correctly nothing to do. `NoLocalEntry` means "this worker holds no
/// entry this tuple may safely name": the #2120 transient peer-synced hit that
/// was served from the shared map without a local install, the reverse-NAT
/// repair whose install was refused at `max_sessions`, or a stale primary
/// handle. Those packets have a RESOLVED forwarding decision and are being
/// forwarded, so reading them as `Fresh` meant a newly added static deny was
/// never applied to them — fail-open, and for the `max_sessions` population for
/// as long as the table stays full.
///
/// The distinction is worth a type because the two need OPPOSITE handling and
/// look identical at the call site: `Fresh` must cost nothing, `NoLocalEntry`
/// must still derive the verdict. The verdict needs the flow and the interface;
/// only the STAMP and the table teardown need the entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FilterRevalidationTarget {
    /// The entry exists and already carries a verdict for the live
    /// `(generation, ingress)` pair. Nothing to derive, nothing to apply.
    Fresh,
    /// The entry exists and its verdict is stale. Carries the CANONICAL key —
    /// the primary-index key, which on the NAT reverse-translated alias path is
    /// NOT the wire tuple that found it — so a teardown acts on the session
    /// that was actually judged.
    Stale(SessionKey),
    /// No entry this tuple may safely name. Derive the verdict anyway; do not
    /// stamp and do not tear down.
    NoLocalEntry,
}

/// #8356: the zone-policy sibling of [`FilterRevalidationTarget`]. Same three
/// answers, same resolution rules; it differs only in comparing a
/// generation-only stamp (see `SessionEntry::policy_revalidated_gen` for why
/// the ingress ifindex is not part of this key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PolicyRevalidationTarget {
    /// The entry exists and its zone-policy verdict was already derived under
    /// the live generation.
    Fresh,
    /// The entry exists and its verdict is stale. Carries the CANONICAL key so
    /// a teardown acts on the session that was actually judged.
    Stale(SessionKey),
    /// No entry this tuple may safely name — the #2120 transient synced-hit
    /// path, or a reused slab slot. Nothing to stamp, nothing to tear down.
    NoLocalEntry,
}

/// #11600: source-NAT validity is separate from zone-policy freshness. A
/// successful probe is cached for the config/FIB pair; stale entries carry
/// their canonical key plus the NAT origin recorded on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SourceNatRevalidationTarget {
    Fresh,
    Stale {
        key: SessionKey,
        static_nat: Option<bool>,
    },
    NoLocalEntry,
}
/// #10507: receiver-local provenance for the zone-policy stamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyRevalidationKind {
    /// Constructor/upsert default; generation 0 remains stale.
    Unvalidated,
    /// Permit derived using a current local forwarding egress.
    LiveEgress,
    /// Permit derived from a recorded (non-current) egress: the non-local
    /// `FabricRedirect` case by design, or a stored forward egress consumed
    /// on the reverse path (§4.3). Either way it must re-judge before it may
    /// authorize local forwarding.
    RecordedEgress,
}

/// #10507: the packet-time CURRENT forwarding posture the gate judges the
/// stamp against. Interpreted from the disposition by the afxdp caller, which
/// owns `ForwardingDisposition` semantics; the gate only combines it with
/// the single probe below. Intent and egress validity are SEPARATE: a
/// would-forward disposition without a valid egress is rule-4 fail-closed,
/// never "non-local".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PolicyGateCurrent {
    /// Would locally forward with a valid egress (§4.2 rules 1/3).
    LocalForwarding,
    /// Would locally forward but has no valid egress (§4.2 rule 4).
    LocalForwardingNoEgress,
    /// Non-local: redirect, seed, terminal, or host delivery.
    NonLocal,
}

/// #10507: one probe answering the combined freshness/authority question
/// (§4.2: "one helper ... rather than sprinkling origin tests beside the old
/// generation compare"). The caller supplies the packet-time posture; every
/// field below derives from it plus a SINGLE `revalidation_record` probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PolicyGateAnswer {
    /// Generation-only freshness, exactly what `policy_revalidation_target`
    /// answers (kept so callers keep one match shape).
    pub target: PolicyRevalidationTarget,
    /// Stamped provenance (`Unvalidated` when no entry resolves).
    pub kind: PolicyRevalidationKind,
    /// Rules 3/4: run the cold walk even when `target` is `Fresh`.
    pub force_cold: bool,
    /// A cold-walk `Decline` must revoke rather than stand.
    pub fail_closed_decline: bool,
    /// A type-armed ICMP exit must revoke rather than decline.
    pub fail_closed_icmp: bool,
}

#[derive(Clone, Debug)]
struct SessionEntry {
    decision: SessionDecision,
    /// Node-local stamp: the session resolution is reusable only within this
    /// config/FIB generation pair.
    forwarding_generation: ForwardingGenerationStamp,
    /// #11600: config/FIB generation pair under which the stored source
    /// translation was checked. A full pair, not just the config generation:
    /// an interface-mode translation is bound to its egress primary address
    /// and a FIB-only commit can move the egress, so a config-only stamp
    /// would keep a translation the new egress no longer permits. `None`
    /// means peer-originated or otherwise unvalidated state.
    source_nat_revalidated: Option<ForwardingGenerationStamp>,
    /// #11600: which NAT branch minted the stored source translation —
    /// `Some(true)` static, `Some(false)` dynamic (pool/interface). The wire
    /// NAT decision does not carry this provenance; `None` means it is
    /// unavailable and source-NAT revalidation fails closed for translated
    /// sessions rather than allowing a new static rule to launder an old
    /// dynamic mapping with an identical tuple.
    source_nat_static: Option<bool>,
    /// Generation paired with `metadata.policy_id`. Admission stamps it, and
    /// commit-time policy rebind advances it with the numeric ID; unrelated
    /// forwarding revalidation never changes this association.
    policy_generation: u64,
    metadata: SessionMetadata,
    origin: SessionOrigin,
    install_epoch: u64,
    last_seen_ns: u64,
    /// Latest admitted packet time, kept distinct from `last_seen_ns`, which
    /// expiry and HA maintenance may re-stamp without packet activity.
    last_packet_seen_ns: u64,
    /// #2465: monotonic (`CLOCK_MONOTONIC`) nanosecond timestamp at which this
    /// entry was first installed. Unlike `last_seen_ns` it is write-once: it is
    /// NOT re-stamped by `touch`/`update_session`/`refresh_for_ha_transition`,
    /// so it preserves the true session age across the lifetime of the entry.
    /// Carried into the close `SessionDelta` so the RT_FLOW SESSION_CLOSE frame
    /// reports a real flow StartTime (`#2465`) instead of the packet-count
    /// heuristic. A re-import (`upsert_synced`) or a fresh install stamps it to
    /// the install `now_ns`.
    created_ns: u64,
    expires_after_ns: u64,
    closing: bool,
    /// #7342: a FIN was observed in THIS entry's own direction.
    ///
    /// Forward and reverse are two independent entries, so "this entry's
    /// direction" is exactly the direction its own packets travel. Set on the
    /// read path when a FIN arrives here, and mirrored onto the companion's
    /// `fin_peer` by `propagate_tcp_state_to_companion` — so both halves
    /// converge on the same `(own, peer)` pair from either side.
    ///
    /// FIN specifically, not `is_closing`: that predicate is FIN **or** RST, and
    /// a RST is an abort with no close handshake to complete. A reset session
    /// takes `TcpCloseClass::Reset` and never reaches TIME_WAIT.
    ///
    /// It could not be derived from the state that already existed.
    /// `observed_tcp_flags` looks like the answer and is not: `account_packet`
    /// OR-folds BOTH directions' flags onto the FORWARD entry on purpose, so
    /// NetFlow's `tcpControlBits` reports the whole flow. `observed_tcp_flags &
    /// TCP_FIN` is therefore true after ONE fin, and a TIME_WAIT detector built
    /// on it would put every half-closed session straight into TIME_WAIT — a
    /// mistake no single-FIN test could see.
    ///
    /// Node-local derived state, like `established` and `handshake_pending`:
    /// `SessionEntry` carries no serde, so this is on no wire.
    fin_own: bool,
    /// #7342: a FIN was observed in the COMPANION's direction. Written only by
    /// `propagate_tcp_state_to_companion`; see `fin_own`.
    fin_peer: bool,
    /// #3046: set once this TCP session has been seen carrying a RST. It is
    /// sticky (never cleared back to false while the entry lives) so that a
    /// stray reordered non-RST segment arriving after the RST cannot promote
    /// the entry back to the 30s graceful-FIN `TCP_CLOSING_TIMEOUT_NS`. When
    /// set together with `closing`, the timeout selection uses the short
    /// `TCP_RST_TIMEOUT_NS` instead of the FIN close timeout.
    reset: bool,
    /// #3152/#10889/#10891: per-entry promotion state used to derive the idle
    /// class. For TCP, false means OPENING: bare-SYN and SYN-ACK-first pickups
    /// start false. A reverse SYN-ACK promotes a SYN-first flow while
    /// `handshake_pending` keeps it on `tcp_opening_ns`; SYN-ACK-first pickups
    /// stay false until their reverse ACK completes the handshake. Other TCP
    /// midstream pickups start true. For non-TCP sessions with a custom app
    /// timeout, false keeps the global protocol timeout until a genuine reverse
    /// packet promotes both halves; sessions without an app override start true.
    ///
    /// #10888 carries TCP handshake state explicitly. A legacy or absent wire
    /// value retains established import behavior; for non-TCP custom app
    /// timeouts, #19302 carries reply promotion across HA import via
    /// `rev_packets > 0` (#16217) and across split-RSS workers via
    /// `HandshakeRelayStage::NonTcpPromoted` (+ #19300 GC fallback).
    established: bool,
    /// #6752/#10891: `handshake_pending` marks the gap after a SYN-ACK is seen
    /// (or a SYN-ACK-first session is installed) but before its completing ACK.
    /// For a SYN-first session that is the reverse SYN-ACK then the forward
    /// ACK; a SYN-ACK-first pickup waits for the reverse ACK.
    ///
    /// It exists because two correct changes combined into an incorrect
    /// outcome. #4109 (2026-07-04) promoted on the SYN-ACK and deliberately did
    /// NOT extend the forward half's expiry, "so a handshake the client never
    /// completes still reaps on the short opening window". #4380 (2026-07-07)
    /// then added the companion probe, which is protocol- and
    /// handshake-agnostic: at the forward half's 20s deadline it saw the
    /// reverse half alive on its brand-new 300s window, kept the forward half
    /// and re-stamped it. Neither change was wrong; together they held BOTH
    /// halves of a never-completed handshake for ~300s, and #4109's comment
    /// went on asserting the conservative behaviour, which is why nobody
    /// re-checked it.
    ///
    /// Two things consult it, and they close DIFFERENT-SIZED leaks — stated
    /// separately because an earlier revision of this comment claimed both were
    /// needed for the 300s case, and a mutation showed that was false:
    ///   * the idle-window selection treats `established && !handshake_pending`
    ///     as the established class, so the SYN-ACK stamps the OPENING window
    ///     rather than 300s. THIS is what closes the ~300s hold; with it in
    ///     place and no further traffic, both halves reap at ~20s on their own.
    ///   * `companion_keeps_alive` refuses to extend a half whose companion is
    ///     still pending. This closes a SMALLER, retransmission-driven leak: a
    ///     server retransmitting its SYN-ACK slides the reverse half's window
    ///     forward, and a handshake-agnostic probe would re-stamp the forward
    ///     half off it for as long as the retransmissions continue
    ///     (`retransmitted_synack_does_not_resurrect_the_forward_half_6752`).
    ///
    /// #10888 serializes this pending phase as HandshakePending or
    /// SynAckFirstPending, preserving the opening deadline and completion rule.
    handshake_pending: bool,
    /// #10891: the OPENING session was installed from a SYN-ACK. While true,
    /// only a non-SYN ACK on the reverse half completes the handshake; this
    /// prevents a retransmitted SYN-ACK in the installing direction from
    /// clearing `handshake_pending`.
    syn_ack_first: bool,
    /// #18520: a sibling worker's handshake relay advanced this half (the
    /// SYN-ACK or the completion was observed on another worker's table).
    /// Marks the pair as split across workers so this table's own completion
    /// is relayed back; never synced, never read on the packet path.
    handshake_relayed: bool,
    /// #18520: a packet hit on THIS table admitted this half (slow-path Owner
    /// replay or flow-cache probe). The relay receiver's "serves here" test
    /// for a replica. A flag, not a timestamp: within one worker-loop pass
    /// the packet clock (`loop_now_ns`) is sampled BEFORE
    /// `apply_worker_commands` stamps a replica's `created_ns`, so
    /// `last_seen > created` is false for a replica imported and hit in the
    /// same pass. Preserved across a same-incarnation re-import; never
    /// synced.
    served_here: bool,
    /// #10888 carries this marker as the distinct SynAckFirstPending wire state.
    /// #965: absolute tick in the ordinary expiry wheel. Updated when a
    /// non-held deadline changes; while held, it is the horizon recheck tick.
    /// A WheelEntry whose `scheduled_tick != entry.wheel_tick` is a
    /// stale duplicate (lazy-delete discriminator).
    wheel_tick: u64,
    /// #16881: canonical held-recheck tick in the ordinary wheel.
    /// Zero means no held recheck is pending; otherwise it matches
    /// `wheel_tick` and is aligned to the current `first_held_ns` anchor.
    held_wheel_tick: u64,
    /// #16881: inputs for the pending held recheck. Same-incarnation snapshot
    /// imports preserve them, while idle-deadline or HOLD-anchor changes
    /// invalidate the hint.
    held_wheel_last_seen_ns: u64,
    held_wheel_expires_after_ns: u64,
    held_wheel_first_held_ns: u64,
    /// #7212: the `(config generation, logical ingress interface)` this
    /// direction's static input-filter verdict was last derived under, or
    /// [`FilterRevalidationStamp::UNVALIDATED`].
    ///
    /// A purely STATIC (address / protocol / port) input filter's verdict is a
    /// pure function of `(ingress interface, family, 5-tuple)`. The 5-tuple and
    /// the family are the session key; the other two are what this records, so
    /// the stamp names EVERY input the verdict depended on. An earlier revision
    /// recorded only the generation, which made the stamp claim more than it
    /// knew: at a fixed generation, a same-direction packet arriving on a
    /// DIFFERENT interface (asymmetric routing, a redundancy-group member
    /// change) is adjudicated by that interface's filter, and a
    /// generation-only stamp reported the session already judged.
    ///
    /// It is written ONLY by `mark_filter_revalidated`, from the established-hit
    /// path that actually ran the interface's filter. Every INSTALL — forward,
    /// reverse companion, peer-synced import alike — stamps `UNVALIDATED`, and
    /// that uniformity is deliberate rather than lazy:
    ///
    ///   * the REVERSE companion is pre-installed alongside the forward session
    ///     and its ingress is explicitly UNOBSERVED at that point (the same
    ///     reason `SessionMetadata::ingress_ifindex` is `0` for it, #4983), so
    ///     no filter has adjudicated it and a live stamp would be a false claim
    ///     that one had;
    ///   * a PEER-SYNCED import carries the peer's adjudication, made against
    ///     the peer's interfaces, which is the failover fence;
    ///   * the FORWARD install's verdict WAS just computed by the session-MISS
    ///     path, so a live stamp would be truthful there — but it would be the
    ///     only truthful case, and buying it costs a per-install branch to keep
    ///     one static term walk off each new session's second packet. That walk
    ///     is side-effect free and is paid only on an interface with an input
    ///     filter attached, which is the gate every arm passes through first.
    ///
    /// The established-session HIT path compares this against
    /// `(SessionTable::filter_revalidation_gen, the packet's logical ingress)`;
    /// on a mismatch it re-derives the static verdict ONCE, re-stamps here on
    /// ACCEPT, and revokes the session on DENY. A DENY deliberately does NOT
    /// re-stamp — see `afxdp/poll_descriptor/filter.rs`.
    ///
    /// `config_generation` is a SUPERSET trigger: it advances on every commit,
    /// not only on filter edits. It does NOT advance on a `BumpFIBGeneration` —
    /// `Coordinator::bump_fib_generation` assigns `validation.fib_generation`
    /// alone and republishes, reusing the published forwarding `Arc` so the
    /// #1188 worker short-circuit still hits — which an earlier revision of this
    /// comment claimed, over-stating the cost. That is
    /// deliberate and safe — the re-derivation can only DROP a session the
    /// current filter denies, so an extra revalidation of a permitted flow is a
    /// no-op, and its cost is gated behind a single `iface_filter_v{4,6}_fast`
    /// lookup that only an interface with an input filter attached ever passes.
    /// A generation bump already invalidates every flow-cache entry
    /// (`FlowCacheStamp::config_generation`), so the packet that pays for the
    /// revalidation is one already taking the session path.
    ///
    /// Node-local derived state, like `established` and `handshake_pending`:
    /// `SessionEntry` carries no serde, so this is on no wire and is not part of
    /// session identity.
    filter_revalidated: FilterRevalidationStamp,
    /// #14120: matched INPUT-filter three-color policer handles for a
    /// host-bound (LocalDelivery) entry, captured at install. Host-bound
    /// flows never take the TX-selection leg that meters transit input
    /// policers and are never flow-cached, so the session entry is the only
    /// per-flow replay state: each LocalDelivery HIT re-meters these handles
    /// (mirrors the flow cache's `three_color_policers` replay). Empty for
    /// transit entries and for policer-free input filters. Node-local
    /// derived state — no serde, no wire.
    input_policers: crate::filter::CachedThreeColorPolicers,
    /// #8356: the `config_generation` this entry's ZONE-POLICY verdict was last
    /// derived under. `0` is UNVALIDATED and can never collide with a live
    /// generation, for the same reason `FilterRevalidationStamp::UNVALIDATED`
    /// cannot: the Go control plane's snapshot generation is a monotone counter
    /// starting at 1, and `classify_metadata` additionally requires
    /// `snapshot_installed`.
    ///
    /// Freshness also includes `policy_scheduler_expired`, the lease phase
    /// sampled for the current poll pass. Unlike `filter_revalidated`, policy
    /// freshness is not keyed by logical ingress ifindex: a zone-policy verdict
    /// uses the entry's (from_zone, to_zone) pair, not the interface a packet
    /// happened to arrive on.
    ///
    /// Read only for the FORWARD direction. The reverse companion carries
    /// SWAPPED zones (`afxdp/shared_ops.rs`, `afxdp/poll_descriptor/mod.rs`
    /// both build it with `ingress_zone`/`egress_zone` exchanged), and this is a
    /// STATEFUL firewall: the reply is permitted because the session exists, not
    /// because a policy admits (to_zone -> from_zone). Re-deriving on the
    /// reverse entry would deny the reply of every ordinary one-way-permitted
    /// flow. See `poll_descriptor/policy_revalidation.rs`.
    ///
    /// Node-local derived state, like `filter_revalidated` beside it:
    /// `SessionEntry` carries no serde, so this is on no wire and is not part of
    /// session identity.
    policy_revalidated_gen: u64,
    /// Compiled AppID catalog epoch for the label in the node-local conntrack
    /// mirror. Zero means the label has not been reconciled on this node.
    app_id_catalog_epoch: u64,
    /// Whether this entry's scheduler-bound policy was validated during an
    /// expired scheduler-lease phase.
    policy_scheduler_expired: bool,
    /// #10507: receiver-local provenance for the zone-policy stamp. This is
    /// intentionally not carried on the HA wire.
    policy_revalidation_kind: PolicyRevalidationKind,
    /// #2120: the RG epoch (`rg_epochs[owner_rg_id]`, or the node-level
    /// `rg_epochs[0]` for `owner_rg_id <= 0`) recorded the last time this
    /// entry was self-healed (the expire pass observed this node START
    /// forwarding the RG). The expire pass compares the current epoch
    /// against it to detect the activation edge and fire the self-heal
    /// re-stamp exactly once per activation. This field is NOT
    /// write-once — it is reset and re-stamped over the entry's life:
    ///   - SELF-HEAL stamps it to the current epoch (the only write that
    ///     records a live epoch).
    ///   - `install` / `upsert_synced`, `update_session` (real-traffic
    ///     refresh), and `refresh_for_ha_transition` (promotion refresh)
    ///     RESET it to 0. A reset means "epoch unknown; re-stamp on the
    ///     next SELF-HEAL", and is load-bearing: it guarantees the first
    ///     forwarding pass after any epoch-bumping activation observes
    ///     `current_epoch != seen_rg_epoch` and fires the self-heal.
    /// The HOLD branch deliberately does NOT write it — the worker reads
    /// the HA map and `rg_epochs` as separate loads, so a HOLD can see an
    /// old (inactive) map with a new (already-bumped) epoch; stamping that
    /// epoch on a hold would make the next (active-map) pass skip the
    /// self-heal and age the synced session (the Codex old-map/new-epoch
    /// race). An epoch of 0 is the standalone / never-self-healed default.
    seen_rg_epoch: u32,
    /// #2120: monotonic timestamp (ns) at which this entry FIRST entered
    /// the held (non-forwarding standby) state, or 0 when not held. The
    /// stale-synced ceiling measures the hold duration from here, NOT
    /// from `last_seen_ns`, so a self-heal re-stamp on a flapping RG
    /// cannot reset the leak clock. Cleared (→0) ONLY when the entry
    /// genuinely leaves the held world: real-traffic refresh
    /// (`update_session`), promotion refresh
    /// (`refresh_for_ha_transition`), or re-import (`upsert_synced`) —
    /// except an anchor-preserved same-id re-import (#16043), which is a
    /// pure snapshot resend and carries the clock over.
    first_held_ns: u64,
    /// #2501: per-session forward/reverse byte and packet counters,
    /// accumulated on the AF_XDP forwarding hot path. Forward = the
    /// initiator→responder direction (the direction the session was keyed
    /// in); reverse = the reply direction (`metadata.is_reverse` packets).
    ///
    /// These are PLAIN `u64`s, not atomics: the `SessionTable` is
    /// worker-owned and single-threaded (every increment site runs under
    /// `&mut self` on the owning worker — see the `create_drops` /
    /// `admission_refused` precedent above), so a session entry is never
    /// touched by two cores concurrently. The hot-path cost is a single
    /// `saturating_add` per counter (no allocation, no atomic, no
    /// cross-core cache-line traffic). They are surfaced two ways without
    /// any new wire field:
    ///   - periodically mirrored into the BPF conntrack map by
    ///     `refresh_bpf_conntrack_last_seen` (~1s GC cadence) so `show
    ///     security flow session` reports live volume;
    ///   - snapshotted onto the close `SessionDelta` so the SESSION_CLOSE
    ///     RT_FLOW frame (#2460) carries the real NetFlow/IPFIX volume in
    ///     the already-reserved [56:64]/[64:72]/[112:120]/[120:128] wire
    ///     slots (previously hard-zeroed with `(#2501)` markers).
    counters: SessionCounters,
    /// #14937/#16489: packet-total (`fwd+rev`) baseline for the CLOSING
    /// counter-retention check. Seeded with the forward total at the
    /// pair's first transition into CLOSING (local close stamps, the
    /// HA-promote stamp, and — for an import that arrives CLOSING —
    /// the carried wire total), then advanced by each expiry pass that
    /// retains on counter evidence. Change since the baseline — not
    /// historic level — is the activity signal: a quiet flow's
    /// pre-close volume must not retain it. Forward entry only
    /// (counters fold there); 0 for a not-yet-closing entry.
    closing_counters_seen: u64,
    /// #18722/#18742: per-row baselines for the node-level retention arm,
    /// one per evidence contributor. A PRESENT contributor whose count or
    /// shared-row incarnation changed is recent service; an absent contributor
    /// is neither activity nor silence. The last-change clock is not advanced
    /// by the bounded cadence grace, so a frozen source still ages out.
    node_served_seen_local: u64,
    node_served_seen_shared: u64,
    node_served_seen_shared_session_id: u64,
    node_served_seen_shared_generation: u64,
    node_served_last_change_ns: u64,
    /// #2749: the IP ToS byte observed on the FORWARD direction of this
    /// session (DSCP in the high 6 bits, ECN cleared — the shim meta carries
    /// only the 6-bit DSCP). Stamped from `meta.dscp << 2` on every forward
    /// packet (`account_packet`, last-wins — DSCP is stable for the life of a
    /// flow in practice), 0 until the first forward packet is accounted.
    /// Snapshotted onto the close `SessionDelta` so the SESSION_CLOSE RT_FLOW
    /// frame carries the real NetFlow/IPFIX class-of-service value. A plain
    /// `u8` for the same worker-owned single-threaded reason as `counters`.
    observed_tos: u8,
    /// #2749: the OR of every TCP control-flag byte seen on this session, in
    /// BOTH directions (`account_packet` ORs `meta.tcp_flags` on every
    /// forwarded packet). Yields the cumulative `tcpControlBits` a collector
    /// expects (SYN|ACK|FIN|RST|… over the flow). 0 for non-TCP flows.
    observed_tcp_flags: u8,
    /// #4915: the STABLE, node-unique flow identity carried by this entry.
    /// Ordinary sessions allocate it; a reverse companion adopts the exact
    /// full ID of its forward entry. The two direction keys distinguish the
    /// halves, while sharing the ID preserves the flow incarnation including
    /// its worker namespace. Write-once — never re-stamped — so a reused tuple
    /// gets a distinct ID and both halves' RT_FLOW records remain correlatable.
    /// Harvested onto Open/Close `SessionDelta` and encoded at RT_FLOW
    /// [152:160]. The high 16 bits namespace the ID by worker and the low 48
    /// bits are that worker's monotonic counter. 0 remains the unknown/legacy
    /// sentinel; only an import without a carried ID allocates locally.
    session_id: u64,
    /// #9901 (F-077): GCRA theoretical-arrival-time gating embedded ICMP
    /// error delivery FOR this session (burst 64 / rate 64/s — see
    /// `ICMP_ERROR_BURST`). Without it, one quoter can steer an UNBOUNDED
    /// error stream onto a live session (forged PTB/TE as a PMTUD /
    /// throughput weapon). Init 0 = full by construction (a fresh session
    /// delivers its first 64 errors immediately). A plain `u64`, not an
    /// atomic: the table is worker-owned and single-threaded. Node-local
    /// derived state, like `established`: `SessionEntry` carries no serde,
    /// so this is on no HA wire and a peer re-derives its own budget.
    last_icmp_error_tat: u64,
    /// #15753: per-direction TCP sequence tracking for RST/FIN validation.
    /// This entry's own send next-seq / ack (peer window edge) and whether
    /// any seq was observed. Node-local, no wire. `rcv_nxt` is this
    /// direction's send-end (seq+payload high-water as sent); `rcv_wnd` is
    /// this direction's advertised window capped by maximum-window.
    tcp_rcv_nxt: u32,
    /// #16040 fold: the ENDPOINT's receive-next for this direction, as
    /// acknowledged by the companion direction's ACK field (SYN-ACK ack =
    /// ISN+1, later ACKs acknowledge delivered data). Distinct from the
    /// observed send-end above: segments sent but lost downstream are in
    /// the send-end but not yet in the endpoint's rcv_nxt, and a
    /// legitimate RST from the sender carries the endpoint's rcv_nxt.
    /// 0 / `peer_rcv_nxt_seen == false` until an ACK-bearing companion
    /// segment is observed. Node-local, no wire.
    tcp_peer_rcv_nxt: u32,
    tcp_rcv_wnd: u32,
    tcp_seq_seen: bool,
    /// #19211: highest ACK observed on segments sent IN THIS DIRECTION (which
    /// acknowledges bytes the COMPANION direction sent). Stored locally on
    /// this entry so a forward flow-cache hit records client ACKs inside its
    /// existing single-entry borrow — zero companion lookup or extra key hash
    /// on the hot path (#18533). Combined with `companion.tcp_peer_rcv_nxt`
    /// in `tcp_closing_seq_verdict` on RST teardown. Node-local, no wire.
    tcp_ack_high: u32,
    tcp_ack_high_seen: bool,
    /// #16042 / #19228: inclusive SYN ACK interval `[start, start + span]` of
    /// THIS direction's SYN (`start = ISN + 1`, `span = SYN payload_len`,
    /// capped at `TCP_PEER_ACK_MAX_SPAN`), or absent
    /// (`tcp_peer_ack_span == TCP_PEER_ACK_SPAN_NONE`) when no SYN was
    /// observed/seeded for this direction (mid-stream pickup, HA import).
    /// Handshake promotion/completion validates a SYN-ACK/completing segment's
    /// ack against the COMPANION entry's interval (collapsing to exact
    /// `ISN + 1` for a bare SYN, and allowing RFC 7413 §4.2
    /// `[ISN + 1, ISN + 1 + payload]` for SYN+data without shrinking on
    /// bare-SYN retransmits). When the companion range is known and the
    /// segment ack was parsed, an out-of-range ack MUST NOT promote/complete.
    /// When either is unknown the gate fails open — the pair stays on the
    /// opening window, so the abuse window is bounded. Node-local, no wire: a
    /// peer re-derives its own from the SYNs it observes; an HA import
    /// therefore starts with unknown evidence and its first completing segment
    /// is flags-only (fail-open), never fail-closed.
    /// Stored as `(u32, u16)` using `TCP_PEER_ACK_SPAN_NONE` as the absent
    /// sentinel, and `tcp_peer_rcv_nxt_seen`/`tcp_syn_seen` packed in
    /// `tcp_aux_flags`, so `SessionEntry` stays pinned at 648 B
    /// (#18722/#19211/#19228).
    tcp_peer_ack_start: u32,
    tcp_peer_ack_span: u16,
    /// #15947 (H29-02): RFC 7323 window-scale shift learned from this
    /// direction's SYN (WSOPT kind 3), or None until a SYN carrying the
    /// option is noted. Node-local, no wire — a peer re-derives its own
    /// from the SYNs it observes. Without it the tracked window was the
    /// raw u16 header value, so every `maximum-window` above 64K was a
    /// no-op and scaled windows were understated by the shift.
    tcp_window_scale: Option<u8>,
    /// Packed TCP sequence/handshake bitflags (`TCP_AUX_PEER_RCV_NXT_SEEN`,
    /// `TCP_AUX_SYN_SEEN`).
    tcp_aux_flags: u8,
    /// True only when BOTH directions offered WSOPT (RFC 7323 requires
    /// bilateral negotiation before either window field is scaled).
    tcp_ws_negotiated: bool,
    /// #16217 (fabric adoption): this row was materialized/served by the
    /// fabric-adoption path — the adoption gate proved the tuple Established
    /// with this node as RG owner post-takeover. Session-hit re-resolves for
    /// an adopted row run with the adopted HA-enforcement exemption (the
    /// receiving worker's HA snapshot may still read the egress RG inactive);
    /// non-adopted rows never carry this flag and stay fail-closed. Set ONLY
    /// by `mark_fabric_established` from the poll adoption site (and by the
    /// adoption resolve's own materialization); never on an HA wire.
    /// #16217 (Wire18, B2): the mark is a CLAIM, re-validated on every hit
    /// against CURRENT RG ownership (`revalidate_fabric_established` on the
    /// row's stored decision) — once the egress RG departs again the claim
    /// lapses and the flow converts toward the fabric again (failback).
    fabric_established: bool,
    /// #16615/#17683: exact persistent lease incarnation held by this session.
    /// Release validates both allocator and incarnation before decrementing.
    persistent_lease_hold: Option<crate::nat::PersistentLeaseHold>,
}

/// Snapshot of one live half after a policy rebind. The worker uses this
/// narrow copy to restamp the shared-session and BPF mirrors without exposing
/// the worker-owned `SessionEntry`.
#[derive(Clone, Debug)]
pub(crate) struct PolicyRebindEntry {
    pub(crate) key: SessionKey,
    pub(crate) decision: SessionDecision,
    pub(crate) metadata: SessionMetadata,
    pub(crate) origin: SessionOrigin,
    pub(crate) protocol: u8,
    pub(crate) tcp_flags: u8,
    pub(crate) session_id: u64,
    pub(crate) tcp_close_class: u8,
}

/// Accounting and close-state fields harvested before an explicit removal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionCloseSnapshot {
    pub(crate) policy_generation: u64,
    pub(crate) created_ns: u64,
    pub(crate) last_seen_ns: u64,
    pub(crate) counters: SessionCounters,
    pub(crate) observed_tos: u8,
    pub(crate) observed_tcp_flags: u8,
    pub(crate) session_id: u64,
    pub(crate) tcp_close_class: u8,
    pub(crate) tcp_handshake_state: u8,
    /// #19583: L7 DPI resolved `app_id` captured before explicit removal.
    pub(crate) dpi_app_id: u16,
}

/// #2501: per-session traffic accounting, split by direction. A `Copy`
/// snapshot type so callers can read the four counters out of a session
/// entry in one move (the BPF-map refresh and the close-delta harvest both
/// need the whole set).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionCounters {
    pub(crate) fwd_packets: u64,
    pub(crate) fwd_bytes: u64,
    pub(crate) rev_packets: u64,
    pub(crate) rev_bytes: u64,
}

impl SessionCounters {
    /// #16019: true once any reverse-direction packet was accounted.
    /// Reverse packets fold onto the forward entry (`account_packet`),
    /// so this is the exact never-replied signal for non-TCP flows,
    /// independent of how `established` was seeded at install.
    #[inline]
    pub(crate) fn replied(&self) -> bool {
        self.rev_packets > 0
    }
}

impl SessionCounters {
    /// Account a single forwarded packet of `len` bytes in the given
    /// direction. `saturating_add` so a (practically impossible) overflow
    /// pins at `u64::MAX` rather than wrapping a volume counter to a tiny
    /// value — branchless, predictable codegen on the hot path.
    #[inline]
    fn account(&mut self, is_reverse: bool, len: u64) {
        if is_reverse {
            self.rev_packets = self.rev_packets.saturating_add(1);
            self.rev_bytes = self.rev_bytes.saturating_add(len);
        } else {
            self.fwd_packets = self.fwd_packets.saturating_add(1);
            self.fwd_bytes = self.fwd_bytes.saturating_add(len);
        }
    }
}

/// #964 Step 1: slab-resident record. Holds the canonical
/// SessionKey alongside the SessionEntry so any handle resolves to
/// both. Required because find_forward_nat_match() etc. must return
/// the canonical key, and lookup_with_origin's wheel push_to_wheel
/// needs the canonical key after dropping the entry borrow.
#[derive(Clone, Debug)]
struct SessionRecord {
    key: SessionKey,
    entry: SessionEntry,
}

/// The `session_id` high-16 NAMESPACE value RESERVED for the Go control plane
/// (#6198). `nextUserspaceSyncedSessionID`
/// (`pkg/daemon/daemon_ha_userspace_convert.go`) mints
/// `0xFFFF << 48 | counter48` for the peer-synced sessions the daemon installs,
/// and those land in the SAME BPF conntrack mirror field this table stamps. A
/// `SessionTable` must never take this as its namespace — see
/// `set_session_id_namespace`, which enforces it.
pub(crate) const CONTROL_PLANE_SESSION_ID_WORKER_HI: u64 = 0xFFFF;

/// #6311: bit position, WITHIN the 16-bit session-id namespace field, of the
/// NODE discriminator. The namespace is `node_bit << 15 | worker_id`, so the
/// worker half narrows from 16 bits to 15 — still ~256x the hard cap on worker
/// ids (`MAX_NAT_HOLDER_WORKERS` = 128, enforced where `binding.worker_id` is
/// minted in `server/helpers/planning.rs`), so nothing real loses room.
pub(crate) const SESSION_ID_NODE_BIT_SHIFT: u32 = 15;

/// #6311: the largest worker id representable in the narrowed worker half. A
/// worker id above this would carry into the node bit and mint ids in the PEER's
/// namespace — a silent cross-node collision, strictly worse than the aliasing
/// the pre-#6311 mask produced, so `set_session_id_namespace` refuses it rather
/// than masking it away.
pub(crate) const SESSION_ID_MAX_WORKER: u64 = (1u64 << SESSION_ID_NODE_BIT_SHIFT) - 1;


/// #9901 (F-077): per-session embedded-ICMP-error budget — burst 64 at rate
/// 64/s. Sized for mtr (30 same-session probes/second all pass) and
/// traceroute multi-quoter same-id sessions: a 1s min-interval would break
/// both, while 64/64 bounds a forgery flood to ~64 deliveries per session
/// per burst. Enforced by `SessionTable::note_icmp_error_delivered` in ONE
/// u64 TAT per session (init 0 = full by construction).
const ICMP_ERROR_BURST: u64 = 64;
/// 1e9 / 64 — exact (15_625_000ns).
const ICMP_ERROR_INTERVAL_NS: u64 = 1_000_000_000 / 64;
const ICMP_ERROR_HORIZON_NS: u64 = ICMP_ERROR_INTERVAL_NS * (ICMP_ERROR_BURST - 1);
/// #9901 (F-077): cap on the error-budget side table (shared/peer matches
/// with no local entry). At cap the insert path prunes fully-recovered
/// budgets, then conservatively REFUSES unknown keys (suppressed + counted)
/// rather than evicting — evict-and-admit would let a 1025-key round-robin
/// exceed 64/s per session indefinitely. 1024 bounds the worst-case scan
/// and memory while dwarfing any legitimate concurrent peer-error population.
const ICMP_ERROR_SIDE_TABLE_CAP: usize = 1024;

/// #9901 (F-077): embedded ICMP errors suppressed by the per-session GCRA —
/// errors that MATCHED a session but were over that session's 64/64 budget.
/// Bumped in `icmp_error_tat_take`, the single consume site. Read as a delta
/// in tests; surfaced as
/// `xpf_userspace_embedded_error_per_session_suppressed_total`.
pub(crate) static EMBEDDED_ERROR_PER_SESSION_SUPPRESSED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// #14374 (DR4-H2): reverse-NAT matches refused because a second distinct
/// forward candidate passed every check — the tenants share one egress
/// domain, so no truthful winner exists. Bumped once per refused lookup in
/// both first-wins matchers; surfaced as
/// `xpf_userspace_nat_reverse_ambiguous_total`.
pub(crate) static NAT_REVERSE_AMBIGUOUS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// #16014 fold-2: the ONE mutex serializing tests that sample
/// `NAT_REVERSE_AMBIGUOUS_TOTAL` (delta assertions). Module scope beside
/// the counter — a function-local static is unnameable from other tests
/// and serializes nobody (#6872). Every test that moves OR reads this
/// counter through an ambiguous lookup must hold it, otherwise parallel
/// tests inflate each other's deltas. Poison is recovered: a panicking
/// sibling has already failed on its own terms.
#[cfg(test)]
pub(crate) fn nat_reverse_ambiguous_test_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Single-TAT GCRA consume on a worker-owned `u64` (no atomics: every call
/// site runs under `&mut` on the owning worker). Init 0 = full: `0 -
/// horizon` saturates to 0, which is `<=` any `now`. On deny bumps the
/// suppression counter; the caller drops the error.
fn icmp_error_tat_take(tat: &mut u64, now_ns: u64) -> bool {
    if tat.saturating_sub(ICMP_ERROR_HORIZON_NS) > now_ns {
        EMBEDDED_ERROR_PER_SESSION_SUPPRESSED_TOTAL.fetch_add(1, AtomicOrdering::Relaxed);
        return false;
    }
    *tat = (*tat).max(now_ns).saturating_add(ICMP_ERROR_INTERVAL_NS);
    true
}
/// Inverse of `icmp_error_tat_take` for a charge whose error was NOT
/// delivered (policy-refused, TTL-expired, or CoS-dropped AFTER the matcher
/// took its token — #10667). A take sets `tat = max(old, now) + interval`,
/// so subtracting one interval restores `max(old, now)`: exact when the
/// budget was live (`old > now`), and full-equivalent when it was idle
/// (`old <= now` — `now` admits the same future takes as `0`, since time
/// never runs backward). Pairing is single-take to single-refund: every
/// matcher `Match` flows to exactly one terminal outcome, and only the
/// non-delivery terminals refund. A double refund would mint credit — the
/// call sites return/`continue` immediately after refunding so no `Match`
/// can reach two of them. Never inserts: a missing slot means the take
/// denied (no `Match`, nothing owed) — fail-closed, nothing to restore.
fn icmp_error_tat_refund(tat: &mut u64) {
    *tat = tat.saturating_sub(ICMP_ERROR_INTERVAL_NS);
}

/// #9856: why a removal is happening — gates tombstone capture.
///
/// Only `Terminal` (the session is really gone) logs a tombstone for the
/// export window. `Replace` (same-key reinstall eviction) and `Transfer`
/// (ownership handoff to another table) suppress it: the key lives on,
/// and a close for the evicted incarnation would race the replacement's
/// open with no inter-channel ordering (key-matched application would
/// kill the live incarnation). Replacement convergence comes from
/// overwrite + the replacement's ordered incremental open instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RemovalKind {
    /// Genuine terminal removal (expire, teardown, purge, RST, synced
    /// delete): harvest a tombstone if export-visible.
    Terminal,
    /// Same-key eviction for an incoming local reinstall: the old
    /// incarnation dies but the key lives on — no tombstone.
    Replace,
    /// Ownership transfer out (`take_synced_local`): the entry continues
    /// elsewhere — no tombstone (moot under the ownership filter anyway,
    /// since transfers only take peer-synced entries).
    Transfer,
}

/// One removed entry returned to the worker for per-session NAT teardown.
#[derive(Clone)]
pub(crate) struct PressureShedSession {
    pub(crate) key: SessionKey,
    pub(crate) decision: SessionDecision,
    pub(crate) is_reverse: bool,
    /// #12862: victim incarnation id (write-once, minted per install).
    /// Compared inside the shared-removal lock: a same-tuple replacement
    /// carries a different id and is never torn down in the victim's place.
    pub(crate) session_id: u64,
    pub(crate) ingress_zone: u32,
    pub(crate) egress_zone: u32,
    pub(crate) ingress_zone_check: u32,
    pub(crate) egress_zone_check: u32,
    pub(crate) ingress_ifindex: u32,
    pub(crate) ingress_vlan_id: u16,
    pub(crate) owner_rg_id: i32,

    /// #17683: pressure teardown must retain the exact granted lease hold.
    pub(crate) persistent_lease_hold: Option<crate::nat::PersistentLeaseHold>,
    pub(crate) policy_id: u32,
}

pub(crate) type PressureShedSessions = SmallVec<[PressureShedSession; 2]>;
/// A conntrack row whose teardown lost exclusive tuple admission.
///
/// Retried under a bounded tuple lease; `session_id` fences a replacement
/// incarnation from a delayed key-only deletion.
pub(crate) struct DeferredConntrackDelete {
    pub(crate) key: SessionKey,
    pub(crate) session_id: u64,
}

pub(crate) type DeferredConntrackDeletes = SmallVec<[DeferredConntrackDelete; 2]>;


#[derive(Clone)]
struct PMechReservationRecord {
    owner_worker: u32,
    owner_generation: u64,
    plan_expiry_ns: u64,
    forward_key: SessionKey,
    reverse_key: SessionKey,
    reserved_slots: usize,
    session_ids: [u64; 2],
    install_epochs: [u64; 2],
    counted_limit: bool,
    ingress_zone: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
}

/// #19211: O(1) TCP header sequence/ack/window snapshot passed from the
/// flow-cache hit path into `probe_hit_inner` so established cached data and
/// peer ACKs keep closing-segment sequence validation (`tcp_closing_seq_verdict`)
/// current without adding any extra session-table hash lookup or L2/L3 frame
/// parse (#17268/#18533).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHitSeq {
    pub seq: u32,
    pub ack: u32,
    pub window: u16,
    pub max_window: u32,
}

/// #15947 fold: one session half's exact pre-probe state.
#[derive(Clone, Copy)]
struct ProbeHalfUndo {
    counters: SessionCounters,
    observed_tcp_flags: u8,
    observed_tos: u8,
    established: bool,
    handshake_pending: bool,
    syn_ack_first: bool,
    last_seen_ns: u64,
    last_packet_seen_ns: u64,
    expires_after_ns: u64,
    tcp_rcv_nxt: u32,
    tcp_peer_rcv_nxt: u32,
    tcp_peer_rcv_nxt_seen: bool,
    tcp_rcv_wnd: u32,
    tcp_seq_seen: bool,
    tcp_ack_high: u32,
    tcp_ack_high_seen: bool,
}

impl ProbeHalfUndo {
    #[inline]
    fn of(entry: &SessionEntry) -> Self {
        Self {
            counters: entry.counters,
            observed_tcp_flags: entry.observed_tcp_flags,
            observed_tos: entry.observed_tos,
            established: entry.established,
            handshake_pending: entry.handshake_pending,
            syn_ack_first: entry.syn_ack_first,
            last_seen_ns: entry.last_seen_ns,
            last_packet_seen_ns: entry.last_packet_seen_ns,
            expires_after_ns: entry.expires_after_ns,
            tcp_rcv_nxt: entry.tcp_rcv_nxt,
            tcp_peer_rcv_nxt: entry.tcp_peer_rcv_nxt,
            tcp_peer_rcv_nxt_seen: entry.tcp_peer_rcv_nxt_seen(),
            tcp_rcv_wnd: entry.tcp_rcv_wnd,
            tcp_seq_seen: entry.tcp_seq_seen,
            tcp_ack_high: entry.tcp_ack_high,
            tcp_ack_high_seen: entry.tcp_ack_high_seen,
        }
    }
}

/// #18533: `node_served_stamps` writes one deferring probe can make — the
/// completion stamp and the reverse-fold stamp in `probe_hit_inner`, and
/// nothing else on that path.
const PROBE_UNDO_STAMP_SLOTS: usize = 2;

/// #15947 fold: exact undo record for one deferring probe, keyed by
/// the producer's canonical (stored record) key so a translated-alias
/// packet identity resolves to the same record on admit and on drop.
///
/// #18533: captured LAZILY, each piece just before the probe first
/// mutates it, and from the borrow that mutates it wherever one exists.
/// The pre-#18533 record was an eager pre-probe snapshot of everything
/// the probe COULD touch, taken on every packet: the canonical record,
/// its companion (twice more for a reverse hit), the pressure-shed
/// membership and four node-served stamp keys, each its own key lookup.
/// A steady-state established forward hit touches only its own record,
/// so its undo is now `matched` alone, copied out of the probe's single
/// `record_by_key_mut` borrow. Restoring state the probe never wrote is
/// a no-op, so restoring only what was written is the same rollback.
struct ProbeUndo {
    canonical_key: SessionKey,
    /// The probed (canonical) record: always written — accounting on a
    /// forward hit, the reverse-only fallback charge, a refresh, or a
    /// completion. Captured inside the probe's own borrow.
    matched: ProbeHalfUndo,
    /// The companion half, captured before its first write: the forward
    /// entry a reverse hit charges (inside that charge's borrow), or the
    /// half a completion establishes/propagates to (one lookup, only on
    /// the completing packet).
    companion: Option<(SessionKey, ProbeHalfUndo)>,
    /// Pressure-shed membership of the pair's forward key, captured only
    /// on completion — the sole probe-path writer of that index
    /// (`propagate_tcp_state_to_companion` with `handshake_completed`).
    shed: Option<(SessionKey, bool)>,
    /// #16217 (GLM F1, Final5) / #18533: pre-write `node_served_stamps`
    /// values for each stamp key this probe wrote, returned by the write
    /// itself (`note_node_served_handshake_prior`), so a dropped probe
    /// restores them exactly instead of leaving Established evidence
    /// behind. Bounded fixed array, no heap allocation on the probe path.
    stamp_snapshots: [Option<(SessionKey, Option<(u8, u64)>)>; PROBE_UNDO_STAMP_SLOTS],
    /// #19046: deferred live-served admission stamp `(handle, session_id, now_ns)`
    /// withheld while a cached output-filter/policer drop is still possible;
    /// applied on admission in `emit_probe_hit_state_update` and discarded on
    /// `rollback_dropped_probe_hit`.
    deferred_live_served: Option<(usize, u64, u64)>,
    /// #19318: deferred sibling-counter sync `(handle, is_reverse, len, tcp_flags)`
    /// withheld until TX admission succeeds in `emit_probe_hit_state_update`,
    /// so a rolled-back drop never pollutes shared close counters.
    deferred_counter_sync: Option<(usize, bool, u64, u8)>,
}

impl ProbeUndo {
    /// Record the pre-write value of `stamp_key` unless this probe already
    /// wrote that key (the first capture is the pre-probe value).
    #[inline]
    fn capture_stamp(&mut self, stamp_key: &SessionKey, prior: Option<(u8, u64)>) {
        for slot in &mut self.stamp_snapshots {
            match slot {
                Some((key, _)) if key == stamp_key => return,
                Some(_) => {}
                None => {
                    *slot = Some((stamp_key.clone(), prior));
                    return;
                }
            }
        }
        debug_assert!(false, "#18533: more stamp writes than PROBE_UNDO_STAMP_SLOTS");
    }
}

/// #18533 test instrument: key-index lookups the deferring cache-hit
/// probe and its admission spend on OPTIONAL work, so a cell can prove the
/// steady-state established hit skips each one and the transition that
/// needs it still runs it.
#[cfg(test)]
#[derive(Default)]
struct ProbeCostProbes {
    /// `handshake_expected_ack_range` calls (#16042/#19228 companion SYN-range lookup).
    expected_ack: AtomicU64,
    /// Lookups made only to build the rollback undo (companion record
    /// and pressure-shed membership on a completing hit).
    undo_capture: AtomicU64,
    /// Canonical-key resolutions in `emit_probe_hit_state_update`.
    emit_resolve: AtomicU64,
    /// #18533 round 2: rollback undo records built by deferring probes.
    undo_records: AtomicU64,
}

/// #18562: a dropped table's seeds are gone, so are their directory rows (a
/// worker's table outlives no worker; the node directory outlives them all).
impl Drop for SessionTable {
    fn drop(&mut self) {
        self.punt_seeds.retire_table(self.punt_seed_table_token);
        self.detach_all_sibling_counter_slots();
    }
}

/// #19225: how an incremental (non-bulk) session-delta flush should approach
/// the lossless event stream at the current worker-loop timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IncrementalLosslessMode {
    /// No active connected-stall horizon: spend up to
    /// `WORKER_LOSSLESS_QUEUE_BUDGET` (sharing the iteration deadline, #19045).
    NormalWait,
    /// Connected-stall horizon is active and the pacing interval has elapsed:
    /// try a zero-wait probe (`Duration::ZERO`) without sleeping or arming the
    /// iteration deadline.
    ProbeZeroWait,
    /// Connected-stall horizon is active and inside the pacing window: skip
    /// the lossless stream push completely (zero lossless `producer_seq_lock`,
    /// zero lossless `EventFrame` allocation/encode, zero sleep) and latch
    /// out-of-sync so the delta still runs local/shared teardown, best-effort
    /// RT_FLOW emit, and RPC fallback mirroring while keeping `LossResync`
    /// owed.
    SkipDeferred,
}

/// #19225 (R1 Seat 1): consecutive `ProbeZeroWait` incremental successes
/// required to clear the stream-scoped probe horizon and restore `NormalWait`
/// when `LossResync` has 0 owned rows to export or is deferred (e.g. during
/// `CommandExport`). High enough that a slow slot-trickler freeing 1 slot/tick
/// resets to 0 on its next refusal instead of oscillating back to 1 s waits.
pub(crate) const INCREMENTAL_PROBE_RECOVERY_STREAK: u16 = 64;

pub(crate) struct SessionTable {
    /// #18550: reader for this worker's RG activation epochs (the same
    /// `rg_epochs` the wheel's SELF-HEAL gate reads through `ExpireHaContext`).
    /// `restamp_lapsed_peer_synced` records the current epoch exactly as the
    /// SELF-HEAL arm does, so an import-triggered re-stamp spends the
    /// activation edge and a revived row ages after ONE idle window. `None`
    /// (a table built outside a worker) leaves `seen_rg_epoch` untouched.
    /// Wired once in `worker_loop_setup`.
    rg_epoch_reader: Option<std::sync::Arc<dyn Fn(i32) -> u32 + Send + Sync>>,
    /// #18562: the node's punt-seed directory. `new()` gives a table a
    /// private one; `worker_loop` wires every worker of the node to the ONE
    /// in `SharedSessionOwnerRgIndexes::punt_seeds`. Written only by
    /// `insert_record` / `remove_entry` / `refresh_in_place` / `Drop` below.
    punt_seeds: std::sync::Arc<PuntSeedDirectory>,
    /// #18562: this table's identity in `punt_seeds` (retire fence).
    punt_seed_table_token: u64,
    /// #7699: the PPTP call associations THIS worker can resolve.
    ///
    /// Per-worker, and deliberately not shared behind a lock: `resolve` runs on
    /// the data path for every PPTP GRE packet, and this tree keeps the packet
    /// path lock-free (shared maps exist only for HA import). Workers are fed
    /// by `WorkerCommand::InstallPptpCall`, per-call CDN and control-channel
    /// forget commands, so every worker holds the same set and a call resolves
    /// on whichever worker RSS lands its data packets on — which is generally
    /// NOT the one that saw its control channel.
    ///
    /// It lives inside `SessionTable` because it is per-worker session-identity
    /// state with exactly this lifetime, and because `SessionTable` is already
    /// threaded `&mut` through the drain — a separate parameter would be the
    /// same data with more plumbing.
    pptp: crate::session::pptp::PptpAssociations,
    /// #964 Step 1: slab-allocated session storage. Indexed by u32
    /// handle. Replaces the prior `sessions: FxHashMap<Key, Entry>`.
    entries: slab::Slab<SessionRecord>,
    /// #6297: high-watermark of the live slot extent — `1 + the highest
    /// slot index this slab has ever handed out`. The budgeted conntrack
    /// refresh (`iter_with_idle_budgeted`) bounds its round-robin walk to
    /// this instead of `entries.capacity()`. The slab NEVER shrinks
    /// (`capacity()` is monotonic, no `shrink_to_fit`), so after a
    /// session-count spike drains, `capacity()` stays at the doubled peak
    /// and the walk re-visits tens of thousands of now-vacant slots every
    /// 10s cycle. The watermark tracks the true peak extent instead, which
    /// is <= `capacity()` (the Vec doubles past the peak), so the walk
    /// wraps at the live extent.
    ///
    /// INVARIANT: `slot_high_watermark >= 1 + every currently-occupied slot
    /// index` at all times. Maintained by bumping it on every insert
    /// (`insert_record`); it is NEVER shrunk on removal. A slightly-high
    /// watermark only costs a few skipped vacant visits (safe), but if it
    /// EVER dropped below a live slot, that session's `last_seen` would
    /// stop being mirrored into the BPF conntrack map and the entry would
    /// look idle — a premature-expiry correctness bug. So: only grow it,
    /// never let it fall below an occupied slot.
    slot_high_watermark: usize,
    /// #964 Step 1: forward-key → handle. Replaces the
    /// `sessions` HashMap's key-to-entry mapping.
    key_to_handle: SeededKeyMap<u32>,
    /// Bare five-tuple → lowest live slab handle for delayed-Close identity.
    bare_tuple_index: SeededBareTupleIndex,
    /// Forward keys for local sessions that have not been replied to (TCP handshake incomplete, or no reverse packet for other protocols).
    /// Seeded and maintained with insert, promotion, and removal so pressure
    /// arbitration does not scan the session table.
    pressure_shed_unreplied: SeededKeyMap<()>,
    /// #13643: locally removed sessions awaiting tuple-gated teardown after
    /// contention. Replayed at the next admission point to avoid orphaning
    /// allocator holds and kernel/shared rows indefinitely.
    deferred_pressure_shed: PressureShedSessions,
    deferred_conntrack_deletes: DeferredConntrackDeletes,
    /// #9951: per-session inter-VRF leak incarnation, kept outside
    /// `SessionDecision` so the WAN-pinning decision and its wire shape remain
    /// unchanged. Only sessions created on this worker are stamped; peer
    /// imports are re-resolved on receipt before they can forward.
    leak_incarnations: SeededKeyMap<u64>,
    /// #964 Step 1: secondary indices map to u32 handles, not full keys.
    /// #4399: `nat_reverse_index` is a 1:N multimap (`SeededReverseIndex`) —
    /// a bucket of handles per reverse key — so a reverse-key collision keeps
    /// BOTH colliding forward sessions resolvable instead of displacing the
    /// earlier one. `find_forward_nat_match` validates each candidate against
    /// the full reply tuple.
    nat_reverse_index: SeededReverseIndex,
    /// #9506: IPsec forward candidates indexed by their reverse tuple with the
    /// discriminator removed. Native candidates stay in `nat_reverse_index`,
    /// avoiding a second full-population index while the reply resolver merges
    /// both buckets under `IPSEC_INNER_ALIAS_BUCKET_BOUND`.
    reply_alias_index: SeededReplyAliasIndex,
    /// #4438: `forward_wire_index` is a 1:N multimap (`SeededForwardWireIndex`)
    /// — a bucket of forward handles per forward-wire key — so a forward-wire
    /// collision (interface-mode SNAT with no port translation, and the other
    /// non-bijective NAT classes) keeps BOTH colliding forward sessions
    /// resolvable instead of displacing the earlier one.
    /// `find_forward_wire_match_with_origin` validates each candidate against
    /// the full forward-wire tuple.
    forward_wire_index: SeededForwardWireIndex,
    /// #4438: `reverse_translated_index` is a 1:N multimap
    /// (`SeededReverseTranslatedIndex`) — a bucket of reverse handles per
    /// translated (alias) key — so a translated-key collision keeps BOTH
    /// colliding reverse sessions resolvable instead of displacing the earlier
    /// one.
    reverse_translated_index: SeededReverseTranslatedIndex,
    /// Latched when a direct `key_to_handle` insert collides with a key present
    /// in `reverse_translated_index`, keeping `via_alias` slab-handle hints
    /// shadow-proof in O(1) on the hot path.
    has_shadowed_reverse_alias: bool,
    /// #10130/#10674: forward-session handles indexed by reply fragment
    /// family and addresses before reverse NAT. Ports are absent because a
    /// non-first fragment has no L4 header; its protocol is validated per
    /// candidate, or treated as unknown when metadata carries the shim's 255
    /// sentinel. #15087: each bucket is a hashed set plus per-protocol counts.
    l3_reverse_index: SeededL3ReverseIndex,
    /// #15087: hasher state for new `L3ReverseBucket` handle sets — the same
    /// per-process keyed seed the outer L3 map uses, retained because
    /// `HashMap::entry` cannot lend its own hasher to a new bucket.
    l3_bucket_hasher: HotPathSeededState,
    /// #964 Step 1: owner-RG sets keyed by handle (was Key).
    owner_rg_sessions: FxHashMap<i32, FxHashSet<u32>>,
    /// RGs demoted during the current ownership epoch. The owner-RG index is
    /// retained for transition scans, so the export walk needs this separate
    /// authority bit to reject stale same-RG bulk requests until activation.
    demoted_owner_rgs: FxHashSet<i32>,
    deltas: VecDeque<SessionDelta>,
    /// #19064: monotonic per-delta sequence numbers, 1:1 parallel with
    /// `deltas` (0 is reserved for requeued overflow chunks that must precede
    /// the remaining deferred overflow suffix). Lets the close barrier tell
    /// when every ring delta older than a deferred #10309 overflow suffix has
    /// drained/parked even under sustained budget-exhausting ring refills.
    delta_seqs: VecDeque<u64>,
    last_delta_seq: u64,
    /// #19064: reusable buffer of sequence numbers popped by the most recent
    /// `drain_deltas` call so `requeue_deltas_front` restores exact sequence
    /// numbers without allocating on steady-state drains.
    last_drained_seqs: Vec<u64>,
    /// #19047: live count of non-Close (`Open`/`Update`) entries currently
    /// queued in `deltas`, making `cancel_pending_non_close_deltas` an O(1)
    /// no-op when no non-Close delta is pending.
    pending_non_close_deltas: usize,
    /// #19047: monotonic total of non-Close deltas removed from `deltas` by
    /// `cancel_pending_non_close_deltas`, so housekeeping's overflow-requeue
    /// accounting does not under-count requeues when a retiring Close shrinks
    /// the ring in the same flush call.
    cancelled_non_close_deltas: u64,
    /// HA transition withheld by a deferring flow-cache probe until the
    /// packet survives output-filter/policer admission:
    /// `(admission_key, matched_key, class_before, handshake_before)`.
    /// #18520: keyed for admission/rollback by the PROBED packet's canonical
    /// key, which is what `emit_probe_hit_state_update` /
    /// `rollback_dropped_probe_hit` resolve. A reverse-hit completion through
    /// the #16223 companion arm transitions the FORWARD key (`matched_key`),
    /// so keying by `matched_key` alone meant the reverse packet's admission
    /// never published it (no HA Update, no handshake relay) and its rollback
    /// never discarded it.
    pending_probe_state_updates: Vec<(SessionKey, SessionKey, u8, u8)>,
    /// #15947 fold: exact pre-probe snapshots for deferring probes,
    /// held only until the cached verdict admits or drops the packet.
    pending_probe_undo: Vec<ProbeUndo>,
    /// #16217 (GLM B1): keys whose deferred probe completion was a
    /// handshake STAGE TRANSITION into Established — the only cache
    /// hits allowed to restamp the shared maps' packet-count
    /// evidence. Recorded in `probe_hit_inner` beside the deferred
    /// Update; consumed by `take_probe_stage_transition`. #18520: keyed
    /// by the probed packet's canonical (admission) key, like the
    /// deferred Update above — a forward key recorded by a reverse hit
    /// was never taken and accumulated for the life of the worker.
    /// `(admission_key, forward_key, forward_nat)`: the FORWARD pair the
    /// caller restamps — a reverse-hit completion must not restamp the
    /// shared maps keyed on the reverse tuple (that inserted a forward-wire
    /// alias cloned from the REVERSE row).
    pending_probe_stage_transitions: Vec<(SessionKey, SessionKey, crate::nat::NatDecision)>,
    last_gc_ns: u64,
    /// #18780: the last expiry call stopped at `EXPIRY_PASS_MAX_REAPS` /
    /// `EXPIRY_PASS_MAX_POPS` with due work left. The next call bypasses the
    /// `SESSION_GC_INTERVAL_NS` gate and resumes the wheel cursor, so a
    /// cohort drains over consecutive worker-loop iterations, not seconds.
    expiry_backlog: bool,
    max_sessions: usize,
    /// Raw session slots reserved by an outstanding IPsec install plan.
    reserved_session_slots: usize,
    timeouts: SessionTimeouts,
    /// #3527: per-screened-zone override of the global half-open
    /// (`tcp_opening_ns`) TCP timeout window, keyed by ingress zone id. Built
    /// from `security screen ids-option <p> tcp syn-flood timeout <N>` (the
    /// Junos half-completed-connection queue window) and pushed alongside
    /// `set_timeouts` from the worker's applied forwarding snapshot
    /// (`set_opening_overrides`). When a bare-SYN OPENING session's ingress
    /// zone has an entry here, `session_timeout_ns` reaps it at the override
    /// instead of `DEFAULT_TCP_OPENING_TIMEOUT_NS`, so a per-zone syn-flood
    /// `timeout` actually bounds how long that zone's half-opens linger. Config
    /// is identical on both HA nodes, so this is re-derived per node from the
    /// snapshot — it never crosses the session-sync wire (a synced session is
    /// imported ESTABLISHED, so the opening branch is never taken for it; see
    /// `upsert_synced_with_origin`). Empty = no zone configures a syn-flood
    /// timeout, byte-identical to pre-#3527.
    opening_overrides: FxHashMap<u32, u64>,
    /// #7212: the live `ValidationState::config_generation` this worker is
    /// forwarding under. The established-hit static input-filter revalidation
    /// compares a session's stamp against it, and `mark_filter_revalidated`
    /// writes it. Refreshed from the same `validation` the poll pass classifies
    /// packets against (`poll_binding_process_descriptor`), so the generation a
    /// session is stamped with and the generation it is compared to can never
    /// come from different publishes. `0` until the first poll pass, which is
    /// also `FilterRevalidationStamp::UNVALIDATED`'s generation and is never
    /// live.
    filter_revalidation_gen: u64,
    forwarding_revalidation_gen: ForwardingGenerationStamp,
    /// #8356: the live `config_generation` a zone-policy verdict is judged
    /// against, published once per poll pass from the SAME `ValidationState`
    /// the pass classifies packets with — so the stamp an entry carries and the
    /// generation it is later compared to can never come from different
    /// publishes. Separate from `filter_revalidation_gen` in ROLE but published
    /// from the same source; they are two independent verdicts and must not
    /// share a stamp, or one verdict's re-stamp suppresses the other's
    /// re-derivation.
    policy_revalidation_gen: u64,
    /// Compiled catalog identity published once per poll pass. Installed local
    /// sessions record this identity; imported sessions remain epoch-zero.
    app_id_catalog_epoch: u64,
    /// Scheduler-lease phase sampled once per poll pass. Together with the
    /// config generation, it determines zone-policy stamp freshness.
    policy_scheduler_expired: bool,
    epoch_counter: u64,
    expired: u64,
    create_drops: u64,
    /// #7919: why a by-key session lookup MISSED, split by cause.
    ///
    /// `record_by_key` / `record_by_key_mut` both bail SILENTLY on a miss
    /// (`None => return` at their call sites), so a flow whose key does not
    /// resolve is neither accounted nor touched and NOTHING says so. That is
    /// the measured shape of #7919: `show security flow session` reports
    /// `Pkts: 0, Bytes: 0` for a live transit flow while a sibling flow on the
    /// same box accounts perfectly, and every frozen row has `idle ~= age` —
    /// `last_seen` never moved either, which is only possible if BOTH
    /// `touch_if_stale` and `account_packet` missed the same lookup.
    ///
    /// Split by cause because the three need different fixes and the issue is
    /// explicit that guessing costs half the time. `AtomicU64` rather than the
    /// plain `u64` its sibling counters use because `record_by_key` takes
    /// `&self`.
    ///
    /// No handle in the key index at all — the session was never installed
    /// under this key, or was removed.
    #[cfg(test)]
    expiry_key_index_probes: AtomicU64,
    lookup_miss_no_handle: AtomicU64,
    /// A handle resolved but pointed outside the slab — a stale handle
    /// surviving its record.
    lookup_miss_stale_handle: AtomicU64,
    /// A handle resolved to a LIVE record whose stored key differs from the
    /// one asked for: the key index and the slab disagree, so the lookup finds
    /// a session and correctly refuses to account against it.
    ///
    /// CORRECTION: this was previously labelled "the interesting one for
    /// #7919". That is a prediction, not a fact, and it is wrong for the whole
    /// class of causes it was written for. `handle_for_key` is
    /// `key_to_handle.get(key)` over the WHOLE SessionKey, so a probe whose key
    /// differs in any field finds no entry at all and lands on
    /// `lookup_miss_no_handle`. Reaching THIS counter requires the index and
    /// the slab to disagree about a key that IS present — a reused-slot hazard,
    /// not a key-construction difference.
    ///
    /// Someone reading `no_handle` while primed to expect `key_mismatch` would
    /// reasonably conclude the session was never installed and go looking at
    /// the install path. Read the three as equals.
    lookup_miss_key_mismatch: AtomicU64,
    /// #1861 §5.1: pair-admission preflight refusals — one per REFUSED
    /// FLOW (not per missing slot). Bumped by `note_admission_refused`
    /// from the new-flow refusal arms when `can_admit` fails at/near
    /// `max_sessions`. Worker-owned, single-threaded — plain u64, no
    /// atomics (mirrors `create_drops`).
    admission_refused: u64,
    /// #1861 §5.2: impossible-by-construction release residuals — an
    /// install that failed AFTER a passing `can_admit` preflight on the
    /// same descriptor iteration. Expected to stay 0 forever; nonzero
    /// means the preflight/install pairing has a bug (debug builds panic
    /// via `debug_assert!` at the call sites instead, per the #1855
    /// contract). Plain u64 like `create_drops`.
    install_partial: u64,
    /// #9604: reverse-triggered re-derivation declines on invariant-violating
    /// input — a degenerate companion inversion or a forward-companion slot
    /// holding a reverse entry. Bumped by
    /// `note_policy_revalidation_loud_decline`, whose call sites pair it with
    /// `debug_assert!(false, ...)` per the #1855 contract. Worker-owned,
    /// single-threaded — plain u64, no atomics (mirrors `install_partial`).
    policy_revalidation_loud_declines: u64,
    delta_drops: u64,
    /// #2442: loss-of-sync latch. Set true the moment `push_delta` drops a
    /// delta because the ring is full (a HA-relevant open/close event that the
    /// downstream session-sync consumer will NEVER see). Cleared by
    /// `take_delta_loss`, which the worker loop calls once per drain cycle. A
    /// true value tells the worker "the incremental stream went lossy; rescan
    /// the table truth" — it triggers a full owner-RG export so the peer
    /// re-derives the session view from a complete snapshot instead of
    /// silently diverging. The latch is a single bool, so a burst that drops N
    /// deltas before the worker reads it raises EXACTLY ONE resync (debounce by
    /// construction — see `take_delta_loss`).
    delta_loss_pending: bool,
    /// #18780: the event stream refused a bulk (LossResync) push this cycle
    /// while CONNECTED, so the resync was re-armed and the running export
    /// should stop (`owe_resync_after_refused_export`).
    resync_export_refused: bool,
    /// #18780: a LossResync export is running; a refusal inside it records a
    /// resume point (`loss_resync_resume_slot`).
    loss_resync_exporting: bool,
    /// #18780/#19048: durable LossResync progress (episode-scoped). The slab
    /// slot of the first row a refused export did NOT deliver; the owed retry
    /// resumes there instead of at slot 0, so recurring consumer stalls cannot
    /// starve the suffix. Cleared by every FRESH loss episode
    /// (`note_fresh_delta_loss`) and by RG ownership flips
    /// (`activate_owner_rgs`, `demote_owner_rg`).
    loss_resync_resume_slot: Option<usize>,
    /// #18780/#19048: the next bulk push is a zero-wait probe.
    loss_resync_probe: bool,
    /// #19048/#19225: stream-scoped probe-first horizon. While `now_ns <= until`,
    /// both LossResync exports (including fresh loss episodes and post-RG-flip
    /// restarts from slot 0) AND incremental session-delta flushes treat the
    /// connected event stream as stalled and probe at zero wait instead of
    /// re-arming `WORKER_LOSSLESS_QUEUE_BUDGET` (1 s) on every worker iteration.
    /// Armed/refreshed on each connected-stream lossless timeout (incremental or
    /// bulk); cleared on clean export completion, on stream disconnect, or once
    /// `now_ns` passes the horizon.
    loss_resync_probe_until_ns: Option<u64>,
    /// #18780: a refused export defers its retry until this instant.
    loss_resync_not_before_ns: u64,
    /// #19225: earliest timestamp at which an incremental session-delta flush
    /// may issue a zero-wait stream probe while `loss_resync_probe_until_ns` is
    /// active, avoiding per-tick lossless `producer_seq_lock` contention and
    /// lossless frame allocation during a sustained stall.
    incremental_lossless_not_before_ns: u64,
    /// #19225 (R1 Seat 1): consecutive successful `ProbeZeroWait` incremental
    /// pushes since the last refusal; reaching
    /// `INCREMENTAL_PROBE_RECOVERY_STREAK` clears the stall horizon even when
    /// `LossResync` pushes 0 rows or is deferred.
    incremental_probe_ok_streak: u16,
    /// #19225: per-worker stderr warning throttle for incremental lossless
    /// failures so a sustained stall or disconnect does not issue a blocking
    /// `write(2)` on stderr on every probe tick.
    last_lossless_warn_ns: Option<u64>,
    suppressed_lossless_warns: u64,
    delta_drained: u64,
    /// #1760: cumulative count of NAT reverse-key displacement events on
    /// `nat_reverse_index`. Incremented whenever the per-flow secondary-
    /// index insert (`index_forward_nat_key_parts`, the `reverse_wire_key`
    /// insert) displaces a DIFFERENT handle for the same reverse key K —
    /// i.e. two distinct sessions resolved to the same external reverse
    /// tuple, the latent 1:N collision the #1758 research documented
    /// (interface-mode SNAT / DNAT-to-shared-backend / NAT64 / non-
    /// bijective static NAT — pool-mode SNAT is immune).
    ///
    /// This is a near-precise upper bound on live 1:N collisions, NOT an
    /// exact distinct-flow-pair count: it counts *bucket-growth* events
    /// (a distinct handle appended to an already-occupied reverse-key
    /// bucket), so a re-assert of the same handle on the per-packet refresh
    /// (#1753) does NOT re-count (the append dedups). A zero counter is
    /// strong evidence the collision never fires; a nonzero value quantifies
    /// how often two forward sessions shared one reverse key.
    ///
    /// #4399/#4438: the structural mitigation now ships — all three NAT
    /// session indexes (`nat_reverse_index`, `forward_wire_index`,
    /// `reverse_translated_index`) are 1:N multimaps, so a collision no longer
    /// DISPLACES the earlier session; both handles coexist in the bucket and
    /// the lookup walks them, validating each against the full tuple. This
    /// counter is retained as observability and, as of #4438, AGGREGATES
    /// bucket-growth across ALL THREE indexes (it was reverse-index-only
    /// before). Because one non-bijective flow-pair collides on several indexes
    /// at once (e.g. interface-mode SNAT collapses both `reverse_wire` and
    /// `forward_wire`), a single logical collision can bump this counter more
    /// than once — reinforcing its upper-bound, not-a-pair-census character.
    /// Worker-owned, single-threaded — plain u64, no atomics (mirrors
    /// `create_drops`).
    nat_reverse_key_collisions: u64,
    /// #6751: the subset of `nat_reverse_key_collisions` where the colliding
    /// sessions come from DIFFERENT internal sources.
    ///
    /// WHY THE SUBSET IS THE DECISION-GRADE NUMBER. The aggregate counts every
    /// reverse-key bucket growth, which is at least three populations with
    /// different fixes:
    ///
    ///   * two distinct internal hosts picking the same source port to the
    ///     same server under interface-mode SNAT — the #6751 cross-session
    ///     leak, and the ONLY one that PAT-on-collision fixes;
    ///   * ONE host reusing an ephemeral port while its previous session is
    ///     still resident — same bucket growth, no leak between hosts, and
    ///     PAT would not be the remedy;
    ///   * `port no-translation` / static SNAT pairs, which the allocator
    ///     admits DELIBERATELY because `AddressOnlyReverseKey` includes
    ///     dst_ip/dst_port (#6745 governs their steering row instead).
    ///
    /// The loss cluster reads 2 on the aggregate today with ONE LAN host
    /// configured, so the population it is actually producing is port reuse —
    /// which is exactly why the aggregate cannot answer "does the #6751 shape
    /// happen". This counter can: it is nonzero only when the colliding
    /// sessions have different `src_ip`.
    ///
    /// NOT a mode discriminator, and that is measured rather than deferred by
    /// preference: `NatDecision` is documented as wire-serialized over the HA
    /// fabric with "field shape and derive set must be preserved bit-for-bit",
    /// and its equality drives both the reindex decision (`old_nat !=
    /// decision.nat`) and whether NAT is applied to a packet at all (`nat !=
    /// NatDecision::default()`), so a mode bit cannot go there. Threading one
    /// through `install_with_protocol` instead would touch 120 call sites. So
    /// interface-mode and address-only pool mode stay indistinguishable here;
    /// distinct-source is the axis that is both free and decisive.
    ///
    /// Worker-owned, single-threaded — plain u64, no atomics, like its sibling.
    nat_reverse_key_collisions_distinct_src: u64,
    /// #965: bucketed timer wheel that mirrors `entries`. Pop one
    /// bucket per tick (1 s) instead of scanning the whole HashMap.
    /// Wheel entries hold `(SessionKey, scheduled_tick)` — NOT the
    /// slab handle, because wheel lazy-delete needs a stable
    /// identifier (slab handle reuse after remove+insert would point
    /// stale wheel entries at the wrong session). See
    /// docs/pr/964-session-multi-index/plan.md §"Wheel STAYS key-based".
    wheel: SessionWheel,
    /// #965: stats from the most-recent `expire_stale_entries` call.
    /// Reset at the start of each call. Used by unit tests to assert
    /// K-bounds and classification (scanned / dropped_stale /
    /// dropped_gone / expired / re_bucketed). Accumulator overhead
    /// is 4-5 increments per popped entry — sub-µs at typical loads.
    last_pop_stats: WheelPopStats,
    /// #13281: lifetime wheel-pop classifications, retained across GC sweeps.
    cumulative_pop_stats: WheelPopStats,
    /// #2134/#10985/#11057: optional destination-IP count gate. The source-IP
    /// map is always maintained for the default per-source quota.
    /// Set by `set_session_limit_active`, driven from the worker's applied
    /// forwarding/screen-profile snapshot.
    session_limit_active: bool,
    /// #18640: this table's slot in the node's HA fan-out, as (index, width).
    /// HA session sync installs every peer session on EVERY worker as a
    /// `SyncImport` copy, and demotion re-tags every worker's replica the same
    /// way. One logical session must charge the per-source quota once per
    /// node, as #10310 requires for local replicas, so only the worker this
    /// slot designates charges a fanned-out copy
    /// (`session_limit_charges_fanout_copy`). The default (0, 1) charges every
    /// copy: a single table, as in standalone tests, is the whole node.
    session_limit_shard_index: u32,
    session_limit_shard_width: u32,
    /// #18640: source-count decrements that found no count to take from. Always
    /// zero while increments and decrements agree; a nonzero value is a balance
    /// bug the saturating decrement would otherwise hide. Test builds only.
    #[cfg(test)]
    session_limit_dec_underflows: u64,
    /// #18640: the process-wide keyed hash that picks the charged worker. Every
    /// worker table is built from the same per-process seed, so they agree on
    /// the designation; the seed keeps an outsider from aiming flows at one
    /// worker's quota.
    session_limit_shard_hash: HotPathSeededState,
    /// #2134/#3122/#10310/#10985/#11057: per-source-IP count of present
    /// forward-direction logical sessions, keyed by ingress zone and source
    /// IP. Always maintained, including when no screen profile configures a
    /// session limit. HA-peer-synced sessions count; WorkerLocalImport
    /// replicas and transient local seeds do not.
    /// Evicted at zero so the map is bounded by distinct live (zone, IP) pairs.
    session_limit_src_counts: SeededZoneIpMap<u32>,
    /// PMech reservations participate in the same per-source limits as live
    /// forward sessions, so a pending install cannot overbook a configured cap.
    session_limit_src_reserved_counts: SeededZoneIpMap<u32>,
    /// Destination-side reservation mirror, maintained only when enabled.
    session_limit_dst_reserved_counts: SeededZoneIpMap<u32>,
    /// Token-indexed local half of the PMech reservation. The shared directory
    /// owns packet-path claims; this per-worker map owns table capacity.
    pmech_reservations: FxHashMap<u64, PMechReservationRecord>,
    /// #2134/#10985/#11057: optional per-(ingress-zone, destination-IP)
    /// mirror, maintained only when destination-session limits are configured.
    session_limit_dst_counts: SeededZoneIpMap<u32>,
    /// #4915: per-worker monotonic session-id counter. Starts at 1 (so a real
    /// id is never 0 — 0 is the "unknown" wire sentinel) and is bumped once per
    /// `alloc_session_id`. Worker-owned and single-threaded like every other
    /// counter here, so a plain `u64` (no atomic). Combined with
    /// `session_id_worker_hi` to form the STABLE `SessionEntry.session_id`.
    next_session_id: u64,
    /// #4915 + #6311: this table's session-id NAMESPACE, shifted into the high
    /// 16 bits — `(node_bit << 15 | worker_id) << 48`. The worker half makes a
    /// session id unique across the node's shared-nothing per-worker
    /// `SessionTable`s; the node half makes it unique across the CLUSTER, so a
    /// peer id adopted verbatim on import (#5212) can never collide with an id
    /// this node mints. 0 for a table whose namespace was never set (the test
    /// default and any single-table context) — harmless there because a lone
    /// table's monotonic counter is already unique.
    session_id_worker_hi: u64,
    /// #18792: owning worker id set by `set_session_id_namespace` so local
    /// `synced_entry_for` publications stamp `materialized_workers`.
    worker_id: Option<u32>,
    /// #9901 (F-077): per-session ICMP-error TATs for matches with NO local
    /// entry — shared/peer sessions resolved through the HA import maps.
    /// Those have no `SessionEntry` to carry a TAT, so the budget lives here,
    /// keyed by the SAME matched key the gate resolves. Bounded (cap 1024,
    /// prune-then-deny at cap — see `note_icmp_error_delivered`) and seeded
    /// (`SeededKeyMap` — attacker-keyed), so it is neither growable nor
    /// hash-floodable. Local matches use the entry TAT and never touch this
    /// map. Node-local (never synced).
    icmp_error_side_tats: SeededKeyMap<u64>,
    /// #16223: node-level served-handshake evidence stamps, keyed by
    /// the CANONICAL FORWARD key of a pair this worker serves. The
    /// serving worker restamps this on admitted forward hits whose
    /// forward entry carries reverse counters and on any completion it
    /// lands; sibling workers' replica tables and the expiry pass read
    /// it through `node_served_evidence` (production merges it with
    /// the shared synced map's handshake wire). Seeded like the other
    /// attacker-keyed side tables; entries are dropped with their
    /// session via `remove_entry`. Node-local, never synced.
    node_served_stamps: SeededKeyMap<(u8, u64)>,
    /// #18520: handshake transitions this worker observed on a pair split
    /// across workers, awaiting the loop-pass fan-out to sibling command
    /// queues (`session_glue::fan_out_handshake_relays`). Bounded by
    /// `HANDSHAKE_RELAY_OUTBOX_CAP` (drop-newest, counted in
    /// `HANDSHAKE_RELAY_OUTBOX_DROPS`); the drain keeps the allocation, so
    /// steady state never allocates.
    handshake_relay_outbox: Vec<HandshakeRelay>,
    /// #18520 test instrument: calls into the #16223 evidence helpers, so a
    /// cell can prove the established steady-state hit never reaches them.
    #[cfg(test)]
    handshake_progress_probes: AtomicU64,
    /// #18533 test instrument: optional lookups on the deferring cache-hit
    /// probe path (see `ProbeCostProbes`).
    #[cfg(test)]
    probe_cost_probes: ProbeCostProbes,
    /// #16217 (ct-slice HA emit): per-forward-key emit marks for the
    /// ct-slice stage/count Update vehicle. One entry per forward row
    /// this worker's ct-slice has collected; bounded by the forward
    /// table size, seeded like `node_served_stamps`, and dropped with
    /// its session via `remove_entry`. Node-local, never synced.
    ct_slice_emit_marks: SeededKeyMap<CtSliceEmitMark>,
    /// #19063: restore-fence holds, one per expiring forward `SharedPromote`
    /// copy that looked node-idle (see expire.rs `promote_fence_step`).
    /// Bounded by this worker's held restored copies; dropped with the row
    /// in `remove_entry` and on any keep-alive.
    promote_fence_holds: SeededKeyMap<PromoteFenceHold>,
    /// #19046: node-wide per-incarnation live packet-admission clock registry,
    /// shared across all workers on this node. Attached once at worker startup
    /// (`set_live_served_registry`) and on prewarm/promote.
    live_served_registry: Option<std::sync::Arc<LiveServedRegistry>>,
    /// #19046: slab-handle-indexed cache of live-served clocks parallel to
    /// `entries` (empty when no tracked incarnations are installed). Packet
    /// admission indexes directly by handle with zero `SessionKey` hashes and
    /// zero locks.
    live_served_slots: Vec<Option<LiveServedSlot>>,
    /// #19318: process-unique identifier for this table in `shared_counters`.
    counter_table_id: u64,
    /// #19318: node-wide sharded sibling-counter registry attached at worker
    /// startup (`set_shared_counter_registry`) so cross-worker reply volume and
    /// responder TCP flags survive onto the authoring worker's Close delta.
    shared_counters: Option<std::sync::Arc<SessionCounterRegistry>>,
    /// #19318: worker-private paged allocator of single-writer atomic counter
    /// slots (zero cross-core false sharing, zero per-packet heap allocations).
    worker_counter_pages: sibling_counters::WorkerCounterPages,
    /// #19318: slab-handle-indexed sidecar tracking attached sibling counter
    /// slots without growing `SessionEntry` (pinned at 648 B by `#18722`).
    sibling_counter_slots: Vec<Option<sibling_counters::LocalCounterSlot>>,
    /// Monotonic table-local epoch bumped whenever any mutation could change
    /// `node_served_evidence(key).promoted_and_served()` from `false` to `true`
    /// (new/replaced entry, handshake completion/promotion, first reverse
    /// packet, or `node_served_stamps` transition into Established / rev>0).
    /// Starts at 1 so 0 means "never refused". Plain u64 (worker-owned, zero
    /// atomics).
    handshake_evidence_epoch: u64,
    /// Slab-handle-indexed sidecar storing `handshake_evidence_epoch` at which
    /// a split-worker Opening row (`!established && !handshake_pending`) last
    /// ran `cache_hit_handshake_progress` and found `node_served_evidence`
    /// absent. Skips redundant per-packet `node_served_evidence` scans while
    /// unchanged without growing `SessionEntry` (pinned at 648 B by `#18722`).
    progress_refused_epochs: Vec<u64>,
    /// #19063 cell seam: shared-row reads made by the restore fence.
    #[cfg(test)]
    promote_fence_shared_reads: u64,
    /// #9856: terminal-removal harvests awaiting export (`remove_entry`
    /// with `RemovalKind::Terminal`). Drained every tick by the worker
    /// loop (`take_tombstones_into`) — pushed when a window is open,
    /// discarded when idle — so it holds at most one page of deletions.
    tombstone_log: VecDeque<ExpiredSession>,
    /// Tombstones refused by the bounded log. The active export transfers
    /// this count to its dedicated buffer's fail-closed drop metric.
    tombstone_drops: u64,
    /// #19026 (F2/F3): the delta ring's head is a Close that could not take
    /// its tuple install permits on the last attempt. While set, drains first
    /// re-test the head's permits (one try, no 256-delta drain/requeue) and
    /// the post-RX export/recovery slices leave the ring alone instead of
    /// re-draining it and skipping the rest of the tick. Worker-local.
    close_head_blocked: bool,
    /// #19026: Close cancellations for the worker's parked slot (see
    /// `cancel_pending_close`). Taken every housekeeping tick.
    parked_close_cancellations: Vec<(SessionKey, u64)>,
    /// #19583: strictly per-worker, lock-free L7 DPI state sidecar (kept on
    /// `SessionTable` so `SessionEntry` stays 648 B per `#18722`).
    pub(crate) dpi: crate::dpi::DpiWorkerState,
    /// #19583: sparse worker-local L7 DPI resolved AppIDs keyed by `session_id`
    /// (empty when DPI is disabled or no session has classified; keeps
    /// `SessionEntry` pinned at 648 B).
    dpi_app_ids: FxHashMap<u64, u16>,
    /// #19583: sparse worker-local late-binding CoS overrides keyed by
    /// `session_id` (empty unless a dynamic-application policy overrides CoS).
    dpi_cos_overrides: FxHashMap<u64, (Option<u8>, Option<u8>)>,
    /// #19648/#19645: sparse worker-local pinned forwarding-group `FwdDecision`
    /// (`u16`) keyed by `session_id` (empty when forwarding groups are unused;
    /// keeps `SessionEntry` pinned at 648 B and `SessionDecision` at 120 B).
    fwd_group_decisions: FxHashMap<u64, u16>,
}

/// #17083: the caller-specific half of an in-place refresh, handed to
/// [`Self::refresh_in_place`]. `Update` applies the collision gate and
/// the TCP/timeout rewrite; `HaTransition` always applies and preserves
/// the existing origin, TCP state, and expiry.
enum RefreshPolicy {
    Update {
        /// Reject peer data over a peer-synced or local row.
        collision_rules: bool,
        /// Origin to store once accepted.
        origin: SessionOrigin,
        protocol: u8,
        tcp_flags: u8,
        ack: Option<u32>,
    },
    HaTransition,
}

/// #17083: shared tail inputs of an accepted in-place refresh — the
/// OLD counted/zone snapshot plus the NEW counted flag (which depends
/// on the origin the caller stores).
struct RefreshTail {
    old_counted: bool,
    old_ingress_zone: u32,
    new_counted: bool,
    new_ingress_zone: u32,
}

/// #18792 / #7919: internal direct/reverse-alias lookup outcome for
/// `probe_hit_inner` so a missing direct handle can fall back to
/// `forward_wire_candidate_handle` before bumping `lookup_miss_no_handle`.
enum ProbeRecordLookup<'a> {
    Found(usize, &'a mut SessionRecord),
    NoHandle,
    InvalidHandle,
}

impl SessionTable {
    /// #7699: the PPTP call associations this worker can resolve.
    pub(crate) fn pptp(&self) -> &crate::session::pptp::PptpAssociations {
        &self.pptp
    }

    /// #9951: record the incarnation of the inter-VRF leak used by a local
    /// session's creation-time resolution. Zero means the resolution did not
    /// ride a leak and is deliberately not stored.
    pub(crate) fn stamp_leak_incarnation(&mut self, key: &SessionKey, incarnation: u64) {
        if incarnation != 0 {
            self.leak_incarnations.insert(key.clone(), incarnation);
        }
    }

    /// #9951: return the leak incarnation recorded for a local session.
    pub(crate) fn leak_incarnation(&self, key: &SessionKey) -> Option<u64> {
        self.leak_incarnations.get(key).copied()
    }
    /// Mutable access, for the `WorkerCommand` drain that installs and forgets
    /// associations and for the unassociated counter.
    pub(crate) fn pptp_mut(&mut self) -> &mut crate::session::pptp::PptpAssociations {
        &mut self.pptp
    }
    /// #15950: the PPTP control channel named by a TCP/1723 session key, or
    /// None for any other key. Both directions map to one canonical channel.
    pub(crate) fn pptp_control_channel_for_key(
        key: &crate::session::SessionKey,
    ) -> Option<crate::session::pptp::ControlChannelId> {
        if key.protocol != crate::ip_proto::PROTO_TCP
            || (key.src_port != crate::session::pptp_control::PPTP_CONTROL_PORT
                && key.dst_port != crate::session::pptp_control::PPTP_CONTROL_PORT)
        {
            return None;
        }
        Some(crate::session::pptp::ControlChannelId::new_in_domain(
            key.routing_domain,
            key.src_ip,
            key.src_port,
            key.dst_ip,
            key.dst_port,
        ))
    }
    /// Clear demotion markers when the requested owner RGs become active again.
    pub(crate) fn activate_owner_rgs(&mut self, owner_rgs: &[i32]) {
        let mut any_valid = false;
        for owner_rg_id in owner_rgs {
            if *owner_rg_id > 0 {
                self.demoted_owner_rgs.remove(owner_rg_id);
                any_valid = true;
            }
        }
        if any_valid {
            // #19048: RG activation can make previously demoted or
            // standby-re-resolved rows below the resume slot eligible for
            // export without emitting a delta, so any owed LossResync must
            // restart from slot 0 (stream-scoped probe-first stays intact).
            self.loss_resync_resume_slot = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn is_owner_rg_demoted(&self, owner_rg_id: i32) -> bool {
        self.demoted_owner_rgs.contains(&owner_rg_id)
    }

    pub fn new() -> Self {
        // #12603: keyed hash placement for attacker-controlled keys.
        // All maps share one explicit process seed pair, keeping placement
        // stable across this process while preventing offline collision sets.
        let seed = crate::hot_hash_seed::hot_path_hash_seed();
        let state = HotPathSeededState::new(seed);
        Self {
            rg_epoch_reader: None,
            punt_seeds: std::sync::Arc::new(PuntSeedDirectory::new()),
            punt_seed_table_token: punt_seed_directory::next_punt_seed_table_token(),
            pptp: crate::session::pptp::PptpAssociations::default(),
            // Start with an empty slab and let it grow on demand.
            // `Slab::with_capacity(DEFAULT_MAX_SESSIONS)` would eagerly
            // allocate a 131072-slot backing Vec per worker (Copilot
            // review finding) — the prior FxHashMap grew on demand,
            // so match that to keep baseline RSS unchanged.
            entries: slab::Slab::new(),
            // #6297: no slots handed out yet — an empty slab has a live
            // extent of 0, so the budgeted refresh walk is a no-op until
            // the first install bumps this via `insert_record`.
            slot_high_watermark: 0,
            // #2364/#12603: SessionKey-keyed indices use the per-process
            // keyed hash state so attacker-chosen tuples cannot form
            // predictable collision chains. `state` is cloned across maps.
            key_to_handle: HashMap::with_hasher(state.clone()),
            bare_tuple_index: HashMap::with_hasher(state.clone()),
            pressure_shed_unreplied: HashMap::with_hasher(state.clone()),
            deferred_pressure_shed: PressureShedSessions::new(),
            deferred_conntrack_deletes: DeferredConntrackDeletes::new(),
            nat_reverse_index: HashMap::with_hasher(state.clone()),
            forward_wire_index: HashMap::with_hasher(state.clone()),
            reverse_translated_index: HashMap::with_hasher(state.clone()),
            has_shadowed_reverse_alias: false,
            reply_alias_index: HashMap::with_hasher(state.clone()),
            l3_reverse_index: HashMap::with_hasher(state.clone()),
            l3_bucket_hasher: state.clone(),
            leak_incarnations: HashMap::with_hasher(state.clone()),
            // owner_rg_sessions is keyed by i32 RG/ifindex (not an
            // attacker-chosen 5-tuple) with inner sets of internally
            // allocated u32 handles — neither is the hash-flood surface, so
            // it stays on the default FxHasher (#2364 scope note).
            owner_rg_sessions: FxHashMap::default(),
            demoted_owner_rgs: FxHashSet::default(),
            deltas: VecDeque::with_capacity(MAX_SESSION_DELTAS.min(256)),
            delta_seqs: VecDeque::with_capacity(MAX_SESSION_DELTAS.min(256)),
            last_delta_seq: 0,
            last_drained_seqs: Vec::new(),
            pending_non_close_deltas: 0,
            cancelled_non_close_deltas: 0,
            pending_probe_state_updates: Vec::new(),
            pending_probe_undo: Vec::new(),
            pending_probe_stage_transitions: Vec::new(),
            last_gc_ns: 0,
            expiry_backlog: false,
            max_sessions: DEFAULT_MAX_SESSIONS,
            reserved_session_slots: 0,
            timeouts: SessionTimeouts::default(),
            // #3527: empty until a forwarding snapshot with a per-zone
            // syn-flood timeout is applied via `set_opening_overrides`.
            opening_overrides: FxHashMap::default(),
            // #7212: no poll pass has published a generation yet.
            filter_revalidation_gen: 0,
            forwarding_revalidation_gen: ForwardingGenerationStamp::default(),
            policy_revalidation_gen: 0,
            app_id_catalog_epoch: 0,
            policy_scheduler_expired: false,
            epoch_counter: 0,
            expired: 0,
            create_drops: 0,
            #[cfg(test)]
            expiry_key_index_probes: AtomicU64::new(0),
            lookup_miss_no_handle: AtomicU64::new(0),
            lookup_miss_stale_handle: AtomicU64::new(0),
            lookup_miss_key_mismatch: AtomicU64::new(0),
            admission_refused: 0,
            install_partial: 0,
            policy_revalidation_loud_declines: 0,
            delta_drops: 0,
            delta_loss_pending: false,
            resync_export_refused: false,
            loss_resync_exporting: false,
            loss_resync_resume_slot: None,
            loss_resync_probe: false,
            loss_resync_probe_until_ns: None,
            loss_resync_not_before_ns: 0,
            incremental_lossless_not_before_ns: 0,
            incremental_probe_ok_streak: 0,
            last_lossless_warn_ns: None,
            suppressed_lossless_warns: 0,
            delta_drained: 0,
            nat_reverse_key_collisions: 0,
            nat_reverse_key_collisions_distinct_src: 0,
            wheel: SessionWheel::new(),
            last_pop_stats: WheelPopStats::default(),
            cumulative_pop_stats: WheelPopStats::default(),
            session_limit_active: false,
            session_limit_shard_index: 0,
            session_limit_shard_width: 1,
            #[cfg(test)]
            session_limit_dec_underflows: 0,
            session_limit_shard_hash: state.clone(),
            // #2364/#10985: these counters key attacker-chosen IPs plus an
            // ingress-zone ID, so use the seeded hasher.
            session_limit_src_counts: HashMap::with_hasher(state.clone()),
            session_limit_dst_counts: HashMap::with_hasher(state.clone()),
            session_limit_src_reserved_counts: HashMap::with_hasher(state.clone()),
            session_limit_dst_reserved_counts: HashMap::with_hasher(state.clone()),
            pmech_reservations: FxHashMap::default(),
            // #9901 (F-077): the error-budget side table is keyed by the
            // attacker-influenced matched key — seed it too.
            icmp_error_side_tats: HashMap::with_hasher(state.clone()),
            // #16223: node-served evidence stamps share the seeded
            // attacker-keyed placement (tuple-keyed, cross-worker read).
            node_served_stamps: HashMap::with_hasher(state.clone()),
            handshake_relay_outbox: Vec::with_capacity(16),
            #[cfg(test)]
            handshake_progress_probes: AtomicU64::new(0),
            #[cfg(test)]
            probe_cost_probes: ProbeCostProbes::default(),
            ct_slice_emit_marks: HashMap::with_hasher(state.clone()),
            promote_fence_holds: HashMap::with_hasher(state),
            live_served_registry: None,
            live_served_slots: Vec::new(),
            counter_table_id: sibling_counters::next_counter_table_id(),
            shared_counters: None,
            worker_counter_pages: sibling_counters::WorkerCounterPages::default(),
            sibling_counter_slots: Vec::new(),
            handshake_evidence_epoch: 1,
            progress_refused_epochs: Vec::new(),
            #[cfg(test)]
            promote_fence_shared_reads: 0,
            // #4915: monotonic session-id counter starts at 1 (0 = "unknown"
            // sentinel on the wire); the node/worker namespace defaults to 0
            // until `set_session_id_namespace` is called at worker setup.
            next_session_id: 1,
            session_id_worker_hi: 0,
            worker_id: None,
            tombstone_log: VecDeque::new(),
            tombstone_drops: 0,
            close_head_blocked: false,
            parked_close_cancellations: Vec::new(),
            dpi: crate::dpi::DpiWorkerState::default(),
            dpi_app_ids: FxHashMap::default(),
            dpi_cos_overrides: FxHashMap::default(),
            fwd_group_decisions: FxHashMap::default(),
        }
    }

    fn next_epoch(&mut self) -> u64 {
        self.epoch_counter += 1;
        self.epoch_counter
    }
    /// #9856: current install-epoch counter value (no bump). Read at export
    /// command accept as the window's kick epoch: the cursor exports entries
    /// with `install_epoch <= kick_epoch`.
    pub(crate) fn current_epoch(&self) -> u64 {
        self.epoch_counter
    }

    /// #9901 (F-077): per-session embedded-ICMP-error gate. Returns true when
    /// an error for `key` MAY be delivered (its session budget had a token)
    /// and consumes one token; false when the session is over budget and the
    /// error MUST be suppressed (the suppression counter is bumped inside).
    ///
    /// Budget: burst 64 / rate 64/s in ONE u64 TAT — sized for mtr (30/s
    /// same-session probes all pass) and traceroute multi-quoter same-id
    /// sessions, NOT a 1s min-interval (which would break both), while
    /// bounding a forgery flood to ~64 deliveries per session. A local entry
    /// carries its TAT on `SessionEntry::last_icmp_error_tat`; a match with
    /// NO local entry (shared/peer) is budgeted in the bounded side table.
    /// The caller passes the key it already holds (`fwd.key`, a local, or
    /// `ResolvedSessionLookup.key.as_ref(query)`) — `SessionLookup` is never
    /// widened. Node-local scope: budgets are not HA-synced.
    pub(crate) fn note_icmp_error_delivered(&mut self, key: &SessionKey, now_ns: u64) -> bool {
        if let Some(handle) = self.key_to_handle.get(key).copied() {
            if let Some(record) = self.entries.get_mut(handle as usize) {
                // Reused-slab guard (the #7919 shape): a handle resolving to
                // a DIFFERENT key must not spend that session's budget — fall
                // through to the side table instead.
                if record.key == *key {
                    return icmp_error_tat_take(&mut record.entry.last_icmp_error_tat, now_ns);
                }
            }
        }
        if let Some(tat) = self.icmp_error_side_tats.get_mut(key) {
            return icmp_error_tat_take(tat, now_ns);
        }
        if self.icmp_error_side_tats.len() >= ICMP_ERROR_SIDE_TABLE_CAP {
            // At cap: first prune fully-recovered budgets (a TAT at or behind
            // `now` carries no outstanding debt — dropping it loses nothing).
            // O(cap) scan, cold path (shared/peer matches only), cap 1024.
            self.icmp_error_side_tats.retain(|_, tat| *tat > now_ns);
            if self.icmp_error_side_tats.len() >= ICMP_ERROR_SIDE_TABLE_CAP {
                // Still full: conservative refusal. Every resident budget holds
                // live debt, so the population exceeds the legitimate bound — the
                // error is suppressed (and counted), never admitted on a fresh
                // budget. Evict-and-admit here would let a 1025-key round-robin
                // exceed 64/s per session indefinitely (each evicted key
                // re-enters with full credit).
                EMBEDDED_ERROR_PER_SESSION_SUPPRESSED_TOTAL.fetch_add(1, AtomicOrdering::Relaxed);
                return false;
            }
        }
        let mut tat = 0u64;
        let admitted = icmp_error_tat_take(&mut tat, now_ns);
        self.icmp_error_side_tats.insert(key.clone(), tat);
        admitted
    }
    /// #10667: refund a per-session error token taken by
    /// `note_icmp_error_delivered` for an error that was then NOT delivered.
    /// The matcher charges BEFORE the poll arm knows the outcome (build,
    /// CoS, zone policy), so every post-match non-delivery terminal refunds:
    /// policy-refuse after `Queued` (both flowless arms), TTL-expire drop,
    /// and CoS drop. Without the refund, 64 policy-refused errors exhaust
    /// the 64-burst and a genuine permitted error is `BudgetDenied` —
    /// refused errors starve permitted ones.
    ///
    /// Mirrors the take's slot selection exactly (local entry with the
    /// #7919 reused-slab guard, else the side table); never inserts.
    /// `now_ns` is unused — the TAT inversion needs no clock — but kept so
    /// the take/refund call shapes stay symmetric at the call sites.
    pub(crate) fn refund_icmp_error_not_delivered(&mut self, key: &SessionKey, _now_ns: u64) {
        if let Some(handle) = self.key_to_handle.get(key).copied() {
            if let Some(record) = self.entries.get_mut(handle as usize) {
                if record.key == *key {
                    icmp_error_tat_refund(&mut record.entry.last_icmp_error_tat);
                    return;
                }
            }
        }
        if let Some(tat) = self.icmp_error_side_tats.get_mut(key) {
            icmp_error_tat_refund(tat);
        }
    }

    /// #18550: install the worker's RG activation-epoch reader (see the
    /// `rg_epoch_reader` field). Called once from `worker_loop_setup`.
    pub(crate) fn set_rg_epoch_reader(
        &mut self,
        reader: std::sync::Arc<dyn Fn(i32) -> u32 + Send + Sync>,
    ) {
        self.rg_epoch_reader = Some(reader);
    }

    /// #18562: share the node's punt-seed directory with this table. Called
    /// once from `worker_loop`, on an empty table (any row this table had
    /// published to its previous directory is retired first).
    pub(crate) fn set_punt_seed_directory(&mut self, directory: std::sync::Arc<PuntSeedDirectory>) {
        self.punt_seeds.retire_table(self.punt_seed_table_token);
        self.punt_seeds = directory;
    }

    /// #18562: the node's live punt seeds, for the embedded-ICMP matcher's
    /// cross-worker fallback (`icmp_embed/nat_match_v4.rs` / `_v6.rs`).
    pub(crate) fn punt_seed_directory(&self) -> &PuntSeedDirectory {
        &self.punt_seeds
    }

    /// #19046: share the node's live-served clock registry with this table.
    /// Called once at worker startup (`worker_loop`).
    pub(crate) fn set_live_served_registry(&mut self, registry: std::sync::Arc<LiveServedRegistry>) {
        self.live_served_registry = Some(registry);
    }

    /// #19046: attach the node's live-served clock registry if this table does
    /// not yet hold one (used by prewarm/promote/materialize so unit fixtures
    /// that skip `worker_loop` still connect to the shared clocks).
    pub(crate) fn ensure_live_served_registry(
        &mut self,
        registry: std::sync::Arc<LiveServedRegistry>,
    ) {
        if self.live_served_registry.is_none() {
            self.live_served_registry = Some(registry);
        }
    }

    /// #19046: synchronize `key`'s slab handle with the node's live-served
    /// registry (if installed). Quiet lookup: an absent key never moves the
    /// `#7919` packet-path lookup miss counters.
    pub(crate) fn attach_live_served_from_registry(&mut self, key: &SessionKey) {
        if let Some(&handle) = self.key_to_handle.get(key) {
            self.sync_live_served_slot_for_handle(handle as usize);
        }
    }

    #[inline]
    fn clear_live_served_slot(&mut self, handle: usize) {
        if let Some(slot) = self.live_served_slots.get_mut(handle) {
            *slot = None;
        }
    }

    /// #19046: synchronize the handle-indexed live-served slot for `handle` with
    /// `live_served_registry`. Fast-paths out with zero lock acquisitions when
    /// no registry is installed or no tracked incarnations exist.
    fn sync_live_served_slot_for_handle(&mut self, handle: usize) {
        let Some(registry) = self.live_served_registry.as_ref() else {
            self.clear_live_served_slot(handle);
            return;
        };
        if !registry.has_any() {
            self.clear_live_served_slot(handle);
            return;
        }
        let (forward_key, session_id) = match self.entries.get(handle) {
            Some(record) if record.entry.session_id != 0 => {
                let fwd = if record.entry.metadata.is_reverse {
                    reverse_session_key(&record.key, record.entry.decision.nat)
                } else {
                    record.key.clone()
                };
                (fwd, record.entry.session_id)
            }
            _ => {
                self.clear_live_served_slot(handle);
                return;
            }
        };
        let Some(clock) = registry.get_for_incarnation(&forward_key, session_id) else {
            self.clear_live_served_slot(handle);
            return;
        };
        if handle >= self.live_served_slots.len() {
            self.live_served_slots.resize_with(handle + 1, || None);
        }
        if let Some(existing) = self.live_served_slots[handle].as_mut()
            && existing.session_id == session_id
            && std::sync::Arc::ptr_eq(&existing.clock, &clock)
        {
            return;
        }
        self.live_served_slots[handle] = Some(LiveServedSlot {
            session_id,
            clock,
            last_stamped_ns: 0,
        });
    }

    /// #19046: record an admitted non-terminal packet on `handle` into its
    /// shared per-incarnation clock (if attached and matching `session_id`).
    /// O(1) slice index: zero `SessionKey` hashes, zero locks, amortized <= 4
    /// atomic writes/sec per flow.
    #[inline]
    fn note_live_served_handle(&mut self, handle: usize, session_id: u64, now_ns: u64) {
        if let Some(Some(slot)) = self.live_served_slots.get_mut(handle)
            && slot.session_id == session_id
        {
            slot.note_packet(now_ns);
        }
    }

    /// #19318: share the node's cross-worker sibling counter registry with this
    /// table. Called once at worker startup (`worker_loop`).
    pub(crate) fn set_shared_counter_registry(
        &mut self,
        registry: std::sync::Arc<SessionCounterRegistry>,
    ) {
        self.detach_all_sibling_counter_slots();
        self.shared_counters = Some(registry);
    }

    /// #19318: attach the node's sibling counter registry if not yet connected
    /// (mirrors `ensure_live_served_registry` for promote/prewarm fixtures).
    pub(crate) fn ensure_shared_counter_registry(
        &mut self,
        registry: std::sync::Arc<SessionCounterRegistry>,
    ) {
        if self.shared_counters.is_none() {
            self.shared_counters = Some(registry);
        }
    }

    fn detach_all_sibling_counter_slots(&mut self) {
        let Some(registry) = self.shared_counters.as_ref() else {
            return;
        };
        for (handle, slot_opt) in self.sibling_counter_slots.iter_mut().enumerate() {
            if let Some(slot) = slot_opt.take() {
                registry.detach_slot(
                    &slot.forward_key,
                    slot.session_id,
                    self.counter_table_id,
                    handle,
                );
                self.worker_counter_pages
                    .free_slot(slot.page_idx, slot.slot_offset);
            }
        }
    }

    fn clear_sibling_counter_slot_for_handle(&mut self, handle: usize, retire: bool) {
        let Some(slot) = self
            .sibling_counter_slots
            .get_mut(handle)
            .and_then(Option::take)
        else {
            return;
        };
        if let Some(registry) = self.shared_counters.as_ref() {
            if retire {
                registry.retire_slot(
                    &slot.forward_key,
                    slot.session_id,
                    self.counter_table_id,
                    handle,
                    SiblingCounterSnapshot {
                        counters: slot.local_counters,
                        observed_tcp_flags: slot.local_tcp_flags,
                    },
                );
            } else {
                registry.detach_slot(
                    &slot.forward_key,
                    slot.session_id,
                    self.counter_table_id,
                    handle,
                );
            }
        }
        self.worker_counter_pages
            .free_slot(slot.page_idx, slot.slot_offset);
    }

    /// #19318: detach a demoted entry's live sibling counter slot and discard
    /// any pre-demotion incarnation record on forward keys so standby tables
    /// never leak retired entries and failback never double-counts against
    /// peer-synced baselines.
    pub(super) fn discard_sibling_counters_for_demoted_key(
        &mut self,
        key: &SessionKey,
        is_reverse: bool,
        session_id: u64,
    ) {
        if let Some(handle) = self.handle_for_key(key) {
            self.clear_sibling_counter_slot_for_handle(handle as usize, false);
        }
        if !is_reverse
            && session_id != 0
            && let Some(registry) = self.shared_counters.as_ref()
        {
            registry.remove_incarnation(key, session_id);
        }
    }

    #[inline]
    fn note_sibling_packet_for_handle(
        &mut self,
        handle: usize,
        is_reverse: bool,
        len: u64,
        tcp_flags: u8,
    ) {
        if self.shared_counters.is_none() {
            return;
        }
        if let Some(Some(slot)) = self.sibling_counter_slots.get_mut(handle) {
            slot.local_counters.account(is_reverse, len);
            slot.local_tcp_flags |= tcp_flags;
            self.worker_counter_pages.store_slot(
                slot.page_idx,
                slot.slot_offset,
                is_reverse,
                &slot.local_counters,
                slot.local_tcp_flags,
            );
            return;
        }
        self.attach_and_note_sibling_packet_cold(handle, is_reverse, len, tcp_flags);
    }

    #[cold]
    #[inline(never)]
    fn attach_and_note_sibling_packet_cold(
        &mut self,
        handle: usize,
        is_reverse: bool,
        len: u64,
        tcp_flags: u8,
    ) {
        let Some(registry) = self.shared_counters.as_ref() else {
            return;
        };
        let Some(record) = self.entries.get(handle) else {
            return;
        };
        if record.entry.session_id == 0
            || record.entry.origin.is_local_tun_origin()
            || record.entry.origin == SessionOrigin::FabricPuntSeed
            || !(record.entry.origin.is_peer_synced()
                || record.entry.origin == SessionOrigin::SharedPromote)
        {
            return;
        }
        let session_id = record.entry.session_id;
        let forward_key = if record.entry.metadata.is_reverse {
            reverse_session_key(&record.key, record.entry.decision.nat)
        } else {
            record.key.clone()
        };
        let (page_idx, slot_offset, page) = self.worker_counter_pages.alloc_slot();
        let mut local_counters = SessionCounters::default();
        local_counters.account(is_reverse, len);
        // Write Packet #1 BEFORE publishing `page` into the shard map so a
        // concurrent closer under the shard lock always sees Packet #1.
        self.worker_counter_pages.store_slot(
            page_idx,
            slot_offset,
            is_reverse,
            &local_counters,
            tcp_flags,
        );
        registry.register_slot(
            forward_key.clone(),
            session_id,
            self.counter_table_id,
            handle,
            page,
            slot_offset,
        );
        if handle >= self.sibling_counter_slots.len() {
            self.sibling_counter_slots.resize_with(handle + 1, || None);
        }
        self.sibling_counter_slots[handle] = Some(sibling_counters::LocalCounterSlot {
            forward_key,
            session_id,
            page_idx,
            slot_offset,
            local_counters,
            local_tcp_flags: tcp_flags,
        });
    }

    /// #19318: harvest and remove all sibling-worker counters and responder
    /// TCP flags for `(forward_key, session_id)` at close time, excluding only
    /// `exclude_handle` on this table (so a separate reverse-only fallback
    /// handle on the same table is never order-dependently skipped).
    pub(crate) fn harvest_sibling_counters_excluding_handle(
        &self,
        forward_key: &SessionKey,
        session_id: u64,
        exclude_handle: Option<usize>,
    ) -> SiblingCounterSnapshot {
        let Some(registry) = self.shared_counters.as_ref() else {
            return SiblingCounterSnapshot::default();
        };
        registry.harvest_and_remove(
            forward_key,
            session_id,
            self.counter_table_id,
            exclude_handle,
        )
    }

    /// #19318: direct handle/id non-destructive merge of local + sibling
    /// counters for periodic BPF conntrack refresh (zero extra `key_to_handle`
    /// hash lookup; called only after verifying `value.session_id` matches).
    pub(crate) fn merged_counters_for_handle_and_id(
        &self,
        forward_key: &SessionKey,
        handle: usize,
        session_id: u64,
        local: SessionCounters,
    ) -> SessionCounters {
        let Some(registry) = self.shared_counters.as_ref() else {
            return local;
        };
        if session_id == 0 || !registry.has_any() {
            return local;
        }
        let sibling = registry.snapshot_siblings(
            forward_key,
            session_id,
            self.counter_table_id,
            Some(handle),
        );
        let mut merged = local;
        sibling.merge_into_counters(&mut merged);
        merged
    }

    /// #19318: non-destructive read of local + sibling counters for a live
    /// forward key.
    #[cfg(test)]
    pub(crate) fn merged_counters_for_live_key(
        &self,
        forward_key: &SessionKey,
        local: SessionCounters,
    ) -> SessionCounters {
        let Some(&handle) = self.key_to_handle.get(forward_key) else {
            return local;
        };
        let Some(record) = self.entries.get(handle as usize) else {
            return local;
        };
        if record.entry.metadata.is_reverse || record.entry.session_id == 0 {
            return local;
        }
        self.merged_counters_for_handle_and_id(
            forward_key,
            handle as usize,
            record.entry.session_id,
            local,
        )
    }

    /// #18562: a directory row is a snapshot taken at insert. Every in-place
    /// writer of a FORWARD entry's decision or metadata calls this first, so
    /// a seed it rewrites (resolution, owner RG, zone pair) loses its row
    /// instead of leaving a stale snapshot behind — fail closed: the row only
    /// ever answers an error the shared maps could not. The writers:
    /// `refresh_in_place`, `revalidate_forwarding_resolution_with_egress_zone`,
    /// `rebind_forward_egress_zone`, `rebind_policy_pair`, `rebind_zones_pair`
    /// (`update_reverse_route_on_filter_hit` writes reverse entries only, and a
    /// row is never a reverse entry).
    fn retire_punt_seed_row_before_rewrite(&self, key: &SessionKey) {
        if self.punt_seeds.len() == 0 {
            return;
        }
        if let Some(&handle) = self.key_to_handle.get(key)
            && let Some(record) = self.entries.get(handle as usize)
            && record.key == *key
            && record.entry.origin == SessionOrigin::FabricPuntSeed
        {
            self.punt_seeds
                .retire(key, self.punt_seed_table_token, record.entry.session_id);
        }
    }

    /// #18550: the current activation epoch for `owner_rg_id`, if a reader is
    /// installed. Same index mapping as the wheel's `epoch_of`.
    pub(crate) fn current_rg_epoch(&self, owner_rg_id: i32) -> Option<u32> {
        self.rg_epoch_reader
            .as_ref()
            .map(|reader| reader(owner_rg_id))
    }

    /// #4915 + #6311: namespace this table's session ids so the STABLE session
    /// id (`SessionEntry.session_id`) is unique across the CLUSTER. Called once
    /// at worker setup. The high 16 bits carry `node_bit << 15 | worker_id`,
    /// leaving the low 48 for the per-worker monotonic counter.
    ///
    /// **Why the node half exists (#6311).** Before it, the namespace was the
    /// worker id alone — and both HA nodes run the SAME worker set (queue
    /// indices 0..N) with per-worker counters that both start at 1. Under #5212
    /// a standby ADOPTS the primary's id verbatim on import, so an adopted
    /// `(w << 48) | c` collided with the importing node's OWN worker-`w` id
    /// `(w << 48) | c`. In active/active — a supported, tested mode
    /// (`test-active-active`) — low-counter collisions early after boot were
    /// essentially guaranteed. That also REGRESSED pre-#5212 same-node
    /// uniqueness: before adoption, every import got a fresh local id, so a
    /// node's own RT_FLOW stream was internally unique.
    ///
    /// The node bit fixes it structurally rather than by bookkeeping: an adopted
    /// id carries the ORIGINATING node's bit, which by construction differs from
    /// every id this node mints. That is also why `upsert_synced_with_origin`
    /// deliberately does NOT reconcile `next_session_id` against an adopted id —
    /// the two live in disjoint namespaces, so a later local alloc cannot
    /// re-hand-out an adopted id.
    ///
    /// `node_id` is the chassis-cluster node id (0 or 1 — `parseNodeIDFileContent`
    /// and the config compiler both bound it, and `IsSupportedClusterNodeID`
    /// pins the 2-node topology). It is narrowed with `& 1` rather than
    /// asserted: it arrives on the wire from the daemon, and a helper that
    /// aborts on a wire value is a worse failure than one that folds an
    /// impossible third node onto node 0. A standalone (non-cluster) node passes
    /// 0 and gets exactly the pre-#6311 layout.
    ///
    /// **RESERVED: namespace `0xFFFF` belongs to the Go control plane (#6198).**
    /// Both allocators write into the SAME BPF conntrack mirror field: this table
    /// stamps `session_id` for sessions the helper owns, and
    /// `nextUserspaceSyncedSessionID` (pkg/daemon/daemon_ha_userspace_convert.go)
    /// mints `0xFFFF << 48 | counter48` for a peer-synced session the daemon
    /// installs. `0xFFFF` is node-bit-1 plus worker `0x7FFF`, so the reservation
    /// survives the re-partition unchanged — and the assert now guards the
    /// COMBINED namespace, not just the worker half, which is what keeps it
    /// meaningful after the split.
    ///
    /// Both assertions are hard `assert!`s rather than `debug_assert!`s because
    /// `make test-rust` and the shipped helper both build `--release`, where a
    /// debug assertion is stripped and would guard nothing. This is a config-time
    /// invariant (called once per worker, with a queue index), so per
    /// `docs/engineering-style.md` a hard failure beats running with ids that
    /// silently alias the control plane's or the peer node's.
    pub fn set_session_id_namespace(&mut self, node_id: u8, worker_id: u32) {
        assert!(
            (worker_id as u64) <= SESSION_ID_MAX_WORKER,
            "worker id {worker_id} does not fit the {SESSION_ID_NODE_BIT_SHIFT}-bit \
             session-id worker field (#6311): it would carry into the node \
             discriminator and mint ids inside the PEER node's namespace"
        );
        let node_bit = ((node_id as u64) & 1) << SESSION_ID_NODE_BIT_SHIFT;
        let namespace = node_bit | (worker_id as u64 & SESSION_ID_MAX_WORKER);
        assert_ne!(
            namespace, CONTROL_PLANE_SESSION_ID_WORKER_HI,
            "node {node_id} worker {worker_id} maps onto the session-id namespace \
             reserved for the Go control plane (#6198): nextUserspaceSyncedSessionID \
             mints {CONTROL_PLANE_SESSION_ID_WORKER_HI:#x} << 48 | counter into the \
             same BPF conntrack mirror field"
        );
        self.session_id_worker_hi = namespace << 48;
        self.worker_id = Some(worker_id);
    }
    /// Namespace of session ids minted by this worker. Shared restamp
    /// evidence uses it to distinguish the owning worker from siblings.
    pub(crate) fn session_id_namespace(&self) -> u16 {
        (self.session_id_worker_hi >> 48) as u16
    }

    /// #4915 + #6311: allocate the next STABLE session id for a freshly-installed
    /// entry. Node bit + worker id in the high 16 bits, per-worker monotonic
    /// counter (masked to 48 bits) in the low bits; the counter starts at 1 so the returned id is never
    /// 0 (0 is the "unknown/legacy" wire sentinel). The 48-bit counter space is
    /// ~281 trillion ids per worker — unreachable in a process lifetime — but the
    /// mask + the `== 0` guard keep the id well-formed even in the impossible
    /// wrap case rather than aliasing the worker bits or emitting the 0 sentinel.
    fn alloc_session_id(&mut self) -> u64 {
        let counter = self.next_session_id;
        self.next_session_id = self.next_session_id.wrapping_add(1);
        let low = counter & 0x0000_FFFF_FFFF_FFFF;
        let low = if low == 0 { 1 } else { low };
        self.session_id_worker_hi | low
    }

    /// Update the configurable session timeouts.
    pub fn set_timeouts(&mut self, timeouts: SessionTimeouts) {
        self.timeouts = timeouts;
    }

    /// #7212: publish the config generation this worker is forwarding under.
    /// Called once per poll pass from `poll_binding_process_descriptor` with the
    /// SAME `ValidationState` the pass classifies packets against, so a verdict
    /// derived during the pass is stamped with the generation it was actually
    /// derived under.
    pub(crate) fn set_filter_revalidation_gen(&mut self, generation: u64) {
        self.filter_revalidation_gen = generation;
    }

    /// #7212: the generation installs stamp and the established-hit
    /// revalidation compares against.
    pub(crate) fn filter_revalidation_gen(&self) -> u64 {
        self.filter_revalidation_gen
    }
    /// #11373: publish the exact config/FIB pair this worker resolves against.
    /// The packet loop calls this from the same `ValidationState` it uses for
    /// classification, before examining any descriptors in the pass.
    pub(crate) fn set_forwarding_revalidation_gen(
        &mut self,
        config_generation: u64,
        fib_generation: u32,
    ) {
        self.set_forwarding_revalidation_gen_with_neighbor(
            config_generation,
            fib_generation,
            self.forwarding_revalidation_gen.neighbor_generation,
        );
    }

    /// #16109: as `set_forwarding_revalidation_gen`, plus the
    /// helper-local neighbor-set generation the pass resolved against.
    pub(crate) fn set_forwarding_revalidation_gen_with_neighbor(
        &mut self,
        config_generation: u64,
        fib_generation: u32,
        neighbor_generation: u64,
    ) {
        self.forwarding_revalidation_gen = ForwardingGenerationStamp {
            config_generation,
            fib_generation,
            neighbor_generation,
            valid: true,
        };
    }

    /// #11373: the lookup already returned the entry's stamp, so this check
    /// adds no second session-table probe on the packet hit path.
    pub(crate) fn forwarding_resolution_is_stale(
        &self,
        stamped: ForwardingGenerationStamp,
    ) -> bool {
        self.forwarding_revalidation_gen.valid
            && (!stamped.valid || stamped != self.forwarding_revalidation_gen)
    }

    /// #11373: persist a fresh route resolution after a generation-triggered
    /// re-resolve. Accepts either the stored key or a guarded NAT alias, so a
    /// query-key hit updates the matched row. Terminal lookups retain their
    /// previous owner attribution so HA transition scans can find the withdrawn session.
    pub(crate) fn revalidate_forwarding_resolution(
        &mut self,
        key: &SessionKey,
        resolution: ForwardingResolution,
        owner_rg_id: Option<i32>,
    ) -> bool {
        self.revalidate_forwarding_resolution_with_egress_zone(key, resolution, owner_rg_id, None)
    }

    /// #14318: as [`Self::revalidate_forwarding_resolution`], plus rebind the
    /// zone pair when the caller has resolved the NEW egress zone.
    ///
    /// `new_egress_zone` is `Some(zone)` only when the re-resolved route's
    /// policy to-zone is known (locally-forwarding or fabric-redirect with a
    /// recorded egress); `None` preserves the recorded zones (terminal /
    /// non-forwarding resolutions name no flow egress, and a fabric
    /// transport's zone is not the flow's). The zone is always the FORWARD
    /// flow's egress zone: hit-direction callers whose fresh lookup resolved
    /// the opposite leg (reverse hits, #14941) map through
    /// `forward_egress_zone_for_hit` and pass `None` here instead.
    ///
    /// When the hit entry is the FORWARD entry and its egress zone changes,
    /// the reverse companion's `ingress_zone` (the zone replies must arrive
    /// from, #9519) is moved to the same zone, and both entries' egress
    /// vintage checks are cleared (0 = unstamped; the caller re-stamps via
    /// its forwarding view if it needs the vintage). When the hit entry is
    /// itself the REVERSE companion (a reply-first re-resolve), its own
    /// `ingress_zone` is the forward flow's egress, so it is moved directly
    /// and the forward companion's `egress_zone` follows — but ONLY when
    /// the caller supplies a zone that IS the forward egress (the #9604
    /// forward-companion re-derivations). A reverse packet's own fresh
    /// lookup resolves the opposite leg and its callers pass `None`
    /// (#14941). A missing or non-companion sibling is left untouched —
    /// the hit entry still rebinds, and a lone reverse keeps flowing
    /// under #9604.
    pub(crate) fn revalidate_forwarding_resolution_with_egress_zone(
        &mut self,
        key: &SessionKey,
        resolution: ForwardingResolution,
        owner_rg_id: Option<i32>,
        new_egress_zone: Option<u32>,
    ) -> bool {
        let Some(handle) = self.revalidation_handle(key) else {
            return false;
        };
        let Some(record) = self.entries.get(handle as usize) else {
            return false;
        };
        let canonical_key = record.key.clone();
        let hit_is_reverse = record.entry.metadata.is_reverse;
        let hit_nat = record.entry.decision.nat;
        let old_owner_rg_id = record.entry.metadata.owner_rg_id;
        // #18562: this rewrites the hit's resolution / owner RG (and maybe the
        // pair's egress zone, below) in place.
        self.retire_punt_seed_row_before_rewrite(&canonical_key);
        if let Some(new_owner_rg_id) = owner_rg_id
            && new_owner_rg_id != old_owner_rg_id
        {
            remove_owner_rg_index_entry(&mut self.owner_rg_sessions, old_owner_rg_id, handle);
            if new_owner_rg_id > 0 {
                self.owner_rg_sessions
                    .entry(new_owner_rg_id)
                    .or_default()
                    .insert(handle);
            }
        }
        let Some(record) = self.entries.get_mut(handle as usize) else {
            return false;
        };
        record.entry.decision.resolution = resolution;
        record.entry.forwarding_generation = self.forwarding_revalidation_gen;
        if let Some(new_owner_rg_id) = owner_rg_id {
            record.entry.metadata.owner_rg_id = new_owner_rg_id;
        }
        if let Some(new_zone) = new_egress_zone {
            // Determine (forward_key, reverse_key) for the pair.
            let (forward_key, reverse_key) = if hit_is_reverse {
                (
                    reverse_session_key(&canonical_key, hit_nat),
                    canonical_key.clone(),
                )
            } else {
                (
                    canonical_key.clone(),
                    reverse_session_key(&canonical_key, hit_nat),
                )
            };
            if forward_key != reverse_key {
                self.retire_punt_seed_row_before_rewrite(&forward_key);
                if let Some(fwd) = self.entry_by_key_mut(&forward_key)
                    && !fwd.metadata.is_reverse
                    && fwd.metadata.egress_zone != new_zone
                {
                    fwd.metadata.egress_zone = new_zone;
                    fwd.metadata.egress_zone_check = 0;
                }
                if let Some(rev) = self.entry_by_key_mut(&reverse_key)
                    && rev.metadata.is_reverse
                    && rev.metadata.ingress_zone != new_zone
                {
                    rev.metadata.ingress_zone = new_zone;
                    rev.metadata.ingress_zone_check = 0;
                }
            } else if hit_is_reverse {
                if let Some(rev) = self.entry_by_key_mut(&canonical_key)
                    && rev.metadata.ingress_zone != new_zone
                {
                    rev.metadata.ingress_zone = new_zone;
                    rev.metadata.ingress_zone_check = 0;
                }
            } else if let Some(fwd) = self.entry_by_key_mut(&canonical_key)
                && fwd.metadata.egress_zone != new_zone
            {
                fwd.metadata.egress_zone = new_zone;
                fwd.metadata.egress_zone_check = 0;
            }
        }
        true
    }

    /// #14318: move ONLY the egress leg of a forward/reverse pair to
    /// `new_egress_zone` (forward `egress_zone`, reverse `ingress_zone`),
    /// clearing the moved leg's vintage check. Takes the forward entry's
    /// canonical key (or a reverse key, inverted via its NAT). Returns
    /// true when the forward entry exists and is not itself a reverse.
    pub(crate) fn rebind_forward_egress_zone(
        &mut self,
        key: &SessionKey,
        new_egress_zone: u32,
    ) -> bool {
        let Some(record) = self.revalidation_record(key) else {
            return false;
        };
        let canonical = record.key.clone();
        let (forward_key, reverse_key) = if record.entry.metadata.is_reverse {
            (
                reverse_session_key(&canonical, record.entry.decision.nat),
                canonical.clone(),
            )
        } else {
            (
                canonical.clone(),
                reverse_session_key(&canonical, record.entry.decision.nat),
            )
        };
        let Some(fwd) = self.entry_by_key(&forward_key) else {
            return false;
        };
        if fwd.metadata.is_reverse {
            return false;
        }
        // #18562: the forward leg's egress zone is rewritten in place.
        self.retire_punt_seed_row_before_rewrite(&forward_key);
        if forward_key != reverse_key {
            if let Some(fwd) = self.entry_by_key_mut(&forward_key)
                && fwd.metadata.egress_zone != new_egress_zone
            {
                fwd.metadata.egress_zone = new_egress_zone;
                fwd.metadata.egress_zone_check = 0;
            }
            if let Some(rev) = self.entry_by_key_mut(&reverse_key)
                && rev.metadata.is_reverse
                && rev.metadata.ingress_zone != new_egress_zone
            {
                rev.metadata.ingress_zone = new_egress_zone;
                rev.metadata.ingress_zone_check = 0;
            }
        } else if let Some(fwd) = self.entry_by_key_mut(&forward_key)
            && fwd.metadata.egress_zone != new_egress_zone
        {
            fwd.metadata.egress_zone = new_egress_zone;
            fwd.metadata.egress_zone_check = 0;
        }
        true
    }

    /// #7212: resolve a WIRE tuple to the entry it names, and answer in ONE
    /// probe whether that entry still lacks a static input-filter verdict
    /// derived under the live generation on `logical_ingress_ifindex`.
    ///
    /// `Some(canonical key)` means "stale — re-derive, then stamp THIS key".
    /// `None` means either "already judged under this (generation, ingress)" or
    /// "this worker holds no entry for the tuple".
    ///
    /// **Why the two questions are one call.** The caller is on the
    /// established-hit path, which has already resolved this key once inside
    /// `lookup_with_origin`. Asking separately cost a second `key_to_handle`
    /// hash plus a third for the staleness probe, and a `SessionKey` clone,
    /// on EVERY packet of every session on an interface with an input filter —
    /// the entire population the feature serves — to answer a question that is
    /// "no" for all but one packet per session per generation. Folded, the
    /// common answer costs one hash and one comparison, and the clone happens
    /// only on the rare stale exit.
    ///
    /// **Why a wire tuple has to be resolved at all.**
    /// `ResolvedFlowSessionDecision::key` is `ResolvedSessionKey::QueryKey` on a
    /// local session-table hit — the tuple the packet carried — and a reverse
    /// entry reached through the NAT reverse-translated ALIAS index is stored
    /// under a DIFFERENT key than the one that found it. A primary-index-only
    /// probe reports such an entry fresh forever: never revalidated, never
    /// revoked, never re-stamped, and a teardown handed the wire tuple deletes
    /// nothing.
    ///
    /// Resolution mirrors `lookup_with_origin` exactly, including its
    /// stale-handle guard: a `key_to_handle` hit whose stored key does NOT match
    /// is a freed-and-reused slab slot and yields `None` rather than falling
    /// through to the alias index — where a live alias entry for the same tuple
    /// would resolve a DIFFERENT session, which the caller would then revoke.
    pub(crate) fn filter_revalidation_target(
        &self,
        key: &SessionKey,
        logical_ingress_ifindex: i32,
    ) -> FilterRevalidationTarget {
        let Some(record) = self.revalidation_record(key) else {
            return FilterRevalidationTarget::NoLocalEntry;
        };
        let live =
            FilterRevalidationStamp::live(self.filter_revalidation_gen, logical_ingress_ifindex);
        if record.entry.filter_revalidated == live {
            FilterRevalidationTarget::Fresh
        } else {
            FilterRevalidationTarget::Stale(record.key.clone())
        }
    }

    /// #7212/#8356: resolve the entry record a WIRE tuple names, for the
    /// revalidation probes. Extracted so the FILTER and POLICY stamps cannot
    /// drift on WHICH entry a tuple resolves to — that resolution took two bugs
    /// to get right (#7212's alias path, #8114 item 2's stale-handle guard) and
    /// a second copy of it is a second place for them to come back.
    ///
    /// Mirrors `lookup_with_origin` exactly: the primary key WITH its
    /// stale-handle guard (a `key_to_handle` hit whose stored key does NOT match
    /// is a freed-and-reused slab slot and must NOT fall through to the alias
    /// index, where a live alias entry for the same tuple would resolve a
    /// DIFFERENT session that the caller would then revoke), then the
    /// reverse-translated index.
    fn revalidation_handle(&self, key: &SessionKey) -> Option<u32> {
        match self.key_to_handle.get(key).copied() {
            Some(handle) => {
                let record = self.entries.get(handle as usize)?;
                if record.key != *key {
                    // #8114 item 2: a reused slab slot is `None`, not a hit.
                    // Do not fall through to a different session's alias.
                    return None;
                }
                Some(handle)
            }
            None => self.resolve_reverse_translated_handle(key),
        }
    }

    fn revalidation_record(&self, key: &SessionKey) -> Option<&SessionRecord> {
        self.revalidation_handle(key)
            .and_then(|handle| self.entries.get(handle as usize))
    }

    /// #9519: the CANONICAL key a WIRE tuple resolves to, through the same
    /// resolution the revalidation probes use, or `None` when it names no live
    /// local entry. For a revocation decided outside the policy stamp — a
    /// foreign packet on the session's own admitting interface — which has no
    /// `PolicyRevalidationTarget::Stale(key)` to read the key from.
    pub(crate) fn revalidation_canonical_key(&self, key: &SessionKey) -> Option<SessionKey> {
        self.revalidation_record(key)
            .map(|record| record.key.clone())
    }

    /// #7212 test view: the CANONICAL key the probe resolves, or `None` when it
    /// does not resolve a stale entry. A view over
    /// [`SessionTable::filter_revalidation_target`], not a second
    /// implementation, so it cannot answer differently from production.
    #[cfg(test)]
    pub(crate) fn stale_filter_revalidation_key(
        &self,
        key: &SessionKey,
        logical_ingress_ifindex: i32,
    ) -> Option<SessionKey> {
        match self.filter_revalidation_target(key, logical_ingress_ifindex) {
            FilterRevalidationTarget::Stale(canonical) => Some(canonical),
            FilterRevalidationTarget::Fresh | FilterRevalidationTarget::NoLocalEntry => None,
        }
    }

    /// #7212: record that this direction's static input-filter verdict has been
    /// re-derived under the live generation on `logical_ingress_ifindex`.
    ///
    /// Takes the CANONICAL key — the one
    /// [`SessionTable::stale_filter_revalidation_key`] just handed back — so it
    /// is a primary-index write. Idempotent; a miss is a no-op (the session was
    /// torn down between the probe and here).
    pub(crate) fn mark_filter_revalidated(
        &mut self,
        key: &SessionKey,
        logical_ingress_ifindex: i32,
    ) {
        let stamp =
            FilterRevalidationStamp::live(self.filter_revalidation_gen, logical_ingress_ifindex);
        if let Some(handle) = self.key_to_handle.get(key).copied()
            && let Some(record) = self.entries.get_mut(handle as usize)
            && record.key == *key
        {
            record.entry.filter_revalidated = stamp;
        }
    }

    /// #14120: store the INPUT-filter policer handles captured for a
    /// host-bound entry at install (canonical key, primary-index write like
    /// `mark_filter_revalidated`). A miss is a no-op — the entry was torn
    /// down between adjudication and capture, and its next packet re-misses.
    pub(crate) fn set_input_policers(
        &mut self,
        key: &SessionKey,
        policers: crate::filter::CachedThreeColorPolicers,
    ) {
        if let Some(handle) = self.key_to_handle.get(key).copied()
            && let Some(record) = self.entries.get_mut(handle as usize)
            && record.key == *key
        {
            record.entry.input_policers = policers;
        }
    }

    /// #16615: stamp the exact persistent lease hold acquired for this session.
    pub(crate) fn set_persistent_lease_hold(
        &mut self,
        key: &SessionKey,
        hold: Option<crate::nat::PersistentLeaseHold>,
    ) {
        if let Some(entry) = self.entry_by_key_mut(key) {
            entry.persistent_lease_hold = hold;
        }
    }

    /// #16615: read the recorded persistent lease hold without consuming it.
    pub(crate) fn persistent_lease_hold_for(
        &self,
        key: &SessionKey,
    ) -> Option<crate::nat::PersistentLeaseHold> {
        self.entry_by_key_quiet(key)
            .and_then(|entry| entry.persistent_lease_hold)
    }

    /// #16615: consume the recorded hold exactly once.
    pub(crate) fn take_persistent_lease_hold(
        &mut self,
        key: &SessionKey,
    ) -> Option<crate::nat::PersistentLeaseHold> {
        self.entry_by_key_mut(key)
            .and_then(|entry| entry.persistent_lease_hold.take())
    }

    /// #14120: the stored INPUT-filter policer handles a WIRE tuple resolves
    /// to, through the same resolution the revalidation probes use (a
    /// reverse-translated alias names a different stored key). `None` when
    /// the tuple names no live local entry; an empty set when the entry
    /// carries no policed input term.
    pub(crate) fn input_policers_for(
        &self,
        key: &SessionKey,
    ) -> Option<crate::filter::CachedThreeColorPolicers> {
        self.revalidation_record(key)
            .map(|record| record.entry.input_policers.clone())
    }
    /// #11324: persist a reverse-direction route selected from the reply's
    /// ingress filter without replacing or revoking the session pair.
    ///
    /// Route selection is local derived state: the peer evaluates its own
    /// reply-ingress filter when it receives traffic. Preserve the reverse
    /// entry's NAT/zone/provenance fields, update only its forwarding decision,
    /// and stamp the route filter for this generation and logical ingress.
    pub(crate) fn update_reverse_route_on_filter_hit(
        &mut self,
        key: &SessionKey,
        logical_ingress_ifindex: i32,
        resolution: ForwardingResolution,
        install_table_domain: u32,
        install_table_check: u32,
    ) -> bool {
        let stamp =
            FilterRevalidationStamp::live(self.filter_revalidation_gen, logical_ingress_ifindex);
        if let Some(handle) = self.key_to_handle.get(key).copied()
            && let Some(record) = self.entries.get_mut(handle as usize)
            && record.key == *key
            && record.entry.metadata.is_reverse
        {
            record.entry.decision.resolution = resolution;
            record.entry.decision.install_table_domain = install_table_domain;
            record.entry.decision.install_table_check = install_table_check;
            record.entry.filter_revalidated = stamp;
            return true;
        }
        false
    }

    /// #10467: keep a route-transition hit stale until the pair teardown has
    /// completed. If teardown is refused or delayed, the surviving entry must
    /// not look freshly judged under the new generation while still carrying
    /// the old route decision.
    pub(crate) fn clear_filter_revalidation(&mut self, key: &SessionKey) {
        if let Some(handle) = self.key_to_handle.get(key).copied()
            && let Some(record) = self.entries.get_mut(handle as usize)
            && record.key == *key
        {
            record.entry.filter_revalidated = FilterRevalidationStamp::UNVALIDATED;
        }
    }

    /// #7212 test view: the boolean half of
    /// [`SessionTable::stale_filter_revalidation_key`]. A `.is_some()` over the
    /// SAME call, not a second implementation, so it cannot answer differently
    /// from what production asks.
    #[cfg(test)]
    pub(crate) fn filter_revalidation_stale(
        &self,
        key: &SessionKey,
        logical_ingress_ifindex: i32,
    ) -> bool {
        matches!(
            self.filter_revalidation_target(key, logical_ingress_ifindex),
            FilterRevalidationTarget::Stale(_)
        )
    }

    /// Test/setup convenience for a non-scheduled phase; production publishes
    /// both fields through `set_policy_revalidation_phase`.
    pub(crate) fn set_policy_revalidation_gen(&mut self, generation: u64) {
        self.policy_revalidation_gen = generation;
    }

    /// #8356/#11285: publish the live config generation and scheduler-lease
    /// phase zone-policy verdicts are judged against for this poll pass.
    pub(crate) fn set_policy_revalidation_phase(
        &mut self,
        generation: u64,
        scheduler_expired: bool,
    ) {
        self.policy_revalidation_gen = generation;
        self.policy_scheduler_expired = scheduler_expired;
    }
    /// Publish the compiled catalog identity used by this worker. Called once
    /// per poll pass alongside the policy generation.
    pub(crate) fn set_app_id_catalog_epoch(&mut self, epoch: u64) {
        self.app_id_catalog_epoch = epoch;
    }

    /// Whether a canonical session label predates the current local catalog.
    pub(crate) fn app_id_catalog_stale(&self, key: &SessionKey) -> bool {
        self.revalidation_record(key)
            .is_some_and(|record| record.entry.app_id_catalog_epoch != self.app_id_catalog_epoch)
    }

    /// Record that the canonical conntrack label was resolved against the live catalog.
    pub(crate) fn mark_app_id_catalog_current(&mut self, key: &SessionKey) {
        let epoch = self.app_id_catalog_epoch;
        if let Some(handle) = self.key_to_handle.get(key).copied()
            && let Some(record) = self.entries.get_mut(handle as usize)
            && record.key == *key
        {
            record.entry.app_id_catalog_epoch = epoch;
        }
    }

    #[cfg(test)]
    pub(crate) fn policy_revalidation_gen(&self) -> u64 {
        self.policy_revalidation_gen
    }

    /// #8356 test seam: age one entry without changing the live generation.
    ///
    /// The strict-SYN admission witness first hits the forward tuple to seed
    /// its cache entry.  Controls that exercise reverse-only stamping need
    /// that tuple stale again while keeping the harness generation fixed.
    #[cfg(test)]
    pub(crate) fn age_policy_revalidation_for_test(&mut self, key: &SessionKey) {
        if let Some(handle) = self.key_to_handle.get(key).copied()
            && let Some(record) = self.entries.get_mut(handle as usize)
            && record.key == *key
        {
            record.entry.policy_revalidated_gen = 0;
        }
    }

    /// #8356: resolve the entry this WIRE tuple names and report whether its
    /// zone-policy verdict is stale, in ONE probe.
    ///
    /// Resolution is delegated to `filter_revalidation_target`'s own resolver so
    /// the two features cannot drift on WHICH entry a tuple names — including
    /// the stale-handle guard and the NAT reverse-translated alias path, both of
    /// which took a bug to get right (#7212, #8114 item 2). Only the staleness
    /// phase comparison differs: policy freshness is keyed by config generation
    /// and scheduler-lease phase, not by arrival interface.
    ///
    /// #10507: production answers through `policy_revalidation_gate`
    /// (freshness and authority in one probe); this accessor is retained for
    /// test assertions.
    #[cfg(test)]
    pub(crate) fn policy_revalidation_target(&self, key: &SessionKey) -> PolicyRevalidationTarget {
        let Some(record) = self.revalidation_record(key) else {
            return PolicyRevalidationTarget::NoLocalEntry;
        };
        if record.entry.policy_revalidated_gen == self.policy_revalidation_gen
            && record.entry.policy_scheduler_expired == self.policy_scheduler_expired
        {
            PolicyRevalidationTarget::Fresh
        } else {
            PolicyRevalidationTarget::Stale(record.key.clone())
        }
    }

    /// #10507: resolve the entry this WIRE tuple names and answer freshness
    /// AND authority against the packet-time posture, in ONE probe.
    ///
    /// `force_cold` is rule 3 (+ the rule-4 Fresh sub-case): a non-live stamp
    /// plus a would-forward packet is always stale, even generation-equal
    /// (the A1/A2 reset shape). A Fresh stamp plus a would-forward packet
    /// without a valid egress is likewise always stale, even `LiveEgress`:
    /// rule 4 is fail-closed, never a fast-path coast. (A stale no-egress
    /// packet already runs cold via the `Stale` arm; no force bit is needed.)
    /// `fail_closed_decline` fires on fenced authority: `Recorded` + intent
    /// (fresh or stale — recorded authorization exists to fence), Fresh
    /// non-live + intent (rule-3 forced, incl. A1/A2 reset), or ANY
    /// no-egress (rule 4 unconditional). Only a stale with-egress walk with
    /// no recorded authorization — stale `Live` or never-validated stale
    /// `Unvalidated` (#8618) — keeps `Decline` (#9513 survives; its
    /// no-route retention is `NonLocal`, not no-egress).
    /// `fail_closed_icmp` is §4.4 rule 3: recorded + now-local + type-armed
    /// revokes, as does the generation-equal `Unvalidated` stamp (the A1/A2
    /// reset case), and any no-egress packet even when live or stale. A
    /// never-validated stale WITH-EGRESS entry keeps the #8618 decline: it
    /// carries no derived Permit, so no recorded authorization exists to
    /// fence, and revoking it would reintroduce the manufactured-DENY harm
    /// #8618 accepted its residual to avoid.
    pub(crate) fn policy_revalidation_gate(
        &self,
        key: &SessionKey,
        current: PolicyGateCurrent,
    ) -> PolicyGateAnswer {
        let Some(record) = self.revalidation_record(key) else {
            return PolicyGateAnswer {
                target: PolicyRevalidationTarget::NoLocalEntry,
                kind: PolicyRevalidationKind::Unvalidated,
                force_cold: false,
                fail_closed_decline: false,
                fail_closed_icmp: false,
            };
        };
        let fresh = record.entry.policy_revalidated_gen == self.policy_revalidation_gen
            && record.entry.policy_scheduler_expired == self.policy_scheduler_expired;
        let kind = record.entry.policy_revalidation_kind;
        let target = if fresh {
            PolicyRevalidationTarget::Fresh
        } else {
            PolicyRevalidationTarget::Stale(record.key.clone())
        };
        let non_live = !matches!(kind, PolicyRevalidationKind::LiveEgress);
        let intent = !matches!(current, PolicyGateCurrent::NonLocal);
        let no_egress = matches!(current, PolicyGateCurrent::LocalForwardingNoEgress);
        // Rule 4 is unconditional: any would-forward disposition without a
        // valid egress fails closed, regardless of freshness or kind. #9513's
        // lookup-failure retention lives on the `NonLocal` branch (NoRoute,
        // HAInactive, redirect with egress 0), never here. Recorded
        // authorization exists to fence whether fresh or stale; Unvalidated
        // fences only when fresh (A1/A2 reset — a prior verdict was
        // distrusted), never when never-validated stale (#8618).
        let fenced_provenance = matches!(kind, PolicyRevalidationKind::RecordedEgress)
            || (matches!(kind, PolicyRevalidationKind::Unvalidated) && fresh);
        PolicyGateAnswer {
            target,
            kind,
            force_cold: fresh && intent && (non_live || no_egress),
            fail_closed_decline: no_egress || (intent && fenced_provenance),
            fail_closed_icmp: no_egress || (intent && fenced_provenance),
        }
    }

    /// #11600: independently gate the stored source translation by the
    /// current config/FIB pair. The common fresh answer avoids a tuple clone
    /// on hits; route-only changes can also change interface-mode SNAT.
    pub(crate) fn source_nat_revalidation_target(
        &self,
        key: &SessionKey,
    ) -> SourceNatRevalidationTarget {
        let Some(record) = self.revalidation_record(key) else {
            return SourceNatRevalidationTarget::NoLocalEntry;
        };
        if self.forwarding_revalidation_gen.valid
            && record.entry.source_nat_revalidated
                == Some(self.forwarding_revalidation_gen)
        {
            SourceNatRevalidationTarget::Fresh
        } else {
            SourceNatRevalidationTarget::Stale {
                key: record.key.clone(),
                static_nat: record.entry.source_nat_static,
            }
        }
    }
    /// FZDiag37/#16217: is the forward row at `key` an established,
    /// traffic-carrying session? `established && !handshake_pending &&
    /// !closing` (handshake complete — the same triple the fabric
    /// adoption gate and `local_established_for_wire_at` require) plus
    /// admitted traffic in either direction (`fwd_packets +
    /// rev_packets > 0` on the forward entry, where reverse packets
    /// fold). A missing row, a still-opening pair, a closing pair, or a
    /// completed-but-never-served row answers false.
    pub(crate) fn forward_established_with_traffic(&self, key: &SessionKey) -> bool {
        self.entry_by_key(key).is_some_and(|entry| {
            entry.established
                && !entry.handshake_pending
                && !entry.closing
                && entry.counters.fwd_packets + entry.counters.rev_packets > 0
        })
    }

    /// FZDiag37/#16217: the live config generation this worker
    /// revalidates against ("NAT binding actually changed" epoch). An
    /// HA ownership/failover transition does not advance it; only a
    /// config/FIB commit does. 0 when no valid stamp exists (fail
    /// closed: no epoch to compare, so no established-guard).
    pub(crate) fn forwarding_revalidation_config_generation(&self) -> u64 {
        if self.forwarding_revalidation_gen.valid {
            self.forwarding_revalidation_gen.config_generation
        } else {
            0
        }
    }
    /// FZDiag37/#16217: the config generation under which the forward
    /// row at `key` last had its source-NAT translation judged valid
    /// (`source_nat_revalidated.config_generation`), or None when it
    /// was never judged (peer-originated / unvalidated state).
    pub(crate) fn source_nat_revalidated_config_generation(
        &self,
        key: &SessionKey,
    ) -> Option<u64> {
        self.entry_by_key(key)
            .and_then(|entry| entry.source_nat_revalidated)
            .map(|stamp| stamp.config_generation)
    }
    /// Return the ordinary source-NAT origin recorded on this session.
    pub(crate) fn source_nat_static_for(&self, key: &SessionKey) -> Option<bool> {
        self.entry_by_key(key)
            .and_then(|entry| entry.source_nat_static)
    }
    /// #19226: when deferred synced promotion runs after this packet's
    /// `revalidate_existing_session` already proved the row's SNAT translation
    /// valid at the current `forwarding_revalidation_gen`, snapshot `(nat,
    /// source_nat_static)` with zero allocations so `commit_deferred_owner_hit`
    /// can restore the live stamp if `refresh_in_place` kept the same NAT.
    pub(crate) fn source_nat_revalidated_live_snapshot(
        &self,
        key: &SessionKey,
    ) -> Option<(crate::nat::NatDecision, Option<bool>)> {
        if !self.forwarding_revalidation_gen.valid {
            return None;
        }
        let entry = self.entry_by_key_quiet(key)?;
        (entry.source_nat_revalidated == Some(self.forwarding_revalidation_gen))
            .then_some((entry.decision.nat, entry.source_nat_static))
    }
    /// #17058: the one construction of a `SyncedSessionEntry` from a live
    /// table row. Every wire field is read from the SAME entry in one
    /// lookup, so a field added to `SyncedSessionEntry` cannot be
    /// silently zero-filled by a hand-built literal at a call site (the
    /// #12187 `source_nat_static: None` divergence this closes).
    /// `tcp_flags` stays 0: the live entry carries only the OR-folded
    /// `observed_tcp_flags`, which is not the HA wire's per-packet flag
    /// byte (see `SessionEntry::observed_tcp_flags`). `generation` stays
    /// 0 (local origin; only peer imports carry one). Returns `None`
    /// when no live entry exists for `key`.
    pub(crate) fn synced_entry_for(
        &self,
        key: &SessionKey,
    ) -> Option<crate::afxdp::SyncedSessionEntry> {
        let entry = self.entry_by_key(key)?;
        Some(crate::afxdp::SyncedSessionEntry {
            // This local snapshot has no sibling-owned packet timestamp;
            // publish_shared_session preserves the prior same-ID value.
            sibling_last_seen_ns: 0,
            last_served_ns: 0,
            created_ns: entry.created_ns,
            last_activity_ns: entry.last_seen_ns,
            first_held_ns: entry.first_held_ns,
            expires_after_ns: entry.expires_after_ns,
            seen_rg_epoch: entry.seen_rg_epoch,
            materialized_workers: self
                .worker_id
                .and_then(|w| 1u128.checked_shl(w))
                .unwrap_or(0),
            key: key.clone(),
            decision: entry.decision,
            metadata: entry.metadata.clone(),
            source_nat_static: entry.source_nat_static,
            leak_incarnation: self.leak_incarnations.get(key).copied().unwrap_or(0),
            origin: entry.origin,
            protocol: key.protocol,
            tcp_flags: 0,
            generation: 0,
            session_id: entry.session_id,
            tcp_close_class: entry.tcp_close_class_wire(),
            tcp_handshake_state: entry.tcp_handshake_state_wire(key.protocol),
            rev_packets: entry.counters.rev_packets,
            fwd_packets: entry.counters.fwd_packets,
            pptp_call_ids: self.pptp_call_ids_wire_for(key),
            persistent_lease_hold: entry.persistent_lease_hold,
        })
    }

    /// #18792: return `(created_ns, last_seen_ns, first_held_ns, expires_after_ns, seen_rg_epoch, materialized_workers)`
    /// for a live entry (or zeros if absent, with this worker's bit when set).
    pub(crate) fn synced_lifecycle_for(
        &self,
        key: &SessionKey,
    ) -> (u64, u64, u64, u64, u32, u128) {
        let worker_bit = self
            .worker_id
            .and_then(|w| 1u128.checked_shl(w))
            .unwrap_or(0);
        match self.entry_by_key(key) {
            Some(entry) => (
                entry.created_ns,
                entry.last_seen_ns,
                entry.first_held_ns,
                entry.expires_after_ns,
                entry.seen_rg_epoch,
                worker_bit,
            ),
            None => (0, 0, 0, 0, 0, worker_bit),
        }
    }

    /// #10507: the receiver-local provenance paired with the zone policy
    /// stamp. The hit-row fast path answers freshness+authority through
    /// [`SessionTable::policy_revalidation_gate`] (one probe on the hit key);
    /// this single-probe accessor serves the reverse forward-companion check,
    /// which names a DIFFERENT key and therefore costs its own hash by
    /// necessity, not a double hash. A missing entry is conservatively
    /// unvalidated.
    pub(crate) fn policy_revalidation_kind(&self, key: &SessionKey) -> PolicyRevalidationKind {
        self.revalidation_record(key)
            .map(|record| record.entry.policy_revalidation_kind)
            .unwrap_or(PolicyRevalidationKind::Unvalidated)
    }
    /// #10635: does this entry carry fenced provenance — a recorded
    /// authorization (or reset-distrust) the #10507 companion fence may act
    /// on? Mirrors the gate's `fenced_provenance` rule
    /// (`policy_revalidation_gate`): `RecordedEgress`, or `Unvalidated`
    /// at the live generation (A1/A2 reset — a prior verdict was
    /// distrusted). Stale `Unvalidated` (never validated, #8618) carries
    /// no recorded authorization: fencing it would manufacture a DENY.
    /// A missing key is unfenced (the caller decides the no-companion arm).
    pub(crate) fn policy_revalidation_fenced(&self, key: &SessionKey) -> bool {
        let Some(record) = self.revalidation_record(key) else {
            return false;
        };
        matches!(
            record.entry.policy_revalidation_kind,
            PolicyRevalidationKind::RecordedEgress
        ) || (matches!(
            record.entry.policy_revalidation_kind,
            PolicyRevalidationKind::Unvalidated
        ) && record.entry.policy_revalidated_gen == self.policy_revalidation_gen
            && record.entry.policy_scheduler_expired == self.policy_scheduler_expired)
    }

    /// #19226: true iff `key` currently holds a fresh
    /// `PolicyRevalidationKind::LiveEgress` stamp at the live
    /// `(policy_revalidation_gen, policy_scheduler_expired)` pair.
    /// Zero-allocation snapshot used by `commit_deferred_owner_hit` so
    /// deferred `apply_deferred_synced_promotion` (`refresh_in_place`) does
    /// not clobber a `LiveEgress` verdict earned on this packet back into
    /// `#10507 A1`'s fresh `Unvalidated` fail-closed fence (while leaving any
    /// `RecordedEgress -> Unvalidated` reset untouched).
    pub(crate) fn is_policy_revalidated_live_fresh(&self, key: &SessionKey) -> bool {
        let Some(entry) = self.entry_by_key_quiet(key) else {
            return false;
        };
        matches!(
            entry.policy_revalidation_kind,
            PolicyRevalidationKind::LiveEgress
        ) && entry.policy_revalidated_gen == self.policy_revalidation_gen
            && entry.policy_scheduler_expired == self.policy_scheduler_expired
    }

    /// #12074: make a LiveEgress zone-policy verdict stale after a FIB-only
    /// route move changes the resolved egress zone. Only LiveEgress rows are
    /// invalidated; fresh Unvalidated/Recorded rows carry a fail-closed fence.
    /// Resolves query keys through the same guarded NAT-alias lookup as policy
    /// revalidation so reverse-translated hits invalidate their canonical row.
    pub(crate) fn invalidate_policy_revalidation(&mut self, key: &SessionKey) {
        let stale_gen = self.policy_revalidation_gen.wrapping_sub(1);
        if let Some(handle) = self.revalidation_handle(key)
            && let Some(record) = self.entries.get_mut(handle as usize)
            && matches!(
                record.entry.policy_revalidation_kind,
                PolicyRevalidationKind::LiveEgress
            )
        {
            record.entry.policy_revalidated_gen = stale_gen;
        }
    }

    /// #8356/#10507: record that this entry's zone-policy verdict has been
    /// re-derived under the live generation and retain how that verdict was
    /// derived. Takes the CANONICAL key; a miss is a no-op.
    pub(crate) fn mark_policy_revalidated(
        &mut self,
        key: &SessionKey,
        kind: PolicyRevalidationKind,
    ) {
        let live_gen = self.policy_revalidation_gen;
        if let Some(handle) = self.key_to_handle.get(key).copied()
            && let Some(record) = self.entries.get_mut(handle as usize)
            && record.key == *key
        {
            record.entry.policy_revalidated_gen = live_gen;
            record.entry.policy_scheduler_expired = self.policy_scheduler_expired;
            record.entry.policy_revalidation_kind = kind;
        }
    }

    /// #11600: persist a successful source-NAT predicate check and its
    /// provenance. Takes the canonical key so aliases and reverse hits stamp
    /// the judged forward row.
    pub(crate) fn mark_source_nat_revalidated(
        &mut self,
        key: &SessionKey,
        static_nat: Option<bool>,
    ) {
        let generation = self.forwarding_revalidation_gen;
        if let Some(handle) = self.key_to_handle.get(key).copied()
            && let Some(record) = self.entries.get_mut(handle as usize)
            && record.key == *key
        {
            record.entry.source_nat_revalidated =
                generation.valid.then_some(generation);
            record.entry.source_nat_static = static_nat;
        }
    }
    /// Carry the forward session's ordinary SNAT provenance onto its reverse
    /// companion without marking the translation as revalidated locally.
    pub(crate) fn set_source_nat_static(&mut self, key: &SessionKey, static_nat: Option<bool>) {
        if let Some(handle) = self.key_to_handle.get(key).copied()
            && let Some(record) = self.entries.get_mut(handle as usize)
            && record.key == *key
        {
            record.entry.source_nat_static = static_nat;
        }
    }

    /// #19187: update only `metadata.peer_egress_ifindex` in place without
    /// touching `decision`, `first_held_ns`, timestamps, or secondary indexes.
    pub(crate) fn set_peer_egress_ifindex(
        &mut self,
        key: &SessionKey,
        peer_egress_ifindex: Option<std::num::NonZeroI32>,
    ) {
        if let Some(handle) = self.key_to_handle.get(key).copied()
            && let Some(record) = self.entries.get_mut(handle as usize)
            && record.key == *key
        {
            record.entry.metadata.peer_egress_ifindex = peer_egress_ifindex;
        }
    }

    /// #3527: install the per-screened-zone half-open (`tcp_opening_ns`)
    /// timeout overrides (zone id → ns), driven from each zone's `syn-flood
    /// timeout`. Called at worker startup and on every runtime
    /// forwarding-snapshot rotation, right next to `set_timeouts`. A full
    /// replace (not a merge): a zone whose timeout was removed from the config
    /// drops out of the new map and reverts to the global default on the next
    /// install/refresh. Empty map = no per-zone override (global default for
    /// every zone), the pre-#3527 behavior.
    pub fn set_opening_overrides(&mut self, overrides: FxHashMap<u32, u64>) {
        self.opening_overrides = overrides;
    }

    /// #3527: resolve the half-open opening-window override for an ingress
    /// zone, or `None` to use the global `tcp_opening_ns`. The common case
    /// (no zone configures a syn-flood timeout) is an empty map and a single
    /// missed lookup.
    #[inline]
    fn opening_override_for(&self, ingress_zone: u32) -> Option<u64> {
        if self.opening_overrides.is_empty() {
            return None;
        }
        self.opening_overrides.get(&ingress_zone).copied()
    }

    /// #2134/#10985/#11057: drive optional destination-IP session-limit
    /// accounting from the applied screen-profile snapshot. Source-IP counts
    /// remain active independently to enforce the default per-source quota.
    ///
    /// Destination counts clear on disable and are rebuilt on the OFF->ON
    /// edge, so live sessions are represented before teardown can decrement.
    pub fn set_session_limit_active(&mut self, active: bool) {
        if !active {
            self.session_limit_dst_counts.clear();
            self.session_limit_dst_reserved_counts.clear();
        } else if !self.session_limit_active {
            for (key, handle) in &self.key_to_handle {
                if let Some(record) = self.entries.get(*handle as usize) {
                    let ingress_zone = record.entry.metadata.ingress_zone;
                    if self.session_limit_counted(
                        key,
                        record.entry.origin,
                        record.entry.metadata.is_reverse,
                    ) {
                        let c = self
                            .session_limit_dst_counts
                            .entry((ingress_zone, key.dst_ip))
                            .or_insert(0);
                        *c = c.saturating_add(1);
                    }
                }
            }
            for reservation in self.pmech_reservations.values() {
                if reservation.counted_limit {
                    let c = self
                        .session_limit_dst_reserved_counts
                        .entry((reservation.ingress_zone, reservation.dst_ip))
                        .or_insert(0);
                    *c = c.saturating_add(1);
                }
            }
        }
        self.session_limit_active = active;
    }
    /// #18640: set this table's slot in the node's HA fan-out (see
    /// `session_limit_shard_index`). Called once at worker launch with the
    /// worker's rank in the bring-up's worker set and that set's size. The
    /// counts are rebuilt from the slab under the new designation, so a later
    /// decrement always matches the increment the same predicate made.
    pub(crate) fn set_session_limit_shard(&mut self, index: u32, width: u32) {
        let width = width.max(1);
        let index = index.min(width - 1);
        if index == self.session_limit_shard_index && width == self.session_limit_shard_width {
            return;
        }
        self.session_limit_shard_index = index;
        self.session_limit_shard_width = width;
        self.rebuild_session_limit_counts();
    }

    /// #18640: source-count decrements that found no count (see the field).
    #[cfg(test)]
    pub(crate) fn session_limit_dec_underflows(&self) -> u64 {
        self.session_limit_dec_underflows
    }

    /// #18640: this table's (index, width) slot, for the worker-setup cell.
    #[cfg(test)]
    pub(crate) fn session_limit_shard(&self) -> (u32, u32) {
        (self.session_limit_shard_index, self.session_limit_shard_width)
    }

    /// #18640: whether THIS worker charges a fanned-out HA copy of the session
    /// keyed `key`. Exactly one worker of the node's fan-out does.
    #[inline]
    fn session_limit_charges_fanout_copy(&self, key: &SessionKey) -> bool {
        use std::hash::BuildHasher;
        let width = self.session_limit_shard_width;
        width <= 1
            || (self.session_limit_shard_hash.hash_one(key) % u64::from(width))
                == u64::from(self.session_limit_shard_index)
    }

    /// #2134/#3122/#10310/#18640: the counted-class predicate, the single
    /// definition every increment, decrement and transition site uses.
    ///
    /// A row counts toward the per-source quota iff it is the forward half of
    /// a logical session this worker is charged for:
    /// - reverse rows never count (one charge per logical session);
    /// - `WorkerLocalImport` replicas of a session another worker authored do
    ///   not count (#10310);
    /// - a fanned-out HA copy (`SyncImport`, and `SyncLiveness`, which is
    ///   stored as `SyncImport`) counts on exactly ONE worker of the node
    ///   (#18640), so a standby's quota sees each peer session once, spread
    ///   across workers the way RSS spreads local sessions. #3122 holds: the
    ///   copies still count, so failover cannot hand a client a fresh quota;
    /// - every other origin (local flows, transient seeds, the serving worker's
    ///   `SharedMaterialize` / `SharedPromote` row) counts on its own worker.
    #[inline]
    pub(crate) fn session_limit_counted(
        &self,
        key: &SessionKey,
        origin: SessionOrigin,
        is_reverse: bool,
    ) -> bool {
        if is_reverse || !install::session_limit_origin_counted(origin) {
            return false;
        }
        if matches!(origin, SessionOrigin::SyncImport | SessionOrigin::SyncLiveness) {
            return self.session_limit_charges_fanout_copy(key);
        }
        true
    }

    /// #18640: recompute the source (and, when enabled, destination) counts
    /// from the live slab with the current predicate. Reservation counts are
    /// local and unaffected.
    fn rebuild_session_limit_counts(&mut self) {
        let mut src: Vec<(u32, IpAddr, IpAddr)> = Vec::new();
        for (key, handle) in &self.key_to_handle {
            if let Some(record) = self.entries.get(*handle as usize)
                && self.session_limit_counted(
                    key,
                    record.entry.origin,
                    record.entry.metadata.is_reverse,
                )
            {
                src.push((record.entry.metadata.ingress_zone, key.src_ip, key.dst_ip));
            }
        }
        self.session_limit_src_counts.clear();
        self.session_limit_dst_counts.clear();
        for (zone, sip, dip) in src {
            self.session_limit_inc(zone, sip, dip);
        }
    }

    /// #2134/#10985: non-mutating read of the live count for one source IP
    /// within an ingress zone. Used by the new-flow check before a session
    /// is created so the (limit+1)-th new flow is dropped only against its
    /// own zone's allowance. Read-only: an absent pair reads 0 (#2128).
    #[inline]
    pub fn session_limit_src_count(&self, ingress_zone: u32, ip: IpAddr) -> u32 {
        self.session_limit_src_counts
            .get(&(ingress_zone, ip))
            .copied()
            .unwrap_or(0)
            .saturating_add(
                self.session_limit_src_reserved_counts
                    .get(&(ingress_zone, ip))
                    .copied()
                    .unwrap_or(0),
            )
    }

    /// #2134/#10985: non-mutating read of the live count for one destination
    /// IP within an ingress zone. Mirror of [`session_limit_src_count`].
    #[inline]
    pub fn session_limit_dst_count(&self, ingress_zone: u32, ip: IpAddr) -> u32 {
        self.session_limit_dst_counts
            .get(&(ingress_zone, ip))
            .copied()
            .unwrap_or(0)
            .saturating_add(
                self.session_limit_dst_reserved_counts
                    .get(&(ingress_zone, ip))
                    .copied()
                    .unwrap_or(0),
            )
    }
    /// #2134/#3122/#10310/#10985/#11057: increment the always-on source count
    /// and, when enabled, the optional destination count for a freshly
    /// counted session. Caller MUST have evaluated the shared counted-class
    /// predicate (`session_limit_counted`).
    #[inline]
    fn session_limit_inc(&mut self, ingress_zone: u32, src_ip: IpAddr, dst_ip: IpAddr) {
        let c = self
            .session_limit_src_counts
            .entry((ingress_zone, src_ip))
            .or_insert(0);
        *c = c.saturating_add(1);
        if !self.session_limit_active {
            return;
        }
        let c = self
            .session_limit_dst_counts
            .entry((ingress_zone, dst_ip))
            .or_insert(0);
        *c = c.saturating_add(1);
    }

    /// #2134/#10985/#11057: decrement the always-on source count and optional
    /// destination count for a removed counted session, evicting each map
    /// entry at zero (#2128). Caller MUST have evaluated the counted-class
    /// predicate.
    #[inline]
    fn session_limit_dec(&mut self, ingress_zone: u32, src_ip: IpAddr, dst_ip: IpAddr) {
        let src_key = (ingress_zone, src_ip);
        if let Some(c) = self.session_limit_src_counts.get_mut(&src_key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.session_limit_src_counts.remove(&src_key);
            }
        } else {
            // #18640: a decrement with no matching increment. The saturating
            // shape would otherwise hide a double decrement (or a decrement
            // under a different predicate) completely; the cells assert 0.
            #[cfg(test)]
            {
                self.session_limit_dec_underflows = self.session_limit_dec_underflows.saturating_add(1);
            }
        }
        if !self.session_limit_active {
            return;
        }
        let dst_key = (ingress_zone, dst_ip);
        if let Some(c) = self.session_limit_dst_counts.get_mut(&dst_key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.session_limit_dst_counts.remove(&dst_key);
            }
        }
    }

    /// #2134/#10985 test helper: number of live source zone/IP count entries.
    /// Pins the #2128 evict-on-zero invariant (no phantom zero entries survive).
    #[cfg(test)]
    pub(crate) fn session_limit_src_map_len(&self) -> usize {
        self.session_limit_src_counts.len()
    }

    /// #2134/#10985 test helper: number of live destination zone/IP count entries.
    #[cfg(test)]
    pub(crate) fn session_limit_dst_map_len(&self) -> usize {
        self.session_limit_dst_counts.len()
    }

    pub fn len(&self) -> usize {
        // Use key_to_handle (the authoritative primary index) so the
        // count reflects "installed sessions" even if the slab ever
        // held an orphan record from a partial cleanup path.
        self.key_to_handle.len()
    }
    /// #18742: live slot extent used by the budgeted ct-refresh walk. Match
    /// `iter_with_idle_budgeted`'s bound so the shared-evidence cadence scales
    /// with imported sessions even when their count exceeds `max_sessions`.
    pub(crate) fn ct_refresh_slab_len(&self) -> usize {
        self.slot_high_watermark.min(self.entries.capacity())
    }


    pub fn max_sessions(&self) -> usize {
        self.max_sessions
    }

    /// #6297 test helper: the monotonic backing-slab capacity. The budgeted
    /// refresh walk deliberately does NOT bound to this after a drain — it
    /// bounds to `slot_high_watermark` instead. Used by the fail-on-revert
    /// test to assert the walk visits < `capacity()` slots.
    #[cfg(test)]
    pub(crate) fn entries_capacity_for_test(&self) -> usize {
        self.entries.capacity()
    }

    /// #6297 test helper: the live-extent high-watermark the budgeted refresh
    /// walk bounds to (`1 + the highest slot index ever handed out`).
    #[cfg(test)]
    pub(crate) fn slot_high_watermark_for_test(&self) -> usize {
        self.slot_high_watermark
    }

    /// #1760: cumulative NAT reverse-key displacement events on
    /// `nat_reverse_index` (see the field doc). Published per-worker on
    /// the ~1 Hz runtime cadence and aggregated into
    /// `ProcessStatus.nat_reverse_key_collisions` for operators.
    pub fn nat_reverse_key_collisions(&self) -> u64 {
        self.nat_reverse_key_collisions
    }

    /// #6751: the DIFFERENT-SOURCE subset of `nat_reverse_key_collisions`.
    /// Published on the same per-worker cadence and aggregated into
    /// `ProcessStatus.nat_reverse_key_collisions_distinct_src`.
    pub fn nat_reverse_key_collisions_distinct_src(&self) -> u64 {
        self.nat_reverse_key_collisions_distinct_src
    }

    // ── #964 Step 1 internal helpers ─────────────────────────────
    //
    // Centralize key→handle and handle→record resolution so the rest
    // of the impl uses these short forms instead of repeating
    // `self.key_to_handle.get(key).and_then(|h| self.entries.get(*h as usize))`
    // throughout 30+ call sites.

    /// #10890/#16019: identifies locally-owned, never-replied entries
    /// eligible for pressure shedding. TCP: handshake incomplete.
    /// Non-TCP: no reverse packet yet (see `SessionCounters::replied`
    /// — the exact signal, immune to the no-app-timeout seeding
    /// divergence). Closing entries are never
    /// victims (they reap on their short close window). Peer imports,
    /// transient seeds, fabric-ingress rows and reverse companions are
    /// not candidates.
    #[inline]
    fn is_pressure_shed_unreplied(
        key: &SessionKey,
        entry: &SessionEntry,
        expect_reverse: bool,
    ) -> bool {
        !entry.closing
            && entry.metadata.is_reverse == expect_reverse
            && !entry.metadata.fabric_ingress
            && !entry.origin.is_peer_synced()
            && !entry.origin.is_transient_local_seed()
            && !entry.origin.is_local_tun_origin()
            && if key.protocol == PROTO_TCP {
                !entry.established || entry.handshake_pending
            } else {
                !entry.counters.replied()
                    && !(entry.metadata.inactivity_timeout_ns.is_some() && entry.established)
            }
    }

    /// #6297: insert a record into the session slab and advance the
    /// live-extent high-watermark. This is the SOLE slab-insert choke
    /// point so the `slot_high_watermark` invariant holds for every insert
    /// path (fresh install, synced import, and the test-only
    /// `restore_entry`). The slab hands back the slot index it used —
    /// reusing a vacant slot from its free list when one exists, extending
    /// the backing Vec otherwise — so `raw + 1` is the extent this record
    /// occupies. Bumping the watermark to at least that guarantees
    /// `slot_high_watermark >= 1 + every occupied slot index`, which the
    /// budgeted refresh walk relies on to never skip a live session.
    ///
    /// #10890: register eligible forward unreplied records here so every
    /// insert path maintains the pressure-shed candidate index.
    #[inline]
    fn insert_record(&mut self, record: SessionRecord) -> usize {
        let opening_key =
            Self::is_pressure_shed_unreplied(&record.key, &record.entry, false)
                .then(|| record.key.clone());
        let bare_tuple = record.key.bare_tuple();
        // #18562: the slab insert choke point publishes a forward punt seed to
        // the node's directory; `remove_entry` is its retire twin.
        if record.entry.origin == SessionOrigin::FabricPuntSeed && !record.entry.metadata.is_reverse {
            let _ = self.punt_seeds.publish(
                &record.key,
                PuntSeedRow {
                    decision: record.entry.decision,
                    metadata: record.entry.metadata.clone(),
                    session_id: record.entry.session_id,
                    table_token: self.punt_seed_table_token,
                    expires_at_ns: PuntSeedRow::deadline(
                        record.entry.created_ns,
                        record.entry.expires_after_ns,
                    ),
                },
                record.entry.created_ns,
            );
        }
        let live_served_eligible = record.entry.origin == SessionOrigin::SharedPromote
            || record.entry.origin.is_peer_synced();
        let raw = self.entries.insert(record);
        let handle: u32 = raw.try_into().expect("slab handle exceeds u32");
        if let Some(key) = opening_key {
            self.pressure_shed_unreplied.insert(key, ());
        }
        self.bare_tuple_index
            .entry(bare_tuple)
            .and_modify(|bucket| bucket.insert(handle))
            .or_insert(BareTupleHandleBucket::One(handle));
        // Only grows, never shrinks — see the `slot_high_watermark` field
        // doc for why a stale-low watermark would be a correctness bug but
        // a slightly-high one is merely a few wasted vacant visits.
        if raw + 1 > self.slot_high_watermark {
            self.slot_high_watermark = raw + 1;
        }
        // #19046: only sync with the node-wide live-served registry for
        // `SharedPromote` / peer-synced installs; ordinary local new-flow
        // inserts just clear any stale slot without taking the registry mutex.
        if live_served_eligible {
            self.sync_live_served_slot_for_handle(raw);
        } else {
            self.clear_live_served_slot(raw);
        }
        if let Some(slot) = self.sibling_counter_slots.get_mut(raw) {
            debug_assert!(
                slot.is_none(),
                "insert_record observed uncleaned sibling counter slot at handle {raw}"
            );
            *slot = None;
        }
        self.clear_progress_refused_epoch(raw);
        self.bump_handshake_evidence_epoch();
        raw
    }

    #[inline]
    pub(in crate::session) fn bump_handshake_evidence_epoch(&mut self) {
        self.handshake_evidence_epoch = self.handshake_evidence_epoch.wrapping_add(1).max(1);
    }

    #[inline]
    fn progress_refused_epoch(&self, handle: usize) -> u64 {
        self.progress_refused_epochs.get(handle).copied().unwrap_or(0)
    }

    #[inline]
    fn set_progress_refused_epoch(&mut self, handle: usize, epoch: u64) {
        if handle >= self.progress_refused_epochs.len() {
            self.progress_refused_epochs.resize(handle + 1, 0);
        }
        self.progress_refused_epochs[handle] = epoch;
    }

    #[inline]
    fn clear_progress_refused_epoch(&mut self, handle: usize) {
        if let Some(slot) = self.progress_refused_epochs.get_mut(handle) {
            *slot = 0;
        }
    }

    fn remove_bare_tuple_handle(&mut self, key: BareSessionTuple, handle: u32) {
        let remove_key = self
            .bare_tuple_index
            .get_mut(&key)
            .is_some_and(|bucket| bucket.remove(handle));
        if remove_key {
            self.bare_tuple_index.remove(&key);
        }
    }

    /// Resolve the slab handle for a forward-key direct lookup.
    /// Returns None if the key isn't installed.
    #[inline]
    fn handle_for_key(&self, key: &SessionKey) -> Option<u32> {
        self.key_to_handle.get(key).copied()
    }

    /// Resolve a packet key to its canonical session record, including the
    /// reverse-translated alias index. A stale primary handle remains terminal:
    /// the resolver does not fall through to a different session's alias.
    #[inline]
    fn record_by_key(&self, key: &SessionKey) -> Option<&SessionRecord> {
        // #7919: count the miss HERE rather than at the call sites.
        let Some((handle, via_alias)) = self.resolve_lookup_handle(key) else {
            self.lookup_miss_no_handle
                .fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        };
        let Some(record) = self.entries.get(handle as usize) else {
            self.lookup_miss_stale_handle
                .fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        };
        if !Self::lookup_record_matches_key(record, key, via_alias) {
            self.lookup_miss_key_mismatch
                .fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        }
        Some(record)
    }
    /// #16223: quiet twin of `record_by_key` for evidence probes that
    /// speculate about a companion/serving key which may legitimately
    /// be absent (a replica table holds no companion). A speculative
    /// miss is not a lookup failure and must not move the #7919 miss
    /// counters, whose contract is that they measure only real lookup
    /// failures on the packet path.
    #[inline]
    fn record_by_key_quiet(&self, key: &SessionKey) -> Option<&SessionRecord> {
        let (handle, via_alias) = self.resolve_lookup_handle(key)?;
        let record = self.entries.get(handle as usize)?;
        if !Self::lookup_record_matches_key(record, key, via_alias) {
            return None;
        }
        Some(record)
    }

    #[inline]
    fn entry_by_key_quiet(&self, key: &SessionKey) -> Option<&SessionEntry> {
        self.record_by_key_quiet(key).map(|r| &r.entry)
    }

    /// Mutable twin of `record_by_key`, returning the slab handle alongside
    /// the matched record so callers can index handle-keyed side tables
    /// (`live_served_slots`) without re-hashing `key`.
    ///
    /// #18792: returns `ProbeRecordLookup::NoHandle` without bumping
    /// `lookup_miss_no_handle` so `probe_hit_inner` can resolve a post-NAT
    /// forward-wire alias via `forward_wire_candidate_handle` before recording
    /// a `#7919` miss. Stale-handle and key-mismatch failures are still counted
    /// immediately and returned as `InvalidHandle` (terminal).
    #[inline]
    fn record_by_key_mut_with_handle_and_hint(
        &mut self,
        key: &SessionKey,
        expected_install_epoch: u64,
        hint: Option<&std::cell::Cell<u32>>,
    ) -> ProbeRecordLookup<'_> {
        if expected_install_epoch != PROBE_ANY_INCARNATION
            && let Some(hint_cell) = hint
        {
            let raw = hint_cell.get();
            if raw != u32::MAX {
                let via_alias = (raw >> 31) != 0;
                let handle = (raw & 0x7fff_ffff) as usize;
                let valid = (!via_alias || !self.has_shadowed_reverse_alias)
                    && self.entries.get(handle).is_some_and(|record| {
                        record.entry.install_epoch == expected_install_epoch
                            && Self::lookup_record_matches_key(record, key, via_alias)
                    });
                if valid {
                    return match self.entries.get_mut(handle) {
                        Some(record) => ProbeRecordLookup::Found(handle, record),
                        None => ProbeRecordLookup::InvalidHandle,
                    };
                }
                hint_cell.set(u32::MAX);
            }
        }
        let Some((handle_u32, via_alias)) = self.resolve_lookup_handle(key) else {
            return ProbeRecordLookup::NoHandle;
        };
        let handle = handle_u32 as usize;
        let Some(record) = self.entries.get_mut(handle) else {
            self.lookup_miss_stale_handle
                .fetch_add(1, AtomicOrdering::Relaxed);
            return ProbeRecordLookup::InvalidHandle;
        };
        if !Self::lookup_record_matches_key(record, key, via_alias) {
            self.lookup_miss_key_mismatch
                .fetch_add(1, AtomicOrdering::Relaxed);
            return ProbeRecordLookup::InvalidHandle;
        }
        if expected_install_epoch != PROBE_ANY_INCARNATION
            && record.entry.install_epoch == expected_install_epoch
            && handle < 0x7fff_ffff
            && let Some(hint_cell) = hint
        {
            let encoded = ((via_alias as u32) << 31) | (handle as u32);
            hint_cell.set(encoded);
        }
        ProbeRecordLookup::Found(handle, record)
    }

    #[inline]
    fn record_by_key_mut_with_handle(
        &mut self,
        key: &SessionKey,
    ) -> Option<(usize, &mut SessionRecord)> {
        let Some((handle, via_alias)) = self.resolve_lookup_handle(key) else {
            self.lookup_miss_no_handle
                .fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        };
        let handle = handle as usize;
        let Some(record) = self.entries.get_mut(handle) else {
            self.lookup_miss_stale_handle
                .fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        };
        if !Self::lookup_record_matches_key(record, key, via_alias) {
            self.lookup_miss_key_mismatch
                .fetch_add(1, AtomicOrdering::Relaxed);
            return None;
        }
        Some((handle, record))
    }

    /// Mutable twin of `record_by_key`, with the identical direct/alias
    /// resolution and stale-handle validation.
    #[inline]
    fn record_by_key_mut(&mut self, key: &SessionKey) -> Option<&mut SessionRecord> {
        self.record_by_key_mut_with_handle(key).map(|(_, record)| record)
    }

    /// #16223 / #18792: quiet mutable twin of `record_by_key_mut_with_handle`
    /// for speculative companion lookups (e.g. folding a reverse packet onto a
    /// local forward companion that may legitimately live only on another RSS
    /// worker). A missing companion is not a lookup failure and must not
    /// perturb the #7919 miss counters.
    #[inline]
    fn record_by_key_mut_with_handle_quiet(
        &mut self,
        key: &SessionKey,
    ) -> Option<(usize, &mut SessionRecord)> {
        let (handle, via_alias) = self.resolve_lookup_handle(key)?;
        let handle = handle as usize;
        let record = self.entries.get_mut(handle)?;
        if !Self::lookup_record_matches_key(record, key, via_alias) {
            return None;
        }
        Some((handle, record))
    }

    #[inline]
    fn entry_by_key_mut_quiet(&mut self, key: &SessionKey) -> Option<&mut SessionEntry> {
        self.record_by_key_mut_with_handle_quiet(key)
            .map(|(_, record)| &mut record.entry)
    }

    /// #7919 TEST SEAM: point `key` at `handle` in the key index, bypassing
    /// install.
    ///
    /// The stale-handle and key-mismatch causes are INTERNAL INCONSISTENCIES —
    /// the index disagreeing with the slab — and are unreachable through the
    /// public API by construction. That is exactly why they are worth counting
    /// (either one means a real bug), and exactly why a cell cannot reach them
    /// without a seam.
    ///
    /// Without this, a test can only exercise the no-handle cause, and a
    /// mutation collapsing the three counters into one ESCAPES — measured. A
    /// test named "separates the three causes" that exercises one is a false
    /// claim in its own name.
    #[cfg(test)]
    pub(crate) fn debug_force_handle(&mut self, key: &SessionKey, handle: u32) {
        self.key_to_handle.insert(key.clone(), handle);
    }

    /// #7919 TEST SEAM: the handle currently indexed for `key`.
    #[cfg(test)]
    pub(crate) fn debug_handle_for_key(&self, key: &SessionKey) -> Option<u32> {
        self.handle_for_key(key)
    }

    /// #7919: cumulative by-key lookup misses on this worker's table, split by
    /// cause: (no handle, stale handle, key mismatch).
    pub(crate) fn lookup_miss_counts(&self) -> (u64, u64, u64) {
        (
            self.lookup_miss_no_handle.load(AtomicOrdering::Relaxed),
            self.lookup_miss_stale_handle.load(AtomicOrdering::Relaxed),
            self.lookup_miss_key_mismatch.load(AtomicOrdering::Relaxed),
        )
    }
    /// #18520 test instrument: cumulative calls into
    /// `cache_hit_handshake_progress` + `node_served_evidence`.
    #[cfg(test)]
    pub(crate) fn handshake_progress_probe_count_for_test(&self) -> u64 {
        self.handshake_progress_probes
            .load(AtomicOrdering::Relaxed)
    }
    /// #18533 test instrument: `(expected_ack, undo_capture, emit_resolve)`
    /// lookup counts — see `ProbeCostProbes`.
    #[cfg(test)]
    pub(crate) fn probe_cost_counts_for_test(&self) -> (u64, u64, u64) {
        (
            self.probe_cost_probes.expected_ack.load(AtomicOrdering::Relaxed),
            self.probe_cost_probes.undo_capture.load(AtomicOrdering::Relaxed),
            self.probe_cost_probes.emit_resolve.load(AtomicOrdering::Relaxed),
        )
    }
    /// #18533 round 2 test instrument: rollback undo records built.
    #[cfg(test)]
    pub(crate) fn probe_undo_records_for_test(&self) -> u64 {
        self.probe_cost_probes.undo_records.load(AtomicOrdering::Relaxed)
    }
    /// #18533 test view: undo records awaiting admission or rollback.
    #[cfg(test)]
    pub(crate) fn pending_probe_undo_len_for_test(&self) -> usize {
        self.pending_probe_undo.len()
    }
    #[cfg(test)]
    pub(crate) fn expiry_key_index_probe_count_for_test(&self) -> u64 {
        self.expiry_key_index_probes
            .load(AtomicOrdering::Relaxed)
    }


    /// Convenience: borrow the entry only (skipping the canonical
    /// key field). Used by call sites that don't need the key.
    #[inline]
    fn entry_by_key(&self, key: &SessionKey) -> Option<&SessionEntry> {
        self.record_by_key(key).map(|r| &r.entry)
    }

    /// #10582 / #19153 fold 1: whether a live LOCAL row (one whose origin does
    /// not yield to the peer) holds `key`. This is the clobber guard of
    /// `upsert_synced_with_origin`, which refuses a non-adopted peer install
    /// over such a row, and the materialize pre-check that judges the same
    /// refusal before claiming the tuple gate. One probe, no clone.
    #[inline]
    pub(crate) fn holds_local_row(&self, key: &SessionKey) -> bool {
        self.entry_by_key_quiet(key)
            .is_some_and(|existing| !existing.origin.yields_to_peer())
    }

    #[inline]
    fn entry_by_key_mut(&mut self, key: &SessionKey) -> Option<&mut SessionEntry> {
        self.record_by_key_mut(key).map(|r| &mut r.entry)
    }

    /// Copy the close fields from a live entry before explicit teardown removes it.
    pub(crate) fn close_snapshot_for(&self, key: &SessionKey) -> Option<SessionCloseSnapshot> {
        self.entry_by_key(key).map(|entry| SessionCloseSnapshot {
            policy_generation: entry.policy_generation,
            created_ns: entry.created_ns,
            last_seen_ns: entry.effective_last_seen_ns(),
            counters: entry.counters,
            observed_tos: entry.observed_tos,
            observed_tcp_flags: entry.observed_tcp_flags,
            session_id: entry.session_id,
            tcp_close_class: entry.tcp_close_class_wire(),
            tcp_handshake_state: entry.tcp_handshake_state_wire(key.protocol),
            dpi_app_id: self.dpi_app_id_for_session_id(entry.session_id),
        })
    }

    /// #5213: the STABLE session id (`SessionEntry.session_id`, #4915) for the
    /// live entry keyed by `key`, or `0` when no live entry exists. Used by the
    /// conntrack-mirror publish (`show security flow session`) so its id matches
    /// the one RT_FLOW emits for the same session; `0` keeps the legacy ordinal
    /// fallback on the Go render side. Mirrors the same `entry_by_key(...).
    /// session_id` read the Open/Close delta harvest already performs.
    #[inline]
    pub(crate) fn session_id_for(&self, key: &SessionKey) -> u64 {
        self.entry_by_key(key).map(|e| e.session_id).unwrap_or(0)
    }

    /// #19173: the `install_epoch` of the record the fused cache-hit probe
    /// (`probe_hit_inner`) resolves for `key` at `now_ns`, or `None` when it
    /// resolves none. The flow-cache seed stamps this onto the entry and the
    /// probe refuses any other incarnation, so the resolution here must be
    /// the probe's: the direct or reverse-alias record (whatever its
    /// liveness; the probe does not fall through past a found record), else
    /// the single live forward-wire candidate (#18656). Quiet: a seed-time
    /// speculative read is not a packet-path lookup miss (#7919).
    pub(crate) fn backing_install_epoch_for_cache_hit(
        &self,
        key: &SessionKey,
        now_ns: u64,
    ) -> Option<u64> {
        if let Some(record) = self.record_by_key_quiet(key) {
            return Some(record.entry.install_epoch);
        }
        self.forward_wire_candidate_handle(key, Some(now_ns))
            .and_then(|handle| self.entries.get(handle as usize))
            .map(|record| record.entry.install_epoch)
    }
    /// #19026: the session id, origin and disposition of the row under
    /// exactly `key` (the superseded-Close gate, `afxdp/session_delta.rs`).
    pub(crate) fn exact_row_announcement(
        &self,
        key: &SessionKey,
    ) -> Option<(u64, SessionOrigin, crate::afxdp::ForwardingDisposition)> {
        self.entry_by_key(key)
            .map(|e| (e.session_id, e.origin, e.decision.resolution.disposition))
    }
    /// Capture the identity used to fence a deferred ct-slice shared-evidence
    /// emission against a same-key replacement or NAT-decision rewrite.
    #[inline]
    pub(crate) fn ct_slice_emit_identity_for(
        &self,
        key: &SessionKey,
    ) -> Option<(u64, NatDecision)> {
        self.entry_by_key(key)
            .map(|entry| (entry.session_id, entry.decision.nat))
    }

    /// Read install-time fields together after a successful install.
    /// Callers that need the conntrack mirror and replication payload should
    /// perform this one primary-key probe rather than re-hashing per field.
    #[inline]
    pub(crate) fn installed_session_info(&self, key: &SessionKey) -> Option<SessionInstallInfo> {
        self.entry_by_key(key).map(|entry| SessionInstallInfo {
            session_id: entry.session_id,
            source_nat_static: entry.source_nat_static,
            timeout_secs: (entry.expires_after_ns / 1_000_000_000) as u32,
            handshake_state_wire: entry.tcp_handshake_state_wire(key.protocol),
            conntrack_state: entry.conntrack_state(key.protocol),
        })
    }

    /// #19372: derive the live BPF conntrack mirror `SESS_STATE_*` byte for
    /// `key` (`SESS_STATE_NONE` when absent). For a non-TCP reverse row, check
    /// its forward companion where reply packets are folded.
    #[inline]
    pub(crate) fn conntrack_state_for(&self, key: &SessionKey) -> u8 {
        let Some(entry) = self.entry_by_key_quiet(key) else {
            return crate::afxdp::bpf_map::SESS_STATE_NONE;
        };
        if key.protocol != PROTO_TCP && entry.metadata.is_reverse {
            let fwd_key = reverse_session_key(key, entry.decision.nat);
            if let Some(fwd) = self.entry_by_key_quiet(&fwd_key) {
                return fwd.conntrack_state(fwd_key.protocol);
            }
            return crate::afxdp::bpf_map::SESS_STATE_ESTABLISHED;
        }
        entry.conntrack_state(key.protocol)
    }

    /// Read local-hit attributes from one already-known canonical key.
    #[inline]
    pub(crate) fn lookup_aux_info(&self, key: &SessionKey) -> SessionLookupAux {
        let Some(entry) = self.entry_by_key(key) else {
            return SessionLookupAux::unknown();
        };
        SessionLookupAux {
            session_id: entry.session_id,
            source_nat_static: entry.source_nat_static,
            leak_incarnation: self.leak_incarnations.get(key).copied().unwrap_or(0),
        }
    }
    /// Return the session identity for the lowest live slab handle sharing
    /// this bare five-tuple, or None when no scoped incarnation is present.
    /// The ordered collision bucket preserves the previous slab-iteration
    /// result while keeping lookup independent of total table size.
    #[inline]
    pub(crate) fn session_id_for_bare_tuple(&self, key: &SessionKey) -> Option<u64> {
        let bare_tuple = key.bare_tuple();
        let handle = self.bare_tuple_index.get(&bare_tuple)?.first()?;
        let record = self.entries.get(handle as usize)?;
        if record.key.bare_tuple() != bare_tuple {
            debug_assert!(
                false,
                "bare-tuple index handle {} points at a different tuple",
                handle
            );
            return None;
        }
        Some(record.entry.session_id)
    }
    /// #9582: true when `session_id` was minted by ANOTHER worker and carried here.
    ///
    /// `alloc_session_id` puts this table's namespace, `(node_bit << 15 | worker_id)
    /// << 48`, in the high 16 bits of every id it mints. So a non-zero id whose high
    /// bits differ was adopted from the publisher (for a local session's replica,
    /// the installer). An id minted here, or 0, is not carried.
    pub(in crate::session) fn session_id_carried_from_another_worker(
        &self,
        session_id: u64,
    ) -> bool {
        const NAMESPACE_MASK: u64 = 0xFFFF_u64 << 48;
        session_id != 0 && (session_id & NAMESPACE_MASK) != self.session_id_worker_hi
    }

    /// #9412: the live entry's close class on the HA wire (`0` if open or
    /// absent), for the Open deltas that re-announce an existing session.
    pub(crate) fn close_class_wire_for(&self, key: &SessionKey) -> u8 {
        self.entry_by_key(key)
            .map(|e| e.tcp_close_class_wire())
            .unwrap_or(0)
    }

    /// #19175 fold 1 / fold 2 (B3): the close an Owner replay just applied, as
    /// the shared map must carry it. `matched` is the canonical key the replay
    /// reported (`apply_deferred_owner_hit_with_ack`). Returns that row and its
    /// companion (`reverse_session_key`), each only when it is in this table,
    /// closing, and carries a session id: the companion is the row F17 just
    /// closed. A companion that lives only in shared or on a sibling is not
    /// published here (its identity is not in hand; see
    /// `session_glue::replay_owner_hit`). Cold: one call per close transition.
    ///
    /// #19175 B3 origin gates:
    /// - Peer-owned rows (`SyncImport`, `SyncLiveness`, `SharedMaterialize`)
    ///   that were not promoted to local ownership (`FabricRedirect`,
    ///   `Deferred`, `NotCurrent`, standby) publish nothing, preventing a
    ///   blind RST on a non-owner packet from poisoning standby shared maps.
    ///   (When a locally owned forward hit promoted F alone, leaving its
    ///   reverse companion R as `SyncImport`, F's authoritative close still
    ///   publishes R.)
    /// - `WorkerLocalImport` replicas mirror #18537's downgrade
    ///   (`TcpCloseClass::Reset` -> `TcpCloseClass::Closing`, matching
    ///   `emit_session_state_update_inner`), so an unverified replica RST
    ///   never latches `Reset (3)` into shared maps or HA bulk export.
    pub(crate) fn shared_close_publications(
        &self,
        matched: &SessionKey,
    ) -> [Option<SharedClosePublication>; 2] {
        let Some(matched_entry) = self.entry_by_key(matched) else {
            return [None, None];
        };
        if matched_entry.origin.is_cluster_synced_origin() {
            return [None, None];
        }
        let is_cross_worker_replica = |key: &SessionKey, entry: &SessionEntry| {
            entry.origin == SessionOrigin::WorkerLocalImport
                || (entry.origin == SessionOrigin::ReverseFlow
                    && entry.metadata.is_reverse
                    && self.session_id_carried_from_another_worker(entry.session_id)
                    && self
                        .entry_by_key_quiet(&reverse_session_key(key, entry.decision.nat))
                        .is_none())
        };
        let matched_is_worker_replica = is_cross_worker_replica(matched, matched_entry);
        let publication = |key: &SessionKey, allow_unpromoted_companion: bool| {
            self.entry_by_key_quiet(key).and_then(|entry| {
                if !entry.closing || entry.session_id == 0 {
                    return None;
                }
                if !allow_unpromoted_companion && entry.origin.is_cluster_synced_origin() {
                    return None;
                }
                let local_close_class = entry.tcp_close_class_wire();
                let close_class = if (matched_is_worker_replica
                    || is_cross_worker_replica(key, entry))
                    && local_close_class == TcpCloseClass::Reset.to_wire()
                {
                    TcpCloseClass::Closing.to_wire()
                } else {
                    local_close_class
                };
                Some(SharedClosePublication {
                    key: key.clone(),
                    session_id: entry.session_id,
                    nat: entry.decision.nat,
                    close_class,
                    is_reverse: entry.metadata.is_reverse,
                })
            })
        };
        let Some(hit) = publication(matched, false) else {
            return [None, None];
        };
        let companion_key = reverse_session_key(matched, hit.nat);
        let allow_unpromoted_companion = !matched_entry.origin.is_peer_synced();
        let companion = publication(&companion_key, allow_unpromoted_companion);
        [Some(hit), companion]
    }

    /// #19175 fold 2 (M1): closing state to seed onto a freshly synthesized
    /// reverse companion `R` from its already-closing local forward row `F`,
    /// mirroring `F`'s FIN directions (`F.fin_own -> R.fin_peer`,
    /// `F.fin_peer -> R.fin_own`). Keeps `R` and `F` in sync when `R` crossed
    /// its strict idle deadline while `F` was `CLOSING` and a server FIN
    /// synthesizes `R` (both halves then transition to `TIME_WAIT`).
    pub(crate) fn companion_close_progress_from_forward(
        &self,
        forward_key: &SessionKey,
        session_id: u64,
        nat: NatDecision,
    ) -> Option<CarriedCloseProgress> {
        let entry = self.entry_by_key_quiet(forward_key)?;
        if !entry.closing || entry.decision.nat != nat {
            return None;
        }
        if session_id != 0 && entry.session_id != 0 && entry.session_id != session_id {
            return None;
        }
        Some(CarriedCloseProgress {
            reset: entry.reset,
            fin_own: entry.fin_peer,
            fin_peer: entry.fin_own,
        })
    }

    /// #19175 fold 1 (Codex P2-2): the close state of the row under `key`
    /// when it is the incarnation (`session_id`, `nat`) a materialize is
    /// about to re-install and it is closing. A zero id names no incarnation
    /// and yields `None`. The materialize carries it onto the re-installed
    /// row (`carry_close_progress`), so a same-incarnation re-install cannot
    /// reopen a close this worker already applied.
    pub(crate) fn same_incarnation_close_progress(
        &self,
        key: &SessionKey,
        session_id: u64,
        nat: NatDecision,
    ) -> Option<CarriedCloseProgress> {
        if session_id == 0 {
            return None;
        }
        let entry = self.entry_by_key_quiet(key)?;
        let nat_matches = if !entry.metadata.is_reverse {
            entry
                .decision
                .nat
                .semantically_eq_forward(nat, key.src_port, key.dst_port)
        } else {
            entry.decision.nat == nat
        };
        (entry.closing && entry.session_id == session_id && nat_matches).then_some(
            CarriedCloseProgress {
                reset: entry.reset,
                fin_own: entry.fin_own,
                fin_peer: entry.fin_peer,
            },
        )
    }

    /// #19175 fold 1 (Codex P2-2): OR a same-incarnation close
    /// (`same_incarnation_close_progress`, read before the re-install) into
    /// the row now under `key`, and put it on the resulting close window
    /// from its install anchor. Close state is sticky per incarnation: the
    /// re-install takes the shared row's close class, which carries no FIN
    /// direction for CLOSING (`upsert_synced_with_origin`), so without this a
    /// retransmitted FIN would read as fresh progress and F17 would move the
    /// companion's close deadline again. No-op when nothing changes.
    pub(crate) fn carry_close_progress(
        &mut self,
        key: &SessionKey,
        carried: CarriedCloseProgress,
        now_ns: u64,
    ) {
        let timeouts = self.timeouts;
        let Some(entry) = self.entry_by_key_mut(key) else {
            return;
        };
        let before = (entry.closing, entry.reset, entry.fin_own, entry.fin_peer);
        entry.closing = true;
        entry.reset |= carried.reset;
        entry.fin_own |= carried.fin_own;
        entry.fin_peer |= carried.fin_peer;
        if before == (entry.closing, entry.reset, entry.fin_own, entry.fin_peer) {
            return;
        }
        // #16489: a row this carry makes CLOSING baselines at its seeded
        // packet total, as a closing import does (`upsert_synced_with_origin`),
        // so pre-close volume cannot read as post-close activity. Counters
        // fold onto the forward half, so only a forward row holds them.
        if !before.0 && !entry.metadata.is_reverse {
            entry.closing_counters_seen =
                entry.counters.fwd_packets.saturating_add(entry.counters.rev_packets);
        }
        entry.expires_after_ns = tcp_close_window_for_entry(entry, &timeouts);
        self.push_to_wheel(key, now_ns);
    }

    /// #10888: the live entry's handshake state for Open/Update sync deltas.
    #[inline]
    pub(crate) fn handshake_state_wire_for(&self, key: &SessionKey) -> u8 {
        self.entry_by_key(key)
            .map(|entry| entry.tcp_handshake_state_wire(key.protocol))
            .unwrap_or(0)
    }
    /// #16217: does node-wide completion evidence hold for the pair
    /// named by `key` (either half)? The table-side half of the export
    /// stamp: local serving rows plus the per-table node-served stamps
    /// (serving workers stamp admitted reverse counters / completions
    /// here). Deliberately the OUTPUT-ONLY test — a shared row's
    /// Established wire never feeds it. Callers that also hold the
    /// shared maps merge `shared_completion_evidence` (which requires
    /// an actual reverse packet count > 0 on a shared row) into this
    /// via `completion_evidence_with_shared`.
    pub(crate) fn completion_evidence_for(&self, key: &SessionKey) -> bool {
        self.node_served_evidence(key).served_and_completed()
    }

    /// #16217: `completion_evidence_for` merged with shared-map
    /// evidence gathered by the caller (shared-map locks stay with the
    /// caller; this is a pure merge). Fail-closed: shared evidence
    /// alone counts only via `served_and_completed`, whose shared half
    /// is `rev_packets_any > 0` — an actual reverse packet count read
    /// off a reverse row, never mere existence of a synthesized
    /// reverse companion (published with `rev_packets = 0`).
    pub(crate) fn completion_evidence_with_shared(
        &self,
        key: &SessionKey,
        shared: NodeServedEvidence,
    ) -> bool {
        let mut evidence = self.node_served_evidence(key);
        evidence.rev_packets_any = evidence
            .rev_packets_any
            .max(evidence.rev_packets)
            .max(shared.rev_packets_any);
        evidence.served_completed = evidence.served_completed || shared.served_completed;
        evidence.served_and_completed()
    }

    /// #16217: actual reverse packets this table's forward entry for
    /// `key` has forwarded (0 when the forward half is absent or has
    /// served none). The count snapshotted onto shared rows at
    /// publish/restamp time.
    pub(crate) fn rev_packets_for(&self, key: &SessionKey) -> u64 {
        self.entry_by_key(key)
            .map(|entry| entry.counters.rev_packets)
            .unwrap_or(0)
    }

    /// #16217: actual forward packets this table's forward entry for
    /// `key` has forwarded (0 when absent / none served). Companion
    /// to `rev_packets_for` for the adoption gate's forward count.
    pub(crate) fn fwd_packets_for(&self, key: &SessionKey) -> u64 {
        self.entry_by_key(key)
            .map(|entry| entry.counters.fwd_packets)
            .unwrap_or(0)
    }


    /// #16019 fold: node-level reply evidence for the pressure-shed
    /// victim check — true once this worker's live entry has seen a
    /// reverse packet. The shed call sites combine this with the
    /// shared-map check (`shared_session_replied`), because a flow's
    /// forward and reverse packets may hash to different workers whose
    /// per-worker counters each see only one direction.
    pub(crate) fn session_replied(&self, key: &SessionKey) -> bool {
        self.entry_by_key(key)
            .is_some_and(|entry| entry.counters.replied())
    }

    /// #16019 fold 2: the live entry's reverse-packet count for the
    /// shared-row stamp. Reverse packets fold onto the forward entry,
    /// so this is the reply evidence the shared reverse row carries.
    pub(crate) fn rev_packets_wire_for(&self, key: &SessionKey) -> u64 {
        self.entry_by_key(key)
            .map(|entry| entry.counters.rev_packets)
            .unwrap_or(0)
    }

    /// #13965: the live PPTP call-id pair for this key's handle.
    pub(crate) fn pptp_call_ids_wire_for(&self, key: &SessionKey) -> u64 {
        match key.discriminator {
            crate::session::TunnelDiscriminator::Pptp(handle) => {
                self.pptp().wire_call_ids_for_handle(handle)
            }
            _ => crate::session::pptp::PPTP_CALL_IDS_ABSENT,
        }
    }

    /// #8125: the session's OWN inactivity window, in whole seconds, for the
    /// `Timeout:` column of `show security flow session`.
    ///
    /// That column read a hardcoded `1800` for every session regardless of the
    /// window actually in force — the Junos default for `established-timeout`,
    /// stamped by the conntrack publisher and never corrected. It was wrong in
    /// both directions at once: 1800 for an ESTABLISHED session whose real
    /// window is 1800 s unless configured, and 1800 for a half-closed session on
    /// a 30 s (or a configured 3 s) closing window. The reap behaviour proved
    /// the windows differed by an order of magnitude while the column read the
    /// same number for both.
    ///
    /// `expires_after_ns` is the per-entry window the expiry wheel itself uses,
    /// so this reports what actually governs the session rather than a
    /// re-derivation that could disagree with it. After #7342 that is one of
    /// established / initial / closing / time-wait / the RST abort window,
    /// selected on the entry as its state moves.
    ///
    /// Returns 0 for an absent key. The publisher treats 0 as "no live entry"
    /// and leaves the previous value rather than stamping a zero window, which
    /// would render as an immediate expiry the session is not on.
    pub(crate) fn timeout_secs_for(&self, key: &SessionKey) -> u32 {
        self.entry_by_key_quiet(key)
            .map(|e| (e.expires_after_ns / 1_000_000_000) as u32)
            .unwrap_or(0)
    }

    #[inline]
    fn contains_key(&self, key: &SessionKey) -> bool {
        self.key_to_handle.contains_key(key)
    }

    /// Update the last-seen timestamp for a session (prevents GC expiry).
    /// Used by the flow cache to amortize session keepalive.
    #[inline]
    pub fn touch(&mut self, key: &SessionKey, now_ns: u64) {
        if self.entry_by_key_mut(key).is_some_and(|e| {
            e.last_seen_ns = now_ns;
            true
        }) {
            self.push_to_wheel(key, now_ns);
        }
    }
    /// #14945: `probe_hit_inner` fuses the cache-hit liveness check,
    /// throttled keepalive (including #14939 completion and the
    /// #14935/#10885 closing gates), and accounting; the pre-fusion path
    /// used separate `session_is_live_at`, `touch_if_stale_with_payload`,
    /// and `account_packet` probes. The current deferring caller also has
    /// transition-only ACK/undo/admission work: steady established hits
    /// skip expected-ACK and completion-undo resolution, and the packet's
    /// L3/L4 ACK parse is lazy (#17268).
    ///
    /// Returns `false` when the key is absent or idle-crossed — the caller
    /// must fall through exactly as it did on a failed liveness or
    /// keepalive probe, before any filter/policer/log/accounting side
    /// effect. On `true` the session was live at `now_ns`; the keepalive
    /// refresh and handshake completion land exactly as
    /// `touch_if_stale_with_payload` would have done them, and the
    /// accounting charge is applied under the same borrow. The caller may
    /// still drop the packet at the cached filter/policer replay below
    /// the probe site; the pre-fusion path charged such a packet's
    /// keepalive but not its counters, so probe-before-replay moves only
    /// the accounting earlier by those side-effect-free replay steps.
    ///
    /// Reverse packets still resolve the forward companion for folded
    /// accounting and update the #16223 node-served stamp. Thus the current
    /// established cost is one `SessionKey` hash forward and three reverse
    /// (matched row, forward companion, stamp); the optional ACK/undo/emit
    /// lookups are confined to the arms that need them.
    /// Handshake completion retains companion propagation. The canonical-key
    /// clone matches the pre-existing `touch_if_stale_with_payload` /
    /// `account_packet` clones on paths needing the key after the borrow;
    /// the forward accounting leg itself clones nothing.
    #[cfg(test)]
    #[inline]
    pub fn probe_hit(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        len: u64,
        tcp_flags: u8,
        payload_len: u32,
        dscp: u8,
    ) -> bool {
        let mut ack_provider = || None;
        let mut ack_cache = None;
        let mut wire_canonical = None;
        self.probe_hit_inner(
            key,
            PROBE_ANY_INCARNATION,
            now_ns,
            len,
            tcp_flags,
            payload_len,
            dscp,
            true,
            &mut ack_provider,
            &mut ack_cache,
            false,
            None,
            &mut wire_canonical,
            None,
        )
        .is_live()
    }

    /// #16042: [`Self::probe_hit`] carrying the parsed segment ack.
    #[cfg(test)]
    pub fn probe_hit_with_ack(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        len: u64,
        tcp_flags: u8,
        payload_len: u32,
        dscp: u8,
        ack: Option<u32>,
    ) -> bool {
        let mut ack_provider = || ack;
        let mut ack_cache = None;
        let mut wire_canonical = None;
        self.probe_hit_inner(
            key,
            PROBE_ANY_INCARNATION,
            now_ns,
            len,
            tcp_flags,
            payload_len,
            dscp,
            true,
            &mut ack_provider,
            &mut ack_cache,
            false,
            None,
            &mut wire_canonical,
            None,
        )
        .is_live()
    }

    /// Probe a flow-cache hit while deferring the HA completion delta.
    ///
    /// The cache caller still has output-filter and policer verdicts to
    /// replay after this probe. Completing the local handshake here is
    /// needed for liveness, but publishing `SessionDeltaKind::Update`
    /// before those verdicts would tell the standby that an ACK later
    /// discarded on this node completed the handshake. The caller invokes
    /// [`Self::emit_probe_hit_state_update`] only after the packet is
    /// admitted for TX; a dropped packet simply never publishes it.
    pub fn probe_hit_deferring_state_update(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        len: u64,
        tcp_flags: u8,
        payload_len: u32,
        dscp: u8,
    ) -> bool {
        let mut ack_provider = || None;
        let mut ack_cache = None;
        let mut wire_canonical = None;
        self.probe_hit_inner(
            key,
            PROBE_ANY_INCARNATION,
            now_ns,
            len,
            tcp_flags,
            payload_len,
            dscp,
            false,
            &mut ack_provider,
            &mut ack_cache,
            true,
            None,
            &mut wire_canonical,
            None,
        )
        .is_live()
    }

    /// #16042: deferring probe carrying the parsed segment ack. Always
    /// records the rollback undo (test view of
    /// [`Self::probe_hit_deferring_state_update_with_ack_rollback`]).
    #[cfg(test)]
    pub fn probe_hit_deferring_state_update_with_ack(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        len: u64,
        tcp_flags: u8,
        payload_len: u32,
        dscp: u8,
        ack: Option<u32>,
    ) -> bool {
        self.probe_hit_deferring_state_update_with_ack_rollback(
            key, now_ns, len, tcp_flags, payload_len, dscp, ack, true,
        )
    }

    /// #18533 round 2: the flow-cache hit's deferring probe.
    /// `rollback_possible` says whether the caller can still drop this packet
    /// after the probe (a cached `then discard`/`then reject` selection, or
    /// any three-color policer) and so may call
    /// [`Self::rollback_dropped_probe_hit`]. When it cannot, the probe records
    /// no undo at all — that record (a few hundred bytes built and pushed on
    /// every packet) exists only for the rollback — while the deferred HA
    /// Update, the stage-transition marker and their admission keying are
    /// unchanged. A caller that passes `false` and then rolls back restores
    /// nothing; `flow_cache_hit.rs` derives the flag from the same selection
    /// fields its drop test reads.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub fn probe_hit_deferring_state_update_with_ack_rollback(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        len: u64,
        tcp_flags: u8,
        payload_len: u32,
        dscp: u8,
        ack: Option<u32>,
        rollback_possible: bool,
    ) -> bool {
        self.probe_hit_deferring_state_update_with_ack_rollback_verdict(
            key,
            now_ns,
            len,
            tcp_flags,
            payload_len,
            dscp,
            ack,
            rollback_possible,
            &mut None,
        )
        .is_live()
    }

    /// #18656: [`Self::probe_hit_deferring_state_update_with_ack_rollback`]
    /// returning WHICH refusal fired, so the flow-cache hit path can count
    /// the eviction under its own arm instead of one undifferentiated
    /// `post_hit_session_dead`.
    ///
    /// `wire_canonical` is set when `key` named no direct/alias record and
    /// the probe served the record behind it in the forward-wire scope (a
    /// post-NAT forward tuple, e.g. a moved session's data arriving over
    /// the fabric already source-translated by the peer). The caller must
    /// then key [`Self::emit_probe_hit_state_update`],
    /// [`Self::rollback_dropped_probe_hit`] and
    /// [`Self::take_probe_stage_transition_forward`] on that canonical key:
    /// the probe recorded its undo and deferred work under it.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub fn probe_hit_deferring_state_update_with_ack_rollback_verdict(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        len: u64,
        tcp_flags: u8,
        payload_len: u32,
        dscp: u8,
        ack: Option<u32>,
        rollback_possible: bool,
        wire_canonical: &mut Option<SessionKey>,
    ) -> ProbeHitVerdict {
        self.probe_hit_deferring_state_update_with_ack_rollback_verdict_lazy(
            key,
            PROBE_ANY_INCARNATION,
            now_ns,
            len,
            tcp_flags,
            payload_len,
            dscp,
            || ack,
            rollback_possible,
            wire_canonical,
        )
    }
    /// #17268: production cache-hit probe with a lazy parsed TCP ACK. The
    /// closure is invoked only by the handshake-candidate/progress arms that
    /// validate it, and its result is memoized across those arms for this hit.
    ///
    /// #19173: `expected_install_epoch` is the cache entry's
    /// `backing_install_epoch`, the incarnation of the record this key
    /// resolved when the entry was seeded. A record with another
    /// `install_epoch` is refused as [`ProbeHitVerdict::Replaced`] before any
    /// write; [`PROBE_ANY_INCARNATION`] skips the check.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub fn probe_hit_deferring_state_update_with_ack_rollback_verdict_lazy<F>(
        &mut self,
        key: &SessionKey,
        expected_install_epoch: u64,
        now_ns: u64,
        len: u64,
        tcp_flags: u8,
        payload_len: u32,
        dscp: u8,
        mut ack_provider: F,
        rollback_possible: bool,
        wire_canonical: &mut Option<SessionKey>,
    ) -> ProbeHitVerdict
    where
        F: FnMut() -> Option<u32>,
    {
        let mut ack_cache = None;
        self.probe_hit_inner(
            key,
            expected_install_epoch,
            now_ns,
            len,
            tcp_flags,
            payload_len,
            dscp,
            false,
            &mut ack_provider,
            &mut ack_cache,
            rollback_possible,
            None,
            wire_canonical,
            None,
        )
    }

    /// #19211: production cache-hit probe carrying an O(1) meta-derived
    /// [`TcpHitSeq`] snapshot alongside the lazy #17268 handshake ACK
    /// provider. Updates TCP sequence/ack/window state inside the existing
    /// session-entry borrow(s) with zero extra `SessionKey` hashes.
    #[cfg(test)]
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub fn probe_hit_deferring_state_update_with_seq_verdict_lazy<F>(
        &mut self,
        key: &SessionKey,
        expected_install_epoch: u64,
        now_ns: u64,
        len: u64,
        tcp_flags: u8,
        payload_len: u32,
        dscp: u8,
        mut ack_provider: F,
        rollback_possible: bool,
        tcp_seq: Option<TcpHitSeq>,
        wire_canonical: &mut Option<SessionKey>,
    ) -> ProbeHitVerdict
    where
        F: FnMut() -> Option<u32>,
    {
        let mut ack_cache = None;
        self.probe_hit_inner(
            key,
            expected_install_epoch,
            now_ns,
            len,
            tcp_flags,
            payload_len,
            dscp,
            false,
            &mut ack_provider,
            &mut ack_cache,
            rollback_possible,
            tcp_seq,
            wire_canonical,
            None,
        )
    }

    /// Slab-handle-hinted twin of
    /// [`Self::probe_hit_deferring_state_update_with_seq_verdict_lazy`]:
    /// validates the cached `(via_alias << 31) | handle` hint against
    /// `expected_install_epoch` and exact key/alias match to bypass per-packet
    /// `SessionKey` hashing, falling back verbatim on any ABA mismatch.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub fn probe_hit_deferring_state_update_with_seq_verdict_lazy_with_hints<F>(
        &mut self,
        key: &SessionKey,
        expected_install_epoch: u64,
        now_ns: u64,
        len: u64,
        tcp_flags: u8,
        payload_len: u32,
        dscp: u8,
        mut ack_provider: F,
        rollback_possible: bool,
        tcp_seq: Option<TcpHitSeq>,
        wire_canonical: &mut Option<SessionKey>,
        handle_hints: (&std::cell::Cell<u32>, &std::cell::Cell<u32>),
    ) -> ProbeHitVerdict
    where
        F: FnMut() -> Option<u32>,
    {
        let mut ack_cache = None;
        self.probe_hit_inner(
            key,
            expected_install_epoch,
            now_ns,
            len,
            tcp_flags,
            payload_len,
            dscp,
            false,
            &mut ack_provider,
            &mut ack_cache,
            rollback_possible,
            tcp_seq,
            wire_canonical,
            Some(handle_hints),
        )
    }


    /// Emit the HA Update withheld by
    /// [`Self::probe_hit_deferring_state_update`] after TX admission.
    pub fn emit_probe_hit_state_update(&mut self, key: &SessionKey) {
        // #18533: steady state. Nothing is withheld, and the only undo is
        // the one this packet's own probe just recorded under its canonical
        // key — which IS the packet key on every non-alias hit. Consume it
        // without resolving `key` through the session index (the resolution
        // below was a key hash on every admitted cache-hit packet). Any other
        // shape — a withheld Update, an alias packet key, an undo left by an
        // unadmitted earlier probe — takes the resolving path unchanged.
        if self.pending_probe_state_updates.is_empty() {
            match self.pending_probe_undo.as_slice() {
                [] => return,
                [only] if only.canonical_key == *key => {
                    let deferred_live = only.deferred_live_served;
                    let deferred_counter = only.deferred_counter_sync;
                    self.pending_probe_undo.clear();
                    if let Some((handle, session_id, now_ns)) = deferred_live {
                        self.note_live_served_handle(handle, session_id, now_ns);
                    }
                    if let Some((handle, is_reverse, len, tcp_flags)) = deferred_counter {
                        self.note_sibling_packet_for_handle(handle, is_reverse, len, tcp_flags);
                    }
                    return;
                }
                _ => {}
            }
        }
        #[cfg(test)]
        self.probe_cost_probes
            .emit_resolve
            .fetch_add(1, AtomicOrdering::Relaxed);
        // #15947 fold: resolve the packet identity to the producer's
        // canonical stored key first, so a translated-alias admission
        // publishes (and consumes) the same record the probe queued.
        let canonical = self
            .revalidation_record(key)
            .map(|record| record.key.clone())
            .unwrap_or_else(|| key.clone());
        let mut admitted_live: Option<(usize, u64, u64)> = None;
        let mut admitted_counter: Option<(usize, bool, u64, u8)> = None;
        self.pending_probe_undo.retain(|u| {
            if u.canonical_key == canonical {
                if u.deferred_live_served.is_some() {
                    admitted_live = u.deferred_live_served;
                }
                if u.deferred_counter_sync.is_some() {
                    admitted_counter = u.deferred_counter_sync;
                }
                false
            } else {
                true
            }
        });
        if let Some((handle, session_id, now_ns)) = admitted_live {
            self.note_live_served_handle(handle, session_id, now_ns);
        }
        if let Some((handle, is_reverse, len, tcp_flags)) = admitted_counter {
            self.note_sibling_packet_for_handle(handle, is_reverse, len, tcp_flags);
        }
        // Round-3: an intervening admitted flow must not discard another
        // flow's deferred transition. Only consume the pending record when
        // it belongs to this key; a mismatching admission leaves it for
        // its own retransmitted/admitted completing packet.
        let pending_matches = self
            .pending_probe_state_updates
            .iter()
            .any(|(admission_key, _, _, _)| admission_key == &canonical);
        if pending_matches {
            let pending = std::mem::take(&mut self.pending_probe_state_updates);
            let mut retained = Vec::with_capacity(pending.len());
            for (admission_key, matched_key, class_before, handshake_before) in pending {
                if admission_key == canonical {
                    self.emit_session_state_update(&matched_key, class_before, handshake_before);
                } else {
                    retained.push((admission_key, matched_key, class_before, handshake_before));
                }
            }
            self.pending_probe_state_updates = retained;
        }
    }

    /// Undo a deferring probe whose packet was dropped before TX
    /// admission (#15947 H29-04 arm 2, fold).
    ///
    /// Restores the exact pre-probe snapshots captured by
    /// `probe_hit_inner` — accounting target (including the
    /// reverse-only fallback), counters, observed flags/ToS, both
    /// halves' handshake Booleans, and SYN-pressure index
    /// membership — and discards the withheld HA Update. Identity
    /// is resolved through the canonical record, so a
    /// translated-alias packet key finds the producer's record.
    /// `len`/`tcp_flags` are retained for call-site symmetry but
    /// no longer reconstruct anything.
    ///
    /// Keepalive exception (fold 2/3): `last_seen_ns` is NOT
    /// restored — the probe's throttled refresh stands even when
    /// the packet is dropped, preserving the documented pre-fusion
    /// keepalive-before-drop behaviour (`probe_hit` doc). But the
    /// expiry DURATION is restored (fold 3): a re-pended handshake
    /// must carry its opening duration (snapshot value, incl. any
    /// per-zone opening override), not the established duration
    /// completion stamped. Net effect: deadline = kept last_seen +
    /// restored opening duration. The wheel is re-pushed with the
    /// kept timestamp so it re-buckets on that deadline.
    ///
    /// Returns true when a deferred completion was rolled back. Call
    /// only for the exact dropped packet, before any later packet is
    /// admitted on the session; a retransmitted completing ACK
    /// re-probes and completes (and, if admitted, publishes) normally.
    pub fn rollback_dropped_probe_hit(
        &mut self,
        key: &SessionKey,
        _len: u64,
        _tcp_flags: u8,
    ) -> bool {
        let canonical = match self.revalidation_record(key) {
            Some(record) => record.key.clone(),
            None => key.clone(),
        };
        let had_deferred = self
            .pending_probe_state_updates
            .iter()
            .any(|(admission_key, _, _, _)| admission_key == &canonical);
        self.pending_probe_state_updates
            .retain(|(admission_key, _, _, _)| admission_key != &canonical);
        let Some(pos) = self
            .pending_probe_undo
            .iter()
            .position(|u| u.canonical_key == canonical)
        else {
            return had_deferred;
        };
        let undo = self.pending_probe_undo.remove(pos);
        let restore = |table: &mut Self, half_key: &SessionKey, snap: &ProbeHalfUndo| {
            let mut seen = snap.last_seen_ns;
            if let Some(entry) = table.entry_by_key_mut(half_key) {
                entry.counters = snap.counters;
                entry.last_packet_seen_ns = snap.last_packet_seen_ns;
                entry.observed_tcp_flags = snap.observed_tcp_flags;
                entry.observed_tos = snap.observed_tos;
                entry.established = snap.established;
                entry.handshake_pending = snap.handshake_pending;
                entry.syn_ack_first = snap.syn_ack_first;
                // Fold 2/3: last_seen_ns keeps the probe's refreshed
                // value (keepalive), but expires_after_ns DURATION is
                // restored from the snapshot — a re-pended handshake
                // must return to its opening duration (or per-zone
                // opening override captured in it), not keep the
                // established duration the completion stamped.
                entry.expires_after_ns = snap.expires_after_ns;
                entry.tcp_rcv_nxt = snap.tcp_rcv_nxt;
                entry.tcp_peer_rcv_nxt = snap.tcp_peer_rcv_nxt;
                entry.set_tcp_peer_rcv_nxt_seen(snap.tcp_peer_rcv_nxt_seen);
                entry.tcp_rcv_wnd = snap.tcp_rcv_wnd;
                entry.tcp_seq_seen = snap.tcp_seq_seen;
                entry.tcp_ack_high = snap.tcp_ack_high;
                entry.tcp_ack_high_seen = snap.tcp_ack_high_seen;
                seen = entry.effective_last_seen_ns();
            }
            table.push_to_wheel(half_key, seen);
        };
        // #18533: the undo holds exactly the pieces this probe wrote (see
        // `ProbeUndo`); the pre-#18533 `accounting` snapshot always
        // de-duplicated onto `matched` or `companion` and is gone.
        restore(self, &undo.canonical_key, &undo.matched);
        if let Some((companion_key, snap)) = &undo.companion {
            restore(self, companion_key, snap);
        }
        if let Some((shed_forward_key, was_present)) = &undo.shed {
            if *was_present {
                self.pressure_shed_unreplied
                    .insert(shed_forward_key.clone(), ());
            } else {
                self.pressure_shed_unreplied.remove(shed_forward_key);
            }
        }
        // #16217 (GLM F1): a dropped probe must leave NO Established
        // evidence behind. Remove the stage-transition marker the
        // completing hit recorded (consumed only on admission via
        // `take_probe_stage_transition`) and restore the exact
        // pre-probe node-served stamps (removing ones the probe
        // created). Pre-fix both survived the rollback, so a dropped
        // completing ACK still advanced node-level evidence.
        self.pending_probe_stage_transitions
            .retain(|(k, _, _)| k != &undo.canonical_key);
        let mut restored_stamp = false;
        for slot in &undo.stamp_snapshots {
            let Some((stamp_key, prior)) = slot else {
                continue;
            };
            restored_stamp = true;
            match prior {
                Some(v) => {
                    self.node_served_stamps.insert(stamp_key.clone(), *v);
                }
                None => {
                    self.node_served_stamps.remove(stamp_key);
                }
            }
        }
        if restored_stamp {
            self.bump_handshake_evidence_epoch();
        }
        had_deferred
    }

    /// Test view of [`Self::take_probe_stage_transition_forward`] as a flag.
    #[cfg(test)]
    pub fn take_probe_stage_transition(&mut self, key: &SessionKey) -> bool {
        self.take_probe_stage_transition_forward(key).is_some()
    }

    /// #16217 (GLM B1): did the deferred probe completion admitted under
    /// `key` transition the handshake stage into Established? Consumes the
    /// record. The flow-cache hit path restamps shared-map evidence ONLY
    /// when this returns `Some` — a steady-state established hit (no
    /// transition) must never take the shared-map locks.
    ///
    /// #18520: returns the FORWARD pair (canonical forward key + its NAT)
    /// the transition completed, which is what those restamps are keyed
    /// on. A reverse cache hit can complete the pair (#16223 companion arm,
    /// SYN-ACK-first reverse ACK), and restamping on the reverse tuple wrote
    /// a forward-wire alias cloned from the REVERSE shared row.
    pub fn take_probe_stage_transition_forward(
        &mut self,
        key: &SessionKey,
    ) -> Option<(SessionKey, crate::nat::NatDecision)> {
        // Steady state: nothing pending, no key resolution at all.
        if self.pending_probe_stage_transitions.is_empty() {
            return None;
        }
        // #18520: the record is keyed by the probed packet's canonical key
        // (see `pending_probe_stage_transitions`); resolve a translated
        // alias the same way the admit/rollback calls do.
        let canonical = self
            .revalidation_record(key)
            .map(|record| record.key.clone())
            .unwrap_or_else(|| key.clone());
        let pos = self
            .pending_probe_stage_transitions
            .iter()
            .position(|(k, _, _)| *k == canonical)?;
        let (_, forward_key, forward_nat) = self.pending_probe_stage_transitions.remove(pos);
        Some((forward_key, forward_nat))
    }

    fn resolve_probe_ack<F>(
        ack_provider: &mut F,
        ack_cache: &mut Option<Option<u32>>,
    ) -> Option<u32>
    where
        F: FnMut() -> Option<u32>,
    {
        if let Some(ack) = *ack_cache {
            return ack;
        }
        let ack = ack_provider();
        *ack_cache = Some(ack);
        ack
    }

    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn probe_hit_inner<F>(
        &mut self,
        key: &SessionKey,
        expected_install_epoch: u64,
        now_ns: u64,
        len: u64,
        tcp_flags: u8,
        payload_len: u32,
        dscp: u8,
        emit_state_update: bool,
        ack_provider: &mut F,
        ack_cache: &mut Option<Option<u32>>,
        record_undo: bool,
        tcp_seq: Option<TcpHitSeq>,
        wire_canonical: &mut Option<SessionKey>,
        handle_hints: Option<(&std::cell::Cell<u32>, &std::cell::Cell<u32>)>,
    ) -> ProbeHitVerdict
    where
        F: FnMut() -> Option<u32>,
    {
        let mut completing: Option<(SessionKey, crate::nat::NatDecision)> = None;
        // #18533: the classic completion shape seen under the record borrow
        // below — every conjunct except the #16042 ack check — with the
        // canonical key, NAT and pre-completion wire state. The expected ack
        // lives on the COMPANION record, so it is resolved after the borrow
        // and only for this shape: an established, non-pending row (every
        // steady-state packet) never pays that lookup. Pre-#18533 it ran
        // first, on every packet, a record lookup only to return `None`.
        let mut classic_candidate: Option<(SessionKey, crate::nat::NatDecision, u8, u8)> = None;
        // #16223 progress shape (see below): armed after the ack verdict,
        // because a refused classic candidate may still carry evidence.
        let mut progress_shape = false;
        // #16223: split-path evidence of handshake progress observed on
        // the COMPANION half (see `cache_hit_handshake_progress`).
        let mut companion_progress = false;
        // #16223: companion half already idle-crossed at probe time.
        let mut companion_crossed = false;
        // #17268: the parsed ACK is consumed only by ACK-bearing TCP
        // handshake/progress candidates; the companion-crossed arm can also
        // see a steady established row whose progress helper immediately refuses.
        // #15947 (H29-04): wire state BEFORE the completion below, so the
        // HA Update emission can tell whether the handshake actually
        // transitioned (emit_session_state_update is transition-only).
        let mut handshake_state_before = 0u8;
        let mut close_class_before = 0u8;
        let mut canonical_refresh_key: Option<SessionKey> = None;
        let mut reverse_fold: Option<(SessionKey, crate::nat::NatDecision)> = None;
        // #19211: set when this hit has already updated TCP sequence state
        // (steady-state established hit, including half-close `closing == true`,
        // or after handshake completion below). Prevents unvalidated wrong-ACK
        // hits on an incomplete handshake from advancing seq/ack state.
        let mut tcp_seq_applied = false;
        // #15947 fold / #18533: the deferring arm's rollback record (it is
        // the sole caller that can roll back). The probed record is copied
        // out of the borrow below BEFORE it is mutated; every other piece is
        // added just before its first write (see `ProbeUndo`). The probed
        // record's direction and NAT are kept for the completion capture.
        let mut probe_undo: Option<ProbeUndo> = None;
        let mut live_served_target: Option<(usize, u64)> = None;
        let mut probed_reverse_live: Option<(usize, u64)> = None;
        let mut sibling_counter_target: Option<(usize, bool)> = None;
        let packet_is_rst = matches!(key.protocol, PROTO_TCP) && has_rst(tcp_flags);
        let ((probed_is_reverse, probed_nat), ack_validation_candidate, probed_handle, probed_opening_unpending) =
            match self.record_by_key_mut_with_handle_and_hint(
                key,
                expected_install_epoch,
                handle_hints.map(|(probed_hint, _)| probed_hint),
            ) {
            ProbeRecordLookup::Found(probed_handle, record) => {
                // #19173: the cache entry was seeded from ONE incarnation of
                // this key's record. A same-key replacement (UpsertSynced,
                // UpsertLocal, a local reinstall) stamps a new install epoch
                // and may change a decision input the hit path does not
                // re-derive, such as the installing-table stamp. Refuse it
                // before any write, so the slow path re-derives from the
                // live row. One compare; in-place updates never move the
                // epoch (#9856 write-once).
                if expected_install_epoch != PROBE_ANY_INCARNATION
                    && record.entry.install_epoch != expected_install_epoch
                {
                    return ProbeHitVerdict::Replaced;
                }
                let entry = &mut record.entry;
                let probed = (entry.metadata.is_reverse, entry.decision.nat);
                let probed_opening_unpending = !entry.established && !entry.handshake_pending;
                let ack_validation_candidate = !entry.closing
                    && matches!(key.protocol, PROTO_TCP)
                    && (!entry.established || entry.handshake_pending)
                    && crate::tcp_flags::has_ack(tcp_flags);
                if !emit_state_update && record_undo {
                    probe_undo = Some(ProbeUndo {
                        canonical_key: record.key.clone(),
                        matched: ProbeHalfUndo::of(entry),
                        companion: None,
                        shed: None,
                        stamp_snapshots: [None, None],
                        deferred_live_served: None,
                        deferred_counter_sync: None,
                    });
                }
                let entry_non_terminal =
                    !packet_is_rst && !entry.reset && !(entry.fin_own && entry.fin_peer);
                if entry.is_idle_crossed(now_ns) {
                    // #16223: this half idle-crossed, but a live
                    // companion may still prove the flow is active
                    // (split-path replicas are never re-stamped on the
                    // serving worker). Defer to the companion-aware
                    // check after the borrow instead of refusing.
                    companion_crossed = true;
                } else {
                // The cache probe precedes optional output admission; its undo
                // snapshot restores this stamp if a later filter/policer drops.
                entry.last_packet_seen_ns = entry.last_packet_seen_ns.max(now_ns);
                if entry_non_terminal {
                    if !entry.metadata.is_reverse {
                        live_served_target = Some((probed_handle, entry.session_id));
                    } else {
                        probed_reverse_live = Some((probed_handle, entry.session_id));
                    }
                }
                // #18520: a live cache hit on this table. Stored only on
                // change: a steady-state hit on a reverse row is otherwise
                // read-only (accounting folds onto the forward row), and an
                // unconditional store would dirty its line per packet.
                if !entry.served_here {
                    entry.served_here = true;
                    #[cfg(test)]
                    SERVED_HERE_STORES_FOR_TEST.with(|count| count.set(count.get() + 1));
                }
                // #14939 handshake completion (mirrors
                // `touch_if_stale_with_payload`): not a keepalive refresh,
                // so it applies even inside the throttle window.
                // #16042: a known-but-wrong ack must not complete here —
                // judged after the borrow (#18533, above).
                if entry.handshake_pending
                    && !entry.closing
                    && matches!(key.protocol, PROTO_TCP)
                    && crate::tcp_flags::has_ack(tcp_flags)
                    && !crate::tcp_flags::has_syn(tcp_flags)
                    && !is_closing(tcp_flags)
                    && (entry.syn_ack_first == entry.metadata.is_reverse)
                {
                    classic_candidate = Some((
                        record.key.clone(),
                        entry.decision.nat,
                        entry.tcp_handshake_state_wire(key.protocol),
                        entry.tcp_close_class_wire(),
                    ));
                }
                // #16223: split-RG / fabric-ingress / replica rows never
                // observe the completing segment on the pending half:
                // the fw0 forward rows expire `established=false,
                // handshake_pending=false` (Opening — the predicate
                // above never even arms) and the fw1 reverse rows stay
                // `handshake_pending=true` while the completing forward
                // ACK is cache-served on the fabric peer. What THIS hit
                // proves, when it carries payload or a SYN-ACK: the
                // handshake progressed past the bare SYN. Defer the
                // verdict to the companion-aware check after the borrow
                // (the companion may be the half that observed the
                // SYN-ACK / completing ACK).
                // #18520: only a handshake-INCOMPLETE row can carry
                // progress evidence — `cache_hit_handshake_progress`
                // refuses an `established && !handshake_pending` hit on
                // its first check, so arming it for every established
                // payload packet only paid that refusal's lookup per
                // packet (the gate `touch_if_stale_with_ack` already had).
                progress_shape = !entry.closing
                    && matches!(key.protocol, PROTO_TCP)
                    && !is_closing(tcp_flags)
                    && (!entry.established || entry.handshake_pending)
                    && crate::tcp_flags::has_payload_progress(tcp_flags, payload_len);
                let wheel_age = now_ns.saturating_sub(entry.last_seen_ns);
                let refresh_after = entry.expires_after_ns.max(SESSION_KEEPALIVE_DIVISOR)
                    / SESSION_KEEPALIVE_DIVISOR;
                let payload_progress = entry.closing
                    && !entry.reset
                    && !(entry.fin_own && entry.fin_peer)
                    && crate::tcp_flags::has_payload_progress(tcp_flags, payload_len);
                let refresh_allowed = !entry.closing
                    || (!entry.reset && !entry.fin_own)
                    || payload_progress;
                // #19301: steady-state flows keep the T/4 wheel-relink throttle
                // (`wheel_age >= refresh_after`) because `effective_last_seen_ns()`
                // folds `last_packet_seen_ns`. On the FIN-owning side of a
                // single-FIN half-close (`closing && fin_own`), `effective_last_seen_ns()`
                // ignores `last_packet_seen_ns` so bare ACKs keep their fixed
                // #10885 fuse, so a rare payload-bearing retransmit (#14935)
                // re-stamps `last_seen_ns` directly.
                if (wheel_age >= refresh_after && refresh_allowed)
                    || (payload_progress && entry.fin_own)
                {
                    canonical_refresh_key = Some(record.key.clone());
                }
                // #2501/#2749 accounting, folded onto the canonical
                // forward entry exactly as `account_packet`.
                if !entry.metadata.is_reverse {
                    entry.counters.account(false, len);
                    entry.observed_tos = dscp << 2;
                    entry.observed_tcp_flags |= tcp_flags;
                    if entry.origin.is_peer_synced() || entry.origin == SessionOrigin::SharedPromote {
                        sibling_counter_target = Some((probed_handle, false));
                    }
                } else {
                    reverse_fold = Some((record.key.clone(), entry.decision.nat));
                }
                // #19211: keep per-direction TCP seq/ack/window current on
                // established flow-cache hits (including half-close `closing`,
                // so peer data sent before the second FIN advances `rcv_nxt`).
                // Runs inside the existing single-record borrow — zero extra
                // key hashes (#18533). Incomplete handshakes wait until
                // completion below so a wrong-ACK packet cannot poison state.
                if let Some(hit_seq) = tcp_seq
                    && entry.established
                    && !entry.handshake_pending
                {
                    tcp_seq_applied = entry.note_tcp_seq_cache_hit(
                        hit_seq.seq,
                        hit_seq.ack,
                        hit_seq.window,
                        payload_len,
                        tcp_flags,
                        hit_seq.max_window,
                    );
                }
                }
                (probed, ack_validation_candidate, probed_handle, probed_opening_unpending)
            }
            ProbeRecordLookup::InvalidHandle => {
                // #7919: stale or key-mismatched direct handle is terminal and
                // already counted in `lookup_miss_stale_handle` /
                // `lookup_miss_key_mismatch`; do not fall through or double-count.
                return ProbeHitVerdict::NoRecord;
            }
            ProbeRecordLookup::NoHandle => {
                // #18656: no direct/alias record. A post-NAT forward tuple
                // (the peer source-translated a moved session's data before
                // the fabric) names its record only through the
                // forward-wire scope, which the slow path consults
                // (`probe_local_wire_at`) and seeded this cache entry from.
                // Serve that same record — the live, unique candidate, so
                // ambiguity and idle-crossed candidates still refuse — by
                // re-probing its canonical key. Pre-#18656 this returned
                // `false` on every such hit: the slow path re-seeded, the
                // next hit refused again, and a moved flow ran ~95% on the
                // slow path on the new RG owner. One level only: a
                // canonical key is a direct key.
                // #18792: bump `lookup_miss_no_handle` ONLY when the fallback
                // also misses so post-NAT fabric forward-wire alias FlowCache
                // hits pay 0 false atomic RMWs.
                if wire_canonical.is_some() {
                    self.lookup_miss_no_handle
                        .fetch_add(1, AtomicOrdering::Relaxed);
                    return ProbeHitVerdict::NoRecord;
                }
                let Some(canonical) = self
                    .forward_wire_candidate_handle(key, Some(now_ns))
                    .and_then(|handle| self.entries.get(handle as usize))
                    .map(|record| record.key.clone())
                else {
                    self.lookup_miss_no_handle
                        .fetch_add(1, AtomicOrdering::Relaxed);
                    return ProbeHitVerdict::NoRecord;
                };
                *wire_canonical = Some(canonical.clone());
                return self.probe_hit_inner(
                    &canonical,
                    expected_install_epoch,
                    now_ns,
                    len,
                    tcp_flags,
                    payload_len,
                    dscp,
                    emit_state_update,
                    ack_provider,
                    ack_cache,
                    record_undo,
                    tcp_seq,
                    wire_canonical,
                    None,
                );
            }
        };
        #[cfg(test)]
        if probe_undo.is_some() {
            self.probe_cost_probes
                .undo_records
                .fetch_add(1, AtomicOrdering::Relaxed);
        }
        if let Some((candidate_key, candidate_nat, state_before, class_before)) = classic_candidate {
            let expected_ack = self.handshake_expected_ack_range(key);
            let ack = Self::resolve_probe_ack(ack_provider, ack_cache);
            if Self::handshake_ack_valid(expected_ack, ack) {
                handshake_state_before = state_before;
                close_class_before = class_before;
                completing = Some((candidate_key, candidate_nat));
            }
        }
        if completing.is_none()
            && progress_shape
            && (!probed_opening_unpending
                || self.progress_refused_epoch(probed_handle) != self.handshake_evidence_epoch)
        {
            companion_progress = true;
        }
        // #16223: this half idle-crossed before the hit. Only a live,
        // progressed companion can resurrect it (the GC companion
        // probe's job, mirrored here so the SERVING hit — not a later
        // GC pass — decides): complete + re-stamp via the arms below
        // by treating the hit as progress evidence. A crossed half
        // with no progressed companion stays refused, exactly as
        // before (the caller falls through to the slow path / GC).
        if companion_crossed {
            let ack = if ack_validation_candidate {
                Self::resolve_probe_ack(ack_provider, ack_cache)
            } else {
                None
            };
            if self.cache_hit_handshake_progress(key, tcp_flags, ack).is_none() {
                return ProbeHitVerdict::IdleCrossed;
            }
            companion_progress = true;
        }
        // #16223: the classic predicate above did not fire, but this hit
        // carried handshake-progress evidence (payload / SYN-ACK) on a
        // non-established or pending row. Complete the pair when the
        // evidence — this hit plus the companion's observed TCP flags —
        // proves the handshake progressed past the bare SYN (see
        // `cache_hit_handshake_progress`). Runs before the refresh arm
        // so the completing hit re-stamps `last_seen` itself.
        if completing.is_none() && companion_progress {
            let ack = if ack_validation_candidate {
                Self::resolve_probe_ack(ack_provider, ack_cache)
            } else {
                None
            };
            let mut evidence_absent = false;
            if let Some((matched_key, nat)) =
                self.cache_hit_handshake_progress_checked(key, tcp_flags, ack, &mut evidence_absent)
            {
                if let Some(entry) = self.entry_by_key(&matched_key) {
                    handshake_state_before =
                        entry.tcp_handshake_state_wire(matched_key.protocol);
                    close_class_before = entry.tcp_close_class_wire();
                }
                completing = Some((matched_key, nat));
            } else if evidence_absent && probed_opening_unpending && !companion_crossed {
                self.set_progress_refused_epoch(probed_handle, self.handshake_evidence_epoch);
            }
        }
        // #18520: the former #16223 "second failure conjunct" arm here
        // re-ran `cache_hit_handshake_progress(key)` when the call just
        // above had returned `None`, to re-stamp both halves of a
        // progressed-but-uncompleted pair. The helper is a pure `&self`
        // read and nothing mutates the table between the two calls, so
        // that second call could only return `None` again: the arm was
        // unreachable and cost a second evidence scan on every payload
        // packet of a non-established pair. Removed; live split pairs are
        // instead completed by the cross-worker handshake relay
        // (`handshake_relay.rs`) and retained by the GC
        // `opening_companion_keeps_alive` arm.
        if let Some((matched_key, nat)) = completing {
            // #18533: the completion is the first write to anything beyond
            // the probed record (the companion half, the pressure-shed
            // index) — capture both now, still pre-probe values. Rare: one
            // completing packet per flow.
            if let Some(undo) = probe_undo.as_mut() {
                self.capture_completion_undo(undo, probed_is_reverse, probed_nat);
            }
            let timeouts = self.timeouts;
            let opening_override_ns = self
                .entry_by_key(&matched_key)
                .map(|entry| entry.metadata.ingress_zone)
                .and_then(|zone| self.opening_override_for(zone));
            if let Some((completed_handle, record)) =
                self.record_by_key_mut_with_handle(&matched_key)
            {
                let entry = &mut record.entry;
                entry.established = true;
                entry.handshake_pending = false;
                entry.syn_ack_first = false;
                entry.last_seen_ns = now_ns;
                if companion_crossed {
                    entry.last_packet_seen_ns = entry.last_packet_seen_ns.max(now_ns);
                    if !packet_is_rst && !entry.reset && !(entry.fin_own && entry.fin_peer) {
                        live_served_target = Some((completed_handle, entry.session_id));
                    }
                }
                entry.expires_after_ns = session_timeout_ns(
                    matched_key.protocol,
                    tcp_flags,
                    true,
                    &timeouts,
                    entry.metadata.inactivity_timeout_ns,
                    opening_override_ns,
                );
            }
            self.bump_handshake_evidence_epoch();
            // #19211: a completing flow-cache hit has passed ACK validation
            // above; record its seq/ack/window onto the probed direction now.
            if !tcp_seq_applied
                && let Some(hit_seq) = tcp_seq
                && let Some(entry) = self.entry_by_key_mut(key)
            {
                tcp_seq_applied = entry.note_tcp_seq_cache_hit(
                    hit_seq.seq,
                    hit_seq.ack,
                    hit_seq.window,
                    payload_len,
                    tcp_flags,
                    hit_seq.max_window,
                );
            }
            self.propagate_tcp_state_to_companion(
                &matched_key,
                now_ns,
                TcpStatePropagation {
                    nat,
                    close: false,
                    reset: false,
                    fin: false,
                    established: false,
                    handshake_completed: true,
                },
            );
            // #15947 (H29-04): the slow path emits the HA state Update on
            // this same transition (lookup.rs); without it a cache-served
            // completing ACK leaves the standby holding a pending-handshake
            // entry on the short opening expiry. The flow-cache caller can
            // defer this until after its output-filter/policer verdict.
            if emit_state_update {
                self.emit_session_state_update(
                    &matched_key,
                    close_class_before,
                    handshake_state_before,
                );
            } else {
                // Deferred completions are retained per key: a second
                // completing flow must neither publish nor discard an
                // older flow's unadmitted transition. Bound the queue so a
                // sustained dropped-ACK stream cannot grow it without
                // limit; 64 covers a full poll batch of completions.
                // #18520: the admission key is the probed packet's
                // canonical key (what the admit/rollback calls resolve),
                // which differs from `matched_key` when a reverse hit
                // completes the forward half via the companion arm.
                // #18533 round 2: without an undo (no rollback possible),
                // resolve the canonical key here — the same resolution the
                // admission emit applies; one lookup, completing packet only.
                let admission_key = match probe_undo.as_ref() {
                    Some(undo) => undo.canonical_key.clone(),
                    None => self
                        .revalidation_record(key)
                        .map(|record| record.key.clone())
                        .unwrap_or_else(|| key.clone()),
                };
                self.pending_probe_state_updates
                    .retain(|(old_admission, _, _, _)| old_admission != &admission_key);
                if self.pending_probe_state_updates.len() >= 64 {
                    // Overflow must not silently lose an HA transition:
                    // publish the evicted oldest Update immediately and
                    // latch delta-loss so the worker forces a full resync
                    // (the same recovery used for delta-ring overflow).
                    let (_, old_key, old_class, old_handshake) =
                        self.pending_probe_state_updates.remove(0);
                    self.emit_session_state_update(&old_key, old_class, old_handshake);
                    self.set_delta_loss();
                }
                self.pending_probe_state_updates.push((
                    admission_key.clone(),
                    matched_key.clone(),
                    close_class_before,
                    handshake_state_before,
                ));
                // #16217 (GLM B1): `completing` only fires on the
                // classic / companion completion arms, i.e. this hit
                // TRANSITIONED the pair into Established
                // (`handshake_state_before` was Opening/Pending).
                // Record it so the cache-hit caller restamps shared
                // evidence on this transition only, never per-packet.
                if !self
                    .pending_probe_stage_transitions
                    .iter()
                    .any(|(k, _, _)| k == &admission_key)
                {
                    let (stage_forward_key, stage_forward_nat) = match self.entry_by_key(&matched_key) {
                        Some(entry) if entry.metadata.is_reverse => {
                            let forward_key = reverse_session_key(&matched_key, nat);
                            let forward_nat = self
                                .entry_by_key_quiet(&forward_key)
                                .map(|forward| forward.decision.nat)
                                .unwrap_or(nat);
                            (forward_key, forward_nat)
                        }
                        _ => (matched_key.clone(), nat),
                    };
                    self.pending_probe_stage_transitions.push((
                        admission_key,
                        stage_forward_key,
                        stage_forward_nat,
                    ));
                }
            }
            self.push_to_wheel(&matched_key, now_ns);
            // #16223: a completion landed here — stamp node-level
            // evidence so sibling replica tables complete/retain on
            // the same proof at their next hit or GC pass.
            let (stamp_key, stamp_rev) = if let Some(entry) = self.entry_by_key(&matched_key) {
                let fwd_key = if entry.metadata.is_reverse {
                    reverse_session_key(&matched_key, nat)
                } else {
                    matched_key.clone()
                };
                let rev = self
                    .entry_by_key_quiet(&fwd_key)
                    .map(|fwd| fwd.counters.rev_packets)
                    .unwrap_or(0);
                (fwd_key, rev.max(1))
            } else {
                (matched_key.clone(), 1)
            };
            let prior = self.note_node_served_handshake_prior(
                &stamp_key,
                TcpHandshakeState::Established.to_wire(),
                stamp_rev,
            );
            if let (Some(undo), Some(prior)) = (probe_undo.as_mut(), prior) {
                undo.capture_stamp(&stamp_key, prior);
            }
        } else if let Some(canonical_key) = canonical_refresh_key {
            self.touch(&canonical_key, now_ns);
        }
        if let Some((record_key, nat)) = reverse_fold {
            let mut stamped: Option<(SessionKey, u8, u64)> = None;
            let fwd_key = reverse_session_key(&record_key, nat);
            let fwd_hint_cell = handle_hints.map(|(_, fwd_hint)| fwd_hint);
            let fwd_hint_valid = fwd_hint_cell.is_some_and(|cell| {
                let raw = cell.get();
                if raw == u32::MAX {
                    return false;
                }
                let handle = (raw & 0x7fff_ffff) as usize;
                let ok = self
                    .entries
                    .get(handle)
                    .is_some_and(|r| r.key == fwd_key && !r.entry.metadata.is_reverse);
                if !ok {
                    cell.set(u32::MAX);
                }
                ok
            });
            let fwd_resolved = if fwd_hint_valid {
                let handle = (fwd_hint_cell.unwrap().get() & 0x7fff_ffff) as usize;
                self.entries.get_mut(handle).map(|r| (handle, r))
            } else {
                let found = self.record_by_key_mut_with_handle_quiet(&fwd_key);
                if let (Some(cell), Some((fwd_handle, record))) = (fwd_hint_cell, found.as_ref())
                    && record.key == fwd_key
                    && !record.entry.metadata.is_reverse
                    && *fwd_handle < 0x7fff_ffff
                {
                    cell.set(*fwd_handle as u32);
                }
                found
            };
            let mut first_rev_pkt = false;
            if let Some((fwd_handle, record)) = fwd_resolved {
                // #18533: the forward companion's pre-charge state, from the
                // borrow that charges it (no extra lookup). Skipped when a
                // completion already captured it (that copy is the pre-probe
                // one) and when the companion IS the probed record (its
                // `matched` copy covers it).
                if let Some(undo) = probe_undo.as_mut()
                    && undo.companion.is_none()
                    && record.key != undo.canonical_key
                {
                    undo.companion = Some((fwd_key.clone(), ProbeHalfUndo::of(&record.entry)));
                }
                let entry = &mut record.entry;
                first_rev_pkt = entry.counters.rev_packets == 0;
                entry.counters.account(true, len);
                entry.observed_tcp_flags |= tcp_flags;
                if entry.origin.is_peer_synced() || entry.origin == SessionOrigin::SharedPromote {
                    sibling_counter_target = Some((fwd_handle, true));
                }
                // #19211: this reverse cache hit already holds `&mut forward`
                // for counter folding (zero extra lookup). Mirror its ACK into
                // `forward.tcp_peer_rcv_nxt` high-water (captured in
                // `undo.companion` above if rollback is possible), never past
                // what `forward` actually sent (`forward.tcp_rcv_nxt`).
                if tcp_seq_applied
                    && let Some(hit_seq) = tcp_seq
                    && crate::tcp_flags::has_ack(tcp_flags)
                    && (!entry.tcp_seq_seen || !tcp_seq_after(hit_seq.ack, entry.tcp_rcv_nxt))
                    && (!entry.tcp_peer_rcv_nxt_seen()
                        || tcp_seq_after(hit_seq.ack, entry.tcp_peer_rcv_nxt))
                {
                    entry.tcp_peer_rcv_nxt = hit_seq.ack;
                    entry.set_tcp_peer_rcv_nxt_seen(true);
                }
                // #19046: gate forward-fold live-served stamping on the probed
                // reverse row being non-terminal AND matching the forward
                // incarnation's session_id (blocks ABA incarnation leakage and
                // terminal reverse stragglers).
                if record.key == fwd_key
                    && !packet_is_rst
                    && !entry.reset
                    && !(entry.fin_own && entry.fin_peer)
                    && probed_reverse_live.is_some_and(|(_, rev_id)| rev_id == entry.session_id)
                {
                    live_served_target = Some((fwd_handle, entry.session_id));
                }
                let wire = entry.tcp_handshake_state_wire(fwd_key.protocol);
                stamped = Some((fwd_key.clone(), wire, entry.counters.rev_packets));
            } else if let Some((rev_handle, record)) = self.record_by_key_mut_with_handle(key) {
                let entry = &mut record.entry;
                entry.counters.account(true, len);
                entry.observed_tcp_flags |= tcp_flags;
                if entry.origin.is_peer_synced() || entry.origin == SessionOrigin::SharedPromote {
                    sibling_counter_target = Some((rev_handle, true));
                }
                live_served_target = probed_reverse_live;
            }
            if first_rev_pkt {
                self.bump_handshake_evidence_epoch();
            }
            if let Some((forward_key, wire, rev)) = stamped {
                // #18533: one stamp lookup, returning its pre-write value
                // for the undo (was a separate per-packet snapshot lookup).
                let prior = self.note_node_served_handshake_prior(&forward_key, wire, rev);
                if let (Some(undo), Some(prior)) = (probe_undo.as_mut(), prior) {
                    undo.capture_stamp(&forward_key, prior);
                }
            }
        }
        if let Some(mut undo) = probe_undo {
            undo.deferred_live_served =
                live_served_target.map(|(handle, session_id)| (handle, session_id, now_ns));
            undo.deferred_counter_sync =
                sibling_counter_target.map(|(handle, is_reverse)| (handle, is_reverse, len, tcp_flags));
            self.pending_probe_undo
                .retain(|u| u.canonical_key != undo.canonical_key);
            if self.pending_probe_undo.len() >= 64 {
                self.pending_probe_undo.remove(0);
            }
            self.pending_probe_undo.push(undo);
        } else {
            if let Some((handle, session_id)) = live_served_target {
                self.note_live_served_handle(handle, session_id, now_ns);
            }
            if let Some((handle, is_reverse)) = sibling_counter_target {
                self.note_sibling_packet_for_handle(handle, is_reverse, len, tcp_flags);
            }
        }
        ProbeHitVerdict::Live
    }

    /// #18533: the completion half of the deferring probe's undo — the
    /// companion record and the pair's pressure-shed membership, as the
    /// pre-#18533 eager snapshot took them (companion = the canonical
    /// key's reverse; shed keyed by the pair's forward key). Called right
    /// before the completion's first write, when neither has been touched
    /// by this probe yet, so the values are pre-probe.
    fn capture_completion_undo(
        &self,
        undo: &mut ProbeUndo,
        probed_is_reverse: bool,
        probed_nat: crate::nat::NatDecision,
    ) {
        let companion_key = reverse_session_key(&undo.canonical_key, probed_nat);
        if undo.companion.is_none() && companion_key != undo.canonical_key {
            #[cfg(test)]
            self.probe_cost_probes
                .undo_capture
                .fetch_add(1, AtomicOrdering::Relaxed);
            if let Some(record) = self.revalidation_record(&companion_key)
                && record.key != undo.canonical_key
            {
                undo.companion = Some((companion_key.clone(), ProbeHalfUndo::of(&record.entry)));
            }
        }
        let shed_forward_key = if probed_is_reverse {
            companion_key
        } else {
            undo.canonical_key.clone()
        };
        #[cfg(test)]
        self.probe_cost_probes
            .undo_capture
            .fetch_add(1, AtomicOrdering::Relaxed);
        let was_present = self.pressure_shed_unreplied.contains_key(&shed_forward_key);
        undo.shed = Some((shed_forward_key, was_present));
    }


    /// Return whether a local backing session exists and is within its
    /// protocol-specific idle deadline. This probe is read-only so callers
    /// can reject stale flow-cache hits before any packet side effects.
    #[inline]
    pub fn session_is_live_at(&self, key: &SessionKey, now_ns: u64) -> bool {
        // #18792: probe the direct index quietly before falling back to
        // `forward_wire_candidate_handle` so post-NAT fabric forward-wire
        // alias liveness checks do not bump `lookup_miss_no_handle`.
        match self.record_by_key_quiet(key) {
            Some(record) => !record.entry.is_idle_crossed(now_ns),
            // #18656: the flow-cache TTL arm's liveness probe resolves a
            // post-NAT forward tuple through the forward-wire scope, like
            // the fused probe (`probe_hit_inner`); the candidate selection
            // is already expiry-aware.
            None => self.forward_wire_candidate_handle(key, Some(now_ns)).is_some(),
        }
    }

    /// #2220: per-session keepalive throttle for the flow-cache fast
    /// path. Refreshes the matched session's `last_seen_ns` ONLY when it
    /// has gone idle for at least `expires_after_ns / SESSION_KEEPALIVE_DIVISOR`
    /// — i.e. it is a quarter of the way to its OWN expiry. An
    /// actively-forwarding cached flow is thus re-stamped whenever its
    /// idle time crosses `expires_after_ns / N`, keeping its age ~`T/N`
    /// in steady state regardless of co-resident flow rates, so it can
    /// never be GC'd mid-flow (reaped only if a real gap exceeds `T`).
    /// #10885: closing TCP entries still serve cache hits inside their
    /// deadline, but only a non-FINed, non-reset direction may move it. A
    /// FIN-owning side and either side of RST/TIME_WAIT keep the close timer
    /// fixed, allowing the closing entry to expire despite matching traffic.
    ///
    /// Why this replaces the prior binding-global modulo-64 counter: that
    /// counter incremented across ALL flows on the binding and touched
    /// only the flow that happened to land on a global multiple of 64.
    /// A low-rate flow co-resident with a saturating flow could be served
    /// entirely from the cache for the whole timeout window without its
    /// session ever being touched, then be reaped while still forwarding
    /// (HA Close delta to the peer + BPF redirect-key deletion + a stale
    /// flow-cache descriptor out-living its session). See issue #2220.
    ///
    /// HOT PATH: one primary-key probe on an ordinary hit, plus the
    /// reverse-alias index probe for a translated return hit. The throttled
    /// timestamp write and wheel update run only when actually stale, so
    /// steady-state per-cache-hit cost is the necessary lookup and compare.
    /// Allocation-free.
    #[inline]
    pub fn touch_if_stale(&mut self, key: &SessionKey, now_ns: u64) -> bool {
        self.touch_if_stale_with_payload(key, now_ns, 0, 0)
    }

    /// #14935: flow-cache keepalive carrying TCP payload progress. A
    /// data-bearing segment re-stamps a CLOSING (single-FIN) entry even
    /// from the FIN-owning direction; bare cache hits (payload unknown,
    /// pure ACK) keep the #10885 gate. TIME_WAIT (both FINs) and RST
    /// entries keep the fixed fuse even on payload. Callers that cannot
    /// derive a payload length pass 0 and retain the pre-#14935 gate.
    ///
    /// #14939: this keepalive is also a handshake-completion path. Once
    /// an ACK-only (PSH+ACK data included — `is_ack_only` ignores
    /// PSH/URG) segment seeds the flow cache, the completing segment and
    /// every later segment are served here and never reach the
    /// `lookup` promotion arm, so `handshake_pending` would never clear
    /// and both halves would reap on the 20 s opening window mid-flow.
    /// Mirror the lookup arm's completion predicate exactly (forward
    /// non-SYN ACK for SYN-first, reverse non-SYN ACK for SYN-ACK-first,
    /// never on a closing entry — #14630) and propagate via
    /// `propagate_tcp_state_to_companion`, so completion lands on
    /// whichever hit path consumes the segment. Steady state costs one
    /// extra bool check: the arm is gated on `handshake_pending`, which
    /// is false for every established flow.
    #[inline]
    pub fn touch_if_stale_with_payload(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
    ) -> bool {
        self.touch_if_stale_with_ack(key, now_ns, tcp_flags, payload_len, None)
    }

    /// #16042: keepalive carrying the parsed segment ack.
    #[inline]
    pub fn touch_if_stale_with_ack(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
        ack: Option<u32>,
    ) -> bool {
        let mut completing: Option<(SessionKey, crate::nat::NatDecision)> = None;
        // #16223: companion-progress evidence (see probe_hit_inner).
        let mut companion_progress = false;
        // #15947 (H29-04): pre-completion wire state for the HA Update.
        let mut handshake_state_before = 0u8;
        let mut close_class_before = 0u8;
        // #16042 / #19228: pending-only companion resolution (see helper).
        let expected_ack = self.handshake_expected_ack_range(key);
        let canonical_refresh_key = match self.record_by_key_mut(key) {
            Some(record) => {
                let entry = &mut record.entry;
                if entry.is_idle_crossed(now_ns) {
                    return false;
                }
                entry.last_packet_seen_ns = entry.last_packet_seen_ns.max(now_ns);
                // #14939: handshake completion is not a keepalive
                // refresh — it must apply even inside the throttle
                // window, or the completing segment is consumed without
                // promoting and the pair stays on the opening window.
                // #16042 / #19228: a known-but-wrong ack must not complete here.
                if entry.handshake_pending
                    && Self::handshake_ack_valid(expected_ack, ack)
                    && !entry.closing
                    && matches!(key.protocol, PROTO_TCP)
                    && crate::tcp_flags::has_ack(tcp_flags)
                    && !crate::tcp_flags::has_syn(tcp_flags)
                    && !is_closing(tcp_flags)
                    && (entry.syn_ack_first == entry.metadata.is_reverse)
                {
                    handshake_state_before =
                        entry.tcp_handshake_state_wire(key.protocol);
                    close_class_before = entry.tcp_close_class_wire();
                    completing = Some((record.key.clone(), entry.decision.nat));
                }
                // #16223: payload / SYN-ACK on a non-established or
                // pending row is handshake-progress evidence; defer to
                // the companion-aware check after the borrow.
                if completing.is_none()
                    && !entry.closing
                    && matches!(key.protocol, PROTO_TCP)
                    && !is_closing(tcp_flags)
                    && (!entry.established || entry.handshake_pending)
                    && crate::tcp_flags::has_payload_progress(tcp_flags, payload_len)
                {
                    companion_progress = true;
                }
                let wheel_age = now_ns.saturating_sub(entry.last_seen_ns);
                let refresh_after = entry.expires_after_ns.max(SESSION_KEEPALIVE_DIVISOR)
                    / SESSION_KEEPALIVE_DIVISOR;
                let payload_progress = entry.closing
                    && !entry.reset
                    && !(entry.fin_own && entry.fin_peer)
                    && crate::tcp_flags::has_payload_progress(tcp_flags, payload_len);
                let refresh_allowed = !entry.closing
                    || (!entry.reset && !entry.fin_own)
                    || payload_progress;
                ((wheel_age >= refresh_after && refresh_allowed)
                    || (payload_progress && entry.fin_own))
                    .then(|| record.key.clone())
            }
            None => return false,
        };
        // #16223: companion-aware completion (see probe_hit_inner).
        if completing.is_none() && companion_progress {
            if let Some((matched_key, nat)) =
                self.cache_hit_handshake_progress(key, tcp_flags, ack) {
                if let Some(entry) = self.entry_by_key(&matched_key) {
                    handshake_state_before =
                        entry.tcp_handshake_state_wire(matched_key.protocol);
                    close_class_before = entry.tcp_close_class_wire();
                }
                completing = Some((matched_key, nat));
            }
        }
        if let Some((matched_key, nat)) = completing {
            let timeouts = self.timeouts;
            let opening_override_ns = self
                .entry_by_key(&matched_key)
                .map(|entry| entry.metadata.ingress_zone)
                .and_then(|zone| self.opening_override_for(zone));
            if let Some(entry) = self.entry_by_key_mut(&matched_key) {
                entry.established = true;
                entry.handshake_pending = false;
                entry.syn_ack_first = false;
                entry.last_seen_ns = now_ns;
                entry.expires_after_ns = session_timeout_ns(
                    matched_key.protocol,
                    tcp_flags,
                    true,
                    &timeouts,
                    entry.metadata.inactivity_timeout_ns,
                    opening_override_ns,
                );
            }
            self.bump_handshake_evidence_epoch();
            self.propagate_tcp_state_to_companion(
                &matched_key,
                now_ns,
                TcpStatePropagation {
                    nat,
                    close: false,
                    reset: false,
                    fin: false,
                    established: false,
                    handshake_completed: true,
                },
            );
            // #15947 (H29-04): HA Update on completion, as in probe_hit.
            self.emit_session_state_update(
                &matched_key,
                close_class_before,
                handshake_state_before,
            );
            self.push_to_wheel(&matched_key, now_ns);
        } else if let Some(canonical_key) = canonical_refresh_key {
            self.touch(&canonical_key, now_ns);
        }
        true
    }

    /// #2501: account a single forwarded packet (of on-wire length `len`,
    /// `UserspaceDpMeta.pkt_len`) against the session whose THIS-PACKET key is
    /// `key`. The direction is derived from the resolved entry — the caller
    /// does NOT supply it, because the only per-packet direction signal the
    /// hot path otherwise has (the flow-cache `metadata.is_reverse`) is
    /// always `false` (every cache entry is built from a forward-build
    /// decision), so trusting it would book all reverse traffic as forward.
    ///
    /// Both directions' counters are folded onto the SINGLE canonical FORWARD
    /// entry so the BPF-conntrack mirror (`refresh_bpf_conntrack_last_seen`,
    /// which walks only forward entries) and the SESSION_CLOSE harvest
    /// (forward-entry only) see the complete fwd+rev volume with no
    /// cross-entry combine and no dependence on the two entries' independent
    /// expiry ordering:
    ///   - a forward packet keys directly to the forward entry
    ///     (`is_reverse == false`) → bump its `fwd`;
    ///   - a reverse packet keys to the REVERSE entry
    ///     (`is_reverse == true`); `reverse_session_key(rev.key, nat)`
    ///     recovers the forward entry's wire tuple → bump that forward
    ///     entry's `rev`.
    ///
    /// HOT PATH: a forward primary-key hit resolves once, then mutates the
    /// `fwd` counters under that same `&mut` borrow. Reverse translated aliases
    /// add the reverse-alias index probe; the reverse direction then copies
    /// the bits needed to recover the forward tuple and pays one companion
    /// probe. Worker-owned `&mut self`: plain stores, no atomic, no heap
    /// allocation, no cross-core traffic. A miss (session reaped between
    /// resolution and accounting) is a no-op — the same fail-open posture as
    /// `touch`.
    ///
    /// #2749: `tcp_flags` (the packet's TCP control-flag byte, 0 for non-TCP)
    /// and `dscp` (the packet's 6-bit DSCP) are observed alongside the volume
    /// so the SESSION_CLOSE RT_FLOW frame can carry real NetFlow/IPFIX
    /// class-of-service and TCP-flags values. The flags are OR-accumulated in
    /// BOTH directions (the cumulative `tcpControlBits` a collector expects);
    /// the ToS byte (`dscp << 2`) is stamped only from the FORWARD direction
    /// (the initiator's class of service). Both fold onto the canonical
    /// FORWARD entry, exactly like the reverse counters, so a single close
    /// harvest sees the whole flow.
    #[inline]
    #[cfg(test)]
    pub fn account_packet(&mut self, key: &SessionKey, len: u64, tcp_flags: u8, dscp: u8) {
        let packet_seen_ns = self
            .record_by_key(key)
            .map_or(0, |record| record.entry.effective_last_seen_ns());
        self.account_packet_at(key, len, tcp_flags, dscp, packet_seen_ns);
    }

    /// #18742: record an admitted packet with its monotonic packet time. This
    /// field is the sibling recency evidence exported by ct-slice; unlike
    /// `last_seen_ns`, it is never advanced by GC or HA maintenance.
    ///
    /// #19372: returns `Some(forward_key)` only on the one-shot transition when
    /// a non-TCP forward row receives its first reply packet (`rev_packets`
    /// `0 -> 1`), so the caller can edge-trigger the BPF conntrack mirror state
    /// from `SESS_STATE_NEW` to `SESS_STATE_ESTABLISHED` with zero steady-state
    /// overhead.
    #[inline]
    pub fn account_packet_at(
        &mut self,
        key: &SessionKey,
        len: u64,
        tcp_flags: u8,
        dscp: u8,
        packet_seen_ns: u64,
    ) -> Option<SessionKey> {
        // Single resolve. For the dominant FORWARD case this is the only
        // session probe `account_packet` does — read the direction and mutate
        // the `fwd` counters under this one `&mut record` borrow. For the
        // REVERSE case, snapshot the (Copy) bits needed to recover the forward
        // tuple and fall out of this borrow before the second resolve.
        let packet_is_rst = matches!(key.protocol, PROTO_TCP) && has_rst(tcp_flags);
        let (record_key, nat, rev_live) = match self.record_by_key_mut_with_handle(key) {
            Some((probed_handle, record)) => {
                record.entry.last_packet_seen_ns =
                    record.entry.last_packet_seen_ns.max(packet_seen_ns);
                let non_terminal = !packet_is_rst
                    && !record.entry.reset
                    && !(record.entry.fin_own && record.entry.fin_peer);
                if !record.entry.metadata.is_reverse {
                    // Forward packet → forward entry. Bump `fwd` in place and
                    // stamp the forward-direction ToS + OR the TCP flags.
                    record.entry.counters.account(false, len);
                    // #16489: the closing packet itself is accounted
                    // AFTER the lookup that seeded the baseline, so fold
                    // it into the baseline — it must not read as
                    // post-close activity on the first expiry check.
                    if record.entry.closing && is_closing(tcp_flags) {
                        record.entry.closing_counters_seen = record
                            .entry
                            .counters
                            .fwd_packets
                            .saturating_add(record.entry.counters.rev_packets);
                    }
                    record.entry.observed_tos = dscp << 2;
                    record.entry.observed_tcp_flags |= tcp_flags;
                    let live_session_id = non_terminal.then_some(record.entry.session_id);
                    let sibling_counter_eligible = record.entry.origin.is_peer_synced()
                        || record.entry.origin == SessionOrigin::SharedPromote;
                    // #16223: an admitted forward hit on a promoted pair
                    // restamps the node-level served evidence so sibling
                    // replica tables / GC consult live serving counters.
                    let rev = record.entry.counters.rev_packets;
                    let wire = record.entry.tcp_handshake_state_wire(key.protocol);
                    let forward_key = record.key.clone();
                    if let Some(session_id) = live_session_id {
                        self.note_live_served_handle(probed_handle, session_id, packet_seen_ns);
                    }
                    if sibling_counter_eligible {
                        self.note_sibling_packet_for_handle(probed_handle, false, len, tcp_flags);
                    }
                    if rev > 0 {
                        self.note_node_served_handshake(&forward_key, wire, rev);
                    }
                    return None;
                }
                (
                    record.key.clone(),
                    record.entry.decision.nat,
                    non_terminal.then_some((probed_handle, record.entry.session_id)),
                )
            }
            None => return None,
        };
        // Reverse packet → reverse entry. Fold onto the forward entry's `rev`.
        // The reverse direction does NOT overwrite the forward ToS (it carries
        // the responder's class of service), but its TCP flags ARE OR-folded
        // so the cumulative tcpControlBits reflects both half-flows.
        let fwd_key = reverse_session_key(&record_key, nat);
        let mut stamped: Option<(SessionKey, u8, u64)> = None;
        let mut live_served_target: Option<(usize, u64)> = None;
        let mut sibling_counter_target: Option<usize> = None;
        let mut first_non_tcp_reply_forward_key: Option<SessionKey> = None;
        let mut first_rev_pkt = false;
        if let Some((fwd_handle, record)) = self.record_by_key_mut_with_handle_quiet(&fwd_key) {
            let entry = &mut record.entry;
            let was_unreplied = entry.counters.rev_packets == 0;
            first_rev_pkt = was_unreplied;
            entry.counters.account(true, len);
            if entry.origin.is_peer_synced() || entry.origin == SessionOrigin::SharedPromote {
                sibling_counter_target = Some(fwd_handle);
            }
            if was_unreplied && fwd_key.protocol != PROTO_TCP {
                first_non_tcp_reply_forward_key = Some(fwd_key.clone());
            }
            // #16489: closing packet accounted after its lookup — fold
            // into the baseline (see the forward arm).
            if entry.closing && is_closing(tcp_flags) {
                entry.closing_counters_seen = entry
                    .counters
                    .fwd_packets
                    .saturating_add(entry.counters.rev_packets);
            }
            entry.observed_tcp_flags |= tcp_flags;
            // #19046: gate forward-fold live-served stamping on the probed
            // reverse row being non-terminal AND matching the forward
            // incarnation's session_id (blocks ABA incarnation leakage and
            // terminal reverse stragglers).
            if record.key == fwd_key
                && !packet_is_rst
                && !entry.reset
                && !(entry.fin_own && entry.fin_peer)
                && rev_live.is_some_and(|(_, rev_id)| rev_id == entry.session_id)
            {
                live_served_target = Some((fwd_handle, entry.session_id));
            }
            let wire = entry.tcp_handshake_state_wire(fwd_key.protocol);
            stamped = Some((fwd_key.clone(), wire, entry.counters.rev_packets));
        } else if let Some((rev_handle, record)) = self.record_by_key_mut_with_handle(key) {
            // Forward entry already gone (independent expiry) or absent under
            // asymmetric RSS — fall back to the reverse entry so the count and
            // the one-shot non-TCP `NEW -> ESTABLISHED` edge are not dropped.
            let entry = &mut record.entry;
            let was_unreplied = entry.counters.rev_packets == 0;
            entry.counters.account(true, len);
            if entry.origin.is_peer_synced() || entry.origin == SessionOrigin::SharedPromote {
                sibling_counter_target = Some(rev_handle);
            }
            if was_unreplied && fwd_key.protocol != PROTO_TCP {
                first_non_tcp_reply_forward_key = Some(fwd_key.clone());
            }
            entry.observed_tcp_flags |= tcp_flags;
            live_served_target = rev_live;
        }
        if first_rev_pkt {
            self.bump_handshake_evidence_epoch();
        }
        if let Some((handle, session_id)) = live_served_target {
            self.note_live_served_handle(handle, session_id, packet_seen_ns);
        }
        if let Some(handle) = sibling_counter_target {
            self.note_sibling_packet_for_handle(handle, true, len, tcp_flags);
        }
        if let Some((forward_key, wire, rev)) = stamped {
            self.note_node_served_handshake(&forward_key, wire, rev);
        }
        first_non_tcp_reply_forward_key
    }

    /// #4109: mirror a TCP close (F17) or handshake promotion (F16) onto the
    /// matched entry's forward↔reverse companion so both halves of a flow stay
    /// in sync. Forward and reverse are two independent `SessionEntry`s in this
    /// same worker-owned table; the read path only ever mutates the ONE entry a
    /// packet's wire tuple resolves, so without this a unidirectional FIN/RST
    /// leaves the other half pinned on the full established idle window (F17),
    /// and a bare-SYN half-open flow could be pushed to ESTABLISHED by a
    /// client-only ACK with no server reply (F16).
    ///
    /// The companion key is recovered exactly as `account_packet` hops
    /// reverse→forward: `reverse_session_key` on the matched entry's OWN
    /// canonical key + its own `nat` yields the other half's key (the transform
    /// is its own inverse given the reversed decision, so it works from either
    /// direction). `matched_key` MUST be the entry's canonical `record.key`, not
    /// an alias/translated lookup key.
    ///
    /// A missing companion (e.g. a `FabricRedirect` flow with no local reverse
    /// entry, or a half already independently reaped) is a no-op — the same
    /// fail-open posture as `account_packet`'s reverse hop.
    /// #7342: takes the `TcpStatePropagation` the read path already builds,
    /// rather than its fields spread over five positional `bool`s. Adding the
    /// FIN signal would have made that eight arguments, four of them same-typed
    /// and adjacent — the repeated-parameter-cluster shape this repo's API rule
    /// says to fold into a context struct, and one where a transposition
    /// between `close`, `reset` and `fin` would be silent.
    /// #9412/#10888: push an Update for a close-class or handshake-state
    /// transition, keyed on the forward entry that every sync delta names.
    /// `matched_key` is canonical (not an alias); a reverse match resolves its
    /// companion exactly as `propagate_tcp_state_to_companion` does.
    ///
    /// Peer imports stay silent to avoid echoing the owner's state. A
    /// worker-local replica announces only with the installer's carried id.
    /// Emission is transition-only: retransmissions in the same wire state
    /// produce no extra deltas.
    pub(in crate::session) fn emit_session_state_update(
        &mut self,
        matched_key: &SessionKey,
        class_before: u8,
        handshake_state_before: u8,
    ) {
        self.emit_session_state_update_inner(
            matched_key,
            class_before,
            handshake_state_before,
            None,
        );
    }

    /// #16217 (export stamp): `emit_session_state_update` with the
    /// shared-map half of the completion evidence merged in. When the
    /// merged evidence holds for the forward tuple, the emitted
    /// Update's `tcp_handshake_state` is Established even if this
    /// table's row still reads Opening/Pending — the peer's adoption
    /// gate must learn a completion a sibling worker observed.
    /// Fail-closed: the shared half counts only through
    /// `served_and_completed` (actual reverse packet count > 0 on a
    /// shared row, never synthesized-companion existence). The
    /// transition-only and peer-synced-silence gates are unchanged.
    pub(in crate::session) fn emit_session_state_update_with_shared_evidence(
        &mut self,
        matched_key: &SessionKey,
        class_before: u8,
        handshake_state_before: u8,
        shared: NodeServedEvidence,
    ) {
        self.emit_session_state_update_inner(
            matched_key,
            class_before,
            handshake_state_before,
            Some(shared),
        );
    }

    /// #16217 (ct-slice HA emit): queue ONE stage/count Update for
    /// `forward_key` when the ct-slice restamp has just advanced this
    /// node's shared row for it. This is the ONLY vehicle that can
    /// carry fw0's restamped wire=4 + `rev>0` evidence to fw1: fw0's
    /// split forward half never locally transitions (its completion
    /// is served on fw1/fabric), so the transition-only
    /// `emit_session_state_update_inner` never fires for it, and the
    /// shared-map restamp is node-local by construction.
    ///
    /// Trigger (rate-limited per row, once per stage transition per
    /// node — the restamp IS the transition detector on fw0):
    /// - the row's shared stage first reaches `Established` (wire=4)
    ///   with `rev>0` counts on the shared row, OR
    /// - the row's counts first become `rev>0` while its stage is
    ///   still below `Established` (the evidence the peer's scoped
    ///   adoption arm (b) reads: HandshakePending + rev>0 + fwd>0).
    /// A key already emitted at wire=4 stays silent on later slices;
    /// a key whose stage/counts regress (new incarnation) re-arms.
    /// Closing / reverse / zero-count rows never emit.
    ///
    /// Origin gate mirrors `emit_session_state_update_inner`: TUN
    /// stays silent; a pure HA-peer replica (`SyncImport` /
    /// `SharedMaterialize`) stays silent UNLESS this is the
    /// stage-advancement-only carve-out (stage alone advances to
    /// Established, close class unchanged) — for a `SyncImport` row
    /// on fw0 that carve-out is exactly this emit, since fw0 holds
    /// the authoritative shared row for a session it owns. A
    /// `WorkerLocalImport` replica announces only with a carried id,
    /// as before. The emitted delta carries the FORWARD entry's live
    /// counters and the shared-evidence Established stamp, exactly
    /// as the transition Update would have.
    ///
    /// Returns true when an Update was queued.
    pub(crate) fn emit_ct_slice_state_update(
        &mut self,
        forward_key: &SessionKey,
        expected_identity: (u64, NatDecision),
        shared_stage_wire: u8,
        shared_rev_packets: u64,
        shared_fwd_packets: u64,
    ) -> bool {
        let established = TcpHandshakeState::Established.to_wire();
        let pending = TcpHandshakeState::HandshakePending.to_wire();
        // Fail-closed evidence: only an actual reverse count counts,
        // and the scoped adoption arm additionally needs fwd>0. A
        // stage below Opening (0/legacy) with rev>0 still counts as
        // count-first evidence only when the local row is at least
        // HandshakePending (a SYN-ACK crossed); never launder an
        // unanswered SYN (wire 1) into peer evidence.
        let stage_advances = shared_stage_wire == established && shared_rev_packets > 0;
        let counts_first = shared_rev_packets > 0
            && shared_fwd_packets > 0
            && shared_stage_wire >= pending
            && shared_stage_wire < established;
        if !stage_advances && !counts_first {
            return false;
        }
        let Some(forward) = self.entry_by_key(forward_key) else {
            return false;
        };
        if forward.metadata.is_reverse
            || forward.closing
            || (forward.session_id, forward.decision.nat) != expected_identity
        {
            return false;
        }
        // Rate-limit: once per stage transition per node. Re-arm on
        // regression so a re-pended / reincarnated row can emit again.
        {
            let mark = self
                .ct_slice_emit_marks
                .entry(forward_key.clone())
                .or_default();
            if shared_stage_wire < mark.stage_wire {
                *mark = CtSliceEmitMark::default();
            }
            if shared_rev_packets == 0 && mark.rev_emitted {
                // Counts regressed (should not happen — restamps are
                // max-only — but never let a stale mark suppress a
                // future first-rev emit).
                mark.rev_emitted = false;
            }
            let want_stage = stage_advances && mark.stage_wire < established;
            let want_rev = counts_first && !mark.rev_emitted;
            if !want_stage && !want_rev {
                return false;
            }
            if want_stage {
                mark.stage_wire = established;
                mark.rev_emitted = true;
            }
            if want_rev {
                mark.rev_emitted = true;
                if mark.stage_wire < shared_stage_wire {
                    mark.stage_wire = shared_stage_wire;
                }
            }
        }
        let forward = self.entry_by_key(forward_key).expect("forward checked above");
        // Peer-synced silence, mirroring emit_session_state_update_inner:
        // this emit IS the stage-advancement-only carve-out when the
        // shared stage reaches Established (close class unchanged by
        // construction — closing rows returned above). Count-first
        // emits (stage still pending) are NOT a stage advancement, so
        // pure peer replicas stay silent for them: fw1 must not echo
        // fw0's evidence back. Locally-authored / serving rows
        // (ForwardFlow, WorkerLocalImport with carried id,
        // SharedPromote, ...) may emit either arm.
        if forward.origin.is_local_tun_origin() {
            return false;
        }
        if forward.origin.is_peer_synced() {
            let carried = forward.origin == SessionOrigin::WorkerLocalImport
                && self.session_id_carried_from_another_worker(forward.session_id);
            if !stage_advances && !carried {
                return false;
            }
        }
        let class_wire = forward.tcp_close_class_wire();
        if class_wire != 0 {
            return false;
        }
        let shared = NodeServedEvidence {
            rev_packets_any: shared_rev_packets,
            served_completed: stage_advances,
            ..NodeServedEvidence::default()
        };
        let completed = self.completion_evidence_with_shared(forward_key, shared)
            || stage_advances;
        let delta = SessionDelta {
            provenance: crate::session::ExportProvenance::Incremental,
            kind: SessionDeltaKind::Update,
            key: forward_key.clone(),
            decision: forward.decision,
            metadata: forward.metadata.clone(),
            policy_generation: forward.policy_generation,
            origin: forward.origin,
            fabric_redirect_sync: false,
            created_ns: forward.created_ns,
            last_seen_ns: forward.effective_last_seen_ns(),
            // #19302: merge the shared-map counter maxima so an owner worker
            // whose sibling served all replies still emits `rev_packets > 0`
            // on the HA Update wire.
            counters: SessionCounters {
                fwd_packets: forward.counters.fwd_packets.max(shared_fwd_packets),
                rev_packets: forward.counters.rev_packets.max(shared_rev_packets),
                ..forward.counters
            },
            observed_tos: forward.observed_tos,
            observed_tcp_flags: forward.observed_tcp_flags,
            session_id: forward.session_id,
            bulk_resync: false,
            is_admission: false,
            tcp_close_class: class_wire,
            purge_retirement: false,
            tcp_handshake_state: if forward_key.protocol == PROTO_TCP && completed {
                established
            } else {
                forward.tcp_handshake_state_wire(forward_key.protocol)
            },
            pptp_call_ids: self.pptp_call_ids_wire_for(forward_key),
            source_nat_static: forward.source_nat_static,
            app_id: self.dpi_app_id_for_session_id(forward.session_id),
        };
        self.push_delta(delta);
        true
    }

    /// #18520: a transition INTO Established on a pair split across
    /// workers also queues a `Completed` handshake relay for the siblings.
    /// Every packet-driven completion (slow path, cache-hit probe incl. its
    /// deferred TX-admission emit, HA-promote refresh) publishes through
    /// this one choke point, which is why the relay producer lives here.
    /// The relay consumer never calls it, so a relayed completion is never
    /// relayed back (nor re-published).
    fn emit_session_state_update_inner(
        &mut self,
        matched_key: &SessionKey,
        class_before: u8,
        handshake_state_before: u8,
        shared_evidence: Option<NodeServedEvidence>,
    ) {
        let Some(matched) = self.entry_by_key(matched_key) else {
            return;
        };
        let class_after = matched.tcp_close_class_wire();
        let handshake_state_after = matched.tcp_handshake_state_wire(matched_key.protocol);
        if class_after == class_before && handshake_state_after == handshake_state_before {
            return;
        }
        let forward_key = if matched.metadata.is_reverse {
            reverse_session_key(matched_key, matched.decision.nat)
        } else {
            matched_key.clone()
        };
        if handshake_state_after == TcpHandshakeState::Established.to_wire()
            && handshake_state_before != handshake_state_after
        {
            self.queue_completion_relay(&forward_key, matched_key);
        }
        if class_after != class_before && class_after != 0 {
            self.queue_close_relay(&forward_key, matched_key);
        }
        let stage_advancement_only = class_after == class_before
            && handshake_state_after == TcpHandshakeState::Established.to_wire()
            && handshake_state_before != handshake_state_after;
        self.emit_forward_state_update_delta(
            &forward_key,
            stage_advancement_only,
            shared_evidence,
        );
    }

    /// Emit the HA `SessionDeltaKind::Update` for a forward session without
    /// queueing any cross-worker handshake relay. Shared by
    /// `emit_session_state_update_inner` and the #18792 Phase 2 author-worker
    /// `HandshakeRelay::emit_ha_update` path (zero relay loops).
    pub(in crate::session) fn emit_forward_state_update_delta(
        &mut self,
        forward_key: &SessionKey,
        stage_advancement_only: bool,
        shared_evidence: Option<NodeServedEvidence>,
    ) {
        let Some(forward) = self.entry_by_key_quiet(forward_key) else {
            return;
        };
        if forward.metadata.is_reverse {
            return;
        }
        // #9582: a worker REPLICA of a session this node owns (`WorkerLocalImport`)
        // announces too, because a close it alone sees (the server's FIN or RST on
        // another RSS queue) reaches no other worker. It announces only with the
        // installer's CARRIED id: announcing with an id this worker minted would hand
        // the #9412 sender memo a foreign id, which drops the installer's record and
        // lets the next sweep resend class 0. Peer imports stay silent.
        // #10038 item 5: TUN-origin stays silent too (the peer holds no copy
        // — nothing Opened — so an Update would plant TUN-derived state).
        // #16217 stage-advancement carve-out: when a peer-synced row's
        // handshake STAGE alone advances to Established (close class
        // unchanged), emit the Update so the peer's synced wire learns
        // the completion. Split-path serving rows complete on a
        // peer/sibling worker; without this delta the peer's adoption
        // gate (`lookup_shared_established_for_wire`) stays at
        // HandshakePending forever. Close-class transitions on
        // peer-synced rows stay silent (no echo of the owner's close).
        if forward.origin.is_local_tun_origin()
            || (forward.origin.is_peer_synced()
                && !stage_advancement_only
                && !(forward.origin == SessionOrigin::WorkerLocalImport
                    && self.session_id_carried_from_another_worker(forward.session_id)))
        {
            return;
        }
        // The metadata clone bumps the bound policy-counter Arc (#5445). That is
        // acceptable here only because this runs on a class transition, never
        // on the per-packet path.
        let pptp_call_ids = self.pptp_call_ids_wire_for(forward_key);
        let local_close_class_wire = forward.tcp_close_class_wire();
        let announced_close_class_wire =
            if forward.origin == SessionOrigin::WorkerLocalImport
                && local_close_class_wire == TcpCloseClass::Reset.to_wire()
            {
                // #18537: the worker-local copy keeps its fixed Reset fuse,
                // but its HA peer must receive the refreshable CLOSING state
                // the authoritative sibling takes from the close relay.
                TcpCloseClass::Closing.to_wire()
            } else {
                local_close_class_wire
            };
        let delta = SessionDelta {
            provenance: crate::session::ExportProvenance::Incremental,
            kind: SessionDeltaKind::Update,
            key: forward_key.clone(),
            decision: forward.decision,
            metadata: forward.metadata.clone(),
            policy_generation: forward.policy_generation,
            origin: forward.origin,
            fabric_redirect_sync: false,
            created_ns: forward.created_ns,
            last_seen_ns: forward.effective_last_seen_ns(),
            // #16217: live counters (the forward entry is in hand) so
            // the stage-advance Update carries the service evidence
            // the peer's adoption gate reads, not install-time zero.
            counters: forward.counters,
            observed_tos: forward.observed_tos,
            observed_tcp_flags: forward.observed_tcp_flags,
            session_id: forward.session_id,
            bulk_resync: false,
            is_admission: false,
            tcp_close_class: announced_close_class_wire,
            purge_retirement: false,
            // #16217 (export stamp): Established when node-wide
            // completion evidence holds for the forward tuple — the
            // table half always, plus the caller-merged shared half
            // (actual reverse packet count > 0 on a shared row,
            // via `emit_session_state_update_with_shared_evidence`).
            // Otherwise the row's live wire, unchanged.
            tcp_handshake_state: {
                let completed = match shared_evidence {
                    Some(shared) => {
                        self.completion_evidence_with_shared(forward_key, shared)
                    }
                    None => self.completion_evidence_for(forward_key),
                };
                if completed {
                    TcpHandshakeState::Established.to_wire()
                } else {
                    forward.tcp_handshake_state_wire(forward_key.protocol)
                }
            },
            pptp_call_ids,
            source_nat_static: forward.source_nat_static,
            app_id: self.dpi_app_id_for_session_id(forward.session_id),
        };
        self.push_delta(delta);
    }

    /// #16223: companion-aware handshake completion for hit paths.
    ///
    /// Split-RG / fabric-ingress / worker-replica rows never observe
    /// the completing segment on the half that needs it. Node-level
    /// evidence (a promoted serving companion for the tuple on this
    /// node — shared synced map Established wire corroborated by the
    /// serving pair's admitted reverse counters) is consulted FIRST,
    /// before the local `syn_ack_first` / `handshake_pending`
    /// refusals: the live dying rows are a `syn_ack_first=true`
    /// reverse replica with no local companion and pure-Opening
    /// forward replicas whose companion is also Opening. Without
    /// node-level proof the classic guards apply unchanged — a
    /// SYN-ACK-first row still waits for its reverse ACK (#4109) and a
    /// pure Opening pair still needs a validated SYN-ACK
    /// (#6752/#13679). Closing entries never complete (#14630).
    ///
    /// Returns the canonical forward key + NAT of the completed pair
    /// so the caller performs the same completion block as the classic
    /// arm (establish + re-window + companion propagation + HA
    /// Update). Cost: one companion probe, only on progress-evidence
    /// hits of non-established rows — never in steady state.
    /// #16223: record node-level served evidence for `forward_key`
    /// (canonical forward tuple). The serving worker calls this on
    /// admitted hits whose forward entry carries reverse counters and
    /// whenever a completion lands, so sibling replica tables and the
    /// GC pass can consult proof that lives outside their own table.
    /// Never regresses an Established stamp.
    pub(crate) fn note_node_served_handshake(
        &mut self,
        forward_key: &SessionKey,
        handshake_wire: u8,
        rev_packets: u64,
    ) {
        let _ = self.note_node_served_handshake_prior(forward_key, handshake_wire, rev_packets);
    }

    /// #18533: [`Self::note_node_served_handshake`] returning what it
    /// overwrote, so the deferring cache-hit probe records its rollback
    /// value from the write's own lookup instead of a separate per-packet
    /// snapshot lookup. `None`: nothing written. `Some(prior)`: written,
    /// `prior` the stamp before the write (`None` when it was created).
    /// The existing stamp is updated in place without cloning the key; only
    /// a first stamp for the tuple pays the insert.
    fn note_node_served_handshake_prior(
        &mut self,
        forward_key: &SessionKey,
        handshake_wire: u8,
        rev_packets: u64,
    ) -> Option<Option<(u8, u64)>> {
        let established = TcpHandshakeState::Established.to_wire();
        if rev_packets == 0 && handshake_wire != established {
            return None;
        }
        let apply = |stamp: &mut (u8, u64)| {
            if handshake_wire == established {
                stamp.0 = handshake_wire;
            }
            stamp.1 = stamp.1.max(rev_packets);
        };
        if let Some(stamp) = self.node_served_stamps.get_mut(forward_key) {
            let prior = *stamp;
            apply(stamp);
            if (prior.0 != established && stamp.0 == established)
                || (prior.1 == 0 && stamp.1 > 0)
            {
                self.bump_handshake_evidence_epoch();
            }
            return Some(Some(prior));
        }
        let mut stamp = (0, 0);
        apply(&mut stamp);
        self.node_served_stamps.insert(forward_key.clone(), stamp);
        self.bump_handshake_evidence_epoch();
        Some(None)
    }

    /// #16223: node-level served evidence for the pair named by `key`
    /// (either half). Consults, in order: a promoted serving companion
    /// in THIS table under either key orientation (the live split
    /// serving pair sits under a SNAT-translated reverse key that
    /// `reverse_session_key` on a replica does not derive), then the
    /// cross-worker stamps + shared-map wire merged by production into
    /// `node_served_stamps`. Returns zero evidence when nothing on the
    /// node has promoted/served the tuple.
    pub(crate) fn node_served_evidence(&self, key: &SessionKey) -> NodeServedEvidence {
        #[cfg(test)]
        self.handshake_progress_probes
            .fetch_add(1, AtomicOrdering::Relaxed);
        let mut evidence = NodeServedEvidence::default();
        let mut local_packets = 0u64;
        let mut stamp_packets = 0u64;
        let mut forward_found = false;
        let mut stamp_found = false;
        // Local serving pair, either orientation: an established,
        // non-pending, non-closing forward/reverse entry for the same
        // bare tuple whose forward counters prove reverse service.
        for candidate_key in [key.clone(), reverse_session_key(key, crate::nat::NatDecision::default())] {
            if let Some(entry) = self.entry_by_key_quiet(&candidate_key) {
                // A promoted-but-pending companion (`established &&
                // handshake_pending`, the #6752 SYN-ACK-seen shape) is
                // NOT served proof — only a fully completed pair
                // (pending cleared) may stand as evidence, and only
                // when it is a local SERVING row distinct from a pure
                // HA-peer replica: locally-authored, `SharedPromote`,
                // or `WorkerLocalImport` (this node's own replica
                // across workers). `SyncImport`/`SharedMaterialize`
                // peer replicas never stand as evidence.
                let serving_origin = !entry.origin.is_peer_synced()
                    || entry.origin == SessionOrigin::SharedPromote
                    || entry.origin == SessionOrigin::WorkerLocalImport;
                if serving_origin
                    && entry.established
                    && !entry.handshake_pending
                    && !entry.closing
                {
                    evidence.handshake_wire = TcpHandshakeState::Established.to_wire();
                }
                // Forward entries fold both directions; a reverse
                // entry's companion forward holds the counters.
                let fwd = if entry.metadata.is_reverse {
                    let fwd_key = reverse_session_key(&candidate_key, entry.decision.nat);
                    self.entry_by_key_quiet(&fwd_key)
                } else {
                    Some(entry)
                };
                if let Some(fwd) = fwd {
                    evidence.rev_packets = evidence.rev_packets.max(fwd.counters.rev_packets);
                    forward_found = true;
                    local_packets = local_packets.max(
                        fwd.counters
                            .fwd_packets
                            .saturating_add(fwd.counters.rev_packets),
                    );
                }
            }
        }
        if let Some(&(wire, rev)) = self.node_served_stamps.get(key) {
            if wire == TcpHandshakeState::Established.to_wire() {
                evidence.handshake_wire = wire;
            }
            evidence.rev_packets = evidence.rev_packets.max(rev);
            stamp_packets = stamp_packets.max(rev);
            stamp_found = true;
        }
        // The stamp is keyed by the canonical forward key; a reverse
        // hit names its companion.
        let companion_key = reverse_session_key(key, crate::nat::NatDecision::default());
        if companion_key != *key {
            if let Some(&(wire, rev)) = self.node_served_stamps.get(&companion_key) {
                if wire == TcpHandshakeState::Established.to_wire() {
                    evidence.handshake_wire = wire;
                }
                evidence.rev_packets = evidence.rev_packets.max(rev);
                stamp_packets = stamp_packets.max(rev);
                stamp_found = true;
            }
        }
        // #18722: this table's contributor exists while the pair's forward
        // row or its node-served stamp does (the stamp is dropped with the
        // forward row; a split replica can hold a stamp with no forward row,
        // #16223 B1). Absent, it is `None`, never 0: a reaped companion is
        // not a drop to compare.
        evidence.local_served = (forward_found || stamp_found)
            .then(|| local_packets.saturating_add(stamp_packets));
        evidence
    }

    fn cache_hit_handshake_progress(
        &self,
        hit_key: &SessionKey,
        tcp_flags: u8,
        ack: Option<u32>,
    ) -> Option<(SessionKey, crate::nat::NatDecision)> {
        let mut evidence_absent = false;
        self.cache_hit_handshake_progress_checked(hit_key, tcp_flags, ack, &mut evidence_absent)
    }

    fn cache_hit_handshake_progress_checked(
        &self,
        hit_key: &SessionKey,
        tcp_flags: u8,
        ack: Option<u32>,
        evidence_absent: &mut bool,
    ) -> Option<(SessionKey, crate::nat::NatDecision)> {
        #[cfg(test)]
        self.handshake_progress_probes
            .fetch_add(1, AtomicOrdering::Relaxed);
        let hit = self.entry_by_key(hit_key)?;
        if hit.closing || (hit.established && !hit.handshake_pending) {
            return None;
        }
        let hit_nat = hit.decision.nat;
        let hit_is_reverse = hit.metadata.is_reverse;
        let companion_key = reverse_session_key(hit_key, hit_nat);
        // Quiet lookup: a speculative companion miss is not a #7919
        // lookup failure (see record_by_key_quiet's contract).
        let companion = self
            .record_by_key_quiet(&companion_key)
            .map(|record| &record.entry);
        // #18528 / #19228: before either local or node-level evidence can
        // complete, constrain a parsed ACK to the peer's known send interval.
        // For an RFC 7413 SYN carrying payload, the lower edge is `ISN + 1`
        // (`range.start`, permitting TFO fallback) and the upper edge is at
        // least `ISN + 1 + payload` (`range.end()`, preserved across bare-SYN
        // retransmits), widened to `companion.tcp_rcv_nxt` once later peer
        // sequence progress is observed locally. The bound applies whenever
        // the SYN range is known — including seed-only state (an initial SYN
        // without WSOPT seeds the range without `tcp_syn_seen`); requiring
        // `syn_seen` would skip the check for exactly the common no-WSOPT pair.
        if has_ack(tcp_flags) && companion_key != *hit_key {
            if let (Some(ack), Some(companion)) = (ack, companion) {
                if let Some(range) = companion.tcp_peer_ack_range() {
                    if companion.tcp_seq_seen {
                        let send_dist = companion.tcp_rcv_nxt.wrapping_sub(range.start);
                        if send_dist >= 0x8000_0000 {
                            return None;
                        }
                        let upper_span = send_dist.max(u32::from(range.span));
                        if ack.wrapping_sub(range.start) > upper_span {
                            return None;
                        }
                    } else if !range.contains(ack) {
                        return None;
                    }
                }
            }
        }
        // #16223 (node-level first): a promoted serving companion for
        // this tuple on this node — shared-map Established wire plus
        // admitted reverse counters on the serving pair — completes
        // the replica/opening row BEFORE the local `syn_ack_first` /
        // `handshake_pending` refusals below. The live dying rows are
        // exactly `syn_ack_first=true` reverse replicas with no local
        // companion and pure-Opening forward replicas; their completing
        // ACK is consumed on the fabric peer, so only node-level proof
        // can complete them. Without that proof the classic guards
        // apply unchanged (#4109/#6752/#13679).
        let node_evidence = self.node_served_evidence(hit_key);
        if node_evidence.promoted_and_served() {
            return if hit_is_reverse {
                Some((companion_key, hit_nat))
            } else {
                Some((hit_key.clone(), hit_nat))
            };
        }
        if hit.syn_ack_first {
            return None;
        }
        // #16223/#6752: only a pair the classic state machine already
        // promoted past SYN-ACK-observed (`handshake_pending`, set by
        // `promote_from_reverse` / synced import) may complete from
        // companion evidence. A pure Opening pair
        // (`established=false, handshake_pending=false`) has not had
        // its SYN-ACK validated by any lookup arm, so payload progress
        // alone must not establish it — the #13676 cell (forward
        // SYN+ACK after a reverse SYN-ACK must stay pending). The fw0
        // Opening rows in the live capture are retained by the expire
        // companion arm while promotion lands; not completed here.
        if !hit.handshake_pending {
            *evidence_absent = true;
            return None;
        }
        let Some(companion) = companion else {
            // No local companion: the fabric peer forwarded this
            // payload, which proves the handshake progressed.
            return if hit_is_reverse {
                Some((companion_key, hit_nat))
            } else {
                Some((hit_key.clone(), hit_nat))
            };
        };
        if companion.closing {
            return None;
        }
        // Observed SYN alone is forgeable: a spoofed SYN-ACK that was
        // dropped still ORs SYN into the folded flags (liveness and
        // zone probes charge drops too). Require refreshed-freshness
        // proof instead — a companion whose `last_seen_ns` advanced
        // past its creation (or whose pair was already promoted by a
        // real SYN-ACK: `established`) was genuinely served traffic.
        // A never-refreshed replica (the #16223 expiry shape:
        // `last_seen == created` on every row) carries no such proof
        // and is left for the GC retention path below.
        // SYN in the folded flags alone is forgeable (a dropped
        // spoofed SYN-ACK is still charged by liveness probes).
        // Require the SYN-ACK to have been genuinely SERVED: the
        // companion was promoted by a real SYN-ACK (`established`),
        // or either half was refreshed past its creation (a served
        // hit), or the hit half itself carries reverse-direction
        // counters — reverse bytes/packets are folded only by
        // `account_packet`/`probe_hit` on an admitted hit, never by
        // a dropped probe, so nonzero reverse counters prove the
        // server direction was actually forwarded on this table.
        let fwd_counters = if hit_is_reverse {
            companion.counters
        } else {
            hit.counters
        };
        let companion_progressed = companion.established
            || companion.last_seen_ns > companion.created_ns
            || hit.last_seen_ns > hit.created_ns
            || fwd_counters.rev_packets > 0;
        if !companion_progressed {
            return None;
        }
        if hit_is_reverse {
            Some((companion_key, companion.decision.nat))
        } else {
            Some((hit_key.clone(), hit_nat))
        }
    }

    pub(in crate::session) fn propagate_tcp_state_to_companion(
        &mut self,
        matched_key: &SessionKey,
        now_ns: u64,
        propagate: TcpStatePropagation,
    ) {
        let TcpStatePropagation {
            nat: matched_nat,
            close,
            reset,
            fin,
            established,
            handshake_completed,
        } = propagate;
        let companion_key = reverse_session_key(matched_key, matched_nat);
        // Copy the windows out before the `&mut self.entries` borrow below:
        // `SessionTimeouts` is `Copy`, so this is a register move, not a clone.
        let timeouts = self.timeouts;
        let mut rebucket = false;
        let mut evidence_changed = false;
        if let Some(entry) = self.entry_by_key_mut_quiet(&companion_key) {
            // #14630: a closing companion is never (re-)pended or promoted
            // by a SYN-ACK — it stays on its close window. The matched half
            // already refuses promotion once closing (lookup/update_session
            // gate on `entry.closing`); this keeps the mirror symmetric so
            // a SYN-ACK crossing a RST cannot resurrect the reset half.
            if established && !entry.closing && matches!(companion_key.protocol, PROTO_TCP) {
                // A reverse SYN-ACK after SYN-first install, or a reverse ACK
                // after SYN-ACK-first install, promotes the TCP half and its
                // companion. A completing ACK clears the pending gap below.
                //
                // #6752: keep both halves in the opening class until the
                // handshake completes, so a client that never ACKs the SYN-ACK
                // cannot hold the pair on the full established window.
                entry.established = true;
                entry.handshake_pending = true;
                evidence_changed = true;
            } else if established && !entry.closing {
                // #10889/#19302: the reverse datagram is real activity for the whole
                // bidirectional session. Start both halves' application idle
                // clocks together and schedule the forward half on its new
                // window.
                entry.established = true;
                entry.last_seen_ns = entry.last_seen_ns.max(now_ns);
                entry.expires_after_ns = session_timeout_ns(
                    companion_key.protocol,
                    0,
                    true,
                    &timeouts,
                    entry.metadata.inactivity_timeout_ns,
                    None,
                );
                rebucket = true;
                evidence_changed = true;
            }
            if handshake_completed && !entry.closing {
                // #6752/#10891: clear the companion gap and give both halves
                // the established idle window from the completing packet.
                // #14630: a closing companion is never promoted off its
                // close window — completion is refused on closing entries
                // at every site, so this arm is unreachable for one; the
                // guard keeps the mirror correct even if a future caller
                // passes handshake_completed for a closing pair.
                entry.established = true;
                entry.handshake_pending = false;
                entry.syn_ack_first = false;
                entry.last_seen_ns = now_ns;
                entry.expires_after_ns = session_timeout_ns(
                    companion_key.protocol,
                    0,
                    true,
                    &timeouts,
                    entry.metadata.inactivity_timeout_ns,
                    None,
                );
                rebucket = true;
                evidence_changed = true;
            }
            if close {
                // F17: a FIN/RST on one half kills the whole flow. Stamp the
                // same close/reset state on the companion and pull it onto the
                // short close window (#3046 2s RST / #3489 30s FIN) so the dead
                // half reaps with its sibling instead of lingering the full 300s
                // established window. `reset` is sticky exactly like the matched
                // entry (a graceful FIN cannot clear an already-observed RST).
                entry.closing = true;
                entry.reset |= reset;
                // #7342: the matched half's FIN is the COMPANION's peer-side
                // FIN. Once both halves have seen a FIN in each direction the
                // close handshake is complete and both reap on TIME_WAIT rather
                // than CLOSING. Mirrored rather than derived: an entry cannot
                // see the other direction's segments, and `observed_tcp_flags`
                // cannot stand in for this — it is OR-folded across both
                // directions on purpose (#2749), so it is already true after
                // ONE fin.
                entry.fin_peer |= fin;
                entry.last_seen_ns = now_ns;
                entry.expires_after_ns = tcp_close_window_for_entry(entry, &timeouts);
                rebucket = true;
            }
        }
        if evidence_changed {
            self.bump_handshake_evidence_epoch();
        }
        if handshake_completed {
            // Completion can be observed from either direction (including the
            // reverse-half ACK path), so retire both possible key orientations.
            self.pressure_shed_unreplied.remove(matched_key);
            self.pressure_shed_unreplied.remove(&companion_key);
        }
        if rebucket {
            // The companion's lifetime changed; re-bucket it so GC checks the
            // new deadline instead of its install-time or prior deadline.
            self.push_to_wheel(&companion_key, now_ns);
        }
    }

    /// #2501: read the four per-direction traffic counters for the session
    /// keyed by `key`, or `None` if no live entry exists. Cold path
    /// (BPF-conntrack-map refresh on the ~1s GC cadence); a single lookup +
    /// a `Copy` of the four-`u64` snapshot.
    #[cfg(test)]
    pub fn session_counters(&self, key: &SessionKey) -> Option<SessionCounters> {
        self.entry_by_key(key).map(|e| e.counters)
    }

    /// #2749/#6997: read the two SESSION_CLOSE observation fields — the
    /// OR-accumulated TCP control bits and the forward-direction ToS byte —
    /// for the session keyed by `key`, or `None` if no live entry exists.
    ///
    /// Sibling of `session_counters` above and same cost profile (one lookup +
    /// a `Copy` of two bytes). It exists because these two fields were
    /// observable ONLY through an expiry-driven Close delta, which forces a
    /// caller that wants to bind them at their SOURCE to drive GC and drain the
    /// delta ring first — enough machinery that #6997's call site went unbound
    /// rather than under-asserted.
    #[cfg(test)]
    pub fn observed_close_fields(&self, key: &SessionKey) -> Option<(u8, u8)> {
        self.entry_by_key(key)
            .map(|e| (e.observed_tcp_flags, e.observed_tos))
    }

    /// #918/#6997: read the session's liveness timestamp, or `None` if no live
    /// entry exists. Same idiom and same reason as `observed_close_fields`:
    /// `touch_if_stale`'s only externally visible effect is this field moving,
    /// so a caller binding that call site has to be able to read it.
    #[cfg(test)]
    pub fn last_seen_ns(&self, key: &SessionKey) -> Option<u64> {
        self.entry_by_key(key).map(|e| e.last_seen_ns)
    }

    /// #19153 fold 2: read the close state an install derives from its TCP
    /// flags (`closing`, `reset`, `fin_own`, `fin_peer`) and the idle window
    /// it selected (`expires_after_ns`), or `None` if no live entry exists.
    /// Same idiom as `observed_close_fields`: a cell that pins whether an
    /// install took a packet's RST or FIN has to read exactly these.
    #[cfg(test)]
    pub(crate) fn close_state_for_test(&self, key: &SessionKey) -> Option<(bool, bool, bool, bool, u64)> {
        self.entry_by_key(key)
            .map(|e| (e.closing, e.reset, e.fin_own, e.fin_peer, e.expires_after_ns))
    }

    /// #19175: read the #16489 closing-counter baseline
    /// (`closing_counters_seen`) of the entry under `key`, or `None` if no
    /// live entry exists. A cell that pins whether a close ran through the
    /// lookup's transition (which seeds it on the forward entry) reads this.
    #[cfg(test)]
    pub(crate) fn closing_counters_seen_for_test(&self, key: &SessionKey) -> Option<u64> {
        self.entry_by_key(key).map(|e| e.closing_counters_seen)
    }

    /// #19175 fold 1: put the entry under `key` past its strict idle
    /// deadline (`last_seen_ns` + `expires_after_ns` < now) without waiting
    /// for wall time, so the next lookup reads `IdleCrossed` while the wheel
    /// has not yet removed it (the one-direction-active shape: only the hit
    /// half is refreshed). Returns whether the entry exists.
    #[cfg(test)]
    pub(crate) fn idle_cross_for_test(&mut self, key: &SessionKey, now_ns: u64) -> bool {
        self.entry_by_key_mut(key).is_some_and(|entry| {
            let stale = now_ns.saturating_sub(2_000);
            entry.last_seen_ns = stale;
            if entry.last_packet_seen_ns > stale {
                entry.last_packet_seen_ns = stale;
            }
            entry.expires_after_ns = 1_000;
            true
        })
    }

    /// Unified session update function replacing promote_synced,
    /// refresh_local, and refresh_for_ha_activation.
    ///
    /// Collision rules:
    /// - `ha_activation=true`: always updates (highest priority, used by
    ///   RefreshOwnerRGs to re-resolve all sessions with local state)
    /// - Peer-synced entries (origin.is_peer_synced()): local traffic can
    ///   promote them (sets new origin + emits delta)
    /// - Local entries (!origin.is_peer_synced()): rejects older peer data
    #[inline]
    pub fn update_session(&mut self, req: SessionUpdate<'_>, ha_activation: bool) -> bool {
        let SessionUpdate {
            key,
            decision,
            metadata,
            origin,
            now_ns,
            protocol,
            tcp_flags,
            ack,
        } = req;
        self.refresh_in_place(
            key,
            decision,
            &metadata,
            now_ns,
            RefreshPolicy::Update {
                collision_rules: !ha_activation,
                origin,
                protocol,
                tcp_flags,
                ack,
            },
            "update_session",
        )
    }

    /// #17083 (residual of the #1752 plan §5): the single in-place refresh
    /// behind `update_session` and `refresh_for_ha_transition`. Owns the
    /// handle/primary-key guard, the old-state snapshot, the reply-alias
    /// preflight, the secondary-index removes, the entry rewrite (including
    /// the #11373 forwarding-generation stamp), the secondary-index
    /// re-assert, wheel scheduling, and the session-limit bookkeeping.
    /// `policy` selects the caller-specific gate and rewrite details; the
    /// two callers otherwise share byte-identical refresh semantics.
    /// `caller` names the public entry point in the #1855 stale-handle
    /// debug asserts so each caller's panic text stays distinct.
    fn refresh_in_place(
        &mut self,
        key: &SessionKey,
        decision: SessionDecision,
        metadata: &SessionMetadata,
        now_ns: u64,
        policy: RefreshPolicy,
        caller: &'static str,
    ) -> bool {
        // #1752 Path E: in-place refresh. The prior implementation did
        // `remove_entry` + mutate + `restore_entry`, which tore down and rebuilt
        // every index (key_to_handle map, slab slot with a NEW handle, all four
        // secondary indices) plus ~3 SessionMetadata clones on EVERY packet of an
        // established flow, only to bump timestamps. We now mutate the slab record
        // in place, gating secondary-index REMOVES on key-relevant input changes
        // (nat / is_reverse / owner_rg_id) while still re-asserting
        // secondary-index ADDS every refresh (restore_entry parity). Behavior is
        // byte-identical (modulo the opaque slab handle value); see
        // docs/pr/1752-session-inplace-refresh/plan.md.
        let Some(&handle) = self.key_to_handle.get(key) else {
            return false;
        };
        // Stale-handle + primary-key guard (parity with remove_entry): never
        // index the slab raw — a stale key_to_handle could point at a vacant or
        // reused slot. On mismatch behave like remove_entry returning None.
        //
        // #1855 contract: a stale/vacant mapping is impossible-by-construction
        // (single-writer `&mut self`, #964 eager cleanup), so debug builds
        // assert loudly (logic-bug detector) while release builds tolerate and
        // return false without touching the reused-slot session — the
        // remove_entry #964 "release-mode safety net" precedent. See
        // docs/research/1855-inplace-contract/plan.md.
        let Some(record) = self.entries.get(handle as usize) else {
            debug_assert!(
                false,
                "{}: key_to_handle had stale handle {} for {:?}",
                caller, handle, key
            );
            return false;
        };
        if record.key != *key {
            debug_assert!(false, "{}: stale key_to_handle for {:?}", caller, key);
            return false;
        }
        // Snapshot the OLD index-relevant + collision-relevant state (all Copy).
        let old_origin = record.entry.origin;
        // #18562: a directory row is a snapshot taken at insert; an in-place
        // rewrite of the seed (HA transition, promotion) retires it rather than
        // leave a stale zone pair or decision behind. Fail-closed: the row only
        // ever answers an error the shared maps could not.
        if old_origin == SessionOrigin::FabricPuntSeed {
            let session_id = record.entry.session_id;
            self.punt_seeds
                .retire(key, self.punt_seed_table_token, session_id);
        }
        let old_nat = record.entry.decision.nat;
        let old_source_nat_static = record.entry.source_nat_static;
        let old_is_reverse = record.entry.metadata.is_reverse;
        let old_owner_rg = record.entry.metadata.owner_rg_id;
        let old_ingress_zone = record.entry.metadata.ingress_zone;
        // #10310: a WorkerLocalImport replica is not counted, but a promote
        // to a local origin becomes one logical limit-session unit.
        let old_counted = self.session_limit_counted(key, old_origin, old_is_reverse);
        let was_peer_synced = old_origin.is_peer_synced();
        if let RefreshPolicy::Update {
            collision_rules: true,
            origin,
            ..
        } = policy
        {
            let new_peer = origin.is_peer_synced();
            // Reject: both peer-synced (refresh_local on a synced entry) OR peer
            // data trying to overwrite a local entry. The prior code reached this
            // via remove_entry + restore_entry + return false, and restore_entry
            // unconditionally re-asserts the entry's own secondary ADDS. To stay
            // byte-identical (incl. re-winning a displaced secondary-index
            // collision), re-assert the OLD adds before bailing.
            let should_reject_update = new_peer;
            if should_reject_update {
                self.index_forward_nat_key_parts(
                    key,
                    handle,
                    old_nat,
                    old_is_reverse,
                    old_owner_rg,
                );
                return false;
            }
            // Else: peer-to-local promote, or local-to-local refresh — fall through.
        }

        // Reindex only when a secondary-index input changed (§2 of the plan:
        // indices depend only on key + nat + is_reverse + owner_rg_id, and key +
        // handle are invariant here). Gates only the value-guarded REMOVES.
        let reindex = old_nat != decision.nat
            || old_is_reverse != metadata.is_reverse
            || old_owner_rg != metadata.owner_rg_id;
        let reply_alias_reindex = old_nat != decision.nat || old_is_reverse != metadata.is_reverse;
        if (reply_alias_reindex || matches!(key.discriminator, TunnelDiscriminator::Ipsec(0)))
            && !self.can_index_reply_alias(key, decision.nat, metadata.is_reverse, Some(handle))
        {
            return false;
        }
        if reindex {
            self.remove_forward_nat_index_parts(key, handle, old_nat, old_is_reverse);
            remove_owner_rg_index_entry(&mut self.owner_rg_sessions, old_owner_rg, handle);
        }
        // #19318: if an in-place refresh reindexes NAT/direction (which can
        // change a reverse entry's derived `forward_key`) or transitions
        // `origin` out of the sibling-counter-eligible set
        // (`is_peer_synced() || SharedPromote`), clear any attached slot on
        // this handle so stale metadata never lingers and future eligible hits
        // re-attach under the updated identity. Leaving the eligible set
        // detaches (never retires, since this handle now owns its counters);
        // an eligible NAT/direction reindex retires only replica/reverse slots
        // (never `SharedPromote` forward) so pre-reindex counts are preserved.
        let new_origin = match &policy {
            RefreshPolicy::Update { origin, .. } => *origin,
            RefreshPolicy::HaTransition => old_origin,
        };
        let new_counter_eligible = !new_origin.is_local_tun_origin()
            && new_origin != SessionOrigin::FabricPuntSeed
            && (new_origin.is_peer_synced() || new_origin == SessionOrigin::SharedPromote);
        if reply_alias_reindex || !new_counter_eligible {
            let retire_old = reply_alias_reindex
                && new_counter_eligible
                && (old_is_reverse || old_origin.is_peer_synced());
            self.clear_sibling_counter_slot_for_handle(handle as usize, retire_old);
        }

        // Common identity rewrite (#17083): both callers replace the
        // decision and metadata, clear the source-NAT revalidation, keep
        // the static provenance only when NAT is unchanged, stamp the
        // #11373 forwarding generation, and leave the held world. The HA
        // scan resolved `decision` against the current FIB, so its stamp
        // must be the live pair — the hand copy omitted it and the next
        // hit re-resolved. Origin, the #10507 policy-kind reset, and the
        // TCP/timeout rewrite stay caller-specific below.

        {
            let record = self
                .entries
                .get_mut(handle as usize)
                .expect("handle validated above");
            record.entry.decision = decision;
            record.entry.source_nat_revalidated = None;
            record.entry.source_nat_static = if old_nat == decision.nat {
                old_source_nat_static
            } else {
                None
            };
            record.entry.forwarding_generation = self.forwarding_revalidation_gen;
            record.entry.metadata = metadata.clone();
            // #9856: install_epoch is write-once per incarnation — a refresh must not move it.
            record.entry.last_seen_ns = now_ns;
            record.entry.first_held_ns = 0;
            record.entry.seen_rg_epoch = 0;
        }

        // Branch on the caller policy: `origin`/`protocol`/`tcp_flags`/`ack`
        // are the update-only extras; the HA transition preserves origin and
        // skips the TCP/timeout rewrite entirely.
        let (tail, promote_origin) = match policy {
            RefreshPolicy::Update {
                origin,
                protocol,
                tcp_flags,
                ack,
                ..
            } => {
                // #3527: resolve the per-zone half-open override before borrowing the
                // record mutably (the timeout selection below cannot re-borrow self).
                let opening_override_ns = self.opening_override_for(metadata.ingress_zone);
                // #10507 A1: live policy generation for the Fresh-only reset below.
                let live_policy_gen = self.policy_revalidation_gen;
                let reverse_syn_ack;
                let non_tcp_reverse_promoted;
                let handshake_completed;
                // #16489: set inside the borrow block when this update is the
                // pair's first transition into CLOSING.
                let update_became_closing;
                // #15947 (H29-04): pre-mutation wire state for the HA Update.
                let close_class_before = self
                    .entries
                    .get(handle as usize)
                    .map(|record| record.entry.tcp_close_class_wire())
                    .unwrap_or(0);
                let handshake_state_before = self
                    .entries
                    .get(handle as usize)
                    .map(|record| record.entry.tcp_handshake_state_wire(protocol))
                    .unwrap_or(0);
                // #16042 / #19228: expected ack range only for pending/opening
                // pairs (see `handshake_expected_ack_range`); established
                // refreshes skip the probe.
                let ack_valid =
                    Self::handshake_ack_valid(self.handshake_expected_ack_range(key), ack);
                let origin_changed;
                {
                    let record = self
                        .entries
                        .get_mut(handle as usize)
                        .expect("handle validated above");
                    origin_changed = record.entry.origin != origin;
                    record.entry.origin = origin;
                    // #10507 A1 (Main-approved deviation from §4.5 unconditional —
                    // Option A, Stale retains its fence): a peer-to-local promotion
                    // revokes provenance only when Fresh. A Fresh Recorded Permit
                    // must not coast into local forwarding — reset to Unvalidated
                    // so the next local packet cold-judges. A Stale row already
                    // re-judges via the Stale arm; resetting Stale Recorded to
                    // Unvalidated would launder a fenced recorded authorization
                    // into the never-validated carve-out (Decline instead of
                    // fail-closed on type-armed ICMP / unidentified arrival).
                    // Preserving the Stale kind keeps the Recorded fence through
                    // the transition. Fresh behavior is bit-identical to
                    // unconditional; packet-time fencing stays authoritative.
                    if was_peer_synced
                        && !origin.is_peer_synced()
                        && record.entry.policy_revalidated_gen == live_policy_gen
                    {
                        record.entry.policy_revalidation_kind = PolicyRevalidationKind::Unvalidated;
                    }
                    // #3046: RST is sticky — once observed it keeps the entry on the
                    // short RST timeout even if a later (reordered) segment lacks RST.
                    // Set it BEFORE selecting the timeout so the expires decision below
                    // consults the sticky flag (mirrors lookup.rs). Otherwise a
                    // peer-synced entry that already had reset=true, promoted via a
                    // non-RST FIN trigger, would wrongly revert to the 30s FIN window.
                    record.entry.reset |= matches!(protocol, PROTO_TCP) && has_rst(tcp_flags);
                    // #3489: `closing` is sticky, exactly like `reset` (#3046) and
                    // `established` (#3152) and the read-path in lookup.rs. Once a FIN
                    // or RST has moved the session into the short close window, a later
                    // non-closing segment (e.g. a reordered data-ACK, flags=0x10) on
                    // the HA shared-promote path must NOT revert it to the 300s
                    // established window. A plain assignment here let that happen,
                    // leaving a FIN'd session lingering 10× too long (#3489).
                    // #16489: capture the pre-stamp closing state so the caller
                    // can seed the counter baseline only on the transition into
                    // CLOSING (mirrors the `was_closing` snapshot the lookup path
                    // uses before `stamp_tcp_close`).
                    let was_closing_update = record.entry.closing;
                    record.entry.closing |= matches!(protocol, PROTO_TCP) && is_closing(tcp_flags);
                    update_became_closing = !was_closing_update && record.entry.closing;
                    // #7342: sticky like `closing`/`reset`. The peer bit is not
                    // knowable here — this path promotes a peer-synced entry from one
                    // node's view, and the FIN-direction pair is node-local derived
                    // state that does not cross the HA wire — so a promoted half-closed
                    // session reaps on CLOSING until this node observes the other
                    // direction's FIN itself. That is the shorter window of the two by
                    // Junos default, so the failure direction is a session reaped early
                    // rather than one held past its close.
                    record.entry.fin_own |= matches!(protocol, PROTO_TCP) && has_fin(tcp_flags);
                    // #3152/#4109: TCP promotes on a genuine reverse SYN-ACK. #10889:
                    // a non-TCP app-managed session promotes on a genuine reverse
                    // packet; a forward-only refresh cannot open the long idle window.
                    // #13677: a stray reverse SYN-ACK must not re-pend a completed handshake.
                    // #14630: `closing`/`reset` were just stamped sticky above, so
                    // gating on `record.entry.closing` here also refuses completion
                    // when THIS segment is the RST/FIN (its flags already fail
                    // `!is_closing`, but the entry-state gate covers the crossing
                    // bare ACK that follows a RST stamped by an earlier segment).
                    reverse_syn_ack = !record.entry.closing
                        && ack_valid
                        && matches!(protocol, PROTO_TCP)
                        && is_syn_ack(tcp_flags)
                        && metadata.is_reverse
                        && (!record.entry.established || record.entry.handshake_pending);
                    // #13678 (D12-03): mirror lookup.rs's handshake completion: a
                    // SYN-ACK-first entry completes only on a reverse non-SYN ACK;
                    // a SYN-first entry completes only on a valid forward ACK.
                    // Retransmitted SYNs and closing ACKs leave the gate pending.
                    // #16042: a known-but-wrong ack leaves the gate pending too.
                    handshake_completed = !record.entry.closing
                        && ack_valid
                        && if record.entry.syn_ack_first {
                            matches!(protocol, PROTO_TCP)
                                && record.entry.handshake_pending
                                && metadata.is_reverse
                                && has_ack(tcp_flags)
                                && !has_syn(tcp_flags)
                                && !is_closing(tcp_flags)
                        } else {
                            matches!(protocol, PROTO_TCP)
                                && record.entry.handshake_pending
                                && !metadata.is_reverse
                                && has_ack(tcp_flags)
                                && !has_syn(tcp_flags)
                                && !is_closing(tcp_flags)
                        };
                    // #3152/#4109: TCP promotes on a genuine reverse SYN-ACK. #10889:
                    // a non-TCP app-managed session promotes on a genuine reverse
                    // packet; a forward-only refresh cannot open the long idle window.
                    non_tcp_reverse_promoted = !record.entry.closing
                        && !record.entry.established
                        && !matches!(protocol, PROTO_TCP)
                        && metadata.is_reverse
                        && metadata.inactivity_timeout_ns.is_some();
                    record.entry.established |= reverse_syn_ack || non_tcp_reverse_promoted;
                    // #13678/#6752: a reverse SYN-ACK on an OPENING entry opens the
                    // handshake gap exactly as lookup.rs does — `established` above
                    // must NOT grant the established window before the completing ACK.
                    if reverse_syn_ack && !record.entry.syn_ack_first {
                        record.entry.handshake_pending = true;
                    }
                    if handshake_completed {
                        record.entry.established = true;
                        record.entry.handshake_pending = false;
                        record.entry.syn_ack_first = false;
                    }
                    record.entry.expires_after_ns = if record.entry.closing {
                        tcp_close_window_for_entry(&record.entry, &self.timeouts)
                    } else {
                        // #3227: a real-traffic refresh re-stamps the idle window from
                        // the (possibly updated) metadata's per-app override.
                        // #3152/#10888: imported TCP handshakes remain on the opening
                        // window until the carried pending state is cleared.
                        session_timeout_ns(
                            protocol,
                            tcp_flags,
                            record.entry.established && !record.entry.handshake_pending,
                            &self.timeouts,
                            metadata.inactivity_timeout_ns,
                            opening_override_ns,
                        )
                    };
                    // wheel_tick deliberately preserved (parity with restore_entry).
                }
                // #16489: this update first moved the pair into CLOSING — seed
                // the counter baseline at the pre-close total so the FIN packet
                // and all earlier traffic do not read as post-close activity.
                if update_became_closing {
                    self.seed_closing_counters_baseline(key, decision.nat);
                }
                if origin_changed || reverse_syn_ack || handshake_completed || non_tcp_reverse_promoted {
                    self.bump_handshake_evidence_epoch();
                }
                if reverse_syn_ack || handshake_completed || non_tcp_reverse_promoted {
                    self.propagate_tcp_state_to_companion(
                        key,
                        now_ns,
                        TcpStatePropagation {
                            nat: decision.nat,
                            close: false,
                            reset: false,
                            fin: false,
                            established: reverse_syn_ack || non_tcp_reverse_promoted,
                            handshake_completed,
                        },
                    );
                    if non_tcp_reverse_promoted {
                        self.queue_non_tcp_promotion_relay(key);
                    }
                    // #15947 (H29-04): HA Update on completion/promotion, as in
                    // the lookup path — emit_session_state_update is
                    // transition-only, so a non-transition emits nothing.
                    self.emit_session_state_update(key, close_class_before, handshake_state_before);
                }
                {
                    if !metadata.is_reverse {
                        let remains_unreplied = self.entry_by_key(key).is_some_and(|entry| {
                            Self::is_pressure_shed_unreplied(key, entry, false)
                        });
                        if remains_unreplied {
                            self.pressure_shed_unreplied.insert(key.clone(), ());
                        } else {
                            self.pressure_shed_unreplied.remove(key);
                        }
                    } else if (protocol == PROTO_TCP && handshake_completed)
                        || non_tcp_reverse_promoted
                    {
                        // The pressure-shed index is keyed by the forward half even
                        // when the completing ACK or non-TCP reply updated its reverse companion.
                        self.pressure_shed_unreplied.remove(key);
                        let forward_key = reverse_session_key(key, decision.nat);
                        self.pressure_shed_unreplied.remove(&forward_key);
                    }
                }
                (
                    RefreshTail {
                        old_counted,
                        old_ingress_zone,
                        new_counted: self.session_limit_counted(key, origin, metadata.is_reverse),
                        new_ingress_zone: metadata.ingress_zone,
                    },
                    (was_peer_synced && !origin.is_peer_synced() && !metadata.is_reverse)
                        .then_some(origin),
                )
            }
            RefreshPolicy::HaTransition => {
                // #10507 A2: live policy generation for the Fresh-only reset below.
                let live_policy_gen = self.policy_revalidation_gen;
                {
                    let record = self
                        .entries
                        .get_mut(handle as usize)
                        .expect("handle validated above");
                    // Origin deliberately preserved (no store).
                    // #10507 A2 (Main-approved deviation, Option A — see A1): Fresh-only.
                    // Stale retains its Recorded fence; Fresh resets to force cold.
                    // Packet-time fencing remains authoritative if delayed/skipped.
                    if record.entry.policy_revalidated_gen == live_policy_gen {
                        record.entry.policy_revalidation_kind = PolicyRevalidationKind::Unvalidated;
                    }
                }
                (
                    RefreshTail {
                        old_counted,
                        old_ingress_zone,
                        new_counted: self.session_limit_counted(key, old_origin, metadata.is_reverse),
                        new_ingress_zone: metadata.ingress_zone,
                    },
                    None,
                )
            }
        };
        self.finish_refresh_in_place(key, handle, decision, metadata, now_ns, tail);
        // #19046: keep the handle's live-served slot synchronized across
        // in-place refreshes (including clearing a detached slot once the
        // registry empties, while skipping locks for local rows with no slot).
        let handle_idx = handle as usize;
        let has_slot = self
            .live_served_slots
            .get(handle_idx)
            .is_some_and(Option::is_some);
        let live_eligible = self.entries.get(handle_idx).is_some_and(|record| {
            record.entry.origin == SessionOrigin::SharedPromote
                || record.entry.origin.is_peer_synced()
        });
        if live_eligible || has_slot {
            self.sync_live_served_slot_for_handle(handle_idx);
        }
        // Emit open delta when promoting a peer-synced entry to local
        if let Some(origin) = promote_origin {
            // #3122/#10310: a counted peer import -> local promote is
            // COUNT-NEUTRAL because the slot was charged at import. A
            // WorkerLocalImport -> local promote was uncounted and the
            // transition bookkeeping above adds its one slot. In both cases
            // this Open-delta branch must not increment again: it only
            // announces the new local ownership to this node's peers.
            // #2465: a promote keeps the original entry's write-once
            // created_ns (the update block above does not touch it); pair it
            // with the refresh instant as last_seen. Informational on an Open
            // delta (the SESSION_CREATE frame reports no duration).
            let created_ns = self
                .entry_by_key(key)
                .map(|e| e.created_ns)
                .unwrap_or(now_ns);
            // #2501: a promote keeps the entry's accumulated counters
            // (informational on an Open delta — SESSION_CREATE reports no
            // volume — but consistent with reading created_ns off the same
            // entry).
            let counters = self
                .entry_by_key(key)
                .map(|e| e.counters)
                .unwrap_or_default();
            // #2749: a promote keeps the entry's observed ToS / TCP flags
            // (informational on an Open delta — consistent with counters).
            let (observed_tos, observed_tcp_flags) = self
                .entry_by_key(key)
                .map(|e| (e.observed_tos, e.observed_tcp_flags))
                .unwrap_or((0, 0));
            // #4915: a promote keeps the entry's stable session id (read off the
            // same entry as created_ns/counters), so the Open delta announcing
            // the new local ownership carries the id already assigned at import.
            let session_id = self.entry_by_key(key).map(|e| e.session_id).unwrap_or(0);
            // #9412/#10888: a promote re-announces the live close and
            // handshake states rather than resetting the peer to legacy defaults.
            let tcp_close_class = self.close_class_wire_for(key);
            let tcp_handshake_state = self.handshake_state_wire_for(key);
            let pptp_call_ids = self.pptp_call_ids_wire_for(key);
            let policy_generation = self
                .entry_by_key(key)
                .map(|e| e.policy_generation)
                .unwrap_or(0);
            let source_nat_static = self.source_nat_static_for(key);
            let dpi_app_id = self.dpi_app_id_for_session_id(session_id);
            self.push_delta(SessionDelta {
                provenance: crate::session::ExportProvenance::Incremental,
                tcp_close_class,
                tcp_handshake_state,
                purge_retirement: false,
                kind: SessionDeltaKind::Open,
                key: key.clone(),
                decision,
                metadata: metadata.clone(),
                origin,
                policy_generation,
                fabric_redirect_sync: false,
                created_ns,
                last_seen_ns: now_ns,
                counters,
                observed_tos,
                observed_tcp_flags,
                session_id,
                bulk_resync: false,
                is_admission: false,
                pptp_call_ids,
                source_nat_static,
                app_id: dpi_app_id,
            });
        }

        true
    }

    /// #17083: shared tail of [`Self::refresh_in_place`] — session-limit
    /// bookkeeping, secondary-index re-assert, and wheel scheduling, in
    /// the order both callers ran them (limits, re-assert, wheel; the
    /// update path's promote Open delta follows in the caller, matching
    /// its prior position after `push_to_wheel`).
    fn finish_refresh_in_place(
        &mut self,
        key: &SessionKey,
        handle: u32,
        decision: SessionDecision,
        metadata: &SessionMetadata,
        now_ns: u64,
        tail: RefreshTail,
    ) {
        let RefreshTail {
            old_counted,
            old_ingress_zone,
            new_counted,
            new_ingress_zone,
        } = tail;
        // #10310/#10985: keep zone-keyed counts balanced across in-place
        // origin and ingress-zone transitions.
        if old_counted && (!new_counted || old_ingress_zone != new_ingress_zone) {
            self.session_limit_dec(old_ingress_zone, key.src_ip, key.dst_ip);
        }
        if new_counted && (!old_counted || old_ingress_zone != new_ingress_zone) {
            self.session_limit_inc(new_ingress_zone, key.src_ip, key.dst_ip);
        }
        // Always re-assert the secondary ADDS — byte-identical to restore_entry's
        // unconditional index_forward_nat_key. For the no-reindex case this
        // re-inserts the same keys→handle (idempotent when unique, re-wins on a
        // collision); for the reindex case it installs the NEW keys after the
        // removes above.
        self.index_forward_nat_key_parts(
            key,
            handle,
            decision.nat,
            metadata.is_reverse,
            metadata.owner_rg_id,
        );
        // #965: schedule the refreshed entry. Last_seen / expires_after were
        // rewritten above; push_to_wheel is throttled and will only emit a new
        // wheel entry if the canonical tick changed.
        self.push_to_wheel(key, now_ns);
    }

    /// Rebind both halves of a retained policy session to the new rule
    /// identity selected by commit-time rematching. A LocalDelivery session
    /// can be a single LocalMiss entry; in that case it has no reverse
    /// companion to update. Policy and zone fields are not secondary-index
    /// inputs; changing the forward ingress zone also transfers its counted
    /// zone/IP pair.
    pub(crate) fn rebind_policy_pair(
        &mut self,
        key: &SessionKey,
        policy_id: u32,
        policy_counter_idx: u32,
        policy_counter: std::sync::Arc<crate::policy::PolicyRuleCounter>,
        ingress_zone: u32,
        ingress_zone_check: u32,
        egress_zone: u32,
        egress_zone_check: u32,
    ) -> bool {
        // #18562: the forward entry's policy and zone pair are rewritten in place.
        self.retire_punt_seed_row_before_rewrite(key);
        let Some(forward) = self.entry_by_key(key) else {
            return false;
        };
        if forward.metadata.is_reverse {
            return false;
        }
        let old_ingress_zone = forward.metadata.ingress_zone;
        let forward_counted = self.session_limit_counted(key, forward.origin, false);
        let single_local_delivery = forward.decision.resolution.disposition
            == crate::afxdp::ForwardingDisposition::LocalDelivery;
        let companion_key = reverse_session_key(key, forward.decision.nat);
        if companion_key != *key {
            match self.entry_by_key(&companion_key) {
                Some(companion) if companion.metadata.is_reverse => {}
                Some(_) => return false,
                None if !single_local_delivery => return false,
                None => {}
            }
        }

        // A non-NAT flow has an identical reverse key. Mutate it once; a
        // second pass would swap the zones back and leave the pair unchanged.
        let mut rebound = false;
        let policy_generation = self.forwarding_revalidation_gen.config_generation;
        if let Some(record) = self.entry_by_key_mut(key) {
            record.metadata.policy_id = policy_id;
            record.policy_generation = policy_generation;
            record.metadata.policy_counter_idx = policy_counter_idx;
            record.metadata.policy_counter = Some(policy_counter.clone());
            record.metadata.ingress_zone = ingress_zone;
            record.metadata.ingress_zone_check = ingress_zone_check;
            record.metadata.egress_zone = egress_zone;
            record.metadata.egress_zone_check = egress_zone_check;
            rebound = true;
        }
        if companion_key != *key {
            if let Some(record) = self.entry_by_key_mut(&companion_key) {
                record.metadata.policy_id = policy_id;
                record.policy_generation = policy_generation;
                record.metadata.policy_counter_idx = policy_counter_idx;
                record.metadata.policy_counter = Some(policy_counter);
                record.metadata.ingress_zone = egress_zone;
                record.metadata.ingress_zone_check = egress_zone_check;
                record.metadata.egress_zone = ingress_zone;
                record.metadata.egress_zone_check = ingress_zone_check;
                rebound = true;
            }
        }
        if rebound && forward_counted && old_ingress_zone != ingress_zone {
            self.session_limit_dec(old_ingress_zone, key.src_ip, key.dst_ip);
            self.session_limit_inc(ingress_zone, key.src_ip, key.dst_ip);
        }
        rebound
    }
    /// #13655: restamp only the zone identity of a retained pair, leaving
    /// policy identity (policy_id/policy_counter) untouched for later
    /// packet-scoped adjudication. Uses the same pair/companion validation
    /// and counted transfer as `rebind_policy_pair`. LocalDelivery rows
    /// may be single entries; their egress is the real local-interface zone,
    /// so callers pass it through unchanged.
    pub(crate) fn rebind_zones_pair(
        &mut self,
        key: &SessionKey,
        ingress_zone: u32,
        ingress_zone_check: u32,
        egress_zone: u32,
        egress_zone_check: u32,
    ) -> bool {
        // #18562: the forward entry's zone pair is rewritten in place.
        self.retire_punt_seed_row_before_rewrite(key);
        let Some(forward) = self.entry_by_key(key) else {
            return false;
        };
        if forward.metadata.is_reverse {
            return false;
        }
        let old_ingress_zone = forward.metadata.ingress_zone;
        let forward_counted = self.session_limit_counted(key, forward.origin, false);
        let single_local_delivery = forward.decision.resolution.disposition
            == crate::afxdp::ForwardingDisposition::LocalDelivery;
        let companion_key = reverse_session_key(key, forward.decision.nat);
        if companion_key != *key {
            match self.entry_by_key(&companion_key) {
                Some(companion) if companion.metadata.is_reverse => {}
                Some(_) => return false,
                None if !single_local_delivery => return false,
                None => {}
            }
        }
        let mut rebound = false;
        if let Some(record) = self.entry_by_key_mut(key) {
            record.metadata.ingress_zone = ingress_zone;
            record.metadata.ingress_zone_check = ingress_zone_check;
            record.metadata.egress_zone = egress_zone;
            record.metadata.egress_zone_check = egress_zone_check;
            rebound = true;
        }
        if companion_key != *key
            && let Some(record) = self.entry_by_key_mut(&companion_key)
        {
            record.metadata.ingress_zone = egress_zone;
            record.metadata.ingress_zone_check = egress_zone_check;
            record.metadata.egress_zone = ingress_zone;
            record.metadata.egress_zone_check = ingress_zone_check;
            rebound = true;
        }
        if rebound && forward_counted && old_ingress_zone != ingress_zone {
            self.session_limit_dec(old_ingress_zone, key.src_ip, key.dst_ip);
            self.session_limit_inc(ingress_zone, key.src_ip, key.dst_ip);
        }
        rebound
    }

    /// Return the live rebind entries after a policy rebind so mirror layers
    /// can be restamped with the same policy identity. LocalDelivery rows may
    /// legitimately have no reverse companion.
    pub(crate) fn policy_rebind_pair_entries(
        &self,
        key: &SessionKey,
    ) -> Option<Vec<PolicyRebindEntry>> {
        let forward = self.entry_by_key(key)?;
        if forward.metadata.is_reverse {
            return None;
        }
        let single_local_delivery = forward.decision.resolution.disposition
            == crate::afxdp::ForwardingDisposition::LocalDelivery;
        let companion_key = reverse_session_key(key, forward.decision.nat);
        if companion_key != *key {
            match self.entry_by_key(&companion_key) {
                Some(companion) if companion.metadata.is_reverse => {}
                Some(_) => return None,
                None if !single_local_delivery => return None,
                None => {}
            }
        }

        let mut entries = Vec::with_capacity(2);
        let mut append_entry = |candidate: &SessionKey| {
            if let Some(entry) = self.entry_by_key(candidate) {
                entries.push(PolicyRebindEntry {
                    key: candidate.clone(),
                    decision: entry.decision,
                    metadata: entry.metadata.clone(),
                    origin: entry.origin,
                    protocol: candidate.protocol,
                    tcp_flags: entry.observed_tcp_flags,
                    session_id: entry.session_id,
                    tcp_close_class: entry.tcp_close_class_wire(),
                });
            }
        };
        append_entry(key);
        if companion_key != *key {
            append_entry(&companion_key);
        }
        Some(entries)
    }

    /// Thin wrapper for local-only refresh (non-HA-activation path).
    /// Keeps the existing origin; skips peer-synced entries.
    #[cfg(test)]
    pub fn refresh_local(
        &mut self,
        key: &SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        now_ns: u64,
        tcp_flags: u8,
    ) -> bool {
        let origin = self
            .entry_by_key(key)
            .map(|e| e.origin)
            .unwrap_or(SessionOrigin::ForwardFlow);
        let protocol = key.protocol;
        self.update_session(
            SessionUpdate {
                key,
                decision,
                metadata,
                origin,
                now_ns,
                protocol,
                tcp_flags,
                    ack: None,
},
            false,
        )
    }

    /// Convenience: refresh for HA activation (always updates regardless
    /// of origin). Preserves existing origin.
    #[cfg(test)]
    pub fn refresh_for_ha_activation(
        &mut self,
        key: &SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        now_ns: u64,
        tcp_flags: u8,
    ) -> bool {
        let origin = self
            .entry_by_key(key)
            .map(|e| e.origin)
            .unwrap_or(SessionOrigin::ForwardFlow);
        let protocol = key.protocol;
        self.update_session(
            SessionUpdate {
                key,
                decision,
                metadata,
                origin,
                now_ns,
                protocol,
                tcp_flags,
                    ack: None,
},
            true,
        )
    }

    /// Refresh an existing session for an HA path transition while
    /// preserving its origin and current liveness state. Routes through
    /// `refresh_in_place` (#17083): the shared rewrite stamps the live
    /// forwarding generation, so a decision this scan just resolved
    /// against the current FIB is not re-resolved on the next hit. No
    /// collision gate and no expires_after_ns / closing rewrite,
    /// matching the prior behavior.
    pub fn refresh_for_ha_transition(
        &mut self,
        key: &SessionKey,
        decision: SessionDecision,
        metadata: SessionMetadata,
        now_ns: u64,
    ) -> bool {
        self.refresh_for_ha_transition_ref(key, decision, &metadata, now_ns)
    }

    /// Borrow-taking variant of [`Self::refresh_for_ha_transition`] (#19027),
    /// avoiding a redundant `SessionMetadata` clone (and `Arc<PolicyRuleCounter>`
    /// atomic refcount traffic) when the caller still needs `&SessionMetadata`
    /// for BPF steering-map publication.
    pub fn refresh_for_ha_transition_ref(
        &mut self,
        key: &SessionKey,
        decision: SessionDecision,
        metadata: &SessionMetadata,
        now_ns: u64,
    ) -> bool {
        self.refresh_in_place(
            key,
            decision,
            metadata,
            now_ns,
            RefreshPolicy::HaTransition,
            "refresh_for_ha_transition",
        )
    }

    /// Promote a peer-synced session to local ownership.
    /// Convenience wrapper around update_session that hides the
    /// `ha_activation` flag (always false on this path).
    #[inline]
    pub fn promote_synced_with_origin(&mut self, mut req: SessionUpdate<'_>) -> bool {
        // #13939/#17092: the Owner path replays the packet through a full
        // `Defer::None` lookup (`apply_deferred_owner_hit`) right after
        // promotion. Do not let its ACK bit complete a pending handshake before
        // that replay's close propagates to the companion. #19175: that replay
        // also runs for a row the same packet materialized from shared (the
        // materialize leaves the close out of its install and owes it to the
        // replay).
        if is_closing(req.tcp_flags) {
            req.tcp_flags = 0;
        }
        self.update_session(req, false)
    }

    /// #18792 Phase 2: convert a cluster-synced (`SyncImport`/`SyncLiveness`/
    /// `SharedMaterialize`) local row in place to `WorkerLocalImport` when a
    /// sibling worker already promoted this incarnation in `shared_sessions`
    /// (`SyncedRowIncarnation::SharedLocal`). Preserves HA Update & shared
    /// close publication eligibility without requiring eager `UpsertSynced`.
    pub(crate) fn convert_cluster_synced_to_worker_local_import(
        &mut self,
        key: &SessionKey,
    ) -> bool {
        let Some(entry) = self.entry_by_key_mut_quiet(key) else {
            return false;
        };
        if !entry.origin.is_cluster_synced_origin() {
            return false;
        }
        entry.origin = SessionOrigin::WorkerLocalImport;
        true
    }

    pub fn drain_deltas(&mut self, max: usize) -> Vec<SessionDelta> {
        let drain = max.max(1).min(self.deltas.len());
        let mut out = Vec::with_capacity(drain);
        self.last_drained_seqs.clear();
        for _ in 0..drain {
            if let Some(delta) = self.deltas.pop_front() {
                if delta.kind != SessionDeltaKind::Close {
                    self.pending_non_close_deltas =
                        self.pending_non_close_deltas.saturating_sub(1);
                }
                out.push(delta);
                let seq = self.delta_seqs.pop_front().unwrap_or(0);
                self.last_drained_seqs.push(seq);
            }
        }
        self.delta_drained = self.delta_drained.saturating_add(out.len() as u64);
        debug_assert_eq!(self.deltas.len(), self.delta_seqs.len());
        debug_assert_eq!(
            self.pending_non_close_deltas,
            self.deltas
                .iter()
                .filter(|d| d.kind != SessionDeltaKind::Close)
                .count()
        );
        out
    }

    /// #16019 fold 2: cancel a still-queued Close delta for `key` with
    /// exactly `session_id`. Pressure shedding removes the local rows
    /// and enqueues a Close; when node-level reply evidence then
    /// retains the victim, the queued Close would otherwise flush and
    /// delete shared/BPF authority plus replicate sibling deletes for
    /// a live flow. Returns true when a matching Close was removed.
    /// Only the first match is cancelled (one shed enqueues one Close
    /// per forward key); other deltas keep FIFO order.
    pub(crate) fn cancel_pending_close(&mut self, key: &SessionKey, session_id: u64) -> bool {
        let Some(pos) = self.deltas.iter().position(|delta| {
            delta.kind == SessionDeltaKind::Close
                && delta.key == *key
                && delta.session_id == session_id
        }) else {
            // #19026: the Close may have left the ring for the worker's
            // parked slot (`worker/loop_body/close_barrier.rs`), which this
            // table cannot see. Record the cancellation; the parked retry
            // applies it before retrying anything.
            if session_id != 0 {
                self.parked_close_cancellations.push((key.clone(), session_id));
            }
            return false;
        };
        self.deltas.remove(pos);
        self.delta_seqs.remove(pos);
        debug_assert_eq!(self.deltas.len(), self.delta_seqs.len());
        true
    }

    /// #19047: drop any queued Open/Update deltas in the ring for
    /// `(key, session_id)` once that incarnation's retiring Close flushes.
    /// Prevents a same-id promote Open or TCP-state Update from flushing
    /// AFTER the Close (`ha=[2,1]`). Filters `self.deltas` and
    /// `self.delta_seqs` in strict 1:1 lockstep with zero heap allocations,
    /// and short-circuits in O(1) when `pending_non_close_deltas == 0`. Never
    /// touches a replacement incarnation (`delta.session_id != session_id`)
    /// or Close deltas.
    pub(crate) fn cancel_pending_non_close_deltas(
        &mut self,
        key: &SessionKey,
        session_id: u64,
    ) -> usize {
        if session_id == 0 || self.pending_non_close_deltas == 0 {
            return 0;
        }
        debug_assert_eq!(self.deltas.len(), self.delta_seqs.len());
        let len = self.deltas.len();
        let mut removed = 0usize;
        for _ in 0..len {
            let delta = self.deltas.pop_front().expect("len matches deltas");
            let seq = self.delta_seqs.pop_front().expect("len matches delta_seqs");
            if delta.kind != SessionDeltaKind::Close
                && delta.key == *key
                && delta.session_id == session_id
            {
                removed += 1;
            } else {
                self.deltas.push_back(delta);
                self.delta_seqs.push_back(seq);
            }
        }
        if removed > 0 {
            self.pending_non_close_deltas = self.pending_non_close_deltas.saturating_sub(removed);
            self.cancelled_non_close_deltas = self
                .cancelled_non_close_deltas
                .saturating_add(removed as u64);
        }
        debug_assert_eq!(self.deltas.len(), self.delta_seqs.len());
        debug_assert_eq!(
            self.pending_non_close_deltas,
            self.deltas
                .iter()
                .filter(|d| d.kind != SessionDeltaKind::Close)
                .count()
        );
        removed
    }

    /// #19047: monotonic count of non-Close ring deltas removed by
    /// [`cancel_pending_non_close_deltas`]. Used by housekeeping's overflow
    /// flush sites so ring shrinkage from cancellations never under-counts
    /// requeued deltas or under-stamps `stamp_front_delta_seqs`.
    pub(crate) fn cancelled_non_close_deltas(&self) -> u64 {
        self.cancelled_non_close_deltas
    }

    /// #19026: cancellations `cancel_pending_close` could not apply to the
    /// ring (see there), taken by the worker's parked-Close retry.
    /// #19026: true when any parked-close cancellation records await
    /// consumption by housekeeping.
    #[inline]
    pub(crate) fn has_parked_close_cancellations(&self) -> bool {
        !self.parked_close_cancellations.is_empty()
    }

    pub(crate) fn take_parked_close_cancellations(&mut self) -> Vec<(SessionKey, u64)> {
        std::mem::take(&mut self.parked_close_cancellations)
    }

    /// #19026: whether the delta ring can take one more delta (a flush that
    /// loses its permit race requeues the Close it was handed).
    pub(crate) fn delta_ring_has_room(&self) -> bool {
        self.deltas.len() < MAX_SESSION_DELTAS
    }

    /// #19064: remaining free slots in the bounded delta ring.
    pub(crate) fn delta_ring_room(&self) -> usize {
        MAX_SESSION_DELTAS.saturating_sub(self.deltas.len())
    }

    /// #19064: sequence number of the most recently enqueued ring delta (0
    /// before any delta has ever been pushed).
    pub(crate) fn current_delta_seq(&self) -> u64 {
        self.last_delta_seq
    }

    /// #19064: snapshot of the ring's parallel sequence numbers (tests).
    #[cfg(test)]
    pub(crate) fn delta_seqs_for_test(&self) -> Vec<u64> {
        self.delta_seqs.iter().copied().collect()
    }

    /// #19064: sequence number of the oldest delta currently at the front of
    /// the ring, or `None` when the ring is empty.
    pub(crate) fn front_delta_seq(&self) -> Option<u64> {
        self.delta_seqs.front().copied()
    }

    /// #19064: discard saved drain sequence numbers before flushing non-ring
    /// deltas (overflow chunks or parked retries) that might requeue into the
    /// ring on a lost permit race.
    pub(crate) fn clear_last_drained_seqs(&mut self) {
        self.last_drained_seqs.clear();
    }

    /// #19064: split off the trailing sequence numbers `[prefix_len..]` from
    /// the most recent `drain_deltas` batch so a partial flush of `[..prefix_len]`
    /// sees only its own sequence numbers if it requeues.
    pub(crate) fn split_last_drained_seqs(&mut self, prefix_len: usize) -> Vec<u64> {
        if prefix_len <= self.last_drained_seqs.len() {
            self.last_drained_seqs.split_off(prefix_len)
        } else {
            Vec::new()
        }
    }

    /// #19064: stamp the first `count` ring entries with `seq` (used to mark
    /// a requeued overflow chunk with `0` so the remaining overflow suffix
    /// stays behind it).
    pub(crate) fn stamp_front_delta_seqs(&mut self, count: usize, seq: u64) {
        for slot in self.delta_seqs.iter_mut().take(count) {
            *slot = seq;
        }
    }

    /// Requeue drained deltas at the front when a tuple gate could not be
    /// acquired for their binding-queue cleanup. Reversing the retained prefix
    /// preserves its original FIFO order when pushing each item to the front.
    ///
    /// Returns true only when every delta was requeued. On ring overflow,
    /// the unretained suffix is counted in `delta_drops` and latches
    /// `delta_loss_pending` (as in `push_delta`); the false return lets
    /// callers that own an out-of-sync signal (e.g. `flush_session_deltas`)
    /// raise it immediately instead of claiming a dropped suffix was
    /// preserved (#13767).
    pub(crate) fn requeue_deltas_front(&mut self, deltas: &[SessionDelta]) -> bool {
        let retained = deltas.len().min(MAX_SESSION_DELTAS.saturating_sub(self.deltas.len()));
        let dropped = deltas.len() - retained;
        if dropped > 0 {
            self.delta_drops = self.delta_drops.saturating_add(dropped as u64);
            self.note_fresh_delta_loss();
        }
        let exact_tail = self.last_drained_seqs.len() >= deltas.len();
        let tail_start = self.last_drained_seqs.len().saturating_sub(deltas.len());
        let fallback_seq = self.delta_seqs.front().copied().unwrap_or(0);
        for (i, delta) in deltas[..retained].iter().enumerate().rev() {
            if delta.kind != SessionDeltaKind::Close {
                self.pending_non_close_deltas = self.pending_non_close_deltas.saturating_add(1);
            }
            self.deltas.push_front(delta.clone());
            let seq = if exact_tail {
                self.last_drained_seqs[tail_start + i]
            } else {
                fallback_seq
            };
            self.delta_seqs.push_front(seq);
        }
        if exact_tail {
            self.last_drained_seqs.truncate(tail_start);
        } else {
            self.last_drained_seqs.clear();
        }
        debug_assert_eq!(self.deltas.len(), self.delta_seqs.len());
        debug_assert_eq!(
            self.pending_non_close_deltas,
            self.deltas
                .iter()
                .filter(|d| d.kind != SessionDeltaKind::Close)
                .count()
        );
        dropped == 0
    }

    /// #19064: requeue `deltas` at the front using their exact saved `seqs`
    /// from [`split_last_drained_seqs`]. Leaves `last_drained_seqs` intact so
    /// a caller that requeues the unhandled suffix BEFORE flushing the handled
    /// prefix retains `[..handled]` in `last_drained_seqs` in case the prefix
    /// flush loses a tuple-permit race and calls [`requeue_deltas_front`].
    pub(crate) fn requeue_deltas_front_with_seqs(
        &mut self,
        deltas: &[SessionDelta],
        seqs: &[u64],
    ) -> bool {
        let retained = deltas.len().min(MAX_SESSION_DELTAS.saturating_sub(self.deltas.len()));
        let dropped = deltas.len() - retained;
        if dropped > 0 {
            self.delta_drops = self.delta_drops.saturating_add(dropped as u64);
            self.note_fresh_delta_loss();
        }
        let fallback_seq = self.delta_seqs.front().copied().unwrap_or(0);
        for (i, delta) in deltas[..retained].iter().enumerate().rev() {
            if delta.kind != SessionDeltaKind::Close {
                self.pending_non_close_deltas = self.pending_non_close_deltas.saturating_add(1);
            }
            self.deltas.push_front(delta.clone());
            let seq = seqs.get(i).copied().unwrap_or(fallback_seq);
            self.delta_seqs.push_front(seq);
        }
        debug_assert_eq!(self.deltas.len(), self.delta_seqs.len());
        debug_assert_eq!(
            self.pending_non_close_deltas,
            self.deltas
                .iter()
                .filter(|d| d.kind != SessionDeltaKind::Close)
                .count()
        );
        dropped == 0
    }
    /// #9856 / #19223 / #19224: drain tombstones harvested by terminal removals
    /// for an active owner-RG export in O(1) per entry via `VecDeque::pop_front`.
    /// Entries outside this window are popped and discarded in O(1) as the
    /// front reaches them.
    ///
    /// The callback returns false when the dedicated export buffer is full or
    /// the per-tick slice budget is spent. Returning false stops immediately in
    /// O(1) without scanning or shifting the remaining queue, preserving exact
    /// FIFO order for the next tick's slice.
    pub(crate) fn take_tombstones_for_export(
        &mut self,
        kick_epoch: u64,
        owner_rgs: &[i32],
        mut f: impl FnMut(&ExpiredSession) -> bool,
    ) -> bool {
        while let Some(tombstone) = self.tombstone_log.front() {
            if tombstone.install_epoch <= kick_epoch
                && owner_rgs.contains(&tombstone.metadata.owner_rg_id)
            {
                if !f(tombstone) {
                    return false;
                }
            }
            self.tombstone_log.pop_front();
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn tombstone_log_len(&self) -> usize {
        self.tombstone_log.len()
    }
    /// Discard tombstones collected before a fresh export kick. A tombstone
    /// predating the kick has no matching open in that export window; retaining
    /// it could close a reused key on the peer. This also bounds idle retention:
    /// terminal removals are harvested only between the kick and its terminal
    /// page.
    pub(crate) fn discard_tombstones_for_export(&mut self) {
        self.tombstone_log.clear();
        self.tombstone_drops = 0;
    }
    /// Transfer tombstone-log overflow into the active export's drop metric.
    pub(crate) fn take_tombstone_drops_for_export(&mut self) -> u64 {
        let drops = self.tombstone_drops;
        self.tombstone_drops = 0;
        drops
    }
    pub fn has_pending_deltas(&self) -> bool {
        !self.deltas.is_empty()
    }

    /// #19026: queued delta count. The worker's close-drain loop compares it
    /// across one drain+flush pass: a pass that requeued everything it drained
    /// made no progress, so the loop must yield instead of spinning on a tuple
    /// permit it cannot take.
    pub(crate) fn pending_delta_count(&self) -> usize {
        self.deltas.len()
    }

    /// #19026: the oldest queued delta (the one a blocked close drain retries
    /// first).
    pub(crate) fn front_pending_delta(&self) -> Option<&SessionDelta> {
        self.deltas.front()
    }

    /// #19026 (F1): take the ring's head out of FIFO order — the worker parks
    /// a Close whose tuple permit stayed busy past the park bound so the
    /// deltas behind it can flow.
    pub(crate) fn pop_front_delta(&mut self) -> Option<SessionDelta> {
        let out = self.deltas.pop_front();
        if let Some(ref delta) = out {
            if delta.kind != SessionDeltaKind::Close {
                self.pending_non_close_deltas = self.pending_non_close_deltas.saturating_sub(1);
            }
            self.delta_seqs.pop_front();
        }
        debug_assert_eq!(self.deltas.len(), self.delta_seqs.len());
        debug_assert_eq!(
            self.pending_non_close_deltas,
            self.deltas
                .iter()
                .filter(|d| d.kind != SessionDeltaKind::Close)
                .count()
        );
        out
    }

    /// #19026 (R13 F3) cell seam: deltas ever drained from the ring.
    #[cfg(test)]
    pub(crate) fn delta_drained_for_test(&self) -> u64 {
        self.delta_drained
    }

    /// #19026: deltas ever drained from the ring (the close barrier's
    /// per-pass parking budget measures re-drains with it).
    pub(crate) fn delta_drained_total(&self) -> u64 {
        self.delta_drained
    }

    /// #19026 (F2/F3): see the `close_head_blocked` field.
    pub(crate) fn close_head_blocked(&self) -> bool {
        self.close_head_blocked
    }

    /// #19026 (F2/F3): see the `close_head_blocked` field.
    pub(crate) fn set_close_head_blocked(&mut self, blocked: bool) {
        self.close_head_blocked = blocked;
    }

    /// #2442: read-and-clear the loss-of-sync latch. Returns true iff
    /// `push_delta` dropped at least one delta since the last call — i.e. the
    /// incremental session-sync stream went lossy and the downstream consumer's
    /// view may have silently diverged from the table truth. The worker loop
    /// calls this once per drain cycle; a true result drives a full owner-RG
    /// export so the peer re-derives the session view from a complete snapshot.
    ///
    /// DEBOUNCE: the latch is a single bool cleared here, so a burst dropping N
    /// deltas before this read raises exactly one resync (one episode → one
    /// trigger). A fresh drop AFTER the clear re-arms it for the next episode.
    #[inline]
    pub fn take_delta_loss(&mut self) -> bool {
        let lossy = self.delta_loss_pending;
        self.delta_loss_pending = false;
        lossy
    }

    /// #2874: latch loss-of-sync from OUTSIDE `push_delta` — specifically when
    /// the EVENT-STREAM producer (`flush_session_deltas`) could not queue a
    /// session open/close delta losslessly (the shared event-stream channel was
    /// wedged or the peer disconnected). Like the #2442 in-ring overflow path
    /// this forces the worker loop's `take_delta_loss` resync to re-export the
    /// full owner-RG snapshot, so the peer re-derives a complete session view
    /// instead of silently missing the dropped open/close. Single bool, so a
    /// burst raises exactly one resync (debounced by `take_delta_loss`).
    #[inline]
    pub fn set_delta_loss(&mut self) {
        self.note_fresh_delta_loss();
    }

    /// #19063 (R21 F1 on 28b7bf2ebf): re-arm an owed resync whose drain-first
    /// could not complete because a Close in the ring is blocked on its tuple
    /// permit (`drain_and_flush_all_impl` returned false; the caller starts its
    /// sticky cleanup flag false). BLOCKING itself loses no delta: the
    /// blocked Close and the suffix behind it are back in the ring in order.
    /// A SEPARATE loss in the same drain clears the resume point on its own
    /// path: a handled-prefix Open that fails its stream enqueue goes through
    /// `flush_session_deltas_loop` -> `set_delta_loss`, and a requeue overflow
    /// through `note_fresh_delta_loss`. This method never restores a cleared
    /// slot, so only the latch is re-armed. Both the episode-scoped #18780
    /// resume slot and the stream-scoped #19048 probe-first horizon survive.
    /// Before, `set_delta_loss` treated the blocked drain as a fresh episode
    /// and dropped the slot, so the next owed retry re-exported from slot 0
    /// and waited a full budget against a consumer that was still stalled.
    #[inline]
    pub fn rearm_loss_resync_after_blocked_drain(&mut self) {
        self.delta_loss_pending = true;
    }

    /// #18780/#19048: a FRESH loss episode — a delta the peer never saw, from
    /// any source but this resync's own refusal. The peer's view may now be
    /// wrong anywhere, including rows an interrupted export already delivered,
    /// so the episode-scoped resume point is dropped and the next resync is a
    /// full export from slot 0. The stream-scoped probe-first horizon
    /// (`loss_resync_probe_until_ns`) is deliberately NOT cleared here: the
    /// stream's stall state, not the episode, decides whether a zero-wait
    /// probe should run first.
    #[inline]
    fn note_fresh_delta_loss(&mut self) {
        self.delta_loss_pending = true;
        self.loss_resync_resume_slot = None;
    }

    /// #18780: a LossResync bulk push timed out on a CONNECTED event stream —
    /// the consumer stalled mid-export. The rest of this cycle's bulk sends
    /// skip the stream (one budget per kind per cycle), and a stall that ends
    /// without a reconnect triggers no FullResync, so the resync must stay
    /// OWED: re-arm the latch for the next iteration and tell the running
    /// export to stop (`take_resync_export_refused`) instead of routing the
    /// rest of the owned set into the bounded RPC fallback, whose bulk
    /// overflow drops without arming (#8593). Only a push that waited its WHOLE
    /// budget comes here, so this re-arms at most once per budget. An
    /// immediate failure (a DISCONNECTED stream) does not: reconnect runs a
    /// FullResync, and re-arming per pass would be the #14646 outage storm.
    ///
    /// Progress is DURABLE (review cycle 3): when the refusal happens inside a
    /// running export, the refused row's own slab slot becomes the resume
    /// point, so the owed retry continues from the first row that was not
    /// delivered instead of from slot 0 (a consumer whose stalls recur within
    /// one export window would otherwise refuse the same prefix forever). The
    /// retry re-walks LIVE rows from that slot, so a row removed or replaced
    /// meanwhile is exported as the table holds it, never from a stale copy.
    /// Rows before the slot were delivered after the episode began. A later
    /// change to one of them that EMITS A DELTA is covered: the delta is
    /// either streamed, or its failure is a fresh loss episode that resets
    /// the resume point (`note_fresh_delta_loss`). RG ownership flips
    /// (`activate_owner_rgs`, `demote_owner_rg`) also clear the resume point
    /// (#19048) so rows below the slot that become export candidates during
    /// the owed window are exported on the next retry. Other in-place rewrites
    /// that emit no delta (forwarding revalidation, policy rebinding) do not
    /// reset it and wait for the next full export.
    pub fn owe_resync_after_refused_export(&mut self, refused: &SessionKey) {
        self.delta_loss_pending = true;
        self.resync_export_refused = true;
        self.loss_resync_resume_slot = if self.loss_resync_exporting {
            self.slot_of_key(refused)
        } else {
            None
        };
    }

    /// #18780: the slab slot of `key`'s own record, if it is live.
    fn slot_of_key(&self, key: &SessionKey) -> Option<usize> {
        let slot = *self.key_to_handle.get(key)? as usize;
        self.entries
            .get(slot)
            .is_some_and(|record| record.key == *key)
            .then_some(slot)
    }

    /// #18780/#19048: start a LossResync export at `now_ns`. Returns
    /// `(resume_slot, probe_first)`:
    /// - `resume_slot` is episode-scoped: the slot recorded by an earlier
    ///   refused export of this episode, or `None` for a full export from
    ///   slot 0 (fresh loss episode or RG activate/demote).
    /// - `probe_first` is `true` for any owed continuation
    ///   (`resume_slot.is_some()`, preserving #18780 cycle 3 / #19063 even if
    ///   delayed past `loss_resync_probe_until_ns` by `CommandExport`, a held
    ///   close-permit barrier, or a slow multi-chunk walk) OR for any export
    ///   starting within `loss_resync_probe_until_ns` of a prior connected
    ///   refusal. Once `now_ns` passes the horizon, the expired deadline is
    ///   cleared so fresh episodes (`resume_slot == None`) return `false`.
    pub fn begin_loss_resync_export(&mut self, now_ns: u64) -> (Option<usize>, bool) {
        self.loss_resync_exporting = true;
        self.resync_export_refused = false;
        self.loss_resync_probe = false;
        let within_horizon = match self.loss_resync_probe_until_ns {
            Some(until_ns) if now_ns <= until_ns => true,
            Some(_) => {
                self.loss_resync_probe_until_ns = None;
                self.incremental_lossless_not_before_ns = 0;
                self.incremental_probe_ok_streak = 0;
                false
            }
            None => false,
        };
        let resume = self.loss_resync_resume_slot.take();
        let probe_first = resume.is_some() || within_horizon;
        (resume, probe_first)
    }

    /// #18780: the LossResync export ended (completed, refused or interrupted).
    pub fn end_loss_resync_export(&mut self) {
        self.loss_resync_exporting = false;
        self.loss_resync_probe = false;
    }

    /// #18780/#19048: the next bulk push is a PROBE: `flush_session_deltas`
    /// sends it with a zero wait, so a still-stalled consumer costs the worker
    /// no budget (R8 H1 / R7 R1, review cycle 3; #19048 across fresh episodes).
    pub fn arm_loss_resync_probe(&mut self) {
        self.loss_resync_probe = true;
    }

    /// #18780: read-and-clear the probe flag (one push).
    pub fn take_loss_resync_probe(&mut self) -> bool {
        std::mem::take(&mut self.loss_resync_probe)
    }

    /// #19048/#19225: arm or refresh the stream-scoped probe-first horizon
    /// after a connected lossless refusal. Both LossResync exports and
    /// incremental delta flushes starting at or before `until_ns` probe at zero
    /// wait instead of spending a full `WORKER_LOSSLESS_QUEUE_BUDGET`.
    pub fn arm_loss_resync_probe_horizon(&mut self, until_ns: u64) {
        self.loss_resync_probe_until_ns = Some(
            self.loss_resync_probe_until_ns
                .map_or(until_ns, |prev| prev.max(until_ns)),
        );
        self.incremental_probe_ok_streak = 0;
    }

    /// #19048/#19225: clear the stream-scoped probe-first horizon and retry
    /// deferrals after a LossResync export completes cleanly without refusal,
    /// after sustained incremental probe recovery, or when the stream
    /// disconnects. Leaves `loss_resync_resume_slot` untouched so any owed
    /// `LossResync` continuation still probes first (#18780/#19048).
    pub fn clear_loss_resync_probe_horizon(&mut self) {
        self.loss_resync_probe_until_ns = None;
        self.loss_resync_not_before_ns = 0;
        self.incremental_lossless_not_before_ns = 0;
        self.incremental_probe_ok_streak = 0;
    }

    /// #19225 (R1 Seat 1): record a successful incremental `ProbeZeroWait`
    /// push. Once `INCREMENTAL_PROBE_RECOVERY_STREAK` consecutive probes
    /// succeed without a refusal, clear the stream-scoped stall horizon to
    /// restore `NormalWait` even when `LossResync` has 0 owned rows or is
    /// deferred by `CommandExport`.
    #[inline]
    pub fn note_incremental_probe_success(&mut self) {
        if self.loss_resync_probe_until_ns.is_none() {
            return;
        }
        let next = self.incremental_probe_ok_streak.saturating_add(1);
        if next >= INCREMENTAL_PROBE_RECOVERY_STREAK {
            self.clear_loss_resync_probe_horizon();
        } else {
            self.incremental_probe_ok_streak = next;
        }
    }

    /// #18780: defer the owed retry of a refused export until `not_before_ns`,
    /// so a stalled consumer is probed at a bounded rate, not per iteration.
    pub fn defer_loss_resync_until(&mut self, not_before_ns: u64) {
        self.loss_resync_not_before_ns = not_before_ns;
    }

    /// #19225: defer the next incremental zero-wait probe until `not_before_ns`
    /// while the stream-scoped stall horizon is active.
    #[inline]
    pub fn defer_incremental_lossless_until(&mut self, not_before_ns: u64) {
        self.incremental_lossless_not_before_ns =
            self.incremental_lossless_not_before_ns.max(not_before_ns);
    }

    /// #19225: classify how an incremental (non-bulk) lossless delta push
    /// should run at `now_ns`. Healthy fast path is a single `None` check on
    /// `loss_resync_probe_until_ns` (zero locks, zero atomics, zero syscalls).
    #[inline]
    pub fn incremental_lossless_mode(&mut self, now_ns: u64) -> IncrementalLosslessMode {
        match self.loss_resync_probe_until_ns {
            Some(until_ns) if now_ns <= until_ns => {
                if now_ns < self.incremental_lossless_not_before_ns {
                    IncrementalLosslessMode::SkipDeferred
                } else {
                    IncrementalLosslessMode::ProbeZeroWait
                }
            }
            Some(_) => {
                self.loss_resync_probe_until_ns = None;
                self.incremental_lossless_not_before_ns = 0;
                self.incremental_probe_ok_streak = 0;
                IncrementalLosslessMode::NormalWait
            }
            None => IncrementalLosslessMode::NormalWait,
        }
    }

    /// #19225: record a connected-stream incremental lossless timeout (either
    /// the initial `WORKER_LOSSLESS_QUEUE_BUDGET` wait or a refused zero-wait
    /// probe). Arms/refreshes the shared stream-scoped probe horizon and paces
    /// the next incremental probe by `retry_interval_ns` so subsequent worker
    /// iterations do not re-arm the 1 s wait or spin on `producer_seq_lock`.
    #[inline]
    pub fn note_connected_incremental_lossless_timeout(
        &mut self,
        now_ns: u64,
        retry_interval_ns: u64,
        probe_horizon_ns: u64,
    ) {
        self.arm_loss_resync_probe_horizon(now_ns.saturating_add(probe_horizon_ns));
        self.defer_incremental_lossless_until(now_ns.saturating_add(retry_interval_ns));
    }

    /// #19225: rate-limit incremental lossless-failure stderr warnings per
    /// worker so sustained consumer stalls or disconnects log on first entry
    /// and at most once per `min_interval_ns` thereafter instead of issuing a
    /// blocking `write(2)` on stderr every probe tick.
    #[inline]
    pub fn take_lossless_warn_if_due(&mut self, now_ns: u64, min_interval_ns: u64) -> Option<u64> {
        match self.last_lossless_warn_ns {
            Some(last) if now_ns.saturating_sub(last) < min_interval_ns => {
                self.suppressed_lossless_warns = self.suppressed_lossless_warns.saturating_add(1);
                None
            }
            _ => {
                self.last_lossless_warn_ns = Some(now_ns);
                Some(std::mem::take(&mut self.suppressed_lossless_warns))
            }
        }
    }

    /// #18780: whether a LossResync may run at `now_ns`.
    pub fn loss_resync_ready(&self, now_ns: u64) -> bool {
        now_ns >= self.loss_resync_not_before_ns
    }

    /// #18780: read-and-clear the "export refused" flag set by
    /// `owe_resync_after_refused_export`. The resync export checks it between
    /// chunks and stops; the loss latch it set stays armed.
    #[inline]
    pub fn take_resync_export_refused(&mut self) -> bool {
        std::mem::take(&mut self.resync_export_refused)
    }

    /// #19045: whether the currently running LossResync export has already
    /// been refused by a connected stream and therefore has an owed retry
    /// armed from the refused row's slab slot. Used by `flush_session_deltas`
    /// to avoid mirroring superseded bulk Opens into the seq-0 RPC fallback.
    #[inline]
    pub fn is_resync_export_refused(&self) -> bool {
        self.resync_export_refused
    }

    /// #18780: peek the loss-of-sync latch without clearing it.
    #[inline]
    pub fn delta_loss_pending(&self) -> bool {
        self.delta_loss_pending
    }

    /// #19063 (R21 F1): the #18780 resume slot an owed retry will start from
    /// (tests).
    #[cfg(test)]
    pub fn loss_resync_resume_slot_for_test(&self) -> Option<usize> {
        self.loss_resync_resume_slot
    }

    /// #2442: cumulative count of deltas dropped on ring overflow. Surfaced for
    /// health/status telemetry so operators can see the loss-of-sync episodes
    /// (each one forces a resync). Test/diagnostic accessor.
    pub fn delta_drops(&self) -> u64 {
        self.delta_drops
    }

    #[inline]
    pub(super) fn push_delta_entry(&mut self, delta: SessionDelta) {
        if delta.kind != SessionDeltaKind::Close {
            self.pending_non_close_deltas = self.pending_non_close_deltas.saturating_add(1);
        }
        self.last_delta_seq = self.last_delta_seq.saturating_add(1);
        self.deltas.push_back(delta);
        self.delta_seqs.push_back(self.last_delta_seq);
        debug_assert_eq!(self.deltas.len(), self.delta_seqs.len());
    }

    fn push_delta(&mut self, delta: SessionDelta) {
        if self.deltas.len() >= MAX_SESSION_DELTAS {
            self.delta_drops = self.delta_drops.saturating_add(1);
            // #2442: a dropped delta is a HA-relevant open/close event the
            // downstream session-sync consumer will never observe — the
            // incremental stream is now lossy. Latch loss-of-sync so the
            // worker loop forces a full owner-RG export (table-truth rescan).
            // Single bool: a burst that overflows repeatedly before the worker
            // reads it raises exactly one resync (see `take_delta_loss`). Hot
            // path: a plain branch + bool store, no allocation, no syscall.
            // #18780: a fresh episode, so the next resync is a full export.
            self.note_fresh_delta_loss();
            return;
        }
        self.push_delta_entry(delta);
    }

    /// #964 Step 1: centralized session removal. Eager-cleanup
    /// invariant — every handle-valued internal index MUST be
    /// cleaned BEFORE the slab slot is returned to the free list.
    /// All session removal goes through this helper.
    ///
    /// #9856: `kind` gates export-tombstone harvest. Only `Terminal`
    /// (the session is really gone) logs a tombstone, and only when
    /// the removed entry satisfies the STATIC part of the owner-RG export
    /// predicate (forward, locally-held, non-seed, non-worker-replica,
    /// non-TUN-origin, and disposition in {ForwardCandidate, FabricRedirect,
    /// NoRoute, MissingNeighbor}); the window parts
    /// push time by the worker loop via
    /// `ExpiredSession::in_export_window`.
    fn remove_entry(&mut self, key: &SessionKey, kind: RemovalKind) -> Option<SessionEntry> {
        let retire_sibling_counters = matches!(kind, RemovalKind::Replace | RemovalKind::Transfer);
        self.remove_entry_with_counter_disposition(key, kind, retire_sibling_counters)
    }

    fn remove_entry_with_counter_disposition(
        &mut self,
        key: &SessionKey,
        kind: RemovalKind,
        retire_sibling_counters: bool,
    ) -> Option<SessionEntry> {
        self.remove_entry_with_handle_and_counter_disposition(key, kind, retire_sibling_counters)
            .map(|(_, entry)| entry)
    }

    fn remove_entry_with_handle_and_counter_disposition(
        &mut self,
        key: &SessionKey,
        kind: RemovalKind,
        retire_sibling_counters: bool,
    ) -> Option<(usize, SessionEntry)> {
        self.leak_incarnations.remove(key);
        // #16223: node-served evidence dies with its forward session so
        // a reincarnated tuple cannot inherit a promoted stamp. Quiet
        // probe: removal of a never-installed key is routine (install
        // replacement) and must not count as a #7919 lookup miss.
        if !self
            .entry_by_key_quiet(key)
            .is_some_and(|e| e.metadata.is_reverse)
        {
            self.node_served_stamps.remove(key);
            self.ct_slice_emit_marks.remove(key);
            self.promote_fence_holds.remove(key);
        }
        // The pressure-shed index contains only forward opening entries.
        // Remove by key here so every terminal and replacement path keeps it
        // paired with the authoritative session record.
        self.pressure_shed_unreplied.remove(key);
        let handle = self.key_to_handle.remove(key)?;
        // Read the record (still in slab) to learn what to clean.
        // `.get` not `.remove` — we'll remove from slab last.
        // Fallible: a stale key_to_handle pointing at a freed slot
        // returns None and we restore the mapping. Should never
        // fire under correct cleanup; release-mode safety net
        // (Copilot review — was `.expect()` which panicked).
        let Some(record) = self.entries.get(handle as usize) else {
            debug_assert!(
                false,
                "remove_entry: key_to_handle had stale handle {} for {:?}",
                handle, key
            );
            // Restore the primary-index mapping so a failed remove
            // doesn't mutate len() / leave the table inconsistent
            // (Codex round-3 finding).
            self.key_to_handle.insert(key.clone(), handle);
            return None;
        };
        // PRIMARY-KEY GUARD: defend against a stale key_to_handle
        // pointing at a reused slab slot for a different session.
        // Should never fire under correct cleanup; release-mode
        // safety net (returns None instead of corrupting another
        // session's indices).
        if record.key != *key {
            debug_assert!(false, "remove_entry: stale key_to_handle for {:?}", key);
            self.key_to_handle.insert(key.clone(), handle);
            return None;
        }
        let decision = record.entry.decision;
        let bare_tuple = record.key.bare_tuple();
        let metadata = record.entry.metadata.clone();
        // #2134/#10985: snapshot the counted-class inputs and ingress zone
        // before the borrow ends. This is the sole removal sink — expire,
        // explicit delete (clear / RST / fabric-cancel / promote-purge),
        // and take_synced_local all funnel through here, so the matching
        // zone/IP decrement cannot be forgotten by a future delete site.
        let removed_origin = record.entry.origin;
        let removed_is_reverse = metadata.is_reverse;
        let removed_session_id = record.entry.session_id;
        // Borrow on `record` ends here; subsequent calls take
        // &mut self (cleanup helpers) without conflict.
        let _ = record;
        self.clear_progress_refused_epoch(handle as usize);
        // Clean every handle-valued internal index. The bare-tuple bucket
        // removes this exact handle; the remaining removals are value-guarded
        // so a stale handle cannot erase a reused slot's index entry.
        self.remove_bare_tuple_handle(bare_tuple, handle);
        self.remove_forward_nat_index(key, handle, decision, &metadata);
        remove_owner_rg_index_entry(&mut self.owner_rg_sessions, metadata.owner_rg_id, handle);
        // Mandatory debug assertion: NO handle-valued index still
        // points at the freed handle. Catches eager-cleanup
        // invariant violations before slab slot reuse.
        debug_assert!(
            self.no_index_points_at(handle),
            "remove_entry leaked handle {} in a secondary index",
            handle
        );
        // #18562: every removal (expire, delete, replace, take_synced_local)
        // retires this incarnation's punt-seed directory row.
        if removed_origin == SessionOrigin::FabricPuntSeed {
            self.punt_seeds
                .retire(key, self.punt_seed_table_token, removed_session_id);
        }
        // Only AFTER all indices are clean, return slot to slab.
        self.clear_live_served_slot(handle as usize);
        // #19318: retire or detach any attached sibling counter slot BEFORE
        // returning its backing page slot to this worker's free-list. Only
        // reverse or peer-synced rows ever fold into `retired` — a forward
        // `SharedPromote` row always detaches (never folds into `retired` on
        // `Replace`/`Transfer` or `Terminal`, preventing failback double-count
        // and standby retired-slot leaks).
        let fold_into_retired =
            retire_sibling_counters && (removed_is_reverse || removed_origin.is_peer_synced());
        self.clear_sibling_counter_slot_for_handle(handle as usize, fold_into_retired);
        // #19583: reclaim worker-local DPI slot, app_id, and CoS override on removal.
        self.dpi.remove_session(removed_session_id);
        if !self.dpi_app_ids.is_empty() {
            self.dpi_app_ids.remove(&removed_session_id);
        }
        if !self.dpi_cos_overrides.is_empty() {
            self.dpi_cos_overrides.remove(&removed_session_id);
        }
        if !self.fwd_group_decisions.is_empty() {
            self.fwd_group_decisions.remove(&removed_session_id);
        }
        let record = self.entries.remove(handle as usize);
        // #2134/#3122/#10310/#10985: decrement the matching zone/IP count
        // for a removed counted session (success path ONLY — the two early
        // `None` guards above RESTORE the mapping and do not decrement). The
        // shared counted-class predicate charges true HA peer imports, but
        // not a WorkerLocalImport replica, balancing the matching create or
        // promotion transition exactly.
        if self.session_limit_counted(key, removed_origin, removed_is_reverse) {
            self.session_limit_dec(metadata.ingress_zone, key.src_ip, key.dst_ip);
        }
        // #9856: harvest an export tombstone for genuine terminal
        // removals of export-visible entries. A session deleted after
        // the kick but before the cursor reaches it would otherwise
        // leave the peer holding a zombie open; the tombstone is the
        // export-window repair (the incremental Close stays the
        // backstop). `Replace`/`Transfer` log nothing: the key lives
        // on and a close for the evicted incarnation would race the
        // replacement's open with no inter-channel ordering.
        // `record` is an owned local past the slab remove, so this
        // borrow is disjoint from the `&mut self` push below.
        let entry = &record.entry;
        if kind == RemovalKind::Terminal {
            if !entry.metadata.is_reverse
                && !self.demoted_owner_rgs.contains(&entry.metadata.owner_rg_id)
                && entry.origin != SessionOrigin::WorkerLocalImport
                && !entry.origin.is_transient_local_seed()
                && !entry.origin.is_local_tun_origin()
                && matches!(
                    entry.decision.resolution.disposition,
                    ForwardingDisposition::ForwardCandidate
                        | ForwardingDisposition::FabricRedirect
                        | ForwardingDisposition::NoRoute
                        | ForwardingDisposition::MissingNeighbor
                )
            {
                if self.tombstone_log.len() >= MAX_TOMBSTONES_FOR_EXPORT {
                    self.tombstone_drops = self.tombstone_drops.saturating_add(1);
                } else {
                    self.tombstone_log.push_back(ExpiredSession {
                        key: key.clone(),
                        decision: entry.decision,
                        metadata: entry.metadata.clone(),
                        persistent_lease_hold: entry.persistent_lease_hold,
                        origin: entry.origin,
                        session_id: entry.session_id,
                        close_class: entry.tcp_close_class_wire(),
                        install_epoch: entry.install_epoch,
                        overflow_close: None,
                    });
                }
            }
        }
        Some((handle as usize, record.entry))
    }

    /// #19583: look up finalized L7 DPI `app_id` by `session_id` (0 when absent).
    #[inline]
    pub(crate) fn dpi_app_id_for_session_id(&self, session_id: u64) -> u16 {
        if self.dpi_app_ids.is_empty() || session_id == 0 {
            return 0;
        }
        self.dpi_app_ids.get(&session_id).copied().unwrap_or(0)
    }

    /// #19648/#19645: read the pinned forwarding-group `FwdDecision` (`u16`) for
    /// a session key (0 = undecided/none). Fast-pathed by `is_empty()`.
    #[inline]
    pub(crate) fn fwd_group_decision_for(&self, key: &SessionKey) -> u16 {
        if self.fwd_group_decisions.is_empty() {
            return 0;
        }
        self.entry_by_key(key)
            .and_then(|e| self.fwd_group_decisions.get(&e.session_id).copied())
            .unwrap_or(0)
    }

    /// #19648/#19645: record or clear the pinned forwarding-group `FwdDecision`
    /// (`u16`) for a session key.
    #[inline]
    pub(crate) fn set_fwd_group_decision(&mut self, key: &SessionKey, dec: u16) {
        if dec == 0 && self.fwd_group_decisions.is_empty() {
            return;
        }
        let Some(session_id) = self.entry_by_key(key).map(|e| e.session_id) else {
            return;
        };
        if session_id == 0 {
            return;
        }
        if dec == 0 {
            self.fwd_group_decisions.remove(&session_id);
        } else {
            self.fwd_group_decisions.insert(session_id, dec);
        }
    }

    /// #19583: read authoritative per-session DPI state `(app_id, finalized, pending_appid)`.
    /// Forward and reverse companions share `session_id` and `dpi_app_ids` only holds
    /// finalized nonzero IDs (fast-pathed by `dpi_app_ids.is_empty()`), so reverse-direction
    /// input filters immediately see `dpi_app_id` after forward-packet finalization.
    #[inline]
    pub(crate) fn dpi_state_for(&self, key: &SessionKey) -> (u16, bool, bool) {
        self.entry_by_key(key)
            .map(|e| {
                let app_id = self.dpi_app_id_for_session_id(e.session_id);
                let finalized = (e.tcp_aux_flags & DPI_AUX_FINALIZED) != 0 || app_id != 0;
                let pending = !finalized && (e.tcp_aux_flags & DPI_AUX_PENDING_APPID) != 0;
                (app_id, finalized, pending)
            })
            .unwrap_or((0, false, false))
    }

    /// #19583: read per-session late-binding CoS overrides `(cos_queue_id, dscp_rewrite)`.
    #[inline]
    pub(crate) fn dpi_cos_for(&self, key: &SessionKey) -> (Option<u8>, Option<u8>) {
        if self.dpi_cos_overrides.is_empty() {
            return (None, None);
        }
        self.entry_by_key(key)
            .and_then(|e| self.dpi_cos_overrides.get(&e.session_id).copied())
            .unwrap_or((None, None))
    }

    /// #19583: mark a newly installed session as provisionally awaiting late-binding AppID.
    #[inline]
    pub(crate) fn mark_dpi_pending_appid(&mut self, key: &SessionKey) {
        if let Some(&handle) = self.key_to_handle.get(key) {
            self.entries[handle as usize].entry.tcp_aux_flags |= DPI_AUX_PENDING_APPID;
        }
    }

    /// #19583: seed an HA-synced L7 `app_id` onto a materialized local session entry
    /// so post-failover mid-stream packets bypass DPI without touching any global lock.
    #[inline]
    pub(crate) fn seed_dpi_app_id_for_key(&mut self, key: &SessionKey, app_id: u16) {
        if app_id == 0 {
            return;
        }
        let sid = if let Some(&handle) = self.key_to_handle.get(key) {
            let entry = &mut self.entries[handle as usize].entry;
            entry.tcp_aux_flags =
                (entry.tcp_aux_flags & !DPI_AUX_PENDING_APPID) | DPI_AUX_FINALIZED;
            entry.session_id
        } else {
            return;
        };
        if sid != 0 {
            self.dpi_app_ids.insert(sid, app_id);
        }
    }

    /// #19583: persist finalized L7 DPI verdict & CoS overrides onto the session entry
    /// (and its companion if present) and emit an HA `SessionDeltaKind::Update` carrying
    /// `app_id` so standby peers preserve L7 identity across failover.
    pub(crate) fn record_dpi_finalization(
        &mut self,
        forward_key: &SessionKey,
        companion_key: Option<&SessionKey>,
        app_id: u16,
        cos_queue_id: Option<u8>,
        dscp_rewrite: Option<u8>,
    ) {
        let mut update_delta: Option<SessionDelta> = None;
        let mut fwd_session_id: u64 = 0;
        let mut cos_session_id: Option<u64> = None;
        let pptp_call_ids = self.pptp_call_ids_wire_for(forward_key);
        if let Some(&handle) = self.key_to_handle.get(forward_key) {
            let entry = &mut self.entries[handle as usize].entry;
            entry.tcp_aux_flags =
                (entry.tcp_aux_flags & !DPI_AUX_PENDING_APPID) | DPI_AUX_FINALIZED;
            fwd_session_id = entry.session_id;
            if cos_queue_id.is_some() || dscp_rewrite.is_some() {
                cos_session_id = Some(entry.session_id);
            }
            if app_id != 0
                && !entry.metadata.is_reverse
                && !entry.origin.is_peer_synced()
                && !entry.origin.is_transient_local_seed()
                && !entry.origin.is_local_tun_origin()
            {
                update_delta = Some(SessionDelta {
                    provenance: crate::session::ExportProvenance::Incremental,
                    kind: SessionDeltaKind::Update,
                    key: forward_key.clone(),
                    decision: entry.decision,
                    metadata: entry.metadata.clone(),
                    policy_generation: entry.policy_generation,
                    origin: entry.origin,
                    fabric_redirect_sync: false,
                    created_ns: entry.created_ns,
                    last_seen_ns: entry.effective_last_seen_ns(),
                    counters: entry.counters,
                    observed_tos: entry.observed_tos,
                    observed_tcp_flags: entry.observed_tcp_flags,
                    session_id: entry.session_id,
                    bulk_resync: false,
                    is_admission: false,
                    tcp_close_class: entry.tcp_close_class_wire(),
                    tcp_handshake_state: entry.tcp_handshake_state_wire(forward_key.protocol),
                    pptp_call_ids,
                    purge_retirement: false,
                    source_nat_static: entry.source_nat_static,
                    app_id,
                });
            }
        }
        if app_id != 0 && fwd_session_id != 0 {
            self.dpi_app_ids.insert(fwd_session_id, app_id);
        }
        if let Some(sid) = cos_session_id {
            self.dpi_cos_overrides
                .insert(sid, (cos_queue_id, dscp_rewrite));
        }
        if let Some(rev_key) = companion_key {
            let rev_sid = if let Some(&handle) = self.key_to_handle.get(rev_key) {
                let entry = &mut self.entries[handle as usize].entry;
                entry.tcp_aux_flags =
                    (entry.tcp_aux_flags & !DPI_AUX_PENDING_APPID) | DPI_AUX_FINALIZED;
                entry.session_id
            } else {
                0
            };
            if app_id != 0 && rev_sid != 0 && rev_sid != fwd_session_id {
                self.dpi_app_ids.insert(rev_sid, app_id);
            }
        }
        if let Some(delta) = update_delta {
            self.push_delta(delta);
        }
    }

    /// #19583: apply late-binding PBR egress route & table override directly onto
    /// the live session entry so subsequent packets follow the steered routing instance.
    pub(crate) fn update_decision_for_dpi_pbr(
        &mut self,
        key: &SessionKey,
        resolution: ForwardingResolution,
        install_table_domain: u32,
        install_table_check: u32,
    ) {
        if let Some(&handle) = self.key_to_handle.get(key) {
            let decision = &mut self.entries[handle as usize].entry.decision;
            decision.resolution = resolution;
            decision.install_table_domain = install_table_domain;
            decision.install_table_check = install_table_check;
        }
    }

    /// #964 Step 1: re-insert an entry that was just `remove_entry`'d.
    /// Returns None always — kept return type for API compatibility
    /// with the prior FxHashMap-based shape.
    ///
    /// #1752 Path E: no longer used by the refresh paths (`update_session` /
    /// `refresh_for_ha_transition` now mutate in place). Retained as the
    /// reference half of the remove+restore round-trip the differential tests
    /// compare against, so in release builds it is retained as dead-code-allowed
    /// test reference logic (not conditionally compiled out).
    #[cfg(test)]
    fn restore_entry(&mut self, key: SessionKey, entry: SessionEntry) -> Option<SessionEntry> {
        debug_assert!(self.can_index_reply_alias(
            &key,
            entry.decision.nat,
            entry.metadata.is_reverse,
            None,
        ));
        let record = SessionRecord {
            key: key.clone(),
            entry,
        };
        // #6297: same slab-insert choke point as the production installs —
        // keep the live-extent high-watermark correct even on this
        // test-only restore path.
        let raw = self.insert_record(record);
        let handle: u32 = raw.try_into().expect("slab handle exceeds u32");
        self.key_to_handle.insert(key.clone(), handle);
        // Clone metadata + decision out of the slab record for
        // index_forward_nat_key (which takes &mut self).
        let (decision, metadata) = {
            let record = &self.entries[handle as usize];
            (record.entry.decision, record.entry.metadata.clone())
        };
        self.index_forward_nat_key(&key, handle, decision, &metadata);
        None
    }

    /// Refuse zero-valued IPsec discriminators and keep a live IPsec alias
    /// bucket bounded across both native and tunnel-scoped forward sessions.
    /// Native-only collision buckets retain their pre-S9.4 behavior until an
    /// IPsec candidate actually needs the shared bounded resolver.
    fn can_index_reply_alias(
        &self,
        key: &SessionKey,
        nat: NatDecision,
        is_reverse: bool,
        replacing: Option<u32>,
    ) -> bool {
        if matches!(key.discriminator, TunnelDiscriminator::Ipsec(0)) {
            return false;
        }
        if is_reverse
            || !matches!(
                key.discriminator,
                TunnelDiscriminator::None | TunnelDiscriminator::Ipsec(_)
            )
        {
            return true;
        }
        if matches!(key.discriminator, TunnelDiscriminator::None)
            && self.reply_alias_index.is_empty()
        {
            return true;
        }
        for alias in ipsec_reply_alias_keys(key, nat) {
            let ipsec_bucket = self.reply_alias_index.get(&alias);
            if matches!(key.discriminator, TunnelDiscriminator::None) && ipsec_bucket.is_none() {
                continue;
            }
            let native_bucket = self.nat_reverse_index.get(&alias);
            let mut population = native_bucket.map_or(0, NatIndexBucket::len)
                + ipsec_bucket.map_or(0, NatIndexBucket::len);
            if replacing.is_some_and(|handle| {
                native_bucket.is_some_and(|bucket| bucket.contains(&handle))
                    || ipsec_bucket.is_some_and(|bucket| bucket.contains(&handle))
            }) {
                population = population.saturating_sub(1);
            }
            if population >= IPSEC_INNER_ALIAS_BUCKET_BOUND {
                return false;
            }
        }
        true
    }

    /// #964 Step 1: insert all secondary indices for a freshly-stored
    /// session. Mirrors today's gates exactly:
    /// - reverse_translated_index for reverse entries when translated
    ///   != key.
    /// - nat_reverse_index for reverse_wire (always) and
    ///   reverse_canonical (when != key) on forward entries.
    /// - forward_wire_index ONLY when forward_wire != key
    ///   (Codex round-4 finding #2 — was unconditional in v4).
    /// - owner_rg_sessions ONLY when owner_rg_id > 0
    ///   (Codex round-4 finding #2).
    fn index_forward_nat_key(
        &mut self,
        key: &SessionKey,
        handle: u32,
        decision: SessionDecision,
        metadata: &SessionMetadata,
    ) {
        self.index_forward_nat_key_parts(
            key,
            handle,
            decision.nat,
            metadata.is_reverse,
            metadata.owner_rg_id,
        );
    }

    /// #1752 Path E: secondary-index insert from the Copy parts the index
    /// actually depends on (`nat`, `is_reverse`, `owner_rg_id`). Lets the
    /// in-place refresh path re-assert (and reindex) without cloning a
    /// `SessionMetadata` / `SessionDecision`. `index_forward_nat_key` delegates
    /// here so the two stay bit-identical.
    fn index_forward_nat_key_parts(
        &mut self,
        key: &SessionKey,
        handle: u32,
        nat: NatDecision,
        is_reverse: bool,
        owner_rg_id: i32,
    ) {
        if is_reverse {
            let translated = translated_session_key(key, nat);
            if translated != *key {
                // #4438: APPEND to the translated (alias) bucket (1:N multimap)
                // instead of DISPLACING a prior occupant. Two reverse sessions
                // whose translated tuples collide (DNAT-to-shared-backend,
                // NAT64, interface-mode SNAT — the non-bijective classes) now
                // coexist, so the earlier reverse session's inbound alias
                // lookup is no longer stolen by the later install.
                // #6751: NOT attributed. This is the REVERSE/alias index, so
                // `key.src_ip` is the EXTERNAL server, not an internal source
                // — two reverse sessions with different servers would look
                // like "distinct sources" and inflate the one number this
                // counter exists to make trustworthy. Attribution is confined
                // to the forward branch below, where src_ip really is the
                // internal host. The aggregate still counts this collision.
                nat_index_bucket_push(
                    &mut self.reverse_translated_index,
                    &mut self.nat_reverse_key_collisions,
                    &mut u64::default(),
                    &self.entries,
                    key.src_ip,
                    translated,
                    handle,
                );
            }
        } else {
            // #4399: APPEND `handle` to the reverse-key bucket (1:N multimap)
            // instead of DISPLACING a prior occupant (#1758/#1760). A
            // different handle already present in the bucket means a distinct
            // session previously resolved to this reverse key K — the latent
            // 1:N collision. The push keeps BOTH handles (so the earlier
            // session's reply is no longer lost), dedups a re-assert of the
            // same handle on the per-packet refresh (#1753), and bumps
            // `nat_reverse_key_collisions` when the bucket grows.
            nat_index_bucket_push(
                &mut self.nat_reverse_index,
                &mut self.nat_reverse_key_collisions,
                &mut self.nat_reverse_key_collisions_distinct_src,
                &self.entries,
                key.src_ip,
                reverse_wire_key(key, nat),
                handle,
            );
            let reverse_canonical = reverse_canonical_key(key, nat);
            if reverse_canonical != *key {
                nat_index_bucket_push(
                    &mut self.nat_reverse_index,
                    &mut self.nat_reverse_key_collisions,
                    &mut self.nat_reverse_key_collisions_distinct_src,
                    &self.entries,
                    key.src_ip,
                    reverse_canonical,
                    handle,
                );
            }
            let forward_wire = forward_wire_key(key, nat);
            if forward_wire != *key {
                // #4438: forward_wire_index is now a 1:N multimap too — the
                // forward-wire key collides under the SAME non-bijective NAT
                // (interface-mode SNAT collapses both the reverse-wire and the
                // forward-wire tuples), so it needs the identical append-not-
                // displace discipline. `find_forward_wire_match_with_origin`
                // validates each bucket candidate against the full tuple.
                nat_index_bucket_push(
                    &mut self.forward_wire_index,
                    &mut self.nat_reverse_key_collisions,
                    &mut self.nat_reverse_key_collisions_distinct_src,
                    &self.entries,
                    key.src_ip,
                    forward_wire,
                    handle,
                );
            }
        }
        if !is_reverse
            && matches!(key.discriminator, TunnelDiscriminator::Ipsec(if_id) if if_id != 0)
        {
            for alias in ipsec_reply_alias_keys(key, nat) {
                let bucket = self.reply_alias_index.entry(alias).or_default();
                if !bucket.contains(&handle) {
                    bucket.push(handle);
                }
                debug_assert!(bucket.len() <= IPSEC_INNER_ALIAS_BUCKET_BOUND);
            }
        }
        if !is_reverse && let Some(l3_key) = l3_reverse_key_for_forward(key, nat) {
            // #10130/#10674: the index buckets by family and reverse addresses;
            // its real protocol is validated at lookup, with 255 acting as the
            // native-fragment wildcard. #15087: membership is hashed and the
            // real protocol is counted at insert, so re-asserts and removals
            // stay O(1) however many sessions share this address identity.
            let index_key = l3_reverse_fragment_index_key(l3_key);
            let bucket = self
                .l3_reverse_index
                .entry(index_key)
                .or_insert_with(|| L3ReverseBucket::new(self.l3_bucket_hasher));
            bucket.insert(handle, l3_key.protocol);
        }
        if owner_rg_id > 0 {
            self.owner_rg_sessions
                .entry(owner_rg_id)
                .or_default()
                .insert(handle);
        }
    }

    /// #964 Step 1: value-guarded removal of secondary indices —
    /// only remove an index entry if its stored handle still equals
    /// the handle we're removing. Mirrors today's `matches!(... existing == key)`
    /// shape, just keyed on u32 handle instead of SessionKey.
    fn remove_forward_nat_index(
        &mut self,
        key: &SessionKey,
        handle: u32,
        decision: SessionDecision,
        metadata: &SessionMetadata,
    ) {
        self.remove_forward_nat_index_parts(key, handle, decision.nat, metadata.is_reverse);
    }

    /// #1752 Path E: value-guarded secondary-index removal from the Copy parts
    /// (`nat`, `is_reverse`). Used by the in-place reindex teardown so it needs
    /// no `SessionMetadata`/`SessionDecision` clone. `remove_forward_nat_index`
    /// delegates here.
    fn remove_forward_nat_index_parts(
        &mut self,
        key: &SessionKey,
        handle: u32,
        nat: NatDecision,
        is_reverse: bool,
    ) {
        if is_reverse {
            // #4438: per-HANDLE removal from the 1:N translated (alias)
            // bucket. A colliding sibling reverse session in the same bucket is
            // untouched; the key drops only once its bucket empties — so
            // closing one of two reverse sessions that share a translated key
            // leaves the survivor's inbound alias lookup intact (the
            // single-value map wiped the whole key and stranded it).
            nat_index_bucket_remove(
                &mut self.reverse_translated_index,
                &translated_session_key(key, nat),
                handle,
            );
            return;
        }
        // #4399: value-guarded per-HANDLE removal from the 1:N reverse-key
        // buckets. A colliding sibling in the same bucket is untouched; the
        // key is dropped only once its bucket empties. This is what leaves a
        // surviving colliding session's return path intact when the other
        // closes (the single-value map wiped the whole key and stranded it).
        nat_index_bucket_remove(
            &mut self.nat_reverse_index,
            &reverse_wire_key(key, nat),
            handle,
        );
        nat_index_bucket_remove(
            &mut self.nat_reverse_index,
            &reverse_canonical_key(key, nat),
            handle,
        );
        if matches!(key.discriminator, TunnelDiscriminator::Ipsec(if_id) if if_id != 0) {
            for alias in ipsec_reply_alias_keys(key, nat) {
                nat_index_bucket_remove(&mut self.reply_alias_index, &alias, handle);
            }
        }
        // #4438: forward_wire_index gets the identical per-handle removal.
        nat_index_bucket_remove(
            &mut self.forward_wire_index,
            &forward_wire_key(key, nat),
            handle,
        );
        if let Some(l3_key) = l3_reverse_key_for_forward(key, nat) {
            let index_key = l3_reverse_fragment_index_key(l3_key);
            l3_reverse_bucket_remove(
                &mut self.l3_reverse_index,
                &index_key,
                handle,
                l3_key.protocol,
            );
        }
    }

    /// #964 Step 1 mandatory debug assertion: scan every
    /// handle-valued internal index for the freed handle. Used by
    /// `remove_entry` to enforce the eager-cleanup invariant in
    /// debug builds. O(N) per call — acceptable for tests, no-op in
    /// release.
    #[cfg(debug_assertions)]
    fn no_index_points_at(&self, handle: u32) -> bool {
        !self.key_to_handle.values().any(|h| *h == handle)
            // #4399/#4438: all three NAT indexes hold multiple handles per key
            // — the freed handle must be absent from EVERY bucket, not just a
            // stored scalar.
            && !self
                .nat_reverse_index
                .values()
                .any(|bucket| bucket.contains(&handle))
            && !self
                .reply_alias_index
                .values()
                .any(|bucket| bucket.contains(&handle))
            && !self
                .forward_wire_index
                .values()
                .any(|bucket| bucket.contains(&handle))
            && !self
                .reverse_translated_index
                .values()
                .any(|bucket| bucket.contains(&handle))
            && !self
                .l3_reverse_index
                .values()
                .any(|bucket| bucket.contains(handle))
            && !self
                .bare_tuple_index
                .values()
                .any(|bucket| bucket.contains(handle))
            && !self
                .owner_rg_sessions
                .values()
                .any(|set| set.contains(&handle))
    }

    #[cfg(not(debug_assertions))]
    #[inline]
    fn no_index_points_at(&self, _handle: u32) -> bool {
        true
    }
}

// Test fixtures only (#19155): #18687 moved synced-import admission to
// REPLICATED_NODE_SESSION_CEILING, its last production caller.
#[cfg(test)]
pub(crate) const fn default_max_sessions() -> usize {
    DEFAULT_MAX_SESSIONS
}

fn remove_owner_rg_index_entry(
    index: &mut FxHashMap<i32, FxHashSet<u32>>,
    owner_rg_id: i32,
    handle: u32,
) {
    if owner_rg_id <= 0 {
        return;
    }
    if let Some(entries) = index.get_mut(&owner_rg_id) {
        entries.remove(&handle);
        if entries.is_empty() {
            index.remove(&owner_rg_id);
        }
    }
}

/// #4399/#4438: append `handle` to the 1:N bucket for `key` in one of the NAT
/// session lookup indexes (`nat_reverse_index`, `forward_wire_index`,
/// `reverse_translated_index`), growing the multimap instead of DISPLACING a
/// prior occupant (#1758/#1760). A re-assert of a handle already present is a
/// no-op (dedup), so the per-packet refresh re-index (#1753) neither
/// double-inserts nor mis-counts. When the bucket already holds a DIFFERENT
/// handle the append records a genuine 1:N collision by bumping `collisions`
/// (the shared `nat_reverse_key_collisions` telemetry) — both handles now
/// coexist and the lookup validates each candidate against the full tuple, so
/// the earlier session's traffic is PRESERVED alongside the later one rather
/// than hijacked or dropped. A free function (not a method) so the caller can
/// pass disjoint `&mut` borrows of the specific index map and the counter.
fn nat_index_bucket_push(
    map: &mut HashMap<SessionKey, NatIndexBucket, HotPathSeededState>,
    collisions: &mut u64,
    distinct_src_collisions: &mut u64,
    entries: &slab::Slab<SessionRecord>,
    forward_src: IpAddr,
    key: SessionKey,
    handle: u32,
) {
    let bucket = map.entry(key).or_default();
    if bucket.contains(&handle) {
        // Idempotent re-assert (refresh / reject re-add). No growth, no new
        // collision — the handle already owns this key.
        return;
    }
    let collided = !bucket.is_empty();
    // #6751: attribute the collision BEFORE the push, while the bucket still
    // holds only the prior occupants. Resolving them after would compare the
    // arriving session against itself.
    //
    // Cost is on the COLLISION path only — an empty bucket short-circuits, and
    // buckets are tiny. Nothing here runs for the overwhelmingly common
    // no-collision install.
    //
    // A handle that no longer resolves is skipped rather than counted: a stale
    // bucket entry is not evidence of a distinct source, and guessing would
    // inflate the one number this counter exists to make trustworthy.
    let distinct_src = collided
        && bucket.iter().any(|prior| {
            entries
                .get(*prior as usize)
                .is_some_and(|record| record.key.src_ip != forward_src)
        });
    bucket.push(handle);
    if collided {
        *collisions = collisions.saturating_add(1);
        if distinct_src {
            *distinct_src_collisions = distinct_src_collisions.saturating_add(1);
        }
    }
}
/// #4399/#4438: remove ONLY `handle` from the 1:N bucket for `key` in one of
/// the NAT session lookup indexes, dropping the key entirely once its bucket
/// empties. Value-guarded per handle: a colliding sibling in the same bucket is
/// untouched, so closing one of two sessions that share a key leaves the
/// survivor's lookup path intact (the single-value map wiped the whole key and
/// stranded it). No-op when the key is absent.
fn nat_index_bucket_remove(
    map: &mut HashMap<SessionKey, NatIndexBucket, HotPathSeededState>,
    key: &SessionKey,
    handle: u32,
) {
    if let Some(bucket) = map.get_mut(key) {
        bucket.retain(|h| *h != handle);
        if bucket.is_empty() {
            map.remove(key);
        }
    }
}

/// #15087: O(1) per-handle removal from the hashed L3 bucket; the outer key
/// drops only once its last member leaves. `protocol` must be the same real
/// reverse protocol the handle was inserted under (the caller re-derives it
/// from the same forward key + nat decision), or the per-protocol counts
/// drift — the probe cross-checks counts against live records, so drift
/// degrades to a bounded scan, never a wrong verdict.
fn l3_reverse_bucket_remove(
    map: &mut SeededL3ReverseIndex,
    key: &L3ReverseKey,
    handle: u32,
    protocol: u8,
) {
    if let Some(bucket) = map.get_mut(key) {
        bucket.remove(handle, protocol);
        if bucket.is_empty() {
            map.remove(key);
        }
    }
}

/// Select the idle expiry for a session.
///
/// #3227/#10889: `app_override_ns` is the admitting application's per-app
/// inactivity timeout in nanoseconds, or `None` to use the global per-protocol
/// `SessionTimeouts`. When `Some`, it replaces the idle window only after the
/// protocol's promotion gate opens: TCP requires its handshake to complete;
/// UDP, ICMP, and other non-TCP sessions require a genuine reverse packet.
/// That first reply opens the app timeout for both halves. An unreplied
/// datagram remains on its global per-protocol window. The app timeout never
/// extends TCP closing/RST reap windows.
///
/// #3152: for TCP, `established=false` means a non-closing bare-SYN
/// half-open and selects the short `tcp_opening_ns` window. For non-TCP,
/// `established=false` suppresses only the custom app timeout; it selects the
/// global protocol window. A TCP close returns its close window before either
/// established-class decision.
///
/// #3527: `opening_override_ns` is the ingress zone's `syn-flood timeout`
/// mapped to the half-open window (ns), or `None` for the global
/// `tcp_opening_ns`. When `Some`, it replaces the OPENING-branch window ONLY
/// (it is the half-completed-connection queue window, not an established idle
/// timeout — it never touches the established / closing / RST branches). A
/// half-open session in a zone with `syn-flood timeout N` therefore reaps `N`
/// seconds after install instead of the 20 s default, so a flood that stops is
/// forgotten on the operator's window. `None` is byte-identical to pre-#3527.
fn session_timeout_ns(
    protocol: u8,
    tcp_flags: u8,
    established: bool,
    timeouts: &SessionTimeouts,
    app_override_ns: Option<u64>,
    opening_override_ns: Option<u64>,
) -> u64 {
    match protocol {
        PROTO_TCP => {
            if is_closing(tcp_flags) {
                // #3046: a RST close is reaped on the short abort window.
                // #7342: everything else is CLOSING — a single packet cannot
                // establish TIME_WAIT, which is a statement about BOTH
                // directions, so the entry-state callers
                // (`SessionEntry::tcp_close_class`) are the only ones that can
                // reach it. #3227: the per-app override never extends a closing
                // session's reap window.
                tcp_close_window_ns(TcpCloseClass::from_packet(tcp_flags), timeouts)
            } else if !established {
                // #3152: handshake-incomplete (OPENING / half-open) — the
                // short opening window. The per-app override does NOT apply
                // here (it is the established-session idle timeout); a
                // half-open session reaps fast regardless. #3527: a per-zone
                // `syn-flood timeout` overrides the global opening window for
                // this zone's half-opens.
                opening_override_ns.unwrap_or(timeouts.tcp_opening_ns)
            } else {
                app_override_ns.unwrap_or(timeouts.tcp_established_ns)
            }
        }
        PROTO_UDP => {
            if established {
                app_override_ns.unwrap_or(timeouts.udp_ns)
            } else {
                timeouts.udp_ns
            }
        }
        PROTO_ICMP | PROTO_ICMPV6 => {
            if established {
                app_override_ns.unwrap_or(timeouts.icmp_ns)
            } else {
                timeouts.icmp_ns
            }
        }
        // #16486: OSPF has its own 60 s row in the Junos protocol table,
        // distinct from the 1800 s "Other" fallback.
        PROTO_OSPF => {
            if established {
                app_override_ns.unwrap_or(OSPF_SESSION_TIMEOUT_NS)
            } else {
                OSPF_SESSION_TIMEOUT_NS
            }
        }
        _ => {
            if established {
                app_override_ns.unwrap_or(OTHER_SESSION_TIMEOUT_NS)
            } else {
                OTHER_SESSION_TIMEOUT_NS
            }
        }
    }
}

/// #18792 / #20074: derive the idle timeout window (`expires_after_ns`) for a
/// synced shared session entry from the active configured `SessionTimeouts`,
/// wire protocol, close class, handshake state, reply-packet promotion
/// evidence, and optional app override. Mirrors `SessionTable::upsert_synced_import`
/// so un-materialized shared rows swept by `SharedSessionSweeper` age on the
/// exact same configured timeout as worker-local replicas.
pub(crate) fn synced_entry_timeout_ns_with_timeouts(
    timeouts: &SessionTimeouts,
    protocol: u8,
    tcp_flags: u8,
    app_override_ns: Option<u64>,
    tcp_close_class: u8,
    tcp_handshake_state: u8,
    rev_packets: u64,
) -> u64 {
    if matches!(protocol, PROTO_TCP) {
        if let Some(class) = TcpCloseClass::from_wire(tcp_close_class) {
            return tcp_close_window_ns_with_app(class, timeouts, app_override_ns);
        }
        let established = match TcpHandshakeState::from_wire(tcp_handshake_state) {
            Some(TcpHandshakeState::Opening)
            | Some(TcpHandshakeState::HandshakePending)
            | Some(TcpHandshakeState::SynAckFirstPending) => false,
            Some(TcpHandshakeState::Established) | None => true,
        };
        session_timeout_ns(
            protocol,
            tcp_flags,
            established,
            timeouts,
            app_override_ns,
            None,
        )
    } else {
        let non_tcp_promoted = app_override_ns.is_none() || rev_packets > 0;
        session_timeout_ns(
            protocol,
            0,
            non_tcp_promoted,
            timeouts,
            app_override_ns,
            None,
        )
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

// #16486: other-protocol (GRE/ESP/AH/SCTP/6in4) sessions default to
// 1800 s and OSPF to 60 s per the Junos protocol timeout table.
#[cfg(test)]
#[path = "other_proto_timeout_16486_tests.rs"]
mod other_proto_timeout_16486_tests;

// #7342: the CLOSING vs TIME_WAIT close-state split and the three
// `security flow tcp-session` windows it makes configurable.
#[cfg(test)]
#[path = "tcp_close_state_7342_tests.rs"]
mod tcp_close_state_7342_tests;
// #10885: closing-entry refresh must respect reset and FIN direction in lookup,
// flow-cache keepalive, and companion retention.
#[cfg(test)]
#[path = "close_refresh_gate_10885_tests.rs"]
mod close_refresh_gate_10885_tests;
#[cfg(test)]
#[path = "tcp_seq_15753_tests.rs"]
mod tcp_seq_15753_tests;
// #18562/#18624: the punt-seed directory's publish / retire / fence /
// deadline / cap / tombstone-reservation contract, driven through the table's
// own install and removal paths.
#[cfg(test)]
#[path = "punt_seed_directory_18562_tests.rs"]
mod punt_seed_directory_18562_tests;
// #18640: per-source session-cap accounting across the HA fan-out to every
// worker.
#[cfg(test)]
#[path = "session_limit_fanout_18640_tests.rs"]
mod session_limit_fanout_18640_tests;

// #13939 (H09-02): an Owner hit that promotes a peer-synced pair, then
// applies the deferred FIN/RST close, must close BOTH halves. The promotion
// must not consume the close flags and leave the companion on 300 s.
#[cfg(test)]
#[path = "promoted_synced_close_13939_tests.rs"]
mod promoted_synced_close_13939_tests;

// #9412: pins that the production HA import path carries `tcp_flags: 0`, so the
// close bits derived from it are vacuous and an imported session ages on the
// ESTABLISHED window. Deliberately two-sided — it FAILS when #9412 is fixed.
#[cfg(test)]
#[path = "tcp_flags_zero_on_sync_path_9412_tests.rs"]
mod tcp_flags_zero_on_sync_path_9412_tests;

// #9412 ACCEPTANCE: install OPEN, close on the primary, fail over with no
// traffic, reap on the close window. Written before the fix; compiles at base.
#[cfg(test)]
#[path = "close_state_sync_9412_acceptance_tests.rs"]
mod close_state_sync_9412_acceptance_tests;
// #10888: OPENING and handshake-pending state must survive sync import and
// remain bounded by the original opening deadline when a Close is lost.
#[cfg(test)]
#[path = "opening_state_sync_10888_tests.rs"]
mod opening_state_sync_10888_tests;
// #16043: a same-id HA re-import must not refresh the idle anchor for
// non-TCP sessions or legacy (handshake-state-less) TCP imports.
#[cfg(test)]
#[path = "reimport_idle_anchor_16043_tests.rs"]
mod reimport_idle_anchor_16043_tests;
#[cfg(test)]
#[path = "pptp_ha_fairness_20076_tests.rs"]
mod pptp_ha_fairness_20076_tests;
// #16218: promoted/demoted opening rows must survive the failover GC pass.
#[cfg(test)]
#[path = "promoted_opening_gc_16218_tests.rs"]
mod promoted_opening_gc_16218_tests;
// #9582: a close seen only by a worker replica of a local session is announced, with
// the installer's id. Written before the fix.
#[cfg(test)]
#[path = "replica_close_announce_9582_tests.rs"]
mod replica_close_announce_9582_tests;
// #18537: a RST seen only by a worker replica announces CLOSING, not Reset.
#[cfg(test)]
#[path = "replica_rst_announce_18537_tests.rs"]
mod replica_rst_announce_18537_tests;


// #7212: the static input-filter revalidation stamp lifecycle. Its own file
// rather than another block in the 8k-line `tests.rs`, per the modularity rule
// on test files.
#[cfg(test)]
#[path = "filter_revalidation_7212_tests.rs"]
mod filter_revalidation_7212_tests;
#[cfg(test)]
#[path = "policy_revalidation_8356_tests.rs"]
mod policy_revalidation_8356_tests;
// #9901 (F-077): per-session embedded-ICMP-error budget (burst 64 / rate
// 64/s) math, refill, independence, and the shared/peer side table.
#[cfg(test)]
#[path = "icmp_error_budget_9901_tests.rs"]
mod icmp_error_budget_9901_tests;
// #11298: reverse NAT lookup compares the reply domain with the forward
// egress-interface domain; mixed-zero mismatches are refused, while asymmetric
// forward ingress/egress domains still match their replies.
#[cfg(test)]
#[path = "reverse_egress_domain_11298_tests.rs"]
mod reverse_egress_domain_11298_tests;
// #9990/#9991: pre-decision probes and strict hit-path expiry.
#[cfg(test)]
#[path = "session_lifetime_9990_9991_tests.rs"]
mod session_lifetime_9990_9991_tests;
// #10889: datagram app inactivity timeout requires a genuine reverse packet.
#[cfg(test)]
#[path = "datagram_reply_promotion_10889_tests.rs"]
mod datagram_reply_promotion_10889_tests;
// #13679 (D12-04): an un-established, never-replied companion must not keep
// its paired half alive past that half's own expiry window.
#[cfg(test)]
#[path = "companion_established_13679_tests.rs"]
mod companion_established_13679_tests;

// #13973 (H20-05): explicit-close deltas harvest the removed entry.
#[cfg(test)]
#[path = "explicit_close_harvest_13973_tests.rs"]
mod explicit_close_harvest_13973_tests;

// #14126: closing-pair SYN reuse preflight must count reserved IPsec slots.
#[cfg(test)]
#[path = "closing_pair_reserved_slots_14126_tests.rs"]
mod closing_pair_reserved_slots_14126_tests;

// #13965: live PPTP open and bulk export carry the call-id pair.
#[cfg(test)]
#[path = "pptp_ha_sync_13965_tests.rs"]
mod pptp_ha_sync_13965_tests;

// #14630 (Y25-01): a bare ACK after RST/FIN must not complete the handshake
// gate and re-arm the companion onto the established window.
#[cfg(test)]
#[path = "rst_ack_handshake_14630_tests.rs"]
mod rst_ack_handshake_14630_tests;

// #14939: a handshake-completing segment consumed by the flow-cache
// keepalive (or a synced pending replica's hit path) must complete the
// handshake on that path, not merely re-stamp the opening window.
#[cfg(test)]
#[path = "handshake_cache_hit_14939_tests.rs"]
mod handshake_cache_hit_14939_tests;
// #18520: SessionKey hashes per cached data hit (established vs pure Opening).
#[cfg(test)]
#[path = "hash_cost_18520_tests.rs"]
mod hash_cost_18520_tests;

// #18533: established cache-hit session lookups (totals + one cell per
// optional lookup) and the per-probe timing MEASUREMENT.
#[cfg(test)]
#[path = "established_hit_cost_18533_tests.rs"]
mod established_hit_cost_18533_tests;

// #14945: the fused cache-hit probe (`probe_hit`) must be observably
// identical to the liveness + keepalive + accounting sequence it
// replaces, across forward/reverse/alias, throttle, handshake, and
// closing-gate axes.
#[cfg(test)]
#[path = "probe_hit_14945_tests.rs"]
mod probe_hit_14945_tests;

// #16223: split-RG / fabric-ingress / worker-replica rows served only
// via flow-cache hits never leave the TCP opening window; the pair
// must promote under cache-hit service once reverse activity proves
// the handshake progressed, and must survive GC while active.
#[cfg(test)]
#[path = "split_handshake_16223_tests.rs"]
mod split_handshake_16223_tests;

// #18722: the #16223 node-level GC arm must keep only OPENING rows and only
// on RECENT (advancing) serving evidence; an idle established flow reaps
// with its Close.
#[cfg(test)]
#[path = "idle_served_keepalive_18722_tests.rs"]
mod idle_served_keepalive_18722_tests;

// #15087 (A62-01): L3 reverse bucket must stay O(1) under same-destination
// SNAT fan-in (hashed membership + per-protocol counts, bounded probe).
#[cfg(test)]
#[path = "l3_reverse_bucket_15087_tests.rs"]
mod l3_reverse_bucket_15087_tests;

// #16019: rotating spoofed-source UDP/ICMP singles must not starve a
// second host — protocol-symmetric unreplied pressure shedding.
#[cfg(test)]
#[path = "unreplied_pressure_16019_tests.rs"]
mod unreplied_pressure_16019_tests;

// #16042: handshake promotion/completion validates ack == companion
// ISN + 1 at every gate (lookup, cached-hit, keepalive, update paths).
#[cfg(test)]
#[path = "handshake_ack_16042_tests.rs"]
mod handshake_ack_16042_tests;

// #16479: read-only pre-handshake state probe for the strict-syn-check
// session-HIT gate (pending vs established vs SYN-ACK-first vs miss).
#[cfg(test)]
#[path = "strict_syn_16479_tests.rs"]
mod strict_syn_16479_tests;

// #17058: the shared `SyncedSessionEntry` construction from a live row.
#[cfg(test)]
#[path = "synced_entry_17058_tests.rs"]
mod synced_entry_17058_tests;

// #17083: HA transition refresh stamps the live forwarding generation.
#[cfg(test)]
#[path = "ha_transition_17083_tests.rs"]
mod ha_transition_17083_tests;
// #17088: the translated-alias twin matrix — key equality across
// {TCP, UDP, ICMP, ICMPv6} x {none, SNAT-PAT, DNAT, NAT64} against
// independently written post-translation reply tuples, plus the
// single-source structural pin for the shared key transform.
#[cfg(test)]
#[path = "translated_twin_matrix_17088_tests.rs"]
mod translated_twin_matrix_17088_tests;

#[cfg(test)]
#[path = "moved_session_probe_18656_tests.rs"]
mod moved_session_probe_18656_tests;

// #19173: the cache-hit probe binds a hit to one incarnation of its row.
#[cfg(test)]
#[path = "cache_incarnation_19173_tests.rs"]
mod cache_incarnation_19173_tests;

// #19173 fold (r24 P3-1): an identical re-import keeps the install epoch;
// any forwarding-input change mints a new one.
#[cfg(test)]
#[path = "reimport_carry_19173_tests.rs"]
mod reimport_carry_19173_tests;

// #19191: an import that differs from the row only by this node's HA-derived
// resolution keeps the row's resolution, stamp and epoch; nothing else does.
#[cfg(test)]
#[path = "ha_resolution_carry_19191_tests.rs"]
mod ha_resolution_carry_19191_tests;

// #18780: bounded per-call expiry work (reap/pop budget + backlog
// continuation) and lazy node-served evidence on the expire pass.
#[cfg(test)]
#[path = "expiry_budget_18780_tests.rs"]
mod expiry_budget_18780_tests;

// #19037: pair-atomic GC completion for straddling-tick pairs.
#[cfg(test)]
#[path = "pair_gc_straddle_19037_tests.rs"]
mod pair_gc_straddle_19037_tests;

// #19300: non-TCP owner sibling keepalive via shared_sibling_last_seen_ns.
#[cfg(test)]
#[path = "non_tcp_sibling_keepalive_19300_tests.rs"]
mod non_tcp_sibling_keepalive_19300_tests;

// #19302: cross-worker RSS-steered non-TCP reply promotion and HA SyncImport
// preservation of custom inactivity_timeout_ns when rev_packets > 0.
#[cfg(test)]
#[path = "non_tcp_reply_promotion_19302_tests.rs"]
mod non_tcp_reply_promotion_19302_tests;

// #19301: flow-cache keepalive throttle effective packet liveness clock.
#[cfg(test)]
#[path = "keepalive_throttle_19301_tests.rs"]
mod keepalive_throttle_19301_tests;
