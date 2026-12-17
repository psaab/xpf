//! #949 PR1: sharded mutex for the dynamic neighbor cache.
//!
//! Replaces the single `Arc<Mutex<FastMap<(i32, IpAddr), NeighborEntry>>>`
//! with `Arc<ShardedNeighborMap>` — 64 cache-line-padded shards. Reduces
//! cache-line bouncing on the hot path: every flow-cache miss does a
//! neighbor lookup that previously contended on one mutex.
//!
//! ## Design
//!
//! - 64 shards (`NUM_SHARDS = 64`). Standard choice; matches `dashmap`.
//! - Shard selection uses the per-process keyed hash state shared by the
//!   hot-path placement code, then masks to one of 64 shards (#12794).
//! - The shared `ShardedMap` pads each shard to 128 bytes, preventing
//!   adjacent shards from sharing cache lines.
//! - Bulk operations via `BulkShardGuard`: locks all 64 shards in
//!   shard-index order. Deadlock-free as long as every other caller
//!   that wants more than one shard also locks in ascending order.
//! - Poison policy: `lock().unwrap_or_else(|e| e.into_inner())`.
//!   Workers DO have a `catch_unwind` supervisor as of #925 Phase 1
//!   (`spawn_supervised_worker` in `coordinator/supervisor.rs`), and #925
//!   Phase 2 surfaces panics on Prometheus
//!   (`xpf_userspace_worker_dead`). But a poisoned `Mutex` here is
//!   operationally worse than a stale MAC for the *surviving* threads:
//!   `NeighborEntry` is plain `[u8; 6]` with no invariants to corrupt,
//!   so the safer choice is to recover-from-poison and keep forwarding.

#[path = "sharded_neighbor_permanent.rs"]
mod permanent;
#[path = "sharded_neighbor_verified_drop.rs"]
mod verified_drop;

use super::types::{FastMap, FastSet, NeighborEntry};
use crate::sharded::{ShardedMap, shard_index_with_seed};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
#[cfg(test)]
thread_local! {
    static LEN_AFTER_SHARD_HOOK: std::cell::RefCell<Option<Box<dyn FnMut(usize)>>> =
        const { std::cell::RefCell::new(None) };
}

use std::sync::{LazyLock, Mutex, MutexGuard};
pub(super) const NUM_SHARDS: usize = 64;

/// #5673: per-shard cap on the number of dynamically LEARNED neighbor
/// entries. Bounds the shared `dynamic_neighbors` map against a
/// spoofed-source pre-policy flood.
///
/// Source-address learning runs on RX (`stage_parse_flow_and_learn`, stage
/// 7+8) BEFORE the screen/policy admission stages, so an attacker on an
/// untrusted segment can send a stream of packets whose L3 source is a
/// distinct, otherwise-plausible unicast IP and — without ever passing a
/// policy check — grow this map by one entry per fake source (codex-review
/// M02 / #5673). Two harms: unbounded memory growth, and every genuine
/// first-sighting insert taking the 64-shard `with_all_shards` bulk lock,
/// serializing all workers (CPU DoS).
///
/// The cap makes a NEW data-path learn whose target shard is already at
/// `MAX_DYNAMIC_NEIGHBORS_PER_SHARD` a no-op (the packet still forwards —
/// this is a learn-path guard, not a packet filter). An UPDATE to an
/// already-learned neighbor (a real MAC failover) is not growth and is
/// never refused, so legitimate established flows keep resolving. The
/// authoritative control-plane push (`bulk_replace_neighbors`) and the
/// on-demand resolver (`insert_confirmed_if_unchanged`) bypass the cap:
/// they install real, topology-bounded next-hops, not attacker-driven ones.
///
/// Sizing and the residual shard-concentration risk: keyed multiply-mix hash prevents an
/// attacker from preparing a fixed address family offline and choosing its
/// target shard. It does not remove the per-shard cap's online or operational
/// limits. Attacker-driven dynamic learns remain bounded to
/// `MAX_DYNAMIC_NEIGHBORS_PER_SHARD` (2048) per shard and
/// `MAX_DYNAMIC_NEIGHBORS` (131072) in aggregate; a flood that manages to
/// concentrate on one live shard can still consume that shard's capacity.
/// Opportunistic pre-warm LEARNING of a legit neighbor whose IP lands on a
/// victim-full shard can be denied, but forwarding to it is NOT lost: the
/// uncapped on-demand resolver (`insert_confirmed_if_unchanged`) still installs
/// the real next-hop at the cost of extra resolver round-trips. Related minor
/// residual: `learn_pair_if_changed` refuses the WHOLE pair if EITHER key is
/// new-at-cap, so a desynced-pair UPDATE could be dropped under concentration
/// (rare; resolver-recovered). The aggregate cap remains far above any
/// realistic learned population (a firewall resolves neighbors for directly
/// connected subnets — a /15 of on-link hosts — not the Internet).
pub(super) const MAX_DYNAMIC_NEIGHBORS_PER_SHARD: usize = 2048;

/// #5673: aggregate cap on dynamically learned neighbor entries. Derived
/// from the per-shard cap and shard count (see
/// `MAX_DYNAMIC_NEIGHBORS_PER_SHARD`, which bounds concentration even when
/// traffic is highly skewed). Exposed for tests and operator capacity reasoning.
pub(crate) const MAX_DYNAMIC_NEIGHBORS: usize = MAX_DYNAMIC_NEIGHBORS_PER_SHARD * NUM_SHARDS;

const _: () = assert!(
    MAX_DYNAMIC_NEIGHBORS_PER_SHARD > 0,
    "per-shard dynamic-neighbor cap must be positive so a genuine learn can land"
);
/// #10704: solicited window for ARP-reply learns (monotonic ns).
///
/// An ARP reply for `(ifindex, ip)` counts as SOLICITED when this router
/// recently asked for it — i.e. a userspace-driven probe from the neighbor
/// warmer, MissingNeighbor path, pending-neighbor retry, or on-demand
/// resolver recorded the key via `ShardedNeighborMap::record_neighbor_probe`
/// within this window. Solicited replies keep the pre-#10704
/// unconditional-learn behavior (they may create, refresh, or overwrite — a
/// re-probed failover converges through this leg).
///
/// Sizing: a MissingNeighbor episode lasts `PENDING_NEIGH_TIMEOUT_NS` (2 s
/// fallback, 800 ms fast) and the kernel runs its own ARP retransmit tail
/// behind each triggered probe, so 5 s covers the whole episode with margin;
/// it also matches `WARM_PER_KEY_RATE_LIMIT_NS`, so a warmer-probed key stays
/// solicited until it becomes re-probeable. An on-segment attacker can still
/// race a solicited reply it observes us request (inherent to any
/// solicited-preference scheme, NDP included) — the gate removes the
/// fire-and-forget unsolicited overwrite, not the race.
///
/// #15097: the token is now bound to the MAC being probed
/// (`ProbedNeighbor`). A token recorded for MAC `G` authorizes only a
/// differing-MAC update to `G`'s successor when the caller recorded the
/// token for that successor, or a same-MAC refresh of `G`. A kernel
/// `NUD_PROBE` notification whose lladdr differs from the dataplane's
/// current entry records NO token — the kernel is probing a MAC the
/// dataplane refused, so its re-probe must not mint authorization for
/// the refused MAC.
pub(super) const ARP_SOLICITED_WINDOW_NS: u64 = 5_000_000_000;

/// Configured idle lease age for an RX source-learned entry that is not
/// subsequently confirmed by the kernel neighbor monitor. Aging adds the
/// coalescing grace below to preserve this minimum idle protection.
pub(crate) const RX_LEARNED_NEIGHBOR_MAX_AGE_NS: u64 = 60_000_000_000;
/// Matching packet lease writes may coalesce for this interval. The aging
/// predicate adds the same grace so stored packet timestamps remain truthful
/// without shortening the configured idle protection.
pub(crate) const RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS: u64 = 1_000_000_000;
pub(crate) const RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS: u64 =
    RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS;
/// Bound the delay between an entry reaching its idle age and being removed.
pub(crate) const RX_LEARNED_NEIGHBOR_SWEEP_INTERVAL_NS: u64 = 5_000_000_000;

/// #10704: per-shard bound on recorded solicitation keys (see
/// `record_neighbor_probe`). Records are created only after successful local
/// probes; the per-shard cap and amortized pruning bound memory even when many
/// distinct unreachable IPv4 next hops are probed over a long-lived process.
pub(super) const MAX_SOLICITED_KEYS_PER_SHARD: usize = 1024;

/// #15097: one probe token, bound to the MAC the probe was for.
///
/// `mac == None` is a legacy key-only probe: a locally-issued resolution
/// probe (warmer / resolver / pending retry / poll-descriptor probe) where
/// the caller does not yet know the answer MAC — any differing-MAC reply
/// inside the window is solicited (the pre-#15097 semantics, preserved for
/// genuine convergence). `mac == Some(m)` is a MAC-bound probe: only an
/// update to `m` is solicited. The kernel-monitor `NUD_PROBE` arm
/// records `Some(current_dataplane_mac)` when the probed lladdr agrees
/// with the dataplane, and records nothing when it disagrees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProbedNeighbor {
    pub(crate) mac: Option<[u8; 6]>,
    pub(crate) probed_at_ns: u64,
}

/// #16505 / #19231: outcome of handling a refused kernel `NUD_PROBE`
/// (or diverged `NUD_FAILED`/`RTM_DELNEIGH`) while the dataplane holds
/// a genuine MAC `G`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefusedProbeAction {
    /// First refused probe: verification of the held MAC started;
    /// the kernel entry is left untouched and the dataplane solicits
    /// `G` directly via unicast `AF_PACKET` ARP/NS.
    VerifyStarted,
    /// A verification for this (key, held MAC) is already in flight.
    VerifyPending,
    /// Verification window elapsed after at least one wire solicitation
    /// to `G` with no kernel answer and no RX liveness: the caller must
    /// drop the held binding so fresh resolution adopts the new MAC.
    DropHeld,
    /// Verification restarted (different held MAC, `G` proved liveness
    /// after start, ancient episode expired, or prior wire solicitation
    /// failed to transmit — fail closed).
    VerifyRestarted,
}

/// #19231: per-key active held-MAC verification state stored on
/// [`ShardedNeighborMap`]. Only keys actively undergoing wire-level
/// held-MAC solicitation live here (bounded at `REFUSED_PROBE_VERIFY_MAX_KEYS`,
/// fail-closed when full). Long-lived kernel-divergence tracking lives on
/// [`NeighborRecord::kernel_diverged`] so it never expires at 60 s and cannot
/// be evicted by a 4,096-key attacker flood.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeldMacVerification {
    pub(crate) held_mac: [u8; 6],
    /// Monotonic ns when active solicitation verification started (always >= 1).
    pub(crate) verify_started_ns: u64,
    /// Monotonic ns of the latest wire-solicitation ATTEMPT (whether TX
    /// succeeded or failed), enforcing the 1.5 s cooldown even on TX failure.
    pub(crate) last_attempt_ns: u64,
    /// Number of unicast held-MAC solicitations actually transmitted on the
    /// wire for this verification episode. `DropHeld` requires `> 0`.
    pub(crate) solicits_sent: u8,
}

/// #16505 / #19231: bounded per-map active-verification table size.
/// Fail closed when full.
pub(crate) const REFUSED_PROBE_VERIFY_MAX_KEYS: usize = 4096;

/// #19231: upper bound on an active verification episode's age (60 s).
/// Prevents an ancient stalled episode (e.g. across a VM pause) from
/// immediately dropping a held MAC without a fresh verification window.
pub(crate) const REFUSED_PROBE_VERIFY_MAX_AGE_NS: u64 = 60_000_000_000;

/// #19232: bounded grace window during which a usable-state (`NUD_STALE` /
/// `REACHABLE` / `DELAY` / `PROBE` / `PERMANENT`) kernel GC eviction matching
/// the held MAC is retained across Go `NeighborReplace: true` pushes after
/// active held-MAC verification proved liveness. Covers at least one full
/// daemon `forceProbeNeighbors` cycle while ensuring a subsequently-dead host
/// cannot stay pinned forever if the kernel table never re-learns it.
pub(crate) const KERNEL_GC_EVICTION_GRACE_NS: u64 = 30_000_000_000;

/// #18621: maximum lifetime of a peer-synced standby neighbor hint without a
/// fresh refresh from the peer (3x the daemon's 30 s reconcile interval).
pub(crate) const PEER_SYNCED_NEIGHBOR_MAX_AGE_NS: u64 = 90_000_000_000;

/// #18621: bounded post-promotion grace window for peer-synced neighbor hints
/// after their owning RG activates locally. Local ARP/ND confirmation promotes
/// live entries within milliseconds; unreachable peer hints expire cleanly.
pub(crate) const PEER_SYNCED_POST_PROMOTE_GRACE_NS: u64 = 30_000_000_000;

/// #18621: aggregate cap on peer-synced standby neighbor hints across all shards.
pub(crate) const MAX_STANDBY_NEIGHBORS: usize = 4096;

/// #19231 / #19232 / #18621: packed bitflags on `NeighborRecord::flags`.
pub(crate) const NEIGH_FLAG_KERNEL_DIVERGED: u8 = 1 << 0;
pub(crate) const NEIGH_FLAG_KERNEL_GC_EVICTED: u8 = 1 << 1;
pub(crate) const NEIGH_FLAG_PEER_SYNCED: u8 = 1 << 2;
/// #19587: config-driven static ARP/ND permanent neighbor (immune to aging/GC).
pub(crate) const NEIGH_FLAG_PERMANENT: u8 = 1 << 3;

/// Dynamic-neighbor metadata kept private to the sharded map. RX source
/// learns and XSK ARP/NDP learns carry an age lease; kernel and
/// control-plane updates clear it. Peer-synced standby hints (#18621) set
/// `NEIGH_FLAG_PEER_SYNCED` and store their monotonic expiry deadline in
/// `last_seen_ns`.
#[derive(Clone, Copy)]
pub(crate) struct NeighborRecord {
    entry: NeighborEntry,
    last_rx_learned_ns: Option<u64>,
    /// #19231: latest monotonic timestamp at which `entry.mac` was observed
    /// alive (RX data refresh, XSK ARP/NA refresh, `AF_PACKET` reply
    /// observation, or kernel confirmation). Maintained independently of
    /// `last_rx_learned_ns` so kernel-backed entries still track liveness
    /// without re-arming RX aging.
    ///
    /// #18621: when `NEIGH_FLAG_PEER_SYNCED` is set, this field instead holds
    /// the monotonic expiry deadline (`now_ns + TTL`) so `clamp_peer_synced_ttl_for_ifindexes`
    /// and `age_expired_peer_synced_neighbors` operate in-place with zero
    /// struct growth. Any local promotion clears `NEIGH_FLAG_PEER_SYNCED` and
    /// resets `last_seen_ns` to a truthful local timestamp (never keeping a
    /// future expiry deadline).
    last_seen_ns: u64,
    /// Packed `NEIGH_FLAG_*` bits (`KERNEL_DIVERGED`, `KERNEL_GC_EVICTED`,
    /// `PEER_SYNCED`). Keeps `size_of::<NeighborRecord>() == 32`.
    flags: u8,
}

const _: () = assert!(std::mem::size_of::<NeighborRecord>() == 32);

impl NeighborRecord {
    #[inline]
    fn is_kernel_diverged(self) -> bool {
        (self.flags & NEIGH_FLAG_KERNEL_DIVERGED) != 0
    }

    #[inline]
    fn is_kernel_gc_evicted(self) -> bool {
        (self.flags & NEIGH_FLAG_KERNEL_GC_EVICTED) != 0
    }

    #[inline]
    fn is_peer_synced(self) -> bool {
        (self.flags & NEIGH_FLAG_PEER_SYNCED) != 0
    }

    #[inline]
    fn is_permanent(self) -> bool {
        (self.flags & NEIGH_FLAG_PERMANENT) != 0
    }

    #[inline]
    fn set_flag(&mut self, bit: u8, value: bool) {
        if value {
            self.flags |= bit;
        } else {
            self.flags &= !bit;
        }
    }

    fn authoritative(entry: NeighborEntry) -> Self {
        Self {
            entry,
            last_rx_learned_ns: None,
            last_seen_ns: 0,
            flags: 0,
        }
    }

    fn xsk_learned(entry: NeighborEntry, now_ns: u64) -> Self {
        Self {
            entry,
            last_rx_learned_ns: Some(now_ns),
            last_seen_ns: now_ns,
            flags: 0,
        }
    }

    fn peer_synced(entry: NeighborEntry, expires_at_ns: u64) -> Self {
        Self {
            entry,
            last_rx_learned_ns: None,
            last_seen_ns: expires_at_ns,
            flags: NEIGH_FLAG_PEER_SYNCED,
        }
    }

    fn permanent(entry: NeighborEntry) -> Self {
        Self {
            entry,
            last_rx_learned_ns: None,
            last_seen_ns: 0,
            flags: NEIGH_FLAG_PERMANENT,
        }
    }
}


/// 64-shard mutex map for the dynamic neighbor cache.
pub(crate) struct ShardedNeighborMap {
    shards: ShardedMap<(i32, IpAddr), Mutex<FastMap<(i32, IpAddr), NeighborRecord>>, NUM_SHARDS>,
    /// #7156: monotonic count of neighbour INSERTS across all shards.
    ///
    /// Read by each worker's `pending_neigh` sweep to answer one question in a
    /// single relaxed load: "could any buffered next-hop have become resolvable
    /// since I last looked?" If not, the sweep skips the resolution walk over
    /// every pending key -- which is where its whole O(all-keys) cost lived,
    /// one shard MUTEX per key.
    ///
    /// Deliberately a COUNTER over the whole map, not a per-shard epoch. It is
    /// read once per sweep and never keyed, so per-shard resolution would buy
    /// nothing: a worker cannot know which shard a pending key hashes to
    /// without walking its keys, which is the walk being avoided.
    ///
    /// Distinct from the per-shard neighbor-resolution epoch above, which
    /// advances on an existing neighbor's MAC replacement or actual removal.
    /// This is the wrong signal here: a pending key is waiting for its
    /// neighbor to APPEAR, and a first insert changes no existing mapping.
    /// Cache-line isolated so neighbor-insert bumps never false-share with
    /// `shard_mac_epochs`.
    insert_generation: crate::afxdp::CachePaddedAtomicU64,
    /// #5147: PER-SHARD neighbor-resolution epochs. Bumped only when an
    /// existing neighbor's MAC changes or an existing key is removed, and
    /// only on the epoch of the shard holding that key. The worker flow cache
    /// stamps the resolved next-hop shard into each cached forwarding
    /// descriptor and re-reads that slot on every fast-path hit; a mismatch
    /// means the descriptor's destination MAC or neighbor liveness may be
    /// stale, so the entry is evicted and the next packet re-resolves.
    ///
    /// This replaces the single global `mac_change_epoch` that made ANY
    /// neighbor change invalidate EVERY cached flow. An on-link sender
    /// alternating one IP's MAC advanced that global counter faster than
    /// entries could warm, collapsing the whole flow cache to ~1 packet
    /// (attacker-driven cache thrash / DoS, #5147). With a per-shard epoch a
    /// change on neighbor A evicts a cached flow using neighbor B only in the
    /// rare event A and B hash to the SAME shard (1/NUM_SHARDS), never
    /// map-wide.
    ///
    /// First inserts and same-MAC refreshes do not bump: no existing cached
    /// decision can be stale in either case. An attempted removal of an absent
    /// key also does not bump, while an actual removal does because cached
    /// flows may still depend on that neighbor. `insert_if_changed` checks the
    /// prior entry under the shard lock before overwriting.
    ///
    /// The fast-path read is a single indexed relaxed atomic load + compare
    /// (the shard is precomputed at cache-miss time) — allocation-free per
    /// docs/engineering-style.md hot-path rules.
    shard_mac_epochs: [AtomicU32; NUM_SHARDS],
    /// Monotonic version bumped with Release on every `bump_shard_epoch` call,
    /// cache-line isolated from `shard_mac_epochs` and `insert_generation`.
    /// Lets `worker_loop` skip 64 per-shard Acquire loads and 256 B x N
    /// `tick_neighbor_epochs` copies on steady-state ticks with zero neighbor
    /// MAC changes or removals while preserving `#19034` Release/Acquire
    /// ordering against `RuntimeView` refreshes.
    epoch_version: crate::afxdp::CachePaddedAtomicU64,

    /// #5673: cumulative count of data-path neighbor LEARNS refused because
    /// the target shard was already at `MAX_DYNAMIC_NEIGHBORS_PER_SHARD`. A
    /// nonzero, growing value means the aggregate neighbor-map cap is
    /// bounding a spoofed-source pre-policy flood (source learning runs on
    /// RX before screen/policy admission). Relaxed — observability only, and
    /// off the fast path except on an actual refusal.
    /// Cache-line isolated from `shard_mac_epochs`.
    learn_cap_drops: crate::afxdp::CachePaddedAtomicU64,
    /// #10704: bounded evidence that this router recently probed an ARP key.
    /// Entries are keyed/sharded exactly like `shards`; no allocation or
    /// extra work occurs for non-ARP packets.
    arp_solicited_at: ShardedMap<(i32, IpAddr), Mutex<FastMap<(i32, IpAddr), ProbedNeighbor>>, NUM_SHARDS>,
    /// #19230: per-shard count of entries in `arp_solicited_at`, stored under
    /// each `arp_solicited_at` shard lock (`Release`) and checked lock-free
    /// (`Acquire`) so unsolicited NA/ARP floods and steady-state refreshes
    /// take zero `arp_solicited_at` locks when the shard has no active probes.
    shard_probe_counts: [AtomicU32; NUM_SHARDS],
    /// #10704: cumulative count of unsolicited ARP/neighbor updates refused
    /// because they tried to replace a live differing MAC.
    arp_overwrite_refusals: AtomicU64,
    /// #11069: cumulative count of unsolicited Override=1 NAs refused
    /// because they tried to replace a live differing LLA (solicited
    /// Override=1 still converges legitimate failover).
    na_unsolicited_override_refusals: AtomicU64,
    /// #10854/#13644/#20300: cumulative count of RX source-learns refused
    /// because they tried to overwrite a live entry's differing MAC.
    /// Both pre-admission and post-admission RX learning are create/refresh-only;
    /// genuine MAC moves converge via solicited ARP/NDP and the #19231
    /// held-MAC verification path rather than transit RX overwrites.
    /// Relaxed — observability only, off the fast path except on a refusal.
    rx_learn_overwrite_refusals: AtomicU64,
    /// #19231: per-map refused-probe verification and kernel-divergence state.
    /// Cold control-plane/monitor state — never accessed on the forwarding
    /// fast path. `active_verifications` allows the 500 ms monitor sweep to
    /// skip locking when empty.
    active_verifications: AtomicUsize,
    refused_probe_verifications: Mutex<FastMap<(i32, IpAddr), HeldMacVerification>>,
    /// #20078: verified-dead held MACs evicted after the 5 s verification
    /// window so non-permanent static rows in `forwarding.neighbors` do not
    /// blackhole lookup ahead of freshly resolved `dynamic_neighbors`.
    /// Fast-path reads (`is_verified_dropped_mac`) are 100% lock-free via
    /// `has_verified_drops` fast-skip + `ArcSwap` RCU snapshot; cold writes
    /// serialize under `verified_dropped_write_lock`.
    has_verified_drops: AtomicUsize,
    verified_dropped_macs: arc_swap::ArcSwap<FastMap<(i32, IpAddr), [u8; 6]>>,
    verified_dropped_write_lock: Mutex<()>,
}

const _: () = assert!(std::mem::align_of::<ShardedNeighborMap>() >= 64);
const _: () = assert!(std::mem::offset_of!(ShardedNeighborMap, insert_generation) % 64 == 0);
const _: () = assert!(std::mem::offset_of!(ShardedNeighborMap, epoch_version) % 64 == 0);
const _: () = assert!(std::mem::offset_of!(ShardedNeighborMap, learn_cap_drops) % 64 == 0);
const _: () = assert!(
    std::mem::offset_of!(ShardedNeighborMap, insert_generation) / 64
        != std::mem::offset_of!(ShardedNeighborMap, shard_mac_epochs) / 64
);
const _: () = assert!(
    std::mem::offset_of!(ShardedNeighborMap, epoch_version) / 64
        != std::mem::offset_of!(ShardedNeighborMap, shard_mac_epochs) / 64
);

/// Seeded keyed-hash shard selection prevents offline targeting of the
/// per-shard learn cap (#7752/#12794). The process seed is node-local and stable
/// for this process.
static SHARD_SEED: LazyLock<u64> = LazyLock::new(crate::hot_hash_seed::hot_path_hash_seed);

#[inline]
fn shard_idx_with(seed: u64, key: &(i32, IpAddr)) -> usize {
    shard_index_with_seed::<(i32, IpAddr), NUM_SHARDS>(key, seed)
}

fn shard_idx(key: &(i32, IpAddr)) -> usize {
    shard_idx_with(*SHARD_SEED, key)
}

impl ShardedNeighborMap {
    pub(crate) fn new() -> Self {
        Self {
            shards: ShardedMap::new(),
            arp_solicited_at: ShardedMap::new(),
            shard_probe_counts: std::array::from_fn(|_| AtomicU32::new(0)),
            shard_mac_epochs: std::array::from_fn(|_| AtomicU32::new(0)),
            epoch_version: crate::afxdp::CachePaddedAtomicU64::new(1),
            learn_cap_drops: crate::afxdp::CachePaddedAtomicU64::new(0),
            insert_generation: crate::afxdp::CachePaddedAtomicU64::new(0),
            arp_overwrite_refusals: AtomicU64::new(0),
            na_unsolicited_override_refusals: AtomicU64::new(0),
            rx_learn_overwrite_refusals: AtomicU64::new(0),
            active_verifications: AtomicUsize::new(0),
            refused_probe_verifications: Mutex::new(FastMap::default()),
            has_verified_drops: AtomicUsize::new(0),
            verified_dropped_macs: arc_swap::ArcSwap::from_pointee(FastMap::default()),
            verified_dropped_write_lock: Mutex::new(()),
        }
    }
    /// #10854: refused pre-policy transit learns that would overwrite a
    /// neighbor with a different MAC.
    #[cfg(test)]
    pub(crate) fn rx_learn_overwrite_refusals(&self) -> u64 {
        self.rx_learn_overwrite_refusals.load(Ordering::Relaxed)
    }
    /// #10854: account one pre-policy source learn refused because it would
    /// replace an existing neighbor's MAC. Kept distinct from capacity
    /// refusals so existing learn-cap telemetry retains its meaning.
    #[inline]
    pub(crate) fn note_rx_learn_overwrite_refusal(&self) {
        self.rx_learn_overwrite_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    /// #5673: cumulative data-path learns refused by the aggregate
    /// neighbor-map cap (see `MAX_DYNAMIC_NEIGHBORS_PER_SHARD`). Read by the
    /// operator status surface; a growing value is the signal that a
    /// spoofed-source pre-policy flood is being bounded.
    #[inline]
    pub(crate) fn learn_cap_drops(&self) -> u64 {
        self.learn_cap_drops.load(Ordering::Relaxed)
    }

    /// #5673: account one refused data-path learn. Called from the RX-learn
    /// caller-side short-circuit (`learn_dynamic_neighbor`), which skips the
    /// bulk lock for the all-new-at-cap flood fast path, so the refusal it
    /// makes is still counted exactly like the one `learn_pair_if_changed`
    /// makes under the bulk lock. Relaxed; off the fast path except on a
    /// refusal.
    #[inline]
    pub(crate) fn note_learn_cap_drop(&self) {
        self.learn_cap_drops.fetch_add(1, Ordering::Relaxed);
    }

    /// #10704: record a successfully-issued neighbor-resolution probe so an
    /// ARP reply can be distinguished from a fire-and-forget advert.
    ///
    /// Key-only form: the caller issued a resolution probe and does not
    /// yet know the answer MAC, so any differing-MAC reply inside the
    /// window is solicited (pre-#15097 semantics).
    pub(crate) fn record_neighbor_probe(&self, key: (i32, IpAddr), now_ns: u64) {
        self.record_neighbor_probe_for_mac(key, None, now_ns);
    }

    /// #15097: record a probe bound to `probed_mac`.
    ///
    /// `Some(m)` means the probe was for MAC `m` specifically — only an
    /// update to `m` is solicited by this token. `None` is the key-only
    /// form above. A MAC-bound record never downgrades an existing
    /// key-only record for the same key (a local probe already in flight
    /// must not lose its broader authorization), and a key-only record
    /// upgrades/replaces a MAC-bound one.
    pub(crate) fn record_neighbor_probe_for_mac(
        &self,
        key: (i32, IpAddr),
        probed_mac: Option<[u8; 6]>,
        now_ns: u64,
    ) {
        // Family-agnostic: IPv4 ARP (#10704) and IPv6 kernel-neighbor
        // solicitation (#13660) share this one-shot evidence store.
        let idx = shard_idx(&key);
        let mut shard = self.arp_solicited_at.shard_at(idx).get()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = shard.get(&key) {
            // Never downgrade key-only (None) to MAC-bound.
            if existing.mac.is_none() && probed_mac.is_some() {
                return;
            }
        } else if shard.len() >= MAX_SOLICITED_KEYS_PER_SHARD {
            shard.retain(|_, probed| {
                now_ns.saturating_sub(probed.probed_at_ns) <= ARP_SOLICITED_WINDOW_NS
            });
            self.shard_probe_counts[idx].store(shard.len() as u32, Ordering::Release);
            if shard.len() >= MAX_SOLICITED_KEYS_PER_SHARD {
                return;
            }
        }
        shard.insert(
            key,
            ProbedNeighbor {
                mac: probed_mac,
                probed_at_ns: now_ns,
            },
        );
        self.shard_probe_counts[idx].store(shard.len() as u32, Ordering::Release);
    }

    /// #15097: drop any probe token for `key`. Used when a kernel
    /// `NUD_PROBE` notification carries a lladdr the dataplane does not
    /// hold: the kernel is probing a refused MAC, so no token minted
    /// earlier for that key may authorize the refused MAC's later reply.
    /// (A locally-issued key-only probe recorded after this call is
    /// unaffected — it is a fresh, dataplane-initiated probe.)
    pub(crate) fn clear_neighbor_probe(&self, key: &(i32, IpAddr)) {
        let idx = shard_idx(key);
        let mut shard = self.arp_solicited_at.shard_at(idx).get()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if shard.remove(key).is_some() {
            self.shard_probe_counts[idx].store(shard.len() as u32, Ordering::Release);
        }
    }
    /// #16505: drop only a MAC-bound token for `key`, preserving a
    /// key-only (locally-issued) token. A refused kernel `NUD_PROBE`
    /// must not erase evidence of a dataplane-initiated probe already
    /// in flight — that key-only evidence is what lets a genuine MAC
    /// move converge when its answer arrives.
    pub(crate) fn clear_mac_bound_neighbor_probe(&self, key: &(i32, IpAddr)) {
        let idx = shard_idx(key);
        let mut shard = self.arp_solicited_at.shard_at(idx).get()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if shard.get(key).is_some_and(|probed| probed.mac.is_some()) {
            shard.remove(key);
            self.shard_probe_counts[idx].store(shard.len() as u32, Ordering::Release);
        }
    }

    #[cfg(test)]
    pub(crate) fn shard_probe_count(&self, key: &(i32, IpAddr)) -> u32 {
        self.shard_probe_counts[shard_idx(key)].load(Ordering::Acquire)
    }

    /// #13661: peek at recent-probe evidence WITHOUT consuming it.
    /// Authorization is only needed for accepted updates (a first learn or a
    /// differing-MAC replacement); a same-MAC refresh needs no authorization,
    /// so burning the token there makes a genuine MAC move milliseconds later
    /// look unsolicited. Callers peek before insertion and consume the token
    /// only when the insert changed the map.
    ///
    /// Key-only peek: true when any unexpired token exists for `key`.
    /// Preserved for callers that only need existence (e.g. the resolver's
    /// confirmed-insert gate, where the candidate MAC is the kernel's own
    /// GETNEIGH answer).
    pub(crate) fn peek_arp_reply_solicited(&self, key: &(i32, IpAddr), now_ns: u64) -> bool {
        self.peek_arp_reply_solicited_for_mac(key, None, now_ns)
    }

    /// #15097: MAC-aware peek. `candidate == Some(m)` asks whether a
    /// differing-MAC update to `m` is solicited: true iff an unexpired
    /// token exists and is either key-only (`mac == None`) or bound to
    /// exactly `m`. `candidate == None` is the key-only existence peek.
    pub(crate) fn peek_arp_reply_solicited_for_mac(
        &self,
        key: &(i32, IpAddr),
        candidate: Option<[u8; 6]>,
        now_ns: u64,
    ) -> bool {
        let idx = shard_idx(key);
        if now_ns == 0 || self.shard_probe_counts[idx].load(Ordering::Acquire) == 0 {
            return false;
        }
        let shard = self.arp_solicited_at.shard_at(idx).get()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match shard.get(key) {
            Some(probed) => {
                probed.probed_at_ns != 0
                    && now_ns.saturating_sub(probed.probed_at_ns) <= ARP_SOLICITED_WINDOW_NS
                    && match (probed.mac, candidate) {
                        (None, _) => true,
                        (Some(bound), Some(cand)) => bound == cand,
                        (Some(_), None) => true,
                    }
            }
            None => false,
        }
    }

    /// #10704: consume the recent-probe evidence for one ARP reply.
    pub(crate) fn take_arp_reply_solicited(&self, key: &(i32, IpAddr), now_ns: u64) -> bool {
        let idx = shard_idx(key);
        if self.shard_probe_counts[idx].load(Ordering::Acquire) == 0 {
            return false;
        }
        let mut shard = self.arp_solicited_at.shard_at(idx).get()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match shard.remove(key) {
            Some(probed) => {
                self.shard_probe_counts[idx].store(shard.len() as u32, Ordering::Release);
                now_ns != 0
                    && probed.probed_at_ns != 0
                    && now_ns.saturating_sub(probed.probed_at_ns) <= ARP_SOLICITED_WINDOW_NS
            }
            None => false,
        }
    }

    /// #10704: count a refused unsolicited ARP overwrite for diagnostics.
    pub(crate) fn note_arp_overwrite_refusal(&self) -> u64 {
        self.arp_overwrite_refusals
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }

    #[cfg(test)]
    pub(crate) fn arp_overwrite_refusals(&self) -> u64 {
        self.arp_overwrite_refusals.load(Ordering::Relaxed)
    }

    /// #11069: count a refused unsolicited Override=1 NA. Returns the new total.
    pub(crate) fn note_na_unsolicited_override_refusal(&self) -> u64 {
        self.na_unsolicited_override_refusals
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }

    #[cfg(test)]
    pub(crate) fn na_unsolicited_override_refusals(&self) -> u64 {
        self.na_unsolicited_override_refusals
            .load(Ordering::Relaxed)
    }

    /// #5673: `get` plus whether the key's shard is at the per-shard learn
    /// cap, under ONE shard lock (same cost as `get`). This plain-read form is
    /// useful to capacity checks; the RX source-learn path uses
    /// `get_with_capacity_for_rx_learn` to also refresh an existing age lease.
    pub(crate) fn get_with_capacity(&self, key: &(i32, IpAddr)) -> (Option<NeighborEntry>, bool) {
        let shard = self.lock_shard(shard_idx(key));
        let entry = shard.get(key).map(|record| record.entry);
        let at_cap = shard.len() >= MAX_DYNAMIC_NEIGHBORS_PER_SHARD;
        (entry, at_cap)
    }

    /// RX source-learn precheck that monotonically refreshes the lease only
    /// when the packet's MAC agrees with the current RX-learned entry. A
    /// differing pre-policy source must not keep a stale entry alive.
    pub(crate) fn get_with_capacity_for_rx_learn(
        &self,
        key: &(i32, IpAddr),
        mac: [u8; 6],
        now_ns: u64,
    ) -> (Option<NeighborEntry>, bool) {
        let mut shard = self.lock_shard(shard_idx(key));
        let entry = shard.get_mut(key).map(|record| {
            if record.entry.mac == mac {
                if record.is_peer_synced() {
                    // #18621: active same-MAC RX traffic confirms the peer-synced
                    // hint; promote to a locally-observed XSK-learned binding so
                    // it survives past the 30 s post-promotion grace window.
                    *record = NeighborRecord::xsk_learned(record.entry, now_ns);
                } else {
                    record.last_seen_ns = record.last_seen_ns.max(now_ns);
                    if record.last_rx_learned_ns.is_some() {
                        record.last_rx_learned_ns =
                            record.last_rx_learned_ns.map(|seen| seen.max(now_ns));
                    }
                }
            }
            record.entry
        });
        let at_cap = shard.len() >= MAX_DYNAMIC_NEIGHBORS_PER_SHARD;
        (entry, at_cap)
    }

    /// #5147: shard index for a neighbor key. Exposed so the worker flow
    /// cache can precompute (once, on the cold cache-miss path) the shard
    /// its resolved next-hop lives in and stamp it onto the cache entry —
    /// avoiding a hash on every fast-path hit. Same function the map uses
    /// internally to route a key to its shard, so the stamp and the live
    /// bump agree on which shard a neighbor belongs to.
    #[inline]
    pub(crate) fn shard_index(key: &(i32, IpAddr)) -> usize {
        shard_idx(key)
    }

    /// #5147: current neighbor-resolution epoch for one shard. Read by the
    /// worker flow cache on every fast-path hit (single indexed relaxed
    /// atomic load; the shard is precomputed at insert). Mirrors the old
    /// global `mac_change_epoch` accessor but scoped to the neighbor's shard.
    #[inline]
    pub(crate) fn shard_mac_epoch(&self, shard: usize) -> u32 {
        self.shard_mac_epochs[shard].load(Ordering::Relaxed)
    }

    /// #5147: neighbor-resolution epoch for the shard that holds `key`.
    /// Convenience over `shard_mac_epoch(shard_index(key))`; used by tests
    /// and by the pre-resolve snapshot's `epoch_for`.
    #[inline]
    pub(crate) fn mac_change_epoch_for(&self, key: &(i32, IpAddr)) -> u32 {
        self.shard_mac_epoch(shard_idx(key))
    }

    /// #5147/#3918: snapshot every shard's neighbor-resolution epoch. The
    /// worker takes this BEFORE it resolves a packet's next-hop (it does not
    /// yet know which shard the resolve will land in), then stamps the
    /// resolved shard's snapshotted value onto the new cache entry. Reading
    /// pre-resolve — the whole vector — preserves the #3918 resolve→stamp
    /// TOCTOU fix per shard: the snapshot cannot already reflect a mapping
    /// change that lands during/after the resolve, so the live shard epoch
    /// advances past the stamp and the entry is evicted on its next hit.
    /// NUM_SHARDS loads.
    ///
    /// #19034 (R4 review of b5a55949e3): the worker loop takes this once per
    /// tick, BEFORE the tick's `RuntimeView` load, and every
    /// neighbor-dependent forwarding seed of
    /// the tick stamps from it (`BindingWorker::tick_neighbor_epochs`). The
    /// loads are Acquire and every bump is Release. So a stamp that already
    /// shows a bump made after a coordinator publish implies the tick's view
    /// load came after that publish, and the seed resolved through the new
    /// static table and fabric links. A per-descriptor snapshot let a seed
    /// pair a post-bump epoch with the pre-publish view the tick had already
    /// loaded. That entry was never evicted, because the neighbor push and
    /// `refresh_fabric_links` do not move the generation pair the flow cache
    /// checks. An older snapshot is only more conservative for the #3918
    /// dynamic-map case.
    #[inline]
    pub(crate) fn snapshot_shard_epochs(&self) -> ShardEpochSnapshot {
        ShardEpochSnapshot(std::array::from_fn(|i| {
            self.shard_mac_epochs[i].load(Ordering::Acquire)
        }))
    }

    /// Monotonic version of `shard_mac_epochs` (starts at 1). Acquire pairs
    /// with `bump_shard_epoch`'s Release store so a worker that skips
    /// `snapshot_shard_epochs()` when unchanged preserves `#19034` ordering.
    #[inline]
    pub(in crate::afxdp) fn epoch_version(&self) -> u64 {
        self.epoch_version.load(Ordering::Acquire)
    }

    /// #5147: advance the neighbor-resolution epoch of the shard that holds
    /// `key`. Called under the shard lock on a MAC replacement or actual
    /// removal so a concurrent fast-path hit cannot retain a stale decision.
    /// Release: pairs with the Acquire tick snapshot
    /// (`snapshot_shard_epochs` and `epoch_version`), so everything the writer
    /// published before the bump is visible to a worker whose snapshot saw it
    /// (#19034).
    #[inline]
    fn bump_shard_epoch(&self, shard: usize) {
        self.shard_mac_epochs[shard].fetch_add(1, Ordering::Release);
        self.epoch_version.fetch_add(1, Ordering::Release);
    }

    fn lock_shard(&self, idx: usize) -> MutexGuard<'_, FastMap<(i32, IpAddr), NeighborRecord>> {
        match self.shards.shard_at(idx).get().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Get a copy of the entry for `key`, if present.
    pub(crate) fn get(&self, key: &(i32, IpAddr)) -> Option<NeighborEntry> {
        self.lock_shard(shard_idx(key))
            .get(key)
            .map(|record| record.entry)
    }

    /// Insert (or overwrite) `key → val`. Unit-returning.
    /// #7156: read the map-wide insert generation. One relaxed load; see the
    /// field for why the pending-neigh sweep gates its resolution walk on it.
    #[inline]
    pub(crate) fn insert_generation(&self) -> u64 {
        self.insert_generation.load(Ordering::Acquire)
    }

    pub(crate) fn insert(&self, key: (i32, IpAddr), val: NeighborEntry) {
        let mut shard = self.lock_shard(shard_idx(&key));
        if shard.get(&key).is_some_and(|r| r.is_permanent()) {
            return;
        }
        shard.insert(key, NeighborRecord::authoritative(val));
        drop(shard);
        self.clear_verified_dropped_mac_if_matching(&key, val.mac);
        // #7156: AFTER the map write, Release-ordered — a worker that observes
        // this generation is guaranteed to see the entry it announces.
        self.insert_generation.fetch_add(1, Ordering::Release);
    }

    /// Remove `key` if present.
    pub(crate) fn remove(&self, key: &(i32, IpAddr)) {
        let _ = self.remove_if_present(key);
    }

    /// #1769: race-safe confirmed insert for the on-demand resolver.
    ///
    /// Locks the key's shard and, **while holding the lock**, re-reads
    /// `generation`. If it still equals `expected_generation` (no monitor
    /// event has begun since the resolver snapshotted the epoch before
    /// its GET), inserts `key → val` and returns `true`. Otherwise makes
    /// no change and returns `false`.
    ///
    /// This is the AGY-F1 / Codex epoch-guard fix: the monitor bumps the
    /// generation **before** it mutates the map (bump-first ordering in
    /// `neigh_monitor_thread`), so any concurrent RTM_{NEW,DEL}NEIGH that
    /// could invalidate the GET-derived MAC is observable as a generation
    /// advance *under this same shard lock*. The previous lock-free
    /// load-then-insert could resurrect a stale MAC when a monitor
    /// removal landed between the post-GET load and the insert (and
    /// missed entirely when a DELNEIGH for an already-absent key did not
    /// bump at all). Reading the generation inside the lock plus
    /// bump-first closes both.
    pub(crate) fn insert_confirmed_if_unchanged(
        &self,
        key: (i32, IpAddr),
        val: NeighborEntry,
        generation: &std::sync::atomic::AtomicU64,
        expected_generation: u64,
    ) -> bool {
        let idx = shard_idx(&key);
        let mut shard = self.lock_shard(idx);
        if generation.load(std::sync::atomic::Ordering::Acquire) != expected_generation {
            return false;
        }
        // #3048: if the confirmed GETNEIGH result REPLACES an existing
        // neighbor's MAC, that is a genuine MAC change — advance the
        // mac_change_epoch so cached forwarding descriptors holding the
        // old dst_mac are evicted on their next fast-path hit. The
        // resolver normally services a missing next-hop (prior == None,
        // first insert, no bump), but a re-resolution that observes a new
        // MAC must invalidate just like the monitor path. A re-confirm of
        // the SAME MAC does not bump.
        let now_ns = super::neighbor::monotonic_nanos();
        let prior = shard.get(&key).copied();
        if prior.is_some_and(NeighborRecord::is_permanent) {
            return false;
        }
        let prior_peer_synced = prior.is_some_and(NeighborRecord::is_peer_synced);
        let changed_mac = prior.is_some_and(|prior| prior.entry.mac != val.mac);
        if changed_mac
            && !prior_peer_synced
            && !self.peek_arp_reply_solicited_for_mac(&key, Some(val.mac), now_ns)
        {
            // A kernel GETNEIGH result is not evidence that an unsolicited
            // ARP/NA update was solicited. Only a matching MAC-bound or
            // key-only probe token may authorize the resolver's second write
            // conduit (#15097/#19231). Peer-synced hints (#18621) are unpinned
            // and always yield to a local kernel GETNEIGH answer.
            return false;
        }
        if changed_mac {
            // #5147: bump only THIS neighbor's shard epoch.
            self.bump_shard_epoch(idx);
        }
        let last_seen_ns = match prior {
            Some(p) if !p.is_peer_synced() && p.entry.mac == val.mac => p.last_seen_ns.max(now_ns),
            _ => now_ns,
        };
        shard.insert(
            key,
            NeighborRecord {
                entry: val,
                last_rx_learned_ns: None,
                last_seen_ns,
                flags: 0,
            },
        );
        if changed_mac {
            self.take_arp_reply_solicited(&key, now_ns);
        }
        drop(shard);
        self.clear_verified_dropped_mac_if_matching(&key, val.mac);
        // #7156: AFTER the map write, Release-ordered — a worker that observes
        // this generation is guaranteed to see the entry it announces.
        self.insert_generation.fetch_add(1, Ordering::Release);
        true
    }

    /// Insert `key → val` and return whether the cache changed.
    /// Returns `false` if the key already existed with the same MAC.
    /// Override-unconditional insert; callers must already have applied the solicitation gate.
    pub(crate) fn insert_if_changed(&self, key: (i32, IpAddr), val: NeighborEntry) -> bool {
        // #9893: the Override-unconditional leg of the CAS below. This is
        // used by other RX learns whose protocol allows replacement.
        // `None` arm is a defined fallback, not a panic: a future `None`
        // variant degrades to no-change (no insert happened, so `false` is
        // accurate) instead of panicking a cold worker path. The
        // `debug_assert` keeps the invariant loud in tests.
        let result = self.insert_ndp_na_if_override_allows(key, val, true, true);
        debug_assert!(
            result.is_some(),
            "override=true never refuses an NDP-NA-shaped insert"
        );
        result.unwrap_or(false)
    }

    /// #10704: atomic ARP-reply learn with solicited preference.
    ///
    /// A reply from a recent local probe may replace a differing MAC;
    /// an unsolicited reply gets NDP Override=0 semantics and can only
    /// create a first binding or refresh the same MAC. The check and write
    /// share one shard lock, so an intervening update cannot be overwritten.
    pub(crate) fn insert_arp_reply_if_solicited_allows(
        &self,
        key: (i32, IpAddr),
        val: NeighborEntry,
        solicited: bool,
    ) -> Option<bool> {
        self.insert_ndp_na_if_override_allows(key, val, true, solicited)
    }

    /// #15247 (A66-03): XSK ARP-reply learn. Userspace-learned (kernel
    /// program is best-effort), so it carries an RX-style lease until a
    /// kernel monitor update backs it via `mark_kernel_backed_if_same`.
    pub(crate) fn insert_arp_reply_if_solicited_allows_at(
        &self,
        key: (i32, IpAddr),
        val: NeighborEntry,
        solicited: bool,
        now_ns: u64,
    ) -> Option<bool> {
        self.insert_ndp_na_if_override_allows_inner(key, val, true, solicited, Some(now_ns))
    }

    /// #19230: atomically check and consume a matching unexpired probe token
    /// for `(key, candidate)` inside `arp_solicited_at[idx]`.
    ///
    /// Caller MUST already hold `shards[idx]` (preserving the strict
    /// `shards[idx] -> arp_solicited_at[idx]` lock order shared with
    /// `insert_confirmed_if_unchanged`).
    ///
    /// Short-circuits lock-free when `now_ns == 0` (fail-closed on clock
    /// failure without evicting any live token) or when `shard_probe_counts[idx]`
    /// is 0 (zero nested mutex locks in the empty steady state).
    ///
    /// Returns `true` iff an unexpired token with `probed_at_ns != 0` existed
    /// and was either key-only (`mac == None`) or MAC-bound to `candidate`
    /// (`mac == Some(candidate)`), removing it atomically so a single probe
    /// cannot authorize two concurrent updates. Expired tokens are cleaned up
    /// in place; live tokens bound to a different MAC are left untouched
    /// (#15097/#19231).
    fn take_matching_neighbor_probe_at_idx(
        &self,
        idx: usize,
        key: &(i32, IpAddr),
        candidate: [u8; 6],
        now_ns: u64,
    ) -> bool {
        if now_ns == 0 || self.shard_probe_counts[idx].load(Ordering::Acquire) == 0 {
            return false;
        }
        let mut shard = self
            .arp_solicited_at
            .shard_at(idx)
            .get()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match shard.get(key).copied() {
            Some(probed) => {
                if probed.probed_at_ns == 0 {
                    return false;
                }
                if now_ns.saturating_sub(probed.probed_at_ns) > ARP_SOLICITED_WINDOW_NS {
                    shard.remove(key);
                    self.shard_probe_counts[idx].store(shard.len() as u32, Ordering::Release);
                    return false;
                }
                let matches_mac = match probed.mac {
                    None => true,
                    Some(bound) => bound == candidate,
                };
                if matches_mac {
                    shard.remove(key);
                    self.shard_probe_counts[idx].store(shard.len() as u32, Ordering::Release);
                }
                matches_mac
            }
            None => false,
        }
    }

    /// #15247 (A66-03) / #19230: atomic XSK NDP-NA learn with an RX-style
    /// lease, static-table prior awareness, and firewall-side probe-token
    /// gating.
    ///
    /// Never trusts the NA's wire Solicited (`S`) flag alone as proof that
    /// this firewall solicited the neighbor: replacing a live differing LLA
    /// (whether currently held in `dynamic_neighbors` or only in the static
    /// snapshot `forwarding.neighbors` passed as `static_prior_mac`) requires
    /// BOTH `override_flag && wire_solicited` AND an unexpired MAC-compatible
    /// firewall probe token (`record_neighbor_probe` /
    /// `record_neighbor_probe_for_mac`), checked and consumed atomically
    /// under `shards[idx] -> arp_solicited_at[idx]`.
    ///
    /// - Same-MAC refresh on a dynamic record: single `get_mut` probe, advances
    ///   `last_seen_ns` (and RX lease if already leased) without locking or
    ///   consuming any probe token (#13661/#15769/#19231), returns `Some(false)`.
    /// - Same-MAC refresh on a static-only record (`prior == None`,
    ///   `static_prior_mac == Some(val.mac)`): returns `Some(false)` without
    ///   inserting a leased dynamic shadow or programming `NUD_STALE` (preserving
    ///   kernel `NUD_PERMANENT`/`NUD_REACHABLE`).
    /// - Differing MAC (dynamic or static-only) without `override_flag &&
    ///   wire_solicited` or without a matching unexpired probe token: returns
    ///   `None` with zero side effects (no map mutation, no shard-epoch bump,
    ///   no `insert_generation` bump).
    /// - First learn (`prior == None` and `static_prior_mac == None`): enforces
    ///   `MAX_DYNAMIC_NEIGHBORS_PER_SHARD` (#5673), inserts with an RX lease
    ///   (#15247), and consumes any matching probe token so a subsequent
    ///   spoofed `S=1|O=1` NA cannot ride the leftover token.
    pub(crate) fn insert_ndp_na_if_override_allows_at(
        &self,
        key: (i32, IpAddr),
        val: NeighborEntry,
        override_flag: bool,
        wire_solicited: bool,
        static_prior_mac: Option<[u8; 6]>,
        now_ns: u64,
    ) -> Option<bool> {
        let idx = shard_idx(&key);
        let mut shard = self.lock_shard(idx);
        if let Some(record) = shard.get_mut(&key) {
            if record.is_permanent() {
                return if record.entry.mac == val.mac {
                    Some(false)
                } else {
                    None
                };
            }
            if record.entry.mac == val.mac {
                if record.is_peer_synced() {
                    // #18621: local XSK NA confirms the peer-synced hint;
                    // promote to a locally-observed XSK-learned binding,
                    // consume any matching probe token, and return Some(true)
                    // (without bumping shard_mac_epochs since MAC is unchanged)
                    // so add_kernel_neighbor programs the local kernel once.
                    let _ = self.take_matching_neighbor_probe_at_idx(idx, &key, val.mac, now_ns);
                    *record = NeighborRecord::xsk_learned(val, now_ns);
                    return Some(true);
                }
                record.last_seen_ns = record.last_seen_ns.max(now_ns);
                if record.last_rx_learned_ns.is_some() {
                    record.last_rx_learned_ns =
                        record.last_rx_learned_ns.map(|seen| seen.max(now_ns));
                }
                return Some(false);
            }
            if record.is_peer_synced()
                && !static_prior_mac.is_some_and(|static_mac| static_mac != val.mac)
            {
                // #18621: peer-synced standby hint is unpinned (absent a
                // conflicting static snapshot binding); bypass unsolicited-NA
                // refusal, consume any matching probe token, bump the shard
                // epoch, and fall through to insert the XSK-learned binding.
                let _ = self.take_matching_neighbor_probe_at_idx(idx, &key, val.mac, now_ns);
                self.bump_shard_epoch(idx);
            } else {
                // #9893/#11069/#19230: replacing a live differing LLA requires
                // wire O=1, wire S=1, AND an atomic one-shot match against
                // firewall-side probe evidence (`arp_solicited_at`).
                if !(override_flag && wire_solicited)
                    || !self.take_matching_neighbor_probe_at_idx(idx, &key, val.mac, now_ns)
                {
                    return None;
                }
                self.bump_shard_epoch(idx);
            }
        } else if let Some(static_mac) = static_prior_mac {
            if static_mac == val.mac {
                // Static-only live binding already matches this NA: do not
                // downgrade kernel NUD_PERMANENT/NUD_REACHABLE to NUD_STALE
                // and do not consume any active probe token.
                return Some(false);
            }
            if !(override_flag && wire_solicited)
                || !self.take_matching_neighbor_probe_at_idx(idx, &key, val.mac, now_ns)
            {
                return None;
            }
            self.bump_shard_epoch(idx);
        } else {
            if shard.len() >= MAX_DYNAMIC_NEIGHBORS_PER_SHARD {
                self.learn_cap_drops.fetch_add(1, Ordering::Relaxed);
                return Some(false);
            }
            // First learn: consume any matching one-shot probe token so a
            // follow-up spoofed S=1|O=1 NA cannot immediately hijack the
            // newly-created binding using the same probe window.
            let _ = self.take_matching_neighbor_probe_at_idx(idx, &key, val.mac, now_ns);
        }
        shard.insert(key, NeighborRecord::xsk_learned(val, now_ns));
        drop(shard);
        self.clear_verified_dropped_mac_if_matching(&key, val.mac);
        // #7156: AFTER the map write, Release-ordered — a worker that observes
        // this generation is guaranteed to see the entry it announces.
        self.insert_generation.fetch_add(1, Ordering::Release);
        Some(true)
    }

    /// #9893: internal low-level Override/solicited CAS under the key's shard
    /// lock. Callers (`insert_if_changed`, `insert_arp_reply_if_solicited_allows`)
    /// MUST have already verified firewall-side solicitation before passing
    /// `solicited = true`; production XSK NDP-NA paths MUST call
    /// `insert_ndp_na_if_override_allows_at` instead (#19230).
    /// Returns `None` when `!effective_override` meets a live differing MAC.
    /// Otherwise inserts (same-MAC refresh → `Some(false)`, cap refusal →
    /// `Some(false)`, first insert / MAC change → `Some(true)` with the
    /// #3048/#5147/#5673/#7156 side effects) and returns `Some(changed)`.
    fn insert_ndp_na_if_override_allows(
        &self,
        key: (i32, IpAddr),
        val: NeighborEntry,
        override_flag: bool,
        solicited: bool,
    ) -> Option<bool> {
        self.insert_ndp_na_if_override_allows_inner(key, val, override_flag, solicited, None)
    }

    fn insert_ndp_na_if_override_allows_inner(
        &self,
        key: (i32, IpAddr),
        val: NeighborEntry,
        override_flag: bool,
        solicited: bool,
        learn_now_ns: Option<u64>,
    ) -> Option<bool> {
        let idx = shard_idx(&key);
        let mut shard = self.lock_shard(idx);
        let prior = shard.get(&key).copied();
        if let Some(p) = prior
            && p.is_permanent()
        {
            return if p.entry.mac == val.mac {
                Some(false)
            } else {
                None
            };
        }
        let prior_mac = prior.map(|existing| existing.entry.mac);
        let prior_peer_synced = prior.is_some_and(NeighborRecord::is_peer_synced);
        // #11069: an UNSOLICITED Override=1 NA gets Override=0 semantics
        // (ARP #10704 parity): it may create or refresh, never replace a
        // live differing LLA — the unsolicited-NA next-hop hijack primitive.
        // #18621: a peer-synced standby hint is unpinned, so local kernel/ARP
        // writes unconditionally overwrite it without #10704/#19231 refusal.
        let effective_override = (override_flag && solicited) || prior_peer_synced;
        // #9893 CAS: Override=0 creates or refreshes but never replaces a
        // live differing LLA. Under the same lock as the write below.
        if !effective_override && prior_mac.is_some_and(|old| old != val.mac) {
            // No counter bump here: the single counting point is the
            // caller's report (report_na_unsolicited_override_refusal),
            // mirroring the ARP path — bumping here AND there would count
            // each production refusal twice, and ARP callers funneling
            // through this gate must never inflate the NA counter.
            return None;
        }
        if prior_mac == Some(val.mac) {
            if prior_peer_synced {
                // #18621: local confirmation matching a peer-synced hint
                // promotes it immediately and clears NEIGH_FLAG_PEER_SYNCED.
                // XSK learns (learn_now_ns == Some) consume any matching probe
                // token and return Some(true) (without bumping shard_mac_epochs
                // since MAC is unchanged) so add_kernel_neighbor programs the
                // local kernel once; kernel-monitor callers keep Some(false).
                let (record, changed) = match learn_now_ns {
                    Some(now_ns) => {
                        let _ =
                            self.take_matching_neighbor_probe_at_idx(idx, &key, val.mac, now_ns);
                        (NeighborRecord::xsk_learned(val, now_ns), true)
                    }
                    None => (NeighborRecord::authoritative(val), false),
                };
                shard.insert(key, record);
                drop(shard);
                self.clear_verified_dropped_mac_if_matching(&key, val.mac);
                return Some(changed);
            }
            // #15247: an XSK re-advert refreshes the lease so a live
            // neighbor is not aged out; kernel-monitor refreshes (None)
            // leave the record authoritative. #15769: refresh ONLY an
            // already-leased record (mirrors `refresh_rx_learned_pair`)
            // — stamping `Some(now)` onto a lease-free kernel-backed
            // record demoted it to a 60s RX lease that then aged out
            // with no kernel reprogram (this arm returns Some(false)).
            // #19231: always advance `last_seen_ns` on matching MAC so
            // held-MAC verification observes XSK ARP/NA liveness even
            // on kernel-backed entries.
            if let Some(now_ns) = learn_now_ns
                && let Some(record) = shard.get_mut(&key)
            {
                record.last_seen_ns = record.last_seen_ns.max(now_ns);
                if record.last_rx_learned_ns.is_some() {
                    record.last_rx_learned_ns =
                        record.last_rx_learned_ns.map(|seen| seen.max(now_ns));
                }
            }
            drop(shard);
            self.clear_verified_dropped_mac_if_matching(&key, val.mac);
            return Some(false);
        }
        // #5673: a NEW learn (no prior entry for this key) that would grow
        // the shard past the per-shard cap is refused — the spoofed-source
        // pre-policy flood bound. This arm is the RX ARP-reply / NDP-NA
        // data-path learn (poll_stages.rs); an attacker can flood distinct
        // learnable source IPs here just as on the transit-source arm, and
        // both share this map. An UPDATE to an existing neighbor
        // (`prior_mac.is_some()`, e.g. a real MAC failover) is not growth and
        // is never refused, so a legitimate learned neighbor keeps working.
        if prior_mac.is_none() && shard.len() >= MAX_DYNAMIC_NEIGHBORS_PER_SHARD {
            self.learn_cap_drops.fetch_add(1, Ordering::Relaxed);
            return Some(false);
        }
        // #3048: a genuine MAC CHANGE (an existing entry whose hwaddr is
        // being replaced by a different one) invalidates any flow-cache
        // forwarding descriptor that captured the old MAC. Advance the
        // epoch so the worker fast path evicts those entries on their next
        // hit. A FIRST insert (`prior_mac == None`) does NOT advance it:
        // no cached flow can hold a stale MAC for a neighbor that did not
        // exist. The same-MAC refresh case already returned above.
        if let Some(old_mac) = prior_mac {
            debug_assert_ne!(old_mac, val.mac, "same-MAC case must have returned early");
            // #5147: bump only THIS neighbor's shard epoch, so a change here
            // does not invalidate cached flows resolved to other shards.
            self.bump_shard_epoch(idx);
        }
        let record = match learn_now_ns {
            Some(now_ns) => NeighborRecord::xsk_learned(val, now_ns),
            None => NeighborRecord::authoritative(val),
        };
        shard.insert(key, record);
        drop(shard);
        self.clear_verified_dropped_mac_if_matching(&key, val.mac);
        // #7156: AFTER the map write, Release-ordered — a worker that observes
        // this generation is guaranteed to see the entry it announces.
        self.insert_generation.fetch_add(1, Ordering::Release);
        Some(true)
    }

    /// Remove `key` if present and return whether it was actually removed.
    /// A successful removal advances that neighbor's shard epoch so cached
    /// descriptors cannot keep forwarding through the deleted member.
    pub(crate) fn remove_if_present(&self, key: &(i32, IpAddr)) -> bool {
        let shard_idx = shard_idx(key);
        let mut shard = self.lock_shard(shard_idx);
        if shard.get(key).is_some_and(|r| r.is_permanent()) {
            return false;
        }
        let removed = shard.remove(key).is_some();
        if removed {
            self.bump_shard_epoch(shard_idx);
        }
        removed
    }

    /// #18621: single-lock remove that leaves `PEER_SYNCED` entries untouched
    /// with zero epoch bump (returning `None`). Used when Linux emits a
    /// transient `RTM_NEWNEIGH(NUD_INCOMPLETE)` during an in-flight takeover
    /// warm-pass ARP/ND solicitation so the peer-synced hint continues
    /// forwarding until local confirmation arrives or `NUD_FAILED`/`NUD_NOARP`/
    /// `RTM_DELNEIGH` fires. Non-`PEER_SYNCED` entries are removed and bump
    /// their shard epoch.
    pub(crate) fn remove_if_not_peer_synced(&self, key: &(i32, IpAddr)) -> Option<NeighborEntry> {
        let idx = shard_idx(key);
        let mut shard = self.lock_shard(idx);
        if shard
            .get(key)
            .is_some_and(|r| r.is_peer_synced() || r.is_permanent())
        {
            return None;
        }
        let removed = shard.remove(key).map(|r| r.entry);
        if removed.is_some() {
            self.bump_shard_epoch(idx);
        }
        removed
    }
    /// #16505: remove `key` only if it still maps to `expected_mac`.
    /// Used when a held-MAC verification probe went unanswered: the
    /// binding must be dropped so fresh resolution can adopt the new
    /// MAC, but a concurrent genuine update to a different MAC must
    /// not be clobbered.
    pub(crate) fn remove_if_mac_matches(
        &self,
        key: &(i32, IpAddr),
        expected_mac: [u8; 6],
    ) -> bool {
        let idx = shard_idx(key);
        let mut shard = self.lock_shard(idx);
        if shard
            .get(key)
            .is_some_and(|r| !r.is_permanent() && r.entry.mac == expected_mac)
        {
            shard.remove(key);
            self.bump_shard_epoch(idx);
            true
        } else {
            false
        }
    }

    /// #19231: atomically remove `key` only if it still maps to `expected_mac`
    /// AND has not been observed alive (`last_seen_ns`) after `unseen_since_ns`.
    /// Closes any TOCTOU between an XSK worker's RX liveness refresh and a
    /// verification-window expiry drop.
    pub(crate) fn remove_if_mac_matches_unseen_since(
        &self,
        key: &(i32, IpAddr),
        expected_mac: [u8; 6],
        unseen_since_ns: u64,
    ) -> bool {
        let idx = shard_idx(key);
        let mut shard = self.lock_shard(idx);
        if shard.get(key).is_some_and(|r| {
            !r.is_permanent() && r.entry.mac == expected_mac && r.last_seen_ns <= unseen_since_ns
        }) {
            shard.remove(key);
            self.bump_shard_epoch(idx);
            true
        } else {
            false
        }
    }

    /// #19231: read the latest monotonic liveness timestamp recorded for
    /// `(key, expected_mac)`. Cold monitor-side check only.
    pub(crate) fn last_seen_ns_for_mac(
        &self,
        key: &(i32, IpAddr),
        expected_mac: [u8; 6],
    ) -> Option<u64> {
        self.lock_shard(shard_idx(key))
            .get(key)
            .filter(|r| r.entry.mac == expected_mac)
            .map(|r| r.last_seen_ns)
    }

    /// #19231: read `(entry, last_seen_ns)` under one shard lock for the
    /// periodic held-MAC verification sweep.
    pub(crate) fn get_with_last_seen(&self, key: &(i32, IpAddr)) -> Option<(NeighborEntry, u64)> {
        self.lock_shard(shard_idx(key))
            .get(key)
            .map(|r| (r.entry, r.last_seen_ns))
    }

    /// #19231: record on `NeighborRecord` that the Linux kernel neighbor table
    /// diverged to a refused differing MAC while the dataplane holds `held_mac`.
    /// Stored per-record inside the shard so it never expires at 60 s and
    /// cannot be evicted by a 4,096-key verification-map flood.
    pub(crate) fn note_kernel_neighbor_divergence(&self, key: (i32, IpAddr), held_mac: [u8; 6]) {
        let mut shard = self.lock_shard(shard_idx(&key));
        if let Some(record) = shard.get_mut(&key)
            && record.entry.mac == held_mac
            && !record.is_peer_synced()
        {
            record.set_flag(NEIGH_FLAG_KERNEL_DIVERGED, true);
        }
    }

    /// #19231: true iff the held record for `key` currently has `entry.mac ==
    /// held_mac` and `NEIGH_FLAG_KERNEL_DIVERGED` set (never expires at 60 s
    /// and immune to 4,096-key verification-table saturation).
    pub(crate) fn is_kernel_diverged_for_held(
        &self,
        key: &(i32, IpAddr),
        held_mac: [u8; 6],
    ) -> bool {
        self.lock_shard(shard_idx(key))
            .get(key)
            .is_some_and(|r| r.entry.mac == held_mac && r.is_kernel_diverged())
    }

    /// #19232: mark a held neighbor record as evicted by Linux kernel GC while
    /// still in a usable NUD state (matching `held_mac`). Protects the live
    /// binding across Go's debounced `NeighborReplace: true` while active
    /// held-MAC verification runs and kernel re-probing restores the entry.
    /// Does NOT fabricate `last_seen_ns`: active verification protects the
    /// entry while probing, and only genuine wire replies advance `last_seen_ns`.
    pub(crate) fn note_kernel_gc_eviction(&self, key: (i32, IpAddr), held_mac: [u8; 6]) {
        let mut shard = self.lock_shard(shard_idx(&key));
        if let Some(record) = shard.get_mut(&key)
            && record.entry.mac == held_mac
            && !record.is_peer_synced()
        {
            record.set_flag(NEIGH_FLAG_KERNEL_GC_EVICTED, true);
        }
    }

    /// #19232: true iff the held record for `key` currently carries `held_mac`
    /// with an active kernel GC-eviction mark.
    pub(crate) fn is_kernel_gc_evicted_for_held(
        &self,
        key: &(i32, IpAddr),
        held_mac: [u8; 6],
    ) -> bool {
        self.lock_shard(shard_idx(key))
            .get(key)
            .is_some_and(|r| r.entry.mac == held_mac && r.is_kernel_gc_evicted())
    }

    /// #19232: true iff `key` holds `held_mac` under active kernel GC-eviction
    /// protection — either active held-MAC verification is still running (will
    /// drop at 5 s if silent), or liveness was confirmed within
    /// `KERNEL_GC_EVICTION_GRACE_NS`.
    pub(crate) fn is_gc_eviction_protected_for_held(
        &self,
        key: &(i32, IpAddr),
        held_mac: [u8; 6],
        now_ns: u64,
    ) -> bool {
        let record = {
            let shard = self.lock_shard(shard_idx(key));
            shard.get(key).copied()
        };
        let Some(r) = record else {
            return false;
        };
        if r.entry.mac != held_mac || !r.is_kernel_gc_evicted() {
            return false;
        }
        if self.has_active_verification_for_held(key, held_mac) {
            return true;
        }
        r.last_seen_ns != 0 && now_ns.saturating_sub(r.last_seen_ns) < KERNEL_GC_EVICTION_GRACE_NS
    }

    /// #19232: expire `kernel_gc_evicted` entries that have outlived
    /// `KERNEL_GC_EVICTION_GRACE_NS` without kernel re-confirmation and without
    /// an active held-MAC verification in flight. Prevents a host that replied
    /// once during verification and then died (or never re-entered the kernel
    /// table) from staying cached indefinitely in `dynamic_neighbors`.
    ///
    /// Lock ordering: snapshots `refused_probe_verifications` FIRST, releases
    /// it, then acquires shard locks one by one (never nested).
    pub(crate) fn age_expired_gc_evicted_neighbors(&self, now_ns: u64) -> usize {
        let active_verifications: FastMap<(i32, IpAddr), [u8; 6]> =
            if self.active_verifications.load(Ordering::Acquire) != 0 {
                let map = self
                    .refused_probe_verifications
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                map.iter().map(|(&k, v)| (k, v.held_mac)).collect()
            } else {
                FastMap::default()
            };
        let mut removed = 0;
        for idx in 0..NUM_SHARDS {
            let mut shard = self.lock_shard(idx);
            let before = shard.len();
            shard.retain(|key, record| {
                if record.is_permanent() || !record.is_kernel_gc_evicted() {
                    return true;
                }
                if active_verifications
                    .get(key)
                    .is_some_and(|&mac| mac == record.entry.mac)
                {
                    return true;
                }
                record.last_seen_ns != 0
                    && now_ns.saturating_sub(record.last_seen_ns) < KERNEL_GC_EVICTION_GRACE_NS
            });
            let shard_removed = before - shard.len();
            if shard_removed != 0 {
                self.bump_shard_epoch(idx);
                removed += shard_removed;
            }
        }
        removed
    }

    /// #18621: true iff `key` currently holds an unconfirmed peer-synced
    /// standby neighbor hint.
    pub(crate) fn is_peer_synced(&self, key: &(i32, IpAddr)) -> bool {
        self.lock_shard(shard_idx(key))
            .get(key)
            .is_some_and(|r| r.is_peer_synced())
    }

    /// #18621: true iff `key` is present AND locally confirmed (not a
    /// peer-synced standby hint). Used by `Coordinator::queue_warm_pass` so
    /// RG takeover still solicits local ARP/ND confirmation in the background
    /// while first packets hit the peer-synced hint with zero misses.
    pub(crate) fn contains_locally_confirmed(&self, key: &(i32, IpAddr)) -> bool {
        self.lock_shard(shard_idx(key))
            .get(key)
            .is_some_and(|r| !r.is_peer_synced())
    }

    /// #18621: single-lock read returning `Some(entry)` iff `key` is present
    /// AND locally confirmed (`!is_peer_synced()`). Eliminates double-lock
    /// `is_peer_synced` + `get` TOCTOU windows.
    pub(crate) fn get_locally_confirmed(&self, key: &(i32, IpAddr)) -> Option<NeighborEntry> {
        self.lock_shard(shard_idx(key))
            .get(key)
            .filter(|r| !r.is_peer_synced())
            .map(|r| r.entry)
    }

    /// #18621: atomically reconcile peer-synced standby neighbor hints for
    /// `target_ifindexes` against `entries`.
    ///
    /// Invariants:
    /// - NEVER overwrites or removes a locally confirmed entry
    ///   (`!is_peer_synced()`).
    /// - Removes stale `PEER_SYNCED` entries on `target_ifindexes` that are
    ///   absent from `entries`, bumping only affected shard epochs.
    /// - Inserts/refreshes `PEER_SYNCED` entries with deadline
    ///   `now_ns + PEER_SYNCED_NEIGHBOR_MAX_AGE_NS` (90 s), enforcing the
    ///   aggregate `MAX_STANDBY_NEIGHBORS` (4096) and per-shard caps.
    /// - Bumps `insert_generation` when any new entry is installed or MAC
    ///   changes.
    #[cfg(test)]
    pub(crate) fn bulk_sync_standby_neighbors(
        &self,
        target_ifindexes: &FastSet<i32>,
        entries: &[(i32, IpAddr, NeighborEntry)],
        now_ns: u64,
    ) -> usize {
        self.bulk_sync_standby_neighbors_with_ttls(target_ifindexes, entries, now_ns, None)
    }

    /// #18621 / #20857: atomically reconcile peer-synced standby neighbor hints
    /// with optional per-ifindex remaining replay TTLs.
    ///
    /// When `replay_ttl_ns_by_ifindex` is `None` (fresh peer observation),
    /// entries receive `now_ns + PEER_SYNCED_NEIGHBOR_MAX_AGE_NS` (90 s).
    /// When `Some(ttls)` (cache replay), each entry is bounded by
    /// `now_ns + ttls[ifindex].min(PEER_SYNCED_NEIGHBOR_MAX_AGE_NS)`, entries
    /// with 0 remaining TTL are pruned rather than installed, and an existing
    /// same-MAC `PEER_SYNCED` record's deadline is clamped via `min` so replay
    /// can never extend an earlier deadline.
    pub(crate) fn bulk_sync_standby_neighbors_with_ttls(
        &self,
        target_ifindexes: &FastSet<i32>,
        entries: &[(i32, IpAddr, NeighborEntry)],
        now_ns: u64,
        replay_ttl_ns_by_ifindex: Option<&FastMap<i32, u64>>,
    ) -> usize {
        if target_ifindexes.is_empty() {
            return 0;
        }
        let mut incoming: FastMap<(i32, IpAddr), (NeighborEntry, u64, bool)> = FastMap::default();
        incoming.reserve(entries.len().min(MAX_STANDBY_NEIGHBORS));
        let fresh_expires_at_ns = now_ns.saturating_add(PEER_SYNCED_NEIGHBOR_MAX_AGE_NS);
        for &(ifindex, ip, entry) in entries {
            if !target_ifindexes.contains(&ifindex) {
                continue;
            }
            let (expires_at_ns, clamp_existing) = match replay_ttl_ns_by_ifindex {
                Some(ttls) => {
                    let ttl_ns = ttls
                        .get(&ifindex)
                        .copied()
                        .unwrap_or(0)
                        .min(PEER_SYNCED_NEIGHBOR_MAX_AGE_NS);
                    if ttl_ns == 0 {
                        continue;
                    }
                    (now_ns.saturating_add(ttl_ns), true)
                }
                None => (fresh_expires_at_ns, false),
            };
            if incoming.len() >= MAX_STANDBY_NEIGHBORS && !incoming.contains_key(&(ifindex, ip)) {
                break;
            }
            incoming.insert((ifindex, ip), (entry, expires_at_ns, clamp_existing));
        }

        let (applied, inserted_any) = self.with_all_shards(|bulk| {
            let mut changed_shards = [false; NUM_SHARDS];
            let mut total_peer_synced: usize = 0;

            // Pass 1: prune stale PEER_SYNCED entries on target_ifindexes and
            // count surviving PEER_SYNCED entries across all shards.
            for (idx, shard) in bulk.guards.iter_mut().enumerate() {
                let before = shard.len();
                shard.retain(|key, record| {
                    if !record.is_peer_synced() {
                        return true;
                    }
                    if target_ifindexes.contains(&key.0) && !incoming.contains_key(key) {
                        return false;
                    }
                    true
                });
                if shard.len() != before {
                    changed_shards[idx] = true;
                }
                total_peer_synced += shard.values().filter(|r| r.is_peer_synced()).count();
            }

            // Pass 2: insert or refresh PEER_SYNCED entries without ever
            // overwriting a locally confirmed record.
            let mut applied = 0usize;
            let mut inserted_any = false;
            for (key, (entry, expires_at_ns, clamp_existing)) in incoming {
                let idx = shard_idx(&key);
                let shard = &mut bulk.guards[idx];
                if let Some(existing) = shard.get_mut(&key) {
                    if !existing.is_peer_synced() {
                        // Locally confirmed entry always wins.
                        continue;
                    }
                    let mac_changed = existing.entry.mac != entry.mac;
                    if mac_changed {
                        changed_shards[idx] = true;
                        inserted_any = true;
                    }
                    existing.entry = entry;
                    existing.last_rx_learned_ns = None;
                    existing.last_seen_ns = if clamp_existing && !mac_changed {
                        existing.last_seen_ns.min(expires_at_ns)
                    } else {
                        expires_at_ns
                    };
                    existing.flags = NEIGH_FLAG_PEER_SYNCED;
                    applied += 1;
                } else {
                    if total_peer_synced >= MAX_STANDBY_NEIGHBORS
                        || shard.len() >= MAX_DYNAMIC_NEIGHBORS_PER_SHARD
                    {
                        continue;
                    }
                    shard.insert(key, NeighborRecord::peer_synced(entry, expires_at_ns));
                    total_peer_synced += 1;
                    applied += 1;
                    inserted_any = true;
                }
            }

            for (shard, &changed) in changed_shards.iter().enumerate() {
                if changed {
                    self.bump_shard_epoch(shard);
                }
            }
            (applied, inserted_any)
        });
        self.bump_insert_generation_9071(inserted_any);
        applied
    }

    /// #18621: clamp the remaining TTL of every `PEER_SYNCED` entry on
    /// `ifindexes` to at most `now_ns + grace_ns` (typically
    /// `PEER_SYNCED_POST_PROMOTE_GRACE_NS = 30 s`) when their owning RG
    /// activates locally. Never extends an already-shorter deadline.
    pub(crate) fn clamp_peer_synced_ttl_for_ifindexes(
        &self,
        ifindexes: &FastSet<i32>,
        now_ns: u64,
        grace_ns: u64,
    ) -> usize {
        if ifindexes.is_empty() {
            return 0;
        }
        let max_deadline = now_ns.saturating_add(grace_ns);
        let mut clamped = 0usize;
        for idx in 0..NUM_SHARDS {
            let mut shard = self.lock_shard(idx);
            for (key, record) in shard.iter_mut() {
                if record.is_peer_synced()
                    && ifindexes.contains(&key.0)
                    && record.last_seen_ns > max_deadline
                {
                    record.last_seen_ns = max_deadline;
                    clamped += 1;
                }
            }
        }
        clamped
    }

    /// #18621: expire `PEER_SYNCED` standby neighbor hints whose monotonic
    /// deadline has elapsed (`now_ns >= last_seen_ns`). Advances only affected
    /// shard epochs so cached flows stop using expired hints.
    pub(crate) fn age_expired_peer_synced_neighbors(&self, now_ns: u64) -> usize {
        let mut removed = 0usize;
        for idx in 0..NUM_SHARDS {
            let mut shard = self.lock_shard(idx);
            let before = shard.len();
            shard.retain(|_, record| {
                record.is_permanent() || !record.is_peer_synced() || now_ns < record.last_seen_ns
            });
            let shard_removed = before - shard.len();
            if shard_removed != 0 {
                self.bump_shard_epoch(idx);
                removed += shard_removed;
            }
        }
        removed
    }

    /// #18621: remove every `PEER_SYNCED` standby neighbor hint across all
    /// shards (used when transitioning HA -> standalone via `update_ha_state(&[])`),
    /// bumping affected shard epochs and `epoch_version`.
    pub(crate) fn purge_all_peer_synced_neighbors(&self) -> usize {
        let mut removed = 0usize;
        for idx in 0..NUM_SHARDS {
            let mut shard = self.lock_shard(idx);
            let before = shard.len();
            shard.retain(|_, record| !record.is_peer_synced());
            let shard_removed = before - shard.len();
            if shard_removed != 0 {
                self.bump_shard_epoch(idx);
                removed += shard_removed;
            }
        }
        removed
    }

    pub(crate) fn has_active_verification_for_held(
        &self,
        key: &(i32, IpAddr),
        held_mac: [u8; 6],
    ) -> bool {
        if self.active_verifications.load(Ordering::Acquire) == 0 {
            return false;
        }
        let map = self
            .refused_probe_verifications
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.get(key).is_some_and(|v| v.held_mac == held_mac)
    }

    /// #19231: observe a wire-level ARP Reply or solicited NDP NA matching
    /// `(key, mac)` on the active-verification `AF_PACKET` RX observer.
    /// Advances `last_seen_ns` under the shard lock (preserving
    /// `kernel_diverged` until the kernel itself confirms `mac`) and disarms
    /// any active verification for `(key, mac)`. Returns `true` iff `key`
    /// currently held `mac`.
    pub(crate) fn observe_held_mac_reply(
        &self,
        key: &(i32, IpAddr),
        mac: [u8; 6],
        now_ns: u64,
    ) -> bool {
        let matched = {
            let mut shard = self.lock_shard(shard_idx(key));
            if let Some(record) = shard.get_mut(key)
                && record.entry.mac == mac
            {
                record.last_seen_ns = record.last_seen_ns.max(now_ns);
                true
            } else {
                false
            }
        };
        if matched && self.active_verifications.load(Ordering::Acquire) != 0 {
            let mut map = self
                .refused_probe_verifications
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if map.get(key).is_some_and(|v| v.held_mac == mac) {
                map.remove(key);
                self.active_verifications
                    .store(map.len(), Ordering::Release);
            }
        }
        matched
    }

    /// #16505 / #19231: pure state transition for active held-MAC verification
    /// on a refused kernel `NUD_PROBE` (or diverged `NUD_FAILED`/`RTM_DELNEIGH`).
    /// Returns `(action, verify_started_ns, last_attempt_ns)`.
    ///
    /// On `DropHeld`, leaves the verification entry in the table until the
    /// caller confirms `remove_if_mac_matches_unseen_since` succeeded; if a
    /// concurrent liveness update wins the race, the caller disarms instead.
    ///
    /// Fails closed whenever:
    /// - `last_seen_ns > v.verify_started_ns` (`held_mac` proved liveness),
    /// - `v.solicits_sent == 0` (no wire solicitation ever left the host),
    /// - `now_ns - v.verify_started_ns >= REFUSED_PROBE_VERIFY_MAX_AGE_NS`
    ///   (ancient stale episode restarts instead of immediately dropping), or
    /// - the bounded active-verification table is full of live entries.
    pub(crate) fn refused_probe_action_inner(
        &self,
        key: (i32, IpAddr),
        held_mac: [u8; 6],
        now_ns: u64,
        last_seen_ns: u64,
    ) -> (RefusedProbeAction, u64, u64) {
        let mut map = self
            .refused_probe_verifications
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let outcome = match map.get_mut(&key) {
            Some(v) if v.held_mac == held_mac => {
                if last_seen_ns > v.verify_started_ns
                    || now_ns.saturating_sub(v.verify_started_ns) >= REFUSED_PROBE_VERIFY_MAX_AGE_NS
                {
                    let prev_attempt = v.last_attempt_ns;
                    v.verify_started_ns = now_ns.max(1);
                    v.solicits_sent = 0;
                    (
                        RefusedProbeAction::VerifyRestarted,
                        v.verify_started_ns,
                        prev_attempt,
                    )
                } else if now_ns.saturating_sub(v.verify_started_ns) >= ARP_SOLICITED_WINDOW_NS {
                    if v.solicits_sent > 0 {
                        (
                            RefusedProbeAction::DropHeld,
                            v.verify_started_ns,
                            v.last_attempt_ns,
                        )
                    } else {
                        // Fail closed: no unicast solicitation transmitted on
                        // the wire. Preserve `last_attempt_ns` so failed-TX
                        // retries still honor the 1.5 s cooldown.
                        let prev_attempt = v.last_attempt_ns;
                        v.verify_started_ns = now_ns.max(1);
                        (
                            RefusedProbeAction::VerifyRestarted,
                            v.verify_started_ns,
                            prev_attempt,
                        )
                    }
                } else {
                    (
                        RefusedProbeAction::VerifyPending,
                        v.verify_started_ns,
                        v.last_attempt_ns,
                    )
                }
            }
            Some(v) => {
                let started = now_ns.max(1);
                *v = HeldMacVerification {
                    held_mac,
                    verify_started_ns: started,
                    last_attempt_ns: 0,
                    solicits_sent: 0,
                };
                (RefusedProbeAction::VerifyRestarted, started, 0)
            }
            None => {
                if map.len() >= REFUSED_PROBE_VERIFY_MAX_KEYS {
                    map.retain(|_, v| {
                        now_ns.saturating_sub(v.verify_started_ns) < REFUSED_PROBE_VERIFY_MAX_AGE_NS
                    });
                    if map.len() >= REFUSED_PROBE_VERIFY_MAX_KEYS {
                        return (RefusedProbeAction::VerifyPending, 0, 0);
                    }
                }
                let started = now_ns.max(1);
                map.insert(
                    key,
                    HeldMacVerification {
                        held_mac,
                        verify_started_ns: started,
                        last_attempt_ns: 0,
                        solicits_sent: 0,
                    },
                );
                (RefusedProbeAction::VerifyStarted, started, 0)
            }
        };
        self.active_verifications
            .store(map.len(), Ordering::Release);
        outcome
    }

    /// #19231: record a wire-solicitation attempt for `held_mac`. Always
    /// advances `last_attempt_ns` (enforcing the 1.5 s backoff even when TX
    /// fails) and increments `solicits_sent` ONLY when `succeeded == true`.
    pub(crate) fn mark_refused_probe_attempt(
        &self,
        key: &(i32, IpAddr),
        held_mac: [u8; 6],
        now_ns: u64,
        succeeded: bool,
    ) {
        let mut map = self
            .refused_probe_verifications
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(v) = map.get_mut(key)
            && v.held_mac == held_mac
        {
            v.last_attempt_ns = v.last_attempt_ns.max(now_ns);
            if succeeded {
                v.solicits_sent = v.solicits_sent.saturating_add(1);
            }
        }
    }

    /// #19231: convenience wrapper recording a successful wire solicitation.
    #[cfg(test)]
    pub(crate) fn mark_refused_probe_solicited(
        &self,
        key: &(i32, IpAddr),
        held_mac: [u8; 6],
        now_ns: u64,
    ) {
        self.mark_refused_probe_attempt(key, held_mac, now_ns, true);
    }

    /// #16505 / #19231: clear active verification state for `key`.
    pub(crate) fn clear_refused_probe_verification(&self, key: &(i32, IpAddr)) {
        if self.active_verifications.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut map = self
            .refused_probe_verifications
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.remove(key).is_some() {
            self.active_verifications
                .store(map.len(), Ordering::Release);
        }
    }

    /// #19231: clear `kernel_diverged` on `key`'s `NeighborRecord` in tests
    /// (production clears it atomically in `mark_kernel_backed_if_confirmed_at`
    /// and `insert_confirmed_if_unchanged`).
    #[cfg(test)]
    pub(crate) fn clear_kernel_neighbor_divergence(&self, key: &(i32, IpAddr)) {
        let mut shard = self.lock_shard(shard_idx(key));
        if let Some(record) = shard.get_mut(key) {
            record.set_flag(NEIGH_FLAG_KERNEL_DIVERGED, false);
        }
    }

    /// #19231: clear all active verification records (used on reconcile
    /// teardown alongside clearing all neighbor shards).
    pub(crate) fn clear_all_refused_probe_verifications(&self) {
        let mut map = self
            .refused_probe_verifications
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.clear();
        self.active_verifications.store(0, Ordering::Release);
        drop(map);
        self.clear_all_verified_dropped_macs();
    }

    /// #19231: cheap acquire check for the monitor loop and RX observer.
    #[inline]
    pub(crate) fn has_refused_probe_verifications(&self) -> bool {
        self.active_verifications.load(Ordering::Acquire) != 0
    }

    /// #19231: snapshot active verification records so the periodic monitor
    /// sweep can perform shard lookups and `AF_PACKET` transmissions outside
    /// the verification mutex.
    pub(crate) fn snapshot_refused_probe_verifications(
        &self,
    ) -> Vec<((i32, IpAddr), HeldMacVerification)> {
        if self.active_verifications.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        let map = self
            .refused_probe_verifications
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.iter().map(|(&k, &v)| (k, v)).collect()
    }

    /// #19231: remove an active verification record only if it still matches
    /// the snapshotted `(held_mac, verify_started_ns)`. Note that
    /// `NeighborRecord::kernel_diverged` is preserved independently until the
    /// kernel itself confirms `held_mac`.
    pub(crate) fn remove_refused_probe_verification_if_same(
        &self,
        key: &(i32, IpAddr),
        held_mac: [u8; 6],
        verify_started_ns: u64,
    ) {
        let mut map = self
            .refused_probe_verifications
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map
            .get(key)
            .is_some_and(|v| v.held_mac == held_mac && v.verify_started_ns == verify_started_ns)
        {
            map.remove(key);
            self.active_verifications
                .store(map.len(), Ordering::Release);
        }
    }

    #[cfg(test)]
    pub(crate) fn refused_probe_verification_pending(
        &self,
        key: &(i32, IpAddr),
        held_mac: [u8; 6],
    ) -> bool {
        let map = self
            .refused_probe_verifications
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.get(key).is_some_and(|v| v.held_mac == held_mac)
    }

    #[cfg(test)]
    pub(crate) fn refused_probe_solicits_sent(
        &self,
        key: &(i32, IpAddr),
        held_mac: [u8; 6],
    ) -> Option<u8> {
        let map = self
            .refused_probe_verifications
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.get(key)
            .filter(|v| v.held_mac == held_mac)
            .map(|v| v.solicits_sent)
    }

    /// Expire idle RX source-learned entries after the configured age plus
    /// coalescing grace. Manager-owned keys are excluded even if a packet
    /// learn temporarily wrote the same key into this map. Removal advances
    /// only the affected shard's MAC epoch so cached flows cannot continue
    /// forwarding to the aged MAC; it does not signal an insertion to pending
    /// neighbor sweeps.
    pub(crate) fn age_rx_learned_neighbors(
        &self,
        now_ns: u64,
        max_age_ns: u64,
        manager_keys: &FastSet<(i32, IpAddr)>,
    ) -> usize {
        let mut removed = 0;
        for idx in 0..NUM_SHARDS {
            let mut shard = self.lock_shard(idx);
            let before = shard.len();
            shard.retain(|key, record| {
                record.is_permanent()
                    || manager_keys.contains(key)
                    || !record.last_rx_learned_ns.is_some_and(|seen| {
                        now_ns.saturating_sub(seen)
                            >= max_age_ns.saturating_add(RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS)
                    })
            });
            let shard_removed = before - shard.len();
            if shard_removed != 0 {
                self.bump_shard_epoch(idx);
                removed += shard_removed;
            }
        }
        removed
    }

    /// A matching kernel monitor update proves that the current MAC is
    /// backed by the kernel neighbor table, so it no longer needs the RX
    /// source-learn lease.
    pub(crate) fn mark_kernel_backed_if_same(&self, key: &(i32, IpAddr), mac: [u8; 6]) {
        let mut shard = self.lock_shard(shard_idx(key));
        if let Some(record) = shard.get_mut(key)
            && record.entry.mac == mac
        {
            record.last_rx_learned_ns = None;
        }
    }

    /// #15769: promote a leased record to kernel-backed only on
    /// independent kernel confirmation. Monitor events whose NUD state
    /// the dataplane itself installs (`NUD_STALE`, #4475) must not clear
    /// a live lease: `add_kernel_neighbor` programs STALE and the
    /// monitor socket (bound to `RTNLGRP_NEIGH`) receives that install
    /// back as an RTM_NEWNEIGH notification, so an unsolicited XSK learn
    /// would otherwise self-promote. `confirmed == false` (STALE event on
    /// an already-leased entry) leaves the lease untouched. A STALE
    /// event on a lease-free or absent entry keeps the plain
    /// [`Self::mark_kernel_backed_if_same`] behavior — the entry, if
    /// any, is already authoritative.
    pub(crate) fn mark_kernel_backed_if_confirmed(
        &self,
        key: &(i32, IpAddr),
        mac: [u8; 6],
        confirmed: bool,
    ) {
        self.mark_kernel_backed_if_confirmed_at(key, mac, confirmed, 0);
    }

    /// #15769 / #19231: promote a leased record to kernel-backed on
    /// independent kernel confirmation and advance `last_seen_ns` on any
    /// matching kernel neighbor notification.
    pub(crate) fn mark_kernel_backed_if_confirmed_at(
        &self,
        key: &(i32, IpAddr),
        mac: [u8; 6],
        confirmed: bool,
        now_ns: u64,
    ) {
        let mut matched = false;
        {
            let mut shard = self.lock_shard(shard_idx(key));
            if let Some(record) = shard.get_mut(key)
                && record.entry.mac == mac
            {
                let was_peer_synced = record.is_peer_synced();
                if was_peer_synced {
                    // #18621: clear the future expiry deadline stored in
                    // `last_seen_ns` before promoting to locally confirmed.
                    record.last_seen_ns = now_ns;
                } else {
                    record.last_seen_ns = record.last_seen_ns.max(now_ns);
                }
                record.flags &= NEIGH_FLAG_PERMANENT;
                if confirmed || record.last_rx_learned_ns.is_none() || record.is_permanent() {
                    record.last_rx_learned_ns = None;
                }
                matched = true;
            }
        }
        if matched {
            self.clear_verified_dropped_mac_if_matching(key, mac);
        }
    }

    /// Refresh the lease monotonically for an unchanged RX-learned VLAN key
    /// pair. Returns false if any key disappeared or no longer maps to the
    /// packet's MAC, allowing the caller to fall through to the normal learn
    /// path.
    pub(crate) fn refresh_rx_learned_pair(
        &self,
        keys: &[(i32, IpAddr)],
        mac: [u8; 6],
        now_ns: u64,
    ) -> bool {
        for key in keys {
            let mut shard = self.lock_shard(shard_idx(key));
            let Some(record) = shard.get_mut(key) else {
                return false;
            };
            if record.entry.mac != mac {
                return false;
            }
            if record.is_peer_synced() {
                // #18621: active same-MAC RX traffic confirms the peer-synced
                // hint; promote to XSK-learned with current now_ns so live
                // post-failover hosts survive past the 30 s grace clamp.
                *record = NeighborRecord::xsk_learned(record.entry, now_ns);
            } else {
                record.last_seen_ns = record.last_seen_ns.max(now_ns);
                if record.last_rx_learned_ns.is_some() {
                    record.last_rx_learned_ns =
                        record.last_rx_learned_ns.map(|seen| seen.max(now_ns));
                }
            }
        }
        !keys.is_empty()
    }

    /// Lock every shard in shard-index order and run the closure with
    /// access to all of them. Used for atomic-vs-readers bulk
    /// operations: replace, clear, multi-key insert.
    ///
    /// Deadlock-free as long as every other caller that wants more
    /// than one shard locks in ascending shard-index order.
    ///
    /// **Non-reentrant**: the closure MUST NOT call any other method
    /// on the same `ShardedNeighborMap` (or any of its `Arc` clones) —
    /// every shard is already locked, so a per-key call would
    /// self-deadlock waiting on a shard the same thread holds.
    pub(crate) fn with_all_shards<R, F>(&self, f: F) -> R
    where
        F: FnOnce(&mut BulkShardGuard<'_>) -> R,
    {
        // Lock all 64 shards in ascending order. Use a Vec then convert
        // to a fixed-size array because MutexGuard doesn't impl Default,
        // ruling out `array::from_fn`.
        let mut guards: Vec<MutexGuard<'_, FastMap<(i32, IpAddr), NeighborRecord>>> =
            Vec::with_capacity(NUM_SHARDS);
        for i in 0..NUM_SHARDS {
            guards.push(self.lock_shard(i));
        }
        let mut bulk = BulkShardGuard {
            guards: guards
                .try_into()
                .ok()
                .expect("exactly NUM_SHARDS guards pushed"),
        };
        f(&mut bulk)
    }

    /// #3048: atomic bulk neighbor replace used by the Go control-plane
    /// snapshot push (`Coordinator::apply_manager_neighbors`, the #1197
    /// authoritative neighbor mechanism). Removes `remove_keys`, then
    /// inserts `insert_entries`, all under a single all-shard lock so
    /// readers see either the pre- or post-replace set, never a partial
    /// one. Bumps each affected shard once if an incoming key REPLACES an
    /// existing neighbor's MAC or an existing key is removed without being
    /// reinserted.
    ///
    /// This is the FOURTH neighbor-MAC write path and the only one that
    /// removes the prior entry BEFORE installing the new one (a Go
    /// snapshot push uses `NeighborReplace: true`). The prior MAC for
    /// each incoming key is therefore snapshotted UNDER the bulk lock
    /// BEFORE the removes — reading it at insert time would always see
    /// `None` (the old entry is already gone) and never detect a change,
    /// which is exactly the bulk-path gap #3048's first cut missed.
    ///
    /// Semantics match the per-key paths: a pure refresh where every key
    /// keeps the same MAC does NOT bump; a brand-new key with no prior
    /// does NOT force a bump on its own; and a removal bumps only when the
    /// key existed and is not reinserted. Reachable on a
    /// VRRP-failover RTM_NEWNEIGH burst when the in-process monitor's
    /// bounded rcvbuf overflows and the Go neighbor listener pushes the
    /// new gateway MAC through this path.
    ///
    /// Note for the full-snapshot refresh: there the caller removes the
    /// previous snapshot's manager rows WITHOUT reinserting them (the new
    /// snapshot's rows live in the static table), which this function
    /// would count as removals and bump. That path uses
    /// [`Self::bulk_remove_manager_keys`] instead (#19034).
    pub(crate) fn bulk_replace_neighbors(
        &self,
        remove_keys: &[(i32, IpAddr)],
        insert_entries: &[(i32, IpAddr, NeighborEntry)],
    ) {
        let reinserted_keys = if remove_keys.is_empty() || insert_entries.is_empty() {
            None
        } else {
            let mut keys = FastSet::default();
            keys.reserve(insert_entries.len());
            for (ifindex, ip, _) in insert_entries {
                keys.insert((*ifindex, *ip));
            }
            Some(keys)
        };
        self.with_all_shards(|bulk| {
            // Snapshot the prior MAC for every INCOMING key BEFORE any
            // removal — the replace removes the old entry before the
            // matching insert, so reading after would always miss it.
            // #5147: mark the SHARD of each key that genuinely changed MAC,
            // so the bump below is per-shard, not a single global epoch.
            let mut changed_shards = [false; NUM_SHARDS];
            let mut preserved_meta: Vec<(u64, bool, bool)> = Vec::with_capacity(insert_entries.len());
            for (ifindex, ip, entry) in insert_entries {
                if let Some((prior, last_seen_ns, diverged, _gc_evicted)) =
                    bulk.get_with_liveness_and_divergence(&(*ifindex, *ip))
                {
                    if prior.mac != entry.mac {
                        changed_shards[shard_idx(&(*ifindex, *ip))] = true;
                        preserved_meta.push((0, false, false));
                    } else {
                        // A key explicitly present in `insert_entries` is back
                        // in the Go kernel neighbor snapshot; clear any prior
                        // `kernel_gc_evicted` mark while preserving `last_seen_ns`
                        // and `kernel_diverged`.
                        preserved_meta.push((last_seen_ns, diverged, false));
                    }
                } else {
                    preserved_meta.push((0, false, false));
                }
            }
            for key in remove_keys {
                let removed = bulk.remove_if_present(key).is_some();
                let reinserted = reinserted_keys
                    .as_ref()
                    .is_some_and(|keys| keys.contains(key));
                if removed && !reinserted {
                    changed_shards[shard_idx(key)] = true;
                }
            }
            for ((ifindex, ip, entry), (last_seen_ns, kernel_diverged, kernel_gc_evicted)) in
                insert_entries.iter().zip(preserved_meta.into_iter())
            {
                bulk.insert_with_meta(
                    (*ifindex, *ip),
                    *entry,
                    last_seen_ns,
                    kernel_diverged,
                    kernel_gc_evicted,
                );
            }
            // Bump under the same bulk lock as the mutation so a
            // concurrent fast-path hit cannot keep a stale decision.
            // #5147: bump each shard with a MAC replacement or actual
            // removal exactly once; an unrelated shard remains valid.
            for (shard, &changed) in changed_shards.iter().enumerate() {
                if changed {
                    self.bump_shard_epoch(shard);
                }
            }
        });
        // #9071: bump the INSERT GENERATION too. The three per-key insert paths
        // do; the two bulk paths did not, so #7156's poll-loop gate --
        // `neigh_generation != binding.last_neigh_generation` -- never fired for
        // a neighbour learned through here, and the buffered packet for that hop
        // waited for the RESOLUTION_RECHECK_INTERVAL_NS backstop instead.
        //
        // The shard epoch and the insert generation answer DIFFERENT questions
        // and neither substitutes for the other: the epoch invalidates cached
        // flows resolved to one shard, and the generation tells the poll loop a
        // resolution pass is worth running at all.
        //
        // ONLY WHEN SOMETHING WAS INSTALLED. Bumping unconditionally makes the
        // gate fire on every netlink sync, empty or not -- the #7156
        // optimisation removed while looking like a fix, since a counter that
        // advances on every call carries the same information as one that never
        // advances.
        //
        // The condition is "did we install anything", NOT `changed_shards`,
        // which tracks invalidating mapping changes for the flow cache. Those
        // answer different questions: a brand-new key has no prior mapping to
        // invalidate, but is still a fresh resolution the poll loop may be
        // waiting for.
        self.bump_insert_generation_9071(!insert_entries.is_empty());
    }

    /// #19034: the full-snapshot refresh's manager-row rotation.
    ///
    /// `refresh_runtime_snapshot_inner` removes `remove_keys` from this map:
    /// previous-snapshot manager rows whose resolution the refresh changes,
    /// or that are no longer manager keys. A manager key the new snapshot
    /// resolves the same way keeps its row. Every removal that finds a row
    /// advances that row's shard, and so does every key in `changed`, whether
    /// or not this map held it. All of this happens under one all-shard
    /// lock, like [`Self::bulk_replace_neighbors`], and each shard advances at
    /// most once.
    ///
    /// Why a removal always bumps (Codex review of 1f6c9fa7f1): a later learn
    /// for the key is then a first insert, which never bumps (no cached flow
    /// can hold a MAC for a neighbor that did not exist), and a later
    /// DELNEIGH finds nothing to remove. Both rules assume the removal
    /// itself already advanced the shard. A retained view with no static row
    /// for the key resolves it through this map, so a silent removal followed
    /// by a learn of another MAC, or by nothing, would leave that view's
    /// cached flows on the old MAC. Keeping unchanged rows is what lets the
    /// steady state of an RG move bump nothing.
    ///
    /// The old path, `bulk_replace_neighbors(&old_manager_keys, &[])`,
    /// removed every previous manager row. So every routes-only apply_snapshot
    /// advanced the shard of every manager-owned neighbor although nothing
    /// about it changed. A #18560 held pass cannot re-resolve, and it dropped
    /// each such flow's whole queued backlog.
    ///
    /// Inserts nothing, so the #9071 insert generation does not move.
    pub(crate) fn bulk_remove_manager_keys(
        &self,
        remove_keys: &[(i32, IpAddr)],
        changed: &FastSet<(i32, IpAddr)>,
    ) {
        self.with_all_shards(|bulk| {
            let mut changed_shards = [false; NUM_SHARDS];
            for key in remove_keys {
                if bulk.remove_if_present(key).is_some() {
                    changed_shards[shard_idx(key)] = true;
                }
            }
            for key in changed {
                changed_shards[shard_idx(key)] = true;
            }
            for (shard, &changed) in changed_shards.iter().enumerate() {
                if changed {
                    self.bump_shard_epoch(shard);
                }
            }
        });
    }

    /// #19034: advance the shard epoch of every key in `changed`, once per
    /// shard, without touching the map. This is for writers that change what
    /// a cached flow resolved through state outside this map:
    /// - `Coordinator::apply_manager_neighbors` rewrites the forwarding
    ///   state's static table, which `lookup_neighbor_entry` reads first. A
    ///   static MAC change or removal is a resolution change even when no
    ///   dynamic row moves.
    /// - The snapshot refresh and `refresh_fabric_links` replace fabric
    ///   links. A cached FabricRedirect takes its MACs from the link and
    ///   stamps the `(parent_ifindex, peer_addr)` shard.
    ///
    /// Before #19034 neither bumped for these, and the next snapshot
    /// refresh's bump of every present manager key hid part of the gap.
    pub(crate) fn bump_resolution_changed(&self, changed: &FastSet<(i32, IpAddr)>) {
        let mut changed_shards = [false; NUM_SHARDS];
        for key in changed {
            changed_shards[shard_idx(key)] = true;
        }
        for (shard, &changed) in changed_shards.iter().enumerate() {
            if changed {
                self.bump_shard_epoch(shard);
            }
        }
    }

    /// #3169: bump-aware atomic multi-key insert for the #1787 RX
    /// source-MAC data-path learn (`learn_dynamic_neighbor`). Installs
    /// the SAME MAC under up to N keys (the #949 pair-write: the physical
    /// ingress ifindex plus the resolved logical VLAN sub-ifindex) under
    /// ONE all-shard lock so a reader sees either both or neither, never a
    /// stale half — and bumps `mac_change_epoch` exactly once if ANY key
    /// REPLACES an existing neighbor's MAC with a different one.
    ///
    /// This is the FIFTH neighbor-MAC write path. Its `pair_write_needed`
    /// caller gate fires on a genuine MAC change (`current != Some(mac)`),
    /// not just first sighting, so the learn really does mutate an
    /// existing neighbor's MAC — and `lookup_neighbor_entry` falls back to
    /// `dynamic_neighbors` for a next-hop the kernel never ARP-resolves
    /// (the common AF_XDP fast-path case), so a stale cached `dst_mac`
    /// would blackhole until session expiry without this bump (#3169).
    ///
    /// Semantics match the per-key paths exactly: a first insert
    /// (`prior == None`) and a same-MAC re-learn do NOT bump; only a
    /// differing prior MAC does. The prior MAC is read via
    /// `BulkShardGuard::get` under the same bulk lock as the insert and
    /// the bump, so a concurrent fast-path hit never observes the new MAC
    /// paired with the old epoch.
    /// Test-only MAC-replacing pair writer (#20300). Production RX source-learn
    /// paths are unconditionally create/refresh-only (`learn_pair_if_absent_or_same_at`)
    /// so transit frames never replace a live differing MAC; genuine MAC moves
    /// converge through solicited ARP/NDP and the #19231 verification path.
    #[cfg(test)]
    pub(crate) fn learn_pair_if_changed(&self, keys: &[(i32, IpAddr)], val: NeighborEntry) {
        self.learn_pair_if_changed_at(keys, val, super::neighbor::monotonic_nanos());
    }

    #[cfg(test)]
    pub(crate) fn learn_pair_if_changed_at(
        &self,
        keys: &[(i32, IpAddr)],
        val: NeighborEntry,
        now_ns: u64,
    ) {
        let installed = self.with_all_shards(|bulk| {
            // #5673: refuse the WHOLE pair-write if ANY new key's shard is at
            // the per-shard cap. This is the transit-source RX learn arm
            // (`learn_dynamic_neighbor`), the primary M02/#5673 vector: an
            // attacker floods distinct spoofed L3 sources pre-policy. A key
            // that already exists is an UPDATE (real MAC failover), not
            // growth, and never counts against the cap. Refusing the whole
            // pair rather than a partial preserves this method's documented
            // both-or-neither invariant (a reader sees both keys or neither).
            // The authoritative check lives here under the bulk lock; the
            // caller (`learn_dynamic_neighbor`) additionally skips this bulk
            // acquisition entirely when its pre-check already saw every key
            // new-and-at-cap, so a steady flood never reaches this lock.
            let blocked = keys.iter().any(|key| {
                bulk.get(key).is_none() && bulk.len_for(key) >= MAX_DYNAMIC_NEIGHBORS_PER_SHARD
            });
            if blocked {
                self.learn_cap_drops.fetch_add(1, Ordering::Relaxed);
                // #9071: a refused pair-write changed nothing.
                return false;
            }
            // #5147: mark the SHARD of each key that genuinely changed MAC.
            // The pair-write can straddle two shards (the physical and the
            // logical VLAN sub-ifindex hash independently), so a change must
            // bump each affected shard, not one global epoch.
            let mut changed_shards = [false; NUM_SHARDS];
            for key in keys {
                if let Some(prior) = bulk.get(key)
                    && prior.mac != val.mac
                    && !bulk.is_permanent(key)
                {
                    changed_shards[shard_idx(key)] = true;
                }
            }
            for key in keys {
                bulk.insert_rx_learned(*key, val, now_ns);
            }
            // #5147: bump each shard whose neighbor MAC changed exactly once,
            // so cached flows resolved to an unrelated shard survive.
            for (shard, &changed) in changed_shards.iter().enumerate() {
                if changed {
                    self.bump_shard_epoch(shard);
                }
            }
            // #9071: reaching here means the pair-write was NOT refused, so
            // entries were installed. Reported separately from changed_shards,
            // which marks only a key whose MAC changed -- a brand-new key has
            // no prior MAC to differ from, and a freshly learned neighbour is
            // exactly what the poll loop is waiting for.
            !keys.is_empty()
        });
        // #9071: see bulk_replace_neighbors. Same omission, same consequence,
        // and the same "only when something changed" condition.
        self.bump_insert_generation_9071(installed);
    }
    /// #10854/#13644/#20300: create/refresh-only writer used by ALL production
    /// RX source-learn paths (both pre-admission and post-admission). Creates
    /// missing keys and refreshes the same MAC, but atomically refuses a
    /// differing live MAC so transit packets cannot poison a neighbor used by
    /// another flow. Genuine MAC moves converge via solicited ARP/NDP and the
    /// #19231 held-MAC verification path.
    ///
    /// Installs a VLAN physical/logical pair atomically and enforces the
    /// per-shard cap. Same-MAC callers are expected to elide this all-shard
    /// lock with their single-shard precheck.
    pub(crate) fn learn_pair_if_absent_or_same(
        &self,
        keys: &[(i32, IpAddr)],
        val: NeighborEntry,
    ) -> bool {
        self.learn_pair_if_absent_or_same_at(keys, val, super::neighbor::monotonic_nanos())
    }

    pub(crate) fn learn_pair_if_absent_or_same_at(
        &self,
        keys: &[(i32, IpAddr)],
        val: NeighborEntry,
        now_ns: u64,
    ) -> bool {
        let installed = self.with_all_shards(|bulk| {
            if keys
                .iter()
                .any(|key| bulk.get(key).is_some_and(|prior| prior.mac != val.mac))
            {
                self.rx_learn_overwrite_refusals
                    .fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let blocked = keys.iter().any(|key| {
                bulk.get(key).is_none() && bulk.len_for(key) >= MAX_DYNAMIC_NEIGHBORS_PER_SHARD
            });
            if blocked {
                self.learn_cap_drops.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            for key in keys {
                bulk.insert_rx_learned(*key, val, now_ns);
            }
            !keys.is_empty()
        });
        self.bump_insert_generation_9071(installed);
        if installed {
            for key in keys {
                self.clear_verified_dropped_mac_if_matching(key, val.mac);
            }
        }
        installed
    }

    /// #9071: advance the insert generation.
    ///
    /// Named rather than inlined so the two bulk paths and the three per-key
    /// paths are greppable as one set -- the defect was that two members of a
    /// five-member set did not do this, and a bare `fetch_add` at five sites is
    /// how a sixth gets added without it.
    /// `installed` gates the bump: the two bulk callers pass whether the call
    /// actually installed any entry. A no-op sync must not advance it, or the
    /// poll-loop gate fires every sweep and #7156's optimisation is gone.
    fn bump_insert_generation_9071(&self, installed: bool) {
        if installed {
            self.insert_generation.fetch_add(1, Ordering::Release);
        }
    }

    /// Total entry count summed across shards, releasing each shard lock
    /// before acquiring the next. This is an informational status gauge;
    /// it does not require a single atomic cross-shard snapshot.
    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len_each_shard(|_index| {
            #[cfg(test)]
            LEN_AFTER_SHARD_HOOK.with(|hook| {
                if let Some(hook) = hook.borrow_mut().as_mut() {
                    hook(_index);
                }
            });
        })
    }

    #[inline]
    fn len_each_shard(&self, mut after_shard: impl FnMut(usize)) -> usize {
        let mut total = 0;
        for i in 0..NUM_SHARDS {
            total += self.lock_shard(i).len();
            after_shard(i);
        }
        total
    }

    /// True iff the map has zero entries across all shards.
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// True iff `key` is present in its shard.
    pub(crate) fn contains_key(&self, key: &(i32, IpAddr)) -> bool {
        self.lock_shard(shard_idx(key)).contains_key(key)
    }
}

impl Default for ShardedNeighborMap {
    fn default() -> Self {
        Self::new()
    }
}

/// #5147/#3918: immutable snapshot of every shard's neighbor-resolution
/// epoch, captured by the worker BEFORE it resolves a packet's next-hop.
/// Because the resolved shard is not known until after the resolve, the
/// worker snapshots the whole vector first, then stamps the resolved shard's
/// value onto the new flow-cache entry (`epoch_for`). Taking the snapshot
/// pre-resolve preserves the #3918 TOCTOU fix per shard: a MAC replacement or
/// removal that lands during/after the resolve cannot already be reflected
/// in this snapshot, so the entry's stamped epoch is < the live shard epoch
/// and is evicted on its next hit rather than using the stale mapping.
#[derive(Clone, Copy)]
pub(crate) struct ShardEpochSnapshot([u32; NUM_SHARDS]);

impl ShardEpochSnapshot {
    /// The snapshotted neighbor-resolution epoch for the shard holding `key`
    /// (the flow's resolved next-hop `(egress_ifindex, next_hop)`).
    #[inline]
    pub(crate) fn epoch_for(&self, key: &(i32, IpAddr)) -> u32 {
        self.0[shard_idx(key)]
    }
}

/// Holds all 64 shard `MutexGuard`s so a bulk closure can mutate
/// across shards safely. Provides key-routed `insert`/`remove` plus
/// raw shard iteration for `clear` and friends.
pub(crate) struct BulkShardGuard<'a> {
    guards: [MutexGuard<'a, FastMap<(i32, IpAddr), NeighborRecord>>; NUM_SHARDS],
}

impl<'a> BulkShardGuard<'a> {
    /// Insert `key → val` into the appropriate shard as a non-RX entry.
    pub(crate) fn insert(&mut self, key: (i32, IpAddr), val: NeighborEntry) {
        self.insert_with_meta(key, val, 0, false, false);
    }

    /// Insert `key → val` into the appropriate shard as a non-RX entry while
    /// preserving same-MAC `last_seen_ns`, `kernel_diverged` (#19231), and
    /// `kernel_gc_evicted` (#19232) metadata.
    pub(crate) fn insert_with_meta(
        &mut self,
        key: (i32, IpAddr),
        val: NeighborEntry,
        last_seen_ns: u64,
        kernel_diverged: bool,
        kernel_gc_evicted: bool,
    ) {
        let i = shard_idx(&key);
        if self.guards[i].get(&key).is_some_and(|r| r.is_permanent()) {
            return;
        }
        let mut flags = 0u8;
        if kernel_diverged {
            flags |= NEIGH_FLAG_KERNEL_DIVERGED;
        }
        if kernel_gc_evicted {
            flags |= NEIGH_FLAG_KERNEL_GC_EVICTED;
        }
        self.guards[i].insert(
            key,
            NeighborRecord {
                entry: val,
                last_rx_learned_ns: None,
                last_seen_ns,
                flags,
            },
        );
    }

    /// Insert or refresh an RX source-learned entry monotonically. A same-MAC
    /// refresh of an entry already backed by the kernel preserves that status;
    /// a new, peer-synced (#18621), or changed MAC starts a userspace-only lease.
    /// Permanent static ARP/ND entries (#19587) are never overwritten or leased.
    fn insert_rx_learned(&mut self, key: (i32, IpAddr), val: NeighborEntry, now_ns: u64) {
        let i = shard_idx(&key);
        let (last_rx_learned_ns, last_seen_ns, flags) = match self.guards[i].get(&key).copied() {
            Some(prior) if prior.is_permanent() => {
                if prior.entry.mac == val.mac {
                    (None, prior.last_seen_ns.max(now_ns), NEIGH_FLAG_PERMANENT)
                } else {
                    return;
                }
            }
            Some(prior) if prior.is_peer_synced() => (Some(now_ns), now_ns, 0u8),
            Some(prior) if prior.entry.mac == val.mac => (
                prior.last_rx_learned_ns.map(|seen| seen.max(now_ns)),
                prior.last_seen_ns.max(now_ns),
                prior.flags,
            ),
            Some(prior) => (
                Some(
                    prior
                        .last_rx_learned_ns
                        .map_or(now_ns, |seen| seen.max(now_ns)),
                ),
                now_ns,
                0u8,
            ),
            None => (Some(now_ns), now_ns, 0u8),
        };
        self.guards[i].insert(
            key,
            NeighborRecord {
                entry: val,
                last_rx_learned_ns,
                last_seen_ns,
                flags,
            },
        );
    }

    /// True if `key` currently holds a permanent static ARP/ND record (#19587).
    pub(crate) fn is_permanent(&self, key: &(i32, IpAddr)) -> bool {
        let i = shard_idx(key);
        self.guards[i].get(key).is_some_and(|r| r.is_permanent())
    }

    /// Remove `key` from the appropriate shard if present (preserving permanent
    /// static ARP/ND entries, #19587).
    pub(crate) fn remove_if_present(&mut self, key: &(i32, IpAddr)) -> Option<NeighborEntry> {
        let i = shard_idx(key);
        if self.guards[i].get(key).is_some_and(|r| r.is_permanent()) {
            return None;
        }
        self.guards[i].remove(key).map(|record| record.entry)
    }

    /// Remove `key` from the appropriate shard.
    pub(crate) fn remove(&mut self, key: &(i32, IpAddr)) {
        let _ = self.remove_if_present(key);
    }

    /// #3048: read the entry for `key` from its shard while every shard
    /// is locked. Used by `bulk_replace_neighbors` to snapshot a prior
    /// MAC BEFORE the replace removes it.
    pub(crate) fn get(&self, key: &(i32, IpAddr)) -> Option<NeighborEntry> {
        let i = shard_idx(key);
        self.guards[i].get(key).map(|record| record.entry)
    }

    /// #19231: read `(entry, last_seen_ns, kernel_diverged)` under the bulk
    /// lock so same-MAC replaces preserve liveness and kernel-divergence flags.
    /// #18621: a `PEER_SYNCED` record holds a future expiry deadline in
    /// `last_seen_ns` and must never carry that deadline into a promoted
    /// manager-backed row, so return `(entry, 0, false, false)` for it.
    pub(crate) fn get_with_liveness_and_divergence(
        &self,
        key: &(i32, IpAddr),
    ) -> Option<(NeighborEntry, u64, bool, bool)> {
        let i = shard_idx(key);
        self.guards[i].get(key).map(|record| {
            if record.is_peer_synced() {
                (record.entry, 0, false, false)
            } else {
                (
                    record.entry,
                    record.last_seen_ns,
                    record.is_kernel_diverged(),
                    record.is_kernel_gc_evicted(),
                )
            }
        })
    }

    /// Iterate every shard's underlying map mutably. Used for
    /// shard-wide operations like `clear`.
    pub(crate) fn each_shard_mut(
        &mut self,
    ) -> impl Iterator<Item = &mut FastMap<(i32, IpAddr), NeighborRecord>> {
        self.guards.iter_mut().map(|g| &mut **g)
    }

    /// #1782: iterate every shard's underlying map immutably. Used by
    /// `Coordinator::dynamic_neighbor_keys` to dump the present key set
    /// for the cold-start capture harness without needing mutable
    /// access.
    pub(crate) fn each_shard_ref(
        &self,
    ) -> impl Iterator<Item = &FastMap<(i32, IpAddr), NeighborRecord>> {
        self.guards.iter().map(|g| &**g)
    }

    /// Sum of `len()` across all shards.
    pub(crate) fn total_len(&self) -> usize {
        self.guards.iter().map(|g| g.len()).sum()
    }

    /// #5673: entry count of the shard that holds `key`, while every shard
    /// is locked. Used by `learn_pair_if_changed` to enforce the per-shard
    /// learn cap on a NEW key under the same bulk lock as the insert (so the
    /// cap decision and the insert cannot race).
    pub(crate) fn len_for(&self, key: &(i32, IpAddr)) -> usize {
        self.guards[shard_idx(key)].len()
    }
}

#[cfg(test)]
#[path = "sharded_neighbor_tests.rs"]
mod tests;
