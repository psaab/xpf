use super::*;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicU32;

const FLOW_CACHE_SIZE: usize = 4096;
// #918: 4-way set-associative layout. Total entry count stays
// at 4096 (1024 sets × 4 ways) so memory footprint is unchanged
// in the entries array; the new `lru: [u8; 4]` per set adds 4 KB
// of bookkeeping. Per-set scan touches ~6 cache lines (4 × ~96 B
// + 4 B lru) which is prefetcher-friendly. Compare to the old
// 1-way direct-mapped layout where any 2 flows that hashed to the
// same slot evicted each other on every packet.
const FLOW_CACHE_WAYS: usize = 4;
const FLOW_CACHE_SETS: usize = FLOW_CACHE_SIZE / FLOW_CACHE_WAYS;
const FLOW_CACHE_SET_MASK: usize = FLOW_CACHE_SETS - 1;
/// Denial entries expire quickly even when config/FIB generations remain stable.
pub(super) const DENY_CACHE_TTL_SECS: u64 = 1;
/// #16269: cluster-terminal-derived DiscardRoute entries (demoted
/// `ClusterTerminalHAInactive`, carrying the FIB `source_ifindex`
/// provenance stamp) NEVER expire on the deny TTL: they are revalidated
/// per-hit by `discard_route_cluster_terminal_now_local` /
/// `discard_route_is_cluster_terminal_peer_owned`, and the generation /
/// RG-epoch / lease fences still bound them. The 1s deny TTL exists to
/// stop a stale OPERATOR/policy verdict surviving a policy change; a
/// cluster-terminal row is an ownership statement whose truth flips
/// exactly at RG takeover, which can be arbitrarily later than any TTL
/// (aged flows blackholed at failover+1s while the entry was re-seeded
/// every ~1s by retransmits that themselves died on the cached drop).
/// Refusing the TTL keeps the entry alive until the hit path can judge
/// it against the CURRENT owner state instead of racing re-seed churn.
pub(super) const CLUSTER_TERMINAL_DENY_EXPIRES_AT_SECS: u64 = u64::MAX;
pub(super) const ACTIVE_WINDOW_EPOCHS: u16 = 10;
pub(super) const FLOW_WORKER_MAP_MAX_PER_BINDING: usize = 256;
const _: () = assert!(FLOW_CACHE_SETS.is_power_of_two());
const _: () = assert!(FLOW_CACHE_WAYS == 4);
const _: () = assert!(FLOW_CACHE_SETS * FLOW_CACHE_WAYS == FLOW_CACHE_SIZE);

pub(super) const fn flow_cache_capacity() -> usize {
    FLOW_CACHE_SIZE
}

/// Maximum number of redundancy groups for epoch-based cache invalidation.
pub(super) const MAX_RG_EPOCHS: usize = 16;

/// Map an owner redundancy-group id to the index of the per-RG epoch slot
/// used for flow-cache invalidation.
///
/// A valid per-RG index (`1 ..= MAX_RG_EPOCHS-1`) uses its own slot; every
/// other owner — `rg <= 0` (fabric / unresolved-owner reverse) AND
/// out-of-range high RG ids (`>= MAX_RG_EPOCHS`, #2466) — falls back to the
/// node-level `rg_epochs[0]` activation edge. This mirrors the worker
/// session-expiry gate (`epoch_of` in worker/loop_body/mod.rs): the two MUST
/// agree so a flow stamped here is invalidated on the same edge the gate
/// uses. Before #2466 an out-of-range owner stamped epoch 0 literally (never
/// invalidated by any per-RG bump), so a cached decision for an RG >= 16
/// survived failover until the lease/session-expiry backstop caught it.
#[inline]
pub(super) fn rg_epoch_index(owner_rg_id: i32) -> usize {
    if owner_rg_id > 0 && (owner_rg_id as usize) < MAX_RG_EPOCHS {
        owner_rg_id as usize
    } else {
        0
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct CachedTxSelectionDescriptor {
    pub(super) queue_id: Option<u8>,
    pub(super) dscp_rewrite: Option<u8>,
    // #11430: preserve the filter-originating rewrite separately from the
    // combined seed rewrite, so BA hits can replace only the stale CoS value.
    pub(super) filter_dscp_rewrite: Option<u8>,
    pub(super) drop: bool,
    // #3608: `drop` collapses `then discard` and `then reject` (both
    // non-`Accept` terminal actions) into one bit. `reject` isolates the
    // `then reject` subset so the flow-cache-hit consumer can synthesize the
    // active reject reply (TCP RST / ICMP admin-prohibited) rather than the
    // silent drop `then discard` produces. Only ever true when `drop` is true.
    pub(super) reject: bool,
    // #6854: the ICMP codes the cached `then reject <message-type>` resolved
    // to. Meaningless unless `reject` is true; defaults to
    // administratively-prohibited, matching pre-#6854 behaviour.
    pub(super) reject_message: crate::filter::RejectMessage,
    // #2573: all matched `then count` term counters for this flow, not just the
    // last — the cached replay must increment every fall-through count term.
    pub(super) filter_counters: crate::filter::CachedFilterCounters,
    pub(super) three_color_policers: crate::filter::CachedThreeColorPolicers,
    pub(super) filter_log: Option<crate::filter::FilterLogMatch>,
    // #3778/#11430: DSCP/PCP-based BA classifiers select the queue and loss
    // priority per packet; both fields are excluded from the flow-cache key.
    // When set, hits re-resolve queue + CoS rewrite. The separate
    // `filter_dscp_rewrite` preserves filter precedence. This stays false when
    // an explicit filter class or its default-queue fallback pins the queue.
    pub(super) ba_reclassify: bool,
    /// #11679: an explicit filter class can pin the queue while ingress BA
    /// classification still changes its CoS rewrite. This flag refreshes only
    /// LP/rewrite for that cached queue; it is set only when a matching egress
    /// rewrite exists and no filter rewrite overrides it. When both flags are
    /// false, cache hits do no BA or LP lookup.
    pub(super) cos_lp_reclassify: bool,
    /// #14636: global queue id of the filter-selected forwarding class that
    /// pinned this flow, when one did. Cache hits key the egress rewrite by
    /// this class before the packet's BA class. `None` when no filter class
    /// pinned the queue (or the class is unknown to the CoS build).
    pub(super) filter_class_queue_id: Option<u8>,
    /// #11787: a filter class missed the materialized class map, so this
    /// descriptor carries the default queue as a pinned fallback. Hits must not
    /// reclassify through a BA classifier.
    pub(super) filter_forwarding_class_fallback_pinned: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CachedInputFilterLog {
    pub(super) log_match: crate::filter::FilterLogMatch,
    pub(super) ingress_zone_id: u32,
    // #14313: whether the evaluated packet carried a real L4 header. Carried
    // so the deferred filter-log AppID resolution skips port-constrained
    // catalog entries for a flowless fragment (synthetic ports 0,0).
    pub(super) l4_present: bool,
    // #17038: which evaluator produced this record — `Pbr` when the
    // terminating term is a routing-instance term, else `Input`. Frozen at
    // capture so a flow-cache replay names the same source the session-MISS
    // path would have named for the same term (#8114 item 1); before this
    // field existed the replay hard-coded `Input` and a PBR-steered flow's
    // `then log` reason byte flipped with cache residency.
    pub(super) source: super::event_emit::FilterLogSource,
}

/// Precomputed rewrite descriptor for an established flow.
/// All fields are constant for the lifetime of the session.
/// Per-packet cost: write MACs + TTL-- + apply precomputed csum deltas.
#[derive(Clone, Debug, Default)]
pub(super) struct RewriteDescriptor {
    pub(super) dst_mac: [u8; 6],
    pub(super) src_mac: [u8; 6],
    pub(super) fabric_redirect: bool,
    pub(super) tx_vlan_id: u16,
    pub(super) ether_type: u16,
    /// Pre-encoded L2 Ethernet (+ optional 802.1Q VLAN) header bytes for single
    /// `copy_nonoverlapping` commit on the descriptor rewrite fast path.
    /// `eth_len == 0` falls back to `write_eth_header_slice` (synthetic/default).
    pub(super) eth_header: [u8; 18],
    pub(super) eth_len: u8,
    pub(super) rewrite_src_ip: Option<std::net::IpAddr>,
    pub(super) rewrite_dst_ip: Option<std::net::IpAddr>,
    pub(super) rewrite_src_port: Option<u16>,
    pub(super) rewrite_dst_port: Option<u16>,
    pub(super) ip_csum_delta: u16,
    pub(super) l4_csum_delta: u16,
    // populated for future flow-cache fast-path TX
    pub(super) egress_ifindex: i32,
    // populated for future flow-cache fast-path TX
    pub(super) tx_ifindex: i32,
    // populated for future flow-cache fast-path TX
    pub(super) target_binding_index: Option<usize>,
    pub(super) input_filter_log: Option<CachedInputFilterLog>,
    // #3777/#10566: interface INPUT `then count` term handles matched by this
    // flow's 5-tuple, replayed on every cache HIT so an input `then count`
    // reports the full N-packet load (mirrors `tx_selection.filter_counters`
    // for the OUTPUT side, #2573). Captured once at seed; the seed path
    // charges it either in the cold evaluator or in the seed insert arm.
    pub(super) input_filter_counters: crate::filter::CachedFilterCounters,
    pub(super) tx_selection: CachedTxSelectionDescriptor,
    pub(super) nat64: bool,
    pub(super) nptv6: bool,
    // populated for future flow-cache fast-path TX
    pub(super) apply_nat_on_fabric: bool,
    /// #13077/#20414: initial CoS queue snapshot copied into
    /// `DestOwnerMemo::last_queue_id` (`Cell<Option<u8>>`) on `FlowCache::insert`.
    /// Live cache-hit updates write to `DestOwnerMemo::last_queue_id` via sound
    /// `Cell` interior mutability (`FlowCacheEntry::set_last_queue_id`), and
    /// `active_flow_debug_entries` reads `FlowCacheEntry::last_queue_id()`.
    pub(super) last_queue_id: Option<u8>,
}

impl RewriteDescriptor {
    /// True when this descriptor carries any NAT address/port/checksum mutation.
    #[inline(always)]
    pub(super) fn has_nat(&self) -> bool {
        self.rewrite_src_ip.is_some()
            || self.rewrite_dst_ip.is_some()
            || self.rewrite_src_port.is_some()
            || self.rewrite_dst_port.is_some()
            || self.ip_csum_delta != 0
            || self.l4_csum_delta != 0
    }

    /// Pre-encode the constant Ethernet (+ optional 802.1Q VLAN) header once at
    /// flow-cache seed time so per-packet descriptor commit writes all 14 or 18
    /// bytes with one `copy_nonoverlapping`.
    #[inline]
    pub(super) fn encode_eth_header(
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        vlan_id: u16,
        ether_type: u16,
    ) -> ([u8; 18], u8) {
        let mut buf = [0u8; 18];
        buf[0..6].copy_from_slice(&dst_mac);
        buf[6..12].copy_from_slice(&src_mac);
        if vlan_id > 0 {
            buf[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
            buf[14..16].copy_from_slice(&(vlan_id & 0x0fff).to_be_bytes());
            buf[16..18].copy_from_slice(&ether_type.to_be_bytes());
            (buf, 18)
        } else {
            buf[12..14].copy_from_slice(&ether_type.to_be_bytes());
            (buf, 14)
        }
    }
    /// Populate the NAT-related descriptor fields from the same decision
    /// used by the generic rewrite path. Keeping checksum deltas here makes
    /// production flow-cache entries and parity tests share the construction.
    pub(super) fn from_decision(flow: &SessionFlow, nat: NatDecision) -> Self {
        Self {
            rewrite_src_ip: nat.rewrite_src,
            rewrite_dst_ip: nat.rewrite_dst,
            rewrite_src_port: nat.rewrite_src_port,
            rewrite_dst_port: nat.rewrite_dst_port,
            ip_csum_delta: crate::afxdp::frame::compute_ip_csum_delta(flow, &nat),
            l4_csum_delta: crate::afxdp::frame::compute_l4_csum_delta(flow, &nat),
            nat64: nat.nat64,
            nptv6: nat.nptv6,
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FlowCacheStamp {
    pub(super) config_generation: u64,
    pub(super) fib_generation: u32,
    pub(super) owner_rg_id: i32,
    pub(super) owner_rg_epoch: u32,
    pub(super) owner_rg_lease_until: u64,
}

impl FlowCacheStamp {
    #[inline]
    pub(super) fn capture(
        config_generation: u64,
        fib_generation: u32,
        owner_rg_id: i32,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
    ) -> Self {
        Self {
            config_generation,
            fib_generation,
            owner_rg_id,
            // #2466: route every owner (including out-of-range high RG ids
            // >= MAX_RG_EPOCHS and rg <= 0) through rg_epoch_index so the
            // stamp records the same epoch slot the lookup guard re-checks,
            // matching the worker session-expiry gate. Out-of-range owners
            // fall back to the node-level rg_epochs[0] edge instead of a
            // literal epoch 0 that no per-RG bump ever moves.
            owner_rg_epoch: rg_epochs[rg_epoch_index(owner_rg_id)].load(Ordering::Relaxed),
            owner_rg_lease_until: Self::current_lease_until(owner_rg_id, ha_state),
        }
    }
    /// #14943: the CURRENT runtime lease for `owner_rg_id` — the same
    /// extraction `capture` stamps at insert. A hit validates (and
    /// re-stamps) against this live value, never the insert-frozen one:
    /// the runtime lease is receipt-anchored and renewed every few
    /// seconds, so a frozen copy self-evicts every live entry ~10s
    /// after seeding. Returns 0 when the owner is absent or not
    /// actively leased (no lease to validate against).
    #[inline]
    pub(super) fn current_lease_until(
        owner_rg_id: i32,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
    ) -> u64 {
        ha_state
            .get(&owner_rg_id)
            .map(|group| match group.lease {
                HAForwardingLease::ActiveUntil(until) if group.active => until,
                _ => 0,
            })
            .unwrap_or(0)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct FlowCacheLookup {
    /// Ingress ifindex stamped on packet metadata: physical for native
    /// ingress, tunnel logical after decapsulation. A bound per-binding cache
    /// substitutes its physical `binding_ifindex` for set placement and
    /// invalidation; standalone caches use this value directly.
    pub(super) ingress_ifindex: i32,
    /// #5139: LOGICAL ingress ifindex — the VLAN-unit ifindex that selects the
    /// security zone. On a non-VLAN interface this equals `ingress_ifindex`.
    /// It is an ADDITIONAL in-set match discriminator (see `FlowCacheEntry`) so
    /// two VLAN units co-parented on ONE physical interface with the SAME
    /// 5-tuple do NOT alias to one entry (cross-zone policy/NAT replay).
    pub(super) logical_ingress_ifindex: i32,
    pub(super) config_generation: u64,
    pub(super) fib_generation: u32,
}

impl FlowCacheLookup {
    #[inline]
    pub(super) fn for_packet(
        meta: UserspaceDpMeta,
        validation: ValidationState,
        forwarding: &ForwardingState,
    ) -> Self {
        // #5139: resolve the LOGICAL (VLAN-selecting) ingress ifindex the same
        // way the cache-insert path does. This remains the zone-selecting
        // discriminator even when tunnel decapsulation has rebound the packet
        // metadata's ingress ifindex to the tunnel logical device.
        let meta_ingress = meta.ingress_ifindex as i32;
        let logical =
            resolve_ingress_logical_ifindex(forwarding, meta_ingress, meta.ingress_vlan_id)
                .unwrap_or(meta_ingress);
        Self::for_packet_with_logical(meta, logical, validation)
    }

    #[inline]
    pub(super) fn for_packet_with_logical(
        meta: UserspaceDpMeta,
        logical_ingress_ifindex: i32,
        validation: ValidationState,
    ) -> Self {
        Self {
            ingress_ifindex: meta.ingress_ifindex as i32,
            logical_ingress_ifindex,
            config_generation: validation.config_generation,
            fib_generation: validation.fib_generation,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CachedPolicyDeny {
    pub(super) action: crate::policy::PolicyAction,
    pub(super) policy_id: u32,
    pub(super) application_id: u16,
    /// `false` for NoRoute denies, which cannot honor a `reject` action.
    pub(super) reply_allowed: bool,
}

/// Per-flow cache entry with key validation.
#[derive(Clone)]
pub(super) struct FlowCacheEntry {
    pub(super) key: crate::session::SessionKey,
    /// PHYSICAL parent ingress ifindex — hashed by `set_index` for set
    /// placement and matched by `invalidate_slot` (which the GC / RST teardown
    /// paths drive with `binding.ifindex`). Keeping this physical keeps those
    /// invalidations coherent (they cannot recover the logical ifindex from a
    /// bare session key). Invalidate matches physical-only, so it over-evicts
    /// co-5-tuple VLAN siblings — safe (a re-miss re-evaluates from policy),
    /// never stranding a stale entry.
    pub(super) ingress_ifindex: i32,
    /// #5139: LOGICAL (VLAN-unit) ingress ifindex that selects the security
    /// zone. An ADDITIONAL in-set match key (alongside `key` + `ingress_ifindex`)
    /// so a HIT requires the SAME logical VLAN, not just the same physical
    /// parent — closing the co-parented-VLAN cross-zone policy/NAT replay.
    /// Equals `ingress_ifindex` on a non-VLAN interface.
    pub(super) logical_ingress_ifindex: i32,
    pub(super) descriptor: RewriteDescriptor,
    pub(super) decision: SessionDecision,
    /// Policy-deny details needed to replay truthful RT_FLOW and reject replies.
    /// `None` identifies a non-policy drop such as `DiscardRoute`.
    pub(super) policy_deny: Option<CachedPolicyDeny>,
    /// Zero for forwarding entries; terminal drops expire at the monotonic
    /// second passed to lookup, in addition to generation fences.
    pub(super) deny_expires_at_secs: u64,
    /// #16269: cluster-terminal provenance captured at deny-seed time:
    /// the FIB `source_ifindex` provenance on the seeded decision and
    /// the flow-cache stamp owner RG at the same instant. The hit-path
    /// rescue gates judge the cached decision; these keep the seed fact
    /// auditable (unit + live DISC evidence compare seed vs hit).
    pub(super) cluster_terminal_source_ifindex: i32,
    pub(super) cluster_terminal_stamp_owner_rg: i32,
    pub(super) metadata: SessionMetadata,
    /// Validation stamp captured at insert time. Stale entries are treated as
    /// misses without requiring per-entry scans at RG transition.
    pub(super) stamp: FlowCacheStamp,
    /// #1264: cumulative bytes observed for this cached flow by the
    /// worker-owned flow cache. Updated only while the entry is already
    /// mutably borrowed on cache insert/hit, so the telemetry adds no shared
    /// atomics and no cross-worker cache-line traffic.
    pub(super) observed_bytes: u64,
    /// #1219: per-hit recency counter. Owner-only single u16 store on every
    /// `lookup()` hit — see `FlowCache::current_epoch` for the comparison
    /// reference. The ~65ms-tick scan in `count_active_flows()` counts
    /// entries with `(current_epoch - last_used_epoch) < 10` (~650ms
    /// window). The hot path reaches that cadence by poll counter; the idle
    /// RX-empty path uses a wall-clock cadence so active-flow telemetry also
    /// ages while traffic is quiet. u16 wraps every 65536 epochs × 65ms ≈ 71
    /// minutes, far past any concern. Value 0 = "never touched" sentinel
    /// (epoch 0 is skipped by `tick_advance_epoch`); freshly inserted entries
    /// carry 0 until their first lookup hit.
    ///
    /// #1741: entries are NOT removed when a flow dies, so this stamp can
    /// freeze at a nonzero value. The per-scan clamp in
    /// `active_flow_debug_entries` sentinel-clears stamps that leave the
    /// active window, so a wrapped `current_epoch` can never re-match a
    /// dead flow ("ghost resurrection" over-count).
    pub(super) last_used_epoch: u16,
    /// #19648: cached forwarding-group `FwdDecision` copied from the session at
    /// flow-cache seed time (0 when unconfigured or non-member). Placed in the
    /// 2-byte alignment padding after `last_used_epoch` for zero struct growth
    /// and zero `HashMap` lookup on flow-cache hit TX accounting.
    pub(super) fwd_group_decision: u16,
    /// #3048/#5147: the per-shard `ShardedNeighborMap` resolution epoch
    /// captured from the pre-resolve snapshot when this descriptor was built.
    /// The descriptor caches the resolved next-hop `dst_mac`; replacing that
    /// neighbor's MAC or removing its entry advances ONLY its shard's epoch.
    /// The worker fast path compares the stamp on every hit
    /// (`neighbor_mac_epoch_stale`) and evicts a descriptor whose MAC or
    /// neighbor liveness may be stale, so the next packet re-resolves. A
    /// same-MAC refresh does NOT advance the epoch, and a mapping change in an
    /// unrelated shard does not evict this entry (#5147).
    pub(super) neighbor_mac_epoch: u32,
    /// #5147: index of the neighbor shard `neighbor_mac_epoch` was stamped
    /// against — the shard that holds this flow's resolved next-hop
    /// `(egress_ifindex, next_hop)`. Precomputed once at cache-miss time so
    /// the fast-path hit is a single indexed atomic load, no hashing.
    /// `NEIGHBOR_SHARD_NONE` marks a flow with no dynamic-neighbor dependency
    /// (no resolved next-hop, e.g. a fabric/local disposition); such a flow
    /// is never neighbor-stale.
    pub(super) neighbor_shard: u16,
    /// #16217 (fabric adoption): this entry's session was proven
    /// fabric-established (adopted) — the adoption gate
    /// (`fabric_adoption_established_for_wire`) proved, for this exact wire
    /// tuple, an Established session with this node as RG owner
    /// post-takeover. Stamped at seed time from the adoption outcome
    /// (`stage_flow_cache_seed(fabric_established = true)`) and RE-VALIDATED
    /// on every cache hit by the hit stage against CURRENT RG ownership
    /// (`revalidate_fabric_established`): the proof is stale the moment the
    /// egress RG leaves this node again, so on failback the entry converts
    /// again instead of serving the adopted ForwardCandidate locally
    /// forever. While the proof holds, cache-hit revalidation must not evict
    /// the entry on the `EnforceChanged` arm and the lookup fences must not
    /// preempt it: the receiving worker's HA snapshot may still read the
    /// egress RG inactive (the exact stale-snapshot shape the adoption
    /// resolve bypasses), so evicting only re-runs the same demotion on the
    /// session-hit path. Never set by an ordinary slow-path resolve —
    /// non-adopted flows stay fail-closed.
    pub(super) fabric_established: bool,
    /// #18534: this flow's destination connected-owner RG, memoised against
    /// the forwarding snapshot and target it was computed for. See
    /// [`FlowCacheEntry::destination_owner_rg`].
    pub(super) dest_owner_memo: DestOwnerMemo,
    /// #19173: the `install_epoch` of the session record this entry was
    /// seeded from, read by `stage_flow_cache_seed` through
    /// `SessionTable::backing_install_epoch_for_cache_hit` after the slow
    /// path's own installs, replacements and promotions for the packet. The
    /// fused cache-hit probe refuses a record with another epoch
    /// (`ProbeHitVerdict::Replaced`, counted under the
    /// `post_hit_session_dead_no_record` eviction arm). Every same-key replacement stamps a new
    /// epoch; in-place updates never move it (#9856), so a steady flow keeps
    /// hitting. `PROBE_NO_BACKING_ROW` when the seed's key resolved no
    /// record; `PROBE_ANY_INCARNATION` (no check) only on an entry built
    /// without the seed (deny entries never reach the probe; tests).
    pub(super) backing_install_epoch: u64,
    /// ABA-proof slab handle hint for `SessionTable::probe_hit_inner`:
    /// `(via_alias << 31) | (handle & 0x7fff_ffff)`, or `u32::MAX` when unset.
    pub(super) backing_handle_hint: std::cell::Cell<u32>,
    /// ABA-proof slab handle hint for the forward companion fold on reverse hits
    /// (`handle & 0x7fff_ffff`), or `u32::MAX` when unset.
    pub(super) backing_fwd_handle_hint: std::cell::Cell<u32>,
}

/// Per-flow post-admission neighbor-learn memo stored inside `DestOwnerMemo`.
/// Tracks both negative (off-link) verdicts and positive (on-link fresh learn)
/// snapshots keyed on `ForwardingState::publish_epoch != 0`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct FlowNeighborLearnMemo {
    pub(super) forwarding_epoch: u64,
    pub(super) last_refresh_ns: u64,
    pub(super) ingress_ifindex: i32,
    pub(super) epochs: [u32; 2],
    pub(super) shard_indices: [u16; 2],
    pub(super) ingress_vlan_id: u16,
    pub(super) src_mac: [u8; 6],
    pub(super) has_alias: bool,
    pub(super) is_off_link: bool,
}

/// #18534 + Phase 4: per-snapshot (`ForwardingState::publish_epoch`) memos on
/// a cached flow entry. `publish_epoch == 0` (unpublished test fixtures mutated
/// in place) is NEVER memoized; live HA activeness is NEVER memoized.
/// Uses `Cell` because the hit path holds the entry by shared reference.
#[derive(Clone)]
pub(super) struct DestOwnerMemo {
    pub(super) dest_owner: std::cell::Cell<(u64, std::net::IpAddr, i32)>,
    pub(super) egress_meta: std::cell::Cell<(u64, i32, u32)>,
    pub(super) transit_class_ok: std::cell::Cell<(u64, u32)>,
    pub(super) neighbor_learn: std::cell::Cell<FlowNeighborLearnMemo>,
    /// #20414: interior-mutable served queue telemetry (replaces unsound raw-ptr
    /// write to `RewriteDescriptor::last_queue_id` on the shared-ref hit path).
    pub(super) last_queue_id: std::cell::Cell<Option<u8>>,
}

impl Default for DestOwnerMemo {
    fn default() -> Self {
        Self {
            dest_owner: std::cell::Cell::new((
                0,
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                0,
            )),
            egress_meta: std::cell::Cell::new((0, 0, 0)),
            transit_class_ok: std::cell::Cell::new((0, 0)),
            neighbor_learn: std::cell::Cell::new(FlowNeighborLearnMemo::default()),
            last_queue_id: std::cell::Cell::new(None),
        }
    }
}

/// #5147: sentinel `neighbor_shard` for a cached flow with no resolved
/// next-hop neighbor (no dynamic-neighbor dependency). Such an entry is
/// never invalidated by a neighbor mapping change. `NUM_SHARDS` is 64, far
/// below this value, so it can never collide with a real shard index.
pub(super) const NEIGHBOR_SHARD_NONE: u16 = u16::MAX;

impl FlowCacheEntry {
    /// #20414: sound interior-mutable update for the latest served queue id on
    /// the flow-cache hit path (`&FlowCacheEntry`).
    #[inline]
    pub(super) fn set_last_queue_id(&self, queue_id: Option<u8>) {
        self.dest_owner_memo.last_queue_id.set(queue_id);
    }

    #[inline]
    pub(super) fn last_queue_id(&self) -> Option<u8> {
        self.dest_owner_memo.last_queue_id.get()
    }

    /// #18534: the destination connected-owner RG the HA validator's
    /// destination-owner arm judges for this cached flow
    /// (`connected_owner_rg_for_target_in_table(forwarding, target, table)`).
    /// That is a pure function of the forwarding snapshot, the target and the
    /// installing table, and the table is itself fixed by the snapshot, the
    /// entry's decision and the target's family — so the answer is memoised
    /// per `(publish_epoch, target)` and the connected-owner index walk (up
    /// to 33 + 33 v4 / 129 + 129 v6 probes, plus the index-freshness sum
    /// over every interface's prefix list) runs once per flow per published
    /// snapshot instead of once per packet. An unpublished snapshot
    /// (`publish_epoch == 0`: fixtures, which mutate their state in place)
    /// is never memoised. Which RG is ACTIVE is not memoised: the caller
    /// still judges that against the live HA state per packet.
    #[inline]
    pub(super) fn destination_owner_rg(
        &self,
        forwarding: &ForwardingState,
        target: std::net::IpAddr,
        table: Option<&str>,
    ) -> i32 {
        let epoch = forwarding.publish_epoch;
        if epoch != 0 {
            let (memo_epoch, memo_target, rg) = self.dest_owner_memo.dest_owner.get();
            if memo_epoch == epoch && memo_target == target {
                return rg;
            }
        }
        let rg = crate::afxdp::session_glue::connected_owner_rg_for_target_in_table(
            forwarding, target, table,
        );
        if epoch != 0 {
            self.dest_owner_memo.dest_owner.set((epoch, target, rg));
        }
        rg
    }

    /// Phase 4: memoize `(egress_owner_rg, egress_mtu)` per published
    /// `ForwardingState::publish_epoch`. Both are pure functions of the
    /// forwarding snapshot and the entry's immutable decision; live HA
    /// activeness is NEVER cached here. Unpublished snapshots (`epoch == 0`)
    /// bypass the memo.
    #[inline]
    pub(super) fn egress_owner_rg_and_mtu(&self, forwarding: &ForwardingState) -> (i32, usize) {
        let epoch = forwarding.publish_epoch;
        if epoch != 0 {
            let (memo_epoch, rg, mtu) = self.dest_owner_memo.egress_meta.get();
            if memo_epoch == epoch {
                return (rg, mtu as usize);
            }
        }
        let rg =
            crate::afxdp::forwarding::owner_rg_for_resolution(forwarding, self.decision.resolution);
        let mtu = crate::afxdp::tx::forwarded_egress_mtu(&self.decision, forwarding);
        if epoch != 0 {
            self.dest_owner_memo
                .egress_meta
                .set((epoch, rg, mtu.min(u32::MAX as usize) as u32));
        }
        (rg, mtu)
    }

    /// Phase 4: true when transit source+destination martian class checks
    /// already passed for `(forwarding.publish_epoch, transit_domain)`.
    #[inline]
    pub(super) fn transit_class_ok_for(
        &self,
        forwarding: &ForwardingState,
        transit_domain: u32,
    ) -> bool {
        let epoch = forwarding.publish_epoch;
        if epoch == 0 {
            return false;
        }
        let (memo_epoch, memo_domain) = self.dest_owner_memo.transit_class_ok.get();
        memo_epoch == epoch && memo_domain == transit_domain
    }

    #[inline]
    pub(super) fn record_transit_class_ok(
        &self,
        forwarding: &ForwardingState,
        transit_domain: u32,
    ) {
        let epoch = forwarding.publish_epoch;
        if epoch != 0 {
            self.dest_owner_memo
                .transit_class_ok
                .set((epoch, transit_domain));
        }
    }

    /// True when post-admission neighbor learning for this flow's `(ingress_ifindex,
    /// ingress_vlan_id, src_ip, src_mac)` can be safely skipped under the current
    /// published forwarding snapshot and neighbor shard epochs:
    /// - Negative memo: `src_ip` is off-link under `forwarding.publish_epoch != 0`.
    /// - Positive memo: same `src_mac`, within `RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS`,
    ///   and unchanged `shard_mac_epoch` on all learned neighbor shards (#18533).
    /// Unpublished snapshots (`publish_epoch == 0`) NEVER hit.
    #[inline]
    pub(super) fn neighbor_learn_memo_hit(
        &self,
        forwarding: &ForwardingState,
        dynamic_neighbors: &super::ShardedNeighborMap,
        ingress_ifindex: i32,
        ingress_vlan_id: u16,
        src_mac: [u8; 6],
        now_ns: u64,
    ) -> bool {
        let epoch = forwarding.publish_epoch;
        if epoch == 0 {
            return false;
        }
        let memo = self.dest_owner_memo.neighbor_learn.get();
        if memo.forwarding_epoch != epoch
            || memo.ingress_ifindex != ingress_ifindex
            || memo.ingress_vlan_id != ingress_vlan_id
        {
            return false;
        }
        if memo.is_off_link {
            return true;
        }
        if memo.src_mac != src_mac
            || now_ns < memo.last_refresh_ns
            || now_ns - memo.last_refresh_ns
                >= super::sharded_neighbor::RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS
        {
            return false;
        }
        dynamic_neighbors.shard_mac_epoch(memo.shard_indices[0] as usize) == memo.epochs[0]
            && (!memo.has_alias
                || dynamic_neighbors.shard_mac_epoch(memo.shard_indices[1] as usize)
                    == memo.epochs[1])
    }

    #[inline]
    pub(super) fn record_neighbor_learn_off_link(
        &self,
        forwarding: &ForwardingState,
        ingress_ifindex: i32,
        ingress_vlan_id: u16,
    ) {
        let epoch = forwarding.publish_epoch;
        if epoch != 0 {
            self.dest_owner_memo.neighbor_learn.set(FlowNeighborLearnMemo {
                forwarding_epoch: epoch,
                ingress_ifindex,
                ingress_vlan_id,
                is_off_link: true,
                ..FlowNeighborLearnMemo::default()
            });
        }
    }

    #[inline]
    pub(super) fn record_neighbor_learn_fresh(
        &self,
        forwarding: &ForwardingState,
        dedup: &super::LearnedNeighborDedup,
        ingress_ifindex: i32,
        ingress_vlan_id: u16,
        src_mac: [u8; 6],
    ) {
        let epoch = forwarding.publish_epoch;
        if epoch != 0 && dedup.forwarding_epoch == epoch {
            self.dest_owner_memo.neighbor_learn.set(FlowNeighborLearnMemo {
                forwarding_epoch: epoch,
                last_refresh_ns: dedup.last_refresh_ns,
                ingress_ifindex,
                epochs: dedup.epochs,
                shard_indices: dedup.shard_indices,
                ingress_vlan_id,
                src_mac,
                has_alias: dedup.logical_alias_ifindex != 0,
                is_off_link: false,
            });
        }
    }

    /// #3048/#5147: true when the neighbor table has changed THIS flow's
    /// next-hop mapping since the descriptor was cached, so its captured
    /// `dst_mac` or liveness may be stale. Reads the live epoch of only the
    /// flow's own shard (`neighbor_shard`) — a single indexed relaxed atomic
    /// load + compare on the hot path. Equal epochs (including same-MAC ARP
    /// refreshes and changes to neighbors in a DIFFERENT shard) keep the
    /// entry; an advance of this flow's own shard evicts it. A flow with no
    /// resolved next-hop (`NEIGHBOR_SHARD_NONE`) has no dynamic-neighbor
    /// dependency and is never stale.
    #[inline]
    pub(super) fn neighbor_mac_epoch_stale(
        &self,
        neighbors: &crate::afxdp::sharded_neighbor::ShardedNeighborMap,
    ) -> bool {
        if self.neighbor_shard == NEIGHBOR_SHARD_NONE {
            return false;
        }
        self.neighbor_mac_epoch != neighbors.shard_mac_epoch(self.neighbor_shard as usize)
    }
}

#[derive(Clone, Debug)]
pub(super) struct FlowCacheDebugEntry {
    pub(super) ingress_ifindex: i32,
    pub(super) egress_ifindex: i32,
    pub(super) tx_ifindex: i32,
    pub(super) session_key: crate::protocol::FlowTupleStatus,
    pub(super) forward_wire_key: crate::protocol::FlowTupleStatus,
    pub(super) reverse_canonical_key: crate::protocol::FlowTupleStatus,
    pub(super) cos_queue_id: Option<u8>,
    pub(super) dscp_rewrite: Option<u8>,
    pub(super) age_epochs: u16,
    pub(super) observed_bytes: u64,
}

#[derive(Clone, Debug)]
pub(super) struct CoSActiveFlowCount {
    pub(super) ifindex: i32,
    pub(super) queue_id: u8,
    pub(super) active_flow_count: u32,
}

/// #963 PR-A: defense-in-depth check for `from_forward_decision`.
///
/// Returns `true` if every `Some(_)` IP in `nat.rewrite_src` /
/// `nat.rewrite_dst` is the same address family as `addr_family`.
/// `None` IPs match any family (they're "no rewrite for this slot").
///
/// `addr_family` MUST be `AF_INET` or `AF_INET6`. Any other value
/// (junk meta from a malformed packet, uninitialised stack memory)
/// returns `false` so the descriptor is rejected and the flow falls
/// through to the generic in-place rewrite path. Without the
/// explicit third arm, a `addr_family != AF_INET` value would
/// silently pretend to be V6 (the `ether_type` derivation in
/// `from_forward_decision` collapses the same way for any non-V4
/// `meta.addr_family`), which is exactly the kind of latent
/// invariant violation this guard is supposed to refuse.
///
/// Called once per cache miss, not per packet.
fn nat_family_matches_addr_family(addr_family: i32, nat: &NatDecision) -> bool {
    let want_v4 = match addr_family {
        libc::AF_INET => true,
        libc::AF_INET6 => false,
        _ => return false,
    };
    let slot_ok = |opt: &Option<IpAddr>| match opt {
        None => true,
        Some(IpAddr::V4(_)) => want_v4,
        Some(IpAddr::V6(_)) => !want_v4,
    };
    slot_ok(&nat.rewrite_src) && slot_ok(&nat.rewrite_dst)
}

impl FlowCacheEntry {
    #[inline]
    pub(super) fn packet_eligible(meta: UserspaceDpMeta) -> bool {
        // #2151: `is_ack_only` == the prior `(meta.tcp_flags & 0x17) == 0x10`
        // — only established TCP (pure ACK) and UDP are cacheable.
        (meta.protocol == PROTO_TCP && crate::tcp_flags::is_ack_only(meta.tcp_flags))
            || meta.protocol == PROTO_UDP
    }

    #[inline]
    pub(super) fn should_cache(meta: UserspaceDpMeta, decision: SessionDecision) -> bool {
        // #2363: admission must use the IDENTICAL eligibility predicate the
        // LOOKUP path gates on (`packet_eligible`: UDP or established-TCP pure
        // ACK). Without this, a TCP control segment (SYN/SYN-ACK/FIN/RST) that
        // produces a ForwardCandidate decision would seed a cache entry; a
        // later pure-ACK on the same 5-tuple then takes the fast path and skips
        // the session lookup that observes/advances TCP closing state on
        // FIN/RST. The cached decision is the legitimately-computed forward
        // decision (so this is NOT a policy fail-open) — the harm is the
        // skipped flag-sensitive session-state observation. Keeping the gate in
        // `should_cache` makes admission and lookup share a single source of
        // truth for cacheability (see `packet_eligible`); PSH+ACK data segments
        // remain cacheable because `is_ack_only` ignores PSH/URG, so
        // steady-state data and UDP still fast-path.
        //
        // #2652/#3121: NPTv6 (RFC 6296 stateless prefix translation) IS
        // cacheable. The shared `nat_folds_l4_checksum` rule makes a pure,
        // single-sided NPTv6 address rewrite checksum-neutral in both the
        // descriptor delta and generic IPv6 path. When NPTv6 composes with a
        // destination rewrite and both IPs are present, the same rule folds
        // the non-neutral DNAT delta rather than skipping the whole checksum.
        //
        // NAT64 stays EXCLUDED. It is a version-changing translation (IPv6 40B
        // header <-> IPv4 20B header, fragment-header handling) built by
        // `build_nat64_*_frame` which allocates a fresh frame of a different
        // size. The in-place `RewriteDescriptor` byte-write fast path cannot
        // express a header rebuild, so NAT64 must remain on the generic path.
        Self::packet_eligible(meta)
            && matches!(meta.protocol, PROTO_TCP | PROTO_UDP)
            && !decision.nat.nat64
            && decision.resolution.disposition.is_cacheable()
    }

    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    #[cfg(test)]
    pub(super) fn from_forward_decision(
        flow: &SessionFlow,
        meta: UserspaceDpMeta,
        validation: ValidationState,
        decision: SessionDecision,
        flow_owner_rg_id: i32,
        ingress_zone: Option<u32>,
        target_binding_index: Option<usize>,
        input_filter_log: Option<CachedInputFilterLog>,
        input_filter_counters: crate::filter::CachedFilterCounters,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        apply_nat_on_fabric: bool,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
        neighbor_mac_epoch: u32,
    ) -> Option<Self> {
        Self::from_forward_decision_with_logical(
            flow,
            meta,
            validation,
            decision,
            flow_owner_rg_id,
            ingress_zone,
            target_binding_index,
            input_filter_log,
            input_filter_counters,
            forwarding,
            ha_state,
            apply_nat_on_fabric,
            rg_epochs,
            neighbor_mac_epoch,
            None,
        )
    }

    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(super) fn from_forward_decision_with_logical(
        flow: &SessionFlow,
        meta: UserspaceDpMeta,
        validation: ValidationState,
        decision: SessionDecision,
        flow_owner_rg_id: i32,
        ingress_zone: Option<u32>,
        target_binding_index: Option<usize>,
        input_filter_log: Option<CachedInputFilterLog>,
        input_filter_counters: crate::filter::CachedFilterCounters,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        apply_nat_on_fabric: bool,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
        // #3918: the caller's PRE-RESOLVE snapshot of
        // `ShardedNeighborMap::mac_change_epoch()` — read BEFORE the neighbor
        // MAC backing `decision.resolution` was resolved. Passed as a value so
        // this constructor cannot re-read the live epoch (it has no
        // `dynamic_neighbors` handle): the only source is the caller's
        // pre-resolve capture. Stamping this instead of a post-resolve read
        // closes the resolve→stamp TOCTOU that re-opened the #3048 stale-MAC
        // blackhole on a VRRP gateway MAC failover.
        neighbor_mac_epoch: u32,
        // #19866: caller-resolved logical ingress ifindex (covering QinQ / BVI
        // units absent from the single-tag `(phys, vlan)` map).
        logical_ingress_ifindex: Option<i32>,
    ) -> Option<Self> {
        // #16217 (FZDiag24, arm 2): a `MissingNeighbor` decision must
        // NEVER seed the flow cache. `is_cacheable` already excludes
        // it, so this arm is unreachable today; the explicit guard
        // keeps the invariant local to the seed constructor: a
        // transient MissingNeighbor seeded during the post-failover
        // burst (neighbor not yet resolved on the new owner) would
        // otherwise be peeked by every silent retransmit and never
        // evict, because a neighbor-less descriptor carries no live
        // neighbor binding to go stale against. Fail closed: no seed,
        // the packet takes the slow-path MissingNeighbor arm and
        // re-resolves once the neighbor lands.
        if decision.resolution.disposition == ForwardingDisposition::MissingNeighbor {
            return None;
        }
        if !Self::should_cache(meta, decision)
            || !matches!(
                decision.resolution.disposition,
                ForwardingDisposition::ForwardCandidate | ForwardingDisposition::FabricRedirect
            )
        {
            return None;
        }
        // #963 PR-A: refuse to *cache* a fast-path descriptor whose
        // ether_type (derived from `meta.addr_family` below) is
        // inconsistent with the address family of `decision.nat`'s
        // rewrite IPs. `apply_rewrite_descriptor`'s v4 arm only
        // writes V4 NAT and its v6 arm only writes V6 NAT, so a
        // mismatched descriptor would silently skip IP NAT while
        // still applying port NAT and a port-only checksum delta —
        // a forwarding-correctness bug, not a memory or checksum
        // bug, but still a bug.
        //
        // Scope of this guard: it prevents the *fast path from
        // persisting* a mismatched descriptor in the flow cache.
        // The generic in-place rewrite path
        // (`rewrite_forwarded_frame_in_place`) and its NAT helpers
        // (`apply_nat_ipv4` / `apply_nat_ipv6`) also gate IP NAT
        // on family-match, so the first packet that triggers the
        // bug still has its IP NAT silently skipped on either
        // path. What PR-A buys is that the bug stays
        // first-packet-only — without this guard, every subsequent
        // packet on the same flow would re-hit the bad cached
        // descriptor and re-skip IP NAT. The flow falls through
        // uncached, gets re-evaluated from policy on each miss,
        // and the upstream NAT pipeline (which should produce a
        // family-consistent decision) gets another chance.
        //
        // The upstream invariant is that NAT rules are typed by
        // family in the policy compiler, so this guard should not
        // fire in practice. We don't rely on the upstream proof:
        // a release-strength check converts unbounded persistent
        // skip into bounded first-packet-only skip. Cost is two
        // enum-discriminant compares per cache miss, not per packet.
        if !nat_family_matches_addr_family(meta.addr_family as i32, &decision.nat) {
            debug_assert!(
                false,
                "RewriteDescriptor af-mismatch refused: addr_family={} \
                 rewrite_src={:?} rewrite_dst={:?}",
                meta.addr_family, decision.nat.rewrite_src, decision.nat.rewrite_dst,
            );
            return None;
        }
        // The flow-cache key is a 5-tuple and does not include DSCP.
        // DSCP-sensitive filters must be re-evaluated on every packet,
        // otherwise a first-packet accept/drop/log/classification
        // decision could be replayed for later packets in the same flow
        // with a different DSCP value.
        let is_v6 = meta.addr_family as i32 == libc::AF_INET6;
        let ingress_ifindex = logical_ingress_ifindex.unwrap_or_else(|| {
            resolve_ingress_logical_ifindex(
                forwarding,
                meta.ingress_ifindex as i32,
                meta.ingress_vlan_id,
            )
            .unwrap_or(meta.ingress_ifindex as i32)
        });
        if crate::filter::interface_input_filter_has_dscp_match(
            &forwarding.filter_state,
            ingress_ifindex,
            is_v6,
        ) {
            return None;
        }
        if crate::filter::interface_output_filter_has_dscp_match(
            &forwarding.filter_state,
            decision.resolution.egress_ifindex,
            is_v6,
        ) {
            return None;
        }
        // #2362: same coherency hazard for per-packet L4 match terms
        // (tcp-flags / is-fragment / icmp-type / icmp-code). They are not in
        // the 5-tuple flow-cache key and vary per packet within a flow, so a
        // cached first-packet decision must not be replayed. Decline the cache
        // whenever the ingress input filter or the resolved egress output
        // filter carries such a term.
        if crate::filter::interface_input_filter_has_per_packet_l4_match(
            &forwarding.filter_state,
            ingress_ifindex,
            is_v6,
        ) {
            return None;
        }
        if crate::filter::interface_output_filter_has_per_packet_l4_match(
            &forwarding.filter_state,
            decision.resolution.egress_ifindex,
            is_v6,
        ) {
            return None;
        }
        // Keep cache invalidation tied to the flow owner RG, not the current
        // fabric parent ifindex. During split-RG operation a live flow can
        // temporarily resolve to FabricRedirect, but failback must still evict
        // that cached redirect as soon as the owning RG flips locally.
        //
        // #16217 (FZDiag35): the explicit caller stamp is preferred
        // over the egress-row derivation. For a session-hit seed the
        // caller passes the resolved session's stored owner — for a
        // reverse row that is now the FORWARD flow's LAN-member RG
        // at seed time (see `build_reverse_session_from_forward_match`),
        // not the reply-egress row's RG. The old fallback read
        // `owner_rg_for_resolution(decision)` (the RETH row's RG2),
        // which stays active on both nodes, so stamp=2 reverse
        // entries were judged locally owned forever and the
        // departed-owner supersession arm never fired for them.
        // `from_forward_decision` cannot see the forward session
        // itself (it only receives the already-resolved reverse
        // decision + the caller's owner), so the preference is
        // exactly this: an explicit positive caller stamp wins; the
        // egress-row derivation remains only for callers with no
        // session owner to offer (new-flow seeds, whose forward
        // owner IS the egress owner).
        let owner_rg_id = if flow_owner_rg_id > 0 {
            flow_owner_rg_id
        } else {
            owner_rg_for_resolution(forwarding, decision.resolution)
        };
        // #3642: the egress output firewall filter matches the POST-NAT on-wire
        // tuple (Junos applies output filters AFTER NAT). Feed the cached
        // TX-selection the egress wire key derived from the pre-NAT session key
        // + this flow's NAT decision, not the raw pre-NAT `forward_key`. NAT64
        // is never cached (`should_cache` excludes it), so this only rewrites
        // the SNAT/DNAT address/port fields; the cache LOOKUP `key` below stays
        // the pre-NAT tuple (matched against the parsed ingress flow).
        // #5158: the post-NAT wire key is correct for the egress OUTPUT filter,
        // but the ingress INPUT filter matched this packet on its PRE-NAT ingress
        // tuple (Junos applies input filters BEFORE NAT). Seed the cached
        // descriptor with the post-NAT wire key for TX selection and the pre-NAT
        // `forward_key` as the ingress re-walk key so a NAT'd flow's cached
        // descriptor still carries the ingress `then forwarding-class` /
        // dscp-rewrite / three-color policer.
        let tx_selection_wire_key = forward_wire_key(&flow.forward_key, decision.nat);
        let tx_selection = resolve_cached_cos_tx_selection_prenat_with_logical(
            forwarding,
            decision.resolution.egress_ifindex,
            meta,
            &tx_selection_wire_key,
            &flow.forward_key,
            Some(ingress_ifindex),
        );
        // #3777: the cos TX-selection rebuild folds an interface INPUT filter's
        // `then count` handles into `tx_selection.filter_counters` when the
        // egress interface has no output filter. Drop those from the dedicated
        // input replay set so a count-plus-forwarding-class input term is
        // recorded once per hit, not twice.
        let mut input_filter_counters = input_filter_counters;
        input_filter_counters.retain_absent_from(&tx_selection.filter_counters);
        // #5147: the shard of this flow's resolved next-hop neighbor
        // `(neighbor_ifindex, next_hop)`, where `neighbor_ifindex` is the
        // ifindex the neighbor is actually keyed under in the ShardedNeighborMap
        // — the OUTER transport ifindex for a tunnel (gr-/wg-) egress, NOT the
        // logical tunnel `egress_ifindex`. `outer_neighbor_ifindex` returns
        // `egress_ifindex` unchanged for a direct/connected/static resolution
        // (identical to the pre-#5147-review behavior) and the outer ifindex
        // for a tunnel, matching the `(ifindex, ip)` key whose epoch advances
        // on a MAC replacement or actual removal. Keying on the logical
        // `egress_ifindex` for tunnels (the review MAJOR) stamped a DIFFERENT
        // shard than the bump, so a tunnel flow never evicted on its outer
        // gateway's mapping change — a #3048 stale-MAC blackhole.
        // `neighbor_shard` scopes invalidation: only a MAC replacement or
        // removal in THIS shard evicts the entry (targeted, per #5147), not
        // every neighbor change. A cacheable disposition (ForwardCandidate /
        // FabricRedirect) always carries a next-hop; the `None` arm marks a
        // no-dynamic-neighbor-dependency flow that is never neighbor-stale.
        // NOTE: this MUST use the IDENTICAL computation as the pre-resolve epoch
        // snapshot key in poll_descriptor (`outer_neighbor_ifindex`, which per
        // #19078 reads the stamped `resolution.outer_egress_ifindex` directly
        // without re-resolving), or the stamped epoch and this shard would key
        // different shards.
        let neighbor_shard = match decision.resolution.next_hop {
            Some(nh) => crate::afxdp::sharded_neighbor::ShardedNeighborMap::shard_index(&(
                crate::afxdp::forwarding::outer_neighbor_ifindex(
                    forwarding,
                    None,
                    &decision.resolution,
                ),
                nh,
            )) as u16,
            None => NEIGHBOR_SHARD_NONE,
        };
        let dst_mac = decision.resolution.neighbor_mac.unwrap_or([0; 6]);
        let src_mac = decision.resolution.src_mac.unwrap_or([0; 6]);
        let tx_vlan_id = decision.resolution.tx_vlan_id;
        let ether_type = if meta.addr_family as i32 == libc::AF_INET {
            0x0800
        } else {
            0x86dd
        };
        let (eth_header, eth_len) =
            RewriteDescriptor::encode_eth_header(dst_mac, src_mac, tx_vlan_id, ether_type);
        Some(Self {
            key: flow.forward_key.clone(),
            // `FlowCache::insert` replaces the packet metadata ifindex with
            // the owning physical binding on production caches. Keep this
            // metadata value for standalone caches and the initial entry
            // construction; the logical identity is stored separately below.
            ingress_ifindex: meta.ingress_ifindex as i32,
            // #5139: the LOGICAL (VLAN-selecting) ingress ifindex resolved above
            // (`ingress_ifindex` local) is the zone-selecting identity; stamp it
            // as the additional in-set match discriminator.
            logical_ingress_ifindex: ingress_ifindex,
            descriptor: RewriteDescriptor {
                dst_mac,
                src_mac,
                fabric_redirect: decision.resolution.disposition
                    == ForwardingDisposition::FabricRedirect,
                tx_vlan_id,
                ether_type,
                eth_header,
                eth_len,
                egress_ifindex: decision.resolution.egress_ifindex,
                tx_ifindex: decision.resolution.tx_ifindex,
                target_binding_index,
                input_filter_log,
                input_filter_counters,
                tx_selection,
                apply_nat_on_fabric,
                last_queue_id: None,
                ..RewriteDescriptor::from_decision(flow, decision.nat)
            },
            decision,
            policy_deny: None,
            deny_expires_at_secs: 0,
            cluster_terminal_source_ifindex: 0,
            cluster_terminal_stamp_owner_rg: 0,
            metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: ingress_zone.unwrap_or(0),
            egress_zone: 0,
            ingress_zone_check: crate::session::zone_vintage_check_for_id(
                &forwarding.zone_id_to_name,
                ingress_zone.unwrap_or(0),
            ),
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            // #2508: flow-cache seed carries no per-policy `then log`.
            log_session_init: false,
            log_session_close: false,
            // #3056: the flow-cache descriptor metadata is replay state for an
            // already-installed session (the install on the slow path stamps
            // the real policy ID); this seed value is never published itself.
            policy_id: 0,
            // #3227: the real per-app idle timeout is stamped by the
            // slow-path install; the flow-cache seed uses the global one.
            inactivity_timeout_ns: None,
            // #3073: the flow-cache hit path re-counts every packet against
            // the admitting policy, so the seed needs the real handle. This
            // constructor leaves it 0; the population site
            // (`poll_descriptor`) stamps `entry.metadata.policy_counter_idx`
            // from the established flow's metadata after construction.
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None, },
            stamp: FlowCacheStamp::capture(
                validation.config_generation,
                validation.fib_generation,
                owner_rg_id,
                ha_state,
                rg_epochs,
            ),
            observed_bytes: u64::from(meta.pkt_len),
            // #1219: 0 = "never touched"; first lookup hit will stamp
            // it with the current epoch.
            last_used_epoch: 0,
            fwd_group_decision: 0,
            // #3048/#3918/#5147: the neighbor-resolution epoch is captured by
            // the caller BEFORE it resolves the neighbor for `decision`
            // (the caller owns the `dynamic_neighbors` handle) and passed in
            // as `neighbor_mac_epoch` — the pre-resolve snapshot value for the
            // resolved neighbor's OWN shard (`neighbor_shard`, above). Reading
            // it pre-resolve — instead of a fresh post-resolve shard read at
            // stamp time — closes the resolve→stamp TOCTOU: a MAC replacement
            // or removal landing between the resolve and here advances the
            // live shard epoch past this stamped (older) value, so the entry
            // is stale on its next fast-path hit (`neighbor_mac_epoch_stale`)
            // and re-resolved to the current neighbor state.
            neighbor_mac_epoch,
            neighbor_shard,
            fabric_established: false,
            dest_owner_memo: DestOwnerMemo::default(),
            // #19173: bound by `stage_flow_cache_seed`, which owns the
            // session table; unbound until then.
            backing_install_epoch: crate::session::PROBE_ANY_INCARNATION,
            backing_handle_hint: std::cell::Cell::new(u32::MAX),
            backing_fwd_handle_hint: std::cell::Cell::new(u32::MAX),
        })
    }
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    #[cfg(test)]
    pub(super) fn from_deny_decision(
        flow: &SessionFlow,
        meta: UserspaceDpMeta,
        validation: ValidationState,
        decision: SessionDecision,
        flow_owner_rg_id: i32,
        ingress_zone: u32,
        egress_zone: u32,
        policy_counter_idx: u32,
        policy_counter: Option<Arc<crate::policy::PolicyRuleCounter>>,
        policy_deny: Option<CachedPolicyDeny>,
        input_filter_log: Option<CachedInputFilterLog>,
        input_filter_counters: crate::filter::CachedFilterCounters,
        deny_expires_at_secs: u64,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
    ) -> Option<Self> {
        Self::from_deny_decision_with_logical(
            flow,
            meta,
            validation,
            decision,
            flow_owner_rg_id,
            ingress_zone,
            egress_zone,
            policy_counter_idx,
            policy_counter,
            policy_deny,
            input_filter_log,
            input_filter_counters,
            deny_expires_at_secs,
            forwarding,
            ha_state,
            rg_epochs,
            None,
        )
    }

    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(super) fn from_deny_decision_with_logical(
        flow: &SessionFlow,
        meta: UserspaceDpMeta,
        validation: ValidationState,
        decision: SessionDecision,
        flow_owner_rg_id: i32,
        ingress_zone: u32,
        egress_zone: u32,
        policy_counter_idx: u32,
        policy_counter: Option<Arc<crate::policy::PolicyRuleCounter>>,
        policy_deny: Option<CachedPolicyDeny>,
        input_filter_log: Option<CachedInputFilterLog>,
        input_filter_counters: crate::filter::CachedFilterCounters,
        deny_expires_at_secs: u64,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
        logical_ingress_ifindex: Option<i32>,
    ) -> Option<Self> {
        let disposition = decision.resolution.disposition;
        if !Self::should_cache(meta, decision)
            || !matches!(
                disposition,
                ForwardingDisposition::PolicyDenied | ForwardingDisposition::DiscardRoute
            )
            || (disposition == ForwardingDisposition::PolicyDenied) != policy_deny.is_some()
        {
            return None;
        }

        let logical_ingress_ifindex = logical_ingress_ifindex.unwrap_or_else(|| {
            resolve_ingress_logical_ifindex(
                forwarding,
                meta.ingress_ifindex as i32,
                meta.ingress_vlan_id,
            )
            .unwrap_or(meta.ingress_ifindex as i32)
        });
        let is_v6 = matches!(flow.dst_ip, IpAddr::V6(_));
        // The cache key omits DSCP and per-packet L4 predicates. An input
        // filter can deny before zone policy on a later packet with the same
        // flow key, so only cache when its verdict is tuple-stable.
        if crate::filter::interface_input_filter_has_dscp_match(
            &forwarding.filter_state,
            logical_ingress_ifindex,
            is_v6,
        ) || crate::filter::interface_input_filter_has_per_packet_l4_match(
            &forwarding.filter_state,
            logical_ingress_ifindex,
            is_v6,
        ) {
            return None;
        }
        let owner_rg_id = if flow_owner_rg_id > 0 {
            flow_owner_rg_id
        } else {
            owner_rg_for_resolution(forwarding, decision.resolution)
        };
        // #16269 (option c, seed time): a DiscardRoute carrying the FIB
        // `source_ifindex` provenance stamp is cluster-terminal-derived
        // (demoted ClusterTerminalHAInactive; operator discards never
        // carry the stamp). Preserve that provenance INTO the cached
        // entry and refuse the 1s deny TTL for it: the hit path judges
        // the cached decision against CURRENT ownership, and a deny-TTL
        // expiry/re-seed race at takeover must not strand the entry
        // before that judgment can run. Generation/RG-epoch/lease
        // fences still bound the entry. Operator discards
        // (source_ifindex == 0) and PolicyDenied keep the caller's TTL
        // bit-identically.
        let cluster_terminal_provenance = disposition == ForwardingDisposition::DiscardRoute
            && decision.resolution.source_ifindex > 0;
        let deny_expires_at_secs = if cluster_terminal_provenance {
            CLUSTER_TERMINAL_DENY_EXPIRES_AT_SECS
        } else {
            deny_expires_at_secs
        };
        Some(Self {
            key: flow.forward_key.clone(),
            ingress_ifindex: meta.ingress_ifindex as i32,
            logical_ingress_ifindex,
            descriptor: RewriteDescriptor {
                input_filter_log,
                input_filter_counters,
                ..RewriteDescriptor::default()
            },
            decision,
            metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone,
            egress_zone,
            ingress_zone_check: crate::session::zone_vintage_check_for_id(
                &forwarding.zone_id_to_name,
                ingress_zone,
            ),
            egress_zone_check: crate::session::zone_vintage_check_for_id(
                &forwarding.zone_id_to_name,
                egress_zone,
            ),
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: policy_deny.map_or(0, |deny| deny.policy_id),
            inactivity_timeout_ns: None,
            policy_counter_idx,
            policy_counter,
            nat_scope_ifindex: None, },
            stamp: FlowCacheStamp::capture(
                validation.config_generation,
                validation.fib_generation,
                owner_rg_id,
                ha_state,
                rg_epochs,
            ),
            policy_deny,
            deny_expires_at_secs,
            cluster_terminal_source_ifindex: if cluster_terminal_provenance {
                decision.resolution.source_ifindex
            } else {
                0
            },
            cluster_terminal_stamp_owner_rg: if cluster_terminal_provenance {
                owner_rg_id
            } else {
                0
            },
            observed_bytes: u64::from(meta.pkt_len),
            last_used_epoch: 0,
            fwd_group_decision: 0,
            neighbor_mac_epoch: 0,
            neighbor_shard: NEIGHBOR_SHARD_NONE,
            fabric_established: false,
            dest_owner_memo: DestOwnerMemo::default(),
            // #19173: a deny entry carries no backing-session dependency
            // and never reaches the fused probe.
            backing_install_epoch: crate::session::PROBE_ANY_INCARNATION,
            backing_handle_hint: std::cell::Cell::new(u32::MAX),
            backing_fwd_handle_hint: std::cell::Cell::new(u32::MAX),
        })
    }
}

/// #16220: every distinct reason a flow-cache entry is dropped. The
/// aggregate `evictions` counter alone could not attribute the
/// 0-hit/6.9M-eviction regression on PR #16217; each arm is counted
/// separately and exported per binding.
///
/// Per-worker flow cache. 4-way set-associative with LRU eviction
/// within each set (#918). Layout: `FLOW_CACHE_SETS = 1024` sets,
/// each holding `FLOW_CACHE_WAYS = 4` ways. The `entries` vec
/// is stored row-major: set `s` occupies indices
/// `[s * WAYS, s * WAYS + WAYS)`. Per set, `lru[s]` is a
/// permutation of `[0, 1, 2, 3]` where index 0 is MRU and
/// index 3 is LRU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FlowCacheEvictionArm {
    LookupGeneration = 0,
    LookupRgEpoch = 1,
    LookupLease = 2,
    LookupDenyExpiry = 3,
    LookupScheduler = 4,
    SchedulerPhaseFlush = 5,
    Collision = 6,
    PostHitNeighborMac = 7,
    PostHitDecisionInvalid = 8,
    PostHitDenySuperseded = 9,
    PostHitSessionDead = 10,
    /// #16220 sub-arms of PostHitDecisionInvalid: which check inside
    /// `cached_flow_decision_valid` (or its fabric-redirect guard)
    /// rejected the cached decision. Kept separate so the live readout
    /// names the exact sub-check without another instrumented build.
    PostHitEnforceChanged = 11,
    PostHitOwnerActiveRedirect = 12,
    PostHitFabricLocalWins = 13,
    PostHitFabricIngressLocalWins = 14,
    PostHitFabricRedirectOnFabricIngress = 15,
    PostHitFabricLocalWinsSameOwner = 16,
    /// #16269: fabric-ingress cached DiscardRoute with certain
    /// cluster-terminal origin whose would-be egress RG is now
    /// locally active — stale at takeover, evicted for re-resolve.
    PostHitFabricIngressDiscardNowLocal = 17,
    /// #16270 (cache supersession): cached ForwardCandidate whose
    /// egress RG is known but no longer forwarding-active locally —
    /// stale after its RG left the node, evicted for re-resolve
    /// (slow path fabric-redirects it to the new owner).
    PostHitForwardCandidateEgressDeparted = 18,
    /// #18566: direct-ingress cached FabricRedirect whose destination's
    /// connected-owner RG is now locally active, evicted so the slow path
    /// re-homes it onto the local egress. Its own arm so a re-home that does
    /// not stick (the slow path re-seeding the redirect each packet) shows up
    /// here instead of hiding under the owner-active arm.
    PostHitFabricRedirectDestinationNowLocal = 19,
    /// #18656 sub-arms of PostHitSessionDead: which refusal inside the
    /// fused cache-hit probe (`SessionTable::probe_hit_inner`) fired.
    /// NoRecord: the packet key resolved no record on this worker's table
    /// (direct key or reverse-translated alias), or (#19173) it resolved a
    /// record of another incarnation than the one the entry was seeded from
    /// (`ProbeHitVerdict::Replaced`): the seeded record is gone either way.
    /// #19173 measured a dedicated arm and dropped it: the extra slot
    /// shifted `FlowCache`/`BindingLiveState` and cost the whole established
    /// hit about 6 ns per packet (docs/log/19173.md). IdleCrossed: the record
    /// was found but its idle deadline had passed and no companion proved
    /// the flow live (#16223). PostHitSessionDead keeps the TTL-expiring
    /// liveness-only probe, which does not attribute.
    PostHitSessionDeadNoRecord = 20,
    PostHitSessionDeadIdleCrossed = 21,
}

pub(super) const FLOW_CACHE_EVICTION_ARM_COUNT: usize = 22;

/// #19173 fold (r24 P3-2): flow-cache hits refused because the backing key
/// resolved ANOTHER incarnation of its row than the one the entry was seeded
/// from (`ProbeHitVerdict::Replaced`). Each is also counted under the
/// `post_hit_session_dead_no_record` eviction arm, so this is the replaced
/// SUBSET of that arm: no-record minus this is the genuine no-record count
/// (the #18656 moved-session signature).
///
/// Process-global and cold on purpose: a dedicated eviction arm grew the
/// per-binding eviction array inside `FlowCache`/`BindingLiveState` and cost
/// the whole established hit about 6 ns per packet in layout shift
/// (docs/log/19173.md). This lives outside every hot struct and is written
/// only on the refusal path (`note_flow_cache_replaced_eviction`). Exported
/// as `ProcessStatus.flow_cache_replaced_evictions` and the Prometheus
/// counter `xpf_userspace_flow_cache_replaced_evictions_total`.
pub(in crate::afxdp) static FLOW_CACHE_REPLACED_EVICTIONS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
thread_local! {
    /// Test-only per-thread mirror of [`FLOW_CACHE_REPLACED_EVICTIONS`], so a
    /// cell can assert an exact count while other cells bump the global.
    pub(in crate::afxdp) static FLOW_CACHE_REPLACED_EVICTIONS_THIS_THREAD: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// Count one `Replaced` refusal. Out of line and cold; called only from the
/// hit stage's out-of-line refusal handler (`evict_refused_cache_hit`).
#[cold]
#[inline(never)]
pub(in crate::afxdp) fn note_flow_cache_replaced_eviction() {
    FLOW_CACHE_REPLACED_EVICTIONS.fetch_add(1, Ordering::Relaxed);
    #[cfg(test)]
    FLOW_CACHE_REPLACED_EVICTIONS_THIS_THREAD.with(|count| count.set(count.get() + 1));
}

/// The status surface's read of [`FLOW_CACHE_REPLACED_EVICTIONS`]
/// (`Coordinator::flow_cache_replaced_evictions_total`).
pub(in crate::afxdp) fn flow_cache_replaced_evictions() -> u64 {
    FLOW_CACHE_REPLACED_EVICTIONS.load(Ordering::Relaxed)
}

impl FlowCacheEvictionArm {
    pub(super) const ALL: [Self; FLOW_CACHE_EVICTION_ARM_COUNT] = [
        Self::LookupGeneration,
        Self::LookupRgEpoch,
        Self::LookupLease,
        Self::LookupDenyExpiry,
        Self::LookupScheduler,
        Self::SchedulerPhaseFlush,
        Self::Collision,
        Self::PostHitNeighborMac,
        Self::PostHitDecisionInvalid,
        Self::PostHitDenySuperseded,
        Self::PostHitSessionDead,
        Self::PostHitEnforceChanged,
        Self::PostHitOwnerActiveRedirect,
        Self::PostHitFabricLocalWins,
        Self::PostHitFabricIngressLocalWins,
        Self::PostHitFabricRedirectOnFabricIngress,
        Self::PostHitFabricLocalWinsSameOwner,
        Self::PostHitFabricIngressDiscardNowLocal,
        Self::PostHitForwardCandidateEgressDeparted,
        Self::PostHitFabricRedirectDestinationNowLocal,
        Self::PostHitSessionDeadNoRecord,
        Self::PostHitSessionDeadIdleCrossed,
    ];

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::LookupGeneration => "lookup_generation",
            Self::LookupRgEpoch => "lookup_rg_epoch",
            Self::LookupLease => "lookup_lease",
            Self::LookupDenyExpiry => "lookup_deny_expiry",
            Self::LookupScheduler => "lookup_scheduler",
            Self::SchedulerPhaseFlush => "scheduler_phase_flush",
            Self::Collision => "collision",
            Self::PostHitNeighborMac => "post_hit_neighbor_mac",
            Self::PostHitDecisionInvalid => "post_hit_decision_invalid",
            Self::PostHitDenySuperseded => "post_hit_deny_superseded",
            Self::PostHitSessionDead => "post_hit_session_dead",
            Self::PostHitEnforceChanged => "post_hit_enforce_changed",
            Self::PostHitOwnerActiveRedirect => "post_hit_owner_active_redirect",
            Self::PostHitFabricLocalWins => "post_hit_fabric_local_wins",
            Self::PostHitFabricIngressLocalWins => "post_hit_fabric_ingress_local_wins",
            Self::PostHitFabricRedirectOnFabricIngress => {
                "post_hit_fabric_redirect_on_fabric_ingress"
            }
            Self::PostHitFabricLocalWinsSameOwner => "post_hit_fabric_local_wins_same_owner",
            Self::PostHitFabricIngressDiscardNowLocal => {
                "post_hit_fabric_ingress_discard_now_local"
            }
            Self::PostHitForwardCandidateEgressDeparted => {
                "post_hit_forward_candidate_egress_departed"
            }
            Self::PostHitFabricRedirectDestinationNowLocal => {
                "post_hit_fabric_redirect_destination_now_local"
            }
            Self::PostHitSessionDeadNoRecord => "post_hit_session_dead_no_record",
            Self::PostHitSessionDeadIdleCrossed => "post_hit_session_dead_idle_crossed",
        }
    }
}

pub(super) struct FlowCache {
    /// Physical ifindex of the binding that owns this per-binding cache.
    ///
    /// `0` is reserved for standalone test caches. Entries admitted after
    /// tunnel decapsulation still use this physical identity for set
    /// placement/invalidation; their distinct tunnel logical identity remains
    /// in `FlowCacheEntry::logical_ingress_ifindex`.
    binding_ifindex: i32,
    pub(super) entries: Vec<Option<FlowCacheEntry>>,
    /// Per-set LRU permutation. `lru[s][0]` = MRU way, `lru[s][3]` = LRU way.
    /// Initialized to `[0, 1, 2, 3]` for every set so eviction order on a
    /// fresh set is deterministic.
    pub(super) lru: Vec<[u8; FLOW_CACHE_WAYS]>,
    pub(super) hits: u64,
    pub(super) misses: u64,
    pub(super) evictions: u64,
    /// #16220: per-arm breakdown of `evictions` so a retention failure is
    /// attributable without perf. Index by `FlowCacheEvictionArm as usize`.
    pub(super) evictions_by_arm: [u64; FLOW_CACHE_EVICTION_ARM_COUNT],
    /// Collision evictions = inserts that displaced a different-key entry
    /// (i.e. the set was full and we kicked out the LRU way). Tracked
    /// separately from `evictions` (which also counts stale-on-lookup
    /// evictions) for hot-set diagnosis.
    pub(super) collision_evictions: u64,
    /// #1219 / #20527: per-binding epoch counter for the active-flow-count signal.
    /// Owner-only state. Incremented solely on the 65 ms wall-clock cadence via
    /// `binding_state/debug_state.rs::publish_binding_debug_state` ->
    /// `tick_advance_epoch()`. `lookup()` writes this value into
    /// `entry.last_used_epoch` on every hit so `active_flow_debug_entries()`
    /// distinguishes entries touched within the last `ACTIVE_WINDOW_EPOCHS`
    /// ticks (= 10 × 65 ms ≈ 650 ms wall-clock window).
    pub(super) current_epoch: u16,
    /// Scheduler lease phase last observed by the lookup path. On transition
    /// into expiry, entries from the prior phase cannot be trusted when a
    /// scheduled DENY/REJECT may become eligible.
    scheduler_expired: bool,
    /// #18560: set for the length of a held pass (packets stamped with a view
    /// this worker has left). A key match with OTHER generations is then the
    /// entry the CURRENT view seeded, not a stale one: the lookup reports a
    /// miss without evicting it, so a held packet never costs the next
    /// current packet a slow-path trip (seat W).
    pub(super) held_compare_only: bool,
    /// Pre-mixed per-process keyed hash state cached inside the worker-owned
    /// `FlowCache` to eliminate per-packet `OnceLock` + key-schedule overhead.
    hash_state: crate::hot_hash_seed::HotPathSeededState,
    /// #20893: reusable bounded top-`limit` candidate heap scratch so periodic
    /// `active_flow_debug_entries` sweeps never allocate/grow up to `FLOW_CACHE_SIZE`.
    debug_candidates_scratch: Vec<(usize, u64, u16, Option<u8>)>,
}

/// Saved metadata read by armed packet stage tracing on flow-cache hits (#19682).
#[derive(Clone, Copy, Debug)]
pub(super) struct FlowCacheTraceInfo {
    pub decision: SessionDecision,
    pub cos_queue: u8,
    pub is_drop: bool,
    pub policy_id: u32,
    pub egress_zone: u32,
    pub policy_deny: bool,
    pub policy_deny_reject: bool,
}

impl FlowCache {
    pub(super) fn new() -> Self {
        Self::new_for_binding(0)
    }

    pub(super) fn new_for_binding(binding_ifindex: i32) -> Self {
        Self {
            binding_ifindex,
            entries: (0..FLOW_CACHE_SIZE).map(|_| None).collect(),
            lru: vec![[0u8, 1, 2, 3]; FLOW_CACHE_SETS],
            hits: 0,
            misses: 0,
            evictions: 0,
            evictions_by_arm: [0; FLOW_CACHE_EVICTION_ARM_COUNT],
            collision_evictions: 0,
            current_epoch: 1,
            scheduler_expired: false,
            held_compare_only: false,
            hash_state: crate::hot_hash_seed::HotPathSeededState::default(),
            debug_candidates_scratch: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn note_eviction(&mut self, arm: FlowCacheEvictionArm) {
        self.evictions += 1;
        self.evictions_by_arm[arm as usize] += 1;
    }

    #[inline]
    pub(super) fn evictions_for(&self, arm: FlowCacheEvictionArm) -> u64 {
        self.evictions_by_arm[arm as usize]
    }

    /// #1219: advance the per-binding active-flow epoch counter.
    /// Called from the worker's existing ~65ms tick. Wrapping u16
    /// arithmetic; `count_active_flows` uses `wrapping_sub` to be
    /// safe across the wrap boundary. Epoch 0 is reserved as the
    /// "never touched" sentinel in `FlowCacheEntry::last_used_epoch`;
    /// skip it on wraparound so the sentinel invariant holds forever.
    pub(super) fn tick_advance_epoch(&mut self) {
        self.current_epoch = match self.current_epoch.wrapping_add(1) {
            0 => 1, // skip sentinel value
            n => n,
        };
    }

    /// #1219 / #20527: count cache entries hit in the last `ACTIVE_WINDOW_EPOCHS`
    /// ticks. Epoch advance is driven solely by the 65 ms wall-clock gate in
    /// `binding_state/debug_state.rs::publish_binding_debug_state` (10 epochs ≈
    /// 650 ms). Owner-only periodic scan; not on the hot path.
    /// O(N) over `FLOW_CACHE_SIZE` (4096 entries, see top of this file).
    #[cfg(test)]
    pub(super) fn count_active_flows(&self) -> u32 {
        let mut active = 0u32;
        for slot in self.entries.iter() {
            if let Some(entry) = slot {
                if self.active_entry_age(entry).is_some() {
                    active = active.saturating_add(1);
                }
            }
        }
        active
    }

    /// Age predicate for the test-only `count_active_flows` counter.
    /// The production scan (`active_flow_debug_entries`) inlines the
    /// same math so it can clamp under the `iter_mut` borrow.
    /// NOTE (#1741): this helper does NOT clamp; the wrap-ghost
    /// protection lives in `active_flow_debug_entries`, which
    /// sentinel-clears out-of-window stamps on every scan.
    #[cfg(test)]
    fn active_entry_age(&self, entry: &FlowCacheEntry) -> Option<u16> {
        // last_used_epoch == 0 marks "never touched"; skip.
        if entry.last_used_epoch == 0 {
            return None;
        }
        let age = self.current_epoch.wrapping_sub(entry.last_used_epoch);
        (age < ACTIVE_WINDOW_EPOCHS).then_some(age)
    }

    /// #1249: return a bounded active-flow debug map from the same
    /// owner-only scan that backs `count_active_flows`. This runs on
    /// the worker's debug/status cadence, not in the packet path.
    ///
    /// #1741 / #20527: the scan also SENTINEL-CLEARS (`last_used_epoch = 0`) every
    /// entry whose age has left the `ACTIVE_WINDOW_EPOCHS` window. Both
    /// stamps are u16 with a 65535-tick cycle, so without the clamp a
    /// dead entry's frozen stamp re-enters the window for exactly
    /// `ACTIVE_WINDOW_EPOCHS` ticks once per wrap ("ghost resurrection"),
    /// intermittently inflating `cos_active_flow_count` and every derived
    /// fairness gauge. The clamp is airtight because `tick_advance_epoch`
    /// and this scan are co-located at the single production call site
    /// (`binding_state/debug_state.rs::publish_binding_debug_state`, driven
    /// solely by the 65 ms wall-clock gate): an entry is cleared on the first
    /// scan after leaving the window and a wrapped `current_epoch` can never
    /// re-match it. A clamped entry is NOT evicted — a later lookup hit
    /// re-stamps it and it counts again.
    /// Restored invariant: counted active ⇔ hit within the last
    /// `ACTIVE_WINDOW_EPOCHS` ticks, with no wrap exception.
    pub(super) fn active_flow_debug_entries(
        &mut self,
        limit: usize,
    ) -> (u32, Vec<FlowCacheDebugEntry>, Vec<CoSActiveFlowCount>, bool) {
        /// Candidate A is strictly BETTER than B iff A has more observed bytes,
        /// or equal observed bytes with a smaller cache slot index (deterministic
        /// tie-breaker matching the full-sort oracle).
        #[inline]
        fn is_better(a: &(usize, u64, u16, Option<u8>), b: &(usize, u64, u16, Option<u8>)) -> bool {
            a.1 > b.1 || (a.1 == b.1 && a.0 < b.0)
        }

        /// Sift element at `idx` down in a min-heap where the root (`heap[0]`) is
        /// the WORST element in the retained top-`limit` set (smallest bytes, then
        /// largest slot index).
        #[inline]
        fn sift_down_worst(heap: &mut [(usize, u64, u16, Option<u8>)], mut idx: usize) {
            let len = heap.len();
            loop {
                let left = idx * 2 + 1;
                if left >= len {
                    break;
                }
                let right = left + 1;
                let worst_child = if right < len && is_better(&heap[left], &heap[right]) {
                    right
                } else {
                    left
                };
                if is_better(&heap[idx], &heap[worst_child]) {
                    heap.swap(idx, worst_child);
                    idx = worst_child;
                } else {
                    break;
                }
            }
        }

        let limit = limit.min(FLOW_CACHE_SIZE);
        let mut active = 0u32;
        let mut truncated = false;
        let mut cos_counts = BTreeMap::<(i32, u8), u32>::new();
        // #20893: reuse per-binding scratch bounded to `<= limit` (at most 256
        // entries) instead of allocating a fresh Vec that grows to 4096 every
        // 65 ms telemetry tick.
        let candidates = &mut self.debug_candidates_scratch;
        candidates.clear();
        if limit > 0 && candidates.capacity() < limit {
            candidates.reserve_exact(limit - candidates.len());
        }
        let mut heapified = false;
        // Copy the epoch to a local: the age math must run inside the
        // `iter_mut` borrow below, where `self.active_entry_age` (a
        // `&self` method) is not callable.
        let current_epoch = self.current_epoch;
        for (slot_idx, slot) in self.entries.iter_mut().enumerate() {
            let Some(entry) = slot else {
                continue;
            };
            if entry.last_used_epoch == 0 {
                continue;
            }
            let age_epochs = current_epoch.wrapping_sub(entry.last_used_epoch);
            if age_epochs >= ACTIVE_WINDOW_EPOCHS {
                // #1741: out of the active window — sentinel-clear so the
                // u16 wrap can never resurrect this stamp. Owner-only
                // store on the debug cadence; not on the packet path.
                entry.last_used_epoch = 0;
                continue;
            }
            active = active.saturating_add(1);
            // #13077: report the queue the flow's packets were actually
            // last served on, not the frozen seed selection: a BA-cached
            // flow reclassifies per packet, so the seed queue misattributes
            // both the per-queue counts and the per-flow rows (and every
            // gauge/estimator derived from them). The seed is only the
            // fallback for an entry never stamped with a served queue.
            let effective_queue_id = entry
                .last_queue_id()
                .or(entry.descriptor.last_queue_id)
                .or(entry.descriptor.tx_selection.queue_id);
            if let Some(queue_id) = effective_queue_id {
                let key = (entry.descriptor.egress_ifindex, queue_id);
                let count = cos_counts.entry(key).or_insert(0);
                *count = count.saturating_add(1);
            }
            if limit == 0 {
                truncated = true;
                continue;
            }
            let cand = (slot_idx, entry.observed_bytes, age_epochs, effective_queue_id);
            if candidates.len() < limit {
                candidates.push(cand);
            } else {
                truncated = true;
                if !heapified {
                    // Build min-heap in O(limit) on the first overflow entry.
                    for i in (0..candidates.len() / 2).rev() {
                        sift_down_worst(candidates, i);
                    }
                    heapified = true;
                }
                if is_better(&cand, &candidates[0]) {
                    candidates[0] = cand;
                    sift_down_worst(candidates, 0);
                }
            }
        }
        if truncated {
            candidates.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        }
        let mut rows = Vec::with_capacity(candidates.len());
        for &(slot_idx, _observed_bytes, age_epochs, effective_queue_id) in candidates.iter() {
            let Some(entry) = self.entries[slot_idx].as_ref() else {
                continue;
            };
            let forward_wire = forward_wire_key(&entry.key, entry.decision.nat);
            let reverse_canonical = reverse_canonical_key(&entry.key, entry.decision.nat);
            rows.push(FlowCacheDebugEntry {
                ingress_ifindex: entry.ingress_ifindex,
                egress_ifindex: entry.descriptor.egress_ifindex,
                tx_ifindex: entry.descriptor.tx_ifindex,
                session_key: crate::protocol::FlowTupleStatus::from_session_key(&entry.key),
                forward_wire_key: crate::protocol::FlowTupleStatus::from_session_key(&forward_wire),
                reverse_canonical_key: crate::protocol::FlowTupleStatus::from_session_key(
                    &reverse_canonical,
                ),
                cos_queue_id: effective_queue_id,
                dscp_rewrite: entry.descriptor.tx_selection.dscp_rewrite,
                age_epochs,
                observed_bytes: entry.observed_bytes,
            });
        }
        let cos_counts = cos_counts
            .into_iter()
            .map(
                |((ifindex, queue_id), active_flow_count)| CoSActiveFlowCount {
                    ifindex,
                    queue_id,
                    active_flow_count,
                },
            )
            .collect();
        (active, rows, cos_counts, truncated)
    }

    /// Set index = low bits of a per-process keyed multiply-mix hash over the flow key.
    #[inline]
    pub(super) fn set_index(key: &crate::session::SessionKey, ingress_ifindex: i32) -> usize {
        Self::set_index_seeded(
            crate::hot_hash_seed::hot_path_hash_seed(),
            key,
            ingress_ifindex,
        )
    }

    #[inline(always)]
    fn set_index_for_cache(
        &self,
        key: &crate::session::SessionKey,
        ingress_ifindex: i32,
    ) -> usize {
        Self::set_index_with_state(self.hash_state, key, ingress_ifindex)
    }

    /// Seed-parameterized core of `set_index`. Split out so adversarial
    /// tests can pin the seed and assert (a) intra-seed stability and
    /// (b) cross-seed reshuffling of the set distribution. Production
    /// always calls through `set_index_for_cache` / `set_index`, which
    /// supply the per-boot process seed.
    #[inline]
    pub(super) fn set_index_seeded(
        seed: u64,
        key: &crate::session::SessionKey,
        ingress_ifindex: i32,
    ) -> usize {
        Self::set_index_with_state(
            crate::hot_hash_seed::HotPathSeededState::new(seed),
            key,
            ingress_ifindex,
        )
    }

    #[inline(always)]
    fn set_index_with_state(
        state: crate::hot_hash_seed::HotPathSeededState,
        key: &crate::session::SessionKey,
        ingress_ifindex: i32,
    ) -> usize {
        use crate::hot_hash_seed::wymix;
        use crate::session::TunnelDiscriminator;
        use std::net::IpAddr;
        if let (IpAddr::V4(src), IpAddr::V4(dst)) = (key.src_ip, key.dst_ip) {
            #[cfg(test)]
            crate::session::SESSION_KEY_HASHES_FOR_TEST
                .with(|count| count.set(count.get() + 1));
            let secret = state.secret();
            let w0 = (u32::from_le_bytes(src.octets()) as u64)
                | ((u32::from_le_bytes(dst.octets()) as u64) << 32);
            let w1 = (key.src_port as u64)
                | ((key.dst_port as u64) << 16)
                | ((key.routing_domain as u64) << 32);
            let h = wymix(state.initial_state() ^ w0, secret);
            let h = wymix(h ^ w1, secret);
            let h = if matches!(key.discriminator, TunnelDiscriminator::None) {
                let w2 = (key.addr_family as u64)
                    | ((key.protocol as u64) << 8)
                    | (0x44u64 << 24)
                    | ((ingress_ifindex as u32 as u64) << 32);
                wymix(h ^ w2, secret)
            } else {
                let (disc_tag, disc_val) = match key.discriminator {
                    TunnelDiscriminator::None => (0u8, 0u32),
                    TunnelDiscriminator::Unkeyed => (1, 0),
                    TunnelDiscriminator::Keyed(k) => (2, k),
                    TunnelDiscriminator::Pptp(p) => (3, p),
                    TunnelDiscriminator::Ipsec(id) => (4, id),
                    TunnelDiscriminator::Unparseable => (5, 0),
                };
                let w2 = (key.addr_family as u64)
                    | ((key.protocol as u64) << 8)
                    | ((disc_tag as u64) << 16)
                    | (0x44u64 << 24)
                    | ((disc_val as u64) << 32);
                let h = wymix(h ^ w2, secret);
                wymix(h ^ (ingress_ifindex as u32 as u64), secret)
            };
            return h as usize & FLOW_CACHE_SET_MASK;
        }
        use std::hash::{BuildHasher, Hash, Hasher};
        let mut hasher = state.build_hasher();
        key.hash(&mut hasher);
        hasher.write_u32(ingress_ifindex as u32);
        hasher.finish() as usize & FLOW_CACHE_SET_MASK
    }

    /// Promote `way` to the MRU position in `lru[set]`, shifting the
    /// preceding entries down by one. Branchless 3-element shuffle.
    #[inline]
    fn promote_lru(&mut self, set: usize, way: u8) {
        let row = &mut self.lru[set];
        // Find current position of `way`.
        let mut pos = 0usize;
        for i in 0..FLOW_CACHE_WAYS {
            if row[i] == way {
                pos = i;
                break;
            }
        }
        if pos == 0 {
            return; // already MRU
        }
        // Shift row[0..pos] down by one, write `way` at row[0].
        for i in (1..=pos).rev() {
            row[i] = row[i - 1];
        }
        row[0] = way;
    }

    /// Demote `way` to the LRU position in `lru[set]`, shifting the
    /// following entries up by one.
    #[inline]
    fn demote_lru(&mut self, set: usize, way: u8) {
        let row = &mut self.lru[set];
        let mut pos = 0usize;
        for i in 0..FLOW_CACHE_WAYS {
            if row[i] == way {
                pos = i;
                break;
            }
        }
        if pos == FLOW_CACHE_WAYS - 1 {
            return; // already LRU
        }
        for i in pos..(FLOW_CACHE_WAYS - 1) {
            row[i] = row[i + 1];
        }
        row[FLOW_CACHE_WAYS - 1] = way;
    }

    /// Read-only peek for armed packet stage tracing (#19586, #19682): returns
    /// cached decision, CoS queue, static drop flag, and saved policy/zone
    /// attribution without mutating LRU or counters. Called only when tracing
    /// is armed.
    #[inline(never)]
    pub(super) fn peek_trace_info(
        &self,
        key: &crate::session::SessionKey,
        physical_ingress_ifindex: i32,
        logical_ingress_ifindex: i32,
    ) -> Option<FlowCacheTraceInfo> {
        let ingress_ifindex = if self.binding_ifindex != 0 {
            self.binding_ifindex
        } else {
            physical_ingress_ifindex
        };
        let set = self.set_index_for_cache(key, ingress_ifindex);
        let base = set * FLOW_CACHE_WAYS;
        for way in 0..FLOW_CACHE_WAYS {
            if let Some(entry) = self.entries[base + way].as_ref()
                && entry.key == *key
                && entry.ingress_ifindex == ingress_ifindex
                && entry.logical_ingress_ifindex == logical_ingress_ifindex
            {
                let (policy_id, policy_deny_reject) = if let Some(deny) = entry.policy_deny {
                    (
                        deny.policy_id,
                        matches!(deny.action, crate::policy::PolicyAction::Reject),
                    )
                } else {
                    (entry.metadata.policy_id, false)
                };
                return Some(FlowCacheTraceInfo {
                    decision: entry.decision,
                    cos_queue: entry.descriptor.tx_selection.queue_id.unwrap_or(0),
                    is_drop: entry.descriptor.tx_selection.drop,
                    policy_id,
                    egress_zone: entry.metadata.egress_zone,
                    policy_deny: entry.policy_deny.is_some(),
                    policy_deny_reject,
                });
            }
        }
        None
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn lookup(
        &mut self,
        key: &crate::session::SessionKey,
        lookup: FlowCacheLookup,
        now_secs: u64,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
    ) -> Option<&FlowCacheEntry> {
        // Test seam: an empty HA map means "no current lease" (0), which
        // the #14943 hit validation treats as no-frozen-lease (standalone
        // / pre-HA entries keep their pre-#14943 behaviour). Cells that
        // exercise the current-lease gate call `lookup_with_ha_state`.
        let empty_ha = BTreeMap::new();
        self.lookup_with_observed_bytes(key, lookup, now_secs, rg_epochs, 0, None, false, &empty_ha, None, None)
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn lookup_with_ha_state(
        &mut self,
        key: &crate::session::SessionKey,
        lookup: FlowCacheLookup,
        now_secs: u64,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
    ) -> Option<&FlowCacheEntry> {
        self.lookup_with_observed_bytes(key, lookup, now_secs, rg_epochs, 0, None, false, ha_state, None, None)
    }

    #[inline]
    pub(super) fn lookup_counted(
        &mut self,
        key: &crate::session::SessionKey,
        lookup: FlowCacheLookup,
        now_secs: u64,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
        packet_len: u16,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
    ) -> Option<&FlowCacheEntry> {
        self.lookup_with_observed_bytes(
            key,
            lookup,
            now_secs,
            rg_epochs,
            u64::from(packet_len),
            None,
            false,
            ha_state,
            None,
            None,
        )
    }

    /// #14943 test/caller shim: `lookup_counted` without a live HA map
    /// (empty map = no current lease). Production hit path passes the
    /// worker's live `ha_state` via the 7-arg form.
    #[cfg(test)]
    #[inline]
    pub(super) fn lookup_counted_without_ha(
        &mut self,
        key: &crate::session::SessionKey,
        lookup: FlowCacheLookup,
        now_secs: u64,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
        packet_len: u16,
    ) -> Option<&FlowCacheEntry> {
        let empty_ha = BTreeMap::new();
        self.lookup_counted(key, lookup, now_secs, rg_epochs, packet_len, &empty_ha)
    }

    /// Lease phase changes can alter eligibility independently of the entry's
    /// admitting rule: expiry can enable scheduled DENY/REJECTs or suppress
    /// scheduled PERMITs, while recovery can re-enable those permits and
    /// invalidate fail-closed DENYs admitted during the outage.
    #[cfg(test)]
    #[inline]
    pub(super) fn lookup_counted_with_scheduler_expiry(
        &mut self,
        key: &crate::session::SessionKey,
        lookup: FlowCacheLookup,
        now_secs: u64,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
        packet_len: u16,
        policy: &crate::policy::PolicyState,
        scheduler_expired: bool,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        forwarding: &ForwardingState,
    ) -> Option<&FlowCacheEntry> {
        self.lookup_counted_with_scheduler_expiry_and_ha(
            key,
            lookup,
            now_secs,
            rg_epochs,
            packet_len,
            policy,
            scheduler_expired,
            ha_state,
            None,
            forwarding,
        )
    }

    #[inline]
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(super) fn lookup_counted_with_scheduler_expiry_and_ha(
        &mut self,
        key: &crate::session::SessionKey,
        lookup: FlowCacheLookup,
        now_secs: u64,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
        packet_len: u16,
        policy: &crate::policy::PolicyState,
        scheduler_expired: bool,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        batch_ha: Option<&super::poll_descriptor::BatchHaTable<'_>>,
        forwarding: &ForwardingState,
    ) -> Option<&FlowCacheEntry> {
        // A held pass carries an older policy snapshot, so its scheduler
        // phase is not the binding cache's current phase. Keep this lookup
        // compare-only: do not scan/flush entries (or change the remembered
        // phase) based on the held view before checking the held generation.
        if !self.held_compare_only && scheduler_expired != self.scheduler_expired {
            let phase_can_change_verdict = if scheduler_expired {
                // Preserve the original expiry behavior: a scheduled
                // DENY/REJECT becomes eligible independently of the
                // admitting rule. Scheduled permits themselves are handled
                // by the per-entry scheduler fence below.
                policy.has_scheduled_deny_or_reject()
            } else {
                // On recovery, a scheduled PERMIT becomes eligible again;
                // scheduled DENY/REJECT eligibility can also change back to
                // its published window disposition. Cached fail-closed
                // PolicyDenied results may therefore be stale.
                policy.has_scheduled_permit() || policy.has_scheduled_deny_or_reject()
            };
            if phase_can_change_verdict {
                let mut evicted_in_flush = 0u64;
                for entry in &mut self.entries {
                    let invalid = if scheduler_expired {
                        // Expiry can invalidate an old-phase forward verdict
                        // below a newly eligible scheduled deny.
                        entry.is_some()
                    } else {
                        // Recovery only needs to evict cached fail-closed
                        // denials; unrelated forward cache entries are still
                        // valid and should retain the ordinary fast path.
                        entry.as_ref().is_some_and(|entry| {
                            entry.decision.resolution.disposition
                                == ForwardingDisposition::PolicyDenied
                        })
                    };
                    if invalid && entry.take().is_some() {
                        evicted_in_flush += 1;
                    }
                }
                self.evictions += evicted_in_flush;
                self.evictions_by_arm[FlowCacheEvictionArm::SchedulerPhaseFlush as usize] +=
                    evicted_in_flush;
            }
            self.scheduler_expired = scheduler_expired;
        }
        self.lookup_with_observed_bytes(
            key,
            lookup,
            now_secs,
            rg_epochs,
            u64::from(packet_len),
            Some(policy),
            scheduler_expired,
            ha_state,
            batch_ha,
            Some(forwarding),
        )
    }

    #[inline]
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn lookup_with_observed_bytes(
        &mut self,
        key: &crate::session::SessionKey,
        lookup: FlowCacheLookup,
        now_secs: u64,
        rg_epochs: &[AtomicU32; MAX_RG_EPOCHS],
        observed_bytes: u64,
        policy: Option<&crate::policy::PolicyState>,
        scheduler_expired: bool,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        batch_ha: Option<&super::poll_descriptor::BatchHaTable<'_>>,
        forwarding: Option<&ForwardingState>,
    ) -> Option<&FlowCacheEntry> {
        let ingress_ifindex = if self.binding_ifindex != 0 {
            self.binding_ifindex
        } else {
            lookup.ingress_ifindex
        };
        let set = self.set_index_for_cache(key, ingress_ifindex);
        let base = set * FLOW_CACHE_WAYS;
        // Key-first, generation-second: scan the set for a key match.
        // A key-match with stale generation is a guaranteed-bad cache
        // entry under the §3.4.2 dedup invariant (at most one way per
        // set holds a given key), so it's safe to evict immediately
        // and return MISS.
        for way in 0..FLOW_CACHE_WAYS {
            let entry_idx = base + way;
            if let Some(entry) = &self.entries[entry_idx] {
                // #5139: identity requires the SAME logical (VLAN-selecting)
                // ingress ifindex, not just the same 5-tuple + physical parent
                // — otherwise two co-parented VLAN units with one 5-tuple alias
                // and VLAN B replays VLAN A's decision/NAT/egress before the
                // slow-path zone-pair policy runs (cross-zone fail-open).
                if entry.key != *key
                    || entry.ingress_ifindex != ingress_ifindex
                    || entry.logical_ingress_ifindex != lookup.logical_ingress_ifindex
                {
                    continue;
                }
                // Key match. Validate generation/epoch/lease.
                if entry.stamp.config_generation != lookup.config_generation
                    || entry.stamp.fib_generation != lookup.fib_generation
                {
                    // #18560: a held lookup compares only (see
                    // `held_compare_only`).
                    if self.held_compare_only {
                        self.misses += 1;
                        return None;
                    }
                    self.entries[entry_idx] = None;
                    self.note_eviction(FlowCacheEvictionArm::LookupGeneration);
                    self.demote_lru(set, way as u8);
                    self.misses += 1;
                    return None;
                }
                // #2466: re-check against the SAME epoch slot capture stamped
                // (rg_epoch_index), so out-of-range high RG ids and rg <= 0
                // both invalidate on the node-level rg_epochs[0] edge instead
                // of never. Mirrors the worker session-expiry gate.
                let owner = entry.stamp.owner_rg_id;
                let current_epoch = rg_epochs[rg_epoch_index(owner)].load(Ordering::Relaxed);
                // #16217 (fence preemption): a cached `ForwardCandidate`
                // whose egress RG has DEPARTED this node must NOT be
                // fenced away here. The lookup fences (rg_epoch / lease)
                // fire at the failover for exactly these entries, but a
                // fence carries no decision: the slow path then
                // re-serves / re-seeds the same candidate locally and
                // the flow blackholes on a non-owner WAN egress (fw0
                // post-FO: lookup_rg_epoch/lease evictions,
                // enforce_changed=0, zero redirect arms). Admit such an
                // entry to the hit stage, whose decision revalidation
                // (`cached_flow_decision_invalid_reason_for_flow`) owns
                // the `ForwardCandidateEgressDeparted` arm and falls
                // through to the slow-path re-resolve that HA-demotes
                // and fabric-redirects to the new owner.
                //
                // Departure is judged with the SAME egress-RG
                // predicate the hit stage uses —
                // `forward_candidate_egress_departed`, i.e.
                // `owner_rg_for_resolution` on the entry's cached
                // resolution (tunnel-aware egress attribution), NOT
                // the stamp-owner RG: the stamp names the seed-time
                // flow owner, which can differ from the egress RG
                // (the live fw0 entries carried stamp_owner_rg=0
                // while egress RG1 had departed, so a stamp-owner
                // fence never admitted them). When no live FIB is
                // available (test seams passing `forwarding: None`)
                // the predicate cannot be evaluated and the fences
                // keep their pre-existing behaviour. A locally-active
                // egress never qualifies, an unknown egress (rg 0)
                // never qualifies, and a standalone node (empty map)
                // never qualifies. A marked (adopted) entry is
                // unaffected — its exemption below still wins. Deny
                // entries carry no ForwardCandidate and are never
                // admitted.
                let current_lease = if entry.stamp.owner_rg_lease_until != 0 {
                    if let Some(batch_ha) = batch_ha {
                        batch_ha.current_lease_until(owner)
                    } else if !ha_state.is_empty() {
                        FlowCacheStamp::current_lease_until(owner, ha_state)
                    } else {
                        0
                    }
                } else {
                    0
                };
                // Phase 4: compute `fence_departed_candidate` (#16217) lazily
                // ONLY when `!entry.fabric_established` AND an epoch or lease
                // mismatch actually triggers a lookup fence — zero egress-RG or
                // HA-map probes on steady-state matching hits.
                if !entry.fabric_established {
                    let mut departed_cache: Option<bool> = None;
                    let mut is_departed = || -> bool {
                        *departed_cache.get_or_insert_with(|| {
                            forwarding.is_some_and(|fwd| {
                                crate::afxdp::forwarding::forward_candidate_egress_departed(
                                    fwd,
                                    ha_state,
                                    now_secs,
                                    entry.decision.resolution,
                                )
                            })
                        })
                    };
                    if current_epoch != entry.stamp.owner_rg_epoch && !is_departed() {
                        self.entries[entry_idx] = None;
                        self.note_eviction(FlowCacheEvictionArm::LookupRgEpoch);
                        self.demote_lru(set, way as u8);
                        self.misses += 1;
                        return None;
                    }
                    if entry.stamp.owner_rg_lease_until != 0
                        && !ha_state.is_empty()
                        && (current_lease == 0 || now_secs > current_lease)
                        && !is_departed()
                    {
                        self.entries[entry_idx] = None;
                        self.note_eviction(FlowCacheEvictionArm::LookupLease);
                        self.demote_lru(set, way as u8);
                        self.misses += 1;
                        return None;
                    }
                }
                if entry.deny_expires_at_secs != 0 && now_secs >= entry.deny_expires_at_secs {
                    self.entries[entry_idx] = None;
                    self.note_eviction(FlowCacheEvictionArm::LookupDenyExpiry);
                    self.demote_lru(set, way as u8);
                    self.misses += 1;
                    return None;
                }
                if scheduler_expired
                    && policy.is_some_and(|policy| {
                        policy.is_scheduler_policy_counter_idx(entry.metadata.policy_counter_idx)
                    })
                {
                    self.entries[entry_idx] = None;
                    self.note_eviction(FlowCacheEvictionArm::LookupScheduler);
                    self.demote_lru(set, way as u8);
                    self.misses += 1;
                    return None;
                }
                // Fresh hit.
                self.promote_lru(set, way as u8);
                self.hits += 1;
                // #1219: stamp the entry with the current epoch so the
                // periodic count_active_flows scan can recognize this
                // flow as active in the last ~650 ms window. Single u16 store
                // on a struct already in cache from the key check above.
                // Use a single mutable borrow: stamp the epoch and coerce
                // to &FlowCacheEntry in one index, eliminating the
                // redundant second `self.entries[entry_idx]` access.
                let now = self.current_epoch;
                let entry = self.entries[entry_idx].as_mut().expect(
                    "BUG: entry at entry_idx is None after key match — impossible cache state",
                );
                entry.last_used_epoch = now;
                // #14943: re-stamp from the CURRENT runtime lease so the
                // stored stamp tracks renewals (and debug/observability
                // never reports a long-dead frozen deadline for a live
                // entry). Same single mutable borrow, one u64 store.
                if entry.stamp.owner_rg_lease_until != 0 && !ha_state.is_empty() {
                    entry.stamp.owner_rg_lease_until = current_lease;
                }
                entry.observed_bytes = entry.observed_bytes.saturating_add(observed_bytes);
                return Some(entry);
            }
        }
        self.misses += 1;
        None
    }

    pub(super) fn insert(&mut self, mut entry: FlowCacheEntry) {
        // This cache belongs to one physical binding. Decapsulation changes
        // packet metadata's ingress ifindex to the tunnel logical ifindex,
        // while removal uses the binding's physical ifindex. Keep the physical
        // identity for set placement/invalidation; the logical discriminator
        // still prevents cross-zone cache hits.
        if self.binding_ifindex != 0 {
            entry.ingress_ifindex = self.binding_ifindex;
        }
        // #13077: the seed packet was served on the seed selection's queue;
        // stamp it so the entry reports a truthful attribution even before
        // its first cache hit refreshes it. A re-inserted (re-resolved)
        // entry carries no stale served stamp from the previous decision.
        entry.descriptor.last_queue_id = entry.descriptor.tx_selection.queue_id;
        entry.dest_owner_memo.last_queue_id.set(None);
        // Clear neighbor-learn / egress / transit-class memos on (re-)insert so
        // a recycled/cloned entry never carries stale per-flow state, while
        // preserving `dest_owner` (keyed on `(publish_epoch, target)`, which
        // #18534 fixtures explicitly seed before calling `insert`).
        entry.dest_owner_memo.egress_meta.set((0, 0, 0));
        entry.dest_owner_memo.transit_class_ok.set((0, 0));
        entry
            .dest_owner_memo
            .neighbor_learn
            .set(FlowNeighborLearnMemo::default());
        let set = self.set_index_for_cache(&entry.key, entry.ingress_ifindex);
        let base = set * FLOW_CACHE_WAYS;
        // Dedup-on-insert: if this set already holds the same key
        // (e.g. a stale entry that the caller is about to overwrite
        // with a fresh decision), find-and-replace that way rather
        // than allocating a new way. Preserves the "at most one way
        // per set holds a given key" invariant the lookup path relies
        // on.
        for way in 0..FLOW_CACHE_WAYS {
            let entry_idx = base + way;
            if let Some(existing) = &self.entries[entry_idx] {
                // #5139: an in-place update targets the SAME identity — same
                // 5-tuple, same physical parent, AND same logical VLAN — so a
                // second VLAN's insert allocates a distinct way instead of
                // overwriting the first VLAN's entry.
                if existing.key == entry.key
                    && existing.ingress_ifindex == entry.ingress_ifindex
                    && existing.logical_ingress_ifindex == entry.logical_ingress_ifindex
                {
                    self.entries[entry_idx] = Some(entry);
                    self.promote_lru(set, way as u8);
                    return;
                }
            }
        }
        // No matching key: prefer an empty way; otherwise evict LRU.
        for way in 0..FLOW_CACHE_WAYS {
            let entry_idx = base + way;
            if self.entries[entry_idx].is_none() {
                self.entries[entry_idx] = Some(entry);
                self.promote_lru(set, way as u8);
                return;
            }
        }
        // Set is full — evict the LRU way.
        let lru_way = self.lru[set][FLOW_CACHE_WAYS - 1];
        let entry_idx = base + (lru_way as usize);
        self.entries[entry_idx] = Some(entry);
        self.note_eviction(FlowCacheEvictionArm::Collision);
        self.collision_evictions += 1;
        self.promote_lru(set, lru_way);
    }

    /// Nuclear invalidation — clears every entry. Reserved for rare events
    /// like link-cycle, live GeoIP DB reload (#19584), or full config reload
    /// where epoch-based invalidation is insufficient.
    pub(super) fn invalidate_all(&mut self) {
        for entry in &mut self.entries {
            *entry = None;
        }
        // LRU permutations are reset to canonical order; eviction
        // order on the next inserts to a cleared set is deterministic.
        for row in &mut self.lru {
            *row = [0, 1, 2, 3];
        }
    }

    /// #5190 (A1-b1-F6): the caller's DYNAMIC validation rejected a candidate
    /// that `lookup_with_observed_bytes` had already accounted as a served
    /// hit.
    ///
    /// The lookup commits `hits += 1` (plus the LRU promote, the
    /// `last_used_epoch` stamp and the `observed_bytes` add) the moment
    /// key/generation/epoch/lease pass, because it must hand the caller a
    /// borrow of the entry and cannot hold a mutable borrow across the
    /// caller's own validation. The caller then re-checks two things the
    /// cache cannot see — the per-shard neighbor MAC epoch (#3048/#5147) and
    /// the HA/fabric decision validity — and on failure evicts the slot and
    /// falls through to the slow path. That packet was NOT served from the
    /// cache, so counting it as a hit inflates the published hit rate exactly
    /// when it should be falling: during gateway VRRP failover, a NIC swap or
    /// an RG transition, i.e. the moments an operator looks at the hit rate to
    /// diagnose a stall.
    ///
    /// The per-entry state (`last_used_epoch`, `observed_bytes`, the LRU
    /// promote) needs no undo — the caller's `invalidate_slot` removes the
    /// entry outright, taking that state with it. Only the three tallies
    /// outlive it, so only they are corrected here. This runs on the REJECT
    /// branch only (a neighbor mapping change or HA invalidation), never on the
    /// steady-state hit path, so the fast path is untouched.
    #[inline]
    pub(super) fn reclassify_hit_as_miss(&mut self) {
        self.reclassify_hit_as_miss_arm(FlowCacheEvictionArm::PostHitDecisionInvalid);
    }

    #[inline]
    pub(super) fn reclassify_hit_as_miss_arm(&mut self, arm: FlowCacheEvictionArm) {
        self.hits = self.hits.saturating_sub(1);
        self.misses += 1;
        self.note_eviction(arm);
    }

    pub(super) fn invalidate_slot(
        &mut self,
        key: &crate::session::SessionKey,
        ingress_ifindex: i32,
    ) {
        let ingress_ifindex = if self.binding_ifindex != 0 {
            self.binding_ifindex
        } else {
            ingress_ifindex
        };
        let set = self.set_index_for_cache(key, ingress_ifindex);
        let base = set * FLOW_CACHE_WAYS;
        for way in 0..FLOW_CACHE_WAYS {
            let entry_idx = base + way;
            if let Some(existing) = &self.entries[entry_idx] {
                if existing.key == *key && existing.ingress_ifindex == ingress_ifindex {
                    self.entries[entry_idx] = None;
                    self.demote_lru(set, way as u8);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "flow_cache_tests.rs"]
mod tests;
