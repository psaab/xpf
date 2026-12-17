// Tests for afxdp/flow_cache.rs — relocated from inline
// `#[cfg(test)] mod tests` to keep flow_cache.rs under the modularity-discipline
// LOC threshold. Loaded as a sibling submodule via
// `#[path = "flow_cache_tests.rs"]` from flow_cache.rs.

use super::*;
use crate::test_zone_ids::*;
use crate::{FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceSnapshot};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU32;

use crate::ip_proto::{PROTO_TCP, PROTO_UDP};

fn make_key() -> crate::session::SessionKey {
    crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 100)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 50, 200)),
        src_port: 45678,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn make_descriptor() -> RewriteDescriptor {
    RewriteDescriptor {
        dst_mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        src_mac: [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
        fabric_redirect: false,
        tx_vlan_id: 0,
        ether_type: 0x0800,
        eth_header: [0; 18],
        eth_len: 0,
        rewrite_src_ip: None,
        rewrite_dst_ip: None,
        rewrite_src_port: None,
        rewrite_dst_port: None,
        ip_csum_delta: 0,
        l4_csum_delta: 0,
        egress_ifindex: 6,
        tx_ifindex: 6,
        target_binding_index: None,
        input_filter_log: None,
        input_filter_counters: crate::filter::CachedFilterCounters::default(),
        tx_selection: CachedTxSelectionDescriptor::default(),
        nat64: false,
        nptv6: false,
        apply_nat_on_fabric: false,
        last_queue_id: None,
    }
}

fn make_resolution(disposition: ForwardingDisposition) -> ForwardingResolution {
    ForwardingResolution {
        disposition,
        local_ifindex: 0,
        egress_ifindex: 6,
        tx_ifindex: 6,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1))),
        neighbor_mac: Some([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
        src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x01, 0x01]),
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

fn make_decision(disposition: ForwardingDisposition) -> SessionDecision {
    SessionDecision {
        resolution: make_resolution(disposition),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn make_metadata(owner_rg_id: i32) -> SessionMetadata {
    SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_TRUST_ZONE_ID,
    egress_zone: TEST_UNTRUST_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, }
}

fn make_meta(protocol: u8) -> UserspaceDpMeta {
    UserspaceDpMeta {
        protocol,
        addr_family: libc::AF_INET as u8,
        ingress_ifindex: 7,
        tcp_flags: 0x10, // ACK only
        ..Default::default()
    }
}

fn make_entry(
    key: crate::session::SessionKey,
    stamp: FlowCacheStamp,
    owner_rg_id: i32,
) -> FlowCacheEntry {
    FlowCacheEntry {
        key,
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        descriptor: make_descriptor(),
        decision: make_decision(ForwardingDisposition::ForwardCandidate),
        metadata: make_metadata(owner_rg_id),
        stamp,
        policy_deny: None,
        deny_expires_at_secs: 0,
        cluster_terminal_source_ifindex: 0,
        cluster_terminal_stamp_owner_rg: 0,
        observed_bytes: 0,
        last_used_epoch: 0,
        fwd_group_decision: 0,
        neighbor_mac_epoch: 0,
        // #5147: default to no dynamic-neighbor dependency; tests that
        // exercise MAC-change eviction set `neighbor_shard` explicitly.
        neighbor_shard: NEIGHBOR_SHARD_NONE,
        fabric_established: false,
        dest_owner_memo: Default::default(),
        backing_install_epoch: crate::session::PROBE_ANY_INCARNATION,
        backing_handle_hint: std::cell::Cell::new(u32::MAX),
        backing_fwd_handle_hint: std::cell::Cell::new(u32::MAX),
    }
}

fn default_rg_epochs() -> [AtomicU32; MAX_RG_EPOCHS] {
    std::array::from_fn(|_| AtomicU32::new(0))
}

// ----------------------------------------------------------------
// (a) Cache hit — same binding, matching stamp
// ----------------------------------------------------------------
#[test]
fn cache_hit_with_matching_stamp() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 5,
        fib_generation: 3,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    cache.insert(make_entry(key.clone(), stamp, 1));

    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 5,
        fib_generation: 3,
    };
    let hit = cache.lookup(&key, lookup, 0, &rg_epochs);
    assert!(hit.is_some(), "expected cache hit with matching stamp");
    assert_eq!(cache.hits, 1);
    assert_eq!(cache.misses, 0);
}

// #5139 FAIL-ON-REVERT: two VLAN units co-parented on ONE physical interface
// (same physical ingress ifindex) with the SAME 5-tuple have DISTINCT logical
// (VLAN-selecting) ingress ifindexes. A flow-cache entry stamped by VLAN A must
// NOT be replayed for VLAN B — the logical ifindex selects the security
// zone-pair, so aliasing them fail-OPENs cross-zone policy/NAT. VLAN B must MISS
// and fall to the slow-path zone-pair policy. Reverting the lookup identity to
// the physical parent (dropping the `logical_ingress_ifindex` discriminator)
// makes VLAN B HIT VLAN A's entry → the `is_none()` assertion below goes RED.
#[test]
fn coparented_vlan_same_5tuple_distinct_logical_ifindex_misses_5139() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 5,
        fib_generation: 3,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    const PHYS_PARENT: i32 = 7; // one physical interface (the aliasing parent)
    const VLAN_A_LOGICAL: i32 = 100; // e.g. reth0.50 logical unit
    const VLAN_B_LOGICAL: i32 = 101; // e.g. reth0.80 logical unit — SAME parent

    // VLAN A caches its decision: physical parent 7, logical unit 100.
    let mut entry_a = make_entry(key.clone(), stamp, 1);
    entry_a.ingress_ifindex = PHYS_PARENT;
    entry_a.logical_ingress_ifindex = VLAN_A_LOGICAL;
    cache.insert(entry_a);

    // VLAN B: SAME physical parent, SAME 5-tuple, DIFFERENT logical unit.
    let vlan_b_lookup = FlowCacheLookup {
        ingress_ifindex: PHYS_PARENT,
        logical_ingress_ifindex: VLAN_B_LOGICAL,
        config_generation: 5,
        fib_generation: 3,
    };
    assert!(
        cache.lookup(&key, vlan_b_lookup, 0, &rg_epochs).is_none(),
        "co-parented VLAN B (logical {VLAN_B_LOGICAL}) must MISS VLAN A's entry \
         (logical {VLAN_A_LOGICAL}) — else cross-zone policy/NAT replay (#5139)"
    );

    // Control: VLAN A's OWN lookup (same logical) still HITS — the cache works
    // per-VLAN; only the co-parented sibling is isolated. This proves the miss
    // above is the logical discriminator, not a set/stamp coincidence.
    let vlan_a_lookup = FlowCacheLookup {
        ingress_ifindex: PHYS_PARENT,
        logical_ingress_ifindex: VLAN_A_LOGICAL,
        config_generation: 5,
        fib_generation: 3,
    };
    assert!(
        cache.lookup(&key, vlan_a_lookup, 0, &rg_epochs).is_some(),
        "VLAN A's own flow must still hit its cached entry"
    );
}

#[test]
fn cache_hit_accumulates_observed_bytes() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 5,
        fib_generation: 3,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    cache.insert(make_entry(key.clone(), stamp, 0));

    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 5,
        fib_generation: 3,
    };
    assert!(
        cache
            .lookup_counted_without_ha(&key, lookup, 0, &rg_epochs, 1500)
            .is_some()
    );
    assert!(
        cache
            .lookup_counted_without_ha(&key, lookup, 0, &rg_epochs, 900)
            .is_some()
    );

    let (_active_count, rows, _cos_counts, _truncated) = cache.active_flow_debug_entries(8);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].observed_bytes, 2400);
}

// ----------------------------------------------------------------
// (b) Stale config generation → miss
// ----------------------------------------------------------------
#[test]
fn stale_config_generation_causes_miss() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    cache.insert(make_entry(key.clone(), stamp, 0));

    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 2, // newer than entry's 1
        fib_generation: 1,
    };
    let hit = cache.lookup(&key, lookup, 0, &rg_epochs);
    assert!(hit.is_none(), "expected miss on stale config_generation");
    assert_eq!(cache.misses, 1);
}

// ----------------------------------------------------------------
// (c) Stale FIB generation → miss
// ----------------------------------------------------------------
#[test]
fn stale_fib_generation_causes_miss() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 5,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    cache.insert(make_entry(key.clone(), stamp, 0));

    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 6, // newer than entry's 5
    };
    let hit = cache.lookup(&key, lookup, 0, &rg_epochs);
    assert!(hit.is_none(), "expected miss on stale fib_generation");
    assert_eq!(cache.misses, 1);
}

// ----------------------------------------------------------------
// (d) Stale RG epoch → miss
// ----------------------------------------------------------------
#[test]
fn stale_rg_epoch_causes_miss() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 1,
        owner_rg_epoch: 3,
        owner_rg_lease_until: 0,
    };
    // Set current epoch to match so the insert is "valid" at that moment.
    rg_epochs[1].store(3, Ordering::Relaxed);
    cache.insert(make_entry(key.clone(), stamp, 1));

    // Bump RG 1 epoch to 4 — simulates failover/demotion.
    rg_epochs[1].store(4, Ordering::Relaxed);

    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    let hit = cache.lookup(&key, lookup, 0, &rg_epochs);
    assert!(hit.is_none(), "expected miss on stale RG epoch");
    assert_eq!(cache.misses, 1);
    // Stale RG epoch also triggers eviction of the entry.
    assert_eq!(cache.evictions, 1);
}

// ----------------------------------------------------------------
// (e) Unrelated RG epoch bump does not cause miss
// ----------------------------------------------------------------
#[test]
fn unrelated_rg_epoch_bump_still_hits() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    cache.insert(make_entry(key.clone(), stamp, 1));

    // Bump RG 2 — unrelated to the entry's owner RG 1.
    rg_epochs[2].store(99, Ordering::Relaxed);

    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    let hit = cache.lookup(&key, lookup, 0, &rg_epochs);
    assert!(hit.is_some(), "expected hit — only unrelated RG was bumped");
    assert_eq!(cache.hits, 1);
    assert_eq!(cache.misses, 0);
}

// ----------------------------------------------------------------
// (#2466) Out-of-range owner RG (>= MAX_RG_EPOCHS) is stamped against
// the node-level rg_epochs[0] edge and invalidates immediately on a
// node-level epoch bump — instead of stamping a literal epoch 0 that no
// per-RG bump ever moves (the pre-#2466 delayed-invalidation gap).
//
// FAIL-ON-REVERT: with the old `owner < MAX_RG_EPOCHS` capture guard the
// stamp would record epoch 0 and the lookup guard would skip the epoch
// re-check for the out-of-range owner, so the cached decision would
// survive the bump (hit, not miss) and these asserts would fail.
// ----------------------------------------------------------------
#[test]
fn out_of_range_owner_rg_stamps_node_level_epoch() {
    let rg_epochs = default_rg_epochs();
    // Node-level edge starts at 5.
    rg_epochs[0].store(5, Ordering::Relaxed);
    // High slot (if it existed) is some other value — must be ignored.
    let stamp = FlowCacheStamp::capture(
        1,
        1,
        16, // RG 16 — out of the fixed 16-entry table (0..15)
        &BTreeMap::new(),
        &rg_epochs,
    );
    assert_eq!(
        stamp.owner_rg_epoch, 5,
        "out-of-range owner RG must capture the node-level rg_epochs[0] edge"
    );
}

#[test]
fn out_of_range_owner_rg_invalidates_on_node_level_bump() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    // Stamp captured against node-level rg_epochs[0] == 3 for RG 16.
    rg_epochs[0].store(3, Ordering::Relaxed);
    let stamp = FlowCacheStamp::capture(1, 1, 16, &BTreeMap::new(), &rg_epochs);
    assert_eq!(stamp.owner_rg_id, 16);
    assert_eq!(stamp.owner_rg_epoch, 3);
    cache.insert(make_entry(key.clone(), stamp, 16));

    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    // Fresh: still matches the node-level edge -> hit.
    assert!(
        cache.lookup(&key, lookup, 0, &rg_epochs).is_some(),
        "expected hit before any node-level epoch bump"
    );

    // Node-level transition (any RG activation/demotion bumps rg_epochs[0]).
    rg_epochs[0].store(4, Ordering::Relaxed);
    let hit = cache.lookup(&key, lookup, 0, &rg_epochs);
    assert!(
        hit.is_none(),
        "expected immediate miss: out-of-range owner RG must invalidate on the node-level epoch bump"
    );
    assert_eq!(cache.evictions, 1);
}

// No-regression: an in-range RG (e.g. RG 2) still invalidates on its OWN
// per-RG bump exactly as before, and is NOT invalidated by an unrelated
// node-level rg_epochs[0] bump.
#[test]
fn in_range_owner_rg_unchanged_by_node_level_bump() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    rg_epochs[2].store(7, Ordering::Relaxed);
    let stamp = FlowCacheStamp::capture(1, 1, 2, &BTreeMap::new(), &rg_epochs);
    assert_eq!(
        stamp.owner_rg_epoch, 7,
        "in-range owner RG must capture its own per-RG epoch slot"
    );
    cache.insert(make_entry(key.clone(), stamp, 2));

    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    // A node-level (rg_epochs[0]) bump must NOT touch an in-range owner.
    rg_epochs[0].store(99, Ordering::Relaxed);
    assert!(
        cache.lookup(&key, lookup, 0, &rg_epochs).is_some(),
        "in-range owner RG must ignore an unrelated node-level epoch bump"
    );

    // Its own per-RG bump still evicts.
    rg_epochs[2].store(8, Ordering::Relaxed);
    assert!(
        cache.lookup(&key, lookup, 0, &rg_epochs).is_none(),
        "in-range owner RG must still invalidate on its own per-RG epoch bump"
    );
    assert_eq!(cache.evictions, 1);
}

#[test]
fn expired_owner_rg_lease_causes_miss_without_epoch_bump() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 1,
        owner_rg_epoch: 7,
        owner_rg_lease_until: 50,
    };
    rg_epochs[1].store(7, Ordering::Relaxed);
    cache.insert(make_entry(key.clone(), stamp, 1));

    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    // #14943: the frozen insert stamp alone no longer evicts — the gate
    // is the CURRENT runtime lease on a provided map (expired here).
    let ha = ha_active_until(1, 40);
    let hit = cache.lookup_with_ha_state(&key, lookup, 51, &rg_epochs, &ha);
    assert!(hit.is_none(), "expected miss after HA lease expiry");
    assert_eq!(cache.evictions, 1);
}

#[test]
fn expired_owner_rg_lease_causes_miss_for_out_of_range_rg() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: MAX_RG_EPOCHS as i32 + 4,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 50,
    };
    cache.insert(make_entry(key.clone(), stamp, stamp.owner_rg_id));

    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    // #14943: same current-lease gate for an out-of-range owner RG.
    let ha = ha_active_until(MAX_RG_EPOCHS as i32 + 4, 40);
    let hit = cache.lookup_with_ha_state(&key, lookup, 51, &rg_epochs, &ha);
    assert!(
        hit.is_none(),
        "expected miss after HA lease expiry even for out-of-range owner RG"
    );
    assert_eq!(cache.evictions, 1);
}

fn ha_active_until(rg_id: i32, until: u64) -> BTreeMap<i32, HAGroupRuntime> {
    BTreeMap::from([(
        rg_id,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: 0,
            lease: HAForwardingLease::ActiveUntil(until),
        },
    )])
}

/// #14943: a seeded entry whose insert-frozen lease (50) has passed must
/// still HIT when the CURRENT runtime lease is fresh (200) — and the hit
/// re-stamps the entry to the current lease, so the next hit past the old
/// freeze also hits. Pre-fix the frozen check evicted at now > 50.
#[test]
fn hit_past_insert_lease_with_fresh_runtime_lease_stays_cached_14943() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 1,
        owner_rg_epoch: 7,
        owner_rg_lease_until: 50,
    };
    rg_epochs[1].store(7, Ordering::Relaxed);
    cache.insert(make_entry(key.clone(), stamp, 1));
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    let ha = ha_active_until(1, 200);
    let hit = cache
        .lookup_with_ha_state(&key, lookup, 100, &rg_epochs, &ha)
        .expect("hit past insert+10s with fresh runtime lease must stay cached");
    assert_eq!(
        hit.stamp.owner_rg_lease_until, 200,
        "hit must re-stamp owner_rg_lease_until from the current runtime lease"
    );
    assert_eq!(cache.evictions, 0);
    // Still cached well past the insert freeze.
    assert!(
        cache
            .lookup_with_ha_state(&key, lookup, 150, &rg_epochs, &ha)
            .is_some()
    );
    assert_eq!(cache.evictions, 0);
}

/// #14943 fail-closed: the CURRENT runtime lease genuinely expired
/// (current 80, now 100) still misses + evicts, even though the entry
/// is otherwise valid.
#[test]
fn hit_with_genuinely_expired_runtime_lease_still_fails_closed_14943() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 1,
        owner_rg_epoch: 7,
        owner_rg_lease_until: 50,
    };
    rg_epochs[1].store(7, Ordering::Relaxed);
    cache.insert(make_entry(key.clone(), stamp, 1));
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    let ha = ha_active_until(1, 80);
    assert!(
        cache
            .lookup_with_ha_state(&key, lookup, 100, &rg_epochs, &ha)
            .is_none(),
        "genuinely expired runtime lease must fail closed"
    );
    assert_eq!(cache.evictions, 1);
}

/// #14943 fail-closed: a lease-carrying entry whose owner vanished from
/// the runtime map (or was inactivated, lease -> 0) misses — the lease
/// is gone, not merely unrecorded.
#[test]
fn hit_with_vanished_runtime_lease_fails_closed_14943() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 1,
        owner_rg_epoch: 7,
        owner_rg_lease_until: 50,
    };
    rg_epochs[1].store(7, Ordering::Relaxed);
    cache.insert(make_entry(key.clone(), stamp, 1));
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    // Provided (non-empty) runtime map that no longer carries RG 1.
    let ha_other = ha_active_until(2, 200);
    assert!(
        cache
            .lookup_with_ha_state(&key, lookup, 30, &rg_epochs, &ha_other)
            .is_none(),
        "lease-carrying entry with no current runtime lease must fail closed"
    );
    assert_eq!(cache.evictions, 1);
}

// ----------------------------------------------------------------
// (f) Non-cacheable dispositions rejected by should_cache
// ----------------------------------------------------------------
#[test]
fn non_cacheable_dispositions_rejected() {
    let meta = make_meta(PROTO_TCP);
    let non_cacheable = [
        ForwardingDisposition::NoRoute,
        ForwardingDisposition::MissingNeighbor,
        ForwardingDisposition::HAInactive,
        ForwardingDisposition::NextTableUnsupported,
        ForwardingDisposition::TableUnavailable,
        ForwardingDisposition::LocalDelivery,
    ];
    for disposition in non_cacheable {
        let decision = make_decision(disposition);
        assert!(
            !FlowCacheEntry::should_cache(meta, decision),
            "expected should_cache=false for {:?}",
            disposition,
        );
    }
}

#[test]
fn policy_denied_and_discard_route_are_cacheable_drops() {
    let meta_tcp = make_meta(PROTO_TCP);
    let meta_udp = make_meta(PROTO_UDP);
    for disposition in [
        ForwardingDisposition::PolicyDenied,
        ForwardingDisposition::DiscardRoute,
    ] {
        assert!(
            FlowCacheEntry::should_cache(meta_tcp, make_decision(disposition)),
            "{disposition:?} should be cacheable for established TCP"
        );
        assert!(
            FlowCacheEntry::should_cache(meta_udp, make_decision(disposition)),
            "{disposition:?} should be cacheable for UDP"
        );
    }

    let syn = UserspaceDpMeta {
        tcp_flags: 0x02,
        ..meta_tcp
    };
    assert!(
        !FlowCacheEntry::should_cache(syn, make_decision(ForwardingDisposition::PolicyDenied)),
        "TCP SYN denies stay on the slow path so control packets cannot skip session state"
    );
}

#[test]
fn policy_deny_cache_expires_and_generation_fences_verdict() {
    let rg_epochs = default_rg_epochs();
    let key = make_key();
    let stamp = FlowCacheStamp {
        config_generation: 5,
        fib_generation: 3,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let mut entry = make_entry(key.clone(), stamp, 1);
    entry.decision = make_decision(ForwardingDisposition::PolicyDenied);
    entry.policy_deny = Some(CachedPolicyDeny {
        action: crate::policy::PolicyAction::Deny,
        policy_id: 7,
        application_id: 0,
        reply_allowed: true,
    });
    entry.deny_expires_at_secs = 6;
    let mut cache = FlowCache::new();
    cache.insert(entry);
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 5,
        fib_generation: 3,
    };
    assert!(cache.lookup(&key, lookup, 5, &rg_epochs).is_some());
    assert!(
        cache.lookup(&key, lookup, 6, &rg_epochs).is_none(),
        "the deny must miss at its one-second expiry"
    );

    for (config_generation, fib_generation) in [(6, 3), (5, 4)] {
        let mut entry = make_entry(key.clone(), stamp, 1);
        entry.decision = make_decision(ForwardingDisposition::PolicyDenied);
        entry.policy_deny = Some(CachedPolicyDeny {
            action: crate::policy::PolicyAction::Deny,
            policy_id: 7,
            application_id: 0,
            reply_allowed: true,
        });
        entry.deny_expires_at_secs = 10;
        let mut cache = FlowCache::new();
        cache.insert(entry);
        assert!(
            cache
                .lookup(
                    &key,
                    FlowCacheLookup {
                        ingress_ifindex: 7,
                        logical_ingress_ifindex: 7,
                        config_generation,
                        fib_generation,
                    },
                    5,
                    &rg_epochs,
                )
                .is_none(),
            "policy/FIB commit must invalidate the stale deny"
        );
    }
}

#[test]
fn from_deny_decision_retains_policy_replay_and_expiry_state() {
    let rg_epochs = default_rg_epochs();
    let (flow, meta, validation, mut decision, forwarding, ha_state) = make_v4_round_trip_inputs();
    decision.resolution.disposition = ForwardingDisposition::PolicyDenied;
    let policy_counter = std::sync::Arc::new(crate::policy::PolicyRuleCounter::default());
    let input_filter_log = Some(CachedInputFilterLog {
        log_match: crate::filter::FilterLogMatch {
            filter_id: 4,
            term_id: 8,
            action: crate::filter::FilterAction::Accept,
        },
        ingress_zone_id: TEST_TRUST_ZONE_ID,
        l4_present: true,
        source: crate::afxdp::event_emit::FilterLogSource::Input,
    });
    let entry = FlowCacheEntry::from_deny_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        TEST_TRUST_ZONE_ID,
        TEST_UNTRUST_ZONE_ID,
        7,
        Some(policy_counter.clone()),
        Some(CachedPolicyDeny {
            action: crate::policy::PolicyAction::Reject,
            policy_id: 9,
            application_id: 3,
            reply_allowed: true,
        }),
        input_filter_log,
        crate::filter::CachedFilterCounters::default(),
        42,
        &forwarding,
        &ha_state,
        &rg_epochs,
    )
    .expect("eligible PolicyDenied flow should seed a replayable entry");

    assert_eq!(
        entry.decision.resolution.disposition,
        ForwardingDisposition::PolicyDenied
    );
    assert_eq!(
        entry.policy_deny.unwrap().action,
        crate::policy::PolicyAction::Reject
    );
    assert_eq!(entry.metadata.policy_id, 9);
    assert_eq!(entry.metadata.ingress_zone, TEST_TRUST_ZONE_ID);
    assert_eq!(entry.metadata.egress_zone, TEST_UNTRUST_ZONE_ID);
    assert_eq!(entry.metadata.policy_counter_idx, 7);
    assert!(std::sync::Arc::ptr_eq(
        entry.metadata.policy_counter.as_ref().unwrap(),
        &policy_counter
    ));
    assert_eq!(entry.descriptor.input_filter_log, input_filter_log);
    assert_eq!(entry.deny_expires_at_secs, 42);
    assert_eq!(entry.neighbor_shard, NEIGHBOR_SHARD_NONE);
}

/// #16269 (option c, seed time): a DiscardRoute deny seed carrying the
/// FIB cluster-terminal provenance stamp (`source_ifindex > 0`, demoted
/// ClusterTerminalHAInactive) must preserve that provenance INTO the
/// cached entry and refuse the 1s deny TTL, so the hit-path takeover
/// gate judges the entry against CURRENT ownership instead of losing
/// it to deny-expiry/re-seed churn. An operator discard
/// (`source_ifindex == 0`) keeps the caller's TTL and zero provenance
/// bit-identically (fail-closed: never rescued).
/// RED-on-revert: without the seed-time preservation the stamped cell
/// gets `deny_expires_at_secs == 101` and zero provenance fields.
#[test]
fn deny_seed_preserves_cluster_terminal_provenance_16269() {
    let rg_epochs = default_rg_epochs();
    let (flow, meta, validation, mut decision, forwarding, ha_state) =
        make_v4_round_trip_inputs();
    decision.resolution.disposition = ForwardingDisposition::DiscardRoute;
    // Egress ifindex 6 is RG1 in the fixture; the FIB provenance stamp
    // names the would-be egress the terminal zeroed.
    decision.resolution.source_ifindex = 6;
    decision.resolution.egress_ifindex = 0;
    decision.resolution.next_hop = None;
    decision.resolution.neighbor_mac = None;
    let entry = FlowCacheEntry::from_deny_decision(
        &flow,
        meta,
        validation,
        decision,
        0,
        TEST_TRUST_ZONE_ID,
        TEST_UNTRUST_ZONE_ID,
        0,
        None,
        None,
        None,
        crate::filter::CachedFilterCounters::default(),
        101,
        &forwarding,
        &ha_state,
        &rg_epochs,
    )
    .expect("cluster-terminal DiscardRoute should seed a deny entry");
    assert_eq!(entry.cluster_terminal_source_ifindex, 6);
    // Stamp owner at seed: owner_rg_for_resolution keys on egress (0 for
    // the demoted row) -> 0, exactly the live fw1 stamp_owner_rg=0 shape.
    assert_eq!(entry.cluster_terminal_stamp_owner_rg, 0);
    assert_eq!(
        entry.deny_expires_at_secs,
        CLUSTER_TERMINAL_DENY_EXPIRES_AT_SECS,
        "cluster-terminal deny must not race the 1s deny TTL at takeover"
    );
    // The preserved provenance survives in the cached decision itself.
    assert_eq!(entry.decision.resolution.source_ifindex, 6);

    // Operator control: no stamp -> caller TTL, zero provenance.
    let (flow, meta, validation, mut decision, forwarding, ha_state) =
        make_v4_round_trip_inputs();
    decision.resolution.disposition = ForwardingDisposition::DiscardRoute;
    decision.resolution.source_ifindex = 0;
    decision.resolution.egress_ifindex = 0;
    decision.resolution.next_hop = None;
    decision.resolution.neighbor_mac = None;
    let entry = FlowCacheEntry::from_deny_decision(
        &flow,
        meta,
        validation,
        decision,
        0,
        TEST_TRUST_ZONE_ID,
        TEST_UNTRUST_ZONE_ID,
        0,
        None,
        None,
        None,
        crate::filter::CachedFilterCounters::default(),
        101,
        &forwarding,
        &ha_state,
        &rg_epochs,
    )
    .expect("operator DiscardRoute should seed a deny entry");
    assert_eq!(entry.cluster_terminal_source_ifindex, 0);
    assert_eq!(entry.cluster_terminal_stamp_owner_rg, 0);
    assert_eq!(entry.deny_expires_at_secs, 101);
}
// ----------------------------------------------------------------
// (g) ForwardCandidate is cacheable
// ----------------------------------------------------------------
#[test]
fn forward_candidate_is_cacheable() {
    let meta_tcp = make_meta(PROTO_TCP);
    let meta_udp = make_meta(PROTO_UDP);
    let decision = make_decision(ForwardingDisposition::ForwardCandidate);

    assert!(
        FlowCacheEntry::should_cache(meta_tcp, decision),
        "TCP ForwardCandidate should be cacheable",
    );
    assert!(
        FlowCacheEntry::should_cache(meta_udp, decision),
        "UDP ForwardCandidate should be cacheable",
    );
}

// ----------------------------------------------------------------
// (g-extra) NAT64 stays non-cacheable; NPTv6 IS cacheable (#2652)
// ----------------------------------------------------------------
#[test]
fn nat64_not_cacheable() {
    let meta = make_meta(PROTO_TCP);

    // NAT64 is a version-changing translation (header rebuild) the in-place
    // descriptor fast path cannot express — it must stay on the generic path.
    let mut nat64_decision = make_decision(ForwardingDisposition::ForwardCandidate);
    nat64_decision.nat.nat64 = true;
    assert!(
        !FlowCacheEntry::should_cache(meta, nat64_decision),
        "NAT64 should not be cacheable",
    );
}

#[test]
fn nptv6_is_cacheable() {
    // #2652: NPTv6 is a same-family IPv6 prefix rewrite that is
    // checksum-neutral by RFC 6296, so the descriptor fast path reproduces it
    // byte-for-byte. It MUST now be admitted to the flow cache. Use a v6 meta
    // so the eligibility predicate (UDP / established-TCP) and the v6 family
    // match the NPTv6 dst rewrite below.
    let meta = UserspaceDpMeta {
        protocol: PROTO_TCP,
        addr_family: libc::AF_INET6 as u8,
        ingress_ifindex: 7,
        tcp_flags: 0x10, // ACK only
        ..Default::default()
    };

    let mut nptv6_decision = make_decision(ForwardingDisposition::ForwardCandidate);
    nptv6_decision.nat.nptv6 = true;
    nptv6_decision.nat.rewrite_dst = Some(IpAddr::V6(std::net::Ipv6Addr::new(
        0xfd00, 0, 0, 0, 0, 0, 0, 0x1234,
    )));
    assert!(
        FlowCacheEntry::should_cache(meta, nptv6_decision),
        "NPTv6 should be cacheable (#2652)",
    );

    // Fail-on-revert guard: if the `!decision.nat.nptv6` exclusion is
    // reinstated in `should_cache`, this assertion flips to false.
}

// ----------------------------------------------------------------
// (h) from_forward_decision round-trip
// ----------------------------------------------------------------
#[test]
fn from_forward_decision_round_trip() {
    let rg_epochs = default_rg_epochs();
    let key = make_key();
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let meta = UserspaceDpMeta {
        protocol: PROTO_TCP,
        addr_family: libc::AF_INET as u8,
        ingress_ifindex: 7,
        tcp_flags: 0x10,
        config_generation: 10,
        fib_generation: 3,
        ..Default::default()
    };
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 10,
        fib_generation: 3,
        neighbor_generation: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 6,
            tx_ifindex: 6,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
            neighbor_mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x01, 0x01]),
            tx_vlan_id: 50,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 8))),
            rewrite_dst: None,
            rewrite_src_port: Some(1024),
            rewrite_dst_port: None,
            source_nat_icmp: None,
            nat64: false,
            nptv6: false,
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let ingress_zone = Some(3);

    // ForwardingState needs egress entry so owner_rg_for_resolution can
    // look up the redundancy_group for egress_ifindex=6.
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        6,
        EgressInterface {
            bind_ifindex: 6,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
            zone_id: TEST_TRUST_ZONE_ID,
            redundancy_group: 1,
            primary_v4: Some(Ipv4Addr::new(10, 0, 1, 1)),
            primary_v6: None,
        },
    );

    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        ingress_zone.clone(),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &BTreeMap::from([(
            1,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: 95,
                lease: HAForwardingLease::ActiveUntil(100),
            },
        )]),
        false,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    );
    let entry = entry.expect("should produce a cache entry for ForwardCandidate");

    // Key and ingress match input.
    assert_eq!(entry.key, key);
    assert_eq!(entry.ingress_ifindex, 7);

    // Decision round-trips exactly.
    assert_eq!(entry.decision, decision);

    // Descriptor carries the resolution's MAC/VLAN/ifindex data.
    assert_eq!(
        entry.descriptor.dst_mac,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
    );
    assert_eq!(
        entry.descriptor.src_mac,
        [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01]
    );
    assert_eq!(entry.descriptor.tx_vlan_id, 50);
    assert_eq!(entry.descriptor.egress_ifindex, 6);
    assert_eq!(entry.descriptor.tx_ifindex, 6);
    assert_eq!(entry.descriptor.target_binding_index, Some(7));
    assert_eq!(entry.descriptor.ether_type, 0x0800);
    assert_eq!(
        entry.descriptor.fabric_redirect,
        decision.resolution.disposition == ForwardingDisposition::FabricRedirect
    );

    // NAT rewrite fields propagated.
    assert_eq!(
        entry.descriptor.rewrite_src_ip,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 8))),
    );
    assert_eq!(entry.descriptor.rewrite_dst_ip, None);
    assert_eq!(entry.descriptor.rewrite_src_port, Some(1024));
    assert_eq!(entry.descriptor.rewrite_dst_port, None);
    assert!(!entry.descriptor.nat64);
    assert!(!entry.descriptor.nptv6);
    assert!(!entry.descriptor.apply_nat_on_fabric);

    // Stamp matches validation + RG epoch.
    assert_eq!(entry.stamp.config_generation, 10);
    assert_eq!(entry.stamp.fib_generation, 3);
    assert_eq!(entry.stamp.owner_rg_id, 1); // from egress RG
    assert_eq!(entry.stamp.owner_rg_epoch, 0); // rg_epochs all start at 0
    assert_eq!(entry.stamp.owner_rg_lease_until, 100);

    // Metadata carries ingress zone and owner RG.
    assert_eq!(entry.metadata.ingress_zone, TEST_TRUST_ZONE_ID);
    assert_eq!(entry.metadata.owner_rg_id, 1);
    assert!(!entry.metadata.fabric_ingress);
}

/// #16217 (FZDiag24, arm 2): a transient `MissingNeighbor` decision
/// must never seed the flow cache — driven through the production
/// seed constructor `from_forward_decision`, not just the
/// `is_cacheable` predicate. A MissingNeighbor entry seeded during
/// the post-failover burst would be peeked by every silent
/// retransmit and never evict (no live neighbor binding to go stale
/// against), blackholing the flow on the neighbor-less shape.
/// FAIL-ON-REVERT: drop the MissingNeighbor guard / cacheability
/// exclusion and this constructor returns Some.
#[test]
fn missing_neighbor_never_seeds_flow_cache_16217() {
    let rg_epochs = default_rg_epochs();
    let key = make_key();
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let meta = UserspaceDpMeta {
        protocol: PROTO_TCP,
        addr_family: libc::AF_INET as u8,
        ingress_ifindex: 7,
        tcp_flags: 0x10,
        config_generation: 10,
        fib_generation: 3,
        ..Default::default()
    };
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 10,
        fib_generation: 3,
        neighbor_generation: 0,
    };
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        6,
        EgressInterface {
            bind_ifindex: 6,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
            zone_id: TEST_TRUST_ZONE_ID,
            redundancy_group: 1,
            primary_v4: Some(Ipv4Addr::new(10, 0, 1, 1)),
            primary_v6: None,
        },
    );
    let ha = BTreeMap::from([(
        1,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: 95,
            lease: HAForwardingLease::ActiveUntil(100),
        },
    )]);
    let build = |disposition| {
        FlowCacheEntry::from_forward_decision(
            &flow,
            meta,
            validation,
            make_decision(disposition),
            1,
            Some(3),
            Some(7),
            None,
            crate::filter::CachedFilterCounters::default(),
            &forwarding,
            &ha,
            false,
            &rg_epochs,
            0,
        )
    };
    assert!(
        build(ForwardingDisposition::MissingNeighbor).is_none(),
        "MissingNeighbor must never seed the flow cache"
    );
    assert!(
        build(ForwardingDisposition::ForwardCandidate).is_some(),
        "control: ForwardCandidate with the same tuple still seeds"
    );
}

// ----------------------------------------------------------------
// (h-family) #963 PR-A: from_forward_decision refuses to *cache*
// descriptors whose decision.nat carries IPs of a different family
// than meta.addr_family. The fast-path apply (apply_rewrite_descriptor)
// would silently skip IP NAT in that case while still applying port
// NAT and a port-only checksum delta — a forwarding-correctness bug.
//
// Note on scope: the generic path's NAT helpers (apply_nat_ipv4 /
// apply_nat_ipv6) also gate IP NAT on family-match, so the first
// packet still gets its IP NAT silently skipped on either path. What
// PR-A buys is preventing the bug from *persisting* in the cache and
// re-firing on every subsequent packet. Refusing to cache here
// forces the flow back through policy on the next miss, giving the
// upstream NAT pipeline another chance to produce a family-
// consistent decision.
// ----------------------------------------------------------------

/// Build the standard test inputs for a NAT44-shaped FlowCacheEntry.
///
/// Returns (flow, meta, validation, decision, forwarding, ha_state)
/// configured for a v4 session through egress ifindex 6 in RG 1.
/// Tests can mutate `decision.nat` to introduce mismatches.
fn make_v4_round_trip_inputs() -> (
    SessionFlow,
    UserspaceDpMeta,
    ValidationState,
    SessionDecision,
    ForwardingState,
    BTreeMap<i32, HAGroupRuntime>,
) {
    let key = make_key();
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key,
    };
    let meta = UserspaceDpMeta {
        protocol: PROTO_TCP,
        addr_family: libc::AF_INET as u8,
        ingress_ifindex: 7,
        tcp_flags: 0x10,
        config_generation: 10,
        fib_generation: 3,
        ..Default::default()
    };
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 10,
        fib_generation: 3,
        neighbor_generation: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 6,
            tx_ifindex: 6,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1))),
            neighbor_mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x01, 0x01]),
            tx_vlan_id: 50,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 8))),
            rewrite_dst: None,
            rewrite_src_port: Some(1024),
            rewrite_dst_port: None,
            source_nat_icmp: None,
            nat64: false,
            nptv6: false,
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        6,
        EgressInterface {
            bind_ifindex: 6,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
            zone_id: TEST_TRUST_ZONE_ID,
            redundancy_group: 1,
            primary_v4: Some(Ipv4Addr::new(10, 0, 1, 1)),
            primary_v6: None,
        },
    );
    let ha_state = BTreeMap::from([(
        1,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: 95,
            lease: HAForwardingLease::ActiveUntil(100),
        },
    )]);
    (flow, meta, validation, decision, forwarding, ha_state)
}

#[test]
fn from_forward_decision_skips_cache_for_dscp_matched_output_filter() {
    let rg_epochs = default_rg_epochs();
    let (flow, mut meta, validation, decision, mut forwarding, ha_state) =
        make_v4_round_trip_inputs();
    meta.dscp = 0;
    forwarding.filter_state = crate::filter::parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "wan-drop-ef".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-ef-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                dscp_values: vec![46],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[InterfaceSnapshot {
            name: "reth0.0".into(),
            ifindex: decision.resolution.egress_ifindex,
            filter_output_v4: "wan-drop-ef".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");

    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(TEST_TRUST_ZONE_ID),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    );

    assert!(
        entry.is_none(),
        "DSCP-matched output filters depend on per-packet state outside \
         the flow-cache key",
    );
}

#[test]
fn from_forward_decision_skips_cache_for_dscp_matched_input_filter() {
    let rg_epochs = default_rg_epochs();
    let (flow, mut meta, validation, decision, mut forwarding, ha_state) =
        make_v4_round_trip_inputs();
    meta.dscp = 0;
    forwarding.filter_state = crate::filter::parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "lan-drop-ef".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-ef-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                dscp_values: vec![46],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[InterfaceSnapshot {
            name: "reth1.0".into(),
            ifindex: meta.ingress_ifindex as i32,
            filter_input_v4: "lan-drop-ef".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");

    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(TEST_TRUST_ZONE_ID),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    );

    assert!(
        entry.is_none(),
        "DSCP-matched input filters depend on per-packet state outside \
         the flow-cache key",
    );
}

// #2362: a per-packet L4 (tcp-flags / is-fragment / icmp-type / icmp-code)
// input filter must decline the flow-cache for the same reason DSCP does —
// the condition varies per packet within a 5-tuple flow.
#[test]
fn from_forward_decision_skips_cache_for_per_packet_l4_input_filter() {
    let rg_epochs = default_rg_epochs();
    let (flow, meta, validation, decision, mut forwarding, ha_state) = make_v4_round_trip_inputs();
    forwarding.filter_state = crate::filter::parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "lan-drop-syn".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-syn".into(),
                protocols: vec!["tcp".into()],
                action: "discard".into(),
                tcp_flags: Some(0x02),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[InterfaceSnapshot {
            name: "reth1.0".into(),
            ifindex: meta.ingress_ifindex as i32,
            filter_input_v4: "lan-drop-syn".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");

    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(TEST_TRUST_ZONE_ID),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    );

    assert!(
        entry.is_none(),
        "tcp-flags-matched input filters depend on per-packet state outside \
         the flow-cache key (#2362)",
    );
}

#[test]
fn from_forward_decision_skips_cache_for_per_packet_l4_output_filter() {
    let rg_epochs = default_rg_epochs();
    let (flow, meta, validation, decision, mut forwarding, ha_state) = make_v4_round_trip_inputs();
    forwarding.filter_state = crate::filter::parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "wan-drop-frag".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-frag".into(),
                action: "discard".into(),
                is_fragment: true,
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[InterfaceSnapshot {
            name: "reth0.0".into(),
            ifindex: decision.resolution.egress_ifindex,
            filter_output_v4: "wan-drop-frag".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");

    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(TEST_TRUST_ZONE_ID),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    );

    assert!(
        entry.is_none(),
        "is-fragment-matched output filters depend on per-packet state outside \
         the flow-cache key (#2362)",
    );
}

// ============================================================
// #1431 cache-invariant runbook reference tests
//
// These two tests are the canonical "this is what a new
// cache-sensitive per-packet match field's flow-cache gate test
// should look like" references for the runbook in
// userspace-dp/src/filter/README.md
// "Cache-key invariants for per-packet match fields (#1431)".
//
// They re-exercise the DSCP gate (already covered by the bespoke
// tests `from_forward_decision_skips_cache_for_dscp_matched_output_filter`
// and `from_forward_decision_skips_cache_for_dscp_matched_input_filter`
// above in this file), but in an explicitly
// runbook-shaped layout: build a snapshot with the cache-sensitive
// match field on a terminal action, bind it to the relevant
// interface direction, drive `FlowCacheEntry::from_forward_decision`,
// and assert the cache declines insertion.
//
// When a future PR adds a new cache-sensitive match field
// (tcp_flags, fragment, ihl, tos lower bits / ECN, icmp_type,
// flex_match, etc.), clone the pattern below — substitute the
// new match field's snapshot field and the per-interface
// has_<X>_match set the snapshot compiler populated. The flow-
// cache home is `afxdp/`, not `filter/`, because
// `FlowCacheEntry::from_forward_decision` is `pub(super)`-scoped
// to `afxdp::flow_cache`.
// ============================================================

#[test]
fn dscp_input_gate_blocks_flow_cache_insertion_via_runbook_pattern() {
    let rg_epochs = default_rg_epochs();
    let (flow, mut meta, validation, decision, mut forwarding, ha_state) =
        make_v4_round_trip_inputs();
    // Step 1: pick a DSCP value the term will NOT match — the
    // first-packet decision must be allowed to enter the cache
    // path so the gate, not the term, is what blocks insertion.
    meta.dscp = 0;
    // Step 2: build a realistic snapshot whose terminal action
    // depends on a per-packet field outside the cache key.
    // For DSCP this is `dscp_values`; future fields would
    // substitute their own snapshot field.
    forwarding.filter_state = crate::filter::parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "lan-runbook-input".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-ef-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                dscp_values: vec![46],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[InterfaceSnapshot {
            name: "reth1.0".into(),
            ifindex: meta.ingress_ifindex as i32,
            // Step 3: bind the filter as an INPUT filter on the
            // ingress interface. Since #6236 PR-2B the
            // `interface_input_filter_has_dscp_match` accessor reads the
            // `has_dscp_match_terms` flag off the per-interface fast map
            // (FilterState.iface_filter_v4_fast) — the parallel has_dscp_match
            // set was deleted.
            filter_input_v4: "lan-runbook-input".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");

    // Step 4: drive FlowCacheEntry::from_forward_decision and
    // confirm the gate at flow_cache.rs:297-309 declined
    // insertion via interface_input_filter_has_dscp_match.
    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(TEST_TRUST_ZONE_ID),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    );

    assert!(
        entry.is_none(),
        "input-bound DSCP-matched filters must decline flow-cache \
         insertion — see #1431 runbook in filter/README.md",
    );
}

#[test]
fn dscp_output_gate_blocks_flow_cache_insertion_via_runbook_pattern() {
    let rg_epochs = default_rg_epochs();
    let (flow, mut meta, validation, decision, mut forwarding, ha_state) =
        make_v4_round_trip_inputs();
    meta.dscp = 0;
    // Step 1-2 identical to the input variant — build a
    // snapshot whose terminal action depends on DSCP.
    // Step 3 (changed from input): bind the filter as an
    // OUTPUT filter on the egress interface. The compiler
    // populates FilterState.iface_filter_out_v4_fast and the
    // has_dscp_match aggregate is observed by
    // interface_output_filter_has_dscp_match.
    forwarding.filter_state = crate::filter::parse_filter_state(
        &[FirewallFilterSnapshot {
            name: "wan-runbook-output".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-ef-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                dscp_values: vec![46],
                action: "discard".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        &[],
        &[InterfaceSnapshot {
            name: "reth0.0".into(),
            ifindex: decision.resolution.egress_ifindex,
            filter_output_v4: "wan-runbook-output".into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles");

    // Step 4: same gate, different lookup —
    // interface_output_filter_has_dscp_match consults
    // iface_filter_out_v{4,6}_fast.has_dscp_match_terms (a fast
    // map lookup plus aggregate flag, not a HashSet).
    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(TEST_TRUST_ZONE_ID),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    );

    assert!(
        entry.is_none(),
        "output-bound DSCP-matched filters must decline flow-cache \
         insertion — see #1431 runbook in filter/README.md",
    );
}

/// Build a self-consistent v6-meta + v6-NAT scenario for the
/// mirror-image mismatch test (v4 rewrite_dst on v6 meta). Separate
/// from `make_v4_round_trip_inputs` so the v6 test doesn't have to
/// mutate seven fields off the v4 fixture.
fn make_v6_round_trip_inputs() -> (
    SessionFlow,
    UserspaceDpMeta,
    ValidationState,
    SessionDecision,
    ForwardingState,
    BTreeMap<i32, HAGroupRuntime>,
) {
    use std::net::Ipv6Addr;
    let src_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));
    let dst_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3));
    let key = crate::session::SessionKey {
        src_ip,
        dst_ip,
        src_port: 49000,
        dst_port: 443,
        protocol: PROTO_TCP,
        addr_family: libc::AF_INET6 as u8,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let flow = SessionFlow {
        src_ip,
        dst_ip,
        forward_key: key,
    };
    let meta = UserspaceDpMeta {
        protocol: PROTO_TCP,
        addr_family: libc::AF_INET6 as u8,
        ingress_ifindex: 7,
        tcp_flags: 0x10,
        config_generation: 10,
        fib_generation: 3,
        ..Default::default()
    };
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 10,
        fib_generation: 3,
        neighbor_generation: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 6,
            tx_ifindex: 6,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
            neighbor_mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x01, 0x01]),
            tx_vlan_id: 50,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: None,
            rewrite_dst: None,
            rewrite_src_port: None,
            rewrite_dst_port: None,
            source_nat_icmp: None,
            nat64: false,
            nptv6: false,
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        6,
        EgressInterface {
            bind_ifindex: 6,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
            zone_id: TEST_TRUST_ZONE_ID,
            redundancy_group: 1,
            primary_v4: None,
            primary_v6: Some(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        },
    );
    let ha_state = BTreeMap::from([(
        1,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: 95,
            lease: HAForwardingLease::ActiveUntil(100),
        },
    )]);
    (flow, meta, validation, decision, forwarding, ha_state)
}

/// Helper: invoke `from_forward_decision` with the standard knobs
/// the family-guard tests use. Pulls 9 of the 11 args out of the
/// per-test boilerplate so the test bodies can focus on the v4/v6
/// inputs and the assertion.
fn try_build_entry(
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    validation: ValidationState,
    decision: SessionDecision,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
) -> Option<FlowCacheEntry> {
    let rg_epochs = default_rg_epochs();
    FlowCacheEntry::from_forward_decision(
        flow,
        meta,
        validation,
        decision,
        1,
        Some(3),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        forwarding,
        ha_state,
        false,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    )
}

#[test]
fn from_forward_decision_matching_family_returns_some() {
    // Sanity: the standard v4 inputs (V4 meta + V4 NAT) build a cache
    // entry. Companion to the negative tests below so a future
    // refactor that breaks the constructor is obviously the cause and
    // not an unrelated input change.
    let (flow, meta, validation, decision, forwarding, ha_state) = make_v4_round_trip_inputs();
    let entry = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
    assert!(
        entry.is_some(),
        "matching-family v4 NAT should be cacheable"
    );
}

#[test]
fn from_forward_decision_preserves_input_filter_log_for_cached_hits() {
    let (flow, meta, validation, decision, forwarding, ha_state) = make_v4_round_trip_inputs();
    let rg_epochs = default_rg_epochs();
    let input_log = CachedInputFilterLog {
        log_match: crate::filter::FilterLogMatch {
            filter_id: 17,
            term_id: 23,
            action: crate::filter::FilterAction::Accept,
        },
        ingress_zone_id: 7,
        l4_present: true,
        source: crate::afxdp::event_emit::FilterLogSource::Input,
    };

    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(3),
        Some(7),
        Some(input_log),
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    )
    .expect("cacheable entry");

    assert_eq!(entry.descriptor.input_filter_log, Some(input_log));
}

// The next four tests verify the family guard from both build modes.
// The guard is `debug_assert!(false, ...)` then `return None`, so the
// observable behavior differs by build mode:
//
// - Debug build: `debug_assert!` fires; the panic propagates up and
//   the test passes via `#[should_panic]`.
// - Release build: `debug_assert!` is stripped; the function returns
//   `None`; the test passes via `assert!(entry.is_none())`.
//
// Each mismatch case is split into two `#[cfg(...)]`-gated test
// functions so each build mode runs exactly the assertion that
// applies to it. This avoids the trap of `#[cfg_attr(debug_assertions,
// should_panic)]` on a single test, where the release-mode
// `assert!(entry.is_none())` would only ever execute under
// `cargo test --release` — easy to miss in a project without a
// CI release-test step.

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "RewriteDescriptor af-mismatch")]
fn from_forward_decision_rejects_v6_rewrite_src_on_v4_meta_debug() {
    let (flow, meta, validation, mut decision, forwarding, ha_state) = make_v4_round_trip_inputs();
    decision.nat.rewrite_src = Some(IpAddr::V6(std::net::Ipv6Addr::new(
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
    )));
    // Expected to panic via debug_assert! before reaching this assert.
    let _ = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
}

#[cfg(not(debug_assertions))]
#[test]
fn from_forward_decision_rejects_v6_rewrite_src_on_v4_meta_release() {
    let (flow, meta, validation, mut decision, forwarding, ha_state) = make_v4_round_trip_inputs();
    decision.nat.rewrite_src = Some(IpAddr::V6(std::net::Ipv6Addr::new(
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
    )));
    let entry = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
    assert!(
        entry.is_none(),
        "V6 rewrite_src on a V4 session must not be cacheable"
    );
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "RewriteDescriptor af-mismatch")]
fn from_forward_decision_rejects_v4_rewrite_dst_on_v6_meta_debug() {
    let (flow, meta, validation, mut decision, forwarding, ha_state) = make_v6_round_trip_inputs();
    decision.nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
    let _ = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
}

#[cfg(not(debug_assertions))]
#[test]
fn from_forward_decision_rejects_v4_rewrite_dst_on_v6_meta_release() {
    let (flow, meta, validation, mut decision, forwarding, ha_state) = make_v6_round_trip_inputs();
    decision.nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
    let entry = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
    assert!(
        entry.is_none(),
        "V4 rewrite_dst on a V6 session must not be cacheable"
    );
}

// The previous four tests cover (V6 src, V4 meta) and (V4 dst, V6 meta).
// The next four cover the other two slot/family combinations so a
// future refactor that drops the `slot_ok(&nat.rewrite_dst)` (or
// `slot_ok(&nat.rewrite_src)`) check from the helper can't
// accidentally validate only one slot without a test failing.
// Per Copilot round-2 review on PR #1134.

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "RewriteDescriptor af-mismatch")]
fn from_forward_decision_rejects_v6_rewrite_dst_on_v4_meta_debug() {
    let (flow, meta, validation, mut decision, forwarding, ha_state) = make_v4_round_trip_inputs();
    decision.nat.rewrite_dst = Some(IpAddr::V6(std::net::Ipv6Addr::new(
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 4,
    )));
    let _ = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
}

#[cfg(not(debug_assertions))]
#[test]
fn from_forward_decision_rejects_v6_rewrite_dst_on_v4_meta_release() {
    let (flow, meta, validation, mut decision, forwarding, ha_state) = make_v4_round_trip_inputs();
    decision.nat.rewrite_dst = Some(IpAddr::V6(std::net::Ipv6Addr::new(
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 4,
    )));
    let entry = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
    assert!(
        entry.is_none(),
        "V6 rewrite_dst on a V4 session must not be cacheable"
    );
}

#[cfg(debug_assertions)]
#[test]
#[should_panic(expected = "RewriteDescriptor af-mismatch")]
fn from_forward_decision_rejects_v4_rewrite_src_on_v6_meta_debug() {
    let (flow, meta, validation, mut decision, forwarding, ha_state) = make_v6_round_trip_inputs();
    decision.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)));
    let _ = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
}

#[cfg(not(debug_assertions))]
#[test]
fn from_forward_decision_rejects_v4_rewrite_src_on_v6_meta_release() {
    let (flow, meta, validation, mut decision, forwarding, ha_state) = make_v6_round_trip_inputs();
    decision.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)));
    let entry = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
    assert!(
        entry.is_none(),
        "V4 rewrite_src on a V6 session must not be cacheable"
    );
}

#[cfg(not(debug_assertions))]
#[test]
fn from_forward_decision_rejects_junk_addr_family_release() {
    // PR-A robustness: addr_family that's neither AF_INET nor
    // AF_INET6 (e.g. uninitialised stack memory) must not slip
    // through the guard. Codex round-1 review found that the
    // earlier `want_v4 = addr_family == AF_INET` formulation
    // accepted V6 IPs for any non-AF_INET value, including junk.
    // The fix is the explicit three-arm match in
    // `nat_family_matches_addr_family`. This test pins that
    // behavior in release builds (debug builds also panic via
    // debug_assert! before reaching the assertion, but the panic
    // message identifies the same code path).
    let (flow, mut meta, validation, mut decision, forwarding, ha_state) =
        make_v4_round_trip_inputs();
    meta.addr_family = 99; // junk value, not AF_INET / AF_INET6
    decision.nat.rewrite_src = Some(IpAddr::V6(std::net::Ipv6Addr::new(
        0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
    )));
    let entry = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
    assert!(
        entry.is_none(),
        "junk addr_family must reject the descriptor regardless of NAT slot families"
    );
}

// ----------------------------------------------------------------
// (h-extra) from_forward_decision returns None for non-cacheable
// ----------------------------------------------------------------
#[test]
fn from_forward_decision_returns_none_for_non_cacheable() {
    let rg_epochs = default_rg_epochs();
    let key = make_key();
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key,
    };
    let meta = make_meta(PROTO_TCP);
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 1,
        fib_generation: 1,
        neighbor_generation: 0,
    };
    // NoRoute is not cacheable.
    let decision = make_decision(ForwardingDisposition::NoRoute);
    let forwarding = ForwardingState::default();

    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        0,
        None,
        None,
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &BTreeMap::new(),
        false,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    );
    assert!(entry.is_none(), "NoRoute should not produce a cache entry");
}

#[test]
fn fabric_redirect_cache_entry_uses_flow_owner_rg_for_epoch_invalidation() {
    let rg_epochs = default_rg_epochs();
    let key = make_key();
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let meta = make_meta(PROTO_TCP);
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 1,
        fib_generation: 1,
        neighbor_generation: 0,
    };
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::FabricRedirect,
            local_ifindex: 0,
            egress_ifindex: 21,
            tx_ifindex: 21,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2))),
            neighbor_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
            src_mac: Some([0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, 0x00, 0x01]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut forwarding = ForwardingState::default();
    forwarding.fabrics.push(FabricLink {
        parent_ifindex: 21,
        overlay_ifindex: 101,
        peer_addr: IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2)),
        peer_mac: [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
        local_mac: [0x02, 0xbf, 0x72, 0xff, 0x00, 0x01],
        up: true,
        link_authenticated: false,
    });
    forwarding.egress.insert(
        6,
        EgressInterface {
            bind_ifindex: 6,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x61, 0x01],
            zone_id: TEST_TRUST_ZONE_ID,
            redundancy_group: 2,
            primary_v4: Some(Ipv4Addr::new(10, 0, 61, 1)),
            primary_v6: None,
        },
    );

    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        2,
        Some(3),
        Some(3),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &BTreeMap::from([(
            2,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: 10,
                lease: HAForwardingLease::ActiveUntil(20),
            },
        )]),
        true,
        &rg_epochs,
        // #3918: pre-resolve neighbor_mac_epoch snapshot (0 = none).
        0,
    )
    .expect("fabric redirect entry");

    assert_eq!(entry.stamp.owner_rg_id, 2);
    assert_eq!(entry.metadata.owner_rg_id, 2);
    assert!(entry.descriptor.fabric_redirect);
    assert_eq!(entry.descriptor.target_binding_index, Some(3));
}

// ----------------------------------------------------------------
// #918: 4-way set-associative LRU tests
// ----------------------------------------------------------------

/// Synthesize a key whose `set_index()` matches `target_set` so
/// tests can exercise the full set-collision pipeline rather than
/// rely on harness chance.
fn key_in_set(target_set: usize, salt: u16) -> crate::session::SessionKey {
    // Iterate src_port until we land in `target_set`. FxHasher is
    // deterministic, so this terminates in O(SETS) on average.
    // Inclusive range covers the full 16-bit port space.
    for port in salt..=u16::MAX {
        let key = crate::session::SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 100)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 50, 200)),
            src_port: port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        if FlowCache::set_index(&key, 7) == target_set {
            return key;
        }
    }
    panic!("could not find key in set {target_set}");
}

#[test]
fn flow_cache_4way_no_eviction_under_4_distinct_keys_in_same_set() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let target_set = 42;
    let mut keys = Vec::new();
    let mut salt = 0u16;
    while keys.len() < 4 {
        let key = key_in_set(target_set, salt);
        salt = key.src_port + 1;
        if !keys.iter().any(|k: &crate::session::SessionKey| k == &key) {
            keys.push(key);
        }
    }
    for key in &keys {
        cache.insert(make_entry(key.clone(), stamp, 0));
    }
    assert_eq!(
        cache.collision_evictions, 0,
        "4 distinct keys in same set must not collision-evict"
    );
    // All 4 lookups should hit.
    for key in &keys {
        let lookup = FlowCacheLookup {
            ingress_ifindex: 7,
            logical_ingress_ifindex: 7,
            config_generation: 1,
            fib_generation: 1,
        };
        assert!(cache.lookup(key, lookup, 0, &rg_epochs).is_some());
    }
}

#[test]
fn flow_cache_4way_lru_evicts_oldest_on_5th_insert() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let target_set = 99;
    let mut keys = Vec::new();
    let mut salt = 0u16;
    while keys.len() < 5 {
        let key = key_in_set(target_set, salt);
        salt = key.src_port + 1;
        if !keys.iter().any(|k: &crate::session::SessionKey| k == &key) {
            keys.push(key);
        }
    }
    // Insert 4 keys (set fills).
    for key in &keys[..4] {
        cache.insert(make_entry(key.clone(), stamp, 0));
    }
    assert_eq!(cache.collision_evictions, 0);
    // Insert 5th: must collision-evict the LRU (= keys[0], inserted first).
    cache.insert(make_entry(keys[4].clone(), stamp, 0));
    assert_eq!(cache.collision_evictions, 1);
    // keys[0] must be gone, keys[1..=4] present.
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    assert!(
        cache.lookup(&keys[0], lookup, 0, &rg_epochs).is_none(),
        "LRU way (keys[0]) must have been evicted"
    );
    for key in &keys[1..=4] {
        assert!(
            cache.lookup(key, lookup, 0, &rg_epochs).is_some(),
            "remaining 4 keys must still hit"
        );
    }
}

#[test]
fn flow_cache_4way_lookup_promotes_to_mru() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let target_set = 200;
    let mut keys = Vec::new();
    let mut salt = 0u16;
    while keys.len() < 5 {
        let key = key_in_set(target_set, salt);
        salt = key.src_port + 1;
        if !keys.iter().any(|k: &crate::session::SessionKey| k == &key) {
            keys.push(key);
        }
    }
    // Insert 4 keys (now LRU-order: keys[0] = LRU, keys[3] = MRU).
    for key in &keys[..4] {
        cache.insert(make_entry(key.clone(), stamp, 0));
    }
    // Look up keys[0] — should promote it to MRU.
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    assert!(cache.lookup(&keys[0], lookup, 0, &rg_epochs).is_some());
    // Insert 5th: now keys[1] is LRU (since keys[0] was promoted).
    cache.insert(make_entry(keys[4].clone(), stamp, 0));
    assert_eq!(cache.collision_evictions, 1);
    assert!(
        cache.lookup(&keys[0], lookup, 0, &rg_epochs).is_some(),
        "keys[0] was promoted, must still be in cache"
    );
    assert!(
        cache.lookup(&keys[1], lookup, 0, &rg_epochs).is_none(),
        "keys[1] became LRU after the promotion, must have been evicted"
    );
}

#[test]
fn flow_cache_4way_invalidate_clears_only_matching_way() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let target_set = 300;
    let mut keys = Vec::new();
    let mut salt = 0u16;
    while keys.len() < 4 {
        let key = key_in_set(target_set, salt);
        salt = key.src_port + 1;
        if !keys.iter().any(|k: &crate::session::SessionKey| k == &key) {
            keys.push(key);
        }
    }
    for key in &keys {
        cache.insert(make_entry(key.clone(), stamp, 0));
    }
    cache.invalidate_slot(&keys[1], 7);
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    assert!(
        cache.lookup(&keys[1], lookup, 0, &rg_epochs).is_none(),
        "invalidated key must miss"
    );
    for (i, key) in keys.iter().enumerate() {
        if i == 1 {
            continue;
        }
        assert!(
            cache.lookup(key, lookup, 0, &rg_epochs).is_some(),
            "non-invalidated keys must still hit"
        );
    }
}

/// Codex+Gemini R2 follow-up: explicitly exercise the §3.4.2
/// dedup-on-insert path. Insert stale-generation entry, then
/// fresh-generation entry with the same key — the existing way
/// must be replaced and promoted to MRU rather than allocating
/// a new way.
#[test]
fn flow_cache_4way_dedup_replaces_existing_and_promotes() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let key = make_key();
    let stale_stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let fresh_stamp = FlowCacheStamp {
        config_generation: 2, // bumped
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    cache.insert(make_entry(key.clone(), stale_stamp, 0));
    // Re-insert with fresh stamp via insert(): dedup path replaces
    // the existing way, no eviction counted.
    let evictions_before = cache.evictions;
    cache.insert(make_entry(key.clone(), fresh_stamp, 0));
    assert_eq!(
        cache.evictions, evictions_before,
        "dedup-replace must not increment evictions counter"
    );
    // Lookup at fresh generation must hit (proves the entry was
    // overwritten with fresh data, not the stale entry that would
    // have been evicted on lookup).
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 2,
        fib_generation: 1,
    };
    assert!(
        cache.lookup(&key, lookup, 0, &rg_epochs).is_some(),
        "fresh-stamp lookup must hit after dedup-replace"
    );
}

/// Codex+Gemini R2 follow-up: verify the LRU permutation is
/// always a permutation of [0,1,2,3] across any sequence of
/// inserts/lookups/invalidates. Catches off-by-one shift errors.
#[test]
fn flow_cache_4way_lru_permutation_invariant_holds() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let target_set = 500;
    let mut keys = Vec::new();
    let mut salt = 0u16;
    while keys.len() < 6 {
        let key = key_in_set(target_set, salt);
        salt = key.src_port + 1;
        if !keys.iter().any(|k: &crate::session::SessionKey| k == &key) {
            keys.push(key);
        }
    }
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    // Hammer the set with mixed inserts/lookups/invalidates.
    for (i, key) in keys.iter().enumerate() {
        cache.insert(make_entry(key.clone(), stamp, 0));
        if i % 2 == 0 {
            let _ = cache.lookup(key, lookup, 0, &rg_epochs);
        }
        if i == 4 {
            cache.invalidate_slot(&keys[0], 7);
        }
    }
    // Verify lru[target_set] is a permutation of [0,1,2,3].
    let row = cache.lru[target_set];
    let mut sorted = row;
    sorted.sort();
    assert_eq!(
        sorted,
        [0u8, 1, 2, 3],
        "lru row must be a permutation of [0,1,2,3], got {row:?}"
    );
}

// ----------------------------------------------------------------
// (#1219) Active-flow epoch counter + count_active_flows
// ----------------------------------------------------------------

#[test]
fn count_active_flows_starts_at_zero() {
    let cache = FlowCache::new();
    assert_eq!(cache.count_active_flows(), 0);
}

#[test]
fn count_active_flows_excludes_never_touched_entries() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let key = make_key();
    // Insert without lookup → last_used_epoch stays 0 → not active.
    cache.insert(make_entry(key.clone(), stamp, 0));
    let _ = &rg_epochs; // silence unused warning if scoping shifts
    assert_eq!(cache.count_active_flows(), 0);
}

#[test]
fn count_active_flows_marks_recently_hit() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let key = make_key();
    cache.insert(make_entry(key.clone(), stamp, 0));
    // Advance to epoch 1 so a hit stamps with 1, not 0.
    cache.tick_advance_epoch();
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    // Same epoch → active.
    assert_eq!(cache.count_active_flows(), 1);
}

#[test]
fn active_flow_debug_entries_include_worker_join_keys() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let key = make_key();
    let mut entry = make_entry(key.clone(), stamp, 0);
    entry.decision.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
    entry.decision.nat.rewrite_src_port = Some(62000);
    entry.descriptor.tx_selection.queue_id = Some(4);
    entry.descriptor.tx_selection.dscp_rewrite = Some(46);
    cache.insert(entry);
    cache.tick_advance_epoch();
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());

    let (active_count, rows, cos_counts, truncated) = cache.active_flow_debug_entries(8);
    assert_eq!(active_count, 1);
    assert!(!truncated);
    assert_eq!(cos_counts.len(), 1);
    assert_eq!(cos_counts[0].ifindex, 6);
    assert_eq!(cos_counts[0].queue_id, 4);
    assert_eq!(cos_counts[0].active_flow_count, 1);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.ingress_ifindex, 7);
    assert_eq!(row.egress_ifindex, 6);
    assert_eq!(row.tx_ifindex, 6);
    assert_eq!(row.session_key.src_port, 45678);
    assert_eq!(row.session_key.dst_port, 443);
    assert_eq!(row.forward_wire_key.src_ip, "198.51.100.10");
    assert_eq!(row.forward_wire_key.src_port, 62000);
    assert_eq!(row.reverse_canonical_key.src_port, 443);
    assert_eq!(row.reverse_canonical_key.dst_port, 45678);
    assert_eq!(row.cos_queue_id, Some(4));
    assert_eq!(row.dscp_rewrite, Some(46));
    assert_eq!(row.age_epochs, 0);
    assert_eq!(row.observed_bytes, 0);
}

#[test]
fn active_flow_debug_entries_report_truncation_without_losing_count() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let key = make_key();
    cache.insert(make_entry(key.clone(), stamp, 0));
    cache.tick_advance_epoch();
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());

    let (active_count, rows, cos_counts, truncated) = cache.active_flow_debug_entries(0);
    assert_eq!(active_count, 1);
    assert!(rows.is_empty());
    assert!(cos_counts.is_empty());
    assert!(truncated);
}

#[test]
fn active_flow_debug_entries_count_cos_queues_without_row_limit_loss() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };

    for (idx, queue_id) in [4u8, 4, 5].into_iter().enumerate() {
        let mut key = make_key();
        key.src_port = 45678 + idx as u16;
        let mut entry = make_entry(key.clone(), stamp, 0);
        entry.descriptor.tx_selection.queue_id = Some(queue_id);
        cache.insert(entry);
        cache.tick_advance_epoch();
        let lookup = FlowCacheLookup {
            ingress_ifindex: 7,
            logical_ingress_ifindex: 7,
            config_generation: 1,
            fib_generation: 1,
        };
        assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    }

    let (active_count, rows, cos_counts, truncated) = cache.active_flow_debug_entries(1);
    assert_eq!(active_count, 3);
    assert_eq!(rows.len(), 1, "debug rows obey the requested limit");
    assert!(truncated);
    assert_eq!(cos_counts.len(), 2);
    assert_eq!(cos_counts[0].ifindex, 6);
    assert_eq!(cos_counts[0].queue_id, 4);
    assert_eq!(cos_counts[0].active_flow_count, 2);
    assert_eq!(cos_counts[1].ifindex, 6);
    assert_eq!(cos_counts[1].queue_id, 5);
    assert_eq!(cos_counts[1].active_flow_count, 1);
}

// #13077 test helper: stamp the served queue exactly as the hit path does —
// through the mutable entry borrow the lookup hands out.
fn stamp_served_queue(
    cache: &mut FlowCache,
    key: &crate::session::SessionKey,
    queue_id: Option<u8>,
) {
    let set = FlowCache::set_index(key, 7);
    let base = set * FLOW_CACHE_WAYS;
    for way in 0..FLOW_CACHE_WAYS {
        if let Some(entry) = &mut cache.entries[base + way] {
            if entry.key == *key {
                entry.descriptor.last_queue_id = queue_id;
                return;
            }
        }
    }
    panic!("entry not found for served-queue stamp");
}

// #13077: a BA-cached flow's seed selection freezes the SYN-time queue, but
// its data packets are BA-reclassified and served on another queue. The
// debug scan must attribute the flow (counts + row) to the last SERVED
// queue stamped by `record_served_queue_id`, not the seed. Reverting the
// served stamp/scan fallback makes both assertions below report queue 0.
#[test]
fn active_flow_debug_entries_use_last_served_queue_after_ba_reclassify() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let key = make_key();
    let mut entry = make_entry(key.clone(), stamp, 0);
    // Seed: SYN at DSCP 0 -> queue 0, BA-reclassifiable.
    entry.descriptor.tx_selection.queue_id = Some(0);
    entry.descriptor.tx_selection.ba_reclassify = true;
    cache.insert(entry);
    cache.tick_advance_epoch();
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    // Data packet BA-reclassified to queue 3 and served there: the hit
    // path stamps the served queue through the entry borrow it holds.
    stamp_served_queue(&mut cache, &key, Some(3));

    let (active_count, rows, cos_counts, truncated) = cache.active_flow_debug_entries(8);
    assert_eq!(active_count, 1);
    assert!(!truncated);
    assert_eq!(cos_counts.len(), 1);
    assert_eq!(cos_counts[0].ifindex, 6);
    assert_eq!(cos_counts[0].queue_id, 3);
    assert_eq!(cos_counts[0].active_flow_count, 1);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].cos_queue_id, Some(3));

    // A later packet reclassifies back to queue 1: attribution follows the
    // latest served queue, never the seed.
    stamp_served_queue(&mut cache, &key, Some(1));
    let (_, rows, cos_counts, _) = cache.active_flow_debug_entries(8);
    assert_eq!(cos_counts.len(), 1);
    assert_eq!(cos_counts[0].queue_id, 1);
    assert_eq!(rows[0].cos_queue_id, Some(1));
}

// #13077: `FlowCache::insert` seeds the served stamp from the seed
// selection, so a never-hit entry reports its seed queue; entries with no
// CoS queue (`queue_id: None`) stay unattributed rather than inventing one.
#[test]
fn active_flow_debug_entries_seed_stamp_and_queueless_entries() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };

    let key = make_key();
    let mut entry = make_entry(key.clone(), stamp, 0);
    entry.descriptor.tx_selection.queue_id = Some(2);
    cache.insert(entry);
    cache.tick_advance_epoch();
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());

    let mut keyless = make_key();
    keyless.src_port = 45679;
    // tx_selection.queue_id stays None.
    cache.insert(make_entry(keyless.clone(), stamp, 0));
    cache.tick_advance_epoch();
    assert!(cache.lookup(&keyless, lookup, 0, &rg_epochs).is_some());

    let (active_count, rows, cos_counts, _) = cache.active_flow_debug_entries(8);
    assert_eq!(active_count, 2);
    assert_eq!(cos_counts.len(), 1);
    assert_eq!(cos_counts[0].queue_id, 2, "insert seeded the seed queue");
    assert_eq!(cos_counts[0].active_flow_count, 1);
    let seeded = rows
        .iter()
        .find(|row| row.session_key.src_port == 45678)
        .unwrap();
    assert_eq!(seeded.cos_queue_id, Some(2));
    let unattributed = rows
        .iter()
        .find(|row| row.session_key.src_port == 45679)
        .unwrap();
    assert_eq!(unattributed.cos_queue_id, None);
}

#[test]
fn count_active_flows_ages_out_after_window() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let key = make_key();
    cache.insert(make_entry(key.clone(), stamp, 0));
    cache.tick_advance_epoch();
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    assert_eq!(cache.count_active_flows(), 1);
    // Advance 10 epochs → outside window → entry no longer active.
    for _ in 0..10 {
        cache.tick_advance_epoch();
    }
    assert_eq!(cache.count_active_flows(), 0);
    // One more lookup re-stamps and reactivates.
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    assert_eq!(cache.count_active_flows(), 1);
}

#[test]
fn count_active_flows_handles_epoch_wraparound() {
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let key = make_key();
    cache.insert(make_entry(key.clone(), stamp, 0));
    // Force current_epoch near u16::MAX so the next advance wraps.
    // tick_advance_epoch skips 0 (sentinel), so the sequence near the
    // top is: MAX-1 → MAX → 1 → 2 (not 0).
    cache.current_epoch = u16::MAX - 1;
    cache.tick_advance_epoch(); // u16::MAX
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    // Now wrap: u16::MAX → wrapping_add(1) = 0, skipped → 1 → 2.
    cache.tick_advance_epoch(); // skips 0, becomes 1
    cache.tick_advance_epoch(); // 2
    // last_used_epoch was u16::MAX; current is 2; wrapping_sub
    // gives 2 - u16::MAX wrapping = 3. Within 10-epoch window → active.
    assert_eq!(cache.count_active_flows(), 1);
}

#[test]
fn tick_advance_epoch_skips_zero_sentinel() {
    // Verify that tick_advance_epoch never produces epoch == 0, which
    // is the "never touched" sentinel used by count_active_flows.
    let mut cache = FlowCache::new();
    cache.current_epoch = u16::MAX;
    cache.tick_advance_epoch(); // would be 0 without the skip
    assert_ne!(
        cache.current_epoch, 0,
        "epoch 0 is reserved sentinel and must never be produced by tick_advance_epoch"
    );
    assert_eq!(cache.current_epoch, 1);
}

#[test]
fn count_active_flows_entry_at_epoch_max_not_confused_with_sentinel() {
    // An entry stamped at u16::MAX (valid epoch) must be counted as
    // active immediately after wraparound to epoch 1 (age = 2 epochs,
    // within the 10-epoch window). It must NOT be confused with the
    // 0 sentinel.
    let rg_epochs = default_rg_epochs();
    let mut cache = FlowCache::new();
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 0,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let key = make_key();
    cache.insert(make_entry(key.clone(), stamp, 0));
    cache.current_epoch = u16::MAX;
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 1,
        fib_generation: 1,
    };
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    // stamp is u16::MAX, not 0 → survives the sentinel check
    cache.tick_advance_epoch(); // skips 0 → 1
    assert_eq!(
        cache.count_active_flows(),
        1,
        "entry at epoch MAX must be active after 1-tick advance"
    );
}

// ----------------------------------------------------------------
// (#1741) u16 epoch-wrap ghost resurrection — the production scan
// must sentinel-clear out-of-window stamps so dead entries can never
// re-enter the active window at the 65535-tick wrap. These four tests
// pin the bug shape found in the research round (deterministic repro:
// pre-fix, a dead entry resurrected for exactly ACTIVE_WINDOW_EPOCHS
// ticks per cycle, first at tick 65519).
// ----------------------------------------------------------------

fn issue_1741_stamp_and_lookup() -> (FlowCache, crate::session::SessionKey, FlowCacheLookup) {
    let cache = FlowCache::new();
    let key = make_key();
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 5,
        fib_generation: 3,
    };
    (cache, key, lookup)
}

fn issue_1741_stamp() -> FlowCacheStamp {
    FlowCacheStamp {
        config_generation: 5,
        fib_generation: 3,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    }
}

/// Single stamped entry, then idle across the full u16 wrap with the
/// production scan running every tick (as it does at the single
/// production call site). Pre-fix this resurrected 10 times starting
/// at tick 65519; post-fix the count must stay 0 forever.
#[test]
fn issue_1741_epoch_wrap_dead_entry_never_resurrects() {
    let rg_epochs = default_rg_epochs();
    let (mut cache, key, lookup) = issue_1741_stamp_and_lookup();
    cache.insert(make_entry(key.clone(), issue_1741_stamp(), 1));
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    // Flow dies; entry persists (no FIN/GC eviction of cache entries).
    let mut resurrections = 0u32;
    for tick in 0..70_000u32 {
        cache.tick_advance_epoch();
        let (active, _, _, _) = cache.active_flow_debug_entries(8);
        // The entry legitimately stays active for the remainder of the
        // window right after its last hit; only count post-window hits.
        if tick >= u32::from(ACTIVE_WINDOW_EPOCHS) && active != 0 {
            resurrections += 1;
        }
    }
    assert_eq!(
        resurrections, 0,
        "dead entry re-entered the active window across the u16 wrap"
    );
}

/// Production clean client-initiated close choreography (iperf3 shape):
/// data ACKs stamp; the FIN takes the slow path and re-INSERTS the
/// entry (sentinel-cleared); the final pure ACK fast-path hit re-stamps
/// nonzero. The closed flow must then never count again across the
/// wrap. Pre-fix: 10 resurrections per cycle.
#[test]
fn issue_1741_clean_close_choreography_never_ghosts() {
    let rg_epochs = default_rg_epochs();
    let (mut cache, key, lookup) = issue_1741_stamp_and_lookup();
    // Established: insert + data-ACK hits.
    cache.insert(make_entry(key.clone(), issue_1741_stamp(), 1));
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    cache.tick_advance_epoch();
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    // Client FIN: slow-path re-insert replaces the entry with the
    // last_used_epoch = 0 sentinel (dedup-on-insert path).
    cache.insert(make_entry(key.clone(), issue_1741_stamp(), 1));
    assert_eq!(
        cache.count_active_flows(),
        0,
        "FIN re-insert must sentinel-clear the stamp"
    );
    // Final client ACK (pure ACK, packet_eligible): fast-path hit
    // re-stamps nonzero.
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    assert_eq!(cache.count_active_flows(), 1, "final ACK re-stamps");
    // Fully closed; idle across the wrap with the production scan.
    let mut resurrections = 0u32;
    for tick in 0..70_000u32 {
        cache.tick_advance_epoch();
        let (active, _, _, _) = cache.active_flow_debug_entries(8);
        if tick >= u32::from(ACTIVE_WINDOW_EPOCHS) && active != 0 {
            resurrections += 1;
        }
    }
    assert_eq!(
        resurrections, 0,
        "clean-closed (FIN + final ACK) flow resurrected across the wrap"
    );
}

/// Window boundary: age ACTIVE_WINDOW_EPOCHS - 1 is counted and NOT
/// clamped; age ACTIVE_WINDOW_EPOCHS is uncounted AND sentinel-cleared
/// by the same scan.
#[test]
fn issue_1741_window_boundary_counts_age_9_clamps_age_10() {
    let rg_epochs = default_rg_epochs();
    let (mut cache, key, lookup) = issue_1741_stamp_and_lookup();
    cache.insert(make_entry(key.clone(), issue_1741_stamp(), 1));
    assert!(cache.lookup(&key, lookup, 0, &rg_epochs).is_some());
    let stamped_epoch = cache.current_epoch;
    // Advance to age = ACTIVE_WINDOW_EPOCHS - 1: still counted, stamp intact.
    for _ in 0..(ACTIVE_WINDOW_EPOCHS - 1) {
        cache.tick_advance_epoch();
        let (active, _, _, _) = cache.active_flow_debug_entries(8);
        assert_eq!(active, 1, "in-window entry must stay counted");
    }
    let stamp_after_window = cache
        .entries
        .iter()
        .flatten()
        .map(|entry| entry.last_used_epoch)
        .next()
        .expect("entry present");
    assert_eq!(
        stamp_after_window, stamped_epoch,
        "in-window stamp must not be clamped"
    );
    // One more tick: age = ACTIVE_WINDOW_EPOCHS -> uncounted + cleared.
    cache.tick_advance_epoch();
    let (active, _, _, _) = cache.active_flow_debug_entries(8);
    assert_eq!(active, 0, "age == window must be uncounted");
    let stamp_after_expiry = cache
        .entries
        .iter()
        .flatten()
        .map(|entry| entry.last_used_epoch)
        .next()
        .expect("entry still cached (clamp must not evict)");
    assert_eq!(
        stamp_after_expiry, 0,
        "expired stamp must be sentinel-cleared"
    );
}

/// A clamped entry is not evicted: a later fast-path hit re-stamps it,
/// it counts as active again, and its accumulated observed_bytes
/// telemetry is preserved across the clamp.
#[test]
fn issue_1741_clamped_entry_recoverable_by_hit() {
    let rg_epochs = default_rg_epochs();
    let (mut cache, key, lookup) = issue_1741_stamp_and_lookup();
    cache.insert(make_entry(key.clone(), issue_1741_stamp(), 1));
    assert!(
        cache
            .lookup_counted_without_ha(&key, lookup, 0, &rg_epochs, 1500)
            .is_some()
    );
    // Age out + clamp.
    for _ in 0..(ACTIVE_WINDOW_EPOCHS + 2) {
        cache.tick_advance_epoch();
        let _ = cache.active_flow_debug_entries(8);
    }
    let (active, _, _, _) = cache.active_flow_debug_entries(8);
    assert_eq!(active, 0);
    // Returning flow: hit re-stamps; counted again; bytes preserved.
    let hit = cache
        .lookup_counted_without_ha(&key, lookup, 0, &rg_epochs, 900)
        .expect("clamped entry must still be a cache hit");
    assert_eq!(
        hit.observed_bytes, 2400,
        "observed_bytes preserved across clamp"
    );
    let (active, rows, _, _) = cache.active_flow_debug_entries(8);
    assert_eq!(active, 1, "re-hit entry counts as active again");
    assert_eq!(rows.len(), 1);
}

// ----------------------------------------------------------------
// (z) #2363: admission gate is symmetric with the lookup gate.
//
// The flow-cache LOOKUP path is gated by `packet_eligible` (UDP, or
// established-TCP pure ACK). Before #2363 the INSERTION path was NOT:
// a TCP control segment (SYN/SYN-ACK/FIN/RST) that produced a
// ForwardCandidate decision would seed a cache entry, and a later pure
// ACK on the same 5-tuple would then take the cache fast path and skip
// the session lookup that observes/advances TCP closing state. The fix
// folds `Self::packet_eligible(meta)` into `should_cache` so admission
// and lookup share a single eligibility predicate.
//
// Fail-on-revert: removing the `packet_eligible` gate from
// `should_cache` makes the SYN/SYN-ACK/FIN+ACK/RST+ACK rows below flip
// to cacheable -> these asserts go red.
// ----------------------------------------------------------------

/// Build a v4 TCP meta carrying the given raw `tcp_flags`.
fn make_tcp_meta_flags(tcp_flags: u8) -> UserspaceDpMeta {
    UserspaceDpMeta {
        protocol: PROTO_TCP,
        addr_family: libc::AF_INET as u8,
        ingress_ifindex: 7,
        tcp_flags,
        ..Default::default()
    }
}

#[test]
fn should_cache_admits_only_packet_eligible_segments() {
    use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN};
    let decision = make_decision(ForwardingDisposition::ForwardCandidate);

    // (flags, label, expected_cacheable)
    let tcp_cases: [(u8, &str, bool); 6] = [
        (TCP_SYN, "SYN", false),
        (TCP_SYN | TCP_ACK, "SYN-ACK", false),
        (TCP_FIN | TCP_ACK, "FIN+ACK", false),
        (TCP_RST | TCP_ACK, "RST+ACK", false),
        (TCP_ACK, "ACK", true),
        (TCP_PSH | TCP_ACK, "PSH+ACK", true),
    ];
    for (flags, label, want) in tcp_cases {
        let meta = make_tcp_meta_flags(flags);
        assert_eq!(
            FlowCacheEntry::should_cache(meta, decision),
            want,
            "TCP {label} (flags={flags:#x}) should_cache mismatch (want cacheable={want})",
        );
        // packet_eligible is the SSOT the lookup path uses; assert the
        // two predicates agree for every TCP case.
        assert_eq!(
            FlowCacheEntry::packet_eligible(meta),
            want,
            "TCP {label}: packet_eligible must match should_cache admission",
        );
    }

    // UDP is always eligible regardless of the (ignored) tcp_flags byte.
    let udp = UserspaceDpMeta {
        protocol: PROTO_UDP,
        addr_family: libc::AF_INET as u8,
        ingress_ifindex: 7,
        tcp_flags: 0,
        ..Default::default()
    };
    assert!(
        FlowCacheEntry::should_cache(udp, decision),
        "UDP ForwardCandidate must remain cacheable (no over-gate)",
    );
}

#[test]
fn from_forward_decision_declines_tcp_control_segments() {
    use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN};
    // Control segments must NOT seed a cache entry; steady-state
    // ACK/PSH+ACK still build one. Fail-on-revert: dropping the
    // packet_eligible gate makes the first three rows return Some.
    let control: [(u8, &str); 4] = [
        (TCP_SYN, "SYN"),
        (TCP_SYN | TCP_ACK, "SYN-ACK"),
        (TCP_FIN | TCP_ACK, "FIN+ACK"),
        (TCP_RST | TCP_ACK, "RST+ACK"),
    ];
    for (flags, label) in control {
        let (flow, mut meta, validation, decision, forwarding, ha_state) =
            make_v4_round_trip_inputs();
        meta.tcp_flags = flags;
        let entry = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
        assert!(
            entry.is_none(),
            "TCP {label} control segment must not seed a flow-cache entry",
        );
    }

    // Steady-state data still caches (no over-gate on PSH+ACK).
    for (flags, label) in [(TCP_ACK, "ACK"), (TCP_PSH | TCP_ACK, "PSH+ACK")] {
        let (flow, mut meta, validation, decision, forwarding, ha_state) =
            make_v4_round_trip_inputs();
        meta.tcp_flags = flags;
        let entry = try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state);
        assert!(
            entry.is_some(),
            "established-TCP {label} must still be cacheable",
        );
    }
}

#[test]
fn flow_cache_not_populated_by_control_segment_via_insertion_site() {
    use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_RST};
    // Mirror the production insertion site (poll_descriptor/mod.rs ~2607):
    //   if let Some(entry) = from_forward_decision(..) { flow_cache.insert(entry) }
    // A FIN/RST slow-path packet must leave the worker-owned flow cache
    // untouched; a subsequent pure-ACK on the same 5-tuple must be the one
    // that seeds the entry. Fail-on-revert: without the packet_eligible
    // gate, the FIN/RST insert below populates the cache and the first
    // assert goes red.
    let lookup_for = |meta: UserspaceDpMeta, validation: ValidationState, key: &_| {
        let _ = key;
        FlowCacheLookup {
            ingress_ifindex: meta.ingress_ifindex as i32,
            logical_ingress_ifindex: meta.ingress_ifindex as i32,
            config_generation: validation.config_generation,
            fib_generation: validation.fib_generation,
        }
    };

    for control_flags in [TCP_FIN | TCP_ACK, TCP_RST | TCP_ACK] {
        let mut cache = FlowCache::new();
        let rg_epochs = default_rg_epochs();
        let (flow, mut meta, validation, decision, forwarding, ha_state) =
            make_v4_round_trip_inputs();
        let key = flow.forward_key.clone();
        let lookup = lookup_for(meta, validation, &key);

        // Control segment: production gate declines, nothing inserted.
        meta.tcp_flags = control_flags;
        if let Some(entry) =
            try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state)
        {
            cache.insert(entry);
        }
        assert!(
            cache.lookup(&key, lookup, 0, &rg_epochs).is_none(),
            "control segment (flags={control_flags:#x}) must not populate flow_cache",
        );

        // Follow-up pure ACK on the same tuple: now it caches.
        meta.tcp_flags = TCP_ACK;
        if let Some(entry) =
            try_build_entry(&flow, meta, validation, decision, &forwarding, &ha_state)
        {
            cache.insert(entry);
        }
        assert!(
            cache.lookup(&key, lookup, 0, &rg_epochs).is_some(),
            "established pure-ACK follow-up must seed the flow_cache entry",
        );
    }
}

// ---- #2364: seeded flow-cache set index ------------------------------

/// Build N distinct v4 5-tuples differing only in src_port. These are
/// trivially attacker-constructible (one source, one ephemeral range).
fn adversarial_keys(n: u16) -> Vec<crate::session::SessionKey> {
    (0..n)
        .map(|i| crate::session::SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
            src_port: 40000u16.wrapping_add(i),
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        })
        .collect()
}

/// Set distribution = the multiset of set indices for a key list under
/// a given seed. Equal vectors ⇒ identical mapping.
fn set_distribution(seed: u64, keys: &[crate::session::SessionKey]) -> Vec<usize> {
    keys.iter()
        .map(|k| FlowCache::set_index_seeded(seed, k, 7))
        .collect()
}

#[test]
fn set_index_is_stable_within_one_seed() {
    // Cache-consistency invariant: a given flow must map to the SAME
    // set every time within one process, or lookup/insert disagree
    // and the cache silently misses. Repeat many times under a fixed
    // seed and demand byte-identical results.
    let keys = adversarial_keys(64);
    let seed = 0x0123_4567_89AB_CDEF;
    let first = set_distribution(seed, &keys);
    for _ in 0..256 {
        assert_eq!(
            first,
            set_distribution(seed, &keys),
            "set_index must be stable for a fixed seed (cache consistency)"
        );
    }
}

#[test]
fn set_index_distribution_depends_on_seed() {
    // Hardening invariant: the set mapping is NOT an externally
    // probeable pure function of the 5-tuple. Two different process
    // seeds must produce a DIFFERENT set distribution for the SAME
    // attacker key set — so an offline attacker cannot precompute a
    // colliding key set. (With the unseeded `FxHasher::default()` the
    // distribution is seed-independent and this assertion fails —
    // fail-on-revert.)
    let keys = adversarial_keys(128);
    let ref_seed = 0xA5A5_0000_C3C3_FFFFu64;
    let reference = set_distribution(ref_seed, &keys);

    // Scan seeds for a divergence. Under a uniform hash the chance
    // that an entire 128-element distribution matches the reference by
    // accident is ~ (1/1024)^? — vanishingly small per seed; one
    // differing seed is essentially guaranteed immediately. Bound the
    // loop so a TRULY seed-independent hash (the reverted state) makes
    // this test FAIL rather than hang.
    let mut diverged = false;
    for seed in 1u64..4096u64 {
        if seed == ref_seed {
            continue;
        }
        if set_distribution(seed, &keys) != reference {
            diverged = true;
            break;
        }
    }
    assert!(
        diverged,
        "flow-cache set distribution did not change across {} seeds — \
             set_index is seed-independent (unseeded FxHash regression, #2364)",
        4095
    );
}

#[test]
fn set_index_seed_reshuffles_collision_set() {
    // Concrete attack framing: take the keys that all land in ONE set
    // under seed A, then show that under seed B they no longer all
    // share a set. Proves the per-boot reseed defeats a precomputed
    // single-set flood. Use a large enough key pool that some set is
    // guaranteed to hold >=2 keys (4096 keys into 1024 sets ⇒ mean 4
    // per set, max well above 2 under any reasonable hash).
    let keys = adversarial_keys(4096);
    let seed_a = 0xDEAD_BEEF_CAFE_BABEu64;
    // Find the most-populated set under seed A.
    let mut counts: std::collections::BTreeMap<usize, Vec<crate::session::SessionKey>> =
        std::collections::BTreeMap::new();
    for k in &keys {
        counts
            .entry(FlowCache::set_index_seeded(seed_a, k, 7))
            .or_default()
            .push(k.clone());
    }
    let (_, hot_set_keys) = counts
        .into_iter()
        .max_by_key(|(_, v)| v.len())
        .expect("at least one set");
    assert!(
        hot_set_keys.len() >= 2,
        "test precondition: need >=2 keys colliding in one set under seed A"
    );
    // Under a different seed, those same keys must NOT all collide in
    // a single set (otherwise the reseed bought nothing).
    let seed_b = seed_a ^ 0xFFFF_FFFF_FFFF_FFFF;
    let distinct_under_b: std::collections::BTreeSet<usize> = hot_set_keys
        .iter()
        .map(|k| FlowCache::set_index_seeded(seed_b, k, 7))
        .collect();
    assert!(
        distinct_under_b.len() > 1,
        "keys colliding in one set under seed A still all collide under seed B — \
             reseed did not break the precomputed flood (#2364)"
    );
}

// ---- #12603: v6 s3-clique must not be an all-seed single-set clique ------

/// #12603 adversarial family: v6 keys identical except the top 16 bits
/// (segment 3, `s3`) of the source address. These collide in one set under
/// seed-additive FxHasher for every seed; keyed nonlinear hashing disperses.
fn v6_s3_clique(n: u16) -> Vec<crate::session::SessionKey> {
    use std::net::Ipv6Addr;
    (0..n)
        .map(|i| crate::session::SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, i, 0, 0, 0, 1)),
            dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 2, 0, 0, 0, 2)),
            src_port: 40000,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        })
        .collect()
}

#[test]
fn set_index_v6_s3_clique_disperses_for_every_pinned_seed_12603() {
    let keys = v6_s3_clique(256);
    for seed in [
        0x0123_4567_89AB_CDEFu64,
        0xA5A5_0000_C3C3_FFFF,
        0xDEAD_BEEF_CAFE_BABE,
        1,
        42,
        u64::MAX,
    ] {
        let distinct: std::collections::BTreeSet<usize> = keys
            .iter()
            .map(|k| FlowCache::set_index_seeded(seed, k, 7))
            .collect();
        assert!(
            distinct.len() > 64,
            "#12603: v6 s3-clique collapsed to {} distinct sets under seed {seed:#x}",
            distinct.len()
        );
    }
}

// ── #3048/#5147: cached dst_mac eviction on the flow's OWN neighbor ────
// End-to-end at the flow-cache layer: a descriptor is stamped with the
// per-shard MAC-change epoch of its OWN next-hop neighbor at insert. The
// worker fast path keeps the entry while that shard's epoch is unchanged
// (same-MAC refresh) and evicts it once the neighbor table records a
// genuine MAC change to THIS neighbor. This is the #5147 over-eviction
// guard IN REVERSE — it proves the targeted scheme still evicts on a real
// change to the flow's own neighbor (preserving #3048). Reverting the
// `bump_shard_epoch` in ShardedNeighborMap::insert_if_changed leaves the
// shard epoch at 0 after the change → neighbor_mac_epoch_stale() returns
// false → the stale dst_mac persists → this test goes RED.
#[test]
fn cached_descriptor_evicted_only_on_neighbor_mac_change() {
    use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
    use crate::afxdp::types::NeighborEntry;
    use std::net::Ipv4Addr;

    let neighbors = ShardedNeighborMap::new();
    let nh = (6i32, IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1)));
    // Resolve the gateway with its initial MAC (first insert — no bump).
    neighbors.insert_if_changed(
        nh,
        NeighborEntry {
            mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        },
    );

    // Build a cached forwarding descriptor and stamp it against the flow's
    // OWN next-hop shard exactly as poll_descriptor / from_forward_decision
    // do at insert time (shard of `nh`, that shard's current epoch).
    let stamp = FlowCacheStamp {
        config_generation: 5,
        fib_generation: 3,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let mut entry = make_entry(make_key(), stamp, 1);
    entry.neighbor_shard = ShardedNeighborMap::shard_index(&nh) as u16;
    entry.neighbor_mac_epoch = neighbors.mac_change_epoch_for(&nh);

    // Steady state: a same-MAC ARP/NDP refresh must NOT evict the entry.
    neighbors.insert_if_changed(
        nh,
        NeighborEntry {
            mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        },
    );
    assert!(
        !entry.neighbor_mac_epoch_stale(&neighbors),
        "same-MAC refresh must not evict the cached descriptor (#3048)"
    );

    // Gateway VRRP failover: the flow's OWN neighbor MAC changes. The cached
    // dst_mac is now stale and the entry MUST be evicted so the next packet
    // re-resolves the current MAC (#3048 preserved under the #5147 scheme).
    neighbors.insert_if_changed(
        nh,
        NeighborEntry {
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
        },
    );
    assert!(
        entry.neighbor_mac_epoch_stale(&neighbors),
        "a MAC change to the flow's own neighbor must evict its stale dst_mac (#3048)"
    );
}

// ── #5147: TARGETED invalidation — an unrelated neighbor's MAC change ──
// must NOT evict a cached flow using a different neighbor. This is the
// primary fail-on-revert guard for the map-wide-thrash / DoS fix: under
// the old single global epoch BOTH flows stamped and compared the ONE
// counter, so changing neighbor A's MAC advanced it and evicted F_b too —
// the `!f_b...` assertion below would go RED. With per-shard epochs, A's
// change bumps only A's shard, leaving F_b (a different shard) a cache
// hit. It exercises the REAL primitives (ShardedNeighborMap per-shard
// bump + shard_index stamping + neighbor_mac_epoch_stale).
#[test]
fn unrelated_neighbor_mac_change_does_not_evict_cached_flow() {
    use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
    use crate::afxdp::types::NeighborEntry;
    use std::net::Ipv4Addr;

    let neighbors = ShardedNeighborMap::new();

    // Two neighbors A and B guaranteed to live in DIFFERENT shards, so a
    // change to one cannot touch the other's shard epoch.
    let (na, nb) = {
        let a = (6i32, IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1)));
        let base_shard = ShardedNeighborMap::shard_index(&a);
        let mut b = None;
        for octet in 2..=254u8 {
            let cand = (6i32, IpAddr::V4(Ipv4Addr::new(172, 16, 50, octet)));
            if ShardedNeighborMap::shard_index(&cand) != base_shard {
                b = Some(cand);
                break;
            }
        }
        (a, b.expect("distinct-shard neighbor B exists"))
    };
    neighbors.insert_if_changed(
        na,
        NeighborEntry {
            mac: [0xaa, 0, 0, 0, 0, 0x01],
        },
    );
    neighbors.insert_if_changed(
        nb,
        NeighborEntry {
            mac: [0xbb, 0, 0, 0, 0, 0x02],
        },
    );

    let stamp = FlowCacheStamp {
        config_generation: 5,
        fib_generation: 3,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    // F_a depends on neighbor A; F_b on neighbor B.
    let mut f_a = make_entry(make_key(), stamp, 1);
    f_a.neighbor_shard = ShardedNeighborMap::shard_index(&na) as u16;
    f_a.neighbor_mac_epoch = neighbors.mac_change_epoch_for(&na);
    let mut f_b = make_entry(make_key(), stamp, 1);
    f_b.neighbor_shard = ShardedNeighborMap::shard_index(&nb) as u16;
    f_b.neighbor_mac_epoch = neighbors.mac_change_epoch_for(&nb);

    // Neighbor A's MAC flaps (an on-link sender alternating one IP's MAC).
    neighbors.insert_if_changed(
        na,
        NeighborEntry {
            mac: [0xaa, 0, 0, 0, 0, 0x99],
        },
    );

    // F_a (uses A) is invalidated → re-resolves.
    assert!(
        f_a.neighbor_mac_epoch_stale(&neighbors),
        "a MAC change to A must evict a flow that uses A (#3048)"
    );
    // F_b (uses B) is STILL a cache hit — NOT evicted. RED under the old
    // global epoch (the map-wide-thrash defect).
    assert!(
        !f_b.neighbor_mac_epoch_stale(&neighbors),
        "a MAC change to an UNRELATED neighbor A must NOT evict a flow that \
         uses neighbor B (#5147 targeted invalidation)"
    );
}

// ── #3918: resolve→stamp TOCTOU (re-opens the #3048 stale-MAC blackhole) ──
// poll_descriptor resolves the next-hop neighbor MAC, then builds + stamps a
// flow-cache entry with the neighbor mac_change_epoch. The stamp MUST use the
// epoch SNAPSHOTTED BEFORE the resolve — not a fresh read at stamp time. If a
// VRRP gateway failover REPLACES the gateway MAC in the window between the
// resolve (which read the OLD MAC) and the stamp, a post-resolve read captures
// the NEW epoch and stamps it onto the cached OLD dst_mac: the entry's epoch
// then EQUALS the live epoch, so `neighbor_mac_epoch_stale` returns false, the
// stale dst_mac is served on every fast-path hit, and traffic blackholes to
// the dead gateway until the entry ages out.
//
// The fix threads the pre-resolve snapshot into `from_forward_decision`
// (`neighbor_mac_epoch` value param) so the constructor cannot re-read the live
// epoch. This test models the interleaved failover with the real primitives
// (ShardedNeighborMap.insert_if_changed's genuine mac_change_epoch bump +
// FlowCacheEntry.neighbor_mac_epoch_stale) and asserts the pre-resolve stamp is
// correctly treated stale. RED-ON-REVERT: reverting the fix (dropping the param
// + re-reading mac_change_epoch() at stamp time, i.e. AFTER the failover bump
// modeled here) makes the stamped epoch equal the live epoch -> not stale ->
// the blackhole; the explicit post-resolve-read contrast below encodes exactly
// that failing state.
#[test]
fn flow_cache_stamps_pre_resolve_epoch_survives_interleaved_gateway_failover() {
    use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
    use crate::afxdp::types::NeighborEntry;

    let neighbors = ShardedNeighborMap::new();
    // The next-hop MUST match the round-trip decision's resolved next-hop
    // (`egress_ifindex=6`, `next_hop=10.0.1.1`) so `from_forward_decision`
    // stamps THIS neighbor's shard and the failover below bumps that same
    // shard.
    let nh = (6i32, IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)));
    // Gateway resolved with its pre-failover MAC (first insert — no bump).
    neighbors.insert_if_changed(
        nh,
        NeighborEntry {
            mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        },
    );

    // poll_descriptor snapshots EVERY shard's epoch BEFORE resolving the
    // neighbor MAC (the resolved shard is not yet known).
    let pre_resolve_snapshot = neighbors.snapshot_shard_epochs();

    // ── Interleaved VRRP gateway failover ──
    // A kernel ARP/NDP update REPLACES the gateway MAC AFTER the resolve read
    // the old MAC but BEFORE the flow-cache entry is stamped. This advances the
    // neighbor's shard epoch past the pre-resolve snapshot.
    neighbors.insert_if_changed(
        nh,
        NeighborEntry {
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
        },
    );
    assert_ne!(
        pre_resolve_snapshot.epoch_for(&nh),
        neighbors.mac_change_epoch_for(&nh),
        "the interleaved failover must advance the neighbor's shard epoch past \
         the pre-resolve snapshot (otherwise the test proves nothing)"
    );

    // Build + stamp the flow-cache entry exactly as poll_descriptor does after
    // the resolve: it stamps the resolved shard's PRE-RESOLVE snapshot value
    // (`neighbor_mac_epoch` param), NOT a fresh post-resolve read.
    let (flow, meta, validation, decision, forwarding, ha_state) = make_v4_round_trip_inputs();
    let rg_epochs = default_rg_epochs();
    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(3),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        pre_resolve_snapshot.epoch_for(&nh), // #3918: pre-resolve shard value
    )
    .expect("v4 round-trip decision is cacheable");

    // On the NEXT fast-path hit the entry's stamped (pre-failover) shard epoch
    // != the current live shard epoch -> treated STALE -> evicted + re-resolved
    // to the new MAC. This is the fix.
    assert!(
        entry.neighbor_mac_epoch_stale(&neighbors),
        "an entry stamped with the pre-resolve shard epoch must be stale after an \
         interleaved gateway-MAC failover so the stale dst_mac is re-resolved (#3918)"
    );

    // Contrast: the pre-#3918 behavior read the epoch AFTER the resolve (i.e.
    // after the failover bump modeled above). That post-resolve shard value
    // EQUALS the current live shard epoch, so the stale entry looks FRESH and is
    // never evicted — the blackhole. Encoding it here makes the revert's failure
    // mode explicit and guards against a regression that re-reads at stamp time.
    let post_resolve_snapshot = neighbors.snapshot_shard_epochs();
    let buggy_entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(3),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        post_resolve_snapshot.epoch_for(&nh),
    )
    .expect("v4 round-trip decision is cacheable");
    assert!(
        !buggy_entry.neighbor_mac_epoch_stale(&neighbors),
        "a POST-resolve stamp (the pre-#3918 bug) looks fresh after failover — \
         this is the stale-MAC blackhole the fix closes (#3918)"
    );
}

// #3918 companion: the normal (no-interleave) resolve must still cache and
// serve. A pre-resolve epoch snapshot taken with no intervening MAC change
// equals the live epoch on the next hit, so the entry is NOT evicted — the fix
// must not spuriously flush steady-state flows.
#[test]
fn flow_cache_normal_resolve_caches_and_serves_neighbor_mac() {
    use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
    use crate::afxdp::types::NeighborEntry;

    let neighbors = ShardedNeighborMap::new();
    // Match the round-trip decision's resolved next-hop (egress_ifindex=6,
    // next_hop=10.0.1.1) so the stamped shard matches the mutated neighbor.
    let nh = (6i32, IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)));
    neighbors.insert_if_changed(
        nh,
        NeighborEntry {
            mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        },
    );

    // Snapshot pre-resolve; NO failover interleaves.
    let pre_resolve_snapshot = neighbors.snapshot_shard_epochs();

    let (flow, meta, validation, decision, forwarding, ha_state) = make_v4_round_trip_inputs();
    let rg_epochs = default_rg_epochs();
    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(3),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        pre_resolve_snapshot.epoch_for(&nh),
    )
    .expect("v4 round-trip decision is cacheable");

    // A same-MAC refresh does not advance the shard epoch, so the entry stays
    // fresh.
    neighbors.insert_if_changed(
        nh,
        NeighborEntry {
            mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        },
    );
    assert!(
        !entry.neighbor_mac_epoch_stale(&neighbors),
        "a normal resolve with no interleaved MAC change must serve the cached \
         entry, not spuriously evict it (#3918)"
    );
}

// ── #5147 review MAJOR: TUNNEL-egress flows must key the MAC-change shard on
// the OUTER neighbor ifindex, not the logical tunnel egress_ifindex ──
// A GRE/WireGuard flow resolves its dst_mac from the OUTER transport neighbor,
// which the kernel keys (and `insert_if_changed` bumps) under
// `(outer.egress_ifindex, outer_next_hop)`. But the flow-cache entry stamps a
// `neighbor_shard`; if it derives that shard from the LOGICAL tunnel
// `egress_ifindex` (gr-/wg-, != the outer ifindex), the stamped shard never
// advances on the outer gateway's MAC change -> `neighbor_mac_epoch_stale`
// stays false forever -> the cached descriptor serves the dead gateway MAC
// until idle timeout (a #3048 stale-MAC blackhole reintroduced for tunnels by
// the naive per-shard #5147 change). The fix keys the shard on
// `outer_neighbor_ifindex(.., None, ..)`, which returns the outer ifindex for a
// tunnel and `egress_ifindex` for a direct resolution.
//
// RED-ON-REVERT: this test pins the flow_cache `neighbor_shard` STAMP site
// (it sets the resolve-time `neighbor_mac_epoch = 0` directly, so it does not
// exercise the poll_descriptor pre-resolve epoch-snapshot site). Reverting the
// flow_cache stamp to `decision.resolution.egress_ifindex` makes
// `entry.neighbor_shard` the LOGICAL (362) shard, so (1) the structural assert
// fails (shard != outer shard) and (2) the behavioral assert fails (a bump on
// the OUTER shard leaves the logical shard's epoch untouched -> not stale -> no
// eviction). The poll_descriptor epoch-snapshot site is keyed identically by
// construction (the same `outer_neighbor_ifindex(.., None, ..)` call on the
// same `&decision.resolution`); an independent fail-on-revert test for that
// second site is a follow-up (#5147 review nit).
#[test]
fn tunnel_flow_cache_keys_mac_change_shard_on_outer_neighbor_not_logical_ifindex() {
    use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
    use crate::afxdp::types::NeighborEntry;

    // GRE state: tunnel endpoint 1 -> logical ifindex 362 (gr-0-0-0), outer
    // transport egress ifindex 12 (reth0.80 VLAN subif). See
    // forwarding/tests.rs resolve_tunnel_outer_returns_outer_l3_egress.
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(
        &crate::afxdp::test_fixtures::native_gre_snapshot(true),
    );

    // A cacheable v4 forward decision, retargeted as a TUNNEL egress: keep its
    // resolved next-hop + neighbor_mac + ForwardCandidate disposition, but mark
    // it tunnel endpoint 1 with the LOGICAL egress ifindex (362) — exactly what
    // resolve_tunnel_forwarding_resolution produces.
    let (flow, meta, validation, mut decision, _direct_forwarding, ha_state) =
        make_v4_round_trip_inputs();
    decision.resolution.tunnel_endpoint_id = 1;
    decision.resolution.egress_ifindex = 362;
    let nh = decision
        .resolution
        .next_hop
        .expect("a cacheable forward decision carries a resolved next-hop");

    // The neighbor's ACTUAL key ifindex is the OUTER transport ifindex (12),
    // NOT the logical tunnel egress (362).
    let outer_if =
        crate::afxdp::forwarding::outer_neighbor_ifindex(&forwarding, None, &decision.resolution);
    assert_eq!(
        outer_if, 12,
        "outer_neighbor_ifindex must resolve tunnel endpoint 1 to its OUTER \
         transport ifindex (12), not the logical tunnel egress (362)"
    );
    let outer_shard = ShardedNeighborMap::shard_index(&(outer_if, nh)) as u16;
    let logical_shard = ShardedNeighborMap::shard_index(&(362, nh)) as u16;
    assert_ne!(
        outer_shard, logical_shard,
        "test precondition: the outer (12) and logical (362) ifindexes must hash \
         to DIFFERENT shards for this next-hop, else the test cannot distinguish \
         the bug from the fix"
    );

    let rg_epochs = default_rg_epochs();
    // Stamp the pre-resolve epoch as 0 (a fresh map's baseline); the entry
    // derives its neighbor_shard internally via outer_neighbor_ifindex.
    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(3),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        0, // #3918 pre-resolve shard epoch (outer shard baseline == 0)
    )
    .expect("a tunnel ForwardCandidate decision is cacheable");

    // STRUCTURAL: the entry stamps the OUTER neighbor's shard, not the logical.
    assert_eq!(
        entry.neighbor_shard, outer_shard,
        "a tunnel flow must stamp the OUTER neighbor's shard (ifindex {outer_if}); \
         stamping the logical tunnel egress ifindex (362) means the flow never \
         evicts on the outer gateway's MAC change (#5147 review MAJOR / #3048)"
    );
    assert_ne!(
        entry.neighbor_shard, logical_shard,
        "the stamped shard must NOT be the logical tunnel egress shard"
    );

    // BEHAVIORAL: a MAC change on the OUTER neighbor evicts the tunnel flow.
    let neighbors = ShardedNeighborMap::new();
    assert!(
        !entry.neighbor_mac_epoch_stale(&neighbors),
        "a freshly-stamped entry (epoch 0) is not stale against a fresh map"
    );
    // First insert = no bump; a REPLACE with a different MAC bumps the OUTER
    // neighbor's shard (the gateway VRRP-failover event).
    neighbors.insert_if_changed(
        (outer_if, nh),
        NeighborEntry {
            mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        },
    );
    neighbors.insert_if_changed(
        (outer_if, nh),
        NeighborEntry {
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x99],
        },
    );
    assert!(
        entry.neighbor_mac_epoch_stale(&neighbors),
        "the tunnel flow MUST be evicted after its OUTER gateway's MAC change — \
         keying the shard on the logical egress ifindex leaves the logical shard's \
         epoch untouched by the outer bump, so the stale dst_mac would be served \
         forever (#5147 review MAJOR)"
    );
}

#[test]
fn expired_scheduler_lease_evicts_scheduled_deny_cache_entries() {
    let mut zones = rustc_hash::FxHashMap::default();
    zones.insert("trust".to_string(), TEST_TRUST_ZONE_ID);
    zones.insert("untrust".to_string(), TEST_UNTRUST_ZONE_ID);
    let policy = crate::policy::parse_policy_state(
        "deny",
        &[crate::PolicyRuleSnapshot {
            name: "scheduled-allow".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            scheduler_name: "workhours".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: "permit".to_string(),
            ..Default::default()
        }],
        &zones,
    );
    assert!(policy.scheduler_lease.apply(1, 100));
    let scheduler_expired =
        policy.scheduler_rules_expired_at(100 + crate::policy::SCHEDULER_HEARTBEAT_LEASE_NS + 1);
    assert!(scheduler_expired);

    let rg_epochs = default_rg_epochs();
    let stamp = FlowCacheStamp {
        config_generation: 5,
        fib_generation: 3,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let scheduled_key = make_key();
    let mut scheduled_entry = make_entry(scheduled_key.clone(), stamp, 1);
    scheduled_entry.decision = make_decision(ForwardingDisposition::PolicyDenied);
    scheduled_entry.policy_deny = Some(CachedPolicyDeny {
        action: crate::policy::PolicyAction::Deny,
        policy_id: 1,
        application_id: 0,
        reply_allowed: true,
    });
    scheduled_entry.deny_expires_at_secs = 200;
    scheduled_entry.metadata.policy_counter_idx = 1;
    let mut default_key = scheduled_key.clone();
    default_key.src_port += 1;
    let default_entry = make_entry(default_key.clone(), stamp, 1);
    let mut cache = FlowCache::new();
    cache.insert(scheduled_entry);
    cache.insert(default_entry);
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 5,
        fib_generation: 3,
    };

    assert!(
        cache
            .lookup_counted_with_scheduler_expiry(
                &scheduled_key,
                lookup,
                0,
                &rg_epochs,
                64,
                &policy,
                scheduler_expired,
                &std::collections::BTreeMap::new(),
                &ForwardingState::default(),
            )
            .is_none(),
        "a cache hit admitted by a scheduled rule must miss after lease expiry"
    );
    assert!(
        cache
            .lookup_counted_with_scheduler_expiry(
                &default_key,
                lookup,
                0,
                &rg_epochs,
                64,
                &policy,
                scheduler_expired,
                &std::collections::BTreeMap::new(),
                &ForwardingState::default(),
            )
            .is_some(),
        "expiry must not evict a flow not admitted by a scheduler-bound rule"
    );
}

/// #18560 (triple-review fold): a HELD (compare-only) lookup must be a pure
/// comparison. It carries the HELD view's policy, whose scheduler lease may
/// already be expired while the CURRENT view's is not. The phase-transition
/// flush in `lookup_counted_with_scheduler_expiry` walks the whole cache
/// BEFORE the generation guard, so running it on a held lookup would evict
/// entries the CURRENT view seeded (here: an unrelated current flow, below a
/// newly-eligible scheduled DENY under the held view's expired lease).
/// RED pre-fix: the held lookup flushes `current_key`'s entry.
#[test]
fn held_lookup_suppresses_scheduler_phase_flush_18560() {
    let mut zones = rustc_hash::FxHashMap::default();
    zones.insert("trust".to_string(), TEST_TRUST_ZONE_ID);
    zones.insert("untrust".to_string(), TEST_UNTRUST_ZONE_ID);
    // The HELD view's policy: a scheduled DENY exists and its lease is expired.
    let held_policy = crate::policy::parse_policy_state(
        "deny",
        &[crate::PolicyRuleSnapshot {
            name: "scheduled-deny".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            scheduler_name: "workhours".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: "deny".to_string(),
            policy_id: 1,
            ..Default::default()
        }],
        &zones,
    );
    assert!(held_policy.has_scheduled_deny_or_reject());
    assert!(held_policy.scheduler_lease.apply(1, 100));
    let held_expired =
        held_policy.scheduler_rules_expired_at(100 + crate::policy::SCHEDULER_HEARTBEAT_LEASE_NS + 1);
    assert!(held_expired, "the held view's scheduler lease is expired");
    // The CURRENT view's policy: the same publish without the scheduled rule
    // (unscheduled), so a current-phase lookup does not flush.
    let current_policy = crate::policy::parse_policy_state(
        "deny",
        &[crate::PolicyRuleSnapshot {
            name: "plain-permit".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            action: "permit".to_string(),
            policy_id: 2,
            ..Default::default()
        }],
        &zones,
    );
    assert!(!current_policy.has_scheduled_deny_or_reject());
    assert!(!current_policy.scheduler_rules_expired_at(100));

    let rg_epochs = default_rg_epochs();
    let stamp = FlowCacheStamp {
        config_generation: 8,
        fib_generation: 9,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let current_key = make_key();
    let current_entry = make_entry(current_key.clone(), stamp, 1);
    let mut cache = FlowCache::new();
    cache.insert(current_entry);
    // Premise: the current view's own lookup hits the unrelated current entry.
    let current_lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 8,
        fib_generation: 9,
    };
    assert!(
        cache
            .lookup_counted_with_scheduler_expiry(
                &current_key,
                current_lookup,
                0,
                &rg_epochs,
                64,
                &current_policy,
                false,
                &std::collections::BTreeMap::new(),
                &ForwardingState::default(),
            )
            .is_some(),
        "premise: the current entry hits under the current view"
    );
    let evictions_before = cache.evictions;
    // A held (compare-only) lookup for a DIFFERENT key, carrying the held
    // view's expired-scheduler policy snapshot, as flow_cache_hit.rs does.
    let held_key = {
        let mut k = current_key.clone();
        k.src_port += 7;
        k
    };
    let held_lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 7,
        fib_generation: 9,
    };
    cache.held_compare_only = true;
    assert!(
        cache
            .lookup_counted_with_scheduler_expiry(
                &held_key,
                held_lookup,
                0,
                &rg_epochs,
                64,
                &held_policy,
                held_expired,
                &std::collections::BTreeMap::new(),
                &ForwardingState::default(),
            )
            .is_none(),
        "a held lookup for an absent key misses"
    );
    assert!(
        !cache.scheduler_expired,
        "a held lookup must not update the cache's current scheduler phase"
    );
    cache.held_compare_only = false;
    assert_eq!(
        cache.evictions, evictions_before,
        "a held compare-only lookup must not run the scheduler phase flush"
    );
    assert_eq!(
        cache.evictions_for(FlowCacheEvictionArm::SchedulerPhaseFlush),
        0,
        "no entry may be attributed to a phase flush caused by a held lookup"
    );
    assert!(
        cache
            .lookup_counted_with_scheduler_expiry(
                &current_key,
                current_lookup,
                0,
                &rg_epochs,
                64,
                &current_policy,
                false,
                &std::collections::BTreeMap::new(),
                &ForwardingState::default(),
            )
            .is_some(),
        "the unrelated CURRENT entry must survive the held lookup"
    );
}

// #13639 (D3-07): the inverse phase edge. While the scheduler lease is
// expired, a scheduled PERMIT is ineligible (fail-closed), so traffic falls
// through to an unscheduled DENY and is cached as a PolicyDenied entry whose
// admitting counter idx is NOT a scheduler rule. The pre-fix transition arm
// flushed only on the false->true edge (when a scheduled DENY/REJECT existed
// via has_scheduled_deny_or_reject); on true->false recovery it merely
// re-stamped the phase, leaving the fail-closed deny live until its TTL. The
// recovered lease re-admits the scheduled PERMIT, so the stale unscheduled
// deny must be evicted at the recovery transition, while a second deny
// lookup under recovery hits normally. RED-ON-REVERT: reverting the
// recovery arm makes the recovered lookup return Some(..).
#[test]
fn scheduler_lease_recovery_evicts_fail_closed_unscheduled_deny() {
    let mut zones = rustc_hash::FxHashMap::default();
    zones.insert("trust".to_string(), TEST_TRUST_ZONE_ID);
    zones.insert("untrust".to_string(), TEST_UNTRUST_ZONE_ID);
    let policy = crate::policy::parse_policy_state(
        "deny",
        &[
            crate::PolicyRuleSnapshot {
                name: "scheduled-allow".to_string(),
                from_zone: "trust".to_string(),
                to_zone: "untrust".to_string(),
                scheduler_name: "workhours".to_string(),
                source_addresses: vec!["any".to_string()],
                destination_addresses: vec!["any".to_string()],
                applications: vec!["any".to_string()],
                action: "permit".to_string(),
                policy_id: 1,
                ..Default::default()
            },
            crate::PolicyRuleSnapshot {
                name: "unscheduled-deny".to_string(),
                from_zone: "trust".to_string(),
                to_zone: "untrust".to_string(),
                source_addresses: vec!["any".to_string()],
                destination_addresses: vec!["any".to_string()],
                applications: vec!["any".to_string()],
                action: "deny".to_string(),
                policy_id: 2,
                ..Default::default()
            },
        ],
        &zones,
    );
    assert!(
        !policy.has_scheduled_deny_or_reject(),
        "fixture pins the missing twin: no scheduled DENY/REJECT exists"
    );
    assert!(policy.scheduler_lease.apply(1, 100));
    let expired_at = 100 + crate::policy::SCHEDULER_HEARTBEAT_LEASE_NS + 1;
    assert!(policy.scheduler_rules_expired_at(expired_at));
    let cold = crate::policy::evaluate_policy_result_l3_aware_at(
        &policy,
        TEST_TRUST_ZONE_ID,
        TEST_UNTRUST_ZONE_ID,
        make_key().src_ip,
        make_key().dst_ip,
        PROTO_TCP,
        make_key().src_port,
        make_key().dst_port,
        None,
        64,
        true,
        expired_at,
    );
    assert_eq!(cold.action, crate::policy::PolicyAction::Deny);
    assert_eq!(cold.policy_id, 2);
    let rg_epochs = default_rg_epochs();
    let stamp = FlowCacheStamp {
        config_generation: 5,
        fib_generation: 3,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let deny_key = make_key();
    let mut deny_entry = make_entry(deny_key.clone(), stamp, 1);
    deny_entry.decision = make_decision(ForwardingDisposition::PolicyDenied);
    deny_entry.policy_deny = Some(CachedPolicyDeny {
        action: crate::policy::PolicyAction::Deny,
        policy_id: 2,
        application_id: 0,
        reply_allowed: true,
    });
    deny_entry.deny_expires_at_secs = u64::MAX;
    // The admitting rule is the unscheduled DENY (one-based idx 2).
    deny_entry.metadata.policy_counter_idx = 2;
    let mut cache = FlowCache::new();
    let lookup = FlowCacheLookup {
        ingress_ifindex: 7,
        logical_ingress_ifindex: 7,
        config_generation: 5,
        fib_generation: 3,
    };
    // Establish the expired phase before an outage-deny entry is seeded.
    assert!(
        cache
            .lookup_counted_with_scheduler_expiry(
                &deny_key,
                lookup,
                0,
                &rg_epochs,
                64,
                &policy,
                true,
                &std::collections::BTreeMap::new(),
                &ForwardingState::default(),
            )
            .is_none()
    );
    cache.insert(deny_entry);
    // Phase 1 (expired): the fail-closed deny is live.
    assert!(
        cache
            .lookup_counted_with_scheduler_expiry(
                &deny_key,
                lookup,
                0,
                &rg_epochs,
                64,
                &policy,
                true,
                &std::collections::BTreeMap::new(),
                &ForwardingState::default(),
            )
            .is_some(),
        "the fail-closed deny must hit while the lease is expired"
    );
    // Recovery: a fresh heartbeat makes the scheduled permit eligible again.
    assert!(policy.scheduler_lease.apply(2, expired_at));
    assert!(!policy.scheduler_rules_expired_at(expired_at));
    let recovered = crate::policy::evaluate_policy_result_l3_aware_at(
        &policy,
        TEST_TRUST_ZONE_ID,
        TEST_UNTRUST_ZONE_ID,
        make_key().src_ip,
        make_key().dst_ip,
        PROTO_TCP,
        make_key().src_port,
        make_key().dst_port,
        None,
        64,
        true,
        expired_at,
    );
    assert_eq!(recovered.action, crate::policy::PolicyAction::Permit);
    assert_eq!(recovered.policy_id, 1);
    // Phase 2 (recovered): the stale deny must be evicted.
    assert!(
        cache
            .lookup_counted_with_scheduler_expiry(
                &deny_key,
                lookup,
                0,
                &rg_epochs,
                64,
                &policy,
                false,
                &std::collections::BTreeMap::new(),
                &ForwardingState::default(),
            )
            .is_none(),
        "lease recovery must evict the fail-closed deny so the recovered scheduled permit can win (#13639)"
    );
}

/// #18656: the Go collector labels `flow_cache_evictions_by_arm` BY ORDINAL
/// (`pkg/api/metrics_userspace_binding.go`, `flowCacheEvictionArmLabels`), so
/// a Rust arm added, removed or reordered without the Go list silently
/// mislabels every later arm in Prometheus. Pin the two lists equal.
#[test]
fn eviction_arm_labels_match_go_collector_18656() {
    let go = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pkg/api/metrics_userspace_binding.go"
    ));
    let start = go
        .find("var flowCacheEvictionArmLabels = []string{")
        .expect("Go label list present");
    let body = &go[start..];
    let body = &body[..body.find("\n}").expect("Go label list closes")];
    let go_labels: Vec<&str> = body
        .lines()
        .skip(1)
        .filter_map(|l| l.trim().strip_prefix('"')?.strip_suffix("\","))
        .collect();
    let rust_labels: Vec<&str> = FlowCacheEvictionArm::ALL.iter().map(|a| a.label()).collect();
    assert_eq!(go_labels, rust_labels);
    for (i, arm) in FlowCacheEvictionArm::ALL.iter().enumerate() {
        assert_eq!(*arm as usize, i, "ALL is in ordinal order");
    }
}

// ── #19078 (N1 in Codex's review of b5a55949e3; pre-existing on master): a tunnel
// whose OUTER route is IPv6 link-local ECMP over two interfaces, with only one
// member's neighbor in the dynamic map. The live resolver picks the live
// member and stamps its outer L3 egress ifindex onto
// `ForwardingResolution::outer_egress_ifindex`; both the seed
// (`flow_cache_seed.rs`) and `FlowCacheEntry::from_forward_decision`
// (`flow_cache.rs`) read that recorded ifindex via `outer_neighbor_ifindex`
// without re-resolving. Before #19078 both sites re-resolved STATIC-ONLY,
// stamped the other member's shard, and failed to evict on MAC replacement or
// DELNEIGH of the member the decision actually used.
fn n1_ecmp_tunnel_probe() -> (
    ForwardingState,
    Arc<crate::afxdp::sharded_neighbor::ShardedNeighborMap>,
    FlowCacheEntry,
    (i32, IpAddr),
    (i32, IpAddr),
) {
    use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
    use crate::afxdp::types::NeighborEntry;
    let nh: IpAddr = "fe80::1".parse().unwrap();
    let b_ifindex = (13..300)
        .find(|i| *i != 362 && ShardedNeighborMap::shard_index(&(*i, nh)) != ShardedNeighborMap::shard_index(&(12, nh)))
        .unwrap();
    let mut snapshot = crate::afxdp::test_fixtures::native_gre_snapshot(false);
    let mut b_iface = snapshot.interfaces[0].clone();
    b_iface.name = "reth0.81".to_string();
    b_iface.linux_name = "ge-0-0-2.81".to_string();
    b_iface.ifindex = b_ifindex;
    b_iface.vlan_id = 81;
    b_iface.addresses[0].address = "2001:559:8585:81::8/64".to_string();
    snapshot.interfaces.push(b_iface);
    let route = snapshot
        .routes
        .iter_mut()
        .find(|route| route.table == "inet6.0")
        .unwrap();
    route.next_hops = vec!["fe80::1@reth0.80".to_string(), "fe80::1@reth0.81".to_string()];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snapshot);

    let static_pick = crate::afxdp::forwarding::resolve_tunnel_outer(&forwarding, None, 1, 0)
        .expect("premise: the outer route resolves static-only")
        .resolution
        .egress_ifindex;
    assert!(static_pick == 12 || static_pick == b_ifindex, "premise: static-only picks a member ({static_pick})");
    let live_member = if static_pick == 12 { b_ifindex } else { 12 };
    let dynamic = Arc::new(ShardedNeighborMap::new());
    assert!(dynamic.insert_if_changed((live_member, nh), NeighborEntry { mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55] }));

    let live = crate::afxdp::forwarding::resolve_tunnel_forwarding_resolution(&forwarding, Some(&dynamic), 1, 0);
    assert_eq!(live.disposition, ForwardingDisposition::ForwardCandidate, "premise: the tunnel forwards");
    assert_eq!(live.neighbor_mac, Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]), "premise: via the live member's MAC");
    assert_eq!(
        live.outer_egress_ifindex, live_member,
        "#19078: live tunnel resolution must record the selected outer egress ifindex"
    );
    assert_eq!(
        crate::afxdp::forwarding::resolve_tunnel_outer(&forwarding, Some(&dynamic), 1, 0)
            .unwrap()
            .resolution
            .egress_ifindex,
        live_member,
        "premise: the live resolver picks the live member"
    );
    eprintln!(
        "N1 probe: static-only pick ifindex {static_pick}, live member ifindex {live_member}, \
         shards {} vs {}",
        ShardedNeighborMap::shard_index(&(static_pick, nh)),
        ShardedNeighborMap::shard_index(&(live_member, nh))
    );

    // The seed's own stamp (flow_cache_seed.rs): the pre-resolve snapshot,
    // indexed by `outer_neighbor_ifindex(.., None, ..)`.
    let (flow, meta, validation, mut decision, _direct, ha_state) = make_v4_round_trip_inputs();
    decision.resolution = live;
    let seed_key = (
        crate::afxdp::forwarding::outer_neighbor_ifindex(&forwarding, None, &decision.resolution),
        nh,
    );
    assert_eq!(
        seed_key,
        (live_member, nh),
        "#19078: seed epoch stamp must key the live outer ECMP member, not static-only"
    );
    let epoch = dynamic.snapshot_shard_epochs().epoch_for(&seed_key);
    let rg_epochs = default_rg_epochs();
    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(3),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        epoch,
    )
    .expect("premise: the tunnel decision is cacheable");
    assert_eq!(
        entry.neighbor_shard,
        ShardedNeighborMap::shard_index(&(live_member, nh)) as u16,
        "#19078: flow-cache entry must stamp the live outer ECMP member's shard"
    );
    assert_ne!(
        entry.neighbor_shard,
        ShardedNeighborMap::shard_index(&(static_pick, nh)) as u16,
        "#19078: flow-cache entry must not stamp the static-only ECMP member's shard"
    );
    assert!(!entry.neighbor_mac_epoch_stale(&dynamic), "premise: a fresh entry is not stale");
    (forwarding, dynamic, entry, (static_pick, nh), (live_member, nh))
}

#[test]
fn n1_probe_replacing_the_live_outer_member_mac_evicts() {
    use crate::afxdp::types::NeighborEntry;
    let (_forwarding, dynamic, entry, static_key, live_key) = n1_ecmp_tunnel_probe();
    eprintln!(
        "N1 probe: entry stamps shard {} (static-only key {:?}); the decision used {:?} (shard {})",
        entry.neighbor_shard,
        static_key,
        live_key,
        crate::afxdp::sharded_neighbor::ShardedNeighborMap::shard_index(&live_key)
    );
    assert!(dynamic.insert_if_changed(live_key, NeighborEntry { mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x66] }));
    eprintln!(
        "N1 probe (replace): cached outer MAC {:?}, stale={}",
        entry.decision.resolution.neighbor_mac,
        entry.neighbor_mac_epoch_stale(&dynamic)
    );
    assert!(
        entry.neighbor_mac_epoch_stale(&dynamic),
        "replacing the MAC of the outer member the decision used must evict the entry"
    );
}

#[test]
fn n1_probe_deleting_the_live_outer_member_evicts() {
    let (_forwarding, dynamic, entry, _static_key, live_key) = n1_ecmp_tunnel_probe();
    assert!(dynamic.remove_if_present(&live_key), "premise: DELNEIGH removes the live member's row");
    eprintln!(
        "N1 probe (delete): cached outer MAC {:?}, stale={}",
        entry.decision.resolution.neighbor_mac,
        entry.neighbor_mac_epoch_stale(&dynamic)
    );
    assert!(
        entry.neighbor_mac_epoch_stale(&dynamic),
        "withdrawing the outer member the decision used must evict the entry"
    );
}

/// #19078: re-resolving with `Some(dynamic_neighbors)` at seed time is NOT
/// sufficient either: if a concurrent neighbor change withdraws the member
/// the live resolution selected and makes the OTHER ECMP member live between
/// resolve and seed, a live re-resolve would stamp the other member's shard
/// and miss the withdrawal. Because `outer_egress_ifindex` records the
/// originally selected member without re-resolving, both the pre-resolve epoch
/// and `neighbor_shard` still name the withdrawn member and the entry is
/// immediately stale.
#[test]
fn n1_probe_concurrent_outer_ecmp_switch_stamps_selected_member_19078() {
    use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
    use crate::afxdp::types::NeighborEntry;
    let nh: IpAddr = "fe80::1".parse().unwrap();
    let b_ifindex = (13..300)
        .find(|i| {
            *i != 362
                && ShardedNeighborMap::shard_index(&(*i, nh))
                    != ShardedNeighborMap::shard_index(&(12, nh))
        })
        .unwrap();
    let mut snapshot = crate::afxdp::test_fixtures::native_gre_snapshot(false);
    let mut b_iface = snapshot.interfaces[0].clone();
    b_iface.name = "reth0.81".to_string();
    b_iface.linux_name = "ge-0-0-2.81".to_string();
    b_iface.ifindex = b_ifindex;
    b_iface.vlan_id = 81;
    b_iface.addresses[0].address = "2001:559:8585:81::8/64".to_string();
    snapshot.interfaces.push(b_iface);
    let route = snapshot
        .routes
        .iter_mut()
        .find(|route| route.table == "inet6.0")
        .unwrap();
    route.next_hops = vec!["fe80::1@reth0.80".to_string(), "fe80::1@reth0.81".to_string()];
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snapshot);

    let static_pick = crate::afxdp::forwarding::resolve_tunnel_outer(&forwarding, None, 1, 0)
        .expect("premise: static-only resolves")
        .resolution
        .egress_ifindex;
    let live_member = if static_pick == 12 { b_ifindex } else { 12 };
    let live_key = (live_member, nh);
    let other_key = (static_pick, nh);
    let dynamic = Arc::new(ShardedNeighborMap::new());
    assert!(dynamic.insert_if_changed(live_key, NeighborEntry { mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55] }));

    // 1. Pre-resolve epoch snapshot + live resolution pick `live_member`.
    let pre_resolve_epochs = dynamic.snapshot_shard_epochs();
    let live = crate::afxdp::forwarding::resolve_tunnel_forwarding_resolution(
        &forwarding,
        Some(&dynamic),
        1,
        0,
    );
    assert_eq!(live.outer_egress_ifindex, live_member);

    // 2. Concurrent neighbor churn BEFORE seed/from_forward_decision:
    //    `live_member` is withdrawn (bumping its shard) and `static_pick`
    //    learns a neighbor so a live re-resolve would now choose `static_pick`.
    assert!(dynamic.remove_if_present(&live_key));
    assert!(dynamic.insert_if_changed(other_key, NeighborEntry { mac: [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee] }));
    assert_eq!(
        crate::afxdp::forwarding::resolve_tunnel_outer(&forwarding, Some(&dynamic), 1, 0)
            .unwrap()
            .resolution
            .egress_ifindex,
        static_pick,
        "premise: a live re-resolve after the churn now picks the other ECMP member"
    );

    // 3. Seed epoch & FlowCacheEntry must STILL key `live_member` (no re-resolve).
    let (flow, meta, validation, mut decision, _direct, ha_state) = make_v4_round_trip_inputs();
    decision.resolution = live;
    let seed_ifindex = crate::afxdp::forwarding::outer_neighbor_ifindex(
        &forwarding,
        Some(&dynamic),
        &decision.resolution,
    );
    assert_eq!(
        seed_ifindex, live_member,
        "#19078: outer_neighbor_ifindex must keep the selected member even after concurrent ECMP churn"
    );
    let epoch = pre_resolve_epochs.epoch_for(&(seed_ifindex, nh));
    let rg_epochs = default_rg_epochs();
    let entry = FlowCacheEntry::from_forward_decision(
        &flow,
        meta,
        validation,
        decision,
        1,
        Some(3),
        Some(7),
        None,
        crate::filter::CachedFilterCounters::default(),
        &forwarding,
        &ha_state,
        false,
        &rg_epochs,
        epoch,
    )
    .expect("premise: cacheable");
    assert_eq!(
        entry.neighbor_shard,
        ShardedNeighborMap::shard_index(&live_key) as u16,
        "#19078: neighbor_shard must match the originally selected member"
    );
    assert!(
        entry.neighbor_mac_epoch_stale(&dynamic),
        "#19078: withdrawal of the originally selected member must make the entry stale"
    );
}

#[test]
fn flow_cache_egress_and_transit_class_memos_invalidate_on_publish_epoch_change() {
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        5,
        EgressInterface {
            bind_ifindex: 5,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0, 0, 0, 0, 5],
            zone_id: TEST_UNTRUST_ZONE_ID,
            redundancy_group: 1,
            primary_v4: None,
            primary_v6: None,
        },
    );
    let stamp = FlowCacheStamp {
        config_generation: 1,
        fib_generation: 1,
        owner_rg_id: 1,
        owner_rg_epoch: 0,
        owner_rg_lease_until: 0,
    };
    let mut entry = make_entry(make_key(), stamp, 11);
    entry.decision.resolution.egress_ifindex = 5;
    entry.decision.resolution.tx_ifindex = 5;

    // Unpublished snapshot (publish_epoch == 0) must NEVER memoize.
    assert_eq!(entry.egress_owner_rg_and_mtu(&forwarding), (1, 1500));
    entry.record_transit_class_ok(&forwarding, 0);
    assert!(!entry.transit_class_ok_for(&forwarding, 0));

    // Published snapshot (publish_epoch == 7) memoizes both until epoch changes.
    forwarding.publish_epoch = 7;
    assert_eq!(entry.egress_owner_rg_and_mtu(&forwarding), (1, 1500));
    entry.record_transit_class_ok(&forwarding, 0);
    assert!(entry.transit_class_ok_for(&forwarding, 0));
    assert!(!entry.transit_class_ok_for(&forwarding, 2));

    // Advance publish_epoch + change egress RG/MTU -> memo invalidates immediately.
    forwarding.publish_epoch = 8;
    forwarding.egress.get_mut(&5).unwrap().redundancy_group = 2;
    forwarding.egress.get_mut(&5).unwrap().mtu = 9000;
    assert_eq!(entry.egress_owner_rg_and_mtu(&forwarding), (2, 9000));
    assert!(!entry.transit_class_ok_for(&forwarding, 0));
}

#[test]
fn flow_cache_deduped_ha_validator_never_caches_live_ha_activeness() {
    let mut forwarding = ForwardingState::default();
    forwarding.publish_epoch = 42;
    forwarding.egress.insert(
        5,
        EgressInterface {
            bind_ifindex: 5,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0, 0, 0, 0, 5],
            zone_id: TEST_UNTRUST_ZONE_ID,
            redundancy_group: 1,
            primary_v4: None,
            primary_v6: None,
        },
    );
    let mut ha_state = BTreeMap::new();
    ha_state.insert(
        1,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: 100,
            lease: HAForwardingLease::ActiveUntil(200),
        },
    );
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let mut res = make_decision(ForwardingDisposition::ForwardCandidate).resolution;
    res.egress_ifindex = 5;
    res.tx_ifindex = 5;
    let dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));

    // Active RG1 -> valid.
    assert_eq!(
        crate::afxdp::forwarding::cached_flow_decision_invalid_reason_for_cached_flow_with_egress_rg(
            &forwarding,
            &ha_state,
            &neighbors,
            100,
            1,
            false,
            false,
            None,
            dst,
            None,
            res,
            Some(1),
            || 1,
        ),
        None
    );

    // Same publish_epoch, live HA deactivates RG1 -> immediately rejected!
    ha_state.get_mut(&1).unwrap().active = false;
    assert_eq!(
        crate::afxdp::forwarding::cached_flow_decision_invalid_reason_for_cached_flow_with_egress_rg(
            &forwarding,
            &ha_state,
            &neighbors,
            100,
            1,
            false,
            false,
            None,
            dst,
            None,
            res,
            Some(1),
            || 1,
        ),
        Some(crate::afxdp::forwarding::CachedDecisionInvalid::ForwardCandidateEgressDeparted)
    );
}

#[test]
fn active_flow_debug_entries_selects_top_n_by_observed_bytes() {
    let mut cache = FlowCache::new();
    let rg_epochs = default_rg_epochs();
    let stamp = FlowCacheStamp::capture(1, 1, 0, &BTreeMap::new(), &rg_epochs);
    // Insert 20 small mice and 4 large elephants across distinct flow keys.
    for i in 0u16..24 {
        let mut key = make_key();
        key.src_port = 10_000 + i;
        key.dst_port = 443;
        let mut entry = make_entry(key, stamp, 0);
        entry.last_used_epoch = cache.current_epoch;
        entry.descriptor.tx_selection.queue_id = Some(2);
        entry.descriptor.egress_ifindex = 6;
        entry.observed_bytes = match i {
            19 => 50_000_000,
            21 => 90_000_000,
            22 => 30_000_000,
            23 => 70_000_000,
            n => 1_000 + u64::from(n) * 100,
        };
        cache.insert(entry);
    }

    let (active, rows, cos_counts, truncated) = cache.active_flow_debug_entries(5);
    assert_eq!(active, 24, "total active count must include all entries");
    assert!(truncated, "exceeding limit must preserve truncated = true");
    assert_eq!(rows.len(), 5);
    // Top 4 elephants MUST appear first in descending observed_bytes order.
    let bytes: Vec<u64> = rows.iter().map(|r| r.observed_bytes).collect();
    assert_eq!(
        &bytes[..4],
        &[90_000_000, 70_000_000, 50_000_000, 30_000_000],
        "elephants must never be hidden behind mice when active > limit"
    );
    assert!(bytes[4] <= 30_000_000 && bytes[4] >= 1_000);
    // CoS active-flow count still reflects all 24 active entries.
    assert_eq!(cos_counts.len(), 1);
    assert_eq!(cos_counts[0].active_flow_count, 24);

    // limit == 0 still sets truncated = true and returns 0 rows.
    let (active0, rows0, _, truncated0) = cache.active_flow_debug_entries(0);
    assert_eq!(active0, 24);
    assert!(rows0.is_empty());
    assert!(truncated0);
}

#[test]
fn flow_cache_set_index_wymix_matches_cached_state_and_reshuffles_across_seeds() {
    use crate::session::TunnelDiscriminator;
    use std::net::Ipv6Addr;

    let cache = FlowCache::new();
    let mut k_v4 = make_key();
    k_v4.src_port = 40_001;
    k_v4.dst_port = 5201;
    let mut k_v4_gre = k_v4.clone();
    k_v4_gre.discriminator = TunnelDiscriminator::Keyed(0x1234_5678);
    let mut k_v6 = k_v4.clone();
    k_v6.addr_family = libc::AF_INET6 as u8;
    k_v6.src_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    k_v6.dst_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2));

    for key in [&k_v4, &k_v4_gre, &k_v6] {
        assert_eq!(
            cache.set_index_for_cache(key, 7),
            FlowCache::set_index(key, 7),
            "cached hash_state must match static set_index"
        );
        assert_eq!(
            FlowCache::set_index_seeded(42, key, 7),
            FlowCache::set_index_seeded(42, key, 7),
            "intra-seed determinism must hold"
        );
    }

    // Cross-seed reshuffling across 32 keys.
    let changed = (0u16..32)
        .filter(|&i| {
            let mut k = make_key();
            k.src_port = 20_000 + i;
            k.dst_port = 5201;
            FlowCache::set_index_seeded(1, &k, 7) != FlowCache::set_index_seeded(2, &k, 7)
        })
        .count();
    assert!(
        changed >= 28,
        "distinct seeds must reshuffle set placement (only {changed}/32 moved)"
    );
}

#[test]
fn neighbor_learn_memo_invalidates_on_unpublished_snapshot_mac_refresh_and_shard_epoch() {
    use crate::afxdp::sharded_neighbor::{
        RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS, ShardedNeighborMap,
    };

    let rg_epochs = default_rg_epochs();
    let stamp = FlowCacheStamp::capture(1, 1, 0, &BTreeMap::new(), &rg_epochs);
    let entry = make_entry(make_key(), stamp, 0);
    let neighbors = ShardedNeighborMap::new();
    let mac_a = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let mac_b = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];

    // 1. publish_epoch == 0 MUST NEVER memoize or hit (neither off-link nor fresh).
    let mut forwarding = ForwardingState::default();
    forwarding.publish_epoch = 0;
    entry.record_neighbor_learn_off_link(&forwarding, 7, 100);
    assert!(
        !entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 1_000),
        "publish_epoch == 0 must never hit off-link memo"
    );
    let zero_epoch_dedup = LearnedNeighborDedup {
        key: Some(LearnedNeighborKey {
            ingress_ifindex: 7,
            ingress_vlan_id: 100,
            src_ip: entry.key.src_ip,
            src_mac: mac_a,
        }),
        logical_alias_ifindex: 0,
        last_refresh_ns: 1_000,
        epochs: [0, 0],
        shard_indices: [0, 0],
        forwarding_epoch: 0,
    };
    entry.record_neighbor_learn_fresh(&forwarding, &zero_epoch_dedup, 7, 100, mac_a);
    assert!(
        !entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 1_001),
        "publish_epoch == 0 must never hit positive fresh memo"
    );

    // 2. Negative (off-link) memo hits on same (publish_epoch, ingress_ifindex, vlan)
    //    and invalidates on ingress_ifindex, vlan, or publish_epoch change.
    forwarding.publish_epoch = 7;
    entry.record_neighbor_learn_off_link(&forwarding, 7, 100);
    assert!(entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 1_000));
    assert!(entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_b, 999_000_000_000));
    assert!(!entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 8, 100, mac_a, 1_000));
    assert!(!entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 200, mac_a, 1_000));
    forwarding.publish_epoch = 8;
    assert!(!entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 1_000));

    // 3. Positive (on-link) memo invalidates on MAC change (#18533), ingress_ifindex
    //    change, backwards clock, refresh interval, and primary/alias shard_mac_epoch.
    neighbors.insert((7, entry.key.src_ip), NeighborEntry { mac: mac_a });
    neighbors.insert((70, entry.key.src_ip), NeighborEntry { mac: mac_a });
    let shard_idx = ShardedNeighborMap::shard_index(&(7, entry.key.src_ip));
    let alias_shard_idx = ShardedNeighborMap::shard_index(&(70, entry.key.src_ip));
    let initial_shard_epoch = neighbors.shard_mac_epoch(shard_idx);
    let initial_alias_epoch = neighbors.shard_mac_epoch(alias_shard_idx);
    let dedup = LearnedNeighborDedup {
        key: Some(LearnedNeighborKey {
            ingress_ifindex: 7,
            ingress_vlan_id: 100,
            src_ip: entry.key.src_ip,
            src_mac: mac_a,
        }),
        logical_alias_ifindex: 70,
        last_refresh_ns: 10_000,
        epochs: [initial_shard_epoch, initial_alias_epoch],
        shard_indices: [shard_idx as u16, alias_shard_idx as u16],
        forwarding_epoch: 8,
    };
    entry.record_neighbor_learn_fresh(&forwarding, &dedup, 7, 100, mac_a);
    assert!(entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 10_001));
    // ingress_ifindex change -> miss.
    assert!(!entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 9, 100, mac_a, 10_001));
    // MAC change (#18533) -> miss.
    assert!(!entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_b, 10_001));
    // Backwards clock (now_ns < last_refresh_ns) -> miss.
    assert!(!entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 9_999));
    // Refresh interval elapsed -> miss.
    assert!(!entry.neighbor_learn_memo_hit(
        &forwarding,
        &neighbors,
        7,
        100,
        mac_a,
        10_000 + RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS,
    ));
    // Advancing alias shard_mac_epoch (has_alias == true) -> miss.
    assert!(neighbors.insert_if_changed((70, entry.key.src_ip), NeighborEntry { mac: mac_b }));
    assert!(
        !entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 10_001),
        "alias shard_mac_epoch advance must invalidate memo"
    );
    // Re-record with current alias epoch, then advance primary shard_mac_epoch -> miss.
    let updated_alias_epoch = neighbors.shard_mac_epoch(alias_shard_idx);
    let dedup_primary = LearnedNeighborDedup {
        epochs: [initial_shard_epoch, updated_alias_epoch],
        ..dedup
    };
    entry.record_neighbor_learn_fresh(&forwarding, &dedup_primary, 7, 100, mac_a);
    assert!(entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 10_001));
    assert!(neighbors.insert_if_changed((7, entry.key.src_ip), NeighborEntry { mac: mac_b }));
    assert!(!entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 10_001));

    // 4. FlowCache::insert resets dest_owner_memo so re-inserted entries carry no stale memo.
    let mut cache = FlowCache::new();
    let stale_entry = make_entry(make_key(), stamp, 0);
    stale_entry.record_neighbor_learn_off_link(&forwarding, 7, 100);
    assert!(stale_entry.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 10_001));
    let key = stale_entry.key.clone();
    cache.insert(stale_entry);
    let set = cache.set_index_for_cache(&key, 7);
    let inserted = cache.entries[set * FLOW_CACHE_WAYS]
        .as_ref()
        .expect("inserted entry present");
    assert!(
        !inserted.neighbor_learn_memo_hit(&forwarding, &neighbors, 7, 100, mac_a, 10_001),
        "FlowCache::insert must reset dest_owner_memo"
    );
}

#[test]
fn flow_cache_bounded_debug_selection_matches_oracle_without_growth_20893() {
    let limit = FLOW_WORKER_MAP_MAX_PER_BINDING;
    for total_active in [64usize, 256, FLOW_CACHE_SIZE] {
        let mut cache = FlowCache::new();
        let mut expected_cos = 0u32;
        let mut oracle: Vec<(usize, u64)> = Vec::with_capacity(total_active);
        let stamp = FlowCacheStamp {
            config_generation: 1,
            fib_generation: 1,
            owner_rg_id: 0,
            owner_rg_epoch: 0,
            owner_rg_lease_until: u64::MAX,
        };
        for idx in 0..total_active {
            // Mix unique values and intentional ties (every 7th shares bytes).
            let observed_bytes = ((idx * 37) % 500) as u64 * 100 + if idx % 7 == 0 { 50_000 } else { 0 };
            let key = SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: PROTO_TCP,
                src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, (idx >> 8) as u8, (idx & 0xff) as u8)),
                dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                src_port: 10000 + (idx as u16),
                dst_port: 443,
                routing_domain: 0,
                discriminator: Default::default(),
            };
            let mut entry = make_entry(key, stamp, 0);
            entry.last_used_epoch = cache.current_epoch;
            entry.observed_bytes = observed_bytes;
            entry.descriptor.egress_ifindex = 20;
            entry.descriptor.last_queue_id = Some((idx % 4) as u8);
            cache.entries[idx] = Some(entry);
            expected_cos += 1;
            oracle.push((idx, observed_bytes));
        }

        // First sweep (warmup).
        let (active1, rows1, cos1, trunc1) = cache.active_flow_debug_entries(limit);
        assert_eq!(active1 as usize, total_active);
        assert_eq!(trunc1, total_active > limit);
        assert_eq!(
            cos1.iter().map(|c| c.active_flow_count).sum::<u32>(),
            expected_cos,
            "full CoS active counts must cover all {total_active} entries"
        );
        assert!(
            cache.debug_candidates_scratch.capacity() <= limit,
            "#20893: candidate scratch capacity {} must stay bounded to limit {limit}",
            cache.debug_candidates_scratch.capacity()
        );

        // Compare against full-sort oracle (only sorted when truncated, or verify exact set).
        if total_active > limit {
            oracle.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            oracle.truncate(limit);
            let got: Vec<(usize, u64)> = rows1
                .iter()
                .map(|r| {
                    let idx = (r.session_key.src_port - 10000) as usize;
                    (idx, r.observed_bytes)
                })
                .collect();
            assert_eq!(
                got, oracle,
                "#20893: bounded top-{limit} selection must match full-sort oracle including ties (N={total_active})"
            );
        } else {
            assert_eq!(rows1.len(), total_active);
        }

        // Subsequent identical sweeps must NOT grow candidate-buffer capacity.
        let warm_cap = cache.debug_candidates_scratch.capacity();
        for _ in 0..5 {
            let (active_n, rows_n, cos_n, trunc_n) = cache.active_flow_debug_entries(limit);
            assert_eq!(active_n, active1);
            assert_eq!(rows_n.len(), rows1.len());
            assert_eq!(cos_n.len(), cos1.len());
            assert_eq!(trunc_n, trunc1);
            assert_eq!(
                cache.debug_candidates_scratch.capacity(),
                warm_cap,
                "#20893: repeated sweeps must not reallocate candidate scratch after warmup"
            );
        }
    }
}
