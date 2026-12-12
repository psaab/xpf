//! #19405: RED-on-revert regression tests for keyed hashing of shared session
//! maps (`SessionManager.{synced, nat, forward_wire}`, `OwnerRgSessionIndex`,
//! `SharedNatAmbiguityIndex`, `SharedServedAliasIndex`, `SharedSessionIdIndex`,
//! `SharedEntryKeyIndex`, `UnownedLocalAuthorityIndex`, `LiveServedRegistry`).

use super::*;
use crate::afxdp::coordinator::SessionManager;
use crate::afxdp::shared_ops::lookup_shared_session;
use crate::hot_hash_seed::HotPathSeededState;
use crate::nat::NatDecision;
use crate::session::{
    SESSION_KEY_EQ_COMPARISONS_FOR_TEST, SessionDecision, SessionMetadata, SessionOrigin,
};
use rustc_hash::{FxBuildHasher, FxHashMap};
use std::collections::{HashMap, HashSet};
use std::hash::BuildHasher;
use std::net::{IpAddr, Ipv6Addr};

/// Construct `count` distinct IPv6 `SessionKey`s that ALL collide in EVERY
/// bit (all 64 bits — both the low-20-bit SwissTable bucket index and the
/// top-7-bit H2 tag) under unkeyed `rustc_hash::FxBuildHasher::default()`.
///
/// Mechanism in `rustc-hash 2.1.1`: `SessionKey::hash` writes a 49-byte image
/// where `img[16..24]` carries `src_ip[13..16]` and `img[24..32]` carries
/// `dst_ip[4..12]`. Setting `dst_ip[4..12] = 0xa4093822299f31d0u64.to_le_bytes()`
/// zeroes `PREVENT_TRIVIAL_ZERO_COLLAPSE ^ y` on the second 16-byte loop
/// iteration of `hash_bytes`, collapsing `multiply_mix(s0 ^ x, 0)` to `0` for
/// all `2^24` source addresses inside a single IPv6 `/64`.
fn fx_colliding_session_keys_19405(count: usize) -> Vec<SessionKey> {
    const FX_ZERO_CANCEL: u64 = 0xa409_3822_299f_31d0;
    let mut dst_octets = [0u8; 16];
    dst_octets[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
    dst_octets[4..12].copy_from_slice(&FX_ZERO_CANCEL.to_le_bytes());
    dst_octets[12..16].copy_from_slice(&[0, 0, 0, 1]);
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));

    let fx = FxBuildHasher::default();
    let mut keys = Vec::with_capacity(count);
    let mut expected_fx_hash = None;
    for i in 0..count {
        let idx = (i as u32) + 1;
        let mut src_octets = [0u8; 16];
        src_octets[0..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        src_octets[13] = ((idx >> 16) & 0xff) as u8;
        src_octets[14] = ((idx >> 8) & 0xff) as u8;
        src_octets[15] = (idx & 0xff) as u8;
        let key = SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: crate::afxdp::PROTO_UDP,
            src_ip: IpAddr::V6(Ipv6Addr::from(src_octets)),
            dst_ip,
            src_port: 40_000,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let h = fx.hash_one(&key);
        match expected_fx_hash {
            None => expected_fx_hash = Some(h),
            Some(target) => assert_eq!(
                h, target,
                "premise: all generated keys must collide under unkeyed FxBuildHasher"
            ),
        }
        keys.push(key);
    }
    keys
}

fn dummy_synced_entry(key: SessionKey, session_id: u64) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        key,
        decision: SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 1,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        source_nat_static: None,
        leak_incarnation: 0,
        origin: SessionOrigin::ForwardFlow,
        protocol: crate::afxdp::PROTO_UDP,
        tcp_flags: 0,
        generation: 0,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0,
        fwd_packets: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
    }
}

/// Compile-time hasher pin: every shared session map and index in
/// `SessionManager` and `SharedSessionOwnerRgIndexes` MUST use
/// `HotPathSeededState`. Reverting `FastMap`/`FastSet` or `LiveServedRegistry`
/// to `FxHashMap`/`FxHashSet` fails to compile.
#[test]
fn shared_session_maps_pin_hot_path_seeded_hasher_19405() {
    fn assert_seeded_map<K, V>(_: &HashMap<K, V, HotPathSeededState>) {}
    fn assert_seeded_set<T>(_: &HashSet<T, HotPathSeededState>) {}

    let manager = SessionManager::new_for_test();
    assert_seeded_map(&*manager.synced.lock_shard(0));
    assert_seeded_map(&*manager.nat.lock().unwrap());
    assert_seeded_map(&*manager.forward_wire.lock().unwrap());

    let idx = &manager.owner_rg_indexes;
    {
        let mut sessions = idx.sessions.lock().unwrap();
        assert_seeded_map(&*sessions);
        let bucket = sessions.entry(1).or_default();
        assert_seeded_set(bucket);
    }
    assert_seeded_map(&*idx.nat_sessions.lock().unwrap());
    assert_seeded_map(&*idx.forward_wire_sessions.lock().unwrap());
    assert_seeded_map(&*idx.reverse_prewarm_sessions.lock().unwrap());

    for amb_lock in [&idx.nat_ambiguities, &idx.wire_ambiguities] {
        let mut amb = amb_lock.lock().unwrap();
        assert_seeded_map(&amb.aliases);
        assert_seeded_map(&amb.wire_owners);
        assert_seeded_map(&amb.owners);
        assert_seeded_map(&amb.unrecorded_by_key);
        let mut samples = fx_colliding_session_keys_19405(2);
        let sample2 = samples.pop().unwrap();
        let sample1 = samples.pop().unwrap();
        let inner_owners = amb.owners.entry(sample1.clone()).or_default();
        assert_seeded_map(inner_owners);
        let unrec_entry = amb
            .unrecorded_by_key
            .entry(sample1.clone())
            .or_insert_with(|| UnrecordedOwners::One(sample1, 0));
        assert!(unrec_entry.insert(sample2, 1));
        match unrec_entry {
            UnrecordedOwners::Many(inner) => assert_seeded_map(inner),
            UnrecordedOwners::One(_, _) => {
                panic!("inserting second owner must promote UnrecordedOwners to Many")
            }
        }
    }

    assert_seeded_map(&idx.served_aliases.lock().unwrap().owners);
    assert_seeded_map(&idx.session_id_keys.lock().unwrap().keys_by_id);
    assert_seeded_map(&*idx.stage_counts_forward_wire_sessions.lock().unwrap());
    assert_seeded_set(&*idx.unowned_local_authority.keys.lock().unwrap());
    idx.live_served_clocks.assert_uses_hot_path_seeded_hasher();
    idx.session_counters.assert_uses_hot_path_seeded_hasher();
}

/// Deterministic bucket-dispersion + O(1) probe-work proof (#19405):
///
/// 1. Generate 4096 live + 1 absent `SessionKey`s that ALL share the exact same
///    64-bit hash (low 20 bits AND H2 tag) under unkeyed `FxBuildHasher`.
/// 2. Verify that `SessionManager.synced`, `OwnerRgSessionIndex` inner
///    `FastSet<SessionKey>`, and `SharedNatAmbiguityIndex.aliases` disperse all
///    4097 keys uniformly across low-12-bit buckets (vs collapsing all 4097
///    into 1 bucket under `FxBuildHasher`).
/// 3. Insert the 4096 keys into `SessionManager.synced` and into an unkeyed
///    `FxHashMap` control table, and verify via `SESSION_KEY_EQ_COMPARISONS_FOR_TEST`
///    (deterministic work-based proof, #8218 Clause 1) that an absent colliding
///    key performs `== 4096` full-key comparisons on unkeyed `FxHashMap` vs
///    `<= 4` comparisons through `lookup_shared_session(&manager.synced, ...)`.
#[test]
fn fx_colliding_session_keys_disperse_and_lookup_fast_19405() {
    const LIVE_KEYS: usize = 4096;
    const BUCKET_MASK: u64 = 0xfff; // 4096 buckets

    let mut keys = fx_colliding_session_keys_19405(LIVE_KEYS + 1);
    let absent_key = keys.pop().expect("absent probe key");

    // Premise: unkeyed FxBuildHasher collapses all 4097 keys into 1 bucket
    // (both low-20-bit mask and low-12-bit mask).
    let fx = FxBuildHasher::default();
    let fx_low20: HashSet<u64> = keys
        .iter()
        .chain(std::iter::once(&absent_key))
        .map(|k| fx.hash_one(k) & 0xf_ffff)
        .collect();
    assert_eq!(
        fx_low20.len(),
        1,
        "premise: all 4097 keys must collide in low 20 bits under FxBuildHasher"
    );

    let manager = SessionManager::new_for_test();
    let mut fx_control: FxHashMap<SessionKey, SyncedSessionEntry> = FxHashMap::default();
    {
        let mut synced = manager.synced.lock().unwrap();
        let mut rg_sessions = manager.owner_rg_indexes.sessions.lock().unwrap();
        let rg_bucket = rg_sessions.entry(1).or_default();
        let mut nat_amb = manager.owner_rg_indexes.nat_ambiguities.lock().unwrap();

        // Check deterministic bucket dispersion under SessionManager.synced's
        // hasher, OwnerRgSessionIndex's inner FastSet hasher, and
        // SharedNatAmbiguityIndex.aliases's hasher.
        let check_dispersion = |label: &str, hasher: &HotPathSeededState| {
            let mut counts = vec![0usize; (BUCKET_MASK as usize) + 1];
            for k in keys.iter().chain(std::iter::once(&absent_key)) {
                let b = (hasher.hash_one(k) & BUCKET_MASK) as usize;
                counts[b] += 1;
            }
            let occupied = counts.iter().filter(|&&c| c > 0).count();
            let max_occ = counts.iter().copied().max().unwrap_or(0);
            assert!(
                occupied > 2000,
                "{label}: expected uniform dispersion (>2000 of 4096 buckets), got {occupied}"
            );
            assert!(
                max_occ <= 16,
                "{label}: expected bounded max bucket occupancy (<=16), got {max_occ}"
            );
        };
        check_dispersion("SessionManager.synced", manager.synced.lock_shard(0).hasher());
        check_dispersion("OwnerRgSessionIndex inner FastSet", rg_bucket.hasher());
        check_dispersion("SharedNatAmbiguityIndex.aliases", nat_amb.aliases.hasher());

        for (i, key) in keys.iter().enumerate() {
            let entry = dummy_synced_entry(key.clone(), (i as u64) + 1);
            synced.insert(key.clone(), entry.clone());
            fx_control.insert(key.clone(), entry);
            rg_bucket.insert(key.clone());
            nat_amb.observe(key.clone(), key.clone());
        }
        assert_eq!(synced.len(), LIVE_KEYS);
        assert_eq!(fx_control.len(), LIVE_KEYS);
        assert_eq!(rg_bucket.len(), LIVE_KEYS);
    }

    // Verify correctness: live key hits, absent colliding key misses.
    assert!(
        lookup_shared_session(&manager.synced, &keys[0]).is_some(),
        "inserted colliding key must still resolve via lookup_shared_session"
    );
    // Deterministic probe-work comparison (#8218 Clause 1 — zero wall-clock
    // flakiness): under unkeyed FxHashMap, all 4096 live keys share both the
    // bucket index and the 7-bit SwissTable H2 tag with `absent_key`, forcing
    // 4096 full `SessionKey::eq` comparisons on a single miss lookup. Under
    // `SessionManager.synced` (`HotPathSeededState`), `lookup_shared_session`
    // performs O(1) comparisons (<= 4; typically 0).
    let eq_before_fx = SESSION_KEY_EQ_COMPARISONS_FOR_TEST.with(|c| c.get());
    assert!(fx_control.get(&absent_key).is_none());
    let fx_comparisons = SESSION_KEY_EQ_COMPARISONS_FOR_TEST.with(|c| c.get()) - eq_before_fx;

    let eq_before_seeded = SESSION_KEY_EQ_COMPARISONS_FOR_TEST.with(|c| c.get());
    assert!(
        lookup_shared_session(&manager.synced, &absent_key).is_none(),
        "absent colliding key must miss"
    );
    let seeded_comparisons =
        SESSION_KEY_EQ_COMPARISONS_FOR_TEST.with(|c| c.get()) - eq_before_seeded;

    assert_eq!(
        fx_comparisons, LIVE_KEYS as u64,
        "premise: unkeyed FxHashMap must traverse all {LIVE_KEYS} colliding entries on miss"
    );
    assert!(
        seeded_comparisons <= 4,
        "expected O(1) probe work (<= 4 SessionKey comparisons) under HotPathSeededState SessionManager.synced, got {seeded_comparisons} (vs {fx_comparisons} under unkeyed FxHashMap)"
    );
}
