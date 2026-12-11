// Tests for afxdp/sharded_neighbor.rs — relocated from inline
// `#[cfg(test)] mod tests` to keep sharded_neighbor.rs under the modularity-discipline
// LOC threshold. Loaded as a sibling submodule via
// `#[path = "sharded_neighbor_tests.rs"]` from sharded_neighbor.rs.

use super::*;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

fn entry(mac_byte: u8) -> NeighborEntry {
    NeighborEntry { mac: [mac_byte; 6] }
}

fn key_v4(ifindex: i32, last_octet: u8) -> (i32, IpAddr) {
    (ifindex, IpAddr::V4(Ipv4Addr::new(10, 0, 0, last_octet)))
}

/// #5147: two v4 neighbor keys guaranteed to live in DIFFERENT shards. A MAC
/// change on one bumps only its shard's epoch, so the other's stays put —
/// the per-neighbor isolation the map-wide-thrash fix provides.
fn keys_in_distinct_shards() -> ((i32, IpAddr), (i32, IpAddr)) {
    let base = key_v4(7, 1);
    let base_shard = ShardedNeighborMap::shard_index(&base);
    for octet in 2..=255u8 {
        let cand = key_v4(7, octet);
        if ShardedNeighborMap::shard_index(&cand) != base_shard {
            return (base, cand);
        }
    }
    panic!("no distinct-shard key pair found among /24 last octets");
}

#[test]
fn get_returns_inserted_value() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    assert_eq!(map.get(&k), Some(entry(0xAB)));
}

#[test]
fn get_returns_none_for_missing_key() {
    let map = ShardedNeighborMap::new();
    assert_eq!(map.get(&key_v4(7, 99)), None);
}

#[test]
fn remove_clears_entry_and_advances_neighbor_epoch() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
    map.remove(&k);
    assert_eq!(map.get(&k), None);
    assert_eq!(map.mac_change_epoch_for(&k), 1);
}

#[test]
fn remove_if_present_bumps_epoch_only_when_present() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
    assert!(map.remove_if_present(&k));
    assert_eq!(map.mac_change_epoch_for(&k), 1);
    assert!(!map.remove_if_present(&k));
    assert_eq!(map.mac_change_epoch_for(&k), 1);
}

#[test]
fn insert_if_changed_returns_true_on_first_insert() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    assert!(map.insert_if_changed(k, entry(0xAB)));
}

#[test]
fn insert_if_changed_returns_false_on_same_mac() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    assert!(!map.insert_if_changed(k, entry(0xAB)));
}

#[test]
fn insert_if_changed_returns_true_on_mac_change() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    assert!(map.insert_if_changed(k, entry(0xCD)));
    assert_eq!(map.get(&k), Some(entry(0xCD)));
}

#[test]
fn len_sums_across_shards() {
    let map = ShardedNeighborMap::new();
    for i in 0..200u8 {
        map.insert(key_v4(7, i), entry(i));
    }
    assert_eq!(map.len(), 200);
}

// #13092 (D8-14): status `len()` must not hold lower-index shard locks
// while blocked on a later shard; that convoy stalls unrelated RX learns.
#[test]
fn len_releases_each_shard_before_waiting_for_the_next() {
    use std::sync::mpsc;
    use std::time::Duration;

    let map = std::sync::Arc::new(ShardedNeighborMap::new());
    let last_shard = map.lock_shard(NUM_SHARDS - 1);
    let worker_map = std::sync::Arc::clone(&map);
    let (reached_last_tx, reached_last_rx) = mpsc::sync_channel(1);
    let (continue_tx, continue_rx) = mpsc::sync_channel(1);
    let worker = std::thread::spawn(move || {
        LEN_AFTER_SHARD_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |index| {
                if index == NUM_SHARDS - 2 {
                    reached_last_tx.send(()).unwrap();
                    continue_rx.recv().unwrap();
                }
            }));
        });
        worker_map.len()
    });

    // The worker has released shard 62, and will try the held shard 63 as
    // soon as the test lets it continue. Unlike a "thread started" signal,
    // this synchronization proves it reached the boundary before the probe.
    // The bounded wait lets the old all-shards-at-once implementation
    // proceed after the assertion state is sampled rather than hanging.
    let reached_boundary = reached_last_rx.recv_timeout(Duration::from_secs(5)).is_ok();
    let lower_shard_available = map.shards.shard_at(0).get().try_lock().is_ok();
    continue_tx.send(()).unwrap();
    drop(last_shard);
    let _ = worker.join().unwrap();
    assert!(
        reached_boundary && lower_shard_available,
        "len failed to release shard 0 before waiting for shard 63"
    );
}

#[test]
fn with_all_shards_clear_via_each_shard_mut() {
    let map = ShardedNeighborMap::new();
    for i in 0..50u8 {
        map.insert(key_v4(7, i), entry(i));
    }
    map.with_all_shards(|bulk| {
        for shard in bulk.each_shard_mut() {
            shard.clear();
        }
    });
    assert_eq!(map.len(), 0);
}

#[test]
fn with_all_shards_atomic_replace() {
    let map = ShardedNeighborMap::new();
    // Pre-populate with 5 keys.
    let old_keys: Vec<_> = (0..5u8).map(|i| key_v4(7, i)).collect();
    for &k in &old_keys {
        map.insert(k, entry(0x11));
    }
    // Atomic replace: remove old keys, insert new ones with different
    // MAC. All under one with_all_shards call.
    let new_pairs: Vec<_> = (10..15u8).map(|i| (key_v4(7, i), entry(0x22))).collect();
    map.with_all_shards(|bulk| {
        for &k in &old_keys {
            bulk.remove(&k);
        }
        for (k, v) in &new_pairs {
            bulk.insert(*k, *v);
        }
    });
    for &k in &old_keys {
        assert_eq!(map.get(&k), None);
    }
    for (k, v) in &new_pairs {
        assert_eq!(map.get(k), Some(*v));
    }
}

#[test]
fn padded_shard_align_at_least_64() {
    assert!(std::mem::align_of::<crate::sharded::PaddedShard<std::sync::Mutex<()>>>() >= 64);
}

/// Distribution test: /24 LAN with constant ifindex. Real-world
/// pattern that previously could collide if shard hash were
/// correlated with FastMap inner hash.
///
/// With N=256 keys and K=64 shards, ideal = 4 keys/shard. Even a
/// perfect uniform-random hash gives a maximum bin around 9-11
/// with high probability (max-of-binomial); we accept ≤ 3× ideal
/// (12) to filter only obviously-correlated hashes.
#[test]
fn shard_distribution_ipv4_24_constant_ifindex() {
    for &seed in SHARD_SEEDS_7752 {
        let mut counts = [0usize; NUM_SHARDS];
        for last in 0..=255u8 {
            counts[shard_idx_with(seed, &key_v4(7, last))] += 1;
        }
        let max = *counts.iter().max().unwrap();
        assert!(
            max <= 12,
            "shard distribution too skewed under seed {:#x}: {:?} (max {})",
            seed,
            counts,
            max
        );
    }
}

/// Distribution test: /16 LAN, varying second-to-last octet.
#[test]
fn shard_distribution_ipv4_16() {
    for &seed in SHARD_SEEDS_7752 {
        let mut counts = [0usize; NUM_SHARDS];
        for second_last in 0..=255u16 {
            for last in 0..=15u16 {
                let ip = IpAddr::V4(Ipv4Addr::new(10, 0, second_last as u8, last as u8));
                counts[shard_idx_with(seed, &(7, ip))] += 1;
            }
        }
        // 4096 keys, 64 shards → ideal 64/shard. Acceptance: max ≤ 2× ideal.
        let max = *counts.iter().max().unwrap();
        assert!(
            max <= 128,
            "shard distribution too skewed under seed {:#x}: max {} (ideal 64)",
            seed,
            max
        );
    }
}

/// Distribution test: IPv6 SLAAC-like pattern (varying last 8 bytes).
#[test]
fn shard_distribution_ipv6_slaac() {
    for &seed in SHARD_SEEDS_7752 {
        let mut counts = [0usize; NUM_SHARDS];
        for i in 0..256u32 {
            for j in 0..16u32 {
                let ip = IpAddr::V6(Ipv6Addr::new(
                    0xfe80,
                    0,
                    0,
                    0,
                    0xabcd,
                    0xef01,
                    (i & 0xFFFF) as u16,
                    (j & 0xFFFF) as u16,
                ));
                counts[shard_idx_with(seed, &(7, ip))] += 1;
            }
        }
        // 4096 keys, 64 shards → ideal 64/shard. Acceptance: max ≤ 2× ideal.
        let max = *counts.iter().max().unwrap();
        assert!(
            max <= 128,
            "ipv6 shard distribution too skewed under seed {:#x}: max {} (ideal 64)",
            seed,
            max
        );
    }
}

/// Poison policy: a thread that panics while holding the shard
/// lock leaves it poisoned. The next caller must continue working
/// (`into_inner` recovery) rather than propagate a poison panic.
#[test]
fn poison_recovered_via_into_inner() {
    use std::sync::Arc;
    use std::thread;

    let map = Arc::new(ShardedNeighborMap::new());
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));

    // Force a poison: spawn a thread that locks the shard then panics.
    let map_clone = Arc::clone(&map);
    let _ = thread::spawn(move || {
        let _g = map_clone
            .shards
            .shard_at(shard_idx(&k))
            .get()
            .lock()
            .unwrap();
        panic!("intentional poison");
    })
    .join();

    // After the thread panicked, the shard is poisoned. Our get()
    // must NOT propagate the poison — it must use into_inner and
    // return the existing entry.
    assert_eq!(map.get(&k), Some(entry(0xAB)));
}

/// Concurrency stress: 8 worker threads each doing 1000 per-key
/// insert/get/remove ops on disjoint key ranges, while one
/// "replace" thread periodically calls `with_all_shards` to do an
/// atomic bulk replace. Verifies no deadlock under interleaving
/// (the deadlock-freedom invariant: bulk locks shards 0..63 in
/// order; per-key holds at most one shard at a time, so no cycle).
#[test]
fn concurrent_per_key_with_bulk_replace_no_deadlock() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    let map = Arc::new(ShardedNeighborMap::new());
    let stop = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::new();

    // 8 per-key worker threads on disjoint ifindex ranges.
    for tid in 0..8u8 {
        let map = Arc::clone(&map);
        let stop = Arc::clone(&stop);
        handles.push(thread::spawn(move || {
            let mut iter = 0u32;
            while !stop.load(Ordering::Relaxed) {
                let key = (
                    (tid as i32) * 1000 + (iter % 100) as i32,
                    IpAddr::V4(Ipv4Addr::new(10, tid, (iter / 256) as u8, iter as u8)),
                );
                let _ = map.insert_if_changed(key, entry(tid));
                let _ = map.get(&key);
                if iter & 7 == 0 {
                    let _ = map.remove_if_present(&key);
                }
                iter = iter.wrapping_add(1);
            }
        }));
    }

    // One bulk thread doing atomic bulk replaces. If a deadlock
    // existed, this thread would block forever waiting for a
    // per-key shard lock that another thread blocks on.
    let map_bulk = Arc::clone(&map);
    let stop_bulk = Arc::clone(&stop);
    handles.push(thread::spawn(move || {
        while !stop_bulk.load(Ordering::Relaxed) {
            map_bulk.with_all_shards(|bulk| {
                for i in 0..16u8 {
                    bulk.insert(
                        (9999, IpAddr::V4(Ipv4Addr::new(10, 99, 99, i))),
                        entry(0xFF),
                    );
                }
            });
            thread::sleep(Duration::from_micros(100));
        }
    }));

    // Run for ~200 ms.
    thread::sleep(Duration::from_millis(200));
    stop.store(true, Ordering::Relaxed);
    for h in handles {
        h.join().expect("worker panicked");
    }
    // Map remains usable.
    assert!(map.len() > 0);
}

// ── #3048/#5147: PER-SHARD neighbor-resolution epoch ──────────────────
// The worker flow cache stamps the epoch of the SPECIFIC shard its
// resolved next-hop lives in (`FlowCacheEntry::neighbor_shard`) and
// re-reads that one slot on every fast-path hit. A shard's epoch MUST
// advance on a genuine MAC replacement or actual removal in THAT SHARD,
// so a stale cached destination MAC or deleted next-hop is re-resolved.
// It MUST NOT advance on a first insert, same-MAC refresh, absent-key
// removal, or change to a neighbor in a DIFFERENT shard (#5147 — the old
// single global epoch let one neighbor's MAC flap invalidate every flow).
// Reverting any `bump_shard_epoch` makes the corresponding "change bumps"
// assertion fail (RED); the isolation test fails if a change bumps a
// shard other than its own.

#[test]
fn mac_change_epoch_starts_at_zero() {
    let map = ShardedNeighborMap::new();
    assert_eq!(map.mac_change_epoch_for(&key_v4(7, 42)), 0);
}

#[test]
fn mac_change_epoch_not_bumped_on_first_insert() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    // A brand-new neighbor: no cached flow can reference a MAC that did
    // not previously exist, so the shard epoch must stay put.
    assert!(map.insert_if_changed(k, entry(0xAB)));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
}

#[test]
fn mac_change_epoch_not_bumped_on_same_mac_refresh() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    assert!(map.insert_if_changed(k, entry(0xAB)));
    // The common case: a periodic ARP/NDP refresh re-learning the SAME
    // MAC must not bump the shard epoch (else that shard's cached flows
    // flush on every neighbor refresh and the fast-path hit rate collapses).
    assert!(!map.insert_if_changed(k, entry(0xAB)));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
}

#[test]
fn mac_change_epoch_bumped_on_mac_change() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    assert!(map.insert_if_changed(k, entry(0xAB)));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
    // Genuine MAC change (gateway VRRP failover / NIC swap): this
    // neighbor's shard epoch MUST advance so the worker fast path evicts
    // cached descriptors holding the old dst_mac. Fail-on-revert guard for
    // insert_if_changed's bump_shard_epoch.
    assert!(map.insert_if_changed(k, entry(0xCD)));
    assert_eq!(map.mac_change_epoch_for(&k), 1);
    // A subsequent same-MAC refresh does not advance it further.
    assert!(!map.insert_if_changed(k, entry(0xCD)));
    assert_eq!(map.mac_change_epoch_for(&k), 1);
    // Another distinct change bumps again.
    assert!(map.insert_if_changed(k, entry(0xEF)));
    assert_eq!(map.mac_change_epoch_for(&k), 2);
}

#[test]
fn mac_change_epoch_isolated_per_shard_across_neighbors() {
    // #5147: the core targeted-invalidation guard. A MAC change on
    // neighbor A bumps ONLY A's shard epoch; an unrelated neighbor B in a
    // different shard is untouched. Under the old single global epoch this
    // test would go RED (B's read would advance too), which is exactly the
    // map-wide cache-thrash / DoS this fixes.
    let map = ShardedNeighborMap::new();
    let (a, b) = keys_in_distinct_shards();
    map.insert_if_changed(a, entry(0x11));
    map.insert_if_changed(b, entry(0x22));
    assert_eq!(map.mac_change_epoch_for(&a), 0);
    assert_eq!(map.mac_change_epoch_for(&b), 0);
    // Change A's MAC: A's shard advances, B's does not.
    map.insert_if_changed(a, entry(0x99));
    assert_eq!(map.mac_change_epoch_for(&a), 1);
    assert_eq!(
        map.mac_change_epoch_for(&b),
        0,
        "an unrelated neighbor's shard must not advance on A's MAC change (#5147)"
    );
    // Change B's MAC: B's shard advances, A's stays at its own value.
    map.insert_if_changed(b, entry(0x88));
    assert_eq!(map.mac_change_epoch_for(&b), 1);
    assert_eq!(map.mac_change_epoch_for(&a), 1);
}

#[test]
fn mac_change_epoch_confirmed_resolver_first_insert_no_bump() {
    use std::sync::atomic::AtomicU64;
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    let generation = AtomicU64::new(5);
    // Resolver servicing a missing next-hop: prior == None, no bump.
    assert!(map.insert_confirmed_if_unchanged(k, entry(0xAB), &generation, 5));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
}

#[test]
fn mac_change_epoch_confirmed_resolver_bumps_on_change() {
    use std::sync::atomic::AtomicU64;
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    let generation = AtomicU64::new(5);
    assert!(map.insert_confirmed_if_unchanged(k, entry(0xAB), &generation, 5));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
    // A confirmed GET alone cannot move a live binding without probe evidence.
    assert!(!map.insert_confirmed_if_unchanged(k, entry(0xCD), &generation, 5));
    assert_eq!(map.get(&k), Some(entry(0xAB)));
    map.record_neighbor_probe(k, super::super::neighbor::monotonic_nanos());
    assert!(map.insert_confirmed_if_unchanged(k, entry(0xCD), &generation, 5));
    assert_eq!(map.mac_change_epoch_for(&k), 1);
    // Same MAC re-confirm does not bump.
    assert!(map.insert_confirmed_if_unchanged(k, entry(0xCD), &generation, 5));
    assert_eq!(map.mac_change_epoch_for(&k), 1);
}

#[test]
fn mac_change_epoch_bulk_replace_bumps_on_mac_change() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    // Seed an existing neighbor (e.g. the gateway) at MAC 0xAB.
    map.insert(k, entry(0xAB));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
    // The Go control-plane snapshot push (apply_manager_neighbors with
    // NeighborReplace: true) removes the old key and re-inserts the same
    // key with a DIFFERENT MAC — the VRRP-failover gateway MAC change
    // that overflowed the in-process monitor. The bulk path snapshots
    // the prior MAC BEFORE the remove, detects the change, and bumps.
    // Fail-on-revert guard for bulk_replace_neighbors: neutralizing its
    // fetch_add makes this assertion go RED.
    let remove = [k];
    let insert = [(7, k.1, entry(0xCD))];
    map.bulk_replace_neighbors(&remove, &insert);
    assert_eq!(map.get(&k), Some(entry(0xCD)));
    assert_eq!(map.mac_change_epoch_for(&k), 1);
}

#[test]
fn mac_change_epoch_bulk_replace_no_bump_on_same_mac() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
    // A pure refresh: the snapshot re-learns the SAME MAC for every key.
    // Even though replace removes then re-inserts, the prior-MAC snapshot
    // (taken before the remove) equals the incoming MAC, so this shard's
    // epoch must NOT advance — otherwise steady-state Go snapshot pushes
    // would flush that shard's cached flows. This case must stay GREEN
    // when the bump is neutralized.
    let remove = [k];
    let insert = [(7, k.1, entry(0xAB))];
    map.bulk_replace_neighbors(&remove, &insert);
    assert_eq!(map.get(&k), Some(entry(0xAB)));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
}

#[test]
fn mac_change_epoch_bulk_replace_bumps_on_pure_removal_per_shard() {
    let map = ShardedNeighborMap::new();
    let (removed, untouched) = keys_in_distinct_shards();
    map.insert(removed, entry(0x11));
    map.insert(untouched, entry(0x22));

    map.bulk_replace_neighbors(&[removed], &[]);

    assert_eq!(map.get(&removed), None);
    assert_eq!(map.mac_change_epoch_for(&removed), 1);
    assert_eq!(map.get(&untouched), Some(entry(0x22)));
    assert_eq!(map.mac_change_epoch_for(&untouched), 0);
}

#[test]
fn mac_change_epoch_bulk_replace_no_bump_on_brand_new_keys() {
    let map = ShardedNeighborMap::new();
    // A snapshot that only ADDS neighbors with no prior entry: no cached
    // flow can hold a stale MAC for a neighbor that did not exist, so the
    // epoch stays put even though the set membership changed.
    let insert: Vec<_> = (0..5u8).map(|i| (7, key_v4(7, i).1, entry(0x22))).collect();
    map.bulk_replace_neighbors(&[], &insert);
    assert_eq!(map.len(), 5);
    for i in 0..5u8 {
        assert_eq!(map.mac_change_epoch_for(&key_v4(7, i)), 0);
    }
}

#[test]
fn mac_change_epoch_bulk_replace_bumps_each_changed_shard_once() {
    let map = ShardedNeighborMap::new();
    // #5147: two neighbors in DISTINCT shards both change MAC in one
    // snapshot push. Each changed neighbor bumps its OWN shard exactly once
    // — not a single shared global epoch — so an unrelated cached flow
    // (resolved to a third shard) survives.
    let (k1, k2) = keys_in_distinct_shards();
    map.insert(k1, entry(0x11));
    map.insert(k2, entry(0x22));
    let remove = [k1, k2];
    let insert = [(k1.0, k1.1, entry(0x99)), (k2.0, k2.1, entry(0x88))];
    map.bulk_replace_neighbors(&remove, &insert);
    assert_eq!(map.mac_change_epoch_for(&k1), 1);
    assert_eq!(map.mac_change_epoch_for(&k2), 1);
}

#[test]
fn mac_change_epoch_confirmed_resolver_epoch_reject_no_bump() {
    use std::sync::atomic::AtomicU64;
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    let generation = AtomicU64::new(5);
    map.insert_confirmed_if_unchanged(k, entry(0xAB), &generation, 5);
    // A monitor event advanced the generation between the resolver's GET
    // and its insert: the insert is rejected entirely, so no MAC is
    // written and the epoch must not move.
    generation.store(6, std::sync::atomic::Ordering::Release);
    assert!(!map.insert_confirmed_if_unchanged(k, entry(0xCD), &generation, 5));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
    assert_eq!(map.get(&k), Some(entry(0xAB)));
}

// ── #3169: RX source-MAC data-path learn (learn_pair_if_changed) ─────
// The fifth neighbor-MAC write path. learn_dynamic_neighbor routes its
// #949 pair-write through learn_pair_if_changed, which must follow the
// same per-shard epoch semantics as the other four paths: a genuine MAC
// change on an existing dynamic neighbor bumps that neighbor's shard epoch
// (so a flow-cache dst_mac resolved via the dynamic_neighbors fallback is
// evicted), while a first sighting and a same-MAC re-learn do not.

#[test]
fn mac_change_epoch_rx_learn_no_bump_on_first_sighting() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    // A brand-new RX-learned neighbor: no cached flow can hold a stale
    // MAC for a neighbor that did not exist, so the epoch stays put.
    map.learn_pair_if_changed(&[k], entry(0xAB));
    assert_eq!(map.get(&k), Some(entry(0xAB)));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
}

#[test]
fn mac_change_epoch_rx_learn_no_bump_on_same_mac_relearn() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.learn_pair_if_changed(&[k], entry(0xAB));
    // A re-learn of the SAME source MAC (the steady-state case) must not
    // bump, else every RX packet from a known source would flush the
    // flow cache. This case must stay GREEN when the bump is neutralized.
    map.learn_pair_if_changed(&[k], entry(0xAB));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
}

#[test]
fn mac_change_epoch_rx_learn_bumps_on_mac_change() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.learn_pair_if_changed(&[k], entry(0xAB));
    assert_eq!(map.mac_change_epoch_for(&k), 0);
    // An RX-learned MAC change for an existing dynamic neighbor (the
    // pair_write_needed gate fires on `current != Some(src_mac)`, not
    // just first sighting). lookup_neighbor_entry falls back to this map
    // for unresolved fast-path next-hops, so the epoch MUST advance to
    // evict the stale cached dst_mac (#3169). Fail-on-revert guard for
    // learn_pair_if_changed: neutralizing its fetch_add makes this RED.
    map.learn_pair_if_changed(&[k], entry(0xCD));
    assert_eq!(map.get(&k), Some(entry(0xCD)));
    assert_eq!(map.mac_change_epoch_for(&k), 1);
    // A subsequent same-MAC re-learn does not advance it further.
    map.learn_pair_if_changed(&[k], entry(0xCD));
    assert_eq!(map.mac_change_epoch_for(&k), 1);
}

#[test]
fn pre_policy_rx_learn_refuses_live_mac_and_counts_overwrite() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.learn_pair_if_changed(&[k], entry(0xAB));
    let epoch = map.mac_change_epoch_for(&k);
    let generation = map.insert_generation();

    assert!(
        !map.learn_pair_if_absent_or_same(&[k], entry(0xCD)),
        "pre-policy source learn must refuse a live differing MAC",
    );
    assert_eq!(map.get(&k), Some(entry(0xAB)));
    assert_eq!(map.mac_change_epoch_for(&k), epoch);
    assert_eq!(map.insert_generation(), generation);
    assert_eq!(map.rx_learn_overwrite_refusals(), 1);

    // The post-admission learn keeps failover convergence: a permitted
    // source MAC move still uses the existing overwrite-capable pair writer.
    map.learn_pair_if_changed(&[k], entry(0xCD));
    assert_eq!(map.get(&k), Some(entry(0xCD)));
    assert_eq!(map.mac_change_epoch_for(&k), epoch + 1);
}

#[test]
fn mac_change_epoch_rx_learn_pair_bumps_each_key_shard() {
    let map = ShardedNeighborMap::new();
    // #5147: the #949 pair-write installs the same MAC under the physical
    // and the resolved logical (VLAN sub-) ifindex, which hash to
    // independent shards. Seed both, then change the MAC on both in one
    // learn: each key's own shard epoch must advance (a flow resolved via
    // either ifindex must be evicted), rather than one shared global epoch.
    let phys = key_v4(7, 42);
    let logical = key_v4(99, 42);
    map.learn_pair_if_changed(&[phys, logical], entry(0xAB));
    assert_eq!(map.mac_change_epoch_for(&phys), 0);
    assert_eq!(map.mac_change_epoch_for(&logical), 0);
    map.learn_pair_if_changed(&[phys, logical], entry(0xCD));
    assert_eq!(map.get(&phys), Some(entry(0xCD)));
    assert_eq!(map.get(&logical), Some(entry(0xCD)));
    // Each changed key bumps its own shard (>= 1 covers the case where the
    // two ifindexes happen to hash to the same shard).
    assert!(map.mac_change_epoch_for(&phys) >= 1);
    assert!(map.mac_change_epoch_for(&logical) >= 1);
}

#[test]
fn rx_source_learn_age_refresh_expires_and_invalidates_cached_macs_11406() {
    let map = ShardedNeighborMap::new();
    let key = key_v4(7, 42);
    let mac = entry(0xAB);
    map.learn_pair_if_changed_at(&[key], mac, 100);
    let insert_generation = map.insert_generation();

    assert_eq!(
        map.get_with_capacity_for_rx_learn(&key, mac.mac, 200).0,
        Some(mac)
    );
    assert!(map.refresh_rx_learned_pair(&[key], mac.mac, 300));
    let manager_keys = FastSet::default();
    assert_eq!(
        map.age_rx_learned_neighbors(
            300 + RX_LEARNED_NEIGHBOR_MAX_AGE_NS + RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS - 1,
            RX_LEARNED_NEIGHBOR_MAX_AGE_NS,
            &manager_keys,
        ),
        0,
        "a matching RX learn must refresh its idle lease"
    );
    assert_eq!(map.get(&key), Some(mac));

    assert_eq!(
        map.age_rx_learned_neighbors(
            300 + RX_LEARNED_NEIGHBOR_MAX_AGE_NS + RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS,
            RX_LEARNED_NEIGHBOR_MAX_AGE_NS,
            &manager_keys,
        ),
        1
    );
    assert_eq!(map.get(&key), None);
    assert_eq!(
        map.mac_change_epoch_for(&key),
        1,
        "aging must evict cached forwarding descriptors for the removed MAC"
    );
    assert_eq!(
        map.insert_generation(),
        insert_generation,
        "removal is not a new neighbor insertion"
    );
}

#[test]
fn rx_source_learn_timestamps_never_regress_on_older_batch_samples_11406() {
    let map = ShardedNeighborMap::new();
    let keys = [key_v4(7, 42), key_v4(7, 43), key_v4(7, 44)];
    let mac = entry(0xAB);
    map.learn_pair_if_changed_at(&keys, mac, 100);

    // Exercise each unchanged-RX update path with a newer then older sample.
    assert_eq!(
        map.get_with_capacity_for_rx_learn(&keys[0], mac.mac, 200).0,
        Some(mac)
    );
    assert!(map.refresh_rx_learned_pair(&[keys[1]], mac.mac, 200));
    assert!(map.refresh_rx_learned_pair(&[keys[1]], mac.mac, 150));
    map.learn_pair_if_changed_at(&[keys[2]], mac, 200);
    map.learn_pair_if_changed_at(&[keys[2]], mac, 150);

    let manager_keys = FastSet::default();
    let age = 1_000;
    let expiry = 200 + age + RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS;
    assert_eq!(
        map.age_rx_learned_neighbors(expiry - 1, age, &manager_keys),
        0,
        "an older batch timestamp must not shorten any RX-only lease"
    );
    assert_eq!(map.age_rx_learned_neighbors(expiry, age, &manager_keys), 3);
}

#[test]
fn rx_source_learn_age_preserves_manager_and_kernel_backed_neighbors_11406() {
    let map = ShardedNeighborMap::new();
    let rx_key = key_v4(7, 42);
    let manager_key = key_v4(7, 43);
    let kernel_key = key_v4(8, 44);
    let confirmed_key = key_v4(9, 45);
    let mac = entry(0xAB);
    map.learn_pair_if_changed_at(&[rx_key, manager_key], mac, 100);
    map.insert(kernel_key, mac);
    map.learn_pair_if_changed_at(&[kernel_key], mac, 100);
    map.learn_pair_if_changed_at(&[confirmed_key], mac, 100);
    map.mark_kernel_backed_if_same(&confirmed_key, mac.mac);

    let manager_keys = FastSet::from_iter([manager_key]);
    assert_eq!(
        map.age_rx_learned_neighbors(
            100 + RX_LEARNED_NEIGHBOR_MAX_AGE_NS + RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS,
            RX_LEARNED_NEIGHBOR_MAX_AGE_NS,
            &manager_keys,
        ),
        1
    );
    assert_eq!(map.get(&rx_key), None);
    assert_eq!(map.get(&manager_key), Some(mac));
    assert_eq!(
        map.get(&kernel_key),
        Some(mac),
        "same-MAC RX traffic must not turn a kernel-backed entry into an aged entry"
    );
    assert_eq!(
        map.get(&confirmed_key),
        Some(mac),
        "a matching kernel monitor update must stop the RX-only age lease"
    );
}

/// #15247 (A66-03) FAIL-ON-REVERT: XSK ARP/NA-learned entries carry an
/// RX-style lease and age out; kernel-backed promotion clears it, and a
/// same-MAC re-advert refreshes it.
#[test]
fn xsk_arp_na_learn_ages_unless_kernel_backed_15247() {
    let map = ShardedNeighborMap::new();
    let na_key = (7, IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x42)));
    let arp_key = key_v4(7, 43);
    let backed_key = key_v4(7, 44);
    let mac = entry(0xAB);
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(na_key, mac, true, true, None, 100),
        Some(true)
    );
    assert_eq!(map.insert_arp_reply_if_solicited_allows_at(arp_key, mac, true, 100), Some(true));
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(backed_key, mac, true, true, None, 100),
        Some(true)
    );
    map.mark_kernel_backed_if_same(&backed_key, mac.mac);
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(na_key, mac, true, true, None, 300),
        Some(false)
    );
    let manager_keys = FastSet::default();
    let expiry = 300 + RX_LEARNED_NEIGHBOR_MAX_AGE_NS + RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS;
    assert_eq!(map.age_rx_learned_neighbors(expiry - 1, RX_LEARNED_NEIGHBOR_MAX_AGE_NS, &manager_keys), 1);
    assert_eq!(map.get(&arp_key), None);
    assert_eq!(map.get(&na_key), Some(mac));
    assert_eq!(map.age_rx_learned_neighbors(expiry, RX_LEARNED_NEIGHBOR_MAX_AGE_NS, &manager_keys), 1);
    assert_eq!(map.get(&na_key), None, "XSK NA learn must age out without kernel backing");
    assert_eq!(map.get(&backed_key), Some(mac), "kernel-backed promotion must clear the lease");
}

/// #15769 fail-on-revert: a same-MAC XSK re-advert on a kernel-backed
/// (lease-free, authoritative) record must NOT stamp an RX lease onto it.
/// `insert` installs `None`; the pre-fix same-MAC arm set `Some(now)`
/// via `map_or`, demoting it so `age_rx_learned_neighbors` evicted it
/// after 60s+grace with no kernel reprogram (Some(false)). Covers both
/// the ARP and NA entry points sharing the inner CAS.
#[test]
fn same_mac_xsk_refresh_preserves_kernel_backed_lease_free_15769() {
    let map = ShardedNeighborMap::new();
    let arp_key = key_v4(7, 157);
    let na_key = (7, IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x9d)));
    // A leased control proves the aging sweep is actually armed, so the
    // survival of the kernel-backed keys is not vacuous.
    let leased_key = key_v4(7, 158);
    let mac = entry(0xAB);
    map.insert(arp_key, mac);
    map.insert(na_key, mac);
    assert_eq!(
        map.insert_arp_reply_if_solicited_allows_at(leased_key, mac, true, 100),
        Some(true)
    );
    assert_eq!(
        map.insert_arp_reply_if_solicited_allows_at(arp_key, mac, true, 300),
        Some(false),
        "same-MAC ARP re-advert is a no-change refresh"
    );
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(na_key, mac, true, true, None, 300),
        Some(false),
        "same-MAC NA re-advert is a no-change refresh"
    );
    let expiry = 300 + RX_LEARNED_NEIGHBOR_MAX_AGE_NS + RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS;
    let manager_keys = FastSet::default();
    assert_eq!(
        map.age_rx_learned_neighbors(expiry, RX_LEARNED_NEIGHBOR_MAX_AGE_NS, &manager_keys),
        1,
        "only the genuinely leased control may age out"
    );
    assert_eq!(map.get(&leased_key), None);
    assert_eq!(
        map.get(&arp_key),
        Some(mac),
        "same-MAC XSK ARP refresh must not demote a kernel-backed entry"
    );
    assert_eq!(
        map.get(&na_key),
        Some(mac),
        "same-MAC XSK NA refresh must not demote a kernel-backed entry"
    );
}

// ---------------------------------------------------------------------------
// #5673 (codex-review M02): aggregate cap on dynamically learned neighbors.
//
// Source-address learning runs on RX (`stage_parse_flow_and_learn`, stage
// 7+8) BEFORE the screen/policy admission stages, so an attacker on an
// untrusted segment can stream packets carrying distinct spoofed L3 sources
// and — without passing any policy check — grow this shared map with one
// entry per fake source (unbounded memory) while every genuine first-sighting
// insert takes the 64-shard `with_all_shards` bulk lock (all-shard CPU DoS).
// The per-shard cap (`MAX_DYNAMIC_NEIGHBORS_PER_SHARD`) bounds the aggregate
// to `MAX_DYNAMIC_NEIGHBORS`; the uniform Knuth-mixed shard hash keeps a
// spoofed `/8`/`/24` flood spread ~evenly so the per-shard bound is the
// aggregate bound. These tests overflow ONE shard (many distinct spoofed
// sources hashing to it) — the cheap, exact way to exercise the cap gate.
// ---------------------------------------------------------------------------

/// `count` distinct, learnable unicast v4 keys that all hash to
/// `target_shard`. `10.0.0.0/8` is a unicast block that
/// `neighbor_ip_is_learnable` accepts, and filtering by `shard_index` lets a
/// test overflow a single shard cheaply instead of flooding all 64.
fn keys_in_shard(target_shard: usize, count: usize) -> Vec<(i32, IpAddr)> {
    let mut out = Vec::with_capacity(count);
    let mut i: u32 = 0;
    while out.len() < count {
        let k = (
            7,
            IpAddr::V4(Ipv4Addr::from(0x0A00_0000u32.wrapping_add(i))),
        );
        if ShardedNeighborMap::shard_index(&k) == target_shard {
            out.push(k);
        }
        i = i
            .checked_add(1)
            .expect("exhausted the v4 space searching for shard keys");
    }
    out
}

/// #5673 fail-on-revert (transit-source arm). Flood the map through
/// `learn_pair_if_changed` — the arm the RX transit-source learn
/// (`learn_dynamic_neighbor`) uses — with more distinct spoofed sources than
/// one shard's cap allows. The shard (and thus the map, since every key hashes
/// here) must stay bounded at `MAX_DYNAMIC_NEIGHBORS_PER_SHARD`.
///
/// PARENT-RED: neutralize the cap gate in `learn_pair_if_changed` — the
/// `bulk.len_for(key) >= MAX_DYNAMIC_NEIGHBORS_PER_SHARD` comparison (make it
/// never true, e.g. `>= usize::MAX`, which still compiles). Then `blocked` is
/// always false, every distinct source is inserted, and
/// `map.len() <= MAX_DYNAMIC_NEIGHBORS_PER_SHARD` fails RED as a clean
/// assertion (the shard grows to the full flood). Target-count for that exact
/// comparison: 1.
#[test]
fn spoofed_source_flood_via_learn_pair_bounded_by_cap() {
    let map = ShardedNeighborMap::new();
    let over = MAX_DYNAMIC_NEIGHBORS_PER_SHARD + 64;
    let keys = keys_in_shard(0, over);
    for k in &keys {
        map.learn_pair_if_changed(&[*k], entry(0x11));
    }
    // All keys hash to shard 0, so the whole map lives there: len == shard len.
    assert!(
        map.len() <= MAX_DYNAMIC_NEIGHBORS_PER_SHARD,
        "spoofed-source flood grew the shard to {} entries, past the {}-per-shard \
         cap (the #5673 pre-policy neighbor-map DoS)",
        map.len(),
        MAX_DYNAMIC_NEIGHBORS_PER_SHARD,
    );
    // Non-vacuous: every distinct-key call either inserted (len) or was
    // refused (drop) — nothing is a same-MAC no-op — so the two partition the
    // flood exactly. Proves the cap actually fired on this run.
    assert!(
        map.learn_cap_drops() > 0,
        "cap refused nothing — the flood never reached the bound",
    );
    assert_eq!(
        map.learn_cap_drops() as usize + map.len(),
        over,
        "every spoofed learn must be exactly one of inserted-or-refused",
    );
}

/// #5673 fail-on-revert (ARP/NDP arm). The RX ARP-reply / NDP-NA data-path
/// learn (`stage_link_layer_classify`) inserts through `insert_if_changed`;
/// an attacker can flood distinct learnable source IPs there too, and both
/// arms share this map. The per-shard cap bounds that arm as well.
///
/// PARENT-RED: neutralize the cap gate in `insert_if_changed` — the
/// `shard.len() >= MAX_DYNAMIC_NEIGHBORS_PER_SHARD` comparison (make it never
/// true). Then every new key inserts and
/// `map.len() <= MAX_DYNAMIC_NEIGHBORS_PER_SHARD` fails RED. Target-count for
/// that exact comparison: 1.
#[test]
fn spoofed_source_flood_via_insert_if_changed_bounded_by_cap() {
    let map = ShardedNeighborMap::new();
    let over = MAX_DYNAMIC_NEIGHBORS_PER_SHARD + 64;
    let keys = keys_in_shard(0, over);
    for k in &keys {
        map.insert_if_changed(*k, entry(0x22));
    }
    assert!(
        map.len() <= MAX_DYNAMIC_NEIGHBORS_PER_SHARD,
        "ARP/NDP-arm flood grew the shard to {} entries, past the {}-per-shard cap",
        map.len(),
        MAX_DYNAMIC_NEIGHBORS_PER_SHARD,
    );
    assert!(
        map.learn_cap_drops() > 0,
        "cap refused nothing on the ARP/NDP arm",
    );
}

/// #5673 control: the cap is scoped to GROWTH, not a blanket block. A
/// legitimate source learned on a fresh map is admitted and resolvable, and —
/// critically — an UPDATE (a real MAC failover) to an already-learned
/// neighbor is NEVER refused even when its shard is completely full of spoofed
/// entries. Without this scoping the cap would regress legitimate learning and
/// silently drop a gateway MAC failover.
#[test]
fn learned_source_admitted_and_update_survives_full_shard() {
    let map = ShardedNeighborMap::new();
    let over = MAX_DYNAMIC_NEIGHBORS_PER_SHARD + 64;
    let keys = keys_in_shard(0, over);

    // The first key is a legitimate learn; it lands and is resolvable.
    let legit = keys[0];
    map.learn_pair_if_changed(&[legit], entry(0xAA));
    assert_eq!(
        map.get(&legit),
        Some(entry(0xAA)),
        "legit learn must be admitted"
    );

    // Fill the rest of the shard with a spoofed flood until it caps.
    for k in &keys[1..] {
        map.learn_pair_if_changed(&[*k], entry(0x11));
    }
    assert!(
        map.len() <= MAX_DYNAMIC_NEIGHBORS_PER_SHARD,
        "shard must be bounded",
    );
    assert!(map.learn_cap_drops() > 0, "flood must have hit the cap");
    assert_eq!(
        map.get(&legit),
        Some(entry(0xAA)),
        "the legit neighbor learned first must survive the flood (never evicted)",
    );

    // Its gateway MAC now changes (VRRP failover). This is an UPDATE to an
    // existing key, not growth, so the full shard must NOT refuse it.
    let drops_before = map.learn_cap_drops();
    map.learn_pair_if_changed(&[legit], entry(0xBB));
    assert_eq!(
        map.get(&legit),
        Some(entry(0xBB)),
        "MAC failover on an already-learned neighbor must survive a full shard",
    );
    assert_eq!(
        map.learn_cap_drops(),
        drops_before,
        "an update to an existing neighbor must not count as a cap refusal",
    );
}

/// #5673: the per-shard cap only refuses a NEW key when the target shard is
/// actually at `MAX_DYNAMIC_NEIGHBORS_PER_SHARD` — a single learn on an empty
/// map is never refused, and `get_with_capacity` reports "room" for it. Guards
/// against an off-by-one that would make the cap reject from the first packet.
#[test]
fn get_with_capacity_reports_room_on_empty_shard() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 123);
    let (entry_before, at_cap) = map.get_with_capacity(&k);
    assert_eq!(entry_before, None, "key absent on a fresh map");
    assert!(!at_cap, "an empty shard must report room, not at-capacity");
    assert!(
        map.insert_if_changed(k, entry(0x33)),
        "a single learn on an empty map must be admitted, not cap-refused",
    );
    assert_eq!(map.learn_cap_drops(), 0, "no refusal for a below-cap learn");
}

/// #5673: `get_with_capacity` is the signal the RX-learn caller
/// (`learn_dynamic_neighbor`) uses to skip the 64-shard bulk lock for a
/// spoofed-source flood — it must report `(absent, at_cap=true)` for a NEW key
/// once its shard is full, and keep reporting an EXISTING key's entry so the
/// caller still treats a MAC update as an update (not growth). Fill the shard
/// with the plain `insert` (which does not enforce the cap) so this exercises
/// the reporting path, not the insert gate.
#[test]
fn get_with_capacity_reports_at_cap_on_full_shard() {
    let map = ShardedNeighborMap::new();
    let keys = keys_in_shard(0, MAX_DYNAMIC_NEIGHBORS_PER_SHARD + 1);
    for k in &keys[..MAX_DYNAMIC_NEIGHBORS_PER_SHARD] {
        map.insert(*k, entry(0x44));
    }
    // A NEW key in the now-full shard: (absent, at_cap) — the caller reads this
    // as "all-new-at-cap" and skips the bulk lock.
    let fresh = keys[MAX_DYNAMIC_NEIGHBORS_PER_SHARD];
    let (fresh_entry, fresh_at_cap) = map.get_with_capacity(&fresh);
    assert_eq!(fresh_entry, None, "the fresh key is not yet learned");
    assert!(
        fresh_at_cap,
        "a full shard must report at-capacity for a new key"
    );
    // An EXISTING key in the same full shard still reports its entry, so the
    // caller does NOT treat it as all-new (an update is not growth).
    let (existing_entry, existing_at_cap) = map.get_with_capacity(&keys[0]);
    assert_eq!(
        existing_entry,
        Some(entry(0x44)),
        "existing key still readable at cap"
    );
    assert!(
        existing_at_cap,
        "shard is full regardless of the probed key's presence"
    );
}

/// #7752: fixed seeds for the distribution tests.
///
/// The shard hash is seeded per process, so running the distribution tests
/// against the LIVE seed would make them non-deterministic — and their bounds
/// are statistical (the /24 case accepts max <= 12 where a perfect uniform hash
/// gives 9-11 "with high probability"), so a random seed would eventually flake
/// on a legitimate outlier and be debugged as a hash regression.
///
/// Fixed seeds keep them deterministic AND strengthen them: uniformity is now
/// asserted across several seeds rather than the single mapping that happened
/// to be compiled in. A failure names the seed, so a red is reproducible from
/// the message alone.
const SHARD_SEEDS_7752: &[u64] = &[
    0,
    1,
    0x9E37_79B9_7F4A_7C15,
    0xDEAD_BEEF_CAFE_F00D,
    0xFFFF_FFFF_FFFF_FFFF,
    0x0123_4567_89AB_CDEF,
];

/// #7752: the seed must actually change the shard mapping.
///
/// This is the cell that fails if someone deletes the `write_u64(seed)` from
/// `shard_idx_with` — without it every seed produces an identical assignment
/// and the per-process seeding becomes decorative while every other test here
/// stays green. The distribution tests above cannot see that: a mapping can be
/// perfectly uniform and completely predictable, which is exactly the state
/// this issue was filed about.
///
/// Asserted over a key SET rather than one key, because two seeds can of course
/// agree on any single key (1 in 64). Two seeds agreeing on all 256 keys of a
/// /24 does not happen by chance.
#[test]
fn the_seed_changes_the_shard_mapping_7752() {
    let assignment = |seed: u64| -> Vec<usize> {
        (0..=255u8)
            .map(|last| shard_idx_with(seed, &key_v4(7, last)))
            .collect()
    };

    let base = assignment(SHARD_SEEDS_7752[0]);
    for &seed in &SHARD_SEEDS_7752[1..] {
        assert_ne!(
            base,
            assignment(seed),
            "seed {seed:#x} produced the SAME shard assignment as seed {:#x} \
             across all 256 keys of a /24 — the seed is not reaching the hash, \
             so an attacker can still precompute a shard-targeting address set \
             (#7752)",
            SHARD_SEEDS_7752[0]
        );
    }
}

/// #7752: the live per-process seed is wired into `shard_idx`, and the mapping
/// is stable within a process.
///
/// Stability is not incidental — `shard_idx` selects which mutex guards a key
/// and which `shard_mac_epochs` slot it reads. A key that moved shards mid-run
/// would take the wrong lock.
///
/// This cannot assert WHICH shard a key lands in (the seed is random by
/// design), so it asserts the two properties that survive that: same key ->
/// same shard, always; and the live path agrees with `shard_idx_with` fed the
/// live seed, which is what proves `shard_idx` did not quietly grow a second
/// implementation.
#[test]
fn the_process_seed_is_wired_and_stable_7752() {
    let k = key_v4(7, 42);
    let first = shard_idx(&k);
    for _ in 0..1000 {
        assert_eq!(shard_idx(&k), first, "shard_idx is not stable for one key");
    }
    assert_eq!(
        first,
        shard_idx_with(*SHARD_SEED, &k),
        "shard_idx disagrees with shard_idx_with(*SHARD_SEED, ..) — the live \
         path is no longer the seeded path (#7752)"
    );
    assert!(first < NUM_SHARDS, "shard index {first} out of range");
}

/// #12794: v6 s3-clique must disperse under the keyed hash for every pinned
/// seed, and the exact shard mapping is pinned so an Fx revert fails.
#[test]
fn shard_v6_s3_clique_disperses_pinned_and_seed_sensitive_12794() {
    let keys: Vec<(i32, IpAddr)> = (0..256u16)
        .map(|i| {
            (
                7,
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, i, 0, 0, 0, 1)),
            )
        })
        .collect();
    for seed in [1u64, 42, 0x0123_4567_89AB_CDEF, u64::MAX] {
        let distinct: std::collections::BTreeSet<usize> =
            keys.iter().map(|k| shard_idx_with(seed, k)).collect();
        assert!(
            distinct.len() > 32,
            "#12794: v6 s3-clique collapsed to {} shards under seed {seed:#x}",
            distinct.len()
        );
    }
    let dist = |seed: u64| {
        keys.iter()
            .map(|k| shard_idx_with(seed, k))
            .collect::<Vec<_>>()
    };
    assert_eq!(dist(42), dist(42));
    assert_ne!(dist(42), dist(43));
    // Pinned vectors (keyed multiply-mix + #19405 shard domain salt, seed 42).
    assert_eq!(shard_idx_with(42, &key_v4(7, 42)), 55, "pinned v4 shard");
    assert_eq!(
        shard_idx_with(
            42,
            &(
                7,
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
            )
        ),
        38,
        "pinned v6 shard"
    );
    assert_eq!(
        shard_idx_with(42, &(-1, IpAddr::V6("fd00::dead:beef".parse().unwrap()))),
        20,
        "pinned v6-ula shard"
    );
}

// #9071: the two BULK insert paths bumped only the shard epoch, never the
// insert generation, while the three per-key paths bumped both.
//
// The consumer is #7156's poll-loop gate: a full resolution pass runs only when
// `neigh_generation != binding.last_neigh_generation`. So a neighbour learned
// through the netlink bulk sync or the #1787 RX source-MAC transit learn never
// woke that pass, and the buffered packet for that hop waited for the
// RESOLUTION_RECHECK_INTERVAL_NS backstop instead.
//
// The epoch and the generation answer DIFFERENT questions and neither
// substitutes for the other: the epoch invalidates cached flows resolved to one
// shard, the generation tells the poll loop a resolution pass is worth running
// at all. This case asserts BOTH move, so a later "the epoch already covers it"
// simplification reds.
#[test]
fn bulk_paths_bump_the_insert_generation_9071() {
    let m = ShardedNeighborMap::new();

    // POSITIVE CONTROL first: a per-key path bumps. If it does not, the
    // assertions below are measuring a counter nothing moves.
    let before = m.insert_generation();
    m.insert_if_changed(key_v4(3, 1), entry(0x11));
    assert!(
        m.insert_generation() > before,
        "the per-key path must bump the insert generation; without that control \
         every assertion below is about a dead counter"
    );

    // bulk_replace_neighbors — the netlink sync path.
    let before = m.insert_generation();
    m.bulk_replace_neighbors(&[], &[(3, key_v4(3, 2).1, entry(0x22))]);
    assert!(
        m.insert_generation() > before,
        "bulk_replace_neighbors did not bump the insert generation, so #7156's \
         poll-loop gate never fires for a neighbour learned by the netlink sync \
         and its buffered packet waits for the recheck backstop"
    );

    // learn_pair_if_changed — the #1787 RX source-MAC transit learn.
    let before = m.insert_generation();
    m.learn_pair_if_changed(&[key_v4(3, 3)], entry(0x33));
    assert!(
        m.insert_generation() > before,
        "learn_pair_if_changed did not bump the insert generation"
    );
}

// NARROWNESS: a bulk call that installs NOTHING must not bump either. A
// generation that advances on every call is the same as one that never
// advances — the gate fires every sweep and #7156's optimisation is gone.
#[test]
fn empty_bulk_calls_do_not_bump_the_generation_9071() {
    let m = ShardedNeighborMap::new();

    // Establish the counter moves at all, so a flat reading below is a
    // property of the empty call rather than of the fixture.
    let start = m.insert_generation();
    m.bulk_replace_neighbors(&[], &[(3, key_v4(3, 9).1, entry(0x99))]);
    assert!(
        m.insert_generation() > start,
        "fixture: a real bulk insert must bump"
    );

    let before = m.insert_generation();
    m.bulk_replace_neighbors(&[], &[]);
    m.learn_pair_if_changed(&[], entry(0x44));
    assert_eq!(
        m.insert_generation(),
        before,
        "an empty bulk call bumped the generation; a counter that advances on \
         every call makes the poll-loop gate fire every sweep, which is the \
         optimisation #7156 added removed"
    );
}

// ---------------------------------------------------------------------------
// #9893 — atomic Override=0 CAS for NDP-NA learns.
//
// The sequential cells below drive `insert_ndp_na_if_override_allows`
// directly and pin the map contract (refusal vs insert, side-effect
// discipline); the barrier-synchronized concurrency cells after them pin
// atomicity itself (a sequential test cannot observe the TOCTOU window).
// The stage cell in poll_stages_tests pins sequential end-to-end
// preservation through the CAS path (pre-seed, classify, assert kept).
// ---------------------------------------------------------------------------

#[test]
fn ndp_cas_override0_refuses_live_differing_mac_9893() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    let gen_before = map.insert_generation();
    let drops_before = map.learn_cap_drops();
    let epoch_before = map.mac_change_epoch_for(&k);
    assert_eq!(
        map.insert_ndp_na_if_override_allows(k, entry(0xCD), false, true),
        None,
        "Override=0 must refuse a live differing LLA"
    );
    assert_eq!(
        map.get(&k),
        Some(entry(0xAB)),
        "the refusal must leave the live entry untouched"
    );
    assert_eq!(
        map.insert_generation(),
        gen_before,
        "a CAS refusal must not bump the insert generation"
    );
    assert_eq!(
        map.learn_cap_drops(),
        drops_before,
        "a CAS refusal must not count as a cap drop"
    );
    assert_eq!(
        map.mac_change_epoch_for(&k),
        epoch_before,
        "a CAS refusal must not bump the shard MAC-change epoch (no cached \
         flow holds a stale MAC for an entry that did not change)"
    );
}

#[test]
fn ndp_cas_override1_overwrites_live_differing_mac_9893() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    assert_eq!(
        map.insert_ndp_na_if_override_allows(k, entry(0xCD), true, true),
        Some(true),
        "Override=1 (legit §7.2.6 LLA change) must overwrite"
    );
    assert_eq!(map.get(&k), Some(entry(0xCD)));
}

#[test]
fn ndp_cas_override0_first_insert_and_same_mac_refresh_9893() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    // First-time Override=0 learn creates.
    assert_eq!(
        map.insert_ndp_na_if_override_allows(k, entry(0xAB), false, true),
        Some(true),
        "first-time Override=0 learn must create the entry"
    );
    assert_eq!(map.get(&k), Some(entry(0xAB)));
    // Same-MAC Override=0 refresh is a no-change Some(false), not a refusal.
    assert_eq!(
        map.insert_ndp_na_if_override_allows(k, entry(0xAB), false, true),
        Some(false),
        "same-MAC Override=0 refresh must succeed as no-change"
    );
}

#[test]
fn ndp_cas_override1_same_mac_is_no_change_9893() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    assert_eq!(
        map.insert_ndp_na_if_override_allows(k, entry(0xAB), true, true),
        Some(false),
        "same-MAC Override=1 must be no-change, matching insert_if_changed"
    );
}

#[test]
fn insert_if_changed_still_overwrites_unconditionally_9893() {
    // The generic RX-learn leg still delegates with override=true: a differing
    // MAC always overwrites, preserving the pre-#9893 behavior outside ARP.
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    assert!(
        map.insert_if_changed(k, entry(0xCD)),
        "insert_if_changed must still overwrite a differing MAC"
    );
    assert_eq!(map.get(&k), Some(entry(0xCD)));
}

#[test]
fn arp_solicited_probe_evidence_is_one_shot_and_expires_10704() {
    let map = ShardedNeighborMap::new();
    let key = key_v4(7, 42);
    let probe_at = 1_000_000;

    map.record_neighbor_probe(key, probe_at);
    assert!(
        map.take_arp_reply_solicited(&key, probe_at + ARP_SOLICITED_WINDOW_NS),
        "a reply at the solicited-window boundary is accepted"
    );
    assert!(
        !map.take_arp_reply_solicited(&key, probe_at + ARP_SOLICITED_WINDOW_NS),
        "one probe authorizes exactly one reply"
    );

    map.record_neighbor_probe(key, probe_at);
    assert!(
        !map.take_arp_reply_solicited(&key, probe_at + ARP_SOLICITED_WINDOW_NS + 1),
        "expired solicitation evidence must not authorize an overwrite"
    );
}

#[test]
fn mac_bound_probe_token_authorizes_only_the_probed_mac_15097() {
    let map = ShardedNeighborMap::new();
    let key = key_v4(7, 42);
    let probe_at = 1_000_000u64;
    let held = entry(0xAB).mac;
    let refused = entry(0xCD).mac;
    let other = entry(0xEF).mac;

    // A token bound to the held MAC authorizes only that MAC.
    map.record_neighbor_probe_for_mac(key, Some(held), probe_at);
    assert!(map.peek_arp_reply_solicited_for_mac(&key, Some(held), probe_at));
    assert!(
        !map.peek_arp_reply_solicited_for_mac(&key, Some(refused), probe_at),
        "a probe of G must not authorize A"
    );
    assert!(!map.peek_arp_reply_solicited_for_mac(&key, Some(other), probe_at));
    assert!(
        map.peek_arp_reply_solicited(&key, probe_at),
        "existence peek still sees the token"
    );
    // Expiry applies to MAC-bound tokens identically.
    assert!(!map.peek_arp_reply_solicited_for_mac(
        &key,
        Some(held),
        probe_at + ARP_SOLICITED_WINDOW_NS + 1
    ));

    // A MAC-bound record never downgrades a key-only record.
    map.record_neighbor_probe(key, probe_at);
    map.record_neighbor_probe_for_mac(key, Some(held), probe_at);
    assert!(
        map.peek_arp_reply_solicited_for_mac(&key, Some(refused), probe_at),
        "key-only (local probe) authorization must survive a MAC-bound record"
    );

    // Clearing drops the token entirely (refused kernel probe).
    map.clear_neighbor_probe(&key);
    assert!(!map.peek_arp_reply_solicited(&key, probe_at));
    assert!(!map.peek_arp_reply_solicited_for_mac(&key, Some(held), probe_at));

    // #16505: the selective clear drops only MAC-bound tokens and
    // preserves a key-only local-probe token.
    map.record_neighbor_probe_for_mac(key, Some(held), probe_at);
    map.clear_mac_bound_neighbor_probe(&key);
    assert!(!map.peek_arp_reply_solicited(&key, probe_at), "MAC-bound token must be cleared");
    map.record_neighbor_probe(key, probe_at);
    map.clear_mac_bound_neighbor_probe(&key);
    assert!(
        map.peek_arp_reply_solicited_for_mac(&key, Some(refused), probe_at),
        "key-only local-probe token must survive the selective clear (#16505)"
    );
    map.clear_neighbor_probe(&key);
}

#[test]
fn arp_reply_cas_requires_solicitation_for_mac_override_10704() {
    let map = ShardedNeighborMap::new();
    let key = key_v4(7, 42);
    map.insert(key, entry(0xAB));
    let gen_before = map.insert_generation();
    let epoch_before = map.mac_change_epoch_for(&key);

    assert_eq!(
        map.insert_arp_reply_if_solicited_allows(key, entry(0xCD), false),
        None,
        "an unsolicited ARP reply must not override a live differing MAC"
    );
    assert_eq!(map.get(&key), Some(entry(0xAB)));
    assert_eq!(map.insert_generation(), gen_before);
    assert_eq!(map.mac_change_epoch_for(&key), epoch_before);
    assert_eq!(
        map.insert_arp_reply_if_solicited_allows(key, entry(0xCD), true),
        Some(true),
        "a solicited ARP reply must be able to converge a real MAC change"
    );
    assert_eq!(map.get(&key), Some(entry(0xCD)));
    assert_ne!(map.mac_change_epoch_for(&key), epoch_before);
}

// ---------------------------------------------------------------------------
// #9893 concurrency: the TOCTOU window the CAS closes, pinned three ways.
//
// A sequential test can never observe the window — `get` then
// `insert_if_changed` back-to-back behaves exactly like the CAS when no
// peer mutates between them. These cells force (hazard pin) or hammer
// (invariant pins) the interleave a sequential test cannot produce.
// ---------------------------------------------------------------------------

#[test]
fn ndp_separated_check_then_write_loses_update_9893() {
    use std::sync::Barrier;
    // HAZARD PIN (not the contract): replicates the pre-#9893 call-site
    // pattern — `get` (check) then `insert_if_changed` (write) across two
    // locks, using the same public primitives — with barriers forcing a
    // peer insert into the window. The racer checked empty, the peer
    // landed, the racer's deferred write clobbered it. This asserts the
    // buggy outcome to document what the window costs; production must
    // never do this — the CAS invariant cells below assert the peer always
    // wins under the same shape.
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 99);
    let cas_mac = entry(0xCA);
    let peer_mac = entry(0xBE);
    // Barriers live outside the scope so they outlive the spawned threads.
    let checked = Barrier::new(2);
    let peer_in = Barrier::new(2);
    std::thread::scope(|s| {
        s.spawn(|| {
            // Old-pattern check leg (Override=0): proceed unless a live
            // differing MAC already exists. Observes empty here.
            let blocked = map.get(&k).is_some_and(|e| e.mac != cas_mac.mac);
            checked.wait(); // open the window: peer inserts now
            peer_in.wait(); // peer done; racer writes (too late)
            if !blocked {
                map.insert_if_changed(k, cas_mac);
            }
        });
        checked.wait();
        map.insert(k, peer_mac); // legitimate peer learn lands in the window
        peer_in.wait();
    });
    assert_eq!(
        map.get(&k),
        Some(cas_mac),
        "hazard pin: separated check-then-write clobbers the peer insert \
         that landed in the window (the pre-#9893 lost update)"
    );
}

#[test]
fn ndp_cas_concurrent_peer_insert_never_lost_9893() {
    use std::sync::Barrier;
    // CAS INVARIANT under concurrency: an Override=0 CAS racing an
    // unconditional peer insert on an empty key can never clobber the peer.
    // Either order is correct — CAS-first means the peer overwrites it,
    // peer-first means the CAS observes the peer under its write lock and
    // refuses — so the final entry is ALWAYS the peer MAC. This holds
    // deterministically for the single-lock CAS every iteration; a separated
    // check-then-write fails it whenever the peer lands in the window (the
    // hazard cell above forces that interleave deterministically; this
    // hammer makes it overwhelmingly likely within the iteration budget).
    const ITERS: i32 = 300;
    let map = ShardedNeighborMap::new();
    let cas_mac = entry(0xCA);
    let peer_mac = entry(0xBE);
    let start = Barrier::new(2);
    let settled = Barrier::new(2);
    std::thread::scope(|s| {
        s.spawn(|| {
            for i in 0..ITERS {
                let k = key_v4(2000 + i, 42);
                start.wait();
                let _ = map.insert_ndp_na_if_override_allows(k, cas_mac, false, true);
                settled.wait();
            }
        });
        for i in 0..ITERS {
            let k = key_v4(2000 + i, 42);
            start.wait();
            map.insert(k, peer_mac);
            settled.wait();
        }
    });
    for i in 0..ITERS {
        let k = key_v4(2000 + i, 42);
        assert_eq!(
            map.get(&k),
            Some(peer_mac),
            "iter {i}: a concurrent Override=0 CAS must never clobber the \
             peer insert (atomic CAS always loses correctly to unconditional)"
        );
    }
}

#[test]
fn ndp_cas_empty_race_exactly_one_winner_9893() {
    use std::sync::{Barrier, Mutex};
    // CAS INVARIANT for the creation race: N Override=0 racers with distinct
    // MACs on an empty key — exactly one observes empty and inserts
    // (`Some(true)`); every other observes the winner under its write lock
    // and refuses (`None`, never `Some(false)` — no racer ever sees its own
    // MAC present). Deterministic for the single-lock CAS; a separated
    // check-then-write lets every racer that checked before the first write
    // insert, yielding multiple winners.
    const THREADS: usize = 8;
    const ITERS: i32 = 50;
    let map = ShardedNeighborMap::new();
    let results = Mutex::new(vec![vec![None; THREADS]; ITERS as usize]);
    let start = Barrier::new(THREADS);
    let settled = Barrier::new(THREADS);
    std::thread::scope(|s| {
        for tid in 0..THREADS {
            let map = &map;
            let results = &results;
            let start = &start;
            let settled = &settled;
            s.spawn(move || {
                let my_mac = entry(0xA0 + tid as u8);
                for i in 0..ITERS {
                    let k = key_v4(3000 + i, 77);
                    start.wait();
                    let r = map.insert_ndp_na_if_override_allows(k, my_mac, false, true);
                    results.lock().unwrap()[i as usize][tid] = r;
                    settled.wait();
                }
            });
        }
    });
    let results = results.lock().unwrap();
    for i in 0..ITERS {
        let k = key_v4(3000 + i, 77);
        let winners: Vec<usize> = (0..THREADS)
            .filter(|tid| results[i as usize][*tid] == Some(true))
            .collect();
        assert_eq!(
            winners.len(),
            1,
            "iter {i}: exactly one racer must win the empty-key race, got {}",
            winners.len()
        );
        for tid in 0..THREADS {
            if tid != winners[0] {
                assert_eq!(
                    results[i as usize][tid], None,
                    "iter {i} tid {tid}: losers must refuse (None), never no-change"
                );
            }
        }
        assert_eq!(
            map.get(&k),
            Some(entry(0xA0 + winners[0] as u8)),
            "iter {i}: the final entry must be the single winner's MAC"
        );
    }
}

/// #11069: unsolicited Override=1 must NOT replace a live differing LLA
/// (the unsolicited-NA hijack primitive) — it gets Override=0 semantics
/// and counts the refusal. Solicited Override=1 still converges failover.
#[test]
fn ndp_unsolicited_override1_refused_solicited_converges_11069() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 42);
    map.insert(k, entry(0xAB));
    assert_eq!(map.na_unsolicited_override_refusals(), 0);
    // Hijack attempt: unsolicited Override=1 vs live differing MAC.
    assert_eq!(
        map.insert_ndp_na_if_override_allows(k, entry(0xCD), true, false),
        None,
        "unsolicited Override=1 must refuse a live differing LLA"
    );
    assert_eq!(map.get(&k), Some(entry(0xAB)), "live entry untouched");
    // Single counting point: the map does NOT bump on refusal (that would
    // double-count with the caller's report); the report owns the count.
    assert_eq!(map.na_unsolicited_override_refusals(), 0);
    assert_eq!(map.note_na_unsolicited_override_refusal(), 1);
    assert_eq!(map.na_unsolicited_override_refusals(), 1);
    // Same-MAC unsolicited refresh is fine (no-change, uncounted).
    assert_eq!(
        map.insert_ndp_na_if_override_allows(k, entry(0xAB), true, false),
        Some(false)
    );
    // Legitimate failover: solicited Override=1 converges.
    assert_eq!(
        map.insert_ndp_na_if_override_allows(k, entry(0xCD), true, true),
        Some(true),
        "solicited Override=1 must converge"
    );
    assert_eq!(map.get(&k), Some(entry(0xCD)));
}

/// #19230: `insert_ndp_na_if_override_allows_at` atomically gates differing-MAC
/// updates (both dynamic and static-only) on BOTH wire O=1|S=1 AND an
/// unexpired, MAC-compatible firewall probe token. Covers empty-shard
/// lock-free fast-reject (`shard_probe_count`), missing token, expired token
/// in-place cleanup, `now_ns == 0` / `probed_at_ns == 0` fail-closed guards,
/// wrong MAC-bound token (preserved), wire O=0 / S=0 with live token (token
/// preserved), exact MAC-bound token, key-only token, static-only prior
/// protection, and one-shot consumption.
#[test]
fn ndp_na_at_requires_unexpired_matching_probe_token_19230() {
    let map = ShardedNeighborMap::new();
    let k = (7, IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x92)));
    let held = entry(0xAB);
    let cand = entry(0xCD);
    let third = entry(0xEF);
    let t0 = 10_000_000_000u64;

    map.insert(k, held);
    let epoch0 = map.mac_change_epoch_for(&k);
    assert_eq!(map.shard_probe_count(&k), 0);

    // 1) No token (empty-shard fast-reject): wire S=1|O=1 refused, no epoch bump.
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(k, cand, true, true, None, t0),
        None
    );
    assert_eq!(map.get(&k), Some(held));
    assert_eq!(map.mac_change_epoch_for(&k), epoch0);
    assert_eq!(map.shard_probe_count(&k), 0);

    // 2) Expired key-only token: refused AND cleaned up in place (`shard_probe_count == 0`).
    map.record_neighbor_probe(k, t0);
    assert_eq!(map.shard_probe_count(&k), 1);
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(
            k,
            cand,
            true,
            true,
            None,
            t0 + ARP_SOLICITED_WINDOW_NS + 1
        ),
        None
    );
    assert_eq!(map.get(&k), Some(held));
    assert_eq!(map.mac_change_epoch_for(&k), epoch0);
    assert_eq!(
        map.shard_probe_count(&k),
        0,
        "expired probe token must be cleaned up in place"
    );

    // 3) Fail-closed clock sentinel guards: `probed_at_ns == 0` fails closed
    //    even when `now_ns` is strictly within `ARP_SOLICITED_WINDOW_NS`,
    //    and `now_ns == 0` fails closed WITHOUT evicting a live token.
    map.record_neighbor_probe(k, 0);
    assert_eq!(map.shard_probe_count(&k), 1);
    assert!(
        !map.peek_arp_reply_solicited(&k, 1_000),
        "probed_at_ns == 0 sentinel must fail closed inside window"
    );
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(k, cand, true, true, None, 1_000),
        None,
        "probed_at_ns == 0 sentinel must never authorize overwrite"
    );
    assert_eq!(map.shard_probe_count(&k), 1);
    map.clear_neighbor_probe(&k);
    assert_eq!(map.shard_probe_count(&k), 0);

    map.record_neighbor_probe(k, t0);
    assert_eq!(map.shard_probe_count(&k), 1);
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(k, cand, true, true, None, 0),
        None,
        "now_ns == 0 clock sentinel must fail closed"
    );
    assert_eq!(
        map.shard_probe_count(&k),
        1,
        "now_ns == 0 fail-closed must NOT evict a live probe token"
    );
    map.clear_neighbor_probe(&k);
    assert_eq!(map.shard_probe_count(&k), 0);

    // 4) Live MAC-bound token for `held`: differing `cand` refused, token kept.
    map.record_neighbor_probe_for_mac(k, Some(held.mac), t0);
    assert_eq!(map.shard_probe_count(&k), 1);
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(k, cand, true, true, None, t0 + 100),
        None
    );
    assert!(map.peek_arp_reply_solicited_for_mac(&k, Some(held.mac), t0 + 100));
    assert_eq!(map.shard_probe_count(&k), 1);

    // 5) Live key-only token, but wire O=0 or wire S=0: refused, token kept.
    map.record_neighbor_probe(k, t0 + 100);
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(k, cand, false, true, None, t0 + 101),
        None
    );
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(k, cand, true, false, None, t0 + 102),
        None
    );
    assert!(map.peek_arp_reply_solicited_for_mac(&k, Some(cand.mac), t0 + 102));
    assert_eq!(map.shard_probe_count(&k), 1);

    // 6) Wire S=1|O=1 with live key-only token: converges and consumes token.
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(k, cand, true, true, None, t0 + 103),
        Some(true)
    );
    assert_eq!(map.get(&k), Some(cand));
    assert_eq!(map.mac_change_epoch_for(&k), epoch0 + 1);
    assert!(!map.peek_arp_reply_solicited(&k, t0 + 103));
    assert_eq!(map.shard_probe_count(&k), 0);

    // 7) Immediate second S=1|O=1 without a new probe: refused.
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(k, third, true, true, None, t0 + 104),
        None
    );
    assert_eq!(map.get(&k), Some(cand));

    // 8) Exact MAC-bound token for `third`: authorizes `third` and consumes.
    map.record_neighbor_probe_for_mac(k, Some(third.mac), t0 + 200);
    assert_eq!(map.shard_probe_count(&k), 1);
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(k, third, true, true, None, t0 + 201),
        Some(true)
    );
    assert_eq!(map.get(&k), Some(third));
    assert_eq!(map.mac_change_epoch_for(&k), epoch0 + 2);
    assert!(!map.peek_arp_reply_solicited(&k, t0 + 201));
    assert_eq!(map.shard_probe_count(&k), 0);

    // 9) Static-only prior (absent from dynamic_neighbors): differing MAC
    //    refused without probe, same-MAC returns Some(false) without inserting
    //    or consuming token, differing MAC with probe inserts and bumps epoch.
    let k_static = (7, IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x95)));
    let static_epoch0 = map.mac_change_epoch_for(&k_static);
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(
            k_static,
            cand,
            true,
            true,
            Some(held.mac),
            t0 + 300
        ),
        None
    );
    assert_eq!(map.get(&k_static), None);
    assert_eq!(map.mac_change_epoch_for(&k_static), static_epoch0);

    map.record_neighbor_probe(k_static, t0 + 300);
    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(
            k_static,
            held,
            true,
            true,
            Some(held.mac),
            t0 + 301
        ),
        Some(false),
        "same-MAC NA on static-only row is a no-op and preserves probe token"
    );
    assert_eq!(map.get(&k_static), None);
    assert_eq!(map.shard_probe_count(&k_static), 1);

    assert_eq!(
        map.insert_ndp_na_if_override_allows_at(
            k_static,
            cand,
            true,
            true,
            Some(held.mac),
            t0 + 302
        ),
        Some(true)
    );
    assert_eq!(map.get(&k_static), Some(cand));
    assert_eq!(map.mac_change_epoch_for(&k_static), static_epoch0 + 1);
    assert_eq!(map.shard_probe_count(&k_static), 0);
}

/// #19230 concurrency pin: ONE key-only probe token raced by two concurrent
/// threads delivering differing wire `S=1|O=1` NAs MUST authorize at most ONE
/// winner — atomic check+consume under `shards[idx] -> arp_solicited_at[idx]`
/// eliminates the peek-vs-take TOCTOU.
#[test]
fn ndp_na_at_concurrent_probe_token_single_winner_19230() {
    use std::sync::{Barrier, Mutex};

    const THREADS: usize = 2;
    const ITERS: u16 = 64;
    let map = ShardedNeighborMap::new();
    let held = entry(0x10);
    let t0 = 50_000_000_000u64;
    let start = Barrier::new(THREADS);
    let settled = Barrier::new(THREADS);
    let results: Mutex<Vec<[Option<bool>; THREADS]>> =
        Mutex::new(vec![[None; THREADS]; ITERS as usize]);

    let mut expected_bumps_per_shard = [0u32; NUM_SHARDS];
    for i in 0..ITERS {
        let k = (
            7,
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x19, i + 1)),
        );
        map.insert(k, held);
        map.record_neighbor_probe(k, t0);
        expected_bumps_per_shard[ShardedNeighborMap::shard_index(&k)] += 1;
    }
    let epochs_before: [u32; NUM_SHARDS] = std::array::from_fn(|s| map.shard_mac_epoch(s));

    std::thread::scope(|s| {
        for tid in 0..THREADS {
            let map = &map;
            let results = &results;
            let start = &start;
            let settled = &settled;
            s.spawn(move || {
                let my_mac = entry(0xB0 + tid as u8);
                for i in 0..ITERS {
                    let k = (
                        7,
                        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x19, i + 1)),
                    );
                    start.wait();
                    let r = map.insert_ndp_na_if_override_allows_at(
                        k,
                        my_mac,
                        true,
                        true,
                        None,
                        t0 + 1,
                    );
                    results.lock().unwrap()[i as usize][tid] = r;
                    settled.wait();
                }
            });
        }
    });

    let results = results.lock().unwrap();
    for i in 0..ITERS {
        let k = (
            7,
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x19, i + 1)),
        );
        let winners: Vec<usize> = (0..THREADS)
            .filter(|tid| results[i as usize][*tid] == Some(true))
            .collect();
        assert_eq!(
            winners.len(),
            1,
            "iter {i}: exactly one racer must consume the one-shot probe token"
        );
        let loser = 1 - winners[0];
        assert_eq!(
            results[i as usize][loser], None,
            "iter {i}: loser must be refused (None)"
        );
        assert_eq!(
            map.get(&k),
            Some(entry(0xB0 + winners[0] as u8)),
            "iter {i}: final entry must remain the sole winner's MAC"
        );
        assert!(!map.peek_arp_reply_solicited(&k, t0 + 1));
    }
    for s in 0..NUM_SHARDS {
        assert_eq!(
            map.shard_mac_epoch(s) - epochs_before[s],
            expected_bumps_per_shard[s],
            "shard {s}: epoch must bump exactly once per key winner, never for refused losers"
        );
    }
}

/// #19230 HPC layout pin: gating XSK NDP-NA on firewall-side probe evidence
/// reuses `arp_solicited_at` with zero extra fields on `ProbedNeighbor` or
/// `NeighborRecord`.
#[test]
fn neighbor_record_and_probed_neighbor_size_invariants_19230() {
    assert!(
        std::mem::size_of::<ProbedNeighbor>() <= 16,
        "ProbedNeighbor grew beyond 16 bytes: {}",
        std::mem::size_of::<ProbedNeighbor>()
    );
    assert!(
        std::mem::size_of::<NeighborRecord>() <= 32,
        "NeighborRecord grew beyond 32 bytes: {}",
        std::mem::size_of::<NeighborRecord>()
    );
}

#[test]
fn epoch_version_tracks_mac_changes_and_removals_without_bumping_on_same_mac() {
    let map = ShardedNeighborMap::new();
    let k = key_v4(7, 55);
    assert_eq!(map.epoch_version(), 1, "epoch_version must start at 1");

    // First insert does not bump shard epoch or epoch_version.
    map.insert(k, entry(0x11));
    assert_eq!(map.epoch_version(), 1);

    // Same-MAC refresh keeps epoch_version constant.
    assert!(!map.insert_if_changed(k, entry(0x11)));
    assert_eq!(map.epoch_version(), 1);

    // Differing-MAC replacement bumps shard epoch and epoch_version.
    assert!(map.insert_if_changed(k, entry(0x22)));
    assert_eq!(map.epoch_version(), 2);

    // Removing an existing key bumps epoch_version.
    map.remove(&k);
    assert_eq!(map.epoch_version(), 3);

    // Removing an already-absent key keeps epoch_version constant.
    map.remove(&k);
    assert_eq!(map.epoch_version(), 3);
}
