// Extracted from `types/cos.rs` to keep `types/cos.rs` well below the 2000-LOC
// modularity ceiling while preserving the exact `afxdp::types::cos::flow_fair_state_tests::*`
// test module path.

use super::*;

/// #1755: `new_boxed` must initialise every field to byte-for-byte the
/// same value as the by-value `new()` constructor. This is the
/// field-equivalence guard for the unsafe `MaybeUninit` builder — if a
/// field is added to `FlowFairState` and not written in `new_boxed`,
/// `assume_init` would read uninitialised memory; this test (run under
/// `cargo +nightly miri`) catches that as UB, and even without miri it
/// catches a value mismatch.
#[test]
fn new_boxed_matches_new_field_for_field() {
    let seed = 0x1234_5678_9abc_def0_u64;
    let owned = FlowFairState::new(seed);
    let boxed = FlowFairState::new_boxed(seed);

    assert_eq!(boxed.queue_vtime, owned.queue_vtime);
    assert_eq!(boxed.flow_hash_seed, owned.flow_hash_seed);
    assert_eq!(boxed.flow_hash_seed, seed);
    assert_eq!(boxed.active_flow_buckets, owned.active_flow_buckets);
    assert_eq!(boxed.active_flow_buckets_peak, owned.active_flow_buckets_peak);
    assert_eq!(boxed.flow_bucket_bytes, owned.flow_bucket_bytes);
    assert_eq!(
        boxed.flow_bucket_head_finish_bytes,
        owned.flow_bucket_head_finish_bytes
    );
    assert_eq!(
        boxed.flow_bucket_tail_finish_bytes,
        owned.flow_bucket_tail_finish_bytes
    );
    assert_eq!(boxed.flow_bucket_tx_bytes, owned.flow_bucket_tx_bytes);
    assert_eq!(boxed.flow_bucket_observed_bps, owned.flow_bucket_observed_bps);
    assert_eq!(boxed.flow_bucket_last_tx_ns, owned.flow_bucket_last_tx_ns);
    assert_eq!(boxed.flow_bucket_pending_bytes, owned.flow_bucket_pending_bytes);
    assert_eq!(boxed.recent_cur_bits, owned.recent_cur_bits);
    assert_eq!(boxed.recent_prev_bits, owned.recent_prev_bits);
    assert_eq!(boxed.recent_window_start_ns, owned.recent_window_start_ns);
    assert_eq!(boxed.recent_active_flows, owned.recent_active_flows);
    assert_eq!(
        boxed.admission_limits_cache.get(),
        owned.admission_limits_cache.get()
    );
    assert_eq!(boxed.bucket_cache_seed, owned.bucket_cache_seed);
    assert_eq!(boxed.bucket_cache, owned.bucket_cache);

    // Collection fields: every bucket queue is a real, empty VecDeque;
    // the pop-snapshot stack is empty with the preallocated capacity.
    assert_eq!(boxed.flow_bucket_items.len(), COS_FLOW_FAIR_BUCKETS);
    assert!(boxed.flow_bucket_items.iter().all(|q| q.is_empty()));
    assert!(boxed.pop_snapshot_stack.is_empty());
    // `with_capacity` guarantees AT LEAST the requested capacity; match
    // the same `>=` contract `owned` (via `new()`) satisfies rather than
    // pinning an exact value the allocator is free to round up.
    assert!(boxed.pop_snapshot_stack.capacity() >= TX_BATCH_SIZE);
    assert!(owned.pop_snapshot_stack.capacity() >= TX_BATCH_SIZE);

    // FlowRrRing zero-init equivalence (POD).
    assert!(boxed.flow_rr_buckets.is_empty());
    assert_eq!(boxed.flow_rr_buckets.len(), owned.flow_rr_buckets.len());
    assert_eq!(boxed.flow_rr_buckets.front(), owned.flow_rr_buckets.front());
}

/// Exercise the collection fields enough to prove they are genuinely
/// initialised (a zeroed VecDeque would UB/abort here, not silently
/// pass) — reserve/push on a couple of buckets and the snapshot stack.
#[test]
fn new_boxed_collections_are_usable() {
    let mut boxed = FlowFairState::new_boxed(7);
    // Reserving + reading capacity touches the VecDeque's internal
    // raw-vec pointer/cap; a zeroed VecDeque would be invalid here.
    boxed.flow_bucket_items[0].reserve(4);
    boxed.flow_bucket_items[COS_FLOW_FAIR_BUCKETS - 1].reserve(4);
    assert!(boxed.flow_bucket_items[0].capacity() >= 4);
    assert!(boxed.flow_bucket_items[COS_FLOW_FAIR_BUCKETS - 1].capacity() >= 4);
    assert_eq!(boxed.flow_bucket_items[0].len(), 0);

    boxed.pop_snapshot_stack.push(CoSQueuePopSnapshot {
        bucket: 3,
        pre_pop_head_finish: 10,
        pre_pop_tail_finish: 20,
        pre_pop_queue_vtime: 30,
    });
    assert_eq!(boxed.pop_snapshot_stack.len(), 1);
    assert_eq!(boxed.pop_snapshot_stack[0].bucket, 3);
    // Dropping `boxed` here drops all 4096 VecDeques + the Vec; under
    // miri this proves every collection field is a valid drop target.
}

#[test]
fn flow_fair_recent_active_flows_persists_across_low_sojourn_drain_and_decays_when_idle() {
    let mut ff = FlowFairState::new_boxed(0x55aa);
    let t0 = 10_000_000u64;
    for b in [3usize, 17, 65, 4095] {
        ff.note_recent_flow_bucket(b, t0);
    }
    // Even after all 4 buckets drain to empty (`active_flow_buckets == 0`),
    // the 2-4 ms sliding window preserves the 4-flow count.
    assert_eq!(ff.active_flow_buckets, 0);
    assert_eq!(ff.recent_active_flows_at(t0 + 100_000), 4);
    assert_eq!(ff.recent_active_flows_at(t0 + 1_900_000), 4);
    // Crossing one half-window (2 ms) rotates cur -> prev, keeping count = 4.
    assert_eq!(
        ff.recent_active_flows_at(t0 + COS_RECENT_FLOW_HALF_WINDOW_NS),
        4
    );
    // Re-marking an already-counted flow in the second half-window must NOT double-count.
    ff.note_recent_flow_bucket(17, t0 + COS_RECENT_FLOW_HALF_WINDOW_NS + 200_000);
    assert_eq!(
        ff.recent_active_flows_at(t0 + COS_RECENT_FLOW_HALF_WINDOW_NS + 500_000),
        4
    );
    // Advancing one more half-window drops the 3 idle flows and keeps only bucket 17.
    assert_eq!(
        ff.recent_active_flows_at(t0 + 2 * COS_RECENT_FLOW_HALF_WINDOW_NS + 100_000),
        1
    );
    // Going completely idle for >= 2 half-windows (4+ ms) decays cleanly to 0.
    assert_eq!(
        ff.recent_active_flows_at(t0 + 5 * COS_RECENT_FLOW_HALF_WINDOW_NS),
        0
    );
    // Synthetic now_ns == 0 always returns exact `active_flow_buckets`.
    ff.note_recent_flow_bucket(9, t0 + 6 * COS_RECENT_FLOW_HALF_WINDOW_NS);
    assert_eq!(ff.recent_active_flows_at(0), 0);
}

#[test]
fn flow_fair_bucket_cache_matches_exact_hash_and_invalidates_on_seed_change() {
    use crate::afxdp::cos::cos_flow_bucket_index;
    use crate::session::{SessionKey, TunnelDiscriminator};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let mut ff = FlowFairState::new_boxed(0x1111_2222_3333_4444);
    let compute_calls = std::cell::Cell::new(0usize);
    let run = |ff: &mut FlowFairState, key: Option<&SessionKey>| {
        ff.cached_flow_bucket_index_with(key, |seed, k| {
            compute_calls.set(compute_calls.get() + 1);
            cos_flow_bucket_index(seed, k)
        })
    };

    let k_v4 = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 100)),
        src_port: 40001,
        dst_port: 5201,
        discriminator: TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let expected = cos_flow_bucket_index(ff.flow_hash_seed, Some(&k_v4));
    assert_eq!(run(&mut ff, Some(&k_v4)), expected);
    assert_eq!(compute_calls.get(), 1);
    // Second lookup MUST hit cache (0 recomputations).
    assert_eq!(run(&mut ff, Some(&k_v4)), expected);
    assert_eq!(compute_calls.get(), 1);

    // #9645: non-zero routing_domain or discriminator bypasses IPv4 default cache.
    let mut k_domain = k_v4.clone();
    k_domain.routing_domain = 42;
    assert_eq!(
        run(&mut ff, Some(&k_domain)),
        cos_flow_bucket_index(ff.flow_hash_seed, Some(&k_domain))
    );
    assert_eq!(compute_calls.get(), 2);

    // IPv6 also matches exact hash.
    let k_v6 = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        src_port: 40001,
        dst_port: 5201,
        discriminator: TunnelDiscriminator::None,
        routing_domain: 0,
    };
    assert_eq!(
        run(&mut ff, Some(&k_v6)),
        cos_flow_bucket_index(ff.flow_hash_seed, Some(&k_v6))
    );

    // Changing flow_hash_seed MUST invalidate the cache (#15099).
    ff.flow_hash_seed = 0x9999_8888_7777_6666;
    let new_expected = cos_flow_bucket_index(ff.flow_hash_seed, Some(&k_v4));
    let before = compute_calls.get();
    assert_eq!(run(&mut ff, Some(&k_v4)), new_expected);
    assert_eq!(compute_calls.get(), before + 1);
}
