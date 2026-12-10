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
