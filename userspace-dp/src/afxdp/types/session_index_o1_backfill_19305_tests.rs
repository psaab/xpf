//! #19305: RED-on-revert complexity and semantics tests for strictly O(1)
//! worst-case `SharedNatAmbiguityIndex` unrecorded-claim backfill, dequeue,
//! forget, remember, and `reset_to_owner` operations.

use super::*;
use crate::session::{SESSION_KEY_EQ_COMPARISONS_FOR_TEST, SESSION_KEY_HASHES_FOR_TEST};
use std::net::{IpAddr, Ipv4Addr};

fn session_key_19305(tag: u8, id: u32) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::afxdp::PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(
            10,
            tag,
            ((id >> 8) & 0xff) as u8,
            (id & 0xff) as u8,
        )),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, ((id >> 16) & 0xff) as u8)),
        src_port: 10_000 + (id % 50_000) as u16,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn measure_key_work<R>(f: impl FnOnce() -> R) -> (R, u64, u64) {
    let hashes_before = SESSION_KEY_HASHES_FOR_TEST.with(|c| c.get());
    let eqs_before = SESSION_KEY_EQ_COMPARISONS_FOR_TEST.with(|c| c.get());
    let res = f();
    let hashes = SESSION_KEY_HASHES_FOR_TEST.with(|c| c.get()) - hashes_before;
    let eqs = SESSION_KEY_EQ_COMPARISONS_FOR_TEST.with(|c| c.get()) - eqs_before;
    (res, hashes, eqs)
}

fn populate_32k_19305() -> (SharedNatAmbiguityIndex, Vec<(SessionKey, SessionKey)>) {
    let total = SharedNatAmbiguityIndex::MAX_KEYS + SharedNatAmbiguityIndex::MAX_UNRECORDED;
    let mut idx = SharedNatAmbiguityIndex::default();
    let mut pairs = Vec::with_capacity(total);
    for i in 0..total as u32 {
        let alias = session_key_19305(1, i);
        let owner = session_key_19305(2, i);
        idx.observe(alias.clone(), owner.clone());
        pairs.push((alias, owner));
    }
    assert_eq!(idx.len(), SharedNatAmbiguityIndex::MAX_KEYS);
    assert!(idx.saturated());
    assert_eq!(
        idx.unrecorded_len(),
        SharedNatAmbiguityIndex::MAX_UNRECORDED
    );
    assert_eq!(
        idx.unrecorded_nodes.len(),
        SharedNatAmbiguityIndex::MAX_UNRECORDED
    );
    (idx, pairs)
}

#[test]
fn backfill_on_recorded_close_is_o1_at_32k_19305() {
    let (mut idx, pairs) = populate_32k_19305();
    let cap = SharedNatAmbiguityIndex::MAX_KEYS;

    // Removing one recorded entry frees one alias slot and must backfill only
    // the single oldest queued entry in O(1), not re-walk/re-enqueue all 16,384
    // queued claims.
    let (_, hashes, eqs) = measure_key_work(|| {
        idx.forget_owner(&pairs[0].0, &pairs[0].1);
    });
    assert_eq!(
        idx.len(),
        cap,
        "freed slot must be filled from unrecorded FIFO"
    );
    assert_eq!(idx.unrecorded_len(), cap - 1);
    assert!(
        hashes <= 64 && eqs <= 64,
        "closing 1 recorded entry with 16,384 queued must be O(1); got hashes={hashes} eqs={eqs}"
    );

    // Draining all remaining 16,383 recorded entries must stay O(1) per close
    // (O(N) total) and backfill the 16,384 queued entries in FIFO order.
    let (_, drain_hashes, drain_eqs) = measure_key_work(|| {
        for (alias, owner) in &pairs[1..cap] {
            idx.forget_owner(alias, owner);
        }
    });
    assert_eq!(idx.len(), cap);
    assert_eq!(idx.unrecorded_len(), 0);
    assert!(
        drain_hashes <= (cap as u64) * 32 && drain_eqs <= (cap as u64) * 32,
        "draining {cap} recorded entries must be O(N), not O(N^2); got hashes={drain_hashes} eqs={drain_eqs}"
    );

    // Drop one more entry to leave saturation and verify every remaining
    // originally-queued entry is uniquely resolvable.
    idx.forget_owner(&pairs[cap].0, &pairs[cap].1);
    assert!(!idx.saturated());
    assert_eq!(idx.len(), cap - 1);
    for (alias, owner) in &pairs[(cap + 1)..] {
        assert!(
            idx.is_unique_for(alias, owner),
            "backfilled saturation-era claim must resolve uniquely after recovery"
        );
    }
}

#[test]
fn dequeue_queued_close_is_o1_at_32k_19305() {
    let (mut idx, pairs) = populate_32k_19305();
    let cap = SharedNatAmbiguityIndex::MAX_KEYS;

    // Close queued entries at the back, middle, and front of the FIFO.
    for (label, pos) in [
        ("back", pairs.len() - 1),
        ("middle", cap + cap / 2),
        ("front", cap),
    ] {
        let before = idx.unrecorded_len();
        let (_, hashes, eqs) = measure_key_work(|| {
            idx.forget_owner(&pairs[pos].0, &pairs[pos].1);
        });
        assert_eq!(
            idx.unrecorded_len(),
            before - 1,
            "{label} close must drop live queued count"
        );
        assert!(
            hashes <= 64 && eqs <= 64,
            "closing queued entry ({label}) must be O(1) without VecDeque::retain; got hashes={hashes} eqs={eqs}"
        );
    }

    // Now close one recorded entry: the deleted front entry (`cap`) was
    // unlinked immediately, so `cap + 1` backfills on pop #1 in O(1).
    let (_, hashes, eqs) = measure_key_work(|| {
        idx.forget_owner(&pairs[0].0, &pairs[0].1);
    });
    assert_eq!(idx.len(), cap);
    assert_eq!(idx.unrecorded_len(), cap - 4);
    assert!(
        hashes <= 64 && eqs <= 64,
        "backfill after front removal must stay O(1); got hashes={hashes} eqs={eqs}"
    );

    // Drop the remaining recorded fill so we can inspect the surviving entries.
    for (alias, owner) in &pairs[1..cap] {
        idx.forget_owner(alias, owner);
    }
    assert!(!idx.saturated());
    assert_eq!(idx.unrecorded_len(), 0);
    for pos in [cap, cap + cap / 2, pairs.len() - 1] {
        assert!(
            !idx.is_unique_for(&pairs[pos].0, &pairs[pos].1) && !idx.contains(&pairs[pos].0),
            "removed queued claim at {pos} must never be resurrected"
        );
    }
    assert!(idx.is_unique_for(&pairs[cap + 1].0, &pairs[cap + 1].1));
}

#[test]
fn pinned_front_ha_burst_close_is_strictly_o1_worst_case_19305() {
    let (mut idx, pairs) = populate_32k_19305();
    let cap = SharedNatAmbiguityIndex::MAX_KEYS;
    let last_pos = pairs.len() - 1;

    // Pin `pairs[cap]` at the head and close all 16,382 middle entries behind
    // it (`cap + 1 .. last_pos`). With lazy tombstones this leaves 16,382 dead
    // slots trapped behind `pairs[cap]`; with the intrusive arena DLL every
    // single unlink is strictly O(1) and leaves zero tombstones.
    for pos in (cap + 1)..last_pos {
        let (_, hashes, eqs) = measure_key_work(|| {
            idx.forget_owner(&pairs[pos].0, &pairs[pos].1);
        });
        assert!(
            hashes <= 64 && eqs <= 64,
            "middle close at {pos} must be strictly O(1); got hashes={hashes} eqs={eqs}"
        );
    }
    assert_eq!(idx.unrecorded_len(), 2);

    // Close the pinned front entry (`pairs[cap]`), leaving only `pairs[last_pos]`.
    let (_, front_hashes, front_eqs) = measure_key_work(|| {
        idx.forget_owner(&pairs[cap].0, &pairs[cap].1);
    });
    assert_eq!(idx.unrecorded_len(), 1);
    assert!(
        front_hashes <= 64 && front_eqs <= 64,
        "closing pinned front entry must be strictly O(1); got hashes={front_hashes} eqs={front_eqs}"
    );

    // Close one recorded entry (`pairs[0]`): backfill must pop `pairs[last_pos]`
    // directly in O(1) worst-case — never scanning 16,382 tombstones under the
    // global mutex.
    let (_, backfill_hashes, backfill_eqs) = measure_key_work(|| {
        idx.forget_owner(&pairs[0].0, &pairs[0].1);
    });
    assert_eq!(idx.len(), cap);
    assert_eq!(idx.unrecorded_len(), 0);
    assert!(
        backfill_hashes <= 64 && backfill_eqs <= 64,
        "backfill after 16,382 middle closes + front close must be strictly O(1) worst-case; got hashes={backfill_hashes} eqs={backfill_eqs}"
    );

    // Drop one more fill entry to leave saturation and confirm `pairs[last_pos]`
    // is the surviving backfilled alias.
    idx.forget_owner(&pairs[1].0, &pairs[1].1);
    assert!(!idx.saturated());
    assert!(idx.is_unique_for(&pairs[last_pos].0, &pairs[last_pos].1));
}

#[test]
fn forget_and_remember_do_not_scan_unrecorded_queue_19305() {
    let (mut idx, pairs) = populate_32k_19305();
    let cap = SharedNatAmbiguityIndex::MAX_KEYS;

    // 1. `forget` on a queued alias must be O(1) (no `unrecorded.retain` /
    // `unrecorded_set.retain`).
    let queued_pos = cap + cap / 2;
    let (_, hashes, eqs) = measure_key_work(|| {
        idx.forget(&pairs[queued_pos].0);
    });
    assert_eq!(idx.unrecorded_len(), cap - 1);
    assert!(
        hashes <= 64 && eqs <= 64,
        "forget(queued) must be O(1); got hashes={hashes} eqs={eqs}"
    );

    // 2. `forget` on an absent alias must also be O(1) (never scan retained
    // set/deque capacity).
    let absent = session_key_19305(9, 1);
    let (_, hashes, eqs) = measure_key_work(|| {
        idx.forget(&absent);
    });
    assert_eq!(idx.unrecorded_len(), cap - 1);
    assert!(
        hashes <= 32 && eqs <= 32,
        "forget(absent) must be O(1); got hashes={hashes} eqs={eqs}"
    );

    // 3. #20094: `forget` on a recorded alias frees one alias slot and
    // immediately backfills one queued claim in O(1) (no stranded queue).
    let (_, hashes, eqs) = measure_key_work(|| {
        idx.forget(&pairs[0].0);
    });
    assert_eq!(idx.len(), cap);
    assert!(idx.saturated());
    assert_eq!(idx.unrecorded_len(), cap - 2);
    assert!(
        hashes <= 64 && eqs <= 64,
        "forget(recorded) with O(1) backfill must stay O(1); got hashes={hashes} eqs={eqs}"
    );

    // 4. Directly open one alias slot without backfill to exercise `remember()`'s
    // defensive `!saturated() && unrecorded > 0` branch: a brand-new alias must
    // check per-key queued membership in O(1) (no `unrecorded.iter().any`)
    // and queue the newcomer behind waiting claims instead of stealing capacity.
    assert!(idx.aliases.remove(&pairs[1].0).is_some());
    assert_eq!(idx.len(), cap - 1);
    assert!(!idx.saturated());
    let newcomer_alias = session_key_19305(9, 2);
    let newcomer_owner = session_key_19305(10, 2);
    let (_, hashes, eqs) = measure_key_work(|| {
        idx.observe(newcomer_alias.clone(), newcomer_owner.clone());
    });
    assert_eq!(
        idx.len(),
        cap - 1,
        "new alias must not steal capacity while queued claims wait"
    );
    assert_eq!(idx.unrecorded_len(), cap - 1);
    assert!(!idx.is_unique_for(&newcomer_alias, &newcomer_owner));
    assert!(
        hashes <= 64 && eqs <= 64,
        "remember() fairness check must be O(1); got hashes={hashes} eqs={eqs}"
    );

    // 5. `observe` of a TAIL already-queued alias while `!saturated()` is
    // allowed to install its alias record immediately (the `track_owner`
    // backfill exception) and must be O(1) without scanning from the head.
    let tail_queued = pairs.len() - 1;
    let (_, hashes, eqs) = measure_key_work(|| {
        idx.observe(pairs[tail_queued].0.clone(), pairs[tail_queued].1.clone());
    });
    assert_eq!(idx.len(), cap);
    assert_eq!(idx.unrecorded_len(), cap - 2);
    assert!(
        hashes <= 64 && eqs <= 64,
        "remember() queued-alias tail exception must be O(1); got hashes={hashes} eqs={eqs}"
    );
}

#[test]
fn re_enqueue_after_dequeue_preserves_fifo_order_19305() {
    let cap = SharedNatAmbiguityIndex::MAX_KEYS;
    let mut idx = SharedNatAmbiguityIndex::default();
    let mut fill = Vec::with_capacity(cap);
    for i in 0..cap as u32 {
        let alias = session_key_19305(1, i);
        let owner = session_key_19305(2, i);
        idx.observe(alias.clone(), owner.clone());
        fill.push((alias, owner));
    }
    assert!(idx.saturated());

    let (x_a, x_o) = (session_key_19305(3, 1), session_key_19305(4, 1));
    let (a_a, a_o) = (session_key_19305(3, 2), session_key_19305(4, 2));
    let (b_a, b_o) = (session_key_19305(3, 3), session_key_19305(4, 3));

    // Queue order: [X, A, B].
    idx.observe(x_a.clone(), x_o.clone());
    idx.observe(a_a.clone(), a_o.clone());
    idx.observe(b_a.clone(), b_o.clone());
    assert_eq!(idx.unrecorded_len(), 3);

    // Remove A and re-enqueue A: live FIFO order MUST now be [X, B, A].
    idx.forget_owner(&a_a, &a_o);
    assert_eq!(idx.unrecorded_len(), 2);
    idx.observe(a_a.clone(), a_o.clone());
    assert_eq!(idx.unrecorded_len(), 3);

    // Free slot 0 -> X backfills; live queue = [B, A].
    idx.forget_owner(&fill[0].0, &fill[0].1);
    assert_eq!(idx.len(), cap);
    assert_eq!(idx.unrecorded_len(), 2);

    // Free slot 1 -> B MUST backfill ahead of re-enqueued A.
    idx.forget_owner(&fill[1].0, &fill[1].1);
    assert_eq!(idx.len(), cap);
    assert_eq!(idx.unrecorded_len(), 1);
    assert!(
        !idx.is_queued_unrecorded(&b_a) && idx.is_queued_unrecorded(&a_a),
        "B must have been backfilled ahead of re-enqueued A"
    );

    // #20094: `forget(B)` frees B's slot and immediately backfills A (no stranded queue).
    idx.forget(&b_a);
    assert_eq!(idx.len(), cap);
    assert_eq!(idx.unrecorded_len(), 0);
    assert!(!idx.is_queued_unrecorded(&a_a));

    // Free one more fill slot -> index drops below saturation and X/A resolve uniquely.
    idx.forget_owner(&fill[2].0, &fill[2].1);
    assert!(!idx.saturated());
    assert_eq!(idx.unrecorded_len(), 0);
    assert!(idx.is_unique_for(&x_a, &x_o));
    assert!(idx.is_unique_for(&a_a, &a_o));
    assert!(!idx.is_unique_for(&b_a, &b_o));
}

#[test]
fn wire_forget_backfills_queued_claims_and_unblocks_new_aliases_20094() {
    let cap = SharedNatAmbiguityIndex::MAX_KEYS;
    let mut idx = SharedNatAmbiguityIndex::default();
    let mut fill = Vec::with_capacity(cap);
    for i in 0..cap as u32 {
        let alias = session_key_19305(21, i);
        let owner = session_key_19305(22, i);
        idx.observe(alias.clone(), owner.clone());
        fill.push((alias, owner));
    }
    assert!(idx.saturated());

    // While saturated, observe two overflow wire aliases.
    let (sat_a1, sat_o1) = (session_key_19305(23, 1), session_key_19305(24, 1));
    let (sat_a2, sat_o2) = (session_key_19305(23, 2), session_key_19305(24, 2));
    idx.observe(sat_a1.clone(), sat_o1.clone());
    idx.observe(sat_a2.clone(), sat_o2.clone());
    assert_eq!(idx.unrecorded_len(), 2);

    // Wire-side retirement calls `forget` (not `forget_owner`). Retiring 4 fill
    // entries must backfill BOTH saturated-era aliases and leave spare room
    // below saturation with an empty unrecorded queue.
    idx.forget(&fill[0].0);
    idx.forget(&fill[1].0);
    idx.forget(&fill[2].0);
    idx.forget(&fill[3].0);
    assert!(!idx.saturated());
    assert_eq!(idx.len(), cap - 2);
    assert_eq!(
        idx.unrecorded_len(),
        0,
        "#20094: wire forget must drain queued claims once capacity is free"
    );
    assert!(idx.is_unique_for(&sat_a1, &sat_o1));
    assert!(idx.is_unique_for(&sat_a2, &sat_o2));

    // A brand-new post-saturation SNAT wire alias must record immediately and
    // resolve uniquely on first observe (never stranded behind a dead queue).
    let (fresh_a, fresh_o) = (session_key_19305(25, 1), session_key_19305(26, 1));
    idx.observe(fresh_a.clone(), fresh_o.clone());
    assert!(!idx.saturated());
    assert!(
        idx.is_unique_for(&fresh_a, &fresh_o),
        "#20094: post-saturation new wire alias must be uniquely resolvable immediately"
    );
}

#[test]
fn reset_to_owner_purges_obsolete_queued_claims_in_o1_19305() {
    let cap = SharedNatAmbiguityIndex::MAX_KEYS;
    let mut idx = SharedNatAmbiguityIndex::default();
    let mut fill = Vec::with_capacity(cap);
    for i in 0..cap as u32 {
        let alias = session_key_19305(1, i);
        let owner = session_key_19305(2, i);
        idx.observe(alias.clone(), owner.clone());
        fill.push((alias, owner));
    }

    // Queue 16,380 unrelated filler entries plus 2 competing owners for `target_alias`.
    let target_alias = session_key_19305(11, 1);
    let old_owner_1 = session_key_19305(12, 1);
    let old_owner_2 = session_key_19305(12, 2);
    let survivor = session_key_19305(12, 3);
    for i in 0..(cap - 4) as u32 {
        idx.observe(session_key_19305(13, i), session_key_19305(14, i));
    }
    idx.observe(target_alias.clone(), old_owner_1.clone());
    idx.observe(target_alias.clone(), old_owner_2.clone());
    let queued_before = idx.unrecorded_len();
    assert_eq!(queued_before, cap - 2);

    // Saturated `reset_to_owner(target_alias, survivor)` must purge BOTH old
    // competing queued claims (`old_owner_1`, `old_owner_2`) and queue only
    // `survivor` in O(1) without scanning the 16,380 filler entries.
    let (_, hashes, eqs) = measure_key_work(|| {
        idx.reset_to_owner(target_alias.clone(), survivor.clone());
    });
    assert_eq!(
        idx.unrecorded_len(),
        queued_before - 1,
        "reset_to_owner must replace 2 competing queued claims with 1 survivor claim"
    );
    assert!(
        hashes <= 64 && eqs <= 64,
        "reset_to_owner must purge obsolete queued claims in O(1); got hashes={hashes} eqs={eqs}"
    );

    // Drain all fill entries so every queued claim backfills and index recovers.
    for (alias, owner) in &fill {
        idx.forget_owner(alias, owner);
    }
    assert_eq!(idx.unrecorded_len(), 0);
    // Drop enough filler entries so `aliases.len() < cap` (below saturation).
    for i in 0..4u32 {
        idx.forget_owner(&session_key_19305(13, i), &session_key_19305(14, i));
    }
    assert!(!idx.saturated());
    assert!(
        idx.is_unique_for(&target_alias, &survivor),
        "survivor must backfill uniquely with no stale ambiguity from purged owners"
    );
    assert!(!idx.is_unique_for(&target_alias, &old_owner_1));
    assert!(!idx.is_unique_for(&target_alias, &old_owner_2));

    // Also test non-saturated `reset_to_owner` when queued claims still wait:
    // re-saturate, queue a competing owner for `target_alias_2`, open 1 alias
    // slot directly (since #20094 `forget` now backfills automatically), then
    // call `reset_to_owner` and confirm it installs directly, purges the queued
    // competing owner in O(1), and drains cleanly when remaining entries forget.
    let target_alias_2 = session_key_19305(11, 2);
    let stale_owner = session_key_19305(12, 4);
    let fresh_survivor = session_key_19305(12, 5);
    for i in 0..8u32 {
        idx.observe(session_key_19305(15, i), session_key_19305(16, i));
    }
    assert!(idx.saturated());
    idx.observe(target_alias_2.clone(), stale_owner.clone());
    assert!(idx.unrecorded_len() >= 1);
    assert!(idx.aliases.remove(&session_key_19305(15, 0)).is_some());
    assert!(!idx.saturated());
    let queued_mid = idx.unrecorded_len();
    let (_, hashes, eqs) = measure_key_work(|| {
        idx.reset_to_owner(target_alias_2.clone(), fresh_survivor.clone());
    });
    assert_eq!(idx.unrecorded_len(), queued_mid - 1);
    assert!(hashes <= 64 && eqs <= 64);
    // Drain the remaining queued claims plus 1 extra slot via `forget` (#20094).
    let drain_count = idx.unrecorded_len() + 1;
    for i in 0..drain_count as u32 {
        idx.forget(&session_key_19305(13, 4 + i));
    }
    assert!(!idx.saturated());
    assert_eq!(idx.unrecorded_len(), 0);
    assert!(idx.is_unique_for(&target_alias_2, &fresh_survivor));
    assert!(!idx.is_unique_for(&target_alias_2, &stale_owner));
}

#[test]
fn multi_owner_collision_and_sustained_churn_strictly_o1_19305() {
    let cap = SharedNatAmbiguityIndex::MAX_KEYS;

    // Part A: multi-owner collision queued while saturated drains as ambiguous
    // and immediately unlinks twin queued claims for the same alias.
    {
        let mut idx = SharedNatAmbiguityIndex::default();
        let mut fill = Vec::with_capacity(cap);
        for i in 0..cap as u32 {
            let alias = session_key_19305(1, i);
            let owner = session_key_19305(2, i);
            idx.observe(alias.clone(), owner.clone());
            fill.push((alias, owner));
        }

        let shared_alias = session_key_19305(5, 1);
        let o1 = session_key_19305(6, 1);
        let o2 = session_key_19305(6, 2);
        let o3 = session_key_19305(6, 3);
        let solo_alias = session_key_19305(5, 2);
        let solo_owner = session_key_19305(6, 4);

        idx.observe(shared_alias.clone(), o1.clone());
        idx.observe(shared_alias.clone(), o2.clone());
        idx.observe(shared_alias.clone(), o3.clone());
        idx.observe(solo_alias.clone(), solo_owner.clone());
        assert_eq!(idx.unrecorded_len(), 4);

        // Free 1 slot: `shared_alias` backfills as ambiguous (`None`) and twin
        // queued claims (o2, o3) are unlinked immediately, leaving `solo_alias`.
        idx.forget_owner(&fill[0].0, &fill[0].1);
        assert_eq!(idx.len(), cap);
        assert_eq!(idx.unrecorded_len(), 1);

        // Free 2 more slots: `solo_alias` backfills, then index recovers.
        idx.forget_owner(&fill[1].0, &fill[1].1);
        assert_eq!(idx.unrecorded_len(), 0);
        idx.forget_owner(&fill[2].0, &fill[2].1);
        assert!(!idx.saturated());

        assert!(idx.contains(&shared_alias));
        assert!(!idx.is_unique_for(&shared_alias, &o1));
        assert!(idx.is_unique_for(&solo_alias, &solo_owner));

        // Dropping 1 of 3 owners keeps ambiguity; dropping 2nd restores sole survivor o3.
        idx.forget_owner(&shared_alias, &o1);
        assert!(idx.contains(&shared_alias));
        assert!(!idx.is_unique_for(&shared_alias, &o3));
        idx.forget_owner(&shared_alias, &o2);
        assert!(!idx.contains(&shared_alias));
        assert!(idx.is_unique_for(&shared_alias, &o3));
    }

    // Part B: sustained churn above 16,384 live flows must keep backing arena
    // strictly <= MAX_UNRECORDED (16,384) AND every single cycle strictly O(1)
    // worst-case (zero compaction pauses).
    let (mut idx, mut pairs) = populate_32k_19305();
    let max_arena = SharedNatAmbiguityIndex::MAX_UNRECORDED;

    const CHURN_CYCLES: usize = 20_000;
    let mut next_id = pairs.len() as u32;
    let mut total_hashes = 0u64;
    let mut total_eqs = 0u64;
    let mut max_cycle_hashes = 0u64;
    let mut max_cycle_eqs = 0u64;

    for i in 0..CHURN_CYCLES {
        let victim = cap + 1 + (i % (cap - 1));
        let alias = session_key_19305(7, next_id);
        let owner = session_key_19305(8, next_id);
        next_id += 1;
        let (_, cycle_hashes, cycle_eqs) = measure_key_work(|| {
            idx.forget_owner(&pairs[victim].0, &pairs[victim].1);
            idx.observe(alias.clone(), owner.clone());
        });
        pairs[victim] = (alias, owner);
        total_hashes += cycle_hashes;
        total_eqs += cycle_eqs;
        max_cycle_hashes = max_cycle_hashes.max(cycle_hashes);
        max_cycle_eqs = max_cycle_eqs.max(cycle_eqs);
        assert!(
            cycle_hashes <= 64 && cycle_eqs <= 64,
            "churn cycle {i} must be strictly O(1) worst-case (no compaction spike); got hashes={cycle_hashes} eqs={cycle_eqs}"
        );
        assert!(
            idx.unrecorded_nodes.len() <= max_arena,
            "unrecorded arena exceeded MAX_UNRECORDED ({max_arena}): {}",
            idx.unrecorded_nodes.len()
        );
        assert_eq!(
            idx.unrecorded_live + idx.unrecorded_free.len(),
            idx.unrecorded_nodes.len(),
            "arena slot accounting invariant violated"
        );
    }
    assert_eq!(idx.len(), cap);
    assert_eq!(idx.unrecorded_len(), max_arena);
    assert!(
        max_cycle_hashes <= 64 && max_cycle_eqs <= 64,
        "max per-cycle work must stay O(1); got max_hashes={max_cycle_hashes} max_eqs={max_cycle_eqs}"
    );
    assert!(
        total_hashes <= (CHURN_CYCLES as u64) * 32 && total_eqs <= (CHURN_CYCLES as u64) * 32,
        "20,000 churn cycles must stay O(1); got total_hashes={total_hashes} total_eqs={total_eqs}"
    );
}
