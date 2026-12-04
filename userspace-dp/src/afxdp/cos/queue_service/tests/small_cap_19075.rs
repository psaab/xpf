//! #19075: a shaped CoS root with NO exact class must not split a small root
//! lease cap (`C >= 1 packet`) into sub-frame holdings that deadlock
//! forwarding.
//!
//! Pre-fix, `cos_root_credit_per_batch` applied #18748 Rule 2 (per-batch root
//! credit, zero retained credit between drains) only on roots that have an
//! exact class. Roots without an exact class kept prime-and-hold: each worker
//! topped up `root.tokens` and kept it between drains until its root went
//! empty. With always-backlogged workers and `C` small relative to
//! `workers * packet_len` (for example, 4 workers at a 16 KB burst:
//! `C = max(burst / 4, min(tx_frame_capacity, burst)) = 4,096 B` after
//! #19051, or `4,000 B` before #19051), workers split `C` into sub-packet
//! holdings, headroom hit zero, and forwarding stalled.
//!
//! Together with #19051 (which floors `max_total_leased` at
//! `min(tx_frame_capacity, burst)` in `shared_cos_lease/lease.rs` so
//! `C >= 1 frame` for bursts down to one frame), extending #18748 Rule 2 to
//! every shaped root that has a shared root lease ensures no worker retains
//! root credit between drains, so the cap cannot fragment at any burst or
//! worker count.

use super::cos_drain_sim::*;
use super::*;
use crate::afxdp::types::lease_cas_probe;
use std::cell::Cell;
use std::sync::atomic::Ordering as AtomicOrdering;

/// Build a no-exact shaped root arm (`exact` is empty) with `workers`
/// best-effort workers capped at `10 Gb/s` each and `root_burst_bytes`.
fn no_exact_arm(workers: usize, root_burst_bytes: u64) -> Arm {
    let mut arm = Arm::new(workers, 10, 24, &[]);
    arm.exact.clear();
    arm.root_burst_bytes = root_burst_bytes;
    arm
}

/// #19075 direct scope pin for `cos_root_credit_per_batch`:
/// - `false` on transparent roots (`shaping_rate_bytes == 0`), even when a
///   shared root lease is attached (they keep `maybe_top_up_cos_root_lease`'s
///   fill-to-burst fast path);
/// - `false` on unshared shaped roots (`shared_root_lease == None`);
/// - `true` on every shaped root with a shared root lease, both with and
///   without exact classes.
#[test]
fn cos_root_credit_per_batch_predicate_scope_19075() {
    let lease = Arc::new(SharedCoSRootLease::new(SHAPING_BYTES, 16_000, 4));
    for exact_rates in [&[][..], &[24 * GBIT][..]] {
        // Shaped + unshared -> false.
        let mut unshared_shaped = lab_runtime(exact_rates, 16_000);
        unshared_shaped.shared_root_lease = None;
        assert!(
            !cos_root_credit_per_batch(&unshared_shaped),
            "unshared shaped root (exact={}) must not use per-batch root credit",
            !exact_rates.is_empty()
        );

        // Transparent (shaping_rate_bytes == 0) + shared -> false.
        let mut transparent_shared = lab_runtime(exact_rates, 16_000);
        transparent_shared.shaping_rate_bytes = 0;
        transparent_shared.shared_root_lease = Some(lease.clone());
        assert!(
            !cos_root_credit_per_batch(&transparent_shared),
            "transparent shared root (exact={}) must keep fill-to-burst path",
            !exact_rates.is_empty()
        );

        // Shaped + shared -> true (both exact and no-exact roots).
        let mut shaped_shared = lab_runtime(exact_rates, 16_000);
        shaped_shared.shared_root_lease = Some(lease.clone());
        assert!(
            cos_root_credit_per_batch(&shaped_shared),
            "shaped shared root (exact={}) must take root credit per batch (#19075)",
            !exact_rates.is_empty()
        );
    }
}

/// #19075 acceptance & control grid: a shaped root with NO exact class across
/// small bursts (12–32 KB), 96 KB, and the default burst (1% of shaping rate),
/// at 1, 2, 4, and 6 best-effort workers (10 Gb/s TX cap each, 25 Gb/s root).
///
/// Row-specific floors pin both the stalled RED rows and the non-stalled
/// master controls:
/// - 4 workers at 16 KB (`C = 4,096 B` with #19051's floor): primary #19075
///   acceptance bar (>= 75% of 25 Gb/s = 18.75 Gb/s; prime-and-hold deadlocks).
/// - 4 workers at 14/20 KB and 6 workers at 16/20/24/32 KB: additional RED
///   fragmentation rows.
/// - 1 worker (12/16/24 KB), 2 workers at 14 KB (>= 19.5 Gb/s), 4 workers at
///   12 KB (>= 11.6 Gb/s) & 24 KB (>= 19.4 Gb/s), 6 workers at 12 KB
///   (>= 11.6 Gb/s): master controls pinned close to master so any candidate
///   that regresses them (such as the rejected F2 heuristic) fails this cell.
/// - 4 & 6 workers at 96 KB and default burst: zero regression (>= 95% of
///   25 Gb/s = 23.75 Gb/s).
/// - Every backlogged worker in every row must be served within
///   `MAX_UNSERVED_NS` (10 ms), carry at least `0.5 * (min_gbps / workers)`
///   (per-worker fairness floor), and conserve burst at window end with zero
///   retained outstanding credit (`outstanding == 0`, `avail + out <= burst`).
#[test]
fn a_no_exact_root_with_a_small_burst_serves_every_worker_19075() {
    let rows: &[(&str, usize, u64, usize, f64)] = &[
        // (label, workers, root_burst_bytes, packet_len, min_gbps)
        ("1w/12KB", 1, 12_000, FRAME, 9.8),
        ("1w/16KB", 1, 16_000, FRAME, 9.8),
        ("1w/24KB", 1, 24_000, FRAME, 9.8),
        ("2w/14KB", 2, 14_000, FRAME, 19.5),
        ("4w/12KB", 4, 12_000, FRAME, 11.6),
        ("4w/14KB", 4, 14_000, FRAME, 15.0),
        ("4w/16KB", 4, 16_000, FRAME, 0.75 * SHAPING_GBIT),
        ("4w/16KB-3500B", 4, 16_000, 3_500, 10.0),
        ("4w/20KB", 4, 20_000, FRAME, 0.75 * SHAPING_GBIT),
        ("4w/24KB", 4, 24_000, FRAME, 19.4),
        ("4w/96KB", 4, 96_000, FRAME, 0.95 * SHAPING_GBIT),
        (
            "4w/default",
            4,
            SHAPING_BYTES / 100,
            FRAME,
            0.95 * SHAPING_GBIT,
        ),
        ("6w/12KB", 6, 12_000, FRAME, 11.6),
        ("6w/16KB", 6, 16_000, FRAME, 15.0),
        ("6w/20KB", 6, 20_000, FRAME, 15.0),
        ("6w/24KB", 6, 24_000, FRAME, 20.0),
        ("6w/32KB", 6, 32_000, FRAME, 22.0),
        ("6w/96KB", 6, 96_000, FRAME, 0.95 * SHAPING_GBIT),
        (
            "6w/default",
            6,
            SHAPING_BYTES / 100,
            FRAME,
            0.95 * SHAPING_GBIT,
        ),
    ];

    let mut failures = Vec::new();
    for &(label, workers, root_burst, packet_len, min_gbps) in rows {
        let mut arm = no_exact_arm(workers, root_burst);
        arm.nonexact_len = packet_len;
        let min_total = Cell::new(f64::INFINITY);
        let max_total = Cell::new(0.0f64);
        let min_worker = Cell::new(f64::INFINITY);
        let max_unserved_ns = Cell::new(0u64);
        let worker_floor = 0.5 * (min_gbps / workers as f64);
        let checked = check_every_seed(
            &format!("no-exact {label} (burst={root_burst}, len={packet_len})"),
            &arm,
            |o| {
                let total = o.nonexact_total_gbps();
                min_total.set(min_total.get().min(total));
                max_total.set(max_total.get().max(total));
                for w in 0..workers {
                    min_worker.set(min_worker.get().min(o.nonexact_gbps(w)));
                    max_unserved_ns.set(max_unserved_ns.get().max(o.longest_unserved_ns[w]));
                }
                if total < min_gbps {
                    return Err(format!(
                        "best-effort carried {total:.2} Gb/s, under {min_gbps:.2} Gb/s"
                    ));
                }
                if let Some(w) = (0..workers).find(|&w| o.nonexact_gbps(w) < worker_floor) {
                    return Err(format!(
                        "worker {w} carried {:.2} Gb/s, under per-worker fairness floor \
                         {worker_floor:.2} Gb/s",
                        o.nonexact_gbps(w)
                    ));
                }
                if let Some(w) = (0..workers).find(|&w| o.longest_unserved_ns[w] > MAX_UNSERVED_NS)
                {
                    return Err(format!(
                        "worker {w} went unserved for {} ms (> {} ms)",
                        o.longest_unserved_ns[w] / 1_000_000,
                        MAX_UNSERVED_NS / 1_000_000
                    ));
                }
                if o.root_end_outstanding != 0 {
                    return Err(format!(
                        "root lease retained {} outstanding bytes at end of window",
                        o.root_end_outstanding
                    ));
                }
                if o.root_end_available.saturating_add(o.root_end_outstanding) > root_burst {
                    return Err(format!(
                        "burst conservation violated: available ({}) + outstanding ({}) > \
                         burst ({root_burst})",
                        o.root_end_available, o.root_end_outstanding
                    ));
                }
                Ok(())
            },
        );
        eprintln!(
            "19075-GRID {label:<14} burst={root_burst:<7} total={:5.2}-{:5.2} Gb/s \
             min_worker={:5.2} Gb/s max_unserved={:.2} ms (floor={min_gbps:.2}, wfloor={worker_floor:.2})",
            min_total.get(),
            max_total.get(),
            min_worker.get(),
            max_unserved_ns.get() as f64 / 1e6
        );
        if let Err(failure) = checked {
            failures.push(failure);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn no_exact_bindings(
    workers: u32,
    root_burst: u64,
    with_nonexact_guarantee: bool,
) -> (Vec<BindingWorker>, Arc<SharedCoSRootLease>) {
    let root_lease = Arc::new(SharedCoSRootLease::new(
        SHAPING_BYTES,
        root_burst,
        workers as usize,
    ));
    let bindings = (0..workers)
        .map(|w| {
            let mut entries = vec![(NONEXACT_QUEUE, test_queue_fast_path(true, 0, None, None))];
            let mut root = if with_nonexact_guarantee {
                let g_id = 12u8;
                let mut g_cfg = queue_config(g_id, 2 * GBIT, false);
                g_cfg.guarantee_enabled = true;
                g_cfg.buffer_bytes = 64_000;
                let be_cfg = queue_config(NONEXACT_QUEUE, SHAPING_BYTES, false);
                entries.insert(0, (g_id, test_queue_fast_path(true, 0, None, None)));
                crate::afxdp::cos::builders::build_cos_interface_runtime(
                    &crate::afxdp::types::CoSInterfaceConfig {
                        queue_id_bitmap: [0; 4],
                        shaping_rate_bytes: SHAPING_BYTES,
                        burst_bytes: root_burst,
                        default_queue: NONEXACT_QUEUE,
                        dscp_classifier: String::new(),
                        ieee8021_classifier: String::new(),
                        inet_precedence_classifier: String::new(),
                        dscp_queue_by_dscp: [u8::MAX; 64],
                        ieee8021_queue_by_pcp: [u8::MAX; 8],
                        inet_precedence_queue_by_prec: [u8::MAX; 8],
                        queue_by_forwarding_class: FastMap::default(),
                        queues: vec![g_cfg, be_cfg],
                        oversubscription_policy: CoSOversubscriptionPolicy::GuaranteeRate,
                        oversubscription_guarantee_fraction: 0.7,
                        priority_low_min_share_bytes: 0,
                    },
                    0,
                )
            } else {
                lab_runtime(&[], root_burst)
            };
            let mut fast = test_cos_fast_interfaces(
                IFX,
                IFX,
                NONEXACT_QUEUE,
                entries,
                None,
                Some(root_lease.clone()),
            );
            let fast = fast.remove(&IFX).expect("fast path");
            root.shared_root_lease = Some(root_lease.clone());
            if with_nonexact_guarantee {
                // Start the non-exact guarantee bucket empty so it refills at
                // its 2 Gb/s rate and interleaves with best-effort surplus.
                root.queues[0].hot.tokens = 0;
            }
            apply_cos_queue_flow_fair_promotion(&mut root, &fast.queue_fast_path, w);
            BindingWorker::new_for_cos_drain_test(w, w, IFX, root, fast)
        })
        .collect();
    (bindings, root_lease)
}

fn complete_tx_19075(binding: &mut BindingWorker, descs: &mut Vec<crate::xsk_ffi::XdpDesc>) {
    let mut recycles = Vec::new();
    descs.clear();
    binding.xsk.tx.take_submitted_for_test(descs);
    for desc in descs.iter() {
        binding.xsk.device.push_comp_for_test(desc.addr);
    }
    let _ = crate::afxdp::tx::reap_tx_completions(binding, &mut recycles);
}

fn top_up_19075(binding: &mut BindingWorker, idx: usize, queue_id: u8, port: u16, now: u64) {
    while queued_bytes(binding, idx) < 24 * FRAME as u64 {
        let before = queued_bytes(binding, idx);
        if !sim_enqueue(binding, queue_id, sim_item(queue_id, port, now)) {
            break;
        }
        if queued_bytes(binding, idx) == before {
            break;
        }
    }
}

/// #19075 Rule 2 credit-return & burst-conservation invariant for a shaped root
/// with NO exact class.
///
/// Mirrors `no_root_credit_is_held_between_drains_on_an_exact_root_18748` for
/// no-exact roots (both best-effort-only and non-exact-guarantee + best-effort)
/// at 16,000 B and 96,000 B bursts across every drain exit:
/// - sent batch;
/// - partial grant / root-parked no-progress exit (asserted non-vacuously via
///   `root_token_starvation_parks > 0`);
/// - TX-ring-starved exit (no free TX frames on every fifth pass, asserted
///   non-vacuously via `cas > 0 && sent == 0`).
///
/// Asserts after EVERY drain:
/// 1. `root.tokens == 0` (no worker retains root credit between drains);
/// 2. `root_lease.outstanding_for_test() == 0`;
/// 3. `available + outstanding <= root_burst` (burst conservation);
/// 4. `root.exact_work_seen_ns == 0` (the exact pool-floor gate stays off).
///
/// Kills: reverting `cos_root_credit_per_batch` to exact-only, "widen the cap
/// but keep the hold", and F2 (release only on zero-progress drains).
#[test]
fn no_root_credit_is_held_between_drains_on_a_no_exact_root_19075() {
    for with_guarantee in [false, true] {
        for root_burst in [16_000u64, 96_000] {
            let label = format!("no-exact (guarantee={with_guarantee}), root burst {root_burst}");
            let (mut bindings, root_lease) = no_exact_bindings(2, root_burst, with_guarantee);
            let mut descs = Vec::new();
            let mut now = 2_000_000_000u64;
            let mut sent_guarantee = false;
            let mut sent_be = false;
            let mut tx_starved_with_lease_touch = 0u64;
            let be_idx = usize::from(with_guarantee);
            for step in 0..2_000u64 {
                now += 1_000;
                for (w, binding) in bindings.iter_mut().enumerate() {
                    if with_guarantee {
                        top_up_19075(binding, 0, 12, 30_000 + w as u16, now);
                    }
                    top_up_19075(binding, be_idx, NONEXACT_QUEUE, 40_000 + w as u16, now);
                    for pass in 0..6u64 {
                        let starve_tx = (step + pass) % 5 == 0;
                        let saved = if starve_tx {
                            core::mem::take(&mut binding.tx_pipeline.free_tx_frames)
                        } else {
                            Default::default()
                        };
                        let _ = lease_cas_probe::take();
                        let tx_before = binding.live.tx_bytes.load(AtomicOrdering::Relaxed);
                        let _ = drain_shaped_tx(binding, now, &mut Vec::new());
                        let cas = lease_cas_probe::take();
                        let sent = binding.live.tx_bytes.load(AtomicOrdering::Relaxed) - tx_before;
                        if starve_tx && cas > 0 && sent == 0 {
                            tx_starved_with_lease_touch += 1;
                        }
                        if starve_tx {
                            binding.tx_pipeline.free_tx_frames = saved;
                        }
                        let root = &binding.cos.cos_interfaces[&IFX];
                        assert!(
                            root.exact_queues_by_rate_ascending.is_empty(),
                            "{label}: premise: no exact classes"
                        );
                        assert_eq!(
                            root.tokens, 0,
                            "{label}: worker {w} kept {} root bytes after drain (step {step}, \
                             pass {pass}, tx_starved={starve_tx})",
                            root.tokens
                        );
                        let outstanding = root_lease.outstanding_for_test();
                        assert_eq!(
                            outstanding, 0,
                            "{label}: root lease kept {outstanding} outstanding bytes between drains \
                             (step {step}, pass {pass})"
                        );
                        let available = root_lease.available_for_test(now);
                        assert!(
                            available + outstanding <= root_burst,
                            "{label}: burst conservation violated: available ({available}) + \
                             outstanding ({outstanding}) > burst ({root_burst})"
                        );
                        assert_eq!(
                            root.exact_work_seen_ns, 0,
                            "{label}: exact floor timestamp was stamped on a no-exact root"
                        );
                        complete_tx_19075(binding, &mut descs);
                    }
                }
                if with_guarantee {
                    sent_guarantee |= bindings.iter().any(|b| {
                        b.cos.cos_interfaces[&IFX].queues[0]
                            .telemetry
                            .owner_profile
                            .drain_sent_bytes
                            .load(AtomicOrdering::Relaxed)
                            > 0
                    });
                }
                sent_be |= bindings.iter().any(|b| {
                    b.cos.cos_interfaces[&IFX].queues[be_idx]
                        .telemetry
                        .owner_profile
                        .drain_sent_bytes
                        .load(AtomicOrdering::Relaxed)
                        > 0
                });
            }
            let root_parks: u64 = bindings
                .iter()
                .flat_map(|b| b.cos.cos_interfaces[&IFX].queues.iter())
                .map(|q| q.telemetry.drop_counters.root_token_starvation_parks)
                .sum();
            assert!(
                tx_starved_with_lease_touch > 0,
                "{label}: premise: exercised TX starvation after acquiring root credit \
                 (count={tx_starved_with_lease_touch})"
            );
            assert!(
                root_parks > 0,
                "{label}: premise: exercised root-token-starvation park exit (parks={root_parks})"
            );
            assert!(sent_be, "{label}: premise: best-effort sent traffic");
            if with_guarantee {
                assert!(
                    sent_guarantee,
                    "{label}: premise: non-exact guarantee sent traffic"
                );
            }
        }
    }
}

/// #19075 all-drains root-lease CAS accounting across small (16 KB), 96 KB,
/// and default bursts (1 worker and 4 workers). Counts CAS attempts across ALL
/// drains (failed/no-progress drains included, not only drains that send), as
/// requested in #19075 review (Codex 3 / disposition item 5).
#[test]
fn no_exact_root_all_drain_cas_cost_19075() {
    for &(label, workers, burst) in &[
        ("1w/16KB", 1u32, 16_000u64),
        ("1w/96KB", 1, 96_000),
        ("1w/default", 1, SHAPING_BYTES / 100),
        ("4w/16KB", 4, 16_000),
        ("4w/96KB", 4, 96_000),
        ("4w/default", 4, SHAPING_BYTES / 100),
    ] {
        let (mut bindings, _lease) = no_exact_bindings(workers, burst, false);
        let mut descs = Vec::new();
        let mut now = 2_000_000_000u64;
        let mut all_drains = 0u64;
        let mut sent_batches = 0u64;
        let mut total_cas = 0u64;
        let mut sent_cas = 0u64;
        let mut failed_cas = 0u64;
        for step in 0..6_000u64 {
            now += 2_000;
            for (w, binding) in bindings.iter_mut().enumerate() {
                top_up_19075(binding, 0, NONEXACT_QUEUE, 40_000 + w as u16, now);
                // Run up to 4 drain passes per step so small-cap runs also
                // exercise failed/no-progress drains (partial acquire + return).
                for _ in 0..4 {
                    let _ = lease_cas_probe::take();
                    let before = binding.live.tx_bytes.load(AtomicOrdering::Relaxed);
                    let _ = drain_shaped_tx(binding, now, &mut Vec::new());
                    complete_tx_19075(binding, &mut descs);
                    let cas = lease_cas_probe::take();
                    let sent = binding.live.tx_bytes.load(AtomicOrdering::Relaxed) > before;
                    if step >= 500 {
                        all_drains += 1;
                        total_cas += cas;
                        if sent {
                            sent_batches += 1;
                            sent_cas += cas;
                        } else {
                            failed_cas += cas;
                        }
                    }
                    if !sent {
                        break;
                    }
                }
            }
        }
        let cas_per_drain = total_cas as f64 / all_drains.max(1) as f64;
        let cas_per_sent = sent_cas as f64 / sent_batches.max(1) as f64;
        let total_per_sent = total_cas as f64 / sent_batches.max(1) as f64;
        eprintln!(
            "19075-CAS {label:<10} drains={all_drains} sent_batches={sent_batches} \
             cas/drain={cas_per_drain:.2} sent_cas/batch={cas_per_sent:.2} \
             all_cas/batch={total_per_sent:.2} failed_cas={failed_cas}"
        );
        assert!(
            sent_batches > 500,
            "{label}: expected forward progress (>500 sent batches), got {sent_batches}"
        );
        if workers > 1 {
            assert!(
                all_drains > sent_batches,
                "{label}: premise: multi-worker run must exercise failed/no-progress drains \
                 (all_drains={all_drains}, sent_batches={sent_batches})"
            );
        }
        assert!(
            cas_per_sent <= 6.0,
            "{label}: sent CAS per batch {cas_per_sent:.2} exceeded 6.0"
        );
        assert!(
            total_per_sent <= 6.0,
            "{label}: all-drain CAS per sent batch {total_per_sent:.2} exceeded 6.0 \
             (failed_cas={failed_cas})"
        );
        assert!(
            cas_per_drain <= 6.0,
            "{label}: CAS per drain {cas_per_drain:.2} exceeded 6.0"
        );
    }
}
