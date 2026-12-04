//! #19051: a small explicit root burst (down to one frame, 4,096 B) must still
//! make forward progress.
//!
//! Pre-fix, `compute_shared_cos_lease_config` capped the root lease's
//! aggregate outstanding credit at `burst_bytes / 4` with no frame floor
//! (`bank_floor == false`), so a 4,096 B root burst yielded
//! `max_total_leased = 1,024 < 1,500` and sent 0 bytes across the window.
//! Flooring `max_total_leased` at `min(tx_frame_capacity(), burst_bytes)`
//! guarantees at least one maximum-sized frame can be leased while preserving
//! `max_total_leased <= burst_bytes` and the large-burst `burst / 4` cap.

use super::cos_drain_sim::*;
use crate::afxdp::tx_frame_capacity;

/// Codex's #19051 reproducer (`Arm::new(2, 15, 25, &[])` with
/// `root_burst_bytes = 4_096`, non-exact only), plus the no-exact twin and a
/// max-frame (`tx_frame_capacity`) row that kills any 1,500-byte floor mutant.
#[test]
fn a_root_burst_under_four_frames_still_forwards_19051() {
    let frame_cap = tx_frame_capacity();

    // 1. Codex's reproducer: 2 workers, idle exact class, 4,096 B root burst,
    //    1,500 B best-effort frames.
    let mut idle_exact = Arm::new(2, 15, 25, &[]);
    idle_exact.root_burst_bytes = frame_cap as u64;

    // 2. No-exact twin: 2 workers, no exact class (prime-and-hold root),
    //    4,096 B root burst, 1,500 B best-effort frames.
    let mut no_exact = Arm::new(2, 15, 25, &[]);
    no_exact.exact.clear();
    no_exact.root_burst_bytes = frame_cap as u64;

    // 3. Max-frame row: 1 worker, no exact class, 4,096 B root burst,
    //    tx_frame_capacity()-byte frames. Kills a 1,500 B floor mutant.
    let mut max_frame = Arm::new(1, 15, 25, &[]);
    max_frame.exact.clear();
    max_frame.root_burst_bytes = frame_cap as u64;
    max_frame.nonexact_len = frame_cap;

    for (label, arm) in [
        ("2w idle-exact 4096B burst 1500B frames", &idle_exact),
        ("2w no-exact 4096B burst 1500B frames", &no_exact),
        ("1w no-exact 4096B burst max-frame", &max_frame),
    ] {
        for &seed in &SEEDS {
            let outcome = simulate(arm, seed);
            let total = outcome.nonexact_total_gbps();
            assert!(
                total >= 0.25,
                "{label} (seed {seed:#x}): sent only {total:.3} Gb/s, want >= 0.25 Gb/s (#19051); {}",
                outcome.report(label)
            );
            assert!(
                total <= SHAPING_GBIT * 1.01,
                "{label} (seed {seed:#x}): sent {total:.3} Gb/s > shaping cap; {}",
                outcome.report(label)
            );
            assert!(
                outcome.longest_global_stall_ns < MAX_UNSERVED_NS,
                "{label} (seed {seed:#x}): stalled for {} ms; {}",
                outcome.longest_global_stall_ns / 1_000_000,
                outcome.report(label)
            );
        }
    }
}
