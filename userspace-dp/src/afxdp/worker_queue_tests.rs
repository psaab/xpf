// Tests for afxdp/worker_queue.rs (#1807) — poison recovery on the
// per-worker Mutex<VecDeque<WorkerCommand>> command queues. Loaded as a
// sibling submodule via `#[path = "worker_queue_tests.rs"]` from
// worker_queue.rs.

use super::*;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::test_support::source_scan::{
    afxdp_rs_files, blank_cfg_test_modules, blank_comments_and_strings, cfg_test_modules,
    is_fixture, is_fixture_with,
};

fn export_command(sequence: u64) -> WorkerCommand {
    WorkerCommand::ExportOwnerRGSessions {
        sequence,
        owner_rgs: vec![1],
    }
}

fn export_sequence(command: &WorkerCommand) -> u64 {
    match command {
        WorkerCommand::ExportOwnerRGSessions { sequence, .. } => *sequence,
        other => panic!("unexpected command {other:?}"),
    }
}

/// Poison `m` deterministically: a thread panics while holding the lock
/// and join() observes the panic, so the mutex is poisoned on return.
/// Same shape as the #1790 ha_tests regression.
fn poison(m: &Arc<crate::afxdp::WorkerCommandQueue>) {
    let to_poison = m.clone();
    let poisoner = std::thread::spawn(move || {
        let _guard = to_poison.lock().expect("lock before poisoning");
        panic!("poison worker command mutex");
    })
    .join();
    assert!(poisoner.is_err(), "poisoning thread must panic");
    assert!(m.is_poisoned(), "mutex must be poisoned");
}

#[test]
fn lock_recover_returns_committed_queue_and_clears_poison() {
    let m = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([
        export_command(1),
        export_command(2),
    ])));
    poison(&m);
    let before = WORKER_COMMAND_QUEUE_POISON_RECOVERIES.load(Ordering::Relaxed);

    {
        let guard = lock_recover(&m);
        assert_eq!(
            guard.iter().map(export_sequence).collect::<Vec<_>>(),
            vec![1, 2],
            "recovered guard must expose the committed queue contents"
        );
    }
    // The counter is a process-global shared by every test in the
    // binary, so assert a relative bump rather than an absolute value.
    assert!(
        WORKER_COMMAND_QUEUE_POISON_RECOVERIES.load(Ordering::Relaxed) > before,
        "recovery must bump the poison-recovery counter"
    );

    // clear_poison verified: a subsequent PLAIN lock() succeeds — the
    // fast unpoisoned path is restored after one recovery.
    assert!(!m.is_poisoned(), "poison must be cleared after recovery");
    let plain = m.lock();
    assert!(plain.is_ok(), "plain lock() must be Ok after recovery");
    assert_eq!(plain.unwrap().len(), 2);
}

#[test]
fn try_lock_recover_preserves_wouldblock_skip_semantics() {
    let m = crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([export_command(7)]));
    let held = m.lock().expect("hold the lock");
    assert!(
        try_lock_recover(&m).is_none(),
        "WouldBlock must still read as None (skip), not a recovery"
    );
    drop(held);
    let guard = try_lock_recover(&m).expect("uncontended try_lock succeeds");
    assert_eq!(guard.len(), 1);
}

#[test]
fn try_lock_recover_recovers_and_clears_poison() {
    let m = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([export_command(9)])));
    poison(&m);
    let before = WORKER_COMMAND_QUEUE_POISON_RECOVERIES.load(Ordering::Relaxed);

    {
        let guard = try_lock_recover(&m).expect("poisoned mutex must be recovered, not skipped");
        let sequences = guard.iter().map(export_sequence).collect::<Vec<_>>();
        assert_eq!(sequences, vec![9]);
    }
    assert!(WORKER_COMMAND_QUEUE_POISON_RECOVERIES.load(Ordering::Relaxed) > before);
    assert!(!m.is_poisoned(), "poison must be cleared after recovery");
    assert!(m.lock().is_ok(), "plain lock() must be Ok after recovery");
}

// Open question 6 from the plan: clear_poison under concurrent recovery.
// Two threads contend on a freshly poisoned mutex and drain it through
// lock_recover. The guards serialize, clear_poison is idempotent, and
// every queued command is processed exactly once (no double-processing,
// no loss).
#[test]
fn concurrent_recovery_processes_each_command_exactly_once() {
    const COMMANDS: u64 = 1000;
    let m = Arc::new(WorkerCommandQueue::from_deque(
        (0..COMMANDS).map(export_command).collect::<VecDeque<_>>(),
    ));
    poison(&m);

    // Start barrier so both threads genuinely contend on the poisoned
    // mutex (Codex review on PR #1822: without it one thread can drain
    // everything before the other starts, proving only the final
    // no-loss/no-dup property, not contention-time behavior).
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let drain = |queue: Arc<crate::afxdp::WorkerCommandQueue>,
                 barrier: Arc<std::sync::Barrier>| {
        std::thread::spawn(move || {
            barrier.wait();
            let mut seen = Vec::new();
            loop {
                let mut guard = lock_recover(&queue);
                match guard.pop_front() {
                    Some(command) => seen.push(export_sequence(&command)),
                    None => break,
                }
                // Drop the guard each iteration (end of scope) so the
                // peer thread can interleave.
            }
            seen
        })
    };
    let a = drain(m.clone(), barrier.clone());
    let b = drain(m.clone(), barrier);
    let seen_a = a.join().expect("drain thread a");
    let seen_b = b.join().expect("drain thread b");

    // #3457: do NOT assert that BOTH threads pop at least one command. The
    // start Barrier guarantees both threads enter `lock_recover` on the
    // poisoned mutex simultaneously (the genuine recovery-time contention PR
    // #1822's review asked for), but it CANNOT guarantee balanced draining:
    // once the first recoverer clears the poison, whichever thread holds the
    // lock may drain the entire queue within a single scheduling quantum,
    // leaving its peer to observe an already-empty queue. Under CPU contention
    // (full test-suite load) that is the COMMON outcome — the prior
    // `!seen_a.is_empty() && !seen_b.is_empty()` assertion failed ~18/20 under
    // load — so an empty peer slice is a scheduler artifact, not a correctness
    // violation. The deterministic poison-recovery contract is exactly-once
    // processing with the poison cleared and the queue drained, asserted below.
    let mut all = seen_a;
    all.extend(seen_b);
    all.sort_unstable();
    assert_eq!(
        all,
        (0..COMMANDS).collect::<Vec<_>>(),
        "every command processed exactly once across both recovering threads"
    );
    assert!(!m.is_poisoned());
    assert!(m.lock().expect("plain lock after race").is_empty());
}

// ---------------------------------------------------------------------------
// #6929: the per-worker command queue capacity bound.
// ---------------------------------------------------------------------------

// A survives-assertion on a capacity is structurally a FLOOR: pushing N items
// and checking they arrive passes identically with no bound at all. Every cell
// below therefore pushes PAST the cap and asserts what happens to the excess.

#[test]
fn worker_queue_6929_refuses_past_the_cap_and_counts_the_drop() {
    let mut q: VecDeque<WorkerCommand> = VecDeque::new();
    let before = WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed);

    // Fill EXACTLY to the cap: every one of these must be accepted, which is
    // what stops the fix being "refuse everything".
    for i in 0..MAX_PENDING_WORKER_COMMANDS {
        assert!(
            push_bounded(&mut q, export_command(i as u64)),
            "push {i} was refused BELOW the cap of {MAX_PENDING_WORKER_COMMANDS} — the bound \
             is rejecting commands a healthy worker would have drained"
        );
    }
    assert_eq!(q.len(), MAX_PENDING_WORKER_COMMANDS);

    // One past: refused, and COUNTED.
    assert!(
        !push_bounded(&mut q, export_command(9_999)),
        "a push at the cap was ACCEPTED — the queue is unbounded, so a worker that \
         stopped draining grows it until memory is exhausted (#6929)"
    );
    assert_eq!(
        q.len(),
        MAX_PENDING_WORKER_COMMANDS,
        "the refused command was still enqueued"
    );
    let after = WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed);
    assert!(
        after > before,
        "the drop was not COUNTED ({before} -> {after}). An unbounded queue that starts \
         silently discarding is worse than one that grows: the operator sees neither the \
         memory nor the loss (#6929)"
    );
}

// The retained prefix must stay the OLDEST commands, not the newest.
//
// This is the assertion that distinguishes refuse-newest from evict-oldest, and
// the two are not interchangeable: the queue carries ordered state transitions
// (an UpsertSynced then a DeleteSynced for one key), so evicting from the front
// would apply a delete whose matching upsert was discarded — inverting the
// worker's view of that key rather than merely making it stale.
#[test]
fn worker_queue_6929_refuses_the_newest_not_the_oldest() {
    let mut q: VecDeque<WorkerCommand> = VecDeque::new();
    for i in 0..MAX_PENDING_WORKER_COMMANDS {
        assert!(push_bounded(&mut q, export_command(i as u64)));
    }
    push_bounded(&mut q, export_command(u64::MAX));

    match q.front() {
        Some(WorkerCommand::ExportOwnerRGSessions { sequence, .. }) => assert_eq!(
            *sequence, 0,
            "the OLDEST command was evicted to make room. Dropping from the front applies a \
             delete whose matching upsert was discarded (#6929)"
        ),
        other => panic!("unexpected front of queue: {other:?}"),
    }
    match q.back() {
        Some(WorkerCommand::ExportOwnerRGSessions { sequence, .. }) => assert_ne!(
            *sequence,
            u64::MAX,
            "the refused command was enqueued at the back anyway"
        ),
        other => panic!("unexpected back of queue: {other:?}"),
    }
}

// The counter must NOT move on an accepted push. Without this, "increment on
// drop" is satisfied by incrementing unconditionally, which would report a
// steady stream of losses on a perfectly healthy dataplane and train the
// operator to ignore the number.
#[test]
fn worker_queue_6929_accepted_pushes_do_not_count_as_drops() {
    let mut q: VecDeque<WorkerCommand> = VecDeque::new();
    let before = WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed);
    for i in 0..16 {
        assert!(push_bounded(&mut q, export_command(i)));
    }
    assert_eq!(
        WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed),
        before,
        "an accepted push incremented the drop counter"
    );
}

// The drop counter is DISTINCT from the poison-recovery counter. They describe
// opposite outcomes — a poison recovery keeps the committed prefix and loses
// NOTHING, a capacity drop discards a command — and folding them into one
// number would tell an operator that something happened to the queue while
// hiding whether anything was lost.
#[test]
fn worker_queue_6929_drops_are_not_folded_into_poison_recoveries() {
    let mut q: VecDeque<WorkerCommand> = VecDeque::new();
    for i in 0..MAX_PENDING_WORKER_COMMANDS {
        push_bounded(&mut q, export_command(i as u64));
    }
    let poison_before = WORKER_COMMAND_QUEUE_POISON_RECOVERIES.load(Ordering::Relaxed);
    let drops_before = WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed);

    push_bounded(&mut q, export_command(1));

    assert!(
        WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed) > drops_before,
        "the capacity drop did not move the drop counter"
    );
    assert_eq!(
        WORKER_COMMAND_QUEUE_POISON_RECOVERIES.load(Ordering::Relaxed),
        poison_before,
        "a capacity drop moved the POISON-RECOVERY counter — the two describe opposite \
         outcomes (nothing lost vs. a command discarded) and have opposite remediations"
    );
}

// ---------------------------------------------------------------------------
// #6929 wiring guard.
//
// The four cells above exercise `push_bounded` DIRECTLY, so every one of them
// stays green if a producer is reverted to a bare `pending.push_back(..)` —
// they assert a property of the helper, not of the wiring. The bound is only
// worth anything if EVERY producer goes through it, and that is a property of
// the whole afxdp tree rather than of any single call, so it is bound here as
// a source-level agreement instead of 16 separate behavioural fixtures.
//
// Scope: production sources under `src/afxdp`. Test fixtures are excluded on
// purpose — `session_glue/tests.rs` and `newflow_contention_tests.rs` seed a
// queue by hand to drive the CONSUMER, and routing those through the cap would
// change what they exercise. `worker_queue.rs` is excluded because it contains
// the one legitimate `push_back`, inside `push_bounded` itself.


/// The balanced-paren argument text of a call whose `(` is at `open`.
///
/// Walks parens rather than reading to the end of the line, so a push spread
/// over several lines — `ha/state.rs` and `ha/session_import.rs` both have
/// them — is matched exactly like a single-line one.
fn call_argument(src: &str, open: usize) -> &str {
    let b = src.as_bytes();
    let mut depth = 1usize;
    let mut j = open + 1;
    while j < b.len() && depth > 0 {
        match b[j] {
            b'(' => depth += 1,
            b')' => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    &src[open + 1..j.saturating_sub(1).max(open + 1)]
}


/// Every bare `push_back(..)` in `src` whose argument mentions `WorkerCommand`,
/// as (1-based line, argument text).
fn bare_worker_command_pushes(src: &str) -> Vec<(usize, String)> {
    let cleaned = blank_cfg_test_modules(&blank_comments_and_strings(src));
    let mut hits = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = cleaned[from..].find("push_back(") {
        let at = from + rel;
        let open = at + "push_back".len();
        let arg = call_argument(&cleaned, open);
        if arg.contains("WorkerCommand") {
            let line = cleaned[..at].matches('\n').count() + 1;
            hits.push((line, arg.split_whitespace().collect::<Vec<_>>().join(" ")));
        }
        from = open + 1;
    }
    hits
}


#[test]
fn worker_queue_6929_every_production_producer_routes_through_push_bounded() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/afxdp");
    let mut files = Vec::new();
    afxdp_rs_files(&root, &mut files);

    let mut fixtures = 0usize;
    let mut production = 0usize;
    let mut bounded_calls = 0usize;
    let mut bare: Vec<String> = Vec::new();

    for path in &files {
        let rel = path
            .strip_prefix(&root)
            .expect("under src/afxdp")
            .to_string_lossy()
            .replace('\\', "/");
        if is_fixture(&root, &rel) {
            fixtures += 1;
            continue;
        }
        if rel == "worker_queue.rs" {
            continue;
        }
        production += 1;
        let src = std::fs::read_to_string(path).expect("read source");
        let cleaned = blank_cfg_test_modules(&blank_comments_and_strings(&src));
        bounded_calls += cleaned.matches("push_bounded(").count();
        for (line, arg) in bare_worker_command_pushes(&src) {
            bare.push(format!("{rel}:{line}: push_back({arg})"));
        }
    }

    // The absence assertion is only meaningful if the scan actually read the
    // tree, and it would pass vacuously if the fixture exclusion had gone
    // over-broad and swallowed every file. Both populations are asserted so a
    // scan that reached nothing fails instead of reporting a clean tree.
    assert!(
        production >= 200,
        "wiring scan reached only {production} production files under {} — \
         the walk or the fixture exclusion is broken, and an empty scan \
         reports a clean tree",
        root.display()
    );
    assert!(
        fixtures >= 2,
        "fixture exclusion matched {fixtures} files; the hand-seeded consumer \
         fixtures (session_glue/tests.rs, newflow_contention_tests.rs) must be \
         in the excluded set, not in the scanned one"
    );
    assert!(
        bounded_calls >= 12,
        "only {bounded_calls} push_bounded call sites in production afxdp \
         sources; #6929 converted 16 across 8 files, so the scan is not \
         reading the producers it is supposed to be guarding"
    );

    assert!(
        bare.is_empty(),
        "#6929: worker commands must be enqueued through \
         worker_queue::push_bounded, which refuses at \
         MAX_PENDING_WORKER_COMMANDS and counts the drop. A bare push_back \
         reopens the unbounded-growth path for a worker whose consumer has \
         died. Offending sites:\n{}",
        bare.join("\n")
    );
}

#[test]
fn worker_queue_6929_the_wiring_scan_can_actually_see_a_bare_push_back() {
    // The test above asserts an ABSENCE, which a detector that finds nothing
    // satisfies perfectly. This one proves the detector produces the finding
    // it claims is absent, and that neither the comment stripper nor the paren
    // walker is what makes the tree look clean.
    let sample = r#"
        // pending.push_back(WorkerCommand::UpsertLocal(commented_out));
        /* pending.push_back(WorkerCommand::UpsertSynced(block_commented)); */
        let msg = "pending.push_back(WorkerCommand::InAStringLiteral)";
        worker_queue::push_bounded(&mut pending, WorkerCommand::UpsertLocal(ok));
        #[cfg(test)]
        mod fixture {
            pending.push_back(WorkerCommand::DeleteSynced(test_fixture));
        }
        pending.push_back(WorkerCommand::DemoteOwnerRGS {
            owner_rgs: vec![1],
        });
        other.push_back(unrelated_item);
    "#;

    let hits = bare_worker_command_pushes(sample);
    assert_eq!(
        hits.len(),
        1,
        "detector must ignore inline cfg(test) queue setup and strip comments, \
         string literals, bounded calls, and unrelated push_back calls; got {hits:?}"
    );
    assert!(
        hits[0].1.contains("DemoteOwnerRGS"),
        "detector found the wrong production push: {:?}",
        hits[0]
    );
    // The real production push spans three lines: a line-oriented scan would miss it.
    assert!(
        hits[0].1.contains("owner_rgs"),
        "argument capture must span lines, so a multi-line push is not invisible: {:?}",
        hits[0]
    );
}

// ---------------------------------------------------------------------------
// #7201: the bounded prefix drain.
// ---------------------------------------------------------------------------
//
// The defect: `apply_worker_commands` took the WHOLE deque in one
// `core::mem::take` and dispatched every command in one uninterrupted loop,
// never touching its AF_XDP rings until the batch was done. Measured at the
// #6929 cap of 4096 commands that is 3.85 ms of unserviced rings — a LOWER
// bound (the measurement ran at a steering-map fd of `-1`, so the map syscalls
// failed at the fd check without paying the kernel-side insert) — against a
// 4096-slot RX ring that fills in ~1.97 ms at 25 Gbps with 1500 B frames. The
// burst arrives at RG activation, when the node has just become
// forwarding-authoritative.
//
// A survives-assertion is a FLOOR here just as it was for #6929: draining N
// commands and checking they all arrive passes identically with NO budget. Every
// cell below therefore queues PAST the budget and asserts what is left behind.

#[test]
fn worker_queue_7201_drain_takes_the_budget_and_reports_the_remainder() {
    let mut q: VecDeque<WorkerCommand> = VecDeque::new();
    let mut scratch: VecDeque<WorkerCommand> = VecDeque::new();
    let over = WORKER_COMMAND_DRAIN_BUDGET + 44;
    for i in 0..over {
        assert!(push_bounded(&mut q, export_command(i as u64)));
    }

    let backlogged = drain_bounded_into(&mut q, &mut scratch);
    assert_eq!(
        scratch.len(),
        WORKER_COMMAND_DRAIN_BUDGET,
        "the drain took {} commands instead of the {WORKER_COMMAND_DRAIN_BUDGET}-command \
         budget — an unbounded drain holds the AF_XDP rings for the whole batch",
        scratch.len()
    );
    assert_eq!(
        q.len(),
        44,
        "the remainder must stay in the SHARED queue for the next pass"
    );
    assert!(
        backlogged,
        "a drain that left 44 commands behind reported no backlog — the worker \
         loop reads this to decide whether it may go idle, so a false here parks \
         the rest of an RG-activation burst behind a 1 ms poll(2) each"
    );

    // FIFO, and a contiguous PREFIX: not merely 256 of the 300.
    let taken: Vec<u64> = scratch.iter().map(export_sequence).collect();
    assert_eq!(
        taken,
        (0..WORKER_COMMAND_DRAIN_BUDGET as u64).collect::<Vec<_>>(),
        "the budget must take the FRONT slice in order; reordering or skipping \
         breaks the UpsertSynced-then-DeleteSynced transitions the queue carries"
    );
    let left: Vec<u64> = q.iter().map(export_sequence).collect();
    assert_eq!(
        left,
        (WORKER_COMMAND_DRAIN_BUDGET as u64..over as u64).collect::<Vec<_>>(),
        "the remainder must be the untouched suffix, still in order"
    );

    // Second pass finishes it and clears the backlog signal.
    scratch.clear();
    let backlogged = drain_bounded_into(&mut q, &mut scratch);
    assert_eq!(scratch.len(), 44);
    assert!(
        !backlogged,
        "an emptied queue still reported a backlog — the worker would never go \
         idle, spinning a pinned core forever"
    );
}

#[test]
fn worker_queue_7201_drain_leaves_the_shared_queue_its_allocation() {
    // The allocation half of the finding. `core::mem::take(&mut *pending)`
    // handed the worker the producers' buffer and left the SHARED deque at
    // capacity zero, so the producers — which hold the lock — reallocated it
    // from nothing on every single pass.
    let mut q: VecDeque<WorkerCommand> = VecDeque::new();
    let mut scratch: VecDeque<WorkerCommand> = VecDeque::new();
    for i in 0..WORKER_COMMAND_DRAIN_BUDGET {
        push_bounded(&mut q, export_command(i as u64));
    }
    let grown = q.capacity();
    assert!(grown >= WORKER_COMMAND_DRAIN_BUDGET);

    drain_bounded_into(&mut q, &mut scratch);
    assert!(
        q.is_empty(),
        "precondition: this cell drains the queue completely, so the capacity \
         it then checks is a RETAINED allocation and not merely an unread tail"
    );
    assert!(
        q.capacity() >= grown,
        "the drain shrank the shared queue from {grown} to {} — `mem::take` \
         zeroes it, which is exactly the regrow this replaces",
        q.capacity()
    );
}

#[test]
fn worker_queue_7201_did_work_consumes_the_backlog_signal() {
    // `commands_backlogged` is only worth returning if the worker loop acts on
    // it, and the consumer is a local `did_work` inside a 1500-line function —
    // no unit fixture can reach it, so the wiring is bound as a source-level
    // agreement (the #6929 pattern).
    //
    // WHY THIS MATTERS MORE THAN IT LOOKS. `did_work` is set ONLY by
    // `poll_binding`, i.e. by packet work. Command work does not set it. So a
    // budget WITHOUT this wiring is a REGRESSION, not a partial fix: on a node
    // with no traffic yet — the standby that has just been promoted, which is
    // precisely when the RG-activation burst arrives — `idle_iters` runs past
    // `IDLE_SPIN_ITERS` and every remaining slice waits behind a 1 ms `poll(2)`
    // in Interrupt mode, turning a bounded 3.85 ms stall into ~16 ms of drain.
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/afxdp/worker/loop_body/mod.rs");
    let src = std::fs::read_to_string(&path).expect("read worker loop_body");
    // Comments blanked so this cannot be satisfied by the prose above the line
    // it is looking for — that comment names `did_work` and `commands_backlogged`
    // in exactly the shape being matched.
    let code = blank_comments_and_strings(&src);
    assert!(
        code.contains("commands_backlogged"),
        "precondition: the guard read a tree with no `commands_backlogged` in \
         it at all, so its agreement check below would pass vacuously"
    );

    let lines = code.lines().map(str::trim).collect::<Vec<_>>();
    let seed_starts = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| line.starts_with("let mut did_work").then_some(index))
        .collect::<Vec<_>>();
    assert_eq!(
        seed_starts.len(),
        1,
        "expected exactly one `did_work` seed to reason about; found {seed_starts:?}"
    );
    // rustfmt wraps the statement, so pin the complete normalized seed rather
    // than the first physical line. #18807 re-pins the #16217 (a936a6f802)
    // pending-neighbor timer work term alongside the existing backlog terms.
    let seed_start = seed_starts[0];
    let seed_end = lines[seed_start..]
        .iter()
        .position(|line| line.ends_with(';'))
        .expect("the did_work seed must terminate with a semicolon")
        + seed_start;
    let seed = lines[seed_start..=seed_end]
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        seed,
        "let mut did_work = commands_backlogged || !session_import_repairs.is_empty() || pending_timer_fired || refresh_owner_rgs_sweep.is_running();",
        "the worker loop no longer seeds `did_work` from the command backlog, pending-neighbor timer work, or an active RefreshOwnerRGS sweep. A \
         `let mut did_work = false;` here reverts #7201/#19027 to a pure regression: the \
         budget still splits the batch, but the loop classifies the split passes \
         as IDLE and parks each remaining slice behind a 1 ms poll(2)."
    );

    // The destructure must actually bind the field — a `..` rest pattern would
    // compile, leave `commands_backlogged` unbound, and take the seed line with
    // it, so pinning the seed alone is not enough.
    // #9720: `transition_debt_pending` joined the destructure after
    // `commands_backlogged` — pin the pair verbatim (a `..` rest pattern
    // would compile and silently drop either field; the 9720 guard below
    // pins the carry the new field feeds).
    assert!(
        code.contains(
            "commands_backlogged,\n            transition_debt_pending: transition_debt_pending_now,\n            session_import_repair_pending: session_import_repair_pending_now,\n            deleted_pptp_control_channels,\n        } = command_results;"
        ),
        "`commands_backlogged` and both repair-pending carries must be \
         destructured out of WorkerCommandResults at the call site"
    );
}

#[test]
fn worker_queue_9720_gate_truth_table() {
    for has in [false, true] {
        for transition_changed in [false, true] {
            for transition_pending in [false, true] {
                for import_changed in [false, true] {
                    for import_pending in [false, true] {
                        assert_eq!(
                            should_apply_worker_commands(
                                has,
                                transition_changed,
                                transition_pending,
                                import_changed,
                                import_pending,
                            ),
                            has
                                || transition_changed
                                || transition_pending
                                || import_changed
                                || import_pending,
                            "gate truth table diverged with queue={has}, transition_changed={transition_changed}, transition_pending={transition_pending}, import_changed={import_changed}, import_pending={import_pending}"
                        );
                    }
                }
            }
        }
    }
    assert!(should_apply_worker_commands(false, false, false, true, false));
    assert!(should_apply_worker_commands(false, false, false, false, true));
    assert!(!should_apply_worker_commands(false, false, false, false, false));
}

#[test]
fn worker_queue_9720_loop_gate_wiring() {
    // The gate helper is only worth having if the worker loop calls it with
    // a FRESH epoch load, consumes last-observed AFTER apply returns, and
    // carries the pending flag — and that consumer is locals inside a
    // 3000-line function no unit fixture can reach, so the wiring is bound
    // as a source-level agreement (the #7201 pattern above). Without it, a
    // helper-tested-but-unwired loop strands debt exactly like v2 while
    // every behavioral cell stays green (cells drive `apply_worker_commands`
    // directly and never pass through the loop gate).
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/afxdp/worker/loop_body/mod.rs");
    let src = std::fs::read_to_string(&path).expect("read worker loop_body");
    let code = blank_comments_and_strings(&src);
    for token in [
        "should_apply_worker_commands",
        "transition_debt_epoch(worker_id)",
        "last_transition_debt_epoch",
        "transition_debt_pending",
        "session_import_repair_epoch(worker_id)",
        "last_session_import_repair_epoch",
        "session_import_repair_pending",
    ] {
        assert!(
            code.contains(token),
            "precondition: the guard read a tree with no `{token}` in it at all, \
             so its agreement checks below would pass vacuously"
        );
    }
    // Fresh load sampled into a local every pass (not hoisted, not reused).
    assert!(
        code.contains("let transition_debt_epoch =")
            && code.contains("transition_debt_epoch(worker_id)"),
        "the loop must sample a fresh transition-debt epoch every pass"
    );
    // The gate call itself.
    assert!(
        code.contains("should_apply_worker_commands("),
        "the loop must gate `apply_worker_commands` on `should_apply_worker_commands`"
    );
    // Post-apply consume: last-observed is assigned the sampled epoch only
    // on passes that applied (a record landing mid-apply refires next pass).
    assert!(
        code.contains("last_transition_debt_epoch = transition_debt_epoch;"),
        "last-observed must be consumed from the sampled epoch after apply"
    );
    // Pending carry across passes.
    assert!(
        code.contains("transition_debt_pending = transition_debt_pending_now;"),
        "the loop must carry `transition_debt_pending` across passes"
    );
}

/// #8325: the `#[cfg(test)]`-derived predicate must AGREE with the filename
/// patterns it replaces, on every file in the tree.
///
/// This is the control that makes the change safe to land. A derived predicate
/// that quietly classified a PRODUCTION file as a fixture would weaken every
/// canary built on it — silently, and in the direction where a canary stops
/// looking at code rather than starting to look at the wrong code. Nothing else
/// in the suite would notice: each canary is a content match against an expected
/// set, so a shrunken population simply finds fewer things and still passes.
///
/// So the two are run side by side over the whole tree and every disagreement is
/// reported with its path. The old patterns are reproduced here verbatim rather
/// than referenced, because the point is to compare against what the tree used
/// to believe, and a shared helper would make both sides move together.
#[test]
fn cfg_test_derived_fixture_predicate_agrees_with_the_filename_patterns_8325() {
    fn legacy(rel: &str) -> bool {
        rel == "tests.rs"
            || rel.ends_with("/tests.rs")
            || rel.ends_with("_tests.rs")
            || rel.contains("/tests/")
            || rel.starts_with("tests_")
            || rel.contains("/tests_")
    }

    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let cfg_test = cfg_test_modules(&src);
    let mut files = Vec::new();
    afxdp_rs_files(&src, &mut files);

    // Positive control on the scan itself. An empty declaration set would make
    // the derived predicate answer `false` for everything, which reads as "no
    // fixtures exist" and would fail below as a wall of disagreements rather
    // than as the scanner defect it actually is.
    assert!(
        cfg_test.len() > 20,
        "the #[cfg(test)] scan found only {} module declarations, which cannot be \
         right for this tree — the scan is broken and every verdict below would \
         be about the scanner rather than about the predicate",
        cfg_test.len()
    );
    assert!(
        files.len() > 100,
        "the file walk found only {} .rs files under src/",
        files.len()
    );

    let mut only_legacy = Vec::new();
    let mut only_derived = Vec::new();
    for path in &files {
        let rel = path
            .strip_prefix(&src)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let l = legacy(&rel);
        let d = is_fixture_with(&rel, &cfg_test);
        if l && !d {
            only_legacy.push(rel);
        } else if d && !l {
            only_derived.push(rel);
        }
    }

    // BOTH directions are reported before failing. The first version asserted
    // them in sequence, so the second assert never ran while the first was red —
    // and the two disagreements have completely different diagnoses. A test that
    // can only ever show you one half of a comparison is not a comparison.
    // ONLY_LEGACY is the safety property and it must be EMPTY. A file the
    // filename patterns skipped but the derived rule does not resolve would be
    // reclassified as PRODUCTION — the direction that adds files to a canary's
    // population, which is loud rather than silent, but still a change nobody
    // asked for.
    //
    // ONLY_DERIVED is the IMPROVEMENT, not a failure: files the patterns missed.
    // It is asserted against a floor so a broken scan cannot silently shrink it
    // back to the old behaviour, and reported by name so growth is visible.
    const KNOWN_MISSED_BY_FILENAME: usize = 18;
    assert!(
        only_derived.len() >= KNOWN_MISSED_BY_FILENAME,
        "#8325: the derived predicate now finds only {} test files that the \
         filename patterns miss, against {} when this landed. The scan has \
         regressed — files are being classified as PRODUCTION again. Do not \
         lower this number to make the test pass; find what the scan stopped \
         resolving.",
        only_derived.len(),
        KNOWN_MISSED_BY_FILENAME
    );

    let mut report = String::new();
    if !only_legacy.is_empty() {
        report.push_str(&format!(
            "\n{} file(s) match a filename pattern but do not resolve from a \
             #[cfg(test)] declaration. Either the declaration is missing the attribute \
             — in which case the file IS production and the old predicate was wrong to \
             skip it — or the scan failed to resolve it, most likely a #[path] or \
             visibility form it does not handle:\n  {}\n",
            only_legacy.len(),
            only_legacy.join("\n  ")
        ));
    }
    assert!(report.is_empty(), "#8325: predicates disagree.{report}");
}

// #13076 (D4-15): worker_queue.rs must stay below the 2000-LOC
// [REFACTOR] ceiling (docs/refactoring-audit.md). The PPTP broadcast
// subsystem and its inline test modules pushed it to 2058 LOC despite
// this sibling test file already existing. This guard fails on the
// pre-split tree and passes once the PPTP production code lives in
// pptp_broadcast.rs and the inline test modules live here.
#[test]
fn worker_queue_13076_below_refactor_ceiling_and_pptp_extracted() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/afxdp");
    let wq = std::fs::read_to_string(root.join("worker_queue.rs")).expect("worker_queue.rs");
    let wq_loc = wq.lines().count();
    assert!(
        wq_loc < 2000,
        "worker_queue.rs is {wq_loc} LOC, at/above the 2000-LOC [REFACTOR] ceiling; \
         move the PPTP broadcast subsystem to pptp_broadcast.rs and inline tests here"
    );
    assert!(
        !wq.contains("mod pptp_broadcast_tests_7699"),
        "inline pptp_broadcast_tests_7699 must live in worker_queue_tests.rs, not worker_queue.rs"
    );
    assert!(
        !wq.contains("mod session_import_repair_debt_tests_11360"),
        "inline session_import_repair_debt_tests_11360 must live in worker_queue_tests.rs"
    );
    assert!(
        !wq.contains("fn broadcast_pptp_install"),
        "PPTP broadcast production code must live in pptp_broadcast.rs, not worker_queue.rs"
    );
    let pptp = std::fs::read_to_string(root.join("pptp_broadcast.rs"))
        .expect("pptp_broadcast.rs must exist as the extracted PPTP broadcast module");
    assert!(
        pptp.contains("fn broadcast_pptp_install")
            && pptp.contains("fn drain_pptp_control_inbox_for_worker"),
        "pptp_broadcast.rs must own the PPTP broadcast/drain entry points"
    );
    assert!(
        wq.contains("pub(in crate::afxdp) use pptp_broadcast::{"),
        "worker_queue.rs must re-export the PPTP entry points from pptp_broadcast"
    );
}

// ---------------------------------------------------------------------------
// #13076 (D4-15): PPTP broadcast tests (#7699), moved verbatim from the
// inline `pptp_broadcast_tests_7699` module in worker_queue.rs. They now
// exercise the extracted pptp_broadcast module; `use super::*` resolves
// through worker_queue's re-exports, and MAX_PENDING_WORKER_COMMANDS /
// WORKER_COMMAND_DRAIN_BUDGET / drain_bounded_into / lock_recover keep
// resolving from worker_queue itself.
// ---------------------------------------------------------------------------
use super::pptp_broadcast::retry_pending_pptp_call_installs_for_test as retry_pending_pptp_call_installs;

use crate::session::pptp::PptpCall;

fn queues(n: usize) -> Vec<Arc<crate::afxdp::WorkerCommandQueue>> {
    (0..n).map(|_| Arc::new(crate::afxdp::WorkerCommandQueue::new())).collect()
}

fn a_ctl() -> crate::session::pptp::ControlChannelId {
    crate::session::pptp::ControlChannelId::new(
        "198.51.100.7".parse().unwrap(),
        49152,
        "203.0.113.9".parse().unwrap(),
        1723,
    )
}

fn a_call() -> PptpCall {
    PptpCall::new(
        "198.51.100.7".parse().unwrap(),
        0x1111,
        "203.0.113.9".parse().unwrap(),
        0x2222,
    )
}

/// EVERY worker must get the install, not just one.
///
/// This is the property the whole broadcast exists for: RSS lands a call's
/// data packets on a worker chosen by the flow hash, which is generally not
/// the one that saw its control channel. A send-to-one would leave the call
/// unresolvable on N-1 workers, and a fixture with a single queue would not
/// notice — so this asserts over several.
#[test]
fn an_install_reaches_every_worker_7699() {
    let qs = queues(4);
    assert_eq!(broadcast_pptp_install(&qs, a_call(), a_ctl(), 0).0, 4);
    for (i, q) in qs.iter().enumerate() {
        let pending = q.lock().expect("queue");
        assert_eq!(pending.len(), 1, "worker {i} did not receive the install");
        assert!(matches!(pending[0], WorkerCommand::InstallPptpCall { .. }));
    }
}

/// A teardown must reach every worker too.
///
/// Asserted separately rather than assumed symmetric with the install: a
/// worker that keeps a stale association re-pairs a REUSED 16-bit call id
/// onto a dead handle, which is a mis-attribution rather than a leak.
#[test]
fn a_teardown_reaches_every_worker_7699() {
    let qs = queues(3);
    assert_eq!(broadcast_pptp_forget(&qs, 0xdead_beef), 3);
    for q in &qs {
        let pending = q.lock().expect("queue");
        assert!(matches!(pending[0], WorkerCommand::ForgetPptpCall(0xdead_beef)));
    }
}

/// A FULL queue is reported, not swallowed.
///
/// `push_bounded` drops when the queue is at capacity, so a broadcast can
/// be partial. That is survivable — the missed worker resolves those
/// packets as unassociated and forwards them — but it must be VISIBLE, or a
/// caller cannot tell a complete broadcast from one that reached half the
/// dataplane. The count is the signal.
#[test]
fn a_full_queue_makes_the_broadcast_report_short_7699() {
    let qs = queues(2);
    {
        let mut full = qs[1].lock().expect("queue");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }
    let (accepted, unsent) = broadcast_pptp_install(&qs, a_call(), a_ctl(), 0);
    assert_eq!(
        accepted,
        1,
        "a broadcast that reached only one of two workers must report 1; \
         reporting 2 would let a caller treat a half-delivered association \
         as installed"
    );
    assert_eq!(unsent, vec![Arc::as_ptr(&qs[1]) as usize]);
}

/// A refused recipient must learn through its own peer-excluding drain.
///
/// Worker Q's queue refused X's broadcast. Q's peer list contains only X,
/// so the retry must apply to Q's own session table rather than consume the
/// shared gate and skip Q's identity.
#[test]
fn a_refused_worker_applies_its_install_retry_to_its_own_table_12133() {
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox,
        fixtures_7699::outgoing_call_reply,
    };

    let pac: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    let pns: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let queues = queues(2);
    {
        let mut full = queues[0].lock().expect("Q queue");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }

    let inbox = PptpControlInbox::default();
    let mut x_sessions = crate::session::SessionTable::new();
    let mut q_sessions = crate::session::SessionTable::new();
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pns,
        dst: pac,
        src_port: 49152,
        dst_port: 1723,
        captured_ns: 9,
        payload: crate::session::pptp_control::fixtures_7699::outgoing_call_request(0x2222),
    }));
    assert!(inbox.push(PendingControlSegment { epoch: 0,        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49152,
        captured_ns: 10,
        payload: outgoing_call_reply(0x1111, 0x2222, 1),
    }));
    // X's peer list contains Q, but excludes X itself.
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut x_sessions,
            Some(&queues[1]),
            std::slice::from_ref(&queues[0]),
            1_000_000_000,
        ),
        1
    );
    let handle = PptpCall::new(pac, 0x1111, pns, 0x2222).handle();
    assert_eq!(x_sessions.pptp().resolve(pac, 0x1111), Some(handle));
    assert!(
        !queues[0]
            .lock()
            .expect("Q queue")
            .iter()
            .any(|command| matches!(command, WorkerCommand::InstallPptpCall { .. })),
        "the full Q queue must have refused X's first broadcast"
    );

    drain_queue_bounded(&queues[0]);
    // Q's peer list contains X, but excludes Q. Q is first through the
    // retry gate, so its own table must receive the refused record.
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut q_sessions,
            Some(&queues[0]),
            std::slice::from_ref(&queues[1]),
            2_000_000_000,
        ),
        0,
        "a retry must not count as a second local learn"
    );
    assert_eq!(
        q_sessions.pptp().resolve(pac, 0x1111),
        Some(handle),
        "Q skipped its own refused queue after consuming the shared retry gate"
    );
    assert_eq!(q_sessions.pptp().resolve(pns, 0x2222), Some(handle));
}

/// A real CDN frees the colliding alias, after a peer-present broadcast
/// left the replacement retry pending for Q.
#[test]
fn own_retry_retains_allocator_collision_until_cdn_frees_alias_12133() {
    use crate::session::pptp::{ControlChannelId, PptpCall};
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox,
        fixtures_7699::{call_disconnect_notify, outgoing_call_reply},
    };

    let (pac, pns): (std::net::IpAddr, std::net::IpAddr) = (
        "198.51.100.7".parse().unwrap(),
        "203.0.113.9".parse().unwrap(),
    );
    let control = ControlChannelId::new(pac, 1723, pns, 49152);
    let old_call = PptpCall::new(pac, 0x1111, pns, 0x2222);
    let replacement = PptpCall::new(pac, 0x1111, pns, 0x3333);
    let queues = queues(2);
    let mut q_sessions = crate::session::SessionTable::new();
    let mut x_sessions = crate::session::SessionTable::new();
    q_sessions
        .pptp_mut()
        .install(old_call, control, 10)
        .expect("old Q association");
    {
        let mut full = queues[0].lock().expect("Q queue");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }
    let inbox = PptpControlInbox::default();
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pns,
        dst: pac,
        src_port: 49152,
        dst_port: 1723,
        captured_ns: 29,
        payload: crate::session::pptp_control::fixtures_7699::outgoing_call_request(0x3333),
    }));
    assert!(inbox.push(PendingControlSegment { epoch: 0,        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49152,
        captured_ns: 30,
        payload: outgoing_call_reply(0x1111, 0x3333, 1),
    }));

    // X learns the reply and its real broadcast is refused by Q's full
    // queue. Q retains the older association, so a direct retry collides.
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut x_sessions,
            Some(&queues[1]),
            std::slice::from_ref(&queues[0]),
            1_000_000_000,
        ),
        1
    );
    assert_eq!(
        x_sessions.pptp().resolve(pac, 0x1111),
        Some(replacement.handle())
    );
    assert_eq!(
        q_sessions.pptp().resolve(pac, 0x1111),
        Some(old_call.handle())
    );
    queues[0].lock().expect("Q queue").clear();
    drain_pptp_control_inbox_for_worker(
        &inbox,
        &mut q_sessions,
        Some(&queues[0]),
        std::slice::from_ref(&queues[1]),
        2_000_000_000,
    );
    assert_eq!(
        q_sessions.pptp().resolve(pac, 0x1111),
        Some(old_call.handle())
    );

    // The real disconnect timestamp predates the replacement reply. It
    // frees only the old association and does not cancel the newer retry.
    assert!(inbox.push(PendingControlSegment { epoch: 0,        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49152,
        captured_ns: 20,
        payload: call_disconnect_notify(0x1111),
    }));
    drain_pptp_control_inbox_for_worker(
        &inbox,
        &mut q_sessions,
        Some(&queues[0]),
        std::slice::from_ref(&queues[1]),
        3_000_000_000,
    );
    assert_eq!(q_sessions.pptp().resolve(pac, 0x1111), None);
    drain_pptp_control_inbox_for_worker(
        &inbox,
        &mut q_sessions,
        Some(&queues[0]),
        std::slice::from_ref(&queues[1]),
        4_000_000_000,
    );
    assert_eq!(
        q_sessions.pptp().resolve(pac, 0x1111),
        Some(replacement.handle()),
        "the collision retry must survive until the real CDN frees the alias"
    );

    let forwarding = crate::afxdp::ForwardingState::default();
    let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
    let mut scratch = VecDeque::new();
    let result = crate::afxdp::session_glue::apply_worker_commands(
        &queues[1],
        &mut x_sessions,
        crate::afxdp::SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &std::collections::BTreeMap::new(),
        &dynamic_neighbors,
        0,
        &mut scratch,
    );
    assert!(!result.commands_backlogged);
    assert_eq!(
        x_sessions.pptp().resolve(pac, 0x1111),
        Some(replacement.handle()),
        "the older CDN must not remove a later association on the peer"
    );
    assert!(
        inbox.take_call_install_retries(5_000_000_000).is_empty(),
        "a successful own-table install acknowledges Q"
    );
}

fn drain_queue_bounded(queue: &Arc<crate::afxdp::WorkerCommandQueue>) {
    let mut scratch = VecDeque::new();
    for _ in 0..MAX_PENDING_WORKER_COMMANDS.div_ceil(WORKER_COMMAND_DRAIN_BUDGET) {
        let backlogged = {
            let mut pending = lock_recover(queue);
            drain_bounded_into(&mut pending, &mut scratch)
        };
        scratch.clear();
        if !backlogged {
            break;
        }
    }
    assert!(queue.lock().expect("drained queue").is_empty());
}

/// A CDN cancels an outstanding install retry before the queue is cleared.
#[test]
fn a_cdn_cancels_a_pending_pptp_install_retry_12133() {
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox,
        fixtures_7699::{call_disconnect_notify, outgoing_call_reply},
    };

    let pac: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    let pns: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let queues = queues(2);
    {
        let mut full = queues[1].lock().expect("queue");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }
    let inbox = PptpControlInbox::default();
    let mut local = crate::session::SessionTable::new();
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pns,
        dst: pac,
        src_port: 49152,
        dst_port: 1723,
        captured_ns: 9,
        payload: crate::session::pptp_control::fixtures_7699::outgoing_call_request(0x2222),
    }));
    assert!(inbox.push(PendingControlSegment { epoch: 0,        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49152,
        captured_ns: 10,
        payload: outgoing_call_reply(0x1111, 0x2222, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut local, &queues, 1_000_000_000),
        1
    );

    assert!(inbox.push(PendingControlSegment { epoch: 0,        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49152,
        captured_ns: 20,
        payload: call_disconnect_notify(0x1111),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut local, &queues, 2_000_000_000),
        0
    );
    assert_eq!(local.pptp().resolve(pac, 0x1111), None);

    queues[1].lock().expect("queue").clear();
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut local, &queues, 3_000_000_000),
        0
    );
    let pending = queues[1].lock().expect("queue");
    assert!(
        pending.iter().any(|command| matches!(
            command,
            WorkerCommand::ForgetPptpCallByControl(disconnect)
                if disconnect.call_id == 0x1111
        )),
        "the refused CDN must still retry"
    );
    assert!(
        !pending
            .iter()
            .any(|command| matches!(command, WorkerCommand::InstallPptpCall { .. })),
        "a CDN must cancel a pending install, or the install retries after \
         the teardown and resurrects the call"
    );
}

/// A CDN for A must not cancel B's retry on the same control channel.
///
/// The next interval is the #12133 path under test: after Q's bounded
/// queue drain, Q's self-excluding drainer must still learn B directly.
#[test]
fn a_cdn_cancels_only_its_call_and_the_next_call_still_retries_12133() {
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox,
        fixtures_7699::{call_disconnect_notify, outgoing_call_reply},
    };

    let pac: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    let pns: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let queues = queues(2);
    {
        let mut full = queues[0].lock().expect("Q queue");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }
    let inbox = PptpControlInbox::default();
    let mut x_sessions = crate::session::SessionTable::new();
    let mut q_sessions = crate::session::SessionTable::new();
    for (captured_ns, call_id, peer_call_id) in [(10, 0x1111, 0x2222), (11, 0x3333, 0x4444)] {
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49152,
            dst_port: 1723,
            captured_ns: captured_ns - 1,
            payload: crate::session::pptp_control::fixtures_7699::outgoing_call_request(peer_call_id),
        }));
        assert!(inbox.push(PendingControlSegment { epoch: 0,            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49152,
            captured_ns,
            payload: outgoing_call_reply(call_id, peer_call_id, 1),
        }));
    }
    // X's peer list contains Q only; both installs are refused there.
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut x_sessions,
            Some(&queues[1]),
            std::slice::from_ref(&queues[0]),
            1_000_000_000,
        ),
        2
    );
    assert!(inbox.push(PendingControlSegment { epoch: 0,        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49152,
        captured_ns: 20,
        payload: call_disconnect_notify(0x1111),
    }));
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut x_sessions,
            Some(&queues[1]),
            std::slice::from_ref(&queues[0]),
            2_000_000_000,
        ),
        0
    );
    assert_eq!(x_sessions.pptp().resolve(pac, 0x1111), None);
    assert_eq!(
        x_sessions.pptp().resolve(pac, 0x3333),
        Some(PptpCall::new(pac, 0x3333, pns, 0x4444).handle())
    );

    drain_queue_bounded(&queues[0]);
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut q_sessions,
            Some(&queues[0]),
            std::slice::from_ref(&queues[1]),
            3_000_000_000,
        ),
        0,
        "retrying B is not a second local learn"
    );
    assert_eq!(
        q_sessions.pptp().resolve(pac, 0x1111),
        None,
        "the CDN-named call A must not be retried"
    );
    let b_handle = PptpCall::new(pac, 0x3333, pns, 0x4444).handle();
    assert_eq!(
        q_sessions.pptp().resolve(pac, 0x3333),
        Some(b_handle),
        "the CDN for A canceled B's retry, restoring #12133 for B"
    );
    assert_eq!(q_sessions.pptp().resolve(pns, 0x4444), Some(b_handle));
}

/// Closing the control channel cancels retries learned on that channel.
#[test]
fn closing_a_control_channel_cancels_a_pending_pptp_install_retry_12133() {
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox, fixtures_7699::outgoing_call_reply,
    };

    let pac: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    let pns: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let queues = queues(2);
    {
        let mut full = queues[1].lock().expect("queue");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }
    let inbox = PptpControlInbox::default();
    let mut local = crate::session::SessionTable::new();
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pns,
        dst: pac,
        src_port: 49152,
        dst_port: 1723,
        captured_ns: 9,
        payload: crate::session::pptp_control::fixtures_7699::outgoing_call_request(0x2222),
    }));
    assert!(inbox.push(PendingControlSegment { epoch: 0,        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49152,
        captured_ns: 10,
        payload: outgoing_call_reply(0x1111, 0x2222, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut local, &queues, 1_000_000_000),
        1
    );

    let control_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: libc::IPPROTO_TCP as u8,
        src_ip: pac,
        dst_ip: pns,
        src_port: 1723,
        dst_port: 49152,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let (forgotten, _) = crate::afxdp::poll_descriptor::forget_pptp_control_channel(
        &mut local,
        &inbox,
        None,
        &queues,
        &control_key,
        20,
    );
    assert_eq!(forgotten, 1);
    assert_eq!(local.pptp().resolve(pac, 0x1111), None);

    queues[1].lock().expect("queue").clear();
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut local, &queues, 2_000_000_000),
        0
    );
    let pending = queues[1].lock().expect("queue");
    assert!(
        pending.iter().any(|command| matches!(
            command,
            WorkerCommand::ForgetPptpControlChannel { closed_ns: 20, .. }
        )),
        "the channel close must still reach the late worker"
    );
    assert!(
        !pending
            .iter()
            .any(|command| matches!(command, WorkerCommand::InstallPptpCall { .. })),
        "a channel close must cancel pending installs, or one retries after \
         the teardown and resurrects a call"
    );
}

/// A complete later broadcast supersedes an older refused install retry.
#[test]
fn a_complete_rebroadcast_clears_the_older_install_retry_12133() {
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox, fixtures_7699::outgoing_call_reply,
    };

    let pac: std::net::IpAddr = "198.51.100.7".parse().unwrap();
    let pns: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let queues = queues(2);
    {
        let mut full = queues[1].lock().expect("refused queue");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }
    let inbox = PptpControlInbox::default();
    let mut local = crate::session::SessionTable::new();
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pns,
        dst: pac,
        src_port: 49152,
        dst_port: 1723,
        captured_ns: 9,
        payload: crate::session::pptp_control::fixtures_7699::outgoing_call_request(0x2222),
    }));
    assert!(inbox.push(PendingControlSegment { epoch: 0,        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49152,
        captured_ns: 10,
        payload: outgoing_call_reply(0x1111, 0x2222, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut local, &queues, 1_000_000_000),
        1
    );

    // Keep the old retry alive and advance only its gate while Q remains
    // full. A new reply can then be parsed before another retry snapshot.
    retry_pending_pptp_call_installs(&inbox, &mut local, None, &queues, 2_000_000_000);
    queues[1].lock().expect("refused queue").clear();
    assert!(inbox.push(PendingControlSegment { epoch: 0,        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49152,
        captured_ns: 20,
        payload: outgoing_call_reply(0x1111, 0x2222, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut local, &queues, 2_500_000_000),
        1
    );

    retry_pending_pptp_call_installs(&inbox, &mut local, None, &queues, 3_000_000_000);
    let pending = queues[1].lock().expect("previously refused queue");
    let learned_ns: Vec<_> = pending
        .iter()
        .filter_map(|command| match command {
            WorkerCommand::InstallPptpCall { learned_ns, .. } => Some(*learned_ns),
            _ => None,
        })
        .collect();
    assert_eq!(
        learned_ns,
        vec![20],
        "the old refusal survived a complete re-broadcast and retried too"
    );
}


// ---------------------------------------------------------------------------
// #13076 (D4-15): session-import repair-debt tests (#11360), moved
// verbatim from the inline `session_import_repair_debt_tests_11360`
// module in worker_queue.rs.
// ---------------------------------------------------------------------------

use std::net::{IpAddr, Ipv4Addr};


fn key(index: usize) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        src_port: index as u16,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    }
}

#[test]
fn repair_debt_is_bounded_and_keeps_the_latest_position_11360() {
    let mut debt = SessionImportRepairDebt::default();
    for index in 0..MAX_PENDING_SESSION_IMPORT_REPAIRS {
        debt.record(key(index), index as u64 + 1)
            .expect("entry below per-worker repair cap");
    }
    assert_eq!(debt.entries.len(), MAX_PENDING_SESSION_IMPORT_REPAIRS);

    let first = key(0);
    let original_token = debt.entries.get(&first).expect("first repair").1;
    assert!(
        debt.record(first.clone(), 5000).is_ok(),
        "a latest intent must replace the existing slot even when the map is full"
    );
    let (position, latest_token) = debt.entries.get(&first).expect("updated repair");
    assert_eq!(*position, 5000);
    assert_ne!(*latest_token, original_token);
    assert_eq!(debt.entries.len(), MAX_PENDING_SESSION_IMPORT_REPAIRS);

    assert!(
        debt.take_ready(usize::MAX, 4999)
            .iter()
            .all(|repair| repair.key != first),
        "repair escaped before its FIFO position"
    );
    assert!(
        debt.take_ready(usize::MAX, 5000)
            .iter()
            .any(|repair| repair.key == first),
        "latest repair did not become ready at its FIFO position"
    );
    assert!(
        debt.record(key(MAX_PENDING_SESSION_IMPORT_REPAIRS), 5000)
            .is_err(),
        "a distinct repair beyond the bound must escalate as overflow"
    );
    assert_eq!(debt.entries.len(), MAX_PENDING_SESSION_IMPORT_REPAIRS);
}
#[test]
fn repair_target_survives_recording_after_its_queue_prefix_drains_11360() {
    const WORKER_ID: u32 = crate::nat::MAX_NAT_HOLDER_WORKERS - 1;
    clear_session_import_repairs(WORKER_ID);
    let key = key(5000);
    let queue = crate::afxdp::WorkerCommandQueue::new();
    let pending = lock_recover(&queue);
    let target = session_import_repair_position(WORKER_ID, 4).expect("valid worker");
    note_worker_commands_drained(WORKER_ID, 4);
    assert!(record_session_import_repair(WORKER_ID, &key, target));
    drop(pending);

    let (ready, ready_remains, pending) =
        take_ready_session_import_repairs(WORKER_ID, SESSION_IMPORT_REPAIR_DRAIN_BUDGET);
    assert_eq!(ready.len(), 1, "the drained prefix must make repair due");
    assert_eq!(ready[0].key, key);
    assert!(!ready_remains);
    assert!(pending);
    complete_session_import_repair(WORKER_ID, &ready[0]);
    assert!(!has_session_import_repair_debt(WORKER_ID));
}

/// #16609: a hostile PPTP server reusing one call-id alias with 64
/// distinct peer call-ids on a single worker. The first reply learns;
/// the other 63 collide. Acceptance: retention stays bounded (hard
/// cap in general) and the refusal counter stays at 63 across every
/// later tick — no per-second re-attempt may re-count a retained
/// refusal. Pre-fix: collisions grew 63,126,189,... per tick.
#[test]
fn permanent_collision_self_retry_is_bounded_and_counted_once_16609() {
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox,
        fixtures_7699::outgoing_call_reply,
    };
    let (pac, pns): (std::net::IpAddr, std::net::IpAddr) = (
        "198.51.100.7".parse().unwrap(),
        "203.0.113.9".parse().unwrap(),
    );
    let queues = queues(1);
    let inbox = PptpControlInbox::default();
    let mut sessions = crate::session::SessionTable::new();
    for i in 0..64u16 {
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49152,
            dst_port: 1723,
            captured_ns: 10 + u64::from(i),
            payload: crate::session::pptp_control::fixtures_7699::outgoing_call_request(0x2000 + i),
        }));
    }
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox, &mut sessions, Some(&queues[0]), &[], 1_000_000_000,
        ),
        0,
        "call requests only record pending pairing state"
    );
    for i in 0..64u16 {
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49152,
            captured_ns: 100 + u64::from(i),
            payload: outgoing_call_reply(0x1111, 0x2000 + i, 1),
        }));
    }
    let learned = drain_pptp_control_inbox_for_worker(
        &inbox, &mut sessions, Some(&queues[0]), &[], 2_000_000_000,
    );
    assert_eq!(learned, 1, "only the first same-alias reply learns");
    assert_eq!(sessions.pptp().counters().allocator_collisions, 63);
    assert!(
        inbox.pending_call_installs_len()
            <= crate::session::pptp_control::MAX_PENDING_CALL_INSTALLS,
        "retention exceeds the hard cap: {}",
        inbox.pending_call_installs_len()
    );
    for tick in 3..=8u64 {
        drain_pptp_control_inbox_for_worker(
            &inbox, &mut sessions, Some(&queues[0]), &[], tick * 1_000_000_000,
        );
        assert!(
            inbox.pending_call_installs_len()
                <= crate::session::pptp_control::MAX_PENDING_CALL_INSTALLS,
            "tick {tick}: retention exceeds the hard cap"
        );
        assert_eq!(
            sessions.pptp().counters().allocator_collisions, 63,
            "tick {tick}: a retained retry re-counted a permanent refusal"
        );
    }
}

/// #16609: the retained-retry store is hard-capped before commitment
/// and a retry past its age bound (association idle timeout) is
/// pruned at the retry walk instead of cloned out forever.
#[test]
fn pending_call_installs_are_capped_and_age_pruned_16609() {
    use crate::session::pptp::{ControlChannelId, PptpCall};
    use crate::session::pptp_control::{
        MAX_PENDING_CALL_INSTALLS, PptpControlInbox,
    };
    let (pac, pns): (std::net::IpAddr, std::net::IpAddr) = (
        "198.51.100.7".parse().unwrap(),
        "203.0.113.9".parse().unwrap(),
    );
    let control = ControlChannelId::new(pac, 1723, pns, 49152);
    let inbox = PptpControlInbox::default();
    for i in 0..(MAX_PENDING_CALL_INSTALLS as u16 + 64) {
        let call = PptpCall::new(pac, 0x4000 + i, pns, 0x5000 + i);
        inbox.record_call_install(call, control, 10, vec![77]);
    }
    assert_eq!(inbox.pending_call_installs_len(), MAX_PENDING_CALL_INSTALLS);
    assert_eq!(
        inbox.take_call_install_retries(1_000_000_000).len(),
        MAX_PENDING_CALL_INSTALLS
    );
    let past_ttl = 10 + crate::session::pptp::ASSOCIATION_IDLE_TIMEOUT_NS + 2_000_000_000;
    assert!(inbox.take_call_install_retries(past_ttl).is_empty());
    assert_eq!(inbox.pending_call_installs_len(), 0);
}

/// #19303: a TCP/1723 channel that never taught any PPTP association must NOT
/// fan out `ForgetPptpControlChannel` to peer workers or leak forget retries
/// when a peer queue is full — both when the inbox is idle (zero inbox mutex
/// locks) and when another unrelated PPTP channel IS active.
#[test]
fn untaught_port_1723_close_does_not_fan_out_or_leak_retries_19303() {
    use crate::session::pptp::ControlChannelId;
    use crate::session::pptp_control::PptpControlInbox;

    let inbox = PptpControlInbox::default();
    let mut local = crate::session::SessionTable::new();
    let queues = queues(2);
    {
        let mut full = queues[1].lock().expect("full peer queue");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }

    // Phase 1: completely idle inbox — zero inbox mutex locks and zero peer fan-out.
    let locks_before_idle = inbox.lock_acquisition_count();
    for i in 0..32u16 {
        let control_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: libc::IPPROTO_TCP as u8,
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i as u8).wrapping_add(1))),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            src_port: 1723,
            dst_port: 40_000 + i,
            discriminator: crate::session::TunnelDiscriminator::None,
            routing_domain: 0,
        };
        let (forgotten, queued) = crate::afxdp::poll_descriptor::forget_pptp_control_channel(
            &mut local,
            &inbox,
            None,
            &queues,
            &control_key,
            100 + u64::from(i),
        );
        assert_eq!(forgotten, 0);
        assert_eq!(
            queued, 0,
            "untaught port-1723 tuple {i} must not fan out to peer workers (#19303)"
        );
    }
    assert_eq!(
        inbox.lock_acquisition_count(),
        locks_before_idle,
        "idle inbox must short-circuit untaught port-1723 closes without locking (#19303)"
    );

    // Phase 2: an unrelated legitimate PPTP channel IS taught; untaught tuples
    // must STILL not fan out or leak retries.
    let legit = ControlChannelId::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        1723,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        55_555,
    );
    inbox.note_channel_taught(legit, 50);
    for i in 32..64u16 {
        let control_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: libc::IPPROTO_TCP as u8,
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i as u8).wrapping_add(1))),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            src_port: 1723,
            dst_port: 40_000 + i,
            discriminator: crate::session::TunnelDiscriminator::None,
            routing_domain: 0,
        };
        let (forgotten, queued) = crate::afxdp::poll_descriptor::forget_pptp_control_channel(
            &mut local,
            &inbox,
            None,
            &queues,
            &control_key,
            100 + u64::from(i),
        );
        assert_eq!((forgotten, queued), (0, 0));
    }
    assert!(
        queues[0].lock().expect("live peer queue").is_empty(),
        "live peer queue must stay empty for untaught port-1723 closes (#19303)"
    );
    assert_eq!(inbox.pending_forgets_len(), 0);
    assert!(
        inbox.take_channel_forget_retries(1_000_000_000).is_empty(),
        "full peer queue must not accumulate forget retries for untaught port-1723 closes (#19303)"
    );
}

/// #19303: both `pending_forgets` and `pending_call_forgets` must enforce a
/// hard cap (256, matching #16609), coalesce duplicate closes on the same key
/// in O(1), opportunistically prune TTL-expired entries when saturated, and
/// TTL-prune past the association idle timeout on retry take.
#[test]
fn pending_forget_retries_are_capped_and_age_pruned_19303() {
    use crate::session::pptp::{ControlChannelId, PptpCallDisconnect};
    use crate::session::pptp_control::{
        FORGET_RETRY_TTL_NS, MAX_PENDING_CALL_FORGETS, MAX_PENDING_CHANNEL_FORGETS,
        PptpControlInbox,
    };

    let pac: IpAddr = "198.51.100.7".parse().unwrap();
    let pns: IpAddr = "203.0.113.9".parse().unwrap();
    let inbox = PptpControlInbox::default();

    for i in 0..(MAX_PENDING_CHANNEL_FORGETS as u16 + 64) {
        let control = ControlChannelId::new(pac, 1723, pns, 30_000 + i);
        inbox.record_channel_forget(control, 10, vec![77]);
        inbox.record_call_forget(
            PptpCallDisconnect {
                allocator: pac,
                call_id: 0x1000 + i,
                control,
                disconnected_ns: 10,
            },
            vec![77],
        );
    }

    // Repeated closes for an already-tracked channel coalesce in O(1) without
    // consuming a new slot, advancing closed_ns and merging unsent queues.
    let first_control = ControlChannelId::new(pac, 1723, pns, 30_000);
    inbox.record_channel_forget(first_control, 25, vec![77, 88]);
    assert_eq!(inbox.pending_forgets_len(), MAX_PENDING_CHANNEL_FORGETS);
    assert_eq!(inbox.pending_call_forgets_len(), MAX_PENDING_CALL_FORGETS);
    assert_eq!(
        inbox.forget_retries_dropped(),
        128,
        "64 overflow channel forgets + 64 overflow call forgets must be drop-counted (#19303)"
    );

    let channel_retries = inbox.take_channel_forget_retries(1_000_000_000);
    assert_eq!(
        channel_retries.len(),
        MAX_PENDING_CHANNEL_FORGETS,
        "pending_forgets must be hard-capped at 256 (#19303)"
    );
    let coalesced = channel_retries
        .iter()
        .find(|r| r.control == first_control)
        .expect("first channel present");
    assert_eq!(coalesced.closed_ns, 25);
    assert_eq!(coalesced.unsent_queue_ids, vec![77, 88]);

    let call_retries = inbox.take_call_forget_retries(1_000_000_000);
    assert_eq!(
        call_retries.len(),
        MAX_PENDING_CALL_FORGETS,
        "pending_call_forgets must be hard-capped at 256 (#19303)"
    );

    // Opportunistic TTL eviction at cap: a fresh close past TTL evicts expired
    // rows instead of being starved by stale entries.
    let fresh_ts = 25 + FORGET_RETRY_TTL_NS + 5_000_000_000;
    let fresh_control = ControlChannelId::new(pac, 1723, pns, 59_999);
    inbox.record_channel_forget(fresh_control, fresh_ts, vec![99]);
    assert_eq!(
        inbox.pending_forgets_len(),
        1,
        "saturated table must prune TTL-expired rows to admit a fresh forget (#19303)"
    );

    let past_ttl = fresh_ts + FORGET_RETRY_TTL_NS + 2_000_000_000;
    assert!(
        inbox.take_channel_forget_retries(past_ttl).is_empty(),
        "expired pending_forgets must be TTL-pruned (#19303)"
    );
    assert!(
        inbox.take_call_forget_retries(past_ttl).is_empty(),
        "expired pending_call_forgets must be TTL-pruned (#19303)"
    );
    assert_eq!(inbox.pending_forgets_len(), 0);
    assert_eq!(inbox.pending_call_forgets_len(), 0);
}

/// #19303: dead peer workers are shed immediately on close broadcast AND on
/// retry ticks without touching their queues, inflating queue drops, or
/// leaking permanent retry rows.
#[test]
fn dead_peer_worker_is_shed_immediately_without_forget_retry_leak_19303() {
    use std::collections::BTreeMap;
    use std::sync::atomic::Ordering;
    use crate::afxdp::types::WorkerCommandQueues;
    use crate::session::pptp::{ControlChannelId, PptpCallDisconnect};
    use crate::session::pptp_control::PptpControlInbox;

    let _shed_guard = SHED_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let qs = queues(3);
    let wq = WorkerCommandQueues::new(BTreeMap::from([
        (0, qs[0].clone()),
        (1, qs[1].clone()),
        (2, qs[2].clone()),
    ]));
    // Peer 1 is already dead; peer 2 starts live & full.
    wq.runtime_atomics_for_queue(&qs[1])
        .expect("peer 1 atomics")
        .dead
        .store(true, Ordering::Relaxed);
    {
        let mut full = qs[2].lock().expect("peer 2 queue");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }

    let inbox = PptpControlInbox::default();
    let mut local = crate::session::SessionTable::new();
    let shed_before = WORKER_COMMAND_QUEUE_SHED_TOTAL.load(Ordering::Relaxed);
    let drops_before = current_thread_worker_command_queue_drops_for_test();

    // Part A: close 32 taught channels against [live peer 0, dead peer 1].
    for i in 0..32u16 {
        let control_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: libc::IPPROTO_TCP as u8,
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            src_port: 1723,
            dst_port: 41_000 + i,
            discriminator: crate::session::TunnelDiscriminator::None,
            routing_domain: 0,
        };
        let control = ControlChannelId::new(
            control_key.src_ip,
            control_key.src_port,
            control_key.dst_ip,
            control_key.dst_port,
        );
        inbox.note_channel_taught(control, 1);
        let (_, queued) = crate::afxdp::poll_descriptor::forget_pptp_control_channel_with_liveness(
            &mut local,
            &inbox,
            None,
            &qs[0..2],
            Some(&wq),
            &control_key,
            50 + u64::from(i),
        );
        assert_eq!(queued, 1, "only live peer 0 should accept");
    }
    assert_eq!(qs[0].lock().expect("peer 0").len(), 32);
    assert!(
        qs[1].lock().expect("dead peer 1").is_empty(),
        "dead peer 1 queue must never receive commands (#19303)"
    );
    assert_eq!(
        inbox.pending_forgets_len(),
        0,
        "dead peer 1 must never leak retry rows (#19303)"
    );
    assert_eq!(
        current_thread_worker_command_queue_drops_for_test(),
        drops_before,
        "dead peer shedding must not inflate WORKER_COMMAND_QUEUE_DROPS (#19303)"
    );
    assert_eq!(
        WORKER_COMMAND_QUEUE_SHED_TOTAL.load(Ordering::Relaxed) - shed_before,
        32,
        "each dead-peer forget must be counted as shed (#19303)"
    );

    // Part B: peer 2 was live & full when forgets were recorded, then dies
    // before the retry tick. The retry tick must shed peer 2 immediately and
    // drain pending_forgets + pending_call_forgets to 0.
    let q2_id = Arc::as_ptr(&qs[2]) as usize;
    let pac: IpAddr = "198.51.100.7".parse().unwrap();
    let pns: IpAddr = "203.0.113.9".parse().unwrap();
    for i in 0..16u16 {
        let control = ControlChannelId::new(pac, 1723, pns, 42_000 + i);
        inbox.record_channel_forget(control, 100, vec![q2_id]);
        inbox.record_call_forget(
            PptpCallDisconnect {
                allocator: pac,
                call_id: 0x2000 + i,
                control,
                disconnected_ns: 100,
            },
            vec![q2_id],
        );
    }
    assert_eq!(inbox.pending_forgets_len(), 16);
    assert_eq!(inbox.pending_call_forgets_len(), 16);

    wq.runtime_atomics_for_queue(&qs[2])
        .expect("peer 2 atomics")
        .dead
        .store(true, Ordering::Relaxed);
    let shed_before_retry = WORKER_COMMAND_QUEUE_SHED_TOTAL.load(Ordering::Relaxed);
    let drops_before_retry = current_thread_worker_command_queue_drops_for_test();
    retry_pending_pptp_control_forgets_only(
        &inbox,
        &mut local,
        None,
        std::slice::from_ref(&qs[2]),
        Some(&wq),
        1_000_000_000,
    );
    assert_eq!(
        inbox.pending_forgets_len(),
        0,
        "dead peer 2 channel retries must be evicted immediately on retry (#19303)"
    );
    assert_eq!(
        inbox.pending_call_forgets_len(),
        0,
        "dead peer 2 call retries must be evicted immediately on retry (#19303)"
    );
    assert_eq!(
        WORKER_COMMAND_QUEUE_SHED_TOTAL.load(Ordering::Relaxed) - shed_before_retry,
        32
    );
    assert_eq!(
        current_thread_worker_command_queue_drops_for_test(),
        drops_before_retry,
        "dead peer 2 retry shedding must not bump drops (#19303)"
    );
}

/// #19303: retry acknowledgement must run in a single batch per table (O(1)
/// inbox mutex locks, no per-ack `retain_mut` O(P^2) rescans), and a full peer
/// queue must short-circuit after its first refusal instead of amplifying
/// `WORKER_COMMAND_QUEUE_DROPS` across all pending rows.
#[test]
fn forget_retry_batch_ack_avoids_per_item_inbox_lock_bounce_19303() {
    use crate::session::pptp::{ControlChannelId, PptpCallDisconnect};
    use crate::session::pptp_control::PptpControlInbox;

    let pac: IpAddr = "198.51.100.7".parse().unwrap();
    let pns: IpAddr = "203.0.113.9".parse().unwrap();
    let qs = queues(2);
    let q0_id = Arc::as_ptr(&qs[0]) as usize;
    let q1_id = Arc::as_ptr(&qs[1]) as usize;
    {
        let mut full = qs[1].lock().expect("full peer queue");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }

    let inbox = PptpControlInbox::default();
    let mut local = crate::session::SessionTable::new();
    for i in 0..200u16 {
        let control = ControlChannelId::new(pac, 1723, pns, 43_000 + i);
        inbox.record_channel_forget(control, 100, vec![q0_id, q1_id]);
        inbox.record_call_forget(
            PptpCallDisconnect {
                allocator: pac,
                call_id: 0x3000 + i,
                control,
                disconnected_ns: 100,
            },
            vec![q0_id],
        );
    }

    let locks_before = inbox.lock_acquisition_count();
    let drops_before = current_thread_worker_command_queue_drops_for_test();
    retry_pending_pptp_control_forgets_only(&inbox, &mut local, None, &qs, None, 1_000_000_000);
    let locks_used = inbox.lock_acquisition_count() - locks_before;
    let drops_used = current_thread_worker_command_queue_drops_for_test() - drops_before;

    assert_eq!(
        qs[0].lock().expect("peer 0").len(),
        400,
        "all 200 channel forgets + 200 call forgets must be delivered to live peer 0"
    );
    assert_eq!(
        inbox.pending_call_forgets_len(),
        0,
        "all 200 call forgets delivered to peer 0 must be acked"
    );
    assert_eq!(
        inbox.pending_forgets_len(),
        200,
        "channel forgets still awaiting full peer 1 stay pending for peer 1 only"
    );
    assert!(
        locks_used <= 4,
        "single-pass batch ack for 400 deliveries must take <= 4 inbox mutex locks \
         (2 takes + 2 batch acks), got {locks_used} (#19303)"
    );
    assert_eq!(
        drops_used, 1,
        "full peer 1 must stop after 1 refusal instead of bumping drops 200x (#19303)"
    );
}

/// #19303: with PPTP ALG disabled (`!pptp_enabled`), `retry_pending_pptp_control_forgets_only`
/// still drains and TTL-prunes pending forget retries without parsing or
/// installing buffered `CallReply` segments.
#[test]
fn disabled_alg_still_drains_and_expires_forget_retries_without_installing_19303() {
    use crate::session::pptp::{ControlChannelId, PptpCallDisconnect};
    use crate::session::pptp_control::{
        FORGET_RETRY_TTL_NS, PendingControlSegment, PptpControlInbox,
        fixtures_7699::outgoing_call_reply,
    };

    let pac: IpAddr = "198.51.100.7".parse().unwrap();
    let pns: IpAddr = "203.0.113.9".parse().unwrap();
    let qs = queues(2);
    let q0_id = Arc::as_ptr(&qs[0]) as usize;
    let q1_id = Arc::as_ptr(&qs[1]) as usize;
    {
        let mut full = qs[1].lock().expect("full peer 1");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }

    let inbox = PptpControlInbox::default();
    let mut local = crate::session::SessionTable::new();
    // Buffered Reply captured before disable must NOT be installed by disabled drain.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 44_001,
        captured_ns: 10,
        payload: outgoing_call_reply(0x1111, 0x2222, 1),
    }));
    let c0 = ControlChannelId::new(pac, 1723, pns, 44_002);
    let c1 = ControlChannelId::new(pac, 1723, pns, 44_003);
    inbox.record_channel_forget(c0, 20, vec![q0_id]);
    inbox.record_channel_forget(c1, 20, vec![q1_id]);
    inbox.record_call_forget(
        PptpCallDisconnect {
            allocator: pac,
            call_id: 0x4444,
            control: c1,
            disconnected_ns: 20,
        },
        vec![q1_id],
    );

    // Disabled drain delivers c0 to freed peer 0, leaves c1 pending for full peer 1,
    // and does NOT parse/install the buffered CallReply.
    retry_pending_pptp_control_forgets_only(&inbox, &mut local, None, &qs, None, 1_000_000_000);
    assert_eq!(qs[0].lock().expect("peer 0").len(), 1);
    assert_eq!(inbox.pending_forgets_len(), 1);
    assert_eq!(
        local.pptp().resolve(pac, 0x1111),
        None,
        "disabled drain must not install buffered CallReply (#15950/#19303)"
    );
    assert_eq!(inbox.pending_len(), 1);

    // Past TTL while still disabled: remaining retries against full peer 1 expire cleanly.
    let past_ttl = 20 + FORGET_RETRY_TTL_NS + 2_000_000_000;
    retry_pending_pptp_control_forgets_only(&inbox, &mut local, None, &qs, None, past_ttl);
    assert_eq!(
        inbox.pending_forgets_len(),
        0,
        "disabled drain must TTL-prune expired channel forgets (#19303)"
    );
    assert_eq!(
        inbox.pending_call_forgets_len(),
        0,
        "disabled drain must TTL-prune expired call forgets (#19303)"
    );
}

/// #19303: legitimate cross-worker PPTP channel teach + forget continues to
/// tear down a peer worker's association even after the closing worker's own
/// local call already idle-expired.
#[test]
fn legitimate_cross_worker_pptp_teach_and_forget_still_works_19303() {
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox, fixtures_7699::outgoing_call_reply,
    };

    let pac: IpAddr = "198.51.100.7".parse().unwrap();
    let pns: IpAddr = "203.0.113.9".parse().unwrap();
    let qs = queues(2);
    let inbox = PptpControlInbox::default();
    let mut worker_a = crate::session::SessionTable::new();
    let mut worker_b = crate::session::SessionTable::new();

    // Worker A drains CallRequest + CallReply: installs locally and broadcasts to Worker B.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pns,
        dst: pac,
        src_port: 49_152,
        dst_port: 1723,
        captured_ns: 9,
        payload: crate::session::pptp_control::fixtures_7699::outgoing_call_request(0x2222),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49_152,
        captured_ns: 10,
        payload: outgoing_call_reply(0x1111, 0x2222, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut worker_a,
            Some(&qs[0]),
            std::slice::from_ref(&qs[1]),
            1_000_000_000,
        ),
        1
    );
    // Worker B applies the broadcast InstallPptpCall.
    let cmd = qs[1]
        .lock()
        .expect("worker B queue")
        .pop_front()
        .expect("InstallPptpCall for worker B");
    match cmd {
        WorkerCommand::InstallPptpCall {
            call,
            control,
            learned_ns,
            reply_sender,
        } => {
            if let Some(sender) = reply_sender {
                worker_b
                    .pptp_mut()
                    .install_from_sender(call, control, sender, learned_ns)
                    .expect("worker B install");
            } else {
                worker_b
                    .pptp_mut()
                    .install(call, control, learned_ns)
                    .expect("worker B install");
            }
        }
        other => panic!("unexpected command for worker B: {other:?}"),
    }

    // Worker A's local association expires on its independent idle clock,
    // leaving ONLY Worker B holding the call.
    assert_eq!(
        worker_a
            .pptp_mut()
            .expire_idle(10 + crate::session::pptp::ASSOCIATION_IDLE_TIMEOUT_NS + 1, crate::session::pptp::ASSOCIATION_IDLE_TIMEOUT_NS),
        1
    );
    assert_eq!(worker_a.pptp().resolve(pac, 0x1111), None);
    assert!(worker_b.pptp().resolve(pac, 0x1111).is_some());

    // Worker A observes TCP/1723 control close: even though worker_a holds 0
    // local calls, inbox's taught-channel tracking MUST still fan out to B.
    let control_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: libc::IPPROTO_TCP as u8,
        src_ip: pac,
        dst_ip: pns,
        src_port: 1723,
        dst_port: 49_152,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let (forgotten, queued) = crate::afxdp::poll_descriptor::forget_pptp_control_channel(
        &mut worker_a,
        &inbox,
        Some(&qs[0]),
        std::slice::from_ref(&qs[1]),
        &control_key,
        50,
    );
    assert_eq!((forgotten, queued), (0, 1));
    let forget_cmd = qs[1]
        .lock()
        .expect("worker B queue")
        .pop_front()
        .expect("ForgetPptpControlChannel for worker B");
    match forget_cmd {
        WorkerCommand::ForgetPptpControlChannel { control, closed_ns } => {
            assert_eq!(
                worker_b
                    .pptp_mut()
                    .forget_control_channel_learned_by(control, closed_ns),
                1
            );
        }
        other => panic!("unexpected command for worker B: {other:?}"),
    }
    assert_eq!(
        worker_b.pptp().resolve(pac, 0x1111),
        None,
        "peer worker B's association must be torn down by the control close (#19303)"
    );
}

/// #19303: forged Call-Disconnect-Notify / Stop-Control segments on a port-1723
/// channel that never taught any PPTP association must NOT fan out to peers or
/// leak retry rows against a full peer queue.
#[test]
fn untaught_stop_control_and_cdn_do_not_fan_out_19303() {
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox, fixtures_7699::call_disconnect_notify,
    };

    let pac: IpAddr = "198.51.100.7".parse().unwrap();
    let pns: IpAddr = "203.0.113.9".parse().unwrap();
    let qs = queues(2);
    {
        let mut full = qs[1].lock().expect("full peer 1");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            full.push_back(WorkerCommand::VacateAllSharedExactSlots);
        }
    }
    let inbox = PptpControlInbox::default();
    let mut local = crate::session::SessionTable::new();

    // Stop-Control-Connection-Request (type 3, len 16).
    let mut stop_req = vec![0u8; 16];
    stop_req[0..2].copy_from_slice(&16u16.to_be_bytes());
    stop_req[2..4].copy_from_slice(&1u16.to_be_bytes());
    stop_req[4..8].copy_from_slice(&0x1A2B_3C4Du32.to_be_bytes());
    stop_req[8..10].copy_from_slice(&3u16.to_be_bytes());

    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 47_001,
        captured_ns: 10,
        payload: call_disconnect_notify(0x1111),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 47_002,
        captured_ns: 11,
        payload: stop_req,
    }));

    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut local, &qs, 1_000_000_000),
        0
    );
    assert!(
        qs[0].lock().expect("live peer 0").is_empty(),
        "untaught CDN/StopControl must not fan out to live peers (#19303)"
    );
    assert_eq!(
        inbox.pending_forgets_len(),
        0,
        "untaught StopControl must not leak channel forget retries (#19303)"
    );
    assert_eq!(
        inbox.pending_call_forgets_len(),
        0,
        "untaught CDN must not leak call forget retries (#19303)"
    );
}

/// #19304: an admitted host A sending an unpaired forged Outgoing-Call-Reply
/// on A->S claiming PAC S's call-id Y must NOT pre-claim (domain, S, Y) or
/// deny PPTP to victim V's genuine paired call S<->V.
#[test]
fn unpaired_forged_call_reply_cannot_preclaim_pac_alias_for_victim_19304() {
    use crate::session::pptp::PptpCall;
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox,
        fixtures_7699::{outgoing_call_reply, outgoing_call_request},
    };

    let attacker: IpAddr = "198.51.100.10".parse().unwrap();
    let victim: IpAddr = "198.51.100.20".parse().unwrap();
    let pac: IpAddr = "203.0.113.9".parse().unwrap();
    const ATTACKER_CALL_ID: u16 = 0x1111;
    const PAC_CALL_ID: u16 = 0x2222;
    const VICTIM_CALL_ID: u16 = 0x3333;

    let qs = queues(1);
    let inbox = PptpControlInbox::default();
    let mut sessions = crate::session::SessionTable::new();

    // Attacker A sends an unpaired forged Outgoing-Call-Reply on A -> S
    // claiming call_id = ATTACKER_CALL_ID and peer_call_id = PAC_CALL_ID.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: attacker,
        dst: pac,
        src_port: 49_001,
        dst_port: 1723,
        captured_ns: 10,
        payload: outgoing_call_reply(ATTACKER_CALL_ID, PAC_CALL_ID, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 1_000_000_000),
        0,
        "unpaired forged Call-Reply from attacker A->S must not learn (#19304)"
    );
    assert_eq!(
        sessions.pptp_mut().resolve_and_touch(
            attacker,
            pac,
            PAC_CALL_ID,
            2_000_000_000,
        ),
        None,
        "attacker GRE A->S must not resolve or refresh an unpaired forged call (#19304)"
    );
    assert!(
        qs[0].lock().expect("peer queue").is_empty(),
        "unpaired forged Call-Reply must not broadcast to peer workers (#19304)"
    );

    // Victim V sends a genuine Outgoing-Call-Request on V -> S followed by
    // PAC S's genuine Outgoing-Call-Reply on S -> V reusing PAC_CALL_ID.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: victim,
        dst: pac,
        src_port: 49_002,
        dst_port: 1723,
        captured_ns: 20,
        payload: outgoing_call_request(VICTIM_CALL_ID),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: victim,
        src_port: 1723,
        dst_port: 49_002,
        captured_ns: 25,
        payload: outgoing_call_reply(PAC_CALL_ID, VICTIM_CALL_ID, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 2_000_000_000),
        1,
        "victim's genuine paired call must install cleanly (#19304)"
    );
    assert_eq!(
        sessions.pptp().counters().allocator_collisions,
        0,
        "victim's genuine call must hit zero allocator collisions (#19304)"
    );
    let victim_handle = PptpCall::new(pac, PAC_CALL_ID, victim, VICTIM_CALL_ID).handle();
    assert_eq!(
        sessions
            .pptp_mut()
            .resolve_and_touch(victim, pac, PAC_CALL_ID, 3_000_000_000),
        Some(victim_handle),
        "victim V->S GRE must resolve to victim's call handle (#19304)"
    );
    assert_eq!(
        sessions
            .pptp_mut()
            .resolve_and_touch(pac, victim, VICTIM_CALL_ID, 3_000_000_001),
        Some(victim_handle),
        "return S->V GRE must resolve to victim's call handle (#19304)"
    );
}

/// #19304: same-direction self-pairing, cross-kind request/reply mismatches,
/// reverse-direction spoofed retransmissions, and Stop-Control-interrupted
/// requests are all rejected, while legitimate Incoming-Call pairing succeeds.
#[test]
fn same_direction_self_pairing_and_kind_mismatch_are_rejected_19304() {
    use crate::session::pptp::{ControlChannelId, PptpCall};
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox,
        fixtures_7699::{
            incoming_call_reply, incoming_call_request, outgoing_call_reply, outgoing_call_request,
        },
    };

    let attacker: IpAddr = "198.51.100.10".parse().unwrap();
    let victim: IpAddr = "198.51.100.20".parse().unwrap();
    let pac: IpAddr = "203.0.113.9".parse().unwrap();
    let qs = queues(1);
    let inbox = PptpControlInbox::default();
    let mut sessions = crate::session::SessionTable::new();

    // 1. Self-pairing: attacker sends BOTH Outgoing-Call-Request and
    // Outgoing-Call-Reply in the SAME direction A -> S.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: attacker,
        dst: pac,
        src_port: 49_010,
        dst_port: 1723,
        captured_ns: 10,
        payload: outgoing_call_request(0x2222),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: attacker,
        dst: pac,
        src_port: 49_010,
        dst_port: 1723,
        captured_ns: 11,
        payload: outgoing_call_reply(0x1111, 0x2222, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 1_000_000_000),
        0,
        "same-direction Request + Reply must never self-pair (#19304)"
    );
    let attacker_ctl = ControlChannelId::new(attacker, 49_010, pac, 1723);
    assert!(
        !inbox.is_channel_taught(attacker_ctl),
        "rejected self-pair must not promote channel to taught_channels (#19303/#19304)"
    );

    // 2. Cross-kind mismatch: Outgoing-Call-Request cannot pair Incoming-Call-Reply.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: attacker,
        src_port: 1723,
        dst_port: 49_010,
        captured_ns: 15,
        payload: incoming_call_reply(0x1111, 0x2222, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 2_000_000_000),
        0,
        "Outgoing-Call-Request must not pair Incoming-Call-Reply (#19304)"
    );

    // 3. Genuine Incoming-Call-Request (PAC -> V) + Incoming-Call-Reply (V -> PAC)
    // pairs cleanly and installs.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: victim,
        src_port: 1723,
        dst_port: 49_020,
        captured_ns: 20,
        payload: incoming_call_request(0x4444),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: victim,
        dst: pac,
        src_port: 49_020,
        dst_port: 1723,
        captured_ns: 21,
        payload: incoming_call_reply(0x5555, 0x4444, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 3_000_000_000),
        1,
        "genuine opposite-direction Incoming-Call-Request + Reply must pair (#19304)"
    );
    let in_handle = PptpCall::new(pac, 0x4444, victim, 0x5555).handle();
    assert_eq!(
        sessions
            .pptp()
            .resolve_peers_in_domain(0, victim, pac, 0x4444),
        Some(in_handle)
    );

    // 4. Reverse-direction spoofed retransmit: PAC sending Incoming-Call-Reply
    // with swapped IDs for an already-installed V->PAC call must NOT refresh learned_ns.
    let learned_before = sessions.pptp().learned_ns_for_handle(in_handle);
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: victim,
        src_port: 1723,
        dst_port: 49_020,
        captured_ns: 500,
        payload: incoming_call_reply(0x4444, 0x5555, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 4_000_000_000),
        0,
        "reverse-direction spoofed retransmit must be rejected (#19304)"
    );
    assert_eq!(sessions.pptp().learned_ns_for_handle(in_handle), learned_before);

    // 5. Same-batch [Outgoing-Call-Request, Stop-Control, Outgoing-Call-Reply]:
    // Stop-Control purges the pending request so the trailing Reply cannot pair.
    let mut stop_req = vec![0u8; 16];
    stop_req[0..2].copy_from_slice(&16u16.to_be_bytes());
    stop_req[2..4].copy_from_slice(&1u16.to_be_bytes());
    stop_req[4..8].copy_from_slice(&0x1A2B_3C4Du32.to_be_bytes());
    stop_req[8..10].copy_from_slice(&3u16.to_be_bytes());
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: victim,
        dst: pac,
        src_port: 49_030,
        dst_port: 1723,
        captured_ns: 600,
        payload: outgoing_call_request(0x7777),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: victim,
        dst: pac,
        src_port: 49_030,
        dst_port: 1723,
        captured_ns: 601,
        payload: stop_req,
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: victim,
        src_port: 1723,
        dst_port: 49_030,
        captured_ns: 602,
        payload: outgoing_call_reply(0x8888, 0x7777, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 5_000_000_000),
        0,
        "Stop-Control must purge same-batch pending request before trailing Reply (#19304)"
    );
}

/// #19304: two legitimate clients sharing the same PAC call-id coexist with
/// zero collisions, and a single channel exceeding MAX_CALLS_PER_CONTROL_CHANNEL
/// fails closed without broadcasting to peers or leaking install retries.
#[test]
fn two_clients_sharing_pac_call_id_coexist_and_per_channel_cap_stops_broadcast_19304() {
    use crate::session::pptp::{MAX_CALLS_PER_CONTROL_CHANNEL, PptpCall};
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox,
        fixtures_7699::{outgoing_call_reply, outgoing_call_request},
    };

    let client_a: IpAddr = "198.51.100.10".parse().unwrap();
    let client_v: IpAddr = "198.51.100.20".parse().unwrap();
    let pac: IpAddr = "203.0.113.9".parse().unwrap();
    const SHARED_PAC_ID: u16 = 0x2222;

    let qs = queues(1);
    let inbox = PptpControlInbox::default();
    let mut sessions = crate::session::SessionTable::new();

    // Legitimate paired call for client A and client V both using SHARED_PAC_ID.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: client_a,
        dst: pac,
        src_port: 49_100,
        dst_port: 1723,
        captured_ns: 10,
        payload: outgoing_call_request(0x1111),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: client_a,
        src_port: 1723,
        dst_port: 49_100,
        captured_ns: 11,
        payload: outgoing_call_reply(SHARED_PAC_ID, 0x1111, 1),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: client_v,
        dst: pac,
        src_port: 49_200,
        dst_port: 1723,
        captured_ns: 12,
        payload: outgoing_call_request(0x3333),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: client_v,
        src_port: 1723,
        dst_port: 49_200,
        captured_ns: 13,
        payload: outgoing_call_reply(SHARED_PAC_ID, 0x3333, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 1_000_000_000),
        2
    );
    let h_a = PptpCall::new(pac, SHARED_PAC_ID, client_a, 0x1111).handle();
    let h_v = PptpCall::new(pac, SHARED_PAC_ID, client_v, 0x3333).handle();
    assert_eq!(
        sessions
            .pptp_mut()
            .resolve_and_touch(client_a, pac, SHARED_PAC_ID, 2_000_000_000),
        Some(h_a)
    );
    assert_eq!(
        sessions
            .pptp_mut()
            .resolve_and_touch(client_v, pac, SHARED_PAC_ID, 2_000_000_001),
        Some(h_v)
    );

    // Fill client_a's control channel to MAX_CALLS_PER_CONTROL_CHANNEL (1 already installed).
    let mut tick = 2u64;
    let remaining = MAX_CALLS_PER_CONTROL_CHANNEL - 1;
    let mut idx = 0usize;
    while idx < remaining {
        let batch = (remaining - idx).min(30);
        for j in 0..batch {
            let n = (idx + j + 1) as u16;
            assert!(inbox.push(PendingControlSegment {
                epoch: 0,
                src: client_a,
                dst: pac,
                src_port: 49_100,
                dst_port: 1723,
                captured_ns: tick * 100 + u64::from(n),
                payload: outgoing_call_request(0x5000 + n),
            }));
            assert!(inbox.push(PendingControlSegment {
                epoch: 0,
                src: pac,
                dst: client_a,
                src_port: 1723,
                dst_port: 49_100,
                captured_ns: tick * 100 + u64::from(n) + 1,
                payload: outgoing_call_reply(0x6000 + n, 0x5000 + n, 1),
            }));
        }
        assert_eq!(
            drain_pptp_control_inbox(&inbox, &mut sessions, &qs, tick * 1_000_000_000),
            batch
        );
        tick += 1;
        idx += batch;
    }
    qs[0].lock().expect("peer queue").clear();

    // One more paired call on client_a's channel hits MAX_CALLS_PER_CONTROL_CHANNEL:
    // must NOT learn locally, must NOT broadcast to peers, must NOT retain a retry.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: client_a,
        dst: pac,
        src_port: 49_100,
        dst_port: 1723,
        captured_ns: tick * 100,
        payload: outgoing_call_request(0x9999),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: client_a,
        src_port: 1723,
        dst_port: 49_100,
        captured_ns: tick * 100 + 1,
        payload: outgoing_call_reply(0x9998, 0x9999, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox(&inbox, &mut sessions, &qs, tick * 1_000_000_000),
        0,
        "over-cap paired call must be refused (#19304)"
    );
    assert!(
        qs[0].lock().expect("peer queue").is_empty(),
        "over-cap call must not broadcast InstallPptpCall to peer workers (#19304)"
    );
    assert_eq!(
        inbox.pending_call_installs_len(),
        0,
        "permanent per-channel cap refusal must not leak install retries (#19304)"
    );
}

/// #19304: legitimate same-sender `Call-Reply` TCP retransmissions succeed both
/// locally on the original drainer AND cross-worker after `InstallPptpCall`
/// propagates `reply_sender` via `handle_install_pptp_call`, while
/// reverse-direction spoofed retransmissions are rejected on BOTH workers.
#[test]
fn same_sender_call_reply_retransmit_works_locally_and_cross_worker_19304() {
    use crate::session::pptp::PptpCall;
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox,
        fixtures_7699::{outgoing_call_reply, outgoing_call_request},
    };

    let pac: IpAddr = "203.0.113.9".parse().unwrap();
    let pns: IpAddr = "198.51.100.10".parse().unwrap();
    let qs = queues(2);
    let inbox = PptpControlInbox::default();
    let mut worker_a = crate::session::SessionTable::new();
    let mut worker_b = crate::session::SessionTable::new();
    let call = PptpCall::new(pac, 0x2222, pns, 0x1111);
    let handle = call.handle();

    // Initial paired handshake drained by Worker A.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pns,
        dst: pac,
        src_port: 49_300,
        dst_port: 1723,
        captured_ns: 100,
        payload: outgoing_call_request(0x1111),
    }));
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49_300,
        captured_ns: 110,
        payload: outgoing_call_reply(0x2222, 0x1111, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut worker_a,
            Some(&qs[0]),
            std::slice::from_ref(&qs[1]),
            1_000_000_000,
        ),
        1
    );
    assert_eq!(worker_a.pptp().learned_ns_for_handle(handle), Some(110));

    // Apply broadcast InstallPptpCall on Worker B via real apply_worker_commands.
    let forwarding = crate::afxdp::ForwardingState::default();
    let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
    let mut scratch = VecDeque::new();
    let _ = crate::afxdp::session_glue::apply_worker_commands(
        &qs[1],
        &mut worker_b,
        crate::afxdp::SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &std::collections::BTreeMap::new(),
        &dynamic_neighbors,
        0,
        &mut scratch,
    );
    assert_eq!(worker_b.pptp().learned_ns_for_handle(handle), Some(110));

    // 1. Local same-sender TCP retransmission on Worker A succeeds and updates learned_ns.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49_300,
        captured_ns: 200,
        payload: outgoing_call_reply(0x2222, 0x1111, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut worker_a,
            Some(&qs[0]),
            std::slice::from_ref(&qs[1]),
            2_000_000_000,
        ),
        1,
        "local same-sender Call-Reply TCP retransmission must be accepted (#19304)"
    );
    assert_eq!(worker_a.pptp().learned_ns_for_handle(handle), Some(200));

    // 2. Cross-worker same-sender TCP retransmission drained by Worker B also succeeds
    // because InstallPptpCall carried `reply_sender: Some(pac)` into Worker B!
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pac,
        dst: pns,
        src_port: 1723,
        dst_port: 49_300,
        captured_ns: 300,
        payload: outgoing_call_reply(0x2222, 0x1111, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut worker_b,
            Some(&qs[1]),
            std::slice::from_ref(&qs[0]),
            3_000_000_000,
        ),
        1,
        "cross-worker same-sender Call-Reply TCP retransmission must be accepted (#19304)"
    );
    assert_eq!(worker_b.pptp().learned_ns_for_handle(handle), Some(300));

    // 3. Reverse-direction spoofed retransmission (pns -> pac) is rejected on Worker B.
    assert!(inbox.push(PendingControlSegment {
        epoch: 0,
        src: pns,
        dst: pac,
        src_port: 49_300,
        dst_port: 1723,
        captured_ns: 400,
        payload: outgoing_call_reply(0x1111, 0x2222, 1),
    }));
    assert_eq!(
        drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut worker_b,
            Some(&qs[1]),
            std::slice::from_ref(&qs[0]),
            4_000_000_000,
        ),
        0,
        "reverse-direction spoofed retransmission must be rejected on peer worker (#19304)"
    );
    assert_eq!(worker_b.pptp().learned_ns_for_handle(handle), Some(300));
}

/// #19304: fail-on-revert tests for:
/// (a) atomic single-lock drain (duplicate Call-Reply in same batch cannot bump
///     `taught_channels.last_taught_ns` past an ensuing Stop-Control),
/// (b) `Call-Request` retransmission preserving `first_captured_ns` for both
///     earlier-timestamp reply ordering and bounded 60s TTL, plus non-destructive
///     rejection of earlier-timestamp bogus replies, and
/// (c) `ChannelCallLimitReached` checking ONLY `self_worker_commands` (never
///     `peer_worker_commands`) and matching ANY pending CDN on the control channel.
#[test]
fn atomic_drain_request_retransmit_timestamp_and_channel_cap_self_vs_peer_19304() {
    use crate::session::pptp::{
        ControlChannelId, MAX_CALLS_PER_CONTROL_CHANNEL, PptpCall, PptpCallDisconnect,
    };
    use crate::session::pptp_control::{
        PENDING_CALL_REQUEST_TTL_NS, PendingControlSegment, PptpControlInbox,
        fixtures_7699::{outgoing_call_reply, outgoing_call_request},
    };

    let pac: IpAddr = "203.0.113.9".parse().unwrap();
    let pns: IpAddr = "198.51.100.10".parse().unwrap();

    // --- (a) Atomic drain: duplicate Call-Reply in same batch does NOT bump
    // `taught_channels.last_taught_ns` past Stop-Control ---
    {
        let qs = queues(1);
        let inbox = PptpControlInbox::default();
        let mut sessions = crate::session::SessionTable::new();
        let ctl = ControlChannelId::new(pns, 49_400, pac, 1723);

        let mut stop_req = vec![0u8; 16];
        stop_req[0..2].copy_from_slice(&16u16.to_be_bytes());
        stop_req[2..4].copy_from_slice(&1u16.to_be_bytes());
        stop_req[4..8].copy_from_slice(&0x1A2B_3C4Du32.to_be_bytes());
        stop_req[8..10].copy_from_slice(&3u16.to_be_bytes());

        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_400,
            dst_port: 1723,
            captured_ns: 100,
            payload: outgoing_call_request(0x1111),
        }));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49_400,
            captured_ns: 110,
            payload: outgoing_call_reply(0x2222, 0x1111, 1),
        }));
        // Trailing duplicate reply with timestamp 500 > Stop-Control's 200:
        // request was already consumed by the first reply, so this duplicate
        // MUST NOT bump taught_channels.last_taught_ns past 200!
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49_400,
            captured_ns: 500,
            payload: outgoing_call_reply(0x2222, 0x1111, 1),
        }));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_400,
            dst_port: 1723,
            captured_ns: 200,
            payload: stop_req,
        }));
        let _ = drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 1_000_000_000);
        assert!(
            !inbox.is_channel_taught(ctl),
            "trailing duplicate Call-Reply must not bump taught_channels past Stop-Control (#19304)"
        );
    }

    // --- (b) Call-Request retransmit preserves `first_captured_ns` AND
    // earlier-timestamp reply does not delete the pending request ---
    {
        let qs = queues(1);
        let inbox = PptpControlInbox::default();
        let mut sessions = crate::session::SessionTable::new();

        // Request at t=100, retransmitted at t=200.
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_401,
            dst_port: 1723,
            captured_ns: 100,
            payload: outgoing_call_request(0x3333),
        }));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_401,
            dst_port: 1723,
            captured_ns: 200,
            payload: outgoing_call_request(0x3333),
        }));
        // Earlier-timestamp bogus reply at t=50 must fail WITHOUT deleting the
        // pending request!
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49_401,
            captured_ns: 50,
            payload: outgoing_call_reply(0x4444, 0x3333, 1),
        }));
        assert_eq!(
            drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 1_000_000_000),
            0,
            "reply predating first_captured_ns must be rejected (#19304)"
        );
        assert_eq!(
            inbox.pending_call_requests_len(),
            1,
            "earlier-timestamp reply must NOT delete the pending Call-Request (#19304)"
        );
        // Genuine reply at t=150 (between original 100 and retransmit 200) must
        // still pair because first_captured_ns was preserved at 100!
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49_401,
            captured_ns: 150,
            payload: outgoing_call_reply(0x4444, 0x3333, 1),
        }));
        assert_eq!(
            drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 2_000_000_000),
            1,
            "reply between first request (100) and retransmit (200) must pair (#19304)"
        );

        // TTL bound: request at t=10_000, retransmitted at t=50s; reply past
        // 10_000 + 60s MUST fail (retransmit cannot extend TTL).
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_402,
            dst_port: 1723,
            captured_ns: 10_000,
            payload: outgoing_call_request(0x5555),
        }));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_402,
            dst_port: 1723,
            captured_ns: 50_000_000_000,
            payload: outgoing_call_request(0x5555),
        }));
        assert_eq!(
            drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 3_000_000_000),
            0
        );
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49_402,
            captured_ns: 10_000 + PENDING_CALL_REQUEST_TTL_NS + 1,
            payload: outgoing_call_reply(0x6666, 0x5555, 1),
        }));
        assert_eq!(
            drain_pptp_control_inbox(&inbox, &mut sessions, &qs, 4_000_000_000),
            0,
            "Call-Request retransmit must not extend 60s TTL past first_captured_ns (#19304)"
        );
    }

    // --- (c) ChannelCallLimitReached: peer-queued CDN must NOT trigger
    // broadcast of over-cap 65th call, whereas self-queued CDN DOES classify
    // transient and allows the 65th call to install once self drains ---
    {
        let qs = queues(2);
        let self_q = &qs[0];
        let peer_q = &qs[1];
        let inbox = PptpControlInbox::default();
        let mut sessions = crate::session::SessionTable::new();
        let ctl = ControlChannelId::new(pns, 49_403, pac, 1723);

        for i in 0..MAX_CALLS_PER_CONTROL_CHANNEL {
            let call = PptpCall::new(pac, 1000 + i as u16, pns, 2000 + i as u16);
            sessions
                .pptp_mut()
                .install_from_sender(call, ctl, pac, 10 + i as u64)
                .expect("fill channel to cap");
        }
        let freeing_cdn = PptpCallDisconnect {
            allocator: pac,
            call_id: 1000,
            control: ctl,
            disconnected_ns: 500,
        };

        // Put CDN ONLY on peer_q (NOT self_q): must NOT make local cap transient!
        peer_q
            .lock()
            .expect("peer queue")
            .push_back(WorkerCommand::ForgetPptpCallByControl(freeing_cdn));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_403,
            dst_port: 1723,
            captured_ns: 600,
            payload: outgoing_call_request(0x9001),
        }));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49_403,
            captured_ns: 601,
            payload: outgoing_call_reply(0x9002, 0x9001, 1),
        }));
        assert_eq!(
            drain_pptp_control_inbox_for_worker(
                &inbox,
                &mut sessions,
                Some(self_q),
                std::slice::from_ref(peer_q),
                1_000_000_000,
            ),
            0
        );
        assert!(
            !peer_q
                .lock()
                .expect("peer queue")
                .iter()
                .any(|c| matches!(c, WorkerCommand::InstallPptpCall { .. })),
            "peer-queued CDN must NOT cause over-cap 65th call to broadcast to peers (#19304)"
        );
        assert_eq!(
            inbox.pending_call_installs_len(),
            0,
            "peer-queued CDN must NOT retain self-retry for over-cap 65th call (#19304)"
        );

        // Now put the freeing CDN in self_q (not yet applied on self): 65th call
        // IS transient, broadcasts to peer_q, and installs on self once self_q drains!
        peer_q.lock().expect("peer queue").clear();
        self_q
            .lock()
            .expect("self queue")
            .push_back(WorkerCommand::ForgetPptpCallByControl(freeing_cdn));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_403,
            dst_port: 1723,
            captured_ns: 700,
            payload: outgoing_call_request(0x9003),
        }));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49_403,
            captured_ns: 701,
            payload: outgoing_call_reply(0x9004, 0x9003, 1),
        }));
        assert_eq!(
            drain_pptp_control_inbox_for_worker(
                &inbox,
                &mut sessions,
                Some(self_q),
                std::slice::from_ref(peer_q),
                2_000_000_000,
            ),
            0
        );
        assert!(
            peer_q
                .lock()
                .expect("peer queue")
                .iter()
                .any(|c| matches!(c, WorkerCommand::InstallPptpCall { .. })),
            "self-queued freeing CDN makes ChannelCallLimitReached transient (#19304)"
        );
        assert_eq!(inbox.pending_call_installs_len(), 1);

        // Drain self_q (applying the CDN and freeing a slot), then run retry tick.
        let forwarding = crate::afxdp::ForwardingState::default();
        let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
        let mut scratch = VecDeque::new();
        let _ = crate::afxdp::session_glue::apply_worker_commands(
            self_q,
            &mut sessions,
            crate::afxdp::SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &forwarding,
            &std::collections::BTreeMap::new(),
            &dynamic_neighbors,
            0,
            &mut scratch,
        );
        assert_eq!(
            drain_pptp_control_inbox_for_worker(
                &inbox,
                &mut sessions,
                Some(self_q),
                std::slice::from_ref(peer_q),
                3_000_000_000,
            ),
            0
        );
        let expected_65th = PptpCall::new(pac, 0x9004, pns, 0x9003).handle();
        assert_eq!(
            sessions
                .pptp()
                .resolve_peers_in_domain(0, pns, pac, 0x9004),
            Some(expected_65th),
            "65th call retry must install once self-queued CDN frees a channel slot (#19304)"
        );
        assert_eq!(inbox.pending_call_installs_len(), 0);
    }
}

/// #19304: same-batch `[CallRequest, CallReply, CallDisconnect]` and
/// `[CallRequest, CallReply, StopControl]` while peer queue Q is full must
/// cancel the same-batch `pending_call_installs` retry so Q never resurrects
/// the torn-down call after clearing backlog and retrying.
#[test]
fn same_batch_cdn_and_stop_control_cancel_peer_refused_install_retry_19304() {
    use crate::session::pptp_control::{
        PendingControlSegment, PptpControlInbox,
        fixtures_7699::{call_disconnect_notify, outgoing_call_reply, outgoing_call_request},
    };

    let pac: IpAddr = "203.0.113.9".parse().unwrap();
    let pns: IpAddr = "198.51.100.10".parse().unwrap();

    // Case 1: same-batch [CallRequest, CallReply, CallDisconnect] under full peer Q.
    {
        let qs = queues(2);
        let self_q = &qs[0];
        let peer_q = &qs[1];
        {
            let mut full = peer_q.lock().expect("full peer Q");
            for _ in 0..MAX_PENDING_WORKER_COMMANDS {
                full.push_back(WorkerCommand::VacateAllSharedExactSlots);
            }
        }
        let inbox = PptpControlInbox::default();
        let mut local = crate::session::SessionTable::new();
        let mut peer = crate::session::SessionTable::new();

        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_500,
            dst_port: 1723,
            captured_ns: 10,
            payload: outgoing_call_request(0x1111),
        }));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49_500,
            captured_ns: 20,
            payload: outgoing_call_reply(0x2222, 0x1111, 1),
        }));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49_500,
            captured_ns: 30,
            payload: call_disconnect_notify(0x2222),
        }));
        let _ = drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut local,
            Some(self_q),
            std::slice::from_ref(peer_q),
            1_000_000_000,
        );
        assert_eq!(
            inbox.pending_call_installs_len(),
            0,
            "same-batch CDN must cancel peer-refused install retry (#19304)"
        );
        assert_eq!(local.pptp().resolve_peers_in_domain(0, pns, pac, 0x2222), None);

        // Clear peer Q backlog, run retry tick, and apply commands to peer.
        peer_q.lock().expect("peer Q").clear();
        let _ = drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut local,
            Some(self_q),
            std::slice::from_ref(peer_q),
            2_000_000_000,
        );
        let forwarding = crate::afxdp::ForwardingState::default();
        let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
        let mut scratch = VecDeque::new();
        let _ = crate::afxdp::session_glue::apply_worker_commands(
            peer_q,
            &mut peer,
            crate::afxdp::SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &forwarding,
            &std::collections::BTreeMap::new(),
            &dynamic_neighbors,
            0,
            &mut scratch,
        );
        assert_eq!(
            peer.pptp().resolve_peers_in_domain(0, pns, pac, 0x2222),
            None,
            "peer Q must not resurrect call torn down by same-batch CDN (#19304)"
        );
    }

    // Case 2: same-batch [CallRequest, CallReply, StopControl] under full peer Q.
    {
        let qs = queues(2);
        let self_q = &qs[0];
        let peer_q = &qs[1];
        {
            let mut full = peer_q.lock().expect("full peer Q");
            for _ in 0..MAX_PENDING_WORKER_COMMANDS {
                full.push_back(WorkerCommand::VacateAllSharedExactSlots);
            }
        }
        let inbox = PptpControlInbox::default();
        let mut local = crate::session::SessionTable::new();
        let mut peer = crate::session::SessionTable::new();

        let mut stop_req = vec![0u8; 16];
        stop_req[0..2].copy_from_slice(&16u16.to_be_bytes());
        stop_req[2..4].copy_from_slice(&1u16.to_be_bytes());
        stop_req[4..8].copy_from_slice(&0x1A2B_3C4Du32.to_be_bytes());
        stop_req[8..10].copy_from_slice(&3u16.to_be_bytes());

        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_501,
            dst_port: 1723,
            captured_ns: 10,
            payload: outgoing_call_request(0x3333),
        }));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pac,
            dst: pns,
            src_port: 1723,
            dst_port: 49_501,
            captured_ns: 20,
            payload: outgoing_call_reply(0x4444, 0x3333, 1),
        }));
        assert!(inbox.push(PendingControlSegment {
            epoch: 0,
            src: pns,
            dst: pac,
            src_port: 49_501,
            dst_port: 1723,
            captured_ns: 30,
            payload: stop_req,
        }));
        let _ = drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut local,
            Some(self_q),
            std::slice::from_ref(peer_q),
            1_000_000_000,
        );
        assert_eq!(
            inbox.pending_call_installs_len(),
            0,
            "same-batch StopControl must cancel peer-refused install retry (#19304)"
        );
        assert_eq!(local.pptp().resolve_peers_in_domain(0, pns, pac, 0x4444), None);

        peer_q.lock().expect("peer Q").clear();
        let _ = drain_pptp_control_inbox_for_worker(
            &inbox,
            &mut local,
            Some(self_q),
            std::slice::from_ref(peer_q),
            2_000_000_000,
        );
        let forwarding = crate::afxdp::ForwardingState::default();
        let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::new());
        let mut scratch = VecDeque::new();
        let _ = crate::afxdp::session_glue::apply_worker_commands(
            peer_q,
            &mut peer,
            crate::afxdp::SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &forwarding,
            &std::collections::BTreeMap::new(),
            &dynamic_neighbors,
            0,
            &mut scratch,
        );
        assert_eq!(
            peer.pptp().resolve_peers_in_domain(0, pns, pac, 0x4444),
            None,
            "peer Q must not resurrect call torn down by same-batch StopControl (#19304)"
        );
    }
}

#[test]
fn worker_command_queue_is_empty_fast_tracks_push_drain_and_poison() {
    let q = Arc::new(WorkerCommandQueue::new());
    assert!(q.is_empty_fast(), "fresh queue starts empty");

    // Push 2 commands -> non-empty immediately after guard drops.
    {
        let mut g = q.lock().unwrap();
        g.push_back(export_command(1));
        g.push_back(export_command(2));
    }
    assert!(!q.is_empty_fast(), "push must flip is_empty_fast to false");

    // Partial drain (1 of 2) -> stays non-empty.
    {
        let mut g = q.lock().unwrap();
        assert!(g.pop_front().is_some());
    }
    assert!(
        !q.is_empty_fast(),
        "partial drain must keep is_empty_fast false"
    );

    // Full drain -> back to empty.
    {
        let mut g = q.lock().unwrap();
        assert!(g.pop_front().is_some());
        assert!(g.is_empty());
    }
    assert!(
        q.is_empty_fast(),
        "full drain must restore is_empty_fast true"
    );

    // Panic while holding the lock on an empty queue -> Drop sees
    // panicking() and forces is_empty_fast() == false so the worker still
    // visits the queue and recovers/clears poison (#1807).
    poison(&q);
    assert!(q.is_poisoned(), "queue must be poisoned after panic");
    assert!(
        !q.is_empty_fast(),
        "poisoned queue must stay non-empty-fast until recovered"
    );
    // Acquiring the poisoned empty queue via Err(e).into_inner() WITHOUT
    // calling clear_poison() must keep is_empty_fast() == false on Drop so the
    // worker still visits the queue to recover and clear poison.
    {
        let guard = q.lock().unwrap_err().into_inner();
        assert!(guard.is_empty());
    }
    assert!(
        q.is_poisoned(),
        "queue must still be poisoned when clear_poison was not called"
    );
    assert!(
        !q.is_empty_fast(),
        "dropping a guard on an empty-but-still-poisoned queue must NOT clear non_empty"
    );
    {
        let guard = try_lock_recover(&q).expect("must recover poisoned queue");
        assert!(guard.is_empty());
    }
    assert!(!q.is_poisoned(), "recovery must clear poison");
    assert!(
        q.is_empty_fast(),
        "recovered empty queue must return to is_empty_fast true"
    );
}
