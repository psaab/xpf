//! #19312 TRIPWIRE: stop-aware EBUSY retry and early EBUSY/stop ladder exit
//! wiring in `userspace-dp/src/afxdp/bind.rs`.
//!
//! Companion to the behavioral tests (`bind_ebusy_stop_aware_19312_tests` in
//! `src/afxdp/bind.rs`, `worker_setup_skips_binds_when_stop_already_set_19312`
//! in `src/afxdp/worker/loop_body/setup.rs`, and
//! `late_ebusy_report_after_barrier_timeout_is_captured_and_unblocks_stop_19312`
//! in `src/afxdp/coordinator/tests.rs`): driving `open_binding_worker_rings` and
//! `try_open_bind` directly requires a real AF_XDP socket on hardware, so this
//! tripwire pins that the production bodies actually invoke the behavioral
//! helpers (same pattern as #9904, #15088, and #15244/#16437).

use std::path::Path;

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn strip_line_comments(src: &str) -> String {
    src.lines()
        .map(|line| match line.find("//") {
            Some(i) => &line[..i],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn brace_window(text: &str, start: usize) -> Option<&str> {
    let rest = text.get(start..)?;
    let open = rest.find('{')?;
    let mut depth = 0i32;
    for (i, ch) in rest.char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 && i >= open {
                    return rest.get(..=i);
                }
            }
            _ => {}
        }
    }
    None
}

fn bind_ebusy_stop_aware_violation_19312(raw: &str) -> Result<(), String> {
    let text = strip_line_comments(raw);

    // 1. open_binding_worker_rings must check should_exit_bind_ladder_19312
    //    and return Err(err) BEFORE overwriting last_err / trying COPY.
    let ladder_start = text
        .find("fn open_binding_worker_rings(")
        .ok_or("tripwire stale (#19312): fn open_binding_worker_rings( not found")?;
    let ladder_body = brace_window(&text, ladder_start)
        .ok_or("tripwire stale (#19312): open_binding_worker_rings body never closes")?;
    let exit_gate = "should_exit_bind_ladder_19312(err.as_ref(), retry_ctx.stop)";
    let gate_pos = ladder_body.find(exit_gate).ok_or(
        "#19312 RED: open_binding_worker_rings never consults \
         should_exit_bind_ladder_19312; create-time EBUSY falls through to \
         COPY and burns a second 4.75 s retry ladder",
    )?;
    let overwrite_pos = ladder_body
        .find("last_err = Some(err);")
        .ok_or("tripwire stale (#19312): last_err overwrite moved")?;
    if gate_pos >= overwrite_pos {
        return Err(format!(
            "#19312 RED: EBUSY/stop ladder exit gate must precede last_err overwrite \
             (gate at {gate_pos}, overwrite at {overwrite_pos})"
        ));
    }
    if !ladder_body[gate_pos..overwrite_pos].contains("return Err(err)") {
        return Err(
            "#19312 RED: EBUSY/stop ladder exit gate must return Err(err) immediately".to_string(),
        );
    }

    // 2. try_open_bind must use wait_for_ebusy_retry(BIND_RETRY_DELAY, retry_ctx)
    //    and never an uninterruptible thread::sleep(BIND_RETRY_DELAY).
    let try_start = text
        .find("fn try_open_bind(")
        .ok_or("tripwire stale (#19312): fn try_open_bind( not found")?;
    let try_body = brace_window(&text, try_start)
        .ok_or("tripwire stale (#19312): try_open_bind body never closes")?;
    if !try_body.contains("wait_for_ebusy_retry(BIND_RETRY_DELAY, retry_ctx)") {
        return Err(
            "#19312 RED: try_open_bind must sleep via wait_for_ebusy_retry(BIND_RETRY_DELAY, retry_ctx) \
             so worker stop and per-worker EBUSY budget bound retries"
                .to_string(),
        );
    }
    if try_body.contains("thread::sleep(BIND_RETRY_DELAY)") {
        return Err(
            "#19312 RED: try_open_bind contains an uninterruptible thread::sleep(BIND_RETRY_DELAY)"
                .to_string(),
        );
    }

    Ok(())
}

#[test]
fn bind_wires_stop_aware_ebusy_retry_and_early_ladder_exit_19312() {
    let bind_rs = read("src/afxdp/bind.rs");
    if let Err(err) = bind_ebusy_stop_aware_violation_19312(&bind_rs) {
        panic!("{err}");
    }
}

#[test]
fn bind_ebusy_stop_aware_tripwire_reds_on_reverts_19312() {
    let bind_rs = read("src/afxdp/bind.rs");
    assert!(
        bind_ebusy_stop_aware_violation_19312(&bind_rs).is_ok(),
        "control: production bind.rs must satisfy the #19312 tripwire"
    );

    // Mutant 1: remove the early EBUSY/stop ladder exit.
    let no_ladder_exit = bind_rs.replacen(
        "if should_exit_bind_ladder_19312(err.as_ref(), retry_ctx.stop) {",
        "if false {",
        1,
    );
    assert_ne!(no_ladder_exit, bind_rs, "mutant 1 anchor must exist");
    assert!(
        bind_ebusy_stop_aware_violation_19312(&no_ladder_exit).is_err(),
        "RED expected when EBUSY/stop ladder exit is reverted"
    );

    // Mutant 2: revert stop-aware retry wait back to blocking thread::sleep.
    let blocking_sleep = bind_rs.replacen(
        "&& wait_for_ebusy_retry(BIND_RETRY_DELAY, retry_ctx)",
        "",
        1,
    );
    assert_ne!(blocking_sleep, bind_rs, "mutant 2 anchor must exist");
    assert!(
        bind_ebusy_stop_aware_violation_19312(&blocking_sleep).is_err(),
        "RED expected when wait_for_ebusy_retry is removed from try_open_bind"
    );
}
