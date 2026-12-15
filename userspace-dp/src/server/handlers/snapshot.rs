// #1345: per-verb handlers for apply_snapshot and bump_fib_generation,
// split out of handlers.rs in #1345. Both verbs pivot on request.snapshot.

use super::super::ServerState;
use super::super::helpers::{
    project_status, reconcile_status_bindings_with_policy_state, replan_queues,
    same_plan_apply_needs_binding_reconcile, should_run_afxdp, snapshot_binding_plan_key,
};
use crate::{
    CONFIG_SNAPSHOT_PROTOCOL_VERSION, ConfigSnapshot, ControlResponse,
    SNAPSHOT_CONTENT_CONFLICT_PREFIX,
};
use std::sync::Arc;

pub(super) fn apply(
    guard: &mut ServerState,
    snapshot: Option<ConfigSnapshot>,
    precompiled_geoip: Option<Arc<crate::geoip::GeoTable>>,
    response: &mut ControlResponse,
    persist_state: &mut bool,
) {
    let Some(snapshot) = snapshot else {
        response.ok = false;
        response.error = "missing snapshot".to_string();
        return;
    };
    if snapshot.version != CONFIG_SNAPSHOT_PROTOCOL_VERSION {
        response.ok = false;
        response.error = format!(
            "unsupported snapshot protocol version {} (want {})",
            snapshot.version, CONFIG_SNAPSHOT_PROTOCOL_VERSION
        );
        return;
    }
    // HARDENING (#15742 follow-up): refuse a snapshot whose summary claims
    // policies the policy section does not carry — policy_count>0 with an
    // empty policies vec is the exact 670274c712 shape (Go full builder
    // dropped `Policies: policies`; helper installed empty -> default-deny
    // silently). Refuse the WHOLE apply before any mutation, keeping prior
    // policies (and every other section) enforced, count it on the
    // dedicated mismatch counter, and log ERROR with both counts. The wire
    // already carries summary.policy_count, so no protocol bump is needed.
    // Placed after the version gate (a mixed-version payload's summary
    // cannot be trusted) and before the monotonicity/content gates (a
    // same-generation identical-content retry of a mismatched snapshot
    // must count as a mismatch, not a content conflict).
    if snapshot.summary.policy_count != snapshot.policies.len() {
        guard.snapshot_policy_mismatch_total =
            guard.snapshot_policy_mismatch_total.saturating_add(1);
        guard.status.snapshot_policy_mismatch_total = guard.snapshot_policy_mismatch_total;
        response.ok = false;
        response.error = format!(
            "snapshot policy count mismatch: summary.policy_count={} but policies carries {} rules; refusing apply (keeping prior policies)",
            snapshot.summary.policy_count,
            snapshot.policies.len()
        );
        eprintln!(
            "ERROR: apply_snapshot refused (snapshot policy mismatch): policy_count={} policies_len={} generation={} total={}",
            snapshot.summary.policy_count,
            snapshot.policies.len(),
            snapshot.generation,
            guard.snapshot_policy_mismatch_total
        );
        return;
    }
    // #19349: fail closed on contradictory clear_policies marker — it
    // authorizes an EMPTY policy install, so pairing it with non-empty
    // policies or a non-zero summary count indicates producer corruption.
    if snapshot.clear_policies
        && (!snapshot.policies.is_empty() || snapshot.summary.policy_count != 0)
    {
        guard.snapshot_policy_mismatch_total =
            guard.snapshot_policy_mismatch_total.saturating_add(1);
        guard.status.snapshot_policy_mismatch_total = guard.snapshot_policy_mismatch_total;
        response.ok = false;
        response.error = format!(
            "snapshot policy count mismatch: contradictory clear_policies=true with {} policies (summary.policy_count={}); refusing apply (keeping prior policies)",
            snapshot.policies.len(),
            snapshot.summary.policy_count
        );
        eprintln!(
            "ERROR: apply_snapshot refused (snapshot policy mismatch): contradictory clear_policies=true policies_len={} policy_count={} generation={} total={}",
            snapshot.policies.len(),
            snapshot.summary.policy_count,
            snapshot.generation,
            guard.snapshot_policy_mismatch_total
        );
        return;
    }
    // HARDENING (#15742 follow-up, joint-omission arm): an empty policy
    // install over a NON-EMPTY installed set is refused even when the
    // transmitted counts agree (both zeroed), UNLESS the snapshot
    // carries the #15937 authorized-clear marker (`clear_policies`),
    // which only the Go full-Compile path sets and the Go send site
    // spends (zeroes) after the send, so partial-publisher clones of
    // the retained snapshot can never replay it. There is no other
    // full-clear signal on the wire; silently emptying enforcement
    // mid-stream is never legitimate on a partial publish. First apply
    // (no installed snapshot) is unaffected: fresh boot may start empty.
    let installed_policies = guard
        .snapshot
        .as_ref()
        .map_or(0, |installed| installed.policies.len());
    if snapshot.policies.is_empty() && installed_policies > 0 && !snapshot.clear_policies {
        guard.snapshot_policy_mismatch_total =
            guard.snapshot_policy_mismatch_total.saturating_add(1);
        guard.status.snapshot_policy_mismatch_total = guard.snapshot_policy_mismatch_total;
        response.ok = false;
        response.error = format!(
            "snapshot policy count mismatch: apply carries 0 policies over {} installed (no full-clear signal on the wire); refusing apply (keeping prior policies)",
            installed_policies
        );
        eprintln!(
            "ERROR: apply_snapshot refused (snapshot policy mismatch): policies_len=0 installed_policies={} generation={} total={}",
            installed_policies, snapshot.generation, guard.snapshot_policy_mismatch_total
        );
        return;
    }
    // #16056 (A6-06) + #19349: the same literal-omission shape one section
    // over. interface_count/zone_count are summary claims about the built
    // sections the helper installs; a producer that drops the section
    // while retaining the summary (interface_count>0, interfaces=[])
    // would build forwarding with zero bindings, unbind all workers,
    // ACK ok and persist as baseline. Zone omission is only reachable
    // with global-only policies (zone-pair policies fail the preflight
    // closed), so it must be refused here rather than installed. An
    // empty-over-nonempty install is refused even when both transmitted
    // counts agree (both zeroed), UNLESS the snapshot carries the #19349
    // authorized-clear marker (`clear_interfaces` / `clear_zones`), the
    // exact twin of #15937's `clear_policies`: only the Go full-Compile
    // path sets it on a full build whose built section is empty, the Go
    // send site spends it after each send, and partial clones strip it.
    if snapshot.summary.interface_count != snapshot.interfaces.len()
        || snapshot.summary.zone_count != snapshot.zones.len()
    {
        guard.snapshot_policy_mismatch_total =
            guard.snapshot_policy_mismatch_total.saturating_add(1);
        guard.status.snapshot_policy_mismatch_total = guard.snapshot_policy_mismatch_total;
        response.ok = false;
        response.error = format!(
            "snapshot section count mismatch: summary.interface_count={} interfaces carries {}, summary.zone_count={} zones carries {}; refusing apply (keeping prior forwarding)",
            snapshot.summary.interface_count,
            snapshot.interfaces.len(),
            snapshot.summary.zone_count,
            snapshot.zones.len()
        );
        eprintln!(
            "ERROR: apply_snapshot refused (snapshot section mismatch): interface_count={} interfaces_len={} zone_count={} zones_len={} generation={} total={}",
            snapshot.summary.interface_count,
            snapshot.interfaces.len(),
            snapshot.summary.zone_count,
            snapshot.zones.len(),
            snapshot.generation,
            guard.snapshot_policy_mismatch_total
        );
        return;
    }
    if (snapshot.clear_zones && (!snapshot.zones.is_empty() || snapshot.summary.zone_count != 0))
        || (snapshot.clear_interfaces
            && (!snapshot.interfaces.is_empty() || snapshot.summary.interface_count != 0))
    {
        guard.snapshot_policy_mismatch_total =
            guard.snapshot_policy_mismatch_total.saturating_add(1);
        guard.status.snapshot_policy_mismatch_total = guard.snapshot_policy_mismatch_total;
        response.ok = false;
        response.error = format!(
            "snapshot section count mismatch: contradictory clear marker (clear_interfaces={} interfaces={} interface_count={}, clear_zones={} zones={} zone_count={}); refusing apply (keeping prior forwarding)",
            snapshot.clear_interfaces,
            snapshot.interfaces.len(),
            snapshot.summary.interface_count,
            snapshot.clear_zones,
            snapshot.zones.len(),
            snapshot.summary.zone_count
        );
        eprintln!(
            "ERROR: apply_snapshot refused (snapshot section mismatch): contradictory clear marker clear_interfaces={} interfaces_len={} interface_count={} clear_zones={} zones_len={} zone_count={} generation={} total={}",
            snapshot.clear_interfaces,
            snapshot.interfaces.len(),
            snapshot.summary.interface_count,
            snapshot.clear_zones,
            snapshot.zones.len(),
            snapshot.summary.zone_count,
            snapshot.generation,
            guard.snapshot_policy_mismatch_total
        );
        return;
    }
    let installed_interfaces = guard
        .snapshot
        .as_ref()
        .map_or(0, |installed| installed.interfaces.len());
    let installed_zones = guard
        .snapshot
        .as_ref()
        .map_or(0, |installed| installed.zones.len());
    if (snapshot.interfaces.is_empty() && installed_interfaces > 0 && !snapshot.clear_interfaces)
        || (snapshot.zones.is_empty() && installed_zones > 0 && !snapshot.clear_zones)
    {
        guard.snapshot_policy_mismatch_total =
            guard.snapshot_policy_mismatch_total.saturating_add(1);
        guard.status.snapshot_policy_mismatch_total = guard.snapshot_policy_mismatch_total;
        response.ok = false;
        response.error = format!(
            "snapshot section count mismatch: apply carries {} interfaces / {} zones over {} installed interfaces / {} installed zones (no full-clear signal on the wire); refusing apply (keeping prior forwarding)",
            snapshot.interfaces.len(),
            snapshot.zones.len(),
            installed_interfaces,
            installed_zones
        );
        eprintln!(
            "ERROR: apply_snapshot refused (snapshot section mismatch): interfaces_len={} zones_len={} clear_interfaces={} clear_zones={} installed_interfaces={} installed_zones={} generation={} total={}",
            snapshot.interfaces.len(),
            snapshot.zones.len(),
            snapshot.clear_interfaces,
            snapshot.clear_zones,
            installed_interfaces,
            installed_zones,
            snapshot.generation,
            guard.snapshot_policy_mismatch_total
        );
        return;
    }
    // #5169: monotonicity gate for the FULL apply_snapshot path, mirroring the
    // #3767 H5 rollback guard on `bump_fib` below. Flow-cache validation is
    // EQUALITY based on the (config_generation, fib_generation) PAIR — an entry
    // is a HIT only when its stamped pair equals the currently-published pair
    // (afxdp/flow_cache.rs `lookup`; see `stale_config_generation_causes_miss`).
    // So re-publishing a pair that a later apply already superseded makes the
    // cache entries that later generation logically invalidated MATCH again,
    // reviving a stale permit decision (a lazily-unevicted cached ALLOW) after
    // the config/route that authorized it was withdrawn — a fail-OPEN.
    //
    // The Go control plane assigns config_generation from a monotone commit
    // counter (`Manager.bumpGeneration`, only ever ++, never resets) and
    // fib_generation from the monotone shim FIB counter (`readFIBGeneration`,
    // only ever ++). A full apply strictly advances config (fib carried
    // forward), a route-only overlay advances fib with config reused (that path
    // is `bump_fib`). So the guard REFUSES only a STRICTLY-LESS (superseded)
    // pair — one whose config rolls back (`generation < cur`) OR whose fib rolls
    // back under a reused config (`generation == cur && fib_generation <
    // cur_fib`) — and ADMITS everything else:
    //   * a config advance (any fib — a strictly greater config was, by the
    //     global monotonicity this guard enforces, never published, so no cache
    //     entry can equality-match it),
    //   * a same-config fib advance (the route-only overlay), and
    //   * an EXACT-EQUAL re-apply (`generation == cur && fib_generation ==
    //     cur_fib`).
    // Exact-equal is admitted because it revives NOTHING: an equal pair
    // equality-matches only the CURRENT published pair, whose cache entries are
    // already valid, so re-publishing it changes no validity. The revival
    // fail-open requires re-publishing a SUPERSEDED (strictly-less) pair, which
    // the `<` refusal still catches. Admitting exact-equal also restores the
    // #4036 "timeout-but-landed" IDEMPOTENT RETRY: the republish Go paths
    // (UpdatePolicyScheduleState, PublishRouteOverlaySnapshot,
    // retryDeferredWorkerArmLocked) commit `m.generation` only on Go-observed
    // success and do NOT consult `lastStatus.LastSnapshotGeneration`, so a
    // timeout-but-landed apply of gen G leaves `m.generation` at G-1 and the
    // retry re-sends gen G — which must be ACKed ok when it carries the SAME
    // content, not fail-closed into a non-converging loop. This mirrors
    // `bump_fib`, which refuses a STRICTLY-less fib and admits an equal one
    // (`Coordinator::bump_fib_generation`, `<` not `<=`). An earlier revision
    // of this comment also listed Compile; that was wrong (#9520): Compile
    // bumps the generation inline at build time and never reuses one.
    //
    // #9520: "the SAME content" is CHECKED, not assumed — see the content
    // identity gate after the rollback refusal below. The retry REBUILDS its
    // content (routes, scheduler bits), and the equal pair used to be admitted
    // on the claim that it "revives nothing". That holds only for equal
    // CONTENT: flow-cache entries are stamped with the pair, and session policy
    // stamps and the #8356 re-derivation with the config generation alone, so
    // new content under a reused generation leaves every decision made for the
    // old content fresh.
    //
    // Compare against the last PUBLISHED pair in `guard.status`, not the afxdp
    // ValidationState: config_generation has no coordinator accessor (only fib
    // does), and a disarmed apply advances `guard.status` but NOT
    // ValidationState — `guard.status` is the authoritative published pair the
    // armed flow-cache's ValidationState is derived from, so guard and cache
    // agree. Gate on a prior published snapshot: the first apply
    // (`guard.snapshot` == None) has no baseline and no cache entries to revive,
    // so it always applies (matching `bump_fib` admitting the first bump against
    // generation 0). Refuse fail-CLOSED before ANY guard mutation / preflight /
    // side effect, mirroring the #3766/#3789 capture-restore legs below.
    if guard.snapshot.is_some() {
        let cur_generation = guard.status.last_snapshot_generation;
        let cur_fib_generation = guard.status.last_fib_generation;
        let monotonic = snapshot.generation > cur_generation
            || (snapshot.generation == cur_generation
                && snapshot.fib_generation >= cur_fib_generation);
        if !monotonic {
            response.ok = false;
            response.error = format!(
                "snapshot generation rollback rejected: ({}, {}) < current ({}, {})",
                snapshot.generation, snapshot.fib_generation, cur_generation, cur_fib_generation
            );
            eprintln!(
                "CTRL_REQ: apply_snapshot rejected (generation rollback): ({}, {}) < current ({}, {})",
                snapshot.generation, snapshot.fib_generation, cur_generation, cur_fib_generation
            );
            return;
        }
        // #9520: content identity for a REUSED generation. Every Go full apply
        // puts new content on a generation no earlier successful apply used
        // (Compile bumps inline, the republish paths send m.generation + 1, the
        // deferred sync publishes m.lastSnapshot at a generation assigned by
        // m.generation++), so a same-generation apply is only ever a retry of
        // an attempt that landed without Go observing it. Refuse it when its
        // digest differs from the installed snapshot's, at ANY fib: a
        // (G, F' > F) apply passes the gate above as a fib advance, but the
        // session policy stamp is generation-only, so different content there
        // is as unsafe as at (G, F). The refusal precedes every mutation, and
        // its prefix proves to Go that this helper HOLDS the generation, which
        // is what lets Go advance past it instead of re-sending it forever. An
        // identical, non-empty digest (the #4036 retry) falls through and is
        // ACKed.
        if snapshot.generation == cur_generation {
            let installed_digest = guard
                .snapshot
                .as_ref()
                .map_or("", |installed| installed.content_digest.as_str());
            // An EMPTY digest never proves identity: two applies without one
            // compare equal as strings whatever their content, which is the
            // content-blind admission this gate closes. `update_fabrics` and
            // `update_neighbors` clear the installed digest when they change
            // enforced content, so an empty one also means the installed
            // snapshot vouches for no full apply. Go stamps every apply_snapshot,
            // so a real Go retry never trips this arm.
            if installed_digest.is_empty() || installed_digest != snapshot.content_digest {
                response.ok = false;
                response.error = format!(
                    "{} generation {} is installed with content digest {:?}; this apply carries {:?}",
                    SNAPSHOT_CONTENT_CONFLICT_PREFIX,
                    cur_generation,
                    installed_digest,
                    snapshot.content_digest
                );
                eprintln!(
                    "CTRL_REQ: apply_snapshot rejected (content conflict): {}",
                    response.error
                );
                return;
            }
        }
    }
    // Prepare the policy state before mutating status or forwarding state. The
    // preparation carries the parsed state into the selected apply path and
    // rolls back candidate counters unless that path publishes successfully.
    let prepared_policy_state = match guard.afxdp.prepare_snapshot_policy_state(&snapshot) {
        Ok(policy_state) => policy_state,
        Err(err) => {
            response.ok = false;
            response.error = format!("snapshot integrity error: {}", err);
            eprintln!(
                "CTRL_REQ: apply_snapshot rejected (integrity preflight): {}",
                err
            );
            return;
        }
    };
    let mut policy_state = Some(prepared_policy_state);
    eprintln!(
        "CTRL_REQ: apply_snapshot generation={} fib_generation={} forwarding_armed_before={}",
        snapshot.generation, snapshot.fib_generation, guard.status.forwarding_armed
    );
    // #3766: capture the prior status-reporting fields BEFORE the bump
    // so the same-plan refresh leg can restore them if the fallible
    // forwarding build rejects the snapshot (fail closed — a rejected
    // snapshot must not advance the reported generation/capabilities
    // against the still-live prior forwarding table).
    let prev_last_snapshot_generation = guard.status.last_snapshot_generation;
    let prev_last_fib_generation = guard.status.last_fib_generation;
    let prev_last_snapshot_at = guard.status.last_snapshot_at;
    let prev_last_snapshot_policy_count = guard.status.last_snapshot_policy_count;
    guard.status.last_snapshot_generation = snapshot.generation;
    guard.status.last_snapshot_policy_count = snapshot.summary.policy_count as u64;
    guard.status.last_fib_generation = snapshot.fib_generation;
    guard.status.last_snapshot_at = Some(snapshot.generated_at);
    let prev_capabilities = std::mem::replace(
        &mut guard.status.capabilities,
        snapshot.capabilities.clone(),
    );
    let existing_bindings = guard.status.bindings.clone();
    // #14959: prior worker count, restored with existing_bindings on the
    // full-apply post-teardown rollback so the binding/worker plan status
    // carries stays consistent with the restored prior snapshot.
    let prev_worker_count = guard.status.workers;
    let previous_defer_workers = guard
        .snapshot
        .as_ref()
        .is_some_and(|prev| prev.defer_workers);
    let fabric_plan_dirty = guard.afxdp.fabric_plan_replan_required;
    if fabric_plan_dirty {
        eprintln!(
            "CTRL_REQ: fabric binding plan invalidated by update_fabrics; forcing full replan"
        );
    }
    let same_plan = !fabric_plan_dirty
        && guard.snapshot.as_ref().is_some_and(|prev| {
            let prev_key = snapshot_binding_plan_key(prev);
            let next_key = snapshot_binding_plan_key(&snapshot);
            let same = prev_key == next_key;
            if !same {
                eprintln!(
                    "CTRL_REQ: binding plan changed prev_key={} next_key={}",
                    prev_key, next_key
                );
            }
            same
        });
    if same_plan {
        let needs_reconcile = same_plan_apply_needs_binding_reconcile(
            guard,
            previous_defer_workers,
            snapshot.defer_workers,
        );
        if needs_reconcile {
            eprintln!("CTRL_REQ: same-plan apply_snapshot reconciling deferred bindings");
            // #3789: the deferred-binding reconcile runs the FALLIBLE
            // pre-teardown build (build_reconcile_forwarding). A snapshot
            // that passed the policy preflight above can still fail a
            // non-policy integrity check (invalid interface address, CoS
            // queue, NAT64 / NPTv6 rule, ...) or a mandatory-map open.
            // Per #2440/#2484 the reconcile aborts BEFORE teardown, so the
            // prior workers + forwarding + generation stay live. Mirror the
            // same-plan refresh leg (#3766): install the new snapshot for
            // the reconcile, but on failure restore the prior snapshot +
            // status fields, report ok=false, and do NOT persist — a
            // rejected snapshot must never become the boot baseline nor be
            // acked ok=true.
            // #14959 (D26-03): the needs-reconcile leg recurses through the
            // FULL reconcile (pre-teardown build -> teardown -> spawn). A
            // POST-teardown failure (WorkerSpawn / WorkerBindIncomplete /
            // IpsecSaNotReady) has already stopped the old workers, so
            // rolling guard.snapshot back to the PRIOR snapshot while
            // leaving guard.status.bindings at reflexively-refresh'd
            // zero-worker truth desynchronizes the two: the restored
            // baseline's plan no longer matches the binding set status
            // carries, and same_plan_apply_needs_binding_reconcile reads
            // guard.status.bindings (runnable_bindings==0 after the
            // teardown refresh zeroes every slot), so the next same-plan
            // apply takes the refresh leg (which never spawns workers)
            // instead of this reconcile leg — the permanent zero-worker
            // outage. Capture the prior bindings + worker count BEFORE
            // the reconcile, and on post-teardown failure restore them
            // (with their pre-teardown bound/ready truth) so the restored
            // guard.snapshot and guard.status.bindings describe the
            // SAME prior plan: the next same-plan apply recomputes
            // needs-reconcile from a live-runnable binding set, and the
            // handlers' retry/forwarding-toggle hint in the comment below
            // ("a retry / forwarding toggle then reconciles last-good")
            // becomes true instead of performing a refresh-only no-op.
            // The coordinator workers themselves cannot be un-stopped —
            // project_status still reports their real zero-worker state
            // on the very next status poll (refresh_bindings zeroes
            // workerless slots); what this restores is the CONTROL-PLANE
            // plan truth, which is exactly what the recovery predicate
            // gates on. INTEGRITY/MapSetup arms keep their existing
            // restore-less behaviour: there the reconcile aborted BEFORE
            // teardown, so the live bindings/workers were never torn
            // down and the surviving guard.status.bindings (refreshed
            // only by refresh_bindings inside reconcile) still matches
            // the restored snapshot.
            let prev_bindings = guard.status.bindings.clone();
            let prev_workers = guard.status.workers;
            // #16555: fence the candidate against the CURRENT live
            // forwarding/dynamic state before it becomes the stored
            // baseline the reconcile (and later rebind/arm) builds from.
            let mut snapshot = snapshot;
            let prior_stored = guard.snapshot.as_ref().map(|s| s.neighbors.as_slice());
            guard
                .afxdp
                .fence_snapshot_neighbors(&mut snapshot, prior_stored);
            let prev_snapshot = std::mem::replace(&mut guard.snapshot, Some(snapshot));
            if let Err(err) =
                reconcile_status_bindings_with_policy_state(guard, policy_state.take())
            {
                guard.snapshot = prev_snapshot;
                guard.status.last_snapshot_generation = prev_last_snapshot_generation;
                guard.status.last_fib_generation = prev_last_fib_generation;
                guard.status.last_snapshot_at = prev_last_snapshot_at;
                guard.status.last_snapshot_policy_count = prev_last_snapshot_policy_count;
                guard.status.capabilities = prev_capabilities;
                response.ok = false;
                if let crate::afxdp::ReconcileError::WorkerSpawn(stage)
                | crate::afxdp::ReconcileError::WorkerBindIncomplete(stage)
                | crate::afxdp::ReconcileError::IpsecSaNotReady(stage) = &err
                {
                    // #14959: restore the prior bindings/workers on the
                    // POST-teardown arm only, so the restored snapshot and
                    // the binding plan status carries stay consistent and
                    // the next same-plan apply re-enters this reconcile leg
                    // instead of the refresh-only leg (see capture above).
                    guard.status.bindings = prev_bindings;
                    guard.status.workers = prev_workers;
                    // Distinct verb per post-teardown failure class; all
                    // leave the dataplane down and must not persist.
                    let verb = match &err {
                        crate::afxdp::ReconcileError::WorkerBindIncomplete(_) => {
                            "worker bind incomplete"
                        }
                        crate::afxdp::ReconcileError::IpsecSaNotReady(_) => {
                            "ipsec SA monitor not ready"
                        }
                        _ => "worker spawn failed",
                    };
                    response.error = crate::snapshot_post_teardown_refusal(verb, stage);
                    // #16133: additive code beside the legacy prefix; the
                    // prose stays so old Go readers classify identically.
                    response.error_code = crate::ERROR_CODE_SNAPSHOT_POST_TEARDOWN.to_string();
                    response.error_retry_class = crate::ERROR_RETRY_CLASS_RETRY_DEBT.to_string();
                    eprintln!(
                        "CTRL_REQ: same-plan apply_snapshot rejected (post-teardown worker bring-up failure): {stage} — dataplane down, NOT persisting"
                    );
                } else {
                    response.error = format!("snapshot integrity error: {}", err);
                    eprintln!(
                        "CTRL_REQ: same-plan apply_snapshot rejected (integrity build): {} — keeping previous state",
                        err
                    );
                }
                return;
            }
        } else {
            // #1866 (PR-review Codex r1 F1 + r2): refresh_runtime_snapshot
            // reconciles WG control threads for the running case
            // (Copilot C1, #1432) — but a DISARMED helper must not
            // spawn/bind them even transiently (the control loop binds
            // and may emit a handshake initiation before its first
            // stop check). The disarmed variant refreshes the same
            // forwarding/validation state with the WG spawn pass
            // replaced by a stop, mirroring reconcile_status_bindings.
            // #3766: the same-plan refresh is a FALLIBLE ATOMIC SWAP.
            // A snapshot that passed the policy preflight above can
            // still fail the full forwarding build (invalid interface
            // address, CoS queue, NAT64 / NPTv6 rule, ...). On that
            // error the coordinator left the prior good state fully
            // intact (build-first / atomic-swap), so the handler MUST
            // fail closed too: report ok=false, keep the previously
            // stored snapshot as the boot baseline, and do NOT set
            // persist_state. Advancing guard.snapshot / status
            // generation / persisted state here would report a
            // rejected snapshot as the running config.
            let refresh_result = if should_run_afxdp(&guard.status) {
                guard.afxdp.refresh_runtime_snapshot_with_policy_state(
                    &snapshot,
                    policy_state.take().expect("prepared policy state"),
                )
            } else {
                guard
                    .afxdp
                    .refresh_runtime_snapshot_disarmed_with_policy_state(
                        &snapshot,
                        policy_state.take().expect("prepared policy state"),
                    )
            };
            if let Err(err) = refresh_result {
                // Restore the status reporting fields bumped at the top
                // of `apply` so `show`/status never advertise the
                // rejected snapshot's generation against the still-live
                // prior forwarding table.
                guard.status.last_snapshot_generation = prev_last_snapshot_generation;
                guard.status.last_fib_generation = prev_last_fib_generation;
                guard.status.last_snapshot_at = prev_last_snapshot_at;
                guard.status.last_snapshot_policy_count = prev_last_snapshot_policy_count;
                guard.status.capabilities = prev_capabilities;
                response.ok = false;
                response.error = format!("snapshot integrity error: {}", err);
                eprintln!(
                    "CTRL_REQ: same-plan apply_snapshot rejected (integrity build): {} — keeping previous state",
                    err
                );
                return;
            }
            // #16555: the refresh built from the RAW snapshot (its build
            // already fenced against the previous generation); store the
            // FENCED rows so a refused MAC is never persisted for
            // rebind/arm to rebuild as the static binding.
            let mut snapshot = snapshot;
            let prior_stored = guard.snapshot.as_ref().map(|s| s.neighbors.as_slice());
            if guard
                .afxdp
                .fence_snapshot_neighbors(&mut snapshot, prior_stored)
            {
                snapshot.content_digest.clear();
            }
            guard.snapshot = Some(snapshot);
        }
        // #19849: commit the precompiled GeoIP table at the common post-success
        // tail shared by BOTH same-plan arms (deferred-binding reconcile and
        // ordinary refresh), strictly after fallible reconciliation/refresh so
        // no refusal arm mutates the live GeoIP table or epoch.
        if let Some(table) = precompiled_geoip {
            guard.afxdp.swap_geoip_table(table);
        }
        project_status(guard);
        *persist_state = true;
    } else {
        let defer_workers = snapshot.defer_workers;
        if defer_workers {
            // #5171: a deferred-activation apply (RETH MAC pending) still
            // ACKs + PERSISTS the snapshot as the boot baseline, but before
            // this change it did so WITHOUT running the mandatory-map +
            // forwarding integrity build that the non-defer reconcile path
            // runs (reconcile_status_bindings -> afxdp.reconcile). So a
            // NON-buildable config — bad interface address / CoS queue /
            // NAT64 / NPTv6 rule, or a MISSING/UNOPENABLE mandatory BPF map
            // pin — was acked ok=true and persisted as the boot baseline,
            // only to fail-OPEN at the later deferred bring-up (whose
            // re-apply/rebind failures are warning-only). The disarmed defer
            // apply cannot borrow reconcile_status_bindings for this: with
            // forwarding not yet armed (arming follows the deferred worker
            // bring-up) it takes the disarmed STOP path (afxdp.stop() +
            // Ok(())) — a teardown with no integrity build; and when armed it
            // would spawn workers, violating the defer contract. So run the
            // SAME pre-teardown integrity legs directly (policy preflight +
            // mandatory-map openability + full forwarding build), BEFORE any
            // side-effecting tunnel/WG prunes and the guard.snapshot swap,
            // and fail CLOSED on error. This adds integrity VALIDATION, not
            // activation — the worker spawn stays deferred below.
            if let Err(err) = guard.afxdp.validate_snapshot_buildable_with_policy_state(
                &snapshot,
                policy_state.take().expect("prepared policy state"),
            ) {
                // Mirror the #3766/#3789 same-plan capture-restore legs:
                // restore the status-reporting fields bumped at the top of
                // `apply`, report ok=false, and do NOT persist. Validation
                // runs BEFORE the guard.snapshot swap and BEFORE any prune,
                // so the prior snapshot stays the boot baseline untouched and
                // nothing was side-effected on the rejected snapshot — only
                // the status generation/capabilities bump is unwound here.
                guard.status.last_snapshot_generation = prev_last_snapshot_generation;
                guard.status.last_fib_generation = prev_last_fib_generation;
                guard.status.last_snapshot_at = prev_last_snapshot_at;
                guard.status.last_snapshot_policy_count = prev_last_snapshot_policy_count;
                guard.status.capabilities = prev_capabilities;
                response.ok = false;
                response.error = format!("snapshot integrity error: {}", err);
                eprintln!(
                    "CTRL_REQ: apply_snapshot defer_workers rejected (integrity build): {} — keeping previous state",
                    err
                );
                return;
            }
        }
        // #14131: the binding-plan computation is PURE (it reads only the
        // candidate snapshot, the worker count, the existing bindings, and
        // the arm flag) and REFUSES fallibly (slot cap / wild ifindex /
        // NAT-holder width). It must run BEFORE any side-effecting prune:
        // the defer-branch prunes below stop+join+REMOVE live WG / local
        // tunnel threads, and neither the tombstone sweeps
        // (`reconcile_wg_control_liveness` /
        // `reconcile_local_tunnel_liveness` — entries are gone, not
        // tombstones) nor the rollback below (which restores only
        // `guard.snapshot` + status fields) can resurrect a removed entry.
        // Computing the plan first and pruning only on `Ok` keeps a
        // REFUSED apply fully side-effect-free, exactly like the
        // integrity-validation leg above; the prune then runs against a
        // snapshot already known to be installable.
        let replanned = match replan_queues(
            Some(&snapshot),
            guard.status.workers,
            &existing_bindings,
            // #6749: new slots inherit the box's current arm state rather than
            // coming up unarmed and disabling every other binding with them.
            guard.status.forwarding_armed,
        ) {
            Ok(bindings) => bindings,
            Err(reason) => {
                guard.status.last_snapshot_generation = prev_last_snapshot_generation;
                guard.status.last_fib_generation = prev_last_fib_generation;
                guard.status.last_snapshot_at = prev_last_snapshot_at;
                guard.status.last_snapshot_policy_count = prev_last_snapshot_policy_count;
                guard.status.capabilities = prev_capabilities;
                response.ok = false;
                response.error = format!("binding plan refused: {reason}");
                eprintln!(
                    "CTRL_REQ: apply_snapshot rejected (plan refused): {reason} — keeping previous state"
                );
                return;
            }
        };
        if defer_workers {
            // #1866 Change 2b (D4): the defer branch stores the snapshot
            // WITHOUT reconciling, leaving the coordinator's forwarding
            // (and so its WG desired set) stale until the deferred
            // bring-up. A WG endpoint REMOVED by this apply must still
            // release its control thread + UDP port NOW — narrow
            // prune-only reconcile against the new snapshot (no spawn,
            // no forwarding mutation).
            guard.afxdp.prune_wg_control_threads_for_snapshot(&snapshot);
            // #1881: same removal propagation for GRE local-origin
            // threads — a removed/mode-flipped tunnel's thread must
            // release its TUN reader fd NOW, not at the deferred
            // bring-up (the Go side is deleting the netdev).
            guard
                .afxdp
                .prune_local_tunnel_sources_for_snapshot(&snapshot);
        }
        // #16555: fence the candidate before it becomes the stored
        // baseline. On the non-defer leg the reconcile below builds with
        // previous = the live forwarding, so its static table is already
        // fenced; this keeps the STORED rows aligned with it. On the
        // defer leg no build has installed the candidate yet, so this
        // pre-fence is the only guard before persistence — and it stays
        // correct at arm time because the arm build fences again
        // against the then-live state.
        let mut snapshot = snapshot;
        let prior_stored = guard.snapshot.as_ref().map(|s| s.neighbors.as_slice());
        if guard
            .afxdp
            .fence_snapshot_neighbors(&mut snapshot, prior_stored)
        {
            snapshot.content_digest.clear();
        }
        let prev_snapshot = std::mem::replace(&mut guard.snapshot, Some(snapshot));
        guard.status.bindings = replanned;
        if defer_workers {
            eprintln!(
                "CTRL_REQ: apply_snapshot defer_workers=true — skipping worker spawn (RETH MAC pending)"
            );
        } else if let Err(err) =
            reconcile_status_bindings_with_policy_state(guard, policy_state.take())
        {
            if let crate::afxdp::ReconcileError::WorkerSpawn(stage)
            | crate::afxdp::ReconcileError::WorkerBindIncomplete(stage)
            | crate::afxdp::ReconcileError::IpsecSaNotReady(stage) = &err
            {
                // #4952 / #5143 / #10516: POST-TEARDOWN worker-bringup
                // failure — a worker that failed to SPAWN (#4952), spawned
                // but bound an INCOMPLETE queue set / never reported readiness
                // (#5143), or whose SA monitor never established readiness
                // (#10516). Unlike the pre-teardown integrity/map faults below
                // — where the old workers + forwarding stayed live and
                // restoring the prior bindings is truthful — here tear_down
                // already stopped the old workers and the new bring-up did not
                // produce a full XSK-bound worker set, so this queue set has NO
                // XSK-bound worker: the data plane is DOWN. Fail closed so the
                // broken snapshot is NOT persisted as the boot baseline. Roll
                // the in-memory baseline back to the prior good snapshot +
                // status generation (a retry / forwarding toggle then
                // reconciles last-good).
                //
                // #14959 (D26-03): the pre-#14959 form deliberately did NOT
                // restore existing_bindings here ("project_status must report
                // the REAL post-teardown per-binding state, not the
                // pre-teardown workers that no longer exist"). That
                // desynchronized guard.snapshot (rolled back to prior) from
                // guard.status.bindings (the NEW plan, zero-worker refreshed):
                // the restored prior snapshot and the surviving binding set
                // describe DIFFERENT plans, and same_plan_apply_needs_
                // binding_reconcile reads guard.status.bindings
                // (runnable_bindings==0 after the teardown refresh zeroes
                // every slot), so the documented "retry / forwarding toggle
                // then reconciles last-good" recovery took the refresh-only
                // leg (rebind/forwarding) or the same-plan refresh leg,
                // neither of which can spawn workers for the restored
                // baseline — the permanent zero-worker outage. Restore the
                // PRIOR bindings + worker count with the rollback, so
                // guard.snapshot and guard.status.bindings describe the SAME
                // prior plan and the recovery predicate gates on a
                // live-runnable binding set again. project_status still
                // reports the real zero-worker state on the next status poll
                // (refresh_bindings zeroes workerless slots); what this
                // restores is the CONTROL-PLANE plan truth the recovery
                // predicate reads, not a claim that torn-down workers live.
                guard.snapshot = prev_snapshot;
                guard.status.bindings = existing_bindings;
                guard.status.workers = prev_worker_count;
                guard.status.last_snapshot_generation = prev_last_snapshot_generation;
                guard.status.last_fib_generation = prev_last_fib_generation;
                guard.status.last_snapshot_at = prev_last_snapshot_at;
                guard.status.last_snapshot_policy_count = prev_last_snapshot_policy_count;
                guard.status.capabilities = prev_capabilities;
                response.ok = false;
                let verb = match &err {
                    crate::afxdp::ReconcileError::WorkerBindIncomplete(_) => {
                        "worker bind incomplete"
                    }
                    crate::afxdp::ReconcileError::IpsecSaNotReady(_) => {
                        "ipsec SA monitor not ready"
                    }
                    _ => "worker spawn failed",
                };
                response.error = crate::snapshot_post_teardown_refusal(verb, stage);
                // #16133: see the same-plan leg above.
                response.error_code = crate::ERROR_CODE_SNAPSHOT_POST_TEARDOWN.to_string();
                response.error_retry_class = crate::ERROR_RETRY_CLASS_RETRY_DEBT.to_string();
                eprintln!(
                    "CTRL_REQ: apply_snapshot rejected (post-teardown worker bring-up failure): {stage} — dataplane down, NOT persisting"
                );
                return;
            }
            // #3789: full-reconcile leg fail-closed (the #2484 domain, out
            // of #3766's same-plan-refresh scope). reconcile_status_bindings
            // ran the fallible pre-teardown build; on a non-policy integrity
            // failure — or a missing / unopenable mandatory map pin — the
            // reconcile aborted BEFORE teardown (#2440/#2484), so the prior
            // workers + forwarding + generation are still live. Restore the
            // prior snapshot, bindings, and status-reporting fields, report
            // ok=false, and do NOT persist — the rejected snapshot must not
            // become the boot baseline nor be acked ok=true.
            guard.snapshot = prev_snapshot;
            guard.status.bindings = existing_bindings;
            guard.status.last_snapshot_generation = prev_last_snapshot_generation;
            guard.status.last_fib_generation = prev_last_fib_generation;
            guard.status.last_snapshot_at = prev_last_snapshot_at;
            guard.status.last_snapshot_policy_count = prev_last_snapshot_policy_count;
            guard.status.capabilities = prev_capabilities;
            response.ok = false;
            response.error = format!("snapshot integrity error: {}", err);
            eprintln!(
                "CTRL_REQ: apply_snapshot rejected (integrity build): {} — keeping previous state",
                err
            );
            return;
        }
        if let Some(table) = precompiled_geoip {
            guard.afxdp.swap_geoip_table(table);
        }
        project_status(guard);
        // #9803: only a successful full apply clears the dirty plan marker.
        // Every refusal above restores the prior state and leaves it set so
        // the next valid apply cannot fall back to same-plan refresh.
        guard.afxdp.fabric_plan_replan_required = false;
        *persist_state = true;
    }
}

pub(super) fn bump_fib(
    guard: &mut ServerState,
    snapshot: Option<&ConfigSnapshot>,
    response: &mut ControlResponse,
    persist_state: &mut bool,
) {
    // Lightweight FIB generation bump without a full snapshot.
    // Updates the generation counter so workers invalidate stale
    // flow cache entries, without the cost of rebuilding and
    // transmitting the entire config snapshot.
    let Some(snapshot) = snapshot else {
        response.ok = false;
        response.error = "missing snapshot".to_string();
        return;
    };
    // #3767 H4: version gate, mirroring `apply` above. bump_fib mutates
    // dataplane validation state (status + stored snapshot + worker FIB
    // generation), so a mixed-version / corrupt client (which serializes
    // version=0) must be rejected BEFORE any mutation, exactly as a full
    // apply_snapshot is. The Go `Manager.BumpFIBGeneration` now stamps the
    // bump snapshot with the protocol version so a legitimate bump passes.
    if snapshot.version != CONFIG_SNAPSHOT_PROTOCOL_VERSION {
        response.ok = false;
        response.error = format!(
            "unsupported snapshot protocol version {} (want {})",
            snapshot.version, CONFIG_SNAPSHOT_PROTOCOL_VERSION
        );
        return;
    }
    // #13197: the published status remains authoritative when the coordinator
    // is disarmed or workers are deferred/stopped and its validation state
    // therefore lags (or resets to zero). Refuse a rollback against either
    // baseline before allowing the coordinator to publish.
    let current_fib = guard
        .status
        .last_fib_generation
        .max(guard.afxdp.fib_generation());
    if snapshot.fib_generation < current_fib {
        response.ok = false;
        response.error = format!(
            "fib generation rollback rejected: {} < current {}",
            snapshot.fib_generation, current_fib
        );
        return;
    }
    if !guard.afxdp.bump_fib_generation_with_snapshot(snapshot) {
        response.ok = false;
        response.error = format!(
            "fib generation rollback rejected: {} < current {}",
            snapshot.fib_generation,
            guard.afxdp.fib_generation()
        );
        return;
    }
    guard.status.last_fib_generation = snapshot.fib_generation;
    if let Some(snap) = &mut guard.snapshot {
        snap.fib_generation = snapshot.fib_generation;
        snap.ipsec_tunnel_snapshot_generation = snapshot.ipsec_tunnel_snapshot_generation;
        snap.ipsec_tunnel_rows = snapshot.ipsec_tunnel_rows.clone();
        snap.pmech_inventory = snapshot.pmech_inventory.clone();
        // #9520: the bump changes the content represented by this snapshot;
        // it can no longer attest to a same-generation retry of its former
        // contents.
        snap.content_digest.clear();
    }
    project_status(guard);
    // #3767 M2: persist the accepted bump. Previously bump_fib mutated
    // guard.status.last_fib_generation and guard.snapshot.fib_generation in
    // RAM only (no persist_state), so a route-only overlay bump to gen N left
    // the on-disk state at gen N-1 — a helper/host restart then booted from a
    // stale FIB generation the control plane already considered applied.
    *persist_state = true;
}
