//! #1328 Phase 2 — snapshot apply phase.
//!
//! Originally pure code motion from the middle of the pre-#1328
//! monolithic `Coordinator::reconcile` body: install
//! validation/forwarding state, re-arm slow path, publish HA-fabrics
//! snapshot, then open the required BPF map FDs.
//!
//! #2440 ordering invariant: the mandatory BPF map FDs
//! (xsk/heartbeat/sessions) — the real correctness boundary — are now
//! opened by [`preflight_map_fds`], which the orchestrator
//! (`reconcile/mod.rs`) runs BEFORE worker teardown and BEFORE any
//! publish. `apply_snapshot` therefore receives the already-secured
//! FDs and only runs once bring-up is guaranteed possible. A
//! mandatory-FD failure aborts in the preflight WITHOUT tearing down
//! the prior workers or publishing a newer forwarding generation, so a
//! snapshot whose required pins are missing/unopenable can never strand
//! the helper advertising a data-plane view backed by no workers
//! (fail-open partial apply). On any missing-pin or open-failure
//! `preflight_map_fds` sets `last_reconcile_stage` plus
//! per-registered-binding `last_error` (matching the pre-#1328 messages
//! verbatim) and returns `None`; the orchestrator bails before
//! `tear_down`.
use super::ReconcileSnapshotFds;
// Re-use afxdp scope (coordinator/mod.rs uses the same pattern).
use super::super::super::*;
use super::super::Coordinator;
use crate::protocol::snapshot::MapPins;
use std::collections::BTreeMap;
use std::sync::Arc;

/// #6243: every snapshot BPF map FD opened by [`open_snapshot_maps`], held
/// together until the whole five-pin contract succeeds. The three mandatory
/// FDs (xsk/heartbeat/sessions) are always present; the two optional FDs are
/// `Some` only when their pin was configured (present + openable). The
/// activated caller ([`preflight_map_fds`]) destructures this into a
/// [`ReconcileSnapshotFds`] and KEEPS the FDs; the deferred caller
/// ([`validate_map_pins`]) DROPS it (RAII). That keep-vs-drop is the ONLY
/// difference between the two callers — no `mode` parameter is needed.
struct OpenedSnapshotMaps {
    xsk: OwnedFd,
    heartbeat: OwnedFd,
    sessions: OwnedFd,
    conntrack_v4: Option<OwnedFd>,
    conntrack_v6: Option<OwnedFd>,
    ctrl_gen: Option<CtrlGenFd>,
}

/// #6243: a fault opening the five snapshot map pins, produced by the single
/// shared [`open_snapshot_maps`]. It carries enough identity to reproduce BOTH
/// operator-visible artifacts the two callers used to build independently:
///
/// - [`stage`](MapPinFault::stage) — the typed #6244 [`ReconcileStage`]
///   (`MissingPin` / `OpenMapFailed`) whose `Display` renders the byte-identical
///   `missing_{token}_pin` / `open_{token}_map_failed:{err}` operator string.
///   Both callers set this (the activated path onto `last_reconcile_stage`, the
///   deferred path wrapped in `ReconcileError::MapSetup`).
/// - [`binding_error`](MapPinFault::binding_error) — the verbatim per-binding
///   `last_error` string the activated path stamps onto every registered
///   binding. Its label root DIVERGES from the stage token for the xsk pin
///   (stage token `xsk`, binding label `XSK`); this type carries the label
///   explicitly so that byte-parity trap lives in exactly one place.
enum MapPinFault {
    /// A mandatory pin (xsk/heartbeat/sessions) was empty. An empty mandatory
    /// pin is always fatal (feature-absent is not an option for a mandatory
    /// pin, unlike the optional pins).
    MissingRequired {
        pin: MandatoryPin,
        /// The per-binding label root — uppercase `XSK`, lowercase
        /// `heartbeat`/`session` — DISTINCT from the lowercase stage token.
        binding_label: &'static str,
    },
    /// A pin (mandatory OR a PRESENT optional) failed to open. `map` is the
    /// lowercase `OpenMapFailed { map }` stage token; `binding_label` is the
    /// per-binding label root (they differ only for xsk). `err` is the opened
    /// error rendered to `String` once, so `stage()` and `binding_error()`
    /// render byte-identically from the same text.
    Open {
        map: &'static str,
        binding_label: &'static str,
        err: String,
    },
}

impl MapPinFault {
    /// Build the typed #6244 [`ReconcileStage`] — the ONLY place both callers
    /// derive the failure identity. Inherits #6244's byte-identical `Display`.
    fn stage(&self) -> ReconcileStage {
        match self {
            MapPinFault::MissingRequired { pin, .. } => ReconcileStage::MissingPin(*pin),
            MapPinFault::Open { map, err, .. } => ReconcileStage::OpenMapFailed {
                map,
                err: err.clone(),
            },
        }
    }

    /// The verbatim per-binding `last_error` string (test-locked in
    /// `coordinator/tests.rs`): `missing {label} map pin path` for an empty
    /// mandatory pin, `open {label} map: {err}` for an open failure. The
    /// uppercase `XSK` label root is preserved here (vs the lowercase `xsk`
    /// stage token) — the #6243 byte-parity trap.
    fn binding_error(&self) -> String {
        match self {
            MapPinFault::MissingRequired { binding_label, .. } => {
                format!("missing {binding_label} map pin path")
            }
            MapPinFault::Open {
                binding_label, err, ..
            } => format!("open {binding_label} map: {err}"),
        }
    }
}

/// #6243: THE single opener for the five snapshot BPF map pins — the shared
/// source of truth both the activated reconcile ([`preflight_map_fds`]) and the
/// deferred-apply validation ([`validate_map_pins`]) route through, so they can
/// never drift on which snapshots pass the map-pin gate or how a fault is
/// classified.
///
/// PURE: it opens FDs and returns them (or a typed [`MapPinFault`]); it mutates
/// no coordinator/binding state and writes no `last_reconcile_stage`. The
/// side-effect stamping is a cold adapter on the activated caller.
///
/// Canonical order (fixes the two pre-#6243 divergences, both normalizing the
/// deferred path toward the activated SSOT, both still fail-closed):
///
/// 1. TWO-PASS mandatory precedence: check ALL THREE mandatory pins for
///    emptiness first (xsk -> heartbeat -> session), THEN open the three in the
///    same order. A multi-fault snapshot (an earlier mandatory pin
///    present-but-unopenable + a later one empty) therefore reports the SAME
///    stage from both callers. The old one-pass deferred walk
///    (check-empty-then-open per pin) instead reported the earlier pin's open
///    failure where the activated two-pass reported the later pin's emptiness.
/// 2. FD RETENTION: every opened FD is held in [`OpenedSnapshotMaps`] until the
///    WHOLE contract succeeds. The old deferred walk dropped each FD
///    immediately, so under FD-table pressure a later open could succeed where
///    the activated path (holding all earlier FDs simultaneously) failed.
///    Holding them here gives the deferred path the identical low-FD failure.
///
/// Requiredness (#2444): the 3 mandatory pins are fatal if empty; the 2
/// optional pins (conntrack v4/v6) are silent-absent if empty but
/// FATAL if present-but-unopenable. On any mandatory fault or present-optional
/// open failure it returns `Err` (never a partial `Ok`), so the caller aborts
/// BEFORE teardown/publish (#2440).
///
/// RAII single-close: `OwnedFd` is the non-`Clone` sole owner of its fd and
/// closes it on `Drop`, so a later open failure drops every earlier-opened FD
/// exactly once — enforced STRUCTURALLY by ownership, not a runtime assertion.
fn open_snapshot_maps(pins: &MapPins) -> Result<OpenedSnapshotMaps, MapPinFault> {
    // Pass 1: all mandatory pins must be non-empty (xsk -> heartbeat ->
    // session). Checking all three for emptiness BEFORE opening any is the
    // canonical two-pass precedence.
    if pins.xsk.is_empty() {
        return Err(MapPinFault::MissingRequired {
            pin: MandatoryPin::Xsk,
            binding_label: "XSK",
        });
    }
    if pins.heartbeat.is_empty() {
        return Err(MapPinFault::MissingRequired {
            pin: MandatoryPin::Heartbeat,
            binding_label: "heartbeat",
        });
    }
    if pins.sessions.is_empty() {
        return Err(MapPinFault::MissingRequired {
            pin: MandatoryPin::Session,
            binding_label: "session",
        });
    }
    // Pass 2: open the three mandatory pins in the same order. Each opened FD
    // is held in a local; if a later open fails, `?` returns Err and the
    // earlier FDs drop (RAII single-close).
    let xsk = OwnedFd::open_bpf_map(&pins.xsk).map_err(|err| MapPinFault::Open {
        map: "xsk",
        binding_label: "XSK",
        err: err.to_string(),
    })?;
    let heartbeat = OwnedFd::open_bpf_map(&pins.heartbeat).map_err(|err| MapPinFault::Open {
        map: "heartbeat",
        binding_label: "heartbeat",
        err: err.to_string(),
    })?;
    let sessions = OwnedFd::open_bpf_map(&pins.sessions).map_err(|err| MapPinFault::Open {
        map: "session",
        binding_label: "session",
        err: err.to_string(),
    })?;
    // Optional pins (#2444 empty-vs-present discipline): an empty pin is a
    // genuinely-absent feature (`Ok(None)`, the common case); a present pin
    // that fails to open is fatal, exactly like a mandatory pin. All earlier
    // FDs stay held across these opens.
    let conntrack_v4 = open_optional_snapshot_map(&pins.conntrack_v4, "conntrack_v4")?;
    let conntrack_v6 = open_optional_snapshot_map(&pins.conntrack_v6, "conntrack_v6")?;
    // #18603: helper-only `userspace_ctrl_gen` pin under the #2444
    // empty-vs-present discipline: empty pin -> Ok(None); non-empty pin ->
    // open AND shape-verify (Array, key=4, val=16, max=1, flags=0), fatal
    // pre-teardown (#2440/#6243) on any open or ABI mismatch error.
    let ctrl_gen = if pins.ctrl_gen.is_empty() {
        None
    } else {
        Some(
            open_ctrl_gen_row(&pins.ctrl_gen).map_err(|err| MapPinFault::Open {
                map: "ctrl_gen",
                binding_label: "ctrl_gen",
                err: err.to_string(),
            })?,
        )
    };
    Ok(OpenedSnapshotMaps {
        xsk,
        heartbeat,
        sessions,
        conntrack_v4,
        conntrack_v6,
        ctrl_gen,
    })
}

/// #6243: open one OPTIONAL snapshot map pin with the #2444 empty-vs-present
/// discipline, folded out of the two former list-walks so both callers share
/// it. Empty pin -> `Ok(None)` (feature absent, no gating). Present pin -> open;
/// an open failure is fatal (`Err(MapPinFault::Open)`, the same fail-closed path
/// as a mandatory pin). The optional pins reuse ONE `&'static str` as both the
/// stage token and the per-binding label (only xsk's two forms diverge).
fn open_optional_snapshot_map(
    pin: &str,
    name: &'static str,
) -> Result<Option<OwnedFd>, MapPinFault> {
    if pin.is_empty() {
        return Ok(None);
    }
    OwnedFd::open_bpf_map(pin)
        .map(Some)
        .map_err(|err| MapPinFault::Open {
            map: name,
            binding_label: name,
            err: err.to_string(),
        })
}

/// #2440: open the mandatory + optional BPF map FDs and surface any
/// missing-pin / open-failure BEFORE the orchestrator tears down the
/// current workers or `apply_snapshot` publishes a newer forwarding
/// generation. The mandatory map open (xsk/heartbeat/sessions) is the
/// real correctness boundary: if any of the three is missing or fails
/// to open, this returns `None` after setting `last_reconcile_stage` +
/// per-registered-binding `last_error` (verbatim pre-#1328 messages),
/// and the orchestrator aborts WITHOUT teardown or publish — the prior
/// generation stays published and the prior workers keep running.
///
/// The optional maps (conntrack v4/v6) are configured
/// per-feature: an EMPTY pin means the feature is absent (silent `None`,
/// the common case), but a PRESENT pin is the signal the feature IS
/// configured, so a present pin that fails to open is fatal — it aborts
/// the reconcile via the same fail-closed path as a mandatory map (#2444,
/// codex review-033 033-23). This prevents the helper from running
/// degraded (lost session zone/iface visibility) with no readiness signal.
pub(super) fn preflight_map_fds(
    coord: &mut Coordinator,
    snapshot: &ConfigSnapshot,
    bindings: &mut [BindingStatus],
) -> Option<ReconcileSnapshotFds> {
    // #6243: open all five pins through the shared `open_snapshot_maps` (the
    // SSOT both this activated path and the deferred `validate_map_pins` route
    // through). On a fault this is the COLD ADAPTER — the only activated-
    // specific behavior — that stamps `last_reconcile_stage` (from the typed
    // #6244 stage) plus every registered binding's `last_error` (verbatim
    // pre-#1328 message), then aborts before teardown/publish. On success it
    // KEEPS the opened FDs (the deferred caller drops them).
    let maps = match open_snapshot_maps(&snapshot.map_pins) {
        Ok(maps) => maps,
        Err(fault) => {
            coord.last_reconcile_stage = fault.stage();
            let binding_error = fault.binding_error();
            for binding in bindings.iter_mut() {
                if binding.registered {
                    binding.last_error = binding_error.clone();
                }
            }
            return None;
        }
    };
    Some(ReconcileSnapshotFds {
        map_fd: maps.xsk,
        heartbeat_map_fd: maps.heartbeat,
        session_map_fd: maps.sessions,
        conntrack_v4_fd: maps.conntrack_v4,
        conntrack_v6_fd: maps.conntrack_v6,
        ctrl_gen_fd: maps.ctrl_gen,
        // #2484: filled in by `build_reconcile_forwarding`, which the
        // orchestrator runs right after this (still before teardown). A
        // default placeholder until then; the orchestrator never reads it
        // before assigning the real build result.
        forwarding: ForwardingState::default(),
    })
}

/// #2484: build the full forwarding state for `snapshot` BEFORE the
/// orchestrator tears down the running workers. This is the SAME call
/// `apply_snapshot` previously made internally — hoisted ahead of
/// `tear_down` so a snapshot INTEGRITY fault (Nptv6UnparseableRule,
/// NPTv6 overlap / address-book / unresolvable-zone integrity faults
/// reachable only inside the full build, NOT caught by the
/// top-of-reconcile policy preflight; NAT64 is fail-scoped per #3888 and
/// no longer aborts) aborts the reconcile while the prior generation +
/// workers are still live, instead of surfacing post-teardown.
///
/// On success returns the built `ForwardingState` for the orchestrator to
/// stash on `ReconcileSnapshotFds::forwarding` (build-once, reused by
/// `apply_snapshot`). On an integrity error sets
/// `coord.last_reconcile_stage = "snapshot_integrity_error"` (matching the
/// descriptive-stage pattern) and returns `Err(SnapshotIntegrityError)`
/// (#3789: was `Err(())`); the orchestrator aborts WITHOUT teardown or
/// publish and wraps the error in `ReconcileError::Integrity` for the
/// control-plane handler.
///
/// MUST run before `tear_down`: it reads `Some(&coord.forwarding)` as the
/// build's "previous" arg (WG engine reuse, NAT counter carry-over, cold-
/// path slot map carry-over), which `stop_inner(false)` defaults to empty.
pub(super) fn build_reconcile_forwarding(
    coord: &mut Coordinator,
    snapshot: &ConfigSnapshot,
    policy_state: &mut crate::policy::PreparedPolicyState,
) -> Result<ForwardingState, crate::policy::SnapshotIntegrityError> {
    match crate::afxdp::forwarding_build::build_forwarding_state_with_preparsed_policy_previous_and_dynamic(
        snapshot,
        &coord.policy_counters,
        &coord.nat_counters,
        Some(&coord.forwarding),
        policy_state.take_state(),
        Some(&coord.neighbors.dynamic),
    ) {
        Ok(fwd) => Ok(fwd),
        Err(err) => {
            coord.last_reconcile_stage = ReconcileStage::SnapshotIntegrityError;
            eprintln!(
                "xpf-userspace-dp: snapshot integrity error during reconcile preflight: {} — keeping previous forwarding state + workers",
                err
            );
            Err(err)
        }
    }
}

/// #5171/#6243: side-effect-free validation that every MANDATORY BPF map pin
/// (xsk/heartbeat/sessions) is present and openable, and every PRESENT optional
/// pin (conntrack v4/v6) is openable.
///
/// #6243: this now routes through the SAME [`open_snapshot_maps`] the activated
/// [`preflight_map_fds`] uses, then DROPS the returned bundle (`.map(|_| ())`)
/// — RAII closes every opened FD — and maps the typed [`MapPinFault`] to the
/// same `ReconcileStage` via `fault.stage()`, wrapped in
/// `ReconcileError::MapSetup`. It keeps NO FDs, mutates no `bindings`, and
/// writes no `last_reconcile_stage`; openability is the only signal a
/// validate-only path needs. Sharing the opener closes two pre-#6243
/// divergences (both fail-closed, both normalized toward the activated SSOT):
///
/// - the deferred walk was ONE-pass (empty-then-open per pin) while activated
///   was TWO-pass, so a multi-fault snapshot could report a DIFFERENT stage
///   from each path; the shared two-pass order makes them identical.
/// - the deferred walk dropped each FD immediately, so under FD-table pressure
///   it could PASS where activated (retaining all five FDs) FAILED; the shared
///   bundle now holds every opened FD until the whole contract succeeds, so the
///   deferred path catches the low-FD case too.
///
/// A MISSING/UNOPENABLE mandatory (or present-optional) pin is the #5171
/// headline fail-open a deferred apply must reject before ack/persist.
pub(super) fn validate_map_pins(snapshot: &ConfigSnapshot) -> Result<(), super::ReconcileError> {
    open_snapshot_maps(&snapshot.map_pins)
        // Drop the retained FD bundle (RAII single-close) — the deferred gate
        // only needs the Ok/Err verdict, never the FDs.
        .map(|_| ())
        .map_err(|fault| super::ReconcileError::MapSetup(fault.stage()))
}

/// #5171: side-effect-free forwarding-build integrity validation. Runs the
/// SAME prepared-policy forwarding build that `build_reconcile_forwarding`
/// runs, so both paths reject identical non-buildable snapshots (invalid
/// interface address, CoS queue, NPTv6 rule, ...) with no drift. The parsed
/// policy state carries handles from the coordinator's policy-counter store;
/// its RAII guard removes candidate-only rule IDs when the deferred validation
/// returns. NAT counters and the zone-counter stores are scratch, so the
/// discarded build leaves those live stores untouched. The built state is
/// discarded; only its Ok/Err verdict is returned. `WgEngine::new` (invoked
/// inside the build for a WG endpoint) is a pure constructor — no socket bind,
/// no thread spawn — so the discarded build has no observable side effect.
///
/// `previous = None` is DELIBERATE (rev-5605 review fold): the real
/// `build_reconcile_forwarding` passes `Some(&coord.forwarding)` for
/// carry-over (NAT/source-NAT allocator reuse, cold-path slot retention,
/// zone-counter totals). But `ForwardingState::zone_counter_store` is a
/// `Clone`-shares-the-inner-`Arc<Mutex>` store, so handing a VALIDATION build
/// the live state hands it the live map, and the build writes to it.
///
/// **The harm this prevents changed shape in the #6832 r5 fold, and the
/// conclusion survived the change — read the current reason, not the old one.**
/// Until r5 the build ran `state.zone_counter_store.reconcile(&configured)`, an
/// in-place `retain` under the shared lock, so a validation build with
/// `Some(&coord.forwarding)` would have PRUNED the live published store,
/// dropping cumulative per-zone totals for any zone absent from the candidate
/// and silently resetting `show security zones` / REST / Prometheus. That
/// specific harm is gone: the destructive prune now lives in
/// `forwarding_build::commit_zone_counter_prune`, which only an APPLY path
/// calls at its commit point, and which this validation gate never invokes.
///
/// What remains is the ADDITIVE half, and it is still a reason not to relax
/// this. `attach_zone_counters` get-or-creates a block per SLOT-ASSIGNED zone
/// (`ZoneSlotMap::build` skips zone id 0 and stops at
/// `ZONE_SLOT_ASSIGNABLE_SLOTS`, so it is a subset of the configured set).
/// With `Some(&coord.forwarding)` every validation build — including one whose
/// deferred apply never happens — would leave a zero-valued block per
/// candidate-only zone in the live map: the #6995 residue class, invisible to
/// the sparse `snapshot()` and evicted only by the next committed prune.
/// `None` gives the discarded build FRESH stores, so it touches no live state
/// at all, which is the stronger and simpler guarantee.
///
/// #5716 NARROWED this, it did NOT subsume it. A build that REJECTS the
/// snapshot touches the store not at all. A validation build that ACCEPTS
/// still runs `attach_zone_counters` and would still write to the live store —
/// and "accepted" is the common case here, since this gate exists to admit
/// deferred applies. `previous = None` therefore remains load-bearing; do not
/// relax it, and do not relax it on the grounds that the prune moved.
///
/// Verdict PARITY with reconcile is preserved: NONE
/// of the fallible integrity legs (duplicate-zone-id, tunnel TTL, interface
/// address, egress, route family/preference, neighbor family, NPTv6, filter
/// unresolvable-token, CoS queue-id) reads `previous` for its accept/reject
/// decision — every one faults on snapshot CONTENT only; `previous` feeds
/// carry-over exclusively, which is irrelevant for a discarded build.
pub(super) fn validate_forwarding_buildable(
    snapshot: &ConfigSnapshot,
    policy_state: &mut crate::policy::PreparedPolicyState,
) -> Result<(), super::ReconcileError> {
    crate::afxdp::forwarding_build::build_forwarding_state_with_preparsed_policy_and_previous(
        snapshot,
        &crate::policy::PolicyCounterStore::default(),
        &crate::nat::NatCounterStore::default(),
        None,
        policy_state.take_state(),
    )
    .map(|_| ())
    .map_err(super::ReconcileError::Integrity)
}

/// #5801 day-2 slow-path MTU reconcile decision, extracted from
/// [`apply_snapshot`] so the "reprogram the preserved TUN vs. skip" logic is
/// unit-testable without constructing a full [`Coordinator`].
///
/// The reinjector is preserved across snapshot reconciles, so a config MTU
/// change committed after startup must reprogram the RUNNING TUN — otherwise
/// the accepted snapshot advertises a jumbo MTU while the live TUN stays at its
/// startup ceiling and reinjected frames above it drop persistently until xpfd
/// restart. When `desired_mtu` differs from the reinjector's LIVE MTU this
/// calls [`SlowPathReinjector::reconcile_mtu`] to reprogram the live device and
/// converge `mtu()`/`live_mtu`/enqueue admission.
///
/// #6097: the trigger compares `desired_mtu` against `slow_path.status().live_mtu`
/// — the MTU the TUN is ACTUALLY programmed with — NOT `slow_path.mtu()` (the
/// creation-desired value). The two diverge after a STARTUP `SIOCSIFMTU` failure:
/// the worker records `mtu()` at the creation-desired jumbo value (e.g. 9000)
/// while `live_mtu` falls back to 1500 and `degraded` is set. Comparing against
/// `mtu()` there would see `desired == mtu()` and SKIP forever, so the transient
/// startup failure would never self-heal via reconcile (only on a config CHANGE
/// or an xpfd restart). Comparing against `live_mtu` makes a degraded live TUN
/// retry the program on the next reconcile whose desired still equals the
/// creation MTU.
///
/// `last_acted` still dedups the trusted (or dual-outlet) attempt to once per
/// distinct desired value. Once the trusted outlet has converged, however, a
/// delegated outlet may remain behind after its own ioctl fails. #10069 gives
/// that delegated-only path a three-attempt/eight-tick bounded retry window,
/// with exponential backoff and a degraded-edge re-arm, so recovery proceeds
/// without reopening the #6097 ioctl storm.
///
/// `programmer` is the `SIOCSIFMTU` seam (`set_if_mtu` in production; injectable
/// in tests). Returns true when a reprogram was attempted this call.
pub(in crate::afxdp) fn reconcile_preserved_slow_path_mtu(
    slow_path: &SlowPathReinjector,
    desired_mtu: i32,
    last_acted: &mut i32,
    mut programmer: impl FnMut(&str, i32) -> Result<(), String>,
) -> bool {
    let trusted = slow_path.status();
    let adjudicated = slow_path.adjudicated_status();
    let delegated = slow_path.delegated_status();
    let host_reply = slow_path.host_reply_status();
    let host_reply_named = !host_reply.device_name.is_empty();
    let trusted_needs_reconcile = desired_mtu != trusted.live_mtu;
    let delegated_needs_reconcile =
        desired_mtu != delegated.live_mtu || desired_mtu != adjudicated.live_mtu;
    let host_reply_needs_reconcile = host_reply_named && desired_mtu != host_reply.live_mtu;

    if !trusted_needs_reconcile && !delegated_needs_reconcile && !host_reply_needs_reconcile {
        return false;
    }

    // Trusted is already converged, so retry only lagging non-trusted outlets
    // (delegated/adjudicated on `xpf-usp1` and/or named host-reply on `xpf-usp2`).
    // This avoids re-issuing a trusted ioctl while backoff recovery is in progress.
    if !trusted_needs_reconcile && (delegated_needs_reconcile || host_reply_needs_reconcile) {
        if !slow_path.delegated_mtu_retry_permitted(
            desired_mtu,
            delegated.degraded || adjudicated.degraded || host_reply.degraded,
        ) {
            return false;
        }
        // `reconcile_delegated_mtu` returns the aggregate minimum MTU for the
        // reinjector. Retry state must instead follow the lagging non-trusted
        // outlet(s): the trusted outlet can already be at `desired_mtu` while
        // delegated or host-reply remains lagging and degraded.
        slow_path.reconcile_delegated_mtu(desired_mtu, &mut programmer);
        let succeeded = slow_path.delegated_status().live_mtu == desired_mtu
            && slow_path.adjudicated_status().live_mtu == desired_mtu
            && (!host_reply_named || slow_path.host_reply_status().live_mtu == desired_mtu);
        slow_path.record_delegated_mtu_retry(succeeded);
        if succeeded {
            eprintln!(
                "xpf-ha: delegated/reply slow-path TUN MTU reconciled to {desired_mtu} \
                 after a day-2 config change (#10069/#19214); reinjected frames \
                 up to {desired_mtu} bytes are now accepted."
            );
        }
        *last_acted = desired_mtu;
        return true;
    }

    // A trusted (or dual-outlet) attempt retains the original #6097
    // last_acted dedup. Delegated-only retries never reach this guard.
    if desired_mtu == *last_acted {
        return false;
    }
    let live = slow_path.reconcile_mtu(desired_mtu, &mut programmer);
    if live == desired_mtu {
        eprintln!(
            "xpf-ha: slow-path TUN MTU reconciled to {desired_mtu} after a day-2 \
             config change (#5801); reinjected frames up to {desired_mtu} bytes \
             are now accepted."
        );
    }
    *last_acted = desired_mtu;
    true
}

/// `mtu_programmer` is the `SIOCSIFMTU` seam used by the day-2 preserved-TUN MTU
/// reconcile (#5801). Production passes `crate::slowpath::set_if_mtu`; the #6097
/// wiring test injects a deterministic closure so it can assert the preserved
/// reinjector actually reprograms on an MTU delta (a real ioctl is
/// privilege-gated and non-deterministic under `cargo test`). Elevating the
/// previously-hardcoded seam to a parameter is what lets a thin harness bind the
/// `apply_snapshot` CALL SITE — reverting the seam call to the old warn-only
/// block turns that test red.
pub(super) fn apply_snapshot(
    coord: &mut Coordinator,
    snapshot: &ConfigSnapshot,
    preserved_slow_path: Option<Arc<SlowPathReinjector>>,
    prior_tunnel_owners: &[(u16, String)],
    snapshot_was_installed: bool,
    fds: ReconcileSnapshotFds,
    mtu_programmer: impl FnMut(&str, i32) -> Result<(), String>,
) -> Option<(ReconcileSnapshotFds, Vec<u16>)> {
    // #2484: the forwarding state was already built in the pre-teardown
    // preflight (`build_reconcile_forwarding`) and stashed on
    // `fds.forwarding`. REUSE it here rather than rebuilding — build-once,
    // and (critically) the integrity check that this build performs now
    // happens BEFORE `tear_down`, so an integrity-faulted snapshot aborts
    // the reconcile while the prior generation + workers are still live
    // instead of stranding the helper post-teardown. By the time control
    // reaches `apply_snapshot` the build has already succeeded; there is no
    // longer an integrity Err arm here.
    //
    // The previous #1606 preflight policy-build (and the #2440 Copilot
    // follow-up that stamped `last_reconcile_stage` on its Err arm) moved
    // into `build_reconcile_forwarding` in the orchestrator's pre-teardown
    // stage.
    let mut fds = fds;
    let mut new_forwarding = std::mem::take(&mut fds.forwarding);

    coord.validation = ValidationState {
        snapshot_installed: true,
        config_generation: snapshot.generation,
        fib_generation: snapshot.fib_generation,
        neighbor_generation: 0,
    };
    // #7010: the destructive prune of the policy / NAT hit counters USED to be
    // here, above `bring_up_workers`. It moved to
    // `Coordinator::commit_rule_counter_prune`, which each apply path calls at
    // ITS OWN commit point — the same split #6832 made for the per-zone
    // counters, and for the same measured reason: a build can succeed and the
    // apply still be rejected by a worker spawn failure (#4952) or an
    // incomplete queue bind (#5143), and pruning here destroyed the removed
    // rules' cumulative hit counts for a configuration that never forwarded a
    // packet. Worse than the zone case, which is why it needed its own issue:
    // `stop_inner` defaults `coord.forwarding` and takes the zone store's
    // publisher with it, but `policy_counters` and `nat_counters` are
    // Coordinator fields it never touches — so BOTH bring-up failure arms leaked
    // here, and `nat_rule_counters()` kept serving from the pruned store.
    // #1866 D3: WG endpoint-set transition log at the reconcile apply
    // boundary (mirrors refresh_runtime_snapshot).
    super::super::log_wg_endpoint_set_transition("reconcile", &coord.forwarding, &new_forwarding);
    // #3773 (M13): fabric-skip transition log at the reconcile apply boundary
    // (mirrors the WG log). `coord.forwarding` was defaulted by
    // `stop_inner(false)`, so this names the reconcile build's skipped fabric
    // links; the cumulative malformed/unresolved atomics quantify them.
    super::super::log_fabric_skip_transition(
        "reconcile",
        &coord.forwarding.fabric_skips,
        &new_forwarding.fabric_skips,
    );
    super::super::log_ambiguous_fabric_zone_transition(
        "reconcile",
        &coord.forwarding,
        &new_forwarding,
    );
    // #1873 R-D: the purge diff runs against the tunnel-owner map
    // captured BEFORE teardown (AGY code r3) — stop_inner(false) has
    // already defaulted coord.forwarding, so diffing the live state
    // here would make every purge arm inert across a reconcile
    // boundary while the preserved shared maps still hold the old
    // entries. The purge is cleanup, not the correctness boundary —
    // re-resolution and the encap builders refuse an id whose owning
    // netdev ifindex differs from the session's stored one (Codex
    // code-review r2; replaces the unsound r1 defer + rotation-barrier
    // design). New-appearance purging is gated on the GENUINE first
    // apply of the helper's life (flag captured before teardown).
    let tunnel_purge_ids = super::super::tunnel_remap_purge_ids_from_owners(
        prior_tunnel_owners,
        &new_forwarding,
        snapshot_was_installed,
    );
    // #8138: release against `new_forwarding`, NOT `coord.forwarding` —
    // `stop_inner(false)` has already defaulted the latter (see the comment
    // above), so it holds no allocators and freeing against it would free
    // nothing. The allocators are carried across the rebuild by `Arc::clone`,
    // so `new_forwarding` names the objects the reservation was taken against.
    coord.purge_remapped_tunnel_sessions(&tunnel_purge_ids, &new_forwarding);
    // #8157: the purge ids travel to the BRINGUP replay instead of being
    // applied to a Vec here. The replay now derives its entries from the live
    // shared map at replay time (see `replay_preserved_sessions`), so the
    // filter has to run there, against that set, using this same predicate —
    // the purged ids AND their derived reverse companions, so the replay
    // cannot resurrect them whole or as half-dead pairs (code r3; companion
    // semantics per AGY code r4).
    //
    // The purge above has already removed them from the live map, so for every
    // entry that existed before it the filter is redundant. It is retained for
    // the one case it still covers: an entry for a purged tunnel that lands in
    // the shared map AFTER this line. That cannot happen today (the
    // snapshot-wide ServerState mutex excludes sync_session for the whole
    // reconcile) and is exactly what #7209 makes reachable, which is why the
    // filter must move rather than be dropped as dead.
    coord.gre_seq_cache.adopt_forwarding(&mut new_forwarding);
    coord.forwarding = new_forwarding;
    coord.lease_export_captures.clear();
    coord.set_ipsec_tunnel_rows_from_snapshot(snapshot);
    // #19233: populate `manager_keys` from the installed static neighbor table
    // (`coord.forwarding.neighbors`, built by `populate_neighbors`), mirroring
    // `snapshot_refresh.rs` (#19231). `stop_inner(false)` cleared
    // `manager_keys` during teardown; leaving it empty caused the first
    // `update_neighbors` replace after any full reconcile to see an empty
    // `old_manager_keys` and fail to withdraw removed neighbors from
    // `coord.forwarding.neighbors`.
    coord
        .neighbors
        .replace_manager_keys(coord.forwarding.neighbors.keys().copied().collect());
    // #20081: re-seed `coord.neighbors.dynamic` from the held `coord.forwarding.neighbors`
    // table BEFORE `bring_up_workers` restarts the netlink monitor, so its first
    // kernel dump cannot launder a refused spoofed MAC `A` into a locally
    // confirmed dynamic entry on an emptied map.
    let held_seed: Vec<(i32, IpAddr, NeighborEntry, bool)> = coord
        .forwarding
        .neighbors
        .iter()
        .map(|(&(ifindex, ip), &entry)| {
            let permanent = coord.forwarding.parity.is_permanent_neighbor(&(ifindex, ip));
            (ifindex, ip, entry, permanent)
        })
        .collect();
    coord
        .neighbors
        .dynamic
        .seed_held_neighbors_if_absent(&held_seed);
    coord.neighbors.set_monitored_ifindexes(
        &snapshot.interfaces,
        coord
            .forwarding
            .neighbors
            .keys()
            .map(|(ifindex, _)| *ifindex),
    );
    // #18603: install the freshly opened & shape-verified `userspace_ctrl_gen`
    // fd (clearing `last_stamped`) BEFORE `publish_runtime_view` below so the
    // very first publish after bootstrap, arm, or rebind writes `(cfg, fib)`
    // immediately after the worker-visible `RuntimeView` store.
    coord.ctrl_stamp.install_fd(
        fds.ctrl_gen_fd.take(),
        (!snapshot.map_pins.ctrl_gen.is_empty()).then_some(snapshot.map_pins.ctrl_gen.as_str()),
    );
    // #6592: ONE worker-visible store carrying both halves. `coord.validation`
    // was assigned at the head of this function and `coord.forwarding` is the
    // reconciled table, so this publishes the new generation's coherent pair
    // through the single choke point — see `types/runtime_view.rs`.
    coord.publish_runtime_view();
    // #15188 (C08-02): strip the retained single-use rename metadata now
    // that this full apply's publish has shipped it, so helper-internal
    // republishes cannot re-ship it. See `clear_single_use_policy_metadata`.
    coord.clear_single_use_policy_metadata();
    // #15093: after the worker-visible store, record the scheduler era so a
    // re-introduced scheduled snapshot does not publish already expired.
    coord.publish_snapshot_policy();
    coord.slow_path = if let Some(slow_path) = preserved_slow_path {
        // #5801: the preserved reinjector kept the MTU its TUN was created
        // with. A day-2 config MTU change updates the accepted snapshot but
        // NOT the live TUN unless we reprogram it here — otherwise reinjected
        // frames above the startup ceiling drop persistently until xpfd
        // restart. Reprogram the live TUN (and the reinjector's mtu()/
        // live_mtu/admission) to converge, instead of only warning (#2408).
        // First-boot jumbo configs still hit the else branch below.
        reconcile_preserved_slow_path_mtu(
            &slow_path,
            snapshot.slow_path_mtu(),
            &mut coord.last_slow_path_mtu_reconciled,
            mtu_programmer,
        );
        coord.last_slow_path_status = slow_path.status();
        coord.last_slow_path_delegated_status = slow_path.delegated_status();
        coord.last_s5_reinject_status = slow_path.reinject_status();
        Some(slow_path)
    } else {
        // #20307: a fresh TUN generation starts with no prior reconcile attempt
        // so a later day-2 commit back to a previously attempted MTU is never
        // skipped by a stale per-Coordinator marker from a retired TUN.
        coord.last_slow_path_mtu_reconciled = 0;
        // #2408: size the slow-path TUN to the largest configured
        // data-interface MTU so reinjected jumbo frames are not dropped on
        // the TUN egress (default kernel TUN MTU is 1500).
        match SlowPathReinjector::new_with_reinject_core(
            DEFAULT_SLOW_PATH_TUN,
            snapshot.slow_path_mtu(),
            coord.reinject_core.clone(),
        ) {
            Ok(reinjector) => {
                coord.last_slow_path_status = reinjector.status();
                coord.last_slow_path_delegated_status = reinjector.delegated_status();
                coord.last_s5_reinject_status = reinjector.reinject_status();
                Some(Arc::new(reinjector))
            }
            Err(err) => {
                coord.last_slow_path_status = SlowPathStatus {
                    last_error: err,
                    ..SlowPathStatus::default()
                };
                coord.last_slow_path_delegated_status = SlowPathStatus {
                    last_error: coord.last_slow_path_status.last_error.clone(),
                    ..SlowPathStatus::default()
                };
                coord.last_s5_reinject_status = None;
                None
            }
        }
    };
    // #13196: publish the target synchronously during reconcile; no polling
    // thread needs to acquire ServerState at 1 kHz or copy state between cores.
    coord.publish_reinject_target();
    // #9506 S5: publish the committed snapshot's reinject authority only
    // after the slow-path object is live. Epoch zero intentionally closes the
    // authority; stale or reordered snapshots are rejected inside the core.
    if let Some(slow_path) = coord.slow_path.as_ref() {
        let queue_epochs: Vec<(u16, u64)> = snapshot
            .queue_epochs
            .iter()
            .map(|entry| (entry.queue, entry.epoch))
            .collect();
        slow_path.publish_reinject_epochs(snapshot.permit_epoch, &queue_epochs);
    }
    coord
        .local_tunnel_deliveries
        .store(Arc::new(BTreeMap::new()));
    coord
        .ha
        .fabrics
        .store(Arc::new(coord.forwarding.fabrics.clone()));
    // #2440: the mandatory + optional map FDs were already opened by
    // `preflight_map_fds` BEFORE teardown/publish. By the time we get
    // here bring-up is guaranteed possible, so the publish above is
    // never stranded behind an FD-open failure. Hand the secured FDs to
    // the bring-up phase.
    Some((fds, tunnel_purge_ids))
}

#[cfg(test)]
mod slow_path_mtu_tests {
    use super::*;
    use crate::protocol::snapshot::{ConfigSnapshot, InterfaceSnapshot, IpsecTunnelRowSnapshot};
    use crate::slowpath::SlowPathReinjector;

    /// A device name ≥ `IFNAMSIZ` (16) so the reinjector worker's `open_tun`
    /// fails at `IfReq::new` BEFORE any TUN/ioctl syscall and early-returns
    /// WITHOUT writing `live_mtu`/`degraded`. That makes the reinjector's MTU
    /// state driven solely by `force_mtu_state_for_test` / `reconcile_mtu` on the
    /// test thread — no privilege dependence and no race with a worker that (as
    /// root) would otherwise program the real device and clobber the fixture.
    const OVERSIZE_TUN_NAME: &str = "xpf-usp-6097-oversize-name";

    /// #5801 fail-on-revert (WIRING): a day-2 snapshot MTU increase over a
    /// PRESERVED reinjector must reprogram the live TUN through
    /// `reconcile_preserved_slow_path_mtu` — the seam `apply_snapshot` calls in
    /// place of the old warn-only branch. A SUCCEEDING programmer is injected so
    /// no real `SIOCSIFMTU` is issued (unit tests run without CAP_NET_ADMIN);
    /// the assertions are on the reinjector's converged state, which drives
    /// enqueue admission. If the reconcile is reverted to warn-only, `mtu()`
    /// stays at the 1500 startup ceiling and every assertion below fails.
    #[test]
    fn day2_mtu_increase_reprograms_preserved_reinjector() {
        // Constructing the reinjector spawns a worker that tries to open the
        // TUN; whether that open succeeds is irrelevant here — the reconcile
        // path uses the injected programmer and asserts on mtu()/live_mtu,
        // which are set synchronously and read lock-free.
        let reinjector = SlowPathReinjector::new_without_worker(1500);
        assert_eq!(
            reinjector.mtu(),
            1500,
            "reinjector starts at the 1500 ceiling"
        );

        let mut last_acted = 0i32;
        let acted =
            reconcile_preserved_slow_path_mtu(&reinjector, 9000, &mut last_acted, |_n, _m| Ok(()));
        assert!(acted, "a day-2 MTU rise must trigger a live-TUN reconcile");
        assert_eq!(
            reinjector.mtu(),
            9000,
            "the preserved reinjector's live MTU is reprogrammed to the new ceiling"
        );
        assert_eq!(
            reinjector.status().live_mtu,
            9000,
            "enqueue admission (live_mtu) converges to the new ceiling"
        );
        assert!(
            !reinjector.status().degraded,
            "a successful reconcile is not degraded"
        );
        assert_eq!(
            last_acted, 9000,
            "the attempted value is recorded for dedup"
        );

        // A steady-state re-apply with the SAME desired value must NOT re-issue
        // the ioctl (the programmer panics if invoked): both the `desired ==
        // mtu()` and `desired == last_acted` guards short-circuit.
        let acted_again =
            reconcile_preserved_slow_path_mtu(&reinjector, 9000, &mut last_acted, |_n, _m| {
                panic!("must not reprogram when the desired MTU is unchanged");
            });
        assert!(!acted_again, "an unchanged MTU must not reconcile again");
    }

    /// #6097 fail-on-revert (item 1, SELF-HEAL): a reinjector left DEGRADED by a
    /// STARTUP `SIOCSIFMTU` failure — `mtu()` at the creation jumbo value (9000)
    /// while the live TUN is stuck at 1500 — must self-heal on the next day-2
    /// reconcile whose desired STILL equals the creation MTU. The trigger
    /// therefore has to compare `desired` against `status().live_mtu` (1500), NOT
    /// `mtu()` (9000): the old `desired == mtu()` guard would short-circuit
    /// forever and the transient startup failure would never retry via reconcile.
    /// A succeeding programmer is injected (no privileged ioctl). Reverting the
    /// trigger to `slow_path.mtu()` makes `desired == mtu()` skip and the heal
    /// assertions below go red.
    #[test]
    fn startup_degraded_tun_self_heals_on_reconcile() {
        let reinjector = SlowPathReinjector::new_without_worker(9000);
        // Reproduce the startup-SIOCSIFMTU-failure divergence deterministically:
        // mtu() records the creation-desired 9000, but the live TUN fell back to
        // 1500 and the path is degraded. (A real worker only reaches this via a
        // failing ioctl, which needs CAP_NET_ADMIN to provoke.)
        reinjector.force_mtu_state_for_test(9000, 1500, true);
        assert_eq!(
            reinjector.mtu(),
            9000,
            "mtu() holds the creation-desired jumbo value"
        );
        assert_eq!(
            reinjector.status().live_mtu,
            1500,
            "but the live TUN is stuck at the 1500 startup fallback"
        );

        let mut last_acted = 0i32;
        // Desired STILL equals the creation MTU (9000) — the config did not change,
        // this is a plain day-2 reconcile. The trigger must fire off live_mtu.
        let acted =
            reconcile_preserved_slow_path_mtu(&reinjector, 9000, &mut last_acted, |_n, _m| Ok(()));
        assert!(
            acted,
            "a degraded live TUN must retry the program on reconcile"
        );
        assert_eq!(
            reinjector.status().live_mtu,
            9000,
            "the live TUN heals to 9000"
        );
        assert!(
            !reinjector.status().degraded,
            "a successful heal clears degraded"
        );
        assert_eq!(
            last_acted, 9000,
            "the attempted value is recorded for dedup"
        );

        // Converged: a steady-state reconcile at the same desired must NOT re-issue
        // the ioctl (now `desired == live_mtu` short-circuits).
        let again =
            reconcile_preserved_slow_path_mtu(&reinjector, 9000, &mut last_acted, |_n, _m| {
                panic!("must not reprogram once live_mtu has converged");
            });
        assert!(!again, "a converged live TUN must not reconcile again");
    }

    /// #6097 (item 1, DEDUP): with the `live_mtu` trigger a PERSISTENTLY failing
    /// program must still be deduped to ONE attempt per distinct desired value —
    /// otherwise a degraded TUN whose `live_mtu` never converges to `desired`
    /// would re-issue `SIOCSIFMTU` on every reconcile tick (an ioctl storm). The
    /// `last_acted` guard is what bounds it; this proves the dedup survives the
    /// item-1 trigger change from `mtu()` to `live_mtu`.
    #[test]
    fn persistently_degraded_tun_is_deduped_no_ioctl_storm() {
        let reinjector = SlowPathReinjector::new_without_worker(9000);
        reinjector.force_mtu_state_for_test(9000, 1500, true);

        let mut last_acted = 0i32;
        // First reconcile at desired 9000: the program FAILS, so live_mtu stays
        // 1500 and degraded stays set (reprogram_mtu_status keeps the live MTU on
        // failure). The attempt is recorded in last_acted.
        let acted =
            reconcile_preserved_slow_path_mtu(&reinjector, 9000, &mut last_acted, |_n, _m| {
                Err("SIOCSIFMTU: simulated persistent failure".to_string())
            });
        assert!(acted, "the first attempt at a distinct desired value runs");
        assert_eq!(
            reinjector.status().live_mtu,
            1500,
            "a failed program keeps the live MTU (never converges)"
        );
        assert!(
            reinjector.status().degraded,
            "a failed program stays degraded"
        );
        assert_eq!(last_acted, 9000, "the attempted value is recorded");

        // Second reconcile at the SAME desired: live_mtu is still 1500 (!= 9000),
        // so ONLY the `desired == last_acted` guard prevents a re-attempt. The
        // programmer panics if invoked — proving no per-tick ioctl storm.
        let again =
            reconcile_preserved_slow_path_mtu(&reinjector, 9000, &mut last_acted, |_n, _m| {
                panic!("must not re-issue SIOCSIFMTU for an unchanged desired value");
            });
        assert!(
            !again,
            "a persistently degraded TUN is deduped by last_acted"
        );
    }

    /// #9637/#10069 operator narrowing: a PARTIAL MTU-program failure
    /// (trusted converges, delegated fails) stays fail-visible while delegated
    /// recovery is bounded. The initial attempt programs both outlets; later
    /// unchanged snapshots retry only delegated, at most three times in any
    /// rolling eight-reconcile window.
    #[test]
    fn partial_delegated_mtu_failure_recovers_bounded() {
        let reinjector = SlowPathReinjector::new_without_worker(1500);
        reinjector.force_mtu_state_for_test(9000, 1500, true);
        let mut last_acted = 0i32;
        let mut calls = 0;
        let acted =
            reconcile_preserved_slow_path_mtu(&reinjector, 9000, &mut last_acted, |_n, _m| {
                calls += 1;
                if calls == 1 {
                    Ok(())
                } else {
                    Err("SIOCSIFMTU: simulated delegated failure".to_string())
                }
            });
        assert!(acted, "a partially-unconverged pair must attempt");
        assert_eq!(calls, 2, "one program per outlet");
        assert_eq!(
            reinjector.status().live_mtu,
            9000,
            "trusted outlet converged"
        );
        assert_eq!(reinjector.delegated_status().live_mtu, 1500);
        assert!(reinjector.delegated_status().degraded);
        assert!(!reinjector.status().degraded);

        let mut retry_calls = 0;
        for _ in 0..8 {
            let _ =
                reconcile_preserved_slow_path_mtu(&reinjector, 9000, &mut last_acted, |_n, _m| {
                    retry_calls += 1;
                    Err("SIOCSIFMTU: persistent delegated failure".to_string())
                });
        }
        assert!(
            retry_calls > 0,
            "delegated-only recovery should re-arm after the partial failure"
        );
        assert_eq!(
            retry_calls, 3,
            "the delegated retry cap is three ioctls in the rolling window"
        );
        assert_eq!(
            calls + retry_calls,
            5,
            "including the two establishing ioctls, this episode issues exactly \
             five ioctls in this 8-tick window (persistent failure retries \
             3-per-8 forever by design)"
        );
    }

    /// #10069 Gap 1 fix-pin: trusted converged + delegated lagging must
    /// recover on unchanged snapshots, but persistent delegated failures are
    /// bounded to three ioctl attempts in any rolling eight-reconcile window.
    #[test]
    fn converged_trusted_lagging_delegated_recovers_bounded() {
        let reinjector = SlowPathReinjector::new_without_worker(1500);
        reinjector.force_mtu_state_for_test(9000, 9000, false);

        // Establish the lagging delegated state: trusted succeeds, delegated
        // fails. The next unchanged snapshot must retry delegated even though
        // trusted is already converged.
        let mut setup_calls = 0;
        let setup_live = reinjector.reconcile_mtu(9000, |_name, _mtu| {
            setup_calls += 1;
            if setup_calls == 1 {
                Ok(())
            } else {
                Err("SIOCSIFMTU: simulated delegated failure".to_string())
            }
        });
        assert_eq!(setup_live, 1500);
        assert!(reinjector.delegated_status().degraded);

        let mut last_acted = 9000;
        let mut retry_attempts = 0;
        let mut retry_ticks = Vec::new();
        for tick in 1..=16 {
            let _ = reconcile_preserved_slow_path_mtu(
                &reinjector,
                9000,
                &mut last_acted,
                |_name, _mtu| {
                    retry_attempts += 1;
                    retry_ticks.push(tick);
                    if retry_attempts <= 3 {
                        Err("SIOCSIFMTU: transient delegated failure".to_string())
                    } else {
                        Ok(())
                    }
                },
            );
        }
        assert_eq!(
            retry_ticks,
            vec![1, 2, 4, 9],
            "the fourth retry must occur only after the first 8-tick window ages"
        );
        assert!(
            retry_ticks.iter().any(|&tick| tick > 8),
            "retry budget must age out and re-arm after tick 8"
        );
        assert_eq!(
            reinjector.delegated_status().live_mtu,
            9000,
            "a later retry must recover the delegated outlet"
        );
        assert!(
            !reinjector.delegated_status().degraded,
            "successful delegated recovery clears degraded status"
        );
        for window_start in 1..=16 {
            let window_end = window_start + 7;
            let attempts = retry_ticks
                .iter()
                .filter(|&&tick| window_start <= tick && tick <= window_end)
                .count();
            assert!(
                attempts <= 3,
                "sliding window {window_start}..={window_end} issued {attempts} retries"
            );
        }
    }

    /// #10069 regression: a delegated-only episode can begin with the
    /// delegated outlet healthy while the trusted outlet is the lagging leg.
    /// The first delegated retry then creates the degraded edge. That edge must
    /// re-arm backoff without erasing the rolling attempt history, or ticks
    /// 1, 2, 3, and 5 would issue four ioctls in one eight-tick window.
    #[test]
    fn delegated_retry_rearm_preserves_rolling_window() {
        let reinjector = SlowPathReinjector::new_without_worker(1500);
        let mut setup_calls = 0;
        let setup_live = reinjector.reconcile_mtu(9000, |_name, _mtu| {
            setup_calls += 1;
            if setup_calls == 1 {
                Err("SIOCSIFMTU: trusted outlet failure".to_string())
            } else {
                Ok(())
            }
        });
        assert_eq!(setup_live, 1500);
        assert_eq!(reinjector.status().live_mtu, 1500);
        assert!(reinjector.status().degraded);
        assert_eq!(reinjector.delegated_status().live_mtu, 9000);
        assert!(
            !reinjector.delegated_status().degraded,
            "the delegated-only episode must open healthy before its first retry"
        );

        let mut last_acted = 9000;
        let mut retry_ticks = Vec::new();
        for tick in 1..=16 {
            let _ = reconcile_preserved_slow_path_mtu(
                &reinjector,
                1500,
                &mut last_acted,
                |_name, _mtu| {
                    retry_ticks.push(tick);
                    if retry_ticks.len() <= 3 {
                        Err("SIOCSIFMTU: delegated transient failure".to_string())
                    } else {
                        Ok(())
                    }
                },
            );
        }
        assert_eq!(
            retry_ticks,
            vec![1, 2, 4, 9],
            "re-arming the degraded edge must preserve the rolling retry history"
        );
        assert_eq!(
            reinjector.delegated_status().live_mtu,
            1500,
            "the later retry recovers the delegated outlet at the new desired MTU"
        );
        assert!(
            !reinjector.delegated_status().degraded,
            "delegated success clears the degraded edge"
        );
        for window_start in 1..=16 {
            let window_end = window_start + 7;
            let attempts = retry_ticks
                .iter()
                .filter(|&&tick| window_start <= tick && tick <= window_end)
                .count();
            assert!(
                attempts <= 3,
                "sliding window {window_start}..={window_end} issued {attempts} retries"
            );
        }
    }

    /// #6097 fail-on-revert (item 2, WIRING — primary deliverable): drive the
    /// ACTUAL `apply_snapshot` CALL SITE and assert it reprograms a PRESERVED
    /// reinjector on a day-2 MTU delta. `reconcile_preserved_slow_path_mtu` is
    /// unit-tested above, but reverting `apply_snapshot`'s CALL of it back to the
    /// old warn-only block turned no test red — this binds that call. A
    /// succeeding programmer is injected through the `apply_snapshot` seam so the
    /// reprogram is deterministic without a privileged `SIOCSIFMTU`. The hard
    /// gate is `mtu()`, which only `reconcile_mtu` writes (the worker never
    /// touches it) — so it goes red iff the seam call is removed/neutralized,
    /// independent of the worker thread.
    #[test]
    fn apply_snapshot_wires_day2_preserved_mtu_reconcile() {
        let mut coord = Coordinator::new();
        // Oversize name so the preserved reinjector's worker cannot program the
        // real device and race the assertions; its live_mtu stays at the 1500
        // default until reconcile moves it.
        let preserved = Arc::new(SlowPathReinjector::new_without_worker(1500));
        assert_eq!(preserved.mtu(), 1500, "preserved reinjector starts at 1500");

        // A snapshot whose largest interface MTU is 9000 -> slow_path_mtu() == 9000.
        // #9506 F4: the D11/D14 join below needs the same complete canonical
        // main-table route authority the cc022836f coordinator::tests fixtures
        // install: explicit inet.0/inet6.0 domain-0/table-254 identities, a
        // usable FIB route + neighbor for 10.0.0.1, and a source tuple inside
        // the tunnel's ingress proof (10.0.0.1/32). Without the identities the
        // published forwarding reports an incomplete identity map and
        // RuntimeView::new_with_ipsec_authority marks the inventory
        // unavailable, so the join denies with d22_inventory_unavailable /
        // reason 52 before any join or MTU assertion runs.
        // The D22 half also needs the local-selector projection, a matching
        // forwarding route, and a permit zone policy.
        let tunnel_rows = vec![IpsecTunnelRowSnapshot {
            stn: "st0".to_string(),
            if_id: 9,
            logical_ifindex: 10,
        }];
        let snapshot = ConfigSnapshot {
            generation: 7,
            fib_generation: 3,
            ipsec_tunnel_snapshot_generation: 42,
            ipsec_tunnel_rows: tunnel_rows,
            zones: vec![crate::protocol::snapshot::ZoneSnapshot {
                name: "zone1".to_string(),
                id: 1,
                ..Default::default()
            }],
            route_table_identities: ["inet.0", "inet6.0"]
                .into_iter()
                .map(
                    |name| crate::protocol::snapshot::RouteTableIdentitySnapshot {
                    name: name.into(),
                    domain: 0,
                    table: 254,
                    },
                )
                .collect(),
            neighbors: vec![crate::protocol::snapshot::NeighborSnapshot {
                interface: "st0.0".into(),
                ifindex: 10,
                family: "inet".into(),
                ip: "192.0.2.2".into(),
                mac: "02:00:00:00:00:20".into(),
                state: "reachable".into(),
                ..Default::default()
            }],
            routes: vec![crate::protocol::RouteSnapshot {
                table: "inet.0".into(),
                family: "inet".into(),
                destination: "10.0.0.0/24".into(),
                next_hops: vec!["192.0.2.2@st0.0".into()],
                ..Default::default()
            }],
            pmech_inventory: Some(crate::protocol::snapshot::IpsecPMechInventorySnapshot {
                policy_identity: "01".repeat(32),
                generation: 7,
                fib_generation: 3,
                complete: true,
                main_routes: vec![
                    crate::protocol::snapshot::IpsecMainRouteSnapshot {
                        domain: 0,
                        table: 254,
                        disposition: 1, // RTN_UNICAST
                        family: "inet".into(),
                        destination: "10.0.0.1/32".into(),
                        next_hops: vec![
                            crate::protocol::snapshot::IpsecMainRouteNextHopSnapshot {
                                ifindex: 10,
                                weight: 1,
                            },
                        ],
                        ..Default::default()
                    },
                    crate::protocol::snapshot::IpsecMainRouteSnapshot {
                        domain: 0,
                        table: 254,
                        disposition: 1, // RTN_UNICAST
                        family: "inet".into(),
                        destination: "192.0.2.0/24".into(),
                        next_hops: vec![
                            crate::protocol::snapshot::IpsecMainRouteNextHopSnapshot {
                                ifindex: 20,
                                weight: 1,
                            },
                        ],
                        ..Default::default()
                    },
                ],
                tunnel_rows: vec![crate::protocol::snapshot::IpsecPMechTunnelRowSnapshot {
                    stn: "st0".into(),
                    if_id: 9,
                    logical_ifindex: 10,
                    explicit_selectors: vec![
                        crate::protocol::snapshot::IpsecTrafficSelectorSnapshot {
                        name: "selector".into(),
                        local_ts: "192.0.2.0/24".into(),
                        remote_ts: "10.0.0.1/32".into(),
                        source: "named".into(),
                        },
                    ],
                    effective_prefixes: vec!["10.0.0.1/32".into()],
                    ingress_prefixes: vec!["10.0.0.1/32".into()],
                    destination_prefixes: vec!["192.0.2.0/24".into()],
                    inventory_generation: 7,
                    fib_generation: 3,
                    source_kind: "xfrmi".into(),
                    selector_provenance: "named".into(),
                    inventory_complete: true,
                    inventory_valid: true,
                    inventory_reason: String::new(),
                }],
            }),
            interfaces: vec![InterfaceSnapshot {
                name: "st0.0".to_string(),
                linux_name: "st0".to_string(),
                ifindex: 10,
                zone: "zone1".to_string(),
                mtu: 9000,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(snapshot.route_table_identities.len(), 2);
        assert!(
            snapshot
                .route_table_identities
                .iter()
                .all(|identity| identity.domain == 0 && identity.table == 254),
            "F4 fixture publishes canonical inet.0/inet6.0 domain-0/table-254 identities"
        );
        assert_eq!(
            snapshot.slow_path_mtu(),
            9000,
            "snapshot desires a 9000 slow-path MTU"
        );

        // apply_snapshot only threads these FDs through to the bring-up phase; a
        // dummy fd (-1) never names a real map and Drop's close(-1) is a harmless
        // EBADF no-op.
        let mut forwarding = ForwardingState::default();
        forwarding.ifindex_to_zone_id.insert(10, 1);
        forwarding.ifindex_to_zone_id.insert(20, 2);
        forwarding.ifindex_unambiguous_zone_id.insert(20, 2);
        forwarding.zone_id_to_name.insert(1, "vpn".into());
        forwarding.zone_id_to_name.insert(2, "lan".into());
        let mut zones = rustc_hash::FxHashMap::default();
        zones.insert("vpn".to_string(), 1);
        zones.insert("lan".to_string(), 2);
        forwarding.policy = crate::policy::parse_policy_state("permit", &[], &zones);
        let identity = crate::afxdp::types::RouteIdentity {
            domain: 0,
            table: 254,
        };
        forwarding
            .route_table_identities
            .insert("inet.0".into(), identity);
        forwarding
            .route_table_identities
            .insert("inet6.0".into(), identity);
        forwarding.route_table_identity_map_complete = true;
        forwarding.routes_v4.insert(
            "inet.0".into(),
            vec![
                crate::afxdp::types::RouteEntryV4::single(
                    crate::prefix::PrefixV4::from_net(
                        "10.0.0.0/24".parse().expect("canonical route prefix"),
                    ),
                    20,
                    0,
                    Some("192.0.2.2".parse().expect("canonical route next hop")),
                    false,
                    String::new(),
                    1,
                ),
                crate::afxdp::types::RouteEntryV4::single(
                    crate::prefix::PrefixV4::from_net(
                        "192.0.2.0/24".parse().expect("local LAN route prefix"),
                    ),
                    20,
                    0,
                    Some("192.0.2.2".parse().expect("local LAN next hop")),
                    false,
                    String::new(),
                    1,
                ),
            ],
        );
        forwarding.neighbors.insert(
            (20, "192.0.2.2".parse().expect("canonical route neighbor")),
            crate::afxdp::types::NeighborEntry {
                mac: [2, 0, 0, 0, 0, 20],
            },
        );
        let fds = ReconcileSnapshotFds {
            map_fd: OwnedFd { fd: -1 },
            heartbeat_map_fd: OwnedFd { fd: -1 },
            session_map_fd: OwnedFd { fd: -1 },
            conntrack_v4_fd: None,
            conntrack_v6_fd: None,
            ctrl_gen_fd: None,
            forwarding,
        };

        let out = apply_snapshot(
            &mut coord,
            &snapshot,
            Some(preserved.clone()),
            &[],
            true,
            fds,
            // Injected succeeding SIOCSIFMTU seam (a real ioctl is privilege-gated
            // and non-deterministic under `cargo test`).
            |_name, _mtu| Ok(()),
        );
        assert!(out.is_some(), "apply_snapshot returns the secured fds");

        let view = coord.ha.runtime.load_full();
        let main_identity = crate::afxdp::types::RouteIdentity {
            domain: 0,
            table: 254,
        };
        assert!(view.forwarding().route_table_identity_map_complete);
        assert_eq!(
            view.forwarding().route_table_identities.get("inet.0"),
            Some(&main_identity)
        );
        assert_eq!(
            view.forwarding().route_table_identities.get("inet6.0"),
            Some(&main_identity)
        );
        let main_route = crate::afxdp::forwarding::lookup_forwarding_resolution(
            view.forwarding().as_ref(),
            "10.0.0.1".parse().expect("IPv4 main-table destination"),
        );
        assert_eq!(main_route.selected_route, Some(main_identity));
        assert_eq!(
            main_route.resolution.disposition,
            crate::afxdp::ForwardingDisposition::ForwardCandidate,
            "F4 fixture route resolves through a usable next hop and neighbor"
        );
        assert!(view.pmech_inventory().complete());
        assert!(view.pmech_inventory().has_main_table_routes());
        assert!(
            view.pmech_inventory()
                .exact_tunnel("st0", 9, 10)
                .expect("published P-MECH row")
                .allows_source(std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1))),
            "packet source tuple is inside the published ingress proof"
        );
        assert_eq!(view.ipsec_snapshot_generation(), 42);
        assert_eq!(
            view.ipsec_tunnel_rows()
                .exact("st0")
                .map(|row| (row.if_id, row.logical_ifindex)),
            Some((9, 10))
        );
        let packet = {
            let mut packet = [0; 20];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&20u16.to_be_bytes());
            packet[8] = 64;
            packet[9] = 6;
            packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
            packet[16..20].copy_from_slice(&[192, 0, 2, 1]);
            packet
        };
        let decision = crate::afxdp::ipsec_inner::adjudicate_ipsec_inner(
            &view,
            crate::afxdp::ipsec_inner::IpsecInnerInput {
                slab_id: 0,
                inner_packet: &packet,
                stn: "st0",
                inner_family: libc::AF_INET as u8,
                inner_eth_proto: 0x0800,
                protocol: 6,
                rel_l4_offset: 20,
                payload_offset: 20,
                logical_ifindex: 10,
                rx_queue_index: 0,
                advisory: crate::afxdp::ipsec_inner::IpsecInnerAdvisory {
                    snapshot_generation: 42,
                    config_generation: 7,
                    fib_generation: 3,
                    zone_id: 1,
                    if_id: 9,
                    pmech_inventory_generation: 7,
                    pmech_inventory_fib_generation: 3,
                    pmech_policy_identity: [1; 32],
                    expected_routing_domain: 0,
                    expected_fib_table: 254,
                },
                descriptor: None,
            },
        );
        assert!(
            decision.is_would_permit(),
            "apply_snapshot publication must complete the D11/D14 join: {decision:?}"
        );
        assert_eq!(
            decision.reason(),
            None,
            "D11/D14 join must not fail with reason 52"
        );

        let sp = coord
            .slow_path
            .as_ref()
            .expect("apply_snapshot preserved the reinjector");
        assert_eq!(
            sp.mtu(),
            9000,
            "apply_snapshot must reprogram the preserved live TUN to 9000 on the \
             MTU delta (warn-only revert leaves it at 1500)"
        );
        assert_eq!(
            sp.status().live_mtu,
            9000,
            "enqueue-admission live_mtu converged"
        );
        assert_eq!(
            coord.last_slow_path_status.live_mtu, 9000,
            "the published status snapshot reflects the reconciled MTU"
        );
        assert_eq!(
            coord.last_slow_path_delegated_status.live_mtu, 9000,
            "coordinator publishes the delegated outlet status alongside trusted"
        );
        assert_eq!(
            coord.slow_path_delegated_status().live_mtu,
            9000,
            "operator consumer reads the delegated outlet status"
        );
        assert_eq!(
            coord.last_slow_path_mtu_reconciled, 9000,
            "the dedup field records the reconcile attempt"
        );
    }

    #[test]
    fn recreated_slow_path_tun_resets_mtu_reconcile_marker_20307() {
        let mut coord = Coordinator::new();
        let slow1 = Arc::new(SlowPathReinjector::new_without_worker(1500));
        coord.slow_path = Some(slow1);
        // First reconcile raises 1500 -> 9000 and records last_slow_path_mtu_reconciled = 9000.
        let mut calls = 0usize;
        let programmed = reconcile_preserved_slow_path_mtu(
            coord.slow_path.as_ref().unwrap(),
            9000,
            &mut coord.last_slow_path_mtu_reconciled,
            |_dev, _mtu| {
                calls += 1;
                Ok(())
            },
        );
        assert!(programmed);
        assert_eq!(calls, 2);
        assert_eq!(coord.last_slow_path_mtu_reconciled, 9000);

        // Retiring the slow-path TUN (preserve_slow_path = false) must clear the
        // per-TUN dedup marker so a fresh 1500 TUN accepts a later desired 9000.
        coord.stop_inner(false);
        assert_eq!(coord.last_slow_path_mtu_reconciled, 0);

        let slow2 = Arc::new(SlowPathReinjector::new_without_worker(1500));
        coord.slow_path = Some(slow2);
        let mut calls2 = 0usize;
        let programmed2 = reconcile_preserved_slow_path_mtu(
            coord.slow_path.as_ref().unwrap(),
            9000,
            &mut coord.last_slow_path_mtu_reconciled,
            |_dev, _mtu| {
                calls2 += 1;
                Ok(())
            },
        );
        assert!(
            programmed2,
            "recreated 1500 TUN must program desired 9000 instead of skipping on stale marker (#20307)"
        );
        assert_eq!(calls2, 2);
        assert_eq!(coord.slow_path.as_ref().unwrap().status().live_mtu, 9000);

        // Stable repeated reconcile at 9000 remains deduplicated (zero extra calls).
        let programmed3 = reconcile_preserved_slow_path_mtu(
            coord.slow_path.as_ref().unwrap(),
            9000,
            &mut coord.last_slow_path_mtu_reconciled,
            |_dev, _mtu| {
                calls2 += 1;
                Ok(())
            },
        );
        assert!(!programmed3);
        assert_eq!(calls2, 2);
    }
}

#[cfg(test)]
mod manager_keys_reconcile_19233_tests {
    use super::*;
    use crate::afxdp::forwarding::lookup_neighbor_entry;
    use crate::protocol::snapshot::{
        ConfigSnapshot, InterfaceAddressSnapshot, InterfaceSnapshot, NeighborSnapshot, ZoneSnapshot,
    };
    use crate::slowpath::SlowPathReinjector;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    const IFINDEX: i32 = 42;
    const MAC_A: [u8; 6] = [0x02, 0x00, 0x00, 0x19, 0x23, 0x0a];
    const MAC_B: [u8; 6] = [0x02, 0x00, 0x00, 0x19, 0x23, 0x0b];
    const MAC_C: [u8; 6] = [0x02, 0x00, 0x00, 0x19, 0x23, 0x0c];
    const MAC_D: [u8; 6] = [0x02, 0x00, 0x00, 0x19, 0x23, 0x0d];
    const MAC_P: [u8; 6] = [0x02, 0x00, 0x00, 0x19, 0x23, 0x0e];
    const MAC_P2: [u8; 6] = [0x02, 0x00, 0x00, 0x19, 0x23, 0x0f];
    const MAC_SPOOF: [u8; 6] = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];

    fn mac_str(mac: [u8; 6]) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        )
    }

    fn make_neighbor_snapshot(
        ifindex: i32,
        ip: IpAddr,
        mac: [u8; 6],
        state: &str,
    ) -> NeighborSnapshot {
        NeighborSnapshot {
            interface: "ge-0-0-0".to_string(),
            ifindex,
            family: match ip {
                IpAddr::V4(_) => "inet".to_string(),
                IpAddr::V6(_) => "inet6".to_string(),
            },
            ip: ip.to_string(),
            mac: mac_str(mac),
            state: state.to_string(),
            router: false,
            link_local: false,
        }
    }

    fn make_snapshot(generation: u64, neighbors: Vec<NeighborSnapshot>) -> ConfigSnapshot {
        ConfigSnapshot {
            generation,
            fib_generation: generation as u32,
            zones: vec![ZoneSnapshot {
                name: "trust".to_string(),
                id: 1,
                ..Default::default()
            }],
            interfaces: vec![InterfaceSnapshot {
                name: "ge-0-0-0".to_string(),
                zone: "trust".to_string(),
                linux_name: "ge-0-0-0".to_string(),
                ifindex: IFINDEX,
                parent_ifindex: IFINDEX,
                vlan_id: 0,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:42".to_string(),
                addresses: vec![
                    InterfaceAddressSnapshot {
                        family: "inet".to_string(),
                        address: "192.0.2.1/24".to_string(),
                        scope: 0,
                        primary: true,
                    },
                    InterfaceAddressSnapshot {
                        family: "inet6".to_string(),
                        address: "2001:db8:192::1/64".to_string(),
                        scope: 0,
                        primary: true,
                    },
                ],
                ..Default::default()
            }],
            neighbors,
            ..Default::default()
        }
    }

    fn run_full_reconcile_apply(coord: &mut Coordinator, snapshot: &ConfigSnapshot) {
        let mut policy_state = coord
            .prepare_snapshot_policy_state(snapshot)
            .expect("prepare policy state");
        let forwarding = build_reconcile_forwarding(coord, snapshot, &mut policy_state)
            .expect("build reconcile forwarding");
        policy_state.commit();
        let snapshot_was_installed = coord.validation.snapshot_installed;
        coord.stop_inner(false);
        let fds = ReconcileSnapshotFds {
            map_fd: OwnedFd { fd: -1 },
            heartbeat_map_fd: OwnedFd { fd: -1 },
            session_map_fd: OwnedFd { fd: -1 },
            conntrack_v4_fd: None,
            conntrack_v6_fd: None,
            ctrl_gen_fd: None,
            forwarding,
        };
        let out = apply_snapshot(
            coord,
            snapshot,
            Some(Arc::new(SlowPathReinjector::new_without_worker(1500))),
            &[],
            snapshot_was_installed,
            fds,
            |_name, _mtu| Ok(()),
        );
        assert!(out.is_some(), "apply_snapshot must succeed");
    }

    fn current_manager_keys(coord: &Coordinator) -> FastSet<(i32, IpAddr)> {
        crate::sync_util::lock_tolerant(&coord.neighbors.manager_keys).clone()
    }

    /// #19233 core regression: full reconcile (`stop_inner(false)` +
    /// `apply_snapshot`) with neighbors `{A, B}` followed by the first
    /// `apply_manager_neighbors_with_permanent(true, 1, &[A], &[])` must
    /// withdraw `B` from `forwarding.neighbors`, the published runtime view,
    /// and `lookup_neighbor_entry`, while keeping `A` (and non-manager dynamic
    /// neighbor `D`) live — matching the paired same-plan `snapshot_refresh`
    /// control.
    #[test]
    fn full_reconcile_populates_manager_keys_so_first_replace_withdraws_neighbor_19233() {
        let ip_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let ip_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
        let ip_d = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30));
        let ip_failed = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 40));
        let key_a = (IFINDEX, ip_a);
        let key_b = (IFINDEX, ip_b);
        let key_d = (IFINDEX, ip_d);
        let key_failed = (IFINDEX, ip_failed);

        let snapshot = make_snapshot(
            1,
            vec![
                make_neighbor_snapshot(IFINDEX, ip_a, MAC_A, "reachable"),
                make_neighbor_snapshot(IFINDEX, ip_b, MAC_B, "stale"),
                make_neighbor_snapshot(IFINDEX, ip_failed, MAC_C, "failed"),
            ],
        );

        let mut full_coord = Coordinator::new();
        run_full_reconcile_apply(&mut full_coord, &snapshot);

        let mut refresh_coord = Coordinator::new();
        refresh_coord
            .refresh_runtime_snapshot(&snapshot)
            .expect("same-plan refresh control must succeed");

        for (label, coord) in [
            ("full_reconcile", &mut full_coord),
            ("same_plan_refresh", &mut refresh_coord),
        ] {
            let keys = current_manager_keys(coord);
            assert!(
                keys.contains(&key_a) && keys.contains(&key_b),
                "{label}: manager_keys must contain installed snapshot neighbors A and B"
            );
            assert!(
                !keys.contains(&key_failed),
                "{label}: unusable failed neighbor must not enter manager_keys"
            );

            // Non-manager dynamic neighbor learned outside snapshot.neighbors.
            coord
                .neighbors
                .dynamic
                .insert_if_changed(key_d, NeighborEntry { mac: MAC_D });

            let epoch_b_before = coord.neighbors.dynamic.mac_change_epoch_for(&key_b);
            let neigh_gen_before = coord.validation.neighbor_generation;

            let applied = coord.apply_manager_neighbors_with_permanent(
                true,
                1,
                &[(IFINDEX, ip_a, NeighborEntry { mac: MAC_A })],
                &[],
            );
            assert!(applied, "{label}: first replace generation 1 must apply");

            assert!(
                !coord.forwarding.neighbors.contains_key(&key_b),
                "{label}: withdrawn neighbor B must be absent from forwarding.neighbors"
            );
            assert_eq!(
                lookup_neighbor_entry(
                    &coord.forwarding,
                    Some(&coord.neighbors.dynamic),
                    IFINDEX,
                    ip_b,
                ),
                None,
                "{label}: lookup_neighbor_entry(B) must return None on coord.forwarding"
            );
            let published = coord.ha.runtime.load_full();
            assert!(
                !published.forwarding().neighbors.contains_key(&key_b),
                "{label}: withdrawn neighbor B must be absent from published forwarding"
            );
            assert_eq!(
                lookup_neighbor_entry(
                    published.forwarding().as_ref(),
                    Some(&coord.neighbors.dynamic),
                    IFINDEX,
                    ip_b,
                ),
                None,
                "{label}: lookup_neighbor_entry(B) must return None on published forwarding"
            );

            assert_eq!(
                coord.forwarding.neighbors.get(&key_a).map(|e| e.mac),
                Some(MAC_A),
                "{label}: retained neighbor A must stay in forwarding.neighbors"
            );
            assert_eq!(
                lookup_neighbor_entry(
                    published.forwarding().as_ref(),
                    Some(&coord.neighbors.dynamic),
                    IFINDEX,
                    ip_a,
                )
                .map(|e| e.mac),
                Some(MAC_A),
                "{label}: retained neighbor A must remain resolvable"
            );
            assert_eq!(
                lookup_neighbor_entry(
                    published.forwarding().as_ref(),
                    Some(&coord.neighbors.dynamic),
                    IFINDEX,
                    ip_d,
                )
                .map(|e| e.mac),
                Some(MAC_D),
                "{label}: non-manager dynamic neighbor D must not be clobbered by replace"
            );
            assert_eq!(
                current_manager_keys(coord),
                FastSet::from_iter([key_a]),
                "{label}: manager_keys must track only the post-replace set"
            );
            assert!(
                coord.validation.neighbor_generation > neigh_gen_before,
                "{label}: withdrawing B must advance validation.neighbor_generation"
            );
            assert_ne!(
                coord.neighbors.dynamic.mac_change_epoch_for(&key_b),
                epoch_b_before,
                "{label}: withdrawing B must bump B's shard epoch"
            );
        }
    }

    /// #19233 edge case: IPv4 + IPv6 snapshot neighbors both populate
    /// `manager_keys` (while connected IPv4 directed broadcasts are excluded
    /// per #11033) and the first replace withdraws omitted IPv4 and IPv6
    /// neighbors symmetrically.
    #[test]
    fn full_reconcile_manager_keys_ipv4_and_ipv6_withdraw_parity_19233() {
        let v4_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
        let v4_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 22));
        let v4_bcast = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 255));
        let v6_a = IpAddr::V6("2001:db8:192::11".parse::<Ipv6Addr>().unwrap());
        let v6_b = IpAddr::V6("2001:db8:192::22".parse::<Ipv6Addr>().unwrap());

        let snapshot = make_snapshot(
            1,
            vec![
                make_neighbor_snapshot(IFINDEX, v4_a, MAC_A, "reachable"),
                make_neighbor_snapshot(IFINDEX, v4_b, MAC_B, "reachable"),
                make_neighbor_snapshot(IFINDEX, v4_bcast, MAC_C, "reachable"),
                make_neighbor_snapshot(IFINDEX, v6_a, MAC_C, "reachable"),
                make_neighbor_snapshot(IFINDEX, v6_b, MAC_D, "stale"),
            ],
        );

        let mut coord = Coordinator::new();
        run_full_reconcile_apply(&mut coord, &snapshot);

        let keys = current_manager_keys(&coord);
        assert_eq!(
            keys,
            FastSet::from_iter([
                (IFINDEX, v4_a),
                (IFINDEX, v4_b),
                (IFINDEX, v6_a),
                (IFINDEX, v6_b),
            ]),
            "manager_keys must match installed IPv4+IPv6 static rows and exclude directed broadcast"
        );
        assert!(
            !coord
                .forwarding
                .neighbors
                .contains_key(&(IFINDEX, v4_bcast))
        );

        assert!(coord.apply_manager_neighbors_with_permanent(
            true,
            1,
            &[
                (IFINDEX, v4_a, NeighborEntry { mac: MAC_A }),
                (IFINDEX, v6_a, NeighborEntry { mac: MAC_C }),
            ],
            &[],
        ));

        let published = coord.ha.runtime.load_full();
        for withdrawn in [v4_b, v6_b] {
            assert!(
                !coord
                    .forwarding
                    .neighbors
                    .contains_key(&(IFINDEX, withdrawn)),
                "withdrawn {withdrawn} must be absent from forwarding.neighbors"
            );
            assert_eq!(
                lookup_neighbor_entry(
                    published.forwarding().as_ref(),
                    Some(&coord.neighbors.dynamic),
                    IFINDEX,
                    withdrawn,
                ),
                None,
                "withdrawn {withdrawn} must resolve to None"
            );
        }
        assert_eq!(
            lookup_neighbor_entry(
                published.forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                v4_a,
            )
            .map(|e| e.mac),
            Some(MAC_A)
        );
        assert_eq!(
            lookup_neighbor_entry(
                published.forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                v6_a,
            )
            .map(|e| e.mac),
            Some(MAC_C)
        );
    }

    /// #19233 edge case: permanent snapshot neighbors vs normal manager
    /// neighbors vs non-manager dynamic entries after full reconcile.
    #[test]
    fn full_reconcile_manager_keys_permanent_vs_dynamic_and_non_manager_19233() {
        let ip_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 12));
        let ip_p = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 23));
        let ip_d = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 34));
        let key_a = (IFINDEX, ip_a);
        let key_p = (IFINDEX, ip_p);
        let key_d = (IFINDEX, ip_d);

        let snapshot = make_snapshot(
            1,
            vec![
                make_neighbor_snapshot(IFINDEX, ip_a, MAC_A, "reachable"),
                make_neighbor_snapshot(IFINDEX, ip_p, MAC_P, "permanent"),
            ],
        );

        let mut coord = Coordinator::new();
        run_full_reconcile_apply(&mut coord, &snapshot);
        assert_eq!(
            current_manager_keys(&coord),
            FastSet::from_iter([key_a, key_p])
        );

        // Non-manager dynamic neighbor (not in snapshot.neighbors).
        coord
            .neighbors
            .dynamic
            .insert_if_changed(key_d, NeighborEntry { mac: MAC_D });

        // Replace 1: permanent key P updates its MAC (bypasses #13951 fence);
        // unconfirmed spoof MAC change on A is fenced back to MAC_A; non-manager
        // D is untouched.
        assert!(coord.apply_manager_neighbors_with_permanent(
            true,
            1,
            &[
                (IFINDEX, ip_a, NeighborEntry { mac: MAC_SPOOF }),
                (IFINDEX, ip_p, NeighborEntry { mac: MAC_P2 }),
            ],
            &[key_p],
        ));
        assert_eq!(
            coord.forwarding.neighbors.get(&key_p).map(|e| e.mac),
            Some(MAC_P2),
            "permanent neighbor MAC update must apply"
        );
        assert_eq!(
            coord.forwarding.neighbors.get(&key_a).map(|e| e.mac),
            Some(MAC_A),
            "unconfirmed non-permanent MAC change must remain fenced"
        );
        assert_eq!(
            coord.neighbors.dynamic.get(&key_d).map(|e| e.mac),
            Some(MAC_D),
            "non-manager dynamic entry must survive replace"
        );

        // Replace 2: operator deletes static/permanent entry P from kernel so
        // replace omits P. Because P is tracked in manager_keys, P is withdrawn
        // cleanly while A and non-manager D stay live.
        assert!(coord.apply_manager_neighbors_with_permanent(
            true,
            2,
            &[(IFINDEX, ip_a, NeighborEntry { mac: MAC_A })],
            &[],
        ));
        assert!(!coord.forwarding.neighbors.contains_key(&key_p));
        assert_eq!(
            lookup_neighbor_entry(
                coord.ha.runtime.load_full().forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                ip_p,
            ),
            None
        );
        assert_eq!(
            lookup_neighbor_entry(
                coord.ha.runtime.load_full().forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                ip_a,
            )
            .map(|e| e.mac),
            Some(MAC_A)
        );
        assert_eq!(
            lookup_neighbor_entry(
                coord.ha.runtime.load_full().forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                ip_d,
            )
            .map(|e| e.mac),
            Some(MAC_D)
        );
    }

    /// #19233 edge case: empty `update_neighbors` replace immediately after
    /// full reconcile withdraws all manager neighbors (IPv4 + IPv6), advances
    /// `validation.neighbor_generation`, and preserves non-manager dynamic rows.
    #[test]
    fn full_reconcile_manager_keys_empty_replace_withdraws_all_manager_neighbors_19233() {
        let ip_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 13));
        let ip_b = IpAddr::V6("2001:db8:192::13".parse::<Ipv6Addr>().unwrap());
        let ip_d = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 35));

        let snapshot = make_snapshot(
            1,
            vec![
                make_neighbor_snapshot(IFINDEX, ip_a, MAC_A, "reachable"),
                make_neighbor_snapshot(IFINDEX, ip_b, MAC_B, "reachable"),
            ],
        );

        let mut coord = Coordinator::new();
        run_full_reconcile_apply(&mut coord, &snapshot);
        coord
            .neighbors
            .dynamic
            .insert_if_changed((IFINDEX, ip_d), NeighborEntry { mac: MAC_D });

        let gen_before = coord.validation.neighbor_generation;
        assert!(coord.apply_manager_neighbors_with_permanent(true, 1, &[], &[]));

        assert!(coord.forwarding.neighbors.is_empty());
        assert!(current_manager_keys(&coord).is_empty());
        assert_eq!(coord.validation.neighbor_generation, gen_before + 1);
        let published = coord.ha.runtime.load_full();
        assert!(published.forwarding().neighbors.is_empty());
        assert_eq!(
            lookup_neighbor_entry(
                published.forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                ip_a,
            ),
            None
        );
        assert_eq!(
            lookup_neighbor_entry(
                published.forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                ip_b,
            ),
            None
        );
        assert_eq!(
            lookup_neighbor_entry(
                published.forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                ip_d,
            )
            .map(|e| e.mac),
            Some(MAC_D),
            "non-manager dynamic neighbor must survive empty manager replace"
        );
    }

    /// #19233 edge case: consecutive full reconciles (with and without
    /// intervening `stop_inner`) and `stop_for_link_cycle` preserve exact
    /// `manager_keys` parity with `forwarding.neighbors`.
    #[test]
    fn full_reconcile_manager_keys_consecutive_reconciles_and_link_cycle_preserve_19233() {
        let ip_a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 14));
        let ip_b = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 24));
        let ip_c = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 34));
        let key_a = (IFINDEX, ip_a);
        let key_b = (IFINDEX, ip_b);
        let key_c = (IFINDEX, ip_c);

        let snap1 = make_snapshot(
            1,
            vec![
                make_neighbor_snapshot(IFINDEX, ip_a, MAC_A, "reachable"),
                make_neighbor_snapshot(IFINDEX, ip_b, MAC_B, "reachable"),
            ],
        );
        let snap2 = make_snapshot(
            2,
            vec![
                make_neighbor_snapshot(IFINDEX, ip_b, MAC_B, "reachable"),
                make_neighbor_snapshot(IFINDEX, ip_c, MAC_C, "reachable"),
            ],
        );
        let snap3 = make_snapshot(
            3,
            vec![make_neighbor_snapshot(IFINDEX, ip_a, MAC_A, "reachable")],
        );

        let mut coord = Coordinator::new();
        run_full_reconcile_apply(&mut coord, &snap1);
        assert_eq!(
            current_manager_keys(&coord),
            FastSet::from_iter([key_a, key_b])
        );

        // Link-cycle stop preserves forwarding.neighbors AND manager_keys so a
        // replace arriving before rebind still withdraws B cleanly.
        coord.stop_for_link_cycle();
        assert_eq!(
            current_manager_keys(&coord),
            FastSet::from_iter([key_a, key_b])
        );
        assert!(coord.apply_manager_neighbors_with_permanent(
            true,
            1,
            &[(IFINDEX, ip_a, NeighborEntry { mac: MAC_A })],
            &[],
        ));
        assert!(!coord.forwarding.neighbors.contains_key(&key_b));
        assert_eq!(
            lookup_neighbor_entry(
                coord.ha.runtime.load_full().forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                ip_b,
            ),
            None
        );

        // Consecutive full reconcile #2 installs {B, C} and replaces manager_keys.
        run_full_reconcile_apply(&mut coord, &snap2);
        assert_eq!(
            current_manager_keys(&coord),
            FastSet::from_iter([key_b, key_c])
        );
        assert!(coord.apply_manager_neighbors_with_permanent(
            true,
            2,
            &[(IFINDEX, ip_c, NeighborEntry { mac: MAC_C })],
            &[],
        ));
        assert!(!coord.forwarding.neighbors.contains_key(&key_b));
        assert_eq!(
            lookup_neighbor_entry(
                coord.ha.runtime.load_full().forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                ip_b,
            ),
            None
        );
        assert_eq!(
            coord.forwarding.neighbors.get(&key_c).map(|e| e.mac),
            Some(MAC_C)
        );

        // Consecutive direct apply_snapshot without stop_inner replaces
        // manager_keys (no stale C retained) and empty replace withdraws A.
        let mut policy_state = coord
            .prepare_snapshot_policy_state(&snap3)
            .expect("prepare policy state");
        let forwarding = build_reconcile_forwarding(&mut coord, &snap3, &mut policy_state)
            .expect("build snap3 forwarding");
        policy_state.commit();
        let fds = ReconcileSnapshotFds {
            map_fd: OwnedFd { fd: -1 },
            heartbeat_map_fd: OwnedFd { fd: -1 },
            session_map_fd: OwnedFd { fd: -1 },
            conntrack_v4_fd: None,
            conntrack_v6_fd: None,
            ctrl_gen_fd: None,
            forwarding,
        };
        assert!(
            apply_snapshot(
                &mut coord,
                &snap3,
                Some(Arc::new(SlowPathReinjector::new_without_worker(1500))),
                &[],
                true,
                fds,
                |_name, _mtu| Ok(()),
            )
            .is_some()
        );
        assert_eq!(current_manager_keys(&coord), FastSet::from_iter([key_a]));
        assert!(coord.apply_manager_neighbors_with_permanent(true, 3, &[], &[]));
        assert!(coord.forwarding.neighbors.is_empty());
        assert_eq!(
            lookup_neighbor_entry(
                coord.ha.runtime.load_full().forwarding().as_ref(),
                Some(&coord.neighbors.dynamic),
                IFINDEX,
                ip_a,
            ),
            None
        );
    }
}
