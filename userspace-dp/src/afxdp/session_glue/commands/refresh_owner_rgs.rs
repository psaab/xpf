use super::super::*;
use smallvec::SmallVec;

/// Maximum slab slots scanned per worker-loop pass during an HA
/// `RefreshOwnerRGS` sweep (#19027). Bounds traversal on sparse slabs even
/// when `slot_high_watermark` is large.
pub(in crate::afxdp) const REFRESH_OWNER_RGS_SCAN_BUDGET: usize = 256;

/// Maximum eligible HA-managed rows re-resolved and published per worker-loop
/// pass (#19027). Each active row performs a cache-free FIB lookup plus up to
/// 2–4 BPF steering-map syscalls; decoupling active work (32 rows => ~64–128
/// syscalls) from sparse slot scanning (256 slots) keeps every worker tick well
/// below 25G/100G RX-ring fill time while sparse slabs still advance briskly.
pub(in crate::afxdp) const REFRESH_OWNER_RGS_WORK_BUDGET: usize = 32;

/// One HA-managed session's refreshed publish plan: the re-resolved decision,
/// the re-stamped metadata, the origin, and the freshly recomputed
/// `allow_replace_local` that `publish_worker_session_map_entry` needs to
/// decide between the userspace REDIRECT fast path and a kernel-local
/// `PASS_TO_KERNEL` entry.
pub(in crate::afxdp::session_glue) type RefreshOwnerRgsItem =
    (SessionKey, SessionDecision, SessionMetadata, SessionOrigin, bool);

/// Per-slice outcome returned by [`RefreshOwnerRgsSweep::step`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct RefreshOwnerRgsStepOutcome {
    /// Slab slots examined during this slice (`<= scan_budget`).
    #[cfg(test)]
    pub scanned_slots: usize,
    /// Eligible HA-managed rows evaluated during this slice (`<= work_budget`).
    #[cfg(test)]
    pub refreshed_rows: usize,
    /// #9752: whether any evaluated row resolved to `TableUnavailable` (the
    /// caller arms `flag_install_table_purge`).
    pub observed_terminal: bool,
    /// True if the sweep finished its full pass on this slice (or disarmed
    /// because no armed RG remained forwarding-active).
    #[cfg(test)]
    pub completed: bool,
}

/// Resumable, budgeted wrap-around ring cursor for `WorkerCommand::RefreshOwnerRGS`
/// (#19027).
///
/// Replaces the unbudgeted single-command O(table) `Vec` allocation + full
/// re-resolution + full BPF map publish with bounded per-iteration slab slices
/// (`REFRESH_OWNER_RGS_SCAN_BUDGET` = 256 slots scanned,
/// `REFRESH_OWNER_RGS_WORK_BUDGET` = 32 eligible rows evaluated/published),
/// mutating each forwarding slot in place with zero intermediate `Vec`
/// allocation.
///
/// Coalescing, starvation-freedom & staleness invariants:
/// - **Wrap-around ring cursor**: `cursor` advances strictly forward modulo
///   `cap` while `remaining_slots` counts down from `cap` to `0`. A mid-sweep
///   HA transition refreshes `remaining_slots = cap` WITHOUT rewinding
///   `cursor = 0`: the sweep finishes the remaining tail `cursor..cap` and then
///   wraps through `0..cursor`, guaranteeing every slot in `0..cap` is visited
///   with zero tail starvation.
/// - **`arm()`**: immediately clears demotion markers (`activate_owner_rgs`),
///   merges valid RGs into the inline `SmallVec` `armed_owner_rgs` (zero heap
///   alloc up to 8 RGs), and schedules a fresh full ring lap from the current
///   `cursor`.
/// - **`on_demote()`**: removes demoted RGs from `armed_owner_rgs`; if empty,
///   disarms immediately so superseded activation slices cannot race a
///   demotion's `delete_session_map_redirect_for_session`. If other armed RGs
///   remain (split-RG partial demote), schedules a fresh ring lap from the
///   current `cursor` against the post-demote HA state.
/// - **`step()`**: when `!ha_state.is_empty()`, prunes armed RGs that are no
///   longer forwarding-active (`inactive`, removed from `ha_state`, or
///   watchdog/lease expired), disarming immediately if empty. If the live HA
///   active/forwarding fingerprint changed mid-sweep, refreshes the ring lap
///   without rewinding `cursor`. Mid-sweep `fib_generation`,
///   `config_generation`, or `neighbor_generation` churn does NOT restart the
///   sweep: `#11373`/`#12074`/`#16109` already lazily re-resolve stale rows on
///   packet hit, preventing BGP/FRR failover route churn from livelocking the
///   sweep or pinning `did_work = true` at 100% CPU.
#[derive(Default)]
pub(in crate::afxdp) struct RefreshOwnerRgsSweep {
    cursor: usize,
    pass_cap: usize,
    remaining_slots: usize,
    pass_initialized: bool,
    running: bool,
    start_ha_fingerprint: Option<u64>,
    armed_owner_rgs: SmallVec<[i32; 8]>,
}

impl RefreshOwnerRgsSweep {
    /// Accept a `RefreshOwnerRGS` command: immediately clear demotion state
    /// for valid owner RGs and arm/extend the bounded ring sweep.
    ///
    /// Returns `true` if at least one valid RG (`> 0`) was present.
    pub(in crate::afxdp) fn arm(
        &mut self,
        sessions: &mut SessionTable,
        owner_rgs: &[i32],
    ) -> bool {
        let mut any_valid = false;
        for &rg in owner_rgs {
            if rg > 0 {
                if !self.armed_owner_rgs.contains(&rg) {
                    self.armed_owner_rgs.push(rg);
                }
                any_valid = true;
            }
        }
        if !any_valid {
            return false;
        }
        sessions.activate_owner_rgs(owner_rgs);
        if !self.running {
            self.cursor = 0;
        }
        self.running = true;
        self.pass_initialized = false;
        self.start_ha_fingerprint = None;
        true
    }

    /// Reconcile an in-flight refresh sweep against a `DemoteOwnerRGS` command.
    ///
    /// If all armed RGs were demoted, disarms cleanly so superseded activation
    /// work never runs after the demotion's redirect deletion. If other armed
    /// RGs remain (split-RG), schedules a fresh ring lap from the current
    /// `cursor` so every slot is evaluated against the post-demote HA state
    /// without starving the tail.
    pub(in crate::afxdp) fn on_demote(&mut self, owner_rgs: &[i32]) {
        if !self.running {
            return;
        }
        let mut any_valid = false;
        for &rg in owner_rgs {
            if rg > 0 {
                self.armed_owner_rgs.retain(|armed| *armed != rg);
                any_valid = true;
            }
        }
        if !any_valid {
            return;
        }
        if self.armed_owner_rgs.is_empty() {
            self.reset();
        } else {
            self.pass_initialized = false;
            self.start_ha_fingerprint = None;
        }
    }

    #[inline]
    pub(in crate::afxdp) fn is_running(&self) -> bool {
        self.running
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn cursor_for_test(&self) -> usize {
        self.cursor
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn armed_owner_rgs_for_test(&self) -> Vec<i32> {
        let mut out: Vec<i32> = self.armed_owner_rgs.iter().copied().collect();
        out.sort_unstable();
        out
    }

    fn reset(&mut self) {
        self.cursor = 0;
        self.pass_cap = 0;
        self.remaining_slots = 0;
        self.pass_initialized = false;
        self.running = false;
        self.start_ha_fingerprint = None;
        self.armed_owner_rgs.clear();
    }

    /// Run one bounded slice (at most [`REFRESH_OWNER_RGS_SCAN_BUDGET`] slab
    /// slots scanned and at most [`REFRESH_OWNER_RGS_WORK_BUDGET`] eligible
    /// rows evaluated/published) using the worker's live `forwarding` and
    /// `ha_state` snapshots.
    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
    )]
    pub(in crate::afxdp) fn step(
        &mut self,
        sessions: &mut SessionTable,
        session_map: SteeringMap<'_>,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        dynamic_neighbors: &Arc<ShardedNeighborMap>,
        now_ns: u64,
        now_secs: u64,
    ) -> RefreshOwnerRgsStepOutcome {
        self.step_with_budgets(
            sessions,
            session_map,
            forwarding,
            ha_state,
            dynamic_neighbors,
            now_ns,
            now_secs,
            REFRESH_OWNER_RGS_SCAN_BUDGET,
            REFRESH_OWNER_RGS_WORK_BUDGET,
        )
    }

    /// Parameterized slice runner (production uses `REFRESH_OWNER_RGS_SCAN_BUDGET`
    /// and `REFRESH_OWNER_RGS_WORK_BUDGET`).
    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
    )]
    pub(in crate::afxdp) fn step_with_budgets(
        &mut self,
        sessions: &mut SessionTable,
        session_map: SteeringMap<'_>,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        dynamic_neighbors: &Arc<ShardedNeighborMap>,
        now_ns: u64,
        now_secs: u64,
        scan_budget: usize,
        work_budget: usize,
    ) -> RefreshOwnerRgsStepOutcome {
        if !self.running {
            return RefreshOwnerRgsStepOutcome::default();
        }
        // Prune armed RGs that are no longer forwarding-active in the live HA
        // view (inactive, removed from `ha_state`, or watchdog/lease expired),
        // even before a queued `DemoteOwnerRGS` drains. An empty `ha_state`
        // map (standalone/unit tests without HA seeding) bypasses pruning.
        let before_armed = self.armed_owner_rgs.len();
        if !ha_state.is_empty() {
            self.armed_owner_rgs.retain(|rg| {
                ha_state
                    .get(rg)
                    .is_some_and(|rt| rt.is_forwarding_active(now_secs))
            });
            if self.armed_owner_rgs.is_empty() {
                self.reset();
                return RefreshOwnerRgsStepOutcome {
                    #[cfg(test)]
                    completed: true,
                    ..RefreshOwnerRgsStepOutcome::default()
                };
            }
        }
        let ha_fp = ha_state_fingerprint(ha_state, now_secs);
        let ha_shifted = self.armed_owner_rgs.len() != before_armed
            || self.start_ha_fingerprint.is_some_and(|fp| fp != ha_fp);
        if ha_shifted {
            // Refresh the ring lap without rewinding `cursor` so tail slots
            // are never starved while already-visited slots get re-evaluated
            // on wrap-around.
            self.pass_initialized = false;
        }
        self.start_ha_fingerprint = Some(ha_fp);

        let cap = sessions.slot_walk_bound();
        if cap == 0 {
            self.reset();
            return RefreshOwnerRgsStepOutcome {
                #[cfg(test)]
                completed: true,
                ..RefreshOwnerRgsStepOutcome::default()
            };
        }
        if scan_budget == 0 || work_budget == 0 {
            return RefreshOwnerRgsStepOutcome::default();
        }
        if !self.pass_initialized {
            self.pass_cap = cap;
            if self.cursor >= self.pass_cap {
                self.cursor = 0;
            }
            self.remaining_slots = self.pass_cap;
            self.pass_initialized = true;
        }
        // Pin wrap-around to the lap's starting bound (`pass_cap`) so new flows
        // installed mid-lap past `pass_cap` (already resolved against live HA
        // state) cannot prevent `cursor` from wrapping back to pre-existing
        // slots `0..start_cursor` before `remaining_slots` reaches 0.
        let lap_cap = self.pass_cap.min(cap);
        if lap_cap == 0 {
            self.reset();
            return RefreshOwnerRgsStepOutcome {
                #[cfg(test)]
                completed: true,
                ..RefreshOwnerRgsStepOutcome::default()
            };
        }

        let mut scanned_slots = 0usize;
        let mut refreshed_rows = 0usize;
        let mut outcome = RefreshOwnerRgsStepOutcome::default();
        while scanned_slots < scan_budget
            && refreshed_rows < work_budget
            && self.remaining_slots > 0
        {
            if self.cursor >= lap_cap {
                self.cursor = 0;
            }
            let idx = self.cursor;
            self.cursor += 1;
            if self.cursor >= lap_cap {
                self.cursor = 0;
            }
            self.remaining_slots -= 1;
            scanned_slots += 1;

            let evaluated = {
                let Some((key, decision, metadata, origin)) = sessions.slot_entry_with_origin(idx)
                else {
                    continue;
                };
                evaluate_refresh_owner_rgs_row(
                    forwarding,
                    ha_state,
                    dynamic_neighbors,
                    now_secs,
                    key,
                    decision,
                    metadata,
                    origin,
                )
            };
            if let Some((key, refreshed_decision, refreshed_metadata, origin, allow_replace_local)) =
                evaluated
            {
                if refreshed_decision.resolution.disposition
                    == ForwardingDisposition::TableUnavailable
                {
                    outcome.observed_terminal = true;
                }
                apply_refreshed_owner_rgs_row(
                    sessions,
                    session_map,
                    forwarding,
                    &key,
                    refreshed_decision,
                    &refreshed_metadata,
                    origin,
                    allow_replace_local,
                    now_ns,
                );
                refreshed_rows += 1;
            }
        }
        #[cfg(test)]
        {
            outcome.scanned_slots = scanned_slots;
            outcome.refreshed_rows = refreshed_rows;
        }
        if self.remaining_slots == 0 {
            self.reset();
            #[cfg(test)]
            {
                outcome.completed = true;
            }
        }
        outcome
    }
}

/// Deterministic zero-alloc FNV-1a 64-bit digest of the live HA group active
/// and forwarding-active bits, used to detect mid-sweep HA transitions.
#[inline]
fn ha_state_fingerprint(ha_state: &BTreeMap<i32, HAGroupRuntime>, now_secs: u64) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for (&rg_id, runtime) in ha_state {
        let bits =
            (u8::from(runtime.active) << 1) | u8::from(runtime.is_forwarding_active(now_secs));
        for byte in rg_id.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= u64::from(bits);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Evaluate one worker session row for `RefreshOwnerRGS` without mutating the
/// session table. Returns `None` for non-HA-managed local rows.
///
/// Activation must re-evaluate all HA-managed worker sessions, not just those
/// currently indexed under the activated RG: split-RG reverse companions can
/// remain owned by RG2 while a move of RG1 changes whether they should locally
/// forward or fabric-redirect.
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
fn evaluate_refresh_owner_rgs_row(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
) -> Option<RefreshOwnerRgsItem> {
    // #10507: every peer-synced origin is refresh-eligible even when
    // owner_rg_id is unknown and no fabric-ingress marker is present.
    // This closes the collector omission; the packet-time provenance
    // fence remains the security proof when this command is delayed.
    if !origin.is_peer_synced() && metadata.owner_rg_id <= 0 && !metadata.fabric_ingress {
        return None;
    }
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let resolution_target = resolution_target_for_session(&flow, decision);
    let looked_up_resolution = lookup_forwarding_resolution_for_session_without_cache(
        forwarding,
        dynamic_neighbors,
        &flow,
        decision,
    )
    .resolution;
    // #17047: single consolidated pipeline (lookup supplied
    // above); #15958b/#16524 verdicts unchanged.
    let resolution = super::super::reresolve_stored_session(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        &decision,
        metadata,
        key,
        resolution_target,
        looked_up_resolution,
        super::super::FabricArrival::Command {
            fabric_ingress: metadata.fabric_ingress,
        },
    );
    let refreshed_decision = SessionDecision {
        resolution,
        ..decision
    };
    let mut refreshed_metadata = metadata.clone();
    let refreshed_owner_rg = owner_rg_for_resolution(forwarding, refreshed_decision.resolution);
    if refreshed_owner_rg > 0 {
        refreshed_metadata.owner_rg_id = refreshed_owner_rg;
    }
    // #4805: the publish disposition rides `allow_replace_local`. Compute
    // it from the refreshed owner RG (the RG that the entry being
    // published is stamped with) against the current HA state, exactly as
    // `handle_upsert_synced` computes it for the initial-sync path. A
    // standby-owned entry gets `true` (force live REDIRECT); an
    // owner-active entry gets `false` (kernel-local publish).
    let allow_replace_local =
        synced_entry_allows_local_replace(ha_state, refreshed_metadata.owner_rg_id, now_secs);
    // #19187: once a promoted/replicated local row's RG is forwarding-active
    // here and FIB has converged onto `peer_egress_ifindex`, clear it. Keep
    // `peer_egress_ifindex` intact on still-cluster-synced (`SyncImport`) rows
    // so repeated `SyncLiveness` re-imports preserve `#19173` incarnation carry.
    if !origin.is_cluster_synced_origin()
        && !allow_replace_local
        && refreshed_metadata
            .peer_egress_ifindex
            .is_some_and(|peer| peer.get() == refreshed_decision.resolution.egress_ifindex)
    {
        refreshed_metadata.peer_egress_ifindex = None;
    }
    Some((
        key.clone(),
        refreshed_decision,
        refreshed_metadata,
        origin,
        allow_replace_local,
    ))
}

/// Apply one evaluated `RefreshOwnerRGS` row in place and publish its updated
/// steering-map entry. Preserves `#2120` (re-stamp), `#5152`/`#9752`/`#16109`
/// (non-forwarding HOLD-clock exclusion), `#4805` (`allow_replace_local`), and
/// `#19027` (never resurrect deleted BPF redirects for non-forwarding rows).
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
fn apply_refreshed_owner_rgs_row(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    key: &SessionKey,
    refreshed_decision: SessionDecision,
    refreshed_metadata: &SessionMetadata,
    origin: SessionOrigin,
    allow_replace_local: bool,
    now_ns: u64,
) {
    // #5152 / #9752 / #16109 / #19027:
    // 1) Never call `refresh_for_ha_transition_ref` on a non-forwarding
    //    outcome (`HAInactive | TableUnavailable | DiscardRoute |
    //    ClusterTerminalHAInactive`) — that would zero `first_held_ns` and
    //    defeat the standby leak ceiling for an unactivated RG (#5152/#9752).
    //    Conversely, a previously-terminalized row that NOW resolves to a
    //    forwarding disposition (#16109) passes this gate and overwrites its
    //    stored terminal decision.
    // 2) Do NOT publish live XSK `REDIRECT` steering rows for a non-forwarding
    //    outcome: during a simultaneous split-RG swap (`DemoteOwnerRGS [1]` +
    //    `RefreshOwnerRGS [2]`) or partial demote mid-sweep, `worker_loop`
    //    already deleted the demoted RG's redirect aliases via
    //    `delete_session_map_redirect_for_session` before the sweep stepped, so
    //    publishing here would resurrect stale XSK redirects for the demoted
    //    RG. Standby `LocalDelivery` (#4805) and split-RG `FabricRedirect` are
    //    NOT excluded and continue to publish cleanly.
    if matches!(
        refreshed_decision.resolution.disposition,
        ForwardingDisposition::HAInactive
            | ForwardingDisposition::TableUnavailable
            | ForwardingDisposition::DiscardRoute
            | ForwardingDisposition::ClusterTerminalHAInactive
    ) {
        return;
    }
    if sessions.refresh_for_ha_transition_ref(key, refreshed_decision, refreshed_metadata, now_ns) {
        publish_worker_session_map_entry(
            session_map,
            forwarding,
            key,
            refreshed_decision,
            refreshed_metadata,
            origin,
            // #4805: recompute `allow_replace_local` per session from the
            // CURRENT HA state — do NOT hardcode `false`.
            allow_replace_local,
        );
    }
}

/// Apply `WorkerCommand::RefreshOwnerRGS` to completion using the zero-Vec
/// [`RefreshOwnerRgsSweep`] state machine. Used by direct test callers and
/// benchmarks; `worker_loop` drives [`RefreshOwnerRgsSweep`] one bounded slice
/// per iteration (#19027).
#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(in crate::afxdp::session_glue) fn handle_refresh_owner_rgs(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    owner_rgs: Vec<i32>,
    now_ns: u64,
    now_secs: u64,
) -> bool {
    let mut sweep = RefreshOwnerRgsSweep::default();
    if !sweep.arm(sessions, &owner_rgs) {
        return false;
    }
    let mut observed_terminal = false;
    while sweep.is_running() {
        let step = sweep.step(
            sessions,
            session_map,
            forwarding,
            ha_state,
            dynamic_neighbors,
            now_ns,
            now_secs,
        );
        observed_terminal |= step.observed_terminal;
    }
    observed_terminal
}

/// Re-evaluate every HA-managed worker session and produce its refreshed
/// publish plan (decision + metadata + origin + per-session
/// `allow_replace_local`) without mutating the session table.
///
/// Split out for unit tests (#4805) so the `allow_replace_local` computation is
/// unit-testable without a live BPF session-map fd; shares the exact single
/// per-row evaluator (`evaluate_refresh_owner_rgs_row`) with
/// [`RefreshOwnerRgsSweep`].
#[cfg(test)]
pub(in crate::afxdp) fn collect_refresh_owner_rgs_items(
    sessions: &SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
) -> Vec<RefreshOwnerRgsItem> {
    let mut refresh = Vec::new();
    sessions.iter_with_origin(|key, decision, metadata, origin| {
        if let Some(item) = evaluate_refresh_owner_rgs_row(
            forwarding,
            ha_state,
            dynamic_neighbors,
            now_secs,
            key,
            decision,
            metadata,
            origin,
        ) {
            refresh.push(item);
        }
    });
    refresh
}
