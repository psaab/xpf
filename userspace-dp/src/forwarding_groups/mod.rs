//! Intent-based weighted forwarding groups and BGP/BMP eligibility trie for
//! `xpf-userspace-dp` (#19579).
//!
//! Uses two independent `ArcSwap` handles:
//! - `program`: compiled named forwarding groups + steering policies (`None` when
//!   unconfigured so unconfigured boxes pay a single atomic acquire load and
//!   zero hot-path allocations or locks).
//! - `elig`: per-routing-table 31-target multibit eligibility tries, updated
//!   independently on BGP/BMP churn via `ArcSwap::rcu` without rebuilding the
//!   forwarding program or losing concurrent table updates.

pub(crate) mod elig;
pub(crate) mod policy;

#[cfg(test)]
mod tests;

use arc_swap::ArcSwap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub(crate) use elig::{EligState, EligTable, EligTableStore, EligView};
#[cfg(test)]
pub(crate) use policy::ExplainOutcome;
pub(crate) use policy::{
    CompiledForwardingProgram, EvalOutcome, FwdDecision, PacketTuple, ProgramSpec, StatsSnapshot,
};

/// Lock-free engine shared across dataplane workers via `Arc<ForwardingGroupEngine>`.
#[derive(Debug)]
pub(crate) struct ForwardingGroupEngine {
    /// Fast-path gate: when false, `evaluate_packet` returns `None` after a single
    /// `Acquire` atomic load without touching `ArcSwap` or per-thread TLS debt slots.
    configured: AtomicBool,
    /// Serializes control-plane writers (`install_program`) so reload counter
    /// preservation never races two concurrent installs.
    install_mu: Mutex<()>,
    program: ArcSwap<Option<CompiledForwardingProgram>>,
    elig: ArcSwap<EligTableStore>,
}

impl Default for ForwardingGroupEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ForwardingGroupEngine {
    pub(crate) fn new() -> Self {
        Self {
            configured: AtomicBool::new(false),
            install_mu: Mutex::new(()),
            program: ArcSwap::from_pointee(None),
            elig: ArcSwap::from_pointee(EligTableStore::default()),
        }
    }

    /// Returns `true` if any forwarding policy is currently installed.
    #[inline]
    pub(crate) fn is_configured(&self) -> bool {
        self.configured.load(Ordering::Acquire)
    }

    /// Atomically installs a new compiled forwarding-groups program (`None` disables),
    /// preserving counters for surviving groups and members across reloads.
    pub(crate) fn install_program(&self, spec: &ProgramSpec) {
        let _guard = self
            .install_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev_guard = self.program.load();
        let prev = prev_guard.as_ref().as_ref();
        let compiled = CompiledForwardingProgram::compile(spec, prev);
        let active = compiled.is_some();
        self.program.store(Arc::new(compiled));
        self.configured.store(active, Ordering::Release);
    }

    /// Atomically updates one routing table's BGP/BMP eligibility trie and freshness
    /// using `ArcSwap::rcu` so concurrent updates to distinct tables never clobber
    /// one another.
    pub(crate) fn install_eligibility(
        &self,
        tab: u8,
        table: Option<Arc<EligTable>>,
        state: EligState,
    ) {
        self.elig
            .rcu(move |cur| cur.with_updated(tab, EligView::new(table.clone(), state)));
    }

    /// Hot-path packet/flow evaluation. Returns `None` at near-zero cost when
    /// forwarding groups are unconfigured.
    #[inline]
    pub(crate) fn evaluate_packet(
        &self,
        pkt: &PacketTuple,
        pkt_bytes: u64,
        standing: FwdDecision,
        app_final: bool,
    ) -> Option<EvalOutcome> {
        if !self.configured.load(Ordering::Acquire) {
            return None;
        }
        let prog_guard = self.program.load();
        let prog = prog_guard.as_ref().as_ref()?;
        let elig_guard = self.elig.load();
        Some(prog.evaluate_packet(pkt, pkt_bytes, standing, app_final, elig_guard.as_ref()))
    }

    /// Accounts one successfully forwarded packet/frame against the selected
    /// member's worker-sharded counters (#19648). Fast-pathed to a single
    /// branch when `member_id < MEMBER_BASE_ID`.
    #[inline]
    pub(crate) fn record_member_forwarded(
        &self,
        worker_idx: usize,
        member_id: u16,
        pkt_bytes: u64,
    ) {
        if member_id < policy::MEMBER_BASE_ID || !self.configured.load(Ordering::Acquire) {
            return;
        }
        let prog_guard = self.program.load();
        if let Some(prog) = prog_guard.as_ref().as_ref() {
            prog.record_member_forwarded(worker_idx, member_id, pkt_bytes);
        }
    }

    /// Snapshot current dataplane counters for control-socket reporting.
    pub(crate) fn stats_snapshot(&self) -> StatsSnapshot {
        let prog_guard = self.program.load();
        match prog_guard.as_ref().as_ref() {
            Some(prog) => prog.stats_snapshot(),
            None => StatsSnapshot::default(),
        }
    }

    /// Dry-run policy explainability for a 5-tuple.
    #[cfg(test)]
    pub(crate) fn explain(&self, pkt: &PacketTuple) -> Option<ExplainOutcome> {
        let prog_guard = self.program.load();
        let prog = prog_guard.as_ref().as_ref()?;
        let elig_guard = self.elig.load();
        Some(prog.explain(pkt, elig_guard.as_ref()))
    }
}
