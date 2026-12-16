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
use ipnet::IpNet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
    /// #19984 / #20164: monotonically advancing epoch bumped on every program
    /// install, interface rebind, or BMP eligibility table swap so workers
    /// invalidate flow-cache entries and re-decide disabled/ineligible members.
    epoch: AtomicU64,
    /// Serializes control-plane writers (`install_program`, `rebind_interfaces`)
    /// so reload counter preservation and raw-request retention never race.
    install_mu: Mutex<()>,
    /// #20164: retained wire install request carrying interface NAMES so every
    /// snapshot refresh (including link-recreation without commit) re-resolves
    /// member and policy interface ifindexes automatically.
    raw_request: Mutex<Option<crate::protocol::ForwardingGroupsInstallRequest>>,
    program: ArcSwap<Option<CompiledForwardingProgram>>,
    elig: ArcSwap<EligTableStore>,
}

impl Default for ForwardingGroupEngine {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_port_range(s: &str) -> Option<policy::PortRange> {
    let s = s.trim();
    if let Some((a, b)) = s.split_once('-') {
        let min = a.trim().parse::<u16>().ok()?;
        let max = b.trim().parse::<u16>().ok()?;
        if min <= max {
            return Some(policy::PortRange { min, max });
        }
        return None;
    }
    let p = s.parse::<u16>().ok()?;
    Some(policy::PortRange { min: p, max: p })
}

/// Compile a wire [`crate::protocol::ForwardingGroupsInstallRequest`] into a
/// [`ProgramSpec`] by resolving interface names through the provided callbacks.
pub(crate) fn build_program_spec_from_request(
    req: &crate::protocol::ForwardingGroupsInstallRequest,
    mut resolve_ifindex: impl FnMut(&str) -> Option<i32>,
    mut has_egress: impl FnMut(i32) -> bool,
) -> Result<(ProgramSpec, usize), String> {
    let mut unresolved_policy_ifaces = 0usize;
    let mut groups = Vec::with_capacity(req.groups.len());
    for g in &req.groups {
        let mut members = Vec::with_capacity(g.members.len());
        for m in &g.members {
            let next_hop = if m.next_hop.is_empty() {
                None
            } else {
                match m.next_hop.parse::<IpAddr>() {
                    Ok(ip) => Some(ip),
                    Err(e) => {
                        return Err(format!(
                            "forwarding group {} member {}: invalid next_hop {:?}: {e}",
                            g.name, m.name, m.next_hop
                        ));
                    }
                }
            };
            let egress_ifindex = resolve_ifindex(&m.interface).unwrap_or(0);
            let has_usable_egress = if !m.interface.is_empty() {
                has_egress(egress_ifindex)
            } else {
                next_hop.is_some()
            };
            members.push(policy::MemberSpec {
                id: m.id,
                name: m.name.clone(),
                next_hop,
                egress_ifindex,
                weight: m.weight,
                live: m.live && has_usable_egress,
                eligible: m.eligible && has_usable_egress,
                elig_tab: m.elig_tab,
                elig_bit: m.elig_bit,
            });
        }
        groups.push(policy::GroupSpec {
            name: g.name.clone(),
            fallback: if g.fallback_drop {
                policy::FallbackAction::Drop
            } else {
                policy::FallbackAction::Fib
            },
            gated: g.gated,
            members,
        });
    }

    let mut policies = Vec::with_capacity(req.policies.len());
    for p in &req.policies {
        let mut ingress_ifindexes = Vec::with_capacity(p.interfaces.len());
        for iface in &p.interfaces {
            if let Some(ifidx) = resolve_ifindex(iface) {
                if !ingress_ifindexes.contains(&ifidx) {
                    ingress_ifindexes.push(ifidx);
                }
            } else if !iface.is_empty() {
                unresolved_policy_ifaces += 1;
            }
        }
        let mut terms = Vec::with_capacity(p.terms.len());
        for t in &p.terms {
            let mut src_prefixes = Vec::with_capacity(t.src_prefixes.len());
            for s in &t.src_prefixes {
                match s.parse::<IpNet>() {
                    Ok(n) => src_prefixes.push(n),
                    Err(e) => {
                        return Err(format!(
                            "forwarding policy {} term {}: invalid src_prefix {:?}: {e}",
                            p.name, t.name, s
                        ));
                    }
                }
            }
            let mut dst_prefixes = Vec::with_capacity(t.dst_prefixes.len());
            for s in &t.dst_prefixes {
                match s.parse::<IpNet>() {
                    Ok(n) => dst_prefixes.push(n),
                    Err(e) => {
                        return Err(format!(
                            "forwarding policy {} term {}: invalid dst_prefix {:?}: {e}",
                            p.name, t.name, s
                        ));
                    }
                }
            }
            let src_ports = t.src_ports.iter().filter_map(|s| parse_port_range(s)).collect();
            let dst_ports = t.dst_ports.iter().filter_map(|s| parse_port_range(s)).collect();
            let group_index = if t.group_index < 0 {
                None
            } else {
                Some(t.group_index as usize)
            };
            terms.push(policy::TermSpec {
                name: t.name.clone(),
                src_prefixes,
                dst_prefixes,
                protocols: t.protocols.clone(),
                src_ports,
                dst_ports,
                app_ids: t.app_ids.clone(),
                group_index,
            });
        }
        policies.push(policy::PolicySpec {
            name: p.name.clone(),
            ingress_ifindexes,
            terms,
        });
    }
    Ok((ProgramSpec { groups, policies }, unresolved_policy_ifaces))
}

impl ForwardingGroupEngine {
    pub(crate) fn new() -> Self {
        Self {
            configured: AtomicBool::new(false),
            epoch: AtomicU64::new(0),
            install_mu: Mutex::new(()),
            raw_request: Mutex::new(None),
            program: ArcSwap::from_pointee(None),
            elig: ArcSwap::from_pointee(EligTableStore::default()),
        }
    }

    /// Returns `true` if any forwarding policy is currently installed.
    #[inline]
    pub(crate) fn is_configured(&self) -> bool {
        self.configured.load(Ordering::Acquire)
    }

    /// #19984: monotonic update epoch bumped on every program or eligibility
    /// change so workers invalidate flow caches without a config commit.
    #[inline(always)]
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Atomically installs a new compiled forwarding-groups program (`None` disables),
    /// preserving counters for surviving groups and members across reloads.
    #[cfg(test)]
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
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// #20164 (X04-F2): install from a wire request, retaining the raw interface
    /// names so subsequent snapshot refreshes automatically rebind recreated
    /// interface ifindexes without waiting for a commit.
    pub(crate) fn install_from_request(
        &self,
        req: &crate::protocol::ForwardingGroupsInstallRequest,
        resolve_ifindex: impl FnMut(&str) -> Option<i32>,
        has_egress: impl FnMut(i32) -> bool,
    ) -> Result<usize, String> {
        let (spec, unresolved) =
            build_program_spec_from_request(req, resolve_ifindex, has_egress)?;
        let _guard = self
            .install_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *self
            .raw_request
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) =
            if req.groups.is_empty() && req.policies.is_empty() {
                None
            } else {
                Some(req.clone())
            };
        let prev_guard = self.program.load();
        let prev = prev_guard.as_ref().as_ref();
        let compiled = CompiledForwardingProgram::compile(&spec, prev);
        let active = compiled.is_some();
        self.program.store(Arc::new(compiled));
        self.configured.store(active, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::Release);
        Ok(unresolved)
    }

    /// #20164 (X04-F2): re-resolve retained interface names against a newly
    /// rebuilt `ForwardingState` so recreated netdevs recover steering policies
    /// and member egress ifindexes on link refresh without a commit.
    pub(crate) fn rebind_interfaces(
        &self,
        resolve_ifindex: impl FnMut(&str) -> Option<i32>,
        has_egress: impl FnMut(i32) -> bool,
    ) {
        let _guard = self
            .install_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let raw_opt = self
            .raw_request
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let Some(req) = raw_opt else {
            return;
        };
        let Ok((spec, _)) = build_program_spec_from_request(&req, resolve_ifindex, has_egress)
        else {
            return;
        };
        let prev_guard = self.program.load();
        let prev = prev_guard.as_ref().as_ref();
        let compiled = CompiledForwardingProgram::compile(&spec, prev);
        let active = compiled.is_some();
        self.program.store(Arc::new(compiled));
        self.configured.store(active, Ordering::Release);
        self.epoch.fetch_add(1, Ordering::Release);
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
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// #19984: check whether a standing `FwdDecision` is still usable (live and
    /// BMP-eligible, including draining members) with zero counter mutation.
    #[inline]
    pub(crate) fn is_decision_usable(&self, dec: FwdDecision, dst: IpAddr) -> bool {
        if !self.configured.load(Ordering::Acquire) {
            return true;
        }
        let prog_guard = self.program.load();
        let Some(prog) = prog_guard.as_ref().as_ref() else {
            return true;
        };
        let elig_guard = self.elig.load();
        prog.is_decision_usable(dec, dst, elig_guard.as_ref())
    }

    /// #19983: resolve a pinned member's `(egress_ifindex, next_hop)` if still
    /// live and BMP-eligible so stale-generation re-resolution preserves the pin.
    #[inline]
    pub(crate) fn pinned_member_if_usable(
        &self,
        dec: FwdDecision,
        dst: IpAddr,
    ) -> Option<(i32, Option<IpAddr>)> {
        if !self.configured.load(Ordering::Acquire) {
            return None;
        }
        let prog_guard = self.program.load();
        let prog = prog_guard.as_ref().as_ref()?;
        let elig_guard = self.elig.load();
        prog.pinned_member_if_usable(dec, dst, elig_guard.as_ref())
    }

    /// #20176: check whether a forwarding policy is attached to `ifindex`.
    #[inline]
    pub(crate) fn has_policy_for_ifindex(&self, ifindex: i32) -> bool {
        if !self.configured.load(Ordering::Acquire) {
            return false;
        }
        let prog_guard = self.program.load();
        prog_guard
            .as_ref()
            .as_ref()
            .is_some_and(|p| p.has_policy_for_ifindex(ifindex))
    }

    /// #20176: resolve a locally attached policy ifindex in `zone_id`.
    #[inline]
    pub(crate) fn policy_ifindex_for_zone(
        &self,
        zone_of: impl Fn(i32) -> Option<u32>,
        zone_id: u32,
    ) -> Option<i32> {
        if !self.configured.load(Ordering::Acquire) {
            return None;
        }
        let prog_guard = self.program.load();
        prog_guard
            .as_ref()
            .as_ref()
            .and_then(|p| p.policy_ifindex_for_zone(zone_of, zone_id))
    }

    /// #20176: evaluate local forwarding-group policy during HA import/promotion.
    pub(crate) fn evaluate_for_ha_import(
        &self,
        pkt: &PacketTuple,
        peer_egress_ifindex: i32,
        peer_next_hop: Option<IpAddr>,
        app_final: bool,
    ) -> Option<EvalOutcome> {
        if !self.configured.load(Ordering::Acquire) {
            return None;
        }
        let prog_guard = self.program.load();
        let prog = prog_guard.as_ref().as_ref()?;
        let elig_guard = self.elig.load();
        prog.evaluate_for_ha_import(
            pkt,
            peer_egress_ifindex,
            peer_next_hop,
            app_final,
            elig_guard.as_ref(),
        )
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
