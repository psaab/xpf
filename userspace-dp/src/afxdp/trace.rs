//! On-demand per-packet pipeline stage trace (`#19586`).
//!
//! Captures up to `N` matching IPv4/IPv6 packets traversing the AF_XDP fast
//! path and records an ordered, fixed-size list of pipeline stage verdicts
//! (ingress port/queue, VLAN, zone, screen verdict, stateless filter/term,
//! session hit/miss, NAT pre/post 5-tuple, policy ID, FIB nexthop/VRF, egress
//! port/CoS queue, or exact drop reason).
//!
//! Hot-path invariants:
//! - Single relaxed atomic load (`is_armed()`) when idle -> 0ns overhead.
//! - Zero heap allocations and zero locks on worker threads: a stack-local
//!   `PacketTraceBuilder` accumulates fixed-size `TraceStageEntry` records and
//!   commits them via relaxed atomic stores + Release publication into a
//!   pre-allocated bounded slot ring.
//! - Auto-disarms once `max_packets` have been captured or `deadline_ns` is
//!   reached so forgotten traces never linger.

use super::capture::sync_observability_mask_bit;
use arc_swap::ArcSwapOption;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{
    AtomicBool, AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering,
};

#[path = "trace_record.rs"]
mod record;

#[allow(unused_imports)]
pub(crate) use record::{
    DEFAULT_TRACE_MAX_PACKETS, DEFAULT_TRACE_TIMEOUT_SECS, MAX_TRACE_IFINDEXES, MAX_TRACE_SLOTS,
    MAX_TRACE_STAGES, MAX_TRACE_TIMEOUT_SECS, TRACE_NAT_DNAT, TRACE_NAT_NAT64, TRACE_NAT_NONE,
    TRACE_NAT_NPTV6, TRACE_NAT_SNAT, TRACE_NAT_STATIC, TraceDropReason, TraceFilter, TraceRecord,
    TraceSessionConfig, TraceStageEntry, TraceStageKind, TraceStageOutcome, TraceVerdict,
    ip_bytes_to_string, ip_to_bytes, nat_kind_label,
};

const SLOT_EMPTY: u8 = 0;
const SLOT_WRITING: u8 = 1;
const SLOT_READY: u8 = 2;

/// Atomic representation of one `TraceStageEntry` for lock-free, unsafe-free ring storage.
struct AtomicTraceStage {
    stage: AtomicU8,
    outcome: AtomicU8,
    detail_ip_family: AtomicU8,
    detail_a: AtomicU32,
    detail_b: AtomicU32,
    detail_c: AtomicU32,
    detail_ip_lo: AtomicU64,
    detail_ip_hi: AtomicU64,
}

impl AtomicTraceStage {
    fn new() -> Self {
        Self {
            stage: AtomicU8::new(0),
            outcome: AtomicU8::new(0),
            detail_ip_family: AtomicU8::new(0),
            detail_a: AtomicU32::new(0),
            detail_b: AtomicU32::new(0),
            detail_c: AtomicU32::new(0),
            detail_ip_lo: AtomicU64::new(0),
            detail_ip_hi: AtomicU64::new(0),
        }
    }

    #[inline]
    fn store(&self, e: &TraceStageEntry) {
        self.stage.store(e.stage as u8, Ordering::Relaxed);
        self.outcome.store(e.outcome as u8, Ordering::Relaxed);
        self.detail_ip_family
            .store(e.detail_ip_family, Ordering::Relaxed);
        self.detail_a.store(e.detail_a, Ordering::Relaxed);
        self.detail_b.store(e.detail_b, Ordering::Relaxed);
        self.detail_c.store(e.detail_c, Ordering::Relaxed);
        let lo = u64::from_le_bytes(e.detail_ip[0..8].try_into().unwrap_or([0; 8]));
        let hi = u64::from_le_bytes(e.detail_ip[8..16].try_into().unwrap_or([0; 8]));
        self.detail_ip_lo.store(lo, Ordering::Relaxed);
        self.detail_ip_hi.store(hi, Ordering::Relaxed);
    }

    fn load(&self) -> TraceStageEntry {
        let mut ip = [0u8; 16];
        ip[0..8].copy_from_slice(&self.detail_ip_lo.load(Ordering::Relaxed).to_le_bytes());
        ip[8..16].copy_from_slice(&self.detail_ip_hi.load(Ordering::Relaxed).to_le_bytes());
        TraceStageEntry {
            stage: TraceStageKind::from_u8(self.stage.load(Ordering::Relaxed)),
            outcome: TraceStageOutcome::from_u8(self.outcome.load(Ordering::Relaxed)),
            detail_a: self.detail_a.load(Ordering::Relaxed),
            detail_b: self.detail_b.load(Ordering::Relaxed),
            detail_c: self.detail_c.load(Ordering::Relaxed),
            detail_ip_family: self.detail_ip_family.load(Ordering::Relaxed),
            detail_ip: ip,
        }
    }
}

/// Pre-allocated atomic slot in the bounded trace ring.
struct AtomicTraceSlot {
    state: AtomicU8,
    seq: AtomicU64,
    timestamp_ns: AtomicU64,
    worker_id: AtomicU32,
    ingress_ifindex: AtomicI32,
    ingress_queue: AtomicU32,
    vlan_id: AtomicU16,
    ingress_zone_id: AtomicU32,
    egress_zone_id: AtomicU32,
    addr_family: AtomicU8,
    protocol: AtomicU8,
    pkt_len: AtomicU16,
    src_ip_lo: AtomicU64,
    src_ip_hi: AtomicU64,
    dst_ip_lo: AtomicU64,
    dst_ip_hi: AtomicU64,
    src_port: AtomicU16,
    dst_port: AtomicU16,
    nat_applied: AtomicBool,
    nat_kind: AtomicU8,
    nat_rule_id: AtomicU32,
    nat_src_addr_family: AtomicU8,
    nat_dst_addr_family: AtomicU8,
    nat_src_ip_lo: AtomicU64,
    nat_src_ip_hi: AtomicU64,
    nat_dst_ip_lo: AtomicU64,
    nat_dst_ip_hi: AtomicU64,
    nat_src_port: AtomicU16,
    nat_dst_port: AtomicU16,
    session_hit: AtomicBool,
    session_id: AtomicU64,
    policy_id: AtomicU32,
    fib_table_id: AtomicU32,
    fib_nexthop_family: AtomicU8,
    fib_nexthop_lo: AtomicU64,
    fib_nexthop_hi: AtomicU64,
    egress_ifindex: AtomicI32,
    egress_cos_queue: AtomicU8,
    verdict: AtomicU8,
    drop_reason: AtomicU16,
    stage_count: AtomicU8,
    stages: [AtomicTraceStage; MAX_TRACE_STAGES],
}

impl AtomicTraceSlot {
    fn new() -> Self {
        Self {
            state: AtomicU8::new(SLOT_EMPTY),
            seq: AtomicU64::new(0),
            timestamp_ns: AtomicU64::new(0),
            worker_id: AtomicU32::new(0),
            ingress_ifindex: AtomicI32::new(0),
            ingress_queue: AtomicU32::new(0),
            vlan_id: AtomicU16::new(0),
            ingress_zone_id: AtomicU32::new(0),
            egress_zone_id: AtomicU32::new(0),
            addr_family: AtomicU8::new(0),
            protocol: AtomicU8::new(0),
            pkt_len: AtomicU16::new(0),
            src_ip_lo: AtomicU64::new(0),
            src_ip_hi: AtomicU64::new(0),
            dst_ip_lo: AtomicU64::new(0),
            dst_ip_hi: AtomicU64::new(0),
            src_port: AtomicU16::new(0),
            dst_port: AtomicU16::new(0),
            nat_applied: AtomicBool::new(false),
            nat_kind: AtomicU8::new(0),
            nat_rule_id: AtomicU32::new(0),
            nat_src_addr_family: AtomicU8::new(0),
            nat_dst_addr_family: AtomicU8::new(0),
            nat_src_ip_lo: AtomicU64::new(0),
            nat_src_ip_hi: AtomicU64::new(0),
            nat_dst_ip_lo: AtomicU64::new(0),
            nat_dst_ip_hi: AtomicU64::new(0),
            nat_src_port: AtomicU16::new(0),
            nat_dst_port: AtomicU16::new(0),
            session_hit: AtomicBool::new(false),
            session_id: AtomicU64::new(0),
            policy_id: AtomicU32::new(0),
            fib_table_id: AtomicU32::new(0),
            fib_nexthop_family: AtomicU8::new(0),
            fib_nexthop_lo: AtomicU64::new(0),
            fib_nexthop_hi: AtomicU64::new(0),
            egress_ifindex: AtomicI32::new(0),
            egress_cos_queue: AtomicU8::new(0),
            verdict: AtomicU8::new(0),
            drop_reason: AtomicU16::new(0),
            stage_count: AtomicU8::new(0),
            stages: std::array::from_fn(|_| AtomicTraceStage::new()),
        }
    }

    #[inline]
    fn store_ip(lo: &AtomicU64, hi: &AtomicU64, bytes: &[u8; 16]) {
        lo.store(
            u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8])),
            Ordering::Relaxed,
        );
        hi.store(
            u64::from_le_bytes(bytes[8..16].try_into().unwrap_or([0; 8])),
            Ordering::Relaxed,
        );
    }

    fn load_ip(lo: &AtomicU64, hi: &AtomicU64) -> [u8; 16] {
        let mut out = [0u8; 16];
        out[0..8].copy_from_slice(&lo.load(Ordering::Relaxed).to_le_bytes());
        out[8..16].copy_from_slice(&hi.load(Ordering::Relaxed).to_le_bytes());
        out
    }

    #[inline]
    fn write_record(&self, rec: &TraceRecord) {
        self.state.store(SLOT_WRITING, Ordering::Relaxed);
        self.seq.store(rec.seq, Ordering::Relaxed);
        self.timestamp_ns.store(rec.timestamp_ns, Ordering::Relaxed);
        self.worker_id.store(rec.worker_id, Ordering::Relaxed);
        self.ingress_ifindex
            .store(rec.ingress_ifindex, Ordering::Relaxed);
        self.ingress_queue
            .store(rec.ingress_queue, Ordering::Relaxed);
        self.vlan_id.store(rec.vlan_id, Ordering::Relaxed);
        self.ingress_zone_id
            .store(rec.ingress_zone_id, Ordering::Relaxed);
        self.egress_zone_id
            .store(rec.egress_zone_id, Ordering::Relaxed);
        self.addr_family.store(rec.addr_family, Ordering::Relaxed);
        self.protocol.store(rec.protocol, Ordering::Relaxed);
        self.pkt_len.store(rec.pkt_len, Ordering::Relaxed);
        Self::store_ip(&self.src_ip_lo, &self.src_ip_hi, &rec.src_ip);
        Self::store_ip(&self.dst_ip_lo, &self.dst_ip_hi, &rec.dst_ip);
        self.src_port.store(rec.src_port, Ordering::Relaxed);
        self.dst_port.store(rec.dst_port, Ordering::Relaxed);
        self.nat_applied.store(rec.nat_applied, Ordering::Relaxed);
        self.nat_kind.store(rec.nat_kind, Ordering::Relaxed);
        self.nat_rule_id.store(rec.nat_rule_id, Ordering::Relaxed);
        self.nat_src_addr_family
            .store(rec.nat_src_addr_family, Ordering::Relaxed);
        self.nat_dst_addr_family
            .store(rec.nat_dst_addr_family, Ordering::Relaxed);
        Self::store_ip(&self.nat_src_ip_lo, &self.nat_src_ip_hi, &rec.nat_src_ip);
        Self::store_ip(&self.nat_dst_ip_lo, &self.nat_dst_ip_hi, &rec.nat_dst_ip);
        self.nat_src_port.store(rec.nat_src_port, Ordering::Relaxed);
        self.nat_dst_port.store(rec.nat_dst_port, Ordering::Relaxed);
        self.session_hit.store(rec.session_hit, Ordering::Relaxed);
        self.session_id.store(rec.session_id, Ordering::Relaxed);
        self.policy_id.store(rec.policy_id, Ordering::Relaxed);
        self.fib_table_id.store(rec.fib_table_id, Ordering::Relaxed);
        self.fib_nexthop_family
            .store(rec.fib_nexthop_family, Ordering::Relaxed);
        Self::store_ip(
            &self.fib_nexthop_lo,
            &self.fib_nexthop_hi,
            &rec.fib_nexthop_ip,
        );
        self.egress_ifindex
            .store(rec.egress_ifindex, Ordering::Relaxed);
        self.egress_cos_queue
            .store(rec.egress_cos_queue, Ordering::Relaxed);
        self.verdict.store(rec.verdict as u8, Ordering::Relaxed);
        self.drop_reason
            .store(rec.drop_reason as u16, Ordering::Relaxed);
        let n = (rec.stage_count as usize).min(MAX_TRACE_STAGES);
        self.stage_count.store(n as u8, Ordering::Relaxed);
        for i in 0..n {
            self.stages[i].store(&rec.stages[i]);
        }
        self.state.store(SLOT_READY, Ordering::Release);
    }

    fn try_read_record(&self) -> Option<TraceRecord> {
        if self.state.load(Ordering::Acquire) != SLOT_READY {
            return None;
        }
        let stage_count = (self.stage_count.load(Ordering::Relaxed) as usize).min(MAX_TRACE_STAGES);
        let mut stages = [TraceStageEntry::default(); MAX_TRACE_STAGES];
        for (i, dst) in stages.iter_mut().enumerate().take(stage_count) {
            *dst = self.stages[i].load();
        }
        Some(TraceRecord {
            seq: self.seq.load(Ordering::Relaxed),
            timestamp_ns: self.timestamp_ns.load(Ordering::Relaxed),
            worker_id: self.worker_id.load(Ordering::Relaxed),
            ingress_ifindex: self.ingress_ifindex.load(Ordering::Relaxed),
            ingress_queue: self.ingress_queue.load(Ordering::Relaxed),
            vlan_id: self.vlan_id.load(Ordering::Relaxed),
            ingress_zone_id: self.ingress_zone_id.load(Ordering::Relaxed),
            egress_zone_id: self.egress_zone_id.load(Ordering::Relaxed),
            addr_family: self.addr_family.load(Ordering::Relaxed),
            protocol: self.protocol.load(Ordering::Relaxed),
            pkt_len: self.pkt_len.load(Ordering::Relaxed),
            src_ip: Self::load_ip(&self.src_ip_lo, &self.src_ip_hi),
            dst_ip: Self::load_ip(&self.dst_ip_lo, &self.dst_ip_hi),
            src_port: self.src_port.load(Ordering::Relaxed),
            dst_port: self.dst_port.load(Ordering::Relaxed),
            nat_applied: self.nat_applied.load(Ordering::Relaxed),
            nat_kind: self.nat_kind.load(Ordering::Relaxed),
            nat_rule_id: self.nat_rule_id.load(Ordering::Relaxed),
            nat_src_addr_family: self.nat_src_addr_family.load(Ordering::Relaxed),
            nat_dst_addr_family: self.nat_dst_addr_family.load(Ordering::Relaxed),
            nat_src_ip: Self::load_ip(&self.nat_src_ip_lo, &self.nat_src_ip_hi),
            nat_dst_ip: Self::load_ip(&self.nat_dst_ip_lo, &self.nat_dst_ip_hi),
            nat_src_port: self.nat_src_port.load(Ordering::Relaxed),
            nat_dst_port: self.nat_dst_port.load(Ordering::Relaxed),
            session_hit: self.session_hit.load(Ordering::Relaxed),
            session_id: self.session_id.load(Ordering::Relaxed),
            policy_id: self.policy_id.load(Ordering::Relaxed),
            fib_table_id: self.fib_table_id.load(Ordering::Relaxed),
            fib_nexthop_family: self.fib_nexthop_family.load(Ordering::Relaxed),
            fib_nexthop_ip: Self::load_ip(&self.fib_nexthop_lo, &self.fib_nexthop_hi),
            egress_ifindex: self.egress_ifindex.load(Ordering::Relaxed),
            egress_cos_queue: self.egress_cos_queue.load(Ordering::Relaxed),
            verdict: TraceVerdict::from_u8(self.verdict.load(Ordering::Relaxed)),
            drop_reason: TraceDropReason::from_u16(self.drop_reason.load(Ordering::Relaxed)),
            stage_count: stage_count as u8,
            stages,
        })
    }
}

/// Bit 63 of `ActiveTrace::commit_state`: session closed — reject late builders (#20707).
const TRACE_COMMIT_CLOSED_BIT: u64 = 1u64 << 63;
const TRACE_COMMIT_COUNT_MASK: u64 = !TRACE_COMMIT_CLOSED_BIT;

/// RAII guard for an in-flight `TraceRecord` slot write (#20707).
struct TraceCommitGuard<'a>(&'a ActiveTrace);

impl Drop for TraceCommitGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.commit_state.fetch_sub(1, Ordering::Release);
    }
}

/// Active bounded trace session shared across workers and control thread.
pub(crate) struct ActiveTrace {
    pub session_id: u64,
    pub filter: TraceFilter,
    pub max_packets: usize,
    pub deadline_ns: u64,
    pub next_slot: AtomicU64,
    /// #20707: packed `(closed_bit << 63) | in_flight_committer_count`.
    commit_state: AtomicU64,
    slots: Box<[AtomicTraceSlot]>,
}

impl ActiveTrace {
    /// Non-blocking close of commit admissions (safe on AF_XDP worker threads, #20707).
    #[inline]
    fn close_admissions(&self) {
        self.commit_state
            .fetch_or(TRACE_COMMIT_CLOSED_BIT, Ordering::SeqCst);
    }

    /// Close commit admissions and wait for any already-admitted slot write to finish
    /// so a stopped trace snapshot is strictly immutable (control thread only, #20707).
    fn close_and_quiesce(&self) {
        self.close_admissions();
        while (self.commit_state.load(Ordering::Acquire) & TRACE_COMMIT_COUNT_MASK) != 0 {
            std::hint::spin_loop();
        }
    }

    #[inline]
    fn try_enter_commit(&self) -> Option<TraceCommitGuard<'_>> {
        let mut cur = self.commit_state.load(Ordering::Acquire);
        loop {
            if (cur & TRACE_COMMIT_CLOSED_BIT) != 0 {
                return None;
            }
            match self.commit_state.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(TraceCommitGuard(self)),
                Err(observed) => cur = observed,
            }
        }
    }
}

/// Snapshot returned to the control socket / REST / CLI layer.
#[derive(Clone, Debug, Default)]
pub(crate) struct TraceSnapshot {
    pub session_id: u64,
    pub armed: bool,
    pub max_packets: u32,
    pub captured_packets: u32,
    pub remaining_ms: u64,
    pub records: Vec<TraceRecord>,
}

/// Stack-local builder created ONLY when trace is armed and a packet matches
/// `TraceFilter`. Zero heap allocations; commits into `ActiveTrace` on terminal
/// verdict. Bound to `session_id` captured at start so session N packets can
/// never contaminate session N+1's ring.
pub(crate) struct PacketTraceBuilder {
    session_id: u64,
    record: TraceRecord,
    committed: bool,
}

impl PacketTraceBuilder {
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start(
        session_id: u64,
        timestamp_ns: u64,
        worker_id: u32,
        ingress_ifindex: i32,
        ingress_queue: u32,
        vlan_id: u16,
        ingress_zone_id: u32,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        pkt_len: u16,
    ) -> Self {
        let (addr_family, src_bytes) = ip_to_bytes(src_ip);
        let (_, dst_bytes) = ip_to_bytes(dst_ip);
        let mut b = Self {
            session_id,
            record: TraceRecord {
                timestamp_ns,
                worker_id,
                ingress_ifindex,
                ingress_queue,
                vlan_id,
                ingress_zone_id,
                addr_family,
                protocol,
                pkt_len,
                src_ip: src_bytes,
                dst_ip: dst_bytes,
                src_port,
                dst_port,
                nat_src_addr_family: addr_family,
                nat_dst_addr_family: addr_family,
                nat_src_ip: src_bytes,
                nat_dst_ip: dst_bytes,
                nat_src_port: src_port,
                nat_dst_port: dst_port,
                ..TraceRecord::default()
            },
            committed: false,
        };
        b.push_stage(
            TraceStageKind::Ingress,
            TraceStageOutcome::Pass,
            ingress_ifindex.max(0) as u32,
            ((vlan_id as u32) << 16) | (ingress_queue & 0xffff),
            ingress_zone_id,
            None,
        );
        b
    }

    #[inline]
    pub(crate) fn push_stage(
        &mut self,
        stage: TraceStageKind,
        outcome: TraceStageOutcome,
        detail_a: u32,
        detail_b: u32,
        detail_c: u32,
        detail_ip: Option<IpAddr>,
    ) {
        let idx = self.record.stage_count as usize;
        if idx >= MAX_TRACE_STAGES {
            return;
        }
        let (fam, ip_bytes) = detail_ip.map(ip_to_bytes).unwrap_or((0, [0u8; 16]));
        self.record.stages[idx] = TraceStageEntry {
            stage,
            outcome,
            detail_a,
            detail_b,
            detail_c,
            detail_ip_family: fam,
            detail_ip: ip_bytes,
        };
        self.record.stage_count = (idx + 1) as u8;
    }

    #[inline]
    pub(crate) fn record_screen(&mut self, passed: bool, reason_code: u32) {
        self.push_stage(
            TraceStageKind::Screen,
            if passed {
                TraceStageOutcome::Pass
            } else {
                TraceStageOutcome::Drop
            },
            reason_code,
            self.record.ingress_zone_id,
            0,
            None,
        );
    }

    #[inline]
    pub(crate) fn record_input_filter(
        &mut self,
        outcome: TraceStageOutcome,
        filter_id: u32,
        term_idx: u32,
    ) {
        self.push_stage(
            TraceStageKind::InputFilter,
            outcome,
            filter_id,
            term_idx,
            0,
            None,
        );
    }

    #[inline]
    pub(crate) fn record_session(&mut self, hit: bool, session_id: u64, from_flow_cache: bool) {
        self.record.session_hit = hit;
        self.record.session_id = session_id;
        self.push_stage(
            TraceStageKind::SessionLookup,
            if hit {
                TraceStageOutcome::Hit
            } else {
                TraceStageOutcome::Miss
            },
            (session_id & 0xffff_ffff) as u32,
            (session_id >> 32) as u32,
            u32::from(from_flow_cache),
            None,
        );
    }

    #[inline]
    pub(crate) fn record_nat(
        &mut self,
        nat_kind: u8,
        rule_id: u32,
        post_src_ip: IpAddr,
        post_dst_ip: IpAddr,
        post_src_port: u16,
        post_dst_port: u16,
    ) {
        let (src_fam, src_bytes) = ip_to_bytes(post_src_ip);
        let (dst_fam, dst_bytes) = ip_to_bytes(post_dst_ip);
        self.record.nat_applied = nat_kind != TRACE_NAT_NONE;
        self.record.nat_kind |= nat_kind;
        if rule_id != 0 {
            self.record.nat_rule_id = rule_id;
        }
        self.record.nat_src_addr_family = src_fam;
        self.record.nat_dst_addr_family = dst_fam;
        self.record.nat_src_ip = src_bytes;
        self.record.nat_dst_ip = dst_bytes;
        self.record.nat_src_port = post_src_port;
        self.record.nat_dst_port = post_dst_port;
        self.push_stage(
            TraceStageKind::Nat,
            if self.record.nat_applied {
                TraceStageOutcome::Applied
            } else {
                TraceStageOutcome::Pass
            },
            rule_id,
            nat_kind as u32,
            ((post_src_port as u32) << 16) | (post_dst_port as u32),
            Some(post_src_ip),
        );
    }

    #[inline]
    pub(crate) fn record_policy(
        &mut self,
        outcome: TraceStageOutcome,
        policy_id: u32,
        egress_zone_id: u32,
    ) {
        self.record.policy_id = policy_id;
        self.record.egress_zone_id = egress_zone_id;
        self.push_stage(
            TraceStageKind::Policy,
            outcome,
            policy_id,
            self.record.ingress_zone_id,
            egress_zone_id,
            None,
        );
    }

    #[inline]
    pub(crate) fn record_fib(
        &mut self,
        outcome: TraceStageOutcome,
        table_id: u32,
        egress_ifindex: i32,
        nexthop_ip: Option<IpAddr>,
    ) {
        self.record.fib_table_id = table_id;
        self.record.egress_ifindex = egress_ifindex;
        if let Some(ip) = nexthop_ip {
            let (fam, bytes) = ip_to_bytes(ip);
            self.record.fib_nexthop_family = fam;
            self.record.fib_nexthop_ip = bytes;
        }
        self.push_stage(
            TraceStageKind::FibLookup,
            outcome,
            table_id,
            egress_ifindex.max(0) as u32,
            0,
            nexthop_ip,
        );
    }

    #[inline]
    pub(crate) fn record_egress(
        &mut self,
        verdict: TraceVerdict,
        egress_ifindex: i32,
        cos_queue: u8,
    ) {
        self.record.verdict = verdict;
        if egress_ifindex > 0 {
            self.record.egress_ifindex = egress_ifindex;
        }
        self.record.egress_cos_queue = cos_queue;
        self.push_stage(
            TraceStageKind::EgressTx,
            match verdict {
                TraceVerdict::LocalDelivery => TraceStageOutcome::LocalDelivery,
                TraceVerdict::SlowPath => TraceStageOutcome::SlowPath,
                TraceVerdict::FabricRedirect => TraceStageOutcome::Redirect,
                _ => TraceStageOutcome::Pass,
            },
            egress_ifindex.max(0) as u32,
            cos_queue as u32,
            verdict as u32,
            None,
        );
    }

    #[inline]
    pub(crate) fn record_drop(&mut self, reason: TraceDropReason) {
        self.record.verdict = TraceVerdict::Drop;
        self.record.drop_reason = reason;
        self.push_stage(
            TraceStageKind::Drop,
            TraceStageOutcome::Drop,
            reason as u32,
            0,
            0,
            None,
        );
    }

    #[inline]
    pub(crate) fn commit_with_mask(
        mut self,
        hub: &TraceHub,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> bool {
        if self.committed {
            return false;
        }
        self.committed = true;
        hub.commit_record_with_mask(self.session_id, &mut self.record, now_ns, shared_mask)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn commit(self, hub: &TraceHub, now_ns: u64) -> bool {
        self.commit_with_mask(hub, now_ns, None)
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn record(&self) -> &TraceRecord {
        &self.record
    }

    /// Populate NAT pre/post 5-tuple, FIB nexthop/VRF, and terminal egress/drop
    /// verdict from a resolved `SessionDecision`.
    #[inline]
    pub(crate) fn record_decision(
        &mut self,
        decision: &crate::session::SessionDecision,
        orig_src_ip: IpAddr,
        orig_dst_ip: IpAddr,
        orig_src_port: u16,
        orig_dst_port: u16,
        cos_queue: u8,
    ) {
        self.record_decision_nat(
            decision,
            orig_src_ip,
            orig_dst_ip,
            orig_src_port,
            orig_dst_port,
        );
        self.record_decision_disposition(decision, cos_queue);
    }

    #[inline]
    fn record_decision_nat(
        &mut self,
        decision: &crate::session::SessionDecision,
        orig_src_ip: IpAddr,
        orig_dst_ip: IpAddr,
        orig_src_port: u16,
        orig_dst_port: u16,
    ) {
        let nat = decision.nat;
        let mut nat_kind = TRACE_NAT_NONE;
        if nat.rewrite_src.is_some() || nat.rewrite_src_port.is_some() {
            nat_kind |= TRACE_NAT_SNAT;
        }
        if nat.rewrite_dst.is_some() || nat.rewrite_dst_port.is_some() {
            nat_kind |= TRACE_NAT_DNAT;
        }
        if nat.nat64 {
            nat_kind |= TRACE_NAT_NAT64;
        }
        if nat.nptv6 {
            nat_kind |= TRACE_NAT_NPTV6;
        }
        if nat_kind != TRACE_NAT_NONE {
            self.record_nat(
                nat_kind,
                0,
                nat.rewrite_src.unwrap_or(orig_src_ip),
                nat.rewrite_dst.unwrap_or(orig_dst_ip),
                nat.rewrite_src_port.unwrap_or(orig_src_port),
                nat.rewrite_dst_port.unwrap_or(orig_dst_port),
            );
        }
    }

    #[inline]
    fn record_decision_disposition(
        &mut self,
        decision: &crate::session::SessionDecision,
        cos_queue: u8,
    ) {
        let res = decision.resolution;
        use super::types::ForwardingDisposition;
        match res.disposition {
            ForwardingDisposition::ForwardCandidate => {
                self.record_fib(
                    TraceStageOutcome::Hit,
                    decision.install_table_domain,
                    res.egress_ifindex,
                    res.next_hop,
                );
                let verdict = if res.tunnel_endpoint_id != 0 {
                    TraceVerdict::TunnelEncap
                } else {
                    TraceVerdict::Forward
                };
                self.record_egress(verdict, res.egress_ifindex, cos_queue);
            }
            ForwardingDisposition::FabricRedirect => {
                self.record_fib(
                    TraceStageOutcome::Redirect,
                    decision.install_table_domain,
                    res.egress_ifindex,
                    res.next_hop,
                );
                self.record_egress(TraceVerdict::FabricRedirect, res.tx_ifindex, cos_queue);
            }
            ForwardingDisposition::LocalDelivery => {
                self.record_fib(
                    TraceStageOutcome::LocalDelivery,
                    decision.install_table_domain,
                    res.local_ifindex,
                    res.next_hop,
                );
                self.record_egress(TraceVerdict::LocalDelivery, res.local_ifindex, 0);
            }
            ForwardingDisposition::NoRoute => {
                self.record_fib(
                    TraceStageOutcome::Miss,
                    decision.install_table_domain,
                    0,
                    None,
                );
                self.record_drop(TraceDropReason::NoRoute);
            }
            ForwardingDisposition::DiscardRoute => {
                self.record_fib(
                    TraceStageOutcome::Drop,
                    decision.install_table_domain,
                    0,
                    None,
                );
                self.record_drop(TraceDropReason::DiscardRoute);
            }
            ForwardingDisposition::RejectRoute => {
                self.record_fib(
                    TraceStageOutcome::Reject,
                    decision.install_table_domain,
                    0,
                    None,
                );
                self.record_drop(TraceDropReason::RejectRoute);
            }
            ForwardingDisposition::MissingNeighbor => {
                self.record_fib(
                    TraceStageOutcome::SlowPath,
                    decision.install_table_domain,
                    res.egress_ifindex,
                    res.next_hop,
                );
                self.record_drop(TraceDropReason::MissingNeighbor);
            }
            ForwardingDisposition::HAInactive
            | ForwardingDisposition::ClusterTerminalHAInactive => {
                self.record_drop(TraceDropReason::HaInactive);
            }
            ForwardingDisposition::PolicyDenied => {
                self.record_drop(TraceDropReason::PolicyDeny);
            }
            ForwardingDisposition::NextTableUnsupported
            | ForwardingDisposition::TableUnavailable => {
                self.record_drop(TraceDropReason::NoRoute);
            }
        }
    }

    /// Resolve the logical ingress zone ID for packet tracing when trace is armed (#19683).
    ///
    /// Precedence:
    /// 1. Validated fabric `ingress_zone_override` (if nonzero)
    /// 2. Explicit `meta.ingress_zone` (e.g., decapsulation / loopback / synthetic ICMP)
    /// 3. Configured logical interface zone from `forwarding.ifindex_to_zone_id`
    #[inline]
    pub(in crate::afxdp) fn resolve_ingress_zone_id(
        forwarding: &super::types::ForwardingState,
        logical_ingress_ifindex: i32,
        meta_ingress_zone: u32,
        ingress_zone_override: Option<u32>,
    ) -> u32 {
        if let Some(z) = ingress_zone_override.filter(|&z| z != 0) {
            return z;
        }
        if meta_ingress_zone != 0 {
            return meta_ingress_zone;
        }
        forwarding
            .ifindex_to_zone_id
            .get(&logical_ingress_ifindex)
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::afxdp) fn start_from_flow(
        obs: &super::stage_profile::ObservabilityHub,
        now_ns: u64,
        worker_id: u32,
        ingress_ifindex: i32,
        physical_ingress_ifindex: i32,
        ingress_queue: u32,
        meta: super::types::UserspaceDpMeta,
        forwarding: &super::types::ForwardingState,
        ingress_zone_override: Option<u32>,
        flow: Option<&super::types::SessionFlow>,
        was_decapped: bool,
    ) -> Option<Self> {
        let f = flow?;
        let ingress_zone_id = Self::resolve_ingress_zone_id(
            forwarding,
            ingress_ifindex,
            meta.ingress_zone,
            ingress_zone_override,
        );
        let mut b = obs.maybe_start_trace_packet(
            now_ns,
            worker_id,
            ingress_ifindex,
            physical_ingress_ifindex,
            ingress_queue,
            meta.ingress_vlan_id,
            ingress_zone_id,
            meta.protocol,
            f.src_ip,
            f.dst_ip,
            f.forward_key.src_port,
            f.forward_key.dst_port,
            meta.pkt_len,
        )?;
        if was_decapped {
            b.push_stage(
                TraceStageKind::TunnelDecap,
                TraceStageOutcome::Applied,
                ingress_ifindex.max(0) as u32,
                0,
                0,
                None,
            );
        }
        Some(b)
    }
}

/// Shared coordinator-owned packet stage-trace hub.
#[repr(C, align(64))]
pub(crate) struct TraceHub {
    /// `0` when disarmed; active `session_id` (> 0) when armed.
    armed_session: AtomicU64,
    generation: AtomicU64,
    active: ArcSwapOption<ActiveTrace>,
}

impl std::fmt::Debug for TraceHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TraceHub")
            .field("armed_session", &self.armed_session.load(Ordering::Relaxed))
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .finish()
    }
}

impl TraceHub {
    pub(crate) fn new() -> Self {
        Self {
            armed_session: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            active: ArcSwapOption::empty(),
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_armed(&self) -> bool {
        self.armed_session.load(Ordering::Relaxed) != 0
    }

    #[inline]
    fn disarm_if_session(&self, expected_sid: u64, shared_mask: Option<&AtomicU8>) -> bool {
        if expected_sid == 0 {
            return false;
        }
        let won = self
            .armed_session
            .compare_exchange(expected_sid, 0, Ordering::SeqCst, Ordering::Acquire)
            .is_ok();
        if won {
            sync_observability_mask_bit(
                &self.armed_session,
                shared_mask,
                super::stage_profile::OBS_BIT_TRACE,
            );
        }
        won
    }

    /// Arm a fresh bounded packet-trace session on the control thread.
    pub(crate) fn arm_with_mask(
        &self,
        cfg: TraceSessionConfig,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> u64 {
        let max_packets = if cfg.max_packets == 0 {
            DEFAULT_TRACE_MAX_PACKETS as usize
        } else {
            (cfg.max_packets as usize).clamp(1, MAX_TRACE_SLOTS)
        };
        let timeout_secs = if cfg.timeout_secs == 0 {
            DEFAULT_TRACE_TIMEOUT_SECS
        } else {
            cfg.timeout_secs.min(MAX_TRACE_TIMEOUT_SECS)
        };
        let mut slots = Vec::with_capacity(max_packets);
        for _ in 0..max_packets {
            slots.push(AtomicTraceSlot::new());
        }
        let mut session_id = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if session_id == 0 {
            session_id = self
                .generation
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
        }
        let active = Arc::new(ActiveTrace {
            session_id,
            filter: cfg.filter,
            max_packets,
            deadline_ns: now_ns.saturating_add(timeout_secs.saturating_mul(1_000_000_000)),
            next_slot: AtomicU64::new(0),
            commit_state: AtomicU64::new(0),
            slots: slots.into_boxed_slice(),
        });
        self.active.store(Some(active));
        self.armed_session.store(session_id, Ordering::SeqCst);
        sync_observability_mask_bit(
            &self.armed_session,
            shared_mask,
            super::stage_profile::OBS_BIT_TRACE,
        );
        session_id
    }

    #[cfg(test)]
    pub(crate) fn arm(&self, cfg: TraceSessionConfig, now_ns: u64) -> u64 {
        self.arm_with_mask(cfg, now_ns, None)
    }

    /// Disarm tracing while retaining captured records for subsequent `show`.
    /// Closes commit admission on the retained trace generation and quiesces
    /// in-flight slot writers so post-stop snapshots remain stable (#20707).
    pub(crate) fn disarm_with_mask(&self, shared_mask: Option<&AtomicU8>) {
        let cur = self.armed_session.load(Ordering::Acquire);
        let active = self.active.load_full();
        if let Some(ref active) = active
            && (cur == 0 || active.session_id == cur)
        {
            active.close_admissions();
        }
        if cur != 0 {
            self.disarm_if_session(cur, shared_mask);
        }
        if let Some(active) = active
            && (cur == 0 || active.session_id == cur)
        {
            active.close_and_quiesce();
        }
    }

    /// Check wall-clock timeout or budget exhaustion and auto-disarm if expired.
    /// Non-blocking so it is safe to call from AF_XDP worker threads (#20707);
    /// control-thread `disarm_with_mask` / `snapshot_with_mask` quiesce in-flight commits.
    #[inline]
    pub(crate) fn check_expiry_with_mask(
        &self,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> bool {
        let sid = self.armed_session.load(Ordering::Acquire);
        if sid == 0 {
            return false;
        }
        let Some(active) = self.active.load_full() else {
            self.disarm_if_session(sid, shared_mask);
            return false;
        };
        if active.session_id != sid {
            return false;
        }
        if now_ns >= active.deadline_ns
            || active.next_slot.load(Ordering::Acquire) >= active.max_packets as u64
        {
            active.close_admissions();
            self.disarm_if_session(sid, shared_mask);
            return false;
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn check_expiry(&self, now_ns: u64) -> bool {
        self.check_expiry_with_mask(now_ns, None)
    }

    /// Hot-path filter check: returns `Some(PacketTraceBuilder)` only when armed,
    /// unexpired, within budget, and matching the configured trace filter.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn maybe_start_packet_with_mask(
        &self,
        now_ns: u64,
        worker_id: u32,
        ingress_ifindex: i32,
        physical_ingress_ifindex: i32,
        ingress_queue: u32,
        vlan_id: u16,
        ingress_zone_id: u32,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        pkt_len: u16,
        shared_mask: Option<&AtomicU8>,
    ) -> Option<PacketTraceBuilder> {
        let sid = self.armed_session.load(Ordering::Acquire);
        if sid == 0 {
            return None;
        }
        let guard = self.active.load();
        let active = guard.as_ref()?;
        if active.session_id != sid {
            return None;
        }
        if now_ns >= active.deadline_ns {
            active.close_admissions();
            self.disarm_if_session(sid, shared_mask);
            return None;
        }
        if active.next_slot.load(Ordering::Relaxed) >= active.max_packets as u64 {
            active.close_admissions();
            self.disarm_if_session(sid, shared_mask);
            return None;
        }
        if !active.filter.matches(
            ingress_ifindex,
            physical_ingress_ifindex,
            ingress_zone_id,
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
        ) {
            return None;
        }
        Some(PacketTraceBuilder::start(
            sid,
            now_ns,
            worker_id,
            ingress_ifindex,
            ingress_queue,
            vlan_id,
            ingress_zone_id,
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            pkt_len,
        ))
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn maybe_start_packet(
        &self,
        now_ns: u64,
        worker_id: u32,
        ingress_ifindex: i32,
        ingress_queue: u32,
        vlan_id: u16,
        ingress_zone_id: u32,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        pkt_len: u16,
    ) -> Option<PacketTraceBuilder> {
        self.maybe_start_packet_with_mask(
            now_ns,
            worker_id,
            ingress_ifindex,
            ingress_ifindex,
            ingress_queue,
            vlan_id,
            ingress_zone_id,
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            pkt_len,
            None,
        )
    }

    /// Commit a completed `TraceRecord` into the bounded pre-allocated ring,
    /// verifying both `active.session_id == expected_session_id` and that the
    /// session has not been closed/stopped (#20707) so neither replaced-session
    /// nor post-stop same-session builders can mutate a stopped snapshot.
    #[inline]
    pub(crate) fn commit_record_with_mask(
        &self,
        expected_session_id: u64,
        rec: &mut TraceRecord,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> bool {
        if self.armed_session.load(Ordering::Acquire) != expected_session_id {
            return false;
        }
        let guard = self.active.load();
        let Some(active) = guard.as_ref() else {
            self.disarm_if_session(expected_session_id, shared_mask);
            return false;
        };
        if active.session_id != expected_session_id {
            return false;
        }
        if now_ns >= active.deadline_ns {
            active.close_admissions();
            self.disarm_if_session(expected_session_id, shared_mask);
            return false;
        }
        let Some(_commit_guard) = active.try_enter_commit() else {
            return false;
        };
        let idx = active.next_slot.fetch_add(1, Ordering::AcqRel);
        if idx >= active.max_packets as u64 {
            active.close_admissions();
            self.disarm_if_session(expected_session_id, shared_mask);
            return false;
        }
        rec.seq = idx + 1;
        active.slots[idx as usize].write_record(rec);
        if idx + 1 >= active.max_packets as u64 {
            active.close_admissions();
            self.disarm_if_session(expected_session_id, shared_mask);
        }
        true
    }

    /// Snapshot all committed trace records (control thread only).
    pub(crate) fn snapshot_with_mask(
        &self,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> TraceSnapshot {
        let Some(active) = self.active.load_full() else {
            return TraceSnapshot::default();
        };
        let armed = self.check_expiry_with_mask(now_ns, shared_mask);
        // #20707: quiesce any in-flight slot commits before reading a stopped
        // session so post-expiry / post-stop snapshots are complete and immutable.
        if !armed || self.armed_session.load(Ordering::Acquire) != active.session_id {
            active.close_and_quiesce();
        }
        let claimed = (active.next_slot.load(Ordering::Acquire) as usize).min(active.max_packets);
        let mut records = Vec::with_capacity(claimed);
        for slot in &active.slots[..claimed] {
            if let Some(rec) = slot.try_read_record() {
                records.push(rec);
            }
        }
        records.sort_unstable_by_key(|r| r.seq);
        TraceSnapshot {
            session_id: active.session_id,
            armed,
            max_packets: active.max_packets as u32,
            captured_packets: records.len() as u32,
            remaining_ms: if armed {
                active.deadline_ns.saturating_sub(now_ns) / 1_000_000
            } else {
                0
            },
            records,
        }
    }

    #[cfg(test)]
    pub(crate) fn snapshot(&self, now_ns: u64) -> TraceSnapshot {
        self.snapshot_with_mask(now_ns, None)
    }
}

#[cfg(test)]
#[path = "trace_tests.rs"]
mod tests;
