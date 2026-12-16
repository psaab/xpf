//! Lock-free intent-based weighted forwarding groups and policy evaluation.
//!
//! Zero hot-path locks and zero hot-path heap allocations:
//! - Read-only compiled policy/group/member metadata is completely separated
//!   from cache-line-padded atomic counters (`#[repr(align(64))]`) so packet
//!   forwarding never dirties shared read-only cache lines.
//! - Counters are preserved across `install_program` reloads whenever member
//!   IDs or group names match.
//! - Eligibility tables live in a separate `ArcSwap<EligTableStore>` updated
//!   via `rcu` so BGP/BMP churn never drops concurrent table updates or
//!   rebuilds the forwarding program.
//! - Flow-pinned decisions fit in a single 2-byte `FwdDecision` (`u16`), with
//!   bit 15 carrying the late-DPI `APP_BOUND` flag.

use super::elig::EligTableStore;
#[cfg(test)]
use super::elig::{EligReason, EligState};
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const DECISION_UNDECIDED: u16 = 0;
pub(crate) const DECISION_USE_FIB: u16 = 1;
pub(crate) const DECISION_USE_DROP: u16 = 2;
pub(crate) const DECISION_FALLBACK_FIB: u16 = 3;
pub(crate) const MEMBER_BASE_ID: u16 = 4;
pub(crate) const DECISION_APP_BOUND: u16 = 0x8000;
pub(crate) const MEMBER_MAX_ID: u16 = DECISION_APP_BOUND - 1;

const DEFAULT_BUCKETS: usize = 64;
const MAX_BUCKETS: usize = 4096;

/// Cache-line-padded atomic counter to eliminate false sharing across workers.
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct PaddedAtomicU64(AtomicU64);

impl PaddedAtomicU64 {
    #[inline]
    fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }

    #[inline]
    pub(crate) fn add(&self, delta: u64) {
        self.0.fetch_add(delta, Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn load(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

const MEMBER_COUNTER_SHARDS: usize = 16;

/// One cache-line-isolated worker shard for member forwarded traffic counters (#19648).
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct MemberCounterShard {
    pkts: AtomicU64,
    bytes: AtomicU64,
}

/// Worker-sharded, cache-line-isolated member packet/byte counters preserved
/// across program reloads (#19648). Each worker updates only its own 64-byte
/// aligned shard directly inside the `Arc<MemberCounters>` allocation (zero
/// extra pointer indirection, zero cross-worker cache-line contention).
#[repr(align(64))]
#[derive(Debug)]
pub(crate) struct MemberCounters {
    shards: [MemberCounterShard; MEMBER_COUNTER_SHARDS],
}

impl Default for MemberCounters {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| MemberCounterShard::default()),
        }
    }
}

impl MemberCounters {
    #[inline]
    fn add_shard(&self, worker_idx: usize, bytes: u64) {
        let shard = &self.shards[worker_idx & (MEMBER_COUNTER_SHARDS - 1)];
        shard.pkts.fetch_add(1, Ordering::Relaxed);
        shard.bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    fn snapshot(&self) -> (u64, u64) {
        let mut pkts = 0u64;
        let mut bytes = 0u64;
        for shard in self.shards.iter() {
            pkts = pkts.saturating_add(shard.pkts.load(Ordering::Relaxed));
            bytes = bytes.saturating_add(shard.bytes.load(Ordering::Relaxed));
        }
        (pkts, bytes)
    }
}

/// Cache-line-isolated group counters preserved across reloads.
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct GroupCounters {
    pub(crate) hits: AtomicU64,
    pub(crate) fallbacks: AtomicU64,
    pub(crate) drops: AtomicU64,
}

/// Cache-line-isolated engine-wide counters preserved across reloads.
#[derive(Debug, Default)]
pub(crate) struct EngineCounters {
    pub(crate) redecided: PaddedAtomicU64,
    pub(crate) app_resteered: PaddedAtomicU64,
    pub(crate) app_rewalks: PaddedAtomicU64,
    pub(crate) no_member_drops: PaddedAtomicU64,
}

/// Snapshot of dataplane counters returned by `forwarding_groups_stats`.
#[derive(Debug, Clone, Default)]
pub(crate) struct StatsSnapshot {
    pub(crate) redecided: u64,
    pub(crate) app_resteered: u64,
    pub(crate) app_rewalks: u64,
    pub(crate) no_member_drops: u64,
    pub(crate) groups: Vec<GroupStatsSnapshot>,
    pub(crate) members: Vec<MemberStatsSnapshot>,
    pub(crate) terms: Vec<TermStatsSnapshot>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct TermStatsSnapshot {
    pub(crate) policy: String,
    pub(crate) term: String,
    pub(crate) hits: u64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct GroupStatsSnapshot {
    pub(crate) name: String,
    pub(crate) hits: u64,
    pub(crate) fallbacks: u64,
    pub(crate) drops: u64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct MemberStatsSnapshot {
    pub(crate) id: u16,
    pub(crate) pkts: u64,
    pub(crate) bytes: u64,
}

/// Packed 16-bit forwarding decision stored on each session record.
/// Low 15 bits = decision/member ID; bit 15 = `APP_BOUND` flag.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct FwdDecision(pub(crate) u16);

impl FwdDecision {
    pub(crate) const UNDECIDED: Self = Self(DECISION_UNDECIDED);

    #[inline]
    pub(crate) const fn pack(dec: u16, app_bound: bool) -> Self {
        let raw = if app_bound {
            (dec & MEMBER_MAX_ID) | DECISION_APP_BOUND
        } else {
            dec & MEMBER_MAX_ID
        };
        Self(raw)
    }

    #[inline]
    pub(crate) const fn decision(self) -> u16 {
        self.0 & !DECISION_APP_BOUND
    }

    #[inline]
    pub(crate) const fn app_bound(self) -> bool {
        (self.0 & DECISION_APP_BOUND) != 0
    }

    #[inline]
    pub(crate) const fn is_undecided(self) -> bool {
        self.decision() == DECISION_UNDECIDED
    }

    /// Provisional fallback decisions (`USE_DROP` / `FALLBACK_FIB`) re-evaluate
    /// on subsequent packets so flows recover automatically when a member comes
    /// back into service.
    #[inline]
    pub(crate) const fn is_provisional(self) -> bool {
        let d = self.decision();
        d == DECISION_USE_DROP || d == DECISION_FALLBACK_FIB
    }

    #[inline]
    pub(crate) const fn member_id(self) -> Option<u16> {
        let d = self.decision();
        if d >= MEMBER_BASE_ID { Some(d) } else { None }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FallbackAction {
    Fib,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PortRange {
    pub(crate) min: u16,
    pub(crate) max: u16,
}

impl PortRange {
    #[inline]
    fn matches(self, port: u16) -> bool {
        if self.min == 0 && self.max == 0 {
            return true;
        }
        let hi = if self.max == 0 { self.min } else { self.max };
        port >= self.min && port <= hi
    }
}

/// Resolved forwarding member specification supplied by the control plane.
#[derive(Debug, Clone)]
pub(crate) struct MemberSpec {
    pub(crate) id: u16,
    pub(crate) name: String,
    pub(crate) next_hop: Option<IpAddr>,
    pub(crate) egress_ifindex: i32,
    pub(crate) weight: u16,
    /// `live`: existing pinned flows may keep using this member (true for active, degraded, draining).
    pub(crate) live: bool,
    /// `eligible`: new flows may be steered to this member (false for draining, disabled, down).
    pub(crate) eligible: bool,
    pub(crate) elig_tab: u8,
    pub(crate) elig_bit: u32,
}

/// Resolved forwarding group specification.
#[derive(Debug, Clone)]
pub(crate) struct GroupSpec {
    pub(crate) name: String,
    pub(crate) fallback: FallbackAction,
    pub(crate) gated: bool,
    pub(crate) members: Vec<MemberSpec>,
}

/// One term in a forwarding policy.
#[derive(Debug, Clone)]
pub(crate) struct TermSpec {
    pub(crate) name: String,
    pub(crate) src_prefixes: Vec<IpNet>,
    pub(crate) dst_prefixes: Vec<IpNet>,
    pub(crate) protocols: Vec<u8>,
    pub(crate) src_ports: Vec<PortRange>,
    pub(crate) dst_ports: Vec<PortRange>,
    /// Optional L7/DPI application IDs (0 = unset/ignored).
    pub(crate) app_ids: Vec<u32>,
    /// Index into `ProgramSpec::groups`, or `None` for explicit `then fib`.
    pub(crate) group_index: Option<usize>,
}

/// One compiled forwarding policy attached to one or more ingress ifindexes.
#[derive(Debug, Clone)]
pub(crate) struct PolicySpec {
    pub(crate) name: String,
    pub(crate) ingress_ifindexes: Vec<i32>,
    pub(crate) terms: Vec<TermSpec>,
}

/// Complete compiled forwarding-groups program specification.
#[derive(Debug, Clone, Default)]
pub(crate) struct ProgramSpec {
    pub(crate) groups: Vec<GroupSpec>,
    pub(crate) policies: Vec<PolicySpec>,
}

/// Packet 5-tuple + optional DPI application classification.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PacketTuple {
    pub(crate) ingress_ifindex: i32,
    pub(crate) src_ip: IpAddr,
    pub(crate) dst_ip: IpAddr,
    pub(crate) proto: u8,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) app_id: u32,
}

impl PacketTuple {
    #[inline]
    pub(crate) fn has_l4(&self) -> bool {
        self.proto == 6 || self.proto == 17
    }

    #[inline]
    pub(crate) fn same_family(&self) -> bool {
        self.src_ip.is_ipv4() == self.dst_ip.is_ipv4()
    }

    #[inline]
    pub(crate) fn flow_hash(&self) -> u32 {
        let has_l4 = self.has_l4();
        match (self.src_ip, self.dst_ip) {
            (IpAddr::V4(s), IpAddr::V4(d)) => flow_hash4(
                u32::from(s),
                u32::from(d),
                self.proto,
                has_l4,
                self.src_port,
                self.dst_port,
            ),
            (IpAddr::V6(s), IpAddr::V6(d)) => flow_hash6(
                s.octets(),
                d.octets(),
                self.proto,
                has_l4,
                self.src_port,
                self.dst_port,
            ),
            _ => 0,
        }
    }
}

/// Deterministic 32-bit IPv4 5-tuple hash. Bit-for-bit identical to Go `pkg/forwarding.FlowHash4`.
#[inline]
pub(crate) fn flow_hash4(
    src: u32,
    dst: u32,
    proto: u8,
    has_l4: bool,
    sport: u16,
    dport: u16,
) -> u32 {
    let mut h = 0x9e37_79b9u32;
    h = mix32(h ^ src);
    h = mix32(h ^ dst);
    let ports = if has_l4 {
        ((sport as u32) << 16) | (dport as u32)
    } else {
        0
    };
    h = mix32(h ^ ports);
    mix32(h ^ (proto as u32))
}

/// Deterministic 32-bit IPv6 5-tuple hash. Bit-for-bit identical to Go `pkg/forwarding.FlowHash6`.
#[inline]
pub(crate) fn flow_hash6(
    src: [u8; 16],
    dst: [u8; 16],
    proto: u8,
    has_l4: bool,
    sport: u16,
    dport: u16,
) -> u32 {
    let mut h = 0x9e37_79b9u32;
    for chunk in src.chunks_exact(4) {
        let w = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        h = mix32(h ^ w);
    }
    for chunk in dst.chunks_exact(4) {
        let w = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        h = mix32(h ^ w);
    }
    let ports = if has_l4 {
        ((sport as u32) << 16) | (dport as u32)
    } else {
        0
    };
    h = mix32(h ^ ports);
    mix32(h ^ (proto as u32))
}

#[inline]
fn mix32(mut x: u32) -> u32 {
    x ^= x >> 16;
    x = x.wrapping_mul(0x85eb_ca6b);
    x ^= x >> 13;
    x = x.wrapping_mul(0xc2b2_ae35);
    x ^ (x >> 16)
}

/// Largest-remainder weighted bucket apportionment (floor 1 bucket per eligible member).
/// When all weights are equal, returns `ids` directly so non-power-of-two member
/// counts experience zero modulo bucket skew.
pub(crate) fn build_buckets(ids: &[u16], weights: &[u16]) -> Vec<u16> {
    if ids.is_empty() {
        return Vec::new();
    }
    if ids.len() == 1 {
        return vec![ids[0]];
    }
    let mut eff = Vec::with_capacity(ids.len());
    let mut sum = 0usize;
    let mut all_equal = true;
    let mut first_w = 0usize;
    for (i, _) in ids.iter().enumerate() {
        let w = weights.get(i).copied().unwrap_or(1).max(1) as usize;
        eff.push(w);
        sum += w;
        if i == 0 {
            first_w = w;
        } else if w != first_w {
            all_equal = false;
        }
    }
    if all_equal {
        return ids.to_vec();
    }

    let mut n = DEFAULT_BUCKETS;
    while n < sum && n < MAX_BUCKETS {
        n *= 2;
    }
    if n < ids.len() {
        n = ids.len();
    }

    let mut counts = vec![0usize; ids.len()];
    let mut rem = vec![0isize; ids.len()];
    let mut assigned = 0usize;
    for (i, &w) in eff.iter().enumerate() {
        let mut q = (n * w) / sum;
        let mut r = ((n * w) % sum) as isize;
        if q == 0 {
            q = 1;
            r = 0;
        }
        counts[i] = q;
        rem[i] = r;
        assigned += q;
    }
    while assigned < n {
        let mut best = 0usize;
        for i in 1..ids.len() {
            if rem[i] > rem[best] {
                best = i;
            }
        }
        counts[best] += 1;
        rem[best] = -1;
        assigned += 1;
    }
    while assigned > n {
        let mut best: Option<usize> = None;
        for i in 0..ids.len() {
            if counts[i] > 1 && best.map_or(true, |b| counts[i] > counts[b]) {
                best = Some(i);
            }
        }
        let Some(b) = best else { break };
        counts[b] -= 1;
        assigned -= 1;
    }

    let mut out = Vec::with_capacity(assigned);
    for (i, &c) in counts.iter().enumerate() {
        for _ in 0..c {
            out.push(ids[i]);
        }
    }
    out
}

/// Read-only compiled egress member metadata (no atomics in hot read struct).
#[derive(Debug)]
pub(crate) struct CompiledMember {
    pub(crate) id: u16,
    #[cfg(test)]
    pub(crate) name: String,
    pub(crate) next_hop: Option<IpAddr>,
    pub(crate) egress_ifindex: i32,
    pub(crate) live: bool,
    pub(crate) can_v4: bool,
    pub(crate) can_v6: bool,
    pub(crate) elig_tab: u8,
    pub(crate) elig_bit: u32,
}

impl CompiledMember {
    #[inline]
    pub(crate) fn supports_family(&self, dst: IpAddr) -> bool {
        match dst {
            IpAddr::V4(_) => self.can_v4,
            IpAddr::V6(_) => self.can_v6,
        }
    }
}

/// Read-only compiled forwarding group (atomics live separately in `group_counters`).
#[derive(Debug)]
pub(crate) struct CompiledGroup {
    pub(crate) name: String,
    pub(crate) fallback_drop: bool,
    pub(crate) gated: bool,
    pub(crate) members: Vec<u16>,
    pub(crate) buckets4: Vec<u16>,
    pub(crate) buckets6: Vec<u16>,
    pub(crate) sel4: Vec<u16>,
    pub(crate) sel_w4: Vec<u16>,
    pub(crate) sel6: Vec<u16>,
    pub(crate) sel_w6: Vec<u16>,
}

/// Read-only compiled policy term (atomics live separately in `term_counters`).
#[derive(Debug)]
struct CompiledTerm {
    name: String,
    src_prefixes: Vec<IpNet>,
    dst_prefixes: Vec<IpNet>,
    protocols: Vec<u8>,
    src_ports: Vec<PortRange>,
    dst_ports: Vec<PortRange>,
    app_ids: Vec<u32>,
    group_index: Option<usize>,
    counter_idx: usize,
}

impl CompiledTerm {
    #[inline]
    fn matches(&self, pkt: &PacketTuple) -> bool {
        if !self.src_prefixes.is_empty()
            && !self.src_prefixes.iter().any(|p| p.contains(&pkt.src_ip))
        {
            return false;
        }
        if !self.dst_prefixes.is_empty()
            && !self.dst_prefixes.iter().any(|p| p.contains(&pkt.dst_ip))
        {
            return false;
        }
        if !self.protocols.is_empty() && !self.protocols.contains(&pkt.proto) {
            return false;
        }
        if !self.src_ports.is_empty()
            && (!pkt.has_l4() || !self.src_ports.iter().any(|r| r.matches(pkt.src_port)))
        {
            return false;
        }
        if !self.dst_ports.is_empty()
            && (!pkt.has_l4() || !self.dst_ports.iter().any(|r| r.matches(pkt.dst_port)))
        {
            return false;
        }
        if !self.app_ids.is_empty() && (pkt.app_id == 0 || !self.app_ids.contains(&pkt.app_id)) {
            return false;
        }
        true
    }
}

#[derive(Debug)]
struct CompiledPolicy {
    name: String,
    terms: Vec<CompiledTerm>,
    has_apps: bool,
}

/// Forwarding verdict produced by `CompiledForwardingProgram::evaluate_packet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForwardingVerdict {
    /// Route normally via FIB (no policy attached, no term matched, or `fallback fib`).
    Fib,
    /// Drop packet (`fallback drop` with zero eligible members).
    Drop,
    /// Steer packet to the selected egress member.
    Member {
        member_id: u16,
        egress_ifindex: i32,
        next_hop: Option<IpAddr>,
    },
}

/// Complete hot-path evaluation outcome (verdict + updated flow-pinned decision).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EvalOutcome {
    pub(crate) verdict: ForwardingVerdict,
    pub(crate) decision: FwdDecision,
    pub(crate) updated_pin: bool,
}

/// Dry-run explainability result for one member.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct ExplainMemberOutcome {
    pub(crate) id: u16,
    pub(crate) name: String,
    pub(crate) live: bool,
    pub(crate) candidate: bool,
    pub(crate) chosen: bool,
    pub(crate) elig_reason: EligReason,
}

/// Dry-run explainability result for one 5-tuple.
#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct ExplainOutcome {
    pub(crate) policy: Option<String>,
    pub(crate) term: Option<String>,
    pub(crate) group: Option<String>,
    pub(crate) verdict: ForwardingVerdict,
    pub(crate) elig_state: EligState,
    pub(crate) members: Vec<ExplainMemberOutcome>,
}

/// Immutable compiled forwarding-groups program stored behind `ArcSwap`.
/// Read-only metadata arrays are kept strictly separate from cache-line-padded
/// counter stores.
#[derive(Debug)]
pub(crate) struct CompiledForwardingProgram {
    members: Vec<Option<CompiledMember>>,
    member_counters: Vec<Option<Arc<MemberCounters>>>,
    groups: Vec<CompiledGroup>,
    group_counters: Vec<Arc<GroupCounters>>,
    policies: Vec<CompiledPolicy>,
    term_counters: Vec<Arc<PaddedAtomicU64>>,
    /// Linear small map `(ingress_ifindex, policy_idx)` — zero hashing overhead
    /// and cache-line friendly for typical interface attachment counts.
    ifindex_policies: Vec<(i32, usize)>,
    counters: Arc<EngineCounters>,
}

impl CompiledForwardingProgram {
    pub(crate) fn compile(
        spec: &ProgramSpec,
        prev: Option<&CompiledForwardingProgram>,
    ) -> Option<Self> {
        if spec.policies.is_empty() {
            return None;
        }
        let mut max_id = MEMBER_BASE_ID as usize;
        for g in &spec.groups {
            for m in &g.members {
                if m.id >= MEMBER_BASE_ID && m.id <= MEMBER_MAX_ID {
                    max_id = max_id.max(m.id as usize);
                }
            }
        }
        let mut members: Vec<Option<CompiledMember>> = Vec::with_capacity(max_id + 1);
        members.resize_with(max_id + 1, || None);
        let mut member_counters: Vec<Option<Arc<MemberCounters>>> = Vec::with_capacity(max_id + 1);
        member_counters.resize_with(max_id + 1, || None);

        // Preserve prior group counters by name, member counters by ID, and
        // term counters by (policy, term) across reloads.
        let mut prev_group_counters: HashMap<&str, Arc<GroupCounters>> = HashMap::new();
        let mut prev_term_counters: HashMap<(&str, &str), Arc<PaddedAtomicU64>> = HashMap::new();
        if let Some(old) = prev {
            for (idx, og) in old.groups.iter().enumerate() {
                if let Some(c) = old.group_counters.get(idx) {
                    prev_group_counters.insert(og.name.as_str(), Arc::clone(c));
                }
            }
            for op in &old.policies {
                for ot in &op.terms {
                    if let Some(c) = old.term_counters.get(ot.counter_idx) {
                        prev_term_counters
                            .insert((op.name.as_str(), ot.name.as_str()), Arc::clone(c));
                    }
                }
            }
        }

        let mut groups = Vec::with_capacity(spec.groups.len());
        let mut group_counters = Vec::with_capacity(spec.groups.len());
        for g in &spec.groups {
            let mut g_members = Vec::with_capacity(g.members.len());
            let mut elig4 = Vec::new();
            let mut w4 = Vec::new();
            let mut elig6 = Vec::new();
            let mut w6 = Vec::new();

            for m in &g.members {
                if m.id < MEMBER_BASE_ID || m.id > MEMBER_MAX_ID {
                    continue;
                }
                let (can_v4, can_v6) = match m.next_hop {
                    Some(IpAddr::V4(_)) => (true, false),
                    Some(IpAddr::V6(_)) => (false, true),
                    None => (true, true), // tunnel / point-to-point interface carries both
                };
                if members[m.id as usize].is_none() {
                    let existing_ctr = prev
                        .and_then(|old| old.member_counters.get(m.id as usize))
                        .and_then(|c| c.as_ref())
                        .map(Arc::clone)
                        .unwrap_or_else(|| Arc::new(MemberCounters::default()));
                    member_counters[m.id as usize] = Some(existing_ctr);
                    members[m.id as usize] = Some(CompiledMember {
                        id: m.id,
                        #[cfg(test)]
                        name: m.name.clone(),
                        next_hop: m.next_hop,
                        egress_ifindex: m.egress_ifindex,
                        live: m.live,
                        can_v4,
                        can_v6,
                        elig_tab: m.elig_tab,
                        elig_bit: m.elig_bit,
                    });
                }
                g_members.push(m.id);
                // Enforce both `eligible` AND `live` so a non-live member can
                // never enter the candidate selection buckets.
                if m.eligible && m.live {
                    let w = m.weight.max(1);
                    if can_v4 {
                        elig4.push(m.id);
                        w4.push(w);
                    }
                    if can_v6 {
                        elig6.push(m.id);
                        w6.push(w);
                    }
                }
            }

            let (buckets4, buckets6, sel4, sel_w4, sel6, sel_w6) = if g.gated {
                (Vec::new(), Vec::new(), elig4, w4, elig6, w6)
            } else {
                let b4 = build_buckets(&elig4, &w4);
                let b6 = build_buckets(&elig6, &w6);
                (b4, b6, Vec::new(), Vec::new(), Vec::new(), Vec::new())
            };

            let _ = &g_members;
            let ctr = prev_group_counters
                .get(g.name.as_str())
                .map(Arc::clone)
                .unwrap_or_else(|| Arc::new(GroupCounters::default()));
            group_counters.push(ctr);
            groups.push(CompiledGroup {
                name: g.name.clone(),
                fallback_drop: g.fallback == FallbackAction::Drop,
                gated: g.gated,
                members: g_members,
                buckets4,
                buckets6,
                sel4,
                sel_w4,
                sel6,
                sel_w6,
            });
        }

        let mut policies = Vec::with_capacity(spec.policies.len());
        let mut term_counters = Vec::new();
        let mut ifindex_policies = Vec::new();
        for p in &spec.policies {
            let p_idx = policies.len();
            let mut has_apps = false;
            let mut terms = Vec::with_capacity(p.terms.len());
            for t in &p.terms {
                if !t.app_ids.is_empty() {
                    has_apps = true;
                }
                let counter_idx = term_counters.len();
                let tctr = prev_term_counters
                    .get(&(p.name.as_str(), t.name.as_str()))
                    .map(Arc::clone)
                    .unwrap_or_else(|| Arc::new(PaddedAtomicU64::new(0)));
                term_counters.push(tctr);
                terms.push(CompiledTerm {
                    name: t.name.clone(),
                    src_prefixes: t.src_prefixes.clone(),
                    dst_prefixes: t.dst_prefixes.clone(),
                    protocols: t.protocols.clone(),
                    src_ports: t.src_ports.clone(),
                    dst_ports: t.dst_ports.clone(),
                    app_ids: t.app_ids.clone(),
                    group_index: t.group_index.filter(|&gi| gi < groups.len()),
                    counter_idx,
                });
            }
            for &ifidx in &p.ingress_ifindexes {
                ifindex_policies.push((ifidx, p_idx));
            }
            policies.push(CompiledPolicy {
                name: p.name.clone(),
                terms,
                has_apps,
            });
        }
        if ifindex_policies.is_empty() {
            return None;
        }

        let counters = prev
            .map(|old| Arc::clone(&old.counters))
            .unwrap_or_else(|| Arc::new(EngineCounters::default()));

        Some(Self {
            members,
            member_counters,
            groups,
            group_counters,
            policies,
            term_counters,
            ifindex_policies,
            counters,
        })
    }

    #[inline]
    fn policy_for_ifindex(&self, ifindex: i32) -> Option<&CompiledPolicy> {
        for &(ifx, idx) in &self.ifindex_policies {
            if ifx == ifindex {
                return self.policies.get(idx);
            }
        }
        None
    }

    #[inline]
    pub(crate) fn has_policy_for_ifindex(&self, ifindex: i32) -> bool {
        self.policy_for_ifindex(ifindex).is_some()
    }

    /// #20176: find any locally attached forwarding-policy ingress ifindex that
    /// belongs to `zone_id` when an HA-imported session's peer ingress ifindex
    /// differs numerically from this node's local ifindex.
    #[inline]
    pub(crate) fn policy_ifindex_for_zone(
        &self,
        zone_of: impl Fn(i32) -> Option<u32>,
        zone_id: u32,
    ) -> Option<i32> {
        if zone_id == 0 {
            return None;
        }
        for &(ifx, _) in &self.ifindex_policies {
            if zone_of(ifx) == Some(zone_id) {
                return Some(ifx);
            }
        }
        None
    }

    #[inline]
    pub(crate) fn is_decision_usable(
        &self,
        dec: FwdDecision,
        dst: IpAddr,
        elig: &EligTableStore,
    ) -> bool {
        self.member_usable(dec, dst, elig)
    }

    /// #19983: if `dec` pins a forwarding-group member that is still usable
    /// (live & BMP-eligible, including draining), return its `(egress_ifindex,
    /// next_hop)` so stale-generation re-resolution stays pinned to the member
    /// rather than falling back to ordinary FIB.
    #[inline]
    pub(crate) fn pinned_member_if_usable(
        &self,
        dec: FwdDecision,
        dst: IpAddr,
        elig: &EligTableStore,
    ) -> Option<(i32, Option<IpAddr>)> {
        let member_id = dec.member_id()?;
        if !self.member_usable(dec, dst, elig) {
            return None;
        }
        self.member(member_id)
            .map(|m| (m.egress_ifindex, m.next_hop))
    }

    /// #20176 (X09-F6): evaluate local forwarding-group policy for an HA-synced
    /// or promoted session without trusting opaque peer numeric member IDs.
    /// When the matched local group contains a usable member whose `next_hop`
    /// or validated `egress_ifindex` matches the peer's chosen egress, preserve
    /// that exact uplink; otherwise select via the local group's policy walk.
    pub(crate) fn evaluate_for_ha_import(
        &self,
        pkt: &PacketTuple,
        peer_egress_ifindex: i32,
        peer_next_hop: Option<IpAddr>,
        app_final: bool,
        elig: &EligTableStore,
    ) -> Option<EvalOutcome> {
        if !pkt.same_family() {
            return None;
        }
        let pol = self.policy_for_ifindex(pkt.ingress_ifindex)?;
        let term = self.match_term(pol, pkt)?;
        let Some(g_idx) = term.group_index else {
            let dec = FwdDecision::pack(DECISION_USE_FIB, !pol.has_apps || app_final);
            return Some(EvalOutcome {
                verdict: ForwardingVerdict::Fib,
                decision: dec,
                updated_pin: true,
            });
        };
        if let Some(g) = self.groups.get(g_idx) {
            // #20176: two-pass peer uplink preservation so dual-gateway
            // same-ifindex members never alias gateway A onto gateway B:
            // Pass 1: exact `next_hop` match across all usable members.
            if peer_next_hop.is_some() {
                for &mid in &g.members {
                    let candidate = FwdDecision::pack(mid, !pol.has_apps || app_final);
                    if !self.member_usable(candidate, pkt.dst_ip, elig) {
                        continue;
                    }
                    if self.member(mid).is_some_and(|m| m.next_hop == peer_next_hop) {
                        return Some(EvalOutcome {
                            verdict: self.verdict_for(candidate),
                            decision: candidate,
                            updated_pin: true,
                        });
                    }
                }
            }
            // Pass 2: `egress_ifindex` fallback only when `peer_next_hop` is
            // absent or the member itself carries no explicit next-hop.
            if peer_egress_ifindex > 0 {
                for &mid in &g.members {
                    let candidate = FwdDecision::pack(mid, !pol.has_apps || app_final);
                    if !self.member_usable(candidate, pkt.dst_ip, elig) {
                        continue;
                    }
                    if self.member(mid).is_some_and(|m| {
                        m.egress_ifindex == peer_egress_ifindex
                            && (peer_next_hop.is_none() || m.next_hop.is_none())
                    }) {
                        return Some(EvalOutcome {
                            verdict: self.verdict_for(candidate),
                            decision: candidate,
                            updated_pin: true,
                        });
                    }
                }
            }
        }
        let raw = self.select_from_term(term, pkt, elig);
        let dec = FwdDecision::pack(raw, !pol.has_apps || app_final);
        Some(EvalOutcome {
            verdict: self.verdict_for(dec),
            decision: dec,
            updated_pin: true,
        })
    }

    #[inline]
    fn member(&self, id: u16) -> Option<&CompiledMember> {
        self.members.get(id as usize).and_then(|o| o.as_ref())
    }

    #[inline]
    fn member_usable(&self, dec: FwdDecision, dst: IpAddr, elig: &EligTableStore) -> bool {
        if dec.is_provisional() {
            return false;
        }
        let raw_dec = dec.decision();
        if raw_dec < MEMBER_BASE_ID {
            return raw_dec == DECISION_USE_FIB;
        }
        let Some(m) = self.member(raw_dec) else {
            return false;
        };
        if !m.live || !m.supports_family(dst) {
            return false;
        }
        if m.elig_bit == 0 {
            return true;
        }
        elig.view(m.elig_tab).eligible_for(m.elig_bit, dst)
    }

    /// Selects a weighted eligible member using at most ONE trie lookup per
    /// distinct routing table (not 2*M lookups across the candidate list).
    #[inline]
    fn pick_eligible(
        &self,
        g: &CompiledGroup,
        flow_hash: u32,
        dst: IpAddr,
        elig: &EligTableStore,
    ) -> u16 {
        let (sel, weights) = match dst {
            IpAddr::V4(_) => (g.sel4.as_slice(), g.sel_w4.as_slice()),
            IpAddr::V6(_) => (g.sel6.as_slice(), g.sel_w6.as_slice()),
        };
        if sel.is_empty() {
            return 0;
        }

        // Cache up to 4 distinct routing-table destination masks on the stack
        // (zero heap alloc; typical groups share 1 table -> 1 trie lookup total).
        let mut tab_cache = [(0u8, 0u32); 4];
        let mut tab_len = 0usize;
        let mut lookup_tab = |tab: u8| -> u32 {
            for &(t, mask) in &tab_cache[..tab_len] {
                if t == tab {
                    return mask;
                }
            }
            let mask = elig.view(tab).lookup_mask(dst);
            if tab_len < tab_cache.len() {
                tab_cache[tab_len] = (tab, mask);
                tab_len += 1;
            }
            mask
        };

        // Record per-slot eligibility in a stack bitmask for up to 64 members
        // (falls back to cached mask lookup if > 64).
        let mut elig_bits = 0u64;
        let mut total = 0u32;
        for (i, &id) in sel.iter().enumerate() {
            let Some(m) = self.member(id) else { continue };
            let ok = if m.elig_bit == 0 {
                true
            } else {
                (lookup_tab(m.elig_tab) & m.elig_bit) != 0
            };
            if ok {
                if i < 64 {
                    elig_bits |= 1u64 << i;
                }
                total += weights[i] as u32;
            }
        }
        if total == 0 {
            return 0;
        }
        let mut pick = flow_hash % total;
        for (i, &id) in sel.iter().enumerate() {
            let ok = if i < 64 {
                (elig_bits & (1u64 << i)) != 0
            } else if let Some(m) = self.member(id) {
                m.elig_bit == 0 || (lookup_tab(m.elig_tab) & m.elig_bit) != 0
            } else {
                false
            };
            if !ok {
                continue;
            }
            let w = weights[i] as u32;
            if pick < w {
                return id;
            }
            pick -= w;
        }
        sel.last().copied().unwrap_or(0)
    }

    #[inline]
    fn match_term<'a>(
        &self,
        pol: &'a CompiledPolicy,
        pkt: &PacketTuple,
    ) -> Option<&'a CompiledTerm> {
        pol.terms.iter().find(|term| term.matches(pkt))
    }

    #[inline]
    fn select_from_term(
        &self,
        term: &CompiledTerm,
        pkt: &PacketTuple,
        elig: &EligTableStore,
    ) -> u16 {
        self.term_counters[term.counter_idx].add(1);
        let Some(gi) = term.group_index else {
            return DECISION_USE_FIB;
        };
        let g = &self.groups[gi];
        let gctr = &self.group_counters[gi];
        let flow_hash = pkt.flow_hash();
        let chosen = if g.gated {
            self.pick_eligible(g, flow_hash, pkt.dst_ip, elig)
        } else {
            let buckets = match pkt.dst_ip {
                IpAddr::V4(_) => g.buckets4.as_slice(),
                IpAddr::V6(_) => g.buckets6.as_slice(),
            };
            if buckets.is_empty() {
                0
            } else {
                buckets[(flow_hash as usize) % buckets.len()]
            }
        };
        if chosen == 0 {
            if g.fallback_drop {
                gctr.drops.fetch_add(1, Ordering::Relaxed);
                self.counters.no_member_drops.add(1);
                return DECISION_USE_DROP;
            }
            gctr.fallbacks.fetch_add(1, Ordering::Relaxed);
            return DECISION_FALLBACK_FIB;
        }
        gctr.hits.fetch_add(1, Ordering::Relaxed);
        chosen
    }

    #[inline]
    fn walk_policy(&self, pol: &CompiledPolicy, pkt: &PacketTuple, elig: &EligTableStore) -> u16 {
        let Some(term) = self.match_term(pol, pkt) else {
            return DECISION_USE_FIB;
        };
        self.select_from_term(term, pkt, elig)
    }

    #[inline]
    fn verdict_for(&self, dec: FwdDecision) -> ForwardingVerdict {
        match dec.decision() {
            DECISION_USE_DROP => ForwardingVerdict::Drop,
            DECISION_UNDECIDED | DECISION_USE_FIB | DECISION_FALLBACK_FIB => ForwardingVerdict::Fib,
            id => match self.member(id) {
                Some(m) if m.live => ForwardingVerdict::Member {
                    member_id: m.id,
                    egress_ifindex: m.egress_ifindex,
                    next_hop: m.next_hop,
                },
                _ => ForwardingVerdict::Fib,
            },
        }
    }

    /// Account one successfully forwarded packet/frame against the selected
    /// member's worker-local counter shard (#19648). Never called at policy
    /// selection time so unresolved gateways or dropped frames add zero volume.
    #[inline]
    pub(crate) fn record_member_forwarded(
        &self,
        worker_idx: usize,
        member_id: u16,
        pkt_bytes: u64,
    ) {
        if let Some(Some(ctr)) = self.member_counters.get(member_id as usize) {
            ctr.add_shard(worker_idx, pkt_bytes);
        }
    }

    /// Hot-path packet/flow evaluation. Zero locks, zero heap allocations.
    #[inline]
    pub(crate) fn evaluate_packet(
        &self,
        pkt: &PacketTuple,
        _pkt_bytes: u64,
        standing: FwdDecision,
        app_final: bool,
        elig: &EligTableStore,
    ) -> EvalOutcome {
        if !pkt.same_family() {
            return EvalOutcome {
                verdict: ForwardingVerdict::Fib,
                decision: standing,
                updated_pin: false,
            };
        }
        let Some(pol) = self.policy_for_ifindex(pkt.ingress_ifindex) else {
            return EvalOutcome {
                verdict: ForwardingVerdict::Fib,
                decision: standing,
                updated_pin: false,
            };
        };

        // 1. Late-binding DPI application re-walk (at most once per flow).
        if !standing.is_undecided() && pol.has_apps && app_final && !standing.app_bound() {
            let still_usable = self.member_usable(standing, pkt.dst_ip, elig);
            if still_usable {
                self.counters.app_rewalks.add(1);
                // Guard established flows (including those on draining members):
                // only re-steer if an app-specific term matched after DPI finalized.
                if let Some(term) = self.match_term(pol, pkt) {
                    if !term.app_ids.is_empty() {
                        let raw = self.select_from_term(term, pkt, elig);
                        let next = FwdDecision::pack(raw, true);
                        if next.decision() != standing.decision() {
                            self.counters.app_resteered.add(1);
                        }
                        return EvalOutcome {
                            verdict: self.verdict_for(next),
                            decision: next,
                            updated_pin: true,
                        };
                    }
                }
                // No app-matching term applied: keep standing decision and mark APP_BOUND.
                let next = FwdDecision::pack(standing.decision(), true);
                return EvalOutcome {
                    verdict: self.verdict_for(next),
                    decision: next,
                    updated_pin: true,
                };
            }
            if !standing.is_provisional() {
                self.counters.redecided.add(1);
            }
            let raw = self.walk_policy(pol, pkt, elig);
            let next = FwdDecision::pack(raw, true);
            return EvalOutcome {
                verdict: self.verdict_for(next),
                decision: next,
                updated_pin: true,
            };
        }

        // 2. Established pinned flow whose member is still usable (including draining).
        if !standing.is_undecided() && self.member_usable(standing, pkt.dst_ip, elig) {
            return EvalOutcome {
                verdict: self.verdict_for(standing),
                decision: standing,
                updated_pin: false,
            };
        }

        // 3. New flow OR pinned member became unusable (down, disabled, eligibility withdrawn,
        //    or provisional fallback retrying).
        if !standing.is_undecided() && !standing.is_provisional() {
            self.counters.redecided.add(1);
        }
        let raw = self.walk_policy(pol, pkt, elig);
        let next = FwdDecision::pack(raw, !pol.has_apps || app_final);
        EvalOutcome {
            verdict: self.verdict_for(next),
            decision: next,
            updated_pin: true,
        }
    }

    /// Snapshot all engine, group, member, and term counters for control-socket observability.
    pub(crate) fn stats_snapshot(&self) -> StatsSnapshot {
        let mut out = StatsSnapshot {
            redecided: self.counters.redecided.load(),
            app_resteered: self.counters.app_resteered.load(),
            app_rewalks: self.counters.app_rewalks.load(),
            no_member_drops: self.counters.no_member_drops.load(),
            groups: Vec::with_capacity(self.groups.len()),
            members: Vec::new(),
            terms: Vec::with_capacity(self.term_counters.len()),
        };
        for (i, g) in self.groups.iter().enumerate() {
            let ctr = &self.group_counters[i];
            out.groups.push(GroupStatsSnapshot {
                name: g.name.clone(),
                hits: ctr.hits.load(Ordering::Relaxed),
                fallbacks: ctr.fallbacks.load(Ordering::Relaxed),
                drops: ctr.drops.load(Ordering::Relaxed),
            });
        }
        for (id, ctr_opt) in self.member_counters.iter().enumerate() {
            if let Some(ctr) = ctr_opt {
                let (pkts, bytes) = ctr.snapshot();
                out.members.push(MemberStatsSnapshot {
                    id: id as u16,
                    pkts,
                    bytes,
                });
            }
        }
        for p in &self.policies {
            for t in &p.terms {
                out.terms.push(TermStatsSnapshot {
                    policy: p.name.clone(),
                    term: t.name.clone(),
                    hits: self.term_counters[t.counter_idx].load(),
                });
            }
        }
        out
    }

    /// Dry-run policy explanation (does not mutate any counters).
    #[cfg(test)]
    pub(crate) fn explain(&self, pkt: &PacketTuple, elig: &EligTableStore) -> ExplainOutcome {
        let Some(pol) = self.policy_for_ifindex(pkt.ingress_ifindex) else {
            return ExplainOutcome {
                policy: None,
                term: None,
                group: None,
                verdict: ForwardingVerdict::Fib,
                elig_state: EligState::Off,
                members: Vec::new(),
            };
        };
        let Some(term) = pol.terms.iter().find(|t| t.matches(pkt)) else {
            return ExplainOutcome {
                policy: Some(pol.name.clone()),
                term: None,
                group: None,
                verdict: ForwardingVerdict::Fib,
                elig_state: EligState::Off,
                members: Vec::new(),
            };
        };
        let Some(gi) = term.group_index else {
            return ExplainOutcome {
                policy: Some(pol.name.clone()),
                term: Some(term.name.clone()),
                group: None,
                verdict: ForwardingVerdict::Fib,
                elig_state: EligState::Off,
                members: Vec::new(),
            };
        };
        let g = &self.groups[gi];
        let flow_hash = pkt.flow_hash();
        let chosen = if g.gated {
            self.pick_eligible(g, flow_hash, pkt.dst_ip, elig)
        } else {
            let buckets = match pkt.dst_ip {
                IpAddr::V4(_) => g.buckets4.as_slice(),
                IpAddr::V6(_) => g.buckets6.as_slice(),
            };
            if buckets.is_empty() {
                0
            } else {
                buckets[(flow_hash as usize) % buckets.len()]
            }
        };

        let mut elig_state = EligState::Off;
        let mut members_out = Vec::with_capacity(g.members.len());
        for &id in &g.members {
            let Some(m) = self.member(id) else { continue };
            let reason = elig.view(m.elig_tab).explain_for(m.elig_bit, pkt.dst_ip);
            if m.elig_bit != 0 {
                elig_state = elig.view(m.elig_tab).state;
            }
            let in_cands = if g.gated {
                let sel = match pkt.dst_ip {
                    IpAddr::V4(_) => &g.sel4,
                    IpAddr::V6(_) => &g.sel6,
                };
                sel.contains(&id) && reason.is_eligible()
            } else {
                let buckets = match pkt.dst_ip {
                    IpAddr::V4(_) => &g.buckets4,
                    IpAddr::V6(_) => &g.buckets6,
                };
                buckets.contains(&id)
            };
            members_out.push(ExplainMemberOutcome {
                id,
                name: m.name.clone(),
                live: m.live && m.supports_family(pkt.dst_ip),
                candidate: in_cands,
                chosen: chosen != 0 && id == chosen,
                elig_reason: reason,
            });
        }

        let verdict = if chosen != 0 {
            if let Some(m) = self.member(chosen) {
                ForwardingVerdict::Member {
                    member_id: m.id,
                    egress_ifindex: m.egress_ifindex,
                    next_hop: m.next_hop,
                }
            } else {
                ForwardingVerdict::Fib
            }
        } else if g.fallback_drop {
            ForwardingVerdict::Drop
        } else {
            ForwardingVerdict::Fib
        };

        ExplainOutcome {
            policy: Some(pol.name.clone()),
            term: Some(term.name.clone()),
            group: Some(g.name.clone()),
            verdict,
            elig_state,
            members: members_out,
        }
    }

    #[cfg(test)]
    pub(crate) fn group_stats(&self, group_idx: usize) -> Option<(u64, u64, u64)> {
        let ctr = self.group_counters.get(group_idx)?;
        Some((
            ctr.hits.load(Ordering::Relaxed),
            ctr.fallbacks.load(Ordering::Relaxed),
            ctr.drops.load(Ordering::Relaxed),
        ))
    }

    #[cfg(test)]
    pub(crate) fn member_stats(&self, member_id: u16) -> Option<(u64, u64)> {
        let ctr = self.member_counters.get(member_id as usize)?.as_ref()?;
        Some(ctr.snapshot())
    }

    #[cfg(test)]
    pub(crate) fn redecided(&self) -> u64 {
        self.counters.redecided.load()
    }

    #[cfg(test)]
    pub(crate) fn app_resteered(&self) -> u64 {
        self.counters.app_resteered.load()
    }
}
