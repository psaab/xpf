//! Paired virtual loopback / logical-tunnel (`lt-*`) in-dataplane forwarding
//! (#19587).
//!
//! Two paired logical-tunnel units (`lt-0/0/0.x` <-> `lt-0/0/0.y` via
//! `peer-unit`) act as a virtual crossover cable entirely inside
//! `userspace-dp` with zero kernel `veth` transitions. A packet forwarded out
//! end A undergoes a real routing hop (TTL/Hop-Limit decremented, L2 rewritten
//! with local/peer MACs, optional NAT applied) and re-enters on end B's
//! ingress path (VRF table, security zone, filters, policy) bounded by a strict
//! per-packet loop hop limit (`MAX_LOOPBACK_HOPS`), peer MTU, HA active RG
//! gating, and IPv4 TTL / IPv6 Hop-Limit expiry (with ICMP Time Exceeded).

use super::*;
use crate::afxdp::cos::redirect_pool::{self, PooledBuffer};
use crate::afxdp::frame::build_forwarded_frame_into_from_frame;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum number of virtual loopback (`lt-*`) re-injection hops permitted for
/// a single packet before the strict loop guard drops it.
pub(in crate::afxdp) const MAX_LOOPBACK_HOPS: u8 = 4;

/// Bit 4 of `UserspaceDpMeta::meta_flags` / `ForwardPacketMeta::meta_flags`:
/// marks a packet re-injected from a paired `lt-*` virtual loopback interface
/// so the poll loop preserves its TX-pool descriptor lifecycle WITHOUT applying
/// the `#10597 G5` WG-uncovered local-only fence (#19587).
pub(in crate::afxdp) const LOOPBACK_REINJECT_INGRESS_FLAG: u8 = 0x10;

/// Low nibble (`0x0F`) of `meta_flags` carries the per-packet `lt-*` hop count
/// (`0..=15`) across RX batches, PMech parking, and TX dispatch — zero TLS
/// state and zero cross-packet contamination (#19587).
pub(in crate::afxdp) const LOOPBACK_HOP_COUNT_MASK: u8 = 0x0F;

/// Bounded per-pass drain limit for queued `lt-*` re-injected packets inside a
/// single worker poll pass (avoids starving physical RX while draining bursts).
pub(in crate::afxdp) const MAX_LOOPBACK_DRAIN_PER_TICK: usize = 32;

/// Maximum queued per-worker virtual loopback reinject frames (bounds memory
/// under bursts/misconfiguration).
const MAX_WORKER_LOOPBACK_QUEUE: usize = 256;

/// Observable atomic drop counters for virtual loopback (`lt-*`) transit guards.
#[derive(Debug, Default)]
pub(in crate::afxdp) struct LoopbackDropCounters {
    pub(in crate::afxdp) admin_down: AtomicU64,
    pub(in crate::afxdp) ttl_expired: AtomicU64,
    pub(in crate::afxdp) hop_limit: AtomicU64,
    pub(in crate::afxdp) mtu_exceeded: AtomicU64,
    pub(in crate::afxdp) ha_inactive: AtomicU64,
    pub(in crate::afxdp) build_failed: AtomicU64,
    pub(in crate::afxdp) queue_full: AtomicU64,
    pub(in crate::afxdp) time_exceeded_generated: AtomicU64,
    pub(in crate::afxdp) ptb_generated: AtomicU64,
}

static LOOPBACK_DROP_COUNTERS: LoopbackDropCounters = LoopbackDropCounters {
    admin_down: AtomicU64::new(0),
    ttl_expired: AtomicU64::new(0),
    hop_limit: AtomicU64::new(0),
    mtu_exceeded: AtomicU64::new(0),
    ha_inactive: AtomicU64::new(0),
    build_failed: AtomicU64::new(0),
    queue_full: AtomicU64::new(0),
    time_exceeded_generated: AtomicU64::new(0),
    ptb_generated: AtomicU64::new(0),
};

#[inline]
pub(in crate::afxdp) fn loopback_drop_counters() -> &'static LoopbackDropCounters {
    &LOOPBACK_DROP_COUNTERS
}

thread_local! {
    /// Destructor-free per-worker queued length counter so `has_worker_loopback_reinject()`
    /// compiles to a single `fs:` TLS load with zero `RefCell::borrow()`, zero cross-core
    /// atomics, zero `.bss` false sharing, and zero thread-exit leak.
    static WORKER_LOOPBACK_QUEUED_LEN: Cell<usize> = const { Cell::new(0) };
    static WORKER_LOOPBACK_QUEUE: RefCell<VecDeque<(PooledBuffer, UserspaceDpMeta)>> =
        const { RefCell::new(VecDeque::new()) };
}

/// Fast O(1) check for queued `lt-*` reinject frames on the current worker.
#[inline(always)]
pub(in crate::afxdp) fn has_worker_loopback_reinject() -> bool {
    WORKER_LOOPBACK_QUEUED_LEN.with(|n| n.get() != 0)
}

/// Push a peer-bound pooled virtual loopback frame onto this worker's
/// in-process reinjection queue (zero kernel `veth` transition, zero heap
/// alloc, zero cross-thread lock).
pub(in crate::afxdp) fn enqueue_worker_loopback_reinject(
    frame: PooledBuffer,
    meta: UserspaceDpMeta,
) -> bool {
    WORKER_LOOPBACK_QUEUE.with(|q| {
        let mut q = q.borrow_mut();
        if q.len() >= MAX_WORKER_LOOPBACK_QUEUE {
            LOOPBACK_DROP_COUNTERS
                .queue_full
                .fetch_add(1, Ordering::Relaxed);
            redirect_pool::recycle(frame);
            return false;
        }
        q.push_back((frame, meta));
        WORKER_LOOPBACK_QUEUED_LEN.with(|n| n.set(q.len()));
        true
    })
}

/// Restore an unstaged loopback frame to the FRONT of the worker's FIFO
/// without invoking ordinary tail admission or queue-full accounting (#20623).
#[inline]
fn push_front_worker_loopback_reinject(frame: PooledBuffer, meta: UserspaceDpMeta) {
    WORKER_LOOPBACK_QUEUE.with(|q| {
        let mut q = q.borrow_mut();
        q.push_front((frame, meta));
        WORKER_LOOPBACK_QUEUED_LEN.with(|n| n.set(q.len()));
    });
}

/// Pop the next queued pooled virtual loopback frame for this worker's poll
/// loop. Hop count is carried per-packet in `meta.meta_flags`.
#[inline]
pub(in crate::afxdp) fn pop_worker_loopback_reinject() -> Option<(PooledBuffer, UserspaceDpMeta)> {
    WORKER_LOOPBACK_QUEUE.with(|q| {
        let mut q = q.borrow_mut();
        let item = q.pop_front();
        if item.is_some() {
            WORKER_LOOPBACK_QUEUED_LEN.with(|n| n.set(q.len()));
        }
        item
    })
}

/// Drain up to `MAX_LOOPBACK_DRAIN_PER_TICK` queued `lt-*` frames into a
/// caller-owned reusable scratch `Vec` (`binding.scratch.scratch_loopback_descs`,
/// zero stack footprint and zero heap allocation when unused), registering each
/// descriptor address in `binding.scratch.pmech_injected_replay_addrs` so the
/// poll epilogue returns it to `free_tx_frames` instead of the RX fill ring
/// (#19587).
#[cold]
#[inline(never)]
pub(in crate::afxdp) fn stage_worker_loopback_descs_into(
    out: &mut Vec<(XdpDesc, UserspaceDpMeta)>,
    free_tx_frames: &mut VecDeque<u64>,
    injected_replay_addrs: &mut Vec<u64>,
    area: &UmemAreaHandle,
    validation: ValidationState,
    held_pass: bool,
) {
    out.clear();
    if held_pass || !has_worker_loopback_reinject() {
        return;
    }
    while out.len() < MAX_LOOPBACK_DRAIN_PER_TICK {
        let Some((frame, mut meta)) = pop_worker_loopback_reinject() else {
            break;
        };
        if frame.len() > crate::afxdp::UMEM_FRAME_SIZE as usize {
            redirect_pool::recycle(frame);
            LOOPBACK_DROP_COUNTERS
                .mtu_exceeded
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }
        let Some(addr) = free_tx_frames.pop_front() else {
            // #20623: restore to the front so transient TX-pool exhaustion
            // never rotates same-flow packets out of FIFO order.
            push_front_worker_loopback_reinject(frame, meta);
            break;
        };
        let Some(dst) = (unsafe { area.area().slice_mut_unchecked(addr as usize, frame.len()) })
        else {
            free_tx_frames.push_back(addr);
            redirect_pool::recycle(frame);
            LOOPBACK_DROP_COUNTERS
                .build_failed
                .fetch_add(1, Ordering::Relaxed);
            continue;
        };
        dst.copy_from_slice(&frame);
        let frame_len = frame.len() as u32;
        redirect_pool::recycle(frame);
        // Stamp the active worker validation generations: ForwardPacketMeta
        // omits config_generation/fib_generation, so freshly re-injected lt-*
        // packets adopt the live worker's installed snapshot generation.
        meta.config_generation = validation.config_generation;
        meta.fib_generation = validation.fib_generation;
        injected_replay_addrs.push(addr);
        out.push((
            XdpDesc {
                addr,
                len: frame_len,
                options: 0,
            },
            meta,
        ));
    }
}

/// Test compatibility wrapper returning staged loopback descriptors by value.
#[cfg(test)]
pub(in crate::afxdp) fn stage_worker_loopback_descs(
    free_tx_frames: &mut VecDeque<u64>,
    injected_replay_addrs: &mut Vec<u64>,
    area: &UmemAreaHandle,
    validation: ValidationState,
    held_pass: bool,
) -> Vec<(XdpDesc, UserspaceDpMeta)> {
    let mut out = Vec::new();
    stage_worker_loopback_descs_into(
        &mut out,
        free_tx_frames,
        injected_replay_addrs,
        area,
        validation,
        held_pass,
    );
    out
}

/// Drain any leftover queued frames on the current thread (used by unit tests
/// to isolate thread-local state).
#[cfg(test)]
pub(in crate::afxdp) fn clear_worker_loopback_reinject_for_test() {
    WORKER_LOOPBACK_QUEUE.with(|q| {
        let mut q = q.borrow_mut();
        while let Some((buf, _)) = q.pop_front() {
            redirect_pool::recycle(buf);
        }
        WORKER_LOOPBACK_QUEUED_LEN.with(|n| n.set(0));
    });
}

/// Extract per-packet `lt-*` hop count from `meta_flags`.
#[inline]
pub(in crate::afxdp) fn loopback_hops_from_meta_flags(meta_flags: u8) -> u8 {
    if (meta_flags & LOOPBACK_REINJECT_INGRESS_FLAG) != 0 {
        meta_flags & LOOPBACK_HOP_COUNT_MASK
    } else {
        0
    }
}

/// Intercept a `PendingForwardRequest` whose egress is a paired `lt-*` virtual
/// loopback interface before it reaches any AF_XDP TX ring or kernel punt.
/// Returns `true` when the request was handled (re-injected or dropped by a
/// loopback guard) so the caller recycles the source frame and skips TX.
pub(in crate::afxdp) fn try_intercept_pending_loopback_forward(
    forwarding: &ForwardingState,
    ingress_binding: &mut BindingWorker,
    request: &PendingForwardRequest,
    forwarding_active_rgs: Option<&ForwardingActiveRgs>,
) -> bool {
    if forwarding
        .parity
        .loopback_peer(request.decision.resolution.egress_ifindex)
        .is_none()
    {
        return false;
    }
    let extra_hops = match &request.frame {
        PendingForwardFrame::PrebuiltTransit { ingress_meta, .. } => {
            loopback_hops_from_meta_flags(ingress_meta.meta_flags)
        }
        _ => 0,
    };
    let current_hops = loopback_hops_from_meta_flags(request.meta.meta_flags).max(extra_hops);
    let live_area = UmemAreaHandle::from_umem(&ingress_binding.umem);
    let src_frame: Option<&[u8]> = match &request.frame {
        PendingForwardFrame::Live => live_area
            .area()
            .slice(request.desc.addr as usize, request.desc.len as usize),
        PendingForwardFrame::Owned(bytes) => Some(bytes.as_slice()),
        PendingForwardFrame::Prebuilt(buf) => Some(buf.as_slice()),
        PendingForwardFrame::PrebuiltTransit { frame, .. } => Some(frame.as_slice()),
    };
    let Some(src_frame) = src_frame else {
        LOOPBACK_DROP_COUNTERS
            .build_failed
            .fetch_add(1, Ordering::Relaxed);
        return true;
    };
    let src_meta: UserspaceDpMeta = request.meta.into();
    match prepare_loopback_peer_reinject(
        forwarding,
        src_frame,
        src_meta,
        &request.decision,
        current_hops,
        forwarding_active_rgs,
    ) {
        LoopbackTransitOutcome::NotLoopback => false,
        LoopbackTransitOutcome::Reinject(next) => {
            let _ = enqueue_worker_loopback_reinject(next.frame, next.meta);
            true
        }
        LoopbackTransitOutcome::ReinjectSegments(segments) => {
            for next in segments {
                let _ = enqueue_worker_loopback_reinject(next.frame, next.meta);
            }
            true
        }
        LoopbackTransitOutcome::DroppedTtlExpired => {
            maybe_enqueue_loopback_time_exceeded(forwarding, ingress_binding, src_frame, src_meta);
            true
        }
        LoopbackTransitOutcome::DroppedMtu { next_hop_mtu } => {
            maybe_enqueue_loopback_ptb(
                forwarding,
                ingress_binding,
                src_frame,
                src_meta,
                next_hop_mtu,
            );
            true
        }
        LoopbackTransitOutcome::DroppedAdminDown
        | LoopbackTransitOutcome::DroppedHopLimit
        | LoopbackTransitOutcome::DroppedHaInactive
        | LoopbackTransitOutcome::DroppedBuildFailed => true,
    }
}

/// Emit ICMPv4 Type 11 Code 0 / ICMPv6 Type 3 Code 0 Time Exceeded back onto
/// `ingress_binding` when a packet expires (`TTL <= 1`) entering an `lt-*` hop.
fn maybe_enqueue_loopback_time_exceeded(
    forwarding: &ForwardingState,
    ingress_binding: &mut BindingWorker,
    src_frame: &[u8],
    src_meta: UserspaceDpMeta,
) {
    if !crate::afxdp::icmp::can_generate_icmp_error_reply(src_frame, src_meta, forwarding) {
        return;
    }
    let logical_ingress = crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
        forwarding,
        src_meta.ingress_ifindex as i32,
        src_meta.ingress_vlan_id,
    )
    .unwrap_or(src_meta.ingress_ifindex as i32);
    if forwarding.parity.loopback_peer(logical_ingress).is_some() {
        return;
    }
    let reply = match src_meta.addr_family as i32 {
        libc::AF_INET => {
            crate::afxdp::icmp::build_local_time_exceeded_v4(src_frame, src_meta, logical_ingress, forwarding)
        }
        libc::AF_INET6 => {
            crate::afxdp::icmp::build_local_time_exceeded_v6(src_frame, src_meta, logical_ingress, forwarding)
        }
        _ => None,
    };
    let Some(bytes) = reply else {
        return;
    };
    let mut pooled = redirect_pool::checkout_with_capacity(bytes.len());
    pooled.extend_from_slice(&bytes);
    let proto = if src_meta.addr_family as i32 == libc::AF_INET6 {
        PROTO_ICMPV6
    } else {
        PROTO_ICMP
    };
    ingress_binding
        .tx_pipeline
        .pending_tx_local
        .push_back(TxRequest {
            bytes: pooled,
            expected_ports: None,
            expected_addr_family: src_meta.addr_family,
            expected_protocol: proto,
            flow_key: None,
            egress_ifindex: logical_ingress,
            cos_queue_id: None,
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: 0,
        });
    crate::afxdp::tx::bound_pending_tx_local(ingress_binding);
    LOOPBACK_DROP_COUNTERS
        .time_exceeded_generated
        .fetch_add(1, Ordering::Relaxed);
}

/// Emit ICMPv4 Type 3 Code 4 (Fragmentation Needed) or ICMPv6 Type 2 Code 0
/// (Packet Too Big) back onto `ingress_binding` when an oversized packet cannot
/// fit an `lt-*` pair MTU (#20192). Mirrors the build-before-consume per-zone
/// rate-limit ordering of `compute_forwarded_egress_ptb_with_dynamic_and_dscp`.
fn maybe_enqueue_loopback_ptb(
    forwarding: &ForwardingState,
    ingress_binding: &mut BindingWorker,
    src_frame: &[u8],
    src_meta: UserspaceDpMeta,
    next_hop_mtu: u16,
) {
    let Some(l3) = crate::afxdp::frame::frame_l3_offset(src_frame).or_else(|| {
        crate::afxdp::frame::nibble_trusted_stamp(src_frame, src_meta.l3_offset, src_meta.addr_family)
    }) else {
        return;
    };
    // #20192: IPv4 Fragmentation Needed is only valid when DF=1; a DF=0 packet
    // that could not be fragmented (e.g. IP options or already fragmented) must
    // drop silently without emitting a false Frag-Needed error.
    if src_meta.addr_family as i32 == libc::AF_INET
        && !src_frame.get(l3 + 6).is_some_and(|b| (b & 0x40) != 0)
    {
        return;
    }
    if crate::afxdp::icmp_ptb::ptb_reply_suppressed(src_frame, src_meta, l3, forwarding) {
        return;
    }
    // #20192: never emit virtual `lt-*` MACs onto a physical binding's raw TX
    // queue when an intermediate `lt-*` hop drops an oversized packet.
    let meta_ingress = src_meta.ingress_ifindex as i32;
    if meta_ingress > 0 && forwarding.parity.loopback_peer(meta_ingress).is_some() {
        return;
    }
    let logical_ingress = crate::afxdp::icmp::resolve_generated_reply_logical_ingress(
        forwarding,
        ingress_binding.ifindex,
        src_meta,
        src_frame,
    );
    if forwarding.parity.loopback_peer(logical_ingress).is_some() {
        return;
    }
    // #20641: pass the physical ingress binding (`ingress_binding.ifindex`)
    // separately from `logical_ingress` (which may be an IRB/BVI unit) so
    // `resolve_bvi_reply_member_with_vlan` can match the physical tagged member
    // even when the FDB entry is absent.
    let reply = match src_meta.addr_family as i32 {
        libc::AF_INET => crate::afxdp::icmp_ptb::build_frag_needed_v4_with_phys(
            src_frame,
            src_meta,
            logical_ingress,
            ingress_binding.ifindex,
            forwarding,
            next_hop_mtu,
        ),
        libc::AF_INET6 => crate::afxdp::icmp_ptb::build_packet_too_big_v6_with_phys(
            src_frame,
            src_meta,
            logical_ingress,
            ingress_binding.ifindex,
            forwarding,
            next_hop_mtu as u32,
        ),
        _ => None,
    };
    let Some(bytes) = reply else {
        return;
    };
    let ingress_zone_id = forwarding
        .ifindex_to_zone_id
        .get(&logical_ingress)
        .or_else(|| forwarding.ifindex_to_zone_id.get(&ingress_binding.ifindex))
        .copied()
        .unwrap_or(0);
    let src_ip = match src_meta.addr_family as i32 {
        libc::AF_INET if src_frame.len() >= l3 + 20 => Some(IpAddr::V4(Ipv4Addr::new(
            src_frame[l3 + 12],
            src_frame[l3 + 13],
            src_frame[l3 + 14],
            src_frame[l3 + 15],
        ))),
        libc::AF_INET6 if src_frame.len() >= l3 + 40 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&src_frame[l3 + 8..l3 + 24]);
            Some(IpAddr::V6(Ipv6Addr::from(b)))
        }
        _ => None,
    };
    if !crate::afxdp::icmp_ratelimit::allow_generated_error_zoned(
        forwarding,
        crate::afxdp::icmp_ratelimit::GeneratedErrorReason::PacketTooBig,
        ingress_zone_id,
        src_ip,
    ) {
        return;
    }
    let mut pooled = redirect_pool::checkout_with_capacity(bytes.len());
    pooled.extend_from_slice(&bytes);
    let proto = if src_meta.addr_family as i32 == libc::AF_INET6 {
        PROTO_ICMPV6
    } else {
        PROTO_ICMP
    };
    ingress_binding
        .tx_pipeline
        .pending_tx_local
        .push_back(TxRequest {
            bytes: pooled,
            expected_ports: None,
            expected_addr_family: src_meta.addr_family,
            expected_protocol: proto,
            flow_key: None,
            egress_ifindex: logical_ingress,
            cos_queue_id: None,
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: 0,
        });
    crate::afxdp::tx::bound_pending_tx_local(ingress_binding);
    LOOPBACK_DROP_COUNTERS
        .ptb_generated
        .fetch_add(1, Ordering::Relaxed);
}

/// A rewritten Ethernet frame ready to re-enter the peer `lt-*` interface's
/// ingress path inside the worker loop (zero kernel transition, pooled buffer).
#[derive(Debug)]
pub(in crate::afxdp) struct LoopbackReinjectFrame {
    pub(in crate::afxdp) frame: PooledBuffer,
    pub(in crate::afxdp) meta: UserspaceDpMeta,
    pub(in crate::afxdp) peer_ifindex: i32,
    pub(in crate::afxdp) hop_count: u8,
}

/// Outcome of attempting to transmit a forwarded packet across a paired `lt-*`
/// virtual loopback link.
#[derive(Debug)]
pub(in crate::afxdp) enum LoopbackTransitOutcome {
    /// Not a virtual loopback egress interface; caller proceeds to normal TX.
    NotLoopback,
    /// Re-inject the rewritten frame on the peer `lt-*` ingress interface.
    Reinject(LoopbackReinjectFrame),
    /// Re-inject segmented TCP or fragmented non-DF IPv4 frames fitting the
    /// `lt-*` pair MTU (#20192).
    ReinjectSegments(smallvec::SmallVec<[LoopbackReinjectFrame; 4]>),
    /// Dropped because this end or the peer end is administratively disabled.
    DroppedAdminDown,
    /// Dropped because IPv4 TTL or IPv6 Hop Limit would expire (`<= 1`).
    DroppedTtlExpired,
    /// Dropped by the strict loop hop guard (`hop_count >= MAX_LOOPBACK_HOPS`).
    DroppedHopLimit,
    /// Dropped because L3 packet length exceeds the `lt-*` pair MTU (carries
    /// clamped next-hop MTU for ICMPv4 Frag Needed / ICMPv6 PTB emission).
    DroppedMtu { next_hop_mtu: u16 },
    /// Dropped because the owning HA redundancy group is inactive.
    DroppedHaInactive,
    /// Dropped because frame rewrite or inner metadata derivation failed.
    DroppedBuildFailed,
}

/// Inspect the IPv4 TTL or IPv6 Hop Limit at `l3_offset`. Returns `None` if
/// truncated or unknown address family.
#[inline]
fn packet_ip_ttl_or_hoplimit(frame: &[u8], l3_offset: usize, addr_family: u8) -> Option<u8> {
    match addr_family as i32 {
        libc::AF_INET => frame.get(l3_offset + 8).copied(),
        libc::AF_INET6 => frame.get(l3_offset + 7).copied(),
        _ => None,
    }
}

/// Refresh ALL `UserspaceDpMeta` fields for the peer `lt-*` ingress pass from
/// the rewritten 14-byte-Ethernet frame and peer logical interface state.
/// Returns `None` (fail closed) on unresolved/truncated IPv6 extension chains (#20002).
pub(in crate::afxdp) fn refresh_loopback_peer_meta(
    forwarding: &ForwardingState,
    src_meta: UserspaceDpMeta,
    out: &[u8],
    peer: LoopbackPeerEndpoint,
    next_hops: u8,
) -> Option<UserspaceDpMeta> {
    let l3_offset: usize = 14;
    let mut peer_meta = src_meta;
    peer_meta.ingress_ifindex = peer.peer_ifindex as u32;
    peer_meta.ingress_vlan_id = 0;
    peer_meta.ingress_vlan_present = 0;
    peer_meta.ingress_pcp = 0;
    peer_meta.ingress_zone = forwarding
        .ifindex_to_zone_id
        .get(&peer.peer_ifindex)
        .copied()
        .unwrap_or(0);
    peer_meta.routing_table = forwarding
        .ifindex_to_routing_domain
        .get(&peer.peer_ifindex)
        .copied()
        .unwrap_or(0);
    peer_meta.l3_offset = l3_offset as u16;
    peer_meta.pkt_len = out.len() as u16;
    peer_meta.dscp_rewrite = 0;
    peer_meta.fabric_ingress_ifindex = 0;
    peer_meta.flow_src_addr = [0; 16];
    peer_meta.flow_dst_addr = [0; 16];
    peer_meta.flow_src_port = 0;
    peer_meta.flow_dst_port = 0;
    peer_meta.tcp_flags = 0;
    peer_meta.tcp_flags_unknown = 0;
    let (l4_offset, walked_payload_offset) = match src_meta.addr_family as i32 {
        libc::AF_INET if out.len() >= l3_offset + 20 => {
            peer_meta.dscp = out[l3_offset + 1] >> 2;
            let raw_proto = out[l3_offset + 9];
            // #20192: non-first IPv4 fragments carry no L4 header; stamp the
            // fragment sentinel (matching tunnel.rs) so raw payload bytes are
            // never misread as L4 ports or TCP flags.
            let is_non_first_frag = (out[l3_offset + 6] & 0x1f) != 0 || out[l3_offset + 7] != 0;
            if is_non_first_frag {
                peer_meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
                peer_meta.tcp_flags_unknown = u8::from(raw_proto == PROTO_TCP);
            } else {
                peer_meta.protocol = raw_proto;
            }
            peer_meta.flow_src_addr[..4].copy_from_slice(&out[l3_offset + 12..l3_offset + 16]);
            peer_meta.flow_dst_addr[..4].copy_from_slice(&out[l3_offset + 16..l3_offset + 20]);
            let l4 = crate::afxdp::frame::frame_l4_offset(out, src_meta.addr_family)
                .unwrap_or(l3_offset);
            (l4, None)
        }
        libc::AF_INET6 if out.len() >= l3_offset + 40 => {
            let trimmed = crate::afxdp::frame::packet_trimmed_len(
                &out[l3_offset..],
                libc::AF_INET6 as u8,
            )?;
            let end = l3_offset.checked_add(trimmed)?;
            peer_meta.dscp = ((out[l3_offset] & 0x0f) << 2) | (out[l3_offset + 1] >> 6);
            // #20002: walk IPv6 extension headers via the canonical inner-L4 parser
            // so terminal protocol, l4_offset, and payload_offset stay coherent.
            let (proto, rel_l4, rel_payload) = crate::afxdp::frame::parse_inner_protocol_and_offsets(
                &out[l3_offset..end],
                libc::AF_INET6 as u8,
            )?;
            peer_meta.protocol = proto;
            peer_meta
                .flow_src_addr
                .copy_from_slice(&out[l3_offset + 8..l3_offset + 24]);
            peer_meta
                .flow_dst_addr
                .copy_from_slice(&out[l3_offset + 24..l3_offset + 40]);
            (
                l3_offset + usize::from(rel_l4),
                Some(l3_offset + usize::from(rel_payload)),
            )
        }
        libc::AF_INET | libc::AF_INET6 => return None,
        _ => (
            crate::afxdp::frame::frame_l4_offset(out, src_meta.addr_family).unwrap_or(l3_offset),
            None,
        ),
    };
    peer_meta.l4_offset = l4_offset as u16;
    let payload_offset = match peer_meta.protocol {
        PROTO_TCP if out.len() >= l4_offset + 20 => {
            peer_meta.flow_src_port = u16::from_be_bytes([out[l4_offset], out[l4_offset + 1]]);
            peer_meta.flow_dst_port = u16::from_be_bytes([out[l4_offset + 2], out[l4_offset + 3]]);
            peer_meta.tcp_flags = out[l4_offset + 13];
            let tcp_hdr_len = ((out[l4_offset + 12] >> 4) as usize * 4).max(20);
            walked_payload_offset.unwrap_or((l4_offset + tcp_hdr_len).min(out.len()))
        }
        PROTO_TCP => {
            peer_meta.tcp_flags_unknown = 1;
            walked_payload_offset.unwrap_or(l4_offset.min(out.len()))
        }
        PROTO_UDP if out.len() >= l4_offset + 8 => {
            peer_meta.flow_src_port = u16::from_be_bytes([out[l4_offset], out[l4_offset + 1]]);
            peer_meta.flow_dst_port = u16::from_be_bytes([out[l4_offset + 2], out[l4_offset + 3]]);
            walked_payload_offset.unwrap_or((l4_offset + 8).min(out.len()))
        }
        PROTO_ICMP | PROTO_ICMPV6 if out.len() >= l4_offset + 8 => {
            walked_payload_offset.unwrap_or((l4_offset + 8).min(out.len()))
        }
        _ => walked_payload_offset.unwrap_or(l4_offset.min(out.len())),
    };
    peer_meta.payload_offset = payload_offset as u16;
    peer_meta.meta_flags = LOOPBACK_REINJECT_INGRESS_FLAG | (next_hops & LOOPBACK_HOP_COUNT_MASK);
    Some(peer_meta)
}

#[inline]
fn loopback_ha_active(
    peer: LoopbackPeerEndpoint,
    forwarding_active_rgs: Option<&ForwardingActiveRgs>,
) -> bool {
    let Some(active_rgs) = forwarding_active_rgs else {
        return true;
    };
    if peer.redundancy_group > 0 && !active_rgs.contains(&peer.redundancy_group) {
        return false;
    }
    if peer.peer_redundancy_group > 0 && !active_rgs.contains(&peer.peer_redundancy_group) {
        return false;
    }
    true
}

/// Prepare an in-dataplane re-injection onto the peer `lt-*` interface when
/// `decision.resolution.egress_ifindex` is a configured virtual loopback pair.
pub(in crate::afxdp) fn prepare_loopback_peer_reinject(
    forwarding: &ForwardingState,
    src_frame: &[u8],
    src_meta: UserspaceDpMeta,
    decision: &SessionDecision,
    current_hops: u8,
    forwarding_active_rgs: Option<&ForwardingActiveRgs>,
) -> LoopbackTransitOutcome {
    let Some(peer) = forwarding
        .parity
        .loopback_peer(decision.resolution.egress_ifindex)
    else {
        return LoopbackTransitOutcome::NotLoopback;
    };
    if peer.admin_disabled || peer.peer_admin_disabled {
        LOOPBACK_DROP_COUNTERS
            .admin_down
            .fetch_add(1, Ordering::Relaxed);
        return LoopbackTransitOutcome::DroppedAdminDown;
    }
    if !loopback_ha_active(peer, forwarding_active_rgs) {
        LOOPBACK_DROP_COUNTERS
            .ha_inactive
            .fetch_add(1, Ordering::Relaxed);
        return LoopbackTransitOutcome::DroppedHaInactive;
    }
    if current_hops >= MAX_LOOPBACK_HOPS {
        LOOPBACK_DROP_COUNTERS
            .hop_limit
            .fetch_add(1, Ordering::Relaxed);
        return LoopbackTransitOutcome::DroppedHopLimit;
    }
    let Some(l3) = crate::afxdp::frame::frame_l3_offset(src_frame).or_else(|| {
        crate::afxdp::frame::nibble_trusted_stamp(src_frame, src_meta.l3_offset, src_meta.addr_family)
    }) else {
        LOOPBACK_DROP_COUNTERS
            .build_failed
            .fetch_add(1, Ordering::Relaxed);
        return LoopbackTransitOutcome::DroppedBuildFailed;
    };
    match packet_ip_ttl_or_hoplimit(src_frame, l3, src_meta.addr_family) {
        Some(ttl) if ttl <= 1 => {
            LOOPBACK_DROP_COUNTERS
                .ttl_expired
                .fetch_add(1, Ordering::Relaxed);
            return LoopbackTransitOutcome::DroppedTtlExpired;
        }
        None => {
            LOOPBACK_DROP_COUNTERS
                .build_failed
                .fetch_add(1, Ordering::Relaxed);
            return LoopbackTransitOutcome::DroppedBuildFailed;
        }
        Some(_) => {}
    }

    // Build a decision carrying the peer's virtual MACs for the L2 rewrite.
    let mut lb_decision = *decision;
    lb_decision.resolution.src_mac = Some(peer.local_mac);
    lb_decision.resolution.neighbor_mac = Some(peer.peer_mac);
    lb_decision.resolution.tx_vlan_id = 0;

    // Clear FABRIC_INGRESS_FLAG (0x80) BEFORE calling the frame builder so
    // IPv4 TTL / IPv6 Hop Limit decrements properly on this routing hop.
    let mut build_meta = ForwardPacketMeta::from(src_meta);
    build_meta.meta_flags &= !crate::afxdp::icmp::FABRIC_INGRESS_FLAG;

    let cap = src_frame.len() + 32;
    let mut out = redirect_pool::checkout_with_capacity(cap);
    redirect_pool::extend_pooled_for_build(&mut out, cap);
    let Some(built_len) = build_forwarded_frame_into_from_frame(
        &mut out,
        src_frame,
        build_meta,
        &lb_decision,
        forwarding,
        false,
        None,
    ) else {
        redirect_pool::recycle(out);
        LOOPBACK_DROP_COUNTERS
            .build_failed
            .fetch_add(1, Ordering::Relaxed);
        return LoopbackTransitOutcome::DroppedBuildFailed;
    };
    out.truncate(built_len);

    // Enforce configured `lt-*` pair L3 MTU after rewrite/NAT (#20192):
    // 1. Segment eligible TCP to `peer.mtu` via the shared TCP segmenter.
    // 2. Fragment DF-clear IPv4 datagrams to `peer.mtu` via RFC 791 helper.
    // 3. Otherwise drop, count `mtu_exceeded`, and emit ICMPv4 Frag Needed /
    //    ICMPv6 Packet Too Big advertising `clamp_next_hop_mtu(peer.mtu, family)`.
    let l3_len = built_len.saturating_sub(14);
    let next_hops = current_hops.saturating_add(1);
    if peer.mtu > 0 && l3_len > peer.mtu {
        if src_meta.protocol == PROTO_TCP
            && !lb_decision.nat.nat64
            && lb_decision.resolution.tunnel_endpoint_id == 0
        {
            let mut seg_decision = lb_decision;
            seg_decision.resolution.route_mtu = peer.mtu.min(u32::MAX as usize) as u32;
            if let Some(segments) =
                crate::afxdp::frame::segment_forwarded_tcp_frames_from_frame_with_dscp(
                    src_frame,
                    build_meta,
                    &seg_decision,
                    forwarding,
                    false,
                    None,
                    None,
                    None,
                )
            {
                if !segments.is_empty()
                    && segments
                        .iter()
                        .all(|(seg, _)| seg.len().saturating_sub(14) <= peer.mtu)
                {
                    redirect_pool::recycle(out);
                    let mut reinjects = smallvec::SmallVec::new();
                    let mut all_ok = true;
                    for (seg, _commit) in segments {
                        if let Some(peer_meta) =
                            refresh_loopback_peer_meta(forwarding, src_meta, &seg, peer, next_hops)
                        {
                            reinjects.push(LoopbackReinjectFrame {
                                frame: seg,
                                meta: peer_meta,
                                peer_ifindex: peer.peer_ifindex,
                                hop_count: next_hops,
                            });
                        } else {
                            redirect_pool::recycle(seg);
                            all_ok = false;
                        }
                    }
                    if all_ok {
                        return LoopbackTransitOutcome::ReinjectSegments(reinjects);
                    }
                    for r in reinjects {
                        redirect_pool::recycle(r.frame);
                    }
                    LOOPBACK_DROP_COUNTERS
                        .build_failed
                        .fetch_add(1, Ordering::Relaxed);
                    return LoopbackTransitOutcome::DroppedBuildFailed;
                }
                for (seg, _) in segments {
                    redirect_pool::recycle(seg);
                }
            }
        }
        if src_meta.addr_family as i32 == libc::AF_INET
            && out.get(14 + 6).is_some_and(|b| (b & 0x40) == 0)
        {
            if let Some(fragments) =
                crate::afxdp::outer_frag::fragment_outer_ipv4_frame_with_policy(
                    &out,
                    14,
                    peer.mtu,
                    crate::afxdp::outer_frag::OuterFragIdPolicy::Preserve,
                )
            {
                if !fragments.is_empty()
                    && fragments
                        .iter()
                        .all(|frag| frag.len().saturating_sub(14) <= peer.mtu)
                {
                    redirect_pool::recycle(out);
                    let mut reinjects = smallvec::SmallVec::new();
                    let mut all_ok = true;
                    for frag in fragments {
                        let mut pooled = redirect_pool::checkout_with_capacity(frag.len());
                        pooled.extend_from_slice(&frag);
                        if let Some(peer_meta) = refresh_loopback_peer_meta(
                            forwarding, src_meta, &pooled, peer, next_hops,
                        ) {
                            reinjects.push(LoopbackReinjectFrame {
                                frame: pooled,
                                meta: peer_meta,
                                peer_ifindex: peer.peer_ifindex,
                                hop_count: next_hops,
                            });
                        } else {
                            redirect_pool::recycle(pooled);
                            all_ok = false;
                        }
                    }
                    if all_ok {
                        return LoopbackTransitOutcome::ReinjectSegments(reinjects);
                    }
                    for r in reinjects {
                        redirect_pool::recycle(r.frame);
                    }
                    LOOPBACK_DROP_COUNTERS
                        .build_failed
                        .fetch_add(1, Ordering::Relaxed);
                    return LoopbackTransitOutcome::DroppedBuildFailed;
                }
            }
        }
        redirect_pool::recycle(out);
        LOOPBACK_DROP_COUNTERS
            .mtu_exceeded
            .fetch_add(1, Ordering::Relaxed);
        let next_hop_mtu =
            crate::afxdp::icmp_ptb::clamp_next_hop_mtu(peer.mtu, src_meta.addr_family);
        return LoopbackTransitOutcome::DroppedMtu { next_hop_mtu };
    }

    let Some(peer_meta) = refresh_loopback_peer_meta(forwarding, src_meta, &out, peer, next_hops)
    else {
        redirect_pool::recycle(out);
        LOOPBACK_DROP_COUNTERS
            .build_failed
            .fetch_add(1, Ordering::Relaxed);
        return LoopbackTransitOutcome::DroppedBuildFailed;
    };
    LoopbackTransitOutcome::Reinject(LoopbackReinjectFrame {
        frame: out,
        meta: peer_meta,
        peer_ifindex: peer.peer_ifindex,
        hop_count: next_hops,
    })
}

/// Result of driving a packet end-to-end across 0 or more paired `lt-*` hops
/// entirely inside `userspace-dp`.
#[cfg(test)]
#[derive(Clone, Debug)]
pub(in crate::afxdp) struct LoopbackChainResult {
    /// Final rewritten frame ready for physical egress (or last state before drop).
    pub(in crate::afxdp) frame: Vec<u8>,
    /// Final ingress metadata (after the last loopback hop).
    pub(in crate::afxdp) meta: UserspaceDpMeta,
    /// Final forwarding resolution in the terminal VRF.
    pub(in crate::afxdp) final_resolution: ForwardingResolution,
    /// Sequence of logical ingress ifindexes visited (initial + each peer `lt-*`).
    pub(in crate::afxdp) visited_ingress_ifindexes: Vec<i32>,
    /// Number of virtual `lt-*` hops traversed.
    pub(in crate::afxdp) hops: u8,
    /// Non-None when a loopback guard dropped the packet.
    pub(in crate::afxdp) drop_reason: Option<&'static str>,
}

#[cfg(test)]
fn parse_chain_dst_ip(frame: &[u8], meta: UserspaceDpMeta) -> Option<IpAddr> {
    let l3 = crate::afxdp::frame::frame_l3_offset(frame).unwrap_or(meta.l3_offset as usize);
    match meta.addr_family as i32 {
        libc::AF_INET if frame.len() >= l3 + 20 => Some(IpAddr::V4(Ipv4Addr::new(
            frame[l3 + 16],
            frame[l3 + 17],
            frame[l3 + 18],
            frame[l3 + 19],
        ))),
        libc::AF_INET6 if frame.len() >= l3 + 40 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&frame[l3 + 24..l3 + 40]);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

#[cfg(test)]
fn resolve_chain_step_table(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    is_ipv6: bool,
) -> std::borrow::Cow<'static, str> {
    let default_tbl = if is_ipv6 { "inet6.0" } else { "inet.0" };
    match forwarding.ifindex_to_routing_instance.get(&ingress_ifindex) {
        Some(ri) if !ri.is_empty() => {
            std::borrow::Cow::Owned(crate::afxdp::forwarding::canonical_next_table(ri, is_ipv6).into_owned())
        }
        _ => std::borrow::Cow::Borrowed(default_tbl),
    }
}

/// Forward a packet across one or more paired `lt-*` interfaces between VRFs
/// and zones completely inside `userspace-dp` (zero kernel `veth` punts),
/// enforcing TTL/Hop-Limit expiry, MTU, HA RG gating, and `MAX_LOOPBACK_HOPS`.
#[cfg(test)]
pub(in crate::afxdp) fn forward_across_loopback_chain(
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    initial_frame: &[u8],
    initial_meta: UserspaceDpMeta,
) -> LoopbackChainResult {
    let mut cur_frame = initial_frame.to_vec();
    let mut cur_meta = initial_meta;
    let mut hops: u8 = 0;
    let mut visited = vec![cur_meta.ingress_ifindex as i32];

    loop {
        let Some(dst) = parse_chain_dst_ip(&cur_frame, cur_meta) else {
            return LoopbackChainResult {
                frame: cur_frame,
                meta: cur_meta,
                final_resolution: no_route_resolution(None),
                visited_ingress_ifindexes: visited,
                hops,
                drop_reason: Some("invalid_l3_dst"),
            };
        };
        let is_ipv6 = cur_meta.addr_family as i32 == libc::AF_INET6;
        let table = resolve_chain_step_table(forwarding, cur_meta.ingress_ifindex as i32, is_ipv6);
        let resolution = lookup_forwarding_resolution_inner_ecmp(
            forwarding,
            dynamic_neighbors,
            dst,
            Some(table.as_ref()),
            None,
        )
        .resolution;
        if resolution.disposition != ForwardingDisposition::ForwardCandidate {
            return LoopbackChainResult {
                frame: cur_frame,
                meta: cur_meta,
                final_resolution: resolution,
                visited_ingress_ifindexes: visited,
                hops,
                drop_reason: None,
            };
        }
        let decision = SessionDecision {
            resolution,
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        match prepare_loopback_peer_reinject(
            forwarding,
            &cur_frame,
            cur_meta,
            &decision,
            hops,
            None,
        ) {
            LoopbackTransitOutcome::NotLoopback => {
                return LoopbackChainResult {
                    frame: cur_frame,
                    meta: cur_meta,
                    final_resolution: resolution,
                    visited_ingress_ifindexes: visited,
                    hops,
                    drop_reason: None,
                };
            }
            LoopbackTransitOutcome::Reinject(next) => {
                cur_frame.clear();
                cur_frame.extend_from_slice(&next.frame);
                redirect_pool::recycle(next.frame);
                cur_meta = next.meta;
                hops = next.hop_count;
                visited.push(next.peer_ifindex);
            }
            LoopbackTransitOutcome::ReinjectSegments(mut segments) => {
                let mut iter = segments.drain(..);
                if let Some(first) = iter.next() {
                    cur_frame.clear();
                    cur_frame.extend_from_slice(&first.frame);
                    redirect_pool::recycle(first.frame);
                    cur_meta = first.meta;
                    hops = first.hop_count;
                    visited.push(first.peer_ifindex);
                }
                for rest in iter {
                    redirect_pool::recycle(rest.frame);
                }
            }
            other => {
                let reason = match other {
                    LoopbackTransitOutcome::DroppedAdminDown => "admin_down",
                    LoopbackTransitOutcome::DroppedTtlExpired => "ttl_expired",
                    LoopbackTransitOutcome::DroppedHopLimit => "hop_limit_exceeded",
                    LoopbackTransitOutcome::DroppedMtu { .. } => "mtu_exceeded",
                    LoopbackTransitOutcome::DroppedHaInactive => "ha_inactive",
                    _ => "build_failed",
                };
                return LoopbackChainResult {
                    frame: cur_frame,
                    meta: cur_meta,
                    final_resolution: resolution,
                    visited_ingress_ifindexes: visited,
                    hops,
                    drop_reason: Some(reason),
                };
            }
        }
    }
}
