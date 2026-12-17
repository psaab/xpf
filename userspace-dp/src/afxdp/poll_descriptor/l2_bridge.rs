//! AF_XDP worker integration for native userspace L2 switching and IRB/BVI (#19575).
//!
//! Two entry points:
//! - [`try_handle_l2_ingress`]: Called from `poll_binding_process_descriptor_in_view`
//!   only when `forwarding.l2.has_bridge_domains` is true (zero overhead for L3-only
//!   deployments). Switches bridged frames onto local or cross-worker TX queues,
//!   answers broadcast/unicast ARP requests and IPv6 NDP NS for BVI IPs directly in
//!   userspace, and terminates unicast frames addressed to a BVI MAC straight into L3.
//! - [`dispatch_l3_to_bvi_forward`]: Called from `enqueue_pending_forwards_with_dynamic`
//!   when L3 routing resolves egress onto an `irb.<unit>` BVI. Builds the routed L3
//!   frame (zero per-packet Vec alloc via pooled buffers), bridges it into the domain
//!   via `L2Fib` lookup or BUM flood, emits ICMP PTB on MTU violation, and ALWAYS
//!   recycles the ingress UMEM RX frame across ALL `PendingForwardFrame` variants.

use super::super::*;
use crate::afxdp::cos::redirect_pool::{PooledBuffer, recycle, recycle_vec};
use crate::afxdp::worker::WorkerTxPipeline;
use crate::l2::{
    L2IngressAction, L2TxTarget, L3ToBviAction, SharedL2Runtime, evaluate_l2_ingress,
    evaluate_l3_to_bvi_egress,
};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::Ordering;

/// Outcome of inspecting an incoming descriptor against the L2 bridge-domain table.
pub(in crate::afxdp) enum L2PollOutcome {
    /// Port+VLAN is not a member of any bridge domain: continue normal L3 pipeline.
    NotBridged,
    /// Frame was handled (switched, flooded, ARP/NDP-replied, or dropped): caller recycles descriptor.
    Consumed,
    /// Frame was addressed to the domain's BVI MAC: enter L3 pipeline on `irb_ifindex`.
    BviTerminate {
        irb_ifindex: i32,
        /// #20635: effective ingress VLAN ID resolved by the originating bridge-domain
        /// member (for multi-VID trunk FDB lookup & native/tagged reply rewriting).
        ingress_vlan_id: u16,
        untagged_frame: Option<PooledBuffer>,
    },
}

/// #20413: RAII guard for a pooled VLAN-stripped BVI frame held across stages in
/// `poll_binding_process_descriptor_in_view`. Automatically recycles back to
/// `redirect_pool` on drop (early drops, unsupported EtherTypes, tunnel decap).
pub(super) struct PooledBviFrame(Option<PooledBuffer>);

impl PooledBviFrame {
    #[inline]
    pub(super) fn none() -> Self {
        Self(None)
    }

    #[inline]
    pub(super) fn set(&mut self, buf: PooledBuffer) {
        if let Some(old) = self.0.replace(buf) {
            recycle(old);
        }
    }

    #[inline]
    pub(super) fn as_slice(&self) -> Option<&[u8]> {
        self.0.as_ref().map(|b| b.as_slice())
    }

    #[inline]
    pub(super) fn take(&mut self) -> Option<PooledBuffer> {
        self.0.take()
    }
}

impl Drop for PooledBviFrame {
    #[inline]
    fn drop(&mut self) {
        if let Some(buf) = self.0.take() {
            recycle(buf);
        }
    }
}

/// #20413: RAII wrapper around `owned_packet_frame` in the poll loop so any
/// pooled BVI/decap buffer not moved into a queued `PendingForwardFrame` is
/// recycled back into `redirect_pool` at the end of every poll iteration with
/// zero `malloc`/`free` churn.
pub(super) struct RecycledOwnedFrame(Option<Vec<u8>>);

impl RecycledOwnedFrame {
    #[inline]
    pub(super) fn new(buf: Option<Vec<u8>>) -> Self {
        Self(buf)
    }
}

impl Deref for RecycledOwnedFrame {
    type Target = Option<Vec<u8>>;
    #[inline]
    fn deref(&self) -> &Option<Vec<u8>> {
        &self.0
    }
}

impl DerefMut for RecycledOwnedFrame {
    #[inline]
    fn deref_mut(&mut self) -> &mut Option<Vec<u8>> {
        &mut self.0
    }
}

impl Drop for RecycledOwnedFrame {
    #[inline]
    fn drop(&mut self) {
        if let Some(buf) = self.0.take()
            && buf.capacity() > 0
        {
            recycle_vec(buf);
        }
    }
}

/// Build a `TxRequest` carrying an already-pooled L2 frame buffer.
#[inline]
fn make_l2_tx_request(target: L2TxTarget) -> TxRequest {
    TxRequest {
        bytes: target.frame_bytes,
        expected_ports: None,
        expected_addr_family: 0,
        expected_protocol: 0,
        flow_key: None,
        egress_ifindex: target.egress_ifindex,
        cos_queue_id: target.cos_queue_id,
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    }
}

/// #20412: Map a routed L3-to-IRB forwarding-class queue ID onto an individual
/// bridge member's CoS scheduler. If CoS is attached to the physical parent
/// (`bind_ifindex`) rather than the VLAN subinterface (`egress_ifindex`),
/// rebind `target.egress_ifindex` so `ensure_cos_interface_runtime` resolves
/// the scheduler key; if neither has CoS configured, clear `cos_queue_id` to
/// `None` so non-CoS members transmit normally instead of blackholing.
#[inline]
fn apply_bvi_member_cos_queue_id(
    forwarding: &ForwardingState,
    target: &mut L2TxTarget,
    requested: Option<u8>,
) {
    let Some(qid) = requested else {
        target.cos_queue_id = None;
        return;
    };
    let iface = if let Some(iface) = forwarding.cos.interfaces.get(&target.egress_ifindex) {
        iface
    } else if let Some(iface) = forwarding.cos.interfaces.get(&target.bind_ifindex) {
        target.egress_ifindex = target.bind_ifindex;
        iface
    } else {
        target.cos_queue_id = None;
        return;
    };
    let word = (qid >> 6) as usize;
    let bit = 1u64 << (qid & 63);
    target.cos_queue_id =
        if word < iface.queue_id_bitmap.len() && (iface.queue_id_bitmap[word] & bit) != 0 {
            Some(qid)
        } else {
            Some(iface.default_queue)
        };
}

/// #20026: True when Ethernet `frame` (with 0 or 1 outer 802.1Q/802.1ad tag)
/// carries an IPv4 or IPv6 payload eligible for IRB L3 host-stack handoff.
#[inline]
pub(super) fn bvi_eth_is_ip(frame: &[u8]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    let mut et = u16::from_be_bytes([frame[12], frame[13]]);
    if (et == 0x8100 || et == 0x88A8) && frame.len() >= 18 {
        et = u16::from_be_bytes([frame[16], frame[17]]);
    }
    et == 0x0800 || et == 0x86DD
}

/// Enqueue one L2-switched/flooded/BVI Ethernet frame onto either a local sibling binding's
/// TX queue or (for asymmetric multi-worker plans) the owning worker's cross-worker TX inbox.
#[inline]
pub(super) fn enqueue_l2_tx_target_split(
    left: &mut [BindingWorker],
    ingress_ifindex: i32,
    ingress_tx_pipeline: &mut WorkerTxPipeline,
    ingress_live: &BindingLiveState,
    right: &mut [BindingWorker],
    l2_runtime: &SharedL2Runtime,
    target: L2TxTarget,
) -> bool {
    let bind_ifindex = target.bind_ifindex;
    let local = if ingress_ifindex == bind_ifindex {
        Some((ingress_tx_pipeline, ingress_live))
    } else if let Some(b) = left.iter_mut().find(|b| b.ifindex == bind_ifindex) {
        Some((&mut b.tx_pipeline, b.live.as_ref()))
    } else if let Some(b) = right.iter_mut().find(|b| b.ifindex == bind_ifindex) {
        Some((&mut b.tx_pipeline, b.live.as_ref()))
    } else {
        None
    };

    if let Some((tx_pipeline, live)) = local {
        let max_pending = tx_pipeline.max_pending_tx;
        if max_pending > 0 && tx_pipeline.pending_tx_local.len() >= max_pending {
            live.tx_errors.fetch_add(1, Ordering::Relaxed);
            recycle(target.frame_bytes);
            return false;
        }
        tx_pipeline
            .pending_tx_local
            .push_back(make_l2_tx_request(target));
        return true;
    }

    // Cross-worker fallback: hand off to the remote worker owning `bind_ifindex`.
    if let Some(owner_live) = l2_runtime.lookup_tx_target(bind_ifindex) {
        match owner_live.enqueue_tx_owned(make_l2_tx_request(target)) {
            Ok(()) => return true,
            Err(req) => {
                owner_live.tx_errors.fetch_add(1, Ordering::Relaxed);
                recycle(req.bytes);
                return false;
            }
        }
    }

    // Unreachable egress binding (not bound on any worker): count explicitly and recycle buffer.
    ingress_live.tx_errors.fetch_add(1, Ordering::Relaxed);
    l2_runtime
        .stats
        .local()
        .no_members_dropped
        .fetch_add(1, Ordering::Relaxed);
    recycle(target.frame_bytes);
    false
}

/// #20025: on-link / link-local gate matching `poll_stages.rs` (#15247).
#[inline]
fn bvi_neighbor_ip_on_link(forwarding: &ForwardingState, irb_ifindex: i32, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_link_local() || forwarding.src_ip_on_link_for_logical(irb_ifindex, ip)
        }
        IpAddr::V6(v6) => {
            v6.is_unicast_link_local() || forwarding.src_ip_on_link_for_logical(irb_ifindex, ip)
        }
    }
}

/// #20025 + #20026: Record a passive BVI neighbor hint (from an incoming ARP
/// Request or NDP NS) with on-link validation, unsolicited differing-MAC
/// overwrite refusal + accounting, and rate-limited kernel neighbor sync.
#[inline]
fn record_bvi_neighbor_hint_in(
    forwarding: &ForwardingState,
    dynamic_neighbors: &ShardedNeighborMap,
    hint: crate::l2::forward::L2BviNeighborHint,
    now_ns: u64,
    neigh_limiter: Option<&mut crate::afxdp::neighbor_program_limiter::KernelNeighborProgramLimiter>,
) {
    if neighbor_mac_is_learnable(hint.mac)
        && neighbor_ip_is_learnable(hint.ip)
        && !forwarding.owns_configured_ip(hint.ip)
        && bvi_neighbor_ip_on_link(forwarding, hint.irb_ifindex, hint.ip)
    {
        let key = (hint.irb_ifindex, hint.ip);
        let Some(changed) = dynamic_neighbors.insert_arp_reply_if_solicited_allows_at(
            key,
            NeighborEntry { mac: hint.mac },
            false,
            now_ns,
        ) else {
            super::super::neighbor::report_arp_overwrite_refusal(
                dynamic_neighbors,
                key,
                hint.mac,
                now_ns,
                "bvi-hint",
            );
            return;
        };
        if let Some(limiter) = neigh_limiter
            && limiter.should_program(key, hint.mac, changed, now_ns)
        {
            super::super::neighbor::add_kernel_neighbor(key.0, key.1, hint.mac);
        }
    }
}

#[inline]
pub(super) fn record_bvi_neighbor_hint(
    worker_ctx: &WorkerContext<'_>,
    hint: crate::l2::forward::L2BviNeighborHint,
    now_ns: u64,
    neigh_limiter: Option<&mut crate::afxdp::neighbor_program_limiter::KernelNeighborProgramLimiter>,
) {
    record_bvi_neighbor_hint_in(
        worker_ctx.forwarding,
        worker_ctx.dynamic_neighbors,
        hint,
        now_ns,
        neigh_limiter,
    );
}

/// Evaluate L2 ingress on a worker binding when `forwarding.l2.has_bridge_domains` is true.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::afxdp) fn try_handle_l2_ingress(
    left: &mut [BindingWorker],
    ingress_ifindex: i32,
    ingress_queue_id: u32,
    ingress_tx_pipeline: &mut WorkerTxPipeline,
    ingress_live: &BindingLiveState,
    right: &mut [BindingWorker],
    raw_frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
    now_secs: u64,
    batch_ha: &super::batch_memo::BatchHaTable<'_>,
    obs_batch: &super::observability::PollBatchObs<'_>,
    worker_ctx: &WorkerContext<'_>,
) -> L2PollOutcome {
    try_handle_l2_ingress_with_limiter(
        left,
        ingress_ifindex,
        ingress_queue_id,
        ingress_tx_pipeline,
        ingress_live,
        right,
        raw_frame,
        meta,
        now_ns,
        now_secs,
        batch_ha,
        obs_batch,
        None,
        worker_ctx,
    )
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::afxdp) fn try_handle_l2_ingress_with_limiter(
    left: &mut [BindingWorker],
    ingress_ifindex: i32,
    ingress_queue_id: u32,
    ingress_tx_pipeline: &mut WorkerTxPipeline,
    ingress_live: &BindingLiveState,
    right: &mut [BindingWorker],
    raw_frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
    now_secs: u64,
    batch_ha: &super::batch_memo::BatchHaTable<'_>,
    obs_batch: &super::observability::PollBatchObs<'_>,
    mut neigh_limiter: Option<
        &mut crate::afxdp::neighbor_program_limiter::KernelNeighborProgramLimiter,
    >,
    worker_ctx: &WorkerContext<'_>,
) -> L2PollOutcome {
    let ha_active = |rg: i32| -> bool {
        if rg <= 0 || batch_ha.is_empty() {
            true
        } else {
            batch_ha.is_forwarding_active(rg, now_secs)
        }
    };
    let l2_rt = &worker_ctx.forwarding.l2_runtime;
    // #20635: capture the member's effective ingress VID before BviTerminate strips
    // the wire 802.1Q tag so multi-VID trunk FDB lookups and generated replies stay scoped.
    let effective_bvi_vlan_id = || -> u16 {
        worker_ctx
            .forwarding
            .l2
            .lookup_ingress(meta.ingress_ifindex as i32, meta.ingress_vlan_id)
            .map(|(_, m)| m.effective_vlan_id(meta.ingress_vlan_id))
            .unwrap_or(meta.ingress_vlan_id)
    };

    match evaluate_l2_ingress(
        &worker_ctx.forwarding.l2,
        l2_rt,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        raw_frame,
        now_ns,
        ha_active,
    ) {
        L2IngressAction::NotBridged => L2PollOutcome::NotBridged,
        L2IngressAction::Drop(_) => L2PollOutcome::Consumed,
        L2IngressAction::UnicastTx(target) => {
            let _ = enqueue_l2_tx_target_split(
                left,
                ingress_ifindex,
                ingress_tx_pipeline,
                ingress_live,
                right,
                l2_rt,
                target,
            );
            L2PollOutcome::Consumed
        }
        L2IngressAction::UnicastVxlan {
            bd_id,
            remote_vtep,
            inner_frame,
            ..
        } => {
            let _ = super::vxlan_stage::encap_and_enqueue_vxlan_target(
                left,
                ingress_ifindex,
                ingress_tx_pipeline,
                ingress_live,
                right,
                worker_ctx.forwarding,
                Some(worker_ctx.dynamic_neighbors),
                bd_id,
                remote_vtep,
                inner_frame.as_slice(),
                false,
                &ha_active,
            );
            recycle(inner_frame);
            L2PollOutcome::Consumed
        }
        L2IngressAction::BviControlReply {
            irb_ifindex,
            reply,
            learned_neighbor,
        } => {
            obs_batch.capture_bvi_in(irb_ifindex, ingress_queue_id, raw_frame);
            obs_batch.capture_bvi_out(irb_ifindex, ingress_queue_id, reply.frame_bytes.as_slice());
            if let Some(hint) = learned_neighbor {
                record_bvi_neighbor_hint(worker_ctx, hint, now_ns, neigh_limiter.as_deref_mut());
            }
            let _ = enqueue_l2_tx_target_split(
                left,
                ingress_ifindex,
                ingress_tx_pipeline,
                ingress_live,
                right,
                l2_rt,
                reply,
            );
            L2PollOutcome::Consumed
        }
        L2IngressAction::FloodTx {
            targets,
            vxlan_targets,
            bvi_punt,
        } => {
            let mut l3_punt_irb: Option<i32> = None;
            if let Some(punt) = bvi_punt {
                obs_batch.capture_bvi_in(punt.irb_ifindex, ingress_queue_id, raw_frame);
                if let Some(hint) = punt.learned_neighbor {
                    record_bvi_neighbor_hint(
                        worker_ctx,
                        hint,
                        now_ns,
                        neigh_limiter.as_deref_mut(),
                    );
                }
                if let Some(reply) = punt.control_reply {
                    obs_batch.capture_bvi_out(
                        punt.irb_ifindex,
                        ingress_queue_id,
                        reply.frame_bytes.as_slice(),
                    );
                    let _ = enqueue_l2_tx_target_split(
                        left,
                        ingress_ifindex,
                        ingress_tx_pipeline,
                        ingress_live,
                        right,
                        l2_rt,
                        reply,
                    );
                } else if punt.punt_to_l3 {
                    let _ = try_learn_bvi_arp_or_ndp(
                        worker_ctx.forwarding,
                        worker_ctx.dynamic_neighbors,
                        punt.irb_ifindex,
                        raw_frame,
                        now_ns,
                        neigh_limiter.as_deref_mut(),
                    );
                    if bvi_eth_is_ip(raw_frame) {
                        l3_punt_irb = Some(punt.irb_ifindex);
                    }
                }
            }
            for target in targets {
                let _ = enqueue_l2_tx_target_split(
                    left,
                    ingress_ifindex,
                    ingress_tx_pipeline,
                    ingress_live,
                    right,
                    l2_rt,
                    target,
                );
            }
            if !vxlan_targets.is_empty() {
                // RFC 7348 §6.1: strip local bridge-domain 802.1Q tag once before VXLAN BUM encap.
                let vxlan_inner = crate::l2::forward::strip_local_vlan_for_vxlan_pooled(raw_frame);
                for (bd_id, _vni, remote_vtep) in vxlan_targets {
                    let _ = super::vxlan_stage::encap_and_enqueue_vxlan_target(
                        left,
                        ingress_ifindex,
                        ingress_tx_pipeline,
                        ingress_live,
                        right,
                        worker_ctx.forwarding,
                        Some(worker_ctx.dynamic_neighbors),
                        bd_id,
                        remote_vtep,
                        vxlan_inner.as_slice(),
                        true,
                        &ha_active,
                    );
                }
                recycle(vxlan_inner);
            }
            // #20026: Hand IPv4/IPv6 BUM control frames (DHCP, RA/RS/DHCPv6,
            // multicast control) into the IRB L3 pipeline after flooding to
            // bridge members so kernel host-stack services on `br-*` receive them.
            if let Some(irb_ifindex) = l3_punt_irb {
                return L2PollOutcome::BviTerminate {
                    irb_ifindex,
                    ingress_vlan_id: effective_bvi_vlan_id(),
                    untagged_frame: crate::l2::forward::strip_outer_vlan_for_bvi_pooled(raw_frame),
                };
            }
            L2PollOutcome::Consumed
        }
        L2IngressAction::BviTerminate {
            irb_ifindex,
            untagged_frame,
            ..
        } => {
            let cap_slice = untagged_frame
                .as_ref()
                .map(|b| b.as_slice())
                .unwrap_or(raw_frame);
            obs_batch.capture_bvi_in(irb_ifindex, ingress_queue_id, cap_slice);
            handle_bvi_terminate_arp_local(
                worker_ctx.forwarding,
                worker_ctx.dynamic_neighbors,
                irb_ifindex,
                effective_bvi_vlan_id(),
                raw_frame,
                untagged_frame,
                now_ns,
                neigh_limiter,
            )
        }
    }
}

fn handle_bvi_terminate_arp_local(
    forwarding: &ForwardingState,
    dynamic_neighbors: &ShardedNeighborMap,
    irb_ifindex: i32,
    ingress_vlan_id: u16,
    raw_frame: &[u8],
    untagged_frame: Option<PooledBuffer>,
    now_ns: u64,
    neigh_limiter: Option<&mut crate::afxdp::neighbor_program_limiter::KernelNeighborProgramLimiter>,
) -> L2PollOutcome {
    if try_learn_bvi_arp_or_ndp(
        forwarding,
        dynamic_neighbors,
        irb_ifindex,
        raw_frame,
        now_ns,
        neigh_limiter,
    ) {
        if let Some(buf) = untagged_frame {
            recycle(buf);
        }
        return L2PollOutcome::Consumed;
    }
    L2PollOutcome::BviTerminate {
        irb_ifindex,
        ingress_vlan_id,
        untagged_frame,
    }
}

/// Handle ARP Reply and IPv6 NDP Neighbor Advertisement addressed to `irb_ifindex`
/// after VXLAN decapsulation, learning `(irb_ifindex, ip) -> mac` into `dynamic_neighbors`.
pub(super) fn handle_bvi_terminate_arp(
    worker_ctx: &WorkerContext<'_>,
    irb_ifindex: i32,
    untagged_frame: PooledBuffer,
    now_ns: u64,
    neigh_limiter: Option<&mut crate::afxdp::neighbor_program_limiter::KernelNeighborProgramLimiter>,
) -> L2PollOutcome {
    if try_learn_bvi_arp_or_ndp(
        worker_ctx.forwarding,
        worker_ctx.dynamic_neighbors,
        irb_ifindex,
        &untagged_frame,
        now_ns,
        neigh_limiter,
    ) {
        recycle(untagged_frame);
        return L2PollOutcome::Consumed;
    }
    L2PollOutcome::BviTerminate {
        irb_ifindex,
        ingress_vlan_id: 0,
        untagged_frame: Some(untagged_frame),
    }
}

/// #20025 + #20026: Guarded ARP Reply and NDP Neighbor Advertisement learning on
/// an IRB/BVI interface. Enforces on-link validation (#15247), solicitation/override
/// overwrite gates (#10704/#15097/#19230) with refusal accounting, and rate-limited
/// kernel neighbor sync (`add_kernel_neighbor`, #5288).
pub(super) fn try_learn_bvi_arp_or_ndp(
    forwarding: &ForwardingState,
    dynamic_neighbors: &ShardedNeighborMap,
    irb_ifindex: i32,
    frame: &[u8],
    now_ns: u64,
    neigh_limiter: Option<&mut crate::afxdp::neighbor_program_limiter::KernelNeighborProgramLimiter>,
) -> bool {
    if let super::super::parser::ArpClassification::Reply(arp) =
        super::super::parser::classify_arp(frame)
    {
        if neighbor_mac_is_learnable(arp.sender_mac)
            && neighbor_ip_is_learnable(arp.sender_ip)
            && !forwarding.owns_configured_ip(arp.sender_ip)
            && bvi_neighbor_ip_on_link(forwarding, irb_ifindex, arp.sender_ip)
        {
            let key = (irb_ifindex, arp.sender_ip);
            let solicited = dynamic_neighbors.peek_arp_reply_solicited_for_mac(
                &key,
                Some(arp.sender_mac),
                now_ns,
            );
            let Some(changed) = dynamic_neighbors.insert_arp_reply_if_solicited_allows_at(
                key,
                NeighborEntry {
                    mac: arp.sender_mac,
                },
                solicited,
                now_ns,
            ) else {
                super::super::neighbor::report_arp_overwrite_refusal(
                    dynamic_neighbors,
                    key,
                    arp.sender_mac,
                    now_ns,
                    if arp.gratuitous {
                        "gratuitous"
                    } else {
                        "unsolicited"
                    },
                );
                return true;
            };
            if changed {
                dynamic_neighbors.take_arp_reply_solicited(&key, now_ns);
            }
            if let Some(limiter) = neigh_limiter
                && limiter.should_program(key, arp.sender_mac, changed, now_ns)
            {
                super::super::neighbor::add_kernel_neighbor(key.0, key.1, arp.sender_mac);
            }
        }
        return true;
    }
    if let Some(na) = super::super::parser::parse_ndp_neighbor_advert(frame)
        && let Some(mac) = na.target_mac
    {
        if neighbor_mac_is_learnable(mac)
            && neighbor_ip_is_learnable(na.target_ip)
            && !forwarding.owns_configured_ip(na.target_ip)
            && bvi_neighbor_ip_on_link(forwarding, irb_ifindex, na.target_ip)
        {
            let key = (irb_ifindex, na.target_ip);
            let static_prior_mac = forwarding.neighbors.get(&key).map(|e| e.mac);
            let Some(changed) = dynamic_neighbors.insert_ndp_na_if_override_allows_at(
                key,
                NeighborEntry { mac },
                na.override_flag,
                na.solicited,
                static_prior_mac,
                now_ns,
            ) else {
                if na.override_flag {
                    super::super::neighbor::report_na_unsolicited_override_refusal(
                        dynamic_neighbors,
                        key,
                        mac,
                        now_ns,
                    );
                }
                return true;
            };
            if let Some(limiter) = neigh_limiter
                && limiter.should_program(key, mac, changed, now_ns)
            {
                super::super::neighbor::add_kernel_neighbor(key.0, key.1, mac);
            }
        }
        return true;
    }
    false
}

/// Build or borrow the routed L3 frame bytes for `dispatch_l3_to_bvi_forward` without
/// per-packet `Vec` allocations. Returns `(owned_pooled_buf_to_recycle, borrowed_slice)`.
fn resolve_l3_to_bvi_frame<'a>(
    ingress_area: &'a UmemAreaHandle,
    request: &'a PendingForwardRequest,
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> (Option<PooledBuffer>, Option<&'a [u8]>) {
    let mut bvi_decision = request.decision;
    bvi_decision.resolution.tx_vlan_id = 0; // L2 rewrite pushes member VLAN
    match &request.frame {
        PendingForwardFrame::Prebuilt(buf) => (None, Some(buf.as_slice())),
        PendingForwardFrame::PrebuiltTransit { frame, .. } => (None, Some(frame.as_slice())),
        PendingForwardFrame::Owned(src_bytes) => {
            let built = crate::afxdp::frame::build_forwarded_frame_from_frame_with_options(
                src_bytes,
                request.meta,
                &bvi_decision,
                forwarding,
                crate::afxdp::frame::ForwardFrameBuildOptions {
                    dscp_rewrite: request.dscp_rewrite,
                    ..Default::default()
                },
                dynamic_neighbors,
            )
            .map(|(buf, _)| buf);
            (built, None)
        }
        PendingForwardFrame::Live => {
            let built = ingress_area
                .area()
                .slice(request.desc.addr as usize, request.desc.len as usize)
                .and_then(|src_slice| {
                    crate::afxdp::frame::build_forwarded_frame_from_frame_with_options(
                        src_slice,
                        request.meta,
                        &bvi_decision,
                        forwarding,
                        crate::afxdp::frame::ForwardFrameBuildOptions {
                            dscp_rewrite: request.dscp_rewrite,
                            ..Default::default()
                        },
                        dynamic_neighbors,
                    )
                })
                .map(|(buf, _)| buf);
            (built, None)
        }
    }
}

fn emit_bvi_mtu_ptb(
    ingress_binding: &mut BindingWorker,
    ingress_area: &UmemAreaHandle,
    request: &PendingForwardRequest,
    egress_mtu: usize,
    forwarding: &ForwardingState,
    ingress_ident: &BindingIdentity,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) {
    let source_slice: Option<&[u8]> = match &request.frame {
        PendingForwardFrame::Live => ingress_area
            .area()
            .slice(request.desc.addr as usize, request.desc.len as usize),
        PendingForwardFrame::Owned(bytes) => Some(bytes.as_slice()),
        PendingForwardFrame::Prebuilt(buf) => Some(buf.as_slice()),
        PendingForwardFrame::PrebuiltTransit {
            ingress_source: PrebuiltTransitIngress::Owned(bytes),
            ..
        } => Some(bytes.as_slice()),
        PendingForwardFrame::PrebuiltTransit {
            ingress_source: PrebuiltTransitIngress::Descriptor,
            ..
        } => ingress_area
            .area()
            .slice(request.desc.addr as usize, request.desc.len as usize),
    };
    let Some(source_frame) = source_slice else {
        return;
    };
    let mut ptb_decision = request.decision;
    ptb_decision.resolution.route_mtu = egress_mtu as u32;
    let outcome = crate::afxdp::tx::dispatch::compute_forwarded_egress_ptb_with_dynamic_and_dscp(
        source_frame,
        request.meta,
        &ptb_decision,
        forwarding,
        request.decision.nat.nat64,
        false,
        ingress_ident,
        recent_exceptions,
        dynamic_neighbors,
        request.dscp_rewrite,
    );
    if let Some(reply_bytes) = outcome.ptb_reply {
        let max_pending = ingress_binding.tx_pipeline.max_pending_tx;
        if max_pending == 0 || ingress_binding.tx_pipeline.pending_tx_local.len() < max_pending {
            ingress_binding
                .tx_pipeline
                .pending_tx_local
                .push_back(TxRequest {
                    bytes: PooledBuffer::from(reply_bytes),
                    expected_ports: None,
                    expected_addr_family: 0,
                    expected_protocol: 0,
                    flow_key: None,
                    egress_ifindex: ingress_binding.ifindex,
                    cos_queue_id: None,
                    dscp_rewrite: None,
                    mirror_clone: false,
                    overlap_admissions: None,
                    enqueue_ns: 0,
                });
        }
    }
}

/// Bridge an L3-routed `PendingForwardRequest` targeting an `irb.<unit>` BVI directly into
/// the bridge domain's member port(s), emit ICMP PTB on egress MTU violation, and ALWAYS
/// recycle the ingress UMEM RX frame across ALL `PendingForwardFrame` variants.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::afxdp) fn dispatch_l3_to_bvi_forward(
    left: &mut [BindingWorker],
    ingress_binding: &mut BindingWorker,
    right: &mut [BindingWorker],
    ingress_area: &UmemAreaHandle,
    request: &mut PendingForwardRequest,
    source_offset: u64,
    now_ns: u64,
    forwarding: &ForwardingState,
    ingress_ident: &BindingIdentity,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> bool {
    let now_secs = now_ns / 1_000_000_000;
    let mut enqueued = false;
    let (owned_buf, borrowed_slice) =
        resolve_l3_to_bvi_frame(ingress_area, request, forwarding, dynamic_neighbors);
    let routed_slice = owned_buf.as_ref().map(|b| b.as_slice()).or(borrowed_slice);

    if let Some(bytes) = routed_slice {
        let irb_ifindex = request.decision.resolution.egress_ifindex;
        match evaluate_l3_to_bvi_egress(
            &forwarding.l2,
            &forwarding.l2_runtime,
            irb_ifindex,
            bytes,
            now_ns,
            |rg| forwarding.l2_runtime.is_rg_active_at(rg, now_secs),
        ) {
            L3ToBviAction::UnicastTx(mut target) => {
                apply_bvi_member_cos_queue_id(forwarding, &mut target, request.cos_queue_id);
                crate::afxdp::capture::capture_bvi_out(
                    ingress_binding.telemetry.observability.as_deref(),
                    ingress_binding.worker_id,
                    ingress_binding.queue_id,
                    irb_ifindex,
                    bytes,
                    now_ns,
                );
                enqueued = enqueue_l2_tx_target_split(
                    left,
                    ingress_binding.ifindex,
                    &mut ingress_binding.tx_pipeline,
                    ingress_binding.live.as_ref(),
                    right,
                    &forwarding.l2_runtime,
                    target,
                );
            }
            L3ToBviAction::UnicastVxlan {
                bd_id, remote_vtep, ..
            } => {
                let ha_check = |rg: i32| forwarding.l2_runtime.is_rg_active_at(rg, now_secs);
                match super::vxlan_stage::encap_and_enqueue_vxlan_target(
                    left,
                    ingress_binding.ifindex,
                    &mut ingress_binding.tx_pipeline,
                    ingress_binding.live.as_ref(),
                    right,
                    forwarding,
                    dynamic_neighbors,
                    bd_id,
                    remote_vtep,
                    bytes,
                    false,
                    &ha_check,
                ) {
                    Ok(()) => {
                        enqueued = true;
                        crate::afxdp::capture::capture_bvi_out(
                            ingress_binding.telemetry.observability.as_deref(),
                            ingress_binding.worker_id,
                            ingress_binding.queue_id,
                            irb_ifindex,
                            bytes,
                            now_ns,
                        );
                    }
                    Err(crate::l2::vxlan::VxlanEncapError::MtuExceeded {
                        effective_inner_mtu,
                        ..
                    }) => {
                        super::vxlan_stage::emit_vxlan_pmtu_icmp(
                            ingress_binding,
                            ingress_area,
                            request,
                            effective_inner_mtu,
                            forwarding,
                            now_secs,
                        );
                    }
                    Err(_) => {}
                }
            }
            L3ToBviAction::FloodTx {
                targets,
                vxlan_targets,
            } => {
                let mut any_sent = false;
                for mut target in targets {
                    apply_bvi_member_cos_queue_id(forwarding, &mut target, request.cos_queue_id);
                    if enqueue_l2_tx_target_split(
                        left,
                        ingress_binding.ifindex,
                        &mut ingress_binding.tx_pipeline,
                        ingress_binding.live.as_ref(),
                        right,
                        &forwarding.l2_runtime,
                        target,
                    ) {
                        any_sent = true;
                    }
                }
                let ha_check = |rg: i32| forwarding.l2_runtime.is_rg_active_at(rg, now_secs);
                let mut min_vxlan_inner_mtu: Option<usize> = None;
                let mut any_vxlan_sent = false;
                for (bd_id, _vni, remote_vtep) in vxlan_targets {
                    match super::vxlan_stage::encap_and_enqueue_vxlan_target(
                        left,
                        ingress_binding.ifindex,
                        &mut ingress_binding.tx_pipeline,
                        ingress_binding.live.as_ref(),
                        right,
                        forwarding,
                        dynamic_neighbors,
                        bd_id,
                        remote_vtep,
                        bytes,
                        true,
                        &ha_check,
                    ) {
                        Ok(()) => any_vxlan_sent = true,
                        Err(crate::l2::vxlan::VxlanEncapError::MtuExceeded {
                            effective_inner_mtu,
                            ..
                        }) => {
                            min_vxlan_inner_mtu = Some(
                                min_vxlan_inner_mtu
                                    .map_or(effective_inner_mtu, |p| p.min(effective_inner_mtu)),
                            );
                        }
                        Err(_) => {}
                    }
                }
                if any_sent || any_vxlan_sent {
                    enqueued = true;
                    crate::afxdp::capture::capture_bvi_out(
                        ingress_binding.telemetry.observability.as_deref(),
                        ingress_binding.worker_id,
                        ingress_binding.queue_id,
                        irb_ifindex,
                        bytes,
                        now_ns,
                    );
                }
                if !any_vxlan_sent && let Some(inner_mtu) = min_vxlan_inner_mtu {
                    super::vxlan_stage::emit_vxlan_pmtu_icmp(
                        ingress_binding,
                        ingress_area,
                        request,
                        inner_mtu,
                        forwarding,
                        now_secs,
                    );
                }
            }
            L3ToBviAction::MtuExceeded { mtu } => {
                emit_bvi_mtu_ptb(
                    ingress_binding,
                    ingress_area,
                    request,
                    mtu,
                    forwarding,
                    ingress_ident,
                    recent_exceptions,
                    dynamic_neighbors,
                );
            }
            L3ToBviAction::Drop(_) | L3ToBviAction::NotBvi => {}
        }
    }

    if let Some(buf) = owned_buf {
        recycle(buf);
    }

    // CRITICAL: EVERY PendingForwardRequest holds a live ingress UMEM frame at
    // `source_offset` regardless of `PendingForwardFrame` variant (`Live`, `Owned`,
    // `Prebuilt`, `PrebuiltTransit`). Recycle origin-aware (#19995) so TX-pool
    // `lt-*` frames return to `free_tx_frames` and native RX frames return to
    // `pending_fill_frames`.
    let source_meta_flags = match &request.frame {
        PendingForwardFrame::PrebuiltTransit { ingress_meta, .. } => {
            request.meta.meta_flags | ingress_meta.meta_flags
        }
        _ => request.meta.meta_flags,
    };
    let source_is_tx_pool =
        (source_meta_flags & crate::afxdp::loopback_pair::LOOPBACK_REINJECT_INGRESS_FLAG) != 0;
    crate::afxdp::tx::recycle_ingress_source_frame(
        ingress_binding,
        source_offset,
        source_is_tx_pool,
        now_ns,
    );
    enqueued
}

#[cfg(test)]
mod tests_20413_bvi_pool {
    use super::*;
    use crate::l2::forward::strip_outer_vlan_for_bvi_pooled;

    fn tagged_ipv4_bvi_frame() -> Vec<u8> {
        let mut f = vec![0u8; 64];
        f[0..6].copy_from_slice(&[0x02, 0x00, 0x5e, 0x00, 0x01, 0x10]);
        f[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
        f[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        f[14..16].copy_from_slice(&100u16.to_be_bytes());
        f[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
        f[18] = 0x45;
        f
    }

    fn tagged_ipv6_bvi_frame() -> Vec<u8> {
        let mut f = vec![0u8; 80];
        f[0..6].copy_from_slice(&[0x02, 0x00, 0x5e, 0x00, 0x01, 0x10]);
        f[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02]);
        f[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        f[14..16].copy_from_slice(&100u16.to_be_bytes());
        f[16..18].copy_from_slice(&0x86DDu16.to_be_bytes());
        f[18] = 0x60;
        f
    }

    #[test]
    fn bvi_l3_handoff_routed_v4_and_v6_recycles_pooled_buffer_without_pool_drain_20413() {
        let forwarding = ForwardingState::default();
        let dyn_neigh = ShardedNeighborMap::default();

        for raw in [tagged_ipv4_bvi_frame(), tagged_ipv6_bvi_frame()] {
            // Warm the pool with one stripped frame and return it via RecycledOwnedFrame::drop.
            let warm_ptr = {
                let pooled = strip_outer_vlan_for_bvi_pooled(&raw).expect("tagged frame stripped");
                let out = handle_bvi_terminate_arp_local(
                    &forwarding,
                    &dyn_neigh,
                    500,
                    100,
                    &raw,
                    Some(pooled),
                    1_000_000_000,
                    None,
                );
                let L2PollOutcome::BviTerminate {
                    untagged_frame: Some(buf),
                    ..
                } = out
                else {
                    panic!("expected BviTerminate with PooledBuffer");
                };
                let mut guard = PooledBviFrame::none();
                guard.set(buf);
                let promoted = RecycledOwnedFrame::new(guard.take().map(Vec::from));
                promoted.as_ref().unwrap().as_ptr()
            };

            // 100 routed tagged-IRB iterations must reuse the exact same pooled allocation
            // across all three ownership exits: local RecycledOwnedFrame::drop,
            // PendingForwardFrame::Owned::drop, and PrebuiltTransitIngress::Owned::drop.
            for i in 0..100 {
                let pooled = strip_outer_vlan_for_bvi_pooled(&raw).expect("tagged frame stripped");
                let out = handle_bvi_terminate_arp_local(
                    &forwarding,
                    &dyn_neigh,
                    500,
                    100,
                    &raw,
                    Some(pooled),
                    1_000_000_000,
                    None,
                );
                let L2PollOutcome::BviTerminate {
                    untagged_frame: Some(buf),
                    ..
                } = out
                else {
                    panic!("expected BviTerminate at iter {i}");
                };
                let mut guard = PooledBviFrame::none();
                guard.set(buf);
                let mut promoted = RecycledOwnedFrame::new(guard.take().map(Vec::from));
                assert_eq!(
                    promoted.as_ref().unwrap().as_ptr(),
                    warm_ptr,
                    "routed tagged-IRB iteration {i} drained redirect_pool and heap-allocated"
                );
                match i % 3 {
                    0 => {
                        // Drop via RecycledOwnedFrame directly (inline TX / local drop path).
                    }
                    1 => {
                        // Move into PendingForwardFrame::Owned and drop (queued TX path).
                        let owned = PendingForwardFrame::Owned(promoted.take().unwrap());
                        drop(owned);
                    }
                    _ => {
                        // Move into PrebuiltTransitIngress::Owned and drop (LB/mirror path).
                        let ingress = PrebuiltTransitIngress::Owned(promoted.take().unwrap());
                        drop(ingress);
                    }
                }
            }
        }
    }
}
