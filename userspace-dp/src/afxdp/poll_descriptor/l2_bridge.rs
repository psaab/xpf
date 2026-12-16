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
use crate::afxdp::cos::redirect_pool::{PooledBuffer, recycle};
use crate::afxdp::worker::WorkerTxPipeline;
use crate::l2::{
    L2IngressAction, L2TxTarget, L3ToBviAction, SharedL2Runtime, evaluate_l2_ingress,
    evaluate_l3_to_bvi_egress,
};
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
        untagged_frame: Option<Vec<u8>>,
    },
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
        cos_queue_id: None,
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: 0,
    }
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

#[inline]
pub(super) fn record_bvi_neighbor_hint(
    worker_ctx: &WorkerContext<'_>,
    hint: crate::l2::forward::L2BviNeighborHint,
) {
    if neighbor_mac_is_learnable(hint.mac)
        && neighbor_ip_is_learnable(hint.ip)
        && !worker_ctx.forwarding.owns_configured_ip(hint.ip)
    {
        let _ = worker_ctx
            .dynamic_neighbors
            .insert_if_changed((hint.irb_ifindex, hint.ip), NeighborEntry { mac: hint.mac });
    }
}

/// Evaluate L2 ingress on a worker binding when `forwarding.l2.has_bridge_domains` is true.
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
    let ha_active = |rg: i32| -> bool {
        if rg <= 0 || batch_ha.is_empty() {
            true
        } else {
            batch_ha.is_forwarding_active(rg, now_secs)
        }
    };
    let l2_rt = &worker_ctx.forwarding.l2_runtime;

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
                record_bvi_neighbor_hint(worker_ctx, hint);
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
            if let Some(punt) = bvi_punt {
                obs_batch.capture_bvi_in(punt.irb_ifindex, ingress_queue_id, raw_frame);
                if let Some(hint) = punt.learned_neighbor {
                    record_bvi_neighbor_hint(worker_ctx, hint);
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
                    if let Some(na) = super::super::parser::parse_ndp_neighbor_advert(raw_frame)
                        && let Some(mac) = na.target_mac
                    {
                        record_bvi_neighbor_hint(
                            worker_ctx,
                            crate::l2::forward::L2BviNeighborHint {
                                irb_ifindex: punt.irb_ifindex,
                                ip: na.target_ip,
                                mac,
                            },
                        );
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
            handle_bvi_terminate_arp_local(worker_ctx, irb_ifindex, raw_frame, untagged_frame)
        }
    }
}

fn handle_bvi_terminate_arp_local(
    worker_ctx: &WorkerContext<'_>,
    irb_ifindex: i32,
    raw_frame: &[u8],
    untagged_frame: Option<PooledBuffer>,
) -> L2PollOutcome {
    if try_learn_bvi_arp_or_ndp(worker_ctx, irb_ifindex, raw_frame) {
        if let Some(buf) = untagged_frame {
            recycle(buf);
        }
        return L2PollOutcome::Consumed;
    }
    L2PollOutcome::BviTerminate {
        irb_ifindex,
        untagged_frame: untagged_frame.map(Vec::from),
    }
}

/// Handle ARP Reply and IPv6 NDP Neighbor Advertisement addressed to `irb_ifindex`
/// after VXLAN decapsulation, learning `(irb_ifindex, ip) -> mac` into `dynamic_neighbors`.
pub(super) fn handle_bvi_terminate_arp(
    worker_ctx: &WorkerContext<'_>,
    irb_ifindex: i32,
    untagged_frame: Vec<u8>,
) -> L2PollOutcome {
    if try_learn_bvi_arp_or_ndp(worker_ctx, irb_ifindex, &untagged_frame) {
        return L2PollOutcome::Consumed;
    }
    L2PollOutcome::BviTerminate {
        irb_ifindex,
        untagged_frame: Some(untagged_frame),
    }
}

fn try_learn_bvi_arp_or_ndp(
    worker_ctx: &WorkerContext<'_>,
    irb_ifindex: i32,
    frame: &[u8],
) -> bool {
    if let super::super::parser::ArpClassification::Reply(arp) =
        super::super::parser::classify_arp(frame)
    {
        record_bvi_neighbor_hint(
            worker_ctx,
            crate::l2::forward::L2BviNeighborHint {
                irb_ifindex,
                ip: arp.sender_ip,
                mac: arp.sender_mac,
            },
        );
        return true;
    }
    if let Some(na) = super::super::parser::parse_ndp_neighbor_advert(frame)
        && let Some(mac) = na.target_mac
    {
        record_bvi_neighbor_hint(
            worker_ctx,
            crate::l2::forward::L2BviNeighborHint {
                irb_ifindex,
                ip: na.target_ip,
                mac,
            },
        );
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
) {
    let now_secs = now_ns / 1_000_000_000;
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
            L3ToBviAction::UnicastTx(target) => {
                crate::afxdp::capture::capture_bvi_out(
                    ingress_binding.telemetry.observability.as_deref(),
                    ingress_binding.worker_id,
                    ingress_binding.queue_id,
                    irb_ifindex,
                    bytes,
                    now_ns,
                );
                let _ = enqueue_l2_tx_target_split(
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
                for target in targets {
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

    // CRITICAL: EVERY PendingForwardRequest holds a live ingress RX UMEM frame at
    // `source_offset` regardless of `PendingForwardFrame` variant (`Live`, `Owned`,
    // `Prebuilt`, `PrebuiltTransit`). Recycle unconditionally to prevent UMEM leaks.
    ingress_binding
        .tx_pipeline
        .pending_fill_frames
        .push_back(source_offset);
    if ingress_binding.tx_pipeline.pending_fill_frames.len() >= FILL_BATCH_SIZE {
        let _ = drain_pending_fill(ingress_binding, now_ns);
    }
}
