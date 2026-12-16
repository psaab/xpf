use super::*;
use crate::afxdp::cos::redirect_pool;
use crate::afxdp::loopback_pair::{
    LOOPBACK_REINJECT_INGRESS_FLAG, MAX_LOOPBACK_HOPS, clear_worker_loopback_reinject_for_test,
    pop_worker_loopback_reinject,
};
use crate::afxdp::LoopbackPeerEndpoint;

fn run_lt_dispatch_single(
    forwarding: &ForwardingState,
    request: PendingForwardRequest,
    active_rgs: Option<&ForwardingActiveRgs>,
) -> (usize, usize) {
    clear_worker_loopback_reinject_for_test();
    let mut bindings = vec![BindingWorker::new_for_mirror_test(0, 0, 11, 0)];
    let initial_free_tx = bindings[0].tx_pipeline.free_tx_frames.len();
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
        Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
        BTreeMap::new();
    let mut pending = vec![request];
    let mut post_recycles = Vec::new();
    let ingress_ident = bindings[0].identity();
    let ingress_live = Arc::clone(&bindings[0].live);
    let mut dbg = DebugPollCounters::default();
    let mut counters = BatchCounters::default();
    let (left, rest) = bindings.split_at_mut(0);
    let (ingress, right) = rest.split_first_mut().expect("ingress binding");

    enqueue_pending_forwards_with_dynamic(
        left,
        0,
        ingress,
        right,
        &lookup,
        &mirror_targets,
        &mut pending,
        &mut post_recycles,
        1,
        forwarding,
        None,
        &ingress_ident,
        &ingress_live,
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut dbg,
        &mut counters,
        0,
        &worker_commands_by_id,
        None,
        active_rgs,
    );

    while let Some((buf, _)) = pop_worker_loopback_reinject() {
        redirect_pool::recycle(buf);
    }
    let rx_recycled = ingress_recycled_count(&bindings[0]);
    let tx_returned = bindings[0]
        .tx_pipeline
        .free_tx_frames
        .len()
        .saturating_sub(initial_free_tx);
    (rx_recycled, tx_returned)
}

fn lt_forwarding(peer: LoopbackPeerEndpoint) -> ForwardingState {
    let mut forwarding = test_forwarding_with_egress_mtu(1500);
    forwarding.parity.loopback_peers.insert(80, peer);
    forwarding
}

fn default_peer() -> LoopbackPeerEndpoint {
    LoopbackPeerEndpoint {
        peer_ifindex: 81,
        local_mac: [0x02, 0, 0, 0, 0, 1],
        peer_mac: [0x02, 0, 0, 0, 0, 2],
        admin_disabled: false,
        peer_admin_disabled: false,
        mtu: 1500,
        redundancy_group: 0,
        peer_redundancy_group: 0,
    }
}

#[test]
fn lt_intercept_recycles_owned_prebuilt_and_prebuilt_transit_on_delivery_and_guards_19996() {
    let pkt = build_ipv4_test_packet(64);

    // 1. Owned -> lt-* (delivery + all guard drops: admin_down, ha_inactive,
    //    hop_limit, ttl_expired, mtu_exceeded, build_failed) must recycle RX=1.
    let mut ttl1_pkt = pkt.clone();
    ttl1_pkt[14 + 8] = 1; // IPv4 TTL = 1 -> DroppedTtlExpired
    let tiny_bad_pkt = vec![0u8; 10]; // truncated -> DroppedBuildFailed

    let cases: Vec<(&str, ForwardingState, Vec<u8>, u8, Option<ForwardingActiveRgs>)> = vec![
        ("owned_delivery", lt_forwarding(default_peer()), pkt.clone(), 0, None),
        (
            "owned_admin_down",
            lt_forwarding(LoopbackPeerEndpoint {
                admin_disabled: true,
                ..default_peer()
            }),
            pkt.clone(),
            0,
            None,
        ),
        (
            "owned_ha_inactive",
            lt_forwarding(LoopbackPeerEndpoint {
                redundancy_group: 2,
                ..default_peer()
            }),
            pkt.clone(),
            0,
            Some(ForwardingActiveRgs::default()),
        ),
        (
            "owned_hop_limit",
            lt_forwarding(default_peer()),
            pkt.clone(),
            LOOPBACK_REINJECT_INGRESS_FLAG | MAX_LOOPBACK_HOPS,
            None,
        ),
        ("owned_ttl_expired", lt_forwarding(default_peer()), ttl1_pkt, 0, None),
        (
            "owned_mtu_exceeded",
            lt_forwarding(LoopbackPeerEndpoint {
                mtu: 40,
                ..default_peer()
            }),
            pkt.clone(),
            0,
            None,
        ),
        ("owned_build_failed", lt_forwarding(default_peer()), tiny_bad_pkt, 0, None),
    ];

    for (label, fwd, bytes, meta_flags, active_rgs) in cases {
        let mut req = test_live_forward_request_for_frame(
            bytes.len(),
            test_forwarding_decision_to_bound_ifindex(22),
        );
        req.desc.addr = 4096;
        req.meta.meta_flags = meta_flags;
        req.frame = PendingForwardFrame::Owned(bytes);
        let (rx_recycled, tx_returned) = run_lt_dispatch_single(&fwd, req, active_rgs.as_ref());
        if (meta_flags & LOOPBACK_REINJECT_INGRESS_FLAG) != 0 {
            assert_eq!(rx_recycled, 0, "{label}: TX-pool source must not enter RX fill");
            assert_eq!(tx_returned, 1, "{label}: TX-pool source must return to free_tx_frames");
        } else {
            assert_eq!(rx_recycled, 1, "{label}: native RX Owned source must recycle once");
            assert_eq!(tx_returned, 0, "{label}: native RX Owned source must not enter free_tx_frames");
        }
    }

    // 2. Prebuilt -> lt-* recycles native RX source exactly once.
    let fwd = lt_forwarding(default_peer());
    let mut pb_buf = redirect_pool::checkout_with_capacity(pkt.len());
    pb_buf.extend_from_slice(&pkt);
    let mut pb_req = test_live_forward_request_for_frame(
        pkt.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    pb_req.desc.addr = 8192;
    pb_req.frame = PendingForwardFrame::Prebuilt(pb_buf);
    let (rx_recycled, tx_returned) = run_lt_dispatch_single(&fwd, pb_req, None);
    assert_eq!(rx_recycled, 1, "Prebuilt -> lt-* must recycle source RX descriptor");
    assert_eq!(tx_returned, 0);

    // 3. PrebuiltTransit -> lt-* recycles native RX source exactly once (and
    //    TX-pool origin returns to free_tx_frames when ingress_meta carries the flag).
    let mut pbt_buf = redirect_pool::checkout_with_capacity(pkt.len());
    pbt_buf.extend_from_slice(&pkt);
    let mut pbt_req = test_live_forward_request_for_frame(
        pkt.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    pbt_req.desc.addr = 12288;
    let pbt_meta = pbt_req.meta;
    pbt_req.frame = PendingForwardFrame::PrebuiltTransit {
        frame: pbt_buf,
        ingress_source: PrebuiltTransitIngress::Owned(pkt.clone()),
        ingress_meta: pbt_meta,
    };
    let (rx_recycled, tx_returned) = run_lt_dispatch_single(&fwd, pbt_req, None);
    assert_eq!(rx_recycled, 1, "PrebuiltTransit -> lt-* must recycle source RX descriptor");
    assert_eq!(tx_returned, 0);

    let mut pbt_tx_buf = redirect_pool::checkout_with_capacity(pkt.len());
    pbt_tx_buf.extend_from_slice(&pkt);
    let mut pbt_tx_req = test_live_forward_request_for_frame(
        pkt.len(),
        test_forwarding_decision_to_bound_ifindex(22),
    );
    pbt_tx_req.desc.addr = 16384;
    let mut pbt_tx_ingress_meta = pbt_tx_req.meta;
    pbt_tx_ingress_meta.meta_flags = LOOPBACK_REINJECT_INGRESS_FLAG | 1;
    pbt_tx_req.frame = PendingForwardFrame::PrebuiltTransit {
        frame: pbt_tx_buf,
        ingress_source: PrebuiltTransitIngress::Owned(pkt),
        ingress_meta: pbt_tx_ingress_meta,
    };
    let (rx_recycled, tx_returned) = run_lt_dispatch_single(&fwd, pbt_tx_req, None);
    assert_eq!(rx_recycled, 0, "PrebuiltTransit from lt-* TX pool must not enter RX fill");
    assert_eq!(tx_returned, 1, "PrebuiltTransit from lt-* TX pool must return to free_tx_frames");
}
