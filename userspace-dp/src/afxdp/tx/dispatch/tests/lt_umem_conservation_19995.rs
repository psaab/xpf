use super::*;
use crate::afxdp::loopback_pair::LOOPBACK_REINJECT_INGRESS_FLAG;

#[test]
fn lt_reinjected_physical_transit_and_drops_conserve_tx_pool_19995() {
    let pkt = build_ipv4_test_packet(64);
    let forwarding = test_forwarding_with_egress_mtu(1500);

    // 1. Cross-binding lt-* -> physical transit (different bindings / UMEMs)
    //    AND 2. Same-binding lt-* -> physical hairpin (same UMEM, where in-place
    //    FillOnSlot would previously have migrated the TX-pool addr into RX fill).
    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, 22, 0),
    ];
    let tx_pool_initial = bindings[0].tx_pipeline.free_tx_frames.len();
    let target_tx_initial = bindings[1].tx_pipeline.free_tx_frames.len();

    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
        Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> =
        BTreeMap::new();

    // Run 8 rounds of lt-* -> physical (cross-binding), same-binding hairpin,
    // and no-egress-binding drop. Every staged TX-pool offset must return to
    // ingress free_tx_frames with ZERO entries entering RX fill.
    for round in 0..8usize {
        let addr_cross = bindings[0]
            .tx_pipeline
            .free_tx_frames
            .pop_front()
            .expect("tx pool addr cross");
        let addr_same = bindings[0]
            .tx_pipeline
            .free_tx_frames
            .pop_front()
            .expect("tx pool addr same");
        let addr_drop = bindings[0]
            .tx_pipeline
            .free_tx_frames
            .pop_front()
            .expect("tx pool addr drop");
        {
            let area = bindings[0].umem.area_mut().expect("ingress umem area");
            for addr in [addr_cross, addr_same, addr_drop] {
                area.slice_mut(addr as usize, pkt.len())
                    .expect("slice")
                    .copy_from_slice(&pkt);
            }
        }

        let mut req_cross = test_live_forward_request_for_frame(
            pkt.len(),
            test_forwarding_decision_to_bound_ifindex(22),
        );
        req_cross.desc.addr = addr_cross;
        req_cross.meta.meta_flags = LOOPBACK_REINJECT_INGRESS_FLAG | 1;

        let mut req_same = test_live_forward_request_for_frame(
            pkt.len(),
            test_forwarding_decision_to_bound_ifindex(11),
        );
        req_same.desc.addr = addr_same;
        req_same.meta.meta_flags = LOOPBACK_REINJECT_INGRESS_FLAG | 1;

        let mut req_drop = test_live_forward_request_for_frame(
            pkt.len(),
            test_forwarding_decision_to_bound_ifindex(999),
        );
        req_drop.desc.addr = addr_drop;
        req_drop.meta.meta_flags = LOOPBACK_REINJECT_INGRESS_FLAG | 1;

        let mut pending = vec![req_cross, req_same, req_drop];
        let mut post_recycles = Vec::new();
        let ingress_ident = bindings[0].identity();
        let ingress_live = Arc::clone(&bindings[0].live);
        let mut dbg = DebugPollCounters::default();
        let mut counters = BatchCounters::default();
        let (left, rest) = bindings.split_at_mut(0);
        let (ingress, right) = rest.split_first_mut().expect("ingress binding");

        enqueue_pending_forwards(
            left,
            0,
            ingress,
            right,
            &lookup,
            &mirror_targets,
            &mut pending,
            &mut post_recycles,
            (round + 1) as u64,
            &forwarding,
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
        );

        assert_eq!(
            ingress_recycled_count(&bindings[0]),
            0,
            "round {round}: lt-* TX-pool descriptors must NEVER enter RX fill ring"
        );
        // Drain prepared TX on both bindings and return FreeTxFrame completions
        // to simulate normal TX ring completion.
        while let Some(prep) = bindings[0].tx_pipeline.pending_tx_prepared.pop_front() {
            assert_eq!(
                prep.recycle,
                PreparedTxRecycle::FreeTxFrame,
                "round {round}: same-binding lt-* TX must recycle to TX pool, never FillOnSlot"
            );
            bindings[0].tx_pipeline.free_tx_frames.push_back(prep.offset);
        }
        while let Some(prep) = bindings[1].tx_pipeline.pending_tx_prepared.pop_front() {
            assert_eq!(
                prep.recycle,
                PreparedTxRecycle::FreeTxFrame,
                "round {round}: cross-binding lt-* TX must recycle to target TX pool"
            );
            bindings[1].tx_pipeline.free_tx_frames.push_back(prep.offset);
        }
        assert_eq!(
            bindings[0].tx_pipeline.free_tx_frames.len(),
            tx_pool_initial,
            "round {round}: ingress TX pool count must be conserved"
        );
        assert_eq!(
            bindings[1].tx_pipeline.free_tx_frames.len(),
            target_tx_initial,
            "round {round}: egress TX pool count must be conserved"
        );
    }
}

#[test]
fn lt_pending_neigh_resolve_and_timeout_conserve_tx_pool_19995() {
    use std::net::{IpAddr, Ipv4Addr};

    let pkt = build_ipv4_test_packet(64);
    let mut forwarding = test_forwarding_with_egress_mtu(1500);
    for (ifidx, mac_last) in [(11, 0x11u8), (22, 0x22u8)] {
        forwarding.egress.insert(
            ifidx,
            EgressInterface {
                bind_ifindex: ifidx,
                vlan_id: 0,
                mtu: 1500,
                src_mac: [0x02, 0xbf, 0x72, 0x16, 0x00, mac_last],
                zone_id: TEST_WAN_ZONE_ID,
                redundancy_group: 0,
                primary_v4: None,
                primary_v6: None,
            },
        );
    }
    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, 22, 0),
    ];
    let tx_pool_initial = bindings[0].tx_pipeline.free_tx_frames.len();

    // Pop 3 TX-pool descriptors simulating lt-* loopback-reinjected packets that
    // hit MissingNeighbor:
    //  1) same-binding resolve (egress ifindex 11)
    //  2) cross-binding resolve (egress ifindex 22)
    //  3) unresolved timeout drop
    let addr_same = bindings[0]
        .tx_pipeline
        .free_tx_frames
        .pop_front()
        .expect("addr same");
    let addr_cross = bindings[0]
        .tx_pipeline
        .free_tx_frames
        .pop_front()
        .expect("addr cross");
    let addr_timeout = bindings[0]
        .tx_pipeline
        .free_tx_frames
        .pop_front()
        .expect("addr timeout");
    {
        let area = bindings[0].umem.area_mut().expect("ingress umem area");
        for addr in [addr_same, addr_cross, addr_timeout] {
            area.slice_mut(addr as usize, pkt.len())
                .expect("slice")
                .copy_from_slice(&pkt);
        }
    }

    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: pkt.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        ingress_ifindex: 81,
        meta_flags: LOOPBACK_REINJECT_INGRESS_FLAG | 1,
        ..Default::default()
    };
    meta.flow_src_addr[..4].copy_from_slice(&[10, 0, 11, 10]);
    meta.flow_dst_addr[..4].copy_from_slice(&[198, 51, 100, 50]);
    meta.flow_src_port = 40000;
    meta.flow_dst_port = 5353;

    let make_pending = |addr: u64, egress_ifindex: i32, nh: IpAddr| {
        let mut dec = test_forwarding_decision_to_bound_ifindex(egress_ifindex);
        dec.resolution.egress_ifindex = egress_ifindex;
        dec.resolution.disposition = ForwardingDisposition::MissingNeighbor;
        dec.resolution.neighbor_mac = None;
        dec.resolution.next_hop = Some(nh);
        PendingNeighPacket {
            addr,
            desc: XdpDesc {
                addr,
                len: pkt.len() as u32,
                options: 0,
            },
            meta,
            decision: dec,
            flow_key: None,
            queued_ns: 1_000_000,
            probe_attempts: 0,
            dpi_app_id: 0,
            fabric_ingress_zone: None,
        }
    };

    let key_same = (11, IpAddr::V4(Ipv4Addr::new(10, 0, 11, 99)));
    let key_cross = (22, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)));
    let key_timeout = (22, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 200)));
    bindings[0]
        .pending_neigh
        .insert(key_same, make_pending(addr_same, 11, key_same.1));
    bindings[0]
        .pending_neigh
        .insert(key_cross, make_pending(addr_cross, 22, key_cross.1));
    bindings[0]
        .pending_neigh
        .insert(key_timeout, make_pending(addr_timeout, 22, key_timeout.1));
    bindings[0]
        .pending_neigh_schedule
        .arm(key_timeout, 1_000_000);

    let dyn_neigh = Arc::new(ShardedNeighborMap::default());
    dyn_neigh.insert(
        key_same,
        NeighborEntry {
            mac: [0x02, 0xaa, 0x00, 0x00, 0x11, 0x99],
        },
    );
    dyn_neigh.insert(
        key_cross,
        NeighborEntry {
            mac: [0x02, 0xbb, 0x00, 0x00, 0x22, 0x99],
        },
    );

    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut shared_recycles = Vec::new();
    let mut counters = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let area = UmemAreaHandle::from_umem(&bindings[0].umem);

    // Sweep 1 (t = 2 ms): same-binding and cross-binding neighbors resolve ->
    // BOTH must take the copy path (pending_tx_local, NEVER prepared FillOnSlot)
    // and immediately recycle their TX-pool descriptors back to free_tx_frames.
    {
        let (left, rest) = bindings.split_at_mut(0);
        let (b0, right) = rest.split_first_mut().expect("binding 0");
        crate::afxdp::retry_pending_neigh(
            b0,
            left,
            0,
            right,
            &lookup,
            &mirror_targets,
            &forwarding,
            &dyn_neigh,
            None,
            2_000_000,
            area.area(),
            &mut shared_recycles,
            None,
            &mut counters,
            &recent_exceptions,
            &mut dbg,
        );
    }
    assert!(
        bindings[0].tx_pipeline.pending_tx_prepared.is_empty(),
        "lt-* TX-pool pending_neigh resolve must NEVER create FillOnSlot prepared TX on same binding"
    );
    assert!(
        bindings[1].tx_pipeline.pending_tx_prepared.is_empty(),
        "lt-* TX-pool pending_neigh resolve must NEVER create FillOnSlot prepared TX on cross binding"
    );
    assert_eq!(bindings[0].tx_pipeline.pending_tx_local.len(), 1);
    assert_eq!(bindings[1].tx_pipeline.pending_tx_local.len(), 1);
    assert_eq!(
        ingress_recycled_count(&bindings[0]),
        0,
        "resolved lt-* pending_neigh descriptors must NEVER enter RX fill ring"
    );
    assert_eq!(
        bindings[0].tx_pipeline.free_tx_frames.len(),
        tx_pool_initial - 1,
        "2 resolved lt-* descriptors must return to free_tx_frames (1 still parked for timeout)"
    );

    // Sweep 2 (t = 10 s): unresolved entry times out -> MUST return to free_tx_frames,
    // NEVER to RX fill ring.
    {
        let (left, rest) = bindings.split_at_mut(0);
        let (b0, right) = rest.split_first_mut().expect("binding 0");
        crate::afxdp::retry_pending_neigh(
            b0,
            left,
            0,
            right,
            &lookup,
            &mirror_targets,
            &forwarding,
            &dyn_neigh,
            None,
            10_000_000_000,
            area.area(),
            &mut shared_recycles,
            None,
            &mut counters,
            &recent_exceptions,
            &mut dbg,
        );
    }
    assert!(bindings[0].pending_neigh.is_empty());
    assert_eq!(
        ingress_recycled_count(&bindings[0]),
        0,
        "timed-out lt-* pending_neigh descriptor must NEVER enter RX fill ring"
    );
    assert_eq!(
        bindings[0].tx_pipeline.free_tx_frames.len(),
        tx_pool_initial,
        "all 3 lt-* pending_neigh TX-pool descriptors must be conserved in free_tx_frames"
    );
}

#[test]
fn stage_worker_loopback_empty_tx_pool_preserves_fifo_order_20623() {
    use crate::afxdp::cos::redirect_pool;
    use crate::afxdp::loopback_pair::{
        clear_worker_loopback_reinject_for_test, enqueue_worker_loopback_reinject,
        has_worker_loopback_reinject, stage_worker_loopback_descs,
    };

    clear_worker_loopback_reinject_for_test();
    let binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let area = UmemAreaHandle::from_umem(&binding.umem);
    let validation = ValidationState {
        snapshot_installed: true,
        config_generation: 7,
        fib_generation: 3,
        neighbor_generation: 1,
    };

    let make_frame = |marker: u8| {
        let mut buf = redirect_pool::checkout_with_capacity(64);
        buf.resize(64, marker);
        buf
    };
    let meta = UserspaceDpMeta {
        ingress_ifindex: 81,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: 64,
        ..Default::default()
    };

    // Enqueue same-flow frames A (0xAA) then B (0xBB).
    assert!(enqueue_worker_loopback_reinject(make_frame(0xAA), meta));
    assert!(enqueue_worker_loopback_reinject(make_frame(0xBB), meta));

    // Stage once with ZERO TX credit: must not drop or rotate [A, B] -> [B, A].
    let mut free_tx_frames: VecDeque<u64> = VecDeque::new();
    let mut injected_addrs: Vec<u64> = Vec::new();
    let staged_zero = stage_worker_loopback_descs(
        &mut free_tx_frames,
        &mut injected_addrs,
        &area,
        validation,
        false,
    );
    assert!(staged_zero.is_empty());
    assert!(injected_addrs.is_empty());
    assert!(has_worker_loopback_reinject());

    // Now supply 1 credit per pass and verify A is staged strictly before B.
    let mut observed_markers = Vec::new();
    for slot_idx in 0u64..2 {
        free_tx_frames.push_back(slot_idx * crate::afxdp::UMEM_FRAME_SIZE as u64);
        let staged = stage_worker_loopback_descs(
            &mut free_tx_frames,
            &mut injected_addrs,
            &area,
            validation,
            false,
        );
        assert_eq!(staged.len(), 1);
        let (desc, _) = staged[0];
        let slice = area
            .area()
            .slice(desc.addr as usize, desc.len as usize)
            .expect("staged UMEM slice");
        observed_markers.push(slice[0]);
    }
    assert_eq!(
        observed_markers,
        vec![0xAA, 0xBB],
        "#20623: zero-credit staging pass must preserve FIFO order [A, B]"
    );
    assert!(!has_worker_loopback_reinject());
    assert_eq!(injected_addrs.len(), 2);
    assert!(free_tx_frames.is_empty());
}
