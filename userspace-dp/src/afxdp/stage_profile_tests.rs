use super::*;

#[test]
fn observability_hub_cacheline_alignment_and_single_bitmask_gate() {
    assert_eq!(std::mem::align_of::<ObservabilityHub>(), 64);
    assert_eq!(std::mem::align_of::<CaptureHub>(), 64);
    assert_eq!(std::mem::align_of::<TraceHub>(), 64);
    assert_eq!(std::mem::align_of::<StageProfileHub>(), 64);

    let hub = ObservabilityHub::new();
    assert!(!hub.is_any_armed());
    assert_eq!(hub.any_armed_mask(), 0);

    let cap_id = hub
        .arm_capture(super::super::capture::CaptureSessionConfig::default(), 2, 100)
        .expect("arm capture");
    assert!(cap_id > 0);
    assert_eq!(hub.any_armed_mask(), OBS_BIT_CAPTURE);

    hub.arm_trace(super::super::trace::TraceSessionConfig::default(), 100);
    assert_eq!(hub.any_armed_mask(), OBS_BIT_CAPTURE | OBS_BIT_TRACE);

    hub.arm_profile(16, 10, true, 100);
    assert_eq!(
        hub.any_armed_mask(),
        OBS_BIT_CAPTURE | OBS_BIT_TRACE | OBS_BIT_PROFILE
    );

    hub.disarm_capture(Some(cap_id));
    assert_eq!(hub.any_armed_mask(), OBS_BIT_TRACE | OBS_BIT_PROFILE);

    hub.disarm_trace();
    assert_eq!(hub.any_armed_mask(), OBS_BIT_PROFILE);

    hub.disarm_profile();
    assert!(!hub.is_any_armed());
}

#[test]
fn stage_profile_stride_overhead_subtraction_and_timeout_auto_disarm() {
    let hub = StageProfileHub::new();
    hub.publish_calibration(TimerCalibration {
        clock_source: ClockSource::Tsc,
        // 2.0 GHz -> 0.5 ns per cycle -> Q32 = 2^31
        ns_per_tick_q32: 1u64 << 31,
        bracket_overhead_ticks: 20,
    });

    hub.arm(4, 10, true, 1_000_000_000);
    assert!(hub.is_armed());

    // Stride 4 -> only batch_seq % 4 == 0 should sample.
    assert!(hub.maybe_begin_batch(0, 1_000_000_100).is_some());
    assert!(hub.maybe_begin_batch(1, 1_000_000_100).is_none());
    assert!(hub.maybe_begin_batch(2, 1_000_000_100).is_none());
    assert!(hub.maybe_begin_batch(3, 1_000_000_100).is_none());
    assert!(hub.maybe_begin_batch(4, 1_000_000_100).is_some());

    // Record synthetic spans across 2 workers (including high worker_id=70 < 128):
    // Parse: 2 calls, 64 packets, raw = 640 + 40(overhead) = 680 -> corrected = 640 -> 10.0 cyc/pkt, 5.0 ns/pkt.
    // Fib:   1 call,  64 packets, raw = 1920 + 20(overhead) = 1940 -> corrected = 1920 -> 30.0 cyc/pkt, 15.0 ns/pkt.
    hub.record_stage(0, ProfileStage::Parse, 32, 340);
    hub.record_stage(70, ProfileStage::Parse, 32, 340);
    hub.record_stage(0, ProfileStage::Fib, 64, 1940);

    let snap = hub.snapshot(2_000_000_000);
    assert!(snap.armed);
    assert_eq!(snap.stride, 4);
    assert_eq!(snap.unit, "tsc-cycles");
    assert!((snap.tsc_ghz - 2.0).abs() < 0.01);
    assert_eq!(snap.bracket_overhead_cycles, 20);

    // Sorted descending by cycles_per_pkt -> Fib first (30.0), Parse second (10.0).
    let fib = snap.stages.iter().find(|r| r.stage == "fib").unwrap();
    let parse = snap.stages.iter().find(|r| r.stage == "parse").unwrap();
    assert_eq!(fib.corrected_cycles, 1920);
    assert!((fib.cycles_per_pkt - 30.0).abs() < 1e-6);
    assert!((fib.ns_per_pkt - 15.0).abs() < 1e-6);
    assert!((fib.cpu_share_pct - 75.0).abs() < 1e-6);

    assert_eq!(parse.corrected_cycles, 640);
    assert!((parse.cycles_per_pkt - 10.0).abs() < 1e-6);
    assert!((parse.ns_per_pkt - 5.0).abs() < 1e-6);
    assert!((parse.cpu_share_pct - 25.0).abs() < 1e-6);
    assert_eq!(snap.stages[0].stage, "fib");

    // Auto-disarm after timeout (10s).
    assert!(hub.maybe_begin_batch(8, 12_000_000_000).is_none());
    assert!(!hub.is_armed());
}

#[test]
fn stage_profile_cpu_share_and_total_use_corrected_cycles_weighted_by_ingress_19690() {
    let hub = StageProfileHub::new();
    hub.publish_calibration(TimerCalibration {
        clock_source: ClockSource::Tsc,
        // 2.0 GHz -> 0.5 ns per cycle -> Q32 = 2^31
        ns_per_tick_q32: 1u64 << 31,
        bracket_overhead_ticks: 20,
    });
    hub.arm(1, 10, true, 1_000_000_000);

    // 100 packets hit Parse at 10 corrected cycles/pkt (1000 corrected cycles).
    // Only 1 cold-miss packet hits Fib at 100 corrected cycles/pkt (100 corrected cycles).
    hub.record_stage(0, ProfileStage::Parse, 100, 1020);
    hub.record_stage(0, ProfileStage::Fib, 1, 120);

    let snap = hub.snapshot(1_500_000_000);
    let parse = snap.stages.iter().find(|r| r.stage == "parse").unwrap();
    let fib = snap.stages.iter().find(|r| r.stage == "fib").unwrap();

    assert_eq!(parse.corrected_cycles, 1000);
    assert_eq!(fib.corrected_cycles, 100);
    assert!((parse.cycles_per_pkt - 10.0).abs() < 1e-6);
    assert!((fib.cycles_per_pkt - 100.0).abs() < 1e-6);

    // CPU share must weight by total corrected cycles (1000/1100 vs 100/1100),
    // NOT raw cycles_per_pkt (which would falsely give Fib ~90.9%).
    let expected_parse_share = (1000.0 * 100.0) / 1100.0;
    let expected_fib_share = (100.0 * 100.0) / 1100.0;
    assert!((parse.cpu_share_pct - expected_parse_share).abs() < 1e-6);
    assert!((fib.cpu_share_pct - expected_fib_share).abs() < 1e-6);

    // Total cycles/pkt must be normalized by sampled ingress population (100 Parse packets),
    // giving 1100 / 100 = 11.0 cycles/pkt (5.5 ns/pkt), NOT 10 + 100 = 110.0.
    assert!((snap.total_cycles_per_pkt - 11.0).abs() < 1e-6);
    assert!((snap.total_ns_per_pkt - 5.5).abs() < 1e-6);

    // Parse consumes 10x more total CPU than Fib, so Parse must rank first.
    assert_eq!(snap.stages[0].stage, "parse");
    assert_eq!(snap.stages[1].stage, "fib");

    // Fallback when Parse has 0 packets: use RxPoll as common ingress population.
    hub.reset();
    hub.record_stage(0, ProfileStage::RxPoll, 50, 520);
    hub.record_stage(0, ProfileStage::Fib, 2, 220);
    let rx_snap = hub.snapshot(1_600_000_000);
    // total_corrected = 500 + 200 = 700 across 50 RxPoll packets -> 14.0 cyc/pkt.
    assert!((rx_snap.total_cycles_per_pkt - 14.0).abs() < 1e-6);
    assert_eq!(rx_snap.stages[0].stage, "rx_poll");
}

#[test]
fn stage_profile_reset_epoch_discards_paused_pre_reset_rx_and_tx_spans_19691() {
    let obs = Arc::new(ObservabilityHub::new());
    obs.profile.publish_calibration(TimerCalibration {
        clock_source: ClockSource::ClockGettime,
        ns_per_tick_q32: 1u64 << 32,
        bracket_overhead_ticks: 0,
    });
    obs.arm_profile(1, 10, true, 1_000_000_000);

    let mut binding = super::super::worker::BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    binding.telemetry.observability = Some(Arc::clone(&obs));

    // Start BOTH an RX batch accumulator and a standalone TX binding span in epoch 1.
    let mut pre_reset_batch = obs
        .maybe_begin_profile_batch(0, 1_000_000_100)
        .expect("begin pre-reset RX batch");
    let t0 = pre_reset_batch.start_span();
    pre_reset_batch.end_span(ProfileStage::Parse, t0, 32);

    let pre_reset_tx = start_binding_stage_span(&mut binding, ProfileStage::Rewrite, 1_000_000_150)
        .expect("start pre-reset TX span");

    // Control plane resets (or re-arms with reset=true) while the worker is mid-batch / mid-TX.
    obs.arm_profile(1, 10, true, 1_000_000_200);

    // Paused worker now completes and flushes its pre-reset RX batch and TX span.
    obs.flush_profile_batch(pre_reset_batch, 0);
    end_binding_stage_span(&binding, ProfileStage::Rewrite, Some(pre_reset_tx), 16);

    // The new epoch MUST be completely clean (zero calls/packets/cycles leaked from epoch 1).
    let snap_after_stale = obs.profile_snapshot(1_000_000_300);
    for row in &snap_after_stale.stages {
        assert_eq!(row.calls, 0, "stale calls leaked into stage {}", row.stage);
        assert_eq!(
            row.packets, 0,
            "stale packets leaked into stage {}",
            row.stage
        );
        assert_eq!(
            row.raw_cycles, 0,
            "stale cycles leaked into stage {}",
            row.stage
        );
    }

    // New-epoch RX batch and TX span MUST record normally.
    let mut post_reset_batch = obs
        .maybe_begin_profile_batch(1, 1_000_000_400)
        .expect("begin post-reset RX batch");
    let t1 = post_reset_batch.start_span();
    post_reset_batch.end_span(ProfileStage::Parse, t1, 8);
    obs.flush_profile_batch(post_reset_batch, 0);

    let post_reset_tx =
        start_binding_stage_span(&mut binding, ProfileStage::Rewrite, 1_000_000_450)
            .expect("start post-reset TX span");
    end_binding_stage_span(&binding, ProfileStage::Rewrite, Some(post_reset_tx), 4);

    let snap_new = obs.profile_snapshot(1_000_000_500);
    let parse = snap_new.stages.iter().find(|r| r.stage == "parse").unwrap();
    let rewrite = snap_new
        .stages
        .iter()
        .find(|r| r.stage == "rewrite")
        .unwrap();
    assert_eq!(parse.calls, 1);
    assert_eq!(parse.packets, 8);
    assert_eq!(rewrite.calls, 1);
    assert_eq!(rewrite.packets, 4);
}

#[test]
fn stage_profile_per_stage_span_sequences_prevent_stride_aliasing_19692() {
    let obs = Arc::new(ObservabilityHub::new());
    obs.profile.publish_calibration(TimerCalibration {
        clock_source: ClockSource::ClockGettime,
        ns_per_tick_q32: 1u64 << 32,
        bracket_overhead_ticks: 0,
    });
    // Default stride = 16: with a single shared counter, alternating Rewrite (even)
    // and CosTx (odd) calls would sample Rewrite at 1/8 and starve CosTx at 0!
    obs.arm_profile(16, 10, true, 1_000_000_000);

    let mut binding = super::super::worker::BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    binding.telemetry.observability = Some(Arc::clone(&obs));

    for i in 0..64u64 {
        let now = 1_000_000_100 + i * 10;
        let rw = start_binding_stage_span(&mut binding, ProfileStage::Rewrite, now);
        end_binding_stage_span(&binding, ProfileStage::Rewrite, rw, 1);

        let tx = start_binding_stage_span(&mut binding, ProfileStage::CosTx, now + 5);
        end_binding_stage_span(&binding, ProfileStage::CosTx, tx, 1);
    }

    let snap = obs.profile_snapshot(1_000_010_000);
    let rewrite = snap.stages.iter().find(|r| r.stage == "rewrite").unwrap();
    let cos_tx = snap.stages.iter().find(|r| r.stage == "cos_tx").unwrap();
    assert_eq!(
        rewrite.calls, 4,
        "Rewrite should sample exactly 64 / 16 = 4 calls"
    );
    assert_eq!(rewrite.packets, 4);
    assert_eq!(
        cos_tx.calls, 4,
        "CosTx must not be starved by alternating Rewrite calls"
    );
    assert_eq!(cos_tx.packets, 4);
}

#[test]
fn stage_profile_rewrite_covers_copy_fallback_and_direct_without_double_count_19693() {
    use crate::afxdp::tx::dispatch::enqueue_pending_forwards;
    use crate::afxdp::types::{
        ForwardingDisposition, ForwardingResolution, ForwardingState, MirrorTargetMap,
        PendingForwardFrame, PendingForwardRequest, UserspaceDpMeta, WorkerBindingLookup,
    };
    use crate::afxdp::worker::BindingWorker;
    use crate::afxdp::{
        BatchCounters, DebugPollCounters, ExceptionEventRing, LocalTunnelDelivery,
        USERSPACE_META_MAGIC, USERSPACE_META_VERSION,
    };
    use crate::nat::NatDecision;
    use crate::session::SessionDecision;
    use crate::xsk_ffi::xdp::XdpDesc;
    use arc_swap::ArcSwap;
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    // Minimal valid Ethernet + IPv4 + UDP frame (14 + 20 + 8 + 4 = 46 bytes).
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x11, 0x01]);
    frame.extend_from_slice(&[0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let total_len = (20 + 8 + 4) as u16;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&[10, 0, 1, 5]);
    ip[16..20].copy_from_slice(&[198, 51, 100, 10]);
    let mut sum = 0u32;
    for chunk in ip.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&41234u16.to_be_bytes());
    frame.extend_from_slice(&53u16.to_be_bytes());
    frame.extend_from_slice(&12u16.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes());
    frame.extend_from_slice(b"test");

    let obs = Arc::new(ObservabilityHub::new());
    obs.profile.publish_calibration(TimerCalibration {
        clock_source: ClockSource::ClockGettime,
        ns_per_tick_q32: 1u64 << 32,
        bracket_overhead_ticks: 0,
    });
    obs.arm_profile(1, 10, true, 1_000_000_000);

    let mut b_in = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let mut b_out = BindingWorker::new_for_mirror_test(1, 0, 20, 0);
    b_in.telemetry.observability = Some(Arc::clone(&obs));
    b_out.telemetry.observability = Some(Arc::clone(&obs));
    // Ensure copy-fallback path executes (no free direct TX frame on target).
    b_out.tx_pipeline.free_tx_frames.clear();

    let mut bindings = vec![b_in, b_out];
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let forwarding = ForwardingState::default();
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 20,
            tx_ifindex: 20,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x20, 0x01]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 1500,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        pkt_len: frame.len() as u16,
        ingress_ifindex: 10,
        flow_src_port: 41234,
        flow_dst_port: 53,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr[..4].copy_from_slice(&[10, 0, 1, 5]);
    meta.flow_dst_addr[..4].copy_from_slice(&[198, 51, 100, 10]);

    let mut pending = vec![PendingForwardRequest {
        target_ifindex: 20,
        target_binding_index: None,
        ingress_queue_id: 0,
        desc: XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        frame: PendingForwardFrame::Owned(frame),
        meta: meta.into(),
        decision,
        apply_nat_on_fabric: false,
        expected_ports: Some((41234, 53)),
        flow_key: None,
        overlap_admissions: None,
        nat64_reverse: None,
        cos_queue_id: None,
        dscp_rewrite: None,
        cos_tx_selection_resolved: false,
    }];
    let mut post_recycles = Vec::new();
    let ingress_ident = bindings[0].identity();
    let ingress_live = Arc::clone(&bindings[0].live);
    let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
        Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let worker_commands_by_id = BTreeMap::new();
    let mut dbg = DebugPollCounters::default();
    let (left, rest) = bindings.split_at_mut(0);
    let (ingress, right) = rest.split_first_mut().expect("ingress");

    enqueue_pending_forwards(
        left,
        0,
        ingress,
        right,
        &lookup,
        &mirror_targets,
        &mut pending,
        &mut post_recycles,
        1_000_000_100,
        &forwarding,
        None,
        &ingress_ident,
        &ingress_live,
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut dbg,
        &mut BatchCounters::default(),
        0,
        &worker_commands_by_id,
    );

    assert_eq!(bindings[1].tx_pipeline.pending_tx_local.len(), 1);
    let snap = obs.profile_snapshot(1_000_000_200);
    let rw = snap.stages.iter().find(|r| r.stage == "rewrite").unwrap();
    assert_eq!(
        rw.calls, 1,
        "copy-fallback rewrite must record exactly 1 Rewrite call (no double-count)"
    );
    assert_eq!(rw.packets, 1);

    // Sub-case 2: Direct-TX path (non-empty free_tx_frames on target binding)
    // must record exactly 1 Rewrite call and 1 packet into pending_tx_prepared.
    obs.reset_profile();
    let mut b_in2 = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let mut b_out2 = BindingWorker::new_for_mirror_test(1, 0, 20, 0);
    b_in2.telemetry.observability = Some(Arc::clone(&obs));
    b_out2.telemetry.observability = Some(Arc::clone(&obs));
    let mut bindings2 = vec![b_in2, b_out2];
    let lookup2 = WorkerBindingLookup::from_bindings(&bindings2);
    let mut frame2 = Vec::new();
    frame2.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x11, 0x01]);
    frame2.extend_from_slice(&[0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    frame2.extend_from_slice(&0x0800u16.to_be_bytes());
    frame2.extend_from_slice(&ip);
    frame2.extend_from_slice(&41234u16.to_be_bytes());
    frame2.extend_from_slice(&53u16.to_be_bytes());
    frame2.extend_from_slice(&12u16.to_be_bytes());
    frame2.extend_from_slice(&0u16.to_be_bytes());
    frame2.extend_from_slice(b"test");
    let mut pending2 = vec![PendingForwardRequest {
        target_ifindex: 20,
        target_binding_index: None,
        ingress_queue_id: 0,
        desc: XdpDesc {
            addr: 0,
            len: frame2.len() as u32,
            options: 0,
        },
        frame: PendingForwardFrame::Owned(frame2.clone()),
        meta: meta.into(),
        decision,
        apply_nat_on_fabric: false,
        expected_ports: Some((41234, 53)),
        flow_key: None,
        overlap_admissions: None,
        nat64_reverse: None,
        cos_queue_id: None,
        dscp_rewrite: None,
        cos_tx_selection_resolved: false,
    }];
    let ingress_ident2 = bindings2[0].identity();
    let ingress_live2 = Arc::clone(&bindings2[0].live);
    let (left2, rest2) = bindings2.split_at_mut(0);
    let (ingress2, right2) = rest2.split_first_mut().expect("ingress2");
    enqueue_pending_forwards(
        left2,
        0,
        ingress2,
        right2,
        &lookup2,
        &mirror_targets,
        &mut pending2,
        &mut post_recycles,
        1_000_000_300,
        &forwarding,
        None,
        &ingress_ident2,
        &ingress_live2,
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut dbg,
        &mut BatchCounters::default(),
        0,
        &worker_commands_by_id,
    );
    assert_eq!(bindings2[1].tx_pipeline.pending_tx_prepared.len(), 1);
    let snap2 = obs.profile_snapshot(1_000_000_400);
    let rw2 = snap2.stages.iter().find(|r| r.stage == "rewrite").unwrap();
    assert_eq!(
        rw2.calls, 1,
        "direct-TX rewrite must record exactly 1 Rewrite call"
    );
    assert_eq!(rw2.packets, 1);

    // Sub-case 3: In-place primary fails (untagged live packet at offset 0 needs
    // 4-byte VLAN push -> rewrite_forwarded_frame_in_place returns None) and falls
    // back to copy-fallback: must record exactly 1 packet (no double-count) AND
    // must NOT suffer power-of-two stride aliasing at stride = 16!
    obs.arm_profile(16, 10, true, 1_000_000_500);
    let mut b_hp = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    b_hp.telemetry.observability = Some(Arc::clone(&obs));
    unsafe {
        b_hp.umem
            .area()
            .slice_mut_unchecked(0, frame2.len())
            .expect("umem")
            .copy_from_slice(&frame2);
    }
    let mut hp_bindings = vec![b_hp];
    let hp_lookup = WorkerBindingLookup::from_bindings(&hp_bindings);
    let mut hp_decision = decision;
    hp_decision.resolution.egress_ifindex = 10;
    hp_decision.resolution.tx_ifindex = 10;
    hp_decision.resolution.tx_vlan_id = 80;
    let hp_ident = hp_bindings[0].identity();
    let hp_live = Arc::clone(&hp_bindings[0].live);
    for i in 0..64u64 {
        let mut hp_pending = vec![PendingForwardRequest {
            target_ifindex: 10,
            target_binding_index: None,
            ingress_queue_id: 0,
            desc: XdpDesc {
                addr: 0,
                len: frame2.len() as u32,
                options: 0,
            },
            frame: PendingForwardFrame::Live,
            meta: meta.into(),
            decision: hp_decision,
            apply_nat_on_fabric: false,
            expected_ports: Some((41234, 53)),
            flow_key: None,
            overlap_admissions: None,
            nat64_reverse: None,
            cos_queue_id: None,
            dscp_rewrite: None,
            cos_tx_selection_resolved: false,
        }];
        let (left_hp, rest_hp) = hp_bindings.split_at_mut(0);
        let (ing_hp, right_hp) = rest_hp.split_first_mut().expect("hp");
        enqueue_pending_forwards(
            left_hp,
            0,
            ing_hp,
            right_hp,
            &hp_lookup,
            &mirror_targets,
            &mut hp_pending,
            &mut post_recycles,
            1_000_000_600 + i * 10,
            &forwarding,
            None,
            &hp_ident,
            &hp_live,
            None,
            &local_tunnel_deliveries,
            &recent_exceptions,
            &mut dbg,
            &mut BatchCounters::default(),
            0,
            &worker_commands_by_id,
        );
        hp_bindings[0].tx_pipeline.pending_tx_local.clear();
    }
    let snap3 = obs.profile_snapshot(1_000_010_000);
    let rw3 = snap3.stages.iter().find(|r| r.stage == "rewrite").unwrap();
    assert_eq!(
        rw3.calls, 4,
        "64 primary-None -> copy-fallback packets at stride=16 must record exactly 4 calls (no stride starvation)"
    );
    assert_eq!(rw3.packets, 4);
}
