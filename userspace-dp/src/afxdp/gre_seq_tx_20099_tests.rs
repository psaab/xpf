use super::*;
use crate::afxdp::forwarding_build::TunnelKind;
use crate::afxdp::gre::{GRE_FLAG_KEY, GRE_FLAG_SEQUENCE, encapsulate_native_gre_frame_deferred};
use crate::afxdp::tunnel::select_live_binding_for_ifindex;
use crate::afxdp::types::{BindingIdentity, TunnelEndpoint};
use crate::afxdp::{ForwardingDisposition, ForwardingResolution, UserspaceDpMeta};
use crate::nat::NatDecision;
use crate::session::{SessionDecision, SessionKey};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;

fn make_gre_seq_forwarding() -> (ForwardingState, SessionDecision) {
    let mut fw = ForwardingState::default();
    fw.tunnel_endpoints.insert(
        1,
        TunnelEndpoint {
            id: 1,
            logical_ifindex: 500,
            mtu: 1476,
            interface_label: "gr-0/0/0.0".to_string(),
            interface: "gr-0/0/0.0".to_string(),
            redundancy_group: 0,
            mode: "gre".to_string(),
            kind: TunnelKind::Gre,
            outer_family: libc::AF_INET,
            source: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            destination: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
            key: 0x1234_5678,
            ttl: 64,
            clear_dont_fragment_bit: false,
            transport_table: "inet.0".to_string(),
            wg_listen_port: 0,
            wg_local_privkey: Default::default(),
            wg_peers: Vec::new(),
        },
    );
    fw.tunnel_endpoint_by_ifindex.insert(500, 1);
    fw.parity
        .gre_seq_states
        .insert(1, Arc::new(GreSequenceState::new()));
    rebuild_gre_seq_tx_index(&mut fw);

    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 500,
            tx_ifindex: 10,
            tunnel_endpoint_id: 1,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2))),
            neighbor_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]),
            src_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 1500,
            transport_route_mtu: 1500,
            outer_egress_ifindex: 10,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    (fw, decision)
}

fn make_inner_ipv4_frame(src_port: u16) -> (Vec<u8>, UserspaceDpMeta) {
    let mut frame = vec![0u8; 14 + 20 + 8];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&28u16.to_be_bytes());
    frame[22] = 64;
    frame[23] = 17;
    frame[26..30].copy_from_slice(&[10, 0, 1, 1]);
    frame[30..34].copy_from_slice(&[10, 0, 2, 1]);
    frame[34..36].copy_from_slice(&src_port.to_be_bytes());
    frame[36..38].copy_from_slice(&53u16.to_be_bytes());
    frame[38..40].copy_from_slice(&8u16.to_be_bytes());
    let meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: frame.len() as u16,
        ..UserspaceDpMeta::default()
    };
    (frame, meta)
}

fn read_gre_seq(frame: &[u8]) -> u32 {
    let off = gre_seq_offset_in_outer_frame(frame).expect("GRE sequence offset");
    u32::from_be_bytes([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]])
}

#[test]
fn gre_seq_deferred_build_does_not_allocate_and_tx_stamp_orders_wire_20099() {
    let (fw, decision) = make_gre_seq_forwarding();
    let seq_state = fw.parity.gre_seq_state(1).expect("seq state");
    let gre_map = fw
        .parity
        .gre_seq_by_egress_ifindex
        .as_ref()
        .expect("gre_seq_by_egress_ifindex");

    // Two concurrent workers + local-origin build frames BEFORE enqueueing, then
    // arrive at the canonical TX queue in inverted build order (2, 0, 1).
    let (in0, m0) = make_inner_ipv4_frame(1000);
    let (in1, m1) = make_inner_ipv4_frame(1001);
    let (in2, m2) = make_inner_ipv4_frame(1002);
    let mut f0 = encapsulate_native_gre_frame_deferred(&in0, m0, &decision, &fw).expect("f0");
    let mut f1 = encapsulate_native_gre_frame_deferred(&in1, m1, &decision, &fw).expect("f1");
    let mut f2 = encapsulate_native_gre_frame_deferred(&in2, m2, &decision, &fw).expect("f2");

    // Building deferred frames must NOT consume any TX sequence number.
    assert_eq!(seq_state.current_tx_seq(), 0);
    assert_eq!(read_gre_seq(&f0), 0);
    assert_eq!(read_gre_seq(&f1), 0);
    assert_eq!(read_gre_seq(&f2), 0);

    // Inverted arrival order at the serialized TX submit boundary: f2, f0, f1.
    let rx_checker = GreSequenceState::new();
    let mut wire_seqs = Vec::new();
    for frame in [&mut f2, &mut f0, &mut f1] {
        assert!(stamp_deferred_gre_seq_into_tx_frame(frame, 500, gre_map));
        let seq = read_gre_seq(frame);
        assert!(
            rx_checker.accept_rx_seq(seq),
            "strict RFC 2890 receiver must accept wire-ordered seq {seq} without drop"
        );
        wire_seqs.push(seq);
    }
    assert_eq!(wire_seqs, vec![0, 1, 2]);
    assert_eq!(seq_state.current_tx_seq(), 3);
}

#[test]
fn gre_seq_transit_and_local_origin_select_same_canonical_binding_20099() {
    let (fw, _decision) = make_gre_seq_forwarding();
    let mut identities = BTreeMap::new();
    let mut live = BTreeMap::new();
    let mut mirror_targets = MirrorTargetMap::default();
    for slot in 0u32..4 {
        let ident = BindingIdentity {
            slot,
            queue_id: slot,
            worker_id: slot,
            interface: Arc::from("ge-0-0-0"),
            ifindex: 10,
        };
        let state = Arc::new(BindingLiveState::new());
        state.bound.store(true, Ordering::Relaxed);
        mirror_targets.insert(&ident, Arc::clone(&state));
        identities.insert(slot, ident);
        live.insert(slot, state);
    }

    let transit_owner = gre_seq_tx_owner_live(&fw, 1, 10, &mirror_targets)
        .expect("canonical transit owner for sequenced GRE");
    let local_owner = select_live_binding_for_ifindex(&identities, &live, 10, None)
        .expect("canonical local-origin owner for sequenced GRE");
    assert!(
        Arc::ptr_eq(transit_owner, &local_owner),
        "transit and local-origin sequenced GRE must serialize onto the exact same binding"
    );
    assert!(Arc::ptr_eq(transit_owner, live.get(&0).expect("slot 0")));

    // Non-sequenced flow-key selection still hashes across queues (sanity check).
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 17,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1)),
        src_port: 12345,
        dst_port: 80,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    assert!(select_live_binding_for_ifindex(&identities, &live, 10, Some(&key)).is_some());
}

#[test]
fn gre_seq_offset_skips_ipv4_non_first_outer_fragments_20099() {
    let (fw, decision) = make_gre_seq_forwarding();
    let (inner, meta) = make_inner_ipv4_frame(2000);
    let mut frag0 = encapsulate_native_gre_frame_deferred(&inner, meta, &decision, &fw).expect("f0");
    assert!(gre_seq_offset_in_outer_frame(&frag0).is_some());

    // Mark MF=0, frag_offset=10 (80 bytes): non-first IPv4 outer fragment carries no GRE header.
    let mut frag1 = frag0.to_vec();
    frag1[14 + 6] = 0x00;
    frag1[14 + 7] = 0x0a;
    assert_eq!(gre_seq_offset_in_outer_frame(&frag1), None);

    // Clearing GRE_FLAG_SEQUENCE also returns None.
    let gre_start = 14 + 20;
    frag0[gre_start..gre_start + 2].copy_from_slice(&GRE_FLAG_KEY.to_be_bytes());
    assert_eq!(gre_seq_offset_in_outer_frame(&frag0), None);

    // Setting GRE_FLAG_CHECKSUM must return None defensively (#20099).
    let mut csum_frame =
        encapsulate_native_gre_frame_deferred(&inner, meta, &decision, &fw).expect("csum");
    let flags_with_csum =
        crate::afxdp::gre::GRE_FLAG_CHECKSUM | GRE_FLAG_KEY | GRE_FLAG_SEQUENCE;
    csum_frame[gre_start..gre_start + 2].copy_from_slice(&flags_with_csum.to_be_bytes());
    assert_eq!(gre_seq_offset_in_outer_frame(&csum_frame), None);

    // Invalid IP version nibble must return None defensively (#20099).
    let mut bad_ver =
        encapsulate_native_gre_frame_deferred(&inner, meta, &decision, &fw).expect("bad_ver");
    bad_ver[14] = (6 << 4) | 5;
    assert_eq!(gre_seq_offset_in_outer_frame(&bad_ver), None);
}

#[test]
fn canonical_tx_live_skips_unbound_slot_0_and_orders_by_slot_20099() {
    let (fw, _decision) = make_gre_seq_forwarding();
    let mut identities = BTreeMap::new();
    let mut live = BTreeMap::new();
    let mut mirror_targets = MirrorTargetMap::default();

    // Insert slot 2 (bound), slot 1 (bound), slot 0 (UNBOUND) OUT OF ORDER.
    for (slot, queue_id, is_bound) in [(2u32, 2u32, true), (1u32, 1u32, true), (0u32, 0u32, false)] {
        let ident = BindingIdentity {
            slot,
            queue_id,
            worker_id: slot,
            interface: Arc::from("ge-0-0-0"),
            ifindex: 10,
        };
        let state = Arc::new(BindingLiveState::new());
        state.bound.store(is_bound, Ordering::Relaxed);
        mirror_targets.insert(&ident, Arc::clone(&state));
        identities.insert(slot, ident);
        live.insert(slot, state);
    }

    let transit_owner = gre_seq_tx_owner_live(&fw, 1, 10, &mirror_targets)
        .expect("canonical bound slot must resolve");
    let local_owner = select_live_binding_for_ifindex(&identities, &live, 10, None)
        .expect("local-origin slot must resolve");
    assert!(
        Arc::ptr_eq(transit_owner, &live[&1]),
        "canonical_tx_live must skip unbound slot 0 and pick lowest bound slot 1 (#20099)"
    );
    assert!(
        Arc::ptr_eq(transit_owner, &local_owner),
        "transit canonical_tx_live and local-origin select_live_binding_for_ifindex must agree (#20099)"
    );

    // When all slots are unbound, canonical_tx_live returns None matching local-origin.
    live[&1].bound.store(false, Ordering::Relaxed);
    live[&2].bound.store(false, Ordering::Relaxed);
    assert!(gre_seq_tx_owner_live(&fw, 1, 10, &mirror_targets).is_none());
    assert!(select_live_binding_for_ifindex(&identities, &live, 10, None).is_none());
}

#[test]
fn cos_multi_queue_fast_interface_disables_shared_exact_for_sequenced_gre_20099() {
    let (mut fw, _decision) = make_gre_seq_forwarding();
    fw.egress.insert(
        500,
        crate::afxdp::EgressInterface {
            bind_ifindex: 10,
            vlan_id: 0,
            mtu: 1476,
            src_mac: [0x02, 0, 0, 0, 0, 1],
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        },
    );
    fw.cos.interfaces.insert(
        500,
        crate::afxdp::CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 25_000_000_000 / 8,
            burst_bytes: 256 * 1024,
            default_queue: 0,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            inet_precedence_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            inet_precedence_queue_by_prec: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            oversubscription_policy: crate::afxdp::CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            queues: vec![
                crate::afxdp::CoSQueueConfig {
                    queue_id: 0,
                    forwarding_class: "best-effort".into(),
                    priority: 5,
                    transmit_rate_bytes: 10_000_000_000 / 8,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: crate::afxdp::EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 128 * 1024,
                    codel_target_ns: 0,
                },
                crate::afxdp::CoSQueueConfig {
                    queue_id: 1,
                    forwarding_class: "expedited".into(),
                    priority: 1,
                    transmit_rate_bytes: 10_000_000_000 / 8,
                    guarantee_enabled: true,
                    exact: true,
                    surplus_sharing: false,
                    equal_flow_enforcement: false,
                    equal_flow_target_policy: crate::afxdp::EqualFlowTargetPolicy::Slowest,
                    surplus_weight: 1,
                    buffer_bytes: 128 * 1024,
                    codel_target_ns: 0,
                },
            ],
        },
    );

    let mut owners = BTreeMap::new();
    owners.insert((500, 0), 0u32);
    owners.insert((500, 1), 0u32);
    let fast = crate::afxdp::worker::build_worker_cos_fast_interfaces(
        &fw,
        0,
        &FastMap::default(),
        &owners,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    let iface_fast = fast.get(&500).expect("fast CoS interface");
    assert_eq!(iface_fast.queue_fast_path.len(), 2);
    for q in &iface_fast.queue_fast_path {
        assert!(
            !q.shared_exact,
            "sequenced GRE CoS queues must disable shared_exact sharding (#20099)"
        );
        assert_eq!(q.owner_worker_id, 0);
    }
}

#[test]
fn cos_enqueue_keeps_sequenced_gre_local_and_stamps_monotonic_seq_on_drain_20099() {
    let (mut fw, decision) = make_gre_seq_forwarding();
    fw.egress.insert(
        500,
        crate::afxdp::EgressInterface {
            bind_ifindex: 10,
            vlan_id: 0,
            mtu: 1476,
            src_mac: [0x02, 0, 0, 0, 0, 1],
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        },
    );
    fw.cos.interfaces.insert(
        500,
        crate::afxdp::CoSInterfaceConfig {
            queue_id_bitmap: [0; 4],
            shaping_rate_bytes: 25_000_000_000 / 8,
            burst_bytes: 256 * 1024,
            default_queue: 0,
            dscp_classifier: String::new(),
            ieee8021_classifier: String::new(),
            inet_precedence_classifier: String::new(),
            dscp_queue_by_dscp: [u8::MAX; 64],
            ieee8021_queue_by_pcp: [u8::MAX; 8],
            inet_precedence_queue_by_prec: [u8::MAX; 8],
            queue_by_forwarding_class: FastMap::default(),
            oversubscription_policy: crate::afxdp::CoSOversubscriptionPolicy::Proportional,
            oversubscription_guarantee_fraction: 0.0,
            priority_low_min_share_bytes: 0,
            queues: vec![crate::afxdp::CoSQueueConfig {
                queue_id: 0,
                forwarding_class: "best-effort".into(),
                priority: 5,
                transmit_rate_bytes: 10_000_000_000 / 8,
                guarantee_enabled: true,
                exact: true,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: crate::afxdp::EqualFlowTargetPolicy::Slowest,
                surplus_weight: 1,
                buffer_bytes: 128 * 1024,
                codel_target_ns: 0,
            }],
        },
    );

    let mut binding = crate::afxdp::worker::BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let mut owners = BTreeMap::new();
    owners.insert((500, 0), 0u32);
    binding.cos.cos_fast_interfaces = crate::afxdp::worker::build_worker_cos_fast_interfaces(
        &fw,
        0,
        &FastMap::default(),
        &owners,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    let now_ns = 1_000_000_000u64;
    for port in [40_001u16, 40_002u16] {
        let (inner, meta) = make_inner_ipv4_frame(port);
        let built =
            encapsulate_native_gre_frame_deferred(&inner, meta, &decision, &fw).expect("gre");
        let off = gre_seq_offset_in_outer_frame(&built).expect("seq offset");
        assert_eq!(
            u32::from_be_bytes(built[off..off + 4].try_into().expect("4 bytes")),
            0,
            "deferred GRE frame must start with 0 placeholder before CoS enqueue (#20099)"
        );
        let req = crate::afxdp::TxRequest {
            bytes: built,
            expected_ports: None,
            expected_addr_family: libc::AF_INET as u8,
            expected_protocol: 17,
            flow_key: None,
            egress_ifindex: 500,
            cos_queue_id: Some(0),
            dscp_rewrite: None,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: now_ns,
        };
        assert!(
            crate::afxdp::tx::cos_classify::enqueue_local_into_cos(
                &mut binding,
                &fw,
                req,
                now_ns,
                None,
            )
            .is_ok(),
            "enqueue_local_into_cos must accept sequenced GRE request (#20099)"
        );
    }

    // Both frames must remain `Local` (NOT promoted to `Prepared`).
    {
        let root = binding.cos.cos_interfaces.get(&500).expect("cos root");
        let queue = &root.queues[0];
        assert_eq!(
            queue.hot.local_item_count, 2,
            "sequenced GRE items must stay Local in CoS queue, never Prepared (#20099)"
        );
    }

    // Drain through the exact Local CoS path and verify UMEM TX frames carry
    // monotonic GRE sequence numbers 0 and 1.
    let mut scratch_local_tx = Vec::new();
    let area = binding.umem.area();
    let gre_map = fw.parity.gre_seq_by_egress_ifindex.as_deref();
    {
        let root = binding.cos.cos_interfaces.get_mut(&500).expect("cos root");
        let queue = &mut root.queues[0];
        let build = crate::afxdp::cos::queue_service::drain_exact_local_items_to_scratch_flow_fair_with_gre_seq(
            queue,
            &mut binding.tx_pipeline.free_tx_frames,
            &mut scratch_local_tx,
            area,
            64 * 1024,
            64 * 1024,
            gre_map,
        );
        assert!(
            matches!(
                build,
                crate::afxdp::cos::queue_service::ExactCoSScratchBuild::Ready
            ),
            "exact local flow-fair drain must succeed (#20099)"
        );
    }
    assert_eq!(scratch_local_tx.len(), 2);
    let mut stamped_seqs = Vec::with_capacity(2);
    for (offset, req) in &scratch_local_tx {
        let wire = area
            .slice(*offset as usize, req.bytes.len())
            .expect("umem tx slice");
        let off = gre_seq_offset_in_outer_frame(wire).expect("seq offset");
        stamped_seqs.push(u32::from_be_bytes(
            wire[off..off + 4].try_into().expect("4 bytes"),
        ));
    }
    assert_eq!(
        stamped_seqs,
        vec![0, 1],
        "CoS-drained sequenced GRE frames must carry monotonic sequences 0, 1 (#20099)"
    );

    // Pre-reload Prepared queue demotion: enqueue one request BEFORE GRE
    // sequencing is active (so production promotes it to `Prepared`), then
    // re-enable GRE sequencing and enqueue a sequenced GRE Local request.
    let saved_gre_idx = fw.parity.gre_seq_by_egress_ifindex.take();
    let (inner_p, meta_p) = make_inner_ipv4_frame(40_003);
    let built_p =
        encapsulate_native_gre_frame_deferred(&inner_p, meta_p, &decision, &fw).expect("gre p");
    let req_p = crate::afxdp::TxRequest {
        bytes: built_p,
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: 17,
        flow_key: None,
        egress_ifindex: 500,
        cos_queue_id: Some(0),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: now_ns,
    };
    assert!(
        crate::afxdp::tx::cos_classify::enqueue_local_into_cos(
            &mut binding,
            &fw,
            req_p,
            now_ns,
            None,
        )
        .is_ok()
    );
    assert_eq!(
        binding.cos.cos_interfaces.get(&500).expect("root").queues[0]
            .hot
            .local_item_count,
        0,
        "pre-reload non-sequenced enqueue must promote to Prepared (#20099)"
    );
    fw.parity.gre_seq_by_egress_ifindex = saved_gre_idx;

    let (inner_3, meta_3) = make_inner_ipv4_frame(40_004);
    let built_3 =
        encapsulate_native_gre_frame_deferred(&inner_3, meta_3, &decision, &fw).expect("gre 3");
    let req_3 = crate::afxdp::TxRequest {
        bytes: built_3,
        expected_ports: None,
        expected_addr_family: libc::AF_INET as u8,
        expected_protocol: 17,
        flow_key: None,
        egress_ifindex: 500,
        cos_queue_id: Some(0),
        dscp_rewrite: None,
        mirror_clone: false,
        overlap_admissions: None,
        enqueue_ns: now_ns,
    };
    assert!(
        crate::afxdp::tx::cos_classify::enqueue_local_into_cos(
            &mut binding,
            &fw,
            req_3,
            now_ns,
            None,
        )
        .is_ok()
    );
    assert_eq!(
        binding.cos.cos_interfaces.get(&500).expect("root").queues[0]
            .hot
            .local_item_count,
        2,
        "pre-reload Prepared item must demote to Local alongside incoming sequenced GRE frame (#20099)"
    );
}
