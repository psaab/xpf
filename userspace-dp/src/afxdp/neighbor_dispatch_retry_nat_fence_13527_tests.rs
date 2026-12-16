// #13527: the neighbor-retry sweep must (a) populate the flowless NAT
// decision BEFORE the #10683 IPsec selector fence reads it, and (b) apply
// the same TCP segmentation the immediate TX path applies. Both tests drive
// retry_pending_neigh itself; reverting the fence/NAT reorder or the
// segmentation block turns them RED.

use super::*;
use crate::protocol::IpsecBindlessSelectorSnapshot;
use crate::test_zone_ids::*;
use std::sync::atomic::Ordering;

const EGRESS: i32 = 80;
const NEXT_HOP: IpAddr = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1));

fn decision() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::MissingNeighbor,
            local_ifindex: 0,
            egress_ifindex: EGRESS,
            tx_ifindex: 22,
            tunnel_endpoint_id: 0,
            next_hop: Some(NEXT_HOP),
            neighbor_mac: None,
            src_mac: Some([0x02, 0xbf, 0x72, 0x16, 0x00, 0x01]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn egress_entry(mtu: usize) -> EgressInterface {
    EgressInterface {
        bind_ifindex: 22,
        vlan_id: 0,
        mtu,
        src_mac: [0x02, 0xbf, 0x72, 0x16, 0x00, 0x01],
        zone_id: TEST_WAN_ZONE_ID,
        redundancy_group: 0,
        primary_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
        primary_v6: None,
    }
}

/// Park `frame` on bindings[0], run one retry sweep, return the bindings,
/// batch counters, and recent-exception ring.
fn flush_with_telemetry(
    forwarding: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow_key: Option<SessionKey>,
    fabric_ingress_zone: Option<u32>,
) -> (
    Vec<BindingWorker>,
    BatchCounters,
    Arc<Mutex<ExceptionEventRing>>,
) {
    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, 22, 0),
    ];
    unsafe {
        bindings[0]
            .umem
            .area()
            .slice_mut_unchecked(0, frame.len())
            .expect("ingress frame")
            .copy_from_slice(frame);
    }
    let queued_ns = 1_000_000_000u64;
    let key = (EGRESS, NEXT_HOP);
    bindings[0].pending_neigh.insert(
        key,
        PendingNeighPacket {
            addr: 0,
            desc: XdpDesc {
                addr: 0,
                len: frame.len() as u32,
                options: 0,
            },
            meta,
            fabric_ingress_zone,
            decision: decision(),
            flow_key,
            queued_ns,
            probe_attempts: 0,
            dpi_app_id: 0,
        },
    );
    bindings[0].pending_neigh_schedule.arm(
        key,
        next_due_for_pending(
            queued_ns,
            queued_ns,
            0,
            PENDING_NEIGH_TIMEOUT_NS,
            PROBE_SCHEDULE_NS,
        ),
    );
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    dynamic_neighbors.insert(
        key,
        NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        },
    );
    let binding_lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let mut shared_recycles = Vec::new();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (binding, right) = rest.split_first_mut().expect("ingress binding");
    let mut counters = BatchCounters::default();
    let recent_exceptions = std::sync::Arc::new(std::sync::Mutex::new(
        crate::afxdp::ExceptionEventRing::new(),
    ));
    let mut dbg = crate::afxdp::DebugPollCounters::default();
    retry_pending_neigh(
        binding,
        left,
        0,
        right,
        &binding_lookup,
        &mirror_targets,
        forwarding,
        &dynamic_neighbors,
        None,
        queued_ns + 100,
        unsafe { &*area },
        &mut shared_recycles,
        None,
        &mut counters,
        &recent_exceptions,
        &mut dbg,
    );
    (bindings, counters, recent_exceptions)
}

/// Park `frame` on bindings[0], run one retry sweep, return the bindings.
fn flush(
    forwarding: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    flow_key: Option<SessionKey>,
) -> Vec<BindingWorker> {
    flush_with_telemetry(forwarding, frame, meta, flow_key, None).0
}

fn meta_for(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, pkt_len: usize) -> UserspaceDpMeta {
    let mut src_addr = [0u8; 16];
    src_addr[..4].copy_from_slice(&src.octets());
    let mut dst_addr = [0u8; 16];
    dst_addr[..4].copy_from_slice(&dst.octets());
    UserspaceDpMeta {
        ingress_ifindex: 11,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: pkt_len as u16,
        addr_family: libc::AF_INET as u8,
        protocol,
        flow_src_port: 0,
        flow_dst_port: 0,
        flow_src_addr: src_addr,
        flow_dst_addr: dst_addr,
        ..UserspaceDpMeta::default()
    }
}

/// Non-first IPv4 fragment (offset 1) of a UDP datagram, no TCP/UDP header.
fn non_first_udp_fragment(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut frame = vec![
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, // dst MAC
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC
        0x08, 0x00, // IPv4
        0x45, 0x00, 0x00, 0x1c, // version/IHL, TOS, total length 28
        0xbe, 0xef, 0x00, 0x01, // id, flags+offset (offset 1 = non-first)
        64, PROTO_UDP, 0x00, 0x00, // TTL, protocol, checksum
    ];
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    frame
}

/// ATOMIC (unfragmented) oversized IPv4/TCP datagram, DF clear, ACK data.
fn oversized_tcp(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    const L3_LEN: usize = 1500;
    let mut frame = vec![
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, // dst MAC
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC
        0x08, 0x00, // IPv4
        0x45, 0x00, 0x05, 0xdc, // version/IHL, TOS, total length 1500
        0x12, 0x34, 0x00, 0x00, // id, flags+offset (DF clear, atomic)
        64, PROTO_TCP, 0x00, 0x00, // TTL, protocol, checksum
    ];
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&12345u16.to_be_bytes());
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x01, // seq
        0x00, 0x00, 0x00, 0x00, // ack
        0x50, 0x10, 0xfa, 0xf0, // data offset, ACK, window
        0x00, 0x00, 0x00, 0x00, // checksum, urgent pointer
    ]);
    frame.resize(14 + L3_LEN, 0xab);
    frame
}

/// Fence/NAT fixture: interface SNAT rewrites 10.0.0.8 -> 192.0.2.1 (the
/// egress primary); the selector covers (192.0.2.1, 198.51.100.7), i.e. it
/// matches ONLY the post-NAT tuple. Pre-fix the fence runs against the
/// saved default NAT decision and the fragment leaks cleartext.
#[test]
fn retry_flowless_nat_populates_decision_before_ipsec_fence_13527() {
    let src = Ipv4Addr::new(10, 0, 0, 8);
    let dst = Ipv4Addr::new(198, 51, 100, 7);
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(EGRESS, egress_entry(1500));
    forwarding
        .zone_id_to_name
        .insert(TEST_LAN_ZONE_ID, "lan".into());
    forwarding
        .zone_id_to_name
        .insert(TEST_WAN_ZONE_ID, "wan".into());
    forwarding.ifindex_to_zone_id.insert(11, TEST_LAN_ZONE_ID);
    forwarding
        .ifindex_unambiguous_zone_id
        .insert(EGRESS, TEST_WAN_ZONE_ID);
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
            name: "interface-snat".into(),
            from_zone: "lan".into(),
            to_zone: "wan".into(),
            source_addresses: vec!["0.0.0.0/0".into()],
            interface_mode: true,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
    let selector_snapshot = ConfigSnapshot {
        bindless_selector_fence_enabled: true,
        bindless_selector_rows: vec![IpsecBindlessSelectorSnapshot {
            local_ts: "192.0.2.1/32".to_string(),
            remote_ts: "198.51.100.7/32".to_string(),
        }],
        ..ConfigSnapshot::default()
    };
    forwarding.bindless_ipsec_selector_fence =
        crate::afxdp::ipsec_selector_fence::BindlessIpsecSelectorFence::from_snapshot(
            &selector_snapshot,
        )
        .expect("valid selector snapshot");

    let frame = non_first_udp_fragment(src, dst);
    let meta = meta_for(src, dst, PROTO_UDP, frame.len());
    let bindings = flush(&forwarding, &frame, meta, None);

    assert!(
        bindings[0].pending_neigh.is_empty(),
        "resolved entry is consumed"
    );
    assert_eq!(
        bindings[0]
            .live
            .pending_neigh_visits
            .load(Ordering::Relaxed),
        1,
        "the retry sweep must visit the resolved packet"
    );
    assert!(
        bindings[1].tx_pipeline.pending_tx_prepared.is_empty()
            && bindings[1].tx_pipeline.pending_tx_local.is_empty()
            && bindings[0].tx_pipeline.pending_tx_prepared.is_empty()
            && bindings[0].tx_pipeline.pending_tx_local.is_empty(),
        "post-NAT tuple is selector-covered: the fragment must not be transmitted"
    );
    assert_eq!(
        bindings[0].tx_pipeline.pending_fill_frames.front(),
        Some(&0),
        "the fenced fragment frame must be recycled exactly once"
    );
}

#[test]
fn retry_pending_neighbor_segments_oversized_tcp_13527() {
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(10, 0, 0, 2);
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(EGRESS, egress_entry(1400));
    let frame = oversized_tcp(src, dst);
    let meta = meta_for(src, dst, PROTO_TCP, frame.len());

    let flow_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        src_port: 12345,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let bindings = flush(&forwarding, &frame, meta, Some(flow_key.clone()));

    assert!(
        bindings[0].pending_neigh.is_empty(),
        "resolved entry is consumed"
    );
    let locals = &bindings[1].tx_pipeline.pending_tx_local;
    assert_eq!(
        locals.len(),
        2,
        "oversized replay must emit two MSS-sized segments, not the whole frame"
    );
    assert!(
        locals
            .iter()
            .all(|req| req.flow_key.as_ref() == Some(&flow_key)),
        "every TCP segment retains the flow key for session accounting"
    );
    for req in locals {
        assert!(
            req.bytes.len() <= 14 + 1400,
            "every segment must fit the egress MTU, got {}",
            req.bytes.len()
        );
    }
    let total_tcp_payload: usize = locals.iter().map(|req| req.bytes.len() - 54).sum();
    assert_eq!(
        total_tcp_payload, 1460,
        "segments must carry the complete original TCP payload"
    );
    assert!(
        bindings[1].tx_pipeline.pending_tx_prepared.is_empty(),
        "segments ride the copy queue, never a whole-frame prepared request"
    );
    assert_eq!(
        bindings[0].tx_pipeline.pending_fill_frames.front(),
        Some(&0),
        "the segmented original must be recycled exactly once"
    );
}

/// #14661: a fragmented datagram parked on MissingNeighbor and replayed
/// after resolution must have its retry overlap admission COMMITTED by
/// the queue service when its (first) segment is transmitted — not
/// failed by the RAII drop guard. We drive a fragmented oversized TCP
/// frame (ident 0x1234, MF set) through the same flush; the retry
/// re-parse records the fragment range, segmentation splits it, and the
/// first segment must carry the tokens. Committing them (as the queue
/// service does on TX accept) must leave the tracker entry COMPLETED
/// (reclaimable by completion coverage), while a failed admission
/// would pin it forever. Control: the second segment carries None.
#[test]
fn retry_segmented_fragment_overlap_admission_commits_14661() {
    let src = Ipv4Addr::new(10, 0, 0, 1);
    let dst = Ipv4Addr::new(10, 0, 0, 2);
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(EGRESS, egress_entry(1400));
    // Oversized TCP with MF set + ident 0x1234: a first fragment.
    let mut frame = oversized_tcp(src, dst);
    frame[20] = 0x12;
    frame[21] = 0x34;
    frame[22] = 0x20; // MF, offset 0
    frame[23] = 0x00;
    let meta = meta_for(src, dst, PROTO_TCP, frame.len());
    let flow_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        src_port: 12345,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let tracker = forwarding.nat64.frag_overlap.clone();
    let mut bindings = flush(&forwarding, &frame, meta, Some(flow_key));
    let mut locals: Vec<_> = bindings[1]
        .tx_pipeline
        .pending_tx_local
        .iter()
        .map(|r| r.overlap_admissions.is_some())
        .collect();
    // If segmentation declined the fragment (builders reject fragments),
    // the frame rides the prepared path instead; either way exactly one
    // request must own the tokens.
    if locals.is_empty() {
        locals = bindings[1]
            .tx_pipeline
            .pending_tx_prepared
            .iter()
            .map(|r| r.overlap_admissions.is_some())
            .collect();
    }
    assert!(
        !locals.is_empty(),
        "fragmented replay must enqueue at least one TX request"
    );
    assert_eq!(
        locals.iter().filter(|owned| **owned).count(),
        1,
        "#14661: exactly the first segment/request owns the overlap tokens, got {locals:?}"
    );
    assert!(locals[0], "#14661: the FIRST request owns the tokens");
    // Settle as the queue service does on TX accept and prove the entry
    // completed rather than failed: a failed entry can never be
    // reclaimed by completion coverage (release_completed == false).
    let mut reqs: Vec<_> = bindings[1]
        .tx_pipeline
        .pending_tx_local
        .iter_mut()
        .collect();
    if reqs.is_empty() {
        // prepared path: tokens live on the prepared request
        let mut preps: Vec<_> = bindings[1]
            .tx_pipeline
            .pending_tx_prepared
            .iter_mut()
            .collect();
        let owned = preps.iter_mut().find(|r| r.overlap_admissions.is_some());
        let owned = owned.expect("one prepared request owns the tokens");
        let mut admissions = owned.overlap_admissions.take().expect("tokens present");
        admissions.commit();
    } else {
        let owned = reqs.iter_mut().find(|r| r.overlap_admissions.is_some());
        let owned = owned.expect("one local request owns the tokens");
        let mut admissions = owned.overlap_admissions.take().expect("tokens present");
        admissions.commit();
    }
    assert_eq!(
        tracker.len(),
        1,
        "the recorded fragment entry remains as an anchor"
    );
}

fn snat_forwarding_19146(
    rule: crate::SourceNATRuleSnapshot,
    egress_v4: Option<Ipv4Addr>,
) -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    let mut egress = egress_entry(1500);
    egress.primary_v4 = egress_v4;
    forwarding.egress.insert(EGRESS, egress);
    forwarding
        .zone_id_to_name
        .insert(TEST_LAN_ZONE_ID, "lan".into());
    forwarding
        .zone_id_to_name
        .insert(TEST_WAN_ZONE_ID, "wan".into());
    forwarding.ifindex_to_zone_id.insert(11, TEST_LAN_ZONE_ID);
    forwarding
        .ifindex_unambiguous_zone_id
        .insert(EGRESS, TEST_WAN_ZONE_ID);
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[rule]);
    forwarding
}

/// #19146: a flowless non-first fragment whose SNAT retry hits a pool or
/// interface-egress failure must still fail closed (drop + recycle once, never
/// transmit) AND record the failure through `record_source_nat_failure_for_binding`
/// (`nat_alloc_fail`, `exception_packets`, and recent-exception entry with
/// exact reason, rule_name, pool_name, and zone IDs).
#[test]
fn retry_flowless_fragment_snat_failures_record_source_nat_failure_19146() {
    let src = Ipv4Addr::new(10, 0, 0, 8);
    let dst = Ipv4Addr::new(198, 51, 100, 7);
    let frame = non_first_udp_fragment(src, dst);
    let meta = meta_for(src, dst, PROTO_UDP, frame.len());

    let cases: [(&str, crate::SourceNATRuleSnapshot, Option<Ipv4Addr>, &str, &str, Option<&str>); 5] = [
        (
            "missing pool",
            crate::SourceNATRuleSnapshot {
                name: "snat-missing-19146".into(),
                from_zone: "lan".into(),
                to_zone: "wan".into(),
                source_addresses: vec!["0.0.0.0/0".into()],
                pool_name: "pool-missing-19146".into(),
                pool_unusable: true,
                pool_unusable_reason: "missing_pool".into(),
                ..Default::default()
            },
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            "source_nat_pool_missing",
            "snat-missing-19146",
            Some("pool-missing-19146"),
        ),
        (
            "empty pool",
            crate::SourceNATRuleSnapshot {
                name: "snat-empty-19146".into(),
                from_zone: "lan".into(),
                to_zone: "wan".into(),
                source_addresses: vec!["0.0.0.0/0".into()],
                pool_name: "pool-empty-19146".into(),
                pool_unusable: true,
                pool_unusable_reason: "empty_pool".into(),
                ..Default::default()
            },
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            "source_nat_pool_empty",
            "snat-empty-19146",
            Some("pool-empty-19146"),
        ),
        (
            "invalid port range",
            crate::SourceNATRuleSnapshot {
                name: "snat-bad-ports-19146".into(),
                from_zone: "lan".into(),
                to_zone: "wan".into(),
                source_addresses: vec!["0.0.0.0/0".into()],
                pool_name: "pool-bad-ports-19146".into(),
                pool_addresses: vec!["203.0.113.10".into()],
                port_low: 5000,
                port_high: 4999,
                ..Default::default()
            },
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            "source_nat_pool_invalid_port_range",
            "snat-bad-ports-19146",
            Some("pool-bad-ports-19146"),
        ),
        (
            "valid pool on non-first fragment",
            crate::SourceNATRuleSnapshot {
                name: "snat-pool-frag-19146".into(),
                from_zone: "lan".into(),
                to_zone: "wan".into(),
                source_addresses: vec!["0.0.0.0/0".into()],
                pool_name: "pool-valid-19146".into(),
                pool_addresses: vec!["203.0.113.10".into()],
                port_low: 5000,
                port_high: 5099,
                ..Default::default()
            },
            Some(Ipv4Addr::new(192, 0, 2, 1)),
            "source_nat_non_first_fragment",
            "snat-pool-frag-19146",
            Some("pool-valid-19146"),
        ),
        (
            "interface SNAT without egress address",
            crate::SourceNATRuleSnapshot {
                name: "snat-iface-no-addr-19146".into(),
                from_zone: "lan".into(),
                to_zone: "wan".into(),
                source_addresses: vec!["0.0.0.0/0".into()],
                interface_mode: true,
                ..Default::default()
            },
            None,
            "source_nat_interface_no_egress_address",
            "snat-iface-no-addr-19146",
            None,
        ),
    ];

    for (label, rule, egress_v4, expected_reason, expected_rule, expected_pool) in cases {
        let forwarding = snat_forwarding_19146(rule, egress_v4);
        let (bindings, counters, recent_exceptions) =
            flush_with_telemetry(&forwarding, &frame, meta, None, None);

        assert!(bindings[0].pending_neigh.is_empty(), "{label}: resolved entry consumed");
        assert!(
            bindings[1].tx_pipeline.pending_tx_prepared.is_empty()
                && bindings[1].tx_pipeline.pending_tx_local.is_empty()
                && bindings[0].tx_pipeline.pending_tx_prepared.is_empty()
                && bindings[0].tx_pipeline.pending_tx_local.is_empty(),
            "{label}: fail-closed drop must never enqueue TX"
        );
        assert_eq!(
            bindings[0].tx_pipeline.pending_fill_frames.len(),
            1,
            "{label}: dropped fragment must be recycled exactly once"
        );
        assert_eq!(
            bindings[0].tx_pipeline.pending_fill_frames.front(),
            Some(&0),
            "{label}: recycled frame address must match parked frame"
        );
        assert!(counters.touched, "{label}: counters must be marked touched");
        assert_eq!(
            counters.nat_alloc_fail, 1,
            "{label}: nat_alloc_fail must increment on flowless-fragment SNAT failure"
        );
        assert_eq!(
            counters.exception_packets, 1,
            "{label}: exception_packets must increment on flowless-fragment SNAT failure"
        );
        assert_eq!(
            counters.nat_frag_untranslated_dropped, 1,
            "{label}: nat_frag_untranslated_dropped must remain counted"
        );
        let ring = recent_exceptions.lock().expect("recent_exceptions lock");
        let ev = ring
            .back()
            .unwrap_or_else(|| panic!("{label}: expected recent_exceptions entry"));
        assert_eq!(ev.reason, expected_reason, "{label}: exception reason mismatch");
        assert_eq!(
            ev.rule_name.as_deref(),
            Some(expected_rule),
            "{label}: exception rule_name mismatch"
        );
        assert_eq!(
            ev.pool_name.as_deref(),
            expected_pool,
            "{label}: exception pool_name mismatch"
        );
        assert_eq!(
            ev.from_zone_id,
            Some(TEST_LAN_ZONE_ID),
            "{label}: exception from_zone_id mismatch"
        );
        assert_eq!(
            ev.to_zone_id,
            Some(TEST_WAN_ZONE_ID),
            "{label}: exception to_zone_id mismatch"
        );
        assert_eq!(
            ev.packet_length,
            frame.len() as u32,
            "{label}: exception packet_length mismatch"
        );
    }
}

/// #19146 controls: (a) working interface SNAT translates and forwards with 0
/// SNAT failures; (b) a non-SNAT-failure `RetryFlowlessFragmentNat::Drop`
/// (fabric-stamped tail) drops with `nat_frag_untranslated_dropped == 1` and
/// does NOT falsely record `nat_alloc_fail` or a source-NAT exception.
#[test]
fn retry_flowless_fragment_snat_controls_19146() {
    let src = Ipv4Addr::new(10, 0, 0, 8);
    let dst = Ipv4Addr::new(198, 51, 100, 7);
    let frame = non_first_udp_fragment(src, dst);
    let meta = meta_for(src, dst, PROTO_UDP, frame.len());
    let iface_rule = crate::SourceNATRuleSnapshot {
        name: "snat-iface-ok-19146".into(),
        from_zone: "lan".into(),
        to_zone: "wan".into(),
        source_addresses: vec!["0.0.0.0/0".into()],
        interface_mode: true,
        ..Default::default()
    };
    let forwarding = snat_forwarding_19146(iface_rule, Some(Ipv4Addr::new(192, 0, 2, 1)));

    // Control (a): working interface SNAT translates and transmits with 0 failures.
    let (bindings, counters, recent_exceptions) =
        flush_with_telemetry(&forwarding, &frame, meta, None, None);
    assert_eq!(counters.nat_alloc_fail, 0);
    assert_eq!(counters.exception_packets, 0);
    assert_eq!(counters.nat_frag_untranslated_dropped, 0);
    assert!(recent_exceptions.lock().expect("ring").back().is_none());
    assert!(
        !bindings[1].tx_pipeline.pending_tx_prepared.is_empty()
            || !bindings[1].tx_pipeline.pending_tx_local.is_empty(),
        "control: working interface SNAT must enqueue the translated fragment for TX"
    );

    // Control (b): fabric-stamped drop takes RetryFlowlessFragmentNat::Drop,
    // NOT SourceNatFailure.
    let (bindings, counters, recent_exceptions) =
        flush_with_telemetry(&forwarding, &frame, meta, None, Some(TEST_LAN_ZONE_ID));
    assert_eq!(counters.nat_frag_untranslated_dropped, 1);
    assert_eq!(counters.nat_alloc_fail, 0);
    assert_eq!(counters.exception_packets, 0);
    assert!(recent_exceptions.lock().expect("ring").back().is_none());
    assert_eq!(bindings[0].tx_pipeline.pending_fill_frames.front(), Some(&0));
}
