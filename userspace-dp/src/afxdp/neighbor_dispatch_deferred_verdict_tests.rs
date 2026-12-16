//! #7176 (C179-001): the DEFERRED neighbor-retry flush owes the same
//! output-filter side effects the immediate forward path emits.
//!
//! A packet whose next hop is unresolved is buffered in `pending_neigh` and its
//! egress output filter is evaluated exactly once — here, at flush time, and
//! nowhere else (the admission path in `poll_descriptor` performs no
//! `resolve_cos_tx_selection_*` call for a `MissingNeighbor` disposition). The
//! flush read only `CoSTxSelection::drop`, so a `then reject` term degraded to
//! a silent `then discard` and a `then log` term emitted nothing.
//!
//! These tests drive `retry_pending_neigh` itself rather than the extracted
//! `apply_cos_drop_side_effects` helper. That is deliberate: the defect was
//! never in the helper's body, it was that the deferred path did not CALL it.
//! A test that invoked the helper directly would stay green if the call site
//! were deleted again, which is the exact regression these guard.

use super::*;
use crate::afxdp::event_emit::RT_FLOW_ACTION_REJECT;
use crate::event_stream::codec::DataplaneEventKind;
use crate::session::SessionKey;
use crate::session::TunnelDiscriminator;
use crate::{FirewallFilterSnapshot, FirewallTermSnapshot};

const EGRESS_IFINDEX: i32 = 80;
const NEXT_HOP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 9));

/// The buffered packet's decision: unresolved next hop, egress 80.
fn deferred_decision() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::MissingNeighbor,
            local_ifindex: 0,
            egress_ifindex: EGRESS_IFINDEX,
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

/// A ForwardingState whose EGRESS interface (ifindex 80) carries an output
/// filter with one term matching the fixture packet. `action` selects
/// `then reject` vs `then discard`; `log` selects whether `then log` is set.
fn forwarding_with_output_filter(action: &str, log: bool) -> ForwardingState {
    let mut forwarding = build_forwarding_state(&ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "reth0.0".into(),
            ifindex: EGRESS_IFINDEX,
            hardware_addr: "02:bf:72:00:80:08".into(),
            filter_output_v4: "wan-out".into(),
            ..Default::default()
        }],
        filters: vec![FirewallFilterSnapshot {
            name: "wan-out".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "t1".into(),
                protocols: vec!["tcp".into()],
                action: action.into(),
                log,
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    });
    // Resolve the neighbor so the flush proceeds to the output-filter
    // evaluation instead of re-queueing or timing the packet out.
    forwarding.neighbors.insert(
        (EGRESS_IFINDEX, NEXT_HOP),
        NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        },
    );
    forwarding
}

/// Buffer one TCP packet pending neighbor resolution, flush it, and return
/// what the flush produced.
fn flush_one(
    forwarding: &ForwardingState,
    with_flow_key: bool,
) -> (
    usize, // reject replies enqueued
    u64,   // counters.filter_reject_sent
    std::sync::mpsc::Receiver<crate::event_stream::EventFrame>,
    u64,         // #15941 counters.transit_output_filter_drops
    Vec<String>, // #15941 exception-ring reasons
) {
    let mut bindings = vec![BindingWorker::new_for_mirror_test(0, 0, 11, 0)];
    // A minimal but VALID Ethernet/IPv4/TCP SYN. The RST builder reflects real
    // bytes, so a header-less stub frame makes `enqueue_filter_reject_reply`
    // fail closed and the test would report "no reply" for a fixture reason
    // rather than a production one. L2 addresses must be unicast (a group/
    // broadcast source is suppressed by `build_reject_rst_frame`).
    let src_ip = Ipv4Addr::new(10, 0, 0, 1);
    let dst_ip = Ipv4Addr::new(10, 0, 0, 2);
    let (src_port, dst_port) = (12345u16, 443u16);
    let mut frame = Vec::new();
    frame.extend_from_slice(&[
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, // dst MAC (unicast)
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC
        0x08, 0x00, // ethertype IPv4
    ]);
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 64, PROTO_TCP, 0x00, 0x00,
    ]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x01, // seq
        0x00, 0x00, 0x00, 0x00, // ack
        0x50, 0x02, 0xfa, 0xf0, // data offset / SYN / window
        0x00, 0x00, 0x00, 0x00, // checksum + urgent
    ]);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 11,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 54,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        flow_src_addr: [
            src_ip.octets()[0],
            src_ip.octets()[1],
            src_ip.octets()[2],
            src_ip.octets()[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        flow_dst_addr: [
            dst_ip.octets()[0],
            dst_ip.octets()[1],
            dst_ip.octets()[2],
            dst_ip.octets()[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        ..UserspaceDpMeta::default()
    };
    // The buffered pre-NAT key must describe the SAME flow as the frame: the
    // reply is reflected along it, and the filter-log event is attributed to it.
    let flow_key = if with_flow_key {
        Some(SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(src_ip),
            dst_ip: IpAddr::V4(dst_ip),
            src_port,
            dst_port,
            discriminator: TunnelDiscriminator::default(),
            routing_domain: 0,
        })
    } else {
        None
    };
    let pkt = PendingNeighPacket {
        addr: 0,
        desc: XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        fabric_ingress_zone: None,
        decision: deferred_decision(),
        flow_key,
        queued_ns: 0,
        probe_attempts: 0,
        dpi_app_id: 0,
    };
    // The flush reads the packet from UMEM (`area.slice(desc.addr, desc.len)`),
    // NOT from `frame`. Without this copy the flush parses a zero-filled frame,
    // the reply builder fails closed, and the test reports "no reject reply"
    // for a FIXTURE reason that looks exactly like the production defect.
    {
        // SAFETY: single-threaded test; nothing else holds a borrow of this
        // area at this point, and the bytes are written before any read.
        let area_mut = bindings[0].umem.area() as *const MmapArea as *mut MmapArea;
        unsafe {
            (*area_mut)
                .slice_mut(0, frame.len())
                .expect("umem slice for test frame")
                .copy_from_slice(&frame);
        }
    }
    bindings[0]
        .pending_neigh
        .insert((EGRESS_IFINDEX, NEXT_HOP), pkt);

    let (handle, rx) = crate::event_stream::test_worker_handle(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let mut counters = BatchCounters::default();
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut shared_recycles = Vec::new();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (binding, right) = rest.split_first_mut().expect("ingress binding");
    let recent_exceptions = std::sync::Arc::new(std::sync::Mutex::new(
        crate::afxdp::ExceptionEventRing::new(),
    ));
    let mut retry_dbg = crate::afxdp::DebugPollCounters::default();

    retry_pending_neigh(
        binding,
        left,
        0,
        right,
        &lookup,
        &mirror_targets,
        forwarding,
        &dynamic_neighbors,
        None,
        1,
        // SAFETY: `area` was cast from the `&MmapArea` borrowed out of
        // bindings[0].umem just above; the allocation outlives this call, the
        // split borrows cover disjoint binding state, and this is
        // single-threaded.
        unsafe { &*area },
        &mut shared_recycles,
        Some(&handle),
        &mut counters,
        &recent_exceptions,
        &mut retry_dbg,
    );

    let replies = binding.tx_pipeline.pending_tx_local.len();
    let reasons: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|entry| entry.reason().to_string())
        .collect();
    (
        replies,
        counters.filter_reject_sent,
        rx,
        counters.transit_output_filter_drops,
        reasons,
    )
}
/// A 1500-byte IPv4/TCP datagram with DF set, parked before its next hop
/// resolves. The output filter and target binding are optional so the same
/// replay harness covers PMTU signaling, policy precedence, and no-binding.
fn flush_oversized_pending_tcp(
    output_filter_action: Option<&str>,
    include_egress_binding: bool,
) -> (Vec<BindingWorker>, Vec<String>, u64, u64) {
    const FRAME_LEN: usize = 14 + 1500;
    let src_ip = Ipv4Addr::new(10, 0, 0, 1);
    let dst_ip = Ipv4Addr::new(10, 0, 0, 2);
    let mut frame = vec![
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, // dst MAC
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // src MAC
        0x08, 0x00, // IPv4
    ];
    let l3 = frame.len();
    frame.extend_from_slice(&[
        0x45, 0x00, 0x05, 0xdc, // IPv4, total length 1500
        0x12, 0x34, 0x40, 0x00, // id, DF
        64, PROTO_TCP, 0x00, 0x00, // ttl, protocol, checksum
    ]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    let ip_checksum =
        crate::afxdp::tx::test_support::compute_ipv4_header_checksum(&frame[l3..l3 + 20]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&ip_checksum.to_be_bytes());
    frame.extend_from_slice(&12345u16.to_be_bytes());
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.extend_from_slice(&[
        0, 0, 0, 1, // seq
        0, 0, 0, 0, // ack
        0x50, 0x02, 0xfa, 0xf0, // data offset, SYN, window
        0, 0, 0, 0, // checksum, urgent pointer
    ]);
    frame.resize(FRAME_LEN, 0xab);

    let mut forwarding = output_filter_action.map_or_else(ForwardingState::default, |action| {
        forwarding_with_output_filter(action, false)
    });
    forwarding.egress.insert(
        EGRESS_IFINDEX,
        EgressInterface {
            bind_ifindex: 22,
            vlan_id: 0,
            mtu: 1400,
            src_mac: [0x02, 0xbf, 0x72, 0x16, 0, 1],
            zone_id: 0,
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        },
    );
    forwarding.egress.insert(
        11,
        EgressInterface {
            bind_ifindex: 11,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x16, 0, 1],
            zone_id: 0,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 1, 1)),
            primary_v6: None,
        },
    );
    forwarding.neighbors.insert(
        (EGRESS_IFINDEX, NEXT_HOP),
        NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        },
    );

    let mut bindings = vec![BindingWorker::new_for_mirror_test(0, 0, 11, 0)];
    if include_egress_binding {
        bindings.push(BindingWorker::new_for_mirror_test(1, 0, 22, 0));
    }
    // SAFETY: only this single-threaded test touches the UMEM frame.
    let area = bindings[0].umem.area() as *const MmapArea as *mut MmapArea;
    unsafe {
        (*area)
            .slice_mut(0, frame.len())
            .expect("UMEM frame")
            .copy_from_slice(&frame);
    }
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 11,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 54,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        flow_src_addr: [
            src_ip.octets()[0],
            src_ip.octets()[1],
            src_ip.octets()[2],
            src_ip.octets()[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        flow_dst_addr: [
            dst_ip.octets()[0],
            dst_ip.octets()[1],
            dst_ip.octets()[2],
            dst_ip.octets()[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        ..UserspaceDpMeta::default()
    };
    let flow_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        src_port: 12345,
        dst_port: 443,
        discriminator: TunnelDiscriminator::default(),
        routing_domain: 0,
    };
    let pkt = PendingNeighPacket {
        addr: 0,
        desc: XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        fabric_ingress_zone: None,
        decision: deferred_decision(),
        flow_key: Some(flow_key),
        queued_ns: 0,
        probe_attempts: 0,
        dpi_app_id: 0,
    };
    bindings[0]
        .pending_neigh
        .insert((EGRESS_IFINDEX, NEXT_HOP), pkt);

    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut shared_recycles = Vec::new();
    let mut counters = BatchCounters::default();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (binding, right) = rest.split_first_mut().expect("ingress binding");
    let recent_exceptions = std::sync::Arc::new(std::sync::Mutex::new(
        crate::afxdp::ExceptionEventRing::new(),
    ));
    let mut dbg = crate::afxdp::DebugPollCounters::default();
    retry_pending_neigh(
        binding,
        left,
        0,
        right,
        &lookup,
        &mirror_targets,
        &forwarding,
        &dynamic_neighbors,
        None,
        1,
        // SAFETY: this points at the ingress binding's UMEM area, which
        // remains alive for the duration of this single-threaded test call.
        unsafe { &*area },
        &mut shared_recycles,
        None,
        &mut counters,
        &recent_exceptions,
        &mut dbg,
    );
    let reasons = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|event| event.reason().to_string())
        .collect();
    (
        bindings,
        reasons,
        counters.no_egress_binding_drops,
        counters.forward_build_failures,
    )
}

#[test]
fn deferred_neighbor_replay_emits_ptb_for_1500_df_on_1400_egress_11410() {
    let (bindings, reasons, _no_egress, _build_fail) = flush_oversized_pending_tcp(None, true);
    let ingress_tx = &bindings[0].tx_pipeline.pending_tx_local;
    assert_eq!(
        ingress_tx.len(),
        1,
        "the resolved replay must emit one IPv4 Fragmentation Needed reply"
    );
    let ptb = &ingress_tx[0].bytes;
    assert_eq!(ptb[23], PROTO_ICMP, "outer IPv4 protocol is ICMP");
    assert_eq!(&ptb[34..36], &[3, 4], "ICMP Fragmentation Needed");
    assert_eq!(
        u16::from_be_bytes([ptb[40], ptb[41]]),
        1400,
        "the PTB advertises the resolved egress MTU"
    );
    assert!(
        bindings[1].tx_pipeline.pending_tx_prepared.is_empty(),
        "the oversized replay must not reach the prepared egress queue"
    );
    assert!(
        bindings[1].tx_pipeline.pending_tx_local.is_empty(),
        "the oversized replay must not be copied to the egress queue"
    );
    assert!(
        reasons.iter().any(|reason| reason == "egress_mtu_exceeded"),
        "the oversized replay must record its egress-MTU exception: {reasons:?}"
    );
    assert_eq!(
        bindings[0].tx_pipeline.pending_fill_frames.len(),
        1,
        "the rejected original must be recycled exactly once"
    );
}

#[test]
fn deferred_neighbor_output_discard_preempts_ptb_11410() {
    let (bindings, reasons, _no_egress, _build_fail) =
        flush_oversized_pending_tcp(Some("discard"), true);
    assert!(
        bindings[0].tx_pipeline.pending_tx_local.is_empty(),
        "an output-filter discard must not be answered with a PTB"
    );
    assert!(
        bindings[1].tx_pipeline.pending_tx_prepared.is_empty()
            && bindings[1].tx_pipeline.pending_tx_local.is_empty(),
        "an output-filter discard must not transmit the original"
    );
    assert!(
        !reasons.iter().any(|reason| reason == "egress_mtu_exceeded"),
        "an output-filter discard preempts the egress-MTU decision: {reasons:?}"
    );
    assert_eq!(
        bindings[0].tx_pipeline.pending_fill_frames.len(),
        1,
        "the discarded original must be recycled exactly once"
    );
}

#[test]
fn deferred_neighbor_missing_egress_binding_skips_ptb_11410() {
    let (bindings, reasons, no_egress, _build_fail) = flush_oversized_pending_tcp(None, false);

    assert!(
        bindings[0].tx_pipeline.pending_tx_local.is_empty()
            && bindings[0].tx_pipeline.pending_tx_prepared.is_empty(),
        "an oversized frame with no target binding must not emit a PTB or TX original"
    );
    // #15941 revert-guard: retry no-target must count + ring.
    assert_eq!(
        no_egress, 1,
        "#15941 retry no-binding site must increment the named counter"
    );
    assert!(
        reasons
            .iter()
            .any(|reason| reason == "missing_egress_binding"),
        "retry no-binding must ring missing_egress_binding: {reasons:?}"
    );
    assert!(
        !reasons.iter().any(|reason| reason == "egress_mtu_exceeded"),
        "missing egress binding must not record egress_mtu_exceeded: {reasons:?}"
    );
    assert_eq!(
        bindings[0].tx_pipeline.pending_fill_frames.len(),
        1,
        "the original frame must be recycled exactly once"
    );
}

/// An output-filter `then reject` matched at flush time must synthesize the
/// active reply, exactly as the immediate forward path does.
///
/// Firing input: a TCP packet buffered pending ARP whose egress output filter
/// terminates in `then reject`. Before the fix this enqueued NOTHING and the
/// frame was recycled silently.
#[test]
fn deferred_flush_reject_sends_reply_7176() {
    let forwarding = forwarding_with_output_filter("reject", false);
    let (replies, reject_sent, _rx, _drops, _reasons) = flush_one(&forwarding, true);
    assert_eq!(
        replies, 1,
        "a deferred `then reject` must enqueue its active reply; \
         0 means the flush recycled the frame silently (C179-001)"
    );
    assert_eq!(
        reject_sent, 1,
        "the synthesized reply must be metered as a FILTER reject"
    );
    // #15941 revert-guard: deferred output-filter drop counts + rings here.
    assert_eq!(
        _drops, 1,
        "#15941 deferred retry must count the output-filter drop"
    );
    assert_eq!(_reasons, vec!["transit_output_filter_drop".to_string()]);
}

/// The reject must be isolated to `then reject`: a `then discard` term drops
/// the packet with no reply. This is the paired negative — without it, a fix
/// that replied to every dropping verdict would also pass the test above.
#[test]
fn deferred_flush_discard_stays_silent_7176() {
    let forwarding = forwarding_with_output_filter("discard", false);
    let (replies, reject_sent, _rx, _drops, _reasons) = flush_one(&forwarding, true);
    assert_eq!(
        replies, 0,
        "a deferred `then discard` must stay silent — only `then reject` replies"
    );
    assert_eq!(reject_sent, 0, "a discard must not be metered as a reject");
}

/// An output-filter `then log` matched at flush time must emit its event.
///
/// Firing input: a buffered TCP packet whose egress filter carries `log: true`.
/// Before the fix `cos.filter_log` was never read on this path, so the event
/// was lost entirely.
#[test]
fn deferred_flush_emits_filter_log_event_7176() {
    let forwarding = forwarding_with_output_filter("reject", true);
    let (_replies, _reject_sent, rx, _drops, _reasons) = flush_one(&forwarding, true);
    let event = rx
        .try_recv()
        .expect(
            "a deferred flush whose output filter carries `then log` must emit \
             a filter-log event; nothing on the channel means the flush never \
             read cos.filter_log (C179-001)",
        )
        .decode_dataplane_event()
        .expect("filter event payload");
    assert_eq!(event.kind, DataplaneEventKind::FilterLog);
    assert_eq!(
        event.action, RT_FLOW_ACTION_REJECT,
        "the logged action must be the TRUTHFUL one (#3615): the reply was enqueued"
    );
}

/// A packet buffered WITHOUT a session key (a non-first fragment, #2357) has no
/// flow to reflect a reply from, so it keeps the silent drop — matching the
/// immediate path's flowless behaviour (#3615). Guards against a fix that
/// synthesizes a reply from a fabricated tuple.
#[test]
fn deferred_flush_flowless_reject_stays_silent_7176() {
    let forwarding = forwarding_with_output_filter("reject", false);
    let (replies, reject_sent, _rx, _drops, _reasons) = flush_one(&forwarding, false);
    assert_eq!(
        replies, 0,
        "a flowless deferred packet must not synthesize a reject reply"
    );
    assert_eq!(reject_sent, 0, "no reply means no reject metered");
}

/// A packet buffered before a connected directed-broadcast address becomes
/// classified as a transit martian must be dropped when its neighbor resolves.
/// The retry is a second TX admission point and must consult the current FIB
/// snapshot, not only the decision made when the packet was parked.
#[test]
fn deferred_neighbor_retry_rechecks_transit_source_martian_11074() {
    let source = Ipv4Addr::new(10, 0, 61, 255);
    let destination = Ipv4Addr::new(198, 51, 100, 2);
    let mut forwarding = forwarding_with_output_filter("accept", false);
    let connected = build_forwarding_state(&ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "lan0".into(),
            ifindex: 11,
            addresses: vec![crate::InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "10.0.61.1/24".into(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    });
    forwarding
        .connected_v4_directed_broadcasts
        .extend(connected.connected_v4_directed_broadcasts);

    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]);
    frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, 64, PROTO_TCP, 0x00, 0x00,
    ]);
    frame.extend_from_slice(&source.octets());
    frame.extend_from_slice(&destination.octets());
    frame.extend_from_slice(&12345u16.to_be_bytes());
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0, 0x00, 0x00, 0x00,
        0x00,
    ]);
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 11,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 54,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        flow_src_addr: [
            source.octets()[0],
            source.octets()[1],
            source.octets()[2],
            source.octets()[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        flow_dst_addr: [
            destination.octets()[0],
            destination.octets()[1],
            destination.octets()[2],
            destination.octets()[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        flow_src_port: 12345,
        flow_dst_port: 443,
        ..UserspaceDpMeta::default()
    };
    let flow_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(source),
        dst_ip: IpAddr::V4(destination),
        src_port: 12345,
        dst_port: 443,
        discriminator: TunnelDiscriminator::default(),
        routing_domain: 0,
    };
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
            .copy_from_slice(&frame);
    }
    let queued_ns = 1_000_000_000;
    let key = (EGRESS_IFINDEX, NEXT_HOP);
    let mut pkt = PendingNeighPacket {
        addr: 0,
        desc: XdpDesc {
            addr: 0,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        fabric_ingress_zone: None,
        decision: deferred_decision(),
        flow_key: Some(flow_key),
        queued_ns,
        probe_attempts: 0,
        dpi_app_id: 0,
    };
    pkt.decision.resolution.disposition = ForwardingDisposition::MissingNeighbor;
    bindings[0].pending_neigh.insert(key, pkt);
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
        &forwarding,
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

    assert!(
        bindings[0].pending_neigh.is_empty(),
        "resolved pending packet is consumed"
    );
    assert!(
        bindings[1].tx_pipeline.pending_tx_prepared.is_empty()
            && bindings[1].tx_pipeline.pending_tx_local.is_empty(),
        "a newly martian buffered source must not be replayed to TX"
    );
    assert_eq!(
        bindings[0].tx_pipeline.pending_fill_frames.front(),
        Some(&0),
        "the rejected buffered frame must be recycled"
    );
    // #15941 revert-guard: the deferred retry source-martian recheck must
    // count + ring, not merely touch/recycle.
    assert_eq!(counters.transit_source_martian_drops, 1);
    let reasons: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|entry| entry.reason().to_string())
        .collect();
    assert_eq!(reasons, vec!["transit_source_martian"]);
}

// ---------------------------------------------------------------------------
// #15954: revert-guard cells for the five newest #15941 counter sites.
// Each cell drives `retry_pending_neigh` (or the dispatch loop) to exactly
// one site and asserts its named counter == 1 and its ring reason; removing
// that site's `record_*` increment (or its ring) turns the cell RED.
// ---------------------------------------------------------------------------

/// Outcome of one parametrized deferred flush (`flush_guard_15954`).
struct GuardFlush15954 {
    bindings: Vec<BindingWorker>,
    counters: BatchCounters,
    reasons: Vec<String>,
}

/// Park one small IPv4/TCP frame pending neighbor resolution and flush it.
///
/// Knobs select exactly one #15954 site:
/// - `ttl`: IPv4 TTL byte (1 => in-place rewrite declines).
/// - `desc_addr`: descriptor address (`1<<40` => held-descriptor slice fails).
/// - `second_binding`: include the egress binding (ifindex 22).
/// - `stale_target`: after building the lookup, insert an extra mapping for
///   ifindex 22 so `target_index` resolves to a non-existent index 9 while
///   only bindings 0/1 exist (target vanished between lookup and use).
fn flush_guard_15954(
    ttl: u8,
    desc_addr: u64,
    second_binding: bool,
    stale_target: bool,
) -> GuardFlush15954 {
    let src_ip = Ipv4Addr::new(10, 0, 0, 1);
    let dst_ip = Ipv4Addr::new(10, 0, 0, 2);
    let mut frame = Vec::new();
    frame.extend_from_slice(&[
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x08, 0x00,
    ]);
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x12, 0x34, 0x40, 0x00, ttl, PROTO_TCP, 0x00, 0x00,
    ]);
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    frame.extend_from_slice(&12345u16.to_be_bytes());
    frame.extend_from_slice(&443u16.to_be_bytes());
    frame.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x50, 0x02, 0xfa, 0xf0, 0x00, 0x00, 0x00,
        0x00,
    ]);
    let csum = crate::afxdp::tx::test_support::compute_ipv4_header_checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&csum.to_be_bytes());
    let frame_addr: u64 = 0;
    let addr = if desc_addr != 0 {
        desc_addr
    } else {
        frame_addr
    };
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        EGRESS_IFINDEX,
        EgressInterface {
            bind_ifindex: 22,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x16, 0, 1],
            zone_id: 0,
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        },
    );
    forwarding.neighbors.insert(
        (EGRESS_IFINDEX, NEXT_HOP),
        NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        },
    );
    let mut bindings = vec![BindingWorker::new_for_mirror_test(0, 0, 11, 0)];
    if second_binding {
        bindings.push(BindingWorker::new_for_mirror_test(1, 0, 22, 0));
    }
    {
        let area_mut = bindings[0].umem.area() as *const MmapArea as *mut MmapArea;
        unsafe {
            (*area_mut)
                .slice_mut(frame_addr as usize, frame.len())
                .expect("umem slice for guard frame")
                .copy_from_slice(&frame);
        }
    }
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 11,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 54,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        flow_src_addr: [
            src_ip.octets()[0],
            src_ip.octets()[1],
            src_ip.octets()[2],
            src_ip.octets()[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        flow_dst_addr: [
            dst_ip.octets()[0],
            dst_ip.octets()[1],
            dst_ip.octets()[2],
            dst_ip.octets()[3],
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ],
        ..UserspaceDpMeta::default()
    };
    let flow_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(src_ip),
        dst_ip: IpAddr::V4(dst_ip),
        src_port: 12345,
        dst_port: 443,
        discriminator: TunnelDiscriminator::default(),
        routing_domain: 0,
    };
    let pkt = PendingNeighPacket {
        addr,
        desc: XdpDesc {
            addr,
            len: frame.len() as u32,
            options: 0,
        },
        meta,
        fabric_ingress_zone: None,
        decision: deferred_decision(),
        flow_key: Some(flow_key),
        queued_ns: 0,
        probe_attempts: 0,
        dpi_app_id: 0,
    };
    bindings[0]
        .pending_neigh
        .insert((EGRESS_IFINDEX, NEXT_HOP), pkt);
    let mut lookup = WorkerBindingLookup::from_bindings(&bindings);
    if stale_target {
        lookup.by_if_queue.insert((22, 0), 9);
        lookup.first_by_if.insert(22, 9);
    }
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut shared_recycles = Vec::new();
    let mut counters = BatchCounters::default();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (binding, right) = rest.split_first_mut().expect("ingress binding");
    let recent_exceptions = std::sync::Arc::new(std::sync::Mutex::new(
        crate::afxdp::ExceptionEventRing::new(),
    ));
    let mut dbg = crate::afxdp::DebugPollCounters::default();
    retry_pending_neigh(
        binding,
        left,
        0,
        right,
        &lookup,
        &mirror_targets,
        &forwarding,
        &dynamic_neighbors,
        None,
        1,
        unsafe { &*area },
        &mut shared_recycles,
        None,
        &mut counters,
        &recent_exceptions,
        &mut dbg,
    );
    let reasons: Vec<String> = recent_exceptions
        .lock()
        .expect("exceptions")
        .iter()
        .map(|entry| entry.reason().to_string())
        .collect();
    GuardFlush15954 {
        bindings,
        counters,
        reasons,
    }
}

/// #15954 site 1 (held-descriptor slice): the parked descriptor is no
/// longer addressable in UMEM, so the retry must count a forward build
/// failure and ring `forward_live_slice_failed` instead of recycling
/// silently. Removing the site increment at neighbor_dispatch.rs
/// (`record_forward_build_failure` in the `area.slice` else arm) turns
/// this RED (counter stays 0).
#[test]
fn deferred_held_slice_failure_counts_15954() {
    let out = flush_guard_15954(64, 1 << 40, true, false);
    assert_eq!(
        out.counters.forward_build_failures, 1,
        "#15954 held-slice site must increment forward_build_failures"
    );
    assert_eq!(out.reasons, vec!["forward_live_slice_failed".to_string()]);
    assert_eq!(
        out.bindings[0].tx_pipeline.pending_fill_frames.len(),
        1,
        "the unaddressable held frame must be recycled exactly once"
    );
}

/// #15954 site 2 (rewrite-decline): a parked TTL=1 probe's in-place
/// rewrite declines (TTL expired); the retry must count a forward build
/// failure and ring `forward_build_failed`. Removing that site's
/// increment turns this RED.
#[test]
fn deferred_rewrite_decline_counts_15954() {
    let out = flush_guard_15954(1, 0, true, false);
    assert_eq!(
        out.counters.forward_build_failures, 1,
        "#15954 rewrite-decline site must increment forward_build_failures"
    );
    assert_eq!(out.reasons, vec!["forward_build_failed".to_string()]);
    assert!(
        out.bindings[1].tx_pipeline.pending_tx_prepared.is_empty()
            && out.bindings[1].tx_pipeline.pending_tx_local.is_empty(),
        "a declined rewrite must not transmit"
    );
    assert_eq!(
        out.bindings[0].tx_pipeline.pending_fill_frames.len(),
        1,
        "the declined frame must be recycled exactly once"
    );
}

/// #15954 site 3 (rewritten-extent slice, neighbor_dispatch.rs extent
/// arm): NO revert-guard cell is written for this site, deliberately.
/// The arm slices `area[rewrite_result.offset .. +len]` where
/// `rewrite_result` comes from `rewrite_forwarded_frame_in_place` on the
/// SAME `area` and SAME descriptor whose held slice already succeeded
/// earlier in the same iteration. For every L2 classification the
/// rewritten extent is contained whenever the held descriptor slice is
/// contained (SameLength: identical range; VlanPop: strict subset;
/// VlanPushDescriptor: shifted start compensates the +4 length exactly;
/// memmove arms: the rewrite's own commit already slices the full
/// extent and would decline -> rewrite-decline arm, not this one). The
/// extent slice therefore cannot fail after the held slice and a
/// successful rewrite on a single-area call, so any cell claiming to
/// guard it would be test-only-green (it would actually guard the held
/// or rewrite-decline site). The site stays counted+ringed in
/// production; its counter family is guarded by sites 1/2 above.
///
/// #15954 site 4 (vanished-target): the lookup resolves an index that no
/// longer exists in the binding slices; the retry must count a
/// no-egress-binding drop and ring `missing_egress_binding`. Removing
/// that site's increment turns this RED. Distinct from the no-target
/// guard (`deferred_neighbor_missing_egress_binding_skips_ptb_11410`),
/// which never resolves an index at all.
#[test]
fn deferred_vanished_target_counts_15954() {
    let out = flush_guard_15954(64, 0, true, true);
    assert_eq!(
        out.counters.no_egress_binding_drops, 1,
        "#15954 vanished-target site must increment no_egress_binding_drops"
    );
    assert_eq!(out.reasons, vec!["missing_egress_binding".to_string()]);
    assert_eq!(
        out.bindings[0].tx_pipeline.pending_fill_frames.len(),
        1,
        "the vanished-target frame must be recycled exactly once"
    );
}
