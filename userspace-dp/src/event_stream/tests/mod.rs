// Tests for event_stream/mod.rs. Split from a single 2313-line tests.rs
// into per-concern sibling submodules (#4664) to keep each file under the
// modularity-discipline LOC threshold. Pure test-code motion: no production
// code and no test logic changed. The shared imports and the cross-concern
// fixtures (`build_raw_ack_frame`, `test_dataplane_event`, `test_close_delta`)
// live here and reach every submodule via `use super::*`.
//
// Submodules by concern (see each file's tests):
//   rt_flow  replay_budget  backpressure  control_frames  drain

use super::codec::{
    DataplaneEventKind, DataplaneEventPayload, MSG_DRAIN_COMPLETE, MSG_FULL_RESYNC,
    MSG_SESSION_CREATE_RT_FLOW,
};
use super::*;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};

fn build_raw_ack_frame(seq: u64) -> [u8; FRAME_HEADER_SIZE] {
    let mut buf = [0u8; FRAME_HEADER_SIZE];
    // payload_len = 0 (header-only)
    buf[0..4].copy_from_slice(&0u32.to_le_bytes());
    buf[4] = MSG_ACK;
    // reserved bytes 5..8 stay zero
    buf[8..16].copy_from_slice(&seq.to_le_bytes());
    buf
}

fn test_dataplane_event(kind: DataplaneEventKind, ingress_zone_id: u16) -> DataplaneEventPayload {
    DataplaneEventPayload {
        kind,
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        action: 0,
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        src_port: 12345,
        dst_port: 443,
        nat_src_ip: None,
        nat_dst_ip: None,
        nat_src_port: 0,
        nat_dst_port: 0,
        ingress_zone_id,
        egress_zone_id: 9,
        ingress_ifindex: 42,
        policy_id: 101,
        rule_id: if kind == DataplaneEventKind::PolicyDeny {
            101
        } else {
            202
        },
        term_id: if kind == DataplaneEventKind::PolicyDeny {
            0
        } else {
            303
        },
        reason: 5,
        owner_rg_id: 1,
        application_id: 404,
        filter_id: 505,
        screen_id: 606,
        config_generation: if kind == DataplaneEventKind::PolicyDeny {
            41
        } else {
            0
        },
        timestamp_ns: 123_456_789,
    }
}

// #2460: build a forward Close SessionDelta for the RT_FLOW close-emit
// pairing tests.
#[cfg(test)]
fn test_close_delta(kind: crate::session::SessionDeltaKind) -> crate::session::SessionDelta {
    use crate::afxdp::{ForwardingDisposition, ForwardingResolution};
    use crate::nat::NatDecision;
    use crate::session::{
        SessionCounters, SessionDecision, SessionDelta, SessionKey, SessionMetadata, SessionOrigin,
    };
    SessionDelta {
        app_id: 0,
        provenance: crate::session::ExportProvenance::Incremental,
        kind,
        key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 102)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
            src_port: 12345,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        },
        decision: SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 2,
                egress_ifindex: 3,
                tx_ifindex: 3,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision {
                rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
                rewrite_dst: None,
                rewrite_src_port: Some(40000),
                rewrite_dst_port: None,
                source_nat_icmp: None,
                nat64: false,
                nptv6: false,
            },
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 0,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None, },
        policy_generation: 0,
        origin: SessionOrigin::ForwardFlow,
        fabric_redirect_sync: false,
        created_ns: 0,
        last_seen_ns: 0,
        counters: SessionCounters::default(),
        // #2749: ToS byte 0xB8 (DSCP EF=46 << 2) and TCP flags SYN|FIN|ACK so
        // the close-emit / round-trip tests can assert real wire values.
        observed_tos: 0xB8,
        observed_tcp_flags: 0x13,
        session_id: 0,
        bulk_resync: false,
        is_admission: false,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        pptp_call_ids: 0,
        purge_retirement: false,
        source_nat_static: None,
    }
}
/// #18635: session-sync loss totals remain split by the HA delta kind, and
/// excluded bulk/control exports cannot contaminate the total.
#[test]
fn session_delta_loss_counts_are_per_kind_18635() {
    use crate::session::{ExportProvenance, SessionDeltaKind};

    let (sender, _rx) = EventStreamSender::test_sender(false, 1);
    let handle = sender.worker_handle();
    let zones = rustc_hash::FxHashMap::default();
    for kind in [
        SessionDeltaKind::Open,
        SessionDeltaKind::Close,
        SessionDeltaKind::Update,
    ] {
        let delta = test_close_delta(kind);
        assert!(
            handle.push_delta_lossless(&delta, &zones).is_err(),
            "disconnected event stream must reject {kind:?}"
        );
    }
    assert_eq!(handle.session_delta_lost_counts(), (1, 1, 1));

    let mut bulk = test_close_delta(SessionDeltaKind::Open);
    bulk.bulk_resync = true;
    assert!(handle.push_delta_lossless(&bulk, &zones).is_err());
    let mut command_export = test_close_delta(SessionDeltaKind::Close);
    command_export.provenance = ExportProvenance::CommandExport(7);
    assert!(handle.push_delta_lossless(&command_export, &zones).is_err());
    assert_eq!(handle.session_delta_lost_counts(), (1, 1, 1));
    let stats = sender.stats();
    assert_eq!(
        (
            stats.session_delta_lost_open,
            stats.session_delta_lost_close,
            stats.session_delta_lost_update,
        ),
        (1, 1, 1)
    );
}

mod backpressure;
mod control_frames;
// #16579: SESSION_CREATE documentation-contract guards.
mod create_docs_16579;
mod drain;
mod replay_budget;
mod rt_flow;
mod write_backlog;
// #9169: the producer-seq lock instrumentation (#4800 site 4).
mod producer_seq_lock_9169;
