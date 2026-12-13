// Tests for the event_stream/codec wire codec — relocated from the former
// inline `#[cfg(test)] mod tests` in codec.rs. Loaded as a sibling submodule
// of `codec` via `#[path = "codec_tests.rs"]` from codec/mod.rs (#4651 split).
//
// `use super::*` resolves the codec items (constants, helpers, EventFrame,
// DataplaneEventKind, ...) re-exported by codec/mod.rs. The external types the
// test builders need used to reach the tests through codec.rs's own top-level
// `use` lines; after the split those imports live in the codec submodules, so
// the test module imports them directly.
use super::*;
use crate::afxdp::{ForwardingDisposition, ForwardingResolution};
use crate::nat::NatDecision;
use crate::session::{SessionDecision, SessionDelta, SessionKey, SessionMetadata};
use crate::test_zone_ids::*;
use rustc_hash::FxHashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn test_zone_map() -> FxHashMap<String, u32> {
    let mut m = FxHashMap::default();
    m.insert("trust".to_string(), 1);
    m.insert("untrust".to_string(), 2);
    m.insert("dmz".to_string(), 3);
    m
}

fn test_key_v4() -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 100)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 200)),
        src_port: 12345,
        dst_port: 80,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn test_key_v6() -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0xbf01, 0, 0, 0, 0x102)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0xbf02, 0, 0, 0, 0x200)),
        src_port: 54321,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn test_decision() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 2,
            egress_ifindex: 3,
            tx_ifindex: 3,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 1))),
            neighbor_mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            src_mac: Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 10))),
            rewrite_dst: None,
            rewrite_src_port: Some(40000),
            rewrite_dst_port: None,
            nat64: false,
            nptv6: false,
            source_nat_icmp: None,
        },
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn test_metadata() -> SessionMetadata {
    SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_TRUST_ZONE_ID,
    egress_zone: TEST_UNTRUST_ZONE_ID,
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
    nat_scope_ifindex: None, }
}

fn test_dataplane_event_v4(kind: DataplaneEventKind) -> DataplaneEventPayload {
    DataplaneEventPayload {
        kind,
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        action: if kind == DataplaneEventKind::FilterLog {
            RT_FLOW_ACTION_PERMIT
        } else {
            RT_FLOW_ACTION_DENY
        },
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        src_port: 49152,
        dst_port: 443,
        nat_src_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30))),
        nat_dst_ip: None,
        nat_src_port: 40000,
        nat_dst_port: 8443,
        ingress_zone_id: 7,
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
            505
        },
        reason: 5,
        owner_rg_id: 2,
        application_id: 303,
        filter_id: 404,
        screen_id: 606,
        config_generation: if kind == DataplaneEventKind::PolicyDeny
            || kind == DataplaneEventKind::FilterLog
        {
            41
        } else {
            0
        },
        timestamp_ns: 123_456_789,
    }
}

fn test_dataplane_event_v6(kind: DataplaneEventKind) -> DataplaneEventPayload {
    DataplaneEventPayload {
        kind,
        addr_family: libc::AF_INET6 as u8,
        protocol: 17,
        action: if kind == DataplaneEventKind::FilterLog {
            RT_FLOW_ACTION_PERMIT
        } else {
            RT_FLOW_ACTION_DENY
        },
        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 6)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 6, 5, 4, 3, 2, 1)),
        src_port: 5353,
        dst_port: 53,
        nat_src_ip: None,
        nat_dst_ip: None,
        nat_src_port: 0,
        nat_dst_port: 0,
        ingress_zone_id: 11,
        egress_zone_id: 12,
        ingress_ifindex: 77,
        policy_id: 0,
        rule_id: 0,
        term_id: if kind == DataplaneEventKind::PolicyDeny {
            0
        } else {
            3030
        },
        reason: 4,
        owner_rg_id: 1,
        application_id: 0,
        filter_id: 909,
        screen_id: 1102,
        config_generation: if kind == DataplaneEventKind::PolicyDeny
            || kind == DataplaneEventKind::FilterLog
        {
            42
        } else {
            0
        },
        timestamp_ns: 987_654_321,
    }
}

fn assert_dataplane_event_round_trip(event: DataplaneEventPayload, msg_type: u8) {
    let frame = EventFrame::encode_dataplane_event(321, &event);

    assert_eq!(frame.data[4], msg_type);
    assert_eq!(frame.seq, 321);
    assert_eq!(
        u32::from_le_bytes(frame.data[0..4].try_into().unwrap()),
        SECURITY_EVENT_PAYLOAD_SIZE as u32
    );
    assert_eq!(
        frame.len as usize,
        FRAME_HEADER_SIZE + SECURITY_EVENT_PAYLOAD_SIZE
    );

    let payload = frame
        .dataplane_event_payload()
        .expect("security event payload");
    assert_eq!(payload.len(), SECURITY_EVENT_PAYLOAD_SIZE);
    assert_eq!(
        payload[55],
        if event.addr_family == libc::AF_INET6 as u8 {
            RT_FLOW_AF_INET6
        } else {
            RT_FLOW_AF_INET
        }
    );
    assert_eq!(
        u16::from_be_bytes(payload[40..42].try_into().unwrap()),
        event.src_port
    );
    assert_eq!(
        u16::from_be_bytes(payload[42..44].try_into().unwrap()),
        event.dst_port
    );
    assert_eq!(payload[52], event.kind.rt_flow_event_type());
    assert_eq!(payload[54], event.action);
    if event.kind == DataplaneEventKind::PolicyDeny {
        assert_eq!(
            u64::from_le_bytes(payload[56..64].try_into().unwrap()),
            event.config_generation
        );
        assert_eq!(
            u32::from_le_bytes(payload[140..144].try_into().unwrap()),
            POLICY_CONFIG_GENERATION_MARKER
        );
    } else {
        assert_eq!(
            u32::from_le_bytes(payload[56..60].try_into().unwrap()),
            event.rule_id
        );
        assert_eq!(
            u32::from_le_bytes(payload[60..64].try_into().unwrap()),
            event.term_id
        );
    }
    if event.kind == DataplaneEventKind::FilterLog {
        // #16775: generation tail at [144:152] under the GEN1 marker.
        assert_eq!(
            u32::from_le_bytes(payload[140..144].try_into().unwrap()),
            POLICY_CONFIG_GENERATION_MARKER
        );
        assert_eq!(
            u64::from_le_bytes(payload[144..152].try_into().unwrap()),
            event.config_generation
        );
    }
    assert_eq!(
        i16::from_le_bytes(payload[64..66].try_into().unwrap()),
        event.owner_rg_id
    );
    assert_eq!(payload[134], event.reason);
    let decoded = decode_dataplane_event(msg_type, payload).expect("decoded security event");
    assert_eq!(decoded.kind, event.kind);
    assert_eq!(decoded.addr_family, event.addr_family);
    assert_eq!(decoded.protocol, event.protocol);
    assert_eq!(decoded.action, event.action);
    assert_eq!(decoded.src_ip, event.src_ip);
    assert_eq!(decoded.dst_ip, event.dst_ip);
    assert_eq!(decoded.src_port, event.src_port);
    assert_eq!(decoded.dst_port, event.dst_port);
    assert_eq!(decoded.nat_src_ip, event.nat_src_ip);
    assert_eq!(decoded.nat_dst_ip, event.nat_dst_ip);
    assert_eq!(decoded.nat_src_port, event.nat_src_port);
    assert_eq!(decoded.nat_dst_port, event.nat_dst_port);
    assert_eq!(decoded.ingress_zone_id, event.ingress_zone_id);
    assert_eq!(decoded.egress_zone_id, event.egress_zone_id);
    assert_eq!(decoded.ingress_ifindex, event.ingress_ifindex);
    assert_eq!(decoded.rule_id, event.rule_id);
    assert_eq!(decoded.term_id, event.term_id);
    assert_eq!(decoded.reason, event.reason);
    assert_eq!(decoded.owner_rg_id, event.owner_rg_id);
    assert_eq!(decoded.application_id, event.application_id);
    assert_eq!(decoded.timestamp_ns, event.timestamp_ns);
    assert_eq!(decoded.config_generation, event.config_generation);
    match event.kind {
        DataplaneEventKind::PolicyDeny => assert_eq!(decoded.policy_id, event.policy_id),
        DataplaneEventKind::ScreenDrop => assert_eq!(decoded.screen_id, event.screen_id),
        DataplaneEventKind::FilterLog => assert_eq!(decoded.filter_id, event.filter_id),
        // #2512: this helper only exercises the generic deny/screen/filter
        // dataplane-event payload. SESSION_CLOSE / SESSION_CREATE use their
        // own RT_FLOW encoders and never construct a DataplaneEventPayload.
        DataplaneEventKind::SessionClose | DataplaneEventKind::SessionCreate => {
            unreachable!("session-close/create kinds do not use encode_dataplane_event")
        }
    }
    assert_eq!(
        frame
            .decode_dataplane_event()
            .expect("decoded security event frame"),
        decoded
    );
}

#[test]
fn test_event_frame_type_values_are_stable() {
    assert_eq!(MSG_SESSION_OPEN, 1);
    assert_eq!(MSG_SESSION_CLOSE, 2);
    assert_eq!(MSG_SESSION_UPDATE, 3);
    assert_eq!(MSG_ACK, 4);
    assert_eq!(MSG_PAUSE, 5);
    assert_eq!(MSG_RESUME, 6);
    assert_eq!(MSG_DRAIN_REQUEST, 7);
    assert_eq!(MSG_DRAIN_COMPLETE, 8);
    assert_eq!(MSG_FULL_RESYNC, 9);
    assert_eq!(MSG_KEEPALIVE, 10);
    assert_eq!(MSG_POLICY_DENY, 11);
    assert_eq!(MSG_SCREEN_DROP, 12);
    assert_eq!(MSG_FILTER_LOG, 13);
    // #2460: the RT_FLOW SESSION_CLOSE frame type. Must match the Go
    // EventFrameTypeSessionClose (pkg/dataplane/userspace/protocol.go).
    assert_eq!(MSG_SESSION_CLOSE_RT_FLOW, 14);
}

#[test]
fn test_encode_session_close_rt_flow_v4_wire_layout() {
    // #2460 fail-on-revert: the RT_FLOW SESSION_CLOSE frame must carry the
    // canonical 144-byte dataplane.Event payload with the SESSION_CLOSE
    // event-type byte at offset 52 and the real 5-tuple/NAT/zones at the
    // exact byte offsets the Go logging.DecodeRawEventRecord parser reads.
    // If the encoder drops the SESSION_CLOSE event-type byte (or the type-14
    // emit is reverted), the Go side never sees a Type=="SESSION_CLOSE"
    // record and the NetFlow/IPFIX exporters never fire.
    let frame = EventFrame::encode_session_close_rt_flow(
        99,
        libc::AF_INET as u8,
        6, // TCP
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 102)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        12345,
        443,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
        None,
        40000,
        0,
        TEST_TRUST_ZONE_ID as u16,
        TEST_UNTRUST_ZONE_ID as u16,
        88, // #3056: admitting policy id (rides [136:140] on a close)
        41, // #11698: configuration generation paired with the policy ID
        1,
        false,                     // #2508: log_syslog gate
        1_700_000_000,             // #2465: created Unix seconds
        123_456_789,               // #2853: created sub-second nanos (123.456789 ms)
        1_700_000_123_000_000_000, // #2465: close instant Unix ns
        7,                         // #2520: application id
        42,                        // #2615: ingress ifindex
        111,                       // #2501: fwd packets
        222_333,                   // #2501: fwd bytes
        44,                        // #2501: rev packets
        55_666,                    // #2501: rev bytes
        0xB8,                      // #2749: src ToS (DSCP EF=46 << 2)
        0x13,                      // #2749: TCP control bits (SYN|FIN|ACK)
        9,                         // #2749: egress ifindex
        0xA1B2_C3D4_E5F6_0708,     // #4915: stable session id (rides [152:160])
        RT_FLOW_CLOSE_REASON_NONE,
    );

    assert_eq!(frame.data[4], MSG_SESSION_CLOSE_RT_FLOW);
    assert_eq!(frame.seq, 99);
    // Payload length in the header must be the canonical payload size.
    assert_eq!(
        u32::from_le_bytes(frame.data[0..4].try_into().unwrap()),
        SESSION_RT_FLOW_PAYLOAD_SIZE as u32
    );
    assert_eq!(
        frame.len as usize,
        FRAME_HEADER_SIZE + SESSION_RT_FLOW_PAYLOAD_SIZE
    );

    let p = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
    // src/dst IP (16-byte slots, v4 left-aligned).
    assert_eq!(&p[8..12], &[10, 0, 1, 102]);
    assert_eq!(&p[24..28], &[172, 16, 80, 200]);
    // ports — BIG-endian.
    assert_eq!(u16::from_be_bytes([p[40], p[41]]), 12345);
    assert_eq!(u16::from_be_bytes([p[42], p[43]]), 443);
    // zones — little-endian.
    assert_eq!(u16::from_le_bytes([p[48], p[49]]), TEST_TRUST_ZONE_ID as u16);
    assert_eq!(u16::from_le_bytes([p[50], p[51]]), TEST_UNTRUST_ZONE_ID as u16);
    // event type = SESSION_CLOSE (2); protocol; address family (RT_FLOW v4).
    assert_eq!(p[52], RT_FLOW_EVENT_SESSION_CLOSE);
    assert_eq!(p[52], 2, "must equal the Go eventTypeSessionClose value");
    assert_eq!(p[53], 6);
    assert_eq!(p[55], RT_FLOW_AF_INET);
    // NAT translated source IP/port.
    assert_eq!(&p[72..76], &[172, 16, 80, 8]);
    assert_eq!(u16::from_be_bytes([p[104], p[105]]), 40000);
    // #2501 fail-on-revert: the per-session forward/reverse byte+packet
    // counters ride the reserved [56:64]/[64:72] (forward) and
    // [112:120]/[120:128] (reverse) slots, LITTLE-endian, exactly where the
    // Go logging.DecodeRawEventRecord reads SessionPackets/SessionBytes/
    // RevPackets/RevBytes. Reverting the encoder to hard-zero these slots
    // (the pre-#2501 behavior) makes the NetFlow/IPFIX close record report 0
    // volume again — these assertions catch that.
    assert_eq!(u64::from_le_bytes(p[56..64].try_into().unwrap()), 111); // fwd pkts
    assert_eq!(u64::from_le_bytes(p[64..72].try_into().unwrap()), 222_333); // fwd bytes
    assert_eq!(u64::from_le_bytes(p[112..120].try_into().unwrap()), 44); // rev pkts
    assert_eq!(u64::from_le_bytes(p[120..128].try_into().unwrap()), 55_666); // rev bytes
    // #2465 fail-on-revert: the created stamp (offset 108, Unix seconds, LE)
    // and the record timestamp (offset 0, Unix ns, LE) must carry the real
    // session timestamps now, NOT 0. If the encoder drops these args the flow
    // exporter falls back to the packet-count heuristic StartTime.
    assert_eq!(
        u32::from_le_bytes(p[108..112].try_into().unwrap()),
        1_700_000_000
    ); // created Unix secs
    // #2853 fail-on-revert: the creation instant's sub-second nanosecond
    // remainder rides the [44:48] policy_id slot (LITTLE-endian u32), which the
    // Go SESSION_CLOSE decoder reads as CreatedNanos to build a
    // millisecond-accurate flow StartTime. Reverting the encoder to leave this
    // slot 0 collapses every same-second flow onto one integer-second start.
    assert_eq!(
        u32::from_le_bytes(p[44..48].try_into().unwrap()),
        123_456_789
    ); // created sub-second nanos
    // #2749 fail-on-revert: the class-of-service / interface-attribution block
    // rides the additive [144:152] slots — [144] src ToS, [145] cumulative TCP
    // control bits, [148:152] egress ifindex (LE). Reverting the encoder to
    // drop these makes the NetFlow/IPFIX close record report 0 for srcTos /
    // tcpControlBits / egressInterface again (the #2613 regression #2749
    // fixes). The payload itself must be 160 bytes (#4915 grew it 152 -> 160).
    assert_eq!(SESSION_RT_FLOW_PAYLOAD_SIZE, 168);
    assert_eq!(p.len(), SESSION_RT_FLOW_PAYLOAD_SIZE);
    assert_eq!(p[144], 0xB8); // src ToS
    assert_eq!(p[145], 0x13); // TCP control bits
    assert_eq!(u32::from_le_bytes(p[148..152].try_into().unwrap()), 9); // egress ifindex
    // #4915 fail-on-revert: the stable session id rides the additive [152:160]
    // slot (LE u64), exactly where the Go logging decoder reads it into
    // EventRecord.SessionID. Reverting the encoder makes RT_FLOW SESSION_CREATE
    // and SESSION_CLOSE carry no correlatable id again.
    assert_eq!(
        u64::from_le_bytes(p[152..160].try_into().unwrap()),
        0xA1B2_C3D4_E5F6_0708
    ); // stable session id
    assert_eq!(
        u64::from_le_bytes(p[0..8].try_into().unwrap()),
        1_700_000_123_000_000_000
    ); // close instant Unix ns
    // Legacy fixture deliberately passes NONE; active session-close emitters
    // supply the reason derived from the terminal session state (#13971).
    assert_eq!(p[134], RT_FLOW_CLOSE_REASON_NONE);
    // #2520 fail-on-revert: the application id rides the [132:134] slot
    // (little-endian), the same slot the deny/screen/filter frames use and the
    // Go DecodeRawEventRecord reads to resolve application=. Reverting the
    // encoder to leave it 0 makes this assertion fail (and the close record
    // logs application="UNKNOWN").
    assert_eq!(u16::from_le_bytes([p[132], p[133]]), 7);
    // #2615 fail-on-revert: the ingress ifindex rides the [128:132] slot
    // (little-endian u32), the slot the Go DecodeRawEventRecord reads to
    // resolve packet-incoming-interface. Reverting the encoder to leave it 0
    // makes this assertion fail (and the close record logs
    // packet-incoming-interface="N/A").
    assert_eq!(u32::from_le_bytes(p[128..132].try_into().unwrap()), 42);
    // #3056 fail-on-revert: the SESSION_CLOSE frame carries the admitting policy
    // ID in the TRAILING [136:140] slot (LE u32), NOT [44:48] (which #2853 took
    // for the created-subsec-nanos on a close). The Go decoder reads [136:140]
    // back as PolicyID only on a close, so the RT_FLOW_SESSION_CLOSE record and
    // the NetFlow/IPFIX close exporters name the admitting policy. Reverting the
    // encoder to leave [136:140] 0 makes the close record log policy 0 (the first
    // configured policy) and this assertion fails. The payload also grew 136->144
    // for this slot; SECURITY_EVENT_PAYLOAD_SIZE pins the length above.
    assert_eq!(
        u32::from_le_bytes(p[140..144].try_into().unwrap()),
        POLICY_CONFIG_GENERATION_MARKER
    );
    assert_eq!(u64::from_le_bytes(p[160..168].try_into().unwrap()), 41);
    assert_eq!(u32::from_le_bytes(p[136..140].try_into().unwrap()), 88);
    // [136:140] must NOT collide with the #2853 created-subsec-nanos in [44:48].
    assert_eq!(
        u32::from_le_bytes(p[44..48].try_into().unwrap()),
        123_456_789
    );
}
#[test]
fn test_encode_session_close_rt_flow_carries_close_reason_13971() {
    // #13971: the RT_FLOW SESSION_CLOSE [134] byte carries the Go
    // closeReasonName code; a zero renders as reason="N/A".
    let reasons: [(u8, &str); 3] = [
        (RT_FLOW_CLOSE_REASON_TIMEOUT, "idle Timeout"),
        (RT_FLOW_CLOSE_REASON_TCP_FIN, "TCP FIN"),
        (RT_FLOW_CLOSE_REASON_TCP_RST, "TCP RST"),
    ];
    for (reason, name) in reasons {
        let frame = EventFrame::encode_session_close_rt_flow(
            7,
            libc::AF_INET as u8,
            6,
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 102)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
            12345,
            443,
            None,
            None,
            0,
            0,
            TEST_TRUST_ZONE_ID as u16,
            TEST_UNTRUST_ZONE_ID as u16,
            0,
            0,
            0,
            false,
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
            0,
            reason,
        );
        let p = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
        assert_eq!(p[134], reason, "close reason {name} must ride [134]");
        assert_ne!(p[134], RT_FLOW_CLOSE_REASON_NONE);
    }
}

#[test]
fn test_encode_session_close_rt_flow_v6() {
    let frame = EventFrame::encode_session_close_rt_flow(
        100,
        libc::AF_INET6 as u8,
        17, // UDP
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0xbf01, 0, 0, 0, 0x102)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 0x200)),
        5353,
        53,
        None,
        None,
        0,
        0,
        TEST_TRUST_ZONE_ID as u16,
        TEST_UNTRUST_ZONE_ID as u16,
        0, // #3056: admitting policy id
        0, // #11698: configuration generation paired with the policy ID
        0,
        false, // #2508: log_syslog gate
        0,     // #2465: created Unix seconds (unknown → fallback)
        0,     // #2853: created sub-second nanos (unknown)
        0,     // #2465: close instant Unix ns
        0,     // #2520: application id (unknown)
        0,     // #2615: ingress ifindex (unknown)
        0,     // #2501: fwd packets
        0,     // #2501: fwd bytes
        0,     // #2501: rev packets
        0,     // #2501: rev bytes
        0,     // #2749: src ToS
        0,     // #2749: TCP control bits
        0,     // #2749: egress ifindex
        0,     // #4915: stable session id
        RT_FLOW_CLOSE_REASON_NONE,
    );
    let p = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
    assert_eq!(p[52], RT_FLOW_EVENT_SESSION_CLOSE);
    assert_eq!(p[55], RT_FLOW_AF_INET6);
    assert_eq!(p[53], 17);
    // full 16-byte v6 src address occupies [8..24].
    assert_eq!(
        &p[8..24],
        &Ipv6Addr::new(0x2001, 0x559, 0x8585, 0xbf01, 0, 0, 0, 0x102).octets()
    );
}

// #2508 fail-on-revert: the SESSION_CLOSE frame carries the per-policy SYSLOG
// gate in the final payload byte (offset 135). The frame is sent
// unconditionally (flowexport needs every close), so the gate byte is the ONLY
// signal that distinguishes a logged close from an unlogged one. If the
// encoder stops writing the gate byte, or hard-codes it, these assertions fail.
#[test]
fn test_session_close_rt_flow_log_gate_byte() {
    let mk = |log_syslog: bool| {
        EventFrame::encode_session_close_rt_flow(
            7,
            libc::AF_INET as u8,
            6,
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 102)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
            12345,
            443,
            None,
            None,
            0,
            0,
            TEST_TRUST_ZONE_ID as u16,
            TEST_UNTRUST_ZONE_ID as u16,
            0, // #3056: admitting policy id
            0, // #11698: configuration generation paired with the policy ID
            0,
            log_syslog,
            0, // #2465: created Unix seconds
            0, // #2853: created sub-second nanos
            0, // #2465: close instant Unix ns
            0, // #2520: application id
            0, // #2615: ingress ifindex
            0, // #2501: fwd packets
            0, // #2501: fwd bytes
            0, // #2501: rev packets
            0, // #2501: rev bytes
            0, // #2749: src ToS
            0, // #2749: TCP control bits
            0, // #2749: egress ifindex
            0, // #4915: stable session id
            RT_FLOW_CLOSE_REASON_NONE,
        )
    };
    let gated_off = mk(false);
    let p_off = &gated_off.data[FRAME_HEADER_SIZE..gated_off.len as usize];
    assert_eq!(p_off[135], 0, "log_syslog=false must clear the gate byte");

    let gated_on = mk(true);
    let p_on = &gated_on.data[FRAME_HEADER_SIZE..gated_on.len as usize];
    assert_eq!(
        p_on[135], RT_FLOW_LOG_SYSLOG,
        "log_syslog=true must set the gate byte"
    );
    // The frame type and event-type byte are unchanged regardless of the gate.
    assert_eq!(gated_on.data[4], MSG_SESSION_CLOSE_RT_FLOW);
    assert_eq!(p_on[52], RT_FLOW_EVENT_SESSION_CLOSE);
}

// #2508/#15946 fail-on-revert: the SESSION_CREATE frame carries the
// per-policy session-init gate. It must use frame type 15, event-type
// byte 1 (SESSION_OPEN, renders as RT_FLOW_SESSION_CREATE on the Go
// side), and reflect the caller's log_syslog argument in the SYSLOG
// gate byte (set only when logging is requested; the frame itself is
// emitted for every fresh admission). It must carry the 5-tuple and
// NAT slots.
#[test]
fn test_session_create_rt_flow_wire_layout() {
    let frame = EventFrame::encode_session_create_rt_flow(
        42,
        libc::AF_INET as u8,
        6, // TCP
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 102)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        12345,
        443,
        Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
        None,
        40000,
        0,
        TEST_TRUST_ZONE_ID as u16,
        TEST_UNTRUST_ZONE_ID as u16,
        42,                        // #3056: admitting policy id
        41,                        // #11698: admitting policy generation
        77,                        // #2615: ingress ifindex
        9,                         // #2615: application id
        88,                        // #16303: egress ifindex (rides [148:152])
        0x1122_3344_5566_7788,     // #4915: stable session id (rides [152:160])
        1_700_000_123_456_789_012, // #12889: admission instant Unix ns ([0:8])
        true,
    );
    assert_eq!(frame.data[4], MSG_SESSION_CREATE_RT_FLOW);
    let p = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
    assert_eq!(p.len(), SESSION_RT_FLOW_PAYLOAD_SIZE);
    assert_eq!(SESSION_RT_FLOW_PAYLOAD_SIZE, 168);
    // event type = SESSION_OPEN (1) so the Go formatter emits SESSION_CREATE.
    assert_eq!(p[52], RT_FLOW_EVENT_SESSION_OPEN);
    assert_eq!(p[52], 1, "must equal the Go eventTypeSessionOpen value");
    assert_eq!(p[53], 6); // protocol
    assert_eq!(p[55], RT_FLOW_AF_INET);
    // gate byte set — this specimen requested session-init logging.
    assert_eq!(p[135], RT_FLOW_LOG_SYSLOG);
    // 5-tuple: v4 src/dst left-aligned in the 16-byte slots, BE ports.
    assert_eq!(&p[8..12], &Ipv4Addr::new(10, 0, 1, 102).octets());
    assert_eq!(&p[24..28], &Ipv4Addr::new(172, 16, 80, 200).octets());
    assert_eq!(u16::from_be_bytes([p[40], p[41]]), 12345);
    assert_eq!(u16::from_be_bytes([p[42], p[43]]), 443);
    // NAT source slot populated.
    assert_eq!(&p[72..76], &Ipv4Addr::new(172, 16, 80, 8).octets());
    assert_eq!(u16::from_be_bytes([p[104], p[105]]), 40000);
    // #2615 fail-on-revert: the SESSION_CREATE frame now threads the ingress
    // ifindex ([128:132], LE u32) and the resolved application id
    // ([132:134], LE u16) — the same slots the Go DecodeRawEventRecord reads
    // to resolve packet-incoming-interface and application=. Reverting the
    // encoder to leave either slot 0 makes these assertions fail (and the
    // create record logs packet-incoming-interface="N/A" / application=
    // "UNKNOWN").
    assert_eq!(u32::from_le_bytes(p[128..132].try_into().unwrap()), 77);
    // #16303: egress ifindex rides the additive [148:152] slot so the Go
    // decoder can name the open's output interface for sampling.
    assert_eq!(u32::from_le_bytes(p[148..152].try_into().unwrap()), 88);
    assert_eq!(u16::from_le_bytes([p[132], p[133]]), 9);
    // #3056 fail-on-revert: the SESSION_CREATE frame carries the admitting
    // policy ID in the [44:48] policy_id slot (LE u32) — the same slot the Go
    // decoder reads as PolicyID for non-close frames and resolves a policy name
    // from. Reverting the encoder to leave [44:48] 0 makes the create record
    // log policy 0 (the first configured policy) and this assertion fail.
    assert_eq!(u32::from_le_bytes(p[44..48].try_into().unwrap()), 42);
    // #4915 fail-on-revert: the SESSION_CREATE frame carries the stable session
    // id in the additive [152:160] slot (LE u64), the SAME slot and value its
    // eventual SESSION_CLOSE will carry. Reverting the encoder leaves the create
    // record with no correlatable session id.
    assert_eq!(
        u64::from_le_bytes(p[152..160].try_into().unwrap()),
        0x1122_3344_5566_7788
    );
    assert_eq!(
        u32::from_le_bytes(p[140..144].try_into().unwrap()),
        POLICY_CONFIG_GENERATION_MARKER
    );
    assert_eq!(u64::from_le_bytes(p[160..168].try_into().unwrap()), 41);
    // #12889 fail-on-revert: the SESSION_CREATE frame carries the admission
    // instant in the [0:8] timestamp_ns slot (LE u64) — the same slot/format
    // its SESSION_CLOSE sibling carries the close instant in and the Go
    // decoder (eventTimeFromWire) prefers over receive time. Reverting the
    // encoder to leave the slot 0 makes the create record fall back to the
    // Go socket-drain time.Now() and this assertion fail.
    assert_eq!(
        u64::from_le_bytes(p[0..8].try_into().unwrap()),
        1_700_000_123_456_789_012
    );
}

// #16579 fail-on-revert: a flowexport-only open (log_syslog=false) must
// still encode as a full SESSION_CREATE frame with [135] clear and the
// #16303 egress ifindex at [148:152]. Reverting the encoder to always
// set the gate byte (the pre-#15946 premise) fails the
// [135] assertion; reverting [148:152] fails the egress assertion.
#[test]
fn test_session_create_rt_flow_flowexport_only_gate_clear_16579() {
    let frame = EventFrame::encode_session_create_rt_flow(
        43,
        libc::AF_INET as u8,
        6,
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 103)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 201)),
        23456,
        443,
        None,
        None,
        0,
        0,
        TEST_TRUST_ZONE_ID as u16,
        TEST_UNTRUST_ZONE_ID as u16,
        7,
        41,
        77,
        9,
        88,
        0x0102_0304_0506_0708,
        1_700_000_123_456_789_013,
        false,
    );
    assert_eq!(frame.data[4], MSG_SESSION_CREATE_RT_FLOW);
    let p = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
    assert_eq!(p[52], RT_FLOW_EVENT_SESSION_OPEN);
    assert_eq!(p[135], 0, "flowexport-only open must keep [135] clear");
    assert_eq!(
        u32::from_le_bytes(p[148..152].try_into().unwrap()),
        88,
        "flowexport-only open must still stamp egress ifindex at [148:152]"
    );
    assert_eq!(&p[144..148], &[0, 0, 0, 0], "[144:148] stay zero on a create");
}

#[test]
fn test_policy_deny_dataplane_event_round_trip() {
    assert_dataplane_event_round_trip(
        test_dataplane_event_v4(DataplaneEventKind::PolicyDeny),
        MSG_POLICY_DENY,
    );
}

#[test]
fn test_screen_drop_dataplane_event_round_trip() {
    assert_dataplane_event_round_trip(
        test_dataplane_event_v6(DataplaneEventKind::ScreenDrop),
        MSG_SCREEN_DROP,
    );
}

#[test]
fn test_filter_log_dataplane_event_round_trip() {
    assert_dataplane_event_round_trip(
        test_dataplane_event_v4(DataplaneEventKind::FilterLog),
        MSG_FILTER_LOG,
    );
}

#[test]
fn test_filter_log_can_encode_discard_action() {
    let mut event = test_dataplane_event_v4(DataplaneEventKind::FilterLog);
    event.action = RT_FLOW_ACTION_DENY;
    let frame = EventFrame::encode_dataplane_event(321, &event);
    let payload = frame
        .dataplane_event_payload()
        .expect("security event payload");
    assert_eq!(payload[54], RT_FLOW_ACTION_DENY);
    assert_eq!(
        frame
            .decode_dataplane_event()
            .expect("decoded security event frame")
            .action,
        RT_FLOW_ACTION_DENY
    );
}

#[test]
fn test_policy_event_can_encode_reject_action() {
    let mut event = test_dataplane_event_v4(DataplaneEventKind::PolicyDeny);
    event.action = RT_FLOW_ACTION_REJECT;
    let frame = EventFrame::encode_dataplane_event(322, &event);
    let payload = frame
        .dataplane_event_payload()
        .expect("security event payload");
    assert_eq!(payload[54], RT_FLOW_ACTION_REJECT);
    assert_eq!(
        frame
            .decode_dataplane_event()
            .expect("decoded security event frame")
            .action,
        RT_FLOW_ACTION_REJECT
    );
}

#[test]
fn test_encode_session_open_v4() {
    let zones = test_zone_map();
    let frame = EventFrame::encode_session_open(
        42,
        &test_key_v4(),
        &test_decision(),
        &test_metadata(),
        &zones,
        false,
        0,
        0, // #9412: tcp_close_class
    );

    // Check header
    let payload_len =
        u32::from_le_bytes([frame.data[0], frame.data[1], frame.data[2], frame.data[3]]);
    assert_eq!(frame.data[4], MSG_SESSION_OPEN);
    let seq = u64::from_le_bytes(frame.data[8..16].try_into().unwrap());
    assert_eq!(seq, 42);
    assert_eq!(frame.seq, 42);
    assert!(frame.len as usize > FRAME_HEADER_SIZE);
    assert_eq!(frame.len as usize, FRAME_HEADER_SIZE + payload_len as usize);

    // Check payload fields
    let p = &frame.data[FRAME_HEADER_SIZE..];
    assert_eq!(p[0], 4); // AddrFamily
    assert_eq!(p[1], 6); // Protocol TCP
    assert_eq!(u16::from_le_bytes([p[2], p[3]]), 12345); // SrcPort
    assert_eq!(u16::from_le_bytes([p[4], p[5]]), 80); // DstPort
    assert_eq!(u16::from_le_bytes([p[6], p[7]]), 40000); // NATSrcPort
    assert_eq!(u16::from_le_bytes([p[8], p[9]]), 0); // NATDstPort
    // #2467: OwnerRGID/EgressIfindex/TXIfindex are i32 LE at [10:14]/[14:18]/[18:22].
    assert_eq!(i32::from_le_bytes([p[10], p[11], p[12], p[13]]), 0); // OwnerRGID
    assert_eq!(i32::from_le_bytes([p[14], p[15], p[16], p[17]]), 3); // EgressIfindex
    assert_eq!(i32::from_le_bytes([p[18], p[19], p[20], p[21]]), 3); // TXIfindex
    assert_eq!(p[26], 0); // Flags (no fabric redirect, no fabric ingress)
    // #3075: IngressZoneID/EgressZoneID are u32 LE at [27:29]/[29:31];
    // Disposition moved to [31].
    assert_eq!(u16::from_le_bytes([p[27], p[28]]), TEST_TRUST_ZONE_ID as u16); // IngressZoneID
    assert_eq!(u16::from_le_bytes([p[29], p[30]]), TEST_UNTRUST_ZONE_ID as u16); // EgressZoneID
    assert_eq!(p[31], DISP_FORWARD_CANDIDATE); // Disposition
}

// #3075 fail-on-revert: a stable name-hash zone id > 255 must round-trip on the
// event-stream SessionOpen wire. Reverting codec.rs to the u8 [27]/[28] encode
// truncates 300 -> 44 / 1000 -> 232, and these assertions fail RED.
#[test]
fn test_encode_session_open_zone_id_above_255() {
    let zones = test_zone_map();
    let mut md = test_metadata();
    md.ingress_zone = 300;
    md.egress_zone = 1000;
    let frame = EventFrame::encode_session_open(
        1,
        &test_key_v4(),
        &test_decision(),
        &md,
        &zones,
        false,
        0,
        0,
    );
    let p = &frame.data[FRAME_HEADER_SIZE..];
    assert_eq!(u16::from_le_bytes([p[27], p[28]]), 300); // IngressZoneID u32
    assert_eq!(u16::from_le_bytes([p[29], p[30]]), 1000); // EgressZoneID u32
    assert_eq!(p[31], DISP_FORWARD_CANDIDATE); // Disposition unshifted
}

// #3075 fail-on-revert: a zone id > 255 must round-trip on the SessionClose
// (type 2 HA delta) wire too.
#[test]
fn test_encode_session_close_zone_id_above_255() {
    let frame = EventFrame::encode_session_close(7, &test_key_v4(), 1, 0, 300, 1000, false);
    let p = &frame.data[FRAME_HEADER_SIZE..];
    // [14:18] OwnerRGID i32, [18] Flags, [19:21]/[21:23] u32 zones (#3075).
    assert_eq!(u16::from_le_bytes([p[19], p[20]]), 300);
    assert_eq!(u16::from_le_bytes([p[21], p[22]]), 1000);
}

// #2785: the per-policy `then log` selection must ride the open-frame flags
// byte (bits 1<<3/1<<4) so a synced session logs identically after failover.
// Reverting the codec.rs encode drops the bits and this fails RED.
#[test]
fn test_encode_session_open_carries_log_flags() {
    let zones = test_zone_map();
    let mut md = test_metadata();
    md.log_session_init = true;
    md.log_session_close = true;
    let frame = EventFrame::encode_session_open(
        1,
        &test_key_v4(),
        &test_decision(),
        &md,
        &zones,
        false,
        0,
        0,
    );
    let p = &frame.data[FRAME_HEADER_SIZE..];
    assert_eq!(
        p[26] & FLAG_LOG_SESSION_INIT,
        FLAG_LOG_SESSION_INIT,
        "log_session_init must set flags bit 1<<3"
    );
    assert_eq!(
        p[26] & FLAG_LOG_SESSION_CLOSE,
        FLAG_LOG_SESSION_CLOSE,
        "log_session_close must set flags bit 1<<4"
    );

    // Only close set: init bit must stay clear.
    let mut md_close = test_metadata();
    md_close.log_session_close = true;
    let frame_close = EventFrame::encode_session_open(
        2,
        &test_key_v4(),
        &test_decision(),
        &md_close,
        &zones,
        false,
        0,
        0, // #9412: tcp_close_class
    );
    let pc = &frame_close.data[FRAME_HEADER_SIZE..];
    assert_eq!(pc[26] & FLAG_LOG_SESSION_INIT, 0);
    assert_eq!(pc[26] & FLAG_LOG_SESSION_CLOSE, FLAG_LOG_SESSION_CLOSE);

    // Default metadata: neither bit set.
    let frame_none = EventFrame::encode_session_open(
        3,
        &test_key_v4(),
        &test_decision(),
        &test_metadata(),
        &zones,
        false,
        0,
        0, // #9412: tcp_close_class
    );
    let pn = &frame_none.data[FRAME_HEADER_SIZE..];
    assert_eq!(pn[26] & (FLAG_LOG_SESSION_INIT | FLAG_LOG_SESSION_CLOSE), 0);
}

// #4565: a NAT64 cross-family session sets FLAG_NAT64 and carries the translated
// pool source (`snat_v4`) in the open-frame attribution block. The peer needs
// this value to rebuild its reverse (v4->v6) BIB after failover.
#[test]
fn test_encode_session_open_carries_nat64_flag_and_snat_v4() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let zones = test_zone_map();
    let md = test_metadata();

    // NAT64 forward flow: v6 key, decision rewrites to an IPv4 pool source.
    let mut decision = test_decision();
    decision.nat.nat64 = true;
    decision.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: 6,
        src_ip: IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        dst_ip: IpAddr::V6("64:ff9b::c0a8:101".parse::<Ipv6Addr>().unwrap()),
        src_port: 5001,
        dst_port: 80,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let frame = EventFrame::encode_session_open(1, &key, &decision, &md, &zones, false, 0, 0);
    let payload = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
    assert_eq!(
        payload[26] & FLAG_NAT64,
        FLAG_NAT64,
        "nat64 decision must set flags bit 1<<5"
    );
    // #4565 snat_v4 precedes the session id, tunnel discriminator and routing
    // domain. `n` excludes every trailer added after the routing domain.
    let n = payload.len() - 51; // Exclude the #13965 pair, close class, table pair, ICMP/ingress identity, rule-ID length, handshake state, provenance, and #17780 stated marker.
    assert_eq!(
        &payload[n - 24..n - 20],
        &[203, 0, 113, 5],
        "snat_v4 must be the translated pool source (before the trailing id and \
         the #7188 discriminator)"
    );

    // A non-NAT64 v4 session: flag clear, snat_v4 all-zero.
    let frame_plain = EventFrame::encode_session_open(
        2,
        &test_key_v4(),
        &test_decision(),
        &md,
        &zones,
        false,
        0,
        0,
    );
    let pp = &frame_plain.data[FRAME_HEADER_SIZE..frame_plain.len as usize];
    assert_eq!(
        pp[26] & FLAG_NAT64,
        0,
        "non-nat64 must leave the flag clear"
    );
    let m = pp.len() - 51; // Same empty-rule-ID session-open suffix as above.
    assert_eq!(&pp[m - 24..m - 20], &[0, 0, 0, 0], "non-nat64 snat is zero");
}

// #5212: the originating node's stable RT_FLOW session id rides the open frame
// after `snat_v4` and before the tunnel discriminator, routing domain and later
// trailers. A peer-synced session adopts this id so SESSION_CREATE and
// SESSION_CLOSE records correlate across HA nodes.
#[test]
fn test_encode_session_open_carries_session_id_5212() {
    let zones = test_zone_map();
    let md = test_metadata();

    // A peer-namespaced id (worker 7 high bits) on a plain v4 session.
    let session_id: u64 = (7u64 << 48) | 0x1234_5678;
    let frame = EventFrame::encode_session_open(
        1,
        &test_key_v4(),
        &test_decision(),
        &md,
        &zones,
        false,
        session_id,
        0, // #9412: tcp_close_class
    );
    let payload = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
    let n = payload.len() - 51; // Exclude the #13965 pair, close class, table pair, ICMP/ingress identity, rule-ID length, handshake state, provenance, and #17780 stated marker.
    // The session id is now THIRD from last: #7188 appended an 8-byte
    // discriminator behind it and #7239 a 4-byte routing domain behind that, so
    // it sits at [n-20 .. n-12]. The 4 bytes before it are the #4565 snat_v4
    // (all-zero for this non-NAT64 v4 session), which must be undisturbed by
    // any of the appends.
    assert_eq!(
        u64::from_le_bytes(payload[n - 20..n - 12].try_into().unwrap()),
        session_id,
        "the session-id u64 must carry the stable session id"
    );
    assert_eq!(
        &payload[n - 24..n - 20],
        &[0, 0, 0, 0],
        "the snat_v4 field must still precede the session id, unchanged"
    );

    // A zero id (a synthesized/no-entry emit) writes zero — the Go decoder then
    // length-reads 0 and the standby allocs a fresh local id.
    let frame0 = EventFrame::encode_session_open(
        2,
        &test_key_v4(),
        &test_decision(),
        &md,
        &zones,
        false,
        0,
        0, // #9412: tcp_close_class
    );
    let p0 = &frame0.data[FRAME_HEADER_SIZE..frame0.len as usize];
    let n0 = p0.len() - 51; // Same empty-rule-ID session-open suffix as above.
    assert_eq!(
        u64::from_le_bytes(p0[n0 - 20..n0 - 12].try_into().unwrap()),
        0,
        "a zero session id writes zero on the wire"
    );
}

// #3301: the admitting policy's firewall metadata (policy_id,
// policy_counter_idx, inactivity_timeout seconds) rides the open frame as
// trailing fields after NextHop so a peer-promoted session is correctly
// attributed/counted/aged after failover. Reverting the codec.rs encode drops
// these and this fails RED.
#[test]
fn test_encode_session_open_carries_policy_fields_3301() {
    let zones = test_zone_map();
    let mut md = test_metadata();
    md.policy_id = 42;
    md.policy_counter_idx = 7;
    md.inactivity_timeout_ns = Some(30 * 1_000_000_000);
    let frame = EventFrame::encode_session_open(
        1,
        &test_key_v4(),
        &test_decision(),
        &md,
        &zones,
        false,
        0,
        0,
    );
    let p = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
    // #3301 attribution fields precede the #4565 pool address, #5212 session
    // id, #7188 discriminator and #7239 domain. `n` excludes the later
    // close-class/install-table/ICMP/ingress/rule-ID/handshake/provenance and
    // #17780 stated marker trailers.
    let n = p.len() - 51; // Exclude the #13965 pair, close class, table pair, ICMP/ingress identity, rule-ID length, handshake state, provenance, and #17780 stated marker.
    let policy_id = u32::from_le_bytes(p[n - 36..n - 32].try_into().unwrap());
    let counter_idx = u32::from_le_bytes(p[n - 32..n - 28].try_into().unwrap());
    let inact_secs = u32::from_le_bytes(p[n - 28..n - 24].try_into().unwrap());
    assert_eq!(policy_id, 42, "policy_id must ride the open frame");
    assert_eq!(
        counter_idx, 7,
        "policy_counter_idx must ride the open frame"
    );
    assert_eq!(
        inact_secs, 30,
        "inactivity_timeout (ns->s) must ride the open frame"
    );

    // Default metadata => zeros (unattributed / no counter / global timeout).
    let frame_none = EventFrame::encode_session_open(
        2,
        &test_key_v4(),
        &test_decision(),
        &test_metadata(),
        &zones,
        false,
        0,
        0, // #9412: tcp_close_class
    );
    let pn = &frame_none.data[FRAME_HEADER_SIZE..frame_none.len as usize];
    let m = pn.len() - 51; // Same empty-rule-ID session-open suffix as above.
    // Each default attribution value is zero in the same order as the
    // non-zero control above.
    assert_eq!(
        u32::from_le_bytes(pn[m - 36..m - 32].try_into().unwrap()),
        0
    );
    assert_eq!(
        u32::from_le_bytes(pn[m - 32..m - 28].try_into().unwrap()),
        0
    );
    assert_eq!(
        u32::from_le_bytes(pn[m - 28..m - 24].try_into().unwrap()),
        0
    );
}

#[test]
fn test_encode_session_open_carries_ingress_and_stable_policy_rule_id11070() {
    let zones = test_zone_map();
    let mut metadata = test_metadata();
    metadata.ingress_ifindex = 4242;
    metadata.ingress_vlan_id = 51;
    metadata.policy_counter = Some(std::sync::Arc::new(
        crate::policy::PolicyRuleCounter::with_rule_id("lan->wan/allow-web"),
    ));
    let frame = EventFrame::encode_session_open(
        1,
        &test_key_v4(),
        &test_decision(),
        &metadata,
        &zones,
        false,
        0,
        0,
    );
    let end = frame.len as usize;
    let rule_id = b"lan->wan/allow-web";
    let id_end = end - 31; // Handshake, provenance, PPTP pair, NAT-scope, #16217 counters, and #17780 stated marker follow the rule ID.
    let id_start = id_end - rule_id.len();
    let len_start = id_start - 2;
    let ingress_start = len_start - 6;
    assert_eq!(
        u32::from_le_bytes(
            frame.data[ingress_start..ingress_start + 4]
                .try_into()
                .unwrap()
        ),
        4242
    );
    assert_eq!(
        u16::from_le_bytes(
            frame.data[ingress_start + 4..ingress_start + 6]
                .try_into()
                .unwrap()
        ),
        51
    );
    assert_eq!(
        u16::from_le_bytes(frame.data[len_start..id_start].try_into().unwrap()) as usize,
        rule_id.len()
    );
    assert_eq!(&frame.data[id_start..id_end], rule_id);
}

/// #14839: the rule_id capacity guard must reserve the whole trailer that
/// follows the rule_id (handshake 1B + provenance 1B + PPTP pair 8B +
/// NAT-scope 4B + #16217 counters 16B + #17780 stated marker 1B = 31B),
/// not just 2 bytes. A rule_id sized to fit exactly under the old guard
/// passed it and then panicked when the 8-byte PPTP pair was written past
/// the 512-byte frame. These cells pin the boundary: the longest rule_id
/// that fits with the full trailer is carried verbatim; 1-31 bytes longer
/// than that falls back to the zero-length (unattributed) prefix — and no
/// length ever panics the worker.
///
/// RED pre-fix: the 1-longer cells panic with a range-out-of-bounds on the
/// PPTP write (and, for v6, the PPTP-carrying Open panics too). Positions
/// are derived from an empty-rule_id frame of the same key shape, so the
/// test tracks the layout instead of hard-coding offsets.
#[test]
fn session_open_rule_id_at_capacity_boundary_14839() {
    let zones = test_zone_map();
    // Bytes from the END of the rule_id field to the end of the frame:
    // handshake (1) + provenance (1) + PPTP pair (8) + NAT-scope (4)
    // + #16217 counters (16) + #17780 stated marker (1) = 31.
    const TRAILER: usize = 31;
    for key in [test_key_v4(), test_key_v6()] {
        // Baseline: no counter -> rule_id_len 0. The rule_id field's start
        // (where the u16 length prefix sits) is len - 2 - TRAILER.
        let base = EventFrame::encode_session_open(
            1,
            &key,
            &test_decision(),
            &test_metadata(),
            &zones,
            false,
            0,
            0,
        );
        let rule_field_start = base.len as usize - 2 - TRAILER;
        // The longest rule_id that fits: prefix + id + trailer == capacity.
        let max_id_len = EVENT_FRAME_CAPACITY - (rule_field_start + 2 + TRAILER);

        let frame_with_id = |id_len: usize| {
            let rule_id = "x".repeat(id_len);
            let mut metadata = test_metadata();
            metadata.policy_counter = Some(std::sync::Arc::new(
                crate::policy::PolicyRuleCounter::with_rule_id(&rule_id),
            ));
            EventFrame::encode_session_open_with_handshake_state(
                1,
                &key,
                &test_decision(),
                &metadata,
                &zones,
                false,
                0,
                0,
                3,
                Some(true),
                0x0102_0304_0506_0708,
                0,
                0,
            )
        };

        // Exact fit: the id is carried verbatim and the frame ends exactly
        // at the capacity edge.
        let fit = frame_with_id(max_id_len);
        assert_eq!(
            fit.len as usize, EVENT_FRAME_CAPACITY,
            "exact-fit rule_id must fill the frame"
        );
        assert_eq!(
            u16::from_le_bytes(
                fit.data[rule_field_start..rule_field_start + 2]
                    .try_into()
                    .unwrap()
            ) as usize,
            max_id_len
        );
        assert!(
            fit.data[rule_field_start + 2..rule_field_start + 2 + max_id_len]
                .iter()
                .all(|&b| b == b'x')
        );
        // Trailer intact after the id: handshake, provenance, PPTP pair.
        assert_eq!(fit.data[fit.len as usize - 31], 3);
        assert_eq!(fit.data[fit.len as usize - 30], 2);
        assert_eq!(
            u64::from_le_bytes(
                fit.data[fit.len as usize - 29..fit.len as usize - 21]
                    .try_into()
                    .unwrap()
            ),
            0x0102_0304_0506_0708
        );

        // 1..=TRAILER bytes past the fit: an undersized guard can let these
        // lengths overrun or overwrite later trailer fields. Every one must
        // now fall back to zero-length.
        for over in 1..=TRAILER {
            let frame = frame_with_id(max_id_len + over);
            assert_eq!(
                u16::from_le_bytes(
                    frame.data[rule_field_start..rule_field_start + 2]
                        .try_into()
                        .unwrap()
                ),
                0,
                "rule_id {}B over the fit must fall back to zero-length",
                over
            );
            // The frame is then byte-identical in length to the baseline and
            // the trailer still lands at its baseline position.
            assert_eq!(frame.len, base.len);
            assert_eq!(frame.data[frame.len as usize - 31], 3);
            assert_eq!(frame.data[frame.len as usize - 30], 2);
            assert_eq!(
                u64::from_le_bytes(
                    frame.data[frame.len as usize - 29..frame.len as usize - 21]
                        .try_into()
                        .unwrap()
                ),
                0x0102_0304_0506_0708
            );
        }

        // The UPDATE path shares encode_session_record: an over-long id must
        // not panic there either.
        let rule_id = "y".repeat(max_id_len + 1);
        let mut metadata = test_metadata();
        metadata.policy_counter = Some(std::sync::Arc::new(
            crate::policy::PolicyRuleCounter::with_rule_id(&rule_id),
        ));
        let update = EventFrame::encode_session_update_with_handshake_state(
            2,
            &key,
            &test_decision(),
            &metadata,
            &zones,
            false,
            0,
            0,
            3,
            Some(false),
            0x0102_0304_0506_0708,
            0,
            0,
        );
        assert_eq!(update.data[4], MSG_SESSION_UPDATE);
        assert_eq!(
            u16::from_le_bytes(
                update.data[rule_field_start..rule_field_start + 2]
                    .try_into()
                    .unwrap()
            ),
            0
        );
        assert_eq!(
            u64::from_le_bytes(
                update.data[update.len as usize - 29..update.len as usize - 21]
                    .try_into()
                    .unwrap()
            ),
            0x0102_0304_0506_0708
        );
    }
}

/// #14621: full-length sweep of the session open/update rule_id guard.
/// The #14839 boundary test pins the exact-fit edge; this sweep is the
/// acceptance criterion named for Y22-01: every rule_id length in
/// 0..=600, for v4 and v6, on both the OPEN and UPDATE paths, must
/// encode without panicking, must stay within the 512-byte frame, and
/// must round-trip the handshake/provenance/PPTP and #17780 stated-marker
/// trailer exactly as Go decodeSessionEvent reads it.
/// A mutation restoring the old `+ 2` reservation turns near-capacity
/// cells red with a range-out-of-bounds panic on the PPTP write.
#[test]
fn session_open_update_rule_id_len_sweep_never_panics_14621() {
    let zones = test_zone_map();
    const TRAILER: usize = 31; // handshake 1 + provenance 1 + PPTP 8 + scope 4 + counters 16 + #17780 marker 1
    const PPTP: u64 = 0x0102_0304_0506_0708;
    for key in [test_key_v4(), test_key_v6()] {
        // Baseline empty-id frame: rule_id prefix sits TRAILER + 2 bytes
        // back from the end, regardless of address family.
        let base = EventFrame::encode_session_open(
            1,
            &key,
            &test_decision(),
            &test_metadata(),
            &zones,
            false,
            0,
            0,
        );
        let base_payload_len = base.len as usize - FRAME_HEADER_SIZE;
        let prefix_off = base_payload_len - 2 - TRAILER;
        let max_fit = EVENT_FRAME_CAPACITY - FRAME_HEADER_SIZE - (prefix_off + 2 + TRAILER);
        assert_eq!(
            base.len as usize,
            FRAME_HEADER_SIZE + prefix_off + 2 + TRAILER
        );

        for id_len in 0..=600usize {
            let rule_id = "x".repeat(id_len);
            let mut metadata = test_metadata();
            if id_len != 0 {
                metadata.policy_counter = Some(std::sync::Arc::new(
                    crate::policy::PolicyRuleCounter::with_rule_id(&rule_id),
                ));
            }
            let frames = [
                EventFrame::encode_session_open_with_handshake_state(
                    1,
                    &key,
                    &test_decision(),
                    &metadata,
                    &zones,
                    false,
                    0,
                    0,
                    3,
                    Some(true),
                    PPTP,
                    0,
                    0,
                ),
                EventFrame::encode_session_update_with_handshake_state(
                    2,
                    &key,
                    &test_decision(),
                    &metadata,
                    &zones,
                    false,
                    0,
                    0,
                    3,
                    Some(true),
                    PPTP,
                    0,
                    0,
                ),
            ];
            for frame in &frames {
                let payload = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
                assert!(
                    frame.len as usize <= EVENT_FRAME_CAPACITY,
                    "rule_id len {id_len}: frame exceeds capacity"
                );
                // Mirror of pkg/dataplane/userspace decodeSessionEvent:
                // u16 length prefix, then id bytes, then handshake (1),
                // provenance (1) and the PPTP pair (8), all of which must
                // lie inside the carried payload.
                assert!(
                    prefix_off + 2 <= payload.len(),
                    "rule_id len {id_len}: prefix outside payload"
                );
                let carried =
                    u16::from_le_bytes(payload[prefix_off..prefix_off + 2].try_into().unwrap())
                        as usize;
                let want_carried = if id_len <= max_fit { id_len } else { 0 };
                assert_eq!(carried, want_carried, "rule_id len {id_len}");
                let id_end = prefix_off + 2 + carried;
                assert!(
                    payload[prefix_off + 2..id_end].iter().all(|&b| b == b'x'),
                    "rule_id len {id_len}: id bytes corrupted"
                );
                assert_eq!(payload.len(), id_end + TRAILER, "rule_id len {id_len}");
                assert_eq!(payload[id_end], 3, "rule_id len {id_len}: handshake");
                assert_eq!(payload[id_end + 1], 2, "rule_id len {id_len}: provenance");
                assert_eq!(
                    u64::from_le_bytes(payload[id_end + 2..id_end + 10].try_into().unwrap()),
                    PPTP,
                    "rule_id len {id_len}: PPTP pair"
                );
            }
        }
    }
}

#[test]
fn test_encode_session_close_carries_ingress_after_legacy_marker11070() {
    for (key, want_af, want_len) in [(test_key_v4(), 4u8, 50usize), (test_key_v6(), 6u8, 74usize)] {
        let frame =
            EventFrame::encode_session_close_with_ingress(7, &key, 1, 0, 300, 1000, true, 4242, 51);
        let payload = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
        assert_eq!(payload[0], want_af);
        assert_eq!(payload.len(), want_len);
        let marker = payload.len() - 15;
        assert_eq!(
            payload[marker], 1,
            "the purge marker must retain its legacy position before the new identity"
        );
        assert_eq!(
            u32::from_le_bytes(payload[marker + 1..marker + 5].try_into().unwrap()),
            4242
        );
        assert_eq!(
            u16::from_le_bytes(payload[marker + 5..marker + 7].try_into().unwrap()),
            51
        );
    }
}

#[test]
fn session_close_frames_carry_session_id_19045() {
    for (key, want_af, want_len, want_id) in [
        (test_key_v4(), 4u8, 50usize, 0x0001_0000_0000_1904u64),
        (test_key_v6(), 6u8, 74usize, 0x0002_0000_0000_1905u64),
    ] {
        let frame = EventFrame::encode_session_close_with_identity(
            9, &key, 1, 0, 300, 1000, true, 4242, 51, want_id,
        );
        let payload = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
        assert_eq!(payload[0], want_af);
        assert_eq!(payload.len(), want_len);
        assert_eq!(
            u64::from_le_bytes(payload[payload.len() - 8..].try_into().unwrap()),
            want_id
        );
    }
}

#[test]
fn test_encode_session_open_v6() {
    let zones = test_zone_map();
    let frame = EventFrame::encode_session_open(
        100,
        &test_key_v6(),
        &test_decision(),
        &test_metadata(),
        &zones,
        false,
        0,
        0, // #9412: tcp_close_class
    );

    let p = &frame.data[FRAME_HEADER_SIZE..];
    assert_eq!(p[0], 6); // AddrFamily v6
    assert_eq!(p[1], 6); // Protocol TCP
    assert_eq!(u16::from_le_bytes([p[2], p[3]]), 54321); // SrcPort
    assert_eq!(u16::from_le_bytes([p[4], p[5]]), 443); // DstPort

    // v6 frame should be larger than v4 (16-byte addresses instead of 4)
    assert!(frame.len > 100);
}

#[test]
fn test_encode_session_close_v4() {
    let frame = EventFrame::encode_session_close(
        7,
        &test_key_v4(),
        1,
        FLAG_FABRIC_REDIRECT,
        TEST_TRUST_ZONE_ID as u16,
        TEST_UNTRUST_ZONE_ID as u16,
        false,
    );

    assert_eq!(frame.data[4], MSG_SESSION_CLOSE);
    assert_eq!(frame.seq, 7);

    let p = &frame.data[FRAME_HEADER_SIZE..];
    assert_eq!(p[0], 4); // AddrFamily
    assert_eq!(p[1], 6); // Protocol
    assert_eq!(u16::from_le_bytes([p[2], p[3]]), 12345); // SrcPort
    assert_eq!(u16::from_le_bytes([p[4], p[5]]), 80); // DstPort
    // p[6..10] SrcIP, p[10..14] DstIP
    // #2467: p[14..18] OwnerRGID (i32 LE, was i16 at [14..16]).
    assert_eq!(i32::from_le_bytes([p[14], p[15], p[16], p[17]]), 1);
    // p[18] Flags
    assert_eq!(p[18], FLAG_FABRIC_REDIRECT);
    // #3075: p[19:21] IngressZoneID u32 LE, p[21:23] EgressZoneID u32 LE.
    assert_eq!(u16::from_le_bytes([p[19], p[20]]), TEST_TRUST_ZONE_ID as u16);
    assert_eq!(u16::from_le_bytes([p[21], p[22]]), TEST_UNTRUST_ZONE_ID as u16);
}

// #2467: high (>32767) ifindexes must survive the wire encode. With the old
// i16 encoding, an ifindex of 70000 truncated to (70000 & 0xFFFF) = 4464 and,
// once reinterpreted as i16 on decode, sign-extended to a negative value. This
// test pins the i32 encode of the session-open identity fields so a revert to
// i16 (which would write only 2 bytes) fails RED. The full cross-language
// round-trip (Rust encode -> Go decode -> value preserved) is exercised by the
// Go TestDecodeSessionEvent*HighIfindex tests in pkg/dataplane/userspace.
#[test]
fn test_encode_session_open_high_ifindex_v4() {
    let zones = test_zone_map();
    let mut decision = test_decision();
    decision.resolution.egress_ifindex = 70000; // > i16::MAX
    decision.resolution.tx_ifindex = 65536; // > u16::MAX (would be 0 as i16)
    let mut metadata = test_metadata();
    metadata.owner_rg_id = 40000; // > i16::MAX

    let frame = EventFrame::encode_session_open(
        1,
        &test_key_v4(),
        &decision,
        &metadata,
        &zones,
        false,
        0,
        0,
    );
    let p = &frame.data[FRAME_HEADER_SIZE..];

    // i32 LE reads recover the exact values; an i16 encode could not.
    assert_eq!(i32::from_le_bytes([p[10], p[11], p[12], p[13]]), 40000); // OwnerRGID
    assert_eq!(i32::from_le_bytes([p[14], p[15], p[16], p[17]]), 70000); // EgressIfindex
    assert_eq!(i32::from_le_bytes([p[18], p[19], p[20], p[21]]), 65536); // TXIfindex
    // Downstream fields must still land at their shifted offsets (#3075: zone
    // fields are u16 LE at [27:29]/[29:31], Disposition at [31]).
    assert_eq!(u16::from_le_bytes([p[27], p[28]]), TEST_TRUST_ZONE_ID as u16); // IngressZoneID
    assert_eq!(u16::from_le_bytes([p[29], p[30]]), TEST_UNTRUST_ZONE_ID as u16); // EgressZoneID
    assert_eq!(p[31], DISP_FORWARD_CANDIDATE); // Disposition
}

// #2467: session-close owner RG must also survive the i32 widen. The encoder
// accepts owner_rg_id as i32; this pins the 4-byte LE wire encoding.
#[test]
fn test_encode_session_close_high_owner_rg_v4() {
    let frame = EventFrame::encode_session_close(
        2,
        &test_key_v4(),
        40000, // owner_rg_id > i16::MAX
        FLAG_FABRIC_REDIRECT,
        TEST_TRUST_ZONE_ID as u16,
        TEST_UNTRUST_ZONE_ID as u16,
        false,
    );
    let p = &frame.data[FRAME_HEADER_SIZE..];
    // p[6..10] SrcIP, p[10..14] DstIP, p[14..18] OwnerRGID i32 LE.
    assert_eq!(i32::from_le_bytes([p[14], p[15], p[16], p[17]]), 40000);
    assert_eq!(p[18], FLAG_FABRIC_REDIRECT); // Flags
    // #3075: p[19:21] IngressZoneID u32 LE, p[21:23] EgressZoneID u32 LE.
    assert_eq!(u16::from_le_bytes([p[19], p[20]]), TEST_TRUST_ZONE_ID as u16); // IngressZoneID
    assert_eq!(u16::from_le_bytes([p[21], p[22]]), TEST_UNTRUST_ZONE_ID as u16); // EgressZoneID
}

#[test]
fn test_encode_drain_complete() {
    let frame = EventFrame::encode_drain_complete(999);
    assert_eq!(frame.data[4], MSG_DRAIN_COMPLETE);
    assert_eq!(frame.seq, 999);
    assert_eq!(frame.len, FRAME_HEADER_SIZE as u16);
}

#[test]
fn test_encode_full_resync() {
    let frame = EventFrame::encode_full_resync(500);
    assert_eq!(frame.data[4], MSG_FULL_RESYNC);
    assert_eq!(frame.seq, 500);
    assert_eq!(frame.len, FRAME_HEADER_SIZE as u16);
}

#[test]
fn test_close_flags() {
    let delta = SessionDelta {
            app_id: 0,
        provenance: crate::session::ExportProvenance::Incremental,
        kind: crate::session::SessionDeltaKind::Close,
        key: test_key_v4(),
        decision: test_decision(),
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_TRUST_ZONE_ID,
        egress_zone: TEST_UNTRUST_ZONE_ID,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 0,
        fabric_ingress: true,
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
        origin: crate::session::SessionOrigin::ForwardFlow,
        fabric_redirect_sync: true,
        created_ns: 0,
        last_seen_ns: 0,
        counters: crate::session::SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0,
        session_id: 0,
        bulk_resync: false,
        is_admission: false,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        pptp_call_ids: 0,
        purge_retirement: false,
        source_nat_static: None,
    };
    let flags = close_flags(&delta);
    assert_eq!(flags & FLAG_FABRIC_REDIRECT, FLAG_FABRIC_REDIRECT);
    assert_eq!(flags & FLAG_FABRIC_INGRESS, FLAG_FABRIC_INGRESS);
}

#[test]
fn test_disposition_encoding() {
    assert_eq!(
        encode_disposition(ForwardingDisposition::ForwardCandidate),
        0
    );
    assert_eq!(encode_disposition(ForwardingDisposition::LocalDelivery), 1);
    assert_eq!(encode_disposition(ForwardingDisposition::FabricRedirect), 2);
    assert_eq!(encode_disposition(ForwardingDisposition::PolicyDenied), 3);
    assert_eq!(encode_disposition(ForwardingDisposition::NoRoute), 4);
    assert_eq!(
        encode_disposition(ForwardingDisposition::MissingNeighbor),
        5
    );
    assert_eq!(encode_disposition(ForwardingDisposition::HAInactive), 6);
    assert_eq!(encode_disposition(ForwardingDisposition::DiscardRoute), 7);
    assert_eq!(
        encode_disposition(ForwardingDisposition::NextTableUnsupported),
        8
    );
}

// --- #7188: the tunnel discriminator on the binary HA delta frames -----------

/// A keyed-GRE forward key. Protocol 47 carries no L4 ports, so the ports are
/// zero and the discriminator is the ONLY field distinguishing this from
/// another tunnel between the same outer endpoints.
fn keyed_gre_key_7188(key: u32) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_GRE,
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        src_port: 0,
        dst_port: 0,
        discriminator: crate::session::TunnelDiscriminator::Keyed(key),
        routing_domain: 0,
    }
}

/// The open frame's trailing u64 (#7188), after the #5212 session id.
///
/// FAIL-ON-REVERT: drop the `key.discriminator.to_wire()` write and the trailing
/// slot reads 0 — the reserved "not carried" tag — so a fully capable helper is
/// indistinguishable from one that predates the field and the peer withholds
/// every keyed-GRE session it sends.
///
/// The pair is the point: two tunnels between one pair of outer endpoints
/// produce byte-identical frames up to this field, so a single-tunnel assertion
/// would pass with the value hardcoded to any constant.
#[test]
fn session_open_frames_carry_distinct_tunnel_discriminators_7188() {
    let zones = test_zone_map();
    let encode = |key: u32| {
        EventFrame::encode_session_open(
            1,
            &keyed_gre_key_7188(key),
            &test_decision(),
            &test_metadata(),
            &zones,
            false,
            0,
            0, // #9412: tcp_close_class
        )
    };
    let first = encode(100);
    let second = encode(200);

    let tail = |frame: &EventFrame| {
        let end = frame.len as usize - 51; // Exclude scope+counters, then PPTP pair, close class, table pair, ICMP/ingress, rule-ID len, handshake, provenance, and #17780 stated marker.
        u64::from_le_bytes(frame.data[end - 12..end - 4].try_into().unwrap())
    };
    assert_eq!(
        tail(&first),
        crate::session::TunnelDiscriminator::Keyed(100).to_wire(),
        "the open frame must carry the encoded discriminator at its pinned offset"
    );
    assert_ne!(
        tail(&first),
        tail(&second),
        "two RFC 2890 tunnels between the same outer endpoints must not encode to \
         the same identity — their 5-tuples are equal, so the standby would rebuild \
         one key for both and the second install would evict the first (#7188)"
    );
    // The discriminator precedes the routing domain and all following
    // close-class/install-table/ICMP/ingress/rule-ID/handshake/provenance
    // trailers; the common prefix stops 34 bytes before the #13965 pair trailer.
    let body = |frame: &EventFrame| frame.data[FRAME_HEADER_SIZE..frame.len as usize - 63].to_vec();
    assert_eq!(
        body(&first),
        body(&second),
        "fixture check: the two frames must be identical apart from the \
         discriminator, otherwise this test is not measuring the aliasing shape"
    );
}

/// #7239: the routing domain follows the #7188 discriminator and precedes the
/// close-class/install-table/ICMP/ingress/rule-ID/handshake/provenance trailers.
///
/// FAIL-ON-REVERT: drop either `key.routing_domain` write from
/// `event_stream/codec/session_sync.rs` and the matching cell reads the
/// discriminator's high half instead.
#[test]
fn session_open_frames_carry_the_routing_domain_7239() {
    let mut key = keyed_gre_key_7188(200);
    key.routing_domain = 100_007;
    let frame = EventFrame::encode_session_open(
        7,
        &key,
        &test_decision(),
        &test_metadata(),
        &FxHashMap::default(),
        false,
        0,
        0, // #9412: tcp_close_class
    );
    let end = frame.len as usize - 51; // Exclude scope+counters, then PPTP pair, close class, table pair, ICMP/ingress, rule-ID len, handshake, provenance, and #17780 stated marker.
    assert_eq!(
        u32::from_le_bytes(frame.data[end - 4..end].try_into().unwrap()),
        100_007,
        "the open frame must carry the key's routing domain as its trailing u32"
    );
}

/// The CLOSE frame needs it for the reason #7188 needed the discriminator here:
/// a close names the session to RETRACT, and two routing instances sharing a
/// 5-tuple are two sessions, so a close without the domain retracts the wrong
/// tenant's session or none.
#[test]
fn session_close_frames_carry_the_routing_domain_7239() {
    let mut key = keyed_gre_key_7188(200);
    key.routing_domain = 100_007;
    let frame = EventFrame::encode_session_close(7, &key, 1, 0, 300, 1000, false);
    let end = frame.len as usize - 15; // discount legacy marker, ingress identity, and #19045 session_id
    assert_eq!(
        u32::from_le_bytes(frame.data[end - 4..end].try_into().unwrap()),
        100_007,
        "the close frame must carry the routing domain, or it retracts a \
         session in the wrong routing instance"
    );
}

/// The CLOSE frame is a separate encoder. A close names the session to RETRACT,
/// and for protocol 47 the 5-tuple names two tunnels at once, so a close that
/// dropped the discriminator would retract the wrong tunnel.
#[test]
fn session_close_frames_carry_the_tunnel_discriminator_7188() {
    let frame =
        EventFrame::encode_session_close(7, &keyed_gre_key_7188(200), 1, 0, 300, 1000, false);
    let end = frame.len as usize - 15; // discount legacy marker, ingress identity, and #19045 session_id
    assert_eq!(
        u64::from_le_bytes(frame.data[end - 12..end - 4].try_into().unwrap()),
        crate::session::TunnelDiscriminator::Keyed(200).to_wire()
    );
    // The #3075 zone ids must still sit where they did — the discriminator is
    // appended BEHIND them, not spliced in.
    let p = &frame.data[FRAME_HEADER_SIZE..];
    assert_eq!(u16::from_le_bytes([p[19], p[20]]), 300);
    assert_eq!(u16::from_le_bytes([p[21], p[22]]), 1000);
}

/// A non-tunnel session states `None` EXPLICITLY rather than emitting the
/// reserved absent tag. That statement is what lets the receiver tell this
/// helper from one that predates the field.
#[test]
fn session_open_frames_state_none_explicitly_for_non_tunnel_protocols_7188() {
    let zones = test_zone_map();
    let frame = EventFrame::encode_session_open(
        1,
        &test_key_v4(),
        &test_decision(),
        &test_metadata(),
        &zones,
        false,
        0,
        0, // #9412: tcp_close_class
    );
    let end = frame.len as usize - 51; // Exclude scope+counters, then PPTP pair, close class, table pair, ICMP/ingress, rule-ID len, handshake, provenance, and #17780 stated marker.
    let tail = u64::from_le_bytes(frame.data[end - 12..end - 4].try_into().unwrap());
    assert_ne!(
        tail, 0,
        "0 is RESERVED for `not carried`; a TCP session must still STATE its `None` \
         class or every frame this helper emits looks like a legacy peer's"
    );
    assert_eq!(tail, crate::session::TunnelDiscriminator::None.to_wire());
}

/// The v6 open frame is the widest record this fixed 512-byte buffer carries.
/// Appending fields must not run it out of headroom — an overflow here is a
/// panic in the HA delta producer, not a wrong value.
#[test]
fn v6_session_open_frame_still_fits_the_buffer_7188() {
    let zones = test_zone_map();
    let frame = EventFrame::encode_session_open(
        1,
        &test_key_v6(),
        &test_decision(),
        &test_metadata(),
        &zones,
        false,
        0,
        0, // #9412: tcp_close_class
    );
    assert!(
        (frame.len as usize) <= frame.data.len(),
        "v6 open frame is {} bytes, buffer is {}",
        frame.len,
        frame.data.len()
    );
}

/// #9412/#12187 LOCKSTEP. Rust produces the shared UPDATE golden with nonzero
/// source-NAT provenance, and the Go decoder reads those exact bytes. The test
/// pins both close class and provenance so an absent-byte default cannot pass.
/// Regenerate only for an intentional wire-layout change with
/// `XPF_WRITE_GOLDEN_9412=1`.
#[test]
fn test_encode_session_update_matches_the_shared_golden_9412() {
    let zones = test_zone_map();
    // #9752/#11064: the golden fixture carries a real installing-table stamp
    // and a typed source-NAT identity, so downstream consumers exercise both.
    let mut decision = test_decision();
    decision.install_table_domain = 525_590;
    decision.install_table_check = 3_318_534_811;
    decision.nat.source_nat_icmp = Some((13, 0));
    let frame = EventFrame::encode_session_update_with_handshake_state(
        42,
        &test_key_v4(),
        &decision,
        &test_metadata(),
        &zones,
        false,
        0x5EED,
        2,
        3,
        Some(true),
        0,
        0,
        0,
    );
    assert_eq!(frame.data[4], MSG_SESSION_UPDATE);
    let bytes = &frame.data[..frame.len as usize];
    assert_eq!(
        bytes[bytes.len() - 51],
        2,
        "#9412: the close class precedes the session-sync trailers"
    );
    assert_eq!(
        u32::from_le_bytes(
            bytes[bytes.len() - 50..bytes.len() - 46]
                .try_into()
                .unwrap()
        ),
        525_590,
        "#9752: the golden tail carries the domain"
    );
    assert_eq!(
        u32::from_le_bytes(
            bytes[bytes.len() - 46..bytes.len() - 42]
                .try_into()
                .unwrap()
        ),
        3_318_534_811,
        "#9752: the golden tail carries the check"
    );
    assert_eq!(
        &bytes[bytes.len() - 42..bytes.len() - 39],
        &[1, 13, 0],
        "#11064: the golden tail carries a valid ICMP type/code pair"
    );
    assert_eq!(
        &bytes[bytes.len() - 39..bytes.len() - 33],
        &[0, 0, 0, 0, 0, 0],
        "#11070: the golden fixture carries a zero ingress identity"
    );
    assert_eq!(
        &bytes[bytes.len() - 33..bytes.len() - 29],
        &[0, 0, 3, 2],
        "#10888/#12187: the golden fixture carries an empty rule ID, handshake state 3, and static provenance"
    );
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pkg/dataplane/userspace/testdata/session_update_frame_9412.hex"
    );
    if std::env::var_os("XPF_WRITE_GOLDEN_9412").is_some() {
        std::fs::write(path, format!("{hex}\n")).expect("write golden");
    }
    let golden = std::fs::read_to_string(path).expect("read the shared golden");
    assert_eq!(
        hex,
        golden.trim(),
        "#9412: the UPDATE frame no longer matches the golden the Go decoder is pinned to"
    );
}

/// #9412: an OPEN frame carries the session's current close class too, so a
/// resync re-export restores a dropped Update.
#[test]
fn test_encode_session_open_carries_the_close_class_9412() {
    let zones = test_zone_map();
    let frame = EventFrame::encode_session_open(
        7,
        &test_key_v4(),
        &test_decision(),
        &test_metadata(),
        &zones,
        false,
        0,
        1,
    );
    assert_eq!(frame.data[4], MSG_SESSION_OPEN);
    assert_eq!(frame.data[frame.len as usize - 51], 1); // Close class precedes the session-sync trailer.
}

#[test]
fn session_update_carries_tcp_handshake_state_10888() {
    let zones = test_zone_map();
    let frame = EventFrame::encode_session_update_with_handshake_state(
        8,
        &test_key_v4(),
        &test_decision(),
        &test_metadata(),
        &zones,
        false,
        0,
        0,
        3,
        None,
        0,
        0,
        0,
    );
    let bytes = &frame.data[..frame.len as usize];
    assert_eq!(bytes[4], MSG_SESSION_UPDATE);
    assert_eq!(
        &bytes[bytes.len() - 33..bytes.len() - 29],
        &[0, 0, 3, 0],
        "#10888 handshake state precedes #12187's unknown provenance byte"
    );
    assert_eq!(
        &bytes[bytes.len() - 29..bytes.len() - 21],
        &[0, 0, 0, 0, 0, 0, 0, 0],
        "#13965: a non-PPTP frame carries the absent pair"
    );
}

#[test]
fn session_open_and_update_carry_source_nat_provenance_12187() {
    let zones = test_zone_map();
    for (source_nat_static, expected) in [(None, 0), (Some(false), 1), (Some(true), 2)] {
        let open = EventFrame::encode_session_open_with_handshake_state(
            9,
            &test_key_v4(),
            &test_decision(),
            &test_metadata(),
            &zones,
            false,
            0,
            0,
            3,
            source_nat_static,
            0,
            0,
            0,
        );
        let update = EventFrame::encode_session_update_with_handshake_state(
            10,
            &test_key_v4(),
            &test_decision(),
            &test_metadata(),
            &zones,
            false,
            0,
            0,
            3,
            source_nat_static,
            0,
            0,
            0,
        );
        for frame in [&open, &update] {
            let bytes = &frame.data[..frame.len as usize];
            assert_eq!(bytes[bytes.len() - 31], 3);
            assert_eq!(bytes[bytes.len() - 30], expected);
        }
    }
}

/// #9752: open AND update frames carry the installing-table identity as the
/// trailing pair (domain u32 LE + check u32 LE) after the close class, so a
/// resync re-export restores the stamp and an update never downgrades it.
#[test]
fn session_frames_carry_the_install_table_identity_9752() {
    let zones = test_zone_map();
    let mut decision = test_decision();
    decision.install_table_domain = 525_590;
    decision.install_table_check = 3_318_534_811;
    for (i, frame) in [
        EventFrame::encode_session_open(
            7,
            &test_key_v4(),
            &decision,
            &test_metadata(),
            &zones,
            false,
            0,
            0,
        ),
        EventFrame::encode_session_update(
            8,
            &test_key_v4(),
            &decision,
            &test_metadata(),
            &zones,
            false,
            0,
            0,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let end = frame.len as usize;
        // Install-table bytes precede ICMP, ingress, rule-ID length, handshake
        // state, and provenance.
        assert_eq!(
            u32::from_le_bytes(frame.data[end - 50..end - 46].try_into().unwrap()),
            525_590,
            "frame {i}: domain must trail the close class"
        );
        assert_eq!(
            u32::from_le_bytes(frame.data[end - 46..end - 42].try_into().unwrap()),
            3_318_534_811,
            "frame {i}: check precedes the ICMP and ingress identity tails"
        );
    }
    // Zero-stamped decisions encode (0,0): an old Go decoder length-skipping
    // the tail reads the same default-table identity.
    let frame = EventFrame::encode_session_open(
        9,
        &test_key_v4(),
        &test_decision(),
        &test_metadata(),
        &zones,
        false,
        0,
        0,
    );
    let end = frame.len as usize;
    assert_eq!(
        u64::from_le_bytes(frame.data[end - 42..end - 34].try_into().unwrap()),
        0
    );
}

/// #9752: the purge-retirement marker keeps its legacy offset, immediately
/// before the additive #11070 ingress identity.
#[test]
fn session_close_frame_carries_the_purge_retirement_marker_9752() {
    for (retire, want) in [(true, 1u8), (false, 0u8)] {
        let frame = EventFrame::encode_session_close(7, &test_key_v4(), 1, 0, 300, 1000, retire);
        let payload = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
        assert_eq!(payload[payload.len() - 15], want);
    }
}

/// IPv6 preserves the same close trailer order: legacy purge marker followed
/// by the ingress identity and #19045 session_id.
#[test]
fn session_close_frame_carries_the_purge_retirement_marker_v6_10068() {
    for (retire, want) in [(true, 1u8), (false, 0u8)] {
        let frame = EventFrame::encode_session_close(7, &test_key_v6(), 1, 0, 300, 1000, retire);
        let payload = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
        assert_eq!(payload[0], 6, "a v6 close must carry wire AF 6");
        assert_eq!(payload.len(), 74);
        assert_eq!(payload[payload.len() - 15], want);
    }
}

// #18927: a forward row carrying the producer alias marker sets
// FLAG_FORWARD_WIRE_ALIAS on the open frame so an authoritative
// re-export preserves its origin.
#[test]
fn test_encode_session_open_carries_forward_wire_alias_flag() {
    let zones = test_zone_map();
    let mut md = test_metadata();
    md.forward_wire_alias_origin = true;
    let decision = test_decision();
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: 6,
        src_ip: "10.0.61.102".parse().unwrap(),
        dst_ip: "172.16.80.202".parse().unwrap(),
        src_port: 5001,
        dst_port: 5211,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let frame = EventFrame::encode_session_open(1, &key, &decision, &md, &zones, false, 0, 0);
    let payload = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
    assert_eq!(
        payload[26] & FLAG_FORWARD_WIRE_ALIAS,
        FLAG_FORWARD_WIRE_ALIAS,
        "marked forward row must set flags bit 1<<6"
    );
    md.forward_wire_alias_origin = false;
    let frame = EventFrame::encode_session_open(1, &key, &decision, &md, &zones, false, 0, 0);
    let payload = &frame.data[FRAME_HEADER_SIZE..frame.len as usize];
    assert_eq!(
        payload[26] & FLAG_FORWARD_WIRE_ALIAS,
        0,
        "unmarked forward row must leave flags bit 1<<6 clear"
    );
}
