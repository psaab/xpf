//! #8274 step 3: the worker-side WireGuard decap stage, driven end to end on a
//! REAL authenticated record.
//!
//! The defect these cells exist for is not subtle and not narrow: an
//! authenticated peer's inner plaintext was written straight to the `wgN` TUN
//! for the kernel to route, with no zone lookup, no session, no policy and no
//! counter between `try_decap` and the write. A peer's `allowed-ips` is a
//! cryptographic check on the inner SOURCE address — no destination, no zone
//! pair, no application, no direction — so it is not a security policy and it
//! was the only thing in the path.
//!
//! WHAT THE LOAD-BEARING ASSERTION IS, and why it is the zone rather than the
//! absence of a TUN write. A cell asserting "the plaintext no longer reaches
//! the TUN" would pass for a stage that dropped the packet on the floor, and it
//! would pass for one that adjudicated the inner packet under the UNDERLAY's
//! zone — which is the #7167 invariant-2 failure and would silently give inner
//! traffic the WAN's policy. So the assertion is that the decapsulated meta
//! carries the TUNNEL's logical ifindex and the zone that ifindex maps to.

use super::super::test_fixtures::wg_outer_mtu_snapshot;
use super::super::tests_support::{
    txn_ha_state, txn_run_descriptor_checked, txn_run_descriptor_inner,
    txn_run_descriptor_with_event_stream,
};
use super::super::*;
use super::tests::established_pair;
use super::{WgEngine, WgWorkerScratch};
use crate::afxdp::coordinator::{
    build_wg_tun_origin_entries, parse_wg_tun_origin_flow, publish_wg_tun_origin_entries,
    sweep_wg_tun_origin_idle, wg_tun_origin_packet_initiates,
};
use crate::test_zone_ids::TEST_SFMIX_ZONE_ID;

const TUNNEL_LOGICAL_IFINDEX: i32 = 400;
const WG_PORT: u16 = 51820;
/// The fixture's tunnel source — the outer DESTINATION of an inbound record.
const XPF_OUTER: [u8; 4] = [172, 16, 80, 8];
/// The fixture's configured peer endpoint — the outer SOURCE.
const PEER_OUTER: [u8; 4] = [203, 0, 113, 7];
const PEER_SPORT: u16 = 51820;

/// An inner IPv4 packet (UDP) from `src` to `dst`, the plaintext the peer sends.
fn inner_v4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0u8; 20 + 8];
    p[0] = 0x45;
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = PROTO_UDP;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..22].copy_from_slice(&1111u16.to_be_bytes());
    p[22..24].copy_from_slice(&2222u16.to_be_bytes());
    p[24..26].copy_from_slice(&8u16.to_be_bytes());
    p
}

/// Wrap `record` in Ethernet + IPv4 + UDP, as it arrives on the underlay.
fn outer_frame(record: &[u8], dst_port: u16) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 20 + 8 + record.len()];
    // #10314: the poll-loop path validates the Ethernet destination against
    // the underlay's configured MAC before it reaches tunnel decap. Keep this
    // hermetic frame shaped like a real frame; an all-zero unicast destination
    // is PACKET_OTHERHOST and would be recycled before #8274 runs.
    f[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    let ip_total = (20 + 8 + record.len()) as u16;
    f[16..18].copy_from_slice(&ip_total.to_be_bytes());
    f[22] = 64;
    f[23] = PROTO_UDP;
    f[26..30].copy_from_slice(&PEER_OUTER);
    f[30..34].copy_from_slice(&XPF_OUTER);
    f[34..36].copy_from_slice(&PEER_SPORT.to_be_bytes());
    f[36..38].copy_from_slice(&dst_port.to_be_bytes());
    let udp_len = (8 + record.len()) as u16;
    f[38..40].copy_from_slice(&udp_len.to_be_bytes());
    f[42..].copy_from_slice(record);
    f
}

fn outer_meta(frame_len: usize) -> UserspaceDpMeta {
    UserspaceDpMeta {
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: frame_len as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        // #7167 invariant 5: the stage MUST inherit these from the RX meta.
        // Distinctive values so a cell can prove they were carried rather than
        // defaulted.
        config_generation: 0x5150_4646,
        fib_generation: 0x0BAD_F00D,
        rx_queue_index: 3,
        ingress_ifindex: 12,
        ..UserspaceDpMeta::default()
    }
}

/// Wrap `record` in Ethernet + IPv6 + UDP on the underlay.
fn outer_frame_v6(
    record: &[u8],
    dst_port: u16,
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 40 + 8 + record.len()];
    f[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    f[14] = 0x60;
    f[18..20].copy_from_slice(&((8 + record.len()) as u16).to_be_bytes());
    f[20] = PROTO_UDP;
    f[21] = 64;
    f[22..38].copy_from_slice(&src.octets());
    f[38..54].copy_from_slice(&dst.octets());
    f[54..56].copy_from_slice(&PEER_SPORT.to_be_bytes());
    f[56..58].copy_from_slice(&dst_port.to_be_bytes());
    f[58..60].copy_from_slice(&((8 + record.len()) as u16).to_be_bytes());
    f[62..].copy_from_slice(record);
    f
}

fn outer_meta_v6(frame_len: usize) -> UserspaceDpMeta {
    UserspaceDpMeta {
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: 62,
        pkt_len: frame_len as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        config_generation: 0x5150_4646,
        fib_generation: 0x0BAD_F00D,
        rx_queue_index: 3,
        ingress_ifindex: 12,
        ..UserspaceDpMeta::default()
    }
}

/// Build the fixture forwarding state with `resp` installed as the live engine
/// for the WireGuard tunnel endpoint, and return it with that endpoint's id.
fn forwarding_with_engine(resp: WgEngine) -> (ForwardingState, u16) {
    let mut forwarding = build_forwarding_state(&wg_outer_mtu_snapshot());
    let id = *forwarding
        .wg_engines
        .keys()
        .next()
        .expect("the fixture configures a WireGuard tunnel");
    // Replace the fixture's engine (whose keys nothing holds) with one that has
    // a live session, so the decap below is a REAL AEAD open and not a stub.
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    (forwarding, id)
}

#[test]
fn mapped_ipv6_wg_underlay_candidate_stays_outside_inner_ingress_gate_10686() {
    let mut snapshot = wg_outer_mtu_snapshot();
    // #14957: this cell's listener is the dual-stack WILDCARD (unspecified
    // source): its native-v6 destination 2001:db8::1 is owned in the
    // arrival zone, which is exactly the zone binding for a wildcard
    // listener. A SPECIFIC v4-bound listener claiming a native-v6 dst is
    // rejected by cross_family_native_v6_binds_wildcard_not_specific_v4_14957,
    // and a mapped destination by cross_family_mapped_v6_wg_decap_rejected_14957.
    snapshot.tunnel_endpoints[0].source = String::new();
    snapshot.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "2001:db8::1/64".to_string(), scope: 0, ..Default::default() });
    let forwarding = build_forwarding_state(&snapshot);
    let local_v4: std::net::Ipv4Addr = "172.16.80.8".parse().unwrap();
    let local_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    assert_eq!(
        forwarding.wg_local_address_zone_v4.get(&local_v4),
        Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID)
    );
    assert_eq!(
        forwarding.wg_local_address_zone_v6.get(&local_v6),
        Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID)
    );
    assert_eq!(
        forwarding.ifindex_to_zone_id.get(&12),
        Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID)
    );
    assert_eq!(
        forwarding
            .ifindex_to_routing_instance
            .get(&12)
            .map(String::as_str),
        Some("")
    );
    assert!(forwarding.owns_configured_ip(std::net::IpAddr::V6(local_v6)));
    assert_eq!(
        forwarding
            .tunnel_endpoints
            .get(&1)
            .expect("WG endpoint")
            .source,
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        "#14957: fixture listener is the unspecified dual-stack wildcard"
    );
    let _ = local_v4;
    assert_eq!(
        forwarding.wg_local_address_zone_v4.get(&local_v4),
        Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID)
    );
    assert!(
        forwarding.has_wg_tunnels,
        "fixture must configure WireGuard"
    );
    let mut frame = vec![0u8; 14 + 40 + 8];
    frame[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    frame[14] = 0x60;
    frame[18..20].copy_from_slice(&8u16.to_be_bytes());
    frame[20] = PROTO_UDP;
    frame[21] = 64;
    frame[22..38].copy_from_slice(
        &"::ffff:203.0.113.7"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    frame[38..54].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    frame[54..56].copy_from_slice(&PEER_SPORT.to_be_bytes());
    frame[56..58].copy_from_slice(&WG_PORT.to_be_bytes());
    frame[58..60].copy_from_slice(&8u16.to_be_bytes());
    let meta = UserspaceDpMeta {
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: 62,
        pkt_len: 48,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        ingress_ifindex: 12,
        ingress_vlan_id: 80,
        ..UserspaceDpMeta::default()
    };
    // #14957: the underlay candidate's destination is the NATIVE v6
    // address 2001:db8::1 (not a mapped form); the mapped form appears
    // only as the peer SOURCE below. A mapped DESTINATION is rejected
    // outright by cross_family_mapped_v6_wg_decap_rejected_14957.
    assert!(
        super::decap::is_wg_underlay_frame(&frame, meta, &forwarding),
        "the local WG listen-port datagram is underlay transport, not the \
         inner IPv6 packet to which the mapped-address ingress policy applies"
    );
    let mut wrong_vr_snapshot = snapshot.clone();
    wrong_vr_snapshot.tunnel_endpoints[0].transport_table = "blue.inet.0".to_string();
    wrong_vr_snapshot.interfaces[0].routing_instance = "red".to_string();
    wrong_vr_snapshot.interfaces[0].routing_domain = 8;
    let wrong_vr_forwarding = build_forwarding_state(&wrong_vr_snapshot);
    let mut wrong_vr_meta = meta;
    wrong_vr_meta.ingress_ifindex = 12;
    assert!(
        !super::decap::is_wg_underlay_frame(&frame, wrong_vr_meta, &wrong_vr_forwarding),
        "a local address and WG listen port from the wrong transport VR must not bypass inner ingress classification"
    );
    frame[38..54].copy_from_slice(
        &"2001:db8::2"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    assert!(
        !super::decap::is_wg_underlay_frame(&frame, meta, &forwarding),
        "transit traffic to a non-local destination is not WG underlay, even \
         when it shares a configured listen port"
    );
    frame[38..54].copy_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    frame[56..58].copy_from_slice(&12345u16.to_be_bytes());
    assert!(
        !super::decap::is_wg_underlay_frame(&frame, meta, &forwarding),
        "ordinary UDP must not be classified as WireGuard underlay"
    );
}

/// Sum the WG engine's non-success decap counters. A candidate declined by
/// the listener/zone gates leaves them untouched; an outcome counted by
/// `try_decap` increments one. Successful decaps are not represented here, so
/// callers that expect success must assert the returned packet or its worker
/// session rather than a counter change.
fn decap_outcomes_observed(engine: &WgEngine) -> u64 {
    let c = engine.counters();
    [
        &c.decap_keepalives,
        &c.decap_drops_malformed_header,
        &c.decap_drops_unknown_session,
        &c.decap_drops_counter_ceiling,
        &c.decap_drops_crypto,
        &c.decap_drops_replay,
        &c.decap_drops_allowed_ips,
        &c.decap_drops_malformed_inner,
        &c.decap_drops_buffer,
        &c.decap_drops_expired,
    ]
    .iter()
    .map(|a| a.load(std::sync::atomic::Ordering::Relaxed))
    .sum()
}

/// The whole point of #8274: an authenticated transport-data record is
/// decapsulated in the WORKER and its inner packet is presented for
/// adjudication under the TUNNEL's zone.
#[test]
fn worker_decap_presents_inner_under_the_tunnel_zone_8274() {
    let inner_src = [10, 123, 0, 5];
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let (forwarding, id) = forwarding_with_engine(resp);

    let inner = inner_v4(inner_src, [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&resp_pub, &inner, &mut wire)
        .expect("initiator encap");
    let frame = outer_frame(&wire[..enc.len], WG_PORT);
    let meta = outer_meta(frame.len());

    let scratch = WgWorkerScratch::new(4096);
    let decapped = super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch)
        .expect("an authenticated transport-data record must be decapsulated by the worker");

    // THE assertion. Adjudicating the inner packet under the UNDERLAY's zone
    // would be the #7167 invariant-2 failure: inner traffic would get the WAN's
    // policy, which is a different and equally wrong answer from the old
    // no-policy-at-all behaviour.
    assert_ne!(
        decapped.meta.meta_flags & crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG,
        0,
        "#12864: WG transport decap must mark inner meta tunnel-decap so reject replies are suppressed"
    );
    assert_eq!(
        decapped.meta.ingress_ifindex as i32, TUNNEL_LOGICAL_IFINDEX,
        "the decapsulated inner packet must present the TUNNEL's logical \
         ifindex, not the underlay's — the ingress zone is derived from it, so \
         a physical ifindex here adjudicates inner traffic under the WAN's zone \
         (#7167 invariant 2 / #8274)"
    );
    assert_eq!(
        decapped.meta.ingress_zone, TEST_SFMIX_ZONE_ID,
        "the inner packet must be adjudicated under the tunnel interface's own \
         zone. This is what the old path never did at all: it wrote the \
         plaintext to the wgN TUN and let the kernel forward it with no zone \
         policy (#8274)"
    );
    // #7167 invariant 5: fabricating these would compile, adjudicate, and look
    // current. They must be the RX meta's.
    assert_eq!(
        decapped.meta.config_generation, 0x5150_4646,
        "the inner meta must INHERIT config_generation from the triggering RX \
         meta — a fabricated generation always looks current and silently \
         defeats attachment fencing (#7167 invariant 5)"
    );
    assert_eq!(decapped.meta.fib_generation, 0x0BAD_F00D, "fib_generation");
    // The plaintext survived intact behind the synthesized Ethernet header.
    assert_eq!(
        &decapped.frame[14..],
        &inner[..],
        "the decapsulated inner packet must be the plaintext the peer sent"
    );
    assert_eq!(
        decapped.peer_pubkey, init_pub,
        "the record must be attributed to the peer whose keys opened it"
    );

    // The roam report: the endpoint the worker observed is queued for the
    // control thread, which no longer sees these records on its socket.
    let engine = forwarding.wg_engines.get(&id).unwrap();
    assert_eq!(
        engine.take_worker_observed_endpoint(&init_pub),
        Some(std::net::SocketAddr::from((PEER_OUTER, PEER_SPORT))),
        "the worker must report the endpoint it observed on an authenticated \
         record — moving type-4 decap off the control thread's socket takes its \
         dominant endpoint-learning signal away (#8274)"
    );
    // Drained, not merely readable: a second take must be empty, or the control
    // thread would re-adopt the same roam on every pass.
    assert_eq!(engine.take_worker_observed_endpoint(&init_pub), None);
}
/// #11568: the same authenticated, roaming transport record is declined when
/// outer ingress belongs to another VR, and the untouched record decaps on
/// the endpoint's configured transport VR. The changed peer source address is
/// intentional: endpoint roaming is allowed WITHIN the transport domain.
#[test]
fn worker_decap_refuses_wrong_transport_vr_but_keeps_roaming_within_transport_vr_11568() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) = established_pair(allowed.clone(), allowed);

    let mut snapshot = wg_outer_mtu_snapshot();
    snapshot.tunnel_endpoints[0].transport_table = "blue.inet.0".to_string();
    snapshot.interfaces[0].routing_instance = "blue".to_string();
    snapshot.interfaces[0].routing_domain = 7;
    snapshot.routes[0].table = "blue.inet.0".to_string();
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "red0.0".to_string(),
        zone: "wan".to_string(),
        ifindex: 24,
        routing_instance: "red".to_string(),
        routing_domain: 8,
        ..Default::default()
    });
    let mut forwarding = build_forwarding_state(&snapshot);
    let id = *forwarding
        .wg_engines
        .keys()
        .next()
        .expect("the fixture configures a WireGuard tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    assert_eq!(
        forwarding
            .ifindex_to_routing_instance
            .get(&12)
            .map(String::as_str),
        Some("blue"),
        "fixture transport egress belongs to the endpoint's blue VR"
    );
    assert_eq!(
        forwarding
            .ifindex_to_routing_instance
            .get(&24)
            .map(String::as_str),
        Some("red"),
        "fixture alternate ingress belongs to a different red VR"
    );

    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&resp_pub, &inner, &mut wire)
        .expect("initiator encap");
    let frame = outer_frame_from(&wire[..enc.len], WG_PORT, ROAMED_OUTER, ROAMED_SPORT);
    let mut wrong_vr_meta = outer_meta(frame.len());
    wrong_vr_meta.ingress_ifindex = 24;
    let scratch = WgWorkerScratch::new(4096);
    assert!(
        super::decap::try_wg_decap_from_frame(&frame, wrong_vr_meta, &forwarding, &scratch)
            .is_none(),
        "an authenticated record arriving under the wrong VR must not decap"
    );

    // The wrong-VR attempt must be declined before AEAD/replay state changes:
    // retry the exact same authenticated datagram on the correct transport VR.
    let mut transport_vr_meta = outer_meta(frame.len());
    transport_vr_meta.ingress_ifindex = 12;
    let engine = std::sync::Arc::clone(&forwarding.wg_engines[&id]);
    let decapped =
        super::decap::try_wg_decap_from_frame(&frame, transport_vr_meta, &forwarding, &scratch)
            .expect("the same authenticated record must decap on its transport VR");
    assert_eq!(&decapped.frame[14..], &inner[..]);
    assert_eq!(
        engine.take_worker_observed_endpoint(&init_pub),
        Some(std::net::SocketAddr::from((ROAMED_OUTER, ROAMED_SPORT))),
        "a peer may still roam to a new endpoint within its transport VR"
    );
}

/// A HANDSHAKE record on the same 5-tuple is not the worker's.
///
/// The control thread owns the handshake state machine and the #1865
/// unknown-type accounting. This is the direction that would break the tunnel
/// if it were wrong, and it varies ONLY the first payload byte — a fixture that
/// varied the 5-tuple would pass on the port match and prove nothing.
#[test]
fn worker_decap_declines_a_handshake_record_8274() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let (forwarding, id) = forwarding_with_engine(resp);
    let engine = std::sync::Arc::clone(&forwarding.wg_engines[&id]);

    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&resp_pub, &inner, &mut wire).unwrap();
    let mut record = wire[..enc.len].to_vec();
    // The ONLY difference from the admitted case above.
    record[0] = super::WG_TYPE_INITIATION;

    let frame = outer_frame(&record, WG_PORT);
    let scratch = WgWorkerScratch::new(4096);
    let before = decap_outcomes_observed(&engine);
    assert!(
        super::decap::try_wg_decap_from_frame(
            &frame,
            outer_meta(frame.len()),
            &forwarding,
            &scratch
        )
        .is_none(),
        "a handshake record must be left for the control thread; claiming it \
         here hands the handshake state machine to a stage that does not \
         implement it (#8274)"
    );
    assert_eq!(
        decap_outcomes_observed(&engine),
        before,
        "the stage must decline a non-type-4 record on its OWN gate, without \
         calling try_decap. try_decap also refuses this record (its header \
         parse fails), so `is_none()` alone stays true with the gate deleted — \
         only counter-freedom distinguishes declining from claiming-and-failing. \
         A stage that forwards handshakes into try_decap turns every peer's \
         handshake into a spurious decap drop and races the control thread for \
         the session map (#8274)"
    );
}

/// A datagram on a port no WireGuard tunnel listens on is not the worker's,
/// however well-formed the payload looks.
#[test]
fn worker_decap_declines_a_foreign_port_8274() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let (forwarding, _id) = forwarding_with_engine(resp);

    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&resp_pub, &inner, &mut wire).unwrap();
    let frame = outer_frame(&wire[..enc.len], WG_PORT + 1);
    let scratch = WgWorkerScratch::new(4096);
    assert!(
        super::decap::try_wg_decap_from_frame(
            &frame,
            outer_meta(frame.len()),
            &forwarding,
            &scratch
        )
        .is_none(),
        "a datagram on a port no tunnel listens on must take the ordinary \
         policy path, not a decap stage (#8274)"
    );
}

/// An `allowed-ips` mismatch is refused by the ENGINE, before any of this
/// stage's output exists — so no inner packet is presented for adjudication and
/// nothing counts as if it had reached the policy evaluator.
#[test]
fn worker_decap_refuses_an_allowed_ips_mismatch_8274() {
    // The responder permits 10.123.0.0/24; the initiator sends from outside it.
    let permitted: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) = established_pair(permitted.clone(), permitted.clone());
    let (forwarding, _id) = forwarding_with_engine(resp);

    let inner = inner_v4([192, 0, 2, 77], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&resp_pub, &inner, &mut wire).unwrap();
    let frame = outer_frame(&wire[..enc.len], WG_PORT);
    let scratch = WgWorkerScratch::new(4096);
    assert!(
        super::decap::try_wg_decap_from_frame(
            &frame,
            outer_meta(frame.len()),
            &forwarding,
            &scratch
        )
        .is_none(),
        "a record whose inner source is outside the peer's allowed-ips must be \
         refused before it becomes a packet — `allowed-ips` is the ONE check \
         the old path did have, and this stage must not lose it (#8274)"
    );
}

// ---------------------------------------------------------------------------
// #8274 WIRING binding.
//
// The four cells above call `try_wg_decap_from_frame` directly. Every one of
// them stays GREEN when the stage is deleted from the poll loop — verified by
// mutation: replacing the `if wg_frame.is_some()` adoption in
// `poll_descriptor/mod.rs` with `if false` reds nothing above. That is the
// exact failure this board has paid for twice (a packet-path change that is
// never called, every cell green, the box unchanged), so the wiring gets its
// own cells, driven through the REAL `poll_binding_process_descriptor` body.
//
// The pair below is one packet and one difference. Same authenticated record,
// same fixture, same underlay ingress; the ONLY thing that changes is whether
// a policy permits the INNER flow. Permit installs a session stamped with the
// TUNNEL's ingress identity; deny installs nothing. Before #8274 neither
// outcome was reachable, because the inner plaintext never met a policy at
// all — it went to the `wgN` TUN and the kernel routed it. That the two
// outcomes now DIFFER on the policy is the whole security-posture change, and
// it is stated in the direction the change actually runs: traffic that flows
// today can start being DENIED.

/// Build the WG fixture with an optional `sfmix -> wan` permit for the inner
/// flow, explicit zone host-inbound services, and an engine holding a live session.
fn wiring_fixture(permit_inner: bool) -> (ForwardingState, WgEngine, [u8; 32]) {
    wiring_fixture_with_host_services(permit_inner, &["any-service"])
}

fn wiring_fixture_with_host_services(
    permit_inner: bool,
    host_services: &[&str],
) -> (ForwardingState, WgEngine, [u8; 32]) {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snap = wg_outer_mtu_snapshot();
    let wan = snap
        .zones
        .iter_mut()
        .find(|zone| zone.name == "wan")
        .expect("fixture WAN zone");
    wan.host_inbound_configured = true;
    wan.host_inbound_system_services = host_services.iter().map(|s| (*s).to_string()).collect();
    if permit_inner {
        snap.policies = vec![crate::PolicyRuleSnapshot {
            name: "permit-inner".to_string(),
            from_zone: "sfmix".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "permit".to_string(),
            ..Default::default()
        }];
    } else {
        snap.policies = Vec::new();
    }
    let mut forwarding = build_forwarding_state(&snap);
    let id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    (forwarding, init, rpub)
}

fn add_lan_ingress(snapshot: &mut crate::ConfigSnapshot) {
    snapshot.zones.push(crate::ZoneSnapshot {
        name: "lan".to_string(),
        id: crate::test_zone_ids::TEST_LAN_ZONE_ID,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["any-service".to_string()],
        ..Default::default()
    });
    snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "reth1.0".to_string(),
        zone: "lan".to_string(),
        linux_name: "reth1.0".to_string(),
        ifindex: 24,
        hardware_addr: "02:bf:72:01:00:01".to_string(),
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "192.0.2.1/24".to_string(),
            scope: 0,
        ..Default::default()
    }],
        ..Default::default()
    });
}

/// One authenticated type-4 record on the wire, as it arrives on the underlay.
fn wiring_record(init: &WgEngine, rpub: &[u8; 32]) -> Vec<u8> {
    let inner = inner_v4([10, 123, 0, 5], [203, 0, 113, 50]);
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(rpub, &inner, &mut wire).unwrap();
    outer_frame(&wire[..enc.len], WG_PORT)
}

fn wiring_meta(frame_len: usize) -> UserspaceDpMeta {
    let mut m = outer_meta(frame_len);
    // The record arrives on the WAN unit reth0.80 (ifindex 12) — the UNDERLAY.
    m.ingress_ifindex = 12;
    m.ingress_vlan_id = 80;
    // The direct-call cells above use DISTINCTIVE generations to prove the
    // stage inherits rather than fabricates them. Here the packet must clear
    // `classify_metadata`'s generation fence to reach the stage at all, so it
    // carries the harness's validated pair (`txn_meta_v4`: 7 / 9). Leaving the
    // distinctive values here drops the frame as STALE before any stage runs —
    // which presents as "the stage never fired", i.e. exactly the failure this
    // cell is built to detect, from an unrelated cause.
    m.config_generation = 7;
    m.fib_generation = 9;
    // `try_parse_metadata` reads the descriptor's meta out of the UMEM and
    // refuses it on magic/version — a default-constructed meta parses as
    // NOTHING and the descriptor is dropped before any stage. The direct-call
    // cells never go through that reader, which is why they do not need these.
    m.magic = USERSPACE_META_MAGIC;
    m.version = USERSPACE_META_VERSION;
    m.length = std::mem::size_of::<UserspaceDpMeta>() as u16;
    m
}

/// WIRING, permit arm. The poll loop must actually CALL the decap stage, and
/// the session it installs must carry the TUNNEL's ingress identity.
///
/// A session keyed on the inner flow and stamped `ingress_ifindex 400` cannot
/// exist unless the stage ran inside `poll_binding_process_descriptor`: nothing
/// else in the loop can turn an outer UDP datagram addressed to the firewall
/// into an inner-flow session on a tunnel ifindex.
#[test]
fn poll_loop_adjudicates_wg_inner_plaintext_under_the_tunnel_zone_8274() {
    let (forwarding, init, rpub) = wiring_fixture_with_host_services(true, &[]);
    let frame = wiring_record(&init, &rpub);
    let meta = wiring_meta(frame.len());
    let zone_id = forwarding.ifindex_to_zone_id[&12];
    assert!(
        !crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
            &forwarding,
            12,
            zone_id,
            PROTO_UDP,
            WG_PORT,
            false,
            0,
            std::net::IpAddr::V4(XPF_OUTER.into()),
        ),
        "the empty WAN host-inbound set must deny the listener port as an ordinary service"
    );

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    let (batch, _dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "the configured WG listener must not be denied as an ordinary host-inbound service"
    );
    let mut tunnel_zones: Vec<u32> = Vec::new();
    let mut total = 0usize;
    sessions.iter_with_origin(|_k, _d, m, _o| {
        total += 1;
        if m.ingress_ifindex == TUNNEL_LOGICAL_IFINDEX as u32 {
            tunnel_zones.push(m.ingress_zone);
        }
    });
    assert!(
        !tunnel_zones.is_empty(),
        "the poll loop must call the WireGuard decap stage: no session carries \
         the tunnel's ingress ifindex {TUNNEL_LOGICAL_IFINDEX}, so the inner \
         plaintext never reached policy. This is the assertion that dies when \
         the stage is built but not WIRED — every direct-call cell in this file \
         stays green in that state. Installed sessions: {total}"
    );
    for z in &tunnel_zones {
        assert_eq!(
            *z, TEST_SFMIX_ZONE_ID,
            "the inner flow must be adjudicated in the TUNNEL's zone; the \
             underlay's zone here would give inner traffic the WAN's policy \
             (#7167 invariant 2)"
        );
    }
}

/// WIRING, deny arm — and the security DIRECTION of #8274 stated as a test.
///
/// The same record, the same fixture, the policy removed. Before this change
/// the inner packet was written to the `wgN` TUN and the kernel forwarded it
/// with no policy consulted, so this packet was DELIVERED. After it, the flow
/// has no permitting policy and installs nothing. An operator upgrading into
/// this sees exactly that on the first packet: WireGuard inner traffic that
/// flowed yesterday is denied until a policy admits it.
#[test]
fn poll_loop_denies_wg_inner_plaintext_with_no_permitting_policy_8274() {
    let (forwarding, init, rpub) = wiring_fixture_with_host_services(false, &[]);
    let frame = wiring_record(&init, &rpub);
    let meta = wiring_meta(frame.len());

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    // NON-VACUITY CONTROL. "No tunnel session" is also what a packet that never
    // reached the stage produces, and this cell was observed GREEN in exactly
    // that state while its permit sibling was red — the descriptor was being
    // dropped on the metadata magic before any stage ran. So the cell asserts
    // the packet got FAR ENOUGH to be denied: the deny must come from policy,
    // not from the frame never arriving.
    assert!(
        dbg.policy_deny >= 1,
        "the inner flow must reach POLICY and be denied there. Zero policy \
         denies means the packet never got that far, and the \
         no-tunnel-session assertion below would hold for free"
    );

    let mut tunnel_sessions = 0usize;
    sessions.iter_with_origin(|_k, _d, m, _o| {
        if m.ingress_ifindex == TUNNEL_LOGICAL_IFINDEX as u32 {
            tunnel_sessions += 1;
        }
    });
    assert_eq!(
        tunnel_sessions, 0,
        "with no policy admitting sfmix -> wan the inner flow must install NO \
         session. A session here means the decap stage is presenting plaintext \
         that policy never adjudicated — the pre-#8274 posture wearing the new \
         code path's shape"
    );
}

/// Build a live WireGuard fixture with an input filter on its physical
/// underlay. The same authenticated type-4 record exercises the actual poll
/// loop for both the deny and permit outcomes.
fn wiring_fixture_with_outer_input_filter(action: &str) -> (ForwardingState, WgEngine, [u8; 32]) {
    wiring_fixture_with_outer_input_filter_and_log(action, false, false, false)
}

fn wiring_fixture_with_outer_input_filter_and_log(
    action: &str,
    log: bool,
    policer: bool,
    pbr: bool,
) -> (ForwardingState, WgEngine, [u8; 32]) {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snapshot = wg_outer_mtu_snapshot();
    snapshot.policies = vec![crate::PolicyRuleSnapshot {
        name: "permit-inner".to_string(),
        from_zone: "sfmix".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    }];
    snapshot.filters = vec![crate::FirewallFilterSnapshot {
        name: "underlay-in".to_string(),
        family: "inet".to_string(),
        terms: vec![
            crate::FirewallTermSnapshot {
                name: "wg-listener".to_string(),
                protocols: vec!["udp".to_string()],
                destination_ports: vec![WG_PORT.to_string()],
                count: "c-wg".to_string(),
                log,
                routing_instance: if pbr {
                    "default".to_string()
                } else {
                    String::new()
                },
                policer: if policer {
                    "p-wg".to_string()
                } else {
                    String::new()
                },
                action: action.to_string(),
                ..Default::default()
            },
            crate::FirewallTermSnapshot {
                name: "default-accept".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    snapshot.three_color_policers = if policer {
        vec![crate::ThreeColorPolicerSnapshot {
            name: "p-wg".to_string(),
            mode: "single-rate".to_string(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 10_000,
            peak_or_excess_burst_bytes: 5_000,
            then_action: "discard".to_string(),
            ..Default::default()
        }]
    } else {
        Vec::new()
    };
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 12)
        .expect("WireGuard underlay ingress must exist")
        .filter_input_v4 = "underlay-in".to_string();
    let mut forwarding = build_forwarding_state(&snapshot);
    let id = *forwarding.wg_engines.keys().next().expect("WG tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    (forwarding, init, rpub)
}

/// #12041 RED-before: an underlay `protocol udp destination-port 51820`
/// discard must count/drop the authenticated WG outer before decap, installing
/// no inner-flow session.
#[test]
fn poll_loop_wg_outer_input_filter_discard_counts_and_drops_pre_decap_12041() {
    let (forwarding, init, rpub) = wiring_fixture_with_outer_input_filter("discard");
    let frame = wiring_record(&init, &rpub);
    let meta = wiring_meta(frame.len());
    let counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .expect("underlay input filter must be attached")
        .terms[0]
        .counter
        .clone();
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        counter.packets(),
        0,
        "precondition: the outer counter starts at zero"
    );

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        counter.packets(),
        1,
        "#12041: the underlay input filter's count term must see the WG outer"
    );
    let mut tunnel_sessions = 0usize;
    sessions.iter_with_origin(|_, _, metadata, _| {
        if metadata.ingress_ifindex == TUNNEL_LOGICAL_IFINDEX as u32 {
            tunnel_sessions += 1;
        }
    });
    assert_eq!(
        tunnel_sessions, 0,
        "#12041: a filter-discarded WG outer must install no inner session"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// #12041 permit guard: accepting a WG outer at the underlay filter must still
/// authenticate, decapsulate and install the inner session.
#[test]
fn poll_loop_wg_outer_input_filter_permit_still_decaps_12041() {
    let (forwarding, init, rpub) = wiring_fixture_with_outer_input_filter("accept");
    let frame = wiring_record(&init, &rpub);
    let meta = wiring_meta(frame.len());
    let counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .expect("underlay input filter must be attached")
        .terms[0]
        .counter
        .clone();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        counter.packets(),
        1,
        "#12041: permitted WG outers must still be evaluated and counted"
    );
    let mut tunnel_sessions = 0usize;
    sessions.iter_with_origin(|_, _, metadata, _| {
        if metadata.ingress_ifindex == TUNNEL_LOGICAL_IFINDEX as u32 {
            tunnel_sessions += 1;
        }
    });
    assert!(
        tunnel_sessions > 0,
        "#12041: a filter-permitted WG outer must still decap and install its inner flow"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// #12289 Finding 1: RFC 6040 rejects an outer-CE over Not-ECT inner after the
/// WG gate accepts the underlay filter. The filter's PBR term and policer run
/// at the gate; the still-outer UDP frame then falls through to the ordinary
/// session-miss path. Pin one count/log/policer charge and the existing local
/// fallback outcome without changing it.
#[test]
fn poll_loop_wg_outer_ce_over_not_ect_counts_underlay_once_12289() {
    let (forwarding, init, rpub) =
        wiring_fixture_with_outer_input_filter_and_log("accept", true, true, true);
    let mut frame = wiring_record(&init, &rpub);
    let meta = wiring_meta(frame.len());
    // `wiring_record` seals `inner_v4`, whose TOS starts at Not-ECT.
    assert_eq!(
        inner_v4([10, 123, 0, 5], [203, 0, 113, 50])[1] & 0x03,
        0,
        "precondition: the WG inner packet is Not-ECT"
    );
    // The outer IPv4 TOS byte is at Ethernet offset 14 + 1. Repair the IPv4
    // header checksum after stamping outer CE.
    let l3 = meta.l3_offset as usize;
    frame[l3 + 1] = (frame[l3 + 1] & 0xfc) | 0x03;
    frame[l3 + 10] = 0;
    frame[l3 + 11] = 0;
    let ip_sum = crate::afxdp::frame::checksum::checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&ip_sum.to_be_bytes());
    assert_eq!(
        crate::afxdp::frame::checksum::checksum16(&frame[l3..l3 + 20]),
        0,
        "outer checksum must be valid"
    );
    let counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .expect("underlay input filter must be attached")
        .terms[0]
        .counter
        .clone();
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        counter.packets(),
        0,
        "precondition: the outer counter starts at zero"
    );
    let ecn_before =
        crate::afxdp::gre::WG_DECAP_ECN_ILLEGAL_DROPS.load(std::sync::atomic::Ordering::Relaxed);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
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
    let (batch, dbg) = txn_run_descriptor_with_event_stream(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
        &event_handle,
    );
    let events = event_rx
        .try_iter()
        .map(|frame| {
            frame
                .decode_dataplane_event()
                .expect("filter-log event payload")
        })
        .collect::<Vec<_>>();
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        counter.packets(),
        1,
        "#12289: the gate-accepted outer must be counted exactly once, not re-counted by the fallback replay"
    );
    let policer_status = forwarding
        .filter_state
        .three_color_policer_statuses()
        .into_iter()
        .find(|status| status.name == "p-wg")
        .expect("the underlay policer must expose runtime status");
    assert_eq!(
        policer_status.green_packets, 1,
        "#12289: the accepted underlay packet must charge its policer once"
    );
    assert!(
        crate::afxdp::gre::WG_DECAP_ECN_ILLEGAL_DROPS.load(std::sync::atomic::Ordering::Relaxed)
            >= ecn_before + 1,
        "the illegal outer-CE/Not-ECT combination must advance the WG ECN-illegal counter"
    );
    let mut tunnel_sessions = 0usize;
    sessions.iter_with_origin(|_, _, metadata, _| {
        if metadata.ingress_ifindex == TUNNEL_LOGICAL_IFINDEX as u32 {
            tunnel_sessions += 1;
        }
    });
    assert_eq!(
        tunnel_sessions, 0,
        "#12289: a construction-failed inner must not install a tunnel session"
    );
    let filter_log_events = events
        .iter()
        .filter(|event| event.kind == crate::event_stream::codec::DataplaneEventKind::FilterLog)
        .count();
    assert_eq!(
        filter_log_events, 1,
        "#12289: the underlay `then log` must emit exactly once"
    );
    assert_eq!(
        dbg.forward, 0,
        "fallback pin: the outer frame must not forward"
    );
    assert_eq!(
        dbg.local, 1,
        "fallback pin: the outer frame takes LocalDelivery"
    );
    assert_eq!(dbg.no_route, 0, "fallback pin: no route miss is reported");
    assert_eq!(
        dbg.missing_neigh, 0,
        "fallback pin: no neighbor miss is reported"
    );
    assert_eq!(
        dbg.policy_deny, 0,
        "fallback pin: no policy denial is reported"
    );
    assert_eq!(
        batch.validated_packets, 1,
        "fallback pin: the descriptor must still validate exactly once"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}
/// #18820 follow-up: an accepted secondary WG listener in a named VRF can fall
/// back to LocalDelivery through its PBR-selected table even when the outer
/// gate's default-table local-delivery predictor is false. The miss policer
/// must still charge this packet once.
#[test]
fn poll_loop_wg_secondary_named_vrf_local_fallback_charges_once_18820() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.124.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snapshot = two_tunnel_snapshot();
    // Keep the unused first listener distinct from the exercised WG_PORT.
    snapshot.tunnel_endpoints[0].wg_listen_port = WG_PORT + 1;
    for interface in &mut snapshot.interfaces {
        if matches!(interface.ifindex, 12 | 400 | 401) {
            interface.routing_instance = "cust".to_string();
            interface.routing_domain = 7;
        }
    }
    for endpoint in &mut snapshot.tunnel_endpoints {
        endpoint.transport_table = "cust.inet.0".to_string();
    }
    snapshot.routes[0].table = "cust.inet.0".to_string();
    snapshot.filters = vec![crate::FirewallFilterSnapshot {
        name: "underlay-in".to_string(),
        family: "inet".to_string(),
        terms: vec![
            crate::FirewallTermSnapshot {
                name: "wg-listener".to_string(),
                protocols: vec!["udp".to_string()],
                destination_ports: vec![WG_PORT.to_string()],
                count: "c-wg".to_string(),
                routing_instance: "cust".to_string(),
                policer: "p-wg".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
            crate::FirewallTermSnapshot {
                name: "default-accept".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![crate::ThreeColorPolicerSnapshot {
        name: "p-wg".to_string(),
        mode: "single-rate".to_string(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 10_000,
        peak_or_excess_burst_bytes: 5_000,
        then_action: "discard".to_string(),
        ..Default::default()
    }];
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 12)
        .expect("underlay ingress")
        .filter_input_v4 = "underlay-in".to_string();
    let mut forwarding = build_forwarding_state(&snapshot);
    forwarding
        .wg_engines
        .insert(2, std::sync::Arc::new(resp));
    let secondary: std::net::IpAddr = "172.16.80.9".parse().unwrap();
    assert!(
        crate::afxdp::forwarding::ingress_interface_local_resolution(
            &forwarding, 12, 80, secondary
        )
        .is_none(),
        "the secondary listener is not the ingress interface's primary address"
    );
    assert!(
        crate::afxdp::forwarding::interface_nat_local_resolution_on_session_miss(
            &forwarding,
            secondary,
            PROTO_UDP,
            None,
        )
        .is_none(),
        "the secondary listener is not an interface-NAT local target"
    );
    assert_ne!(
        crate::afxdp::forwarding::lookup_forwarding_resolution(&forwarding, secondary)
            .resolution
            .disposition,
        ForwardingDisposition::LocalDelivery,
        "precondition: the gate's default-table local-delivery predictor misses"
    );
    assert_eq!(
        crate::afxdp::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
            &forwarding,
            &std::sync::Arc::new(ShardedNeighborMap::new()),
            secondary,
            Some("cust.inet.0"),
        )
        .resolution
        .disposition,
        ForwardingDisposition::LocalDelivery,
        "the PBR-selected named-VRF table resolves this secondary listener locally"
    );
    let counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .expect("underlay input filter")
        .terms[0]
        .counter
        .clone();
    let inner = inner_v4([10, 124, 0, 5], [203, 0, 113, 50]);
    assert_eq!(
        inner[1] & 0x03,
        0,
        "precondition: the secondary tunnel's inner packet is Not-ECT"
    );
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
    let mut frame = outer_frame_to(&wire[..enc.len], [172, 16, 80, 9], WG_PORT);
    let meta = wiring_meta(frame.len());
    let l3 = meta.l3_offset as usize;
    frame[l3 + 1] = (frame[l3 + 1] & 0xfc) | 0x03;
    frame[l3 + 10] = 0;
    frame[l3 + 11] = 0;
    let ip_sum = crate::afxdp::frame::checksum::checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&ip_sum.to_be_bytes());
    assert_eq!(
        crate::afxdp::frame::checksum::checksum16(&frame[l3..l3 + 20]),
        0,
        "outer checksum must be valid"
    );
    let ecn_before =
        crate::afxdp::gre::WG_DECAP_ECN_ILLEGAL_DROPS.load(std::sync::atomic::Ordering::Relaxed);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let (event_handle, _event_rx) = crate::event_stream::test_worker_handle(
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
    let (batch, dbg) = txn_run_descriptor_with_event_stream(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
        &event_handle,
    );
    assert!(
        crate::afxdp::gre::WG_DECAP_ECN_ILLEGAL_DROPS.load(std::sync::atomic::Ordering::Relaxed)
            >= ecn_before + 1,
        "the authenticated Not-ECT inner must reach the outer-CE ECN rejection fallback"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        counter.packets(),
        1,
        "#18820: the accepted secondary listener outer is counted once"
    );
    let policer_status = forwarding
        .filter_state
        .three_color_policer_statuses()
        .into_iter()
        .find(|status| status.name == "p-wg")
        .expect("underlay policer runtime status");
    assert_eq!(
        policer_status.green_packets, 1,
        "#18820: predictor-false VRF LocalDelivery fallback still charges once"
    );
    assert_eq!(dbg.local, 1, "#18820: the outer fallback is LocalDelivery");
    assert_eq!(dbg.no_route, 0, "#18820: the named-VRF local route is found");
    assert_eq!(
        batch.validated_packets, 1,
        "#18820: the descriptor is processed exactly once"
    );
}


/// A correctly configured listener reached through another zone is declined
/// before AEAD even when both zones use `any-service` and the destination is
/// local. The check is the real ingress-zone/owner match, not host-inbound.
#[test]
fn poll_loop_rejects_cross_zone_wg_before_decap_11574() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snapshot = wg_outer_mtu_snapshot();
    add_lan_ingress(&mut snapshot);
    let wan = snapshot
        .zones
        .iter_mut()
        .find(|zone| zone.name == "wan")
        .expect("fixture WAN zone");
    wan.host_inbound_configured = true;
    wan.host_inbound_system_services = vec!["any-service".to_string()];
    snapshot.policies = vec![crate::PolicyRuleSnapshot {
        name: "permit-inner".to_string(),
        from_zone: "sfmix".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    }];
    let mut forwarding = build_forwarding_state(&snapshot);
    let id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    let engine = std::sync::Arc::clone(forwarding.wg_engines.get(&id).unwrap());
    let decaps_before = decap_outcomes_observed(&engine);
    let local_ip: std::net::Ipv4Addr = "172.16.80.8".parse().unwrap();
    assert_eq!(
        forwarding.wg_local_address_zone_v4.get(&local_ip),
        Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID),
        "the listener's source/destination owner is WAN"
    );
    let ingress_zone = forwarding.ifindex_to_zone_id[&24];
    assert_eq!(ingress_zone, crate::test_zone_ids::TEST_LAN_ZONE_ID);
    assert!(
        crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
            &forwarding,
            24,
            ingress_zone,
            PROTO_UDP,
            WG_PORT,
            false,
            0,
            std::net::IpAddr::V4(local_ip),
        ),
        "host-inbound permits this UDP tuple so only the ingress-zone mismatch declines WG decap"
    );

    let mut frame = wiring_record(&init, &rpub);
    frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_LAN_MAC);
    let mut meta = wiring_meta(frame.len());
    meta.ingress_ifindex = 24;
    meta.ingress_vlan_id = 0;
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = std::sync::Arc::<str>::from("reth1.0");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(dbg.rx, 1, "the RX descriptor must enter the poll loop");
    assert_eq!(batch.validated_packets, 1, "the RX metadata must validate");
    assert_eq!(decap_outcomes_observed(&engine), decaps_before);
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "the packet falls through to normal host delivery because LAN permits the tuple"
    );
    assert!(
        dbg.local >= 1 || batch.local_delivery_packets >= 1,
        "a zone-mismatched listener candidate must continue into ordinary local delivery"
    );
    let mut tunnel_sessions = 0usize;
    sessions.iter_with_origin(|_k, _d, m, _o| {
        if m.ingress_ifindex == TUNNEL_LOGICAL_IFINDEX as u32 {
            tunnel_sessions += 1;
        }
    });
    assert_eq!(
        tunnel_sessions, 0,
        "a packet arriving in LAN must not decapsulate under the WAN listener's owner zone"
    );
}
#[test]
fn worker_wg_decap_requires_unique_matching_underlay_zone_11574() {
    let local_ip: std::net::Ipv4Addr = "172.16.80.8".parse().unwrap();
    for (name, owner_zone) in [
        ("ambiguous owner", 0),
        ("different owner zone", TEST_SFMIX_ZONE_ID),
    ] {
        let (mut forwarding, init, rpub) =
            wiring_fixture_with_host_services(true, &["any-service"]);
        assert_eq!(
            forwarding.wg_local_address_zone_v4.get(&local_ip),
            Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID),
            "fixture source and destination addresses are owned by the underlay zone"
        );
        forwarding
            .wg_local_address_zone_v4
            .insert(local_ip, owner_zone);
        let frame = wiring_record(&init, &rpub);
        let meta = wiring_meta(frame.len());
        let engine = forwarding
            .wg_engines
            .values()
            .next()
            .expect("fixture WG engine");
        let decaps_before = decap_outcomes_observed(engine);
        assert!(
            crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
                &forwarding,
                12,
                crate::test_zone_ids::TEST_WAN_ZONE_ID,
                PROTO_UDP,
                WG_PORT,
                false,
                0,
                std::net::IpAddr::V4(local_ip),
            ),
            "the control fixture must allow the port so only zone ownership decides"
        );
        let scratch = WgWorkerScratch::new(4096);
        assert!(
            super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch).is_none(),
            "{name}: mismatched or ambiguous address ownership must deny before decap"
        );
        assert_eq!(
            decap_outcomes_observed(engine),
            decaps_before,
            "{name}: no WireGuard AEAD attempt may occur"
        );
    }
}

#[test]
fn worker_wg_primary_wan_snat_preserves_owner_zone_12119() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snapshot = wg_outer_mtu_snapshot();
    add_lan_ingress(&mut snapshot);
    snapshot.source_nat_rules = vec![crate::SourceNATRuleSnapshot {
        name: "primary-wan-interface-snat".to_string(),
        from_zone: "sfmix".to_string(),
        to_zone: "wan".to_string(),
        interface_mode: true,
        ..Default::default()
    }];
    let mut forwarding = build_forwarding_state(&snapshot);
    let listener = std::net::Ipv4Addr::new(172, 16, 80, 8);
    assert!(
        !forwarding.local_v4.contains(&listener)
            && forwarding.interface_nat_v4.contains_key(&listener),
        "the primary WAN address must remain NAT-excluded from local delivery"
    );
    assert_eq!(
        forwarding.wg_local_address_zone_v4.get(&listener),
        Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID),
        "interface SNAT must not erase the configured address owner"
    );
    let id = *forwarding.wg_engines.keys().next().expect("WG tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    let engine = forwarding.wg_engines.get(&id).expect("WG engine");
    let decaps_before = decap_outcomes_observed(engine);
    let frame = wiring_record(&init, &rpub);
    let meta = wiring_meta(frame.len());
    let scratch = WgWorkerScratch::new(4096);

    // Wrong-zone is tried first with this ciphertext. It must be rejected
    // before AEAD/replay state is touched; otherwise the subsequent serving-
    // zone success could pass only because the first attempt consumed it.
    let mut wrong_zone = meta;
    wrong_zone.ingress_ifindex = 24;
    wrong_zone.ingress_vlan_id = 0;
    assert!(
        super::decap::try_wg_decap_from_frame(&frame, wrong_zone, &forwarding, &scratch).is_none(),
        "a wrong-zone authenticated record must be rejected before decap even when interface SNAT is active"
    );
    assert_eq!(
        decap_outcomes_observed(engine),
        decaps_before,
        "wrong-zone rejection must happen before AEAD/replay state is consumed"
    );
    assert!(
        super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch).is_some(),
        "the same record must still authenticate and decapsulate on the primary WAN owner zone"
    );
}

#[test]
fn worker_wg_listener_ignores_interface_host_inbound_override_for_listener_11574() {
    let (mut forwarding, init, rpub) = wiring_fixture_with_host_services(true, &["any-service"]);
    let zone_id = forwarding.ifindex_to_zone_id[&12];
    let local_ip = std::net::IpAddr::V4(XPF_OUTER.into());
    assert!(
        crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
            &forwarding,
            12,
            zone_id,
            PROTO_TCP,
            22,
            false,
            0,
            local_ip,
        ),
        "the zone's any-service token permits ordinary SSH before an interface override"
    );
    forwarding.ifindex_host_inbound.insert(
        12,
        crate::afxdp::forwarding::zone_host_inbound_from_tokens(&[], &[]),
    );
    assert!(
        !crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
            &forwarding,
            12,
            zone_id,
            PROTO_TCP,
            22,
            false,
            0,
            local_ip,
        ),
        "an interface override still denies non-listener SSH"
    );

    let frame = wiring_record(&init, &rpub);
    let meta = wiring_meta(frame.len());
    let scratch = WgWorkerScratch::new(4096);
    assert!(
        super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch).is_some(),
        "the configured listener is admitted by unique zone ownership, independent of the interface service override"
    );
}

#[test]
fn worker_wg_listener_admission_ignores_host_inbound_service_tokens_11574() {
    let local_ip = std::net::IpAddr::V4(XPF_OUTER.into());
    for (name, services) in [
        ("no services", &[][..]),
        ("restricted services", &["ssh"][..]),
        ("all services", &["all"][..]),
    ] {
        let (forwarding, init, rpub) = wiring_fixture_with_host_services(true, services);
        let zone_id = forwarding.ifindex_to_zone_id[&12];
        assert_eq!(
            forwarding
                .tunnel_endpoints
                .values()
                .next()
                .expect("configured endpoint")
                .source,
            local_ip,
            "the builder must preserve the configured listener owner source"
        );
        assert_eq!(
            forwarding.wg_local_address_zone_v4.get(&XPF_OUTER.into()),
            Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID),
            "both source and destination ownership resolve to the serving zone"
        );
        assert!(
            !crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
                &forwarding,
                12,
                zone_id,
                PROTO_UDP,
                WG_PORT,
                false,
                0,
                local_ip,
            ),
            "{name}: host-inbound tokens do not include the dynamic WG port"
        );
        let frame = wiring_record(&init, &rpub);
        let meta = wiring_meta(frame.len());
        let scratch = WgWorkerScratch::new(4096);
        assert!(
            super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch).is_some(),
            "{name}: the configured listener must be admitted without any-service"
        );
    }
}

#[test]
fn worker_wg_ipv6_listener_requires_matching_ingress_zone_11574() {
    let local_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let peer_v6: std::net::Ipv6Addr = "2001:db8::7".parse().unwrap();
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snapshot = wg_outer_mtu_snapshot();
    snapshot.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "2001:db8::1/64".to_string(), scope: 0, ..Default::default() });
    snapshot.tunnel_endpoints[0].source = local_v6.to_string();
    snapshot.tunnel_endpoints[0].outer_family = "inet6".to_string();
    snapshot.tunnel_endpoints[0].transport_table = "inet6.0".to_string();
    let wan = snapshot
        .zones
        .iter_mut()
        .find(|zone| zone.name == "wan")
        .expect("fixture WAN zone");
    wan.host_inbound_configured = true;
    wan.host_inbound_system_services = vec!["ssh".to_string()];
    add_lan_ingress(&mut snapshot);
    let mut forwarding = build_forwarding_state(&snapshot);
    let id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    assert_eq!(
        forwarding.wg_local_address_zone_v6.get(&local_v6),
        Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID),
        "the configured IPv6 listener address has one WAN owner"
    );

    let inner = inner_v4([10, 123, 0, 5], [203, 0, 113, 50]);
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&rpub, &inner, &mut wire)
        .expect("initiator encap");
    let frame = outer_frame_v6(&wire[..enc.len], WG_PORT, peer_v6, local_v6);
    let meta = outer_meta_v6(frame.len());
    let zone_id = forwarding.ifindex_to_zone_id[&12];
    assert!(
        !crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
            &forwarding,
            12,
            zone_id,
            PROTO_UDP,
            WG_PORT,
            true,
            0,
            std::net::IpAddr::V6(local_v6),
        ),
        "restricted WAN host-inbound services do not include the dynamic WG listener"
    );
    let scratch = WgWorkerScratch::new(4096);
    let decapped = super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch)
        .expect("the configured IPv6 listener must decap in its unique owner zone");
    assert_eq!(&decapped.frame[14..], &inner);
    assert_eq!(decapped.meta.ingress_zone, TEST_SFMIX_ZONE_ID);

    let engine = forwarding.wg_engines.get(&id).expect("fixture engine");
    let decaps_after_permit = decap_outcomes_observed(engine);
    let mut wrong_zone_frame = frame;
    wrong_zone_frame[..6].copy_from_slice(&crate::afxdp::tests_support::TEST_LAN_MAC);
    let mut wrong_zone_meta = meta;
    wrong_zone_meta.ingress_ifindex = 24;
    assert!(
        crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
            &forwarding,
            24,
            forwarding.ifindex_to_zone_id[&24],
            PROTO_UDP,
            WG_PORT,
            true,
            0,
            std::net::IpAddr::V6(local_v6),
        ),
        "LAN host-inbound permits the tuple, isolating the wrong-zone refusal"
    );
    assert!(
        super::decap::try_wg_decap_from_frame(
            &wrong_zone_frame,
            wrong_zone_meta,
            &forwarding,
            &scratch,
        )
        .is_none(),
        "the same IPv6 listener record must be declined when ingress is LAN"
    );
    assert_eq!(
        decap_outcomes_observed(engine),
        decaps_after_permit,
        "the wrong-zone IPv6 record must be rejected before AEAD"
    );
}

// ---------------------------------------------------------------------------
// #9251: an UNZONED WireGuard tunnel on the dataplane path is DENIED.
// ---------------------------------------------------------------------------

/// The `wiring_fixture` record path under a posture in which ONLY the #6682
/// unzoned-ingress guard can refuse the inner flow: `default-policy permit` and
/// a both-any permit rule. `zoned` keeps the tunnel in `sfmix`; otherwise the
/// tunnel's interface row and endpoint carry no zone.
fn unzoned_wiring_fixture_9251(zoned: bool) -> (ForwardingState, WgEngine, [u8; 32]) {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snap = wg_outer_mtu_snapshot();
    if !zoned {
        for iface in snap
            .interfaces
            .iter_mut()
            .filter(|i| i.ifindex == TUNNEL_LOGICAL_IFINDEX)
        {
            iface.zone = String::new();
        }
        for ep in snap.tunnel_endpoints.iter_mut() {
            ep.zone = String::new();
        }
    }
    snap.default_policy = "permit".to_string();
    snap.policies = vec![crate::PolicyRuleSnapshot {
        name: "both-any-permit".to_string(),
        from_zone: "any".to_string(),
        to_zone: "any".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    }];
    let mut forwarding = build_forwarding_state(&snap);
    let id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    (forwarding, init, rpub)
}

/// Run one authenticated record through the poll loop; return the debug
/// counters, the tunnel-ingress session count and the #6682 counter delta.
fn run_unzoned_wiring_9251(
    forwarding: &ForwardingState,
    init: &WgEngine,
    rpub: &[u8; 32],
) -> (DebugPollCounters, usize, u64) {
    let frame = wiring_record(init, rpub);
    let meta = wiring_meta(frame.len());
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();
    let before = crate::policy::UNZONED_INGRESS_DENIED.load(Ordering::Relaxed);
    let (_batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    let after = crate::policy::UNZONED_INGRESS_DENIED.load(Ordering::Relaxed);
    let mut tunnel_sessions = 0usize;
    sessions.iter_with_origin(|_k, _d, m, _o| {
        if m.ingress_ifindex == TUNNEL_LOGICAL_IFINDEX as u32 {
            tunnel_sessions += 1;
        }
    });
    (dbg, tunnel_sessions, after.saturating_sub(before))
}

/// #9251: the #5618 commit advisory now tells an operator that an UNZONED
/// WireGuard tunnel's decapsulated transit is "DENIED on the dataplane path
/// (#6682)". This cell is that sentence's proof, through the poll loop.
///
/// It composes facts no single cell pinned together. The decap call site puts
/// the TUNNEL's logical ifindex on the inner meta's `ingress_ifindex`
/// (`build_logical_ingress_packet`). The policy stage resolves the from-zone
/// from that ifindex — `zone_pair_ids_for_flow_with_override`: the fabric
/// override, else `ifindex_to_zone_id[ingress_ifindex]`, else 0 — so a tunnel in
/// no zone is zone 0. And `policy.rs` refuses transit from ingress zone 0 before
/// the implicit default (#6682). A call site that passed the UNDERLAY's ifindex
/// would adjudicate the inner flow under the WAN's zone, and a fallback that
/// yielded any real zone instead of 0 would let the both-any permit forward it.
///
/// What this cell does NOT bind: the `ingress_zone` value
/// `build_logical_ingress_packet` STAMPS on the meta. The policy stage does not
/// read it for this packet — a mutant that made only the stamp fall back to a
/// configured zone survived this cell (#9251), and this paragraph used to name
/// the stamp as the mechanism.
///
/// The posture is chosen so that ONLY the #6682 guard can refuse, and the
/// POSITIVE CONTROL proves it: the same record, the same posture, the tunnel
/// zoned, installs a tunnel session. Without that arm, "no session" would also
/// be what a rule that matches nothing on this path produces.
#[test]
fn poll_loop_denies_unzoned_wg_tunnel_transit_under_permit_all_9251() {
    let (forwarding, init, rpub) = unzoned_wiring_fixture_9251(true);
    assert!(
        forwarding
            .ifindex_to_zone_id
            .get(&TUNNEL_LOGICAL_IFINDEX)
            .is_some(),
        "setup: the zoned arm's tunnel must resolve to a zone"
    );
    let (_dbg, zoned_sessions, _) = run_unzoned_wiring_9251(&forwarding, &init, &rpub);
    assert!(
        zoned_sessions >= 1,
        "positive control: with the tunnel ZONED, default-policy permit plus a \
         both-any permit must admit the inner flow and install a tunnel session. \
         If it does not, the unzoned deny below is not evidence of anything"
    );

    let (forwarding, init, rpub) = unzoned_wiring_fixture_9251(false);
    assert_eq!(
        forwarding.ifindex_to_zone_id.get(&TUNNEL_LOGICAL_IFINDEX),
        None,
        "setup: the unzoned arm's tunnel must really be in no zone"
    );
    let (dbg, unzoned_sessions, unzoned_denies) =
        run_unzoned_wiring_9251(&forwarding, &init, &rpub);
    // ORDER MATTERS. The security assertion comes first so a mutant that lets the
    // flow through is reported as what it is. With the non-vacuity check first,
    // a PERMITTED flow (zero policy denies) would be reported as "never reached
    // policy" — the wrong cause, in the direction that sends a reader looking at
    // the fixture instead of the zone.
    assert_eq!(
        unzoned_sessions, 0,
        "an UNZONED WireGuard tunnel's inner transit installed a session under a \
         permit-all posture: the decap stage adjudicated it in some zone other than \
         zone 0, and the #5618 advisory's 'DENIED on the dataplane path' is false"
    );
    assert!(
        dbg.policy_deny >= 1,
        "no session, but zero policy denies either: the record never reached \
         policy, so the no-session assertion above held for free"
    );
    assert!(
        unzoned_denies >= 1,
        "the deny must be the #6682 unzoned-ingress guard. Anything else refusing \
         here contradicts the posture (permit default, both-any permit), and the \
         advisory's sentence names #6682"
    );
}

// ---------------------------------------------------------------------------
// #9018: the worker's declined-but-AUTHENTICATED arms must still roam the peer.
// ---------------------------------------------------------------------------

/// A NAT-rebound / roaming peer's new outer endpoint. Deliberately a different
/// address AND a different source port from `PEER_OUTER`/`PEER_SPORT`: a NAT
/// rebind usually moves the port, and a fixture that changed only the address
/// would stay green against a fix that ignored the port.
const ROAMED_OUTER: [u8; 4] = [198, 51, 100, 22];
const ROAMED_SPORT: u16 = 41001;

/// `outer_frame` with a caller-chosen source endpoint, so a cell can present
/// the SAME authenticated record arriving from somewhere new.
fn outer_frame_from(record: &[u8], dst_port: u16, src_ip: [u8; 4], src_port: u16) -> Vec<u8> {
    let mut f = outer_frame(record, dst_port);
    f[26..30].copy_from_slice(&src_ip);
    f[34..36].copy_from_slice(&src_port.to_be_bytes());
    f
}

/// A KEEPALIVE from a changed endpoint must roam the peer.
///
/// This is the NAT-traversal case WireGuard keepalives exist for, and before
/// #9018 it moved nothing. `try_decap` returns `Err(DecapError::Keepalive(pk))`
/// carrying the proven peer — added by #7230 for exactly this — and the worker
/// collapsed it with `.ok()?`. The socket path in wg_control/dispatch.rs does
/// map that arm to `Authenticated(pk)`, but it never sees these records: a
/// keepalive is a type-4 transport record, so `wg_worker_claims_record` claims
/// it for the worker and the shim declines `cpumap_or_pass`.
#[test]
fn worker_decap_roams_endpoint_on_keepalive_9018() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let (forwarding, id) = forwarding_with_engine(resp);
    let engine = std::sync::Arc::clone(&forwarding.wg_engines[&id]);

    let mut wire = vec![0u8; 2048];
    let enc = init
        .create_keepalive(&resp_pub, &mut wire)
        .expect("initiator keepalive");
    let frame = outer_frame_from(&wire[..enc.len], WG_PORT, ROAMED_OUTER, ROAMED_SPORT);
    let meta = outer_meta(frame.len());

    let scratch = WgWorkerScratch::new(4096);
    let decapped = super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch);
    assert!(
        decapped.is_none(),
        "a keepalive carries no inner packet, so the stage must still decline \
         the frame — #9018 adds endpoint learning, it does not make a keepalive \
         deliverable"
    );

    assert_eq!(
        engine.take_worker_observed_endpoint(&init_pub),
        Some(std::net::SocketAddr::from((ROAMED_OUTER, ROAMED_SPORT))),
        "an AUTHENTICATED keepalive from a new endpoint must roam the peer. \
         Before #9018 `.ok()?` discarded DecapError::Keepalive(pk) and the \
         endpoint stayed stale until the peer's next handshake — which is the \
         only reason the tunnel recovered at all"
    );
    // Drained, not merely readable: a second take must be empty, or the control
    // thread re-adopts the same roam on every pass.
    assert_eq!(engine.take_worker_observed_endpoint(&init_pub), None);
    // It is still counted as a keepalive, not as a drop.
    assert_eq!(
        engine.counters().decap_keepalives.load(Ordering::Relaxed),
        1,
        "the keepalive counter is unchanged by #9018"
    );
}
/// A declined same-zone listener keepalive must not leave a LocalMiss row on
/// the outer UDP tuple. XDP gives that row precedence over the WG control
/// steer; the next handshake would return through the worker and trusted
/// reinjection would fail the kernel's physical-ingress owner-zone guard.
#[test]
fn poll_loop_does_not_cache_declined_wg_keepalive_listener_tuple_12119() {
    let (forwarding, init, rpub) = wiring_fixture_with_host_services(true, &["any-service"]);
    let mut wire = vec![0u8; 2048];
    let keepalive = init
        .create_keepalive(&rpub, &mut wire)
        .expect("authenticated keepalive");
    let frame = outer_frame(&wire[..keepalive.len], WG_PORT);
    let meta = wiring_meta(frame.len());
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();

    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(dbg.rx, 1, "the keepalive must enter the poll loop");
    assert_eq!(
        batch.validated_packets, 1,
        "the keepalive metadata must validate"
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "the zone admits host delivery"
    );

    let mut local_misses = Vec::new();
    sessions.iter_with_origin(|key, _, _, origin| {
        if origin == SessionOrigin::LocalMiss {
            local_misses.push(key.clone());
        }
    });
    assert!(
        local_misses.is_empty(),
        "a declined WG keepalive has no inner flow to cache; its outer listener tuple \
         must not publish LocalMiss REDIRECT steering that steals the next handshake: \
         {local_misses:?}"
    );

    // The suppression is exact to a configured listener flow: ordinary
    // same-destination UDP still publishes its LocalMiss session.
    let ordinary = outer_frame(&wire[..keepalive.len], WG_PORT + 1);
    let (ordinary_batch, ordinary_dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ordinary,
        wiring_meta(ordinary.len()),
        true,
    );
    assert_eq!(
        ordinary_dbg.rx, 1,
        "ordinary UDP must still enter the poll loop"
    );
    assert_eq!(ordinary_batch.host_inbound_denied_packets, 0);
    let mut ordinary_misses = Vec::new();
    sessions.iter_with_origin(|key, _, _, origin| {
        if origin == SessionOrigin::LocalMiss {
            ordinary_misses.push(key.clone());
        }
    });
    assert_eq!(
        ordinary_misses.len(),
        1,
        "ordinary non-listener UDP must retain one LocalMiss row"
    );
    assert_eq!(ordinary_misses[0].protocol, PROTO_UDP);
    assert_eq!(
        ordinary_misses[0].src_ip,
        std::net::IpAddr::V4(PEER_OUTER.into())
    );
    assert_eq!(
        ordinary_misses[0].dst_ip,
        std::net::IpAddr::V4(XPF_OUTER.into())
    );
    assert_eq!(ordinary_misses[0].src_port, PEER_SPORT);
    assert_eq!(ordinary_misses[0].dst_port, WG_PORT + 1);
}

/// The same for MALFORMED INNER: authenticated, undeliverable, still roams.
///
/// #7686 gave this arm the peer identity for the same reason #7230 gave it to
/// keepalives, and the worker discarded both with the one `.ok()?`.
#[test]
fn worker_decap_roams_endpoint_on_malformed_inner_9018() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let (forwarding, id) = forwarding_with_engine(resp);
    let engine = std::sync::Arc::clone(&forwarding.wg_engines[&id]);

    // A non-empty plaintext whose first nibble is neither 4 nor 6 does not
    // parse as an inner packet, so try_decap returns MalformedInner(pk).
    let junk = [0xffu8; 32];
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&resp_pub, &junk, &mut wire)
        .expect("initiator encap");
    let frame = outer_frame_from(&wire[..enc.len], WG_PORT, ROAMED_OUTER, ROAMED_SPORT);
    let meta = outer_meta(frame.len());

    let scratch = WgWorkerScratch::new(4096);
    assert!(
        super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch).is_none(),
        "a malformed inner is not deliverable"
    );
    assert_eq!(
        engine.take_worker_observed_endpoint(&init_pub),
        Some(std::net::SocketAddr::from((ROAMED_OUTER, ROAMED_SPORT))),
        "an authenticated record with an unparseable inner still proves the \
         peer is at this endpoint (#7686 + #9018)"
    );
}

/// CONTROL: an UNAUTHENTICATED datagram must never move an endpoint.
///
/// This is the arm that makes the two cells above safe rather than merely
/// convenient. If the roam report were hoisted above the crypto — or the
/// catch-all `Err(_)` arm were widened — anyone who can reach the listen port
/// could redirect a tunnel's egress. Every cell above would still pass.
#[test]
fn worker_decap_does_not_roam_on_unauthenticated_record_9018() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let (forwarding, id) = forwarding_with_engine(resp);
    let engine = std::sync::Arc::clone(&forwarding.wg_engines[&id]);

    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&resp_pub, &inner, &mut wire)
        .expect("initiator encap");
    // Corrupt the ciphertext so the AEAD tag check fails: same session, same
    // receiver_index, so it is demuxed to a peer and then REJECTED.
    let mut record = wire[..enc.len].to_vec();
    let last = record.len() - 1;
    record[last] ^= 0xff;
    let frame = outer_frame_from(&record, WG_PORT, ROAMED_OUTER, ROAMED_SPORT);
    let meta = outer_meta(frame.len());

    let scratch = WgWorkerScratch::new(4096);
    assert!(
        super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch).is_none(),
        "a record that fails AEAD is not deliverable"
    );
    assert_eq!(
        engine.take_worker_observed_endpoint(&init_pub),
        None,
        "an UNAUTHENTICATED datagram must never move a peer's endpoint — \
         otherwise anyone who can send to the listen port redirects the \
         tunnel's egress. Only post-AEAD arms may roam"
    );
    assert!(
        engine.counters().decap_drops_crypto.load(Ordering::Relaxed) >= 1,
        "the corrupted record must be counted as a crypto failure, or this \
         cell is asserting about a record that never reached try_decap"
    );
}

/// #9018: the T7 no-reply arm and the endpoint update now move TOGETHER.
///
/// `note_authenticated_recv` clears `t7_armed_send_ns` from a received
/// keepalive, and it runs INSIDE `try_decap` — before the caller can do
/// anything with the error. Before this change the worker then discarded the
/// identity, so the session was refreshed as alive while its endpoint stayed
/// stale, and the reinit arm that would have forced an earlier re-handshake was
/// disarmed by the very packet that should have roamed the peer.
///
/// The report suggests not clearing T7 when the endpoint could not be applied.
/// That is deliberately NOT done: with the endpoint applied, "the peer is
/// alive" is now accurate, and the no-reply reinit arm is the wrong mechanism
/// to compensate for a stale endpoint — changing it is a protocol-timing change
/// with a far wider blast radius. This cell PINS the pairing instead, so a
/// future change to either half is deliberate rather than incidental.
#[test]
fn worker_decap_keepalive_clears_t7_and_roams_together_9018() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let (forwarding, id) = forwarding_with_engine(resp);
    let engine = std::sync::Arc::clone(&forwarding.wg_engines[&id]);

    // ARM T7 first, or the assertion below is vacuous: an unarmed peer reads
    // 0 whether or not the keepalive cleared anything.
    let peer = engine
        .peer_arc(&init_pub)
        .expect("responder knows the peer");
    peer.note_data_send(1_000);
    assert_ne!(
        peer.t7_armed_send_ns
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "fixture precondition: T7 must be armed before the keepalive arrives, \
         or this cell cannot observe it being cleared"
    );

    let mut wire = vec![0u8; 2048];
    let enc = init
        .create_keepalive(&resp_pub, &mut wire)
        .expect("initiator keepalive");
    let frame = outer_frame_from(&wire[..enc.len], WG_PORT, ROAMED_OUTER, ROAMED_SPORT);
    let meta = outer_meta(frame.len());
    let scratch = WgWorkerScratch::new(4096);
    assert!(super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch).is_none());

    assert_eq!(
        peer.t7_armed_send_ns
            .load(std::sync::atomic::Ordering::Relaxed),
        0,
        "a received keepalive still clears the T7 no-reply arm (unchanged by \
         #9018 — see this cell's doc comment for why that is deliberate)"
    );
    assert_eq!(
        engine.take_worker_observed_endpoint(&init_pub),
        Some(std::net::SocketAddr::from((ROAMED_OUTER, ROAMED_SPORT))),
        "...and the endpoint moves in the SAME pass. That pairing is the whole \
         justification for leaving T7 alone: before #9018 the session was \
         marked alive while its endpoint stayed stale"
    );
}

/// #9587 closes the CONTROL THREAD's kernel-path delivery for unsteered ports
/// and must not reach this stage. The worker matches every configured listen
/// port (`wg_endpoint_for_listen_port`), and which records reach it is decided
/// by the shim, not by the steered set alone: a listener on an
/// interface-mode source-NAT address is not `is_local_destination`, so its
/// records are redirected to the worker whatever their port. Gating this stage
/// on the steered set would black-hole those tunnels and close nothing, so a
/// snapshot that steers some OTHER port must leave worker decap untouched.
#[test]
fn worker_decap_is_not_gated_by_the_steered_port_9521() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let (mut forwarding, _id) = forwarding_with_engine(resp);
    let mut other = [0u16; crate::afxdp::types::WG_STEERED_PORT_SET_MAX];
    other[0] = WG_PORT.wrapping_add(1);
    forwarding.wg_steered_listen_ports = other;
    forwarding.wg_steered_listen_port_count = 1;

    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&resp_pub, &inner, &mut wire)
        .expect("initiator encap");
    let frame = outer_frame(&wire[..enc.len], WG_PORT);
    let meta = outer_meta(frame.len());
    let scratch = WgWorkerScratch::new(4096);
    let decapped = super::decap::try_wg_decap_from_frame(&frame, meta, &forwarding, &scratch)
        .expect("worker decap must not depend on which port the shim's scalar steers");
    assert_eq!(decapped.meta.ingress_zone, TEST_SFMIX_ZONE_ID);
    assert_eq!(&decapped.frame[14..], &inner[..]);
}

// ---------------------------------------------------------------------------
// #14326: same-port multi-tunnel endpoint selection.
//
// Two WG tunnels share listen port 51820 in one transport instance, bound to
// different local IPs. `wg_endpoint_for_listen_port` used to return the first
// HashMap entry matching only (port, instance) and aborted the whole lookup
// (`?`) when one engine lacked a tunnel_endpoints row. Selection must instead
// be exact on (dst_ip == endpoint.source | unspecified, port, instance, zone).

/// Outer frame to a specific local dst (the base `outer_frame` always uses
/// XPF_OUTER).
fn outer_frame_to(record: &[u8], dst: [u8; 4], dst_port: u16) -> Vec<u8> {
    let mut f = outer_frame(record, dst_port);
    f[30..34].copy_from_slice(&dst);
    f
}

/// Build a snapshot with TWO WG tunnels sharing WG_PORT, bound to
/// 172.16.80.8 (id 1, ifindex 400, zone sfmix) and 172.16.80.9 (id 2,
/// ifindex 401, zone sfmix). Both WAN addresses live on reth0.80 (WAN zone),
/// both in the default transport instance.
fn two_tunnel_snapshot() -> crate::ConfigSnapshot {
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot { family: "inet".to_string(), address: "172.16.80.9/24".to_string(), scope: 0, ..Default::default() });
    snap.interfaces.push(crate::InterfaceSnapshot {
        name: "wg1.0".to_string(),
        zone: "sfmix".to_string(),
        linux_name: "wg1".to_string(),
        ifindex: 401,
        mtu: 1420,
        redundancy_group: 1,
        tunnel: true,
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.124.0.1/24".to_string(),
            scope: 0,
        ..Default::default()
    }],
        ..Default::default()
    });
    let mut ep2 = snap.tunnel_endpoints[0].clone();
    ep2.id = 2;
    ep2.interface = "wg1.0".to_string();
    ep2.linux_name = "wg1".to_string();
    ep2.ifindex = 401;
    ep2.source = "172.16.80.9".to_string();
    snap.tunnel_endpoints.push(ep2);
    snap
}

#[test]
fn wg_same_port_multi_tunnel_selects_exact_dst_ip_14326() {
    let allowed_a: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let allowed_b: Vec<ipnet::IpNet> = vec!["10.124.0.0/24".parse().unwrap()];
    let (init_a, resp_a, _ipub_a, rpub_a) = established_pair(allowed_a.clone(), allowed_a);
    let (init_b, resp_b, _ipub_b, rpub_b) = established_pair(allowed_b.clone(), allowed_b);
    let mut forwarding = build_forwarding_state(&two_tunnel_snapshot());
    assert_eq!(forwarding.tunnel_endpoints.len(), 2, "fixture: two tunnels");
    assert_eq!(forwarding.wg_engines.len(), 2, "fixture: two engines");
    forwarding.wg_engines.insert(1, std::sync::Arc::new(resp_a));
    forwarding.wg_engines.insert(2, std::sync::Arc::new(resp_b));
    let ip_a = std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 8));
    let ip_b = std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 9));
    assert_eq!(
        forwarding
            .wg_local_address_zone_v4
            .get(&std::net::Ipv4Addr::new(172, 16, 80, 8)),
        Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID)
    );
    assert_eq!(
        forwarding
            .wg_local_address_zone_v4
            .get(&std::net::Ipv4Addr::new(172, 16, 80, 9)),
        Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID)
    );
    assert!(forwarding.owns_configured_ip(ip_a));
    assert!(forwarding.owns_configured_ip(ip_b));
    let meta_probe = outer_meta(60);
    assert!(
        super::decap::is_wg_listener_tuple(WG_PORT, ip_a, meta_probe, &forwarding),
        "#14326: listener tuple for tunnel A dst must be recognised"
    );
    assert!(
        super::decap::is_wg_listener_tuple(WG_PORT, ip_b, meta_probe, &forwarding),
        "#14326: listener tuple for tunnel B dst must be recognised (same port, different local IP)"
    );
    assert!(
        !super::decap::is_wg_listener_tuple(
            WG_PORT,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 99)),
            meta_probe,
            &forwarding
        ),
        "#14326: transit dst sharing the port must not be claimed"
    );
    let scratch = WgWorkerScratch::new(4096);
    let inner_b = inner_v4([10, 124, 0, 5], [10, 0, 61, 102]);
    let mut wire_b = vec![0u8; 2048];
    let enc_b = init_b
        .try_encap(&rpub_b, &inner_b, &mut wire_b)
        .expect("encap B");
    let frame_b = outer_frame_to(&wire_b[..enc_b.len], [172, 16, 80, 9], WG_PORT);
    let decapped_b = super::decap::try_wg_decap_from_frame(
        &frame_b,
        outer_meta(frame_b.len()),
        &forwarding,
        &scratch,
    )
    .expect("#14326: record for tunnel B at IP_B must decap via engine B");
    assert_eq!(
        decapped_b.meta.ingress_ifindex as i32, 401,
        "#14326: B record must present tunnel B logical ifindex"
    );
    assert_eq!(&decapped_b.frame[14..], &inner_b[..]);
    let inner_a = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire_a = vec![0u8; 2048];
    let enc_a = init_a
        .try_encap(&rpub_a, &inner_a, &mut wire_a)
        .expect("encap A");
    let frame_a = outer_frame_to(&wire_a[..enc_a.len], [172, 16, 80, 8], WG_PORT);
    let decapped_a = super::decap::try_wg_decap_from_frame(
        &frame_a,
        outer_meta(frame_a.len()),
        &forwarding,
        &scratch,
    )
    .expect("#14326: record for tunnel A at IP_A must decap via engine A");
    assert_eq!(
        decapped_a.meta.ingress_ifindex as i32, 400,
        "#14326: A record must present tunnel A logical ifindex"
    );
    assert_eq!(&decapped_a.frame[14..], &inner_a[..]);
    let inner_b2 = inner_v4([10, 124, 0, 6], [10, 0, 61, 102]);
    let mut wire_b2 = vec![0u8; 2048];
    let enc_b2 = init_b
        .try_encap(&rpub_b, &inner_b2, &mut wire_b2)
        .expect("encap B2");
    let frame_cross = outer_frame_to(&wire_b2[..enc_b2.len], [172, 16, 80, 8], WG_PORT);
    assert!(
        super::decap::try_wg_decap_from_frame(
            &frame_cross,
            outer_meta(frame_cross.len()),
            &forwarding,
            &scratch
        )
        .is_none(),
        "#14326: B record to A's address must fail closed"
    );
}

#[test]
fn wg_same_port_lookup_skips_engine_without_endpoint_14326() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let (mut forwarding, id) = forwarding_with_engine(resp);
    let orphan = std::sync::Arc::clone(&forwarding.wg_engines[&id]);
    forwarding.wg_engines.insert(99, orphan);
    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&rpub, &inner, &mut wire).expect("encap");
    let frame = outer_frame(&wire[..enc.len], WG_PORT);
    let scratch = WgWorkerScratch::new(4096);
    let decapped = super::decap::try_wg_decap_from_frame(
        &frame,
        outer_meta(frame.len()),
        &forwarding,
        &scratch,
    )
    .expect("#14326: orphan engine row must not abort the listener lookup");
    assert_eq!(&decapped.frame[14..], &inner[..]);
    let meta_probe = outer_meta(60);
    assert!(
        super::decap::is_wg_listener_tuple(
            WG_PORT,
            std::net::IpAddr::V4(XPF_OUTER.into()),
            meta_probe,
            &forwarding
        ),
        "#14326: listener tuple must survive an orphan engine row"
    );
}

/// An inner IPv4 ICMP echo packet (request type 8 / reply type 0), bare IP.
/// Checksums computed (not zero) so no screen can refuse it for that reason.
fn icmp_echo_inner_v4(icmp_type: u8, src: [u8; 4], dst: [u8; 4], ident: u16, seq: u16) -> Vec<u8> {
    let mut p = vec![0u8; 20 + 8];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&28u16.to_be_bytes());
    p[8] = 64;
    p[9] = PROTO_ICMP;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    let ip_sum = crate::afxdp::frame::checksum::checksum16(&p[..20]);
    p[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    p[20] = icmp_type;
    p[21] = 0;
    p[24..26].copy_from_slice(&ident.to_be_bytes());
    p[26..28].copy_from_slice(&seq.to_be_bytes());
    let icmp_sum = crate::afxdp::frame::checksum::checksum16(&p[20..28]);
    p[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    p
}

/// Parse a bare inner IP packet's session flow (eth-wrap + frame parse).
fn inner_flow_key(packet: &[u8], protocol: u8) -> SessionFlow {
    let mut frame = vec![0u8; 14 + packet.len()];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14..].copy_from_slice(packet);
    let meta = UserspaceDpMeta {
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 34,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol,
        ..UserspaceDpMeta::default()
    };
    crate::afxdp::frame::parse_session_flow_from_bytes(&frame, meta)
        .expect("inner echo must parse to a session flow")
}

/// Forwarding with a live engine, optionally permitting the TUN-origin
/// forward pair (sfmix→sfmix) so #9604 lets the HIT through to host-inbound.
fn tun_origin_forwarding(resp: WgEngine, permit_forward: bool) -> (ForwardingState, u16) {
    tun_origin_forwarding_opts(resp, permit_forward, false, false)
}

/// `tun_origin_forwarding` with the B8 posture pins: a `sfmix -> junos-host`
/// deny (the junos-host-skip pin) and an lo0 filter discarding ICMP (the
/// lo0-still-filters pin). V1/V2 delegate with both off — behavior unchanged.
fn tun_origin_forwarding_opts(
    resp: WgEngine,
    permit_forward: bool,
    junos_host_deny: bool,
    lo0_discard_icmp: bool,
) -> (ForwardingState, u16) {
    let mut snap = wg_outer_mtu_snapshot();
    if permit_forward {
        snap.policies = vec![crate::PolicyRuleSnapshot {
            name: "permit-tun-origin-forward".to_string(),
            from_zone: "sfmix".to_string(),
            to_zone: "sfmix".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "permit".to_string(),
            ..Default::default()
        }];
    }
    if junos_host_deny {
        snap.policies.push(crate::PolicyRuleSnapshot {
            name: "sfmix-no-host".to_string(),
            from_zone: "sfmix".to_string(),
            to_zone: "junos-host".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "deny".to_string(),
            ..Default::default()
        });
    }
    if lo0_discard_icmp {
        snap.filters.push(crate::FirewallFilterSnapshot {
            name: "protect-re".to_string(),
            family: "inet".to_string(),
            terms: vec![crate::FirewallTermSnapshot {
                name: "no-icmp".to_string(),
                protocols: vec!["icmp".to_string()],
                action: "discard".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        });
        snap.flow.lo0_filter_input_v4 = "protect-re".to_string();
    }
    let mut forwarding = build_forwarding_state(&snap);
    let id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    (forwarding, id)
}

/// Shared body for the V1/V2 #10038 cells: fw (10.123.0.1, wg0.0) pings peer
/// (10.123.0.5); the request leaves via the wgN TUN (control thread, no
/// worker session — the install half of #10038). The peer's echo-reply
/// arrives as type-4, is decapped in the worker, and — with the forward +
/// reverse the TUN path SHOULD have published pre-installed here — must be
/// admitted as a solicited reply.
fn run_tun_origin_case_10038(permit_forward: bool) {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding(resp, permit_forward);
    // The two halves of the TUN-originated flow, keyed by parsing (robust to
    // the ICMP ident pseudo-port convention — no hand-built SessionKey).
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let fwd_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let rev_key = inner_flow_key(&reply, PROTO_ICMP).forward_key;
    assert_ne!(fwd_key, rev_key, "request and reply must key differently");

    // The pair the TUN path SHOULD publish (forward: TUN-origin-shaped;
    // reverse: host-bound solicited). Metadata mirrors
    // build_local_origin_tunnel_tx_request (zero policy: self-originated).
    let fwd_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: TUNNEL_LOGICAL_IFINDEX,
            tx_ifindex: 12,
            tunnel_endpoint_id: tun_id,
            next_hop: None,
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let rev_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            local_ifindex: TUNNEL_LOGICAL_IFINDEX,
            egress_ifindex: TUNNEL_LOGICAL_IFINDEX,
            tx_ifindex: TUNNEL_LOGICAL_IFINDEX,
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
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mk_meta = |is_reverse: bool| SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_SFMIX_ZONE_ID,
    egress_zone: TEST_SFMIX_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: 1,
    fabric_ingress: false,
    is_reverse,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None };
    let install_pair = |sessions: &mut SessionTable| {
        assert!(
            sessions.install_with_protocol_with_origin(
                fwd_key.clone(),
                fwd_decision,
                mk_meta(false),
                SessionOrigin::TunOrigin,
                122_000_000_000,
                PROTO_ICMP,
                0,
            ),
            "forward must install"
        );
        assert!(
            sessions.install_with_protocol_with_origin(
                rev_key.clone(),
                rev_decision,
                mk_meta(true),
                SessionOrigin::TunOrigin,
                122_000_000_000,
                PROTO_ICMP,
                0,
            ),
            "reverse must install"
        );
    };

    // Fresh outer record PER RUN: each try_decap consumes its nonce in the
    // responder's replay window, so reusing one record across runs would make
    // every run after the first fail decap as replay (observed while writing
    // this cell: a shared record reds on MISS, not on the HIT arm).
    let ha_state = txn_ha_state();
    let run = |sessions: &mut SessionTable| {
        let mut wire = vec![0u8; 2048];
        let enc = init
            .try_encap(&rpub, &reply, &mut wire)
            .expect("encap reply");
        let frame = outer_frame(&wire[..enc.len], WG_PORT);
        let meta = wiring_meta(frame.len());
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
        txn_run_descriptor_checked(
            &mut binding,
            sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        )
    };

    // CONTROL (passes on base AND after fix): no session → MISS → the
    // ping-less sfmix zone denies at host-inbound. Proves the packet reaches
    // the gate, so the subject's RED is the HIT arm denying, not a fixture
    // that never arrives.
    {
        let mut sessions = SessionTable::new();
        let (batch, dbg) = run(&mut sessions);
        assert_eq!(dbg.session_hit, 0, "control must MISS (no session)");
        assert_eq!(
            batch.host_inbound_denied_packets, 1,
            "control: an unsolicited echo-reply on a ping-less zone must die \
             at host-inbound (fail-closed; this arm is unchanged by #10038)"
        );
    }

    // SUBJECT (RED on base, green after fix): WITH the TUN-origin pair
    // installed, the solicited reply HITS and must be admitted.
    {
        let mut sessions = SessionTable::new();
        install_pair(&mut sessions);
        let (batch, dbg) = run(&mut sessions);
        assert!(
            dbg.session_hit >= 1,
            "the reply must HIT the pre-installed reverse (no HIT = the keys \
             diverge and this cell is vacuous)"
        );
        // C5: pin the post-fix steady state precisely — no revocation, no
        // host-inbound deny, both rows survive, reply delivered. Each assert
        // reds on base (V1 via #9604 revoke, V2 via HIT-deny teardown).
        assert_eq!(
            dbg.policy_revoked_sessions, 0,
            "#10038: the solicited HIT must not revoke the TUN-origin pair"
        );
        assert_eq!(
            batch.host_inbound_denied_packets, 0,
            "#10038: a solicited reply HIT must bypass host-inbound admission \
             (it is admitted by its TUN-origin session, not by the zone's \
             service set)"
        );
        let mut rows = 0usize;
        sessions.iter_with_origin(|_, _, _, _| rows += 1);
        assert_eq!(rows, 2, "#10038: forward + reverse must both survive");
        assert!(
            dbg.local >= 1 || batch.local_delivery_packets >= 1,
            "#10038: the solicited reply must be delivered host-bound"
        );
    }
}

/// #10038 V1 (RED on base via #9604 revocation; pins Part C): no forward-pair
/// permit, so on base the reverse HIT is judged by its forward companion's
/// transit pair (sfmix→sfmix), the default DENY revokes the pair, and the
/// reply dies before host-inbound. After the fix #9604 declines TUN-origin
/// forwards (self-originated runs no policy) and the reply is delivered.
#[test]
fn wg_solicited_reply_revoked_without_tun_origin_gates_10038() {
    run_tun_origin_case_10038(false);
}

/// #10038 V2 (RED on base via host-inbound HIT deny; pins Part B): the
/// forward pair permits, so on base the HIT reaches the LocalDelivery
/// host-inbound re-check, which denies type 0 on the ping-less sfmix zone
/// and tears the session down. After the fix the solicited HIT bypasses
/// admission (forward-companion TUN-origin proof) and is delivered.
#[test]
fn wg_solicited_reply_dies_at_host_inbound_10038() {
    run_tun_origin_case_10038(true);
}

/// #10038 E2E (pins Part A + the production shared-only shape): the forward +
/// reverse come from the PRODUCTION builder (not hand-built) and live ONLY in
/// the shared maps — never installed locally, because forward packets bypass
/// the worker and the forward never materializes. The reply HITS shared, the
/// materialized reverse is exempted via its shared forward companion, and the
/// reply is delivered — with NO tunnel permit (the shared-only path never
/// reaches #9604's companion arm: the lone reverse declines by the
/// pre-existing arm, so this cell is C-insensitive by design).
#[test]
fn wg_tun_origin_builder_to_shared_to_delivery_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding(resp, false);
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let fwd_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let rev_key = inner_flow_key(&reply, PROTO_ICMP).forward_key;

    // The loop's publish path, minus the loop: production parse + build +
    // shared publish.
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ha = txn_ha_state();
    let parsed =
        parse_wg_tun_origin_flow(&request, &forwarding, tun_id).expect("request must parse");
    assert_eq!(
        parsed.flow.forward_key, fwd_key,
        "the builder must key what the worker will HIT, or this E2E is vacuous"
    );
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    let entries =
        build_wg_tun_origin_entries(&parsed, peer_ep, tun_id, &forwarding, &ha, &neighbors, 123)
            .expect("build must succeed");
    assert_eq!(entries.forward.origin, SessionOrigin::TunOrigin);
    assert_eq!(entries.forward.metadata.ingress_ifindex, 0);
    assert_eq!(
        entries.forward.decision.resolution.tunnel_endpoint_id,
        tun_id
    );
    let reverse = entries.reverse.as_ref().expect("reverse must synthesize");
    assert_eq!(
        reverse.decision.resolution.disposition,
        ForwardingDisposition::LocalDelivery
    );
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    // Production publish (not raw shared inserts): the request initiates,
    // so the item-4 gate allows and the pair lands exactly as the burst
    // would publish it.
    assert!(wg_tun_origin_packet_initiates(&parsed));
    let mut dedup_ns = FastMap::<SessionKey, u64>::default();
    let mut tombstones = FastMap::<SessionKey, u64>::default();
    publish_wg_tun_origin_entries(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &mut dedup_ns,
        &mut tombstones,
        &entries,
        true,
        122_000_000_000,
    );

    // The reply through the worker with an EMPTY local table.
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&rpub, &reply, &mut wire)
        .expect("encap reply");
    let frame = outer_frame(&wire[..enc.len], WG_PORT);
    let meta = wiring_meta(frame.len());
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let (batch, dbg) = txn_run_descriptor_inner(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha,
        &frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
    );
    assert!(
        dbg.session_hit >= 1,
        "the reply must HIT the shared reverse (no HIT = the builder keyed \
         something the worker cannot find and this cell is vacuous)"
    );
    assert_eq!(dbg.policy_revoked_sessions, 0, "no revocation on the HIT");
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "the solicited HIT must bypass host-inbound admission"
    );
    assert!(
        dbg.local >= 1 || batch.local_delivery_packets >= 1,
        "the solicited reply must be delivered host-bound"
    );
    // Shared-only pin: the reverse materialized locally, the forward never
    // did (forward packets bypass the worker in production).
    let mut local_keys = Vec::new();
    sessions.iter_with_origin(|key, _, _, _| local_keys.push(key.clone()));
    assert!(
        local_keys.contains(&rev_key),
        "reverse must materialize locally"
    );
    assert!(
        !local_keys.contains(&fwd_key),
        "forward must stay shared-only"
    );
    assert!(
        shared_sessions
            .lock()
            .expect("shared map")
            .contains_key(&fwd_key),
        "the forward must still be in the shared map"
    );
}

// =======================================================================
// #10038 B8 suite: the HIT-exemption boundary pins. V2 (permit, marker pair,
// delivered) is the shared positive control every cell below is shaped
// against — each cell varies ONE dimension (posture, forward shape, or
// arrival) and asserts the resulting verdict.
// =======================================================================

/// Install a solicited-pair shape: the forward half exactly as described
/// (origin/ingress/policy-counter are the discriminator inputs under test),
/// the reverse always the host-bound solicited shape. `install_forward=false`
/// installs the lone reverse (fail-closed pin).
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn install_solicited_pair_10038(
    sessions: &mut SessionTable,
    fwd_key: &SessionKey,
    rev_key: &SessionKey,
    tun_id: u16,
    fwd_origin: SessionOrigin,
    fwd_ingress_ifindex: u32,
    fwd_policy_counter_idx: u32,
    rev_origin: SessionOrigin,
    install_forward: bool,
) {
    let fwd_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: TUNNEL_LOGICAL_IFINDEX,
            tx_ifindex: 12,
            tunnel_endpoint_id: tun_id,
            next_hop: None,
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let rev_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            local_ifindex: TUNNEL_LOGICAL_IFINDEX,
            egress_ifindex: TUNNEL_LOGICAL_IFINDEX,
            tx_ifindex: TUNNEL_LOGICAL_IFINDEX,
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
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mk_meta = |is_reverse: bool, ingress: u32, policy_idx: u32| SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_SFMIX_ZONE_ID,
    egress_zone: TEST_SFMIX_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: ingress,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: 1,
    fabric_ingress: false,
    is_reverse,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: policy_idx,
    policy_counter: None,
    nat_scope_ifindex: None };
    if install_forward {
        assert!(
            sessions.install_with_protocol_with_origin(
                fwd_key.clone(),
                fwd_decision,
                mk_meta(false, fwd_ingress_ifindex, fwd_policy_counter_idx),
                fwd_origin,
                122_000_000_000,
                PROTO_ICMP,
                0,
            ),
            "forward must install"
        );
    }
    assert!(
        sessions.install_with_protocol_with_origin(
            rev_key.clone(),
            rev_decision,
            mk_meta(true, 0, 0),
            rev_origin,
            122_000_000_000,
            PROTO_ICMP,
            0,
        ),
        "reverse must install"
    );
}

/// Encap `inner` (an echo reply — or request — the peer sends) and drive it
/// through the worker once. Fresh outer record per call (see V1/V2).
fn drive_solicited_inner_10038(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    init: &WgEngine,
    rpub: &[u8; 32],
    inner: &[u8],
) -> (BatchCounters, DebugPollCounters) {
    let ha_state = txn_ha_state();
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(rpub, inner, &mut wire).expect("encap inner");
    let frame = outer_frame(&wire[..enc.len], WG_PORT);
    let meta = wiring_meta(frame.len());
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    txn_run_descriptor_checked(
        &mut binding,
        sessions,
        forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    )
}

/// Drive `inner` (an echo reply 5-tuple) as a PLAIN frame arriving on the
/// underlay (reth0.80/wan, ifindex 12) — no WG encap, no decap, so the meta
/// keeps the arrival interface and the packet is FOREIGN to the sfmix
/// TUN-origin pair it HITS by 5-tuple. Fresh binding per call (no flow-cache
/// carryover — the #9519 discipline).
fn drive_spoofed_plain_10038(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    inner: &[u8],
) -> (BatchCounters, DebugPollCounters) {
    let ha_state = txn_ha_state();
    // Exact-size wrap (byte-identical to `inner_flow_key`): the frame parser
    // validates against the IP-declared length, so padding breaks the parse.
    let mut frame = vec![0u8; 14 + inner.len()];
    // #10314: same MAC-guard repair as `outer_frame` — an all-zero unicast
    // destination is PACKET_OTHERHOST and would be recycled pre-L3.
    frame[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14..].copy_from_slice(inner);
    // From `wiring_meta` (same fence/generation/rx fields as every working
    // drive), re-pointed at the plain inner: same arrival interface, ICMP.
    let mut meta = wiring_meta(frame.len());
    meta.l4_offset = 34;
    meta.payload_offset = 34;
    meta.protocol = PROTO_ICMP;
    meta.tcp_flags = 0;
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    txn_run_descriptor_checked(
        &mut binding,
        sessions,
        forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    )
}

fn session_row_count_10038(sessions: &SessionTable) -> usize {
    let mut rows = 0usize;
    sessions.iter_with_origin(|_, _, _, _| rows += 1);
    rows
}

/// #10038 B8 (lo0-preserved): the exemption skips host-inbound admission, NOT
/// the lo0 packet filter. Same V2 shape + an lo0 filter discarding ICMP: the
/// reply HITS, is denied by the filter (`policy_deny`, not
/// `host_inbound_denied`), and the owner session tears down. RED on base (the
/// HIT dies at host-inbound there, so `policy_deny` stays 0).
#[test]
fn wg_solicited_reply_lo0_still_filters_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding_opts(resp, true, false, true);
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let fwd_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let rev_key = inner_flow_key(&reply, PROTO_ICMP).forward_key;
    let mut sessions = SessionTable::new();
    install_solicited_pair_10038(
        &mut sessions,
        &fwd_key,
        &rev_key,
        tun_id,
        SessionOrigin::TunOrigin,
        0,
        0,
        SessionOrigin::TunOrigin,
        true,
    );
    let (batch, dbg) =
        drive_solicited_inner_10038(&forwarding, &mut sessions, &init, &rpub, &reply);
    assert!(dbg.session_hit >= 1, "the reply must HIT the reverse");
    assert_eq!(
        dbg.policy_deny, 1,
        "lo0 discards ICMP: the solicited reply must die by the packet filter"
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "host-inbound admission must be bypassed (it is what is exempted)"
    );
    assert_eq!(
        batch.local_delivery_packets, 0,
        "the reply must not deliver"
    );
    assert_eq!(
        session_row_count_10038(&sessions),
        0,
        "a terminal filter verdict on owner traffic tears the pair down"
    );
}

/// #10038 B8 (spoof-plant negative): a MISS-installed forward
/// (`ForwardFlow`, arrival ingress, admitting policy counter) proves nothing
/// about TUN origin, so the exemption must NOT fire. The forward permit is
/// set, so #9604 passes and the reply reaches host-inbound — which denies it
/// on the ping-less zone. Guard cell: green on base AND after the fix (it
/// reds only if the exemption over-fires — see the predicate-weakening
/// mutation in docs/log/10038.md).
#[test]
fn wg_spoof_plant_forward_does_not_exempt_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding_opts(resp, true, false, false);
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let fwd_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let rev_key = inner_flow_key(&reply, PROTO_ICMP).forward_key;
    let mut sessions = SessionTable::new();
    // The plant shape: a forward-tuple packet that arrived tunnel-side and
    // MISS-installed (arrival = tunnel logical 400, admitting policy 1).
    install_solicited_pair_10038(
        &mut sessions,
        &fwd_key,
        &rev_key,
        tun_id,
        SessionOrigin::ForwardFlow,
        400,
        1,
        SessionOrigin::ReverseFlow,
        true,
    );
    let (batch, dbg) =
        drive_solicited_inner_10038(&forwarding, &mut sessions, &init, &rpub, &reply);
    assert!(dbg.session_hit >= 1, "the reply must HIT the reverse");
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "a plant forward proves no TUN origin: the reply must die at host-inbound"
    );
    assert_eq!(
        batch.local_delivery_packets, 0,
        "the reply must not deliver"
    );
}

/// #10038 B8 (junos-host pin): the exemption skips the junos-host re-check
/// too (self-originated runs no junos-host policy either). Same V2 shape +
/// a `sfmix -> junos-host` deny: the reply is STILL delivered, with no
/// policy deny. RED on base (dies at host-inbound); the targeted mutation
/// (restore the junos gate only) reds via `policy_deny`, proving the deny
/// rule matches and this cell is non-vacuous.
#[test]
fn wg_solicited_reply_skips_junos_host_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding_opts(resp, true, true, false);
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let fwd_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let rev_key = inner_flow_key(&reply, PROTO_ICMP).forward_key;
    let mut sessions = SessionTable::new();
    install_solicited_pair_10038(
        &mut sessions,
        &fwd_key,
        &rev_key,
        tun_id,
        SessionOrigin::TunOrigin,
        0,
        0,
        SessionOrigin::TunOrigin,
        true,
    );
    let (batch, dbg) =
        drive_solicited_inner_10038(&forwarding, &mut sessions, &init, &rpub, &reply);
    assert!(dbg.session_hit >= 1, "the reply must HIT the reverse");
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "host-inbound admission must be bypassed"
    );
    assert_eq!(dbg.policy_deny, 0, "the junos-host deny must be skipped");
    assert_eq!(dbg.policy_revoked_sessions, 0, "no revocation on the HIT");
    assert_eq!(
        session_row_count_10038(&sessions),
        2,
        "both rows must survive"
    );
    assert!(
        dbg.local >= 1 || batch.local_delivery_packets >= 1,
        "the solicited reply must be delivered despite the junos-host deny"
    );
}

/// #10038 B8 (tightening pin — forward-dies): a FORWARD host-bound HIT still
/// faces the every-hit host-inbound re-check (tightening voids nothing for
/// forwards). An echo request to the firewall HITS its hand-installed forward
/// LocalDelivery entry and dies at host-inbound on the ping-less zone.
/// Green on base AND after (control half of the tightening pair).
#[test]
fn wg_host_bound_forward_still_faces_host_inbound_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, _tun_id) = tun_origin_forwarding_opts(resp, true, false, false);
    // An echo REQUEST to the firewall's own WG address.
    let request = icmp_echo_inner_v4(8, PEER, FW, IDENT, 1);
    let req_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let mut sessions = SessionTable::new();
    // Its MISS-installed forward shape: host-bound, non-reverse, arrival =
    // tunnel logical, admitted by policy 1.
    assert!(
        sessions.install_with_protocol_with_origin(
            req_key,
            SessionDecision {
                resolution: ForwardingResolution {
                    disposition: ForwardingDisposition::LocalDelivery,
                    local_ifindex: TUNNEL_LOGICAL_IFINDEX,
                    egress_ifindex: TUNNEL_LOGICAL_IFINDEX,
                    tx_ifindex: TUNNEL_LOGICAL_IFINDEX,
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
                nat: NatDecision::default(),
                install_table_domain: 0,
                install_table_check: 0,
            },
            SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false,
                ingress_zone: TEST_SFMIX_ZONE_ID,
                egress_zone: TEST_SFMIX_ZONE_ID,
                ingress_zone_check: 0,
                egress_zone_check: 0,
                ingress_ifindex: 400,
                ingress_vlan_id: 0,
                forward_ingress_vlan_id: None,
                owner_rg_id: 1,
                fabric_ingress: false,
                is_reverse: false,
                nat64_reverse: None,
                log_session_init: false,
                log_session_close: false,
                policy_id: 0,
                inactivity_timeout_ns: None,
                policy_counter_idx: 1,
                policy_counter: None,
            nat_scope_ifindex: None,
            },
            SessionOrigin::ForwardFlow,
            122_000_000_000,
            PROTO_ICMP,
            0,
        ),
        "forward must install"
    );
    let (batch, dbg) =
        drive_solicited_inner_10038(&forwarding, &mut sessions, &init, &rpub, &request);
    assert!(dbg.session_hit >= 1, "the request must HIT the forward");
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "a forward host-bound HIT must still face host-inbound (tightening intact)"
    );
    assert_eq!(
        batch.local_delivery_packets, 0,
        "the request must not deliver"
    );
    assert_eq!(
        session_row_count_10038(&sessions),
        0,
        "owner teardown on the denied HIT"
    );
    // Reverse-survives half: the V2 shape delivers (full asserts inside).
    run_tun_origin_case_10038(true);
}

/// #10038 B8 (lone-reverse pin): a reverse with NO forward anywhere fails
/// closed — the exemption needs forward-companion TUN-origin proof. Guard
/// cell: green on base AND after (reds only if lone reverses are exempted).
#[test]
fn wg_lone_reverse_without_forward_denies_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding_opts(resp, true, false, false);
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let fwd_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let rev_key = inner_flow_key(&reply, PROTO_ICMP).forward_key;
    let mut sessions = SessionTable::new();
    install_solicited_pair_10038(
        &mut sessions,
        &fwd_key,
        &rev_key,
        tun_id,
        SessionOrigin::TunOrigin,
        0,
        0,
        SessionOrigin::TunOrigin,
        false,
    );
    let (batch, dbg) =
        drive_solicited_inner_10038(&forwarding, &mut sessions, &init, &rpub, &reply);
    assert!(dbg.session_hit >= 1, "the reply must HIT the reverse");
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "with no forward companion the exemption must not fire"
    );
    assert_eq!(
        batch.local_delivery_packets, 0,
        "the reply must not deliver"
    );
}

/// #10038 B8 (fragments residual): a non-first fragment of the solicited
/// reply carries no session key (flowless arm), so the exemption — which is
/// keyed on the reverse HIT — cannot apply. Explicit residual: fragmented
/// solicited replies stay denied, and the pair is untouched (no key, no
/// teardown). Guard cell: green on base AND after.
#[test]
fn wg_fragmented_solicited_reply_stays_denied_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding_opts(resp, true, false, false);
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let fwd_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let rev_key = inner_flow_key(&reply, PROTO_ICMP).forward_key;
    let mut sessions = SessionTable::new();
    install_solicited_pair_10038(
        &mut sessions,
        &fwd_key,
        &rev_key,
        tun_id,
        SessionOrigin::TunOrigin,
        0,
        0,
        SessionOrigin::TunOrigin,
        true,
    );
    // The reply with a non-zero fragment offset (bytes 6..8 of the inner IP
    // header) + a recomputed header checksum — flowless by construction.
    let mut frag = reply.clone();
    frag[7] = 0x01;
    frag[10..12].copy_from_slice(&[0, 0]);
    let ip_sum = crate::afxdp::frame::checksum::checksum16(&frag[..20]);
    frag[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    let (batch, dbg) = drive_solicited_inner_10038(&forwarding, &mut sessions, &init, &rpub, &frag);
    assert_eq!(
        dbg.session_hit, 0,
        "a non-first fragment is flowless: no HIT"
    );
    assert_eq!(
        batch.local_delivery_packets, 0,
        "the fragment must not deliver"
    );
    assert_eq!(
        session_row_count_10038(&sessions),
        2,
        "the flowless deny must not tear down the pair it cannot key"
    );
}

/// #10038 B8 (GRE-shaped, no permit — pins Part C on production GRE): GRE
/// local-origin publishes shared AND UpsertLocals the pair to every worker,
/// so a GRE TUN-origin forward is LOCALLY present — and #9604 would judge it
/// by its transit pair and revoke on a default-deny box. This cell builds
/// the pair with the REAL GRE builder, installs it through the UpsertLocal
/// path, and delivers the reply with NO tunnel permit. RED on base (revoke).
#[test]
fn gre_tun_origin_pair_needs_no_permit_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    const GRE_TUN_ID: u16 = 2;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    // One forwarding for both halves: the WG row (reply decap vehicle) plus
    // a GRE row and the outer next-hop neighbor the GRE builder needs for a
    // ForwardCandidate outer. #13980: the GRE outer-RG map is derived at
    // snapshot-build time, so the GRE row must exist before
    // `build_forwarding_state`; appending keeps ifindex 400's first claimant
    // (the WG row) in the by-ifindex index.
    let mut snap = wg_outer_mtu_snapshot();
    snap.neighbors.push(crate::NeighborSnapshot {
        interface: "reth0.80".to_string(),
        ifindex: 12,
        family: "inet".to_string(),
        ip: "172.16.80.1".to_string(),
        mac: "00:11:22:33:44:55".to_string(),
        state: "reachable".to_string(),
        router: true,
        ..Default::default()
    });
    snap.tunnel_endpoints
        .push(crate::protocol::snapshot::TunnelEndpointSnapshot {
            id: GRE_TUN_ID,
            interface: "wg0.0".to_string(),
            linux_name: "wg0".to_string(),
            ifindex: TUNNEL_LOGICAL_IFINDEX,
            zone: "sfmix".to_string(),
            redundancy_group: 1,
            mtu: 1420,
            mode: "gre".to_string(),
            outer_family: "inet".to_string(),
            source: "172.16.80.8".to_string(),
            destination: "203.0.113.7".to_string(),
            ttl: 64,
            transport_table: "inet.0".to_string(),
            ..Default::default()
        });
    let mut forwarding = build_forwarding_state(&snap);
    let wg_id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding
        .wg_engines
        .insert(wg_id, std::sync::Arc::new(resp));
    // The pair from the REAL GRE builder (not hand-built).
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    // Real-time-active HA: the GRE builder stamps against the live clock
    // (`monotonic_nanos`), so the t=123 fixture lease (`txn_ha_state`) reads
    // expired and the build enforces HAInactive. Same shape as the GRE
    // builder cells (`active_ha_runtime`), inlined (that helper lives in
    // `frame::tests_support`, outside this module's reach).
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = BTreeMap::from([(
        1,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: now_secs,
            lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
        },
    )]);
    let ike = crate::afxdp::forwarding::IkeExchangeTable::new();
    let plan = crate::afxdp::tunnel::build_local_origin_tunnel_tx_request(
        &request,
        GRE_TUN_ID,
        &forwarding,
        &ha,
        &neighbors,
        &ike,
    )
    .expect("GRE builder must succeed");
    let gre_forward = plan
        .session_entry
        .as_ref()
        .expect("owned GRE source must publish");
    assert_eq!(
        gre_forward.key,
        inner_flow_key(&request, PROTO_ICMP).forward_key,
        "the GRE builder must key what the worker will HIT"
    );
    // The UpsertLocal install path (what the GRE loop enqueues per worker).
    let mut sessions = SessionTable::new();
    let now_ns = 122_000_000_000u64;
    assert!(
        sessions.upsert_synced_with_origin(gre_forward.clone().into_session_install(now_ns), true,),
        "GRE forward must install via the UpsertLocal path"
    );
    let gre_reverse = plan.reverse_session_entry.clone().expect("GRE reverse");
    assert_eq!(
        (
            gre_reverse.decision.install_table_domain,
            gre_reverse.decision.install_table_check,
        ),
        (0, 0),
        "the default-instance reverse remains unstamped"
    );
    assert!(
        sessions.upsert_synced_with_origin(gre_reverse.into_session_install(now_ns), true),
        "GRE reverse must install via the UpsertLocal path"
    );
    // The reply arrives (WG decap vehicle — session keys are tunnel-agnostic)
    // with NO tunnel permit anywhere in the forwarding.
    let (batch, dbg) =
        drive_solicited_inner_10038(&forwarding, &mut sessions, &init, &rpub, &reply);
    assert!(dbg.session_hit >= 1, "the reply must HIT the reverse");
    assert_eq!(
        dbg.policy_revoked_sessions, 0,
        "the locally-present GRE TUN-origin forward must be declined, not revoked"
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "the solicited HIT must bypass host-inbound admission"
    );
    assert_eq!(
        session_row_count_10038(&sessions),
        2,
        "both rows must survive"
    );
    assert!(
        dbg.local >= 1 || batch.local_delivery_packets >= 1,
        "the GRE solicited reply must be delivered"
    );
}

/// Parent-review item 6 (GRE twin): the REAL GRE builder on a VRF stamps
/// domain 7 AND synthesizes a LocalDelivery reverse against the tunnel's
/// instance table (not NoRoute against inet.0); the pair installs via
/// UpsertLocal and the reply delivers with no tunnel permit. RED without
/// the table-scoped synthesis (NoRoute reverse → no LocalDelivery HIT).
#[test]
fn gre_tun_origin_vrf_reverse_resolves_local_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    const GRE_TUN_ID: u16 = 2;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces
        .iter_mut()
        .find(|i| i.ifindex == TUNNEL_LOGICAL_IFINDEX)
        .expect("wg0.0 row")
        .routing_instance = "cust".to_string();
    snap.interfaces
        .iter_mut()
        .find(|i| i.ifindex == TUNNEL_LOGICAL_IFINDEX)
        .expect("wg0.0 row")
        .routing_domain = 7;
    snap.neighbors.push(crate::NeighborSnapshot {
        interface: "reth0.80".to_string(),
        ifindex: 12,
        family: "inet".to_string(),
        ip: "172.16.80.1".to_string(),
        mac: "00:11:22:33:44:55".to_string(),
        state: "reachable".to_string(),
        router: true,
        ..Default::default()
    });
    snap.tunnel_endpoints
        .push(crate::protocol::snapshot::TunnelEndpointSnapshot {
            id: GRE_TUN_ID,
            interface: "wg0.0".to_string(),
            linux_name: "wg0".to_string(),
            ifindex: TUNNEL_LOGICAL_IFINDEX,
            zone: "sfmix".to_string(),
            redundancy_group: 1,
            mtu: 1420,
            mode: "gre".to_string(),
            outer_family: "inet".to_string(),
            source: "172.16.80.8".to_string(),
            destination: "203.0.113.7".to_string(),
            ttl: 64,
            transport_table: "inet.0".to_string(),
            ..Default::default()
        });
    let mut forwarding = build_forwarding_state(&snap);
    let wg_id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding
        .wg_engines
        .insert(wg_id, std::sync::Arc::new(resp));
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = BTreeMap::from([(
        1,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: now_secs,
            lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
        },
    )]);
    let ike = crate::afxdp::forwarding::IkeExchangeTable::new();
    let plan = crate::afxdp::tunnel::build_local_origin_tunnel_tx_request(
        &request,
        GRE_TUN_ID,
        &forwarding,
        &ha,
        &neighbors,
        &ike,
    )
    .expect("GRE builder must succeed");
    let gre_forward = plan
        .session_entry
        .as_ref()
        .expect("owned GRE source must publish");
    assert_eq!(
        gre_forward.key.routing_domain, 7,
        "the GRE builder must stamp the VRF domain"
    );
    let (cust_domain, cust_check) = crate::session::install_table_identity("cust");
    let cust_table = forwarding
        .install_tables
        .get(&cust_domain)
        .expect("the fixture must contain the cust install-table row");
    assert_eq!(cust_table.h2, cust_check);
    assert_eq!(cust_table.v4.as_deref(), Some("cust.inet.0"));
    let mut without_cust = forwarding.clone();
    without_cust.install_tables.remove(&cust_domain);
    let resolved = crate::afxdp::session_glue::lookup_forwarding_resolution_for_session(
        &without_cust,
        &neighbors,
        &crate::afxdp::SessionFlow {
            forward_key: gre_forward.key.clone(),
            src_ip: IpAddr::V4(FW.into()),
            dst_ip: IpAddr::V4(PEER.into()),
        },
        gre_forward.decision,
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate,
        "missing the inner cust install table must not suppress endpoint-pinned GRE resolution"
    );
    assert_eq!(resolved.tunnel_endpoint_id, GRE_TUN_ID);
    assert_eq!(resolved.egress_ifindex, TUNNEL_LOGICAL_IFINDEX);
    assert_eq!(
        (
            gre_forward.decision.install_table_domain,
            gre_forward.decision.install_table_check,
        ),
        (0, 0),
        "the forward remains endpoint-pinned and table-free"
    );
    let gre_reverse = plan.reverse_session_entry.clone().expect("GRE reverse");
    assert_eq!(
        (
            gre_reverse.decision.install_table_domain,
            gre_reverse.decision.install_table_check,
        ),
        crate::session::install_table_identity("cust"),
        "the VRF reverse must retain its validated table identity for stale re-resolve"
    );
    assert_eq!(
        gre_reverse.decision.resolution.disposition,
        ForwardingDisposition::LocalDelivery,
        "the VRF reverse must resolve LocalDelivery against the instance table"
    );
    let mut sessions = SessionTable::new();
    let now_ns = 122_000_000_000u64;
    assert!(
        sessions.upsert_synced_with_origin(gre_forward.clone().into_session_install(now_ns), true,),
        "GRE forward must install via the UpsertLocal path"
    );
    assert!(
        sessions.upsert_synced_with_origin(gre_reverse.into_session_install(now_ns), true),
        "GRE reverse must install via the UpsertLocal path"
    );
    let (batch, dbg) =
        drive_solicited_inner_10038(&forwarding, &mut sessions, &init, &rpub, &reply);
    assert!(dbg.session_hit >= 1, "the reply must HIT the reverse");
    assert_eq!(
        dbg.policy_revoked_sessions, 0,
        "the VRF GRE TUN-origin forward must be declined, not revoked"
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "the VRF solicited HIT must bypass host-inbound admission"
    );
    assert!(
        dbg.local >= 1 || batch.local_delivery_packets >= 1,
        "the VRF GRE solicited reply must be delivered"
    );
}

/// #10038 parent-review (GPT-1 + SPARK-B1): the exemption is Owner-only. A
/// foreign arrival spoofing a live TUN-origin reply 5-tuple HITS the reverse
/// (the session lookup is zoneless) but must NOT bypass host-inbound — no WG
/// decap ever authenticated it. Control leg (owner, via decap) delivers;
/// subject leg (same 5-tuple, plain, wan arrival) dies at host-inbound with
/// the pair intact. RED without the `foreign_arrival_zone.is_none()` conjunct
/// (the spoof delivers).
#[test]
fn wg_foreign_spoof_reply_gets_no_exemption_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding_opts(resp, true, false, false);
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let fwd_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let rev_key = inner_flow_key(&reply, PROTO_ICMP).forward_key;
    let mut sessions = SessionTable::new();
    install_solicited_pair_10038(
        &mut sessions,
        &fwd_key,
        &rev_key,
        tun_id,
        SessionOrigin::TunOrigin,
        0,
        0,
        SessionOrigin::TunOrigin,
        true,
    );
    // Control: the decapped (owner) reply is exempt and delivered.
    let (batch_o, dbg_o) =
        drive_solicited_inner_10038(&forwarding, &mut sessions, &init, &rpub, &reply);
    assert!(dbg_o.session_hit >= 1, "control must HIT the reverse");
    assert_eq!(
        batch_o.host_inbound_denied_packets, 0,
        "control: the owner reply must bypass host-inbound admission"
    );
    assert!(
        dbg_o.local >= 1 || batch_o.local_delivery_packets >= 1,
        "control: the owner reply must be delivered"
    );
    // Subject: the same 5-tuple, plain, arriving foreign (wan).
    let (batch_f, dbg_f) = drive_spoofed_plain_10038(&forwarding, &mut sessions, &reply);
    assert!(
        dbg_f.session_hit >= 1,
        "the spoof must HIT the reverse (zoneless lookup) — no HIT means this cell is vacuous"
    );
    assert_eq!(
        batch_f.host_inbound_denied_packets, 1,
        "a foreign arrival must face host-inbound admission, never the exemption"
    );
    assert_eq!(
        batch_f.local_delivery_packets, 0,
        "the unauthenticated spoof must not deliver"
    );
    assert_eq!(
        session_row_count_10038(&sessions),
        2,
        "the refusal drops the packet, not the session"
    );
}

/// Parent-review item 4 (through-Part-A tightening): a kernel echo RESPONSE
/// (firewall→peer type 0) run through the PRODUCTION parse+build+publish
/// must create NO exempting state — and a subsequent peer echo REQUEST on a
/// stateless worker (empty local table, production shared maps wired) must
/// MISS and face host-inbound admission, never ride a solicited exemption.
/// RED without the create gate (the response publishes a TUN-origin pair
/// whose reverse admits the request).
#[test]
fn wg_tun_origin_response_creates_no_exempting_state_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding(resp, true);
    // The kernel's answer to an admitted inbound request, read from the TUN.
    let response = icmp_echo_inner_v4(0, FW, PEER, IDENT, 1);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ha = txn_ha_state();
    let parsed =
        parse_wg_tun_origin_flow(&response, &forwarding, tun_id).expect("response must parse");
    assert!(
        !wg_tun_origin_packet_initiates(&parsed),
        "an echo reply is response-shaped"
    );
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    let entries =
        build_wg_tun_origin_entries(&parsed, peer_ep, tun_id, &forwarding, &ha, &neighbors, 123)
            .expect("build must succeed");
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let mut dedup = FastMap::<SessionKey, u64>::default();
    let mut tombstones = FastMap::<SessionKey, u64>::default();
    publish_wg_tun_origin_entries(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &mut dedup,
        &mut tombstones,
        &entries,
        false,
        122_000_000_000,
    );
    assert!(
        shared_sessions.lock().expect("shared map").is_empty(),
        "a response must not create shared TUN-origin state"
    );
    // The peer's next echo REQUEST on a stateless worker: MISS + deny.
    let request = icmp_echo_inner_v4(8, PEER, FW, IDENT, 1);
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&rpub, &request, &mut wire)
        .expect("encap request");
    let frame = outer_frame(&wire[..enc.len], WG_PORT);
    let meta = wiring_meta(frame.len());
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let (batch, dbg) = txn_run_descriptor_inner(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha,
        &frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "with no TUN-origin state, the inbound request must face host-inbound admission"
    );
    assert_eq!(
        batch.local_delivery_packets, 0,
        "the inbound request must not deliver as a solicited reply"
    );
    assert_eq!(
        dbg.session_hit, 0,
        "nothing to HIT — the response created nothing"
    );
}

/// Parent-review item 2 (post-idle lifecycle): a TUN-origin pair published
/// through production publish delivers its reply; after the publisher-owned
/// idle sweep (21s, fake clock) the pair is gone and a late reply on a
/// stateless worker MISSES and faces host-inbound admission. RED without
/// the sweep's delete (the late reply still HITS shared and delivers).
#[test]
fn wg_tun_origin_swept_pair_faces_gates_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    const T0: u64 = 100_000_000_000;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding(resp, true);
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ha = txn_ha_state();
    let parsed =
        parse_wg_tun_origin_flow(&request, &forwarding, tun_id).expect("request must parse");
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    let entries =
        build_wg_tun_origin_entries(&parsed, peer_ep, tun_id, &forwarding, &ha, &neighbors, 123)
            .expect("build must succeed");
    let fwd_key = entries.forward.key.clone();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let mut dedup = FastMap::<SessionKey, u64>::default();
    let mut tombstones = FastMap::<SessionKey, u64>::default();
    let mut last_sweep = 0u64;
    publish_wg_tun_origin_entries(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &mut dedup,
        &mut tombstones,
        &entries,
        true,
        T0,
    );
    assert!(
        shared_sessions
            .lock()
            .expect("shared map")
            .contains_key(&fwd_key)
    );
    // Pre-sweep control: the reply HITS shared and delivers.
    let drive_reply = |sessions: &mut SessionTable| {
        let mut wire = vec![0u8; 2048];
        let enc = init
            .try_encap(&rpub, &reply, &mut wire)
            .expect("encap reply");
        let frame = outer_frame(&wire[..enc.len], WG_PORT);
        let meta = wiring_meta(frame.len());
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
        let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
        txn_run_descriptor_inner(
            &mut binding,
            sessions,
            &forwarding,
            &ha,
            &frame,
            meta,
            &local_tunnel_deliveries,
            &shared_sessions,
            None,
        )
    };
    let mut sessions = SessionTable::new();
    let (batch_pre, dbg_pre) = drive_reply(&mut sessions);
    assert!(dbg_pre.session_hit >= 1, "control must HIT the shared pair");
    assert!(
        dbg_pre.local >= 1 || batch_pre.local_delivery_packets >= 1,
        "control: the reply must deliver before the sweep"
    );
    // Idle 21s: the sweep deletes the pair (tombstone kept for resume).
    sweep_wg_tun_origin_idle(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &mut tombstones,
        &mut last_sweep,
        T0 + 21_000_000_000,
    );
    assert!(shared_sessions.lock().expect("shared map").is_empty());
    // Late reply on a stateless worker (fresh table — never materialized):
    // MISS + host-inbound deny, never a solicited delivery.
    let mut cold_sessions = SessionTable::new();
    let (batch_post, dbg_post) = drive_reply(&mut cold_sessions);
    assert_eq!(dbg_post.session_hit, 0, "the swept pair must not HIT");
    assert_eq!(
        batch_post.host_inbound_denied_packets, 1,
        "the late reply must face host-inbound admission"
    );
    assert_eq!(
        batch_post.local_delivery_packets, 0,
        "the late reply must not deliver"
    );
}

/// #10038 Part C forward arm: a tunnel-side forward-tuple packet
/// (peer-spoofed or reflected — same 5-tuple as the TUN-origin forward)
/// HITS the forward entry and must be DECLINED, not judged-and-revoked:
/// self-originated runs no zone policy, so there is no admitting pair to
/// re-derive. No-permit box (the V1 posture); the pair must survive
/// intact. RED with only the forward arm reverted (revoke + teardown).
#[test]
fn wg_tun_origin_forward_tuple_hit_declines_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding(resp, false);
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    let fwd_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let rev_key = inner_flow_key(&reply, PROTO_ICMP).forward_key;
    let mut sessions = SessionTable::new();
    install_solicited_pair_10038(
        &mut sessions,
        &fwd_key,
        &rev_key,
        tun_id,
        SessionOrigin::TunOrigin,
        0,
        0,
        SessionOrigin::TunOrigin,
        true,
    );
    // The forward tuple itself, arriving tunnel-side (decap): HITS forward.
    let (batch, dbg) =
        drive_solicited_inner_10038(&forwarding, &mut sessions, &init, &rpub, &request);
    assert!(
        dbg.session_hit >= 1,
        "the forward tuple must HIT the forward entry"
    );
    assert_eq!(
        dbg.policy_revoked_sessions, 0,
        "a TUN-origin forward HIT must decline revalidation, not revoke"
    );
    assert_eq!(
        session_row_count_10038(&sessions),
        2,
        "the decline must leave the pair intact (no teardown, no poison)"
    );
    let _ = batch;
}

/// Parent-review item 5 (preservation): the shared-only twin of the
/// forward-arm cell. The pair comes from the PRODUCTION build+publish;
/// the tunnel-side forward tuple HITS shared, materializes locally, and
/// the materialized forward must KEEP `TunOrigin` (else the decline
/// below stops matching and the HIT revokes). Pins
/// `materialized_shared_hit_origin` preservation behaviorally.
#[test]
fn wg_tun_origin_shared_forward_hit_keeps_provenance_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let (forwarding, tun_id) = tun_origin_forwarding(resp, false);
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let fwd_key = inner_flow_key(&request, PROTO_ICMP).forward_key;
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ha = txn_ha_state();
    let parsed =
        parse_wg_tun_origin_flow(&request, &forwarding, tun_id).expect("request must parse");
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    let entries =
        build_wg_tun_origin_entries(&parsed, peer_ep, tun_id, &forwarding, &ha, &neighbors, 123)
            .expect("build must succeed");
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let mut dedup = FastMap::<SessionKey, u64>::default();
    let mut tombstones = FastMap::<SessionKey, u64>::default();
    publish_wg_tun_origin_entries(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &mut dedup,
        &mut tombstones,
        &entries,
        true,
        122_000_000_000,
    );
    // The forward tuple through the worker with an EMPTY local table.
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&rpub, &request, &mut wire)
        .expect("encap forward tuple");
    let frame = outer_frame(&wire[..enc.len], WG_PORT);
    let meta = wiring_meta(frame.len());
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let (batch, dbg) = txn_run_descriptor_inner(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha,
        &frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
    );
    assert!(dbg.session_hit >= 1, "the forward tuple must HIT shared");
    assert_eq!(
        dbg.policy_revoked_sessions, 0,
        "the materialized forward HIT must decline, not revoke"
    );
    let (_, _, fwd_origin) = sessions
        .entry_with_origin(&fwd_key)
        .expect("the forward must materialize locally");
    assert_eq!(
        fwd_origin,
        SessionOrigin::TunOrigin,
        "materialization must preserve TUN provenance"
    );
    let _ = batch;
}

/// Parent-review item 6 (SPARK-A2): the fix works end-to-end on a VRF, not
/// just domain 0. The tunnel egress interface sits in routing domain 7;
/// the builder stamps 7 (unit-pinned), the worker stamps 7 at stage 9b,
/// and the reply HITS the shared domain-7 pair and delivers. Any stamp
/// divergence (either side 0) key-mismatches into a MISS and reds — the
/// domain asserts below are what make that non-vacuous. (Mismatch
/// fails closed by key construction; this cell pins the positive path.)
#[test]
fn wg_tun_origin_domain_vrf_hit_delivers_10038() {
    const FW: [u8; 4] = [10, 123, 0, 1];
    const PEER: [u8; 4] = [10, 123, 0, 5];
    const IDENT: u16 = 0x3857;
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, rpub) = established_pair(allowed.clone(), allowed);
    // Domain-bearing forwarding: wg0.0 in routing instance cust/domain 7.
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces
        .iter_mut()
        .find(|i| i.ifindex == TUNNEL_LOGICAL_IFINDEX)
        .expect("wg0.0 row")
        .routing_instance = "cust".to_string();
    snap.interfaces
        .iter_mut()
        .find(|i| i.ifindex == TUNNEL_LOGICAL_IFINDEX)
        .expect("wg0.0 row")
        .routing_domain = 7;
    let mut forwarding = build_forwarding_state(&snap);
    let tun_id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding
        .wg_engines
        .insert(tun_id, std::sync::Arc::new(resp));
    let request = icmp_echo_inner_v4(8, FW, PEER, IDENT, 1);
    let reply = icmp_echo_inner_v4(0, PEER, FW, IDENT, 1);
    // Production parse + build + publish (the loop's path, minus the loop).
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let ha = txn_ha_state();
    let parsed =
        parse_wg_tun_origin_flow(&request, &forwarding, tun_id).expect("request must parse");
    assert_eq!(
        parsed.flow.forward_key.routing_domain, 7,
        "the builder must stamp the tunnel egress interface's domain"
    );
    let peer_ep: std::net::SocketAddr = "203.0.113.7:51820".parse().unwrap();
    let entries =
        build_wg_tun_origin_entries(&parsed, peer_ep, tun_id, &forwarding, &ha, &neighbors, 123)
            .expect("build must succeed");
    let fwd_key = entries.forward.key.clone();
    let rev_key = crate::session::reverse_session_key(&fwd_key, entries.forward.decision.nat);
    assert_eq!(rev_key.routing_domain, 7, "the pair must live in domain 7");
    assert_eq!(
        (
            entries
                .reverse
                .as_ref()
                .expect("reverse")
                .decision
                .install_table_domain,
            entries
                .reverse
                .as_ref()
                .expect("reverse")
                .decision
                .install_table_check,
        ),
        crate::session::install_table_identity("cust"),
        "the shared VRF reverse must retain its validated table identity for stale re-resolve"
    );
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let mut dedup = FastMap::<SessionKey, u64>::default();
    let mut tombstones = FastMap::<SessionKey, u64>::default();
    publish_wg_tun_origin_entries(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &mut dedup,
        &mut tombstones,
        &entries,
        true,
        122_000_000_000,
    );
    // The reply through the worker with an EMPTY local table.
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&rpub, &reply, &mut wire)
        .expect("encap reply");
    let frame = outer_frame(&wire[..enc.len], WG_PORT);
    let meta = wiring_meta(frame.len());
    assert!(
        crate::afxdp::forwarding::ingress_destination_mac_accepted(
            &forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            &frame,
        ),
        "fixture MAC must match the WAN underlay before VRF WG decap"
    );
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = std::sync::Arc::<str>::from("ge-0-0-2.80");
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let (batch, dbg) = txn_run_descriptor_inner(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha,
        &frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
    );
    assert!(
        dbg.session_hit >= 1,
        "the reply must HIT the shared domain-7 reverse (a stamp divergence MISSes here)"
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "the VRF solicited HIT must bypass host-inbound admission"
    );
    assert!(
        dbg.local >= 1 || batch.local_delivery_packets >= 1,
        "the VRF solicited reply must be delivered host-bound"
    );
    let mut local_keys = Vec::new();
    sessions.iter_with_origin(|key, _, _, _| local_keys.push(key.clone()));
    assert!(
        local_keys.contains(&rev_key),
        "the domain-7 reverse must materialize locally"
    );
}

// ---------------------------------------------------------------------------
// #13663: the outer input filter must gate decap BEFORE any AEAD/state effect.
// A filter-denied outer must not consume replay, bump decap counters, or roam
// the peer endpoint — on data, keepalive, and malformed-inner records alike.
// The deny callback mirrors the poll-loop production closure, which returns
// false exactly when enforce_tunnel_outer_input_filter rejects the outer.
// ---------------------------------------------------------------------------

#[test]
fn worker_decap_input_filter_denied_data_has_no_state_effect_13663() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let (forwarding, id) = forwarding_with_engine(resp);
    let engine = std::sync::Arc::clone(&forwarding.wg_engines[&id]);
    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&resp_pub, &inner, &mut wire)
        .expect("initiator encap");
    let frame = outer_frame_from(&wire[..enc.len], WG_PORT, ROAMED_OUTER, ROAMED_SPORT);
    let meta = outer_meta(frame.len());
    let scratch = WgWorkerScratch::new(4096);
    let mut rejected = false;
    assert!(
        super::decap::try_wg_decap_from_frame_with_input_filter(
            &frame,
            meta,
            &forwarding,
            &scratch,
            &mut |_, _| false,
            &mut rejected,
        )
        .is_none()
    );
    assert!(
        rejected,
        "#13663: denied outer must set input_filter_rejected"
    );
    assert_eq!(
        engine.counters().decap_packets.load(Ordering::Relaxed),
        0,
        "#13663: denied outer must not decap"
    );
    assert_eq!(
        decap_outcomes_observed(&engine),
        0,
        "#13663: denied outer must not touch replay/counters"
    );
    assert_eq!(
        engine.take_worker_observed_endpoint(&init_pub),
        None,
        "#13663: denied outer must not roam the endpoint"
    );
    // Replay untouched: the same record decaps under an allowing filter.
    let mut rejected2 = false;
    let decapped = super::decap::try_wg_decap_from_frame_with_input_filter(
        &frame,
        meta,
        &forwarding,
        &scratch,
        &mut |_, _| true,
        &mut rejected2,
    )
    .expect("#13663: denied attempt must leave replay unconsumed");
    assert!(!rejected2);
    assert_eq!(&decapped.frame[14..], &inner[..]);
    assert_eq!(
        engine.take_worker_observed_endpoint(&init_pub),
        Some(std::net::SocketAddr::from((ROAMED_OUTER, ROAMED_SPORT))),
        "#13663: allowed outer still roams"
    );
}

#[test]
fn worker_decap_input_filter_denied_keepalive_and_malformed_do_not_roam_13663() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) = established_pair(allowed.clone(), allowed.clone());
    let (forwarding, id) = forwarding_with_engine(resp);
    let engine = std::sync::Arc::clone(&forwarding.wg_engines[&id]);
    let scratch = WgWorkerScratch::new(4096);
    // Keepalive leg.
    let mut wire = vec![0u8; 2048];
    let enc = init
        .create_keepalive(&resp_pub, &mut wire)
        .expect("initiator keepalive");
    let frame = outer_frame_from(&wire[..enc.len], WG_PORT, ROAMED_OUTER, ROAMED_SPORT);
    let mut rejected = false;
    assert!(
        super::decap::try_wg_decap_from_frame_with_input_filter(
            &frame,
            outer_meta(frame.len()),
            &forwarding,
            &scratch,
            &mut |_, _| false,
            &mut rejected,
        )
        .is_none()
    );
    assert!(
        rejected,
        "#13663: denied keepalive must set input_filter_rejected"
    );
    assert_eq!(
        engine.counters().decap_keepalives.load(Ordering::Relaxed),
        0,
        "#13663: denied keepalive must not reach decap"
    );
    assert_eq!(
        engine.take_worker_observed_endpoint(&init_pub),
        None,
        "#13663: denied keepalive must not roam"
    );
    // Malformed-inner leg (fresh engines so counters/endpoints are independent).
    let (init2, resp2, init2_pub, resp2_pub) = established_pair(allowed.clone(), allowed);
    let (forwarding2, id2) = forwarding_with_engine(resp2);
    let engine2 = std::sync::Arc::clone(&forwarding2.wg_engines[&id2]);
    let mut wire2 = vec![0u8; 2048];
    let enc2 = init2
        .try_encap(&resp2_pub, &[0xffu8; 32], &mut wire2)
        .expect("initiator encap");
    let frame2 = outer_frame_from(&wire2[..enc2.len], WG_PORT, ROAMED_OUTER, ROAMED_SPORT);
    let mut rejected2 = false;
    assert!(
        super::decap::try_wg_decap_from_frame_with_input_filter(
            &frame2,
            outer_meta(frame2.len()),
            &forwarding2,
            &scratch,
            &mut |_, _| false,
            &mut rejected2,
        )
        .is_none()
    );
    assert!(
        rejected2,
        "#13663: denied malformed-inner must set input_filter_rejected"
    );
    assert_eq!(
        decap_outcomes_observed(&engine2),
        0,
        "#13663: denied malformed-inner must not reach decap"
    );
    assert_eq!(
        engine2.take_worker_observed_endpoint(&init2_pub),
        None,
        "#13663: denied malformed-inner must not roam"
    );
}

// ---------------------------------------------------------------------------
// #14957 (D26-01): cross-family WireGuard decap must be bound to the zone
// listener, and a mapped-v6 destination must not bypass the #10686 filter.
//
// The WG socket is dual-stack ([::]:port, #10686), so a v4 peer's records
// arrive on a native v4 frame (AF_INET dst = the v4 listener address) or,
// via the kernel socket path, are reported mapped. On the AF_XDP wire a
// v4-bound listener NEVER legitimately receives a native IPv6 frame whose
// destination is ::ffff:<v4-listener>: that wire form is exactly the
// mapped-v6 identity #10686 drops at ingress. Pre-fix, the cross-family
// short-circuit in wg_outer_zone_matches / wg_endpoint_for_listen_port
// admitted it on the v6 destination's owner zone alone (skipping the v4
// source-zone check), and is_wg_underlay_frame then exempted it from the
// mapped-v6 drop — so an attacker in a DIFFERENT zone (or a zone where the
// mapped address is locally owned but the v4 listener is not) could hijack
// the peer endpoint (post-AEAD roam) and decap through a listener that does
// not belong to the arrival zone.
// ---------------------------------------------------------------------------

/// Snapshot: v4 WG listener 172.16.80.8 on reth0.80 (WAN), plus a native
/// v6 address ::ffff:172.16.80.8 configured on the LAN interface (reth1.0)
/// so the mapped destination is locally owned in LAN while the v4 listener
/// is owned in WAN. Ingress ifindex 24 (LAN) / 12 (WAN).
fn cross_family_snapshot_14957() -> crate::ConfigSnapshot {
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces[0].addresses.push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "2001:db8::1/64".to_string(), scope: 0, ..Default::default() });
    add_lan_ingress(&mut snap);
    // LAN owns the mapped form of the WAN v4 listener address.
    snap.interfaces
        .iter_mut()
        .find(|i| i.ifindex == 24)
        .expect("lan iface")
        .addresses
        .push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "::ffff:172.16.80.8/128".to_string(), scope: 0, ..Default::default() });
    snap
}

#[test]
fn cross_family_mapped_v6_wg_decap_rejected_14957() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, init_pub, rpub) = established_pair(allowed.clone(), allowed);
    let mut forwarding = build_forwarding_state(&cross_family_snapshot_14957());
    let id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    let engine = std::sync::Arc::clone(&forwarding.wg_engines[&id]);
    // Preconditions: v4 listener owned in WAN, mapped v6 form owned in LAN,
    // native v6 WAN address also present (control leg below).
    assert_eq!(
        forwarding
            .wg_local_address_zone_v4
            .get(&std::net::Ipv4Addr::new(172, 16, 80, 8)),
        Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID),
        "fixture: v4 listener owner is WAN"
    );
    let mapped: std::net::Ipv6Addr = "::ffff:172.16.80.8".parse().unwrap();
    assert_eq!(
        forwarding.wg_local_address_zone_v6.get(&mapped),
        Some(&crate::test_zone_ids::TEST_LAN_ZONE_ID),
        "fixture: mapped destination owner is LAN (different zone than the v4 listener)"
    );
    assert!(forwarding.owns_configured_ip(std::net::IpAddr::V6(mapped)));
    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&rpub, &inner, &mut wire)
        .expect("initiator encap");
    let scratch = WgWorkerScratch::new(4096);
    let peer_v6: std::net::Ipv6Addr = "::ffff:203.0.113.7".parse().unwrap();

    // (a) Mapped-v6 destination on LAN ingress: must not be WG underlay,
    // must not decap, must not roam the peer endpoint, no AEAD consumed.
    let before = decap_outcomes_observed(&engine);
    let frame_lan = outer_frame_v6(&wire[..enc.len], WG_PORT, peer_v6, mapped);
    let mut meta_lan = outer_meta_v6(frame_lan.len());
    meta_lan.ingress_ifindex = 24;
    meta_lan.ingress_vlan_id = 0;
    assert!(
        !super::decap::is_wg_underlay_frame(&frame_lan, meta_lan, &forwarding),
        "#14957: mapped-v6 dst in a foreign zone must not be exempted as WG underlay (mapped-v6 filter bypass)"
    );
    assert!(
        !super::decap::is_wg_listener_tuple(
            WG_PORT,
            std::net::IpAddr::V6(mapped),
            meta_lan,
            &forwarding
        ),
        "#14957: mapped-v6 listener tuple in a foreign zone must not be claimed"
    );
    assert!(
        super::decap::try_wg_decap_from_frame(&frame_lan, meta_lan, &forwarding, &scratch)
            .is_none(),
        "#14957: cross-family record arriving in LAN must not decap via the WAN v4 listener"
    );
    assert_eq!(
        decap_outcomes_observed(&engine),
        before,
        "#14957: rejection must precede AEAD"
    );
    assert_eq!(
        engine.take_worker_observed_endpoint(&init_pub),
        None,
        "#14957: rejected cross-family record must not hijack/roam the peer endpoint"
    );

    // (b) Same mapped-v6 destination on WAN ingress (the destination's own
    // zone, but still not the v4 listener's wire form): also rejected —
    // a v4-bound listener decaps native v4 frames, not mapped-v6 wire frames.
    let frame_wan = outer_frame_v6(&wire[..enc.len], WG_PORT, peer_v6, mapped);
    let meta_wan = outer_meta_v6(frame_wan.len());
    assert!(
        !super::decap::is_wg_underlay_frame(&frame_wan, meta_wan, &forwarding),
        "#14957: mapped-v6 wire destination must never be WG underlay for a v4-bound listener"
    );
    assert!(
        super::decap::try_wg_decap_from_frame(&frame_wan, meta_wan, &forwarding, &scratch)
            .is_none(),
        "#14957: mapped-v6 wire record must not decap via the v4 listener even in the mapped dst zone"
    );
    assert_eq!(
        decap_outcomes_observed(&engine),
        before,
        "#14957: WAN mapped rejection must precede AEAD"
    );
    assert_eq!(engine.take_worker_observed_endpoint(&init_pub), None);

    // (c) Control: the SAME authenticated record on its native v4 wire form
    // in the listener's WAN zone still decaps (legitimate dual-stack peer).
    let frame_v4 = outer_frame(&wire[..enc.len], WG_PORT);
    let decapped = super::decap::try_wg_decap_from_frame(
        &frame_v4,
        outer_meta(frame_v4.len()),
        &forwarding,
        &scratch,
    )
    .expect("#14957: native v4 record in the listener zone must still decap (control)");
    assert_eq!(&decapped.frame[14..], &inner[..]);
    assert_eq!(decapped.meta.ingress_zone, TEST_SFMIX_ZONE_ID);
}

#[test]
fn cross_family_v6_listener_mapped_dst_rejected_v4_control_14957() {
    // Mirror leg: a v6-bound listener must not decap a mapped-v6 wire frame
    // either (mapped is not a native v6 endpoint identity), while its native
    // v6 form in-zone still decaps.
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let local_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let peer_v6: std::net::Ipv6Addr = "2001:db8::7".parse().unwrap();
    let mut snapshot = wg_outer_mtu_snapshot();
    snapshot.interfaces[0].addresses.push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "2001:db8::1/64".to_string(), scope: 0, ..Default::default() });
    snapshot.tunnel_endpoints[0].source = local_v6.to_string();
    snapshot.tunnel_endpoints[0].outer_family = "inet6".to_string();
    snapshot.tunnel_endpoints[0].transport_table = "inet6.0".to_string();
    let mut forwarding = build_forwarding_state(&snapshot);
    let id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    let inner = inner_v4([10, 123, 0, 5], [203, 0, 113, 50]);
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&rpub, &inner, &mut wire)
        .expect("initiator encap");
    let scratch = WgWorkerScratch::new(4096);
    // Mapped destination naming the v4 listener address space must not claim
    // the v6 listener.
    let mapped: std::net::Ipv6Addr = "::ffff:172.16.80.8".parse().unwrap();
    let frame_mapped = outer_frame_v6(&wire[..enc.len], WG_PORT, peer_v6, mapped);
    let meta_mapped = outer_meta_v6(frame_mapped.len());
    assert!(
        super::decap::try_wg_decap_from_frame(&frame_mapped, meta_mapped, &forwarding, &scratch)
            .is_none(),
        "#14957: mapped-v6 wire record must not decap via any listener"
    );
    // Control: native v6 destination in-zone decaps.
    let frame_v6 = outer_frame_v6(&wire[..enc.len], WG_PORT, peer_v6, local_v6);
    let decapped = super::decap::try_wg_decap_from_frame(
        &frame_v6,
        outer_meta_v6(frame_v6.len()),
        &forwarding,
        &scratch,
    )
    .expect("#14957: native v6 record in the listener zone must still decap (control)");
    assert_eq!(&decapped.frame[14..], &inner[..]);
}

#[test]
fn cross_family_native_v6_binds_wildcard_not_specific_v4_14957() {
    // A native (non-mapped) v6 destination owned in WAN must not claim a
    // SPECIFIC v4-bound listener (pre-fix admitted on the v6 dst zone
    // alone); an UNSPECIFIED (dual-stack wildcard) listener for that same
    // v6 destination in its owner zone still decaps, presenting its own
    // logical ifindex.
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (_init1, resp1, _p1, _r1) = established_pair(allowed.clone(), allowed.clone());
    let (init2, resp2, _p2, rpub2) = established_pair(allowed.clone(), allowed);
    let mut snapshot = wg_outer_mtu_snapshot();
    snapshot.interfaces[0].addresses.push(crate::InterfaceAddressSnapshot { family: "inet6".to_string(), address: "2001:db8::1/64".to_string(), scope: 0, ..Default::default() });
    let mut ep2 = snapshot.tunnel_endpoints[0].clone();
    ep2.id = 2;
    ep2.interface = "wg1.0".to_string();
    ep2.linux_name = "wg1".to_string();
    ep2.ifindex = 401;
    ep2.source = String::new();
    snapshot.tunnel_endpoints.push(ep2);
    snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "wg1.0".to_string(),
        zone: "sfmix".to_string(),
        linux_name: "wg1".to_string(),
        ifindex: 401,
        mtu: 1420,
        redundancy_group: 1,
        tunnel: true,
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.124.0.1/24".to_string(),
            scope: 0,
        ..Default::default()
    }],
        ..Default::default()
    });
    let mut forwarding = build_forwarding_state(&snapshot);
    forwarding.wg_engines.insert(1, std::sync::Arc::new(resp1));
    forwarding.wg_engines.insert(2, std::sync::Arc::new(resp2));
    assert_eq!(
        forwarding
            .tunnel_endpoints
            .get(&2)
            .expect("wildcard ep")
            .source,
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        "fixture: empty source parses to the unspecified wildcard"
    );
    let local_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let peer_v6: std::net::Ipv6Addr = "2001:db8::7".parse().unwrap();
    let scratch = WgWorkerScratch::new(4096);
    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire2 = vec![0u8; 2048];
    let enc2 = init2
        .try_encap(&rpub2, &inner, &mut wire2)
        .expect("encap wildcard peer");
    let frame_wild = outer_frame_v6(&wire2[..enc2.len], WG_PORT, peer_v6, local_v6);
    let decapped = super::decap::try_wg_decap_from_frame(
        &frame_wild,
        outer_meta_v6(frame_wild.len()),
        &forwarding,
        &scratch,
    )
    .expect("#14957: wildcard dual-stack listener must decap native v6 in its dst owner zone");
    assert_eq!(
        decapped.meta.ingress_ifindex as i32, 401,
        "#14957: native v6 record must bind to the wildcard listener, not the specific v4 listener (400)"
    );
    assert_eq!(&decapped.frame[14..], &inner[..]);
}

// ---------------------------------------------------------------------------
// #15123 (A86-04, #14326 residual): same-port WireGuard selection must prefer
// an exact same-family owner over a same-family-mismatched specific listener.
//
// A dual-stack pair shares listen port 51820 on one ingress: tunnel 1 is
// bound to a specific IPv4 source (172.16.80.8, ifindex 400) and tunnel 2 is
// bound to a specific native IPv6 source (2001:db8::1, ifindex 401). A
// native IPv6 destination (2001:db8::1) must select tunnel 2. Pre-#15123 the
// single-pass scan returned the first FastMap entry whose source was
// unspecified OR equal to dst OR cross-family (source.is_ipv4() !=
// dst.is_ipv4()), so a v4-bound tunnel iterated first was admitted by
// wg_outer_zone_matches on the destination zone alone and claimed the v6
// record. Its AEAD then failed (wrong engine) and the record fell back to
// the kernel/control-socket path, which drops transit (DropDegradedTransit).
// Because FastMap iteration is hash order, both map layouts (v4 id first
// and v6 id first) are exercised.
// ---------------------------------------------------------------------------

/// Snapshot: TWO WG tunnels sharing WG_PORT — tunnel 1 v4-bound
/// (172.16.80.8, wg0/ifindex 400), tunnel 2 v6-bound (2001:db8::1,
/// wg1/ifindex 401, transport inet6.0 which normalises to the same default
/// transport instance "" as inet.0). Both outer addresses live on
/// reth0.80 (WAN), so both are owned in the ingress zone.
fn dual_stack_same_port_snapshot_15123() -> crate::ConfigSnapshot {
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:db8::1/64".to_string(),
            scope: 0,
        ..Default::default()
    });
    let mut ep2 = snap.tunnel_endpoints[0].clone();
    ep2.id = 2;
    ep2.interface = "wg1.0".to_string();
    ep2.linux_name = "wg1".to_string();
    ep2.ifindex = 401;
    ep2.source = "2001:db8::1".to_string();
    ep2.outer_family = "inet6".to_string();
    ep2.transport_table = "inet6.0".to_string();
    snap.tunnel_endpoints.push(ep2);
    snap.interfaces.push(crate::InterfaceSnapshot {
        name: "wg1.0".to_string(),
        zone: "sfmix".to_string(),
        linux_name: "wg1".to_string(),
        ifindex: 401,
        mtu: 1420,
        redundancy_group: 1,
        tunnel: true,
        addresses: vec![crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:db8:1::1/128".to_string(),
            scope: 0,
        ..Default::default()
    }],
        ..Default::default()
    });
    snap
}

#[test]
fn wg_same_port_dual_stack_native_v6_selects_v6_tunnel_15123() {
    let local_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let peer_v6: std::net::Ipv6Addr = "2001:db8::7".parse().unwrap();
    let scratch = WgWorkerScratch::new(4096);
    // Both id layouts: if FastMap iteration follows insertion, layout A
    // visits the v4 tunnel first (the pre-fix wrong winner); layout B
    // confirms the exact owner still wins when iterated second/first in
    // the opposite order. The fix must be order-independent either way.
    for v6_id_first in [false, true] {
        let allowed_a: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
        let allowed_b: Vec<ipnet::IpNet> = vec!["10.124.0.0/24".parse().unwrap()];
        let (init_v4, resp_v4, _ip4, rpub_v4) =
            established_pair(allowed_a.clone(), allowed_a.clone());
        let (init_v6, resp_v6, _ip6, rpub_v6) = established_pair(allowed_b.clone(), allowed_b);
        let mut snap = dual_stack_same_port_snapshot_15123();
        if v6_id_first {
            // Swap ids: v6 tunnel becomes id 1 (ifindex 401), v4 tunnel
            // becomes id 2 (ifindex 400).
            snap.tunnel_endpoints[0].id = 2;
            snap.tunnel_endpoints[1].id = 1;
        }
        let (v4_id, v6_id, v4_ifindex, v6_ifindex) = if v6_id_first {
            (2u16, 1u16, 400i32, 401i32)
        } else {
            (1u16, 2u16, 400i32, 401i32)
        };
        let mut forwarding = build_forwarding_state(&snap);
        assert_eq!(forwarding.tunnel_endpoints.len(), 2, "fixture: two tunnels");
        assert_eq!(
            forwarding.wg_local_address_zone_v6.get(&local_v6),
            Some(&crate::test_zone_ids::TEST_WAN_ZONE_ID),
            "fixture: v6 listener owned in WAN (ingress zone)"
        );
        forwarding
            .wg_engines
            .insert(v4_id, std::sync::Arc::new(resp_v4));
        forwarding
            .wg_engines
            .insert(v6_id, std::sync::Arc::new(resp_v6));
        let meta_probe = outer_meta_v6(60);
        assert!(
            super::decap::is_wg_listener_tuple(
                WG_PORT,
                std::net::IpAddr::V6(local_v6),
                meta_probe,
                &forwarding
            ),
            "#15123: v6 listener tuple must be recognised (v6_id_first={v6_id_first})"
        );
        // The v6 tunnel's authenticated record to the native v6 dst must
        // decap via the v6 engine (logical ifindex 401), in both layouts.
        let inner6 = inner_v4([10, 124, 0, 5], [10, 0, 61, 102]);
        let mut wire6 = vec![0u8; 2048];
        let enc6 = init_v6
            .try_encap(&rpub_v6, &inner6, &mut wire6)
            .expect("encap v6 peer");
        let frame6 = outer_frame_v6(&wire6[..enc6.len], WG_PORT, peer_v6, local_v6);
        let decapped6 = super::decap::try_wg_decap_from_frame(
            &frame6,
            outer_meta_v6(frame6.len()),
            &forwarding,
            &scratch,
        )
        .expect(
            "#15123: native v6 record must decap via the v6-bound tunnel, not the v4-bound tunnel sharing the port",
        );
        assert_eq!(
            decapped6.meta.ingress_ifindex as i32, v6_ifindex,
            "#15123: v6 record must present the v6 tunnel logical ifindex (v6_id_first={v6_id_first})"
        );
        assert_eq!(&decapped6.frame[14..], &inner6[..]);
        // Control: the v4 tunnel's record to its native v4 dst still decaps
        // via the v4 engine — exact-first must not demote same-family exact.
        let inner4 = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
        let mut wire4 = vec![0u8; 2048];
        let enc4 = init_v4
            .try_encap(&rpub_v4, &inner4, &mut wire4)
            .expect("encap v4 peer");
        let frame4 = outer_frame(&wire4[..enc4.len], WG_PORT);
        let decapped4 = super::decap::try_wg_decap_from_frame(
            &frame4,
            outer_meta(frame4.len()),
            &forwarding,
            &scratch,
        )
        .expect("#15123: native v4 record must still decap via the v4-bound tunnel (control)");
        assert_eq!(
            decapped4.meta.ingress_ifindex as i32, v4_ifindex,
            "#15123: v4 record must present the v4 tunnel logical ifindex (control)"
        );
        assert_eq!(&decapped4.frame[14..], &inner4[..]);
        // Fail-closed leg: the v6 tunnel's record misaddressed to the v4
        // tunnel's dst (and vice versa) must not decap via the other engine.
        let frame_cross = outer_frame(&wire6[..enc6.len], WG_PORT);
        assert!(
            super::decap::try_wg_decap_from_frame(
                &frame_cross,
                outer_meta(frame_cross.len()),
                &forwarding,
                &scratch
            )
            .is_none(),
            "#15123: v6-tunnel record to the v4 dst must fail closed"
        );
    }
}

#[test]
fn wg_same_port_cross_family_only_when_no_same_family_listener_15123() {
    // #10686 preserved: with NO same-family (v6) listener on the port, a
    // SPECIFIC v4-bound listener may still claim a native v6 destination
    // owned in the ingress zone (cross-family fallback), so this cell is
    // the named control the exact-first probe must not break.
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snap = wg_outer_mtu_snapshot();
    snap.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:db8::1/64".to_string(),
            scope: 0,
        ..Default::default()
    });
    let mut forwarding = build_forwarding_state(&snap);
    let id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    let local_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let peer_v6: std::net::Ipv6Addr = "2001:db8::7".parse().unwrap();
    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&rpub, &inner, &mut wire).expect("encap");
    let frame = outer_frame_v6(&wire[..enc.len], WG_PORT, peer_v6, local_v6);
    let scratch = WgWorkerScratch::new(4096);
    let decapped = super::decap::try_wg_decap_from_frame(
        &frame,
        outer_meta_v6(frame.len()),
        &forwarding,
        &scratch,
    )
    .expect(
        "#15123/#10686: cross-family fallback must still decap when no same-family listener exists on the port",
    );
    assert_eq!(
        decapped.meta.ingress_ifindex as i32, 400,
        "#15123: cross-family fallback must present the v4 tunnel logical ifindex"
    );
    assert_eq!(&decapped.frame[14..], &inner[..]);
}


/// #19592: replayed transport packets (both in-window duplicates and
/// out-of-window stale counters) MUST NEVER roam a peer's observed endpoint.
#[test]
fn replayed_packet_never_roams_peer_endpoint_19592() {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let resp = std::sync::Arc::new(resp);
    let mut forwarding = build_forwarding_state(&wg_outer_mtu_snapshot());
    let id = *forwarding.wg_engines.keys().next().expect("wg tunnel");
    forwarding.wg_engines.insert(id, resp.clone());

    let scratch = WgWorkerScratch::new(4096);
    let inner = inner_v4([10, 123, 0, 5], [10, 0, 61, 102]);
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&resp_pub, &inner, &mut wire).expect("encap");
    let captured = wire[..enc.len].to_vec();

    // 1. Authentic first arrival from genuine peer endpoint A: decaps and records A.
    let frame_a = outer_frame(&captured, WG_PORT);
    let dec = super::decap::try_wg_decap_from_frame(
        &frame_a,
        outer_meta(frame_a.len()),
        &forwarding,
        &scratch,
    )
    .expect("first authentic packet must decap");
    assert_eq!(dec.peer_pubkey, init_pub);
    let observed_a = resp
        .take_worker_observed_endpoint(&init_pub)
        .expect("authentic packet records peer endpoint");
    assert_eq!(
        observed_a,
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7)),
            51820
        )
    );

    // 2. Replay the EXACT captured ciphertext from a spoofed outer IP/port B.
    let mut frame_b = outer_frame(&captured, WG_PORT);
    // Rewrite outer IPv4 src (bytes 14+12..14+16) and UDP src port (bytes 34..36).
    frame_b[26..30].copy_from_slice(&[198, 51, 100, 99]);
    frame_b[34..36].copy_from_slice(&44444u16.to_be_bytes());
    let replays_before = resp
        .counters()
        .decap_drops_replay
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        super::decap::try_wg_decap_from_frame(
            &frame_b,
            outer_meta(frame_b.len()),
            &forwarding,
            &scratch,
        )
        .is_none(),
        "replayed packet from spoofed endpoint B must be rejected"
    );
    assert_eq!(
        resp.counters()
            .decap_drops_replay
            .load(std::sync::atomic::Ordering::Relaxed),
        replays_before + 1,
        "replayed packet must bump decap_drops_replay"
    );
    assert_eq!(
        resp.take_worker_observed_endpoint(&init_pub),
        None,
        "replayed packet MUST NEVER roam peer endpoint to spoofed source B"
    );

    // 3. Advance the session past REPLAY_WINDOW (131,008), then replay a stale
    //    out-of-window packet from spoofed endpoint C -> MUST reject via
    //    lock-free atomic precheck and MUST NEVER roam to C.
    let init_session = init
        .peer_arc(&resp_pub)
        .unwrap()
        .current
        .load_full()
        .expect("init session");
    let high_counter = super::session::REPLAY_WINDOW + 100;
    init_session
        .tx_counter
        .store(high_counter, std::sync::atomic::Ordering::Relaxed);
    let enc_high = init
        .try_encap(&resp_pub, &inner, &mut wire)
        .expect("encap high counter");
    let frame_high = outer_frame(&wire[..enc_high.len], WG_PORT);
    super::decap::try_wg_decap_from_frame(
        &frame_high,
        outer_meta(frame_high.len()),
        &forwarding,
        &scratch,
    )
    .expect("authentic high counter must decap");
    let _ = resp.take_worker_observed_endpoint(&init_pub);

    let mut frame_c = outer_frame(&captured, WG_PORT);
    frame_c[26..30].copy_from_slice(&[198, 51, 100, 77]);
    frame_c[34..36].copy_from_slice(&55555u16.to_be_bytes());
    let replays_before_oow = resp
        .counters()
        .decap_drops_replay
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        super::decap::try_wg_decap_from_frame(
            &frame_c,
            outer_meta(frame_c.len()),
            &forwarding,
            &scratch,
        )
        .is_none(),
        "out-of-window stale packet from spoofed endpoint C must be rejected"
    );
    assert_eq!(
        resp.counters()
            .decap_drops_replay
            .load(std::sync::atomic::Ordering::Relaxed),
        replays_before_oow + 1,
        "out-of-window stale packet must bump decap_drops_replay"
    );
    assert_eq!(
        resp.take_worker_observed_endpoint(&init_pub),
        None,
        "out-of-window stale packet MUST NEVER roam peer endpoint to spoofed source C"
    );
}
