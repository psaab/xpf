//! Regression tests for #20224 (NAT64 QinQ L3 offset 22), #20290 (NAT64
//! inbound ICMP checksum validation), #20291 (Protocol Unreachable pointer 6),
//! and #20440 (deterministic NAT64 pool-change reporting).

use super::*;
use crate::nat::ReseedOutcome;
use std::net::{Ipv4Addr, Ipv6Addr};

fn build_v4_icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, icmp_type: u8, payload: &[u8]) -> Vec<u8> {
    let icmp_len = 8 + payload.len();
    let total_len = 20 + icmp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_ICMP;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_sum = checksum16(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    pkt[20] = icmp_type;
    pkt[21] = 0;
    pkt[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[26..28].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let icmp_sum = checksum16(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    pkt
}

fn build_v6_icmp_echo(src: Ipv6Addr, dst: Ipv6Addr, icmp_type: u8, payload: &[u8]) -> Vec<u8> {
    let icmp_len = 8 + payload.len();
    let mut pkt = vec![0u8; 40 + icmp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    pkt[6] = PROTO_ICMPV6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40] = icmp_type;
    pkt[41] = 0;
    pkt[44..46].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[46..48].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    let mut sum = checksum16_ipv6_pseudo(src, dst, PROTO_ICMPV6, &pkt[40..]);
    if sum == 0 {
        sum = 0xffff;
    }
    pkt[42..44].copy_from_slice(&sum.to_be_bytes());
    pkt
}

fn build_v4_icmp_error_quoting_udp(
    outer_src: Ipv4Addr,
    outer_dst: Ipv4Addr,
    icmp_type: u8,
    icmp_code: u8,
    rest_of_header: [u8; 4],
) -> Vec<u8> {
    // Quoted IPv4 + 8B UDP header.
    let mut quoted = vec![0u8; 28];
    quoted[0] = 0x45;
    quoted[2..4].copy_from_slice(&28u16.to_be_bytes());
    quoted[8] = 64;
    quoted[9] = PROTO_UDP;
    quoted[12..16].copy_from_slice(&outer_dst.octets());
    quoted[16..20].copy_from_slice(&outer_src.octets());
    let q_sum = checksum16(&quoted[..20]);
    quoted[10..12].copy_from_slice(&q_sum.to_be_bytes());
    quoted[20..22].copy_from_slice(&40001u16.to_be_bytes());
    quoted[22..24].copy_from_slice(&53u16.to_be_bytes());
    quoted[24..26].copy_from_slice(&8u16.to_be_bytes());

    let icmp_len = 8 + quoted.len();
    let total_len = 20 + icmp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_ICMP;
    pkt[12..16].copy_from_slice(&outer_src.octets());
    pkt[16..20].copy_from_slice(&outer_dst.octets());
    let ip_sum = checksum16(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    pkt[20] = icmp_type;
    pkt[21] = icmp_code;
    pkt[24..28].copy_from_slice(&rest_of_header);
    pkt[28..].copy_from_slice(&quoted);
    let icmp_sum = checksum16(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    pkt
}

#[test]
fn qinq_ingress_frames_translate_at_offset_22_both_directions_20224() {
    let client_v6: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let nat64_dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let server_v4 = Ipv4Addr::new(198, 51, 100, 50);

    // IPv6 -> IPv4 over stacked QinQ (0x88a8 VID 100 / 0x8100 VID 200).
    let v6_l3 = build_v6_icmp_echo(client_v6, nat64_dst_v6, ICMPV6_ECHO_REQUEST, b"qinq-v6");
    let mut qinq_v6 = Vec::with_capacity(22 + v6_l3.len());
    qinq_v6.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    qinq_v6.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    qinq_v6.extend_from_slice(&[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x86, 0xdd]);
    qinq_v6.extend_from_slice(&v6_l3);

    assert_eq!(frame_l3_offset(&qinq_v6), Some(22));
    let mut out_v4 = vec![0u8; qinq_v6.len() + 8];
    let n4 = build_nat64_v6_to_v4_frame_into_with_qinq(
        &mut out_v4,
        &qinq_v6,
        pool_v4,
        server_v4,
        [0x11; 6],
        [0x22; 6],
        100,
        Some((0x88a8, 100, 200)),
        false,
    )
    .expect("QinQ IPv6->IPv4 NAT64 build must succeed (#20224/#20191)");
    assert_eq!(
        &out_v4[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]
    );
    assert_eq!(out_v4[22] >> 4, 4);
    assert!(n4 > 42);

    // IPv4 -> IPv6 over stacked QinQ (0x88a8 VID 100 / 0x8100 VID 200).
    let v4_l3 = build_v4_icmp_echo(server_v4, pool_v4, ICMP_ECHO_REPLY, b"qinq-v4");
    let mut qinq_v4 = Vec::with_capacity(22 + v4_l3.len());
    qinq_v4.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    qinq_v4.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    qinq_v4.extend_from_slice(&[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]);
    qinq_v4.extend_from_slice(&v4_l3);

    assert_eq!(frame_l3_offset(&qinq_v4), Some(22));
    let mut out_v6 = vec![0u8; qinq_v4.len() + NAT64_V4_TO_V6_MAX_FRAME_DELTA];
    let n6 = build_nat64_v4_to_v6_frame_into_with_qinq(
        &mut out_v6,
        &qinq_v4,
        nat64_dst_v6,
        client_v6,
        [0x33; 6],
        [0x44; 6],
        100,
        Some((0x88a8, 100, 200)),
    )
    .expect("QinQ IPv4->IPv6 NAT64 build must succeed (#20224/#20191)");
    assert_eq!(
        &out_v6[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x86, 0xdd]
    );
    assert_eq!(out_v6[22] >> 4, 6);
    assert!(n6 > 62);
}

#[test]
fn corrupted_icmp_rejected_both_directions_valid_preserved_20290() {
    let client_v6: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let nat64_dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let server_v4 = Ipv4Addr::new(198, 51, 100, 50);

    // Valid ICMPv4 echo -> translates cleanly.
    let valid_v4 = build_v4_icmp_echo(server_v4, pool_v4, ICMP_ECHO_REPLY, b"abcd");
    let out_v6 = translate_v4_to_v6(&valid_v4, nat64_dst_v6, client_v6)
        .expect("valid ICMPv4 echo must translate");
    assert_eq!(
        checksum16_ipv6_pseudo(nat64_dst_v6, client_v6, PROTO_ICMPV6, &out_v6[40..]),
        0
    );

    // Corrupted payload byte without repairing ICMPv4 checksum -> MUST reject.
    let mut bad_v4 = valid_v4.clone();
    bad_v4[28] ^= 0x01;
    assert!(
        translate_v4_to_v6(&bad_v4, nat64_dst_v6, client_v6).is_none(),
        "corrupted ICMPv4 echo must not receive a fresh valid ICMPv6 checksum (#20290)"
    );

    // Corrupted ICMPv4 error (damaged MTU byte) -> MUST reject.
    let mut bad_v4_err = build_v4_icmp_error_quoting_udp(
        server_v4,
        pool_v4,
        ICMP_DEST_UNREACHABLE,
        4,
        [0, 0, 0x05, 0x78],
    );
    assert!(translate_v4_to_v6(&bad_v4_err, nat64_dst_v6, client_v6).is_some());
    bad_v4_err[27] ^= 0x04;
    assert!(
        translate_v4_to_v6(&bad_v4_err, nat64_dst_v6, client_v6).is_none(),
        "corrupted ICMPv4 error must be dropped (#20290)"
    );

    // Valid ICMPv6 echo -> translates cleanly.
    let valid_v6 = build_v6_icmp_echo(client_v6, nat64_dst_v6, ICMPV6_ECHO_REQUEST, b"wxyz");
    let out_v4 = translate_v6_to_v4(&valid_v6, pool_v4, server_v4, false)
        .expect("valid ICMPv6 echo must translate");
    assert_eq!(checksum16(&out_v4[20..]), 0);

    // Corrupted ICMPv6 echo payload -> MUST reject.
    let mut bad_v6 = valid_v6.clone();
    bad_v6[48] ^= 0x80;
    assert!(
        translate_v6_to_v4(&bad_v6, pool_v4, server_v4, false).is_none(),
        "corrupted ICMPv6 echo must not receive a fresh valid ICMPv4 checksum (#20290)"
    );
}

#[test]
fn protocol_unreachable_emits_ipv6_next_header_pointer_6_20291() {
    let client_v6: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let nat64_dst_v6: Ipv6Addr = "64:ff9b::c633:6432".parse().unwrap();
    let pool_v4 = Ipv4Addr::new(198, 51, 100, 1);
    let server_v4 = Ipv4Addr::new(198, 51, 100, 50);

    // ICMPv4 Destination Unreachable / Protocol Unreachable (type 3, code 2).
    let proto_unreach = build_v4_icmp_error_quoting_udp(
        server_v4,
        pool_v4,
        ICMP_DEST_UNREACHABLE,
        2,
        [0, 0, 0, 0],
    );
    let out = translate_v4_to_v6(&proto_unreach, nat64_dst_v6, client_v6)
        .expect("ICMPv4 3/2 must translate to ICMPv6 4/1");
    assert_eq!(out[40], ICMPV6_PARAMETER_PROBLEM);
    assert_eq!(out[41], 1);
    assert_eq!(
        &out[44..48],
        &[0, 0, 0, 6],
        "RFC 7915 §4.2 requires Pointer=6 (Next Header) for Protocol Unreachable (#20291)"
    );
    assert_eq!(
        checksum16_ipv6_pseudo(nat64_dst_v6, client_v6, PROTO_ICMPV6, &out[40..]),
        0
    );

    // Control: Port Unreachable (type 3, code 3 -> ICMPv6 type 1, code 4) keeps zero word.
    let port_unreach = build_v4_icmp_error_quoting_udp(
        server_v4,
        pool_v4,
        ICMP_DEST_UNREACHABLE,
        3,
        [0, 0, 0, 0],
    );
    let out_port = translate_v4_to_v6(&port_unreach, nat64_dst_v6, client_v6)
        .expect("ICMPv4 3/3 must translate to ICMPv6 1/4");
    assert_eq!(out_port[40], ICMPV6_DEST_UNREACHABLE);
    assert_eq!(out_port[41], 4);
    assert_eq!(&out_port[44..48], &[0, 0, 0, 0]);
}

#[test]
fn deterministic_pool_change_report_names_nat64_bibs_and_invalid_count_20440() {
    let outcome = ReseedOutcome {
        reseeded: 0,
        reseeded_deterministic: 3,
        skipped_out_of_range: 0,
        skipped_address_only: 0,
        skipped_deterministic_invalid: 2,
        refused: 0,
        dropped_persistent_on_retained: 2,
        dropped_persistent_on_removed: 1,
    };

    let note = nat64_dropped_binding_note("nat64-det-rule", &outcome)
        .expect("deterministic BIB drops must emit NAT64 note (#20440)");
    assert!(note.contains("xpf nat64:"), "got: {note}");
    assert!(note.contains("nat64-det-rule"), "got: {note}");
    assert!(note.contains("deterministic BIB(s)"), "got: {note}");
    assert!(
        !note.contains("source-nat pool") && !note.contains("persistent-NAT lease"),
        "must not emit source-NAT persistent-lease wording: {note}"
    );
    assert!(note.contains("2 deterministic BIB(s)"), "got: {note}");
    assert!(note.contains("1 on removed addresses"), "got: {note}");

    let summary = nat64_pool_change_summary("nat64-det-rule", 4, true, &outcome)
        .expect("deterministic reseed must emit summary with nonzero deterministic counts");
    assert!(summary.contains("nat64-det-rule"), "got: {summary}");
    assert!(summary.contains("3 deterministic BIB(s)"), "got: {summary}");
    assert!(summary.contains("2 deterministic invalid"), "got: {summary}");

    // Silent when nothing dropped or carried.
    assert!(nat64_dropped_binding_note("nat64-det-rule", &ReseedOutcome::default()).is_none());
    assert!(nat64_pool_change_summary("nat64-det-rule", 4, true, &ReseedOutcome::default()).is_none());
}

#[test]
fn deterministic_nat64_state_reseed_reports_real_bib_drops_and_invalid_20440() {
    let snap_pool = |pool: &[&str], block_size: u16, blocks_per_ip: u16| NAT64RuleSnapshot {
        name: "napt64-det-20440".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: pool.iter().map(|s| s.to_string()).collect(),
        deterministic_block_size: block_size,
        deterministic_blocks_per_ip: blocks_per_ip,
        deterministic_host_prefix_len: 32,
        deterministic_host_base_v6: "2001:db8::".to_string(),
        ..Default::default()
    };

    // Initial pool [A, B] with block_size=32, blocks_per_ip=2016.
    // Allocate a real deterministic BIB on A (sub0) and another on B (sub_b).
    let state1 = Nat64State::from_snapshots(&[snap_pool(&["198.51.100.1", "198.51.100.2"], 32, 2016)]);
    let dst = Ipv4Addr::new(8, 8, 8, 8);
    let sub0: Ipv6Addr = "2001:db8:0:5::".parse().unwrap();
    let sub_b: Ipv6Addr = "2001:db8:0:7e5::".parse().unwrap();
    let _ = state1
        .allocate_source(0, PROTO_TCP, sub0, dst, 40001, 443, 1_000_000_000)
        .expect("sub0 deterministic BIB on pool A");
    let _ = state1
        .allocate_source(0, PROTO_TCP, sub_b, dst, 40001, 443, 1_000_000_000)
        .expect("sub_b deterministic BIB on pool B");

    // Edit geometry: shrink to [A] AND change block_size 32 -> 64 (blocks_per_ip 1008)
    // so sub0's existing block on retained address A becomes deterministic-invalid
    // AND sub_b's BIB on removed address B is dropped!
    let new_snap = snap_pool(&["198.51.100.1"], 64, 1008);
    let state2 = Nat64State::from_snapshots_with_previous(
        &[new_snap.clone()],
        Some(&state1),
        2,
        2_000_000_000,
    );
    assert_eq!(state2.prefixes[0].port_allocator.live_flow_count(), 0);

    // Also run the exact allocator reseed directly to capture and assert the real ReseedOutcome.
    let fresh_state = Nat64State::from_snapshots(&[new_snap]);
    let prev = &state1.prefixes[0];
    let next = &fresh_state.prefixes[0];
    let map = crate::nat::retained_pool_index_map_v4(&prev.pool_v4, &next.pool_v4);
    let new_params = next.deterministic_v6.expect("new deterministic params");
    let real_outcome = next.port_allocator.reseed_retained_deterministic_v6_from(
        &prev.port_allocator,
        &map,
        &next.pool_v4,
        new_params,
        2_000_000_000,
    );
    assert!(
        real_outcome.skipped_deterministic_invalid >= 1,
        "geometry edit on retained address must record skipped_deterministic_invalid: {real_outcome:?}"
    );
    assert!(
        real_outcome.dropped_persistent_on_retained >= 1
            || real_outcome.dropped_persistent_on_removed >= 1,
        "geometry edit + shrink must record dropped deterministic BIBs: {real_outcome:?}"
    );
    let note = nat64_dropped_binding_note("napt64-det-20440", &real_outcome)
        .expect("real deterministic reseed must produce NAT64 BIB drop note");
    assert!(note.contains("xpf nat64: deterministic pool for rule \"napt64-det-20440\""));
    assert!(note.contains("deterministic BIB(s)"));
    assert!(!note.contains("source-nat pool"));
    let summary = nat64_pool_change_summary("napt64-det-20440", map.len(), true, &real_outcome)
        .expect("real deterministic reseed must produce summary");
    assert!(summary.contains("napt64-det-20440"));
    assert!(summary.contains(&format!("{} deterministic invalid", real_outcome.skipped_deterministic_invalid)));
}
