//! #19528: Underlay `filter input` MUST see tunnel-terminated GRE and WireGuard
//! outer fragments on arrival (BEFORE `GreReassembler::offer_for_protocol` and
//! head-refusal returns), preserving real wire fragment headers so:
//!   - `from is-fragment` matches trailing fragments (offset != 0, #14631),
//!     incrementing counters and discarding/accepting per wire fragment;
//!   - `from source-address` / `from protocol` / L4-port (on head) / policer /
//!     log terms evaluate per arriving wire fragment — including incomplete
//!     fragment floods, wrong-key GRE heads, and unauthenticated WG heads —
//!     without consuming reassembly pool slots on denied packets;
//!   - completed synthetic reassembled datagrams are NOT re-evaluated through
//!     the outer input filter, preventing double-counting and double-policing.

use super::tests_support::*;
use super::*;
use crate::{
    FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceAddressSnapshot, PolicyRuleSnapshot,
    ThreeColorPolicerSnapshot,
};
use crate::afxdp::forwarding_build::build_forwarding_state;
use crate::afxdp::gre_reassembly::{GRE_OUTER_FRAG_DROPS, gre_outer_frag_counter_test_lock};
use crate::afxdp::test_fixtures::wg_outer_mtu_snapshot;
use crate::afxdp::wg::WgEngine;
use crate::afxdp::wg::tests::established_pair;
use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, mpsc};

const WG_PORT_19528: u16 = 51820;
const WG_TUNNEL_IFINDEX_19528: i32 = 400;
const WG_LOCAL_V4_19528: [u8; 4] = [172, 16, 80, 8];
const WG_PEER_V4_19528: [u8; 4] = [203, 0, 113, 7];
const GRE_PEER_V4_19528: [u8; 4] = [203, 0, 113, 9];
const GRE_LOCAL_V4_19528: [u8; 4] = [172, 16, 80, 8];

fn split_v4_outer_19528(frame: &[u8], l3: usize, split_payload: usize) -> (Vec<u8>, Vec<u8>) {
    let ihl = 20usize;
    let payload = &frame[l3 + ihl..];
    assert!(split_payload > 0 && split_payload < payload.len() && split_payload % 8 == 0);
    let ident = [frame[l3 + 4], frame[l3 + 5]];
    let mk = |off_units: u16, more: bool, part: &[u8]| -> Vec<u8> {
        let mut f = frame[..l3].to_vec();
        let total = (ihl + part.len()) as u16;
        f.extend_from_slice(&frame[l3..l3 + 2]);
        f.extend_from_slice(&total.to_be_bytes());
        f.extend_from_slice(&ident);
        let field = (off_units & 0x1fff) | if more { 0x2000 } else { 0 };
        f.extend_from_slice(&field.to_be_bytes());
        f.extend_from_slice(&frame[l3 + 8..l3 + ihl]);
        f[l3 + 10] = 0;
        f[l3 + 11] = 0;
        let sum = checksum16(&f[l3..l3 + ihl]);
        f[l3 + 10..l3 + 12].copy_from_slice(&sum.to_be_bytes());
        f.extend_from_slice(part);
        f
    };
    (
        mk(0, true, &payload[..split_payload]),
        mk((split_payload / 8) as u16, false, &payload[split_payload..]),
    )
}

fn reident_v4_19528(frame: &[u8], l3: usize, id: u16) -> Vec<u8> {
    let mut f = frame.to_vec();
    f[l3 + 4..l3 + 6].copy_from_slice(&id.to_be_bytes());
    f[l3 + 10] = 0;
    f[l3 + 11] = 0;
    let sum = checksum16(&f[l3..l3 + 20]);
    f[l3 + 10..l3 + 12].copy_from_slice(&sum.to_be_bytes());
    f
}

fn split_gre_v6_outer_19528(whole: &[u8], l3: usize, split_payload: usize) -> (Vec<u8>, Vec<u8>) {
    let payload = &whole[l3 + 40..];
    assert!(split_payload > 0 && split_payload < payload.len() && split_payload % 8 == 0);
    let mk = |offset_units: u16, more: bool, part: &[u8]| -> Vec<u8> {
        let mut f = whole[..l3].to_vec();
        f.extend_from_slice(&whole[l3..l3 + 4]);
        let plen = (8 + part.len()) as u16;
        f.extend_from_slice(&plen.to_be_bytes());
        f.push(44); // Fragment header
        f.push(64);
        f.extend_from_slice(&whole[l3 + 8..l3 + 40]);
        let word = ((offset_units & 0x1fff) << 3) | if more { 1 } else { 0 };
        f.push(PROTO_GRE);
        f.push(0);
        f.extend_from_slice(&word.to_be_bytes());
        f.extend_from_slice(&0x19528u32.to_be_bytes());
        f.extend_from_slice(part);
        f
    };
    (
        mk(0, true, &payload[..split_payload]),
        mk((split_payload / 8) as u16, false, &payload[split_payload..]),
    )
}

fn gre_v4_frag_meta_19528(frame: &[u8], vlan_id: u16, first: bool) -> UserspaceDpMeta {
    let mut meta = gre_to_self_outer_meta(vlan_id, frame.len());
    if !first {
        meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
        meta.flow_src_port = 0;
        meta.flow_dst_port = 0;
    }
    meta.flow_src_addr[..4].copy_from_slice(&GRE_PEER_V4_19528);
    meta.flow_dst_addr[..4].copy_from_slice(&GRE_LOCAL_V4_19528);
    meta
}

fn gre_v6_frag_meta_19528(frame: &[u8], vlan_id: u16, first: bool) -> UserspaceDpMeta {
    let mut meta = gre_to_self_outer_meta_v6(vlan_id, frame.len());
    let l3 = if vlan_id > 0 { 18u16 } else { 14u16 };
    meta.l4_offset = l3 + 48;
    meta.payload_offset = meta.l4_offset;
    if !first {
        meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
    }
    meta.flow_src_addr = GRE_V6_PEER;
    meta.flow_dst_addr = GRE_V6_LOCAL;
    meta
}

fn gre_deliveries_19528() -> (
    Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    mpsc::Receiver<Vec<u8>>,
) {
    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    (Arc::new(ArcSwap::from_pointee(deliveries)), rx)
}

fn wg_inner_v4_19528() -> Vec<u8> {
    let mut p = vec![0u8; 20 + 8];
    p[0] = 0x45;
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = PROTO_UDP;
    p[12..16].copy_from_slice(&[10, 123, 0, 5]);
    p[16..20].copy_from_slice(&[203, 0, 113, 50]);
    p[20..22].copy_from_slice(&1111u16.to_be_bytes());
    p[22..24].copy_from_slice(&2222u16.to_be_bytes());
    p[24..26].copy_from_slice(&8u16.to_be_bytes());
    p
}

fn wg_outer_v4_frame_19528(record: &[u8], ident: u16, src: [u8; 4]) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 20 + 8 + record.len()];
    f[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    f[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    let ip_total = (20 + 8 + record.len()) as u16;
    f[16..18].copy_from_slice(&ip_total.to_be_bytes());
    f[18..20].copy_from_slice(&ident.to_be_bytes());
    f[22] = 64;
    f[23] = PROTO_UDP;
    f[26..30].copy_from_slice(&src);
    f[30..34].copy_from_slice(&WG_LOCAL_V4_19528);
    let sum = checksum16(&f[14..34]);
    f[24..26].copy_from_slice(&sum.to_be_bytes());
    f[34..36].copy_from_slice(&WG_PORT_19528.to_be_bytes());
    f[36..38].copy_from_slice(&WG_PORT_19528.to_be_bytes());
    let udp_len = (8 + record.len()) as u16;
    f[38..40].copy_from_slice(&udp_len.to_be_bytes());
    f[42..].copy_from_slice(record);
    f
}

fn wg_v4_meta_19528(frame_len: usize, first: bool, src: [u8; 4]) -> UserspaceDpMeta {
    let mut m = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: frame_len as u16,
        addr_family: libc::AF_INET as u8,
        protocol: if first {
            PROTO_UDP
        } else {
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4
        },
        config_generation: 7,
        fib_generation: 9,
        rx_queue_index: 3,
        ingress_ifindex: 12,
        ingress_vlan_id: 80,
        ..UserspaceDpMeta::default()
    };
    m.flow_src_addr[..4].copy_from_slice(&src);
    m.flow_dst_addr[..4].copy_from_slice(&WG_LOCAL_V4_19528);
    if first {
        m.flow_src_port = WG_PORT_19528;
        m.flow_dst_port = WG_PORT_19528;
    }
    m
}

fn wg_v6_frag_19528(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    ident: u32,
    offset_units: u16,
    more: bool,
    payload: &[u8],
) -> (Vec<u8>, UserspaceDpMeta) {
    let mut f = vec![0u8; 14];
    f[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    f[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
    f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    f.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    f.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    f.push(44); // Fragment header
    f.push(64);
    f.extend_from_slice(&src.octets());
    f.extend_from_slice(&dst.octets());
    let word = ((offset_units & 0x1fff) << 3) | if more { 1 } else { 0 };
    f.push(PROTO_UDP);
    f.push(0);
    f.extend_from_slice(&word.to_be_bytes());
    f.extend_from_slice(&ident.to_be_bytes());
    f.extend_from_slice(payload);

    let first = offset_units == 0;
    let mut m = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 14 + 48,
        payload_offset: if first { 14 + 48 + 8 } else { 14 + 48 },
        pkt_len: f.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: if first {
            PROTO_UDP
        } else {
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4
        },
        config_generation: 7,
        fib_generation: 9,
        rx_queue_index: 3,
        ingress_ifindex: 12,
        ingress_vlan_id: 80,
        ..UserspaceDpMeta::default()
    };
    m.flow_src_addr = src.octets();
    m.flow_dst_addr = dst.octets();
    if first && payload.len() >= 4 {
        m.flow_src_port = u16::from_be_bytes([payload[0], payload[1]]);
        m.flow_dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    }
    (f, m)
}

fn wg_fixture_19528(
    family: &str,
    terms: Vec<FirewallTermSnapshot>,
    policers: Vec<ThreeColorPolicerSnapshot>,
) -> (ForwardingState, WgEngine, [u8; 32]) {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _ipub, rpub) = established_pair(allowed.clone(), allowed);
    let mut snapshot = wg_outer_mtu_snapshot();
    snapshot.policies = vec![PolicyRuleSnapshot {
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
    if family == "inet6" {
        snapshot.tunnel_endpoints[0].source = String::new(); // dual-stack wildcard
        snapshot.interfaces[0]
            .addresses
            .push(InterfaceAddressSnapshot {
                family: "inet6".to_string(),
                address: "2001:db8::1/64".to_string(),
                scope: 0,
                ..Default::default()
            });
    }
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "underlay-in".to_string(),
        family: family.to_string(),
        terms,
        ..Default::default()
    }];
    snapshot.three_color_policers = policers;
    let underlay = snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 12)
        .expect("WG underlay ingress must exist");
    if family == "inet6" {
        underlay.filter_input_v6 = "underlay-in".to_string();
    } else {
        underlay.filter_input_v4 = "underlay-in".to_string();
    }
    let mut forwarding = build_forwarding_state(&snapshot);
    let id = *forwarding.wg_engines.keys().next().expect("WG tunnel");
    forwarding.wg_engines.insert(id, Arc::new(resp));
    (forwarding, init, rpub)
}

fn count_wg_tunnel_sessions(sessions: &SessionTable) -> usize {
    let mut n = 0usize;
    sessions.iter_with_origin(|_, _, metadata, _| {
        if metadata.ingress_ifindex == WG_TUNNEL_IFINDEX_19528 as u32 {
            n += 1;
        }
    });
    n
}

// =====================================================================
// 1. GRE IPv4: `from is-fragment then { count; discard; }`
//    Head (offset 0, MF=1) is NOT `is-fragment` (#14631) -> accepted;
//    Tail (offset > 0) IS `is-fragment` -> counted and discarded BEFORE
//    reassembly, so nothing completes or decaps. Stray tail leaves pool
//    empty and still increments counter.
// =====================================================================
#[test]
fn gre_v4_outer_fragment_is_fragment_discard_and_count_19528() {
    let _lock = gre_outer_frag_counter_test_lock();
    let mut snapshot = gre_to_self_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "underlay-in".to_string(),
        family: "inet".to_string(),
        terms: vec![
            FirewallTermSnapshot {
                name: "drop-frags".to_string(),
                is_fragment: true,
                count: "c-frag".to_string(),
                action: "discard".to_string(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "default-accept".to_string(),
                count: "c-allow".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 12)
        .unwrap()
        .filter_input_v4 = "underlay-in".to_string();
    let forwarding = build_forwarding_state(&snapshot);
    let frag_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .unwrap()
        .terms[0]
        .counter
        .clone();
    let allow_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .unwrap()
        .terms[1]
        .counter
        .clone();

    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    let (deliveries, rx) = gre_deliveries_19528();

    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v4(80, &inner);
    let (head, tail) = split_v4_outer_19528(&whole, 18, 16);

    // Stray tail first: discarded by `is-fragment`, pool stays empty.
    txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &tail,
        gre_v4_frag_meta_19528(&tail, 80, false),
        &deliveries,
    );
    crate::filter::flush_recorded_filter_counters();
    assert_eq!(
        frag_counter.packets.load(Ordering::Relaxed),
        1,
        "#19528: stray IPv4 GRE tail must hit underlay is-fragment counter"
    );
    assert_eq!(
        binding.gre_reassembler.buffered_len(),
        0,
        "#19528: discarded stray GRE tail must leave reassembly pool empty"
    );

    // Head then tail: head accepted (offset 0 != is-fragment per #14631),
    // tail discarded by is-fragment -> never reassembles or decaps.
    txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &head,
        gre_v4_frag_meta_19528(&head, 80, true),
        &deliveries,
    );
    txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &tail,
        gre_v4_frag_meta_19528(&tail, 80, false),
        &deliveries,
    );
    crate::filter::flush_recorded_filter_counters();
    assert_eq!(
        allow_counter.packets.load(Ordering::Relaxed),
        1,
        "#19528: first fragment (offset 0) faces non-fragment terms (#14631)"
    );
    assert_eq!(
        frag_counter.packets.load(Ordering::Relaxed),
        2,
        "#19528: second IPv4 GRE tail must be counted and discarded by is-fragment"
    );
    assert_eq!(
        frag_counter.bytes.load(Ordering::Relaxed),
        (tail.len() as u64) * 2,
        "#19528: counter bytes must match wire tail lengths"
    );
    assert!(
        rx.try_recv().is_err(),
        "#19528: is-fragment-discarded IPv4 GRE must never reassemble or decap"
    );
}

// =====================================================================
// 2. GRE IPv6: `from is-fragment then { count; discard; }`
// =====================================================================
#[test]
fn gre_v6_outer_fragment_is_fragment_discard_and_count_19528() {
    let _lock = gre_outer_frag_counter_test_lock();
    let mut snapshot = gre_to_self_snapshot_v6();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "underlay-in6".to_string(),
        family: "inet6".to_string(),
        terms: vec![
            FirewallTermSnapshot {
                name: "drop-frags".to_string(),
                is_fragment: true,
                count: "c-frag6".to_string(),
                action: "discard".to_string(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "default-accept".to_string(),
                count: "c-allow6".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 12)
        .unwrap()
        .filter_input_v6 = "underlay-in6".to_string();
    let forwarding = build_forwarding_state(&snapshot);
    let frag_counter = forwarding
        .filter_state
        .iface_filter_v6_fast
        .get(&12)
        .unwrap()
        .terms[0]
        .counter
        .clone();
    let allow_counter = forwarding
        .filter_state
        .iface_filter_v6_fast
        .get(&12)
        .unwrap()
        .terms[1]
        .counter
        .clone();

    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    let (deliveries, rx) = gre_deliveries_19528();

    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v6(80, &inner);
    let (head, tail) = split_gre_v6_outer_19528(&whole, 18, 16);

    txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &head,
        gre_v6_frag_meta_19528(&head, 80, true),
        &deliveries,
    );
    txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &tail,
        gre_v6_frag_meta_19528(&tail, 80, false),
        &deliveries,
    );
    crate::filter::flush_recorded_filter_counters();
    assert_eq!(allow_counter.packets.load(Ordering::Relaxed), 1);
    assert_eq!(
        frag_counter.packets.load(Ordering::Relaxed),
        1,
        "#19528: IPv6 GRE trailing fragment (Fragment header offset > 0) must hit is-fragment"
    );
    assert_eq!(
        frag_counter.bytes.load(Ordering::Relaxed),
        tail.len() as u64
    );
    assert!(
        rx.try_recv().is_err(),
        "#19528: is-fragment-discarded IPv6 GRE must never reassemble or decap"
    );
}

// =====================================================================
// 3. GRE IPv4 & IPv6: `from is-fragment then { count; accept; }` +
//    single-count / single-policer verification (NO double-counting on
//    the synthetic reassembled datagram!).
// =====================================================================
#[test]
fn gre_v4_and_v6_outer_fragment_accept_counts_and_polices_once_per_fragment_19528() {
    let _lock = gre_outer_frag_counter_test_lock();

    // --- IPv4: is-fragment accept + protocol gre accept + policer ---
    {
        let mut snapshot = gre_to_self_snapshot();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in".to_string(),
            family: "inet".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag".to_string(),
                    policer: "p-gre".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "count-gre".to_string(),
                    protocols: vec!["gre".to_string()],
                    count: "c-gre".to_string(),
                    policer: "p-gre".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        snapshot.three_color_policers = vec![ThreeColorPolicerSnapshot {
            name: "p-gre".to_string(),
            mode: "single-rate".to_string(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 100_000,
            peak_or_excess_burst_bytes: 50_000,
            then_action: "discard".to_string(),
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v4 = "underlay-in".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let gre_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, rx) = gre_deliveries_19528();

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v4(80, &inner);
        let (head, tail) = split_v4_outer_19528(&whole, 18, 16);

        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            gre_v4_frag_meta_19528(&head, 80, true),
            &deliveries,
        );
        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            gre_v4_frag_meta_19528(&tail, 80, false),
            &deliveries,
        );
        crate::filter::flush_recorded_filter_counters();

        let delivered = rx
            .try_recv()
            .expect("#19528: is-fragment-accepted IPv4 GRE must reassemble and decap");
        assert_eq!(delivered, inner);
        assert_eq!(binding.gre_reassembler.buffered_len(), 0);
        assert_eq!(
            gre_counter.packets.load(Ordering::Relaxed),
            1,
            "#19528: head must be counted ONCE (no re-eval on synthetic reassembled datagram)"
        );
        assert_eq!(
            gre_counter.bytes.load(Ordering::Relaxed),
            head.len() as u64
        );
        assert_eq!(
            frag_counter.packets.load(Ordering::Relaxed),
            1,
            "#19528: tail must be counted ONCE by is-fragment"
        );
        assert_eq!(
            frag_counter.bytes.load(Ordering::Relaxed),
            tail.len() as u64
        );
        let policer_pkts: u64 = forwarding
            .filter_state
            .three_color_policer_statuses()
            .into_iter()
            .filter(|s| s.name == "p-gre")
            .map(|s| s.green_packets)
            .sum();
        assert_eq!(
            policer_pkts, 2,
            "#19528: policer must meter exactly 2 wire fragments (head + tail), never 3"
        );
    }

    // --- IPv6: is-fragment accept + protocol gre accept ---
    {
        let mut snapshot = gre_to_self_snapshot_v6();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in6".to_string(),
            family: "inet6".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag6".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "count-gre".to_string(),
                    protocols: vec!["gre".to_string()],
                    count: "c-gre6".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v6 = "underlay-in6".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let gre_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, rx) = gre_deliveries_19528();

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v6(80, &inner);
        let (head, tail) = split_gre_v6_outer_19528(&whole, 18, 16);

        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            gre_v6_frag_meta_19528(&head, 80, true),
            &deliveries,
        );
        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            gre_v6_frag_meta_19528(&tail, 80, false),
            &deliveries,
        );
        crate::filter::flush_recorded_filter_counters();

        let delivered = rx
            .try_recv()
            .expect("#19528: is-fragment-accepted IPv6 GRE must reassemble and decap");
        assert_eq!(delivered, inner);
        assert_eq!(gre_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(frag_counter.packets.load(Ordering::Relaxed), 1);
    }
}

// =====================================================================
// 4. WG IPv4 & IPv6: `from is-fragment then { count; discard; }` AND
//    `from is-fragment then { count; accept; }` with L4-port terms!
// =====================================================================
#[test]
fn wg_v4_outer_fragment_is_fragment_discard_and_accept_19528() {
    let _lock = gre_outer_frag_counter_test_lock();

    // (a) `from is-fragment then { count; discard; }` drops trailing WG frag.
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet",
            vec![
                FirewallTermSnapshot {
                    name: "drop-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-wg".to_string(),
                    protocols: vec!["udp".to_string()],
                    destination_ports: vec![WG_PORT_19528.to_string()],
                    count: "c-wg".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-discard".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            Vec::new(),
        );
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let wg_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let inner = wg_inner_v4_19528();
        let mut wire = vec![0u8; 2048];
        let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
        let whole = wg_outer_v4_frame_19528(&wire[..enc.len], 0x9528, WG_PEER_V4_19528);
        let (head, tail) = split_v4_outer_19528(&whole, 14, 16);

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();

        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            wg_v4_meta_19528(head.len(), true, WG_PEER_V4_19528),
            true,
        );
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            wg_v4_meta_19528(tail.len(), false, WG_PEER_V4_19528),
            true,
        );
        crate::filter::flush_recorded_filter_counters();

        assert_eq!(
            wg_counter.packets.load(Ordering::Relaxed),
            1,
            "#19528: WG head must match destination-port 51820 once"
        );
        assert_eq!(
            frag_counter.packets.load(Ordering::Relaxed),
            1,
            "#19528: WG tail must hit is-fragment discard counter"
        );
        assert_eq!(
            count_wg_tunnel_sessions(&sessions),
            0,
            "#19528: is-fragment-discarded WG must not reassemble, decap, or install inner session"
        );
    }

    // (b) `from is-fragment then { count; accept; }` + L4-port term:
    //     head matches destination-port 51820 ONCE, tail matches is-fragment
    //     ONCE, reassembles & decaps with NO double-counting.
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet",
            vec![
                FirewallTermSnapshot {
                    name: "allow-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-wg".to_string(),
                    protocols: vec!["udp".to_string()],
                    destination_ports: vec![WG_PORT_19528.to_string()],
                    count: "c-wg".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-discard".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            Vec::new(),
        );
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let wg_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let inner = wg_inner_v4_19528();
        let mut wire = vec![0u8; 2048];
        let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
        let whole = wg_outer_v4_frame_19528(&wire[..enc.len], 0x9529, WG_PEER_V4_19528);
        let (head, tail) = split_v4_outer_19528(&whole, 14, 16);

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();

        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            wg_v4_meta_19528(head.len(), true, WG_PEER_V4_19528),
            true,
        );
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            wg_v4_meta_19528(tail.len(), false, WG_PEER_V4_19528),
            true,
        );
        crate::filter::flush_recorded_filter_counters();

        assert_eq!(
            wg_counter.packets.load(Ordering::Relaxed),
            1,
            "#19528: WG head counted ONCE by destination-port 51820 (no reassembled double-count)"
        );
        assert_eq!(
            frag_counter.packets.load(Ordering::Relaxed),
            1,
            "#19528: WG tail counted ONCE by is-fragment"
        );
        assert_eq!(binding.gre_reassembler.buffered_len(), 0);
        assert!(
            count_wg_tunnel_sessions(&sessions) > 0,
            "#19528: accepted fragmented IPv4 WG must reassemble, decap, and install inner session"
        );
    }

    // (c) L4-port discard (`destination-port 51820 then discard`) drops WG head
    //     BEFORE pool admission -> pool stays EMPTY, tail cannot reassemble.
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet",
            vec![
                FirewallTermSnapshot {
                    name: "drop-wg".to_string(),
                    protocols: vec!["udp".to_string()],
                    destination_ports: vec![WG_PORT_19528.to_string()],
                    count: "c-drop-wg".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            Vec::new(),
        );
        let drop_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();

        let inner = wg_inner_v4_19528();
        let mut wire = vec![0u8; 2048];
        let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
        let whole = wg_outer_v4_frame_19528(&wire[..enc.len], 0x952a, WG_PEER_V4_19528);
        let (head, tail) = split_v4_outer_19528(&whole, 14, 16);

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();

        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            wg_v4_meta_19528(head.len(), true, WG_PEER_V4_19528),
            true,
        );
        assert_eq!(
            binding.gre_reassembler.buffered_len(),
            0,
            "#19528: port-discarded WG head must consume ZERO pool slots"
        );
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            wg_v4_meta_19528(tail.len(), false, WG_PEER_V4_19528),
            true,
        );
        crate::filter::flush_recorded_filter_counters();
        assert_eq!(drop_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(binding.gre_reassembler.buffered_len(), 0);
        assert_eq!(count_wg_tunnel_sessions(&sessions), 0);
    }
}

#[test]
fn wg_v6_outer_fragment_is_fragment_discard_and_accept_19528() {
    let _lock = gre_outer_frag_counter_test_lock();
    let local_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let peer_v6: Ipv6Addr = "2001:db8:cafe::7".parse().unwrap();

    let make_v6_udp_parts = |init: &WgEngine, rpub: &[u8; 32], ident: u32| {
        let inner = wg_inner_v4_19528();
        let mut wire = vec![0u8; 2048];
        let enc = init.try_encap(rpub, &inner, &mut wire).unwrap();
        let record = &wire[..enc.len];
        let mut udp = Vec::with_capacity(8 + record.len());
        udp.extend_from_slice(&WG_PORT_19528.to_be_bytes());
        udp.extend_from_slice(&WG_PORT_19528.to_be_bytes());
        udp.extend_from_slice(&((8 + record.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(record);
        let head = wg_v6_frag_19528(peer_v6, local_v6, ident, 0, true, &udp[..16]);
        let tail = wg_v6_frag_19528(peer_v6, local_v6, ident, 2, false, &udp[16..]);
        (head, tail)
    };

    // (a) `from is-fragment then { count; discard; }`
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet6",
            vec![
                FirewallTermSnapshot {
                    name: "drop-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag6".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-wg".to_string(),
                    protocols: vec!["udp".to_string()],
                    destination_ports: vec![WG_PORT_19528.to_string()],
                    count: "c-wg6".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-discard".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            Vec::new(),
        );
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let wg_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let ((head, hmeta), (tail, tmeta)) = make_v6_udp_parts(&init, &rpub, 0x19528);
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();

        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            hmeta,
            true,
        );
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            tmeta,
            true,
        );
        crate::filter::flush_recorded_filter_counters();

        assert_eq!(wg_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(
            frag_counter.packets.load(Ordering::Relaxed),
            1,
            "#19528: IPv6 WG tail must hit is-fragment discard counter"
        );
        assert_eq!(count_wg_tunnel_sessions(&sessions), 0);
    }

    // (b) `from is-fragment then { count; accept; }` + L4-port accept -> decaps once
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet6",
            vec![
                FirewallTermSnapshot {
                    name: "allow-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag6".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-wg".to_string(),
                    protocols: vec!["udp".to_string()],
                    destination_ports: vec![WG_PORT_19528.to_string()],
                    count: "c-wg6".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-discard".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            Vec::new(),
        );
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let wg_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let ((head, hmeta), (tail, tmeta)) = make_v6_udp_parts(&init, &rpub, 0x19529);
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();

        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            hmeta,
            true,
        );
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            tmeta,
            true,
        );
        crate::filter::flush_recorded_filter_counters();

        assert_eq!(wg_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(frag_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(binding.gre_reassembler.buffered_len(), 0);
        assert!(
            count_wg_tunnel_sessions(&sessions) > 0,
            "#19528: accepted fragmented IPv6 WG must reassemble, decap, and install inner session"
        );
    }
}

// =====================================================================
// 5. Source-prefix discard on incomplete fragment floods (GRE valid &
//    wrong-key heads + WG live-session & RejectHead heads):
//    discarded BEFORE consuming any reassembly pool slots, with exact
//    per-fragment underlay filter counts.
// =====================================================================
#[test]
fn source_prefix_discard_stops_incomplete_gre_and_wg_fragment_floods_pre_pool_19528() {
    let _lock = gre_outer_frag_counter_test_lock();

    // --- GRE v4 incomplete head flood (valid + wrong key) ---
    {
        let mut snapshot = gre_to_self_snapshot();
        snapshot.tunnel_endpoints[0].key = 0x1111_2222;
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in".to_string(),
            family: "inet".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "block-src".to_string(),
                    source_addresses: vec!["203.0.113.9/32".to_string()],
                    count: "c-block".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v4 = "underlay-in".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let block_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();

        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, _rx) = gre_deliveries_19528();

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v4(80, &inner);
        // (a) Unkeyed head against keyed endpoint -> would hit wrong-key head
        // refusal if it reached `outer_head_admits_gre_endpoint`.
        let (wrong_key_head, _) = split_v4_outer_19528(&whole, 18, 16);
        // (b) Valid-key (0x1111_2222) head against keyed endpoint -> would
        // allocate reassembly pool slots if it bypassed source-prefix discard.
        let mut keyed = whole[..18 + 20 + 4].to_vec();
        keyed[18 + 20] = 0x20;
        keyed[18 + 21] = 0x00;
        keyed.extend_from_slice(&0x1111_2222u32.to_be_bytes());
        keyed.extend_from_slice(&whole[18 + 20 + 4..]);
        let total = (20 + 4 + 4 + inner.len()) as u16;
        keyed[18 + 2..18 + 4].copy_from_slice(&total.to_be_bytes());
        keyed[18 + 10] = 0;
        keyed[18 + 11] = 0;
        let ip_sum = checksum16(&keyed[18..18 + 20]);
        keyed[18 + 10..18 + 12].copy_from_slice(&ip_sum.to_be_bytes());
        let (valid_key_head, _) = split_v4_outer_19528(&keyed, 18, 16);

        let refusals_before = forwarding.gre_decap_counters.reassembled_decap_refusals();
        for i in 0..4u16 {
            let h = reident_v4_19528(&wrong_key_head, 18, 0x7000 + i);
            txn_run_descriptor_with_deliveries(
                &mut binding,
                &mut sessions,
                &forwarding,
                &ha_state,
                &h,
                gre_v4_frag_meta_19528(&h, 80, true),
                &deliveries,
            );
        }
        for i in 0..4u16 {
            let h = reident_v4_19528(&valid_key_head, 18, 0x7100 + i);
            txn_run_descriptor_with_deliveries(
                &mut binding,
                &mut sessions,
                &forwarding,
                &ha_state,
                &h,
                gre_v4_frag_meta_19528(&h, 80, true),
                &deliveries,
            );
        }
        crate::filter::flush_recorded_filter_counters();
        assert_eq!(
            block_counter.packets.load(Ordering::Relaxed),
            8,
            "#19528: all 8 blocked incomplete GRE heads (4 wrong-key + 4 valid-key) must hit source-prefix counter"
        );
        assert_eq!(
            binding.gre_reassembler.buffered_len(),
            0,
            "#19528: blocked valid-key and wrong-key GRE heads must consume zero reassembly pool slots"
        );
        assert_eq!(
            forwarding.gre_decap_counters.reassembled_decap_refusals(),
            refusals_before,
            "#19528: filter-dropped GRE heads must drop before decap head refusal"
        );
    }

    // --- WG v4 incomplete head flood (live session + unknown-session RejectHead) ---
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet",
            vec![
                FirewallTermSnapshot {
                    name: "block-src".to_string(),
                    source_addresses: vec!["203.0.113.0/24".to_string()],
                    count: "c-block-wg".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            Vec::new(),
        );
        let block_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();

        let inner = wg_inner_v4_19528();
        let mut wire = vec![0u8; 2048];
        let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
        let whole = wg_outer_v4_frame_19528(&wire[..enc.len], 0x8000, WG_PEER_V4_19528);
        let (live_head, _) = split_v4_outer_19528(&whole, 14, 16);

        // Also craft an unknown-session WG data head (`RejectHead`) AND a
        // truncated WG head (`payload.len() < 8`, also `RejectHead`).
        let mut bogus_record = vec![0u8; 32];
        bogus_record[0..4].copy_from_slice(&[4, 0, 0, 0]);
        bogus_record[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        let bogus_whole = wg_outer_v4_frame_19528(&bogus_record, 0x8100, [203, 0, 113, 99]);
        let (bogus_head, _) = split_v4_outer_19528(&bogus_whole, 14, 16);
        let (trunc_head, _) = split_v4_outer_19528(&bogus_whole, 14, 8);
        // Make a 12-byte first-frag payload (8B UDP + 4B WG type, < 8B WG hdr)
        // by shrinking total_len of a 16-byte split head to 20 + 12 = 32.
        let mut short_wg_head = bogus_head.clone();
        short_wg_head[14 + 2..14 + 4].copy_from_slice(&32u16.to_be_bytes());
        short_wg_head[14 + 10] = 0;
        short_wg_head[14 + 11] = 0;
        let s = checksum16(&short_wg_head[14..34]);
        short_wg_head[14 + 10..14 + 12].copy_from_slice(&s.to_be_bytes());
        let _ = trunc_head;

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();
        let drops_before = GRE_OUTER_FRAG_DROPS.load(Ordering::Relaxed);

        for i in 0..6u16 {
            let h = reident_v4_19528(&live_head, 14, 0x8200 + i);
            txn_run_descriptor_checked(
                &mut binding,
                &mut sessions,
                &forwarding,
                &ha_state,
                &h,
                wg_v4_meta_19528(h.len(), true, WG_PEER_V4_19528),
                true,
            );
        }
        for i in 0..4u16 {
            let h = reident_v4_19528(&bogus_head, 14, 0x8300 + i);
            txn_run_descriptor_checked(
                &mut binding,
                &mut sessions,
                &forwarding,
                &ha_state,
                &h,
                wg_v4_meta_19528(h.len(), true, [203, 0, 113, 99]),
                true,
            );
        }
        for i in 0..2u16 {
            let h = reident_v4_19528(&short_wg_head, 14, 0x8400 + i);
            txn_run_descriptor_checked(
                &mut binding,
                &mut sessions,
                &forwarding,
                &ha_state,
                &h,
                wg_v4_meta_19528(h.len(), true, [203, 0, 113, 99]),
                true,
            );
        }
        crate::filter::flush_recorded_filter_counters();

        assert_eq!(
            block_counter.packets.load(Ordering::Relaxed),
            12,
            "#19528: all 12 blocked WG heads (6 Admit + 4 unknown-session RejectHead + 2 truncated RejectHead) must hit source-prefix counter"
        );
        assert_eq!(
            binding.gre_reassembler.buffered_len(),
            0,
            "#19528: blocked WG head flood must consume ZERO reassembly pool slots"
        );
        assert_eq!(
            GRE_OUTER_FRAG_DROPS.load(Ordering::Relaxed),
            drops_before,
            "#19528: filter-dropped WG heads drop at the filter before pool/RejectHead drop counter"
        );
    }
}

// =====================================================================
// 6. Control: non-fragmented GRE & WG with `from is-fragment` + L4-port
//    terms — no regression, exact single count, decap succeeds.
// =====================================================================
#[test]
fn non_fragmented_gre_and_wg_unaffected_by_is_fragment_term_19528() {
    let _lock = gre_outer_frag_counter_test_lock();

    // Non-fragmented GRE control
    {
        let mut snapshot = gre_to_self_snapshot();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in".to_string(),
            family: "inet".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "drop-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-gre".to_string(),
                    protocols: vec!["gre".to_string()],
                    count: "c-gre".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v4 = "underlay-in".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let gre_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, rx) = gre_deliveries_19528();

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v4(80, &inner);
        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &whole,
            gre_to_self_outer_meta(80, whole.len()),
            &deliveries,
        );
        crate::filter::flush_recorded_filter_counters();
        assert_eq!(frag_counter.packets.load(Ordering::Relaxed), 0);
        assert_eq!(gre_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(rx.try_recv().expect("whole GRE must decap"), inner);
    }

    // Non-fragmented WG control
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet",
            vec![
                FirewallTermSnapshot {
                    name: "drop-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-wg".to_string(),
                    protocols: vec!["udp".to_string()],
                    destination_ports: vec![WG_PORT_19528.to_string()],
                    count: "c-wg".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            Vec::new(),
        );
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let wg_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let inner = wg_inner_v4_19528();
        let mut wire = vec![0u8; 2048];
        let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
        let whole = wg_outer_v4_frame_19528(&wire[..enc.len], 0x9530, WG_PEER_V4_19528);

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();

        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &whole,
            wg_v4_meta_19528(whole.len(), true, WG_PEER_V4_19528),
            true,
        );
        crate::filter::flush_recorded_filter_counters();
        assert_eq!(frag_counter.packets.load(Ordering::Relaxed), 0);
        assert_eq!(wg_counter.packets.load(Ordering::Relaxed), 1);
        assert!(count_wg_tunnel_sessions(&sessions) > 0);
    }
}


// =====================================================================
// 7. BLOCKER (#19528 review): IPv6 `AH -> Fragment(next=UDP) -> WG` and
//    unfragmented `IPv6 -> AH -> UDP -> WG` must NOT enter WG reassembly
//    or decap (preventing filter bypass and unverified-AH stripping),
//    while a benign pre-Fragment extension header (DestOpts 60) STILL
//    reassembles, hits underlay filters, and decaps cleanly.
// =====================================================================
#[test]
fn ipv6_ah_wrapped_wg_fragment_and_whole_refused_and_benign_ext_admitted_19528() {
    let _lock = gre_outer_frag_counter_test_lock();
    let local_v6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let peer_v6: Ipv6Addr = "2001:db8:cafe::7".parse().unwrap();

    // Helper: IPv6 + pre-Fragment ext header (`pre_ext`: 51=AH 12B, 60=DestOpts 8B)
    // + Fragment(next=UDP) + payload.
    let build_v6_ext_frag = |pre_ext: u8,
                             ident: u32,
                             offset_units: u16,
                             more: bool,
                             payload: &[u8]|
     -> (Vec<u8>, UserspaceDpMeta) {
        let ext_bytes: Vec<u8> = match pre_ext {
            51 => {
                // AH: Next=44 (Frag), PayloadLen=1 => (1+2)*4 = 12 bytes
                let mut ah = vec![0u8; 12];
                ah[0] = 44;
                ah[1] = 1;
                ah
            }
            60 => {
                // DestOpts: Next=44 (Frag), HdrExtLen=0 => (0+1)*8 = 8 bytes
                let mut dst_opt = vec![0u8; 8];
                dst_opt[0] = 44;
                dst_opt[1] = 0;
                dst_opt
            }
            _ => unreachable!(),
        };
        let mut f = vec![0u8; 14];
        f[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
        f[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        f.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        let plen = (ext_bytes.len() + 8 + payload.len()) as u16;
        f.extend_from_slice(&plen.to_be_bytes());
        f.push(pre_ext);
        f.push(64);
        f.extend_from_slice(&peer_v6.octets());
        f.extend_from_slice(&local_v6.octets());
        f.extend_from_slice(&ext_bytes);
        let word = ((offset_units & 0x1fff) << 3) | if more { 1 } else { 0 };
        f.push(PROTO_UDP);
        f.push(0);
        f.extend_from_slice(&word.to_be_bytes());
        f.extend_from_slice(&ident.to_be_bytes());
        f.extend_from_slice(payload);

        let first = offset_units == 0;
        let l4_off = (14 + 40 + ext_bytes.len() + 8) as u16;
        let mut m = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            l3_offset: 14,
            l4_offset: l4_off,
            payload_offset: if first { l4_off + 8 } else { l4_off },
            pkt_len: f.len() as u16,
            addr_family: libc::AF_INET6 as u8,
            protocol: if first {
                PROTO_UDP
            } else {
                crate::session::SHIM_PROTO_FRAGMENT_NO_L4
            },
            config_generation: 7,
            fib_generation: 9,
            rx_queue_index: 3,
            ingress_ifindex: 12,
            ingress_vlan_id: 80,
            ..UserspaceDpMeta::default()
        };
        m.flow_src_addr = peer_v6.octets();
        m.flow_dst_addr = local_v6.octets();
        if first && payload.len() >= 4 {
            m.flow_src_port = u16::from_be_bytes([payload[0], payload[1]]);
            m.flow_dst_port = u16::from_be_bytes([payload[2], payload[3]]);
        }
        (f, m)
    };

    // Helper: unfragmented IPv6 + AH(next=UDP) + UDP/WG.
    let build_v6_ah_whole = |udp_payload: &[u8]| -> (Vec<u8>, UserspaceDpMeta) {
        let mut ah = vec![0u8; 12];
        ah[0] = PROTO_UDP;
        ah[1] = 1;
        let mut f = vec![0u8; 14];
        f[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
        f[6..12].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]);
        f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        f.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        let plen = (ah.len() + udp_payload.len()) as u16;
        f.extend_from_slice(&plen.to_be_bytes());
        f.push(51); // AH
        f.push(64);
        f.extend_from_slice(&peer_v6.octets());
        f.extend_from_slice(&local_v6.octets());
        f.extend_from_slice(&ah);
        f.extend_from_slice(udp_payload);
        let l4_off = (14 + 40 + ah.len()) as u16;
        let mut m = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            l3_offset: 14,
            l4_offset: l4_off,
            payload_offset: l4_off + 8,
            pkt_len: f.len() as u16,
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_UDP, // shim walks past AH and stamps inner protocol
            config_generation: 7,
            fib_generation: 9,
            rx_queue_index: 3,
            ingress_ifindex: 12,
            ingress_vlan_id: 80,
            ..UserspaceDpMeta::default()
        };
        m.flow_src_addr = peer_v6.octets();
        m.flow_dst_addr = local_v6.octets();
        m.flow_src_port = WG_PORT_19528;
        m.flow_dst_port = WG_PORT_19528;
        (f, m)
    };

    // (a) `IPv6 -> AH -> Fragment(next=UDP) -> WG` AND unfragmented
    //     `IPv6 -> AH -> UDP -> WG`: filter discards `protocol udp` and counts
    //     `protocol ah` (accept -> downstream AH drop). Neither may enter WG
    //     reassembly or decap!
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet6",
            vec![
                FirewallTermSnapshot {
                    name: "drop-udp".to_string(),
                    protocols: vec!["udp".to_string()],
                    count: "c-udp".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "drop-ah-src".to_string(),
                    source_addresses: vec!["2001:db8:cafe::7/128".to_string()],
                    count: "c-ah".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            Vec::new(),
        );
        let udp_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let ah_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let make_udp = |init: &WgEngine| {
            let inner = wg_inner_v4_19528();
            let mut wire = vec![0u8; 2048];
            let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
            let record = &wire[..enc.len];
            let mut udp = Vec::with_capacity(8 + record.len());
            udp.extend_from_slice(&WG_PORT_19528.to_be_bytes());
            udp.extend_from_slice(&WG_PORT_19528.to_be_bytes());
            udp.extend_from_slice(&((8 + record.len()) as u16).to_be_bytes());
            udp.extend_from_slice(&0u16.to_be_bytes());
            udp.extend_from_slice(record);
            udp
        };

        let udp_frag = make_udp(&init);
        let (ah_head, ah_hmeta) = build_v6_ext_frag(51, 0xA101, 0, true, &udp_frag[..16]);
        let (ah_tail, ah_tmeta) = build_v6_ext_frag(51, 0xA101, 2, false, &udp_frag[16..]);
        let udp_whole = make_udp(&init);
        let (ah_whole, ah_wmeta) = build_v6_ah_whole(&udp_whole);

        // Pool-level guard: parse_fragment_with_protocol must classify AH->Frag as PROTO_AH.
        assert_eq!(
            crate::afxdp::gre_reassembly::fragment_upper_protocol(&ah_head, ah_hmeta),
            Some(crate::ip_proto::PROTO_AH),
            "#19528: IPv6 AH before Fragment must report upper_protocol = PROTO_AH"
        );
        assert!(
            !crate::afxdp::gre_reassembly::frame_is_fragment_for_protocol(
                &ah_head,
                ah_hmeta,
                PROTO_UDP,
            ),
            "#19528: IPv6 AH->Fragment(next=UDP) must NOT match expected_upper = PROTO_UDP"
        );

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();

        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &ah_head,
            ah_hmeta,
            true,
        );
        assert_eq!(
            binding.gre_reassembler.buffered_len(),
            0,
            "#19528: IPv6 AH->Fragment(next=UDP) head must NEVER allocate WG reassembly state"
        );
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &ah_tail,
            ah_tmeta,
            true,
        );
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &ah_whole,
            ah_wmeta,
            true,
        );
        crate::filter::flush_recorded_filter_counters();

        assert_eq!(
            count_wg_tunnel_sessions(&sessions),
            0,
            "#19528: neither fragmented nor unfragmented IPv6->AH->UDP->WG may decap"
        );
        assert_eq!(
            udp_counter.packets.load(Ordering::Relaxed),
            0,
            "#19528: AH-wrapped packets must classify as AH, never UDP"
        );
        assert_eq!(
            ah_counter.packets.load(Ordering::Relaxed),
            3,
            "#19528: all 3 AH-wrapped packets (head, tail, whole) must hit downstream AH filter once each"
        );
    }

    // (b) Benign IPv6 pre-Fragment extension header (DestOpts 60 -> Fragment(UDP) -> WG)
    //     MUST still reassemble, hit underlay port/is-fragment filters once each, and decap.
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet6",
            vec![
                FirewallTermSnapshot {
                    name: "allow-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag6".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-wg".to_string(),
                    protocols: vec!["udp".to_string()],
                    destination_ports: vec![WG_PORT_19528.to_string()],
                    count: "c-wg6".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-discard".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            Vec::new(),
        );
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let wg_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let inner = wg_inner_v4_19528();
        let mut wire = vec![0u8; 2048];
        let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
        let record = &wire[..enc.len];
        let mut udp = Vec::with_capacity(8 + record.len());
        udp.extend_from_slice(&WG_PORT_19528.to_be_bytes());
        udp.extend_from_slice(&WG_PORT_19528.to_be_bytes());
        udp.extend_from_slice(&((8 + record.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&0u16.to_be_bytes());
        udp.extend_from_slice(record);

        let (head, hmeta) = build_v6_ext_frag(60, 0xD060, 0, true, &udp[..16]);
        let (tail, tmeta) = build_v6_ext_frag(60, 0xD060, 2, false, &udp[16..]);

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();

        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            hmeta,
            true,
        );
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            tmeta,
            true,
        );
        crate::filter::flush_recorded_filter_counters();

        assert_eq!(wg_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(frag_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(binding.gre_reassembler.buffered_len(), 0);
        assert!(
            count_wg_tunnel_sessions(&sessions) > 0,
            "#19528: benign IPv6 DestOpts->Fragment->WG must still reassemble and decap"
        );
    }
}

// =====================================================================
// 8. Fail-on-revert for `flowless ||` (`extra.ports_unknown = true`) and
//    fail-closed unparseable outer flow context (`Rejected`, not
//    `NotEvaluated`) in `enforce_tunnel_outer_input_filter`.
// =====================================================================
#[test]
fn flowless_wg_tail_and_truncated_head_fail_port_range_closed_19528() {
    let _lock = gre_outer_frag_counter_test_lock();
    let (forwarding, init, rpub) = wg_fixture_19528(
        "inet",
        vec![
            FirewallTermSnapshot {
                name: "allow-low".to_string(),
                protocols: vec!["udp".to_string()],
                destination_ports: vec!["0-1023".to_string()],
                count: "c-low".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "allow-wg".to_string(),
                protocols: vec!["udp".to_string()],
                destination_ports: vec![WG_PORT_19528.to_string()],
                count: "c-wg".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "deny-rest".to_string(),
                count: "c-deny".to_string(),
                action: "discard".to_string(),
                ..Default::default()
            },
        ],
        Vec::new(),
    );
    let low_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .unwrap()
        .terms[0]
        .counter
        .clone();
    let wg_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .unwrap()
        .terms[1]
        .counter
        .clone();
    let deny_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .unwrap()
        .terms[2]
        .counter
        .clone();

    let inner = wg_inner_v4_19528();
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
    let whole = wg_outer_v4_frame_19528(&wire[..enc.len], 0x9540, WG_PEER_V4_19528);
    let (head, tail) = split_v4_outer_19528(&whole, 14, 16);

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("ge-0-0-2.80");
    let ha_state = txn_ha_state();
    let mut sessions = SessionTable::new();

    // (a) Admitted WG trailing fragment carries synthetic (0, 0) ports and
    //     MUST NOT match `destination-port 0-1023`; it must fail closed to deny.
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &head,
        wg_v4_meta_19528(head.len(), true, WG_PEER_V4_19528),
        true,
    );
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &tail,
        wg_v4_meta_19528(tail.len(), false, WG_PEER_V4_19528),
        true,
    );
    crate::filter::flush_recorded_filter_counters();
    assert_eq!(wg_counter.packets.load(Ordering::Relaxed), 1);
    assert_eq!(
        low_counter.packets.load(Ordering::Relaxed),
        0,
        "#19528: flowless WG tail must never match destination-port 0-1023 on synthetic port 0"
    );
    assert_eq!(
        deny_counter.packets.load(Ordering::Relaxed),
        1,
        "#19528: flowless WG tail must fail port terms closed and hit deny-rest"
    );
    assert_eq!(count_wg_tunnel_sessions(&sessions), 0);

    // (b) Direct fail-on-revert for `flowless ||`: a non-trailing UDP packet
    //     whose declared IP length truncates the L4 ports (`is_fragment == false`,
    //     `parse_session_flow_from_bytes == None`, `flowless == true`) MUST set
    //     `extra.ports_unknown = true` so `destination-port 0-1023` does NOT match.
    let mut trunc_udp = whole[..14 + 20 + 2].to_vec();
    trunc_udp[14 + 2..14 + 4].copy_from_slice(&22u16.to_be_bytes());
    trunc_udp[14 + 10] = 0;
    trunc_udp[14 + 11] = 0;
    let sum = checksum16(&trunc_udp[14..34]);
    trunc_udp[14 + 10..14 + 12].copy_from_slice(&sum.to_be_bytes());
    let mut trunc_meta = wg_v4_meta_19528(trunc_udp.len(), true, WG_PEER_V4_19528);
    trunc_meta.flow_src_port = 0;
    trunc_meta.flow_dst_port = 0;
    let mut counters = BatchCounters::default();
    let outcome = crate::afxdp::poll_descriptor::filter::enforce_tunnel_outer_input_filter(
        &mut binding.tx_pipeline,
        &forwarding,
        None,
        12,
        &trunc_udp,
        trunc_meta,
        &mut counters,
        1_000_000,
    );
    crate::filter::flush_recorded_filter_counters();
    assert!(
        matches!(
            outcome,
            crate::afxdp::poll_descriptor::filter::TunnelOuterInputFilterOutcome::Rejected
        ),
        "#19528: flowless truncated UDP packet must fail destination-port 0-1023 closed -> Rejected"
    );
    assert_eq!(
        low_counter.packets.load(Ordering::Relaxed),
        0,
        "#19528: flowless truncated UDP packet must NOT match destination-port 0-1023"
    );
    assert_eq!(deny_counter.packets.load(Ordering::Relaxed), 2);

    // (c) Attached filter + unparseable flow context (`addr_family = 0`):
    //     MUST fail closed (`Rejected`), NOT `NotEvaluated`.
    let mut bad_family_meta = trunc_meta;
    bad_family_meta.addr_family = 0;
    let fail_closed = crate::afxdp::poll_descriptor::filter::enforce_tunnel_outer_input_filter(
        &mut binding.tx_pipeline,
        &forwarding,
        None,
        12,
        &trunc_udp,
        bad_family_meta,
        &mut counters,
        1_000_001,
    );
    assert!(
        matches!(
            fail_closed,
            crate::afxdp::poll_descriptor::filter::TunnelOuterInputFilterOutcome::Rejected
        ),
        "#19528: unparseable outer flow with attached underlay filter must fail closed (Rejected)"
    );
}

// =====================================================================
// 9. Fail-on-revert for `wire_outer_addresses`: IPv4 and IPv6 GRE outer
//    fragments with zeroed `meta.flow_src_addr` / `meta.flow_dst_addr`
//    must still match `source-address` / `destination-address` discard
//    terms from the wire L3 header.
// =====================================================================
#[test]
fn zeroed_meta_flow_addrs_recover_wire_outer_v4_and_v6_19528() {
    let _lock = gre_outer_frag_counter_test_lock();

    // IPv4 with zeroed metadata addresses
    {
        let mut snapshot = gre_to_self_snapshot();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in".to_string(),
            family: "inet".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "block-pair".to_string(),
                    source_addresses: vec!["203.0.113.9/32".to_string()],
                    destination_addresses: vec!["172.16.80.8/32".to_string()],
                    count: "c-pair4".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v4 = "underlay-in".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let pair_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();

        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, rx) = gre_deliveries_19528();

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v4(80, &inner);
        let (head, _) = split_v4_outer_19528(&whole, 18, 16);
        // Deliberately leave flow_src_addr / flow_dst_addr zeroed!
        let mut meta = gre_to_self_outer_meta(80, head.len());
        meta.flow_src_addr = [0u8; 16];
        meta.flow_dst_addr = [0u8; 16];

        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            meta,
            &deliveries,
        );
        crate::filter::flush_recorded_filter_counters();
        assert_eq!(
            pair_counter.packets.load(Ordering::Relaxed),
            1,
            "#19528: IPv4 GRE head with zeroed meta addrs must recover wire L3 src/dst"
        );
        assert_eq!(binding.gre_reassembler.buffered_len(), 0);
        assert!(rx.try_recv().is_err());
    }

    // IPv6 with zeroed metadata addresses
    {
        let mut snapshot = gre_to_self_snapshot_v6();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in6".to_string(),
            family: "inet6".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "block-pair6".to_string(),
                    source_addresses: vec!["2001:db8::109/128".to_string()],
                    destination_addresses: vec!["2001:559:8585:80::8/128".to_string()],
                    count: "c-pair6".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v6 = "underlay-in6".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let pair_counter = forwarding
            .filter_state
            .iface_filter_v6_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();

        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, rx) = gre_deliveries_19528();

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v6(80, &inner);
        let (head, _) = split_gre_v6_outer_19528(&whole, 18, 16);
        let mut meta = gre_v6_frag_meta_19528(&head, 80, true);
        meta.flow_src_addr = [0u8; 16];
        meta.flow_dst_addr = [0u8; 16];

        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            meta,
            &deliveries,
        );
        crate::filter::flush_recorded_filter_counters();
        assert_eq!(
            pair_counter.packets.load(Ordering::Relaxed),
            1,
            "#19528: IPv6 GRE head with zeroed meta addrs must recover wire L3 src/dst"
        );
        assert_eq!(binding.gre_reassembler.buffered_len(), 0);
        assert!(rx.try_recv().is_err());
    }
}

// =====================================================================
// 10. Policer RED drops on outer fragments (GRE head & tail, WG head):
//     tight burst triggers RED discard before reassembly, leaving pool
//     empty on head drop and preventing decap.
// =====================================================================
#[test]
fn policer_red_drops_outer_fragments_gre_and_wg_19528() {
    let _lock = gre_outer_frag_counter_test_lock();

    // (a) GRE head goes RED immediately (burst = 1B) -> pool stays empty, no decap.
    {
        let mut snapshot = gre_to_self_snapshot();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in".to_string(),
            family: "inet".to_string(),
            terms: vec![FirewallTermSnapshot {
                name: "police-gre".to_string(),
                protocols: vec!["gre".to_string()],
                count: "c-gre".to_string(),
                policer: "p-tight".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        }];
        snapshot.three_color_policers = vec![ThreeColorPolicerSnapshot {
            name: "p-tight".to_string(),
            mode: "single-rate".to_string(),
            color_blind: true,
            committed_rate_bytes_per_sec: 1,
            committed_burst_bytes: 1,
            peak_or_excess_burst_bytes: 1,
            then_action: "discard".to_string(),
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v4 = "underlay-in".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, rx) = gre_deliveries_19528();

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v4(80, &inner);
        let (head, tail) = split_v4_outer_19528(&whole, 18, 16);

        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            gre_v4_frag_meta_19528(&head, 80, true),
            &deliveries,
        );
        assert_eq!(
            binding.gre_reassembler.buffered_len(),
            0,
            "#19528: policer-RED GRE head must drop before pool admission"
        );
        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            gre_v4_frag_meta_19528(&tail, 80, false),
            &deliveries,
        );
        let dropped: u64 = forwarding
            .filter_state
            .three_color_policer_statuses()
            .into_iter()
            .filter(|s| s.name == "p-tight")
            .map(|s| s.drop_packets)
            .sum();
        assert_eq!(
            dropped, 2,
            "#19528: both RED GRE fragments must increment policer drop_packets"
        );
        assert!(rx.try_recv().is_err());
    }

    // (b) WG head goes RED immediately (burst = 1B) -> pool stays empty, 0 sessions.
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet",
            vec![
                FirewallTermSnapshot {
                    name: "police-wg".to_string(),
                    protocols: vec!["udp".to_string()],
                    destination_ports: vec![WG_PORT_19528.to_string()],
                    policer: "p-wg-tight".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "allow-frags".to_string(),
                    is_fragment: true,
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            vec![ThreeColorPolicerSnapshot {
                name: "p-wg-tight".to_string(),
                mode: "single-rate".to_string(),
                color_blind: true,
                committed_rate_bytes_per_sec: 1,
                committed_burst_bytes: 1,
                peak_or_excess_burst_bytes: 1,
                then_action: "discard".to_string(),
                ..Default::default()
            }],
        );
        let inner = wg_inner_v4_19528();
        let mut wire = vec![0u8; 2048];
        let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
        let whole = wg_outer_v4_frame_19528(&wire[..enc.len], 0x9550, WG_PEER_V4_19528);
        let (head, tail) = split_v4_outer_19528(&whole, 14, 16);

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();

        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            wg_v4_meta_19528(head.len(), true, WG_PEER_V4_19528),
            true,
        );
        assert_eq!(
            binding.gre_reassembler.buffered_len(),
            0,
            "#19528: policer-RED WG head must drop before pool admission"
        );
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            wg_v4_meta_19528(tail.len(), false, WG_PEER_V4_19528),
            true,
        );
        let dropped: u64 = forwarding
            .filter_state
            .three_color_policer_statuses()
            .into_iter()
            .filter(|s| s.name == "p-wg-tight")
            .map(|s| s.drop_packets)
            .sum();
        assert_eq!(dropped, 1, "#19528: RED WG head must charge policer drop_packets");
        assert_eq!(count_wg_tunnel_sessions(&sessions), 0);
    }
}

// =====================================================================
// 11. Out-of-order (tail-before-head), transit GRE fragments, and WG
//     `NotCandidate` fragments (stray tail & non-listener UDP):
//     each wire fragment evaluates the underlay input filter EXACTLY
//     once (never skipped, never double-counted) and leaves pool empty
//     when no head was admitted.
// =====================================================================
#[test]
fn out_of_order_transit_and_not_candidate_fragments_evaluate_once_19528() {
    let _lock = gre_outer_frag_counter_test_lock();

    // (a) Endpoint-targeted GRE tail-before-head + transit (non-configured) GRE tail
    {
        let mut snapshot = gre_to_self_snapshot();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in".to_string(),
            family: "inet".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "count-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".to_string(),
                    count: "c-head".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v4 = "underlay-in".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let head_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, rx) = gre_deliveries_19528();

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v4(80, &inner);
        let (head, tail) = split_v4_outer_19528(&whole, 18, 16);

        // Out-of-order: endpoint GRE tail before head -> counted once, pool stays 0.
        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            gre_v4_frag_meta_19528(&tail, 80, false),
            &deliveries,
        );
        crate::filter::flush_recorded_filter_counters();
        assert_eq!(frag_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(binding.gre_reassembler.buffered_len(), 0);

        // Transit (non-configured endpoint) GRE tail: falls through NotGre to
        // downstream flowless filter -> counted EXACTLY once, pool stays 0.
        let mut transit_tail = tail.clone();
        transit_tail[18 + 12..18 + 16].copy_from_slice(&[198, 51, 100, 1]);
        transit_tail[18 + 16..18 + 20].copy_from_slice(&[198, 51, 100, 2]);
        transit_tail[18 + 10] = 0;
        transit_tail[18 + 11] = 0;
        let sum = checksum16(&transit_tail[18..18 + 20]);
        transit_tail[18 + 10..18 + 12].copy_from_slice(&sum.to_be_bytes());
        let mut transit_meta = gre_v4_frag_meta_19528(&transit_tail, 80, false);
        transit_meta.flow_src_addr[..4].copy_from_slice(&[198, 51, 100, 1]);
        transit_meta.flow_dst_addr[..4].copy_from_slice(&[198, 51, 100, 2]);
        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &transit_tail,
            transit_meta,
            &deliveries,
        );
        crate::filter::flush_recorded_filter_counters();
        assert_eq!(
            frag_counter.packets.load(Ordering::Relaxed),
            2,
            "#19528: transit GRE tail must fall through NotGre and count exactly once downstream"
        );
        assert_eq!(binding.gre_reassembler.buffered_len(), 0);

        // Legitimate head + tail still reassemble and decap cleanly.
        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            gre_v4_frag_meta_19528(&head, 80, true),
            &deliveries,
        );
        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            gre_v4_frag_meta_19528(&tail, 80, false),
            &deliveries,
        );
        crate::filter::flush_recorded_filter_counters();
        assert_eq!(head_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(frag_counter.packets.load(Ordering::Relaxed), 3);
        assert_eq!(rx.try_recv().expect("GRE head+tail must decap"), inner);
    }

    // (b) WG `NotCandidate`: stray WG tail (tail-before-head) and non-listener
    //     UDP fragment (dst_port 5353) fall through NotWg to downstream filter
    //     and count EXACTLY once each with zero pool state.
    {
        let (forwarding, init, rpub) = wg_fixture_19528(
            "inet",
            vec![
                FirewallTermSnapshot {
                    name: "drop-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "count-udp".to_string(),
                    protocols: vec!["udp".to_string()],
                    count: "c-udp".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            Vec::new(),
        );
        let frag_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let udp_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[1]
            .counter
            .clone();

        let inner = wg_inner_v4_19528();
        let mut wire = vec![0u8; 2048];
        let enc = init.try_encap(&rpub, &inner, &mut wire).unwrap();
        let whole = wg_outer_v4_frame_19528(&wire[..enc.len], 0x9560, WG_PEER_V4_19528);
        let (_, stray_tail) = split_v4_outer_19528(&whole, 14, 16);

        // Non-listener UDP head+tail (dst_port = 5353).
        let mut other_whole = whole.clone();
        other_whole[36..38].copy_from_slice(&5353u16.to_be_bytes());
        let (other_head, other_tail) = split_v4_outer_19528(&other_whole, 14, 16);
        let mut other_hmeta = wg_v4_meta_19528(other_head.len(), true, WG_PEER_V4_19528);
        other_hmeta.flow_dst_port = 5353;

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("ge-0-0-2.80");
        let ha_state = txn_ha_state();
        let mut sessions = SessionTable::new();

        // Stray WG tail (NotCandidate -> NotWg -> downstream flowless filter once)
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &stray_tail,
            wg_v4_meta_19528(stray_tail.len(), false, WG_PEER_V4_19528),
            true,
        );
        // Non-listener UDP head + tail (both NotCandidate -> NotWg -> downstream once)
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &other_head,
            other_hmeta,
            true,
        );
        txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &other_tail,
            wg_v4_meta_19528(other_tail.len(), false, WG_PEER_V4_19528),
            true,
        );
        crate::filter::flush_recorded_filter_counters();

        assert_eq!(
            frag_counter.packets.load(Ordering::Relaxed),
            2,
            "#19528: stray WG tail + non-listener UDP tail must each hit downstream is-fragment once"
        );
        assert_eq!(
            udp_counter.packets.load(Ordering::Relaxed),
            1,
            "#19528: non-listener UDP head must hit downstream udp filter exactly once"
        );
        assert_eq!(binding.gre_reassembler.buffered_len(), 0);
    }
}

// =====================================================================
// 12. `then reject` (suppressed on trailing fragments per RFC 1812,
//     permitted on head) and `then log` single-emission (exactly 1 log
//     per wire fragment, NEVER a 3rd log on synthetic reassembly).
// =====================================================================
#[test]
fn outer_fragment_then_reject_and_then_log_semantics_19528() {
    let _lock = gre_outer_frag_counter_test_lock();

    // (a) `then log` on accepted fragmented GRE: exactly 2 FilterLog events
    //     (1 head + 1 tail, never 3 on synthetic reassembled datagram).
    {
        let mut snapshot = gre_to_self_snapshot();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in".to_string(),
            family: "inet".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "log-frags".to_string(),
                    is_fragment: true,
                    count: "c-frag".to_string(),
                    log: true,
                    action: "accept".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "log-gre".to_string(),
                    protocols: vec!["gre".to_string()],
                    count: "c-gre".to_string(),
                    log: true,
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v4 = "underlay-in".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, rx) = gre_deliveries_19528();
        let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
            64,
            crate::event_stream::DataplaneEventRateLimitConfig {
                events_per_second: 0,
                burst: 0,
                session_close_events_per_second: 0,
                session_close_burst: 0,
                session_create_events_per_second: 0,
                session_create_burst: 0,
            },
        );

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v4(80, &inner);
        let (head, tail) = split_v4_outer_19528(&whole, 18, 16);

        txn_run_descriptor_with_event_stream(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            gre_v4_frag_meta_19528(&head, 80, true),
            &deliveries,
            &event_handle,
        );
        txn_run_descriptor_with_event_stream(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            gre_v4_frag_meta_19528(&tail, 80, false),
            &deliveries,
            &event_handle,
        );

        let filter_logs: Vec<_> = event_rx
            .try_iter()
            .filter_map(|f| f.decode_dataplane_event())
            .filter(|ev| ev.kind == crate::event_stream::codec::DataplaneEventKind::FilterLog)
            .collect();
        assert_eq!(
            filter_logs.len(),
            2,
            "#19528: fragmented GRE with `then log` must emit exactly 2 FilterLog events (head + tail), never 3"
        );
        assert_eq!(rx.try_recv().expect("logged GRE must decap"), inner);
    }

    // (b) `from is-fragment then { count; log; reject; }`: trailing GRE fragment
    //     drops silently (RFC 1812 suppresses ICMP error on non-first fragment ->
    //     filter_reject_sent == 0), emits 1 FilterLog, and does not decap.
    {
        let mut snapshot = gre_to_self_snapshot();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in".to_string(),
            family: "inet".to_string(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "reject-frags".to_string(),
                    is_fragment: true,
                    count: "c-rej".to_string(),
                    log: true,
                    action: "reject".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "default-accept".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v4 = "underlay-in".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let rej_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, rx) = gre_deliveries_19528();
        let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
            64,
            crate::event_stream::DataplaneEventRateLimitConfig {
                events_per_second: 0,
                burst: 0,
                session_close_events_per_second: 0,
                session_close_burst: 0,
                session_create_events_per_second: 0,
                session_create_burst: 0,
            },
        );

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v4(80, &inner);
        let (head, tail) = split_v4_outer_19528(&whole, 18, 16);

        txn_run_descriptor_with_event_stream(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            gre_v4_frag_meta_19528(&head, 80, true),
            &deliveries,
            &event_handle,
        );
        let (tail_batch, _) = txn_run_descriptor_with_event_stream(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            gre_v4_frag_meta_19528(&tail, 80, false),
            &deliveries,
            &event_handle,
        );
        crate::filter::flush_recorded_filter_counters();

        assert_eq!(rej_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(
            tail_batch.filter_reject_sent, 0,
            "#19528: RFC 1812 suppresses ICMP reject reply for trailing fragment"
        );
        let filter_logs: Vec<_> = event_rx
            .try_iter()
            .filter_map(|f| f.decode_dataplane_event())
            .filter(|ev| ev.kind == crate::event_stream::codec::DataplaneEventKind::FilterLog)
            .collect();
        assert_eq!(
            filter_logs.len(),
            1,
            "#19528: rejected trailing fragment must emit exactly 1 FilterLog"
        );
        assert!(rx.try_recv().is_err());
    }

    // (c) `from protocol gre then { count; log; reject; }` on a GRE HEAD
    //     (offset 0, MF=1): RFC 1812 permits ICMP unreachable on first
    //     fragments -> filter_reject_sent == 1, pool stays empty, 1 FilterLog.
    {
        let mut snapshot = gre_to_self_snapshot();
        snapshot.filters = vec![FirewallFilterSnapshot {
            name: "underlay-in".to_string(),
            family: "inet".to_string(),
            terms: vec![FirewallTermSnapshot {
                name: "reject-gre".to_string(),
                protocols: vec!["gre".to_string()],
                count: "c-rej-head".to_string(),
                log: true,
                action: "reject".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        }];
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 12)
            .unwrap()
            .filter_input_v4 = "underlay-in".to_string();
        let forwarding = build_forwarding_state(&snapshot);
        let rej_counter = forwarding
            .filter_state
            .iface_filter_v4_fast
            .get(&12)
            .unwrap()
            .terms[0]
            .counter
            .clone();
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
        binding.interface = Arc::<str>::from("ge-0-0-0");
        let mut sessions = SessionTable::new();
        let (deliveries, rx) = gre_deliveries_19528();
        let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
            64,
            crate::event_stream::DataplaneEventRateLimitConfig {
                events_per_second: 0,
                burst: 0,
                session_close_events_per_second: 0,
                session_close_burst: 0,
                session_create_events_per_second: 0,
                session_create_burst: 0,
            },
        );

        let inner = build_gre_inner_icmp_packet_v4();
        let whole = build_gre_to_self_outer_frame_v4(80, &inner);
        let (head, _) = split_v4_outer_19528(&whole, 18, 16);

        let (head_batch, _) = txn_run_descriptor_with_event_stream(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            gre_v4_frag_meta_19528(&head, 80, true),
            &deliveries,
            &event_handle,
        );
        crate::filter::flush_recorded_filter_counters();

        assert_eq!(rej_counter.packets.load(Ordering::Relaxed), 1);
        assert_eq!(
            head_batch.filter_reject_sent, 1,
            "#19528: rejected first fragment (offset 0) must enqueue ICMP reject reply"
        );
        assert_eq!(
            binding.gre_reassembler.buffered_len(),
            0,
            "#19528: rejected head must consume zero reassembly pool slots"
        );
        let filter_logs: Vec<_> = event_rx
            .try_iter()
            .filter_map(|f| f.decode_dataplane_event())
            .filter(|ev| ev.kind == crate::event_stream::codec::DataplaneEventKind::FilterLog)
            .collect();
        assert_eq!(filter_logs.len(), 1);
        assert!(rx.try_recv().is_err());
    }
}
