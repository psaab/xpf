//! #15102: outer-fragmented WireGuard must reassemble before decap, and a
//! WG tail must stay on the helper (not the kernel).

use super::*;
use crate::afxdp::forwarding_build::build_forwarding_state;
use crate::afxdp::gre_reassembly::{GreReassembler, OfferAdmission, gre_outer_frag_counter_test_lock};
use crate::afxdp::poll_stages::{WgDecapStage, stage_wg_decap};
use crate::afxdp::test_fixtures::wg_outer_mtu_snapshot;
use crate::afxdp::tests_support::txn_run_descriptor_with_reinjector;
use crate::afxdp::wg::tests::established_pair;
use crate::afxdp::wg::{WgEngine, WgWorkerScratch};

#[path = "../../../userspace-xdp/src/gre_classify.rs"]
mod shim_gre_classify;

const WG_PORT_15102: u16 = 51820;
const XPF_OUTER_15102: [u8; 4] = [172, 16, 80, 8];
const PEER_OUTER_15102: [u8; 4] = [203, 0, 113, 7];

fn inner_v4_15102(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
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

fn outer_frame_15102(record: &[u8], dst_port: u16) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 20 + 8 + record.len()];
    f[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    let ip_total = (20 + 8 + record.len()) as u16;
    f[16..18].copy_from_slice(&ip_total.to_be_bytes());
    f[18..20].copy_from_slice(&0x1510u16.to_be_bytes());
    f[22] = 64;
    f[23] = PROTO_UDP;
    f[26..30].copy_from_slice(&PEER_OUTER_15102);
    f[30..34].copy_from_slice(&XPF_OUTER_15102);
    f[34..36].copy_from_slice(&51820u16.to_be_bytes());
    f[36..38].copy_from_slice(&dst_port.to_be_bytes());
    let udp_len = (8 + record.len()) as u16;
    f[38..40].copy_from_slice(&udp_len.to_be_bytes());
    f[42..].copy_from_slice(record);
    f
}

fn outer_meta_15102(frame_len: usize) -> UserspaceDpMeta {
    let mut m = UserspaceDpMeta {
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: frame_len as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        config_generation: 0x5150_4646,
        fib_generation: 0x0BAD_F00D,
        rx_queue_index: 3,
        ingress_ifindex: 12,
        ..UserspaceDpMeta::default()
    };
    m.flow_src_addr[..4].copy_from_slice(&PEER_OUTER_15102);
    m.flow_dst_addr[..4].copy_from_slice(&XPF_OUTER_15102);
    m.flow_src_port = 51820;
    m.flow_dst_port = WG_PORT_15102;
    m
}

fn split_v4_outer_wg(frame: &[u8], split_payload: usize) -> (Vec<u8>, Vec<u8>) {
    let l3 = 14usize;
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
        let field = ((off_units & 0x1fff) | if more { 0x2000 } else { 0 }) as u16;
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

fn frag_meta_wg(frame: &[u8], first: bool) -> UserspaceDpMeta {
    let mut meta = outer_meta_15102(frame.len());
    if !first {
        meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
        meta.flow_src_port = 0;
        meta.flow_dst_port = 0;
    }
    meta
}

fn forwarding_with_engine_15102(resp: WgEngine) -> ForwardingState {
    let mut forwarding = build_forwarding_state(&wg_outer_mtu_snapshot());
    let id = *forwarding
        .wg_engines
        .keys()
        .next()
        .expect("fixture configures a WireGuard tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    forwarding
}

fn encrypted_frames_15102() -> (ForwardingState, Vec<u8>, Vec<u8>, Vec<u8>) {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let forwarding = forwarding_with_engine_15102(resp);
    let inner = inner_v4_15102([10, 123, 0, 5], [10, 0, 61, 102]);
    // Two DISTINCT records (encap advances the counter): the whole-record
    // control must not consume the fragmented record, or the engine's
    // replay window correctly refuses its second open.
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&resp_pub, &inner, &mut wire)
        .expect("encap control");
    let control_frame = outer_frame_15102(&wire[..enc.len], WG_PORT_15102);
    let mut wire2 = vec![0u8; 2048];
    let enc2 = init
        .try_encap(&resp_pub, &inner, &mut wire2)
        .expect("encap fragmented");
    let frame = outer_frame_15102(&wire2[..enc2.len], WG_PORT_15102);
    (forwarding, control_frame, frame, inner)
}

/// #18560: the shared reassembly pool must not splice a CURRENT-view WG tail
/// into a HELD-view head. The reverse FIB stamp is intentionally the only
/// generation change here; GRE coverage pins the config-generation case.
#[test]
fn wg_fragments_from_different_fib_generations_do_not_reassemble_18560() {
    let _lock = gre_outer_frag_counter_test_lock();
    let (forwarding, _control, frag_whole, inner) = encrypted_frames_15102();
    let scratch = WgWorkerScratch::new(4096);
    let (head, tail) = split_v4_outer_wg(&frag_whole, 16);
    let old_head_meta = frag_meta_wg(&head, true);
    let mut current_tail_meta = frag_meta_wg(&tail, false);
    current_tail_meta.fib_generation = current_tail_meta.fib_generation.wrapping_add(1);
    let old_tail_meta = frag_meta_wg(&tail, false);
    let mut pool = GreReassembler::new();
    let mut allows = |_: &[u8], _: UserspaceDpMeta| true;

    assert!(matches!(
        stage_wg_decap(
            &head,
            old_head_meta,
            &forwarding,
            &scratch,
            &mut pool,
            10,
            &mut allows,
        ),
        WgDecapStage::Buffered
    ));
    assert_eq!(pool.buffered_len(), 1, "the old-view WG head is buffered");
    assert!(matches!(
        stage_wg_decap(
            &tail,
            current_tail_meta,
            &forwarding,
            &scratch,
            &mut pool,
            11,
            &mut allows,
        ),
        WgDecapStage::NotWg(_)
    ));
    assert_eq!(
        pool.buffered_len(),
        1,
        "the current-view tail must not consume the old-view head"
    );
    match stage_wg_decap(
        &tail,
        old_tail_meta,
        &forwarding,
        &scratch,
        &mut pool,
        12,
        &mut allows,
    ) {
        WgDecapStage::Decapped(_, frame) => {
            assert_eq!(&frame[14..], &inner[..], "same-view fragments still decap");
        }
        _ => panic!("same-generation WG fragments must complete"),
    }
    assert_eq!(pool.buffered_len(), 0);
}
#[test]
fn wg_outer_fragment_v4_reassembles_and_decaps_exactly_once_15102() {
    let _lock = gre_outer_frag_counter_test_lock();
    let (forwarding, whole, frag_whole, inner) = encrypted_frames_15102();
    let scratch = WgWorkerScratch::new(4096);
    // Control: whole decaps.
    let control = crate::afxdp::wg::decap::try_wg_decap_from_frame(
        &whole,
        outer_meta_15102(whole.len()),
        &forwarding,
        &scratch,
    )
    .expect("whole WG control must decap");
    assert_eq!(&control.frame[14..], &inner[..]);

    let (head, tail) = split_v4_outer_wg(&frag_whole, 16);
    // Premise: head alone must NOT decap (truncated AEAD record). On
    // pre-fix master this is the failure the issue names; the stage had
    // no fragment branch at all.
    assert!(
        crate::afxdp::wg::decap::try_wg_decap_from_frame(
            &head,
            frag_meta_wg(&head, true),
            &forwarding,
            &scratch
        )
        .is_none(),
        "fragment head alone must not decap"
    );

    let mut pool = GreReassembler::new();
    let now = 3_000_000_000u64;
    let mut allows = |_: &[u8], _: UserspaceDpMeta| true;
    // Tail first: no buffered head -> not buffered, no state created.
    match stage_wg_decap(
        &tail,
        frag_meta_wg(&tail, false),
        &forwarding,
        &scratch,
        &mut pool,
        now,
        &mut allows,
    ) {
        WgDecapStage::NotWg(_) => {}
        WgDecapStage::Buffered => panic!("stray WG tail must not be buffered without a head"),
        WgDecapStage::Decapped(..) => panic!("stray tail must not decap"),
        WgDecapStage::FilterDropped => panic!("stray tail must not filter-drop"),
    }
    assert_eq!(
        pool.buffered_len(),
        0,
        "stray tail creates no reassembly state"
    );

    // Head: buffered.
    match stage_wg_decap(
        &head,
        frag_meta_wg(&head, true),
        &forwarding,
        &scratch,
        &mut pool,
        now + 1,
        &mut allows,
    ) {
        WgDecapStage::Buffered => {}
        other => panic!(
            "WG head must buffer, got {}",
            match other {
                WgDecapStage::Decapped(..) => "Decapped",
                WgDecapStage::NotWg(_) => "NotWg",
                WgDecapStage::FilterDropped => "FilterDropped",
                WgDecapStage::Buffered => unreachable!(),
            }
        ),
    }
    // Tail completes: decaps exactly once, inner byte-identical.
    match stage_wg_decap(
        &tail,
        frag_meta_wg(&tail, false),
        &forwarding,
        &scratch,
        &mut pool,
        now + 2,
        &mut allows,
    ) {
        WgDecapStage::Decapped(_meta, frame) => {
            assert_eq!(
                &frame[14..],
                &inner[..],
                "reassembled WG inner must be byte-identical"
            );
        }
        WgDecapStage::Buffered => panic!("head+tail must complete and decap"),
        WgDecapStage::NotWg(_) => panic!("head+tail must decap, got NotWg"),
        WgDecapStage::FilterDropped => panic!("head+tail must decap, got FilterDropped"),
    }
    // Replay tail: no second decap, no state.
    match stage_wg_decap(
        &tail,
        frag_meta_wg(&tail, false),
        &forwarding,
        &scratch,
        &mut pool,
        now + 3,
        &mut allows,
    ) {
        WgDecapStage::NotWg(_) | WgDecapStage::Buffered => {}
        WgDecapStage::Decapped(..) => panic!("replayed tail must not decap a second time"),
        WgDecapStage::FilterDropped => panic!("replayed tail must not filter-drop"),
    }
    assert_eq!(pool.buffered_len(), 0);
}

/// #16438/#19322: WG fragment steering is qualified by `listener_admitted`
/// (the port-0 sentinel in `USERSPACE_WG_ZONE_ADMISSION` for this arrival
/// zone and destination address). When `listener_admitted` is false (any
/// non-WG local address, non-source address, cross-zone arrival, or transit),
/// NEITHER healthy nor degraded classifies the fragment as WG — non-WG local
/// heads and tails both pass to the kernel instead of splitting. For an
/// actual WG-listener address (`listener_admitted == true`), the healthy
/// path keeps BOTH head and tail on the helper (so WG outer fragments
/// reassemble AND co-hosted fragmented UDP stays together via #13926
/// FragAssoc), while the degraded path remains tail-only (head unexcluded,
/// tail drops fail-closed per #16438). The test runs the real helpers by
/// source path, so reverting either gate flips rows red.

#[test]
fn wg_fragment_shim_truth_table_15102() {
    use shim_gre_classify::wg_fragment_stays_on_helper;
    // (protocol, wire, is_fragment, wg_rx_armed, listener_admitted, stays)
    let cases = [
        (
            17u8,
            17u8,
            true,
            true,
            true,
            true,
            "first fragment (UDP head) to WG-listener IP stays on helper on the healthy path",
        ),
        (
            255,
            17,
            true,
            true,
            true,
            true,
            "WG tail (255/UDP) to WG-listener IP stays on helper, not cpumap_or_pass",
        ),
        (
            17,
            17,
            true,
            true,
            false,
            false,
            "#19322: UDP head to non-WG local IP must NOT be captured by WG fragment arm",
        ),
        (
            255,
            17,
            true,
            true,
            false,
            false,
            "#19322: UDP tail to non-WG local IP must NOT be split to helper when WG is configured",
        ),
        (
            17,
            17,
            false,
            true,
            true,
            false,
            "whole UDP keeps ordinary disposition",
        ),
        (
            255,
            17,
            true,
            false,
            true,
            false,
            "no WG configured: tail keeps ordinary disposition",
        ),
        (
            255,
            47,
            true,
            true,
            true,
            false,
            "GRE tail is not WG reassembly",
        ),
        (
            255,
            6,
            true,
            true,
            true,
            false,
            "TCP tail is not WG reassembly",
        ),
        (
            4,
            17,
            true,
            true,
            true,
            false,
            "transport-data head is claimed via wg_worker_claim, predicate row needs UDP/255",
        ),
    ];
    for (p, w, frag, armed, listener_admitted, want, why) in cases {
        assert_eq!(
            wg_fragment_stays_on_helper(p, w, frag, armed, listener_admitted),
            want,
            "{why}"
        );
    }
    // #16438/#19322 degraded composition: head is NEVER excluded; tail is
    // excluded ONLY when `listener_admitted` proves the destination hosts a
    // configured WG listener in the arrival zone. Non-WG local tails stay
    // unexcluded so head+tail both pass to the kernel and reassemble.
    let degraded_cases = [
        (
            17u8,
            17u8,
            true,
            true,
            true,
            false,
            "degraded: fragmented UDP head (IKE/NAT-T/DNS or WG) is not excluded; local arms decide",
        ),
        (
            255,
            17,
            true,
            true,
            true,
            true,
            "degraded: WG-listener tail (255/UDP) remains excluded and drops fail-closed (#16438)",
        ),
        (
            255,
            17,
            true,
            true,
            false,
            false,
            "#19322 degraded: non-WG local UDP tail is NOT excluded, so it passes with its head",
        ),
        (
            17,
            17,
            false,
            true,
            true,
            false,
            "degraded: whole UDP is not excluded",
        ),
        (
            255,
            17,
            true,
            false,
            true,
            false,
            "degraded: no WG configured, tail is not excluded by the WG arm",
        ),
        (
            255,
            47,
            true,
            true,
            true,
            false,
            "degraded: GRE tail is not excluded by the WG arm",
        ),
    ];
    for (p, w, frag, armed, listener_admitted, want, why) in degraded_cases {
        assert_eq!(
            shim_gre_classify::wg_degraded_fragment_excluded(p, w, frag, armed, listener_admitted),
            want,
            "{why}"
        );
    }
    assert_eq!(shim_gre_classify::IP_PROTO_NO_L4, 255);
}

fn outer_frame_v6_15102(record: &[u8], dst_port: u16) -> Vec<u8> {
    let src: std::net::Ipv6Addr = "2001:db8::7".parse().unwrap();
    let dst: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut f = vec![0u8; 14 + 40 + 8 + record.len()];
    f[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    f[14] = 0x60;
    f[18..20].copy_from_slice(&((8 + record.len()) as u16).to_be_bytes());
    f[20] = PROTO_UDP;
    f[21] = 64;
    f[22..38].copy_from_slice(&src.octets());
    f[38..54].copy_from_slice(&dst.octets());
    f[54..56].copy_from_slice(&51820u16.to_be_bytes());
    f[56..58].copy_from_slice(&dst_port.to_be_bytes());
    f[58..60].copy_from_slice(&((8 + record.len()) as u16).to_be_bytes());
    f[62..].copy_from_slice(record);
    let _ = (src, dst);
    f
}

fn build_v6_outer_fragmented_wg(frame: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let l3 = 14usize;
    let payload = frame[l3 + 40..].to_vec();
    let split = 16usize;
    let mk = |offset_units: u16, more: bool, part: &[u8]| -> Vec<u8> {
        let mut f = frame[..l3].to_vec();
        f.extend_from_slice(&frame[l3..l3 + 4]);
        let plen = (8 + part.len()) as u16;
        f.extend_from_slice(&plen.to_be_bytes());
        f.push(44);
        f.push(64);
        f.extend_from_slice(&frame[l3 + 8..l3 + 40]);
        let word = ((offset_units & 0x1fff) << 3) | if more { 1 } else { 0 };
        f.push(PROTO_UDP);
        f.push(0);
        f.extend_from_slice(&word.to_be_bytes());
        f.extend_from_slice(&0x15102u32.to_be_bytes());
        f.extend_from_slice(part);
        f
    };
    (
        mk(0, true, &payload[..split]),
        mk((split / 8) as u16, false, &payload[split..]),
    )
}

fn frag_meta_v6_wg(frame: &[u8], first: bool) -> UserspaceDpMeta {
    let src: std::net::Ipv6Addr = "2001:db8::7".parse().unwrap();
    let dst: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut m = UserspaceDpMeta {
        l3_offset: 14,
        l4_offset: 14 + 48,
        payload_offset: 14 + 48,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        config_generation: 0x5150_4646,
        fib_generation: 0x0BAD_F00D,
        rx_queue_index: 3,
        ingress_ifindex: 12,
        ..UserspaceDpMeta::default()
    };
    m.flow_src_addr = src.octets();
    m.flow_dst_addr = dst.octets();
    if !first {
        m.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
    } else {
        m.flow_src_port = 51820;
        m.flow_dst_port = WG_PORT_15102;
        m.l4_offset = 14 + 48;
        m.payload_offset = m.l4_offset + 8;
    }
    m
}

#[test]
fn wg_outer_fragment_v6_reassembles_at_pool_level_15102() {
    // Pool-level v6: the reassembler must rebuild an unfragmented UDP
    // datagram (Fragment header removed, ports restored). Full WG decap
    // on a v6 listener is covered by the existing v6 decap cells; a v6
    // WG listener fixture with a live engine is the decap_tests harness.
    let _lock = gre_outer_frag_counter_test_lock();
    let record = vec![4u8; 64];
    let whole = outer_frame_v6_15102(&record, WG_PORT_15102);
    let (head, tail) = build_v6_outer_fragmented_wg(&whole);
    let mut pool = GreReassembler::new();
    let now = 4_000_000_000u64;
    assert!(
        pool.offer_for_protocol(&head, frag_meta_v6_wg(&head, true), now, PROTO_UDP, OfferAdmission::Head)
            .is_none()
    );
    let (frame, meta) = pool
        .offer_for_protocol(&tail, frag_meta_v6_wg(&tail, false), now + 1, PROTO_UDP, OfferAdmission::Tail)
        .expect("v6 WG head+tail must complete reassembly");
    assert_eq!(meta.protocol, PROTO_UDP);
    assert_eq!(meta.flow_dst_port, WG_PORT_15102);
    // Rebuilt frame carries the whole UDP datagram after the fixed header.
    let l3 = 14usize;
    assert_eq!(&frame[l3 + 40 + 8..], &record[..]);
    assert_eq!(
        frame[l3 + 6],
        PROTO_UDP,
        "Fragment next-header patched to UDP"
    );
}

/// #19322: when a firewall-local WAN IP hosts BOTH a WireGuard listener
/// (UDP/51820) AND another host-bound UDP service (e.g. IKE/500) without
/// `any-service`, keeping BOTH head and tail on the helper delivers both
/// fragments cleanly to the kernel via #13926 LocalDelivery FragAssoc
/// (zero `HostInboundDeny`), while orphan tails still fail closed and
/// fragmented WG data on 51820 still reassembles/decaps cleanly.
#[test]
fn cohosted_ike_udp_fragments_on_wg_listener_ip_deliver_without_any_service_19322() {
    let _lock = gre_outer_frag_counter_test_lock();
    let mut snapshot = wg_outer_mtu_snapshot();
    snapshot.generation = 7;
    snapshot.fib_generation = 9;
    // Standalone fixture (RG 0) so LocalDelivery is locally active without HA lease plumbing.
    for iface in &mut snapshot.interfaces {
        iface.redundancy_group = 0;
    }
    for ep in &mut snapshot.tunnel_endpoints {
        ep.redundancy_group = 0;
    }
    // Narrow wan zone host-inbound to ONLY `ike` and `dns` (NO `any-service`).
    for zone in &mut snapshot.zones {
        if zone.name == "wan" {
            zone.host_inbound_configured = true;
            zone.host_inbound_system_services = vec!["ike".to_string(), "dns".to_string()];
            zone.host_inbound_protocols.clear();
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("reth0.80");
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(1500));

    // Build a realistic fragmented IKEv2 IKE_SA_INIT datagram (UDP/500)
    // addressed to the WG-listener IP: 64-byte IKE payload split at 40 IP
    // payload bytes so the first fragment carries the 8B UDP header + complete
    // 28B IKEv2 header (initiator SPI non-zero, responder SPI zero) + 4B body,
    // and the tail carries the remaining 32B certificate payload.
    let mut ike_payload = vec![0u8; 64];
    ike_payload[0..8].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes()); // initiator SPI
    // responder SPI [8..16] stays 0 (new IKE initiation)
    ike_payload[16] = 33; // Next Payload: SA
    ike_payload[17] = 0x20; // IKEv2
    ike_payload[18] = 34; // IKE_SA_INIT
    ike_payload[19] = 0x08; // Initiator flag
    let ike_len = ike_payload.len() as u32;
    ike_payload[24..28].copy_from_slice(&ike_len.to_be_bytes());
    let mut whole_ike = outer_frame_15102(&ike_payload, 500);
    whole_ike[6..12].copy_from_slice(&[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
    whole_ike[34..36].copy_from_slice(&500u16.to_be_bytes());
    let (head, tail) = split_v4_outer_wg(&whole_ike, 40);

    let mut head_meta = frag_meta_wg(&head, true);
    head_meta.magic = USERSPACE_META_MAGIC;
    head_meta.version = USERSPACE_META_VERSION;
    head_meta.length = std::mem::size_of::<UserspaceDpMeta>() as u16;
    head_meta.rx_queue_index = 0;
    head_meta.ingress_vlan_id = 80;
    head_meta.config_generation = snapshot.generation;
    head_meta.fib_generation = snapshot.fib_generation;
    head_meta.flow_src_port = 500;
    head_meta.flow_dst_port = 500;
    let mut tail_meta = frag_meta_wg(&tail, false);
    tail_meta.magic = USERSPACE_META_MAGIC;
    tail_meta.version = USERSPACE_META_VERSION;
    tail_meta.length = std::mem::size_of::<UserspaceDpMeta>() as u16;
    tail_meta.rx_queue_index = 0;
    tail_meta.ingress_vlan_id = 80;
    tail_meta.config_generation = snapshot.generation;
    tail_meta.fib_generation = snapshot.fib_generation;
    tail_meta.flow_src_port = 0;
    tail_meta.flow_dst_port = 0;

    // 1. IKE/500 head arrives at worker -> NotWg -> Stage 11 IPsec passthrough
    //    admits IKE/500, installs sessionless LocalDelivery FragAssoc, and
    //    reinjects to host.
    let (batch_head, _dbg_head) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &head,
        head_meta,
        &reinjector,
    );
    assert_eq!(batch_head.host_inbound_denied_packets, 0);
    assert_eq!(
        binding.live.slow_path_packets.load(Ordering::Relaxed),
        1,
        "co-hosted IKE/500 head must be reinjected to kernel"
    );

    // 2. IKE/500 tail arrives at worker -> NotWg -> hits FragAssoc ->
    //    reinjects to host without HostInboundDeny (even without any-service).
    let (batch_tail, dbg_tail) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &tail,
        tail_meta,
        &reinjector,
    );
    assert_eq!(
        batch_tail.host_inbound_denied_packets, 0,
        "co-hosted IKE/500 tail must NOT be dropped with HostInboundDeny"
    );
    assert_eq!(dbg_tail.local, 1, "co-hosted IKE/500 tail must inherit LocalDelivery");
    assert_eq!(
        binding.live.slow_path_packets.load(Ordering::Relaxed),
        2,
        "both head and tail of co-hosted IKE/500 must reach the kernel"
    );

    // 3. Co-hosted DNS/53 fragmented pair (ordinary LocalDelivery session + #13926 FragAssoc).
    let mut whole_dns = outer_frame_15102(&ike_payload, 53);
    whole_dns[6..12].copy_from_slice(&[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
    whole_dns[18..20].copy_from_slice(&0x1934u16.to_be_bytes());
    whole_dns[34..36].copy_from_slice(&44444u16.to_be_bytes());
    let (dns_head, dns_tail) = split_v4_outer_wg(&whole_dns, 16);
    let mut dns_head_meta = head_meta;
    dns_head_meta.pkt_len = dns_head.len() as u16;
    dns_head_meta.flow_src_port = 44444;
    dns_head_meta.flow_dst_port = 53;
    let mut dns_tail_meta = tail_meta;
    dns_tail_meta.pkt_len = dns_tail.len() as u16;

    let (batch_dns_head, dbg_dns_head) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &dns_head,
        dns_head_meta,
        &reinjector,
    );
    assert_eq!(batch_dns_head.host_inbound_denied_packets, 0);
    assert_eq!(dbg_dns_head.local, 1, "co-hosted DNS/53 head must take LocalDelivery");
    let (batch_dns_tail, dbg_dns_tail) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &dns_tail,
        dns_tail_meta,
        &reinjector,
    );
    assert_eq!(batch_dns_tail.host_inbound_denied_packets, 0);
    assert_eq!(dbg_dns_tail.local, 1, "co-hosted DNS/53 tail must inherit LocalDelivery");
    assert_eq!(
        binding.live.slow_path_packets.load(Ordering::Relaxed),
        4,
        "both head and tail of co-hosted DNS/53 must reach the kernel"
    );
    // #19322: verify outlet parity — Stage-11 IKE head + tail MUST BOTH route
    // via SlowPathOutlet::Delegated (xpf-usp1, true) so Stage 11 never mints
    // the armed xpf-usp0 Trusted token (#9637), while ordinary session-bound
    // DNS/53 head + tail route via SlowPathOutlet::Trusted (xpf-usp0, false).
    assert_eq!(
        reinjector.test_enqueued_delegated(),
        vec![true, true, false, false],
        "Stage-11 IKE head+tail must both take Delegated (xpf-usp1); DNS head+tail must take Trusted (xpf-usp0)"
    );

    // 4. Orphan non-WG tail (unmatched IP ID) still fails closed with HostInboundDeny.
    let mut orphan = tail.clone();
    orphan[18..20].copy_from_slice(&0x1933u16.to_be_bytes());
    orphan[24] = 0;
    orphan[25] = 0;
    let sum = checksum16(&orphan[14..34]);
    orphan[24..26].copy_from_slice(&sum.to_be_bytes());
    let (batch_orphan, _dbg_orphan) = txn_run_descriptor_with_reinjector(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &orphan,
        tail_meta,
        &reinjector,
    );
    assert_eq!(
        batch_orphan.host_inbound_denied_packets, 1,
        "orphan UDP tail with no admitted head must remain denied by host-inbound"
    );
    assert_eq!(
        binding.live.slow_path_packets.load(Ordering::Relaxed),
        4,
        "orphan tail must not be reinjected to kernel"
    );
}

/// #19322: direct FragAssoc unit coverage for `sessionless_local_passthrough`:
/// bypasses live-session probe only for Stage-11 passthrough entries while
/// retaining HA owner-RG fencing, config-generation invalidation, cross-zone
/// authority isolation, and completion eviction.
#[test]
fn passthrough_local_frag_assoc_fences_19322() {
    use crate::fragment_assoc::{FragAssoc, FragAuthority, FragKey, FragmentRange};
    use std::net::IpAddr;

    let assoc = FragAssoc::new();
    let src = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
    let dst = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8));
    let auth_wan = FragAuthority {
        ingress_ifindex: 12,
        ingress_vlan_id: 80,
        ingress_inner_vlan_id: 0,
        ingress_zone: 2,
        routing_table: 0,
    };
    let auth_other_zone = FragAuthority {
        ingress_ifindex: 12,
        ingress_vlan_id: 80,
        ingress_inner_vlan_id: 0,
        ingress_zone: 3,
        routing_table: 0,
    };
    let key = FragKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src,
        dst,
        ident: 0x1932,
        authority: auth_wan,
    };
    let skey = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: src,
        dst_ip: dst,
        src_port: 500,
        dst_port: 500,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = crate::afxdp::poll_stages::ipsec_passthrough_decision();
    let now = 10_000_000_000u64;

    // 1. Sessionless passthrough hits with `passthrough == true` even when
    //    `session_is_live` returns false; cross-zone authority misses.
    assoc.install_sessionless_local_passthrough_with_range(
        key,
        decision,
        skey.clone(),
        now,
        7,
        2,
        Some(FragmentRange {
            start: 0,
            end: 40,
            more: true,
        }),
    );
    let hit = assoc
        .lookup_with_session_and_passthrough(&key, now + 1, 7, |_, _| false, |rg| rg == 2)
        .expect("sessionless passthrough must hit while owner RG 2 and gen 7 match");
    assert_eq!(hit.0.resolution.disposition, ForwardingDisposition::LocalDelivery);
    assert!(hit.2, "lookup must report sessionless_local_passthrough = true");

    let mut wrong_zone_key = key;
    wrong_zone_key.authority = auth_other_zone;
    assert!(
        assoc
            .lookup_with_session_and_passthrough(&wrong_zone_key, now + 2, 7, |_, _| false, |rg| rg == 2)
            .is_none(),
        "cross-zone authority must miss"
    );

    // 2. HA owner-RG demotion evicts the sessionless entry.
    assert!(
        assoc
            .lookup_with_session_and_passthrough(&key, now + 3, 7, |_, _| false, |_| false)
            .is_none(),
        "demoted owner RG must evict sessionless entry"
    );
    assert_eq!(assoc.len(), 0);

    // 3. Config-generation bump evicts the sessionless entry.
    assoc.install_sessionless_local_passthrough_with_range(key, decision, skey.clone(), now, 7, 2, None);
    assert!(
        assoc
            .lookup_with_session_and_passthrough(&key, now + 4, 8, |_, _| false, |rg| rg == 2)
            .is_none(),
        "stale build_generation must evict sessionless entry"
    );
    assert_eq!(assoc.len(), 0);

    // 4. Completion eviction releases the entry once the terminal tail completes coverage.
    assoc.install_sessionless_local_passthrough_with_range(
        key,
        decision,
        skey.clone(),
        now,
        7,
        2,
        Some(FragmentRange {
            start: 0,
            end: 40,
            more: true,
        }),
    );
    assoc.record_fragment(
        &key,
        FragmentRange {
            start: 40,
            end: 72,
            more: false,
        },
    );
    assert!(
        assoc
            .lookup_with_session_and_passthrough(&key, now + 5, 7, |_, _| false, |rg| rg == 2)
            .is_none(),
        "completion of terminal fragment range must evict sessionless entry"
    );

    // 5. Contrast: ordinary session-bound install still requires `session_is_live == true`
    //    and reports `passthrough == false`.
    assoc.install_with_session_and_range(key, decision, None, skey, 42, now, 7, 2, None);
    let live_hit = assoc
        .lookup_with_session_and_passthrough(&key, now + 6, 7, |_, id| id == 42, |rg| rg == 2)
        .expect("live session-bound entry must hit");
    assert!(!live_hit.2, "ordinary session-bound entry must report passthrough = false");
    assert!(
        assoc
            .lookup_with_session_and_passthrough(&key, now + 7, 7, |_, _| false, |rg| rg == 2)
            .is_none(),
        "dead session must evict ordinary session-bound entry"
    );
}

/// #19322: end-to-end worker security fences for Stage-11 sessionless FragAssoc:
/// 1. Cross-RG destination VIP binds owner_rg to the destination VIP's RG (not
///    ingress interface RG), so demoting the VIP's RG immediately fences tails.
/// 2. Per-packet `lo0` filter still drops tails hitting Stage-11 FragAssoc.
/// 3. Non-IKE ESP-in-UDP `MF=1, offset=0` (SA hit, `is_positive_ike == false`)
///    does NOT install a sessionless FragAssoc, so follow-up tails fail closed.
#[test]
fn stage11_ike_frag_assoc_security_fences_19322() {
    let _lock = gre_outer_frag_counter_test_lock();

    let build_ike_payload = || -> Vec<u8> {
        let mut p = vec![0u8; 64];
        p[0..8].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        p[16] = 33;
        p[17] = 0x20;
        p[18] = 34;
        p[19] = 0x08;
        let len = p.len() as u32;
        p[24..28].copy_from_slice(&len.to_be_bytes());
        p
    };

    // --- Cell 1: Cross-RG destination VIP HA demotion ---
    // Packet enters on RG-1 interface (reth0.80, ifindex 12) addressed to a
    // local VIP owned by RG-2 (reth1.90, ifindex 13, 198.51.100.2).
    {
        let mut snapshot = wg_outer_mtu_snapshot();
        snapshot.generation = 7;
        snapshot.fib_generation = 9;
        for zone in &mut snapshot.zones {
            if zone.name == "wan" {
                zone.host_inbound_configured = true;
                zone.host_inbound_system_services = vec!["ike".to_string()];
                zone.host_inbound_protocols.clear();
            }
        }
        snapshot.interfaces.push(InterfaceSnapshot {
            name: "reth1.90".to_string(),
            zone: "wan".to_string(),
            linux_name: "ge-0-0-9".to_string(),
            parent_linux_name: "ge-0-0-9".to_string(),
            ifindex: 13,
            parent_ifindex: 13,
            vlan_id: 90,
            mtu: 1500,
            redundancy_group: 2,
            hardware_addr: "02:bf:72:00:02:02".to_string(),
            addresses: vec![crate::InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "198.51.100.2/24".to_string(),
                scope: 0,
                primary: true,
            }],
            ..Default::default()
        });
        let forwarding = build_forwarding_state(&snapshot);
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("reth0.80");
        let mut sessions = SessionTable::new();
        let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(1500));

        let active_rg = HAGroupRuntime {
            active: true,
            watchdog_timestamp: u64::MAX,
            lease: crate::afxdp::types::HAForwardingLease::ActiveUntil(u64::MAX),
        };
        let inactive_rg = HAGroupRuntime {
            active: false,
            watchdog_timestamp: 0,
            lease: crate::afxdp::types::HAForwardingLease::Inactive,
        };
        let ha_both_active = BTreeMap::from([(1, active_rg), (2, active_rg)]);
        let ha_rg2_demoted = BTreeMap::from([(1, active_rg), (2, inactive_rg)]);

        // Build 3-fragment IKE datagram to RG-2 VIP 198.51.100.2 arriving on RG-1 ifindex 12.
        let mut whole_ike = outer_frame_15102(&build_ike_payload(), 500);
        whole_ike[6..12].copy_from_slice(&[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
        whole_ike[30..34].copy_from_slice(&[198, 51, 100, 2]);
        whole_ike[34..36].copy_from_slice(&500u16.to_be_bytes());
        whole_ike[24..26].copy_from_slice(&[0, 0]);
        let ip_sum = checksum16(&whole_ike[14..34]);
        whole_ike[24..26].copy_from_slice(&ip_sum.to_be_bytes());
        // Split into head [0..40) MF=1, mid [40..56) MF=1, tail [56..72) MF=0.
        let (head, rest) = split_v4_outer_wg(&whole_ike, 40);
        let mut mid = rest[..14 + 20 + 16].to_vec();
        let mid_tot = (20 + 16) as u16;
        mid[16..18].copy_from_slice(&mid_tot.to_be_bytes());
        mid[20..22].copy_from_slice(&(0x2000u16 | 5).to_be_bytes()); // MF=1, off=40/8=5
        mid[24..26].copy_from_slice(&[0, 0]);
        let mid_sum = checksum16(&mid[14..34]);
        mid[24..26].copy_from_slice(&mid_sum.to_be_bytes());

        let mut tail = Vec::with_capacity(14 + 20 + (rest.len() - 34 - 16));
        tail.extend_from_slice(&rest[..34]);
        tail.extend_from_slice(&rest[34 + 16..]);
        let tail_tot = (tail.len() - 14) as u16;
        tail[16..18].copy_from_slice(&tail_tot.to_be_bytes());
        tail[20..22].copy_from_slice(&7u16.to_be_bytes()); // MF=0, off=56/8=7
        tail[24..26].copy_from_slice(&[0, 0]);
        let tail_sum = checksum16(&tail[14..34]);
        tail[24..26].copy_from_slice(&tail_sum.to_be_bytes());

        let mk_meta = |frame: &[u8], first: bool| -> UserspaceDpMeta {
            let mut m = frag_meta_wg(frame, first);
            m.magic = USERSPACE_META_MAGIC;
            m.version = USERSPACE_META_VERSION;
            m.length = std::mem::size_of::<UserspaceDpMeta>() as u16;
            m.rx_queue_index = 0;
            m.ingress_vlan_id = 80;
            m.config_generation = snapshot.generation;
            m.fib_generation = snapshot.fib_generation;
            m.flow_dst_addr[..4].copy_from_slice(&[198, 51, 100, 2]);
            if first {
                m.flow_src_port = 500;
                m.flow_dst_port = 500;
            } else {
                m.flow_src_port = 0;
                m.flow_dst_port = 0;
            }
            m
        };

        // Head + mid arrive while RG-1 and RG-2 are both active -> both reinject on Delegated.
        let (b_head, _) = txn_run_descriptor_with_reinjector(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_both_active,
            &head,
            mk_meta(&head, true),
            &reinjector,
        );
        assert_eq!(b_head.host_inbound_denied_packets, 0);
        let (b_mid, _) = txn_run_descriptor_with_reinjector(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_both_active,
            &mid,
            mk_meta(&mid, false),
            &reinjector,
        );
        assert_eq!(b_mid.host_inbound_denied_packets, 0);
        assert_eq!(reinjector.test_enqueued_delegated(), vec![true, true]);

        // Demote RG-2 (destination VIP owner) while RG-1 (ingress interface) stays active.
        // Tail MUST miss FragAssoc (evicted by owner_rg=2 fence) and fall through to
        // HAInactive fencing on the flowless path — NEVER delivered locally to the host
        // (reverting owner_rg to ingress RG 1 would hit FragAssoc and reinject locally!).
        assert_eq!(
            forwarding.nat64.frag_assoc.len(),
            1,
            "mid fragment (MF=1) must leave Stage-11 FragAssoc installed before RG-2 demotes"
        );
        let (_b_tail, dbg_tail) = txn_run_descriptor_with_reinjector(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_rg2_demoted,
            &tail,
            mk_meta(&tail, false),
            &reinjector,
        );
        assert_eq!(
            forwarding.nat64.frag_assoc.len(),
            0,
            "demoting destination VIP owner RG 2 must evict Stage-11 FragAssoc on consult"
        );
        assert_eq!(
            dbg_tail.local, 0,
            "demoting destination VIP owner RG 2 while ingress RG 1 stays active must NOT deliver Stage-11 tail locally"
        );
        assert_eq!(
            reinjector.test_enqueued_delegated().len(),
            2,
            "demoted RG-2 VIP tail must NOT be reinjected to the local host"
        );
    }

    // --- Cell 2: per-packet lo0 filter still drops Stage-11 FragAssoc tails ---
    {
        let mut snapshot = wg_outer_mtu_snapshot();
        snapshot.generation = 7;
        snapshot.fib_generation = 9;
        for iface in &mut snapshot.interfaces {
            iface.redundancy_group = 0;
        }
        for ep in &mut snapshot.tunnel_endpoints {
            ep.redundancy_group = 0;
        }
        for zone in &mut snapshot.zones {
            if zone.name == "wan" {
                zone.host_inbound_configured = true;
                zone.host_inbound_system_services = vec!["ike".to_string()];
                zone.host_inbound_protocols.clear();
            }
        }
        snapshot.flow.lo0_filter_input_v4 = "protect-re".to_string();
        snapshot.filters = vec![crate::FirewallFilterSnapshot {
            name: "protect-re".to_string(),
            family: "inet".to_string(),
            terms: vec![
                crate::FirewallTermSnapshot {
                    name: "allow-ike-port".to_string(),
                    protocols: vec!["udp".to_string()],
                    destination_ports: vec!["500".to_string()],
                    action: "accept".to_string(),
                    ..Default::default()
                },
                crate::FirewallTermSnapshot {
                    name: "discard-rest".to_string(),
                    action: "discard".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        let forwarding = build_forwarding_state(&snapshot);
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("reth0.80");
        let mut sessions = SessionTable::new();
        let ha_state = BTreeMap::new();
        let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(1500));

        let mut whole_ike = outer_frame_15102(&build_ike_payload(), 500);
        whole_ike[6..12].copy_from_slice(&[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
        whole_ike[34..36].copy_from_slice(&500u16.to_be_bytes());
        let (head, tail) = split_v4_outer_wg(&whole_ike, 40);

        let mut head_meta = frag_meta_wg(&head, true);
        head_meta.magic = USERSPACE_META_MAGIC;
        head_meta.version = USERSPACE_META_VERSION;
        head_meta.length = std::mem::size_of::<UserspaceDpMeta>() as u16;
        head_meta.rx_queue_index = 0;
        head_meta.ingress_vlan_id = 80;
        head_meta.config_generation = snapshot.generation;
        head_meta.fib_generation = snapshot.fib_generation;
        head_meta.flow_src_port = 500;
        head_meta.flow_dst_port = 500;
        let mut tail_meta = frag_meta_wg(&tail, false);
        tail_meta.magic = USERSPACE_META_MAGIC;
        tail_meta.version = USERSPACE_META_VERSION;
        tail_meta.length = std::mem::size_of::<UserspaceDpMeta>() as u16;
        tail_meta.rx_queue_index = 0;
        tail_meta.ingress_vlan_id = 80;
        tail_meta.config_generation = snapshot.generation;
        tail_meta.fib_generation = snapshot.fib_generation;
        tail_meta.flow_src_port = 0;
        tail_meta.flow_dst_port = 0;

        let (b_head, _) = txn_run_descriptor_with_reinjector(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &head,
            head_meta,
            &reinjector,
        );
        assert_eq!(b_head.host_inbound_denied_packets, 0);
        assert_eq!(reinjector.test_enqueued_delegated(), vec![true]);

        // Tail hits FragAssoc, then lo0 filter discards (ports unknown cannot match allow-ike-port).
        let (_b_tail, _dbg_tail) = txn_run_descriptor_with_reinjector(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            tail_meta,
            &reinjector,
        );
        assert_eq!(
            reinjector.test_enqueued_delegated().len(),
            1,
            "lo0 discard must still drop a Stage-11 FragAssoc tail before reinjection"
        );
    }

    // --- Cell 3: ESP-in-UDP MF=1 (SA hit, is_positive_ike == false) must NOT install FragAssoc ---
    {
        let mut snapshot = wg_outer_mtu_snapshot();
        snapshot.generation = 7;
        snapshot.fib_generation = 9;
        for iface in &mut snapshot.interfaces {
            iface.redundancy_group = 0;
        }
        for ep in &mut snapshot.tunnel_endpoints {
            ep.redundancy_group = 0;
        }
        for zone in &mut snapshot.zones {
            if zone.name == "wan" {
                zone.host_inbound_configured = true;
                zone.host_inbound_system_services = vec!["ike".to_string()];
                zone.host_inbound_protocols.clear();
            }
        }
        let forwarding = build_forwarding_state(&snapshot);
        // Load a matching ESP-in-UDP SA so Stage 11 admits the ESP-in-UDP head via Delegated.
        let spi = 0x1932_4500u32;
        let sa_key = crate::afxdp::forwarding::ipsec_sa_key(
            std::net::IpAddr::V4(Ipv4Addr::from(XPF_OUTER_15102)),
            spi,
            std::net::IpAddr::V4(Ipv4Addr::from(PEER_OUTER_15102)),
        )
        .expect("v4 SA key");
        forwarding.ipsec_sa.publish_full_dump(Default::default());
        forwarding.ipsec_sa.upsert(sa_key);

        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
        binding.interface = Arc::<str>::from("reth0.80");
        let mut sessions = SessionTable::new();
        let ha_state = BTreeMap::new();
        let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(1500));

        // Build fragmented ESP-in-UDP (UDP/4500, non-zero ESP SPI in first 4 payload bytes).
        let mut esp_payload = vec![0xaa; 64];
        esp_payload[0..4].copy_from_slice(&spi.to_be_bytes());
        esp_payload[4..8].copy_from_slice(&1u32.to_be_bytes()); // seq
        let mut whole_esp = outer_frame_15102(&esp_payload, 4500);
        whole_esp[6..12].copy_from_slice(&[0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]);
        whole_esp[34..36].copy_from_slice(&4500u16.to_be_bytes());
        let (head, tail) = split_v4_outer_wg(&whole_esp, 40);
        // Adjust UDP length in head so Stage-11 ESP-in-UDP SPI parser sees a valid fragment
        // (even if Stage-11 accepts head, `is_positive_ike` is false so FragAssoc must not install).
        let mut head_meta = frag_meta_wg(&head, true);
        head_meta.magic = USERSPACE_META_MAGIC;
        head_meta.version = USERSPACE_META_VERSION;
        head_meta.length = std::mem::size_of::<UserspaceDpMeta>() as u16;
        head_meta.rx_queue_index = 0;
        head_meta.ingress_vlan_id = 80;
        head_meta.config_generation = snapshot.generation;
        head_meta.fib_generation = snapshot.fib_generation;
        head_meta.flow_src_port = 4500;
        head_meta.flow_dst_port = 4500;
        let mut tail_meta = frag_meta_wg(&tail, false);
        tail_meta.magic = USERSPACE_META_MAGIC;
        tail_meta.version = USERSPACE_META_VERSION;
        tail_meta.length = std::mem::size_of::<UserspaceDpMeta>() as u16;
        tail_meta.rx_queue_index = 0;
        tail_meta.ingress_vlan_id = 80;
        tail_meta.config_generation = snapshot.generation;
        tail_meta.fib_generation = snapshot.fib_generation;
        tail_meta.flow_src_port = 0;
        tail_meta.flow_dst_port = 0;

        // Also test a crafted ESP-in-UDP MF=1 packet whose declared udp_len fits the first
        // fragment so the strict ESP-in-UDP SPI extractor hits the SA and reinjects on Delegated.
        let mut crafted_head = head.clone();
        let frag_udp_len = (crafted_head.len() - 34) as u16;
        crafted_head[38..40].copy_from_slice(&frag_udp_len.to_be_bytes());
        let (_b_head, _) = txn_run_descriptor_with_reinjector(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &crafted_head,
            head_meta,
            &reinjector,
        );
        assert_eq!(
            reinjector.test_enqueued_delegated(),
            vec![true],
            "SA-hit ESP-in-UDP head must reinject via Delegated"
        );

        // Follow-up tail MUST NOT inherit a sessionless FragAssoc (is_positive_ike was false).
        let (b_tail, _) = txn_run_descriptor_with_reinjector(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &tail,
            tail_meta,
            &reinjector,
        );
        assert_eq!(
            b_tail.host_inbound_denied_packets, 1,
            "ESP-in-UDP MF=1 must NEVER install sessionless FragAssoc; follow-up tail must fail closed"
        );
        assert_eq!(reinjector.test_enqueued_delegated().len(), 1);
    }
}
