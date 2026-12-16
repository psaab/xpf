//! #16028: the shared GRE/WG outer-fragment pool must not let tail
//! fragments create state, must not let one outer source starve the
//! other protocol / other peers, and must admit GRE heads only through
//! the full endpoint matcher (zone/host-inbound included).
//!
//! Pre-fix shape: `GreReassembler::offer` created a `FragEntry` for
//! ANY fragment (`or_insert` on first sight) behind only the
//! tuple-index probe in `outer_frame_targets_gre_endpoint`, in one
//! 64-entry pool shared with WireGuard. A tail flood from the
//! configured peer source (or spoofed as it) filled all 64 slots for
//! 10s and starved legitimate WG (and other GRE) reassembly.

use super::tests_support::*;
use super::*;
use crate::afxdp::forwarding_build::build_forwarding_state;
use crate::afxdp::gre_reassembly::{
    GRE_FRAG_TIMEOUT_NS, GRE_OUTER_FRAG_DROPS, GreReassembler, MAX_GRE_FRAG_DATAGRAMS,
    MAX_GRE_FRAG_DATAGRAMS_PER_PROTO, MAX_GRE_FRAG_DATAGRAMS_PER_SRC, OfferAdmission,
    gre_outer_frag_counter_test_lock,
};
use crate::afxdp::poll_stages::{
    GreDecapStage, WgDecapStage, stage_native_gre_decap, stage_wg_decap,
};
use crate::afxdp::test_fixtures::wg_outer_mtu_snapshot;
use crate::afxdp::wg::WgWorkerScratch;
use crate::afxdp::wg::tests::established_pair;

// ---------------------------------------------------------------------
// Local fragment fixtures (mirrors of the #14645/#15102 helpers, kept
// local so this file pins its own shapes).
// ---------------------------------------------------------------------

fn split_v4_outer_16028(frame: &[u8], split_payload: usize) -> (Vec<u8>, Vec<u8>) {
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

fn frag_meta_16028(frame: &[u8], first: bool) -> UserspaceDpMeta {
    let mut meta = gre_to_self_outer_meta(0, frame.len());
    if !first {
        meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
        meta.flow_src_port = 0;
        meta.flow_dst_port = 0;
    }
    meta.flow_src_addr[..4].copy_from_slice(&[203, 0, 113, 9]);
    meta.flow_dst_addr[..4].copy_from_slice(&[172, 16, 80, 8]);
    meta
}

/// Re-ident a GRE fragment: new outer IP ID (new datagram identity)
/// without touching addresses/protocol.
fn reident_16028(frame: &[u8], id: u16) -> Vec<u8> {
    let l3 = 14usize;
    let mut f = frame.to_vec();
    f[l3 + 4..l3 + 6].copy_from_slice(&id.to_be_bytes());
    f[l3 + 10] = 0;
    f[l3 + 11] = 0;
    let sum = checksum16(&f[l3..l3 + 20]);
    f[l3 + 10..l3 + 12].copy_from_slice(&sum.to_be_bytes());
    f
}

fn stage_gre_16028(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    pool: &mut GreReassembler,
    now_ns: u64,
) -> GreDecapStage {
    let mut allows = |_: &[u8], _: UserspaceDpMeta| true;
    stage_native_gre_decap(frame, meta, forwarding, pool, now_ns, &mut allows)
}

// ---------------------------------------------------------------------
// WG fixtures (mirrors of the #15102 helpers).
// ---------------------------------------------------------------------

const WG_PORT_16028: u16 = 51820;
const WG_LOCAL_16028: [u8; 4] = [172, 16, 80, 8];
const WG_PEER_16028: [u8; 4] = [203, 0, 113, 7];

fn wg_inner_16028() -> Vec<u8> {
    let mut p = vec![0u8; 20 + 8];
    p[0] = 0x45;
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[8] = 64;
    p[9] = PROTO_UDP;
    p[12..16].copy_from_slice(&[10, 123, 0, 5]);
    p[16..20].copy_from_slice(&[10, 0, 61, 102]);
    p[20..22].copy_from_slice(&1111u16.to_be_bytes());
    p[22..24].copy_from_slice(&2222u16.to_be_bytes());
    p[24..26].copy_from_slice(&8u16.to_be_bytes());
    p
}

fn wg_outer_frame_16028(record: &[u8], ident: u16, src: [u8; 4]) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 20 + 8 + record.len()];
    f[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45;
    let ip_total = (20 + 8 + record.len()) as u16;
    f[16..18].copy_from_slice(&ip_total.to_be_bytes());
    f[18..20].copy_from_slice(&ident.to_be_bytes());
    f[22] = 64;
    f[23] = PROTO_UDP;
    f[26..30].copy_from_slice(&src);
    f[30..34].copy_from_slice(&WG_LOCAL_16028);
    f[34..36].copy_from_slice(&51820u16.to_be_bytes());
    f[36..38].copy_from_slice(&WG_PORT_16028.to_be_bytes());
    let udp_len = (8 + record.len()) as u16;
    f[38..40].copy_from_slice(&udp_len.to_be_bytes());
    f[42..].copy_from_slice(record);
    f
}

fn wg_outer_meta_16028(frame_len: usize, src: [u8; 4]) -> UserspaceDpMeta {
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
    m.flow_src_addr[..4].copy_from_slice(&src);
    m.flow_dst_addr[..4].copy_from_slice(&WG_LOCAL_16028);
    m.flow_src_port = 51820;
    m.flow_dst_port = WG_PORT_16028;
    m
}

fn wg_frag_meta_16028(frame: &[u8], first: bool, src: [u8; 4]) -> UserspaceDpMeta {
    let mut meta = wg_outer_meta_16028(frame.len(), src);
    if !first {
        meta.protocol = crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
        meta.flow_src_port = 0;
        meta.flow_dst_port = 0;
    }
    meta
}

fn wg_forwarding_16028() -> (ForwardingState, Vec<u8>, Vec<u8>) {
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let mut forwarding = build_forwarding_state(&wg_outer_mtu_snapshot());
    let id = *forwarding
        .wg_engines
        .keys()
        .next()
        .expect("fixture configures a WireGuard tunnel");
    forwarding.wg_engines.insert(id, std::sync::Arc::new(resp));
    let inner = wg_inner_16028();
    let mut wire = vec![0u8; 2048];
    let enc = init
        .try_encap(&resp_pub, &inner, &mut wire)
        .expect("encap fragmented WG record");
    let frame = wg_outer_frame_16028(&wire[..enc.len], 0x6028, WG_PEER_16028);
    (forwarding, frame, inner)
}

fn stage_wg_16028(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    scratch: &WgWorkerScratch,
    pool: &mut GreReassembler,
    now_ns: u64,
) -> WgDecapStage {
    let mut allows = |_: &[u8], _: UserspaceDpMeta| true;
    stage_wg_decap(frame, meta, forwarding, scratch, pool, now_ns, &mut allows)
}

// ---------------------------------------------------------------------
// (1) Tail-only flood from the configured GRE peer creates NO state.
// RED pre-fix: every tail `or_insert`s an entry; 64 tails fill the
// pool and the legitimate head+tail below cannot complete.
// ---------------------------------------------------------------------
#[test]
fn gre_tail_only_flood_creates_no_pool_state_16028() {
    let _lock = gre_outer_frag_counter_test_lock();
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v4(0, &inner);
    let (head, tail) = split_v4_outer_16028(&whole, 16);
    let mut pool = GreReassembler::new();
    let now = 10_000_000_000u64;
    // 64 distinct tail datagrams (distinct IP IDs), all from the
    // configured peer source 203.0.113.9, none preceded by a head.
    for i in 0..MAX_GRE_FRAG_DATAGRAMS {
        let t = reident_16028(&tail, 0x4000 + i as u16);
        match stage_gre_16028(
            &t,
            frag_meta_16028(&t, false),
            &forwarding,
            &mut pool,
            now + i as u64,
        ) {
            GreDecapStage::Buffered => {}
            GreDecapStage::NotGre(_) => {
                panic!("#16028: to-self GRE tail {i} must be consumed (Buffered), not forwarded")
            }
            GreDecapStage::Decapped(..) => panic!("#16028: lone tail must not decap"),
            GreDecapStage::FilterDropped | GreDecapStage::SeqDropped => panic!("#16028: lone tail must not filter-drop"),
        }
    }
    assert_eq!(
        pool.buffered_len(),
        0,
        "#16028: tail-only flood must create zero pool entries"
    );
    // The legitimate fragmented datagram still reassembles + decaps.
    match stage_gre_16028(
        &head,
        frag_meta_16028(&head, true),
        &forwarding,
        &mut pool,
        now + 100,
    ) {
        GreDecapStage::Buffered => {}
        _ => panic!("#16028: legit head must buffer after tail flood"),
    }
    assert_eq!(pool.buffered_len(), 1);
    match stage_gre_16028(
        &tail,
        frag_meta_16028(&tail, false),
        &forwarding,
        &mut pool,
        now + 101,
    ) {
        GreDecapStage::Decapped(m, frame) => {
            assert_eq!(&frame[m.l3_offset as usize..], &inner[..]);
        }
        _ => panic!("#16028: legit head+tail must decap after tail flood"),
    }
    assert_eq!(pool.buffered_len(), 0);
}

// ---------------------------------------------------------------------
// (2) GRE head flood from ONE peer source is sub-quota'd and cannot
// starve WG reassembly in the SAME shared pool.
// RED pre-fix: 64 GRE heads (one source) fill the pool; the WG head
// below is refused at the global cap and never decaps.
// Fixture note: GRE peer (203.0.113.9) and WG peer (203.0.113.7) are
// distinct sources, so this also pins cross-source fairness — the GRE
// source is capped at MAX_GRE_FRAG_DATAGRAMS_PER_SRC and WG keeps its
// protocol reservation.
// ---------------------------------------------------------------------
#[test]
fn gre_head_flood_cannot_starve_wg_in_shared_pool_16028() {
    let _lock = gre_outer_frag_counter_test_lock();
    let gre_forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let (wg_forwarding, wg_whole, wg_inner) = wg_forwarding_16028();
    let scratch = WgWorkerScratch::new(4096);
    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v4(0, &inner);
    let (head, _tail) = split_v4_outer_16028(&whole, 16);
    let (wg_head, wg_tail) = split_v4_outer_16028(&wg_whole, 16);

    let mut pool = GreReassembler::new();
    let now = 20_000_000_000u64;
    // Fill with GRE heads from the single configured peer source:
    // 64 distinct datagrams (distinct IP IDs), heads only.
    for i in 0..MAX_GRE_FRAG_DATAGRAMS {
        let h = reident_16028(&head, 0x5000 + i as u16);
        match stage_gre_16028(
            &h,
            frag_meta_16028(&h, true),
            &gre_forwarding,
            &mut pool,
            now + i as u64,
        ) {
            GreDecapStage::Buffered => {}
            _ => panic!("#16028: GRE head {i} must be consumed (Buffered)"),
        }
    }
    assert_eq!(
        pool.buffered_len(),
        MAX_GRE_FRAG_DATAGRAMS_PER_SRC,
        "#16028: one source must be capped at the per-source sub-quota ({MAX_GRE_FRAG_DATAGRAMS_PER_SRC} of {MAX_GRE_FRAG_DATAGRAMS})"
    );
    // WG head+tail from a DIFFERENT source still completes in the
    // same pool — the decisive cross-protocol fairness check.
    match stage_wg_16028(
        &wg_head,
        wg_frag_meta_16028(&wg_head, true, WG_PEER_16028),
        &wg_forwarding,
        &scratch,
        &mut pool,
        now + 100,
    ) {
        WgDecapStage::Buffered => {}
        _ => panic!("#16028: WG head must buffer despite the GRE head flood"),
    }
    match stage_wg_16028(
        &wg_tail,
        wg_frag_meta_16028(&wg_tail, false, WG_PEER_16028),
        &wg_forwarding,
        &scratch,
        &mut pool,
        now + 101,
    ) {
        WgDecapStage::Decapped(_m, frame) => {
            assert_eq!(
                &frame[14..],
                &wg_inner[..],
                "#16028: WG inner must survive GRE flood"
            );
        }
        _ => panic!("#16028: WG head+tail must decap despite the GRE head flood"),
    }
}

// ---------------------------------------------------------------------
// (3) GRE head with a WRONG KEY names the endpoint tuple but fails
// the full matcher: no pool state is created, and the refusal is
// counted. RED pre-fix: the index-only probe buffered it (state
// created; refusal only counted after the tail arrived/completed).
// ---------------------------------------------------------------------
#[test]
fn gre_wrong_key_head_creates_no_state_and_is_counted_16028() {
    let _lock = gre_outer_frag_counter_test_lock();
    // Keyed endpoint: configured key 0x1111_2222.
    let mut snapshot = gre_to_self_snapshot();
    snapshot.tunnel_endpoints[0].key = 0x1111_2222;
    let forwarding = build_forwarding_state(&snapshot);
    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v4(0, &inner);
    // Stamp a WRONG key (0xdeadbeef) into the GRE header.
    let mut keyed = whole.clone();
    keyed[14 + 20] = 0x20;
    keyed[14 + 21] = 0x00;
    let mut with_key = keyed[..14 + 20 + 4].to_vec();
    with_key.extend_from_slice(&0xdead_beefu32.to_be_bytes());
    with_key.extend_from_slice(&keyed[14 + 20 + 4..]);
    let total = (20 + 4 + 4 + inner.len()) as u16;
    with_key[14 + 2..14 + 4].copy_from_slice(&total.to_be_bytes());
    with_key[14 + 10] = 0;
    with_key[14 + 11] = 0;
    let sum = checksum16(&with_key[14..14 + 20]);
    with_key[14 + 10..14 + 12].copy_from_slice(&sum.to_be_bytes());

    let (khead, _ktail) = split_v4_outer_16028(&with_key, 16);
    let mut pool = GreReassembler::new();
    let now = 30_000_000_000u64;
    let before = forwarding.gre_decap_counters.reassembled_decap_refusals();
    let before_head = forwarding.gre_decap_counters.pre_reassembly_head_refusals();
    match stage_gre_16028(
        &khead,
        frag_meta_16028(&khead, true),
        &forwarding,
        &mut pool,
        now,
    ) {
        GreDecapStage::Buffered => {}
        GreDecapStage::NotGre(_) => {
            panic!("#16028: wrong-key head to our endpoint must be consumed, not forwarded")
        }
        GreDecapStage::Decapped(..) => panic!("#16028: wrong-key head must not decap"),
        GreDecapStage::FilterDropped | GreDecapStage::SeqDropped => panic!("#16028: wrong-key head must not filter-drop"),
    }
    assert_eq!(
        pool.buffered_len(),
        0,
        "#16028: wrong-key head must create no pool state"
    );
    assert_eq!(
        forwarding.gre_decap_counters.pre_reassembly_head_refusals(),
        before_head + 1,
        "#16028/#20314: wrong-key head refusal must be counted in pre_reassembly_head_refusals"
    );
    assert_eq!(
        forwarding.gre_decap_counters.reassembled_decap_refusals(),
        before,
        "#20314: pre-reassembly head refusal must not bump completed-datagram reassembled_decap_refusals"
    );

    // Control: the CORRECT key head does create state and decaps.
    let mut good = whole.clone();
    good[14 + 20] = 0x20;
    good[14 + 21] = 0x00;
    let mut good_key = good[..14 + 20 + 4].to_vec();
    good_key.extend_from_slice(&0x1111_2222u32.to_be_bytes());
    good_key.extend_from_slice(&good[14 + 20 + 4..]);
    good_key[14 + 2..14 + 4].copy_from_slice(&total.to_be_bytes());
    good_key[14 + 10] = 0;
    good_key[14 + 11] = 0;
    let sum = checksum16(&good_key[14..14 + 20]);
    good_key[14 + 10..14 + 12].copy_from_slice(&sum.to_be_bytes());
    let (ghead, gtail) = split_v4_outer_16028(&good_key, 16);
    match stage_gre_16028(
        &ghead,
        frag_meta_16028(&ghead, true),
        &forwarding,
        &mut pool,
        now + 1,
    ) {
        GreDecapStage::Buffered => {}
        _ => panic!("#16028 control: correct-key head must buffer"),
    }
    assert_eq!(
        pool.buffered_len(),
        1,
        "#16028 control: correct-key head creates one entry"
    );
    match stage_gre_16028(
        &gtail,
        frag_meta_16028(&gtail, false),
        &forwarding,
        &mut pool,
        now + 2,
    ) {
        GreDecapStage::Decapped(m, frame) => {
            assert_eq!(&frame[m.l3_offset as usize..], &inner[..]);
        }
        _ => panic!("#16028 control: correct-key head+tail must decap"),
    }
}

// ---------------------------------------------------------------------
// (4) Zone leg of the fix direction: the same correctly-keyed GRE
// head arriving on an ingress whose zone DENIES GRE host-inbound
// creates no pool state. RED pre-fix for the same reason as (3):
// the index probe ignored host-inbound entirely at buffer time.
// ---------------------------------------------------------------------
#[test]
fn gre_head_on_host_inbound_denied_ingress_creates_no_state_16028() {
    let _lock = gre_outer_frag_counter_test_lock();
    let mut forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v4(0, &inner);
    let (head, _tail) = split_v4_outer_16028(&whole, 16);
    let meta = frag_meta_16028(&head, true);
    // Deny GRE on the actual ingress (mirrors #11054's fixture move).
    let ingress_ifindex = meta.ingress_ifindex as i32;
    let blocked_zone = 99;
    forwarding
        .ifindex_to_zone_id
        .insert(ingress_ifindex, blocked_zone);
    forwarding.zone_host_inbound.insert(
        blocked_zone,
        crate::afxdp::types::ZoneHostInbound::default(),
    );
    let mut pool = GreReassembler::new();
    let before = forwarding.gre_decap_counters.reassembled_decap_refusals();
    let before_head = forwarding.gre_decap_counters.pre_reassembly_head_refusals();
    match stage_gre_16028(&head, meta, &forwarding, &mut pool, 40_000_000_000) {
        GreDecapStage::Buffered => {}
        GreDecapStage::NotGre(_) => {
            panic!("#16028: host-inbound-denied head must be consumed, not forwarded")
        }
        GreDecapStage::Decapped(..) => panic!("#16028: denied head must not decap"),
        GreDecapStage::FilterDropped | GreDecapStage::SeqDropped => panic!("#16028: denied head must not filter-drop"),
    }
    assert_eq!(
        pool.buffered_len(),
        0,
        "#16028: host-inbound-denied head must create no pool state"
    );
    assert_eq!(
        forwarding.gre_decap_counters.pre_reassembly_head_refusals(),
        before_head + 1,
        "#16028/#20314: host-inbound-denied head refusal must be counted in pre_reassembly_head_refusals"
    );
    assert_eq!(
        forwarding.gre_decap_counters.reassembled_decap_refusals(),
        before,
        "#20314: host-inbound-denied head must not bump reassembled_decap_refusals"
    );
}

// ---------------------------------------------------------------------
// (5) Pool-level per-source quota + tail-consult invariants, without
// the stage: two sources contend directly. Source A fills its quota
// with heads; source B's head still creates; a tail with no head
// creates nothing even when offered as Tail for B.
// ---------------------------------------------------------------------
#[test]
fn pool_per_source_quota_and_tail_consult_16028() {
    let _lock = gre_outer_frag_counter_test_lock();
    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v4(0, &inner);
    let (head, tail) = split_v4_outer_16028(&whole, 16);
    let mut pool = GreReassembler::new();
    let now = 50_000_000_000u64;
    // Tail-consult: no entry, no creation.
    assert!(
        pool.offer(
            &tail,
            frag_meta_16028(&tail, false),
            now,
            OfferAdmission::Tail
        )
        .is_none()
    );
    assert_eq!(
        pool.buffered_len(),
        0,
        "#16028: Tail offer must never create"
    );
    // Admission/offset mismatch is refused, never creates.
    assert!(
        pool.offer(
            &tail,
            frag_meta_16028(&tail, false),
            now,
            OfferAdmission::Head
        )
        .is_none()
    );
    assert_eq!(pool.buffered_len(), 0);
    // Source A (203.0.113.9 per frag_meta_16028) fills its sub-quota.
    for i in 0..MAX_GRE_FRAG_DATAGRAMS_PER_SRC {
        let h = reident_16028(&head, 0x6000 + i as u16);
        assert!(
            pool.offer(
                &h,
                frag_meta_16028(&h, true),
                now + i as u64,
                OfferAdmission::Head
            )
            .is_none(),
            "head {i} buffers (incomplete)"
        );
    }
    assert_eq!(pool.buffered_len(), MAX_GRE_FRAG_DATAGRAMS_PER_SRC);
    // One more A head: over quota — refused, still no eviction.
    let extra = reident_16028(&head, 0x6fff);
    assert!(
        pool.offer(
            &extra,
            frag_meta_16028(&extra, true),
            now + 100,
            OfferAdmission::Head
        )
        .is_none()
    );
    assert_eq!(
        pool.buffered_len(),
        MAX_GRE_FRAG_DATAGRAMS_PER_SRC,
        "#16028: over-quota head must not evict or create"
    );
    // Source B head (different outer source) still creates.
    let mut meta_b = frag_meta_16028(&head, true);
    meta_b.flow_src_addr[..4].copy_from_slice(&[198, 51, 100, 23]);
    let mut head_b = head.clone();
    head_b[14 + 12..14 + 16].copy_from_slice(&[198, 51, 100, 23]);
    head_b[14 + 10] = 0;
    head_b[14 + 11] = 0;
    let sum = checksum16(&head_b[14..14 + 20]);
    head_b[14 + 10..14 + 12].copy_from_slice(&sum.to_be_bytes());
    let head_b = reident_16028(&head_b, 0x7000);
    assert!(
        pool.offer(&head_b, meta_b, now + 101, OfferAdmission::Head)
            .is_none(),
        "source B head buffers (incomplete)"
    );
    assert_eq!(
        pool.buffered_len(),
        MAX_GRE_FRAG_DATAGRAMS_PER_SRC + 1,
        "#16028: second source must not be starved by first source's quota fill"
    );
}

// ---------------------------------------------------------------------
// Fold (1): a head whose DECLARED length ends inside the GRE Key
// must not have its Key read from trailing capture bytes. Fixture:
// keyed endpoint (0x11112222); frame declares a short total length
// but carries trailing bytes past it that spell the CORRECT key —
// pre-fold the probe read them (frame-bounded) and admitted; now
// the declared bound refuses. Also pins the stage refusal count.
// ---------------------------------------------------------------------
#[test]
fn gre_head_key_beyond_declared_length_not_read_16028() {
    let _lock = gre_outer_frag_counter_test_lock();
    let mut snapshot = gre_to_self_snapshot();
    snapshot.tunnel_endpoints[0].key = 0x1111_2222;
    let forwarding = build_forwarding_state(&snapshot);
    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v4(0, &inner);
    let mut keyed = whole.clone();
    keyed[14 + 20] = 0x20;
    keyed[14 + 21] = 0x00;
    let mut with_key = keyed[..14 + 20 + 4].to_vec();
    with_key.extend_from_slice(&0x1111_2222u32.to_be_bytes());
    with_key.extend_from_slice(&keyed[14 + 20 + 4..]);
    let total = (20 + 4 + 4 + inner.len()) as u16;
    with_key[14 + 2..14 + 4].copy_from_slice(&total.to_be_bytes());
    with_key[14 + 10] = 0;
    with_key[14 + 11] = 0;
    let sum = checksum16(&with_key[14..14 + 20]);
    with_key[14 + 10..14 + 12].copy_from_slice(&sum.to_be_bytes());
    let (khead, _ktail) = split_v4_outer_16028(&with_key, 16);
    // Shrink declared IP total to 24 (IP hdr + GRE base only): the
    // declared fragment ends before the Key bytes, which remain in
    // trailing capture and must never be read (fold 1).
    let mut shrunk = khead.clone();
    shrunk[14 + 2..14 + 4].copy_from_slice(&24u16.to_be_bytes());
    shrunk[14 + 10] = 0;
    shrunk[14 + 11] = 0;
    let sum = checksum16(&shrunk[14..14 + 20]);
    shrunk[14 + 10..14 + 12].copy_from_slice(&sum.to_be_bytes());
    let meta = frag_meta_16028(&shrunk, true);
    let mut pool = GreReassembler::new();
    let before = forwarding.gre_decap_counters.reassembled_decap_refusals();
    let before_head = forwarding.gre_decap_counters.pre_reassembly_head_refusals();
    match stage_gre_16028(&shrunk, meta, &forwarding, &mut pool, 60_000_000_000) {
        GreDecapStage::Buffered => {}
        GreDecapStage::Decapped(..) => {
            panic!("fold(1): key beyond declared length must not admit/decap")
        }
        GreDecapStage::NotGre(_) => panic!("fold(1): to-self head must be consumed, not forwarded"),
        GreDecapStage::FilterDropped | GreDecapStage::SeqDropped => panic!("fold(1): must not filter-drop"),
    }
    assert_eq!(
        pool.buffered_len(),
        0,
        "fold(1): no state from beyond-declared Key read"
    );
    assert_eq!(
        forwarding.gre_decap_counters.pre_reassembly_head_refusals(),
        before_head + 1,
        "fold(1)/#20314: pre-reassembly head refusal counted once"
    );
    assert_eq!(
        forwarding.gre_decap_counters.reassembled_decap_refusals(),
        before,
        "fold(1)/#20314: pre-reassembly refusal must not bump completed-datagram counter"
    );
}

// ---------------------------------------------------------------------
// Fold (3): consult-only Tail offers bump GRE_OUTER_FRAG_DROPS.
// Fold (4): GRE header split across first fragments. KEYED split
// (Checksum+Key+Sequence, split at 8: head holds only base+checksum)
// is refused without state — documented restriction, Key is
// unverifiable at the head and a keyed endpoint must not guess.
// UNKEYED split (Checksum+Sequence) defers with no Key to verify
// and reassembles+decaps byte-identical.
// ---------------------------------------------------------------------
#[test]
fn tail_drop_counted_and_split_header_supported_16028() {
    let _lock = gre_outer_frag_counter_test_lock();
    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v4(0, &inner);
    let (_head, tail) = split_v4_outer_16028(&whole, 16);
    let mut pool = GreReassembler::new();
    let drops_before = crate::afxdp::gre_reassembly::GRE_OUTER_FRAG_DROPS
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        pool.offer(
            &tail,
            frag_meta_16028(&tail, false),
            70_000_000_000,
            OfferAdmission::Tail
        )
        .is_none()
    );
    assert_eq!(
        crate::afxdp::gre_reassembly::GRE_OUTER_FRAG_DROPS
            .load(std::sync::atomic::Ordering::Relaxed),
        drops_before + 1,
        "fold(3): consult-only tail drop must be counted"
    );

    // Fold (4) restriction: keyed C+K+S header split at 8 bytes.
    let mut snapshot = gre_to_self_snapshot();
    snapshot.tunnel_endpoints[0].key = 0x1111_2222;
    let forwarding = build_forwarding_state(&snapshot);
    let gre_start = 14 + 20;
    let build_gre = |flags: u16, key: Option<u32>, seq: bool| -> Vec<u8> {
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&flags.to_be_bytes());
        hdr.extend_from_slice(&0x0800u16.to_be_bytes());
        hdr.extend_from_slice(&[0, 0, 0, 0]);
        if let Some(k) = key {
            hdr.extend_from_slice(&k.to_be_bytes());
        }
        if seq {
            hdr.extend_from_slice(&7u32.to_be_bytes());
        }
        let mut frame = Vec::new();
        frame.extend_from_slice(&whole[..14]);
        let total = (20 + hdr.len() + inner.len()) as u16;
        frame.extend_from_slice(&[0x45, 0x00]);
        frame.extend_from_slice(&total.to_be_bytes());
        frame.extend_from_slice(&whole[14 + 4..14 + 20]);
        frame[14 + 10] = 0;
        frame[14 + 11] = 0;
        let ip_sum = checksum16(&frame[14..14 + 20]);
        frame[14 + 10..14 + 12].copy_from_slice(&ip_sum.to_be_bytes());
        frame.extend_from_slice(&hdr);
        frame.extend_from_slice(&inner);
        frame[gre_start + 4] = 0;
        frame[gre_start + 5] = 0;
        let csum = checksum16(&frame[gre_start..]);
        frame[gre_start + 4..gre_start + 6].copy_from_slice(&csum.to_be_bytes());
        frame
    };
    // C(0x8000)|K(0x2000)|S(0x1000) = 0xB000, 16-byte header, split at 8.
    let keyed_frame = build_gre(0xB000, Some(0x1111_2222), true);
    let (shead, _stail) = split_v4_outer_16028(&keyed_frame, 8);
    let mut pool2 = GreReassembler::new();
    let now = 71_000_000_000u64;
    match stage_gre_16028(
        &shead,
        frag_meta_16028(&shead, true),
        &forwarding,
        &mut pool2,
        now,
    ) {
        GreDecapStage::Buffered => {}
        GreDecapStage::Decapped(..) => panic!("fold(4): keyed split head must not decap"),
        GreDecapStage::NotGre(_) => panic!("fold(4): keyed split head must be consumed"),
        GreDecapStage::FilterDropped | GreDecapStage::SeqDropped => panic!("fold(4): keyed split head must not filter-drop"),
    }
    assert_eq!(
        pool2.buffered_len(),
        0,
        "fold(4) restriction: keyed split-header head creates no state (Key unverifiable at head)"
    );

    // Fold (4) supported: unkeyed C|S (0x9000), 12-byte header, split at 8.
    let forwarding_u = build_forwarding_state(&gre_to_self_snapshot());
    let unkeyed_frame = build_gre(0x9000, None, true);
    let (uhead, utail) = split_v4_outer_16028(&unkeyed_frame, 8);
    let mut pool3 = GreReassembler::new();
    match stage_gre_16028(
        &uhead,
        frag_meta_16028(&uhead, true),
        &forwarding_u,
        &mut pool3,
        now,
    ) {
        GreDecapStage::Buffered => {}
        _ => panic!("fold(4): unkeyed split-header head must buffer"),
    }
    assert_eq!(
        pool3.buffered_len(),
        1,
        "fold(4): unkeyed split-header head creates state"
    );
    match stage_gre_16028(
        &utail,
        frag_meta_16028(&utail, false),
        &forwarding_u,
        &mut pool3,
        now + 1,
    ) {
        GreDecapStage::Decapped(m, f) => {
            assert_eq!(
                &f[m.l3_offset as usize..],
                &inner[..],
                "fold(4): split-header datagram decaps byte-identical"
            );
        }
        _ => panic!("fold(4): split-header head+tail must decap"),
    }
}

// ---------------------------------------------------------------------
// Fold2: a K-PRESENT head whose Key bytes lie beyond this fragment
// must be rejected with NO state even when the matching endpoint is
// UNKEYED. Pre-fold2 the probe admitted such a head against an
// unkeyed candidate, but `match_tunnel_endpoint` can never accept a
// K-present datagram for a key-0 endpoint (key 0 matches only
// K-clear) — so the entry was guaranteed-dead state held for the
// full timeout inside the source's sub-quota, and the tail would
// complete into a certain decap refusal. RED pre-fold2: buffered
// (pool len 1). The K-CLEAR split control (C+S header, in the test
// above) must keep reassembling — this test pins only the K-present
// split against the SAME unkeyed endpoint fixture.
// ---------------------------------------------------------------------
#[test]
fn split_key_head_against_unkeyed_endpoint_creates_no_state_16028() {
    let _lock = gre_outer_frag_counter_test_lock();
    // UNKEYED endpoint (gre_to_self_snapshot default, key 0).
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v4(0, &inner);
    let gre_start = 14 + 20;
    // C|K|S header (16B): flags 0xB000, checksum slot, Key, Sequence.
    let mut hdr = Vec::new();
    hdr.extend_from_slice(&0xB000u16.to_be_bytes());
    hdr.extend_from_slice(&0x0800u16.to_be_bytes());
    hdr.extend_from_slice(&[0, 0, 0, 0]);
    hdr.extend_from_slice(&0x1111_2222u32.to_be_bytes());
    hdr.extend_from_slice(&7u32.to_be_bytes());
    let mut frame = Vec::new();
    frame.extend_from_slice(&whole[..14]);
    let total = (20 + hdr.len() + inner.len()) as u16;
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&whole[14 + 4..14 + 20]);
    frame[14 + 10] = 0;
    frame[14 + 11] = 0;
    let ip_sum = checksum16(&frame[14..14 + 20]);
    frame[14 + 10..14 + 12].copy_from_slice(&ip_sum.to_be_bytes());
    frame.extend_from_slice(&hdr);
    frame.extend_from_slice(&inner);
    frame[gre_start + 4] = 0;
    frame[gre_start + 5] = 0;
    let csum = checksum16(&frame[gre_start..]);
    frame[gre_start + 4..gre_start + 6].copy_from_slice(&csum.to_be_bytes());
    // Split at 8: head holds base+checksum only; Key is in the tail.
    let (shead, stail) = split_v4_outer_16028(&frame, 8);
    let mut pool = GreReassembler::new();
    let now = 80_000_000_000u64;
    let before = forwarding.gre_decap_counters.reassembled_decap_refusals();
    let before_head = forwarding.gre_decap_counters.pre_reassembly_head_refusals();
    match stage_gre_16028(
        &shead,
        frag_meta_16028(&shead, true),
        &forwarding,
        &mut pool,
        now,
    ) {
        GreDecapStage::Buffered => {}
        GreDecapStage::Decapped(..) => panic!("fold2: split-Key head must not decap"),
        GreDecapStage::NotGre(_) => {
            panic!("fold2: split-Key head to our endpoint must be consumed, not forwarded")
        }
        GreDecapStage::FilterDropped | GreDecapStage::SeqDropped => panic!("fold2: split-Key head must not filter-drop"),
    }
    assert_eq!(
        pool.buffered_len(),
        0,
        "fold2: K-present split head against unkeyed endpoint must create NO state (matcher can never accept K-present for key 0)"
    );
    assert_eq!(
        forwarding.gre_decap_counters.pre_reassembly_head_refusals(),
        before_head + 1,
        "fold2/#20314: split-Key head refusal counted in pre_reassembly_head_refusals"
    );
    assert_eq!(
        forwarding.gre_decap_counters.reassembled_decap_refusals(),
        before,
        "fold2/#20314: pre-reassembly split-Key head must not bump reassembled_decap_refusals"
    );
    // Tail afterwards: consult-only, still no state, no completion.
    match stage_gre_16028(
        &stail,
        frag_meta_16028(&stail, false),
        &forwarding,
        &mut pool,
        now + 1,
    ) {
        GreDecapStage::Buffered => {}
        GreDecapStage::Decapped(..) => panic!("fold2: tail of refused head must not decap"),
        GreDecapStage::NotGre(_) => panic!("fold2: tail must be consumed"),
        GreDecapStage::FilterDropped | GreDecapStage::SeqDropped => panic!("fold2: tail must not filter-drop"),
    }
    assert_eq!(
        pool.buffered_len(),
        0,
        "fold2: tail creates no state either"
    );
}

// =====================================================================
// #19529: multi-source unauthenticated WG head floods, per-protocol
// pool isolation, and IPv6 /64 source-quota aggregation.
// =====================================================================

fn spoofed_wg_head_v4_19529(
    src: [u8; 4],
    ident: u16,
    type_word: [u8; 4],
    receiver_index: u32,
) -> Vec<u8> {
    let mut record = vec![0u8; 32];
    record[0..4].copy_from_slice(&type_word);
    record[4..8].copy_from_slice(&receiver_index.to_le_bytes());
    let whole = wg_outer_frame_16028(&record, ident, src);
    let (head, _tail) = split_v4_outer_16028(&whole, 16);
    head
}

/// #19529 acceptance test: two (and three) unauthenticated IPv4 sources
/// flooding WireGuard type-4 head fragments with unknown receiver indices
/// must create ZERO reassembly pool entries, count every rejected head drop,
/// and leave both fragmented GRE and legitimate fragmented WG unaffected.
#[test]
fn two_source_unauthenticated_wg_head_flood_preserves_gre_and_wg_19529() {
    let _lock = gre_outer_frag_counter_test_lock();
    let gre_forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let (wg_forwarding, wg_whole, wg_inner) = wg_forwarding_16028();
    let scratch = WgWorkerScratch::new(4096);

    let gre_inner = build_gre_inner_icmp_packet_v4();
    let gre_whole = build_gre_to_self_outer_frame_v4(0, &gre_inner);
    let (gre_head, gre_tail) = split_v4_outer_16028(&gre_whole, 16);
    let (wg_head, wg_tail) = split_v4_outer_16028(&wg_whole, 16);

    let live_receiver_index = u32::from_le_bytes([
        wg_whole[42 + 4],
        wg_whole[42 + 5],
        wg_whole[42 + 6],
        wg_whole[42 + 7],
    ]);
    let mut pool = GreReassembler::new();
    let now = 90_000_000_000u64;
    let drops_before = GRE_OUTER_FRAG_DROPS.load(std::sync::atomic::Ordering::Relaxed);

    // 3 distinct spoofed sources each send 32 unauthenticated WG type-4 heads
    // (96 > MAX_GRE_FRAG_DATAGRAMS=64). Pre-fix: 2 sources × 32 filled all 64
    // slots and dropped every subsequent GRE and WG fragment.
    let attackers = [[198, 51, 100, 1], [198, 51, 100, 2], [198, 51, 100, 3]];
    let heads_per_src = MAX_GRE_FRAG_DATAGRAMS / 2;
    for (s_idx, src) in attackers.iter().enumerate() {
        for i in 0..heads_per_src {
            let ident = 0x9000 + (s_idx as u16) * 0x100 + i as u16;
            let bogus_idx =
                live_receiver_index.wrapping_add(1 + (s_idx as u32) * 0x100 + i as u32);
            let head = spoofed_wg_head_v4_19529(*src, ident, [4, 0, 0, 0], bogus_idx);
            match stage_wg_16028(
                &head,
                wg_frag_meta_16028(&head, true, *src),
                &wg_forwarding,
                &scratch,
                &mut pool,
                now + (s_idx * heads_per_src + i) as u64,
            ) {
                WgDecapStage::Buffered => {}
                WgDecapStage::NotWg(_) => {
                    panic!("#19529: unknown-session WG data head must be dropped, not leaked")
                }
                WgDecapStage::Decapped(..) => panic!("#19529: spoofed head must not decap"),
                WgDecapStage::FilterDropped => panic!("#19529: unexpected filter drop"),
            }
        }
    }

    assert_eq!(
        pool.buffered_len(),
        0,
        "#19529: unauthenticated multi-source WG head flood must consume zero pool slots"
    );
    assert_eq!(
        GRE_OUTER_FRAG_DROPS.load(std::sync::atomic::Ordering::Relaxed),
        drops_before + (attackers.len() * heads_per_src) as u64,
        "#19529: every rejected unauthenticated WG head must be counted"
    );

    // Legitimate fragmented GRE still buffers and decaps byte-identical.
    match stage_gre_16028(
        &gre_head,
        frag_meta_16028(&gre_head, true),
        &gre_forwarding,
        &mut pool,
        now + 500,
    ) {
        GreDecapStage::Buffered => {}
        _ => panic!("#19529: legit GRE head must buffer after unauthenticated WG flood"),
    }
    match stage_gre_16028(
        &gre_tail,
        frag_meta_16028(&gre_tail, false),
        &gre_forwarding,
        &mut pool,
        now + 501,
    ) {
        GreDecapStage::Decapped(m, frame) => {
            assert_eq!(&frame[m.l3_offset as usize..], &gre_inner[..]);
        }
        _ => panic!("#19529: legit GRE head+tail must decap after unauthenticated WG flood"),
    }

    // Legitimate fragmented WG (live receiver_index) still buffers and decaps.
    match stage_wg_16028(
        &wg_head,
        wg_frag_meta_16028(&wg_head, true, WG_PEER_16028),
        &wg_forwarding,
        &scratch,
        &mut pool,
        now + 502,
    ) {
        WgDecapStage::Buffered => {}
        _ => panic!("#19529: legit WG head must buffer after unauthenticated WG flood"),
    }
    match stage_wg_16028(
        &wg_tail,
        wg_frag_meta_16028(&wg_tail, false, WG_PEER_16028),
        &wg_forwarding,
        &scratch,
        &mut pool,
        now + 503,
    ) {
        WgDecapStage::Decapped(_m, frame) => {
            assert_eq!(&frame[14..], &wg_inner[..]);
        }
        _ => panic!("#19529: legit WG head+tail must decap after unauthenticated WG flood"),
    }
    assert_eq!(pool.buffered_len(), 0);
}

/// #19529: WG head admission edge cases:
/// (a) non-canonical reserved bytes with a LIVE receiver_index are rejected,
/// (b) declared IP total_len ending before byte 8 of UDP payload is rejected
///     even when trailing capture bytes spell the LIVE receiver_index,
/// (c) expired session's receiver_index is rejected,
/// (d) non-data WG record (type=1 handshake) returns NotWg with 0 pool state.
#[test]
fn wg_head_admission_edge_cases_19529() {
    let _lock = gre_outer_frag_counter_test_lock();
    let (wg_forwarding, wg_whole, _wg_inner) = wg_forwarding_16028();
    let scratch = WgWorkerScratch::new(4096);
    let live_receiver_index = u32::from_le_bytes([
        wg_whole[42 + 4],
        wg_whole[42 + 5],
        wg_whole[42 + 6],
        wg_whole[42 + 7],
    ]);
    let mut pool = GreReassembler::new();
    let now = 91_000_000_000u64;
    let drops_before = GRE_OUTER_FRAG_DROPS.load(std::sync::atomic::Ordering::Relaxed);

    // (a) Non-canonical reserved byte with live receiver_index.
    let non_canon = spoofed_wg_head_v4_19529(
        [198, 51, 100, 9],
        0x9101,
        [4, 0xaa, 0, 0],
        live_receiver_index,
    );
    assert!(matches!(
        stage_wg_16028(
            &non_canon,
            wg_frag_meta_16028(&non_canon, true, [198, 51, 100, 9]),
            &wg_forwarding,
            &scratch,
            &mut pool,
            now,
        ),
        WgDecapStage::Buffered
    ));
    assert_eq!(pool.buffered_len(), 0);

    // (b) Truncated declared IP length (IP 20 + UDP 8 + WG 4 = 32 bytes),
    // while trailing capture bytes still hold the live receiver_index.
    let (mut trunc_head, _) = split_v4_outer_16028(&wg_whole, 16);
    trunc_head[14 + 2..14 + 4].copy_from_slice(&32u16.to_be_bytes());
    trunc_head[14 + 10] = 0;
    trunc_head[14 + 11] = 0;
    let sum = checksum16(&trunc_head[14..14 + 20]);
    trunc_head[14 + 10..14 + 12].copy_from_slice(&sum.to_be_bytes());
    assert!(matches!(
        stage_wg_16028(
            &trunc_head,
            wg_frag_meta_16028(&trunc_head, true, WG_PEER_16028),
            &wg_forwarding,
            &scratch,
            &mut pool,
            now + 1,
        ),
        WgDecapStage::Buffered
    ));
    assert_eq!(pool.buffered_len(), 0);

    // (c) Non-data WG type=1 (handshake initiation) stays NotWg (kernel/control)
    // and creates zero pool state.
    let hs_head = spoofed_wg_head_v4_19529(
        [198, 51, 100, 10],
        0x9102,
        [1, 0, 0, 0],
        live_receiver_index,
    );
    assert!(matches!(
        stage_wg_16028(
            &hs_head,
            wg_frag_meta_16028(&hs_head, true, [198, 51, 100, 10]),
            &wg_forwarding,
            &scratch,
            &mut pool,
            now + 2,
        ),
        WgDecapStage::NotWg(_)
    ));
    assert_eq!(pool.buffered_len(), 0);

    // (d) Expired session's receiver_index is rejected without creating state.
    let engine = wg_forwarding.wg_engines.values().next().unwrap();
    let expired_ts = engine.now_ns() + crate::afxdp::wg::session::REJECT_AFTER_TIME_NS + 1;
    engine.set_mock_now_ns(expired_ts);
    let (wg_head, _) = split_v4_outer_16028(&wg_whole, 16);
    assert!(matches!(
        stage_wg_16028(
            &wg_head,
            wg_frag_meta_16028(&wg_head, true, WG_PEER_16028),
            &wg_forwarding,
            &scratch,
            &mut pool,
            now + 3,
        ),
        WgDecapStage::Buffered
    ));
    assert_eq!(pool.buffered_len(), 0);
    assert_eq!(
        GRE_OUTER_FRAG_DROPS.load(std::sync::atomic::Ordering::Relaxed),
        drops_before + 3,
        "#19529: non-canonical, truncated, and expired WG heads each count once"
    );
}

/// #19529 defense-in-depth: even when >=3 distinct sources flood WG heads
/// carrying a LIVE receiver_index (compromised peers or on-path spoof), the
/// per-protocol reservation caps WG at MAX_GRE_FRAG_DATAGRAMS_PER_PROTO (32)
/// so GRE still reassembles; symmetrically, >=3 GRE sources flooding GRE heads
/// cannot starve WG.
#[test]
fn multi_source_live_wg_and_gre_protocol_isolation_19529() {
    let _lock = gre_outer_frag_counter_test_lock();
    let gre_forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let (wg_forwarding, wg_whole, wg_inner) = wg_forwarding_16028();
    let scratch = WgWorkerScratch::new(4096);
    let live_receiver_index = u32::from_le_bytes([
        wg_whole[42 + 4],
        wg_whole[42 + 5],
        wg_whole[42 + 6],
        wg_whole[42 + 7],
    ]);

    let gre_inner = build_gre_inner_icmp_packet_v4();
    let gre_whole = build_gre_to_self_outer_frame_v4(0, &gre_inner);
    let (gre_head, gre_tail) = split_v4_outer_16028(&gre_whole, 16);
    let (wg_head, wg_tail) = split_v4_outer_16028(&wg_whole, 16);

    // Direction 1: 3 sources with LIVE receiver_index flood WG heads.
    let mut pool = GreReassembler::new();
    let now = 92_000_000_000u64;
    let wg_flooders = [[198, 51, 100, 11], [198, 51, 100, 12], [198, 51, 100, 13]];
    for (s_idx, src) in wg_flooders.iter().enumerate() {
        for i in 0..MAX_GRE_FRAG_DATAGRAMS_PER_SRC + 4 {
            let ident = 0xA000 + (s_idx as u16) * 0x100 + i as u16;
            let head = spoofed_wg_head_v4_19529(*src, ident, [4, 0, 0, 0], live_receiver_index);
            assert!(matches!(
                stage_wg_16028(
                    &head,
                    wg_frag_meta_16028(&head, true, *src),
                    &wg_forwarding,
                    &scratch,
                    &mut pool,
                    now + (s_idx * 32 + i) as u64,
                ),
                WgDecapStage::Buffered
            ));
        }
    }
    assert_eq!(
        pool.buffered_len(),
        MAX_GRE_FRAG_DATAGRAMS_PER_PROTO,
        "#19529: multi-source live-index WG flood must be capped at MAX_GRE_FRAG_DATAGRAMS_PER_PROTO"
    );
    // GRE keeps its full 32-entry protocol reservation and decaps cleanly.
    assert!(matches!(
        stage_gre_16028(
            &gre_head,
            frag_meta_16028(&gre_head, true),
            &gre_forwarding,
            &mut pool,
            now + 500,
        ),
        GreDecapStage::Buffered
    ));
    match stage_gre_16028(
        &gre_tail,
        frag_meta_16028(&gre_tail, false),
        &gre_forwarding,
        &mut pool,
        now + 501,
    ) {
        GreDecapStage::Decapped(m, frame) => {
            assert_eq!(&frame[m.l3_offset as usize..], &gre_inner[..]);
        }
        _ => panic!("#19529: GRE must decap despite multi-source live-index WG flood"),
    }

    // Direction 2: 3 distinct GRE sources flood the shared pool at the pool
    // layer -> capped at MAX_GRE_FRAG_DATAGRAMS_PER_PROTO (32), so WG still
    // buffers and decaps cleanly.
    let mut pool2 = GreReassembler::new();
    let gre_flooders = [[198, 51, 100, 21], [198, 51, 100, 22], [198, 51, 100, 23]];
    for (s_idx, src) in gre_flooders.iter().enumerate() {
        for i in 0..MAX_GRE_FRAG_DATAGRAMS_PER_SRC + 4 {
            let mut h = reident_16028(&gre_head, 0xB000 + (s_idx as u16) * 0x100 + i as u16);
            h[14 + 12..14 + 16].copy_from_slice(src);
            h[14 + 10] = 0;
            h[14 + 11] = 0;
            let sum = checksum16(&h[14..14 + 20]);
            h[14 + 10..14 + 12].copy_from_slice(&sum.to_be_bytes());
            let mut m = frag_meta_16028(&h, true);
            m.flow_src_addr[..4].copy_from_slice(src);
            assert!(
                pool2
                    .offer(&h, m, now + (s_idx * 32 + i) as u64, OfferAdmission::Head)
                    .is_none()
            );
        }
    }
    assert_eq!(
        pool2.buffered_len(),
        MAX_GRE_FRAG_DATAGRAMS_PER_PROTO,
        "#19529: multi-source GRE flood must be capped at MAX_GRE_FRAG_DATAGRAMS_PER_PROTO"
    );
    assert!(matches!(
        stage_wg_16028(
            &wg_head,
            wg_frag_meta_16028(&wg_head, true, WG_PEER_16028),
            &wg_forwarding,
            &scratch,
            &mut pool2,
            now + 600,
        ),
        WgDecapStage::Buffered
    ));
    match stage_wg_16028(
        &wg_tail,
        wg_frag_meta_16028(&wg_tail, false, WG_PEER_16028),
        &wg_forwarding,
        &scratch,
        &mut pool2,
        now + 601,
    ) {
        WgDecapStage::Decapped(_m, frame) => {
            assert_eq!(&frame[14..], &wg_inner[..]);
        }
        _ => panic!("#19529: WG must decap despite multi-source GRE flood"),
    }
}

fn build_v6_frag_19529(
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    upper_proto: u8,
    ident: u32,
    offset_units: u16,
    more: bool,
    payload: &[u8],
) -> (Vec<u8>, UserspaceDpMeta) {
    let mut f = vec![0u8; 14];
    f[..6].copy_from_slice(&[0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]);
    f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    f.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    f.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    f.push(44); // Fragment header
    f.push(64);
    f.extend_from_slice(&src.octets());
    f.extend_from_slice(&dst.octets());
    let word = ((offset_units & 0x1fff) << 3) | if more { 1 } else { 0 };
    f.push(upper_proto);
    f.push(0);
    f.extend_from_slice(&word.to_be_bytes());
    f.extend_from_slice(&ident.to_be_bytes());
    f.extend_from_slice(payload);

    let first = offset_units == 0;
    let mut m = UserspaceDpMeta {
        l3_offset: 14,
        l4_offset: 14 + 48,
        payload_offset: if first && upper_proto == PROTO_UDP {
            14 + 48 + 8
        } else {
            14 + 48
        },
        pkt_len: f.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: if first {
            upper_proto
        } else {
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4
        },
        config_generation: 0x5150_4646,
        fib_generation: 0x0BAD_F00D,
        rx_queue_index: 3,
        ingress_ifindex: 12,
        ..UserspaceDpMeta::default()
    };
    m.flow_src_addr = src.octets();
    m.flow_dst_addr = dst.octets();
    if first && upper_proto == PROTO_UDP && payload.len() >= 4 {
        m.flow_src_port = u16::from_be_bytes([payload[0], payload[1]]);
        m.flow_dst_port = u16::from_be_bytes([payload[2], payload[3]]);
    }
    (f, m)
}

/// #19529 IPv6 test:
/// (1) Two-source unauthenticated IPv6 WG head flood creates 0 pool state
///     while a legitimate fragmented IPv6 WG datagram decaps cleanly.
/// (2) An IPv6 attacker rotating interface IDs inside one /64 prefix (even
///     with a live receiver_index) is aggregated to MAX_GRE_FRAG_DATAGRAMS_PER_SRC
///     (16), leaving room for a legitimate IPv6 WG peer in a different /64 AND
///     for IPv6 GRE reassembly.
#[test]
fn ipv6_two_source_wg_flood_and_slash64_isolation_19529() {
    let _lock = gre_outer_frag_counter_test_lock();
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) = established_pair(allowed.clone(), allowed);

    let mut snapshot = wg_outer_mtu_snapshot();
    snapshot.tunnel_endpoints[0].source = String::new(); // dual-stack wildcard
    snapshot.interfaces[0]
        .addresses
        .push(crate::InterfaceAddressSnapshot {
            family: "inet6".to_string(),
            address: "2001:db8::1/64".to_string(),
            scope: 0,
            ..Default::default()
        });
    let mut wg_forwarding = build_forwarding_state(&snapshot);
    let id = *wg_forwarding.wg_engines.keys().next().unwrap();
    wg_forwarding
        .wg_engines
        .insert(id, std::sync::Arc::new(resp));
    let scratch = WgWorkerScratch::new(4096);

    let local_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let peer_v6: std::net::Ipv6Addr = "2001:db8:cafe::7".parse().unwrap();

    // Build a real encrypted WG record for IPv6 outer transport.
    let inner = wg_inner_16028();
    let mut wire = vec![0u8; 2048];
    let enc = init.try_encap(&resp_pub, &inner, &mut wire).unwrap();
    let record = &wire[..enc.len];
    let live_receiver_index = u32::from_le_bytes([record[4], record[5], record[6], record[7]]);

    let mut udp_dgram = Vec::with_capacity(8 + record.len());
    udp_dgram.extend_from_slice(&51820u16.to_be_bytes());
    udp_dgram.extend_from_slice(&WG_PORT_16028.to_be_bytes());
    udp_dgram.extend_from_slice(&((8 + record.len()) as u16).to_be_bytes());
    udp_dgram.extend_from_slice(&0u16.to_be_bytes());
    udp_dgram.extend_from_slice(record);
    let (wg_head_v6, wg_head_meta_v6) = build_v6_frag_19529(
        peer_v6,
        local_v6,
        PROTO_UDP,
        0x19529,
        0,
        true,
        &udp_dgram[..16],
    );
    let (wg_tail_v6, wg_tail_meta_v6) = build_v6_frag_19529(
        peer_v6,
        local_v6,
        PROTO_UDP,
        0x19529,
        2,
        false,
        &udp_dgram[16..],
    );

    let mut pool = GreReassembler::new();
    let now = 93_000_000_000u64;

    // (1) Two unauthenticated IPv6 sources flood 32 WG heads each -> 0 pool state.
    let drops_before = GRE_OUTER_FRAG_DROPS.load(std::sync::atomic::Ordering::Relaxed);
    let unauth_v6: [std::net::Ipv6Addr; 2] = [
        "2001:db8:bad1::1".parse().unwrap(),
        "2001:db8:bad2::1".parse().unwrap(),
    ];
    for (s_idx, src) in unauth_v6.iter().enumerate() {
        for i in 0..32u32 {
            let mut bad_udp = vec![0u8; 16];
            bad_udp[0..2].copy_from_slice(&51820u16.to_be_bytes());
            bad_udp[2..4].copy_from_slice(&WG_PORT_16028.to_be_bytes());
            bad_udp[4..6].copy_from_slice(&40u16.to_be_bytes());
            bad_udp[8..12].copy_from_slice(&[4, 0, 0, 0]);
            let bogus_idx = live_receiver_index.wrapping_add(1 + (s_idx as u32) * 0x100 + i);
            bad_udp[12..16].copy_from_slice(&bogus_idx.to_le_bytes());
            let (h, m) = build_v6_frag_19529(
                *src,
                local_v6,
                PROTO_UDP,
                0xC000 + (s_idx as u32) * 0x100 + i,
                0,
                true,
                &bad_udp,
            );
            assert!(matches!(
                stage_wg_16028(&h, m, &wg_forwarding, &scratch, &mut pool, now + i as u64),
                WgDecapStage::Buffered
            ));
        }
    }
    assert_eq!(
        pool.buffered_len(),
        0,
        "#19529: IPv6 two-source unauthenticated WG flood must create zero pool state"
    );
    assert_eq!(
        GRE_OUTER_FRAG_DROPS.load(std::sync::atomic::Ordering::Relaxed),
        drops_before + 64,
        "#19529: all 64 rejected IPv6 unauthenticated WG heads must be counted"
    );

    // (2) Single IPv6 /64 rotating IIDs with LIVE receiver_index is capped at
    // MAX_GRE_FRAG_DATAGRAMS_PER_SRC (16), leaving room for peer_v6 in another
    // /64 and for IPv6 GRE.
    for i in 1..=32u16 {
        let rotating_src = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0xdead, 0xbeef, 0, 0, 0, i);
        let mut live_udp = vec![0u8; 16];
        live_udp[0..2].copy_from_slice(&51820u16.to_be_bytes());
        live_udp[2..4].copy_from_slice(&WG_PORT_16028.to_be_bytes());
        live_udp[4..6].copy_from_slice(&40u16.to_be_bytes());
        live_udp[8..12].copy_from_slice(&[4, 0, 0, 0]);
        live_udp[12..16].copy_from_slice(&live_receiver_index.to_le_bytes());
        let (h, m) = build_v6_frag_19529(
            rotating_src,
            local_v6,
            PROTO_UDP,
            0xD000 + i as u32,
            0,
            true,
            &live_udp,
        );
        assert!(matches!(
            stage_wg_16028(
                &h,
                m,
                &wg_forwarding,
                &scratch,
                &mut pool,
                now + 100 + i as u64
            ),
            WgDecapStage::Buffered
        ));
    }
    assert_eq!(
        pool.buffered_len(),
        MAX_GRE_FRAG_DATAGRAMS_PER_SRC,
        "#19529: IPv6 /64 IID rotation must be capped at MAX_GRE_FRAG_DATAGRAMS_PER_SRC"
    );

    // Legitimate IPv6 WG peer in another /64 still buffers and decaps cleanly.
    assert!(matches!(
        stage_wg_16028(
            &wg_head_v6,
            wg_head_meta_v6,
            &wg_forwarding,
            &scratch,
            &mut pool,
            now + 200,
        ),
        WgDecapStage::Buffered
    ));
    match stage_wg_16028(
        &wg_tail_v6,
        wg_tail_meta_v6,
        &wg_forwarding,
        &scratch,
        &mut pool,
        now + 201,
    ) {
        WgDecapStage::Decapped(_m, frame) => {
            assert_eq!(&frame[14..], &inner[..]);
        }
        _ => panic!("#19529: legitimate IPv6 fragmented WG must decap after /64 flood"),
    }

    // Legitimate IPv6 GRE datagram also reassembles cleanly in the same pool.
    let gre_v6_src: std::net::Ipv6Addr = "2001:db8:feed::9".parse().unwrap();
    let gre_payload = [
        0x00, 0x00, 0x08, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
    ];
    let (gh, gm) = build_v6_frag_19529(
        gre_v6_src,
        local_v6,
        PROTO_GRE,
        0xE001,
        0,
        true,
        &gre_payload[..8],
    );
    let (gt, gtm) = build_v6_frag_19529(
        gre_v6_src,
        local_v6,
        PROTO_GRE,
        0xE001,
        1,
        false,
        &gre_payload[8..],
    );
    assert!(
        pool.offer(&gh, gm, now + 202, OfferAdmission::Head)
            .is_none()
    );
    let (reassembled, rmeta) = pool
        .offer(&gt, gtm, now + 203, OfferAdmission::Tail)
        .expect("#19529: IPv6 GRE head+tail must reassemble in shared pool");
    assert_eq!(rmeta.protocol, PROTO_GRE);
    assert_eq!(&reassembled[14 + 40..], &gre_payload[..]);
}

/// #19529 fold (1): `src_entries` must be scoped WITHIN the protocol's
/// reservation so 16 spoofed live-receiver_index WG heads sharing a GRE
/// peer's exact IPv4 address (or IPv6 /64) cannot starve GRE, and
/// symmetrically 16 GRE heads from a dual-tunnel peer/prefix cannot starve WG.
#[test]
fn same_source_cross_protocol_isolation_v4_and_v6_19529() {
    let _lock = gre_outer_frag_counter_test_lock();
    let gre_forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let (wg_forwarding, wg_whole, wg_inner) = wg_forwarding_16028();
    let scratch = WgWorkerScratch::new(4096);
    let live_receiver_index = u32::from_le_bytes([
        wg_whole[42 + 4],
        wg_whole[42 + 5],
        wg_whole[42 + 6],
        wg_whole[42 + 7],
    ]);

    let gre_inner = build_gre_inner_icmp_packet_v4();
    let gre_whole = build_gre_to_self_outer_frame_v4(0, &gre_inner);
    let (gre_head, gre_tail) = split_v4_outer_16028(&gre_whole, 16);
    let (wg_head, wg_tail) = split_v4_outer_16028(&wg_whole, 16);
    let gre_peer_v4 = [203, 0, 113, 9];

    // IPv4 direction 1: 16 live-index WG heads spoofed from GRE peer's exact IP
    // fill WG's per-source cap, yet GRE from that exact IP still decaps.
    let mut pool = GreReassembler::new();
    let now = 94_000_000_000u64;
    for i in 0..MAX_GRE_FRAG_DATAGRAMS_PER_SRC {
        let head = spoofed_wg_head_v4_19529(
            gre_peer_v4,
            0xE100 + i as u16,
            [4, 0, 0, 0],
            live_receiver_index,
        );
        assert!(matches!(
            stage_wg_16028(
                &head,
                wg_frag_meta_16028(&head, true, gre_peer_v4),
                &wg_forwarding,
                &scratch,
                &mut pool,
                now + i as u64,
            ),
            WgDecapStage::Buffered
        ));
    }
    assert_eq!(pool.buffered_len(), MAX_GRE_FRAG_DATAGRAMS_PER_SRC);
    assert!(matches!(
        stage_gre_16028(
            &gre_head,
            frag_meta_16028(&gre_head, true),
            &gre_forwarding,
            &mut pool,
            now + 100,
        ),
        GreDecapStage::Buffered
    ));
    match stage_gre_16028(
        &gre_tail,
        frag_meta_16028(&gre_tail, false),
        &gre_forwarding,
        &mut pool,
        now + 101,
    ) {
        GreDecapStage::Decapped(m, frame) => {
            assert_eq!(&frame[m.l3_offset as usize..], &gre_inner[..]);
        }
        _ => panic!("#19529: GRE from 203.0.113.9 must survive 16 same-src WG heads"),
    }

    // IPv4 direction 2: 16 GRE heads from WG_PEER_16028 fill GRE's per-source
    // cap, yet WG from WG_PEER_16028 still decaps.
    let mut pool2 = GreReassembler::new();
    for i in 0..MAX_GRE_FRAG_DATAGRAMS_PER_SRC {
        let mut h = reident_16028(&gre_head, 0xE200 + i as u16);
        h[14 + 12..14 + 16].copy_from_slice(&WG_PEER_16028);
        h[14 + 10] = 0;
        h[14 + 11] = 0;
        let sum = checksum16(&h[14..14 + 20]);
        h[14 + 10..14 + 12].copy_from_slice(&sum.to_be_bytes());
        let mut m = frag_meta_16028(&h, true);
        m.flow_src_addr[..4].copy_from_slice(&WG_PEER_16028);
        assert!(
            pool2
                .offer_for_protocol(&h, m, now + i as u64, PROTO_GRE, OfferAdmission::Head)
                .is_none()
        );
    }
    assert_eq!(pool2.buffered_len(), MAX_GRE_FRAG_DATAGRAMS_PER_SRC);
    assert!(matches!(
        stage_wg_16028(
            &wg_head,
            wg_frag_meta_16028(&wg_head, true, WG_PEER_16028),
            &wg_forwarding,
            &scratch,
            &mut pool2,
            now + 200,
        ),
        WgDecapStage::Buffered
    ));
    match stage_wg_16028(
        &wg_tail,
        wg_frag_meta_16028(&wg_tail, false, WG_PEER_16028),
        &wg_forwarding,
        &scratch,
        &mut pool2,
        now + 201,
    ) {
        WgDecapStage::Decapped(_m, frame) => {
            assert_eq!(&frame[14..], &wg_inner[..]);
        }
        _ => panic!("#19529: WG from WG_PEER_16028 must survive 16 same-src GRE heads"),
    }

    // IPv6 same-/64 cross-protocol isolation: 16 UDP (WG) heads in
    // 2001:db8:feed::/64 do not block GRE from 2001:db8:feed::9, and 16 GRE
    // heads in 2001:db8:cafe::/64 do not block UDP (WG) from 2001:db8:cafe::7.
    let local_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
    let gre_v6_src: std::net::Ipv6Addr = "2001:db8:feed::9".parse().unwrap();
    let wg_v6_src: std::net::Ipv6Addr = "2001:db8:cafe::7".parse().unwrap();
    let gre_payload = [0x00, 0x00, 0x08, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let udp_payload = [0u8; 24];

    let mut pool_v6 = GreReassembler::new();
    for i in 1..=(MAX_GRE_FRAG_DATAGRAMS_PER_SRC as u16) {
        let same_slash64 = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0xfeed, 0, 0, 0, 0, i);
        let (h, m) = build_v6_frag_19529(
            same_slash64,
            local_v6,
            PROTO_UDP,
            0xE300 + i as u32,
            0,
            true,
            &udp_payload[..16],
        );
        assert!(
            pool_v6
                .offer_for_protocol(&h, m, now + i as u64, PROTO_UDP, OfferAdmission::Head)
                .is_none()
        );
    }
    assert_eq!(pool_v6.buffered_len(), MAX_GRE_FRAG_DATAGRAMS_PER_SRC);
    let (gh, gm) = build_v6_frag_19529(
        gre_v6_src,
        local_v6,
        PROTO_GRE,
        0xE3FF,
        0,
        true,
        &gre_payload[..8],
    );
    let (gt, gtm) = build_v6_frag_19529(
        gre_v6_src,
        local_v6,
        PROTO_GRE,
        0xE3FF,
        1,
        false,
        &gre_payload[8..],
    );
    assert!(
        pool_v6
            .offer_for_protocol(&gh, gm, now + 300, PROTO_GRE, OfferAdmission::Head)
            .is_none()
    );
    let (reassembled, rmeta) = pool_v6
        .offer_for_protocol(&gt, gtm, now + 301, PROTO_GRE, OfferAdmission::Tail)
        .expect("#19529: IPv6 GRE in same /64 must survive 16 WG heads");
    assert_eq!(rmeta.protocol, PROTO_GRE);
    assert_eq!(&reassembled[14 + 40..], &gre_payload[..]);

    let mut pool_v6_rev = GreReassembler::new();
    for i in 1..=(MAX_GRE_FRAG_DATAGRAMS_PER_SRC as u16) {
        let same_slash64 = std::net::Ipv6Addr::new(0x2001, 0x0db8, 0xcafe, 0, 0, 0, 0, i);
        let (h, m) = build_v6_frag_19529(
            same_slash64,
            local_v6,
            PROTO_GRE,
            0xE400 + i as u32,
            0,
            true,
            &gre_payload[..8],
        );
        assert!(
            pool_v6_rev
                .offer_for_protocol(&h, m, now + i as u64, PROTO_GRE, OfferAdmission::Head)
                .is_none()
        );
    }
    assert_eq!(pool_v6_rev.buffered_len(), MAX_GRE_FRAG_DATAGRAMS_PER_SRC);
    let (uh, um) = build_v6_frag_19529(
        wg_v6_src,
        local_v6,
        PROTO_UDP,
        0xE4FF,
        0,
        true,
        &udp_payload[..16],
    );
    let (ut, utm) = build_v6_frag_19529(
        wg_v6_src,
        local_v6,
        PROTO_UDP,
        0xE4FF,
        2,
        false,
        &udp_payload[16..],
    );
    assert!(
        pool_v6_rev
            .offer_for_protocol(&uh, um, now + 400, PROTO_UDP, OfferAdmission::Head)
            .is_none()
    );
    let (_reassembled, rmeta) = pool_v6_rev
        .offer_for_protocol(&ut, utm, now + 401, PROTO_UDP, OfferAdmission::Tail)
        .expect("#19529: IPv6 WG in same /64 must survive 16 GRE heads");
    assert_eq!(rmeta.protocol, PROTO_UDP);
}

/// #19529 fold (2): an IPv6 GRE fragment with a post-Fragment extension header
/// (`Fragment(Next=60) -> DestOpts(Next=47) -> GRE`) must NOT allocate a third
/// protocol bucket (`upper_protocol=60`) that would bypass
/// `MAX_GRE_FRAG_DATAGRAMS_PER_PROTO` and starve WG. Both `stage_native_gre_decap`
/// and untyped `GreReassembler::offer` must reject it with 0 pool entries.
#[test]
fn ipv6_post_fragment_ext_header_cannot_bypass_per_proto_19529() {
    let _lock = gre_outer_frag_counter_test_lock();
    let forwarding = build_forwarding_state(&gre_to_self_snapshot_v6());
    let inner = build_gre_inner_icmp_packet_v4();
    let whole = build_gre_to_self_outer_frame_v6(0, &inner);
    let l3 = 14usize;
    let src = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&whole[l3 + 8..l3 + 24]).unwrap());
    let dst = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&whole[l3 + 24..l3 + 40]).unwrap());
    // Post-Fragment payload: 8-byte DestOpts(next=PROTO_GRE) + first 8 bytes of GRE+inner.
    let mut post_frag = vec![PROTO_GRE, 0, 0, 0, 0, 0, 0, 0];
    post_frag.extend_from_slice(&whole[l3 + 40..l3 + 48]);
    let (head, mut meta) = build_v6_frag_19529(src, dst, 60, 0xF100, 0, true, &post_frag);
    meta.ingress_ifindex = gre_to_self_outer_meta_v6(0, head.len()).ingress_ifindex;
    meta.protocol = PROTO_GRE;
    meta.l4_offset = (l3 + 40 + 8 + 8) as u16;
    meta.payload_offset = meta.l4_offset + 4;

    let mut pool = GreReassembler::new();
    let now = 95_000_000_000u64;
    let drops_before = GRE_OUTER_FRAG_DROPS.load(std::sync::atomic::Ordering::Relaxed);

    // Stage path: `stage_native_gre_decap` passes `PROTO_GRE` to `offer_for_protocol`.
    match stage_gre_16028(&head, meta, &forwarding, &mut pool, now) {
        GreDecapStage::Buffered => {}
        _ => panic!("#19529: post-Fragment DestOpts GRE head must be consumed, not forwarded"),
    }
    assert_eq!(
        pool.buffered_len(),
        0,
        "#19529: post-Fragment DestOpts GRE head must create zero pool entries via stage"
    );

    // Direct untyped `offer` path: `GreReassembler::offer_inner` structurally
    // rejects any `upper_protocol` outside `(PROTO_GRE, PROTO_UDP)`.
    assert!(
        pool.offer(&head, meta, now + 1, OfferAdmission::Head)
            .is_none()
    );
    assert_eq!(
        pool.buffered_len(),
        0,
        "#19529: untyped offer must structurally reject upper_protocol=60"
    );
    assert_eq!(
        GRE_OUTER_FRAG_DROPS.load(std::sync::atomic::Ordering::Relaxed),
        drops_before + 2,
        "#19529: both rejected post-Fragment DestOpts offers must be counted"
    );
}

/// #19529 minor checks:
/// (1) `WgEngine::has_live_session` admits both an unconfirmed `next` session
///     and a rotated `previous` session during WireGuard rekey.
/// (2) `GreReassembler` expires timed-out entries BEFORE counting
///     `proto_entries` / `src_entries` so a previously capped source recovers
///     immediately after `GRE_FRAG_TIMEOUT_NS`.
#[test]
fn wg_rekey_next_and_previous_sessions_and_expiry_pruning_19529() {
    let _lock = gre_outer_frag_counter_test_lock();
    let allowed: Vec<ipnet::IpNet> = vec!["10.123.0.0/24".parse().unwrap()];
    let (init, resp, _init_pub, resp_pub) = established_pair(allowed.clone(), allowed);
    let inner = wg_inner_16028();

    // Capture session S1 receiver_index on `resp`.
    let mut wire1 = vec![0u8; 2048];
    let enc1 = init.try_encap(&resp_pub, &inner, &mut wire1).unwrap();
    let s1_idx = u32::from_le_bytes([wire1[4], wire1[5], wire1[6], wire1[7]]);
    assert!(resp.has_live_session(s1_idx), "S1 current session is live");

    // Rekey: drive a second framed handshake so S2 lands in `resp.next`
    // (unconfirmed responder session while S1 remains `current`).
    let mut msg1 = [0u8; crate::afxdp::wg::WG_MSG_INIT_LEN];
    init.create_initiation(&resp_pub, &mut msg1).unwrap();
    let mut msg2 = [0u8; crate::afxdp::wg::WG_MSG_RESPONSE_LEN];
    resp.consume_initiation_create_response(&msg1, &mut msg2)
        .unwrap();
    init.consume_response(&msg2).unwrap();

    let mut wire2 = vec![0u8; 2048];
    let enc2 = init.try_encap(&resp_pub, &inner, &mut wire2).unwrap();
    let s2_idx = u32::from_le_bytes([wire2[4], wire2[5], wire2[6], wire2[7]]);
    assert_ne!(s1_idx, s2_idx, "rekey installs a distinct receiver_index");
    assert!(
        resp.has_live_session(s2_idx),
        "#19529: unconfirmed responder `next` session must be admitted by has_live_session"
    );
    assert!(
        resp.has_live_session(s1_idx),
        "#19529: `current` session remains live alongside `next`"
    );

    // Decap S2 on `resp`: promotes S2 -> `current` and rotates S1 -> `previous`.
    let mut plain = vec![0u8; 2048];
    resp.try_decap(&wire2[..enc2.len], &mut plain)
        .expect("S2 packet confirms next and rotates S1 to previous");
    assert!(
        resp.has_live_session(s1_idx),
        "#19529: rotated `previous` session must remain admitted by has_live_session"
    );
    assert!(
        resp.has_live_session(s2_idx),
        "#19529: promoted `current` session must be admitted by has_live_session"
    );
    let _ = enc1;

    // Expiry pruning before quota counting in GreReassembler.
    let gre_inner = build_gre_inner_icmp_packet_v4();
    let gre_whole = build_gre_to_self_outer_frame_v4(0, &gre_inner);
    let (gre_head, gre_tail) = split_v4_outer_16028(&gre_whole, 16);
    let mut pool = GreReassembler::new();
    let t0 = 100_000_000_000u64;
    for i in 0..MAX_GRE_FRAG_DATAGRAMS_PER_SRC {
        let h = reident_16028(&gre_head, 0xF200 + i as u16);
        assert!(
            pool.offer_for_protocol(
                &h,
                frag_meta_16028(&h, true),
                t0 + i as u64,
                PROTO_GRE,
                OfferAdmission::Head,
            )
            .is_none()
        );
    }
    assert_eq!(pool.buffered_len(), MAX_GRE_FRAG_DATAGRAMS_PER_SRC);
    // Advance past GRE_FRAG_TIMEOUT_NS: all 16 stale entries expire BEFORE the
    // quota check, so the fresh head+tail from the same source completes.
    let t_after = t0 + MAX_GRE_FRAG_DATAGRAMS_PER_SRC as u64 + GRE_FRAG_TIMEOUT_NS + 1;
    assert!(
        pool.offer_for_protocol(
            &gre_head,
            frag_meta_16028(&gre_head, true),
            t_after,
            PROTO_GRE,
            OfferAdmission::Head,
        )
        .is_none()
    );
    assert_eq!(
        pool.buffered_len(),
        1,
        "#19529: expired entries must be pruned before per-source/per-protocol quota checks"
    );
    assert!(
        pool.offer_for_protocol(
            &gre_tail,
            frag_meta_16028(&gre_tail, false),
            t_after + 1,
            PROTO_GRE,
            OfferAdmission::Tail,
        )
        .is_some(),
        "#19529: fresh head+tail must complete after expired entries are pruned"
    );
}
