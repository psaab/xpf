//! Regression tests for #19976: split TLS ClientHello and multi-Initial /
//! reordered QUIC CRYPTO handshakes must not finalize prematurely without SNI.

use std::net::{IpAddr, Ipv4Addr};

use ring::aead::{self, AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;
use rustc_hash::FxHashMap;

use super::catalog::{DpiCustomRule, HostPattern};
use super::{
    DpiCatalog, DpiPacketOutcome, DpiWorkerState, L7Proto, LateBindingAction,
    LateBindingPolicyContext, evaluate_late_binding_policy,
};
use crate::policy::parse_policy_state_with_counters;
use crate::protocol::PolicyRuleSnapshot;

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

struct TestHkdfLen(usize);
impl hkdf::KeyType for TestHkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) {
    let mut info = Vec::new();
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    let full = [b"tls13 ".as_slice(), label].concat();
    info.push(full.len() as u8);
    info.extend_from_slice(&full);
    info.push(0);
    let binding = [info.as_slice()];
    prk.expand(&binding, TestHkdfLen(out.len()))
        .expect("hkdf")
        .fill(out)
        .expect("fill");
}

fn build_client_hello_handshake(sni: Option<&str>, pad_cipher_suites: usize) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0); // session_id_len
    let cs_bytes = 2 + pad_cipher_suites * 2;
    body.extend_from_slice(&(cs_bytes as u16).to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    for i in 0..pad_cipher_suites {
        body.extend_from_slice(&[0xc0, (i & 0xff) as u8]);
    }
    body.push(1);
    body.push(0);

    if let Some(host) = sni {
        let sni_bytes = host.as_bytes();
        let sni_entry_len = 1 + 2 + sni_bytes.len();
        let sni_ext_len = 2 + sni_entry_len;
        let exts_total = 4 + sni_ext_len;
        body.extend_from_slice(&(exts_total as u16).to_be_bytes());
        body.extend_from_slice(&0x0000u16.to_be_bytes());
        body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        body.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        body.push(0x00);
        body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(sni_bytes);
    } else {
        body.extend_from_slice(&0u16.to_be_bytes());
    }

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn wrap_tls_record(hs_chunk: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + hs_chunk.len());
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs_chunk.len() as u16).to_be_bytes());
    rec.extend_from_slice(hs_chunk);
    rec
}

fn encode_quic_varint(v: usize, out: &mut Vec<u8>) {
    if v < 64 {
        out.push(v as u8);
    } else {
        assert!(v < 16384);
        let enc = (v as u16) | 0x4000;
        out.extend_from_slice(&enc.to_be_bytes());
    }
}

fn build_quic_v1_initial_with_crypto(dcid: &[u8], pn: u16, offset: usize, chunk: &[u8]) -> Vec<u8> {
    const SALT_V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let mut plaintext = Vec::new();
    plaintext.push(0x06); // CRYPTO
    encode_quic_varint(offset, &mut plaintext);
    encode_quic_varint(chunk.len(), &mut plaintext);
    plaintext.extend_from_slice(chunk);
    while plaintext.len() < 32 {
        plaintext.push(0x00);
    }

    let pn_bytes = pn.to_be_bytes();
    let pkt_len = pn_bytes.len() + plaintext.len() + 16;

    let mut hdr = Vec::new();
    hdr.push(0xc0 | 0x01); // Long Header Initial, 2-byte PN
    hdr.extend_from_slice(&0x0000_0001u32.to_be_bytes());
    hdr.push(dcid.len() as u8);
    hdr.extend_from_slice(dcid);
    hdr.push(0x00);
    hdr.push(0x00);
    let plen_vi = (pkt_len as u16) | 0x4000;
    hdr.extend_from_slice(&plen_vi.to_be_bytes());
    let pn_offset = hdr.len();
    hdr.extend_from_slice(&pn_bytes);

    let init_secret = hkdf::Salt::new(hkdf::HKDF_SHA256, &SALT_V1).extract(dcid);
    let mut client_in = [0u8; 32];
    hkdf_expand(&init_secret, b"client in", &mut client_in);
    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_in);
    let mut key_bytes = [0u8; 16];
    let mut iv_bytes = [0u8; 12];
    let mut hp_bytes = [0u8; 16];
    hkdf_expand(&client_prk, b"quic key", &mut key_bytes);
    hkdf_expand(&client_prk, b"quic iv", &mut iv_bytes);
    hkdf_expand(&client_prk, b"quic hp", &mut hp_bytes);

    let pn_be = u32::from(pn).to_be_bytes();
    for i in 0..4 {
        iv_bytes[8 + i] ^= pn_be[i];
    }
    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key_bytes).expect("key"));
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(iv_bytes),
        Aad::from(hdr.as_slice()),
        &mut plaintext,
    )
    .expect("seal");

    let mut pkt = hdr;
    pkt.extend_from_slice(&plaintext);

    let sample = &pkt[pn_offset + 4..pn_offset + 20];
    let hp_key = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp_bytes).expect("hp");
    let mask = hp_key.new_mask(sample).expect("mask");
    pkt[0] ^= mask[0] & 0x0f;
    pkt[pn_offset] ^= mask[1];
    pkt[pn_offset + 1] ^= mask[2];
    pkt
}

fn sni_deny_catalog_and_policy(
    denied_host: &str,
    allowed_host: &str,
) -> (DpiCatalog, crate::policy::PolicyState) {
    let mut cat = DpiCatalog::with_defaults(true);
    cat.add_custom_rule(
        DpiCustomRule {
            app_id: 60201,
            category_id: 0,
            name: "blocked-sni".to_string(),
            base_proto: None,
            ip_proto: 0,
            dst_port_low: 0,
            dst_port_high: 0,
            host_patterns: Vec::new(),
            sni_patterns: vec![HostPattern::parse(denied_host).expect("pat")],
            payload_prefix: Vec::new(),
        },
        "blocked",
    );
    cat.add_custom_rule(
        DpiCustomRule {
            app_id: 60202,
            category_id: 0,
            name: "allowed-sni".to_string(),
            base_proto: None,
            ip_proto: 0,
            dst_port_low: 0,
            dst_port_high: 0,
            host_patterns: Vec::new(),
            sni_patterns: vec![HostPattern::parse(allowed_host).expect("pat")],
            payload_prefix: Vec::new(),
        },
        "allowed",
    );

    let mut zone_map = FxHashMap::default();
    zone_map.insert("trust".to_string(), 1);
    zone_map.insert("untrust".to_string(), 2);
    let rules = vec![
        PolicyRuleSnapshot {
            name: "deny-bad-sni".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            action: "deny".to_string(),
            dynamic_applications: vec!["blocked-sni".to_string()],
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "allow-good-sni".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            action: "permit".to_string(),
            dynamic_applications: vec!["allowed-sni".to_string()],
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "permit-fallback".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            action: "permit".to_string(),
            ..Default::default()
        },
    ];
    let counters = crate::policy::PolicyCounterStore::default();
    let policy =
        parse_policy_state_with_counters("deny", &rules, &zone_map, &[], &counters).expect("pol");
    (cat, policy)
}

#[test]
fn split_tls_client_hello_before_and_within_sni_enforces_hostname_policy_19976() {
    let (cat, policy) = sni_deny_catalog_and_policy("blocked.example.com", "allowed.example.com");
    let hs = build_client_hello_handshake(Some("blocked.example.com"), 20);
    let full_rec = wrap_tls_record(&hs);
    let sni_pos = full_rec
        .windows(b"blocked.example.com".len())
        .position(|w| w == b"blocked.example.com")
        .expect("sni offset");

    let mut worker = DpiWorkerState::with_capacity(64);
    let ctx = LateBindingPolicyContext {
        from_zone_id: 1,
        to_zone_id: 2,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)),
        protocol: PROTO_TCP,
        src_port: 50000,
        dst_port: 443,
        packet_icmp: None,
        packet_len: 100,
        now_ns: 1_000_000,
        initial_policy_counter_idx: 2,
    };

    // Case 1: Split strictly BEFORE SNI extension (also verify 0 heap allocs on fast path).
    let cut_before = sni_pos - 6;
    let ((out1, out2), allocs) = crate::test_alloc::count_allocs(|| {
        let o1 = worker.inspect_packet(
            &cat,
            19976_01,
            PROTO_TCP,
            50000,
            443,
            &full_rec[..cut_before],
            true,
        );
        let o2 = worker.inspect_packet(
            &cat,
            19976_01,
            PROTO_TCP,
            50000,
            443,
            &full_rec[cut_before..],
            true,
        );
        (o1, o2)
    });
    assert_eq!(allocs, 0, "split TLS reassembly must perform 0 heap allocs");
    assert!(
        matches!(out1, DpiPacketOutcome::StillPending { packets_inspected: 1, .. }),
        "packet 1 truncated before SNI must stay pending, got {out1:?}"
    );
    let verdict = match out2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => verdict,
        other => panic!("expected FinalizedNow on segment 2, got {other:?}"),
    };
    assert_eq!(verdict.proto, L7Proto::Tls);
    assert_eq!(verdict.host.as_str(), "blocked.example.com");
    assert_eq!(verdict.app_id, 60201);
    assert_eq!(
        evaluate_late_binding_policy(&policy, &cat, &ctx, &verdict).action,
        LateBindingAction::Deny
    );

    // Case 2: Split directly WITHIN the SNI hostname bytes.
    let cut_within = sni_pos + 7;
    let out_w1 = worker.inspect_packet(
        &cat,
        19976_02,
        PROTO_TCP,
        50001,
        443,
        &full_rec[..cut_within],
        true,
    );
    assert!(matches!(out_w1, DpiPacketOutcome::StillPending { .. }));
    let out_w2 = worker.inspect_packet(
        &cat,
        19976_02,
        PROTO_TCP,
        50001,
        443,
        &full_rec[cut_within..],
        true,
    );
    match out_w2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(verdict.host.as_str(), "blocked.example.com");
            assert_eq!(verdict.app_id, 60201);
        }
        other => panic!("expected FinalizedNow after within-SNI split, got {other:?}"),
    }

    // Case 3: Split at 3-byte TLS record header prefix (`[0x16, 0x03, 0x01]`) + allow-list match.
    let allow_rec = wrap_tls_record(&build_client_hello_handshake(
        Some("allowed.example.com"),
        10,
    ));
    let out_p1 = worker.inspect_packet(&cat, 19976_03, PROTO_TCP, 50002, 443, &allow_rec[..3], true);
    assert!(matches!(out_p1, DpiPacketOutcome::StillPending { .. }));
    let out_p2 = worker.inspect_packet(&cat, 19976_03, PROTO_TCP, 50002, 443, &allow_rec[3..], true);
    match out_p2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(verdict.host.as_str(), "allowed.example.com");
            assert_eq!(verdict.app_id, 60202);
        }
        other => panic!("expected FinalizedNow for 3-byte prefix split, got {other:?}"),
    }

    // Case 4: Multi-record TLS ClientHello (two separate 0x16 records).
    let rec_part1 = wrap_tls_record(&hs[..40]);
    let rec_part2 = wrap_tls_record(&hs[40..]);
    let out_m1 = worker.inspect_packet(&cat, 19976_04, PROTO_TCP, 50003, 443, &rec_part1, true);
    assert!(matches!(out_m1, DpiPacketOutcome::StillPending { .. }));
    let out_m2 = worker.inspect_packet(&cat, 19976_04, PROTO_TCP, 50003, 443, &rec_part2, true);
    match out_m2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(verdict.host.as_str(), "blocked.example.com");
            assert_eq!(verdict.app_id, 60201);
        }
        other => panic!("expected FinalizedNow for multi-record ClientHello, got {other:?}"),
    }

    // Case 5: Complete ClientHello genuinely WITHOUT SNI still finalizes on packet 1 as TLS.
    let no_sni_rec = wrap_tls_record(&build_client_hello_handshake(None, 2));
    let out_nosni = worker.inspect_packet(&cat, 19976_05, PROTO_TCP, 50004, 443, &no_sni_rec, true);
    match out_nosni {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(verdict.proto, L7Proto::Tls);
            assert!(verdict.host.is_empty());
            assert_eq!(verdict.app_id, cat.app_id_for_proto(L7Proto::Tls));
        }
        other => panic!("complete SNI-less ClientHello must finalize on packet 1, got {other:?}"),
    }

    // Case 6: 2-byte TLS record fragmentation SNI bypass (#19976):
    // Both (a) 2-byte record chunks packed into >= 9-byte TCP segments AND
    // (b) a single 2-byte TLS record (7 bytes) as packet 1 followed by packed 2-byte records.
    let mut tiny_records = Vec::new();
    for chunk in hs.chunks(2) {
        tiny_records.extend_from_slice(&wrap_tls_record(chunk));
    }
    // (a) Packed >= 9-byte segments starting with rec_len == 2.
    let half = (tiny_records.len() / 2).max(14);
    let out_frag_a1 = worker.inspect_packet(
        &cat,
        19976_06,
        PROTO_TCP,
        50005,
        443,
        &tiny_records[..half],
        true,
    );
    assert!(
        matches!(out_frag_a1, DpiPacketOutcome::StillPending { .. }),
        "first half of 2-byte TLS records must stay pending, got {out_frag_a1:?}"
    );
    let out_frag_a2 = worker.inspect_packet(
        &cat,
        19976_06,
        PROTO_TCP,
        50005,
        443,
        &tiny_records[half..],
        true,
    );
    match out_frag_a2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(verdict.proto, L7Proto::Tls);
            assert_eq!(verdict.host.as_str(), "blocked.example.com");
            assert_eq!(verdict.app_id, 60201);
        }
        other => panic!("2-byte TLS record fragmentation (packed) must extract SNI, got {other:?}"),
    }

    // (b) Single 2-byte TLS record (7 bytes) on packet 1, rest on packet 2.
    let out_frag_b1 = worker.inspect_packet(
        &cat,
        19976_07,
        PROTO_TCP,
        50006,
        443,
        &tiny_records[..7],
        true,
    );
    assert!(
        matches!(out_frag_b1, DpiPacketOutcome::StillPending { .. }),
        "single 2-byte TLS record must stay pending, got {out_frag_b1:?}"
    );
    let out_frag_b2 = worker.inspect_packet(
        &cat,
        19976_07,
        PROTO_TCP,
        50006,
        443,
        &tiny_records[7..],
        true,
    );
    match out_frag_b2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(verdict.proto, L7Proto::Tls);
            assert_eq!(verdict.host.as_str(), "blocked.example.com");
            assert_eq!(verdict.app_id, 60201);
        }
        other => panic!("2-byte TLS record fragmentation (7B pkt1) must extract SNI, got {other:?}"),
    }
}

#[test]
fn split_and_reordered_quic_initial_crypto_enforces_sni_and_over_budget_unknown_19976() {
    let (mut cat, policy) = sni_deny_catalog_and_policy("blocked.quic.example", "ok.quic.example");
    let hs = build_client_hello_handshake(Some("blocked.quic.example"), 24);
    let split_at = hs.len() / 2;
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let init_pkt1 = build_quic_v1_initial_with_crypto(&dcid, 1, 0, &hs[..split_at]);
    let init_pkt2 = build_quic_v1_initial_with_crypto(&dcid, 2, split_at, &hs[split_at..]);

    let mut worker = DpiWorkerState::with_capacity(64);
    let ctx = LateBindingPolicyContext {
        from_zone_id: 1,
        to_zone_id: 2,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44)),
        protocol: PROTO_UDP,
        src_port: 55000,
        dst_port: 443,
        packet_icmp: None,
        packet_len: 1200,
        now_ns: 1_000_000,
        initial_policy_counter_idx: 2,
    };

    // In-order two-Initial QUIC handshake.
    let o1 = worker.inspect_packet(&cat, 19976_10, PROTO_UDP, 55000, 443, &init_pkt1, true);
    assert!(
        matches!(o1, DpiPacketOutcome::StillPending { packets_inspected: 1, .. }),
        "incomplete QUIC Initial #1 must stay pending, got {o1:?}"
    );
    let o2 = worker.inspect_packet(&cat, 19976_10, PROTO_UDP, 55000, 443, &init_pkt2, true);
    let v_in_order = match o2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => verdict,
        other => panic!("expected FinalizedNow on QUIC Initial #2, got {other:?}"),
    };
    assert_eq!(v_in_order.proto, L7Proto::Quic);
    assert_eq!(v_in_order.host.as_str(), "blocked.quic.example");
    assert_eq!(v_in_order.app_id, 60201);
    assert_eq!(
        evaluate_late_binding_policy(&policy, &cat, &ctx, &v_in_order).action,
        LateBindingAction::Deny
    );

    // Reordered QUIC Initial CRYPTO: offset > 0 arrives FIRST, offset == 0 arrives SECOND.
    let r1 = worker.inspect_packet(&cat, 19976_11, PROTO_UDP, 55001, 443, &init_pkt2, true);
    assert!(
        matches!(r1, DpiPacketOutcome::StillPending { packets_inspected: 1, .. }),
        "reordered QUIC Initial (offset>0) must stay pending, got {r1:?}"
    );
    let r2 = worker.inspect_packet(&cat, 19976_11, PROTO_UDP, 55001, 443, &init_pkt1, true);
    let v_reordered = match r2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => verdict,
        other => panic!("expected FinalizedNow after reordered QUIC Initial #1, got {other:?}"),
    };
    assert_eq!(v_reordered.proto, L7Proto::Quic);
    assert_eq!(v_reordered.host.as_str(), "blocked.quic.example");
    assert_eq!(v_reordered.app_id, 60201);

    // Reordered QUIC 0-RTT Long Header arriving BEFORE Initial must NOT finalize
    // generic QUIC with empty SNI; it stays pending so the subsequent Initial
    // supplies the SNI and enforces the deny policy (#19976).
    let mut zero_rtt = vec![
        0xd0, // Long header (0x80) | fixed (0x40) | 0-RTT type (0x10)
        0x00, 0x00, 0x00, 0x01, // QUIC v1
        dcid.len() as u8,
    ];
    zero_rtt.extend_from_slice(&dcid);
    zero_rtt.push(0x00); // SCID len
    zero_rtt.extend_from_slice(&[0x40, 0x10]); // length varint
    zero_rtt.extend_from_slice(&[0xaa; 16]); // opaque encrypted 0-RTT payload
    let z1 = worker.inspect_packet(&cat, 19976_13, PROTO_UDP, 55003, 443, &zero_rtt, true);
    assert!(
        matches!(z1, DpiPacketOutcome::StillPending { packets_inspected: 1, .. }),
        "QUIC 0-RTT arriving before Initial must stay pending, got {z1:?}"
    );
    let full_init = build_quic_v1_initial_with_crypto(&dcid, 1, 0, &hs);
    let z2 = worker.inspect_packet(&cat, 19976_13, PROTO_UDP, 55003, 443, &full_init, true);
    let v_zero_rtt = match z2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => verdict,
        other => panic!("expected FinalizedNow after Initial following 0-RTT, got {other:?}"),
    };
    assert_eq!(v_zero_rtt.proto, L7Proto::Quic);
    assert_eq!(v_zero_rtt.host.as_str(), "blocked.quic.example");
    assert_eq!(v_zero_rtt.app_id, 60201);
    assert_eq!(
        evaluate_late_binding_policy(&policy, &cat, &ctx, &v_zero_rtt).action,
        LateBindingAction::Deny
    );

    // Over-budget incomplete TLS handshake finalizes Unknown (app_id == 0), NOT generic TLS.
    cat.max_packets = 2;
    let rec = wrap_tls_record(&hs);
    let b1 = worker.inspect_packet(&cat, 19976_12, PROTO_TCP, 55002, 443, &rec[..20], true);
    assert!(matches!(b1, DpiPacketOutcome::StillPending { .. }));
    let b2 = worker.inspect_packet(&cat, 19976_12, PROTO_TCP, 55002, 443, &rec[20..40], true);
    match b2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(
                verdict.app_id, 0,
                "over-budget incomplete handshake must finalize Unknown (app_id=0), not generic TLS"
            );
            assert_eq!(verdict.proto, L7Proto::Unknown);
        }
        other => panic!("expected FinalizedNow(Unknown) on budget exhaustion, got {other:?}"),
    }
}
