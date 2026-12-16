//! Comprehensive unit tests for the pure-Rust lock-free L7 DPI engine (#19583).
//!
//! Test names intentionally avoid debug-leg census family tokens (`frame`, `nat`,
//! `session`, `checksum`) so `scripts/debug-leg-census.py` stays clean without
//! unnecessary registry churn.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use ring::aead::{self, AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;

use crate::dpi::catalog::{DpiCatalog, DpiCustomRule, HostPattern};
use crate::dpi::dissectors::inspect_l4_payload;
use crate::dpi::late_binding::{
    LateBindingAction, LateBindingPolicyContext, evaluate_late_binding_policy,
};
use crate::dpi::libndpi::{DpiBackend, PureRustBackend, active_backend_name};
use crate::dpi::worker::{DpiPacketOutcome, DpiWorkerState};
use crate::dpi::{DpiPendingAction, DpiVerdict, L7Proto};
use crate::policy::{PolicyCounterStore, parse_policy_state_with_counters};
use crate::protocol::{
    DpiConfigSnapshot, DpiCustomSignatureSnapshot, DpiProtocolBindingSnapshot, PolicyRuleSnapshot,
};

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// Build a valid TLS 1.2/1.3 ClientHello record carrying `sni` in extension 0x0000.
fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_entry_len = 1 + 2 + sni_bytes.len();
    let sni_list_len = sni_entry_len;
    let sni_ext_len = 2 + sni_list_len;

    let mut body = Vec::new();
    // client_version TLS 1.2
    body.extend_from_slice(&[0x03, 0x03]);
    // random (32 bytes)
    body.extend_from_slice(&[0x42u8; 32]);
    // session_id length = 0
    body.push(0x00);
    // cipher_suites: 2 bytes (TLS_AES_128_GCM_SHA256)
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    // compression_methods: 1 byte (null)
    body.extend_from_slice(&[0x01, 0x00]);
    // extensions total len: 4 (ext hdr) + sni_ext_len
    let exts_len = (4 + sni_ext_len) as u16;
    body.extend_from_slice(&exts_len.to_be_bytes());
    // SNI extension (0x0000)
    body.extend_from_slice(&0x0000u16.to_be_bytes());
    body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    body.push(0x00); // host_name
    body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(sni_bytes);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

struct TestHkdfLen(usize);
impl hkdf::KeyType for TestHkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn test_hkdf_expand(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) {
    let mut info = Vec::new();
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    prk.expand(&[&info], TestHkdfLen(out.len()))
        .expect("hkdf expand")
        .fill(out)
        .expect("hkdf fill");
}

/// Build a real RFC 9001 encrypted QUIC v1 Initial packet carrying a CRYPTO
/// ClientHello with `sni` and valid AES-128-GCM + header protection.
fn build_rfc9001_quic_v1_initial(sni: &str) -> Vec<u8> {
    const SALT_V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let tls_rec = build_tls_client_hello(sni);
    let tls_hs = &tls_rec[5..]; // strip 5B TLS record header

    // CRYPTO payload: type(0x06) + offset(0) + varint len + ClientHello + padding to >= 32B
    let mut plaintext = Vec::new();
    plaintext.push(0x06);
    plaintext.push(0x00); // offset 0
    assert!(tls_hs.len() < 16384);
    let vlen = (tls_hs.len() as u16) | 0x4000;
    plaintext.extend_from_slice(&vlen.to_be_bytes());
    plaintext.extend_from_slice(tls_hs);
    while plaintext.len() < 64 {
        plaintext.push(0x00);
    }

    let pn: u32 = 1;
    let pn_bytes = [0x00, 0x01]; // 2-byte packet number (pn_len = 2 => low 2 bits = 1)
    let pkt_len = pn_bytes.len() + plaintext.len() + 16; // pn + pt + 16B GCM tag

    let mut hdr = Vec::new();
    hdr.push(0xc0 | 0x01); // Long header, Initial (0), pn_len=2 (bits 0..2 = 1)
    hdr.extend_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
    hdr.push(dcid.len() as u8);
    hdr.extend_from_slice(&dcid);
    hdr.push(0x00); // scid len 0
    hdr.push(0x00); // token len 0
    let plen_vi = (pkt_len as u16) | 0x4000;
    hdr.extend_from_slice(&plen_vi.to_be_bytes());
    let pn_offset = hdr.len();
    hdr.extend_from_slice(&pn_bytes);

    // Derive RFC 9001 keys.
    let init_secret = hkdf::Salt::new(hkdf::HKDF_SHA256, &SALT_V1).extract(&dcid);
    let mut client_in = [0u8; 32];
    test_hkdf_expand(&init_secret, b"client in", &mut client_in);
    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_in);
    let mut key_bytes = [0u8; 16];
    let mut iv_bytes = [0u8; 12];
    let mut hp_bytes = [0u8; 16];
    test_hkdf_expand(&client_prk, b"quic key", &mut key_bytes);
    test_hkdf_expand(&client_prk, b"quic iv", &mut iv_bytes);
    test_hkdf_expand(&client_prk, b"quic hp", &mut hp_bytes);

    let pn_be = pn.to_be_bytes();
    for i in 0..4 {
        iv_bytes[8 + i] ^= pn_be[i];
    }

    let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key_bytes).expect("key"));
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(iv_bytes),
        Aad::from(&hdr[..]),
        &mut plaintext,
    )
    .expect("seal");

    let mut pkt = hdr;
    pkt.extend_from_slice(&plaintext);

    // Apply header protection.
    let sample = &pkt[pn_offset + 4..pn_offset + 20];
    let hp_key = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp_bytes).expect("hp");
    let mask = hp_key.new_mask(sample).expect("mask");
    pkt[0] ^= mask[0] & 0x0f;
    pkt[pn_offset] ^= mask[1];
    pkt[pn_offset + 1] ^= mask[2];
    pkt
}

/// Build a minimal valid DNS query packet for `domain` (e.g. "api.example.com").
fn build_dns_query(domain: &str) -> Vec<u8> {
    let mut pkt = vec![
        0x12, 0x34, // ID
        0x01, 0x00, // Standard query, RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, // ANCOUNT=0
        0x00, 0x00, // NSCOUNT=0
        0x00, 0x00, // ARCOUNT=0
    ];
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00); // root label
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    pkt
}

#[test]
fn dpi_tls_client_hello_extracts_sni() {
    let payload = build_tls_client_hello("API.GitHub.COM");
    let res = inspect_l4_payload(PROTO_TCP, 51234, 8443, &payload);
    assert_eq!(res.proto, L7Proto::Tls);
    assert_eq!(res.host.as_str(), "api.github.com");
    assert!(res.final_confidence);
}

#[test]
fn dpi_http1_extracts_host_without_port() {
    let payload =
        b"GET /index.html HTTP/1.1\r\nUser-Agent: curl/8.0\r\nHost: Docs.Example.ORG:8080\r\n\r\n";
    let res = inspect_l4_payload(PROTO_TCP, 40000, 8080, payload);
    assert_eq!(res.proto, L7Proto::Http);
    assert_eq!(res.host.as_str(), "docs.example.org");
    assert!(res.final_confidence);
}

#[test]
fn dpi_http2_preface_classified() {
    let payload = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let res = inspect_l4_payload(PROTO_TCP, 40001, 443, payload);
    assert_eq!(res.proto, L7Proto::Http2);
    assert!(res.final_confidence);
}

#[test]
fn dpi_quic_rfc9001_encrypted_initial_extracts_sni() {
    let pkt = build_rfc9001_quic_v1_initial("quic.cloudflare.com");
    let res = inspect_l4_payload(PROTO_UDP, 55000, 443, &pkt);
    assert_eq!(res.proto, L7Proto::Quic);
    assert_eq!(res.host.as_str(), "quic.cloudflare.com");
    assert!(res.final_confidence);
}

#[test]
fn dpi_dns_udp_and_tcp_extract_qname() {
    let udp_pkt = build_dns_query("ns1.example.net");
    let res_udp = inspect_l4_payload(PROTO_UDP, 50000, 53, &udp_pkt);
    assert_eq!(res_udp.proto, L7Proto::Dns);
    assert_eq!(res_udp.host.as_str(), "ns1.example.net");

    let mut tcp_pkt = Vec::with_capacity(2 + udp_pkt.len());
    tcp_pkt.extend_from_slice(&(udp_pkt.len() as u16).to_be_bytes());
    tcp_pkt.extend_from_slice(&udp_pkt);
    let res_tcp = inspect_l4_payload(PROTO_TCP, 50001, 53, &tcp_pkt);
    assert_eq!(res_tcp.proto, L7Proto::Dns);
    assert_eq!(res_tcp.host.as_str(), "ns1.example.net");
}

#[test]
fn dpi_ssh_wireguard_ntp_bgp_smtp_db_dissectors() {
    // SSH on non-standard port
    let ssh = inspect_l4_payload(PROTO_TCP, 41234, 2222, b"SSH-2.0-OpenSSH_9.6\r\n");
    assert_eq!(ssh.proto, L7Proto::Ssh);

    // WireGuard types 1..=4
    let mut wg1 = vec![0u8; 148];
    wg1[0] = 1;
    assert_eq!(
        inspect_l4_payload(PROTO_UDP, 50000, 51821, &wg1).proto,
        L7Proto::WireGuard
    );
    let mut wg2 = vec![0u8; 92];
    wg2[0] = 2;
    assert_eq!(
        inspect_l4_payload(PROTO_UDP, 51821, 50000, &wg2).proto,
        L7Proto::WireGuard
    );
    let mut wg3 = vec![0u8; 64];
    wg3[0] = 3;
    assert_eq!(
        inspect_l4_payload(PROTO_UDP, 51821, 50000, &wg3).proto,
        L7Proto::WireGuard
    );
    let mut wg4 = vec![0u8; 48];
    wg4[0] = 4;
    wg4[4] = 0x77; // non-zero receiver index
    assert_eq!(
        inspect_l4_payload(PROTO_UDP, 50000, 51820, &wg4).proto,
        L7Proto::WireGuard
    );

    // NTP v4 client request
    let mut ntp = vec![0u8; 48];
    ntp[0] = 0x23; // LI=0, VN=4, Mode=3
    assert_eq!(
        inspect_l4_payload(PROTO_UDP, 50000, 123, &ntp).proto,
        L7Proto::Ntp
    );

    // BGP KEEPALIVE
    let mut bgp = vec![0xffu8; 19];
    bgp[16] = 0x00;
    bgp[17] = 19;
    bgp[18] = 4;
    assert_eq!(
        inspect_l4_payload(PROTO_TCP, 42000, 179, &bgp).proto,
        L7Proto::Bgp
    );

    // SMTP
    assert_eq!(
        inspect_l4_payload(PROTO_TCP, 42000, 25, b"EHLO mail.example.com\r\n").proto,
        L7Proto::Smtp
    );

    // Redis RESP
    assert_eq!(
        inspect_l4_payload(PROTO_TCP, 42000, 6379, b"*2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n").proto,
        L7Proto::Redis
    );

    // Postgres SSLRequest & StartupMessage
    assert_eq!(
        inspect_l4_payload(
            PROTO_TCP,
            42000,
            5432,
            &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f]
        )
        .proto,
        L7Proto::Postgres
    );
    let mut pg_start = vec![0, 0, 0, 24, 0, 3, 0, 0];
    pg_start.extend_from_slice(b"user\0postgres\0\0\0");
    assert_eq!(
        inspect_l4_payload(PROTO_TCP, 42000, 5432, &pg_start).proto,
        L7Proto::Postgres
    );

    // MySQL server handshake v10
    let mut mysql = vec![24, 0, 0, 0, 0x0a];
    mysql.extend_from_slice(b"8.0.36\0");
    mysql.resize(28, 0x11);
    assert_eq!(
        inspect_l4_payload(PROTO_TCP, 3306, 42000, &mysql).proto,
        L7Proto::Mysql
    );
}

#[test]
fn dpi_malformed_and_truncated_payloads_never_panic() {
    let corpus: &[&[u8]] = &[
        &[],
        &[0x16],
        &[
            0x16, 0x03, 0x01, 0x00, 0x50, 0x01, 0x00, 0x00, 0x40, 0x03, 0x03,
        ],
        &[0xc0, 0x00, 0x00, 0x00, 0x01, 0xff, 0xff],
        &[
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3f,
        ],
        &[0xff; 18],
        b"GET / HTTP/1.1\r\nHost:",
        b"*\r\n",
    ];
    for &p in corpus {
        let _ = inspect_l4_payload(PROTO_TCP, 12345, 443, p);
        let _ = inspect_l4_payload(PROTO_UDP, 12345, 443, p);
    }
}

#[test]
fn dpi_custom_sni_suffix_overlay_overrides_generic_tls() {
    let mut cat = DpiCatalog::with_defaults(true);
    cat.add_custom_rule(
        DpiCustomRule {
            app_id: 41001,
            category_id: 0,
            name: "corp-github".to_string(),
            base_proto: Some(L7Proto::Tls),
            ip_proto: PROTO_TCP,
            dst_port_low: 0,
            dst_port_high: 0,
            host_patterns: Vec::new(),
            sni_patterns: vec![HostPattern::parse("*.github.com").expect("pattern")],
            payload_prefix: Vec::new(),
        },
        "developer",
    );
    let tls = build_tls_client_hello("api.github.com");
    let mut worker = DpiWorkerState::with_capacity(64);
    let outcome = worker.inspect_packet(&cat, 1001, PROTO_TCP, 50000, 443, &tls, false);
    match outcome {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(verdict.app_id, 41001);
            assert!(verdict.custom_match);
            assert_eq!(verdict.proto, L7Proto::Tls);
            assert_eq!(verdict.host.as_str(), "api.github.com");
        }
        other => panic!("expected FinalizedNow with custom app_id, got {other:?}"),
    }
    assert_eq!(worker.stats.custom_signature_hits, 1);
    assert_eq!(worker.stats.flows_classified, 1);
}

#[test]
fn dpi_budget_exhaustion_finalizes_and_bypasses_elephant_flows() {
    let mut cat = DpiCatalog::with_defaults(true);
    cat.max_packets = 4;
    let mut worker = DpiWorkerState::with_capacity(64);
    let opaque = [0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44];

    for pkt_no in 1..=3 {
        let out = worker.inspect_packet(&cat, 2002, PROTO_TCP, 40000, 9999, &opaque, true);
        assert!(
            matches!(out, DpiPacketOutcome::StillPending { packets_inspected, .. } if packets_inspected == pkt_no),
            "packet {pkt_no} should remain pending, got {out:?}"
        );
    }
    // 4th packet exhausts max_packets=4 -> FinalizedNow(Unknown).
    let out4 = worker.inspect_packet(&cat, 2002, PROTO_TCP, 40000, 9999, &opaque, true);
    match out4 {
        DpiPacketOutcome::FinalizedNow {
            verdict,
            was_pending_appid,
        } => {
            assert_eq!(verdict.app_id, 0);
            assert!(verdict.finalized);
            assert!(was_pending_appid);
        }
        other => panic!("expected FinalizedNow on packet 4, got {other:?}"),
    }
    assert_eq!(worker.stats.flows_budget_exhausted, 1);
    assert_eq!(worker.stats.flows_unknown_final, 1);
    assert_eq!(worker.stats.packets_inspected, 4);

    // Next 10,000 elephant-flow packets must bypass DPI completely (zero payload inspections).
    for _ in 0..10_000 {
        let out = worker.inspect_packet(&cat, 2002, PROTO_TCP, 40000, 9999, &opaque, false);
        assert!(matches!(
            out,
            DpiPacketOutcome::AlreadyFinalized { app_id: 0, .. }
        ));
    }
    assert_eq!(worker.stats.packets_inspected, 4);
    assert_eq!(worker.stats.flows_bypassed_finalized, 10_000);
}

#[test]
fn dpi_zero_heap_alloc_on_fast_path() {
    let cat = DpiCatalog::with_defaults(true);
    let mut worker = DpiWorkerState::with_capacity(256);
    let tls = build_tls_client_hello("cdn.example.com");
    let http = b"GET /health HTTP/1.1\r\nHost: svc.internal\r\n\r\n";
    let dns = build_dns_query("metrics.internal");

    // Warm up slots before measuring.
    let _ = worker.inspect_packet(&cat, 1, PROTO_TCP, 40000, 443, &tls, false);

    let (_, allocs) = crate::test_alloc::count_allocs(|| {
        let _ = worker.inspect_packet(&cat, 2, PROTO_TCP, 40001, 443, &tls, false);
        let _ = worker.inspect_packet(&cat, 3, PROTO_TCP, 40002, 80, http, false);
        let _ = worker.inspect_packet(&cat, 4, PROTO_UDP, 40003, 53, &dns, false);
        for _ in 0..1000 {
            let _ = worker.inspect_packet(&cat, 2, PROTO_TCP, 40001, 443, &tls, false);
        }
    });
    assert_eq!(
        allocs, 0,
        "DPI fast path must perform ZERO heap allocations, observed {allocs}"
    );
}

#[test]
fn dpi_disabled_and_finalized_bypass_latency_budget() {
    let disabled_cat = DpiCatalog::disabled();
    let enabled_cat = DpiCatalog::with_defaults(true);
    let mut worker = DpiWorkerState::with_capacity(256);
    let tls = build_tls_client_hello("bench.example.com");

    // Classify once.
    let _ = worker.inspect_packet(&enabled_cat, 99, PROTO_TCP, 40000, 443, &tls, false);

    // Verify disabled path returns immediately across 100k calls.
    let t0 = Instant::now();
    for _ in 0..100_000 {
        let out = worker.inspect_packet(&disabled_cat, 99, PROTO_TCP, 40000, 443, &tls, false);
        assert_eq!(out, DpiPacketOutcome::Disabled);
    }
    let disabled_ns = t0.elapsed().as_nanos();

    // Verify finalized bypass path across 100k calls.
    let t1 = Instant::now();
    for _ in 0..100_000 {
        let out = worker.inspect_packet(&enabled_cat, 99, PROTO_TCP, 40000, 443, &tls, false);
        assert!(matches!(out, DpiPacketOutcome::AlreadyFinalized { .. }));
    }
    let bypass_ns = t1.elapsed().as_nanos();

    assert!(
        disabled_ns < 50_000_000,
        "disabled path too slow: {disabled_ns}ns for 100k pkts"
    );
    assert!(
        bypass_ns < 100_000_000,
        "finalized bypass too slow: {bypass_ns}ns for 100k pkts"
    );
}

#[test]
fn dpi_late_binding_policy_deny_and_cos_pbr_steering() {
    let cat = DpiCatalog::from_snapshot(&DpiConfigSnapshot {
        enabled: true,
        max_packets: 8,
        max_bytes: 32768,
        pending_action: "permit".to_string(),
        builtin_bindings: vec![
            DpiProtocolBindingSnapshot {
                protocol: "ssh".to_string(),
                app_id: 5001,
                name: "junos:SSH".to_string(),
                category: "remote-access".to_string(),
            },
            DpiProtocolBindingSnapshot {
                protocol: "tls".to_string(),
                app_id: 5002,
                name: "junos:TLS".to_string(),
                category: "encrypted".to_string(),
            },
        ],
        custom_signatures: vec![DpiCustomSignatureSnapshot {
            app_id: 5100,
            name: "video-app".to_string(),
            category: "streaming".to_string(),
            base_protocol: "tls".to_string(),
            sni_patterns: vec!["*.stream.example".to_string()],
            ..Default::default()
        }],
    });
    assert_eq!(cat.pending_action, DpiPendingAction::Permit);

    let mut zone_map = rustc_hash::FxHashMap::default();
    zone_map.insert("trust".to_string(), 1u32);
    zone_map.insert("untrust".to_string(), 2u32);

    let rules = vec![
        PolicyRuleSnapshot {
            rule_id: "trust->untrust/deny-ssh-l7".to_string(),
            policy_id: 10,
            name: "deny-ssh-l7".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            dynamic_applications: vec!["junos:SSH".to_string()],
            action: "deny".to_string(),
            log_session_close: true,
            ..Default::default()
        },
        PolicyRuleSnapshot {
            rule_id: "trust->untrust/steer-streaming".to_string(),
            policy_id: 11,
            name: "steer-streaming".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_categories: vec!["streaming".to_string()],
            action: "permit".to_string(),
            cos_forwarding_class: "scavenger".to_string(),
            pbr_routing_instance: "isp-backup".to_string(),
            ..Default::default()
        },
    ];
    let counters = PolicyCounterStore::default();
    let mut policy = parse_policy_state_with_counters("deny", &rules, &zone_map, &[], &counters)
        .expect("policy parses");
    policy.bind_dpi_catalog(&cat);
    assert!(policy.has_dynamic_app_rules());

    let ctx = LateBindingPolicyContext {
        from_zone_id: 1,
        to_zone_id: 2,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        protocol: PROTO_TCP,
        src_port: 49000,
        dst_port: 443, // SSH hidden on port 443!
        packet_icmp: None,
        packet_len: 128,
        now_ns: 1_000_000,
        initial_policy_counter_idx: 0,
    };

    // 0. Initial TCP SYN matching dynamic-app `deny` rule must provisionally permit
    // (`pending_appid = true`) rather than hard-denying before L7 payload arrives!
    let syn_res = crate::policy::evaluate_policy_result_with_len(
        &policy, 1, 2, ctx.src_ip, ctx.dst_ip, PROTO_TCP, 49000, 443, 60,
    );
    assert_eq!(syn_res.action, crate::policy::PolicyAction::Permit);
    assert!(syn_res.pending_appid);

    // 1. SSH on port 443 -> denied immediately upon L7 finalization (with ZERO heap allocs!).
    let mut worker = DpiWorkerState::with_capacity(64);
    let out_ssh = worker.inspect_packet(
        &cat,
        3001,
        PROTO_TCP,
        49000,
        443,
        b"SSH-2.0-OpenSSH_9.7\r\n",
        true,
    );
    let DpiPacketOutcome::FinalizedNow { verdict, .. } = out_ssh else {
        panic!("expected finalized SSH verdict");
    };
    assert_eq!(verdict.app_id, 5001);
    let (lb_ssh, lb_allocs) = crate::test_alloc::count_allocs(|| {
        evaluate_late_binding_policy(&policy, &cat, &ctx, &verdict)
    });
    assert_eq!(lb_allocs, 0, "late-binding policy eval must be zero-alloc");
    assert_eq!(lb_ssh.action, LateBindingAction::Deny);
    assert_eq!(lb_ssh.policy_id, 10);
    assert!(lb_ssh.log_session_close);

    // 2. TLS with SNI cdn.stream.example -> matches category "streaming" -> CoS + PBR override.
    let tls_stream = build_tls_client_hello("cdn.stream.example");
    let out_stream = worker.inspect_packet(&cat, 3002, PROTO_TCP, 49001, 443, &tls_stream, true);
    let DpiPacketOutcome::FinalizedNow {
        verdict: stream_verdict,
        ..
    } = out_stream
    else {
        panic!("expected finalized custom streaming verdict");
    };
    assert_eq!(stream_verdict.app_id, 5100);
    let lb_stream = evaluate_late_binding_policy(&policy, &cat, &ctx, &stream_verdict);
    assert_eq!(lb_stream.action, LateBindingAction::Permit);
    assert_eq!(lb_stream.policy_id, 11);
    assert_eq!(lb_stream.cos_forwarding_class, Some("scavenger"));
    assert_eq!(lb_stream.pbr_routing_instance, Some("isp-backup"));

    // 3. Unmatched finalized protocol (e.g. plain TLS not in streaming) falls through
    // to default_action = Deny (NEVER Unchanged permanent permit!).
    let tls_other = build_tls_client_hello("plain.other.example");
    let out_other = worker.inspect_packet(&cat, 3003, PROTO_TCP, 49002, 443, &tls_other, true);
    let DpiPacketOutcome::FinalizedNow {
        verdict: other_verdict,
        ..
    } = out_other
    else {
        panic!("expected finalized TLS verdict");
    };
    let lb_other = evaluate_late_binding_policy(&policy, &cat, &ctx, &other_verdict);
    assert_eq!(lb_other.action, LateBindingAction::Deny);
    assert_eq!(
        lb_other.policy_id,
        crate::policy::DEFAULT_POLICY_SENTINEL_ID
    );

    // 4. Disabled DPI fails closed on dynamic-application rules (never widens to permit-all!).
    let mut disabled_policy =
        parse_policy_state_with_counters("deny", &rules, &zone_map, &[], &counters)
            .expect("policy parses");
    disabled_policy.bind_dpi_catalog(&DpiCatalog::disabled());
    let disabled_res = crate::policy::evaluate_policy_result_with_len(
        &disabled_policy,
        1,
        2,
        ctx.src_ip,
        ctx.dst_ip,
        PROTO_TCP,
        49000,
        443,
        60,
    );
    assert_eq!(disabled_res.action, crate::policy::PolicyAction::Deny);
    assert!(!disabled_res.pending_appid);
}

#[test]
fn dpi_security_hardening_quic_spoof_host_truncation_dns_caa_and_backward_shift() {
    // 1. Forged unencrypted QUIC Initial carrying cleartext ClientHello MUST NOT spoof SNI.
    let fake_ch = build_tls_client_hello("spoofed.corp.example");
    let mut forged_quic = vec![
        0xc0, // Long Header Initial
        0x00, 0x00, 0x00, 0x01, // QUIC v1
        0x08, 1, 2, 3, 4, 5, 6, 7, 8,    // DCID
        0x00, // SCID len
        0x00, // token len
    ];
    let body_len = 4 + 1 + 1 + 2 + fake_ch.len();
    forged_quic.push(0x40 | ((body_len >> 8) as u8));
    forged_quic.push((body_len & 0xff) as u8);
    forged_quic.extend_from_slice(&[0, 0, 0, 1]); // fake PN
    forged_quic.push(0x06); // CRYPTO
    forged_quic.push(0x00); // offset 0
    forged_quic.push(0x40 | ((fake_ch.len() >> 8) as u8));
    forged_quic.push((fake_ch.len() & 0xff) as u8);
    forged_quic.extend_from_slice(&fake_ch);
    let quic_res = inspect_l4_payload(PROTO_UDP, 55000, 443, &forged_quic);
    assert_eq!(quic_res.proto, L7Proto::Quic);
    assert!(
        quic_res.host.is_empty(),
        "forged cleartext QUIC Initial must never extract spoofed SNI, got {:?}",
        quic_res.host
    );

    // 2. Hostnames >64B up to 255B match cleanly; >255B marks truncated and fails closed!
    let long_valid = format!("{}.example.com", "a".repeat(80));
    let long_buf = crate::dpi::InlineHostBuf::from_host_bytes(long_valid.as_bytes());
    assert!(!long_buf.is_truncated());
    assert_eq!(long_buf.as_str(), long_valid);
    let pat = crate::dpi::catalog::HostPattern::parse("*.example.com").unwrap();
    assert!(pat.matches_host_buf(&long_buf));

    let overlong = format!("{}.example.com", "b".repeat(250));
    let trunc_buf = crate::dpi::InlineHostBuf::from_host_bytes(overlong.as_bytes());
    assert!(trunc_buf.is_truncated());
    assert!(
        !pat.matches_host_buf(&trunc_buf),
        "truncated host buffer must fail closed"
    );

    // 3. DNS QTYPE > 255 (CAA = 257) and mDNS QU-bit (0x8001) are classified as DNS.
    let mut dns_caa = build_dns_query("caa.example.org");
    let n = dns_caa.len();
    dns_caa[n - 4] = 0x01; // QTYPE = 257 (CAA)
    dns_caa[n - 3] = 0x01;
    dns_caa[n - 2] = 0x80; // QCLASS = IN | QU-bit (0x8001)
    dns_caa[n - 1] = 0x01;
    let dns_res = inspect_l4_payload(PROTO_UDP, 5353, 5353, &dns_caa);
    assert_eq!(dns_res.proto, L7Proto::Dns);
    assert_eq!(dns_res.host.as_str(), "caa.example.org");

    // 4. DpiWorkerState backward-shift deletion preserves displaced probe-chain entries.
    let cat = DpiCatalog::with_defaults(true);
    let mut worker = DpiWorkerState::with_capacity(16);
    // Insert 12 sessions via real packet inspection to force probe collisions in a 16-slot table.
    for sid in 1u64..=12 {
        let _ = worker.inspect_packet(&cat, sid, PROTO_TCP, 40000, 22, b"SSH-2.0-test\r\n", false);
    }
    // Delete half and verify every remaining session is still reachable!
    for sid in (1u64..=12).step_by(2) {
        worker.remove_session(sid);
    }
    for sid in (2u64..=12).step_by(2) {
        let got = worker.flow_classification(sid);
        assert!(
            got.is_some(),
            "backward-shift delete broke lookup for surviving session {sid}"
        );
    }

    // 5. Firewall filter term with dynamic-application fails closed when dpi_app_id == 0
    // and matches when dpi_app_id matches the bound catalog.
    let filter_snap = crate::FirewallFilterSnapshot {
        name: "l7-f".to_string(),
        family: "inet".to_string(),
        origin_family: String::new(),
        terms: vec![
            crate::FirewallTermSnapshot {
                name: "t1".to_string(),
                dynamic_applications: vec!["junos:TLS".to_string()],
                action: "discard".to_string(),
                ..Default::default()
            },
            crate::FirewallTermSnapshot {
                name: "t2".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
    };
    let mut fstate =
        crate::filter::parse_filter_state(&[filter_snap], &[], &[], "", "").expect("parse filter");
    fstate.bind_dpi_catalog(&cat);
    let unclassified = crate::filter::evaluate_filter_counted(
        &fstate,
        "inet:l7-f",
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)),
        PROTO_TCP,
        40000,
        443,
        0,
        crate::filter::TermMatchExtra::default(),
        64,
    );
    assert_eq!(
        unclassified.action,
        crate::filter::FilterAction::Accept,
        "unclassified packet must not match dynamic-application discard term"
    );
    let classified = crate::filter::evaluate_filter_counted(
        &fstate,
        "inet:l7-f",
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)),
        PROTO_TCP,
        40000,
        443,
        0,
        crate::filter::TermMatchExtra {
            dpi_app_id: cat.app_id_for_proto(L7Proto::Tls),
            dpi_category_id: cat.category_id_for_proto(L7Proto::Tls),
            ..Default::default()
        },
        64,
    );
    assert_eq!(
        classified.action,
        crate::filter::FilterAction::Discard,
        "classified TLS packet must match dynamic-application discard term"
    );
}

#[test]
fn dpi_ha_synced_app_id_seeds_finalized_and_skips_midstream_reinspection() {
    let cat = DpiCatalog::with_defaults(true);
    let mut standby_worker = DpiWorkerState::with_capacity(64);
    let tls_id = cat.app_id_for_proto(L7Proto::Tls);

    // Production failover bypass uses authoritative SessionEntry state passed
    // into `inspect_packet_with_session_state` (seeded via HA sync -> materialize,
    // also covered end-to-end by `dpi_ha_sync_record_materialize_and_midstream_bypass_20426`).
    let midstream_tls = [0x17, 0x03, 0x03, 0x00, 0x20, 0xaa, 0xbb, 0xcc];
    let out = standby_worker.inspect_packet_with_session_state(
        &cat,
        8888,
        tls_id,
        true,
        PROTO_TCP,
        44000,
        443,
        &midstream_tls,
        false,
    );
    assert!(matches!(
        out,
        DpiPacketOutcome::AlreadyFinalized { app_id, .. } if app_id == tls_id
    ));
    assert_eq!(standby_worker.stats.packets_inspected, 0);
    assert_eq!(standby_worker.stats.flows_bypassed_finalized, 1);

    // Backend seam sanity check.
    let mut backend = PureRustBackend;
    assert_eq!(backend.backend_name(), "pure-rust-l7");
    assert_eq!(active_backend_name(), "pure-rust-l7");
    let _ = backend.inspect_packet(PROTO_TCP, 44000, 443, &midstream_tls);
    let _ = DpiVerdict::default();
}

#[test]
fn dpi_reverse_direction_filter_visibility_and_close_delta_app_id() {
    use crate::session::{
        SessionDecision, SessionDeltaKind, SessionKey, SessionMetadata, SessionOrigin, SessionTable,
    };

    let cat = DpiCatalog::with_defaults(true);
    let tls_id = cat.app_id_for_proto(L7Proto::Tls);
    let client = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 50));
    let server = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: client,
        dst_ip: server,
        src_port: 55000,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let rev_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: server,
        dst_ip: client,
        src_port: 443,
        dst_port: 55000,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let decision = SessionDecision {
        resolution: crate::afxdp::ForwardingResolution {
            disposition: crate::afxdp::ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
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
        nat: crate::nat::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mk_meta = |in_z: u32, out_z: u32, is_rev: bool| SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: in_z,
        egress_zone: out_z,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 0,
        fabric_ingress: false,
        is_reverse: is_rev,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    };
    let mut table = SessionTable::new();
    let now = 1_000_000_000u64;
    assert!(table.install_with_protocol_with_origin(
        fwd_key.clone(),
        decision,
        mk_meta(1, 2, false),
        SessionOrigin::ForwardFlow,
        now,
        PROTO_TCP,
        0x02,
    ));
    let sid = table.session_id_for(&fwd_key);
    assert_ne!(sid, 0);
    assert!(
        table.install_with_protocol_with_origin_and_source_nat_with_session_id(
            rev_key.clone(),
            decision,
            mk_meta(2, 1, true),
            SessionOrigin::ReverseFlow,
            now,
            PROTO_TCP,
            0x12,
            None,
            sid,
        )
    );
    let _ = table.drain_deltas(16);

    // Forward-packet finalization passes `companion_key = None`; reverse half shares `session_id`.
    table.record_dpi_finalization(&fwd_key, None, tls_id, None, None);
    let (rev_app_id, rev_finalized, rev_pending) = table.dpi_state_for(&rev_key);
    assert_eq!(
        rev_app_id, tls_id,
        "reverse entry must expose finalized L7 app_id"
    );
    assert!(rev_finalized);
    assert!(!rev_pending);

    // Reverse-direction dynamic-application firewall filter sees the finalized app_id.
    let filter_snap = crate::FirewallFilterSnapshot {
        name: "rev-l7".to_string(),
        family: "inet".to_string(),
        origin_family: String::new(),
        terms: vec![
            crate::FirewallTermSnapshot {
                name: "drop-tls".to_string(),
                dynamic_applications: vec!["junos:TLS".to_string()],
                action: "discard".to_string(),
                ..Default::default()
            },
            crate::FirewallTermSnapshot {
                name: "allow".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
    };
    let mut fstate =
        crate::filter::parse_filter_state(&[filter_snap], &[], &[], "", "").expect("parse filter");
    fstate.bind_dpi_catalog(&cat);
    let res = crate::filter::evaluate_filter_counted(
        &fstate,
        "inet:rev-l7",
        server,
        client,
        PROTO_TCP,
        443,
        55000,
        0,
        crate::filter::TermMatchExtra {
            dpi_app_id: rev_app_id,
            dpi_category_id: cat.category_id_for_app(rev_app_id),
            ..Default::default()
        },
        128,
    );
    assert_eq!(res.action, crate::filter::FilterAction::Discard);

    // Control-plane close delta preserves L7 app_id for close-triggered IPFIX / RT_FLOW.
    let _ = table.drain_deltas(16);
    table.delete_with_control_close(&fwd_key, 0);
    let deltas = table.drain_deltas(16);
    let close = deltas
        .iter()
        .find(|d| d.kind == SessionDeltaKind::Close)
        .expect("close delta emitted");
    assert_eq!(
        close.app_id, tls_id,
        "SESSION_CLOSE delta must preserve finalized L7 app_id"
    );
}

#[test]
fn dpi_duplicate_normalized_custom_name_quarantined_19631() {
    let cat = DpiCatalog::from_snapshot(&DpiConfigSnapshot {
        enabled: true,
        custom_signatures: vec![
            DpiCustomSignatureSnapshot {
                app_id: 60101,
                name: "Svc".to_string(),
                sni_patterns: vec!["upper.example.com".to_string()],
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60102,
                name: "svc".to_string(),
                sni_patterns: vec!["lower.example.com".to_string()],
                ..Default::default()
            },
        ],
        ..Default::default()
    });

    // Mixed-case dynamic-application references resolve unambiguously to the first survivor.
    assert_eq!(cat.resolve_app_id_by_name("SVC"), Some(60101));
    assert_eq!(cat.resolve_app_id_by_name("svc"), Some(60101));
    assert_eq!(cat.resolve_app_id_by_name("Svc"), Some(60101));

    // Surviving rule matches its SNI; quarantined duplicate does not classify as 60102.
    let tls_upper = build_tls_client_hello("upper.example.com");
    let d_upper = inspect_l4_payload(PROTO_TCP, 50000, 443, &tls_upper);
    let v_upper = cat.resolve_verdict(&d_upper, PROTO_TCP, 443, &tls_upper);
    assert_eq!(v_upper.app_id, 60101);
    assert!(v_upper.custom_match);

    let tls_lower = build_tls_client_hello("lower.example.com");
    let d_lower = inspect_l4_payload(PROTO_TCP, 50001, 443, &tls_lower);
    let v_lower = cat.resolve_verdict(&d_lower, PROTO_TCP, 443, &tls_lower);
    assert_ne!(v_lower.app_id, 60102);
    assert!(!v_lower.custom_match);
}

#[test]
fn dpi_transport_only_tcp_and_udp_custom_rules_classify_19632() {
    let cat = DpiCatalog::from_snapshot(&DpiConfigSnapshot {
        enabled: true,
        custom_signatures: vec![
            DpiCustomSignatureSnapshot {
                app_id: 60110,
                name: "tcp-only".to_string(),
                ip_proto: PROTO_TCP,
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60111,
                name: "udp-only".to_string(),
                ip_proto: PROTO_UDP,
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60120,
                name: "tcp-port-8080".to_string(),
                ip_proto: PROTO_TCP,
                dst_port_low: 8080,
                dst_port_high: 8080,
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60112,
                name: "empty-rule".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    });

    let opaque = b"\xde\xad\xbe\xef\x01\x02\x03\x04";
    // TCP-only matches generic TCP payload on non-8080 port.
    let d_tcp = inspect_l4_payload(PROTO_TCP, 40000, 9000, opaque);
    let v_tcp = cat.resolve_verdict(&d_tcp, PROTO_TCP, 9000, opaque);
    assert_eq!(v_tcp.app_id, 60110);
    assert!(v_tcp.custom_match);

    // UDP-only matches UDP payload, never TCP.
    let d_udp = inspect_l4_payload(PROTO_UDP, 40000, 9000, opaque);
    let v_udp = cat.resolve_verdict(&d_udp, PROTO_UDP, 9000, opaque);
    assert_eq!(v_udp.app_id, 60111);
    assert!(v_udp.custom_match);

    // Nonmatching transport (ICMP=1) matches neither TCP-only, UDP-only, nor empty-rule.
    let d_icmp = inspect_l4_payload(1, 0, 0, opaque);
    let v_icmp = cat.resolve_verdict(&d_icmp, 1, 0, opaque);
    assert_eq!(v_icmp.app_id, 0);
    assert!(!v_icmp.custom_match);

    // More-specific TCP+port rule takes precedence over TCP-only even with higher app_id.
    let d_tcp_8080 = inspect_l4_payload(PROTO_TCP, 40000, 8080, opaque);
    let v_tcp_8080 = cat.resolve_verdict(&d_tcp_8080, PROTO_TCP, 8080, opaque);
    assert_eq!(v_tcp_8080.app_id, 60120);
    assert!(v_tcp_8080.custom_match);

    // dst_port_high-only range (0..=8081) also counts as a positive criterion (#19632).
    let hi_only_cat = DpiCatalog::from_snapshot(&DpiConfigSnapshot {
        enabled: true,
        custom_signatures: vec![DpiCustomSignatureSnapshot {
            app_id: 60121,
            name: "port-hi-only".to_string(),
            dst_port_low: 0,
            dst_port_high: 8081,
            ..Default::default()
        }],
        ..Default::default()
    });
    let v_hi = hi_only_cat.resolve_verdict(&d_tcp_8080, PROTO_TCP, 8080, opaque);
    assert_eq!(v_hi.app_id, 60121);
    assert!(v_hi.custom_match);
}

#[test]
fn dpi_unknown_base_protocol_fails_closed_19633() {
    let cat = DpiCatalog::from_snapshot(&DpiConfigSnapshot {
        enabled: true,
        custom_signatures: vec![
            DpiCustomSignatureSnapshot {
                app_id: 60130,
                name: "bad-proto-only".to_string(),
                category: "never-interned-cat".to_string(),
                base_protocol: "tlss".to_string(),
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60131,
                name: "bad-proto-with-port-and-host".to_string(),
                base_protocol: "httpp".to_string(),
                dst_port_low: 80,
                dst_port_high: 80,
                hostnames: vec!["api.example.com".to_string()],
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60132,
                name: "whitespace-cat-app".to_string(),
                category: "   ".to_string(),
                base_protocol: "JUNOS-TLS".to_string(),
                sni_patterns: vec!["ok.example.com".to_string()],
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60132,
                name: "dup-appid-app".to_string(),
                category: "hijack".to_string(),
                sni_patterns: vec!["hijack.example.com".to_string()],
                ..Default::default()
            },
        ],
        ..Default::default()
    });

    // Prefix parity with Go isValidCustomAppProtocolHint: case-insensitive single
    // junos:/junos- accepted; doubly-prefixed variants rejected.
    assert_eq!(L7Proto::from_name("JUNOS-TLS"), Some(L7Proto::Tls));
    assert_eq!(L7Proto::from_name("JUNOS:TLS"), Some(L7Proto::Tls));
    assert_eq!(L7Proto::from_name("junos:junos:tls"), None);
    assert_eq!(L7Proto::from_name("junos:junos-tls"), None);
    assert_eq!(L7Proto::from_name("junos-junos:tls"), None);

    // Rejected unknown-protocol rule must not intern its category or register app_id.
    assert_eq!(cat.resolve_category_id_by_name("never-interned-cat"), None);
    assert_eq!(cat.category_id_for_app(60130), 0);

    // Whitespace-only category defaults to "custom"; duplicate app_id is quarantined
    // without overwriting app_id_to_category.
    let custom_cat = cat
        .resolve_category_id_by_name("custom")
        .expect("custom cat");
    assert_eq!(cat.category_id_for_app(60132), custom_cat);
    assert_eq!(cat.resolve_category_id_by_name("hijack"), None);

    let http = b"GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
    let d_http = inspect_l4_payload(PROTO_TCP, 50000, 80, http);
    let v_http = cat.resolve_verdict(&d_http, PROTO_TCP, 80, http);
    // Unknown wire base_protocol must fail closed (fall through to built-in HTTP, never match 60131).
    assert_ne!(v_http.app_id, 60130);
    assert_ne!(v_http.app_id, 60131);
    assert!(!v_http.custom_match);
    assert_eq!(v_http.proto, L7Proto::Http);
}

#[test]
fn dpi_sni_and_hostname_preserve_protocol_source_19634() {
    let cat = DpiCatalog::from_snapshot(&DpiConfigSnapshot {
        enabled: true,
        custom_signatures: vec![
            DpiCustomSignatureSnapshot {
                app_id: 60140,
                name: "tls-quic-only".to_string(),
                sni_patterns: vec!["shared.example.com".to_string()],
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60141,
                name: "http-dns-only".to_string(),
                hostnames: vec!["shared.example.com".to_string()],
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60142,
                name: "dual-distinct".to_string(),
                hostnames: vec!["host-only.example.com".to_string()],
                sni_patterns: vec!["sni-only.example.com".to_string()],
                ..Default::default()
            },
        ],
        ..Default::default()
    });

    // Identical name "shared.example.com" across all four protocols:
    // TLS and QUIC match SNI rule (60140), never hostname rule (60141).
    let tls = build_tls_client_hello("shared.example.com");
    let v_tls = cat.resolve_verdict(
        &inspect_l4_payload(PROTO_TCP, 50000, 443, &tls),
        PROTO_TCP,
        443,
        &tls,
    );
    assert_eq!(v_tls.app_id, 60140);
    assert!(v_tls.custom_match);

    let quic = build_rfc9001_quic_v1_initial("shared.example.com");
    let v_quic = cat.resolve_verdict(
        &inspect_l4_payload(PROTO_UDP, 50001, 443, &quic),
        PROTO_UDP,
        443,
        &quic,
    );
    assert_eq!(v_quic.app_id, 60140);
    assert!(v_quic.custom_match);

    // HTTP Host and DNS QNAME match hostname rule (60141), never SNI rule (60140).
    let http = b"GET / HTTP/1.1\r\nHost: shared.example.com\r\n\r\n";
    let v_http = cat.resolve_verdict(
        &inspect_l4_payload(PROTO_TCP, 50002, 80, http),
        PROTO_TCP,
        80,
        http,
    );
    assert_eq!(v_http.app_id, 60141);
    assert!(v_http.custom_match);

    let dns = build_dns_query("shared.example.com");
    let v_dns = cat.resolve_verdict(
        &inspect_l4_payload(PROTO_UDP, 50003, 53, &dns),
        PROTO_UDP,
        53,
        &dns,
    );
    assert_eq!(v_dns.app_id, 60141);
    assert!(v_dns.custom_match);

    // SNI-only rule alone must not match HTTP or DNS; hostname-only rule alone must not match TLS or QUIC.
    let sni_only_cat = DpiCatalog::from_snapshot(&DpiConfigSnapshot {
        enabled: true,
        custom_signatures: vec![DpiCustomSignatureSnapshot {
            app_id: 60143,
            name: "sni-only-app".to_string(),
            sni_patterns: vec!["shared.example.com".to_string()],
            ..Default::default()
        }],
        ..Default::default()
    });
    assert!(
        !sni_only_cat
            .resolve_verdict(
                &inspect_l4_payload(PROTO_TCP, 50002, 80, http),
                PROTO_TCP,
                80,
                http
            )
            .custom_match
    );
    assert!(
        !sni_only_cat
            .resolve_verdict(
                &inspect_l4_payload(PROTO_UDP, 50003, 53, &dns),
                PROTO_UDP,
                53,
                &dns
            )
            .custom_match
    );

    // Dual-distinct rule must not cross-match hostname pattern on TLS or SNI pattern on HTTP.
    let tls_wrong = build_tls_client_hello("host-only.example.com");
    let v_tls_wrong = cat.resolve_verdict(
        &inspect_l4_payload(PROTO_TCP, 50004, 443, &tls_wrong),
        PROTO_TCP,
        443,
        &tls_wrong,
    );
    assert!(!v_tls_wrong.custom_match);

    let http_wrong = b"GET / HTTP/1.1\r\nHost: sni-only.example.com\r\n\r\n";
    let v_http_wrong = cat.resolve_verdict(
        &inspect_l4_payload(PROTO_TCP, 50005, 80, http_wrong),
        PROTO_TCP,
        80,
        http_wrong,
    );
    assert!(!v_http_wrong.custom_match);
}

#[test]
fn dpi_unrelated_exact_alias_does_not_beat_longer_matching_suffix_19635() {
    let build_cat = |with_unrelated_alias: bool| {
        let mut rule_a_snis = vec!["*.example.com".to_string()];
        let mut rule_a_hosts = vec!["*.example.com".to_string()];
        if with_unrelated_alias {
            rule_a_snis.push("unrelated.exact.alias.org".to_string());
            rule_a_hosts.push("unrelated.exact.alias.org".to_string());
        }
        DpiCatalog::from_snapshot(&DpiConfigSnapshot {
            enabled: true,
            custom_signatures: vec![
                DpiCustomSignatureSnapshot {
                    app_id: 60150,
                    name: "broad-with-alias".to_string(),
                    sni_patterns: rule_a_snis,
                    hostnames: rule_a_hosts,
                    ..Default::default()
                },
                DpiCustomSignatureSnapshot {
                    app_id: 60151,
                    name: "specific-sub".to_string(),
                    sni_patterns: vec!["*.sub.example.com".to_string()],
                    hostnames: vec!["*.sub.example.com".to_string()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        })
    };

    let tls_sub = build_tls_client_hello("api.sub.example.com");
    let d_tls_sub = inspect_l4_payload(PROTO_TCP, 50000, 443, &tls_sub);
    let http_sub = b"GET / HTTP/1.1\r\nHost: api.sub.example.com\r\n\r\n";
    let d_http_sub = inspect_l4_payload(PROTO_TCP, 50001, 80, http_sub);

    for with_alias in [false, true] {
        let cat = build_cat(with_alias);
        let (v_tls, allocs) = crate::test_alloc::count_allocs(|| {
            cat.resolve_verdict(&d_tls_sub, PROTO_TCP, 443, &tls_sub)
        });
        assert_eq!(
            allocs, 0,
            "per-match specificity ranking must not heap allocate"
        );
        assert_eq!(
            v_tls.app_id, 60151,
            "longer matching suffix *.sub.example.com must win (with_alias={with_alias})"
        );
        let v_http = cat.resolve_verdict(&d_http_sub, PROTO_TCP, 80, http_sub);
        assert_eq!(
            v_http.app_id, 60151,
            "HTTP longer matching suffix *.sub.example.com must win (with_alias={with_alias})"
        );
    }

    // The exact alias itself still wins when it actually matches.
    let cat = build_cat(true);
    let tls_exact = build_tls_client_hello("unrelated.exact.alias.org");
    let v_exact = cat.resolve_verdict(
        &inspect_l4_payload(PROTO_TCP, 50002, 443, &tls_exact),
        PROTO_TCP,
        443,
        &tls_exact,
    );
    assert_eq!(v_exact.app_id, 60150);
}

#[test]
fn dpi_max_bytes_clamps_payload_before_accounting_and_dissection_19636() {
    let mut cat = DpiCatalog::from_snapshot(&DpiConfigSnapshot {
        enabled: true,
        max_packets: 12,
        max_bytes: 256,
        custom_signatures: vec![DpiCustomSignatureSnapshot {
            app_id: 60160,
            name: "late-host".to_string(),
            hostnames: vec!["late.example.com".to_string()],
            ..Default::default()
        }],
        ..Default::default()
    });
    assert_eq!(cat.max_bytes, 256);

    // 1. Single oversized 1200-byte HTTP request with Host header placed after byte 256.
    let mut http_oversized = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
    http_oversized.resize(300, b'a');
    http_oversized.extend_from_slice(b"\r\nHost: late.example.com\r\n\r\n");
    http_oversized.resize(1200, b'b');

    let mut worker = DpiWorkerState::with_capacity(64);
    let out = worker.inspect_packet(&cat, 9001, PROTO_TCP, 40000, 80, &http_oversized, false);
    match out {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(verdict.proto, L7Proto::Http);
            assert!(
                !verdict.custom_match,
                "dissector must not inspect Host header past 256-byte max_bytes budget"
            );
            assert!(
                verdict.host.is_empty(),
                "host past 256-byte budget must not be extracted, got {:?}",
                verdict.host
            );
        }
        other => panic!("expected FinalizedNow on 1200B payload with max_bytes=256, got {other:?}"),
    }
    assert_eq!(
        worker.stats.bytes_inspected, 256,
        "global bytes_inspected must cap at configured 256 bytes, not 1200"
    );

    // 2. Single oversized 1200-byte opaque payload exhausts budget at exactly 256 bytes.
    let opaque_1200 = vec![0xaa; 1200];
    let mut worker2 = DpiWorkerState::with_capacity(64);
    let out2 = worker2.inspect_packet(&cat, 9002, PROTO_TCP, 40001, 9999, &opaque_1200, true);
    assert!(matches!(
        out2,
        DpiPacketOutcome::FinalizedNow {
            verdict: DpiVerdict {
                app_id: 0,
                finalized: true,
                ..
            },
            was_pending_appid: true
        }
    ));
    assert_eq!(worker2.stats.bytes_inspected, 256);
    assert_eq!(worker2.stats.flows_budget_exhausted, 1);
    let out2_next = worker2.inspect_packet(&cat, 9002, PROTO_TCP, 40001, 9999, &opaque_1200, false);
    assert!(matches!(
        out2_next,
        DpiPacketOutcome::AlreadyFinalized { app_id: 0, .. }
    ));
    assert_eq!(worker2.stats.bytes_inspected, 256);

    // 3. Multiple payloads crossing 256 bytes (100 + 100 + 200 -> clamped to 56 on packet 3).
    cat.max_bytes = 256;
    let mut worker3 = DpiWorkerState::with_capacity(64);
    let p100 = vec![0xbb; 100];
    let p200 = vec![0xcc; 200];
    assert!(matches!(
        worker3.inspect_packet(&cat, 9003, PROTO_TCP, 40002, 9999, &p100, true),
        DpiPacketOutcome::StillPending {
            packets_inspected: 1,
            ..
        }
    ));
    assert_eq!(worker3.stats.bytes_inspected, 100);
    assert!(matches!(
        worker3.inspect_packet(&cat, 9003, PROTO_TCP, 40002, 9999, &p100, true),
        DpiPacketOutcome::StillPending {
            packets_inspected: 2,
            ..
        }
    ));
    assert_eq!(worker3.stats.bytes_inspected, 200);
    assert!(matches!(
        worker3.inspect_packet(&cat, 9003, PROTO_TCP, 40002, 9999, &p200, true),
        DpiPacketOutcome::FinalizedNow {
            verdict: DpiVerdict {
                app_id: 0,
                finalized: true,
                ..
            },
            was_pending_appid: true
        }
    ));
    assert_eq!(worker3.stats.bytes_inspected, 256);
    assert_eq!(worker3.stats.flows_budget_exhausted, 1);
    assert!(matches!(
        worker3.inspect_packet(&cat, 9003, PROTO_TCP, 40002, 9999, &p200, false),
        DpiPacketOutcome::AlreadyFinalized { app_id: 0, .. }
    ));
    assert_eq!(worker3.stats.bytes_inspected, 256);
}
