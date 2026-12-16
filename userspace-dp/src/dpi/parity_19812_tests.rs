//! #19812/#20269 fail-on-revert tests for expanded built-in L7 dissectors,
//! Go-to-snapshot `protocols-file` wire boundary matching, host-pattern grammar
//! fail-closed validation, and honest backend naming.

use super::L7Proto;
use super::catalog::{DpiCatalog, HostPattern};
use super::dissectors::inspect_l4_payload;
use super::libndpi::{DpiBackend, PureRustBackend, active_backend_name};

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

#[test]
fn dpi_expanded_builtin_dissectors_identify_wire_protocols_19812() {
    // 1. MQTT v3.1.1 CONNECT ("MQTT", level 4)
    let mqtt = [
        0x10, 0x10, // CONNECT, remaining len 16
        0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, // proto name + level 4
        0x02, 0x00, 0x3c, // flags + keepalive
        0x00, 0x04, b'c', b'l', b'i', b'1',
    ];
    let r = inspect_l4_payload(PROTO_TCP, 50000, 1883, &mqtt);
    assert_eq!(r.proto, L7Proto::Mqtt);
    assert!(r.final_confidence);

    // 2. Kafka Metadata Request (api_key=3, api_version=9, client_id="xpf-cli")
    let mut kafka = Vec::new();
    let client_id = b"xpf-cli";
    let body_len = (2 + 2 + 4 + 2 + client_id.len()) as i32;
    kafka.extend_from_slice(&body_len.to_be_bytes());
    kafka.extend_from_slice(&3i16.to_be_bytes()); // Metadata
    kafka.extend_from_slice(&9i16.to_be_bytes()); // v9
    kafka.extend_from_slice(&42i32.to_be_bytes()); // correlation_id
    kafka.extend_from_slice(&(client_id.len() as i16).to_be_bytes());
    kafka.extend_from_slice(client_id);
    let r = inspect_l4_payload(PROTO_TCP, 50001, 9092, &kafka);
    assert_eq!(r.proto, L7Proto::Kafka);

    // 3. SMB2 Negotiate over NetBIOS Session Service
    let mut smb2 = vec![0u8; 4 + 64];
    smb2[0] = 0x00;
    smb2[3] = 64;
    smb2[4..8].copy_from_slice(b"\xfeSMB");
    smb2[8..10].copy_from_slice(&64u16.to_le_bytes());
    let r = inspect_l4_payload(PROTO_TCP, 50002, 445, &smb2);
    assert_eq!(r.proto, L7Proto::Smb);

    // 4. LDAP v3 BindRequest (BER SEQUENCE -> MessageID=1 -> BindRequest v3)
    let ldap = [
        0x30, 0x0c, // SEQUENCE len 12
        0x02, 0x01, 0x01, // MessageID = 1
        0x60, 0x07, // BindRequest len 7
        0x02, 0x01, 0x03, // version = 3
        0x04, 0x00, // name = ""
        0x80, 0x00, // simple auth = ""
    ];
    let r = inspect_l4_payload(PROTO_TCP, 50003, 389, &ldap);
    assert_eq!(r.proto, L7Proto::Ldap);

    // 5. SIP/2.0 INVITE (UDP)
    let sip = b"INVITE sip:bob@biloxi.example.com SIP/2.0\r\nVia: SIP/2.0/UDP pc33.atlanta.example.com\r\n\r\n";
    let r = inspect_l4_payload(PROTO_UDP, 5060, 5060, sip);
    assert_eq!(r.proto, L7Proto::Sip);

    // 6. RTMP C0+C1 handshake on port 1935
    let mut rtmp = vec![0u8; 64];
    rtmp[0] = 0x03;
    rtmp[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    rtmp[5..9].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    let r = inspect_l4_payload(PROTO_TCP, 50004, 1935, &rtmp);
    assert_eq!(r.proto, L7Proto::Rtmp);

    // 7. STUN Binding Request (RFC 5389 magic cookie 0x2112A442, exact 20 bytes)
    let mut stun = [0u8; 20];
    stun[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    stun[2..4].copy_from_slice(&0u16.to_be_bytes()); // length 0
    stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]); // magic cookie
    let r = inspect_l4_payload(PROTO_UDP, 50005, 3478, &stun);
    assert_eq!(r.proto, L7Proto::Stun);

    // 8. SNMPv2c GetRequest (UDP port 161)
    let snmp = [
        0x30, 0x13, // SEQUENCE len 19
        0x02, 0x01, 0x01, // version = 1 (v2c)
        0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', // community "public"
        0xa0, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, // GetRequest PDU
    ];
    let r = inspect_l4_payload(PROTO_UDP, 50006, 161, &snmp);
    assert_eq!(r.proto, L7Proto::Snmp);

    // 9. gRPC over HTTP/2 preface + application/grpc header literal
    let mut grpc_h2 = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    grpc_h2.extend_from_slice(b"content-type: application/grpc+proto");
    let r = inspect_l4_payload(PROTO_TCP, 50007, 50051, &grpc_h2);
    assert_eq!(r.proto, L7Proto::Grpc);
    // Plain HTTP/2 without gRPC stays Http2!
    let r_h2 = inspect_l4_payload(PROTO_TCP, 50007, 443, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    assert_eq!(r_h2.proto, L7Proto::Http2);

    // 10. DoH (RFC 8484 HTTP/1.1 POST /dns-query with Host header)
    let doh = b"POST /dns-query HTTP/1.1\r\nHost: dns.example.net\r\nContent-Type: application/dns-message\r\n\r\n";
    let r = inspect_l4_payload(PROTO_TCP, 50008, 443, doh);
    assert_eq!(r.proto, L7Proto::Doh);
    assert_eq!(r.host.as_str(), "dns.example.net");

    // 11. HTTP/1.1 body mentioning application/grpc or application/dns-message after \r\n\r\n
    // MUST remain plain Http (zero body false positives!).
    let http_body_only = b"POST /upload HTTP/1.1\r\nHost: app.example\r\nContent-Type: text/plain\r\n\r\napplication/grpc application/dns-message";
    let r_plain = inspect_l4_payload(PROTO_TCP, 50009, 80, http_body_only);
    assert_eq!(r_plain.proto, L7Proto::Http);
    assert_eq!(r_plain.host.as_str(), "app.example");

    // Verify default AppIDs and from_name round-trip for every new protocol.
    for proto in [
        L7Proto::Mqtt,
        L7Proto::Kafka,
        L7Proto::Smb,
        L7Proto::Ldap,
        L7Proto::Sip,
        L7Proto::Rtmp,
        L7Proto::Stun,
        L7Proto::Snmp,
        L7Proto::Grpc,
        L7Proto::Doh,
    ] {
        assert_eq!(L7Proto::from_name(proto.short_name()), Some(proto));
        assert_eq!(L7Proto::from_name(proto.canonical_name()), Some(proto));
        assert!(proto.default_app_id() >= 60014 && proto.default_app_id() <= 60063);
    }
}

#[test]
fn dpi_snapshot_protocols_file_wire_boundary_and_host_grammar_20269() {
    use crate::protocol::{DpiConfigSnapshot, DpiCustomSignatureSnapshot};

    // Drive the actual production wire boundary (`DpiCatalog::from_snapshot`)
    // matching the exact `DpiCustomSignatureSnapshot` emitted by Go `dpi_builder.go`.
    let snap = DpiConfigSnapshot {
        enabled: true,
        custom_signatures: vec![
            // Multi-atom CorpPortal sharing app_id 60326.
            DpiCustomSignatureSnapshot {
                app_id: 60326,
                name: "CorpPortal".to_string(),
                category: "internal".to_string(),
                ip_proto: PROTO_TCP,
                dst_port_low: 8443,
                dst_port_high: 8443,
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60326,
                name: "CorpPortal".to_string(),
                category: "internal".to_string(),
                ip_proto: PROTO_TCP,
                dst_port_low: 8444,
                dst_port_high: 8450,
                ..Default::default()
            },
            // Host suffix + substring rules.
            DpiCustomSignatureSnapshot {
                app_id: 60160,
                name: "CorpWeb".to_string(),
                category: "internal".to_string(),
                hostnames: vec!["*.corp.example.com".to_string()],
                ..Default::default()
            },
            DpiCustomSignatureSnapshot {
                app_id: 60161,
                name: "EdgeCdn".to_string(),
                category: "web".to_string(),
                hostnames: vec!["*cdn-edge*".to_string()],
                ..Default::default()
            },
            // Hex payload prefix rule.
            DpiCustomSignatureSnapshot {
                app_id: 60162,
                name: "BinaryProto".to_string(),
                category: "custom".to_string(),
                payload_prefix_hex: "deadbeef".to_string(),
                ..Default::default()
            },
            // Invalid host pattern ("**") combined with port MUST fail closed
            // and never broaden into a wildcard port-80 match (#20269).
            DpiCustomSignatureSnapshot {
                app_id: 60163,
                name: "InvalidHostRule".to_string(),
                category: "custom".to_string(),
                ip_proto: PROTO_TCP,
                dst_port_low: 80,
                dst_port_high: 80,
                hostnames: vec!["**".to_string()],
                ..Default::default()
            },
            // Invalid SNI pattern ("*.") combined with base_protocol MUST fail closed (#20269).
            DpiCustomSignatureSnapshot {
                app_id: 60164,
                name: "InvalidSniRule".to_string(),
                category: "custom".to_string(),
                base_protocol: "tls".to_string(),
                sni_patterns: vec!["*.".to_string()],
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let cat = DpiCatalog::from_snapshot(&snap);

    // 1. Multi-atom port range match.
    let unk = inspect_l4_payload(PROTO_TCP, 50000, 8443, b"opaque");
    assert_eq!(cat.resolve_verdict(&unk, PROTO_TCP, 8443, b"opaque").app_id, 60326);
    assert_eq!(cat.resolve_verdict(&unk, PROTO_TCP, 8448, b"opaque").app_id, 60326);

    // 2. Host suffix + substring match.
    let http = inspect_l4_payload(
        PROTO_TCP,
        50000,
        80,
        b"GET / HTTP/1.1\r\nHost: app.corp.example.com\r\n\r\n",
    );
    let v_web = cat.resolve_verdict(&http, PROTO_TCP, 80, b"GET / HTTP/1.1\r\n");
    assert!(v_web.custom_match);
    assert_eq!(v_web.app_id, 60160);

    let http_sub = inspect_l4_payload(
        PROTO_TCP,
        50000,
        80,
        b"GET / HTTP/1.1\r\nHost: us-west-cdn-edge-01.example.net\r\n\r\n",
    );
    let v_cdn = cat.resolve_verdict(&http_sub, PROTO_TCP, 80, b"GET / HTTP/1.1\r\n");
    assert!(v_cdn.custom_match);
    assert_eq!(v_cdn.app_id, 60161);

    // 3. Invalid host-pattern rule ("**") did NOT broaden to match arbitrary port 80.
    let http_other = inspect_l4_payload(
        PROTO_TCP,
        50000,
        80,
        b"GET / HTTP/1.1\r\nHost: unrelated.example.org\r\n\r\n",
    );
    let v_other = cat.resolve_verdict(&http_other, PROTO_TCP, 80, b"GET / HTTP/1.1\r\n");
    assert_ne!(
        v_other.app_id, 60163,
        "invalid host pattern rule must fail closed, never match port 80 wildcard"
    );

    // 4. Hex prefix rule matches.
    let v_hex = cat.resolve_verdict(&unk, PROTO_UDP, 40000, b"\xde\xad\xbe\xef\x00\x01");
    assert!(v_hex.custom_match);
    assert_eq!(v_hex.app_id, 60162);

    // 5. HostPattern::parse grammar matches Go appid.ValidateHostPattern exactly.
    for bad in ["", " ", ".", "...", "*", "**", "* *", "*.", "*...", "foo*bar", "*a*b*"] {
        assert!(
            HostPattern::parse(bad).is_none(),
            "HostPattern::parse({bad:?}) must reject invalid pattern"
        );
    }
    for good in ["example.com", "*.example.com", ".example.com", "*cdn-edge*"] {
        assert!(
            HostPattern::parse(good).is_some(),
            "HostPattern::parse({good:?}) must accept valid pattern"
        );
    }
}

#[test]
fn dpi_backend_honestly_reports_pure_rust_without_fake_libndpi_claim_20269() {
    let mut backend = PureRustBackend;
    assert_eq!(backend.backend_name(), "pure-rust-l7");
    assert_eq!(active_backend_name(), "pure-rust-l7");
    let res = backend.inspect_packet(
        PROTO_TCP,
        50000,
        80,
        b"GET / HTTP/1.1\r\nHost: honest.example\r\n\r\n",
    );
    assert_eq!(res.proto, L7Proto::Http);
    assert_eq!(res.host.as_str(), "honest.example");
}
