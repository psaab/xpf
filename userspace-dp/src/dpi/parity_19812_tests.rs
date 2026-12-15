//! #19812 fail-on-revert tests for expanded built-in L7 dissectors,
//! nDPI-compatible `protocols-file` parsing/matching, and optional `--features libndpi` loader.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::L7Proto;
use super::catalog::DpiCatalog;
use super::dissectors::inspect_l4_payload;
use super::protocols_file::{deterministic_custom_app_id, parse_protocols_file};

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
fn dpi_protocols_file_parses_and_matches_port_host_sni_ip_and_prefix_rules_19812() {
    let spec = r#"
# nDPI-compatible custom protocols file
tcp:8443,tcp:8444-8450@CorpPortal:internal
udp:5500-5510@VoiceRelay:voip
host:"*.corp.example.com"@CorpWeb:internal
host:"*cdn-edge*"@EdgeCdn:web
sni:"api.partner.example"@PartnerApi:partner
ip:10.77.0.0/16@InternalNet:corp
ip:[2001:db8:cafe::/48]:9443@V6Vault:security
hex:deadbeef@BinaryProto:custom
prefix:"XPF\x01"@XpfControl:infra
"#;

    let mut cat = DpiCatalog::with_defaults(true);
    let loaded = cat
        .load_protocols_file_str(spec)
        .expect("valid protocols-file must load");
    assert_eq!(loaded, 10);

    // 1. Port range match (tcp:8444-8450 -> CorpPortal)
    let unknown = inspect_l4_payload(PROTO_TCP, 50000, 8447, b"opaque-payload");
    let v = cat.resolve_verdict(&unknown, PROTO_TCP, 8447, b"opaque-payload");
    assert!(v.custom_match);
    assert_eq!(v.app_id, deterministic_custom_app_id("CorpPortal"));

    // 2. Host suffix match (HTTP Host -> CorpWeb)
    let http = inspect_l4_payload(
        PROTO_TCP,
        50000,
        80,
        b"GET / HTTP/1.1\r\nHost: app.corp.example.com\r\n\r\n",
    );
    let v = cat.resolve_verdict(&http, PROTO_TCP, 80, b"GET / HTTP/1.1\r\n");
    assert!(v.custom_match);
    assert_eq!(v.app_id, deterministic_custom_app_id("CorpWeb"));

    // 3. Host substring match (*cdn-edge* -> EdgeCdn)
    let http_sub = inspect_l4_payload(
        PROTO_TCP,
        50000,
        80,
        b"GET / HTTP/1.1\r\nHost: us-west-cdn-edge-01.example.net\r\n\r\n",
    );
    let v = cat.resolve_verdict(&http_sub, PROTO_TCP, 80, b"GET / HTTP/1.1\r\n");
    assert!(v.custom_match);
    assert_eq!(v.app_id, deterministic_custom_app_id("EdgeCdn"));

    // 4. IP/CIDR match (10.77.5.4 -> InternalNet; 10.78.5.4 must NOT match)
    let v_ip_hit = cat.resolve_verdict_with_dst_ip(
        &unknown,
        PROTO_TCP,
        12345,
        Some(IpAddr::V4(Ipv4Addr::new(10, 77, 5, 4))),
        b"opaque",
    );
    assert!(v_ip_hit.custom_match);
    assert_eq!(v_ip_hit.app_id, deterministic_custom_app_id("InternalNet"));

    let v_ip_miss = cat.resolve_verdict_with_dst_ip(
        &unknown,
        PROTO_TCP,
        12345,
        Some(IpAddr::V4(Ipv4Addr::new(10, 78, 5, 4))),
        b"opaque",
    );
    assert!(!v_ip_miss.custom_match);
    assert_eq!(v_ip_miss.app_id, 0);

    // 5. IPv6 CIDR + port match ([2001:db8:cafe::/48]:9443 -> V6Vault)
    let v6_addr = IpAddr::V6("2001:db8:cafe::42".parse::<Ipv6Addr>().unwrap());
    let v6_hit = cat.resolve_verdict_with_dst_ip(&unknown, PROTO_TCP, 9443, Some(v6_addr), b"x");
    assert!(v6_hit.custom_match);
    assert_eq!(v6_hit.app_id, deterministic_custom_app_id("V6Vault"));

    // 6. Hex & escaped string payload prefix rules
    let v_hex = cat.resolve_verdict(&unknown, PROTO_UDP, 40000, b"\xde\xad\xbe\xef\x00\x01");
    assert!(v_hex.custom_match);
    assert_eq!(v_hex.app_id, deterministic_custom_app_id("BinaryProto"));

    let v_pfx = cat.resolve_verdict(&unknown, PROTO_TCP, 40001, b"XPF\x01hello");
    assert!(v_pfx.custom_match);
    assert_eq!(v_pfx.app_id, deterministic_custom_app_id("XpfControl"));
}

#[test]
fn dpi_protocols_file_rejects_malformed_inputs_19812() {
    for bad in [
        "tcp:8080",                  // missing @AppName
        "tcp:0@ZeroPort",            // invalid port 0
        "tcp:9000-8000@BadRange",    // inverted range
        "ip:999.0.0.1/24@BadIp",     // invalid IP
        "ip:10.0.0.0/33@BadCidr",    // invalid prefix len
        "hex:zz@BadHex",             // non-hex
        "bogus:123@UnknownKind",     // unsupported rule prefix
        "tcp:80@bad name!",          // invalid app name chars
        "host:\"unterminated@Quote", // unterminated quote
    ] {
        assert!(
            parse_protocols_file(bad).is_err(),
            "malformed protocols-file line {bad:?} must fail validation"
        );
    }
}

#[test]
fn dpi_protocols_file_appid_parity_multi_atom_and_fs_hardening_19812() {
    use super::protocols_file::{
        MAX_PROTOCOLS_FILE_BYTES, MAX_PROTOCOLS_FILE_LINE_BYTES, load_protocols_file_from_path,
    };
    use crate::protocol::{DpiConfigSnapshot, DpiCustomSignatureSnapshot};
    use std::os::unix::fs::symlink;

    // Golden AppID parity with Go config.CustomL7CandidateID ("dpi-custom:" FNV-1a).
    assert_eq!(deterministic_custom_app_id("CorpPortal"), 60326);
    assert_eq!(deterministic_custom_app_id("CorpWeb"), 60160);
    assert_eq!(deterministic_custom_app_id("VoiceRelay"), 60281);

    // Multi-atom snapshot rules sharing the SAME (app_id, name) MUST both be admitted.
    let snap = DpiConfigSnapshot {
        enabled: true,
        custom_signatures: vec![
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
        ],
        ..Default::default()
    };
    let cat = DpiCatalog::from_snapshot(&snap);
    let unk = inspect_l4_payload(PROTO_TCP, 50000, 8443, b"opaque");
    assert_eq!(
        cat.resolve_verdict(&unk, PROTO_TCP, 8443, b"opaque").app_id,
        60326
    );
    assert_eq!(
        cat.resolve_verdict(&unk, PROTO_TCP, 8448, b"opaque").app_id,
        60326
    );

    // Relative paths, symlinks, oversize files, and oversize lines must all fail closed.
    assert!(load_protocols_file_from_path(std::path::Path::new("relative/protocols.txt")).is_err());

    let tmp_dir = std::env::temp_dir().join(format!("xpf-dpi-19812-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).expect("mkdir");
    let real_path = tmp_dir.join("real.txt");
    let link_path = tmp_dir.join("link.txt");
    let big_path = tmp_dir.join("oversize.txt");
    std::fs::write(&real_path, "tcp:8443@CorpPortal:internal\n").expect("write real");
    symlink(&real_path, &link_path).expect("symlink");
    std::fs::write(&big_path, vec![b'#'; MAX_PROTOCOLS_FILE_BYTES + 16]).expect("write big");

    assert!(load_protocols_file_from_path(&real_path).is_ok());
    assert!(
        load_protocols_file_from_path(&link_path).is_err(),
        "O_NOFOLLOW must reject symlink protocols-file"
    );
    assert!(
        load_protocols_file_from_path(&big_path).is_err(),
        "bounded take() must reject >256 KiB protocols-file"
    );
    let long_line = format!(
        "tcp:80@A #{}\n",
        "x".repeat(MAX_PROTOCOLS_FILE_LINE_BYTES + 8)
    );
    assert!(parse_protocols_file(&long_line).is_err());
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[cfg(feature = "libndpi")]
#[test]
fn dpi_libndpi_dynamic_loader_gracefully_falls_back_when_absent_19812() {
    use super::libndpi::{
        DEFAULT_LIBNDPI_CANDIDATES, DpiBackend, LibNdpiBackend, active_backend_name,
        is_libndpi_v5_revision,
    };

    // Must never probe ABI-incompatible libndpi.so.4; must require 5.x revision.
    assert!(!DEFAULT_LIBNDPI_CANDIDATES.contains(&"libndpi.so.4"));
    assert!(is_libndpi_v5_revision("5.0.0-4200"));
    assert!(!is_libndpi_v5_revision("4.12.0"));
    assert!(!is_libndpi_v5_revision(""));

    let mut backend = LibNdpiBackend::try_load_from_paths(&["/nonexistent/libndpi.so.999"]);
    assert!(!backend.is_native_loaded());
    assert_eq!(backend.backend_name(), "pure-rust-l7");
    assert_eq!(active_backend_name(), "pure-rust-l7");
    let res = backend.inspect_packet(
        PROTO_TCP,
        50000,
        80,
        b"GET / HTTP/1.1\r\nHost: fallback.example\r\n\r\n",
    );
    assert_eq!(res.proto, L7Proto::Http);
    assert_eq!(res.host.as_str(), "fallback.example");
}
