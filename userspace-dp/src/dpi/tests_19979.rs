//! Regression tests for #19979: payload-less TCP packets must not consume the
//! DPI packet budget or finalize a flow as Unknown before L7 data arrives.

use std::net::{IpAddr, Ipv4Addr};

use rustc_hash::FxHashMap;

use super::{
    DpiCatalog, DpiPacketOutcome, DpiWorkerState, L7Proto, LateBindingAction,
    LateBindingPolicyContext, evaluate_late_binding_policy,
};
use crate::policy::{PolicyAction, parse_policy_state_with_counters};
use crate::protocol::PolicyRuleSnapshot;

const PROTO_TCP: u8 = 6;

fn build_tls_client_hello_minimal(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_entry_len = 1 + 2 + sni_bytes.len();
    let sni_ext_len = 2 + sni_entry_len;
    let exts_total = 4 + sni_ext_len;
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts_total as u16).to_be_bytes());
    body.extend_from_slice(&0x0000u16.to_be_bytes());
    body.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(sni_bytes);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn empty_tcp_packets_do_not_exhaust_dpi_budget_and_ssh_deny_still_enforces_19979() {
    let cat = DpiCatalog::with_defaults(true);
    let ssh_id = cat.app_id_for_proto(L7Proto::Ssh);
    assert_ne!(ssh_id, 0);

    let mut zone_map = FxHashMap::default();
    zone_map.insert("trust".to_string(), 1);
    zone_map.insert("untrust".to_string(), 2);
    let rules = vec![
        PolicyRuleSnapshot {
            name: "deny-ssh".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            action: "deny".to_string(),
            dynamic_applications: vec!["junos:SSH".to_string()],
            ..Default::default()
        },
        PolicyRuleSnapshot {
            name: "permit-rest".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            action: "permit".to_string(),
            ..Default::default()
        },
    ];
    let counters = crate::policy::PolicyCounterStore::default();
    let policy =
        parse_policy_state_with_counters("deny", &rules, &zone_map, &[], &counters).expect("pol");

    let mut worker = DpiWorkerState::with_capacity(64);
    let sid = 19979_01;

    // 20 bare ACKs / handshake packets (> default max_packets=12) MUST NOT finalize Unknown.
    for i in 0..20 {
        let out = worker.inspect_packet(&cat, sid, PROTO_TCP, 45000, 22, &[], true);
        assert!(
            matches!(
                out,
                DpiPacketOutcome::StillPending {
                    packets_inspected: 0,
                    pending_appid: true
                }
            ),
            "empty packet #{i} must not spend packet budget or finalize, got {out:?}"
        );
    }
    assert_eq!(worker.stats.packets_inspected, 0);
    assert_eq!(worker.stats.flows_unknown_final, 0);

    // Now the real SSH banner arrives: must classify as SSH and trigger late-binding Deny.
    let out = worker.inspect_packet(
        &cat,
        sid,
        PROTO_TCP,
        45000,
        22,
        b"SSH-2.0-OpenSSH_9.6\r\n",
        true,
    );
    let verdict = match out {
        DpiPacketOutcome::FinalizedNow {
            verdict,
            was_pending_appid: true,
        } => verdict,
        other => panic!("expected FinalizedNow for SSH after bare ACKs, got {other:?}"),
    };
    assert_eq!(verdict.proto, L7Proto::Ssh);
    assert_eq!(verdict.app_id, ssh_id);
    assert_eq!(worker.stats.packets_inspected, 1);

    let lb = evaluate_late_binding_policy(
        &policy,
        &cat,
        &LateBindingPolicyContext {
            from_zone_id: 1,
            to_zone_id: 2,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22)),
            protocol: PROTO_TCP,
            src_port: 45000,
            dst_port: 22,
            packet_icmp: None,
            packet_len: 100,
            now_ns: 1_000_000,
            initial_policy_counter_idx: 0,
        },
        &verdict,
    );
    assert_eq!(lb.action, LateBindingAction::Deny);
    let _ = PolicyAction::Deny;
}

#[test]
fn max_packets_one_survives_tcp_handshake_and_classifies_first_payload_19979() {
    let mut cat = DpiCatalog::with_defaults(true);
    cat.max_packets = 1;
    let mut worker = DpiWorkerState::with_capacity(64);
    let sid = 19979_02;

    // 3-way TCP handshake: SYN, SYN-ACK, ACK (all empty L4 payload).
    for step in 0..3 {
        let out = worker.inspect_packet(&cat, sid, PROTO_TCP, 51000, 443, &[], true);
        assert!(
            matches!(
                out,
                DpiPacketOutcome::StillPending {
                    packets_inspected: 0,
                    pending_appid: true
                }
            ),
            "handshake packet {step} must not exhaust max_packets=1, got {out:?}"
        );
    }

    // First payload-bearing packet carries TLS ClientHello -> classifies on packet 1.
    let ch = build_tls_client_hello_minimal("sni.example.com");
    let out = worker.inspect_packet(&cat, sid, PROTO_TCP, 51000, 443, &ch, true);
    match out {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(verdict.proto, L7Proto::Tls);
            assert_eq!(verdict.host.as_str(), "sni.example.com");
            assert_ne!(verdict.app_id, 0);
        }
        other => panic!("expected FinalizedNow(TLS) with max_packets=1, got {other:?}"),
    }

    // Payload-bearing opaque packet STILL exhausts max_packets=1 -> FinalizedUnknown.
    let out_opaque = worker.inspect_packet(&cat, 19979_03, PROTO_TCP, 51001, 9999, b"opaque!", true);
    assert!(matches!(
        out_opaque,
        DpiPacketOutcome::FinalizedNow { verdict, .. } if verdict.app_id == 0
    ));
}

#[test]
fn empty_packets_do_not_alloc_slots_on_syn_flood_or_pin_last_touch_19979() {
    let cat = DpiCatalog::with_defaults(true);
    let mut worker = DpiWorkerState::with_capacity(16);

    // 1. Seed a legitimate flow with a split TLS ClientHello (claims slot + reasm buffer).
    let ch = build_tls_client_hello_minimal("protected.example.com");
    let split = 20;
    let legit_sid = 19979_100u64;
    let p1 = worker.inspect_packet(&cat, legit_sid, PROTO_TCP, 48000, 443, &ch[..split], true);
    assert!(matches!(
        p1,
        DpiPacketOutcome::StillPending {
            packets_inspected: 1,
            pending_appid: true
        }
    ));

    // 2. Flood 512 distinct bare-SYN sessions with `pending_appid == true`:
    //    NONE may allocate a `DpiFlowSlot` or evict the legitimate flow/reasm buffer.
    for flood_sid in 200_000u64..200_512u64 {
        let out = worker.inspect_packet(&cat, flood_sid, PROTO_TCP, 40000, 443, &[], true);
        assert!(matches!(
            out,
            DpiPacketOutcome::StillPending {
                packets_inspected: 0,
                pending_appid: true
            }
        ));
        assert!(
            worker.flow_classification(flood_sid).is_none(),
            "empty SYN with pending_appid=true must NOT allocate a DpiFlowSlot"
        );
    }

    // 3. Fragment 2 of the legitimate TLS flow MUST still reassemble & extract SNI.
    let p2 = worker.inspect_packet(&cat, legit_sid, PROTO_TCP, 48000, 443, &ch[split..], true);
    match p2 {
        DpiPacketOutcome::FinalizedNow { verdict, .. } => {
            assert_eq!(verdict.proto, L7Proto::Tls);
            assert_eq!(verdict.host.as_str(), "protected.example.com");
        }
        other => panic!("SYN flood with pending_appid=true evicted live reasm slot: {other:?}"),
    }

    // 4. Empty-packet bare-ACK trickler must NOT refresh `last_touch`:
    //    Insert 8 pending flows in a 16-slot table that collide on the same home bucket,
    //    send 50 empty ACKs to the oldest trickler, then insert a 9th colliding flow —
    //    the oldest trickler MUST be the evicted victim (not a newer payload flow).
    let mut trickler_worker = DpiWorkerState::with_capacity(16);
    let mut colliding = Vec::new();
    let hash_bucket = |sid: u64| ((sid.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32) as usize) & 15;
    let target_bucket = hash_bucket(1);
    for cand in 1u64..1000u64 {
        if hash_bucket(cand) == target_bucket {
            colliding.push(cand);
            if colliding.len() == 9 {
                break;
            }
        }
    }
    assert_eq!(colliding.len(), 9);
    // Fill all 8 probe-window slots with payload-bearing pending flows (oldest = colliding[0]).
    for &sid in &colliding[..8] {
        let out = trickler_worker.inspect_packet(&cat, sid, PROTO_TCP, 41000, 9999, b"aaaa", true);
        assert!(matches!(out, DpiPacketOutcome::StillPending { .. }));
    }
    // Trickler sends 50 empty ACKs after all newer flows were inserted.
    for _ in 0..50 {
        let out = trickler_worker.inspect_packet(
            &cat,
            colliding[0],
            PROTO_TCP,
            41000,
            9999,
            &[],
            true,
        );
        assert!(matches!(
            out,
            DpiPacketOutcome::StillPending {
                packets_inspected: 1,
                pending_appid: true
            }
        ));
    }
    // 9th colliding flow MUST evict colliding[0] (oldest payload touch), NOT colliding[1..8].
    let _ = trickler_worker.inspect_packet(&cat, colliding[8], PROTO_TCP, 41000, 9999, b"bbbb", true);
    assert!(
        trickler_worker.flow_classification(colliding[0]).is_none(),
        "empty ACK trickler must not refresh last_touch to pin its slot"
    );
    for &newer_sid in &colliding[1..=8] {
        assert!(
            trickler_worker.flow_classification(newer_sid).is_some(),
            "newer payload-bearing flow {newer_sid} must survive trickler eviction"
        );
    }
}
