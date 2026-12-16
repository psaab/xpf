//! #20282: threshold-gated allocation of `syn_attack_sketch` and
//! `syn_off_attack_sketch` on `ZoneScreenState`, plus removal of the
//! write-only `syn_zone_counter`.

use super::zone::{SynFloodGate, ZoneScreenState};
use super::*;
use std::net::{IpAddr, Ipv4Addr};

fn syn_pkt_20282(dst_last: u8, dst_port: u16) -> ScreenPacketInfo {
    ScreenPacketInfo {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: TCP_SYN,
        tcp_flags_unknown: false,
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, dst_last)),
        src_port: 40000,
        dst_port,
        tcp_seq: 1,
        tcp_ack: 0,
        tcp_mss: 1460,
        pkt_len: 60,
        is_fragment: false,
        is_first_fragment: false,
        ip_ihl: 5,
        frag: None,
        ip_total_len: 40,
        ip_payload_len: 20,
        saw_ipv4_source_route: false,
        saw_ipv6_routing_header: false,
    }
}

#[test]
fn non_syn_flood_zone_allocates_no_syn_sketches_20282() {
    let mut land_only = ScreenProfile::default();
    land_only.land = true;
    let z_land = ZoneScreenState::from_profile("trust", land_only);
    assert!(
        z_land.syn_attack_sketch.is_none(),
        "land-only zone must not allocate 64 KiB syn_attack_sketch"
    );
    assert!(
        z_land.syn_off_attack_sketch.is_none(),
        "land-only zone must not allocate 64 KiB syn_off_attack_sketch"
    );

    let mut audit_only = ScreenProfile::default();
    audit_only.land = true;
    audit_only.alarm_without_drop = true;
    let z_audit = ZoneScreenState::from_profile("audit", audit_only);
    assert!(z_audit.syn_attack_sketch.is_none());
    assert!(z_audit.syn_off_attack_sketch.is_none());
}

#[test]
fn syn_sketches_track_cookie_and_alarm_modes_across_reconcile_20282() {
    // 1. Cookie-ON: only syn_attack_sketch allocated (not syn_off_attack_sketch).
    let mut p = ScreenProfile::default();
    p.syn_flood_threshold = 10;
    p.syn_cookie = true;
    let mut z = ZoneScreenState::from_profile("untrust", p);
    assert!(z.syn_attack_sketch.is_some());
    assert!(
        z.syn_off_attack_sketch.is_none(),
        "cookie-ON zone must not allocate unused 64 KiB syn_off_attack_sketch"
    );

    // 2. Toggle to cookie-OFF without alarm: drops syn_attack_sketch, allocates
    //    syn_off_attack_sketch.
    z.profile.syn_cookie = false;
    z.reconcile_substate(true);
    assert!(
        z.syn_attack_sketch.is_none(),
        "cookie-OFF without alarm must not allocate unused 64 KiB syn_attack_sketch"
    );
    assert!(z.syn_off_attack_sketch.is_some());

    // Verify cookie-OFF enforcement works without syn_attack_sketch.
    let pkt = syn_pkt_20282(1, 443);
    let mut drops = 0u32;
    for _ in 0..15 {
        if matches!(
            z.syn_flood_gate(&pkt, 100 * NANOS_PER_SEC, 100, false, false, true),
            SynFloodGate::DropAggregate
        ) {
            drops += 1;
        }
    }
    assert_eq!(drops, 5, "cookie-OFF threshold=10 must drop excess 5 SYNs");

    // 3. Enable alarm threshold in cookie-OFF mode: allocates syn_attack_sketch
    //    while keeping syn_off_attack_sketch.
    z.profile.syn_flood_alarm_threshold = 2;
    z.reconcile_substate(false);
    assert!(z.syn_attack_sketch.is_some());
    assert!(z.syn_off_attack_sketch.is_some());

    let alarm_pkt = syn_pkt_20282(2, 80);
    let mut saw_alarm = false;
    for _ in 0..4 {
        if matches!(
            z.syn_flood_gate(&alarm_pkt, 101 * NANOS_PER_SEC, 101, false, false, true),
            SynFloodGate::Admit { alarm: true }
        ) {
            saw_alarm = true;
        }
    }
    assert!(saw_alarm, "cookie-OFF with alarm threshold must emit alarm");

    // 4. Disable syn_flood_threshold: frees both sketches.
    z.profile.syn_flood_threshold = 0;
    z.reconcile_substate(true);
    assert!(z.syn_attack_sketch.is_none());
    assert!(z.syn_off_attack_sketch.is_none());
}
