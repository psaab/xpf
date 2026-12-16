//! #20062: spoofed spread SYN floods in cookie-ON mode must not saturate the
//! per-source sketch and hard-drop legitimate new connections zone-wide.

use super::*;
use std::net::{IpAddr, Ipv4Addr};

fn syn_pkt_20062(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> ScreenPacketInfo {
    ScreenPacketInfo {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: TCP_SYN,
        tcp_flags_unknown: false,
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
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

fn state_for_20062(attack_threshold: u32, src_threshold: u32) -> ScreenState {
    let mut p = ScreenProfile::default();
    p.syn_flood_threshold = attack_threshold;
    p.syn_flood_src_threshold = src_threshold;
    p.syn_cookie = true;
    let mut state = ScreenState::new();
    let mut profiles = FxHashMap::default();
    profiles.insert("untrust".to_string(), p);
    state.update_profiles(profiles);
    state.update_syn_cookie_master_key(Some([0x3cu8; 16]));
    state.set_syn_cookie_full_epoch_for_test(41);
    state
}

#[test]
fn spoofed_spread_flood_does_not_hard_drop_clean_sources_in_cookie_mode_20062() {
    // Test BOTH the issue's T=200/S=20 probe AND the high-T/low-S band
    // (T=10_000, S=20, where 8*T = 80_000 > SRC_COLS*S = 40_960 so the 8*T
    // ceiling alone cannot protect syn_src_sketch).
    for &(attack_t, src_s) in &[(200u32, 20u32), (10_000u32, 20u32)] {
        let mut state = state_for_20062(attack_t, src_s);
        let now_secs = 200u64;
        let now_ns = now_secs * NANOS_PER_SEC;

        // 60k spoofed SYNs spread across 500 destination keys (each < attack_t)
        // from distinct spoofed source IPs.
        let mut flood_challenged = 0u32;
        for i in 0..60_000u32 {
            let src = Ipv4Addr::new(
                10,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            );
            let dst_idx = i % 500;
            let dst = Ipv4Addr::new(198, 51, ((dst_idx >> 8) & 0xff) as u8, (dst_idx & 0xff) as u8);
            let dport = 1000 + (dst_idx as u16);
            let pkt = syn_pkt_20062(src, dst, dport);
            if matches!(
                state.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false),
                ScreenVerdict::SynCookieChallenge(_)
            ) {
                flood_challenged += 1;
            }
        }
        assert!(
            flood_challenged > 50_000,
            "spread flood (T={attack_t}, S={src_s}) must be bounded with cookie challenges, got {flood_challenged}"
        );

        // 100 clean legitimate sources arriving during the flood must suffer
        // ZERO hard syn-flood drops (either Pass or recoverable SynCookieChallenge).
        let mut clean_hard_drops = 0u32;
        for c in 0..100u8 {
            let src = Ipv4Addr::new(203, 0, 113, c + 1);
            let dst = Ipv4Addr::new(198, 51, 200, 10);
            let pkt = syn_pkt_20062(src, dst, 443);
            match state.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false)
            {
                ScreenVerdict::Pass | ScreenVerdict::SynCookieChallenge(_) => {}
                ScreenVerdict::Drop(_) => clean_hard_drops += 1,
                other => panic!("unexpected verdict for clean source: {other:?}"),
            }
        }
        assert_eq!(
            clean_hard_drops, 0,
            "clean sources must not be hard-dropped under spread flood (T={attack_t}, S={src_s})"
        );

        // Even 100ms later (when syn_src_saturation_bucket has partially refilled),
        // syn_src_sketch itself must remain unsaturated so clean sources pass.
        let later_ns = now_ns + 200_000_000;
        let mut post_refill_hard_drops = 0u32;
        for c in 0..100u8 {
            let src = Ipv4Addr::new(203, 0, 113, 128 + c);
            let dst = Ipv4Addr::new(198, 51, 200, 11);
            let pkt = syn_pkt_20062(src, dst, 443);
            if matches!(
                state.check_packet_with_zone_id_opts("untrust", 1, &pkt, later_ns, now_secs, false),
                ScreenVerdict::Drop(_)
            ) {
                post_refill_hard_drops += 1;
            }
        }
        assert_eq!(
            post_refill_hard_drops, 0,
            "syn_src_sketch must stay unsaturated for clean sources (T={attack_t}, S={src_s})"
        );
    }
}

#[test]
fn single_source_flood_still_hard_drops_under_src_saturation_guard_20062() {
    let mut state = state_for_20062(10_000, 20);
    let now_secs = 300u64;
    let now_ns = now_secs * NANOS_PER_SEC;
    let attacker = Ipv4Addr::new(192, 0, 2, 77);
    let dst = Ipv4Addr::new(198, 51, 100, 1);

    let mut admitted = 0u32;
    let mut dropped = 0u32;
    for i in 0..200u16 {
        let pkt = syn_pkt_20062(attacker, dst, 1000 + i);
        match state.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false) {
            ScreenVerdict::Pass => admitted += 1,
            ScreenVerdict::Drop("syn-flood") => dropped += 1,
            other => panic!("unexpected verdict for single-source flood: {other:?}"),
        }
    }
    assert_eq!(admitted, 20);
    assert_eq!(dropped, 180);
    assert_eq!(state.syn_flood_src_drops(), 180);
}

#[test]
fn token_bucket_layout_and_clustered_spread_recovery_window_20062() {
    assert_eq!(std::mem::size_of::<super::rate::TokenBucket>(), 16);
    assert_eq!(std::mem::align_of::<super::rate::TokenBucket>(), 8);

    // Test both clustered spread (M sources * S SYNs each at S=10) and S=1 pure spread
    // across sustained timestamps inside the refill-mismatch window (0ms..1000ms).
    for &(src_s, sources_per_wave) in &[(10u32, 300u32), (1u32, 200u32)] {
        let mut state = state_for_20062(10_000, src_s);
        let t0_secs = 400u64;
        let t0_ns = t0_secs * NANOS_PER_SEC;

        // Wave 1 (t0): clustered spread flood (each spoofed source sends src_s SYNs).
        for s in 0..sources_per_wave {
            let src = Ipv4Addr::new(10, 1, ((s >> 8) & 0xff) as u8, (s & 0xff) as u8);
            let dst = Ipv4Addr::new(198, 51, 10, (s % 200 + 1) as u8);
            for k in 0..src_s {
                let pkt = syn_pkt_20062(src, dst, 2000 + (k as u16));
                let _ =
                    state.check_packet_with_zone_id_opts("untrust", 1, &pkt, t0_ns, t0_secs, false);
            }
        }

        // Clean sources arriving at t0, +50ms, +250ms, +750ms must suffer ZERO hard DropSrc
        // (even after syn_src_saturation_bucket has partially refilled while sketch cells recover).
        for (wave_idx, offset_ms) in [0u64, 50, 250, 750].iter().enumerate() {
            let cur_ns = t0_ns + offset_ms * 1_000_000;
            let mut hard_drops = 0u32;
            for c in 0..100u8 {
                let src = Ipv4Addr::new(203, 0, (113 + wave_idx) as u8, c + 1);
                let dst = Ipv4Addr::new(198, 51, 200, 10 + wave_idx as u8);
                let pkt = syn_pkt_20062(src, dst, 443);
                if matches!(
                    state.check_packet_with_zone_id_opts(
                        "untrust", 1, &pkt, cur_ns, t0_secs, false
                    ),
                    ScreenVerdict::Drop(_)
                ) {
                    hard_drops += 1;
                }
            }
            assert_eq!(
                hard_drops, 0,
                "clean sources must never hard-drop during spread recovery (S={src_s}, +{offset_ms}ms)"
            );
        }

        // After > 1.5s quiet recovery window past the +750ms wave (t0 + 3s),
        // single-source DropSrc enforcement resumes at full accuracy.
        let recovered_secs = t0_secs + 3;
        let recovered_ns = recovered_secs * NANOS_PER_SEC;
        let abuser = Ipv4Addr::new(192, 0, 2, 200);
        let dst = Ipv4Addr::new(198, 51, 201, 1);
        let mut drops_after_recovery = 0u32;
        for i in 0..(src_s + 20) {
            let pkt = syn_pkt_20062(abuser, dst, 3000 + (i as u16));
            if matches!(
                state.check_packet_with_zone_id_opts(
                    "untrust",
                    1,
                    &pkt,
                    recovered_ns,
                    recovered_secs,
                    false
                ),
                ScreenVerdict::Drop("syn-flood")
            ) {
                drops_after_recovery += 1;
            }
        }
        assert_eq!(
            drops_after_recovery, 20,
            "single-source hard DropSrc must resume after spread recovery window (S={src_s})"
        );
    }
}
