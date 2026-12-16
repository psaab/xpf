//! #20061: cookie-ON secondary 8x zone-wide SYN ceiling for spread floods.

use super::syncookie::syn_cookie_zone_tag;
use super::*;
use std::net::{IpAddr, Ipv4Addr};

fn syn_pkt_20061(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16) -> ScreenPacketInfo {
    ScreenPacketInfo {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: TCP_SYN,
        tcp_flags_unknown: false,
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        src_port,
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

fn state_for_syn_cookie(threshold: u32, syn_cookie: bool) -> ScreenState {
    let mut p = ScreenProfile::default();
    p.syn_flood_threshold = threshold;
    p.syn_cookie = syn_cookie;
    let mut state = ScreenState::new();
    let mut profiles = FxHashMap::default();
    profiles.insert("untrust".to_string(), p);
    state.update_profiles(profiles);
    state.update_syn_cookie_master_key(Some([0x5au8; 16]));
    state.set_syn_cookie_full_epoch_for_test(41);
    state
}

#[test]
fn syn_cookie_on_enforces_8x_zone_ceiling_on_spread_flood_20061() {
    const T: u32 = 10;
    const SPREAD_KEYS: u32 = 500;
    let now_secs = 200u64;
    let now_ns = now_secs * NANOS_PER_SEC;

    let mut state_off = state_for_syn_cookie(T, false);
    let mut state_on = state_for_syn_cookie(T, true);

    let mut off_admitted = 0u32;
    let mut off_dropped = 0u32;
    let mut on_admitted = 0u32;
    let mut on_challenged = 0u32;

    for i in 0..SPREAD_KEYS {
        let src = Ipv4Addr::new(192, 0, 2, (i % 250 + 1) as u8);
        let dst = Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
        let dport = 1000u16.wrapping_add(i as u16);
        let pkt = syn_pkt_20061(src, dst, 40000, dport);

        match state_off.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false)
        {
            ScreenVerdict::Pass => off_admitted += 1,
            ScreenVerdict::Drop("syn-flood") => off_dropped += 1,
            other => panic!("unexpected cookie-OFF verdict: {other:?}"),
        }
        match state_on.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false) {
            ScreenVerdict::Pass => on_admitted += 1,
            ScreenVerdict::SynCookieChallenge(_) => on_challenged += 1,
            other => panic!("unexpected cookie-ON verdict: {other:?}"),
        }
    }

    assert_eq!(off_admitted, 8 * T, "cookie-OFF ceiling is 8*T");
    assert_eq!(off_dropped, SPREAD_KEYS - 8 * T);
    assert_eq!(
        on_admitted,
        8 * T,
        "cookie-ON must enforce the same 8*T secondary zone ceiling on spread floods"
    );
    assert_eq!(
        on_challenged,
        SPREAD_KEYS - 8 * T,
        "excess spread SYNs in cookie-ON mode must receive SYN-cookie challenges"
    );

    // Unrelated idle service must NOT suffer false per-zone ACK drops (#14635).
    let mut idle_ack = syn_pkt_20061(
        Ipv4Addr::new(203, 0, 113, 9),
        Ipv4Addr::new(198, 51, 200, 99),
        50000,
        8443,
    );
    idle_ack.tcp_flags = TCP_ACK;
    idle_ack.tcp_ack = 0xdead_beef;
    assert_eq!(
        state_on.validate_syn_cookie_ack_on_session_miss("untrust", 1, &idle_ack, now_ns, now_secs),
        SynCookieAckVerdict::NotApplicable,
        "spread flood zone ceiling must not false-activate unrelated idle services"
    );
}

#[test]
fn syn_cookie_on_8x_ceiling_preserves_under_ceiling_services_and_validated_bypass_20061() {
    const T: u32 = 20;
    let now_secs = 300u64;
    let now_ns = now_secs * NANOS_PER_SEC;
    let mut state = state_for_syn_cookie(T, true);

    // Two legitimate services at 0.75*T each (total 1.5*T < 8*T) stay admitted.
    for s in 0..2u8 {
        let dst = Ipv4Addr::new(198, 51, 100, s + 1);
        for k in 0..15u16 {
            let pkt = syn_pkt_20061(Ipv4Addr::new(192, 0, 2, 10), dst, 30000 + k, 443);
            assert_eq!(
                state.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false),
                ScreenVerdict::Pass
            );
        }
    }

    // Validate one client via standby cookie ACK.
    let client_src = Ipv4Addr::new(203, 0, 113, 42);
    let client_dst = Ipv4Addr::new(198, 51, 100, 50);
    let syn = syn_pkt_20061(client_src, client_dst, 41000, 443);
    let codec = SynCookieCodec::new([0x5au8; 16]);
    let cookie = codec.mint_isn(
        SynCookieTuple::from_packet(&syn),
        syn_cookie_zone_tag("untrust"),
        41,
        syn.tcp_mss,
    );
    let mut ack = syn.clone();
    ack.tcp_flags = TCP_ACK;
    ack.tcp_ack = cookie.wrapping_add(1);
    assert_eq!(
        state.validate_syn_cookie_ack_on_session_miss("untrust", 1, &ack, now_ns, now_secs),
        SynCookieAckVerdict::Validated
    );

    // Exhaust the 8*T zone ceiling with spread SYNs.
    for i in 0..(8 * T + 50) {
        let pkt = syn_pkt_20061(
            Ipv4Addr::new(192, 0, 2, (i % 250 + 1) as u8),
            Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8),
            42000,
            2000u16.wrapping_add(i as u16),
        );
        let _ = state.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false);
    }

    // Validated client keeps SynCookieBypass even while zone ceiling is active.
    let retry_syn = syn_pkt_20061(client_src, client_dst, 41001, 443);
    assert_eq!(
        state.check_packet_with_zone_id_opts("untrust", 1, &retry_syn, now_ns, now_secs, false),
        ScreenVerdict::SynCookieBypass
    );
}

#[test]
fn syn_zone_ceiling_not_drained_by_drop_src_in_cookie_on_or_off_20061() {
    const T: u32 = 5; // 8*T = 40 zone-wide ceiling
    const S: u32 = 2; // single source capped at 2 SYN/s
    let now_secs = 400u64;
    let now_ns = now_secs * NANOS_PER_SEC;

    for syn_cookie in [false, true] {
        let mut p = ScreenProfile::default();
        p.syn_flood_threshold = T;
        p.syn_flood_src_threshold = S;
        p.syn_cookie = syn_cookie;
        let mut state = ScreenState::new();
        let mut profiles = FxHashMap::default();
        profiles.insert("untrust".to_string(), p);
        state.update_profiles(profiles);
        state.update_syn_cookie_master_key(Some([0x5au8; 16]));
        state.set_syn_cookie_full_epoch_for_test(41);

        // One attacker sends 200 SYNs across 50 destinations: only 2 admit, 198 DropSrc.
        let attacker = Ipv4Addr::new(192, 0, 2, 99);
        let mut attacker_pass = 0u32;
        let mut attacker_drop = 0u32;
        for i in 0..200u16 {
            let dst = Ipv4Addr::new(198, 51, 100, (i % 50 + 1) as u8);
            let pkt = syn_pkt_20061(attacker, dst, 30000 + i, 443);
            match state.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false)
            {
                ScreenVerdict::Pass => attacker_pass += 1,
                ScreenVerdict::Drop("syn-flood") => attacker_drop += 1,
                other => panic!("unexpected verdict (syn_cookie={syn_cookie}): {other:?}"),
            }
        }
        assert_eq!(attacker_pass, S);
        assert_eq!(attacker_drop, 200 - S);

        // Clean sources must still see the full remaining zone budget (8*T - S = 38),
        // proving DropSrc rejects never committed syn_zone_bucket tokens.
        let mut clean_admitted = 0u32;
        for c in 0..(8 * T - S) {
            let src = Ipv4Addr::new(203, 0, 113, (c + 1) as u8);
            let dst = Ipv4Addr::new(198, 51, 200, (c + 1) as u8);
            let pkt = syn_pkt_20061(src, dst, 40000, 443);
            if matches!(
                state.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false),
                ScreenVerdict::Pass
            ) {
                clean_admitted += 1;
            }
        }
        if !syn_cookie {
            assert_eq!(
                clean_admitted,
                8 * T - S,
                "cookie-OFF DropSrc must not drain syn_zone_bucket"
            );
        } else {
            // In cookie-ON mode with S=2, syn_src_saturation_ceiling(2)=32 may
            // kick in before 38, so verify at least 10 clean sources pass (well
            // above 0 which would happen if 198 DropSrc had drained the 40-token bucket).
            assert!(
                clean_admitted >= 10,
                "cookie-ON DropSrc must not drain syn_zone_bucket (got {clean_admitted})"
            );
        }
    }
}

#[test]
fn syn_zone_ceiling_does_not_poison_per_dst_map_or_zone_latch_20061() {
    const T: u32 = 10;
    let now_secs = 500u64;
    let now_ns = now_secs * NANOS_PER_SEC;
    let mut state = state_for_syn_cookie(T, true);

    // 1. Genuinely flood one victim past per-key T so it enters syn_cookie_active_per_dst.
    let victim_dst = Ipv4Addr::new(198, 51, 100, 1);
    for i in 0..=(T + 2) {
        let pkt = syn_pkt_20061(Ipv4Addr::new(192, 0, 2, (i + 1) as u8), victim_dst, 40000, 443);
        let _ = state.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false);
    }

    // 2. Blast 5,000 distinct bogus destinations (> 4096 BoundedDstTtlMap cap)
    //    at 1 SYN each to trigger zone_over_ceiling thousands of times.
    let mut last_challenge = None;
    let mut last_syn = None;
    for i in 0..5_000u32 {
        let src = Ipv4Addr::new(10, 0, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
        let dst = Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8 + 10, (i & 0xff) as u8);
        let dport = 1000 + (i % 1000) as u16;
        let pkt = syn_pkt_20061(src, dst, 41000, dport);
        if let ScreenVerdict::SynCookieChallenge(ch) =
            state.check_packet_with_zone_id_opts("untrust", 1, &pkt, now_ns, now_secs, false)
        {
            last_challenge = Some(ch);
            last_syn = Some(pkt);
        }
    }
    let ch = last_challenge.expect("spread flood must mint zone-ceiling challenges");
    let challenged_syn = last_syn.unwrap();

    // 3. Valid returning ACK for a zone-ceiling challenge STILL validates via standby.
    let mut valid_ack = challenged_syn.clone();
    valid_ack.tcp_flags = TCP_ACK;
    valid_ack.tcp_ack = ch.cookie_isn.wrapping_add(1);
    assert_eq!(
        state.validate_syn_cookie_ack_on_session_miss("untrust", 1, &valid_ack, now_ns, now_secs),
        SynCookieAckVerdict::Validated,
        "returning ACK for a zone-ceiling challenge must validate via standby"
    );

    // 4. The single-SYN bogus destination was NOT poisoned into locally-active state
    //    (invalid ACK stays fail-open NotApplicable, never Invalid).
    let mut bogus_ack = challenged_syn;
    bogus_ack.tcp_flags = TCP_ACK;
    bogus_ack.tcp_ack = 0xdead_beef;
    assert_eq!(
        state.validate_syn_cookie_ack_on_session_miss("untrust", 1, &bogus_ack, now_ns, now_secs),
        SynCookieAckVerdict::NotApplicable,
        "zone-ceiling challenge must not poison per-dst active table for 1-SYN destinations"
    );

    // 5. The genuinely flooded victim was NOT evicted from the 4096-entry per-dst table.
    let mut victim_bad_ack =
        syn_pkt_20061(Ipv4Addr::new(203, 0, 113, 55), victim_dst, 51234, 443);
    victim_bad_ack.tcp_flags = TCP_ACK;
    victim_bad_ack.tcp_ack = 0xdead_beef;
    assert_eq!(
        state.validate_syn_cookie_ack_on_session_miss(
            "untrust",
            1,
            &victim_bad_ack,
            now_ns,
            now_secs
        ),
        SynCookieAckVerdict::Invalid,
        "5000 spread SYNs must not evict genuinely flooded victim from syn_cookie_active_per_dst"
    );
}
