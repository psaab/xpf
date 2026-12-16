//! #20283: SYN-cookie ACK validation contract — wire-epoch prefilter bounds
//! pre-MAC work, standby carries no dead zone-wide limiter while preserving
//! shared per-key failed-attempt state across failover, and active post-MAC
//! budgets separate `Invalid` vs `ActiveBudgetExceeded` without starving valid
//! cookies.

use super::syncookie::syn_cookie_zone_tag;
use super::*;
use std::net::{IpAddr, Ipv4Addr};

fn ack_pkt_20283(src_last: u8, ack_num: u32) -> ScreenPacketInfo {
    ScreenPacketInfo {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        tcp_flags_unknown: false,
        src_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, src_last)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        src_port: 49152,
        dst_port: 443,
        tcp_seq: 2,
        tcp_ack: ack_num,
        tcp_mss: 1460,
        pkt_len: 54,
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
fn syn_cookie_ack_prefilter_and_post_mac_attribution_contract_20283() {
    let mut profile = ScreenProfile::default();
    profile.syn_flood_threshold = 1;
    profile.syn_cookie = true;
    let mut state = ScreenState::new();
    let mut profiles = FxHashMap::default();
    profiles.insert("trust".to_string(), profile);
    state.update_profiles(profiles);
    let key = [0x23u8; 16];
    state.update_syn_cookie_master_key(Some(key));
    state.set_syn_cookie_full_epoch_for_test(41);

    let base_ns = 128 * NANOS_PER_SEC;

    // 1. Wire-epoch prefilter rejects implausible epoch ACKs with ZERO MAC calls.
    let implausible_ack = ack_pkt_20283(
        10,
        (((46u32 & SYN_COOKIE_EPOCH_MASK) << SYN_COOKIE_EPOCH_SHIFT) | 0xbeef).wrapping_add(1),
    );
    for _ in 0..100 {
        assert_eq!(
            state.validate_syn_cookie_ack_on_session_miss("trust", 7, &implausible_ack, base_ns, 128),
            SynCookieAckVerdict::NotApplicable
        );
    }
    assert_eq!(
        state.syn_cookie_mac_evals(),
        0,
        "implausible epoch bits must never invoke SipHash MAC validation"
    );

    // 2. Standby plausible bad ACKs record into the shared per-key failed-attempt
    //    sketch without touching the active zone budget, and still allow valid
    //    cookies to validate.
    let bad_plausible = ack_pkt_20283(
        10,
        (((41u32 & SYN_COOKIE_EPOCH_MASK) << SYN_COOKIE_EPOCH_SHIFT) | 0x1234).wrapping_add(1),
    );
    for _ in 0..SYN_COOKIE_FAILED_ATTEMPT_RATE_LIMIT_PER_SEC {
        assert_eq!(
            state.validate_syn_cookie_ack_on_session_miss("trust", 7, &bad_plausible, base_ns, 128),
            SynCookieAckVerdict::NotApplicable
        );
    }
    assert!(state.syn_cookie_active_ack_untouched("trust"));

    // Fail over to active at the same instant: the key that exhausted its
    // failed-attempt sketch during standby immediately classifies as
    // ActiveBudgetExceeded on its next bad MAC, while a valid cookie for the
    // same key still validates.
    state.force_syn_cookie_active_for_test("trust", 200);
    assert_eq!(
        state.validate_syn_cookie_ack_on_session_miss("trust", 7, &bad_plausible, base_ns, 128),
        SynCookieAckVerdict::ActiveBudgetExceeded,
        "standby failed-attempt history must survive transition to active"
    );

    let codec = SynCookieCodec::new(key);
    let valid_isn = codec.mint_isn(
        SynCookieTuple::from_packet(&bad_plausible),
        syn_cookie_zone_tag("trust"),
        41,
        1460,
    );
    let valid_ack = ack_pkt_20283(10, valid_isn.wrapping_add(1));
    assert_eq!(
        state.validate_syn_cookie_ack_on_session_miss("trust", 7, &valid_ack, base_ns, 128),
        SynCookieAckVerdict::Validated,
        "post-MAC budgets must never starve a valid returning cookie"
    );
}
