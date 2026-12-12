// #16009: execute the XDP shim's exact `host_screen.rs` predicates, IPv4
// options TLV scanner, and IPv6 extension-header screen scanner on the host,
// sweeping against the live `userspace-dp/src/screen/` worker stage-10 oracle.

#[path = "../../../../userspace-xdp/src/host_screen.rs"]
mod shim_host_screen;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use shim_host_screen::{
    HOST_SCREEN_ALARM_ONLY, HOST_SCREEN_ALL_CHECKS, HOST_SCREEN_CONSERVATIVE_DEFAULT,
    HOST_SCREEN_FIN_NO_ACK, HOST_SCREEN_ICMP_FRAG, HOST_SCREEN_NO_FLAG, HOST_SCREEN_PING_DEATH,
    HOST_SCREEN_SOURCE_ROUTE, HOST_SCREEN_SYN_FIN, HOST_SCREEN_SYN_FRAG, HOST_SCREEN_TEARDROP,
    HOST_SCREEN_WINNUKE, HostScreenDisposition, HostScreenFacts, IPV4_OPT_SCAN_MALFORMED,
    IPV4_OPT_SCAN_SOURCE_ROUTE, host_malformed_disposition, host_malformed_verdict,
    ipv4_facts_from_hdr, ipv6_facts_from_scan, scan_ipv4_options_raw, scan_ipv6_ext_chain_raw,
};

use crate::screen::{ScreenProfile, ScreenState, ScreenVerdict, extract_screen_info};

const ETH_LEN: usize = 14;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_AH: u8 = 51;
const PROTO_ICMPV6: u8 = 58;
const SHIM_PROTO_FRAGMENT_NO_L4: u8 = 255;

fn profile_from_mask(mask: u16) -> ScreenProfile {
    ScreenProfile {
        ping_death: (mask & HOST_SCREEN_PING_DEATH) != 0,
        teardrop: (mask & HOST_SCREEN_TEARDROP) != 0,
        icmp_fragment: (mask & HOST_SCREEN_ICMP_FRAG) != 0,
        syn_frag: (mask & HOST_SCREEN_SYN_FRAG) != 0,
        source_route: (mask & HOST_SCREEN_SOURCE_ROUTE) != 0,
        syn_fin: (mask & HOST_SCREEN_SYN_FIN) != 0,
        no_flag: (mask & HOST_SCREEN_NO_FLAG) != 0,
        fin_no_ack: (mask & HOST_SCREEN_FIN_NO_ACK) != 0,
        winnuke: (mask & HOST_SCREEN_WINNUKE) != 0,
        alarm_without_drop: (mask & HOST_SCREEN_ALARM_ONLY) != 0,
        ..ScreenProfile::default()
    }
}

fn worker_stage10_verdict(
    frame: &[u8],
    addr_family: u8,
    parsed_proto: u8,
    tcp_flags: u8,
    dst_port: u16,
    mask: u16,
) -> (HostScreenDisposition, bool) {
    let src_ip = if addr_family == libc::AF_INET as u8 {
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))
    } else {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10))
    };
    let dst_ip = if addr_family == libc::AF_INET as u8 {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
    } else {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))
    };
    let extracted = extract_screen_info(
        frame,
        addr_family,
        parsed_proto,
        tcp_flags,
        frame.len() as u16,
        src_ip,
        dst_ip,
        40000,
        dst_port,
        ETH_LEN,
    );
    let Ok(info) = extracted else {
        // Extractor error: worker fails closed whenever screen state is present.
        return (HostScreenDisposition::Drop, true);
    };
    let mut state = ScreenState::new();
    let mut profiles = rustc_hash::FxHashMap::default();
    profiles.insert("trust".to_string(), profile_from_mask(mask));
    state.update_profiles(profiles);
    let disp = match state.check_packet("trust", &info, 1000) {
        ScreenVerdict::Pass | ScreenVerdict::SynCookieBypass => HostScreenDisposition::Pass,
        ScreenVerdict::Drop(_) if state.alarm_without_drop("trust") => HostScreenDisposition::Alarm,
        ScreenVerdict::Drop(_) | ScreenVerdict::SynCookieChallenge(_) => {
            HostScreenDisposition::Drop
        }
    };
    (disp, false)
}

fn worker_stage10_drops(
    frame: &[u8],
    addr_family: u8,
    parsed_proto: u8,
    tcp_flags: u8,
    dst_port: u16,
    mask: u16,
) -> (bool, bool) {
    let (disp, err) = worker_stage10_verdict(
        frame,
        addr_family,
        parsed_proto,
        tcp_flags,
        dst_port,
        mask & !HOST_SCREEN_ALARM_ONLY,
    );
    (disp == HostScreenDisposition::Drop, err)
}

fn build_v4_frame(
    opts: &[u8],
    total_len: u16,
    frag_field: u16,
    proto: u8,
    payload: &[u8],
) -> Vec<u8> {
    assert_eq!(opts.len() % 4, 0);
    let ihl = (20 + opts.len()) / 4;
    let mut frame = vec![0u8; ETH_LEN + 20 + opts.len() + payload.len()];
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[ETH_LEN] = 0x40 | (ihl as u8);
    frame[ETH_LEN + 2..ETH_LEN + 4].copy_from_slice(&total_len.to_be_bytes());
    frame[ETH_LEN + 6..ETH_LEN + 8].copy_from_slice(&frag_field.to_be_bytes());
    frame[ETH_LEN + 8] = 64;
    frame[ETH_LEN + 9] = proto;
    frame[ETH_LEN + 12..ETH_LEN + 16].copy_from_slice(&[198, 51, 100, 10]);
    frame[ETH_LEN + 16..ETH_LEN + 20].copy_from_slice(&[192, 0, 2, 1]);
    frame[ETH_LEN + 20..ETH_LEN + 20 + opts.len()].copy_from_slice(opts);
    frame[ETH_LEN + 20 + opts.len()..].copy_from_slice(payload);
    frame
}

fn build_v6_frame(payload_len: u16, first_nh: u8, body: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; ETH_LEN + 40 + body.len()];
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[ETH_LEN] = 0x60;
    frame[ETH_LEN + 4..ETH_LEN + 6].copy_from_slice(&payload_len.to_be_bytes());
    frame[ETH_LEN + 6] = first_nh;
    frame[ETH_LEN + 7] = 64;
    frame[ETH_LEN + 8..ETH_LEN + 24]
        .copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10).octets());
    frame[ETH_LEN + 24..ETH_LEN + 40]
        .copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    frame[ETH_LEN + 40..].copy_from_slice(body);
    frame
}

fn tcp_hdr(src_port: u16, dst_port: u16, flags: u8) -> [u8; 20] {
    let mut h = [0u8; 20];
    h[0..2].copy_from_slice(&src_port.to_be_bytes());
    h[2..4].copy_from_slice(&dst_port.to_be_bytes());
    h[12] = 5 << 4;
    h[13] = flags;
    h
}

fn eval_shim_v4(frame: &[u8], parsed_proto: u8, tcp_flags: u8, tcp_flags_unknown: bool, dst_port: u16) -> HostScreenFacts {
    let data = frame.as_ptr() as usize;
    let data_end = data + frame.len();
    let ihl = ((frame[ETH_LEN] & 0x0f) as u32) * 4;
    let total_len = u16::from_be_bytes([frame[ETH_LEN + 2], frame[ETH_LEN + 3]]) as u32;
    let frag_field = u16::from_be_bytes([frame[ETH_LEN + 6], frame[ETH_LEN + 7]]);
    let wire_proto = frame[ETH_LEN + 9];
    let opt_scan = if ihl > 20 {
        unsafe { scan_ipv4_options_raw(data, data_end, ETH_LEN + 20, (ihl - 20) as usize) }
    } else {
        0
    };
    let v4_flags_in_capture = frame.len() >= ETH_LEN + (ihl as usize) + 14;
    ipv4_facts_from_hdr(
        ihl,
        total_len,
        frag_field,
        wire_proto,
        opt_scan,
        parsed_proto,
        tcp_flags,
        tcp_flags_unknown,
        v4_flags_in_capture,
        dst_port,
    )
}

fn eval_shim_v6(frame: &[u8], parsed_proto: u8, tcp_flags: u8, dst_port: u16) -> HostScreenFacts {
    let data = frame.as_ptr() as usize;
    let data_end = data + frame.len();
    let payload_len = u16::from_be_bytes([frame[ETH_LEN + 4], frame[ETH_LEN + 5]]);
    let first_nh = frame[ETH_LEN + 6];
    let has_ext = matches!(first_nh, 0 | 43 | 44 | 51 | 59 | 60 | 135 | 139 | 140 | 253 | 254);
    let scan = if has_ext {
        unsafe { scan_ipv6_ext_chain_raw(data, data_end, ETH_LEN, payload_len, first_nh) }
    } else {
        0
    };
    ipv6_facts_from_scan(scan, first_nh, has_ext, parsed_proto, tcp_flags, false, dst_port)
}

#[test]
fn conservative_default_matches_worker_screen_profile_16009() {
    let worker = ScreenProfile::conservative_default();
    let from_shim = profile_from_mask(HOST_SCREEN_CONSERVATIVE_DEFAULT);
    assert_eq!(from_shim.ping_death, worker.ping_death);
    assert_eq!(from_shim.teardrop, worker.teardrop);
    assert_eq!(from_shim.icmp_fragment, worker.icmp_fragment);
    assert!(!worker.icmp_fragment, "conservative_default must leave icmp_fragment off");
    assert_eq!(from_shim.syn_frag, worker.syn_frag);
    assert_eq!(from_shim.source_route, worker.source_route);
    assert_eq!(from_shim.syn_fin, worker.syn_fin);
    assert_eq!(from_shim.no_flag, worker.no_flag);
    assert_eq!(from_shim.fin_no_ack, worker.fin_no_ack);
    assert_eq!(from_shim.winnuke, worker.winnuke);
}

#[test]
fn tcp_flag_128_matrix_and_ecn_controls_match_worker_oracle_16009() {
    // 4 isolated Q1 shapes × 16 enable/disable masks × 2 address families = 128 outcomes.
    let shapes: [(&str, u8, u16, u16); 4] = [
        ("syn_fin_ack", 0x13, 443, HOST_SCREEN_SYN_FIN),
        ("no_flag", 0x00, 443, HOST_SCREEN_NO_FLAG),
        ("fin_no_ack", 0x01, 443, HOST_SCREEN_FIN_NO_ACK),
        ("winnuke_urg_ack_139", 0x30, 139, HOST_SCREEN_WINNUKE),
    ];
    let q1_bits = [
        HOST_SCREEN_SYN_FIN,
        HOST_SCREEN_NO_FLAG,
        HOST_SCREEN_FIN_NO_ACK,
        HOST_SCREEN_WINNUKE,
    ];

    let mut total_outcomes = 0usize;
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        for &(name, flags, dst_port, expected_bit) in &shapes {
            let tcp = tcp_hdr(40000, dst_port, flags);
            let frame = if family == libc::AF_INET as u8 {
                build_v4_frame(&[], 40, 0, PROTO_TCP, &tcp)
            } else {
                build_v6_frame(20, PROTO_TCP, &tcp)
            };
            let facts = if family == libc::AF_INET as u8 {
                eval_shim_v4(&frame, PROTO_TCP, flags, false, dst_port)
            } else {
                eval_shim_v6(&frame, PROTO_TCP, flags, dst_port)
            };
            let trips = host_malformed_verdict(&facts);
            assert_eq!(trips, expected_bit, "family={family} shape={name} must trip only its own bit");
            assert!(!facts.has_parse_error());

            for combo in 0u16..16 {
                let mut mask = 0u16;
                for (i, bit) in q1_bits.iter().enumerate() {
                    if (combo & (1 << i)) != 0 {
                        mask |= *bit;
                    }
                }
                let disp = host_malformed_disposition(true, true, true, mask, trips, false);
                let shim_drop = disp == HostScreenDisposition::Drop;
                let (worker_drop, _) =
                    worker_stage10_drops(&frame, family, PROTO_TCP, flags, dst_port, mask);
                assert_eq!(
                    shim_drop, worker_drop,
                    "family={family} shape={name} mask={mask:#06x} diverged from worker oracle"
                );
                assert_eq!(
                    shim_drop,
                    (mask & expected_bit) != 0,
                    "family={family} shape={name} mask={mask:#06x} must depend solely on its own bit"
                );
                // Alarm-without-drop parity against live worker ScreenVerdict::Alarm.
                let alarm_mask = mask | HOST_SCREEN_ALARM_ONLY;
                let shim_alarm_disp = host_malformed_disposition(true, true, true, alarm_mask, trips, false);
                let (worker_alarm_disp, _) =
                    worker_stage10_verdict(&frame, family, PROTO_TCP, flags, dst_port, alarm_mask);
                assert_eq!(
                    shim_alarm_disp, worker_alarm_disp,
                    "family={family} shape={name} alarm_mask={alarm_mask:#06x} diverged from worker Alarm oracle"
                );
                total_outcomes += 1;
            }
        }
    }
    assert_eq!(total_outcomes, 128);

    // #19471 ECN-only null-scan shapes (ECE=0x40, CWR=0x80, ECE|CWR=0xC0) must trip NO_FLAG.
    for ecn_flags in [0x40u8, 0x80, 0xC0] {
        let tcp = tcp_hdr(40000, 443, ecn_flags);
        let f4 = build_v4_frame(&[], 40, 0, PROTO_TCP, &tcp);
        let f6 = build_v6_frame(20, PROTO_TCP, &tcp);
        let t4 = host_malformed_verdict(&eval_shim_v4(&f4, PROTO_TCP, ecn_flags, false, 443));
        let t6 = host_malformed_verdict(&eval_shim_v6(&f6, PROTO_TCP, ecn_flags, 443));
        assert_eq!(t4, HOST_SCREEN_NO_FLAG, "v4 ECN-only {ecn_flags:#x} must trip NO_FLAG (#19471)");
        assert_eq!(t6, HOST_SCREEN_NO_FLAG, "v6 ECN-only {ecn_flags:#x} must trip NO_FLAG (#19471)");
        let (w4, _) = worker_stage10_drops(&f4, libc::AF_INET as u8, PROTO_TCP, ecn_flags, 443, HOST_SCREEN_NO_FLAG);
        let (w6, _) = worker_stage10_drops(&f6, libc::AF_INET6 as u8, PROTO_TCP, ecn_flags, 443, HOST_SCREEN_NO_FLAG);
        assert!(w4 && w6);
    }

    // Normal ECN TCP combinations (SYN|ECE|CWR=0xC2, SYN|ACK|ECE=0x52, ACK|ECE=0x50)
    // and normal FIN|ACK (0x11) must PASS both shim and worker oracle (#19471).
    for (label, flags) in [
        ("SYN|ECE|CWR", 0xC2u8),
        ("SYN|ACK|ECE", 0x52u8),
        ("ACK|ECE", 0x50u8),
        ("FIN|ACK", 0x11u8),
    ] {
        let tcp = tcp_hdr(40000, 443, flags);
        let f4 = build_v4_frame(&[], 40, 0, PROTO_TCP, &tcp);
        let f6 = build_v6_frame(20, PROTO_TCP, &tcp);
        assert_eq!(host_malformed_verdict(&eval_shim_v4(&f4, PROTO_TCP, flags, false, 443)), 0, "v4 {label} must pass");
        assert_eq!(host_malformed_verdict(&eval_shim_v6(&f6, PROTO_TCP, flags, 443)), 0, "v6 {label} must pass");
        assert_eq!(
            worker_stage10_verdict(&f4, libc::AF_INET as u8, PROTO_TCP, flags, 443, HOST_SCREEN_ALL_CHECKS),
            (HostScreenDisposition::Pass, false),
            "v4 worker oracle {label} must pass"
        );
        assert_eq!(
            worker_stage10_verdict(&f6, libc::AF_INET6 as u8, PROTO_TCP, flags, 443, HOST_SCREEN_ALL_CHECKS),
            (HostScreenDisposition::Pass, false),
            "v6 worker oracle {label} must pass"
        );
    }

    // Negative controls: whole SYN, first-frag ACK, non-first-frag SYN payload, URG|ACK to 443.
    let syn = tcp_hdr(40000, 443, 0x02);
    let whole_syn = build_v4_frame(&[], 40, 0, PROTO_TCP, &syn);
    assert_eq!(host_malformed_verdict(&eval_shim_v4(&whole_syn, PROTO_TCP, 0x02, false, 443)), 0);

    let ack = tcp_hdr(40000, 443, 0x10);
    let first_frag_ack = build_v4_frame(&[], 44, 0x2000, PROTO_TCP, &[&ack[..], &[0u8; 4]].concat());
    assert_eq!(host_malformed_verdict(&eval_shim_v4(&first_frag_ack, PROTO_TCP, 0x10, false, 443)), 0);

    let non_first_syn = build_v4_frame(&[], 44, 0x0003, PROTO_TCP, &[&syn[..], &[0u8; 4]].concat());
    assert_eq!(
        host_malformed_verdict(&eval_shim_v4(&non_first_syn, SHIM_PROTO_FRAGMENT_NO_L4, 0x02, false, 443)),
        0
    );

    let urg_443 = tcp_hdr(40000, 443, 0x30);
    let urg_frame = build_v4_frame(&[], 40, 0, PROTO_TCP, &urg_443);
    assert_eq!(host_malformed_verdict(&eval_shim_v4(&urg_frame, PROTO_TCP, 0x30, false, 443)), 0);

    // Known SYN first fragment (24B L4, multiple of 8): trips ONLY SYN_FRAG.
    let syn_first_payload = [&syn[..], &[0u8; 4]].concat();
    let syn_first = build_v4_frame(&[], 44, 0x2000, PROTO_TCP, &syn_first_payload);
    let syn_first_trips = host_malformed_verdict(&eval_shim_v4(&syn_first, PROTO_TCP, 0x02, false, 443));
    assert_eq!(syn_first_trips, HOST_SCREEN_SYN_FRAG);
    let (w_drop, _) = worker_stage10_drops(&syn_first, libc::AF_INET as u8, PROTO_TCP, 0x02, 443, HOST_SCREEN_SYN_FRAG);
    assert!(w_drop);
}

#[test]
fn ipv4_options_tlv_and_malformed_ordering_match_worker_16009() {
    let payload = tcp_hdr(40000, 443, 0x10);

    // Benign Router-Alert option (kind=148, len=4, val=0x0000) -> clean.
    let f_ra = build_v4_frame(&[148, 4, 0, 0], 44, 0, PROTO_TCP, &payload);
    let facts_ra = eval_shim_v4(&f_ra, PROTO_TCP, 0x10, false, 443);
    assert_eq!(host_malformed_verdict(&facts_ra), 0);
    assert!(!facts_ra.has_parse_error());
    assert_eq!(worker_stage10_drops(&f_ra, libc::AF_INET as u8, PROTO_TCP, 0x10, 443, HOST_SCREEN_ALL_CHECKS), (false, false));

    // Well-formed LSRR (131, len=7, ptr=4, addr=1.2.3.4, EOOL) -> SOURCE_ROUTE.
    let f_lsrr = build_v4_frame(&[131, 7, 4, 1, 2, 3, 4, 0], 48, 0, PROTO_TCP, &payload);
    let facts_lsrr = eval_shim_v4(&f_lsrr, PROTO_TCP, 0x10, false, 443);
    assert_eq!(host_malformed_verdict(&facts_lsrr), HOST_SCREEN_SOURCE_ROUTE);
    assert!(!facts_lsrr.has_parse_error());
    assert_eq!(worker_stage10_drops(&f_lsrr, libc::AF_INET as u8, PROTO_TCP, 0x10, 443, HOST_SCREEN_SOURCE_ROUTE), (true, false));
    assert_eq!(worker_stage10_drops(&f_lsrr, libc::AF_INET as u8, PROTO_TCP, 0x10, 443, 0), (false, false));

    // Well-formed SSRR (137, len=7, ptr=4, addr=1.2.3.4, NOP) -> SOURCE_ROUTE.
    let f_ssrr = build_v4_frame(&[137, 7, 4, 1, 2, 3, 4, 1], 48, 0, PROTO_TCP, &payload);
    let facts_ssrr = eval_shim_v4(&f_ssrr, PROTO_TCP, 0x10, false, 443);
    assert_eq!(host_malformed_verdict(&facts_ssrr), HOST_SCREEN_SOURCE_ROUTE);
    assert!(!facts_ssrr.has_parse_error());

    // #4543 malformed option BEFORE LSRR: [kind=0x44, len=0x01] then LSRR -> parse_err, ordinary SR suppressed.
    let f_bad_before = build_v4_frame(&[0x44, 0x01, 131, 7, 4, 1, 2, 3, 4, 0, 0, 0], 52, 0, PROTO_TCP, &payload);
    let facts_bb = eval_shim_v4(&f_bad_before, PROTO_TCP, 0x10, false, 443);
    assert!(facts_bb.malformed_ipv4_options);
    assert!(facts_bb.has_parse_error());
    assert_eq!(host_malformed_verdict(&facts_bb), 0);
    assert_eq!(worker_stage10_drops(&f_bad_before, libc::AF_INET as u8, PROTO_TCP, 0x10, 443, 0), (true, true));

    // #15947 valid LSRR followed by malformed TLV [0x44, 0x01] -> keep walking, parse_err!
    let f_bad_after = build_v4_frame(&[131, 7, 4, 1, 2, 3, 4, 0x44, 0x01, 0, 0, 0], 52, 0, PROTO_TCP, &payload);
    let facts_ba = eval_shim_v4(&f_bad_after, PROTO_TCP, 0x10, false, 443);
    assert!(facts_ba.malformed_ipv4_options);
    assert!(facts_ba.has_parse_error());
    assert_eq!(host_malformed_verdict(&facts_ba), 0);
    assert_eq!(worker_stage10_drops(&f_bad_after, libc::AF_INET as u8, PROTO_TCP, 0x10, 443, 0), (true, true));

    // Truncated LSRR (len=2 < 3) -> malformed.
    let f_short_lsrr = build_v4_frame(&[131, 2, 0, 0], 44, 0, PROTO_TCP, &payload);
    let data = f_short_lsrr.as_ptr() as usize;
    let res = unsafe { scan_ipv4_options_raw(data, data + f_short_lsrr.len(), ETH_LEN + 20, 4) };
    assert_eq!(res, IPV4_OPT_SCAN_MALFORMED);
    assert_ne!(res, IPV4_OPT_SCAN_SOURCE_ROUTE);
}

#[test]
fn ipv6_ext_chain_atomic_duplicate_rh_and_ah_match_worker_16009() {
    let ack = tcp_hdr(40000, 443, 0x10);

    // 1. Atomic fragment (offset=0, M=0) -> NOT a fragment, passes all checks.
    let mut atomic_body = vec![PROTO_ICMPV6, 0, 0, 0, 0, 0, 0, 1];
    atomic_body.extend_from_slice(&[128, 0, 0, 0, 0, 1, 0, 1]);
    let f_atomic = build_v6_frame(atomic_body.len() as u16, 44, &atomic_body);
    let facts_atomic = eval_shim_v6(&f_atomic, PROTO_ICMPV6, 0, 0);
    assert!(!facts_atomic.is_fragment);
    assert_eq!(host_malformed_verdict(&facts_atomic), 0);
    assert_eq!(worker_stage10_drops(&f_atomic, libc::AF_INET6 as u8, PROTO_ICMPV6, 0, 0, HOST_SCREEN_ALL_CHECKS), (false, false));

    // 2. [Atomic][Non-atomic off=8, M=0, nh=58] -> non-atomic governs, trips ICMP_FRAG.
    let mut atom_then_real = vec![44, 0, 0, 0, 0, 0, 0, 1];
    atom_then_real.extend_from_slice(&[PROTO_ICMPV6, 0, 0, 0x08, 0, 0, 0, 2]);
    atom_then_real.extend_from_slice(&[0u8; 8]);
    let f_ar = build_v6_frame(atom_then_real.len() as u16, 44, &atom_then_real);
    let facts_ar = eval_shim_v6(&f_ar, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0);
    assert!(facts_ar.is_fragment);
    assert!(!facts_ar.multiple_ipv6_non_atomic);
    assert_eq!(host_malformed_verdict(&facts_ar), HOST_SCREEN_ICMP_FRAG);
    assert_eq!(worker_stage10_drops(&f_ar, libc::AF_INET6 as u8, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0, HOST_SCREEN_ICMP_FRAG), (true, false));

    // 3. #14954: [Non-atomic M=1, off=0][Atomic nh=6][TCP SYN] -> earlier non-atomic preserved, no duplicate error!
    let mut real_then_atom = vec![44, 0, 0, 0x01, 0, 0, 0, 1];
    real_then_atom.extend_from_slice(&[PROTO_TCP, 0, 0, 0, 0, 0, 0, 2]);
    real_then_atom.extend_from_slice(&tcp_hdr(40000, 443, 0x02));
    real_then_atom.extend_from_slice(&[0u8; 4]); // 24B data after frag1 -> 32B total after frag1
    let f_ra = build_v6_frame(real_then_atom.len() as u16, 44, &real_then_atom);
    let facts_ra = eval_shim_v6(&f_ra, PROTO_TCP, 0x02, 443);
    assert!(facts_ra.is_fragment && facts_ra.is_first_fragment);
    assert!(!facts_ra.multiple_ipv6_non_atomic);
    assert_eq!(host_malformed_verdict(&facts_ra), HOST_SCREEN_SYN_FRAG);
    assert_eq!(
        worker_stage10_verdict(&f_ra, libc::AF_INET6 as u8, PROTO_TCP, 0x02, 443, HOST_SCREEN_SYN_FRAG),
        (HostScreenDisposition::Drop, false),
        "worker oracle must agree on [Non-atomic][Atomic][TCP SYN] (#14954)"
    );
    assert_eq!(
        worker_stage10_verdict(&f_ra, libc::AF_INET6 as u8, PROTO_TCP, 0x02, 443, HOST_SCREEN_SYN_FRAG | HOST_SCREEN_ALARM_ONLY),
        (HostScreenDisposition::Alarm, false),
        "worker oracle must Alarm on [Non-atomic][Atomic][TCP SYN] under ALARM_ONLY"
    );

    // 4. #14325: Duplicate non-atomic [M=1, off=0][M=1, off=8, nh=17] -> multiple_ipv6_non_atomic BEFORE break!
    let mut dup_body = vec![44, 0, 0, 0x01, 0, 0, 0, 1];
    dup_body.extend_from_slice(&[PROTO_UDP, 0, 0, 0x09, 0, 0, 0, 2]);
    dup_body.extend_from_slice(&[0u8; 8]); // data_len after frag1 = 16 (multiple of 8)
    let f_dup = build_v6_frame(dup_body.len() as u16, 44, &dup_body);
    let facts_dup = eval_shim_v6(&f_dup, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0);
    assert!(facts_dup.multiple_ipv6_non_atomic);
    assert!(facts_dup.has_parse_error());
    assert_eq!(worker_stage10_drops(&f_dup, libc::AF_INET6 as u8, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0, 0), (true, true));

    // 5. Routing Header types: RH0 & RH1 trip SOURCE_ROUTE; RH2 passes.
    for (rh_type, want_sr) in [(0u8, true), (1, true), (2, false)] {
        let mut rh_body = vec![PROTO_TCP, 0, rh_type, 0, 0, 0, 0, 0];
        rh_body.extend_from_slice(&ack);
        let f_rh = build_v6_frame(rh_body.len() as u16, 43, &rh_body);
        let facts_rh = eval_shim_v6(&f_rh, PROTO_TCP, 0x10, 443);
        let want_trips = if want_sr { HOST_SCREEN_SOURCE_ROUTE } else { 0 };
        assert_eq!(host_malformed_verdict(&facts_rh), want_trips, "RH type={rh_type}");
        assert_eq!(
            worker_stage10_drops(&f_rh, libc::AF_INET6 as u8, PROTO_TCP, 0x10, 443, HOST_SCREEN_SOURCE_ROUTE),
            (want_sr, false)
        );
    }

    // 6. #10729: AH suppresses ICMP-fragment AND TCP-flag screens.
    let mut ah_frag = vec![44, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]; // AH: len=1 => (1+2)*4=12 bytes, nh=44
    ah_frag.extend_from_slice(&[PROTO_ICMPV6, 0, 0, 0x08, 0, 0, 0, 5]);
    ah_frag.extend_from_slice(&[0u8; 8]);
    let f_ah = build_v6_frame(ah_frag.len() as u16, PROTO_AH, &ah_frag);
    let facts_ah = eval_shim_v6(&f_ah, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0);
    assert_eq!(facts_ah.wire_protocol, PROTO_AH);
    assert_eq!(host_malformed_verdict(&facts_ah), 0, "AH must suppress ICMP-frag (#10729)");
    assert_eq!(worker_stage10_drops(&f_ah, libc::AF_INET6 as u8, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0, HOST_SCREEN_ICMP_FRAG), (false, false));

    let mut ah_tcp = vec![PROTO_TCP, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    ah_tcp.extend_from_slice(&tcp_hdr(40000, 443, 0x03)); // SYN+FIN behind AH
    let f_ah_tcp = build_v6_frame(ah_tcp.len() as u16, PROTO_AH, &ah_tcp);
    let facts_ah_tcp = eval_shim_v6(&f_ah_tcp, PROTO_TCP, 0x03, 443);
    assert!(!facts_ah_tcp.tcp_flags_known, "AH must suppress TCP flag screens (#10729)");
    assert_eq!(host_malformed_verdict(&facts_ah_tcp), 0);
    assert_eq!(worker_stage10_drops(&f_ah_tcp, libc::AF_INET6 as u8, PROTO_TCP, 0x03, 443, HOST_SCREEN_SYN_FIN), (false, false));
}

#[test]
fn pod_teardrop_tiny_and_disposition_boundaries_16009() {
    // IPv4 POD boundary: offset_units=0x1FFF => 65528; total_len=28 => 65556 > 65535 (drop).
    // offset_units=0x1FFC => 65504; total_len=31 => 65535 (pass, '>' not '>='); total_len=32 => 65536 (drop).
    let f_pod_exact = build_v4_frame(&[], 31, 0x1FFC, PROTO_UDP, &[0u8; 11]);
    assert_eq!(host_malformed_verdict(&eval_shim_v4(&f_pod_exact, SHIM_PROTO_FRAGMENT_NO_L4, 0, false, 0)), 0);
    assert_eq!(
        worker_stage10_drops(&f_pod_exact, libc::AF_INET as u8, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0, HOST_SCREEN_PING_DEATH),
        (false, false)
    );
    let f_pod_over = build_v4_frame(&[], 32, 0x1FFC, PROTO_UDP, &[0u8; 12]);
    assert_eq!(
        host_malformed_verdict(&eval_shim_v4(&f_pod_over, SHIM_PROTO_FRAGMENT_NO_L4, 0, false, 0)),
        HOST_SCREEN_PING_DEATH
    );
    assert_eq!(
        worker_stage10_drops(&f_pod_over, libc::AF_INET as u8, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0, HOST_SCREEN_PING_DEATH),
        (true, false)
    );

    // IPv4 teardrop boundaries:
    // - #9426 legal 4B last frag (MF=0, off>0): PASS
    let f_legal_last = build_v4_frame(&[], 24, 0x0001, PROTO_UDP, &[0u8; 4]);
    assert_eq!(host_malformed_verdict(&eval_shim_v4(&f_legal_last, SHIM_PROTO_FRAGMENT_NO_L4, 0, false, 0)), 0);
    assert_eq!(
        worker_stage10_drops(&f_legal_last, libc::AF_INET as u8, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0, HOST_SCREEN_TEARDROP),
        (false, false)
    );
    // - #16030 offset-0 MF=1 with 4B payload: DROP teardrop
    let f_td_off0 = build_v4_frame(&[], 24, 0x2000, PROTO_UDP, &[0u8; 4]);
    assert_eq!(
        host_malformed_verdict(&eval_shim_v4(&f_td_off0, SHIM_PROTO_FRAGMENT_NO_L4, 0, false, 0)),
        HOST_SCREEN_TEARDROP
    );
    assert_eq!(
        worker_stage10_drops(&f_td_off0, libc::AF_INET as u8, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0, HOST_SCREEN_TEARDROP),
        (true, false)
    );
    // - #3027 zero-payload last frag: DROP teardrop
    let f_td_zero = build_v4_frame(&[], 20, 0x0001, PROTO_UDP, &[]);
    assert_eq!(
        host_malformed_verdict(&eval_shim_v4(&f_td_zero, SHIM_PROTO_FRAGMENT_NO_L4, 0, false, 0)),
        HOST_SCREEN_TEARDROP
    );
    assert_eq!(
        worker_stage10_drops(&f_td_zero, libc::AF_INET as u8, SHIM_PROTO_FRAGMENT_NO_L4, 0, 0, HOST_SCREEN_TEARDROP),
        (true, false)
    );

    // #16007 IPv4 tiny declared first fragment (8B TCP L4, MF=1): parse_err = true, trips = 0.
    let f_tiny = build_v4_frame(&[], 28, 0x2000, PROTO_TCP, &[0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1]);
    let facts_tiny = eval_shim_v4(&f_tiny, PROTO_TCP, 0, true, 443);
    assert!(facts_tiny.tiny_declared_unknown);
    assert!(facts_tiny.has_parse_error());
    assert_eq!(host_malformed_verdict(&facts_tiny), 0);
    assert_eq!(
        worker_stage10_verdict(&f_tiny, libc::AF_INET as u8, PROTO_TCP, 0, 443, HOST_SCREEN_CONSERVATIVE_DEFAULT | HOST_SCREEN_ALARM_ONLY),
        (HostScreenDisposition::Drop, true),
        "worker oracle must fail-closed Drop on #16007 tiny TCP first fragment even under ALARM_ONLY"
    );

    // Disposition truth table for (zone_known, map_populated, row_present, zone_mask, trips, parse_err):
    // 1. Resolved zone with explicit row: parse_err drops ignoring mask and ALARM_ONLY.
    assert_eq!(host_malformed_disposition(true, true, true, 0, 0, true), HostScreenDisposition::Drop);
    assert_eq!(
        host_malformed_disposition(true, true, true, HOST_SCREEN_CONSERVATIVE_DEFAULT | HOST_SCREEN_ALARM_ONLY, 0, true),
        HostScreenDisposition::Drop
    );
    // 2. Resolved zone, map populated, no row -> genuinely unscreened -> Pass (both parse_err & ordinary).
    assert_eq!(host_malformed_disposition(true, true, false, 0, 0, true), HostScreenDisposition::Pass);
    assert_eq!(host_malformed_disposition(true, true, false, 0, HOST_SCREEN_TEARDROP, false), HostScreenDisposition::Pass);
    // 3. Unresolved zone (!zone_known, e.g. fabric parent / VID-0 / !ZoneSetValidated):
    //    fail-closed on parse_err and HOST_SCREEN_CONSERVATIVE_DEFAULT, pass ICMP_FRAG.
    assert_eq!(
        host_malformed_disposition(false, true, false, 0, 0, true),
        HostScreenDisposition::Drop,
        "unresolved zone with parse_err must fail closed"
    );
    assert_eq!(
        host_malformed_disposition(false, true, false, 0, HOST_SCREEN_TEARDROP, false),
        HostScreenDisposition::Drop,
        "unresolved zone with conservative-default trip must fail closed"
    );
    assert_eq!(
        host_malformed_disposition(false, true, false, 0, HOST_SCREEN_ICMP_FRAG, false),
        HostScreenDisposition::Pass,
        "unresolved zone must not blackhole fragmented ICMP excluded from conservative default"
    );
    // 4. Resolved zone, map NOT yet populated (!map_populated, attach-to-first-sync window):
    //    enforce HOST_SCREEN_CONSERVATIVE_DEFAULT + parse_err fail-closed, pass ICMP_FRAG.
    assert_eq!(
        host_malformed_disposition(true, false, false, 0, 0, true),
        HostScreenDisposition::Drop,
        "unpopulated map with parse_err must fail closed"
    );
    assert_eq!(
        host_malformed_disposition(true, false, false, 0, HOST_SCREEN_TEARDROP, false),
        HostScreenDisposition::Drop,
        "unpopulated map with conservative-default trip must fail closed"
    );
    assert_eq!(
        host_malformed_disposition(true, false, false, 0, HOST_SCREEN_ICMP_FRAG, false),
        HostScreenDisposition::Pass,
        "unpopulated map must not blackhole fragmented ICMP"
    );

    // C22 disclosed short-capture lying-long total_len (60B declared, 8B captured L4):
    // shim suppresses ordinary TCP flag trips (no false NO_FLAG on placeholder 0).
    let f_c22 = build_v4_frame(&[], 60, 0x2000, PROTO_TCP, &[0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 1]);
    let facts_c22 = eval_shim_v4(&f_c22, PROTO_TCP, 0, false, 443);
    assert!(!facts_c22.tiny_declared_unknown);
    assert!(!facts_c22.tcp_flags_known);
    assert_eq!(host_malformed_verdict(&facts_c22), 0);

    // Ordinary per-row disposition truth table.
    assert_eq!(
        host_malformed_disposition(true, true, true, HOST_SCREEN_PING_DEATH, HOST_SCREEN_TEARDROP, false),
        HostScreenDisposition::Pass,
        "unrelated enabled bit passes"
    );
    assert_eq!(
        host_malformed_disposition(true, true, true, HOST_SCREEN_TEARDROP, HOST_SCREEN_TEARDROP, false),
        HostScreenDisposition::Drop,
        "enabled bit without alarm drops"
    );
    assert_eq!(
        host_malformed_disposition(
            true,
            true,
            true,
            HOST_SCREEN_TEARDROP | HOST_SCREEN_ALARM_ONLY,
            HOST_SCREEN_TEARDROP,
            false
        ),
        HostScreenDisposition::Alarm,
        "enabled bit with ALARM_ONLY alarms"
    );
}
