use super::bond::{BondTable, bond_flow_hash_frame};
use super::lacp::{
    AGGREGATE_WAIT_NS, DEFAULT_LACP_PRIORITY, ETHERTYPE_SLOW_PROTOCOLS, FAST_PERIODIC_NS,
    LACP_FRAME_LEN, LONG_TIMEOUT_NS, LacpAggregator, LacpConfig, LacpInfo, LacpMuxState,
    LacpParseError, LacpPdu, LacpPortConfig, LacpRxState, LacpSelected, LacpState, REFUSE_WAIT_NS,
    SHORT_TIMEOUT_NS, SLOW_PROTOCOLS_MAC, SUBTYPE_LACP, SUBTYPE_MARKER, build_marker_response,
    encode_lacpdu, is_slow_protocol_frame, parse_lacpdu,
};
use super::lacp_runtime::{SLOW_PER_PORT_PER_TICK, SlowRxRing};
use super::runtime::{PktIoRuntime, RuntimeBondConfig};
use crate::afxdp::bond_stage::{
    BondRxOutcome, test_resolve_bond_tx_ifindex, test_stage_bond_rx_gate,
};
use std::sync::Arc;

const SEC: u64 = 1_000_000_000;

fn make_agg(sys_byte: u8, key: u16, passive: bool, fast: bool, ports: &[u16]) -> LacpAggregator {
    let mut agg = LacpAggregator::new(LacpConfig {
        system: [0x02, 0x00, 0x00, 0x00, 0x00, sys_byte],
        system_priority: DEFAULT_LACP_PRIORITY,
        key,
        passive,
        fast,
    });
    for &p in ports {
        agg.add_port(LacpPortConfig {
            id: p,
            number: p + 1,
            priority: DEFAULT_LACP_PRIORITY,
            mac: [0x02, 0x00, 0x00, 0x00, sys_byte, p as u8],
        });
    }
    agg
}

/// Runs a back-to-back link pair between `a` and `b` in 100ms steps up to `steps`.
fn drive_pair(
    a: &mut LacpAggregator,
    b: &mut LacpAggregator,
    start_ns: u64,
    steps: usize,
    step_ns: u64,
    mut drop_fn: impl FnMut(bool, u16, usize) -> bool,
) -> u64 {
    let mut now = start_ns;
    for step in 0..steps {
        a.advance(now);
        b.advance(now);
        let from_a = a.drain_tx();
        let from_b = b.drain_tx();
        for f in from_a {
            if !drop_fn(true, f.port_id, step) {
                b.receive(f.port_id, &f.data, now);
            }
        }
        for f in from_b {
            if !drop_fn(false, f.port_id, step) {
                a.receive(f.port_id, &f.data, now);
            }
        }
        now += step_ns;
    }
    now
}

fn ipv4_tcp_frame(src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
    let mut f = vec![0u8; 54];
    f[0..6].copy_from_slice(&[0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01]);
    f[6..12].copy_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    f[14] = 0x45; // IPv4, IHL=5
    f[23] = 6; // TCP
    f[26..30].copy_from_slice(&src_ip);
    f[30..34].copy_from_slice(&dst_ip);
    f[34..36].copy_from_slice(&src_port.to_be_bytes());
    f[36..38].copy_from_slice(&dst_port.to_be_bytes());
    f
}

#[test]
fn lacp_pdu_codec_and_marker_responder_20932() {
    let pdu = LacpPdu {
        actor: LacpInfo {
            system_priority: 4096,
            system: [0x02, 0x01, 0x02, 0x03, 0x04, 0x05],
            key: 17,
            port_priority: 32768,
            port: 3,
            state: LacpState::ACTIVITY
                .union(LacpState::TIMEOUT)
                .union(LacpState::AGGREGATION)
                .union(LacpState::SYNCHRONIZATION)
                .union(LacpState::COLLECTING)
                .union(LacpState::DISTRIBUTING),
        },
        partner: LacpInfo {
            system_priority: 32768,
            system: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            key: 9,
            port_priority: 128,
            port: 4,
            state: LacpState::ACTIVITY.union(LacpState::AGGREGATION),
        },
        collector_max_delay: 100,
    };

    let src = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
    let frame = encode_lacpdu(&pdu, src);
    assert_eq!(frame.len(), LACP_FRAME_LEN);
    assert_eq!(&frame[0..6], &SLOW_PROTOCOLS_MAC);
    assert_eq!(&frame[6..12], &src);
    assert_eq!(
        u16::from_be_bytes([frame[12], frame[13]]),
        ETHERTYPE_SLOW_PROTOCOLS
    );
    assert_eq!(frame[14], SUBTYPE_LACP);
    assert!(is_slow_protocol_frame(&frame));
    assert_eq!(pdu.actor.state.format_flags(), "AFGSCD--");

    let decoded = parse_lacpdu(&frame).expect("decode valid LACPDU");
    assert_eq!(decoded, pdu);

    // Version 2+ must still parse as version 1 per IEEE 802.1AX.
    let mut v2 = frame;
    v2[15] = 2;
    assert_eq!(parse_lacpdu(&v2).expect("version 2"), pdu);

    // Version 0, short frame, bad ethertype, malformed TLV must fail closed.
    let mut v0 = frame;
    v0[15] = 0;
    assert_eq!(parse_lacpdu(&v0), Err(LacpParseError::ZeroVersion));
    assert_eq!(parse_lacpdu(&frame[..10]), Err(LacpParseError::ShortFrame));
    let mut bad_et = frame;
    bad_et[12] = 0x08;
    bad_et[13] = 0x00;
    assert_eq!(parse_lacpdu(&bad_et), Err(LacpParseError::NotSlowProtocol));
    let mut bad_tlv = frame;
    bad_tlv[16] = 99;
    assert_eq!(parse_lacpdu(&bad_tlv), Err(LacpParseError::MalformedTlv));

    // Marker Information -> Marker Response.
    let mut marker_req = [0u8; LACP_FRAME_LEN];
    marker_req[0..6].copy_from_slice(&SLOW_PROTOCOLS_MAC);
    marker_req[12..14].copy_from_slice(&ETHERTYPE_SLOW_PROTOCOLS.to_be_bytes());
    marker_req[14] = SUBTYPE_MARKER;
    marker_req[15] = 1; // version
    marker_req[16] = 1; // Marker Information TLV
    marker_req[17] = 16; // length
    marker_req[18..20].copy_from_slice(&0x1234u16.to_be_bytes()); // req port
    marker_req[26..30].copy_from_slice(&0xdead_beefu32.to_be_bytes()); // tx id
    let resp = build_marker_response(&marker_req, src).expect("marker response");
    assert_eq!(&resp[0..6], &SLOW_PROTOCOLS_MAC);
    assert_eq!(&resp[6..12], &src);
    assert_eq!(resp[14], SUBTYPE_MARKER);
    assert_eq!(resp[16], 2); // Marker Response TLV
    assert_eq!(&resp[26..30], &0xdead_beefu32.to_be_bytes());
    // Responding to a Marker Response itself must return None.
    assert!(build_marker_response(&resp, src).is_none());
}

#[test]
fn lacp_active_active_active_passive_and_passive_passive_20932() {
    // Active <-> Passive converges to full collecting + distributing on both ports.
    let mut a = make_agg(1, 10, false, true, &[1, 2]);
    let mut b = make_agg(2, 20, true, true, &[1, 2]);
    for p in [1, 2] {
        a.set_link(p, true, SEC);
        b.set_link(p, true, SEC);
    }
    drive_pair(&mut a, &mut b, SEC, 60, 100_000_000, |_, _, _| false);
    assert_eq!(a.collecting(), vec![1, 2]);
    assert_eq!(a.distributing(), vec![1, 2]);
    assert_eq!(b.collecting(), vec![1, 2]);
    assert_eq!(b.distributing(), vec![1, 2]);

    // Passive <-> Passive stays completely silent and never distributes.
    let mut p1 = make_agg(3, 10, true, true, &[1]);
    let mut p2 = make_agg(4, 20, true, true, &[1]);
    p1.set_link(1, true, SEC);
    p2.set_link(1, true, SEC);
    drive_pair(&mut p1, &mut p2, SEC, 50, 100_000_000, |_, _, _| false);
    assert!(p1.distributing().is_empty());
    assert!(p2.distributing().is_empty());
    assert_eq!(p1.status()[0].tx_pdus, 0);
    assert_eq!(p2.status()[0].tx_pdus, 0);
}

#[test]
fn lacp_converges_under_randomized_pdu_loss_20932() {
    let mut a = make_agg(1, 10, false, true, &[1, 2]);
    let mut b = make_agg(2, 20, false, true, &[1, 2]);
    for p in [1, 2] {
        a.set_link(p, true, SEC);
        b.set_link(p, true, SEC);
    }
    // Deterministic xorshift32 PRNG dropping ~30% of LACPDUs.
    let mut seed: u32 = 0x2093_2abc;
    drive_pair(&mut a, &mut b, SEC, 180, 100_000_000, |_, _, _| {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        (seed % 10) < 3
    });
    assert_eq!(a.distributing(), vec![1, 2]);
    assert_eq!(b.distributing(), vec![1, 2]);
}

#[test]
fn lacp_live_mode_fast_to_slow_preserves_healthy_bundle_and_timeout_expiry_20932() {
    let mut a = make_agg(1, 10, false, true, &[1]);
    let mut b = make_agg(2, 20, false, true, &[1]);
    a.set_link(1, true, SEC);
    b.set_link(1, true, SEC);
    let now = drive_pair(&mut a, &mut b, SEC, 50, 100_000_000, |_, _, _| false);
    assert_eq!(a.distributing(), vec![1]);

    // Switch A from fast -> slow live: rx_until must extend to LONG_TIMEOUT_NS
    // so B slowing to 30s periodic does NOT expire A's healthy link at +4s.
    a.set_mode(false, false, now);
    let after_switch = drive_pair(&mut a, &mut b, now, 100, 100_000_000, |_, _, _| false);
    assert_eq!(a.distributing(), vec![1]);
    assert_eq!(a.status()[0].expiries, 0);

    // Silence partner completely: after LONG_TIMEOUT_NS -> Expired, then +SHORT_TIMEOUT_NS -> Defaulted.
    let t_exp = after_switch + LONG_TIMEOUT_NS + SEC;
    a.advance(t_exp);
    assert_eq!(a.status()[0].rx, LacpRxState::Expired);
    assert_eq!(a.status()[0].expiries, 1);
    assert!(a.distributing().is_empty());

    let t_def = t_exp + SHORT_TIMEOUT_NS + SEC;
    a.advance(t_def);
    assert_eq!(a.status()[0].rx, LacpRxState::Defaulted);
    assert_eq!(a.status()[0].mux, LacpMuxState::Detached);
    assert_eq!(a.status()[0].detail_state(false), "detached (no partner)");
}

#[test]
fn lacp_partner_system_selection_and_failover_20932() {
    // Bundle A has 3 ports: port 1 & 2 connect to Partner X; port 3 connects to Partner Y.
    let mut a = make_agg(1, 10, false, true, &[1, 2, 3]);
    let mut x = make_agg(0x10, 100, false, true, &[1, 2]);
    let mut y = make_agg(0x20, 200, false, true, &[3]);
    for p in [1, 2, 3] {
        a.set_link(p, true, SEC);
    }
    x.set_link(1, true, SEC);
    x.set_link(2, true, SEC);
    y.set_link(3, true, SEC);

    let mut now = SEC;
    for _ in 0..60 {
        a.advance(now);
        x.advance(now);
        y.advance(now);
        for f in a.drain_tx() {
            if f.port_id == 3 {
                y.receive(3, &f.data, now);
            } else {
                x.receive(f.port_id, &f.data, now);
            }
        }
        for f in x.drain_tx() {
            a.receive(f.port_id, &f.data, now);
        }
        for f in y.drain_tx() {
            a.receive(f.port_id, &f.data, now);
        }
        now += 100_000_000;
    }
    // Partner X (2 links) wins; port 3 (Partner Y) stays Standby ("other partner").
    assert_eq!(a.distributing(), vec![1, 2]);
    let st = a.status();
    assert_eq!(st[2].selected, LacpSelected::Standby);
    assert!(st[2].detail_state(false).contains("other partner"));

    // Bring down both links to Partner X -> Partner Y takes over automatically.
    a.set_link(1, false, now);
    a.set_link(2, false, now);
    for _ in 0..60 {
        a.advance(now);
        y.advance(now);
        for f in a.drain_tx() {
            if f.port_id == 3 {
                y.receive(3, &f.data, now);
            }
        }
        for f in y.drain_tx() {
            a.receive(f.port_id, &f.data, now);
        }
        now += 100_000_000;
    }
    assert_eq!(a.distributing(), vec![3]);
}

#[test]
fn lacp_partner_sync_aware_min_links_and_crossed_strands_refusal_20932() {
    let mut a = make_agg(1, 10, false, true, &[1, 2]);
    let mut b = make_agg(2, 20, false, true, &[1, 2]);
    a.set_min_links(2, SEC);
    for p in [1, 2] {
        a.set_link(p, true, SEC);
        b.set_link(p, true, SEC);
    }

    // With both links up, bundle converges and meets min_links=2.
    let now = drive_pair(&mut a, &mut b, SEC, 60, 100_000_000, |_, _, _| false);
    assert_eq!(a.distributing(), vec![1, 2]);
    assert!(!a.is_below_min_links());

    // Dropping link 2 leaves only 1 link -> below min_links=2 -> link 1 also pulled out of sync!
    a.set_link(2, false, now);
    a.advance(now + 100_000_000);
    assert!(a.is_below_min_links());
    assert!(a.distributing().is_empty());
    assert!(a.status()[0].detail_state(true).contains("below min-links"));

    // Now test partner refusal (crossed strands / partner holding port 2 out of sync
    // while keeping port 1 in sync) for REFUSE_WAIT_NS (6s).
    let mut c = make_agg(3, 10, false, true, &[1, 2]);
    let mut d = make_agg(4, 20, false, true, &[1, 2]);
    c.set_min_links(2, SEC);
    for p in [1, 2] {
        c.set_link(p, true, SEC);
        d.set_link(p, true, SEC);
    }
    let mut t = drive_pair(&mut c, &mut d, SEC, 60, 100_000_000, |_, _, _| false);
    assert_eq!(c.distributing(), vec![1, 2]);

    // Simulate partner D sending out-of-sync (Sync=0, echoing C's in-sync actor) on port 2
    // while keeping port 1 healthy in sync, for > REFUSE_WAIT_NS.
    let c_p2_actor = c.status()[1].actor;
    let mut d_refuse_actor = d.status()[1].actor;
    d_refuse_actor.state.remove(LacpState::SYNCHRONIZATION);
    d_refuse_actor.state.remove(LacpState::COLLECTING);
    d_refuse_actor.state.remove(LacpState::DISTRIBUTING);
    let refuse_pdu = LacpPdu {
        actor: d_refuse_actor,
        partner: c_p2_actor,
        collector_max_delay: 0,
    };
    let refuse_frame = encode_lacpdu(&refuse_pdu, [0x02, 0x00, 0x00, 0x00, 0x04, 0x02]);

    let end_t = t + REFUSE_WAIT_NS + 2 * FAST_PERIODIC_NS;
    while t <= end_t {
        c.advance(t);
        d.advance(t);
        for f in c.drain_tx() {
            if f.port_id == 1 {
                d.receive(1, &f.data, t);
            }
        }
        for f in d.drain_tx() {
            if f.port_id == 1 {
                c.receive(1, &f.data, t);
            }
        }
        c.receive(2, &refuse_frame, t);
        t += 500_000_000;
    }
    assert!(c.status()[1].held_back, "port 2 must be marked held_back after RefuseWait");
    assert!(
        c.is_below_min_links(),
        "bundle must drop below min_links once refused link is excluded"
    );
    assert!(c.distributing().is_empty());
}

#[test]
fn lacp_loop_detection_and_graceful_remove_leave_goodbyes_20932() {
    let mut a = make_agg(1, 10, false, true, &[1, 2]);
    let mut b = make_agg(2, 20, false, true, &[1, 2]);
    for p in [1, 2] {
        a.set_link(p, true, SEC);
        b.set_link(p, true, SEC);
    }
    let now = drive_pair(&mut a, &mut b, SEC, 60, 100_000_000, |_, _, _| false);
    assert_eq!(a.distributing(), vec![1, 2]);
    assert_eq!(b.distributing(), vec![1, 2]);

    // RemovePort emits an immediate out-of-sync goodbye LACPDU so partner drops port 2 immediately.
    let _ = a.drain_tx();
    a.remove_port(2);
    let goodbyes = a.drain_tx();
    assert_eq!(goodbyes.len(), 1);
    assert_eq!(goodbyes[0].port_id, 2);
    let bye_pdu = parse_lacpdu(&goodbyes[0].data).expect("goodbye LACPDU");
    assert!(!bye_pdu.actor.state.contains(LacpState::SYNCHRONIZATION));
    b.receive(2, &goodbyes[0].data, now);
    assert_eq!(b.distributing(), vec![1]);

    // Leave emits immediate goodbye on remaining member 1 and freezes aggregator.
    a.leave(now + 100_000_000);
    let leave_frames = a.drain_tx();
    assert_eq!(leave_frames.len(), 1);
    assert_eq!(leave_frames[0].port_id, 1);
    b.receive(1, &leave_frames[0].data, now + 100_000_000);
    assert!(b.distributing().is_empty());

    // Loopback LACPDU carrying our own system ID must be rejected as looped.
    let mut looper = make_agg(9, 10, false, true, &[1]);
    looper.set_link(1, true, SEC);
    looper.advance(SEC + AGGREGATE_WAIT_NS);
    let own = looper.drain_tx();
    assert!(!own.is_empty());
    looper.receive(1, &own[0].data, SEC + AGGREGATE_WAIT_NS + 100_000_000);
    assert_eq!(looper.status()[0].rx_loop, 1);
    assert!(looper.distributing().is_empty());
    assert!(looper.status()[0].detail_state(false).contains("looped"));
}

#[test]
fn pktio_runtime_afxdp_bond_stage_rx_tx_and_slow_ring_20932() {
    // 1. SlowRxRing per-port flood budget isolation.
    let ring = SlowRxRing::new();
    let dummy = [0x01u8; LACP_FRAME_LEN];
    for _ in 0..SLOW_PER_PORT_PER_TICK {
        assert!(ring.try_push(1, &dummy));
    }
    // 17th frame on port 1 is dropped without blocking port 2!
    assert!(!ring.try_push(1, &dummy));
    assert_eq!(ring.dropped(), 1);
    assert!(ring.try_push(2, &dummy));
    let mut drained = Vec::new();
    ring.drain(&mut drained);
    assert_eq!(drained.len(), (SLOW_PER_PORT_PER_TICK as usize) + 1);
    ring.refill_budgets();
    assert!(ring.try_push(1, &dummy));

    // 2. End-to-end PktIoRuntime + AF_XDP bond_stage RX/TX gating with two LACP peers.
    let rt_a = Arc::new(PktIoRuntime::new());
    let rt_b = Arc::new(PktIoRuntime::new());
    rt_a.enable_lacp_tx_capture_for_test();
    rt_b.enable_lacp_tx_capture_for_test();

    rt_a.apply_config(
        vec![],
        vec![RuntimeBondConfig {
            bond_if_id: 100,
            name: "ae0".into(),
            members: vec![10, 11],
            active_members: Some(vec![10, 11]),
            subinterfaces: vec![(110, 100)],
            mac: "02:aa:00:00:00:01".into(),
            member_macs: vec!["02:aa:00:00:01:0a".into(), "02:aa:00:00:01:0b".into()],
            member_names: vec!["ge-0-0-0".into(), "ge-0-0-1".into()],
            lacp_mode: "active".into(),
            lacp_rate: "fast".into(),
            lacp_system_priority: 32768,
            min_links: 2,
        }],
        false,
        false,
        64,
    )
    .expect("apply rt_a bond");

    rt_b.apply_config(
        vec![],
        vec![RuntimeBondConfig {
            bond_if_id: 100,
            name: "ae0".into(),
            members: vec![10, 11],
            active_members: Some(vec![10, 11]),
            subinterfaces: vec![(110, 100)],
            mac: "02:bb:00:00:00:02".into(),
            member_macs: vec!["02:bb:00:00:02:0a".into(), "02:bb:00:00:02:0b".into()],
            member_names: vec!["ge-0-0-0".into(), "ge-0-0-1".into()],
            lacp_mode: "active".into(),
            lacp_rate: "fast".into(),
            lacp_system_priority: 32768,
            min_links: 2,
        }],
        false,
        false,
        64,
    )
    .expect("apply rt_b bond");

    // Before LACP converges: data RX on member 10 is dropped (not collecting),
    // and data TX to bond 100 returns 0 (not distributing).
    let data_frame = ipv4_tcp_frame([10, 0, 1, 1], [10, 0, 2, 2], 12345, 443);
    assert_eq!(
        test_stage_bond_rx_gate(&rt_a, 10, 0, &data_frame),
        BondRxOutcome::Recycle
    );
    assert_eq!(test_resolve_bond_tx_ifindex(&rt_a, 100, &data_frame), 0);
    assert_eq!(test_resolve_bond_tx_ifindex(&rt_a, 10, &data_frame), 0);

    // Exchange LACPDUs through the real AF_XDP stage_bond_rx_gate -> SlowRxRing -> tick_lacp loop!
    let mut now = crate::afxdp::monotonic_nanos() + SEC;
    for _ in 0..80 {
        let tx_a = rt_a.tick_lacp(now);
        let tx_b = rt_b.tick_lacp(now);
        for f in tx_a {
            assert_eq!(
                test_stage_bond_rx_gate(&rt_b, i32::from(f.port_id), 0, &f.data),
                BondRxOutcome::Recycle,
                "slow-protocol frame must be intercepted & recycled"
            );
        }
        for f in tx_b {
            assert_eq!(
                test_stage_bond_rx_gate(&rt_a, i32::from(f.port_id), 0, &f.data),
                BondRxOutcome::Recycle
            );
        }
        now += 100_000_000;
    }

    // Converged: RX on member 10 reclassifies to logical bond 100, and TX hashes
    // across active distributing members {10, 11}.
    assert_eq!(
        test_stage_bond_rx_gate(&rt_a, 10, 0, &data_frame),
        BondRxOutcome::Pass {
            logical_override: Some(100),
        }
    );
    let mut saw_10 = false;
    let mut saw_11 = false;
    for port in 1000u16..1064 {
        let f = ipv4_tcp_frame([10, 0, 1, 1], [10, 0, 2, 2], port, 443);
        let out = test_resolve_bond_tx_ifindex(&rt_a, 100, &f);
        assert!(out == 10 || out == 11, "unexpected member {out}");
        // Symmetric hash: reversing src/dst yields the identical member.
        let rev = ipv4_tcp_frame([10, 0, 2, 2], [10, 0, 1, 1], 443, port);
        assert_eq!(bond_flow_hash_frame(&f), bond_flow_hash_frame(&rev));
        assert_eq!(test_resolve_bond_tx_ifindex(&rt_a, 100, &rev), out);
        if out == 10 {
            saw_10 = true;
        } else {
            saw_11 = true;
        }
    }
    assert!(saw_10 && saw_11, "expected 5-tuple hash to spread across both members");

    // Operational status reports both members distributing with partner details.
    let st = rt_a.status_snapshot();
    assert_eq!(st.lacp_bonds.len(), 1);
    assert_eq!(st.lacp_bonds[0].state, "up");
    assert_eq!(st.lacp_bonds[0].members.len(), 2);
    assert!(st.lacp_bonds[0].members.iter().all(|m| m.state == "distributing" && m.has_partner));

    // Graceful leave emits goodbye LACPDUs and drops TX back to 0 immediately.
    let byes = rt_a.leave_all_lacp(now);
    assert_eq!(byes.len(), 2);
    assert_eq!(test_resolve_bond_tx_ifindex(&rt_a, 100, &data_frame), 0);

    // Verify static bond min_links gating directly on BondTable too.
    let mut tbl = BondTable::new();
    tbl.add_bond(50, "ae9", [0x02; 6], &[1, 2]).unwrap();
    tbl.set_min_links(50, 2);
    assert!(tbl.select_egress_port(50, 7).is_some());
    tbl.set_member_carrier(1, false);
    assert!(
        tbl.select_egress_port(50, 7).is_none(),
        "static bond below min_links must fail closed"
    );
}

#[test]
fn slow_rx_ring_vyukov_mpsc_concurrent_stress_20932() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let ring = Arc::new(SlowRxRing::new());
    let done = Arc::new(AtomicBool::new(false));
    let pushed = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for tid in 0u16..4 {
        let r = Arc::clone(&ring);
        let p_cnt = Arc::clone(&pushed);
        handles.push(std::thread::spawn(move || {
            for seq in 0u32..500 {
                // Spread across distinct port IDs per thread so per-port budget
                // doesn't throttle while stressing ring wraparound & CAS races.
                let port_id = tid * 64 + ((seq % 60) as u16) + 1;
                let mut frame = [0u8; LACP_FRAME_LEN];
                frame[0..6].copy_from_slice(&SLOW_PROTOCOLS_MAC);
                frame[12..14].copy_from_slice(&ETHERTYPE_SLOW_PROTOCOLS.to_be_bytes());
                frame[14] = SUBTYPE_LACP;
                frame[16..20].copy_from_slice(&seq.to_le_bytes());
                frame[20..22].copy_from_slice(&port_id.to_le_bytes());
                for _ in 0..8 {
                    if r.try_push(port_id, &frame) {
                        p_cnt.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                    std::thread::yield_now();
                }
            }
        }));
    }

    let r_cons = Arc::clone(&ring);
    let done_cons = Arc::clone(&done);
    let consumer = std::thread::spawn(move || {
        let mut received = 0usize;
        let mut buf = Vec::new();
        loop {
            buf.clear();
            r_cons.drain(&mut buf);
            r_cons.refill_budgets();
            for f in &buf {
                assert_eq!(f.len, LACP_FRAME_LEN);
                assert_eq!(&f.data[0..6], &SLOW_PROTOCOLS_MAC);
                let embedded_port = u16::from_le_bytes([f.data[20], f.data[21]]);
                assert_eq!(f.port_id, embedded_port, "corrupted Vyukov slot payload");
                received += 1;
            }
            if done_cons.load(Ordering::Acquire) && buf.is_empty() {
                r_cons.drain(&mut buf);
                received += buf.len();
                break;
            }
            std::thread::yield_now();
        }
        received
    });

    for h in handles {
        h.join().expect("producer thread panicked");
    }
    done.store(true, Ordering::Release);
    let received = consumer.join().expect("consumer thread panicked");
    let total_pushed = pushed.load(Ordering::Relaxed);
    assert!(total_pushed > 0, "expected successful pushes");
    assert_eq!(
        received, total_pushed,
        "Vyukov MPSC ring must deliver every pushed frame with zero holes or wedging"
    );
}

#[test]
fn lacp_set_link_down_stays_detached_without_expired_20932() {
    let mut a = make_agg(0x0a, 10, false, true, &[1]);
    let mut b = make_agg(0x0b, 20, false, true, &[1]);
    let mut now = 10 * SEC;
    a.set_link(1, true, now);
    b.set_link(1, true, now);
    now = drive_pair(&mut a, &mut b, now, 60, 100_000_000, |_, _, _| false);
    assert_eq!(a.distributing(), vec![1]);

    // Link down MUST stay Detached, Unselected, PortDisabled, with SYNCHRONIZATION=0 and EXPIRED=0.
    a.set_link(1, false, now);
    for _ in 0..5 {
        now += SEC;
        a.advance(now);
    }
    let st = &a.status()[0];
    assert!(!st.link_up);
    assert_eq!(st.rx, LacpRxState::PortDisabled);
    assert_eq!(st.mux, LacpMuxState::Detached);
    assert_eq!(st.selected, LacpSelected::Unselected);
    assert!(!st.actor.state.contains(LacpState::SYNCHRONIZATION));
    assert!(!st.actor.state.contains(LacpState::EXPIRED));
    assert!(a.collecting().is_empty());
    assert!(a.distributing().is_empty());
}

#[test]
fn lacp_reconcile_cross_bond_member_move_20932() {
    let rt = Arc::new(PktIoRuntime::new());
    rt.enable_lacp_tx_capture_for_test();
    rt.apply_config(
        vec![],
        vec![
            RuntimeBondConfig {
                bond_if_id: 100,
                name: "ae0".into(),
                members: vec![10, 11],
                active_members: Some(vec![10, 11]),
                lacp_mode: "active".into(),
                lacp_rate: "fast".into(),
                ..Default::default()
            },
            RuntimeBondConfig {
                bond_if_id: 101,
                name: "ae1".into(),
                members: vec![12],
                active_members: Some(vec![12]),
                lacp_mode: "active".into(),
                lacp_rate: "fast".into(),
                ..Default::default()
            },
        ],
        false,
        false,
        64,
    )
    .expect("initial two LACP bonds");

    // Move member 11 from ae0 (100) to ae1 (101) in a single reconcile!
    rt.apply_config(
        vec![],
        vec![
            RuntimeBondConfig {
                bond_if_id: 100,
                name: "ae0".into(),
                members: vec![10],
                active_members: Some(vec![10]),
                lacp_mode: "active".into(),
                lacp_rate: "fast".into(),
                ..Default::default()
            },
            RuntimeBondConfig {
                bond_if_id: 101,
                name: "ae1".into(),
                members: vec![11, 12],
                active_members: Some(vec![11, 12]),
                lacp_mode: "active".into(),
                lacp_rate: "fast".into(),
                ..Default::default()
            },
        ],
        false,
        false,
        64,
    )
    .expect("cross-bond member move must succeed");

    // Feed a partner LACPDU on moved port 11; it MUST land on ae1 (bond 101), not dropped.
    let peer_mac = [0x02, 0xbb, 0x00, 0x00, 0x00, 0x02];
    let partner_pdu = LacpPdu {
        actor: LacpInfo {
            system_priority: 32768,
            system: peer_mac,
            key: 77,
            port_priority: 32768,
            port: 11,
            state: LacpState::ACTIVITY.union(LacpState::AGGREGATION).union(LacpState::TIMEOUT),
        },
        partner: LacpInfo::default(),
        collector_max_delay: 0,
    };
    let raw = encode_lacpdu(&partner_pdu, peer_mac);
    assert_eq!(
        test_stage_bond_rx_gate(&rt, 11, 0, &raw),
        BondRxOutcome::Recycle
    );
    let _ = rt.tick_lacp(crate::afxdp::monotonic_nanos() + SEC);
    let st = rt.status_snapshot();
    let ae1 = st.lacp_bonds.iter().find(|b| b.name == "ae1").expect("ae1");
    let m11 = ae1.members.iter().find(|m| m.port_id == 11).expect("port 11 on ae1");
    assert_eq!(m11.rx_pdus, 1, "moved member 11 must route LACPDUs to ae1");
}

#[test]
fn lacp_marker_response_ignored_and_ipv4_fragment_hash_20932() {
    // 1. Marker Response (TLV type 2) must be ignored without incrementing rx_bad.
    let mut agg = make_agg(0x0a, 1, false, true, &[1]);
    let now = SEC;
    agg.set_link(1, true, now);
    let peer_mac = [0x02, 0xbb, 0x00, 0x00, 0x00, 0x02];
    let mut marker_resp = [0u8; LACP_FRAME_LEN];
    marker_resp[0..6].copy_from_slice(&SLOW_PROTOCOLS_MAC);
    marker_resp[6..12].copy_from_slice(&peer_mac);
    marker_resp[12..14].copy_from_slice(&ETHERTYPE_SLOW_PROTOCOLS.to_be_bytes());
    marker_resp[14] = SUBTYPE_MARKER;
    marker_resp[15] = 1; // version
    marker_resp[16] = 2; // MARKER_RESP_TLV
    marker_resp[17] = 16; // MARKER_INFO_LEN
    agg.receive(1, &marker_resp, now);
    assert_eq!(agg.status()[0].rx_bad, 0);
    assert_eq!(agg.status()[0].rx_marker, 0);

    // 2. Non-first IPv4 fragment (frag_offset != 0) must hash with (0, 0) ports.
    let mut frag_a = ipv4_tcp_frame([10, 1, 0, 1], [10, 2, 0, 2], 1111, 2222);
    let mut frag_b = ipv4_tcp_frame([10, 1, 0, 1], [10, 2, 0, 2], 9999, 8888);
    // Set IPv4 fragment offset = 185 (0x00b9) at IP header bytes 6..8 (frame bytes 20..22).
    frag_a[20] = 0x00;
    frag_a[21] = 0xb9;
    frag_b[20] = 0x00;
    frag_b[21] = 0xb9;
    assert_eq!(
        bond_flow_hash_frame(&frag_a),
        bond_flow_hash_frame(&frag_b),
        "non-first IPv4 fragments must not hash L4 payload bytes as ports"
    );
}

#[test]
fn bond_vlan_subif_and_minimal_disruption_buckets_preserved_20932() {
    let rt = Arc::new(PktIoRuntime::new());
    rt.apply_config(
        vec![],
        vec![RuntimeBondConfig {
            bond_if_id: 100,
            name: "ae0".into(),
            members: vec![10, 11, 12],
            active_members: Some(vec![10, 11, 12]),
            subinterfaces: vec![(110, 100)],
            ..Default::default()
        }],
        false,
        false,
        64,
    )
    .expect("apply static bond with subif");

    // Tagged RX on member 10 with VLAN 100 classifies to subif 110; egress on 110 hashes members.
    let frame = ipv4_tcp_frame([10, 0, 1, 1], [10, 0, 2, 2], 1234, 443);
    assert_eq!(
        test_stage_bond_rx_gate(&rt, 10, 100, &frame),
        BondRxOutcome::Pass {
            logical_override: Some(110),
        }
    );
    let egress = test_resolve_bond_tx_ifindex(&rt, 110, &frame);
    assert!(egress == 10 || egress == 11 || egress == 12);

    // Drop member 12 and verify ~2/3 of 256 buckets keep their exact member assignment.
    let before = rt.bond_buckets_for_test(100);
    rt.set_bond_member_carrier(12, false);
    let after = rt.bond_buckets_for_test(100);
    assert_eq!(before.len(), 256);
    assert_eq!(after.len(), 256);
    let unchanged = before
        .iter()
        .zip(after.iter())
        .filter(|(a, b)| a == b)
        .count();
    assert!(
        unchanged >= 160,
        "minimal-disruption failover should keep >=160/256 buckets unchanged, kept {unchanged}"
    );

    // No-op re-apply preserves the exact bucket table (no rebuild cliff).
    rt.apply_config(
        vec![],
        vec![RuntimeBondConfig {
            bond_if_id: 100,
            name: "ae0".into(),
            members: vec![10, 11, 12],
            active_members: Some(vec![10, 11]),
            subinterfaces: vec![(110, 100)],
            ..Default::default()
        }],
        false,
        false,
        64,
    )
    .expect("no-op reapply");
    assert_eq!(rt.bond_buckets_for_test(100), after);
}

#[test]
fn lacp_tx_errors_counted_when_no_socket_20932() {
    let rt = Arc::new(PktIoRuntime::new());
    // Do NOT enable test sink; bogus port_id 9999 has no host netdev so socket open
    // fails and transmit_lacp_frames must count TX errors instead of silently discarding.
    rt.apply_config(
        vec![],
        vec![RuntimeBondConfig {
            bond_if_id: 100,
            name: "ae0".into(),
            members: vec![9999],
            active_members: Some(vec![9999]),
            lacp_mode: "active".into(),
            lacp_rate: "fast".into(),
            ..Default::default()
        }],
        false,
        false,
        64,
    )
    .expect("apply LACP bond with missing host port");
    assert!(
        rt.lacp_tx_errors_for_test() >= 1,
        "expected lacp_tx_errors counter to increment on failed LACPDU TX"
    );
}

#[test]
fn lacp_goodbye_tx_sent_before_port_teardown_and_concurrent_tick_20932() {
    use super::{PktBuf, PktIoBackendKind};
    use super::runtime::RuntimePortConfig;

    let rt = Arc::new(PktIoRuntime::new());
    let port_cfg = RuntimePortConfig {
        name: "mem-lacp0".into(),
        driver: PktIoBackendKind::InMemory,
        port_id: 10,
        ifindex: 10,
        socket_path: String::new(),
        vnet_hdr: false,
        gso_enabled: false,
        mtu: 1500,
    };

    // 1. Configure active LACP bond backed by in-memory port 10 (no test sink so
    //    real `transmit_lacp_frames` + open/prune socket path runs).
    rt.apply_config(
        vec![port_cfg.clone()],
        vec![RuntimeBondConfig {
            bond_if_id: 100,
            name: "ae0".into(),
            members: vec![10],
            active_members: Some(vec![10]),
            lacp_mode: "active".into(),
            lacp_rate: "fast".into(),
            ..Default::default()
        }],
        false,
        false,
        64,
    )
    .expect("apply active LACP bond");

    // Drain initial LACPDU transmitted on startup.
    let mut rx = vec![PktBuf::default(); 8];
    let n_init = rt.rx_port_batch(10, &mut rx).expect("rx initial LACPDU");
    assert!(n_init >= 1, "expected initial LACPDU transmitted on port 10");

    // 2. Concurrent `tick_lacp` callers (simulating `pktio_status` + 250ms ticker)
    //    must serialize `SlowRxRing::drain` under `ctrl_mu` without racing.
    let mut handles = Vec::new();
    for _ in 0..4 {
        let rt_c = Arc::clone(&rt);
        handles.push(std::thread::spawn(move || {
            let now = crate::afxdp::monotonic_nanos();
            for step in 0..10u64 {
                let _ = rt_c.tick_lacp(now + step * 10_000_000);
            }
        }));
    }
    for h in handles {
        h.join().expect("concurrent tick_lacp thread panicked");
    }

    // 3. Remove LACP bond: goodbye LACPDU MUST be transmitted on port 10 with 0 TX errors!
    let errors_before = rt.lacp_tx_errors_for_test();
    rt.apply_config(vec![port_cfg], vec![], false, false, 64)
        .expect("remove LACP bond");
    let n_bye = rt.rx_port_batch(10, &mut rx).expect("rx goodbye LACPDU");
    assert!(
        n_bye >= 1,
        "expected goodbye LACPDU transmitted before socket teardown"
    );
    let bye_pdu = parse_lacpdu(&rx[n_bye - 1].data).expect("valid goodbye LACPDU");
    assert!(
        !bye_pdu.actor.state.contains(LacpState::SYNCHRONIZATION),
        "goodbye LACPDU must advertise SYNCHRONIZATION=0"
    );
    assert_eq!(
        rt.lacp_tx_errors_for_test(),
        errors_before,
        "goodbye LACPDU transmission must not incur TX errors"
    );
}
