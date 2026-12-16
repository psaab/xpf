use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

const PROTO_UDP: u8 = 17;

fn sample_key_v4(proto: u8, client_port: u16) -> DnatReverseKeyV4 {
    DnatReverseKeyV4 {
        routing_domain: 0,
        proto,
        backend_ip: u32::from(Ipv4Addr::new(10, 0, 1, 20)),
        client_ip: u32::from(Ipv4Addr::new(192, 0, 2, 10)),
        backend_port: 8080,
        client_port,
    }
}

fn sample_key_v6(proto: u8, client_port: u16) -> DnatReverseKeyV6 {
    DnatReverseKeyV6 {
        routing_domain: 0,
        proto,
        backend_ip: Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x20).octets(),
        client_ip: Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x10).octets(),
        backend_port: 8080,
        client_port,
    }
}

#[test]
fn dnat_timestamp_update_is_monotonic_across_worker_skew_v4_and_v6_19856() {
    let store = LbDnatStore::new();
    let vip4 = Ipv4Addr::new(198, 51, 100, 10);
    let vip6 = Ipv6Addr::new(0x2001, 0xdb8, 100, 0, 0, 0, 0, 10);
    let k4 = sample_key_v4(PROTO_UDP, 40001);
    let k6 = sample_key_v6(PROTO_UDP, 40001);

    let t0 = 10_000_000_000u64;
    let t1 = t0 + 10_000_000_000;
    let t2 = t0 + 50_000_000_000;

    // IPv4: install at t0, advance to t2, then apply older skewed t1 on forward & reverse.
    assert!(store
        .record_forward_v4(k4, vip4, 80, None, 0, 0, t0)
        .is_some());
    assert!(store
        .record_forward_v4(k4, vip4, 80, None, 0, 0, t2)
        .is_some());
    assert!(store
        .record_forward_v4(k4, vip4, 80, None, 0, 0, t1)
        .is_some());
    let rev4 = store.peek_reverse_v4(k4, t2).expect("v4 live at t2");
    assert!(store.advance_reverse_v4(rev4.receipt, 0, t1));

    // Must survive through exact t2 + 120s (strict-greater expiry) and expire at t2 + 120s + 1.
    assert!(
        store.peek_reverse_v4(k4, t2 + LB_DNAT_IDLE_NS).is_some(),
        "v4 entry must survive through t2 + 120s despite older t1 touch"
    );
    assert!(
        store
            .peek_reverse_v4(k4, t2 + LB_DNAT_IDLE_NS + 1)
            .is_none(),
        "v4 entry must expire one tick after t2 + 120s"
    );

    // Replacement generation starts with its own independent initial timestamp (t_rep < t2 + 120s is
    // not relevant once expired; verify fresh bare-SYN replacement resets timestamp to its own t_new).
    let k4_tcp = sample_key_v4(PROTO_TCP, 40002);
    assert!(store
        .record_forward_v4(k4_tcp, vip4, 80, None, 0, TCP_FLAG_SYN, t2)
        .is_some());
    let t_rep = t1; // Replacement generation initialized with its own timestamp t_rep.
    let rep_rec = store
        .record_forward_v4(k4_tcp, vip4, 80, None, 0, TCP_FLAG_SYN, t_rep)
        .expect("bare-SYN replacement v4");
    assert!(rep_rec.is_new);
    assert!(
        store
            .peek_reverse_v4(k4_tcp, t_rep + LB_DNAT_EMBRYONIC_IDLE_NS)
            .is_some(),
        "v4 embryonic bare-SYN replacement must survive through t_rep + 30s"
    );
    assert!(
        store
            .peek_reverse_v4(k4_tcp, t_rep + LB_DNAT_EMBRYONIC_IDLE_NS + 1)
            .is_none(),
        "v4 embryonic replacement must expire based on its own initial timestamp, not prior gen's t2"
    );

    // IPv6: identical monotonic guarantee and replacement independence.
    assert!(store
        .record_forward_v6(k6, vip6, 80, None, 0, 0, t0)
        .is_some());
    assert!(store
        .record_forward_v6(k6, vip6, 80, None, 0, 0, t2)
        .is_some());
    assert!(store
        .record_forward_v6(k6, vip6, 80, None, 0, 0, t1)
        .is_some());
    let rev6 = store.peek_reverse_v6(k6, t2).expect("v6 live at t2");
    assert!(store.advance_reverse_v6(rev6.receipt, 0, t1));

    assert!(
        store.peek_reverse_v6(k6, t2 + LB_DNAT_IDLE_NS).is_some(),
        "v6 entry must survive through t2 + 120s despite older t1 touch"
    );
    assert!(
        store
            .peek_reverse_v6(k6, t2 + LB_DNAT_IDLE_NS + 1)
            .is_none(),
        "v6 entry must expire one tick after t2 + 120s"
    );

    let k6_tcp = sample_key_v6(PROTO_TCP, 40002);
    assert!(store
        .record_forward_v6(k6_tcp, vip6, 80, None, 0, TCP_FLAG_SYN, t2)
        .is_some());
    let rep6 = store
        .record_forward_v6(k6_tcp, vip6, 80, None, 0, TCP_FLAG_SYN, t_rep)
        .expect("bare-SYN replacement v6");
    assert!(rep6.is_new);
    assert!(
        store
            .peek_reverse_v6(k6_tcp, t_rep + LB_DNAT_EMBRYONIC_IDLE_NS)
            .is_some()
    );
    assert!(
        store
            .peek_reverse_v6(k6_tcp, t_rep + LB_DNAT_EMBRYONIC_IDLE_NS + 1)
            .is_none()
    );
}

#[test]
fn dnat_raced_ack_cannot_erase_fin_and_reset_remains_terminal_v4_and_v6_19857() {
    // 1. Direct deterministic interleaving between FIN's load(Replied) and CAS:
    //    inject forward ACK (Replied -> Established) right before FIN's first CAS.
    let state = AtomicU8::new(LbDnatTcpState::Replied as u8);
    let mut ack_injected = false;
    promote_tcp_state_to_closing_with_hook(&state, || {
        if !ack_injected {
            ack_injected = true;
            advance_tcp_state_forward(&state, TCP_FLAG_ACK);
            assert_eq!(
                LbDnatTcpState::from_u8(state.load(Ordering::Relaxed)),
                LbDnatTcpState::Established
            );
        }
    });
    assert_eq!(
        LbDnatTcpState::from_u8(state.load(Ordering::Relaxed)),
        LbDnatTcpState::Closing,
        "FIN must retry past concurrent Replied->Established ACK promotion and reach Closing"
    );

    // 2. Same deterministic interleaving with concurrent RST -> Reset MUST remain terminal.
    let rst_state = AtomicU8::new(LbDnatTcpState::Replied as u8);
    let mut rst_injected = false;
    promote_tcp_state_to_closing_with_hook(&rst_state, || {
        if !rst_injected {
            rst_injected = true;
            advance_tcp_state_forward(&rst_state, TCP_FLAG_RST);
        }
    });
    assert_eq!(
        LbDnatTcpState::from_u8(rst_state.load(Ordering::Relaxed)),
        LbDnatTcpState::Reset,
        "Reset must remain terminal even when racing with FIN"
    );

    // 3. Full IPv4 & IPv6 store validation: midstream non-SYN insert -> Replied,
    //    forced ACK/FIN race expires after 120s (NOT 7440s); ordinary handshake stays
    //    Established for 7440s; RST remains terminal.
    let store = LbDnatStore::new();
    let vip4 = Ipv4Addr::new(198, 51, 100, 10);
    let vip6 = Ipv6Addr::new(0x2001, 0xdb8, 100, 0, 0, 0, 0, 10);
    let t0 = 20_000_000_000u64;

    // IPv4 midstream rebuild (non-SYN ACK) -> reverse reply (Replied) -> raced FIN/ACK -> Closing (120s).
    let k4_race = sample_key_v4(PROTO_TCP, 41001);
    assert!(store
        .record_forward_v4(k4_race, vip4, 80, None, 0, TCP_FLAG_ACK, t0)
        .is_some());
    let rev4 = store.peek_reverse_v4(k4_race, t0).expect("v4 rev");
    assert!(store.advance_reverse_v4(rev4.receipt, TCP_FLAG_ACK, t0));
    {
        let shard = &store.shards_v4[k4_race.shard_idx()];
        let r = shard.inner.read().unwrap();
        let entry = r.map.get(&k4_race).unwrap();
        assert_eq!(
            LbDnatTcpState::from_u8(entry.state.load(Ordering::Relaxed)),
            LbDnatTcpState::Replied
        );
        let mut fired = false;
        promote_tcp_state_to_closing_with_hook(&entry.state, || {
            if !fired {
                fired = true;
                entry.advance_forward(PROTO_TCP, TCP_FLAG_ACK, t0);
            }
        });
        assert_eq!(
            LbDnatTcpState::from_u8(entry.state.load(Ordering::Relaxed)),
            LbDnatTcpState::Closing
        );
    }
    assert!(store.peek_reverse_v4(k4_race, t0 + LB_DNAT_IDLE_NS).is_some());
    assert!(
        store
            .peek_reverse_v4(k4_race, t0 + LB_DNAT_IDLE_NS + 1)
            .is_none(),
        "v4 raced FIN must expire at 120s closing timeout, not 7440s"
    );

    // IPv6 midstream rebuild -> Replied -> raced FIN/ACK -> Closing (120s).
    let k6_race = sample_key_v6(PROTO_TCP, 41001);
    assert!(store
        .record_forward_v6(k6_race, vip6, 80, None, 0, TCP_FLAG_ACK, t0)
        .is_some());
    let rev6 = store.peek_reverse_v6(k6_race, t0).expect("v6 rev");
    assert!(store.advance_reverse_v6(rev6.receipt, TCP_FLAG_ACK, t0));
    {
        let shard = &store.shards_v6[k6_race.shard_idx()];
        let r = shard.inner.read().unwrap();
        let entry = r.map.get(&k6_race).unwrap();
        let mut fired = false;
        promote_tcp_state_to_closing_with_hook(&entry.state, || {
            if !fired {
                fired = true;
                entry.advance_forward(PROTO_TCP, TCP_FLAG_ACK, t0);
            }
        });
        assert_eq!(
            LbDnatTcpState::from_u8(entry.state.load(Ordering::Relaxed)),
            LbDnatTcpState::Closing
        );
    }
    assert!(store.peek_reverse_v6(k6_race, t0 + LB_DNAT_IDLE_NS).is_some());
    assert!(
        store
            .peek_reverse_v6(k6_race, t0 + LB_DNAT_IDLE_NS + 1)
            .is_none(),
        "v6 raced FIN must expire at 120s closing timeout, not 7440s"
    );

    // Control: ordinary completed 3-way handshake retains 7440s Established timeout (v4 & v6).
    let k4_est = sample_key_v4(PROTO_TCP, 41002);
    assert!(store
        .record_forward_v4(k4_est, vip4, 80, None, 0, TCP_FLAG_SYN, t0)
        .is_some());
    let rev4_est = store.peek_reverse_v4(k4_est, t0).unwrap();
    assert!(store.advance_reverse_v4(rev4_est.receipt, TCP_FLAG_SYN | TCP_FLAG_ACK, t0));
    assert!(store
        .record_forward_v4(k4_est, vip4, 80, None, 0, TCP_FLAG_ACK, t0)
        .is_some());
    assert!(
        store
            .peek_reverse_v4(k4_est, t0 + LB_DNAT_IDLE_NS + 1)
            .is_some(),
        "established v4 handshake must survive past 120s"
    );
    assert!(
        store
            .peek_reverse_v4(k4_est, t0 + LB_DNAT_TCP_ESTABLISHED_IDLE_NS)
            .is_some()
    );
    assert!(
        store
            .peek_reverse_v4(k4_est, t0 + LB_DNAT_TCP_ESTABLISHED_IDLE_NS + 1)
            .is_none()
    );

    let k6_est = sample_key_v6(PROTO_TCP, 41002);
    assert!(store
        .record_forward_v6(k6_est, vip6, 80, None, 0, TCP_FLAG_SYN, t0)
        .is_some());
    let rev6_est = store.peek_reverse_v6(k6_est, t0).unwrap();
    assert!(store.advance_reverse_v6(rev6_est.receipt, TCP_FLAG_SYN | TCP_FLAG_ACK, t0));
    assert!(store
        .record_forward_v6(k6_est, vip6, 80, None, 0, TCP_FLAG_ACK, t0)
        .is_some());
    assert!(
        store
            .peek_reverse_v6(k6_est, t0 + LB_DNAT_IDLE_NS + 1)
            .is_some(),
        "established v6 handshake must survive past 120s"
    );
    assert!(
        store
            .peek_reverse_v6(k6_est, t0 + LB_DNAT_TCP_ESTABLISHED_IDLE_NS)
            .is_some()
    );
    assert!(
        store
            .peek_reverse_v6(k6_est, t0 + LB_DNAT_TCP_ESTABLISHED_IDLE_NS + 1)
            .is_none()
    );
}

#[test]
fn dnat_stale_reverse_completion_cannot_mutate_replacement_generation_v4_and_v6_19858() {
    let store = LbDnatStore::new();
    let vip4 = Ipv4Addr::new(198, 51, 100, 10);
    let vip6 = Ipv6Addr::new(0x2001, 0xdb8, 100, 0, 0, 0, 0, 10);
    let t_old = 10_000_000_000u64;
    let t_new = 20_000_000_000u64;
    let t_stale_fin = 25_000_000_000u64;
    let t_live_reply = 26_000_000_000u64;

    // --- IPv4 ---
    let k4 = sample_key_v4(PROTO_TCP, 42001);
    assert!(store
        .record_forward_v4(k4, vip4, 80, None, 0, TCP_FLAG_SYN, t_old)
        .is_some());
    let peek_g = store.peek_reverse_v4(k4, t_old).expect("peek gen G v4");

    // Same-owner bare SYN replaces the row with generation G+1 at t_new.
    let rep4 = store
        .record_forward_v4(k4, vip4, 80, None, 0, TCP_FLAG_SYN, t_new)
        .expect("replace gen G+1 v4");
    assert!(rep4.is_new);

    // Delayed reverse completion carrying gen G's receipt (FIN or RST) MUST be ignored!
    assert!(
        !store.advance_reverse_v4(peek_g.receipt, TCP_FLAG_FIN | TCP_FLAG_ACK, t_stale_fin),
        "stale gen-G FIN receipt must be rejected on v4"
    );
    assert!(
        !store.advance_reverse_v4(peek_g.receipt, TCP_FLAG_RST, t_stale_fin),
        "stale gen-G RST receipt must be rejected on v4"
    );
    {
        let shard = &store.shards_v4[k4.shard_idx()];
        let r = shard.inner.read().unwrap();
        let entry = r.map.get(&k4).unwrap();
        assert_eq!(
            LbDnatTcpState::from_u8(entry.state.load(Ordering::Relaxed)),
            LbDnatTcpState::New,
            "v4 G+1 state must remain New after stale G completion"
        );
        assert_eq!(
            entry.last_seen_ns.load(Ordering::Relaxed),
            t_new,
            "v4 G+1 timestamp must remain t_new after stale G completion"
        );
    }

    // Completion carrying gen G+1's receipt advances normally and reaches Established (7440s).
    let peek_g1 = store
        .peek_reverse_v4(k4, t_live_reply)
        .expect("peek gen G+1 v4");
    assert_ne!(peek_g1.receipt.generation, peek_g.receipt.generation);
    assert!(store.advance_reverse_v4(peek_g1.receipt, TCP_FLAG_SYN | TCP_FLAG_ACK, t_live_reply));
    assert!(store
        .record_forward_v4(k4, vip4, 80, None, 0, TCP_FLAG_ACK, t_live_reply)
        .is_some());
    assert!(
        store
            .peek_reverse_v4(k4, t_live_reply + LB_DNAT_IDLE_NS + 1)
            .is_some(),
        "v4 G+1 must reach Established and survive past 120s"
    );

    // --- IPv6 ---
    let k6 = sample_key_v6(PROTO_TCP, 42001);
    assert!(store
        .record_forward_v6(k6, vip6, 80, None, 0, TCP_FLAG_SYN, t_old)
        .is_some());
    let peek_g6 = store.peek_reverse_v6(k6, t_old).expect("peek gen G v6");

    let rep6 = store
        .record_forward_v6(k6, vip6, 80, None, 0, TCP_FLAG_SYN, t_new)
        .expect("replace gen G+1 v6");
    assert!(rep6.is_new);

    assert!(
        !store.advance_reverse_v6(peek_g6.receipt, TCP_FLAG_FIN | TCP_FLAG_ACK, t_stale_fin),
        "stale gen-G FIN receipt must be rejected on v6"
    );
    assert!(
        !store.advance_reverse_v6(peek_g6.receipt, TCP_FLAG_RST, t_stale_fin),
        "stale gen-G RST receipt must be rejected on v6"
    );
    {
        let shard = &store.shards_v6[k6.shard_idx()];
        let r = shard.inner.read().unwrap();
        let entry = r.map.get(&k6).unwrap();
        assert_eq!(
            LbDnatTcpState::from_u8(entry.state.load(Ordering::Relaxed)),
            LbDnatTcpState::New,
            "v6 G+1 state must remain New after stale G completion"
        );
        assert_eq!(
            entry.last_seen_ns.load(Ordering::Relaxed),
            t_new,
            "v6 G+1 timestamp must remain t_new after stale G completion"
        );
    }

    let peek_g1_6 = store
        .peek_reverse_v6(k6, t_live_reply)
        .expect("peek gen G+1 v6");
    assert_ne!(peek_g1_6.receipt.generation, peek_g6.receipt.generation);
    assert!(store.advance_reverse_v6(
        peek_g1_6.receipt,
        TCP_FLAG_SYN | TCP_FLAG_ACK,
        t_live_reply
    ));
    assert!(store
        .record_forward_v6(k6, vip6, 80, None, 0, TCP_FLAG_ACK, t_live_reply)
        .is_some());
    assert!(
        store
            .peek_reverse_v6(k6, t_live_reply + LB_DNAT_IDLE_NS + 1)
            .is_some(),
        "v6 G+1 must reach Established and survive past 120s"
    );
}
