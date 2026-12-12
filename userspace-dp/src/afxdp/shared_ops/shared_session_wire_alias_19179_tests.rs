//! #19179: translation-changing and translation-removing republishes in
//! `publish_shared_session` must retire the replaced forward row's obsolete
//! forward-wire alias (and obsolete reverse-NAT alias) along with its
//! ambiguity ownership, without disturbing another canonical row's ownership
//! of a shared/ambiguous alias and while obeying the #18658 lock order.

use super::*;
use crate::session::{SessionOrigin, TcpCloseClass, TcpHandshakeState};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};

type Maps = (
    std::sync::Arc<crate::afxdp::ShardedSharedSessions>,
    Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    SharedSessionOwnerRgIndexes,
);

fn maps() -> Maps {
    (
        std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
        Arc::new(Mutex::new(FastMap::default())),
        Arc::new(Mutex::new(FastMap::default())),
        SharedSessionOwnerRgIndexes::default(),
    )
}

fn key(src_last: u8, src_port: u16, routing_domain: u32) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, src_last)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port,
        dst_port: 5211,
        discriminator: Default::default(),
        routing_domain,
    }
}

fn snat(port: u16) -> crate::nat::NatDecision {
    crate::nat::NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
        rewrite_src_port: Some(port),
        ..crate::nat::NatDecision::default()
    }
}

fn row(
    key: &SessionKey,
    nat: crate::nat::NatDecision,
    session_id: u64,
    owner_rg_id: i32,
    is_reverse: bool,
) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        key: key.clone(),
        decision: crate::session::SessionDecision {
            resolution: crate::afxdp::ForwardingResolution {
                disposition: crate::afxdp::ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: crate::session::SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id,
            fabric_ingress: false,
            is_reverse,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        persistent_lease_hold: None,
        source_nat_static: None,
        leak_incarnation: 0,
        origin: SessionOrigin::ForwardFlow,
        protocol: crate::ip_proto::PROTO_TCP,
        tcp_flags: 0,
        generation: 0,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        rev_packets: 0,
        fwd_packets: 0,
        pptp_call_ids: 0,
    }
}

/// #19179 repro & true twin:
/// - Republishing K from translation T1 (W1) to T2 (W2) must evict W1 from
///   `shared_forward_wire_sessions`, `wire_ambiguities`, and owner-RG indexes,
///   mark W1's stage-counts slot dead, and also evict T1's obsolete reverse
///   NAT alias from `shared_nat_sessions` and `nat_ambiguities`.
/// - W2 must resolve uniquely to K(T2).
/// - A later session published on W1 must resolve uniquely (no stale ambiguity).
/// - Removing K must leave neither W1 (for K) nor W2 behind.
#[test]
fn translation_changing_republish_evicts_old_wire_and_nat_aliases_19179() {
    let (shared, nat_map, wire_map, indexes) = maps();
    let k = key(102, 41001, 0);
    let t1 = snat(31001);
    let t2 = snat(31002);
    let w1 = forward_wire_key(&k, t1);
    let w2 = forward_wire_key(&k, t2);
    let rev1 = reverse_session_key(&k, t1);
    let rev2 = reverse_session_key(&k, t2);
    assert_ne!(w1, k);
    assert_ne!(w2, k);
    assert_ne!(w1, w2);
    assert_ne!(rev1, rev2);

    // Step 1: publish K under T1 (W1).
    publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k, t1, 101, 1, false));
    assert!(lock_shared_recover(&wire_map).contains_key(&w1));
    assert!(lock_shared_recover(&nat_map).contains_key(&rev1));
    assert_eq!(
        lookup_shared_forward_wire_match(&wire_map, &indexes, &w1).map(|e| e.session_id),
        Some(101)
    );
    assert_eq!(lock_shared_recover(&indexes.wire_ambiguities).wire_owner_count(&w1), 1);

    // Step 2: republish K under T2 (W2).
    publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k, t2, 102, 2, false));

    // Step 3: W1 and rev1 are completely evicted; W2 and rev2 resolve to K(T2).
    assert!(
        !lock_shared_recover(&wire_map).contains_key(&w1),
        "#19179: obsolete forward-wire alias W1 must be evicted on translation-changing republish"
    );
    assert!(
        lookup_shared_forward_wire_match(&wire_map, &indexes, &w1).is_none(),
        "#19179: W1 lookup must miss after eviction"
    );
    {
        let wire_amb = lock_shared_recover(&indexes.wire_ambiguities);
        assert_eq!(wire_amb.wire_owner_count(&w1), 0, "W1 owner roster must be empty");
        assert!(!wire_amb.is_unique_for(&w1, &k), "W1 must not name K");
        assert!(!wire_amb.contains(&w1), "W1 must not carry a stale ambiguity mark");
        assert_eq!(wire_amb.wire_owner_count(&w2), 1, "W2 must have K as sole owner");
        assert!(wire_amb.is_unique_for(&w2, &k));
    }
    assert!(
        !owner_rg_session_keys(&indexes.forward_wire_sessions, &[1]).contains(&w1),
        "W1 must be removed from owner-RG forward-wire index"
    );
    assert!(
        owner_rg_session_keys(&indexes.forward_wire_sessions, &[2]).contains(&w2),
        "W2 must be indexed under new owner RG"
    );
    {
        let stage_idx = lock_shared_recover(&indexes.stage_counts_forward_wire_sessions);
        let slots = stage_idx.get(&k).expect("K has stage-counts alias slots");
        assert!(
            slots.iter().any(|s| s.map_key == w1 && !s.live),
            "W1 slot must be tombstoned (!live)"
        );
        assert!(
            slots.iter().any(|s| s.map_key == w2 && s.live),
            "W2 slot must be live"
        );
    }
    assert!(
        !lock_shared_recover(&nat_map).contains_key(&rev1),
        "#19179: obsolete reverse-NAT alias rev1 must be evicted"
    );
    assert!(
        lock_shared_recover(&nat_map).contains_key(&rev2),
        "new reverse-NAT alias rev2 must be present"
    );
    assert!(
        !owner_rg_session_keys(&indexes.nat_sessions, &[1]).contains(&rev1),
        "rev1 must be removed from owner-RG NAT index"
    );
    {
        let nat_amb = lock_shared_recover(&indexes.nat_ambiguities);
        let rev1_match = crate::session::reverse_match_key(&rev1);
        let rev2_match = crate::session::reverse_match_key(&rev2);
        assert!(!nat_amb.is_unique_for(&rev1_match, &k), "rev1 claim must be forgotten");
        assert!(!nat_amb.contains(&rev1_match), "rev1 must not remain ambiguous");
        assert!(nat_amb.is_unique_for(&rev2_match, &k), "rev2 claim must be unique");
    }
    assert_eq!(
        lookup_shared_forward_wire_match(&wire_map, &indexes, &w2).map(|e| (e.key, e.session_id)),
        Some((k.clone(), 102))
    );

    // Step 4: a later legitimate session K_other taking W1 must resolve uniquely
    // (no stale ambiguity left by K's retired W1 registration).
    let k_other = key(103, 41009, 0);
    assert_eq!(forward_wire_key(&k_other, t1), w1);
    publish_shared_session(
        &shared,
        &nat_map,
        &wire_map,
        &indexes,
        &row(&k_other, t1, 201, 1, false),
    );
    assert_eq!(
        lookup_shared_forward_wire_match(&wire_map, &indexes, &w1)
            .map(|e| (e.key, e.session_id)),
        Some((k_other.clone(), 201)),
        "#19179: later session claiming W1 must not be polluted by K's retired W1 registration"
    );

    // Step 5: removing K removes W2 and leaves K_other's W1 intact.
    assert!(matches!(
        remove_shared_session_if(&shared, &nat_map, &wire_map, &indexes, &k, |_| true),
        SharedRemoval::Removed(_)
    ));
    assert!(!lock_shared_recover(&wire_map).contains_key(&w2));
    assert_eq!(
        lookup_shared_forward_wire_match(&wire_map, &indexes, &w1).map(|e| e.key),
        Some(k_other)
    );
}

/// #19179: replacing a translated forward row (W1) with an untranslated row
/// (`NatDecision::default()`, W2 == K) or with a reverse row evicts W1 and its
/// ambiguity ownership cleanly.
#[test]
fn translation_removing_republish_evicts_old_wire_alias_19179() {
    // Arm A: NAT -> non-NAT (wire_key == entry.key).
    let (shared, nat_map, wire_map, indexes) = maps();
    let k = key(104, 42001, 1);
    let t1 = snat(32001);
    let w1 = forward_wire_key(&k, t1);
    let rev1 = reverse_session_key(&k, t1);
    assert_ne!(w1, k);

    publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k, t1, 301, 1, false));
    assert!(lock_shared_recover(&wire_map).contains_key(&w1));

    publish_shared_session(
        &shared,
        &nat_map,
        &wire_map,
        &indexes,
        &row(&k, crate::nat::NatDecision::default(), 302, 1, false),
    );
    assert!(
        !lock_shared_recover(&wire_map).contains_key(&w1),
        "#19179: W1 must be evicted when translation is removed"
    );
    assert!(lookup_shared_forward_wire_match(&wire_map, &indexes, &w1).is_none());
    {
        let wire_amb = lock_shared_recover(&indexes.wire_ambiguities);
        assert_eq!(wire_amb.wire_owner_count(&w1), 0);
        assert!(!wire_amb.is_unique_for(&w1, &k));
        assert!(!wire_amb.contains(&w1));
    }
    assert!(
        !lock_shared_recover(&nat_map).contains_key(&rev1),
        "obsolete NAT reverse-wire alias must be evicted when translation is removed"
    );
    // Plain reverse alias for the untranslated row stays published.
    let plain_rev = reverse_session_key(&k, crate::nat::NatDecision::default());
    assert!(lock_shared_recover(&nat_map).contains_key(&plain_rev));
    assert!(
        lock_shared_recover(&indexes.nat_ambiguities)
            .is_unique_for(&crate::session::reverse_match_key(&plain_rev), &k)
    );

    // Arm B: forward (NAT) -> reverse row under the same key.
    let (shared2, nat_map2, wire_map2, indexes2) = maps();
    publish_shared_session(&shared2, &nat_map2, &wire_map2, &indexes2, &row(&k, t1, 303, 1, false));
    assert!(lock_shared_recover(&wire_map2).contains_key(&w1));
    publish_shared_session(
        &shared2,
        &nat_map2,
        &wire_map2,
        &indexes2,
        &row(&k, crate::nat::NatDecision::default(), 304, 1, true),
    );
    assert!(lock_shared_recover(&wire_map2).is_empty());
    assert!(lock_shared_recover(&nat_map2).is_empty());
    assert_eq!(lock_shared_recover(&indexes2.wire_ambiguities).wire_owner_count(&w1), 0);
    assert_eq!(lock_shared_recover(&indexes2.nat_ambiguities).len(), 0);
}

/// #19179: shared/ambiguous W1 owned by K1 and K2 (tested in BOTH publish
/// orders) plus a 3-way collision (K1, K2, K3). Republishing K1 to W2 removes
/// ONLY K1's ownership of W1 and restores/preserves the surviving owner(s).
#[test]
fn shared_ambiguous_wire_alias_republish_preserves_surviving_owner_19179() {
    let t1 = snat(33001);
    let t2 = snat(33002);
    let k1 = key(110, 43001, 0);
    let k2 = key(111, 43002, 0);
    let k3 = key(112, 43003, 0);
    let w1 = forward_wire_key(&k1, t1);
    let w2 = forward_wire_key(&k1, t2);
    assert_eq!(forward_wire_key(&k2, t1), w1, "premise: K1 and K2 share W1");
    assert_eq!(forward_wire_key(&k3, t1), w1, "premise: K3 also shares W1");
    assert_ne!(w1, w2);

    // Order 1: K1 published first, K2 published second (W1 slot currently holds K2).
    {
        let (shared, nat_map, wire_map, indexes) = maps();
        publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k1, t1, 401, 1, false));
        publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k2, t1, 402, 2, false));
        assert!(
            lookup_shared_forward_wire_match(&wire_map, &indexes, &w1).is_none(),
            "premise: W1 is ambiguous while owned by both K1 and K2"
        );
        assert_eq!(lock_shared_recover(&indexes.wire_ambiguities).wire_owner_count(&w1), 2);

        // Republish K1 onto W2: K1 leaves W1, K2 becomes sole owner of W1.
        publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k1, t2, 403, 1, false));
        assert_eq!(
            lookup_shared_forward_wire_match(&wire_map, &indexes, &w1)
                .map(|e| (e.key, e.session_id)),
            Some((k2.clone(), 402)),
            "Order 1: K2's alias at W1 must be preserved and unique"
        );
        assert_eq!(lock_shared_recover(&indexes.wire_ambiguities).wire_owner_count(&w1), 1);
        assert_eq!(
            lookup_shared_forward_wire_match(&wire_map, &indexes, &w2)
                .map(|e| (e.key, e.session_id)),
            Some((k1.clone(), 403)),
            "Order 1: K1's new alias W2 must resolve uniquely"
        );
    }

    // Order 2: K2 published first, K1 published second (K1 DISPLACED K2 in W1 slot).
    {
        let (shared, nat_map, wire_map, indexes) = maps();
        publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k2, t1, 502, 2, false));
        publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k1, t1, 501, 1, false));
        assert_eq!(
            lock_shared_recover(&wire_map).get(&w1).map(|e| e.key.clone()),
            Some(k1.clone()),
            "premise: K1 displaced K2 in shared_forward_wire_sessions[W1]"
        );
        assert!(lookup_shared_forward_wire_match(&wire_map, &indexes, &w1).is_none());

        // Republish K1 onto W2: K2 MUST be restored into W1 and made unique.
        publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k1, t2, 503, 1, false));
        assert_eq!(
            lookup_shared_forward_wire_match(&wire_map, &indexes, &w1)
                .map(|e| (e.key, e.session_id)),
            Some((k2.clone(), 502)),
            "Order 2: K2 must be restored at W1 when displacing K1 moves to W2"
        );
        assert_eq!(lock_shared_recover(&indexes.wire_ambiguities).wire_owner_count(&w1), 1);
        assert!(owner_rg_session_keys(&indexes.forward_wire_sessions, &[2]).contains(&w1));
        assert_eq!(
            lookup_shared_forward_wire_match(&wire_map, &indexes, &w2)
                .map(|e| (e.key, e.session_id)),
            Some((k1.clone(), 503))
        );
    }

    // Order 3: 3-way collision (K2, K3, K1); K1 republishes to W2 -> K1 leaves W1,
    // W1 remains ambiguous for [K2, K3], and removing K2 restores K3.
    {
        let (shared, nat_map, wire_map, indexes) = maps();
        publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k2, t1, 602, 2, false));
        publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k3, t1, 603, 3, false));
        publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k1, t1, 601, 1, false));
        assert_eq!(lock_shared_recover(&indexes.wire_ambiguities).wire_owner_count(&w1), 3);

        publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &row(&k1, t2, 604, 1, false));
        assert_eq!(lock_shared_recover(&indexes.wire_ambiguities).wire_owner_count(&w1), 2);
        assert!(
            lookup_shared_forward_wire_match(&wire_map, &indexes, &w1).is_none(),
            "3-way: W1 must remain ambiguous with K2 and K3 still claiming it"
        );
        assert!(
            !lock_shared_recover(&wire_map).contains_key(&w1),
            "3-way: K1's displaced slot at W1 must be dropped without fabricating a winner"
        );
        assert_eq!(
            lookup_shared_forward_wire_match(&wire_map, &indexes, &w2).map(|e| e.key),
            Some(k1.clone())
        );

        // Removing K2 leaves K3 as sole survivor and restores W1 -> K3.
        remove_shared_session(&shared, &nat_map, &wire_map, &indexes, &k2);
        assert_eq!(
            lookup_shared_forward_wire_match(&wire_map, &indexes, &w1)
                .map(|e| (e.key, e.session_id)),
            Some((k3, 603)),
            "3-way: removing K2 after K1 departed must restore sole survivor K3"
        );
    }
}

/// #19179: a no-op translation-preserving republish (`W1 -> W1`) must short-circuit
/// alias retirement with zero extra lock acquisitions or fallback scans, and
/// preserve `#16223` handshake stage, `#16217` packet counts, and `#19175`
/// monotonic `tcp_close_class`.
#[test]
fn noop_same_translation_republish_preserves_alias_and_monotonic_invariants_19179() {
    let _counter_guard = crate::afxdp::counter_test_lock::counter_reader_guard();
    let (shared, nat_map, wire_map, indexes) = maps();
    let k = key(120, 44001, 0);
    let t1 = snat(34001);
    let w1 = forward_wire_key(&k, t1);

    let mut initial = row(&k, t1, 701, 1, false);
    initial.tcp_handshake_state = TcpHandshakeState::Established.to_wire();
    initial.fwd_packets = 17;
    initial.rev_packets = 9;
    initial.tcp_close_class = TcpCloseClass::Closing.to_wire();
    publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &initial);

    let acq_before = SHARED_SESSION_PUBLISH_LOCK_ACQUISITIONS.load(Ordering::Relaxed);
    let fallbacks_before = SHARED_WIRE_FALLBACK_SCANS.load(Ordering::Relaxed);

    // Republish the same incarnation with lower stage/counts/close-class and IDENTICAL NAT.
    let mut regressed = row(&k, t1, 701, 1, false);
    regressed.tcp_handshake_state = TcpHandshakeState::Opening.to_wire();
    regressed.fwd_packets = 0;
    regressed.rev_packets = 0;
    regressed.tcp_close_class = 0;
    publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &regressed);

    let acq_delta = SHARED_SESSION_PUBLISH_LOCK_ACQUISITIONS.load(Ordering::Relaxed) - acq_before;
    assert_eq!(
        acq_delta, 3,
        "same-translation forward republish must take exactly 3 publish locks (shared + nat + wire)"
    );
    assert_eq!(
        SHARED_WIRE_FALLBACK_SCANS.load(Ordering::Relaxed),
        fallbacks_before,
        "same-translation republish must trigger zero fallback scans"
    );

    let alias = lookup_shared_forward_wire_match(&wire_map, &indexes, &w1)
        .expect("W1 must remain uniquely resolvable");
    assert_eq!(alias.tcp_handshake_state, TcpHandshakeState::Established.to_wire());
    assert_eq!(alias.fwd_packets, 17);
    assert_eq!(alias.rev_packets, 9);
    assert_eq!(alias.tcp_close_class, TcpCloseClass::Closing.to_wire());

    let canonical = lookup_shared_session(&shared, &k).expect("canonical row present");
    assert_eq!(canonical.tcp_handshake_state, TcpHandshakeState::Established.to_wire());
    assert_eq!(canonical.fwd_packets, 17);
    assert_eq!(canonical.rev_packets, 9);
    assert_eq!(canonical.tcp_close_class, TcpCloseClass::Closing.to_wire());

    // True twin teardown: removing K cleans up W1 completely.
    remove_shared_session(&shared, &nat_map, &wire_map, &indexes, &k);
    assert!(!lock_shared_recover(&wire_map).contains_key(&w1));
    assert_eq!(lock_shared_recover(&indexes.wire_ambiguities).wire_owner_count(&w1), 0);
}

/// #19179 lock-order check: concurrent translation-changing republishes,
/// publish/remove churn on colliding wire tuples, and wire-alias lookups obey
/// the single node-wide lock order
/// (`shared_sessions` -> `shared_forward_wire_sessions` -> `wire_ambiguities`)
/// without deadlock and leave clean empty maps after final teardown.
#[test]
fn translation_changing_republish_and_removal_concurrent_lock_order_19179() {
    let (shared, nat_map, wire_map, indexes) = maps();
    let publish_keys: Vec<SessionKey> =
        (0..8u16).map(|i| key(130 + (i as u8), 45000 + i, 0)).collect();
    let churn_keys: Vec<SessionKey> =
        (0..8u16).map(|i| key(140 + (i as u8), 45100 + i, 0)).collect();
    let stop = Arc::new(AtomicBool::new(false));

    let churner = {
        let shared = Arc::clone(&shared);
        let nat_map = Arc::clone(&nat_map);
        let wire_map = Arc::clone(&wire_map);
        let indexes = indexes.clone();
        let churn_keys = churn_keys.clone();
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut iter = 0u16;
            while !stop.load(Ordering::Relaxed) {
                let k = &churn_keys[(iter as usize) % churn_keys.len()];
                let port = 35000 + (iter % 4);
                publish_shared_session(
                    &shared,
                    &nat_map,
                    &wire_map,
                    &indexes,
                    &row(k, snat(port), 5000 + u64::from(iter), 2, false),
                );
                remove_shared_session(&shared, &nat_map, &wire_map, &indexes, k);
                iter = iter.wrapping_add(1);
            }
        })
    };

    let reader = {
        let wire_map = Arc::clone(&wire_map);
        let indexes = indexes.clone();
        let probe_key = publish_keys[0].clone();
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let mut iter = 0u16;
            while !stop.load(Ordering::Relaxed) {
                let w = forward_wire_key(&probe_key, snat(35000 + (iter % 4)));
                let _ = lookup_shared_forward_wire_match(&wire_map, &indexes, &w);
                iter = iter.wrapping_add(1);
            }
        })
    };

    for round in 0..200u16 {
        for (idx, k) in publish_keys.iter().enumerate() {
            // Alternate SNAT ports (both distinct and colliding with churn_keys).
            let port = 35000 + ((round + idx as u16) % 4);
            publish_shared_session(
                &shared,
                &nat_map,
                &wire_map,
                &indexes,
                &row(k, snat(port), 1000 + u64::from(round), 1, false),
            );
        }
    }

    stop.store(true, Ordering::Relaxed);
    churner.join().expect("churner must not deadlock or panic");
    reader.join().expect("reader must not deadlock or panic");

    // Final cleanup: removing every canonical key must drain every wire alias
    // and every ambiguity owner registration — zero leaks.
    for k in publish_keys.iter().chain(churn_keys.iter()) {
        remove_shared_session(&shared, &nat_map, &wire_map, &indexes, k);
    }
    assert!(
        shared.lock_recover_for_test().is_empty(),
        "canonical map must be empty after teardown"
    );
    assert!(
        lock_shared_recover(&wire_map).is_empty(),
        "#19179: zero stale forward-wire aliases may survive teardown"
    );
    assert_eq!(
        lock_shared_recover(&indexes.wire_ambiguities).wire_owner_entry_count(),
        0,
        "#19179: zero stale wire ambiguity owner entries may survive teardown"
    );
    assert!(
        lock_shared_recover(&nat_map).is_empty(),
        "#19179: zero stale reverse-NAT aliases may survive teardown"
    );
}
