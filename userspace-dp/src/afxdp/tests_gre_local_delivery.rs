// GRE-to-self delivery, junos-host / host-inbound local delivery, and native GRE decap.
//
// Split out of afxdp/tests.rs (#4840) as a sibling `#[path]` test module
// loaded from afxdp/mod.rs. Pure code motion: every #[test] fn is moved
// verbatim; shared test-support helpers live in afxdp/tests_support.rs.
#![allow(unused_imports)]

use super::test_fixtures::*;
use super::tests_support::*;
use super::worker::WorkerTxPipeline;
use super::*;
use crate::test_zone_ids::*;
use crate::xsk_ffi::IfInfo;
use crate::{
    ClassOfServiceSnapshot, CoSDSCPClassifierEntrySnapshot, CoSDSCPClassifierSnapshot,
    CoSForwardingClassSnapshot, CoSIEEE8021ClassifierEntrySnapshot, CoSIEEE8021ClassifierSnapshot,
    CoSSchedulerMapEntrySnapshot, CoSSchedulerMapSnapshot, CoSSchedulerSnapshot,
    DestinationNATRuleSnapshot, FirewallFilterSnapshot, FirewallTermSnapshot,
    InterfaceAddressSnapshot, NeighborSnapshot, PolicyRuleSnapshot, RouteSnapshot,
    SourceNATRuleSnapshot, StaticNATRuleSnapshot, ThreeColorPolicerSnapshot, ZoneSnapshot,
};

/// #1885 session-HIT pin: the live keepalive/echo-reply stream rides
/// an EXISTING session (the first packet installs it), so the
/// session-hit leg must ALSO deliver the decapped inner packet
/// exactly once. Runs the same tagged GRE-to-self frame twice through
/// one (binding, sessions) pair and asserts both deliveries.
#[test]
fn gre_to_self_session_hit_delivery_is_inner_packet_exactly_once() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();

    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(80, &inner);

    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));

    for pass in ["session-miss", "session-hit"] {
        let meta = gre_to_self_outer_meta(80, frame.len());
        txn_run_descriptor_with_deliveries(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            &local_tunnel_deliveries,
        );
        let delivered = rx.try_recv().unwrap_or_else(|_| {
            panic!("{pass} pass must deliver the inner packet to the gr- channel")
        });
        assert_eq!(
            delivered, inner,
            "{pass} pass delivery must be the decapped INNER packet byte-identical"
        );
        assert!(
            rx.try_recv().is_err(),
            "{pass} pass must deliver exactly once"
        );
    }
}

/// #1885: VLAN-tagged underlay (the live reth0.80 topology). Pre-fix
/// the LocalDelivery arm sliced the ORIGINAL tagged outer frame at the
/// post-decap inner meta's l3_offset (14) — the payload started with
/// the dot1q TCI tail (`00 50 86 dd ...` in the issue strace) and
/// every TUN write failed EINVAL.
#[test]
fn gre_to_self_vlan_tagged_local_delivery_is_inner_packet_exactly_once() {
    assert_gre_to_self_delivers_inner_exactly_once(80);
}

/// #1885 blast radius: on an UNTAGGED underlay the mis-paired slice
/// started at the outer L3 header — a valid version nibble, so the TUN
/// write SUCCEEDED but delivered the still-encapsulated OUTER packet.
/// Byte-equality (not just the nibble check) pins this case.
#[test]
fn gre_to_self_untagged_local_delivery_is_inner_packet_exactly_once() {
    assert_gre_to_self_delivers_inner_exactly_once(0);
}

/// #1885 blast radius: NON-decapped local delivery was enqueued TWICE
/// (the in-arm desc-based call duplicated the leg's trailing
/// decap-aware chokepoint — both pass the same disposition filter).
/// A host-bound packet whose `local_ifindex` is not a registered
/// tunnel channel funnels to the kernel slow-path TUN; with no
/// reinjector wired the per-attempt `slow_path_drops` counter is the
/// enqueue-attempt observable: pre-#1885 this read 2, fixed it must
/// read exactly 1.
#[test]
fn unencapsulated_local_delivery_reinjects_slow_path_exactly_once() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    // #10645: dst is reth1.0's own 10.0.61.1, not the tunnel address: with
    // truthful attribution a packet to 10.255.0.1/30 resolves local_ifindex
    // 77 and takes the gr- tunnel channel, so it no longer exercises the
    // slow-path outlet this cell pins. The lan address keeps local_ifindex
    // 24 with no registered channel — the slow path, exactly once.
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 0, 61, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);

    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));

    let (_batch, dbg) = txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
    );

    assert_eq!(dbg.local, 1, "packet must take the LocalDelivery arm");
    assert!(
        rx.try_recv().is_err(),
        "a non-tunnel-ingress local packet must NOT hit the gr- channel"
    );
    assert_eq!(
        binding.live.slow_path_drops.load(Ordering::Relaxed),
        1,
        "exactly ONE slow-path enqueue attempt per LocalDelivery packet \
         (#1885 duplicate-enqueue pin — the in-arm call would make it 2)"
    );
}

/// #3019 LITERAL fail-on-revert (session-MISS): a `from-zone lan to-zone
/// junos-host then deny` policy DROPS a host-bound packet on the LocalDelivery
/// session-miss path, AFTER host-inbound admission. The packet is denied
/// (dbg.policy_deny == 1), never reaches the slow-path reinject
/// (slow_path_drops == 0), and no host-local session is cached. Remove the
/// `junos_host_policy_drops` call in the session-miss LocalDelivery arm and
/// this test goes RED (the packet would reinject to the slow path instead),
/// while `poll_descriptor_no_junos_host_policy_local_delivery_unchanged_session_miss`
/// stays GREEN.
#[test]
fn poll_descriptor_junos_host_deny_drops_local_delivery_session_miss() {
    let forwarding = build_forwarding_state(&junos_host_local_delivery_snapshot(Some("deny")));
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);

    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));

    let (_batch, dbg) = txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
    );

    assert_eq!(dbg.local, 1, "packet must take the LocalDelivery arm");
    assert_eq!(
        dbg.policy_deny, 1,
        "to-zone junos-host deny must drop the host-bound packet"
    );
    assert_eq!(
        binding.live.slow_path_drops.load(Ordering::Relaxed),
        0,
        "a junos-host-denied host-bound packet must NOT reach the slow-path \
         reinject (#3019 — the deny short-circuits before should_cache)"
    );
    assert_eq!(
        sessions.len(),
        0,
        "no host-local session may be cached for a junos-host-denied flow"
    );
    assert!(
        rx.try_recv().is_err(),
        "a denied packet must not reach any delivery channel"
    );
}

/// #3019 lifeline fail-safe (session-MISS GREEN pair): with NO junos-host
/// policy configured, a host-bound packet keeps pre-#3019 behavior — admitted
/// (dbg.policy_deny == 0) and reinjected to the slow path (slow_path_drops ==
/// 1). This stays GREEN when the LocalDelivery policy-eval call is removed,
/// proving the deny test above is the literal fail-on-revert sentinel and that
/// the change cannot newly deny management/host traffic.
#[test]
fn poll_descriptor_no_junos_host_policy_local_delivery_unchanged_session_miss() {
    let forwarding = build_forwarding_state(&junos_host_local_delivery_snapshot(None));
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    // #10645: dst is reth1.0's own address so the packet exercises the
    // slow-path outlet (the tunnel address now resolves local_ifindex 77
    // and takes the gr- channel instead).
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 0, 61, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);

    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));

    let (_batch, dbg) = txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
    );

    assert_eq!(dbg.local, 1, "packet must take the LocalDelivery arm");
    assert_eq!(
        dbg.policy_deny, 0,
        "no junos-host policy: host-bound packet must not be policy-denied"
    );
    assert_eq!(
        binding.live.slow_path_drops.load(Ordering::Relaxed),
        1,
        "no junos-host policy: host-bound packet keeps pre-#3019 slow-path reinject"
    );
    assert!(rx.try_recv().is_err());
}

/// #3706 LITERAL fail-on-revert (session-MISS): a `from-zone lan to-zone
/// junos-host then permit log session-init session-close` policy admits a
/// host-bound flow, and the installed local-delivery session MUST carry BOTH
/// log flags, the admitting `policy_id`, and a non-zero hit-counter handle.
/// Before #3706 the junos-host permit gate discarded its
/// [`PolicyEvaluationResult`], so the session installed with
/// `log_session_init`/`log_session_close = false`, `policy_id = 0`, and
/// `policy_counter_idx = 0` — the host-bound management session was unlogged and
/// unattributable. Revert the `JunosHostLocalPolicy::Permit` stamp (drop the
/// permit result on the local-delivery path) and this test goes RED, while
/// `poll_descriptor_junos_host_permit_no_log_local_delivery_no_overlog` stays
/// GREEN (a bare permit must not over-log).
#[test]
fn poll_descriptor_junos_host_permit_log_stamps_local_delivery_session_miss() {
    let snapshot = junos_host_local_delivery_permit_snapshot(true, true, 4242);
    let (log_init, log_close, policy_id, counter_idx, timeout_ns) =
        run_junos_host_permit_local_delivery(&snapshot);

    assert!(
        log_init,
        "#3706: to-zone junos-host `then permit log session-init` must stamp \
         log_session_init on the installed host-local session (was false)"
    );
    assert!(
        log_close,
        "#3706: `then permit log session-close` must stamp log_session_close \
         on the installed host-local session (was false)"
    );
    assert_eq!(
        policy_id, 4242,
        "#3706: the admitting junos-host policy id must be stamped so the \
         SESSION_CREATE/CLOSE RT_FLOW record attributes the flow (was the 0 \
         sentinel)"
    );
    assert_ne!(
        counter_idx, 0,
        "#3706: the admitting junos-host rule's 1-based hit-counter handle must \
         be stamped (was the 0 no-counter sentinel)"
    );
    assert_eq!(
        timeout_ns, None,
        "an application without an inactivity timeout must retain the use-global sentinel"
    );
}

/// #3706 GREEN pair (session-MISS): a `to-zone junos-host then permit` policy
/// with NO `then log` clause installs the host-local session but MUST NOT set
/// either log flag — proving the #3706 stamp propagates the policy's ACTUAL log
/// selection and does not blanket-log every permitted host-bound flow. The
/// admitting policy id is still stamped for attribution parity with transit.
#[test]
fn poll_descriptor_junos_host_permit_no_log_local_delivery_no_overlog() {
    let snapshot = junos_host_local_delivery_permit_snapshot(false, false, 77);
    let (log_init, log_close, policy_id, _counter_idx, timeout_ns) =
        run_junos_host_permit_local_delivery(&snapshot);

    assert!(
        !log_init,
        "a permit WITHOUT `then log` must not set log_session_init (no over-log)"
    );
    assert!(
        !log_close,
        "a permit WITHOUT `then log` must not set log_session_close (no over-log)"
    );
    assert_eq!(
        policy_id, 77,
        "the admitting junos-host policy id is stamped even without `then log`"
    );
    assert_eq!(
        timeout_ns, None,
        "unset application timeout uses global timeout"
    );
}

/// #12863 regression: a matched `to-zone junos-host` permit must propagate the
/// application's idle timeout into the LocalDelivery session metadata, just
/// like the transit permit path. Explicit and use-global values are covered.
#[test]
fn poll_descriptor_junos_host_permit_stamps_application_inactivity_timeout() {
    const APP_TIMEOUT_SECS: u32 = 45;
    const APP_TIMEOUT_NS: u64 = 45_000_000_000;

    for (timeout_secs, expected_ns) in [
        (Some(APP_TIMEOUT_SECS), Some(APP_TIMEOUT_NS)),
        (Some(0), None),
        (None, None),
    ] {
        let snapshot = junos_host_local_delivery_permit_snapshot_with_timeout(
            false,
            false,
            12863,
            timeout_secs,
        );
        let (_, _, _, _, actual_ns) = run_junos_host_permit_local_delivery(&snapshot);
        assert_eq!(
            actual_ns, expected_ns,
            "LocalDelivery timeout for application value {timeout_secs:?}"
        );
    }
}

/// #3706/#15664 fail-on-revert (established session-HIT exactly-once): a
/// `to-zone junos-host then permit` host-local session must count each
/// packet against the admitting rule's hit counter EXACTLY ONCE — parity
/// with transit. The #3706 MISS-install stamps a bound `policy_counter`;
/// #15664 counts permitted established hits through that bound handle at
/// the generic session-hit site, while the LocalDelivery junos-host
/// re-check re-derives the verdict WITHOUT counting a permit (it counts
/// only a matched Deny/Reject). Counting at BOTH sites would double-count
/// every established host-local permit packet (2N for N hits). This drives
/// 1 SYN (miss) + 3 established ACKs (hits) and asserts the rule's packet
/// counter == 4. Restore the counting re-eval (or drop the bound count)
/// and this goes RED (reads 7 or 1 respectively).
#[test]
fn poll_descriptor_junos_host_permit_established_hit_counts_once() {
    // No `then log`; policy id 55. Counting is orthogonal to the log flags.
    let snapshot = junos_host_local_delivery_permit_snapshot(false, false, 55);
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    // `stable_policy_rule_id` for a rule with no explicit rule_id is
    // "<from>-><to>/<name>". The fixture rule is lan -> junos-host / host-permit-log.
    let rule_id = "lan->junos-host/host-permit-log";
    let hit_packets = |f: &ForwardingState| -> u64 {
        f.policy
            .counter_snapshots()
            .into_iter()
            .find(|c| c.rule_id == rule_id)
            .map(|c| c.packets)
            .unwrap_or_else(|| panic!("missing policy counter for {rule_id}"))
    };

    // Packet 1: SYN => session MISS => install. The miss-site junos-host
    // re-eval counts this first packet once (cold path).
    let syn = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let syn_meta = txn_meta_v4(24, TCP_FLAG_SYN, syn.len() as u16);
    let (_b, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &syn,
        syn_meta,
        true,
    );
    assert_eq!(dbg.local, 1, "SYN must take the LocalDelivery arm");
    assert_eq!(
        sessions.len(),
        1,
        "the permitted SYN must install one host-local session"
    );
    assert_eq!(
        hit_packets(&forwarding),
        1,
        "the miss SYN counts once against the admitting rule (cold path)"
    );

    // Packets 2..=4: pure ACKs (0x10) on the SAME 5-tuple => session HIT. Each
    // must count exactly once (via the mandatory junos-host teardown re-eval).
    let ack = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let ack_meta = txn_meta_v4(24, 0x10_u8, ack.len() as u16);
    for i in 0..3 {
        let (_b, dbg) = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &ack,
            ack_meta,
            true,
        );
        assert_eq!(
            dbg.session_hit, 1,
            "established ACK #{i} must hit the installed host-local session"
        );
    }

    // #15664: hit counts are coalesced per worker thread; flush before
    // reading (the snapshots read the shared counter, not the pending
    // batch).
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        hit_packets(&forwarding),
        4,
        "#3706/#15664: 1 miss + 3 established hits must count EXACTLY 4 \
         packets against the admitting junos-host rule; double-counting \
         reads 7, counting only the miss reads 1"
    );
}

fn junos_host_two_rule_snapshot(inserted_first: bool) -> ConfigSnapshot {
    let inserted = PolicyRuleSnapshot {
        name: "allow-mgmt-subnet".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "junos-host".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        policy_id: 9001,
        ..Default::default()
    };
    let admitting = PolicyRuleSnapshot {
        name: "host-permit-log".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "junos-host".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["host-bgp-179".to_string()],
        application_terms: vec![crate::PolicyApplicationSnapshot {
            name: "host-bgp-179".to_string(),
            protocol: "tcp".to_string(),
            source_port: String::new(),
            destination_port: "179".to_string(),
            icmp_type: None,
            icmp_code: None,
            inactivity_timeout: None,
        }],
        action: "permit".to_string(),
        policy_id: 55,
        ..Default::default()
    };
    let mut snapshot = gre_to_self_snapshot();
    if inserted_first {
        snapshot.policies.push(inserted);
        snapshot.policies.push(admitting);
    } else {
        snapshot.policies.push(admitting);
    }
    snapshot
}

/// #15664 fail-on-revert (insert reorder): an established `to-zone
/// junos-host` session must keep counting against its ADMISSION-BOUND rule
/// after an `insert ... before` reorder, not the live first-match. The
/// session is admitted under `host-permit-log` (the only junos-host rule);
/// the forwarding state is then rebuilt with a broader `allow-mgmt-subnet`
/// permit inserted ahead of it through the SAME persistent counter store
/// (the coordinator's rebuild shape), so the admitting rule's Arc survives
/// while its positional index shifts. Pre-fix the hit re-eval counted the
/// live first-match, so the inserted rule would read 1 and the admitting
/// rule would stay at 1 — this goes RED. Post-fix the bound count reads
/// admitting == 2 / inserted == 0.
#[test]
fn local_delivery_session_hit_counts_bound_admitting_rule_across_insert_reorder_15664() {
    use crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters;

    let store = crate::policy::PolicyCounterStore::default();
    let admit_fw =
        build_forwarding_state_with_policy_counters(&junos_host_two_rule_snapshot(false), &store);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let hits = |f: &ForwardingState, name: &str| -> u64 {
        f.policy
            .counter_snapshots()
            .into_iter()
            .find(|c| c.rule_id.ends_with(name))
            .map(|c| c.packets)
            .unwrap_or_else(|| panic!("missing policy counter for {name}"))
    };
    let syn = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let syn_meta = txn_meta_v4(24, TCP_FLAG_SYN, syn.len() as u16);
    let (_b, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &admit_fw,
        &ha_state,
        &syn,
        syn_meta,
        true,
    );
    assert_eq!(dbg.local, 1, "SYN must take the LocalDelivery arm");
    assert_eq!(sessions.len(), 1, "the permitted SYN installs one session");
    assert_eq!(
        hits(&admit_fw, "host-permit-log"),
        1,
        "the miss SYN counts once against the admitting rule"
    );

    let live_fw =
        build_forwarding_state_with_policy_counters(&junos_host_two_rule_snapshot(true), &store);
    assert!(
        live_fw.policy.rules[0]
            .rule_id
            .ends_with("allow-mgmt-subnet"),
        "the inserted rule must occupy the live first-match slot"
    );
    let ack = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let ack_meta = txn_meta_v4(24, 0x10_u8, ack.len() as u16);
    let (_b, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &live_fw,
        &ha_state,
        &ack,
        ack_meta,
        true,
    );
    assert_eq!(
        dbg.session_hit, 1,
        "the ACK must HIT the established host-local session"
    );
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        hits(&live_fw, "host-permit-log"),
        2,
        "#15664: the established hit must count against the ADMITTING rule \
         through its bound handle, across the insert reorder (pre-fix the \
         live first-match re-eval leaves this at 1)"
    );
    assert_eq!(
        hits(&live_fw, "allow-mgmt-subnet"),
        0,
        "#15664: the INSERTED rule must not inherit the established \
         session's traffic (pre-fix it reads 1)"
    );
}

/// #15932 fail-on-revert (deny double-charge): an established host-local
/// session admitted under permit A must NOT charge A when a later hit is
/// denied by a newly inserted deny B — the packet charges B once and A
/// stays at its miss count. Pre-fix the bound permit charge ran before
/// the host gates, so the denied hit read A=2, B=1 for one dropped
/// packet. The fix defers the LocalDelivery bound charge until after
/// every host gate passes.
#[test]
fn local_delivery_denied_hit_charges_only_denying_rule_15932() {
    use crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters;

    // Admit under host-permit-log only.
    let store = crate::policy::PolicyCounterStore::default();
    let admit_fw =
        build_forwarding_state_with_policy_counters(&junos_host_two_rule_snapshot(false), &store);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();
    let hits = |f: &ForwardingState, name: &str| -> u64 {
        f.policy
            .counter_snapshots()
            .into_iter()
            .find(|c| c.rule_id.ends_with(name))
            .map(|c| c.packets)
            .unwrap_or(0)
    };
    let syn = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let syn_meta = txn_meta_v4(24, TCP_FLAG_SYN, syn.len() as u16);
    let (_b, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &admit_fw,
        &ha_state,
        &syn,
        syn_meta,
        true,
    );
    assert_eq!(dbg.local, 1, "SYN must take the LocalDelivery arm");
    assert_eq!(sessions.len(), 1, "the permitted SYN installs one session");
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        hits(&admit_fw, "host-permit-log"),
        1,
        "miss counts the permit once"
    );

    // Live config: a deny for the same tuple inserted ahead of the permit.
    let mut deny_snapshot = junos_host_two_rule_snapshot(false);
    deny_snapshot.policies.insert(
        0,
        PolicyRuleSnapshot {
            name: "host-deny-now".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "junos-host".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "deny".to_string(),
            policy_id: 9002,
            ..Default::default()
        },
    );
    let live_fw = build_forwarding_state_with_policy_counters(&deny_snapshot, &store);
    let ack = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        0x10_u8,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let ack_meta = txn_meta_v4(24, 0x10_u8, ack.len() as u16);
    let (_b, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &live_fw,
        &ha_state,
        &ack,
        ack_meta,
        true,
    );
    assert_eq!(
        dbg.session_hit, 1,
        "the ACK must HIT the established session"
    );
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        hits(&live_fw, "host-permit-log"),
        1,
        "#15932: a denied hit must NOT charge the admitting permit (pre-fix reads 2)"
    );
    assert_eq!(
        hits(&live_fw, "host-deny-now"),
        1,
        "#15932: the denying rule charges exactly once"
    );
    assert_eq!(sessions.len(), 0, "the denied hit tears the session down");
}

/// #3326 LITERAL fail-on-revert (session-MISS): a host-bound packet denied by
/// the zone host-inbound admission gate must increment the
/// `host_inbound_denied_packets` batch counter (which `syncBPFCountersLocked`
/// mirrors into `GlobalCtrHostInboundDeny` for REST/Prometheus/`show`). Remove
/// the `telemetry.counters.host_inbound_denied_packets += 1` bump in the
/// session-MISS host-inbound `None` arm and this test goes RED (the deny would
/// drop uncounted — the original bug). The admit-all companion below stays
/// GREEN, proving the bump fires ONLY on a real host-inbound deny.
#[test]
fn poll_descriptor_host_inbound_deny_counts_local_delivery_session_miss() {
    // gre_to_self_snapshot is default-permit with 10.255.0.1 firewall-local =>
    // LocalDelivery; add a present-but-empty host-inbound set on every zone so
    // the TCP/179 host-bound packet is denied (Junos deny-all posture).
    let mut forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let zone_ids: Vec<u32> = forwarding.zone_id_to_name.keys().copied().collect();
    assert!(
        !zone_ids.is_empty(),
        "fixture must define at least one zone"
    );
    for id in zone_ids {
        forwarding
            .zone_host_inbound
            .insert(id, crate::afxdp::types::ZoneHostInbound::default());
    }
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);

    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    assert_eq!(dbg.local, 1, "packet must take the LocalDelivery arm");
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "a host-inbound-denied host-bound packet must bump the host-inbound \
         deny counter (#3326 — was silently dropped uncounted)"
    );
    assert_eq!(
        sessions.len(),
        0,
        "no host-local session may be cached for a host-inbound-denied flow"
    );
}

/// #3610 fail-on-revert (session-MISS, poll loop): a host-bound packet denied by
/// the zone host-inbound admission gate must emit a tuple-rich RT_FLOW deny event
/// — the #3615 policy-deny event kind carried with the DISTINCT host-inbound
/// reason (6), not just the aggregate `host_inbound_denied_packets` counter — so
/// an operator can see WHICH control-plane flow was dropped. Remove the
/// `emit_host_inbound_deny` call in the session-MISS host-inbound `None` arm and
/// this goes RED (empty event channel). Also pins the #3610/M07 debug-counter
/// split: the deny bumps `dbg.host_inbound_deny`, NOT `dbg.policy_deny`.
#[test]
fn poll_descriptor_host_inbound_deny_emits_tuple_event_session_miss() {
    let mut forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let zone_ids: Vec<u32> = forwarding.zone_id_to_name.keys().copied().collect();
    assert!(
        !zone_ids.is_empty(),
        "fixture must define at least one zone"
    );
    for id in zone_ids {
        forwarding
            .zone_host_inbound
            .insert(id, crate::afxdp::types::ZoneHostInbound::default());
    }
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);

    let (batch, dbg, event_handle, event_rx) = txn_run_descriptor_capturing_events(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
    );

    assert_eq!(dbg.local, 1, "packet must take the LocalDelivery arm");
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "the #3326 aggregate host-inbound deny counter must still fire"
    );
    // #3610/M07: the deny is accounted on its own debug counter, not policy_deny.
    assert_eq!(
        dbg.host_inbound_deny, 1,
        "#3610/M07: host-inbound deny must bump dbg.host_inbound_deny"
    );
    assert_eq!(
        dbg.policy_deny, 0,
        "#3610/M07: host-inbound deny must NOT be conflated with dbg.policy_deny"
    );

    let event = event_rx
        .try_recv()
        .expect("#3610: host-inbound deny must emit a tuple-rich event")
        .decode_dataplane_event()
        .expect("host-inbound deny payload");
    assert_eq!(
        event.kind,
        crate::event_stream::codec::DataplaneEventKind::PolicyDeny
    );
    // Distinct host-inbound reason (6), NOT the transit policy-deny reason (5).
    assert_eq!(event.reason, 6, "host-inbound deny reason byte");
    assert_eq!(event.action, 0, "host-inbound is a silent drop → DENY");
    assert_eq!(event.protocol, PROTO_TCP);
    assert_eq!(event.src_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)));
    assert_eq!(event.dst_ip, IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)));
    assert_eq!(event.src_port, 12345);
    assert_eq!(event.dst_port, 179);
    assert_eq!(event.ingress_ifindex, 24);
    assert_eq!(event.policy_id, 0, "host-inbound admission is not a policy");
    assert!(
        event.timestamp_ns > 0,
        "poll-path host-inbound deny event must carry a real wall-clock timestamp"
    );
    // Rides the policy-deny per-kind stats, not a new event channel.
    assert_eq!(event_handle.dataplane_event_stats().policy_deny.sent, 1);
}

/// #3326 GREEN companion: with an admit-all host-inbound zone (the fixture zones
/// carry `system-services all` since #3705 — every known zone is enforcing, so
/// admit-all is now explicit rather than the removed configured=false default),
/// the same host-bound packet is admitted and the host-inbound deny counter
/// stays 0. Proves the #3326 bump cannot newly over-count admitted host/
/// management traffic.
#[test]
fn poll_descriptor_host_inbound_admit_does_not_count_deny_session_miss() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);

    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    assert_eq!(dbg.local, 1, "packet must take the LocalDelivery arm");
    assert_eq!(
        batch.host_inbound_denied_packets, 0,
        "admit-all host-inbound must NOT bump the host-inbound deny counter"
    );
}

/// #3019 LITERAL fail-on-revert (session-HIT): a tightened `to-zone junos-host
/// then deny` tears down an ALREADY ESTABLISHED host-bound session on the next
/// hit (mirroring the #3070 host-inbound re-check) and emits the policy-deny
/// RT_FLOW. Remove the `junos_host_policy_drops` call in the session-HIT
/// LocalDelivery arm and this test goes RED (the session would survive and no
/// PolicyDeny event would be emitted).
#[test]
fn poll_descriptor_junos_host_deny_drops_local_delivery_session_hit() {
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "host-deny".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "junos-host".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "deny".to_string(),
        ..Default::default()
    }];
    snapshot.interfaces[0].addresses = vec![InterfaceAddressSnapshot {
        family: "inet".to_string(),
        address: "10.0.61.1/24".to_string(),
        scope: 0,
    ..Default::default()
}];

    let forwarding = build_forwarding_state(&snapshot);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut frame = build_policy_deny_tcp_syn_frame(crate::afxdp::tests_support::TEST_LAN_MAC);
    set_ipv4_dst(&mut frame, Ipv4Addr::new(10, 0, 61, 1));
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128;
    let meta_offset = frame_offset - meta_len;
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: meta_len as u16,
        ingress_ifindex: 24,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 54,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: TCP_FLAG_SYN,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    let meta_bytes = unsafe {
        std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
    };
    unsafe {
        binding
            .umem
            .area()
            .slice_mut_unchecked(meta_offset, meta_len)
            .expect("meta slice")
            .copy_from_slice(meta_bytes);
        binding
            .umem
            .area()
            .slice_mut_unchecked(frame_offset, frame.len())
            .expect("frame slice")
            .copy_from_slice(&frame);
    }
    binding.xsk.rx.push_for_test(XdpDesc {
        addr: frame_offset as u64,
        len: frame.len() as u32,
        options: 0,
    });

    let ident = binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(&binding));
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding: &forwarding,
        ha_state: &ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        slow_path: None,
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut sessions = SessionTable::new();
    let flow_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1)),
        src_port: 12345,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let local_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            local_ifindex: 24,
            egress_ifindex: 24,
            tx_ifindex: 24,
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
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let local_metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_LAN_ZONE_ID,
    egress_zone: TEST_LAN_ZONE_ID,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: 0,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, };
    assert!(sessions.install_with_protocol_with_origin(
        flow_key.clone(),
        local_decision,
        local_metadata.clone(),
        SessionOrigin::LocalMiss,
        123_000_000_000,
        PROTO_TCP,
        TCP_FLAG_SYN,
    ));
    let shared_entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: flow_key.clone(),
    decision: local_decision,
    metadata: local_metadata,
    leak_incarnation: 0,
    origin: SessionOrigin::LocalMiss,
    protocol: PROTO_TCP,
    tcp_flags: TCP_FLAG_SYN,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
            persistent_lease_hold: None,
        source_nat_static: None,
    };
    publish_shared_session(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &shared_entry,
    );
    assert_eq!(sessions.drain_deltas(16).len(), 1, "initial open delta");
    let mut screen = ScreenState::new();
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area_handle = UmemAreaHandle::from_umem(&binding.umem);

    poll_binding_process_descriptor(
        &mut binding,
        0,
        &area_handle,
        1,
        &mut sessions,
        &mut screen,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        123_000_000_000,
        123,
        0,
        0,
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
    );

    let event = event_rx
        .try_recv()
        .expect("policy-deny event from junos-host deny on cached local session hit")
        .decode_dataplane_event()
        .expect("policy-deny payload");
    assert_eq!(
        event.kind,
        crate::event_stream::codec::DataplaneEventKind::PolicyDeny
    );
    assert_eq!(event.ingress_zone_id, TEST_LAN_ZONE_ID as u16);
    assert_eq!(event.src_port, 12345);
    assert_eq!(event.dst_port, 5201);
    assert_eq!(
        sessions.len(),
        0,
        "junos-host deny must tear down the cached session"
    );
    let deltas = sessions.drain_deltas(16);
    assert_eq!(deltas.len(), 1);
    assert_eq!(deltas[0].kind, SessionDeltaKind::Close);
    assert_eq!(deltas[0].key, flow_key);
    assert!(telemetry.dbg.policy_deny >= 1);
    assert_eq!(event_handle.dataplane_event_stats().policy_deny.sent, 1);
}

/// #1885 decap-level consistency pin: on VLAN-TAGGED ingress the decap
/// must produce a synthetic frame and an inner meta that describe EACH
/// OTHER — `synthetic[meta.l3_offset..]` IS the inner packet. (The
/// poll-descriptor defect was pairing this inner meta with the
/// original outer frame instead of the synthetic one.)
#[test]
fn native_gre_decap_tagged_ingress_yields_self_consistent_frame_meta() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(80, &inner);
    let meta = gre_to_self_outer_meta(80, frame.len());
    let decap = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("tagged GRE-to-self outer frame must decap");
    assert_eq!(
        &decap.frame[decap.meta.l3_offset as usize..],
        &inner[..],
        "synthetic frame and inner meta must be self-consistent"
    );
    assert_eq!(decap.meta.ingress_ifindex, 77);
    assert_eq!(decap.meta.addr_family, libc::AF_INET as u8);
}

/// #11809: the GRE-decapped inner DSCP, not the outer tunnel DSCP, selects the CoS queue.
#[test]
fn native_gre_decap_classifies_from_inner_dscp_11809() {
    let mut snapshot = gre_to_self_snapshot();
    // Queues materialize on egress; bind the BA classifier to the GRE logical
    // ingress so the decapped inner DSCP is trusted for classification.
    let gre_ingress = snapshot
        .interfaces
        .iter_mut()
        .find(|interface| interface.name == "gr-0/0/0.0")
        .expect("GRE logical ingress unit exists");
    gre_ingress.cos_dscp_classifier = "wan-classifier".to_string();
    snapshot.interfaces.push(crate::InterfaceSnapshot {
        name: "dscp-egress".to_string(),
        ifindex: 202,
        cos_shaping_rate_bytes_per_sec: 10_000_000,
        cos_shaping_burst_bytes: 256_000,
        cos_scheduler_map: "wan-map".to_string(),
        ..Default::default()
    });
    snapshot.class_of_service = Some(ClassOfServiceSnapshot {
        forwarding_classes: vec![
            CoSForwardingClassSnapshot {
                name: "best-effort".to_string(),
                queue: 0,
            },
            CoSForwardingClassSnapshot {
                name: "expedited-forwarding".to_string(),
                queue: 1,
            },
        ],
        dscp_classifiers: vec![CoSDSCPClassifierSnapshot {
            name: "wan-classifier".to_string(),
            entries: vec![CoSDSCPClassifierEntrySnapshot {
                forwarding_class: "expedited-forwarding".to_string(),
                loss_priority: String::new(),
                dscp_values: vec![46],
            }],
        }],
        ieee8021_classifiers: vec![],
        dscp_rewrite_rules: vec![],
        schedulers: vec![
            CoSSchedulerSnapshot {
                name: "be-sched".to_string(),
                transmit_rate_bytes: 4_000_000,
                transmit_rate_percent: 0.0,
                transmit_rate_exact: false,
                priority: "low".to_string(),
                buffer_size_bytes: 128_000,
                buffer_size_percent: 0.0,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: String::new(),
                codel_target_ns: 0,
                ..Default::default()
            },
            CoSSchedulerSnapshot {
                name: "ef-sched".to_string(),
                transmit_rate_bytes: 6_000_000,
                transmit_rate_percent: 0.0,
                transmit_rate_exact: false,
                priority: "strict-high".to_string(),
                buffer_size_bytes: 64_000,
                buffer_size_percent: 0.0,
                surplus_sharing: false,
                equal_flow_enforcement: false,
                equal_flow_target_policy: String::new(),
                codel_target_ns: 0,
                ..Default::default()
            },
        ],
        scheduler_maps: vec![CoSSchedulerMapSnapshot {
            name: "wan-map".to_string(),
            entries: vec![
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "best-effort".to_string(),
                    scheduler: "be-sched".to_string(),
                },
                CoSSchedulerMapEntrySnapshot {
                    forwarding_class: "expedited-forwarding".to_string(),
                    scheduler: "ef-sched".to_string(),
                },
            ],
        }],
        inet_precedence_classifiers: vec![],
    });
    let forwarding = build_forwarding_state(&snapshot);
    let set_ipv4_dscp = |packet: &mut [u8], l3_offset: usize, dscp: u8| {
        packet[l3_offset + 1] = dscp << 2;
        packet[l3_offset + 10..l3_offset + 12].fill(0);
        let checksum = checksum16(&packet[l3_offset..l3_offset + 20]);
        packet[l3_offset + 10..l3_offset + 12].copy_from_slice(&checksum.to_be_bytes());
    };

    for (outer_dscp, inner_dscp, expected_queue) in [(0, 46, 1), (46, 0, 0)] {
        let mut inner = build_gre_inner_icmp_packet_v4();
        set_ipv4_dscp(&mut inner, 0, inner_dscp);
        let mut frame = build_gre_to_self_outer_frame_v4(80, &inner);
        set_ipv4_dscp(&mut frame, 18, outer_dscp);
        let mut outer_meta = gre_to_self_outer_meta(80, frame.len());
        outer_meta.dscp = outer_dscp;
        let decap = try_native_gre_decap_from_frame(&frame, outer_meta, &forwarding)
            .expect("well-formed GRE frame must decap");

        assert_eq!(
            decap.meta.dscp, inner_dscp,
            "outer DSCP {outer_dscp} must not replace inner DSCP {inner_dscp}",
        );
        assert_eq!(
            crate::afxdp::tx::resolve_cos_queue_id(&forwarding, 202, decap.meta, None),
            Some(expected_queue),
            "outer DSCP {outer_dscp}, inner DSCP {inner_dscp} must select the inner DSCP queue",
        );
    }
}

/// #2782 fail-on-revert: a Checksum-Present GRE frame (C bit set, valid
/// checksum) MUST decap to the inner packet — exactly the inner bytes at
/// the correct offset. Before #2782 the decap path returned `None` the
/// instant the C bit was seen (an uncounted blackhole of any checksummed
/// peer, e.g. a vSRX with GRE checksum enabled). Reverting the
/// skip+validate makes this row drop and the assert fires.
#[test]
fn native_gre_decap_checksum_present_yields_inner_packet() {
    // #6891: this test observes the process-global GRE_DECAP_CHECKSUM_INVALID_DROPS
    // counter; hold the lock so the sibling that bumps it cannot interleave.
    let _counter_guard = crate::afxdp::gre::gre_checksum_counter_test_lock();
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_checksum_present_outer_frame_v4(
        80,
        crate::afxdp::gre::GRE_FLAG_CHECKSUM,
        0,
        0,
        &inner,
        false,
    );
    let meta = gre_to_self_outer_meta(80, frame.len());
    let before = crate::afxdp::gre::GRE_DECAP_CHECKSUM_INVALID_DROPS.load(Ordering::Relaxed);
    let decap = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("checksum-present GRE frame must decap (RFC 2784 §2.1 / RFC 2890)");
    assert_eq!(
        &decap.frame[decap.meta.l3_offset as usize..],
        &inner[..],
        "decapped inner must be byte-identical and at the correct offset"
    );
    assert_eq!(decap.meta.addr_family, libc::AF_INET as u8);
    assert_eq!(
        crate::afxdp::gre::GRE_DECAP_CHECKSUM_INVALID_DROPS.load(Ordering::Relaxed),
        before,
        "a VALID checksum must not bump the invalid-drop counter"
    );
}

/// An unkeyed endpoint matches only a GRE header with the K bit clear.
/// Keyed endpoints still match their exact nonzero 32-bit key.
#[test]
fn gre_key_zero_endpoint_requires_key_absent_11296() {
    const GRE_KEY: u32 = 42;
    let unkeyed_forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let frame_with_key = |key: u32| {
        build_gre_checksum_present_outer_frame_v4(
            0,
            crate::afxdp::gre::GRE_FLAG_KEY,
            key,
            0,
            &inner,
            false,
        )
    };

    let absent_key = build_gre_to_self_outer_frame_v4(0, &inner);
    let meta = gre_to_self_outer_meta(0, absent_key.len());
    assert!(
        try_native_gre_decap_from_frame(&absent_key, meta, &unkeyed_forwarding).is_some(),
        "an unkeyed endpoint must accept a GRE header without the K bit"
    );

    let present_zero = frame_with_key(0);
    let meta = gre_to_self_outer_meta(0, present_zero.len());
    assert!(
        try_native_gre_decap_from_frame(&present_zero, meta, &unkeyed_forwarding).is_none(),
        "K-present with key zero must not match an endpoint configured as unkeyed"
    );

    let present_nonzero = frame_with_key(GRE_KEY);
    let meta = gre_to_self_outer_meta(0, present_nonzero.len());
    assert!(
        try_native_gre_decap_from_frame(&present_nonzero, meta, &unkeyed_forwarding).is_none(),
        "a keyed GRE frame must not match an unkeyed endpoint"
    );

    let mut keyed_snapshot = gre_to_self_snapshot();
    keyed_snapshot.tunnel_endpoints[0].key = GRE_KEY;
    let keyed_forwarding = build_forwarding_state(&keyed_snapshot);
    let matching_key = frame_with_key(GRE_KEY);
    let meta = gre_to_self_outer_meta(0, matching_key.len());
    assert!(
        try_native_gre_decap_from_frame(&matching_key, meta, &keyed_forwarding).is_some(),
        "a keyed endpoint must accept its exact present key"
    );
    let meta = gre_to_self_outer_meta(0, present_zero.len());
    assert!(
        try_native_gre_decap_from_frame(&present_zero, meta, &keyed_forwarding).is_none(),
        "a keyed endpoint must reject key zero when its configured key differs"
    );

    let absent_key = build_gre_to_self_outer_frame_v4(0, &inner);
    let meta = gre_to_self_outer_meta(0, absent_key.len());
    assert!(
        try_native_gre_decap_from_frame(&absent_key, meta, &keyed_forwarding).is_none(),
        "a keyed endpoint must reject a key-absent GRE header"
    );

    let mismatched_key = frame_with_key(GRE_KEY + 1);
    let meta = gre_to_self_outer_meta(0, mismatched_key.len());
    assert!(
        try_native_gre_decap_from_frame(&mismatched_key, meta, &keyed_forwarding).is_none(),
        "a keyed endpoint must reject a different present key"
    );
}

/// #2782: composed optional fields — C + Key + Sequence all present. The
/// Checksum+Reserved1 (4B) precedes Key (4B) precedes Sequence (4B) per
/// RFC 2890; the decap must skip ALL three to land on the inner payload. The
/// nonzero key matches the configured keyed endpoint.
#[test]
fn native_gre_decap_checksum_key_sequence_present_yields_inner_packet() {
    let mut snapshot = gre_to_self_snapshot();
    snapshot.tunnel_endpoints[0].key = 42;
    let forwarding = build_forwarding_state(&snapshot);
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_checksum_present_outer_frame_v4(
        80,
        crate::afxdp::gre::GRE_FLAG_CHECKSUM
            | crate::afxdp::gre::GRE_FLAG_KEY
            | crate::afxdp::gre::GRE_FLAG_SEQUENCE,
        0x0000_002a,
        0x0000_002a,
        &inner,
        false,
    );
    let meta = gre_to_self_outer_meta(80, frame.len());
    let decap = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("C+Key+Seq GRE frame must decap with all optional fields skipped");
    assert_eq!(
        &decap.frame[decap.meta.l3_offset as usize..],
        &inner[..],
        "decapped inner must be byte-identical with C+Key+Seq present"
    );
}

/// #2782: a Checksum-Present frame whose checksum does NOT verify is a
/// COUNTED drop (not a silent blackhole, not a misforward). The
/// `gre_decap_checksum_invalid_drops_total` counter must advance by one
/// and the decap must return `None`.
#[test]
fn native_gre_decap_checksum_invalid_drops_and_counts() {
    // #6891: this test observes the process-global GRE_DECAP_CHECKSUM_INVALID_DROPS
    // counter; hold the lock so the sibling that bumps it cannot interleave.
    let _counter_guard = crate::afxdp::gre::gre_checksum_counter_test_lock();
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_checksum_present_outer_frame_v4(
        80,
        crate::afxdp::gre::GRE_FLAG_CHECKSUM,
        0,
        0,
        &inner,
        true, // corrupt a payload byte after sealing the checksum
    );
    let meta = gre_to_self_outer_meta(80, frame.len());
    let before = crate::afxdp::gre::GRE_DECAP_CHECKSUM_INVALID_DROPS.load(Ordering::Relaxed);
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "a corrupt-checksum GRE frame must be dropped, not misforwarded"
    );
    assert_eq!(
        crate::afxdp::gre::GRE_DECAP_CHECKSUM_INVALID_DROPS.load(Ordering::Relaxed),
        before + 1,
        "an invalid GRE checksum must bump the specific drop counter"
    );
}

/// #2782 fail-closed: a Checksum-Present frame truncated past the 4-byte
/// Checksum+Reserved1 field must NOT over-read — it returns `None`. Here
/// the outer IP Total Length lies (claims a full frame) but the captured
/// frame is cut right after the flags/proto word, so the checksum-region
/// bound or the post-field bounds-check rejects it.
#[test]
fn native_gre_decap_checksum_present_truncated_header_fails_closed() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let mut frame = build_gre_checksum_present_outer_frame_v4(
        80,
        crate::afxdp::gre::GRE_FLAG_CHECKSUM,
        0,
        0,
        &inner,
        false,
    );
    // Cut the frame so only the 4-byte GRE flags/proto word survives —
    // the Checksum+Reserved1 field is gone. The outer IP Total Length
    // still claims the original (longer) length.
    let l3 = gre_to_self_outer_meta(80, frame.len()).l3_offset as usize;
    frame.truncate(l3 + 20 + 4);
    let meta = gre_to_self_outer_meta(80, frame.len());
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "a truncated checksum-present GRE header must fail closed (no over-read)"
    );
}

/// #2327 fail-on-revert: a GRE (proto-47) frame whose outer tuple/key
/// match ONLY a non-GRE (here: WireGuard) tunnel row must NOT be
/// decapsulated as GRE. Pre-#2327 `match_tunnel_endpoint` scanned
/// `tunnel_endpoints.values()` ignoring `mode`, so any row whose outer
/// tuple lined up was decapped as GRE. We mutate the built state so the
/// ONLY endpoint that carries the matching outer tuple is mode
/// "wireguard" — the GRE decap must return `None` (no match / drop),
/// never decap the WireGuard endpoint's traffic as GRE. If the
/// kind-segregation in `match_tunnel_endpoint` / the build-side
/// `gre_decap_index` is reverted, this row reappears and the assert
/// fires.
#[test]
fn gre_decap_does_not_match_wireguard_row_with_same_outer_tuple() {
    let mut forwarding = build_forwarding_state(&gre_to_self_snapshot());
    // Flip the single (GRE) endpoint to WireGuard while keeping the
    // exact outer tuple/key the inbound frame matches, and drop it from
    // the kind-segregated decap index (as the WG build path would).
    let id = 824u16;
    if let Some(ep) = forwarding.tunnel_endpoints.get_mut(&id) {
        ep.mode = "wireguard".to_string();
        ep.kind = TunnelKind::WireGuard;
    }
    forwarding.gre_decap_index.clear();

    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(80, &inner);
    let meta = gre_to_self_outer_meta(80, frame.len());
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "a GRE frame matching only a WireGuard row must NOT decap as GRE"
    );
}

/// #2327 fail-on-revert (defense-in-depth pin): even if the build-side
/// index were wrong and surfaced a non-GRE endpoint id for the inbound
/// tuple, the per-candidate `tunnel_mode_kind` re-check in
/// `match_tunnel_endpoint` must reject it. Here the decap index DOES
/// point at the endpoint, but the endpoint's mode is non-GRE — the
/// match must still be `None`.
#[test]
fn gre_decap_rejects_non_gre_candidate_even_if_indexed() {
    let mut forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let id = 824u16;
    if let Some(ep) = forwarding.tunnel_endpoints.get_mut(&id) {
        ep.mode = "wireguard".to_string();
        ep.kind = TunnelKind::WireGuard;
    }
    // Index intentionally left pointing at the now-WireGuard endpoint to
    // exercise the per-candidate kind re-check.
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(80, &inner);
    let meta = gre_to_self_outer_meta(80, frame.len());
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "the per-candidate kind re-check must reject a non-GRE endpoint \
         even when the decap index lists it"
    );
}

/// #2327 fail-on-revert: a genuine GRE frame matching a GRE-mode row
/// still decaps (the kind-segregation must not break the happy path).
/// Complements the existing
/// `native_gre_decap_tagged_ingress_yields_self_consistent_frame_meta`.
#[test]
fn gre_decap_still_matches_genuine_gre_row() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(80, &inner);
    let meta = gre_to_self_outer_meta(80, frame.len());
    let decap = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("a genuine GRE frame matching a GRE row must still decap");
    assert_eq!(
        &decap.frame[decap.meta.l3_offset as usize..],
        &inner[..],
        "decapped inner packet must be byte-identical"
    );
}

// ====================================================================
// #2376: GRE decap inner-L4 minimum-header bounds (UDP/ICMP/ICMPv6).
//
// The inner-protocol parser length-validated inner TCP but advanced the
// UDP/ICMP/ICMPv6 payload offset by 8 with NO minimum-header bounds
// check. The inner is trimmed to its IP-declared total length before the
// parse, so an inner whose declared length ends before its L4 header
// (e.g. IPv4 total_len = ihl + 2, proto = UDP) survived and stamped a
// synthetic `protocol`/`l4_offset`/`payload_offset` from bytes that are
// not a real L4 header — `payload_offset` even pointed past the packet
// end. The fix fails CLOSED (no decap) when the inner cannot contain the
// claimed 8-byte L4 minimum header. These tests pin that contract and
// the anti-over-reject happy path. They drive
// `try_native_gre_decap_from_frame` directly so the assertion is on the
// decap chokepoint, not a downstream consumer.
// ====================================================================

/// A GRE packet whose IPv4 inner declares UDP but its IP-declared length
/// ends before the 8-byte UDP header (total_len = ihl + 2). Pre-#2376
/// this stamped `protocol = UDP`, `l4_offset = ihl`, and
/// `payload_offset = ihl + 8` (past the packet end) from non-L4 bytes.
/// The guard must now drop (decap returns `None`). FAILS if the
/// `packet.len() >= ihl + 8` guard is removed.
#[test]
fn gre_decap_drops_truncated_udp_inner_v4() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_v4(PROTO_UDP, 2); // only 2 of 8 UDP bytes declared
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "a GRE inner declaring UDP but shorter than the 8-byte UDP \
         header must fail closed (no decap), not stamp synthetic ports \
         from out-of-bounds bytes"
    );
}

/// Same as above for an IPv4 ICMP inner shorter than its 8-byte header.
#[test]
fn gre_decap_drops_truncated_icmp_inner_v4() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_v4(PROTO_ICMP, 3); // only 3 of 8 ICMP bytes declared
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "a GRE inner declaring ICMP but shorter than the 8-byte ICMP \
         header must fail closed (no decap)"
    );
}

/// IPv6 inner declaring UDP but with payload_len < 8 (the UDP header does
/// not fit). FAILS if the IPv6 `packet.len() >= l4 + 8` guard is removed.
#[test]
fn gre_decap_drops_truncated_udp_inner_v6() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_v6(PROTO_UDP, 4); // 4 of 8 UDP bytes
    let frame = build_gre_to_self_outer_frame_with_inner(0x86dd, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "an IPv6 GRE inner declaring UDP shorter than the 8-byte UDP \
         header must fail closed (no decap)"
    );
}

/// IPv6 inner declaring ICMPv6 but with payload_len < 8.
#[test]
fn gre_decap_drops_truncated_icmpv6_inner_v6() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_v6(PROTO_ICMPV6, 7); // 7 of 8 ICMPv6 bytes
    let frame = build_gre_to_self_outer_frame_with_inner(0x86dd, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "an IPv6 GRE inner declaring ICMPv6 shorter than the 8-byte \
         header must fail closed (no decap)"
    );
}

/// #2376 anti-over-reject: a WELL-FORMED GRE-tunneled UDP inner (full
/// 8-byte UDP header + payload) still decaps and stamps the correct
/// ports / L4 offset. Guards the happy path against an over-strict
/// length check. The synthetic inner meta's `l4_offset` is `14 + ihl`
/// (eth + IP header) and the stamped ports come from the real UDP header.
#[test]
fn gre_decap_well_formed_udp_inner_v4_still_decaps_with_ports() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let mut inner = build_gre_inner_v4(PROTO_UDP, 8 + 4); // full UDP header + 4B payload
    // src port 0x1234, dst port 0x5678, length 16, checksum 0 (unchecked).
    inner[20..28].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x00, 0x10, 0x00, 0x00]);
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    let decap = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("a well-formed GRE-tunneled UDP inner must still decap");
    assert_eq!(decap.meta.protocol, PROTO_UDP);
    assert_eq!(decap.meta.l4_offset, 14 + 20, "inner L4 at eth+IP header");
    assert_eq!(decap.meta.flow_src_port, 0x1234, "stamped UDP src port");
    assert_eq!(decap.meta.flow_dst_port, 0x5678, "stamped UDP dst port");
    assert_eq!(
        &decap.frame[decap.meta.l3_offset as usize..],
        &inner[..],
        "synthetic frame and inner meta must stay self-consistent"
    );
}

// ====================================================================
// #10652: GRE decap PT/nibble agreement (kernel TUN parses by nibble).
//
// The GRE Protocol Type is the sender's CLAIM about the inner family;
// the inner packet's own version nibble is what the kernel TUN
// (`IFF_NO_PI`) parses by. Everything below the PT lookup — the
// family-keyed trim, the inner parse, and the `inner_family` stamped
// into `meta.addr_family` — keys on the PT-derived family, so a
// PT/nibble mismatch was adjudicated as one family and delivered as
// another. The fix fails CLOSED (no decap) on mismatch. These cells
// pin both mismatch directions plus the v6 matched happy path (no
// v6-inner success pin existed); they drive
// `try_native_gre_decap_from_frame` directly so the assertion is on
// the decap chokepoint, not a downstream consumer.
// ====================================================================

/// PT claims IPv4 (0x0800) but the inner version nibble says 6: fail
/// closed (decap returns `None`). The fixture is the well-formed v4
/// UDP inner with ONLY the version nibble flipped 4 -> 6 (IHL 5 and
/// the header checksum preserved) — pre-#10652 no decap-stage reader
/// inspected the version nibble, so this decapped exactly like the
/// #2376 happy path. FAILS if the nibble guard is removed.
#[test]
fn gre_decap_refuses_pt_v4_inner_nibble_v6_mismatch() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let mut inner = build_gre_inner_v4(PROTO_UDP, 8 + 4); // full UDP header + 4B payload
    inner[20..28].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x00, 0x10, 0x00, 0x00]);
    inner[0] = 0x65; // version 6, IHL 5 — PT still claims IPv4
    inner[10] = 0;
    inner[11] = 0;
    let sum = checksum16(&inner[0..20]);
    inner[10] = (sum >> 8) as u8;
    inner[11] = sum as u8;
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    let before = forwarding.gre_decap_counters.pt_nibble_mismatch_refusals();
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "PT=IPv4 with an inner version nibble of 6 must fail closed \
         (no decap), not adjudicate-as-v4 and deliver-as-v6"
    );
    assert_eq!(
        forwarding.gre_decap_counters.pt_nibble_mismatch_refusals(),
        before + 1,
        "a PT/nibble mismatch offered to a configured GRE endpoint is a counted refusal"
    );
}

/// PT claims IPv6 (0x86dd) but the inner version nibble says 4: fail
/// closed. Mirror of the above: the well-formed v6 UDP inner with
/// ONLY the version nibble flipped 6 -> 4 (TC-high 0 preserved; IPv6
/// has no header checksum to reseal). FAILS if the nibble guard is
/// removed.
#[test]
fn gre_decap_refuses_pt_v6_inner_nibble_v4_mismatch() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let mut inner = build_gre_inner_v6(PROTO_UDP, 8 + 4); // full UDP header + 4B payload
    inner[40..48].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x00, 0x10, 0x00, 0x00]);
    inner[0] = 0x40; // version 4, TC-high 0 — PT still claims IPv6
    let frame = build_gre_to_self_outer_frame_with_inner(0x86dd, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    let before = forwarding.gre_decap_counters.pt_nibble_mismatch_refusals();
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "PT=IPv6 with an inner version nibble of 4 must fail closed \
         (no decap), not adjudicate-as-v6 and deliver-as-v4"
    );
    assert_eq!(
        forwarding.gre_decap_counters.pt_nibble_mismatch_refusals(),
        before + 1,
        "a PT/nibble mismatch offered to a configured GRE endpoint is a counted refusal"
    );
}

/// Transit GRE can encounter the same malformed PT/nibble pair, but without
/// a matching tunnel endpoint that is not a refused decapsulation and is not
/// included in the endpoint-specific counter.
#[test]
fn gre_decap_pt_nibble_mismatch_counter_ignores_transit_gre() {
    let forwarding = ForwardingState::default();
    let mut inner = build_gre_inner_v4(PROTO_UDP, 8 + 4);
    inner[0] = 0x65;
    inner[10] = 0;
    inner[11] = 0;
    let sum = checksum16(&inner[0..20]);
    inner[10] = (sum >> 8) as u8;
    inner[11] = sum as u8;
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());

    assert!(try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none());
    assert_eq!(
        forwarding.gre_decap_counters.pt_nibble_mismatch_refusals(),
        0,
        "transit GRE without a matching configured endpoint is not counted"
    );
}

/// An empty inner has no version nibble to disagree with. It is refused, but
/// is not charged to the PT/nibble mismatch counter.
#[test]
fn gre_decap_pt_nibble_mismatch_counter_ignores_missing_inner_nibble() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &[]);
    let meta = gre_to_self_outer_meta(0, frame.len());

    assert!(try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none());
    assert_eq!(
        forwarding.gre_decap_counters.pt_nibble_mismatch_refusals(),
        0,
        "a missing inner nibble is not a PT/nibble mismatch"
    );
}

/// #10652 anti-over-reject: a PT/nibble MATCHED v6 inner (PT 0x86dd,
/// nibble 6) still decaps with the v6 family stamped. The mismatch
/// cells above also pass under a broken comparison that drops every
/// v6-PT frame, so this pins the happy path they cannot see.
#[test]
fn gre_decap_pt_v6_inner_nibble_v6_still_decaps() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let mut inner = build_gre_inner_v6(PROTO_UDP, 8 + 4); // full UDP header + 4B payload
    inner[40..48].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x00, 0x10, 0x00, 0x00]);
    let frame = build_gre_to_self_outer_frame_with_inner(0x86dd, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    let decap = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("a PT/nibble-matched v6 inner must still decap");
    assert_eq!(decap.meta.addr_family, libc::AF_INET6 as u8);
    assert_eq!(decap.meta.protocol, PROTO_UDP);
    assert_eq!(decap.meta.l4_offset, 14 + 40, "inner L4 at eth+IPv6 header");
    assert_eq!(decap.meta.flow_src_port, 0x1234, "stamped UDP src port");
    assert_eq!(decap.meta.flow_dst_port, 0x5678, "stamped UDP dst port");
    assert_eq!(
        &decap.frame[decap.meta.l3_offset as usize..],
        &inner[..],
        "synthetic frame and inner meta must stay self-consistent"
    );
    assert_eq!(
        forwarding.gre_decap_counters.pt_nibble_mismatch_refusals(),
        0,
        "matched PT/nibble traffic does not increment the refusal counter"
    );
}

/// #10653: the decap index is keyed by the outer tuple alone, so without a
/// transport-domain gate an outer carrying the tunnel's addresses and key
/// decaps in ANY routing domain and its inner is judged as the tunnel's
/// zone. These cells pin the gate: same VRF decaps, cross-VRF refuses.
fn gre_vrf_snapshot_10653(
    transport_table: &str,
    ingress_instance: Option<(&str, u32)>,
) -> ConfigSnapshot {
    let mut snapshot = gre_to_self_snapshot();
    snapshot.tunnel_endpoints[0].transport_table = transport_table.to_string();
    if let Some((instance, domain)) = ingress_instance {
        for iface in snapshot.interfaces.iter_mut() {
            if iface.ifindex == 11 || iface.ifindex == 12 {
                iface.routing_instance = instance.to_string();
                iface.routing_domain = domain;
            }
        }
        // #11567: a same-VRF control must still have a real resolvable
        // underlay in that transport table, not only matching ingress
        // metadata.
        for route in &mut snapshot.routes {
            if route.family == "inet" {
                route.table = transport_table.to_string();
            }
        }
    }
    snapshot
}

/// Cross-domain outer refused: the endpoint serves VRF "blue" but the
/// outer arrives on an ingress in no instance — no decap, so the inner
/// is never judged as the tunnel's zone. FAILS if the domain gate is
/// removed (decaps on the tuple alone).
#[test]
fn gre_decap_cross_vrf_outer_refused_10653() {
    let forwarding = build_forwarding_state(&gre_vrf_snapshot_10653("blue.inet.0", None));
    let inner = build_gre_inner_v4(PROTO_UDP, 8 + 4);
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "an outer arriving outside the endpoint's transport VRF must not decap"
    );
}

/// Same-domain outer decaps: endpoint and ingress both serve VRF "blue".
/// The control that keeps the refusal above honest — a gate that refused
/// everything would satisfy the deny cell while breaking legitimate VRF
/// transport.
#[test]
fn gre_decap_same_vrf_outer_decaps_10653() {
    let forwarding =
        build_forwarding_state(&gre_vrf_snapshot_10653("blue.inet.0", Some(("blue", 7))));
    let inner = build_gre_inner_v4(PROTO_UDP, 8 + 4);
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    let decap = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("same-VRF outer must still decap");
    assert_eq!(decap.meta.addr_family, libc::AF_INET as u8);
}

/// Default-VRF transport is unaffected: an endpoint with a default table
/// and an unscoped ingress still decap (the pre-#10653 behavior for the
/// no-VRF deployment, pinned against a gate that over-refuses).
#[test]
fn gre_decap_default_vrf_transport_unaffected_10653() {
    let forwarding = build_forwarding_state(&gre_vrf_snapshot_10653("inet.0", None));
    let inner = build_gre_inner_v4(PROTO_UDP, 8 + 4);
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_some(),
        "default-VRF transport with an unscoped ingress must still decap"
    );
}

const GRE_TRANSPORT_BINDING_KEY_11567: u32 = 0x1a2b_3c4d;

fn gre_transport_binding_forwarding_11567(snapshot: &mut ConfigSnapshot) -> ForwardingState {
    snapshot.tunnel_endpoints[0].key = GRE_TRANSPORT_BINDING_KEY_11567;
    build_forwarding_state(snapshot)
}

/// #11567: a same-transport-VRF ingress in another zone may admit GRE at
/// host-inbound, but it is not the configured transport egress path. Refuse
/// the correctly addressed/keyed IPv4 outer there, then keep the exact
/// transport egress as the positive control.
#[test]
fn gre_decap_non_transport_ingress_refused_v4_11567() {
    let mut snapshot = gre_to_self_snapshot();
    let forwarding = gre_transport_binding_forwarding_11567(&mut snapshot);
    let inner = build_gre_inner_v4(PROTO_UDP, 8 + 4);
    let frame = build_gre_checksum_present_outer_frame_v4(
        0,
        0x2000,
        GRE_TRANSPORT_BINDING_KEY_11567,
        0,
        &inner,
        false,
    );
    let mut meta = gre_to_self_outer_meta(0, frame.len());
    meta.ingress_ifindex = 24; // lan zone, still the default transport VRF

    assert_eq!(
        forwarding
            .ifindex_to_routing_instance
            .get(&24)
            .map(String::as_str),
        forwarding
            .ifindex_to_routing_instance
            .get(&12)
            .map(String::as_str),
        "fixture must keep wrong ingress and transport egress in the same VRF"
    );
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "a same-VRF, GRE-admitted but non-transport ingress must not decap"
    );
}

#[test]
fn gre_decap_transport_ingress_decaps_v4_11567() {
    let mut snapshot = gre_to_self_snapshot();
    let forwarding = gre_transport_binding_forwarding_11567(&mut snapshot);
    let inner = build_gre_inner_v4(PROTO_UDP, 8 + 4);
    let frame = build_gre_checksum_present_outer_frame_v4(
        0,
        0x2000,
        GRE_TRANSPORT_BINDING_KEY_11567,
        0,
        &inner,
        false,
    );
    let mut meta = gre_to_self_outer_meta(0, frame.len());
    meta.ingress_ifindex = 12; // resolved transport egress

    let decapped = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("a GRE outer arriving on its transport egress must still decap");
    assert_eq!(decapped.meta.addr_family, libc::AF_INET as u8);
}

#[test]
fn gre_decap_non_transport_ingress_refused_v6_11567() {
    let mut snapshot = gre_to_self_snapshot_v6();
    let forwarding = gre_transport_binding_forwarding_11567(&mut snapshot);
    let inner = build_gre_inner_v4(PROTO_UDP, 8 + 4);
    let frame = build_gre_checksum_present_outer_frame_v6(
        0,
        0x2000,
        GRE_TRANSPORT_BINDING_KEY_11567,
        0,
        &inner,
    );
    let mut meta = gre_to_self_outer_meta_v6(0, frame.len());
    meta.ingress_ifindex = 24; // lan zone, still the default transport VRF

    assert_eq!(
        forwarding
            .ifindex_to_routing_instance
            .get(&24)
            .map(String::as_str),
        forwarding
            .ifindex_to_routing_instance
            .get(&12)
            .map(String::as_str),
        "fixture must keep wrong ingress and transport egress in the same VRF"
    );
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "a same-VRF, GRE-admitted but non-transport IPv6 ingress must not decap"
    );
}

#[test]
fn gre_decap_transport_ingress_decaps_v6_11567() {
    let mut snapshot = gre_to_self_snapshot_v6();
    let forwarding = gre_transport_binding_forwarding_11567(&mut snapshot);
    let inner = build_gre_inner_v4(PROTO_UDP, 8 + 4);
    let frame = build_gre_checksum_present_outer_frame_v6(
        0,
        0x2000,
        GRE_TRANSPORT_BINDING_KEY_11567,
        0,
        &inner,
    );
    let mut meta = gre_to_self_outer_meta_v6(0, frame.len());
    meta.ingress_ifindex = 12; // resolved transport egress

    let decapped = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("a GRE outer arriving on its transport egress must still decap");
    assert_eq!(decapped.meta.addr_family, libc::AF_INET as u8);
}

/// #15249 (A68-02): ECMP transport underlay with per-leg zones. The
/// transport route to the GRE peer (203.0.113.9) gains a second live
/// member via ge-0/0/1 (ifindex 11, parent of the VLAN unit 12) in a
/// DIFFERENT zone (`lan`, id 1) than the hashed member's zone (`wan`,
/// id 2, reth0.80 ifindex 12). `resolve_tunnel_outer` hashes the
/// destination to exactly one member; pre-fix the decap binding only
/// accepted that member, so the real peer arriving on the other leg
/// was refused. Both live legs must decap; the #11567 non-member
/// interface (reth1.0, ifindex 24, also `lan`) must still refuse.
///
/// FAIL-ON-REVERT: restore the single-member predicate in
/// `gre_transport_egress_matches` and exactly one of the two leg cells
/// below goes RED (which one depends on the destination hash), while
/// the non-member cell stays green.
fn gre_ecmp_transport_snapshot_15249() -> ConfigSnapshot {
    let mut snapshot = gre_to_self_snapshot();
    // Second underlay leg: ge-0/0/1 in `lan` with a gateway toward the peer.
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/1".to_string(),
        zone: "lan".to_string(),
        linux_name: "ge-0-0-1".to_string(),
        ifindex: 13,
        hardware_addr: "02:bf:72:01:00:13".to_string(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "192.0.2.1/24".to_string(),
            scope: 0,
            primary: false,
        }],
        ..Default::default()
    });
    // ECMP: default route via both gateways (existing reth0.80 leg plus
    // the new ge-0/0/1 leg). The destination 203.0.113.9 matches 0.0.0.0/0.
    for route in &mut snapshot.routes {
        if route.family == "inet" && route.destination == "0.0.0.0/0" {
            route.next_hops = vec![
                "172.16.80.1@reth0.80".to_string(),
                "192.0.2.254@ge-0/0/1".to_string(),
            ];
        }
    }
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: 13,
        family: "inet".to_string(),
        ip: "192.0.2.254".to_string(),
        mac: "00:11:22:33:44:66".to_string(),
        state: "reachable".to_string(),
        router: true,
        link_local: false,
        ..Default::default()
    });
    snapshot
}

fn gre_ecmp_frame_15249() -> Vec<u8> {
    let inner = build_gre_inner_v4(PROTO_UDP, 8 + 4);
    build_gre_checksum_present_outer_frame_v4(
        0,
        0x2000,
        GRE_TRANSPORT_BINDING_KEY_11567,
        0,
        &inner,
        false,
    )
}

#[test]
fn gre_decap_ecmp_both_live_legs_decap_15249() {
    let mut snapshot = gre_ecmp_transport_snapshot_15249();
    let forwarding = gre_transport_binding_forwarding_11567(&mut snapshot);
    let frame = gre_ecmp_frame_15249();

    // Fixture sanity: the two legs really are different zones, and both
    // members are live in the built route row.
    assert_eq!(
        forwarding.ifindex_to_zone_id.get(&12).copied(),
        Some(TEST_WAN_ZONE_ID),
        "hashed-leg fixture: reth0.80 must be wan"
    );
    assert_eq!(
        forwarding.ifindex_to_zone_id.get(&13).copied(),
        Some(TEST_LAN_ZONE_ID),
        "second-leg fixture: ge-0/0/1 must be lan"
    );
    let route = forwarding
        .routes_v4
        .get("inet.0")
        .and_then(|routes| routes.iter().find(|r| r.prefix.prefix_len() == 0))
        .expect("default route row");
    assert_eq!(
        route.next_hops.len(),
        2,
        "ECMP fixture must retain both members"
    );

    for leg in [12, 13] {
        let mut meta = gre_to_self_outer_meta(0, frame.len());
        // Ingress on the physical parent resolves to the logical unit;
        // use the logical ifindexes directly (11 is the parent of 12,
        // so stamp the unit itself to name the leg unambiguously).
        meta.ingress_ifindex = leg as u32;
        let decapped = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
            .unwrap_or_else(|| panic!("GRE outer arriving on live ECMP leg {leg} must decap"));
        assert_eq!(decapped.meta.addr_family, libc::AF_INET as u8);
    }
    assert_eq!(
        forwarding.gre_decap_counters.transport_egress_refusals(),
        0,
        "live ECMP legs must not count transport-egress refusals"
    );
}

#[test]
fn gre_decap_ecmp_non_member_still_refused_and_counted_15249() {
    let mut snapshot = gre_ecmp_transport_snapshot_15249();
    let forwarding = gre_transport_binding_forwarding_11567(&mut snapshot);
    let frame = gre_ecmp_frame_15249();
    // An ingress that is no member and in no member's zone: ifindex 999
    // has no interface row and zone 0, so neither the ifindex nor the
    // per-member zone alternative can match. (A non-member sharing a
    // member's zone WOULD match by that member's zone — the deliberate
    // #11567 VLAN-parent shape — so it is not a refusal cell.)
    let mut meta = gre_to_self_outer_meta(0, frame.len());
    meta.ingress_ifindex = 999;
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "a non-member ingress must not decap"
    );
    assert_eq!(
        forwarding.gre_decap_counters.transport_egress_refusals(),
        1,
        "the non-member refusal must be counted exactly once"
    );
}

#[test]
fn gre_decap_ecmp_dead_leg_does_not_bind_15249() {
    let mut snapshot = gre_ecmp_transport_snapshot_15249();
    // Kill the second leg's neighbor: without an installed neighbor the
    // gateway member is not live (encap would not select it either).
    snapshot.neighbors.retain(|n| n.ip != "192.0.2.254");
    let forwarding = gre_transport_binding_forwarding_11567(&mut snapshot);
    let frame = gre_ecmp_frame_15249();

    // The surviving leg still decaps.
    let mut meta = gre_to_self_outer_meta(0, frame.len());
    meta.ingress_ifindex = 12;
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_some(),
        "the surviving live leg must still decap"
    );

    // The dead leg no longer binds on its own ifindex. Its zone (lan)
    // also differs from the surviving member's zone (wan), so neither
    // the ifindex nor the zone alternative can match.
    let mut meta = gre_to_self_outer_meta(0, frame.len());
    meta.ingress_ifindex = 13;
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "a dead ECMP leg must not bind decap"
    );
    assert_eq!(
        forwarding.gre_decap_counters.transport_egress_refusals(),
        1,
        "the dead-leg refusal must be counted"
    );
}

/// #11054: the outer GRE packet must pass host-inbound on its actual ingress
/// zone before it can be reattributed as the tunnel's logical ingress zone.
/// The tuple, key, and transport VRF still match in the refused leg; only the
/// ingress zone's GRE admission changes.
#[test]
fn gre_outer_host_inbound_denial_blocks_decap_11054() {
    let mut forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(0, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());

    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_some(),
        "the configured tunnel's host-inbound-permitted outer must still decap"
    );

    // This is an ingress-zone change only: the tunnel tuple, GRE key,
    // transport VRF, and inner packet are identical.
    let ingress_ifindex = meta.ingress_ifindex as i32;
    let blocked_zone = 99;
    forwarding
        .ifindex_to_zone_id
        .insert(ingress_ifindex, blocked_zone);
    forwarding.zone_host_inbound.insert(
        blocked_zone,
        crate::afxdp::types::ZoneHostInbound::default(),
    );
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "a matching tuple/key/VRF arriving in a zone that denies GRE must not decap"
    );

    // An interface-level override is the effective host-inbound set and must
    // deny even when the zone-level set admits all services.
    let mut interface_denied = build_forwarding_state(&gre_to_self_snapshot());
    interface_denied.ifindex_host_inbound.insert(
        ingress_ifindex,
        crate::afxdp::types::ZoneHostInbound::default(),
    );
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &interface_denied).is_none(),
        "an ingress-interface host-inbound override that denies GRE must block decap"
    );
}

/// #10516 required poll composition: native GRE decapsulation must expose the
/// inner local UDP/4500 ESP payload to the Stage-11 SA gate, which may then
/// delegate the packet only after a matching SA hit.
#[test]
fn gre_inner_ipsec_sa_hit_reaches_delegated_outlet_10516() {
    let forwarding = build_forwarding_state(&gre_to_self_native_untagged_snapshot());
    forwarding.ipsec_sa.publish_empty_dump_for_test();
    let src = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1));
    let spi: u32 = 0x3344_5566;
    let mut inner = build_gre_inner_v4(PROTO_UDP, 8 + 12);
    inner[20..28].copy_from_slice(&[0x9c, 0x40, 0x11, 0x94, 0x00, 0x14, 0, 0]);
    inner[28..32].copy_from_slice(&spi.to_be_bytes());
    inner[32..40].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0, 1, 2, 3]);
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    let key = ipsec_sa_key(dst, spi, src).expect("same-family GRE-inner SA fixture");
    forwarding.ipsec_sa.upsert(key);

    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_descriptor_inner_with_slow_path(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(&reinjector),
    );

    assert_eq!(reinjector.status().queued_packets, 0);
    assert_eq!(reinjector.delegated_status().queued_packets, 1);
    assert_eq!(reinjector.test_enqueued_delegated(), vec![true]);
    assert_eq!(
        forwarding
            .ipsec_sa
            .counters
            .snapshot()
            .sa_miss_dropped_packets,
        0
    );
    assert_eq!(binding.scratch.scratch_recycle.len(), 1);
}

/// #2376 anti-over-reject: a well-formed GRE-tunneled ICMP echo inner
/// still decaps (mirrors `build_gre_inner_icmp_packet_v4`, full 8-byte
/// ICMP header). Complements the existing self-consistency tests.
#[test]
fn gre_decap_well_formed_icmp_inner_v4_still_decaps() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    let decap = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("a well-formed GRE-tunneled ICMP inner must still decap");
    assert_eq!(decap.meta.protocol, PROTO_ICMP);
    assert_eq!(decap.meta.l4_offset, 14 + 20);
}

/// #2486 fail-on-revert: native GRE decap MUST stamp
/// `GRE_DECAP_INGRESS_FLAG` on the inner packet's meta so the
/// forward-frame builder selects the `tcp-mss gre-in` clamp. Reverting
/// the `meta_flags: GRE_DECAP_INGRESS_FLAG` set in
/// `try_native_gre_decap_from_frame` (gre.rs) makes this assertion fail
/// — and with it the inbound GRE-decapped SYN goes back to being
/// forwarded unclamped (the original silent full-MSS blackhole).
#[test]
fn gre_decap_marks_inner_meta_with_gre_in_flag() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    let decap = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("well-formed GRE inner must decap");
    assert_ne!(
        decap.meta.meta_flags & GRE_DECAP_INGRESS_FLAG,
        0,
        "decap must mark the inner meta as GRE-decapped (gre-in clamp marker)"
    );
    assert_ne!(
        decap.meta.meta_flags & crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG,
        0,
        "decap must mark its fabricated Ethernet L2 unusable for reject replies"
    );
}

/// #2376 composition / no-regression: the pre-existing TCP guard must
/// still drop a GRE inner declaring TCP but shorter than the 20-byte TCP
/// header — the UDP/ICMP fix must not weaken the TCP path.
#[test]
fn gre_decap_drops_truncated_tcp_inner_v4_no_regression() {
    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let inner = build_gre_inner_v4(PROTO_TCP, 10); // 10 of 20 TCP bytes
    let frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    let meta = gre_to_self_outer_meta(0, frame.len());
    assert!(
        try_native_gre_decap_from_frame(&frame, meta, &forwarding).is_none(),
        "the existing TCP minimum-header guard must still drop a short \
         TCP inner (the #2376 UDP/ICMP fix must not regress TCP)"
    );
}

/// #2327 fail-on-revert: the egress encap dispatcher must FAIL CLOSED on
/// an unknown tunnel mode — a row whose mode is neither GRE nor
/// WireGuard must NOT be silently GRE-encapsulated (the pre-#2327
/// `_ => GRE` fail-open default). `tunnel_mode_kind` classifies it as
/// `Unknown`; the dispatcher drops (`None`). Asserted at the kind layer
/// (the dispatch's `match` arms) so the test pins the fail-closed
/// contract without standing up a full forwarded-frame fixture.
#[test]
fn unknown_tunnel_mode_classifies_as_unknown_not_gre() {
    use crate::afxdp::{TunnelKind, tunnel_mode_kind};
    assert_eq!(tunnel_mode_kind("gre"), TunnelKind::Gre);
    assert_eq!(tunnel_mode_kind("ip6gre"), TunnelKind::Gre);
    assert_eq!(tunnel_mode_kind("wireguard"), TunnelKind::WireGuard);
    // Any unrecognized / future / malformed mode must NOT map to GRE.
    for bad in ["", "ipip", "vxlan", "GRE", "wireguard ", "gre6", "geneve"] {
        assert_eq!(
            tunnel_mode_kind(bad),
            TunnelKind::Unknown,
            "mode {bad:?} must classify Unknown (fail closed), never GRE"
        );
    }
}

/// #5140 LITERAL fail-on-revert (security): the post-GRE-decap host-inbound
/// admission gate MUST read the ICMP/ICMPv6 type from the decapped inner
/// `packet_frame`, NOT the outer `raw_frame`. After `stage_native_gre_decap`
/// the inner meta's `l4_offset` is inner-relative (14 + inner IHL = 34 for a
/// 20-byte inner IPv4 header). For an UNTAGGED GRE underlay that offset lands
/// EXACTLY on the outer GRE flags byte (eth 14 + outer IP 20 = 34 = the GRE
/// header). The GRE flags low bits (Recur / reserved) are attacker-controllable
/// and ignored by the decap (only C/R/K/S/version are checked), so an attacker
/// can seed `raw_frame[34]` with an ICMP-error type value (11 = time-exceeded).
///
/// The trigger here is a GRE-tunnelled inner ICMP ECHO (type 8) to the firewall-
/// local gr- address on a PING-LESS zone (empty host-inbound set → Junos deny-all
/// posture for ping). The correct disposition is DENY: an echo is not an
/// error/PMTUD control message, so the #3171 global-accept exemption does not
/// apply and the empty zone set drops it.
///
/// - FIXED (`packet_frame[34]` = inner type 8 = echo): NOT globally accepted →
///   empty zone set → DENIED → `host_inbound_denied_packets == 1`.
/// - BUGGY (`raw_frame[34]` = outer GRE flags `0x03` = 3 = destination-unreachable):
///   the #3171 `is_icmp_host_inbound_global_accept` exemption ADMITS it before the
///   zone lookup → `host_inbound_denied_packets == 0` — an ordinary echo bypasses
///   host-inbound admission (the security misclassification #5140 fixes).
///
/// Swap `packet_frame` back to `raw_frame` at the session-MISS host-inbound
/// ICMP-type read (`poll_descriptor/mod.rs`, the `host_inbound_gated_lo0_action`
/// icmp_type argument) and this test goes RED. Drives the REAL decap+classify
/// path via `poll_binding_process_descriptor` (not a synthetic leaf call).
#[test]
fn gre_decap_inner_icmp_echo_denied_by_host_inbound_reads_inner_type() {
    let mut forwarding = build_forwarding_state(&gre_to_self_native_untagged_snapshot());
    // Ping-less posture: a present-but-EMPTY host-inbound set on every zone so
    // an inner ICMP echo to the firewall-local gr- address is denied (Junos
    // deny-all), while ICMP ERROR types stay globally admitted (#3171). This is
    // what makes the outer-vs-inner read observable: outer flags 0x0B decodes to
    // error type 11 (admit-exempt); inner type 8 is echo (deny).
    let zone_ids: Vec<u32> = forwarding.zone_id_to_name.keys().copied().collect();
    assert!(
        !zone_ids.is_empty(),
        "fixture must define at least one zone"
    );
    for id in zone_ids {
        forwarding
            .zone_host_inbound
            .insert(id, crate::afxdp::types::ZoneHostInbound::default());
    }
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();

    // Inner: ICMP echo request (type 8) 10.255.0.2 -> 10.255.0.1 (gr-local).
    let inner = build_gre_inner_icmp_packet_v4();
    assert_eq!(inner[20], 8, "inner must be an ICMP echo request (type 8)");
    // Untagged GRE-to-self outer frame; then plant an ICMP-error type value in
    // the outer GRE flags byte (frame[34], the byte the buggy read indexes).
    // 0x0B sets only Recur/reserved low bits (no C/R/K/S) so decap is unaffected.
    let mut frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    assert_eq!(
        frame[34], 0x00,
        "untagged frame[34] is the GRE flags byte (eth14 + outerIP20)"
    );
    frame[34] = 0x03; // IPv4 destination-unreachable (type 3), globally admitted error
    let meta = gre_to_self_outer_meta(0, frame.len());
    let ingress_logical = crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
        &forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
    )
    .expect("VID 0 must resolve to native VLAN 80's logical interface");
    // The outer GRE must reach decap so this test exercises the INNER
    // host-inbound check; only GRE is admitted on the underlay interface.
    let outer_gre =
        crate::afxdp::forwarding::zone_host_inbound_from_tokens(&["gre".to_string()], &[]);
    forwarding
        .ifindex_host_inbound
        .insert(ingress_logical, outer_gre);

    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );

    assert_eq!(
        dbg.local, 1,
        "the decapped inner echo to the gr-local address must take the \
         LocalDelivery arm"
    );
    assert_eq!(
        batch.host_inbound_denied_packets, 1,
        "#5140: the host-inbound gate must read the INNER ICMP type (8 = echo) \
         from packet_frame and DENY on the ping-less zone; the buggy raw_frame \
         read sees the outer GRE flags byte (0x0B = 11 = time-exceeded) and \
         admits the echo as an exempt error (host-inbound bypass)"
    );
    assert_eq!(
        dbg.host_inbound_deny, 1,
        "#3610/M07: the deny is accounted on dbg.host_inbound_deny"
    );
    assert_eq!(
        sessions.len(),
        0,
        "a host-inbound-denied inner echo must not cache a host-local session"
    );
}

// ── #5615: direct GRE-decap fail-on-revert coverage for the other 6 #5140
// post-decap inner-read sites. #5140/PR #5613 swapped 7 `raw_frame`→
// `packet_frame` inner reads but shipped a direct fail-on-revert test for only
// ONE (session-MISS host-inbound ICMP type, above). Each test below drives a
// REAL GRE-tunnelled frame through `poll_binding_process_descriptor` and
// constructs the fixture so the INNER field the site reads differs from the
// OUTER byte at the same inner-relative `meta` offset — so a revert of that
// site to `raw_frame` (reading the outer) flips the observable. See the issue
// #5615 body for the 7-site map. ─────────────────────────────────────────────

/// #5615 fail-on-revert (session-HIT host-inbound ICMP type,
/// `poll_descriptor/mod.rs` ~1622). Sibling of the covered session-MISS test
/// `gre_decap_inner_icmp_echo_denied_by_host_inbound_reads_inner_type`.
///
/// Two passes on ONE (binding, sessions) pair. Pass 1 admits the inner echo
/// (fixture zones carry `system-services all`) and CACHES the host-local
/// session. Pass 2 runs after the host-inbound set is tightened to ping-less
/// (present-but-empty), so the #3070/#3485 session-HIT re-check runs the
/// host-inbound gate again — reading the INNER ICMP type from `packet_frame`.
///
/// - FIXED (`packet_frame[34]` = inner type 8 = echo): NOT globally accepted →
///   empty zone set → DENY on the hit → `host_inbound_denied_packets == 1`,
///   the cached session is torn down.
/// - REVERTED (`raw_frame[34]` = outer GRE flags `0x03` = 3 = destination-unreachable):
///   the #3171 `is_icmp_host_inbound_global_accept` exemption ADMITS the echo →
///   `host_inbound_denied_packets == 0` and the session survives.
///
/// Swap `packet_frame` → `raw_frame` at the session-HIT
/// `host_inbound_gated_lo0_action` icmp_type argument and this goes RED.
#[test]
fn gre_decap_session_hit_host_inbound_reads_inner_icmp_type_5615() {
    let mut forwarding = build_forwarding_state(&gre_to_self_native_untagged_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();

    // Inner: ICMP echo request (type 8) 10.255.0.2 -> 10.255.0.1 (gr-local).
    let inner = build_gre_inner_icmp_packet_v4();
    assert_eq!(inner[20], 8, "inner must be an ICMP echo request (type 8)");
    // Untagged GRE-to-self outer frame; plant an ICMP-error type value in the
    // outer GRE flags byte (frame[34], the byte the buggy read indexes). 0x0B
    // sets only Recur/reserved low bits (no C/R/K/S) so decap is unaffected.
    let mut frame = build_gre_to_self_outer_frame_with_inner(0x0800, &inner);
    assert_eq!(
        frame[34], 0x00,
        "untagged frame[34] is the GRE flags byte (eth14 + outerIP20)"
    );
    frame[34] = 0x03; // IPv4 destination-unreachable (type 3), globally admitted error
    let meta = gre_to_self_outer_meta(0, frame.len());
    let ingress_logical = crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
        &forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
    )
    .expect("VID 0 must resolve to native VLAN 80's logical interface");

    // Pass 1 — admit-all host-inbound: the inner echo is admitted on the
    // session-MISS local-delivery arm and caches a host-local session.
    let (batch1, dbg1) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(dbg1.local, 1, "pass 1 inner echo must take LocalDelivery");
    assert_eq!(
        batch1.host_inbound_denied_packets, 0,
        "pass 1 admit-all host-inbound must not deny"
    );
    assert_eq!(
        sessions.len(),
        1,
        "pass 1 must cache the host-local session (arms the session-HIT re-check)"
    );

    // Tighten to a ping-less (present-but-EMPTY) host-inbound set on every zone.
    let zone_ids: Vec<u32> = forwarding.zone_id_to_name.keys().copied().collect();
    assert!(
        !zone_ids.is_empty(),
        "fixture must define at least one zone"
    );
    for id in zone_ids {
        forwarding
            .zone_host_inbound
            .insert(id, crate::afxdp::types::ZoneHostInbound::default());
    }
    // Keep the outer GRE admissible while the decapped inner echo is denied.
    let outer_gre =
        crate::afxdp::forwarding::zone_host_inbound_from_tokens(&["gre".to_string()], &[]);
    forwarding
        .ifindex_host_inbound
        .insert(ingress_logical, outer_gre);

    // Pass 2 — session-HIT: the host-inbound re-check reads the INNER ICMP type.
    let (batch2, dbg2) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(
        dbg2.local, 1,
        "pass 2 must take the session-HIT local-delivery arm"
    );
    assert_eq!(
        batch2.host_inbound_denied_packets, 1,
        "#5615: the session-HIT host-inbound re-check must read the INNER ICMP \
         type (8 = echo) from packet_frame and DENY on the ping-less zone; the \
         buggy raw_frame read sees the outer GRE flags byte (0x0B = 11 = \
         time-exceeded) and admits the echo as an exempt error"
    );
    assert_eq!(
        dbg2.host_inbound_deny, 1,
        "the session-HIT host-inbound deny bumps dbg.host_inbound_deny"
    );
    assert_eq!(
        sessions.len(),
        0,
        "the session-HIT host-inbound deny must tear down the cached session"
    );
}

/// #5615 helper: a VLAN-tagged GRE-to-self OUTER frame (outer TTL 64) wrapping an
/// inner IPv4 ICMP echo request 10.255.0.2 -> `dst` with the given inner TTL.
/// The outer TTL (frame[26]) is fixed at 64 by the builder while the inner TTL
/// (synthetic[22] after decap) is `inner_ttl` — so a TTL read reverted to the
/// outer `raw_frame` tests the wrong (non-expiring 64) byte.
fn gre_frame_inner_icmp_echo_v4(dst: Ipv4Addr, inner_ttl: u8) -> Vec<u8> {
    let mut inner = build_gre_inner_icmp_packet_v4();
    inner[8] = inner_ttl;
    inner[16..20].copy_from_slice(&dst.octets());
    inner[10] = 0;
    inner[11] = 0;
    let sum = checksum16(&inner[0..20]);
    inner[10] = (sum >> 8) as u8;
    inner[11] = sum as u8;
    build_gre_to_self_outer_frame_v4(80, &inner)
}

/// #5615 helper: a VLAN-tagged GRE-to-self OUTER frame (outer TTL 64) wrapping an
/// inner IPv4 UDP datagram 10.255.0.2 -> `dst` with the given inner TTL. UDP is
/// flow-cache eligible, so a seed pass (inner TTL 64) followed by a TTL=1 pass
/// exercises the flow-cache-HIT TTL path.
fn gre_frame_inner_udp_v4(dst: Ipv4Addr, inner_ttl: u8, sport: u16, dport: u16) -> Vec<u8> {
    let d = dst.octets();
    let total: u16 = 28; // 20 IPv4 + 8 UDP
    let mut inner = vec![
        0x45,
        0x00,
        (total >> 8) as u8,
        total as u8,
        0x00,
        0x01,
        0x00,
        0x00,
        inner_ttl,
        PROTO_UDP,
        0x00,
        0x00,
        10,
        255,
        0,
        2,
        d[0],
        d[1],
        d[2],
        d[3],
    ];
    let sum = checksum16(&inner[0..20]);
    inner[10] = (sum >> 8) as u8;
    inner[11] = sum as u8;
    inner.extend_from_slice(&sport.to_be_bytes());
    inner.extend_from_slice(&dport.to_be_bytes());
    inner.extend_from_slice(&8u16.to_be_bytes()); // UDP length
    inner.extend_from_slice(&0u16.to_be_bytes()); // UDP checksum 0 (optional, IPv4)
    build_gre_to_self_outer_frame_v4(80, &inner)
}

/// #5615 helper: count the prebuilt ICMP Time Exceeded replies queued in the
/// binding's `scratch_forwards`. Under the #14642 contract this must be 0
/// for a GRE-decapsulated inner (see the three cells below); a non-zero
/// count means a TE was reflected on the synthetic zero-MAC header.
fn prebuilt_te_count(binding: &BindingWorker) -> usize {
    binding
        .scratch
        .scratch_forwards
        .iter()
        .filter(|r| matches!(r.frame, PendingForwardFrame::Prebuilt(_)))
        .count()
}

/// #5615 tagged GRE-to-self outer metadata: parent ifindex 11 plus VID 80
/// resolves to the logical WAN unit 12 (`reth0.80`).
fn gre_to_self_outer_meta_wan(frame_len: usize) -> UserspaceDpMeta {
    gre_to_self_outer_meta(80, frame_len)
}

/// #5615 inner-TTL premise under the #14642 suppressed-TE contract
/// (b48ca3993d, PR #14821). A GRE-tunnelled inner ICMP echo to a TRANSIT
/// destination (8.8.8.8) whose INNER TTL is 1 reaches the session-MISS TTL
/// path with the inner TTL read via `packet_frame` (synthetic[22] = 1),
/// NOT the outer `raw_frame` (frame[26] = outer TTL 64; premise kept
/// below). GRE decap marks the inner with `TUNNEL_DECAP_INGRESS_FLAG`
/// (`gre.rs`), so `can_generate_icmp_error_reply` and
/// `build_local_icmp_error_v4` (#14642, `icmp.rs`) suppress the Time
/// Exceeded: no TE is queued and the packet is not forwarded. On the
/// session-miss leg the #14643 companion arm drops it without installing
/// a session.
/// The generated-error token bucket is pinned and reset under the global test
/// lock; this keeps the deliberate #14642 guard mutant deterministic.
#[test]
fn gre_decap_session_miss_ttl_expiry_reads_inner_ttl_5615() {
    use crate::afxdp::icmp_ratelimit::{
        GeneratedErrorReason, global_bucket_test_lock, reset_bucket_for_test,
    };
    let _guard = global_bucket_test_lock();
    reset_bucket_for_test(GeneratedErrorReason::TimeExceeded, 0);

    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("reth0.80");
    let mut sessions = SessionTable::new();

    // Inner ICMP echo to transit 8.8.8.8, inner TTL = 1 (would expire).
    let frame = gre_frame_inner_icmp_echo_v4(Ipv4Addr::new(8, 8, 8, 8), 1);
    assert_eq!(
        frame[26], 64,
        "outer IPv4 TTL byte must be 64 (differs from inner 1)"
    );
    let meta = gre_to_self_outer_meta_wan(frame.len());

    let (batch, dbg) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        true,
    );
    assert_eq!(
        dbg.rx, 1,
        "the tagged GRE descriptor must reach the poll path"
    );
    assert_eq!(
        batch.metadata_packets, 1,
        "the tagged GRE metadata must parse"
    );
    assert_eq!(
        batch.validated_packets, 1,
        "the tagged GRE packet must validate"
    );
    assert_eq!(
        dbg.session_miss, 1,
        "the decapped transit echo must reach the session-MISS TTL path"
    );

    assert_eq!(
        prebuilt_te_count(&binding),
        0,
        "#18816/#14642 (b48ca3993d): the session-MISS TTL check reads the \
         INNER TTL (1) from packet_frame, but the Time Exceeded for a \
         tunnel-decapsulated inner is suppressed, so no prebuilt TE may \
         be queued"
    );
    assert!(
        binding.scratch.scratch_forwards.is_empty(),
        "#18816/#14642: the suppressed-TE session-MISS inner must not be \
         forwarded; the total forward queue must be empty (not only the \
         Prebuilt count)"
    );
    assert_eq!(
        sessions.len(),
        0,
        "a TTL-expired session-MISS echo is suppressed/dropped under #14642 \
         and #14643 before session install"
    );
}

/// #5615 inner-TTL premise under the #14642 suppressed-TE contract
/// (b48ca3993d, PR #14821), session-HIT leg. Two passes on one (binding,
/// sessions) pair. Pass 1 (inner TTL 64) forwards the inner ICMP echo to
/// a TRANSIT destination and installs a transit session. Pass 2 (inner
/// TTL 1) is a session-HIT (ICMP is never flow-cache eligible, so it
/// takes the session slow path): the decapped inner carries
/// `TUNNEL_DECAP_INGRESS_FLAG`, so the Time Exceeded is suppressed
/// (#14642). The session-hit expiry check drops the TTL-1 packet without
/// queueing a TE or forwarding the inner. The empty-queue assertion
/// observes the inner-TTL expiry check; suppression means the TE builder's
/// own TTL read cannot be observed independently. Keep the
/// `*_reads_inner_ttl_5615` name because #18816 references it.
#[test]
fn gre_decap_session_hit_ttl_expiry_reads_inner_ttl_5615() {
    use crate::afxdp::icmp_ratelimit::{
        GeneratedErrorReason, global_bucket_test_lock, reset_bucket_for_test,
    };
    let _guard = global_bucket_test_lock();
    reset_bucket_for_test(GeneratedErrorReason::TimeExceeded, 0);

    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("reth0.80");
    let mut sessions = SessionTable::new();

    // Pass 1: inner TTL 64 — forwards + installs the transit session.
    let frame_seed = gre_frame_inner_icmp_echo_v4(Ipv4Addr::new(8, 8, 8, 8), 64);
    let meta_seed = gre_to_self_outer_meta_wan(frame_seed.len());
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame_seed,
        meta_seed,
        true,
    );
    assert!(
        sessions.len() >= 1,
        "pass 1 (inner TTL 64) must install a transit session (arms the session-HIT read)"
    );

    // Pass 2: same 5-tuple, inner TTL 1 — session-HIT TTL check.
    let frame_hit = gre_frame_inner_icmp_echo_v4(Ipv4Addr::new(8, 8, 8, 8), 1);
    assert_eq!(
        frame_hit[26], 64,
        "outer IPv4 TTL byte must be 64 (differs from inner 1)"
    );
    let meta_hit = gre_to_self_outer_meta_wan(frame_hit.len());
    let (batch_hit, dbg_hit) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame_hit,
        meta_hit,
        true,
    );
    assert_eq!(dbg_hit.rx, 1, "the tagged GRE hit must reach the poll path");
    assert_eq!(
        batch_hit.validated_packets, 1,
        "the tagged GRE hit must validate"
    );
    assert_eq!(
        dbg_hit.session_hit, 1,
        "pass 2 must reach the session-HIT TTL path"
    );

    assert_eq!(
        prebuilt_te_count(&binding),
        0,
        "#18816/#14642 (b48ca3993d): the session-HIT TTL check reads the \
         INNER TTL (1) from packet_frame, but the Time Exceeded for a \
         tunnel-decapsulated inner is suppressed, so no prebuilt TE may \
         be queued"
    );
    assert!(
        binding.scratch.scratch_forwards.is_empty(),
        "#18816/#14642: after the TTL-1 hit pass the suppressed-TE inner \
         must not be forwarded; the total forward queue must be empty \
         (the hit pass starts from a cleared queue, so this is \
         self-contained)"
    );
}

/// #5615 inner-TTL premise under the #14642 suppressed-TE contract
/// (b48ca3993d, PR #14821), flow-cache-HIT leg. A GRE-tunnelled inner UDP
/// flow (flow-cache eligible) seeds the flow cache on pass 1 (inner TTL
/// 64); pass 2 (inner TTL 1) HITS the flow cache, where the
/// `packet_frame` TTL (1), not the byte at that inner-relative offset in
/// `raw_frame` (the tagged outer IPv4 ID high byte, set above 1 below),
/// is the inner TTL. The decapped inner carries
/// `TUNNEL_DECAP_INGRESS_FLAG`, so the Time Exceeded is suppressed
/// (#14642; the flow-cache arm drops as `Consumed`): no prebuilt TE or
/// live forward is queued. The empty-queue assertion observes the expiry
/// check; suppression means the TE builder's own TTL read cannot be
/// observed independently. Keep the `*_reads_inner_ttl_5615` name
/// because #18816 references it.
#[test]
fn gre_decap_flow_cache_hit_ttl_expiry_reads_inner_ttl_5615() {
    use crate::afxdp::icmp_ratelimit::{
        GeneratedErrorReason, global_bucket_test_lock, reset_bucket_for_test,
    };
    let _guard = global_bucket_test_lock();
    reset_bucket_for_test(GeneratedErrorReason::TimeExceeded, 0);

    let forwarding = build_forwarding_state(&gre_to_self_snapshot());
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("reth0.80");
    let mut sessions = SessionTable::new();

    // Pass 1: inner UDP TTL 64 to transit 8.8.8.8 — seeds the flow cache.
    let frame_seed = gre_frame_inner_udp_v4(Ipv4Addr::new(8, 8, 8, 8), 64, 12345, 53);
    let meta_seed = gre_to_self_outer_meta_wan(frame_seed.len());
    txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame_seed,
        meta_seed,
        true,
    );
    assert_eq!(
        txn_flow_cache_entries(&binding),
        1,
        "pass 1 (inner UDP TTL 64) must seed one flow-cache entry (arms the \
         flow-cache-HIT TTL read on pass 2)"
    );

    // Pass 2: same 5-tuple, inner UDP TTL 1 — flow-cache HIT TTL check.
    let mut frame_hit = gre_frame_inner_udp_v4(Ipv4Addr::new(8, 8, 8, 8), 1, 12345, 53);
    // The tagged outer IPv4 header starts at byte 18. Its ID high byte is read
    // as the TTL by a raw_frame revert at the inner-relative L3 offset.
    let outer_l3 = 18;
    frame_hit[outer_l3 + 4] = 2; // > inner TTL 1, so raw_frame is non-expiring.
    frame_hit[outer_l3 + 10] = 0;
    frame_hit[outer_l3 + 11] = 0;
    let outer_checksum = checksum16(&frame_hit[outer_l3..outer_l3 + 20]);
    frame_hit[outer_l3 + 10] = (outer_checksum >> 8) as u8;
    frame_hit[outer_l3 + 11] = outer_checksum as u8;
    assert!(
        frame_hit[outer_l3 + 4] > 1,
        "outer IPv4 ID high byte must exceed inner TTL 1 so a raw_frame revert is non-expiring"
    );
    assert_eq!(
        frame_hit[26], 64,
        "outer IPv4 TTL byte must be 64 (differs from inner 1)"
    );
    let meta_hit = gre_to_self_outer_meta_wan(frame_hit.len());
    let (batch_hit, dbg_hit) = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame_hit,
        meta_hit,
        true,
    );
    assert_eq!(dbg_hit.rx, 1, "the tagged GRE hit must reach the poll path");
    assert_eq!(
        batch_hit.validated_packets, 1,
        "the tagged GRE hit must validate"
    );
    assert_eq!(
        binding.flow.flow_cache.hits, 1,
        "pass 2 must reach the flow-cache-HIT TTL path"
    );

    assert_eq!(
        prebuilt_te_count(&binding),
        0,
        "#18816/#14642 (b48ca3993d): the flow-cache-HIT TTL check reads \
         the INNER TTL (1) from packet_frame, but the Time Exceeded for a \
         tunnel-decapsulated inner is suppressed, so no prebuilt TE may \
         be queued"
    );
    assert!(
        binding.scratch.scratch_forwards.is_empty(),
        "#18816/#14642: after the TTL-1 hit pass the suppressed-TE inner \
         must not be forwarded; the total forward queue must be empty \
         (the hit pass starts from a cleared queue, so this is \
         self-contained)"
    );
}

/// #10816 model pin: two rows fanned out from ONE tunnel definition (same
/// outer pair, key, transport VRF — the inheriting-units shape) share one
/// decap bucket, and the FIRST in snapshot order (ascending unit number)
/// wins. The inner packet is adjudicated as ingressing on the winning
/// row's logical unit (here: gr-0/0/0.0, ifindex 77 — never the sibling's
/// 78). Sibling units are addressing/egress constructs, never
/// decap-attributed; cross-zone siblings are denied upstream by the #7509
/// contested-parent unzoning, and shadowed sibling input filters warn at
/// commit (#10816 advisory). If the matcher ever preferred a later row
/// (or demuxed by inner), this cell reds.
#[test]
fn gre_decap_attributes_shared_identity_to_first_sibling_row_10816() {
    let mut snap = gre_to_self_snapshot();
    snap.interfaces.push(crate::InterfaceSnapshot {
        name: "gr-0/0/0.1".to_string(),
        zone: "wan".to_string(),
        linux_name: "gr-0-0-0".to_string(),
        ifindex: 78,
        tunnel: true,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.255.1.1/30".to_string(),
            scope: 0,
        ..Default::default()
    }],
        ..Default::default()
    });
    let mut sibling = snap.tunnel_endpoints[0].clone();
    sibling.id = 825;
    sibling.interface = "gr-0/0/0.1".to_string();
    sibling.ifindex = 78;
    snap.tunnel_endpoints.push(sibling);
    let forwarding = build_forwarding_state(&snap);
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(80, &inner);
    let meta = gre_to_self_outer_meta(80, frame.len());
    let decapped = try_native_gre_decap_from_frame(&frame, meta, &forwarding)
        .expect("the shared-identity frame must decap");
    assert_eq!(
        decapped.meta.ingress_ifindex, 77,
        "decap must attribute to the first-sorting sibling row (gr-0/0/0.0)"
    );
}

/// #12041: the underlay unit's `filter input` must see a GRE outer BEFORE the
/// worker decapsulates it. A `from protocol gre then { count; discard; }` term
/// on the arrival unit must count the peer's outer and drop it pre-decap —
/// no inner adjudication, no session install, no delivery.
///
/// RED-before: decap precedes every input-filter evaluation and the filter
/// resolves from the rebound tunnel-unit meta, so the counter stays 0 and the
/// inner packet delivers.
#[test]
fn gre_outer_input_filter_discard_counts_and_drops_pre_decap_12041() {
    let mut snapshot = gre_to_self_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "underlay-in".to_string(),
        family: "inet".to_string(),
        terms: vec![
            FirewallTermSnapshot {
                name: "drop-gre".to_string(),
                protocols: vec!["gre".to_string()],
                count: "c-gre".to_string(),
                action: "discard".to_string(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "default-accept".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 12)
        .expect("GRE underlay ingress VLAN must exist")
        .filter_input_v4 = "underlay-in".to_string();
    let forwarding = build_forwarding_state(&snapshot);
    let outer_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .expect("underlay input filter must be attached")
        .terms[0]
        .counter
        .clone();
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        outer_counter.packets(),
        0,
        "precondition: the outer counter starts at zero"
    );
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(80, &inner);
    let meta = gre_to_self_outer_meta(80, frame.len());
    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));
    txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        outer_counter.packets(),
        1,
        "#12041: the underlay input filter's count term must see the GRE outer"
    );
    let mut rows = 0usize;
    sessions.iter_with_origin(|_, _, _, _| rows += 1);
    assert_eq!(
        rows, 0,
        "#12041: a filter-discarded outer must install no session"
    );
    assert!(
        rx.try_recv().is_err(),
        "#12041: a filter-discarded outer must not deliver its inner packet"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// #12041 permit guard: an underlay `filter input` that ACCEPTS the GRE outer
/// must let decap proceed — the inner packet still delivers exactly once.
#[test]
fn gre_outer_input_filter_permit_still_decaps_12041() {
    let mut snapshot = gre_to_self_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "underlay-in".to_string(),
        family: "inet".to_string(),
        terms: vec![
            FirewallTermSnapshot {
                name: "permit-gre".to_string(),
                protocols: vec!["gre".to_string()],
                count: "c-gre".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "default-accept".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 12)
        .expect("GRE underlay ingress VLAN must exist")
        .filter_input_v4 = "underlay-in".to_string();
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(80, &inner);
    let meta = gre_to_self_outer_meta(80, frame.len());
    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));
    txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
    );
    let delivered = rx
        .try_recv()
        .expect("#12041: a filter-permitted GRE outer must still decap and deliver");
    assert_eq!(
        delivered, inner,
        "delivery must be the decapped inner packet"
    );
}

/// #12289 Finding 1 (fold into #12041): an outer-CE over Not-ECT inner is the
/// illegal RFC 6040 §4.2 combination. The GRE gate accepts the outer underlay
/// filter, counts and logs its PBR term, and charges its ingress policer before
/// `build_logical_ingress_packet` returns None. The still-outer GRE frame then
/// falls through to the ordinary flowless session-miss path; re-evaluating the
/// filter there double-counts/logs the PBR term and charges the policer twice.
///
/// Pin the single gate-side count, log, and policer charge, plus the existing
/// native-fallback outcome (no inner delivery or session install, and the
/// ECN-illegal drop accounted) without changing that outcome.
#[test]
fn gre_outer_ce_over_not_ect_counts_underlay_once_12289() {
    let mut snapshot = gre_to_self_snapshot();
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "underlay-in".to_string(),
        family: "inet".to_string(),
        terms: vec![
            FirewallTermSnapshot {
                name: "permit-gre".to_string(),
                protocols: vec!["gre".to_string()],
                routing_instance: "default".to_string(),
                count: "c-gre".to_string(),
                log: true,
                policer: "p-gre".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
            FirewallTermSnapshot {
                name: "default-accept".to_string(),
                action: "accept".to_string(),
                ..Default::default()
            },
        ],
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![ThreeColorPolicerSnapshot {
        name: "p-gre".to_string(),
        mode: "single-rate".to_string(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 10_000,
        peak_or_excess_burst_bytes: 5_000,
        then_action: "discard".to_string(),
        ..Default::default()
    }];
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 12)
        .expect("GRE underlay ingress VLAN must exist")
        .filter_input_v4 = "underlay-in".to_string();
    let forwarding = build_forwarding_state(&snapshot);
    let outer_counter = forwarding
        .filter_state
        .iface_filter_v4_fast
        .get(&12)
        .expect("underlay input filter must be attached")
        .terms[0]
        .counter
        .clone();
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        outer_counter.packets(),
        0,
        "precondition: the outer counter starts at zero"
    );
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();
    // Inner ICMP is Not-ECT (TOS 0x00) as built; the outer below carries CE.
    let inner = build_gre_inner_icmp_packet_v4();
    assert_eq!(
        inner[1] & 0x03,
        0,
        "precondition: the inner packet is Not-ECT"
    );
    let mut frame = build_gre_to_self_outer_frame_v4(80, &inner);
    // Tagged underlay: outer L3 at 18, TOS at 19. Stamp outer CE (0b11),
    // preserving DSCP (0), and repair the outer IPv4 header checksum.
    let l3 = 18usize;
    frame[l3 + 1] = (frame[l3 + 1] & 0xfc) | 0x03;
    frame[l3 + 10] = 0;
    frame[l3 + 11] = 0;
    let ip_sum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10] = (ip_sum >> 8) as u8;
    frame[l3 + 11] = ip_sum as u8;
    assert_eq!(
        checksum16(&frame[l3..l3 + 20]),
        0,
        "outer checksum must be valid"
    );
    let meta = gre_to_self_outer_meta(80, frame.len());
    let ecn_before = crate::afxdp::gre::GRE_DECAP_ECN_ILLEGAL_DROPS.load(Ordering::Relaxed);
    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let (batch, dbg) = txn_run_descriptor_with_event_stream(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
        &event_handle,
    );
    let event_frames = event_rx.try_iter().collect::<Vec<_>>();
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        outer_counter.packets(),
        1,
        "#12289: the gate-accepted outer must be counted exactly once, not re-counted by the fallback replay"
    );
    let policer_status = forwarding
        .filter_state
        .three_color_policer_statuses()
        .into_iter()
        .find(|status| status.name == "p-gre")
        .expect("the underlay policer must expose runtime status");
    assert_eq!(
        policer_status.green_packets, 1,
        "#12289: the accepted underlay packet must charge its policer once"
    );
    assert_eq!(
        event_frames.len(),
        1,
        "#12289: the PBR `then log` must emit exactly once"
    );
    let event = event_frames
        .into_iter()
        .next()
        .expect("one PBR filter-log event")
        .decode_dataplane_event()
        .expect("filter-log event payload");
    assert_eq!(
        event.kind,
        crate::event_stream::codec::DataplaneEventKind::FilterLog
    );
    assert!(
        crate::afxdp::gre::GRE_DECAP_ECN_ILLEGAL_DROPS.load(Ordering::Relaxed) >= ecn_before + 1,
        "the illegal outer-CE/Not-ECT combination must advance the GRE ECN-illegal counter"
    );
    let mut rows = 0usize;
    sessions.iter_with_origin(|_, _, _, _| rows += 1);
    assert_eq!(
        rows, 0,
        "#12289: construction failure must install no session (neither inner nor outer)"
    );
    assert!(
        rx.try_recv().is_err(),
        "#12289: a construction-failed outer must not deliver any packet to the gr- channel"
    );
    // Fallback-outcome pin: the still-outer flowless GRE frame is refused
    // forwarding (no session, no forward, no local delivery) and recycled.
    assert_eq!(
        dbg.forward, 0,
        "fallback pin: the outer frame must not forward"
    );
    assert_eq!(
        dbg.local, 0,
        "fallback pin: the outer frame must not take LocalDelivery"
    );
    assert_eq!(dbg.no_route, 0, "fallback pin: no route miss is reported");
    assert_eq!(
        dbg.missing_neigh, 0,
        "fallback pin: no neighbor miss is reported"
    );
    assert_eq!(
        dbg.policy_deny, 0,
        "fallback pin: no policy denial is reported"
    );
    assert_eq!(
        batch.validated_packets, 1,
        "fallback pin: the descriptor must still validate exactly once"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// #13970 (H19-04): slow-path policy and NAT hit counters must charge
/// `meta.pkt_len` (the decapsulated inner frame) for a GRE-decapped flow,
/// exactly as the flow-cache hit does (`flow_cache_hit.rs`), never
/// `desc.len` (the outer UMEM frame). Pre-fix the outer length is charged,
/// so this goes RED with bytes == outer frame length.
#[test]
fn gre_decapped_slow_path_hit_counters_charge_inner_length_13970() {
    let mut snapshot = gre_to_self_snapshot();
    snapshot.default_policy = "deny".to_string();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "allow-lan-wan".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    }];
    snapshot.tunnel_endpoints[0].zone = "lan".to_string();
    if let Some(iface) = snapshot.interfaces.iter_mut().find(|i| i.ifindex == 77) {
        iface.zone = "lan".to_string();
    }
    snapshot.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat".to_string(),
        counter_id: 5,
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    }];

    let policy_counters = crate::policy::PolicyCounterStore::default();
    let nat_counters = crate::nat::NatCounterStore::default();
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state_with_counters(
        &snapshot,
        &policy_counters,
        &nat_counters,
    );
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();

    let inner = build_gre_inner_tcp_syn_packet_v4(Ipv4Addr::new(8, 8, 8, 8));
    let frame = build_gre_to_self_outer_frame_v4(80, &inner);
    let meta = gre_to_self_outer_meta(80, frame.len());
    // Inner synthetic frame = 14-byte Ethernet + inner IP packet; that is
    // the `meta.pkt_len` the flow-cache twin charges.
    let inner_pkt_len = (14 + inner.len()) as u64;
    assert!(
        (frame.len() as u64) > inner_pkt_len,
        "fixture: outer frame must be longer than the inner frame"
    );

    let (_batch, dbg) = txn_run_descriptor(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
    );
    assert_eq!(
        dbg.forward,
        1,
        "#13970 fixture must forward one decapped packet \
         (rx={}, validated={}, policy_deny={}, local={}, no_route={}, \
         missing_neigh={}, disposition_other={}, tx_err={}, build_fail={})",
        dbg.rx,
        _batch.validated_packets,
        dbg.policy_deny,
        dbg.local,
        dbg.no_route,
        dbg.missing_neigh,
        dbg.disposition_other,
        dbg.tx_err,
        dbg.frame_build_none
    );

    let rule = forwarding
        .policy
        .rules
        .iter()
        .find(|r| r.rule_id.contains("allow-lan-wan"))
        .expect("allow-lan-wan rule must exist");
    assert_eq!(
        rule.hit_counter.test_packet_count(),
        1,
        "#13970: one policy hit"
    );
    assert_eq!(
        rule.hit_counter.test_byte_count(),
        inner_pkt_len,
        "#13970: policy bytes must be the inner pkt_len, not outer desc.len={}",
        frame.len()
    );

    let snaps = nat_counters.snapshots();
    assert_eq!(
        snaps.len(),
        1,
        "#13970: exactly one SNAT counter, got {snaps:?}"
    );
    assert_eq!(snaps[0].packets, 1, "#13970: one NAT hit");
    assert_eq!(
        snaps[0].bytes,
        inner_pkt_len,
        "#13970: NAT bytes must be the inner pkt_len, not outer desc.len={}",
        frame.len()
    );
}

/// #14317 e2e: a non-SYN TCP packet to a firewall-local address declines to
/// cache a session by design (#4539), so before the fix it was reinjected
/// unmetered on EVERY packet — the input policer never charged. Two 900-byte
/// ACK packets against a burst-1000 policer: the first is delivered (one
/// slow-path attempt), the second is policer-dropped before reinjection.
#[test]
fn local_delivery_non_syn_ack_input_policer_drops_second_packet_14317() {
    let mut snapshot = nat_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.source_nat_rules.clear();
    // Input filter + burst policer on reth1.0 (ifindex 24 in nat_snapshot).
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "edge-in".into(),
        family: "inet".into(),
        terms: vec![FirewallTermSnapshot {
            name: "police-tcp".into(),
            protocols: vec!["tcp".into()],
            policer: "host-pol".into(),
            action: "accept".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    snapshot.three_color_policers = vec![ThreeColorPolicerSnapshot {
        name: "host-pol".into(),
        mode: "single-rate".into(),
        color_blind: true,
        committed_rate_bytes_per_sec: 1,
        committed_burst_bytes: 1_000,
        peak_or_excess_burst_bytes: 50,
        then_action: "discard".into(),
        ..Default::default()
    }];
    for iface in snapshot.interfaces.iter_mut() {
        if iface.ifindex == 24 {
            iface.filter_input_v4 = "edge-in".into();
        }
    }
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    // ACK (0x10) + PSH: not a SYN opener, so no session is ever cached.
    const ACK_PSH: u8 = 0x18;
    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 0, 61, 1),
        12345,
        179,
        ACK_PSH,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    // Pad to 900 bytes so two packets exceed the 1000-byte burst.
    let mut frame = frame;
    frame.resize(900, 0);
    let meta = txn_meta_v4(24, ACK_PSH, frame.len() as u16);

    let (_b1, dbg1) = txn_run_descriptor(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
    );
    assert_eq!(dbg1.local, 1, "first ACK must take LocalDelivery");
    assert_eq!(
        binding.live.slow_path_drops.load(Ordering::Relaxed),
        1,
        "conforming first packet reinjects",
    );
    assert_eq!(
        forwarding.filter_state.three_color_policer_statuses()[0].green_packets,
        1,
        "first non-cached LocalDelivery packet must meter (#14317)",
    );
    assert_eq!(sessions.len(), 0, "non-SYN packet must not cache a session");

    let (_b2, _dbg2) = txn_run_descriptor(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
    );
    assert_eq!(
        binding.live.slow_path_drops.load(Ordering::Relaxed),
        1,
        "over-rate second packet must NOT reinject (policer drop before LocalDelivery)",
    );
    assert!(
        forwarding.filter_state.three_color_policer_statuses()[0].drop_packets >= 1,
        "red drop must be charged",
    );
}
