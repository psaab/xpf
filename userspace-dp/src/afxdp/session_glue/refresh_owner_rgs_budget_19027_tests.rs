//! #19027: budgeted per-iteration `RefreshOwnerRGS` wrap-around ring cursor tests.
//!
//! Pins:
//! 1. Decoupled scan (256 slots) + work (32 rows) budgets across 1,000 rows,
//!    immediate `activate_owner_rgs` in `arm()`, `#2120` re-stamp, `#5152`
//!    `HAInactive` HOLD exclusion + zero BPF steering publish on non-forwarding
//!    rows, and non-HA local rows untouched.
//! 2. Wrap-around ring cursor on mid-sweep second activation (coalescing RGs,
//!    continuing forward across tail slots without starvation, then wrapping
//!    around to re-evaluate early slots under the merged HA state).
//! 3. Mid-sweep active -> inactive transitions:
//!    - `DemoteOwnerRGS` cancels superseded sweep (0 BPF writes).
//!    - `ha_state` flip (`active = false`, lease expired, or RG removed) disarms
//!      immediately before `DemoteOwnerRGS` drains.
//!    - Split-RG partial demote (`[1, 2]` -> demote `[1]`) keeps `[2]` armed on
//!      a fresh ring lap with ZERO BPF redirect resurrection for demoted
//!      `HAInactive` RG1 rows (`RECORDER_ONLY_MAP_FD`).
//!    - Mid-sweep `ha_fp` flip without `arm()`/`on_demote()` refreshes ring lap
//!      and re-evaluates early slots on wrap-around.
//! 4. Mid-sweep FIB/config churn does NOT starve tail or livelock (completes in
//!    `O(cap)` slices); `budget == 0` is a non-completing no-op while `cap == 0`
//!    completes and resets.
//! 5. Gap-window safety:
//!    - Non-vacuous `#2120` expiry SELF-HEAL past `HELD_RECHECK_HORIZON_NS`
//!      (`healed_on_promote > 0`) plus negative control with unbumped epoch.
//!    - Active-window packet arrival (`lookup_with_origin_deferring_authority_with_payload`
//!      -> `Hit` + `reverse_reply_resolution`) self-heals when active and fails
//!      closed (`HAInactive`) when inactive.
//!    - Honest HELD idle-crossed row behavior (`IdleCrossed` before cursor
//!      reaches it, `Hit` immediately after cursor slice re-stamps it).
//! 6. `#9752` `observed_terminal` purge signal on `TableUnavailable` + zero BPF
//!    writes for terminal rows.
//! 7. `#9720` transition-debt `Refresh` (arms budgeted sweep) and `Demote`
//!    (disarms in-flight sweep mid-table).

use super::*;
use crate::afxdp::bpf_map::{
    RECORDER_ONLY_MAP_FD, clear_session_map_writes, session_map_writes,
};
use crate::afxdp::testfx::{test_forwarding_state, test_metadata};
use crate::session::{
    HELD_RECHECK_HORIZON_NS_FOR_TEST, SessionExpiryProbe, WHEEL_TICK_NS_FOR_TEST,
};
use crate::test_zone_ids::*;
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

fn active_ha(now_secs: u64) -> HAGroupRuntime {
    HAGroupRuntime {
        active: true,
        watchdog_timestamp: now_secs,
        lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
    }
}

fn expired_lease_ha(now_secs: u64) -> HAGroupRuntime {
    let past = now_secs.saturating_sub(120);
    HAGroupRuntime {
        active: true,
        watchdog_timestamp: past,
        lease: HAGroupRuntime::active_lease_until(past, past),
    }
}

fn inactive_ha(now_secs: u64) -> HAGroupRuntime {
    HAGroupRuntime {
        active: false,
        watchdog_timestamp: now_secs,
        lease: HAForwardingLease::Inactive,
    }
}

/// Two-RG forwarding state with no fabric link:
/// - RG 1 owns `rg1_egress_ifindex` (`172.16.80.0/24`, neighbor `172.16.80.200`).
/// - RG 2 owns ifindex 6 (`10.0.61.0/24`, neighbor `10.0.61.102`).
///
/// Active RG resolves to `ForwardCandidate`; inactive RG resolves to `HAInactive`.
fn two_rg_forwarding(rg1_egress_ifindex: i32) -> (ForwardingState, Arc<ShardedNeighborMap>) {
    let mut forwarding = test_forwarding_state();
    forwarding.egress.get_mut(&6).expect("ifindex 6").redundancy_group = 2;
    if rg1_egress_ifindex != 12 {
        forwarding.egress.insert(
            rg1_egress_ifindex,
            EgressInterface {
                bind_ifindex: rg1_egress_ifindex,
                vlan_id: 81,
                mtu: 1500,
                src_mac: [0x02, 0xbf, 0x72, 0x00, 0x81, 0x08],
                zone_id: TEST_WAN_ZONE_ID,
                redundancy_group: 1,
                primary_v4: Some(Ipv4Addr::new(172, 16, 81, 8)),
                primary_v6: None,
            },
        );
    }
    forwarding.connected_v4.push(ConnectedRouteV4 {
        prefix: PrefixV4::from_net(Ipv4Net::new(Ipv4Addr::new(172, 16, 80, 0), 24).unwrap()),
        host: Ipv4Addr::new(172, 16, 80, 0),
        ifindex: rg1_egress_ifindex,
        tunnel_endpoint_id: 0,
        table: "inet.0".to_string(),
    });
    let neighbors = Arc::new(ShardedNeighborMap::new());
    neighbors.insert(
        (rg1_egress_ifindex, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200))),
        NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        },
    );
    neighbors.insert(
        (6, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102))),
        NeighborEntry {
            mac: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        },
    );
    (forwarding, neighbors)
}

fn stale_fabric_decision() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::FabricRedirect,
            local_ifindex: 0,
            egress_ifindex: 21,
            tx_ifindex: 21,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(10, 99, 13, 2))),
            neighbor_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
            src_mac: Some([0x02, 0xbf, 0x72, 0xff, 0x00, 0x01]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn rg1_key(idx: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: 10_000 + idx,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn rg2_key(idx: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        src_port: 20_000 + idx,
        dst_port: 8443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn local_non_ha_key(idx: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: 40_000 + idx,
        dst_port: 8080,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn install_synced_row(
    sessions: &mut SessionTable,
    key: SessionKey,
    owner_rg_id: i32,
    now_ns: u64,
) {
    let mut metadata = test_metadata();
    metadata.owner_rg_id = owner_rg_id;
    assert!(sessions.install_with_protocol_with_origin(
        key,
        stale_fabric_decision(),
        metadata,
        SessionOrigin::SyncImport,
        now_ns,
        PROTO_TCP,
        0x10,
    ));
}

fn arm_standby_hold_clocks(sessions: &mut SessionTable, armed_ns: u64) {
    let forwards = |_rg: i32| -> bool { false };
    let epoch = |_rg: i32| -> u32 { 0 };
    let ctx = crate::session::ExpireHaContext {
        node_active: false,
        forwards_rg: &forwards,
        epoch_of: &epoch,
        ceiling_mult: crate::session::STALE_SYNCED_CEILING_MULT,
        ceiling_abs_ns: crate::session::STALE_SYNCED_CEILING_ABS_NS,
        node_served: &|_| crate::session::NodeServedEvidence::default(),
        shared_row: &|_| None,
        fence_evidence_cadence_ns: 0,
    };
    // Expiry is budgeted per call (#18780); drain until every due row has its HOLD clock armed.
    for t in (armed_ns..).take(32) {
        let expired = sessions.expire_stale_entries_ha(t, Some(&ctx));
        assert!(expired.is_empty(), "standby HOLD must not expire synced rows");
        if !sessions.expiry_backlog() {
            break;
        }
    }
    assert!(!sessions.expiry_backlog(), "all standby HOLD clocks armed");
}

#[test]
fn refresh_owner_rgs_budgeted_1000_rows_across_bounded_slices_19027() {
    let (forwarding, neighbors) = two_rg_forwarding(12);
    let mut sessions = SessionTable::new();
    let then_ns = 1_000_000_000u64;
    let armed_ns = then_ns + 1_802_000_000_000;
    let act_ns = armed_ns + 5_000_000;
    let act_secs = act_ns / 1_000_000_000;

    let mut rg1_keys = Vec::with_capacity(800);
    let mut rg2_keys = Vec::with_capacity(100);
    let mut local_keys = Vec::with_capacity(100);

    // 1,000 total rows: 800 RG1 peer-synced, 100 RG2 peer-synced (inactive), 100 non-HA local.
    for i in 0..800u16 {
        let k = rg1_key(i);
        install_synced_row(&mut sessions, k.clone(), 1, then_ns);
        rg1_keys.push(k);
    }
    for i in 0..100u16 {
        let k = rg2_key(i);
        install_synced_row(&mut sessions, k.clone(), 2, then_ns);
        rg2_keys.push(k);
    }
    for i in 0..100u16 {
        let k = local_non_ha_key(i);
        let mut metadata = test_metadata();
        metadata.owner_rg_id = 0;
        metadata.fabric_ingress = false;
        assert!(sessions.install_with_protocol_with_origin(
            k.clone(),
            stale_fabric_decision(),
            metadata,
            SessionOrigin::ForwardFlow,
            act_ns, // fresh so standby HOLD pass does not age it
            PROTO_TCP,
            0x10,
        ));
        local_keys.push(k);
    }
    assert_eq!(sessions.len(), 1000);
    // Mark RG1 demoted first so we can pin that `arm()` clears demotion immediately
    // BEFORE slice 1 runs (kills the mutant deleting `sessions.activate_owner_rgs`).
    let _ = sessions.demote_owner_rg(1);
    assert!(sessions.is_owner_rg_demoted(1));
    arm_standby_hold_clocks(&mut sessions, armed_ns);
    assert_eq!(sessions.first_held_ns_for(&rg1_keys[0]), Some(armed_ns));
    assert_eq!(sessions.first_held_ns_for(&rg2_keys[0]), Some(armed_ns));

    let ha_state = BTreeMap::from([(1, active_ha(act_secs)), (2, inactive_ha(act_secs))]);
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([WorkerCommand::RefreshOwnerRGS {
        owner_rgs: vec![1],
    }])));
    let mut scratch = VecDeque::new();
    let mut sweep = RefreshOwnerRgsSweep::default();

    clear_session_map_writes();
    let _ = apply_worker_commands_with_refresh_sweep(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
        -1,
        -1,
        &forwarding,
        &ha_state,
        &neighbors,
        0,
        &mut scratch,
        &mut sweep,
    );
    // Command dispatch clears demotion state immediately in O(RGs) and arms the
    // sweep with ZERO table walk or BPF writes.
    assert!(
        !sessions.is_owner_rg_demoted(1),
        "arm() must call activate_owner_rgs immediately before slice 1 runs"
    );
    assert!(sweep.is_running(), "RefreshOwnerRGS must arm the bounded sweep");
    assert_eq!(sweep.cursor_for_test(), 0);
    assert!(
        session_map_writes().is_empty(),
        "command dispatch must not perform unbudgeted BPF publishes"
    );
    assert_eq!(
        sessions.entry_with_origin(&rg1_keys[799]).unwrap().0.resolution.disposition,
        ForwardingDisposition::FabricRedirect,
        "tail row must not be touched before its slice runs"
    );

    // Step slice-by-slice with decoupled scan (256) + work (32) budgets.
    // 800 RG1 + 100 RG2 = 900 eligible rows => work cap (32) cuts dense slices
    // cleanly; trailing 100 non-HA local rows are scanned inside the scan cap (256).
    let mut total_scanned = 0usize;
    let mut total_refreshed = 0usize;
    let mut total_published_writes = 0usize;
    let mut slices = 0usize;
    let mut saw_sparse_skip_slice = false;
    while sweep.is_running() {
        clear_session_map_writes();
        let step = sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
            &forwarding,
            &ha_state,
            &neighbors,
            act_ns,
            act_secs,
        );
        slices += 1;
        assert!(
            step.scanned_slots <= REFRESH_OWNER_RGS_SCAN_BUDGET,
            "every slice must respect REFRESH_OWNER_RGS_SCAN_BUDGET (256)"
        );
        assert!(
            step.refreshed_rows <= REFRESH_OWNER_RGS_WORK_BUDGET,
            "every slice must respect REFRESH_OWNER_RGS_WORK_BUDGET (32)"
        );
        let writes_this_slice = session_map_writes().len();
        assert!(
            writes_this_slice <= REFRESH_OWNER_RGS_WORK_BUDGET * 2,
            "BPF publish syscalls per slice must stay bounded by work budget: {writes_this_slice}"
        );
        if step.scanned_slots > REFRESH_OWNER_RGS_WORK_BUDGET {
            saw_sparse_skip_slice = true;
        }
        total_scanned += step.scanned_slots;
        total_refreshed += step.refreshed_rows;
        total_published_writes += writes_this_slice;
        if slices == 1 {
            // Slice 1 stopped at the 32-row work cap (NOT 256!).
            assert!(sweep.is_running());
            assert_eq!(step.scanned_slots, REFRESH_OWNER_RGS_WORK_BUDGET);
            assert_eq!(step.refreshed_rows, REFRESH_OWNER_RGS_WORK_BUDGET);
            assert_eq!(sweep.cursor_for_test(), REFRESH_OWNER_RGS_WORK_BUDGET);
            assert_eq!(writes_this_slice, REFRESH_OWNER_RGS_WORK_BUDGET * 2);
            assert_eq!(
                sessions.entry_with_origin(&rg1_keys[0]).unwrap().0.resolution.disposition,
                ForwardingDisposition::ForwardCandidate
            );
            assert_eq!(
                sessions.entry_with_origin(&rg1_keys[799]).unwrap().0.resolution.disposition,
                ForwardingDisposition::FabricRedirect,
                "row beyond slice 1 must wait for its slice"
            );
        }
    }

    assert_eq!(total_scanned, 1000, "full table scanned once");
    assert_eq!(total_refreshed, 900, "800 RG1 + 100 RG2 evaluated; 100 local skipped");
    assert!(
        saw_sparse_skip_slice,
        "decoupled scan budget (256) must scan past >32 non-HA local slots in one slice"
    );
    // Only the 800 forwarding RG1 rows publish BPF steering entries (2 rows each);
    // the 100 HAInactive RG2 rows and 100 non-HA local rows publish ZERO redirects.
    assert_eq!(
        total_published_writes,
        800 * 2,
        "only forwarding RG1 rows publish steering redirects; HAInactive & local rows publish 0"
    );

    // Every RG1 row was re-resolved to ForwardCandidate and #2120 re-stamped (HOLD cleared).
    for k in &rg1_keys {
        let (decision, _, _) = sessions.entry_with_origin(k).expect("rg1 row present");
        assert_eq!(decision.resolution.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(decision.resolution.egress_ifindex, 12);
        assert_eq!(
            sessions.first_held_ns_for(k),
            Some(0),
            "#2120: active RG1 row must clear first_held_ns"
        );
    }
    // #5152: every inactive RG2 row kept its standby HOLD clock intact.
    for k in &rg2_keys {
        assert_eq!(
            sessions.first_held_ns_for(k),
            Some(armed_ns),
            "#5152: HAInactive RG2 row must keep its HOLD clock untouched"
        );
    }
    // Non-HA local rows stayed untouched.
    for k in &local_keys {
        let (decision, _, _) = sessions.entry_with_origin(k).expect("local row present");
        assert_eq!(decision.resolution.disposition, ForwardingDisposition::FabricRedirect);
    }
}

#[test]
fn refresh_owner_rgs_mid_sweep_coalesces_and_restarts_on_second_activation_19027() {
    let (forwarding, neighbors) = two_rg_forwarding(12);
    let mut sessions = SessionTable::new();
    let then_ns = 1_000_000_000u64;
    let armed_ns = then_ns + 1_802_000_000_000;
    let act_ns = armed_ns + 5_000_000;
    let act_secs = act_ns / 1_000_000_000;

    // Place 50 RG2 rows in slots 0..50 (slots 0..32 visited in slice 1!), then
    // 300 RG1 rows, then 250 RG2 rows.
    let mut rg2_keys = Vec::with_capacity(300);
    let mut rg1_keys = Vec::with_capacity(300);
    for i in 0..50u16 {
        let k = rg2_key(i);
        install_synced_row(&mut sessions, k.clone(), 2, then_ns);
        rg2_keys.push(k);
    }
    for i in 0..300u16 {
        let k = rg1_key(i);
        install_synced_row(&mut sessions, k.clone(), 1, then_ns);
        rg1_keys.push(k);
    }
    for i in 50..300u16 {
        let k = rg2_key(i);
        install_synced_row(&mut sessions, k.clone(), 2, then_ns);
        rg2_keys.push(k);
    }
    arm_standby_hold_clocks(&mut sessions, armed_ns);

    let mut sweep = RefreshOwnerRgsSweep::default();
    let ha_rg1_only = BTreeMap::from([(1, active_ha(act_secs)), (2, inactive_ha(act_secs))]);
    assert!(sweep.arm(&mut sessions, &[1]));

    // Slice 1 visits slots 0..32 while RG2 is still inactive.
    let step1 = sweep.step(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &forwarding,
        &ha_rg1_only,
        &neighbors,
        act_ns,
        act_secs,
    );
    assert!(!step1.completed);
    assert_eq!(sweep.cursor_for_test(), REFRESH_OWNER_RGS_WORK_BUDGET);
    assert_eq!(sessions.first_held_ns_for(&rg2_keys[0]), Some(armed_ns));

    // Mid-sweep: RG2 activates and a second RefreshOwnerRGS arrives.
    // The wrap-around ring cursor merges [1, 2] and keeps advancing forward
    // from cursor=32 (no tail starvation), then wraps around to 0..32.
    let ha_both = BTreeMap::from([(1, active_ha(act_secs)), (2, active_ha(act_secs))]);
    assert!(sweep.arm(&mut sessions, &[2]));
    assert_eq!(
        sweep.armed_owner_rgs_for_test(),
        vec![1, 2],
        "second activation must merge with in-flight armed RGs"
    );
    assert_eq!(
        sweep.cursor_for_test(),
        REFRESH_OWNER_RGS_WORK_BUDGET,
        "wrap-around ring cursor must keep advancing forward without starving tail slots"
    );

    // Slice 2 advances to 32..64 (proving forward tail progress BEFORE wrapping).
    let step2 = sweep.step(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &forwarding,
        &ha_both,
        &neighbors,
        act_ns + 1_000,
        act_secs,
    );
    assert!(!step2.completed);
    assert_eq!(sweep.cursor_for_test(), REFRESH_OWNER_RGS_WORK_BUDGET * 2);
    // Slot 32 (RG2) was just refreshed while slot 0 waits for the wrap-around.
    assert_eq!(
        sessions.entry_with_origin(&rg2_keys[32]).unwrap().0.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(sessions.first_held_ns_for(&rg2_keys[0]), Some(armed_ns));

    // Grow `slot_walk_bound()` mid-lap past `pass_cap` by inserting 100 (> cursor=32)
    // new flows after RG2 activation: the pinned `pass_cap` must still wrap
    // `cursor` back to `0..32` instead of spending `remaining_slots` on the
    // newly-installed slots `600..700` and skipping `0..32`.
    let cap_before_growth = sessions.slot_walk_bound();
    for i in 0..100u16 {
        install_synced_row(&mut sessions, rg1_key(1000 + i), 1, act_ns + 1_500);
    }
    assert!(
        sessions.slot_walk_bound() >= cap_before_growth + 100,
        "precondition: slab high-watermark grew past pass_cap mid-lap"
    );

    // Finish the coalesced ring lap (including wrap-around over 0..32).
    while sweep.is_running() {
        let _ = sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            &forwarding,
            &ha_both,
            &neighbors,
            act_ns + 2_000,
            act_secs,
        );
    }

    for k in &rg1_keys {
        let (decision, _, _) = sessions.entry_with_origin(k).expect("rg1 row");
        assert_eq!(decision.resolution.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(sessions.first_held_ns_for(k), Some(0));
    }
    for k in &rg2_keys {
        let (decision, _, _) = sessions.entry_with_origin(k).expect("rg2 row");
        assert_eq!(
            decision.resolution.disposition,
            ForwardingDisposition::ForwardCandidate,
            "every RG2 row including wrapped slots 0..32 must be refreshed"
        );
        assert_eq!(decision.resolution.egress_ifindex, 6);
        assert_eq!(sessions.first_held_ns_for(k), Some(0));
    }
}

#[test]
fn refresh_owner_rgs_mid_sweep_demote_and_ha_inactive_flip_19027() {
    let (forwarding, neighbors) = two_rg_forwarding(12);
    let then_ns = 1_000_000_000u64;
    let armed_ns = then_ns + 1_802_000_000_000;
    let act_ns = armed_ns + 5_000_000;
    let act_secs = act_ns / 1_000_000_000;

    // ---- Part A: RG1 activates, runs 1 slice, then DemoteOwnerRGS([1]) arrives.
    {
        let mut sessions = SessionTable::new();
        for i in 0..100u16 {
            install_synced_row(&mut sessions, rg1_key(i), 1, then_ns);
        }
        let ha_active = BTreeMap::from([(1, active_ha(act_secs))]);
        let ha_inactive = BTreeMap::from([(1, inactive_ha(act_secs))]);
        let mut sweep = RefreshOwnerRgsSweep::default();
        assert!(sweep.arm(&mut sessions, &[1]));
        let _ = sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            &forwarding,
            &ha_active,
            &neighbors,
            act_ns,
            act_secs,
        );
        assert!(sweep.is_running());

        let commands = Arc::new(crate::afxdp::WorkerCommandQueue::from_deque(VecDeque::from([WorkerCommand::DemoteOwnerRGS {
            owner_rgs: vec![1],
        }])));
        let _ = apply_worker_commands_with_refresh_sweep(
            &commands,
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &forwarding,
            &ha_inactive,
            &neighbors,
            0,
            &mut VecDeque::new(),
            &mut sweep,
        );
        assert!(
            !sweep.is_running(),
            "demoting the only armed RG must cancel the superseded refresh sweep"
        );
        clear_session_map_writes();
        let after = sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
            &forwarding,
            &ha_inactive,
            &neighbors,
            act_ns + 10_000,
            act_secs,
        );
        assert_eq!(after.scanned_slots, 0);
        assert_eq!(after.refreshed_rows, 0);
        assert!(
            session_map_writes().is_empty(),
            "cancelled sweep must emit zero BPF publishes after demote"
        );
    }

    // ---- Part B: HA state flips inactive, lease expires, or RG is removed
    // BEFORE DemoteOwnerRGS drains -> sweep disarms immediately with 0 writes.
    for (label, next_ha) in [
        ("inactive", BTreeMap::from([(1, inactive_ha(act_secs))])),
        ("lease-expired", BTreeMap::from([(1, expired_lease_ha(act_secs))])),
        ("rg-removed", BTreeMap::from([(2, active_ha(act_secs))])),
    ] {
        let mut sessions = SessionTable::new();
        let mut keys = Vec::with_capacity(100);
        for i in 0..100u16 {
            let k = rg1_key(i);
            install_synced_row(&mut sessions, k.clone(), 1, then_ns);
            keys.push(k);
        }
        arm_standby_hold_clocks(&mut sessions, armed_ns);

        let ha_active = BTreeMap::from([(1, active_ha(act_secs))]);
        let mut sweep = RefreshOwnerRgsSweep::default();
        assert!(sweep.arm(&mut sessions, &[1]));
        let _ = sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            &forwarding,
            &ha_active,
            &neighbors,
            act_ns,
            act_secs,
        );
        assert!(sweep.is_running());

        clear_session_map_writes();
        let step = sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
            &forwarding,
            &next_ha,
            &neighbors,
            act_ns + 10_000,
            act_secs,
        );
        assert_eq!(step.scanned_slots, 0, "{label}: no slots scanned after disarm");
        assert_eq!(step.refreshed_rows, 0, "{label}: no rows refreshed after disarm");
        assert!(step.completed, "{label}: disarm reports completed");
        assert!(!sweep.is_running(), "{label}: sweep must disarm cleanly");
        assert!(session_map_writes().is_empty(), "{label}: zero BPF publishes");
        assert_eq!(
            sessions.first_held_ns_for(&keys[99]),
            Some(armed_ns),
            "{label}: tail HOLD clocks untouched"
        );
    }

    // ---- Part C: split-RG partial demote (`[1, 2]` -> demote `[1]`) with
    // `RECORDER_ONLY_MAP_FD`: must NOT resurrect deleted BPF redirects for
    // demoted `HAInactive` RG1 rows while still refreshing & publishing RG2.
    {
        let mut sessions = SessionTable::new();
        let mut rg1_keys = Vec::new();
        let mut rg2_keys = Vec::new();
        for i in 0..64u16 {
            let k1 = rg1_key(i);
            install_synced_row(&mut sessions, k1.clone(), 1, then_ns);
            rg1_keys.push(k1);
            let k2 = rg2_key(i);
            install_synced_row(&mut sessions, k2.clone(), 2, then_ns);
            rg2_keys.push(k2);
        }
        arm_standby_hold_clocks(&mut sessions, armed_ns);

        let ha_both = BTreeMap::from([(1, active_ha(act_secs)), (2, active_ha(act_secs))]);
        let ha_rg2_only = BTreeMap::from([(1, inactive_ha(act_secs)), (2, active_ha(act_secs))]);
        let mut sweep = RefreshOwnerRgsSweep::default();
        assert!(sweep.arm(&mut sessions, &[1, 2]));
        let _ = sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            &forwarding,
            &ha_both,
            &neighbors,
            act_ns,
            act_secs,
        );
        assert!(sweep.is_running());

        // Demote RG1 mid-sweep: RG2 stays armed and cursor keeps advancing forward.
        let cursor_before = sweep.cursor_for_test();
        sweep.on_demote(&[1]);
        assert!(sweep.is_running());
        assert_eq!(sweep.armed_owner_rgs_for_test(), vec![2]);
        assert_eq!(sweep.cursor_for_test(), cursor_before);

        clear_session_map_writes();
        while sweep.is_running() {
            let _ = sweep.step(
                &mut sessions,
                SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
                &forwarding,
                &ha_rg2_only,
                &neighbors,
                act_ns + 5_000,
                act_secs,
            );
        }
        let writes = session_map_writes();
        // Every published steering row must belong to RG2 (dst 10.0.61.102 / src 10.0.61.102 on port 8443),
        // NEVER to a demoted HAInactive RG1 row (port 443)!
        assert_eq!(
            writes.len(),
            rg2_keys.len() * 2,
            "only active RG2 rows may publish steering redirects after RG1 partial demote"
        );
        assert!(
            writes
                .iter()
                .all(|w| w.key.dst_port != 443 && w.key.src_port != 443),
            "demoted HAInactive RG1 rows must NEVER have BPF redirects resurrected"
        );
        for k in &rg2_keys {
            let (decision, _, _) = sessions.entry_with_origin(k).expect("rg2 row");
            assert_eq!(decision.resolution.disposition, ForwardingDisposition::ForwardCandidate);
            assert_eq!(sessions.first_held_ns_for(k), Some(0));
        }
        assert_eq!(sessions.first_held_ns_for(&rg1_keys[63]), Some(armed_ns));
    }

    // ---- Part D: mid-sweep HA fingerprint change WITHOUT `arm()`/`on_demote()`
    // refreshes the ring lap so early slots re-evaluate on wrap-around.
    {
        let mut sessions = SessionTable::new();
        let mut rg2_early = Vec::new();
        for i in 0..32u16 {
            let k = rg2_key(i);
            install_synced_row(&mut sessions, k.clone(), 2, then_ns);
            rg2_early.push(k);
        }
        for i in 0..64u16 {
            install_synced_row(&mut sessions, rg1_key(i), 1, then_ns);
        }
        arm_standby_hold_clocks(&mut sessions, armed_ns);

        let ha_rg1_only = BTreeMap::from([(1, active_ha(act_secs)), (2, inactive_ha(act_secs))]);
        let ha_both = BTreeMap::from([(1, active_ha(act_secs)), (2, active_ha(act_secs))]);
        let mut sweep = RefreshOwnerRgsSweep::default();
        assert!(sweep.arm(&mut sessions, &[1]));

        // Slice 1 visits early RG2 slots 0..32 while RG2 is inactive.
        let step1 = sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            &forwarding,
            &ha_rg1_only,
            &neighbors,
            act_ns,
            act_secs,
        );
        assert!(!step1.completed);
        assert_eq!(sessions.first_held_ns_for(&rg2_early[0]), Some(armed_ns));

        // Flip ha_state so RG2 becomes active WITHOUT calling arm() or on_demote().
        while sweep.is_running() {
            let _ = sweep.step(
                &mut sessions,
                SteeringMap::unshared_for_test(-1),
                &forwarding,
                &ha_both,
                &neighbors,
                act_ns + 1_000,
                act_secs,
            );
        }
        for k in &rg2_early {
            let (decision, _, _) = sessions.entry_with_origin(k).expect("early rg2 row");
            assert_eq!(
                decision.resolution.disposition,
                ForwardingDisposition::ForwardCandidate,
                "mid-sweep HA fingerprint shift must wrap around and refresh early slots"
            );
            assert_eq!(sessions.first_held_ns_for(k), Some(0));
        }
    }
}

#[test]
fn refresh_owner_rgs_fib_churn_does_not_starve_tail_or_livelock_19027() {
    let (mut fwd_v1, neighbors_v1) = two_rg_forwarding(12);
    let (mut fwd_v2, neighbors_v2) = two_rg_forwarding(13);
    let mut sessions = SessionTable::new();
    let now_ns = 10_000_000_000u64;
    let now_secs = now_ns / 1_000_000_000;
    let ha_state = BTreeMap::from([(1, active_ha(now_secs))]);

    // Empty table (cap == 0) completes immediately; zero budget is a non-completing no-op.
    {
        let mut empty_sweep = RefreshOwnerRgsSweep::default();
        assert!(empty_sweep.arm(&mut sessions, &[1]));
        let step = empty_sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            &fwd_v1,
            &ha_state,
            &neighbors_v1,
            now_ns,
            now_secs,
        );
        assert!(step.completed && !empty_sweep.is_running());
    }

    let mut keys = Vec::with_capacity(200);
    for i in 0..200u16 {
        let k = rg1_key(i);
        install_synced_row(&mut sessions, k.clone(), 1, now_ns);
        keys.push(k);
    }

    let mut sweep = RefreshOwnerRgsSweep::default();
    assert!(sweep.arm(&mut sessions, &[1]));

    // Zero budget must NOT complete or reset the sweep.
    let noop = sweep.step_with_budgets(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &fwd_v1,
        &ha_state,
        &neighbors_v1,
        now_ns,
        now_secs,
        0,
        REFRESH_OWNER_RGS_WORK_BUDGET,
    );
    assert!(!noop.completed && sweep.is_running() && noop.scanned_slots == 0);

    // Churn config_generation and switch egress 12 <-> 13 on EVERY slice:
    // the sweep must still complete in ceil(200 / 32) = 7 slices without
    // livelock or tail starvation (stale rows lazily re-resolve on hit via #11373).
    let mut slices = 0usize;
    while sweep.is_running() {
        slices += 1;
        let use_v2 = slices >= 2;
        if use_v2 {
            fwd_v2.config_generation = slices as u64;
        } else {
            fwd_v1.config_generation = slices as u64;
        }
        let (fwd, neigh) = if use_v2 {
            (&fwd_v2, &neighbors_v2)
        } else {
            (&fwd_v1, &neighbors_v1)
        };
        let _ = sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            fwd,
            &ha_state,
            neigh,
            now_ns + (slices as u64) * 1_000,
            now_secs,
        );
        assert!(slices <= 10, "FIB/config churn must never livelock the sweep");
    }
    assert_eq!(slices, 7, "200 rows / 32 work budget = exactly 7 slices despite churn");
    // Tail rows (168..200) were reached and stamped with the live FIB (egress 13).
    for k in &keys[32..] {
        let (decision, _, _) = sessions.entry_with_origin(k).expect("tail row present");
        assert_eq!(decision.resolution.disposition, ForwardingDisposition::ForwardCandidate);
        assert_eq!(decision.resolution.egress_ifindex, 13);
    }
    // Early rows (0..32) were stamped with egress 12 on slice 1 (never starved/re-looped).
    assert_eq!(
        sessions.entry_with_origin(&keys[0]).unwrap().0.resolution.egress_ifindex,
        12
    );
}

#[test]
fn refresh_owner_rgs_gap_packet_self_heals_and_fails_closed_19027() {
    let (forwarding, neighbors) = two_rg_forwarding(12);
    let then_ns = 1_000_000_000u64;
    let armed_ns = then_ns + 1_802_000_000_000;
    let act_ns = armed_ns + 5_000_000;
    let act_secs = act_ns / 1_000_000_000;
    let ha_active = BTreeMap::from([(1, active_ha(act_secs))]);
    let ha_inactive = BTreeMap::from([(1, inactive_ha(act_secs))]);

    // ---- Part 1: Non-vacuous #2120 gap expiry SELF-HEAL past HELD_RECHECK_HORIZON_NS
    // plus negative control proving the wheel tick is genuinely due.
    let build_held_table = || {
        let mut s = SessionTable::new();
        let mut ks = Vec::with_capacity(100);
        for i in 0..100u16 {
            let k = rg1_key(i);
            install_synced_row(&mut s, k.clone(), 1, then_ns);
            ks.push(k);
        }
        arm_standby_hold_clocks(&mut s, armed_ns);
        (s, ks)
    };
    let (mut sessions, keys) = build_held_table();
    let (mut neg_sessions, _) = build_held_table();

    // Arm and step ONLY slice 1 (slots 0..32): row 80 sits in the cursor gap!
    let mut sweep = RefreshOwnerRgsSweep::default();
    assert!(sweep.arm(&mut sessions, &[1]));
    let step1 = sweep.step(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &forwarding,
        &ha_active,
        &neighbors,
        act_ns,
        act_secs,
    );
    assert!(!step1.completed);
    let gap_key = keys[80].clone();
    assert_eq!(
        sessions.entry_with_origin(&gap_key).unwrap().0.resolution.disposition,
        ForwardingDisposition::FabricRedirect,
        "precondition: gap row 80 has not been reached by the cursor yet"
    );

    // Honest HELD idle-crossed lookup check: BEFORE the cursor reaches a HELD
    // idle-crossed row, `lookup_with_origin_deferring_authority_with_payload`
    // returns `IdleCrossed` (identical to the pre-drain command gap today).
    assert!(
        matches!(
            sessions.lookup_with_origin_deferring_authority_with_payload(&gap_key, act_ns, 0x10, 0),
            SessionExpiryProbe::IdleCrossed
        ),
        "an idle-crossed HELD row remains IdleCrossed until SELF-HEAL or cursor refresh re-stamps last_seen_ns"
    );

    // Advance past `armed_ns + HELD_RECHECK_HORIZON_NS + WHEEL_TICK_NS_FOR_TEST`
    // so the wheel recheck bucket is ACTUALLY due (non-vacuous!).
    let recheck_ns = armed_ns + HELD_RECHECK_HORIZON_NS_FOR_TEST + WHEEL_TICK_NS_FOR_TEST + 1;
    let forwards_active = |rg: i32| -> bool { rg == 1 };
    let epoch_bumped = |rg: i32| -> u32 { if rg <= 1 { 1 } else { 0 } };
    let expire_ctx = crate::session::ExpireHaContext {
        node_active: true,
        forwards_rg: &forwards_active,
        epoch_of: &epoch_bumped,
        ceiling_mult: crate::session::STALE_SYNCED_CEILING_MULT,
        ceiling_abs_ns: crate::session::STALE_SYNCED_CEILING_ABS_NS,
        node_served: &|_| crate::session::NodeServedEvidence::default(),
        shared_row: &|_| None,
        fence_evidence_cadence_ns: 0,
    };
    let expired = sessions.expire_stale_entries_ha(recheck_ns, Some(&expire_ctx));
    assert!(
        sessions.last_pop_stats().healed_on_promote > 0,
        "wheel tick must genuinely fire #2120 SELF-HEAL (non-vacuous)"
    );
    assert!(
        expired.iter().all(|e| e.key != gap_key),
        "gap row must survive expiry via #2120 SELF-HEAL before cursor reaches it"
    );
    assert!(sessions.entry_with_origin(&gap_key).is_some());

    // Negative control: same wheel recheck time with unbumped epoch (0) DOES expire!
    let epoch_unbumped = |_rg: i32| -> u32 { 0 };
    let neg_ctx = crate::session::ExpireHaContext {
        node_active: true,
        forwards_rg: &forwards_active,
        epoch_of: &epoch_unbumped,
        ceiling_mult: crate::session::STALE_SYNCED_CEILING_MULT,
        ceiling_abs_ns: crate::session::STALE_SYNCED_CEILING_ABS_NS,
        node_served: &|_| crate::session::NodeServedEvidence::default(),
        shared_row: &|_| None,
        fence_evidence_cadence_ns: 0,
    };
    let neg_expired = neg_sessions.expire_stale_entries_ha(recheck_ns, Some(&neg_ctx));
    assert!(
        neg_expired.iter().any(|e| e.key == gap_key),
        "negative control: without epoch bump, the due wheel tick must expire gap_key"
    );

    // ---- Part 2: Active-window gap packet arrival (not idle-crossed):
    // `lookup_with_origin_deferring_authority_with_payload` -> `Hit` and
    // `reverse_reply_resolution` self-heals when active, fails closed when inactive.
    let mut active_sessions = SessionTable::new();
    for i in 0..100u16 {
        install_synced_row(&mut active_sessions, rg1_key(i), 1, act_ns);
    }
    let mut active_sweep = RefreshOwnerRgsSweep::default();
    assert!(active_sweep.arm(&mut active_sessions, &[1]));
    let s1 = active_sweep.step(
        &mut active_sessions,
        SteeringMap::unshared_for_test(-1),
        &forwarding,
        &ha_active,
        &neighbors,
        act_ns + 1_000,
        act_secs,
    );
    assert!(!s1.completed);
    let flow = SessionFlow {
        src_ip: gap_key.src_ip,
        dst_ip: gap_key.dst_ip,
        forward_key: gap_key.clone(),
    };
    let (lookup, origin) = match active_sessions
        .lookup_with_origin_deferring_authority_with_payload(&gap_key, act_ns + 2_000, 0x10, 0)
    {
        SessionExpiryProbe::Live(hit) => hit,
        other => panic!("expected Live on active-window gap row, got {other:?}"),
    };
    let packet_arrival = FabricArrival::Packet {
        fabric_ingress: false,
        fabric_link_ingress: false,
        ingress_ifindex: 6,
        ha_startup_grace_until_secs: 0,
        fabric_adopted: false,
        adopted_recovery: None,
    };
    let resolved_active = reverse_reply_resolution(
        &active_sessions,
        None,
        &forwarding,
        &ha_active,
        &neighbors,
        act_secs,
        &lookup,
        &gap_key,
        origin,
        None,
        &flow,
        false,
        packet_arrival,
        None,
    );
    assert_eq!(
        resolved_active.disposition,
        ForwardingDisposition::ForwardCandidate,
        "packet hitting a not-yet-refreshed row in the cursor gap must self-heal to ForwardCandidate"
    );
    assert_eq!(resolved_active.egress_ifindex, 12);

    let resolved_inactive = reverse_reply_resolution(
        &active_sessions,
        None,
        &forwarding,
        &ha_inactive,
        &neighbors,
        act_secs,
        &lookup,
        &gap_key,
        origin,
        None,
        &flow,
        false,
        packet_arrival,
        None,
    );
    assert_eq!(
        resolved_inactive.disposition,
        ForwardingDisposition::HAInactive,
        "packet hitting a gap row after RG flips inactive must fail closed to HAInactive"
    );

    // ---- Part 3: Completing the cursor sweep re-stamps a HELD idle-crossed row
    // so subsequent lookups return `Hit` immediately.
    let (mut held_sessions, _) = build_held_table();
    let mut held_sweep = RefreshOwnerRgsSweep::default();
    assert!(held_sweep.arm(&mut held_sessions, &[1]));
    while held_sweep.is_running() {
        let _ = held_sweep.step(
            &mut held_sessions,
            SteeringMap::unshared_for_test(-1),
            &forwarding,
            &ha_active,
            &neighbors,
            act_ns,
            act_secs,
        );
    }
    assert!(
        matches!(
            held_sessions.lookup_with_origin_deferring_authority_with_payload(
                &gap_key,
                act_ns + 1_000,
                0x10,
                0
            ),
            SessionExpiryProbe::Live(_)
        ),
        "after cursor finishes re-stamping, the formerly HELD row returns Live"
    );
}

#[test]
fn refresh_owner_rgs_terminal_purge_observed_19027() {
    // #9752: a row whose install_table_domain is unresolvable produces TableUnavailable,
    // surfaces `observed_terminal = true`, and publishes zero BPF redirects.
    let (forwarding, neighbors) = two_rg_forwarding(12);
    let mut sessions = SessionTable::new();
    let now_ns = 10_000_000_000u64;
    let now_secs = now_ns / 1_000_000_000;
    let mut terminal_decision = stale_fabric_decision();
    terminal_decision.install_table_domain = 9999; // unknown routing domain -> TableUnavailable
    terminal_decision.install_table_check = 1;
    let mut metadata = test_metadata();
    metadata.owner_rg_id = 1;
    assert!(sessions.install_with_protocol_with_origin(
        rg1_key(0),
        terminal_decision,
        metadata,
        SessionOrigin::SyncImport,
        now_ns,
        PROTO_TCP,
        0x10,
    ));

    let ha_state = BTreeMap::from([(1, active_ha(now_secs))]);
    let mut sweep = RefreshOwnerRgsSweep::default();
    assert!(sweep.arm(&mut sessions, &[1]));
    clear_session_map_writes();
    let step = sweep.step(
        &mut sessions,
        SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
        &forwarding,
        &ha_state,
        &neighbors,
        now_ns,
        now_secs,
    );
    assert!(step.completed);
    assert!(
        step.observed_terminal,
        "#9752: TableUnavailable refresh outcome must set observed_terminal so caller flags purge"
    );
    assert!(
        session_map_writes().is_empty(),
        "TableUnavailable row must not publish a live BPF steering redirect"
    );
}

#[test]
fn refresh_owner_rgs_transition_debt_arms_budgeted_sweep_19027() {
    // #9720 + #19027:
    // 1) Refused RefreshOwnerRGS replayed via transition debt arms the budgeted sweep.
    // 2) Refused DemoteOwnerRGS replayed via transition debt mid-sweep disarms it.
    let (forwarding, neighbors) = two_rg_forwarding(12);
    let mut sessions = SessionTable::new();
    let now_ns = 10_000_000_000u64;
    let now_secs = now_ns / 1_000_000_000;
    for i in 0..400u16 {
        install_synced_row(&mut sessions, rg1_key(i), 1, now_ns);
    }

    const W: u32 = 112;
    crate::afxdp::worker_queue::clear_transition_debt(W);
    crate::afxdp::worker_queue::record_transition_debt(W, &[], &[1], false, 0);

    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let ha_active = BTreeMap::from([(1, active_ha(now_secs))]);
    let mut sweep = RefreshOwnerRgsSweep::default();
    let _ = apply_worker_commands_with_refresh_sweep(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &ha_active,
        &neighbors,
        W,
        &mut VecDeque::new(),
        &mut sweep,
    );
    assert!(
        sweep.is_running(),
        "#9720 transition-debt Refresh must arm the budgeted sweep"
    );
    assert_eq!(sweep.cursor_for_test(), 0);
    assert_eq!(
        sessions.entry_with_origin(&rg1_key(399)).unwrap().0.resolution.disposition,
        ForwardingDisposition::FabricRedirect,
        "transition-debt dispatch must not scan the whole table synchronously"
    );

    let mut slices = 0usize;
    while sweep.is_running() {
        let _ = sweep.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            &forwarding,
            &ha_active,
            &neighbors,
            now_ns + 1_000,
            now_secs,
        );
        slices += 1;
    }
    assert_eq!(slices, 13, "400 rows / 32 work budget = 13 slices");
    assert_eq!(
        sessions.entry_with_origin(&rg1_key(399)).unwrap().0.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );

    // Leg 2: re-arm sweep, step 1 slice, then replay a #9720 transition-debt Demote
    // -> must disarm the in-flight sweep immediately (kills `dispatch_transition_debt_op`
    // missing `refresh_sweep.on_demote` mutant).
    assert!(sweep.arm(&mut sessions, &[1]));
    let _ = sweep.step(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &forwarding,
        &ha_active,
        &neighbors,
        now_ns + 2_000,
        now_secs,
    );
    assert!(sweep.is_running());

    let ha_inactive = BTreeMap::from([(1, inactive_ha(now_secs))]);
    crate::afxdp::worker_queue::record_transition_debt(W, &[1], &[], false, 0);
    let _ = apply_worker_commands_with_refresh_sweep(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &ha_inactive,
        &neighbors,
        W,
        &mut VecDeque::new(),
        &mut sweep,
    );
    assert!(
        !sweep.is_running(),
        "#9720 transition-debt Demote must disarm an in-flight superseded refresh sweep"
    );
    crate::afxdp::worker_queue::clear_transition_debt(W);
}
