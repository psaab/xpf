//! #19232 FAIL-ON-REVERT behavioral tests:
//! 1. Sweeping >1024 distinct unused on-link `/64` destinations through the real
//!    poll-descriptor `MissingNeighbor` path is strictly bounded by the
//!    worker-local aggregate neighbor-probe budget (`start_kernel_arp_probe_test_capture`),
//!    while a configured priority gateway on the same `(ifindex, family)` still
//!    probes and buffers immediately.
//! 2. A 2-packet-per-IP `/64` sweep cannot bypass `NEIGH_PROBE_OUTSTANDING_CAP`
//!    or bloat `pending_neigh` / `retry_pending_neigh` after Packet 1 was budget-denied.
//! 3. `CapacityDrop` suppresses kernel neighbor probing for non-priority keys
//!    (probing no longer fires before `pending_neigh` capacity admission).
//! 4. Linux kernel GC eviction (`RTM_DELNEIGH` with usable NUD state and
//!    matching held MAC) retains live forwarding neighbors ONLY in `dynamic`
//!    (NEVER pinning stale rows in `forwarding.neighbors`) across Go's
//!    `NeighborReplace: true` mirror, clears cleanly on `RTM_NEWNEIGH`, drops
//!    immediately on 5 s dead verification, converges on `M1 -> M2` MAC change,
//!    expires at 30 s grace (`age_expired_gc_evicted_neighbors`), and drops
//!    immediately on link-down, `NUD_FAILED`, `NUD_NONE`, or lladdr-less delete.
//! 5. The shared on-demand resolver's production `dispatch_resolver_action_budgeted`
//!    helper enforces its own aggregate probe budget with priority gateway
//!    isolation, releases slots on `ResolveAction::Cache`, and counts refusals
//!    in `ResolverCounters::probe_budget_drops`.
//! 6. `populate_priority_neighbor_keys` covers unresolved `snapshot.fabrics`
//!    peers and GRE/WireGuard tunnel outer transport next-hops.

use super::forwarding::lookup_neighbor_entry;
use super::neighbor::{
    NeighborMsgEffect, handle_refused_probe_with_solicit, parse_neighbor_msg_with_verify_at,
    sweep_refused_probe_verifications,
};
use super::neighbor_probe_budget::{
    NEIGH_PROBE_BUDGET_BURST, NEIGH_PROBE_OUTSTANDING_CAP, NeighborProbeBudget,
};
use super::neighbor_resolver::{
    ResolveAction, ResolveItem, ResolverCounters, dispatch_resolver_action_budgeted,
};
use super::sharded_neighbor::{ARP_SOLICITED_WINDOW_NS, KERNEL_GC_EVICTION_GRACE_NS};
use super::test_fixtures::*;
use super::tests_support::*;
use super::*;
use crate::protocol::snapshot::TunnelWgPeerSnapshot;
use crate::{FabricSnapshot, PolicyRuleSnapshot, TunnelEndpointSnapshot};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};

/// Panic-safe RAII guard around `start_kernel_arp_probe_test_capture` /
/// `stop_kernel_arp_probe_test_capture` so a failing assertion never leaks
/// thread-local capture state into a subsequent test on the same thread.
struct ProbeCaptureGuard;

impl ProbeCaptureGuard {
    fn new() -> Self {
        start_kernel_arp_probe_test_capture();
        Self
    }

    fn count(&self) -> usize {
        kernel_arp_probe_test_capture_count()
    }
}

impl Drop for ProbeCaptureGuard {
    fn drop(&mut self) {
        stop_kernel_arp_probe_test_capture();
    }
}

fn meta_v6_19232(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, frame_len: usize) -> UserspaceDpMeta {
    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: 74,
        pkt_len: frame_len as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        tcp_flags: TCP_FLAG_SYN,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr = src.octets();
    meta.flow_dst_addr = dst.octets();
    meta.flow_src_port = src_port;
    meta.flow_dst_port = 443;
    meta
}

fn slash64_sweep_snapshot_19232() -> ConfigSnapshot {
    // `nat_snapshot()` already configures LAN ifindex 24 (2001:559:8585:ef00::1/64),
    // WAN ifindex 12 (2001:559:8585:80::8/64), and default IPv6 route ::/0 via
    // gateway 2001:559:8585:80::1@reth0.80.
    let mut snapshot = nat_snapshot();
    snapshot.policies = vec![PolicyRuleSnapshot {
        name: "permit-all-v6-19232".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        action: "permit".to_string(),
        ..Default::default()
    }];
    snapshot.source_nat_rules.clear();
    snapshot.neighbors.clear();
    snapshot
}

fn build_ndmsg_v6(ifindex: i32, ip6: Ipv6Addr, lladdr: Option<[u8; 6]>, state: u16) -> Vec<u8> {
    let mut body = vec![0u8; 12];
    body[0] = libc::AF_INET6 as u8;
    body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    body[8..10].copy_from_slice(&state.to_ne_bytes());
    // NDA_DST (len = 4 + 16 = 20)
    body.extend_from_slice(&20u16.to_ne_bytes());
    body.extend_from_slice(&libc::NDA_DST.to_ne_bytes());
    body.extend_from_slice(&ip6.octets());
    if let Some(mac) = lladdr {
        // NDA_LLADDR (len = 4 + 6 = 10, padded to 12)
        body.extend_from_slice(&10u16.to_ne_bytes());
        body.extend_from_slice(&libc::NDA_LLADDR.to_ne_bytes());
        body.extend_from_slice(&mac);
        body.extend_from_slice(&[0u8; 2]);
    }
    body
}

/// #19232 FAIL-ON-REVERT: sweeping 1200 distinct unused on-link /64 targets
/// through the real poll-descriptor path must be strictly bounded by the
/// aggregate neighbor-probe budget, while a configured priority gateway on the
/// exact same (ifindex, family) still probes and buffers immediately.
#[test]
fn slash64_onlink_sweep_bounded_by_probe_budget_and_gateway_resolves_19232() {
    let snapshot = slash64_sweep_snapshot_19232();
    let forwarding = build_forwarding_state(&snapshot);
    let gw: Ipv6Addr = "2001:559:8585:80::1".parse().expect("gw v6");
    let gw_key = (12, IpAddr::V6(gw));
    assert!(
        forwarding.is_priority_neighbor_key(&gw_key),
        "configured default-route gateway must be marked priority in ForwardingState"
    );

    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    // Give pending_neigh plenty of room so the aggregate probe budget — not
    // pending_neigh_cap — is the enforcing defense under test.
    binding.pending_neigh_cap = 2048;
    let mut sessions = SessionTable::new();
    let src: Ipv6Addr = "2001:559:8585:ef00::102".parse().expect("src v6");

    let capture = ProbeCaptureGuard::new();
    let sweep_count = 1200u16;
    for i in 0..sweep_count {
        let dst = Ipv6Addr::new(0x2001, 0x0559, 0x8585, 0x0080, 0, 0, 0, 0x1000 + i);
        let frame = build_txn_tcp_syn_frame_v6(src, dst, 20_000 + i, 443, TEST_LAN_MAC);
        let meta = meta_v6_19232(src, dst, 20_000 + i, frame.len());
        let _ = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
    }
    let probes_after_sweep = capture.count();

    assert!(
        probes_after_sweep <= NEIGH_PROBE_OUTSTANDING_CAP,
        "1200-host /64 sweep must be strictly bounded by aggregate probe budget (<= {NEIGH_PROBE_OUTSTANDING_CAP}), got {probes_after_sweep}"
    );
    assert!(
        probes_after_sweep >= NEIGH_PROBE_BUDGET_BURST as usize,
        "initial burst must still admit normal probes (>= {NEIGH_PROBE_BUDGET_BURST}), got {probes_after_sweep}"
    );
    assert!(
        binding.pending_neigh.len() <= NEIGH_PROBE_OUTSTANDING_CAP,
        "budget-refused scan packets must not bloat pending_neigh (len={})",
        binding.pending_neigh.len()
    );
    assert!(
        binding.neigh_probe_budget.throttled_drops()
            >= (sweep_count as u64) - (NEIGH_PROBE_OUTSTANDING_CAP as u64),
        "throttled_drops={} must account for refused scan probes",
        binding.neigh_probe_budget.throttled_drops()
    );

    // Now send a permitted flow routed via the configured gateway on the EXACT
    // same (ifindex=12, IPv6) whose normal scan budget is completely saturated.
    let remote: Ipv6Addr = "2606:4700:4700::1111".parse().expect("remote v6");
    let gw_frame = build_txn_tcp_syn_frame_v6(src, remote, 55_000, 443, TEST_LAN_MAC);
    let gw_meta = meta_v6_19232(src, remote, 55_000, gw_frame.len());
    let _ = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &gw_frame,
        gw_meta,
        true,
    );
    let probes_after_gw = capture.count();
    drop(capture);

    assert_eq!(
        probes_after_gw,
        probes_after_sweep + 1,
        "configured priority gateway must probe immediately despite saturated on-link scan budget"
    );
    assert!(
        binding.pending_neigh.contains_key(&gw_key),
        "priority gateway packet must buffer cleanly in pending_neigh"
    );
}

/// #19232 FAIL-ON-REVERT: sending 2 packets per IP across > NEIGH_PROBE_OUTSTANDING_CAP
/// unused /64 destinations must NOT bypass `pending_neigh` suppression on Packet 2
/// or inflate `pending_neigh` / `retry_pending_neigh` beyond `NEIGH_PROBE_OUTSTANDING_CAP`.
#[test]
fn slash64_two_packet_scan_cannot_bypass_pending_neigh_cap_19232() {
    let snapshot = slash64_sweep_snapshot_19232();
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    binding.pending_neigh_cap = 2048;
    let mut sessions = SessionTable::new();
    let src: Ipv6Addr = "2001:559:8585:ef00::102".parse().expect("src v6");

    let capture = ProbeCaptureGuard::new();
    let total_ips = (NEIGH_PROBE_OUTSTANDING_CAP + 40) as u16;
    for i in 0..total_ips {
        let dst = Ipv6Addr::new(0x2001, 0x0559, 0x8585, 0x0080, 0, 0, 0, 0x3000 + i);
        for pkt in 0..2u16 {
            let sport = 40_000 + i * 2 + pkt;
            let frame = build_txn_tcp_syn_frame_v6(src, dst, sport, 443, TEST_LAN_MAC);
            let meta = meta_v6_19232(src, dst, sport, frame.len());
            let _ = txn_run_descriptor_checked(
                &mut binding,
                &mut sessions,
                &forwarding,
                &ha_state,
                &frame,
                meta,
                true,
            );
        }
    }
    let probes = capture.count();
    drop(capture);

    assert!(
        probes <= NEIGH_PROBE_OUTSTANDING_CAP,
        "2-packet-per-IP /64 scan must not emit more than {NEIGH_PROBE_OUTSTANDING_CAP} probes, got {probes}"
    );
    assert!(
        binding.pending_neigh.len() <= NEIGH_PROBE_OUTSTANDING_CAP,
        "Packet 2 of a budget-denied IP must NOT bypass pending_neigh suppression (len={} > cap={NEIGH_PROBE_OUTSTANDING_CAP})",
        binding.pending_neigh.len()
    );
    assert!(
        binding.pending_neigh.len() <= probes,
        "pending_neigh ({}) must never hold more non-priority keys than were actually admitted ({probes})",
        binding.pending_neigh.len()
    );
}

/// #19232 FAIL-ON-REVERT: when `pending_neigh` is already at `pending_neigh_cap`
/// (`CapacityDrop`), a non-priority MissingNeighbor packet must NOT fire a
/// kernel neighbor probe (pre-fix probed BEFORE capacity admission), while a
/// configured priority gateway still probes.
#[test]
fn capacity_drop_suppresses_kernel_probe_for_non_priority_19232() {
    let snapshot = slash64_sweep_snapshot_19232();
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    binding.pending_neigh_cap = 2;
    let mut sessions = SessionTable::new();
    let src: Ipv6Addr = "2001:559:8585:ef00::102".parse().expect("src v6");

    // Fill the 2 pending_neigh slots first.
    for i in 0..2u16 {
        let dst = Ipv6Addr::new(0x2001, 0x0559, 0x8585, 0x0080, 0, 0, 0, 0x2000 + i);
        let frame = build_txn_tcp_syn_frame_v6(src, dst, 30_000 + i, 443, TEST_LAN_MAC);
        let meta = meta_v6_19232(src, dst, 30_000 + i, frame.len());
        let _ = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
    }
    assert_eq!(binding.pending_neigh.len(), 2);

    // 3rd distinct non-priority destination hits CapacityDrop -> MUST emit 0 probes.
    let dst3 = Ipv6Addr::new(0x2001, 0x0559, 0x8585, 0x0080, 0, 0, 0, 0x2002);
    let frame3 = build_txn_tcp_syn_frame_v6(src, dst3, 30_002, 443, TEST_LAN_MAC);
    let meta3 = meta_v6_19232(src, dst3, 30_002, frame3.len());
    let capture = ProbeCaptureGuard::new();
    let _ = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame3,
        meta3,
        true,
    );
    let cap_drop_probes = capture.count();

    assert_eq!(
        cap_drop_probes, 0,
        "CapacityDrop for non-priority hop must suppress kernel ARP/NDP probing"
    );
    assert_eq!(
        binding
            .live
            .pending_neigh_capacity_drops
            .load(Ordering::Relaxed),
        1
    );

    // Priority gateway still probes even when pending_neigh is full.
    let remote: Ipv6Addr = "2606:4700:4700::1111".parse().expect("remote v6");
    let gw_frame = build_txn_tcp_syn_frame_v6(src, remote, 30_003, 443, TEST_LAN_MAC);
    let gw_meta = meta_v6_19232(src, remote, 30_003, gw_frame.len());
    let _ = txn_run_descriptor_checked(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &gw_frame,
        gw_meta,
        true,
    );
    let gw_probes = capture.count();
    drop(capture);
    assert_eq!(
        gw_probes, 1,
        "priority gateway must still probe even when pending_neigh is at cap"
    );
}

/// #19232 FAIL-ON-REVERT: Linux kernel forced-GC eviction (`RTM_DELNEIGH` with
/// usable `NUD_STALE` and matching held MAC) must retain live forwarding
/// neighbors ONLY in `dynamic` (NEVER pinning stale rows in
/// `forwarding.neighbors`), so:
/// (a) live gateway stays resolvable via `lookup_neighbor_entry` across Go's
///     `NeighborReplace: true(&[])` and clears `kernel_gc_evicted` on kernel
///     `RTM_NEWNEIGH`;
/// (b) dead host drops immediately from `lookup_neighbor_entry` at the 5 s
///     sweep EVEN WHEN `NeighborReplace: true(&[])` ran BEFORE the sweep;
/// (c) MAC change `M1 -> M2` (e.g. HA failover) converges immediately to `M2`
///     in `lookup_neighbor_entry` with zero stale-`M1` blackhole;
/// (d) link-down, `NUD_FAILED`, `NUD_NONE`, and lladdr-less non-diverged
///     `RTM_DELNEIGH` remove immediately; and
/// (e) a GC-evicted host that replies once and later goes silent expires cleanly
///     after `KERNEL_GC_EVICTION_GRACE_NS` (30 s).
#[test]
fn kernel_gc_eviction_preserves_live_gateway_and_drops_dead_or_linkdown_19232() {
    const IFINDEX: i32 = 12;
    const GW_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    const GW_MAC_2: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
    let gw6: Ipv6Addr = "2001:559:8585:80::1".parse().expect("gw6");
    let key = (IFINDEX, IpAddr::V6(gw6));
    let mut monitored = FastSet::default();
    monitored.insert(IFINDEX);

    let mut coord = Coordinator::new();
    let resolve = |c: &Coordinator| {
        lookup_neighbor_entry(
            &c.forwarding,
            Some(&c.neighbors.dynamic),
            IFINDEX,
            IpAddr::V6(gw6),
        )
        .map(|e| e.mac)
    };
    assert!(coord.apply_manager_neighbors(
        true,
        1,
        &[(IFINDEX, IpAddr::V6(gw6), NeighborEntry { mac: GW_MAC })],
    ));

    let t0 = monotonic_nanos();
    let solicited = std::sync::Mutex::new(Vec::new());
    let solicit = |ifindex: i32, ip: IpAddr, mac: [u8; 6]| -> bool {
        solicited.lock().unwrap().push((ifindex, ip, mac));
        true
    };
    let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), mac: [u8; 6], now_ns: u64| {
        let _ = handle_refused_probe_with_solicit(map, k, mac, now_ns, false, &solicit);
    };

    // (a) Live gateway: kernel forced-GC emits RTM_DELNEIGH(NUD_STALE, GW_MAC).
    let effect = parse_neighbor_msg_with_verify_at(
        libc::RTM_DELNEIGH,
        &build_ndmsg_v6(IFINDEX, gw6, Some(GW_MAC), libc::NUD_STALE),
        &monitored,
        &coord.neighbors.dynamic,
        &verify,
        t0,
    );
    assert_eq!(effect, NeighborMsgEffect::None);
    assert_eq!(coord.neighbors.dynamic.get(&key).map(|e| e.mac), Some(GW_MAC));
    assert_eq!(solicited.lock().unwrap().len(), 1);

    // Go's debounced NeighborReplace:true omits the GC-evicted gateway ->
    // `forwarding.neighbors` MUST remove it (no static pin!), while `dynamic`
    // retains it so `lookup_neighbor_entry` still resolves GW_MAC hitlessly!
    assert!(coord.apply_manager_neighbors(true, 2, &[]));
    assert!(
        coord.forwarding.neighbors.get(&key).is_none(),
        "GC-evicted neighbor must NOT be pinned in forwarding.neighbors"
    );
    assert_eq!(
        coord.neighbors.dynamic.get(&key).map(|e| e.mac),
        Some(GW_MAC),
        "GC-evicted live gateway must remain in dynamic_neighbors during verification"
    );
    assert_eq!(
        resolve(&coord),
        Some(GW_MAC),
        "lookup_neighbor_entry must fall through to dynamic_neighbors while GC-protected"
    );

    // Kernel re-learns GW_MAC (RTM_NEWNEIGH NUD_REACHABLE) -> clears GC mark.
    let t_relearn = monotonic_nanos().max(t0 + 1);
    let effect_relearn = parse_neighbor_msg_with_verify_at(
        libc::RTM_NEWNEIGH,
        &build_ndmsg_v6(IFINDEX, gw6, Some(GW_MAC), libc::NUD_REACHABLE),
        &monitored,
        &coord.neighbors.dynamic,
        &verify,
        t_relearn,
    );
    assert_eq!(effect_relearn, NeighborMsgEffect::None);
    assert!(
        !coord
            .neighbors
            .dynamic
            .is_kernel_gc_evicted_for_held(&key, GW_MAC),
        "usable RTM_NEWNEIGH confirmation must clear kernel_gc_evicted mark"
    );

    // (b) + (c) Dead host & MAC change (M1 -> M2): drive NeighborReplace:true(&[])
    // BEFORE the 5 s sweep, then sweep, then verify BOTH dead drop and M2 learn.
    assert!(coord.apply_manager_neighbors(
        true,
        3,
        &[(IFINDEX, IpAddr::V6(gw6), NeighborEntry { mac: GW_MAC })],
    ));
    let t_dead = monotonic_nanos().max(t_relearn + 1);
    let _ = parse_neighbor_msg_with_verify_at(
        libc::RTM_DELNEIGH,
        &build_ndmsg_v6(IFINDEX, gw6, Some(GW_MAC), libc::NUD_STALE),
        &monitored,
        &coord.neighbors.dynamic,
        &verify,
        t_dead,
    );
    // Go's debounced mirror runs BEFORE the 5 s sweep!
    assert!(coord.apply_manager_neighbors(true, 4, &[]));
    assert!(coord.forwarding.neighbors.get(&key).is_none());
    assert_eq!(resolve(&coord), Some(GW_MAC));

    let epoch_gen = AtomicU64::new(1);
    let dropped = std::sync::Mutex::new(Vec::new());
    let on_drop = |k: (i32, IpAddr), _now: u64| {
        dropped.lock().unwrap().push(k);
    };
    sweep_refused_probe_verifications(
        &coord.neighbors.dynamic,
        &epoch_gen,
        t_dead + ARP_SOLICITED_WINDOW_NS + 1_000_000,
        false,
        &solicit,
        &on_drop,
    );
    assert!(
        coord.neighbors.dynamic.get(&key).is_none(),
        "unresponsive GC-evicted neighbor must drop after 5 s verification window"
    );
    assert_eq!(
        resolve(&coord),
        None,
        "dead GC-evicted host must disappear from lookup_neighbor_entry immediately after 5 s sweep"
    );
    assert_eq!(dropped.lock().unwrap().as_slice(), &[key]);

    // HA failover / MAC move to GW_MAC_2: Go pushes M2 -> must converge immediately!
    assert!(coord.apply_manager_neighbors(
        true,
        5,
        &[(IFINDEX, IpAddr::V6(gw6), NeighborEntry { mac: GW_MAC_2 })],
    ));
    assert_eq!(
        resolve(&coord),
        Some(GW_MAC_2),
        "MAC change M1 -> M2 after GC eviction + 5 s drop must converge immediately to M2"
    );
    assert_eq!(
        coord.forwarding.neighbors.get(&key).map(|e| e.mac),
        Some(GW_MAC_2)
    );
    assert_eq!(
        coord.neighbors.dynamic.get(&key).map(|e| e.mac),
        Some(GW_MAC_2)
    );

    // (d) Link-down must NEVER retain a GC-evicted entry across NeighborReplace.
    let t_down = monotonic_nanos();
    let _ = parse_neighbor_msg_with_verify_at(
        libc::RTM_DELNEIGH,
        &build_ndmsg_v6(IFINDEX, gw6, Some(GW_MAC_2), libc::NUD_STALE),
        &monitored,
        &coord.neighbors.dynamic,
        &verify,
        t_down,
    );
    coord.forwarding.egress_link_down.insert(IFINDEX);
    assert!(coord.apply_manager_neighbors(true, 6, &[]));
    assert!(coord.forwarding.neighbors.get(&key).is_none());
    assert!(coord.neighbors.dynamic.get(&key).is_none());
    assert_eq!(resolve(&coord), None);
    coord.forwarding.egress_link_down.remove(&IFINDEX);

    // Explicit deletion / probe failure (NUD_FAILED, NUD_NONE, and lladdr-less
    // non-diverged RTM_DELNEIGH) must all remove immediately.
    for (seq, state, lladdr, label) in [
        (7u64, libc::NUD_FAILED, Some(GW_MAC), "NUD_FAILED"),
        (8u64, libc::NUD_NONE, Some(GW_MAC), "NUD_NONE"),
        (9u64, libc::NUD_STALE, None, "lladdr-less non-diverged"),
    ] {
        assert!(coord.apply_manager_neighbors(
            true,
            seq,
            &[(IFINDEX, IpAddr::V6(gw6), NeighborEntry { mac: GW_MAC })],
        ));
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                libc::RTM_DELNEIGH,
                &build_ndmsg_v6(IFINDEX, gw6, lladdr, state),
                &monitored,
                &coord.neighbors.dynamic,
                &verify,
                t_down + seq * 1_000_000_000,
            ),
            NeighborMsgEffect::Removed,
            "{label} RTM_DELNEIGH must remove immediately"
        );
        assert!(
            coord.neighbors.dynamic.get(&key).is_none(),
            "{label} must clear dynamic_neighbors immediately"
        );
    }

    // (e) 30 s grace expiry: host answers once at +50 ms (disarming active
    // verification), kernel never re-learns, Go omits it -> protected at +20 s,
    // expired cleanly at +30 s + 1 s by `age_expired_gc_evicted_neighbors`.
    assert!(coord.apply_manager_neighbors(
        true,
        10,
        &[(IFINDEX, IpAddr::V6(gw6), NeighborEntry { mac: GW_MAC })],
    ));
    let t_grace = monotonic_nanos().max(t_down + 10_000_000_000);
    let _ = parse_neighbor_msg_with_verify_at(
        libc::RTM_DELNEIGH,
        &build_ndmsg_v6(IFINDEX, gw6, Some(GW_MAC), libc::NUD_STALE),
        &monitored,
        &coord.neighbors.dynamic,
        &verify,
        t_grace,
    );
    assert!(coord.neighbors.dynamic.observe_held_mac_reply(
        &key,
        GW_MAC,
        t_grace + 50_000_000,
    ));
    assert!(
        !coord
            .neighbors
            .dynamic
            .has_active_verification_for_held(&key, GW_MAC),
        "wire reply must disarm active verification"
    );
    assert!(coord.apply_manager_neighbors(true, 11, &[]));
    assert_eq!(resolve(&coord), Some(GW_MAC));
    assert_eq!(
        coord
            .neighbors
            .dynamic
            .age_expired_gc_evicted_neighbors(t_grace + 20_000_000_000),
        0,
        "must remain protected inside 30 s grace window"
    );
    assert_eq!(resolve(&coord), Some(GW_MAC));
    assert_eq!(
        coord
            .neighbors
            .dynamic
            .age_expired_gc_evicted_neighbors(t_grace + KERNEL_GC_EVICTION_GRACE_NS + 1_000_000_000),
        1,
        "must expire cleanly once 30 s grace window elapses without kernel confirmation"
    );
    assert_eq!(
        resolve(&coord),
        None,
        "expired GC-evicted host must disappear from lookup_neighbor_entry"
    );
}

/// #19232 FAIL-ON-REVERT: drives the production `dispatch_resolver_action_budgeted`
/// helper used by `neighbor_resolver_loop`, verifying:
/// - non-priority probes are bounded by the aggregate probe budget and refusals
///   increment `ResolverCounters::probe_budget_drops`;
/// - priority gateway probes bypass normal scan exhaustion; and
/// - `ResolveAction::Cache` calls `budget.mark_resolved` to free the slot.
#[test]
fn resolver_probe_budget_bounds_non_priority_and_preserves_gateway_19232() {
    let neighbors = ShardedNeighborMap::new();
    let epoch_gen = AtomicU64::new(1);
    let counters = ResolverCounters::default();
    let mut budget = NeighborProbeBudget::new();
    let t0 = 50_000_000_000u64;
    let probes_fired = std::cell::Cell::new(0usize);
    let probe = |_name: &str, _ifindex: i32, _target: IpAddr| -> bool {
        probes_fired.set(probes_fired.get() + 1);
        true
    };

    for i in 1..=100u16 {
        let item = ResolveItem {
            ifindex: 12,
            hop: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)),
            iface_name: "ge-0-0-1".to_string(),
            epoch: 1,
            priority: false,
        };
        dispatch_resolver_action_budgeted(
            &neighbors,
            &epoch_gen,
            &counters,
            &mut budget,
            &item,
            ResolveAction::ProbeOnStale,
            1,
            t0,
            &probe,
        );
    }
    assert_eq!(probes_fired.get(), NEIGH_PROBE_BUDGET_BURST as usize);
    assert_eq!(
        counters.probe_budget_drops.load(Ordering::Relaxed),
        100 - NEIGH_PROBE_BUDGET_BURST as u64
    );

    // Priority gateway on the same (ifindex=12, IPv6) still probes immediately.
    let gw_item = ResolveItem {
        ifindex: 12,
        hop: IpAddr::V6("2001:db8::ffff".parse().unwrap()),
        iface_name: "ge-0-0-1".to_string(),
        epoch: 1,
        priority: true,
    };
    dispatch_resolver_action_budgeted(
        &neighbors,
        &epoch_gen,
        &counters,
        &mut budget,
        &gw_item,
        ResolveAction::ProbeOnStale,
        1,
        t0,
        &probe,
    );
    assert_eq!(probes_fired.get(), NEIGH_PROBE_BUDGET_BURST as usize + 1);

    // Resolving an admitted non-priority host via ResolveAction::Cache must
    // release its outstanding slot in `budget`.
    let resolved_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
    assert!(budget.has_outstanding((12, resolved_ip), t0));
    let cache_item = ResolveItem {
        ifindex: 12,
        hop: resolved_ip,
        iface_name: "ge-0-0-1".to_string(),
        epoch: 1,
        priority: false,
    };
    dispatch_resolver_action_budgeted(
        &neighbors,
        &epoch_gen,
        &counters,
        &mut budget,
        &cache_item,
        ResolveAction::Cache([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
        1,
        t0 + 1_000_000,
        &probe,
    );
    assert!(
        !budget.has_outstanding((12, resolved_ip), t0 + 1_000_000),
        "ResolveAction::Cache must release the outstanding probe slot"
    );
}

/// #19232 FAIL-ON-REVERT: `populate_priority_neighbor_keys` must protect:
/// - unresolved `snapshot.fabrics` peers on both `parent_ifindex` and
///   `overlay_ifindex` (even when `peer_mac` is empty at boot/failover), and
/// - on-link GRE and WireGuard tunnel outer transport next-hops.
#[test]
fn populate_priority_keys_includes_unresolved_fabrics_and_tunnel_outer_hops_19232() {
    let mut snapshot = nat_snapshot();
    // Unresolved fabric peer (peer_mac empty -> omitted from `state.fabrics`
    // until ARP resolves, but MUST already be in `priority_neighbor_keys`!).
    snapshot.fabrics.push(FabricSnapshot {
        name: "fab0".to_string(),
        parent_interface: "ge-0-0-0".to_string(),
        parent_linux_name: "ge-0-0-0".to_string(),
        parent_ifindex: 5,
        overlay_linux_name: "fab0".to_string(),
        overlay_ifindex: 50,
        rx_queues: 1,
        peer_address: "10.99.1.2".to_string(),
        local_mac: "02:00:00:00:00:01".to_string(),
        peer_mac: String::new(),
        ..Default::default()
    });
    // On-link GRE tunnel whose outer remote sits on connected WAN ifindex 12.
    snapshot.tunnel_endpoints.push(TunnelEndpointSnapshot {
        id: 1,
        interface: "gr-0/0/0.0".to_string(),
        linux_name: "gr-0-0-0".to_string(),
        ifindex: 60,
        zone: "wan".to_string(),
        mode: "gre".to_string(),
        outer_family: "inet".to_string(),
        source: "172.16.80.8".to_string(),
        destination: "172.16.80.99".to_string(),
        transport_table: "inet.0".to_string(),
        ..Default::default()
    });
    // On-link WireGuard tunnel peer whose outer endpoint sits on connected WAN ifindex 12.
    snapshot.tunnel_endpoints.push(TunnelEndpointSnapshot {
        id: 2,
        interface: "wg0.0".to_string(),
        linux_name: "wg0".to_string(),
        ifindex: 61,
        zone: "wan".to_string(),
        mode: "wireguard".to_string(),
        outer_family: "inet6".to_string(),
        transport_table: "inet6.0".to_string(),
        wg_listen_port: 51820,
        wg_local_privkey_hex: "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
            .to_string(),
        wg_peers: vec![TunnelWgPeerSnapshot {
            wg_peer_pubkey_hex:
                "a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0".to_string(),
            wg_endpoint: "[2001:559:8585:80::77]:51820".to_string(),
            wg_allowed_ips: vec!["10.200.0.0/24".to_string()],
            ..Default::default()
        }],
        ..Default::default()
    });

    let forwarding = build_forwarding_state(&snapshot);
    let fab_peer = IpAddr::V4(Ipv4Addr::new(10, 99, 1, 2));
    assert!(
        forwarding.is_priority_neighbor_key(&(5, fab_peer)),
        "unresolved fabric peer on parent_ifindex must be priority"
    );
    assert!(
        forwarding.is_priority_neighbor_key(&(50, fab_peer)),
        "unresolved fabric peer on overlay_ifindex must be priority"
    );
    let gre_outer = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 99));
    assert!(
        forwarding.is_priority_neighbor_key(&(12, gre_outer)),
        "on-link GRE tunnel outer transport hop must be priority"
    );
    let wg_outer = IpAddr::V6("2001:559:8585:80::77".parse().unwrap());
    assert!(
        forwarding.is_priority_neighbor_key(&(12, wg_outer)),
        "on-link WireGuard peer outer transport hop must be priority"
    );
}
