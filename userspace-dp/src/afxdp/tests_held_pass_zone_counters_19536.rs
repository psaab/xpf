//! #19536: held-pass per-zone traffic/flood counter view isolation and
//! cold-path histogram slot-reuse protection.
//!
//! A `#18560` held pass executes under a retained older `ForwardingState`
//! (`pass_forwarding`), while ordinary passes and the worker loop's
//! end-of-tick counter fold run under the current `ForwardingState`.
//! Because `ZoneSlotMap::build` numbers dense slots 1..N in sorted zone-id
//! order, any config commit that inserts or removes a lower-id zone shifts
//! slot indices across views. Without flushing pending thread-local deltas
//! at view transitions against the view that recorded them:
//! - held-pass zone traffic / flood deltas folded through the current view's
//!   `ZoneSlotCaches` are mis-attributed to the wrong zone or silently
//!   dropped when the old slot is now unassigned;
//! - preceding ordinary-pass deltas left in `ZONE_PENDING` / `FLOOD_PENDING`
//!   before entering a held pass would be mis-attributed through the old
//!   view's caches.
//!
//! Similarly, `binding.cold_path` slots are aligned with the current view's
//! `ColdPathSlotMap`; a held pass must never record samples under an older
//! `ColdPathSlotMap` after a `P -> Q` slot reassignment, or it would pollute
//! `Q`'s histogram and permanently latch `builder_collision[slot]`.
#![allow(unused_imports)]

use super::flood_counters::{
    flood_alarm_zones_for_test, flood_counter_snapshot, flush_recorded_flood_counters,
};
use super::forwarding_build::build_forwarding_state_with_policy_counters_and_previous;
use super::test_fixtures::*;
use super::tests_support::*;
use super::zone_counters::{flush_recorded_zone_counters, zone_counter_snapshot};
use super::*;
use crate::nat::NatCounterStore;
use crate::policy::PolicyCounterStore;

const ZONE_DMZ_19536: u32 = 10;
const ZONE_LAN_19536: u32 = 20;
const ZONE_WAN_19536: u32 = 30;

const STAMPED_19536: ValidationState = ValidationState {
    snapshot_installed: true,
    config_generation: 7,
    fib_generation: 9,
    neighbor_generation: 0,
};
const NEWER_19536: ValidationState = ValidationState {
    snapshot_installed: true,
    config_generation: 8,
    fib_generation: 9,
    neighbor_generation: 0,
};
const NOW_NS_19536: u64 = 123_000_000_000;

fn snapshot_with_zones_19536(include_dmz: bool) -> ConfigSnapshot {
    let mut snap = nat_snapshot_with_fabric();
    for zone in &mut snap.zones {
        match zone.name.as_str() {
            "lan" => zone.id = ZONE_LAN_19536,
            "wan" => zone.id = ZONE_WAN_19536,
            _ => {}
        }
    }
    if include_dmz {
        snap.zones.push(ZoneSnapshot {
            name: "dmz".to_string(),
            id: ZONE_DMZ_19536,
            host_inbound_configured: true,
            host_inbound_system_services: vec!["any-service".to_string()],
            ..Default::default()
        });
    }
    snap
}

struct CounterFixture19536 {
    binding: BindingWorker,
    sessions: SessionTable,
    deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    frame: Vec<u8>,
    meta: UserspaceDpMeta,
}

fn udp_counter_fixture_19536() -> CounterFixture19536 {
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let source = Ipv4Addr::new(10, 0, 61, 102);
    let destination = Ipv4Addr::new(172, 16, 80, 1);
    let mut frame = build_udp_frame_v4_full(TEST_LAN_MAC, source, destination, 64);
    frame[34..36].copy_from_slice(&40001u16.to_be_bytes());
    frame[36..38].copy_from_slice(&5000u16.to_be_bytes());
    let mut meta = txn_meta_v4(24, 0, frame.len() as u16);
    meta.ingress_zone = ZONE_LAN_19536;
    meta.protocol = PROTO_UDP;
    meta.payload_offset = 42;
    meta.flow_src_addr[..4].copy_from_slice(&source.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&destination.octets());
    meta.flow_src_port = 40001;
    meta.flow_dst_port = 5000;
    CounterFixture19536 {
        binding,
        sessions: SessionTable::new(),
        deliveries: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
        frame,
        meta,
    }
}

fn run_descriptor_pass_19536(
    fx: &mut CounterFixture19536,
    forwarding: &ForwardingState,
    screen: &mut ScreenState,
    validation: ValidationState,
    pass: PassView<'_>,
    push: bool,
    cold_path_sample_mask: u64,
) -> BatchCounters {
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128;
    if push {
        let meta_bytes = unsafe {
            std::slice::from_raw_parts((&fx.meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
        };
        unsafe {
            fx.binding
                .umem
                .area()
                .slice_mut_unchecked(frame_offset - meta_len, meta_len)
                .expect("meta slice")
                .copy_from_slice(meta_bytes);
            fx.binding
                .umem
                .area()
                .slice_mut_unchecked(frame_offset, fx.frame.len())
                .expect("frame slice")
                .copy_from_slice(&fx.frame);
        }
        fx.binding.xsk.rx.push_for_test(XdpDesc {
            addr: frame_offset as u64,
            len: fx.frame.len() as u32,
            options: 0,
        });
    }
    let ident = fx.binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(&fx.binding));
    let mirror_targets = MirrorTargetMap::default();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let pptp = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let ha_state = txn_ha_state();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let worker_ctx = WorkerContext {
        pptp_control: &pptp,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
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
        event_stream: None,
        local_tunnel_deliveries: &fx.deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask,
    };
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area = UmemAreaHandle::from_umem(&fx.binding.umem);
    super::poll_descriptor::poll_binding_process_descriptor_in_view(
        &mut fx.binding,
        0,
        &mut [],
        &mut [],
        &area,
        u32::from(push),
        None,
        &mut fx.sessions,
        screen,
        validation,
        NOW_NS_19536,
        NOW_NS_19536 / 1_000_000_000,
        0,
        0,
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
        pass,
        None,
        None,
    );
    batch
}

fn retain_old_view_19536(old_fwd: &Arc<ForwardingState>) -> PrevViews {
    let mut views = PrevViews::default();
    views.retain(STAMPED_19536, old_fwd, NEWER_19536, NOW_NS_19536);
    views
}

fn udp_flood_screen_19536(threshold: u32, alarm_without_drop: bool) -> ScreenState {
    let mut profiles = FxHashMap::default();
    profiles.insert(
        "lan".to_string(),
        ScreenProfile {
            udp_flood_threshold: threshold,
            alarm_without_drop,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);
    screen
}

/// #19536 (zone traffic renumbering): a commit inserts lower-id zone `dmz`
/// (id=10), shifting `lan` (20) from slot 1 -> 2 and `wan` (30) from
/// slot 2 -> 3. A `#18560` held pass under the retained old view records
/// traffic for `lan -> wan` using the old slot map. It must fold those
/// deltas through `pass_forwarding`'s own caches before returning, so the
/// worker loop's end-of-tick flush through the current view's caches never
/// mis-attributes `lan`'s ingress to `dmz` or `wan`'s egress to `lan`.
#[test]
fn held_pass_zone_traffic_counters_survive_zone_slot_renumbering_19536() {
    let policy_counters = PolicyCounterStore::default();
    let nat_counters = NatCounterStore::default();
    let old_snap = snapshot_with_zones_19536(false);
    let old_fwd = Arc::new(
        build_forwarding_state_with_policy_counters_and_previous(
            &old_snap,
            &policy_counters,
            &nat_counters,
            None,
        )
        .expect("old snapshot"),
    );
    let new_snap = snapshot_with_zones_19536(true);
    let new_fwd = Arc::new(
        build_forwarding_state_with_policy_counters_and_previous(
            &new_snap,
            &policy_counters,
            &nat_counters,
            Some(&old_fwd),
        )
        .expect("new snapshot"),
    );
    assert_eq!(old_fwd.zone_counter_slot_map.slot_of(ZONE_LAN_19536), 1);
    assert_eq!(old_fwd.zone_counter_slot_map.slot_of(ZONE_WAN_19536), 2);
    assert_eq!(new_fwd.zone_counter_slot_map.slot_of(ZONE_DMZ_19536), 1);
    assert_eq!(new_fwd.zone_counter_slot_map.slot_of(ZONE_LAN_19536), 2);
    assert_eq!(new_fwd.zone_counter_slot_map.slot_of(ZONE_WAN_19536), 3);

    let mut fx = udp_counter_fixture_19536();
    let mut screen = ScreenState::new();
    let pkt_bytes = fx.frame.len() as u64;

    // Seed session + flow cache under the old view, flush and clear so we
    // observe ONLY the held pass's accounting.
    let seed = run_descriptor_pass_19536(
        &mut fx,
        &old_fwd,
        &mut screen,
        STAMPED_19536,
        PassView::current(),
        true,
        0xff,
    );
    assert!(
        seed.session_creates >= 1,
        "premise: session created under old view"
    );
    run_descriptor_pass_19536(
        &mut fx,
        &old_fwd,
        &mut screen,
        STAMPED_19536,
        PassView::current(),
        true,
        0xff,
    );
    assert!(
        txn_flow_cache_entries(&fx.binding) > 0,
        "premise: flow cache seeded under old view"
    );
    flush_recorded_zone_counters(
        &old_fwd.zone_counter_store,
        &old_fwd.zone_counter_slot_map,
        &old_fwd.zone_counter_caches,
    );
    new_fwd.zone_counter_store.clear();

    // Park one old-stamped packet under the new view, then run the held pass
    // under the retained old view.
    let views = retain_old_view_19536(&old_fwd);
    run_descriptor_pass_19536(
        &mut fx,
        &new_fwd,
        &mut screen,
        NEWER_19536,
        PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        },
        true,
        0xff,
    );
    assert_eq!(
        fx.binding.view_held.len(),
        1,
        "premise: old-stamped packet parked"
    );

    let (held_view, pass_forwarding, pass_validation) = super::worker::held_pass_view(
        &fx.binding.view_held,
        &views,
        NOW_NS_19536,
        &new_fwd,
        NEWER_19536,
    );
    assert_eq!(held_view, Some(0), "premise: matched retained view");
    run_descriptor_pass_19536(
        &mut fx,
        pass_forwarding,
        &mut screen,
        pass_validation,
        PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: held_view,
        },
        false,
        0xff,
    );
    assert_eq!(
        fx.binding.live.generation_held_hits.load(Ordering::Relaxed),
        1,
        "premise: held pass served packet from flow cache"
    );

    // Simulate the worker loop's end-of-tick flush against CURRENT `new_fwd`.
    flush_recorded_zone_counters(
        &new_fwd.zone_counter_store,
        &new_fwd.zone_counter_slot_map,
        &new_fwd.zone_counter_caches,
    );

    let rows = zone_counter_snapshot(&new_fwd.zone_counter_store);
    assert!(
        rows.iter().all(|r| r.zone_id != ZONE_DMZ_19536),
        "held-pass lan traffic must not be mis-attributed to dmz (slot 1 in new view): {rows:?}"
    );
    let lan = rows
        .iter()
        .find(|r| r.zone_id == ZONE_LAN_19536)
        .expect("lan must receive held-pass ingress counts");
    assert_eq!(
        (
            lan.ingress_packets,
            lan.ingress_bytes,
            lan.egress_packets,
            lan.egress_bytes
        ),
        (1, pkt_bytes, 0, 0),
        "lan counters must reflect 1 ingress packet and 0 egress: {rows:?}"
    );
    let wan = rows
        .iter()
        .find(|r| r.zone_id == ZONE_WAN_19536)
        .expect("wan must receive held-pass egress counts");
    assert_eq!(
        (
            wan.ingress_packets,
            wan.ingress_bytes,
            wan.egress_packets,
            wan.egress_bytes
        ),
        (0, 0, 1, pkt_bytes),
        "wan counters must reflect 0 ingress and 1 egress packet: {rows:?}"
    );
}

/// #19536 (zone removal / slot shrinkage): removing `dmz` (id=10) shrinks
/// the slot table from 3 slots to 2 (`lan` 2 -> 1, `wan` 3 -> 2, slot 3 ->
/// unassigned). Held-pass `wan` egress recorded into old slot 3 must not be
/// silently dropped when the end-of-tick flush runs against `new_fwd`.
#[test]
fn held_pass_zone_traffic_counters_not_dropped_when_old_slot_unassigned_19536() {
    let policy_counters = PolicyCounterStore::default();
    let nat_counters = NatCounterStore::default();
    let old_snap = snapshot_with_zones_19536(true);
    let old_fwd = Arc::new(
        build_forwarding_state_with_policy_counters_and_previous(
            &old_snap,
            &policy_counters,
            &nat_counters,
            None,
        )
        .expect("old snapshot"),
    );
    let new_snap = snapshot_with_zones_19536(false);
    let new_fwd = Arc::new(
        build_forwarding_state_with_policy_counters_and_previous(
            &new_snap,
            &policy_counters,
            &nat_counters,
            Some(&old_fwd),
        )
        .expect("new snapshot"),
    );
    assert_eq!(old_fwd.zone_counter_slot_map.slot_of(ZONE_LAN_19536), 2);
    assert_eq!(old_fwd.zone_counter_slot_map.slot_of(ZONE_WAN_19536), 3);
    assert_eq!(new_fwd.zone_counter_slot_map.slot_of(ZONE_LAN_19536), 1);
    assert_eq!(new_fwd.zone_counter_slot_map.slot_of(ZONE_WAN_19536), 2);
    assert!(new_fwd.zone_counter_caches.totals1(3).is_none());

    let mut fx = udp_counter_fixture_19536();
    let mut screen = ScreenState::new();
    let pkt_bytes = fx.frame.len() as u64;

    run_descriptor_pass_19536(
        &mut fx,
        &old_fwd,
        &mut screen,
        STAMPED_19536,
        PassView::current(),
        true,
        0xff,
    );
    run_descriptor_pass_19536(
        &mut fx,
        &old_fwd,
        &mut screen,
        STAMPED_19536,
        PassView::current(),
        true,
        0xff,
    );
    flush_recorded_zone_counters(
        &old_fwd.zone_counter_store,
        &old_fwd.zone_counter_slot_map,
        &old_fwd.zone_counter_caches,
    );
    new_fwd.zone_counter_store.clear();

    let views = retain_old_view_19536(&old_fwd);
    run_descriptor_pass_19536(
        &mut fx,
        &new_fwd,
        &mut screen,
        NEWER_19536,
        PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        },
        true,
        0xff,
    );
    assert_eq!(
        fx.binding.view_held.len(),
        1,
        "premise: old-stamped packet parked"
    );
    let (held_view, pass_forwarding, pass_validation) = super::worker::held_pass_view(
        &fx.binding.view_held,
        &views,
        NOW_NS_19536,
        &new_fwd,
        NEWER_19536,
    );
    assert_eq!(held_view, Some(0), "premise: matched retained view");
    run_descriptor_pass_19536(
        &mut fx,
        pass_forwarding,
        &mut screen,
        pass_validation,
        PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: held_view,
        },
        false,
        0xff,
    );
    assert_eq!(
        fx.binding.live.generation_held_hits.load(Ordering::Relaxed),
        1,
        "premise: held pass served packet from flow cache"
    );

    flush_recorded_zone_counters(
        &new_fwd.zone_counter_store,
        &new_fwd.zone_counter_slot_map,
        &new_fwd.zone_counter_caches,
    );

    let rows = zone_counter_snapshot(&new_fwd.zone_counter_store);
    assert!(
        rows.iter().all(|r| r.zone_id != ZONE_DMZ_19536),
        "removed dmz must not receive held-pass traffic counts: {rows:?}"
    );
    let lan = rows
        .iter()
        .find(|r| r.zone_id == ZONE_LAN_19536)
        .expect("lan must receive held-pass ingress counts");
    assert_eq!(
        (
            lan.ingress_packets,
            lan.ingress_bytes,
            lan.egress_packets,
            lan.egress_bytes
        ),
        (1, pkt_bytes, 0, 0),
        "lan ingress must not be mis-attributed to wan: {rows:?}"
    );
    let wan = rows
        .iter()
        .find(|r| r.zone_id == ZONE_WAN_19536)
        .expect("wan must receive held-pass egress counts");
    assert_eq!(
        (
            wan.ingress_packets,
            wan.ingress_bytes,
            wan.egress_packets,
            wan.egress_bytes
        ),
        (0, 0, 1, pkt_bytes),
        "wan egress recorded in old slot 3 must not be dropped: {rows:?}"
    );
}

/// #19536 (flood drop + alarm renumbering): held-pass UDP flood drops AND
/// `alarm-without-drop` flood alarms on `lan` (old slot 1 -> new slot 2)
/// must fold through `pass_forwarding`'s own flood caches before returning
/// so end-of-tick flush against `new_fwd` never attributes them to `dmz`
/// (new slot 1).
#[test]
fn held_pass_flood_drop_and_alarm_counters_survive_zone_slot_renumbering_19536() {
    for alarm_without_drop in [false, true] {
        let policy_counters = PolicyCounterStore::default();
        let nat_counters = NatCounterStore::default();
        let old_snap = snapshot_with_zones_19536(false);
        let old_fwd = Arc::new(
            build_forwarding_state_with_policy_counters_and_previous(
                &old_snap,
                &policy_counters,
                &nat_counters,
                None,
            )
            .expect("old snapshot"),
        );
        let new_snap = snapshot_with_zones_19536(true);
        let new_fwd = Arc::new(
            build_forwarding_state_with_policy_counters_and_previous(
                &new_snap,
                &policy_counters,
                &nat_counters,
                Some(&old_fwd),
            )
            .expect("new snapshot"),
        );
        assert_eq!(old_fwd.flood_counter_slot_map.slot_of(ZONE_LAN_19536), 1);
        assert_eq!(new_fwd.flood_counter_slot_map.slot_of(ZONE_DMZ_19536), 1);
        assert_eq!(new_fwd.flood_counter_slot_map.slot_of(ZONE_LAN_19536), 2);

        let mut fx = udp_counter_fixture_19536();
        let mut screen = udp_flood_screen_19536(1, alarm_without_drop);

        // Prime the 1-pps threshold with one old-view packet, flush and clear
        // so the held pass's single packet immediately trips `udp-flood`.
        run_descriptor_pass_19536(
            &mut fx,
            &old_fwd,
            &mut screen,
            STAMPED_19536,
            PassView::current(),
            true,
            0xff,
        );
        flush_recorded_flood_counters(
            &old_fwd.flood_counter_store,
            &old_fwd.flood_counter_slot_map,
            &old_fwd.flood_counter_caches,
        );
        flush_recorded_zone_counters(
            &old_fwd.zone_counter_store,
            &old_fwd.zone_counter_slot_map,
            &old_fwd.zone_counter_caches,
        );
        new_fwd.flood_counter_store.clear();
        new_fwd.zone_counter_store.clear();

        let views = retain_old_view_19536(&old_fwd);
        run_descriptor_pass_19536(
            &mut fx,
            &new_fwd,
            &mut screen,
            NEWER_19536,
            PassView {
                prev_views: Some(&views),
                held_pass: false,
                view: None,
            },
            true,
            0xff,
        );
        assert_eq!(fx.binding.view_held.len(), 1);

        let (held_view, pass_forwarding, pass_validation) = super::worker::held_pass_view(
            &fx.binding.view_held,
            &views,
            NOW_NS_19536,
            &new_fwd,
            NEWER_19536,
        );
        run_descriptor_pass_19536(
            &mut fx,
            pass_forwarding,
            &mut screen,
            pass_validation,
            PassView {
                prev_views: Some(&views),
                held_pass: true,
                view: held_view,
            },
            false,
            0xff,
        );

        // End-of-tick flush against CURRENT `new_fwd`.
        flush_recorded_flood_counters(
            &new_fwd.flood_counter_store,
            &new_fwd.flood_counter_slot_map,
            &new_fwd.flood_counter_caches,
        );
        flush_recorded_zone_counters(
            &new_fwd.zone_counter_store,
            &new_fwd.zone_counter_slot_map,
            &new_fwd.zone_counter_caches,
        );

        if alarm_without_drop {
            let alarms = flood_alarm_zones_for_test(&new_fwd.flood_counter_store);
            assert_eq!(
                alarms,
                vec![(ZONE_LAN_19536, (0, 0, 1))],
                "alarm-without-drop flood alarm must be attributed to lan, not dmz: {alarms:?}"
            );
            assert!(
                flood_counter_snapshot(&new_fwd.flood_counter_store).is_empty(),
                "alarm-without-drop must not record a flood drop"
            );
        } else {
            let drops = flood_counter_snapshot(&new_fwd.flood_counter_store);
            assert_eq!(
                drops.len(),
                1,
                "only lan should carry a flood drop row, not dmz: {drops:?}"
            );
            assert_eq!(drops[0].zone_id, ZONE_LAN_19536);
            assert_eq!(drops[0].udp_flood_events, 1);
            assert!(
                flood_alarm_zones_for_test(&new_fwd.flood_counter_store).is_empty(),
                "drop mode must not record a flood alarm"
            );
        }
    }
}

/// #19536 (pre-held-pass ordinary-pass isolation): in one worker sweep, an
/// earlier ordinary pass (on an earlier binding or an earlier batch of
/// `poll_binding`) can leave un-flushed current-view deltas in `ZONE_PENDING`
/// and `FLOOD_PENDING` before a held pass begins under a rotated retained view.
/// `flush_current_view_counters_before_held_pass` must flush those current-view
/// deltas through `new_fwd`'s caches on entry so the held pass's own exit flush
/// cannot fold them through `old_fwd`'s older slot caches. When
/// `pass_forwarding` is pointer-equal to `current_forwarding` (validation-only
/// FIB bump), no pre-flush runs.
#[test]
fn pre_held_pass_ordinary_zone_and_flood_deltas_fold_through_current_view_19536() {
    use super::flood_counters::{record_zone_flood_alarm, record_zone_flood_drop};
    use super::worker::flush_current_view_counters_before_held_pass;
    use super::zone_counters::record_zone_traffic;

    let policy_counters = PolicyCounterStore::default();
    let nat_counters = NatCounterStore::default();
    let old_snap = snapshot_with_zones_19536(false);
    let old_fwd = Arc::new(
        build_forwarding_state_with_policy_counters_and_previous(
            &old_snap,
            &policy_counters,
            &nat_counters,
            None,
        )
        .expect("old snapshot"),
    );
    let new_snap = snapshot_with_zones_19536(true);
    let new_fwd = Arc::new(
        build_forwarding_state_with_policy_counters_and_previous(
            &new_snap,
            &policy_counters,
            &nat_counters,
            Some(&old_fwd),
        )
        .expect("new snapshot"),
    );
    assert_eq!(old_fwd.zone_counter_slot_map.slot_of(ZONE_LAN_19536), 1);
    assert_eq!(new_fwd.zone_counter_slot_map.slot_of(ZONE_DMZ_19536), 1);
    assert_eq!(new_fwd.zone_counter_slot_map.slot_of(ZONE_LAN_19536), 2);

    // Same-view pointer equality (validation-only FIB bump): pre-flush is a
    // no-op and leaves pending deltas coalesced for the end-of-tick flush.
    record_zone_traffic(&new_fwd.zone_counter_slot_map, ZONE_DMZ_19536, 0, 128);
    record_zone_flood_drop(&new_fwd.flood_counter_slot_map, ZONE_DMZ_19536, "syn-flood");
    record_zone_flood_alarm(
        &new_fwd.flood_counter_slot_map,
        ZONE_DMZ_19536,
        "icmp-flood",
    );
    flush_current_view_counters_before_held_pass(&new_fwd, &new_fwd);
    assert!(
        zone_counter_snapshot(&new_fwd.zone_counter_store).is_empty(),
        "same-view held pass must not prematurely flush current-view traffic deltas"
    );
    assert!(
        flood_counter_snapshot(&new_fwd.flood_counter_store).is_empty(),
        "same-view held pass must not prematurely flush current-view flood deltas"
    );

    // Rotated retained view: pre-flush MUST fold dmz (new slot 1) through
    // `new_fwd` BEFORE the held pass records and folds lan (old slot 1)
    // through `old_fwd`.
    flush_current_view_counters_before_held_pass(&new_fwd, &old_fwd);
    let pre_traffic = zone_counter_snapshot(&new_fwd.zone_counter_store);
    let pre_dmz = pre_traffic
        .iter()
        .find(|r| r.zone_id == ZONE_DMZ_19536)
        .expect("rotated pre-flush must fold pending dmz traffic into new_fwd");
    assert_eq!(
        (
            pre_dmz.ingress_packets,
            pre_dmz.ingress_bytes,
            pre_dmz.egress_packets,
            pre_dmz.egress_bytes,
        ),
        (1, 128, 0, 0),
        "rotated pre-flush must credit exact dmz traffic deltas: {pre_traffic:?}"
    );
    let pre_drops = flood_counter_snapshot(&new_fwd.flood_counter_store);
    assert_eq!(pre_drops.len(), 1);
    assert_eq!(pre_drops[0].zone_id, ZONE_DMZ_19536);
    assert_eq!(pre_drops[0].syn_flood_events, 1);
    assert_eq!(
        flood_alarm_zones_for_test(&new_fwd.flood_counter_store),
        vec![(ZONE_DMZ_19536, (0, 1, 0))]
    );

    // Now run a real held pass under `old_fwd` (with lan in old slot 1).
    let mut fx = udp_counter_fixture_19536();
    let mut screen = ScreenState::new();
    let pkt_bytes = fx.frame.len() as u64;
    run_descriptor_pass_19536(
        &mut fx,
        &old_fwd,
        &mut screen,
        STAMPED_19536,
        PassView::current(),
        true,
        0xff,
    );
    run_descriptor_pass_19536(
        &mut fx,
        &old_fwd,
        &mut screen,
        STAMPED_19536,
        PassView::current(),
        true,
        0xff,
    );
    flush_recorded_zone_counters(
        &old_fwd.zone_counter_store,
        &old_fwd.zone_counter_slot_map,
        &old_fwd.zone_counter_caches,
    );
    new_fwd.zone_counter_store.clear();
    new_fwd.flood_counter_store.clear();

    // Park an old-view packet, then record ordinary-pass deltas for `dmz`
    // (new slot 1) WITHOUT flushing, then enter the rotated held pass.
    let views = retain_old_view_19536(&old_fwd);
    run_descriptor_pass_19536(
        &mut fx,
        &new_fwd,
        &mut screen,
        NEWER_19536,
        PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        },
        true,
        0xff,
    );
    record_zone_traffic(&new_fwd.zone_counter_slot_map, ZONE_DMZ_19536, 0, 777);
    record_zone_flood_drop(&new_fwd.flood_counter_slot_map, ZONE_DMZ_19536, "syn-flood");
    record_zone_flood_alarm(
        &new_fwd.flood_counter_slot_map,
        ZONE_DMZ_19536,
        "icmp-flood",
    );

    let (held_view, pass_forwarding, pass_validation) = super::worker::held_pass_view(
        &fx.binding.view_held,
        &views,
        NOW_NS_19536,
        &new_fwd,
        NEWER_19536,
    );
    flush_current_view_counters_before_held_pass(&new_fwd, pass_forwarding);
    run_descriptor_pass_19536(
        &mut fx,
        pass_forwarding,
        &mut screen,
        pass_validation,
        PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: held_view,
        },
        false,
        0xff,
    );
    flush_recorded_zone_counters(
        &new_fwd.zone_counter_store,
        &new_fwd.zone_counter_slot_map,
        &new_fwd.zone_counter_caches,
    );
    flush_recorded_flood_counters(
        &new_fwd.flood_counter_store,
        &new_fwd.flood_counter_slot_map,
        &new_fwd.flood_counter_caches,
    );

    let traffic = zone_counter_snapshot(&new_fwd.zone_counter_store);
    let dmz = traffic
        .iter()
        .find(|r| r.zone_id == ZONE_DMZ_19536)
        .expect("dmz must keep its ordinary-pass ingress count");
    assert_eq!(
        (
            dmz.ingress_packets,
            dmz.ingress_bytes,
            dmz.egress_packets,
            dmz.egress_bytes
        ),
        (1, 777, 0, 0),
        "ordinary-pass dmz count must not be folded through old_fwd's slot 1 (lan): {traffic:?}"
    );
    let lan = traffic
        .iter()
        .find(|r| r.zone_id == ZONE_LAN_19536)
        .expect("lan must keep its held-pass ingress count");
    assert_eq!(
        (
            lan.ingress_packets,
            lan.ingress_bytes,
            lan.egress_packets,
            lan.egress_bytes
        ),
        (1, pkt_bytes, 0, 0),
        "lan must not absorb dmz's ordinary-pass count: {traffic:?}"
    );
    let wan = traffic
        .iter()
        .find(|r| r.zone_id == ZONE_WAN_19536)
        .expect("wan must keep its held-pass egress count");
    assert_eq!(
        (
            wan.ingress_packets,
            wan.ingress_bytes,
            wan.egress_packets,
            wan.egress_bytes
        ),
        (0, 0, 1, pkt_bytes),
        "wan must keep its held-pass egress count: {traffic:?}"
    );

    let drops = flood_counter_snapshot(&new_fwd.flood_counter_store);
    assert_eq!(drops.len(), 1);
    assert_eq!(drops[0].zone_id, ZONE_DMZ_19536);
    assert_eq!(drops[0].syn_flood_events, 1);
    assert_eq!(
        flood_alarm_zones_for_test(&new_fwd.flood_counter_store),
        vec![(ZONE_DMZ_19536, (0, 1, 0))]
    );
}

/// #19536 (cold-path slot reuse `P -> Q`, unit guard): with real > `u16::MAX`
/// `u32` `StableZoneID` pairs, removing pair `P` and adding pair `Q` causes
/// `ColdPathSlotMap::build` to reuse `P`'s slot `s` for `Q`, and rotation
/// calls `zero_slot(s)`. A held-pass sample call for `P` against `old_map`
/// must be skipped by `record_policy_sample_for_pass(..., held_pass=true, ...)`
/// so it cannot write `P`'s key into slot `s` or latch `builder_collision[s]`
/// when the first ordinary-pass sample for `Q` arrives.
#[test]
fn held_pass_cold_path_sample_skips_reassigned_slot_without_builder_collision_19536() {
    use super::cold_path_hist::{
        ColdPathSlotMap, WorkerColdPathCounters, lookup_slot, zone_pair_packed_key,
    };

    const PAIR_P: (u32, u32) = (100_020, 100_030);
    const PAIR_Q: (u32, u32) = (100_010, 100_030);

    let (old_map, _) = ColdPathSlotMap::build(None, &[PAIR_P]);
    let (new_map, slots_to_zero) = ColdPathSlotMap::build(Some(&old_map), &[PAIR_Q]);
    let old_slot = lookup_slot(&old_map, PAIR_P.0, PAIR_P.1).expect("P assigned in old_map");
    let new_slot = lookup_slot(&new_map, PAIR_Q.0, PAIR_Q.1).expect("Q assigned in new_map");
    assert_eq!(
        old_slot, new_slot,
        "premise: ColdPathSlotMap::build Pass 2 reuses P's slot for Q"
    );
    assert!(
        slots_to_zero.contains(&new_slot),
        "premise: reassigned slot is queued for zero-out"
    );

    let s = new_slot as usize;
    let mut cp = WorkerColdPathCounters::default();
    cp.record_policy_sample_for_pass(&old_map, false, PAIR_P.0, PAIR_P.1, 400);
    assert_eq!(cp.first_key[s], zone_pair_packed_key(PAIR_P.0, PAIR_P.1));

    // Config rotation zeroes reassigned slot `s` (`reconcile.rs:942-958`).
    cp.zero_slot(s);
    assert_eq!(cp.samples[s], 0);
    assert_eq!(cp.first_key[s], 0);
    assert!(!cp.builder_collision[s]);

    // Held-pass call under `old_map` for removed pair `P` MUST be skipped.
    cp.record_policy_sample_for_pass(&old_map, true, PAIR_P.0, PAIR_P.1, 500);
    assert_eq!(
        cp.samples[s], 0,
        "held pass must not record P into reassigned cold-path slot"
    );
    assert_eq!(
        cp.first_key[s], 0,
        "held pass must not latch first_key[s] to removed pair P"
    );

    // First normal-pass sample for `Q` under `new_map` owns slot `s` cleanly.
    cp.record_policy_sample_for_pass(&new_map, false, PAIR_Q.0, PAIR_Q.1, 700);
    assert_eq!(cp.samples[s], 1);
    assert_eq!(cp.sum_ns[s], 700);
    assert_eq!(cp.first_key[s], zone_pair_packed_key(PAIR_Q.0, PAIR_Q.1));
    assert!(
        !cp.builder_collision[s],
        "reassigned slot for Q must never latch false sticky builder_collision"
    );
}

/// #19536 (cold-path slot reuse `P -> Q`, end-to-end descriptor pass):
/// a commit removes zone-pair `P = (lan, wan)` and assigns `Q = (dmz, wan)`
/// (real > `u16::MAX` u32 `StableZoneID`s) to the SAME cold-path slot `s`,
/// zeroing `binding.cold_path.zero_slot(s)`. With sampling armed on every miss
/// (`cold_path_sample_mask = 0`, `ns_per_tsc_q32 = 1 << 32`), a held-pass miss
/// for `P` under `old_fwd` must not write into `binding.cold_path[s]` or latch
/// `builder_collision[s]` when an ordinary-pass sampled miss for `Q` runs.
#[test]
fn held_pass_descriptor_miss_after_cold_path_slot_reuse_never_latches_builder_collision_19536() {
    use super::cold_path_hist::{lookup_slot, zone_pair_packed_key};

    const ZONE_LAN_U32: u32 = 100_020;
    const ZONE_WAN_U32: u32 = 100_030;
    const ZONE_DMZ_U32: u32 = 100_010;

    let mut old_snap = nat_snapshot_with_fabric();
    for zone in &mut old_snap.zones {
        match zone.name.as_str() {
            "lan" => zone.id = ZONE_LAN_U32,
            "wan" => zone.id = ZONE_WAN_U32,
            _ => {}
        }
    }
    let mut new_snap = old_snap.clone();
    // Replace `lan` with `dmz` on the same ingress interface/policy so
    // `ColdPathSlotMap::build` removes `P = (ZONE_LAN_U32, ZONE_WAN_U32)`
    // and assigns `Q = (ZONE_DMZ_U32, ZONE_WAN_U32)` to the exact same slot.
    for zone in &mut new_snap.zones {
        if zone.name == "lan" {
            zone.name = "dmz".to_string();
            zone.id = ZONE_DMZ_U32;
        }
    }
    for iface in &mut new_snap.interfaces {
        if iface.zone == "lan" {
            iface.zone = "dmz".to_string();
        }
    }
    for rule in &mut new_snap.policies {
        if rule.from_zone == "lan" {
            rule.from_zone = "dmz".to_string();
        }
        if rule.to_zone == "lan" {
            rule.to_zone = "dmz".to_string();
        }
    }

    let policy_counters = PolicyCounterStore::default();
    let nat_counters = NatCounterStore::default();
    let old_fwd = Arc::new(
        build_forwarding_state_with_policy_counters_and_previous(
            &old_snap,
            &policy_counters,
            &nat_counters,
            None,
        )
        .expect("old u32 snapshot"),
    );
    let new_fwd = Arc::new(
        build_forwarding_state_with_policy_counters_and_previous(
            &new_snap,
            &policy_counters,
            &nat_counters,
            Some(&old_fwd),
        )
        .expect("new u32 snapshot"),
    );

    let old_slot = lookup_slot(&old_fwd.cold_path_slot_map, ZONE_LAN_U32, ZONE_WAN_U32)
        .expect("premise: P slotted in old_fwd");
    let new_slot = lookup_slot(&new_fwd.cold_path_slot_map, ZONE_DMZ_U32, ZONE_WAN_U32)
        .expect("premise: Q slotted in new_fwd");
    assert_eq!(
        old_slot, new_slot,
        "premise: Q reuses P's cold-path slot after rotation"
    );
    let s = new_slot as usize;

    let mut fx = udp_counter_fixture_19536();
    fx.meta.ingress_zone = ZONE_LAN_U32;
    fx.binding.cold_path.ns_per_tsc_q32 = 1u64 << 32;
    fx.binding.cold_path.wrapper_ns_baseline = 0;
    let mut screen = ScreenState::new();

    // Rotation zeroes the reassigned slot (`reconcile.rs:942-958`).
    fx.binding.cold_path.zero_slot(s);

    // Park an old-stamped session-miss packet for P under `new_fwd`, then run
    // the held pass under `old_fwd` with cold-path sampling armed (mask = 0).
    let views = retain_old_view_19536(&old_fwd);
    run_descriptor_pass_19536(
        &mut fx,
        &new_fwd,
        &mut screen,
        NEWER_19536,
        PassView {
            prev_views: Some(&views),
            held_pass: false,
            view: None,
        },
        true,
        0,
    );
    assert_eq!(fx.binding.view_held.len(), 1);
    let (held_view, pass_forwarding, pass_validation) = super::worker::held_pass_view(
        &fx.binding.view_held,
        &views,
        NOW_NS_19536,
        &new_fwd,
        NEWER_19536,
    );
    run_descriptor_pass_19536(
        &mut fx,
        pass_forwarding,
        &mut screen,
        pass_validation,
        PassView {
            prev_views: Some(&views),
            held_pass: true,
            view: held_view,
        },
        false,
        0,
    );
    assert_eq!(
        fx.binding
            .live
            .generation_held_misses
            .load(Ordering::Relaxed),
        1,
        "premise: held pass dropped the uncached miss"
    );
    assert_eq!(
        fx.binding.cold_path.samples[s], 0,
        "held-pass miss for P must not write to Q's reassigned cold-path slot"
    );
    assert_eq!(
        fx.binding.cold_path.first_key[s], 0,
        "held-pass miss for P must not latch first_key[s]"
    );

    // Now drive a normal-pass sampled miss for Q under `new_fwd`.
    fx.meta.config_generation = NEWER_19536.config_generation;
    fx.meta.ingress_zone = ZONE_DMZ_U32;
    let normal = run_descriptor_pass_19536(
        &mut fx,
        &new_fwd,
        &mut screen,
        NEWER_19536,
        PassView::current(),
        true,
        0,
    );
    assert!(
        normal.session_creates >= 1,
        "premise: normal pass created Q session"
    );
    assert_eq!(
        fx.binding.cold_path.samples[s], 1,
        "normal pass for Q must record 1 sample into slot {s}"
    );
    assert_eq!(
        fx.binding.cold_path.first_key[s],
        zone_pair_packed_key(ZONE_DMZ_U32, ZONE_WAN_U32)
    );
    assert!(
        !fx.binding.cold_path.builder_collision[s],
        "Q's reassigned slot must not latch builder_collision"
    );
}

/// Strip `//` line comments so structural wiring pins inspect executable code
/// rather than comment text.
fn strip_line_comments_19536(src: &str) -> String {
    src.lines()
        .map(|line| match line.find("//") {
            Some(idx) => &line[..idx],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// #19536 wiring pin: `poll_binding`'s `if held_pass` branch calls
/// `flush_current_view_counters_before_held_pass` AFTER `held_pass_view` and
/// BEFORE `poll_binding_process_descriptor_in_view`;
/// `poll_binding_process_descriptor_in_view` calls
/// `flush_pending_zone_and_flood_counters` at its exit under `if pass.held_pass`,
/// and both cold-path histogram sample sites go through
/// `record_policy_sample_for_pass` (with zero raw `.record_sample(` calls).
#[test]
fn held_pass_zone_counter_and_cold_path_wiring_is_present_19536() {
    let afxdp = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/afxdp");
    let lifecycle_code = strip_line_comments_19536(
        &std::fs::read_to_string(afxdp.join("worker/lifecycle.rs")).expect("read lifecycle.rs"),
    );
    let poll_start = lifecycle_code
        .find("pub(super) fn poll_binding(")
        .expect("locate poll_binding in lifecycle.rs");
    let poll_rest = &lifecycle_code[poll_start..];
    let poll_end = poll_rest
        .find("\npub(super) fn ")
        .unwrap_or(poll_rest.len());
    let poll_body = &poll_rest[..poll_end];
    assert_eq!(
        poll_body
            .matches("flush_current_view_counters_before_held_pass(")
            .count(),
        1,
        "poll_binding must call flush_current_view_counters_before_held_pass exactly once"
    );
    let held_branch_start = poll_body
        .find("if held_pass {")
        .expect("locate `if held_pass` branch in poll_binding");
    let held_branch_rest = &poll_body[held_branch_start..];
    let held_branch_end = held_branch_rest
        .find("} else {")
        .expect("locate `} else {` ending held_pass branch in poll_binding");
    let held_branch = &held_branch_rest[..held_branch_end];
    let pos_view = held_branch
        .find("held_pass_view(")
        .expect("held_pass_view in held_pass branch");
    let pos_preflush = held_branch
        .find("flush_current_view_counters_before_held_pass(")
        .expect("pre-flush in held_pass branch");
    let pos_call = held_branch
        .find("poll_binding_process_descriptor_in_view(")
        .expect("descriptor pass call in held_pass branch");
    assert!(
        pos_view < pos_preflush && pos_preflush < pos_call,
        "poll_binding must resolve held_pass_view, then flush current-view counters, then run the held descriptor pass"
    );

    let descriptor_code = strip_line_comments_19536(
        &std::fs::read_to_string(afxdp.join("poll_descriptor/mod.rs"))
            .expect("read poll_descriptor/mod.rs"),
    );
    let desc_start = descriptor_code
        .find("pub(super) fn poll_binding_process_descriptor_in_view(")
        .expect("locate poll_binding_process_descriptor_in_view");
    let desc_rest = &descriptor_code[desc_start..];
    let desc_end = desc_rest
        .find("\nfn record_lladdrless_admitted_accounting(")
        .unwrap_or(desc_rest.len());
    let desc_body = &desc_rest[..desc_end];
    assert_eq!(
        desc_body
            .matches("flush_pending_zone_and_flood_counters(")
            .count(),
        1,
        "poll_binding_process_descriptor_in_view must flush held-pass zone/flood deltas exactly once"
    );
    let pos_drain = desc_body
        .rfind("binding.view_held.drain(..held_len)")
        .expect("locate held drain in poll_binding_process_descriptor_in_view epilogue");
    let epilogue = &desc_body[pos_drain..];
    let pos_guard = epilogue
        .find("if pass.held_pass {")
        .expect("held-pass epilogue flush must be gated on `if pass.held_pass`");
    let pos_postflush = epilogue
        .find("flush_pending_zone_and_flood_counters(")
        .expect("held-pass epilogue flush must run after view_held drain");
    assert!(
        pos_guard < pos_postflush,
        "epilogue zone/flood flush must sit inside `if pass.held_pass`"
    );
    assert_eq!(
        desc_body.matches("record_policy_sample_for_pass(").count(),
        2,
        "both cold-path policy-eval sample sites must use record_policy_sample_for_pass"
    );
    assert_eq!(
        desc_body.matches(".record_sample(").count(),
        0,
        "poll_binding_process_descriptor_in_view must not bypass record_policy_sample_for_pass"
    );
}
