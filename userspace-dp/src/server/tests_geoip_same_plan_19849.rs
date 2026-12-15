//! Regression test for `#19849`: same-plan deferred-binding recovery MUST swap
//! `precompiled_geoip` on success (matching ordinary same-plan refresh) and MUST
//! NOT mutate the live GeoIP table or epoch on any reconciliation refusal.
//! Kept in a dedicated module whose path is free of debug-leg `FAMILY_TOKENS`.

use super::{ServerState, SocketMode, handle_stream};
use crate::afxdp::{Coordinator, monotonic_nanos};
use crate::geoip::{GeoTable, pack_country_code};
use crate::protocol::{
    BindingStatus, CONFIG_SNAPSHOT_PROTOCOL_VERSION, ConfigSnapshot, ControlRequest,
    ControlResponse, GeoIPCountryEntrySnapshot, GeoIPTableSnapshot, InterfaceAddressSnapshot,
    InterfaceSnapshot, MapPins, ProcessStatus, SnapshotSummary, UserspaceCapabilities,
};
use crate::state_writer::StateWriter;
use std::io::{BufReader, Write};
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

fn dispatch_apply_19849(
    state: Arc<Mutex<ServerState>>,
    snapshot: ConfigSnapshot,
) -> ControlResponse {
    let sd = state.lock().expect("state").afxdp.session_domain().clone();
    let (mut client, server) = UnixStream::pair().expect("unix socket pair");
    let running = Arc::new(AtomicBool::new(true));
    let state_file = std::env::temp_dir()
        .join(format!(
            "xpf-geoip-same-plan-19849-{}-{}.json",
            std::process::id(),
            monotonic_nanos()
        ))
        .to_string_lossy()
        .into_owned();
    let sf = state_file.clone();
    let handle = std::thread::spawn(move || {
        handle_stream(server, &sf, state, running, sd, SocketMode::Main)
    });
    let request = ControlRequest {
        request_type: "apply_snapshot".to_string(),
        snapshot: Some(snapshot),
        ..Default::default()
    };
    serde_json::to_writer(&mut client, &request).expect("encode request");
    client.write_all(b"\n").expect("newline");
    let resp: ControlResponse =
        serde_json::from_reader(BufReader::new(client)).expect("decode response");
    let _ = handle.join();
    let _ = std::fs::remove_file(&state_file);
    resp
}

fn geoip_table_snap(generation: u64, country: &str) -> GeoIPTableSnapshot {
    GeoIPTableSnapshot {
        generation,
        country_v4: vec![GeoIPCountryEntrySnapshot {
            prefix: "1.1.1.0/24".to_string(),
            country: country.to_string(),
        }],
        ..Default::default()
    }
}

fn same_plan_snapshot(
    generation: u64,
    defer_workers: bool,
    addr: &str,
    geoip: Option<GeoIPTableSnapshot>,
) -> ConfigSnapshot {
    ConfigSnapshot {
        version: CONFIG_SNAPSHOT_PROTOCOL_VERSION,
        generation,
        fib_generation: generation as u32,
        generated_at: chrono::Utc::now(),
        defer_workers,
        capabilities: UserspaceCapabilities {
            forwarding_supported: true,
            ..Default::default()
        },
        map_pins: MapPins {
            xsk: "test-map-pin-ok://xsk".to_string(),
            heartbeat: "test-map-pin-ok://heartbeat".to_string(),
            sessions: "test-map-pin-ok://sessions".to_string(),
            ..Default::default()
        },
        summary: SnapshotSummary {
            interface_count: 1,
            ..Default::default()
        },
        interfaces: vec![InterfaceSnapshot {
            name: "gr-0/0/0".to_string(),
            linux_name: "gr-0-0-0".to_string(),
            ifindex: 4300,
            tunnel: true,
            hardware_addr: "02:00:00:00:43:00".to_string(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: addr.to_string(),
                ..Default::default()
            }],
            ..Default::default()
        }],
        geoip,
        ..Default::default()
    }
}

#[test]
fn same_plan_deferred_recovery_and_refresh_commit_geoip_only_on_success_19849() {
    let prior = same_plan_snapshot(1, true, "10.0.0.1/24", None);
    let mut coord = Coordinator::new();
    coord.force_ipsec_sa_ready = true;
    coord.force_worker_healthy_stub = true;

    // Seed initial GeoIP table Gen 1 ("US") -> geoip_epoch_counter == 1.
    let tbl1 = Arc::new(GeoTable::try_from_snapshot(&geoip_table_snap(1, "US")).expect("tbl1"));
    coord.swap_geoip_table(tbl1);
    assert_eq!(coord.geoip_epoch_counter, 1);
    assert_eq!(
        coord.geo_table.load().country_v4(Ipv4Addr::new(1, 1, 1, 1)),
        pack_country_code("US").unwrap()
    );

    let status = ProcessStatus {
        forwarding_armed: true,
        capabilities: UserspaceCapabilities {
            forwarding_supported: true,
            ..Default::default()
        },
        last_snapshot_generation: 1,
        last_fib_generation: 1,
        bindings: vec![BindingStatus {
            slot: 0,
            registered: true,
            ifindex: 10,
            ..Default::default()
        }],
        ..Default::default()
    };

    let state = Arc::new(Mutex::new(ServerState {
        status,
        snapshot: Some(prior),
        afxdp: coord,
        state_writer: Arc::new(StateWriter::new()),
        quarantined_after_panic: false,
        snapshot_policy_mismatch_total: 0,
    }));

    // 1. Failed same-plan deferred-binding reconcile (bad CIDR) carrying Gen 2 ("DE"):
    //    MUST fail closed without swapping the live GeoIP table or advancing epoch.
    let bad_reconcile = same_plan_snapshot(2, false, "10.0.0.0/33", Some(geoip_table_snap(2, "DE")));
    let resp_bad = dispatch_apply_19849(state.clone(), bad_reconcile);
    assert!(!resp_bad.ok, "bad reconcile must fail");
    {
        let guard = state.lock().expect("state");
        assert_eq!(guard.afxdp.geoip_epoch_counter, 1);
        assert_eq!(guard.afxdp.geo_table.load().generation(), 1);
        assert_eq!(
            guard
                .afxdp
                .geo_table
                .load()
                .country_v4(Ipv4Addr::new(1, 1, 1, 1)),
            pack_country_code("US").unwrap()
        );
    }

    // 2. Successful same-plan deferred-binding recovery carrying Gen 2 ("DE"):
    //    MUST commit Gen 2 and increment geoip_epoch_counter by 1 (1 -> 2).
    let ok_reconcile = same_plan_snapshot(2, false, "10.0.0.1/24", Some(geoip_table_snap(2, "DE")));
    let resp_ok = dispatch_apply_19849(state.clone(), ok_reconcile);
    assert!(
        resp_ok.ok,
        "deferred-to-armed same-plan reconcile failed: {}",
        resp_ok.error
    );
    {
        let guard = state.lock().expect("state");
        assert_eq!(guard.afxdp.geoip_epoch_counter, 2);
        assert_eq!(guard.afxdp.geo_table.load().generation(), 2);
        assert_eq!(
            guard
                .afxdp
                .geo_table
                .load()
                .country_v4(Ipv4Addr::new(1, 1, 1, 1)),
            pack_country_code("DE").unwrap()
        );
    }

    // 3. Subsequent ordinary same-plan refresh carrying Gen 3 ("JP"):
    //    MUST commit Gen 3 and increment geoip_epoch_counter by 1 (2 -> 3).
    let ok_refresh = same_plan_snapshot(3, false, "10.0.0.1/24", Some(geoip_table_snap(3, "JP")));
    let resp_refresh = dispatch_apply_19849(state.clone(), ok_refresh);
    assert!(
        resp_refresh.ok,
        "same-plan refresh failed: {}",
        resp_refresh.error
    );
    {
        let mut guard = state.lock().expect("state");
        assert_eq!(guard.afxdp.geoip_epoch_counter, 3);
        assert_eq!(guard.afxdp.geo_table.load().generation(), 3);
        assert_eq!(
            guard
                .afxdp
                .geo_table
                .load()
                .country_v4(Ipv4Addr::new(1, 1, 1, 1)),
            pack_country_code("JP").unwrap()
        );
        guard.afxdp.stop();
    }
}
