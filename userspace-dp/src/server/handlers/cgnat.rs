//! Control-socket handlers for CGNAT PBA HA block lease sync (paged
//! `pba_sync_export`, `pba_sync_import`), RFC 8158 attribution log draining /
//! direct interim streaming / testing (`nat_log_drain`, `nat_log_interim`,
//! `nat_log_test`), and live consistency auditing (`nat_consistency_audit`) (#19581).

use super::super::ServerState;
use crate::ControlResponse;
use crate::nat::{NatLogEvent, PbaBlockSyncRecord};
use crate::protocol::{NatLogEventWire, PbaBlockSyncWire};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

/// 2020-01-01T00:00:00Z in Unix epoch nanoseconds. Timestamps below this
/// threshold are `CLOCK_MONOTONIC` values emitted by the PBA allocator and are
/// translated to UTC Unix epoch nanoseconds via a paired clock sample at drain
/// time so per-event intervals and queue residence ages are preserved (#19747).
const MIN_WALL_CLOCK_NS: u64 = 1_577_836_800_000_000_000;

#[derive(Clone, Copy)]
struct ClockPair {
    mono_now_ns: u64,
    wall_now_ns: u64,
}

impl ClockPair {
    fn sample() -> Self {
        let mono_now_ns = crate::afxdp::monotonic_nanos();
        let wall_now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
            .unwrap_or(0);
        Self {
            mono_now_ns,
            wall_now_ns,
        }
    }

    fn to_wall_clock_ns(self, raw_ts_ns: u64) -> u64 {
        if raw_ts_ns >= MIN_WALL_CLOCK_NS {
            return raw_ts_ns;
        }
        if self.wall_now_ns < MIN_WALL_CLOCK_NS {
            return raw_ts_ns;
        }
        if raw_ts_ns == 0 {
            return self.wall_now_ns;
        }
        if raw_ts_ns <= self.mono_now_ns {
            self.wall_now_ns
                .saturating_sub(self.mono_now_ns - raw_ts_ns)
        } else {
            self.wall_now_ns
                .saturating_add(raw_ts_ns - self.mono_now_ns)
        }
    }
}

fn nat_log_to_wire(pool_name: String, ev: NatLogEvent, clock: ClockPair) -> NatLogEventWire {
    let kind = ev
        .kind_enum()
        .map(|k| k.as_wire())
        .unwrap_or("unknown")
        .to_string();
    NatLogEventWire {
        kind,
        pool_name,
        subscriber_ip: ev.subscriber_ip().to_string(),
        external_ip: ev.external_ip().to_string(),
        routing_scope: ev.routing_scope,
        port_low: ev.port_low,
        port_high: ev.port_high,
        limit: ev.limit,
        timestamp_ns: clock.to_wall_clock_ns(ev.timestamp_ns),
    }
}

pub(super) fn pba_sync_export(
    guard: &mut ServerState,
    cursor: u32,
    limit: u32,
    response: &mut ControlResponse,
) {
    let (exported, more, next_cursor) = guard.afxdp.export_pba_leases_paged(cursor, limit);
    response.pba_sync_leases = exported
        .into_iter()
        .map(|(pool_name, rec)| PbaBlockSyncWire {
            pool_name,
            subscriber_ip: rec.subscriber_ip.to_string(),
            routing_scope: rec.routing_scope,
            external_ip: rec.external_ip.to_string(),
            port_low: rec.port_low,
            port_high: rec.port_high,
            generation: rec.generation,
            remaining_active_ns: rec.remaining_active_ns,
            remaining_hold_down_ns: rec.remaining_hold_down_ns,
            state: rec.state,
        })
        .collect();
    response.pba_sync_more = more;
    response.pba_sync_next_cursor = next_cursor;
}

pub(super) fn pba_sync_import(
    guard: &mut ServerState,
    wire: &[PbaBlockSyncWire],
    snapshot_begin: bool,
    snapshot_end: bool,
    response: &mut ControlResponse,
) {
    let mut records = Vec::with_capacity(wire.len());
    for w in wire {
        let (Ok(subscriber_ip), Ok(external_ip)) = (
            w.subscriber_ip.parse::<IpAddr>(),
            w.external_ip.parse::<IpAddr>(),
        ) else {
            continue;
        };
        records.push((
            w.pool_name.clone(),
            PbaBlockSyncRecord {
                subscriber_ip,
                routing_scope: w.routing_scope,
                external_ip,
                port_low: w.port_low,
                port_high: w.port_high,
                generation: w.generation,
                remaining_active_ns: w.remaining_active_ns,
                remaining_hold_down_ns: w.remaining_hold_down_ns,
                state: w.state,
            },
        ));
    }
    match guard
        .afxdp
        .import_pba_leases(&records, snapshot_begin, snapshot_end)
    {
        Ok(imported) => response.pba_sync_imported = imported,
        Err(err) => {
            response.ok = false;
            response.error = err;
        }
    }
}

pub(super) fn nat_log_drain(
    guard: &mut ServerState,
    max: u32,
    response: &mut ControlResponse,
    drained_nat_logs: &mut Vec<(String, crate::nat::NatLogEvent)>,
) {
    let (events, emitted, dropped) = guard.afxdp.drain_nat_logs(max as usize);
    let clock = ClockPair::sample();
    response.nat_log_events = events
        .iter()
        .map(|(pool, ev)| nat_log_to_wire(pool.clone(), *ev, clock))
        .collect();
    *drained_nat_logs = events;
    response.nat_log_emitted = emitted;
    response.nat_log_dropped = dropped;
}

pub(super) fn nat_log_interim(
    guard: &mut ServerState,
    cursor: u32,
    limit: u32,
    response: &mut ControlResponse,
) {
    let (events, emitted, dropped, more, next_cursor) =
        guard.afxdp.snapshot_nat_log_interim_paged(cursor, limit);
    let clock = ClockPair::sample();
    response.nat_log_events = events
        .into_iter()
        .map(|(pool, ev)| nat_log_to_wire(pool, ev, clock))
        .collect();
    response.nat_log_emitted = emitted;
    response.nat_log_dropped = dropped;
    response.nat_log_interim_more = more;
    response.nat_log_interim_next_cursor = next_cursor;
}

pub(super) fn nat_log_test(guard: &mut ServerState, response: &mut ControlResponse) {
    let (events, emitted, dropped) = guard.afxdp.emit_nat_test_log();
    let clock = ClockPair::sample();
    response.nat_log_events = events
        .into_iter()
        .map(|(pool, ev)| nat_log_to_wire(pool, ev, clock))
        .collect();
    response.nat_log_emitted = emitted;
    response.nat_log_dropped = dropped;
}

pub(super) fn nat_consistency_audit(guard: &mut ServerState, response: &mut ControlResponse) {
    response.nat_consistency = Some(guard.afxdp.audit_nat_consistency());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::NatLogKind;
    use std::net::Ipv4Addr;

    #[test]
    fn nat_log_wire_conversion_preserves_distinct_event_timestamps_19747() {
        let mono_now = 100_000_000_000u64; // 100s uptime (CLOCK_MONOTONIC)
        let wall_now = 1_765_750_000_000_000_000u64; // UTC wall clock at drain time
        let clock = ClockPair {
            mono_now_ns: mono_now,
            wall_now_ns: wall_now,
        };

        // Two lifecycle events 3s apart, drained after a 5s queue backlog.
        let ev_alloc = NatLogEvent::new(
            NatLogKind::BlockAlloc,
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            0,
            1024,
            1087,
            0,
            mono_now - 8_000_000_000,
        );
        let ev_free = NatLogEvent::new(
            NatLogKind::BlockFree,
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            0,
            1024,
            1087,
            0,
            mono_now - 5_000_000_000,
        );

        let w1 = nat_log_to_wire("cgnat".to_string(), ev_alloc, clock);
        let w2 = nat_log_to_wire("cgnat".to_string(), ev_free, clock);

        assert!(w1.timestamp_ns >= MIN_WALL_CLOCK_NS);
        assert!(w2.timestamp_ns >= MIN_WALL_CLOCK_NS);
        assert_eq!(w1.timestamp_ns, wall_now - 8_000_000_000);
        assert_eq!(w2.timestamp_ns, wall_now - 5_000_000_000);
        assert_eq!(w2.timestamp_ns - w1.timestamp_ns, 3_000_000_000);

        // Already wall-clock timestamps pass through unchanged.
        let explicit_wall = wall_now - 42_000_000_000;
        assert_eq!(clock.to_wall_clock_ns(explicit_wall), explicit_wall);

        // Concurrent event stamped slightly ahead of control sample preserves order.
        let slightly_ahead = mono_now + 200_000;
        assert_eq!(clock.to_wall_clock_ns(slightly_ahead), wall_now + 200_000);
    }

    #[test]
    fn cgnat_handlers_wire_plumbing_pba_import_and_interim_paging() {
        use crate::SourceNATRuleSnapshot;
        use crate::afxdp::Coordinator;
        use crate::nat::parse_source_nat_rules;

        let ok_resp = || ControlResponse {
            ok: true,
            ..Default::default()
        };

        let mut coord = Coordinator::new();
        let snaps = vec![SourceNATRuleSnapshot {
            rule_set: "rs-cgnat".into(),
            name: "r-pba".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            pool_name: "pba-pool".into(),
            pool_addresses: vec!["198.51.100.1/32".into()],
            port_low: 1024,
            port_high: 1031,
            pba_block_size: 1,
            pba_max_blocks_per_host: 1,
            pba_active_block_timeout_secs: 60,
            pba_block_hold_down_secs: 0,
            ..Default::default()
        }];
        coord.install_test_source_nat_rules(parse_source_nat_rules(&snaps));
        let mut state = ServerState {
            status: crate::ProcessStatus::default(),
            snapshot: None,
            afxdp: coord,
            state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
            quarantined_after_panic: false,
            snapshot_policy_mismatch_total: 0,
        };

        let rec = |idx: u16| PbaBlockSyncWire {
            pool_name: "pba-pool".into(),
            subscriber_ip: format!("10.0.0.{}", idx + 1),
            routing_scope: 0,
            external_ip: "198.51.100.1".into(),
            port_low: 1024 + idx,
            port_high: 1024 + idx,
            generation: (idx + 1) as u64,
            remaining_active_ns: 60_000_000_000,
            remaining_hold_down_ns: 0,
            state: 1,
        };

        // Install 3 active blocks via bracketed full-set import handler.
        let mut imp1 = ok_resp();
        pba_sync_import(&mut state, &[rec(0), rec(1), rec(2)], true, true, &mut imp1);
        assert_eq!(imp1.pba_sync_imported, 3);

        // Page nat_log_interim with limit=2 -> page 1 (2 events, more=true, next=2),
        // then page 2 (1 event, more=false, next=0).
        let mut page1 = ok_resp();
        nat_log_interim(&mut state, 0, 2, &mut page1);
        assert_eq!(page1.nat_log_events.len(), 2);
        assert!(page1.nat_log_interim_more);
        assert_eq!(page1.nat_log_interim_next_cursor, 2);
        assert!(page1.nat_log_events[0].timestamp_ns >= MIN_WALL_CLOCK_NS);

        let mut page2 = ok_resp();
        nat_log_interim(&mut state, page1.nat_log_interim_next_cursor, 2, &mut page2);
        assert_eq!(page2.nat_log_events.len(), 1);
        assert!(!page2.nat_log_interim_more);
        assert_eq!(page2.nat_log_interim_next_cursor, 0);

        // Nonempty full-set import keeping only rec(1) prunes rec(0) and rec(2).
        let mut imp2 = ok_resp();
        pba_sync_import(&mut state, &[rec(1)], true, true, &mut imp2);
        assert_eq!(imp2.pba_sync_imported, 1);

        let mut after_prune = ok_resp();
        nat_log_interim(&mut state, 0, 10, &mut after_prune);
        assert_eq!(after_prune.nat_log_events.len(), 1);
        assert_eq!(after_prune.nat_log_events[0].port_low, 1025);

        // #19846: missing transaction on final chunk returns ok=false with error.
        let mut bad_end = ok_resp();
        pba_sync_import(&mut state, &[], false, true, &mut bad_end);
        assert!(!bad_end.ok);
        assert!(!bad_end.error.is_empty());

        // #19845: production nat_log_test returns exactly 1 synthetic probe and
        // preserves 64 queued ordinary events in FIFO order for nat_log_drain.
        for i in 0..64u16 {
            state.afxdp.emit_nat_log_event_for_test(
                0,
                NatLogEvent::new(
                    NatLogKind::BlockAlloc,
                    IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                    0,
                    3000 + i,
                    3000 + i,
                    0,
                    1_000_000 + u64::from(i),
                ),
            );
        }
        let mut test_resp = ok_resp();
        nat_log_test(&mut state, &mut test_resp);
        assert!(test_resp.ok);
        assert_eq!(test_resp.nat_log_events.len(), 1);
        assert_eq!(test_resp.nat_log_events[0].kind, "block-active");
        assert_eq!(test_resp.nat_log_events[0].port_low, 1024);

        let mut drain_resp = ok_resp();
        let mut drained = Vec::new();
        nat_log_drain(&mut state, 128, &mut drain_resp, &mut drained);
        assert!(drain_resp.ok);
        assert_eq!(drain_resp.nat_log_events.len(), 64);
        for (idx, ev) in drain_resp.nat_log_events.iter().enumerate() {
            assert_eq!(ev.kind, "block-alloc");
            assert_eq!(ev.port_low, 3000 + idx as u16);
        }
    }

    #[test]
    fn nat_log_drain_requeues_batch_on_closed_client_socket_without_duplication_20109() {
        use crate::SourceNATRuleSnapshot;
        use crate::afxdp::Coordinator;
        use crate::nat::parse_source_nat_rules;
        use std::io::Write;
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, Mutex};

        let ok_resp = || ControlResponse {
            ok: true,
            ..Default::default()
        };

        let mut coord = Coordinator::new();
        coord.install_test_source_nat_rules(parse_source_nat_rules(&[SourceNATRuleSnapshot {
            name: "pba-r1".to_string(),
            from_zone: "trust".to_string(),
            to_zone: "untrust".to_string(),
            pool_name: "pba-requeue".to_string(),
            pool_addresses: vec!["198.51.100.1/32".to_string()],
            port_low: 1024,
            port_high: 1151,
            pba_block_size: 4,
            pba_max_blocks_per_host: 4,
            ..Default::default()
        }]));
        for i in 0..4u16 {
            coord.emit_nat_log_event_for_test(
                0,
                NatLogEvent::new(
                    NatLogKind::BlockAlloc,
                    IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                    0,
                    4000 + i,
                    4000 + i,
                    0,
                    2_000_000 + u64::from(i),
                ),
            );
        }
        let session_domain = coord.session_domain().clone();
        let server = ServerState {
            status: crate::ProcessStatus::default(),
            snapshot: None,
            afxdp: coord,
            state_writer: Arc::new(crate::state_writer::StateWriter::new()),
            quarantined_after_panic: false,
            snapshot_policy_mismatch_total: 0,
        };

        let shared = Arc::new(Mutex::new(server));
        let running = Arc::new(AtomicBool::new(true));
        let state_file = std::env::temp_dir()
            .join(format!("xpf-natlog-20109-{}.json", std::process::id()))
            .to_string_lossy()
            .into_owned();

        // 1. Client sends nat_log_drain and immediately closes its read/write
        //    socket so `write_control_response` fails with BrokenPipe.
        let (mut client_bad, server_bad) = UnixStream::pair().expect("unix pair");
        writeln!(
            client_bad,
            "{{\"type\":\"nat_log_drain\",\"nat_log_drain_max\":16,\"suppress_status\":true}}"
        )
        .expect("write req");
        drop(client_bad);
        let err = super::super::handle_stream(
            server_bad,
            &state_file,
            shared.clone(),
            running.clone(),
            session_domain,
            super::super::SocketMode::Main,
        );
        assert!(err.is_err(), "closed client socket must fail response write");

        // 2. Subsequent healthy drain MUST receive all 4 preserved records in
        //    FIFO order with zero double-counting of `emitted`.
        let mut ok = ok_resp();
        let mut drained = Vec::new();
        {
            let mut guard = shared.lock().expect("lock server");
            nat_log_drain(&mut guard, 16, &mut ok, &mut drained);
        }
        assert_eq!(ok.nat_log_events.len(), 4);
        assert_eq!(ok.nat_log_emitted, 4);
        assert_eq!(ok.nat_log_dropped, 0);
        for (i, ev) in ok.nat_log_events.iter().enumerate() {
            assert_eq!(ev.port_low, 4000 + i as u16);
        }

        // 3. After confirmed delivery, a follow-up drain returns 0 events.
        let mut empty = ok_resp();
        let mut drained2 = Vec::new();
        {
            let mut guard = shared.lock().expect("lock server");
            nat_log_drain(&mut guard, 16, &mut empty, &mut drained2);
        }
        assert!(empty.nat_log_events.is_empty());
        let _ = std::fs::remove_file(&state_file);
    }
}
