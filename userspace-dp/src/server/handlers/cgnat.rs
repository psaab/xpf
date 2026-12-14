//! Control-socket handlers for CGNAT PBA HA block lease sync (paged
//! `pba_sync_export`, `pba_sync_import`), RFC 8158 attribution log draining /
//! direct interim streaming / testing (`nat_log_drain`, `nat_log_interim`,
//! `nat_log_test`), and live consistency auditing (`nat_consistency_audit`) (#19581).

use super::super::ServerState;
use crate::ControlResponse;
use crate::nat::{NatLogEvent, PbaBlockSyncRecord};
use crate::protocol::{NatLogEventWire, PbaBlockSyncWire};
use std::net::IpAddr;

fn nat_log_to_wire(pool_name: String, ev: NatLogEvent) -> NatLogEventWire {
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
        timestamp_ns: ev.timestamp_ns,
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
    response.pba_sync_imported =
        guard
            .afxdp
            .import_pba_leases(&records, snapshot_begin, snapshot_end);
}

pub(super) fn nat_log_drain(guard: &mut ServerState, max: u32, response: &mut ControlResponse) {
    let (events, emitted, dropped) = guard.afxdp.drain_nat_logs(max as usize);
    response.nat_log_events = events
        .into_iter()
        .map(|(pool, ev)| nat_log_to_wire(pool, ev))
        .collect();
    response.nat_log_emitted = emitted;
    response.nat_log_dropped = dropped;
}

pub(super) fn nat_log_interim(guard: &mut ServerState, response: &mut ControlResponse) {
    let (events, emitted, dropped) = guard.afxdp.snapshot_nat_log_interim();
    response.nat_log_events = events
        .into_iter()
        .map(|(pool, ev)| nat_log_to_wire(pool, ev))
        .collect();
    response.nat_log_emitted = emitted;
    response.nat_log_dropped = dropped;
}

pub(super) fn nat_log_test(guard: &mut ServerState, response: &mut ControlResponse) {
    let (events, emitted, dropped) = guard.afxdp.emit_nat_test_log();
    response.nat_log_events = events
        .into_iter()
        .map(|(pool, ev)| nat_log_to_wire(pool, ev))
        .collect();
    response.nat_log_emitted = emitted;
    response.nat_log_dropped = dropped;
}

pub(super) fn nat_consistency_audit(guard: &mut ServerState, response: &mut ControlResponse) {
    response.nat_consistency = Some(guard.afxdp.audit_nat_consistency());
}
