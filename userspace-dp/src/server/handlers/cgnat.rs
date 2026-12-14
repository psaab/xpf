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
    response.pba_sync_imported =
        guard
            .afxdp
            .import_pba_leases(&records, snapshot_begin, snapshot_end);
}

pub(super) fn nat_log_drain(guard: &mut ServerState, max: u32, response: &mut ControlResponse) {
    let (events, emitted, dropped) = guard.afxdp.drain_nat_logs(max as usize);
    let clock = ClockPair::sample();
    response.nat_log_events = events
        .into_iter()
        .map(|(pool, ev)| nat_log_to_wire(pool, ev, clock))
        .collect();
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
}
