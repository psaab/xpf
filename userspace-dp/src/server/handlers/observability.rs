//! Control-socket handlers for `#19586` observability verbs:
//! - `observability_capture` (`start`, `drain`, `stop`, `status`)
//! - `observability_trace` (`start`, `stop`, `status`)
//! - `observability_profile` (`start`, `stop`, `reset`, `status`)

use super::super::ServerState;
use crate::afxdp::capture::{
    CaptureFilter, CapturePrefixFilter, CaptureSessionConfig, CaptureStatusSnapshot,
    CaptureVlanFilter, MAX_CAPTURE_IFINDEXES, direction_label, parse_capture_direction,
    parse_proto_filter,
};
use crate::afxdp::trace::{
    MAX_TRACE_IFINDEXES, TraceFilter, TraceSessionConfig, ip_bytes_to_string, nat_kind_label,
};
use crate::protocol::{
    CaptureControlRequest, CaptureControlResponse, CapturePacketWire, ControlResponse,
    ObservabilityControlRequest, ObservabilityControlResponse, ProfileControlResponse,
    ProfileStageWire, TraceControlRequest, TraceControlResponse, TraceRecordWire, TraceStageWire,
};

fn monotonic_now_ns() -> u64 {
    crate::afxdp::monotonic_nanos_now()
}

fn bytes_to_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(data.len() * 2);
    for &b in data {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

struct DiscoveredInterfaceSelector<'a> {
    direct_rows: Vec<&'a crate::protocol::InterfaceSnapshot>,
    child_rows: Vec<&'a crate::protocol::InterfaceSnapshot>,
    base_ifindexes: Vec<i32>,
    binding_ifindexes: Vec<i32>,
    bridge_domain_ifindexes: Vec<i32>,
}

/// Shared physical/logical/binding/bridge-domain interface selector discovery
/// for both capture and trace consumers (#19864).
///
/// Consumers retain their own post-discovery filtering semantics (capture's
/// VLAN/QinQ filter + parent binding inclusion vs trace's exact-child vs
/// physical-parent matching), while sharing one canonical inventory walk.
fn discover_interface_selector<'a>(
    interfaces: &'a [crate::protocol::InterfaceSnapshot],
    bridge_domains: &'a [crate::protocol::BridgeDomainSnapshot],
    bindings: &'a [crate::protocol::BindingStatus],
    iface: &str,
) -> DiscoveredInterfaceSelector<'a> {
    let trimmed = iface.trim();
    if trimmed.is_empty() {
        return DiscoveredInterfaceSelector {
            direct_rows: Vec::new(),
            child_rows: Vec::new(),
            base_ifindexes: Vec::new(),
            binding_ifindexes: Vec::new(),
            bridge_domain_ifindexes: Vec::new(),
        };
    }
    let mut direct_rows = Vec::new();
    let mut child_rows = Vec::new();
    for row in interfaces {
        if row.name == trimmed || row.linux_name == trimmed {
            direct_rows.push(row);
        } else if row.parent_linux_name == trimmed {
            child_rows.push(row);
        }
    }
    let base_ifindexes: Vec<i32> = direct_rows
        .iter()
        .filter(|r| r.vlan_id == 0 && r.parent_ifindex == 0 && r.ifindex > 0)
        .map(|r| r.ifindex)
        .collect();
    if !base_ifindexes.is_empty() {
        for row in interfaces {
            if row.parent_ifindex > 0
                && base_ifindexes.contains(&row.parent_ifindex)
                && !child_rows.iter().any(|c| std::ptr::eq(*c, row))
            {
                child_rows.push(row);
            }
        }
    }
    let mut binding_ifindexes = Vec::new();
    for b in bindings {
        if b.interface == trimmed && b.ifindex > 0 && !binding_ifindexes.contains(&b.ifindex) {
            binding_ifindexes.push(b.ifindex);
        }
    }
    let mut bridge_domain_ifindexes = Vec::new();
    for bd in bridge_domains {
        if bd.routing_interface == trimmed
            && bd.irb_ifindex > 0
            && !bridge_domain_ifindexes.contains(&bd.irb_ifindex)
        {
            bridge_domain_ifindexes.push(bd.irb_ifindex);
        }
    }
    DiscoveredInterfaceSelector {
        direct_rows,
        child_rows,
        base_ifindexes,
        binding_ifindexes,
        bridge_domain_ifindexes,
    }
}

fn resolve_capture_interface_scope_from_inventory(
    interfaces: &[crate::protocol::InterfaceSnapshot],
    bridge_domains: &[crate::protocol::BridgeDomainSnapshot],
    bindings: &[crate::protocol::BindingStatus],
    iface: &str,
) -> (Vec<i32>, CaptureVlanFilter) {
    let discovered = discover_interface_selector(interfaces, bridge_domains, bindings, iface);
    let mut out = Vec::new();
    let mut vlan = CaptureVlanFilter::default();
    let has_child_match = !discovered.child_rows.is_empty();
    // Preserve unit-level VLAN/QinQ scope when the request names a single
    // logical VLAN unit so raw RX/TX frames on the shared parent AF_XDP
    // binding exclude sibling units (#19697).
    if !has_child_match && !discovered.direct_rows.is_empty() {
        let first = discovered.direct_rows[0];
        if first.vlan_id > 0
            && discovered.direct_rows.iter().all(|r| {
                r.vlan_id == first.vlan_id
                    && r.inner_vlan_id == first.inner_vlan_id
                    && r.outer_tpid == first.outer_tpid
            })
        {
            let accept_untagged = first.inner_vlan_id <= 0
                && interfaces.iter().any(|parent| {
                    parent.native_vlan_id == first.vlan_id
                        && ((first.parent_ifindex > 0 && parent.ifindex == first.parent_ifindex)
                            || (!first.parent_linux_name.is_empty()
                                && (parent.linux_name == first.parent_linux_name
                                    || parent.name == first.parent_linux_name)))
                });
            vlan = CaptureVlanFilter {
                active: true,
                outer_vid: first.vlan_id as u16,
                inner_vid: first.inner_vlan_id.max(0) as u16,
                outer_tpid: first.outer_tpid,
                accept_untagged,
            };
        }
    }
    for row in discovered
        .direct_rows
        .iter()
        .chain(discovered.child_rows.iter())
    {
        if row.ifindex > 0 && !out.contains(&row.ifindex) {
            out.push(row.ifindex);
        }
        if row.parent_ifindex > 0 && !out.contains(&row.parent_ifindex) {
            out.push(row.parent_ifindex);
        }
    }
    if out.is_empty() {
        out.extend_from_slice(&discovered.binding_ifindexes);
    }
    if out.is_empty() {
        out.extend_from_slice(&discovered.bridge_domain_ifindexes);
    }
    (out, vlan)
}

#[cfg(test)]
fn resolve_capture_interface_scope_from_rows(
    interfaces: &[crate::protocol::InterfaceSnapshot],
    bindings: &[crate::protocol::BindingStatus],
    iface: &str,
) -> (Vec<i32>, CaptureVlanFilter) {
    resolve_capture_interface_scope_from_inventory(interfaces, &[], bindings, iface)
}

fn resolve_capture_interface_scope(
    guard: &ServerState,
    iface: &str,
) -> (Vec<i32>, CaptureVlanFilter) {
    let interfaces = guard
        .snapshot
        .as_ref()
        .map(|s| s.interfaces.as_slice())
        .unwrap_or(&[]);
    let bridge_domains = guard
        .snapshot
        .as_ref()
        .map(|s| s.bridge_domains.as_slice())
        .unwrap_or(&[]);
    resolve_capture_interface_scope_from_inventory(
        interfaces,
        bridge_domains,
        &guard.status.bindings,
        iface,
    )
}

/// Resolve a trace `interface` selector into `(logical_ifindexes, parent_ifindex)`.
///
/// - A physical trunk / base port returns its physical `parent_ifindex` AND all
///   associated logical child ifindexes (independent of snapshot row order) so
///   tagged ingress arriving on child units matches a parent-scoped trace (#19698).
/// - A named logical child unit (VLAN / QinQ) or bridge-domain IRB/BVI returns
///   ONLY its own logical ifindex(es) with `parent_ifindex = 0` so sibling units
///   and untagged parent traffic remain excluded (#19864).
fn resolve_trace_interface_scope_from_inventory(
    interfaces: &[crate::protocol::InterfaceSnapshot],
    bridge_domains: &[crate::protocol::BridgeDomainSnapshot],
    bindings: &[crate::protocol::BindingStatus],
    iface: &str,
) -> (Vec<i32>, i32) {
    let discovered = discover_interface_selector(interfaces, bridge_domains, bindings, iface);
    let mut out = Vec::new();
    let mut parent_ifindex = 0i32;
    let is_physical_parent =
        !discovered.child_rows.is_empty() || !discovered.base_ifindexes.is_empty();
    if is_physical_parent {
        parent_ifindex = discovered
            .base_ifindexes
            .first()
            .copied()
            .or_else(|| {
                discovered
                    .child_rows
                    .iter()
                    .find_map(|r| (r.parent_ifindex > 0).then_some(r.parent_ifindex))
            })
            .unwrap_or(0);
        if parent_ifindex > 0 {
            out.push(parent_ifindex);
        }
        for row in discovered
            .direct_rows
            .iter()
            .chain(discovered.child_rows.iter())
        {
            if row.ifindex > 0 && !out.contains(&row.ifindex) {
                out.push(row.ifindex);
            }
        }
    } else {
        for row in &discovered.direct_rows {
            if row.ifindex > 0 && !out.contains(&row.ifindex) {
                out.push(row.ifindex);
            }
        }
    }
    if out.is_empty() && !discovered.binding_ifindexes.is_empty() {
        parent_ifindex = discovered.binding_ifindexes[0];
        out.extend_from_slice(&discovered.binding_ifindexes);
    }
    if out.is_empty() {
        out.extend_from_slice(&discovered.bridge_domain_ifindexes);
    }
    (out, parent_ifindex)
}

#[cfg(test)]
fn resolve_trace_interface_scope_from_rows(
    interfaces: &[crate::protocol::InterfaceSnapshot],
    bindings: &[crate::protocol::BindingStatus],
    iface: &str,
) -> (Vec<i32>, i32) {
    resolve_trace_interface_scope_from_inventory(interfaces, &[], bindings, iface)
}

fn resolve_trace_interface_scope(guard: &ServerState, iface: &str) -> (Vec<i32>, i32) {
    let interfaces = guard
        .snapshot
        .as_ref()
        .map(|s| s.interfaces.as_slice())
        .unwrap_or(&[]);
    let bridge_domains = guard
        .snapshot
        .as_ref()
        .map(|s| s.bridge_domains.as_slice())
        .unwrap_or(&[]);
    resolve_trace_interface_scope_from_inventory(
        interfaces,
        bridge_domains,
        &guard.status.bindings,
        iface,
    )
}

fn interface_name_for_ifindex(guard: &ServerState, ifindex: i32) -> String {
    if ifindex <= 0 {
        return String::new();
    }
    if let Some(snap) = guard.snapshot.as_ref() {
        for row in &snap.interfaces {
            if row.ifindex == ifindex {
                return if !row.name.is_empty() {
                    row.name.clone()
                } else {
                    row.linux_name.clone()
                };
            }
        }
        for row in &snap.interfaces {
            if row.parent_ifindex == ifindex && !row.parent_linux_name.is_empty() {
                return row.parent_linux_name.clone();
            }
        }
        for bd in &snap.bridge_domains {
            if bd.irb_ifindex == ifindex && !bd.routing_interface.is_empty() {
                return bd.routing_interface.clone();
            }
        }
    }
    for b in &guard.status.bindings {
        if b.ifindex == ifindex && !b.interface.is_empty() {
            return b.interface.clone();
        }
    }
    format!("ifindex:{ifindex}")
}

fn zone_id_by_name(guard: &ServerState, zone: &str) -> Option<u32> {
    let trimmed = zone.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    if let Some(snap) = guard.snapshot.as_ref()
        && let Some(zone) = snap.zones.iter().find(|z| z.name == trimmed)
    {
        return (zone.id != 0).then_some(zone.id);
    }
    trimmed.parse::<u32>().ok().filter(|&id| id != 0)
}

fn zone_name_by_id(guard: &ServerState, zone_id: u32) -> String {
    if zone_id == 0 {
        return String::new();
    }
    if let Some(snap) = guard.snapshot.as_ref()
        && let Some(z) = snap.zones.iter().find(|z| z.id == zone_id)
    {
        return z.name.clone();
    }
    format!("zone:{zone_id}")
}

/// Compute ring array length from active worker IDs (`max_worker_id + 1`),
/// clamped to `MAX_NAT_HOLDER_WORKERS` (128), so unbounded `--workers` cannot
/// allocate oversized ring pools under `ServerState` mutex.
fn active_capture_worker_slots(guard: &ServerState) -> usize {
    let max_binding_slots = guard
        .status
        .bindings
        .iter()
        .map(|b| (b.worker_id as usize).saturating_add(1))
        .max()
        .unwrap_or(0);
    let configured = guard.status.workers as usize;
    let slots = max_binding_slots.max(configured).max(1);
    slots.min(crate::nat::MAX_NAT_HOLDER_WORKERS as usize)
}

fn capture_status_wire(
    st: CaptureStatusSnapshot,
    session_override: Option<u64>,
) -> CaptureControlResponse {
    CaptureControlResponse {
        session_id: session_override.unwrap_or(st.session_id),
        armed: st.armed,
        captured_total: st.captured_total,
        dropped_total: st.dropped_total,
        pending_packets: st.pending_packets,
        max_packets: st.max_packets,
        snaplen: st.snaplen,
        remaining_ms: st.remaining_ms,
        packets: Vec::new(),
    }
}

fn build_capture_filter(
    guard: &ServerState,
    cap_req: &CaptureControlRequest,
) -> Result<CaptureFilter, String> {
    let dir_mask = parse_capture_direction(&cap_req.direction)?;
    let (proto, arp_only) = parse_proto_filter(&cap_req.protocol)?;
    let host = CapturePrefixFilter::parse(&cap_req.host)?;
    let src = CapturePrefixFilter::parse(&cap_req.src_prefix)?;
    let dst = CapturePrefixFilter::parse(&cap_req.dst_prefix)?;

    let mut ifindexes = [0i32; MAX_CAPTURE_IFINDEXES];
    let mut ifindex_count = 0usize;
    let mut vlan = CaptureVlanFilter::default();
    let iface_requested = !cap_req.ifindexes.is_empty() || !cap_req.interface.trim().is_empty();
    for &idx in &cap_req.ifindexes {
        if idx > 0 && ifindex_count < MAX_CAPTURE_IFINDEXES {
            ifindexes[ifindex_count] = idx;
            ifindex_count += 1;
        }
    }
    if !cap_req.interface.trim().is_empty() {
        let (resolved_ifindexes, resolved_vlan) =
            resolve_capture_interface_scope(guard, &cap_req.interface);
        vlan = resolved_vlan;
        if ifindex_count == 0 {
            for idx in resolved_ifindexes {
                if idx > 0 && ifindex_count < MAX_CAPTURE_IFINDEXES {
                    ifindexes[ifindex_count] = idx;
                    ifindex_count += 1;
                }
            }
        }
    }
    // Fail closed: never widen an explicitly requested interface filter to all interfaces.
    if iface_requested && ifindex_count == 0 {
        return Err(format!(
            "capture interface filter {:?} resolved to no active dataplane ifindex",
            cap_req.interface
        ));
    }

    Ok(CaptureFilter {
        direction_mask: dir_mask,
        ifindexes,
        ifindex_count: ifindex_count as u8,
        vlan,
        proto,
        arp_only,
        host,
        src,
        dst,
        port: cap_req.port,
        src_port: cap_req.src_port,
        dst_port: cap_req.dst_port,
    })
}

fn handle_capture_start(
    guard: &mut ServerState,
    cap_req: &CaptureControlRequest,
    now_ns: u64,
    response: &mut ControlResponse,
) {
    let filter = match build_capture_filter(guard, cap_req) {
        Ok(f) => f,
        Err(e) => {
            response.ok = false;
            response.error = e;
            return;
        }
    };
    let cfg = CaptureSessionConfig {
        filter,
        snaplen: cap_req.snaplen,
        max_packets: cap_req.max_packets,
        timeout_secs: cap_req.timeout_secs,
        ..CaptureSessionConfig::default()
    };
    let workers = active_capture_worker_slots(guard);
    let session_id = match guard.afxdp.observability.arm_capture(cfg, workers, now_ns) {
        Ok(id) => id,
        Err(e) => {
            response.ok = false;
            response.error = e;
            return;
        }
    };
    let st = guard.afxdp.observability.capture_status(now_ns);
    response.observability = Some(ObservabilityControlResponse {
        capture: Some(capture_status_wire(st, Some(session_id))),
        ..Default::default()
    });
}

fn handle_capture_drain(
    guard: &ServerState,
    cap_req: &CaptureControlRequest,
    now_ns: u64,
    response: &mut ControlResponse,
) {
    let limit = if cap_req.drain_max == 0 {
        256
    } else {
        (cap_req.drain_max as usize).min(1024)
    };
    let expected = (cap_req.session_id != 0).then_some(cap_req.session_id);
    let drained = match guard
        .afxdp
        .observability
        .drain_capture(expected, limit, now_ns)
    {
        Ok(d) => d,
        Err(e) => {
            response.ok = false;
            response.error = e;
            return;
        }
    };
    let packets = drained
        .packets
        .into_iter()
        .map(|p| CapturePacketWire {
            ts_sec: p.ts_sec,
            ts_nsec: p.ts_nsec,
            ifindex: p.ifindex,
            interface: interface_name_for_ifindex(guard, p.ifindex),
            queue_id: p.queue_id,
            direction: direction_label(p.direction).to_string(),
            link_type: p.link_type,
            orig_len: p.orig_len,
            data_hex: bytes_to_hex(&p.data),
        })
        .collect();
    response.observability = Some(ObservabilityControlResponse {
        capture: Some(CaptureControlResponse {
            session_id: drained.session_id,
            armed: drained.armed,
            captured_total: drained.captured_total,
            dropped_total: drained.dropped_total,
            pending_packets: drained.pending_packets,
            max_packets: 0,
            snaplen: 0,
            remaining_ms: drained.remaining_ms,
            packets,
        }),
        ..Default::default()
    });
}

pub(super) fn handle_capture(
    guard: &mut ServerState,
    req: Option<ObservabilityControlRequest>,
    response: &mut ControlResponse,
) {
    let Some(req) = req else {
        response.ok = false;
        response.error = "missing observability capture request".to_string();
        return;
    };
    let now_ns = monotonic_now_ns();
    let cap_req = req.capture.unwrap_or_default();
    let action = if req.action.is_empty() {
        "status"
    } else {
        req.action.as_str()
    };

    match action {
        "start" => handle_capture_start(guard, &cap_req, now_ns, response),
        "drain" => handle_capture_drain(guard, &cap_req, now_ns, response),
        "stop" => {
            let expected = (cap_req.session_id != 0).then_some(cap_req.session_id);
            guard.afxdp.observability.disarm_capture(expected);
            let st = guard.afxdp.observability.capture_status(now_ns);
            response.observability = Some(ObservabilityControlResponse {
                capture: Some(capture_status_wire(st, None)),
                ..Default::default()
            });
        }
        "status" => {
            let st = guard.afxdp.observability.capture_status(now_ns);
            response.observability = Some(ObservabilityControlResponse {
                capture: Some(capture_status_wire(st, None)),
                ..Default::default()
            });
        }
        other => {
            response.ok = false;
            response.error = format!("unknown capture action {other:?}");
        }
    }
}

fn build_trace_filter(
    guard: &ServerState,
    trace_req: &TraceControlRequest,
) -> Result<TraceFilter, String> {
    let (protocol, arp_only) = parse_proto_filter(&trace_req.protocol)?;
    if arp_only {
        return Err(
            "protocol \"arp\" is not supported for L3/L4 packet stage tracing (use tcp|udp|icmp|icmpv6|gre|esp|<proto>)"
                .to_string(),
        );
    }
    let src = CapturePrefixFilter::parse(&trace_req.src_prefix)?;
    let dst = CapturePrefixFilter::parse(&trace_req.dst_prefix)?;
    if trace_req.ingress_ifindex < 0 {
        return Err(format!(
            "invalid negative ingress_ifindex {}",
            trace_req.ingress_ifindex
        ));
    }
    let mut ingress_ifindexes = [0i32; MAX_TRACE_IFINDEXES];
    let mut ingress_ifindex_count = 0usize;
    let mut ingress_parent_ifindex = 0i32;
    if trace_req.ingress_ifindex > 0 {
        ingress_ifindexes[0] = trace_req.ingress_ifindex;
        ingress_ifindex_count = 1;
    } else if !trace_req.interface.trim().is_empty() {
        let (resolved, parent) = resolve_trace_interface_scope(guard, &trace_req.interface);
        ingress_parent_ifindex = parent;
        for idx in resolved {
            if idx > 0 && ingress_ifindex_count < MAX_TRACE_IFINDEXES {
                ingress_ifindexes[ingress_ifindex_count] = idx;
                ingress_ifindex_count += 1;
            }
        }
        if ingress_ifindex_count == 0 && ingress_parent_ifindex == 0 {
            return Err(format!(
                "trace interface {:?} resolved to no active dataplane ifindex",
                trace_req.interface
            ));
        }
    }
    let ingress_zone_id = zone_id_by_name(guard, &trace_req.zone)
        .ok_or_else(|| format!("unknown trace zone {:?}", trace_req.zone))?;
    Ok(TraceFilter {
        ingress_ifindexes,
        ingress_ifindex_count: ingress_ifindex_count as u8,
        ingress_parent_ifindex,
        ingress_zone_id,
        protocol,
        src,
        dst,
        src_port: trace_req.src_port,
        dst_port: trace_req.dst_port,
    })
}

pub(super) fn handle_trace(
    guard: &mut ServerState,
    req: Option<ObservabilityControlRequest>,
    response: &mut ControlResponse,
) {
    let Some(req) = req else {
        response.ok = false;
        response.error = "missing observability trace request".to_string();
        return;
    };
    let now_ns = monotonic_now_ns();
    let trace_req = req.trace.unwrap_or_default();
    let action = if req.action.is_empty() {
        "status"
    } else {
        req.action.as_str()
    };

    match action {
        "start" => {
            let filter = match build_trace_filter(guard, &trace_req) {
                Ok(f) => f,
                Err(e) => {
                    response.ok = false;
                    response.error = e;
                    return;
                }
            };
            let cfg = TraceSessionConfig {
                filter,
                max_packets: trace_req.max_packets,
                timeout_secs: trace_req.timeout_secs,
            };
            guard.afxdp.observability.arm_trace(cfg, now_ns);
            attach_trace_snapshot(guard, now_ns, response);
        }
        "stop" => {
            guard.afxdp.observability.disarm_trace();
            attach_trace_snapshot(guard, now_ns, response);
        }
        "status" => {
            attach_trace_snapshot(guard, now_ns, response);
        }
        other => {
            response.ok = false;
            response.error = format!("unknown trace action {other:?}");
        }
    }
}

fn attach_trace_snapshot(guard: &ServerState, now_ns: u64, response: &mut ControlResponse) {
    let snap = guard.afxdp.observability.trace_snapshot(now_ns);
    let records = snap
        .records
        .into_iter()
        .map(|r| {
            let n = (r.stage_count as usize).min(r.stages.len());
            let stages = r.stages[..n]
                .iter()
                .map(|s| TraceStageWire {
                    stage: s.stage.as_str().to_string(),
                    outcome: s.outcome.as_str().to_string(),
                    detail_a: s.detail_a,
                    detail_b: s.detail_b,
                    detail_c: s.detail_c,
                    detail_ip: ip_bytes_to_string(s.detail_ip_family, &s.detail_ip),
                })
                .collect();
            TraceRecordWire {
                seq: r.seq,
                timestamp_ns: r.timestamp_ns,
                worker_id: r.worker_id,
                ingress_ifindex: r.ingress_ifindex,
                ingress_interface: interface_name_for_ifindex(guard, r.ingress_ifindex),
                ingress_queue: r.ingress_queue,
                vlan_id: r.vlan_id,
                ingress_zone: zone_name_by_id(guard, r.ingress_zone_id),
                egress_zone: zone_name_by_id(guard, r.egress_zone_id),
                protocol: r.protocol,
                pkt_len: r.pkt_len,
                src_ip: ip_bytes_to_string(r.addr_family, &r.src_ip),
                dst_ip: ip_bytes_to_string(r.addr_family, &r.dst_ip),
                src_port: r.src_port,
                dst_port: r.dst_port,
                nat_applied: r.nat_applied,
                nat_kind: nat_kind_label(r.nat_kind),
                nat_rule_id: r.nat_rule_id,
                nat_src_ip: if r.nat_applied {
                    let fam = if r.nat_src_addr_family != 0 {
                        r.nat_src_addr_family
                    } else {
                        r.addr_family
                    };
                    ip_bytes_to_string(fam, &r.nat_src_ip)
                } else {
                    String::new()
                },
                nat_dst_ip: if r.nat_applied {
                    let fam = if r.nat_dst_addr_family != 0 {
                        r.nat_dst_addr_family
                    } else {
                        r.addr_family
                    };
                    ip_bytes_to_string(fam, &r.nat_dst_ip)
                } else {
                    String::new()
                },
                nat_src_port: if r.nat_applied { r.nat_src_port } else { 0 },
                nat_dst_port: if r.nat_applied { r.nat_dst_port } else { 0 },
                session_hit: r.session_hit,
                session_id: r.session_id,
                policy_id: r.policy_id,
                fib_table_id: r.fib_table_id,
                fib_nexthop: ip_bytes_to_string(r.fib_nexthop_family, &r.fib_nexthop_ip),
                egress_ifindex: r.egress_ifindex,
                egress_interface: interface_name_for_ifindex(guard, r.egress_ifindex),
                egress_cos_queue: r.egress_cos_queue,
                verdict: r.verdict.as_str().to_string(),
                drop_reason: r.drop_reason.as_str().to_string(),
                stages,
            }
        })
        .collect();
    response.observability = Some(ObservabilityControlResponse {
        trace: Some(TraceControlResponse {
            session_id: snap.session_id,
            armed: snap.armed,
            max_packets: snap.max_packets,
            captured_packets: snap.captured_packets,
            remaining_ms: snap.remaining_ms,
            records,
        }),
        ..Default::default()
    });
}

pub(super) fn handle_profile(
    guard: &mut ServerState,
    req: Option<ObservabilityControlRequest>,
    response: &mut ControlResponse,
) {
    let Some(req) = req else {
        response.ok = false;
        response.error = "missing observability profile request".to_string();
        return;
    };
    let now_ns = monotonic_now_ns();
    let prof_req = req.profile.unwrap_or_default();
    let action = if req.action.is_empty() {
        "status"
    } else {
        req.action.as_str()
    };

    match action {
        "start" => {
            guard.afxdp.observability.arm_profile(
                prof_req.stride,
                prof_req.timeout_secs,
                prof_req.reset,
                now_ns,
            );
            attach_profile_snapshot(guard, now_ns, response);
        }
        "stop" => {
            guard.afxdp.observability.disarm_profile();
            attach_profile_snapshot(guard, now_ns, response);
        }
        "reset" => {
            guard.afxdp.observability.reset_profile();
            attach_profile_snapshot(guard, now_ns, response);
        }
        "status" => {
            attach_profile_snapshot(guard, now_ns, response);
        }
        other => {
            response.ok = false;
            response.error = format!("unknown profile action {other:?}");
        }
    }
}

fn attach_profile_snapshot(guard: &ServerState, now_ns: u64, response: &mut ControlResponse) {
    let snap = guard.afxdp.observability.profile_snapshot(now_ns);
    let stages = snap
        .stages
        .into_iter()
        .map(|s| ProfileStageWire {
            stage: s.stage.to_string(),
            calls: s.calls,
            packets: s.packets,
            raw_cycles: s.raw_cycles,
            corrected_cycles: s.corrected_cycles,
            cycles_per_pkt: s.cycles_per_pkt,
            ns_per_pkt: s.ns_per_pkt,
            cpu_share_pct: s.cpu_share_pct,
        })
        .collect();
    response.observability = Some(ObservabilityControlResponse {
        profile: Some(ProfileControlResponse {
            armed: snap.armed,
            generation: snap.generation,
            stride: snap.stride,
            clock_source: snap.clock_source,
            unit: snap.unit,
            tsc_ghz: snap.tsc_ghz,
            bracket_overhead_cycles: snap.bracket_overhead_cycles,
            remaining_ms: snap.remaining_ms,
            total_cycles_per_pkt: snap.total_cycles_per_pkt,
            total_ns_per_pkt: snap.total_ns_per_pkt,
            stages,
        }),
        ..Default::default()
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::InterfaceSnapshot;

    #[test]
    fn capture_interface_scope_preserves_vlan_unit_and_physical_parent_19697() {
        let rows = vec![
            InterfaceSnapshot {
                name: "ge-0/0/0".to_string(),
                linux_name: "ge-0-0-0".to_string(),
                ifindex: 5,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.10".to_string(),
                linux_name: "ge-0-0-0.10".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 10,
                parent_ifindex: 5,
                vlan_id: 10,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.20".to_string(),
                linux_name: "ge-0-0-0.20".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 20,
                parent_ifindex: 5,
                vlan_id: 20,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.100".to_string(),
                linux_name: "ge-0-0-0.100".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 100_001,
                parent_ifindex: 5,
                vlan_id: 100,
                inner_vlan_id: 200,
                outer_tpid: 0x88a8,
                ..Default::default()
            },
        ];

        // Named VLAN 10 unit keeps parent binding ifindex 5 (for raw AF_XDP RX)
        // AND sets VLAN filter outer_vid=10 so VLAN 20 siblings are excluded.
        let (ifindexes, vlan) =
            resolve_capture_interface_scope_from_rows(&rows, &[], "ge-0-0-0.10");
        assert!(ifindexes.contains(&10) && ifindexes.contains(&5));
        assert!(vlan.active);
        assert_eq!(vlan.outer_vid, 10);
        assert_eq!(vlan.inner_vid, 0);
        assert!(!vlan.accept_untagged);

        // Named QinQ unit captures exact (0x88a8, 100, 200) tuple.
        let (q_ifindexes, q_vlan) =
            resolve_capture_interface_scope_from_rows(&rows, &[], "ge-0/0/0.100");
        assert!(q_ifindexes.contains(&100_001) && q_ifindexes.contains(&5));
        assert!(q_vlan.active);
        assert_eq!(q_vlan.outer_vid, 100);
        assert_eq!(q_vlan.inner_vid, 200);
        assert_eq!(q_vlan.outer_tpid, 0x88a8);

        // Physical parent port leaves VLAN filter inactive so all child units pass.
        let (p_ifindexes, p_vlan) =
            resolve_capture_interface_scope_from_rows(&rows, &[], "ge-0-0-0");
        assert!(p_ifindexes.contains(&5));
        assert!(p_ifindexes.contains(&10));
        assert!(p_ifindexes.contains(&20));
        assert!(!p_vlan.active);
    }

    #[test]
    fn trace_physical_trunk_matches_all_children_independent_of_row_order_19698() {
        let base_first = vec![
            InterfaceSnapshot {
                name: "ge-0/0/0".to_string(),
                linux_name: "ge-0-0-0".to_string(),
                ifindex: 5,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.10".to_string(),
                linux_name: "ge-0-0-0.10".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 10,
                parent_ifindex: 5,
                vlan_id: 10,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.20".to_string(),
                linux_name: "ge-0-0-0.20".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 20,
                parent_ifindex: 5,
                vlan_id: 20,
                ..Default::default()
            },
        ];
        let mut children_first = base_first.clone();
        children_first.reverse();

        for rows in [&base_first, &children_first] {
            for query in ["ge-0/0/0", "ge-0-0-0"] {
                let (ifindexes, parent) = resolve_trace_interface_scope_from_rows(rows, &[], query);
                assert_eq!(parent, 5, "query={query}");
                assert!(
                    ifindexes.contains(&5) && ifindexes.contains(&10) && ifindexes.contains(&20)
                );

                let mut f = TraceFilter::default();
                f.ingress_parent_ifindex = parent;
                for (i, &idx) in ifindexes.iter().take(MAX_TRACE_IFINDEXES).enumerate() {
                    f.ingress_ifindexes[i] = idx;
                    f.ingress_ifindex_count = (i + 1) as u8;
                }
                assert!(f.matches_ingress_interface(5, 5), "untagged base");
                assert!(f.matches_ingress_interface(10, 5), "child VLAN 10");
                assert!(f.matches_ingress_interface(20, 5), "child VLAN 20");
                assert!(!f.matches_ingress_interface(99, 99), "unrelated interface");
            }

            // Child-scoped request matches ONLY that child unit, never parent or sibling.
            let (child_ifindexes, child_parent) =
                resolve_trace_interface_scope_from_rows(rows, &[], "ge-0/0/0.10");
            assert_eq!(child_parent, 0);
            assert_eq!(child_ifindexes, vec![10]);
            let mut cf = TraceFilter::default();
            cf.ingress_ifindexes[0] = 10;
            cf.ingress_ifindex_count = 1;
            assert!(cf.matches_ingress_interface(10, 5));
            assert!(!cf.matches_ingress_interface(20, 5));
            assert!(!cf.matches_ingress_interface(5, 5));
        }
    }

    #[test]
    fn capture_bvi_scope_and_name_use_bridge_domains_fallback_19812() {
        let mut snap = crate::protocol::ConfigSnapshot::default();
        snap.bridge_domains
            .push(crate::protocol::BridgeDomainSnapshot {
                name: "bd100".to_string(),
                routing_interface: "irb.100".to_string(),
                irb_ifindex: 60100,
                ..Default::default()
            });
        let guard = ServerState {
            status: crate::protocol::ProcessStatus::default(),
            snapshot: Some(snap),
            afxdp: crate::afxdp::Coordinator::new(),
            state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
            quarantined_after_panic: false,
            snapshot_policy_mismatch_total: 0,
        };

        let (ifindexes, vlan) = resolve_capture_interface_scope(&guard, "irb.100");
        assert_eq!(ifindexes, vec![60100]);
        assert!(!vlan.active);
        assert_eq!(interface_name_for_ifindex(&guard, 60100), "irb.100");

        let (missing_ifindexes, _) = resolve_capture_interface_scope(&guard, "irb.999");
        assert!(missing_ifindexes.is_empty());
    }

    #[test]
    fn trace_zone_selection_and_labels_preserve_full_u32_in_both_orders_19862() {
        use std::net::IpAddr;

        const DEPT96: u32 = 3_747_813_571; // low16 = 6339
        const DEPT772: u32 = 2_639_599_811; // low16 = 6339
        const DEPT5146: u32 = 4_065_525_760; // low16 = 0

        let zones_fwd = vec![
            crate::protocol::ZoneSnapshot {
                name: "dept96".to_string(),
                id: DEPT96,
                ..Default::default()
            },
            crate::protocol::ZoneSnapshot {
                name: "dept772".to_string(),
                id: DEPT772,
                ..Default::default()
            },
            crate::protocol::ZoneSnapshot {
                name: "dept5146".to_string(),
                id: DEPT5146,
                ..Default::default()
            },
        ];
        let mut zones_rev = zones_fwd.clone();
        zones_rev.reverse();

        for zones in [&zones_fwd, &zones_rev] {
            let mut snap = crate::protocol::ConfigSnapshot::default();
            snap.zones = zones.clone();
            let guard = ServerState {
                status: crate::protocol::ProcessStatus::default(),
                snapshot: Some(snap),
                afxdp: crate::afxdp::Coordinator::new(),
                state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
                quarantined_after_panic: false,
                snapshot_policy_mismatch_total: 0,
            };

            // Full-width lookup distinguishes dept96 vs dept772 and keeps dept5146 nonzero.
            assert_eq!(zone_id_by_name(&guard, "dept96"), Some(DEPT96));
            assert_eq!(zone_id_by_name(&guard, "dept772"), Some(DEPT772));
            assert_eq!(zone_id_by_name(&guard, "dept5146"), Some(DEPT5146));
            assert_eq!(zone_id_by_name(&guard, ""), Some(0));

            // Reverse name lookup labels each zone accurately regardless of snapshot order.
            assert_eq!(zone_name_by_id(&guard, DEPT96), "dept96");
            assert_eq!(zone_name_by_id(&guard, DEPT772), "dept772");
            assert_eq!(zone_name_by_id(&guard, DEPT5146), "dept5146");
            assert_eq!(zone_name_by_id(&guard, 0), "");

            // Build filters and verify exact selection & wire rendering via TraceHub.
            let mut req96 = crate::protocol::TraceControlRequest::default();
            req96.zone = "dept96".to_string();
            let f96 = build_trace_filter(&guard, &req96).expect("dept96 filter");
            assert_eq!(f96.ingress_zone_id, DEPT96);
            assert!(f96.matches(
                10,
                10,
                DEPT96,
                6,
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                1000,
                443,
            ));
            assert!(!f96.matches(
                11,
                11,
                DEPT772,
                6,
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                1000,
                443,
            ));

            let mut req5146 = crate::protocol::TraceControlRequest::default();
            req5146.zone = "dept5146".to_string();
            let f5146 = build_trace_filter(&guard, &req5146).expect("dept5146 filter");
            assert_eq!(f5146.ingress_zone_id, DEPT5146);
            assert!(f5146.matches(
                12,
                12,
                DEPT5146,
                6,
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                1000,
                443,
            ));
            assert!(
                !f5146.matches(
                    10,
                    10,
                    DEPT96,
                    6,
                    IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                    IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                    1000,
                    443,
                ),
                "dept5146 (low16=0) must never act as wildcard"
            );

            // Empty selector remains unrestricted match-all.
            let f_any = build_trace_filter(
                &guard,
                &crate::protocol::TraceControlRequest::default(),
            )
            .expect("empty zone filter");
            assert_eq!(f_any.ingress_zone_id, 0);
            for zid in [DEPT96, DEPT772, DEPT5146] {
                assert!(f_any.matches(
                    10,
                    10,
                    zid,
                    6,
                    IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                    IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                    1000,
                    443,
                ));
            }

            // End-to-end snapshot wire labels preserve distinct ingress/egress names.
            guard.afxdp.observability.arm_trace(
                TraceSessionConfig {
                    filter: f_any,
                    max_packets: 4,
                    timeout_secs: 30,
                },
                10_000_000_000,
            );
            let mut b = guard
                .afxdp
                .observability
                .maybe_start_trace_packet(
                    10_000_001_000,
                    0,
                    10,
                    10,
                    0,
                    0,
                    DEPT772,
                    6,
                    IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
                    IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                    1000,
                    443,
                    64,
                )
                .expect("trace packet");
            b.record_policy(
                crate::afxdp::trace::TraceStageOutcome::Permit,
                1,
                DEPT5146,
            );
            assert!(guard.afxdp.observability.commit_trace(b, 10_000_002_000));
            let mut resp = ControlResponse::default();
            attach_trace_snapshot(&guard, 10_000_003_000, &mut resp);
            let records = resp
                .observability
                .expect("observability")
                .trace
                .expect("trace")
                .records;
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].ingress_zone, "dept772");
            assert_eq!(records[0].egress_zone, "dept5146");
        }
    }

    #[test]
    fn trace_zone_id_lookup_prefers_named_zones_and_rejects_zero_19862() {
        const DEPT5146: u32 = 4_065_525_760; // low16 = 0
        const NAMED_ZERO_ID: u32 = 0x1357_9bdf;
        const NAMED_100_ID: u32 = 0x2468_ace0;

        // 1. Without a configured zone named "0", zone="0" fails closed (never wildcard).
        let mut snap_no_zero = crate::protocol::ConfigSnapshot::default();
        snap_no_zero.zones.push(crate::protocol::ZoneSnapshot {
            name: "100".to_string(),
            id: NAMED_100_ID,
            ..Default::default()
        });
        let guard_no_zero = ServerState {
            status: crate::protocol::ProcessStatus::default(),
            snapshot: Some(snap_no_zero),
            afxdp: crate::afxdp::Coordinator::new(),
            state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
            quarantined_after_panic: false,
            snapshot_policy_mismatch_total: 0,
        };
        assert_eq!(zone_id_by_name(&guard_no_zero, "0"), None);
        let mut req_zero = crate::protocol::TraceControlRequest::default();
        req_zero.zone = "0".to_string();
        assert!(
            build_trace_filter(&guard_no_zero, &req_zero).is_err(),
            "explicit zone=\"0\" must fail closed rather than acting as wildcard"
        );
        // Configured numeric-named zone "100" resolves to its StableZoneID, not raw 100.
        assert_eq!(zone_id_by_name(&guard_no_zero, "100"), Some(NAMED_100_ID));
        // Explicit nonzero numeric u32 ID string (including low16 == 0) still resolves.
        assert_eq!(
            zone_id_by_name(&guard_no_zero, &DEPT5146.to_string()),
            Some(DEPT5146)
        );
        assert_eq!(zone_id_by_name(&guard_no_zero, "42"), Some(42));
        // Empty selector remains the sole wildcard case.
        assert_eq!(zone_id_by_name(&guard_no_zero, ""), Some(0));

        // 2. Configured zone literally named "0" resolves to its nonzero StableZoneID.
        let mut snap_named_zero = crate::protocol::ConfigSnapshot::default();
        snap_named_zero.zones.push(crate::protocol::ZoneSnapshot {
            name: "0".to_string(),
            id: NAMED_ZERO_ID,
            ..Default::default()
        });
        let guard_named_zero = ServerState {
            status: crate::protocol::ProcessStatus::default(),
            snapshot: Some(snap_named_zero),
            afxdp: crate::afxdp::Coordinator::new(),
            state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
            quarantined_after_panic: false,
            snapshot_policy_mismatch_total: 0,
        };
        assert_eq!(
            zone_id_by_name(&guard_named_zero, "0"),
            Some(NAMED_ZERO_ID)
        );

        // 3. Configured zone named "0" with malformed id==0 fails closed (never falls through).
        let mut snap_bad_zero = crate::protocol::ConfigSnapshot::default();
        snap_bad_zero.zones.push(crate::protocol::ZoneSnapshot {
            name: "100".to_string(),
            id: 0,
            ..Default::default()
        });
        let guard_bad_zero = ServerState {
            status: crate::protocol::ProcessStatus::default(),
            snapshot: Some(snap_bad_zero),
            afxdp: crate::afxdp::Coordinator::new(),
            state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
            quarantined_after_panic: false,
            snapshot_policy_mismatch_total: 0,
        };
        assert_eq!(zone_id_by_name(&guard_bad_zero, "100"), None);
    }

    #[test]
    fn trace_and_capture_share_discovery_including_bridge_domain_irb_and_binding_fallback_19864() {
        let mut snap = crate::protocol::ConfigSnapshot::default();
        snap.interfaces = vec![
            InterfaceSnapshot {
                name: "ge-0/0/0.20".to_string(),
                linux_name: "ge-0-0-0.20".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 20,
                parent_ifindex: 5,
                vlan_id: 20,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0".to_string(),
                linux_name: "ge-0-0-0".to_string(),
                ifindex: 5,
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "ge-0/0/0.10".to_string(),
                linux_name: "ge-0-0-0.10".to_string(),
                parent_linux_name: "ge-0-0-0".to_string(),
                ifindex: 10,
                parent_ifindex: 5,
                vlan_id: 10,
                ..Default::default()
            },
        ];
        snap.bridge_domains
            .push(crate::protocol::BridgeDomainSnapshot {
                name: "bd100".to_string(),
                routing_interface: "irb.100".to_string(),
                irb_ifindex: 60100,
                ..Default::default()
            });
        let mut status = crate::protocol::ProcessStatus::default();
        status.bindings.push(crate::protocol::BindingStatus {
            interface: "ens9".to_string(),
            ifindex: 99,
            ..Default::default()
        });
        let guard = ServerState {
            status,
            snapshot: Some(snap),
            afxdp: crate::afxdp::Coordinator::new(),
            state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
            quarantined_after_panic: false,
            snapshot_policy_mismatch_total: 0,
        };

        // 1. Bridge-domain-only IRB resolves identically in both capture and trace,
        //    and `build_trace_filter` accepts its name and matches BVI-stamped packets.
        let (cap_irb, cap_irb_vlan) = resolve_capture_interface_scope(&guard, "irb.100");
        let (trace_irb, trace_irb_parent) = resolve_trace_interface_scope(&guard, "irb.100");
        assert_eq!(cap_irb, vec![60100]);
        assert!(!cap_irb_vlan.active);
        assert_eq!(trace_irb, vec![60100]);
        assert_eq!(trace_irb_parent, 0);

        let trace_req = TraceControlRequest {
            interface: "irb.100".to_string(),
            ..Default::default()
        };
        let trace_filter =
            build_trace_filter(&guard, &trace_req).expect("trace must accept bridge-domain IRB");
        assert!(trace_filter.matches_ingress_interface(60100, 5));
        assert!(!trace_filter.matches_ingress_interface(5, 5));
        assert!(!trace_filter.matches_ingress_interface(10, 5));

        // 2. Binding-only fallback works identically across both selectors.
        let (cap_bind, cap_bind_vlan) = resolve_capture_interface_scope(&guard, "ens9");
        let (trace_bind, trace_bind_parent) = resolve_trace_interface_scope(&guard, "ens9");
        assert_eq!(cap_bind, vec![99]);
        assert!(!cap_bind_vlan.active);
        assert_eq!(trace_bind, vec![99]);
        assert_eq!(trace_bind_parent, 99);

        // 3. Reversed/mixed row order + Junos/Linux aliases keep distinct consumer semantics:
        //    capture retains VLAN filter + parent binding; trace retains exact child (parent=0).
        for alias in ["ge-0/0/0.10", "ge-0-0-0.10"] {
            let (cap_c, cap_c_vlan) = resolve_capture_interface_scope(&guard, alias);
            assert!(cap_c.contains(&10) && cap_c.contains(&5));
            assert!(cap_c_vlan.active && cap_c_vlan.outer_vid == 10);

            let (tr_c, tr_c_parent) = resolve_trace_interface_scope(&guard, alias);
            assert_eq!(tr_c, vec![10]);
            assert_eq!(tr_c_parent, 0);
        }
        for alias in ["ge-0/0/0", "ge-0-0-0"] {
            let (cap_p, cap_p_vlan) = resolve_capture_interface_scope(&guard, alias);
            assert!(cap_p.contains(&5) && cap_p.contains(&10) && cap_p.contains(&20));
            assert!(!cap_p_vlan.active);

            let (tr_p, tr_p_parent) = resolve_trace_interface_scope(&guard, alias);
            assert_eq!(tr_p_parent, 5);
            assert!(tr_p.contains(&5) && tr_p.contains(&10) && tr_p.contains(&20));
        }
    }
}
