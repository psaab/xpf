//! Control-socket handlers for RFC 6887 PCP dataplane pinning (`pcp_pin`,
//! `pcp_unpin`, `pcp_sync_export`, `pcp_sync_import`) (#19582).

use super::super::ServerState;
use crate::ControlResponse;
use crate::nat::{PcpFilter, PcpPinError, PcpPinRequest, PcpSyncRecord, PersistentSourceKey};
use crate::protocol::{
    PcpFilterWire, PcpPinControlRequest, PcpPinControlResponse, PcpSyncWire, PcpUnpinControlRequest,
};
use std::net::IpAddr;

const NS_PER_SEC: u64 = 1_000_000_000;

fn parse_remote_endpoint(
    remote_ip: &str,
    remote_port: u16,
) -> Result<Option<(IpAddr, u16)>, &'static str> {
    if remote_ip.is_empty() && remote_port == 0 {
        return Ok(None);
    }
    if remote_ip.is_empty() || remote_port == 0 {
        return Err("remote_ip and remote_port must both be set when scoping a PEER mapping");
    }
    let ip: IpAddr = remote_ip.parse().map_err(|_| "invalid remote_ip")?;
    Ok(Some((ip, remote_port)))
}

fn parse_filters(wire: &[PcpFilterWire]) -> Option<Vec<PcpFilter>> {
    let mut out = Vec::with_capacity(wire.len());
    for f in wire {
        let ip: IpAddr = f.remote_ip.parse().ok()?;
        let max_len = if ip.is_ipv4() { 32 } else { 128 };
        if f.prefix_len > max_len {
            return None;
        }
        out.push(PcpFilter {
            remote_ip: ip,
            prefix_len: f.prefix_len,
            remote_port: f.remote_port,
        });
    }
    Some(out)
}

fn filters_to_wire(filters: &[PcpFilter]) -> Vec<PcpFilterWire> {
    filters
        .iter()
        .map(|f| PcpFilterWire {
            remote_ip: f.remote_ip.to_string(),
            prefix_len: f.prefix_len,
            remote_port: f.remote_port,
        })
        .collect()
}

fn err_status_str(err: PcpPinError) -> &'static str {
    match err {
        PcpPinError::CannotProvideExternal => "cannot_provide_external",
        PcpPinError::QuotaExceeded => "quota",
        PcpPinError::NoResources => "no_resources",
        PcpPinError::AlreadyPinned => "busy",
        PcpPinError::InvalidRequest => "invalid",
    }
}

pub(super) fn pin(
    guard: &mut ServerState,
    req: Option<PcpPinControlRequest>,
    response: &mut ControlResponse,
) {
    let Some(req) = req else {
        response.ok = false;
        response.error = "pcp_pin requires pcp_pin payload".to_string();
        return;
    };
    let Ok(internal_ip) = req.internal_ip.parse::<IpAddr>() else {
        response.ok = false;
        response.error = format!("pcp_pin: invalid internal_ip {:?}", req.internal_ip);
        return;
    };
    let suggested_ip = if req.suggested_ip.is_empty() {
        None
    } else {
        match req.suggested_ip.parse::<IpAddr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                response.ok = false;
                response.error = format!("pcp_pin: invalid suggested_ip {:?}", req.suggested_ip);
                return;
            }
        }
    };
    let remote = match parse_remote_endpoint(&req.remote_ip, req.remote_port) {
        Ok(r) => r,
        Err(msg) => {
            response.ok = false;
            response.error = format!("pcp_pin: {msg}");
            return;
        }
    };
    let Some(filters) = parse_filters(&req.filters) else {
        response.ok = false;
        response.error = "pcp_pin: invalid filter list".to_string();
        return;
    };
    let pin_req = PcpPinRequest {
        protocol: req.protocol,
        internal_ip,
        internal_port: req.internal_port,
        routing_scope: req.routing_scope,
        remote,
        suggested_ip,
        suggested_port: req.suggested_port,
        prefer_failure: req.prefer_failure,
        lifetime_ns: (req.lifetime_sec as u64).saturating_mul(NS_PER_SEC),
        nonce: req.nonce,
        opcode: req.opcode,
        filters,
    };
    match guard
        .afxdp
        .pcp_pin(&req.pool_name, &req.rule_name, &pin_req)
    {
        Ok((pool_name, grant)) => {
            response.pcp_pin_result = Some(PcpPinControlResponse {
                status: "ok".to_string(),
                pool_name,
                external_ip: grant.translated_ip.to_string(),
                external_port: grant.translated_port,
                created: grant.created,
                incarnation: grant.incarnation,
            });
        }
        Err(PcpPinError::InvalidRequest) => {
            response.ok = false;
            response.error = "pcp_pin: invalid request parameters".to_string();
        }
        Err(err) => {
            response.pcp_pin_result = Some(PcpPinControlResponse {
                status: err_status_str(err).to_string(),
                ..Default::default()
            });
        }
    }
}

pub(super) fn unpin(
    guard: &mut ServerState,
    req: Option<PcpUnpinControlRequest>,
    response: &mut ControlResponse,
) {
    let Some(req) = req else {
        response.ok = false;
        response.error = "pcp_unpin requires pcp_unpin payload".to_string();
        return;
    };
    let Ok(internal_ip) = req.internal_ip.parse::<IpAddr>() else {
        response.ok = false;
        response.error = format!("pcp_unpin: invalid internal_ip {:?}", req.internal_ip);
        return;
    };
    let remote = match parse_remote_endpoint(&req.remote_ip, req.remote_port) {
        Ok(r) => r,
        Err(msg) => {
            response.ok = false;
            response.error = format!("pcp_unpin: {msg}");
            return;
        }
    };
    let key = PersistentSourceKey {
        protocol: req.protocol,
        src_ip: internal_ip,
        src_port: req.internal_port,
        routing_scope: req.routing_scope,
        remote,
    };
    response.pcp_unpinned = guard.afxdp.pcp_unpin(&req.pool_name, key, req.nonce);
}

pub(super) fn sync_export(guard: &mut ServerState, response: &mut ControlResponse) {
    response.pcp_sync_leases = guard
        .afxdp
        .export_pcp_leases()
        .into_iter()
        .map(|(pool_name, rec)| {
            let (remote_ip, remote_port) = match rec.remote {
                Some((ip, port)) => (ip.to_string(), port),
                None => (String::new(), 0),
            };
            PcpSyncWire {
                pool_name,
                rule_name: rec.rule_name,
                protocol: rec.protocol,
                internal_ip: rec.internal_ip.to_string(),
                internal_port: rec.internal_port,
                routing_scope: rec.routing_scope,
                remote_ip,
                remote_port,
                translated_ip: rec.translated_ip.to_string(),
                translated_port: rec.translated_port,
                nonce: rec.nonce,
                opcode: rec.opcode,
                filters: filters_to_wire(&rec.filters),
                remaining_ns: rec.remaining_ns,
            }
        })
        .collect();
}

pub(super) fn sync_import(
    guard: &mut ServerState,
    wire: &[PcpSyncWire],
    response: &mut ControlResponse,
) {
    let mut records = Vec::with_capacity(wire.len());
    for (idx, w) in wire.iter().enumerate() {
        let (Ok(internal_ip), Ok(translated_ip)) = (
            w.internal_ip.parse::<IpAddr>(),
            w.translated_ip.parse::<IpAddr>(),
        ) else {
            response.ok = false;
            response.error = format!("pcp_sync_import: invalid IP at index {idx}");
            return;
        };
        let remote = match parse_remote_endpoint(&w.remote_ip, w.remote_port) {
            Ok(r) => r,
            Err(msg) => {
                response.ok = false;
                response.error = format!("pcp_sync_import: {msg} at index {idx}");
                return;
            }
        };
        let Some(filters) = parse_filters(&w.filters) else {
            response.ok = false;
            response.error = format!("pcp_sync_import: invalid filter list at index {idx}");
            return;
        };
        records.push((
            w.pool_name.clone(),
            PcpSyncRecord {
                rule_name: w.rule_name.clone(),
                protocol: w.protocol,
                internal_ip,
                internal_port: w.internal_port,
                routing_scope: w.routing_scope,
                remote,
                translated_ip,
                translated_port: w.translated_port,
                nonce: w.nonce,
                opcode: w.opcode,
                filters,
                remaining_ns: w.remaining_ns,
            },
        ));
    }
    response.pcp_sync_imported = guard.afxdp.import_pcp_leases(&records);
}
