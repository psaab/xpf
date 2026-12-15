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
    response.pcp_unpinned =
        guard
            .afxdp
            .pcp_unpin(&req.pool_name, key, req.nonce, req.expected_incarnation);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SourceNATRuleSnapshot;
    use crate::afxdp::Coordinator;
    use crate::nat::parse_source_nat_rules;

    fn ok_resp() -> ControlResponse {
        ControlResponse {
            ok: true,
            ..Default::default()
        }
    }

    fn state_with_shared_pool_rules() -> ServerState {
        let mut coord = Coordinator::new();
        let snaps = vec![
            SourceNATRuleSnapshot {
                rule_set: "rs-a".into(),
                name: "r-shared".into(),
                from_zone: "trust".into(),
                to_zone: "wan-a".into(),
                pool_name: "shared-pool".into(),
                pool_addresses: vec!["203.0.113.10/32".into()],
                port_low: 20000,
                port_high: 20031,
                ..Default::default()
            },
            SourceNATRuleSnapshot {
                rule_set: "rs-b".into(),
                name: "r-shared".into(),
                from_zone: "trust".into(),
                to_zone: "wan-b".into(),
                pool_name: "shared-pool".into(),
                pool_addresses: vec!["203.0.113.10/32".into()],
                port_low: 20000,
                port_high: 20031,
                ..Default::default()
            },
        ];
        coord.install_test_source_nat_rules(parse_source_nat_rules(&snaps));
        ServerState {
            status: crate::ProcessStatus::default(),
            snapshot: None,
            afxdp: coord,
            state_writer: std::sync::Arc::new(crate::state_writer::StateWriter::new()),
            quarantined_after_panic: false,
            snapshot_policy_mismatch_total: 0,
        }
    }

    #[test]
    fn pcp_handlers_wire_plumbing_peer_rule_incarnation_and_rejects() {
        let mut state = state_with_shared_pool_rules();

        // Half-specified remote endpoint must be rejected on pin, unpin, and sync_import.
        let mut bad_pin_resp = ok_resp();
        pin(
            &mut state,
            Some(PcpPinControlRequest {
                pool_name: "shared-pool".into(),
                rule_name: "rs-b/r-shared".into(),
                protocol: 17,
                internal_ip: "100.64.0.10".into(),
                internal_port: 5060,
                remote_ip: "198.51.100.20".into(),
                remote_port: 0,
                lifetime_sec: 300,
                nonce: [3; 12],
                opcode: 2,
                ..Default::default()
            }),
            &mut bad_pin_resp,
        );
        assert!(!bad_pin_resp.ok);

        let mut bad_unpin_resp = ok_resp();
        unpin(
            &mut state,
            Some(PcpUnpinControlRequest {
                pool_name: "shared-pool".into(),
                protocol: 17,
                internal_ip: "100.64.0.10".into(),
                internal_port: 5060,
                remote_ip: "".into(),
                remote_port: 443,
                ..Default::default()
            }),
            &mut bad_unpin_resp,
        );
        assert!(!bad_unpin_resp.ok);

        let mut bad_import_resp = ok_resp();
        sync_import(
            &mut state,
            &[PcpSyncWire {
                pool_name: "shared-pool".into(),
                rule_name: "rs-b/r-shared".into(),
                protocol: 17,
                internal_ip: "100.64.0.10".into(),
                internal_port: 5060,
                remote_ip: "198.51.100.20".into(),
                remote_port: 0,
                translated_ip: "203.0.113.10".into(),
                translated_port: 20001,
                nonce: [3; 12],
                opcode: 2,
                remaining_ns: 60 * NS_PER_SEC,
                ..Default::default()
            }],
            &mut bad_import_resp,
        );
        assert!(!bad_import_resp.ok);

        // Valid PEER pin bound to rs-b/r-shared succeeds and exports rule_name + remote.
        let mut pin_resp = ok_resp();
        pin(
            &mut state,
            Some(PcpPinControlRequest {
                pool_name: "shared-pool".into(),
                rule_name: "rs-b/r-shared".into(),
                protocol: 17,
                internal_ip: "100.64.0.10".into(),
                internal_port: 5060,
                remote_ip: "198.51.100.20".into(),
                remote_port: 443,
                lifetime_sec: 300,
                nonce: [3; 12],
                opcode: 2,
                ..Default::default()
            }),
            &mut pin_resp,
        );
        assert!(pin_resp.ok);
        let grant = pin_resp.pcp_pin_result.expect("pin result");
        assert_eq!(grant.status, "ok");
        assert_ne!(grant.incarnation, 0);

        let mut export_resp = ok_resp();
        sync_export(&mut state, &mut export_resp);
        assert_eq!(export_resp.pcp_sync_leases.len(), 1);
        let exported = &export_resp.pcp_sync_leases[0];
        assert_eq!(exported.rule_name, "rs-b/r-shared");
        assert_eq!(exported.remote_ip, "198.51.100.20");
        assert_eq!(exported.remote_port, 443);

        // Unpin with mismatched expected_incarnation fails; matching incarnation succeeds.
        let mut wrong_inc = ok_resp();
        unpin(
            &mut state,
            Some(PcpUnpinControlRequest {
                pool_name: "shared-pool".into(),
                protocol: 17,
                internal_ip: "100.64.0.10".into(),
                internal_port: 5060,
                remote_ip: "198.51.100.20".into(),
                remote_port: 443,
                nonce: Some([3; 12]),
                expected_incarnation: Some(grant.incarnation + 99),
                ..Default::default()
            }),
            &mut wrong_inc,
        );
        assert!(wrong_inc.ok && !wrong_inc.pcp_unpinned);

        let mut right_inc = ok_resp();
        unpin(
            &mut state,
            Some(PcpUnpinControlRequest {
                pool_name: "shared-pool".into(),
                protocol: 17,
                internal_ip: "100.64.0.10".into(),
                internal_port: 5060,
                remote_ip: "198.51.100.20".into(),
                remote_port: 443,
                nonce: Some([3; 12]),
                expected_incarnation: Some(grant.incarnation),
                ..Default::default()
            }),
            &mut right_inc,
        );
        assert!(right_inc.ok && right_inc.pcp_unpinned);

        // sync_import restores the exported lease cleanly onto a fresh standby.
        let mut standby = state_with_shared_pool_rules();
        let mut imp_resp = ok_resp();
        sync_import(&mut standby, &export_resp.pcp_sync_leases, &mut imp_resp);
        assert!(imp_resp.ok);
        assert_eq!(imp_resp.pcp_sync_imported, 1);
    }
}
