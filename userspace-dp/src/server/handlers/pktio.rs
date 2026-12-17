//! Control-socket handlers for live pluggable `PktIo` runtime configuration
//! (`sync_pktio`), raw L2 injection (`pktio_inject_l2`), and observability
//! (`pktio_status`) (#19808).

use crate::protocol::{ControlResponse, PktIoInjectL2Request, PktIoStatusWire, PktIoSyncRequest};
use crate::server::ServerState;

pub(super) fn sync(
    guard: &mut ServerState,
    req: Option<PktIoSyncRequest>,
    response: &mut ControlResponse,
) {
    let Some(sync_req) = req else {
        response.ok = false;
        response.error = "missing pktio_sync payload".to_string();
        return;
    };
    match sync_req.to_runtime_configs() {
        Ok((ports, bonds)) => {
            if let Err(err) = guard.afxdp.pktio.apply_config(
                ports,
                bonds,
                sync_req.gso_enabled,
                sync_req.tunnel_gro_enabled,
                sync_req.tunnel_gro_max_flows,
            ) {
                response.ok = false;
                response.error = err;
                return;
            }
            crate::pktio::runtime::PktIoRuntime::ensure_lacp_ticker(&guard.afxdp.pktio);
            response.pktio_status =
                Some(PktIoStatusWire::from(guard.afxdp.pktio.status_snapshot()));
        }
        Err(err) => {
            response.ok = false;
            response.error = err;
        }
    }
}

pub(super) fn status(guard: &ServerState, response: &mut ControlResponse) {
    if guard.afxdp.pktio.has_bonds() {
        let _ = guard
            .afxdp
            .pktio
            .tick_lacp(crate::afxdp::monotonic_nanos());
    }
    response.pktio_status = Some(PktIoStatusWire::from(guard.afxdp.pktio.status_snapshot()));
}

/// Transmits an exact L2 Ethernet frame (e.g. from pkg/lcp TAP mirror) out
/// `req.port_id` without triggering control-plane state-file persistence.
pub(super) fn inject_l2(
    guard: &ServerState,
    req: Option<PktIoInjectL2Request>,
    response: &mut ControlResponse,
) {
    let Some(inject_req) = req else {
        response.ok = false;
        response.error = "missing pktio_inject_l2 payload".to_string();
        return;
    };
    let bytes = match inject_req.decode_frame_bytes() {
        Ok(b) => b,
        Err(err) => {
            response.ok = false;
            response.error = err;
            return;
        }
    };
    if let Err(err) = guard.afxdp.pktio.inject_raw_l2(inject_req.port_id, &bytes) {
        response.ok = false;
        response.error = err.to_string();
    }
}
