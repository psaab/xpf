//! Control-socket handlers for native Tailscale dataplane termination (#19578):
//! `tailscale_claim`, `tailscale_sync_peers`, `tailscale_drain_punt`, `tailscale_status`.

use std::sync::Arc;

use super::super::state::ServerState;
use crate::afxdp::tailscale::TailscaleRuntime;
use crate::protocol::{ControlResponse, TailscaleControlRequest, TailscaleControlResponse};

pub(super) fn claim(
    guard: &mut ServerState,
    req: Option<TailscaleControlRequest>,
    response: &mut ControlResponse,
) {
    let Some(claim_req) = req.and_then(|r| r.claim) else {
        response.ok = false;
        response.error = "tailscale_claim: missing tailscale.claim payload".into();
        return;
    };
    match guard.afxdp.tailscale.apply_claim(&claim_req) {
        Ok(status) => {
            response.ok = true;
            response.tailscale = Some(TailscaleControlResponse {
                status: Some(status),
                punted: Vec::new(),
            });
        }
        Err(err) => {
            response.ok = false;
            response.error = err;
        }
    }
}

pub(super) fn sync_peers(
    guard: &mut ServerState,
    req: Option<TailscaleControlRequest>,
    response: &mut ControlResponse,
) {
    let Some(sync_req) = req.and_then(|r| r.peer_sync) else {
        response.ok = false;
        response.error = "tailscale_sync_peers: missing tailscale.peer_sync payload".into();
        return;
    };
    match guard.afxdp.tailscale.sync_peers(&sync_req) {
        Ok(status) => {
            response.ok = true;
            response.tailscale = Some(TailscaleControlResponse {
                status: Some(status),
                punted: Vec::new(),
            });
        }
        Err(err) => {
            response.ok = false;
            response.error = err;
        }
    }
}

/// Off-lock drain handler: `TailscaleRuntime` is cloned under a nanosecond lock
/// acquisition so heavy punt-batch hex encoding and status snapshot building
/// never hold the global `ServerState` mutex.
pub(super) fn drain_punt_off_lock(
    ts: &Arc<TailscaleRuntime>,
    req: Option<&TailscaleControlRequest>,
    response: &mut ControlResponse,
) {
    let max = req.map(|r| r.max_punt_drain as usize).unwrap_or(256);
    let punted = ts.drain_punted(max);
    // Return O(1) compact counters without serializing/sorting every peer row
    // on routine idle punt polls; full peer rows are served by status_off_lock (#19620).
    let status = ts.status_summary();
    response.ok = true;
    response.tailscale = Some(TailscaleControlResponse {
        status: Some(status),
        punted,
    });
}

/// Off-lock status handler: never holds the global `ServerState` mutex.
pub(super) fn status_off_lock(ts: &Arc<TailscaleRuntime>, response: &mut ControlResponse) {
    response.ok = true;
    response.tailscale = Some(TailscaleControlResponse {
        status: Some(ts.status()),
        punted: Vec::new(),
    });
}
