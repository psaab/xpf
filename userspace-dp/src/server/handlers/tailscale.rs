//! Control-socket handlers for native Tailscale dataplane termination (#19578):
//! `tailscale_claim`, `tailscale_sync_peers`, `tailscale_drain_punt`,
//! `tailscale_inject_derp`, and `tailscale_status`.
//!
//! All handlers run OFF the global `ServerState` mutex by cloning
//! `Arc<TailscaleRuntime>` in a nanosecond critical section so thread joins
//! (`apply_claim`), peer reconciliation, punt hex encoding, and DERP injection
//! can never stall or deadlock `ServerState` (#19608, #19620).

use std::sync::Arc;

use crate::afxdp::tailscale::TailscaleRuntime;
use crate::protocol::{ControlResponse, TailscaleControlRequest, TailscaleControlResponse};

pub(super) fn claim_off_lock(
    ts: &Arc<TailscaleRuntime>,
    req: Option<TailscaleControlRequest>,
    response: &mut ControlResponse,
) {
    let Some(claim_req) = req.and_then(|r| r.claim) else {
        response.ok = false;
        response.error = "tailscale_claim: missing tailscale.claim payload".into();
        return;
    };
    match ts.apply_claim(&claim_req) {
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

pub(super) fn sync_peers_off_lock(
    ts: &Arc<TailscaleRuntime>,
    req: Option<TailscaleControlRequest>,
    response: &mut ControlResponse,
) {
    let Some(sync_req) = req.and_then(|r| r.peer_sync) else {
        response.ok = false;
        response.error = "tailscale_sync_peers: missing tailscale.peer_sync payload".into();
        return;
    };
    match ts.sync_peers(&sync_req) {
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

pub(super) fn inject_derp_off_lock(
    ts: &Arc<TailscaleRuntime>,
    req: Option<TailscaleControlRequest>,
    response: &mut ControlResponse,
) {
    let Some(inject_req) = req.and_then(|r| r.derp_inject) else {
        response.ok = false;
        response.error = "tailscale_inject_derp: missing tailscale.derp_inject payload".into();
        return;
    };
    match ts.inject_derp_payload(&inject_req) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{TailscaleClaimRequest, TailscalePeerSyncRequest, TailscalePeerWire};

    #[test]
    fn drain_punt_off_lock_returns_compact_summary_while_status_returns_peers_19620() {
        let ts = Arc::new(TailscaleRuntime::default());
        let mut resp = ControlResponse::default();
        claim_off_lock(
            &ts,
            Some(TailscaleControlRequest {
                claim: Some(TailscaleClaimRequest {
                    interface: "ts0".into(),
                    listen_port: 41641,
                    ha_active: true,
                    tailscale_local_privkey_hex: "11".repeat(32).into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            &mut resp,
        );
        assert!(resp.ok, "claim_off_lock failed: {}", resp.error);

        let mut sync_resp = ControlResponse::default();
        sync_peers_off_lock(
            &ts,
            Some(TailscaleControlRequest {
                peer_sync: Some(TailscalePeerSyncRequest {
                    interface: "ts0".into(),
                    peers: vec![TailscalePeerWire {
                        public_key_hex: "22".repeat(32),
                        allowed_ips: vec!["100.64.0.2/32".into()],
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            }),
            &mut sync_resp,
        );
        assert!(
            sync_resp.ok,
            "sync_peers_off_lock failed: {}",
            sync_resp.error
        );

        let mut drain_resp = ControlResponse::default();
        drain_punt_off_lock(
            &ts,
            Some(&TailscaleControlRequest {
                max_punt_drain: 64,
                ..Default::default()
            }),
            &mut drain_resp,
        );
        assert!(drain_resp.ok);
        let drain_st = drain_resp.tailscale.unwrap().status.unwrap();
        assert_eq!(drain_st.peer_count, 1);
        assert!(
            drain_st.peers.is_empty(),
            "drain_punt_off_lock must return O(1) summary without peer rows"
        );

        let mut status_resp = ControlResponse::default();
        status_off_lock(&ts, &mut status_resp);
        assert!(status_resp.ok);
        let full_st = status_resp.tailscale.unwrap().status.unwrap();
        assert_eq!(full_st.peer_count, 1);
        assert_eq!(full_st.peers.len(), 1);
    }
}
