//! Control-socket handlers for live Maglev L4 load-balancer sync (`sync_lb`)
//! and statistics queries (`lb_stats`).

use crate::protocol::{ControlResponse, LbStatsWire, LbSyncRequest};
use crate::server::ServerState;

pub(super) fn sync(
    guard: &mut ServerState,
    req: Option<LbSyncRequest>,
    response: &mut ControlResponse,
) {
    let Some(sync_req) = req else {
        response.ok = false;
        response.error = "missing lb_sync payload".to_string();
        return;
    };
    match sync_req.to_program() {
        Ok(program) => {
            guard.afxdp.lb.update_program(program);
        }
        Err(err) => {
            response.ok = false;
            response.error = err;
        }
    }
}

pub(super) fn stats(guard: &ServerState, response: &mut ControlResponse) {
    let snap = guard.afxdp.lb.stats();
    response.lb_stats = Some(LbStatsWire::from(snap));
}
