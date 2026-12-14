//! Control-socket handler for live incremental MPLS LFIB updates (`sync_mpls_routes`, #19810).

use crate::protocol::MplsLabelRouteSnapshot;
use crate::server::ServerState;

pub(super) fn sync_mpls_routes(guard: &mut ServerState, routes: &[MplsLabelRouteSnapshot]) {
    guard
        .afxdp
        .sync_mpls_routes(guard.snapshot.as_ref(), routes);
}
