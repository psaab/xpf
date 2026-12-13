//! Control-socket handlers for userspace L2 bridge domains & MAC tables (#19575).

use crate::protocol::ControlResponse;
use crate::server::ServerState;

pub(super) fn bridge_mac_table(
    guard: &ServerState,
    bd_filter: Option<&str>,
    response: &mut ControlResponse,
) {
    response.bridge_macs = guard.afxdp.snapshot_bridge_mac_table(bd_filter);
}

pub(super) fn clear_bridge_mac_table(
    guard: &ServerState,
    bd_filter: Option<&str>,
    response: &mut ControlResponse,
) {
    response.cleared_bridge_macs = guard.afxdp.clear_bridge_mac_table(bd_filter);
}

pub(super) fn bridge_domains(
    guard: &ServerState,
    bd_filter: Option<&str>,
    response: &mut ControlResponse,
) {
    response.bridge_domains = guard.afxdp.snapshot_bridge_domains(bd_filter);
}
