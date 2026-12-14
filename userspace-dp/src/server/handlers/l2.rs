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

pub(super) fn vxlan_vteps(guard: &ServerState, response: &mut ControlResponse) {
    response.vxlan_vteps = guard.afxdp.snapshot_vxlan_vteps();
}

pub(super) fn evpn_database(
    guard: &ServerState,
    bd_filter: Option<&str>,
    response: &mut ControlResponse,
) {
    response.evpn_entries = guard.afxdp.snapshot_evpn_database(bd_filter);
}

pub(super) fn sync_evpn_fdb(
    guard: &ServerState,
    domains: &[crate::protocol::EvpnDomainSyncSnapshot],
) {
    guard.afxdp.sync_evpn_fdb(domains);
}

pub(super) fn export_local_fdb(
    guard: &ServerState,
    bd_filter: Option<&str>,
    limit: u32,
    response: &mut ControlResponse,
) {
    let (macs, truncated) = guard.afxdp.export_local_evpn_fdb(bd_filter, limit);
    response.evpn_local_macs = macs;
    response.evpn_local_macs_truncated = truncated;
}
