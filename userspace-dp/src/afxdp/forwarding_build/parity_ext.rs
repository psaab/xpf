//! Forwarding-state population for #19587 parity extensions:
//!   - Stacked 802.1ad QinQ ingress `(bind_ifindex, outer_vlan, inner_vlan) -> logical_ifindex`
//!     and egress `logical_ifindex -> QinqEgressTag` tables.
//!   - Paired virtual loopback / logical-tunnel (`lt-*`) peer descriptors and
//!     automatic permanent peer-MAC neighbor installation so inter-VRF traffic
//!     traverses `lt-*` pairs inside userspace-dp with zero kernel `veth`
//!     transitions and zero ARP/NS probes.
//!   - Carry-over of per-tunnel `Arc<GreSequenceState>` across config reloads
//!     keyed by `(id, source, destination, key)` while the tunnel remains up.

use super::super::*;
use crate::ConfigSnapshot;
use std::collections::HashMap;

pub(super) fn populate_parity_extensions(
    snapshot: &ConfigSnapshot,
    state: &mut ForwardingState,
    previous: Option<&ForwardingState>,
) {
    carry_over_gre_seq_states(state, previous);
    populate_qinq_maps(snapshot, state);
    populate_loopback_peers(snapshot, state);
    populate_vrrp_parity(snapshot, state);
}

/// Populate per-ifindex RFC VRRP virtual MAC bitsets (`vrrp_vmacs_by_ifindex`)
/// and non-owner `no-accept-data` VIP sets (`vrrp_no_accept_v4`/`v6`) from
/// `InterfaceSnapshot` (#20933).
fn populate_vrrp_parity(snapshot: &ConfigSnapshot, state: &mut ForwardingState) {
    for iface in &snapshot.interfaces {
        if iface.admin_disabled {
            continue;
        }
        if iface.ifindex > 0 && !iface.vrrp_virtual_macs.is_empty() {
            let mut set = crate::afxdp::types::VrrpVmacSet::default();
            for raw in &iface.vrrp_virtual_macs {
                if let Some(mac) = parse_mac(raw) {
                    set.insert_mac(mac);
                }
            }
            if !set.is_empty() {
                state
                    .parity
                    .vrrp_vmacs_by_ifindex
                    .entry(iface.ifindex)
                    .and_modify(|existing| existing.union_with(&set))
                    .or_insert(set);
            }
        }
        if !iface.vrrp_no_accept_ips.is_empty() {
            let rd = crate::afxdp::forwarding::ingress_routing_domain_with_logical(
                state,
                iface.ifindex,
                None,
            );
            for raw_ip in &iface.vrrp_no_accept_ips {
                let ip_opt = raw_ip
                    .parse::<IpAddr>()
                    .ok()
                    .or_else(|| raw_ip.parse::<ipnet::IpNet>().ok().map(|n| n.addr()));
                match ip_opt {
                    Some(IpAddr::V4(v4)) => {
                        state.parity.vrrp_no_accept_v4.insert((rd, v4));
                    }
                    Some(IpAddr::V6(v6)) => {
                        state.parity.vrrp_no_accept_v6.insert((rd, v6));
                    }
                    None => {}
                }
            }
        }
    }
    // #20934: enforce BridgeVrrpGroupSnapshot.accept_data == false scoped to
    // the BVI's routing domain (including RFC 9568 auto-derived IPv6 vLL).
    for bd in &snapshot.bridge_domains {
        if bd.irb_ifindex <= 0 || bd.vrrp_groups.is_empty() {
            continue;
        }
        let rd = crate::afxdp::forwarding::ingress_routing_domain_with_logical(
            state,
            bd.irb_ifindex,
            None,
        );
        for vg in &bd.vrrp_groups {
            if vg.accept_data {
                continue;
            }
            for raw_ip in &vg.vips {
                let ip_opt = raw_ip
                    .parse::<IpAddr>()
                    .ok()
                    .or_else(|| raw_ip.parse::<ipnet::IpNet>().ok().map(|n| n.addr()));
                match ip_opt {
                    Some(IpAddr::V4(v4)) => {
                        state.parity.vrrp_no_accept_v4.insert((rd, v4));
                    }
                    Some(IpAddr::V6(v6)) => {
                        state.parity.vrrp_no_accept_v6.insert((rd, v6));
                    }
                    None => {}
                }
            }
            if vg.is_ipv6 && vg.vrid != 0 {
                let vll = Ipv6Addr::from([
                    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x00, 0x5e, 0xff, 0xfe, 0x00, 0x02,
                    vg.vrid,
                ]);
                state.parity.vrrp_no_accept_v6.insert((rd, vll));
            }
        }
    }
}

/// Carry over `Arc<GreSequenceState>` across reloads, tunnel link flaps, and
/// tunnel ID renumbering whenever `(outer_family, source, destination, key)`
/// matches (#20100). A remote RFC 2890 / Linux `ip_gre` `iseq` receiver retains
/// its expected `i_seqno` across local link flaps, so resetting TX seq to 0
/// blackholes the tunnel until the counter catches up.
fn carry_over_gre_seq_states(state: &mut ForwardingState, previous: Option<&ForwardingState>) {
    let Some(prev) = previous else {
        crate::afxdp::gre_seq_tx::rebuild_gre_seq_tx_index(state);
        return;
    };
    let mut carried: Vec<(u16, crate::afxdp::types::GreSeqIdentity, Arc<crate::afxdp::types::GreSequenceState>)> =
        Vec::new();
    for (&id, new_ep) in &state.tunnel_endpoints {
        if new_ep.kind != TunnelKind::Gre || !state.parity.gre_seq_states.contains_key(&id) {
            continue;
        }
        let ident = crate::afxdp::types::GreSeqIdentity::from_endpoint(new_ep);
        let prev_state = prev
            .parity
            .gre_seq_states
            .get(&id)
            .filter(|_| {
                prev.tunnel_endpoints
                    .get(&id)
                    .map(crate::afxdp::types::GreSeqIdentity::from_endpoint)
                    .as_ref()
                    == Some(&ident)
            })
            .or_else(|| prev.parity.gre_seq_by_identity.get(&ident));
        if let Some(seq_state) = prev_state {
            carried.push((id, ident, Arc::clone(seq_state)));
        }
    }
    for (id, ident, seq_state) in carried {
        state.parity.gre_seq_states.insert(id, Arc::clone(&seq_state));
        state.parity.gre_seq_by_identity.insert(ident, seq_state);
    }
    crate::afxdp::gre_seq_tx::rebuild_gre_seq_tx_index(state);
}

fn populate_qinq_maps(snapshot: &ConfigSnapshot, state: &mut ForwardingState) {
    for iface in &snapshot.interfaces {
        if iface.ifindex <= 0 || iface.vlan_id <= 0 || iface.inner_vlan_id <= 0 {
            continue;
        }
        // #19306/#20315: exclude admin-disabled QinQ units from `qinq_to_logical`
        // so double-tagged frames on a disabled C-VLAN fail closed in
        // `unknown_ingress_vlan` at the poll head even while an enabled sibling
        // keeps the parent QinQ-active. Cluster-disabled units are excluded from
        // `qinq_egress` too; peer-owned locally-disabled RETH units (#19478)
        // keep egress metadata while remaining fenced on local RX.
        let peer_owned_local_disabled =
            iface.admin_disabled && iface.connected_rg_peer_owned && iface.redundancy_group > 0;
        if iface.admin_disabled && !peer_owned_local_disabled {
            continue;
        }
        let (Ok(outer_vlan), Ok(inner_vlan)) =
            (u16::try_from(iface.vlan_id), u16::try_from(iface.inner_vlan_id))
        else {
            continue;
        };
        if outer_vlan == 0 || outer_vlan > 4094 || inner_vlan == 0 || inner_vlan > 4094 {
            continue;
        }
        let bind_ifindex = if iface.parent_ifindex > 0 {
            iface.parent_ifindex
        } else {
            iface.ifindex
        };
        let outer_tpid = if iface.outer_tpid != 0 {
            iface.outer_tpid
        } else {
            crate::afxdp::frame::qinq::ETHERTYPE_8021AD
        };
        if !iface.admin_disabled {
            state
                .parity
                .qinq_to_logical
                .insert((bind_ifindex, outer_vlan, inner_vlan), iface.ifindex);
        }
        state.parity.qinq_egress.insert(
            iface.ifindex,
            QinqEgressTag {
                outer_tpid,
                outer_vlan_id: outer_vlan,
                inner_vlan_id: inner_vlan,
            },
        );
    }
}

fn synthetic_lt_mac(ifindex: i32) -> [u8; 6] {
    [
        0x02,
        0x4c,
        0x54,
        ((ifindex >> 16) & 0xff) as u8,
        ((ifindex >> 8) & 0xff) as u8,
        (ifindex & 0xff) as u8,
    ]
}

fn primary_addrs_for_iface(iface: &crate::InterfaceSnapshot) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let mut primary_v4 = None;
    let mut primary_v6 = None;
    for addr in &iface.addresses {
        if let Ok(net) = addr.address.parse::<ipnet::IpNet>() {
            match net {
                ipnet::IpNet::V4(v4) if primary_v4.is_none() || addr.primary => {
                    primary_v4 = Some(v4.addr());
                }
                ipnet::IpNet::V6(v6) if primary_v6.is_none() || addr.primary => {
                    primary_v6 = Some(v6.addr());
                }
                _ => {}
            }
        }
    }
    (primary_v4, primary_v6)
}

fn populate_loopback_peers(snapshot: &ConfigSnapshot, state: &mut ForwardingState) {
    let mut iface_by_ifindex: HashMap<i32, &crate::InterfaceSnapshot> =
        HashMap::with_capacity(snapshot.interfaces.len());
    for iface in &snapshot.interfaces {
        if iface.ifindex > 0 {
            iface_by_ifindex.entry(iface.ifindex).or_insert(iface);
        }
    }
    for iface in &snapshot.interfaces {
        if iface.ifindex <= 0 || iface.peer_ifindex <= 0 || iface.peer_ifindex == iface.ifindex {
            continue;
        }
        let Some(peer) = iface_by_ifindex.get(&iface.peer_ifindex).copied() else {
            continue;
        };
        if peer.peer_ifindex != iface.ifindex {
            continue;
        }
        let local_mac =
            parse_mac(&iface.hardware_addr).unwrap_or_else(|| synthetic_lt_mac(iface.ifindex));
        let peer_mac =
            parse_mac(&peer.hardware_addr).unwrap_or_else(|| synthetic_lt_mac(peer.ifindex));
        let local_mtu = if iface.mtu > 0 { iface.mtu as usize } else { 1500 };
        let peer_mtu = if peer.mtu > 0 { peer.mtu as usize } else { 1500 };
        let effective_mtu = local_mtu.min(peer_mtu);
        state.parity.loopback_peers.insert(
            iface.ifindex,
            LoopbackPeerEndpoint {
                peer_ifindex: peer.ifindex,
                local_mac,
                peer_mac,
                admin_disabled: iface.admin_disabled,
                peer_admin_disabled: peer.admin_disabled,
                mtu: effective_mtu,
                redundancy_group: iface.redundancy_group,
                peer_redundancy_group: peer.redundancy_group,
            },
        );
        let zone_id = state.egress_zone_id(iface.ifindex);
        let (primary_v4, primary_v6) = primary_addrs_for_iface(iface);
        state.egress.entry(iface.ifindex).or_insert(EgressInterface {
            bind_ifindex: iface.ifindex,
            vlan_id: 0,
            mtu: effective_mtu,
            src_mac: local_mac,
            zone_id,
            redundancy_group: iface.redundancy_group,
            primary_v4,
            primary_v6,
        });
        for addr in &peer.addresses {
            let Ok(net) = addr.address.parse::<ipnet::IpNet>() else {
                continue;
            };
            let key = (iface.ifindex, net.addr());
            state
                .neighbors
                .insert(key, NeighborEntry { mac: peer_mac });
            state.parity.permanent_neighbors.insert(key);
        }
    }
}
