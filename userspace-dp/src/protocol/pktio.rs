//! Wire protocol DTOs for pluggable `PktIo` runtime control (`sync_pktio`),
//! raw L2 control-plane injection (`pktio_inject_l2`), and observability
//! (`pktio_status`) over the userspace-dp control socket (#19808).

use crate::pktio::PktIoBackendKind;
use crate::pktio::lacp_runtime::{RuntimeLacpBondStatus, RuntimeLacpMemberStatus};
use crate::pktio::runtime::{
    RuntimeBondConfig, RuntimePktIoStatus, RuntimePortConfig, RuntimePortStatus,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PktIoSyncRequest {
    #[serde(default, deserialize_with = "super::null_tolerant_vec")]
    pub ports: Vec<PktIoPortWire>,
    #[serde(default, deserialize_with = "super::null_tolerant_vec")]
    pub bonds: Vec<PktIoBondWire>,
    #[serde(default)]
    pub gso_enabled: bool,
    #[serde(default)]
    pub tunnel_gro_enabled: bool,
    #[serde(default)]
    pub tunnel_gro_max_flows: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PktIoPortWire {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub driver: String,
    #[serde(default)]
    pub port_id: u16,
    #[serde(default)]
    pub ifindex: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub socket_path: String,
    #[serde(default)]
    pub vnet_hdr: bool,
    #[serde(default)]
    pub gso_enabled: bool,
    #[serde(default)]
    pub mtu: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PktIoBondSubifWire {
    #[serde(default)]
    pub sub_if_id: u16,
    #[serde(default)]
    pub vlan_id: u16,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PktIoBondWire {
    #[serde(default)]
    pub bond_if_id: u16,
    #[serde(default)]
    pub name: String,
    #[serde(default, deserialize_with = "super::null_tolerant_vec")]
    pub members: Vec<u16>,
    /// `None` = all members active; `Some(vec)` = exact active subset (`Some([])` = all down).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_members: Option<Vec<u16>>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::null_tolerant_vec"
    )]
    pub subinterfaces: Vec<PktIoBondSubifWire>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mac: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::null_tolerant_vec"
    )]
    pub member_macs: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::null_tolerant_vec"
    )]
    pub member_names: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lacp_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lacp_rate: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub lacp_system_priority: u16,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub min_links: u16,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PktIoLacpMemberStatusWire {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub port_id: u16,
    #[serde(default)]
    pub link_up: bool,
    #[serde(default)]
    pub state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default)]
    pub rx_state: String,
    #[serde(default)]
    pub selected: String,
    #[serde(default)]
    pub held_back: bool,
    #[serde(default)]
    pub actor_flags: String,
    #[serde(default)]
    pub actor_key: u16,
    #[serde(default)]
    pub actor_port: u16,
    #[serde(default)]
    pub actor_port_priority: u16,
    #[serde(default)]
    pub has_partner: bool,
    #[serde(default)]
    pub partner_system_priority: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub partner_system: String,
    #[serde(default)]
    pub partner_key: u16,
    #[serde(default)]
    pub partner_port: u16,
    #[serde(default)]
    pub partner_port_priority: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub partner_flags: String,
    #[serde(default)]
    pub rx_pdus: u64,
    #[serde(default)]
    pub tx_pdus: u64,
    #[serde(default)]
    pub rx_bad: u64,
    #[serde(default)]
    pub rx_loop: u64,
    #[serde(default)]
    pub rx_marker: u64,
    #[serde(default)]
    pub expiries: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PktIoLacpBondStatusWire {
    #[serde(default)]
    pub bond_if_id: u16,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub rate: String,
    #[serde(default)]
    pub system_priority: u16,
    #[serde(default)]
    pub system_mac: String,
    #[serde(default)]
    pub key: u16,
    #[serde(default)]
    pub min_links: u16,
    #[serde(default)]
    pub below_min_links: bool,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub rx_dropped: u64,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::null_tolerant_vec"
    )]
    pub members: Vec<PktIoLacpMemberStatusWire>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PktIoInjectL2Request {
    #[serde(default)]
    pub port_id: u16,
    #[serde(default)]
    pub frame_hex: String,
}

impl PktIoInjectL2Request {
    pub(crate) fn decode_frame_bytes(&self) -> Result<Vec<u8>, String> {
        let s = self.frame_hex.trim();
        if s.len() < 28 || !s.len().is_multiple_of(2) {
            return Err(format!(
                "invalid frame_hex length {} (must be even and >= 28 hex chars)",
                s.len()
            ));
        }
        let byte_len = s.len() / 2;
        if byte_len > 65535 {
            return Err(format!("frame_hex exceeds 65535-byte ceiling ({byte_len})"));
        }
        let mut out = Vec::with_capacity(byte_len);
        let bytes = s.as_bytes();
        for pair in bytes.chunks_exact(2) {
            let hi = hex_nibble(pair[0])?;
            let lo = hex_nibble(pair[1])?;
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{b:02x}")),
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PktIoPortStatusWire {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub driver: String,
    #[serde(default)]
    pub port_id: u16,
    #[serde(default)]
    pub link_up: bool,
    #[serde(default)]
    pub rx_packets: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_packets: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub tx_drops: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct PktIoStatusWire {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub compiled_drivers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_ports: Vec<PktIoPortStatusWire>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bonds: Vec<PktIoBondWire>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "super::null_tolerant_vec"
    )]
    pub lacp_bonds: Vec<PktIoLacpBondStatusWire>,
    #[serde(default)]
    pub lacp_rx_blocked_drops: u64,
    #[serde(default)]
    pub lacp_tx_blocked_drops: u64,
    #[serde(default)]
    pub gso_enabled: bool,
    #[serde(default)]
    pub gso_packets_in: u64,
    #[serde(default)]
    pub gso_segments_out: u64,
    #[serde(default)]
    pub gso_errors: u64,
    #[serde(default)]
    pub tunnel_gro_enabled: bool,
    #[serde(default)]
    pub tunnel_gro_packets_in: u64,
    #[serde(default)]
    pub tunnel_gro_packets_out: u64,
    #[serde(default)]
    pub tunnel_gro_coalesced: u64,
    #[serde(default)]
    pub tunnel_gro_flushes: u64,
}

impl PktIoSyncRequest {
    pub(crate) fn to_runtime_configs(
        &self,
    ) -> Result<(Vec<RuntimePortConfig>, Vec<RuntimeBondConfig>), String> {
        let mut ports = Vec::with_capacity(self.ports.len());
        for p in &self.ports {
            if p.name.trim().is_empty() {
                return Err("pktio port name is required".to_string());
            }
            let Some(driver) = PktIoBackendKind::from_name(&p.driver) else {
                return Err(format!("unknown pktio driver {:?}", p.driver));
            };
            ports.push(RuntimePortConfig {
                name: p.name.clone(),
                driver,
                port_id: p.port_id,
                ifindex: p.ifindex,
                socket_path: p.socket_path.clone(),
                vnet_hdr: p.vnet_hdr,
                gso_enabled: p.gso_enabled,
                mtu: p.mtu,
            });
        }
        let mut bonds = Vec::with_capacity(self.bonds.len());
        for b in &self.bonds {
            if b.name.trim().is_empty() {
                return Err("pktio bond name is required".to_string());
            }
            bonds.push(RuntimeBondConfig {
                bond_if_id: b.bond_if_id,
                name: b.name.clone(),
                members: b.members.clone(),
                active_members: b.active_members.clone(),
                subinterfaces: b
                    .subinterfaces
                    .iter()
                    .map(|s| (s.sub_if_id, s.vlan_id))
                    .collect(),
                mac: b.mac.clone(),
                member_macs: b.member_macs.clone(),
                member_names: b.member_names.clone(),
                lacp_mode: b.lacp_mode.clone(),
                lacp_rate: b.lacp_rate.clone(),
                lacp_system_priority: b.lacp_system_priority,
                min_links: b.min_links,
            });
        }
        Ok((ports, bonds))
    }
}

impl From<RuntimePortStatus> for PktIoPortStatusWire {
    fn from(s: RuntimePortStatus) -> Self {
        Self {
            name: s.name,
            driver: s.driver,
            port_id: s.port_id,
            link_up: s.link_up,
            rx_packets: s.rx_packets,
            rx_bytes: s.rx_bytes,
            tx_packets: s.tx_packets,
            tx_bytes: s.tx_bytes,
            tx_drops: s.tx_drops,
        }
    }
}

impl From<RuntimeLacpMemberStatus> for PktIoLacpMemberStatusWire {
    fn from(m: RuntimeLacpMemberStatus) -> Self {
        Self {
            name: m.name,
            port_id: m.port_id,
            link_up: m.link_up,
            state: m.state,
            detail: m.detail,
            rx_state: m.rx_state,
            selected: m.selected,
            held_back: m.held_back,
            actor_flags: m.actor_flags,
            actor_key: m.actor_key,
            actor_port: m.actor_port,
            actor_port_priority: m.actor_port_priority,
            has_partner: m.has_partner,
            partner_system_priority: m.partner_system_priority,
            partner_system: m.partner_system,
            partner_key: m.partner_key,
            partner_port: m.partner_port,
            partner_port_priority: m.partner_port_priority,
            partner_flags: m.partner_flags,
            rx_pdus: m.rx_pdus,
            tx_pdus: m.tx_pdus,
            rx_bad: m.rx_bad,
            rx_loop: m.rx_loop,
            rx_marker: m.rx_marker,
            expiries: m.expiries,
        }
    }
}

impl From<RuntimeLacpBondStatus> for PktIoLacpBondStatusWire {
    fn from(b: RuntimeLacpBondStatus) -> Self {
        Self {
            bond_if_id: b.bond_if_id,
            name: b.name,
            mode: b.mode,
            rate: b.rate,
            system_priority: b.system_priority,
            system_mac: b.system_mac,
            key: b.key,
            min_links: b.min_links,
            below_min_links: b.below_min_links,
            state: b.state,
            rx_dropped: b.rx_dropped,
            members: b
                .members
                .into_iter()
                .map(PktIoLacpMemberStatusWire::from)
                .collect(),
        }
    }
}

impl From<RuntimePktIoStatus> for PktIoStatusWire {
    fn from(s: RuntimePktIoStatus) -> Self {
        Self {
            compiled_drivers: s.compiled_drivers,
            active_ports: s
                .active_ports
                .into_iter()
                .map(PktIoPortStatusWire::from)
                .collect(),
            bonds: s
                .bonds
                .into_iter()
                .map(|b| PktIoBondWire {
                    bond_if_id: b.bond_if_id,
                    name: b.name,
                    members: b.members,
                    active_members: b.active_members,
                    subinterfaces: b
                        .subinterfaces
                        .into_iter()
                        .map(|(sub_if_id, vlan_id)| PktIoBondSubifWire { sub_if_id, vlan_id })
                        .collect(),
                    mac: b.mac,
                    member_macs: b.member_macs,
                    member_names: b.member_names,
                    lacp_mode: b.lacp_mode,
                    lacp_rate: b.lacp_rate,
                    lacp_system_priority: b.lacp_system_priority,
                    min_links: b.min_links,
                })
                .collect(),
            lacp_bonds: s
                .lacp_bonds
                .into_iter()
                .map(PktIoLacpBondStatusWire::from)
                .collect(),
            lacp_rx_blocked_drops: s.lacp_rx_blocked_drops,
            lacp_tx_blocked_drops: s.lacp_tx_blocked_drops,
            gso_enabled: s.gso_enabled,
            gso_packets_in: s.gso_packets_in,
            gso_segments_out: s.gso_segments_out,
            gso_errors: s.gso_errors,
            tunnel_gro_enabled: s.tunnel_gro_enabled,
            tunnel_gro_packets_in: s.tunnel_gro_packets_in,
            tunnel_gro_packets_out: s.tunnel_gro_packets_out,
            tunnel_gro_coalesced: s.tunnel_gro_coalesced,
            tunnel_gro_flushes: s.tunnel_gro_flushes,
        }
    }
}
