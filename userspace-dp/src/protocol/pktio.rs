//! Wire protocol DTOs for pluggable `PktIo` runtime control (`sync_pktio`),
//! raw L2 control-plane injection (`pktio_inject_l2`), and observability
//! (`pktio_status`) over the userspace-dp control socket (#19808).

use crate::pktio::PktIoBackendKind;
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
                })
                .collect(),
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
