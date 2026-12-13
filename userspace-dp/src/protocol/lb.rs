//! Wire protocol DTOs for live Maglev L4 load-balancer sync (`sync_lb`) and
//! observability (`lb_stats`) over the userspace-dp control socket.

use crate::lb::{
    LbBackendConfig, LbMode, LbProgram, LbStatsSnapshot, LbVipConfig, PROTO_TCP, PROTO_UDP,
};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct LbSyncRequest {
    #[serde(default, deserialize_with = "super::null_tolerant_vec")]
    pub vips: Vec<LbVipWire>,
    #[serde(default)]
    pub table_size: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct LbVipWire {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub encap_source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub snat_source: String,
    #[serde(default)]
    pub redundancy_group: i32,
    #[serde(default, deserialize_with = "super::null_tolerant_vec")]
    pub backends: Vec<LbBackendWire>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct LbBackendWire {
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub weight: u16,
    #[serde(default)]
    pub target_port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mac: String,
    #[serde(default)]
    pub egress_ifindex: i32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct LbStatsWire {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vips: Vec<LbVipStatWire>,
    #[serde(default)]
    pub dnat_sessions_active: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct LbVipStatWire {
    pub name: String,
    pub address: String,
    pub protocol: String,
    pub port: u16,
    pub mode: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<LbBackendStatWire>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct LbBackendStatWire {
    pub address: String,
    pub weight: u16,
    #[serde(default)]
    pub target_port: u16,
    pub packets: u64,
    pub bytes: u64,
    pub connections: u64,
}

fn parse_mac_str(s: &str) -> Result<Option<[u8; 6]>, String> {
    if s.is_empty() {
        return Ok(None);
    }
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC address {s:?}"));
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).map_err(|_| format!("invalid MAC address {s:?}"))?;
    }
    Ok(Some(mac))
}

fn parse_proto_str(s: &str) -> Result<u8, String> {
    match s.to_ascii_lowercase().as_str() {
        "tcp" | "6" => Ok(PROTO_TCP),
        "udp" | "17" => Ok(PROTO_UDP),
        other => Err(format!("unsupported LB protocol {other:?} (expected tcp or udp)")),
    }
}

fn proto_to_str(proto: u8) -> &'static str {
    match proto {
        PROTO_TCP => "tcp",
        PROTO_UDP => "udp",
        _ => "unknown",
    }
}

impl LbSyncRequest {
    pub(crate) fn to_program(&self) -> Result<LbProgram, String> {
        let validated_table_size = crate::lb::validate_table_size(self.table_size)?;
        let mut seen_vips = rustc_hash::FxHashSet::default();
        let mut vips = Vec::with_capacity(self.vips.len());
        for vw in &self.vips {
            let addr: IpAddr = vw
                .address
                .parse()
                .map_err(|_| format!("invalid VIP address {:?}", vw.address))?;
            let proto = parse_proto_str(&vw.protocol)?;
            if vw.port == 0 {
                return Err(format!("VIP {:?} port must be non-zero", vw.name));
            }
            if !seen_vips.insert((addr, proto, vw.port)) {
                return Err(format!(
                    "duplicate VIP tuple ({addr}, {proto}, {}) on VIP {:?}",
                    vw.port, vw.name
                ));
            }
            let mode = LbMode::from_str_mode(&vw.mode)?;
            let encap_source = if vw.encap_source.is_empty() {
                None
            } else {
                let ip: IpAddr = vw
                    .encap_source
                    .parse()
                    .map_err(|_| format!("invalid encap_source {:?}", vw.encap_source))?;
                if ip.is_ipv4() != addr.is_ipv4() {
                    return Err(format!(
                        "VIP {:?} encap_source {} family mismatch",
                        vw.name, vw.encap_source
                    ));
                }
                Some(ip)
            };
            if mode == LbMode::DsrEncap && encap_source.is_none() {
                return Err(format!(
                    "VIP {:?} mode dsr-encap requires encap_source",
                    vw.name
                ));
            }
            let snat_source = if vw.snat_source.is_empty() {
                None
            } else {
                let ip: IpAddr = vw
                    .snat_source
                    .parse()
                    .map_err(|_| format!("invalid snat_source {:?}", vw.snat_source))?;
                if ip.is_ipv4() != addr.is_ipv4() {
                    return Err(format!(
                        "VIP {:?} snat_source {} family mismatch",
                        vw.name, vw.snat_source
                    ));
                }
                Some(ip)
            };

            let mut backends = Vec::with_capacity(vw.backends.len());
            for bw in &vw.backends {
                let baddr: IpAddr = bw
                    .address
                    .parse()
                    .map_err(|_| format!("invalid backend address {:?}", bw.address))?;
                if baddr.is_ipv4() != addr.is_ipv4() {
                    return Err(format!(
                        "VIP {:?} backend {} family mismatch",
                        vw.name, bw.address
                    ));
                }
                let mac = parse_mac_str(&bw.mac)?;
                backends.push(LbBackendConfig {
                    addr: baddr,
                    weight: bw.weight,
                    target_port: bw.target_port,
                    mac,
                    egress_ifindex: bw.egress_ifindex,
                });
            }

            vips.push(LbVipConfig {
                name: vw.name.clone(),
                addr,
                proto,
                port: vw.port,
                mode,
                encap_source,
                snat_source,
                redundancy_group: vw.redundancy_group,
                backends,
            });
        }

        Ok(LbProgram {
            vips,
            table_size: if self.table_size == 0 {
                0
            } else {
                validated_table_size
            },
        })
    }
}

impl From<LbStatsSnapshot> for LbStatsWire {
    fn from(snap: LbStatsSnapshot) -> Self {
        Self {
            dnat_sessions_active: snap.dnat_sessions_active,
            vips: snap
                .vips
                .into_iter()
                .map(|v| LbVipStatWire {
                    name: v.name,
                    address: v.address.to_string(),
                    protocol: proto_to_str(v.protocol).to_string(),
                    port: v.port,
                    mode: v.mode.as_str().to_string(),
                    backends: v
                        .backends
                        .into_iter()
                        .map(|b| LbBackendStatWire {
                            address: b.address.to_string(),
                            weight: b.weight,
                            target_port: b.target_port,
                            packets: b.packets,
                            bytes: b.bytes,
                            connections: b.connections,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}
