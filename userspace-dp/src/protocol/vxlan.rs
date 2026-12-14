//! Wire protocol DTOs for VXLAN overlay encap/decap (RFC 7348) and BGP EVPN FDB (#19576).
//!
//! All fields on existing root structs use `#[serde(default)]` and `skip_serializing_if`
//! when empty/None so snapshots without VXLAN/EVPN remain compact, while
//! `CONFIG_SNAPSHOT_PROTOCOL_VERSION` bumps in lockstep with Go `ProtocolVersion` (v87 -> v88).

use serde::{Deserialize, Serialize};

fn i32_is_zero(v: &i32) -> bool {
    *v == 0
}

fn u16_is_zero(v: &u16) -> bool {
    *v == 0
}

fn u32_is_zero(v: &u32) -> bool {
    *v == 0
}

/// VXLAN overlay binding attached to a `BridgeDomainSnapshot` (#19576).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct BridgeVxlanSnapshot {
    #[serde(default, skip_serializing_if = "u32_is_zero")]
    pub vni: u32,
    #[serde(
        rename = "local_vtep",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub local_vtep: String,
    #[serde(rename = "dst_port", default, skip_serializing_if = "u16_is_zero")]
    pub dst_port: u16,
    #[serde(
        rename = "underlay_routing_instance",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub underlay_routing_instance: String,
    #[serde(
        rename = "underlay_routing_domain",
        default,
        skip_serializing_if = "u32_is_zero"
    )]
    pub underlay_routing_domain: u32,
    #[serde(
        rename = "underlay_rg",
        default,
        skip_serializing_if = "i32_is_zero"
    )]
    pub underlay_rg: i32,
    #[serde(
        rename = "ingress_node_replication",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub ingress_node_replication: bool,
    #[serde(
        rename = "evpn_enabled",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub evpn_enabled: bool,
    #[serde(
        rename = "static_remote_vteps",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub static_remote_vteps: Vec<String>,
    #[serde(
        rename = "evpn_remote_vteps",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub evpn_remote_vteps: Vec<String>,
    #[serde(
        rename = "evpn_remote_macs",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub evpn_remote_macs: Vec<EvpnRemoteMacSnapshot>,
}

/// One EVPN Type-2 remote MAC binding behind a remote VTEP.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct EvpnRemoteMacSnapshot {
    pub mac: String,
    #[serde(rename = "remote_vtep")]
    pub remote_vtep: String,
    #[serde(default, skip_serializing_if = "u32_is_zero")]
    pub vni: u32,
}

/// Live dynamic EVPN sync payload pushed by `sync_evpn_fdb` control verb (#19576).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct EvpnDomainSyncSnapshot {
    #[serde(rename = "bridge_domain")]
    pub bridge_domain: String,
    #[serde(default, skip_serializing_if = "u32_is_zero")]
    pub vni: u32,
    #[serde(
        rename = "remote_vteps",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub remote_vteps: Vec<String>,
    #[serde(
        rename = "remote_macs",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub remote_macs: Vec<EvpnRemoteMacSnapshot>,
}

/// Live VXLAN dataplane counters exported in `ProcessStatus::vxlan_stats` (#19576).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct VxlanStatsStatus {
    #[serde(rename = "encap_packets", default)]
    pub encap_packets: u64,
    #[serde(rename = "encap_bytes", default)]
    pub encap_bytes: u64,
    #[serde(rename = "decap_packets", default)]
    pub decap_packets: u64,
    #[serde(rename = "decap_bytes", default)]
    pub decap_bytes: u64,
    #[serde(rename = "head_end_replications", default)]
    pub head_end_replications: u64,
    #[serde(rename = "split_horizon_dropped", default)]
    pub split_horizon_dropped: u64,
    #[serde(rename = "invalid_header_dropped", default)]
    pub invalid_header_dropped: u64,
    #[serde(rename = "unknown_vni_dropped", default)]
    pub unknown_vni_dropped: u64,
    #[serde(rename = "underlay_miss_dropped", default)]
    pub underlay_miss_dropped: u64,
    #[serde(rename = "ha_inactive_dropped", default)]
    pub ha_inactive_dropped: u64,
    #[serde(rename = "pmtu_exceeded", default)]
    pub pmtu_exceeded: u64,
    #[serde(rename = "pmtu_icmp_sent", default)]
    pub pmtu_icmp_sent: u64,
    #[serde(rename = "frame_too_large_dropped", default)]
    pub frame_too_large_dropped: u64,
    #[serde(rename = "active_vteps", default)]
    pub active_vteps: u64,
    #[serde(rename = "evpn_remote_macs", default)]
    pub evpn_remote_macs: u64,
}

/// Operational VXLAN tunnel endpoint row returned by `vxlan_vteps` control verb (#19576).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct VxlanVtepStatus {
    #[serde(rename = "bridge_domain")]
    pub bridge_domain: String,
    #[serde(default)]
    pub vni: u32,
    #[serde(rename = "local_vtep", default)]
    pub local_vtep: String,
    #[serde(rename = "remote_vtep", default)]
    pub remote_vtep: String,
    #[serde(rename = "dst_port", default)]
    pub dst_port: u16,
    #[serde(default)]
    pub source: String,
    #[serde(
        rename = "underlay_routing_instance",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub underlay_routing_instance: String,
    #[serde(rename = "mac_count", default)]
    pub mac_count: u64,
}

/// Operational EVPN database entry returned by `evpn_database` control verb (#19576).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct EvpnDatabaseEntryStatus {
    #[serde(rename = "bridge_domain")]
    pub bridge_domain: String,
    #[serde(default)]
    pub vni: u32,
    pub mac: String,
    #[serde(rename = "remote_vtep", default)]
    pub remote_vtep: String,
    #[serde(default)]
    pub origin: String,
    #[serde(rename = "age_seconds", default)]
    pub age_seconds: u64,
}

/// Locally learned AF_XDP bridge MAC exported by `export_local_fdb` for EVPN Type-2 origination (#19809).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct EvpnLocalMacExportStatus {
    #[serde(rename = "bridge_domain")]
    pub bridge_domain: String,
    #[serde(default)]
    pub vni: u32,
    pub mac: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(default, skip_serializing_if = "i32_is_zero")]
    pub ifindex: i32,
    #[serde(rename = "vlan_id", default, skip_serializing_if = "u16_is_zero")]
    pub vlan_id: u16,
    #[serde(
        rename = "redundancy_group",
        default,
        skip_serializing_if = "i32_is_zero"
    )]
    pub redundancy_group: i32,
    #[serde(rename = "age_seconds", default)]
    pub age_seconds: u64,
}
