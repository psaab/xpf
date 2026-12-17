//! Wire protocol DTOs for userspace L2 switching, bridge domains, L2 ACLs, and IRB/BVI (#19575).
//!
//! All fields on existing root structs (`ConfigSnapshot`, `ControlRequest`,
//! `ControlResponse`, `ProcessStatus`) use `#[serde(default)]` and
//! `skip_serializing_if` when empty/None so snapshots without bridge domains
//! remain compact, while `CONFIG_SNAPSHOT_PROTOCOL_VERSION` bumps in lockstep
//! with Go `ProtocolVersion` (v86 -> v87).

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

/// Bridge-domain configuration snapshot emitted by Go `pkg/dataplane/userspace`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct BridgeDomainSnapshot {
    pub name: String,
    #[serde(
        rename = "vlan_ids",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub vlan_ids: Vec<i32>,
    #[serde(
        rename = "routing_interface",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub routing_interface: String,
    #[serde(
        rename = "irb_ifindex",
        default,
        skip_serializing_if = "i32_is_zero"
    )]
    pub irb_ifindex: i32,
    #[serde(rename = "bvi_mac", default, skip_serializing_if = "String::is_empty")]
    pub bvi_mac: String,
    #[serde(
        rename = "mac_table_size",
        default,
        skip_serializing_if = "u32_is_zero"
    )]
    pub mac_table_size: u32,
    #[serde(
        rename = "mac_aging_seconds",
        default,
        skip_serializing_if = "u32_is_zero"
    )]
    pub mac_aging_seconds: u32,
    #[serde(
        rename = "filter_input",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub filter_input: String,
    #[serde(
        rename = "filter_output",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub filter_output: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub members: Vec<BridgeMemberSnapshot>,
    #[serde(
        rename = "static_macs",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub static_macs: Vec<BridgeStaticMacSnapshot>,
    /// #19576: optional VXLAN overlay binding for this bridge domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vxlan: Option<super::vxlan::BridgeVxlanSnapshot>,
    /// #20934: VRRP virtual routers attached to this bridge domain's IRB/BVI gateway.
    #[serde(
        rename = "vrrp_groups",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub vrrp_groups: Vec<BridgeVrrpGroupSnapshot>,
}

/// One VRRP virtual router attached to a bridge domain's IRB/BVI gateway (#20934).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct BridgeVrrpGroupSnapshot {
    #[serde(default)]
    pub vrid: u8,
    #[serde(
        rename = "is_ipv6",
        default,
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub is_ipv6: bool,
    #[serde(default)]
    pub active: bool,
    #[serde(rename = "accept_data", default)]
    pub accept_data: bool,
    #[serde(rename = "virtual_mac", default, skip_serializing_if = "String::is_empty")]
    pub virtual_mac: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub vips: Vec<String>,
}

/// One member interface belonging to a bridge domain.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct BridgeMemberSnapshot {
    pub name: String,
    #[serde(
        rename = "linux_name",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub linux_name: String,
    #[serde(
        rename = "parent_linux_name",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub parent_linux_name: String,
    #[serde(default, skip_serializing_if = "i32_is_zero")]
    pub ifindex: i32,
    #[serde(
        rename = "bind_ifindex",
        default,
        skip_serializing_if = "i32_is_zero"
    )]
    pub bind_ifindex: i32,
    #[serde(rename = "vlan_id", default, skip_serializing_if = "i32_is_zero")]
    pub vlan_id: i32,
    #[serde(
        rename = "native_vlan_id",
        default,
        skip_serializing_if = "i32_is_zero"
    )]
    pub native_vlan_id: i32,
    #[serde(default, skip_serializing_if = "i32_is_zero")]
    pub mtu: i32,
    #[serde(
        rename = "redundancy_group",
        default,
        skip_serializing_if = "i32_is_zero"
    )]
    pub redundancy_group: i32,
    #[serde(
        rename = "split_horizon_group",
        default,
        skip_serializing_if = "u16_is_zero"
    )]
    pub split_horizon_group: u16,
    #[serde(
        rename = "vlan_rewrite_action",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub vlan_rewrite_action: String,
    #[serde(
        rename = "vlan_rewrite_vid",
        default,
        skip_serializing_if = "i32_is_zero"
    )]
    pub vlan_rewrite_vid: i32,
    #[serde(
        rename = "filter_input",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub filter_input: String,
    #[serde(
        rename = "filter_output",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub filter_output: String,
    #[serde(rename = "link_up", default, skip_serializing_if = "Option::is_none")]
    pub link_up: Option<bool>,
}

/// Configured static MAC entry pinned to a bridge domain member.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct BridgeStaticMacSnapshot {
    pub mac: String,
    pub interface: String,
    #[serde(rename = "vlan_id", default, skip_serializing_if = "i32_is_zero")]
    pub vlan_id: i32,
}

/// Stateless L2 firewall filter (`firewall family bridge` / `family ethernet-switching`).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct L2FilterSnapshot {
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub terms: Vec<L2FilterTermSnapshot>,
}

/// One ordered term in an L2 firewall filter.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct L2FilterTermSnapshot {
    pub name: String,
    #[serde(
        rename = "source_macs",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub source_macs: Vec<String>,
    #[serde(
        rename = "dest_macs",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub dest_macs: Vec<String>,
    #[serde(
        rename = "ether_types",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub ether_types: Vec<String>,
    #[serde(
        rename = "vlan_ids",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub vlan_ids: Vec<i32>,
    #[serde(
        rename = "inner_vlan_ids",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub inner_vlan_ids: Vec<i32>,
    #[serde(
        rename = "vlan_pcps",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub vlan_pcps: Vec<i32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub count: String,
    #[serde(
        rename = "policer_name",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub policer_name: String,
    #[serde(
        rename = "next_term",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub next_term: bool,
}

/// Live L2 dataplane counters exported in `ProcessStatus`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct L2StatsStatus {
    #[serde(rename = "known_unicast", default)]
    pub known_unicast: u64,
    #[serde(default)]
    pub flooded: u64,
    #[serde(rename = "flood_copies", default)]
    pub flood_copies: u64,
    #[serde(rename = "flood_capped", default)]
    pub flood_capped: u64,
    #[serde(rename = "hairpin_dropped", default)]
    pub hairpin_dropped: u64,
    #[serde(rename = "split_horizon_dropped", default)]
    pub split_horizon_dropped: u64,
    #[serde(rename = "no_members_dropped", default)]
    pub no_members_dropped: u64,
    #[serde(default)]
    pub learned: u64,
    #[serde(default)]
    pub moved: u64,
    #[serde(default)]
    pub aged: u64,
    #[serde(rename = "learn_full", default)]
    pub learn_full: u64,
    #[serde(rename = "acl_dropped", default)]
    pub acl_dropped: u64,
    #[serde(rename = "acl_policed_dropped", default)]
    pub acl_policed_dropped: u64,
    #[serde(rename = "ha_inactive_dropped", default)]
    pub ha_inactive_dropped: u64,
    #[serde(rename = "vlan_rewrite_errors", default)]
    pub vlan_rewrite_errors: u64,
    #[serde(rename = "mtu_dropped", default)]
    pub mtu_dropped: u64,
    #[serde(rename = "bvi_punt", default)]
    pub bvi_punt: u64,
    #[serde(rename = "bvi_inject", default)]
    pub bvi_inject: u64,
    #[serde(rename = "bvi_arp_replied", default)]
    pub bvi_arp_replied: u64,
    #[serde(rename = "mac_entries", default)]
    pub mac_entries: u64,
    #[serde(rename = "bridge_domain_count", default)]
    pub bridge_domain_count: u64,
}

/// One live MAC entry returned by the `bridge_mac_table` control verb.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct L2MacEntryStatus {
    #[serde(rename = "bridge_domain")]
    pub bridge_domain: String,
    pub mac: String,
    pub interface: String,
    #[serde(default)]
    pub ifindex: i32,
    #[serde(rename = "vlan_id", default)]
    pub vlan_id: u16,
    #[serde(rename = "is_static", default)]
    pub is_static: bool,
    #[serde(rename = "age_seconds", default)]
    pub age_seconds: u64,
    #[serde(rename = "remote_vtep", default, skip_serializing_if = "String::is_empty")]
    pub remote_vtep: String,
    #[serde(default, skip_serializing_if = "u32_is_zero")]
    pub vni: u32,
}

/// Operational bridge-domain summary returned by the `bridge_domains` control verb.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct L2BridgeDomainStatus {
    pub name: String,
    #[serde(
        rename = "vlan_ids",
        default,
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub vlan_ids: Vec<u16>,
    #[serde(rename = "routing_interface", default)]
    pub routing_interface: String,
    #[serde(rename = "irb_ifindex", default)]
    pub irb_ifindex: i32,
    #[serde(rename = "bvi_mac", default)]
    pub bvi_mac: String,
    #[serde(rename = "mac_count", default)]
    pub mac_count: u64,
    #[serde(rename = "mac_table_size", default)]
    pub mac_table_size: u64,
    #[serde(rename = "mac_aging_seconds", default)]
    pub mac_aging_seconds: u64,
    #[serde(default, deserialize_with = "crate::protocol::null_tolerant_vec")]
    pub members: Vec<String>,
    #[serde(rename = "filter_input", default, skip_serializing_if = "String::is_empty")]
    pub filter_input: String,
    #[serde(rename = "filter_output", default, skip_serializing_if = "String::is_empty")]
    pub filter_output: String,
    #[serde(default, skip_serializing_if = "u32_is_zero")]
    pub vni: u32,
    #[serde(rename = "local_vtep", default, skip_serializing_if = "String::is_empty")]
    pub local_vtep: String,
    #[serde(
        rename = "remote_vteps",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub remote_vteps: Vec<String>,
    #[serde(
        rename = "evpn_enabled",
        default,
        skip_serializing_if = "crate::protocol::bool_is_false"
    )]
    pub evpn_enabled: bool,
}
