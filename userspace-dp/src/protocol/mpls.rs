//! MPLS control-socket wire DTOs shared between Go (`pkg/dataplane/userspace`)
//! and Rust (`userspace-dp`).
//!
//! All fields use `#[serde(default)]` and `skip_serializing_if` (mirroring Go
//! `omitempty`) so non-MPLS snapshots remain compact and mixed-version decoders
//! stay null-tolerant.

use serde::{Deserialize, Serialize};

/// Static or kernel-imported MPLS LFIB entry on `ConfigSnapshot.mpls`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct MplsLabelRouteSnapshot {
    /// Incoming local 20-bit MPLS label (16..=1048575).
    #[serde(rename = "in_label", default)]
    pub in_label: u32,
    /// Action: "swap", "php", "pop", or "vrf-pop".
    #[serde(default)]
    pub action: String,
    /// Outgoing label stack, outermost first (empty or [3] for PHP/pop).
    #[serde(
        rename = "out_labels",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub out_labels: Vec<u32>,
    /// Optional per-nexthop outgoing label stacks parallel to `next_hops` (for
    /// ECMP/WCMP routes where paths push different labels or mix Swap with implicit-null PHP [3]).
    #[serde(
        rename = "path_out_labels",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_nested_vec"
    )]
    pub path_out_labels: Vec<Vec<u32>>,
    /// Next-hop IP addresses (parallel to `next_hop_weights` / `egress_interfaces`).
    #[serde(
        rename = "next_hops",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub next_hops: Vec<String>,
    /// Optional per-path WCMP weights (0 or absent defaults to 1).
    #[serde(
        rename = "next_hop_weights",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub next_hop_weights: Vec<u16>,
    /// Optional explicit egress interface names parallel to `next_hops`.
    #[serde(
        rename = "egress_interfaces",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub egress_interfaces: Vec<String>,
    /// Inner payload family for pop/PHP: "ipv4", "ipv6", or "" / "any".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub payload: String,
    /// Target routing table name for VRF pop disposition (e.g. "vrf-a.inet.0").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub table: String,
    /// Stable numeric routing-instance table ID (0 for default table).
    #[serde(
        rename = "table_id",
        default,
        skip_serializing_if = "u32_is_zero"
    )]
    pub table_id: u32,
    /// TTL propagation mode: "uniform" (default) or "pipe".
    #[serde(
        rename = "ttl_mode",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub ttl_mode: String,
    /// Optional CoS EXP/TC override (0..=7).
    #[serde(
        rename = "exp_override",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub exp_override: Option<u8>,
    /// Provenance: "static", "lsp", "vrf-table-label", "kernel", "ldp", "bgp".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
}

/// Labelled IP imposition rule on `ConfigSnapshot.mpls`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct MplsImpositionRouteSnapshot {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub table: String,
    #[serde(rename = "table_id", default, skip_serializing_if = "u32_is_zero")]
    pub table_id: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub destination: String,
    #[serde(rename = "next_hop", default, skip_serializing_if = "String::is_empty")]
    pub next_hop: String,
    #[serde(
        rename = "egress_interface",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub egress_interface: String,
    #[serde(
        rename = "out_labels",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub out_labels: Vec<u32>,
    #[serde(rename = "ttl_mode", default, skip_serializing_if = "String::is_empty")]
    pub ttl_mode: String,
    #[serde(
        rename = "exp_override",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub exp_override: Option<u8>,
}

/// Top-level MPLS configuration section on `ConfigSnapshot`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct MplsConfigSnapshot {
    /// Logical interface names accepting MPLS unicast (EtherType 0x8847).
    #[serde(
        rename = "enabled_interfaces",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub enabled_interfaces: Vec<String>,
    /// Compiled LFIB label routes.
    #[serde(
        rename = "label_routes",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub label_routes: Vec<MplsLabelRouteSnapshot>,
    /// IP-to-MPLS label imposition entries for labelled IPv4/IPv6 routes.
    #[serde(
        rename = "imposition_routes",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub imposition_routes: Vec<MplsImpositionRouteSnapshot>,
}

/// Per-label runtime counter row reported in `ProcessStatus.mpls`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct MplsLabelCounterStatus {
    #[serde(rename = "in_label", default)]
    pub in_label: u32,
    #[serde(default)]
    pub action: String,
    #[serde(
        rename = "out_labels",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub out_labels: Vec<u32>,
    #[serde(
        rename = "next_hops",
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub next_hops: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub payload: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub table: String,
    #[serde(rename = "table_id", default, skip_serializing_if = "u32_is_zero")]
    pub table_id: u32,
    #[serde(rename = "ttl_mode", default, skip_serializing_if = "String::is_empty")]
    pub ttl_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    #[serde(default)]
    pub packets: u64,
    #[serde(default)]
    pub bytes: u64,
}

/// Aggregate MPLS dataplane status and LFIB counters reported in `ProcessStatus`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct MplsStatusSnapshot {
    #[serde(default)]
    pub enabled: bool,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub interfaces: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::protocol::null_tolerant_vec"
    )]
    pub labels: Vec<MplsLabelCounterStatus>,
    #[serde(rename = "switched_packets", default)]
    pub switched_packets: u64,
    #[serde(rename = "switched_bytes", default)]
    pub switched_bytes: u64,
    #[serde(rename = "imposed_packets", default)]
    pub imposed_packets: u64,
    #[serde(rename = "imposed_bytes", default)]
    pub imposed_bytes: u64,
    #[serde(rename = "disposed_v4_packets", default)]
    pub disposed_v4_packets: u64,
    #[serde(rename = "disposed_v6_packets", default)]
    pub disposed_v6_packets: u64,
    #[serde(rename = "disposed_bytes", default)]
    pub disposed_bytes: u64,
    #[serde(rename = "ttl_expired_drops", default)]
    pub ttl_expired_drops: u64,
    #[serde(rename = "unknown_label_drops", default)]
    pub unknown_label_drops: u64,
    #[serde(rename = "malformed_drops", default)]
    pub malformed_drops: u64,
    #[serde(rename = "stack_depth_drops", default)]
    pub stack_depth_drops: u64,
    #[serde(rename = "reserved_label_drops", default)]
    pub reserved_label_drops: u64,
    #[serde(rename = "disabled_iface_drops", default)]
    pub disabled_iface_drops: u64,
    #[serde(rename = "mtu_exceeded_drops", default)]
    pub mtu_exceeded_drops: u64,
    #[serde(rename = "unresolved_nexthop_drops", default)]
    pub unresolved_nexthop_drops: u64,
    #[serde(rename = "multicast_drops", default)]
    pub multicast_drops: u64,
    #[serde(rename = "ha_standby_drops", default)]
    pub ha_standby_drops: u64,
}

fn u32_is_zero(v: &u32) -> bool {
    *v == 0
}
