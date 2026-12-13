//! L7 DPI configuration and telemetry wire DTOs (#19583).
//!
//! Kept in a dedicated leaf module under `protocol/` so `snapshot.rs`,
//! `security.rs`, and `status.rs` stay well below modularity thresholds.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Binding from a built-in L7 protocol key (e.g. `"tls"`, `"http"`, `"quic"`)
/// to its Go-assigned stable `app_id` and operator-facing name/category.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct DpiProtocolBindingSnapshot {
    #[serde(default)]
    pub protocol: String,
    #[serde(rename = "app_id", default)]
    pub app_id: u16,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub category: String,
}

/// Custom L7 application signature rule compiled from `services
/// application-identification application <name> ...`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct DpiCustomSignatureSnapshot {
    #[serde(rename = "app_id", default)]
    pub app_id: u16,
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub category: String,
    #[serde(rename = "base_protocol", default, skip_serializing_if = "String::is_empty")]
    pub base_protocol: String,
    #[serde(rename = "ip_proto", default, skip_serializing_if = "dpi_u8_is_zero")]
    pub ip_proto: u8,
    #[serde(rename = "dst_port_low", default, skip_serializing_if = "dpi_u16_is_zero")]
    pub dst_port_low: u16,
    #[serde(rename = "dst_port_high", default, skip_serializing_if = "dpi_u16_is_zero")]
    pub dst_port_high: u16,
    #[serde(
        default,
        deserialize_with = "crate::protocol::null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub hostnames: Vec<String>,
    #[serde(
        rename = "sni_patterns",
        default,
        deserialize_with = "crate::protocol::null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub sni_patterns: Vec<String>,
    #[serde(
        rename = "payload_prefix_hex",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub payload_prefix_hex: String,
}

/// Snapshot configuration for the per-worker L7 DPI engine.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct DpiConfigSnapshot {
    #[serde(default)]
    pub enabled: bool,
    #[serde(rename = "max_packets", default, skip_serializing_if = "dpi_u8_is_zero")]
    pub max_packets: u8,
    #[serde(rename = "max_bytes", default, skip_serializing_if = "crate::protocol::u32_is_zero")]
    pub max_bytes: u32,
    #[serde(rename = "pending_action", default, skip_serializing_if = "String::is_empty")]
    pub pending_action: String,
    #[serde(
        rename = "builtin_bindings",
        default,
        deserialize_with = "crate::protocol::null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub builtin_bindings: Vec<DpiProtocolBindingSnapshot>,
    #[serde(
        rename = "custom_signatures",
        default,
        deserialize_with = "crate::protocol::null_tolerant_vec",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub custom_signatures: Vec<DpiCustomSignatureSnapshot>,
}

/// Aggregated L7 DPI telemetry reported inside `ProcessStatus`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct DpiStatusSnapshot {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub backend: String,
    #[serde(rename = "packets_inspected", default)]
    pub packets_inspected: u64,
    #[serde(rename = "bytes_inspected", default)]
    pub bytes_inspected: u64,
    #[serde(rename = "flows_classified", default)]
    pub flows_classified: u64,
    #[serde(rename = "flows_unknown_final", default)]
    pub flows_unknown_final: u64,
    #[serde(rename = "flows_budget_exhausted", default)]
    pub flows_budget_exhausted: u64,
    #[serde(rename = "flows_bypassed_finalized", default)]
    pub flows_bypassed_finalized: u64,
    #[serde(rename = "late_binding_permits", default)]
    pub late_binding_permits: u64,
    #[serde(rename = "late_binding_denies", default)]
    pub late_binding_denies: u64,
    #[serde(rename = "late_binding_rejects", default)]
    pub late_binding_rejects: u64,
    #[serde(rename = "late_binding_cos_overrides", default)]
    pub late_binding_cos_overrides: u64,
    #[serde(rename = "late_binding_pbr_overrides", default)]
    pub late_binding_pbr_overrides: u64,
    #[serde(rename = "custom_signature_hits", default)]
    pub custom_signature_hits: u64,
    #[serde(rename = "table_capacity_skips", default)]
    pub table_capacity_skips: u64,
    #[serde(rename = "flows_seeded_from_ha_sync", default)]
    pub flows_seeded_from_ha_sync: u64,
    #[serde(
        rename = "protocol_flows",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub protocol_flows: BTreeMap<String, u64>,
}

pub(crate) fn dpi_u8_is_zero(v: &u8) -> bool {
    *v == 0
}

pub(crate) fn dpi_u16_is_zero(v: &u16) -> bool {
    *v == 0
}
