//! CGNAT PBA HA block lease replication, RFC 8158 attribution log drain, and
//! live NAT consistency audit wire types (#19581).

use serde::{Deserialize, Serialize};

/// HA-replicated dynamic Port Block Allocation (RFC 6888) block lease wire
/// record (`pba_sync_export` / `pba_sync_import`).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct PbaBlockSyncWire {
    #[serde(default)]
    pub pool_name: String,
    #[serde(default)]
    pub subscriber_ip: String,
    #[serde(default)]
    pub routing_scope: u32,
    #[serde(default)]
    pub external_ip: String,
    #[serde(default)]
    pub port_low: u16,
    #[serde(default)]
    pub port_high: u16,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub remaining_active_ns: u64,
    #[serde(default)]
    pub remaining_hold_down_ns: u64,
    /// `1` = active owned block, `2` = hold-down quarantine.
    #[serde(default)]
    pub state: u8,
}

/// Drained RFC 8158 CGNAT attribution / quota event wire record (`nat_log_drain`).
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct NatLogEventWire {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub pool_name: String,
    #[serde(default)]
    pub subscriber_ip: String,
    #[serde(default)]
    pub external_ip: String,
    #[serde(default)]
    pub routing_scope: u32,
    #[serde(default)]
    pub port_low: u16,
    #[serde(default)]
    pub port_high: u16,
    #[serde(default)]
    pub limit: u32,
    #[serde(default)]
    pub timestamp_ns: u64,
}

/// One confirmed invariant violation reported by `nat_consistency_audit`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct NatConsistencyViolationWire {
    #[serde(default)]
    pub check: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pool_name: String,
    #[serde(default)]
    pub detail: String,
}

/// Summary report returned by `nat_consistency_audit`.
#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
pub(crate) struct NatConsistencyReportWire {
    #[serde(default)]
    pub consistent: bool,
    #[serde(default)]
    pub pools_audited: u64,
    #[serde(default)]
    pub active_sessions: u64,
    #[serde(default)]
    pub allocated_ports: u64,
    #[serde(default)]
    pub active_pba_blocks: u64,
    #[serde(default)]
    pub quarantined_blocks: u64,
    #[serde(default)]
    pub pcp_pins: u64,
    #[serde(default)]
    pub transient_findings: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub violations: Vec<NatConsistencyViolationWire>,
}
