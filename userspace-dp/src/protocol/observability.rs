//! Control-socket wire shapes for AF_XDP packet capture, per-packet stage
//! tracing, and per-stage RDTSCP cycle profiling (`#19586`).
//!
//! Mirrored on the Go side by `pkg/dataplane/userspace/observability_protocol.go`.
//! Every field on `ControlRequest`/`ControlResponse` is wrapped in a single
//! optional `observability` envelope (`omitempty` / `skip_serializing_if`) so
//! non-observability RPCs remain byte-identical.

use serde::{Deserialize, Serialize};

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}
fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}
fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}
fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct ObservabilityControlRequest {
    /// Action verb: `"start"`, `"stop"`, `"drain"`, `"status"`, `"reset"`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureControlRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<TraceControlRequest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileControlRequest>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct CaptureControlRequest {
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub session_id: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ifindexes: Vec<i32>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub direction: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub snaplen: u16,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub max_packets: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub timeout_secs: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub drain_max: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub src_prefix: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dst_prefix: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub port: u16,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub src_port: u16,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub dst_port: u16,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct TraceControlRequest {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub ingress_ifindex: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub zone: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub src_prefix: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dst_prefix: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub src_port: u16,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub dst_port: u16,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_packets: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub timeout_secs: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct ProfileControlRequest {
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub stride: u32,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub timeout_secs: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reset: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct ObservabilityControlResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureControlResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<TraceControlResponse>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileControlResponse>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct CapturePacketWire {
    #[serde(default)]
    pub ts_sec: u64,
    #[serde(default)]
    pub ts_nsec: u32,
    #[serde(default)]
    pub ifindex: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub interface: String,
    #[serde(default)]
    pub queue_id: u32,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub link_type: u16,
    #[serde(default)]
    pub orig_len: u16,
    /// Lowercase hex-encoded captured packet bytes (avoids extra base64 dep).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data_hex: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct CaptureControlResponse {
    #[serde(default)]
    pub session_id: u64,
    #[serde(default)]
    pub armed: bool,
    #[serde(default)]
    pub captured_total: u64,
    #[serde(default)]
    pub dropped_total: u64,
    #[serde(default)]
    pub pending_packets: u64,
    #[serde(default)]
    pub max_packets: u64,
    #[serde(default)]
    pub snaplen: u16,
    #[serde(default)]
    pub remaining_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packets: Vec<CapturePacketWire>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct TraceStageWire {
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub outcome: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub detail_a: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub detail_b: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub detail_c: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail_ip: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct TraceRecordWire {
    #[serde(default)]
    pub seq: u64,
    #[serde(default)]
    pub timestamp_ns: u64,
    #[serde(default)]
    pub worker_id: u32,
    #[serde(default)]
    pub ingress_ifindex: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ingress_interface: String,
    #[serde(default)]
    pub ingress_queue: u32,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub vlan_id: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ingress_zone: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub egress_zone: String,
    #[serde(default)]
    pub protocol: u8,
    #[serde(default)]
    pub pkt_len: u16,
    #[serde(default)]
    pub src_ip: String,
    #[serde(default)]
    pub dst_ip: String,
    #[serde(default)]
    pub src_port: u16,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default, skip_serializing_if = "is_false")]
    pub nat_applied: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nat_kind: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub nat_rule_id: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nat_src_ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nat_dst_ip: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub nat_src_port: u16,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub nat_dst_port: u16,
    #[serde(default, skip_serializing_if = "is_false")]
    pub session_hit: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub session_id: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub policy_id: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub fib_table_id: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fib_nexthop: String,
    #[serde(default)]
    pub egress_ifindex: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub egress_interface: String,
    #[serde(default)]
    pub egress_cos_queue: u8,
    #[serde(default)]
    pub verdict: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub drop_reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<TraceStageWire>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct TraceControlResponse {
    #[serde(default)]
    pub session_id: u64,
    #[serde(default)]
    pub armed: bool,
    #[serde(default)]
    pub max_packets: u32,
    #[serde(default)]
    pub captured_packets: u32,
    #[serde(default)]
    pub remaining_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<TraceRecordWire>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct ProfileStageWire {
    #[serde(default)]
    pub stage: String,
    #[serde(default)]
    pub calls: u64,
    #[serde(default)]
    pub packets: u64,
    #[serde(default)]
    pub raw_cycles: u64,
    #[serde(default)]
    pub corrected_cycles: u64,
    #[serde(default)]
    pub cycles_per_pkt: f64,
    #[serde(default)]
    pub ns_per_pkt: f64,
    #[serde(default)]
    pub cpu_share_pct: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct ProfileControlResponse {
    #[serde(default)]
    pub armed: bool,
    #[serde(default)]
    pub generation: u64,
    #[serde(default)]
    pub stride: u32,
    #[serde(default)]
    pub clock_source: String,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub tsc_ghz: f64,
    #[serde(default)]
    pub bracket_overhead_cycles: u64,
    #[serde(default)]
    pub remaining_ms: u64,
    #[serde(default)]
    pub total_cycles_per_pkt: f64,
    #[serde(default)]
    pub total_ns_per_pkt: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<ProfileStageWire>,
}
