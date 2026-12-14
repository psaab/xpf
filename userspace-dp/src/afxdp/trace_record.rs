//! Fixed-size trace record types, stage/drop taxonomy, and filters (`#19586`).

use super::super::capture::CapturePrefixFilter;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) const MAX_TRACE_STAGES: usize = 16;
pub(crate) const DEFAULT_TRACE_MAX_PACKETS: u32 = 64;
pub(crate) const MAX_TRACE_SLOTS: usize = 1024;
pub(crate) const DEFAULT_TRACE_TIMEOUT_SECS: u64 = 60;
pub(crate) const MAX_TRACE_TIMEOUT_SECS: u64 = 600;

/// Pipeline stage identifier recorded inside each packet trace.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TraceStageKind {
    #[default]
    None = 0,
    Ingress = 1,
    TunnelDecap = 2,
    Screen = 3,
    InputFilter = 4,
    SessionLookup = 5,
    Nat = 6,
    Policy = 7,
    FibLookup = 8,
    OutputFilter = 9,
    Rewrite = 10,
    CosQueue = 11,
    EgressTx = 12,
    Drop = 13,
}

impl TraceStageKind {
    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Ingress,
            2 => Self::TunnelDecap,
            3 => Self::Screen,
            4 => Self::InputFilter,
            5 => Self::SessionLookup,
            6 => Self::Nat,
            7 => Self::Policy,
            8 => Self::FibLookup,
            9 => Self::OutputFilter,
            10 => Self::Rewrite,
            11 => Self::CosQueue,
            12 => Self::EgressTx,
            13 => Self::Drop,
            _ => Self::None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Ingress => "ingress",
            Self::TunnelDecap => "tunnel_decap",
            Self::Screen => "screen",
            Self::InputFilter => "input_filter",
            Self::SessionLookup => "session_lookup",
            Self::Nat => "nat",
            Self::Policy => "policy",
            Self::FibLookup => "fib_lookup",
            Self::OutputFilter => "output_filter",
            Self::Rewrite => "rewrite",
            Self::CosQueue => "cos_queue",
            Self::EgressTx => "egress_tx",
            Self::Drop => "drop",
        }
    }
}

/// Verdict recorded by an individual stage.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TraceStageOutcome {
    #[default]
    Pass = 0,
    Hit = 1,
    Miss = 2,
    Applied = 3,
    Permit = 4,
    Deny = 5,
    Reject = 6,
    Drop = 7,
    SlowPath = 8,
    Redirect = 9,
    LocalDelivery = 10,
}

impl TraceStageOutcome {
    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Hit,
            2 => Self::Miss,
            3 => Self::Applied,
            4 => Self::Permit,
            5 => Self::Deny,
            6 => Self::Reject,
            7 => Self::Drop,
            8 => Self::SlowPath,
            9 => Self::Redirect,
            10 => Self::LocalDelivery,
            _ => Self::Pass,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Hit => "hit",
            Self::Miss => "miss",
            Self::Applied => "applied",
            Self::Permit => "permit",
            Self::Deny => "deny",
            Self::Reject => "reject",
            Self::Drop => "drop",
            Self::SlowPath => "slow_path",
            Self::Redirect => "redirect",
            Self::LocalDelivery => "local_delivery",
        }
    }
}

/// Terminal disposition of a traced packet.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TraceVerdict {
    #[default]
    Unknown = 0,
    Forward = 1,
    LocalDelivery = 2,
    SlowPath = 3,
    Drop = 4,
    FabricRedirect = 5,
    TunnelEncap = 6,
}

impl TraceVerdict {
    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Forward,
            2 => Self::LocalDelivery,
            3 => Self::SlowPath,
            4 => Self::Drop,
            5 => Self::FabricRedirect,
            6 => Self::TunnelEncap,
            _ => Self::Unknown,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Forward => "forward",
            Self::LocalDelivery => "local_delivery",
            Self::SlowPath => "slow_path",
            Self::Drop => "drop",
            Self::FabricRedirect => "fabric_redirect",
            Self::TunnelEncap => "tunnel_encap",
        }
    }
}

/// Compact drop reason taxonomy stored inline in `TraceRecord` without allocation.
#[repr(u16)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum TraceDropReason {
    #[default]
    None = 0,
    MetadataInvalid = 1,
    ConfigGenMismatch = 2,
    FibGenMismatch = 3,
    ScreenDrop = 4,
    InputFilterDiscard = 5,
    InputFilterReject = 6,
    PolicyDeny = 7,
    PolicyReject = 8,
    NoRoute = 9,
    DiscardRoute = 10,
    RejectRoute = 11,
    MissingNeighbor = 12,
    NatAllocFail = 13,
    NoEgressBinding = 14,
    OutputFilterDiscard = 15,
    HostInboundDenied = 16,
    HaInactive = 17,
    TtlExceeded = 18,
    FragmentDrop = 19,
    MartianDrop = 20,
    TxRingFull = 21,
    Other = 255,
}

impl TraceDropReason {
    pub(crate) fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::MetadataInvalid,
            2 => Self::ConfigGenMismatch,
            3 => Self::FibGenMismatch,
            4 => Self::ScreenDrop,
            5 => Self::InputFilterDiscard,
            6 => Self::InputFilterReject,
            7 => Self::PolicyDeny,
            8 => Self::PolicyReject,
            9 => Self::NoRoute,
            10 => Self::DiscardRoute,
            11 => Self::RejectRoute,
            12 => Self::MissingNeighbor,
            13 => Self::NatAllocFail,
            14 => Self::NoEgressBinding,
            15 => Self::OutputFilterDiscard,
            16 => Self::HostInboundDenied,
            17 => Self::HaInactive,
            18 => Self::TtlExceeded,
            19 => Self::FragmentDrop,
            20 => Self::MartianDrop,
            21 => Self::TxRingFull,
            255 => Self::Other,
            _ => Self::None,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::MetadataInvalid => "metadata_invalid",
            Self::ConfigGenMismatch => "config_gen_mismatch",
            Self::FibGenMismatch => "fib_gen_mismatch",
            Self::ScreenDrop => "screen_drop",
            Self::InputFilterDiscard => "input_filter_discard",
            Self::InputFilterReject => "input_filter_reject",
            Self::PolicyDeny => "policy_deny",
            Self::PolicyReject => "policy_reject",
            Self::NoRoute => "no_route",
            Self::DiscardRoute => "discard_route",
            Self::RejectRoute => "reject_route",
            Self::MissingNeighbor => "missing_neighbor",
            Self::NatAllocFail => "nat_alloc_fail",
            Self::NoEgressBinding => "no_egress_binding",
            Self::OutputFilterDiscard => "output_filter_discard",
            Self::HostInboundDenied => "host_inbound_denied",
            Self::HaInactive => "ha_inactive",
            Self::TtlExceeded => "ttl_exceeded",
            Self::FragmentDrop => "fragment_drop",
            Self::MartianDrop => "martian_drop",
            Self::TxRingFull => "tx_ring_full",
            Self::Other => "other",
        }
    }
}

/// NAT kind bitmask recorded in a trace.
pub(crate) const TRACE_NAT_NONE: u8 = 0;
pub(crate) const TRACE_NAT_SNAT: u8 = 1 << 0;
pub(crate) const TRACE_NAT_DNAT: u8 = 1 << 1;
pub(crate) const TRACE_NAT_STATIC: u8 = 1 << 2;
pub(crate) const TRACE_NAT_NAT64: u8 = 1 << 3;
pub(crate) const TRACE_NAT_NPTV6: u8 = 1 << 4;

pub(crate) fn nat_kind_label(kind: u8) -> String {
    if kind == 0 {
        return String::new();
    }
    let mut parts = Vec::with_capacity(4);
    if (kind & TRACE_NAT_SNAT) != 0 {
        parts.push("snat");
    }
    if (kind & TRACE_NAT_DNAT) != 0 {
        parts.push("dnat");
    }
    if (kind & TRACE_NAT_STATIC) != 0 {
        parts.push("static");
    }
    if (kind & TRACE_NAT_NAT64) != 0 {
        parts.push("nat64");
    }
    if (kind & TRACE_NAT_NPTV6) != 0 {
        parts.push("nptv6");
    }
    parts.join("+")
}

/// Fixed-size stage decision entry (zero heap allocation).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TraceStageEntry {
    pub stage: TraceStageKind,
    pub outcome: TraceStageOutcome,
    /// Stage-specific compact numeric identifiers (e.g. rule/term/policy/VRF/queue IDs).
    pub detail_a: u32,
    pub detail_b: u32,
    pub detail_c: u32,
    /// Optional IP address detail (e.g. FIB nexthop IP).
    pub detail_ip_family: u8,
    pub detail_ip: [u8; 16],
}

/// Complete fixed-size trace record for one traced packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TraceRecord {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub worker_id: u32,
    pub ingress_ifindex: i32,
    pub ingress_queue: u32,
    pub vlan_id: u16,
    pub ingress_zone_id: u16,
    pub egress_zone_id: u16,
    pub addr_family: u8,
    pub protocol: u8,
    pub pkt_len: u16,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub nat_applied: bool,
    pub nat_kind: u8,
    pub nat_rule_id: u32,
    pub nat_src_addr_family: u8,
    pub nat_dst_addr_family: u8,
    pub nat_src_ip: [u8; 16],
    pub nat_dst_ip: [u8; 16],
    pub nat_src_port: u16,
    pub nat_dst_port: u16,
    pub session_hit: bool,
    pub session_id: u64,
    pub policy_id: u32,
    pub fib_table_id: u32,
    pub fib_nexthop_family: u8,
    pub fib_nexthop_ip: [u8; 16],
    pub egress_ifindex: i32,
    pub egress_cos_queue: u8,
    pub verdict: TraceVerdict,
    pub drop_reason: TraceDropReason,
    pub stage_count: u8,
    pub stages: [TraceStageEntry; MAX_TRACE_STAGES],
}

pub(crate) const MAX_TRACE_IFINDEXES: usize = 32;

/// Filter selecting which packets are traced while trace is armed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TraceFilter {
    /// Exact logical ingress ifindexes to match (`ingress_ifindex_count == 0`
    /// and `ingress_parent_ifindex == 0` means match any interface).
    pub ingress_ifindexes: [i32; MAX_TRACE_IFINDEXES],
    pub ingress_ifindex_count: u8,
    /// When nonzero, matches any logical unit arriving on this physical parent
    /// trunk (independent of child count or snapshot row order) (#19698).
    pub ingress_parent_ifindex: i32,
    pub ingress_zone_id: u16, // 0 = any
    pub protocol: u8,         // 0 = any
    pub src: CapturePrefixFilter,
    pub dst: CapturePrefixFilter,
    pub src_port: u16, // 0 = any
    pub dst_port: u16, // 0 = any
}

impl Default for TraceFilter {
    fn default() -> Self {
        Self {
            ingress_ifindexes: [0; MAX_TRACE_IFINDEXES],
            ingress_ifindex_count: 0,
            ingress_parent_ifindex: 0,
            ingress_zone_id: 0,
            protocol: 0,
            src: CapturePrefixFilter::default(),
            dst: CapturePrefixFilter::default(),
            src_port: 0,
            dst_port: 0,
        }
    }
}

impl TraceFilter {
    #[inline]
    pub(crate) fn matches_ingress_interface(
        &self,
        logical_ingress_ifindex: i32,
        physical_ingress_ifindex: i32,
    ) -> bool {
        if self.ingress_ifindex_count == 0 && self.ingress_parent_ifindex == 0 {
            return true;
        }
        if self.ingress_parent_ifindex != 0
            && (physical_ingress_ifindex == self.ingress_parent_ifindex
                || logical_ingress_ifindex == self.ingress_parent_ifindex)
        {
            return true;
        }
        let n = (self.ingress_ifindex_count as usize).min(MAX_TRACE_IFINDEXES);
        for &target in &self.ingress_ifindexes[..n] {
            if target != 0 && target == logical_ingress_ifindex {
                return true;
            }
        }
        false
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn matches(
        &self,
        ingress_ifindex: i32,
        physical_ingress_ifindex: i32,
        ingress_zone_id: u16,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
    ) -> bool {
        if !self.matches_ingress_interface(ingress_ifindex, physical_ingress_ifindex) {
            return false;
        }
        if self.ingress_zone_id != 0 && self.ingress_zone_id != ingress_zone_id {
            return false;
        }
        if self.protocol != 0 && self.protocol != protocol {
            return false;
        }
        if self.src.active && !self.src.matches_ip(src_ip) {
            return false;
        }
        if self.dst.active && !self.dst.matches_ip(dst_ip) {
            return false;
        }
        if self.src_port != 0 && self.src_port != src_port {
            return false;
        }
        if self.dst_port != 0 && self.dst_port != dst_port {
            return false;
        }
        true
    }
}

/// Configuration for one armed trace session.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TraceSessionConfig {
    pub filter: TraceFilter,
    pub max_packets: u32,
    pub timeout_secs: u64,
}

impl Default for TraceSessionConfig {
    fn default() -> Self {
        Self {
            filter: TraceFilter::default(),
            max_packets: DEFAULT_TRACE_MAX_PACKETS,
            timeout_secs: DEFAULT_TRACE_TIMEOUT_SECS,
        }
    }
}

/// Convert `IpAddr` into `(addr_family, [u8; 16])` with zero heap allocation.
#[inline]
pub(crate) fn ip_to_bytes(ip: IpAddr) -> (u8, [u8; 16]) {
    let mut buf = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => {
            buf[..4].copy_from_slice(&v4.octets());
            (libc::AF_INET as u8, buf)
        }
        IpAddr::V6(v6) => {
            buf.copy_from_slice(&v6.octets());
            (libc::AF_INET6 as u8, buf)
        }
    }
}

/// Convert `(addr_family, [u8; 16])` back to string (control-plane read path only).
pub(crate) fn ip_bytes_to_string(family: u8, bytes: &[u8; 16]) -> String {
    if family == libc::AF_INET as u8 {
        Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()
    } else if family == libc::AF_INET6 as u8 {
        Ipv6Addr::from(*bytes).to_string()
    } else {
        String::new()
    }
}
