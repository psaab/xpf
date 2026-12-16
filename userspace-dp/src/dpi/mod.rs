//! Pure-Rust, lock-free, per-worker L7 Deep Packet Inspection (DPI) engine (#19583).
//!
//! Design invariants:
//! - Strictly thread-local per worker (`DpiWorkerState`): zero cross-worker locks,
//!   zero fast-path atomics, and zero heap allocations on the packet inspection path.
//! - Bounded inspection budget (`max_packets`, `max_bytes`): once a flow classifies
//!   or exhausts its budget it transitions to a terminal state (`Classified` or
//!   `FinalizedUnknown`) and bypasses payload inspection for the rest of its life
//!   (zero steady-state overhead on elephant flows).
//! - When DPI is disabled in config (`!catalog.enabled`), the fast-path cost is a
//!   single predicted-not-taken boolean branch.
//! - Built-in pure-Rust dissectors cover TLS (ClientHello SNI/ALPN), HTTP/1.x (Host),
//!   HTTP/2 preface, QUIC Initial (RFC 9001 v1/v2 AEAD decryption + SNI),
//!   DNS (UDP/TCP QNAME), SSH, WireGuard, NTP, BGP, SMTP, Redis, Postgres, and MySQL,
//!   plus immutable `ArcSwap`-published custom hostname/SNI/port/payload overlays.
//! - Optional `--features libndpi` backend adapter seam (`libndpi.rs`) keeps default
//!   builds 100% offline with zero extra `DT_NEEDED` shared libraries.

pub(crate) mod catalog;
pub(crate) mod dissectors;
pub(crate) mod dissectors_ext;
pub(crate) mod late_binding;
pub(crate) mod libndpi;
pub(crate) mod reassembly;
pub(crate) mod worker;

#[cfg(test)]
#[path = "dpi_tests.rs"]
mod dpi_tests;

#[cfg(test)]
mod parity_19812_tests;

#[cfg(test)]
mod tests_19976;

#[cfg(test)]
mod tests_19979;

pub(crate) use catalog::DpiCatalog;
pub(crate) use dissectors::{DissectResult, HostSource, inspect_l4_payload};
pub(crate) use late_binding::{
    LateBindingAction, LateBindingPolicyContext, evaluate_late_binding_policy,
};
pub(crate) use worker::{DpiPacketOutcome, DpiWorkerState};

/// Maximum inline hostname / SNI length stored without heap allocation.
/// Matches RFC 1035 / RFC 6066 255-byte hostname limit so valid FQDNs are never
/// silently truncated on suffix/exact matching.
pub(crate) const MAX_INLINE_HOST_LEN: usize = 255;

/// Built-in L7 protocol identifiers recognized by the pure-Rust DPI dissectors.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) enum L7Proto {
    #[default]
    Unknown = 0,
    Tls = 1,
    Http = 2,
    Http2 = 3,
    Quic = 4,
    Dns = 5,
    Ssh = 6,
    WireGuard = 7,
    Ntp = 8,
    Bgp = 9,
    Smtp = 10,
    Redis = 11,
    Postgres = 12,
    Mysql = 13,
    Mqtt = 14,
    Kafka = 15,
    Smb = 16,
    Ldap = 17,
    Sip = 18,
    Rtmp = 19,
    Stun = 20,
    Snmp = 21,
    Grpc = 22,
    Doh = 23,
}

impl L7Proto {
    pub(crate) const COUNT: usize = 24;

    pub(crate) const ALL: [L7Proto; Self::COUNT] = [
        L7Proto::Unknown,
        L7Proto::Tls,
        L7Proto::Http,
        L7Proto::Http2,
        L7Proto::Quic,
        L7Proto::Dns,
        L7Proto::Ssh,
        L7Proto::WireGuard,
        L7Proto::Ntp,
        L7Proto::Bgp,
        L7Proto::Smtp,
        L7Proto::Redis,
        L7Proto::Postgres,
        L7Proto::Mysql,
        L7Proto::Mqtt,
        L7Proto::Kafka,
        L7Proto::Smb,
        L7Proto::Ldap,
        L7Proto::Sip,
        L7Proto::Rtmp,
        L7Proto::Stun,
        L7Proto::Snmp,
        L7Proto::Grpc,
        L7Proto::Doh,
    ];

    #[inline]
    pub(crate) const fn index(self) -> usize {
        self as usize
    }

    /// Canonical Junos-style dynamic-application name.
    pub(crate) const fn canonical_name(self) -> &'static str {
        match self {
            L7Proto::Unknown => "UNKNOWN",
            L7Proto::Tls => "junos:TLS",
            L7Proto::Http => "junos:HTTP",
            L7Proto::Http2 => "junos:HTTP2",
            L7Proto::Quic => "junos:QUIC",
            L7Proto::Dns => "junos:DNS",
            L7Proto::Ssh => "junos:SSH",
            L7Proto::WireGuard => "junos:WIREGUARD",
            L7Proto::Ntp => "junos:NTP",
            L7Proto::Bgp => "junos:BGP",
            L7Proto::Smtp => "junos:SMTP",
            L7Proto::Redis => "junos:REDIS",
            L7Proto::Postgres => "junos:POSTGRES",
            L7Proto::Mysql => "junos:MYSQL",
            L7Proto::Mqtt => "junos:MQTT",
            L7Proto::Kafka => "junos:KAFKA",
            L7Proto::Smb => "junos:SMB",
            L7Proto::Ldap => "junos:LDAP",
            L7Proto::Sip => "junos:SIP",
            L7Proto::Rtmp => "junos:RTMP",
            L7Proto::Stun => "junos:STUN",
            L7Proto::Snmp => "junos:SNMP",
            L7Proto::Grpc => "junos:GRPC",
            L7Proto::Doh => "junos:DOH",
        }
    }

    /// Lowercase short protocol key used in snapshot bindings and metrics.
    pub(crate) const fn short_name(self) -> &'static str {
        match self {
            L7Proto::Unknown => "unknown",
            L7Proto::Tls => "tls",
            L7Proto::Http => "http",
            L7Proto::Http2 => "http2",
            L7Proto::Quic => "quic",
            L7Proto::Dns => "dns",
            L7Proto::Ssh => "ssh",
            L7Proto::WireGuard => "wireguard",
            L7Proto::Ntp => "ntp",
            L7Proto::Bgp => "bgp",
            L7Proto::Smtp => "smtp",
            L7Proto::Redis => "redis",
            L7Proto::Postgres => "postgres",
            L7Proto::Mysql => "mysql",
            L7Proto::Mqtt => "mqtt",
            L7Proto::Kafka => "kafka",
            L7Proto::Smb => "smb",
            L7Proto::Ldap => "ldap",
            L7Proto::Sip => "sip",
            L7Proto::Rtmp => "rtmp",
            L7Proto::Stun => "stun",
            L7Proto::Snmp => "snmp",
            L7Proto::Grpc => "grpc",
            L7Proto::Doh => "doh",
        }
    }

    /// Default application category for `application-category` matching.
    pub(crate) const fn default_category(self) -> &'static str {
        match self {
            L7Proto::Unknown => "",
            L7Proto::Tls => "encrypted",
            L7Proto::Http | L7Proto::Http2 | L7Proto::Quic | L7Proto::Grpc => "web",
            L7Proto::Dns | L7Proto::Ntp | L7Proto::Snmp | L7Proto::Doh => "infrastructure",
            L7Proto::Ssh => "remote-access",
            L7Proto::WireGuard => "vpn",
            L7Proto::Bgp => "routing",
            L7Proto::Smtp => "mail",
            L7Proto::Redis | L7Proto::Postgres | L7Proto::Mysql => "database",
            L7Proto::Mqtt => "iot",
            L7Proto::Kafka => "messaging",
            L7Proto::Smb => "file-sharing",
            L7Proto::Ldap => "directory",
            L7Proto::Sip | L7Proto::Stun => "voip",
            L7Proto::Rtmp => "media",
        }
    }

    /// Fallback built-in `app_id` used when no Go snapshot binding map is supplied
    /// (e.g., standalone Rust unit tests). Production snapshots populate `app_id`
    /// from Go's `AssignStableAppIDs` so Go and Rust always agree identically.
    pub(crate) const fn default_app_id(self) -> u16 {
        match self {
            L7Proto::Unknown => 0,
            L7Proto::Tls => 60001,
            L7Proto::Http => 60002,
            L7Proto::Http2 => 60003,
            L7Proto::Quic => 60004,
            L7Proto::Dns => 60005,
            L7Proto::Ssh => 60006,
            L7Proto::WireGuard => 60007,
            L7Proto::Ntp => 60008,
            L7Proto::Bgp => 60009,
            L7Proto::Smtp => 60010,
            L7Proto::Redis => 60011,
            L7Proto::Postgres => 60012,
            L7Proto::Mysql => 60013,
            L7Proto::Mqtt => 60014,
            L7Proto::Kafka => 60015,
            L7Proto::Smb => 60016,
            L7Proto::Ldap => 60017,
            L7Proto::Sip => 60018,
            L7Proto::Rtmp => 60019,
            L7Proto::Stun => 60020,
            L7Proto::Snmp => 60021,
            L7Proto::Grpc => 60022,
            L7Proto::Doh => 60023,
        }
    }

    /// Resolve a protocol name (short key, canonical `junos:*`, or common alias).
    /// Strips at most one case-insensitive `junos:` or `junos-` prefix with zero
    /// heap allocations so Go (`isValidCustomAppProtocolHint`) and Rust match 1:1 (#19633).
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        let trimmed = name.trim();
        let stripped = if trimmed.len() >= 6
            && (trimmed.as_bytes()[..6].eq_ignore_ascii_case(b"junos:")
                || trimmed.as_bytes()[..6].eq_ignore_ascii_case(b"junos-"))
        {
            &trimmed[6..]
        } else {
            trimmed
        };
        if stripped.eq_ignore_ascii_case("tls")
            || stripped.eq_ignore_ascii_case("ssl")
            || stripped.eq_ignore_ascii_case("https")
        {
            Some(L7Proto::Tls)
        } else if stripped.eq_ignore_ascii_case("http") {
            Some(L7Proto::Http)
        } else if stripped.eq_ignore_ascii_case("http2") || stripped.eq_ignore_ascii_case("h2") {
            Some(L7Proto::Http2)
        } else if stripped.eq_ignore_ascii_case("quic") || stripped.eq_ignore_ascii_case("http3") {
            Some(L7Proto::Quic)
        } else if stripped.eq_ignore_ascii_case("dns") {
            Some(L7Proto::Dns)
        } else if stripped.eq_ignore_ascii_case("ssh") {
            Some(L7Proto::Ssh)
        } else if stripped.eq_ignore_ascii_case("wireguard") || stripped.eq_ignore_ascii_case("wg")
        {
            Some(L7Proto::WireGuard)
        } else if stripped.eq_ignore_ascii_case("ntp") {
            Some(L7Proto::Ntp)
        } else if stripped.eq_ignore_ascii_case("bgp") {
            Some(L7Proto::Bgp)
        } else if stripped.eq_ignore_ascii_case("smtp") {
            Some(L7Proto::Smtp)
        } else if stripped.eq_ignore_ascii_case("redis") {
            Some(L7Proto::Redis)
        } else if stripped.eq_ignore_ascii_case("postgres")
            || stripped.eq_ignore_ascii_case("postgresql")
        {
            Some(L7Proto::Postgres)
        } else if stripped.eq_ignore_ascii_case("mysql") {
            Some(L7Proto::Mysql)
        } else if stripped.eq_ignore_ascii_case("mqtt") {
            Some(L7Proto::Mqtt)
        } else if stripped.eq_ignore_ascii_case("kafka") {
            Some(L7Proto::Kafka)
        } else if stripped.eq_ignore_ascii_case("smb")
            || stripped.eq_ignore_ascii_case("smb2")
            || stripped.eq_ignore_ascii_case("cifs")
        {
            Some(L7Proto::Smb)
        } else if stripped.eq_ignore_ascii_case("ldap") {
            Some(L7Proto::Ldap)
        } else if stripped.eq_ignore_ascii_case("sip") {
            Some(L7Proto::Sip)
        } else if stripped.eq_ignore_ascii_case("rtmp") {
            Some(L7Proto::Rtmp)
        } else if stripped.eq_ignore_ascii_case("stun") {
            Some(L7Proto::Stun)
        } else if stripped.eq_ignore_ascii_case("snmp") {
            Some(L7Proto::Snmp)
        } else if stripped.eq_ignore_ascii_case("grpc") {
            Some(L7Proto::Grpc)
        } else if stripped.eq_ignore_ascii_case("doh") {
            Some(L7Proto::Doh)
        } else {
            None
        }
    }
}

/// Fixed-capacity inline ASCII hostname / SNI buffer (zero heap allocations).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct InlineHostBuf {
    buf: [u8; MAX_INLINE_HOST_LEN],
    len: u8,
    /// True when the wire hostname exceeded [`MAX_INLINE_HOST_LEN`] bytes;
    /// exact/suffix matchers fail closed on truncated buffers.
    truncated: bool,
}

impl Default for InlineHostBuf {
    #[inline]
    fn default() -> Self {
        Self::empty()
    }
}

impl std::fmt::Debug for InlineHostBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("InlineHostBuf")
            .field(&self.as_str())
            .finish()
    }
}

impl InlineHostBuf {
    #[inline]
    pub(crate) const fn empty() -> Self {
        Self {
            buf: [0u8; MAX_INLINE_HOST_LEN],
            len: 0,
            truncated: false,
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub(crate) fn is_truncated(&self) -> bool {
        self.truncated
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }

    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        // Every writer only inserts valid ASCII bytes (0x21..=0x7E).
        std::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    #[inline]
    pub(crate) fn push_ascii_lower(&mut self, b: u8) -> bool {
        if !(0x21..=0x7e).contains(&b) {
            return false;
        }
        if (self.len as usize) >= MAX_INLINE_HOST_LEN {
            self.truncated = true;
            return false;
        }
        self.buf[self.len as usize] = b.to_ascii_lowercase();
        self.len += 1;
        true
    }

    /// Copy valid ASCII hostname bytes (lowercased, trailing dots stripped).
    /// Marks `truncated = true` if valid bytes exceed [`MAX_INLINE_HOST_LEN`].
    pub(crate) fn from_host_bytes(raw: &[u8]) -> Self {
        let mut out = Self::empty();
        // Trim leading/trailing ASCII whitespace and trailing root dot.
        let mut start = 0;
        let mut end = raw.len();
        while start < end && raw[start].is_ascii_whitespace() {
            start += 1;
        }
        while end > start && (raw[end - 1].is_ascii_whitespace() || raw[end - 1] == b'.') {
            end -= 1;
        }
        for &b in &raw[start..end] {
            if !out.push_ascii_lower(b) {
                if (out.len as usize) >= MAX_INLINE_HOST_LEN {
                    out.truncated = true;
                }
                break;
            }
        }
        out
    }
}

/// Lifecycle state of a flow's DPI classification.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DpiClassificationState {
    /// Not undergoing DPI (DPI disabled or flow ineligible).
    #[default]
    None = 0,
    /// Actively inspecting packets within the configured budget.
    Pending = 1,
    /// L7 application / protocol identified; no further DPI needed.
    Classified = 2,
    /// Inspection budget exhausted without classification; bypassed thereafter.
    FinalizedUnknown = 3,
}

impl DpiClassificationState {
    #[inline]
    pub(crate) const fn is_finalized(self) -> bool {
        matches!(self, Self::Classified | Self::FinalizedUnknown)
    }
}

/// Action while a session matching a `dynamic-application` policy is still in
/// `Pending` classification state (within the packet/byte inspection budget).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DpiPendingAction {
    /// Fail-open while within inspection budget (default; allows handshake/ClientHello).
    #[default]
    Permit = 0,
    /// Fail-closed while within inspection budget.
    Deny = 1,
}

impl DpiPendingAction {
    pub(crate) fn from_wire(s: &str) -> Self {
        if s.eq_ignore_ascii_case("deny") || s.eq_ignore_ascii_case("fail-closed") {
            Self::Deny
        } else {
            Self::Permit
        }
    }
}

/// Result of classifying a flow's L7 payload.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DpiVerdict {
    pub(crate) proto: L7Proto,
    pub(crate) app_id: u16,
    pub(crate) category_id: u16,
    pub(crate) finalized: bool,
    pub(crate) custom_match: bool,
    pub(crate) host: InlineHostBuf,
}

/// Worker-local plain u64 counters (aggregated across workers on status read —
/// zero atomic contention on the fast path).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DpiWorkerStats {
    pub(crate) packets_inspected: u64,
    pub(crate) bytes_inspected: u64,
    pub(crate) flows_classified: u64,
    pub(crate) flows_unknown_final: u64,
    pub(crate) flows_budget_exhausted: u64,
    pub(crate) flows_bypassed_finalized: u64,
    pub(crate) late_binding_permits: u64,
    pub(crate) late_binding_denies: u64,
    pub(crate) late_binding_rejects: u64,
    pub(crate) late_binding_cos_overrides: u64,
    pub(crate) late_binding_pbr_overrides: u64,
    pub(crate) custom_signature_hits: u64,
    pub(crate) table_capacity_skips: u64,
    pub(crate) flows_seeded_from_ha_sync: u64,
    pub(crate) per_proto_flows: [u64; L7Proto::COUNT],
}

impl DpiWorkerStats {
    pub(crate) fn accumulate(&mut self, other: &Self) {
        self.packets_inspected = self
            .packets_inspected
            .saturating_add(other.packets_inspected);
        self.bytes_inspected = self.bytes_inspected.saturating_add(other.bytes_inspected);
        self.flows_classified = self.flows_classified.saturating_add(other.flows_classified);
        self.flows_unknown_final = self
            .flows_unknown_final
            .saturating_add(other.flows_unknown_final);
        self.flows_budget_exhausted = self
            .flows_budget_exhausted
            .saturating_add(other.flows_budget_exhausted);
        self.flows_bypassed_finalized = self
            .flows_bypassed_finalized
            .saturating_add(other.flows_bypassed_finalized);
        self.late_binding_permits = self
            .late_binding_permits
            .saturating_add(other.late_binding_permits);
        self.late_binding_denies = self
            .late_binding_denies
            .saturating_add(other.late_binding_denies);
        self.late_binding_rejects = self
            .late_binding_rejects
            .saturating_add(other.late_binding_rejects);
        self.late_binding_cos_overrides = self
            .late_binding_cos_overrides
            .saturating_add(other.late_binding_cos_overrides);
        self.late_binding_pbr_overrides = self
            .late_binding_pbr_overrides
            .saturating_add(other.late_binding_pbr_overrides);
        self.custom_signature_hits = self
            .custom_signature_hits
            .saturating_add(other.custom_signature_hits);
        self.table_capacity_skips = self
            .table_capacity_skips
            .saturating_add(other.table_capacity_skips);
        self.flows_seeded_from_ha_sync = self
            .flows_seeded_from_ha_sync
            .saturating_add(other.flows_seeded_from_ha_sync);
        for i in 0..L7Proto::COUNT {
            self.per_proto_flows[i] =
                self.per_proto_flows[i].saturating_add(other.per_proto_flows[i]);
        }
    }
}
