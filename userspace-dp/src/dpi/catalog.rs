//! Immutable DPI signature catalog (`ArcSwap`-published per forwarding generation).
//!
//! Maps built-in L7 protocols and operator-configured custom hostname/SNI/port/
//! payload overlays to stable `app_id` (`u16`) and `category_id` (`u16`) values.
//! All lookup operations on the packet path are read-only and zero-allocation.

use rustc_hash::FxHashMap;

use super::{DissectResult, DpiPendingAction, DpiVerdict, HostSource, InlineHostBuf, L7Proto};

pub(crate) const DEFAULT_DPI_MAX_PACKETS: u8 = 12;
pub(crate) const MAX_DPI_MAX_PACKETS: u8 = 64;
pub(crate) const DEFAULT_DPI_MAX_BYTES: u32 = 65_536;

/// Snapshot binding mapping one built-in L7 protocol key (e.g. `"tls"`) to its
/// Go-assigned stable `app_id` and category name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DpiProtocolBindingConfig {
    pub(crate) proto_key: String,
    pub(crate) app_id: u16,
    pub(crate) name: String,
    pub(crate) category: String,
}

/// Hostname / SNI pattern matching mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HostPatternKind {
    Exact,
    Suffix,
}

/// One normalized hostname or SNI matcher stored inside an immutable [`DpiCustomRule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostPattern {
    pub(crate) kind: HostPatternKind,
    /// Lowercase ASCII pattern (leading `*.` or `.` stripped for `Suffix`).
    pub(crate) value: String,
}

impl HostPattern {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return None;
        }
        if let Some(rest) = trimmed.strip_prefix("*.") {
            let clean = rest.trim_start_matches('.');
            if clean.is_empty() {
                return None;
            }
            return Some(Self {
                kind: HostPatternKind::Suffix,
                value: clean.to_ascii_lowercase(),
            });
        }
        if let Some(rest) = trimmed.strip_prefix('.') {
            if rest.is_empty() {
                return None;
            }
            return Some(Self {
                kind: HostPatternKind::Suffix,
                value: rest.to_ascii_lowercase(),
            });
        }
        Some(Self {
            kind: HostPatternKind::Exact,
            value: trimmed.to_ascii_lowercase(),
        })
    }

    #[inline]
    pub(crate) fn matches_host_buf(&self, host: &InlineHostBuf) -> bool {
        if host.is_truncated() {
            return false;
        }
        self.matches(host.as_str())
    }

    #[inline]
    pub(crate) fn matches(&self, host: &str) -> bool {
        if host.is_empty() {
            return false;
        }
        match self.kind {
            HostPatternKind::Exact => host == self.value,
            HostPatternKind::Suffix => {
                if host == self.value {
                    return true;
                }
                if host.len() > self.value.len() && host.ends_with(&self.value) {
                    return host.as_bytes()[host.len() - self.value.len() - 1] == b'.';
                }
                false
            }
        }
    }

    #[inline]
    fn specificity_score(&self) -> (u8, usize) {
        let kind_rank = match self.kind {
            HostPatternKind::Exact => 2,
            HostPatternKind::Suffix => 1,
        };
        (kind_rank, self.value.len())
    }
}

/// One custom L7 application signature rule (compiled from `services
/// application-identification application <name> ...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DpiCustomRule {
    pub(crate) app_id: u16,
    pub(crate) category_id: u16,
    pub(crate) name: String,
    pub(crate) base_proto: Option<L7Proto>,
    /// Optional L4 protocol filter (`0` = any).
    pub(crate) ip_proto: u8,
    /// Optional destination port range (`0` = unconstrained).
    pub(crate) dst_port_low: u16,
    pub(crate) dst_port_high: u16,
    /// HTTP Host / DNS QNAME patterns (`hostname` schema field, #19634).
    pub(crate) host_patterns: Vec<HostPattern>,
    /// TLS / QUIC SNI patterns (`sni` schema field, #19634).
    pub(crate) sni_patterns: Vec<HostPattern>,
    pub(crate) payload_prefix: Vec<u8>,
}

impl DpiCustomRule {
    fn sort_key(&self) -> (u8, usize, usize, u8, u8, u8, u16) {
        let best_host = self
            .host_patterns
            .iter()
            .chain(self.sni_patterns.iter())
            .map(HostPattern::specificity_score)
            .max()
            .unwrap_or((0, 0));
        let prefix_len = self.payload_prefix.len();
        let has_base_proto = u8::from(self.base_proto.is_some());
        let has_dst_port = u8::from(self.dst_port_low != 0 || self.dst_port_high != 0);
        let has_ip_proto = u8::from(self.ip_proto != 0);
        (
            best_host.0,
            best_host.1,
            prefix_len,
            has_base_proto,
            has_dst_port,
            has_ip_proto,
            self.app_id,
        )
    }

    #[inline]
    fn matches(
        &self,
        dissected: &DissectResult,
        ip_proto: u8,
        dst_port: u16,
        payload: &[u8],
    ) -> bool {
        if self.ip_proto != 0 && self.ip_proto != ip_proto {
            return false;
        }
        if let Some(req_proto) = self.base_proto {
            if dissected.proto != req_proto {
                return false;
            }
        }
        if self.dst_port_low != 0 || self.dst_port_high != 0 {
            let hi = if self.dst_port_high == 0 {
                self.dst_port_low
            } else {
                self.dst_port_high
            };
            if dst_port < self.dst_port_low || dst_port > hi {
                return false;
            }
        }
        if !self.host_patterns.is_empty() || !self.sni_patterns.is_empty() {
            let candidates = match dissected.host_source() {
                HostSource::Hostname => &self.host_patterns,
                HostSource::Sni => &self.sni_patterns,
                HostSource::None => return false,
            };
            if candidates.is_empty()
                || !candidates.iter().any(|p| p.matches_host_buf(&dissected.host))
            {
                return false;
            }
        }
        if !self.payload_prefix.is_empty() {
            if payload.len() < self.payload_prefix.len()
                || &payload[..self.payload_prefix.len()] != self.payload_prefix.as_slice()
            {
                return false;
            }
        }
        // A custom rule must carry at least one L7, transport, port, or prefix constraint (#19632).
        !self.host_patterns.is_empty()
            || !self.sni_patterns.is_empty()
            || !self.payload_prefix.is_empty()
            || self.base_proto.is_some()
            || self.dst_port_low != 0
            || self.ip_proto != 0
    }
}

/// Immutable, `ArcSwap`-safe DPI catalog embedded in [`ForwardingState`].
#[derive(Clone, Debug)]
pub(crate) struct DpiCatalog {
    pub(crate) enabled: bool,
    pub(crate) max_packets: u8,
    pub(crate) max_bytes: u32,
    pub(crate) pending_action: DpiPendingAction,
    builtin_app_ids: [u16; L7Proto::COUNT],
    builtin_category_ids: [u16; L7Proto::COUNT],
    category_id_by_name: FxHashMap<String, u16>,
    app_id_to_category: FxHashMap<u16, u16>,
    app_id_by_name: FxHashMap<String, u16>,
    custom_rules: Vec<DpiCustomRule>,
}

impl Default for DpiCatalog {
    fn default() -> Self {
        Self::disabled()
    }
}

impl DpiCatalog {
    pub(crate) fn disabled() -> Self {
        Self {
            enabled: false,
            max_packets: DEFAULT_DPI_MAX_PACKETS,
            max_bytes: DEFAULT_DPI_MAX_BYTES,
            pending_action: DpiPendingAction::Permit,
            builtin_app_ids: [0u16; L7Proto::COUNT],
            builtin_category_ids: [0u16; L7Proto::COUNT],
            category_id_by_name: FxHashMap::default(),
            app_id_to_category: FxHashMap::default(),
            app_id_by_name: FxHashMap::default(),
            custom_rules: Vec::new(),
        }
    }

    /// Build a standalone default-enabled DPI catalog (useful for Rust tests
    /// and fallback defaults when Go snapshot bindings are empty).
    pub(crate) fn with_defaults(enabled: bool) -> Self {
        let mut cat = Self::disabled();
        cat.enabled = enabled;
        for proto in L7Proto::ALL {
            if proto == L7Proto::Unknown {
                continue;
            }
            let app_id = proto.default_app_id();
            let cat_id = cat.intern_category(proto.default_category());
            cat.builtin_app_ids[proto.index()] = app_id;
            cat.builtin_category_ids[proto.index()] = cat_id;
            cat.app_id_to_category.insert(app_id, cat_id);
            cat.register_name(proto.canonical_name(), app_id);
            cat.register_name(proto.short_name(), app_id);
        }
        cat
    }

    /// Build a [`DpiCatalog`] from snapshot wire configuration.
    pub(crate) fn from_snapshot(snap: &crate::protocol::DpiConfigSnapshot) -> Self {
        if !snap.enabled {
            return Self::disabled();
        }
        let mut cat = Self::with_defaults(true);
        if snap.max_packets > 0 {
            cat.max_packets = snap.max_packets.min(MAX_DPI_MAX_PACKETS);
        }
        if snap.max_bytes > 0 {
            cat.max_bytes = snap.max_bytes;
        }
        cat.pending_action = DpiPendingAction::from_wire(&snap.pending_action);

        // Apply Go-assigned built-in protocol IDs & categories so Go and Rust agree 100%.
        for b in &snap.builtin_bindings {
            if b.app_id == 0 {
                continue;
            }
            if let Some(proto) = L7Proto::from_name(&b.protocol) {
                cat.builtin_app_ids[proto.index()] = b.app_id;
                let cat_name = if b.category.is_empty() {
                    proto.default_category()
                } else {
                    b.category.as_str()
                };
                let cat_id = cat.intern_category(cat_name);
                cat.builtin_category_ids[proto.index()] = cat_id;
                cat.app_id_to_category.insert(b.app_id, cat_id);
                if !b.name.is_empty() {
                    cat.register_name(&b.name, b.app_id);
                }
                cat.register_name(proto.canonical_name(), b.app_id);
                cat.register_name(proto.short_name(), b.app_id);
            }
        }

        // Compile custom signatures.
        for sig in &snap.custom_signatures {
            if sig.app_id == 0 {
                continue;
            }
            // #19631: Quarantine duplicate case-folded custom names (or built-in
            // collisions) instead of silently overwriting app_id_by_name.
            let norm_name = sig.name.trim().to_ascii_lowercase();
            if !norm_name.is_empty() && cat.app_id_by_name.contains_key(&norm_name) {
                continue;
            }
            let cat_name = if sig.category.is_empty() {
                "custom"
            } else {
                sig.category.as_str()
            };
            let cat_id = cat.intern_category(cat_name);
            let mut host_patterns = Vec::new();
            for pat in &sig.hostnames {
                if let Some(parsed) = HostPattern::parse(pat) {
                    host_patterns.push(parsed);
                }
            }
            let mut sni_patterns = Vec::new();
            for pat in &sig.sni_patterns {
                if let Some(parsed) = HostPattern::parse(pat) {
                    sni_patterns.push(parsed);
                }
            }
            // #19633: Fail closed on unknown non-empty base_protocol instead of
            // dropping the protocol constraint and widening other criteria.
            let base_proto = if sig.base_protocol.is_empty() {
                None
            } else {
                match L7Proto::from_name(&sig.base_protocol) {
                    Some(p) => Some(p),
                    None => continue,
                }
            };
            let payload_prefix = decode_hex_prefix(&sig.payload_prefix_hex);
            cat.app_id_to_category.insert(sig.app_id, cat_id);
            if !sig.name.is_empty() {
                cat.register_name(&sig.name, sig.app_id);
            }
            cat.custom_rules.push(DpiCustomRule {
                app_id: sig.app_id,
                category_id: cat_id,
                name: sig.name.clone(),
                base_proto,
                ip_proto: sig.ip_proto,
                dst_port_low: sig.dst_port_low,
                dst_port_high: sig.dst_port_high,
                host_patterns,
                sni_patterns,
                payload_prefix,
            });
        }

        // Sort custom rules: highest specificity first (exact > longest suffix > prefix > L7 proto > port > transport).
        cat.custom_rules.sort_by(|a, b| {
            let ka = a.sort_key();
            let kb = b.sort_key();
            kb.0.cmp(&ka.0)
                .then_with(|| kb.1.cmp(&ka.1))
                .then_with(|| kb.2.cmp(&ka.2))
                .then_with(|| kb.3.cmp(&ka.3))
                .then_with(|| kb.4.cmp(&ka.4))
                .then_with(|| kb.5.cmp(&ka.5))
                .then_with(|| ka.6.cmp(&kb.6))
        });

        cat
    }

    pub(crate) fn add_custom_rule(&mut self, mut rule: DpiCustomRule, category_name: &str) {
        let cat_id = self.intern_category(if category_name.is_empty() {
            "custom"
        } else {
            category_name
        });
        rule.category_id = cat_id;
        self.app_id_to_category.insert(rule.app_id, cat_id);
        if !rule.name.is_empty() {
            self.register_name(&rule.name, rule.app_id);
        }
        self.custom_rules.push(rule);
        self.custom_rules.sort_by(|a, b| {
            let ka = a.sort_key();
            let kb = b.sort_key();
            kb.0.cmp(&ka.0)
                .then_with(|| kb.1.cmp(&ka.1))
                .then_with(|| kb.2.cmp(&ka.2))
                .then_with(|| kb.3.cmp(&ka.3))
                .then_with(|| kb.4.cmp(&ka.4))
                .then_with(|| kb.5.cmp(&ka.5))
                .then_with(|| ka.6.cmp(&kb.6))
        });
    }

    fn intern_category(&mut self, name: &str) -> u16 {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return 0;
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(&id) = self.category_id_by_name.get(&lower) {
            return id;
        }
        let next = (self.category_id_by_name.len() + 1).min(u16::MAX as usize) as u16;
        self.category_id_by_name.insert(lower, next);
        next
    }

    fn register_name(&mut self, name: &str, app_id: u16) {
        if !name.is_empty() && app_id != 0 {
            self.app_id_by_name
                .insert(name.trim().to_ascii_lowercase(), app_id);
        }
    }

    #[inline]
    pub(crate) fn app_id_for_proto(&self, proto: L7Proto) -> u16 {
        self.builtin_app_ids[proto.index()]
    }

    #[inline]
    pub(crate) fn category_id_for_proto(&self, proto: L7Proto) -> u16 {
        self.builtin_category_ids[proto.index()]
    }

    #[inline]
    pub(crate) fn category_id_for_app(&self, app_id: u16) -> u16 {
        self.app_id_to_category.get(&app_id).copied().unwrap_or(0)
    }

    pub(crate) fn resolve_app_id_by_name(&self, name: &str) -> Option<u16> {
        let lower = name.trim().to_ascii_lowercase();
        if let Some(&id) = self.app_id_by_name.get(&lower) {
            return Some(id);
        }
        if let Some(proto) = L7Proto::from_name(&lower) {
            let id = self.app_id_for_proto(proto);
            if id != 0 {
                return Some(id);
            }
        }
        None
    }

    pub(crate) fn resolve_category_id_by_name(&self, name: &str) -> Option<u16> {
        let lower = name.trim().to_ascii_lowercase();
        self.category_id_by_name.get(&lower).copied()
    }

    /// Resolve a dissected L7 result + custom signature overlays into a final
    /// [`DpiVerdict`] without heap allocations.
    #[inline]
    pub(crate) fn resolve_verdict(
        &self,
        dissected: &DissectResult,
        ip_proto: u8,
        dst_port: u16,
        payload: &[u8],
    ) -> DpiVerdict {
        // 1. Custom signature overlays take precedence over generic L7 proto.
        for rule in &self.custom_rules {
            if rule.matches(dissected, ip_proto, dst_port, payload) {
                return DpiVerdict {
                    proto: dissected.proto,
                    app_id: rule.app_id,
                    category_id: rule.category_id,
                    finalized: true,
                    custom_match: true,
                    host: dissected.host,
                };
            }
        }
        // 2. Built-in L7 protocol classification.
        if dissected.proto != L7Proto::Unknown {
            let app_id = self.app_id_for_proto(dissected.proto);
            let category_id = self.category_id_for_proto(dissected.proto);
            return DpiVerdict {
                proto: dissected.proto,
                app_id,
                category_id,
                finalized: dissected.final_confidence,
                custom_match: false,
                host: dissected.host,
            };
        }
        DpiVerdict {
            proto: L7Proto::Unknown,
            app_id: 0,
            category_id: 0,
            finalized: false,
            custom_match: false,
            host: InlineHostBuf::empty(),
        }
    }
}

fn decode_hex_prefix(hex: &str) -> Vec<u8> {
    let clean = hex.trim().strip_prefix("0x").unwrap_or(hex.trim());
    if clean.len() < 2 || clean.len() % 2 != 0 || clean.len() > 128 {
        return Vec::new();
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = match hex_nibble(bytes[i]) {
            Some(v) => v,
            None => return Vec::new(),
        };
        let lo = match hex_nibble(bytes[i + 1]) {
            Some(v) => v,
            None => return Vec::new(),
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
