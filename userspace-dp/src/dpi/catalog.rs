//! Immutable DPI signature catalog (`ArcSwap`-published per forwarding generation).
//!
//! Maps built-in L7 protocols and operator-configured custom hostname/SNI/port/
//! payload overlays to stable `app_id` (`u16`) and `category_id` (`u16`) values.
//! All lookup operations on the packet path are read-only and zero-allocation.

use rustc_hash::FxHashMap;

use super::protocols_file::IpPrefixMatch;
use super::{DissectResult, DpiPendingAction, DpiVerdict, HostSource, InlineHostBuf, L7Proto};

pub(crate) const DEFAULT_DPI_MAX_PACKETS: u8 = 12;
pub(crate) const MAX_DPI_MAX_PACKETS: u8 = 64;
pub(crate) const DEFAULT_DPI_MAX_BYTES: u32 = 65_536;

/// Matches Go's `config.MaxDPICustomApps` (`60064..=60489`).
pub(crate) const MAX_DPI_CUSTOM_APPS: usize = 426;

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
    Substring,
}

/// One normalized hostname or SNI matcher stored inside an immutable [`DpiCustomRule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HostPattern {
    pub(crate) kind: HostPatternKind,
    /// Lowercase ASCII pattern (leading `*.`/`.` stripped for `Suffix`, surrounding `*` stripped for `Substring`).
    pub(crate) value: String,
}

impl HostPattern {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim().trim_end_matches('.');
        if trimmed.is_empty() {
            return None;
        }
        if let Some(inner) = trimmed.strip_prefix('*').and_then(|s| s.strip_suffix('*')) {
            let clean = inner.trim();
            if clean.is_empty() {
                return None;
            }
            return Some(Self {
                kind: HostPatternKind::Substring,
                value: clean.to_ascii_lowercase(),
            });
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
            HostPatternKind::Substring => host.contains(&self.value),
        }
    }

    #[inline]
    fn specificity_score(&self) -> (u8, usize) {
        let kind_rank = match self.kind {
            HostPatternKind::Exact => 3,
            HostPatternKind::Suffix => 2,
            HostPatternKind::Substring => 1,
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
    /// Optional destination IP/CIDR prefix filter (from nDPI `protocols-file`, #19812).
    pub(crate) dst_ip_prefix: Option<IpPrefixMatch>,
    /// HTTP Host / DNS QNAME patterns (`hostname` schema field, #19634).
    pub(crate) host_patterns: Vec<HostPattern>,
    /// TLS / QUIC SNI patterns (`sni` schema field, #19634).
    pub(crate) sni_patterns: Vec<HostPattern>,
    pub(crate) payload_prefix: Vec<u8>,
}

/// Specificity rank of the criteria that actually matched a packet (#19635).
/// Computed per packet without heap allocation so unrelated aliases on a rule
/// never promote its shorter matching suffix ahead of a more-specific rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RuleMatchRank {
    host_kind: u8,
    host_len: usize,
    prefix_len: usize,
    has_base_proto: u8,
    ip_prefix_len: u8,
    has_dst_port: u8,
    port_span_inv: u16,
    has_ip_proto: u8,
    app_id: u16,
}

impl RuleMatchRank {
    #[inline]
    fn cmp_desc(&self, other: &Self) -> std::cmp::Ordering {
        let lhs = (
            self.host_kind,
            self.host_len,
            self.prefix_len,
            self.has_base_proto,
            self.ip_prefix_len,
            self.has_dst_port,
            self.port_span_inv,
            self.has_ip_proto,
        );
        let rhs = (
            other.host_kind,
            other.host_len,
            other.prefix_len,
            other.has_base_proto,
            other.ip_prefix_len,
            other.has_dst_port,
            other.port_span_inv,
            other.has_ip_proto,
        );
        rhs.cmp(&lhs).then_with(|| self.app_id.cmp(&other.app_id))
    }

    #[inline]
    fn is_better_than(&self, other: &Self) -> bool {
        self.cmp_desc(other) == std::cmp::Ordering::Less
    }
}

/// Pre-compiled custom rule pairing pre-sorted host/SNI pattern vectors with a
/// cached upper-bound [`RuleMatchRank`] for O(1) sort comparisons and fast-path
/// early-break in [`DpiCatalog::resolve_verdict`] (#19635).
#[derive(Clone, Debug, PartialEq, Eq)]
struct CompiledCustomRule {
    rule: DpiCustomRule,
    max_rank: RuleMatchRank,
}

impl CompiledCustomRule {
    fn new(mut rule: DpiCustomRule) -> Self {
        rule.host_patterns
            .sort_by(|a, b| b.specificity_score().cmp(&a.specificity_score()));
        rule.sni_patterns
            .sort_by(|a, b| b.specificity_score().cmp(&a.specificity_score()));
        let max_rank = rule.compute_max_rank();
        Self { rule, max_rank }
    }
}

impl DpiCustomRule {
    fn compute_max_rank(&self) -> RuleMatchRank {
        let best_host = self
            .host_patterns
            .first()
            .map(HostPattern::specificity_score)
            .into_iter()
            .chain(
                self.sni_patterns
                    .first()
                    .map(HostPattern::specificity_score),
            )
            .max()
            .unwrap_or((0, 0));
        let (has_dst_port, port_span_inv) = if self.dst_port_low != 0 || self.dst_port_high != 0 {
            let hi = if self.dst_port_high == 0 {
                self.dst_port_low
            } else {
                self.dst_port_high
            };
            (1u8, u16::MAX - hi.saturating_sub(self.dst_port_low))
        } else {
            (0u8, 0u16)
        };
        RuleMatchRank {
            host_kind: best_host.0,
            host_len: best_host.1,
            prefix_len: self.payload_prefix.len(),
            has_base_proto: u8::from(self.base_proto.is_some()),
            ip_prefix_len: self
                .dst_ip_prefix
                .map_or(0, |p| p.prefix_len.saturating_add(1)),
            has_dst_port,
            port_span_inv,
            has_ip_proto: u8::from(self.ip_proto != 0),
            app_id: self.app_id,
        }
    }

    #[inline]
    fn match_rank(
        &self,
        dissected: &DissectResult,
        ip_proto: u8,
        dst_port: u16,
        dst_ip: Option<std::net::IpAddr>,
        payload: &[u8],
    ) -> Option<RuleMatchRank> {
        if self.ip_proto != 0 && self.ip_proto != ip_proto {
            return None;
        }
        if let Some(req_proto) = self.base_proto {
            if dissected.proto != req_proto {
                return None;
            }
        }
        let mut ip_prefix_len = 0u8;
        if let Some(prefix) = self.dst_ip_prefix {
            let ip = dst_ip?;
            if !prefix.matches(ip) {
                return None;
            }
            ip_prefix_len = prefix.prefix_len.saturating_add(1);
        }
        let mut has_dst_port = 0u8;
        let mut port_span_inv = 0u16;
        if self.dst_port_low != 0 || self.dst_port_high != 0 {
            let hi = if self.dst_port_high == 0 {
                self.dst_port_low
            } else {
                self.dst_port_high
            };
            if dst_port < self.dst_port_low || dst_port > hi {
                return None;
            }
            has_dst_port = 1;
            port_span_inv = u16::MAX - hi.saturating_sub(self.dst_port_low);
        }
        let mut matched_host = (0u8, 0usize);
        if !self.host_patterns.is_empty() || !self.sni_patterns.is_empty() {
            let candidates = match dissected.host_source() {
                HostSource::Hostname => &self.host_patterns,
                HostSource::Sni => &self.sni_patterns,
                HostSource::None => return None,
            };
            // Patterns are pre-sorted by descending specificity_score() at catalog
            // build time, so the first match is guaranteed highest specificity.
            let mut found = None;
            for p in candidates {
                if p.matches_host_buf(&dissected.host) {
                    found = Some(p.specificity_score());
                    break;
                }
            }
            matched_host = found?;
        }
        if !self.payload_prefix.is_empty() {
            if payload.len() < self.payload_prefix.len()
                || &payload[..self.payload_prefix.len()] != self.payload_prefix.as_slice()
            {
                return None;
            }
        }
        // A custom rule must carry at least one L7, transport, port, IP, or prefix constraint (#19632).
        let has_positive = !self.host_patterns.is_empty()
            || !self.sni_patterns.is_empty()
            || !self.payload_prefix.is_empty()
            || self.base_proto.is_some()
            || self.dst_ip_prefix.is_some()
            || has_dst_port != 0
            || self.ip_proto != 0;
        if !has_positive {
            return None;
        }
        Some(RuleMatchRank {
            host_kind: matched_host.0,
            host_len: matched_host.1,
            prefix_len: self.payload_prefix.len(),
            has_base_proto: u8::from(self.base_proto.is_some()),
            ip_prefix_len,
            has_dst_port,
            port_span_inv,
            has_ip_proto: u8::from(self.ip_proto != 0),
            app_id: self.app_id,
        })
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
    custom_rules: Vec<CompiledCustomRule>,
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

        // Compile custom signatures (defensively capped at MAX_DPI_CUSTOM_APPS).
        // Multiple signature atoms for the SAME `(app_id, norm_name)` are admitted
        // (e.g. comma-separated or multi-line `protocols-file` rules for one app),
        // while different-name hash collisions or built-in collisions remain quarantined.
        let mut custom_id_owner: FxHashMap<u16, String> = FxHashMap::default();
        for sig in &snap.custom_signatures {
            if cat.custom_rules.len() >= MAX_DPI_CUSTOM_APPS {
                break;
            }
            if sig.app_id == 0 {
                continue;
            }
            let norm_name = sig.name.trim().to_ascii_lowercase();
            // Reject built-in ID collisions or different-name custom AppID collisions.
            if cat.app_id_to_category.contains_key(&sig.app_id) {
                let same_custom_owner = !norm_name.is_empty()
                    && custom_id_owner
                        .get(&sig.app_id)
                        .is_some_and(|owner| owner == &norm_name);
                if !same_custom_owner {
                    continue;
                }
            }
            // #19631: Quarantine duplicate case-folded custom names mapped to a
            // DIFFERENT AppID (or colliding with a built-in name).
            if !norm_name.is_empty()
                && let Some(&existing_id) = cat.app_id_by_name.get(&norm_name)
                && existing_id != sig.app_id
            {
                continue;
            }
            // #19633: Fail closed on unknown non-empty base_protocol BEFORE
            // interning categories or registering names/app_ids.
            let base_proto = if sig.base_protocol.is_empty() {
                None
            } else {
                match L7Proto::from_name(&sig.base_protocol) {
                    Some(p) => Some(p),
                    None => continue,
                }
            };
            let trimmed_cat = sig.category.trim();
            let cat_name = if trimmed_cat.is_empty() {
                "custom"
            } else {
                trimmed_cat
            };
            let cat_id = cat
                .app_id_to_category
                .get(&sig.app_id)
                .copied()
                .unwrap_or_else(|| cat.intern_category(cat_name));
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
            let payload_prefix = decode_hex_prefix(&sig.payload_prefix_hex);
            cat.app_id_to_category.insert(sig.app_id, cat_id);
            if !norm_name.is_empty() {
                custom_id_owner
                    .entry(sig.app_id)
                    .or_insert_with(|| norm_name.clone());
                cat.register_name(&sig.name, sig.app_id);
            }
            cat.custom_rules
                .push(CompiledCustomRule::new(DpiCustomRule {
                    app_id: sig.app_id,
                    category_id: cat_id,
                    name: sig.name.clone(),
                    base_proto,
                    ip_proto: sig.ip_proto,
                    dst_port_low: sig.dst_port_low,
                    dst_port_high: sig.dst_port_high,
                    dst_ip_prefix: None,
                    host_patterns,
                    sni_patterns,
                    payload_prefix,
                }));
        }

        // Sort custom rules by cached upper-bound max_rank (descending specificity,
        // ascending app_id) so resolve_verdict can break early once best beats max_rank.
        cat.custom_rules
            .sort_by(|a, b| a.max_rank.cmp_desc(&b.max_rank));

        cat
    }

    pub(crate) fn add_custom_rule(&mut self, mut rule: DpiCustomRule, category_name: &str) {
        let trimmed_cat = category_name.trim();
        let cat_id = self.intern_category(if trimmed_cat.is_empty() {
            "custom"
        } else {
            trimmed_cat
        });
        rule.category_id = cat_id;
        self.app_id_to_category.insert(rule.app_id, cat_id);
        if !rule.name.is_empty() {
            self.register_name(&rule.name, rule.app_id);
        }
        self.custom_rules.push(CompiledCustomRule::new(rule));
        self.custom_rules
            .sort_by(|a, b| a.max_rank.cmp_desc(&b.max_rank));
    }

    /// #19812: parse and install rules from an nDPI-compatible `protocols-file` string.
    #[allow(dead_code)]
    pub(crate) fn load_protocols_file_str(&mut self, content: &str) -> Result<usize, String> {
        super::protocols_file::apply_protocols_file_str(self, content)
    }

    /// #19812: read, parse, and install rules from an nDPI-compatible `protocols-file` path.
    #[allow(dead_code)]
    pub(crate) fn load_protocols_file_path(
        &mut self,
        path: &std::path::Path,
    ) -> Result<usize, String> {
        let entries = super::protocols_file::load_protocols_file_from_path(path)?;
        let count = entries.len();
        for entry in entries {
            self.add_custom_rule(entry.rule, &entry.category);
        }
        Ok(count)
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
        self.resolve_verdict_with_dst_ip(dissected, ip_proto, dst_port, None, payload)
    }

    /// Resolve a dissected L7 result + custom signature overlays (including
    /// optional destination IP/CIDR rules from `protocols-file`, #19812).
    #[inline]
    pub(crate) fn resolve_verdict_with_dst_ip(
        &self,
        dissected: &DissectResult,
        ip_proto: u8,
        dst_port: u16,
        dst_ip: Option<std::net::IpAddr>,
        payload: &[u8],
    ) -> DpiVerdict {
        // 1. Custom signature overlays take precedence over generic L7 proto.
        // Rank matching alternatives per packet so an unrelated exact alias on
        // one rule cannot outrank another rule's longer matching suffix (#19635).
        // Because custom_rules is sorted by descending max_rank, once best_rank
        // strictly beats compiled.max_rank no remaining rule can beat best_rank.
        let mut best: Option<(&DpiCustomRule, RuleMatchRank)> = None;
        for compiled in &self.custom_rules {
            if let Some((_, best_rank)) = best {
                if best_rank.is_better_than(&compiled.max_rank) {
                    break;
                }
            }
            if let Some(rank) = compiled
                .rule
                .match_rank(dissected, ip_proto, dst_port, dst_ip, payload)
            {
                if best
                    .as_ref()
                    .is_none_or(|(_, best_rank)| rank.is_better_than(best_rank))
                {
                    best = Some((&compiled.rule, rank));
                }
            }
        }
        if let Some((rule, _)) = best {
            return DpiVerdict {
                proto: dissected.proto,
                app_id: rule.app_id,
                category_id: rule.category_id,
                finalized: true,
                custom_match: true,
                host: dissected.host,
            };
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
