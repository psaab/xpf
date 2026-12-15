//! nDPI-compatible `protocols-file` custom signature parser & loader (#19812).
//!
//! Supported rule syntax (one or more comma-separated match specs followed by
//! `@AppName` or `@AppName:category`):
//! - Comments: `# ...` (full line or trailing outside quotes) and blank lines
//! - Port rules: `tcp:8080@MyApp`, `udp:5000-5010@MyUdp`, `port:9000@AnyL4`
//! - Host / SNI rules: `host:"example.com"@MyApp`, `host:"*.corp.local"@Corp`,
//!   `host:"*cdn*"@CdnApp`, `sni:"api.example.com"@ApiApp`
//! - IP / CIDR rules: `ip:10.0.0.0/8@Internal`, `ip:192.0.2.10:8443@Endpoint`,
//!   `ip:2001:db8::/32@V6Net`
//! - Payload prefix rules: `hex:deadbeef@CustomBin`, `prefix:"MAGIC"@CustomTxt`
//!
//! All parsing happens strictly on the cold control/config path; compiled rules
//! execute zero-allocation inside [`DpiCatalog::resolve_verdict_with_dst_ip`].

use std::io::Read;
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

use super::catalog::{DpiCatalog, DpiCustomRule, HostPattern, MAX_DPI_CUSTOM_APPS};

/// Maximum `protocols-file` size read into memory (256 KiB).
pub(crate) const MAX_PROTOCOLS_FILE_BYTES: usize = 256 * 1024;

/// Maximum non-empty lines processed in a single `protocols-file`.
pub(crate) const MAX_PROTOCOLS_FILE_LINES: usize = 4096;

/// Maximum single line length accepted in a `protocols-file` (4 KiB).
pub(crate) const MAX_PROTOCOLS_FILE_LINE_BYTES: usize = 4096;

/// Custom L7 AppID range matching Go's `config.DPICustomAppIDBase..=DPIReservedAppIDMax`.
const CUSTOM_APP_ID_BASE: u16 = 60064;
const CUSTOM_APP_ID_SPAN: u64 = MAX_DPI_CUSTOM_APPS as u64;

/// Fixed-size zero-allocation IPv4/IPv6 CIDR prefix matcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IpPrefixMatch {
    pub(crate) is_v6: bool,
    pub(crate) prefix_len: u8,
    pub(crate) v4_addr: u32,
    pub(crate) v4_mask: u32,
    pub(crate) v6_addr: u128,
    pub(crate) v6_mask: u128,
}

impl IpPrefixMatch {
    pub(crate) fn parse(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err("empty IP/CIDR specification".to_string());
        }
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("invalid IP address {ip_str:?}"))?;
        match ip {
            IpAddr::V4(v4) => {
                let plen: u8 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .map_err(|_| format!("invalid IPv4 prefix length {p:?}"))?,
                    None => 32,
                };
                if plen > 32 {
                    return Err(format!("IPv4 prefix length {plen} out of range (0..=32)"));
                }
                let mask = if plen == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - plen)
                };
                Ok(Self {
                    is_v6: false,
                    prefix_len: plen,
                    v4_addr: u32::from(v4) & mask,
                    v4_mask: mask,
                    v6_addr: 0,
                    v6_mask: 0,
                })
            }
            IpAddr::V6(v6) => {
                let plen: u8 = match prefix_opt {
                    Some(p) => p
                        .parse()
                        .map_err(|_| format!("invalid IPv6 prefix length {p:?}"))?,
                    None => 128,
                };
                if plen > 128 {
                    return Err(format!("IPv6 prefix length {plen} out of range (0..=128)"));
                }
                let mask = if plen == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - plen)
                };
                Ok(Self {
                    is_v6: true,
                    prefix_len: plen,
                    v4_addr: 0,
                    v4_mask: 0,
                    v6_addr: u128::from(v6) & mask,
                    v6_mask: mask,
                })
            }
        }
    }

    #[inline]
    pub(crate) fn matches(&self, ip: IpAddr) -> bool {
        match (self.is_v6, ip) {
            (false, IpAddr::V4(v4)) => (u32::from(v4) & self.v4_mask) == self.v4_addr,
            (true, IpAddr::V6(v6)) => (u128::from(v6) & self.v6_mask) == self.v6_addr,
            _ => false,
        }
    }
}

/// Parsed entry from one nDPI-compatible `protocols-file` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProtocolsFileEntry {
    pub(crate) app_name: String,
    pub(crate) category: String,
    pub(crate) rule: DpiCustomRule,
}

/// Compute the deterministic FNV-1a 64-bit custom AppID matching Go's
/// `config.CustomL7CandidateID` (`60064..=60489`, domain-separated with
/// `"dpi-custom:"` prefix so Go and Rust produce identical IDs).
pub(crate) fn deterministic_custom_app_id(name: &str) -> u16 {
    let lower = name.trim().to_ascii_lowercase();
    let mut hash: u64 = 14_695_981_039_346_656_037;
    for &b in b"dpi-custom:".iter().chain(lower.as_bytes().iter()) {
        hash ^= b as u64;
        hash = hash.wrapping_mul(1_099_511_628_211);
    }
    CUSTOM_APP_ID_BASE + (hash % CUSTOM_APP_ID_SPAN) as u16
}

/// Parse an nDPI-compatible `protocols-file` string into validated custom rules.
pub(crate) fn parse_protocols_file(content: &str) -> Result<Vec<ProtocolsFileEntry>, String> {
    if content.len() > MAX_PROTOCOLS_FILE_BYTES {
        return Err(format!(
            "protocols-file exceeds maximum size ({} > {} bytes)",
            content.len(),
            MAX_PROTOCOLS_FILE_BYTES
        ));
    }
    let mut entries = Vec::new();
    let mut active_lines = 0usize;
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.len() > MAX_PROTOCOLS_FILE_LINE_BYTES {
            return Err(format!(
                "protocols-file line {line_no}: exceeds maximum line length ({} > {MAX_PROTOCOLS_FILE_LINE_BYTES} bytes)",
                raw_line.len()
            ));
        }
        let line = strip_comment_outside_quotes(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        active_lines += 1;
        if active_lines > MAX_PROTOCOLS_FILE_LINES {
            return Err(format!(
                "protocols-file line {line_no}: exceeds maximum {MAX_PROTOCOLS_FILE_LINES} rules"
            ));
        }
        let (lhs, rhs) = split_at_outside_quotes(line)
            .ok_or_else(|| format!("protocols-file line {line_no}: missing '@AppName' suffix"))?;
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        if lhs.is_empty() {
            return Err(format!(
                "protocols-file line {line_no}: empty match expression"
            ));
        }
        let (app_name, category) = match rhs.split_once(':') {
            Some((n, c)) => (n.trim(), c.trim()),
            None => (rhs, "custom"),
        };
        if app_name.is_empty()
            || app_name.len() > 64
            || !app_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!(
                "protocols-file line {line_no}: invalid application name {app_name:?}"
            ));
        }
        let category = if category.is_empty() {
            "custom"
        } else {
            category
        };
        let app_id = deterministic_custom_app_id(app_name);

        for atom in split_commas_outside_quotes(lhs) {
            let atom = atom.trim();
            if atom.is_empty() {
                return Err(format!(
                    "protocols-file line {line_no}: empty comma-separated atom"
                ));
            }
            if entries.len() >= MAX_DPI_CUSTOM_APPS {
                return Err(format!(
                    "protocols-file line {line_no}: exceeds maximum {MAX_DPI_CUSTOM_APPS} compiled rules"
                ));
            }
            let rule = parse_rule_atom(atom, app_id, app_name)
                .map_err(|e| format!("protocols-file line {line_no}: {e}"))?;
            entries.push(ProtocolsFileEntry {
                app_name: app_name.to_string(),
                category: category.to_string(),
                rule,
            });
        }
    }
    Ok(entries)
}

/// Read and parse an nDPI-compatible `protocols-file` from disk using
/// `O_NOFOLLOW | O_NONBLOCK`, regular-file verification, and a strict
/// bounded `Read::take` cap (prevents symlink TOCTOU, FIFO hangs, and OOM).
pub(crate) fn load_protocols_file_from_path(
    path: &Path,
) -> Result<Vec<ProtocolsFileEntry>, String> {
    if !path.is_absolute() {
        return Err(format!(
            "protocols-file {} must be an absolute path",
            path.display()
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!(
            "protocols-file {} must not contain parent-dir traversal",
            path.display()
        ));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("open protocols-file {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat protocols-file {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "protocols-file {} must be a regular file",
            path.display()
        ));
    }
    let mut raw = Vec::new();
    file.take((MAX_PROTOCOLS_FILE_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read protocols-file {}: {e}", path.display()))?;
    if raw.len() > MAX_PROTOCOLS_FILE_BYTES {
        return Err(format!(
            "protocols-file {} exceeds maximum size (> {} bytes)",
            path.display(),
            MAX_PROTOCOLS_FILE_BYTES
        ));
    }
    let content = String::from_utf8(raw)
        .map_err(|_| format!("protocols-file {} is not valid UTF-8", path.display()))?;
    parse_protocols_file(&content)
}

/// Parse and install all rules from a `protocols-file` string into `catalog`.
pub(crate) fn apply_protocols_file_str(
    catalog: &mut DpiCatalog,
    content: &str,
) -> Result<usize, String> {
    let entries = parse_protocols_file(content)?;
    let count = entries.len();
    for entry in entries {
        catalog.add_custom_rule(entry.rule, &entry.category);
    }
    Ok(count)
}

fn parse_rule_atom(atom: &str, app_id: u16, app_name: &str) -> Result<DpiCustomRule, String> {
    let (kind, val) = atom
        .split_once(':')
        .ok_or_else(|| format!("malformed rule atom {atom:?} (expected kind:value)"))?;
    let kind = kind.trim().to_ascii_lowercase();
    let val = val.trim();
    if val.is_empty() {
        return Err(format!("empty value for rule {kind:?}"));
    }
    let mut rule = DpiCustomRule {
        app_id,
        category_id: 0,
        name: app_name.to_string(),
        base_proto: None,
        ip_proto: 0,
        dst_port_low: 0,
        dst_port_high: 0,
        dst_ip_prefix: None,
        host_patterns: Vec::new(),
        sni_patterns: Vec::new(),
        payload_prefix: Vec::new(),
    };
    match kind.as_str() {
        "tcp" | "udp" | "port" => {
            rule.ip_proto = match kind.as_str() {
                "tcp" => 6,
                "udp" => 17,
                _ => 0,
            };
            let (lo, hi) = parse_port_range(val)?;
            rule.dst_port_low = lo;
            rule.dst_port_high = hi;
        }
        "host" => {
            let unquoted = unquote_value(val)?;
            let pat = HostPattern::parse(&unquoted)
                .ok_or_else(|| format!("invalid host pattern {val:?}"))?;
            rule.host_patterns.push(pat);
        }
        "sni" => {
            let unquoted = unquote_value(val)?;
            let pat = HostPattern::parse(&unquoted)
                .ok_or_else(|| format!("invalid sni pattern {val:?}"))?;
            rule.sni_patterns.push(pat);
        }
        "ip" | "cidr" => {
            let (ip_part, port_opt) = split_ip_and_optional_port(val);
            rule.dst_ip_prefix = Some(IpPrefixMatch::parse(ip_part)?);
            if let Some(port_spec) = port_opt {
                let (lo, hi) = parse_port_range(port_spec)?;
                rule.dst_port_low = lo;
                rule.dst_port_high = hi;
            }
        }
        "hex" => {
            let bytes = decode_strict_hex(val)?;
            rule.payload_prefix = bytes;
        }
        "prefix" | "payload" => {
            let bytes = decode_string_or_escaped_bytes(val)?;
            if bytes.is_empty() || bytes.len() > 64 {
                return Err(format!(
                    "payload prefix length {} out of range (1..=64)",
                    bytes.len()
                ));
            }
            rule.payload_prefix = bytes;
        }
        _ => {
            return Err(format!(
                "unsupported rule prefix {kind:?} (expected tcp|udp|port|host|sni|ip|cidr|hex|prefix)"
            ));
        }
    }
    Ok(rule)
}

fn split_ip_and_optional_port(val: &str) -> (&str, Option<&str>) {
    // Bracketed IPv6 with port: `[2001:db8::1]:8443` or `[2001:db8::/32]:443`.
    if let Some(rest) = val.strip_prefix('[')
        && let Some((inside, after)) = rest.split_once(']')
    {
        if let Some(port) = after.strip_prefix(':') {
            return (inside, Some(port));
        }
        return (inside, None);
    }
    // IPv4/CIDR with optional single `:port` (IPv6 literals have >= 2 colons).
    if val.bytes().filter(|&b| b == b':').count() == 1
        && let Some((ip_part, port_part)) = val.split_once(':')
    {
        return (ip_part, Some(port_part));
    }
    (val, None)
}

fn parse_port_range(spec: &str) -> Result<(u16, u16), String> {
    if let Some((a, b)) = spec.split_once('-') {
        let lo: u16 = a
            .trim()
            .parse()
            .map_err(|_| format!("invalid port range start {a:?}"))?;
        let hi: u16 = b
            .trim()
            .parse()
            .map_err(|_| format!("invalid port range end {b:?}"))?;
        if lo == 0 || hi == 0 || lo > hi {
            return Err(format!("invalid port range {spec:?}"));
        }
        Ok((lo, hi))
    } else {
        let p: u16 = spec
            .trim()
            .parse()
            .map_err(|_| format!("invalid port {spec:?}"))?;
        if p == 0 {
            return Err("port 0 is invalid".to_string());
        }
        Ok((p, p))
    }
}

fn unquote_value(val: &str) -> Result<String, String> {
    let trimmed = val.trim();
    if let Some(inner) = trimmed.strip_prefix('"') {
        let inner = inner
            .strip_suffix('"')
            .ok_or_else(|| format!("unterminated quote in {val:?}"))?;
        if inner.is_empty() || inner.len() > 255 {
            return Err(format!(
                "pattern length {} out of range (1..=255)",
                inner.len()
            ));
        }
        Ok(inner.to_string())
    } else {
        if trimmed.is_empty() || trimmed.len() > 255 {
            return Err(format!(
                "pattern length {} out of range (1..=255)",
                trimmed.len()
            ));
        }
        Ok(trimmed.to_string())
    }
}

fn decode_strict_hex(spec: &str) -> Result<Vec<u8>, String> {
    let clean = spec.trim().strip_prefix("0x").unwrap_or(spec.trim());
    if clean.len() < 2 || clean.len() % 2 != 0 || clean.len() > 128 {
        return Err(format!("invalid hex payload prefix {spec:?}"));
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = hex_val(bytes[i]).ok_or_else(|| format!("invalid hex digit in {spec:?}"))?;
        let lo = hex_val(bytes[i + 1]).ok_or_else(|| format!("invalid hex digit in {spec:?}"))?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn decode_string_or_escaped_bytes(spec: &str) -> Result<Vec<u8>, String> {
    let inner = unquote_value(spec)?;
    let raw = inner.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 3 < raw.len() && raw[i + 1] == b'x' {
            let hi =
                hex_val(raw[i + 2]).ok_or_else(|| format!("invalid \\x escape in {spec:?}"))?;
            let lo =
                hex_val(raw[i + 3]).ok_or_else(|| format!("invalid \\x escape in {spec:?}"))?;
            out.push((hi << 4) | lo);
            i += 4;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    Ok(out)
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_comment_outside_quotes(line: &str) -> &str {
    let mut in_quotes = false;
    for (i, b) in line.bytes().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b'#' && !in_quotes {
            return &line[..i];
        }
    }
    line
}

fn split_at_outside_quotes(line: &str) -> Option<(&str, &str)> {
    let mut in_quotes = false;
    let mut last_at = None;
    for (i, b) in line.bytes().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b'@' && !in_quotes {
            last_at = Some(i);
        }
    }
    let idx = last_at?;
    Some((&line[..idx], &line[idx + 1..]))
}

fn split_commas_outside_quotes(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut start = 0usize;
    for (i, b) in s.bytes().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b',' && !in_quotes {
            parts.push(&s[start..i]);
            start = i + 1;
        }
    }
    parts.push(&s[start..]);
    parts
}
