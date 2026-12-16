//! Pure-Rust, zero-allocation, zero-`unsafe` L7 wire signature dissectors.
//!
//! Every dissector operates strictly on borrowed `&[u8]` slices and writes
//! extracted hostnames / SNI / QNAME into a fixed 255-byte stack [`InlineHostBuf`].
//! All slice accesses are bounds-checked so malformed or truncated packets can
//! never panic or read out of bounds.

use ring::aead::{self, AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;

use super::{InlineHostBuf, L7Proto};

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// Protocol family that supplied [`DissectResult::host`] (#19634).
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum HostSource {
    #[default]
    None = 0,
    /// HTTP Host header or DNS QNAME (`hostname` schema field).
    Hostname = 1,
    /// TLS or QUIC Server Name Indication (`sni` schema field).
    Sni = 2,
}

/// Outcome of inspecting a single L4 payload slice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DissectResult {
    pub(crate) proto: L7Proto,
    pub(crate) host: InlineHostBuf,
    /// True when the dissector has high-confidence identification and does not
    /// need further packets from this flow.
    pub(crate) final_confidence: bool,
}

impl DissectResult {
    #[inline]
    pub(crate) const fn unknown() -> Self {
        Self {
            proto: L7Proto::Unknown,
            host: InlineHostBuf::empty(),
            final_confidence: false,
        }
    }

    #[inline]
    pub(crate) fn host_source(&self) -> HostSource {
        if self.host.is_empty() {
            return HostSource::None;
        }
        match self.proto {
            L7Proto::Tls | L7Proto::Quic => HostSource::Sni,
            L7Proto::Http | L7Proto::Dns | L7Proto::Doh | L7Proto::Grpc => HostSource::Hostname,
            _ => HostSource::None,
        }
    }
}

/// Inspect an L4 payload slice for known L7 protocol signatures and host/SNI.
///
/// Zero heap allocations, zero locks, zero `unsafe`.
#[inline]
pub(crate) fn inspect_l4_payload(
    ip_proto: u8,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> DissectResult {
    if payload.is_empty() {
        return DissectResult::unknown();
    }
    match ip_proto {
        PROTO_TCP => inspect_tcp_payload(src_port, dst_port, payload),
        PROTO_UDP => inspect_udp_payload(src_port, dst_port, payload),
        _ => DissectResult::unknown(),
    }
}

fn inspect_tcp_payload(src_port: u16, dst_port: u16, payload: &[u8]) -> DissectResult {
    // 1. TLS (Handshake record 0x16, ClientHello/ServerHello, SNI extraction).
    if let Some(res) = dissect_tls(payload) {
        return res;
    }
    // 2. HTTP/2 connection preface.
    if let Some(res) = dissect_http2(payload) {
        return res;
    }
    // 3. HTTP/1.x request or response (+ Host header extraction).
    if let Some(res) = dissect_http1(payload) {
        return res;
    }
    // 4. SSH banner.
    if let Some(res) = dissect_ssh(payload) {
        return res;
    }
    // 5. BGP-4 (16-byte 0xFF marker).
    if let Some(res) = dissect_bgp(payload) {
        return res;
    }
    // 6. DNS over TCP (2-byte big-endian length prefix).
    if let Some(res) = dissect_dns_tcp(src_port, dst_port, payload) {
        return res;
    }
    // 7. SMTP greeting / commands.
    if let Some(res) = dissect_smtp(src_port, dst_port, payload) {
        return res;
    }
    // 8. PostgreSQL StartupMessage / SSLRequest.
    if let Some(res) = dissect_postgres(payload) {
        return res;
    }
    // 9. MySQL server handshake v10.
    if let Some(res) = dissect_mysql(payload) {
        return res;
    }
    // 10. Redis RESP / inline commands.
    if let Some(res) = dissect_redis(src_port, dst_port, payload) {
        return res;
    }
    // 11. Extended TCP dissectors (#19812: SMB, MQTT, LDAP, SIP, STUN, RTMP, Kafka).
    if let Some(res) = super::dissectors_ext::inspect_tcp_extended(src_port, dst_port, payload) {
        return res;
    }
    DissectResult::unknown()
}

fn inspect_udp_payload(src_port: u16, dst_port: u16, payload: &[u8]) -> DissectResult {
    // 1. QUIC Long Header (Initial with RFC 9001 AEAD decryption + SNI extraction).
    if let Some(res) = dissect_quic(payload) {
        return res;
    }
    // 2. WireGuard (message types 1..=4).
    if let Some(res) = dissect_wireguard(src_port, dst_port, payload) {
        return res;
    }
    // 3. DNS over UDP (header + QNAME extraction).
    if let Some(res) = dissect_dns_udp(src_port, dst_port, payload) {
        return res;
    }
    // 4. NTP (v1..v4).
    if let Some(res) = dissect_ntp(src_port, dst_port, payload) {
        return res;
    }
    // 5. Extended UDP dissectors (#19812: STUN, SIP, SNMP).
    if let Some(res) = super::dissectors_ext::inspect_udp_extended(src_port, dst_port, payload) {
        return res;
    }
    DissectResult::unknown()
}

/// TLS record layer + Handshake ClientHello SNI extractor (RFC 5246 / 8446).
pub(crate) fn dissect_tls(payload: &[u8]) -> Option<DissectResult> {
    // TLS record header: type(1)=0x16, version(2)=0x0300..=0x0304, length(2).
    if payload.len() < 9 {
        return None;
    }
    if payload[0] != 0x16 || payload[1] != 0x03 || payload[2] > 0x04 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if rec_len < 4 || rec_len > 16384 + 256 {
        return None;
    }
    let hs = &payload[5..payload.len().min(5 + rec_len)];
    if hs.len() < 4 {
        return None;
    }
    let hs_type = hs[0];
    if hs_type != 0x01 && hs_type != 0x02 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs_len < 34 || hs_len > 65535 {
        return None;
    }
    let mut host = InlineHostBuf::empty();
    let mut final_confidence = true;
    if hs_type == 0x01 {
        let body_avail = hs.len().saturating_sub(4);
        let body = &hs[4..4 + body_avail.min(hs_len)];
        if let Some(sni) = parse_tls_client_hello_sni(body) {
            host = sni;
        } else if body_avail < hs_len {
            // #19976: Truncated ClientHello without SNI yet — keep pending for
            // bounded TCP reassembly rather than finalizing generic TLS with empty host.
            final_confidence = false;
        }
    }
    Some(DissectResult {
        proto: L7Proto::Tls,
        host,
        final_confidence,
    })
}

/// Parse TLS ClientHello body (immediately after the 4-byte handshake header)
/// and extract the RFC 6066 SNI `host_name` (extension 0x0000) into an inline buffer.
pub(crate) fn parse_tls_client_hello_sni(body: &[u8]) -> Option<InlineHostBuf> {
    // client_version (2) + random (32) + session_id_len (1) = 35 bytes minimum.
    if body.len() < 35 {
        return None;
    }
    if body[0] != 0x03 || body[1] > 0x04 {
        return None;
    }
    let mut pos = 34;
    let sid_len = *body.get(pos)? as usize;
    pos = pos.checked_add(1)?.checked_add(sid_len)?;
    if pos + 2 > body.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos = pos.checked_add(2)?.checked_add(cs_len)?;
    if pos + 1 > body.len() {
        return None;
    }
    let comp_len = body[pos] as usize;
    pos = pos.checked_add(1)?.checked_add(comp_len)?;
    if pos + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.checked_add(ext_total)?.min(body.len());

    // Bounded extension walk (max 64 extensions to guarantee O(1) work).
    let mut ext_count = 0usize;
    while pos + 4 <= ext_end && ext_count < 64 {
        ext_count += 1;
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name_list_length(2) + name_type(1)=0x00 + name_length(2) + name
            let ext = &body[pos..pos + ext_len];
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let list_end = (2 + list_len).min(ext.len());
            let mut epos = 2;
            while epos + 3 <= list_end {
                let name_type = ext[epos];
                let name_len = u16::from_be_bytes([ext[epos + 1], ext[epos + 2]]) as usize;
                epos += 3;
                if epos + name_len > list_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 {
                    let host = InlineHostBuf::from_host_bytes(&ext[epos..epos + name_len]);
                    if !host.is_empty() {
                        return Some(host);
                    }
                }
                epos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

/// HTTP/2 client connection preface (RFC 9113 §3.4), promoting coalesced
/// `application/grpc` headers to `L7Proto::Grpc` (#19812).
pub(crate) fn dissect_http2(payload: &[u8]) -> Option<DissectResult> {
    const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    if payload.len() >= H2_PREFACE.len() && &payload[..H2_PREFACE.len()] == H2_PREFACE {
        let proto = if super::dissectors_ext::http2_payload_is_grpc(&payload[H2_PREFACE.len()..]) {
            L7Proto::Grpc
        } else {
            L7Proto::Http2
        };
        return Some(DissectResult {
            proto,
            host: InlineHostBuf::empty(),
            final_confidence: true,
        });
    }
    None
}

/// HTTP/1.x request/response dissector with zero-alloc `Host:` header extraction.
pub(crate) fn dissect_http1(payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 12 {
        return None;
    }
    let is_req = payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"PUT ")
        || payload.starts_with(b"HEAD ")
        || payload.starts_with(b"DELETE ")
        || payload.starts_with(b"OPTIONS ")
        || payload.starts_with(b"PATCH ")
        || payload.starts_with(b"CONNECT ");
    let is_resp = payload.starts_with(b"HTTP/1.1 ") || payload.starts_with(b"HTTP/1.0 ");
    if !is_req && !is_resp {
        return None;
    }
    // Verify the first line contains HTTP/1. for requests to avoid false positives.
    let scan_end = payload.len().min(2048);
    let head = &payload[..scan_end];
    let first_line_end = find_crlf_or_lf(head)?;
    let first_line = &head[..first_line_end];
    if is_req && !contains_subslice(first_line, b"HTTP/1.") {
        return None;
    }

    let mut host = InlineHostBuf::empty();
    let mut pos = skip_eol(head, first_line_end);
    let mut lines = 0usize;
    while pos < head.len() && lines < 32 {
        lines += 1;
        let line_len = match find_crlf_or_lf(&head[pos..]) {
            Some(n) => n,
            None => head.len() - pos,
        };
        if line_len == 0 {
            break; // End of headers (\r\n\r\n)
        }
        let line = &head[pos..pos + line_len];
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let val = strip_http_host_port(&line[5..]);
            host = InlineHostBuf::from_host_bytes(val);
            break;
        }
        pos = skip_eol(head, pos + line_len);
    }
    Some(super::dissectors_ext::refine_http1_proto(payload, host))
}

fn strip_http_host_port(raw: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = raw.len();
    while start < end && raw[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && raw[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let trimmed = &raw[start..end];
    if trimmed.starts_with(b"[") {
        // Bracketed IPv6 literal: strip trailing `:port` after `]` if present.
        if let Some(close) = trimmed.iter().position(|&b| b == b']') {
            return &trimmed[..=close];
        }
        return trimmed;
    }
    if let Some(colon) = trimmed.iter().rposition(|&b| b == b':') {
        if trimmed[colon + 1..].iter().all(|b| b.is_ascii_digit()) {
            return &trimmed[..colon];
        }
    }
    trimmed
}

/// QUIC Long Header dissector with RFC 9001/9369 Initial packet AEAD decryption
/// for authenticated SNI extraction.
pub(crate) fn dissect_quic(payload: &[u8]) -> Option<DissectResult> {
    // Long header: fixed bit (0x40) + form bit (0x80) = 0xC0.
    if payload.len() < 18 || (payload[0] & 0xC0) != 0xC0 {
        return None;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let is_v1 = version == 0x0000_0001;
    let is_v2 = version == 0x6b33_43cf;
    let is_draft = (version & 0xffff_ff00) == 0xff00_0000;
    if !is_v1 && !is_v2 && !is_draft {
        return None;
    }
    let dcid_len = payload[5] as usize;
    if dcid_len > 20 || 6 + dcid_len + 1 > payload.len() {
        return None;
    }
    let dcid = &payload[6..6 + dcid_len];
    let scid_len_pos = 6 + dcid_len;
    let scid_len = payload[scid_len_pos] as usize;
    if scid_len > 20 || scid_len_pos + 1 + scid_len > payload.len() {
        return None;
    }
    let after_cids = scid_len_pos + 1 + scid_len;
    let pkt_type = (payload[0] & 0x30) >> 4;
    let is_initial =
        (is_v1 && pkt_type == 0) || (is_v2 && pkt_type == 1) || (is_draft && pkt_type == 0);

    let mut host = InlineHostBuf::empty();
    // #19976: Non-Initial Long Headers (0-RTT, Handshake, Retry) must NOT
    // prematurely finalize generic QUIC with an empty SNI before a reordered
    // Initial packet can supply the ClientHello SNI (or budget exhausts).
    let mut final_confidence = false;
    if is_initial {
        match extract_quic_initial_result(payload, version, dcid, after_cids) {
            QuicInitialOutcome::CompleteWithSni(sni) => {
                host = sni;
                final_confidence = true;
            }
            QuicInitialOutcome::CompleteNoSni => {
                final_confidence = true;
            }
            QuicInitialOutcome::Incomplete => {
                // #19976: Do not finalize QUIC with empty SNI when CRYPTO is split
                // across Initial packets, out-of-order, or incomplete.
                final_confidence = false;
            }
        }
    }
    Some(DissectResult {
        proto: L7Proto::Quic,
        host,
        final_confidence,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum QuicInitialOutcome {
    CompleteWithSni(InlineHostBuf),
    CompleteNoSni,
    Incomplete,
}

/// Decrypt all QUIC v1/v2 Initial packets coalesced in `payload` and invoke
/// `on_crypto(offset, data)` for every decrypted CRYPTO (0x06) frame.
/// Returns `true` if `payload` began with a valid QUIC Initial header.
pub(crate) fn extract_quic_initial_crypto_frames<F>(payload: &[u8], mut on_crypto: F) -> bool
where
    F: FnMut(usize, &[u8]),
{
    let mut cursor = 0usize;
    let mut saw_initial = false;
    let mut coalesced = 0usize;
    while cursor + 18 <= payload.len() && coalesced < 4 {
        let slice = &payload[cursor..];
        if (slice[0] & 0xC0) != 0xC0 {
            break;
        }
        let version = u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]);
        let is_v1 = version == 0x0000_0001;
        let is_v2 = version == 0x6b33_43cf;
        if !is_v1 && !is_v2 {
            break;
        }
        let dcid_len = slice[5] as usize;
        if dcid_len > 20 || 6 + dcid_len + 1 > slice.len() {
            break;
        }
        let dcid = &slice[6..6 + dcid_len];
        let scid_len_pos = 6 + dcid_len;
        let scid_len = slice[scid_len_pos] as usize;
        if scid_len > 20 || scid_len_pos + 1 + scid_len > slice.len() {
            break;
        }
        let after_cids = scid_len_pos + 1 + scid_len;
        let pkt_type = (slice[0] & 0x30) >> 4;
        let is_initial = (is_v1 && pkt_type == 0) || (is_v2 && pkt_type == 1);
        if !is_initial {
            break;
        }
        saw_initial = true;
        let Some((token_len, off1)) = decode_quic_varint(slice, after_cids) else {
            break;
        };
        let Some(token_end) = off1.checked_add(token_len as usize) else {
            break;
        };
        if token_end >= slice.len() {
            break;
        }
        let Some((pkt_len_u64, pn_offset)) = decode_quic_varint(slice, token_end) else {
            break;
        };
        let pkt_len = pkt_len_u64 as usize;
        let Some(pkt_end) = pn_offset.checked_add(pkt_len) else {
            break;
        };
        if pkt_len < 20 || pkt_end > slice.len() {
            break;
        }
        if pkt_len <= 1536 {
            let _ = decrypt_quic_initial_for_crypto(
                &slice[..pkt_end],
                version,
                dcid,
                pn_offset,
                pkt_len,
                &mut on_crypto,
            );
        }
        cursor = cursor.saturating_add(pkt_end);
        coalesced += 1;
    }
    saw_initial
}

/// Extract SNI / completion status from a single QUIC Initial packet strictly via
/// RFC 9001 v1 / RFC 9369 v2 header-protection removal + AES-128-GCM decryption
/// into a fixed stack buffer (ZERO heap allocations, NO cleartext fallback).
fn extract_quic_initial_result(
    payload: &[u8],
    version: u32,
    dcid: &[u8],
    after_cids: usize,
) -> QuicInitialOutcome {
    let Some((token_len, off1)) = decode_quic_varint(payload, after_cids) else {
        return QuicInitialOutcome::Incomplete;
    };
    let Some(token_end) = off1.checked_add(token_len as usize) else {
        return QuicInitialOutcome::Incomplete;
    };
    if token_end >= payload.len() {
        return QuicInitialOutcome::Incomplete;
    }
    let Some((pkt_len, pn_offset)) = decode_quic_varint(payload, token_end) else {
        return QuicInitialOutcome::Incomplete;
    };
    let pkt_len = pkt_len as usize;
    let Some(pkt_end) = pn_offset.checked_add(pkt_len) else {
        return QuicInitialOutcome::Incomplete;
    };
    if pkt_len < 20 || pkt_end > payload.len() {
        return QuicInitialOutcome::Incomplete;
    }
    // Attempt RFC 9001/9369 decryption on stack (cap 1536 bytes per Initial datagram).
    if (version == 0x0000_0001 || version == 0x6b33_43cf) && pkt_len <= 1536 {
        let mut outcome = QuicInitialOutcome::Incomplete;
        let _ = decrypt_quic_initial_for_crypto(
            &payload[..pkt_end],
            version,
            dcid,
            pn_offset,
            pkt_len,
            &mut |offset, crypto| {
                if offset == 0 && matches!(outcome, QuicInitialOutcome::Incomplete) {
                    if crypto.len() >= 4 && crypto[0] == 0x01 {
                        let hs_len = ((crypto[1] as usize) << 16)
                            | ((crypto[2] as usize) << 8)
                            | (crypto[3] as usize);
                        if (34..=65535).contains(&hs_len) {
                            let body_avail = crypto.len() - 4;
                            let body = &crypto[4..4 + body_avail.min(hs_len)];
                            if let Some(sni) = parse_tls_client_hello_sni(body) {
                                outcome = QuicInitialOutcome::CompleteWithSni(sni);
                            } else if body_avail >= hs_len {
                                outcome = QuicInitialOutcome::CompleteNoSni;
                            }
                        }
                    }
                }
            },
        );
        return outcome;
    }
    QuicInitialOutcome::Incomplete
}

fn decrypt_quic_initial_for_crypto<F>(
    payload: &[u8],
    version: u32,
    dcid: &[u8],
    pn_offset: usize,
    pkt_len: usize,
    on_crypto: &mut F,
) -> Option<()>
where
    F: FnMut(usize, &[u8]),
{
    // RFC 9001 §5.2 (v1) and RFC 9369 §5.1 (v2) initial salts.
    const SALT_V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    const SALT_V2: [u8; 20] = [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
        0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
    ];
    let (salt, key_label, iv_label, hp_label): (&[u8], &[u8], &[u8], &[u8]) =
        if version == 0x6b33_43cf {
            (&SALT_V2, b"quicv2 key", b"quicv2 iv", b"quicv2 hp")
        } else {
            (&SALT_V1, b"quic key", b"quic iv", b"quic hp")
        };

    let initial_secret = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(dcid);
    let mut client_in = [0u8; 32];
    hkdf_expand_label(&initial_secret, b"client in", &mut client_in)?;
    let client_prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &client_in);

    let mut key_bytes = [0u8; 16];
    let mut iv_bytes = [0u8; 12];
    let mut hp_bytes = [0u8; 16];
    hkdf_expand_label(&client_prk, key_label, &mut key_bytes)?;
    hkdf_expand_label(&client_prk, iv_label, &mut iv_bytes)?;
    hkdf_expand_label(&client_prk, hp_label, &mut hp_bytes)?;

    // Header protection sample starts at pn_offset + 4 (16 bytes).
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    if sample_end > payload.len() {
        return None;
    }
    let hp_key = aead::quic::HeaderProtectionKey::new(&aead::quic::AES_128, &hp_bytes).ok()?;
    let mask = hp_key.new_mask(&payload[sample_start..sample_end]).ok()?;

    let mut first_byte = payload[0];
    first_byte ^= mask[0] & 0x0f;
    let pn_len = ((first_byte & 0x03) as usize) + 1;
    if pn_len > 4 || pn_len + 16 > pkt_len {
        return None;
    }

    // Reconstruct unprotected header on stack for AAD.
    let hdr_len = pn_offset + pn_len;
    if hdr_len > 256 {
        return None;
    }
    let mut hdr_buf = [0u8; 256];
    hdr_buf[..hdr_len].copy_from_slice(&payload[..hdr_len]);
    hdr_buf[0] = first_byte;
    let mut pn: u32 = 0;
    for i in 0..pn_len {
        hdr_buf[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u32::from(hdr_buf[pn_offset + i]);
    }

    // XOR packet number into last 4 bytes of IV to construct 12-byte AEAD nonce.
    let pn_be = pn.to_be_bytes();
    for i in 0..4 {
        iv_bytes[8 + i] ^= pn_be[i];
    }

    let ct_len = pkt_len - pn_len;
    if ct_len > 1536 || pn_offset + pn_len + ct_len > payload.len() {
        return None;
    }
    let mut pt_buf = [0u8; 1536];
    pt_buf[..ct_len].copy_from_slice(&payload[pn_offset + pn_len..pn_offset + pn_len + ct_len]);

    let unbound = UnboundKey::new(&AES_128_GCM, &key_bytes).ok()?;
    let key = LessSafeKey::new(unbound);
    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(iv_bytes),
            Aad::from(&hdr_buf[..hdr_len]),
            &mut pt_buf[..ct_len],
        )
        .ok()?;
    walk_quic_crypto_frames(plaintext, on_crypto);
    Some(())
}

/// Custom HKDF output length wrapper for stack-only TLS 1.3 / QUIC label expansion.
struct HkdfLen(usize);

impl hkdf::KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    // TLS 1.3 HkdfLabel: u16 length + u8 ("tls13 " + label).len() + "tls13 " + label + u8 0
    if label.len() > 24 || out.len() > 255 {
        return None;
    }
    let mut info = [0u8; 40];
    let full_label_len = 6 + label.len();
    let len_be = (out.len() as u16).to_be_bytes();
    info[0] = len_be[0];
    info[1] = len_be[1];
    info[2] = full_label_len as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    info[9 + label.len()] = 0; // empty context
    let total = 10 + label.len();
    let binding = [&info[..total]];
    let okm = prk.expand(&binding, HkdfLen(out.len())).ok()?;
    okm.fill(out).ok()
}

/// Walk decrypted QUIC Initial frames emitting every CRYPTO (0x06) `(offset, data)` slice.
fn walk_quic_crypto_frames<F>(frames: &[u8], on_crypto: &mut F)
where
    F: FnMut(usize, &[u8]),
{
    let mut pos = 0usize;
    let mut steps = 0usize;
    while pos < frames.len() && steps < 64 {
        // Skip arbitrary runs of PADDING (0x00) in one step so leading padding
        // cannot exhaust the frame-walk budget before CRYPTO.
        if frames[pos] == 0x00 {
            while pos < frames.len() && frames[pos] == 0x00 {
                pos += 1;
            }
            continue;
        }
        steps += 1;
        match frames[pos] {
            0x01 => {
                // PING
                pos += 1;
            }
            0x02 | 0x03 => {
                // ACK (0x02) / ACK_ECN (0x03) frame (RFC 9000 §19.3).
                let has_ecn = frames[pos] == 0x03;
                let Some(next) = skip_quic_ack_frame(frames, pos + 1, has_ecn) else {
                    break;
                };
                pos = next;
            }
            0x06 => {
                // CRYPTO frame: type(1) + offset(varint) + length(varint) + data
                let Some((offset, p1)) = decode_quic_varint(frames, pos + 1) else {
                    break;
                };
                let Some((clen, p2)) = decode_quic_varint(frames, p1) else {
                    break;
                };
                let clen = clen as usize;
                let Some(end_raw) = p2.checked_add(clen) else {
                    break;
                };
                let end = end_raw.min(frames.len());
                if let Ok(off_usize) = usize::try_from(offset) {
                    on_crypto(off_usize, &frames[p2..end]);
                }
                pos = end;
            }
            _ => break,
        }
    }
}

fn skip_quic_ack_frame(frames: &[u8], start: usize, has_ecn: bool) -> Option<usize> {
    let (_largest_acked, p1) = decode_quic_varint(frames, start)?;
    let (_ack_delay, p2) = decode_quic_varint(frames, p1)?;
    let (range_count, p3) = decode_quic_varint(frames, p2)?;
    let (_first_range, mut pos) = decode_quic_varint(frames, p3)?;
    if range_count > 64 {
        return None;
    }
    for _ in 0..range_count {
        let (_gap, p_next) = decode_quic_varint(frames, pos)?;
        let (_range_len, p_after) = decode_quic_varint(frames, p_next)?;
        pos = p_after;
    }
    if has_ecn {
        let (_ect0, p_e1) = decode_quic_varint(frames, pos)?;
        let (_ect1, p_e2) = decode_quic_varint(frames, p_e1)?;
        let (_ce, p_e3) = decode_quic_varint(frames, p_e2)?;
        pos = p_e3;
    }
    Some(pos)
}

fn decode_quic_varint(buf: &[u8], pos: usize) -> Option<(u64, usize)> {
    let b0 = *buf.get(pos)?;
    let prefix = b0 >> 6;
    let len = 1usize << prefix;
    if pos + len > buf.len() {
        return None;
    }
    let mut val = u64::from(b0 & 0x3f);
    for i in 1..len {
        val = (val << 8) | u64::from(buf[pos + i]);
    }
    Some((val, pos + len))
}

/// DNS over UDP dissector + QNAME extraction.
pub(crate) fn dissect_dns_udp(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<DissectResult> {
    let port_hint = dst_port == 53 || src_port == 53 || dst_port == 5353 || src_port == 5353;
    dissect_dns_message(payload, port_hint)
}

/// DNS over TCP dissector (2-byte length prefix + DNS message).
pub(crate) fn dissect_dns_tcp(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<DissectResult> {
    if payload.len() < 14 {
        return None;
    }
    let msg_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if msg_len < 12 || msg_len > payload.len() - 2 {
        return None;
    }
    let port_hint = dst_port == 53 || src_port == 53;
    dissect_dns_message(&payload[2..2 + msg_len], port_hint)
}

fn dissect_dns_message(msg: &[u8], port_hint: bool) -> Option<DissectResult> {
    if msg.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let opcode = (flags >> 11) & 0x0f;
    let rcode = flags & 0x0f;
    if opcode > 5 || rcode > 10 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]);
    let ancount = u16::from_be_bytes([msg[6], msg[7]]);
    let nscount = u16::from_be_bytes([msg[8], msg[9]]);
    let arcount = u16::from_be_bytes([msg[10], msg[11]]);
    if qdcount == 0 || qdcount > 8 || ancount > 64 || nscount > 32 || arcount > 32 {
        return None;
    }
    // Walk first question's QNAME labels strictly within packet bounds.
    let mut pos = 12usize;
    let mut host = InlineHostBuf::empty();
    let mut labels = 0usize;
    loop {
        let llen = *msg.get(pos)? as usize;
        pos += 1;
        if llen == 0 {
            break;
        }
        // Compression pointer in QNAME is invalid in a standard query question.
        if llen > 63 || pos + llen > msg.len() {
            return None;
        }
        if labels > 0 {
            let _ = host.push_ascii_lower(b'.');
        }
        for &b in &msg[pos..pos + llen] {
            if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return None;
            }
            let _ = host.push_ascii_lower(b);
        }
        pos += llen;
        labels += 1;
        if labels > 32 {
            return None;
        }
    }
    // Must have QTYPE(2) + QCLASS(2) following the terminating zero label.
    if pos + 4 > msg.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    let qclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
    // Standard classes: IN(1), CS(2), CH(3), HS(4), ANY(255), masking mDNS QU-bit (0x8000).
    let base_qclass = qclass & 0x7fff;
    let valid_qclass = matches!(base_qclass, 1 | 2 | 3 | 4 | 255);
    // Allow full IANA QTYPE space (including HTTPS=65, CAA=257, URI=256, etc.).
    let valid_qtype = qtype >= 1;
    if !valid_qclass || !valid_qtype {
        return None;
    }
    // On non-53 ports require a multi-label domain name to prevent false positives.
    if !port_hint && labels < 2 {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::Dns,
        host,
        final_confidence: true,
    })
}

/// SSH protocol identification string (RFC 4253 §4.2).
pub(crate) fn dissect_ssh(payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 8 {
        return None;
    }
    if !(payload.starts_with(b"SSH-2.0-") || payload.starts_with(b"SSH-1.")) {
        return None;
    }
    // Banner bytes must be printable ASCII up to CR/LF.
    let check_len = payload.len().min(64);
    for &b in &payload[4..check_len] {
        if b == b'\r' || b == b'\n' {
            break;
        }
        if !(0x20..=0x7e).contains(&b) {
            return None;
        }
    }
    Some(DissectResult {
        proto: L7Proto::Ssh,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// WireGuard UDP wire signature dissector (message types 1..=4).
pub(crate) fn dissect_wireguard(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<DissectResult> {
    if payload.len() < 32 {
        return None;
    }
    // Reserved bytes [1..4] are always zero in all 4 WireGuard message types.
    if payload[1] != 0 || payload[2] != 0 || payload[3] != 0 {
        return None;
    }
    let matched = match payload[0] {
        1 => payload.len() == 148, // Handshake Initiation
        2 => payload.len() == 92,  // Handshake Response
        3 => payload.len() == 64,  // Cookie Reply
        4 => {
            // Transport Data: header (16B) + >= 16B Poly1305 tag = >= 32B.
            // Require standard WireGuard port hint or 16-byte-padded AEAD length
            // with non-zero receiver index so arbitrary UDP traffic is not misclassified.
            let receiver_idx = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
            let port_hint = dst_port == 51820 || src_port == 51820;
            port_hint || (receiver_idx != 0 && (payload.len() - 16) % 16 == 0)
        }
        _ => false,
    };
    if !matched {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::WireGuard,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// NTP v1..v4 UDP dissector (RFC 5905).
pub(crate) fn dissect_ntp(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 48 || payload.len() > 68 {
        return None;
    }
    let vn = (payload[0] >> 3) & 0x07;
    let mode = payload[0] & 0x07;
    let stratum = payload[1];
    if !(1..=4).contains(&vn) || !(1..=7).contains(&mode) || stratum > 16 {
        return None;
    }
    let port_hint = dst_port == 123 || src_port == 123;
    if !port_hint && !(payload.len() == 48 && (mode == 3 || mode == 4) && vn >= 3) {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::Ntp,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// BGP-4 TCP dissector (RFC 4271 §4.1: 16-byte 0xFF marker + length + type).
pub(crate) fn dissect_bgp(payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 19 {
        return None;
    }
    if payload[..16] != [0xff; 16] {
        return None;
    }
    let msg_len = u16::from_be_bytes([payload[16], payload[17]]) as usize;
    let msg_type = payload[18];
    if !(19..=4096).contains(&msg_len) || !(1..=5).contains(&msg_type) {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::Bgp,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// SMTP dissector (greeting / EHLO / HELO / MAIL FROM / STARTTLS).
pub(crate) fn dissect_smtp(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 6 {
        return None;
    }
    let smtp_cmd = starts_with_ignore_ascii_case(payload, b"EHLO ")
        || starts_with_ignore_ascii_case(payload, b"HELO ")
        || starts_with_ignore_ascii_case(payload, b"MAIL FROM:")
        || starts_with_ignore_ascii_case(payload, b"STARTTLS\r\n");
    let smtp_banner = payload.starts_with(b"220 ")
        && (dst_port == 25
            || src_port == 25
            || dst_port == 587
            || src_port == 587
            || contains_ignore_ascii_case(&payload[..payload.len().min(96)], b"SMTP"));
    if !smtp_cmd && !smtp_banner {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::Smtp,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// PostgreSQL wire protocol dissector (SSLRequest / v3.0 StartupMessage).
pub(crate) fn dissect_postgres(payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 8 {
        return None;
    }
    let msg_len = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    let code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
    // SSLRequest: length 8, code 80877103 (0x04d2162f).
    if msg_len == 8 && code == 0x04d2_162f && payload.len() == 8 {
        return Some(DissectResult {
            proto: L7Proto::Postgres,
            host: InlineHostBuf::empty(),
            final_confidence: true,
        });
    }
    // StartupMessage: protocol v3.0 (0x00030000), contains "user\0".
    if code == 0x0003_0000
        && (12..=10_000).contains(&msg_len)
        && contains_subslice(&payload[8..payload.len().min(256)], b"user\0")
    {
        return Some(DissectResult {
            proto: L7Proto::Postgres,
            host: InlineHostBuf::empty(),
            final_confidence: true,
        });
    }
    None
}

/// MySQL protocol v10 initial server handshake packet.
pub(crate) fn dissect_mysql(payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 25 {
        return None;
    }
    let pkt_len =
        (payload[0] as usize) | ((payload[1] as usize) << 8) | ((payload[2] as usize) << 16);
    let seq_id = payload[3];
    let proto_ver = payload[4];
    if seq_id != 0 || proto_ver != 0x0a || pkt_len < 20 || pkt_len + 4 > payload.len() {
        return None;
    }
    // Server version string: null-terminated ASCII containing at least one '.'.
    let ver_slice = &payload[5..payload.len().min(69)];
    let nul = ver_slice.iter().position(|&b| b == 0)?;
    if nul < 3 || !ver_slice[..nul].contains(&b'.') {
        return None;
    }
    if !ver_slice[..nul].iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::Mysql,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// Redis RESP protocol dissector.
pub(crate) fn dissect_redis(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 5 {
        return None;
    }
    // RESP array: *<n>\r\n$<len>\r\n... (cap EOL scan to first 8 bytes).
    if payload[0] == b'*' {
        let head = &payload[..payload.len().min(8)];
        let eol = find_crlf_or_lf(head)?;
        if eol >= 2
            && eol <= 6
            && payload[1..eol].iter().all(|b| b.is_ascii_digit())
            && payload.get(eol) == Some(&b'\r')
            && payload.get(eol + 1) == Some(&b'\n')
        {
            let next = eol + 2;
            if payload.get(next) == Some(&b'$') {
                return Some(DissectResult {
                    proto: L7Proto::Redis,
                    host: InlineHostBuf::empty(),
                    final_confidence: true,
                });
            }
        }
    }
    let redis_port = src_port == 6379 || dst_port == 6379;
    let short_resp = payload.starts_with(b"+PONG\r\n")
        || (redis_port && (payload.starts_with(b"+OK\r\n") || payload.starts_with(b"PING\r\n")))
        || (payload.starts_with(b"-ERR ")
            && find_crlf_or_lf(&payload[..payload.len().min(128)]).is_some_and(|eol| {
                payload.get(eol) == Some(&b'\r') && payload.get(eol + 1) == Some(&b'\n')
            }));
    if short_resp {
        return Some(DissectResult {
            proto: L7Proto::Redis,
            host: InlineHostBuf::empty(),
            final_confidence: true,
        });
    }
    None
}

#[inline]
fn find_crlf_or_lf(buf: &[u8]) -> Option<usize> {
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\r' || b == b'\n' {
            return Some(i);
        }
    }
    None
}

#[inline]
fn skip_eol(buf: &[u8], pos: usize) -> usize {
    if pos < buf.len() && buf[pos] == b'\r' {
        if pos + 1 < buf.len() && buf[pos + 1] == b'\n' {
            return pos + 2;
        }
        return pos + 1;
    }
    if pos < buf.len() && buf[pos] == b'\n' {
        return pos + 1;
    }
    pos
}

#[inline]
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[inline]
fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

#[inline]
fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}
