//! Extended pure-Rust zero-allocation L7 wire signature dissectors (#19812):
//! MQTT, Kafka, SMB (v1/v2/v3), LDAP (BER), SIP, RTMP, STUN (RFC 5389/8489),
//! SNMP (v1/v2c/v3 BER), gRPC (HTTP/2 & HTTP/1.x), and DoH (RFC 8484).
//!
//! Zero heap allocations, zero locks, zero `unsafe`.

use super::dissectors::DissectResult;
use super::{InlineHostBuf, L7Proto};

/// Inspect extended TCP L7 signatures not matched by the primary dissectors.
#[inline]
pub(super) fn inspect_tcp_extended(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<DissectResult> {
    if let Some(res) = dissect_smb(payload) {
        return Some(res);
    }
    if let Some(res) = dissect_mqtt(payload) {
        return Some(res);
    }
    if let Some(res) = dissect_ldap(payload) {
        return Some(res);
    }
    if let Some(res) = dissect_sip(payload) {
        return Some(res);
    }
    if let Some(res) = dissect_stun(payload) {
        return Some(res);
    }
    if let Some(res) = dissect_rtmp(src_port, dst_port, payload) {
        return Some(res);
    }
    if let Some(res) = dissect_kafka(src_port, dst_port, payload) {
        return Some(res);
    }
    None
}

/// Inspect extended UDP L7 signatures not matched by the primary dissectors.
#[inline]
pub(super) fn inspect_udp_extended(
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<DissectResult> {
    if let Some(res) = dissect_stun(payload) {
        return Some(res);
    }
    if let Some(res) = dissect_sip(payload) {
        return Some(res);
    }
    if let Some(res) = dissect_snmp(src_port, dst_port, payload) {
        return Some(res);
    }
    None
}

/// Check if an HTTP/2 client preface payload also carries `application/grpc`
/// (e.g., coalesced preface + HEADERS frame or uncompressed header literal),
/// strictly bounded to the first 1024 bytes.
#[inline]
pub(super) fn http2_payload_is_grpc(payload: &[u8]) -> bool {
    let scan = &payload[..payload.len().min(1024)];
    contains_ascii_ignore_case(scan, b"application/grpc")
}

/// Refine an HTTP/1.x request/response into `L7Proto::Grpc` or `L7Proto::Doh`
/// when wire headers (strictly before `\r\n\r\n` / `\n\n`, capped at 1024 bytes)
/// explicitly indicate gRPC or DNS-over-HTTPS (RFC 8484). Body content never triggers.
#[inline]
pub(super) fn refine_http1_proto(payload: &[u8], host: InlineHostBuf) -> DissectResult {
    let header_block = http1_header_block(&payload[..payload.len().min(1024)]);
    if has_header_token(header_block, b"content-type:", b"application/grpc") {
        return DissectResult {
            proto: L7Proto::Grpc,
            host,
            final_confidence: true,
        };
    }
    if is_http1_doh(header_block) {
        return DissectResult {
            proto: L7Proto::Doh,
            host,
            final_confidence: true,
        };
    }
    DissectResult {
        proto: L7Proto::Http,
        host,
        final_confidence: true,
    }
}

fn http1_header_block(scan: &[u8]) -> &[u8] {
    for i in 0..scan.len() {
        if i + 3 < scan.len() && &scan[i..i + 4] == b"\r\n\r\n" {
            return &scan[..i];
        }
        if i + 1 < scan.len() && &scan[i..i + 2] == b"\n\n" {
            return &scan[..i];
        }
    }
    scan
}

fn has_header_token(header_block: &[u8], header_name: &[u8], token: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut lines = 0usize;
    while pos < header_block.len() && lines < 32 {
        lines += 1;
        let rest = &header_block[pos..];
        let line_len = rest
            .iter()
            .position(|&b| b == b'\r' || b == b'\n')
            .unwrap_or(rest.len());
        let line = &rest[..line_len];
        if line.len() >= header_name.len()
            && line[..header_name.len()].eq_ignore_ascii_case(header_name)
            && contains_ascii_ignore_case(&line[header_name.len()..], token)
        {
            return true;
        }
        pos += line_len;
        if pos < header_block.len() && header_block[pos] == b'\r' {
            pos += 1;
        }
        if pos < header_block.len() && header_block[pos] == b'\n' {
            pos += 1;
        }
    }
    false
}

fn is_http1_doh(header_block: &[u8]) -> bool {
    if has_header_token(header_block, b"content-type:", b"application/dns-message")
        || has_header_token(header_block, b"accept:", b"application/dns-message")
    {
        return true;
    }
    // Check request target on the first line for `/dns-query`.
    let line_end = header_block
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(header_block.len());
    let first_line = &header_block[..line_end];
    contains_ascii_ignore_case(first_line, b" /dns-query")
}

/// MQTT v3.1 / v3.1.1 / v5.0 CONNECT packet dissector.
pub(crate) fn dissect_mqtt(payload: &[u8]) -> Option<DissectResult> {
    // Fixed header: packet type CONNECT (0x10), remaining length varint (1..4 bytes).
    if payload.len() < 10 || payload[0] != 0x10 {
        return None;
    }
    let (rem_len, var_len) = decode_mqtt_varint(&payload[1..])?;
    if rem_len < 8 {
        return None;
    }
    let off = 1 + var_len;
    if payload.len() < off + 2 {
        return None;
    }
    let proto_name_len = u16::from_be_bytes([payload[off], payload[off + 1]]) as usize;
    let name_start = off + 2;
    let name_end = name_start.checked_add(proto_name_len)?;
    if payload.len() < name_end + 1 {
        return None;
    }
    let proto_name = &payload[name_start..name_end];
    let proto_level = payload[name_end];
    let valid = (proto_name == b"MQTT" && (proto_level == 4 || proto_level == 5))
        || (proto_name == b"MQIsdp" && proto_level == 3);
    if !valid {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::Mqtt,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

fn decode_mqtt_varint(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut multiplier = 1usize;
    let mut value = 0usize;
    for (i, &b) in bytes.iter().take(4).enumerate() {
        value = value.checked_add(((b & 0x7f) as usize).checked_mul(multiplier)?)?;
        if (b & 0x80) == 0 {
            return Some((value, i + 1));
        }
        multiplier = multiplier.checked_mul(128)?;
    }
    None
}

/// SMB1 (`\xFFSMB`) and SMB2/3 (`\xFESMB`) dissector (direct or NetBIOS-framed).
pub(crate) fn dissect_smb(payload: &[u8]) -> Option<DissectResult> {
    let smb_slice = if payload.len() >= 8 && payload[0] == 0x00 {
        let nb_len =
            ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
        if nb_len < 32 {
            return None;
        }
        &payload[4..]
    } else {
        payload
    };
    if smb_slice.len() < 8 {
        return None;
    }
    // SMB2/3: 0xFE 'S' 'M' 'B' + 2-byte StructureSize == 64 (0x0040 LE).
    if smb_slice.starts_with(b"\xfeSMB")
        && smb_slice.len() >= 10
        && u16::from_le_bytes([smb_slice[4], smb_slice[5]]) == 64
    {
        return Some(DissectResult {
            proto: L7Proto::Smb,
            host: InlineHostBuf::empty(),
            final_confidence: true,
        });
    }
    // SMB1: 0xFF 'S' 'M' 'B' (header is 32 bytes).
    if smb_slice.starts_with(b"\xffSMB") && smb_slice.len() >= 32 {
        return Some(DissectResult {
            proto: L7Proto::Smb,
            host: InlineHostBuf::empty(),
            final_confidence: true,
        });
    }
    None
}

/// LDAP v3 ASN.1 BER message dissector (RFC 4511).
pub(crate) fn dissect_ldap(payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 7 || payload[0] != 0x30 {
        return None;
    }
    let (seq_len, hdr_len) = decode_ber_length(&payload[1..])?;
    let body_start = 1 + hdr_len;
    if seq_len < 5 || body_start + 5 > payload.len() {
        return None;
    }
    // First element MUST be MessageID: INTEGER (0x02), length 1..=4.
    if payload[body_start] != 0x02 {
        return None;
    }
    let id_len = payload[body_start + 1] as usize;
    if id_len == 0 || id_len > 4 {
        return None;
    }
    let op_off = body_start + 2 + id_len;
    if op_off + 2 > payload.len() {
        return None;
    }
    let op_tag = payload[op_off];
    // Common LDAP protocolOp application tags:
    // 0x60 BindRequest, 0x61 BindResponse, 0x63 SearchRequest, 0x64 SearchResEntry,
    // 0x65 SearchResDone, 0x77 ExtendedRequest, 0x78 ExtendedResponse.
    let valid_op = matches!(op_tag, 0x60 | 0x61 | 0x63 | 0x64 | 0x65 | 0x77 | 0x78);
    if !valid_op {
        return None;
    }
    let (op_len, op_len_bytes) = decode_ber_length(&payload[op_off + 1..])?;
    if op_off + 1 + op_len_bytes > payload.len() {
        return None;
    }
    // For BindRequest (0x60), verify version INTEGER 0x02 0x01 (2 or 3).
    if op_tag == 0x60 {
        let v_off = op_off + 1 + op_len_bytes;
        if op_len < 3
            || v_off + 3 > payload.len()
            || payload[v_off] != 0x02
            || payload[v_off + 1] != 0x01
            || (payload[v_off + 2] != 2 && payload[v_off + 2] != 3)
        {
            return None;
        }
    }
    Some(DissectResult {
        proto: L7Proto::Ldap,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// SIP/2.0 request/response dissector (RFC 3261, UDP or TCP).
pub(crate) fn dissect_sip(payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 12 {
        return None;
    }
    if payload.starts_with(b"SIP/2.0 ") {
        return Some(DissectResult {
            proto: L7Proto::Sip,
            host: InlineHostBuf::empty(),
            final_confidence: true,
        });
    }
    const SIP_METHODS: &[&[u8]] = &[
        b"INVITE ",
        b"REGISTER ",
        b"OPTIONS ",
        b"ACK ",
        b"BYE ",
        b"CANCEL ",
        b"SUBSCRIBE ",
        b"NOTIFY ",
        b"MESSAGE ",
        b"INFO ",
        b"PRACK ",
        b"UPDATE ",
    ];
    if !SIP_METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }
    let line_end = payload
        .iter()
        .take(256)
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or_else(|| payload.len().min(256));
    let first_line = &payload[..line_end];
    if !first_line.ends_with(b"SIP/2.0") && !contains_bytes(first_line, b" SIP/2.0") {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::Sip,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// STUN (RFC 5389 / RFC 8489) dissector.
pub(crate) fn dissect_stun(payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 20 {
        return None;
    }
    // Most significant 2 bits MUST be zero.
    if (payload[0] & 0xc0) != 0 {
        return None;
    }
    // Fixed RFC 5389 magic cookie 0x2112A442 at bytes 4..8.
    if payload[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let msg_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    if msg_len % 4 != 0 || 20 + msg_len != payload.len() {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::Stun,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// SNMP v1 / v2c / v3 ASN.1 BER dissector (UDP).
pub(crate) fn dissect_snmp(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<DissectResult> {
    if payload.len() < 12 || payload[0] != 0x30 {
        return None;
    }
    let (seq_len, hdr_len) = decode_ber_length(&payload[1..])?;
    let body_start = 1 + hdr_len;
    if body_start + seq_len != payload.len() {
        return None;
    }
    if body_start + 4 > payload.len()
        || payload[body_start] != 0x02
        || payload[body_start + 1] != 0x01
    {
        return None;
    }
    let version = payload[body_start + 2];
    let next_tag = payload[body_start + 3];
    let valid_structure = match version {
        // SNMPv1 (0) or SNMPv2c (1): community OCTET STRING (0x04)
        0 | 1 => next_tag == 0x04,
        // SNMPv3 (3): msgGlobalData SEQUENCE (0x30)
        3 => next_tag == 0x30,
        _ => false,
    };
    if !valid_structure {
        return None;
    }
    let standard_port = matches!(src_port, 161 | 162) || matches!(dst_port, 161 | 162);
    if !standard_port && version != 3 {
        // For non-standard ports on v1/v2c, require a valid SNMP PDU tag after community string.
        let comm_off = body_start + 3;
        let (comm_len, comm_hdr) = decode_ber_length(&payload[comm_off + 1..])?;
        let pdu_off = comm_off + 1 + comm_hdr + comm_len;
        if pdu_off >= payload.len() {
            return None;
        }
        let pdu_tag = payload[pdu_off];
        if !matches!(pdu_tag, 0xa0..=0xa8) {
            return None;
        }
    }
    Some(DissectResult {
        proto: L7Proto::Snmp,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// RTMP C0+C1 handshake dissector.
pub(crate) fn dissect_rtmp(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<DissectResult> {
    // RTMP C0 version byte = 0x03; C1 starts with 4-byte timestamp + 4-byte zero field.
    if payload.len() < 9 || payload[0] != 0x03 || payload[5..9] != [0, 0, 0, 0] {
        return None;
    }
    let exact_c0_c1 = payload.len() == 1537;
    let rtmp_port = matches!(src_port, 1935 | 1936) || matches!(dst_port, 1935 | 1936);
    if !exact_c0_c1 && !(rtmp_port && payload.len() >= 16) {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::Rtmp,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// Apache Kafka wire protocol request header dissector.
pub(crate) fn dissect_kafka(src_port: u16, dst_port: u16, payload: &[u8]) -> Option<DissectResult> {
    // Request header:
    //   [0..4]  message_size (i32 BE)
    //   [4..6]  request_api_key (i16 BE, 0..=75)
    //   [6..8]  request_api_version (i16 BE, 0..=16)
    //   [8..12] correlation_id (i32 BE)
    //   [12..14] client_id length (i16 BE)
    //   [14..14+clen] printable ASCII client_id
    if payload.len() < 15 {
        return None;
    }
    let msg_size = i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    if msg_size < 10 || msg_size > 16 * 1024 * 1024 {
        return None;
    }
    let api_key = i16::from_be_bytes([payload[4], payload[5]]);
    let api_ver = i16::from_be_bytes([payload[6], payload[7]]);
    if !(0..=75).contains(&api_key) || !(0..=16).contains(&api_ver) {
        return None;
    }
    let client_id_len = i16::from_be_bytes([payload[12], payload[13]]);
    if !(1..=128).contains(&client_id_len) {
        return None;
    }
    let clen = client_id_len as usize;
    if 14 + clen > payload.len() {
        return None;
    }
    let client_id = &payload[14..14 + clen];
    if !client_id
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return None;
    }
    let exact_frame = (msg_size as usize) + 4 == payload.len();
    let kafka_port = matches!(src_port, 9092..=9094) || matches!(dst_port, 9092..=9094);
    if !exact_frame && !kafka_port {
        return None;
    }
    Some(DissectResult {
        proto: L7Proto::Kafka,
        host: InlineHostBuf::empty(),
        final_confidence: true,
    })
}

/// Decode ASN.1 BER definite length (short or 1..2 byte long form).
fn decode_ber_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if (first & 0x80) == 0 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 2 || bytes.len() < 1 + count {
        return None;
    }
    let mut len = 0usize;
    for &b in &bytes[1..1 + count] {
        len = (len << 8) | (b as usize);
    }
    Some((len, 1 + count))
}

#[inline]
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[inline]
fn contains_ascii_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}
