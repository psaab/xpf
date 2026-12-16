//! Bounded, zero-allocation per-worker TLS/QUIC ClientHello reassembly pool (#19976).
//!
//! Ownership invariant: each worker owns its own `HandshakeReasmPool` inside
//! `DpiWorkerState`. Pool storage is pre-allocated once at worker construction so
//! inspecting and reassembling split TLS ClientHellos or multi-Initial / reordered
//! QUIC CRYPTO frames performs ZERO heap allocations on the packet fast path.

use super::dissectors::{DissectResult, parse_tls_client_hello_sni};
use super::{InlineHostBuf, L7Proto};

/// Maximum handshake bytes buffered per pending flow (accommodates large
/// post-quantum ML-KEM768 ClientHellos while bounding memory per worker).
pub(crate) const DPI_REASM_BUF_CAP: usize = 4096;

/// Sentinel index meaning a `DpiFlowSlot` currently holds no reassembly buffer.
pub(crate) const NO_REASM_SLOT: u16 = u16::MAX;

/// Maximum disjoint QUIC CRYPTO offset intervals tracked per flow.
const MAX_CRYPTO_RANGES: usize = 8;

/// Maximum contiguous TLS `0x16` handshake records coalesced for one ClientHello.
/// Sized to allow even 1-byte TLS record fragmentation across the entire 4 KiB
/// reassembly buffer (`4096 / 6 = 682` minimum 1-byte records).
const MAX_TLS_RECORDS: usize = 684;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ReasmMode {
    #[default]
    None = 0,
    TlsStream = 1,
    QuicCrypto = 2,
}

#[derive(Clone, Debug)]
pub(crate) struct ReasmSlot {
    session_id: u64,
    generation: u32,
    last_touch: u64,
    pub(crate) mode: ReasmMode,
    len: u16,
    range_count: u8,
    ranges: [(u16, u16); MAX_CRYPTO_RANGES],
    buf: [u8; DPI_REASM_BUF_CAP],
}

const _: () = assert!(std::mem::align_of::<ReasmSlot>() == 8);
const _: () = assert!(std::mem::size_of::<ReasmSlot>() <= 4160);

impl Default for ReasmSlot {
    fn default() -> Self {
        Self {
            session_id: 0,
            generation: 0,
            last_touch: 0,
            mode: ReasmMode::None,
            len: 0,
            range_count: 0,
            ranges: [(0, 0); MAX_CRYPTO_RANGES],
            buf: [0u8; DPI_REASM_BUF_CAP],
        }
    }
}

impl ReasmSlot {
    fn reset(&mut self, session_id: u64, generation: u32, mode: ReasmMode, touch: u64) {
        self.session_id = session_id;
        self.generation = generation;
        self.last_touch = touch;
        self.mode = mode;
        self.len = 0;
        self.range_count = 0;
    }

    fn clear(&mut self) {
        self.session_id = 0;
        self.mode = ReasmMode::None;
        self.len = 0;
        self.range_count = 0;
    }

    /// Append TCP bytes for a split TLS ClientHello up to [`DPI_REASM_BUF_CAP`].
    pub(crate) fn append_tls(&mut self, data: &[u8]) -> &[u8] {
        let cur = self.len as usize;
        let avail = DPI_REASM_BUF_CAP.saturating_sub(cur);
        let take = data.len().min(avail);
        if take > 0 {
            self.buf[cur..cur + take].copy_from_slice(&data[..take]);
            self.len = (cur + take) as u16;
        }
        &self.buf[..self.len as usize]
    }

    /// Insert a decrypted QUIC CRYPTO frame `[offset, offset + data.len())`,
    /// supporting out-of-order and overlapping fragments with zero allocations.
    pub(crate) fn insert_quic_crypto(&mut self, offset: usize, data: &[u8]) {
        if offset >= DPI_REASM_BUF_CAP || data.is_empty() {
            return;
        }
        let end = offset.saturating_add(data.len()).min(DPI_REASM_BUF_CAP);
        let copy_len = end.saturating_sub(offset);
        if copy_len == 0 {
            return;
        }
        self.buf[offset..end].copy_from_slice(&data[..copy_len]);
        self.insert_range(offset as u16, end as u16);
    }

    fn insert_range(&mut self, mut start: u16, mut end: u16) {
        let mut merged = [(0u16, 0u16); MAX_CRYPTO_RANGES + 1];
        let mut out_len = 0usize;
        let mut inserted = false;
        let count = self.range_count as usize;
        for i in 0..count {
            let (rs, re) = self.ranges[i];
            if re < start {
                merged[out_len] = (rs, re);
                out_len += 1;
            } else if end < rs {
                if !inserted {
                    merged[out_len] = (start, end);
                    out_len += 1;
                    inserted = true;
                }
                merged[out_len] = (rs, re);
                out_len += 1;
            } else {
                // Overlapping or directly adjacent: merge.
                if rs < start {
                    start = rs;
                }
                if re > end {
                    end = re;
                }
            }
        }
        if !inserted {
            merged[out_len] = (start, end);
            out_len += 1;
        }
        let keep = out_len.min(MAX_CRYPTO_RANGES);
        self.ranges[..keep].copy_from_slice(&merged[..keep]);
        self.range_count = keep as u8;
    }

    /// Return the contiguous reassembled QUIC CRYPTO prefix starting at offset 0.
    #[inline]
    pub(crate) fn quic_contiguous_prefix(&self) -> &[u8] {
        if self.range_count > 0 && self.ranges[0].0 == 0 {
            &self.buf[..self.ranges[0].1 as usize]
        } else {
            &[]
        }
    }
}

/// Pre-allocated fixed-capacity reassembly buffer pool owned by one DPI worker.
pub(crate) struct HandshakeReasmPool {
    slots: Vec<ReasmSlot>,
    next_gen: u32,
}

impl HandshakeReasmPool {
    pub(crate) fn with_capacity(pool_cap: usize) -> Self {
        let cap = pool_cap.max(4);
        Self {
            slots: vec![ReasmSlot::default(); cap],
            next_gen: 1,
        }
    }

    pub(crate) fn claim(
        &mut self,
        session_id: u64,
        mode: ReasmMode,
        touch: u64,
    ) -> Option<(u16, u32)> {
        if session_id == 0 || self.slots.is_empty() {
            return None;
        }
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_touch = u64::MAX;
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.session_id == 0 {
                free_idx = Some(i);
                break;
            }
            if slot.last_touch < oldest_touch {
                oldest_touch = slot.last_touch;
                oldest_idx = i;
            }
        }
        let idx = free_idx.unwrap_or(oldest_idx);
        let mut generation = self.next_gen;
        if generation == 0 {
            generation = 1;
        }
        self.next_gen = generation.wrapping_add(1);
        self.slots[idx].reset(session_id, generation, mode, touch);
        Some((idx as u16, generation))
    }

    #[inline]
    pub(crate) fn get_mut(
        &mut self,
        idx: u16,
        generation: u32,
        session_id: u64,
        touch: u64,
    ) -> Option<&mut ReasmSlot> {
        let slot = self.slots.get_mut(idx as usize)?;
        if slot.session_id == session_id && slot.generation == generation && session_id != 0 {
            slot.last_touch = touch;
            Some(slot)
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn release(&mut self, idx: u16, generation: u32, session_id: u64) {
        if idx == NO_REASM_SLOT {
            return;
        }
        if let Some(slot) = self.slots.get_mut(idx as usize) {
            if slot.session_id == session_id && slot.generation == generation {
                slot.clear();
            }
        }
    }
}

/// Returns true when an initial TCP payload is a valid prefix of a TLS
/// handshake record (`0x16, 0x03, 0x00..=0x04, ...`) that single-packet
/// `dissect_tls` could not parse directly — either a short prefix (< 9 bytes)
/// or a fragmented 1..=3-byte TLS record (`rec_len in 1..=3`) even when
/// multiple tiny records are packed into a >= 9 byte TCP segment (#19976).
#[inline]
pub(crate) fn is_tls_record_prefix(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    if payload[0] != 0x16 {
        return false;
    }
    if payload.len() >= 2 && payload[1] != 0x03 {
        return false;
    }
    if payload.len() >= 3 && payload[2] > 0x04 {
        return false;
    }
    if payload.len() >= 5 {
        let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
        if rec_len < 1 || rec_len > 16384 + 256 {
            return false;
        }
        // Standard records with `rec_len >= 4` and `payload.len() >= 9` are already
        // handled by `dissect_tls`; only `rec_len in 1..=3` reaches here at >= 9 bytes.
        if payload.len() >= 9 && rec_len >= 4 {
            return false;
        }
    }
    if payload.len() >= 6 && payload[5] != 0x01 && payload[5] != 0x02 {
        return false;
    }
    true
}

/// Outcome of inspecting a reassembled TLS TCP byte stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TlsStreamOutcome {
    /// Bytes cannot be a TLS handshake record (caller should fall back to normal dissectors).
    NotTls,
    /// Valid TLS handshake prefix, but ClientHello is still truncated before SNI / end of message.
    NeedMore,
    /// High-confidence TLS result (either SNI extracted, complete SNI-less ClientHello, or ServerHello).
    Complete(DissectResult),
}

/// Inspect a reassembled TLS TCP stream, handling both single-record and
/// multi-record (`0x16`) split ClientHello messages with zero heap allocations.
pub(crate) fn dissect_tls_stream(stream: &[u8]) -> TlsStreamOutcome {
    if stream.is_empty() {
        return TlsStreamOutcome::NeedMore;
    }
    if stream[0] != 0x16 {
        return TlsStreamOutcome::NotTls;
    }
    if stream.len() >= 2 && stream[1] != 0x03 {
        return TlsStreamOutcome::NotTls;
    }
    if stream.len() >= 3 && stream[2] > 0x04 {
        return TlsStreamOutcome::NotTls;
    }
    if stream.len() < 5 {
        return TlsStreamOutcome::NeedMore;
    }
    let first_rec_len = u16::from_be_bytes([stream[3], stream[4]]) as usize;
    if first_rec_len < 1 || first_rec_len > 16384 + 256 {
        return TlsStreamOutcome::NotTls;
    }

    // Fast path: everything buffered so far fits inside the first TLS record (zero copy).
    if stream.len() <= 5 + first_rec_len {
        return evaluate_tls_handshake_slice(&stream[5..]);
    }

    // Multi-record path: a single ClientHello may be split across multiple 0x16 TLS records.
    let mut coalesced = [0u8; DPI_REASM_BUF_CAP];
    let mut out_len = 0usize;
    let mut pos = 0usize;
    let mut records = 0usize;
    while pos + 5 <= stream.len() && records < MAX_TLS_RECORDS && out_len < DPI_REASM_BUF_CAP {
        if stream[pos] != 0x16 || stream[pos + 1] != 0x03 || stream[pos + 2] > 0x04 {
            break;
        }
        let rlen = u16::from_be_bytes([stream[pos + 3], stream[pos + 4]]) as usize;
        if rlen < 1 || rlen > 16384 + 256 {
            if records == 0 {
                return TlsStreamOutcome::NotTls;
            }
            break;
        }
        let body_start = pos + 5;
        let body_end = body_start.saturating_add(rlen).min(stream.len());
        let chunk = &stream[body_start..body_end];
        let take = chunk.len().min(DPI_REASM_BUF_CAP - out_len);
        coalesced[out_len..out_len + take].copy_from_slice(&chunk[..take]);
        out_len += take;
        records += 1;
        if body_end < body_start.saturating_add(rlen) {
            break;
        }
        pos = body_end;
    }
    evaluate_tls_handshake_slice(&coalesced[..out_len])
}

fn evaluate_tls_handshake_slice(hs: &[u8]) -> TlsStreamOutcome {
    if hs.len() < 4 {
        return TlsStreamOutcome::NeedMore;
    }
    let hs_type = hs[0];
    if hs_type != 0x01 && hs_type != 0x02 {
        return TlsStreamOutcome::NotTls;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs_len < 34 || hs_len > 65535 {
        return TlsStreamOutcome::NotTls;
    }
    if hs_type == 0x02 {
        return TlsStreamOutcome::Complete(DissectResult {
            proto: L7Proto::Tls,
            host: InlineHostBuf::empty(),
            final_confidence: true,
        });
    }
    let body_avail = hs.len() - 4;
    let body = &hs[4..4 + body_avail.min(hs_len)];
    if let Some(sni) = parse_tls_client_hello_sni(body) {
        return TlsStreamOutcome::Complete(DissectResult {
            proto: L7Proto::Tls,
            host: sni,
            final_confidence: true,
        });
    }
    if body_avail >= hs_len {
        // Complete ClientHello received with no SNI extension.
        return TlsStreamOutcome::Complete(DissectResult {
            proto: L7Proto::Tls,
            host: InlineHostBuf::empty(),
            final_confidence: true,
        });
    }
    TlsStreamOutcome::NeedMore
}

/// Evaluate a contiguous QUIC CRYPTO prefix starting at offset 0 for a complete
/// TLS ClientHello or extracted SNI.
pub(crate) fn dissect_quic_crypto_stream(crypto: &[u8]) -> Option<DissectResult> {
    if crypto.len() < 4 || crypto[0] != 0x01 {
        return None;
    }
    let hs_len = ((crypto[1] as usize) << 16) | ((crypto[2] as usize) << 8) | (crypto[3] as usize);
    if hs_len < 34 || hs_len > 65535 {
        return None;
    }
    let body_avail = crypto.len() - 4;
    let body = &crypto[4..4 + body_avail.min(hs_len)];
    if let Some(sni) = parse_tls_client_hello_sni(body) {
        return Some(DissectResult {
            proto: L7Proto::Quic,
            host: sni,
            final_confidence: true,
        });
    }
    if body_avail >= hs_len {
        return Some(DissectResult {
            proto: L7Proto::Quic,
            host: InlineHostBuf::empty(),
            final_confidence: true,
        });
    }
    None
}
