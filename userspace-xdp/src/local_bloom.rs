//! 256-bit local-destination bloom filter for the XDP fast-transit bypass.
//!
//! Mirrored bit-for-bit in `pkg/dataplane/userspace/local_bloom.go`.
//! Nothing in here may take a dependency on `aya`, on a BPF map, or on `std`.

pub const LOCAL_BLOOM_WORDS: usize = 4;

/// Compute two bit indices in `0..256` from pre-loaded little-endian 64-bit
/// destination address words (`lo = addr[0..8]`, `hi = addr[8..16]`).
///
/// Bit-for-bit identical to `local_bloom_bits` and
/// `pkg/dataplane/userspace/local_bloom.go::localBloomBits`, while allowing
/// callers with 8-byte-aligned address storage to load two `u64` words instead
/// of 16 byte loads under `--disable-memory-builtins`.
#[inline(always)]
pub fn local_bloom_bits_words(addr_family: u8, lo: u64, hi: u64) -> (u32, u32) {
    let mut h = lo
        ^ hi.wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ ((addr_family as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9));
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    let b1 = (h as u32) & 0xff;
    let b2 = ((h >> 8) as u32) & 0xff;
    (b1, b2)
}

/// Compute two bit indices in `0..256` for a destination address.
///
/// For IPv4 (`addr_family == 2`), `addr[0..4]` holds the 4 wire octets and
/// `addr[4..16]` is zero (matching `ParsedPacket::dst_addr`).
/// For IPv6 (`addr_family == 10`), `addr[0..16]` holds all 16 wire octets.
#[inline(always)]
#[allow(dead_code)]
pub fn local_bloom_bits(addr_family: u8, addr: &[u8; 16]) -> (u32, u32) {
    let lo = u64::from_le_bytes([
        addr[0], addr[1], addr[2], addr[3], addr[4], addr[5], addr[6], addr[7],
    ]);
    let hi = u64::from_le_bytes([
        addr[8], addr[9], addr[10], addr[11], addr[12], addr[13], addr[14], addr[15],
    ]);
    local_bloom_bits_words(addr_family, lo, hi)
}

/// Branchless 2-hash membership test against a 256-bit bloom filter from
/// pre-loaded little-endian address words.
#[inline(always)]
pub fn local_bloom_may_contain_words(
    words: &[u64; LOCAL_BLOOM_WORDS],
    addr_family: u8,
    lo: u64,
    hi: u64,
) -> bool {
    let (b1, b2) = local_bloom_bits_words(addr_family, lo, hi);
    let w1 = words[((b1 >> 6) & 3) as usize];
    let w2 = words[((b2 >> 6) & 3) as usize];
    (((w1 >> (b1 & 63)) & (w2 >> (b2 & 63))) & 1) != 0
}

/// Branchless 2-hash membership test against a 256-bit bloom filter.
///
/// Returns `true` iff both bloom bits for `(addr_family, addr)` are set in
/// `words`. A `false` result proves the address is NOT in the local set.
#[inline(always)]
#[allow(dead_code)]
pub fn local_bloom_may_contain(
    words: &[u64; LOCAL_BLOOM_WORDS],
    addr_family: u8,
    addr: &[u8; 16],
) -> bool {
    let (b1, b2) = local_bloom_bits(addr_family, addr);
    let w1 = words[((b1 >> 6) & 3) as usize];
    let w2 = words[((b2 >> 6) & 3) as usize];
    (((w1 >> (b1 & 63)) & (w2 >> (b2 & 63))) & 1) != 0
}
