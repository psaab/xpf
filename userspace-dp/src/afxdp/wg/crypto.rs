//! Hardware-accelerated ChaCha20-Poly1305 crypto primitives for WireGuard
//! transport and Noise IKpsk2 (#19592).
//!
//! Uses `ring::aead::LessSafeKey` (`CHACHA20_POLY1305`), which dispatches to
//! BoringSSL's hand-written AVX2 / SSSE3 / NEON stitched ChaCha20-Poly1305
//! assembly, eliminating both pure-Rust scalar crypto overhead and per-packet
//! key expansion (`snow`'s `DefaultResolver` re-initializes `ChaCha20Poly1305`
//! on every packet, and `snow`'s built-in `RingResolver` heap-allocates a `Vec`
//! whenever `out.len() < ciphertext.len()`).
//!
//! Kept free of `afxdp/` dependencies so both `afxdp::wg` and standalone tools
//! (`wgswarm`, Tailscale #19578) share the exact same production AEAD path.

use ring::aead::{Aad, LessSafeKey, Nonce, Tag, UnboundKey, CHACHA20_POLY1305};
use snow::params::{CipherChoice, DHChoice, HashChoice};
use snow::resolvers::{CryptoResolver, DefaultResolver, FallbackResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use std::sync::atomic::{Ordering, compiler_fence};

/// Poly1305 tag length in bytes.
pub(crate) const AEAD_TAG_LEN: usize = 16;

/// Construct the 12-byte Noise/WireGuard ChaCha20-Poly1305 nonce:
/// 4 zero bytes followed by the 8-byte little-endian counter.
#[inline]
pub(crate) fn wg_nonce(counter: u64) -> Nonce {
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes[4..12].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(nonce_bytes)
}

#[inline]
fn new_chacha_key(key: &[u8; 32]) -> LessSafeKey {
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key)
        .expect("32-byte key is always valid for CHACHA20_POLY1305");
    LessSafeKey::new(unbound)
}

/// Pre-expanded bidirectional SIMD ChaCha20-Poly1305 keypair for WireGuard
/// transport records.
///
/// Immutable after construction (`Sync + Send`), with zero virtual dispatch
/// and zero heap allocation on both encrypt and decrypt. Supports true
/// single-copy encrypt (sealing directly in the caller's output buffer) and
/// zero-copy in-place decrypt (`open_in_place`).
pub(crate) struct DirectAeadPair {
    send: LessSafeKey,
    recv: LessSafeKey,
}

impl DirectAeadPair {
    /// Build a transport keypair from raw 32-byte send/recv symmetric keys.
    #[inline]
    pub(crate) fn new(send_key: &[u8; 32], recv_key: &[u8; 32]) -> Self {
        Self {
            send: new_chacha_key(send_key),
            recv: new_chacha_key(recv_key),
        }
    }

    /// Encrypt `plaintext_len` bytes ALREADY staged at `in_out[..plaintext_len]`
    /// in place and write the 16-byte Poly1305 tag at
    /// `in_out[plaintext_len..plaintext_len + AEAD_TAG_LEN]`.
    ///
    /// Returns `plaintext_len + AEAD_TAG_LEN` on success.
    #[inline]
    pub(crate) fn seal_in_place_with_tag(
        &self,
        counter: u64,
        in_out: &mut [u8],
        plaintext_len: usize,
    ) -> Result<usize, ()> {
        let total = plaintext_len.checked_add(AEAD_TAG_LEN).ok_or(())?;
        if in_out.len() < total {
            return Err(());
        }
        let (body, tag_slot) = in_out[..total].split_at_mut(plaintext_len);
        let tag = self
            .send
            .seal_in_place_separate_tag(wg_nonce(counter), Aad::empty(), body)
            .map_err(|_| ())?;
        tag_slot.copy_from_slice(tag.as_ref());
        Ok(total)
    }

    /// Decrypt `ciphertext_and_tag` into `out[..plaintext_len]` with zero heap
    /// allocation, even when `out.len() == ciphertext_and_tag.len() - 16`.
    #[allow(dead_code)] // Shared module compiled by both xpf-userspace-dp and wgswarm
    #[inline]
    pub(crate) fn open_to_out(
        &self,
        counter: u64,
        ciphertext_and_tag: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ()> {
        let msg_len = ciphertext_and_tag.len().checked_sub(AEAD_TAG_LEN).ok_or(())?;
        if out.len() < msg_len {
            return Err(());
        }
        let tag = Tag::try_from(&ciphertext_and_tag[msg_len..]).map_err(|_| ())?;
        out[..msg_len].copy_from_slice(&ciphertext_and_tag[..msg_len]);
        self.recv
            .open_in_place_separate_tag(wg_nonce(counter), Aad::empty(), tag, &mut out[..msg_len], 0..)
            .map_err(|_| ())?;
        Ok(msg_len)
    }

    /// Zero-copy in-place decrypt of `ciphertext_and_tag`: plaintext is left in
    /// `ciphertext_and_tag[..plaintext_len]`.
    #[inline]
    pub(crate) fn open_in_place(
        &self,
        counter: u64,
        ciphertext_and_tag: &mut [u8],
    ) -> Result<usize, ()> {
        let msg_len = ciphertext_and_tag.len().checked_sub(AEAD_TAG_LEN).ok_or(())?;
        let (body, tag_bytes) = ciphertext_and_tag.split_at_mut(msg_len);
        let tag = Tag::try_from(&*tag_bytes).map_err(|_| ())?;
        self.recv
            .open_in_place_separate_tag(wg_nonce(counter), Aad::empty(), tag, body, 0..)
            .map_err(|_| ())?;
        Ok(msg_len)
    }

    /// DSE-resistant overwrite of key state on teardown (mirrors
    /// `StatelessTransportState::rekey_manually` in `WgSession::drop`).
    /// Uses `write_volatile` + `compiler_fence(SeqCst)` so the compiler cannot
    /// dead-store-eliminate the overwrite before `self` is freed.
    #[allow(dead_code)] // #19592: shared module compiled by both xpf-userspace-dp and wgswarm
    #[inline]
    pub(crate) fn wipe(&mut self) {
        const ZEROS: [u8; 32] = [0u8; 32];
        // SAFETY: `self.send` and `self.recv` are valid, aligned, exclusively
        // borrowed `LessSafeKey` fields; replacing them via `write_volatile`
        // prevents dead-store elimination before drop. `LessSafeKey` has no
        // custom Drop glue that frees external heap allocations.
        unsafe {
            std::ptr::write_volatile(&mut self.send, new_chacha_key(&ZEROS));
            std::ptr::write_volatile(&mut self.recv, new_chacha_key(&ZEROS));
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for DirectAeadPair {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// `snow::types::Cipher` backed by `ring::aead::LessSafeKey` (BoringSSL SIMD
/// assembly) with zero-allocation `open_in_place_separate_tag`.
struct RingChaChaPoly {
    key: LessSafeKey,
}

impl Drop for RingChaChaPoly {
    fn drop(&mut self) {
        const ZEROS: [u8; 32] = [0u8; 32];
        // SAFETY: `self.key` is a valid, aligned, exclusively borrowed
        // `LessSafeKey`; `write_volatile` + `SeqCst` compiler fence prevents
        // dead-store elimination of the key overwrite on teardown.
        unsafe {
            std::ptr::write_volatile(&mut self.key, new_chacha_key(&ZEROS));
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Default for RingChaChaPoly {
    fn default() -> Self {
        Self {
            key: new_chacha_key(&[0u8; 32]),
        }
    }
}

impl Cipher for RingChaChaPoly {
    fn name(&self) -> &'static str {
        "ChaChaPoly"
    }

    fn set(&mut self, key: &[u8; 32]) {
        self.key = new_chacha_key(key);
    }

    fn encrypt(&self, nonce: u64, authtext: &[u8], plaintext: &[u8], out: &mut [u8]) -> usize {
        let n = plaintext.len();
        out[..n].copy_from_slice(plaintext);
        let tag = self
            .key
            .seal_in_place_separate_tag(wg_nonce(nonce), Aad::from(authtext), &mut out[..n])
            .expect("ring ChaCha20-Poly1305 seal cannot fail for Noise message sizes");
        out[n..n + AEAD_TAG_LEN].copy_from_slice(tag.as_ref());
        n + AEAD_TAG_LEN
    }

    fn decrypt(
        &self,
        nonce: u64,
        authtext: &[u8],
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, snow::Error> {
        let msg_len = ciphertext
            .len()
            .checked_sub(AEAD_TAG_LEN)
            .ok_or(snow::Error::Decrypt)?;
        if out.len() < msg_len {
            return Err(snow::Error::Input);
        }
        let tag = Tag::try_from(&ciphertext[msg_len..]).map_err(|_| snow::Error::Decrypt)?;
        out[..msg_len].copy_from_slice(&ciphertext[..msg_len]);
        self.key
            .open_in_place_separate_tag(
                wg_nonce(nonce),
                Aad::from(authtext),
                tag,
                &mut out[..msg_len],
                0..,
            )
            .map_err(|_| snow::Error::Decrypt)?;
        Ok(msg_len)
    }
}

/// Custom `snow::resolvers::CryptoResolver` that uses our zero-alloc `ring`
/// SIMD ChaCha20-Poly1305 cipher while delegating Curve25519 / BLAKE2s / RNG
/// to `DefaultResolver`.
struct RingCipherResolver;

impl CryptoResolver for RingCipherResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        None
    }

    fn resolve_dh(&self, _choice: &DHChoice) -> Option<Box<dyn Dh>> {
        None
    }

    fn resolve_hash(&self, _choice: &HashChoice) -> Option<Box<dyn Hash>> {
        None
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        match *choice {
            CipherChoice::ChaChaPoly => Some(Box::<RingChaChaPoly>::default()),
            _ => None,
        }
    }
}

/// Construct a `snow::Builder` using our zero-alloc `ring` SIMD ChaChaPoly
/// resolver with `DefaultResolver` fallback for X25519, BLAKE2s, and OS RNG.
#[inline]
pub(crate) fn wg_snow_builder<'a>(pattern: &str) -> Result<snow::Builder<'a>, snow::Error> {
    let resolver = FallbackResolver::new(Box::new(RingCipherResolver), Box::new(DefaultResolver));
    Ok(snow::Builder::with_resolver(
        pattern.parse()?,
        Box::new(resolver),
    ))
}


