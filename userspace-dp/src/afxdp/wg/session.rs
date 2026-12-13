//! WG transport session: SIMD ChaCha20-Poly1305 transport state plus a
//! 131,008-counter sliding-window replay tracker (#19592).
//!
//! Transport crypto runs either through `SessionTransport::Direct` (pre-expanded
//! BoringSSL/ring `LessSafeKey` extracted from a completed Noise IKpsk2
//! handshake or supplied directly by a shared fast-path consumer such as
//! Tailscale #19578) or `SessionTransport::Noise` (`snow`'s
//! `StatelessTransportState`, backed by our zero-alloc `ring` SIMD resolver).
//! Both are `Sync` and hold no mutable per-message state — outbound nonce
//! reservation and inbound replay tracking live on `WgSession`.
//!
//! Replay window (#19592, widened from #5168's 8,128): RFC 6479 ring bitmap
//! matching `teraplane` (`RING_BLOCKS = 2048`, 16 KiB heap-allocated per
//! session) giving a **131,008-counter** reorder window so multi-queue 40G–100G
//! TX/RX and ECMP path diversity never trigger false replay drops. Pre-AEAD
//! staleness checks read the lock-free `highest_counter: AtomicU64` (zero
//! `Mutex` acquisitions before AEAD), leaving at most ONE `Mutex` acquisition
//! post-AEAD to commit the replay bitmap.

use super::crypto::DirectAeadPair;
#[cfg(test)]
use snow::StatelessTransportState;
#[cfg(test)]
use std::mem::MaybeUninit;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// #19592 (widened from #5168): RFC 6479 replay-ring geometry sized for
/// multi-queue 40G–100G reordering:
///   COUNTER_BITS_TOTAL     = RING_BLOCKS * BLOCK_BITS = 2048 * 64 = 131_072
///   COUNTER_REDUNDANT_BITS = BLOCK_BITS               = 64
///   COUNTER_WINDOW_SIZE    = 131_072 - 64             = 131_008 (== REPLAY_WINDOW)
/// The one redundant block (64 counters) is the headroom that lets the
/// advance-clear never wipe a bit still inside the window.
const BLOCK_BITS: u64 = 64;
const BLOCK_BIT_LOG: u64 = 6; // log2(BLOCK_BITS)
pub(crate) const RING_BLOCKS: usize = 2048; // 1 << 11 (16 KiB per session)
const BLOCK_MASK: usize = RING_BLOCKS - 1; // 2047
const BIT_MASK: u64 = BLOCK_BITS - 1; // 63

/// Maximum reorder age (in counters) the replay window tolerates (#19592).
/// A counter whose age exceeds this is rejected as too old; a counter at age
/// exactly `REPLAY_WINDOW` (131,008) is still IN the window (strict `>`),
/// matching RFC 6479 / WireGuard byte-for-byte while tolerating 16x deeper
/// multi-queue reordering than the 8,128 default.
pub(crate) const REPLAY_WINDOW: u64 = (RING_BLOCKS as u64 - 1) * BLOCK_BITS; // 131_008

/// Standard WireGuard peer replay window (Linux / upstream wireguard-go).
/// Used by `safe_tx_batch_max` when sizing concurrent multi-worker TX batches
/// against peers that still run an 8,128-counter window.
#[allow(dead_code)] // #19592: shared fast-path helper for batched TX sizing & Tailscale (#19578)
pub(crate) const STANDARD_PEER_REPLAY_WINDOW: u64 = 8_128;

/// Hard per-batch ceiling for concurrent TX nonce reservation (bounds per-worker
/// scratch arena and worst-case nonce displacement).
#[allow(dead_code)] // #19592: shared fast-path helper for batched TX sizing & Tailscale (#19578)
pub(crate) const WG_TX_BATCH_CEILING: usize = 256;

/// Nonce headroom reserved for control-thread / slow-path sends (keepalives,
/// staged packets) sharing the same session `tx_counter`.
#[allow(dead_code)] // #19592: shared fast-path helper for batched TX sizing & Tailscale (#19578)
pub(crate) const WG_SLOW_PATH_NONCE_RESERVE: u64 = 256;

/// Largest safe per-worker TX batch size for `max_workers` concurrent
/// encrypters sharing one session against a peer whose replay window is
/// `remote_replay_window`: guarantees `max_workers * batch - 1 + slow_reserve <= window`.
#[allow(dead_code)] // #19592: shared fast-path helper for batched TX sizing & Tailscale (#19578)
#[inline]
pub(crate) const fn safe_tx_batch_max(max_workers: usize, remote_replay_window: u64) -> usize {
    if max_workers == 0 || remote_replay_window <= WG_SLOW_PATH_NONCE_RESERVE {
        return 1;
    }
    let budget = (remote_replay_window - WG_SLOW_PATH_NONCE_RESERVE) as usize;
    let safe = budget / max_workers;
    if safe < 1 {
        1
    } else if safe > WG_TX_BATCH_CEILING {
        WG_TX_BATCH_CEILING
    } else {
        safe
    }
}

/// WireGuard reject-after-messages limit.
///
/// Per the protocol, a session must stop encrypting after this many
/// transport messages and rekey.
pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13);

const NANOS_PER_SEC: u64 = 1_000_000_000;

/// WG whitepaper §6.1 timer constants (#1888 S5), all CLOCK_MONOTONIC
/// nanoseconds. Enforcement loci are documented in
/// `docs/research/1888-wg-timers/plan.md` §3 (the section of record).
///
/// REKEY_AFTER_TIME: on SENDING transport data, if the current session
/// is older than this AND we initiated it, initiate a new handshake.
pub(crate) const REKEY_AFTER_TIME_NS: u64 = 120 * NANOS_PER_SEC;
/// REJECT_AFTER_TIME: session keys older than this MUST NOT be used to
/// send or receive. Enforced per-use in try_encap/try_decap; the
/// control thread's `expire_sessions` tears the session down.
pub(crate) const REJECT_AFTER_TIME_NS: u64 = 180 * NANOS_PER_SEC;
/// REKEY_TIMEOUT: handshake-initiation retransmit pacing. (Spec jitter
/// of <=333ms is deliberately omitted — sub-granularity at the 1s
/// control-thread tick, single-digit tunnel counts.)
pub(crate) const REKEY_TIMEOUT_NS: u64 = 5 * NANOS_PER_SEC;
/// REKEY_ATTEMPT_TIME: give up retransmitting after this long; resume
/// only on a fresh trigger (new egress data / persistent keepalive).
pub(crate) const REKEY_ATTEMPT_TIME_NS: u64 = 90 * NANOS_PER_SEC;
/// KEEPALIVE_TIMEOUT: passive keepalive — after receiving data, if
/// nothing (data or keepalive) was sent within this window, send an
/// authenticated empty transport record.
pub(crate) const KEEPALIVE_TIMEOUT_NS: u64 = 10 * NANOS_PER_SEC;
/// "Suspect dead session": after sending data, if NO authenticated
/// packet was received within KEEPALIVE_TIMEOUT + REKEY_TIMEOUT,
/// initiate a new handshake. (Jitter omitted, same rationale as
/// REKEY_TIMEOUT.)
pub(crate) const NO_REPLY_REINIT_NS: u64 = KEEPALIVE_TIMEOUT_NS + REKEY_TIMEOUT_NS;
/// Receive-horizon rekey: on RECEIVING a transport record, if the
/// current session is older than REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT
/// - REKEY_TIMEOUT (165s) AND we initiated it, initiate — covers a
/// receive-only initiator before the responder's 180s discard.
pub(crate) const RECV_REKEY_HORIZON_NS: u64 =
    REJECT_AFTER_TIME_NS - KEEPALIVE_TIMEOUT_NS - REKEY_TIMEOUT_NS;

/// Atomically reserve a contiguous block `[start, start + count)` of outbound
/// transport nonces (#19592).
///
/// Uses a single wrap-free `fetch_update` CAS loop against the exact
/// `REJECT_AFTER_MESSAGES` ceiling: no TOCTOU window, zero possibility of
/// `u64::MAX` wraparound back to 0 (which would cause catastrophic
/// ChaCha20-Poly1305 nonce reuse), and exact ceiling enforcement while still
/// amortizing atomic contention by `count`x for batched TX bursts.
#[inline]
pub(crate) fn reserve_counter_batch(counter: &AtomicU64, count: u64) -> Option<u64> {
    if count == 0 {
        let cur = counter.load(Ordering::Relaxed);
        return (cur <= REJECT_AFTER_MESSAGES).then_some(cur);
    }
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            if current < REJECT_AFTER_MESSAGES && count <= REJECT_AFTER_MESSAGES - current {
                Some(current + count)
            } else {
                None
            }
        })
        .ok()
}

#[inline]
fn reserve_next_counter(counter: &AtomicU64) -> Option<u64> {
    reserve_counter_batch(counter, 1)
}

/// Which side of the handshake produced this session. Determines the
/// initial value of `confirmed` (initiator-side sessions are confirmed
/// at install because the initiator is the side that sends first;
/// responder-side sessions start unconfirmed and must observe a valid
/// inbound data record before egress is allowed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionRole {
    Initiator,
    Responder,
}

/// Transport AEAD backend for `WgSession`.
///
/// In release builds only `Direct` is compiled in (zero-size enum tag, zero
/// branch per packet); `Noise` is retained under `#[cfg(test)]` for existing
/// fixtures that construct sessions from `snow::StatelessTransportState`.
pub(crate) enum SessionTransport {
    /// Completed Noise IKpsk2 `StatelessTransportState` (backed by our SIMD
    /// `ring` ChaCha20-Poly1305 resolver).
    #[cfg(test)]
    Noise(StatelessTransportState),
    /// Direct pre-expanded `ring::aead::LessSafeKey` pair: zero virtual
    /// dispatch, single-copy seal directly in the caller's output buffer, and
    /// zero-copy in-place decrypt. Used by production handshakes and shared
    /// fast-path callers (Tailscale #19578).
    Direct(DirectAeadPair),
}

/// Cache-line-aligned atomic counter wrapper so hot TX `tx_counter` writes,
/// RX `highest_counter` updates, and read-mostly session metadata sit on
/// strictly disjoint 64-byte cache lines (#19592).
#[repr(align(64))]
pub(crate) struct AlignedAtomicU64(AtomicU64);

impl AlignedAtomicU64 {
    #[inline]
    const fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }
}

impl std::ops::Deref for AlignedAtomicU64 {
    type Target = AtomicU64;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::fmt::Debug for AlignedAtomicU64 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0, f)
    }
}

/// Cache-line-aligned replay-window mutex wrapper so post-AEAD replay lock
/// acquisitions never false-share with TX `tx_counter` or RX `highest_counter`
/// or read-mostly session metadata (#19592).
#[repr(align(64))]
pub(crate) struct AlignedReplayMutex(Mutex<ReplayState>);

impl AlignedReplayMutex {
    #[inline]
    fn new(state: ReplayState) -> Self {
        Self(Mutex::new(state))
    }
}

impl std::ops::Deref for AlignedReplayMutex {
    type Target = Mutex<ReplayState>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Maximum padded plaintext size staged for `SessionTransport::Noise`
/// fallback (mirrors `engine::PADDED_PLAINTEXT_MAX`).
#[cfg(test)]
const NOISE_STAGE_MAX: usize = 4096;

/// A live, post-handshake WG transport session.
///
/// Debug-impl is hand-rolled because transport keys must never be logged.
pub(crate) struct WgSession {
    /// Transport AEAD state (stateless w.r.t. nonce — we drive the
    /// counter ourselves on both directions).
    pub(crate) transport: SessionTransport,
    /// Receiver index that the *peer* will put in the WG data
    /// header when sending to us. Locally chosen at handshake time.
    /// Used for inbound demux via the engine's lock-free `ArcSwap`
    /// `sessions_by_local_index` table.
    pub(crate) local_index: u32,
    /// Receiver index that *we* put in the WG data header when
    /// sending to the peer. Peer-chosen at handshake time.
    pub(crate) peer_index: u32,
    /// Stored so the engine can route demuxed packets back through
    /// the peer's AllowedIPs gate.
    pub(crate) peer_pubkey: [u8; 32],
    /// CLOCK_MONOTONIC ns at install (#1888 S5). Basis for the
    /// REKEY_AFTER_TIME / RECV_REKEY_HORIZON / REJECT_AFTER_TIME age
    /// checks.
    pub(crate) created_ns: u64,
    /// Which side initiated this session (#1888 S5).
    pub(crate) role: SessionRole,
    /// WireGuard key-confirmation flag. Read-only in steady state (`mark_confirmed`
    /// skips the store once true so RX workers do not dirty this line).
    pub(crate) confirmed: AtomicBool,
    /// Monotonic outbound counter on its own 64-byte cache line (#19592).
    /// Values are atomically reserved before encryption; a failed encryption
    /// may leave a nonce gap, but it can never cause nonce reuse.
    pub(crate) tx_counter: AlignedAtomicU64,
    /// Lock-free atomic mirror of `replay.counter` on its own 64-byte cache
    /// line (#19592). Read before AEAD without acquiring `replay` mutex;
    /// monotonically non-decreasing (`highest_counter <= replay.counter` always),
    /// so pre-AEAD staleness rejection can never cause a false drop.
    pub(crate) highest_counter: AlignedAtomicU64,
    /// Authoritative replay tracker for inbound packets on its own 64-byte
    /// cache line (#19592), acquired once post-AEAD to commit the counter into
    /// the 131,008-counter ring bitmap.
    pub(crate) replay: AlignedReplayMutex,
}

impl std::fmt::Debug for WgSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WgSession")
            .field("local_index", &self.local_index)
            .field("peer_index", &self.peer_index)
            .field("tx_counter", &self.tx_counter)
            .field("peer_pubkey_first4", &&self.peer_pubkey[..4])
            .finish_non_exhaustive()
    }
}

/// #9918 F-142: best-effort wipe of the transport keys when the session
/// drops.
impl Drop for WgSession {
    fn drop(&mut self) {
        match &mut self.transport {
            #[cfg(test)]
            SessionTransport::Noise(t) => {
                const ZEROS: [u8; 32] = [0u8; 32];
                t.rekey_manually(Some(&ZEROS), Some(&ZEROS));
            }
            SessionTransport::Direct(pair) => pair.wipe(),
        }
    }
}

impl WgSession {
    /// Create a session in initiator role — confirmed at install.
    #[cfg(test)]
    pub(crate) fn new(
        transport: StatelessTransportState,
        local_index: u32,
        peer_index: u32,
        peer_pubkey: [u8; 32],
    ) -> Self {
        Self::new_with_role(
            transport,
            local_index,
            peer_index,
            peer_pubkey,
            SessionRole::Initiator,
            super::counters::monotonic_now_ns(),
        )
    }

    /// Create a session from a completed `snow::StatelessTransportState` and
    /// record its role for key-confirmation gating plus its install stamp.
    #[cfg(test)]
    pub(crate) fn new_with_role(
        transport: StatelessTransportState,
        local_index: u32,
        peer_index: u32,
        peer_pubkey: [u8; 32],
        role: SessionRole,
        created_ns: u64,
    ) -> Self {
        Self::from_transport(
            SessionTransport::Noise(transport),
            local_index,
            peer_index,
            peer_pubkey,
            role,
            created_ns,
        )
    }

    /// Create a session directly from negotiated 32-byte send/recv symmetric
    /// keys using `SessionTransport::Direct` (#19592, shared fast-path hook
    /// for WireGuard handshakes and Tailscale #19578).
    pub(crate) fn new_from_raw_keys(
        send_key: &[u8; 32],
        recv_key: &[u8; 32],
        local_index: u32,
        peer_index: u32,
        peer_pubkey: [u8; 32],
        role: SessionRole,
        created_ns: u64,
    ) -> Self {
        Self::from_transport(
            SessionTransport::Direct(DirectAeadPair::new(send_key, recv_key)),
            local_index,
            peer_index,
            peer_pubkey,
            role,
            created_ns,
        )
    }

    fn from_transport(
        transport: SessionTransport,
        local_index: u32,
        peer_index: u32,
        peer_pubkey: [u8; 32],
        role: SessionRole,
        created_ns: u64,
    ) -> Self {
        let confirmed = matches!(role, SessionRole::Initiator);
        Self {
            transport,
            local_index,
            peer_index,
            peer_pubkey,
            created_ns,
            role,
            confirmed: AtomicBool::new(confirmed),
            tx_counter: AlignedAtomicU64::new(0),
            highest_counter: AlignedAtomicU64::new(0),
            replay: AlignedReplayMutex::new(ReplayState::default()),
        }
    }

    /// Atomically reserve the next outbound counter value.
    #[inline]
    pub(crate) fn next_tx_counter(&self) -> Option<u64> {
        reserve_next_counter(&self.tx_counter)
    }

    /// Atomically reserve a contiguous batch `[start, start + count)` of
    /// outbound counter values in one atomic operation (#19592).
    #[allow(dead_code)] // #19592: shared fast-path hook for batched TX & Tailscale (#19578)
    #[inline]
    pub(crate) fn reserve_tx_counter_batch(&self, count: u64) -> Option<u64> {
        reserve_counter_batch(&self.tx_counter, count)
    }

    /// Lock-free pre-AEAD staleness precheck (#19592).
    ///
    /// Reads the cached `highest_counter` without touching `self.replay`.
    /// Because `highest_counter` is monotonically non-decreasing and always
    /// `<= replay.counter`, any counter rejected here would also be rejected
    /// by `check_and_update_replay` under the lock (zero false drops).
    #[inline]
    pub(crate) fn definitely_out_of_window(&self, c: u64) -> bool {
        self.highest_counter
            .load(Ordering::Relaxed)
            .saturating_sub(c)
            > REPLAY_WINDOW
    }

    /// Authoritative post-AEAD replay check and bitmap update (single `Mutex`
    /// acquisition per decrypted packet). Advances `highest_counter` whenever
    /// the ring high-water mark moves forward.
    #[inline]
    pub(crate) fn check_and_update_replay(&self, c: u64) -> ReplayDecision {
        let mut replay = self.replay.lock().unwrap_or_else(|e| e.into_inner());
        let decision = replay.check_and_update(c);
        if decision == ReplayDecision::Accept {
            let new_high = replay.counter;
            if new_high > self.highest_counter.load(Ordering::Relaxed) {
                self.highest_counter.store(new_high, Ordering::Relaxed);
            }
        }
        decision
    }

    /// Seal `inner_ip` (padded with trailing zero bytes up to `padded_len`)
    /// into `out_payload` (ciphertext + 16-byte Poly1305 tag).
    ///
    /// On `SessionTransport::Direct` this copies `inner_ip` directly into
    /// `out_payload`, zeroes the `0..15` pad bytes, and seals in place via
    /// BoringSSL/ring AVX2/NEON asm (single copy, zero stack staging).
    #[inline]
    pub(crate) fn encrypt_payload(
        &self,
        counter: u64,
        inner_ip: &[u8],
        padded_len: usize,
        out_payload: &mut [u8],
    ) -> Result<usize, ()> {
        debug_assert!(inner_ip.len() <= padded_len);
        match &self.transport {
            SessionTransport::Direct(pair) => {
                if out_payload.len() < padded_len + super::POLY1305_TAG_LEN {
                    return Err(());
                }
                out_payload[..inner_ip.len()].copy_from_slice(inner_ip);
                out_payload[inner_ip.len()..padded_len].fill(0);
                pair.seal_in_place_with_tag(counter, out_payload, padded_len)
            }
            #[cfg(test)]
            SessionTransport::Noise(transport) => {
                if padded_len > NOISE_STAGE_MAX {
                    return Err(());
                }
                let mut plaintext_uninit: MaybeUninit<[u8; NOISE_STAGE_MAX]> =
                    MaybeUninit::uninit();
                let plaintext_ptr = plaintext_uninit.as_mut_ptr() as *mut u8;
                // SAFETY: `inner_ip.len() <= padded_len <= NOISE_STAGE_MAX`;
                // `plaintext_ptr` is unique stack storage not aliasing `inner_ip`.
                // After both writes, `[0..padded_len)` is fully initialized.
                unsafe {
                    std::ptr::copy_nonoverlapping(inner_ip.as_ptr(), plaintext_ptr, inner_ip.len());
                    std::ptr::write_bytes(
                        plaintext_ptr.add(inner_ip.len()),
                        0u8,
                        padded_len - inner_ip.len(),
                    );
                }
                // SAFETY: `[0..padded_len)` was initialized immediately above.
                let plaintext: &[u8] =
                    unsafe { std::slice::from_raw_parts(plaintext_ptr, padded_len) };
                transport
                    .write_message(counter, plaintext, out_payload)
                    .map_err(|_| ())
            }
        }
    }

    /// Decrypt `ciphertext` (ciphertext + 16-byte tag) into `out`.
    #[inline]
    pub(crate) fn decrypt_payload(
        &self,
        counter: u64,
        ciphertext: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ()> {
        match &self.transport {
            SessionTransport::Direct(pair) => pair.open_to_out(counter, ciphertext, out),
            #[cfg(test)]
            SessionTransport::Noise(transport) => transport
                .read_message(counter, ciphertext, out)
                .map_err(|_| ()),
        }
    }

    /// Zero-copy in-place decrypt of `ciphertext_and_tag`: leaves the
    /// authenticated plaintext at `ciphertext_and_tag[..n]`.
    #[allow(dead_code)] // #19592: shared fast-path hook for zero-TUN decap & Tailscale (#19578)
    #[inline]
    pub(crate) fn decrypt_payload_in_place(
        &self,
        counter: u64,
        ciphertext_and_tag: &mut [u8],
    ) -> Result<usize, ()> {
        match &self.transport {
            SessionTransport::Direct(pair) => pair.open_in_place(counter, ciphertext_and_tag),
            #[cfg(test)]
            SessionTransport::Noise(transport) => {
                let msg_len = ciphertext_and_tag
                    .len()
                    .checked_sub(super::POLY1305_TAG_LEN)
                    .ok_or(())?;
                if msg_len > NOISE_STAGE_MAX {
                    return Err(());
                }
                let mut tmp = [0u8; NOISE_STAGE_MAX];
                let n = transport
                    .read_message(counter, ciphertext_and_tag, &mut tmp[..msg_len])
                    .map_err(|_| ())?;
                ciphertext_and_tag[..n].copy_from_slice(&tmp[..n]);
                Ok(n)
            }
        }
    }

    /// Returns true once the session has authenticated at least one
    /// inbound transport packet. Initiator-role sessions return true
    /// from install onward.
    #[inline]
    pub(crate) fn is_confirmed(&self) -> bool {
        self.confirmed.load(Ordering::Acquire)
    }

    /// Whether the session keys are past REJECT_AFTER_TIME at `now_ns`.
    #[inline]
    pub(crate) fn expired_at(&self, now_ns: u64) -> bool {
        now_ns.saturating_sub(self.created_ns) >= REJECT_AFTER_TIME_NS
    }

    /// Whether the session is usable at `now_ns`: key-confirmed AND
    /// not past REJECT_AFTER_TIME.
    #[inline]
    pub(crate) fn usable_at(&self, now_ns: u64) -> bool {
        self.is_confirmed() && !self.expired_at(now_ns)
    }

    /// Mark the session as confirmed. Called from `try_decap` after a
    /// successful AEAD authentication of an inbound transport record.
    ///
    /// Uses `Ordering::Acquire` on the read-mostly fast check (not `Relaxed`)
    /// so `confirmed.store(Release) -> confirmed.load(Acquire) ->
    /// ArcSwapOption::swap(AcqRel) -> load(Acquire)` forms a valid
    /// happens-before chain on weakly-ordered ISAs (ARM64/NEON) while still
    /// avoiding dirtying the cache line in steady state (#19592).
    #[inline]
    pub(crate) fn mark_confirmed(&self) {
        if !self.confirmed.load(Ordering::Acquire) {
            self.confirmed.store(true, Ordering::Release);
        }
    }
}

/// Reference WireGuard RFC 6479 ring-bitmap replay tracker (#5168, widened to
/// 131,008 counters in #19592). `counter` is the highest counter accepted so
/// far; `backtrack` is a heap-allocated ring of [`RING_BLOCKS`] (2048) u64
/// words indexed by `(c >> BLOCK_BIT_LOG) & BLOCK_MASK`, bit `c & BIT_MASK`
/// recording that counter `c` was seen. A counter `c` is fresh iff:
///   - `c > counter` (new high water mark — the passed-over ring
///     blocks are cleared forward), OR
///   - `counter - c <= REPLAY_WINDOW` AND its bit is currently unset.
#[derive(Debug, Clone)]
pub(crate) struct ReplayState {
    /// Highest counter accepted so far (wireguard-go `f.counter`).
    pub(crate) counter: u64,
    /// Heap-allocated ring of `RING_BLOCKS` (2048, 16 KiB) 64-bit words.
    pub(crate) backtrack: Box<[u64; RING_BLOCKS]>,
}

impl Default for ReplayState {
    #[inline]
    fn default() -> Self {
        let boxed: Box<[u64; RING_BLOCKS]> = vec![0u64; RING_BLOCKS]
            .into_boxed_slice()
            .try_into()
            .expect("RING_BLOCKS exact length");
        ReplayState {
            counter: 0,
            backtrack: boxed,
        }
    }
}

impl ReplayState {
    /// Cheap pre-crypto reject for trivially stale counters.
    #[cfg(test)]
    #[inline]
    pub(crate) fn definitely_out_of_window(&self, c: u64) -> bool {
        self.counter.saturating_sub(c) > REPLAY_WINDOW
    }

    /// Check-and-update for inbound counter `c`. Returns
    /// `ReplayDecision::Accept` if the counter is fresh (and the ring is
    /// updated atomically with the accept), `Repeat` if its bit is
    /// already set, or `OutOfWindow` if it is older than the 131,008-counter
    /// window.
    pub(crate) fn check_and_update(&mut self, c: u64) -> ReplayDecision {
        let index_block = (c >> BLOCK_BIT_LOG) as usize;
        if c > self.counter {
            // New high water mark: clear the ring blocks now passed over
            // (wrapping mod RING_BLOCKS), capped at the whole ring for a
            // jump wider than the ring, then adopt the new counter.
            let current = (self.counter >> BLOCK_BIT_LOG) as usize;
            let diff = (index_block - current).min(RING_BLOCKS);
            for i in (current + 1)..=(current + diff) {
                self.backtrack[i & BLOCK_MASK] = 0;
            }
            self.counter = c;
        } else if self.counter - c > REPLAY_WINDOW {
            // Older than the window (strict `>`, matching RFC 6479).
            return ReplayDecision::OutOfWindow;
        }
        let block = index_block & BLOCK_MASK;
        let mask = 1u64 << (c & BIT_MASK);
        if self.backtrack[block] & mask != 0 {
            ReplayDecision::Repeat
        } else {
            self.backtrack[block] |= mask;
            ReplayDecision::Accept
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReplayDecision {
    Accept,
    Repeat,
    OutOfWindow,
}

#[cfg(test)]
mod session_tests {
    use super::*;

    #[test]
    fn in_order_accepts() {
        let mut r = ReplayState::default();
        for c in 0u64..200 {
            assert_eq!(r.check_and_update(c), ReplayDecision::Accept, "c={}", c);
        }
    }

    #[test]
    fn exact_repeat_rejects() {
        let mut r = ReplayState::default();
        assert_eq!(r.check_and_update(10), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(10), ReplayDecision::Repeat);
    }

    #[test]
    fn out_of_window_rejects() {
        let mut r = ReplayState::default();
        assert_eq!(REPLAY_WINDOW, 131_008);
        const HIGH: u64 = 200_000;
        assert_eq!(r.check_and_update(HIGH), ReplayDecision::Accept);
        // Age 131_009 (200_000 - 131_009 = 68_991) is the first counter BEYOND
        // the 131,008-wide window — too old.
        assert_eq!(
            r.check_and_update(HIGH - (REPLAY_WINDOW + 1)),
            ReplayDecision::OutOfWindow
        );
        assert_eq!(r.check_and_update(0), ReplayDecision::OutOfWindow);
    }

    #[test]
    fn gap_fill_in_window_accepts() {
        let mut r = ReplayState::default();
        assert_eq!(r.check_and_update(0), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(2), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(4), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(1), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(3), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(1), ReplayDecision::Repeat);
        assert_eq!(r.check_and_update(3), ReplayDecision::Repeat);
    }

    #[test]
    fn jump_ahead_resets_bitmap() {
        // A counter jumping forward by more than the ring capacity
        // (RING_BLOCKS * BLOCK_BITS = 131_072) clears the whole ring; the old
        // counter is then far out of window.
        let mut r = ReplayState::default();
        assert_eq!(r.check_and_update(10), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(300_000), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(10), ReplayDecision::OutOfWindow);
        assert_eq!(r.check_and_update(300_000), ReplayDecision::Repeat);
    }

    #[test]
    fn window_edge_repeat() {
        let mut r = ReplayState::default();
        assert_eq!(r.check_and_update(0), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(REPLAY_WINDOW), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(0), ReplayDecision::Repeat);
        assert_eq!(
            r.check_and_update(REPLAY_WINDOW + 1),
            ReplayDecision::Accept
        );
        assert_eq!(r.check_and_update(0), ReplayDecision::OutOfWindow);
    }

    #[test]
    fn precheck_out_of_window_matches_window_width() {
        let mut r = ReplayState::default();
        const HIGH: u64 = 200_000;
        assert_eq!(r.check_and_update(HIGH), ReplayDecision::Accept);
        assert!(!r.definitely_out_of_window(HIGH - REPLAY_WINDOW));
        assert!(r.definitely_out_of_window(HIGH - (REPLAY_WINDOW + 1)));
    }

    // #19592 (widened from #5168): the 131,008-counter window tolerates
    // deep multi-queue 40G-100G reordering. Unseen counters at ages 64, 127,
    // 8128, 8129 (beyond the old 8128 window!), 65536, 131007, and the exact
    // inclusive edge 131008 must ALL be accepted; 131009 must be rejected.
    #[test]
    fn unseen_counters_within_reference_window_accepted() {
        let mut r = ReplayState::default();
        const HIGH: u64 = 250_000;
        assert_eq!(r.check_and_update(HIGH), ReplayDecision::Accept);
        for age in [64u64, 127, 8_128, 8_129, 65_536, 131_007, REPLAY_WINDOW] {
            assert_eq!(
                r.check_and_update(HIGH - age),
                ReplayDecision::Accept,
                "unseen counter at age {age} must be accepted (window {REPLAY_WINDOW})"
            );
        }
        assert_eq!(
            r.check_and_update(HIGH - (REPLAY_WINDOW + 1)),
            ReplayDecision::OutOfWindow,
            "age {} (one past the window) must be rejected as too old",
            REPLAY_WINDOW + 1
        );
    }

    #[test]
    fn replayed_counter_rejected_at_every_age() {
        let mut r = ReplayState::default();
        const HIGH: u64 = 250_000;
        assert_eq!(r.check_and_update(HIGH), ReplayDecision::Accept);
        for age in [0u64, 1, 64, 127, 8_128, 65_536, 131_007, REPLAY_WINDOW] {
            let c = HIGH - age;
            if age != 0 {
                assert_eq!(
                    r.check_and_update(c),
                    ReplayDecision::Accept,
                    "seed unseen counter at age {age}"
                );
            }
            assert_eq!(
                r.check_and_update(c),
                ReplayDecision::Repeat,
                "replay of counter at age {age} must be rejected"
            );
        }
    }

    #[test]
    fn ring_preserves_in_window_bit_across_blocks() {
        let mut r = ReplayState::default();
        assert_eq!(r.check_and_update(5_000), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(100_000), ReplayDecision::Accept);
        // 5000 is age 95,000 — well inside the 131,008 window; its bit must survive.
        assert_eq!(
            r.check_and_update(5_000),
            ReplayDecision::Repeat,
            "in-window bit must survive across block boundaries"
        );
    }

    #[test]
    fn wrap_accept_after_forward_clear() {
        const RING_SPAN: u64 = RING_BLOCKS as u64 * BLOCK_BITS; // 131_072
        let seed = 100u64;
        let wrapped = seed + RING_SPAN;
        let advance = wrapped + BLOCK_BITS;

        let slot = |c: u64| ((c >> BLOCK_BIT_LOG) as usize & BLOCK_MASK, c & BIT_MASK);
        assert_eq!(slot(seed), slot(wrapped));
        assert_ne!(slot(advance), slot(seed));

        let mut r = ReplayState::default();
        assert_eq!(r.check_and_update(seed), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(advance), ReplayDecision::Accept);
        assert!(!r.definitely_out_of_window(wrapped));

        assert_eq!(r.check_and_update(wrapped), ReplayDecision::Accept);
        assert_eq!(r.check_and_update(wrapped), ReplayDecision::Repeat);
    }

    #[test]
    fn reject_after_messages_constant_matches_wireguard_spec() {
        assert_eq!(REJECT_AFTER_MESSAGES, 0xffff_ffff_ffff_dfff);
    }

    #[test]
    fn timer_constants_match_wireguard_spec() {
        assert_eq!(REKEY_AFTER_TIME_NS, 120_000_000_000);
        assert_eq!(REJECT_AFTER_TIME_NS, 180_000_000_000);
        assert_eq!(REKEY_TIMEOUT_NS, 5_000_000_000);
        assert_eq!(REKEY_ATTEMPT_TIME_NS, 90_000_000_000);
        assert_eq!(KEEPALIVE_TIMEOUT_NS, 10_000_000_000);
        assert_eq!(NO_REPLY_REINIT_NS, 15_000_000_000);
        assert_eq!(RECV_REKEY_HORIZON_NS, 165_000_000_000);
    }

    #[test]
    fn concurrent_reserve_next_counter_reserves_contiguous_unique_range() {
        const THREADS: u64 = 8;
        const PER_THREAD: u64 = 257;
        let counter = AtomicU64::new(0);
        let counter_ref = &counter;
        let start = std::sync::Barrier::new(THREADS as usize);
        let start_ref = &start;
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..THREADS {
                handles.push(scope.spawn(move || {
                    start_ref.wait();
                    let mut mine = Vec::with_capacity(PER_THREAD as usize);
                    for _ in 0..PER_THREAD {
                        mine.push(
                            reserve_next_counter(counter_ref).expect("fresh counter has space"),
                        );
                    }
                    mine
                }));
            }
            let mut reserved: Vec<u64> = handles
                .into_iter()
                .flat_map(|h| h.join().expect("reservation worker panicked"))
                .collect();
            reserved.sort_unstable();
            let expected: Vec<u64> = (0..THREADS * PER_THREAD).collect();
            assert_eq!(reserved, expected);
            assert_eq!(counter.load(Ordering::Relaxed), THREADS * PER_THREAD);
        });
    }

    #[test]
    fn concurrent_reserve_at_ceiling_grants_one_tail_then_refuses() {
        const THREADS: u64 = 8;
        const PER_THREAD: u64 = 64;
        let start_value = REJECT_AFTER_MESSAGES - 1;
        let counter = AtomicU64::new(start_value);
        let counter_ref = &counter;
        let start = std::sync::Barrier::new(THREADS as usize);
        let start_ref = &start;
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..THREADS {
                handles.push(scope.spawn(move || {
                    start_ref.wait();
                    (0..PER_THREAD)
                        .filter_map(|_| reserve_next_counter(counter_ref))
                        .collect::<Vec<u64>>()
                }));
            }
            let granted: Vec<u64> = handles
                .into_iter()
                .flat_map(|h| h.join().expect("ceiling reservation worker panicked"))
                .collect();
            assert_eq!(granted, vec![start_value]);
            assert_eq!(counter.load(Ordering::Relaxed), REJECT_AFTER_MESSAGES);
        });
    }

    #[test]
    fn tx_counter_stops_at_reject_after_messages_without_advancing() {
        let counter = AtomicU64::new(REJECT_AFTER_MESSAGES - 1);
        assert_eq!(
            reserve_next_counter(&counter),
            Some(REJECT_AFTER_MESSAGES - 1)
        );
        assert_eq!(counter.load(Ordering::Relaxed), REJECT_AFTER_MESSAGES);
        assert_eq!(reserve_next_counter(&counter), None);
        assert_eq!(counter.load(Ordering::Relaxed), REJECT_AFTER_MESSAGES);
    }

    #[test]
    fn concurrent_reserve_counter_batch_is_disjoint_and_bounded_19592() {
        const THREADS: u64 = 8;
        const BATCHES: u64 = 64;
        const BATCH_LEN: u64 = 32;
        let counter = AtomicU64::new(0);
        let counter_ref = &counter;
        let barrier = std::sync::Barrier::new(THREADS as usize);
        let barrier_ref = &barrier;
        std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..THREADS {
                handles.push(scope.spawn(move || {
                    barrier_ref.wait();
                    let mut out = Vec::with_capacity((BATCHES * BATCH_LEN) as usize);
                    for _ in 0..BATCHES {
                        let base = reserve_counter_batch(counter_ref, BATCH_LEN)
                            .expect("batch reservation must succeed");
                        for i in 0..BATCH_LEN {
                            out.push(base + i);
                        }
                    }
                    out
                }));
            }
            let mut all: Vec<u64> = handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect();
            all.sort_unstable();
            let total = THREADS * BATCHES * BATCH_LEN;
            let expected: Vec<u64> = (0..total).collect();
            assert_eq!(all, expected, "batched nonces must be unique and contiguous");
            assert_eq!(counter.load(Ordering::Relaxed), total);
        });

        // Ceiling enforcement: refusing a batch larger than remaining space
        // leaves the counter untouched and still lets a smaller exact batch fit.
        let near_ceiling = AtomicU64::new(REJECT_AFTER_MESSAGES - 10);
        assert_eq!(reserve_counter_batch(&near_ceiling, 11), None);
        assert_eq!(
            near_ceiling.load(Ordering::Relaxed),
            REJECT_AFTER_MESSAGES - 10
        );
        assert_eq!(
            reserve_counter_batch(&near_ceiling, 10),
            Some(REJECT_AFTER_MESSAGES - 10)
        );
        assert_eq!(near_ceiling.load(Ordering::Relaxed), REJECT_AFTER_MESSAGES);
        assert_eq!(reserve_counter_batch(&near_ceiling, 1), None);
    }

    #[test]
    fn atomic_precheck_tracks_highest_counter_lock_free_19592() {
        let session = WgSession::new_from_raw_keys(
            &[1u8; 32],
            &[2u8; 32],
            100,
            200,
            [3u8; 32],
            SessionRole::Initiator,
            0,
        );
        assert!(!session.definitely_out_of_window(0));
        assert_eq!(
            session.check_and_update_replay(200_000),
            ReplayDecision::Accept
        );
        assert_eq!(session.highest_counter.load(Ordering::Relaxed), 200_000);
        // Exact boundary: age == REPLAY_WINDOW (131_008) is IN window.
        assert!(!session.definitely_out_of_window(200_000 - REPLAY_WINDOW));
        // One past boundary: age == REPLAY_WINDOW + 1 (131_009) is OUT of window.
        assert!(session.definitely_out_of_window(200_000 - (REPLAY_WINDOW + 1)));
        // Confirming in-window counter does not regress highest_counter.
        assert_eq!(
            session.check_and_update_replay(200_000 - REPLAY_WINDOW),
            ReplayDecision::Accept
        );
        assert_eq!(session.highest_counter.load(Ordering::Relaxed), 200_000);
    }

    #[test]
    fn safe_tx_batch_max_respects_replay_window_and_slow_reserve_19592() {
        let std_64 = safe_tx_batch_max(64, STANDARD_PEER_REPLAY_WINDOW);
        assert_eq!(std_64, 123);
        assert!(
            (64 * std_64 as u64) - 1 + WG_SLOW_PATH_NONCE_RESERVE <= STANDARD_PEER_REPLAY_WINDOW
        );
        let wide_64 = safe_tx_batch_max(64, REPLAY_WINDOW);
        assert_eq!(wide_64, WG_TX_BATCH_CEILING);
        assert!((64 * wide_64 as u64) - 1 + WG_SLOW_PATH_NONCE_RESERVE <= REPLAY_WINDOW);
    }

    #[test]
    fn concurrent_reserve_counter_batch_at_ceiling_never_wraps_19592() {
        // #19592: concurrent batch reservations near REJECT_AFTER_MESSAGES
        // (including oversized batches up to 1<<20) must NEVER wrap u64::MAX
        // back to 0 or overshoot REJECT_AFTER_MESSAGES.
        const THREADS: usize = 8;
        const REMAINING: u64 = 37;
        let start_val = REJECT_AFTER_MESSAGES - REMAINING;
        let counter = AtomicU64::new(start_val);
        let counter_ref = &counter;
        let barrier = std::sync::Barrier::new(THREADS);
        let barrier_ref = &barrier;
        let batch_sizes: [u64; THREADS] = [16, 16, 16, 8, 5, 1 << 20, 64, 1];
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(THREADS);
            for &sz in &batch_sizes {
                handles.push(scope.spawn(move || {
                    barrier_ref.wait();
                    let mut got = Vec::new();
                    for _ in 0..8 {
                        if let Some(base) = reserve_counter_batch(counter_ref, sz) {
                            for k in 0..sz {
                                got.push(base + k);
                            }
                        }
                    }
                    got
                }));
            }
            let mut all: Vec<u64> = handles
                .into_iter()
                .flat_map(|h| h.join().expect("ceiling batch worker panicked"))
                .collect();
            let final_val = counter.load(Ordering::Relaxed);
            assert!(
                final_val >= start_val && final_val <= REJECT_AFTER_MESSAGES,
                "counter must stay within [{start_val}, {REJECT_AFTER_MESSAGES}], got {final_val}"
            );
            all.sort_unstable();
            let total = all.len() as u64;
            assert_eq!(final_val, start_val + total);
            for (idx, &v) in all.iter().enumerate() {
                assert_eq!(v, start_val + idx as u64, "disjoint contiguous nonces without wrap");
            }
        });
    }

    #[test]
    fn wg_session_hot_fields_are_cache_line_isolated_19592() {
        let tx_line = core::mem::offset_of!(WgSession, tx_counter) / 64;
        let hi_line = core::mem::offset_of!(WgSession, highest_counter) / 64;
        let replay_line = core::mem::offset_of!(WgSession, replay) / 64;
        let transport_line = core::mem::offset_of!(WgSession, transport) / 64;
        let local_idx_line = core::mem::offset_of!(WgSession, local_index) / 64;

        assert_ne!(tx_line, hi_line, "tx_counter and highest_counter must not share a cache line");
        assert_ne!(tx_line, replay_line, "tx_counter and replay mutex must not share a cache line");
        assert_ne!(hi_line, replay_line, "highest_counter and replay mutex must not share a cache line");
        assert_ne!(tx_line, transport_line, "tx_counter must not share a cache line with read-mostly transport");
        assert_ne!(hi_line, transport_line, "highest_counter must not share a cache line with read-mostly transport");
        assert_ne!(replay_line, transport_line, "replay mutex must not share a cache line with read-mostly transport");
        assert_ne!(tx_line, local_idx_line, "tx_counter must not share a cache line with read-mostly local_index");
    }
}
