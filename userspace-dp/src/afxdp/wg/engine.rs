//! WgEngine: the per-WG-interface state container and API surface.
//!
//! The engine owns:
//!   - The local static key (X25519 private).
//!   - The peer table, keyed by peer pubkey.
//!   - The AllowedIPs LPM (decap src-IP gate and encap peer selection).
//!   - The session-by-receiver-index demux map for inbound.
//!
//! API shape:
//!   - `try_encap` — egress fast path. Caller supplies peer pubkey
//!     explicitly (from the forwarding decision). Engine does NOT
//!     consult AllowedIPs for peer selection. This is the
//!     cryptokey-routing safety property the prior PR violated.
//!   - `try_decap` — ingress fast path. Engine demuxes by
//!     `(receiver_index)`, finds the session, decrypts, then checks
//!     the decrypted inner src IP against the owning peer's
//!     AllowedIPs.
//!   - `build_initiator_handshake` / `build_responder_handshake` —
//!     slow path. Construct a snow `HandshakeState` configured with
//!     the WG protocol prologue and (for the initiator) the peer's
//!     remote static key. The caller pumps the handshake by feeding
//!     wire bytes through `read_message` / `write_message`, converts
//!     to a `StatelessTransportState` via `into_stateless_transport_mode`,
//!     and installs the resulting session via `install_session`.
//!
//! Out of scope for this engine (integration PR owns these):
//!   - Building / parsing the on-wire WG handshake framing
//!     (MessageInitiation/MessageResponse: MAC1 over a hash of the
//!     responder's public key, MAC2 cookie reply when under load,
//!     TAI64N timestamp inside the IK payload). This engine only
//!     builds and consumes the snow sub-message bytes — the integration
//!     PR will wrap them in the WG type-1/type-2 outer framing.
//!   - Data-record on-wire framing extras beyond `framing.rs`
//!     (cookie messages, keepalives that double as data records).
//!   - Outer-UDP IO and routing.
//!
//! Hot path discipline (#19592):
//!   - No allocations. `SessionTransport::Direct` seals directly in the
//!     caller's output slice (single copy, BoringSSL/ring AVX2/NEON asm) and
//!     supports zero-copy in-place decrypt (`try_decap_in_place`).
//!   - Zero `RwLock` acquisitions on both `try_encap` and `try_decap`:
//!     `table`, `sessions_by_local_index`, `endpoint_peers_by_ip`, and
//!     `Peer::{current, previous, next}` are all `ArcSwap` / `ArcSwapOption`
//!     immutable snapshots borrowed directly via guard (zero per-packet
//!     `Arc` refcount bounces).
//!   - Decrypt path takes ZERO `Mutex` acquisitions before AEAD: the
//!     pre-AEAD staleness guard reads `WgSession::highest_counter` atomically
//!     (relaxed load), leaving at most ONE `Mutex` acquisition post-AEAD to
//!     update the 131,008-counter RFC 6479 replay ring.

use super::allowed_ips::AllowedIps;
use super::counters::WgCounters;
use super::framing::{encode_data_header, parse_data_header};
// PendingHandshake is defined alongside the handshake orchestration in
// handshake_session.rs (same `wg` module); the engine struct holds a map of
// them, so it imports the type here.
#[cfg(test)]
use super::WG_SMALL_ORDER_KEYS;
use super::handshake_session::PendingHandshake;
use super::peer::{Peer, PeerConfig, encode_roam_endpoint};
use super::session::{REJECT_AFTER_MESSAGES, ReplayDecision, WgSession};
use super::tai64n::Tai64nClock;
use super::{
    POLY1305_TAG_LEN, WG_DATA_HEADER_LEN, WG_KEY_LEN, WG_NOISE_PATTERN, WG_PROTOCOL_ID_BYTES,
    WG_ZERO_PSK, pad_to_16, padded_len_capped,
};
use arc_swap::ArcSwap;
use curve25519_dalek::MontgomeryPoint;
use rustc_hash::FxHashMap;
use snow::HandshakeState;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use zeroize::{Zeroize, Zeroizing};

/// Errors that can fail the egress path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EncapError {
    /// The caller-supplied peer pubkey is not in the engine table.
    UnknownPeer,
    /// The peer has no completed handshake yet. The caller should
    /// kick the slow path to initiate a handshake.
    NoSession,
    /// The output buffer is too small for the encapsulated frame.
    BufferTooSmall,
    /// snow rejected the encryption — most likely nonce exhaustion
    /// (counter approaching 2^64). Caller MUST drop and re-key.
    CryptoFailed,
    /// Session exceeded WG's reject-after-messages bound.
    RekeyRequired,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct EncapOutcome {
    /// Number of bytes written to the output buffer. The
    /// encapsulated wire image starts at offset 0.
    pub(crate) len: usize,
    /// The receiver_index used (peer-chosen). Useful for tracing.
    #[expect(
        dead_code,
        reason = "test-only tracing field read by wg tests (#17212)"
    )]
    pub(crate) receiver_index: u32,
    /// The counter value used (engine-chosen). Useful for tracing.
    #[expect(
        dead_code,
        reason = "test-only tracing field read by wg tests (#17212)"
    )]
    pub(crate) counter: u64,
    /// Whether this record is an empty keepalive (#13667).
    /// `note_encap_sent` must receive this verbatim.
    pub(crate) is_keepalive: bool,
    /// Inner (un-padded) packet length in bytes (#13667): zero for a
    /// keepalive. Fed to `encap_bytes` only on confirmed delivery.
    pub(crate) inner_len: usize,
}

/// What the coordinator should do with an inbound WG type-1 initiation,
/// decided by [`WgEngine::classify_initiation`] BEFORE the expensive Noise
/// responder path (#4094 PR-A, #9908). The under-load cookie and admission
/// gates live here so the security-critical ordering (valid MAC2 + admission
/// → process; admission exhaustion → drop; MAC1-good + MAC2-missing →
/// challenge; otherwise cheap drop) is auditable in one place and cannot be
/// reordered at the call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitiationAction {
    /// Run the full Noise handshake (`consume_initiation_create_response`).
    /// Reached when the responder is NOT under load (spec-correct skip-verify
    /// of MAC2), when an under-load valid-MAC2 initiation passes the #9908
    /// source bucket, or when the datagram is malformed / MAC1-bad (so the
    /// consume path drops it cheaply, before any crypto, with the correct
    /// per-reason counter and no cookie reply).
    Process,
    /// Under load with no valid MAC2 but a valid MAC1: a WG type-3
    /// CookieReply of this many bytes was written to the caller's output
    /// buffer. Send it to the initiation's real source and DROP the
    /// initiation (no Noise crypto spent).
    SendCookie(usize),
    /// Drop the initiation with no reply and no further processing. This is
    /// either under-load valid-MAC2 admission exhaustion (#9908), or an
    /// under-load valid-MAC1 / missing-MAC2 initiation whose cookie-reply
    /// budget is exhausted.
    Drop,
}

/// Errors that can fail the slow-path session install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InstallSessionError {
    /// The caller-supplied peer pubkey is not in the engine table.
    UnknownPeer,
    /// The caller-supplied `local_index` is already mapped to a
    /// live session (any peer). The caller must retry handshake
    /// completion with a fresh `local_index`. Silently overwriting
    /// the existing session — even for the same peer — would
    /// blackhole the in-flight ciphertexts of the rotated-out
    /// `previous` session, which the demux map would no longer be
    /// able to resolve.
    LocalIndexCollision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DecapError {
    /// Header was malformed (too short, wrong type, etc.)
    MalformedHeader,
    /// No session with the parsed receiver_index.
    UnknownSession,
    /// snow rejected the decryption — tag verify or nonce reuse.
    CryptoFailed,
    /// Replay window said this counter is a duplicate.
    ReplayDuplicate,
    /// Replay window said this counter is too old.
    ReplayOutOfWindow,
    /// Counter is at or above `REJECT_AFTER_MESSAGES`. Per WG spec
    /// §6.5 the receiver MUST reject these without attempting AEAD.
    CounterRejectAfterMessages,
    /// Decrypted plaintext did not parse as IPv4/IPv6, tagged with the
    /// peer that sent it (#7686).
    ///
    /// It stays an ERROR: there is no deliverable inner packet, so the
    /// "no TUN write" contract is unchanged. What changes is that the
    /// peer identity no longer dies with the error.
    ///
    /// The record is POST-AEAD, so the sender provably holds the session
    /// keys — the same basis on which #1865 made these datagrams count
    /// for endpoint learning. The identity is available at both
    /// construction sites because `try_decap` demuxes the session from
    /// `hdr.receiver_index` BEFORE any AEAD work, so attribution here is
    /// proven, not inferred.
    ///
    /// Before #7686 this discarded the identity and the caller tried to
    /// recover it with a single-peer identity guess, which could not
    /// attribute anything on a MULTI-PEER interface — so a malformed-but-authenticated inner
    /// packet never roamed its peer's endpoint there. Same discard #7230
    /// fixed for keepalives; scoped out of that change rather than
    /// overlooked, and its dispatch comment said so at the site.
    MalformedInner([u8; WG_KEY_LEN]),
    /// Inner src IP is not in this peer's AllowedIPs — cryptokey-
    /// routing violation; drop per WG spec §5.4.6.
    AllowedIpsViolation,
    /// Output buffer too small for plaintext.
    BufferTooSmall,
    /// Record's ciphertext field is shorter than the Poly1305 tag
    /// length. Snow's AEAD decrypt has no short-tag guard internally;
    /// passing a sub-tag ciphertext underflows `ciphertext.len() -
    /// TAGLEN` and panics on the subsequent slice op (release build)
    /// or directly via `usize` underflow assert (debug). Reject the
    /// record before invoking snow so a hostile peer cannot crash the
    /// AF_XDP worker by sending 16..31-byte UDP datagrams with a
    /// valid `receiver_index`.
    ShortRecord,
    /// #7230: an authenticated ZERO-LENGTH transport record — a
    /// WireGuard keepalive — tagged with the peer that sent it.
    ///
    /// It stays an ERROR, deliberately: there is no inner packet, so the
    /// "no TUN write" contract is unchanged and callers that only care
    /// about deliverable packets keep treating it exactly as before.
    /// What changes is that the peer identity no longer dies with the
    /// error. It is available at the construction site — `try_decap`
    /// demuxes the session from `hdr.receiver_index` BEFORE any AEAD
    /// work, and the record is authenticated by the time this is built —
    /// so attribution is proven, not inferred.
    ///
    /// Before #7230 this collapsed into `MalformedInner`, which discarded
    /// the identity; the caller then tried to recover it with
    /// a single-peer identity guess (`single_peer_pubkey()`, deleted in
    /// #7686 once nothing called it), which could attribute nothing on a
    /// MULTI-PEER interface. A peer whose only traffic is keepalives — a roaming
    /// client, or one behind a NAT that rebinds — therefore never roamed
    /// its endpoint and was blackholed until its next handshake
    /// (~120-180s, bounded, not indefinite).
    Keepalive([u8; WG_KEY_LEN]),
    /// #1888 S5: the demuxed session is older than REJECT_AFTER_TIME.
    /// Per WG spec the receiver MUST NOT use such keys — dropped
    /// BEFORE AEAD, and deliberately withOUT arming the rekey edge
    /// (initiation is send-side-only; an attacker replaying old
    /// ciphertext at an expired session must not drive our handshake
    /// cadence — Codex r1 M4).
    Expired,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DecapOutcome {
    /// Length of the un-padded inner-IP packet written at the front
    /// of the caller's `out` buffer. This is the IPv4 `total_length`
    /// / IPv6 `40 + payload_length`, NOT the WG §5.4.6 padded
    /// plaintext length that snow authenticated. The bytes beyond
    /// `len` and before `len + padding` (0..15 bytes) are zero
    /// padding bytes that the receive path has already verified.
    pub(crate) len: usize,
    /// The peer that owned this session (so the caller can route
    /// the inner packet onward — typically into the LAN-side
    /// pipeline as if it had arrived on the WG virtual interface).
    pub(crate) peer_pubkey: [u8; 32],
}

/// Per-peer config passed to `WgEngine::reconcile`.
#[derive(Clone)]
pub(crate) struct WgPeerConfig {
    pub(crate) pubkey: [u8; 32],
    pub(crate) endpoint: Option<std::net::SocketAddr>,
    /// #15950: DNS hostname behind `endpoint=None`, if any.
    pub(crate) endpoint_host: Option<String>,
    pub(crate) persistent_keepalive: u16,
    pub(crate) allowed_ips: Vec<ipnet::IpNet>,
    /// Optional per-peer preshared key (#1434 B2). `WG_ZERO_PSK` (32
    /// zero bytes) when no PSK is configured — semantically identical
    /// to "no PSK" in Noise IKpsk2. SECRET: never logged (the manual
    /// Debug below redacts it). #4103 F12: wrapped in `Zeroizing` so a
    /// cloned/dropped config carrier does not leave a plaintext PSK in
    /// freed heap/stack — matching the runtime copy (`PeerConfig`).
    pub(crate) preshared_key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for WgPeerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Compare by reference (`&[u8; 32]`), not by deref-to-value, so
        // the PSK is never copied to the stack even transiently (#4103
        // F12 key hygiene).
        let psk_state = if &*self.preshared_key == &WG_ZERO_PSK {
            "<unset>"
        } else {
            "<redacted>"
        };
        f.debug_struct("WgPeerConfig")
            .field("pubkey", &self.pubkey)
            .field("endpoint", &self.endpoint)
            .field("endpoint_host", &self.endpoint_host)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .field("allowed_ips", &self.allowed_ips)
            .field("preshared_key", &psk_state)
            .finish()
    }
}

/// Per-engine config.
#[derive(Clone)]
pub(crate) struct WgEngineConfig {
    /// Local X25519 private key. #4103 F12: `Zeroizing` so a
    /// cloned/dropped config carrier does not leave a plaintext private
    /// key in freed heap/stack — matching the runtime copy (the engine's
    /// own `local_private_key`). SECRET: never logged (the manual Debug
    /// below redacts it — a derived Debug on `Zeroizing<[u8; 32]>` would
    /// print the raw key).
    pub(crate) local_private_key: Zeroizing<[u8; 32]>,
    pub(crate) listen_port: u16,
    pub(crate) peers: Vec<WgPeerConfig>,
}

impl std::fmt::Debug for WgEngineConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redact the private key; surface only non-secret fields.
        f.debug_struct("WgEngineConfig")
            .field("local_private_key", &"<redacted>")
            .field("listen_port", &self.listen_port)
            .field("peers", &self.peers)
            .finish()
    }
}

/// Stack scratch capacity for the padded plaintext on the encap
/// path. Sized to cover an inner IP packet up to `PADDED_PLAINTEXT_MAX
/// - 15` bytes plus the worst-case 15 bytes of WG spec §5.4.6
/// padding. We stage the padded plaintext on the stack rather than
/// inside the caller's `out` buffer because snow's `write_message`
/// requires non-overlapping plaintext and ciphertext slices.
///
/// The buffer is materialized as `MaybeUninit<[u8; PADDED_PLAINTEXT_MAX]>`
/// and only the bytes that snow actually reads are initialized
/// (the `inner_ip.len()` bytes copied from the caller plus the
/// trailing 0..15 padding bytes). This avoids the 4112-byte memset
/// per call that a `[0u8; N]` array-init would force LLVM to emit
/// (LLVM cannot elide the zero-init because snow reads the trailing
/// pad bytes, which must be zero by spec).
///
/// Note on jumbo MTU: the value is 4080 + 16 = 4096. The bound is
/// enforced inside `try_encap` (search for the
/// `if padded_len > PADDED_PLAINTEXT_MAX` guard, which is hoisted
/// above the `next_tx_counter()` consume so a failed staging guard
/// cannot leave the session's counter advanced) as
/// `padded_len > PADDED_PLAINTEXT_MAX`
/// where `padded_len = pad_to_16(inner_ip.len())` — i.e. the post-
/// WG-§5.4.6-padding length. The accepted range is therefore
/// `inner_ip.len() ∈ [0, 4096]` (any inner whose 16-byte-padded
/// length is ≤ 4096): a 4080-byte inner pads to 4080 (already a
/// multiple of 16, accepted), a 4081..=4096-byte inner pads to 4096
/// (accepted, since `pad_to_16(4096) == 4096`), and a 4097-byte inner
/// pads to 4112 and is rejected with `EncapError::BufferTooSmall`.
/// Jumbo MTU configurations (>4096 inner) are not currently
/// supported by this engine; raising the bound is a one-line change
/// when the integration layer needs it.
const PADDED_PLAINTEXT_MAX: usize = 4080 + 16;

/// The largest INNER IP packet length (pre-§5.4.6 padding) the engine
/// can encrypt in one transport message, i.e. the largest `L` for which
/// `pad_to_16(L) <= PADDED_PLAINTEXT_MAX`.
///
/// Because `pad_to_16` rounds up to a 16-byte multiple and
/// `PADDED_PLAINTEXT_MAX` is itself a multiple of 16, the largest
/// accepted unpadded inner length is exactly `PADDED_PLAINTEXT_MAX`
/// (a 4096-byte inner pads to 4096 and is accepted; a 4097-byte inner
/// pads to 4112 and is rejected — see the `encap` guard at line ~908).
///
/// This is the hard ceiling that any ADVERTISED or CONFIGURED inner
/// (wgN-interface) MTU must be clamped to: a sender that honors an
/// advertised inner MTU above this value still has its packets dropped
/// at the encap `padded_len > PADDED_PLAINTEXT_MAX` guard
/// (`encap_mtu_drops`). `wg::mss::wg_inner_mtu` clamps to this value
/// (#2457); the Go control plane mirrors it as
/// `pkg/routing/tunnel.go::wgEngineMaxInnerMTU`.
pub(crate) const WG_ENGINE_MAX_INNER_MTU: usize = PADDED_PLAINTEXT_MAX;

// Compile-time proof that WG_ENGINE_MAX_INNER_MTU is the true ceiling:
// it must itself pad to <= PADDED_PLAINTEXT_MAX (accepted) while the
// next byte does not (rejected). If PADDED_PLAINTEXT_MAX ever changes
// to a non-16-multiple, this catches the silent off-by-pad drift.
const _: () = {
    assert!(pad_to_16(WG_ENGINE_MAX_INNER_MTU) <= PADDED_PLAINTEXT_MAX);
    assert!(pad_to_16(WG_ENGINE_MAX_INNER_MTU + 1) > PADDED_PLAINTEXT_MAX);
};

/// One peer's slot in a published `PeerTable` snapshot: its long-lived
/// session/timer state (`Arc<Peer>`, reused across commits) paired with
/// the immutable per-snapshot config tuple (`Arc<PeerConfig>`, rebuilt
/// every commit). #2836: the config used to be interior-mutable on the
/// reused `Peer`, so a reconcile rewrote it in place and an OLD-table
/// reader instantly observed NEW config (a torn endpoint/keepalive/PSK
/// mix). Freezing the config into the snapshot entry means every
/// `.load()` returns a self-consistent `(peer, config)` pair for its
/// lifetime — the routing-relevant tuple is captured by the same
/// release-store that publishes `peers`/`allowed_ips`.
pub(crate) struct PeerEntry {
    /// Long-lived session + timer state. Same pubkey → same Arc across
    /// commits, so the (current, previous) session pair survives.
    pub(crate) peer: Arc<Peer>,
    /// Immutable config for THIS snapshot. A new commit builds a fresh
    /// bundle; readers of an older snapshot keep the older bundle.
    pub(crate) config: Arc<PeerConfig>,
}

/// Endpoint captured with the peer-table position used by the quote-match
/// path. The IP-keyed bucket keeps packet lookups scoped to peers sharing
/// that underlay while preserving table order for duplicate endpoints.
#[derive(Clone)]
struct EndpointPeerIndexEntry {
    table_index: u32,
    endpoint: SocketAddr,
    peer: Arc<Peer>,
}

/// Atomically-swappable peer-routing table. The fields are reconciled
/// together (a new config snapshot rebuilds all of them) and a hot-path
/// reader must observe them as a unit, or else it can pair a
/// `peer_index` from the old map with a `peers` entry from the new vec
/// and route to the wrong peer. Holding independent RwLocks does NOT
/// give that property: a reader can release the index lock, the
/// reconciler can swap, and then the reader can acquire the peers lock
/// on the new state. Bundling everything behind a single
/// `ArcSwap<PeerTable>` gives the reader an atomic snapshot — every load
/// returns an `Arc<PeerTable>` that is internally consistent for its
/// lifetime, and the writer publishes the next snapshot in one
/// release-store.
///
/// #2836: each `PeerEntry` also carries an immutable `Arc<PeerConfig>`
/// (endpoint/keepalive/PSK) so the operator-facing tuple is part of the
/// atomic snapshot too — no longer interior-mutated on the reused peer
/// Arc behind the table's back.
pub(crate) struct PeerTable {
    /// peer slab — one entry per configured peer. Indexed by the
    /// `peer_index` referenced from `allowed_ips`.
    pub(crate) peers: Vec<PeerEntry>,
    /// peer_pubkey → index in `peers`.
    pub(crate) peer_index_by_pubkey: FxHashMap<[u8; 32], u32>,
    /// AllowedIPs LPM (#15250: per-family length-bucketed hash;
    /// consulted on both the decap src gate and encap peer selection).
    pub(crate) allowed_ips: AllowedIps,
}

impl PeerTable {
    fn empty() -> Self {
        Self {
            peers: Vec::new(),
            peer_index_by_pubkey: FxHashMap::default(),
            allowed_ips: AllowedIps::new(),
        }
    }
}

/// The engine.
pub(crate) struct WgEngine {
    /// Local X25519 private key. Held in the engine because every
    /// slow-path handshake needs it. Wrapped in `Zeroizing` so THIS copy's
    /// 32 bytes of key material are wiped on engine drop — kernel WG and
    /// wireguard-go both do this. #9918 F-142: snow 0.10.0 has NO `zeroize`
    /// and NO `Drop` impl (verified against the locked registry copy: no
    /// `zeroize` dep, no `impl Drop` anywhere in `src/`) — the old comment
    /// claiming "snow internally zeroizes its own copies" was false and is
    /// corrected here. snow COPIES our long-lived secrets into unwiped heap
    /// objects on every handshake build: the static private key via
    /// `Builder::local_private_key` → `(*s_dh).set(k)` (`builder.rs:232`,
    /// owned by `HandshakeState.s`, `handshakestate.rs:35`) and the PSK via
    /// `psk(2, …)`/`set_psk` into owned `psks: [Option<[u8; 32]>; 10]`
    /// (`handshakestate.rs:42,145,457-464`). Those snow-held copies of the
    /// static key and PSKs persist in freed heap with no wipe API and are an
    /// ACCEPTED residual (heap-scrape of per-handshake heap, process-isolated;
    /// only our own carriers — this `Zeroizing` key and the `PeerConfig`
    /// `Zeroizing` PSKs — are wiped). Transport keys are best-effort wiped by
    /// `WgSession::drop` (rekey-to-zero through snow's `set`, a plain
    /// `copy_from_slice` in vendored code we cannot change — the compiler
    /// could theoretically dead-store-eliminate it, so erasure is not
    /// guaranteed; see the `Drop` doc). Chaining keys and ephemerals in
    /// `HandshakeState` (seconds-lived pendings) likewise have no wipe API
    /// and share the same accepted residual.
    local_private_key: Zeroizing<[u8; 32]>,
    /// Local X25519 static PUBLIC key, derived once at construction from
    /// `local_private_key` via `MontgomeryPoint::mul_base_clamped` (the
    /// same clamped base-point multiply snow uses for its static key).
    /// Needed to verify the MAC1 on an INBOUND handshake message — kernel
    /// WG keys mac1 on the recipient's static public key, and for an
    /// inbound message the recipient is us. Derived once so the parse hot
    /// path (slow path, but still) does not repeat the base-point multiply
    /// and so a "private-key-as-public" swap cannot creep in.
    /// `pub(in crate::afxdp::wg)` so the handshake orchestration in
    /// `handshake_session.rs` (a sibling file, same `wg` module) can read it.
    pub(in crate::afxdp::wg) local_public_key: [u8; WG_KEY_LEN],
    /// Precomputed MAC1 keyed-hash key: `BLAKE2s-256("mac1----" ||
    /// local_public_key)`. #9918 F-144: derived once at construction (the
    /// local pub never changes) so the under-load flood path avoids one
    /// BLAKE2s-256 per junk packet. Inbound parses use this; outbound
    /// builds key on the PEER pub and still derive per message.
    pub(in crate::afxdp::wg) mac1_key: [u8; 32],
    /// Monotonic TAI64N clock for the initiator handshake timestamp.
    /// In-process strict monotonicity; cross-restart persistence is a
    /// future control-plane concern (#1703 S6).
    pub(in crate::afxdp::wg) tai64n_clock: Tai64nClock,
    /// In-flight handshakes keyed by OUR reserved local index. A handshake
    /// is recorded here BEFORE the message carrying that index goes on the
    /// wire, then promoted to a live `WgSession` on completion. See the
    /// two-phase reservation discipline in `reserve_pending`.
    pub(in crate::afxdp::wg) pending: RwLock<FxHashMap<u32, PendingHandshake>>,
    /// At-most-one-pending-per-peer index: maps a peer pubkey to its
    /// current pending reservation's local index. A new initiation from a
    /// peer aborts that peer's prior pending reservation, bounding pending
    /// state to O(configured peers) under a valid-MAC1 initiation flood
    /// (the reservation step is reached only after snow authenticates the
    /// static-key AEAD).
    pub(in crate::afxdp::wg) pending_by_peer: RwLock<FxHashMap<[u8; WG_KEY_LEN], u32>>,
    /// UDP port we listen on for inbound. Stored for diagnostics
    /// and for the slow-path responder.
    listen_port: u16,
    /// Combined peer-routing table behind a single ArcSwap. See
    /// `PeerTable` doc for the atomicity rationale.
    table: ArcSwap<PeerTable>,
    /// #17774 / #19592: effective peer endpoints grouped by canonical IP,
    /// published behind an immutable `ArcSwap` snapshot. Reconcile and
    /// live-endpoint adoption clone-and-swap under `reconcile_lock`;
    /// packet-path PMTU/quote lookups perform zero `RwLock` acquisitions.
    endpoint_peers_by_ip: ArcSwap<FxHashMap<IpAddr, Vec<EndpointPeerIndexEntry>>>,
    /// Slow-path serialization lock for peer-table mutation.
    /// `reconcile_peers` and `install_session` both take it to
    /// prevent stale-Arc install races across peer removal. Hot path
    /// does NOT take this lock — readers only touch `table` via
    /// `.load()`.
    pub(in crate::afxdp::wg) reconcile_lock: std::sync::Mutex<()>,
    /// Lock-free demux map: receiver_index → session (#19592). Published via
    /// copy-on-write `ArcSwap` on handshake install/promotion/expiry/reconcile
    /// (all serialized by `reconcile_lock`) so `try_decap` and
    /// `has_live_session` take ZERO `RwLock` acquisitions and ZERO per-packet
    /// `Arc` refcount bounces.
    pub(in crate::afxdp::wg) sessions_by_local_index: ArcSwap<FxHashMap<u32, Arc<WgSession>>>,
    /// #5164: the "please initiate a handshake" (NoSession) and "rekey"
    /// worker→control edges are now PER-PEER, stored on each `Peer`
    /// (`handshake_request_pending` / `handshake_request_last_ns` /
    /// `rekey_request_pending` in `peer.rs`) and driven via
    /// `request_handshake(peer_pubkey, …)` / `take_handshake_request(peer_pubkey)`
    /// / `request_rekey(peer_pubkey)` / `take_rekey_request(peer_pubkey)`. They
    /// were engine-global `AtomicBool`s in S2a (single-peer); a global edge
    /// raised by peer B was drained by the first pubkey-sorted peer A in the
    /// control loop, blackholing B (#5164). See `Peer` for the fields.
    /// #1865: per-engine telemetry counters (relaxed atomics). Bound
    /// to the engine Arc: survives control-thread respawns and
    /// unrelated commits (engine reuse); resets with the engine on an
    /// identity-changing rebuild — see counters.rs.
    pub(in crate::afxdp::wg) counters: WgCounters,
    /// #4094 PR-A: responder cookie-reply / MAC2 under-load DoS mitigation
    /// — a per-tunnel rotating secret, an inbound-initiation load gate,
    /// per-source cookie-reply limiting, and MAC2 verification. Consulted by
    /// `classify_initiation` before the expensive Noise responder path.
    pub(in crate::afxdp::wg) cookie: super::cookie::CookieChecker,
    /// #4094 PR-B: initiator-side per-peer cookie state — the last
    /// cookie-reply we decrypted from each responder (used to stamp MAC2 on
    /// our retried initiations until it ages past
    /// `cookie::COOKIE_ROTATION_TIME_NS`) plus the MAC1 of our last-sent
    /// initiation to that peer (the AEAD AAD to decrypt an incoming
    /// cookie-reply). Keyed by peer static public key. Slow-path only
    /// (control thread: `create_initiation` on send, `consume_cookie_reply`
    /// on receive); the `Mutex` provides `&self` interior mutability and is
    /// effectively uncontended.
    pub(in crate::afxdp::wg) cookie_gen:
        std::sync::Mutex<FxHashMap<[u8; WG_KEY_LEN], super::cookie::InitiatorCookie>>,
    /// #1888 S5 test hook: when nonzero, `now_ns()` returns this value
    /// instead of CLOCK_MONOTONIC, making the timer semantics
    /// deterministically testable. Compiled out of release builds.
    #[cfg(test)]
    pub(in crate::afxdp::wg) mock_now_ns: std::sync::atomic::AtomicU64,
    /// #19782 test-only counters tracking endpoint-index publications and
    /// indexed entries constructed/cloned, compiled out of release builds.
    #[cfg(test)]
    endpoint_index_publications: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    endpoint_index_entries_copied: std::sync::atomic::AtomicU64,
}

/// Minimum spacing between worker-driven "please initiate" edges
/// (#1432 S2a). Bounds the NoSession signal under a packet flood to one
/// edge per second so a stream of pre-handshake packets cannot spin the
/// control thread.
pub(crate) const WG_HANDSHAKE_REQUEST_MIN_INTERVAL_NS: u64 = 1_000_000_000;

impl std::fmt::Debug for WgEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redact all key material. Only the non-secret listen port is
        // surfaced — `local_private_key` must never reach a log line,
        // and the peer table / session maps carry session keys behind
        // their own types. This keeps `ForwardingState`'s derived
        // `Debug` (which now holds `Arc<WgEngine>`) leak-free.
        f.debug_struct("WgEngine")
            .field("listen_port", &self.listen_port)
            .finish_non_exhaustive()
    }
}

impl WgEngine {
    pub(crate) fn new(config: WgEngineConfig) -> Self {
        // #14373: no degenerate-LOCAL-key guard here. Production
        // reaches this constructor only via hydrate_wg_identity,
        // which drops a degenerate local private key fail-closed
        // (and the Go commit gate rejects it before that); an
        // assertion here would only panic test fixtures that use
        // placeholder private keys. Peer admission below IS guarded:
        // a small-order peer must never get a HandshakeState.
        let local_public_key =
            MontgomeryPoint::mul_base_clamped(*config.local_private_key).to_bytes();
        let mac1_key = super::handshake::mac1_key_for(&local_public_key);
        let engine = Self {
            // Move the Zeroizing carrier straight into the engine (no
            // intermediate plaintext copy). #4103 F12.
            local_private_key: config.local_private_key,
            local_public_key,
            mac1_key,
            tai64n_clock: Tai64nClock::new(),
            pending: RwLock::new(FxHashMap::default()),
            pending_by_peer: RwLock::new(FxHashMap::default()),
            listen_port: config.listen_port,
            table: ArcSwap::from_pointee(PeerTable::empty()),
            endpoint_peers_by_ip: ArcSwap::from_pointee(FxHashMap::default()),
            reconcile_lock: std::sync::Mutex::new(()),
            sessions_by_local_index: ArcSwap::from_pointee(FxHashMap::default()),
            counters: WgCounters::default(),
            cookie: super::cookie::CookieChecker::new(&local_public_key),
            cookie_gen: std::sync::Mutex::new(FxHashMap::default()),
            #[cfg(test)]
            mock_now_ns: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            endpoint_index_publications: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            endpoint_index_entries_copied: std::sync::atomic::AtomicU64::new(0),
        };
        engine.reconcile_peers(&config.peers);
        engine
    }

    /// Worker side of the NoSession handshake-request edge (#1432 S2a
    /// §4.3), scoped PER PEER (#5164). Records a "please initiate" request for
    /// `peer_pubkey` at `now_ns`, rate-limited to one edge per
    /// `WG_HANDSHAKE_REQUEST_MIN_INTERVAL_NS` **for that peer**. Hot-path safe:
    /// a table lookup plus a single relaxed load and an at-most-one relaxed
    /// store on the peer's own atomics, no handshake state. Returns `true` if
    /// this call recorded a fresh edge (false if the peer is unknown, still
    /// inside its rate window, or lost the CAS).
    pub(crate) fn request_handshake(&self, peer_pubkey: &[u8; WG_KEY_LEN], now_ns: u64) -> bool {
        use std::sync::atomic::Ordering;
        let Some(peer) = self.peer_arc(peer_pubkey) else {
            return false;
        };
        let last = peer.handshake_request_last_ns.load(Ordering::Relaxed);
        // `last == 0` means "never requested" → always allow the first.
        if last != 0 && now_ns.saturating_sub(last) < WG_HANDSHAKE_REQUEST_MIN_INTERVAL_NS {
            return false;
        }
        // Claim the rate-limit window with a CAS so exactly one concurrent
        // NoSession caller wins per interval FOR THIS PEER (Copilot: a plain
        // load+store let multiple workers all observe the stale `last` and
        // re-arm the edge each tick). A CAS failure means another worker
        // already claimed the window; we drop without re-arming. Relaxed is
        // sufficient — the control thread only needs eventual visibility.
        let stamp = now_ns.max(1);
        if peer
            .handshake_request_last_ns
            .compare_exchange(last, stamp, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        peer.handshake_request_pending
            .store(true, Ordering::Relaxed);
        WgCounters::bump(&self.counters.hs_requests_armed);
        true
    }

    /// #1865: the engine's telemetry counters. Call-site counters
    /// (MTU guards, send/TUN errors, cookie/unknown-type) increment
    /// through this accessor; engine-internal paths count directly.
    pub(crate) fn counters(&self) -> &WgCounters {
        &self.counters
    }

    /// #4094 PR-A: decide how to handle an inbound WG type-1 initiation
    /// `msg` that arrived from `from` (the ACTUAL datagram source), BEFORE
    /// spending a Noise responder handshake. Records the arrival on the
    /// load gate and, when under load, requires a valid MAC2 (a cookie the
    /// initiator can only hold if it received our cookie reply at its real
    /// source) — otherwise it issues an unthrottled cookie challenge and
    /// drops the initiation. `out` receives the type-3 CookieReply on the
    /// [`InitiationAction::SendCookie`] arm; it is untouched otherwise, so
    /// the caller may reuse the same buffer for `consume_...`'s response.
    ///
    /// Ordering mirrors wireguard-go `device/receive.go`, with the #9918
    /// F-144 MAC1-first reorder: a bad-MAC1 junk packet costs one keyed
    /// hash (precomputed key) instead of 4-6 (MAC2 cookie + expect x2
    /// secrets, then MAC1 with per-message key derivation).
    /// 1. Not under load → `Process` (skip-verify MAC2, spec-correct).
    /// 2. Under load + MAC1 invalid / malformed → `Process` so the consume
    ///    path drops it cheaply (one more precomputed MAC1, no crypto) with
    ///    the right counter and NO reply — a random / bad-MAC1 flood cannot
    ///    turn us into a reflector. MAC2 is never verified for these.
    /// 3. Under load + MAC1 valid + valid MAC2 → the per-source #9908
    ///    handshake-admission bucket must also pass before `Process`.
    /// 4. Under load + MAC1 valid + MAC2 missing/bad → `SendCookie`,
    ///    unthrottled (#16526: the source key is unauthenticated, so a
    ///    per-source reply bucket lets a spoofer spend a victim's reply
    ///    budget; both references reply without a limit and rate-limit
    ///    only MAC2-valid packets); `Drop` only if the reply cannot be
    ///    built (fail-closed on a broken CSPRNG).
    pub(crate) fn classify_initiation(
        &self,
        msg: &[u8],
        from: SocketAddr,
        out: &mut [u8],
        now_ns: u64,
    ) -> InitiationAction {
        // Every inbound type-1 counts toward load, including malformed ones
        // (they still cost us). Conservative: trips under-load sooner.
        let under_load = self.cookie.note_initiation(now_ns);
        if !under_load {
            return InitiationAction::Process;
        }
        // Under load, check MAC1 FIRST with the precomputed key (#9918
        // F-144). A malformed or bad-MAC1 datagram falls through to the
        // cheap consume-path drop (which re-verifies MAC1 with the same
        // precomputed key before any Noise crypto, correct per-reason
        // counter) with NO reply and WITHOUT verifying MAC2 — so one
        // junk packet costs ~1 hash here + ~1 in consume, not 4-6.
        // The double-verify is deliberate: classify and consume stay
        // independent (defense in depth), and both are cheap now.
        if super::handshake::parse_initiation_with_key(msg, &self.mac1_key).is_err() {
            return InitiationAction::Process;
        }
        // Valid MAC1 + MAC2 is necessary but not sufficient under load:
        // #9908 applies a per-source token bucket BEFORE the expensive
        // responder Noise read. Exhaustion fails closed and is counted;
        // valid-MAC2 packets from another source have an independent bucket.
        if self.cookie.verify_initiation_mac2(msg, from, now_ns) {
            if !self.cookie.source_handshake_allowed(from.ip(), now_ns) {
                WgCounters::bump(&self.counters.hs_rx_under_load_admission_drops);
                return InitiationAction::Drop;
            }
            WgCounters::bump(&self.counters.hs_rx_under_load_mac2_ok);
            return InitiationAction::Process;
        }
        // #16526: no rate gate on the cookie reply. `from` is
        // unauthenticated — a valid MAC1 proves only knowledge of our
        // public key — so keying a reply budget on it lets a spoofer
        // spend a victim's budget and silently lock the victim out of
        // victim-initiated handshakes. wireguard-go and Linux both send
        // the cookie unthrottled and rate-limit only MAC2-valid packets
        // (the #9908 bucket above); a 64 B reply to a 148 B initiation
        // is not amplification.
        match self.cookie.build_cookie_reply(msg, from, now_ns, out) {
            Ok(len) => {
                WgCounters::bump(&self.counters.hs_cookie_replies_sent);
                WgCounters::bump(&self.counters.hs_rx_under_load_no_mac2);
                InitiationAction::SendCookie(len)
            }
            // A build failure means we can't challenge → drop with NO reply
            // (fail-closed). Reached by (a) the impossible-on-Linux
            // CookieError::RandUnavailable — a getrandom failure for the
            // secret or nonce, where shipping a predictable cookie would
            // DEFEAT the mitigation (#4094 BUG-2), so dropping is the safe
            // choice; or (b) a defensive buffer/length error (`out` is
            // >= WG_MSG_RESPONSE_LEN 92 at the sole caller and the init
            // length is type-gated, so (b) is unreachable). Counted with
            // the legacy budget-drop family name: "under load, dropped
            // without a cookie" (the counter name predates #16526; no
            // reply budget exists any more).
            Err(_) => {
                WgCounters::bump(&self.counters.hs_cookie_reply_budget_drops);
                InitiationAction::Drop
            }
        }
    }

    /// Control side of the NoSession edge, scoped PER PEER (#5164). Returns
    /// `true` if a handshake request is pending FOR `peer_pubkey` and clears
    /// only that peer's edge, so a lower-sorted peer's iteration can no longer
    /// drain an edge raised for another peer. `false` if the peer is unknown or
    /// has no pending edge. Slow path (control thread).
    /// #8274 step 3: a WORKER observed `endpoint` on an authenticated
    /// transport-data record from `peer_pubkey`. Record it for the control
    /// thread to adopt.
    ///
    /// COMPARE BEFORE WRITING — and before locking (#9644). The control
    /// thread's own learning does an unconditional `HashMap::insert` per
    /// authenticated datagram, which is free at control-loop rates and is
    /// not free on the dataplane hot path: this runs once per
    /// transport-data record, i.e. once per packet of every WireGuard
    /// flow. The steady state — a peer that is not roaming — costs an
    /// optimistic snapshot read (relaxed loads + compare) against the
    /// peer's `RoamSnapshot`: the roaming mutex stays untaken and no
    /// snapshot or pending word is stored on duplicates (the table and
    /// peer `Arc` refcounts in `peer_arc` below are still touched —
    /// the saving is the mutex and the snapshot line, not every
    /// shared write); the mutex is taken only on the slow path.
    ///
    /// Suppression contract — complete statement (normative; the
    /// `RoamSnapshot` comment carries the same text). A suppression on
    /// a stable, epoch-matching snapshot certifies a complete
    /// historical publication for this endpoint — NEVER current slot
    /// contents. The read validates coherence only, not currentness:
    /// a stale epoch or stale generation can suppress where the mutex
    /// path would report, in exactly the permitted cases E1 (missed
    /// odd bump), E2 (older same-epoch publication, any depth), E3
    /// (both epoch loads pre-date a take/start bump), E4
    /// (take-before-bump interval). Accepted consequences: ancestor
    /// suppression; no formal recovery-packet bound (liveness
    /// assumption OP-1: coherence delivers RMW observations promptly,
    /// assumed not proven); NOT last-write-wins linearizable. The
    /// slow path always re-checks the authoritative slot under lock,
    /// publishes odd-first, and repairs a stale-but-equal snapshot,
    /// so every invalid snapshot state converges back to suppression.
    ///
    /// Returns true when something new was recorded, so a caller can count it.
    pub(crate) fn note_worker_observed_endpoint(
        &self,
        peer_pubkey: &[u8; WG_KEY_LEN],
        endpoint: std::net::SocketAddr,
    ) -> bool {
        use std::sync::atomic::Ordering;
        let Some(peer) = self.peer_arc(peer_pubkey) else {
            return false;
        };
        // #9644 fast path: optimistic seqlock read of the snapshot.
        // A stable snapshot whose stamped epoch matches both epoch
        // observations and whose words decode to the endpoint means
        // there is nothing to say — the roaming mutex stays untaken
        // and no snapshot or pending word is stored (only the `Arc`
        // refcounts from the `peer_arc` load above are touched).
        // This validates coherence, NOT currentness: the matched
        // publication may be stale (E1–E4), which the contract above
        // permits.
        let snap = &peer.roam_snapshot;
        if snap.read_validated_endpoint() == Some(endpoint) {
            return false;
        }
        // Slow path: the mutex-protected slot is the authority and is
        // always re-checked under lock, so any fast-path staleness
        // resolves here.
        let mut slot = peer
            .roamed_endpoint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if *slot == Some(endpoint) {
            // Equal but snapshot-stale (publish/invalidate race): repair
            // the snapshot so stable traffic regains lock-free
            // suppression on the very next packet. Same odd-first protocol.
            // Relaxed: take-side bumps hold this same mutex, so no take
            // can interleave; a lock-free consumer-start bump racing us
            // merely stamps a stale epoch, which E3 permits.
            let epoch = snap.live_epoch.load(Ordering::Relaxed);
            snap.begin_publish();
            // Slot + pending already hold the right values; only the
            // snapshot needs republishing.
            snap.commit_publish(encode_roam_endpoint(endpoint), epoch);
            return false;
        }
        // ODD-FIRST publish: the odd mark precedes the slot
        // write, so no reader can observe a slot write unanchored in a
        // publication. Slot + pending live inside the odd..even bracket.
        // Relaxed epoch: same argument as the repair arm above — the
        // mutex serializes us against take-side bumps, and a racing
        // consumer-start bump is E3-permitted staleness.
        let epoch = snap.live_epoch.load(Ordering::Relaxed);
        snap.begin_publish();
        *slot = Some(endpoint);
        peer.roamed_endpoint_pending.store(true, Ordering::Relaxed);
        snap.commit_publish(encode_roam_endpoint(endpoint), epoch);
        true
    }

    /// #8274 step 3: take the endpoint a worker last observed for this peer, if
    /// any. Drained by the control thread's per-peer pass, exactly where it
    /// already drains `take_handshake_request`. On a `Some` take the drain
    /// generation bumps under the same mutex (#9644): the
    /// abstract take linearizes at the bump.
    pub(crate) fn take_worker_observed_endpoint(
        &self,
        peer_pubkey: &[u8; WG_KEY_LEN],
    ) -> Option<std::net::SocketAddr> {
        use std::sync::atomic::Ordering;
        let peer = self.peer_arc(peer_pubkey)?;
        if !peer.roamed_endpoint_pending.swap(false, Ordering::Relaxed) {
            return None;
        }
        let mut slot = peer
            .roamed_endpoint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let taken = slot.take();
        if taken.is_some() {
            peer.roam_snapshot.bump_live_epoch();
        }
        taken
    }

    /// #9644: bump every peer's drain generation once. Called at
    /// `wg_control_loop` start beside the learned-endpoint seeding, so a
    /// new consumer incarnation never trusts a previous incarnation's
    /// adoptions (incarnation binding). Cold path; a racing
    /// in-flight publish stamps either side and any stale side
    /// self-repairs on the next equal slow hit.
    pub(crate) fn invalidate_roam_snapshots(&self) {
        for entry in &self.load_table().peers {
            entry.peer.roam_snapshot.bump_live_epoch();
        }
    }

    /// Test-only: the roam snapshot's `(seq, live_epoch, snap_epoch)`
    /// for cells that must observe invalidation and repair directly
    /// (a behavior-only read cannot tell a fresh snapshot from a stale
    /// one when the slot already holds the value). Slow path.
    #[cfg(test)]
    pub(crate) fn roam_snapshot_epochs_for_test(
        &self,
        peer_pubkey: &[u8; WG_KEY_LEN],
    ) -> Option<(u64, u64, u64)> {
        use std::sync::atomic::Ordering;
        self.peer_arc(peer_pubkey).map(|peer| {
            let snap = &peer.roam_snapshot;
            (
                snap.seq.load(Ordering::Relaxed),
                snap.live_epoch.load(Ordering::Relaxed),
                snap.snap_epoch.load(Ordering::Relaxed),
            )
        })
    }

    pub(crate) fn take_handshake_request(&self, peer_pubkey: &[u8; WG_KEY_LEN]) -> bool {
        use std::sync::atomic::Ordering;
        self.peer_arc(peer_pubkey)
            .map(|peer| {
                peer.handshake_request_pending
                    .swap(false, Ordering::Relaxed)
            })
            .unwrap_or(false)
    }

    /// The pubkey of the first (S2a: only) configured peer, if any.
    /// Used by tests and the test-only `timer_pass` wrapper to drive
    /// initiator bring-up without re-plumbing the peer config.
    #[cfg(test)]
    pub(crate) fn first_peer_pubkey(&self) -> Option<[u8; WG_KEY_LEN]> {
        self.load_table().peers.first().map(|e| e.peer.pubkey)
    }

    /// The pubkeys of ALL configured peers, in table (pubkey-sorted)
    /// order (#1434). Used by the control thread's per-peer egress +
    /// timer iteration. Slow path (1s tick / TUN-read fallback).
    pub(crate) fn peer_pubkeys(&self) -> Vec<[u8; WG_KEY_LEN]> {
        self.load_table()
            .peers
            .iter()
            .map(|e| e.peer.pubkey)
            .collect()
    }

    /// Each peer's (pubkey, live-or-configured endpoint), in table
    /// order (#1434, #13664). The control thread seeds its per-peer
    /// effective-endpoint map from this at start, so a restart
    /// re-seeds the adopted live endpoint rather than resurrecting
    /// the stale commit-time address. Slow path.
    pub(crate) fn peer_endpoints(&self) -> Vec<([u8; WG_KEY_LEN], Option<std::net::SocketAddr>)> {
        self.load_table()
            .peers
            .iter()
            .map(|e| (e.peer.pubkey, e.peer.live_endpoint().or(e.config.endpoint)))
            .collect()
    }
    /// #17774: return the smallest fresh learned PMTU among peers whose
    /// current effective endpoint has `endpoint_ip`. The endpoint index
    /// is maintained on reconcile and live-endpoint adoption, so this
    /// packet-path lookup performs one hash probe and visits only peers
    /// sharing the underlay IP; it allocates nothing.
    #[inline]
    pub(crate) fn learned_pmtu_for_endpoint_ip(
        &self,
        endpoint_ip: IpAddr,
        now_ns: u64,
    ) -> Option<usize> {
        let endpoints = self.endpoint_peers_by_ip.load();
        let mut best: Option<usize> = None;
        for indexed in endpoints.get(&endpoint_ip)? {
            if let Some(pmtu) = indexed.peer.learned_pmtu(now_ns) {
                best = Some(best.map_or(pmtu, |current| current.min(pmtu)));
            }
        }
        best
    }

    /// #17774 / #19592: resolve the first current peer whose canonical endpoint
    /// matches an IP/port quote. Lock-free `ArcSwap` snapshot read.
    #[inline]
    pub(crate) fn peer_for_endpoint_ip_port(
        &self,
        endpoint_ip: IpAddr,
        endpoint_port: u16,
    ) -> Option<[u8; WG_KEY_LEN]> {
        let endpoints = self.endpoint_peers_by_ip.load();
        endpoints
            .get(&endpoint_ip)?
            .iter()
            .find(|indexed| indexed.endpoint.port() == endpoint_port)
            .map(|indexed| indexed.peer.pubkey)
    }

    /// #1434 B1b cryptokey routing on EGRESS: longest-prefix-match the
    /// inner destination IP against the AllowedIPs table and return the
    /// owning peer's (pubkey, live-or-configured endpoint). `None`
    /// when no peer's AllowedIPs cover `inner_dst`. This is the encap
    /// counterpart to the decap-side AllowedIPs src-gate — the engine
    /// owns the LPM so the table swap is observed atomically. Slow-path
    /// / transit-encap (per WG-egress packet — the AllowedIps lookup is
    /// a per-family length-bucketed hash probe, #15250; no allocation).
    pub(crate) fn peer_for_dest(
        &self,
        inner_dst: std::net::IpAddr,
    ) -> Option<([u8; WG_KEY_LEN], Option<std::net::SocketAddr>)> {
        // #2836 / codex-049-04: the AllowedIPs match and pubkey come
        // from the immutable per-snapshot config bundle captured by
        // this same `load`, so the LPM result can never pair an
        // old-prefix match with a new peer. #13664: the endpoint,
        // however, must be the peer's LIVE adopted endpoint (an
        // authenticated roam or a DDNS re-resolution that survived
        // the roam hold, mirrored into the peer by the control thread
        // wherever it writes its own effective-endpoint map) ahead of
        // the immutable commit-time `config.endpoint`; returning the
        // static value blackholed roamed/DDNS peers on every
        // dataplane encap/PTB/outer-MTU path that selects via this
        // fn, while the control thread's keepalives (which use the
        // adopted map) kept working and masked the failure.
        let table = self.load_table();
        Self::peer_for_dest_in(&table, inner_dst)
    }

    /// `peer_for_dest` against an already-loaded table snapshot.
    /// Per-packet callers that select the same peer more than once
    /// (PTB/segmentation sizing, dispatch egress, encap) load the
    /// table ONCE and pass it here, so one packet observes one
    /// atomic snapshot and pays one ArcSwap load (#15250).
    pub(crate) fn peer_for_dest_in(
        table: &PeerTable,
        inner_dst: std::net::IpAddr,
    ) -> Option<([u8; WG_KEY_LEN], Option<std::net::SocketAddr>)> {
        let idx = table.allowed_ips.lookup(inner_dst)?;
        let entry = table.peers.get(idx as usize)?;
        Some((
            entry.peer.pubkey,
            entry.peer.live_endpoint().or(entry.config.endpoint),
        ))
    }

    /// Atomic snapshot of the peer-routing table for per-packet
    /// callers outside the engine (frame/PTB/dispatch selection).
    #[cfg(test)]
    pub(crate) fn table_snapshot(&self) -> Arc<PeerTable> {
        self.load_table()
    }

    /// #13664: adopt an authenticated roam or a DDNS re-resolution
    /// accepted after the roam hold as this peer's live egress target.
    /// The control thread mirrors its effective-endpoint map into this
    /// slot so `peer_for_dest` dataplane readers follow the peer. No-op
    /// for an unknown peer.
    pub(crate) fn adopt_live_endpoint(
        &self,
        peer_pubkey: &[u8; WG_KEY_LEN],
        endpoint: std::net::SocketAddr,
    ) {
        // Serialize with reconcile so the endpoint and its IP index are
        // updated against the same peer/config snapshot.
        let _guard = self
            .reconcile_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let table = self.load_table();
        let Some(&idx) = table.peer_index_by_pubkey.get(peer_pubkey) else {
            return;
        };
        let Some(entry) = table.peers.get(idx as usize) else {
            return;
        };
        let peer = &entry.peer;
        let old_endpoint = peer.live_endpoint().or(entry.config.endpoint);
        let old_canonical = old_endpoint.map(super::canonicalize_endpoint);
        let new_canonical = super::canonicalize_endpoint(endpoint);
        if old_canonical != Some(new_canonical) {
            let current = self.endpoint_peers_by_ip.load();
            #[cfg(test)]
            let copied_entries: usize = current.values().map(Vec::len).sum::<usize>() + 1;
            let mut endpoints = (**current).clone();
            if let Some(old) = old_canonical {
                let remove_key = if let Some(peers) = endpoints.get_mut(&old.ip()) {
                    peers.retain(|candidate| candidate.peer.pubkey != *peer_pubkey);
                    peers.is_empty()
                } else {
                    false
                };
                if remove_key {
                    endpoints.remove(&old.ip());
                }
            }
            let peers = endpoints.entry(new_canonical.ip()).or_default();
            let insert_at = peers.partition_point(|candidate| candidate.table_index < idx);
            peers.insert(
                insert_at,
                EndpointPeerIndexEntry {
                    table_index: idx,
                    endpoint: new_canonical,
                    peer: peer.clone(),
                },
            );
            peer.adopt_live_endpoint(endpoint);
            #[cfg(test)]
            self.record_endpoint_index_publish(copied_entries);
            self.endpoint_peers_by_ip.store(Arc::new(endpoints));
        } else {
            peer.adopt_live_endpoint(endpoint);
        }
    }

    /// #19608/#19621: sync a peer's live endpoint to the authoritative control-plane
    /// target (or clear it to `None` when transitioning to DERP-only relay), updating
    /// `endpoint_peers_by_ip` atomically under `reconcile_lock`.
    pub(crate) fn set_authoritative_endpoint(
        &self,
        peer_pubkey: &[u8; WG_KEY_LEN],
        endpoint: Option<std::net::SocketAddr>,
    ) {
        let _guard = self
            .reconcile_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let table = self.load_table();
        let Some(&idx) = table.peer_index_by_pubkey.get(peer_pubkey) else {
            return;
        };
        let Some(entry) = table.peers.get(idx as usize) else {
            return;
        };
        let peer = &entry.peer;
        let old_endpoint = peer.live_endpoint().or(entry.config.endpoint);
        let old_canonical = old_endpoint.map(super::canonicalize_endpoint);
        let new_canonical = endpoint.map(super::canonicalize_endpoint);
        if old_canonical != new_canonical {
            let mut endpoints = (**self.endpoint_peers_by_ip.load()).clone();
            if let Some(old) = old_canonical {
                let remove_key = if let Some(peers) = endpoints.get_mut(&old.ip()) {
                    peers.retain(|candidate| candidate.peer.pubkey != *peer_pubkey);
                    peers.is_empty()
                } else {
                    false
                };
                if remove_key {
                    endpoints.remove(&old.ip());
                }
            }
            if let Some(new_ep) = new_canonical {
                let peers = endpoints.entry(new_ep.ip()).or_default();
                peers.retain(|candidate| candidate.peer.pubkey != *peer_pubkey);
                let insert_at = peers.partition_point(|candidate| candidate.table_index < idx);
                peers.insert(
                    insert_at,
                    EndpointPeerIndexEntry {
                        table_index: idx,
                        endpoint: new_ep,
                        peer: peer.clone(),
                    },
                );
            }
            if endpoint == entry.config.endpoint {
                peer.clear_live_endpoint();
            } else if let Some(ep) = endpoint {
                peer.adopt_live_endpoint(ep);
            } else {
                peer.clear_live_endpoint();
            }
            self.endpoint_peers_by_ip.store(Arc::new(endpoints));
        } else if endpoint == entry.config.endpoint {
            peer.clear_live_endpoint();
        }
    }

    /// #16711: the fresh learned outer PMTU for `peer_pubkey`, if a
    /// validated underlay PTB has been accepted for that peer and the
    /// entry has not aged out. Lock-free per-packet read.
    pub(crate) fn peer_pmtu(&self, peer_pubkey: &[u8; WG_KEY_LEN], now_ns: u64) -> Option<usize> {
        self.peer_arc(peer_pubkey)?.learned_pmtu(now_ns)
    }

    /// #17747: record a validated underlay PTB for `peer_pubkey`, capped
    /// to the local egress/route MTU before the family's mandatory floor.
    /// Returns true when the stored PMTU was lowered. No-op (false)
    /// for an unknown peer.
    pub(crate) fn note_peer_pmtu(
        &self,
        peer_pubkey: &[u8; WG_KEY_LEN],
        offered_mtu: usize,
        outer_v6: bool,
        local_mtu: usize,
        now_ns: u64,
    ) -> bool {
        let Some(peer) = self.peer_arc(peer_pubkey) else {
            return false;
        };
        peer.offer_pmtu(offered_mtu, outer_v6, local_mtu, now_ns)
    }

    /// Whether the named peer currently has a confirmed (usable for
    /// egress) transport session — key-confirmed AND not yet past
    /// REJECT_AFTER_TIME. The control thread uses this to decide
    /// whether to (re-)initiate a handshake on the NoSession edge.
    ///
    /// The age gate is load-bearing (#4546): a confirmed session that
    /// has aged past REJECT_AFTER_TIME (180s) can no longer encrypt —
    /// `try_encap` refuses it at the T3 gate and `expire_sessions` GCs
    /// it on the next ~1s tick — so it must NOT report `confirmed` and
    /// suppress the rekey trigger. Without this check the NoSession-edge
    /// rekey (`wg_control::drive_attempt_machine`) was skipped for a
    /// confirmed-but-expired-yet-not-GC'd session, a bounded ~0-1s
    /// blackhole at the expiry boundary until the GC tick. The age
    /// test itself is `WgSession::usable_at` (#17208) — the sole
    /// usable-session predicate, shared with `try_encap`'s T3 gate,
    /// `try_decap`, `expire_sessions`, and `peer_has_usable_session`.
    /// Reads the mock-aware `now_ns()` clock so every WG age
    /// comparison shares one clock domain. Slow path.
    pub(crate) fn peer_has_confirmed_session(&self, pubkey: &[u8; 32]) -> bool {
        self.peer_has_usable_session(pubkey, self.now_ns())
    }

    /// xpf's local static public key (X25519). The peer needs this to
    /// configure us as its peer and to compute the MAC1 on messages it
    /// sends us. Slow path / config-surface use.
    pub(crate) fn local_public_key(&self) -> [u8; WG_KEY_LEN] {
        self.local_public_key
    }

    #[cfg(test)]
    pub(crate) fn listen_port(&self) -> u16 {
        self.listen_port
    }

    /// Seed the engine's TAI64N high-water mark from a prior engine's
    /// snapshot so a fresh engine built on a config change does not
    /// regress the initiator timestamp the peer last accepted (#1432
    /// S2a reload stability, §4.2). Slow path / build-time only.
    pub(crate) fn seed_tai64n_high_water(&self, hw: [u8; super::tai64n::TAI64N_LEN]) {
        self.tai64n_clock.seed_high_water(hw);
    }

    /// Snapshot the engine's current TAI64N high-water mark, if any, so
    /// a successor engine can be seeded from it across a config-change
    /// rebuild (#1432 S2a). `None` before the first handshake.
    pub(crate) fn tai64n_high_water(&self) -> Option<[u8; super::tai64n::TAI64N_LEN]> {
        self.tai64n_clock.high_water()
    }

    /// #4103: snapshot every configured peer's responder anti-replay
    /// high-water mark (`greatest_tai64n`), keyed by pubkey, so a fresh
    /// engine built on an identity-changing config commit can carry each
    /// SURVIVING peer's mark forward. This is the per-peer INCOMING
    /// mirror of `tai64n_high_water` (which snapshots the single
    /// engine-wide OUTGOING initiator clock). Without it, any WG config
    /// change (add allowed-ip, rotate a PSK, add/remove a peer) rebuilds
    /// the engine via `WgEngine::new` — starting from an empty peer
    /// table, so every peer gets a fresh `Peer::new` with
    /// `greatest_tai64n = [0; 12]` — silently disarming the #4092
    /// responder anti-replay for every peer. Slow path / build-time only.
    pub(crate) fn greatest_tai64n_by_pubkey(
        &self,
    ) -> Vec<([u8; WG_KEY_LEN], [u8; super::tai64n::TAI64N_LEN])> {
        self.load_table()
            .peers
            .iter()
            .map(|e| (e.peer.pubkey, e.peer.greatest_tai64n()))
            .collect()
    }

    /// #4103: seed this engine's per-peer responder anti-replay high-water
    /// marks from a prior engine's snapshot (see `greatest_tai64n_by_pubkey`)
    /// across an identity-change rebuild. A pubkey present in BOTH
    /// `snapshot` and this engine's peer table carries its mark forward
    /// (only advancing, never regressing — see `Peer::seed_greatest_tai64n`);
    /// a pubkey NOT in the snapshot (a new or re-keyed peer) keeps the
    /// fresh `[0; 12]`, because a pubkey change is a different peer
    /// identity for which a reset is correct (matches the kernel /
    /// wireguard-go behaviour of retaining per-peer `last_timestamp`
    /// across a reconfigure while a new peer starts clean). Slow path /
    /// build-time only.
    pub(crate) fn seed_greatest_tai64n(
        &self,
        snapshot: &[([u8; WG_KEY_LEN], [u8; super::tai64n::TAI64N_LEN])],
    ) {
        let table = self.load_table();
        for (pubkey, hw) in snapshot {
            if let Some(&idx) = table.peer_index_by_pubkey.get(pubkey) {
                if let Some(entry) = table.peers.get(idx as usize) {
                    entry.peer.seed_greatest_tai64n(*hw);
                }
            }
        }
    }

    /// #14640: snapshot every peer's adopted live endpoint, keyed by
    /// pubkey, paired with its configured endpoint and endpoint_host so a
    /// successor engine can tell whether the configured endpoint changed.
    /// Peers with no live endpoint are omitted. Slow path / build-time only.
    /// #15950: `endpoint_host` rides along because a hostname peer's
    /// configured SocketAddr is None on both sides of a rename — comparing
    /// only SocketAddr would carry the old name's resolved IP forward.
    pub(crate) fn live_endpoints_by_pubkey(
        &self,
    ) -> Vec<(
        [u8; WG_KEY_LEN],
        Option<std::net::SocketAddr>,
        Option<String>,
        std::net::SocketAddr,
    )> {
        self.load_table()
            .peers
            .iter()
            .filter_map(|e| {
                e.peer.live_endpoint().map(|live| {
                    (
                        e.peer.pubkey,
                        e.config.endpoint,
                        e.config.endpoint_host.clone(),
                        live,
                    )
                })
            })
            .collect()
    }

    /// #14640 / #19782: seed this engine's per-peer live endpoints from a prior
    /// engine's snapshot across an identity-change rebuild. A pubkey
    /// present in BOTH engines carries its live endpoint forward ONLY
    /// if its configured endpoint AND endpoint_host are unchanged; if the
    /// operator edited either, the new configured value wins and the
    /// stale live endpoint is dropped.
    ///
    /// Applies all eligible live endpoints under `reconcile_lock` first and
    /// constructs/publishes `endpoint_peers_by_ip` at most ONCE (O(P + K))
    /// instead of cloning the full index once per roamed peer (O(P * K)).
    /// Build-time only.
    pub(crate) fn seed_live_endpoints(
        &self,
        snapshot: &[(
            [u8; WG_KEY_LEN],
            Option<std::net::SocketAddr>,
            Option<String>,
            std::net::SocketAddr,
        )],
    ) {
        if snapshot.is_empty() {
            return;
        }
        let _guard = self
            .reconcile_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let table = self.load_table();
        let mut any_index_change = false;
        for (pubkey, prev_configured, prev_host, live) in snapshot {
            if let Some(&idx) = table.peer_index_by_pubkey.get(pubkey) {
                if let Some(entry) = table.peers.get(idx as usize) {
                    if entry.config.endpoint == *prev_configured
                        && entry.config.endpoint_host == *prev_host
                    {
                        let old_canonical = entry
                            .peer
                            .live_endpoint()
                            .or(entry.config.endpoint)
                            .map(super::canonicalize_endpoint);
                        let new_canonical = super::canonicalize_endpoint(*live);
                        entry.peer.adopt_live_endpoint(*live);
                        if old_canonical != Some(new_canonical) {
                            any_index_change = true;
                        }
                    }
                }
            }
        }
        if any_index_change {
            let (endpoint_peers_by_ip, entries_written) = Self::build_endpoint_index(&table.peers);
            #[cfg(test)]
            self.record_endpoint_index_publish(entries_written);
            #[cfg(not(test))]
            let _ = entries_written;
            self.endpoint_peers_by_ip
                .store(Arc::new(endpoint_peers_by_ip));
        }
    }

    /// Build the canonical underlay-IP -> peer index from `peers` in ascending
    /// table order in a single O(P) pass (#19782).
    fn build_endpoint_index(
        peers: &[PeerEntry],
    ) -> (FxHashMap<IpAddr, Vec<EndpointPeerIndexEntry>>, usize) {
        let mut endpoint_peers_by_ip: FxHashMap<IpAddr, Vec<EndpointPeerIndexEntry>> =
            FxHashMap::default();
        let mut entries_written = 0usize;
        for (table_index, entry) in peers.iter().enumerate() {
            if let Some(endpoint) = entry.peer.live_endpoint().or(entry.config.endpoint) {
                let endpoint = super::canonicalize_endpoint(endpoint);
                endpoint_peers_by_ip.entry(endpoint.ip()).or_default().push(
                    EndpointPeerIndexEntry {
                        table_index: table_index as u32,
                        endpoint,
                        peer: entry.peer.clone(),
                    },
                );
                entries_written += 1;
            }
        }
        (endpoint_peers_by_ip, entries_written)
    }

    #[cfg(test)]
    fn record_endpoint_index_publish(&self, entries_copied: usize) {
        use std::sync::atomic::Ordering;
        self.endpoint_index_publications
            .fetch_add(1, Ordering::Relaxed);
        self.endpoint_index_entries_copied
            .fetch_add(entries_copied as u64, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(in crate::afxdp::wg) fn endpoint_index_stats_for_test(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering;
        (
            self.endpoint_index_publications.load(Ordering::Relaxed),
            self.endpoint_index_entries_copied.load(Ordering::Relaxed),
        )
    }

    #[cfg(test)]
    pub(in crate::afxdp::wg) fn reset_endpoint_index_stats_for_test(&self) {
        use std::sync::atomic::Ordering;
        self.endpoint_index_publications.store(0, Ordering::Relaxed);
        self.endpoint_index_entries_copied
            .store(0, Ordering::Relaxed);
    }

    /// Reconcile the engine's peer table against a new config
    /// snapshot. Slow path only.
    ///
    /// Atomicity contract:
    ///   1. Build a fresh `PeerTable` off-line (no readers see partial
    ///      state).
    ///   2. Identify peers present in the old table but absent in the
    ///      new one. Drain their `(current, previous, next)` session
    ///      `local_index` entries from `sessions_by_local_index`
    ///      before publishing the new table — otherwise an inbound
    ///      packet targeting a removed peer's session would decrypt
    ///      successfully (the session Arc is still in the demux map),
    ///      then fail the AllowedIPs gate because the peer is no
    ///      longer in the index, and the demux entry would leak
    ///      forever. Removal also drains the removed peers' other
    ///      per-pubkey side maps that live outside `PeerTable`:
    ///      `pending`/`pending_by_peer` (in-flight handshake
    ///      reservations) and `cookie_gen` (#4362, initiator cookie
    ///      state) — otherwise each removal leaks a stale entry.
    ///   3. `ArcSwap::store` publishes the new `PeerTable` in one
    ///      release-store. Subsequent `.load()` calls observe either
    ///      the entire old table or the entire new one — never a mix.
    pub(crate) fn reconcile_peers(&self, configs: &[WgPeerConfig]) {
        // Serialize concurrent reconciles. The lock does NOT gate the
        // hot path (readers take only the ArcSwap load).
        let _guard = self
            .reconcile_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let old = self.table.load_full();
        let mut new_peers: Vec<PeerEntry> = Vec::with_capacity(configs.len());
        let mut new_index: FxHashMap<[u8; 32], u32> = FxHashMap::default();
        let mut new_allowed = AllowedIps::new();
        for cfg in configs.iter() {
            // #14373: a small-order peer public key yields an
            // all-zero DH secret against any clamped scalar, so no
            // HandshakeState may ever be built for it. Skip the peer
            // (counted) instead of installing it; the Go commit gate
            // rejects the config and the hydrate drops the row, so
            // this only fires for a caller that bypassed both. The
            // removal-drain below still publishes a table without the
            // peer and drains any prior sessions for it as a removal.
            if super::is_small_order_wg_peer_key(&cfg.pubkey) {
                self.counters.inc_handshake_refused_degenerate_key();
                eprintln!(
                    "xpf-userspace-dp: wireguard peer public key is small-order; refusing peer (#14373)"
                );
                continue;
            }
            let idx = new_peers.len() as u32;
            let existing = old
                .peer_index_by_pubkey
                .get(&cfg.pubkey)
                .and_then(|old_idx| old.peers.get(*old_idx as usize).map(|e| e.peer.clone()));
            // Reuse the long-lived session/timer state (same pubkey →
            // same `Arc<Peer>`) so the (current, previous) session pair
            // and timer pacing survive the commit. The operator-facing
            // config (endpoint/keepalive/PSK) is NOT mutated in place
            // anymore (#2836): a FRESH immutable `PeerConfig` is built
            // per commit and paired with the peer in the snapshot, so a
            // reader still holding the OLD table observes the OLD config
            // and a reader of the NEW table observes the NEW config —
            // never a torn mix. #1434 B2: a PSK rotation produces a new
            // bundle that takes effect on the next handshake; the old
            // bundle (with the superseded `Zeroizing` PSK) is wiped when
            // the last reader of the old snapshot drops it.
            let peer = match existing {
                Some(p) => p,
                None => Arc::new(Peer::new(cfg.pubkey)),
            };
            let config = Arc::new(PeerConfig::with_host(
                cfg.endpoint,
                cfg.endpoint_host.clone(),
                cfg.persistent_keepalive,
                *cfg.preshared_key,
            ));
            new_peers.push(PeerEntry { peer, config });
            // r7 Codex/Claude nit: duplicate pubkeys in `configs`
            // leave an orphan `Peer` in `new_peers` (unreachable via
            // pubkey lookup) and make `new_allowed` carry entries
            // indexed at the earlier duplicate's slot. The Go control
            // plane is supposed to reject duplicate pubkeys at config
            // validation; this `debug_assert` keeps the engine-side
            // invariant visible during development without panicking
            // production builds if the validation layer is bypassed.
            let prior = new_index.insert(cfg.pubkey, idx);
            debug_assert!(
                prior.is_none(),
                "duplicate peer pubkey in reconcile_peers configs (prior idx={prior:?}, new idx={idx})"
            );
            for cidr in &cfg.allowed_ips {
                new_allowed.insert(*cidr, idx);
            }
        }
        // Drain demux entries for peers that exist in `old` but not
        // in `new`. Walk old peers and check absence from new_index.
        // We collect `local_index` values under read locks on the
        // peer's `current`/`previous`, then drop those locks before
        // taking the demux write lock — this keeps the demux write
        // hold short and avoids any lock-order coupling with peer
        // session rotation.
        let mut dropped_indices: Vec<u32> = Vec::new();
        for (pubkey, old_idx) in old.peer_index_by_pubkey.iter() {
            if new_index.contains_key(pubkey) {
                continue;
            }
            let Some(entry) = old.peers.get(*old_idx as usize) else {
                continue;
            };
            let peer = &entry.peer;
            if let Some(cur) = peer.current.load().as_ref() {
                dropped_indices.push(cur.local_index);
            }
            if let Some(prev) = peer.previous.load().as_ref() {
                dropped_indices.push(prev.local_index);
            }
            // #3882: the pending `next` (unconfirmed responder) keypair
            // is also demux-registered; drain it too or its entry leaks.
            if let Some(next) = peer.next.load().as_ref() {
                dropped_indices.push(next.local_index);
            }
        }
        if !dropped_indices.is_empty() {
            self.update_sessions_locked(|by_index| {
                for li in &dropped_indices {
                    by_index.remove(li);
                }
            });
        }
        // Drain in-flight HANDSHAKE RESERVATIONS for removed peers too
        // (Copilot code-review finding). A peer with a pending (not-yet-
        // completed) handshake leaves an entry in `pending` keyed by our
        // reserved index and a `pending_by_peer` marker keyed by its pubkey.
        // Without draining these on peer removal, the reservation (and its
        // consumed index) would leak until process restart, and a stale
        // per-peer marker could mis-fire the at-most-one-pending-per-peer
        // abort after config churn. `pending_by_peer` is keyed by pubkey, so
        // we drain directly for each removed pubkey. Still under
        // `reconcile_lock`, consistent with `reserve_pending`/`release_pending`.
        {
            let mut pending = self.pending.write().unwrap_or_else(|e| e.into_inner());
            let mut by_peer = self
                .pending_by_peer
                .write()
                .unwrap_or_else(|e| e.into_inner());
            for pubkey in old.peer_index_by_pubkey.keys() {
                if new_index.contains_key(pubkey) {
                    continue;
                }
                if let Some(reserved_idx) = by_peer.remove(pubkey) {
                    pending.remove(&reserved_idx);
                }
            }
        }
        // #4362: drain per-peer INITIATOR COOKIE state for removed peers.
        // `cookie_gen` (#4094 PR-B) holds each peer's last-decrypted
        // responder cookie plus the MAC1 of our last-sent initiation to it,
        // keyed by peer pubkey. Like `pending_by_peer` above it is NOT part
        // of the atomically-swapped `PeerTable`, so without an explicit
        // drain a removed peer leaves a stale `InitiatorCookie` entry that
        // is unreachable (no `Peer` in the table) yet lives until process
        // restart — a small per-removal leak bounded by config-churn
        // history. Drain it here alongside the other per-peer cleanups so
        // peer removal is complete. Still under `reconcile_lock`; the
        // `consume_cookie_reply` slow path releases its `pending` read lock
        // before taking `cookie_gen`, so there is no lock-order coupling.
        {
            let mut cg = self.cookie_gen.lock().unwrap_or_else(|e| e.into_inner());
            for pubkey in old.peer_index_by_pubkey.keys() {
                if new_index.contains_key(pubkey) {
                    continue;
                }
                cg.remove(pubkey);
            }
        }
        let (endpoint_peers_by_ip, entries_written) = Self::build_endpoint_index(&new_peers);
        #[cfg(test)]
        self.record_endpoint_index_publish(entries_written);
        #[cfg(not(test))]
        let _ = entries_written;
        self.endpoint_peers_by_ip
            .store(Arc::new(endpoint_peers_by_ip));
        // Publish the new table. Atomic release-store; any reader
        // doing `.load()` after this point sees the new table whole.
        self.table.store(Arc::new(PeerTable {
            peers: new_peers,
            peer_index_by_pubkey: new_index,
            allowed_ips: new_allowed,
        }));
    }

    /// Take an atomic snapshot of the peer-routing table. Hot path.
    /// The returned `Arc<PeerTable>` is internally consistent for as
    /// long as the caller holds it. Module-visible so the #1888 timer
    /// pass (wg/timers.rs) can walk the peer slab for expiry.
    pub(in crate::afxdp::wg) fn load_table(&self) -> Arc<PeerTable> {
        // #15250: `load()` (guard) avoids `load_full()`'s fresh-Arc
        // allocation per call; the clone below is a single refcount
        // bump of the guard's Arc, materialised once by the caller.
        Arc::clone(&self.table.load())
    }

    /// Test-only accessor: same as `load_table`, exposed at module
    /// visibility so tests can reach each `PeerEntry`'s `peer` /
    /// `config` for the reconcile/atomicity regressions. Not used on
    /// the hot path.
    #[cfg(test)]
    pub(crate) fn table_for_test(&self) -> Arc<PeerTable> {
        self.load_table()
    }

    /// Test-only: copy-on-write a single peer's `persistent_keepalive`
    /// without disturbing its sessions or AllowedIPs. Rebuilds the
    /// affected `PeerEntry` with a fresh config bundle and republishes
    /// the table atomically, mirroring how `reconcile_peers` swaps
    /// config (#2836). Used by the timer T8 tests that need to enable
    /// persistent keepalive on an already-established peer.
    #[cfg(test)]
    pub(crate) fn set_keepalive_for_test(&self, pubkey: &[u8; 32], secs: u16) {
        let _guard = crate::sync_util::lock_tolerant(&self.reconcile_lock);
        let old = self.table.load_full();
        let mut peers: Vec<PeerEntry> = Vec::with_capacity(old.peers.len());
        for entry in old.peers.iter() {
            let config = if entry.peer.pubkey == *pubkey {
                Arc::new(PeerConfig::new(
                    entry.config.endpoint,
                    secs,
                    entry.config.preshared_key(),
                ))
            } else {
                entry.config.clone()
            };
            peers.push(PeerEntry {
                peer: entry.peer.clone(),
                config,
            });
        }
        self.table.store(Arc::new(PeerTable {
            peers,
            peer_index_by_pubkey: old.peer_index_by_pubkey.clone(),
            allowed_ips: old.allowed_ips.clone(),
        }));
    }

    /// Test-only: promote a peer's pending `next` keypair to `current`
    /// exactly as the first authenticated inbound data record would
    /// (drives `maybe_promote_next` → `promote_next` + demux cleanup),
    /// WITHOUT running a real decap (no counter / tx / replay side
    /// effects). Lets fixtures model a fully-established tunnel where the
    /// responder session has been confirmed AND promoted. No-op if the
    /// peer's `next` no longer holds `session` (#3882).
    #[cfg(test)]
    pub(crate) fn promote_next_for_test(&self, pubkey: &[u8; 32], session: &Arc<WgSession>) {
        if let Some(peer) = self.peer_arc(pubkey) {
            self.maybe_promote_next(&peer, session);
        }
    }

    /// Test-only: force a session directly into a peer's `current` slot
    /// (and register it for demux), bypassing the role-based install
    /// routing. Used to exercise the egress `is_confirmed()`
    /// defense-in-depth gate, which the #3882 3-slot model makes the
    /// natural responder path no longer reach (an unconfirmed responder
    /// keypair now parks in `next`, never `current`).
    #[cfg(test)]
    pub(crate) fn force_current_for_test(&self, pubkey: &[u8; 32], session: Arc<WgSession>) {
        let _guard = self
            .reconcile_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let peer = self.peer_arc(pubkey).expect("peer exists");
        self.update_sessions_locked(|by_index| {
            by_index.insert(session.local_index, session.clone());
        });
        peer.current.store(Some(session));
    }

    /// Copy-on-write update of `sessions_by_local_index` (#19592).
    /// Caller MUST hold `reconcile_lock` so concurrent slow-path writers
    /// cannot clobber each other's snapshot.
    #[inline]
    pub(in crate::afxdp::wg) fn update_sessions_locked<F>(&self, mutate: F)
    where
        F: FnOnce(&mut FxHashMap<u32, Arc<WgSession>>),
    {
        let mut next = (**self.sessions_by_local_index.load()).clone();
        mutate(&mut next);
        self.sessions_by_local_index.store(Arc::new(next));
    }

    /// Long-lived session/timer state for a peer (NOT its config).
    /// Slow-path callers that need the operator-facing config tuple use
    /// `peer_config` / `peer_entry` instead (#2836).
    pub(in crate::afxdp::wg) fn peer_arc(&self, pubkey: &[u8; 32]) -> Option<Arc<Peer>> {
        let table = self.load_table();
        let idx = *table.peer_index_by_pubkey.get(pubkey)?;
        table.peers.get(idx as usize).map(|e| e.peer.clone())
    }

    /// The immutable per-snapshot config bundle for a peer (#2836).
    /// Slow path: handshake PSK selection, the keepalive timer pass.
    pub(in crate::afxdp::wg) fn peer_config(&self, pubkey: &[u8; 32]) -> Option<Arc<PeerConfig>> {
        let table = self.load_table();
        let idx = *table.peer_index_by_pubkey.get(pubkey)?;
        table.peers.get(idx as usize).map(|e| e.config.clone())
    }

    /// Both the long-lived `Peer` and its immutable per-snapshot
    /// `PeerConfig`, taken from ONE `load` so the timer pass reads the
    /// peer's timer atomics and its config (keepalive) from the SAME
    /// atomic snapshot rather than two racing loads (#2836).
    pub(in crate::afxdp::wg) fn peer_entry(
        &self,
        pubkey: &[u8; 32],
    ) -> Option<(Arc<Peer>, Arc<PeerConfig>)> {
        let table = self.load_table();
        let idx = *table.peer_index_by_pubkey.get(pubkey)?;
        let entry = table.peers.get(idx as usize)?;
        Some((entry.peer.clone(), entry.config.clone()))
    }

    /// Install a freshly-completed transport session on a peer and
    /// register it for inbound demux. Called from the slow-path
    /// handshake-complete code.
    ///
    /// Returns `Err(InstallSessionError::LocalIndexCollision)` if the
    /// caller's chosen `local_index` is already in the demux map for
    /// any live session — regardless of which peer owns the existing
    /// entry. WG local indices must be globally unique across every
    /// live (current, previous) session this engine owns; same-peer
    /// rekey collisions are just as fatal as cross-peer collisions
    /// because rotation moves the existing current into `previous`,
    /// and the demux map can only carry one entry per index. The
    /// slow-path installer must retry handshake completion with a
    /// fresh receiver_index when this fires.
    #[cfg(test)]
    pub(crate) fn install_session(
        &self,
        pubkey: &[u8; 32],
        session: Arc<WgSession>,
    ) -> Result<(), InstallSessionError> {
        // Serialize session installs with reconcile to avoid the
        // stale-Arc orphaning race:
        //   1) install loads `peer` from old snapshot
        //   2) reconcile removes that peer and publishes new snapshot
        //   3) install inserts demux entry against orphan peer Arc
        // Without serialization, that orphan demux entry can survive
        // future reconciles because the peer pubkey no longer exists
        // in published tables. This is slow path, so mutex cost is
        // acceptable and keeps install/reconcile linearizable.
        let _reconcile_guard = self
            .reconcile_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        self.install_session_locked(pubkey, session)
    }

    /// Lock-free core of `install_session`: the caller MUST already hold
    /// `reconcile_lock`. Exposed (module-private) so the handshake
    /// completion path can hold `reconcile_lock` across the take-state →
    /// snow-read → install critical section without re-entering the
    /// non-reentrant mutex (which would deadlock). See `consume_response`.
    pub(in crate::afxdp::wg) fn install_session_locked(
        &self,
        pubkey: &[u8; 32],
        session: Arc<WgSession>,
    ) -> Result<(), InstallSessionError> {
        let Some(peer) = self.peer_arc(pubkey) else {
            return Err(InstallSessionError::UnknownPeer);
        };
        // Refuse ANY same-key collision in the demux map. Local
        // indices must be unique across every live session this
        // engine owns — same-peer collisions are just as fatal as
        // cross-peer ones because rotation moves the existing
        // current session into `previous`, and inbound packets that
        // still address the previous session would demux to the new
        // session, fail AEAD, and silently drop. The slow-path
        // session installer is responsible for picking a fresh
        // `local_index` (the 32-bit random allocator already does
        // this trivially in expectation; a collision means the
        // caller must regenerate and retry).
        //
        // After the demux insert, install_new_session() routes the new
        // session into `current` (initiator) or `next` (responder) per
        // the 3-slot lifecycle and returns whichever session(s) fall out
        // of the slots. Those evicted sessions MUST then be removed from
        // the demux map, and because the new session's local_index is
        // now unique by construction, the removes cannot accidentally
        // evict the entry we just inserted. The single-locked-region
        // pattern keeps the (demux, current, previous, next) tuple
        // visible together to any subsequent decap.
        let new_local_index = session.local_index;
        if self
            .sessions_by_local_index
            .load()
            .contains_key(&new_local_index)
        {
            return Err(InstallSessionError::LocalIndexCollision);
        }
        // Publish the new session into the lock-free demux table BEFORE
        // rotating it into `peer.current`/`next`, so any inbound reply on
        // `new_local_index` is immediately demuxable. Then drain any evicted
        // prior keypair(s) from the demux snapshot.
        self.update_sessions_locked(|by_index| {
            by_index.insert(new_local_index, session.clone());
        });
        let evicted = peer.install_new_session(session);
        if !evicted.is_empty() {
            self.update_sessions_locked(|by_index| {
                for old in &evicted {
                    debug_assert_ne!(old.local_index, new_local_index);
                    by_index.remove(&old.local_index);
                }
            });
        }
        Ok(())
    }

    /// #19578: constant-time check whether this engine already holds `candidate`
    /// as its local static private key so idempotent re-claims preserve live
    /// sessions and replay windows instead of destroying the engine.
    pub(crate) fn local_private_key_matches(&self, candidate: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.local_private_key.iter().zip(candidate.iter()) {
            diff |= a ^ b;
        }
        std::hint::black_box(diff) == 0
    }

    /// #19578: lock-free check whether `local_index` is already registered for
    /// `pubkey` in the demux table (allows idempotent peer sync without
    /// hitting `LocalIndexCollision`).
    pub(crate) fn peer_has_local_index(&self, pubkey: &[u8; 32], local_index: u32) -> bool {
        self.sessions_by_local_index
            .load()
            .get(&local_index)
            .is_some_and(|s| s.peer_pubkey == *pubkey)
    }

    /// #19578: lock-free pre-check whether `local_index` is currently owned by
    /// a different peer in the demux table so `sync_peers` can fail closed
    /// before mutating `WgEngine`.
    pub(crate) fn has_foreign_local_index(&self, pubkey: &[u8; 32], local_index: u32) -> bool {
        self.sessions_by_local_index
            .load()
            .get(&local_index)
            .is_some_and(|s| s.peer_pubkey != *pubkey)
    }

    /// #19578/#19626: lock-free check whether `pubkey` currently has a usable,
    /// non-expired transport session (either Noise-negotiated or pre-seeded).
    pub(crate) fn peer_has_active_session(&self, pubkey: &[u8; 32]) -> bool {
        self.peer_has_usable_session(pubkey, self.now_ns())
    }

    /// #19592: shared fast-path keypair install hook (ready for Tailscale
    /// #19578 and external Noise/key-exchange drivers). Installs a direct
    /// pre-expanded `ring` SIMD `WgSession` into the lock-free `ArcSwap` demux
    /// map and the peer's 3-slot keypair lifecycle.
    #[allow(dead_code)] // #19592: shared fast-path keypair hook for Tailscale (#19578)
    pub(crate) fn install_raw_session(
        &self,
        pubkey: &[u8; 32],
        send_key: &[u8; 32],
        recv_key: &[u8; 32],
        local_index: u32,
        peer_index: u32,
        role: super::session::SessionRole,
    ) -> Result<Arc<WgSession>, InstallSessionError> {
        let _reconcile_guard = self
            .reconcile_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let session = Arc::new(WgSession::new_from_raw_keys(
            send_key,
            recv_key,
            local_index,
            peer_index,
            *pubkey,
            role,
            self.now_ns(),
        ));
        self.install_session_locked(pubkey, session.clone())?;
        Ok(session)
    }

    /// #19578 / #19592: install a pre-confirmed raw session usable immediately
    /// for TX on BOTH initiator and responder roles. For responder-role
    /// sessions, atomically promotes `next -> current` under `reconcile_lock`
    /// and evicts any displaced `previous` index from the demux snapshot so
    /// responder TX never fails with `EncapError::NoSession`.
    pub(crate) fn install_confirmed_raw_session(
        &self,
        pubkey: &[u8; 32],
        send_key: &[u8; 32],
        recv_key: &[u8; 32],
        local_index: u32,
        peer_index: u32,
        role: super::session::SessionRole,
    ) -> Result<Arc<WgSession>, InstallSessionError> {
        let _reconcile_guard = self
            .reconcile_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let session = Arc::new(WgSession::new_from_raw_keys(
            send_key,
            recv_key,
            local_index,
            peer_index,
            *pubkey,
            role,
            self.now_ns(),
        ));
        session.mark_confirmed();
        self.install_session_locked(pubkey, session.clone())?;
        if role == super::session::SessionRole::Responder {
            if let Some(peer) = self.peer_arc(pubkey) {
                if let Some(dropped_previous) = peer.promote_next(&session) {
                    self.update_sessions_locked(|by_index| {
                        by_index.remove(&dropped_previous.local_index);
                    });
                }
            }
        }
        Ok(session)
    }

    /// #3882 / #19592: promote a peer's pending `next` keypair to `current`
    /// when the just-authenticated inbound `session` IS that pending keypair.
    ///
    /// Fast path: lock-free `ArcSwapOption::load()` on `peer.next` (zero
    /// `RwLock`, zero refcount bump). Slow path (once per responder rekey):
    /// take `reconcile_lock`, slide next→current (old current→previous), and
    /// drop the evicted previous keypair from the demux snapshot.
    fn maybe_promote_next(&self, peer: &Peer, session: &Arc<WgSession>) {
        // Pre-check WITHOUT the reconcile lock — lock-free ArcSwapOption load.
        {
            let next = peer.next.load();
            match next.as_ref() {
                Some(n) if Arc::ptr_eq(n, session) => {}
                _ => return,
            }
        }
        let _guard = self
            .reconcile_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(dropped_previous) = peer.promote_next(session) {
            self.update_sessions_locked(|by_index| {
                by_index.remove(&dropped_previous.local_index);
            });
        }
    }

    /// Hot-path encap.
    ///
    /// `inner_ip` is the inner IP packet (starts at the IP header;
    /// no L2). `out` is the worker's preallocated scratch buffer;
    /// the WG transport record (header + ciphertext + tag) is
    /// written starting at `out[0]`. Outer L2/L3/L4 headers are
    /// the caller's responsibility (`outer.rs` builders).
    ///
    /// Test-only uncapped wrapper (#17212): production calls
    /// `try_encap_capped`.
    #[cfg(test)]
    pub(crate) fn try_encap(
        &self,
        peer_pubkey: &[u8; 32],
        inner_ip: &[u8],
        out: &mut [u8],
    ) -> Result<EncapOutcome, EncapError> {
        self.encap_inner(peer_pubkey, inner_ip, out, false, PADDED_PLAINTEXT_MAX)
    }

    /// Encap with the §5.4.6 pad capped at `inner_budget` (the outer-derived
    /// byte budget for the inner packet), matching Linux
    /// `calculate_skb_padding` / wireguard-go `calculatePaddingSize`
    /// (#16499). When `inner_budget` is at or below the engine ceiling
    /// (`WG_ENGINE_MAX_INNER_MTU` = 4096), a full-budget inner packet
    /// emits exactly at budget instead of up to 15 bytes over the outer
    /// MTU. A larger outer-derived budget cannot be fully encapped because
    /// the engine rejects inner packets above its ceiling. The cap never
    /// truncates payload (see `padded_len_capped`).
    pub(crate) fn try_encap_capped(
        &self,
        peer_pubkey: &[u8; 32],
        inner_ip: &[u8],
        out: &mut [u8],
        inner_budget: usize,
    ) -> Result<EncapOutcome, EncapError> {
        self.encap_inner(peer_pubkey, inner_ip, out, false, inner_budget)
    }

    /// #1888 S5: build an authenticated EMPTY transport record — a WG
    /// keepalive (pad_to_16(0) == 0, so the record is header + tag =
    /// 32 bytes). Keepalives consume a tx counter and obey the same
    /// T3 / REJECT_AFTER_MESSAGES / confirmed gates as data, but do
    /// NOT count as `encap_packets` (the caller attributes them to
    /// `keepalives_tx_passive` / `keepalives_tx_persistent`) and do
    /// NOT arm the T7 no-reply detector (a keepalive is not data).
    pub(crate) fn create_keepalive(
        &self,
        peer_pubkey: &[u8; 32],
        out: &mut [u8],
    ) -> Result<EncapOutcome, EncapError> {
        self.encap_inner(peer_pubkey, &[], out, true, PADDED_PLAINTEXT_MAX)
    }

    fn encap_inner(
        &self,
        peer_pubkey: &[u8; 32],
        inner_ip: &[u8],
        out: &mut [u8],
        is_keepalive: bool,
        inner_budget: usize,
    ) -> Result<EncapOutcome, EncapError> {
        // Cryptokey-routing safety: the forwarding decision tells
        // us which peer to encrypt to. We do NOT consult
        // AllowedIPs to pick a peer on egress.
        // #19592: borrow `&Peer` and `&WgSession` directly through ArcSwap
        // guards — ZERO RwLock acquisitions and ZERO Arc refcount bounces.
        let table = self.table.load();
        let peer = table
            .peer_index_by_pubkey
            .get(peer_pubkey)
            .and_then(|&idx| table.peers.get(idx as usize))
            .map(|e| &e.peer)
            .ok_or_else(|| self.counters.count_encap_err(EncapError::UnknownPeer))?;
        let session_guard = peer.current.load();
        let Some(session) = session_guard.as_ref() else {
            WgCounters::bump(&self.counters.encap_drops_no_session);
            return Err(EncapError::NoSession);
        };
        if !session.is_confirmed() {
            WgCounters::bump(&self.counters.encap_drops_unconfirmed);
            return Err(EncapError::NoSession);
        }

        // #1888 S5: time-based gates, evaluated BEFORE any observable
        // side effect (counter consume, header write).
        let now_ns = self.now_ns();
        let age_ns = now_ns.saturating_sub(session.created_ns);
        if session.expired_at(now_ns) {
            WgCounters::bump(&self.counters.encap_drops_expired);
            peer.rekey_request_pending
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(EncapError::NoSession);
        }
        if session.role == super::session::SessionRole::Initiator
            && age_ns >= super::session::REKEY_AFTER_TIME_NS
        {
            peer.rekey_request_pending
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }

        let padded_len = padded_len_capped(inner_ip.len(), inner_budget);
        let required = WG_DATA_HEADER_LEN + padded_len + POLY1305_TAG_LEN;
        if out.len() < required {
            return Err(self.counters.count_encap_err(EncapError::BufferTooSmall));
        }
        if padded_len > PADDED_PLAINTEXT_MAX {
            return Err(self.counters.count_encap_err(EncapError::BufferTooSmall));
        }
        let counter = session
            .next_tx_counter()
            .ok_or_else(|| self.counters.count_encap_err(EncapError::RekeyRequired))?;
        let _ = encode_data_header(out, session.peer_index, counter)
            .ok_or_else(|| self.counters.count_encap_err(EncapError::BufferTooSmall))?;
        let (_hdr, payload) = out.split_at_mut(WG_DATA_HEADER_LEN);
        let n = session
            .encrypt_payload(counter, inner_ip, padded_len, payload)
            .map_err(|_| self.counters.count_encap_err(EncapError::CryptoFailed))?;
        Ok(EncapOutcome {
            len: WG_DATA_HEADER_LEN + n,
            receiver_index: session.peer_index,
            counter,
            is_keepalive,
            inner_len: inner_ip.len(),
        })
    }

    /// #19592: batched hot-path encap for a burst of inner IP packets bound
    /// for one peer. Performs ONE `PeerTable` load, ONE `peer.current` load,
    /// ONE `now_ns()` check, and ONE atomic `reserve_tx_counter_batch(n)`
    /// (`LOCK XADD`), then seals each packet directly into its corresponding
    /// output slice via single-copy SIMD ChaCha20-Poly1305.
    ///
    /// All packet sizes and output buffers are validated BEFORE reserving
    /// nonces, so an invalid batch leaves the session's `tx_counter` untouched.
    #[allow(dead_code)] // #19592: shared batched TX fast-path hook for worker bursts & Tailscale (#19578)
    pub(crate) fn try_encap_batch_into(
        &self,
        peer_pubkey: &[u8; 32],
        packets: &[&[u8]],
        outs: &mut [&mut [u8]],
        inner_budget: usize,
        outcomes: &mut [EncapOutcome],
    ) -> Result<usize, EncapError> {
        let count = packets.len();
        if count == 0 {
            return Ok(0);
        }
        if outs.len() < count || outcomes.len() < count {
            return Err(self.counters.count_encap_err(EncapError::BufferTooSmall));
        }
        let table = self.table.load();
        let peer = table
            .peer_index_by_pubkey
            .get(peer_pubkey)
            .and_then(|&idx| table.peers.get(idx as usize))
            .map(|e| &e.peer)
            .ok_or_else(|| self.counters.count_encap_err(EncapError::UnknownPeer))?;
        let session_guard = peer.current.load();
        let Some(session) = session_guard.as_ref() else {
            WgCounters::bump(&self.counters.encap_drops_no_session);
            return Err(EncapError::NoSession);
        };
        if !session.is_confirmed() {
            WgCounters::bump(&self.counters.encap_drops_unconfirmed);
            return Err(EncapError::NoSession);
        }
        let now_ns = self.now_ns();
        let age_ns = now_ns.saturating_sub(session.created_ns);
        if session.expired_at(now_ns) {
            WgCounters::bump(&self.counters.encap_drops_expired);
            peer.rekey_request_pending
                .store(true, std::sync::atomic::Ordering::Relaxed);
            return Err(EncapError::NoSession);
        }
        if session.role == super::session::SessionRole::Initiator
            && age_ns >= super::session::REKEY_AFTER_TIME_NS
        {
            peer.rekey_request_pending
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
        // Validate every packet and output buffer before reserving any nonces.
        for i in 0..count {
            let padded_len = padded_len_capped(packets[i].len(), inner_budget);
            let required = WG_DATA_HEADER_LEN + padded_len + POLY1305_TAG_LEN;
            if padded_len > PADDED_PLAINTEXT_MAX || outs[i].len() < required {
                return Err(self.counters.count_encap_err(EncapError::BufferTooSmall));
            }
        }
        let base_counter = session
            .reserve_tx_counter_batch(count as u64)
            .ok_or_else(|| self.counters.count_encap_err(EncapError::RekeyRequired))?;
        for i in 0..count {
            let inner_ip = packets[i];
            let padded_len = padded_len_capped(inner_ip.len(), inner_budget);
            let counter = base_counter + i as u64;
            let out = &mut outs[i];
            let _ = encode_data_header(out, session.peer_index, counter)
                .ok_or_else(|| self.counters.count_encap_err(EncapError::BufferTooSmall))?;
            let (_hdr, payload) = out.split_at_mut(WG_DATA_HEADER_LEN);
            let n = session
                .encrypt_payload(counter, inner_ip, padded_len, payload)
                .map_err(|_| self.counters.count_encap_err(EncapError::CryptoFailed))?;
            outcomes[i] = EncapOutcome {
                len: WG_DATA_HEADER_LEN + n,
                receiver_index: session.peer_index,
                counter,
                is_keepalive: inner_ip.is_empty(),
                inner_len: inner_ip.len(),
            };
        }
        Ok(count)
    }

    /// Commit send-side effects after the caller successfully hands the
    /// encrypted record to its transport (#13667): a control-socket send
    /// succeeds or the data TX pipeline admits the frame. Merely building
    /// ciphertext does not establish either boundary; outer-header, route, or
    /// queue admission may still fail.
    pub(crate) fn note_encap_sent(&self, peer_pubkey: &[u8; 32], outcome: EncapOutcome) {
        let Some(peer) = self.peer_arc(peer_pubkey) else {
            return;
        };
        let now_ns = self.now_ns();
        if outcome.is_keepalive {
            peer.note_authenticated_send(now_ns);
        } else {
            peer.note_data_send(now_ns);
            WgCounters::bump(&self.counters.encap_packets);
            self.counters.encap_bytes.fetch_add(
                outcome.inner_len as u64,
                std::sync::atomic::Ordering::Relaxed,
            );
        }
    }

    /// #19529 / #19592: lock-free check whether `receiver_index` names a live
    /// (non-expired) session on this engine.
    #[inline]
    pub(crate) fn has_live_session(&self, receiver_index: u32) -> bool {
        let now_ns = self.now_ns();
        self.sessions_by_local_index
            .load()
            .get(&receiver_index)
            .is_some_and(|session| !session.expired_at(now_ns))
    }

    /// Hot-path decap (#19592: zero `RwLock` acquisitions, zero per-packet
    /// `Arc` refcount bounces, zero pre-AEAD `Mutex` acquisitions, and single
    /// post-AEAD replay lock over the 131,008-counter window).
    ///
    /// Defers `now_ns()` until after session demux + `ShortRecord` check and
    /// defers `table.load()` until post-AEAD (matching `try_decap_in_place`) so
    /// unauthenticated UDP floods never pay vDSO clock or peer-table loads.
    pub(crate) fn try_decap(
        &self,
        wg_record: &[u8],
        out: &mut [u8],
    ) -> Result<DecapOutcome, DecapError> {
        let hdr = parse_data_header(wg_record)
            .ok_or_else(|| self.counters.count_decap_err(DecapError::MalformedHeader))?;
        if hdr.counter >= REJECT_AFTER_MESSAGES {
            return Err(self
                .counters
                .count_decap_err(DecapError::CounterRejectAfterMessages));
        }
        let sessions = self.sessions_by_local_index.load();
        let session = sessions
            .get(&hdr.receiver_index)
            .ok_or_else(|| self.counters.count_decap_err(DecapError::UnknownSession))?;
        if hdr.ciphertext.len() < POLY1305_TAG_LEN {
            return Err(self.counters.count_decap_err(DecapError::ShortRecord));
        }
        let now_ns = self.now_ns();
        if session.expired_at(now_ns) {
            return Err(self.counters.count_decap_err(DecapError::Expired));
        }
        let plaintext_len_max = hdr.ciphertext.len() - POLY1305_TAG_LEN;
        if out.len() < plaintext_len_max {
            return Err(self.counters.count_decap_err(DecapError::BufferTooSmall));
        }
        if session.definitely_out_of_window(hdr.counter) {
            return Err(self.counters.count_decap_err(DecapError::ReplayOutOfWindow));
        }
        let n = match session.decrypt_payload(hdr.counter, hdr.ciphertext, out) {
            Ok(n) => n,
            Err(_) => {
                out[..plaintext_len_max].zeroize();
                return Err(self.counters.count_decap_err(DecapError::CryptoFailed));
            }
        };
        let table = self.table.load();
        self.finish_decap_post_aead(session, &table, now_ns, hdr.counter, &mut out[..n])
    }

    /// #19592: batched hot-path decap over a worker RX burst. Loads the
    /// lock-free demux table, peer table, and clock ONCE for the entire burst.
    #[allow(dead_code)] // #19592: shared batched RX fast-path hook for worker bursts & Tailscale (#19578)
    pub(crate) fn try_decap_batch_into(
        &self,
        records: &[&[u8]],
        outs: &mut [&mut [u8]],
        results: &mut [Result<DecapOutcome, DecapError>],
    ) -> usize {
        let count = records.len().min(outs.len()).min(results.len());
        if count == 0 {
            return 0;
        }
        let sessions = self.sessions_by_local_index.load();
        let table = self.table.load();
        let now_ns = self.now_ns();
        for i in 0..count {
            results[i] = self.decap_with_snapshots(&sessions, &table, now_ns, records[i], outs[i]);
        }
        count
    }

    /// #19592: zero-copy in-place decap for host/zero-TUN AF_XDP fast paths
    /// and Tailscale (#19578). On `Ok(outcome)`, the authenticated unpadded
    /// inner IP packet lives at
    /// `wg_record[WG_DATA_HEADER_LEN..WG_DATA_HEADER_LEN + outcome.len]`.
    /// On any post-AEAD error, the payload slice is zeroized before returning.
    #[allow(dead_code)] // #19592: shared zero-copy decap hook for zero-TUN host path & Tailscale (#19578)
    pub(crate) fn try_decap_in_place(
        &self,
        wg_record: &mut [u8],
    ) -> Result<DecapOutcome, DecapError> {
        let (receiver_index, counter, ciphertext_len) = {
            let hdr = parse_data_header(wg_record)
                .ok_or_else(|| self.counters.count_decap_err(DecapError::MalformedHeader))?;
            (hdr.receiver_index, hdr.counter, hdr.ciphertext.len())
        };
        if counter >= REJECT_AFTER_MESSAGES {
            return Err(self
                .counters
                .count_decap_err(DecapError::CounterRejectAfterMessages));
        }
        let sessions = self.sessions_by_local_index.load();
        let session = sessions
            .get(&receiver_index)
            .ok_or_else(|| self.counters.count_decap_err(DecapError::UnknownSession))?;
        if ciphertext_len < POLY1305_TAG_LEN {
            return Err(self.counters.count_decap_err(DecapError::ShortRecord));
        }
        let now_ns = self.now_ns();
        if session.expired_at(now_ns) {
            return Err(self.counters.count_decap_err(DecapError::Expired));
        }
        if session.definitely_out_of_window(counter) {
            return Err(self.counters.count_decap_err(DecapError::ReplayOutOfWindow));
        }
        let payload = &mut wg_record[WG_DATA_HEADER_LEN..];
        let n = match session.decrypt_payload_in_place(counter, payload) {
            Ok(n) => n,
            Err(_) => {
                payload.zeroize();
                return Err(self.counters.count_decap_err(DecapError::CryptoFailed));
            }
        };
        let table = self.table.load();
        self.finish_decap_post_aead(session, &table, now_ns, counter, &mut payload[..n])
    }

    #[allow(dead_code)] // #19592: called by batched try_decap_batch_into
    #[inline]
    fn decap_with_snapshots(
        &self,
        sessions: &FxHashMap<u32, Arc<WgSession>>,
        table: &PeerTable,
        now_ns: u64,
        wg_record: &[u8],
        out: &mut [u8],
    ) -> Result<DecapOutcome, DecapError> {
        let hdr = parse_data_header(wg_record)
            .ok_or_else(|| self.counters.count_decap_err(DecapError::MalformedHeader))?;
        if hdr.counter >= REJECT_AFTER_MESSAGES {
            return Err(self
                .counters
                .count_decap_err(DecapError::CounterRejectAfterMessages));
        }
        let session = sessions
            .get(&hdr.receiver_index)
            .ok_or_else(|| self.counters.count_decap_err(DecapError::UnknownSession))?;
        if hdr.ciphertext.len() < POLY1305_TAG_LEN {
            return Err(self.counters.count_decap_err(DecapError::ShortRecord));
        }
        if session.expired_at(now_ns) {
            return Err(self.counters.count_decap_err(DecapError::Expired));
        }
        let plaintext_len_max = hdr.ciphertext.len() - POLY1305_TAG_LEN;
        if out.len() < plaintext_len_max {
            return Err(self.counters.count_decap_err(DecapError::BufferTooSmall));
        }
        // #19592: lock-free atomic precheck against `highest_counter` — zero
        // Mutex acquisitions before AEAD.
        if session.definitely_out_of_window(hdr.counter) {
            return Err(self.counters.count_decap_err(DecapError::ReplayOutOfWindow));
        }
        let n = match session.decrypt_payload(hdr.counter, hdr.ciphertext, out) {
            Ok(n) => n,
            Err(_) => {
                out[..plaintext_len_max].zeroize();
                return Err(self.counters.count_decap_err(DecapError::CryptoFailed));
            }
        };
        self.finish_decap_post_aead(session, table, now_ns, hdr.counter, &mut out[..n])
    }

    #[inline]
    fn finish_decap_post_aead(
        &self,
        session: &Arc<WgSession>,
        table: &PeerTable,
        now_ns: u64,
        counter: u64,
        plaintext: &mut [u8],
    ) -> Result<DecapOutcome, DecapError> {
        let n = plaintext.len();
        session.mark_confirmed();
        let peer_entry = table
            .peer_index_by_pubkey
            .get(&session.peer_pubkey)
            .copied()
            .and_then(|idx| table.peers.get(idx as usize).map(|e| (idx, &e.peer)));
        if let Some((_, peer)) = peer_entry {
            self.maybe_promote_next(peer, session);
        }
        // Single post-AEAD replay lock over the 131,008-counter RFC 6479 ring.
        // Replayed packets fail HERE — before activity stamps, before
        // Keepalive/MalformedInner attribution, and before returning Ok — so a
        // replayed packet can NEVER roam a peer's endpoint.
        match session.check_and_update_replay(counter) {
            ReplayDecision::Accept => {}
            ReplayDecision::Repeat => {
                plaintext.zeroize();
                return Err(self.counters.count_decap_err(DecapError::ReplayDuplicate));
            }
            ReplayDecision::OutOfWindow => {
                plaintext.zeroize();
                return Err(self.counters.count_decap_err(DecapError::ReplayOutOfWindow));
            }
        }
        if let Some((_, peer)) = peer_entry {
            if n == 0 {
                peer.note_authenticated_recv(now_ns);
            } else {
                peer.note_data_recv(now_ns);
            }
            if session.role == super::session::SessionRole::Initiator
                && now_ns.saturating_sub(session.created_ns)
                    >= super::session::RECV_REKEY_HORIZON_NS
            {
                peer.rekey_request_pending
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        if n == 0 {
            return Err(self
                .counters
                .count_decap_err(DecapError::Keepalive(session.peer_pubkey)));
        }
        let outcome = (|| -> Result<usize, DecapError> {
            let inner_src =
                inner_src_ip(plaintext).ok_or(DecapError::MalformedInner(session.peer_pubkey))?;
            let (peer_idx, _) = peer_entry.ok_or(DecapError::UnknownSession)?;
            if !table.allowed_ips.matches_for_peer(inner_src, peer_idx) {
                return Err(DecapError::AllowedIpsViolation);
            }
            inner_ip_len_after_decap(plaintext)
                .ok_or(DecapError::MalformedInner(session.peer_pubkey))
        })();
        match outcome {
            Ok(inner_len) => {
                debug_assert!(inner_len <= n);
                WgCounters::bump(&self.counters.decap_packets);
                self.counters
                    .decap_bytes
                    .fetch_add(inner_len as u64, std::sync::atomic::Ordering::Relaxed);
                Ok(DecapOutcome {
                    len: inner_len,
                    peer_pubkey: session.peer_pubkey,
                })
            }
            Err(e) => {
                plaintext.zeroize();
                Err(self.counters.count_decap_err(e))
            }
        }
    }

    /// Build a snow `HandshakeState` configured as the initiator
    /// toward `peer_pubkey`. The caller drives the handshake to
    /// completion (write init, read response) and then uses
    /// `into_stateless_transport_mode` to obtain the
    /// `StatelessTransportState` that `install_session` wraps.
    ///
    /// Slow path only.
    pub(crate) fn build_initiator_handshake(
        &self,
        peer_pubkey: &[u8; 32],
    ) -> Result<HandshakeState, snow::Error> {
        self.build_initiator_handshake_with_ephemeral(peer_pubkey, None)
    }

    /// Test seam for #9918 F-146 deterministic vectors: same production
    /// pattern/prologue/key-role/PSK wiring as [`Self::build_initiator_handshake`],
    /// but with a fixed ephemeral via snow's
    /// `fixed_ephemeral_key_for_testing_only` (a `#[doc(hidden)]` unstable
    /// test API — pinned knowingly, test-only). Vectors driven through this
    /// cover what ships; a prologue/pattern/PSK regression in production
    /// fails them.
    #[cfg(test)]
    pub(crate) fn build_initiator_handshake_with_fixed_for_test(
        &self,
        peer_pubkey: &[u8; 32],
        e_fixed: &[u8],
    ) -> Result<HandshakeState, snow::Error> {
        self.build_initiator_handshake_with_ephemeral(peer_pubkey, Some(e_fixed))
    }

    fn build_initiator_handshake_with_ephemeral(
        &self,
        peer_pubkey: &[u8; 32],
        e_fixed: Option<&[u8]>,
    ) -> Result<HandshakeState, snow::Error> {
        // `.prologue(WG_PROTOCOL_ID_BYTES)` is mandatory for wire
        // interoperability with kernel WireGuard and wireguard-go. The
        // WG protocol mixes the ASCII identifier
        // "WireGuard v1 zx2c4 Jason@zx2c4.com" into the initial Noise
        // hash. Omitting the prologue produces a "WireGuard-shaped"
        // transcript that no real peer will authenticate. Codex final
        // pre-merge review caught this after nine prior review rounds
        // missed it; see WG_PROTOCOL_ID_BYTES doc in mod.rs.
        //
        // #1434 B2: the initiator knows the peer at build time, so it
        // sets that peer's PSK directly. `WG_ZERO_PSK` (no configured
        // PSK) reproduces the pre-#1434 behavior bit-for-bit.
        let psk = self
            .peer_config(peer_pubkey)
            .map(|c| c.preshared_key())
            .unwrap_or(WG_ZERO_PSK);
        let builder = super::crypto::wg_snow_builder(WG_NOISE_PATTERN)?
            .prologue(WG_PROTOCOL_ID_BYTES)?
            .local_private_key(self.local_private_key.as_slice())?
            .remote_public_key(peer_pubkey)?
            .psk(2, &psk)?;
        let builder = match e_fixed {
            Some(e) => builder.fixed_ephemeral_key_for_testing_only(e),
            None => builder,
        };
        builder.build_initiator()
    }

    /// Build a snow `HandshakeState` configured as the responder.
    /// Slow path only.
    ///
    /// TODO(#1499 r4 / responder-peer-id): the integration layer
    /// needs a thin helper that (a) builds this responder state,
    /// (b) reads the init message, (c) calls
    /// `HandshakeState::get_remote_static` to learn which peer sent
    /// the init, and (d) looks up the peer in the engine table.
    /// snow already supports step (c); we just haven't surfaced a
    /// convenience API yet. Adding it here would couple the engine
    /// to the snow message-bytes parser which is integration-layer
    /// concern. Tracked for the integration PR.
    pub(crate) fn build_responder_handshake(&self) -> Result<HandshakeState, snow::Error> {
        self.build_responder_handshake_with_ephemeral(None)
    }

    /// Test seam for #9918 F-146 (see the initiator seam above).
    #[cfg(test)]
    pub(crate) fn build_responder_handshake_with_fixed_for_test(
        &self,
        e_fixed: &[u8],
    ) -> Result<HandshakeState, snow::Error> {
        self.build_responder_handshake_with_ephemeral(Some(e_fixed))
    }

    fn build_responder_handshake_with_ephemeral(
        &self,
        e_fixed: Option<&[u8]>,
    ) -> Result<HandshakeState, snow::Error> {
        // See `build_initiator_handshake` for the prologue rationale.
        // Both sides must mix the same identifier into the Noise
        // initial hash or the transcripts diverge from byte one.
        let builder = super::crypto::wg_snow_builder(WG_NOISE_PATTERN)?
            .prologue(WG_PROTOCOL_ID_BYTES)?
            .local_private_key(self.local_private_key.as_slice())?
            .psk(2, &WG_ZERO_PSK)?;
        let builder = match e_fixed {
            Some(e) => builder.fixed_ephemeral_key_for_testing_only(e),
            None => builder,
        };
        builder.build_responder()
    }
}

/// Read the inner-IP packet's total length from its own header, so
/// the caller of `try_decap` receives the un-padded inner-IP packet
/// length (not the §5.4.6 padded plaintext length that snow
/// authenticated). The decrypted plaintext is `padded_inner_ip ||
/// zeros_up_to_16_byte_multiple`; trimming to the on-the-wire
/// inner-IP length here means downstream consumers never see WG's
/// padding bytes.
///
/// Returns `None` if:
///   - the buffer is too short for an IPv4/IPv6 header,
///   - the IP `version` nibble is something other than 4 or 6,
///   - the header-declared length exceeds the decrypted buffer
///     (the sender lied or the AEAD verified a malformed packet —
///     either way, drop).
fn inner_ip_len_after_decap(pkt: &[u8]) -> Option<usize> {
    let version = pkt.first()? >> 4;
    let claimed = match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            // RFC 791: IHL is the IP header length in 32-bit words.
            // Valid values are 5..=15 (20..=60 bytes of header). An
            // IHL < 5 means there isn't even room for the fixed IPv4
            // header. Copilot inline review: an AEAD-authenticated
            // payload with a bogus IHL would otherwise let
            // `total_length` claim a value < ihl*4 and `DecapOutcome
            // .len` could be < 20 — a downstream parser that
            // assumes "len >= 20 ⇒ valid IPv4 header" would
            // mis-interpret the bytes. Reject these here so the
            // post-decap consumer never sees a structurally bogus
            // inner header.
            let ihl = (pkt[0] & 0x0f) as usize;
            if ihl < 5 {
                return None;
            }
            let header_len = ihl * 4;
            let total_length = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_length < header_len {
                return None;
            }
            total_length
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            // IPv6 header fixed at 40; payload_length is bytes 4..6.
            40 + u16::from_be_bytes([pkt[4], pkt[5]]) as usize
        }
        _ => return None,
    };
    // The claimed length must fit inside the AEAD-validated plaintext.
    // `pkt` is the snow `read_message` output (ciphertext_len - 16 tag),
    // so this bound rejects an inner header whose declared length lies
    // about how many bytes were actually decrypted — the only real
    // length invariant on the decap side (#2910).
    if claimed > pkt.len() {
        return None;
    }
    // WG §5.4.6 trailing padding: the protocol is length-driven on
    // receive. The receiver reads the inner-IP length and discards the
    // remainder; it does NOT validate the padding bytes. The AEAD tag
    // already authenticates the entire plaintext (including any
    // padding), so non-zero padding cannot be forged by an attacker —
    // rejecting it buys no security but breaks interop with peers whose
    // padding is not all-zero (kernel WireGuard / wireguard-go do not
    // require zero padding; a peer may randomize it for traffic-analysis
    // resistance). Truncate to `claimed` and deliver; the pad bytes
    // after it are dropped, never forwarded (#2910 / agy-review-053).
    Some(claimed)
}

/// Extract the source IP from the front of an inner-IP packet.
/// Used for the AllowedIPs receive-side gate. Returns `None` for
/// unsupported / malformed inputs.
fn inner_src_ip(pkt: &[u8]) -> Option<IpAddr> {
    let version = pkt.first()? >> 4;
    match version {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            Some(IpAddr::V4(Ipv4Addr::new(
                pkt[12], pkt[13], pkt[14], pkt[15],
            )))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&pkt[8..24]);
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod engine_internal_tests;
