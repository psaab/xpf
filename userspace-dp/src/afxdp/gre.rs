use super::*;

pub(in crate::afxdp) const GRE_FLAG_CHECKSUM: u16 = 0x8000;
const GRE_FLAG_ROUTING: u16 = 0x4000;
pub(in crate::afxdp) const GRE_FLAG_KEY: u16 = 0x2000;
pub(in crate::afxdp) const GRE_FLAG_SEQUENCE: u16 = 0x1000;
const GRE_VERSION_MASK: u16 = 0x0007;
/// RFC 2784 §2.2 marks the legacy Strict Source Route and Recursion Control
/// fields reserved; unlike RFC 2784 §2.3 bits 6–12, they are not must-ignore.
pub(in crate::afxdp) const GRE_UNSUPPORTED_LEGACY_FLAGS: u16 = 0x0c00;
const GRE_PROTO_IPV4: u16 = 0x0800;
const GRE_PROTO_IPV6: u16 = 0x86dd;

#[derive(Clone, Debug)]
pub(super) struct NativeGrePacket {
    pub(super) frame: Vec<u8>,
    pub(super) meta: UserspaceDpMeta,
}

fn parse_outer_addresses(frame: &[u8], meta: UserspaceDpMeta) -> Option<(IpAddr, IpAddr)> {
    let l3 = meta.l3_offset as usize;
    match meta.addr_family as i32 {
        libc::AF_INET => {
            let end = l3.checked_add(20)?;
            if end > frame.len() {
                return None;
            }
            Some((
                IpAddr::V4(Ipv4Addr::new(
                    frame[l3 + 12],
                    frame[l3 + 13],
                    frame[l3 + 14],
                    frame[l3 + 15],
                )),
                IpAddr::V4(Ipv4Addr::new(
                    frame[l3 + 16],
                    frame[l3 + 17],
                    frame[l3 + 18],
                    frame[l3 + 19],
                )),
            ))
        }
        libc::AF_INET6 => {
            let end = l3.checked_add(40)?;
            if end > frame.len() {
                return None;
            }
            Some((
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&frame[l3 + 8..l3 + 24]).ok()?,
                )),
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&frame[l3 + 24..l3 + 40]).ok()?,
                )),
            ))
        }
        _ => None,
    }
}

/// #2782: the byte slice over which a Checksum-Present GRE checksum is
/// computed — the GRE header through the end of the GRE payload. The
/// region is bounded by the OUTER IP length (IPv4 Total Length, IPv6
/// Payload Length) so trailing Ethernet min-frame padding is excluded:
/// the GRE checksum covers exactly the encapsulated octets, and folding
/// pad bytes in would spuriously fail valid frames. Returns `None` when
/// the outer header is truncated or its declared length lies outside the
/// captured frame (fail-closed — a truncated/lying header must not
/// over-read or pass an unvalidated frame).
/// #6748: the authoritative end of the OUTER IP datagram, in frame offsets.
///
/// IPv4 Total Length, or 40 + IPv6 Payload Length, both relative to
/// `meta.l3_offset`, and refused when the declaration runs past what was
/// actually captured. Nothing earlier in the path establishes this: `raw_frame`
/// is the AF_XDP descriptor length, `classify_metadata` validates
/// snapshot/config-gen/fib-gen/addr-family and performs no length validation at
/// all, and the XDP shim declares `tot_len`/`payload_len` in its header structs
/// but never reads either.
///
/// This computation used to live inside `gre_checksum_region` and be applied to
/// the CHECKSUM only. Its docstring said why — "so trailing Ethernet min-frame
/// padding is excluded" — while payload promotion was bounded by
/// `frame.len() - inner_offset` instead. The asymmetry is what made #6748 an
/// oversight rather than a design choice: checksummed GRE got an incidental
/// outer-length sanity check that non-checksummed GRE did not. Extracted here so
/// there is ONE notion of "outer end" for the checksum, the option-field skips
/// and the inner extraction, rather than a second, possibly divergent one.
pub(in crate::afxdp) fn outer_datagram_end(frame: &[u8], meta: UserspaceDpMeta) -> Option<usize> {
    let l3 = meta.l3_offset as usize;
    let end = match meta.addr_family as i32 {
        libc::AF_INET => {
            let total = u16::from_be_bytes([*frame.get(l3 + 2)?, *frame.get(l3 + 3)?]) as usize;
            l3.checked_add(total)?
        }
        libc::AF_INET6 => {
            let payload =
                u16::from_be_bytes([*frame.get(l3 + 4)?, *frame.get(l3 + 5)?]) as usize;
            l3.checked_add(40)?.checked_add(payload)?
        }
        _ => return None,
    };
    // A declaration longer than what we captured is refused rather than
    // clamped: clamping would silently accept a header that lies about its own
    // datagram, which is the same class of trust this function exists to remove.
    if end > frame.len() {
        return None;
    }
    Some(end)
}

fn gre_checksum_region<'a>(
    frame: &'a [u8],
    meta: UserspaceDpMeta,
    gre_offset: usize,
) -> Option<&'a [u8]> {
    let gre_region_end = outer_datagram_end(frame, meta)?;
    // The declared region must start at/after the GRE header.
    if gre_region_end < gre_offset {
        return None;
    }
    frame.get(gre_offset..gre_region_end)
}

/// #2315: count of GRE-decap frames DROPPED because the outer header
/// carried a CE mark over an inner packet that was Not-ECT — the
/// "illegal" RFC 6040 §4.2 combination (a congested router CE-marked a
/// packet whose endpoints never negotiated ECN). Surfaced via
/// `coordinator/status.rs` as
/// `xpf_userspace_gre_decap_ecn_illegal_drops_total`. A nonzero value
/// means a misbehaving/misconfigured tunnel ingress copied ECT onto the
/// outer for traffic the inner endpoints did not mark, then the path
/// congested. RFC 6040 mandates a drop here (the alternative — clearing
/// the bogus CE — would silently hide the protocol violation).
pub(in crate::afxdp) static GRE_DECAP_ECN_ILLEGAL_DROPS: AtomicU64 = AtomicU64::new(0);

/// #2317: count of WireGuard-decap inner packets DROPPED by the same
/// RFC 6040 §4.2 combine, for the WG path. Separate from the GRE
/// counter so the two tunnel families are independently observable.
/// Surfaced via `coordinator/status.rs` as
/// `xpf_userspace_wg_decap_ecn_illegal_drops_total`. The WG decap path
/// captures the outer ECN out-of-band (the kernel UDP socket strips the
/// outer IP header before userspace, so the bits arrive as `IP_RECVTOS`
/// / `IPV6_RECVTCLASS` ancillary data on `recvmsg` — see
/// `coordinator/wg_control/sock.rs`) and feeds it into the SAME
/// `apply_decap_ecn_combine` below. A nonzero value means a misbehaving
/// WG ingress / congested path CE-marked the outer of a Not-ECT inner.
pub(in crate::afxdp) static WG_DECAP_ECN_ILLEGAL_DROPS: AtomicU64 = AtomicU64::new(0);

/// #2331: count of native-GRE encap frames dropped because the fully
/// built outer datagram (outer IP + GRE header[+key] + inner packet)
/// exceeds the resolved local transport/egress MTU. GRE IPv4 outers copy
/// the inner DF bit by default or clear it when explicitly configured, but
/// the local link still cannot transmit an oversized frame. Surfaced via
/// `coordinator/status.rs` as
/// `xpf_userspace_gre_encap_df_oversize_drops_total`. A nonzero value
/// flags inner flows whose encapped size exceeds the local tunnel
/// transport MTU — most often a missing/too-high inner MSS clamp
/// (`native_gre_tcp_mss`) or a non-TCP inner (UDP/ICMP/ESP) with no
/// segmentation lever. This guard is intentionally PHYSICAL-only
/// (#16514): it compares against `tunnel_outer_mtu`, not the gr-
/// logical MTU — the logical MTU is enforced earlier by the PTB /
/// MSS-clamp / re-segmentation SSOT (`native_gre_inner_mtu`), and
/// this site only refuses outer frames the NIC cannot transmit.
///
/// PMTUD (ICMP Frag-Needed / PTB) signalling back to the inner source is
/// NOT generated at THIS site — it lives in the TX dispatcher
/// (`tx/dispatch/mod.rs`, #2330). For the case where a PTB is owed (the
/// inner is IPv4 DF or IPv6), the dispatcher's PRE-build
/// `post_transform_inner_mtu` decision fires first, builds the inner-source
/// PTB advertising the GRE inner MTU (the SAME `native_gre_inner_mtu` value
/// this guard's `tunnel_outer_mtu - outer_ip - gre` math reduces to), sets
/// `mtu_signalled`, and SKIPS the encap build — so this counter is NOT
/// bumped in that case (no double-drop / double-count). Since #10705 the
/// same pre-build decision converts the DF-clear oversize inner into a PTB
/// as well (forward-whole is not an option on a tunnel path — this guard
/// would refuse the frame), so this drop+bump now fires only when the PTB
/// itself was suppressed or unbuildable, or the inner MTU was unknown
/// (fail-open forward): the residual backstop, not the common case.
pub(in crate::afxdp) static GRE_ENCAP_DF_OVERSIZE_DROPS: AtomicU64 = AtomicU64::new(0);

/// #2782: count of native-GRE decap frames DROPPED because the
/// Checksum-Present (C) bit was set but the GRE checksum did not verify
/// (or the header/payload was too short to cover the checksummed
/// region). RFC 2784 §2.1 + RFC 2890: when C is set the 16-bit
/// Checksum field is the IP-style one's-complement checksum of the GRE
/// header AND the payload, computed with the Checksum field itself
/// zeroed; a 16-bit Reserved1 follows. A checksum-present peer (notably
/// a vSRX configured for GRE checksum) was previously blackholed
/// outright (`return None` before this field was even parsed) — an
/// uncounted, no-show-reason drop and a router-interop gap. We now skip
/// the 4-byte Checksum+Reserved1 field to locate the inner payload and
/// VALIDATE the checksum; a verified frame decaps normally, a corrupt
/// one is dropped HERE with a specific counter so the drop is
/// observable. Surfaced via `coordinator/status.rs` as
/// `xpf_userspace_gre_decap_checksum_invalid_drops_total`. A nonzero
/// value means a checksummed GRE peer is delivering frames the path
/// corrupted (or a header truncated past the checksum field).
pub(in crate::afxdp) static GRE_DECAP_CHECKSUM_INVALID_DROPS: AtomicU64 = AtomicU64::new(0);

/// Serialises the tests that OBSERVE `GRE_DECAP_CHECKSUM_INVALID_DROPS`.
///
/// #6891: the counter above is PROCESS-GLOBAL production state — it is read by
/// `coordinator::status` and exported as
/// `xpf_userspace_gre_decap_checksum_invalid_drops_total`. So it cannot be made
/// per-test (a `thread_local!` here would silently break the real counter);
/// the tests must be serialised against each other instead.
///
/// Two tests observe it and they race under a parallel `cargo test`:
/// `native_gre_decap_checksum_invalid_drops_and_counts` BUMPS it (it corrupts a
/// payload byte after sealing the checksum), while
/// `native_gre_decap_checksum_present_yields_inner_packet` asserts the counter
/// is UNCHANGED across a valid-checksum decap. Interleaved, the second reads the
/// first's increment and fails with `left: 1, right: 0`.
///
/// Measured at `021869e5f`: **29 of 30** parallel runs of
/// `cargo test --bins native_gre_decap_checksum` failed before this lock.
///
/// It stayed hidden because `make test-rust` pins `-- --test-threads=1`
/// (`Makefile`), adopted for the #6657 wedge — so the sanctioned gate is
/// structurally blind to it, and it only surfaces on a plain parallel
/// `cargo test`, which is exactly when a lane concludes "master is red".
///
/// **Any new test that can reach the `fetch_add` above must take this lock**,
/// including one that merely corrupts a GRE checksum incidentally.
///
/// Poison-tolerant (`into_inner`) so one failing test does not cascade into
/// every other holder reporting a lock error instead of its own assertion.
#[cfg(test)]
pub(in crate::afxdp) fn gre_checksum_counter_test_lock() -> std::sync::MutexGuard<'static, ()> {
    use std::sync::Mutex;
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// #6842: `unsupported_version_refusals` counts native-GRE frames REFUSED for
/// decap because the GRE version field was non-zero while the outer tuple named
/// a configured GRE tunnel endpoint.
///
/// GRE version is a *decap discriminator*, not a cosmetic field. RFC
/// 2784/2890 GRE is version 0. RFC 2637 (PPTP) "enhanced GRE" is
/// **version 1** and re-purposes the same 32 bits RFC 2890 defines as an
/// opaque Key:
///
/// ```text
///   RFC 2890 :  |            Key (32)                          |
///   RFC 2637 :  |  Payload Length (16)  |     Call ID (16)      |
/// ```
///
/// It also defines an Acknowledgment-Number field behind an `A` bit
/// (0x0080) that an RFC 2890 reader does not know about, so a
/// version-blind parse of a version-1 header lands the "inner packet"
/// pointer on attacker-chosen bytes. Refusing the frame at the version
/// check — BEFORE any Key read or offset arithmetic — is what keeps that
/// closed.
///
/// This is a REFUSAL, not a drop: `try_native_gre_decap_from_frame`
/// returns `None` and the frame continues on the ordinary
/// transit/host-inbound path. It is counted only when a GRE tunnel
/// endpoint is actually configured for the outer tuple, so ordinary
/// TRANSIT PPTP crossing the firewall — which is forwarded, not refused
/// — does not inflate it. Surfaced via `coordinator/status.rs` as
/// `xpf_userspace_gre_decap_unsupported_version_refusals_total`. A
/// nonzero value means a peer is offering PPTP/enhanced GRE to a
/// configured GRE tunnel endpoint; xpf has no PPTP ALG (see #6842) so
/// that traffic is not terminated here.
/// #10865: `pt_nibble_mismatch_refusals` separately counts configured GRE
/// endpoint refusals when the GRE Protocol Type disagrees with the inner IP
/// version nibble for the endpoint's matching outer tuple, key, and domain.
///
/// #8291: the cumulative store, reached through `ForwardingState` rather than a
/// process-global `static`.
///
/// `Clone` shares the inner `Arc`, exactly like `ZoneCounterStore` /
/// `FloodCounterStore` (#3651): cloning the forwarding state for a worker
/// publish and carrying it forward across config applies both keep the total
/// alive, and `forwarding_build::attach_carried_counters` does the carry at the
/// same call site as its two siblings so one cannot be dropped without the
/// others.
///
/// WHY THIS MOVED, since it is a production change made for test isolation and
/// a reader will reasonably ask. As a `static` it was one cell shared by every
/// test in the process, and `tests_gre_version_6842` asserts a THREE-ROW table
/// of which two rows are "must NOT count" — an UPPER bound, which a shared
/// global under concurrent writers cannot provide at all. The family failed 19
/// of 20 parallel runs. The alternatives were worse: a sink parameter on the
/// decap path (a hot-path precedent), an undetectable "only sound
/// single-threaded" dependency (libtest does not expose the effective thread
/// count, so no cell can check it), or relaxing the countable row to a lower
/// bound — which fixes only 1 of 3 rows, leaves the family at 3/20, and turns a
/// false RED into a false GREEN because `>=` cannot tell this test's refusal
/// from a sibling's.
///
/// Moving it costs nothing on any path: `note_unsupported_gre_version` already
/// takes `&ForwardingState`, and it is `#[cold] #[inline(never)]`.
#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct GreDecapCounters {
    unsupported_version_refusals: std::sync::Arc<AtomicU64>,
    /// #10865: PT/nibble mismatch refusals offered to a configured GRE endpoint.
    pt_nibble_mismatch_refusals: std::sync::Arc<AtomicU64>,
    /// #15095: complete outer-fragmented GRE datagrams that reassembled but
    /// whose decap then refused (no configured endpoint matched the
    /// reassembled outer tuple / key / transport domain, or the inner was
    /// otherwise undecapsulable). Counted once per completed datagram at
    /// the stage-6 recycle site; transit fragments that never enter the
    /// pool are not counted here (they take the ordinary flowless path).
    reassembled_decap_refusals: std::sync::Arc<AtomicU64>,
    /// #15249: decap candidates that matched tuple/key/transport-VRF but
    /// whose ingress matched no live member of the selected transport
    /// route row (the #11567 binding, widened to the ECMP member set).
    transport_egress_refusals: std::sync::Arc<AtomicU64>,
}

std::thread_local! {
    /// #16028 fold: ONE scratch store per worker thread, reused by
    /// every head-admission probe. The previous shape allocated four
    /// fresh `Arc<AtomicU64>` cells (via `Default`) on EVERY probe —
    /// a per-packet allocation on the fragmented-head path. Charges
    /// into this store are never read back, so reuse across probes
    /// (and across matcher calls on one thread) is invisible; only
    /// the Relaxed increments themselves remain, which is the cost
    /// the counted twin exists to redirect.
    static GRE_PROBE_SCRATCH: GreDecapCounters = GreDecapCounters::default();
}

impl GreDecapCounters {
    /// #16028: the shared per-thread scratch store (see
    /// `GRE_PROBE_SCRATCH`). Head-admission probes run the full
    /// matcher against this throwaway store so a refused head charges
    /// no production counter; only the stage's single refusal count
    /// (and the pool's drop count) is charged, exactly once.
    pub(in crate::afxdp) fn with_scratch<R>(f: impl FnOnce(&GreDecapCounters) -> R) -> R {
        GRE_PROBE_SCRATCH.with(|scratch| f(scratch))
    }

    /// Account one version refusal. The only mutator for this counter.
    pub(in crate::afxdp) fn note_unsupported_version_refusal(&self) {
        self.unsupported_version_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(in crate::afxdp) fn unsupported_version_refusals(&self) -> u64 {
        self.unsupported_version_refusals.load(Ordering::Relaxed)
    }

    /// Account one PT/nibble mismatch refusal. The only mutator for this counter.
    pub(in crate::afxdp) fn note_pt_nibble_mismatch_refusal(&self) {
        self.pt_nibble_mismatch_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(in crate::afxdp) fn pt_nibble_mismatch_refusals(&self) -> u64 {
        self.pt_nibble_mismatch_refusals.load(Ordering::Relaxed)
    }

    /// #15095: account one reassembled-but-decap-refused datagram. The
    /// only mutator for this counter; called once per completed datagram
    /// whose post-reassembly decap returned `None` (endpoint/key/domain
    /// mismatch or malformed inner). The fragments were consumed by the
    /// pool, so without this the drop is silent.
    pub(in crate::afxdp) fn note_reassembled_decap_refusal(&self) {
        self.reassembled_decap_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(in crate::afxdp) fn reassembled_decap_refusals(&self) -> u64 {
        self.reassembled_decap_refusals.load(Ordering::Relaxed)
    }

    /// #15249: account one transport-egress binding refusal. The only
    /// mutator for this counter; called from the decap matcher (and the
    /// refusal-attribution probes that mirror it) when a tuple/key/VRF
    /// candidate's ingress is not a live transport member.
    pub(in crate::afxdp) fn note_transport_egress_refusal(&self) {
        self.transport_egress_refusals
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(in crate::afxdp) fn transport_egress_refusals(&self) -> u64 {
        self.transport_egress_refusals.load(Ordering::Relaxed)
    }
}

/// #15095/#16028: is this frame addressed to a configured native-GRE endpoint? (Index-presence probe; pool CREATION uses `outer_head_admits_gre_endpoint`.)
///
/// The reassembly pool must only buffer fragments whose outer datagram
/// is destined for decap here. The index key is built exactly as the
/// decap lookup builds it — `(addr_family, outer_dst, outer_src)` from
/// the FRAME bytes (not the stamped meta flow addresses, which a tail
/// fragment may carry differently) — so the probe and the decap can
/// never disagree about which tuple names an endpoint. Returns `false`
/// for a malformed outer header: fail-closed (no buffering) and the
/// fragment falls through to the ordinary flowless path, which owns
/// malformed-fragment disposition.
///
/// This is an index-presence probe only, deliberately weaker than
/// `match_tunnel_endpoint`: key, transport-domain, egress and
/// host-inbound checks still run at decap on the reassembled datagram,
/// and a mismatch there is counted by
/// `note_reassembled_decap_refusal`. Probing deeper here would duplicate
/// the matcher on every fragment.
pub(in crate::afxdp) fn outer_frame_targets_gre_endpoint(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
) -> bool {
    let Some((outer_src, outer_dst)) = parse_outer_addresses(frame, meta) else {
        return false;
    };
    forwarding
        .gre_decap_index
        .contains_key(&(meta.addr_family as i32, outer_dst, outer_src))
}

/// #16028: full endpoint admission of a GRE HEAD fragment (offset 0).
/// Fold (4)+fold2 restriction: a K-PRESENT GRE header split across
/// the first fragments (Key bytes not in this fragment within the
/// declared datagram) is REFUSED here — the Key cannot be verified
/// at the head, and NO endpoint can accept an unverified K-present
/// head at creation: a keyed endpoint stores a nonzero Key the head
/// cannot prove, and an UNKEYED endpoint by definition refuses
/// K-present (`match_tunnel_endpoint`: key 0 matches only K-clear),
/// so the reassembled datagram would certainly fail decap. The
/// whole fragmented datagram whose first fragment is too small to
/// carry its Key is therefore not reassembled. K-CLEAR split headers
/// (e.g. Checksum+Sequence, no Key field at all) are supported: the
/// full matcher runs on the head and decap re-verifies.
/// Runs the complete `match_tunnel_endpoint` chain — GRE key read
/// from the head, transport domain, resolved transport egress,
/// ingress host-inbound — so pool state is created only for a head
/// that the reassembled datagram's own decap would admit. A tail
/// carries no GRE header/key, so tails never reach here: they
/// consult the pool for a head-created entry instead. HEAD only:
/// callers must gate on offset 0. Runs with `counted=false`: the
/// matcher charges nothing on a probe (its transport-egress refusal
/// counter belongs to completed-datagram decap, and charging it per
/// head would multiply it and double-count successful datagrams);
/// the stage charges its single refusal count + pool drop instead.
pub(in crate::afxdp) fn outer_head_admits_gre_endpoint(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
) -> bool {
    if meta.protocol != PROTO_GRE {
        return false;
    }
    let Some((outer_src, outer_dst)) = parse_outer_addresses(frame, meta) else {
        return false;
    };
    // #16028 fold (1): EVERY read below is bounded by the DECLARED
    // outer datagram end (`outer_datagram_end`, the #6748 SSOT) —
    // never merely by capture length. The pre-fold probe read the
    // base word and Key bytes through `frame.get(..)`, so a head
    // fragment whose declared length ended inside the GRE options
    // had its Key read from trailing bytes beyond the datagram
    // (Ethernet pad / next frame slack) — the exact class #6748
    // closed in decap. Now: no declared end, no admission.
    let Some(datagram_end) = outer_datagram_end(frame, meta) else {
        return false;
    };
    let gre_offset = meta.l4_offset as usize;
    let Some(base) = frame
        .get(gre_offset..gre_offset.saturating_add(4))
        .filter(|_b| gre_offset + 4 <= datagram_end)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
    else {
        return false;
    };
    let flags_version = u16::from_be_bytes([base[0], base[1]]);
    if (flags_version & GRE_VERSION_MASK) != 0
        || (flags_version & GRE_UNSUPPORTED_LEGACY_FLAGS) != 0
        || (flags_version & GRE_FLAG_ROUTING) != 0
    {
        return false;
    }
    let key_present = (flags_version & GRE_FLAG_KEY) != 0;
    let mut off = gre_offset + 4;
    if (flags_version & GRE_FLAG_CHECKSUM) != 0 {
        off += 4;
    }
    // #16028 fold (4)+fold2: the GRE header itself (base + Checksum
    // + Key + Sequence options) may be SPLIT across the first
    // fragments — a legal RFC 791 fragmentation at any 8-byte
    // boundary (header is 4..16 bytes; first-fragment payload is a
    // multiple of 8, so the split bites exactly for
    // Checksum+Key+Sequence at an 8-byte first fragment). When this
    // fragment covers the Key within the declared datagram, the Key
    // is read below and matched exactly. When it does not, the Key
    // is UNVERIFIABLE at the head and the head is refused: no
    // endpoint can accept it at creation (keyed: stored Key unproven;
    // unkeyed: refuses K-present by construction), so buffering it
    // would hold sub-quota state for a datagram whose decap is
    // certain to refuse — fold2 removes exactly that dead state.
    // K-clear headers never reach this branch and match normally.
    // Bytes of THIS fragment available within its declared length:
    // the smaller of capture and declared end. NOTE: for a fragment
    // the declared end is the FRAGMENT's end, not the reassembled
    // datagram's — a GRE header extending past it is the split-header
    // case below, not malformation.
    let present_end = datagram_end.min(frame.len());
    if key_present && off + 4 > present_end {
        // Fold2: K-present but Key unverifiable in this fragment —
        // reject with NO pool state. The pre-fold2 shape admitted
        // against an unkeyed candidate, which `match_tunnel_endpoint`
        // can never accept for a K-present datagram (key 0 requires
        // K-clear), so every such entry was dead state held for the
        // full timeout inside the attacker's sub-quota.
        return false;
    }
    let key = if key_present {
        // Bounded by present_end (declared end ∩ capture), fold (1).
        let Some(kb) = frame
            .get(off..off + 4)
            .filter(|_| off + 4 <= present_end)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
        else {
            return false;
        };
        u32::from_be_bytes(kb)
    } else {
        0
    };
    match_tunnel_endpoint_counted(
        forwarding,
        frame,
        outer_src,
        outer_dst,
        key,
        key_present,
        meta,
        false,
    )
    .is_some()
}

/// Cold-path bookkeeping for the version refusal above.
///
/// Only reached when the version field is non-zero, so it costs the
/// GRE tuple-index lookup and transport-route resolution plus a relaxed
/// increment.
///
/// The single condition is deliberate. An earlier shape early-returned on
/// a missing `gre_decap_index` row and THEN ran the kind re-check, which
/// reads as two guards but is one: `any()` over an empty candidate list is
/// already false, so the first return was unreachable-by-subsumption and a
/// mutation that deleted it changed no observable behaviour. Expressing
/// the gate once means each half of it has exactly one mutation that
/// reaches a test.
#[cold]
#[inline(never)]
fn note_unsupported_gre_version(frame: &[u8], meta: UserspaceDpMeta, forwarding: &ForwardingState) {
    let Some((outer_src, outer_dst)) = parse_outer_addresses(frame, meta) else {
        return;
    };
    let key = (meta.addr_family as i32, outer_dst, outer_src);
    // A refusal is only a refusal if the frame was OFFERED to a GRE tunnel
    // endpoint. Ordinary transit GRE/PPTP crossing the firewall reaches
    // this same `return None`, and counting it would make the metric a
    // traffic gauge instead of a fault signal. Mirror the kind, transport
    // domain, resolved-egress (#11567), and #11054 ingress host-inbound gates
    // used by the decap matcher.
    let Some(ingress_logical_ifindex) = gre_ingress_logical_ifindex(forwarding, frame, meta) else {
        return;
    };
    let ingress_zone_id = forwarding
        .ifindex_to_zone_id
        .get(&ingress_logical_ifindex)
        .copied()
        .unwrap_or(0);
    let ingress_routing_instance =
        gre_ingress_routing_instance(forwarding, ingress_logical_ifindex);
    let offered_to_gre_endpoint = forwarding
        .gre_decap_index
        .get(&key)
        .is_some_and(|candidates| {
            candidates.iter().any(|id| {
                forwarding.tunnel_endpoints.get(id).is_some_and(|endpoint| {
                    endpoint.kind == TunnelKind::Gre
                        && transport_instance_of_table(&endpoint.transport_table)
                            == ingress_routing_instance
                        && gre_transport_egress_matches(
                            forwarding,
                            endpoint,
                            ingress_logical_ifindex,
                            ingress_zone_id,
                        )
                })
            }) && gre_outer_host_inbound_admits(
                forwarding,
                ingress_logical_ifindex,
                meta.addr_family as i32,
                outer_dst,
            )
        });
    if !offered_to_gre_endpoint {
        return;
    }
    forwarding
        .gre_decap_counters
        .note_unsupported_version_refusal();
}

/// Only reached when the GRE Protocol Type disagrees with the inner version
/// nibble. Count only a frame offered to a configured GRE endpoint with the
/// matching key, transport domain, resolved transport egress and ingress
/// host-inbound admission; ordinary transit or host-inbound-denied GRE is not
/// counted.
#[cold]
#[inline(never)]
fn note_gre_pt_nibble_mismatch(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    key: u32,
    key_present: bool,
    inner_packet: &[u8],
    inner_family: u8,
) {
    let expected_nibble = match inner_family as i32 {
        libc::AF_INET => 4,
        libc::AF_INET6 => 6,
        _ => return,
    };
    // An empty inner has no nibble to disagree with; it is still refused,
    // but is not a PT/nibble mismatch and must not inflate this counter.
    if !matches!(inner_packet.first(), Some(b) if b >> 4 != expected_nibble) {
        return;
    }
    let Some((outer_src, outer_dst)) = parse_outer_addresses(frame, meta) else {
        return;
    };
    if match_tunnel_endpoint(
        forwarding,
        frame,
        outer_src,
        outer_dst,
        key,
        key_present,
        meta,
    )
    .is_none()
    {
        return;
    }
    forwarding
        .gre_decap_counters
        .note_pt_nibble_mismatch_refusal();
}

/// Read the inner IP packet's DSCP+ECN byte for outer-header
/// propagation on tunnel encap (#2303). Returns the full 8-bit
/// TOS / Traffic-Class value (DSCP in the high 6 bits, ECN in the
/// low 2 bits) so the encap site can copy it verbatim onto the
/// outer header:
///
///   - DSCP: uniform model (RFC 2983 §3) — the inner DSCP is mirrored
///     onto the outer so per-hop QoS classification survives the
///     tunnel.
///   - ECN: RFC 6040 normal-mode ingress — the inner ECN is COPIED to
///     the outer ECN field at ENCAP, so a CE mark applied by a
///     congested router on the OUTER path can later be combined back
///     into the inner ECN at DECAP (loss-free congestion signalling
///     instead of a fallback to loss-based control). The complementary
///     DECAP-side combine (outer ECN → inner ECN) is `decap_ecn_combine`
///     below, wired into `try_native_gre_decap_from_frame` (#2315). This
///     function is ENCAP-only — it just reads the byte to copy.
///
/// Reading the WHOLE byte (rather than masking to DSCP and re-shifting,
/// the `wg::dscp::tos_from_dscp` shape that clears ECN) is what makes
/// this RFC-6040-compliant: ECN must propagate, not be zeroed.
///
/// `packet` is the inner IP packet (L2 already stripped); `addr_family`
/// is the inner family. Returns `0` (the pre-#2303 behavior) when the
/// packet is too short to hold the byte, so a malformed inner never
/// produces an out-of-bounds read — it just falls back to a zero outer
/// TOS.
#[inline]
pub(in crate::afxdp) fn inner_tos_byte(packet: &[u8], addr_family: u8) -> u8 {
    match addr_family as i32 {
        libc::AF_INET => {
            // IPv4 TOS / DiffServ byte is octet 1.
            packet.get(1).copied().unwrap_or(0)
        }
        libc::AF_INET6 => {
            // IPv6 Traffic Class spans the low nibble of octet 0 and
            // the high nibble of octet 1: TC = (b0 << 4) | (b1 >> 4).
            match (packet.first(), packet.get(1)) {
                (Some(&b0), Some(&b1)) => (b0 << 4) | (b1 >> 4),
                _ => 0,
            }
        }
        _ => 0,
    }
}

/// Extract the 2-bit ECN field from an IP TOS / Traffic-Class byte.
/// ECN occupies the low 2 bits of the DiffServ octet:
///   00 = Not-ECT, 10 = ECT(0), 01 = ECT(1), 11 = CE.
#[inline]
fn ecn_of_tos(tos: u8) -> u8 {
    tos & 0x03
}

/// Read the OUTER IP header's 2-bit ECN field for the RFC 6040 §4.2
/// decap combine. `frame` is the full received frame; `meta.l3_offset`
/// is the outer IP header start; `meta.addr_family` is the OUTER family.
/// Returns `None` when the outer header is truncated (caller then skips
/// the combine — a malformed outer never mutates the inner).
#[inline]
// #8274: widened from private so the WireGuard worker decap stage can read the
// outer ECN bits the same way. It is the same read at the same offset; a second
// copy is the divergence `logical_ingress`'s module comment exists to prevent.
pub(in crate::afxdp) fn outer_ecn_bits(frame: &[u8], meta: UserspaceDpMeta) -> Option<u8> {
    let l3 = meta.l3_offset as usize;
    match meta.addr_family as i32 {
        // IPv4: TOS/DiffServ is octet 1 of the outer header.
        libc::AF_INET => Some(ecn_of_tos(*frame.get(l3 + 1)?)),
        // IPv6: Traffic Class spans the low nibble of octet 0 and the
        // high nibble of octet 1; ECN is its low 2 bits — i.e. bits 2-3
        // of octet 1. TC = (b0 << 4) | (b1 >> 4); ECN = TC & 0x03 =
        // (b1 >> 4) & 0x03.
        libc::AF_INET6 => Some((*frame.get(l3 + 1)? >> 4) & 0x03),
        _ => None,
    }
}

/// Parse the inner IP packet's DESTINATION address (#1434 B1b). Used by
/// the WG transit-encap path to LPM-select the egress peer by inner-dst.
/// `packet` is the inner IP packet (L2 stripped); `addr_family` is the
/// inner family. Returns `None` when the packet is too short — a
/// malformed inner produces no peer selection and the frame is dropped.
#[inline]
pub(in crate::afxdp) fn inner_dst_ip(packet: &[u8], addr_family: u8) -> Option<IpAddr> {
    match addr_family as i32 {
        libc::AF_INET => {
            // IPv4 destination address is octets 16..20.
            let b: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            Some(IpAddr::V4(std::net::Ipv4Addr::from(b)))
        }
        libc::AF_INET6 => {
            // IPv6 destination address is octets 24..40.
            let b: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some(IpAddr::V6(std::net::Ipv6Addr::from(b)))
        }
        _ => None,
    }
}

/// RFC 6040 §4.2 decapsulation outcome for a single (inner, outer) ECN
/// pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum DecapEcn {
    /// Leave the inner ECN field unchanged.
    Keep,
    /// Upgrade the inner ECN to CE (congestion experienced).
    SetCe,
    /// Illegal combination (outer CE over a Not-ECT inner) — drop the
    /// packet per RFC 6040 §4.2.
    Drop,
}

/// RFC 6040 §4.2 ECN combine. Given the ARRIVING inner ECN and the
/// ARRIVING outer ECN, decide how the inner ECN must change at decap.
///
/// Table (rows = inner, columns = outer):
///
/// | inner \ outer | Not-ECT(00) | ECT0(10) | ECT1(01) | CE(11) |
/// |---------------|-------------|----------|----------|--------|
/// | Not-ECT(00)   | Keep        | Keep     | Keep     | Drop   |
/// | ECT(0)(10)    | Keep        | Keep     | Keep*    | SetCe  |
/// | ECT(1)(01)    | Keep        | Keep     | Keep     | SetCe  |
/// | CE(11)        | Keep        | Keep     | Keep     | Keep   |
///
/// The only state change is: outer CE upgrades any ECN-capable, non-CE
/// inner to CE (the loss-free congestion signal this whole feature
/// exists for). The illegal outer=CE / inner=Not-ECT cell is a Drop.
/// Every other cell keeps the inner verbatim (so a Not-ECT or already-CE
/// inner is never touched, and the inner DSCP — which is authoritative
/// at decap — is never copied from the outer).
///
/// (* the §4.2 "MAY" cell — outer=ECT(1) over inner=ECT(0) — leaves the
/// receiver free to either keep the inner ECT(0) or upgrade it to
/// ECT(1); neither carries a congestion mark. We take the simpler
/// conformant choice and Keep the inner ECT(0). Linux's
/// `__INET_ECN_decapsulate` upgrades to ECT(1) instead; both are RFC
/// 6040 conformant.)
///
/// `inner_ecn` and `outer_ecn` are the 2-bit ECN values (low 2 bits).
#[inline]
pub(in crate::afxdp) fn decap_ecn_combine(inner_ecn: u8, outer_ecn: u8) -> DecapEcn {
    const NOT_ECT: u8 = 0b00;
    const ECT_1: u8 = 0b01;
    const ECT_0: u8 = 0b10;
    const CE: u8 = 0b11;
    match (inner_ecn & 0x03, outer_ecn & 0x03) {
        // Not-ECT inner: never carries a congestion mark. Outer CE is
        // the illegal combination — drop. Any other outer is ignored
        // (a Not-ECT endpoint cannot consume an ECN signal).
        (NOT_ECT, CE) => DecapEcn::Drop,
        (NOT_ECT, _) => DecapEcn::Keep,
        // CE inner already carries the strongest signal — nothing to do.
        (CE, _) => DecapEcn::Keep,
        // ECN-capable, non-CE inner: outer CE upgrades it to CE.
        (_, CE) => DecapEcn::SetCe,
        // §4.2 MAY: outer=ECT(1) over inner=ECT(0). RFC 6040 leaves this
        // cell a MAY — the receiver may keep the inner ECT(0) or upgrade
        // it to ECT(1); neither is a congestion mark. We take the simpler
        // conformant choice and Keep the inner ECT(0). (Linux's
        // `__INET_ECN_decapsulate` upgrades to ECT(1); both are
        // conformant. A codepoint upgrade would need a distinct SetEct1
        // outcome variant, which carries no congestion semantics and is
        // not worth the type complexity.)
        (ECT_0, ECT_1) => DecapEcn::Keep,
        // All remaining non-CE outer values leave an ECN-capable inner
        // unchanged.
        _ => DecapEcn::Keep,
    }
}

/// Apply the RFC 6040 §4.2 decap ECN combine IN PLACE to the inner IP
/// packet. `inner_packet` is the inner IP datagram (L2 already
/// stripped); `inner_family` is the inner family; `outer_ecn` is the
/// 2-bit outer ECN read from the (now-stripped) outer header.
///
/// Returns `true` to FORWARD (possibly after setting the inner CE bit)
/// and `false` to DROP (the illegal outer-CE / inner-Not-ECT combo, per
/// §4.2; the drop counter is bumped here).
///
/// When the inner ECN is upgraded to CE on an IPv4 inner, the IPv4
/// header checksum is recomputed (the TOS byte is covered by the IPv4
/// header checksum but NOT by the L4 checksum). IPv6 inners have no IP
/// header checksum, and the IPv6 Traffic Class is not covered by the L4
/// pseudo-header, so no checksum work is needed.
///
/// `illegal_drops` is the per-tunnel-family drop counter bumped on the
/// illegal §4.2 combination (GRE and WG keep independent counters,
/// #2315 / #2317), so this one body is shared by both decap paths.
#[inline]
pub(in crate::afxdp) fn apply_decap_ecn_combine(
    inner_packet: &mut [u8],
    inner_family: u8,
    outer_ecn: u8,
    illegal_drops: &AtomicU64,
) -> bool {
    match inner_family as i32 {
        libc::AF_INET => {
            // IPv4 TOS is octet 1; ECN is its low 2 bits.
            let Some(&tos) = inner_packet.get(1) else {
                // Too short to hold the byte — forward unchanged
                // (consistent with the encap-side short-packet fallback).
                return true;
            };
            match decap_ecn_combine(ecn_of_tos(tos), outer_ecn) {
                DecapEcn::Keep => true,
                DecapEcn::Drop => {
                    illegal_drops.fetch_add(1, Ordering::Relaxed);
                    false
                }
                DecapEcn::SetCe => {
                    // Set ECN = CE (low 2 bits) without disturbing DSCP.
                    inner_packet[1] = (tos & 0xFC) | 0x03;
                    recompute_ipv4_header_checksum(inner_packet);
                    true
                }
            }
        }
        libc::AF_INET6 => {
            // IPv6 ECN is bits 2-3 of octet 1 (low 2 bits of the
            // Traffic Class). Need octets 0 and 1 to read/write it.
            let Some(&b1) = inner_packet.get(1) else {
                return true;
            };
            let inner_ecn = (b1 >> 4) & 0x03;
            match decap_ecn_combine(inner_ecn, outer_ecn) {
                DecapEcn::Keep => true,
                DecapEcn::Drop => {
                    illegal_drops.fetch_add(1, Ordering::Relaxed);
                    false
                }
                DecapEcn::SetCe => {
                    // CE = 0b11 in the ECN slot = bits 2-3 of octet 1.
                    // Clear the existing ECN nibble-bits then set CE.
                    inner_packet[1] = (b1 & 0xCF) | (0x03 << 4);
                    // IPv6: no header checksum; TC not in the L4
                    // pseudo-header — nothing else to recompute.
                    true
                }
            }
        }
        _ => true,
    }
}

/// Recompute the IPv4 header checksum in place. `packet` starts at the
/// IPv4 header. The header length is taken from IHL (octet 0 low nibble,
/// in 32-bit words). A short or malformed header leaves the packet
/// unchanged. Used after the decap ECN combine mutates the TOS byte.
#[inline]
fn recompute_ipv4_header_checksum(packet: &mut [u8]) {
    let Some(&b0) = packet.first() else { return };
    let ihl = usize::from(b0 & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl {
        return;
    }
    // Zero the checksum field (octets 10-11) before recomputing.
    packet[10] = 0;
    packet[11] = 0;
    let cs = checksum16(&packet[..ihl]);
    packet[10..12].copy_from_slice(&cs.to_be_bytes());
}

fn gre_inner_family_and_proto(proto: u16) -> Option<(u8, u16)> {
    match proto {
        GRE_PROTO_IPV4 => Some((libc::AF_INET as u8, 0x0800)),
        GRE_PROTO_IPV6 => Some((libc::AF_INET6 as u8, 0x86dd)),
        _ => None,
    }
}

/// #10652: does the inner packet's IP version nibble agree with the family
/// the GRE Protocol Type claimed? The PT is the sender's CLAIM about the
/// inner family; the nibble is the inner packet's own statement, and
/// downstream consumers split on them: policy/session/adjudication key on
/// the PT-derived `inner_family` stamped into `meta.addr_family`
/// (`logical_ingress.rs`), while the kernel TUN (`IFF_NO_PI`) parses the
/// delivered bytes by nibble. A PT/nibble mismatch would be adjudicated as
/// one family and delivered as another — fail closed (`false`) instead.
/// An empty inner has no nibble to agree with, so it fails closed too.
#[inline]
fn gre_inner_nibble_matches(inner_packet: &[u8], inner_family: u8) -> bool {
    let expected = match inner_family as i32 {
        libc::AF_INET => 4u8,
        libc::AF_INET6 => 6u8,
        _ => return false,
    };
    matches!(inner_packet.first(), Some(b) if b >> 4 == expected)
}

/// #10653/#19727: resolve received `frame` + `meta` to the LOGICAL ingress
/// unit. Stacked QinQ frames resolve via `(parent, outer_vlan, inner_vlan)`
/// and fail closed (`None`) when the inner VLAN is unconfigured so they never
/// fall back to the physical parent's routing instance; single-tag VLAN frames
/// use their two-field logical unit and untagged frames use the parent.
fn gre_ingress_logical_ifindex(
    forwarding: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> Option<i32> {
    if let Some(tags) = crate::afxdp::frame::qinq::parse_ethernet_tags(frame)
        && tags.inner_vlan_id > 0
    {
        return forwarding.parity.resolve_qinq_logical(
            meta.ingress_ifindex as i32,
            tags.outer_vlan_id,
            tags.inner_vlan_id,
        );
    }
    Some(
        resolve_ingress_logical_ifindex(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
        )
        .unwrap_or(meta.ingress_ifindex as i32),
    )
}

/// #10653: routing-instance name of the already-resolved LOGICAL ingress unit.
/// `""` is the default VRF (unscoped interface or absent map entry).
///
/// Deliberately not gated on `has_routing_domains`: an endpoint naming a VRF
/// must fail closed against an ingress with no routing-instance mapping.
fn gre_ingress_routing_instance<'a>(
    forwarding: &'a ForwardingState,
    logical_ifindex: i32,
) -> &'a str {
    forwarding
        .ifindex_to_routing_instance
        .get(&logical_ifindex)
        .map(String::as_str)
        .unwrap_or("")
}

/// #11054: require the outer GRE datagram to be admitted by host-inbound on its
/// actual logical ingress interface/zone before it can be reattributed as the
/// tunnel's logical ingress zone. This mirrors local-delivery admission:
/// per-interface overrides win, otherwise the ingress zone's set applies.
fn gre_outer_host_inbound_admits(
    forwarding: &ForwardingState,
    logical_ifindex: i32,
    outer_family: i32,
    outer_dst: IpAddr,
) -> bool {
    let zone = forwarding
        .ifindex_to_zone_id
        .get(&logical_ifindex)
        .copied()
        .unwrap_or(0);
    crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
        forwarding,
        logical_ifindex,
        zone,
        PROTO_GRE,
        0,
        outer_family == libc::AF_INET6,
        0,
        outer_dst,
    )
}

/// #11567: the candidate's RESOLVED transport egress must match the
/// logical ingress by ifindex or unambiguous zone. Tuple, key, transport
/// VRF (#10653), and ingress host-inbound admission (#11054) all still
/// match on a second same-VRF GRE-admitted interface, so without this gate
/// a correct tuple/key injected there is reattributed to the tunnel's zone
/// before policy runs. The transport egress is the live FIB resolution of
/// the endpoint's outer destination in its transport table
/// (`resolve_tunnel_outer`, the same SSOT the encap path resolves); only a
/// forwardable outer (route present, neighbor resolved or resolving) binds,
/// so a withdrawn underlay route fails closed. Exact ifindex matching covers
/// an unzoned egress; the zone alternative requires the nonzero, unambiguous
/// egress zone. The latter covers a physical-parent ingress whose configured
/// transport is a VLAN subinterface in the same zone.
///
/// #15249 (A68-02): `resolve_tunnel_outer` picks ONE ECMP member by a
/// per-destination hash (`None` flow hash in `forwarding/tunnel.rs`), so
/// the single-member predicate refused the real peer on every underlay
/// leg but the hashed one when the legs are in different zones. Accept
/// the ingress if it matches the ifindex, or the nonzero unambiguous
/// zone, of ANY live member of the selected transport route row — the
/// same neighbor/liveness view the encap FIB uses (`select_v*_route`).
/// A member is live under exactly the encap rules: interface-only
/// members need a present, link-up egress row; gateway members need an
/// installed neighbor (static view only — decap passes no dynamic map,
/// matching the existing single-member call); tunnel members need a
/// forwardable outer of their own. Non-live members do not bind, dead
/// legs do not widen acceptance, and a route with no live member falls
/// back to the hashed member exactly as encap's MissingNeighbor cold
/// path does, so the pre-#15249 single-member behaviour is preserved
/// when nothing is live. Connected transport routes have no member
/// list; their single egress keeps the original check. Refusals of an
/// otherwise tuple/key/VRF-matched candidate are counted
/// (`transport_egress_refusals`) so the ECMP misbinding is observable
/// instead of a silent availability loss.
fn gre_transport_egress_matches(
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
    ingress_logical_ifindex: i32,
    ingress_zone_id: u32,
) -> bool {
    gre_transport_egress_matches_counted(
        forwarding,
        endpoint,
        ingress_logical_ifindex,
        ingress_zone_id,
        &forwarding.gre_decap_counters,
    )
}

/// #16028: counter-redirected twin — identical predicate; charges go
/// to `counters` instead of the production store.
fn gre_transport_egress_matches_counted(
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
    ingress_logical_ifindex: i32,
    ingress_zone_id: u32,
    counters: &GreDecapCounters,
) -> bool {
    let egress_ifindexes = gre_transport_egress_ifindexes(forwarding, endpoint);
    if egress_ifindexes.is_empty() {
        counters.note_transport_egress_refusal();
        return false;
    }
    let matched = egress_ifindexes.iter().any(|&egress_ifindex| {
        if ingress_logical_ifindex == egress_ifindex {
            return true;
        }
        let egress_zone_id = forwarding.egress_zone_id(egress_ifindex);
        egress_zone_id != 0 && egress_zone_id == ingress_zone_id
    });
    if !matched {
        counters.note_transport_egress_refusal();
    }
    matched
}

/// #15249: every egress ifindex that may legitimately carry this
/// endpoint's outer transport — the live members of the selected
/// transport route row (see `gre_transport_egress_matches`), or the
/// single hashed/connected resolution when the route is not a static
/// ECMP row or no member is live. Empty when the outer does not
/// resolve to a forwardable disposition (fail closed, as before).
fn gre_transport_egress_ifindexes(
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
) -> Vec<i32> {
    let Some(outer) = resolve_tunnel_outer(forwarding, None, endpoint.id, 0) else {
        return Vec::new();
    };
    if !matches!(
        outer.resolution.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) {
        return Vec::new();
    }
    let hashed_ifindex = outer.resolution.egress_ifindex;
    // The member set of the route row the hashed resolution selected.
    // Re-derive it from the endpoint destination in its transport table
    // with the same table canonicalisation the FIB lookup applies, so
    // v4/v6 and per-VRF tables name the same rows the encap path read.
    let members: Vec<i32> = match endpoint.destination {
        IpAddr::V4(ip) => {
            let table = canonical_route_table(&endpoint.transport_table, false);
            gre_transport_live_members_v4(forwarding, ip, &table)
        }
        IpAddr::V6(ip) => {
            let table = canonical_route_table(&endpoint.transport_table, true);
            gre_transport_live_members_v6(forwarding, ip, &table)
        }
    };
    if members.is_empty() {
        // Connected route, discard/reject row, a leak-resolved route in
        // another table, or an ECMP row with no live member: the hashed
        // resolution is the only binding (encap's fallback shape).
        if hashed_ifindex > 0 {
            return vec![hashed_ifindex];
        }
        return Vec::new();
    }
    members
}

/// #15249: live egress ifindexes of the most-specific static route row
/// for `ip` in `table`, replicating `select_v4_route`'s row choice
/// (longest prefix, first live preference/metric tier) and its member
/// liveness rules against the static neighbor view. Empty when no
/// static row matches or the selected tier has no live member.
pub(in crate::afxdp) fn gre_transport_live_members_v4(
    forwarding: &ForwardingState,
    ip: Ipv4Addr,
    table: &str,
) -> Vec<i32> {
    let Some(routes) = forwarding.routes_v4.get(table) else {
        return Vec::new();
    };
    let mut matched_prefix_len: Option<u8> = None;
    for route in routes {
        let prefix_len = route.prefix.prefix_len();
        if matched_prefix_len.is_some_and(|best| prefix_len < best) {
            break;
        }
        if !route.next_table.is_empty() || !route.prefix.contains(ip) {
            continue;
        }
        if route.all_next_hops_link_down() {
            continue;
        }
        matched_prefix_len = Some(prefix_len);
        if route.discard || route.reject {
            return Vec::new();
        }
        let live: Vec<i32> = route
            .next_hops
            .iter()
            .filter(|nh| gre_transport_member_live_v4(forwarding, nh, ip))
            .map(|nh| nh.ifindex)
            .filter(|&ifindex| ifindex > 0)
            .collect();
        if !live.is_empty() {
            return live;
        }
        // No live member in this tier: encap falls through to the next
        // same-prefix tier, so keep scanning.
    }
    Vec::new()
}

/// #15249: v6 twin of `gre_transport_live_members_v4`.
pub(in crate::afxdp) fn gre_transport_live_members_v6(
    forwarding: &ForwardingState,
    ip: Ipv6Addr,
    table: &str,
) -> Vec<i32> {
    let Some(routes) = forwarding.routes_v6.get(table) else {
        return Vec::new();
    };
    let mut matched_prefix_len: Option<u8> = None;
    for route in routes {
        let prefix_len = route.prefix.prefix_len();
        if matched_prefix_len.is_some_and(|best| prefix_len < best) {
            break;
        }
        if !route.next_table.is_empty() || !route.prefix.contains(ip) {
            continue;
        }
        if route.all_next_hops_link_down() {
            continue;
        }
        matched_prefix_len = Some(prefix_len);
        if route.discard || route.reject {
            return Vec::new();
        }
        let live: Vec<i32> = route
            .next_hops
            .iter()
            .filter(|nh| gre_transport_member_live_v6(forwarding, nh, ip))
            .map(|nh| nh.ifindex)
            .filter(|&ifindex| ifindex > 0)
            .collect();
        if !live.is_empty() {
            return live;
        }
    }
    Vec::new()
}

/// #15249: one ECMP member's liveness under the encap rules
/// (`select_v4_route`'s `is_live` closure), static neighbor view.
fn gre_transport_member_live_v4(
    forwarding: &ForwardingState,
    nh: &RouteNextHopV4,
    destination: Ipv4Addr,
) -> bool {
    if nh.link_down {
        return false;
    }
    if nh.tunnel_endpoint_id != 0 {
        return gre_transport_tunnel_member_live(forwarding, nh.tunnel_endpoint_id);
    }
    if nh.next_hop.is_none() {
        return nh.ifindex > 0 && forwarding.egress.contains_key(&nh.ifindex);
    }
    let target = nh.next_hop.unwrap_or(destination);
    nh.ifindex > 0
        && lookup_neighbor_entry(forwarding, None, nh.ifindex, IpAddr::V4(target)).is_some()
}

/// #15249: v6 twin of `gre_transport_member_live_v4`.
fn gre_transport_member_live_v6(
    forwarding: &ForwardingState,
    nh: &RouteNextHopV6,
    destination: Ipv6Addr,
) -> bool {
    if nh.link_down {
        return false;
    }
    if nh.tunnel_endpoint_id != 0 {
        return gre_transport_tunnel_member_live(forwarding, nh.tunnel_endpoint_id);
    }
    if nh.next_hop.is_none() {
        return nh.ifindex > 0 && forwarding.egress.contains_key(&nh.ifindex);
    }
    let target = nh.next_hop.unwrap_or(destination);
    nh.ifindex > 0
        && lookup_neighbor_entry(forwarding, None, nh.ifindex, IpAddr::V6(target)).is_some()
}

/// #15249: a tunnel ECMP member is live iff its own outer transport
/// resolves forwardable — the `tunnel_next_hop_live` rule, minus the
/// dynamic-neighbor view decap does not carry.
fn gre_transport_tunnel_member_live(forwarding: &ForwardingState, tunnel_endpoint_id: u16) -> bool {
    if forwarding.tunnel_endpoints_down.contains(&tunnel_endpoint_id) {
        return false;
    }
    matches!(
        resolve_tunnel_outer(forwarding, None, tunnel_endpoint_id, 0)
            .map(|outer| outer.resolution.disposition),
        Some(ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor)
    )
}

/// Match a received GRE (proto-47) outer tuple to a GRE-mode tunnel
/// endpoint.
///
/// #2327 (kind-segregation + O(N) fix): the lookup goes through
/// `gre_decap_index`, which only contains GRE-kind
/// endpoints — so a GRE frame is NEVER decapped against a WireGuard or
/// any other non-GRE row even if the outer tuple/key happen to collide.
/// The index is keyed by the endpoint's own
/// `(outer_family, source, destination)`; a received frame mirrors it as
/// `(addr_family, outer_dst, outer_src)`. Each bucket is a small
/// candidate list so a duplicate outer tuple (a keyed and an unkeyed
/// endpoint, or distinct logical ifindexes) is disambiguated by the GRE
/// key here rather than resolved non-deterministically by a first-match
/// scan over the entire table.
/// #10816 (inherited-sibling attribution model): rows fanned out from ONE
/// tunnel definition (an interface-level tunnel inherited by N units)
/// share one decap identity — same outer pair, key, and transport VRF —
/// so the key predicate matches them ALL and the FIRST in bucket order
/// (snapshot order = ascending unit number) wins. The inner packet is
/// then adjudicated as ingressing on that row's logical unit. This is
/// the intended model, not a gap: per-unit rows are addressing/egress
/// constructs with no outer demux signal, so per-unit attribution is
/// unimplementable in principle. It is SAFE: same-zone siblings
/// attribute identically; cross-zone inheriting siblings share the
/// tunnel netdev, so #7509 leaves the parent UNZONED and denies the
/// transit (with its own commit warning) instead of policing it under
/// the wrong zone; same-identity per-unit clones are rejected at commit
/// (#10654) or dropped at build. The one silent edge — inheriting
/// siblings with DIFFERENT input filters, where the loser's filter
/// never sees a packet — warns at commit (#10816 advisory). Inner-dst
/// demux (Junos-style unit selection post-decap) is explicitly
/// declined: it would need unit-subnet LPM in this matcher for counter
/// cosmetics on traffic whose policy is already safe.
/// Defense-in-depth: each candidate's
/// `mode` is re-checked via `tunnel_mode_kind` so a future build-side
/// indexing bug can never surface a non-GRE row on this path.
/// #10653 (transport-domain segregation): a candidate must ALSO serve
/// the ingress's transport routing domain. The decap index is keyed by
/// the outer tuple alone, so without this gate an outer carrying the
/// tunnel's addresses and key arriving in ANY routing domain decapped
/// and its inner was judged as the tunnel's zone — cross-VRF zone
/// confusion. The endpoint names its domain by its canonical
/// `transport_table` (`transport_instance_of_table`); the matcher resolves
/// the ingress logical unit's routing instance from `meta`.
/// #11054: the candidate must also pass GRE host-inbound admission on the
/// received outer's logical ingress interface/zone. Otherwise a matching
/// tuple, key, and VRF arriving on a denied ingress would be reattributed to
/// the tunnel's zone before outer host-inbound ran.
/// #11567: the candidate must also bind to the configured underlay's current
/// resolved egress, by the same ifindex or by its nonzero, unambiguous zone.
/// A tuple/key/VRF/host-inbound match on an unrelated underlay interface must
/// not be reattributed as tunnel ingress.
fn match_tunnel_endpoint<'a>(
    forwarding: &'a ForwardingState,
    frame: &[u8],
    outer_src: IpAddr,
    outer_dst: IpAddr,
    key: u32,
    key_present: bool,
    meta: UserspaceDpMeta,
) -> Option<&'a TunnelEndpoint> {
    match_tunnel_endpoint_counted(
        forwarding,
        frame,
        outer_src,
        outer_dst,
        key,
        key_present,
        meta,
        true,
    )
}

/// #16028: `counted=false` runs the identical predicate with every
/// counter charge redirected to a scratch store (see
/// [`outer_head_admits_gre_endpoint`]); `counted=true` is the
/// production decap path, byte-identical to the pre-#16028 matcher.
#[expect(
    clippy::too_many_arguments,
    reason = "#19727: frame slice threaded for QinQ ingress logical lookup"
)]
fn match_tunnel_endpoint_counted<'a>(
    forwarding: &'a ForwardingState,
    frame: &[u8],
    outer_src: IpAddr,
    outer_dst: IpAddr,
    key: u32,
    key_present: bool,
    meta: UserspaceDpMeta,
    counted: bool,
) -> Option<&'a TunnelEndpoint> {
    // #16028 fold: counted=false charges the shared thread-local
    // scratch; counted=true is the production store.
    if !counted {
        return GreDecapCounters::with_scratch(|scratch| {
            match_tunnel_endpoint_inner(
                forwarding,
                frame,
                outer_src,
                outer_dst,
                key,
                key_present,
                meta,
                scratch,
            )
        });
    }
    match_tunnel_endpoint_inner(
        forwarding,
        frame,
        outer_src,
        outer_dst,
        key,
        key_present,
        meta,
        &forwarding.gre_decap_counters,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "#19727: frame slice threaded for QinQ ingress logical lookup"
)]
fn match_tunnel_endpoint_inner<'a>(
    forwarding: &'a ForwardingState,
    frame: &[u8],
    outer_src: IpAddr,
    outer_dst: IpAddr,
    key: u32,
    key_present: bool,
    meta: UserspaceDpMeta,
    counters: &GreDecapCounters,
) -> Option<&'a TunnelEndpoint> {
    let outer_family = meta.addr_family as i32;
    let ingress_logical_ifindex = gre_ingress_logical_ifindex(forwarding, frame, meta)?;
    let ingress_zone_id = forwarding
        .ifindex_to_zone_id
        .get(&ingress_logical_ifindex)
        .copied()
        .unwrap_or(0);
    let ingress_routing_instance =
        gre_ingress_routing_instance(forwarding, ingress_logical_ifindex);
    let candidates = forwarding
        .gre_decap_index
        .get(&(outer_family, outer_dst, outer_src))?;
    for id in candidates {
        let Some(endpoint) = forwarding.tunnel_endpoints.get(id) else {
            continue;
        };
        // Kind re-check (defense in depth): only GRE-mode rows decap as
        // GRE, regardless of what the index claims.
        if endpoint.kind != TunnelKind::Gre {
            continue;
        }
        // #10653: wrong transport domain — the outer arrived in a
        // routing instance this endpoint does not serve.
        if transport_instance_of_table(&endpoint.transport_table) != ingress_routing_instance {
            continue;
        }
        // Config key 0 means unkeyed, so its endpoint matches only a GRE
        // header with the K bit clear. K-present with value zero is distinct.
        let key_ok = if endpoint.key == 0 {
            !key_present
        } else {
            key_present && endpoint.key == key
        };
        if key_ok {
            if !gre_transport_egress_matches_counted(
                forwarding,
                endpoint,
                ingress_logical_ifindex,
                ingress_zone_id,
                counters,
            ) {
                continue;
            }
            if gre_outer_host_inbound_admits(
                forwarding,
                ingress_logical_ifindex,
                outer_family,
                outer_dst,
            ) {
                return Some(endpoint);
            }
            return None;
        }
    }
    None
}


pub(in crate::afxdp) fn packet_tcp_flags(packet: &[u8], _addr_family: u8, protocol: u8, rel_l4: u16) -> u8 {
    if protocol != PROTO_TCP {
        return 0;
    }
    let l4 = rel_l4 as usize;
    packet.get(l4 + 13).copied().unwrap_or_default()
}

pub(super) fn try_native_gre_decap_from_frame(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
) -> Option<NativeGrePacket> {
    let mut filter_rejected = false;
    try_native_gre_decap_from_frame_with_input_filter(
        frame,
        meta,
        forwarding,
        &mut |_, _| true,
        &mut filter_rejected,
    )
}

pub(super) fn try_native_gre_decap_from_frame_with_input_filter(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    outer_input_filter_allows: &mut impl FnMut(&[u8], UserspaceDpMeta) -> bool,
    input_filter_rejected: &mut bool,
) -> Option<NativeGrePacket> {
    let mut seq_rejected = false;
    try_native_gre_decap_from_frame_with_guards(
        frame,
        meta,
        forwarding,
        outer_input_filter_allows,
        input_filter_rejected,
        &mut seq_rejected,
    )
}

pub(super) fn try_native_gre_decap_from_frame_with_guards(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    outer_input_filter_allows: &mut impl FnMut(&[u8], UserspaceDpMeta) -> bool,
    input_filter_rejected: &mut bool,
    seq_rejected: &mut bool,
) -> Option<NativeGrePacket> {
    if meta.protocol != PROTO_GRE {
        return None;
    }
    // #14652 residual: refuse decap of an IPv6 outer chain that sights
    // an Authentication Header before GRE. This runs at stage 6, before
    // screen (stage 10) and the stage-11 ESP/AH drop ever see the OUTER
    // packet, and meta.protocol==PROTO_GRE alone admits such a chain:
    // the XDP walker advances past AH to GRE. Decapsulating it would
    // strip an unverified AH while non-GRE AH transit is dropped as
    // PROTO_AH (#10729). Returning None is a refusal, not a drop: the
    // outer frame continues on the ordinary path where those stages
    // adjudicate it. The check re-derives from the frame bytes at the
    // stamped l3_offset (the same input the non-GRE path uses), never
    // from meta.protocol alone. The fragment half of #14652 is already
    // handled before decap by #14645 gre_reassembly at stage 6, so no
    // fragment guard belongs here.
    if ipv6_ah_sighted(frame, meta.addr_family, meta.l3_offset as usize) {
        return None;
    }
    let gre_offset = meta.l4_offset as usize;
    // #6748: everything below reads through `outer`, never `frame`. The outer
    // IP header's own declared length is the authoritative end of this
    // datagram; bytes after it are a trailer the sender appended, not part of
    // the packet the tunnel carries.
    //
    // Bounding by the FRAME length — which is what implementing this from its
    // title alone would produce — fixes nothing: `packet_trimmed_len` below
    // already keeps the inner extent inside the frame, and Ethernet min-frame
    // padding is already trimmed. The missing bound was against the outer
    // DATAGRAM. A peer that appends a trailer past it AND inflates the inner IP
    // Total Length to cover it had those out-of-datagram bytes promoted into
    // the decapsulated packet.
    let outer_end = outer_datagram_end(frame, meta)?;
    if outer_end < gre_offset {
        return None;
    }
    let outer = frame.get(..outer_end)?;
    let base = outer.get(gre_offset..gre_offset + 4)?;
    let flags_version = u16::from_be_bytes([base[0], base[1]]);
    // #6842: the version field gates EVERY read below. RFC 2784/2890 GRE
    // is version 0; RFC 2637 (PPTP) enhanced GRE is version 1 and splits
    // the same 32 bits into `Payload Length (16) | Call ID (16)`, with an
    // extra Acknowledgment-Number field behind an `A` bit (0x0080) that
    // the RFC 2890 field order below does not skip. Parsing a version-1
    // header with these rules therefore (a) reads a per-packet-varying
    // Payload Length as if it were a stable tunnel Key and (b) lands
    // `inner_offset` on the Acknowledgment Number — attacker-chosen bytes
    // that would be promoted as the decapsulated inner packet. Refuse
    // before any of it. `GRE_DECAP_UNSUPPORTED_VERSION_REFUSALS` records
    // the case where the outer tuple named a real GRE endpoint, so the
    // operator can see PPTP being offered to a tunnel xpf cannot
    // terminate (no PPTP ALG exists — #6842).
    if (flags_version & GRE_VERSION_MASK) != 0 {
        note_unsupported_gre_version(frame, meta, forwarding);
        return None;
    }
    // Reject the unsupported legacy SSR/Recursion Control bits, but leave
    // RFC 2784 §2.3 bits 6–12 untouched: receivers MUST ignore those bits.
    if (flags_version & GRE_UNSUPPORTED_LEGACY_FLAGS) != 0 {
        return None;
    }
    // Source Route Entries (the Routing-Present R bit) are not parsed —
    // the variable SRE list has no fixed offset and is effectively dead
    // on the modern Internet. A routed GRE frame stays a drop.
    if (flags_version & GRE_FLAG_ROUTING) != 0 {
        return None;
    }
    let checksum_present = (flags_version & GRE_FLAG_CHECKSUM) != 0;
    let key_present = (flags_version & GRE_FLAG_KEY) != 0;
    let sequence_present = (flags_version & GRE_FLAG_SEQUENCE) != 0;
    let gre_proto = u16::from_be_bytes([base[2], base[3]]);
    let (inner_family, inner_eth_proto) = gre_inner_family_and_proto(gre_proto)?;

    let mut inner_offset = gre_offset + 4;
    // #2782: RFC 2890 fixed field order is Checksum+Reserved1, then Key,
    // then Sequence — the Checksum field (when present) is FIRST, right
    // after the flags/protocol word. Skip its 4 bytes (2-byte Checksum +
    // 2-byte Reserved1) to reach Key/Sequence and the inner payload, and
    // validate the checksum so a corrupt frame is a counted drop rather
    // than a silently-misforwarded one.
    if checksum_present {
        // The checksum covers the GRE header + payload. Bound that
        // region by the OUTER IP length so we do not fold trailing L2
        // padding (Ethernet min-frame pad) into the sum.
        let gre_region = gre_checksum_region(frame, meta, gre_offset)?;
        // IP one's-complement checksum of the whole GRE region (the
        // Checksum field is included as-is); a valid frame folds to 0.
        if checksum16(gre_region) != 0 {
            GRE_DECAP_CHECKSUM_INVALID_DROPS.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        // Past the checksum/reserved field; bounds-check before advance.
        // #6748: bounded by the outer datagram, so an option field that would
        // only fit in a trailer is refused rather than parsed.
        outer.get(inner_offset..inner_offset + 4)?;
        inner_offset += 4;
    }
    let mut key = 0u32;
    if key_present {
        key = u32::from_be_bytes(
            <[u8; 4]>::try_from(outer.get(inner_offset..inner_offset + 4)?).ok()?,
        );
        inner_offset += 4;
    }
    let mut seq_num: Option<u32> = None;
    if sequence_present {
        seq_num = Some(u32::from_be_bytes(
            <[u8; 4]>::try_from(outer.get(inner_offset..inner_offset + 4)?).ok()?,
        ));
        inner_offset += 4;
    }
    let inner_packet = outer.get(inner_offset..)?;
    // #10652: the GRE Protocol Type is the sender's CLAIM about the inner
    // family; the inner packet's own version nibble is what the kernel TUN
    // (`IFF_NO_PI`) parses by. Everything below — the family-keyed trim,
    // the inner parse, and the `inner_family` stamped into
    // `meta.addr_family` — keys on the PT-derived family, so a PT/nibble
    // mismatch would be adjudicated as one family and delivered as another.
    // Fail closed before any of it.
    if !gre_inner_nibble_matches(inner_packet, inner_family) {
        note_gre_pt_nibble_mismatch(
            frame,
            meta,
            forwarding,
            key,
            key_present,
            inner_packet,
            inner_family,
        );
        return None;
    }

    let inner_len = crate::afxdp::frame::packet_trimmed_len(inner_packet, inner_family)?;
    let inner_packet = &inner_packet[..inner_len];

    let (outer_src, outer_dst) = parse_outer_addresses(frame, meta)?;
    let endpoint = match_tunnel_endpoint(
        forwarding,
        frame,
        outer_src,
        outer_dst,
        key,
        key_present,
        meta,
    )?;
    let (protocol, rel_l4_offset, payload_offset) =
        parse_inner_protocol_and_offsets(inner_packet, inner_family)?;
    if !outer_input_filter_allows(frame, meta) {
        *input_filter_rejected = true;
        return None;
    }
    // #19587: validate/advance RFC 2890 GRE sequence window ONLY AFTER inner
    // protocol parsing and outer input-filter authorization so an ACL-denied
    // or malformed packet can never advance `rx_expected_seq`. On rejection,
    // signal terminal drop via `*seq_rejected = true` (never fall through to
    // kernel punt as `NotGre`).
    if let Some(seq_state) = forwarding.parity.gre_seq_state(endpoint.id) {
        match seq_num {
            Some(seq) => {
                if !seq_state.accept_rx_seq(seq) {
                    *seq_rejected = true;
                    return None;
                }
            }
            None => {
                seq_state.note_missing_seq();
                *seq_rejected = true;
                return None;
            }
        }
    }

    // #7167: the synthesize / ECN-combine / reparse / logical-rebind tail now
    // lives in `logical_ingress`'s shared builder so WireGuard and IPsec
    // plaintext use the same ECN/flow/meta logic rather than a second copy.
    // GRE keeps its Ethernet-framed contract; D11 uses the bare-L3 variant.
    let (synthetic, inner_meta) =
        crate::afxdp::logical_ingress::build_logical_ingress_ethernet_packet(
            forwarding,
            &crate::afxdp::logical_ingress::LogicalIngressParams {
                inner_packet,
                inner_family,
                inner_eth_proto,
                protocol,
                rel_l4_offset,
                payload_offset,
                logical_ifindex: endpoint.logical_ifindex,
                // GRE still has its outer IP header in `frame`, so it reads the
                // outer ECN bits here and hands them in.
                outer_ecn: outer_ecn_bits(frame, meta),
                ecn_illegal_drops: &GRE_DECAP_ECN_ILLEGAL_DROPS,
                // #2486: mark the inner packet GRE-decapped so the forward builder
                // selects the `tcp-mss gre-in` clamp value.
                meta_flags: GRE_DECAP_INGRESS_FLAG | crate::afxdp::icmp::TUNNEL_DECAP_INGRESS_FLAG,
                rx_queue_index: meta.rx_queue_index,
                // GRE runs inside a worker on a received packet, so the attachment
                // generations are inherited from the triggering RX meta (#7167
                // invariant 5). A caller with no ingress meta has no such value.
                config_generation: meta.config_generation,
                fib_generation: meta.fib_generation,
            },
    )?;

    Some(NativeGrePacket {
        frame: synthetic,
        meta: inner_meta,
    })
}

/// #2331: the built native-GRE OUTER L3 datagram length for an
/// `inner_len`-byte inner packet — outer IP header + GRE header (incl.
/// the optional 4-byte key, already folded into `gre_len`) + inner. The
/// L2 Ethernet/VLAN header is deliberately EXCLUDED: the MTU budget is
/// the L3 payload limit, and this matches `native_gre_inner_mtu`
/// (forwarding/mod.rs), which subtracts exactly `outer_ip + gre` from
/// the transport MTU to derive the inner allowance. Pulled out so the
/// MTU arithmetic is unit-testable in isolation (mirrors wg.rs's
/// `wg_encapped_size`).
#[inline]
pub(in crate::afxdp) fn gre_encapped_outer_len(
    outer_ip_len: usize,
    gre_len: usize,
    inner_len: usize,
) -> usize {
    outer_ip_len + gre_len + inner_len
}

#[cfg(test)]
pub(super) fn encapsulate_native_gre_frame(
    inner_frame: &[u8],
    inner_meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> Option<crate::afxdp::cos::redirect_pool::PooledBuffer> {
    encapsulate_native_gre_frame_inner(inner_frame, inner_meta.into(), decision, forwarding, false, false)
}

pub(super) fn encapsulate_native_gre_frame_deferred(
    inner_frame: &[u8],
    inner_meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> Option<crate::afxdp::cos::redirect_pool::PooledBuffer> {
    encapsulate_native_gre_frame_inner(inner_frame, inner_meta.into(), decision, forwarding, false, true)
}

/// #16512 / #19530: GRE outer builder for the sub-1280 IPv6 outer-fragmentation
/// dispatcher. Admits only the `(inner_budget, 1280]` IPv6-inner band over an
/// IPv4 outer (DF clear) past the whole-frame outer-MTU guard so the caller
/// immediately splits the outer via `outer_frag::fragment_outer_ipv4_frame`.
pub(super) fn encapsulate_native_gre_frame_for_sub1280_outer_frag(
    inner_frame: &[u8],
    inner_meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> Option<crate::afxdp::cos::redirect_pool::PooledBuffer> {
    encapsulate_native_gre_frame_inner(inner_frame, inner_meta.into(), decision, forwarding, true, true)
}

fn encapsulate_native_gre_frame_inner(
    inner_frame: &[u8],
    inner_meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    allow_sub1280_outer_frag: bool,
    defer_seq: bool,
) -> Option<crate::afxdp::cos::redirect_pool::PooledBuffer> {
    let endpoint = forwarding
        .tunnel_endpoints
        .get(&decision.resolution.tunnel_endpoint_id)?;
    // #1873 (Codex code r2): refuse to encapsulate when the id's
    // owning netdev differs from the one recorded in the session's
    // stored resolution (egress_ifindex = logical_ifindex at resolve
    // time) — a re-owned id must fail the build (R-C gate drops the
    // frame), never encapsulate into the new owner.
    if decision.resolution.egress_ifindex > 0
        && endpoint.logical_ifindex != decision.resolution.egress_ifindex
    {
        return None;
    }
    let dst_mac = decision.resolution.neighbor_mac?;
    let src_mac = decision.resolution.src_mac?;
    let vlan_id = decision.resolution.tx_vlan_id;
    let qinq_tag = if forwarding.parity.qinq_egress.is_empty() {
        None
    } else {
        // #19726: GRE over a stacked QinQ unit records the tunnel logical
        // ifindex in `egress_ifindex`, the physical parent in `tx_ifindex`,
        // and the QinQ synthetic transport unit in `outer_egress_ifindex`.
        // Query the resolved outer L3 egress first so the stacked S+C tag
        // entry keyed by the QinQ unit is always found.
        let outer_ifx = if decision.resolution.outer_egress_ifindex > 0 {
            decision.resolution.outer_egress_ifindex
        } else {
            crate::afxdp::forwarding::outer_neighbor_ifindex(forwarding, None, &decision.resolution)
        };
        forwarding
            .parity
            .qinq_egress_tag(outer_ifx)
            .or_else(|| {
                forwarding
                    .parity
                    .qinq_egress_tag(decision.resolution.egress_ifindex)
            })
            .or_else(|| {
                forwarding
                    .parity
                    .qinq_egress_tag(decision.resolution.tx_ifindex)
            })
    };
    let outer_eth_len = crate::afxdp::frame::qinq::eth_header_len_with_qinq(vlan_id, qinq_tag);
    let inner_l3 = frame_l3_offset(inner_frame).or_else(|| {
        crate::afxdp::frame::nibble_trusted_stamp(
            inner_frame,
            inner_meta.l3_offset,
            inner_meta.addr_family,
        )
    })?;
    // #5381: borrow the inner packet directly out of `inner_frame` rather
    // than `.to_vec()`-ing it. Every use below is read-only
    // (`packet_trimmed_len`, `inner_tos_byte`, `.len()`, and as the
    // `copy_from_slice` SOURCE into the separately-allocated `out`), so the
    // heap copy was redundant — the frame is copied exactly once, into
    // `out`. `inner_frame` outlives the borrow and `out` is a distinct
    // allocation, so there is no aliasing.
    let inner_slice = inner_frame.get(inner_l3..)?;
    // #10865 producer audit: RX's `parse_ipv4`/`parse_ipv6` validates the
    // nibble before stamping family; NAT64 rebuilds the translated bytes and
    // family together; local TUN and injected packets derive/validate family
    // from the same wire tuple used to build bytes. Still, GRE must not trust
    // metadata alone: refuse a stale stamp rather than emitting a
    // peer-rejected PT/nibble mismatch.
    if !gre_inner_nibble_matches(inner_slice, inner_meta.addr_family) {
        return None;
    }
    let inner_len = crate::afxdp::frame::packet_trimmed_len(inner_slice, inner_meta.addr_family)?;
    let inner_packet = &inner_slice[..inner_len];
    // #2303: copy the inner DSCP+ECN onto the outer header (uniform
    // DSCP model + RFC 6040 ECN ingress copy) instead of hardcoding 0.
    let outer_tos = inner_tos_byte(inner_packet, inner_meta.addr_family);

    let key_words = if endpoint.key != 0 { 1 } else { 0 };
    let seq_state = forwarding.parity.gre_seq_state(endpoint.id);
    let seq_words = if seq_state.is_some() { 1 } else { 0 };
    let gre_len = 4 + key_words * 4 + seq_words * 4;
    let outer_ip_len = match endpoint.outer_family {
        libc::AF_INET => 20,
        libc::AF_INET6 => 40,
        _ => return None,
    };

    // #2331: refuse to emit an outer datagram larger than the local
    // transport/egress MTU. GRE copies inner IPv4 DF by default or clears it
    // by explicit configuration; the local NIC cannot transmit a frame
    // larger than its MTU. Compare the built outer L3 length (outer IP +
    // GRE[+key] + inner; L2 is excluded) against the resolved outer MTU.
    // GRE key bytes are included in `gre_len`; drop + bump is a final
    // backstop, with PTB signalling handled by the TX dispatcher beforehand.
    let outer_l3_len = gre_encapped_outer_len(outer_ip_len, gre_len, inner_packet.len());
    let outer_mtu = tunnel_outer_mtu(forwarding, decision, endpoint);
    let sub1280_v6 = endpoint.outer_family == libc::AF_INET
        && inner_meta.addr_family as i32 == libc::AF_INET6
        && inner_packet.len() <= 1280
        && {
            let inner_budget = native_gre_inner_mtu(forwarding, decision);
            inner_budget > 0 && inner_packet.len() > inner_budget
        };
    if outer_l3_len > outer_mtu && !(allow_sub1280_outer_frag && sub1280_v6) {
        GRE_ENCAP_DF_OVERSIZE_DROPS.fetch_add(1, Ordering::Relaxed);
        return None;
    }

    let frame_len = outer_eth_len + outer_ip_len + gre_len + inner_packet.len();
    // #19008: check out a reusable thread-local `PooledBuffer` instead of
    // allocating a fresh heap `Vec` per frame. Every byte in `0..frame_len`
    // is written below (eth + outer IP + GRE[+key] + inner payload copy),
    // and any failure recycles `out` back into the pool.
    let mut out = crate::afxdp::cos::redirect_pool::checkout_with_capacity(frame_len);
    crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut out, frame_len);
    let built = (|| -> Option<()> {
        crate::afxdp::frame::qinq::write_eth_header_or_qinq(
            out.get_mut(..outer_eth_len)?,
            dst_mac,
            src_mac,
            vlan_id,
            qinq_tag,
            if endpoint.outer_family == libc::AF_INET {
                0x0800
            } else {
                0x86dd
            },
        )?;

        let outer_ip_start = outer_eth_len;
        let gre_start = outer_ip_start + outer_ip_len;
        let inner_start = gre_start + gre_len;
        out.get_mut(inner_start..)?
            .get_mut(..inner_packet.len())?
            .copy_from_slice(inner_packet);

        let mut gre_flags = if endpoint.key != 0 { GRE_FLAG_KEY } else { 0 };
        if seq_state.is_some() {
            gre_flags |= GRE_FLAG_SEQUENCE;
        }
        out[gre_start..gre_start + 2].copy_from_slice(&gre_flags.to_be_bytes());
        out[gre_start + 2..gre_start + 4].copy_from_slice(
            &(if inner_meta.addr_family as i32 == libc::AF_INET {
                GRE_PROTO_IPV4
            } else {
                GRE_PROTO_IPV6
            })
            .to_be_bytes(),
        );
        let mut opt_off = gre_start + 4;
        if endpoint.key != 0 {
            out[opt_off..opt_off + 4].copy_from_slice(&endpoint.key.to_be_bytes());
            opt_off += 4;
        }
        if let Some(seq_state) = seq_state {
            // #20099: production TX paths defer sequence allocation to the
            // canonical single-queue TX submit point so wire order == seq order.
            let seq = if defer_seq { 0 } else { seq_state.next_tx_seq() };
            out[opt_off..opt_off + 4].copy_from_slice(&seq.to_be_bytes());
        }

        match endpoint.outer_family {
            libc::AF_INET => {
                let src = match endpoint.source {
                    IpAddr::V4(ip) => ip,
                    _ => return None,
                };
                let dst = match endpoint.destination {
                    IpAddr::V4(ip) => ip,
                    _ => return None,
                };
                let total_len = u16::try_from(outer_ip_len + gre_len + inner_packet.len()).ok()?;
                // Copy inner IPv4 DF by default; IPv6 inners force DF except
                // on the #16512 sub-1280 delivery path, where the outer must
                // be fragmentable below IPv6 (RFC 8200 §5).
                let outer_df = !sub1280_v6
                    && !endpoint.clear_dont_fragment_bit
                    && (inner_meta.addr_family as i32 != libc::AF_INET
                        || inner_packet.get(6).is_some_and(|flags| flags & 0x40 != 0));
                write_ipv4_tunnel_header(
                    out.get_mut(outer_ip_start..outer_ip_start + 20)?,
                    src,
                    dst,
                    PROTO_GRE,
                    outer_tos,
                    endpoint.ttl,
                    total_len,
                    outer_df,
                )?;
            }
            libc::AF_INET6 => {
                let src = match endpoint.source {
                    IpAddr::V6(ip) => ip,
                    _ => return None,
                };
                let dst = match endpoint.destination {
                    IpAddr::V6(ip) => ip,
                    _ => return None,
                };
                let payload_len = u16::try_from(gre_len + inner_packet.len()).ok()?;
                // #1440: consolidated IPv6 outer builder.
                write_ipv6_header(
                    out.get_mut(outer_ip_start..outer_ip_start + 40)?,
                    src,
                    dst,
                    PROTO_GRE,
                    outer_tos,
                    /* flow_label */ 0,
                    endpoint.ttl,
                    payload_len,
                )?;
            }
            _ => return None,
        }
        Some(())
    })();
    if built.is_none() {
        crate::afxdp::cos::redirect_pool::recycle(out);
        return None;
    }

    Some(out)
}
