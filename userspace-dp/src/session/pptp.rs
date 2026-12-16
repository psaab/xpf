//! RFC 2637 PPTP call associations (#7699, stage 1).
//!
//! # Why this table exists
//!
//! A PPTP GRE data packet carries the Call ID **of the peer it is being sent
//! to** (RFC 2637 §4.1), and each side allocates its own during the
//! control-connection exchange. So the two directions of ONE call carry
//! DIFFERENT values, and no transform of a single packet can pair them —
//! `reverse_wire_key` and friends apply a symmetric swap, which is right for a
//! TCP port pair and for an RFC 2890 Key (one value, both directions) and wrong
//! here.
//!
//! That is why [`TunnelDiscriminator::Pptp`] carries a locally-derived **call
//! handle** rather than the value off the packet: both directions of one call
//! resolve through this table to the same handle, which makes the class
//! direction-symmetric like every other and lets a reply match the stored
//! reverse companion. The alternative — a discriminator built from the packet's
//! own call ID — makes the reply match NO session at all, which is strictly
//! worse than the aliasing it would replace (#8382, closed for this reason).
//!
//! # Why the handle is derived, not allocated
//!
//! HA session sync is session-oriented: a flat per-session record with no
//! auxiliary-table mechanism. A standby that receives a PPTP session but not
//! the association holds a session it can never match a packet against, because
//! it cannot compute the handle. So the association must reach the standby
//! under ANY handle scheme.
//!
//! Given that, a handle **derived** from the association is strictly better
//! than a node-local one: both nodes compute the same value from the same
//! association, so there is no import-time translation table to drift. The
//! derivation is written out explicitly rather than delegated to a std hasher,
//! because it must be stable across processes, builds and nodes — a property
//! std's hashers do not promise.

use std::net::IpAddr;

use rustc_hash::FxHashMap;

/// A learned PPTP call: the two peers and the call ID each ALLOCATED.
///
/// Stored canonically (lower IP first) and scoped to its routing domain so the
/// two directions of one call produce one association and one handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PptpCall {
    pub(crate) routing_domain: u32,
    pub(super) lo: IpAddr,
    pub(super) hi: IpAddr,
    /// Call ID allocated BY the peer at `lo` — so it appears in packets sent TO
    /// `lo`, i.e. those whose destination is `lo`.
    pub(super) lo_call_id: u16,
    /// Call ID allocated BY the peer at `hi`.
    pub(super) hi_call_id: u16,
}

impl PptpCall {
    /// Build the canonical association from the two `(peer, call-id-it
    /// allocated)` halves, in either argument order.
    pub(crate) fn new(a: IpAddr, a_call_id: u16, b: IpAddr, b_call_id: u16) -> Self {
        Self::new_in_domain(0, a, a_call_id, b, b_call_id)
    }

    pub(crate) fn new_in_domain(
        routing_domain: u32,
        a: IpAddr,
        a_call_id: u16,
        b: IpAddr,
        b_call_id: u16,
    ) -> Self {
        if (a, a_call_id) <= (b, b_call_id) {
            Self {
                routing_domain,
                lo: a,
                hi: b,
                lo_call_id: a_call_id,
                hi_call_id: b_call_id,
            }
        } else {
            Self {
                routing_domain,
                lo: b,
                hi: a,
                lo_call_id: b_call_id,
                hi_call_id: a_call_id,
            }
        }
    }

    /// Whether this call contains the given allocator/call-id alias.
    pub(crate) fn has_alias(&self, allocator: IpAddr, call_id: u16) -> bool {
        (self.lo == allocator && self.lo_call_id == call_id)
            || (self.hi == allocator && self.hi_call_id == call_id)
    }

    /// #19303: both `(allocator, call_id)` aliases owned by this call, for O(1)
    /// keyed lookups in `PptpControlInbox::pending_call_forgets`.
    #[inline]
    pub(crate) fn aliases(&self) -> [(IpAddr, u16); 2] {
        [(self.lo, self.lo_call_id), (self.hi, self.hi_call_id)]
    }

    /// Whether the directional outer endpoints belong to this call.
    ///
    /// A data packet's Call ID is allocated by its destination, so accepting
    /// the destination alias alone lets any source claim the call. Both peer
    /// endpoints must match the learned association.
    fn permits_data_peers(&self, src: IpAddr, dst: IpAddr) -> bool {
        (src == self.lo && dst == self.hi) || (src == self.hi && dst == self.lo)
    }

    /// Encode the call-id pair for the HA sync wire (#7699).
    ///
    /// Never returns [`PPTP_CALL_IDS_ABSENT`], so a receiver can read `0` as
    /// "the peer could not state this" rather than as a call.
    pub(crate) fn to_wire_call_ids(&self) -> u64 {
        PPTP_CALL_IDS_PRESENT | (u64::from(self.lo_call_id) << 16) | u64::from(self.hi_call_id)
    }

    /// Rebuild an association from the wire pair and the two peer addresses.
    ///
    /// `None` means the peer did not carry the field, which is a WITHHOLD on
    /// the import path rather than a default — a session whose handle the
    /// receiver cannot reproduce is one it can never match a packet against.
    /// The addresses come from the session key, and re-canonicalizing through
    /// [`Self::new_in_domain`] keeps the ordering identical to the sender's.
    pub(crate) fn from_wire_call_ids(wire: u64, a: IpAddr, b: IpAddr) -> Option<Self> {
        Self::from_wire_call_ids_in_domain(0, wire, a, b)
    }

    pub(crate) fn from_wire_call_ids_in_domain(
        routing_domain: u32,
        wire: u64,
        a: IpAddr,
        b: IpAddr,
    ) -> Option<Self> {
        if wire & PPTP_CALL_IDS_PRESENT == 0 || wire >> 33 != 0 {
            return None;
        }
        let lo_call_id = ((wire >> 16) & 0xFFFF) as u16;
        let hi_call_id = (wire & 0xFFFF) as u16;
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        Some(Self::new_in_domain(
            routing_domain,
            lo,
            lo_call_id,
            hi,
            hi_call_id,
        ))
    }

    /// The deterministic call handle.
    ///
    /// FNV-1a over the canonical association, written out so it is auditable
    /// and provably identical on both nodes. Never returns 0: a zero handle
    /// would encode as the bare PPTP wire tag, and reserving it keeps "handle
    /// zero" from colliding with any future use of a bare tag.
    pub(crate) fn handle(&self) -> u32 {
        const OFFSET: u32 = 0x811c_9dc5;
        const PRIME: u32 = 0x0100_0193;
        let mut h = OFFSET;
        let mut eat = |bytes: &[u8]| {
            for b in bytes {
                h ^= u32::from(*b);
                h = h.wrapping_mul(PRIME);
            }
        };
        eat(&self.routing_domain.to_be_bytes());
        match self.lo {
            IpAddr::V4(v4) => {
                eat(&[4]);
                eat(&v4.octets());
            }
            IpAddr::V6(v6) => {
                eat(&[6]);
                eat(&v6.octets());
            }
        }
        match self.hi {
            IpAddr::V4(v4) => {
                eat(&[4]);
                eat(&v4.octets());
            }
            IpAddr::V6(v6) => {
                eat(&[6]);
                eat(&v6.octets());
            }
        }
        eat(&self.lo_call_id.to_be_bytes());
        eat(&self.hi_call_id.to_be_bytes());
        if h == 0 { 1 } else { h }
    }
}

/// Reserved: the call-id pair was not carried on the HA sync wire.
///
/// Not the encoding of the pair `(0, 0)` — PPTP call id 0 is not obviously
/// illegal, so an older peer's `serde(default)` zero must not be readable as a
/// real call. Same reasoning as `WIRE_ABSENT` in the discriminator codec.
pub(crate) const PPTP_CALL_IDS_ABSENT: u64 = 0;
/// Present-form tag; the pair rides in the low 32 bits as `(lo << 16) | hi`.
pub(crate) const PPTP_CALL_IDS_PRESENT: u64 = 1 << 32;

/// The TCP/1723 control channel an association was learned on (#7699 stage 3).
///
/// Canonical (lower endpoint first) within its routing domain, so both
/// directions of a control connection name one channel without crossing
/// routing instances. An association must not outlive the channel that taught
/// it: when the control session goes away, the calls it set up are gone whether
/// or not their Call-Disconnect-Notify was ever seen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct ControlChannelId {
    pub(crate) routing_domain: u32,
    lo: (IpAddr, u16),
    hi: (IpAddr, u16),
}

impl ControlChannelId {
    pub(crate) fn new(a: IpAddr, a_port: u16, b: IpAddr, b_port: u16) -> Self {
        Self::new_in_domain(0, a, a_port, b, b_port)
    }

    pub(crate) fn new_in_domain(
        routing_domain: u32,
        a: IpAddr,
        a_port: u16,
        b: IpAddr,
        b_port: u16,
    ) -> Self {
        if (a, a_port) <= (b, b_port) {
            Self {
                routing_domain,
                lo: (a, a_port),
                hi: (b, b_port),
            }
        } else {
            Self {
                routing_domain,
                lo: (b, b_port),
                hi: (a, a_port),
            }
        }
    }

    /// #19304: return the other endpoint's IP on this control channel when `ip`
    /// matches one of the channel's endpoints.
    #[inline]
    pub(crate) fn peer_of(&self, ip: IpAddr) -> Option<IpAddr> {
        if self.lo.0 == ip {
            Some(self.hi.0)
        } else if self.hi.0 == ip {
            Some(self.lo.0)
        } else {
            None
        }
    }

    /// #20076: endpoint IP pair of this control channel.
    #[inline]
    pub(super) fn peer_ips(&self) -> (IpAddr, IpAddr) {
        super::pptp_liveness::control_channel_peer_ips(self.lo.0, self.hi.0)
    }
}

/// A per-call disconnect observed on its PPTP control channel.
///
/// The allocator and call id are the PAC-assigned pair carried by a CDN; the
/// channel and timestamp prevent a delayed notification from removing a
/// different call learned after a tuple or 16-bit id was reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PptpCallDisconnect {
    pub(crate) allocator: IpAddr,
    pub(crate) call_id: u16,
    pub(crate) control: ControlChannelId,
    pub(crate) disconnected_ns: u64,
}

/// #19304: which peer originally sent the paired `CallReply` that installed
/// this local association. Used so only the original reply sender (never the
/// opposite peer spoofing a reverse-direction reply) can perform an idempotent
/// retransmission refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LearnedFrom {
    Unknown,
    Lo,
    Hi,
}

impl LearnedFrom {
    fn from_sender(call: &PptpCall, sender: IpAddr) -> Self {
        if sender == call.lo && call.lo != call.hi {
            Self::Lo
        } else if sender == call.hi && call.lo != call.hi {
            Self::Hi
        } else {
            Self::Unknown
        }
    }

    fn matches_sender(self, call: &PptpCall, sender: IpAddr) -> bool {
        match self {
            Self::Lo => sender == call.lo,
            Self::Hi => sender == call.hi,
            Self::Unknown => false,
        }
    }
}

/// A learned association plus the state that bounds its life.
#[derive(Clone, Debug)]
pub(super) struct AssociationRecord {
    pub(super) call: PptpCall,
    /// The channel that taught it. Removing the channel removes the call.
    pub(super) control: Option<ControlChannelId>,
    /// #19304: original paired reply sender on `control` (for retransmit validation).
    pub(super) learned_from: LearnedFrom,
    /// Stable install time, used to keep a delayed close from deleting a call
    /// learned on a reused TCP tuple.
    pub(super) learned_ns: u64,
    /// Last time a data packet resolved through it, or install time.
    ///
    /// This is what makes the lifetime independent of ever seeing a teardown:
    /// a call whose peer vanished stops refreshing and expires on its own.
    pub(super) last_seen_ns: u64,
    /// #20296: node-wide shared activity clock across all worker replicas of
    /// this call (lock-free throttled atomic `fetch_max` on GRE hits).
    pub(super) shared_last_seen: Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
    /// #20296: last timestamp published to `shared_last_seen`, tracked
    /// independently of `last_seen_ns` so sub-second (>1 pps) GRE streams still
    /// refresh the shared clock every ~1 s.
    pub(super) last_shared_publish_ns: u64,
}

/// #19304: hard cap on active PPTP call associations per TCP/1723 control
/// channel so a single policy-admitted host cannot exhaust table capacity.
pub(crate) const MAX_CALLS_PER_CONTROL_CHANNEL: usize = 64;

/// How long an association survives with no data traffic resolving through it.
///
/// **This is the bound on mis-attribution exposure, not a memory policy.** The
/// hazard is not that a dead association wastes a map entry — it is that PPTP
/// call ids are 16 bits and REUSED, so a stale association pairs a NEW call's
/// packets onto a DEAD call's handle. Traffic for call B resolving to call A's
/// session is a correctness failure with security-adjacent consequences, and
/// this constant is how long that window can stay open when a
/// Call-Disconnect-Notify is never seen.
///
/// Fifteen minutes: long enough that a live call idle between transfers is not
/// torn down under it (data traffic refreshes it, and a call with no data for
/// this long is not carrying anything), short enough to bound the window. It is
/// a ceiling, not a target — the ordinary path is the explicit teardown, and
/// the control-channel binding removes a whole channel's calls at once.
pub(crate) const ASSOCIATION_IDLE_TIMEOUT_NS: u64 = 15 * 60 * 1_000_000_000;

/// Why an association was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PptpInstallError {
    /// A DIFFERENT association already derived this handle.
    ///
    /// Fail closed, matching the posture of every other derived-name collision
    /// in this tree (#5277 composed route-maps, #5116 redistribute aliases,
    /// #7625 the reserved deny name): refuse rather than let two calls share an
    /// identity, which is the exact collapse this class exists to prevent.
    HandleCollision { existing: PptpCall, handle: u32 },
    /// A DIFFERENT call between the same peer pair already owns one of this
    /// call's `(allocator, peer, call-id)` aliases (#11053, peer-scoped #19304).
    ///
    /// Data resolution is BY ALIAS ([`PptpAssociations::resolve_and_touch_in_domain`]),
    /// so silently overwriting the entry would re-point the earlier call's data
    /// at the new handle — the same identity collapse as a handle collision,
    /// through the other index. Refused, with no mutation, for the same reason.
    /// `owner` is the handle that already owns the alias.
    AllocatorCollision {
        allocator: IpAddr,
        call_id: u16,
        owner: u32,
    },
    /// #19304: this control channel already holds
    /// [`MAX_CALLS_PER_CONTROL_CHANNEL`] active calls. Refused with no
    /// mutation so a single host cannot exhaust the PPTP association table.
    ChannelCallLimitReached {
        control: ControlChannelId,
        limit: usize,
    },
}

/// Cumulative PPTP association lifecycle and fail-closed install outcomes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PptpCounters {
    pub(crate) unassociated: u64,
    pub(crate) expired_idle: u64,
    pub(crate) handle_collisions: u64,
    pub(crate) allocator_collisions: u64,
}

/// #19304: secondary per-`(routing_domain, allocator, call_id)` handle slot
/// used ONLY for the SNAT-aware embedded-ICMP fallback when the quoted source
/// IP is post-SNAT (not the pre-NAT peer IP stored in `PptpCall`). Zero heap
/// allocation in the common single-owner case; transitions cleanly back to
/// `One` when a sharing call is removed, and fails closed (`None`) whenever
/// multiple clients share the same `(domain, allocator, call_id)`.
enum DstCallHandles {
    One(u32),
    Many(Vec<u32>),
}

/// The learned associations, indexed for packet resolution.
#[derive(Default)]
pub(crate) struct PptpAssociations {
    /// `(routing-domain, allocator, peer, call-id it allocated) -> handle`.
    ///
    /// A packet is keyed on `(dst, src, call_id)` because the Call ID it
    /// carries belongs to the destination peer and is only disambiguated for
    /// tunnels between `(src, dst)` (#19304). Scoping by `peer` prevents one
    /// client's call to a PAC from colliding with another client's call on the
    /// same PAC Call ID. Two entries per call — one per peer direction — make
    /// both directions resolve to one handle.
    pub(super) by_allocator: FxHashMap<(u32, IpAddr, IpAddr, u16), u32>,
    /// #19304: O(1) secondary index `(routing-domain, allocator, call-id) ->
    /// owning handle(s)` for unique-owner SNAT embedded-ICMP fallback.
    by_dst_call: FxHashMap<(u32, IpAddr, u16), DstCallHandles>,
    /// `handle -> record`, for teardown, expiry and collision detection.
    pub(super) by_handle: FxHashMap<u32, AssociationRecord>,
    /// #19303: secondary index `control_channel -> handles` so channel presence
    /// probes and channel teardowns are O(1) / O(calls on channel) instead of
    /// scanning every association in `by_handle`.
    pub(super) by_control: FxHashMap<ControlChannelId, Vec<u32>>,
    /// #20076: O(1) count of control-less HA-synced associations per canonical
    /// `(routing_domain, lo_ip, hi_ip)` peer pair so `has_control_channel`
    /// returns `true` for post-failover CDN, StopControl, and TCP/1723 FIN/RST
    /// teardown without scanning `by_handle`.
    control_less_by_peers: FxHashMap<(u32, IpAddr, IpAddr), usize>,
    /// #20296: optional node-wide shared GRE liveness clock registry.
    pub(super) shared_liveness: Option<std::sync::Arc<super::pptp_liveness::PptpSharedLiveness>>,
    /// Version-1 packets that resolved to no association.
    ///
    /// **Expected non-zero during startup and after a restart**, and after any
    /// event that loses control-channel state: the association is learned from
    /// the control channel, so data packets legitimately arrive before it. This
    /// counter is a "PPTP is running unattributed" signal, NOT an error rate,
    /// and reading it as one is how a routinely non-zero counter gets ignored.
    unassociated: u64,
    pub(super) expired_idle: u64,
    handle_collisions: u64,
    allocator_collisions: u64,
}

impl PptpAssociations {
    /// Learn a call. Idempotent for an identical association.
    ///
    /// #11053: the alias check runs BEFORE either insert, so a refusal mutates
    /// nothing — there is no half-installed `by_handle` row to roll back.
    pub(crate) fn install(
        &mut self,
        call: PptpCall,
        control: ControlChannelId,
        now_ns: u64,
    ) -> Result<u32, PptpInstallError> {
        self.install_with_control(call, Some(control), LearnedFrom::Unknown, now_ns)
    }

    /// #19304: learn a call from a paired `CallReply` sent by `reply_sender`,
    /// recording which peer sent the reply so only that same sender may later
    /// perform an idempotent retransmission refresh.
    pub(crate) fn install_from_sender(
        &mut self,
        call: PptpCall,
        control: ControlChannelId,
        reply_sender: IpAddr,
        now_ns: u64,
    ) -> Result<u32, PptpInstallError> {
        let learned_from = LearnedFrom::from_sender(&call, reply_sender);
        self.install_with_control(call, Some(control), learned_from, now_ns)
    }

    fn install_with_control(
        &mut self,
        call: PptpCall,
        control: Option<ControlChannelId>,
        learned_from: LearnedFrom,
        now_ns: u64,
    ) -> Result<u32, PptpInstallError> {
        let handle = call.handle();
        match self.by_handle.get(&handle) {
            Some(existing) if existing.call == call => {
                // An imported association has no local TCP channel. Refreshing
                // an identical record must not erase an existing local binding:
                // its FIN/RST still needs to clean up this association.
                // #15950: a control-less (synced) re-install must NOT advance
                // learned_ns — that would defeat the learned_ns <= closed_ns /
                // <= disconnected_ns fences for a close stamped before the
                // replication. Only a real (re)learn on a control channel
                // restarts the fence clock; last_seen always refreshes.
                let was_control_less_synced = Self::is_control_less_synced(existing);
                let is_local_learn = control.is_some();
                let old_control = existing.control;
                let new_control = control.or(old_control);
                if old_control != new_control
                    && let Some(next) = new_control
                    && self
                        .by_control
                        .get(&next)
                        .is_some_and(|handles| handles.len() >= MAX_CALLS_PER_CONTROL_CHANNEL)
                {
                    return Err(PptpInstallError::ChannelCallLimitReached {
                        control: next,
                        limit: MAX_CALLS_PER_CONTROL_CHANNEL,
                    });
                }
                let mut now_control_less_synced = was_control_less_synced;
                self.by_handle.entry(handle).and_modify(|r| {
                    r.control = new_control;
                    if learned_from != LearnedFrom::Unknown {
                        r.learned_from = learned_from;
                    }
                    if is_local_learn {
                        r.learned_ns = now_ns;
                    }
                    r.last_seen_ns = now_ns;
                    now_control_less_synced = Self::is_control_less_synced(r);
                });
                if was_control_less_synced && !now_control_less_synced {
                    self.dec_control_less_peer(call);
                }
                if old_control != new_control {
                    if let Some(prev) = old_control {
                        self.unlink_control_handle(prev, handle);
                    }
                    if let Some(next) = new_control {
                        self.link_control_handle(next, handle);
                    }
                }
                return Ok(handle);
            }
            Some(existing) => {
                self.handle_collisions = self.handle_collisions.saturating_add(1);
                return Err(PptpInstallError::HandleCollision {
                    existing: existing.call,
                    handle,
                });
            }
            None => {}
        }
        // #20076: if a live control-bound call collides on a reused call-ID
        // alias with a stale control-less HA-synced record, evict that stale
        // synced record before checking for real live collisions.
        self.evict_stale_synced_collision_owners(call, handle, control, now_ns);
        // A new handle, but the peer-scoped aliases it needs may belong to
        // another call between the same two peers. Each side's
        // `(allocator, peer, call-id it allocated)` must be unowned or owned
        // by THIS handle.
        for (allocator, peer, call_id) in [
            (call.lo, call.hi, call.lo_call_id),
            (call.hi, call.lo, call.hi_call_id),
        ] {
            if let Some(owner) = self
                .by_allocator
                .get(&(call.routing_domain, allocator, peer, call_id))
                && *owner != handle
            {
                self.allocator_collisions = self.allocator_collisions.saturating_add(1);
                return Err(PptpInstallError::AllocatorCollision {
                    allocator,
                    call_id,
                    owner: *owner,
                });
            }
        }
        // #19304: enforce per-channel active call cap before mutating either map.
        if let Some(c) = control
            && self
                .by_control
                .get(&c)
                .is_some_and(|handles| handles.len() >= MAX_CALLS_PER_CONTROL_CHANNEL)
        {
            return Err(PptpInstallError::ChannelCallLimitReached {
                control: c,
                limit: MAX_CALLS_PER_CONTROL_CHANNEL,
            });
        }
        let shared_last_seen = self
            .shared_liveness
            .as_ref()
            .map(|liveness| liveness.attach(call, now_ns));
        let rec = AssociationRecord {
            call,
            control,
            learned_from,
            learned_ns: now_ns,
            last_seen_ns: now_ns,
            shared_last_seen,
            last_shared_publish_ns: now_ns,
        };
        let is_control_less_synced = Self::is_control_less_synced(&rec);
        self.by_handle.insert(handle, rec);
        if is_control_less_synced {
            self.inc_control_less_peer(call);
        }
        self.by_allocator.insert(
            (call.routing_domain, call.lo, call.hi, call.lo_call_id),
            handle,
        );
        self.by_allocator.insert(
            (call.routing_domain, call.hi, call.lo, call.hi_call_id),
            handle,
        );
        self.link_dst_call((call.routing_domain, call.lo, call.lo_call_id), handle);
        self.link_dst_call((call.routing_domain, call.hi, call.hi_call_id), handle);
        if let Some(c) = control {
            self.link_control_handle(c, handle);
        }
        Ok(handle)
    }

    fn link_dst_call(&mut self, key: (u32, IpAddr, u16), handle: u32) {
        match self.by_dst_call.get_mut(&key) {
            None => {
                self.by_dst_call.insert(key, DstCallHandles::One(handle));
            }
            Some(DstCallHandles::One(existing)) if *existing == handle => {}
            Some(slot @ DstCallHandles::One(_)) => {
                let prev = match *slot {
                    DstCallHandles::One(h) => h,
                    DstCallHandles::Many(_) => unreachable!(),
                };
                *slot = DstCallHandles::Many(vec![prev, handle]);
            }
            Some(DstCallHandles::Many(handles)) => {
                if !handles.contains(&handle) {
                    handles.push(handle);
                }
            }
        }
    }

    fn unlink_dst_call(&mut self, key: (u32, IpAddr, u16), handle: u32) {
        let remove_key = match self.by_dst_call.get_mut(&key) {
            None => false,
            Some(DstCallHandles::One(existing)) => *existing == handle,
            Some(slot @ DstCallHandles::Many(_)) => {
                let mut promote_single = None;
                let mut empty = false;
                if let DstCallHandles::Many(handles) = slot {
                    if let Some(pos) = handles.iter().position(|&h| h == handle) {
                        handles.swap_remove(pos);
                    }
                    if handles.is_empty() {
                        empty = true;
                    } else if handles.len() == 1 {
                        promote_single = Some(handles[0]);
                    }
                }
                if let Some(single) = promote_single {
                    *slot = DstCallHandles::One(single);
                }
                empty
            }
        };
        if remove_key {
            self.by_dst_call.remove(&key);
        }
    }

    /// #19304: number of active local calls currently bound to `control`.
    #[cfg(test)]
    #[inline]
    pub(crate) fn active_calls_on_control(&self, control: ControlChannelId) -> usize {
        self.by_control.get(&control).map_or(0, Vec::len)
    }

    /// #19304: whether `call` is already installed on `control` and was
    /// originally learned from `reply_sender` (allowing idempotent TCP
    /// retransmission of an already-paired `CallReply` from the same sender
    /// while rejecting reverse-direction spoofing).
    #[inline]
    pub(crate) fn has_call_on_control_from(
        &self,
        call: PptpCall,
        control: ControlChannelId,
        reply_sender: IpAddr,
    ) -> bool {
        self.by_handle.get(&call.handle()).is_some_and(|rec| {
            rec.call == call
                && rec.control == Some(control)
                && rec.learned_from.matches_sender(&call, reply_sender)
        })
    }

    fn link_control_handle(&mut self, control: ControlChannelId, handle: u32) {
        let handles = self.by_control.entry(control).or_default();
        if !handles.contains(&handle) {
            handles.push(handle);
        }
    }

    fn unlink_control_handle(&mut self, control: ControlChannelId, handle: u32) {
        if let Some(handles) = self.by_control.get_mut(&control) {
            if let Some(pos) = handles.iter().position(|&h| h == handle) {
                handles.swap_remove(pos);
            }
            if handles.is_empty() {
                self.by_control.remove(&control);
            }
        }
    }

    fn inc_control_less_peer(&mut self, call: PptpCall) {
        *self
            .control_less_by_peers
            .entry((call.routing_domain, call.lo, call.hi))
            .or_insert(0) += 1;
    }

    fn dec_control_less_peer(&mut self, call: PptpCall) {
        let key = (call.routing_domain, call.lo, call.hi);
        if let Some(count) = self.control_less_by_peers.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.control_less_by_peers.remove(&key);
            }
        }
    }

    /// #19303 / #20076: O(1) check whether this worker holds any local PPTP
    /// association bound to `control`, OR any post-failover control-less synced
    /// association between `control`'s exact peer pair in its routing domain
    /// (short-circuits without hashing when both maps are empty).
    #[inline]
    pub(crate) fn has_control_channel(&self, control: ControlChannelId) -> bool {
        if !self.by_control.is_empty() && self.by_control.contains_key(&control) {
            return true;
        }
        if !self.control_less_by_peers.is_empty() {
            let (a, b) = control.peer_ips();
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            return self
                .control_less_by_peers
                .contains_key(&(control.routing_domain, lo, hi));
        }
        false
    }

    /// #19304: O(1) non-touching peer-scoped lookup used by embedded-ICMP
    /// error resolution (`icmp_embed::resolve_quoted_pptp_discriminator_gated`).
    /// Requires both peers (`src`, `dst`) and `call_id` in `routing_domain`.
    pub(crate) fn resolve_peers_in_domain(
        &self,
        routing_domain: u32,
        src: IpAddr,
        dst: IpAddr,
        call_id: u16,
    ) -> Option<u32> {
        let handle = *self
            .by_allocator
            .get(&(routing_domain, dst, src, call_id))?;
        let rec = self.by_handle.get(&handle)?;
        if !rec.call.permits_data_peers(src, dst) {
            return None;
        }
        Some(handle)
    }

    /// #19304: O(1) non-touching unique-owner lookup by
    /// `(routing_domain, dst, call_id)`, used ONLY as the SNAT fallback in
    /// `icmp_embed::resolve_quoted_pptp_discriminator_gated` when a quoted
    /// post-SNAT source IP does not equal the pre-NAT peer IP in `PptpCall`.
    /// Fails closed (`None`) whenever multiple peers share `(domain, dst, call_id)`.
    pub(crate) fn resolve_unique_allocator_in_domain(
        &self,
        routing_domain: u32,
        dst: IpAddr,
        call_id: u16,
    ) -> Option<u32> {
        match self.by_dst_call.get(&(routing_domain, dst, call_id)) {
            Some(DstCallHandles::One(handle)) => Some(*handle),
            Some(DstCallHandles::Many(_)) | None => None,
        }
    }

    /// Test-only single-peer convenience lookup by `(dst, call_id)`.
    ///
    /// Production callers MUST use [`Self::resolve_and_touch_in_domain`] (data
    /// path) or [`Self::resolve_peers_in_domain`] (embedded ICMP) so lookups
    /// are O(1) and peer-scoped (#19304). Returns `Some(handle)` iff exactly
    /// one peer entry matches `(routing_domain, dst, _, call_id)`.
    #[cfg(test)]
    pub(crate) fn resolve(&self, dst: IpAddr, call_id: u16) -> Option<u32> {
        self.resolve_in_domain(0, dst, call_id)
    }

    #[cfg(test)]
    pub(crate) fn resolve_in_domain(
        &self,
        routing_domain: u32,
        dst: IpAddr,
        call_id: u16,
    ) -> Option<u32> {
        self.resolve_unique_allocator_in_domain(routing_domain, dst, call_id)
    }

    /// The data-path form: resolve AND refresh the association's idle clock.
    ///
    /// Refreshing on use is what makes [`ASSOCIATION_IDLE_TIMEOUT_NS`] mean "no
    /// traffic" rather than "old". A long-lived call carrying data is never
    /// expired under it; a call whose peer vanished stops refreshing and ages
    /// out without anyone announcing its death.
    ///
    /// **WIRED as of #7699's data-channel resolve.** This comment previously
    /// said there was no production caller and that the packet-path dispatch had
    /// not changed it — true when written: the dispatch wired the CONTROL
    /// channel, and the DATA channel was a separate join that
    /// `gre_discriminator` refused outright. That join is
    /// `gre_discriminator::pptp_data_session_flow`, called from the descriptor
    /// loop, and it reaches this function for every version-1 GRE packet.
    ///
    /// So the consequence that comment recorded is gone: the idle clock now
    /// advances on DATA, which is what makes the timeout mean "no traffic"
    /// rather than "old". It previously advanced only at install, bounding an
    /// association's life from when it was LEARNED — conservative (it expired
    /// sooner, never later), but wrong, because expiring a live call frees a
    /// 16-bit id that is REUSED.
    pub(crate) fn resolve_and_touch(
        &mut self,
        src: IpAddr,
        dst: IpAddr,
        call_id: u16,
        now_ns: u64,
    ) -> Option<u32> {
        self.resolve_and_touch_in_domain(0, src, dst, call_id, now_ns)
    }

    pub(crate) fn resolve_and_touch_in_domain(
        &mut self,
        routing_domain: u32,
        src: IpAddr,
        dst: IpAddr,
        call_id: u16,
        now_ns: u64,
    ) -> Option<u32> {
        let handle = *self
            .by_allocator
            .get(&(routing_domain, dst, src, call_id))?;
        let rec = self.by_handle.get_mut(&handle)?;
        if !rec.call.permits_data_peers(src, dst) {
            return None;
        }
        rec.last_seen_ns = now_ns;
        // #20296: throttled lock-free update to the node-wide call liveness
        // clock so sibling worker replicas never prematurely expire live calls,
        // comparing against dedicated `last_shared_publish_ns` so sub-second
        // (>1 pps) GRE streams still publish every ~1 s.
        if let Some(shared) = rec.shared_last_seen.as_ref()
            && now_ns.saturating_sub(rec.last_shared_publish_ns)
                >= super::pptp_liveness::PPTP_SHARED_LIVENESS_THROTTLE_NS
        {
            shared.fetch_max(now_ns, std::sync::atomic::Ordering::Release);
            rec.last_shared_publish_ns = now_ns;
        }
        Some(handle)
    }
    /// The call behind this handle, for the HA sync producer (#13965).
    pub(crate) fn call_for_handle(&self, handle: u32) -> Option<PptpCall> {
        self.by_handle.get(&handle).map(|rec| rec.call)
    }

    /// The wire call-id pair behind this handle, or ABSENT when unknown.
    pub(crate) fn wire_call_ids_for_handle(&self, handle: u32) -> u64 {
        self.call_for_handle(handle)
            .map_or(PPTP_CALL_IDS_ABSENT, |call| call.to_wire_call_ids())
    }
    /// #13965: install an association learned from an HA-synced session import.
    /// No local TCP control-channel binding exists; the idle expiry remains the
    /// lifetime bound. An identical already-learned association keeps its real
    /// control binding so local FIN/RST cleanup is preserved.
    pub(crate) fn install_synced_association(
        &mut self,
        call: PptpCall,
        now_ns: u64,
    ) -> Result<u32, PptpInstallError> {
        self.install_with_control(call, None, LearnedFrom::Unknown, now_ns)
    }


    /// Forget a call, by handle. Returns whether anything was removed.
    pub(crate) fn remove(&mut self, handle: u32) -> bool {
        let Some(rec) = self.by_handle.remove(&handle) else {
            return false;
        };
        let call = rec.call;
        let was_control_less_synced = Self::is_control_less_synced(&rec);
        drop(rec.shared_last_seen);
        if was_control_less_synced {
            self.dec_control_less_peer(call);
        }
        if let Some(liveness) = self.shared_liveness.as_ref() {
            liveness.prune_if_unused(&call);
        }
        self.by_allocator
            .remove(&(call.routing_domain, call.lo, call.hi, call.lo_call_id));
        self.by_allocator
            .remove(&(call.routing_domain, call.hi, call.lo, call.hi_call_id));
        self.unlink_dst_call((call.routing_domain, call.lo, call.lo_call_id), handle);
        self.unlink_dst_call((call.routing_domain, call.hi, call.hi_call_id), handle);
        if let Some(c) = rec.control {
            self.unlink_control_handle(c, handle);
        }
        true
    }

    /// Count a version-1 packet that resolved to nothing.
    pub(crate) fn note_unassociated(&mut self) {
        self.unassociated = self.unassociated.saturating_add(1);
    }

    pub(crate) fn unassociated(&self) -> u64 {
        self.unassociated
    }
    pub(crate) fn counters(&self) -> PptpCounters {
        PptpCounters {
            unassociated: self.unassociated,
            expired_idle: self.expired_idle,
            handle_collisions: self.handle_collisions,
            allocator_collisions: self.allocator_collisions,
        }
    }

    /// #16609: does the record behind `handle` still exist?
    pub(crate) fn has_handle(&self, handle: u32) -> bool {
        self.by_handle.contains_key(&handle)
    }

    /// #16609 / #19304: the error `install` WOULD return for `(call, control)`,
    /// without counting it. `install`'s refusal is counted exactly once, at the
    /// attempt; the retry classifier uses this to tell transient from permanent
    /// without inflating the collision counters on every retry tick.
    pub(crate) fn install_error_for_control(
        &self,
        call: PptpCall,
        control: ControlChannelId,
        now_ns: u64,
    ) -> Option<PptpInstallError> {
        let handle = call.handle();
        match self.by_handle.get(&handle) {
            Some(existing) if existing.call == call => {
                if existing.control != Some(control)
                    && self
                        .by_control
                        .get(&control)
                        .is_some_and(|handles| handles.len() >= MAX_CALLS_PER_CONTROL_CHANNEL)
                {
                    return Some(PptpInstallError::ChannelCallLimitReached {
                        control,
                        limit: MAX_CALLS_PER_CONTROL_CHANNEL,
                    });
                }
                return None;
            }
            Some(existing) => {
                return Some(PptpInstallError::HandleCollision {
                    existing: existing.call,
                    handle,
                });
            }
            None => {}
        }
        for (allocator, peer, call_id) in [
            (call.lo, call.hi, call.lo_call_id),
            (call.hi, call.lo, call.hi_call_id),
        ] {
            if let Some(owner) = self
                .by_allocator
                .get(&(call.routing_domain, allocator, peer, call_id))
                && *owner != handle
                && !self
                    .by_handle
                    .get(owner)
                    .is_some_and(|rec| Self::is_control_less_synced(rec) && rec.learned_ns <= now_ns)
            {
                return Some(PptpInstallError::AllocatorCollision {
                    allocator,
                    call_id,
                    owner: *owner,
                });
            }
        }
        if self
            .by_control
            .get(&control)
            .is_some_and(|handles| handles.len() >= MAX_CALLS_PER_CONTROL_CHANNEL)
        {
            return Some(PptpInstallError::ChannelCallLimitReached {
                control,
                limit: MAX_CALLS_PER_CONTROL_CHANNEL,
            });
        }
        None
    }

    /// #16609: when the association behind `handle` was learned.
    pub(crate) fn learned_ns_for_handle(&self, handle: u32) -> Option<u64> {
        self.by_handle.get(&handle).map(|rec| rec.learned_ns)
    }

    pub(crate) fn len(&self) -> usize {
        self.by_handle.len()
    }

    /// Force an association in at a CHOSEN handle, so the collision arm is
    /// reachable from a test.
    ///
    /// FNV-1a collisions are not constructible by hand, so without this seam
    /// `PptpInstallError::HandleCollision` would be an untested fail-closed
    /// path — the shape that quietly rots into a fail-open one. Test-only.
    #[cfg(test)]
    pub(crate) fn force_handle_for_test(&mut self, call: PptpCall, handle: u32) {
        self.by_handle.insert(
            handle,
            AssociationRecord {
                call,
                control: Some(ControlChannelId::new_in_domain(
                    call.routing_domain,
                    call.lo,
                    1723,
                    call.hi,
                    1723,
                )),
                learned_from: LearnedFrom::Unknown,
                learned_ns: 0,
                last_seen_ns: 0,
                shared_last_seen: None,
                last_shared_publish_ns: 0,
            },
        );
        self.by_allocator.insert(
            (call.routing_domain, call.lo, call.hi, call.lo_call_id),
            handle,
        );
        self.by_allocator.insert(
            (call.routing_domain, call.hi, call.lo, call.hi_call_id),
            handle,
        );
        self.link_dst_call((call.routing_domain, call.lo, call.lo_call_id), handle);
        self.link_dst_call((call.routing_domain, call.hi, call.hi_call_id), handle);
    }
}

#[cfg(test)]
mod tests_7699 { use super::*;
use crate::session::TunnelDiscriminator;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The control channel a fixture's calls are learned on. Stage-3 cells that
/// care about the channel build their own.
fn ctl(a: IpAddr, b: IpAddr) -> ControlChannelId {
    ControlChannelId::new(a, 49152, b, 1723)
}

/// THE PROPERTY THE WHOLE DESIGN EXISTS FOR: both directions of one call
/// resolve to the SAME handle.
///
/// A→B carries the call ID B allocated; B→A carries the one A allocated.
/// They are different values, and a discriminator built from either would
/// differ per direction — which is why #8382 was closed. Resolving through
/// the association makes the class direction-symmetric.
#[test]
fn both_directions_of_one_call_resolve_to_one_handle_7699() {
    let (a, b) = (ip("198.51.100.7"), ip("203.0.113.9"));
    let (a_id, b_id) = (0x1111u16, 0x2222u16);
    let mut t = PptpAssociations::default();
    let handle = t
        .install(PptpCall::new(a, a_id, b, b_id), ctl(a, b), 0)
        .expect("install");

    // A→B carries B's call id, so it is keyed on the destination B.
    assert_eq!(
        t.resolve(b, b_id),
        Some(handle),
        "the A->B direction must resolve to the call handle"
    );
    // B→A carries A's call id, keyed on destination A.
    assert_eq!(
        t.resolve(a, a_id),
        Some(handle),
        "the B->A direction must resolve to the SAME handle; if these two \
         differ, the reply is looked up under a key the forward session's \
         reverse companion does not equal and it matches NO session"
    );
}

/// Criterion 2: two simultaneous calls between the SAME endpoints must not
/// alias. This is the case that motivated the whole issue.
#[test]
fn two_calls_between_one_endpoint_pair_get_distinct_handles_7699() {
    let (a, b) = (ip("198.51.100.7"), ip("203.0.113.9"));
    let mut t = PptpAssociations::default();
    let h1 = t
        .install(PptpCall::new(a, 0x1001, b, 0x2001), ctl(a, b), 0)
        .expect("call 1");
    let h2 = t
        .install(PptpCall::new(a, 0x1002, b, 0x2002), ctl(a, b), 0)
        .expect("call 2");
    assert_ne!(
        h1, h2,
        "two calls between one endpoint pair shared a handle, so they share \
         a session: one policy decision, one NAT state, one counter set"
    );
    assert_eq!(t.resolve(b, 0x2001), Some(h1));
    assert_eq!(t.resolve(b, 0x2002), Some(h2));
}

/// The handle must depend on EVERY component, varied ONE AT A TIME.
///
/// This cell exists because the two-calls cell below could not see it. That
/// fixture varies both call IDs together, so a handle that ignored one of
/// them still separated the two calls and the cell stayed green — an
/// escaped mutation found by dropping `hi_call_id` from the derivation.
///
/// A handle blind to one component collides for every pair of calls that
/// differ only in it, which is two calls sharing one session: the exact
/// collapse this class exists to prevent. Varying one axis at a time is the
/// only shape that catches it.
#[test]
fn the_handle_depends_on_every_component_7699() {
    let (a, b) = (ip("198.51.100.7"), ip("203.0.113.9"));
    let base = PptpCall::new(a, 0x1111, b, 0x2222);
    let h = base.handle();

    for (what, other) in [
        (
            "the call id allocated by A",
            PptpCall::new(a, 0x9999, b, 0x2222),
        ),
        (
            "the call id allocated by B",
            PptpCall::new(a, 0x1111, b, 0x9999),
        ),
        (
            "peer A's address",
            PptpCall::new(ip("198.51.100.8"), 0x1111, b, 0x2222),
        ),
        (
            "peer B's address",
            PptpCall::new(a, 0x1111, ip("203.0.113.10"), 0x2222),
        ),
    ] {
        assert_ne!(
            h,
            other.handle(),
            "the handle ignores {what}: two calls differing only in it would \
             share one handle, and therefore one session"
        );
    }
}

/// The handle must be a pure function of the association — same value from
/// either argument order, and from a freshly built table.
///
/// This is what lets both HA nodes compute it without a translation table,
/// which is the reason it is derived rather than allocated.
#[test]
fn the_handle_is_deterministic_and_order_independent_7699() {
    let (a, b) = (ip("198.51.100.7"), ip("203.0.113.9"));
    let forward = PptpCall::new(a, 0x1111, b, 0x2222);
    let reversed = PptpCall::new(b, 0x2222, a, 0x1111);
    assert_eq!(
        forward, reversed,
        "the association must canonicalize, or the two peers store two rows \
         for one call"
    );
    assert_eq!(
        forward.handle(),
        reversed.handle(),
        "the handle must not depend on which peer's half was seen first — \
         the standby derives it from the synced association, not from the \
         order the active happened to learn it in"
    );
}

/// FAIL CLOSED on a handle collision, matching #5277 / #5116 / #7625.
///
/// Reached through a test seam because FNV-1a collisions are not
/// constructible by hand. Without the seam this arm would be untested, and
/// an untested fail-closed path is the one that quietly becomes fail-open.
#[test]
fn a_handle_collision_is_refused_not_merged_7699() {
    let (a, b) = (ip("198.51.100.7"), ip("203.0.113.9"));
    let squatter = PptpCall::new(a, 0x1001, b, 0x2001);
    let victim = PptpCall::new(a, 0x3003, b, 0x4004);
    let handle = victim.handle();

    let mut t = PptpAssociations::default();
    t.force_handle_for_test(squatter, handle);

    match t.install(victim, ctl(a, b), 0) {
        Err(PptpInstallError::HandleCollision {
            existing,
            handle: h,
        }) => {
            assert_eq!(existing, squatter);
            assert_eq!(h, handle);
        }
        other => panic!(
            "a colliding association must be REFUSED, not merged; two calls \
             sharing one handle share one session, which is the collapse \
             this class exists to prevent. Got {other:?}"
        ),
    }
    // NEGATIVE CONTROL, on a CLEAN table: re-installing the identical
    // association is idempotent, not a collision — otherwise a re-learn on
    // a retransmitted control message would refuse a call that is already
    // correct, and the guard would be indistinguishable from one that
    // refuses everything.
    //
    // It must not reuse the forced table above: `squatter` was planted at
    // VICTIM's handle there, so installing it would go to its own handle
    // and the assertion would be about the seam rather than about
    // idempotence.
    let mut clean = PptpAssociations::default();
    let first = clean
        .install(squatter, ctl(a, b), 0)
        .expect("first install");
    assert_eq!(
        clean.install(squatter, ctl(a, b), 0),
        Ok(first),
        "re-learning an identical association must be idempotent"
    );
    assert_eq!(clean.len(), 1, "idempotent re-install must not add a row");
}

/// A call cannot take over a peer-scoped `(allocator, peer, call-id)` alias
/// from another handle: data lookup is indexed by this alias, not by the call
/// record (#11053, peer-scoped #19304).
#[test]
fn an_allocator_alias_collision_is_refused_without_repointing_11053() {
    let (a, b) = (ip("198.51.100.7"), ip("203.0.113.9"));
    let original = PptpCall::new(a, 0x1111, b, 0x2222);
    let colliding = PptpCall::new(a, 0x1111, b, 0x3333);
    let mut table = PptpAssociations::default();
    let original_handle = table.install(original, ctl(a, b), 10).expect("original");

    assert_eq!(
        table.install(colliding, ctl(a, b), 20),
        Err(PptpInstallError::AllocatorCollision {
            allocator: a,
            call_id: 0x1111,
            owner: original_handle,
        }),
        "a reused same-peer allocator alias must refuse the second association"
    );
    assert_eq!(table.resolve_peers_in_domain(0, b, a, 0x1111), Some(original_handle));
    assert_eq!(table.resolve_peers_in_domain(0, a, b, 0x2222), Some(original_handle));
    assert_eq!(table.resolve_peers_in_domain(0, a, b, 0x3333), None);
    assert_eq!(table.len(), 1, "refusal must not leave a second handle");
}

/// The unassociated path: resolve to nothing, count, and do NOT drop.
///
/// The counter is expected non-zero at startup and after a restart — data
/// packets legitimately precede the control channel — so it is a "running
/// unattributed" signal, not an error rate.
#[test]
fn an_unassociated_packet_resolves_to_none_and_is_counted_7699() {
    let mut t = PptpAssociations::default();
    assert_eq!(t.resolve(ip("203.0.113.9"), 0x2222), None);
    assert_eq!(t.unassociated(), 0, "resolve must not itself count");
    t.note_unassociated();
    t.note_unassociated();
    assert_eq!(t.unassociated(), 2);
}
/// #13282: counter snapshot must retain all PPTP lifecycle/failure signals.
#[test]
fn pptp_counters_report_unassociated_expiry_and_collisions_13282() {
    let (a, b, c) = (ip("198.51.100.7"), ip("203.0.113.9"), ip("203.0.113.10"));
    let mut table = PptpAssociations::default();
    table.note_unassociated();
    table.note_unassociated();
    let first = PptpCall::new(a, 0x1111, b, 0x2222);
    let second = PptpCall::new(a, 0x3333, c, 0x4444);
    table.install(first, ctl(a, b), 0).expect("first");
    table.install(second, ctl(a, c), 0).expect("second");
    let same_handle_different_call = PptpCall::new(a, 0x5555, b, 0x6666);
    let mut handle_collision = PptpAssociations::default();
    handle_collision.force_handle_for_test(first, same_handle_different_call.handle());
    assert!(matches!(
        handle_collision.install(same_handle_different_call, ctl(a, b), 1),
        Err(PptpInstallError::HandleCollision { .. })
    ));
    let alias_collision = PptpCall::new(a, 0x1111, b, 0x7777);
    assert!(matches!(
        table.install(alias_collision, ctl(a, b), 1),
        Err(PptpInstallError::AllocatorCollision { .. })
    ));
    assert_eq!(
        table.expire_idle(ASSOCIATION_IDLE_TIMEOUT_NS + 1, ASSOCIATION_IDLE_TIMEOUT_NS),
        2
    );
    let counters = table.counters();
    assert_eq!(counters.unassociated, 2);
    assert_eq!(counters.expired_idle, 2);
    assert_eq!(counters.allocator_collisions, 1);
    assert_eq!(handle_collision.counters().handle_collisions, 1);
    let mut sessions = crate::session::SessionTable::new();
    sessions.pptp_mut().note_unassociated();
    sessions
        .pptp_mut()
        .install(first, ctl(a, b), 0)
        .expect("session-table call 1");
    sessions
        .pptp_mut()
        .install(second, ctl(a, c), 0)
        .expect("session-table call 2");
    let _ = sessions.expire_stale_entries_ha(ASSOCIATION_IDLE_TIMEOUT_NS + 1, None);
    assert_eq!(sessions.pptp().counters().expired_idle, 2);
    assert_eq!(sessions.pptp().unassociated(), 1);
}

/// Teardown must remove BOTH allocator entries.
///
/// Leaving one behind is the mis-attribution hazard: PPTP call IDs are
/// 16-bit and REUSED, so a stale half-entry pairs a future call onto a dead
/// handle. Asserted per direction, because removing only the direction the
/// teardown arrived on would pass a single-direction check.
#[test]
fn removing_a_call_clears_both_directions_7699() {
    let (a, b) = (ip("198.51.100.7"), ip("203.0.113.9"));
    let mut t = PptpAssociations::default();
    let handle = t
        .install(PptpCall::new(a, 0x1111, b, 0x2222), ctl(a, b), 0)
        .expect("install");
    assert!(t.remove(handle));
    assert_eq!(t.resolve(a, 0x1111), None, "A-side entry survived teardown");
    assert_eq!(t.resolve(b, 0x2222), None, "B-side entry survived teardown");
    assert_eq!(t.len(), 0);
    assert!(
        !t.remove(handle),
        "a second remove must report nothing removed"
    );
}

/// The end-to-end property: a session keyed on a PPTP handle has a reverse
/// companion keyed on the SAME handle, so a reply matches it.
///
/// This is the assertion #8382 could not make, and the reason that slice
/// was closed rather than landed.
#[test]
fn a_pptp_session_reverse_companion_keeps_the_handle_7699() {
    let call = PptpCall::new(ip("198.51.100.7"), 0x1111, ip("203.0.113.9"), 0x2222);
    let handle = call.handle();
    let disc = TunnelDiscriminator::Pptp(handle);
    assert_eq!(
        crate::session::key::reverse_direction_discriminator_for_test(disc),
        disc,
        "the reverse companion must carry the same handle; if this ever \
         transforms, a reply is looked up under a key the stored companion \
         does not equal and matches no session at all"
    );
}
}

#[cfg(test)]
mod routing_domain_13681_tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn ctl(a: IpAddr, b: IpAddr) -> ControlChannelId {
        ControlChannelId::new(a, 49152, b, 1723)
    }

    #[test]
    fn identical_pptp_calls_in_two_routing_domains_coexist_and_teardown_is_scoped_13681() {
        let (a, b) = (ip("198.51.100.7"), ip("203.0.113.9"));
        let call_vrf1 = PptpCall::new_in_domain(100_001, a, 0x1111, b, 0x2222);
        let call_vrf2 = PptpCall::new_in_domain(100_002, a, 0x1111, b, 0x2222);
        assert_ne!(
            call_vrf1, call_vrf2,
            "routing domain must separate PPTP calls"
        );
        assert_ne!(
            call_vrf1.handle(),
            call_vrf2.handle(),
            "handle must carry routing domain"
        );
        assert_eq!(
            call_vrf1.to_wire_call_ids(),
            call_vrf2.to_wire_call_ids(),
            "the routing domain comes from the session sync key, not a wire-format change"
        );
        assert_eq!(
            PptpCall::from_wire_call_ids_in_domain(100_001, call_vrf1.to_wire_call_ids(), a, b),
            Some(call_vrf1)
        );
        assert_eq!(
            PptpCall::from_wire_call_ids_in_domain(100_002, call_vrf2.to_wire_call_ids(), a, b),
            Some(call_vrf2)
        );

        let ctl1 = ControlChannelId::new_in_domain(100_001, a, 49152, b, 1723);
        let ctl2 = ControlChannelId::new_in_domain(100_002, a, 49152, b, 1723);
        assert_ne!(ctl1, ctl2, "routing domain must separate control channels");
        let mut t = PptpAssociations::default();
        let h1 = t.install(call_vrf1, ctl1, 1).expect("vrf1 install");
        let h2 = t
            .install(call_vrf2, ctl2, 2)
            .expect("vrf2 install must not collide with vrf1");
        assert_ne!(h1, h2);
        assert_eq!(t.len(), 2);
        assert_eq!(t.resolve_in_domain(100_001, b, 0x2222), Some(h1));
        assert_eq!(t.resolve_in_domain(100_002, b, 0x2222), Some(h2));
        assert_eq!(t.resolve_in_domain(100_001, a, 0x1111), Some(h1));
        assert_eq!(t.resolve_in_domain(100_002, a, 0x1111), Some(h2));
        assert_eq!(
            t.resolve_and_touch_in_domain(100_002, a, b, 0x2222, 9),
            Some(h2)
        );

        let disconnect = PptpCallDisconnect {
            allocator: a,
            call_id: 0x1111,
            control: ctl1,
            disconnected_ns: 10,
        };
        assert!(
            t.forget_call_disconnected_by(disconnect),
            "vrf1 CDN must tear down its own call"
        );
        assert_eq!(t.resolve_in_domain(100_001, b, 0x2222), None);
        assert_eq!(
            t.resolve_in_domain(100_002, b, 0x2222),
            Some(h2),
            "vrf1 CDN must never remove the vrf2 call"
        );
        assert_eq!(t.len(), 1);

        assert_eq!(
            t.forget_control_channel(ctl2),
            1,
            "control-channel teardown must still remove its channel's calls"
        );
        assert_eq!(t.len(), 0);
    }
}

#[cfg(test)]
mod expiry_tests_7699 {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const T0: u64 = 1_000_000_000_000;

    /// THE CELL STAGE 3 EXISTS FOR: a MISSED teardown must not mis-attribute a
    /// later call that reuses the call id.
    ///
    /// The fixture enters the missed-teardown state deliberately. Call A ends
    /// and its Call-Disconnect-Notify is never seen — a lost packet, a
    /// restarted peer, a control channel torn down mid-call. Nothing calls
    /// `remove`. Then a NEW call reuses A's 16-bit id on the same peer, and its
    /// own control channel has not been seen yet.
    ///
    /// **The failure this guards is a mis-attribution, not a leak.** Without
    /// expiry, the new call's data packet resolves to the DEAD call's handle,
    /// so its traffic lands on call A's session — A's policy decision, A's NAT
    /// state, A's counters. A cell that only ever sends a clean teardown passes
    /// under an implementation that never expires anything and would not see
    /// this at all.
    #[test]
    fn a_missed_teardown_does_not_mis_attribute_a_reused_call_id_7699() {
        let (pac, pns) = (ip("198.51.100.7"), ip("203.0.113.9"));
        let ctl = ControlChannelId::new(pac, 49152, pns, 1723);
        let mut t = PptpAssociations::default();

        let dead = t
            .install(PptpCall::new(pac, 0xAAAA, pns, 0xBBBB), ctl, T0)
            .expect("install");

        // The call ends. No notify arrives; nothing calls remove(). Time passes
        // with no data traffic refreshing it.
        let later = T0 + ASSOCIATION_IDLE_TIMEOUT_NS + 1;
        assert_eq!(
            t.expire_idle(later, ASSOCIATION_IDLE_TIMEOUT_NS),
            1,
            "an association idle past the bound must age out without a teardown"
        );

        // A new call reuses 0xBBBB on the PNS; its control channel is not yet
        // seen, so nothing has been learned for it.
        assert_eq!(
            t.resolve(pns, 0xBBBB),
            None,
            "a reused call id resolved to the DEAD call's handle — the new \
             call's traffic would land on the old call's session. This is the \
             mis-attribution the expiry exists to prevent, and it is what a \
             clean-teardown-only fixture cannot see"
        );
        assert_ne!(
            t.resolve(pns, 0xBBBB),
            Some(dead),
            "explicitly: not the dead handle"
        );
    }

    /// A CDN removes both aliases; the PAC's call ID alone identifies the
    /// association when combined with the control channel that taught it.
    #[test]
    fn a_call_disconnect_removes_both_aliases_and_allows_id_reuse_11601() {
        let (pac, pns) = (ip("198.51.100.7"), ip("203.0.113.9"));
        let control = ControlChannelId::new(pac, 49152, pns, 1723);
        let mut associations = PptpAssociations::default();
        let old_call = PptpCall::new(pac, 0xAAAA, pns, 0xBBBB);
        let old_handle = associations
            .install(old_call, control, T0)
            .expect("old call");
        let disconnect = PptpCallDisconnect {
            allocator: pac,
            call_id: 0xAAAA,
            control,
            disconnected_ns: T0 + 1,
        };

        assert!(associations.forget_call_disconnected_by(disconnect));
        assert_eq!(associations.resolve(pac, 0xAAAA), None);
        assert_eq!(associations.resolve(pns, 0xBBBB), None);

        let reused = PptpCall::new(pac, 0xAAAA, pns, 0xCCCC);
        let new_handle = associations
            .install(reused, control, T0 + 2)
            .expect("reused PAC call id");
        assert_ne!(new_handle, old_handle);
        assert_eq!(associations.resolve(pac, 0xAAAA), Some(new_handle));
        assert_eq!(associations.resolve(pns, 0xCCCC), Some(new_handle));
        assert_eq!(associations.resolve(pns, 0xBBBB), None);
    }

    /// Delayed CDN retries must not delete a later install that reused the id.
    #[test]
    fn a_stale_or_wrong_channel_disconnect_preserves_the_call_11601() {
        let (pac, pns) = (ip("198.51.100.7"), ip("203.0.113.9"));
        let control = ControlChannelId::new(pac, 49152, pns, 1723);
        let other_control = ControlChannelId::new(pac, 49153, pns, 1723);
        let call = PptpCall::new(pac, 0xAAAA, pns, 0xBBBB);
        let mut associations = PptpAssociations::default();
        let handle = associations.install(call, control, T0).expect("call");

        assert!(
            !associations.forget_call_disconnected_by(PptpCallDisconnect {
                allocator: pac,
                call_id: 0xAAAA,
                control: other_control,
                disconnected_ns: T0 + 2,
            })
        );
        assert_eq!(
            associations.install(call, control, T0 + 3),
            Ok(handle),
            "an identical re-learn updates the install timestamp"
        );
        assert!(
            !associations.forget_call_disconnected_by(PptpCallDisconnect {
                allocator: pac,
                call_id: 0xAAAA,
                control,
                disconnected_ns: T0 + 2,
            })
        );
        assert_eq!(associations.resolve(pac, 0xAAAA), Some(handle));
        assert_eq!(associations.resolve(pns, 0xBBBB), Some(handle));
    }
    /// ANTI-VACUITY: a call still carrying data is NOT expired.
    ///
    /// Without this, the cell above is satisfied by an implementation that
    /// expires everything on every sweep — which would tear down live calls and
    /// look identical in a test that only checks that stale entries go away.
    #[test]
    fn a_call_carrying_data_is_not_expired_7699() {
        let (pac, pns) = (ip("198.51.100.7"), ip("203.0.113.9"));
        let ctl = ControlChannelId::new(pac, 49152, pns, 1723);
        let mut t = PptpAssociations::default();
        let handle = t
            .install(PptpCall::new(pac, 0xAAAA, pns, 0xBBBB), ctl, T0)
            .expect("install");

        let before_bound = T0 + ASSOCIATION_IDLE_TIMEOUT_NS - 1;
        assert_eq!(
            t.resolve_and_touch(pac, pns, 0xBBBB, before_bound),
            Some(handle),
            "a call carrying data just before the bound must resolve"
        );
        assert_eq!(
            t.expire_idle(
                T0 + ASSOCIATION_IDLE_TIMEOUT_NS,
                ASSOCIATION_IDLE_TIMEOUT_NS
            ),
            0,
            "a sweep after recent traffic must preserve the call"
        );

        // The call has now remained active for MORE than the idle bound.
        let touched_at = T0 + ASSOCIATION_IDLE_TIMEOUT_NS + 1;
        assert_eq!(
            t.resolve_and_touch(pac, pns, 0xBBBB, touched_at),
            Some(handle),
            "a live call must still resolve after fifteen minutes"
        );

        // A sweep at exactly one full idle timeout after that touch leaves it
        // alone; timeout is based on traffic, not association age.
        assert_eq!(
            t.expire_idle(
                touched_at + ASSOCIATION_IDLE_TIMEOUT_NS,
                ASSOCIATION_IDLE_TIMEOUT_NS
            ),
            0,
            "a call refreshed by data traffic must survive; the bound is time \
             SINCE TRAFFIC, not age"
        );
        assert_eq!(t.resolve(pac, 0xAAAA), Some(handle));
        assert_eq!(t.resolve(pns, 0xBBBB), Some(handle));

        // ...and one tick past it, the same call does age out — so the
        // assertion above is about the refresh and not about a timeout that
        // never fires.
        assert_eq!(
            t.expire_idle(
                touched_at + ASSOCIATION_IDLE_TIMEOUT_NS + 1,
                ASSOCIATION_IDLE_TIMEOUT_NS
            ),
            1
        );
    }

    /// An association must not outlive the control channel that taught it.
    ///
    /// Also a missed-teardown shape: the channel goes away by FIN/RST or its
    /// own timeout, and the per-call notifies for the calls it set up will now
    /// never arrive. Waiting out the idle bound would leave that window open
    /// for no reason — the calls cannot be renegotiated through a channel that
    /// is gone.
    #[test]
    fn losing_the_control_channel_forgets_its_calls_7699() {
        let (pac, pns) = (ip("198.51.100.7"), ip("203.0.113.9"));
        let doomed = ControlChannelId::new(pac, 49152, pns, 1723);
        let other = ControlChannelId::new(pac, 49153, pns, 1723);
        let mut t = PptpAssociations::default();

        t.install(PptpCall::new(pac, 0xAAAA, pns, 0xBBBB), doomed, T0)
            .expect("call A");
        t.install(PptpCall::new(pac, 0xCCCC, pns, 0xDDDD), doomed, T0)
            .expect("call B");
        let survivor = t
            .install(PptpCall::new(pac, 0xEEEE, pns, 0xFFFF), other, T0)
            .expect("call on another channel");

        assert!(t.resolve(pns, 0xBBBB).is_some());
        assert!(t.resolve(pns, 0xDDDD).is_some());
        assert_eq!(
            t.forget_control_channel(doomed),
            2,
            "both calls learned on that channel must go, with NO time passing \
             and NO Call-Disconnect-Notify"
        );
        assert_eq!(t.resolve(pns, 0xBBBB), None);
        assert_eq!(t.resolve(pns, 0xDDDD), None);
        assert_eq!(
            t.resolve(pns, 0xFFFF),
            Some(survivor),
            "losing one control channel must not forget calls set up on another"
        );
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn a_delayed_control_close_preserves_a_relearned_call_11053() {
        let (pac, pns) = (ip("198.51.100.7"), ip("203.0.113.9"));
        let control = ControlChannelId::new(pac, 49152, pns, 1723);
        let call = PptpCall::new(pac, 0xAAAA, pns, 0xBBBB);
        let mut t = PptpAssociations::default();
        let handle = t.install(call, control, 10).expect("first learn");
        assert_eq!(t.install(call, control, 20), Ok(handle), "relearn");

        assert_eq!(t.forget_control_channel_learned_by(control, 15), 0);
        assert_eq!(
            t.resolve(pns, 0xBBBB),
            Some(handle),
            "a delayed close must not delete a call learned after its close time"
        );
    }
}

#[cfg(test)]
mod sweep_wiring_tests_7699 {
    use super::*;
    use crate::session::SessionTable;

    /// The expiry runs from the PERIODIC SWEEP, not just when a test calls it.
    ///
    /// Every cell in `expiry_tests_7699` calls `expire_idle` directly, so all of
    /// them stay green against a build where nothing in production ever calls
    /// it — the association would then live forever on a real box and
    /// mis-attribute a reused call id, with the suite entirely quiet. That is
    /// the two-correct-halves-and-no-join shape that hid a missing metrics
    /// wiring in #7685 and a missing drain arm in #8392, and that I wrote an
    /// unfalsifiable comment about in #8396.
    ///
    /// So this drives `SessionTable::expire_stale_entries` — the real sweep the
    /// worker loop calls — and asserts the association is gone afterwards.
    ///
    /// FAIL-ON-REVERT: delete the `self.pptp.expire_idle(..)` call from
    /// `expire_stale_entries_ha` and this reds while every direct-call cell
    /// passes.
    #[test]
    fn the_periodic_sweep_expires_stale_associations_7699() {
        let (pac, pns): (IpAddr, IpAddr) = (
            "198.51.100.7".parse().unwrap(),
            "203.0.113.9".parse().unwrap(),
        );
        let ctl = ControlChannelId::new(pac, 49152, pns, 1723);
        const T0: u64 = 1_000_000_000_000;

        let mut sessions = SessionTable::new();
        sessions
            .pptp_mut()
            .install(PptpCall::new(pac, 0xAAAA, pns, 0xBBBB), ctl, T0)
            .expect("install");
        assert!(
            sessions.pptp().resolve(pns, 0xBBBB).is_some(),
            "precondition: the association must be present before the sweep"
        );

        // The sweep the worker loop runs, one tick past the idle bound.
        sessions.expire_stale_entries(T0 + ASSOCIATION_IDLE_TIMEOUT_NS + 1);

        assert_eq!(
            sessions.pptp().resolve(pns, 0xBBBB),
            None,
            "the periodic sweep did not age the association out, so nothing in \
             production bounds it: a missed Call-Disconnect-Notify would leave \
             it resolving a REUSED call id onto a dead handle forever"
        );
    }

    /// The association expiry runs ONCE PER GC INTERVAL, not on every call.
    ///
    /// `expire_stale_entries_ha` is called from the worker poll loop and its
    /// gc-interval gate is what makes it periodic. When this landed the
    /// `expire_idle` call sat ABOVE that gate, so it scanned the whole
    /// association map at POLL frequency — per-poll work in a tree whose entire
    /// discipline is not doing per-poll work. Every cell in this file passed
    /// either way, because they all assert what the table ends up containing
    /// and the placement changes only how often it is computed.
    ///
    /// So the placement is bound by its OBSERVABLE consequence: a sweep the
    /// gate short-circuits must not expire anything, even something already
    /// stale. Above the gate it would.
    ///
    /// The three steps are the whole point — the middle one is the assertion,
    /// and the third proves the association really was expirable, so the middle
    /// is about the GATE rather than about a timeout that never fires.
    #[test]
    fn the_association_expiry_respects_the_gc_interval_gate_7699() {
        let (pac, pns): (IpAddr, IpAddr) = (
            "198.51.100.7".parse().unwrap(),
            "203.0.113.9".parse().unwrap(),
        );
        let ctl = ControlChannelId::new(pac, 49152, pns, 1723);
        const T0: u64 = 1_000_000_000_000;
        const HALF_SECOND: u64 = 500_000_000;
        const SECOND: u64 = 1_000_000_000;

        let mut sessions = SessionTable::new();
        let handle = sessions
            .pptp_mut()
            .install(PptpCall::new(pac, 0xAAAA, pns, 0xBBBB), ctl, T0)
            .expect("install");

        // 1. A sweep exactly AT the bound: not yet stale (`> timeout`), and it
        //    sets the gc clock so the next call is gated.
        sessions.expire_stale_entries(T0 + ASSOCIATION_IDLE_TIMEOUT_NS);
        assert_eq!(sessions.pptp().resolve(pns, 0xBBBB), Some(handle));

        // 2. Half a second later the association IS stale — but the gate
        //    short-circuits this call, so no expiry work happens.
        sessions.expire_stale_entries(T0 + ASSOCIATION_IDLE_TIMEOUT_NS + HALF_SECOND);
        assert_eq!(
            sessions.pptp().resolve(pns, 0xBBBB),
            Some(handle),
            "a gc-gated call expired an association, so the expiry is running \
             ABOVE the gate — i.e. on every poll-loop call, scanning the whole \
             association map at poll frequency"
        );

        // 3. Past the interval the gate opens and the same association goes,
        //    proving step 2 was about the gate and not an inert timeout.
        sessions.expire_stale_entries(T0 + ASSOCIATION_IDLE_TIMEOUT_NS + SECOND + HALF_SECOND);
        assert_eq!(
            sessions.pptp().resolve(pns, 0xBBBB),
            None,
            "control: once the gate opens the stale association must go"
        );
    }

    /// ANTI-VACUITY for the cell above: the same sweep run BEFORE the bound
    /// leaves the association alone.
    ///
    /// Without this, a sweep that unconditionally cleared the table would
    /// satisfy the wiring cell while tearing down every live call.
    #[test]
    fn the_periodic_sweep_leaves_fresh_associations_alone_7699() {
        let (pac, pns): (IpAddr, IpAddr) = (
            "198.51.100.7".parse().unwrap(),
            "203.0.113.9".parse().unwrap(),
        );
        let ctl = ControlChannelId::new(pac, 49152, pns, 1723);
        const T0: u64 = 1_000_000_000_000;

        let mut sessions = SessionTable::new();
        let handle = sessions
            .pptp_mut()
            .install(PptpCall::new(pac, 0xAAAA, pns, 0xBBBB), ctl, T0)
            .expect("install");

        sessions.expire_stale_entries(T0 + ASSOCIATION_IDLE_TIMEOUT_NS - 1);

        assert_eq!(
            sessions.pptp().resolve(pns, 0xBBBB),
            Some(handle),
            "the sweep expired a live association before its idle bound"
        );
    }
}

#[cfg(test)]
mod tests_15950 {
    use super::*;
    fn ip(s:&str)->IpAddr{s.parse().unwrap()}
    #[test]
    fn synced_reinstall_does_not_advance_learned_ns_15950(){
        let mut t=PptpAssociations::default();
        let a=ip("198.51.100.7"); let b=ip("203.0.113.9");
        let call=PptpCall::new(a,0xAAAA,b,0xBBBB);
        let ctl=ControlChannelId::new(a,49152,b,1723);
        let h=t.install(call,ctl,100).unwrap();
        t.install_synced_association(call,300).unwrap();
        assert_eq!(t.forget_control_channel_learned_by(ctl,200),1,"synced reinstall at 300 must not defeat close stamped 200");
        assert_eq!(t.resolve(a,0xAAAA),None); let _=h;
        // control: local relearn DOES advance
        let mut t2=PptpAssociations::default(); t2.install(call,ctl,100).unwrap(); t2.install(call,ctl,300).unwrap();
        assert_eq!(t2.forget_control_channel_learned_by(ctl,200),0);
    }
}

#[cfg(test)]
mod tests_19304 {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// #19304: peer-scoped `by_allocator` keys `(domain, allocator, peer, call_id)`
    /// allow distinct clients A and V talking to the same PAC S to coexist even
    /// when both calls carry the same PAC-allocated call ID, while keeping
    /// third-party resolution fail-closed and per-channel CDN teardown isolated.
    #[test]
    fn peer_scoped_aliases_allow_distinct_clients_on_same_pac_call_id_19304() {
        let pac = ip("203.0.113.9");
        let client_a = ip("198.51.100.10");
        let client_v = ip("198.51.100.20");
        let third_party = ip("198.51.100.30");
        let ctl_a = ControlChannelId::new(client_a, 49_001, pac, 1723);
        let ctl_v = ControlChannelId::new(client_v, 49_002, pac, 1723);

        let mut table = PptpAssociations::default();
        let h_a = table
            .install(PptpCall::new(pac, 0x2222, client_a, 0x1111), ctl_a, 10)
            .expect("client A install");
        // #19304: unique-owner secondary index transitions None -> One(h_a).
        assert_eq!(
            table.resolve_unique_allocator_in_domain(0, pac, 0x2222),
            Some(h_a),
            "single owner must resolve uniquely via by_dst_call (One)"
        );
        let h_v = table
            .install(PptpCall::new(pac, 0x2222, client_v, 0x3333), ctl_v, 20)
            .expect("client V must not collide with client A on PAC call id 0x2222 (#19304)");
        assert_ne!(h_a, h_v);
        assert_eq!(table.len(), 2);
        assert_eq!(table.counters().allocator_collisions, 0);
        // #19304: sharing (0, pac, 0x2222) transitions One -> Many (fails closed).
        assert_eq!(
            table.resolve_unique_allocator_in_domain(0, pac, 0x2222),
            None,
            "shared PAC call id across two clients must fail closed in unique fallback (Many)"
        );

        assert_eq!(table.resolve_peers_in_domain(0, client_a, pac, 0x2222), Some(h_a));
        assert_eq!(table.resolve_peers_in_domain(0, pac, client_a, 0x1111), Some(h_a));
        assert_eq!(table.resolve_peers_in_domain(0, client_v, pac, 0x2222), Some(h_v));
        assert_eq!(table.resolve_peers_in_domain(0, pac, client_v, 0x3333), Some(h_v));
        assert_eq!(
            table.resolve_and_touch(third_party, pac, 0x2222, 30),
            None,
            "third-party client must never resolve another peer's PAC call id"
        );

        // CDN for client A tears down ONLY client A, leaving client V intact
        // and demoting by_dst_call Many -> One(h_v).
        assert!(table.forget_call_disconnected_by(PptpCallDisconnect {
            allocator: pac,
            call_id: 0x2222,
            control: ctl_a,
            disconnected_ns: 30,
        }));
        assert_eq!(table.resolve_peers_in_domain(0, client_a, pac, 0x2222), None);
        assert_eq!(table.resolve_peers_in_domain(0, pac, client_a, 0x1111), None);
        assert_eq!(table.resolve_peers_in_domain(0, client_v, pac, 0x2222), Some(h_v));
        assert_eq!(table.resolve_peers_in_domain(0, pac, client_v, 0x3333), Some(h_v));
        assert_eq!(
            table.resolve_unique_allocator_in_domain(0, pac, 0x2222),
            Some(h_v),
            "removing client A must demote by_dst_call Many -> One(h_v) (#19304)"
        );

        assert!(table.remove(h_v));
        assert_eq!(
            table.resolve_unique_allocator_in_domain(0, pac, 0x2222),
            None,
            "removing final owner must clear by_dst_call back to None"
        );
    }

    /// #19304: per-channel active call cap refuses installs past
    /// `MAX_CALLS_PER_CONTROL_CHANNEL` without mutating state, without
    /// blocking other control channels, and frees slots on teardown.
    #[test]
    fn per_channel_active_call_cap_refuses_overflow_without_mutating_19304() {
        let pac = ip("203.0.113.9");
        let client_a = ip("198.51.100.10");
        let client_b = ip("198.51.100.20");
        let ctl_a = ControlChannelId::new(client_a, 49_001, pac, 1723);
        let ctl_b = ControlChannelId::new(client_b, 49_002, pac, 1723);

        let mut table = PptpAssociations::default();
        let mut first_handle = 0u32;
        for i in 0..MAX_CALLS_PER_CONTROL_CHANNEL {
            let call = PptpCall::new(pac, 1000 + i as u16, client_a, 2000 + i as u16);
            let h = table
                .install(call, ctl_a, 10 + i as u64)
                .expect("call within per-channel cap must install");
            if i == 0 {
                first_handle = h;
            }
        }
        assert_eq!(table.active_calls_on_control(ctl_a), MAX_CALLS_PER_CONTROL_CHANNEL);

        let overflow = PptpCall::new(pac, 9000, client_a, 9001);
        assert_eq!(
            table.install(overflow, ctl_a, 500),
            Err(PptpInstallError::ChannelCallLimitReached {
                control: ctl_a,
                limit: MAX_CALLS_PER_CONTROL_CHANNEL,
            }),
            "call past per-channel cap must be refused (#19304)"
        );
        assert_eq!(table.len(), MAX_CALLS_PER_CONTROL_CHANNEL);
        assert_eq!(table.resolve_peers_in_domain(0, client_a, pac, 9000), None);

        // Another control channel is unaffected.
        let other = PptpCall::new(pac, 9000, client_b, 9001);
        assert!(
            table.install(other, ctl_b, 501).is_ok(),
            "per-channel cap on ctl_a must not block ctl_b (#19304)"
        );

        // Removing one call on ctl_a frees a slot so overflow can now install.
        assert!(table.remove(first_handle));
        assert!(table.install(overflow, ctl_a, 502).is_ok());
        assert_eq!(table.active_calls_on_control(ctl_a), MAX_CALLS_PER_CONTROL_CHANNEL);
    }
}
