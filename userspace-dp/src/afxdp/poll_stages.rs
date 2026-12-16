//! #946 Phase 1 — per-packet pipeline stages.
//!
//! Pure code-motion extraction of seven sub-stages out of the
//! `poll_binding_process_descriptor` while-let body. No batch
//! reordering, no behavioral change. Each helper here is the
//! direct semantic equivalent of the inline block it replaces.
//!
//! Stages owned by Phase 1:
//! - stage 5: link-layer (ARP/NDP) classify + neighbor learn
//!                                               → [stage_link_layer_classify]
//! - stage 6: native GRE/WG decap               → [stage_native_gre_decap]
//! - stage 9: fabric-ingress trust classification
//!              (before stage 7+8; after stage 5 by design)
//!                                               → [stage_classify_fabric_ingress]
//! - stage 7+8: parse flow + learn source neighbor
//!                                               → [stage_parse_flow_and_learn]
//! - stage 10: screen / IDS slow-path        → [stage_screen_check]
//! - stage 11: IPsec passthrough             → [stage_ipsec_passthrough_check]
//!
//! Stages NOT in scope (kept inline in `poll_descriptor.rs` for
//! Phase 1; will be tackled in follow-up phases):
//! - stages 1-4: rx telemetry, parse meta, classify, slice
//! - stages 12+: flow-cache fast path, session lookup, slow-path
//!   policy/NAT/forwarding, reverse-NAT/ICMP, MissingNeighbor
//!
//! See `docs/pr/946-pipeline-phase1/plan.md` for the full plan,
//! the 9-continue table, and the hidden-invariants list.

use super::*;
use crate::screen::{SynCookieAckVerdict, SynCookieChallenge};

/// Generic outcome for a per-packet stage. The `RecycleAndContinue`
/// arm signals that the caller should push `desc.addr` to
/// `binding.scratch.scratch_recycle` and `continue` the while-let.
/// `Continue(T)` carries the stage's output to the next stage.
pub(super) enum StageOutcome<T> {
    RecycleAndContinue,
    Continue(T),
}

pub(super) enum ScreenCheckOutcome {
    Pass,
    SynCookieChallenge(SynCookieChallenge),
}

pub(super) enum SynCookieAckOutcome {
    Pass,
    Validated,
}

/// Output of `stage_classify_fabric_ingress`. The stage *also*
/// mutates `meta.meta_flags` to set `FABRIC_INGRESS_FLAG`; this
/// struct carries the decoded zone, optional peer-local NAT scope, fabric
/// flag, and invalid-stamp terminal signal to the packet loop.
///
/// #15916: `ambiguous_zone` carries the claimed zone of an
/// `AmbiguousLocalZone` stamp (all bound RGs locally active). It is
/// NOT an override: the packet loop withholds it from every
/// policy/NAT/host-inbound consumer until the V2 owner-RG gate
/// proves the packet's own resolution is locally owned, then
/// promotes it. `packet_fabric_ingress` still holds for such
/// frames (the session-hit authority and TTL semantics of a fabric
/// arrival apply), but `ingress_zone_override` stays `None`.
///
/// #16051 (RN-04): stage 10 (screens + SYN-cookie) is the one
/// consumer that cannot wait for that promotion — it runs before
/// any resolution exists. It therefore judges an ambiguous arrival
/// under the union of positional [`screen_zone_roles`]: a stateless Drop
/// in EITHER the raw ingress zone's or the claimed zone's profile
/// recycles the packet, while rate/cookie state is charged to the
/// raw zone only — never to the unproven claimed zone (see
/// `docs/fabric-cross-chassis-fwd.md`).
pub(super) struct FabricIngressOutcome {
    pub(super) ingress_zone_override: Option<u32>,
    pub(super) ingress_nat_scope_ifindex: Option<i32>,
    pub(super) packet_fabric_ingress: bool,
    pub(super) invalid_zone_stamp: bool,
    pub(super) ambiguous_zone: Option<u32>,
    pub(super) ambiguous_scope_ifindex: Option<i32>,
}

/// Stage 5 — ARP / NDP link-layer classification.
///
/// ARP frames (Reply / Request / Other) are recycled without
/// flowing through the rest of the pipeline. ARP Reply additionally
/// learns a dynamic neighbor and adds a kernel ARP entry.
///
/// NDP NA with a Target Link-Layer Address option learns a dynamic
/// neighbor and adds a kernel neighbor entry, then falls through to
/// normal IPv6 forwarding (the NA frame itself transits the
/// firewall).
///
/// Plain non-link-layer packets fall through unchanged.
/// This pre-L3 stage intentionally precedes tunnel/fabric zone trust
/// classification: ARP/NDP learning is link-layer neighbor control-plane state,
/// while the later fabric gate controls routed payload admission and suppresses
/// IP-source learning for untrusted/unstamped ingress. Moving the stage behind
/// that gate would break neighbor discovery carried over the fabric link.
///
/// Side effects on `worker_ctx.dynamic_neighbors` (interior
/// mutability behind `Arc`) and the kernel ARP/NDP table are kept
/// inside this helper — the caller does not need visibility into
/// the learned neighbor for the same packet.
#[inline]
pub(super) fn stage_link_layer_classify(
    raw_frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
    neigh_limiter: &mut KernelNeighborProgramLimiter,
    worker_ctx: &WorkerContext,
) -> StageOutcome<()> {
    let logical_ingress_ifindex = resolve_ingress_logical_ifindex(
        worker_ctx.forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
    )
    .unwrap_or(meta.ingress_ifindex as i32);
    stage_link_layer_classify_with_logical(
        raw_frame,
        meta,
        logical_ingress_ifindex,
        now_ns,
        neigh_limiter,
        worker_ctx,
    )
}

#[inline]
pub(super) fn stage_link_layer_classify_with_logical(
    raw_frame: &[u8],
    meta: UserspaceDpMeta,
    logical_ingress_ifindex: i32,
    now_ns: u64,
    neigh_limiter: &mut KernelNeighborProgramLimiter,
    worker_ctx: &WorkerContext,
) -> StageOutcome<()> {
    // #2370: learn dynamic neighbors under the LOGICAL (L3) ifindex,
    // not the physical/parent ingress ifindex. The forwarder looks up
    // dynamic neighbors keyed by the connected-route ifindex, which is
    // the logical VLAN sub-interface (see `lookup_neighbor_entry` and
    // `forwarding_build/interfaces.rs` `ConnectedRouteV4/V6 { ifindex:
    // iface.ifindex }`). For an ARP/NDP frame arriving on a VLAN
    // sub-interface, `meta.ingress_ifindex` is the parent/bind ifindex
    // and `meta.ingress_vlan_id` selects the logical interface;
    // resolving (parent, vlan) -> logical makes the insert key match the
    // lookup key, so the just-learned entry is found instead of falling
    // through to the MissingNeighbor cold path. The SAME logical ifindex
    // keys `add_kernel_neighbor` too (already correct before this fix).
    // For untagged / non-VLAN interfaces the mapping resolves
    // physical == logical, so behavior is unchanged; if no logical
    // interface matches we fall back to the physical ifindex rather than
    // dropping the learned neighbor. Two VLANs sharing a physical port
    // resolve to distinct logical ifindexes (distinct (parent, vlan)
    // keys), so a same-IP-different-subnet neighbor never collides.
    //
    // #6261: the resolve is computed ONLY inside the outlined ARP-reply /
    // NDP-NA learn-and-program handlers below, NOT at the top of the
    // stage. This stage runs per-packet for ALL ingress traffic (before
    // the flow-cache fast path), so the overwhelming majority of packets
    // (every non-ARP/non-NDP frame, including flow-cache hits) must skip
    // the FastMap lookup entirely — they pay zero resolve cost, matching
    // the pre-#2370 data path. The rare learn-and-program work now lives
    // in `#[cold] #[inline(never)]` handlers so it does not bloat the
    // inline hot stage; the ordinary (non-ARP/NDP) fast path is
    // byte-for-byte unchanged — it only classifies the EtherType and
    // probes the ARP/NDP parsers, exactly as before.
    // Fast-skip ARP classification when the XDP shim already stamped an IP
    // address family AND an L4 protocol (EtherType 0x0806 leaves `addr_family == 0`,
    // and synthetic ARP tests with `addr_family == AF_INET` leave `protocol == 0`).
    let is_stamped_ip = (meta.addr_family == libc::AF_INET as u8
        || meta.addr_family == libc::AF_INET6 as u8)
        && meta.protocol != 0;
    if !is_stamped_ip {
        match parser::classify_arp(raw_frame) {
            parser::ArpClassification::Reply(arp) => {
                outline_arp_reply_learn_and_program(
                    arp,
                    logical_ingress_ifindex,
                    now_ns,
                    neigh_limiter,
                    worker_ctx,
                );
                return StageOutcome::RecycleAndContinue;
            }
            parser::ArpClassification::OtherArp => {
                return StageOutcome::RecycleAndContinue;
            }
            parser::ArpClassification::NotArp => {}
        }
    }
    // Fast-skip NDP NA parsing on IPv4 frames and on stamped non-ICMPv6 IPv6
    // protocols (TCP/UDP/GRE/ESP), while preserving untyped link-layer metadata
    // (`addr_family == 0`) and the #17254 unknown-protocol sentinel (`255`).
    let may_be_ndp = meta.addr_family != libc::AF_INET as u8
        && (meta.addr_family != libc::AF_INET6 as u8
            || matches!(meta.protocol, 0 | PROTO_ICMPV6 | 255));
    if may_be_ndp
        && let Some(na) = parser::parse_ndp_neighbor_advert(raw_frame)
        && let Some(mac) = na.target_mac
    {
        outline_ndp_na_learn_and_program(
            na,
            mac,
            logical_ingress_ifindex,
            now_ns,
            neigh_limiter,
            worker_ctx,
        );
    }
    StageOutcome::Continue(())
}

/// #6261 — outlined ARP-reply learn-and-program tail of
/// [`stage_link_layer_classify`].
///
/// Split out of the inline pre-flow-cache RX stage into a `#[cold]
/// #[inline(never)]` handler so the ordinary (non-ARP/NDP) packet fast
/// path stays cache-hot: an actual ARP *reply* on the data path is rare,
/// but the inline validation / neighbor-learn / rate-limit / synchronous
/// kernel-neighbor socket work would otherwise bloat the hot stage.
///
/// Current learning guards:
///
/// - #2790: validate the advertised sender protocol address BEFORE caching it.
///   A reply claiming an unspecified / loopback / multicast / broadcast
///   sender IP is not a learnable neighbor; skip learning, but recycle the
///   ARP frame (it never transits the firewall).
/// - #2851: refuse a reply whose sender IP is one of the router's own
///   configured addresses. This runs before any map mutation or epoch bump.
/// - #2370: learn under the LOGICAL (L3) ifindex so the key matches the
///   forwarder's lookup key on VLAN sub-interfaces.
/// - #10704: a successful userspace probe creates one-shot evidence that an
///   ARP reply is solicited for five seconds. Only that solicited reply may
///   replace a live differing MAC. An unsolicited reply gets Override=0
///   semantics: it can create a missing neighbor or refresh the same MAC, but
///   cannot overwrite an existing different MAC. The map performs the
///   differing-MAC check and write under one shard lock. Refused gratuitous
///   overwrites increment the refusal count and emit a warning at most once a
///   minute; no kernel-neighbor program runs on a refusal.
/// - #3048: a permitted MAC change advances the neighbor `mac_change_epoch`
///   and evicts stale cached destination MACs.
/// - #5288: gate kernel-neighbor programming (raw netlink socket + Vec
///   allocations) behind the per-worker limiter. Same-MAC repeats skip the
///   syscall; changed floods are rate-capped.
///
/// The permitted insert computes `changed` first, then `should_program`
/// consults it, then `add_kernel_neighbor` runs.
#[cold]
#[inline(never)]
fn outline_arp_reply_learn_and_program(
    arp: parser::ArpReply,
    logical_ingress_ifindex: i32,
    now_ns: u64,
    neigh_limiter: &mut KernelNeighborProgramLimiter,
    worker_ctx: &WorkerContext,
) {
    // #9115: the sender's HARDWARE address must be learnable too. These arms
    // gated on the IP alone, so an ARP reply carrying a multicast, broadcast or
    // all-zero sender MAC was inserted into the neighbour cache AND programmed
    // into the kernel. The sibling RX-learn arm (neighbor_dispatch.rs) has
    // always enforced this; these two never did.
    if neighbor_mac_is_learnable(arp.sender_mac)
        && neighbor_ip_is_learnable(arp.sender_ip)
        && !worker_ctx.forwarding.owns_configured_ip(arp.sender_ip)
        // #15247 (A66-03): an ARP reply only proves a neighbor on the
        // link it arrived on. Off-link senders are not learned (frame
        // still recycled); on-link and link-local senders are.
        && (matches!(arp.sender_ip, IpAddr::V4(v4) if v4.is_link_local())
            || worker_ctx
                .forwarding
                .src_ip_on_link_for_logical(logical_ingress_ifindex, arp.sender_ip))
    {
        let key = (logical_ingress_ifindex, arp.sender_ip);
        // #15097: MAC-aware peek — a token bound to the held MAC does
        // not authorize a differing reply from the refused MAC.
        let solicited = worker_ctx
            .dynamic_neighbors
            .peek_arp_reply_solicited_for_mac(&key, Some(arp.sender_mac), now_ns);
        let Some(changed) = worker_ctx
            .dynamic_neighbors
            .insert_arp_reply_if_solicited_allows_at(
                key,
                NeighborEntry { mac: arp.sender_mac },
                solicited,
                now_ns,
            )
        else {
            if arp.gratuitous {
                super::neighbor::report_arp_overwrite_refusal(
                    worker_ctx.dynamic_neighbors.as_ref(),
                    key,
                    arp.sender_mac,
                    now_ns,
                    "gratuitous",
                );
            }
            return;
        };
        if changed {
            worker_ctx
                .dynamic_neighbors
                .take_arp_reply_solicited(&key, now_ns);
        }
        if neigh_limiter.should_program(key, arp.sender_mac, changed, now_ns) {
            add_kernel_neighbor(key.0, key.1, arp.sender_mac);
        }
    }
}

/// #6261 — outlined NDP Neighbor-Advertisement learn-and-program tail of
/// [`stage_link_layer_classify`].
///
/// Split out of the inline pre-flow-cache RX stage into a `#[cold]
/// #[inline(never)]` handler for the same reason as the ARP handler
/// above. Called with the parsed `na` and its Target Link-Layer Address
/// `mac` — the caller keeps the inline `parse_ndp_neighbor_advert`
/// parser probe and the `target_mac` destructure. This handler never
/// recycles: the NA frame still transits the firewall, so the caller
/// always returns `StageOutcome::Continue(())`.
///
/// Current learning guards:
///
/// - #2790: unicast-only gate for the NA target address — an NA
///   advertising an unspecified / loopback / multicast target IP is not
///   a learnable neighbor (RFC 4861 §7.2.4 targets are unicast). Only
///   the neighbor write is suppressed; the NA frame still transits.
/// - #2851: same anti-poisoning own-IP gate as the ARP-reply handler —
///   an NA advertising one of the router's OWN configured IPv6 addresses
///   must not be learned. Runs BEFORE any map mutation or epoch bump.
/// - #15247: on-link / link-local target gate and 60 s RX-style lease
///   until kernel confirmation backs the entry.
/// - #2370: learn under the LOGICAL (L3) ifindex (VLAN sub-interface).
/// - #4475 / #9893 / #11069 / #19230: atomic Override + firewall-probe
///   CAS in `insert_ndp_na_if_override_allows_at` covering BOTH
///   `dynamic_neighbors` and the static snapshot `forwarding.neighbors`:
///   an Override=0 NA is silently refused against any live differing LLA;
///   an Override=1 NA requires BOTH wire `S=1` AND an unexpired,
///   MAC-compatible firewall probe token (`arp_solicited_at`), checked
///   and consumed atomically under `shards[idx] -> arp_solicited_at[idx]`.
///   Refused Override=1 attempts increment `na_unsolicited_override_refusals`
///   and emit a 60 s rate-limited warning without touching the map or
///   kernel. Same-MAC refreshes on static-only rows return `Some(false)`
///   so kernel `NUD_PERMANENT`/`NUD_REACHABLE` entries are never
///   downgraded to `NUD_STALE`.
/// - #3048 / #5288: same change-detecting learn and bounded kernel
///   program as the ARP handler — an NA flood for a non-owned unicast
///   target must not storm netlink on the worker.
#[cold]
#[inline(never)]
fn outline_ndp_na_learn_and_program(
    na: parser::NdpNeighborAdvert,
    mac: [u8; 6],
    logical_ingress_ifindex: i32,
    now_ns: u64,
    neigh_limiter: &mut KernelNeighborProgramLimiter,
    worker_ctx: &WorkerContext,
) {
    // #9115: the NA's target link-layer address must be learnable too — see the
    // ARP arm above and `neighbor_mac_is_learnable`.
    if neighbor_mac_is_learnable(mac)
        && neighbor_ip_is_learnable(na.target_ip)
        && !worker_ctx.forwarding.owns_configured_ip(na.target_ip)
        // #15247 (A66-03): an NA only proves a neighbor on the link it
        // arrived on. Off-link targets are not learned (frame still
        // transits); on-link and link-local targets are.
        && (matches!(na.target_ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
            || worker_ctx
                .forwarding
                .src_ip_on_link_for_logical(logical_ingress_ifindex, na.target_ip))
    {
        let ifindex = logical_ingress_ifindex;
        let key = (ifindex, na.target_ip);
        let static_prior_mac = worker_ctx.forwarding.neighbors.get(&key).map(|e| e.mac);
        // #9893/#11069/#19230: atomic NDP-NA CAS under one shard lock.
        // Never trust the NA's own wire S flag alone: replacing a live
        // differing LLA (in dynamic_neighbors OR static forwarding.neighbors)
        // requires wire O=1, wire S=1, AND an atomic one-shot match against
        // firewall-side probe evidence (`arp_solicited_at`), matching the XSK
        // ARP arm and both kernel-monitor arms. `None` means the gate refused
        // a live differing LLA (return without learning; the NA frame still
        // transits): either Override=0 (#9893, silent) or Override=1 lacking
        // wire S=1 (#11069) or a matching live firewall probe token (#19230,
        // counted + alarmed). `Some(changed)` feeds the #5288 limiter.
        let Some(changed) = worker_ctx
            .dynamic_neighbors
            .insert_ndp_na_if_override_allows_at(
                key,
                NeighborEntry { mac },
                na.override_flag,
                na.solicited,
                static_prior_mac,
                now_ns,
            )
        else {
            if na.override_flag {
                super::neighbor::report_na_unsolicited_override_refusal(
                    worker_ctx.dynamic_neighbors,
                    key,
                    mac,
                    now_ns,
                );
            }
            return;
        };
        if neigh_limiter.should_program(key, mac, changed, now_ns) {
            add_kernel_neighbor(ifindex, na.target_ip, mac);
        }
    }
}

/// Stage 6 — native GRE decapsulation.
///
/// Returns the (possibly-updated) `meta` and the optional owned
/// decap frame. Caller binds the active slice locally:
/// The third value signals that the outer ingress filter rejected a valid
/// decap candidate; the caller recycles it instead of trying another tunnel.
///
/// ```text
/// let (meta, owned, filter_dropped) = stage_native_gre_decap(raw_frame, meta, ...);
/// if filter_dropped { /* recycle the outer descriptor */ }
/// ```
///
/// `owned_packet_frame: Option<Vec<u8>>` MUST be a `mut` binding at
/// the call site because the deferred stage-12+ code in
/// `poll_descriptor.rs` calls `.take()` on it (grep
/// `owned_packet_frame.take(` — the deferred flow-cache,
/// session-hit reverse-NAT, and missing-neighbor side-queue paths
/// each move the owned decap frame out before pushing the
/// resulting forward request). Symbol references rather than line
/// numbers because the line numbers drift any time a stage above
/// is touched.
///
/// The helper does NOT return the active slice — that would be a
/// self-referential return type (the slice would borrow from the
/// returned `Vec`).
/// #14645 outcome of the GRE stage: decap produced a packet, the packet was
/// an outer fragment buffered for reassembly (caller must recycle without
/// further adjudication), or neither (ordinary fall-through).
pub(super) enum GreDecapStage {
    Decapped(UserspaceDpMeta, Vec<u8>),
    Buffered,
    NotGre(UserspaceDpMeta),
    FilterDropped,
    SeqDropped,
}

#[inline]
pub(super) fn stage_native_gre_decap(
    raw_frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    reassembler: &mut crate::afxdp::gre_reassembly::GreReassembler,
    now_ns: u64,
    outer_input_filter_allows: &mut impl FnMut(&[u8], UserspaceDpMeta) -> bool,
) -> GreDecapStage {
    // #14645: an outer-fragmented native-GRE datagram must be reassembled
    // before decap. Heads keep protocol GRE; tails carry the 255 sentinel
    // with GRE recoverable from the frame, so gate on the frame, not meta.
    // #15095: buffer ONLY when the outer tuple names a configured native-GRE
    // endpoint. A transit GRE/PPTP datagram fragmented upstream is not ours
    // to reassemble: buffering it consumed every fragment and, on completion,
    // decap missed and the stage returned Buffered with no counter — the
    // datagram was never forwarded and no operator surface showed the loss.
    // Returning NotGre here lets transit fragments take the ordinary
    // flowless / fragment-association path like any other proto-47 transit.
    // #16028: pool-state CREATION is head-only and fully admitted. A head
    // creates state only when `outer_head_admits_gre_endpoint` passes the
    // complete matcher (key, transport domain, transport egress, ingress
    // host-inbound) AND the pool's per-source sub-quota has room; a tail
    // consults the pool only (never creates). The index probe remains the
    // tail discriminator so a transit tail still falls through.
    if forwarding.gre_decap_index.is_empty() {
        return GreDecapStage::NotGre(meta);
    }
    if matches!(
        meta.protocol,
        crate::ip_proto::PROTO_GRE | crate::session::SHIM_PROTO_FRAGMENT_NO_L4 | 44
    ) && crate::afxdp::gre_reassembly::frame_is_fragment(raw_frame, meta)
        && crate::afxdp::frame::flowless_effective_protocol(raw_frame, meta)
            == crate::ip_proto::PROTO_GRE
        && crate::afxdp::gre::outer_frame_targets_gre_endpoint(raw_frame, meta, forwarding)
    {
        // #19727: fail closed on any stacked QinQ fragment whose (parent, outer,
        // inner) tuple does not resolve to a configured logical unit before
        // running the underlay filter or admitting it into the reassembler.
        if let Some(tags) = crate::afxdp::frame::qinq::parse_ethernet_tags(raw_frame)
            && tags.inner_vlan_id > 0
            && forwarding
                .parity
                .resolve_qinq_logical(
                    meta.ingress_ifindex as i32,
                    tags.outer_vlan_id,
                    tags.inner_vlan_id,
                )
                .is_none()
        {
            forwarding
                .gre_decap_counters
                .note_reassembled_decap_refusal();
            return GreDecapStage::Buffered;
        }
        // #19528: evaluate the underlay input filter on every arriving
        // tunnel-terminated outer fragment BEFORE head admission / reassembly.
        // The wire fragment still carries IPv4 MF/offset or the IPv6 Fragment
        // header (stripped on synthetic reassembly), so `is-fragment`,
        // source-prefix, protocol, count, log, and policer terms fire per wire
        // fragment without consuming reassembly pool slots on denied floods.
        if !outer_input_filter_allows(raw_frame, meta) {
            return GreDecapStage::FilterDropped;
        }
        let is_head = crate::afxdp::gre_reassembly::frame_is_first_fragment(raw_frame, meta);
        if is_head
            && !crate::afxdp::gre::outer_head_admits_gre_endpoint(raw_frame, meta, forwarding)
        {
            // Spoofed/wrong-key/wrong-domain/wrong-ingress head: no pool
            // state, and not transit either — the tuple names our endpoint,
            // so consume-and-count like a decap refusal instead of
            // forwarding a fragment of a datagram addressed to us.
            forwarding
                .gre_decap_counters
                .note_reassembled_decap_refusal();
            return GreDecapStage::Buffered;
        }
        let admission = if is_head {
            crate::afxdp::gre_reassembly::OfferAdmission::Head
        } else {
            crate::afxdp::gre_reassembly::OfferAdmission::Tail
        };
        return match reassembler.offer_for_protocol(
            raw_frame,
            meta,
            now_ns,
            crate::ip_proto::PROTO_GRE,
            admission,
        ) {
            Some((frame, rmeta)) => {
                // #19528: every constituent wire fragment was already
                // evaluated (counted, policed, logged, and accepted) on
                // arrival above; decap the synthetic reassembled datagram
                // without re-charging the underlay input filter.
                let mut filtered = false;
                let mut already_filtered = |_: &[u8], _: UserspaceDpMeta| true;
                let pkt = crate::afxdp::gre::try_native_gre_decap_from_frame_with_input_filter(
                    &frame,
                    rmeta,
                    forwarding,
                    &mut already_filtered,
                    &mut filtered,
                );
                debug_assert!(!filtered);
                match pkt {
                    Some(p) => GreDecapStage::Decapped(p.meta, p.frame),
                    None => {
                        // #15095: the datagram reassembled and its fragments
                        // were consumed by the pool, but decap refused it
                        // (key / transport-domain / egress / host-inbound
                        // mismatch, or a malformed inner). It cannot fall
                        // through — there is no fragment left to forward —
                        // so count the refusal before recycling.
                        forwarding
                            .gre_decap_counters
                            .note_reassembled_decap_refusal();
                        GreDecapStage::Buffered
                    }
                }
            }
            None => GreDecapStage::Buffered,
        };
    }
    let mut filtered = false;
    let mut seq_rejected = false;
    let native_gre_packet = crate::afxdp::gre::try_native_gre_decap_from_frame_with_guards(
        raw_frame,
        meta,
        forwarding,
        outer_input_filter_allows,
        &mut filtered,
        &mut seq_rejected,
    );
    if filtered {
        return GreDecapStage::FilterDropped;
    }
    if seq_rejected {
        return GreDecapStage::SeqDropped;
    }
    match native_gre_packet {
        Some(packet) => GreDecapStage::Decapped(packet.meta, packet.frame),
        None => GreDecapStage::NotGre(meta),
    }
}

/// Stage 6b — WireGuard transport-data decap (#8274 step 3).
///
/// The exact shape of `stage_native_gre_decap` above, and deliberately so: the
/// consumer is the same, the substitution is the same, and a second convention
/// for "replace the outer packet with its decapsulated inner for the rest of
/// this pass" is the divergence `logical_ingress`'s module comment exists to
/// prevent.
///
/// Returns the ORIGINAL meta and `None` for every packet that is not an
/// inbound WireGuard transport-data record for a configured listener, which is
/// almost all of them; see `wg::decap::try_wg_decap_from_frame_with_input_filter`
/// for the gates and for why a rejection here is not a drop.
///
/// A `None` frame with the third return value set is instead a terminal outer
/// input-filter denial; the caller recycles the descriptor.
/// #15102 outcome of the WG stage: decap produced a packet, the packet was
/// an outer fragment buffered for reassembly (caller must recycle without
/// further adjudication), or neither.
pub(super) enum WgDecapStage {
    Decapped(UserspaceDpMeta, Vec<u8>),
    Buffered,
    NotWg(UserspaceDpMeta),
    FilterDropped,
}

#[inline]
pub(super) fn stage_wg_decap(
    raw_frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    wg_scratch: &crate::afxdp::wg::WgWorkerScratch,
    reassembler: &mut crate::afxdp::gre_reassembly::GreReassembler,
    now_ns: u64,
    outer_input_filter_allows: &mut impl FnMut(&[u8], UserspaceDpMeta) -> bool,
) -> WgDecapStage {
    // #15102: an outer-fragmented WG datagram must be reassembled before
    // decap. Heads keep protocol UDP; tails carry the 255 sentinel with
    // UDP recoverable from the Fragment header / IP Protocol byte.
    // #16028/#19529: heads create pool state only after listener/zone/
    // ownership + canonical WG_TYPE_DATA + live receiver_index admission in
    // `classify_wg_fragment`, plus per-protocol and per-source pool quotas;
    // unauthenticated WG data heads are consumed-and-counted with zero state;
    // tails consult only via the buffered-head check.
    let tailscale_claimed = forwarding.tailscale.is_claimed_fast();
    if !forwarding.has_wg_tunnels && !tailscale_claimed {
        return WgDecapStage::NotWg(meta);
    }
    if forwarding.has_wg_tunnels
        && crate::afxdp::frame::flowless_effective_protocol(raw_frame, meta)
            == crate::ip_proto::PROTO_UDP
        && crate::afxdp::gre_reassembly::frame_is_fragment_for_protocol(
            raw_frame,
            meta,
            crate::ip_proto::PROTO_UDP,
        )
    {
        let has_head = reassembler.has_admitted_head(raw_frame, meta, crate::ip_proto::PROTO_UDP);
        match crate::afxdp::wg::decap::classify_wg_fragment(raw_frame, meta, forwarding, has_head) {
            crate::afxdp::wg::decap::WgFragmentDecision::Admit => {
                // #19528: evaluate the underlay input filter on every admitted
                // WG outer fragment (head and tail) BEFORE reassembly. Heads
                // carry their full UDP header (L4-port terms fire here); tails
                // carry real wire fragment headers (`is-fragment` fires here).
                if !outer_input_filter_allows(raw_frame, meta) {
                    return WgDecapStage::FilterDropped;
                }
                let admission = if crate::afxdp::gre_reassembly::frame_is_first_fragment(
                    raw_frame, meta,
                ) {
                    crate::afxdp::gre_reassembly::OfferAdmission::Head
                } else {
                    crate::afxdp::gre_reassembly::OfferAdmission::Tail
                };
                return match reassembler.offer_for_protocol(
                    raw_frame,
                    meta,
                    now_ns,
                    crate::ip_proto::PROTO_UDP,
                    admission,
                ) {
                    Some((frame, rmeta)) => {
                        // #19528: every constituent wire fragment was already
                        // evaluated and accepted on arrival above; decap the
                        // synthetic reassembled datagram without re-charging
                        // underlay counters, policers, or logs.
                        let mut filtered = false;
                        let mut already_filtered = |_: &[u8], _: UserspaceDpMeta| true;
                        let pkt =
                            crate::afxdp::wg::decap::try_wg_decap_from_frame_with_input_filter(
                                &frame,
                                rmeta,
                                forwarding,
                                wg_scratch,
                                &mut already_filtered,
                                &mut filtered,
                            );
                        debug_assert!(!filtered);
                        match pkt {
                            Some(p) => WgDecapStage::Decapped(p.meta, p.frame),
                            // Reassembled but not decryptable (e.g. forged
                            // ciphertext under a sniffed receiver_index): fail
                            // closed, do not fall through with a synthetic
                            // frame downstream stages would misread.
                            None => WgDecapStage::Buffered,
                        }
                    }
                    None => WgDecapStage::Buffered,
                };
            }
            crate::afxdp::wg::decap::WgFragmentDecision::RejectHead => {
                // #19528: rejected WG data heads are consumed here and never
                // reach the downstream input filter, so enforce the underlay
                // input filter first for source-prefix/port/policer/count/log
                // visibility on incomplete head floods.
                if !outer_input_filter_allows(raw_frame, meta) {
                    return WgDecapStage::FilterDropped;
                }
                // #19529: unauthenticated/unknown-session WG data head to our
                // listener — consume and count with zero pool state so it
                // neither exhausts reassembly slots nor leaks to the kernel.
                crate::afxdp::gre_reassembly::note_outer_frag_drop();
                return WgDecapStage::Buffered;
            }
            crate::afxdp::wg::decap::WgFragmentDecision::NotCandidate => {
                // A UDP fragment that is not a worker-owned WG data candidate
                // (stray tail, transit, non-listener port, or handshake/cookie)
                // cannot decap on its own; return directly so downstream
                // flowless adjudication evaluates it once.
                return WgDecapStage::NotWg(meta);
            }
        }
    }
    if forwarding.has_wg_tunnels {
        let mut filtered = false;
        let decapped = crate::afxdp::wg::decap::try_wg_decap_from_frame_with_input_filter(
            raw_frame,
            meta,
            forwarding,
            wg_scratch,
            outer_input_filter_allows,
            &mut filtered,
        );
        if filtered {
            return WgDecapStage::FilterDropped;
        }
        if let Some(p) = decapped {
            return WgDecapStage::Decapped(p.meta, p.frame);
        }
    }
    if tailscale_claimed {
        return forwarding.tailscale.try_decap_or_punt_from_frame(
            raw_frame,
            meta,
            forwarding,
            wg_scratch,
            outer_input_filter_allows,
        );
    }
    WgDecapStage::NotWg(meta)
}

/// Stage 7+8 — parse session flow and learn the source-side
/// dynamic neighbor.
///
/// `learn_from_live_frame` MUST be `owned_packet_frame.is_none()`
/// at the call site. Mirrors the GRE guard at
/// poll_descriptor.rs:113 — neighbor learning uses the un-decapped
/// raw_frame (via `area`/`desc`) so the source MAC comes from the
/// live UMEM Ethernet frame; learning from a decapped GRE inner
/// frame would record the GRE tunnel's egress MAC instead of the
/// outer host's.
///
/// The poll loop runs the stage-9 fabric trust classifier before calling this
/// stage. An unstamped RI-node fabric packet is still parsed so the caller can
/// attempt the narrow established-reverse-NAT exception, but it passes
/// `learn_from_live_frame = false`; parsing cannot pre-admit its source neighbor.
/// Side effects: `worker_ctx.dynamic_neighbors` (interior mut),
/// `last_learned_neighbor` (caller's &mut), kernel neighbor table.
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(super) fn stage_parse_flow_and_learn(
    area: &MmapArea,
    desc: XdpDesc,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    qinq_logical_override: Option<i32>,
    learn_from_live_frame: bool,
    now_ns: u64,
    last_learned_neighbor: &mut LearnedNeighborDedup,
    worker_ctx: &WorkerContext,
    out_l3_info: Option<&mut crate::afxdp::frame::ParsedPacketL3Info>,
) -> Option<SessionFlow> {
    let (flow, l3_info) = parse_session_flow_and_l3_info_from_bytes(packet_frame, &meta);
    if let Some(slot) = out_l3_info {
        *slot = l3_info;
    }
    // #7188: transit GRE has no 5-tuple identity, so #6837 leaves it FLOWLESS —
    // `metadata_tuple_complete` refuses protocol 47 on both arms. With
    // `gre-performance-acceleration` on, give it an identity keyed on the RFC
    // 2890 discriminator instead.
    //
    // ADDITIVE and knob-gated: with acceleration off this expression is
    // `flow` unchanged, so the path is bit-identical to today. It also leaves
    // #6837's gate untouched at its own site — the discriminator arrives from
    // the FRAME, which is the only side that can have read it, and never as a
    // metadata-side default (the shim does not parse GRE).
    let flow = match flow {
        Some(flow) => Some(flow),
        None if worker_ctx.forwarding.gre_acceleration => {
            crate::afxdp::gre_discriminator::gre_keyed_session_flow(packet_frame, meta)
        }
        None => None,
    };
    if learn_from_live_frame && let Some(flow) = flow.as_ref() {
        // #14945/#19728: gate the pre-cache (pre-policy) source-neighbor learn on
        // the per-worker dedup state using the caller-resolved QinQ logical unit
        // when present (avoiding redundant L2 tag re-parsing on the hot path).
        let dedup_ingress_ifindex = qinq_logical_override.unwrap_or(meta.ingress_ifindex as i32);
        let src_mac: Option<[u8; 6]> = packet_frame
            .get(6..12)
            .and_then(|bytes| bytes.try_into().ok());
        let dedup_hit = src_mac.is_some_and(|src_mac| {
            last_learned_neighbor.key
                == Some(super::LearnedNeighborKey {
                    ingress_ifindex: dedup_ingress_ifindex,
                    ingress_vlan_id: meta.ingress_vlan_id,
                    src_ip: flow.src_ip,
                    src_mac,
                })
                && now_ns.saturating_sub(last_learned_neighbor.last_refresh_ns)
                    < super::sharded_neighbor::RX_LEARNED_NEIGHBOR_REFRESH_INTERVAL_NS
        });
        if !dedup_hit {
            learn_dynamic_neighbor_from_packet_with_logical(
                area,
                desc,
                meta,
                qinq_logical_override,
                flow.src_ip,
                now_ns,
                last_learned_neighbor,
                worker_ctx.forwarding,
                worker_ctx.dynamic_neighbors,
            );
        }
    }
    // #11053: capture happens only after the session/policy path admits the
    // packet. Capturing here teaches from a pre-policy segment, so a denied
    // Outgoing-Call-Reply could install attacker-chosen call IDs on the drain.
    flow
}

/// Is this flow the PPTP control channel? (#7699)
///
/// EITHER direction: the reply that carries both call ids travels from the PAC
/// back to the PNS, so its SOURCE is 1723. Testing only the destination would
/// see the request — which names one side and cannot pair a call — and miss the
/// one message that can.
#[inline]
pub(in crate::afxdp) fn is_pptp_control_flow(flow: &SessionFlow) -> bool {
    flow.forward_key.protocol == crate::ip_proto::PROTO_TCP
        && (flow.forward_key.dst_port == crate::session::pptp_control::PPTP_CONTROL_PORT
            || flow.forward_key.src_port == crate::session::pptp_control::PPTP_CONTROL_PORT)
}

/// The frame-relative end of the IP datagram `packet_frame` declares,
/// clamped to the backing slice (#10663).
///
/// `None` when the L3 header itself is truncated or the version is unknown —
/// every caller fails closed on `None`. The family comes from the version
/// nibble in the frame, mirroring
/// [`crate::afxdp::frame::tcp_payload_offset`], so a caller cannot pass one
/// that disagrees with the packet.
fn declared_datagram_end(packet_frame: &[u8]) -> Option<usize> {
    let l3 = crate::afxdp::frame::frame_l3_offset(packet_frame)?;
    let version = packet_frame.get(l3)? >> 4;
    let family = match version {
        4 => libc::AF_INET as u8,
        6 => libc::AF_INET6 as u8,
        _ => return None,
    };
    crate::afxdp::frame::declared_l3_end(packet_frame, l3, family)
}

/// Copy an admitted control segment into the inbox. Returns whether it landed.
///
/// Call only AFTER session/policy admission. Keeping this out of
/// `stage_parse_flow_and_learn` is security-critical: that stage runs before
/// policy, and a denied Outgoing-Call-Reply must not teach attacker-chosen call
/// IDs.
///
/// A control payload is copied into owned storage so the UMEM descriptor can be
/// returned immediately instead of pinned through the periodic drain. This
/// cold path is reached only after session/policy admission; ordinary packets
/// do not allocate here.
///
/// The inbox retains at most `PENDING_CONTROL_CAPACITY` segments and drops the
/// newest when full. Parsing, installing and broadcasting remain worker-drain
/// work, not ingress-loop work.
///
/// `#[cold]`: PPTP control traffic is a handful of small messages per call, so
/// this body has no business in the ingress loop's codegen unit — the same
/// reasoning as the source-NAT exception recorders.
///
/// #10663: the copy is bounded by the IP-DECLARED datagram end, not the
/// backing frame. `packet_frame` may carry trailing slack (NIC zero-pad on a
/// sub-60-byte frame, or attacker-supplied bytes) past what the L3 header
/// declares; copying to the frame end handed the drain bytes the datagram
/// never covered, and the drain learned a call association OUT OF them. This
/// is the same #2361 rule every other L4 reader in this tree enforces. A
/// truncated L3, or a TCP header ending past the declared end, fails closed:
/// nothing is buffered and the call takes the unassociated path.
#[cold]
#[inline(never)]
pub(in crate::afxdp) fn capture_pptp_control_segment(
    packet_frame: &[u8],
    flow: &SessionFlow,
    inbox: &crate::session::pptp_control::PptpControlInbox,
    captured_ns: u64,
) -> bool {
    capture_pptp_control_segment_at_epoch(packet_frame, flow, inbox, captured_ns, 0)
}

pub(in crate::afxdp) fn capture_pptp_control_segment_at_epoch(
    packet_frame: &[u8],
    flow: &SessionFlow,
    inbox: &crate::session::pptp_control::PptpControlInbox,
    captured_ns: u64,
    epoch: u64,
) -> bool {
    let Some(offset) = crate::afxdp::frame::tcp_payload_offset(packet_frame) else {
        return false;
    };
    let Some(declared_end) = declared_datagram_end(packet_frame) else {
        return false;
    };
    // `offset > declared_end` (a TCP header past the declared datagram) is an
    // invalid range, so `get` returns `None` — fail closed, no panic.
    let Some(payload) = packet_frame.get(offset..declared_end) else {
        return false;
    };
    // A pure ACK / handshake segment has no payload and cannot be a control
    // message. #19304: also verify the 12-byte RFC 2637 magic cookie, message
    // type, control-message type, and declared length BEFORE heap allocation
    // or locking the shared 64-slot inbox so non-PPTP bulk TCP/1723 traffic
    // and PPTP Echo keepalives cannot starve control learning/teardown.
    if !crate::session::pptp_control::is_relevant_control_header(payload) {
        return false;
    }
    let capture_len = payload
        .len()
        .min(crate::session::pptp_control::MAX_CONTROL_CAPTURE_LEN);
    inbox.push_in_domain(
        flow.forward_key.routing_domain,
        crate::session::pptp_control::PendingControlSegment {
            epoch,
            src: flow.src_ip,
            dst: flow.dst_ip,
            src_port: flow.forward_key.src_port,
            dst_port: flow.forward_key.dst_port,
            captured_ns,
            payload: payload[..capture_len].to_vec(),
        },
    )
}

/// Stage 9 — fabric-ingress classification.
///
/// Mutates `meta.meta_flags` to set `FABRIC_INGRESS_FLAG` when the
/// packet's ingress is a fabric overlay or carries a zone-encoded
/// fabric ingress marker. Returns the zone override, optional peer-local
/// NAT-scope ifindex, fabric flag, and invalid-stamp state.
///
/// This stage MUST run before screen / IPsec / flow-cache because
/// those downstream stages read `meta.meta_flags` and the
/// `FABRIC_INGRESS_FLAG` is required to skip TTL decrement on
/// fabric-traversed packets (the sending peer already decremented
/// TTL when forwarding across the fabric link).
///
/// In the poll loop this runs after GRE/WG decapsulation and the pre-L3 ARP/NDP
/// classifier, but before stage 7+8 parses a routed flow or learns its source
/// neighbor. Invalid stamps and strict RI-node absent-stamp drops therefore
/// precede those IP-side effects.
#[cfg(test)]
#[inline]
pub(super) fn stage_classify_fabric_ingress(
    packet_frame: &[u8],
    meta: &mut UserspaceDpMeta,
    now_secs: u64,
    worker_ctx: &WorkerContext,
) -> FabricIngressOutcome {
    stage_classify_fabric_ingress_with_overlay(packet_frame, meta, now_secs, worker_ctx, None)
}

#[inline]
pub(super) fn stage_classify_fabric_ingress_with_overlay(
    packet_frame: &[u8],
    meta: &mut UserspaceDpMeta,
    now_secs: u64,
    worker_ctx: &WorkerContext,
    known_is_fabric_overlay: Option<bool>,
) -> FabricIngressOutcome {
    let stamp = parse_zone_encoded_fabric_ingress_from_frame(
        packet_frame,
        *meta,
        worker_ctx.forwarding,
        worker_ctx.ha_state,
        now_secs,
    );
    let (ingress_zone_override, ingress_nat_scope_ifindex, ambiguous_zone, ambiguous_scope_ifindex) =
        match stamp {
            ZoneEncodedFabricStamp::Valid(zone) => (Some(zone), None, None, None),
            ZoneEncodedFabricStamp::ValidScoped { zone_id, ifindex } => {
                (Some(zone_id), Some(ifindex), None, None)
            }
            // #15916: ambiguous stamps are fabric arrivals (session
            // authority, TTL) but carry no adjudicated zone yet.
            ZoneEncodedFabricStamp::Ambiguous { zone_id, ifindex } => {
                (None, None, Some(zone_id), ifindex)
            }
            ZoneEncodedFabricStamp::Absent | ZoneEncodedFabricStamp::Invalid => {
                (None, None, None, None)
            }
        };
    meta.fabric_ingress_ifindex = ingress_nat_scope_ifindex.unwrap_or_default() as u32;
    let invalid_zone_stamp = stamp == ZoneEncodedFabricStamp::Invalid;
    let packet_fabric_ingress = ingress_zone_override.is_some()
        || ambiguous_zone.is_some()
        || known_is_fabric_overlay.unwrap_or_else(|| {
            ingress_is_fabric_overlay(worker_ctx.forwarding, meta.ingress_ifindex as i32)
        });
    if packet_fabric_ingress {
        meta.meta_flags |= FABRIC_INGRESS_FLAG;
    }
    FabricIngressOutcome {
        ingress_zone_override,
        ingress_nat_scope_ifindex,
        packet_fabric_ingress,
        invalid_zone_stamp,
        ambiguous_zone,
        ambiguous_scope_ifindex,
    }
}

/// #3902: read the real L3 source/destination addresses from the IP header
/// for the flowless screen path. A non-first IP fragment or a non-query
/// ICMP/ICMPv6 control message carries a full IP header, so its addresses are
/// present even though the packet has no transport flow. Returns
/// `(src, dst, true)` when the captured frame holds the full base header, or
/// `(unspecified, unspecified, false)` when it is too short — the caller then
/// skips the address-dependent LAND screen rather than false-dropping on
/// `unspecified == unspecified`. The IPv6 base header (and thus its addresses)
/// is already guaranteed present by `extract_screen_info`'s fail-closed
/// `l3_off + 40 <= frame.len()` gate; the IPv4 base header is a fixed 20 bytes.
fn flowless_l3_addrs(frame: &[u8], addr_family: u8, l3_off: usize) -> (IpAddr, IpAddr, bool) {
    if addr_family == libc::AF_INET6 as u8 {
        if l3_off + 40 <= frame.len()
            && let (Ok(src), Ok(dst)) = (
                <[u8; 16]>::try_from(&frame[l3_off + 8..l3_off + 24]),
                <[u8; 16]>::try_from(&frame[l3_off + 24..l3_off + 40]),
            )
        {
            return (
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
                true,
            );
        }
        return (
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            false,
        );
    }
    // IPv4 (and any other family falls back to an unspecified V4 tuple, matching
    // the pre-#3902 placeholder default).
    if addr_family == libc::AF_INET as u8 && l3_off + 20 <= frame.len() {
        let src = IpAddr::V4(Ipv4Addr::new(
            frame[l3_off + 12],
            frame[l3_off + 13],
            frame[l3_off + 14],
            frame[l3_off + 15],
        ));
        let dst = IpAddr::V4(Ipv4Addr::new(
            frame[l3_off + 16],
            frame[l3_off + 17],
            frame[l3_off + 18],
            frame[l3_off + 19],
        ));
        return (src, dst, true);
    }
    (
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        false,
    )
}

/// Resolve the ingress zone for the screen stages, returning
/// `(zone_id, zone_name)` ONLY when THAT zone has screen state (#12875).
///
/// Zone resolution is flow-INDEPENDENT: it is keyed on the packet's
/// ingress context (logical ifindex / VLAN / fabric override), not on the
/// transport flow. Resolving it once here lets the flowless
/// non-first-fragment path (#3064) and the flow-present path reach the
/// very same zone screen profile.
///
/// #3022: resolve the LOGICAL ingress ifindex before the zone lookup.
/// `ifindex_to_zone_id` is keyed by the logical unit ifindex; the raw
/// physical bind ifindex either misses (no zone on the parent → screen
/// skipped entirely) or returns the parent's first-subinterface zone
/// (wrong profile), bypassing/mis-applying screen profiles on VLAN
/// subinterfaces. Non-VLAN ports resolve physical == logical.
///
/// Two gates in one lookup chain:
///
/// - GLOBAL (`has_screen_state`, not `has_profiles` — #6860): the latter
///   consults only the RESOLVED profile map, so when a zone references a
///   profile and none resolves anywhere, the stage returned before either
///   missing-profile WARN branch could run. A zone silently screening
///   NOTHING is precisely what an operator needs told. This arm also
///   keeps a box with no screen configuration at all off the resolution
///   path entirely.
/// - PER-ZONE (`zone_has_screen_state` — #12875): the old gates stopped at
///   the global question, so with a profile resolved for ONE zone the
///   stages ran `extract_screen_info` and fail-closed its #2146 parse
///   errors for EVERY resolved zone — dropping malformed frames on a zone
///   with no screen configuration at all, whose own verdict is a silent
///   Pass. A zone with no screen state has nothing to enforce and nothing
///   to report; the missing/inert reference zones are still admitted so
///   their #7168/#7888 substituted default keeps the tolerant doctrines
///   fail-closed.
#[inline]
pub(super) fn screen_zone_with_state<'a>(
    worker_ctx: &'a WorkerContext,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    screen: &ScreenState,
) -> Option<(u32, &'a str)> {
    let roles = screen_zone_roles(worker_ctx, meta, ingress_zone_override, None, screen);
    roles
        .raw_zone
        .filter(|(_, name)| screen.zone_has_screen_state(name))
}

/// Positional screen roles for one packet. The raw ingress role is returned
/// whenever its zone is known, even when that zone has no screen state; the
/// claimed role is separately screened-state-gated. Keeping these positions
/// distinct prevents an unscreened raw ingress from silently promoting the
/// claimed zone into the full-profile slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ScreenZoneRoles<'a> {
    pub(super) raw_zone: Option<(u32, &'a str)>,
    pub(super) claimed_zone: Option<(u32, &'a str)>,
}

/// #16051 (RN-04): resolve positional screen roles without collapsing them.
///
/// `raw_zone` is the physical/VLAN/proved-override ingress zone and remains
/// `Some` even if it has no screen state. `claimed_zone` is the withheld
/// ambiguous fabric claim, returned only when distinct from raw and itself
/// has screen state. This preserves the caller's distinction: full state is
/// eligible only in the raw slot; claimed is consulted only statelessly.
#[inline]
pub(super) fn screen_zone_roles<'a>(
    worker_ctx: &'a WorkerContext,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    screen: &ScreenState,
) -> ScreenZoneRoles<'a> {
    if !screen.has_screen_state() {
        return ScreenZoneRoles::default();
    }
    let logical_ifindex = resolve_ingress_logical_ifindex(
        worker_ctx.forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
    )
    .unwrap_or(meta.ingress_ifindex as i32);
    screen_zone_roles_with_logical(
        worker_ctx,
        logical_ifindex,
        ingress_zone_override,
        ambiguous_zone,
        screen,
    )
}

#[inline]
pub(super) fn screen_zone_roles_with_logical<'a>(
    worker_ctx: &'a WorkerContext,
    logical_ifindex: i32,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    screen: &ScreenState,
) -> ScreenZoneRoles<'a> {
    if !screen.has_screen_state() {
        return ScreenZoneRoles::default();
    }
    let raw_zone_id = ingress_zone_override
        .filter(|id| worker_ctx.forwarding.zone_id_to_name.contains_key(id))
        .or_else(|| {
            worker_ctx
                .forwarding
                .ifindex_to_zone_id
                .get(&logical_ifindex)
                .copied()
        });
    let raw_zone = raw_zone_id.and_then(|zone_id| {
        worker_ctx
            .forwarding
            .zone_id_to_name
            .get(&zone_id)
            .map(|name| (zone_id, name.as_str()))
    });
    let claimed_zone = ambiguous_zone.and_then(|zone_id| {
        if raw_zone_id == Some(zone_id) {
            return None;
        }
        let zone_name = worker_ctx.forwarding.zone_id_to_name.get(&zone_id)?;
        screen
            .zone_has_screen_state(zone_name)
            .then_some((zone_id, zone_name.as_str()))
    });
    ScreenZoneRoles {
        raw_zone,
        claimed_zone,
    }
}

/// Stage 10 — screen / IDS slow-path check.
///
/// Only runs when the INGRESS zone has screen state (#12875: the global
/// `has_screen_state` gate plus `zone_has_screen_state` in
/// `screen_zone_with_state`). Resolves the ingress zone (preferring the
/// fabric-zone override from stage 9), extracts a `ScreenPacketInfo`
/// from the packet, and runs `screen.check_packet`. On a Drop
/// verdict, bumps `counters.screen_drops` (batched, not direct
/// to `BindingLiveState` — #1187 DDoS-resilience: SYN flood is the
/// primary screen_drops trigger; unbatched atomics here would cause
/// MESI ping-pong with the coordinator's status reads under
/// volumetric attack) and returns `RecycleAndContinue`.
#[inline]
pub(super) fn stage_screen_check(
    flow: Option<&SessionFlow>,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    now_ns: u64,
    now_secs: u64,
    screen: &mut ScreenState,
    counters: &mut BatchCounters,
    worker_ctx: &WorkerContext,
) -> StageOutcome<ScreenCheckOutcome> {
    stage_screen_check_with_ambiguous(
        flow, packet_frame, meta, ingress_zone_override, None, now_ns, now_secs, screen, counters,
        worker_ctx,
    )
}

/// #16051 (RN-04): stage 10 for an ambiguous fabric arrival. The raw
/// ingress zone keeps its full profile (state, counters, cookie); the
/// withheld claimed zone contributes ONLY a stateless drop (union —
/// see `ScreenState::stateless_screen_drop_for_zones`). A claimed-zone
/// stateless Drop recycles here; every other outcome follows the raw
/// zone exactly as before, so no flood/cookie state is charged to a
/// zone the packet may never be adjudicated under and no claimed-zone
/// SYN-ACK can be minted pre-promotion (the deferred-challenge final
/// admission below still governs any reply). When the claimed zone's
/// profile is alarm-without-drop, its trip is log-only, mirroring the
/// raw zone's own audit mode.
#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn stage_screen_check_with_ambiguous(
    flow: Option<&SessionFlow>,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    now_ns: u64,
    now_secs: u64,
    screen: &mut ScreenState,
    counters: &mut BatchCounters,
    worker_ctx: &WorkerContext,
) -> StageOutcome<ScreenCheckOutcome> {
    let roles =
        screen_zone_roles(worker_ctx, meta, ingress_zone_override, ambiguous_zone, screen);
    stage_screen_check_with_roles(
        flow,
        packet_frame,
        meta,
        roles,
        now_ns,
        now_secs,
        screen,
        counters,
        worker_ctx,
    )
}

#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn stage_screen_check_with_roles(
    flow: Option<&SessionFlow>,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    roles: ScreenZoneRoles<'_>,
    now_ns: u64,
    now_secs: u64,
    screen: &mut ScreenState,
    counters: &mut BatchCounters,
    worker_ctx: &WorkerContext,
) -> StageOutcome<ScreenCheckOutcome> {
    let claimed_zone = roles.claimed_zone;
    let raw_profile_zone = roles
        .raw_zone
        .filter(|(_, name)| screen.zone_has_screen_state(name));
    if raw_profile_zone.is_none() && claimed_zone.is_none() {
        return StageOutcome::Continue(ScreenCheckOutcome::Pass);
    }
    // Only the raw slot may supply IDs/names to full-profile calls. When it
    // is absent, these placeholders are never passed to a screen-state call;
    // claimed-only handling uses claimed_zone explicitly.
    let (zone_id, zone_name) = raw_profile_zone.unwrap_or((0, ""));
    let raw_zone_has_state = raw_profile_zone.is_some();
    // #4155: a fabric-redirected packet (stage 9 set FABRIC_INGRESS_FLAG on
    // `meta.meta_flags`) was already rate-screened on the peer ingress node
    // before it crossed the fabric link. Skip the rate-based flood counters
    // (icmp/udp/syn-flood) on the RG owner so the same packet is not counted
    // twice against the per-zone / per-destination flood thresholds — a legit
    // high-pps synced session would otherwise false-trip a flood Drop and
    // defeat fabric cross-chassis forwarding. The stateless per-packet screens
    // still run (idempotent). See docs/fabric-cross-chassis-fwd.md.
    let skip_rate_flood = (meta.meta_flags & FABRIC_INGRESS_FLAG) != 0;
    // L3 starts after the 802.1Q tag whenever a tag is PRESENT, not
    // only when the VID is non-zero. 802.1p priority-tagged frames
    // carry a real tag (TPID 0x8100 + PCP bits) with VID 0, so a
    // `vlan_id > 0` test would read the IP header at offset 14 and
    // parse the tag's TPID/TCI bytes as the IPv4/IPv6 header — the
    // #2145 misclassification. `ingress_vlan_present` is the
    // tag-presence signal the shim already sets (mirrors the CoS path
    // in tx/cos_classify.rs).
    let l3_off = screen_l3_offset(packet_frame, meta);
    // #3064 + #3902: a non-first IP fragment (or a non-query ICMP/ICMPv6
    // control message) has no transport flow — `parse_session_flow_from_bytes`
    // returns `None` for it (#2344, so the payload is never parsed as L4
    // ports). Such a packet used to `Pass` here, which made the per-fragment
    // L3-header screens (ping-of-death, teardrop, icmp-fragment) DEAD (#3064)
    // AND — until #3902 — bypassed the SOURCE-INDEPENDENT screens (LAND,
    // ip-source-route, ICMP/UDP flood) that need no flow. The flowless branch
    // below now runs ALL of those (see the detailed #3902 note in the branch).
    // Only the genuinely FLOW/session-dependent screens (TCP-flag, SYN-flood
    // sketches, scan/sweep, SYN-cookie) stay on the flow-present path below —
    // they require a real TCP header / per-flow tuple. The #2344 flowless fast
    // path is NOT reintroduced (no L4 parse / session lookup happens here).
    let Some(flow) = flow else {
        // #3902: the flowless path (a non-first IP fragment or a non-query
        // ICMP/ICMPv6 control message) must still run the SOURCE-INDEPENDENT
        // screens — LAND anti-spoof, ip-source-route, ICMP/UDP flood — which
        // need no transport flow. Before #3902 only the three L3 fragment
        // screens ran here, so those source-independent screens were BYPASSED
        // on the flowless path (screen fail-open). LAND compares src_ip ==
        // dst_ip, so derive the REAL L3 addresses from the IP header (a
        // fragment / ICMP control message carries a full IP header) rather
        // than the pre-#3902 unspecified placeholder, which would have made
        // every flowless packet look like a LAND spoof. tcp_flags is 0
        // because a non-first fragment carries no L4 header; the fragment
        // screens never read ports, so no session lookup / L4 parse happens
        // and the #2344 flowless fast path is NOT reintroduced.
        let (screen_src, screen_dst, addrs_known) =
            flowless_l3_addrs(packet_frame, meta.addr_family, l3_off);
        let screen_pkt = match extract_screen_info(
            packet_frame,
            meta.addr_family,
            meta.protocol,
            0,
            meta.pkt_len,
            screen_src,
            screen_dst,
            0,
            0,
            l3_off,
        ) {
            Ok(pkt) => pkt,
            // FAIL-CLOSED (#2146 parity): a frame whose L3/extension-header
            // chain cannot be parsed far enough to evaluate the fragment
            // screens is dropped on the flow path, so drop it here too rather
            // than admit an unparseable fragment unscreened.
            Err(err) => {
                // #16051 fold: preserve the fail-closed parse semantics
                // (#2146: Err => DROP), attributed to the actual screened
                // zone. Raw-present keeps the raw zone; claimed-only
                // attributes to the claimed zone — never sentinel 0, never
                // a fail-open Pass (a malformed-options SYN|FIN with
                // complete headers must not evade the claimed screen).
                let Some((err_zone_id, err_zone_name)) =
                    raw_profile_zone.or(claimed_zone)
                else {
                    return StageOutcome::Continue(ScreenCheckOutcome::Pass);
                };
                let _ = err_zone_name;
                let reason = err.screen_reason();
                emit_screen_drop_event(
                    worker_ctx.event_stream,
                    // #5190: carry the authoritative protocol/pkt_len from
                    // `meta` and the L3 addresses already derived above, so a
                    // flowless malformed-packet drop no longer reports
                    // protocol=0 / pkt_len=0 / 0.0.0.0.
                    &screen_parse_error_info_flowless(&meta, screen_src, screen_dst),
                    meta,
                    err_zone_id,
                    reason,
                    event_now_ns_from_secs(now_secs),
                );
                counters.record_screen_drop(
                    reason,
                    err_zone_id,
                    &worker_ctx.forwarding.flood_counter_slot_map,
                );
                return StageOutcome::RecycleAndContinue;
            }
        };
        // #16051: the claimed zone's stateless union also guards the
        // flowless branch (LAND / fragment / source-route need no flow).
        if let Some((claimed_id, claimed_name)) = claimed_zone {
            if let Some(reason) = screen.stateless_screen_drop_for_zones(
                std::iter::once(claimed_name),
                &screen_pkt,
                addrs_known,
            ) {
                if screen.alarm_without_drop(claimed_name) {
                    emit_screen_alarm_event(
                        worker_ctx.event_stream,
                        &screen_pkt,
                        meta,
                        claimed_id,
                        reason,
                        event_now_ns_from_secs(now_secs),
                    );
                    screen.record_alarm_without_drop();
                    crate::afxdp::flood_counters::record_zone_flood_alarm(
                        &worker_ctx.forwarding.flood_counter_slot_map,
                        claimed_id,
                        reason,
                    );
                } else {
                    emit_screen_drop_event(
                        worker_ctx.event_stream,
                        &screen_pkt,
                        meta,
                        claimed_id,
                        reason,
                        event_now_ns_from_secs(now_secs),
                    );
                    counters.record_screen_drop(
                        reason,
                        claimed_id,
                        &worker_ctx.forwarding.flood_counter_slot_map,
                    );
                    return StageOutcome::RecycleAndContinue;
                }
            }
        }
        if !raw_zone_has_state {
            return StageOutcome::Continue(ScreenCheckOutcome::Pass);
        }
        let flowless_verdict = screen.check_flowless_screens_opts(
            zone_name,
            &screen_pkt,
            addrs_known,
            now_ns,
            now_secs,
            skip_rate_flood,
        );
        return match flowless_verdict {
            ScreenVerdict::Drop(reason) => {
                // Junos `alarm-without-drop`: the check already RAN and
                // updated its counters; suppress only the packet drop and
                // raise a log-only alarm (PERMIT) carrying the tripped
                // reason, then forward.
                if screen.alarm_without_drop(zone_name) {
                    emit_screen_alarm_event(
                        worker_ctx.event_stream,
                        &screen_pkt,
                        meta,
                        zone_id,
                        reason,
                        event_now_ns_from_secs(now_secs),
                    );
                    screen.record_alarm_without_drop();
                    // #7086: the check TRIPPED; only the drop was suppressed. Tally
                    // it per zone on the ALARM triple so the surface can tell
                    // "alarming and permitting" from "nothing recorded".
                    crate::afxdp::flood_counters::record_zone_flood_alarm(
                        &worker_ctx.forwarding.flood_counter_slot_map,
                        zone_id,
                        reason,
                    );
                    StageOutcome::Continue(ScreenCheckOutcome::Pass)
                } else {
                    emit_screen_drop_event(
                        worker_ctx.event_stream,
                        &screen_pkt,
                        meta,
                        zone_id,
                        reason,
                        event_now_ns_from_secs(now_secs),
                    );
                    counters.record_screen_drop(
                        reason,
                        zone_id,
                        &worker_ctx.forwarding.flood_counter_slot_map,
                    );
                    StageOutcome::RecycleAndContinue
                }
            }
            // The flowless source-independent screens only ever return Pass
            // or Drop — they never mint a SYN-cookie challenge/bypass (those
            // are flow/TCP-only and stay on the flow-present path).
            _ => StageOutcome::Continue(ScreenCheckOutcome::Pass),
        };
    };
    let screen_pkt = match extract_screen_info(
        packet_frame,
        meta.addr_family,
        meta.protocol,
        meta.tcp_flags,
        meta.pkt_len,
        flow.src_ip,
        flow.dst_ip,
        flow.forward_key.src_port,
        flow.forward_key.dst_port,
        l3_off,
    ) {
        Ok(pkt) => pkt,
        // FAIL-CLOSED (#2146): the extractor could not parse the L3
        // header far enough to evaluate the fragment/TCP screens (e.g.
        // a truncated IPv6 extension-header chain). With screen
        // profiles active on this zone, drop the unparseable frame
        // rather than admit it — a SYN-bearing frame with a truncated
        // FRAGMENT header must not bypass `syn-frag`.
        Err(err) => {
            // #16051 fold: preserve fail-closed parse semantics (#2146),
            // attributed to the actual screened zone (raw if present, else
            // claimed) — never sentinel 0, never a fail-open Pass.
            let Some((err_zone_id, _err_zone_name)) = raw_profile_zone.or(claimed_zone)
            else {
                return StageOutcome::Continue(ScreenCheckOutcome::Pass);
            };
            let reason = err.screen_reason();
            let drop_info = screen_parse_error_info(&meta, flow);
            emit_screen_drop_event(
                worker_ctx.event_stream,
                &drop_info,
                meta,
                err_zone_id,
                reason,
                event_now_ns_from_secs(now_secs),
            );
            counters.record_screen_drop(
                reason,
                err_zone_id,
                &worker_ctx.forwarding.flood_counter_slot_map,
            );
            return StageOutcome::RecycleAndContinue;
        }
    };
    let verdict = if raw_zone_has_state {
        screen.check_packet_with_zone_id_opts(
            zone_name,
            zone_id,
            &screen_pkt,
            now_ns,
            now_secs,
            skip_rate_flood,
        )
    } else {
        ScreenVerdict::Pass
    };
    // #3315: drain a pending SYN-flood alarm (alarm-threshold crossed below
    // attack-threshold). Like scan-table-pressure this is a log-only PERMIT
    // alarm — it does NOT drop and is rate-limited to ≤1/sec/zone in the screen
    // runtime — so it is emitted regardless of the verdict (the packet that
    // raised the alarm typically passes the aggregate and continues here).
    if screen.take_syn_alarm_event() {
        emit_screen_alarm_event(
            worker_ctx.event_stream,
            &screen_pkt,
            meta,
            zone_id,
            "syn-flood-alarm",
            event_now_ns_from_secs(now_secs),
        );
    }
    // #16051: consult the claimed zone's stateless union BEFORE acting
    // on the raw zone's verdict. Disposition is per-role: an enforcing
    // claimed Drop recycles regardless of the raw verdict (Pass, Bypass,
    // Challenge, or an audit-only raw Drop), while an audit-only claimed
    // trip alarms and falls through. A raw enforcing Drop keeps its own
    // attribution when the claimed role does not independently recycle.
    let claimed_drop = claimed_zone.and_then(|(_, claimed_name)| {
        screen.stateless_screen_drop_for_zones(
            std::iter::once(claimed_name),
            &screen_pkt,
            true,
        )
    });
    if let Some(reason) = claimed_drop {
        let (claimed_id, claimed_name) =
            claimed_zone.expect("claimed drop requires claimed zone");
        // #16051 fold: disposition is per-role. A raw audit-only Drop does
        // not suppress an enforcing claimed veto; claimed is evaluated on
        // its own alarm flag first, and only an enforcing claimed Drop
        // recycles. When claimed is also audit-only, both alarms fire and
        // the raw verdict falls through unchanged.
        if screen.alarm_without_drop(claimed_name) {
            emit_screen_alarm_event(
                worker_ctx.event_stream,
                &screen_pkt,
                meta,
                claimed_id,
                reason,
                event_now_ns_from_secs(now_secs),
            );
            screen.record_alarm_without_drop();
            crate::afxdp::flood_counters::record_zone_flood_alarm(
                &worker_ctx.forwarding.flood_counter_slot_map,
                claimed_id,
                reason,
            );
            // Audit mode: fall through to the raw verdict below.
        } else {
            emit_screen_drop_event(
                worker_ctx.event_stream,
                &screen_pkt,
                meta,
                claimed_id,
                reason,
                event_now_ns_from_secs(now_secs),
            );
            counters.record_screen_drop(
                reason,
                claimed_id,
                &worker_ctx.forwarding.flood_counter_slot_map,
            );
            return StageOutcome::RecycleAndContinue;
        }
    }
    match verdict {
        ScreenVerdict::Pass => StageOutcome::Continue(ScreenCheckOutcome::Pass),
        ScreenVerdict::SynCookieBypass => {
            counters.cold().syn_cookie_bypass += 1;
            StageOutcome::Continue(ScreenCheckOutcome::Pass)
        }
        ScreenVerdict::Drop(reason) => {
            // Junos `alarm-without-drop`: the check ran and counted; suppress
            // only the drop and raise a log-only alarm carrying the tripped
            // reason, then forward. Applies profile-wide (land, teardrop,
            // rate-based flood, session-limit, syn-cookie-unavailable, ...).
            if screen.alarm_without_drop(zone_name) {
                emit_screen_alarm_event(
                    worker_ctx.event_stream,
                    &screen_pkt,
                    meta,
                    zone_id,
                    reason,
                    event_now_ns_from_secs(now_secs),
                );
                screen.record_alarm_without_drop();
                // #7086: the check TRIPPED; only the drop was suppressed. Tally
                // it per zone on the ALARM triple so the surface can tell
                // "alarming and permitting" from "nothing recorded".
                crate::afxdp::flood_counters::record_zone_flood_alarm(
                    &worker_ctx.forwarding.flood_counter_slot_map,
                    zone_id,
                    reason,
                );
                StageOutcome::Continue(ScreenCheckOutcome::Pass)
            } else {
                emit_screen_drop_event(
                    worker_ctx.event_stream,
                    &screen_pkt,
                    meta,
                    zone_id,
                    reason,
                    event_now_ns_from_secs(now_secs),
                );
                counters.record_screen_drop(
                    reason,
                    zone_id,
                    &worker_ctx.forwarding.flood_counter_slot_map,
                );
                if reason == "syn-cookie-unavailable" {
                    counters.cold().syn_cookie_secret_unavailable += 1;
                }
                StageOutcome::RecycleAndContinue
            }
        }
        ScreenVerdict::SynCookieChallenge(challenge) => {
            // In `alarm-without-drop` audit mode, do NOT perturb the TCP
            // handshake with a SYN-cookie challenge: log the flood as a
            // PERMIT alarm and forward the original SYN untouched.
            if screen.alarm_without_drop(zone_name) {
                emit_screen_alarm_event(
                    worker_ctx.event_stream,
                    &screen_pkt,
                    meta,
                    zone_id,
                    "syn-cookie",
                    event_now_ns_from_secs(now_secs),
                );
                screen.record_alarm_without_drop();
                // #7086: mirror the drop arm below, which passes this same
                // "syn-cookie" literal to record_screen_drop. That reason is
                // NOT one of flood_reason_index's three, so both arms
                // contribute nothing to the per-zone flood tally today. The
                // call is here anyway so the two arms cannot DRIFT: if
                // "syn-cookie" ever becomes a counted family, it starts
                // counting on the alarm arm and the drop arm together, rather
                // than re-creating #7086 for a new reason.
                crate::afxdp::flood_counters::record_zone_flood_alarm(
                    &worker_ctx.forwarding.flood_counter_slot_map,
                    zone_id,
                    "syn-cookie",
                );
                StageOutcome::Continue(ScreenCheckOutcome::Pass)
            } else {
                emit_screen_drop_event(
                    worker_ctx.event_stream,
                    &screen_pkt,
                    meta,
                    zone_id,
                    "syn-cookie",
                    event_now_ns_from_secs(now_secs),
                );
                counters.record_screen_drop(
                    "syn-cookie",
                    zone_id,
                    &worker_ctx.forwarding.flood_counter_slot_map,
                );
                counters.cold().syn_cookie_challenges += 1;
                StageOutcome::Continue(ScreenCheckOutcome::SynCookieChallenge(challenge))
            }
        }
    }
}

/// #19993: derive the screen L3 header offset from verified packet geometry
/// (parsed VLAN tag stack / `meta.l3_offset`) rather than the single-tag
/// `ingress_vlan_present` boolean, which reads QinQ (22-byte L2) frames 4 bytes
/// early at offset 18 and misparses the inner C-TAG as the IP header.
#[inline]
pub(in crate::afxdp) fn screen_l3_offset(packet_frame: &[u8], meta: UserspaceDpMeta) -> usize {
    if let Some(tags) = crate::afxdp::frame::qinq::parse_ethernet_tags(packet_frame)
        && tags.outer_tpid != 0
    {
        return tags.l3_offset;
    }
    if meta.l3_offset >= 14 {
        return meta.l3_offset as usize;
    }
    if meta.ingress_vlan_present != 0 {
        18
    } else {
        14
    }
}

/// SYN-cookie returning ACK validation on the session-miss path.
///
/// This runs after normal session lookup has failed, so established ACK traffic
/// keeps its normal fast/session path. A valid cookie ACK is consumed without
/// creating a session; the caller turns the `Validated` outcome into a bounded
/// RST reply and the validated-client cache lets the client's next SYN traverse
/// the ordinary policy/NAT/session path. Invalid cookie ACKs are dropped while
/// cookie mode is active. Poll-stage coverage intentionally pins only the
/// operational drop/bypass behavior here; the lower screen runtime owns cache
/// mechanics. `screen_tests.rs` covers bounded 4-way replacement, explicit
/// cache expiration, and current/previous secret-epoch validation.
#[inline]
pub(super) fn stage_screen_syn_cookie_ack_on_session_miss(
    flow: Option<&SessionFlow>,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    now_ns: u64,
    now_secs: u64,
    screen: &mut ScreenState,
    counters: &mut BatchCounters,
    worker_ctx: &WorkerContext,
) -> StageOutcome<SynCookieAckOutcome> {
    stage_screen_syn_cookie_ack_on_session_miss_with_ambiguous(
        flow, packet_frame, meta, ingress_zone_override, None, now_ns, now_secs, screen, counters,
        worker_ctx,
    )
}

/// #16051 (RN-04): the cookie-ACK stage for an ambiguous fabric
/// arrival. Cookie validation stays on the RAW ingress zone (the peer
/// that minted the cookie screened under it); the withheld claimed
/// zone may only veto via the stateless union — a claimed stateless
/// Drop recycles even a Validated ACK, so no ACK-RST is earned under
/// a profile that would have dropped the packet. The claimed zone
/// never validates (its key ring entry is not consulted) and never
/// seeds its validated-client cache.
#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn stage_screen_syn_cookie_ack_on_session_miss_with_ambiguous(
    flow: Option<&SessionFlow>,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    now_ns: u64,
    now_secs: u64,
    screen: &mut ScreenState,
    counters: &mut BatchCounters,
    worker_ctx: &WorkerContext,
) -> StageOutcome<SynCookieAckOutcome> {
    // has_profiles is CORRECT as the GLOBAL arm here, unlike the #6860
    // change in stage_screen_check above. This stage only ENFORCES -- it
    // validates a SYN-cookie ACK against a zone's resolved profile and
    // emits no missing-profile diagnostic -- so a configuration where
    // nothing resolves anywhere gives it nothing to do. Widening this arm
    // would run the stage on every packet in a state where it can only
    // fall through, for no signal.
    if !screen.has_profiles() {
        return StageOutcome::Continue(SynCookieAckOutcome::Pass);
    }
    let Some(flow) = flow else {
        return StageOutcome::Continue(SynCookieAckOutcome::Pass);
    };
    // #12875: per-zone gate, same helper as `stage_screen_check`. The old
    // code resolved the zone and ran extract_screen_info unconditionally,
    // so with a profile resolved for a DIFFERENT zone this stage's #2146
    // parse fail-close dropped malformed session-miss ACKs on a zone with
    // no screen state at all. A missing/inert-reference zone is still
    // admitted (the tolerant-doctrine fail-close that stage 10 owns for
    // this same packet); a zone with a resolved profile keeps the full
    // validation and its parse fail-close.
    let roles =
        screen_zone_roles(worker_ctx, meta, ingress_zone_override, ambiguous_zone, screen);
    let claimed_zone = roles.claimed_zone;
    let raw_profile_zone = roles
        .raw_zone
        .filter(|(_, name)| screen.zone_has_screen_state(name));
    if raw_profile_zone.is_none() && claimed_zone.is_none() {
        return StageOutcome::Continue(SynCookieAckOutcome::Pass);
    }
    let (zone_id, zone_name) = raw_profile_zone.unwrap_or((0, ""));
    let raw_zone_has_state = raw_profile_zone.is_some();
    // See `stage_screen_check`: decide L3 offset on tag PRESENCE, not
    // VID > 0, so a priority-tagged VID-0 cookie ACK is parsed at the
    // correct offset (18) instead of mis-reading the tag bytes (#2145).
    let l3_off = screen_l3_offset(packet_frame, meta);
    let screen_pkt = match extract_screen_info(
        packet_frame,
        meta.addr_family,
        meta.protocol,
        meta.tcp_flags,
        meta.pkt_len,
        flow.src_ip,
        flow.dst_ip,
        flow.forward_key.src_port,
        flow.forward_key.dst_port,
        l3_off,
    ) {
        Ok(pkt) => pkt,
        // FAIL-CLOSED (#2146): an unparseable L3 header on the
        // SYN-cookie ACK session-miss path is dropped, never admitted.
        Err(err) => {
            if !raw_zone_has_state {
                return StageOutcome::Continue(SynCookieAckOutcome::Pass);
            }
            let reason = err.screen_reason();
            let drop_info = screen_parse_error_info(&meta, flow);
            emit_screen_drop_event(
                worker_ctx.event_stream,
                &drop_info,
                meta,
                zone_id,
                reason,
                event_now_ns_from_secs(now_secs),
            );
            counters.record_screen_drop(
                reason,
                zone_id,
                &worker_ctx.forwarding.flood_counter_slot_map,
            );
            return StageOutcome::RecycleAndContinue;
        }
    };
    // #16051: the claimed zone's stateless union vetoes even a
    // Validated ACK (no ACK-RST under a dropping claimed profile);
    // the raw zone's own Invalid/Budget verdicts keep precedence.
    if let Some((claimed_id, claimed_name)) = claimed_zone {
        if let Some(reason) = screen.stateless_screen_drop_for_zones(
            std::iter::once(claimed_name),
            &screen_pkt,
            true,
        ) {
            if screen.alarm_without_drop(claimed_name) {
                emit_screen_alarm_event(
                    worker_ctx.event_stream,
                    &screen_pkt,
                    meta,
                    claimed_id,
                    reason,
                    event_now_ns_from_secs(now_secs),
                );
                screen.record_alarm_without_drop();
                crate::afxdp::flood_counters::record_zone_flood_alarm(
                    &worker_ctx.forwarding.flood_counter_slot_map,
                    claimed_id,
                    reason,
                );
            } else {
                emit_screen_drop_event(
                    worker_ctx.event_stream,
                    &screen_pkt,
                    meta,
                    claimed_id,
                    reason,
                    event_now_ns_from_secs(now_secs),
                );
                counters.record_screen_drop(
                    reason,
                    claimed_id,
                    &worker_ctx.forwarding.flood_counter_slot_map,
                );
                return StageOutcome::RecycleAndContinue;
            }
        }
    }
    match if raw_zone_has_state {
        screen.validate_syn_cookie_ack_on_session_miss(
            zone_name,
            zone_id,
            &screen_pkt,
            now_ns,
            now_secs,
        )
    } else {
        SynCookieAckVerdict::NotApplicable
    } {
        SynCookieAckVerdict::NotApplicable => StageOutcome::Continue(SynCookieAckOutcome::Pass),
        SynCookieAckVerdict::Validated => {
            counters.cold().syn_cookie_ack_valid += 1;
            StageOutcome::Continue(SynCookieAckOutcome::Validated)
        }
        SynCookieAckVerdict::Invalid => {
            emit_screen_drop_event(
                worker_ctx.event_stream,
                &screen_pkt,
                meta,
                zone_id,
                "syn-cookie",
                event_now_ns_from_secs(now_secs),
            );
            counters.record_screen_drop(
                "syn-cookie-invalid",
                zone_id,
                &worker_ctx.forwarding.flood_counter_slot_map,
            );
            counters.cold().syn_cookie_ack_invalid += 1;
            StageOutcome::RecycleAndContinue
        }
        SynCookieAckVerdict::ActiveBudgetExceeded => {
            emit_screen_drop_event(
                worker_ctx.event_stream,
                &screen_pkt,
                meta,
                zone_id,
                "syn-cookie",
                event_now_ns_from_secs(now_secs),
            );
            // Keep the aggregate drop, but don't attribute a throttle as an
            // invalid cookie: its dedicated counter below distinguishes it.
            counters.record_screen_drop(
                "syn-cookie",
                zone_id,
                &worker_ctx.forwarding.flood_counter_slot_map,
            );
            counters.cold().syn_cookie_active_budget_drops += 1;
            StageOutcome::RecycleAndContinue
        }
    }
}

/// The synthetic `LocalDelivery` decision Stage 11 hands to the
/// slow-path reinjector for host-terminated IPsec passthrough
/// (ESP/AH/IKE).
///
/// `local_ifindex`/`egress_ifindex`/`tx_ifindex` are deliberately `0`
/// and MUST stay `0` (#3616). `maybe_reinject_slow_path_from_frame`
/// routes a `LocalDelivery` reinject with `local_ifindex > 0` into the
/// GRE `local_tunnel_deliveries` channel (`tx/dispatch/slow_path.rs`),
/// diverting it away from the generic kernel TUN injector. Carrying a
/// real ingress ifindex here would therefore MIS-DELIVER IPsec-to-self,
/// not enforce host-inbound — the ESP/AH passthrough short-circuits with
/// `RecycleAndContinue` before `host_inbound_admits_iface_for_destination` is ever reached
/// and stays exempt from the per-zone host-inbound gate by design (see
/// `forwarding/README.md`, "Host-terminated IPsec passthrough"); IKE carries
/// its own SEPARATE in-stage admit checks (#4323 / #6471, below). Telemetry
/// carries the real ingress ifindex via `meta` on the exception record,
/// never through this routing decision.
///
/// A per-zone host-inbound gate for NEW IKE at Stage 11 landed as #4323
/// (Option B), extended by #6471 to Responder-SPI-nonzero IKE with no
/// seeded live exchange. Both run as SEPARATE admit checks BEFORE the
/// reinject, keyed on the resolved ingress zone — never by setting a real
/// `local_ifindex` here, which would divert the reinject into the GRE
/// channel.
pub(super) fn ipsec_passthrough_decision() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            local_ifindex: 0,
            egress_ifindex: 0,
            tx_ifindex: 0,
            tunnel_endpoint_id: 0,
            next_hop: None,
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

/// #4323: the outcome of Stage 11 (IPsec passthrough) for the poll loop.
pub(super) enum IpsecPassthroughOutcome {
    /// Not IPsec (or no parsed flow) — the packet falls through Stage 11
    /// unchanged and the caller keeps processing it.
    NotClaimed,
    /// IPsec traffic reinjected toward the kernel XFRM stack — the caller
    /// recycles the UMEM frame and moves to the next descriptor.
    Passthrough,
    /// A NEW inbound IKE initiation the ingress zone's host-inbound set does
    /// NOT permit — OR (#6471) a Responder-SPI-nonzero IKE packet that matches
    /// NO seeded live exchange on such a zone — a silent drop (Junos
    /// host-inbound posture). The caller recycles the frame, accounts
    /// `host_inbound_denied_packets`, and emits the tuple-rich host-inbound
    /// deny event on `from_zone_id`.
    Denied { from_zone_id: u32 },
}

/// #4323/#6471: resolve the LOGICAL ingress ifindex + from-zone exactly as the
/// local-delivery resolver does (a VLAN sub-interface keys its own unit; a
/// fabric-ingress packet keys the override zone). The returned override is the
/// owner-RG-gated value used by host-inbound admission, while the logical
/// ifindex and from-zone are reused by Stage-11's post-admission local policy
/// gates (#10525). Keeping this resolution in one helper prevents the coarse
/// IKE gate and the fine/lo0 gates from disagreeing about attribution.
/// #6458: the V1-validated stamp drives host-inbound admission only when the
/// DESTINATION address's owner RG is forwarding-active LOCALLY — the same V2
/// owner binding the session-miss zone-pair sites apply, resolved for a
/// host-destined packet from the local address (review MEDIUM: a forged stamped
/// NEW IKE initiation to a single-primary backup's reth address was Passthrough
/// AND seeded the #6471 live-exchange table; it now degrades to the fabric zone).
#[inline]
pub(super) fn ike_host_inbound_gate_context(
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    now_secs: u64,
    worker_ctx: &WorkerContext,
) -> (i32, u32, Option<u32>) {
    ike_host_inbound_gate_context_with_ambiguous(
        flow,
        meta,
        ingress_zone_override,
        None,
        now_secs,
        worker_ctx,
    )
}

/// #15925: ambiguous stamps retain their claimed zone for host-inbound
/// adjudication, but only the existing local-address owner-RG predicate may
/// promote it. A backup or nonlocal destination therefore falls back to the
/// fabric interface's zone exactly as before.
#[inline]
pub(super) fn ike_host_inbound_gate_context_with_ambiguous(
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    now_secs: u64,
    worker_ctx: &WorkerContext,
) -> (i32, u32, Option<u32>) {
    let ingress_logical = crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
        worker_ctx.forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
    )
    .unwrap_or(meta.ingress_ifindex as i32);
    let ingress_zone_override =
        crate::afxdp::forwarding::gate_fabric_zone_override_on_local_owner_rg(
            worker_ctx.forwarding,
            worker_ctx.ha_state,
            now_secs,
            ingress_zone_override.or(ambiguous_zone),
            flow.dst_ip,
        );
    let (from_zone_id, _to_zone_id) =
        crate::afxdp::forwarding::zone_pair_ids_for_flow_with_override(
            worker_ctx.forwarding,
            ingress_logical,
            ingress_zone_override,
            0,
        );
    (ingress_logical, from_zone_id, ingress_zone_override)
}

/// #4323/#6471: apply the per-interface / per-zone host-inbound admit check
/// for IKE. Returns `Some(from_zone_id)` when IKE is NOT admitted (the caller
/// returns `Denied`), and `None` when admitted.
#[inline]
fn ike_host_inbound_deny_zone(
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    dst_port: u16,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    now_secs: u64,
    worker_ctx: &WorkerContext,
) -> Option<u32> {
    let (ingress_logical, from_zone_id, _ingress_zone_override) =
        ike_host_inbound_gate_context_with_ambiguous(
            flow,
            meta,
            ingress_zone_override,
            ambiguous_zone,
            now_secs,
            worker_ctx,
        );
    if crate::afxdp::forwarding::host_inbound_admits_iface_for_destination(
        worker_ctx.forwarding,
        ingress_logical,
        from_zone_id,
        PROTO_UDP,
        dst_port,
        matches!(flow.dst_ip, IpAddr::V6(_)),
        0,
        flow.dst_ip,
    ) {
        None
    } else {
        Some(from_zone_id)
    }
}

/// Stage 11 — IPsec passthrough.
///
/// ESP (proto 50), AH (proto 51, IPv4) and IKE (UDP 500/4500) must
/// transit the kernel XFRM subsystem. On a match, this stage builds a
/// synthetic `SessionDecision` with `LocalDelivery` disposition
/// (`ipsec_passthrough_decision`) and reinjects the packet via the
/// slow-path TUN device, then returns `Passthrough` so the caller drops
/// the UMEM frame.
///
/// #4323 (Option B): a NEW inbound IKE initiation (an ISAKMP header with an
/// all-zero Responder SPI — see `classify_ipsec_admission`) is first gated on
/// the ingress zone's host-inbound `ike`/`ipsec` admission. A zone that omits
/// `ike` drops the unsolicited inbound IKE (`Denied`) so it never reaches the
/// local IKE daemon; a zone that lists `ike`/`ipsec` admits it. ESP/AH, the
/// IPsec data plane (ESP-in-UDP / NAT-T keepalive) stay EXEMPT from this
/// COARSE host-inbound check (unconditional passthrough) — the SA is the
/// authorization, mirroring the kernel chain's global ESP/AH accept.
/// #14125: that coarse exemption does NOT exempt SA-checked ESP-in-UDP
/// from the FINE lo0 / `to-zone junos-host` gates the poll-loop caller
/// re-runs for every reinjected packet (raw ESP/AH is hard-dropped in
/// the caller and never reinjected, so it needs no fine gate there).
///
/// #6471: a Responder-SPI-nonzero IKE packet is NOT automatically
/// "established" — the SPI bytes are attacker-controlled, so a forged
/// non-zero Responder SPI otherwise rode the #4323 `Exempt` class straight
/// to strongSwan on a zone the operator closed to IKE. Established now means
/// MATCHING the shared live-exchange table (`IkeExchangeTable`): seeded in the
/// caller only after every userspace fine gate passes, and seeded in the
/// native-GRE local-origin path when the firewall initiates IKE through a
/// tunnel (its replies arrive on this stage with the Responder SPI set and
/// no inbound seed). A non-zero-Responder IKE packet that matches a seed is
/// admitted (and refreshes it); one that matches NOTHING is handed to the
/// SAME host-inbound gate a NEW initiation faces — denied on a zone that
/// omits `ike` (the forged-SPI bypass, now closed), admitted on a zone that
/// lists `ike` (config-sanctioned openness, primary-path parity: the kernel
/// chain admits NEW IKE there too). This mirrors the primary path's `ct
/// established,related accept`-first ordering, with the exchange table
/// playing the conntrack role the secondary path lacks.
///
/// This SECONDARY AF_XDP path is reached by DNAT/static-NAT-to-self IKE and by
/// native-GRE-inner local IPsec; direct IKE to a firewall interface IP / VIP is
/// still enforced on the PRIMARY path by the kernel nftables host-inbound chain
/// (`pkg/daemon/daemon_nft.go`).
///
/// #5620/#11439: claim the kernel-XFRM passthrough short-circuit ONLY when
/// the raw destination resolves to the firewall itself. Stage 11 runs BEFORE
/// NAT resolution, so `flow.dst_ip` is the on-the-wire destination. The
/// `owns_ipsec_local_destination` predicate accepts configured interface IPs
/// (including SNAT/WAN addresses) and NAT externals only when every configured
/// translation for that external targets a configured interface address.
/// `local_v*` still includes transit NAT externals for proxy-ARP/ND ownership,
/// but those externals are not local XFRM destinations: they return
/// `NotClaimed` and continue to DNAT, forwarding, policy, and session handling.
/// GRE-inner-local traffic remains covered because decapsulation makes its raw
/// destination the firewall interface address. The host-inbound gate below
/// therefore applies only to genuinely local IKE, including DNAT-to-self.
///
/// #14124: both the claim and the established-exchange match are scoped
/// to the ingress packet's own zone + routing domain (VRF). The claim
/// uses `owns_ipsec_local_destination_in_table` with the ingress
/// interface's canonical table, so an address configured only in
/// another VRF (and no matching transit DNAT) returns `NotClaimed`
/// instead of being treated as locally terminated. The exchange key
/// carries the admitting zone id and routing domain, so a seed from
/// one zone/VRF never supplies the exemption on another.
///
/// #14314: the claim's table is the packet's EFFECTIVE table, not the
/// physical ingress interface's table. An input-filter PBR
/// `RouteOverride::Table` steer (resolved by the caller before this
/// stage, exactly once) wins; otherwise the table follows
/// `flow.forward_key.routing_domain` — the domain stage 9b already
/// stamped from the validated fabric zone (or the validated V2 scoped
/// ifindex) instead of the raw fabric link — via the install-table
/// registry; otherwise (domain 0) the ingress interface's canonical
/// table, byte-identical to #14124. A nonzero domain with no registry
/// row fails closed (`NotClaimed`), mirroring `NativeRouteTable::
/// Unresolvable`: it must never fall back to `inet.0` and claim an
/// address owned only there.
///
/// Non-IPsec packets fall through unchanged (`NotClaimed`).
#[inline]
pub(super) fn stage_ipsec_passthrough_check(
    flow: Option<&SessionFlow>,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    route_override_table: Option<&str>,
    binding_live: &BindingLiveState,
    worker_ctx: &WorkerContext,
    now_ns: u64,
    now_secs: u64,
) -> IpsecPassthroughOutcome {
    stage_ipsec_passthrough_check_with_scope(
        flow,
        packet_frame,
        meta,
        ingress_zone_override,
        ambiguous_zone,
        None,
        route_override_table,
        binding_live,
        worker_ctx,
        now_ns,
        now_secs,
    )
}

/// #16047/#17197: scoped Stage-11 entry. The ambiguous stamp's withheld
/// NAT-scope ifindex is carried for signature parity with the poll loop's
/// Stage-9 outputs; the transit-DNAT discriminator no longer ignores it:
/// production pre-routing DNAT receives `ingress_nat_scope_ifindex`,
/// which is `None` for ambiguous arrivals, and the ambiguous arm builds
/// its scope with `prerouting_ingress_scope_ambiguous` instead. The
/// claimed zone governs only the #4323/#15925 host-inbound gate.
#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn stage_ipsec_passthrough_check_with_scope(
    flow: Option<&SessionFlow>,
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    ambiguous_zone: Option<u32>,
    ambiguous_scope_ifindex: Option<i32>,
    route_override_table: Option<&str>,
    _binding_live: &BindingLiveState,
    worker_ctx: &WorkerContext,
    now_ns: u64,
    now_secs: u64,
) -> IpsecPassthroughOutcome {
    let Some(flow) = flow else {
        return IpsecPassthroughOutcome::NotClaimed;
    };
    let dst_port = flow.forward_key.dst_port;
    if !is_ipsec_traffic(meta.protocol, dst_port) {
        return IpsecPassthroughOutcome::NotClaimed;
    }
    // #14124/#14314: resolve the ingress scope (logical ifindex,
    // from-zone, routing domain / table) once. The established-exchange
    // key and the local-destination claim are both scoped to it: a seed
    // admitted on one zone/VRF must not vouch for another, and an
    // address owned only in another VRF must not be claimed as local.
    // The claim table is the EFFECTIVE table: a PBR
    // `RouteOverride::Table` steer wins, then the flow's stamped
    // routing domain (which already carries the validated fabric
    // scope) via the install-table registry, then the validated V2
    // fabric scope's canonical table, then the ingress interface's
    // canonical table. A nonzero domain with no registry row has no
    // adjudicable table — fail closed rather than claim in `inet.0`.
    let (ingress_logical, from_zone_id, _gated_override) =
        ike_host_inbound_gate_context_with_ambiguous(
            flow,
            meta,
            ingress_zone_override,
            ambiguous_zone,
            now_secs,
            worker_ctx,
        );
    let routing_domain = flow.forward_key.routing_domain;
    let is_v6 = matches!(flow.dst_ip, IpAddr::V6(_));
    let ingress_table_owned: String;
    let ingress_table: &str = if let Some(table) = route_override_table {
        table
    } else if routing_domain != 0 {
        match worker_ctx
            .forwarding
            .install_tables
            .get(&routing_domain)
            .and_then(|row| {
                if is_v6 {
                    row.v6.as_ref()
                } else {
                    row.v4.as_ref()
                }
            }) {
            Some(table) => table.as_str(),
            None => return IpsecPassthroughOutcome::NotClaimed,
        }
    } else if meta.fabric_ingress_ifindex != 0 {
        // #14314: a validated V2 fabric stamp names the original
        // ingress interface; its canonical table outranks the raw
        // fabric link's (which would otherwise read as `inet.0`).
        let fabric_instance = worker_ctx
            .forwarding
            .ifindex_to_routing_instance
            .get(&(meta.fabric_ingress_ifindex as i32))
            .map(String::as_str)
            .unwrap_or("");
        let (table_v4, table_v6) =
            crate::afxdp::forwarding_build::connected_route_tables(fabric_instance);
        ingress_table_owned = if is_v6 { table_v6 } else { table_v4 };
        ingress_table_owned.as_str()
    } else {
        let ingress_instance = worker_ctx
            .forwarding
            .ifindex_to_routing_instance
            .get(&ingress_logical)
            .map(String::as_str)
            .unwrap_or("");
        let (table_v4, table_v6) =
            crate::afxdp::forwarding_build::connected_route_tables(ingress_instance);
        ingress_table_owned = if is_v6 { table_v6 } else { table_v4 };
        ingress_table_owned.as_str()
    };
    // #5620/#11439/#14124/#17197: claim only packets whose raw
    // destination is locally delivered after the NAT ownership
    // distinction, in the ingress packet's own VRF, AND that the
    // production pre-routing DNAT verdict leaves local (`None`, or a
    // translation to a configured interface address). `local_v*` also
    // contains transit NAT externals for proxy-ARP/ND. A matching
    // transit DNAT must also override configured-interface locality
    // (for example UDP/500 to the WAN address), while unrelated IPsec
    // traffic to that same address remains local. A NAT-to-self
    // translation remains subject to the #4323 host gate. A poisoned
    // or persistent-denied verdict is production's drop, never a
    // local claim.
    let ingress_nat_scope_ifindex = if meta.fabric_ingress_ifindex != 0 {
        Some(meta.fabric_ingress_ifindex as i32)
    } else if ambiguous_zone.is_some() {
        None
    } else {
        ambiguous_scope_ifindex
    };
    if !worker_ctx
        .forwarding
        .owns_ipsec_local_destination_in_table(flow.dst_ip, ingress_table)
        || !ipsec_destination_claimed_local(
            &worker_ctx.forwarding,
            flow,
            meta,
            ingress_zone_override,
            ingress_nat_scope_ifindex,
            ambiguous_zone,
            packet_frame,
            now_ns,
        )
    {
        return IpsecPassthroughOutcome::NotClaimed;
    }
    match crate::afxdp::forwarding::classify_ipsec_admission(
        packet_frame,
        meta.l4_offset as usize,
        meta.protocol,
        dst_port,
    ) {
        // #4323 Option B: gate a NEW inbound IKE initiation on host-inbound.
        crate::afxdp::forwarding::IpsecAdmissionClass::NewInboundIke => {
            if let Some(from_zone_id) = ike_host_inbound_deny_zone(
                flow,
                meta,
                dst_port,
                ingress_zone_override,
                ambiguous_zone,
                now_secs,
                worker_ctx,
            ) {
                return IpsecPassthroughOutcome::Denied { from_zone_id };
            }
        }
        crate::afxdp::forwarding::IpsecAdmissionClass::Exempt => {
            // #6471/#14124: a Responder-SPI-nonzero IKE packet is
            // "established" only with a matching live-exchange seed
            // scoped to THIS ingress zone + routing domain; otherwise
            // it faces the same host-inbound gate as a NEW initiation.
            // ESP/AH, ESP-in-UDP and NAT-T keepalives (`None`) stay
            // unconditionally exempt.
            if let Some(initiator_spi) = crate::afxdp::forwarding::established_ike_initiator_spi(
                packet_frame,
                meta.l4_offset as usize,
                dst_port,
            ) {
                let key = crate::afxdp::forwarding::IkeExchangeKey::new(
                    initiator_spi,
                    flow.src_ip,
                    flow.dst_ip,
                    from_zone_id,
                    routing_domain,
                );
                if !worker_ctx.ike_exchanges.matches(&key, now_ns)
                    && let Some(from_zone_id) = ike_host_inbound_deny_zone(
                        flow,
                        meta,
                        dst_port,
                        ingress_zone_override,
                        ambiguous_zone,
                        now_secs,
                        worker_ctx,
                    )
                {
                    return IpsecPassthroughOutcome::Denied { from_zone_id };
                }
            }
        }
    }
    IpsecPassthroughOutcome::Passthrough
}

/// #17197: Stage 11 claims a packet for local XFRM only when the
/// production pre-routing DNAT verdict — the same classification
/// `prerouting_dnat_verdict` gives the session-miss poll loop,
/// evaluated here through its non-counting peek twin — is
/// `None` (no translation) or a translation whose target is a
/// configured interface address (DNAT-to-self, still subject to the
/// #4323 host gate). A transit translation (target not locally
/// configured), a `Poisoned` verdict, and a persistent `Denied`
/// verdict are never claimed: production would translate or drop
/// the packet, so reinjecting it to the host would bypass that
/// decision. This check is read-only and non-counting: it calls
/// the peek verdict, whose persistent tier reads the lease tables
/// under an uncounted read guard, so it charges no NAT rule
/// counters, takes no lease hold, and bumps no allocator
/// live-write lock telemetry; the poll loop still owns the hit
/// counters and persistent-lease holds.
///
/// The scope is built with the same `prerouting_ingress_scope{,_ambiguous}`
/// production pre-routing DNAT consumes (#16047/#16045): an ambiguous
/// fabric arrival (claimed zone withheld pending the owner-RG gate)
/// resolves the local fabric/logical identity stamped
/// `ambiguous_provenance`, under which scoped matches fail closed;
/// any other arrival uses the validated zone override and the
/// validated V2 NAT-scope ifindex. The claimed zone governs only
/// host-inbound admission via the separate #4323/#15925 gate; it
/// never re-scopes this probe.
#[inline]
fn ipsec_destination_claimed_local(
    forwarding: &crate::afxdp::ForwardingState,
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    ingress_nat_scope_ifindex: Option<i32>,
    ambiguous_zone: Option<u32>,
    packet_frame: &[u8],
    now_ns: u64,
) -> bool {
    let scope = if ambiguous_zone.is_some() {
        crate::afxdp::poll_descriptor::prerouting_ingress_scope_ambiguous_for_poll_stages(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
        )
    } else {
        crate::afxdp::poll_descriptor::prerouting_ingress_scope_for_poll_stages(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            ingress_zone_override,
            ingress_nat_scope_ifindex,
        )
    };
    let verdict = crate::afxdp::poll_descriptor::prerouting_dnat_verdict_peek_for_poll_stages(
        forwarding,
        &meta,
        flow,
        &scope,
        crate::afxdp::poll_descriptor::policy_packet_icmp(packet_frame, meta),
        false,
        now_ns,
    );
    match verdict {
        crate::afxdp::poll_descriptor::PreroutingDnatVerdictForStage11::None => true,
        crate::afxdp::poll_descriptor::PreroutingDnatVerdictForStage11::Static(..)
        | crate::afxdp::poll_descriptor::PreroutingDnatVerdictForStage11::Persistent(..)
        | crate::afxdp::poll_descriptor::PreroutingDnatVerdictForStage11::Dynamic(..)
        | crate::afxdp::poll_descriptor::PreroutingDnatVerdictForStage11::Hairpin(..) => {
            verdict.translates_to_self(forwarding)
        }
        crate::afxdp::poll_descriptor::PreroutingDnatVerdictForStage11::Poisoned(_)
        | crate::afxdp::poll_descriptor::PreroutingDnatVerdictForStage11::Denied => false,
    }
}

/// Reinject an IPsec packet only after the caller has completed every
/// fragment-overlap admission check. Keeping this side effect separate from
/// [`stage_ipsec_passthrough_check`] prevents a terminal fragment from being
/// delivered to XFRM before its late overlap reservation can reject it.
#[inline]
pub(super) fn reinject_ipsec_passthrough(
    packet_frame: &[u8],
    meta: UserspaceDpMeta,
    binding_live: &BindingLiveState,
    worker_ctx: &WorkerContext,
    outlet: SlowPathOutlet,
) -> bool {
    let ipsec_decision = ipsec_passthrough_decision();
    maybe_reinject_slow_path_from_frame_with_outlet(
        &worker_ctx.ident,
        binding_live,
        worker_ctx.slow_path,
        worker_ctx.local_tunnel_deliveries,
        packet_frame,
        meta,
        ipsec_decision,
        outlet,
        None,
        worker_ctx.recent_exceptions,
        "slow_path",
        worker_ctx.forwarding,
    )
}

#[cfg(test)]
#[path = "poll_stages_tests.rs"]
mod tests;
