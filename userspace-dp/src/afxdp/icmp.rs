use super::*;
use super::ethernet::{ETHERTYPE_VLAN, ETHERTYPE_VLAN_8021AD};

pub(super) const FABRIC_INGRESS_FLAG: u8 = 0x80;

/// #2486: per-packet marker set by native GRE decap
/// (`try_native_gre_decap_from_frame`) so the forward-frame builder can
/// select the `security flow tcp-mss gre-in` clamp value for an inbound
/// GRE-decapped SYN. Without this marker the inner SYN was forwarded
/// unclamped — a silent full-MSS blackhole on the GRE return path.
/// Distinct bit from `FABRIC_INGRESS_FLAG` (0x80) and the TTL-skip
/// reuse of 0x80; 0x40 is otherwise unused in `meta_flags`.
/// Note: the retired-eBPF header `bpf/headers/xpf_common.h` defines
/// `META_FLAG_DNS_REPLY_FASTPATH = (1<<6) = 0x40` (the same numeric bit),
/// but it is DEAD — never written by the AF_XDP shim and never reaches
/// `UserspaceDpMeta.meta_flags` — so there is no runtime collision today;
/// a future revival of that header bit must pick a different value or
/// coordinate with this flag.
pub(super) const GRE_DECAP_INGRESS_FLAG: u8 = 0x40;

/// GRE and WireGuard decap provide inner L3 with a fabricated Ethernet
/// header whose source/destination MACs are zero, not a return-path L2
/// address. Locally generated rejects must not reflect that header onto the
/// tunnel's physical binding; this flag is distinct from the GRE MSS marker.
/// Note: the retired-eBPF header `bpf/headers/xpf_common.h` defines
/// `META_FLAG_INGRESS_RESOLVED = (1<<5) = 0x20` (same numeric bit), but it
/// is DEAD — never written by the AF_XDP shim — so there is no runtime
/// collision today; a revival of that header bit must pick another value.
pub(super) const TUNNEL_DECAP_INGRESS_FLAG: u8 = 0x20;

/// #16007: a TCP first fragment whose declared datagram ends before
/// the TCP flags byte (L4+14) carries `tcp_flags == 0` as UNKNOWN, not
/// as "no flags set". True when the shim said so or the worker
/// re-derives it from the frame; used to fail closed everywhere the
/// stamped flags would otherwise be trusted.
#[inline]
pub(in crate::afxdp) fn meta_l4_flags_unknown(frame: &[u8], meta: super::UserspaceDpMeta) -> bool {
    if meta.tcp_flags_unknown != 0 {
        return true;
    }
    super::frame::frame_l4_flags_unknown(frame, meta)
}

/// RFC 1812 §4.3.2.7 / RFC 792 / RFC 4443 §2.4 error-suppression gate
/// for LOCALLY GENERATED ICMP/ICMPv6 error messages (Time Exceeded,
/// Destination Unreachable). A router MUST NOT originate an ICMP error
/// in response to:
///
///   (a) an ICMP/ICMPv6 *error* message (prevents error loops /
///       amplification) — ICMPv4 types {3,4,5,11,12}, all ICMPv6 < 128
///       (the ICMPv6 error range). ICMP *query* types (echo, etc.) are
///       NOT suppressed.
///   (b) a non-first IP fragment (no transport context to quote/key —
///       RFC 1812 §4.3.2.7 "a fragment other than the first").
///   (c) a packet whose IP destination is multicast/broadcast (L3), or
///       whose L2 destination is broadcast/multicast — never reply to a
///       group/broadcast solicitation.
///   (d) a packet whose IP source is the unspecified address, loopback,
///       multicast, or (v4) broadcast — there is no legitimate unicast
///       host to send the error to.
///
/// Returns `true` when an ICMP error reply MAY be generated, `false`
/// when it MUST be suppressed (the caller fail-closes to a silent drop).
/// Hot-path: cheap field reads only, no allocation; the fragment walk is
/// the same bounded extension-header loop already used on every packet.
///
/// `protocol`/`icmp_type`/fragment status are read from the inbound
/// frame; the L4/ICMP-type read uses `meta.l4_offset`, which the shim
/// fills for ICMP, matching [`build_reject_icmp_unreachable`].
///
/// `forwarding` supplies the connected-route table for the #2411
/// directed-broadcast check (RFC 1812 §4.3.2.7): an IPv4 destination
/// that is the all-ones host address of a configured connected subnet
/// (e.g. `10.0.1.255` for `10.0.1.0/24`) is a subnet-directed broadcast
/// and must also suppress the error. This is a cold-path lookup only —
/// the gate runs solely when an error is about to be generated.
pub(super) fn can_generate_icmp_error_reply(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
) -> bool {
    // #14642 (#12864 parity): GRE/WireGuard decap fabricates a zero-MAC
    // Ethernet header for the inner packet. Reflecting it would emit an
    // unencapsulated ICMP error onto the underlay with destination MAC
    // 00:00:00:00:00:00 (flooded as unknown unicast, leaking inner header
    // material). Suppress every locally generated error for such an
    // inner — Time Exceeded here, and via `build_local_icmp_error_*` the
    // reject Destination Unreachable builders as defense in depth (the
    // reject choke in `enqueue_reject_reply` already gates this flag).
    if meta.meta_flags & TUNNEL_DECAP_INGRESS_FLAG != 0 {
        return false;
    }
    let l3 = match meta.l3_offset {
        14 | 18 => meta.l3_offset as usize,
        _ => match frame_l3_offset(frame) {
            Some(off) => off,
            None => return false,
        },
    };
    let Some(packet) = frame.get(l3..) else {
        return false;
    };

    // (c) L2 destination: never reply to a broadcast/multicast frame.
    // The destination MAC is the first 6 frame bytes (present because
    // frame_l3_offset / the 14|18 match imply >= 14 bytes). Routes
    // through the shared #2325 predicate so the PTB and reject/TE paths
    // agree on the L2 group/broadcast test.
    if let Some(eth_dst) = frame.get(0..6)
        && let Ok(eth_dst) = <&[u8; 6]>::try_from(eth_dst)
        && l2_dst_is_group_or_broadcast(eth_dst)
    {
        return false;
    }

    // (b) non-first fragment: no transport header to quote/key.
    if is_non_first_fragment(packet, meta.addr_family) {
        return false;
    }

    match meta.addr_family as i32 {
        libc::AF_INET => {
            if packet.len() < 20 {
                return false;
            }
            // (d) bad source / (c) group or broadcast destination. Both
            // tests route through the shared predicates (#2367 source,
            // #2314 destination) so the PTB, reject, and Time Exceeded
            // paths agree on the disallowed source/destination sets.
            // #2411: also suppress for an IPv4 subnet-directed broadcast
            // DESTINATION (all-ones host of a connected prefix) —
            // invisible to the limited-broadcast test, needs the
            // connected subnet mask.
            // #2487: and the matching SOURCE check — a directed-broadcast
            // SOURCE would send the generated error to that directed
            // broadcast (Smurf backscatter); `source_is_invalid_for_icmp_error`
            // only catches the limited broadcast (255.255.255.255).
            // #14654: scope directed-broadcast suppression to the trigger's table.
            let icmp_table = crate::afxdp::frame::icmp_error_table_for_meta(
                forwarding,
                meta.ingress_ifindex as i32,
                meta.ingress_vlan_id,
            );
            if source_is_invalid_for_icmp_error(meta.addr_family, packet)
                || crate::afxdp::frame::src_is_directed_broadcast(
                    forwarding,
                    packet,
                    icmp_table,
                )
                || dest_is_multicast_or_broadcast(meta.addr_family, packet)
                || crate::afxdp::frame::dest_is_directed_broadcast(
                    forwarding,
                    packet,
                    icmp_table,
                )
            {
                return false;
            }
        }
        libc::AF_INET6 => {
            if packet.len() < 40 {
                return false;
            }
            // (d) bad source / (c) multicast destination. IPv6 has no
            // broadcast; multicast (ff00::/8) covers the group case. Both
            // tests route through the shared predicates (#2367 source,
            // #2314 destination).
            if source_is_invalid_for_icmp_error(meta.addr_family, packet)
                || dest_is_multicast_or_broadcast(meta.addr_family, packet)
            {
                return false;
            }
        }
        _ => return false,
    }

    // (a) never reply to an inbound ICMP/ICMPv6 error message.
    if matches!(meta.protocol, PROTO_ICMP | PROTO_ICMPV6) {
        let l4 = meta.l4_offset as usize;
        // A zero/invalid l4_offset means we could not locate the ICMP
        // header — fail closed rather than reading a stale type byte.
        if l4 <= l3 {
            return false;
        }
        let Some(&icmp_type) = frame.get(l4) else {
            return false;
        };
        if reject_icmp_reply_suppressed(meta.protocol, icmp_type) {
            return false;
        }
    }

    true
}

pub(super) fn packet_ttl_would_expire(frame: &[u8], meta: UserspaceDpMeta) -> Option<bool> {
    if (meta.meta_flags & FABRIC_INGRESS_FLAG) != 0 {
        return Some(false);
    }
    let l3 = match meta.l3_offset {
        14 | 18 => meta.l3_offset as usize,
        _ => frame_l3_offset(frame)?,
    };
    match meta.addr_family as i32 {
        libc::AF_INET => Some(*frame.get(l3 + 8)? <= 1),
        libc::AF_INET6 => Some(*frame.get(l3 + 7)? <= 1),
        _ => None,
    }
}

/// #16841: the IPv6 hop limit carried by `frame`, or `None` when the
/// frame is not a parseable IPv6 packet. Used by the local-delivery
/// zero-hop gate to distinguish a packet that ARRIVED with hop limit 0
/// (the Junos `no-ipv6-reject-zero-hop-limit` case) from one that merely
/// expires after the forwarding decrement (hop limit 1).
pub(super) fn packet_hop_limit_v6(frame: &[u8], meta: UserspaceDpMeta) -> Option<u8> {
    if meta.addr_family as i32 != libc::AF_INET6 {
        return None;
    }
    let l3 = match meta.l3_offset {
        14 | 18 => meta.l3_offset as usize,
        _ => frame_l3_offset(frame)?,
    };
    frame.get(l3 + 7).copied()
}

/// #16841: Junos `system internet-options no-ipv6-reject-zero-hop-limit`
/// governs ONLY packets addressed to the local host: by default (knob
/// unset) a hop-limit-0 IPv6 packet to a local address is REJECTED
/// (dropped); with the knob set it is admitted. Transit packets are
/// unaffected here — they are dropped with an ICMPv6 Time Exceeded
/// under RFC 4443 §3.3 regardless of the knob (see
/// `build_local_time_exceeded_v6`). `dst_is_local` must yield the
/// caller's table-scoped local-delivery verdict for this packet (a
/// `LocalDelivery` resolution, or the shim's local-destination test),
/// never a global address-membership guess.
///
/// #18533: `dst_is_local` is evaluated LAST, and only for a hop-limit-0
/// IPv6 packet with the knob unset. The poll loop calls this for every
/// valid packet, and its verdict is a full FIB walk (table-name string
/// compares plus the connected and route scans); computing it first, as
/// the #16841 call site did, charged that walk to every IPv4 and every
/// ordinary IPv6 packet whose answer could not change the result.
#[inline]
pub(super) fn zero_hop_limit_local_drop(
    forwarding: &ForwardingState,
    frame: &[u8],
    meta: UserspaceDpMeta,
    dst_is_local: impl FnOnce() -> bool,
) -> bool {
    !forwarding.no_ipv6_reject_zero_hop_limit
        && packet_hop_limit_v6(frame, meta) == Some(0)
        && dst_is_local()
}

pub(super) fn build_local_time_exceeded_request(
    frame: &[u8],
    desc: XdpDesc,
    meta: UserspaceDpMeta,
    ingress_ident: &BindingIdentity,
    flow: &SessionFlow,
    forwarding: &ForwardingState,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    _dynamic_neighbors: &Arc<ShardedNeighborMap>,
    _ha_state: &BTreeMap<i32, HAGroupRuntime>,
    _now_secs: u64,
    counters: &mut BatchCounters,
) -> Option<PendingForwardRequest> {
    if !matches!(packet_ttl_would_expire(frame, meta), Some(true)) {
        return None;
    }
    // #16841: transit Time Exceeded is UNCONDITIONAL (RFC 4443 §3.3,
    // subject to the rate limiter below). The Junos
    // `no-ipv6-reject-zero-hop-limit` knob governs only LOCAL delivery
    // (see `zero_hop_limit_local_drop`); it must not suppress this error.
    // #2237: RFC 1812 §4.3.2.7 / RFC 4443 §2.4 suppression — do not
    // originate a Time Exceeded in reply to an ICMP error, a non-first
    // fragment, a group/broadcast destination, or a bogus source. The
    // sibling reject path enforces the same contract via this gate.
    if !can_generate_icmp_error_reply(frame, meta, forwarding) {
        return None;
    }
    // #6102: resolve the LOGICAL ingress unit ONCE. `forwarding.egress`, the
    // v4/v6 reply builders (each does `forwarding.egress.get(&ingress_ifindex)`),
    // and `classify_generated_reply` are ALL keyed by the logical unit ifindex;
    // `ingress_ident.ifindex` is the PHYSICAL AF_XDP bind port (#6046), which
    // for a VLAN sub-interface is the physical PARENT — not this unit. Keying
    // the build/classify on the physical index silently dropped the generated
    // ICMP on a tagged sub-if with no untagged parent unit (egress miss →
    // `?`-drop → traceroute `* * *` / PMTUD blackhole) and mis-classified it on
    // one with a parent (parent's CoS / DSCP-rewrite / output filter). This
    // mirrors the shipped reject (#3976) / SYN-cookie (#3035) precedent:
    // resolve logical for build+classify, keep the PHYSICAL index for the XSK
    // transmit (`target_ifindex`/`tx_ifindex`) and the #5856 per-zone rate-limit
    // bucket below. For an untagged port logical == physical, so this is a
    // literal no-op there.
    // #6102/#20158/#20191: resolve the LOGICAL ingress unit (supporting IRB/BVI
    // rebound via `meta.ingress_ifindex`, stacked QinQ via frame tags, and
    // standard single-tag / untagged interfaces).
    let logical_ingress = resolve_generated_reply_logical_ingress(
        forwarding,
        ingress_ident.ifindex,
        meta,
        frame,
    );
    let bvi_reply = resolve_bvi_reply_member_for_frame_with_vlan(
        forwarding,
        logical_ingress,
        ingress_ident.ifindex,
        frame,
        meta.ingress_vlan_id,
    );
    // #5567: prove the reply FEASIBLE before touching the rate-limit token.
    // The egress lookup below and the v4/v6 builder each return None (a drop)
    // when the reply CANNOT be produced — no egress object for the ingress
    // unit, no primary address of the inbound family, or an unparseable
    // trigger. Building first makes the build itself the feasibility proof.
    let egress = forwarding.egress.get(&logical_ingress)?;
    // #20158: for IRB ingress, `egress.bind_ifindex` is the synthetic IRB
    // ifindex itself (no AF_XDP binding); transmit on the originating/FDB-
    // resolved physical bridge member port instead.
    let target_ifindex = if let Some((bvi_bind_ifindex, _)) = bvi_reply {
        bvi_bind_ifindex
    } else if egress.bind_ifindex > 0 {
        egress.bind_ifindex
    } else {
        ingress_ident.ifindex
    };
    // #20158: for IRB ingress, `build_local_time_exceeded_request` returns a
    // `PendingForwardRequest` with `egress_ifindex = irb_ifx`, which
    // `enqueue_pending_forwards` routes into `dispatch_l3_to_bvi_forward` ->
    // `prepare_egress_member` -> `rewrite_l2_vlan`. Keep the prebuilt IRB frame
    // untagged (`apply_bvi_vlan = false`) so `L2VlanRewriteAction::Push(vid)`
    // never double-tags it and `Pop`/`Swap`/`MatchMemberVlan` + `capture_bvi_out`
    // behave identically to routed L3->BVI frames (`l2_bridge.rs:382`).
    let prebuilt_frame = match meta.addr_family as i32 {
        libc::AF_INET => build_local_icmp_error_v4_with_phys(
            frame,
            meta,
            logical_ingress,
            ingress_ident.ifindex,
            forwarding,
            11,
            0,
            false,
        ),
        libc::AF_INET6 => build_local_icmp_error_v6_with_phys(
            frame,
            meta,
            logical_ingress,
            ingress_ident.ifindex,
            forwarding,
            3,
            0,
            false,
        ),
        _ => return None,
    }?;

    // #2472/#5567/#5856: per-reason, PER-INGRESS-ZONE token-bucket rate limit on
    // the LOCALLY-GENERATED Time Exceeded, consumed ONLY now that the reply is
    // proven feasible + built (above). A TTL=1 / hop-limit=1 flood (a routing
    // loop or a crafted low-TTL stream) would otherwise emit one generated ICMP
    // error per trigger packet, unbounded — a CPU/TX amplification + reflection
    // sink. On empty we drop the generated error and bump the observable
    // `TimeExceeded` rate-limited counter (inside the gate).
    //
    // #5856: the bucket is now PER INGRESS (from) ZONE, not a single global one
    // — resolved from the PHYSICAL ingress bind ifindex (`ingress_ident.ifindex`,
    // the fixed per-binding socket-bind port) via `ifindex_to_zone_id`. This is
    // deliberately DISTINCT from the #6102 `logical_ingress` that keys the v4/v6
    // reply build + #3026 output-classify: the rate-limit bucket stays PHYSICAL
    // (per-physical-port), while build/classify resolve the logical unit. Unlike
    // the #3618 reject path, this site does NOT call `resolve_ingress_logical_ifindex`:
    // a VLAN sub-interface resolves through its physical parent's
    // `ifindex_to_zone_id` entry (the parent inherits its first sub-interface's
    // zone), so VLAN sub-interfaces on the same physical port SHARE that port's
    // TE bucket rather than getting a per-sub-interface one. For an untagged port
    // physical == logical, so the zone is exact. Before #5856 one shared global TE
    // bucket let a low-TTL flood ingressing ONE physical port drain it and
    // suppress legitimate traceroute for EVERY other port/zone; the per-zone split
    // is still correct and strictly better (distinct physical ingress ports no
    // longer starve each other), just coarser than the reject path's
    // per-logical-unit granularity. An unzoned / unknown ingress interface (id 0)
    // falls back to the shared `TIME_EXCEEDED_FALLBACK_LIMITER` (never fail-open).
    //
    // #5567: the token was previously consumed BEFORE the egress lookup + build.
    // A flood of reply-eligible-but-UNBUILDABLE triggers on one interface
    // (missing egress object / missing family address / builder returns None)
    // then drained this shared per-reason bucket and starved buildable
    // PMTUD/traceroute diagnostics on ANOTHER interface — a cross-interface
    // false-deny DoS. Consuming after feasibility mirrors the reject path's
    // #3656 H11 build-before-consume ordering. The trigger-packet disposition is
    // unchanged: an unbuildable attempt still returns None (drop) here, exactly
    // as before, only without spending a token.
    let from_zone_id = if bvi_reply.is_some() {
        forwarding
            .ifindex_to_zone_id
            .get(&logical_ingress)
            .or_else(|| forwarding.ifindex_to_zone_id.get(&ingress_ident.ifindex))
            .copied()
            .unwrap_or(0)
    } else {
        forwarding
            .ifindex_to_zone_id
            .get(&ingress_ident.ifindex)
            .copied()
            .unwrap_or(0)
    };
    let now_ns = monotonic_nanos();
    // #2238: classify the GENERATED ICMP/ICMPv6 error by its OWN egress
    // 5-tuple, NOT the triggering inbound packet's tuple/ingress. Pre-#2238
    // this called `resolve_cos_tx_selection_at(.., meta, flow.forward_key,
    // ..)` — the trigger — so an output filter matching the generated ICMP
    // tuple never fired, and an output filter matching the original TCP/UDP
    // flow could wrongly drop the ICMP error. A parse failure of our own
    // built bytes fails CLOSED (drop + dedicated counter, §6.2).
    //
    // #3026/#6102: classify on the LOGICAL egress ifindex (`logical_ingress`,
    // resolved above via `resolve_ingress_logical_ifindex`), NOT the physical
    // `ingress_ident.ifindex` and NOT `target_ifindex`. CoS interfaces
    // (forwarding_build/cos.rs) and output filters (filter/compiler.rs) are
    // keyed by the logical unit ifindex; on a VLAN subinterface both the
    // physical bind port (`ingress_ident.ifindex`) and `target_ifindex`
    // (`egress.bind_ifindex`) are the physical parent, so classifying by
    // either missed the subinterface's CoS queue / DSCP rewrite / output
    // filter (#6102: pre-fix this passed the physical `ingress_ident.ifindex`,
    // which the #3026 comment wrongly called "the LOGICAL egress ifindex").
    // `target_ifindex` (physical) is still used for the XSK transmit below. For
    // a non-VLAN port the logical and physical indexes coincide, so this is a
    // no-op there.
    // #15268: deferred classification — no counter/policer charge until the
    // zone token below admits the reply.
    let mut verdict = crate::afxdp::tx::classify_generated_reply_deferred(
        forwarding,
        logical_ingress,
        &prebuilt_frame,
    );
    if verdict.drop {
        if verdict.parse_error {
            counters.cold().generated_reply_classify_parse_errors += 1;
        } else {
            counters.cold().time_exceeded_output_filter_drops += 1;
            if let Some(log_match) = verdict.filter_log {
                crate::afxdp::poll_descriptor::filter::emit_generated_reply_filter_log(
                    forwarding,
                    event_stream,
                    &prebuilt_frame,
                    meta,
                    logical_ingress,
                    log_match,
                    false,
                    now_ns,
                );
            }
        }
        return None;
    }

    // #7174 M04: consume the rate-limit token LAST, once this reply is known to
    // be one we will actually send.
    //
    // This gate used to run before `classify_generated_reply` above, so a reply
    // an output filter was going to DISCARD still spent a token. The budget
    // exists to bound what this box EMITS, and a reply that never leaves emits
    // nothing — so charging for it lets a filtered stream starve the errors that
    // would have gone out, and does it invisibly: the drop is attributed to the
    // filter counter while the missing errors are attributed to the limiter.
    //
    // Same principle as the #3656 H11 "build-before-consume" ordering recorded
    // above, applied to the branch it did not cover — that change stopped an
    // UNBUILDABLE attempt spending a token, this stops an unsendable one. The
    // trigger-packet disposition is unchanged either way: a rate-limited attempt
    // still returns None.
    //
    // Ordering between the two drops is deliberate. A reply that is BOTH
    // filtered and over budget is attributed to the FILTER, because that
    // decision is deterministic and the limiter should only meter traffic that
    // would otherwise have gone out.
    // #9901 (F-074): key the limiter's per-source tier on the trigger's
    // source (`flow` is the pre-NAT session flow, so this is the true origin).
    if !allow_generated_error_zoned(forwarding, GeneratedErrorReason::TimeExceeded, from_zone_id, Some(flow.src_ip)) {
        counters.touched = true;
        return None;
    }
    // #15268: token admitted — settle the deferred charges; a red meter
    // suppresses the reply (token stays spent).
    if verdict.settle_deferred_side_effects(now_ns) {
        counters.cold().time_exceeded_output_filter_drops += 1;
        if let Some(log_match) = verdict.filter_log {
            crate::afxdp::poll_descriptor::filter::emit_generated_reply_filter_log(
                forwarding,
                event_stream,
                &prebuilt_frame,
                meta,
                logical_ingress,
                log_match,
                false,
                now_ns,
            );
        }
        return None;
    }
    if let Some(log_match) = verdict.filter_log {
        crate::afxdp::poll_descriptor::filter::emit_generated_reply_filter_log(
            forwarding,
            event_stream,
            &prebuilt_frame,
            meta,
            logical_ingress,
            log_match,
            true,
            now_ns,
        );
    }

    // #15947 (H26-02): the request meta must describe the generated
    // Time-Exceeded frame, not the trigger packet whose TTL expired. The
    // frame was built above, so parse its actual wire identity (router ->
    // original sender, ICMP/ICMPv6, no ports, generated length/offsets)
    // and then carry only the ingress binding identity needed to resolve
    // the mirror. Parsing failures fail closed: do not queue a reply whose
    // mirror metadata is knowingly stale.
    let Some((generated_flow, generated_meta)) =
        crate::afxdp::poll_descriptor::queued_embedded_icmp_identity(&prebuilt_frame)
    else {
        return None;
    };
    let mut wire_meta: ForwardPacketMeta = generated_meta.into();
    // `UserspaceDpMeta::default()` in the identity helper intentionally
    // leaves addresses zero; mirror filtering reads them from this
    // ForwardPacketMeta when flow_key is None, so stamp the parsed
    // generated source/destination explicitly.
    match generated_flow.src_ip {
        IpAddr::V4(ip) => wire_meta.flow_src_addr[..4].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => wire_meta.flow_src_addr.copy_from_slice(&ip.octets()),
    }
    match generated_flow.dst_ip {
        IpAddr::V4(ip) => wire_meta.flow_dst_addr[..4].copy_from_slice(&ip.octets()),
        IpAddr::V6(ip) => wire_meta.flow_dst_addr.copy_from_slice(&ip.octets()),
    }
    wire_meta.ingress_ifindex = meta.ingress_ifindex;
    wire_meta.ingress_vlan_id = meta.ingress_vlan_id;
    wire_meta.ingress_pcp = meta.ingress_pcp;
    wire_meta.ingress_vlan_present = meta.ingress_vlan_present;
    wire_meta.fabric_ingress_ifindex = meta.fabric_ingress_ifindex;
    wire_meta.meta_flags = meta.meta_flags;

    Some(PendingForwardRequest {
        target_ifindex,
        target_binding_index: None,
        ingress_queue_id: ingress_ident.queue_id,
        desc,
        frame: PendingForwardFrame::Prebuilt(prebuilt_frame.into()),
        meta: wire_meta,
        decision: SessionDecision { resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: logical_ingress,
            tx_ifindex: target_ifindex,
            tunnel_endpoint_id: 0,
            next_hop: None,
            neighbor_mac: None,
            src_mac: Some(egress.src_mac),
            tx_vlan_id: if bvi_reply.is_some() {
                0
            } else {
                forwarding.egress_tx_vlan_id(logical_ingress)
            },
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        }, nat: NatDecision::default(), install_table_domain: 0, install_table_check: 0 },
        apply_nat_on_fabric: false,
        expected_ports: None,
        // #15947 (H26-02): a locally generated reply is not the transit
        // session's packet — carrying the transit flow_key would give it
        // session authority in dispatch (mirror classification, CoS bucket)
        // and let an RST-teardown cancel match it. Keep it flowless, the
        // same invariant #5690 sets for embedded-ICMP reversals.
        flow_key: None,
        nat64_reverse: None,
        overlap_admissions: None,
        cos_queue_id: verdict.cos_queue_id,
        dscp_rewrite: verdict.dscp_rewrite,
        cos_tx_selection_resolved: true,
        // #hb166 T-7: `filter_match_extra` removed (was write-only; the
        // deferred recompute that consumed it is deleted). TX selection is
        // already resolved above via `classify_generated_reply`.
    })
}

/// Parse the inbound L2 header for a reflected local-origin reply:
/// swapped MACs plus the full ingress 802.1Q/802.1ad tag (TPID + TCI:
/// PCP, DEI, VID). #2149: this previously returned only `vlan_id: u16`,
/// collapsing VID 0 to untagged and dropping PCP/DEI/TPID — so a
/// priority-tagged VLAN-0 frame (a real tag with VID 0 and PCP != 0,
/// used for 802.1p priority-only QoS) was reflected untagged with its
/// priority lost, and an 802.1ad (0x88a8) tag was lost entirely.
/// Returning a `TxVlanTag` preserves the full tag so the reflected
/// error carries the original priority and TPID.
pub(super) fn ingress_reply_l2(frame: &[u8]) -> Option<([u8; 6], [u8; 6], TxVlanTag)> {
    if frame.len() < 14 {
        return None;
    }
    let dst_mac = <[u8; 6]>::try_from(frame.get(0..6)?).ok()?;
    let src_mac = <[u8; 6]>::try_from(frame.get(6..12)?).ok()?;
    let eth_proto = u16::from_be_bytes([frame[12], frame[13]]);
    let ingress_tag = if matches!(eth_proto, ETHERTYPE_VLAN | ETHERTYPE_VLAN_8021AD) {
        let tci = u16::from_be_bytes([*frame.get(14)?, *frame.get(15)?]);
        // Preserve the full TCI (PCP | DEI | VID) and the original TPID.
        // `present: true` makes a priority-tagged VID-0 frame reflect
        // its tag; an all-zero TCI degrades to untagged via `emits()`.
        TxVlanTag {
            tpid: eth_proto,
            tci,
            present: true,
        }
    } else {
        TxVlanTag::NONE
    };
    Some((src_mac, dst_mac, ingress_tag))
}

#[cfg(test)]
pub(crate) fn icmp_l2_view_for_test(frame: &[u8]) -> crate::afxdp::L2View {
    crate::afxdp::L2View {
        l3_offset: ingress_reply_l2(frame).map(|(_, _, tag)| {
            if tag.present { 18 } else { 14 }
        }),
    }
}

/// #20158/#20191: resolve the logical ingress unit for locally generated ICMP
/// and TCP reject replies.
/// - When `BviTerminate` rebound `meta.ingress_ifindex` to an IRB unit, honor
///   that IRB directly (the physical bridge member port has no L3 address).
/// - Otherwise resolve stacked QinQ (`(physical, outer, inner)`) before falling
///   back to standard `(physical, vlan)` / physical identity.
#[inline]
pub(in crate::afxdp) fn resolve_generated_reply_logical_ingress(
    forwarding: &ForwardingState,
    physical_ifindex: i32,
    meta: UserspaceDpMeta,
    frame: &[u8],
) -> i32 {
    let meta_ifx = meta.ingress_ifindex as i32;
    if meta_ifx > 0 && forwarding.l2.lookup_bvi(meta_ifx).is_some() {
        return meta_ifx;
    }
    resolve_ingress_logical_ifindex_with_frame(
        forwarding,
        physical_ifindex,
        meta.ingress_vlan_id,
        frame,
    )
    .unwrap_or(physical_ifindex)
}

/// Compute the wire VLAN tag a bridge member emits for an untagged L3 reply
/// (mirroring `l2::forward::prepare_egress_member` + `l2::vlan::rewrite_l2_vlan`,
/// #20158). Honors explicit `Pop`/`Push`/`Swap`/`Preserve` actions as well as
/// `MatchMemberVlan` with `effective_member_egress_vlan` and trunk
/// (`member.vlan_id == 0`) fallback via FDB-learned `fib_vlan_id` / `bd.vlan_ids`.
#[inline]
fn bvi_member_reply_wire_vlan(
    bd: &crate::l2::BridgeDomainRuntime,
    member: &crate::l2::L2MemberRuntime,
    fib_vlan_id: u16,
) -> u16 {
    match member.egress_vlan_rewrite {
        crate::l2::L2VlanRewriteAction::Pop | crate::l2::L2VlanRewriteAction::Preserve => 0,
        crate::l2::L2VlanRewriteAction::Push(vid) | crate::l2::L2VlanRewriteAction::Swap(vid) => {
            vid
        }
        crate::l2::L2VlanRewriteAction::MatchMemberVlan => {
            let base_vid = if member.vlan_id > 0 {
                member.vlan_id
            } else if fib_vlan_id > 0 {
                fib_vlan_id
            } else if bd.vlan_ids.len() == 1 {
                bd.vlan_ids[0]
            } else {
                0
            };
            crate::l2::vlan::effective_member_egress_vlan(base_vid, member.native_vlan_id)
        }
    }
}

/// #20158 / #20635: for an IRB/BVI-terminated trigger, resolve
/// `(tx_bind_ifindex, vlan_id)` on the originating bridge-domain member so
/// generated ICMP errors and TCP RSTs leave tagged on the member port instead
/// of untagged on the physical parent or collapsed onto the wrong trunk VID.
#[cfg(test)]
pub(in crate::afxdp) fn resolve_bvi_reply_member(
    forwarding: &ForwardingState,
    logical_ingress: i32,
    physical_ifindex: i32,
    reply_dst_mac: [u8; 6],
) -> Option<(i32, u16)> {
    resolve_bvi_reply_member_with_vlan(
        forwarding,
        logical_ingress,
        physical_ifindex,
        reply_dst_mac,
        0,
    )
}

/// #20635: VLAN-aware BVI reply-member resolver. Queries the VLAN-scoped FDB
/// namespace for multi-VLAN bridge domains using the carried effective ingress
/// VID and falls back to the matching `(physical_ifindex, ingress_vlan_id)`
/// member row when the FDB entry is absent.
pub(in crate::afxdp) fn resolve_bvi_reply_member_with_vlan(
    forwarding: &ForwardingState,
    logical_ingress: i32,
    physical_ifindex: i32,
    reply_dst_mac: [u8; 6],
    ingress_vlan_id: u16,
) -> Option<(i32, u16)> {
    let (bd, _) = forwarding.l2.lookup_bvi(logical_ingress)?;
    let fdb_vlan_id = if bd.is_multi_vlan() {
        if ingress_vlan_id > 0 {
            ingress_vlan_id
        } else {
            bd.members
                .iter()
                .find(|m| m.bind_ifindex == physical_ifindex && m.native_vlan_id > 0)
                .map(|m| m.native_vlan_id)
                .unwrap_or(0)
        }
    } else {
        0
    };
    let fib_hit = forwarding
        .l2_runtime
        .fib
        .lookup_vlan(bd.bd_id, fdb_vlan_id, reply_dst_mac)
        .or_else(|| {
            if fdb_vlan_id != 0 && ingress_vlan_id == 0 {
                forwarding
                    .l2_runtime
                    .fib
                    .lookup_vlan(bd.bd_id, 0, reply_dst_mac)
            } else {
                None
            }
        });
    if let Some((crate::l2::L2Endpoint::LocalPort { bind_ifindex, vlan_id, .. }, _)) = fib_hit {
        let effective_vid = if vlan_id > 0 { vlan_id } else { fdb_vlan_id };
        let member = bd
            .members
            .iter()
            .find(|m| {
                m.bind_ifindex == bind_ifindex
                    && effective_vid > 0
                    && (m.vlan_id == effective_vid
                        || (m.vlan_id == 0 && m.native_vlan_id == effective_vid))
            })
            .or_else(|| {
                bd.members
                    .iter()
                    .find(|m| m.bind_ifindex == bind_ifindex && (m.vlan_id == vlan_id || vlan_id == 0))
            })
            .or_else(|| bd.members.iter().find(|m| m.bind_ifindex == bind_ifindex));
        let wire_vid = match member {
            Some(m) => bvi_member_reply_wire_vlan(bd, m, effective_vid),
            None => effective_vid,
        };
        let tx_if = if bind_ifindex > 0 {
            bind_ifindex
        } else {
            physical_ifindex
        };
        return Some((tx_if, wire_vid));
    }
    let member = if ingress_vlan_id > 0 {
        bd.members
            .iter()
            .find(|m| {
                m.bind_ifindex == physical_ifindex
                    && (m.vlan_id == ingress_vlan_id
                        || (m.vlan_id == 0 && m.native_vlan_id == ingress_vlan_id))
            })
            .or_else(|| bd.members.iter().find(|m| m.bind_ifindex == physical_ifindex))
    } else {
        bd.members
            .iter()
            .find(|m| {
                m.bind_ifindex == physical_ifindex
                    && m.native_vlan_id > 0
                    && (m.vlan_id == 0 || m.vlan_id == m.native_vlan_id)
            })
            .or_else(|| bd.members.iter().find(|m| m.bind_ifindex == physical_ifindex))
    };
    if let Some(member) = member {
        let wire_vid = bvi_member_reply_wire_vlan(bd, member, fdb_vlan_id);
        return Some((member.bind_ifindex, wire_vid));
    }
    Some((physical_ifindex, 0))
}

/// Convenience wrapper extracting `reply_dst_mac` (= inbound source MAC) from `frame`.
#[cfg(test)]
pub(in crate::afxdp) fn resolve_bvi_reply_member_for_frame(
    forwarding: &ForwardingState,
    logical_ingress: i32,
    physical_ifindex: i32,
    frame: &[u8],
) -> Option<(i32, u16)> {
    resolve_bvi_reply_member_for_frame_with_vlan(
        forwarding,
        logical_ingress,
        physical_ifindex,
        frame,
        0,
    )
}

/// VLAN-aware wrapper extracting `reply_dst_mac` (= inbound source MAC) from `frame` (#20635).
pub(in crate::afxdp) fn resolve_bvi_reply_member_for_frame_with_vlan(
    forwarding: &ForwardingState,
    logical_ingress: i32,
    physical_ifindex: i32,
    frame: &[u8],
    ingress_vlan_id: u16,
) -> Option<(i32, u16)> {
    let reply_dst_mac = <[u8; 6]>::try_from(frame.get(6..12)?).ok()?;
    resolve_bvi_reply_member_with_vlan(
        forwarding,
        logical_ingress,
        physical_ifindex,
        reply_dst_mac,
        ingress_vlan_id,
    )
}

/// #20191: parse the inbound L2 header for a reflected local-origin reply,
/// preserving stacked 802.1ad QinQ tags (`Option<QinqEgressTag>`) in addition
/// to single-tag 802.1Q/802.1ad (`TxVlanTag`).
pub(super) fn ingress_reply_l2_with_qinq(
    frame: &[u8],
) -> Option<([u8; 6], [u8; 6], TxVlanTag, Option<crate::afxdp::types::QinqEgressTag>)> {
    let (dst_mac, src_mac, ingress_tag) = ingress_reply_l2(frame)?;
    let qinq = crate::afxdp::frame::qinq::parse_ethernet_tags(frame).and_then(|parsed| {
        (parsed.inner_vlan_id > 0).then_some(crate::afxdp::types::QinqEgressTag {
            outer_tpid: parsed.outer_tpid,
            outer_vlan_id: parsed.outer_vlan_id,
            inner_vlan_id: parsed.inner_vlan_id,
        })
    });
    Some((dst_mac, src_mac, ingress_tag, qinq))
}

/// #20158/#20191: write the reflected Ethernet header for a locally generated
/// ICMP error, supporting IRB member VLAN tagging, stacked QinQ double tags,
/// and single-tag / untagged reflection.
#[allow(clippy::too_many_arguments)]
pub(super) fn write_reflected_eth_header(
    out: &mut Vec<u8>,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    physical_ifindex: i32,
    bvi_ingress_vlan_id: u16,
    ingress_tag: TxVlanTag,
    ingress_qinq: Option<crate::afxdp::types::QinqEgressTag>,
    ether_type: u16,
    apply_bvi_vlan: bool,
) -> Option<()> {
    if let Some((_, bvi_vid)) = resolve_bvi_reply_member_with_vlan(
        forwarding,
        ingress_ifindex,
        physical_ifindex,
        dst_mac,
        bvi_ingress_vlan_id,
    ) {
        let tag = if apply_bvi_vlan {
            TxVlanTag::from(bvi_vid)
        } else {
            TxVlanTag::NONE
        };
        write_eth_header_tagged(out, dst_mac, src_mac, tag, ether_type);
        return Some(());
    }
    if !forwarding
        .native_vlan_egress_ifindexes
        .contains(&ingress_ifindex)
        && let Some(qinq) = ingress_qinq.or_else(|| forwarding.parity.qinq_egress_tag(ingress_ifindex))
    {
        let start = out.len();
        let len = crate::afxdp::frame::qinq::eth_header_len_with_qinq(0, Some(qinq));
        out.resize(start + len, 0);
        crate::afxdp::frame::qinq::write_eth_header_qinq_slice(
            &mut out[start..start + len],
            dst_mac,
            src_mac,
            qinq,
            ether_type,
        )?;
        return Some(());
    }
    let tag = reflected_egress_tag(forwarding, ingress_ifindex, ingress_tag);
    write_eth_header_tagged(out, dst_mac, src_mac, tag, ether_type);
    Some(())
}

/// Pick the L2 tag for a reflected error. Native-VLAN units always transmit
/// untagged, even when a tagged frame arrived on that unit; other interfaces
/// retain the historical full-tag reflection behavior.
pub(super) fn reflected_egress_tag(
    forwarding: &ForwardingState,
    egress_ifindex: i32,
    ingress_tag: TxVlanTag,
) -> TxVlanTag {
    if forwarding
        .native_vlan_egress_ifindexes
        .contains(&egress_ifindex)
    {
        TxVlanTag::NONE
    } else if ingress_tag.emits() {
        ingress_tag
    } else {
        TxVlanTag::from(forwarding.egress_tx_vlan_id(egress_ifindex))
    }
}

pub(super) fn build_local_time_exceeded_v4(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    forwarding: &ForwardingState,
) -> Option<Vec<u8>> {
    // ICMPv4 Time Exceeded: type 11, code 0.
    build_local_icmp_error_v4(frame, meta, ingress_ifindex, forwarding, 11, 0)
}

/// Build a local-origin ICMPv4 error message of the given type/code,
/// reflecting L2 (MAC swap + ingress VLAN), sourcing the outer IP from
/// the ingress interface primary v4, and quoting the inbound IP header
/// plus the first 8 L4 bytes (RFC 792). Shared by the Time Exceeded
/// builder (type 11) and the #2089 reject Destination Unreachable
/// builder (type 3, code 13).
pub(super) fn build_local_icmp_error_v4(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    forwarding: &ForwardingState,
    icmp_type: u8,
    icmp_code: u8,
) -> Option<Vec<u8>> {
    build_local_icmp_error_v4_with_phys(
        frame,
        meta,
        ingress_ifindex,
        ingress_ifindex,
        forwarding,
        icmp_type,
        icmp_code,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_local_icmp_error_v4_with_phys(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    physical_ifindex: i32,
    forwarding: &ForwardingState,
    icmp_type: u8,
    icmp_code: u8,
    apply_bvi_vlan: bool,
) -> Option<Vec<u8>> {
    // #14642: never reflect a tunnel-decap synthetic zero-MAC header.
    if meta.meta_flags & TUNNEL_DECAP_INGRESS_FLAG != 0 {
        return None;
    }
    let effective_ingress =
        if meta.ingress_ifindex > 0 && forwarding.l2.lookup_bvi(meta.ingress_ifindex as i32).is_some()
        {
            meta.ingress_ifindex as i32
        } else {
            ingress_ifindex
        };
    let egress = forwarding.egress.get(&effective_ingress)?;
    let (dst_mac, fallback_src_mac, ingress_tag, ingress_qinq) = ingress_reply_l2_with_qinq(frame)?;
    let src_ip = egress.primary_v4?;
    let src_mac = egress.src_mac;
    let l3 = match meta.l3_offset {
        14 | 18 | 22 => meta.l3_offset as usize,
        _ => frame_l3_offset(frame)?,
    };
    let packet = frame.get(l3..)?;
    if packet.len() < 20 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let dst_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let packet_len = total_len.min(packet.len());
    let quoted_len = packet_len.min(ihl.saturating_add(8));
    let total_len = 20usize.checked_add(8)?.checked_add(quoted_len)?;
    let mut out = Vec::with_capacity(22 + total_len);
    write_reflected_eth_header(
        &mut out,
        dst_mac,
        if src_mac == [0; 6] {
            fallback_src_mac
        } else {
            src_mac
        },
        forwarding,
        effective_ingress,
        physical_ifindex,
        meta.ingress_vlan_id,
        ingress_tag,
        ingress_qinq,
        0x0800,
        apply_bvi_vlan,
    )?;
    // #1440: consolidated IPv4 outer builder. Sets DF=1 + computes
    // header checksum. Wire-byte change vs previous open-code:
    // ip[6..8] = 0x4000 (was 0x0000).
    let ip_start = out.len();
    out.resize(ip_start + 20, 0);
    write_ipv4_header(
        &mut out[ip_start..ip_start + 20],
        src_ip,
        dst_ip,
        PROTO_ICMP,
        /* tos */ 0,
        /* ttl */ 64,
        total_len as u16,
    )?;
    let icmp_start = out.len();
    out.extend_from_slice(&[icmp_type, icmp_code, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(packet.get(..quoted_len)?);
    let icmp_sum = checksum16(&out[icmp_start..]);
    out[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_sum.to_be_bytes());
    Some(out)
}

pub(super) fn build_local_time_exceeded_v6(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    forwarding: &ForwardingState,
) -> Option<Vec<u8>> {
    // ICMPv6 Time Exceeded: type 3, code 0. #16841: unconditional —
    // the zero-hop knob no longer suppresses transit expiry here.
    build_local_icmp_error_v6(frame, meta, ingress_ifindex, forwarding, 3, 0)
}

/// Build a local-origin ICMPv6 error message of the given type/code,
/// reflecting L2 (MAC swap + ingress VLAN), sourcing the outer IP from
/// the ingress interface primary v6, and quoting the inbound packet up
/// to the RFC 4443 minimum-MTU cap (1280 - 40 outer IPv6 - 8 ICMPv6 =
/// 1232 bytes, #2242), bounded by the invoking-packet length — so the
/// quote reaches the transport header even behind IPv6 extension
/// headers. The ICMPv6 checksum (`checksum16_ipv6`) is computed over
/// the pseudo-header and
/// is type-agnostic, so this is shared by the Time Exceeded builder
/// (type 3) and the #2089 reject Destination Unreachable builder
/// (type 1, code 1).
pub(super) fn build_local_icmp_error_v6(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    forwarding: &ForwardingState,
    icmp_type: u8,
    icmp_code: u8,
) -> Option<Vec<u8>> {
    build_local_icmp_error_v6_with_phys(
        frame,
        meta,
        ingress_ifindex,
        ingress_ifindex,
        forwarding,
        icmp_type,
        icmp_code,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_local_icmp_error_v6_with_phys(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    physical_ifindex: i32,
    forwarding: &ForwardingState,
    icmp_type: u8,
    icmp_code: u8,
    apply_bvi_vlan: bool,
) -> Option<Vec<u8>> {
    // #14642: never reflect a tunnel-decap synthetic zero-MAC header.
    if meta.meta_flags & TUNNEL_DECAP_INGRESS_FLAG != 0 {
        return None;
    }
    let effective_ingress =
        if meta.ingress_ifindex > 0 && forwarding.l2.lookup_bvi(meta.ingress_ifindex as i32).is_some()
        {
            meta.ingress_ifindex as i32
        } else {
            ingress_ifindex
        };
    let egress = forwarding.egress.get(&effective_ingress)?;
    let (dst_mac, fallback_src_mac, ingress_tag, ingress_qinq) = ingress_reply_l2_with_qinq(frame)?;
    let src_ip = egress.primary_v6?;
    let src_mac = egress.src_mac;
    let l3 = match meta.l3_offset {
        14 | 18 | 22 => meta.l3_offset as usize,
        _ => frame_l3_offset(frame)?,
    };
    let packet = frame.get(l3..)?;
    if packet.len() < 40 {
        return None;
    }
    let dst_ip = Ipv6Addr::from(<[u8; 16]>::try_from(packet.get(8..24)?).ok()?);
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let packet_len = (40 + payload_len).min(packet.len());
    const ICMP6_MIN_MTU: usize = 1280;
    const OUTER_V6_LEN: usize = 40;
    const ICMP6_HDR_LEN: usize = 8;
    const MAX_V6_QUOTE: usize = ICMP6_MIN_MTU - OUTER_V6_LEN - ICMP6_HDR_LEN; // 1232
    let quoted_len = packet_len.min(MAX_V6_QUOTE);
    let outer_payload_len = 8usize.checked_add(quoted_len)?;
    let mut out = Vec::with_capacity(22 + 40 + outer_payload_len);
    write_reflected_eth_header(
        &mut out,
        dst_mac,
        if src_mac == [0; 6] {
            fallback_src_mac
        } else {
            src_mac
        },
        forwarding,
        effective_ingress,
        physical_ifindex,
        meta.ingress_vlan_id,
        ingress_tag,
        ingress_qinq,
        0x86dd,
        apply_bvi_vlan,
    )?;
    // #1440: consolidated IPv6 outer builder.
    let ip_start = out.len();
    out.resize(ip_start + 40, 0);
    write_ipv6_header(
        &mut out[ip_start..ip_start + 40],
        src_ip,
        dst_ip,
        PROTO_ICMPV6,
        /* traffic_class */ 0,
        /* flow_label */ 0,
        /* hop_limit */ 64,
        outer_payload_len as u16,
    )?;
    let icmp_start = out.len();
    out.extend_from_slice(&[icmp_type, icmp_code, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(packet.get(..quoted_len)?);
    let icmp_sum = checksum16_ipv6(src_ip, dst_ip, PROTO_ICMPV6, &out[icmp_start..]);
    out[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_sum.to_be_bytes());
    Some(out)
}

/// #2089 reject-action ICMP-error suppression guard, matching the
/// retired eBPF `send_icmp_unreach_*` dispatch verbatim: never generate
/// a Destination Unreachable in reply to an inbound ICMP/ICMPv6 *error*
/// message (RFC 792 / RFC 4443). The reject guard suppresses ICMPv4 types
/// {3,4,5,11,12} and ALL ICMPv6 types < 128 (the ICMPv6 error range). ICMP
/// *query* types (echo request/reply, etc.) are not suppressed here: firewall
/// filter rejects can answer an echo, while policy rejects drop it (#11303).
///
/// #2393: the ICMPv4 set here now matches [`is_icmp_error`]
/// ({3,4,5,11,12}) — both follow the full RFC 792 quoted-datagram error
/// set. The two predicates remain separate because their ICMPv6 arms still
/// differ: this guard suppresses the entire ICMPv6 error range (`< 128`,
/// which includes types beyond the embedded-NAT set), while
/// [`is_icmp_error`] enumerates only the ICMPv6 errors that quote a
/// translatable inner packet (1/2/3/4).
///
/// Returns true when a reject reply MUST be suppressed for this inbound
/// ICMP/ICMPv6 message.
pub(super) fn reject_icmp_reply_suppressed(protocol: u8, icmp_type: u8) -> bool {
    match protocol {
        PROTO_ICMP => matches!(icmp_type, 3 | 4 | 5 | 11 | 12),
        PROTO_ICMPV6 => icmp_type < 128,
        _ => false,
    }
}

/// Build the ICMP/ICMPv6 Destination Unreachable reply for a rejected non-TCP
/// packet using the caller's resolved message type. Policy rejects (#11303)
/// call this only for UDP and pass port-unreachable; other non-TCP policy
/// protocols are silently dropped before reaching this builder. Firewall-filter
/// rejects continue to use their configured message type (admin-prohibited by
/// default).
///
/// Returns `None` (caller fail-closes to a silent drop) when the shared
/// [`can_generate_icmp_error_reply`] gate (#2237) suppresses the reply:
///   - the inbound is an ICMP/ICMPv6 *error* message
///     ([`reject_icmp_reply_suppressed`]),
///   - the inbound is a non-first fragment (no transport header to key),
///   - the inbound L2/L3 destination is broadcast/multicast, or its IP
///     source is unspecified/loopback/multicast/broadcast,
/// or when the ingress interface has no primary address of the inbound
/// family, or the frame is otherwise unparseable.
#[cfg(test)]
pub(super) fn build_reject_icmp_unreachable(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    forwarding: &ForwardingState,
    reject_message: crate::filter::RejectMessage,
) -> Option<Vec<u8>> {
    build_reject_icmp_unreachable_with_phys(
        frame,
        meta,
        ingress_ifindex,
        ingress_ifindex,
        forwarding,
        reject_message,
    )
}

pub(in crate::afxdp) fn build_reject_icmp_unreachable_with_phys(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ingress_ifindex: i32,
    physical_ifindex: i32,
    forwarding: &ForwardingState,
    reject_message: crate::filter::RejectMessage,
) -> Option<Vec<u8>> {
    // #2237: shared RFC 1812 §4.3.2.7 / RFC 4443 §2.4 suppression gate.
    // Subsumes the prior inline non-first-fragment and inbound-ICMP-error
    // checks and additionally suppresses group/broadcast destinations and
    // bogus sources — the same contract the Time Exceeded path now uses.
    if !can_generate_icmp_error_reply(frame, meta, forwarding) {
        return None;
    }
    match meta.addr_family as i32 {
        // ICMPv4 Destination Unreachable (type 3). The CODE comes from the
        // caller's resolved message type: #6854 resolves a filter term's
        // configured value, with 13 ("communication administratively
        // prohibited") as the default; policy UDP rejects pass code 3.
        libc::AF_INET => build_local_icmp_error_v4_with_phys(
            frame,
            meta,
            ingress_ifindex,
            physical_ifindex,
            forwarding,
            3,
            reject_message.v4_code,
            true,
        ),
        // ICMPv6 Destination Unreachable (type 1). Most RFC 792 codes have no
        // ICMPv6 counterpart and deliberately resolve to 1 rather than an
        // invented code — see `RejectMessage`.
        libc::AF_INET6 => build_local_icmp_error_v6_with_phys(
            frame,
            meta,
            ingress_ifindex,
            physical_ifindex,
            forwarding,
            1,
            reject_message.v6_code,
            true,
        ),
        _ => None,
    }
}

/// Returns true if the protocol and ICMP type indicate an ICMP error message
/// that quotes the offending datagram (an inner IP header + at least the
/// first 8 bytes of its transport header), which the embedded-ICMP-NAT
/// reversal path must translate back to the pre-NAT tuple.
///
/// #2393: the ICMPv4 arm matches the full RFC 792 error set that carries a
/// quoted datagram — Destination Unreachable (3), Source Quench (4),
/// Redirect (5), Time Exceeded (11), Parameter Problem (12) — so that a
/// NAT44 transit Redirect / Source Quench has its embedded inner addresses
/// rewritten just like types 3/11/12. All five share the same 8-byte ICMP
/// header layout (the type-specific word — Redirect's gateway address,
/// Source Quench / Dest-Unreachable's unused word — occupies bytes 4..8),
/// so the quoted IP header begins at `l4 + 8` for every one of them and the
/// type-agnostic embedded parser/builders need no per-type handling. This
/// now matches the broader [`reject_icmp_reply_suppressed`] set and Linux
/// netfilter conntrack's related-ICMP `icmp_error` (3/4/5/11/12).
///
/// Type 4 (Source Quench) is deprecated (RFC 6633) and type 5 (Redirect)
/// is normally link-scoped, so in practice a NATed transit instance is
/// rare; including them is a correctness/parity completion, not a hot path.
/// Note these two are still dropped (not mistranslated) on the NAT64
/// cross-family path — they have no IPv6 analogue (RFC 7915, see
/// `nat64.rs`); this set governs only same-family embedded-NAT reversal.
///
/// The ICMPv6 arm is the full ICMPv6 error range that carries a quoted
/// packet: Destination Unreachable (1), Packet Too Big (2), Time Exceeded
/// (3), Parameter Problem (4).
pub(super) fn is_icmp_error(protocol: u8, icmp_type: u8) -> bool {
    match protocol {
        PROTO_ICMP => matches!(icmp_type, 3 | 4 | 5 | 11 | 12),
        PROTO_ICMPV6 => matches!(icmp_type, 1 | 2 | 3 | 4),
        _ => false,
    }
}

#[cfg(test)]
#[path = "icmp_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests_irb_qinq_20158_20191.rs"]
mod tests_irb_qinq_20158_20191;
