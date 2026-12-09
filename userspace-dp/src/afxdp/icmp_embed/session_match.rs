use super::*;
use super::parse::{embedded_reply_key, parse_embedded_v4, parse_embedded_v6};
use super::outer_error_atomic;

/// Core embedded ICMP session match logic operating on a frame slice.
/// Returns the session lookup if found. Unlike the NAT variant, this
/// path does not extract NAT reversal info — it only confirms a match
/// exists. Used by callers that need plain session presence.
///
/// `routing_domain` is the domain of the interface the ICMP error arrived on.
/// Production NAT matchers derive it through
/// `crate::afxdp::forwarding::ingress_routing_domain`, including a fabric
/// ingress-zone override when one is present. This helper currently has only
/// test callers and receives the already-resolved domain directly. The
/// accompanying `ForwardingState` supplies the egress-interface domain map
/// used by the reverse-NAT candidate check.
///
/// #9162: the arriving domain is not a hardcoded 0. Exact session lookups use
/// it as part of their key; reverse-NAT lookup compares it with the forward
/// session's egress domain. The call site supplies the arriving interface's
/// ingress-domain identity; the accompanying forwarding map resolves egress.
///
/// #9901 (F-077): this path performs NO per-session budget gate — there is
/// deliberately no `note_icmp_error_delivered` call below. That is safe ONLY
/// while this function has no production caller. Whoever wires it into
/// production MUST add the budget gate on the matched key (mirroring the
/// three production arms, including the `BudgetDenied`-vs-`NoMatch`
/// distinction and its descriptor-drop mapping) — an ungated production
/// error path lets one quoter steer an unbounded error stream onto a live
/// session. The `outer_atomic` / `outer_end` threading below is already
/// production-shaped; the budget is the missing piece.
pub(in crate::afxdp::icmp_embed) fn try_embedded_icmp_session_match_from_frame(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &crate::afxdp::ForwardingState,
    sessions: &mut SessionTable,
    now_ns: u64,
    routing_domain: u32,
) -> Option<SessionLookup> {
    let l3 = meta.l3_offset as usize;
    let l4 = meta.l4_offset as usize;

    let icmp_type = *frame.get(l4)?;
    if !is_icmp_error(meta.protocol, icmp_type) {
        return None;
    }

    let embedded_ip_start = l4 + 8;
    match meta.protocol {
        PROTO_ICMP => {
            let hdr = parse_embedded_v4(
                frame,
                embedded_ip_start,
                outer_error_atomic(frame, &meta),
                super::outer_datagram_end(frame, &meta),
            )?;
            // #14665: RFC 792 — the error must be addressed to the
            // quoted source (the NAT64 gate, ported).
            {
                let outer_dst = frame
                    .get(l3 + 16..l3 + 20)
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .map(Ipv4Addr::from)?;
                if outer_dst != hdr.src {
                    return None;
                }
            }
            let emb_src = IpAddr::V4(hdr.src);
            let emb_dst = IpAddr::V4(hdr.dst);
            // #9298: kept in step with the two PRODUCTION arms
            // (`nat_match_v4` / `nat_match_v6`). This function has no non-test
            // caller, so the resolve here changes nothing today -- it is here so
            // whoever wires it does not inherit a path that silently misses
            // every PPTP quote.
            let quoted_discriminator = super::resolve_quoted_pptp_discriminator_in_domain(
                sessions,
                routing_domain,
                hdr.discriminator,
                hdr.pptp_call_id,
                emb_src,
                emb_dst,
            );
            let embedded_key = SessionKey {
                addr_family: libc::AF_INET as u8,
                protocol: hdr.proto,
                src_ip: emb_src,
                dst_ip: emb_dst,
                src_port: hdr.src_port,
                dst_port: hdr.dst_port,
                // #9031: the QUOTED tunnel's discriminator, not None.
                // SessionKey's Hash/Eq include it (#7188), so a hard-coded
                // None made every exact index probe for a GRE quote MISS.
                // #9298: with the PPTP upgrade applied, above.
                discriminator: quoted_discriminator,
                // #9162: the arriving interface's domain, not 0. See
                // the doc comment above.
                routing_domain,
            };
            let reverse_key = embedded_reply_key(
                libc::AF_INET as u8,
                hdr.proto,
                emb_src,
                emb_dst,
                hdr.src_port,
                hdr.dst_port,
                quoted_discriminator,
                routing_domain,
            );
            lookup_embedded_session(forwarding, sessions, &embedded_key, &reverse_key, now_ns)
        }
        PROTO_ICMPV6 => {
            let hdr = parse_embedded_v6(
                frame,
                embedded_ip_start,
                outer_error_atomic(frame, &meta),
                super::outer_datagram_end(frame, &meta),
            )?;
            // #14665: RFC 4443 twin of the v4 gate above.
            {
                let outer_dst = frame
                    .get(l3 + 24..l3 + 40)
                    .and_then(|b| <[u8; 16]>::try_from(b).ok())
                    .map(Ipv6Addr::from)?;
                if outer_dst != hdr.src_wire {
                    return None;
                }
            }
            let emb_src = IpAddr::V6(hdr.src_wire);
            // #9298: see the v4 arm.
            let quoted_discriminator = super::resolve_quoted_pptp_discriminator_in_domain(
                sessions,
                routing_domain,
                hdr.discriminator,
                hdr.pptp_call_id,
                emb_src,
                hdr.dst,
            );
            let embedded_key = SessionKey {
                addr_family: libc::AF_INET6 as u8,
                protocol: hdr.proto,
                src_ip: emb_src,
                dst_ip: hdr.dst,
                src_port: hdr.src_port,
                dst_port: hdr.dst_port,
                // #9031: the QUOTED tunnel's discriminator, not None.
                // SessionKey's Hash/Eq include it (#7188), so a hard-coded
                // None made every exact index probe for a GRE quote MISS.
                // #9298: with the PPTP upgrade applied, above.
                discriminator: quoted_discriminator,
                // #9162: the arriving interface's domain, not 0. See
                // the doc comment above.
                routing_domain,
            };
            let reverse_key = embedded_reply_key(
                libc::AF_INET6 as u8,
                hdr.proto,
                emb_src,
                hdr.dst,
                hdr.src_port,
                hdr.dst_port,
                quoted_discriminator,
                routing_domain,
            );
            lookup_embedded_session(forwarding, sessions, &embedded_key, &reverse_key, now_ns)
        }
        _ => None,
    }
}

fn lookup_embedded_session(
    forwarding: &crate::afxdp::ForwardingState,
    sessions: &mut SessionTable,
    embedded_key: &SessionKey,
    reverse_key: &SessionKey,
    now_ns: u64,
) -> Option<SessionLookup> {
    sessions
        .lookup(embedded_key, now_ns, 0)
        .or_else(|| sessions.lookup(reverse_key, now_ns, 0))
        .or_else(|| {
            sessions
                .find_forward_nat_match(reverse_key, |egress_ifindex| {
                    crate::afxdp::forwarding::egress_routing_domain(
                        forwarding,
                        egress_ifindex,
                    )
                })
                .map(|m| SessionLookup {
                    decision: m.decision,
                    metadata: m.metadata,
                    forwarding_generation: m.forwarding_generation,
                    aux: m.aux,
                })
        })
}
