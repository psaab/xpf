use super::*;
use super::parse::{embedded_reply_key, parse_embedded_v4};
use super::outer_error_atomic;
use super::return_resolution::{
    ReplyReverse, domain_scoped_fallback_resolution, embedded_icmp_quoted_reply_resolution,
    embedded_icmp_return_resolution_with_ingress,
};

/// IPv4-outer branch of `try_embedded_icmp_nat_match_from_frame`.
/// Mirrors `icmp_embed.rs:210-332` literally. Tries the forward-NAT
/// (rewrite-aware) lookup first; on miss falls back to a plain
/// session lookup in either direction.
/// #14665: an ICMP error is addressed to the source of the offending
/// packet (RFC 792), so the outer destination must equal the quoted
/// source (or its translated equivalent on the forward-NAT arm; that
/// arm's check is deferred to after the forward lookup). A mismatch
/// means the error is not about the quoted packet — decline.
pub(in crate::afxdp::icmp_embed) fn match_outer_v4(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ctx: &mut NatMatchCtx<'_>,
    now_ns: u64,
) -> EmbeddedMatchOutcome<EmbeddedIcmpMatch> {
    let l3 = meta.l3_offset as usize;
    let l4 = meta.l4_offset as usize;
    let embedded_ip_start = l4 + 8;

    let Some(hdr) = parse_embedded_v4(
        frame,
        embedded_ip_start,
        outer_error_atomic(frame, &meta),
        super::outer_datagram_end(frame, &meta),
    ) else {
        return EmbeddedMatchOutcome::NoMatch;
    };
    let emb_src = IpAddr::V4(hdr.src);
    let emb_dst = IpAddr::V4(hdr.dst);
    // #7160 (#2387): the embedded tuple names the ORIGINAL flow, so its key
    // needs that flow's routing domain or the plain (exact-key) lookups below
    // miss a session in a non-default routing instance. An ICMP error for a
    // forward flow comes back on the flow's EGRESS side, so the arriving
    // interface's domain is the right answer for a flow contained in one
    // routing instance. A flow that is not contained resolves a different
    // domain here and falls through to the forward-NAT lookup, whose index is
    // domain-agnostic by construction (session/key.rs) — degraded to the
    // pre-#7160 path, never mismatched to another tenant.
    let embedded_routing_domain = crate::afxdp::forwarding::ingress_routing_domain(
        ctx.forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        ctx.ingress_zone_override,
    );
    // #9298 / #19304: upgrade an `Unparseable` PPTP quote to the live call's
    // peer-scoped handle. No-op for every other quote; a miss stays `Unparseable`.
    let quoted_discriminator = super::resolve_quoted_pptp_discriminator_gated(
        ctx.sessions,
        embedded_routing_domain,
        hdr.discriminator,
        hdr.pptp_call_id,
        emb_src,
        emb_dst,
        ctx.forwarding.pptp_enabled(),
    );
    let embedded_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: hdr.proto,
        src_ip: emb_src,
        dst_ip: emb_dst,
        src_port: hdr.src_port,
        dst_port: hdr.dst_port,
        // #9031: the QUOTED tunnel's discriminator, not None. SessionKey's
        // Hash/Eq include it (#7188), so a hard-coded None made every
        // exact index probe for a GRE quote MISS.
        discriminator: quoted_discriminator,
        routing_domain: embedded_routing_domain,
    };
    let reverse_key = embedded_reply_key(
        libc::AF_INET as u8,
        hdr.proto,
        emb_src,
        emb_dst,
        hdr.src_port,
        hdr.dst_port,
        quoted_discriminator,
        // #9162/#11298: retain the arriving interface's domain for exact
        // probes. This quote-only reverse lookup is tuple-based because it
        // creates no session and off-path routers may send errors from another
        // routing domain. See `embedded_reply_key`.
        embedded_routing_domain,
    );

    // Forward-NAT-by-reverse path: the embedded packet matches the
    // reply direction of a forward-NAT'd session. Recover the original
    // pre-NAT src + port from the forward key.
    if let Some(fwd) =
        lookup_forward_nat_for_icmp_quote_at(
            ctx.sessions,
            ctx.shared_nat_sessions,
            ctx.shared_owner_rg_indexes,
            ctx.forwarding,
            &reverse_key,
            now_ns,
        )
    {
        // #19164 review (P1-3): NAT64 sessions are cross-family and belong
        // solely to the dedicated NAT64 ICMP arm.
        if fwd.decision.nat.nat64 || fwd.metadata.nat64_reverse.is_some() {
            return EmbeddedMatchOutcome::NoMatch;
        }
        // #14665 forward-NAT arm: the quote is the post-NAT forward wire
        // packet, so a genuine error is addressed to its translated
        // source — `rewrite_src` when SNAT rewrote the source, else the
        // quoted source itself (DNAT/static-only).
        let outer_dst_v4 = frame
            .get(l3 + 16..l3 + 20)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(Ipv4Addr::from);
        let expected_outer_dst = match fwd.decision.nat.rewrite_src {
            // #18174: at FABRIC ingress the redirecting peer has ALREADY
            // reversed the error (embedded arm FabricRedirect: outer dst =
            // client, quote in pre-NAT form), so the quote matched via the
            // forward session's CANONICAL reply alias
            // (`reply_matches_forward_session`) and its genuine outer
            // destination is the quoted pre-NAT source itself. Expecting
            // `rewrite_src` here declined every split-RG SNAT error at the
            // LAN-RG owner — traceroute and PMTUD alike — to NoMatch.
            Some(_)
                if (meta.meta_flags & FABRIC_INGRESS_FLAG) != 0
                    && IpAddr::V4(hdr.src) == fwd.key.src_ip =>
            {
                Some(hdr.src)
            }
            Some(IpAddr::V4(v4)) => Some(v4),
            Some(_) => None,
            None => Some(hdr.src),
        };
        if outer_dst_v4.is_none() || outer_dst_v4 != expected_outer_dst {
            return EmbeddedMatchOutcome::NoMatch;
        }
        let nat = fwd.decision.nat;
        let original_src = fwd.key.src_ip;
        let original_src_port = fwd.key.src_port;
        // #3112: the forward session key carries the ORIGINAL (pre-NAT)
        // tuple, so its dst is the public address the client sent to. For
        // a DNAT/static flow this is the address the ICMP error must
        // appear to quote (and originate from); for an SNAT-only flow it
        // equals the embedded dst, making the builder's dst rewrite a
        // no-op.
        let original_dst = fwd.key.dst_ip;
        let original_dst_port = fwd.key.dst_port;
        let (resolution, reply_reverse) = embedded_icmp_return_resolution_with_ingress(
            ctx,
            &fwd.key,
            fwd.decision,
            fwd.metadata.ingress_ifindex as i32,
            fwd.metadata.ingress_vlan_id,
            original_src,
            now_ns,
        );
        // #9901 (F-077): per-session error budget, keyed on the FORWARD
        // session's own key (the ORIGINAL pre-NAT tuple — the stable
        // identity across every error about this flow). Over budget the
        // error is BudgetDenied (descriptor-drop arm) — NOT a miss: falling
        // through to flowless forwarding would keep delivering it under an
        // ICMP-permitting policy.
        if !ctx.sessions.note_icmp_error_delivered(&fwd.key, now_ns) {
            return EmbeddedMatchOutcome::BudgetDenied;
        }
        // #10671: the quote matched via its reply, so it names the session's
        // forward packet in post-NAT form — an inbound error expects the
        // far-side (egress) zone. Translated matches ignore the field.
        let (_, fwd_egress_zone) =
            crate::afxdp::poll_descriptor::related_forward_zones(&fwd.metadata);
        return EmbeddedMatchOutcome::Match(EmbeddedIcmpMatch {
            reply_reverse,
            nat,
            original_src,
            original_src_port,
            original_dst,
            original_dst_port,
            embedded_proto: hdr.proto,
            resolution,
            related_expected_zone: fwd_egress_zone,
            metadata: fwd.metadata,
            outbound_snat: false,
            quoted_is_reply: false,
            budget_key: fwd.key.clone(),
        });
    }
    // #14665 session-fallback gate: no post-NAT forward lookup matched,
    // so the quote is in pre-NAT / untranslated form and a genuine error
    // about it is addressed to the quoted source itself.
    {
        let outer_dst_v4 = frame
            .get(l3 + 16..l3 + 20)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(Ipv4Addr::from);
        if outer_dst_v4 != Some(hdr.src) {
            return EmbeddedMatchOutcome::NoMatch;
        }
    }

    // Session-fallback path: look up the embedded packet as-is or in
    // reverse. An as-is hit on the forward half is a quote of the forward
    // packet and uses embedded_icmp_return_resolution. An as-is hit on the
    // reverse half is a quote of the REPLY packet; #10672 resolves it toward
    // the quoted sender, not via the reverse half's cached client-side route.
    //
    // #6474: the two lookups are mapped SEPARATELY so the direction of the
    // matched error is recoverable. An ICMP error is always addressed to
    // the source of the offending packet (RFC 792):
    //   * as-is hit with `is_reverse == false`: the quote is the session's
    //     FORWARD wire packet (forward-wire key match) — INBOUND error, the
    //     #5690 reversal applies.
    //   * as-is hit with `is_reverse == true`: quote of the REPLY wire
    //     packet — an error about the reply; route toward the quoted server
    //     with embedded_icmp_quoted_reply_resolution (#10672).
    //   * reply-key hit with `is_reverse == false` on a pure source-NAT
    //     flow: the quote is the session's reply in PRE-NAT form (the
    //     internal host emitted the error about the reply it declined) —
    //     OUTBOUND error. Marked `outbound_snat` so the caller re-NATs the
    //     outer source and the quote to the session's external identity
    //     (RFC 5508 §4) instead of leaking the internal source with an
    //     unassociable quote.
    //   * reply-key hit otherwise (a DNAT-only flow): the pre-#6474
    //     behavior is preserved bit-for-bit.
    //
    // #14628: the as-is probe ALSO answers for an outbound error when the
    // local reverse half is installed (the production default): the
    // pre-NAT reply quote (S:sp -> H:hp) equals the reverse half's
    // translated alias, so the as-is probe wins and the reply-key probe
    // never runs. Classification must therefore be by DIRECTION
    // (`quoted_is_reply`), not by which index answered: an as-is
    // reverse-half hit whose recovered FORWARD decision is a pure source
    // translation (forward `rewrite_src` set, no `rewrite_dst` — on the
    // reverse half: `rewrite_dst` set, `rewrite_src` unset, or reverse
    // NPTv6) is the same outbound error and takes the same re-NAT. The
    // match then carries the FORWARD decision (recovered below), because
    // the outbound builders read the external identity from
    // `nat.rewrite_src`/`rewrite_src_port`.
    let found = probe_session_across_scopes_with_wire_indexes(
        ctx.sessions,
        ctx.shared_sessions,
        ctx.shared_forward_wire_sessions,
        ctx.shared_owner_rg_indexes,
        &embedded_key,
        now_ns,
    )
    .map(|resolved| (resolved, false))
    .or_else(|| {
        probe_session_across_scopes_with_wire_indexes(
            ctx.sessions,
            ctx.shared_sessions,
            ctx.shared_forward_wire_sessions,
        ctx.shared_owner_rg_indexes,
            &reverse_key,
            now_ns,
        )
        .map(|resolved| (resolved, true))
    })
    // #18562: the error for a NEW split-RG flow can land on a worker other
    // than the one holding its worker-local punt seed, before the WAN owner's
    // HA import reaches the shared maps. Last resort, fabric ingress, forward
    // quote only — see `punt_seed_forward_quote_match`.
    .or_else(|| {
        super::punt_seed_forward_quote_match(ctx, &meta, &embedded_key, now_ns)
            .map(|resolved| (resolved, false))
    });
    let Some((resolved, via_reply_key)) = found else {
        return EmbeddedMatchOutcome::NoMatch;
    };
    // #19164 review (P1-3): reject NAT64 sessions before charging F-077 so a
    // NAT64 reverse half can never fall through into same-family reversal or
    // populate `reply_reverse` (which would build an untranslated IPv4 frame
    // toward an IPv6 client's MAC).
    if resolved.lookup.decision.nat.nat64 || resolved.lookup.metadata.nat64_reverse.is_some() {
        return EmbeddedMatchOutcome::NoMatch;
    }
    // #9901 (F-077): per-session error budget. The gating key is the
    // MATCHED key — the canonical key when the resolver carries one
    // (forward-wire / shared hits), else the winning query key
    // (`via_reply_key` selects it). `SessionLookup` is never widened.
    // Denial is BudgetDenied (drop arm), never a miss — see above.
    let query_key = if via_reply_key {
        &reverse_key
    } else {
        &embedded_key
    };
    if !ctx
        .sessions
        .note_icmp_error_delivered(resolved.key.as_ref(query_key), now_ns)
    {
        return EmbeddedMatchOutcome::BudgetDenied;
    }
    // #10667: the F-077 gating key this match was charged against — carried
    // on the match so the poll arms can refund it on every post-match
    // non-delivery terminal (TTL-expire, CoS drop, policy-refuse).
    let budget_key = resolved.key.as_ref(query_key).clone();
    let sl_decision = resolved.lookup.decision;
    let sl_is_reverse = resolved.lookup.metadata.is_reverse;
    // #10672: an as-is hit on the REVERSE half means the quote IS the reply
    // wire packet (server → client) — the error is about the reply, so it is
    // addressed to the reply's source (the server, RFC 792) and must egress
    // toward the quoted sender, not back out the client leg. A reply-key hit
    // on a reverse half instead quotes the forward packet, so it keeps the
    // historical cached-reverse rule below.
    // #14628: `quoted_is_reply` is computed BEFORE the resolution so the
    // outbound branch can reuse the forward companion's cached resolution
    // (egress toward the server) instead of the quoted-reply resolution.
    let quoted_is_reply = via_reply_key != sl_is_reverse;
    // #14628 / #19316: a reply-quote error matched via the reverse half carries
    // the REVERSED decision; only reverse-half NAT shapes that actually consume
    // the forward companion (non-fabric SNAT/composed or pure DNAT/static-NAT)
    // recover `canonical_reverse` and `forward_companion`. Untranslated and
    // #13772 fabric-ingress SNAT reverse hits skip these probes entirely.
    let fabric_ingress = (meta.meta_flags & FABRIC_INGRESS_FLAG) != 0;
    let reverse_is_snat = !fabric_ingress && sl_decision.nat.rewrite_dst.is_some();
    let reverse_is_dnat_only = (sl_decision.nat.rewrite_src.is_some()
        || sl_decision.nat.rewrite_src_port.is_some())
        && sl_decision.nat.rewrite_dst.is_none();
    let needs_reverse_forward_companion =
        quoted_is_reply && sl_is_reverse && (reverse_is_snat || reverse_is_dnat_only);
    let canonical_reverse = if needs_reverse_forward_companion {
        match &resolved.key {
            crate::afxdp::shared_ops::ResolvedSessionKey::Canonical(key) => Some(key.clone()),
            crate::afxdp::shared_ops::ResolvedSessionKey::QueryKey => {
                match ctx
                    .sessions
                    .probe_canonical_with_origin_at(query_key, now_ns)
                {
                    crate::session::SessionExpiryProbe::Live((key, lookup, _origin))
                        if lookup.metadata.is_reverse =>
                    {
                        Some(key)
                    }
                    _ => None,
                }
            }
        }
    } else {
        None
    };
    let derived_forward_key = canonical_reverse
        .as_ref()
        .map(|rev_key| crate::session::reverse_session_key(rev_key, sl_decision.nat));
    let forward_companion = derived_forward_key.as_ref().and_then(|forward_key| {
        ctx.sessions
            .probe_with_origin_at(forward_key, now_ns)
            .map(|(lookup, _origin)| (forward_key.clone(), lookup))
            .filter(|(_, lookup)| !lookup.metadata.is_reverse)
            .or_else(|| {
                lookup_shared_session(ctx.shared_sessions, forward_key)
                    .or_else(|| {
                        ctx.shared_owner_rg_indexes.and_then(|indexes| {
                            lookup_shared_forward_wire_match(
                                ctx.shared_forward_wire_sessions,
                                indexes,
                                forward_key,
                            )
                        })
                    })
                    .filter(|entry| !entry.metadata.is_reverse)
                    .map(|entry| {
                        let resolved_fwd = ResolvedSessionLookup::shared(entry);
                        (forward_key.clone(), resolved_fwd.lookup)
                    })
            })
    });
    let outbound_snat = if via_reply_key {
        // #14665 / #19316: composed SNAT+DNAT included — the SNAT-outbound
        // builders apply both SNAT (`rewrite_src*`) and DNAT (`rewrite_dst*`).
        !sl_is_reverse && sl_decision.nat.rewrite_src.is_some()
    } else if sl_is_reverse {
        // Reverse-half shape of a source translation (pure SNAT, outbound
        // NPTv6, and port-translated or portless composed SNAT+DNAT). Gated
        // on reverse `rewrite_dst` + forward `rewrite_src` (never bare
        // `nptv6`), with fabric-ingress excluded (#13772).
        reverse_is_snat
            && forward_companion
                .as_ref()
                .is_some_and(|(_, companion)| companion.decision.nat.rewrite_src.is_some())
    } else {
        false
    };
    // #19316: pure DNAT / inbound static-NAT reply-quote error (no source
    // translation). The arriving packet is addressed to the VIP and quotes
    // `VIP:vp -> C:cp`; un-DNAT outer dst + quoted src:port to the real server
    // `S:sp` while preserving outer src on BOTH owner (as-is reverse alias
    // hit) and non-owner (reply-key shared forward hit or shared canonical
    // reverse hit) workers.
    let reply_dnat_only = quoted_is_reply
        && !outbound_snat
        && if via_reply_key {
            !sl_is_reverse
                && (sl_decision.nat.rewrite_dst.is_some()
                    || sl_decision.nat.rewrite_dst_port.is_some())
        } else {
            sl_is_reverse && reverse_is_dnat_only
        };
    let (original_src, original_src_port) = if reply_dnat_only {
        if via_reply_key {
            (
                sl_decision.nat.rewrite_dst.unwrap_or(emb_src),
                sl_decision.nat.rewrite_dst_port.unwrap_or(hdr.src_port),
            )
        } else if let Some((_, companion)) = &forward_companion {
            (
                companion.decision.nat.rewrite_dst.unwrap_or(emb_src),
                companion.decision.nat.rewrite_dst_port.unwrap_or(hdr.src_port),
            )
        } else if let Some(rev_key) = &canonical_reverse {
            (rev_key.src_ip, rev_key.src_port)
        } else {
            let rev_key = resolved.key.as_ref(query_key);
            (rev_key.src_ip, rev_key.src_port)
        }
    } else {
        (emb_src, hdr.src_port)
    };
    // #19164 v3 + review (P2, P3-2): only a FORWARD quote (`!quoted_is_reply`)
    // carries the matched reverse, and `resolved` is moved only in the single
    // reverse-half arm (no upfront clone or shared-entry Arc refcount bump).
    let (resolution, reply_reverse, metadata) = if outbound_snat {
        let resolution = match &forward_companion {
            Some((_, companion)) => companion.decision.resolution,
            None if !sl_is_reverse => sl_decision.resolution,
            None => {
                let target = canonical_reverse
                    .as_ref()
                    .map(|rev_key| rev_key.src_ip)
                    .unwrap_or(emb_src);
                match &derived_forward_key {
                    Some(fwd_key) => domain_scoped_fallback_resolution(ctx, fwd_key, None, target),
                    None => embedded_icmp_quoted_reply_resolution(ctx, &reverse_key, target, now_ns),
                }
            }
        };
        (resolution, None, resolved.lookup.metadata)
    } else if reply_dnat_only {
        let resolution = if !sl_is_reverse {
            sl_decision.resolution
        } else if let Some((_, companion)) = &forward_companion {
            companion.decision.resolution
        } else if let Some(fwd_key) = &derived_forward_key {
            domain_scoped_fallback_resolution(ctx, fwd_key, None, original_src)
        } else {
            embedded_icmp_quoted_reply_resolution(ctx, &reverse_key, original_src, now_ns)
        };
        (resolution, None, resolved.lookup.metadata)
    } else if sl_is_reverse && !via_reply_key {
        (
            embedded_icmp_quoted_reply_resolution(ctx, &reverse_key, emb_src, now_ns),
            None,
            resolved.lookup.metadata,
        )
    } else if sl_is_reverse {
        let metadata = resolved.lookup.metadata.clone();
        let reply_reverse = (!quoted_is_reply).then(|| ReplyReverse::new(resolved, query_key));
        (sl_decision.resolution, reply_reverse, metadata)
    } else if quoted_is_reply {
        (sl_decision.resolution, None, resolved.lookup.metadata)
    } else {
        let (resolution, reply_reverse) = embedded_icmp_return_resolution_with_ingress(
            ctx,
            &embedded_key,
            sl_decision,
            resolved.lookup.metadata.ingress_ifindex as i32,
            resolved.lookup.metadata.ingress_vlan_id,
            emb_src,
            now_ns,
        );
        (
            resolution,
            (!quoted_is_reply).then_some(reply_reverse).flatten(),
            resolved.lookup.metadata,
        )
    };
    // #14628 / #19316: hand the FORWARD decision to the outbound-SNAT builders.
    // For a non-owner pure-DNAT reply hit (`reply_dnat_only && !sl_is_reverse`),
    // flip the forward DNAT decision into the reverse-half shape
    // (`rewrite_src=Some(VIP), rewrite_dst=None`) so `build_nat_reversed_*`
    // rewrites outer dst + embedded src:port to `(S, sp)` while keeping outer
    // src untouched (`had_dst_nat=false`), identical to the owner worker.
    let match_nat = if outbound_snat {
        match &forward_companion {
            Some((_, companion)) => companion.decision.nat,
            None => sl_decision.nat,
        }
    } else if reply_dnat_only && !sl_is_reverse {
        sl_decision
            .nat
            .reverse(emb_dst, emb_src, hdr.dst_port, hdr.src_port)
    } else {
        sl_decision.nat
    };
    // #14665 / #19316: on an outbound-SNAT (reply-quote) match, carry the
    // server-side destination tuple (`rewrite_dst`/`rewrite_dst_port` when
    // composed with DNAT, else the forward destination). Every other arm keeps
    // the quoted dst bit-for-bit.
    let (original_dst, original_dst_port) = if outbound_snat {
        let fallback_dst = match &forward_companion {
            Some((forward_key, _)) => (forward_key.dst_ip, forward_key.dst_port),
            None => (emb_src, hdr.src_port),
        };
        (
            match_nat.rewrite_dst.unwrap_or(fallback_dst.0),
            match_nat.rewrite_dst_port.unwrap_or(fallback_dst.1),
        )
    } else {
        // Plain (non-forward-NAT) match: no pre-DNAT public dst to
        // recover, so the embedded dst stays as-is (#3112 no-op).
        (emb_dst, hdr.dst_port)
    };
    // #10671: `quoted_is_reply` (above) already names the direction.
    // Inbound errors must arrive from the far-side (egress) zone;
    // outbound ones from the near-side (ingress) zone.
    let (fwd_ingress_zone, fwd_egress_zone) =
        crate::afxdp::poll_descriptor::related_forward_zones(&metadata);
    let related_expected_zone = if quoted_is_reply {
        fwd_ingress_zone
    } else {
        fwd_egress_zone
    };
    EmbeddedMatchOutcome::Match(EmbeddedIcmpMatch {
        reply_reverse,
        nat: match_nat,
        original_src,
        original_src_port,
        original_dst,
        original_dst_port,
        embedded_proto: hdr.proto,
        resolution,
        metadata,
        outbound_snat,
        quoted_is_reply,
        budget_key,
        related_expected_zone,
    })
}
