use super::*;
use super::parse::{embedded_reply_key, parse_embedded_v6};
use super::outer_error_atomic;
use super::return_resolution::{
    ReplyReverse, domain_scoped_fallback_resolution, embedded_icmp_quoted_reply_resolution,
    embedded_icmp_return_resolution_with_ingress,
};

/// IPv6-outer branch of `try_embedded_icmp_nat_match_from_frame`.
/// Mirrors `icmp_embed.rs:333-455` literally. The NPTv6 inbound
/// translation is applied AT THIS CALL SITE on a local copy of
/// `hdr.src_wire`. The wire source is preserved for the forward-NAT
/// reverse key; the translated source is used for embedded_key and
/// for the shared_reverse_key inside the fallback branch.
/// #14665: an ICMPv6 error is addressed to the source of the offending
/// packet (RFC 4443), so the outer destination must equal the quoted
/// wire source (or its translated equivalent on the forward-NAT arm;
/// that arm's check is deferred to after the forward lookup).
pub(in crate::afxdp::icmp_embed) fn match_outer_v6(
    frame: &[u8],
    meta: UserspaceDpMeta,
    ctx: &mut NatMatchCtx<'_>,
    now_ns: u64,
) -> EmbeddedMatchOutcome<EmbeddedIcmpMatch> {
    let l3 = meta.l3_offset as usize;
    let l4 = meta.l4_offset as usize;
    let embedded_ip_start = l4 + 8;

    let Some(hdr) = parse_embedded_v6(
        frame,
        embedded_ip_start,
        outer_error_atomic(frame, &meta),
        super::outer_datagram_end(frame, &meta),
    ) else {
        return EmbeddedMatchOutcome::NoMatch;
    };

    // NPTv6 inbound translation: applied at the call site, not in the
    // parser. Preserves the wire-vs-translated asymmetry that the
    // forward-NAT reverse_key (uses wire) and the shared_reverse_key
    // (uses translated) depend on. Mirrors icmp_embed.rs:358-360.
    //
    // #5176: the reverse translation is zone-scoped like every NPTv6 lookup.
    // This ICMP error reverses an OUTBOUND source translation, whose rule was
    // scoped by the original flow's egress zone; the error returns ingressing
    // on that same external interface, so gate on THIS packet's ingress zone
    // (the inbound-direction zone per the #5176 invariant). A wildcard rule
    // (empty `from_zone`) still matches regardless.
    //
    // #6227 item 6: resolve the LOGICAL (parent, vlan) -> unit ifindex before
    // the zone lookup, per the same-SSOT rule in `afxdp/README.md` ("every
    // per-ingress map keyed by the logical unit ifindex must resolve through
    // `resolve_ingress_logical_ifindex` — not pass the raw
    // `meta.ingress_ifindex`"). `ifindex_to_zone_id` is keyed by the logical
    // unit (`forwarding_build/interfaces.rs`); the physical parent ifindex
    // only ever inherits its FIRST sub-interface's zone, so on a VLAN trunk
    // carrying multiple units in distinct zones this reverse lookup evaluated
    // the wrong zone for every unit but the first. `unwrap_or` falls back to
    // the physical ifindex, a no-op on a non-VLAN port (logical == physical).
    // Mirrors the #3021/#3022/#3026 sibling sites (forwarding zone-pair,
    // screen/SYN-cookie, generated ICMP) and `reject_reply.rs`'s identical
    // fallback shape.
    //
    // Scope note: this affects ONLY the ICMP-embedded-error REVERSE lookup in
    // this file. It does NOT affect policy/screen zone resolution on the
    // forward transit path (those sites already resolve the logical ifindex
    // via the same `resolve_ingress_logical_ifindex` SSOT, per #3021/#3022/
    // #3026) and does not gate any policy/permit decision — the consequence
    // of the pre-fix bug was that an ICMP error (e.g. Packet-Too-Big) arriving
    // on a VLAN trunk unit other than the trunk's first-configured unit was
    // attributed to that FIRST unit's zone instead of its own, so a
    // zone-scoped NPTv6 rule for its real zone never matched, the embedded
    // source stayed untranslated, and (absent an unrelated forward-NAT session
    // alias) the reverse lookup failed outright — PMTUD black-holing for that
    // flow rather than a security/policy-bypass effect.
    let logical_ingress_ifindex = resolve_ingress_logical_ifindex(
        ctx.forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
    )
    .unwrap_or(meta.ingress_ifindex as i32);
    let ingress_zone = ctx
        .ingress_zone_override
        .filter(|id| ctx.forwarding.zone_id_to_name.contains_key(id))
        .or_else(|| {
            ctx.forwarding
                .ifindex_to_zone_id
                .get(&logical_ingress_ifindex)
                .copied()
        })
        .and_then(|id| ctx.forwarding.zone_id_to_name.get(&id))
        .map(|s| s.as_str())
        .unwrap_or("");
    let mut emb_src_lookup_v6 = hdr.src_wire;
    if matches!(
        ctx.forwarding
            .nptv6
            .translate_inbound_result(&mut emb_src_lookup_v6, ingress_zone),
        crate::nptv6::Nptv6Translation::Untranslatable
    ) {
        // An Untranslatable quote cannot be reverse-mapped under the scoped
        // NPTv6 constraints; do not look up the prohibited wire address.
        return EmbeddedMatchOutcome::NoMatch;
    }
    let emb_src_lookup = IpAddr::V6(emb_src_lookup_v6);

    // #7160 (#2387): the embedded tuple names the ORIGINAL flow, so its key
    // needs that flow's routing domain or the plain (exact-key) lookups below
    // miss a session in a non-default routing instance. See the twin comment
    // in `nat_match_v4.rs` for why the arriving interface is the right source.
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
        emb_src_lookup,
        hdr.dst,
        ctx.forwarding.pptp_enabled(),
    );
    let embedded_key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: hdr.proto,
        src_ip: emb_src_lookup,
        dst_ip: hdr.dst,
        src_port: hdr.src_port,
        dst_port: hdr.dst_port,
        // #9031: the QUOTED tunnel's discriminator, not None. SessionKey's
        // Hash/Eq include it (#7188), so a hard-coded None made every
        // exact index probe for a GRE quote MISS.
        discriminator: quoted_discriminator,
        routing_domain: embedded_routing_domain,
    };
    // reverse_key for the forward-NAT lookup uses the WIRE source.
    // Mirrors icmp_embed.rs:369-376.
    let reverse_key = embedded_reply_key(
        libc::AF_INET6 as u8,
        hdr.proto,
        IpAddr::V6(hdr.src_wire),
        hdr.dst,
        hdr.src_port,
        hdr.dst_port,
        quoted_discriminator,
        // #9162/#11298: exact probes retain the arriving domain; this
        // quote-only reverse lookup is tuple-based because it creates no
        // session and off-path routers may send errors from another domain.
        embedded_routing_domain,
    );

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
        // #14665 forward-NAT arm: a genuine error is addressed to the
        // translated quoted source — `rewrite_src` when SNAT66/NPTv6
        // rewrote it, else the quoted wire source itself.
        let outer_dst_v6 = frame
            .get(l3 + 24..l3 + 40)
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .map(Ipv6Addr::from);
        let expected_outer_dst = match fwd.decision.nat.rewrite_src {
            // #18174: the fabric-ingress, already-reversed twin of the v4
            // arm — the quote names the pre-NAT client, so does the outer
            // destination.
            Some(_)
                if (meta.meta_flags & FABRIC_INGRESS_FLAG) != 0
                    && IpAddr::V6(hdr.src_wire) == fwd.key.src_ip =>
            {
                Some(hdr.src_wire)
            }
            Some(IpAddr::V6(v6)) => Some(v6),
            Some(_) => None,
            None => Some(hdr.src_wire),
        };
        if outer_dst_v6.is_none() || outer_dst_v6 != expected_outer_dst {
            return EmbeddedMatchOutcome::NoMatch;
        }
        let nat = fwd.decision.nat;
        let original_src = fwd.key.src_ip;
        let original_src_port = fwd.key.src_port;
        // #3112: forward session key holds the ORIGINAL (pre-NAT) tuple;
        // its dst is the public address the client used. DNAT66/static
        // sets rewrite_dst so the builder un-NATs the embedded dst; for
        // an SNAT-only flow this equals the embedded dst (no-op).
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
        // session's own key (the ORIGINAL pre-NAT tuple — the twin of the
        // v4 gate). Over budget the error is BudgetDenied (descriptor-drop
        // arm), never a miss — see the v4 twin.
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
    // about it is addressed to the quoted wire source itself.
    {
        let outer_dst_v6 = frame
            .get(l3 + 24..l3 + 40)
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .map(Ipv6Addr::from);
        if outer_dst_v6 != Some(hdr.src_wire) {
            return EmbeddedMatchOutcome::NoMatch;
        }
    }

    // Session-fallback path. The SECOND reverse key uses the TRANSLATED
    // emb_src_lookup, mirroring icmp_embed.rs:412-419 (shared_reverse_key).
    // It is built EAGERLY (pure construction — no behaviour change) so the
    // #9901 (F-077) gate below can name the winning query key; it used to
    // live inside the `.or_else` closure, out of the gate's scope.
    //
    // #6474: a reply-key hit with `is_reverse == false` on a pure
    // source-NAT (SNAT66/NPTv6) flow is an OUTBOUND error from the internal
    // host about the session's reply — marked `outbound_snat` so the caller
    // re-NATs the outer source and quote to the session's external identity
    // (RFC 5508 §4) instead of leaking the internal source with an
    // unassociable quote.
    //
    // #14628: the as-is probe ALSO answers for that outbound error when
    // the local reverse half is installed (the production default): the
    // pre-NAT reply quote equals the reverse half's translated alias, so
    // classification below is by DIRECTION (`quoted_is_reply`) plus the
    // reverse-half shape of a pure source translation, and the match
    // carries the recovered FORWARD decision for the outbound builders.
    //
    // #10672: an as-is hit on the reverse half quotes a REPLY packet, so its
    // return resolution is toward that quote's source (the server), not the
    // reverse half's cached client-side egress. Other match cases retain the
    // pre-#6474 behavior.
    let shared_reverse_key = embedded_reply_key(
        libc::AF_INET6 as u8,
        hdr.proto,
        emb_src_lookup,
        hdr.dst,
        hdr.src_port,
        hdr.dst_port,
        quoted_discriminator,
        // #9162: this one feeds an EXACT `lookup_session_across_scopes`
        // only, which is domain-preserving on all four of its probes — so
        // a hardcoded 0 could not reach a session installed in a routing
        // instance, and the #6474 outbound-SNAT (SNAT66/NPTv6) reply-key
        // arm was dead for every VRF flow.
        embedded_routing_domain,
    );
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
            &shared_reverse_key,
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
    // NAT64 session can never fall through into same-family reversal or
    // populate `reply_reverse`.
    if resolved.lookup.decision.nat.nat64 || resolved.lookup.metadata.nat64_reverse.is_some() {
        return EmbeddedMatchOutcome::NoMatch;
    }
    // #9901 (F-077): per-session error budget — the twin of the v4
    // gate. The gating key is the matched key (canonical when the
    // resolver carries one, else the winning query key:
    // `shared_reverse_key` on the reply arm, `embedded_key` as-is).
    // Denial is BudgetDenied (drop arm), never a miss.
    let query_key = if via_reply_key {
        &shared_reverse_key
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
    // historical cached-reverse rule below. (v6 twin of `nat_match_v4`: the
    // forward companion key is the TRANSLATED `shared_reverse_key` and the
    // fallback route target is `emb_src_lookup`, matching the keys this arm
    // probes and returns.)
    // #14628: `quoted_is_reply` is computed BEFORE the resolution so the
    // outbound branch can reuse the forward companion's cached resolution
    // (egress toward the server) instead of the quoted-reply resolution.
    let quoted_is_reply = via_reply_key != sl_is_reverse;
    // #14628 / #19316: a reply-quote error matched via the reverse half carries
    // the REVERSED decision; only reverse-half NAT shapes that actually consume
    // the forward companion (non-fabric SNAT66/outbound-NPTv6/composed or pure
    // DNAT66/inbound-static/inbound-NPTv6) recover `canonical_reverse` and
    // `forward_companion`. Untranslated and #13772 fabric-ingress SNAT reverse
    // hits skip these probes entirely.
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
        // #14665 / #19316: composed SNAT66+DNAT66 included — see the v4 twin.
        !sl_is_reverse && sl_decision.nat.rewrite_src.is_some()
    } else if sl_is_reverse {
        // Reverse-half shape of a source translation (pure SNAT66, outbound
        // NPTv6, and port-translated or portless composed SNAT66+DNAT66).
        // Gated on reverse `rewrite_dst` + forward `rewrite_src` (never bare
        // `nptv6`, which would misclassify inbound NPTv6 whose forward half
        // has `rewrite_src: None, rewrite_dst: Some(internal)`), with
        // fabric-ingress excluded (#13772).
        reverse_is_snat
            && forward_companion
                .as_ref()
                .is_some_and(|(_, companion)| companion.decision.nat.rewrite_src.is_some())
    } else {
        false
    };
    // #19316: pure DNAT66 / inbound static-NAT / inbound NPTv6 reply-quote
    // error (no source translation) — v6 twin of `nat_match_v4`.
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
                sl_decision.nat.rewrite_dst.unwrap_or(emb_src_lookup),
                sl_decision.nat.rewrite_dst_port.unwrap_or(hdr.src_port),
            )
        } else if let Some((_, companion)) = &forward_companion {
            (
                companion.decision.nat.rewrite_dst.unwrap_or(emb_src_lookup),
                companion.decision.nat.rewrite_dst_port.unwrap_or(hdr.src_port),
            )
        } else if let Some(rev_key) = &canonical_reverse {
            (rev_key.src_ip, rev_key.src_port)
        } else {
            let rev_key = resolved.key.as_ref(query_key);
            (rev_key.src_ip, rev_key.src_port)
        }
    } else {
        (emb_src_lookup, hdr.src_port)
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
                    .unwrap_or(emb_src_lookup);
                match &derived_forward_key {
                    Some(fwd_key) => domain_scoped_fallback_resolution(ctx, fwd_key, None, target),
                    None => embedded_icmp_quoted_reply_resolution(
                        ctx,
                        &shared_reverse_key,
                        target,
                        now_ns,
                    ),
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
            embedded_icmp_quoted_reply_resolution(ctx, &shared_reverse_key, original_src, now_ns)
        };
        (resolution, None, resolved.lookup.metadata)
    } else if sl_is_reverse && !via_reply_key {
        (
            embedded_icmp_quoted_reply_resolution(ctx, &shared_reverse_key, emb_src_lookup, now_ns),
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
            emb_src_lookup,
            now_ns,
        );
        (
            resolution,
            (!quoted_is_reply).then_some(reply_reverse).flatten(),
            resolved.lookup.metadata,
        )
    };
    // #14628 / #19316: hand the FORWARD decision to the outbound-SNAT builders.
    // For a non-owner pure-DNAT66 reply hit (`reply_dnat_only && !sl_is_reverse`),
    // flip the forward DNAT decision into the reverse-half shape so
    // `build_nat_reversed_icmp_error_v6` rewrites outer dst + embedded
    // src:port to `(S, sp)` while keeping outer src untouched (`had_dst_nat=false`),
    // identical to the owner worker.
    let match_nat = if outbound_snat {
        match &forward_companion {
            Some((_, companion)) => companion.decision.nat,
            None => sl_decision.nat,
        }
    } else if reply_dnat_only && !sl_is_reverse {
        sl_decision
            .nat
            .reverse(hdr.dst, emb_src_lookup, hdr.dst_port, hdr.src_port)
    } else {
        sl_decision.nat
    };
    // #14665 / #19316: on an outbound-SNAT (reply-quote) match, carry the
    // server-side destination tuple (`rewrite_dst`/`rewrite_dst_port` when
    // composed with DNAT66, else the forward destination).
    let (original_dst, original_dst_port) = if outbound_snat {
        let fallback_dst = match &forward_companion {
            Some((forward_key, _)) => (forward_key.dst_ip, forward_key.dst_port),
            None => (IpAddr::V6(hdr.src_wire), hdr.src_port),
        };
        (
            match_nat.rewrite_dst.unwrap_or(fallback_dst.0),
            match_nat.rewrite_dst_port.unwrap_or(fallback_dst.1),
        )
    } else {
        // Plain (non-forward-NAT) match: nothing to un-DNAT, so the
        // embedded dst is preserved unchanged (#3112 no-op).
        (hdr.dst, hdr.dst_port)
    };
    // #10671: `quoted_is_reply` (above) already names the direction: a
    // reply-key hit on a forward entry, or an as-is hit on a reverse
    // entry, quotes the session's reply. Inbound errors must arrive from
    // the far-side (egress) zone; outbound ones from the near-side
    // (ingress) zone.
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
