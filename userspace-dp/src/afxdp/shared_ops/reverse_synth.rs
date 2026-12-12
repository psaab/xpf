use super::*;

pub(in crate::afxdp) fn build_reverse_session_from_forward_match(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    forward_match: ForwardSessionMatch,
    now_secs: u64,
    ha_startup_grace_until_secs: u64,
) -> SessionLookup {
    // #10312: an RI-native forward stores its ingress routing domain on the
    // key. Use that domain for the reply target, not the PBR installing table:
    // PBR is directional, while the reply must find the original client in
    // the client's native instance.
    let table_context = crate::afxdp::forwarding::native_route_table_for_flow_target(
        forwarding,
        forward_match.key.routing_domain,
        forward_match.metadata.ingress_ifindex as i32,
        forward_match.metadata.ingress_vlan_id,
        None,
        forward_match.key.src_ip,
    );
    let (table, install_table_domain, install_table_check, table_unresolvable) = match table_context
    {
        crate::afxdp::forwarding::NativeRouteTable::Default => (None, 0, 0, false),
        crate::afxdp::forwarding::NativeRouteTable::Table {
            table,
            domain,
            check,
        } => (Some(table), domain, check, false),
        crate::afxdp::forwarding::NativeRouteTable::Unresolvable { domain } => {
            (None, domain, 0, true)
        }
    };
    let mut lookup = build_reverse_session_from_forward_match_in_table(
        forwarding,
        ha_state,
        dynamic_neighbors,
        forward_match,
        now_secs,
        ha_startup_grace_until_secs,
        table.as_deref(),
    );
    if table_unresolvable {
        lookup.decision.resolution = crate::afxdp::forwarding::table_unavailable_resolution();
    }
    // `_in_table` stays zero-stamped because it resolves in whatever table its
    // caller names; each caller stamps that table's identity. This native-RI
    // wrapper stamps its derived identity and the TUN-origin builders stamp
    // their tunnel instance's (#12503), so both carry it into later session
    // re-resolves.
    lookup.decision.install_table_domain = install_table_domain;
    lookup.decision.install_table_check = install_table_check;
    lookup
}

/// Table-scoped twin of `build_reverse_session_from_forward_match` (#10038
/// item 6): threads `table` into the reply-target resolution. `None`
/// preserves default-instance behavior while the untabled wrapper performs
/// native-RI derivation (#10312).
/// #16217 (FZDiag35): distinguishes the two synthesis callers.
/// The LIVE reverse install (`install_reverse_session_from_forward_match`,
/// worker poll path) builds its forward match from a locally-observed
/// session lookup: the match's stored owner is this node's seed-time
/// LAN-member RG — the stamp the failover arms must judge. The SYNCED
/// synthesis (`synthesized_synced_reverse_entry*`, coordinator prewarm /
/// import repair) constructs its `ForwardSessionMatch` synthetically
/// from a peer-imported `SyncedSessionEntry`: there is no local forward
/// observation, and the companion's owner is the reply-egress owner
/// THIS node derives from its own FIB (the #7209/#12086 filing +
/// empty-table-NoRoute semantics the ha_tests cells pin: with no
/// forwarding state the companion must carry owner 0, not the
/// peer-supplied forward owner).
///
/// EXPLICIT FLAG, never inferred from `aux.session_id`: the first
/// implementation keyed this off `aux.session_id == 0`, which inverted
/// both populations — local table matches for rows with no stable
/// id carry aux id 0, so
/// live hits fell back to the reply-resolution derivation (stamp=2,
/// the bug this leg exists to fix); shared-map matches carry the
/// peer's nonzero session id, so they were stamped with the PEER's
/// forward owner instead of this node's own derivation. The flag is
/// set at exactly one construction site
/// (`synthesized_synced_reverse_entry_in_table`); every lookup-built
/// match carries `false`.
/// FAIL-CLOSED DIRECTION: a match whose provenance was somehow lost
/// defaults to `false` at struct construction only via an explicit
/// literal — there is no `Default` for `ForwardSessionMatch`, so a
/// new construction site must state its provenance to compile.
fn forward_match_is_synced_reverse_synthesis(forward_match: &ForwardSessionMatch) -> bool {
    forward_match.synced_synthesis
}
pub(in crate::afxdp) fn build_reverse_session_from_forward_match_in_table(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    forward_match: ForwardSessionMatch,
    now_secs: u64,
    ha_startup_grace_until_secs: u64,
    table: Option<&str>,
) -> SessionLookup {
    let reverse_key = reverse_session_key(&forward_match.key, forward_match.decision.nat);
    let forward_is_fabric_redirect =
        forward_match.decision.resolution.disposition == ForwardingDisposition::FabricRedirect;
    let requires_fabric_return = forward_match.metadata.fabric_ingress || forward_is_fabric_redirect;
    let resolution = reverse_resolution_for_session_in_table_gated(
        forwarding,
        ha_state,
        dynamic_neighbors,
        forward_match.key.src_ip,
        forward_match.metadata.ingress_zone,
        requires_fabric_return,
        now_secs,
        forward_match.decision.resolution.tunnel_endpoint_id != 0
            && now_secs <= ha_startup_grace_until_secs,
        table,
        forward_is_fabric_redirect,
        Some(&reverse_key),
    );
    let metadata = SessionMetadata {
    peer_egress_ifindex: None,
    // from where the ORIGINAL flow went — not from where this packet
    // arrived. That is safe only because the caller now revalidates the
    // arrival zone against `metadata.egress_zone` before a match is
    // returned (see `ReverseIngress`), so by the time this runs the two are
    // necessarily equal. Remove that check and this line silently
    // adjudicates a packet in a zone it never arrived in.
    ingress_zone: forward_match.metadata.egress_zone,
    egress_zone: forward_match.metadata.ingress_zone,
    ingress_zone_check: crate::session::zone_vintage_check_for_id(
        &forwarding.zone_id_to_name,
        forward_match.metadata.egress_zone,
    ),
    egress_zone_check: crate::session::zone_vintage_check_for_id(
        &forwarding.zone_id_to_name,
        forward_match.metadata.ingress_zone,
    ),
    // #7917: DELIBERATELY 0, and not to be "fixed" by inheriting
    // `forward_match.metadata.ingress_ifindex`.
    //
    // A synthesized reverse companion must not take the forward
    // direction's ingress identity: the forward flow's ingress is a
    // PREDICTION of where a reply will arrive, not an OBSERVATION of where
    // it did. 0 means "unobserved", which is truthful; inheriting would
    // make the row confidently wrong, which #6928 refused on the grounds
    // that a wrong interface is strictly worse than none.
    //
    // #7169 was filed listing this zero as part of the defect. It is not.
    // The defect was that nothing checked the ARRIVAL against the session
    // being synthesized, which is a different repair — and the tempting one
    // makes the record worse while leaving the hole open.
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: (forward_match.metadata.ingress_ifindex != 0)
        .then_some(forward_match.metadata.ingress_vlan_id),
    // #16217 (FZDiag35): stamp the FORWARD flow's owner, not the
    // reply-egress row's RG. The old derivation
    // (`owner_rg_for_resolution(reply resolution)`) read the RETH
    // row's RG2 for split-RG rows (LAN owner RG1, WAN/reth RG2
    // stays active on both nodes), so a reverse row whose LAN
    // owner departed kept a stamp naming a surviving RG and every
    // departed-owner supersession/conversion arm judged it
    // locally owned forever (live fw0 stamp=2 reverse rows TX'd
    // WAN replies out the departed member after RG1 failover).
    // The forward match's stored owner is the seed-time owner of
    // the client-side (LAN-member) RG — the field every
    // failover arm must judge. The retained wording below is the
    // stale pre-fix rationale kept for archaeology: owner used to
    // be derived from the reply resolution so failback
    // repointing followed the current client-side egress owner;
    // the activation refresh (`collect_refresh_owner_rgs_items`)
    // still re-derives that, so the seed-time stamp here is the
    // failover-correct one.
    // Reverse companions are owned by the RG that currently owns the
    // client-side egress resolution, not necessarily the RG that owned the
    // original forward session. This matters during failback when a second
    // RG comes up later and stale reverse entries must be repointed away
    // from prior FabricRedirect results.
    owner_rg_id: if forward_match_is_synced_reverse_synthesis(&forward_match) {
        owner_rg_for_resolution(forwarding, resolution)
    } else {
        forward_match.metadata.owner_rg_id
    },
    fabric_ingress: forward_match.metadata.fabric_ingress,
    is_reverse: true,
    forward_wire_alias_origin: forward_match.metadata.forward_wire_alias_origin,
    // #4565: inherit the forward session's NAT64 reverse info (original v6
    // src/dst) so a peer-PROMOTED NAT64 session's synthesized reverse
    // companion can translate the server's v4 reply back to IPv6 after
    // failover. `build_nat64_forwarded_frame`'s reverse (v4->v6) branch
    // hard-requires this — without it the frame builder returns None and the
    // reply is dropped. `None` for every non-NAT64 forward session (the
    // forward metadata carries `None`), bit-identical to the prior behavior.
    nat64_reverse: forward_match.metadata.nat64_reverse,
    // #2508: inherit the forward session's per-policy log selection so
    // the reverse companion's close delta carries a consistent gate.
    log_session_init: forward_match.metadata.log_session_init,
    log_session_close: forward_match.metadata.log_session_close,
    // #3056: inherit the admitting policy ID from the forward session so a
    // materialized reverse companion attributes the same policy in its
    // BPF-compat conntrack row.
    policy_id: forward_match.metadata.policy_id,
    // #5153: inherit the forward session's per-application idle timeout so
    // the reverse companion ages on the admitting app's window, not the
    // global timeout. Both halves of one stateful flow share the same
    // application, so the app's `inactivity-timeout` governs either
    // direction. `companion_keeps_alive` (expire.rs) uses the companion's
    // OWN `expires_after_ns` — derived from this field via
    // `session_timeout_ns` — to decide whether to keep the idle-crossed
    // forward half alive; hardcoding `None` here made the reverse
    // companion's window fall back to the global timeout (e.g. 300s),
    // extending a 30s app timeout toward the global one. `None` for every
    // forward session with no per-app override (the forward metadata
    // carries `None`), bit-identical to the prior behavior. Residual of
    // #3227/#3301/#4380.
    inactivity_timeout_ns: forward_match.metadata.inactivity_timeout_ns,
    // #3073: inherit the admitting rule's hit-counter handle from the
    // forward session so a materialized reverse companion's reply traffic
    // counts against the same policy. #3322: inherit the reorder-stable
    // bound handle too so the reply counts against the admitting rule
    // even after a live policy reorder.
    policy_counter_idx: forward_match.metadata.policy_counter_idx,
    policy_counter: forward_match.metadata.policy_counter.clone(),
    nat_scope_ifindex: forward_match.metadata.nat_scope_ifindex, };
    let redirected_resolution =
        redirect_session_resolution_for_metadata(forwarding, resolution, &metadata);
    let redirected_resolution = if redirected_resolution.disposition
        == ForwardingDisposition::FabricRedirect
        && resolution.disposition != ForwardingDisposition::FabricRedirect
    {
        super::forwarding::stamp_fabric_redirect_peer_mtu(
            redirected_resolution,
            forwarding,
            resolution,
            Some(forward_match.key.src_ip),
            Some(dynamic_neighbors),
            false,
        )
    } else {
        redirected_resolution
    };
    let decision = SessionDecision {
        resolution: redirected_resolution,
        nat: forward_match.decision.nat.reverse(
            forward_match.key.src_ip,
            forward_match.key.dst_ip,
            forward_match.key.src_port,
            forward_match.key.dst_port,
        ),
        install_table_domain: 0,
        install_table_check: 0,
    };
    // #18531/#18927: a wire alias's reverse un-NAT can point back at one of
    // the alias's own addresses or ports rather than the canonical mapping.
    // Handoff requires the self-targeting shape plus alias provenance:
    // the imported origin marker propagated to this reverse, or the
    // pre-child-4 destination arm for an unmarked legacy row; the reply
    // belongs to the canonical peer.
    let decision = if reverse_un_nat_targets_itself(&reverse_key, decision.nat, &metadata) {
        SessionDecision {
            resolution: alias_reverse_return_resolution(
                forwarding,
                &metadata,
                metadata.fabric_ingress,
                decision.resolution,
            ),
            ..decision
        }
    } else {
        decision
    };
    SessionLookup {
        aux: SessionLookupAux {
            source_nat_static: forward_match.aux.source_nat_static,
            ..SessionLookupAux::unknown()
        },
        decision,
        metadata,
        forwarding_generation: ForwardingGenerationStamp::default(),
    }
}

pub(in crate::afxdp) fn synthesized_synced_reverse_entry(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    entry: &SyncedSessionEntry,
    now_secs: u64,
) -> Option<SyncedSessionEntry> {
    let table_context = crate::afxdp::forwarding::native_route_table_for_flow_target(
        forwarding,
        entry.key.routing_domain,
        entry.metadata.ingress_ifindex as i32,
        entry.metadata.ingress_vlan_id,
        None,
        entry.key.src_ip,
    );
    let (table, install_table_domain, install_table_check, table_unresolvable) = match table_context
    {
        crate::afxdp::forwarding::NativeRouteTable::Default => (None, 0, 0, false),
        crate::afxdp::forwarding::NativeRouteTable::Table {
            table,
            domain,
            check,
        } => (Some(table), domain, check, false),
        crate::afxdp::forwarding::NativeRouteTable::Unresolvable { domain } => {
            (None, domain, 0, true)
        }
    };
    let mut reverse = synthesized_synced_reverse_entry_in_table(
        forwarding,
        ha_state,
        dynamic_neighbors,
        entry,
        now_secs,
        table.as_deref(),
    )?;
    if table_unresolvable {
        reverse.decision.resolution = crate::afxdp::forwarding::table_unavailable_resolution();
    }
    // `_in_table` stays zero-stamped; each caller stamps the identity of the
    // table it named: this untabled wrapper the native-RI identity, the
    // TUN-origin builders their tunnel instance's (#12503).
    reverse.decision.install_table_domain = install_table_domain;
    reverse.decision.install_table_check = install_table_check;
    Some(reverse)
}
/// Table-scoped twin of `synthesized_synced_reverse_entry` (#10038):
/// the reply-target resolution runs in `table`. `None` preserves
/// default-instance behavior while the untabled wrapper performs native-RI
/// derivation (#10312); explicit table-scoped callers include both the
/// TUN-origin builders and the native-RI wrapper.
pub(in crate::afxdp) fn synthesized_synced_reverse_entry_in_table(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    entry: &SyncedSessionEntry,
    now_secs: u64,
    table: Option<&str>,
) -> Option<SyncedSessionEntry> {
    if entry.metadata.is_reverse {
        return None;
    }
    let reverse_key = reverse_session_key(&entry.key, entry.decision.nat);
    let reverse = build_reverse_session_from_forward_match_in_table(
        forwarding,
        ha_state,
        dynamic_neighbors,
        ForwardSessionMatch {
            key: entry.key.clone(),
            decision: entry.decision,
            metadata: entry.metadata.clone(),
            forwarding_generation: ForwardingGenerationStamp::default(),
            // #17080: deliberate synthesizer — no local entry to
            // snapshot; the SyncedSessionEntry's provenance is carried
            // on the entry itself (source_nat_static below), not aux.
            aux: SessionLookupAux::unknown(),
            synced_synthesis: true,
        },
        now_secs,
        0,
        table,
    );
    let metadata = reverse.metadata;
    Some(SyncedSessionEntry {
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        created_ns: entry.created_ns,
        last_activity_ns: entry.last_activity_ns,
        first_held_ns: entry.first_held_ns,
        expires_after_ns: entry.expires_after_ns,
        seen_rg_epoch: entry.seen_rg_epoch,
        materialized_workers: 0,
        key: reverse_key,
        decision: reverse.decision,
        metadata,
        leak_incarnation: 0,
        // #16880: a primary-liveness frame must renew the HOLD clock of BOTH
        // halves. `upsert_synced_with_origin` consumes `SyncLiveness` (storing
        // `SyncImport`) and re-anchors `first_held_ns`; stamping the companion
        // ordinary `SyncImport` here left the reverse half on its old HOLD
        // anchor. Other forward origins keep the ordinary companion origin.
        origin: if entry.origin == SessionOrigin::SyncLiveness {
            SessionOrigin::SyncLiveness
        } else {
            SessionOrigin::SyncImport
        },
        protocol: entry.protocol,
        tcp_flags: entry.tcp_flags,
        // #2170: the reverse companion inherits the forward entry's install
        // generation so a delete refusal is consistent across both halves.
        generation: entry.generation,
        // #14667/#18718: use the forward's complete stable ID as the
        // companion identity. Truncating its worker namespace let distinct
        // forward incarnations alias; the tuple key distinguishes directions
        // while the shared ID identifies their flow incarnation.
        session_id: entry.session_id,
        // #9412: the reverse half carries the SAME close class as the forward
        // import. With 0, every close-state Update (and the takeover prewarm)
        // re-installed the reverse copy on the established window, and
        // `companion_keeps_alive` then held the closing forward alive with it.
        tcp_close_class: entry.tcp_close_class,
        tcp_handshake_state: entry.tcp_handshake_state,
        rev_packets: entry.rev_packets,
        fwd_packets: entry.fwd_packets,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
        source_nat_static: entry.source_nat_static,
    })
}

/// #10312: the reverse resolution plus the native installing-table identity
/// derived from the original forward ingress. PBR's installing table is
/// deliberately ignored here: a PBR term is directional, while the reply
/// target belongs to the forward ingress interface's native routing instance.
pub(in crate::afxdp) struct ReverseSessionResolution {
    pub(in crate::afxdp) resolution: ForwardingResolution,
    pub(in crate::afxdp) install_table: Option<String>,
    pub(in crate::afxdp) install_table_domain: u32,
    pub(in crate::afxdp) install_table_check: u32,
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn reverse_resolution_for_flow(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    flow: &SessionFlow,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    ingress_zone: u32,
    fabric_ingress: bool,
    now_secs: u64,
    allow_unseeded_tunnel_local: bool,
    flow_key: Option<&SessionKey>,
) -> ReverseSessionResolution {
    let table_context = crate::afxdp::forwarding::native_route_table_for_flow_target(
        forwarding,
        flow.forward_key.routing_domain,
        ingress_ifindex,
        ingress_vlan_id,
        fabric_ingress.then_some(ingress_zone),
        flow.src_ip,
    );
    let (install_table, install_table_domain, install_table_check, table_unresolvable) =
        match table_context {
            crate::afxdp::forwarding::NativeRouteTable::Default => (None, 0, 0, false),
            crate::afxdp::forwarding::NativeRouteTable::Table {
                table,
                domain,
                check,
            } => (Some(table), domain, check, false),
            crate::afxdp::forwarding::NativeRouteTable::Unresolvable { domain } => {
                (None, domain, 0, true)
            }
        };
    let resolution = if table_unresolvable {
        crate::afxdp::forwarding::table_unavailable_resolution()
    } else {
        reverse_resolution_for_session_in_table_gated(
            forwarding,
            ha_state,
            dynamic_neighbors,
            flow.src_ip,
            ingress_zone,
            fabric_ingress,
            now_secs,
            allow_unseeded_tunnel_local,
            install_table.as_deref(),
            false,
            flow_key,
        )
    };
    ReverseSessionResolution {
        resolution,
        install_table,
        install_table_domain,
        install_table_check,
    }
}

pub(in crate::afxdp) fn reverse_resolution_for_session(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    target_ip: IpAddr,
    ingress_zone: u32,
    fabric_ingress: bool,
    now_secs: u64,
    allow_unseeded_tunnel_local: bool,
) -> ForwardingResolution {
    reverse_resolution_for_session_in_table(
        forwarding,
        ha_state,
        dynamic_neighbors,
        target_ip,
        ingress_zone,
        fabric_ingress,
        now_secs,
        allow_unseeded_tunnel_local,
        None,
    )
}
/// #10312: the exact session-miss constructor used by the transit poll path.
/// Keeping the reverse resolution and the reverse decision's installing-table
/// stamp together prevents a caller from resolving in one VRF and storing a
/// zero-stamped decision that later falls back to MAIN.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn reverse_session_decision_for_flow(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    flow: &SessionFlow,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    ingress_zone: u32,
    fabric_ingress: bool,
    now_secs: u64,
    allow_unseeded_tunnel_local: bool,
    nat: NatDecision,
) -> (ReverseSessionResolution, SessionDecision) {
    let reverse_key = if nat.nat64 {
        let dst_v4 = match nat.rewrite_dst {
            Some(IpAddr::V4(v4)) => v4,
            _ => Ipv4Addr::UNSPECIFIED,
        };
        let snat_v4 = match nat.rewrite_src {
            Some(IpAddr::V4(v4)) => v4,
            _ => Ipv4Addr::UNSPECIFIED,
        };
        let rev_proto = match flow.forward_key.protocol {
            PROTO_ICMPV6 => PROTO_ICMP,
            p => p,
        };
        let translated_l4 = nat.rewrite_src_port.unwrap_or(flow.forward_key.src_port);
        let (src_port, dst_port) = if matches!(flow.forward_key.protocol, PROTO_ICMP | PROTO_ICMPV6)
        {
            (translated_l4, flow.forward_key.dst_port)
        } else {
            (flow.forward_key.dst_port, translated_l4)
        };
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: rev_proto,
            src_ip: IpAddr::V4(dst_v4),
            dst_ip: IpAddr::V4(snat_v4),
            src_port,
            dst_port,
            discriminator: Default::default(),
            routing_domain: flow.forward_key.routing_domain,
        }
    } else {
        flow.reverse_key_with_nat(nat)
    };
    let context = reverse_resolution_for_flow(
        forwarding,
        ha_state,
        dynamic_neighbors,
        flow,
        ingress_ifindex,
        ingress_vlan_id,
        ingress_zone,
        fabric_ingress,
        now_secs,
        allow_unseeded_tunnel_local,
        Some(&reverse_key),
    );
    let decision = SessionDecision {
        resolution: context.resolution,
        nat: nat.reverse(
            flow.src_ip,
            flow.dst_ip,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
        ),
        install_table_domain: context.install_table_domain,
        install_table_check: context.install_table_check,
    };
    (context, decision)
}

/// Table-scoped twin of `reverse_resolution_for_session` (#10038 item 6):
/// the reply-target FIB lookup (and the table-scoped local-delivery
/// decision, #3769) runs in `table` instead of the default table, so a
/// VRF reverse resolves against its instance's connected/local view.
/// `None` preserves default-instance behavior. Besides the TUN-origin
/// builders, the native-RI reverse synthesis (#10312) passes `Some`;
/// remaining transit/HA VRF synthesis gaps are out of scope.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn reverse_resolution_for_session_in_table(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    target_ip: IpAddr,
    ingress_zone: u32,
    fabric_ingress: bool,
    now_secs: u64,
    allow_unseeded_tunnel_local: bool,
    table: Option<&str>,
) -> ForwardingResolution {
    reverse_resolution_for_session_in_table_gated(
        forwarding,
        ha_state,
        dynamic_neighbors,
        target_ip,
        ingress_zone,
        fabric_ingress,
        now_secs,
        allow_unseeded_tunnel_local,
        table,
        false,
        None,
    )
}

/// #16217 (FZDiag33 death point B): `forward_is_fabric_redirect`
/// marks a forward match whose stored decision is a FabricRedirect
/// (the client side is fabric-served by the peer). Only for such
/// matches may the non-fabric-ingress arm below convert a
/// peer-owned-LAN reply resolution to FabricRedirect; ordinary
/// reverse synthesis (new-flow install, TUN builders) passes false
/// and stays bit-identical.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn reverse_resolution_for_session_in_table_gated(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    target_ip: IpAddr,
    ingress_zone: u32,
    fabric_ingress: bool,
    now_secs: u64,
    allow_unseeded_tunnel_local: bool,
    table: Option<&str>,
    forward_is_fabric_redirect: bool,
    flow_key: Option<&SessionKey>,
) -> ForwardingResolution {
    let resolved = super::interface_nat_local_resolution(forwarding, target_ip, table)
        .unwrap_or_else(|| {
            // #19215: use the reverse canonical key's per-flow 5-tuple ECMP
            // hash when supplied so reverse synthesis agrees with session-hit
            // revalidation and stored-session re-resolution.
            match (table, flow_key) {
                (Some(table_name), Some(key)) => {
                    super::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
                        forwarding,
                        dynamic_neighbors,
                        target_ip,
                        key,
                        table_name,
                    )
                }
                (None, Some(key)) => {
                    super::forwarding::lookup_forwarding_resolution_with_dynamic_for_flow(
                        forwarding,
                        dynamic_neighbors,
                        target_ip,
                        key,
                    )
                }
                (_, None) => super::forwarding::lookup_forwarding_resolution_in_table_with_dynamic(
                    forwarding,
                    dynamic_neighbors,
                    target_ip,
                    table,
                ),
            }
            .resolution
        });
    let owner_rg_id = owner_rg_for_resolution(forwarding, resolved);
    // #19171 Stage B: peer-owned connected prefixes stay in `connected_v{4,6}`,
    // so `resolved` already selects the peer-owned connected interface (or a
    // more-specific route). The pre-enforce #15958b `rehome_or_retain` call is
    // removed: the fabric-ingress inactive-owner arm below handles the redirect
    // and fails closed to `HAInactive` when no fabric peer is available.
    let dest_rg = super::connected_owner_rg_for_target_in_table(forwarding, target_ip, table);
    let destination_owner = super::DestinationOwner::from_dest_rg(dest_rg, ha_state, now_secs);
    let destination_owner_known_active = matches!(destination_owner, super::DestinationOwner::Active(_));
    // #16217 (FZDiag33 death point B): the adopted-flow twin of the
    // arm above. Post-takeover on the new owner the forward flow was
    // FABRIC-ADOPTED (this node now owns the WAN egress RG), so its
    // server replies arrive on the WAN and must cross the fabric BACK
    // to the LAN owner (the old owner, which still owns the client
    // LAN RG). The reply target (the client) resolves locally to a
    // ForwardCandidate on the LAN egress, but that egress belongs to
    // the peer-owned LAN RG: HA enforcement below demotes it to
    // `HAInactive`, and the session-hit path's converters are
    // anti-loop gated on fabric ingress — the reply packet arrived
    // on the WAN, not the fabric — so nothing ever converts the
    // terminal to `FabricRedirect` and the ACK dies on this node
    // (live: reverse hits counted, zero fabric TX). The forward
    // match's FabricRedirect shape is the proof the client side is
    // fabric-served: when the forward decision is a FabricRedirect
    // AND the connected destination RG for the reply target is
    // known and NOT forwarding-active locally, convert the reply
    // resolution to the fabric redirect for the ingress (LAN) zone
    // instead of keeping the HA terminal. Unknown destination owner
    // (dest_rg == 0) is not peer-ownership and never converts;
    // locally-owned destinations keep the ordinary enforced path.
    // #19171 fold 1/2: only exempt a more-specific route when the HA-enforced
    // resolution itself remains locally forwardable (`ForwardCandidate |
    // MissingNeighbor`). If the more-specific route ALSO egresses an inactive
    // RG (`HAInactive`), never skip the fabric redirect — and never restore an
    // un-enforced `resolved` whose own egress RG is inactive just because the
    // covering connected prefix's RG happens to be active.
    let enforced = enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, resolved);
    let more_specific = dest_rg > 0
        && super::forwarding::more_specific_route_than_connected(forwarding, target_ip, table);
    let more_specific_locally_forwardable = more_specific
        && matches!(
            enforced.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        );
    let stamp_reverse_redirect = |redirect: ForwardingResolution| -> ForwardingResolution {
        if matches!(
            enforced.disposition,
            ForwardingDisposition::HAInactive | ForwardingDisposition::ClusterTerminalHAInactive
        ) {
            return super::forwarding::stamp_fabric_redirect_peer_mtu(
                redirect,
                forwarding,
                enforced,
                Some(target_ip),
                Some(dynamic_neighbors),
                false,
            );
        }
        if let Some(peer_ifindex) = super::forwarding::connected_lpm_ifindex(
            forwarding,
            target_ip,
            table,
            super::forwarding::ConnectedSources::RowsThenLedger,
        ) {
            let synthetic_pre = ForwardingResolution {
                disposition: ForwardingDisposition::ClusterTerminalHAInactive,
                local_ifindex: 0,
                egress_ifindex: 0,
                tx_ifindex: 0,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
                tx_vlan_id: 0,
                source_ifindex: peer_ifindex,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            };
            return super::forwarding::stamp_fabric_redirect_peer_mtu(
                redirect,
                forwarding,
                synthetic_pre,
                Some(target_ip),
                Some(dynamic_neighbors),
                false,
            );
        }
        redirect
    };
    if !fabric_ingress
        && forward_is_fabric_redirect
        && dest_rg > 0
        && !destination_owner_known_active
        && !more_specific_locally_forwardable
        && let Some(redirect) =
            super::forwarding::resolve_zone_encoded_fabric_redirect_by_id(forwarding, ingress_zone)
    {
        return stamp_reverse_redirect(redirect);
    }
    if fabric_ingress
        && owner_rg_id > 0
        && !destination_owner_known_active
        && !matches!(
            ha_state.get(&owner_rg_id),
            Some(group) if group.is_forwarding_active(now_secs)
        )
        && let Some(redirect) =
            super::forwarding::resolve_zone_encoded_fabric_redirect_by_id(forwarding, ingress_zone)
    {
        return stamp_reverse_redirect(redirect);
    }
    if allow_unseeded_tunnel_local
        && enforced.disposition == ForwardingDisposition::HAInactive
        && owner_rg_is_unseeded(forwarding, ha_state, resolved)
    {
        return resolved;
    }
    enforced
}

/// Install, publish and replicate the reverse half R synthesized from a
/// forward NAT match. `tcp_flags` seeds R's state on all three legs (the
/// worker row, the shared row and the sibling `UpsertSynced`). #19175 fold
/// 1: the production resolver passes them WITHOUT the reply's FIN or RST
/// (`session_glue/resolve.rs`): this runs before the packet's authority
/// verdict, so R lands open everywhere and the close is applied afterwards
/// by the Owner replay and published to shared by `replay_owner_hit`.
pub(in crate::afxdp) fn install_reverse_session_from_forward_match(
    sessions: &mut SessionTable,
    session_map: SteeringMap<'_>,
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    _peer_worker_commands: &[Arc<crate::afxdp::WorkerCommandQueue>],
    _worker_commands_by_id: &WorkerCommandQueues,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    reverse_key: &SessionKey,
    forward_match: ForwardSessionMatch,
    now_ns: u64,
    now_secs: u64,
    ha_startup_grace_until_secs: u64,
    protocol: u8,
    tcp_flags: u8,
) -> (SessionLookup, bool) {
    // #16019 fold 3 / #19175 fold 2 (M1): capture the forward identity before
    // the match is consumed so we can seed synthesized R's closing state from
    // an already-closing forward row F.
    let forward_key = forward_match.key.clone();
    let forward_session_id = forward_match.aux.session_id;
    let forward_nat = forward_match.decision.nat;
    let reverse = build_reverse_session_from_forward_match(
        forwarding,
        ha_state,
        dynamic_neighbors,
        forward_match,
        now_secs,
        ha_startup_grace_until_secs,
    );
    let reverse_leak_incarnation = crate::afxdp::session_glue::leak_incarnation_for_session(
        forwarding,
        reverse.decision,
        reverse_key.dst_ip,
    )
    .unwrap_or(0);
    // #1861 §5.4: the synthesized decision is returned EVEN when the
    // install fails (max_sessions) so the reply keeps forwarding — but
    // the caller must know the outcome: `created` telemetry and the
    // flow-cache eligibility gate both key off it. Caching a decision
    // with no backing session would suppress this repair until cache
    // invalidation (Codex #1861 r1 C1).
    let installed = sessions
        .install_with_protocol_with_origin_and_source_nat_with_session_id(
            reverse_key.clone(),
            reverse.decision,
            reverse.metadata.clone(),
            SessionOrigin::ReverseFlow,
            now_ns,
            protocol,
            tcp_flags,
            None,
            forward_session_id,
        );
    if installed {
        // #19175 fold 2 (M1): when the matched forward row `F` is already
        // closing (e.g., `R` crossed its strict idle deadline while `F` was
        // `CLOSING`), seed `R` with `F`'s mirrored closing state before
        // publishing/replicating and before the Owner replay runs. A server
        // FIN|ACK then transitions both halves cleanly to `TIME_WAIT` instead
        // of leaving `R=CLOSING` / `F=TIME_WAIT`.
        if protocol == PROTO_TCP {
            let carried_from_forward = if sessions.entry_with_origin(&forward_key).is_some() {
                sessions.companion_close_progress_from_forward(
                    &forward_key,
                    forward_session_id,
                    forward_nat,
                )
            } else {
                shared_sessions.with_entry(&forward_key, |entry| {
                    let f = entry?;
                    if f.decision.nat != forward_nat {
                        return None;
                    }
                    if forward_session_id != 0
                        && f.session_id != 0
                        && f.session_id != forward_session_id
                    {
                        return None;
                    }
                    match crate::session::TcpCloseClass::from_wire(f.tcp_close_class)? {
                        crate::session::TcpCloseClass::Reset => {
                            Some(crate::session::CarriedCloseProgress {
                                reset: true,
                                fin_own: false,
                                fin_peer: false,
                            })
                        }
                        crate::session::TcpCloseClass::TimeWait => {
                            Some(crate::session::CarriedCloseProgress {
                                reset: false,
                                fin_own: true,
                                fin_peer: true,
                            })
                        }
                        crate::session::TcpCloseClass::Closing => {
                            Some(crate::session::CarriedCloseProgress {
                                reset: false,
                                fin_own: false,
                                fin_peer: false,
                            })
                        }
                    }
                })
            };
            if let Some(carried) = carried_from_forward {
                sessions.carry_close_progress(reverse_key, carried, now_ns);
            }
        }
        sessions.set_source_nat_static(reverse_key, reverse.aux.source_nat_static);
        if reverse_leak_incarnation != 0 {
            sessions.stamp_leak_incarnation(reverse_key, reverse_leak_incarnation);
        }
        // #1789: count failed reverse-install publishes (was `let _ =`).
        // No binding context in this shared-ops path — shared counter.
        if publish_live_session_entry(session_map, reverse_key, reverse.decision.nat, true).is_err()
        {
            SESSION_PUBLISH_ERRORS_SHARED.fetch_add(1, Ordering::Relaxed);
        }
        let (
            rev_created_ns,
            rev_last_activity_ns,
            rev_first_held_ns,
            rev_expires_after_ns,
            rev_seen_rg_epoch,
            rev_materialized_workers,
        ) = sessions.synced_lifecycle_for(reverse_key);
        let reverse_entry = SyncedSessionEntry {
            sibling_last_seen_ns: 0,
            last_served_ns: 0,
            created_ns: rev_created_ns,
            last_activity_ns: rev_last_activity_ns,
            first_held_ns: rev_first_held_ns,
            expires_after_ns: rev_expires_after_ns,
            seen_rg_epoch: rev_seen_rg_epoch,
            materialized_workers: rev_materialized_workers,
            key: reverse_key.clone(),
        decision: reverse.decision,
        metadata: reverse.metadata.clone(),
        leak_incarnation: reverse_leak_incarnation,
        origin: SessionOrigin::ReverseFlow,
        protocol,
        tcp_flags,
        // Local reverse-flow learning: no peer install generation (#2170).
        generation: 0,
        // #14667/#18718: preserve the matched forward's complete session
        // identity. A worker-local allocation would lose the owner's
        // namespace and fail the shared reverse-incarnation guard.
        session_id: sessions.session_id_for(reverse_key),
        tcp_close_class: sessions.close_class_wire_for(reverse_key), tcp_handshake_state: sessions.handshake_state_wire_for(reverse_key), rev_packets: sessions.rev_packets_for(&crate::session::reverse_session_key(reverse_key, reverse.decision.nat)), fwd_packets: sessions.fwd_packets_for(&crate::session::reverse_session_key(reverse_key, reverse.decision.nat)), pptp_call_ids: 0,
        persistent_lease_hold: None,
        source_nat_static: reverse.aux.source_nat_static, };
        publish_shared_session(
            shared_sessions,
            shared_nat_sessions,
            shared_forward_wire_sessions,
            shared_owner_rg_indexes,
            &reverse_entry,
        );
        // #18792 Phase 2: no eager sibling `UpsertSynced` fan-out for
        // lazily synthesized reverse rows.
    }
    (reverse, installed)
}
