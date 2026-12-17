//! #5650: fabric cross-chassis forwarding — link resolution/skip classification,
//! fabric redirect selection (plain + zone-encoded), the #6458 zone-stamp
//! validation gates, and the shared kernel-neighbor-state classifier used by
//! the FIB and tunnel neighbor paths. Pure code-motion split out of
//! `forwarding/mod.rs` (behavior-identical). See
//! `docs/fabric-cross-chassis-fwd.md`. (The HA cluster-peer-return fast path
//! was removed in #6478.)

use super::*;

/// #3771 (M12): count of neighbors skipped because their kernel state string
/// classified as UNKNOWN (empty / `none` / a future or corrupt token) rather
/// than a recognized usable state (`reachable`/`stale`/`delay`/`probe`/
/// `permanent`) or a known-unusable state (`failed`/`incomplete`/`noarp`). The
/// pre-#3771 denylist (`!(contains("failed") || contains("incomplete"))`)
/// treated EVERY unrecognized state as usable, so a `none` / empty / future
/// state with a parseable IP+MAC was installed into the FIB. This diagnostic
/// counter bumps once per skipped unknown-state neighbor per snapshot build; a
/// steadily climbing value signals a version-drifted or corrupt control-plane
/// producer.
pub(in crate::afxdp) static NEIGHBOR_UNKNOWN_STATE_SKIPPED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// #3773 (M13): count of fabric links skipped during a forwarding
/// build/refresh because a value was MALFORMED — `parent_ifindex <= 0`, an
/// unparseable `peer_address`, or a NON-EMPTY local/peer MAC string that failed
/// to parse. Before #3773 each was a bare `continue` with no signal, so an HA
/// cross-chassis fabric link that silently failed to install (and therefore
/// silently did not forward) was invisible. A non-zero — especially a steadily
/// climbing — value is a config/environment fault the operator must fix; the
/// paired `log_fabric_skip_transition` journal line names which fabric and why.
/// Bumps once per malformed fabric per build/refresh pass, in both
/// `populate_fabrics` (snapshot build) and `resolve_fabric_links_from_snapshots`
/// (runtime refresh). Surfaced in status/Prometheus
/// (`xpf_userspace_fabric_link_skipped_malformed_total`).
pub(in crate::afxdp) static FABRIC_LINK_SKIPPED_MALFORMED: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// #3773 (M13): count of fabric links skipped during a forwarding
/// build/refresh because the peer or local MAC could not be resolved YET — an
/// EMPTY MAC field with no neighbor (peer) or interface (local) MAC available.
/// This is the EXPECTED transient of the late-resolution `SyncFabricState` path
/// (`FabricSnapshot.peer_mac` is empty until ARP/NDP resolves the peer). A
/// briefly non-zero value at startup is normal; a PERSISTENTLY non-zero value
/// means a fabric peer is not resolving (peer down, wrong sync IP, L2 broken) —
/// a distinct, non-malformed state per the issue's intent (an unresolved-peer
/// state is fine; a SILENT skip is not). Surfaced in status/Prometheus
/// (`xpf_userspace_fabric_link_unresolved_peer_total`).
pub(in crate::afxdp) static FABRIC_LINK_UNRESOLVED_PEER: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// #3773 (M13): bump the appropriate cumulative counter for a skipped fabric
/// link and return the named `FabricLinkSkip` record (for the ForwardingState
/// skip list + the transition log). Malformed reasons bump
/// `FABRIC_LINK_SKIPPED_MALFORMED`; unresolved-MAC reasons bump
/// `FABRIC_LINK_UNRESOLVED_PEER`.
fn record_fabric_skip(fabric: &crate::FabricSnapshot, reason: FabricSkipReason) -> FabricLinkSkip {
    if reason.is_malformed() {
        FABRIC_LINK_SKIPPED_MALFORMED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    } else {
        FABRIC_LINK_UNRESOLVED_PEER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    FabricLinkSkip {
        name: fabric.name.clone(),
        parent_ifindex: fabric.parent_ifindex,
        reason,
    }
}

/// #3773 (M13): SHARED fabric-link classifier for both build paths
/// (`populate_fabrics` and `resolve_fabric_links_from_snapshots`). Each caller
/// resolves the peer address + local/peer MACs through its own iface/neighbor
/// context, then hands the resolved `Option`s here; this centralizes the
/// skip-vs-install decision AND the counter/record so the two paths cannot
/// drift. Returns the installable `FabricLink` or a counted `FabricLinkSkip`.
/// Checks proceed in the pre-#3773 order (parent → peer address → local MAC →
/// peer MAC) so the FIRST failing reason is reported. An EMPTY MAC field is an
/// UNRESOLVED skip (transient); a NON-EMPTY MAC field that still resolved to
/// `None` is a MALFORMED skip (the string failed to parse).
pub(in crate::afxdp) fn build_fabric_link_or_skip(
    fabric: &crate::FabricSnapshot,
    peer_addr: Option<std::net::IpAddr>,
    local_mac: Option<[u8; 6]>,
    peer_mac: Option<[u8; 6]>,
) -> Result<FabricLink, FabricLinkSkip> {
    if fabric.parent_ifindex <= 0 {
        return Err(record_fabric_skip(
            fabric,
            FabricSkipReason::InvalidParentIfindex,
        ));
    }
    let Some(peer_addr) = peer_addr else {
        return Err(record_fabric_skip(
            fabric,
            FabricSkipReason::UnparseablePeerAddress,
        ));
    };
    let Some(local_mac) = local_mac else {
        let reason = if fabric.local_mac.trim().is_empty() {
            FabricSkipReason::UnresolvedLocalMac
        } else {
            FabricSkipReason::MalformedLocalMac
        };
        return Err(record_fabric_skip(fabric, reason));
    };
    let Some(peer_mac) = peer_mac else {
        let reason = if fabric.peer_mac.trim().is_empty() {
            FabricSkipReason::UnresolvedPeerMac
        } else {
            FabricSkipReason::MalformedPeerMac
        };
        return Err(record_fabric_skip(fabric, reason));
    };
    Ok(FabricLink {
        parent_ifindex: fabric.parent_ifindex,
        overlay_ifindex: fabric.overlay_ifindex,
        peer_addr,
        peer_mac,
        local_mac,
        // #4082: carry the parent carrier/oper state through so the redirect can
        // prefer an UP fabric. An old daemon that omits the wire field defaults
        // to true (fail-open) via `FabricSnapshot::default_true`.
        up: fabric.up,
        link_authenticated: fabric.link_authenticated,
    })
}

/// #3771 (M12): three-way classification of a kernel neighbor state string for
/// FIB installation.
///
/// - `Usable` — a recognized forwarding-usable NUD state; install the entry.
/// - `KnownUnusable` — `failed` / `incomplete` / `noarp`; an expected transient
///   or non-resolved state, skipped silently.
/// - `Unknown` — empty / `none` / a future or corrupt token; skipped AND
///   counted (`NEIGHBOR_UNKNOWN_STATE_SKIPPED`).
///
/// The Go producer (`neighborStateString`, pkg/dataplane/userspace/neighbors.go)
/// joins multiple NUD bits with `|`, so a pipe-joined state is `Usable` only
/// when every token is allowed; any known-unusable token rejects the row and
/// any unrecognized token makes the whole state `Unknown`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::afxdp) enum NeighborStateClass {
    Usable,
    KnownUnusable,
    Unknown,
}

pub(in crate::afxdp) fn classify_neighbor_state(state: &str) -> NeighborStateClass {
    let trimmed = state.trim();
    if trimmed.is_empty() {
        return NeighborStateClass::Unknown;
    }
    let mut saw_known_unusable = false;
    for token in trimmed.split('|') {
        match token.trim().to_ascii_lowercase().as_str() {
            "reachable" | "stale" | "delay" | "probe" | "permanent" => {}
            "failed" | "incomplete" | "noarp" => saw_known_unusable = true,
            // #3771 (M12): an empty / `none` / future / corrupt token is NOT in
            // the allowlist — reject the whole state as Unknown (was silently
            // treated as usable by the pre-fix denylist).
            _ => return NeighborStateClass::Unknown,
        }
    }
    if saw_known_unusable {
        NeighborStateClass::KnownUnusable
    } else {
        NeighborStateClass::Usable
    }
}

/// #3771 (M12): allowlist gate over [`classify_neighbor_state`] — true iff the
/// state is a recognized usable NUD state. Shared by the FIB build
/// (`populate_neighbors`), the runtime snapshot-refresh manager-key computation
/// (`snapshot_refresh.rs`), and the `update_neighbors` control handler
/// (`server/handlers/neighbors.rs`) — all of which
/// must agree on which neighbors are installable so a neighbor the FIB installs
/// is never pruned as a stale manager key (and vice versa).
pub(in crate::afxdp) fn neighbor_state_usable(state: &str) -> bool {
    matches!(classify_neighbor_state(state), NeighborStateClass::Usable)
}

pub(in crate::afxdp) fn ingress_is_fabric(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
) -> bool {
    forwarding.fabrics.iter().any(|fabric| {
        fabric.parent_ifindex == ingress_ifindex || fabric.overlay_ifindex == ingress_ifindex
    })
}

/// True when an Ethernet source carries a synthetic V1 zone or V2 fabric-scope
/// stamp. Ingress eligibility is decided by the caller.
#[inline]
pub(in crate::afxdp) fn is_synthetic_fabric_source_mac(source_mac: &[u8]) -> bool {
    source_mac.starts_with(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC])
        || source_mac.starts_with(&FABRIC_NAT_SCOPE_MAC_PREFIX)
}

/// True when this ingress is a fabric link and the Ethernet source is one of
/// xpf's synthetic V1/V2 stamps. Replies that reflect the source MAC cannot
/// reach the originating client in this case.
#[inline]
pub(in crate::afxdp) fn ingress_has_synthetic_fabric_source(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    frame: &[u8],
) -> bool {
    ingress_is_fabric(forwarding, ingress_ifindex)
        && frame.get(6..12).is_some_and(is_synthetic_fabric_source_mac)
}
/// Returns whether the Ethernet destination is accepted on the observed
/// ingress link. The AF_XDP shim normally receives only frames accepted by
/// the NIC's unicast filter, but promiscuous / bridged / virtual devices can
/// deliver PACKET_OTHERHOST frames too; those must not enter L3 forwarding.
///
/// Group destinations retain normal Ethernet semantics (broadcast and
/// multicast are accepted). Unicast destinations must match the logical
/// ingress interface's source MAC. A fabric parent/overlay uses the fabric
/// link MAC because the overlay is not an egress row in every snapshot.
/// A production AF_XDP ingress always has a configured MAC; if forwarding
/// cannot identify one, fail closed rather than relying on the NIC filter.
#[inline]
pub(in crate::afxdp) fn ingress_destination_mac_accepted(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
    frame: &[u8],
) -> bool {
    let logical_ifindex =
        resolve_ingress_logical_ifindex(forwarding, ingress_ifindex, ingress_vlan_id)
            .unwrap_or(ingress_ifindex);
    ingress_destination_mac_accepted_with_logical(
        forwarding,
        ingress_ifindex,
        logical_ifindex,
        frame,
    )
}

#[inline]
pub(in crate::afxdp) fn ingress_destination_mac_accepted_with_logical(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
    logical_ifindex: i32,
    frame: &[u8],
) -> bool {
    let Some(dst_mac) = frame.get(..6) else {
        return false;
    };
    // I/G bit: broadcast and multicast are delivered to every listener on
    // the link, so they are not PACKET_OTHERHOST unicast frames.
    if dst_mac[0] & 1 != 0 {
        return true;
    }

    let expected_mac = forwarding
        .egress
        .get(&logical_ifindex)
        .map(|egress| egress.src_mac)
        .filter(|mac| *mac != [0; 6])
        .or_else(|| {
            if logical_ifindex != ingress_ifindex {
                forwarding
                    .egress
                    .get(&ingress_ifindex)
                    .map(|egress| egress.src_mac)
                    .filter(|mac| *mac != [0; 6])
            } else {
                None
            }
        })
        .or_else(|| {
            fabric_for_ingress(forwarding, ingress_ifindex)
                .map(|fabric| fabric.local_mac)
                .filter(|mac| *mac != [0; 6])
        });

    if let Some(expected) = expected_mac
        && dst_mac == expected
    {
        return true;
    }
    if let Some(vmacs) = forwarding.parity.vrrp_vmacs_for_logical(logical_ifindex)
        && vmacs.contains(dst_mac)
    {
        return true;
    }
    false
}
/// Whether an ingress frame is an L2 group delivery carrying a unicast IP
/// destination. This is distinct from `ingress_destination_mac_accepted`:
/// group MACs are accepted at the pre-L3 boundary for ARP, multicast, and
/// local delivery, but Linux does not route `PACKET_BROADCAST` /
/// `PACKET_MULTICAST` unicast-IP frames. Transit callers use this after route
/// adjudication and before forwarding or fabric redirection.
#[inline]
pub(in crate::afxdp) fn ingress_l2_group_unicast_ip(
    forwarding: &ForwardingState,
    frame: &[u8],
    ingress_meta: UserspaceDpMeta,
) -> bool {
    let logical_ifindex = super::resolve_ingress_logical_ifindex(
        forwarding,
        ingress_meta.ingress_ifindex as i32,
        ingress_meta.ingress_vlan_id,
    )
    .unwrap_or(ingress_meta.ingress_ifindex as i32);
    ingress_l2_group_unicast_ip_with_logical(forwarding, frame, ingress_meta, logical_ifindex)
}

#[inline]
pub(in crate::afxdp) fn ingress_l2_group_unicast_ip_with_logical(
    forwarding: &ForwardingState,
    frame: &[u8],
    ingress_meta: UserspaceDpMeta,
    logical_ifindex: i32,
) -> bool {
    let Some(dst_mac) = frame
        .get(..6)
        .and_then(|dst| <&[u8; 6]>::try_from(dst).ok())
    else {
        return false;
    };
    if !crate::afxdp::frame::l2_dst_is_group_or_broadcast(dst_mac) {
        return false;
    }
    let Some(dst_ip) =
        crate::afxdp::frame::parse_packet_destination_from_frame(frame, ingress_meta)
    else {
        return false;
    };
    match dst_ip {
        IpAddr::V4(dst) => {
            // #14654/#19587: a directed broadcast is only this property in the
            // ingress routing domain of the resolved logical interface (including
            // QinQ logical units); the same address may be a unicast host in
            // another domain sharing the egress segment.
            let domain =
                super::ingress_routing_domain_with_logical(forwarding, logical_ifindex, None);
            !dst.is_unspecified()
                && !dst.is_multicast()
                && !dst.is_broadcast()
                && !forwarding
                    .connected_v4_directed_broadcasts
                    .contains(&(domain, dst))
        }
        IpAddr::V6(dst) => !dst.is_unspecified() && !dst.is_multicast(),
    }
}

/// #6458: the fabric link whose parent OR overlay ifindex is
/// `ingress_ifindex`, or `None` when the ingress is not a fabric. Single
/// source of truth for the parent-or-overlay match so the identity check
/// below and [`ingress_is_fabric`] cannot drift.
pub(in crate::afxdp) fn fabric_for_ingress(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
) -> Option<&FabricLink> {
    forwarding.fabrics.iter().find(|fabric| {
        fabric.parent_ifindex == ingress_ifindex || fabric.overlay_ifindex == ingress_ifindex
    })
}

/// #6458: validate a zone-encoded fabric-ingress stamp against the fabric
/// link identity and live RG ownership. A stamped frame claims "this
/// packet ingressed the PEER in zone `zone_id`, and the peer punted it
/// here" — an L2-adjacent host on the fabric segment can forge the magic
/// bytes and compute any configured zone's `StableZoneID` offline, so the
/// stamp is honored only when the frame ALSO looks like something the
/// peer actually sent:
///
/// - **V1a — unicast to our fabric link.** The frame's destination MAC
///   must equal the matched fabric link's `local_mac`. The legitimate
///   sender always redirects to the peer's fabric MAC
///   (`resolve_fabric_redirect_from_list` sets
///   `neighbor_mac = fabric.peer_mac`; on the IPVLAN fabric the peer's
///   neighbor MAC is the same MAC the receiver reports as `local_mac`).
///   This rejects broadcast/multicast sprays and frames addressed to a
///   third party.
/// - **V1b — RG binding.** The claimed zone must have at least one
///   RG-bound member interface (`zone_to_rgs`). At least one bound RG
///   not forwarding-active locally proves a peer punt; when EVERY
///   bound RG is forwarding-active locally the shape is ambiguous
///   per #15916 (see [`FabricStampDisposition`]): stage 9 no longer
///   drops it, and the V2 owner-RG gate decides whether the claimed
///   zone may drive policy. A zone with no RG-bound members
///   (`mgmt`/fxp0, `control`/em0+fab, empty zones) can never be
///   legitimately stamped, which kills the host-inbound variant's
///   `mgmt` claim.
///
/// What this deliberately does NOT try to stop (unless #16023
/// require-authenticated mode is on): on a SHARED fabric segment with a
/// live RG split, an attacker can clone the exact stamp shape of a
/// currently-legitimate punt (remote-RG zone, unicast dst) —
/// indistinguishable from the real thing at L2. That residual is closed
/// only by a direct-attached or MACsec fabric; see
/// `docs/fabric-cross-chassis-fwd.md` (#6458 section). With
/// `require_authenticated_fabric_stamps` the V0 gate below drops stamps
/// on links not attested link-authenticated, so the clone drops as
/// Invalid in both split-RG and all-RGs-local placements.
///
/// Hot-path: runs only for frames that already matched the fabric-ingress
/// + magic + zone-exists gates in
/// `parse_zone_encoded_fabric_ingress_from_frame`. One 6-byte compare, one
/// `zone_to_rgs` hash lookup, and one `ha_state` lookup per bound RG
/// (typically one). No allocation, no atomics.
/// #15916: stage-9 disposition of a zone-encoded fabric stamp.
///
/// - `ProvedPeerPunt` — V1a holds and at least one RG bound to the
///   claimed zone is NOT forwarding-active locally: the peer owns
///   part of the claimed zone, so the stamp shape matches a punt
///   only the peer would send. The claimed zone may drive policy
///   (subject to the V2 owner-RG gate).
/// - `AmbiguousLocalZone` — V1a holds and the zone is RG-bound, but
///   EVERY bound RG is forwarding-active locally. Two byte-identical
///   senders produce this shape: (a) an L2-adjacent forger on the
///   fabric segment, and (b) the legitimate peer in the co-moved
///   placement (all data RGs on the receiver; the peer still holds
///   a reth member of the same zone) that received the frame on
///   its member link and punted it to the owner (#15916). No
///   receiver-only predicate can separate (a) from (b), so the
///   frame is NOT dropped at stage 9; instead the claimed zone is
///   withheld from every policy/NAT/host-inbound consumer until
///   the V2 owner-RG gate proves the packet's own resolution is
///   locally owned. Session hits keep their recorded authority,
///   exactly as for a proved punt. This widens the documented
///   shared-segment clone residual from "live RG split" to "any
///   placement": a forger whose packet resolves to a locally-owned
///   egress receives the same adjudication a legitimate co-moved
///   punt receives — the adjudication the flow would receive had
///   it ingressed locally in that zone. Direct-attached or MACsec
///   fabric remains the closure (see `docs/fabric-cross-chassis-fwd.md`).
/// - `Invalid` — not a fabric ingress, wrong destination MAC, or a
///   zone with no RG-bound members. Terminal drop at stage 9.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum FabricStampDisposition {
    ProvedPeerPunt,
    AmbiguousLocalZone,
    Invalid,
}

/// #6458/#15916: classify a zone-encoded fabric-ingress stamp. See
/// [`FabricStampDisposition`] for the three-way contract.
///
/// Hot-path: runs only for frames that already matched the
/// fabric-ingress + magic + zone-exists gates in
/// `parse_zone_encoded_fabric_ingress_from_frame`. One 6-byte compare,
/// one `zone_to_rgs` hash lookup, and one `ha_state` lookup per bound
/// RG (typically one). No allocation, no atomics.
pub(in crate::afxdp) fn zone_encoded_fabric_stamp_disposition(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    frame_dst_mac: &[u8],
    ingress_ifindex: i32,
    zone_id: u32,
) -> FabricStampDisposition {
    let Some(fabric) = fabric_for_ingress(forwarding, ingress_ifindex) else {
        return FabricStampDisposition::Invalid;
    };
    // V1a: the redirect is always unicast to our fabric link's MAC.
    if frame_dst_mac != fabric.local_mac.as_slice() {
        return FabricStampDisposition::Invalid;
    }
    // #16023 V0 (link authentication): when the operator required
    // authenticated stamps, a stamp on a link not attested
    // link-authenticated (MACsec/802.1X) is indistinguishable from a
    // third-speaker clone and is Invalid. Checked before V1b so an
    // unauthenticated link never reaches RG/promotion logic.
    if forwarding.require_authenticated_fabric_stamps && !fabric.link_authenticated {
        return FabricStampDisposition::Invalid;
    }
    // V1b: the claimed zone must be RG-bound. An absent/empty entry
    // means the zone has no RG-bound members and can never be
    // legitimately stamped.
    match forwarding.zone_to_rgs.get(&zone_id) {
        Some(rgs) if !rgs.is_empty() => {
            if rgs.iter().all(|rg| {
                ha_state
                    .get(rg)
                    .is_some_and(|group| group.is_forwarding_active(now_secs))
            }) {
                FabricStampDisposition::AmbiguousLocalZone
            } else {
                FabricStampDisposition::ProvedPeerPunt
            }
        }
        _ => FabricStampDisposition::Invalid,
    }
}

/// #6458 compatibility wrapper: true only for a proved peer punt.
/// Callers that must distinguish the #15916 ambiguous shape match on
/// [`FabricStampDisposition`] instead.
pub(in crate::afxdp) fn zone_encoded_fabric_stamp_valid(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    frame_dst_mac: &[u8],
    ingress_ifindex: i32,
    zone_id: u32,
) -> bool {
    zone_encoded_fabric_stamp_disposition(
        forwarding,
        ha_state,
        now_secs,
        frame_dst_mac,
        ingress_ifindex,
        zone_id,
    ) == FabricStampDisposition::ProvedPeerPunt
}

/// #6458: V2 owner binding for the session-MISS zone-pair computation. A
/// (V1-validated) zone-encoded stamp drives NEW-flow policy / NAT scope /
/// host-inbound evaluation only when the packet's resolved owner RG is
/// forwarding-active LOCALLY — the peer punts a new flow to us only
/// because WE own its egress RG (split-RG active/active or an asymmetric
/// failover window). On a single-primary backup nothing is locally
/// active, so every stamp degrades to the fabric interface's own zone
/// (default-deny) there. The resolution's owner RG is identical before
/// and after `finalize_new_flow_ha_resolution` for a fabric-ingress
/// packet, so gating here at the zone-pair site covers the final
/// resolution.
#[inline]
pub(in crate::afxdp) fn gate_fabric_zone_override_on_owner_rg(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    ingress_zone_override: Option<u32>,
    resolution: ForwardingResolution,
) -> Option<u32> {
    let zone = ingress_zone_override?;
    let owner_rg = owner_rg_for_resolution(forwarding, resolution);
    if owner_rg > 0
        && ha_state
            .get(&owner_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
    {
        Some(zone)
    } else {
        None
    }
}

/// #15916: promote an ambiguous stamp's claimed zone to an
/// adjudicated override iff the packet's own resolution proves
/// local ownership — the same V2 owner-RG predicate that gates a
/// proved punt (`gate_fabric_zone_override_on_owner_rg`), applied
/// to the withheld zone. Returns `None` (zone stays withheld, the
/// fabric interface's own zone governs) when the owner RG is not
/// forwarding-active locally, is RG 0, or there is no ambiguous
/// claim. This is the ONLY promotion path for ambiguous stamps;
/// every consumer must gate through here (or through
/// `gate_fabric_zone_override_on_owner_rg` on an override this
/// helper produced) before the claimed zone may drive policy.
#[inline]
pub(in crate::afxdp) fn promote_ambiguous_fabric_zone(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    ambiguous_zone: Option<u32>,
    resolution: ForwardingResolution,
) -> Option<u32> {
    gate_fabric_zone_override_on_owner_rg(
        forwarding,
        ha_state,
        now_secs,
        ambiguous_zone,
        resolution,
    )
}

/// #6458 (review fold): owner RG of a LOCAL (firewall-owned) address —
/// the redundancy group of the egress interface whose primary address
/// matches, 0 when no RG-bound interface owns it. Used by the IKE
/// host-inbound variant of the V2 owner binding: a stamped zone may drive
/// host-inbound admission for an address only when THAT address's RG is
/// forwarding-active locally (on a single-primary backup no local address
/// is locally active, so every stamped host-inbound admission degrades to
/// the fabric interface's own zone — default-deny).
pub(in crate::afxdp) fn owner_rg_for_local_address(
    forwarding: &ForwardingState,
    ip: IpAddr,
) -> i32 {
    forwarding
        .egress
        .values()
        .find(|iface| match ip {
            IpAddr::V4(v4) => iface.primary_v4 == Some(v4),
            IpAddr::V6(v6) => iface.primary_v6 == Some(v6),
        })
        .map(|iface| iface.redundancy_group.max(0))
        .unwrap_or_default()
}

/// #6458 (review fold): V2 owner binding for HOST-DESTINED packets (the
/// Stage-11 IKE host-inbound gate). Mirrors
/// [`gate_fabric_zone_override_on_owner_rg`] but resolves the owner RG
/// from the packet's local destination address instead of a forwarding
/// resolution — a stamped zone drives host-inbound admission only when
/// the destination address's owner RG is forwarding-active LOCALLY. A
/// forged stamp to a backup's reth address (owner RG primary on the peer)
/// is stripped, so the fabric interface's own zone governs (default-deny)
/// and a forged NEW IKE initiation is denied instead of seeding the
/// #6471 live-exchange table.
#[inline]
pub(in crate::afxdp) fn gate_fabric_zone_override_on_local_owner_rg(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    ingress_zone_override: Option<u32>,
    dst_ip: IpAddr,
) -> Option<u32> {
    let zone = ingress_zone_override?;
    let owner_rg = owner_rg_for_local_address(forwarding, dst_ip);
    if owner_rg > 0
        && ha_state
            .get(&owner_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
    {
        Some(zone)
    } else {
        None
    }
}

pub(in crate::afxdp) fn ingress_is_fabric_overlay(
    forwarding: &ForwardingState,
    ingress_ifindex: i32,
) -> bool {
    forwarding
        .fabrics
        .iter()
        .any(|fabric| fabric.overlay_ifindex == ingress_ifindex)
}

pub(in crate::afxdp) fn resolve_fabric_links_from_snapshots(
    snapshots: &[crate::FabricSnapshot],
    egress: &FastMap<i32, EgressInterface>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) -> (Vec<FabricLink>, Vec<FabricLinkSkip>) {
    let mut out = Vec::with_capacity(snapshots.len());
    let mut skips = Vec::new();
    for fabric in snapshots {
        // Resolve the same inputs the pre-#3773 code did, then classify /
        // count the skip-vs-install decision through the shared helper so this
        // runtime-refresh path and `populate_fabrics` cannot diverge (#3773
        // M13). The peer-MAC neighbor lookup keys on the parsed peer address,
        // so it is gated on a successful parse; an unparseable address is
        // reported as `UnparseablePeerAddress` regardless of the MAC fields.
        let peer_addr = fabric.peer_address.parse::<IpAddr>().ok();
        let local_mac = parse_mac(&fabric.local_mac)
            .or_else(|| egress.get(&fabric.parent_ifindex).map(|e| e.src_mac));
        let peer_mac = peer_addr.and_then(|addr| {
            parse_mac(&fabric.peer_mac).or_else(|| {
                // #19489: when the Go daemon pinned this peer's MAC and sent
                // an empty peer_mac (fail-closed because the pinned MAC was
                // not resolved), never fall back to unpinned dynamic_neighbors.
                if fabric.peer_mac_pinned {
                    return None;
                }
                dynamic_neighbors
                    .get(&(fabric.overlay_ifindex, addr))
                    .or_else(|| dynamic_neighbors.get(&(fabric.parent_ifindex, addr)))
                    .map(|e| e.mac)
            })
        });
        match build_fabric_link_or_skip(fabric, peer_addr, local_mac, peer_mac) {
            Ok(link) => out.push(link),
            Err(skip) => skips.push(skip),
        }
    }
    (out, skips)
}

/// #5686: an already-resolved `FabricLink` is SUPERSEDED when the incoming
/// fabric snapshots still configure its parent interface but now name a
/// DIFFERENT peer address — a same-parent peer REPLACEMENT. Such a stale link
/// must never be preserved across a snapshot/refresh merge: until the
/// replacement peer resolves (its neighbor MAC is learned), redirecting fabric
/// traffic to the OLD peer would send it to a peer that is no longer current
/// (the M01 stale-fabric-peer window). Dropping the old link makes
/// `resolve_fabric_redirect` return `None` for that parent during the
/// resolution window, so a synced-session packet takes its normal non-fabric
/// disposition (safe) instead of a wrong-peer redirect.
///
/// Only a same-parent, different-and-parseable peer address supersedes:
/// - A snapshot that still names the SAME peer (the steady-state periodic
///   `SyncFabricState` refresh) is NOT a supersession — the working link is
///   preserved unchanged.
/// - A snapshot that OMITS the parent entirely (fabric removed, not replaced)
///   is NOT a supersession — link teardown is a separate concern, and the
///   existing preserve-across-unresolved-refresh behavior is kept.
/// - An UNPARSEABLE replacement address is ignored: the malformed new link
///   cannot resolve anyway, so it is not yet a valid replacement to gate on.
pub(in crate::afxdp) fn fabric_link_superseded_by_snapshots(
    old: &FabricLink,
    snapshots: &[crate::FabricSnapshot],
) -> bool {
    snapshots.iter().any(|snap| {
        snap.parent_ifindex == old.parent_ifindex
            && snap
                .peer_address
                .parse::<IpAddr>()
                .map(|addr| addr != old.peer_addr)
                .unwrap_or(false)
    })
}

/// #16023: re-stamp `link_authenticated` on a preserved fabric set from the
/// incoming snapshots (parent_ifindex-keyed; absent row = revoked = false).
/// Shared by the snapshot-refresh preserve/merge and the fabric-refresh
/// preserve path so a revocation forces false regardless of peer resolution.
/// Returns true when any entry changed.
pub(in crate::afxdp) fn restamp_fabric_link_authentication(
    fabrics: &mut [FabricLink],
    snapshots: &[crate::FabricSnapshot],
) -> bool {
    let mut changed = false;
    for link in fabrics {
        let want = snapshots
            .iter()
            .find(|snap| snap.parent_ifindex == link.parent_ifindex)
            .map(|snap| snap.link_authenticated)
            .unwrap_or(false);
        if link.link_authenticated != want {
            changed = true;
        }
        link.link_authenticated = want;
    }
    changed
}

pub(in crate::afxdp) fn resolve_fabric_redirect(
    forwarding: &ForwardingState,
) -> Option<ForwardingResolution> {
    resolve_fabric_redirect_from_list(&forwarding.fabrics)
}

pub(in crate::afxdp) fn resolve_fabric_redirect_from_list(
    fabrics: &[FabricLink],
) -> Option<ForwardingResolution> {
    // #4082: prefer the FIRST fabric whose local parent carrier is UP so a
    // dual-fabric cluster fails the cross-chassis redirect over to fab1 when
    // fab0's parent link goes down. The fabric list arrives in a stable
    // Go-sorted-by-name order (pkg/dataplane/userspace/fabric.go), so both
    // nodes deterministically prefer fab0 while it is up — no hash/round-robin,
    // matching the control-plane `activeConnLocked` fab0-preferred failover.
    // If NO fabric reports up (a stale peer that omits the `up` field defaults
    // every fabric to up=true, so this only triggers on a genuine all-down
    // state), fall back to the first resolvable fabric — fail-open, never worse
    // than the pre-#4082 pin-to-first behavior (a blackhole is no worse than
    // dropping).
    let fabric = fabrics
        .iter()
        .find(|fabric| fabric.parent_ifindex > 0 && fabric.up)
        .or_else(|| fabrics.iter().find(|fabric| fabric.parent_ifindex > 0))
        .copied()?;
    Some(ForwardingResolution {
        disposition: ForwardingDisposition::FabricRedirect,
        local_ifindex: 0,
        egress_ifindex: fabric.parent_ifindex,
        tx_ifindex: fabric.parent_ifindex,
        tunnel_endpoint_id: 0,
        next_hop: Some(fabric.peer_addr),
        neighbor_mac: Some(fabric.peer_mac),
        src_mac: Some(fabric.local_mac),
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    })
}

/// #919/#922: ID-keyed zone-encoded redirect. Avoids the name-string
/// round-trip: every caller already has a u32 zone ID (e.g. from
/// `SessionMetadata.ingress_zone`). #6478: the name-keyed wrapper was
/// removed with the cluster-peer return fast path (its last production
/// caller); tests use this ID-keyed form directly.
pub(in crate::afxdp) fn resolve_zone_encoded_fabric_redirect_by_id(
    forwarding: &ForwardingState,
    zone_id: u32,
) -> Option<ForwardingResolution> {
    let mut resolution = resolve_fabric_redirect(forwarding)?;
    // #3075: the zone id is now a stable name-hash u32, so the synthetic fabric
    // src MAC carries it in TWO bytes — high byte at [4], low byte at [5]
    // (big-endian), where the old u8 scheme hardcoded [4]=0x00. Since #16557
    // the id is a full u32, so those two bytes are its LOW 16 bits; the decode
    // in frame/inspect.rs::parse_zone_encoded_fabric_ingress_from_frame
    // resolves them back to the admitted zone (#18518). The skip-learn check
    // in neighbor_dispatch.rs is prefix-only (`is_synthetic_fabric_source_mac`)
    // and never reads the zone bytes.
    // A reserved-range id is never produced by StableZoneID, so any id != 0 is
    // a real configured zone.
    if zone_id == 0 {
        return None;
    }
    // #16557: the fabric MAC stamp has only two bytes; ids above u16::MAX
    // stamp their low 16 bits. #18518: the receiver resolves them back to the
    // full id (`ForwardingState::zone_id_for_stamp`); a colliding value is
    // an Invalid stamp there (not the #15916 `Ambiguous` disposition), never a
    // guess between the receiver's admitted zones.
    let [_, _, hi, lo] = zone_id.to_be_bytes();
    resolution.src_mac = Some([0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
    Some(resolution)
}

/// Resolves a fabric redirect using the ingress zone adjudicated for this
/// packet. Routing-domain deployments must have a nonzero zone to stamp;
/// legacy single-table deployments retain the unstamped redirect.
pub(in crate::afxdp) fn resolve_fabric_redirect_for_ingress_zone(
    forwarding: &ForwardingState,
    ingress_zone_id: Option<u32>,
) -> Option<ForwardingResolution> {
    if let Some(zone_id) = ingress_zone_id.filter(|zone_id| *zone_id != 0) {
        return resolve_zone_encoded_fabric_redirect_by_id(forwarding, zone_id);
    }
    if forwarding.has_routing_domains {
        return None;
    }
    resolve_fabric_redirect(forwarding)
}

/// #11337: deterministic 24-bit identity for a peer's configured ingress
/// scope. Names, zone, and routing-instance are shared across HA nodes; Linux
/// ifindexes are not. Collisions are rejected when the forwarding maps build.
pub(in crate::afxdp) fn fabric_nat_scope_stamp_id(
    zone_id: u32,
    ifname: &str,
    routing_instance: &str,
) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
    };
    feed(&zone_id.to_be_bytes());
    feed(&(ifname.len() as u64).to_be_bytes());
    feed(ifname.as_bytes());
    feed(&(routing_instance.len() as u64).to_be_bytes());
    feed(routing_instance.as_bytes());
    let id = hash & 0x00ff_ffff;
    if id == 0 { 1 } else { id }
}

fn resolve_fabric_redirect_with_nat_scope_id(
    forwarding: &ForwardingState,
    zone_id: u32,
    scope_id: u32,
) -> Option<ForwardingResolution> {
    if zone_id == 0 || !(1..=0x00ff_ffff).contains(&scope_id) {
        return None;
    }
    let identity = forwarding.fabric_nat_scope_id_to_identity.get(&scope_id)?;
    if identity.zone_id != zone_id || identity.redundancy_group <= 0 {
        return None;
    }
    let mut resolution = resolve_fabric_redirect(forwarding)?;
    let high = (scope_id >> 16) as u8;
    let middle = (scope_id >> 8) as u8;
    let low = scope_id as u8;
    resolution.src_mac = Some([
        FABRIC_NAT_SCOPE_MAC_PREFIX[0],
        FABRIC_NAT_SCOPE_MAC_PREFIX[1],
        FABRIC_NAT_SCOPE_MAC_PREFIX[2],
        high,
        middle,
        low,
    ]);
    Some(resolution)
}

/// Resolve a punt using the peer-stable ingress identity when it is present
/// and unambiguous. Zone-only stamping remains the fail-closed fallback for
/// identities that cannot be represented or validated as an HA member.
pub(in crate::afxdp) fn resolve_fabric_redirect_for_ingress_identity(
    forwarding: &ForwardingState,
    ingress_zone_id: Option<u32>,
    ingress_scope_ifindex: Option<i32>,
) -> Option<ForwardingResolution> {
    if let (Some(zone_id), Some(ifindex)) = (
        ingress_zone_id.filter(|zone_id| *zone_id != 0),
        ingress_scope_ifindex,
    ) && let Some(scope_id) = forwarding.ifindex_to_fabric_nat_scope_id.get(&ifindex)
        && let Some(redirect) =
            resolve_fabric_redirect_with_nat_scope_id(forwarding, zone_id, *scope_id)
    {
        return Some(redirect);
    }
    resolve_fabric_redirect_for_ingress_zone(forwarding, ingress_zone_id)
}

/// A previously validated V2 stamp can be preserved when an admitted packet
/// is redirected again. The caller has already applied the receive-side V1
/// identity and RG checks before reaching the forward-request path.
pub(in crate::afxdp) fn fabric_nat_scope_stamp_mac_for_zone(
    forwarding: &ForwardingState,
    source_mac: &[u8],
    zone_id: u32,
) -> Option<[u8; 6]> {
    let source_mac: [u8; 6] = source_mac.try_into().ok()?;
    if source_mac[..3] != FABRIC_NAT_SCOPE_MAC_PREFIX {
        return None;
    }
    let scope_id = (u32::from(source_mac[3]) << 16)
        | (u32::from(source_mac[4]) << 8)
        | u32::from(source_mac[5]);
    let identity = forwarding.fabric_nat_scope_id_to_identity.get(&scope_id)?;
    if identity.zone_id == zone_id && identity.redundancy_group > 0 {
        Some(source_mac)
    } else {
        None
    }
}

/// #6458/#15916: is the V2 stamp's exact interface RG NOT
/// forwarding-active locally (peer-owned, or unknown — mirroring
/// the sender-side demote polarity in `forwarding/ha.rs`)? A proved
/// peer punt requires this. The #15916 ambiguous shape (every RG
/// bound to the claimed zone locally active, which includes this
/// identity's RG) is handled by the caller via
/// [`FabricStampDisposition`], not by relaxing this predicate.
pub(in crate::afxdp) fn fabric_nat_scope_identity_is_peer_owned(
    identity: FabricNatScopeIdentity,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
) -> bool {
    identity.redundancy_group > 0
        && !ha_state
            .get(&identity.redundancy_group)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
}

pub(in crate::afxdp) fn redirect_via_fabric_if_needed(
    forwarding: &ForwardingState,
    resolution: ForwardingResolution,
    ingress_ifindex: i32,
    ingress_zone_id: Option<u32>,
) -> ForwardingResolution {
    redirect_via_fabric_if_needed_at(
        forwarding,
        &BTreeMap::new(),
        0,
        resolution,
        ingress_ifindex,
        ingress_zone_id,
    )
}

/// #16216: as `redirect_via_fabric_if_needed`, plus the rescue of a
/// DiscardRoute carrying cluster-terminal provenance (the demotion
/// preserved the FIB's `source_ifindex` stamp; see
/// `discard_route_is_cluster_terminal_peer_owned`). A peer-owned
/// would-be egress means the packet belongs to the peer owner:
/// redirect it across the fabric instead of stranding it as a drop
/// on the split node. Operator discards never carry the stamp and
/// never rescue; fabric ingress never re-redirects.
/// #19236: derive the pre-redirect peer-owned egress MTU summary for a
/// `FabricRedirect` resolution so the redirecting node sizes PMTUD against the
/// real peer-owned egress (plain interface/route MTU, cluster-terminal
/// would-be egress, GRE inner MTU, WireGuard per-peer inner MTU, or NAT64
/// miss) rather than only the jumbo fabric link MTU.
fn derive_tunnel_peer_mtu(
    forwarding: &ForwardingState,
    mut pre: ForwardingResolution,
    inner_dst: Option<IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    is_nat64_miss: bool,
) -> FabricRedirectPeerMtu {
    let Some(endpoint) = forwarding.tunnel_endpoints.get(&pre.tunnel_endpoint_id) else {
        return FabricRedirectPeerMtu {
            mtu: 0,
            uses_native_tunnel: true,
            sub1280_v4_outer_tunnel: false,
            is_nat64: is_nat64_miss,
        };
    };
    match endpoint.kind {
        TunnelKind::Gre => {
            if pre.tx_ifindex <= 0
                && let Some(outer) =
                    super::resolve_tunnel_outer(forwarding, dynamic_neighbors, pre.tunnel_endpoint_id, 0)
            {
                pre.tx_ifindex = outer.resolution.tx_ifindex;
                pre.tx_vlan_id = outer.resolution.tx_vlan_id;
                pre.transport_route_mtu = outer.resolution.route_mtu;
                pre.outer_egress_ifindex = outer.resolution.egress_ifindex;
            }
            let pre_decision = SessionDecision {
                resolution: pre,
                nat: NatDecision::default(),
                install_table_domain: 0,
                install_table_check: 0,
            };
            let inner = super::native_gre_inner_mtu(forwarding, &pre_decision);
            let mtu = if inner == 0 {
                0
            } else {
                super::min_nonzero_mtu(inner, pre.route_mtu as usize)
            };
            let outer_mtu = super::tunnel_outer_mtu(forwarding, &pre_decision, endpoint);
            let sub1280_v4_outer_tunnel =
                endpoint.outer_family == libc::AF_INET && outer_mtu > 20 && mtu > 0 && mtu < 1280;
            FabricRedirectPeerMtu {
                mtu: mtu.min(u32::MAX as usize) as u32,
                uses_native_tunnel: true,
                sub1280_v4_outer_tunnel,
                is_nat64: is_nat64_miss,
            }
        }
        TunnelKind::WireGuard => {
            let pre_decision = SessionDecision {
                resolution: pre,
                nat: NatDecision::default(),
                install_table_domain: 0,
                install_table_check: 0,
            };
            let (outer_family, outer_mtu) = crate::afxdp::frame::wg_selected_peer_outer(
                &pre_decision,
                forwarding,
                endpoint,
                inner_dst,
                dynamic_neighbors,
            );
            let inner = crate::afxdp::wg::mss::wg_inner_mtu(outer_family, outer_mtu);
            let mtu = if inner == 0 {
                0
            } else {
                super::min_nonzero_mtu(inner, pre.route_mtu as usize)
            };
            let sub1280_v4_outer_tunnel =
                outer_family == libc::AF_INET && outer_mtu > 20 && mtu > 0 && mtu < 1280;
            FabricRedirectPeerMtu {
                mtu: mtu.min(u32::MAX as usize) as u32,
                uses_native_tunnel: true,
                sub1280_v4_outer_tunnel,
                is_nat64: is_nat64_miss,
            }
        }
        TunnelKind::Unknown => FabricRedirectPeerMtu {
            mtu: 0,
            uses_native_tunnel: true,
            sub1280_v4_outer_tunnel: false,
            is_nat64: is_nat64_miss,
        },
    }
}

pub(in crate::afxdp) fn derive_fabric_redirect_peer_mtu(
    forwarding: &ForwardingState,
    pre_redirect: ForwardingResolution,
    inner_dst: Option<IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    is_nat64_miss: bool,
) -> FabricRedirectPeerMtu {
    if pre_redirect.disposition == ForwardingDisposition::FabricRedirect {
        let mut carried = pre_redirect.fabric_redirect_peer_mtu();
        carried.is_nat64 |= is_nat64_miss;
        return carried;
    }
    if pre_redirect.tunnel_endpoint_id != 0 {
        return derive_tunnel_peer_mtu(
            forwarding,
            pre_redirect,
            inner_dst,
            dynamic_neighbors,
            is_nat64_miss,
        );
    }
    if pre_redirect.egress_ifindex <= 0 && pre_redirect.source_ifindex > 0 {
        if let Some(&tid) = forwarding
            .tunnel_endpoint_by_ifindex
            .get(&pre_redirect.source_ifindex)
            && tid != 0
        {
            let mut pre_tun = pre_redirect;
            pre_tun.tunnel_endpoint_id = tid;
            pre_tun.egress_ifindex = pre_redirect.source_ifindex;
            return derive_tunnel_peer_mtu(
                forwarding,
                pre_tun,
                inner_dst,
                dynamic_neighbors,
                is_nat64_miss,
            );
        }
        if ingress_is_fabric(forwarding, pre_redirect.source_ifindex) {
            return FabricRedirectPeerMtu {
                mtu: 0,
                uses_native_tunnel: false,
                sub1280_v4_outer_tunnel: false,
                is_nat64: is_nat64_miss,
            };
        }
        let iface_mtu = forwarding
            .egress
            .get(&pre_redirect.source_ifindex)
            .map(|e| e.mtu)
            .unwrap_or(0);
        let mtu = super::min_nonzero_mtu(iface_mtu, pre_redirect.route_mtu as usize);
        return FabricRedirectPeerMtu {
            mtu: mtu.min(u32::MAX as usize) as u32,
            uses_native_tunnel: false,
            sub1280_v4_outer_tunnel: false,
            is_nat64: is_nat64_miss,
        };
    }
    if pre_redirect.egress_ifindex > 0 && ingress_is_fabric(forwarding, pre_redirect.egress_ifindex)
    {
        return FabricRedirectPeerMtu {
            mtu: 0,
            uses_native_tunnel: false,
            sub1280_v4_outer_tunnel: false,
            is_nat64: is_nat64_miss,
        };
    }
    let iface_mtu = forwarding
        .egress
        .get(&pre_redirect.egress_ifindex)
        .or_else(|| forwarding.egress.get(&pre_redirect.tx_ifindex))
        .map(|e| e.mtu)
        .unwrap_or(0);
    let mtu = super::min_nonzero_mtu(iface_mtu, pre_redirect.route_mtu as usize);
    FabricRedirectPeerMtu {
        mtu: mtu.min(u32::MAX as usize) as u32,
        uses_native_tunnel: false,
        sub1280_v4_outer_tunnel: false,
        is_nat64: is_nat64_miss,
    }
}

#[inline]
pub(in crate::afxdp) fn stamp_fabric_redirect_peer_mtu(
    mut redirect: ForwardingResolution,
    forwarding: &ForwardingState,
    pre_redirect: ForwardingResolution,
    inner_dst: Option<IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    is_nat64_miss: bool,
) -> ForwardingResolution {
    if redirect.disposition == ForwardingDisposition::FabricRedirect {
        let peer_mtu = derive_fabric_redirect_peer_mtu(
            forwarding,
            pre_redirect,
            inner_dst,
            dynamic_neighbors,
            is_nat64_miss,
        );
        redirect.apply_fabric_redirect_peer_mtu(peer_mtu);
    }
    redirect
}

pub(in crate::afxdp) fn redirect_via_fabric_if_needed_at(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    resolution: ForwardingResolution,
    ingress_ifindex: i32,
    ingress_zone_id: Option<u32>,
) -> ForwardingResolution {
    let rescuable = matches!(
        resolution.disposition,
        ForwardingDisposition::HAInactive | ForwardingDisposition::ClusterTerminalHAInactive
    ) || super::discard_route_is_cluster_terminal_peer_owned(
        forwarding, ha_state, now_secs, &resolution,
    );
    if !rescuable {
        return resolution;
    }
    if ingress_is_fabric(forwarding, ingress_ifindex) {
        return resolution;
    }
    resolve_fabric_redirect_for_ingress_zone(forwarding, ingress_zone_id)
        .map(|redirect| {
            stamp_fabric_redirect_peer_mtu(redirect, forwarding, resolution, None, None, false)
        })
        .unwrap_or(resolution)
}

#[cfg(test)]
pub(in crate::afxdp) fn prefer_local_forward_candidate_for_fabric_ingress(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    fabric_ingress: bool,
    target_ip: IpAddr,
    // #9752: the session's installing table (None = default). The fallback
    // probe resolves in it so a PBR session's local alternative stays in X.
    install_table: Option<&str>,
    resolution: ForwardingResolution,
) -> ForwardingResolution {
    prefer_local_forward_candidate_for_fabric_ingress_for_flow(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        fabric_ingress,
        None,
        target_ip,
        install_table,
        resolution,
    )
}
/// #16222: per-flow twin of `prefer_local_forward_candidate_for_fabric_ingress`
/// for the flow-cache revalidation path: the probe uses the per-flow ECMP
/// hash so it judges the same candidate the session path would produce.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn prefer_local_forward_candidate_for_fabric_ingress_for_flow(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    fabric_ingress: bool,
    flow_key: Option<&crate::session::SessionKey>,
    target_ip: IpAddr,
    install_table: Option<&str>,
    resolution: ForwardingResolution,
) -> ForwardingResolution {
    if resolution.disposition == ForwardingDisposition::TableUnavailable {
        return resolution;
    }
    if !fabric_ingress || matches!(resolution.disposition, ForwardingDisposition::LocalDelivery) {
        return resolution;
    }
    let current_owner_rg = owner_rg_for_resolution(forwarding, resolution);
    let current_egress_is_fabric =
        resolution.egress_ifindex > 0 && ingress_is_fabric(forwarding, resolution.egress_ifindex);
    if !current_egress_is_fabric
        && current_owner_rg > 0
        && resolution.disposition != ForwardingDisposition::FabricRedirect
    {
        return resolution;
    }
    let local_lookup = match (install_table, flow_key) {
        (Some(table), Some(key)) => {
            lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
                forwarding,
                dynamic_neighbors,
                target_ip,
                key,
                table,
            )
        }
        (Some(table), None) => lookup_forwarding_resolution_in_table_with_dynamic(
            forwarding,
            dynamic_neighbors,
            target_ip,
            Some(table),
        ),
        (None, Some(key)) => lookup_forwarding_resolution_with_dynamic_for_flow(
            forwarding,
            dynamic_neighbors,
            target_ip,
            key,
        ),
        (None, None) => {
            lookup_forwarding_resolution_with_dynamic(forwarding, dynamic_neighbors, target_ip)
        }
    };
    let local_resolution =
        enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, local_lookup.resolution);
    let local_owner_rg = owner_rg_for_resolution(forwarding, local_resolution);
    let local_egress_is_fabric = local_resolution.egress_ifindex > 0
        && ingress_is_fabric(forwarding, local_resolution.egress_ifindex);
    if matches!(
        local_resolution.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) && local_owner_rg > 0
        && !local_egress_is_fabric
    {
        return local_resolution;
    }
    resolution
}

/// #7770: does this session-MISS packet qualify to leave a PUNT SEED behind?
///
/// EXTRACTED FROM THE CALL SITE ON PURPOSE. As an inline `&&` chain in
/// `poll_descriptor` the middle condition was unbindable: `finalize_new_flow_
/// ha_resolution` refuses to redirect a fabric-ingress packet back onto the
/// fabric, so `FabricRedirect && fabric_ingress` is unreachable through the
/// poll loop and deleting `!fabric_ingress` there changed no test result —
/// measured, not assumed. A guard whose only proof is that another guard makes
/// it unreachable is one refactor away from being wrong, and the one it guards
/// is the security property of this whole change, so it is worth a function
/// that can be driven directly.
///
/// The three conditions, and what each is for:
///
///  * **`FabricRedirect | ClusterTerminalHAInactive`** — the flow is
///    leaving across the fabric unadjudicated, which is the only case
///    that needs a seed. #15742: in split-RG placement the LAN node's
///    FIB holds no forwarding default, so the flow-backed miss reaches
///    this arm still carrying the pre-redirect
///    `ClusterTerminalHAInactive` demotion (the redirect itself is
///    applied later, at the safety net / TX build); treating only the
///    post-redirect spelling as seedable starved every split-RG flow
///    of its return authorisation. A `ForwardCandidate` is already
///    evaluated and installed by the session-miss block, and every
///    other disposition is a drop.
///  * **`!fabric_ingress`** — the packet arrived on one of THIS node's own
///    interfaces. This is what makes the seed unforgeable: nothing arriving on
///    the shared fabric segment can mint the record that authorises a return,
///    so #6458's accepted stamp-forgery residual — live during exactly the RG
///    split this issue is about — cannot be escalated into an admission.
///  * **no ingress translation** — the peer's NAT is transparent to us (it
///    translates on its egress and untranslates on its ingress, so we see
///    tuple `T` out and `reverse(T)` back whatever it did), but an ingress DNAT
///    applied HERE would rewrite the tuple before the punt and the return would
///    not match the key we seeded. Those flows keep today's behaviour rather
///    than seeding a key that is probably wrong.
pub(in crate::afxdp) fn should_seed_fabric_punt(
    disposition: ForwardingDisposition,
    fabric_ingress: bool,
    nat: NatDecision,
) -> bool {
    matches!(
        disposition,
        ForwardingDisposition::FabricRedirect | ForwardingDisposition::ClusterTerminalHAInactive
    ) && !fabric_ingress
        && nat == NatDecision::default()
}

/// #7770: adjudicate a NEW flow this node is about to punt across the fabric,
/// and return the metadata for a PUNT SEED session when its own policy permits
/// it.
///
/// ## The defect this exists for
///
/// A sustained RG split (LAN on this node, WAN on the peer) costs the FIRST
/// packet of EVERY new flow, indefinitely. The chain is not a convergence
/// transient:
///
///  1. the LAN host's request ingresses HERE, resolves an egress RG the PEER
///     owns, and is fabric-redirected — with NO policy evaluation, because the
///     session-miss adjudication in `poll_descriptor` runs only for
///     `ForwardCandidate`;
///  2. the peer evaluates it under the stamped `lan` zone, permits it, creates
///     the session and forwards it;
///  3. the reply comes back in ~1-3 ms and the peer, whose egress for it is the
///     LAN RG we own, punts it back here stamped `wan`;
///  4. we have no session for the flow — the peer's HA sync lands ~200 ms later
///     — so the reply is an unsolicited `wan -> lan` packet and hits the
///     default deny. `wan -> lan` has no permit BY DESIGN: return traffic is
///     admitted by a SESSION, never by policy.
///
/// So step 4 asks policy to authorise something policy can never authorise, and
/// the race restarts for every new flow for as long as the split lasts.
///
/// ## Why the record is a SESSION and why THIS node's policy authorises it
///
/// The fix has to be local: the reply arrives 1-3 ms after the request leaves,
/// which no control-plane sync can beat, and the alternative — honouring the
/// peer's claim carried in the fabric stamp — is the option #7770 rules dead,
/// because on a SHARED fabric segment during exactly this split the stamp is
/// forgeable (#6458's accepted residual).
///
/// So the punting node keeps the authorisation itself. Two properties make that
/// safe, and they are the whole argument:
///
///  * **It is adjudicated, not assumed.** The earlier framing of this option
///    was rejected on the grounds that the punting node "never evaluates policy
///    for the flow, so it would be minting sessions for traffic it never
///    authorised". That is a description of the CURRENT code, not a constraint:
///    this function evaluates the flow's REAL zone pair — its true local
///    ingress zone and the egress zone of the PRE-redirect resolution — and
///    returns `None` on anything but a permit. The seed is minted only from
///    this node's own permit.
///  * **It cannot be forged.** The caller installs a seed only for a packet
///    that ingressed on a NON-fabric interface. Nothing arriving on the fabric
///    can create one, so an attacker on the fabric segment cannot manufacture
///    the record that would admit their return frame. A fabric-ingress packet
///    with no matching seed is denied exactly as it is today — which is what
///    `fabric_ingress_return_traffic_is_denied_on_the_lan_node_7770` keeps
///    pinned.
///
/// The direction of the change is therefore: this helper never changes the
/// current packet's disposition and adds no direct drop site; one previously
/// denied return path may be admitted — the reply of a flow this node itself
/// ingressed and its own policy permitted. That is not a privilege the
/// requester did not already hold.
///
/// Separately, a permitted seed is a counted session. The earlier #12179
/// new-flow quota check can reject a later punted flow at the source quota
/// (`default-session-limit-src` for the 4096/worker default or global override,
/// or `session-limit-src` for a configured screen limit, unless opted out via
/// `unlimited`) or an enabled destination quota (`session-limit-dst`), before
/// this helper is reached.
///
/// ## What it deliberately does not carry
///
/// The seed is NAT-free and the caller only installs one when the flow carries
/// no ingress translation. NAT applied by the FORWARDING node is transparent to
/// the punting node — the peer translates on its egress and untranslates on its
/// ingress, so we see tuple `T` outbound and `reverse(T)` inbound whatever it
/// did in between — but an ingress DNAT applied HERE would rewrite the tuple
/// before the punt, and matching the return against the pre-translation key is
/// exactly the kind of silent key skew that is not worth guessing at. Those
/// flows keep today's behaviour.
///
/// `policy_counter*` are dropped for the same reason in the other direction:
/// the PEER counts the policy hit when it adjudicates the punted packet, and
/// stamping the counter here as well would double-count every punted flow
/// against the admitting rule. `log_session_init`/`log_session_close` are
/// dropped so one flow does not emit two SESSION_CREATE/CLOSE records from two
/// nodes; `policy_id` is kept, because `show security flow session` on this
/// node should be able to say which policy admitted what it is holding.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn fabric_punt_seed_metadata(
    forwarding: &ForwardingState,
    from_zone_id: u32,
    to_zone_id: u32,
    owner_rg_id: i32,
    ingress_ifindex: u32,
    ingress_vlan_id: u16,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    packet_icmp: Option<(u8, u8)>,
    now_ns: u64,
) -> Option<SessionMetadata> {
    // #3110: 0 is the "unknown zone" sentinel, against which policy evaluation
    // matches no rule and falls to the default. Refusing to seed on an
    // unresolvable pair is what keeps this from turning a permitted flow into a
    // seedless one on the strength of a zone we could not name — the punt
    // itself is unchanged either way, so `None` here is precisely today's
    // behaviour rather than a drop.
    if from_zone_id == 0 || to_zone_id == 0 {
        return None;
    }
    // #12212: this adjudication only authorizes a seed; the peer counts the punted packet.
    let policy_result = crate::policy::evaluate_policy_result_without_counting_at(
        &forwarding.policy,
        from_zone_id,
        to_zone_id,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        packet_icmp,
        now_ns,
    );
    if !matches!(policy_result.action, crate::policy::PolicyAction::Permit) {
        return None;
    }
    Some(SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: from_zone_id,
    egress_zone: to_zone_id,
    ingress_zone_check: crate::session::zone_vintage_check_for_id(
        &forwarding.zone_id_to_name,
        from_zone_id,
    ),
    egress_zone_check: crate::session::zone_vintage_check_for_id(
        &forwarding.zone_id_to_name,
        to_zone_id,
    ),
    // #4983: the TRUE ingress identity of the frame that created the seed.
    // Unlike the fabric-ingress case this one is knowable and real — the
    // packet arrived on one of THIS node's own interfaces, which is the
    // property the caller's non-fabric gate guarantees.
    ingress_ifindex,
    ingress_vlan_id,
    forward_ingress_vlan_id: None,
    owner_rg_id,
    // The seed is created BY a locally ingressed packet. Recording it as
    // fabric_ingress would both be false and pull it into the
    // fabric-ingress exclusions in the HA export walk for the wrong reason.
    fabric_ingress: false,
    is_reverse: false,
    // The punting node applies no translation at all (see the doc above).
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: policy_result.policy_id,
    // #3227: age the seed on the admitting application's idle window, so it
    // does not outlive the peer's authoritative session for the same flow.
    inactivity_timeout_ns: crate::session::app_inactivity_timeout_ns(
        policy_result.inactivity_timeout,
    ),
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, })
}
