//! HA session-sync delta frames (SessionOpen / SessionClose) and the
//! close-flags helper.
//!
//! Split out of the former single-file `codec.rs` (#4651). These frames are
//! the correctness-critical deltas that mutate peer session state on failover.

use crate::afxdp::ForwardingDisposition;
use crate::session::{
    SessionDecision, SessionDelta, SessionKey, SessionMetadata, SessionSyncAttribution,
    nat64_snat_v4_octets, source_nat_provenance_to_wire,
};
use rustc_hash::FxHashMap;

use super::wire::*;
use super::{EVENT_FRAME_CAPACITY, EventFrame};

impl EventFrame {
    /// Encode a SessionOpen (type 1) or SessionUpdate (type 3) frame.
    #[cfg(test)]
    pub(crate) fn encode_session_open(
        seq: u64,
        key: &SessionKey,
        decision: &SessionDecision,
        metadata: &SessionMetadata,
        zone_name_to_id: &FxHashMap<String, u32>,
        fabric_redirect_sync: bool,
        session_id: u64,
        tcp_close_class: u8,
    ) -> Self {
        Self::encode_session_open_with_handshake_state(
            seq,
            key,
            decision,
            metadata,
            zone_name_to_id,
            fabric_redirect_sync,
            session_id,
            tcp_close_class,
            0,
            None,
            0,
            0,
            0,
        )
    }

    #[cfg(test)]
    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
    )]
    pub(crate) fn encode_session_open_with_handshake_state(
        seq: u64,
        key: &SessionKey,
        decision: &SessionDecision,
        metadata: &SessionMetadata,
        zone_name_to_id: &FxHashMap<String, u32>,
        fabric_redirect_sync: bool,
        session_id: u64,
        tcp_close_class: u8,
        tcp_handshake_state: u8,
        source_nat_static: Option<bool>,
        pptp_call_ids: u64,
        fwd_packets: u64,
        rev_packets: u64,
    ) -> Self {
        Self::encode_session_open_with_handshake_and_app_id(
            seq,
            key,
            decision,
            metadata,
            zone_name_to_id,
            fabric_redirect_sync,
            session_id,
            tcp_close_class,
            tcp_handshake_state,
            source_nat_static,
            pptp_call_ids,
            fwd_packets,
            rev_packets,
            0,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
    )]
    pub(crate) fn encode_session_open_with_handshake_and_app_id(
        seq: u64,
        key: &SessionKey,
        decision: &SessionDecision,
        metadata: &SessionMetadata,
        zone_name_to_id: &FxHashMap<String, u32>,
        fabric_redirect_sync: bool,
        session_id: u64,
        tcp_close_class: u8,
        tcp_handshake_state: u8,
        source_nat_static: Option<bool>,
        pptp_call_ids: u64,
        fwd_packets: u64,
        rev_packets: u64,
        app_id: u16,
    ) -> Self {
        Self::encode_session_record(
            MSG_SESSION_OPEN,
            seq,
            key,
            decision,
            metadata,
            zone_name_to_id,
            fabric_redirect_sync,
            session_id,
            tcp_close_class,
            tcp_handshake_state,
            source_nat_static,
            pptp_call_ids,
            fwd_packets,
            rev_packets,
            app_id,
        )
    }

    /// #9412/#10888: an Update carries the same current close and handshake state
    /// as an Open while remaining distinct from an RT_FLOW SESSION_CREATE.
    #[cfg(test)]
    pub(crate) fn encode_session_update(
        seq: u64,
        key: &SessionKey,
        decision: &SessionDecision,
        metadata: &SessionMetadata,
        zone_name_to_id: &FxHashMap<String, u32>,
        fabric_redirect_sync: bool,
        session_id: u64,
        tcp_close_class: u8,
    ) -> Self {
        Self::encode_session_update_with_handshake_state(
            seq,
            key,
            decision,
            metadata,
            zone_name_to_id,
            fabric_redirect_sync,
            session_id,
            tcp_close_class,
            0,
            None,
            0,
            0,
            0,
        )
    }

    #[cfg(test)]
    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
    )]
    pub(crate) fn encode_session_update_with_handshake_state(
        seq: u64,
        key: &SessionKey,
        decision: &SessionDecision,
        metadata: &SessionMetadata,
        zone_name_to_id: &FxHashMap<String, u32>,
        fabric_redirect_sync: bool,
        session_id: u64,
        tcp_close_class: u8,
        tcp_handshake_state: u8,
        source_nat_static: Option<bool>,
        pptp_call_ids: u64,
        fwd_packets: u64,
        rev_packets: u64,
    ) -> Self {
        Self::encode_session_update_with_handshake_and_app_id(
            seq,
            key,
            decision,
            metadata,
            zone_name_to_id,
            fabric_redirect_sync,
            session_id,
            tcp_close_class,
            tcp_handshake_state,
            source_nat_static,
            pptp_call_ids,
            fwd_packets,
            rev_packets,
            0,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
    )]
    pub(crate) fn encode_session_update_with_handshake_and_app_id(
        seq: u64,
        key: &SessionKey,
        decision: &SessionDecision,
        metadata: &SessionMetadata,
        zone_name_to_id: &FxHashMap<String, u32>,
        fabric_redirect_sync: bool,
        session_id: u64,
        tcp_close_class: u8,
        tcp_handshake_state: u8,
        source_nat_static: Option<bool>,
        pptp_call_ids: u64,
        fwd_packets: u64,
        rev_packets: u64,
        app_id: u16,
    ) -> Self {
        Self::encode_session_record(
            MSG_SESSION_UPDATE,
            seq,
            key,
            decision,
            metadata,
            zone_name_to_id,
            fabric_redirect_sync,
            session_id,
            tcp_close_class,
            tcp_handshake_state,
            source_nat_static,
            pptp_call_ids,
            fwd_packets,
            rev_packets,
            app_id,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
    )]
    fn encode_session_record(
        msg_type: u8,
        seq: u64,
        key: &SessionKey,
        decision: &SessionDecision,
        metadata: &SessionMetadata,
        _zone_name_to_id: &FxHashMap<String, u32>,
        fabric_redirect_sync: bool,
        session_id: u64,
        tcp_close_class: u8,
        tcp_handshake_state: u8,
        source_nat_static: Option<bool>,
        pptp_call_ids: u64,
        fwd_packets: u64,
        rev_packets: u64,
        app_id: u16,
    ) -> Self {
        let mut buf = [0u8; EVENT_FRAME_CAPACITY];
        let mut pos = FRAME_HEADER_SIZE; // skip header, fill later

        // #6949: the HA-carried policy attribution is derived ONCE, here, and
        // the JSON RPC-fallback producer (`afxdp::session_delta_info`) derives
        // it from the same helper. The destructure is EXHAUSTIVE on purpose —
        // no `..` — so a field added to `SessionSyncAttribution` cannot be
        // carried by only one of the two legs without failing to compile.
        // Before #6949 the JSON leg silently carried none of these.
        let SessionSyncAttribution {
            policy_id,
            policy_rule_id,
            policy_counter_idx,
            inactivity_timeout_secs,
            app_timeout_log_stated,
            nat64,
            nat64_snat_v4,
            source_nat_icmp,
            nat_scope_ifindex,
        } = SessionSyncAttribution::from_session(decision, metadata);
        let (source_nat_icmp_valid, source_nat_icmp_type, source_nat_icmp_code) = source_nat_icmp
            .map_or((0, 0, 0), |(icmp_type, icmp_code)| {
                (1, icmp_type, icmp_code)
            });

        // [0] AddrFamily
        let is_v6 = key.addr_family == libc::AF_INET6 as u8;
        buf[pos] = if is_v6 { 6 } else { 4 };
        pos += 1;

        // [1] Protocol
        buf[pos] = key.protocol;
        pos += 1;

        // [2:4] SrcPort LE
        buf[pos..pos + 2].copy_from_slice(&key.src_port.to_le_bytes());
        pos += 2;

        // [4:6] DstPort LE
        buf[pos..pos + 2].copy_from_slice(&key.dst_port.to_le_bytes());
        pos += 2;

        // [6:8] NATSrcPort LE
        let nat = &decision.nat;
        buf[pos..pos + 2].copy_from_slice(&nat.rewrite_src_port.unwrap_or(0).to_le_bytes());
        pos += 2;

        // [8:10] NATDstPort LE
        buf[pos..pos + 2].copy_from_slice(&nat.rewrite_dst_port.unwrap_or(0).to_le_bytes());
        pos += 2;

        // [10:14] OwnerRGID i32 LE
        // #2467: widened from i16 to i32. Linux ifindexes (the sibling fields
        // below) are a full `int` and wrap negative past 32767 on long-running
        // systems with interface churn; owner_rg_id is widened with them to
        // keep the record's three identity ints a uniform 32-bit width.
        buf[pos..pos + 4].copy_from_slice(&(metadata.owner_rg_id as i32).to_le_bytes());
        pos += 4;

        // [14:18] EgressIfindex i32 LE (#2467)
        buf[pos..pos + 4]
            .copy_from_slice(&(decision.resolution.egress_ifindex as i32).to_le_bytes());
        pos += 4;

        // [18:22] TXIfindex i32 LE (#2467)
        buf[pos..pos + 4].copy_from_slice(&(decision.resolution.tx_ifindex as i32).to_le_bytes());
        pos += 4;

        // [22:24] TunnelEndpointID u16 LE
        buf[pos..pos + 2].copy_from_slice(&decision.resolution.tunnel_endpoint_id.to_le_bytes());
        pos += 2;

        // [24:26] TXVLANID u16 LE
        buf[pos..pos + 2].copy_from_slice(&decision.resolution.tx_vlan_id.to_le_bytes());
        pos += 2;

        // [26] Flags
        let mut flags: u8 = 0;
        if fabric_redirect_sync
            || decision.resolution.disposition == ForwardingDisposition::FabricRedirect
        {
            flags |= FLAG_FABRIC_REDIRECT;
        }
        if metadata.fabric_ingress {
            flags |= FLAG_FABRIC_INGRESS;
        }
        if metadata.is_reverse {
            flags |= FLAG_IS_REVERSE;
        }
        // #2785: per-policy log selection rides the open frame so the
        // synced session logs identically on the peer after failover.
        if metadata.log_session_init {
            flags |= FLAG_LOG_SESSION_INIT;
        }
        if metadata.log_session_close {
            flags |= FLAG_LOG_SESSION_CLOSE;
        }
        // #4565: signal a NAT64 cross-family session so the peer rebuilds the
        // reverse BIB after failover (see FLAG_NAT64 doc + the trailing snat_v4).
        if nat64 {
            flags |= FLAG_NAT64;
        }
        if metadata.forward_wire_alias_origin {
            flags |= FLAG_FORWARD_WIRE_ALIAS;
        }
        buf[pos] = flags;
        pos += 1;

        // [27:29] IngressZoneID u16 LE: the LOW 16 bits of the u32
        // SessionMetadata.ingress_zone. #3075 widened the field from u8, but
        // the frame (like the BPF session value and the HA wire) still holds
        // only 16 bits since #16557 made zone ids full u32 hashes; the Go
        // session-sync import recovers the full id from the published zones
        // (#18515). Same-host same-version IPC — xpfd spawns the helper as a
        // child and the #1917 STOP->FLIP->START kills the helper before the
        // new daemon starts — so a future widening needs no record-version
        // negotiation.
        buf[pos..pos + 2].copy_from_slice(&(metadata.ingress_zone as u16).to_le_bytes());
        pos += 2;

        // [29:31] EgressZoneID u16 LE: low 16 bits, as above.
        buf[pos..pos + 2].copy_from_slice(&(metadata.egress_zone as u16).to_le_bytes());
        pos += 2;

        // [31] Disposition u8
        buf[pos] = encode_disposition(decision.resolution.disposition);
        pos += 1;

        // Addresses: 4 bytes each for v4, 16 bytes each for v6
        pos = write_ip(&mut buf, pos, key.src_ip, is_v6);
        pos = write_ip(&mut buf, pos, key.dst_ip, is_v6);
        pos = write_ip_opt(&mut buf, pos, nat.rewrite_src, is_v6);
        pos = write_ip_opt(&mut buf, pos, nat.rewrite_dst, is_v6);

        // NeighborMAC [6 bytes]
        if let Some(mac) = decision.resolution.neighbor_mac {
            buf[pos..pos + 6].copy_from_slice(&mac);
        }
        pos += 6;

        // SrcMAC [6 bytes]
        if let Some(mac) = decision.resolution.src_mac {
            buf[pos..pos + 6].copy_from_slice(&mac);
        }
        pos += 6;

        // NextHop (4 or 16 bytes)
        pos = write_ip_opt(&mut buf, pos, decision.resolution.next_hop, is_v6);

        // #3301: the admitting policy's firewall metadata rides the open frame
        // (trailing fields, additive within MSG_SESSION_OPEN) so a peer-promoted
        // session is correctly attributed, counted, and aged after failover.
        // The Go decoder length-skips these; an old daemon ignores them.
        //
        // [+0:+4] policy_id u32 LE (#3056)
        buf[pos..pos + 4].copy_from_slice(&policy_id.to_le_bytes());
        pos += 4;
        // [+4:+8] policy_counter_idx u32 LE (#3073)
        buf[pos..pos + 4].copy_from_slice(&policy_counter_idx.to_le_bytes());
        pos += 4;
        // [+8:+12] inactivity_timeout SECONDS u32 LE (#3227). The metadata
        // carries ns; the cross-node wire (Go SessionValue.AppTimeout,
        // SessionSyncRequest.inactivity_timeout) is whole seconds. The ns -> s
        // saturating conversion lives in `SessionSyncAttribution` (#6949) so
        // the JSON leg cannot round it differently.
        buf[pos..pos + 4].copy_from_slice(&inactivity_timeout_secs.to_le_bytes());
        pos += 4;

        // #4565: [+12:+16] the NAT64 translated pool SOURCE (`snat_v4`, 4 raw
        // IPv4 octets), trailing/length-gated like the #3301 fields. Written for
        // every open frame (0.0.0.0 when not NAT64); FLAG_NAT64 above is the
        // semantic gate. This is the ONE piece of the reverse BIB the standby
        // cannot reconstruct from the synced forward v6 key — the pool source is
        // chosen by `allocate_source`, not embedded in the key — so it must ride
        // the wire (the orig v6 src/dst ARE the key; `dst_v4` is the /96 low 32
        // of the key dst). An old Go decoder length-skips these 4 bytes.
        buf[pos..pos + 4].copy_from_slice(&nat64_snat_v4_octets(nat64_snat_v4));
        pos += 4;

        // #5212: [+16:+24] the ORIGINATING node's stable RT_FLOW session id (u64
        // LE), trailing/length-gated after the #4565 snat_v4 like every field
        // since #3301. Carried so a peer-synced session ADOPTS this id on import
        // (Go decodes it into SessionDeltaInfo.RTFlowSessionID ->
        // SessionValue{,V6}.RTFlowSessionID -> SessionSyncRequest.session_id ->
        // build_synced_session_entry), making its SESSION_CREATE (origin node)
        // and SESSION_CLOSE (possibly the peer, post-failover) share one
        // correlatable id. 0 = "no id" (a synthesized/no-entry emit, or a bulk
        // export of an entry that vanished); an old Go decoder length-skips
        // these 8 bytes and the standby allocs a fresh local id.
        buf[pos..pos + 8].copy_from_slice(&session_id.to_le_bytes());
        pos += 8;

        // #7188: [+24:+32] the session key's tunnel discriminator (u64 LE),
        // trailing/length-gated after the #5212 session id. GRE is protocol 47
        // and has no L4 ports, so two RFC 2890 tunnels between one pair of
        // outer endpoints share a 5-tuple; this is the only field on the record
        // that tells them apart. Without it the standby rebuilt both records as
        // ONE key and the second install evicted the first. The encoding
        // reserves 0 for "not carried" and never emits it for a real class, so
        // an old Go decoder length-skips these 8 bytes and the receiver reads
        // the peer as unable to express the identity (withhold, not alias).
        buf[pos..pos + 8].copy_from_slice(&key.discriminator.to_wire().to_le_bytes());
        pos += 8;

        // #7239 (#7160/#2387): [+32:+36] the session key's ROUTING DOMAIN (u32
        // LE), trailing/length-gated after the #7188 discriminator.
        //
        // Carried, not re-derived on the peer, and that distinction is the
        // whole point. The importing node used to resolve the domain from the
        // #7095 cluster-stable ingress fold, which `stampIngressIfaceFold`
        // computes on the SEND path against the CURRENT config — so an ifindex
        // recycled onto a sibling between install and sync folded to the
        // sibling's name, and the peer imported the session into that
        // sibling's routing domain. If the two interfaces sit in different
        // routing instances, the peer would import the session into the wrong
        // tenant. The field #7160 preserves the originating ingress domain;
        // reverse-NAT admission separately checks the reply against the
        // forward session's egress-interface domain.
        //
        // This value is stamped at INSTALL, from the interface the flow
        // actually arrived on — it is already on the key — so no later recycle
        // can change it. 0 is the default routing instance, which is also what
        // an old Go decoder length-skipping these 4 bytes reads, and what every
        // deployment with no routing-instance interface membership carries.
        buf[pos..pos + 4].copy_from_slice(
            &crate::session::routing_domain_to_wire(key.routing_domain).to_le_bytes(),
        );
        pos += 4;

        // #9412: [+36] the session's TCP close class (u8), trailing and
        // length-gated after the #7239 routing domain, like every field since
        // #3301. `0` = open or not carried, which is also what a Go decoder that
        // predates the byte reads. Written on BOTH message types this layout
        // serves: an Update exists to carry it, and an Open carries the current
        // class so a resync re-export restores a dropped Update.
        buf[pos] = tcp_close_class;
        pos += 1;

        // #9752: [+37:+45] the session's installing route-table identity
        // (domain u32 LE + check u32 LE), trailing and length-gated after the
        // #9412 close class, like every field since #3301. Carried so a
        // peer-synced PBR session re-resolves in the table its steer
        // installed instead of `inet.0`. `(0,0)` = default table, which is
        // also what a Go decoder that predates these 8 bytes reads — and
        // what an old helper's re-resolve does without them (rolling-upgrade
        // safe per direction). Written on BOTH message types this layout
        // serves: an Update must not downgrade a stamped session to
        // default, and an Open carries the current stamp so a resync
        // re-export restores it.
        buf[pos..pos + 4].copy_from_slice(&decision.install_table_domain.to_le_bytes());
        pos += 4;
        buf[pos..pos + 4].copy_from_slice(&decision.install_table_check.to_le_bytes());
        pos += 4;
        // #11064: trailing source-NAT ICMP query identity. The valid byte
        // distinguishes absent metadata from the valid (type=0, code=0) pair.
        buf[pos] = source_nat_icmp_valid;
        pos += 1;
        buf[pos] = source_nat_icmp_type;
        pos += 1;
        buf[pos] = source_nat_icmp_code;
        pos += 1;
        // #11070: the cluster-local ifindex/VLAN pair is the session ownership
        // identity used by the Go RG gate; unlike a zone id it distinguishes
        // sessions in a zone spanning multiple redundancy groups. Encoded
        // after the #11064 ICMP identity (decode order in eventstream.go is
        // authoritative for the merged layout).
        buf[pos..pos + 4].copy_from_slice(&metadata.ingress_ifindex.to_le_bytes());
        pos += 4;
        buf[pos..pos + 2].copy_from_slice(&metadata.ingress_vlan_id.to_le_bytes());
        pos += 2;
        // #11070: prefix the stable rule identity with its u16 byte length.
        // The zero-length prefix is explicit so #10888's handshake byte has a
        // stable position even when no rule identity is carried.
        let rule_id = policy_rule_id.as_bytes();
        // #14839: reserve the whole remaining trailer, not just the rule_id:
        // after the rule_id come handshake (1), provenance (1), the #13965
        // PPTP pair (8), #15176 NAT-scope ifindex (4), #16217 packet counters
        // (8+8), and #17780's pair-presence byte (1), for 31 bytes total.
        // The old guard reserved only `+ 2` past the rule_id (the length
        // prefix reads as the other 2 at a glance, but those bytes are before
        // the rule_id), so a rule_id sized to fit exactly under the old guard
        // passed it and then panicked past the 512-byte frame when the trailer
        // was written. Reserving the whole trailer makes the fallback correct:
        // either the full trailer fits and is written, or rule_id_len is 0.
        let app_id_trailer = if app_id != 0 { 2usize } else { 0usize };
        let rule_id_trailer_bytes: usize = 1 + 1 + 8 + 4 + 8 + 8 + 1 + app_id_trailer;
        let rule_id_len = if rule_id.len() <= u16::MAX as usize
            && pos + 2 + rule_id.len() + rule_id_trailer_bytes <= buf.len()
        {
            rule_id.len()
        } else {
            0
        };
        buf[pos..pos + 2].copy_from_slice(&(rule_id_len as u16).to_le_bytes());
        pos += 2;
        if rule_id_len != 0 {
            buf[pos..pos + rule_id_len].copy_from_slice(&rule_id[..rule_id_len]);
            pos += rule_id_len;
        }
        // #10888: current TCP handshake state follows the variable rule id;
        // zero retains legacy import semantics for old producers.
        buf[pos] = tcp_handshake_state;
        pos += 1;
        // #12187: a final byte carries ordinary SNAT provenance: 0 unknown,
        // 1 dynamic, 2 static. The absent-byte legacy default is unknown.
        buf[pos] = source_nat_provenance_to_wire(source_nat_static);
        pos += 1;
        // #13965: append the PPTP call-id pair used to derive the discriminator.
        // Zero means absent, preserving fail-closed behavior on old producers.
        buf[pos..pos + 8].copy_from_slice(&pptp_call_ids.to_le_bytes());
        pos += 8;
        // #15176: trailing NAT-scope ifindex (i32 LE), length-gated after
        // the PPTP pair. 0 = no scope recorded; old Go decoders length-skip.
        buf[pos..pos + 4].copy_from_slice(&nat_scope_ifindex.to_le_bytes());
        pos += 4;
        // #16217: trailing per-direction packet counters (u64 LE each),
        // length-gated after the NAT-scope ifindex. The scoped
        // completion-evidence gate on the peer reads these; an old Go
        // decoder length-skips them and imports zero (no evidence).
        buf[pos..pos + 8].copy_from_slice(&fwd_packets.to_le_bytes());
        pos += 8;
        buf[pos..pos + 8].copy_from_slice(&rev_packets.to_le_bytes());
        pos += 8;
        // #17780: the helper explicitly carries the app-timeout/log pair,
        // including when both values are zero. Older event frames omit this
        // length-gated byte; unknown values fail safe on the Go side.
        buf[pos] = u8::from(app_timeout_log_stated);
        pos += 1;
        // #19583: trailing L7 DPI `app_id` (u16 LE) appended only when nonzero
        // so legacy frames with `app_id == 0` stay byte-identical and old Go
        // decoders length-skip safely.
        if app_id != 0 {
            buf[pos..pos + 2].copy_from_slice(&app_id.to_le_bytes());
            pos += 2;
        }

        // Write header
        let payload_len = (pos - FRAME_HEADER_SIZE) as u32;
        write_header(&mut buf, payload_len, msg_type, seq);

        EventFrame {
            data: buf,
            len: pos as u16,
            seq,
        }
    }
    /// Encode a SessionClose (type 2) frame -- minimal payload.
    /// #919/#922: extended with ingress_zone_id + egress_zone_id after the
    /// flags byte. #3075: widened those fields from u8 to u16 LE so stable
    /// name-hash zone IDs > 255 round-trip. #9752 adds a length-gated
    /// purge-retirement marker after the routing domain. #11070 appends the
    /// ingress ifindex/VLAN pair after that marker, preserving its legacy offset.
    /// #19045 appends the 8-byte LE `session_id` after the ingress pair so
    /// streamed closes carry exact incarnation identity for fallback fencing
    /// and scoped deletes (older Go decoders length-skip the trailing 8 bytes).
    #[cfg(test)]
    pub(crate) fn encode_session_close(
        seq: u64,
        key: &SessionKey,
        owner_rg_id: i32,
        close_flags: u8,
        ingress_zone_id: u16,
        egress_zone_id: u16,
        purge_retirement: bool,
    ) -> Self {
        Self::encode_session_close_with_ingress(
            seq,
            key,
            owner_rg_id,
            close_flags,
            ingress_zone_id,
            egress_zone_id,
            purge_retirement,
            0,
            0,
        )
    }

    #[cfg(test)]
    pub(crate) fn encode_session_close_with_ingress(
        seq: u64,
        key: &SessionKey,
        owner_rg_id: i32,
        close_flags: u8,
        ingress_zone_id: u16,
        egress_zone_id: u16,
        purge_retirement: bool,
        ingress_ifindex: u32,
        ingress_vlan_id: u16,
    ) -> Self {
        Self::encode_session_close_with_identity(
            seq,
            key,
            owner_rg_id,
            close_flags,
            ingress_zone_id,
            egress_zone_id,
            purge_retirement,
            ingress_ifindex,
            ingress_vlan_id,
            0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn encode_session_close_with_identity(
        seq: u64,
        key: &SessionKey,
        owner_rg_id: i32,
        close_flags: u8,
        ingress_zone_id: u16,
        egress_zone_id: u16,
        purge_retirement: bool,
        ingress_ifindex: u32,
        ingress_vlan_id: u16,
        session_id: u64,
    ) -> Self {
        let mut buf = [0u8; EVENT_FRAME_CAPACITY];
        let mut pos = FRAME_HEADER_SIZE;

        let is_v6 = key.addr_family == libc::AF_INET6 as u8;

        // [0] AddrFamily
        buf[pos] = if is_v6 { 6 } else { 4 };
        pos += 1;

        // [1] Protocol
        buf[pos] = key.protocol;
        pos += 1;

        // [2:4] SrcPort
        buf[pos..pos + 2].copy_from_slice(&key.src_port.to_le_bytes());
        pos += 2;

        // [4:6] DstPort
        buf[pos..pos + 2].copy_from_slice(&key.dst_port.to_le_bytes());
        pos += 2;

        // SrcIP, DstIP
        pos = write_ip(&mut buf, pos, key.src_ip, is_v6);
        pos = write_ip(&mut buf, pos, key.dst_ip, is_v6);

        // OwnerRGID i32 LE (#2467: widened from i16, see encode_session_open).
        buf[pos..pos + 4].copy_from_slice(&owner_rg_id.to_le_bytes());
        pos += 4;

        // Flags
        buf[pos] = close_flags;
        pos += 1;

        // #3075: IngressZoneID u32 LE, EgressZoneID u32 LE (widened from u8).
        buf[pos..pos + 2].copy_from_slice(&ingress_zone_id.to_le_bytes());
        pos += 2;
        buf[pos..pos + 2].copy_from_slice(&egress_zone_id.to_le_bytes());
        pos += 2;

        // #7188: the tunnel discriminator (u64 LE), trailing/length-gated after
        // the #3075 zone ids. A close names the session to RETRACT, and for
        // protocol 47 the 5-tuple names two tunnels at once — so a close that
        // could not carry the discriminator would retract the wrong one, or
        // (once the receiver refuses an inexpressible protocol-47 key) neither.
        // An old Go decoder length-skips these 8 bytes.
        buf[pos..pos + 8].copy_from_slice(&key.discriminator.to_wire().to_le_bytes());
        pos += 8;

        // #7239 (#7160/#2387): the ROUTING DOMAIN (u32 LE), trailing after the
        // #7188 discriminator, for the same reason #7188 needed to be here at
        // all. A close names the session to RETRACT, and two routing instances
        // sharing a 5-tuple are two sessions — so a close that could not carry
        // the domain would retract the wrong tenant's session, or none. The
        // open frame carries it, so the close must too or the two frames name
        // different keys. An old Go decoder length-skips these 4 bytes and
        // retracts in the default instance, which is what it did before the
        // field existed.
        buf[pos..pos + 4].copy_from_slice(
            &crate::session::routing_domain_to_wire(key.routing_domain).to_le_bytes(),
        );
        pos += 4;

        // #9752: purge-retirement marker (u8: 0/1), length-gated after the
        // routing domain. It retains its legacy offset so older Go decoders
        // continue to read it correctly. A close that retires exactly its key
        // must not make the peer retract companions the purge deliberately
        // preserved; every downstream retraction (Go mirror, cluster delete,
        // helper import) acts forward-only when the marker is set.
        buf[pos] = u8::from(purge_retirement);
        pos += 1;

        // #11070: ingress session identity lets the receiver apply RG
        // ownership to close deltas using the same per-session predicate.
        // It follows the legacy marker so an older Go decoder does not mistake
        // an ifindex byte for the purge bit.
        buf[pos..pos + 4].copy_from_slice(&ingress_ifindex.to_le_bytes());
        pos += 4;
        buf[pos..pos + 2].copy_from_slice(&ingress_vlan_id.to_le_bytes());
        pos += 2;

        // #19045: trailing session_id (u64 LE), length-gated after the #11070
        // ingress identity so streamed Closes carry the closed incarnation's ID
        // (older Go decoders length-skip these 8 bytes).
        buf[pos..pos + 8].copy_from_slice(&session_id.to_le_bytes());
        pos += 8;

        let payload_len = (pos - FRAME_HEADER_SIZE) as u32;
        write_header(&mut buf, payload_len, MSG_SESSION_CLOSE, seq);

        EventFrame {
            data: buf,
            len: pos as u16,
            seq,
        }
    }
}

/// Compute the close flags byte from a SessionDelta.
pub(crate) fn close_flags(delta: &SessionDelta) -> u8 {
    let mut flags: u8 = 0;
    if delta.fabric_redirect_sync
        || delta.decision.resolution.disposition == ForwardingDisposition::FabricRedirect
    {
        flags |= FLAG_FABRIC_REDIRECT;
    }
    if delta.metadata.fabric_ingress {
        flags |= FLAG_FABRIC_INGRESS;
    }
    flags
}
