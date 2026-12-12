//! #9519: an established-session HIT must be validated against the packet's
//! live ingress authority — bound through the REAL poll path.
//!
//! Fixture: the inbound DNAT service of the #9382 cells. A client on the WAN
//! (`reth0.80`, zone `wan`) reaches `172.16.80.8:443`, translated to
//! `10.0.61.102:8443` behind `reth1.0` (zone `lan`). A third interface,
//! `reth2.0` in zone `dmz`, is the FOREIGN arrival: the same 5-tuple presented
//! from a zone that did not admit the flow.
//!
//! Instruments are the poll's own counters — `tx` (forwarded),
//! `policy_revoked_sessions`, `filter_revoked_sessions`, `host_inbound_deny`,
//! `foreign_authority_drops` — and the session table's row count. Every cell
//! carries a positive control on the same table, so a zero cannot come from a
//! fixture that forwards nothing. The PRIMARY assertion of each cell is written
//! on a counter that exists without this change, so the cell also reds at base
//! for the stated reason rather than failing to compile.

#![allow(unused_imports)]

use super::test_fixtures::*;
use super::tests_support::*;
use super::*;
use crate::nat::NatDecision;
use crate::session::{
    SessionDecision, SessionDeltaKind, SessionKey, SessionMetadata, SessionOrigin,
    reverse_session_key,
};
use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};
use crate::test_zone_ids::*;
use crate::{
    FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceAddressSnapshot, InterfaceSnapshot,
    NeighborSnapshot, PolicyApplicationSnapshot, PolicyRuleSnapshot, ZoneSnapshot,
};
use std::net::{IpAddr, Ipv4Addr};

const WAN_IFINDEX: i32 = 12;
const LAN_IFINDEX: i32 = 24;
const DMZ_IFINDEX: i32 = 26;
const AUTHORITY_DMZ_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x02, 0x00, 0x01];
const CLIENT: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const VIP: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 8);
const REAL: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 102);
const LAN_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 1);
const CLIENT_PORT: u16 = 54321;
const VIP_PORT: u16 = 443;
const REAL_PORT: u16 = 8443;

#[derive(Clone, Copy)]
struct Posture {
    wan_permit: bool,
    dmz_permit: bool,
    dmz_filter_discards_443: bool,
    dmz_host_inbound: bool,
    dmz_junos_host_deny: bool,
    lo0_discards_ssh: bool,
    // #15664: a `lan -> junos-host then permit` rule (any application) that
    // admits the host-bound SSH session, so its counter can be watched.
    lan_junos_host_permit: bool,
    // #15664: a `dmz -> junos-host then permit` rule, so a foreign (dmz)
    // arrival's own re-check PERMITS (and pre-fix counted) the packet.
    dmz_junos_host_permit: bool,
}

const WAN_ONLY: Posture = Posture {
    wan_permit: true,
    dmz_permit: false,
    dmz_filter_discards_443: false,
    dmz_host_inbound: true,
    dmz_junos_host_deny: false,
    lo0_discards_ssh: false,
    lan_junos_host_permit: false,
    dmz_junos_host_permit: false,
};

fn forwarding(p: Posture) -> ForwardingState {
    let mut s = inbound_dnat_snapshot(wan_to_lan_permit("10.0.61.102/32", "wan-in"));
    if !p.wan_permit {
        s.policies.retain(|rule| rule.from_zone != "wan");
    }
    s.zones.push(ZoneSnapshot {
        name: "dmz".to_string(),
        id: TEST_DMZ_ZONE_ID,
        host_inbound_configured: true,
        host_inbound_system_services: if p.dmz_host_inbound {
            vec!["any-service".to_string()]
        } else {
            Vec::new()
        },
        ..Default::default()
    });
    s.interfaces.push(InterfaceSnapshot {
        name: "reth2.0".to_string(),
        zone: "dmz".to_string(),
        linux_name: "ge-0-0-2".to_string(),
        ifindex: DMZ_IFINDEX,
        mtu: 1500,
        hardware_addr: "02:bf:72:02:00:01".to_string(),
        filter_input_v4: if p.dmz_filter_discards_443 {
            "dmz-edge".to_string()
        } else {
            String::new()
        },
        ..Default::default()
    });
    if p.dmz_permit {
        s.policies.push(PolicyRuleSnapshot {
            name: "dmz-in".to_string(),
            from_zone: "dmz".to_string(),
            to_zone: "lan".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["10.0.61.102/32".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "permit".to_string(),
            ..Default::default()
        });
    }
    if p.dmz_filter_discards_443 {
        s.filters.push(FirewallFilterSnapshot {
            name: "dmz-edge".to_string(),
            family: "inet".to_string(),
            terms: vec![FirewallTermSnapshot {
                name: "no-443".to_string(),
                protocols: vec!["tcp".to_string()],
                destination_ports: vec!["443".to_string()],
                action: "discard".to_string(),
                syslog: false,
                reject_message_type: String::new(),
                ..Default::default()
            }],
            ..Default::default()
        });
    }
    if p.dmz_junos_host_deny {
        s.policies.push(PolicyRuleSnapshot {
            name: "dmz-no-host".to_string(),
            from_zone: "dmz".to_string(),
            to_zone: "junos-host".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "deny".to_string(),
            ..Default::default()
        });
    }
    if p.lan_junos_host_permit {
        s.policies.push(PolicyRuleSnapshot {
            name: "lan-host-permit".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "junos-host".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "permit".to_string(),
            ..Default::default()
        });
    }
    if p.dmz_junos_host_permit {
        s.policies.push(PolicyRuleSnapshot {
            name: "dmz-host-permit".to_string(),
            from_zone: "dmz".to_string(),
            to_zone: "junos-host".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "permit".to_string(),
            ..Default::default()
        });
    }
    if p.lo0_discards_ssh {
        s.filters.push(FirewallFilterSnapshot {
            name: "protect-re".to_string(),
            family: "inet".to_string(),
            terms: vec![FirewallTermSnapshot {
                name: "no-ssh".to_string(),
                protocols: vec!["tcp".to_string()],
                destination_ports: vec!["22".to_string()],
                action: "discard".to_string(),
                syslog: false,
                reject_message_type: String::new(),
                ..Default::default()
            }],
            ..Default::default()
        });
        s.flow.lo0_filter_input_v4 = "protect-re".to_string();
    }
    build_forwarding_state(&s)
}

pub(super) fn binding(ifindex: i32) -> BindingWorker {
    let mut b = BindingWorker::new_for_mirror_test(0, 0, ifindex, 0);
    b.interface = Arc::<str>::from(match ifindex {
        WAN_IFINDEX => "reth0.80",
        LAN_IFINDEX => "reth1.0",
        _ => "reth2.0",
    });
    b
}

fn tag_wan_ingress_vlan(arrival: i32, frame: &mut Vec<u8>, meta: &mut UserspaceDpMeta) {
    if arrival != WAN_IFINDEX {
        return;
    }
    // reth0.80 is a tagged logical interface. Its packets must carry VID 80
    // in both the descriptor metadata and the Ethernet frame, and the shim
    // reports tag presence alongside the VID.
    frame.splice(12..12, [0x81, 0x00, 0x00, 80]);
    meta.ingress_vlan_id = 80;
    meta.ingress_vlan_present = 1;
    meta.l3_offset += 4;
    meta.l4_offset += 4;
    meta.payload_offset += 4;
    meta.pkt_len = frame.len() as u16;
}

fn tcp(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    flags: u8,
    arrival: i32,
) -> (Vec<u8>, UserspaceDpMeta) {
    let dst_mac = match arrival {
        WAN_IFINDEX => TEST_WAN_MAC,
        LAN_IFINDEX => TEST_LAN_MAC,
        DMZ_IFINDEX => AUTHORITY_DMZ_MAC,
        other => panic!("9519 fixture has no destination MAC for ingress ifindex {other}"),
    };
    let mut frame = build_txn_tcp_syn_frame_v4(src, dst, sport, dport, flags, dst_mac);
    // #16042: the shared builder hardcodes ack=0/seq=1. An ACK-bearing
    // segment in this fixture acks the peer's SYN (seq 1), so its ack
    // must be 2 or the handshake ack gate correctly refuses promotion.
    if flags & TCP_ACK != 0 {
        frame[42..46].copy_from_slice(&2u32.to_be_bytes());
    }
    let mut meta = txn_meta_v4(arrival as u32, flags, frame.len() as u16);
    tag_wan_ingress_vlan(arrival, &mut frame, &mut meta);
    (frame, meta)
}

fn client_ack(arrival: i32) -> (Vec<u8>, UserspaceDpMeta) {
    tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_ACK, arrival)
}

fn server_ack(arrival: i32) -> (Vec<u8>, UserspaceDpMeta) {
    tcp(REAL, CLIENT, REAL_PORT, CLIENT_PORT, TCP_ACK, arrival)
}

fn drive_on(
    b: &mut BindingWorker,
    fw: &ForwardingState,
    sessions: &mut SessionTable,
    packet: (Vec<u8>, UserspaceDpMeta),
) -> DebugPollCounters {
    let ha_state = txn_ha_state();
    let (batch, dbg) =
        txn_run_descriptor_checked(b, sessions, fw, &ha_state, &packet.0, packet.1, true);
    assert_eq!(
        batch.validated_packets, 1,
        "authority fixture must pass descriptor validation"
    );
    dbg
}

/// A fresh binding per packet, so a flow-cache entry one packet seeded cannot
/// serve the next. The seeding cell is the one place that reuses a binding.
pub(super) fn drive(
    fw: &ForwardingState,
    sessions: &mut SessionTable,
    packet: (Vec<u8>, UserspaceDpMeta),
) -> DebugPollCounters {
    let mut b = binding(packet.1.ingress_ifindex as i32);
    drive_on(&mut b, fw, sessions, packet)
}

pub(super) fn session_count(sessions: &SessionTable) -> usize {
    let mut n = 0;
    sessions.iter_with_origin(|_k, _d, _m, _o| n += 1);
    n
}

fn closing_pair_keys(
    sessions: &SessionTable,
) -> (crate::session::SessionKey, crate::session::SessionKey) {
    let mut forward = None;
    sessions.iter_with_origin(|key, decision, metadata, _origin| {
        if !metadata.is_reverse {
            forward = Some((key.clone(), decision.nat));
        }
    });
    let (forward, nat) = forward.expect("session pair has a forward half");
    let reverse = reverse_session_key(&forward, nat);
    (forward, reverse)
}

fn shared_closing_copies(
    sessions: &SessionTable,
) -> std::sync::Arc<crate::afxdp::ShardedSharedSessions>
{
    let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let mut entries = shared.lock().expect("shared session lock");
    sessions.iter_with_origin(|key, decision, metadata, origin| {
        entries.insert(
            key.clone(),
            crate::afxdp::SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: key.clone(),
            decision,
            metadata: metadata.clone(),
            leak_incarnation: 0,
            origin,
            protocol: key.protocol,
            tcp_flags: 0,
            generation: 0,
            session_id: sessions.session_id_for(key),
            tcp_close_class: sessions.close_class_wire_for(key), tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
            source_nat_static: None, },
        );
    });
    drop(entries);
    shared
}

fn drive_with_shared(
    fw: &ForwardingState,
    sessions: &mut SessionTable,
    packet: (Vec<u8>, UserspaceDpMeta),
    shared: &std::sync::Arc<crate::afxdp::ShardedSharedSessions>,
) -> DebugPollCounters {
    let mut b = binding(packet.1.ingress_ifindex as i32);
    let (batch, dbg) = txn_run_descriptor_with_shared_sessions(
        &mut b,
        sessions,
        fw,
        &txn_ha_state(),
        &packet.0,
        packet.1,
        shared,
    );
    assert_eq!(batch.validated_packets, 1);
    dbg
}

/// Admit the WAN client's SYN under `fw`; returns the table holding the pair.
fn admitted(fw: &ForwardingState) -> SessionTable {
    let mut sessions = SessionTable::new();
    let dbg = drive(
        fw,
        &mut sessions,
        tcp(
            CLIENT,
            VIP,
            CLIENT_PORT,
            VIP_PORT,
            TCP_FLAG_SYN,
            WAN_IFINDEX,
        ),
    );
    assert_eq!(
        dbg.tx, 1,
        "the WAN SYN must be ADMITTED and forwarded, or nothing below exercises an \
         established session"
    );
    assert_eq!(
        session_count(&sessions),
        2,
        "admission must install the forward + reverse pair"
    );
    sessions
}

#[test]
fn a_denied_zone_cannot_ride_another_zones_validated_session_9519() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let owner = drive(&fw, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!(
        owner.tx, 1,
        "control: the owner's ACK forwards — and re-derives the entry, so it is now \
         FRESH for this generation, the state in which the issue says nothing is \
         checked at all"
    );
    let foreign = drive(&fw, &mut sessions, client_ack(DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz packet must HIT the wan session, or this cell is exercising the \
         miss path rather than the defect"
    );
    assert_eq!(
        foreign.tx, 0,
        "dmz has no policy to lan. Forwarding this packet means it inherited wan's \
         permit and DNAT from a live session without dmz's policy ever being asked \
         (#9519)"
    );
    assert_eq!(
        session_count(&sessions),
        2,
        "the refusal drops the packet, not the session"
    );
    assert_eq!(
        foreign.foreign_authority_drops, 1,
        "and it is counted as a foreign-authority drop"
    );
}

#[test]
fn a_foreign_packet_does_not_revoke_the_session_it_hit_9519() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let foreign = drive(&fw, &mut sessions, client_ack(DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz packet must HIT the not-yet-revalidated wan session"
    );
    assert_eq!(
        foreign.policy_revoked_sessions, 0,
        "the session belongs to wan, and a packet from dmz cannot speak for it. On \
         3b24fe26e this was 1: one ACK spoofed from dmz tore down wan's live flow, \
         because #9384 re-derives from the packet's arrival zone and nothing \
         checked the packet belonged to the session (#9519)"
    );
    assert_eq!(
        session_count(&sessions),
        2,
        "the wan pair must still be installed"
    );
    assert_eq!(foreign.tx, 0, "the dmz packet itself is not forwarded");
    let owner = drive(&fw, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!(
        owner.tx, 1,
        "and the owner is still SERVED: the survival is functional, not a row count"
    );
    assert_eq!(foreign.foreign_authority_drops, 1);
}

#[test]
fn a_foreign_zones_permit_does_not_shield_the_owner_from_its_own_policy_9519() {
    let admitted_under = forwarding(Posture {
        dmz_permit: true,
        ..WAN_ONLY
    });
    let mut sessions = admitted(&admitted_under);
    // The operator withdraws wan's access to the server; dmz keeps its own.
    let live = forwarding(Posture {
        wan_permit: false,
        dmz_permit: true,
        ..WAN_ONLY
    });
    let foreign = drive(&live, &mut sessions, client_ack(DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz packet must HIT the wan session"
    );
    assert_eq!(
        foreign.tx, 1,
        "dmz IS permitted to the server, so its packet is forwarded: a foreign \
         arrival is adjudicated, not blanket-dropped (#9519)"
    );
    assert_eq!(foreign.policy_revoked_sessions, 0);
    let owner = drive(&live, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!(
        owner.policy_revoked_sessions, 1,
        "wan's permit was withdrawn, so the OWNER's next packet must revoke. 0 \
         means dmz's permit re-derived and re-stamped wan's entry FRESH and shielded \
         it from wan's own narrowed policy (#9519)"
    );
    assert_eq!(
        session_count(&sessions),
        0,
        "the revoked pair must be torn down"
    );
}

#[test]
fn drop_foreign_knob_drops_a_permitted_foreign_hit_16044() {
    // Admit under dmz-permit so the foreign packet's own zone permits it:
    // the default adjudicates in place and forwards on the owner's entry.
    let admitted_under = forwarding(Posture {
        dmz_permit: true,
        ..WAN_ONLY
    });
    let mut sessions = admitted(&admitted_under);
    let mut live = forwarding(Posture {
        dmz_permit: true,
        ..WAN_ONLY
    });
    live.drop_foreign_session_hits = true;
    let foreign = drive(&live, &mut sessions, client_ack(DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz packet must HIT the wan session, or this cell exercises the miss path"
    );
    assert_eq!(
        foreign.tx, 0,
        "knob on: a dmz-permitted foreign hit is dropped, not forwarded on the \
         owner's DNAT/egress (#16044)"
    );
    assert_eq!(
        foreign.foreign_authority_drops, 1,
        "and it is counted as a foreign-authority drop"
    );
    assert_eq!(
        session_count(&sessions),
        2,
        "the knob drops the packet, never the owner's session"
    );
    // Control on the same table with the knob off: the next owner packet
    // still forwards (the drop did not act on the session).
    let owner = drive(&live, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!(
        owner.tx, 1,
        "control: the owner is still served after the foreign drop"
    );
}

#[test]
fn a_reply_from_a_zone_the_flow_did_not_go_to_is_dropped_9519() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let owner = drive(&fw, &mut sessions, server_ack(LAN_IFINDEX));
    assert_eq!(
        owner.session_hit, 1,
        "control: the server's reply from lan hits the reverse companion"
    );
    assert_eq!(owner.tx, 1, "control: and is forwarded back to the client");
    let foreign = drive(&fw, &mut sessions, server_ack(DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz copy of the reply must HIT the reverse companion"
    );
    assert_eq!(
        foreign.tx, 0,
        "the flow went to lan; a reply arriving from dmz did not come back from \
         where the flow went and has no dmz policy admitting it (#9519, #7169's \
         rule on the direct reverse hit)"
    );
    assert_eq!(session_count(&sessions), 2);
    assert_eq!(foreign.foreign_authority_drops, 1);
    assert_eq!(owner.foreign_authority_drops, 0);
}

#[test]
fn a_foreign_interfaces_static_filter_does_not_revoke_the_owners_session_9519() {
    let fw = forwarding(Posture {
        dmz_permit: true,
        dmz_filter_discards_443: true,
        ..WAN_ONLY
    });
    let mut sessions = admitted(&fw);
    let foreign = drive(&fw, &mut sessions, client_ack(DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz packet must HIT the wan session"
    );
    assert_eq!(
        foreign.filter_revoked_sessions, 0,
        "dmz's input filter discards tcp/443 — for dmz's packets. #7212 revoked the \
         session on that verdict, so a packet spoofed onto dmz tore down wan's flow \
         through the FILTER exactly as #9384 did through policy (#9519)"
    );
    assert_eq!(session_count(&sessions), 2);
    assert_eq!(
        foreign.tx, 0,
        "control: dmz is PERMITTED by policy, so only the dmz filter can have \
         dropped this packet — the filter is live, the revocation is what is gone"
    );
    let owner = drive(&fw, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!(owner.tx, 1, "and the owner is still served");
}

#[test]
fn a_foreign_packet_never_seeds_the_flow_cache_9519() {
    let fw = forwarding(Posture {
        dmz_permit: true,
        ..WAN_ONLY
    });
    let mut sessions = admitted(&fw);
    let mut wan = binding(WAN_IFINDEX);
    let o1 = drive_on(&mut wan, &fw, &mut sessions, client_ack(WAN_IFINDEX));
    let o2 = drive_on(&mut wan, &fw, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!((o1.tx, o2.tx), (1, 1), "control: both owner ACKs forward");
    assert_eq!(
        (o1.session_hit, o2.session_hit),
        (1, 0),
        "control: the OWNER's second ACK on the same binding is served from the \
         flow cache the first one seeded. If both hit the table, this harness does \
         not seed and the foreign assertion below is vacuous"
    );
    let mut dmz = binding(DMZ_IFINDEX);
    let f1 = drive_on(&mut dmz, &fw, &mut sessions, client_ack(DMZ_IFINDEX));
    let f2 = drive_on(&mut dmz, &fw, &mut sessions, client_ack(DMZ_IFINDEX));
    assert_eq!((f1.tx, f2.tx), (1, 1), "dmz is permitted, so both forward");
    assert_eq!(
        f2.session_hit, 1,
        "a FOREIGN packet must never seed the flow cache: the cache keys on logical \
         ingress, so a descriptor seeded here would serve dmz's later packets with no \
         authority check at all (#9519)"
    );
}

/// An SSH session from the lan host to the firewall's own lan address, installed
/// by its handshake SYN. Returned fresh so the caller decides what touches it.
fn host_bound_ssh_session(fw: &ForwardingState) -> SessionTable {
    let mut sessions = SessionTable::new();
    let syn = drive(fw, &mut sessions, ssh(TCP_FLAG_SYN, LAN_IFINDEX));
    assert_eq!(
        (syn.local, session_count(&sessions)),
        (1, 1),
        "the lan host's SSH SYN to the firewall's own lan address must be delivered \
         and install one host-bound session, or nothing below hits one"
    );
    sessions
}

fn ssh(flags: u8, arrival: i32) -> (Vec<u8>, UserspaceDpMeta) {
    tcp(REAL, LAN_ADDRESS, 40000, 22, flags, arrival)
}


/// #15947 (H29-01 LocalDelivery arm, fold): a FOREIGN arrival's RST must
/// not tear down another actor's host-bound session. The LocalDelivery
/// RST-invalidate collection sits before the host-inbound/lo0/junos-host
/// gates, so it is gated on `may_revoke` — the same authority the deny
/// branches require before revoking. The owner RST is the positive
/// control: with the knob on it DOES invalidate (the collected teardown
/// is visible in the binding scratch the poll body leaves behind; the
/// lifecycle drain that executes it is worker-loop machinery this
/// descriptor driver does not run).
#[test]
fn foreign_rst_cannot_invalidate_host_bound_session_15947() {
    let mut fw = forwarding(WAN_ONLY);
    fw.tcp_rst_invalidate_session = true;
    let mut sessions = host_bound_ssh_session(&fw);
    // Foreign (dmz) RST on lan's host-bound session: hits, but may not act.
    let mut dmz = binding(DMZ_IFINDEX);
    let foreign = drive_on(&mut dmz, &fw, &mut sessions, ssh(TCP_RST, DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz RST must HIT lan's host-bound session"
    );
    assert!(
        dmz.scratch.scratch_rst_teardowns.is_empty(),
        "a foreign RST must not queue an rst-invalidate teardown for \
         another actor's session (pre-fix this queued unconditionally)"
    );
    assert_eq!(
        session_count(&sessions),
        1,
        "the host-bound session survives a foreign RST"
    );
    // Positive control: the OWNER's RST (lan, may_revoke) does queue it.
    let mut lan = binding(LAN_IFINDEX);
    let owner = drive_on(&mut lan, &fw, &mut sessions, ssh(TCP_RST, LAN_IFINDEX));
    assert_eq!(owner.session_hit, 1, "control: the owner's RST hits");
    assert_eq!(
        lan.scratch.scratch_rst_teardowns.len(),
        1,
        "control: an owner RST with rst-invalidate-session on queues \
         exactly one teardown, or the empty foreign queue above \
         measures nothing"
    );
}
/// The owner control and the foreign packets use SEPARATE tables on purpose.
/// Before #9563 the owner's own first ACK tore this host-bound session down,
/// through the #8356 re-derivation judging it by a zone pair. The re-derivation
/// now declines host-bound sessions. Separate tables still keep this cell
/// independent of any revocation the owner's own packets could cause.
#[test]
fn a_foreign_zone_is_held_to_its_own_host_inbound_services_9519() {
    let fw = forwarding(Posture {
        dmz_host_inbound: false,
        ..WAN_ONLY
    });

    let mut control = host_bound_ssh_session(&fw);
    let owner = drive(&fw, &mut control, ssh(TCP_ACK, LAN_IFINDEX));
    assert_eq!(
        owner.session_hit, 1,
        "control: the owner's ACK hits the session"
    );
    assert_eq!(
        owner.host_inbound_deny, 0,
        "control: lan admits any-service, so the gate itself is not what denies below"
    );

    let mut sessions = host_bound_ssh_session(&fw);
    let foreign = drive(&fw, &mut sessions, ssh(TCP_ACK, DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz packet must HIT lan's host-bound session"
    );
    assert_eq!(
        foreign.host_inbound_deny, 1,
        "dmz admits NO host-inbound service. 0 means the gate judged a dmz packet by \
         the SESSION's zone and let it ride lan's SSH admission (#9519)"
    );
    assert_eq!(
        session_count(&sessions),
        1,
        "and the deny drops THAT packet: a packet from dmz cannot tear down lan's \
         host-bound session (#9519)"
    );

    let permitted = drive(&fw, &mut sessions, ssh(TCP_ACK, WAN_IFINDEX));
    assert_eq!(
        permitted.session_hit, 1,
        "a wan copy of the tuple hits the same session"
    );
    assert_eq!(
        (
            permitted.host_inbound_deny,
            permitted.policy_deny,
            permitted.local
        ),
        (0, 0, 1),
        "wan DOES admit any-service, so its packet is delivered: a foreign arrival is \
         held to its own zone's services, not refused outright (#9519)"
    );
    assert_eq!(
        session_count(&sessions),
        1,
        "and a foreign packet that is admitted still does not act on the session"
    );
}

fn rule_hits(fw: &ForwardingState, name: &str) -> u64 {
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    fw.policy
        .rules
        .iter()
        .find(|r| r.rule_id.contains(name))
        .map(|r| r.hit_counter.test_packet_count())
        .unwrap_or(u64::MAX)
}

fn icmp_type8_rule(name: &str, from_zone: &str, to_zone: &str, action: &str) -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        name: name.into(),
        from_zone: from_zone.into(),
        to_zone: to_zone.into(),
        source_addresses: vec!["any".into()],
        destination_addresses: vec!["any".into()],
        applications: vec!["junos-icmp-ping".into()],
        application_terms: vec![PolicyApplicationSnapshot {
            name: "junos-icmp-ping".into(),
            protocol: "icmp".into(),
            icmp_type: Some(8),
            ..Default::default()
        }],
        action: action.into(),
        ..Default::default()
    }
}

fn icmp_hit_forwarding() -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();

    for interface in &mut snapshot.interfaces {
        match interface.ifindex {
            WAN_IFINDEX => interface.redundancy_group = 1,
            LAN_IFINDEX => {
                interface.redundancy_group = 2;
                interface.addresses.push(InterfaceAddressSnapshot { family: "inet".into(), address: "10.0.61.1/24".into(), scope: 0, ..Default::default() });
            }
            _ => {}
        }
    }
    snapshot.policies = vec![
        icmp_type8_rule("lan-icmp-permit", "lan", "wan", "permit"),
        icmp_type8_rule("dmz-icmp-deny", "dmz", "wan", "deny"),
        icmp_type8_rule("wan-icmp-deny", "wan", "lan", "deny"),
    ];
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth2.0".into(),
        zone: "dmz".into(),
        linux_name: "ge-0-0-2".into(),
        ifindex: DMZ_IFINDEX,
        hardware_addr: "02:bf:72:02:00:01".into(),
        ..Default::default()
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-0.80".into(),
        ifindex: WAN_IFINDEX,
        family: "inet".into(),
        ip: "172.16.80.200".into(),
        mac: "02:bf:72:00:80:08".into(),
        state: "reachable".into(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-1".into(),
        ifindex: LAN_IFINDEX,
        family: "inet".into(),
        ip: REAL.to_string(),
        mac: "02:bf:72:01:00:01".into(),
        state: "reachable".into(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    build_forwarding_state(&snapshot)
}

fn established_icmp_hit(
    is_reverse: bool,
    forwarding_generation: Option<(u64, u32)>,
    seeded_owner_rg_id: Option<i32>,
) -> (SessionKey, SessionTable) {
    let forward_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_ICMP,
        src_ip: IpAddr::V4(REAL),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: 0x1234,
        dst_port: 0,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let nat = NatDecision::default();
    let key = if is_reverse {
        reverse_session_key(&forward_key, nat)
    } else {
        forward_key
    };
    let (ingress_zone, egress_zone, ingress_ifindex, egress_ifindex, mac, vlan) = if is_reverse {
        (
            TEST_WAN_ZONE_ID,
            TEST_LAN_ZONE_ID,
            WAN_IFINDEX,
            LAN_IFINDEX,
            TEST_LAN_MAC,
            0,
        )
    } else {
        (
            TEST_LAN_ZONE_ID,
            TEST_WAN_ZONE_ID,
            LAN_IFINDEX,
            WAN_IFINDEX,
            TEST_WAN_MAC,
            80,
        )
    };
    let decision = SessionDecision {
        resolution: crate::afxdp::ForwardingResolution {
            disposition: crate::afxdp::ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex,
            // reth0.80 transmits through its physical parent.
            tx_ifindex: if egress_ifindex == WAN_IFINDEX {
                11
            } else {
                egress_ifindex
            },
            tunnel_endpoint_id: 0,
            next_hop: Some(key.dst_ip),
            neighbor_mac: Some(mac),
            src_mac: Some(mac),
            tx_vlan_id: vlan,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat,
        install_table_domain: 0,
        install_table_check: 0,
    };
    // `icmp_hit_forwarding` puts WAN in RG 1 and LAN in RG 2.
    let live_owner_rg_id = if egress_ifindex == WAN_IFINDEX { 1 } else { 2 };
    let metadata = SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone,
    egress_zone,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: ingress_ifindex as u32,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: seeded_owner_rg_id.unwrap_or(live_owner_rg_id),
    fabric_ingress: false,
    is_reverse,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, };
    let mut sessions = SessionTable::new();
    if let Some((config_generation, fib_generation)) = forwarding_generation {
        sessions.set_forwarding_revalidation_gen(config_generation, fib_generation);
    }
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        metadata,
        SessionOrigin::ForwardFlow,
        crate::afxdp::neighbor::monotonic_nanos(),
        crate::ip_proto::PROTO_ICMP,
        0,
    ));
    (key, sessions)
}

fn drive_icmp_hit_with_events(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    ingress_ifindex: i32,
    icmp_type: u8,
) -> (
    BatchCounters,
    DebugPollCounters,
    crate::event_stream::EventStreamWorkerHandle,
    std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
) {
    let (src, dst, dst_mac) = match ingress_ifindex {
        LAN_IFINDEX => (REAL, Ipv4Addr::new(172, 16, 80, 200), TEST_LAN_MAC),
        DMZ_IFINDEX => (REAL, Ipv4Addr::new(172, 16, 80, 200), AUTHORITY_DMZ_MAC),
        WAN_IFINDEX => (Ipv4Addr::new(172, 16, 80, 200), REAL, TEST_WAN_MAC),
        other => panic!("unexpected ICMP test ingress {other}"),
    };
    let mut frame = build_icmp_echo_frame_v4(src, dst, 64, dst_mac);
    if icmp_type != 8 {
        rewrite_outer_icmpv4_type(&mut frame, 34, icmp_type);
    }
    let mut meta = txn_meta_v4(ingress_ifindex as u32, 0, frame.len() as u16);
    meta.protocol = crate::ip_proto::PROTO_ICMP;
    meta.payload_offset = 42;
    tag_wan_ingress_vlan(ingress_ifindex, &mut frame, &mut meta);
    let mut b = binding(ingress_ifindex);
    let (batch, dbg, event_handle, event_rx) = txn_run_descriptor_capturing_events(
        &mut b,
        sessions,
        forwarding,
        &txn_ha_state(),
        &frame,
        meta,
    );
    (batch, dbg, event_handle, event_rx)
}

#[test]
fn established_foreign_and_owner_icmp_denies_emit_policy_events_without_session_mutation_10980() {
    let fw = icmp_hit_forwarding();
    let policy_id = |name: &str| {
        fw.policy
            .rules
            .iter()
            .find(|rule| rule.rule_id.contains(name))
            .expect("ICMP deny policy")
            .policy_id
    };
    let cases = [
        (
            "foreign",
            DMZ_IFINDEX,
            8,
            policy_id("dmz-icmp-deny"),
            TEST_DMZ_ZONE_ID,
            TEST_WAN_ZONE_ID,
            false,
            true,
        ),
        (
            "owner-forward",
            LAN_IFINDEX,
            13,
            crate::policy::DEFAULT_POLICY_SENTINEL_ID,
            TEST_LAN_ZONE_ID,
            TEST_WAN_ZONE_ID,
            false,
            false,
        ),
        (
            "owner-reverse",
            WAN_IFINDEX,
            8,
            policy_id("wan-icmp-deny"),
            TEST_WAN_ZONE_ID,
            TEST_LAN_ZONE_ID,
            true,
            false,
        ),
    ];
    for (
        name,
        ingress_ifindex,
        icmp_type,
        expected_policy_id,
        expected_from_zone,
        expected_to_zone,
        is_reverse,
        foreign,
    ) in cases
    {
        let (key, mut sessions) = established_icmp_hit(is_reverse, Some((7, 9)), None);
        let (before_decision, before_metadata, before_origin) = sessions
            .entry_with_origin(&key)
            .expect("installed ICMP session");
        let before_forwarding_generation = sessions
            .probe_with_origin(&key)
            .expect("installed ICMP session")
            .0
            .forwarding_generation;
        let before_session_id = sessions.session_id_for(&key);
        let before_permit_hits = rule_hits(&fw, "lan-icmp-permit");
        let before_foreign_deny_hits = rule_hits(&fw, "dmz-icmp-deny");
        let before_reverse_deny_hits = rule_hits(&fw, "wan-icmp-deny");
        let before_default_hits = fw.policy.default_counter.test_packet_count();

        let (batch, dbg, event_handle, event_rx) =
            drive_icmp_hit_with_events(&fw, &mut sessions, ingress_ifindex, icmp_type);
        assert_eq!(batch.validated_packets, 1, "{name}: descriptor validation");
        assert_eq!(
            dbg.session_hit, 1,
            "{name}: must exercise an established hit"
        );
        assert_eq!(dbg.tx, 0, "{name}: denied packet must not transmit");
        assert_eq!(
            dbg.foreign_authority_drops,
            if foreign { 1 } else { 0 },
            "{name}: foreign drop accounting"
        );
        assert_eq!(
            session_count(&sessions),
            1,
            "{name}: session remains installed"
        );
        assert_eq!(
            sessions.session_id_for(&key),
            before_session_id,
            "{name}: session identity"
        );
        let (after_decision, after_metadata, after_origin) = sessions
            .entry_with_origin(&key)
            .expect("denied hit preserves session");
        let after_forwarding_generation = sessions
            .probe_with_origin(&key)
            .expect("denied hit preserves forwarding stamp")
            .0
            .forwarding_generation;
        assert_eq!(
            after_metadata.owner_rg_id, before_metadata.owner_rg_id,
            "{name}: owner RG"
        );
        assert_eq!(
            after_forwarding_generation, before_forwarding_generation,
            "{name}: forwarding-generation stamp"
        );
        assert_eq!(
            after_decision, before_decision,
            "{name}: forwarding decision"
        );
        assert_eq!(after_origin, before_origin, "{name}: session origin");
        assert_eq!(
            after_metadata.ingress_zone, before_metadata.ingress_zone,
            "{name}: ingress zone"
        );
        assert_eq!(
            after_metadata.egress_zone, before_metadata.egress_zone,
            "{name}: egress zone"
        );
        // #15947 adjudication (H30-01 vs H30-03 foreign deny-counter
        // conflict, resolved for CREDIT): a matched Deny/Reject is a rule
        // hit and charges its denying rule exactly once — the same
        // convention as the session-miss path (PolicyHitCount::Count),
        // the #15664 junos-host re-check, and the flow-cache cached-deny
        // replay. `without_counting` suppresses only the ADMITTING rule's
        // double-charge; it never exempted the denying rule. This cell
        // previously asserted zero for all deny counters, encoding the
        // H30-01 defect; the expectations below are the migrated ones.
        assert_eq!(
            rule_hits(&fw, "lan-icmp-permit"),
            before_permit_hits,
            "{name}: admitting permit hit counter must not charge a denied hit"
        );
        assert_eq!(
            rule_hits(&fw, "dmz-icmp-deny"),
            before_foreign_deny_hits + u64::from(name == "foreign"),
            "{name}: foreign deny charges dmz-icmp-deny exactly once (#15947)"
        );
        assert_eq!(
            rule_hits(&fw, "wan-icmp-deny"),
            before_reverse_deny_hits + u64::from(name == "owner-reverse"),
            "{name}: owner-reverse deny charges wan-icmp-deny exactly once (#15947)"
        );
        assert_eq!(
            fw.policy.default_counter.test_packet_count(),
            before_default_hits + u64::from(name == "owner-forward"),
            "{name}: owner-forward default deny charges the default counter exactly once (#15947)"
        );

        let event = event_rx
            .try_recv()
            .expect("established ICMP denial emits POLICY_DENY")
            .decode_dataplane_event()
            .expect("POLICY_DENY payload");
        assert_eq!(
            event.kind,
            crate::event_stream::codec::DataplaneEventKind::PolicyDeny,
            "{name}: event kind"
        );
        assert_eq!(event.action, 0, "{name}: silent deny action");
        assert_eq!(event.reason, 5, "{name}: transit policy denial reason");
        assert_eq!(
            event.policy_id, expected_policy_id,
            "{name}: policy attribution"
        );
        assert_eq!(
            u32::from(event.ingress_zone_id), expected_from_zone,
            "{name}: arrival zone"
        );
        assert_eq!(
            u32::from(event.egress_zone_id), expected_to_zone,
            "{name}: egress zone"
        );
        let (expected_src, expected_dst) = if is_reverse {
            (
                IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
                IpAddr::V4(REAL),
            )
        } else {
            (
                IpAddr::V4(REAL),
                IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
            )
        };
        assert_eq!(event.src_ip, expected_src, "{name}: source");
        assert_eq!(event.dst_ip, expected_dst, "{name}: destination");
        assert_eq!(
            event_handle.dataplane_event_stats().policy_deny.sent,
            1,
            "{name}: limiter path"
        );
        assert!(
            event_rx.try_recv().is_err(),
            "{name}: exactly one denial event per packet"
        );
    }
}

#[test]
fn foreign_session_hit_deny_credits_denying_rule_once_15947() {
    // Dedicated H30-01 deny-credit cell (foreign arm): an established hit
    // denied by the ARRIVAL zone's rule charges that denying rule exactly
    // once per denied packet, and never charges the admitting permit.
    // Two denied foreign hits charge +2; the session is untouched.
    let fw = icmp_hit_forwarding();
    let (key, mut sessions) = established_icmp_hit(false, Some((7, 9)), None);
    let permit0 = rule_hits(&fw, "lan-icmp-permit");
    let deny0 = rule_hits(&fw, "dmz-icmp-deny");
    for round in 1..=2u64 {
        let (_batch, dbg, _handle, _rx) =
            drive_icmp_hit_with_events(&fw, &mut sessions, DMZ_IFINDEX, 8);
        assert_eq!(dbg.session_hit, 1, "round {round}: established hit");
        assert_eq!(dbg.tx, 0, "round {round}: denied packet not transmitted");
        assert_eq!(
            dbg.foreign_authority_drops, 1,
            "round {round}: foreign authority drop"
        );
        assert_eq!(
            rule_hits(&fw, "dmz-icmp-deny"),
            deny0 + round,
            "round {round}: denying rule charged exactly once per denied hit"
        );
        assert_eq!(
            rule_hits(&fw, "lan-icmp-permit"),
            permit0,
            "round {round}: admitting permit never charged for a denied hit"
        );
        assert_eq!(
            session_count(&sessions),
            1,
            "round {round}: session untouched"
        );
        let _ = &key;
    }
}

#[test]
fn stale_foreign_icmp_hit_does_not_mutate_forwarding_session_12265() {
    let mut fw = icmp_hit_forwarding();
    let next_hop = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200));
    fw.neighbors
        .get_mut(&(WAN_IFINDEX, next_hop))
        .expect("WAN next-hop neighbor")
        .mac = [0x02, 0x00, 0x5e, 0x00, 0x12, 0x34];

    // The hand-built entry has the default invalid stamp; the descriptor
    // runner publishes (7, 9), so its foreign hit exercises stale revalidation.
    // A changed next-hop MAC makes any saved route decision visible, and an
    // unowned seed (RG 0) makes any saved owner-RG visible: the live route
    // egresses WAN, which is RG 1.
    let (key, mut sessions) = established_icmp_hit(false, None, Some(0));
    let (before_decision, before_metadata, _) = sessions
        .entry_with_origin(&key)
        .expect("installed ICMP session");
    let before_stamp = sessions
        .probe_with_origin(&key)
        .expect("installed forwarding stamp")
        .0
        .forwarding_generation;
    assert_eq!(
        before_stamp,
        crate::session::ForwardingGenerationStamp::default()
    );

    let (foreign_batch, foreign_dbg, _event_handle, _event_rx) =
        drive_icmp_hit_with_events(&fw, &mut sessions, DMZ_IFINDEX, 8);
    assert_eq!(foreign_batch.validated_packets, 1);
    assert_eq!(foreign_dbg.session_hit, 1);
    assert_eq!(foreign_dbg.foreign_authority_drops, 1);
    assert_eq!(foreign_dbg.tx, 0);

    let (after_foreign_decision, after_foreign_metadata, _) = sessions
        .entry_with_origin(&key)
        .expect("foreign denial preserves the session");
    let after_foreign_stamp = sessions
        .probe_with_origin(&key)
        .expect("foreign denial preserves forwarding stamp")
        .0
        .forwarding_generation;
    assert_eq!(
        after_foreign_decision, before_decision,
        "denied foreign packet must not save its re-resolved route"
    );
    assert_eq!(
        after_foreign_metadata.owner_rg_id, before_metadata.owner_rg_id,
        "denied foreign packet must not re-home the owner RG"
    );
    assert_eq!(
        after_foreign_stamp, before_stamp,
        "denied foreign packet must not consume the stale generation stamp"
    );

    // A subsequent owner still consumes the stale stamp and persists the live
    // route, proving the foreign packet did not suppress owner revalidation.
    let (owner_batch, owner_dbg, _event_handle, _event_rx) =
        drive_icmp_hit_with_events(&fw, &mut sessions, LAN_IFINDEX, 8);
    assert_eq!(owner_batch.validated_packets, 1);
    assert_eq!(owner_dbg.session_hit, 1);
    assert_eq!(owner_dbg.foreign_authority_drops, 0);
    assert_eq!(owner_dbg.tx, 1);
    let (owner_decision, owner_metadata, _) = sessions
        .entry_with_origin(&key)
        .expect("owner hit retains the session");
    let owner_stamp = sessions
        .probe_with_origin(&key)
        .expect("owner hit refreshes forwarding stamp")
        .0
        .forwarding_generation;
    assert_eq!(
        owner_decision.resolution.neighbor_mac,
        Some([0x02, 0x00, 0x5e, 0x00, 0x12, 0x34])
    );
    assert_eq!(owner_metadata.owner_rg_id, 1);
    assert_eq!(
        owner_stamp,
        crate::session::ForwardingGenerationStamp {
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
            valid: true,
        }
    );
}

/// #12265 ordering: an Owner RST that is also the session's first hit after a
/// FIB-generation bump persists its re-resolved route BEFORE the #10636
/// deferred close, as the inline #11373 write did. The #9412 HA close Update
/// clones the forward entry, so persisting after the close would publish the
/// old next-hop MAC to the peer while the local entry holds the new one.
#[test]
fn owner_close_update_carries_revalidated_route_12265() {
    let mut fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let _ = sessions.drain_deltas(16);
    let mut fwd = None;
    sessions.iter_with_origin(|k, d, m, _o| {
        if !m.is_reverse {
            fwd = Some((k.clone(), d.resolution.neighbor_mac));
        }
    });
    let (fwd_key, admitted_mac) = fwd.expect("admit must install a forward half");
    let new_mac = [0x02, 0x00, 0x5e, 0x00, 0x12, 0x34];
    assert_ne!(
        admitted_mac,
        Some(new_mac),
        "precondition: the session was admitted on the old next-hop MAC"
    );
    fw.neighbors
        .get_mut(&(LAN_IFINDEX, IpAddr::V4(REAL)))
        .expect("REAL neighbor")
        .mac = new_mac;

    // Publish FIB generation 10 so the admitted (7, 9) stamp is stale.
    let (frame, mut meta) = tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_RST, WAN_IFINDEX);
    meta.fib_generation = 10;
    let mut b = binding(WAN_IFINDEX);
    let (batch, dbg) = txn_run_descriptor_with_validation(
        &mut b,
        &mut sessions,
        &fw,
        &txn_ha_state(),
        &frame,
        meta,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 10,
            neighbor_generation: 0,
        },
    );
    assert_eq!(batch.validated_packets, 1);
    assert_eq!(dbg.session_hit, 1, "the owner RST must HIT the session");
    let (stored, _, _) = sessions
        .entry_with_origin(&fwd_key)
        .expect("the reset session is still installed");
    assert_eq!(
        stored.resolution.neighbor_mac,
        Some(new_mac),
        "the owner persists its re-resolved route"
    );
    let updates: Vec<_> = sessions
        .drain_deltas(16)
        .into_iter()
        .filter(|d| matches!(d.kind, SessionDeltaKind::Update))
        .collect();
    assert_eq!(updates.len(), 1, "exactly one HA close Update (#9412)");
    assert_eq!(updates[0].tcp_close_class, 3, "carrying the Reset class");
    assert_eq!(
        updates[0].decision.resolution.neighbor_mac,
        Some(new_mac),
        "the close Update must carry the route the owner persisted"
    );
}

#[test]
fn a_foreign_packet_is_not_counted_against_the_owners_rule_9519() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    let after_admit = rule_hits(&fw, "wan-in");
    assert_ne!(
        after_admit,
        u64::MAX,
        "the `wan-in` rule must exist, or every delta below is read off nothing"
    );
    let foreign = drive(&fw, &mut sessions, client_ack(DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz packet must HIT the wan session"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        rule_hits(&fw, "wan-in"),
        after_admit,
        "a dmz packet is not wan-in's traffic, whatever dmz's own policy says of it. \
         Counting it inflates `show security policies hit-count` for the rule that \
         admitted the session with packets that rule never saw (#9519)"
    );
    let owner = drive(&fw, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!(owner.tx, 1, "control: the owner's ACK forwards");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        rule_hits(&fw, "wan-in"),
        after_admit + 1,
        "control: the OWNER's established packet IS counted against its admitting \
         rule, or the zero delta above is not measuring the skip"
    );
    // #14656: counters are coalesced per-thread in every build; flush before asserting.
}

/// The `to-zone junos-host` half of host-bound authority. dmz's services admit
/// SSH, so the coarse gate passes; dmz's own junos-host policy denies it. The
/// question must be asked FROM dmz. The owner never sends an ACK here; before
/// #9563 that ACK would have revoked the session by zone pair.
#[test]
fn a_foreign_zone_is_held_to_its_own_junos_host_policy_9519() {
    let fw = forwarding(Posture {
        dmz_junos_host_deny: true,
        ..WAN_ONLY
    });
    let mut sessions = host_bound_ssh_session(&fw);
    let foreign = drive(&fw, &mut sessions, ssh(TCP_ACK, DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz packet must HIT lan's host-bound session"
    );
    assert_eq!(
        foreign.policy_deny, 1,
        "dmz has a `to-zone junos-host` deny. 0 means junos-host policy was asked from \
         the SESSION's zone, lan, which has none, and the dmz packet rode lan's host \
         access (#9519)"
    );
    assert_eq!(
        foreign.host_inbound_deny, 0,
        "control: dmz's services admit SSH, so the coarse gate is not what dropped it"
    );
    assert_eq!(
        session_count(&sessions),
        1,
        "and the deny drops THAT packet: it cannot tear down lan's session (#9519)"
    );
    let wan = drive(&fw, &mut sessions, ssh(TCP_ACK, WAN_IFINDEX));
    assert_eq!(
        (wan.host_inbound_deny, wan.policy_deny, wan.local),
        (0, 0, 1),
        "control: wan has no junos-host deny, so its copy is delivered — the deny above \
         is dmz's own"
    );
    assert_eq!(session_count(&sessions), 1);
}

/// #15664 foreign-arrival counting: a packet arriving on a FOREIGN zone
/// (dmz) that HITs an established `to-zone junos-host` session must not
/// increment ANY junos-host counter for that packet. dmz admits SSH
/// (any-service) and has its OWN `dmz-host-permit` junos-host permit, so
/// the foreign packet is DELIVERED through its own zone's re-check —
/// pre-fix the counting re-eval incremented `dmz-host-permit` for a
/// packet that is not an admitted session of that rule (the session was
/// admitted from lan); this goes RED (dmz rule reads 1). Post-fix
/// neither junos-host counter moves for the foreign packet. The owner's
/// own ACK is the positive control: it counts through lan's bound
/// handle.
#[test]
fn a_foreign_junos_host_hit_is_not_counted_15664() {
    let fw = forwarding(Posture {
        lan_junos_host_permit: true,
        dmz_junos_host_permit: true,
        ..WAN_ONLY
    });
    let mut sessions = host_bound_ssh_session(&fw);
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        rule_hits(&fw, "lan-host-permit"),
        1,
        "the admitting SYN counts once against lan-host-permit"
    );
    assert_eq!(rule_hits(&fw, "dmz-host-permit"), 0);
    let foreign = drive(&fw, &mut sessions, ssh(TCP_ACK, DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz packet must HIT lan's host-bound session"
    );
    assert_eq!(
        (foreign.host_inbound_deny, foreign.policy_deny, foreign.local),
        (0, 0, 1),
        "control: dmz admits the packet (its own junos-host permit), so \
         it is delivered — the question is purely whether it was CHARGED"
    );
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        rule_hits(&fw, "dmz-host-permit"),
        0,
        "#15664: a foreign-arrival packet must not increment the \
         foreign zone's junos-host counter through the hit re-check \
         (pre-fix the counting re-eval reads 1)"
    );
    assert_eq!(
        rule_hits(&fw, "lan-host-permit"),
        1,
        "#15664: ...nor the admitting rule's counter"
    );
    let owner = drive(&fw, &mut sessions, ssh(TCP_ACK, LAN_IFINDEX));
    assert_eq!(owner.session_hit, 1, "control: the owner's ACK hits");
    crate::filter::flush_recorded_filter_counters();
    crate::policy::flush_recorded_policy_hit_counters();
    assert_eq!(
        rule_hits(&fw, "lan-host-permit"),
        2,
        "control: the OWNER's established packet IS counted through the \
         bound handle, or the zero deltas above measure nothing"
    );
}

/// A terminal lo0 verdict on a FOREIGN packet drops that packet and does not tear
/// the owner's session down. The session is installed and first exercised under a
/// forwarding state with no lo0 filter, so only the filter can drop the last packet.
#[test]
fn a_foreign_packets_lo0_discard_does_not_tear_down_the_session_9519() {
    let install = forwarding(WAN_ONLY);
    let mut sessions = host_bound_ssh_session(&install);
    let unfiltered = drive(&install, &mut sessions, ssh(TCP_ACK, DMZ_IFINDEX));
    assert_eq!(
        (
            unfiltered.session_hit,
            unfiltered.policy_deny,
            unfiltered.local
        ),
        (1, 0, 1),
        "control: with no lo0 filter the dmz copy is delivered (dmz admits \
         any-service), so the drop below is the filter's"
    );
    let live = forwarding(Posture {
        lo0_discards_ssh: true,
        ..WAN_ONLY
    });
    let filtered = drive(&live, &mut sessions, ssh(TCP_ACK, DMZ_IFINDEX));
    assert_eq!(
        filtered.session_hit, 1,
        "the dmz packet must HIT the session"
    );
    assert_eq!(
        (filtered.policy_deny, filtered.host_inbound_deny),
        (1, 0),
        "the lo0 filter discards tcp/22, so this packet is dropped. The host-bound drop \
         arms count `local` as well as `policy_deny`, so `policy_deny` is the \
         instrument: it is 0 for the same packet in the unfiltered run above"
    );
    assert_eq!(
        session_count(&sessions),
        1,
        "a packet from dmz cannot tear down lan's host-bound session, even through a \
         terminal lo0 verdict (#9519)"
    );
}
/// Shape matrix shared by #10509 mechanism and #10591 production-window
/// quantification. Keep this at module scope so the sibling window module uses
/// the exact same forwarding builders and packet tuples rather than growing a
/// second fixture that can drift.
#[derive(Clone, Copy)]
pub(super) struct MatrixShape {
    pub(super) name: &'static str,
    pub(super) dmz_permit: bool,
    pub(super) dead_egress: bool,
    pub(super) default_permit: bool,
    pub(super) permit_control: bool,
}

pub(super) const MATRIX_SHAPES: [MatrixShape; 4] = [
    MatrixShape {
        name: "single-zone-equivalent-permit",
        dmz_permit: true,
        dead_egress: false,
        default_permit: false,
        permit_control: true,
    },
    MatrixShape {
        name: "single-zone-default-deny",
        dmz_permit: false,
        dead_egress: false,
        default_permit: false,
        permit_control: false,
    },
    MatrixShape {
        name: "multi-zone-dead-egress-default-deny",
        dmz_permit: false,
        dead_egress: true,
        default_permit: false,
        permit_control: false,
    },
    MatrixShape {
        name: "multi-zone-dead-egress-default-permit",
        dmz_permit: false,
        dead_egress: true,
        default_permit: true,
        permit_control: true,
    },
];

pub(super) fn matrix_forwarding(
    dmz_permit: bool,
    dead_egress: bool,
    default_permit: bool,
) -> ForwardingState {
    let mut snapshot = nat_snapshot();
    snapshot.source_nat_rules.clear();
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-0.80".to_string(),
        ifindex: WAN_IFINDEX,
        family: "inet".to_string(),
        ip: "172.16.80.200".to_string(),
        mac: "00:11:22:33:44:66".to_string(),
        state: "reachable".to_string(),
        ..Default::default()
    });
    snapshot.zones.push(ZoneSnapshot {
        name: "dmz".to_string(),
        id: TEST_DMZ_ZONE_ID,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["any-service".to_string()],
        ..Default::default()
    });
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth2.0".to_string(),
        zone: "dmz".to_string(),
        linux_name: "ge-0-0-2".to_string(),
        ifindex: DMZ_IFINDEX,
        mtu: 1500,
        hardware_addr: "02:bf:72:02:00:01".to_string(),
        ..Default::default()
    });
    if dmz_permit {
        snapshot.policies.push(PolicyRuleSnapshot {
            name: "dmz-to-wan".to_string(),
            from_zone: "dmz".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "permit".to_string(),
            ..Default::default()
        });
    }
    snapshot.default_policy = if default_permit {
        "permit".to_string()
    } else {
        "deny".to_string()
    };
    if dead_egress {
        // Preserve the live WAN interface and route, but change its zone
        // identity. The old session keeps metadata.egress_zone == 2;
        // the live policy now has no pair whose egress is 2.
        snapshot
            .zones
            .iter_mut()
            .find(|zone| zone.name == "wan")
            .expect("nat fixture must define wan")
            .id = TEST_MGMT_ZONE_ID;
    }
    build_forwarding_state(&snapshot)
}

pub(super) fn matrix_packet(arrival: i32, flags: u8) -> (Vec<u8>, UserspaceDpMeta) {
    tcp(
        REAL,
        Ipv4Addr::new(172, 16, 80, 200),
        REAL_PORT,
        5201,
        flags,
        arrival,
    )
}

/// The fixed three-packet matrix observation remains mechanism-only. The
/// production-window sibling drives real GC/sweep timing instead. Drop lane
/// here proves retention lower bound only; transient upper bound lives in
/// the 10591 sibling.
pub(super) const OBSERVATION_PACKETS: usize = 3;

pub(super) fn matrix_forward_observation(sessions: &SessionTable) -> (u64, u32) {
    let mut observation = None;
    sessions.iter_with_idle(u64::MAX, |_, _, metadata, idle_ns, _| {
        if !metadata.is_reverse && observation.is_none() {
            observation = Some((idle_ns, metadata.policy_id));
        }
    });
    observation.expect("matrix must retain a forward row")
}

#[test]
fn zone_rename_window_matrix_has_drop_revoke_and_forward_controls_10509() {
    let shapes = MATRIX_SHAPES;

    for shape in shapes {
        for revoke_lane in [false, true] {
            let lane = if revoke_lane { "revoke" } else { "drop" };
            let name = format!("{}/{}", shape.name, lane);
            let install = matrix_forwarding(true, false, false);
            let mut sessions = SessionTable::new();
            let seeded = drive(
                &install,
                &mut sessions,
                matrix_packet(LAN_IFINDEX, TCP_FLAG_SYN),
            );
            assert_eq!(
                seeded.tx, 1,
                "{name}: the LAN SYN must be admitted before the rename window"
            );
            assert_eq!(
                session_count(&sessions),
                2,
                "{name}: admission must install the forward + reverse pair"
            );

            let mut live =
                matrix_forwarding(shape.dmz_permit, shape.dead_egress, shape.default_permit);
            if revoke_lane {
                // The same local ingress interface was re-zoned to dmz.
                // The packet remains on the admitting interface, making this
                // the local Revoke lane instead of the peer/non-admitting Drop
                live.ifindex_to_zone_id
                    .insert(LAN_IFINDEX, TEST_DMZ_ZONE_ID);
            }

            let mut drops = 0u64;
            let mut revokes = 0u64;
            let mut forwarded = 0u64;
            let mut iterations = 0;
            while session_count(&sessions) != 0 && iterations < OBSERVATION_PACKETS {
                let (before_idle, before_policy) = matrix_forward_observation(&sessions);
                let dbg = drive(
                    &live,
                    &mut sessions,
                    matrix_packet(
                        if revoke_lane {
                            LAN_IFINDEX
                        } else {
                            DMZ_IFINDEX
                        },
                        TCP_ACK,
                    ),
                );
                assert_eq!(
                    dbg.session_hit, 1,
                    "{name}: packet must hit the retained row"
                );
                drops += u64::from(dbg.foreign_authority_drops);
                revokes += u64::from(dbg.policy_revoked_sessions);
                forwarded += u64::from(dbg.tx);
                iterations += 1;
                if session_count(&sessions) != 0 {
                    let (after_idle, after_policy) = matrix_forward_observation(&sessions);
                    assert!(
                        after_idle <= before_idle,
                        "{name}: a live hit must refresh or preserve last-seen state"
                    );
                    assert_eq!(
                        after_policy, before_policy,
                        "{name}: policy-id refresh must not retarget the retained session"
                    );
                }
            }

            if shape.permit_control {
                assert_eq!(
                    iterations, OBSERVATION_PACKETS,
                    "{name}: Foreign+Forward must be observed through the full observation window"
                );
                assert!(
                    forwarded >= 1,
                    "{name}: Foreign+Forward control must forward within the observation window (forwarded={forwarded}, drops={drops}, revokes={revokes}, rows={})",
                    session_count(&sessions)
                );
                assert_eq!(drops, 0, "{name}: permit control must not count a drop");
                assert_eq!(revokes, 0, "{name}: permit control must not revoke");
                assert_eq!(
                    session_count(&sessions),
                    2,
                    "{name}: Foreign+Forward must retain both halves through the observation window"
                );
            } else if revoke_lane {
                assert!(
                    iterations <= OBSERVATION_PACKETS,
                    "{name}: Revoke must terminate no later than the observation window (the one upper bound this matrix pins)"
                );
                assert!(
                    revokes >= 1,
                    "{name}: local admitting-interface deny must produce a positive Revoke within the window"
                );
                assert_eq!(
                    drops, 0,
                    "{name}: Revoke lane must not also count Foreign Drop"
                );
                assert_eq!(
                    session_count(&sessions),
                    0,
                    "{name}: Revoke must clear the pair"
                );
            } else {
                assert_eq!(
                    iterations, OBSERVATION_PACKETS,
                    "{name}: Drop must be observed through the full observation window (retention lower bound, not a transient upper bound)"
                );
                assert!(
                    drops >= 1,
                    "{name}: peer/non-admitting deny must produce a positive Drop within the window"
                );
                assert_eq!(revokes, 0, "{name}: Drop lane must not revoke the pair");
                assert_eq!(
                    session_count(&sessions),
                    2,
                    "{name}: Drop must retain both halves through the observation window"
                );
            }
        }
    }
}

/// #10636: the table lookup that finds the entry used to apply TCP
/// close-state with the packet's live flags during `resolve` — BEFORE the
/// #9519 authority verdict. A FOREIGN RST was therefore dropped yet still
/// stuck closing/reset state, demoted the expiry to the 2s RST window,
/// propagated to the companion (#4109), and emitted an HA close Update
/// (#9412), contradicting the documented contract ("a foreign packet can
/// keep an idle session alive; it cannot change what the session does").
///
/// The close now applies only after an Owner verdict. All four effects are
/// pinned through the REAL poll path: close class of both halves, the live
/// inactivity window, and the HA delta stream. A reverted ordering (inline
/// close in the lookup) reds every close assertion below while the drop
/// assertions stay green.
#[test]
fn a_foreign_rst_is_dropped_without_driving_close_state_10636() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let _ = sessions.drain_deltas(16);
    let mut fwd = None;
    sessions.iter_with_origin(|k, d, m, _o| {
        if !m.is_reverse {
            fwd = Some((k.clone(), d.nat));
        }
    });
    let (fwd_key, fwd_nat) = fwd.expect("admit must install a forward half");
    let rev_key = reverse_session_key(&fwd_key, fwd_nat);
    let window_before = sessions.timeout_secs_for(&fwd_key);
    assert_eq!(
        sessions.close_class_wire_for(&fwd_key),
        0,
        "precondition: the admitted session is open"
    );

    let foreign = drive(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_RST, DMZ_IFINDEX),
    );
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz RST must HIT the wan session, or this cell exercises the miss path"
    );
    assert_eq!(foreign.tx, 0, "the foreign RST is dropped");
    assert_eq!(foreign.foreign_authority_drops, 1);
    assert_eq!(session_count(&sessions), 2, "the pair survives the drop");
    assert_eq!(
        sessions.close_class_wire_for(&fwd_key),
        0,
        "a dropped foreign RST must not stick closing/reset state"
    );
    assert_eq!(
        sessions.close_class_wire_for(&rev_key),
        0,
        "and it must not propagate a close to the companion (#4109)"
    );
    assert_eq!(
        sessions.timeout_secs_for(&fwd_key),
        window_before,
        "and it must not demote the expiry to the 2s RST window"
    );
    assert!(
        !sessions
            .drain_deltas(16)
            .iter()
            .any(|d| matches!(d.kind, SessionDeltaKind::Update)),
        "and it must not emit an HA close Update (#9412)"
    );

    // The FIN half of the same defect, on the still-open session.
    let foreign_fin = drive(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_FIN, DMZ_IFINDEX),
    );
    assert_eq!(foreign_fin.session_hit, 1);
    assert_eq!(foreign_fin.tx, 0, "the foreign FIN is dropped");
    assert_eq!(
        sessions.close_class_wire_for(&fwd_key),
        0,
        "a dropped foreign FIN must not stick closing state either"
    );
    assert_eq!(
        sessions.close_class_wire_for(&rev_key),
        0,
        "nor propagate one to the companion"
    );

    let owner = drive(&fw, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!(
        owner.tx, 1,
        "and the owner is still SERVED: the survival is functional, not a row count"
    );
}

/// THE CONTROL for the cell above: an OWNER RST drives close state exactly
/// as before — the deferral only withholds the close until the verdict, it
/// never drops an owner's kill. Wire classes: 3 = Reset, 1 = Closing.
#[test]
fn an_owner_rst_still_drives_close_state_10636() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let _ = sessions.drain_deltas(16);
    let mut fwd = None;
    sessions.iter_with_origin(|k, d, m, _o| {
        if !m.is_reverse {
            fwd = Some((k.clone(), d.nat));
        }
    });
    let (fwd_key, fwd_nat) = fwd.expect("admit must install a forward half");
    let rev_key = reverse_session_key(&fwd_key, fwd_nat);

    let owner = drive(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_RST, WAN_IFINDEX),
    );
    assert_eq!(owner.session_hit, 1, "the owner RST must HIT the session");
    assert_eq!(
        sessions.close_class_wire_for(&fwd_key),
        3,
        "an owner RST still sticks the Reset class"
    );
    assert_eq!(
        sessions.close_class_wire_for(&rev_key),
        3,
        "and still propagates it to the companion (#4109)"
    );
    assert_eq!(
        sessions.timeout_secs_for(&fwd_key),
        2,
        "and still demotes the expiry to the 2s RST window"
    );
    let updates: Vec<_> = sessions
        .drain_deltas(16)
        .into_iter()
        .filter(|d| matches!(d.kind, SessionDeltaKind::Update))
        .collect();
    assert_eq!(
        updates.len(),
        1,
        "and still emits exactly one HA close Update (#9412)"
    );
    assert_eq!(updates[0].tcp_close_class, 3, "carrying the Reset class");
}

/// THE GRACEFUL HALF of the control: an OWNER FIN still closes gracefully —
/// Closing class, 30s window, no Reset. Guards a deferral that applied only
/// the RST-shaped half of the stamp.
#[test]
fn an_owner_fin_still_closes_gracefully_10636() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let owner = drive(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_FIN, WAN_IFINDEX),
    );
    assert_eq!(owner.session_hit, 1, "the owner FIN must HIT the session");
    let mut fwd = None;
    sessions.iter_with_origin(|k, _d, m, _o| {
        if !m.is_reverse {
            fwd = Some(k.clone());
        }
    });
    let fwd_key = fwd.expect("admit must install a forward half");
    assert_eq!(
        sessions.close_class_wire_for(&fwd_key),
        1,
        "an owner FIN still sticks the Closing class (1), not Reset (3)"
    );
    assert_eq!(
        sessions.timeout_secs_for(&fwd_key),
        30,
        "on the 30s graceful close window, not the 2s RST one"
    );
}

/// #10887: established TCP hits require a session-valid control flag before
/// lookup can refresh/forward. This reaches the real descriptor path, with a
/// completed three-way handshake before exercising each hit combination.
#[test]
fn established_hit_flag_contract_drops_ackless_anomalies_10887() {
    let fw = forwarding(WAN_ONLY);
    for (flags, should_drop) in [
        (TCP_SYN, false),
        (0, true),
        (crate::tcp_flags::TCP_PSH, true),
        (crate::tcp_flags::TCP_URG, true),
        (TCP_SYN | crate::tcp_flags::TCP_PSH, false),
        (TCP_ACK, false),
    ] {
        let mut sessions = admitted(&fw);
        let syn_ack = drive(
            &fw,
            &mut sessions,
            tcp(
                REAL,
                CLIENT,
                REAL_PORT,
                CLIENT_PORT,
                TCP_SYN | TCP_ACK,
                LAN_IFINDEX,
            ),
        );
        assert_eq!(syn_ack.session_hit, 1, "the server SYN-ACK must hit");
        assert_eq!(syn_ack.tx, 1, "the server SYN-ACK must forward");
        let final_ack = drive(&fw, &mut sessions, client_ack(WAN_IFINDEX));
        assert_eq!(final_ack.session_hit, 1, "the final ACK must hit");
        assert_eq!(final_ack.tx, 1, "the final ACK must forward");

        let mut forward_key = None;
        sessions.iter_with_origin(|key, _decision, metadata, _origin| {
            if !metadata.is_reverse {
                forward_key = Some(key.clone());
            }
        });
        let forward_key = forward_key.expect("handshake must leave its forward entry");
        let last_seen_before = sessions
            .last_seen_ns(&forward_key)
            .expect("forward session must be installed");

        let (frame, meta) = tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, flags, WAN_IFINDEX);
        let mut binding = binding(WAN_IFINDEX);
        let (batch, dbg) = txn_run_descriptor_at(
            &mut binding,
            &mut sessions,
            &fw,
            &txn_ha_state(),
            &frame,
            meta,
            last_seen_before + 1_000_000,
        );
        assert_eq!(batch.validated_packets, 1);
        assert_eq!(
            dbg.tx,
            if should_drop { 0 } else { 1 },
            "unexpected established-hit forwarding decision for flags 0x{flags:02x}"
        );
        assert_eq!(
            dbg.session_hit,
            if should_drop { 0 } else { 1 },
            "malformed hits must drop before session resolution"
        );
        assert_eq!(
            session_count(&sessions),
            2,
            "an anomalous hit must not replace the established pair"
        );
        let last_seen_after = sessions
            .last_seen_ns(&forward_key)
            .expect("the established session must remain installed");
        if should_drop {
            assert_eq!(
                last_seen_after, last_seen_before,
                "ACK-less non-SYN anomalies must not refresh established state"
            );
        } else {
            assert!(
                last_seen_after > last_seen_before,
                "valid SYN-/ACK-bearing hits must refresh established state"
            );
        }
    }
}

/// A foreign bare SYN must not retire either local close half or the HA copies
/// before the normal authority/policy verdict; a policy-permitted foreign hit
/// still forwards without taking ownership of the closing pair.
#[test]
fn a_foreign_bare_syn_preserves_closing_pair_and_shared_copies_10886() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let owner_fin = drive(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_FIN, WAN_IFINDEX),
    );
    assert_eq!(owner_fin.session_hit, 1);
    let (forward, reverse) = closing_pair_keys(&sessions);
    assert_eq!(sessions.close_class_wire_for(&forward), 1);
    assert_eq!(sessions.close_class_wire_for(&reverse), 1);
    let shared = shared_closing_copies(&sessions);

    let foreign = drive_with_shared(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_SYN, DMZ_IFINDEX),
        &shared,
    );
    assert_eq!(
        foreign.session_hit, 1,
        "the foreign SYN must hit the closing pair"
    );
    assert_eq!(foreign.tx, 0, "the foreign SYN is denied by its own zone");
    assert_eq!(foreign.foreign_authority_drops, 1);
    assert_eq!(session_count(&sessions), 2);
    assert_eq!(sessions.close_class_wire_for(&forward), 1);
    assert_eq!(sessions.close_class_wire_for(&reverse), 1);
    let copies = shared.lock().expect("shared session lock");
    assert_eq!(copies.len(), 2, "both shared close copies must survive");
    assert_eq!(copies[&forward].tcp_close_class, 1);
    assert_eq!(copies[&reverse].tcp_close_class, 1);
    drop(copies);
    let foreign_permit_fw = forwarding(Posture {
        dmz_permit: true,
        ..WAN_ONLY
    });
    let permitted_foreign = drive_with_shared(
        &foreign_permit_fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_SYN, DMZ_IFINDEX),
        &shared,
    );
    assert_eq!(permitted_foreign.session_hit, 1);
    assert_eq!(
        permitted_foreign.tx, 1,
        "policy-permitted foreign hit forwards"
    );
    assert_eq!(permitted_foreign.foreign_authority_drops, 0);
    assert_eq!(session_count(&sessions), 2);
    assert_eq!(sessions.close_class_wire_for(&forward), 1);
    assert_eq!(sessions.close_class_wire_for(&reverse), 1);
    let copies = shared.lock().expect("shared session lock");
    assert_eq!(copies.len(), 2);
    assert_eq!(copies[&forward].tcp_close_class, 1);
    assert_eq!(copies[&reverse].tcp_close_class, 1);
}

/// The owner takes the new-flow path, but a policy deny leaves the old
/// incarnation and its shared copies untouched.
#[test]
fn an_owner_bare_syn_does_not_evict_before_policy_permit_10886() {
    let admitted_fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&admitted_fw);
    let owner_fin = drive(
        &admitted_fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_FIN, WAN_IFINDEX),
    );
    assert_eq!(owner_fin.session_hit, 1);
    let (forward, reverse) = closing_pair_keys(&sessions);
    let old_session_id = sessions.session_id_for(&forward);
    let shared = shared_closing_copies(&sessions);

    let denied_fw = forwarding(Posture {
        wan_permit: false,
        ..WAN_ONLY
    });
    let denied = drive_with_shared(
        &denied_fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_SYN, WAN_IFINDEX),
        &shared,
    );
    assert_eq!(denied.tx, 0, "the owner's SYN is denied by the new policy");
    assert!(
        denied.policy_deny > 0,
        "the owner's SYN must take the policy-denied miss path"
    );
    assert_eq!(session_count(&sessions), 2);
    assert_eq!(sessions.session_id_for(&forward), old_session_id);
    assert_eq!(sessions.close_class_wire_for(&forward), 1);
    assert_eq!(sessions.close_class_wire_for(&reverse), 1);
    let copies = shared.lock().expect("shared session lock");
    assert_eq!(copies.len(), 2, "denial must leave both shared copies");
    assert_eq!(copies[&forward].tcp_close_class, 1);
    assert_eq!(copies[&reverse].tcp_close_class, 1);
}

/// A permitted owner SYN bypasses the old close state, then retires it only
/// after the new-flow policy has admitted the replacement.
#[test]
fn an_owner_bare_syn_replaces_closing_pair_after_policy_permit_10886() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let owner_fin = drive(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_FIN, WAN_IFINDEX),
    );
    assert_eq!(owner_fin.session_hit, 1);
    let (forward, reverse) = closing_pair_keys(&sessions);
    // The pair already consumes the entire per-worker cap. Its slots must be
    // credited during the read-only preflight, then reclaimed only once both
    // session and tuple admission succeed.
    sessions.set_max_sessions_for_test(2);
    assert_eq!(session_count(&sessions), 2);
    let old_session_id = sessions.session_id_for(&forward);
    let shared = shared_closing_copies(&sessions);

    let owner_syn = drive_with_shared(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, CLIENT_PORT, VIP_PORT, TCP_SYN, WAN_IFINDEX),
        &shared,
    );
    assert_eq!(
        owner_syn.session_hit, 0,
        "owner reuse must take the miss path"
    );
    assert_eq!(owner_syn.tx, 1, "the policy-permitted replacement forwards");
    assert_eq!(session_count(&sessions), 2);
    assert_ne!(
        sessions.session_id_for(&forward),
        old_session_id,
        "the replacement receives a fresh session incarnation id"
    );
    assert_eq!(sessions.close_class_wire_for(&forward), 0);
    assert_eq!(sessions.close_class_wire_for(&reverse), 0);
    assert_eq!(sessions.timeout_secs_for(&forward), 20);
    let copies = shared.lock().expect("shared session lock");
    assert_eq!(copies.len(), 2);
    assert_eq!(copies[&forward].tcp_close_class, 0);
    assert_eq!(copies[&reverse].tcp_close_class, 0);
}

/// A busy global tuple gate rejects the replacement without deleting the
/// closing owner pair or either shared copy.
#[test]
fn an_owner_bare_syn_preserves_closing_pair_when_tuple_gate_busy_10886() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = SessionTable::new();
    let client_port = 61_234;
    let first_syn = drive(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, client_port, VIP_PORT, TCP_SYN, WAN_IFINDEX),
    );
    assert_eq!(first_syn.tx, 1);
    let owner_fin = drive(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, client_port, VIP_PORT, TCP_FIN, WAN_IFINDEX),
    );
    assert_eq!(owner_fin.session_hit, 1);
    let (forward, reverse) = closing_pair_keys(&sessions);
    let old_session_id = sessions.session_id_for(&forward);
    let shared = shared_closing_copies(&sessions);

    let held = crate::afxdp::bpf_map::global_tuple_gate()
        .try_acquire_installs([forward.clone()])
        .expect("test holds the forward tuple's install permit");
    let owner_syn = drive_with_shared(
        &fw,
        &mut sessions,
        tcp(CLIENT, VIP, client_port, VIP_PORT, TCP_SYN, WAN_IFINDEX),
        &shared,
    );
    drop(held);

    assert_eq!(owner_syn.session_hit, 0);
    assert_eq!(owner_syn.session_miss, 1);
    assert_eq!(owner_syn.tx, 0, "the busy tuple gate refuses this install");
    assert_eq!(session_count(&sessions), 2);
    assert_eq!(sessions.session_id_for(&forward), old_session_id);
    assert_eq!(sessions.close_class_wire_for(&forward), 1);
    assert_eq!(sessions.close_class_wire_for(&reverse), 1);
    let copies = shared.lock().expect("shared session lock");
    assert_eq!(copies.len(), 2);
    assert_eq!(copies[&forward].tcp_close_class, 1);
    assert_eq!(copies[&reverse].tcp_close_class, 1);
}
/// #13938 residual of #10636: the former close-only deferring lookup
/// withheld only the FIN/RST close (that dead mode was removed in
/// #17092). Every other mutation inside it still ran BEFORE the #9519
/// authority verdict: a foreign SYN-ACK "reply" promoted the OPENING pair
/// (forward+reverse), queued an HA Update, and let the client's following
/// ACK complete the handshake onto the 300s established window — although
/// the SYN-ACK was dropped (`foreign_authority_drops==1`) and the server
/// never answered. Likewise a foreign non-closing ACK refreshed
/// `last_seen_ns`. All pinned through the REAL poll path.
/// Wire states: 1 = Opening, 2 = HandshakePending, 4 = Established.
#[test]
fn a_foreign_syn_ack_is_dropped_without_promoting_the_opening_pair_13938() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let _ = sessions.drain_deltas(16);
    let (fwd_key, rev_key) = closing_pair_keys(&sessions);
    assert_eq!(
        sessions.handshake_state_wire_for(&fwd_key),
        1,
        "precondition: the admitted pair is still OPENING after the client SYN"
    );
    assert_eq!(
        sessions.handshake_state_wire_for(&rev_key),
        1,
        "precondition: so is the reverse companion"
    );
    assert_eq!(
        sessions.timeout_secs_for(&fwd_key),
        20,
        "precondition: on the 20s opening window"
    );
    let last_seen_before = sessions
        .last_seen_ns(&rev_key)
        .expect("reverse half must be installed");

    // The foreign packet: the server's SYN-ACK "reply", arriving from dmz.
    let foreign = drive(
        &fw,
        &mut sessions,
        tcp(
            REAL,
            CLIENT,
            REAL_PORT,
            CLIENT_PORT,
            TCP_SYN | TCP_ACK,
            DMZ_IFINDEX,
        ),
    );
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz SYN-ACK must HIT the reverse companion, or this cell \
         exercises the miss path"
    );
    assert_eq!(foreign.tx, 0, "the foreign SYN-ACK itself is dropped");
    assert_eq!(foreign.foreign_authority_drops, 1);
    assert_eq!(session_count(&sessions), 2, "the pair survives the drop");
    assert_eq!(
        sessions.handshake_state_wire_for(&rev_key),
        1,
        "a dropped foreign SYN-ACK must not promote the reverse half"
    );
    assert_eq!(
        sessions.handshake_state_wire_for(&fwd_key),
        1,
        "nor propagate a promotion to the forward companion (#4109)"
    );
    assert_eq!(
        sessions.timeout_secs_for(&fwd_key),
        20,
        "and it must not move the pair off the 20s opening window"
    );
    assert_eq!(
        sessions.last_seen_ns(&rev_key),
        Some(last_seen_before),
        "and it must not refresh the reverse half's idle time"
    );
    assert!(
        !sessions
            .drain_deltas(16)
            .iter()
            .any(|d| matches!(d.kind, SessionDeltaKind::Update)),
        "and it must not emit an HA state Update (#9412)"
    );

    // The payoff packet: the client's own ACK must NOT complete the
    // handshake — the server never answered. Pre-fix the foreign promotion
    // let this land the pair on the 300s established window (#6752).
    let owner_ack = drive(&fw, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!(owner_ack.tx, 1, "control: the owner's ACK still forwards");
    assert_eq!(
        sessions.handshake_state_wire_for(&fwd_key),
        1,
        "the owner ACK must leave the pair OPENING: the foreign SYN-ACK was \
         dropped, so no handshake completion may credit it"
    );
    assert_eq!(
        sessions.timeout_secs_for(&fwd_key),
        20,
        "and the pair stays on the 20s opening window, not 300s"
    );
}

/// CONTROL for the promotion cell: an OWNER SYN-ACK from the server's own
/// zone still promotes the reverse half.
#[test]
fn an_owner_syn_ack_still_promotes_the_reverse_half_13938() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let (fwd_key, rev_key) = closing_pair_keys(&sessions);
    let owner = drive(
        &fw,
        &mut sessions,
        tcp(
            REAL,
            CLIENT,
            REAL_PORT,
            CLIENT_PORT,
            TCP_SYN | TCP_ACK,
            LAN_IFINDEX,
        ),
    );
    assert_eq!(owner.session_hit, 1, "the owner SYN-ACK must HIT");
    assert_eq!(owner.tx, 1, "and forwards");
    assert_eq!(
        sessions.handshake_state_wire_for(&rev_key),
        2,
        "control: an owner SYN-ACK promotes the reverse half to \
         HandshakePending (2)"
    );
    assert_eq!(
        sessions.handshake_state_wire_for(&fwd_key),
        2,
        "control: and propagates to the forward companion"
    );
    assert_eq!(
        sessions.timeout_secs_for(&fwd_key),
        20,
        "promoted-but-uncompleted halves stay on the 20s opening window (#6752)"
    );
}

/// Variant (b): a foreign non-closing ACK must not refresh `last_seen_ns`
/// of an established session it is dropped for (#13938).
#[test]
fn a_foreign_ack_is_dropped_without_refreshing_the_session_13938() {
    let fw = forwarding(WAN_ONLY);
    let mut sessions = admitted(&fw);
    let syn_ack = drive(
        &fw,
        &mut sessions,
        tcp(
            REAL,
            CLIENT,
            REAL_PORT,
            CLIENT_PORT,
            TCP_SYN | TCP_ACK,
            LAN_IFINDEX,
        ),
    );
    assert_eq!(syn_ack.session_hit, 1, "the owner SYN-ACK must hit");
    let final_ack = drive(&fw, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!(final_ack.session_hit, 1, "the final ACK must hit");
    let (fwd_key, _rev_key) = closing_pair_keys(&sessions);
    assert_eq!(
        sessions.handshake_state_wire_for(&fwd_key),
        4,
        "precondition: the owner handshake completed (Established)"
    );
    let last_seen_before = sessions
        .last_seen_ns(&fwd_key)
        .expect("forward half must be installed");

    let foreign = drive(&fw, &mut sessions, client_ack(DMZ_IFINDEX));
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz ACK must HIT the wan session"
    );
    assert_eq!(foreign.tx, 0, "the foreign ACK is denied by its own zone");
    assert_eq!(foreign.foreign_authority_drops, 1);
    assert_eq!(
        sessions.last_seen_ns(&fwd_key),
        Some(last_seen_before),
        "a dropped foreign ACK must not refresh last_seen_ns \
         (#13938: dropped packets keep nothing alive)"
    );
}

/// #13924 (H03-02): an established ICMP session must not survive its egress
/// interface being moved into a denying zone merely because a
/// type-constrained ICMP term exists somewhere on the box. The typed owner
/// check judges the session's RECORDED egress zone, and the #8618
/// revalidation declines type-dependent ICMP, so pre-fix the moved flow
/// keeps forwarding. Post-fix the verdict judges the LIVE egress zone
/// (recorded zone only for FabricRedirect), so the echo drops.
fn icmp_hit_forwarding_egress_moved(
    permit_to_dmz: bool,
    permit_dmz_to_wan: bool,
) -> ForwardingState {
    let mut snapshot = policy_deny_snapshot();
    for interface in &mut snapshot.interfaces {
        match interface.ifindex {
            WAN_IFINDEX => {
                interface.redundancy_group = 1;
                interface.zone = "dmz".to_string();
                interface.egress_zone = "dmz".to_string();
            }
            LAN_IFINDEX => {
                interface.redundancy_group = 2;
                interface.addresses.push(InterfaceAddressSnapshot { family: "inet".into(), address: "10.0.61.1/24".into(), scope: 0, ..Default::default() });
            }
            _ => {}
        }
    }
    snapshot.policies = vec![
        icmp_type8_rule("lan-icmp-permit", "lan", "wan", "permit"),
        icmp_type8_rule(
            "dmz-icmp-policy",
            "dmz",
            "wan",
            if permit_dmz_to_wan { "permit" } else { "deny" },
        ),
        icmp_type8_rule("wan-icmp-deny", "wan", "lan", "deny"),
    ];
    if permit_to_dmz {
        snapshot.policies.push(icmp_type8_rule(
            "lan-icmp-permit-moved",
            "lan",
            "dmz",
            "permit",
        ));
    }
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "reth2.0".into(),
        zone: "dmz".into(),
        linux_name: "ge-0-0-2".into(),
        ifindex: DMZ_IFINDEX,
        hardware_addr: "02:bf:72:02:00:01".into(),
        ..Default::default()
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-0.80".into(),
        ifindex: WAN_IFINDEX,
        family: "inet".into(),
        ip: "172.16.80.200".into(),
        mac: "02:bf:72:00:80:08".into(),
        state: "reachable".into(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-1".into(),
        ifindex: LAN_IFINDEX,
        family: "inet".into(),
        ip: REAL.to_string(),
        mac: "02:bf:72:01:00:01".into(),
        state: "reachable".into(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    build_forwarding_state(&snapshot)
}

#[test]
fn established_icmp_drops_after_egress_zone_move_13924() {
    // Control: egress still in `wan`; the typed permit forwards.
    let fw = icmp_hit_forwarding();
    let (_key, mut sessions) = established_icmp_hit(false, Some((7, 9)), None);
    let (batch, dbg, _h, _rx) = drive_icmp_hit_with_events(&fw, &mut sessions, LAN_IFINDEX, 8);
    assert_eq!(batch.validated_packets, 1, "control: descriptor validation");
    assert_eq!(dbg.session_hit, 1, "control: established hit");
    assert_eq!(dbg.tx, 1, "control: no-move typed flow still forwards");
    assert_eq!(session_count(&sessions), 1, "control: session survives");

    // Cell: same session shape, but the egress interface now sits in `dmz`,
    // which has no permit to itself and default-denies. The recorded
    // egress_zone on the session still names `wan`.
    let fw = icmp_hit_forwarding_egress_moved(false, false);
    let (_key, mut sessions) = established_icmp_hit(false, Some((7, 9)), None);
    let (batch, dbg, _h, _rx) = drive_icmp_hit_with_events(&fw, &mut sessions, LAN_IFINDEX, 8);
    assert_eq!(batch.validated_packets, 1, "cell: descriptor validation");
    assert_eq!(dbg.session_hit, 1, "cell: established hit");
    assert_eq!(
        dbg.tx, 0,
        "cell: echo into the moved (denying) egress zone must not transmit"
    );
    assert!(
        dbg.policy_deny >= 1,
        "cell: the drop must be counted as a policy deny"
    );
    assert_eq!(
        session_count(&sessions),
        1,
        "drop does not mutate the existing session"
    );

    // Control: an egress move is not intrinsically a revocation; when the
    // live pair is explicitly permitted, the typed echo still forwards.
    let fw = icmp_hit_forwarding_egress_moved(true, false);
    let (_key, mut sessions) = established_icmp_hit(false, Some((7, 9)), None);
    let (batch, dbg, _h, _rx) = drive_icmp_hit_with_events(&fw, &mut sessions, LAN_IFINDEX, 8);
    assert_eq!(
        batch.validated_packets, 1,
        "permitted-move control: descriptor validation"
    );
    assert_eq!(
        dbg.session_hit, 1,
        "permitted-move control: established hit"
    );
    assert_eq!(
        dbg.tx, 1,
        "permitted-move control: explicitly permitted pair forwards"
    );

    // The guarded foreign-hit twin must also use the live egress zone. With
    // the stale recorded `wan` destination, dmz -> wan permits; the moved
    // egress is dmz and default-denies dmz -> dmz.
    let fw = icmp_hit_forwarding_egress_moved(false, true);
    let (_key, mut sessions) = established_icmp_hit(false, Some((7, 9)), None);
    let (batch, dbg, _h, _rx) = drive_icmp_hit_with_events(&fw, &mut sessions, DMZ_IFINDEX, 8);
    assert_eq!(
        batch.validated_packets, 1,
        "foreign cell: descriptor validation"
    );
    assert_eq!(dbg.session_hit, 1, "foreign cell: established hit");
    assert_eq!(dbg.tx, 0, "foreign cell: moved egress must not transmit");
    assert_eq!(
        dbg.foreign_authority_drops, 1,
        "foreign cell: live-zone deny is counted"
    );
    assert_eq!(
        session_count(&sessions),
        1,
        "foreign cell: the owner session is unchanged"
    );
}

fn establish_on_port(fw: &ForwardingState, sessions: &mut SessionTable, client_port: u16) {
    let prior_session_count = session_count(sessions);
    let syn = drive(
        fw,
        sessions,
        tcp(
            CLIENT,
            VIP,
            client_port,
            VIP_PORT,
            TCP_SYN,
            WAN_IFINDEX,
        ),
    );
    assert_eq!(syn.tx, 1, "the WAN SYN must be admitted and forwarded");
    assert_eq!(
        session_count(sessions),
        prior_session_count + 2,
        "admission must install exactly one pair"
    );

    let syn_ack = drive(
        fw,
        sessions,
        tcp(
            REAL,
            CLIENT,
            REAL_PORT,
            client_port,
            TCP_SYN | TCP_ACK,
            LAN_IFINDEX,
        ),
    );
    assert_eq!(syn_ack.session_hit, 1, "the server SYN-ACK must hit");
    assert_eq!(syn_ack.tx, 1, "the server SYN-ACK must forward");

    let ack = drive(
        fw,
        sessions,
        tcp(
            CLIENT,
            VIP,
            client_port,
            VIP_PORT,
            TCP_ACK,
            WAN_IFINDEX,
        ),
    );
    assert_eq!(ack.session_hit, 1, "the final ACK must hit");
    assert_eq!(ack.tx, 1, "the final ACK must forward");
}

fn closing_pair_keys_for_port(
    sessions: &SessionTable,
    client_port: u16,
) -> (crate::session::SessionKey, crate::session::SessionKey) {
    let mut forward = None;
    sessions.iter_with_origin(|key, decision, metadata, _origin| {
        if !metadata.is_reverse && key.src_port == client_port {
            forward = Some((key.clone(), decision.nat));
        }
    });
    let (forward, nat) = forward.expect("session pair has the requested forward half");
    let reverse = reverse_session_key(&forward, nat);
    (forward, reverse)
}


fn established_rst(client_port: u16) -> (Vec<u8>, UserspaceDpMeta) {
    let (mut frame, meta) = tcp(
        CLIENT,
        VIP,
        client_port,
        VIP_PORT,
        TCP_RST,
        WAN_IFINDEX,
    );
    // The client SYN's seq=1 consumes one sequence number; seq=2 is the
    // receive-next established by the completed SYN/SYN-ACK handshake.
    let seq_offset = meta.l4_offset as usize + 4;
    frame[seq_offset..seq_offset + 4].copy_from_slice(&2u32.to_be_bytes());
    (frame, meta)
}

#[test]
fn established_transit_rst_hit_has_no_allocations_17272() {
    let mut fw = forwarding(WAN_ONLY);
    fw.tcp_rst_invalidate_session = true;

    // Both pairs live in one SessionTable: the sacrificial RST warms the
    // close-deadline wheel bucket without closing the measured Established pair.
    let mut sessions = SessionTable::new();
    establish_on_port(&fw, &mut sessions, CLIENT_PORT);
    let (forward_key, reverse_key) = closing_pair_keys_for_port(&sessions, CLIENT_PORT);
    establish_on_port(&fw, &mut sessions, CLIENT_PORT + 1);
    let (warm_forward, warm_reverse) =
        closing_pair_keys_for_port(&sessions, CLIENT_PORT + 1);

    let mut binding = binding(WAN_IFINDEX);
    binding.tx_pipeline.pending_tx_prepared.reserve(64);
    assert!(
        binding.scratch.scratch_rst_teardowns.capacity() >= 16,
        "the #16504 RST scratch is pre-sized before the measured poll"
    );
    let mut harness = TxnHarness::new(&binding);
    let ha_state = txn_ha_state();

    let (warm_frame, warm_meta) = established_rst(CLIENT_PORT + 1);
    let ((warm_batch, warm_dbg), _) = harness.run(
        &mut binding,
        &mut sessions,
        &fw,
        &ha_state,
        &warm_frame,
        warm_meta,
    );
    assert_eq!(warm_batch.validated_packets, 1);
    assert_eq!(warm_dbg.session_hit, 1, "warmup must hit the sacrificial Established session");
    assert_eq!(warm_dbg.tx, 1, "warmup must transmit the admitted transit packet");
    assert_eq!(
        binding.scratch.scratch_rst_teardowns.len(),
        1,
        "warmup RST must queue one teardown against the sacrificial pair"
    );
    assert_ne!(
        sessions.close_class_wire_for(&warm_forward),
        0,
        "warmup must close the sacrificial forward half"
    );
    assert_ne!(
        sessions.close_class_wire_for(&warm_reverse),
        0,
        "warmup must close the sacrificial reverse half"
    );
    assert_eq!(
        sessions.close_class_wire_for(&forward_key),
        0,
        "warmup must leave the measured forward half open"
    );
    assert_eq!(
        sessions.close_class_wire_for(&reverse_key),
        0,
        "warmup must leave the measured reverse half open"
    );
    binding.scratch.scratch_rst_teardowns.clear();
    binding.tx_pipeline.pending_tx_prepared.clear();

    // Prime this exact pair in the shared descriptor harness with ordinary
    // established traffic before its first RST; this ACK leaves it open.
    let (warm_ack_frame, warm_ack_meta) = tcp(
        CLIENT,
        VIP,
        CLIENT_PORT,
        VIP_PORT,
        TCP_ACK,
        WAN_IFINDEX,
    );
    let ((warm_ack_batch, warm_ack_dbg), _) = harness.run(
        &mut binding,
        &mut sessions,
        &fw,
        &ha_state,
        &warm_ack_frame,
        warm_ack_meta,
    );
    assert_eq!(warm_ack_batch.validated_packets, 1);
    assert_eq!(warm_ack_dbg.session_hit, 1, "warm ACK must hit the measured pair");
    assert_eq!(warm_ack_dbg.tx, 1, "warm ACK must forward through the harness");
    binding.scratch.scratch_forwards.clear();
    binding.scratch.scratch_post_recycles.clear();
    binding.tx_pipeline.pending_tx_prepared.clear();

    for (direction, key) in [("forward", &forward_key), ("reverse", &reverse_key)] {
        assert_eq!(
            sessions.handshake_state_wire_for(key),
            4,
            "precondition: {direction} handshake wire state is Established"
        );
        assert_eq!(
            sessions.close_class_wire_for(key),
            0,
            "precondition: {direction} session is still open before the counted hit"
        );
    }
    assert!(
        sessions.forward_established_with_traffic(&forward_key),
        "precondition: forward session is live Established with admitted traffic"
    );
    assert_eq!(
        sessions.tcp_closing_seq_verdict(&forward_key, 2, TCP_RST),
        crate::session::SeqVerdict::Valid,
        "precondition: the measured RST sequence is valid for the live session"
    );

    let (frame, meta) = established_rst(CLIENT_PORT);
    let ((batch, dbg), allocations) = harness.run(
        &mut binding,
        &mut sessions,
        &fw,
        &ha_state,
        &frame,
        meta,
    );
    assert_eq!(batch.validated_packets, 1);
    assert_eq!(dbg.session_hit, 1, "measured call must reach the established session");
    assert_eq!(dbg.tx, 1, "measured call must transmit the admitted transit packet");
    assert_eq!(
        binding.scratch.scratch_rst_teardowns.len(),
        1,
        "the owner RST must queue one teardown with invalidation enabled"
    );
    assert_eq!(
        allocations, 0,
        "#17272: warmed transit RST session hit with invalidation must not allocate"
    );
}

fn rst_with_seq(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    arrival: i32,
    seq: u32,
) -> (Vec<u8>, UserspaceDpMeta) {
    let (mut frame, meta) = tcp(src, dst, sport, dport, TCP_RST, arrival);
    let seq_offset = meta.l4_offset as usize + 4;
    frame[seq_offset..seq_offset + 4].copy_from_slice(&seq.to_be_bytes());
    (frame, meta)
}

fn drain_rst_teardowns_for_test(
    b: &mut BindingWorker,
    fw: &ForwardingState,
    sessions: &mut SessionTable,
) {
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let worker_commands_by_id = empty_worker_commands_by_id();
    let mut left: Vec<BindingWorker> = Vec::new();
    let mut right: Vec<BindingWorker> = Vec::new();
    let mut pending_forwards: Vec<PendingForwardRequest> = Vec::new();
    let mut shared_recycles: Vec<(u32, u64)> = Vec::new();
    let queued = core::mem::take(&mut b.scratch.scratch_rst_teardowns);
    for (forward_key, nat, _trigger) in queued {
        session_glue::teardown_tcp_rst_flow(
            &mut left,
            b,
            &mut right,
            sessions,
            &shared_sessions,
            &shared_nat_sessions,
            &shared_forward_wire_sessions,
            &shared_owner_rg_indexes,
            &peer_worker_commands,
            &forward_key,
            nat,
            &mut pending_forwards,
            &mut shared_recycles,
            &[],
            fw,
            &worker_commands_by_id,
            0,
            2,
        );
    }
}

/// #19476: a policy-permitted FOREIGN-zone RST hitting a live transit session
/// must not queue an `rst-invalidate-session` teardown on the transit
/// `ForwardCandidate` tail. Mirrors
/// `foreign_rst_cannot_invalidate_host_bound_session_15947` for transit flows.
#[test]
fn foreign_rst_cannot_invalidate_transit_session_19476() {
    let mut fw = forwarding(Posture {
        dmz_permit: true,
        ..WAN_ONLY
    });
    fw.tcp_rst_invalidate_session = true;
    assert!(
        !fw.drop_foreign_session_hits,
        "precondition: default drop_foreign_session_hits=false forwards permitted foreign hits"
    );

    let mut sessions = SessionTable::new();
    establish_on_port(&fw, &mut sessions, CLIENT_PORT);
    let (fwd_key, rev_key) = closing_pair_keys_for_port(&sessions, CLIENT_PORT);
    let _ = sessions.drain_deltas(16);

    // Foreign (dmz) RST on wan's live transit session: permitted by dmz->lan
    // policy so it reaches the ForwardCandidate tail, but !may_revoke must
    // prevent rst-invalidate-session teardown.
    let mut dmz = binding(DMZ_IFINDEX);
    let foreign = drive_on(
        &mut dmz,
        &fw,
        &mut sessions,
        rst_with_seq(CLIENT, VIP, CLIENT_PORT, VIP_PORT, DMZ_IFINDEX, 2),
    );
    assert_eq!(
        foreign.session_hit, 1,
        "the dmz RST must HIT wan's live transit session"
    );
    assert_eq!(
        foreign.tx, 1,
        "dmz->lan permits the packet, so the foreign RST reaches the transit tail"
    );
    assert_eq!(
        foreign.foreign_authority_drops, 0,
        "policy-permitted foreign hit with default knob is forwarded, not dropped"
    );
    assert!(
        dmz.scratch.scratch_rst_teardowns.is_empty(),
        "#19476: a policy-permitted foreign RST must not queue an rst-invalidate \
         teardown for another zone's transit session"
    );
    drain_rst_teardowns_for_test(&mut dmz, &fw, &mut sessions);
    assert_eq!(
        session_count(&sessions),
        2,
        "both halves of the owner's transit session pair must survive a foreign RST"
    );
    assert_eq!(
        sessions.close_class_wire_for(&fwd_key),
        0,
        "forward half must stay open after a foreign RST"
    );
    assert_eq!(
        sessions.close_class_wire_for(&rev_key),
        0,
        "reverse half must stay open after a foreign RST"
    );
    assert!(
        !sessions
            .drain_deltas(16)
            .iter()
            .any(|d| matches!(d.kind, SessionDeltaKind::Close | SessionDeltaKind::Update)),
        "a foreign RST must not emit HA Close or Update deltas"
    );

    // Owner traffic still flows on the intact pair.
    let owner_ack = drive(&fw, &mut sessions, client_ack(WAN_IFINDEX));
    assert_eq!(
        owner_ack.tx, 1,
        "owner traffic must continue forwarding after the foreign RST"
    );
    let _ = sessions.drain_deltas(16);

    // Positive control: the OWNER's RST (wan, may_revoke=true) on the same
    // transit session DOES queue teardown and delete both halves.
    let mut wan = binding(WAN_IFINDEX);
    let owner = drive_on(&mut wan, &fw, &mut sessions, established_rst(CLIENT_PORT));
    assert_eq!(owner.session_hit, 1, "control: owner RST hits");
    assert_eq!(owner.tx, 1, "control: owner RST forwards");
    assert_eq!(
        wan.scratch.scratch_rst_teardowns.len(),
        1,
        "control: owner RST with rst-invalidate-session queues one teardown"
    );
    assert_eq!(wan.scratch.scratch_rst_teardowns[0].0, fwd_key);
    drain_rst_teardowns_for_test(&mut wan, &fw, &mut sessions);
    assert_eq!(
        session_count(&sessions),
        0,
        "control: draining the owner's RST teardown deletes both halves"
    );
    let closes: Vec<_> = sessions
        .drain_deltas(16)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(
        closes.len(),
        1,
        "control: owner RST teardown emits one forward Close delta"
    );
    assert_eq!(closes[0].key, fwd_key);
}

/// #19476 (reverse direction): a policy-permitted FOREIGN-zone RST hitting the
/// reverse companion of a live transit session must not queue an RST teardown,
/// while the reverse-zone owner's RST still invalidates the pair.
#[test]
fn foreign_reverse_rst_cannot_invalidate_transit_session_19476() {
    let mut s = inbound_dnat_snapshot(wan_to_lan_permit("10.0.61.102/32", "wan-in"));
    // Use a plain-routed flow (no DNAT) so the reverse-owner positive control
    // can also drain through `teardown_tcp_rst_flow` end-to-end without
    // hitting the pre-existing #15947 `tx_cancel.rs:130` reverse-DNAT assert.
    s.destination_nat_rules.clear();
    s.zones.push(ZoneSnapshot {
        name: "dmz".to_string(),
        id: TEST_DMZ_ZONE_ID,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["any-service".to_string()],
        ..Default::default()
    });
    s.interfaces.push(InterfaceSnapshot {
        name: "reth2.0".to_string(),
        zone: "dmz".to_string(),
        linux_name: "ge-0-0-2".to_string(),
        ifindex: DMZ_IFINDEX,
        mtu: 1500,
        hardware_addr: "02:bf:72:02:00:01".to_string(),
        ..Default::default()
    });
    s.policies.push(PolicyRuleSnapshot {
        name: "dmz-to-wan".to_string(),
        from_zone: "dmz".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    });
    let mut fw = build_forwarding_state(&s);
    fw.tcp_rst_invalidate_session = true;
    assert!(
        !fw.drop_foreign_session_hits,
        "precondition: default drop_foreign_session_hits=false forwards permitted foreign hits"
    );

    let mut sessions = SessionTable::new();
    let syn = drive(
        &fw,
        &mut sessions,
        tcp(CLIENT, REAL, CLIENT_PORT, REAL_PORT, TCP_SYN, WAN_IFINDEX),
    );
    assert_eq!(syn.tx, 1, "plain-routed WAN SYN must be admitted");
    let syn_ack = drive(
        &fw,
        &mut sessions,
        tcp(
            REAL,
            CLIENT,
            REAL_PORT,
            CLIENT_PORT,
            TCP_SYN | TCP_ACK,
            LAN_IFINDEX,
        ),
    );
    assert_eq!(syn_ack.tx, 1, "plain-routed LAN SYN-ACK must forward");
    let ack = drive(
        &fw,
        &mut sessions,
        tcp(CLIENT, REAL, CLIENT_PORT, REAL_PORT, TCP_ACK, WAN_IFINDEX),
    );
    assert_eq!(ack.tx, 1, "plain-routed WAN ACK must forward");
    let (fwd_key, rev_key) = closing_pair_keys_for_port(&sessions, CLIENT_PORT);
    let _ = sessions.drain_deltas(16);

    // Foreign (dmz) RST carrying the reverse tuple: permitted by dmz->wan,
    // hits the reverse companion (owned by lan), must not queue teardown.
    let mut dmz = binding(DMZ_IFINDEX);
    let foreign = drive_on(
        &mut dmz,
        &fw,
        &mut sessions,
        rst_with_seq(REAL, CLIENT, REAL_PORT, CLIENT_PORT, DMZ_IFINDEX, 2),
    );
    assert_eq!(
        foreign.session_hit, 1,
        "dmz reverse RST must hit reverse companion"
    );
    assert_eq!(foreign.tx, 1, "dmz->wan permits the foreign reverse RST");
    assert_eq!(
        foreign.foreign_authority_drops, 0,
        "policy-permitted foreign reverse hit with default knob forwards, not drops"
    );
    assert!(
        dmz.scratch.scratch_rst_teardowns.is_empty(),
        "#19476: foreign reverse RST must not queue an rst-invalidate teardown"
    );
    drain_rst_teardowns_for_test(&mut dmz, &fw, &mut sessions);
    assert_eq!(
        session_count(&sessions),
        2,
        "both halves must survive a foreign reverse RST"
    );
    assert_eq!(sessions.close_class_wire_for(&fwd_key), 0);
    assert_eq!(sessions.close_class_wire_for(&rev_key), 0);
    assert!(
        !sessions
            .drain_deltas(16)
            .iter()
            .any(|d| matches!(d.kind, SessionDeltaKind::Close | SessionDeltaKind::Update)),
        "a foreign reverse RST must not emit HA Close or Update deltas"
    );

    // Positive control: the reverse owner's (lan) RST DOES queue teardown and
    // draining deletes both halves + emits one forward Close delta.
    let mut lan = binding(LAN_IFINDEX);
    let owner = drive_on(
        &mut lan,
        &fw,
        &mut sessions,
        rst_with_seq(REAL, CLIENT, REAL_PORT, CLIENT_PORT, LAN_IFINDEX, 2),
    );
    assert_eq!(owner.session_hit, 1, "control: lan reverse RST hits");
    assert_eq!(owner.tx, 1, "control: lan reverse RST forwards");
    assert_eq!(
        lan.scratch.scratch_rst_teardowns.len(),
        1,
        "control: owner reverse RST queues one teardown"
    );
    assert_eq!(lan.scratch.scratch_rst_teardowns[0].0, rev_key);
    let _ = sessions.drain_deltas(16);
    drain_rst_teardowns_for_test(&mut lan, &fw, &mut sessions);
    assert_eq!(
        session_count(&sessions),
        0,
        "control: draining the owner's reverse RST teardown deletes both halves"
    );
    let closes: Vec<_> = sessions
        .drain_deltas(16)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(
        closes.len(),
        1,
        "control: owner reverse RST teardown emits one forward Close delta"
    );
    assert_eq!(closes[0].key, fwd_key);
}

/// #19476 / #9384 / #15947: a re-zoned admitting interface (`Foreign` with
/// `on_admitting_interface == true`, so `may_revoke == true`) retains
/// `rst-invalidate-session` teardown authority on transit hits when its new
/// zone permits the flow.
#[test]
fn rezoned_admitting_interface_rst_still_invalidates_transit_session_19476() {
    let admitted_fw = forwarding(Posture {
        dmz_permit: true,
        ..WAN_ONLY
    });
    let mut sessions = SessionTable::new();
    establish_on_port(&admitted_fw, &mut sessions, CLIENT_PORT);
    let (fwd_key, _rev_key) = closing_pair_keys_for_port(&sessions, CLIENT_PORT);

    // Commit moves reth0.80 (WAN_IFINDEX, the session's admitting interface)
    // from zone `wan` into zone `dmz`, where `dmz->lan` still permits the flow.
    let mut s = inbound_dnat_snapshot(wan_to_lan_permit("10.0.61.102/32", "wan-in"));
    s.zones.push(ZoneSnapshot {
        name: "dmz".to_string(),
        id: TEST_DMZ_ZONE_ID,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["any-service".to_string()],
        ..Default::default()
    });
    for iface in &mut s.interfaces {
        if iface.ifindex == WAN_IFINDEX {
            iface.zone = "dmz".to_string();
        }
    }
    s.policies.push(PolicyRuleSnapshot {
        name: "dmz-in".to_string(),
        from_zone: "dmz".to_string(),
        to_zone: "lan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["10.0.61.102/32".to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    });
    let mut rezoned_fw = build_forwarding_state(&s);
    rezoned_fw.tcp_rst_invalidate_session = true;
    assert_eq!(
        rezoned_fw.ifindex_to_zone_id.get(&WAN_IFINDEX),
        Some(&TEST_DMZ_ZONE_ID),
        "precondition: reth0.80 must now resolve to dmz"
    );

    let mut admitting = binding(WAN_IFINDEX);
    let hit = drive_on(
        &mut admitting,
        &rezoned_fw,
        &mut sessions,
        established_rst(CLIENT_PORT),
    );
    assert_eq!(hit.session_hit, 1, "re-zoned admitting interface RST hits");
    assert_eq!(hit.tx, 1, "dmz->lan still permits the re-zoned interface");
    assert_eq!(
        admitting.scratch.scratch_rst_teardowns.len(),
        1,
        "#9384/#15947: the session's own re-zoned admitting interface retains \
         may_revoke authority for transit rst-invalidate-session teardown"
    );
    assert_eq!(admitting.scratch.scratch_rst_teardowns[0].0, fwd_key);
    assert_eq!(
        sessions.close_class_wire_for(&fwd_key),
        0,
        "foreign-zone admitting-interface hit does not arm Owner close replay before RST drain"
    );
    drain_rst_teardowns_for_test(&mut admitting, &rezoned_fw, &mut sessions);
    assert_eq!(
        session_count(&sessions),
        0,
        "draining the re-zoned admitting interface teardown deletes both halves"
    );
}

/// #19476 / #16217: fabric-adopted hit authority gates `session_hit_may_revoke`,
/// `flow_cache_install_failed`, and `deferred_owner_replay` on both the
/// `#16217` adopted-fallback helper (`apply_adopted_hit_authority`) and the
/// end-to-end fabric-link/overlay poll path under `tcp_rst_invalidate_session`.
#[test]
fn fabric_adopted_rst_authority_19476() {
    const FABRIC_PARENT_IFINDEX: i32 = 21;
    const FABRIC_OVERLAY_IFINDEX: i32 = 101;
    const FABRIC_LOCAL_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0xff, 0x00, 0x01];

    let mut s = nat_snapshot_with_fabric();
    s.destination_nat_rules = vec![crate::DestinationNATRuleSnapshot {
        counter_id: 0,
        name: "web-dnat".to_string(),
        from_zone: "wan".to_string(),
        from_interface: String::new(),
        from_routing_instance: String::new(),
        source_addresses: vec![],
        destination_address: "172.16.80.8".to_string(),
        destination_prefix: String::new(),
        destination_port: 443,
        protocol: "tcp".to_string(),
        pool_address: "10.0.61.102".to_string(),
        pool_port: 8443,
        match_source_ports: vec![],
        match_destination_ports: vec![],
        match_icmp_type: None,
        match_icmp_code: None,
        off: false,
        lenient_match_dropped: false,
    }];
    s.neighbors.push(NeighborSnapshot {
        interface: "reth1.0".to_string(),
        ifindex: LAN_IFINDEX,
        family: "inet".to_string(),
        ip: "10.0.61.102".to_string(),
        mac: "02:aa:bb:cc:dd:01".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    s.zones.push(ZoneSnapshot {
        name: "dmz".to_string(),
        id: TEST_DMZ_ZONE_ID,
        host_inbound_configured: true,
        host_inbound_system_services: vec!["any-service".to_string()],
        ..Default::default()
    });
    s.interfaces.push(InterfaceSnapshot {
        name: "reth2.0".to_string(),
        zone: "dmz".to_string(),
        egress_zone: "dmz".to_string(),
        linux_name: "ge-0-0-2".to_string(),
        ifindex: DMZ_IFINDEX,
        redundancy_group: 1,
        mtu: 1500,
        hardware_addr: "02:bf:72:02:00:01".to_string(),
        ..Default::default()
    });
    s.policies = vec![
        wan_to_lan_permit("10.0.61.102/32", "wan-in"),
        PolicyRuleSnapshot {
            name: "dmz-in".to_string(),
            from_zone: "dmz".to_string(),
            to_zone: "lan".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["10.0.61.102/32".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: "permit".to_string(),
            ..Default::default()
        },
    ];
    let mut fw = build_forwarding_state(&s);
    fw.tcp_rst_invalidate_session = true;
    assert!(!fw.drop_foreign_session_hits);

    // Part A: directly exercise `poll_descriptor::apply_adopted_hit_authority`
    // (the sole helper called by the #16217 `if let Some(resolved) = adopted`
    // branch at `poll_descriptor/mod.rs`).
    let adopted_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(CLIENT),
        dst_ip: IpAddr::V4(VIP),
        src_port: CLIENT_PORT,
        dst_port: VIP_PORT,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let adopted_meta = SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: TEST_WAN_ZONE_ID,
        egress_zone: TEST_LAN_ZONE_ID,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: WAN_IFINDEX as u32,
        ingress_vlan_id: 80,
        forward_ingress_vlan_id: None,
        owner_rg_id: 2,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    };
    let fabric_pkt_meta = UserspaceDpMeta {
        ingress_ifindex: FABRIC_PARENT_IFINDEX as u32,
        protocol: PROTO_TCP,
        tcp_flags: TCP_RST,
        ..Default::default()
    };

    // Foreign-stamped fabric arrival: !may_revoke, cache suppressed, no replay.
    let mut may_revoke = false;
    let mut cache_failed = false;
    let mut deferred_replay = None;
    poll_descriptor::apply_adopted_hit_authority(
        &fw,
        adopted_key.clone(),
        &adopted_meta,
        SessionOrigin::SyncImport,
        true,
        true,
        fabric_pkt_meta,
        true,
        Some(TEST_DMZ_ZONE_ID),
        &mut may_revoke,
        &mut cache_failed,
        &mut deferred_replay,
    );
    assert!(
        !may_revoke,
        "#19476: foreign-stamped adopted hit must leave session_hit_may_revoke=false"
    );
    assert!(
        cache_failed,
        "#19476: foreign-stamped adopted hit must suppress flow-cache seeding"
    );
    assert!(
        deferred_replay.is_none(),
        "#19476: foreign-stamped adopted hit must not arm deferred_owner_replay"
    );

    // Owner-stamped fabric arrival: may_revoke=true, cache allowed, replay armed.
    let mut may_revoke = false;
    let mut cache_failed = false;
    let mut deferred_replay = None;
    poll_descriptor::apply_adopted_hit_authority(
        &fw,
        adopted_key.clone(),
        &adopted_meta,
        SessionOrigin::SyncImport,
        true,
        true,
        fabric_pkt_meta,
        true,
        Some(TEST_WAN_ZONE_ID),
        &mut may_revoke,
        &mut cache_failed,
        &mut deferred_replay,
    );
    assert!(
        may_revoke,
        "#19476: owner-stamped adopted hit must set session_hit_may_revoke=true"
    );
    assert!(
        !cache_failed,
        "#19476: owner-stamped adopted hit keeps flow-cache seeding enabled"
    );
    assert!(
        deferred_replay.is_some(),
        "#19476: owner-stamped adopted hit arms deferred_owner_replay when created+deferred"
    );

    // Unstamped overlay fabric arrival: Owner exemption preserved.
    let mut may_revoke = false;
    let mut cache_failed = false;
    let mut deferred_replay = None;
    poll_descriptor::apply_adopted_hit_authority(
        &fw,
        adopted_key,
        &adopted_meta,
        SessionOrigin::SyncImport,
        true,
        true,
        fabric_pkt_meta,
        true,
        None,
        &mut may_revoke,
        &mut cache_failed,
        &mut deferred_replay,
    );
    assert!(
        may_revoke,
        "#19476: unstamped overlay adopted hit retains Owner may_revoke=true"
    );
    assert!(!cache_failed);
    assert!(deferred_replay.is_some());

    // Part B: end-to-end fabric-link / overlay poll path with live Established
    // session, RG1 peer-owned (wan/dmz stamps validate) and RG2 local-active
    // (lan egress forwards locally).
    let mut split_ha = txn_ha_state();
    split_ha.insert(
        1,
        HAGroupRuntime {
            active: false,
            watchdog_timestamp: 1,
            ..Default::default()
        },
    );
    let make_fabric_rst = |ingress_ifindex: i32, stamp_zone: Option<u32>| {
        let mut frame = build_txn_tcp_syn_frame_v4(
            CLIENT,
            VIP,
            CLIENT_PORT,
            VIP_PORT,
            TCP_RST,
            FABRIC_LOCAL_MAC,
        );
        if let Some(zone_id) = stamp_zone {
            let [_, _, hi, lo] = zone_id.to_be_bytes();
            frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
        }
        let mut meta = txn_meta_v4(ingress_ifindex as u32, TCP_RST, frame.len() as u16);
        let seq_offset = meta.l4_offset as usize + 4;
        frame[seq_offset..seq_offset + 4].copy_from_slice(&2u32.to_be_bytes());
        meta.pkt_len = frame.len() as u16;
        (frame, meta)
    };
    let drive_fabric =
        |b: &mut BindingWorker, sessions: &mut SessionTable, packet: (Vec<u8>, UserspaceDpMeta)| {
            let (batch, dbg) =
                txn_run_descriptor_checked(b, sessions, &fw, &split_ha, &packet.0, packet.1, true);
            assert_eq!(batch.validated_packets, 1);
            dbg
        };

    let mut sessions = SessionTable::new();
    establish_on_port(&fw, &mut sessions, CLIENT_PORT);
    let (fwd_key, rev_key) = closing_pair_keys_for_port(&sessions, CLIENT_PORT);
    let _ = sessions.drain_deltas(16);

    // Foreign-stamped fabric RST (dmz != wan): forwards per dmz->lan policy,
    // queues NO teardown, leaves pair alive/open with no Close/Update deltas.
    let mut fab_foreign = BindingWorker::new_for_mirror_test(0, 0, FABRIC_PARENT_IFINDEX, 0);
    fab_foreign.interface = Arc::<str>::from("ge-0/0/0");
    let foreign = drive_fabric(
        &mut fab_foreign,
        &mut sessions,
        make_fabric_rst(FABRIC_PARENT_IFINDEX, Some(TEST_DMZ_ZONE_ID)),
    );
    assert_eq!(
        foreign.session_hit, 1,
        "foreign-stamped fabric RST must hit"
    );
    assert_eq!(
        foreign.tx, 1,
        "dmz->lan permits the foreign-stamped fabric RST"
    );
    assert!(
        fab_foreign.scratch.scratch_rst_teardowns.is_empty(),
        "#19476: foreign-stamped fabric RST must not queue rst-invalidate teardown"
    );
    drain_rst_teardowns_for_test(&mut fab_foreign, &fw, &mut sessions);
    assert_eq!(
        session_count(&sessions),
        2,
        "pair survives foreign fabric RST"
    );
    assert_eq!(sessions.close_class_wire_for(&fwd_key), 0);
    assert_eq!(sessions.close_class_wire_for(&rev_key), 0);
    assert!(
        !sessions
            .drain_deltas(16)
            .iter()
            .any(|d| matches!(d.kind, SessionDeltaKind::Close | SessionDeltaKind::Update)),
        "foreign-stamped fabric RST must not emit HA Close or Update deltas"
    );

    // Owner-stamped fabric RST (wan == wan): queues teardown and deletes pair.
    let mut fab_owner = BindingWorker::new_for_mirror_test(0, 0, FABRIC_PARENT_IFINDEX, 0);
    fab_owner.interface = Arc::<str>::from("ge-0/0/0");
    let owner = drive_fabric(
        &mut fab_owner,
        &mut sessions,
        make_fabric_rst(FABRIC_PARENT_IFINDEX, Some(TEST_WAN_ZONE_ID)),
    );
    assert_eq!(owner.session_hit, 1, "owner-stamped fabric RST must hit");
    assert_eq!(owner.tx, 1, "owner-stamped fabric RST must forward");
    assert_eq!(
        fab_owner.scratch.scratch_rst_teardowns.len(),
        1,
        "owner-stamped fabric RST queues one teardown"
    );
    assert_eq!(fab_owner.scratch.scratch_rst_teardowns[0].0, fwd_key);
    let _ = sessions.drain_deltas(16);
    drain_rst_teardowns_for_test(&mut fab_owner, &fw, &mut sessions);
    assert_eq!(
        session_count(&sessions),
        0,
        "draining owner-stamped fabric RST teardown deletes both halves"
    );
    let closes: Vec<_> = sessions
        .drain_deltas(16)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(
        closes.len(),
        1,
        "owner-stamped fabric RST emits one forward Close"
    );
    assert_eq!(closes[0].key, fwd_key);

    // Unstamped overlay fabric RST (`fab0` overlay ifindex 101): Owner path.
    let mut overlay_sessions = SessionTable::new();
    establish_on_port(&fw, &mut overlay_sessions, CLIENT_PORT);
    let (ov_fwd_key, _) = closing_pair_keys_for_port(&overlay_sessions, CLIENT_PORT);
    let _ = overlay_sessions.drain_deltas(16);
    let mut fab_overlay = BindingWorker::new_for_mirror_test(0, 0, FABRIC_OVERLAY_IFINDEX, 0);
    fab_overlay.interface = Arc::<str>::from("fab0");
    let overlay = drive_fabric(
        &mut fab_overlay,
        &mut overlay_sessions,
        make_fabric_rst(FABRIC_OVERLAY_IFINDEX, None),
    );
    assert_eq!(overlay.session_hit, 1, "unstamped overlay fabric RST hits");
    assert_eq!(overlay.tx, 1, "unstamped overlay fabric RST forwards");
    assert_eq!(
        fab_overlay.scratch.scratch_rst_teardowns.len(),
        1,
        "unstamped overlay fabric RST queues one teardown"
    );
    let _ = overlay_sessions.drain_deltas(16);
    drain_rst_teardowns_for_test(&mut fab_overlay, &fw, &mut overlay_sessions);
    assert_eq!(session_count(&overlay_sessions), 0);
    let ov_closes: Vec<_> = overlay_sessions
        .drain_deltas(16)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(ov_closes.len(), 1);
    assert_eq!(ov_closes[0].key, ov_fwd_key);
}
