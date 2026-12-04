//! Shared Linux netlink neighbor (`ndmsg` + `NDA_*`) wire decoder and NUD
//! state-bit classifier (#17278 / R4-Q09-03).
//!
//! Single source of truth consumed by BOTH production netlink neighbor paths:
//! - [`super::neighbor::parse_neighbor_msg_with_verify`] (multicast / dump
//!   `RTM_{NEW,DEL}NEIGH` monitor), and
//! - [`super::neighbor_resolver::parse_get_reply_body`] /
//!   [`super::neighbor_resolver::classify_nud`] (on-demand single-key
//!   `RTM_GETNEIGH` resolver).
//!
//! Keeping wire decoding and `NUD_*` classification in one module prevents the
//! two paths from drifting (as happened for `#10690`, where the monitor
//! rejected `NUD_NOARP` while the resolver lacked `NUD_NOARP` and checked
//! `NUD_REACHABLE` ahead of `NUD_FAILED`/`NUD_INCOMPLETE`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(crate) const NLM_F_REQUEST: u16 = libc::NLM_F_REQUEST as u16;
pub(crate) const NLMSG_ERROR: u16 = libc::NLMSG_ERROR as u16;
pub(crate) const NLMSG_DONE: u16 = libc::NLMSG_DONE as u16;

/// Decoded kernel `struct ndmsg` header plus `NDA_DST` / `NDA_LLADDR`
/// attributes from an `RTM_{NEW,DEL}NEIGH` message body (the bytes after the
/// 16-byte `nlmsghdr`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NdMsg {
    pub family: u8,
    pub ifindex: i32,
    pub state: u16,
    pub ip: IpAddr,
    pub lladdr: Option<[u8; 6]>,
}

/// Decode one netlink neighbor message body (`struct ndmsg` + `rtattr` list).
///
/// Returns `None` if the body is shorter than the 12-byte `ndmsg` header or
/// carries no valid `NDA_DST` matching `family` (`AF_INET` 4 B / `AF_INET6`
/// 16 B). Interface filtering (`monitored_ifindexes` or requested key check)
/// is left to the caller.
pub(crate) fn decode_ndmsg(body: &[u8]) -> Option<NdMsg> {
    if body.len() < 12 {
        return None;
    }
    let family = body[0];
    let ifindex = i32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
    let state = u16::from_ne_bytes([body[8], body[9]]);
    let mut attr_off = 12usize;
    let mut ip: Option<IpAddr> = None;
    let mut lladdr: Option<[u8; 6]> = None;
    while attr_off + 4 <= body.len() {
        let attr_len = u16::from_ne_bytes([body[attr_off], body[attr_off + 1]]) as usize;
        let attr_type = u16::from_ne_bytes([body[attr_off + 2], body[attr_off + 3]]);
        if attr_len < 4 || attr_off + attr_len > body.len() {
            break;
        }
        let payload = &body[attr_off + 4..attr_off + attr_len];
        match attr_type {
            libc::NDA_DST => {
                if family == libc::AF_INET as u8 && payload.len() >= 4 {
                    ip = Some(IpAddr::V4(Ipv4Addr::new(
                        payload[0], payload[1], payload[2], payload[3],
                    )));
                } else if family == libc::AF_INET6 as u8 && payload.len() >= 16 {
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&payload[..16]);
                    ip = Some(IpAddr::V6(Ipv6Addr::from(bytes)));
                }
            }
            libc::NDA_LLADDR => {
                if payload.len() >= 6 {
                    lladdr = Some([
                        payload[0], payload[1], payload[2], payload[3], payload[4], payload[5],
                    ]);
                }
            }
            _ => {}
        }
        attr_off += (attr_len + 3) & !3;
    }
    let ip = ip?;
    Some(NdMsg {
        family,
        ifindex,
        state,
        ip,
        lladdr,
    })
}

/// Classification of a Linux `ndmsg.ndm_state` (`NUD_*`) bitmask.
///
/// Mirrors the Go/FIB string classifier (`forwarding::classify_neighbor_state`)
/// for the unusable/usable/unknown partition while preserving the resolver's
/// Confirmed (`REACHABLE | PERMANENT`) vs Unconfirmed (`STALE | DELAY | PROBE`)
/// distinction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NudClass {
    /// Any of `NUD_INCOMPLETE | NUD_FAILED | NUD_NOARP` is set. Checked first
    /// so a compound mask carrying an unusable bit (e.g.
    /// `NUD_REACHABLE | NUD_NOARP`, #10690) can never be treated as usable.
    Unusable,
    /// `NUD_STALE | NUD_DELAY | NUD_PROBE` with no unusable or confirmed bits.
    Unconfirmed,
    /// `NUD_REACHABLE | NUD_PERMANENT` with no unusable bits.
    Confirmed,
    /// `NUD_NONE` or no recognized NUD state bit set.
    Unknown,
}

/// Classify a Linux kernel `ndm_state` bitmask into a [`NudClass`].
#[inline]
pub(crate) fn classify_nud_bits(state: u16) -> NudClass {
    const UNUSABLE: u16 = libc::NUD_INCOMPLETE | libc::NUD_FAILED | libc::NUD_NOARP;
    const CONFIRMED: u16 = libc::NUD_REACHABLE | libc::NUD_PERMANENT;
    const UNCONFIRMED: u16 = libc::NUD_STALE | libc::NUD_DELAY | libc::NUD_PROBE;
    if (state & UNUSABLE) != 0 {
        NudClass::Unusable
    } else if (state & CONFIRMED) != 0 {
        NudClass::Confirmed
    } else if (state & UNCONFIRMED) != 0 {
        NudClass::Unconfirmed
    } else {
        NudClass::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::afxdp::forwarding::{NeighborStateClass, classify_neighbor_state};
    use crate::afxdp::neighbor::{NeighborMsgEffect, parse_neighbor_msg};
    use crate::afxdp::neighbor_resolver::{GetOutcome, classify_nud};
    use crate::afxdp::sharded_neighbor::ShardedNeighborMap;
    use crate::afxdp::types::FastSet;
    use crate::afxdp::types::forwarding::NeighborEntry;
    use std::sync::Arc;

    /// Render a Linux `NUD_*` bitmask identically to Go's
    /// `neighborStateString` (`pkg/dataplane/userspace/neighbors.go`).
    fn render_nud_tokens(state: u16) -> String {
        let mut parts: Vec<&'static str> = Vec::with_capacity(4);
        if (state & libc::NUD_PERMANENT) != 0 {
            parts.push("permanent");
        }
        if (state & libc::NUD_REACHABLE) != 0 {
            parts.push("reachable");
        }
        if (state & libc::NUD_STALE) != 0 {
            parts.push("stale");
        }
        if (state & libc::NUD_DELAY) != 0 {
            parts.push("delay");
        }
        if (state & libc::NUD_PROBE) != 0 {
            parts.push("probe");
        }
        if (state & libc::NUD_FAILED) != 0 {
            parts.push("failed");
        }
        if (state & libc::NUD_NOARP) != 0 {
            parts.push("noarp");
        }
        if (state & libc::NUD_INCOMPLETE) != 0 {
            parts.push("incomplete");
        }
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join("|")
        }
    }

    fn build_ndmsg_body(ifindex: i32, ip: IpAddr, state: u16, mac: Option<[u8; 6]>) -> Vec<u8> {
        let (family, ip_bytes): (u8, Vec<u8>) = match ip {
            IpAddr::V4(v4) => (libc::AF_INET as u8, v4.octets().to_vec()),
            IpAddr::V6(v6) => (libc::AF_INET6 as u8, v6.octets().to_vec()),
        };
        let mut body = vec![0u8; 12];
        body[0] = family;
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body[8..10].copy_from_slice(&state.to_ne_bytes());
        let ip_attr_len = 4 + ip_bytes.len();
        body.extend_from_slice(&(ip_attr_len as u16).to_ne_bytes());
        body.extend_from_slice(&libc::NDA_DST.to_ne_bytes());
        body.extend_from_slice(&ip_bytes);
        while body.len() % 4 != 0 {
            body.push(0);
        }
        if let Some(m) = mac {
            body.extend_from_slice(&10u16.to_ne_bytes());
            body.extend_from_slice(&libc::NDA_LLADDR.to_ne_bytes());
            body.extend_from_slice(&m);
            while body.len() % 4 != 0 {
                body.push(0);
            }
        }
        body
    }

    #[test]
    fn decode_ndmsg_parses_v4_v6_and_rejects_malformed() {
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 5));
        let body4 = build_ndmsg_body(7, v4, libc::NUD_REACHABLE, Some(mac));
        assert_eq!(
            decode_ndmsg(&body4),
            Some(NdMsg {
                family: libc::AF_INET as u8,
                ifindex: 7,
                state: libc::NUD_REACHABLE,
                ip: v4,
                lladdr: Some(mac),
            })
        );

        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        let body6 = build_ndmsg_body(9, v6, libc::NUD_STALE, None);
        assert_eq!(
            decode_ndmsg(&body6),
            Some(NdMsg {
                family: libc::AF_INET6 as u8,
                ifindex: 9,
                state: libc::NUD_STALE,
                ip: v6,
                lladdr: None,
            })
        );

        // Short header -> None.
        assert_eq!(decode_ndmsg(&[0u8; 11]), None);
        // Header only (no NDA_DST) -> None.
        assert_eq!(decode_ndmsg(&[0u8; 12]), None);
        // Truncated attribute len -> stops cleanly and returns None (no NDA_DST).
        let mut bad_attr = vec![0u8; 16];
        bad_attr[0] = libc::AF_INET as u8;
        bad_attr[12..14].copy_from_slice(&2u16.to_ne_bytes()); // attr_len < 4
        assert_eq!(decode_ndmsg(&bad_attr), None);
    }

    #[test]
    fn decode_ndmsg_handles_unaligned_unknown_attr_before_dst_and_lladdr() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let mac = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let mut body = vec![0u8; 12];
        body[0] = libc::AF_INET as u8;
        body[4..8].copy_from_slice(&12i32.to_ne_bytes());
        body[8..10].copy_from_slice(&libc::NUD_DELAY.to_ne_bytes());
        // Unknown attr (type 99, len 5 -> padded to 8 bytes).
        body.extend_from_slice(&5u16.to_ne_bytes());
        body.extend_from_slice(&99u16.to_ne_bytes());
        body.extend_from_slice(&[0x42, 0, 0, 0]);
        // NDA_DST
        body.extend_from_slice(&8u16.to_ne_bytes());
        body.extend_from_slice(&libc::NDA_DST.to_ne_bytes());
        body.extend_from_slice(&[192, 0, 2, 10]);
        // NDA_LLADDR
        body.extend_from_slice(&10u16.to_ne_bytes());
        body.extend_from_slice(&libc::NDA_LLADDR.to_ne_bytes());
        body.extend_from_slice(&mac);
        body.extend_from_slice(&[0, 0]);

        assert_eq!(
            decode_ndmsg(&body),
            Some(NdMsg {
                family: libc::AF_INET as u8,
                ifindex: 12,
                state: libc::NUD_DELAY,
                ip: v4,
                lladdr: Some(mac),
            })
        );
    }

    /// #17278 / #10690 exhaustive 0x00..=0xff NUD parity test across:
    /// 1. `neigh_wire::classify_nud_bits`,
    /// 2. `neighbor::parse_neighbor_msg` (monitor path),
    /// 3. `neighbor_resolver::classify_nud` (both `Some(mac)` and `None`), and
    /// 4. `forwarding::classify_neighbor_state` (FIB string allowlist fed the
    ///    exact Go `neighborStateString` token rendering).
    ///
    /// Every unusable mask (including any mask carrying `NUD_NOARP`,
    /// `NUD_FAILED`, or `NUD_INCOMPLETE` — even OR'd with `NUD_REACHABLE` or
    /// `NUD_PERMANENT`) MUST agree across all four paths.
    #[test]
    fn exhaustive_nud_bitmask_parity_across_monitor_resolver_and_fib_17278() {
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 42));
        let ifindex = 7;
        let key = (ifindex, ip);
        let monitored = FastSet::from_iter([ifindex]);

        for state in 0u16..=0xff {
            let bits_class = classify_nud_bits(state);
            let fib_class = classify_neighbor_state(&render_nud_tokens(state));
            let res_mac = classify_nud(state, Some(mac));
            let res_none = classify_nud(state, None);

            // Exercise the live monitor parser with both an empty map and a
            // pre-populated row (matching MAC avoids any refused-probe socket
            // side effects on NUD_PROBE).
            let body = build_ndmsg_body(ifindex, ip, state, Some(mac));
            let empty_map = Arc::new(ShardedNeighborMap::new());
            let effect_empty =
                parse_neighbor_msg(libc::RTM_NEWNEIGH, &body, &monitored, &empty_map);

            let populated_map = Arc::new(ShardedNeighborMap::new());
            populated_map.insert_if_changed(key, NeighborEntry { mac });
            let effect_populated =
                parse_neighbor_msg(libc::RTM_NEWNEIGH, &body, &monitored, &populated_map);

            match bits_class {
                NudClass::Unusable => {
                    assert_eq!(
                        fib_class,
                        NeighborStateClass::KnownUnusable,
                        "state {state:#04x}: FIB classifier disagrees with NudClass::Unusable"
                    );
                    assert_eq!(
                        res_mac,
                        GetOutcome::Failed,
                        "state {state:#04x}: resolver(Some(mac)) must return Failed for Unusable"
                    );
                    assert_eq!(
                        res_none,
                        GetOutcome::Failed,
                        "state {state:#04x}: resolver(None) must return Failed for Unusable"
                    );
                    assert_eq!(
                        effect_empty,
                        NeighborMsgEffect::None,
                        "state {state:#04x}: monitor must not install Unusable row"
                    );
                    assert!(
                        empty_map.get(&key).is_none(),
                        "state {state:#04x}: Unusable row must not exist after monitor parse"
                    );
                    assert_eq!(
                        effect_populated,
                        NeighborMsgEffect::Removed,
                        "state {state:#04x}: monitor must remove existing row on Unusable"
                    );
                    assert!(
                        populated_map.get(&key).is_none(),
                        "state {state:#04x}: prior row must be evicted on Unusable"
                    );
                }
                NudClass::Confirmed => {
                    assert_eq!(
                        fib_class,
                        NeighborStateClass::Usable,
                        "state {state:#04x}: FIB classifier disagrees with NudClass::Confirmed"
                    );
                    assert_eq!(
                        res_mac,
                        GetOutcome::Confirmed(mac),
                        "state {state:#04x}: resolver(Some(mac)) must return Confirmed"
                    );
                    assert_eq!(
                        res_none,
                        GetOutcome::NoReply,
                        "state {state:#04x}: resolver(None) must return NoReply"
                    );
                    assert_eq!(
                        effect_empty,
                        NeighborMsgEffect::Upserted,
                        "state {state:#04x}: monitor must install Confirmed row"
                    );
                    assert_eq!(empty_map.get(&key).map(|e| e.mac), Some(mac));
                }
                NudClass::Unconfirmed => {
                    assert_eq!(
                        fib_class,
                        NeighborStateClass::Usable,
                        "state {state:#04x}: FIB classifier disagrees with NudClass::Unconfirmed"
                    );
                    assert_eq!(
                        res_mac,
                        GetOutcome::Unconfirmed,
                        "state {state:#04x}: resolver(Some(mac)) must return Unconfirmed"
                    );
                    assert_eq!(
                        res_none,
                        GetOutcome::NoReply,
                        "state {state:#04x}: resolver(None) must return NoReply"
                    );
                    assert_eq!(
                        effect_empty,
                        NeighborMsgEffect::Upserted,
                        "state {state:#04x}: monitor must install Unconfirmed row"
                    );
                    assert_eq!(empty_map.get(&key).map(|e| e.mac), Some(mac));
                }
                NudClass::Unknown => {
                    assert_eq!(
                        fib_class,
                        NeighborStateClass::Unknown,
                        "state {state:#04x}: FIB classifier disagrees with NudClass::Unknown"
                    );
                    assert_eq!(
                        res_mac,
                        GetOutcome::NoReply,
                        "state {state:#04x}: resolver(Some(mac)) must return NoReply for Unknown"
                    );
                    assert_eq!(
                        res_none,
                        GetOutcome::NoReply,
                        "state {state:#04x}: resolver(None) must return NoReply for Unknown"
                    );
                    assert_eq!(effect_empty, NeighborMsgEffect::None);
                    assert!(empty_map.get(&key).is_none());
                    assert_eq!(effect_populated, NeighborMsgEffect::None);
                    assert_eq!(populated_map.get(&key).map(|e| e.mac), Some(mac));
                }
            }
        }
    }
}
