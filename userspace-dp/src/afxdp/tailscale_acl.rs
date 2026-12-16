//! Lock-free, allocation-free destination-side Tailnet ACL (`PacketFilter`)
//! evaluator for decapsulated Tailscale inner packets (#19966).
//!
//! Compiled once on `tailscale_sync_peers` (control path) and read lock-free
//! via `ArcSwap` on every AF_XDP worker RX and DERP RX decapsulation.
//!
//! Semantics match upstream `tailscale.com/wgengine/filter`:
//! - `enforced == false`: no tailnet `PacketFilter` supplied (legacy lab HTTP
//!   control server); allow inner packet to proceed to ordinary zone policy.
//! - `enforced == true` and `rules.is_empty()`: explicit empty filter -> DENY ALL.
//! - Unparseable/unknown IP matchers fail closed (never treated as wildcard).
//! - Empty `ip_proto` defaults to TCP (6), UDP (17), ICMPv4 (1), ICMPv6 (58).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

use std::sync::atomic::Ordering;

use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_SCTP, PROTO_TCP, PROTO_UDP};
use crate::protocol::{TailscaleFilterRuleWire, TailscalePeerStatusWire, TailscaleStatusWire};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpRange {
    Any,
    V4(u32, u32),
    V6(u128, u128),
}

impl IpRange {
    fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if s == "*" {
            return Some(Self::Any);
        }
        if let Ok(net) = s.parse::<IpNet>() {
            return Some(match net {
                IpNet::V4(v4) => Self::V4(u32::from(v4.network()), u32::from(v4.broadcast())),
                IpNet::V6(v6) => Self::V6(u128::from(v6.network()), u128::from(v6.broadcast())),
            });
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Some(match ip {
                IpAddr::V4(v4) => {
                    let n = u32::from(v4);
                    Self::V4(n, n)
                }
                IpAddr::V6(v6) => {
                    let n = u128::from(v6);
                    Self::V6(n, n)
                }
            });
        }
        if let Some((start_s, end_s)) = s.split_once('-') {
            let start = start_s.trim().parse::<IpAddr>().ok()?;
            let end = end_s.trim().parse::<IpAddr>().ok()?;
            return match (start, end) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    let lo = u32::from(a);
                    let hi = u32::from(b);
                    (lo <= hi).then_some(Self::V4(lo, hi))
                }
                (IpAddr::V6(a), IpAddr::V6(b)) => {
                    let lo = u128::from(a);
                    let hi = u128::from(b);
                    (lo <= hi).then_some(Self::V6(lo, hi))
                }
                _ => None,
            };
        }
        None
    }

    #[inline]
    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::Any, _) => true,
            (Self::V4(lo, hi), IpAddr::V4(v4)) => {
                let n = u32::from(v4);
                n >= lo && n <= hi
            }
            (Self::V6(lo, hi), IpAddr::V6(v6)) => {
                let n = u128::from(v6);
                n >= lo && n <= hi
            }
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct CompiledDstPort {
    ip: IpRange,
    first: u16,
    last: u16,
}

#[derive(Clone, Debug)]
struct CompiledFilterRule {
    src_ips: Vec<IpRange>,
    dst_ports: Vec<CompiledDstPort>,
    /// Inline 256-bit IP protocol mask (O(1), zero pointer chasing).
    ip_proto_mask: [u64; 4],
    /// True when the wire rule left `ip_proto` empty (default TCP/UDP/ICMPv4/ICMPv6).
    default_protos: bool,
}

#[inline]
fn proto_mask_set(mask: &mut [u64; 4], proto: u8) {
    mask[(proto >> 6) as usize] |= 1u64 << (proto & 63);
}

#[inline]
fn proto_mask_contains(mask: &[u64; 4], proto: u8) -> bool {
    (mask[(proto >> 6) as usize] & (1u64 << (proto & 63))) != 0
}

#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct CompiledPacketFilter {
    enforced: bool,
    rules: Vec<CompiledFilterRule>,
}

impl CompiledPacketFilter {
    pub(super) fn unenforced() -> Self {
        Self {
            enforced: false,
            rules: Vec::new(),
        }
    }

    pub(super) fn from_wire(enforced: bool, wire: &[TailscaleFilterRuleWire]) -> Self {
        if !enforced {
            return Self::unenforced();
        }
        let mut rules = Vec::with_capacity(wire.len());
        for r in wire {
            let mut src_ips = Vec::with_capacity(r.src_ips.len());
            for s in &r.src_ips {
                if let Some(range) = IpRange::parse(s) {
                    src_ips.push(range);
                }
            }
            let mut dst_ports = Vec::with_capacity(r.dst_ports.len());
            for dp in &r.dst_ports {
                if let Some(range) = IpRange::parse(&dp.ip)
                    && dp.port_first <= dp.port_last
                {
                    dst_ports.push(CompiledDstPort {
                        ip: range,
                        first: dp.port_first,
                        last: dp.port_last,
                    });
                }
            }
            if src_ips.is_empty() || dst_ports.is_empty() {
                // Fail-closed: a rule with no valid source or destination matches nothing.
                continue;
            }
            let mut ip_proto_mask = [0u64; 4];
            let default_protos = r.ip_proto.is_empty();
            if default_protos {
                proto_mask_set(&mut ip_proto_mask, PROTO_TCP);
                proto_mask_set(&mut ip_proto_mask, PROTO_UDP);
                proto_mask_set(&mut ip_proto_mask, PROTO_ICMP);
                proto_mask_set(&mut ip_proto_mask, PROTO_ICMPV6);
            } else {
                for &p in &r.ip_proto {
                    proto_mask_set(&mut ip_proto_mask, p);
                }
            }
            rules.push(CompiledFilterRule {
                src_ips,
                dst_ports,
                ip_proto_mask,
                default_protos,
            });
        }
        Self {
            enforced: true,
            rules,
        }
    }

    /// Evaluate the compiled tailnet ACL against a decapsulated inner L3 packet
    /// in zero allocations with zero locks (#19966).
    #[inline]
    pub(super) fn allows(
        &self,
        inner: &[u8],
        inner_family: u8,
        protocol: u8,
        rel_l4_offset: u16,
    ) -> bool {
        if !self.enforced {
            return true;
        }
        if self.rules.is_empty() {
            return false;
        }
        // Fail closed on non-first fragments lacking L4 headers so sentinel 255
        // (`SHIM_PROTO_FRAGMENT_NO_L4`) can neither match explicit `ip_proto: [255]`
        // nor bypass port-restricted ACL rules (#19966).
        if protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4 {
            return false;
        }
        let Some((src_ip, dst_ip)) = parse_inner_ips(inner, inner_family) else {
            return false;
        };
        let has_ports = matches!(protocol, PROTO_TCP | PROTO_UDP | PROTO_SCTP);
        let dst_port = if has_ports {
            let l4 = rel_l4_offset as usize;
            let Some(ports) = inner.get(l4.saturating_add(2)..l4.saturating_add(4)) else {
                return false;
            };
            Some(u16::from_be_bytes([ports[0], ports[1]]))
        } else {
            None
        };

        for rule in &self.rules {
            if !proto_mask_contains(&rule.ip_proto_mask, protocol) {
                continue;
            }
            if !rule.src_ips.iter().any(|r| r.contains(src_ip)) {
                continue;
            }
            let dst_ok = rule.dst_ports.iter().any(|dp| {
                if !dp.ip.contains(dst_ip) {
                    return false;
                }
                match dst_port {
                    Some(port) => port >= dp.first && port <= dp.last,
                    None => {
                        if rule.default_protos {
                            // Default empty ip_proto (TCP/UDP/ICMPv4/ICMPv6):
                            // portless protocols require exact wildcard 0..=65535.
                            dp.first == 0 && dp.last == u16::MAX
                        } else {
                            // Explicit portless ip_proto: allow wildcard 0..=65535
                            // or zero-port sentinel 0..=0; reject partial ranges.
                            (dp.first == 0 && dp.last == u16::MAX)
                                || (dp.first == 0 && dp.last == 0)
                        }
                    }
                }
            });
            if dst_ok {
                return true;
            }
        }
        false
    }
}

#[inline]
fn parse_inner_ips(inner: &[u8], inner_family: u8) -> Option<(IpAddr, IpAddr)> {
    match inner_family as i32 {
        libc::AF_INET => {
            if inner.len() < 20 {
                return None;
            }
            Some((
                IpAddr::V4(Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15])),
                IpAddr::V4(Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19])),
            ))
        }
        libc::AF_INET6 => {
            if inner.len() < 40 {
                return None;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&inner[8..24]);
            d.copy_from_slice(&inner[24..40]);
            Some((IpAddr::V6(Ipv6Addr::from(s)), IpAddr::V6(Ipv6Addr::from(d))))
        }
        _ => None,
    }
}

impl super::TailscaleRuntime {
    pub(super) fn build_status(&self, include_peers: bool) -> TailscaleStatusWire {
        let claim_guard = self.claim.load();
        let peers_guard = self.peers.load();
        let peer_count = peers_guard.len() as u32;
        let peers = if include_peers {
            let engine_guard = self.wg_engine.load();
            let mut list: Vec<TailscalePeerStatusWire> = peers_guard
                .values()
                .map(|p| TailscalePeerStatusWire {
                    public_key_hex: super::encode_hex(&p.pubkey),
                    endpoint: p.endpoint.map(|e| e.to_string()).unwrap_or_default(),
                    allowed_ips: p.allowed_ips.iter().map(ToString::to_string).collect(),
                    derp_region: p.derp_region,
                    has_session: engine_guard
                        .as_ref()
                        .is_some_and(|e| e.peer_has_confirmed_session(&p.pubkey)),
                    rx_packets: p.rx_packets.load(Ordering::Relaxed),
                    tx_packets: p.tx_packets.load(Ordering::Relaxed),
                })
                .collect();
            list.sort_by(|a, b| a.public_key_hex.cmp(&b.public_key_hex));
            list
        } else {
            Vec::new()
        };

        let (
            claimed,
            interface,
            listen_port,
            zone,
            routing_instance,
            ha_rg_id,
            ha_active,
            no_transport_checksum,
            derp_bulk_shed,
        ) = match claim_guard.as_ref() {
            Some(c) => (
                true,
                c.interface.clone(),
                c.listen_port,
                c.zone.clone(),
                c.routing_instance.clone(),
                c.ha_rg_id,
                self.is_ha_active_for(c),
                c.no_transport_checksum,
                c.derp_bulk_shed,
            ),
            None => (
                false,
                String::new(),
                0,
                String::new(),
                String::new(),
                0,
                false,
                false,
                true,
            ),
        };

        TailscaleStatusWire {
            claimed,
            interface,
            listen_port,
            zone,
            routing_instance,
            ha_rg_id,
            ha_active,
            no_transport_checksum,
            derp_bulk_shed,
            peer_count,
            wg_fastpath_rx_packets: self
                .rx_counters
                .wg_fastpath_rx_packets
                .load(Ordering::Relaxed),
            wg_fastpath_rx_bytes: self
                .rx_counters
                .wg_fastpath_rx_bytes
                .load(Ordering::Relaxed),
            wg_fastpath_tx_packets: self
                .tx_counters
                .wg_fastpath_tx_packets
                .load(Ordering::Relaxed),
            wg_fastpath_tx_bytes: self
                .tx_counters
                .wg_fastpath_tx_bytes
                .load(Ordering::Relaxed),
            wg_fastpath_drops: self.rx_counters.wg_fastpath_drops.load(Ordering::Relaxed),
            disco_admitted: self
                .punt_queue
                .counters
                .disco_admitted
                .load(Ordering::Relaxed),
            disco_evictions: self
                .punt_queue
                .counters
                .disco_evictions
                .load(Ordering::Relaxed),
            stun_punted: self.punt_queue.counters.stun_punted.load(Ordering::Relaxed),
            handshake_punted: self
                .punt_queue
                .counters
                .handshake_punted
                .load(Ordering::Relaxed),
            derp_shed: self.punt_queue.counters.derp_shed.load(Ordering::Relaxed),
            punt_queue_depth: self.punt_queue.depth(),
            punt_queue_drops: self.punt_queue.counters.queue_drops.load(Ordering::Relaxed),
            ha_standby_drops: self
                .standby_counters
                .ha_standby_drops
                .load(Ordering::Relaxed),
            peers,
        }
    }
}
