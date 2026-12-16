use super::*;

pub(crate) fn monotonic_nanos() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

const ARP_OVERWRITE_ALARM_INTERVAL_NS: u64 = 60_000_000_000;
static LAST_ARP_OVERWRITE_ALARM_NS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub(super) fn report_arp_overwrite_refusal(
    neighbors: &ShardedNeighborMap,
    key: (i32, IpAddr),
    mac: [u8; 6],
    now_ns: u64,
    origin: &'static str,
) {
    let refusals = neighbors.note_arp_overwrite_refusal();
    let mut previous = LAST_ARP_OVERWRITE_ALARM_NS.load(Ordering::Relaxed);
    loop {
        if previous != 0 && now_ns.saturating_sub(previous) < ARP_OVERWRITE_ALARM_INTERVAL_NS {
            return;
        }
        match LAST_ARP_OVERWRITE_ALARM_NS.compare_exchange_weak(
            previous,
            now_ns.max(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                eprintln!(
                    "xpf-userspace-dp: WARNING: refused {origin} ARP overwrite for \
                     {}/{} with MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} \
                     (total refused={refusals})",
                    key.0, key.1, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
                );
                return;
            }
            Err(observed) => previous = observed,
        }
    }
}

const NA_UNSOLICITED_OVERRIDE_ALARM_INTERVAL_NS: u64 = 60_000_000_000;
static LAST_NA_UNSOLICITED_OVERRIDE_ALARM_NS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// #11069: rate-limited alarm for refused unsolicited Override=1 NAs.
/// Mirrors `report_arp_overwrite_refusal`: at most one line per 60s no
/// matter how fast the refusals arrive.
pub(super) fn report_na_unsolicited_override_refusal(
    neighbors: &ShardedNeighborMap,
    key: (i32, IpAddr),
    mac: [u8; 6],
    now_ns: u64,
) {
    let refusals = neighbors.note_na_unsolicited_override_refusal();
    let mut previous = LAST_NA_UNSOLICITED_OVERRIDE_ALARM_NS.load(Ordering::Relaxed);
    loop {
        if previous != 0
            && now_ns.saturating_sub(previous) < NA_UNSOLICITED_OVERRIDE_ALARM_INTERVAL_NS
        {
            return;
        }
        match LAST_NA_UNSOLICITED_OVERRIDE_ALARM_NS.compare_exchange_weak(
            previous,
            now_ns.max(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                eprintln!(
                    "xpf-userspace-dp: WARNING: refused unsolicited Override=1 NA for \
                     {}/{} with MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} \
                     (total refused={refusals})",
                    key.0, key.1, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
                );
                return;
            }
            Err(observed) => previous = observed,
        }
    }
}

/// #16505 / #19231: verification window for a refused `NUD_PROBE`. On the
/// first refused probe the dataplane does NOT re-assert the held MAC into
/// the kernel (that REPLACE overwrote the kernel's already-correct new MAC
/// on a genuine move, #16505). Instead it starts a verification: a genuine
/// wire-level unicast ARP Request (IPv4) or ICMPv6 Neighbor Solicitation
/// (IPv6) addressed directly to `held_mac` via an unbound TX-only `AF_PACKET`
/// socket (#19231). Retries fire at 1.5 s (> Linux's default 1.0 s `locktime`)
/// up to 3 probes over the 5 s window. If `held_mac` answers (kernel
/// confirmation) or shows RX/XSK liveness, the binding is kept; only if at
/// least one wire solicitation was transmitted AND `held_mac` stays silent
/// through the full window is the held binding dropped so fresh resolution
/// adopts the new MAC. Matches `ARP_SOLICITED_WINDOW_NS`.
pub(super) const REFUSED_PROBE_VERIFY_WINDOW_NS: u64 =
    super::sharded_neighbor::ARP_SOLICITED_WINDOW_NS;

/// #19231: re-solicitation cadence during an active verification window.
/// Exceeds Linux's default 1.0 s `net.ipv4.neigh.*.locktime` so a live held
/// host's reply to retry #2/#3 heals the kernel neighbor table even if an
/// attacker refreshed the kernel entry right at t=0. Also bounds failed-TX
/// retry attempts so unreachable/unprivileged interfaces cannot spin.
pub(super) const REFUSED_PROBE_RESOLICIT_INTERVAL_NS: u64 = 1_500_000_000;

/// #19231: periodic sweep cadence in `neigh_monitor_steady_state` (500 ms),
/// preventing per-`recv()` sweep storms under netlink bursts.
pub(super) const REFUSED_PROBE_SWEEP_INTERVAL_NS: u64 = 500_000_000;

/// #19231: cap wire solicitations emitted in a single sweep tick so a full
/// 4,096-entry verification table cannot stall the netlink monitor loop.
const REFUSED_PROBE_SWEEP_MAX_SOLICITS_PER_TICK: usize = 32;

/// #19231: cap packets drained per tick from the active-verification
/// `AF_PACKET` RX observer so a spoofed ARP/NA flood cannot starve netlink.
const HELD_MAC_REPLY_MAX_DRAIN_PER_TICK: usize = 256;

/// #19231: requested receive buffer for the active-verification `AF_PACKET` RX
/// observer (1 MiB, best-effort) to absorb short ARP/NA bursts before failing
/// closed on `PACKET_STATISTICS.tp_drops > 0`.
const HELD_MAC_REPLY_RCVBUF_BYTES: c_int = 1024 * 1024;

/// #19231: rate-limit interval for held-MAC solicitation `sendto` error logs
/// (at most one stderr line per 60 s).
const HELD_MAC_SOLICIT_ERR_LOG_INTERVAL_NS: u64 = 60_000_000_000;
static LAST_HELD_MAC_SOLICIT_ERR_NS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// #19231: maximum unicast held-MAC solicitations per verification episode
/// (t=0, t=1.5s, t=3.0s — matching Linux's default `ucast_solicit = 3`).
pub(super) const REFUSED_PROBE_MAX_SOLICITS: u8 = 3;

pub(super) use super::sharded_neighbor::RefusedProbeAction;

/// #16505 / #19231: seam for transmitting a wire-level unicast solicitation
/// addressed directly to `held_mac`. Production wires this to
/// [`send_held_mac_solicitation_on_fd`] (reused TX-only `AF_PACKET` fd);
/// tests can inject a deterministic recorder or fault injector.
pub(super) type HeldMacSolicit<'a> = dyn Fn(i32, IpAddr, [u8; 6]) -> bool + Sync + 'a;

/// #19231: seam invoked after `sweep_refused_probe_verifications` drops a
/// genuinely silent/dead held MAC so production can trigger fresh resolution
/// (single-key `RTM_GETNEIGH` + probe) and converge Go-managed neighbors.
pub(super) type HeldMacOnDrop<'a> = dyn Fn((i32, IpAddr), u64) + 'a;

/// #19231: RAII wrapper for an optional raw file descriptor owned by the
/// neighbor monitor loop (TX-only `AF_PACKET` socket and active-verification
/// cBPF-filtered `AF_PACKET` RX observer). Uses `AtomicI32` (`-1` = closed) so
/// monitor-local closures remain `Sync` without taking any lock.
struct MonitorPacketFd(std::sync::atomic::AtomicI32);

impl MonitorPacketFd {
    fn none() -> Self {
        Self(std::sync::atomic::AtomicI32::new(-1))
    }

    fn get(&self) -> Option<c_int> {
        let fd = self.0.load(Ordering::Relaxed);
        (fd >= 0).then_some(fd)
    }

    fn ensure_tx_open(&self) -> Option<c_int> {
        if let Some(fd) = self.get() {
            return Some(fd);
        }
        // protocol = 0: TX-only AF_PACKET socket; registers no RX prot_hook.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if fd >= 0 {
            self.0.store(fd, Ordering::Relaxed);
            Some(fd)
        } else {
            None
        }
    }

    fn ensure_reply_rx_open(&self) -> Option<c_int> {
        if let Some(fd) = self.get() {
            return Some(fd);
        }
        let fd = open_held_mac_reply_rx_socket()?;
        self.0.store(fd, Ordering::Relaxed);
        Some(fd)
    }

    fn close(&self) {
        let fd = self.0.swap(-1, Ordering::Relaxed);
        if fd >= 0 {
            unsafe {
                libc::close(fd);
            }
        }
    }
}

impl Drop for MonitorPacketFd {
    fn drop(&mut self) {
        self.close();
    }
}

/// #19231: pure decision wrapper over `ShardedNeighborMap`'s verification
/// table.
#[cfg(test)]
pub(super) fn refused_probe_action(
    dynamic_neighbors: &ShardedNeighborMap,
    key: (i32, IpAddr),
    held_mac: [u8; 6],
    now_ns: u64,
) -> RefusedProbeAction {
    let last_seen_ns = dynamic_neighbors
        .last_seen_ns_for_mac(&key, held_mac)
        .unwrap_or(0);
    dynamic_neighbors
        .refused_probe_action_inner(key, held_mac, now_ns, last_seen_ns)
        .0
}

/// #16505 / #19231: clear active verification state for `key`.
pub(super) fn clear_refused_probe_verification(
    dynamic_neighbors: &ShardedNeighborMap,
    key: &(i32, IpAddr),
) {
    dynamic_neighbors.clear_refused_probe_verification(key);
}

#[cfg(test)]
pub(super) fn refused_probe_verification_pending(
    dynamic_neighbors: &ShardedNeighborMap,
    key: &(i32, IpAddr),
    held_mac: [u8; 6],
) -> bool {
    dynamic_neighbors.refused_probe_verification_pending(key, held_mac)
}

/// #19231: classic BPF filter attached to the active-verification-only
/// `AF_PACKET` RX observer BEFORE `bind()` so zero unrelated packets enter
/// the socket queue. Accepts ONLY:
///   - IPv4 ARP Reply: `ethertype == 0x0806 && opcode == 2`
///   - IPv6 Neighbor Advertisement: `ethertype == 0x86dd && next_hdr == 58
///     && icmpv6_type == 136`
const HELD_MAC_REPLY_BPF: [libc::sock_filter; 11] = [
    // 0: ldh [12] (EtherType)
    libc::sock_filter {
        code: 0x28,
        jt: 0,
        jf: 0,
        k: 12,
    },
    // 1: jeq #0x0806 -> 2, else -> 4
    libc::sock_filter {
        code: 0x15,
        jt: 0,
        jf: 2,
        k: 0x0806,
    },
    // 2: ldh [20] (ARP opcode)
    libc::sock_filter {
        code: 0x28,
        jt: 0,
        jf: 0,
        k: 20,
    },
    // 3: jeq #0x0002 (ARPOP_REPLY) -> 9 (accept), else -> 10 (drop)
    libc::sock_filter {
        code: 0x15,
        jt: 5,
        jf: 6,
        k: 0x0002,
    },
    // 4: jeq #0x86dd -> 5, else -> 10 (drop)
    libc::sock_filter {
        code: 0x15,
        jt: 0,
        jf: 5,
        k: 0x86dd,
    },
    // 5: ldb [20] (IPv6 Next Header)
    libc::sock_filter {
        code: 0x30,
        jt: 0,
        jf: 0,
        k: 20,
    },
    // 6: jeq #58 (IPPROTO_ICMPV6) -> 7, else -> 10 (drop)
    libc::sock_filter {
        code: 0x15,
        jt: 0,
        jf: 3,
        k: 58,
    },
    // 7: ldb [54] (ICMPv6 Type)
    libc::sock_filter {
        code: 0x30,
        jt: 0,
        jf: 0,
        k: 54,
    },
    // 8: jeq #136 (ND_NEIGHBOR_ADVERT) -> 9 (accept), else -> 10 (drop)
    libc::sock_filter {
        code: 0x15,
        jt: 0,
        jf: 1,
        k: 136,
    },
    // 9: ret #128 (accept ARP=42B / NDP NA=86B + options)
    libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 128,
    },
    // 10: ret #0 (drop)
    libc::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0,
    },
];

/// #19231: open a non-blocking, cBPF-filtered `AF_PACKET` RX observer for
/// held-MAC ARP Reply and ICMPv6 NA observations. Opened ONLY while active
/// verifications exist and closed immediately once `active_verifications == 0`.
/// Attaches `HELD_MAC_REPLY_BPF` before `bind()` so Linux queues zero
/// non-ARP-Reply / non-NA frames, and observes replies BEFORE Linux
/// `arp_process()` drops them under a `locktime` pinning attack.
pub(super) fn open_held_mac_reply_rx_socket() -> Option<c_int> {
    let fd = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return None;
    }
    // Best-effort 1 MiB receive buffer before binding so short spoofed bursts
    // don't drop genuine replies unnecessarily; kernel overflow is still
    // detected via `PACKET_STATISTICS.tp_drops` to fail closed.
    let rcvbuf = HELD_MAC_REPLY_RCVBUF_BYTES;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &rcvbuf as *const c_int as *const libc::c_void,
            core::mem::size_of::<c_int>() as libc::socklen_t,
        );
    }
    let mut filter = HELD_MAC_REPLY_BPF;
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    let attached = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            &prog as *const libc::sock_fprog as *const libc::c_void,
            core::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if attached < 0 {
        unsafe {
            libc::close(fd);
        }
        return None;
    }
    let mut sll: libc::sockaddr_ll = unsafe { core::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    sll.sll_ifindex = 0;
    let bound = unsafe {
        libc::bind(
            fd,
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            core::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if bound < 0 {
        unsafe {
            libc::close(fd);
        }
        return None;
    }
    Some(fd)
}

/// #19231: parse a wire Ethernet packet captured on the active-verification
/// `AF_PACKET` RX observer into `(claimed_ip, sender_mac)` for a valid
/// IPv4 ARP Reply or IPv6 solicited Neighbor Advertisement (with TLLAO,
/// Hop Limit = 255, valid ICMPv6 check, and `eth_src == claimed_mac`).
pub(super) fn parse_held_mac_reply_packet(pkt: &[u8]) -> Option<(IpAddr, [u8; 6])> {
    if pkt.len() < 14 {
        return None;
    }
    let eth_src: [u8; 6] = pkt[6..12].try_into().ok()?;
    let ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
    if ethertype == libc::ETH_P_ARP as u16 {
        if pkt.len() < 42 {
            return None;
        }
        let htype = u16::from_be_bytes([pkt[14], pkt[15]]);
        let ptype = u16::from_be_bytes([pkt[16], pkt[17]]);
        let hlen = pkt[18];
        let plen = pkt[19];
        let opcode = u16::from_be_bytes([pkt[20], pkt[21]]);
        if htype != 1 || ptype != libc::ETH_P_IP as u16 || hlen != 6 || plen != 4 || opcode != 2 {
            return None;
        }
        let sha: [u8; 6] = pkt[22..28].try_into().ok()?;
        let spa = Ipv4Addr::new(pkt[28], pkt[29], pkt[30], pkt[31]);
        if sha != eth_src
            || !crate::afxdp::frame::neighbor_mac_is_learnable(sha)
            || !crate::afxdp::frame::neighbor_ip_is_learnable(IpAddr::V4(spa))
        {
            return None;
        }
        return Some((IpAddr::V4(spa), sha));
    }
    if ethertype == libc::ETH_P_IPV6 as u16 {
        if pkt.len() < 86 || (pkt[14] >> 4) != 6 {
            return None;
        }
        let payload_len = u16::from_be_bytes([pkt[18], pkt[19]]) as usize;
        let next_hdr = pkt[20];
        let hop_limit = pkt[21];
        if next_hdr != libc::IPPROTO_ICMPV6 as u8 || hop_limit != 255 || payload_len < 32 {
            return None;
        }
        let icmp_end = 54usize.checked_add(payload_len)?;
        if icmp_end > pkt.len() {
            return None;
        }
        // Type 136 (NA), code 0, Solicited bit (0x40) set.
        if pkt[54] != 136 || pkt[55] != 0 || (pkt[58] & 0x40) == 0 {
            return None;
        }
        let src_v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[22..38]).ok()?);
        let dst_v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[38..54]).ok()?);
        let target_v6 = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[62..78]).ok()?);
        if icmpv6_solicited_cksum(src_v6, dst_v6, &pkt[54..icmp_end]) != 0 {
            return None;
        }
        // Walk NDP options for Target Link-Layer Address Option (type=2, len=1).
        let mut opt_off = 78usize;
        let mut tllao: Option<[u8; 6]> = None;
        while opt_off + 2 <= icmp_end {
            let opt_type = pkt[opt_off];
            let opt_units = pkt[opt_off + 1] as usize;
            if opt_units == 0 {
                return None;
            }
            let opt_len = opt_units.checked_mul(8)?;
            let next_off = opt_off.checked_add(opt_len)?;
            if next_off > icmp_end {
                return None;
            }
            if opt_type == 2 && opt_len >= 8 {
                tllao = Some(pkt[opt_off + 2..opt_off + 8].try_into().ok()?);
                break;
            }
            opt_off = next_off;
        }
        let mac = tllao?;
        if mac != eth_src
            || !crate::afxdp::frame::neighbor_mac_is_learnable(mac)
            || !crate::afxdp::frame::neighbor_ip_is_learnable(IpAddr::V6(target_v6))
        {
            return None;
        }
        return Some((IpAddr::V6(target_v6), mac));
    }
    None
}

/// #19231: drain up to `HELD_MAC_REPLY_MAX_DRAIN_PER_TICK` queued replies from
/// the active-verification `AF_PACKET` RX observer. Any matching `(ifindex, ip,
/// held_mac)` reply advances `last_seen_ns` and disarms active verification
/// BEFORE `sweep_refused_probe_verifications` or `handle_refused_probe`
/// evaluates `DropHeld`.
///
/// Returns `overflowed == true` if the drain hit `HELD_MAC_REPLY_MAX_DRAIN_PER_TICK`
/// OR `PACKET_STATISTICS` reported `tp_drops > 0` (which atomically resets the
/// kernel drop counter). Callers fail closed (defer `DropHeld`) on overflow so
/// a spoofed ARP/NA flood saturating the observer can never evict live `G`.
pub(super) fn drain_held_mac_reply_socket(
    rx_fd: c_int,
    dynamic_neighbors: &ShardedNeighborMap,
    monitored_ifindexes: &FastSet<i32>,
    now_ns: u64,
) -> bool {
    #[repr(C)]
    struct TpacketStats {
        tp_packets: u32,
        tp_drops: u32,
    }
    const PACKET_STATISTICS: c_int = 6; // linux/if_packet.h

    let mut buf = [0u8; 128];
    let mut drained = 0usize;
    for _ in 0..HELD_MAC_REPLY_MAX_DRAIN_PER_TICK {
        let mut sll: libc::sockaddr_ll = unsafe { core::mem::zeroed() };
        let mut slen = core::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                rx_fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                libc::MSG_DONTWAIT,
                &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                &mut slen,
            )
        };
        if n <= 0 {
            break;
        }
        drained += 1;
        if sll.sll_pkttype == libc::PACKET_OUTGOING as u8 {
            continue;
        }
        if !monitored_ifindexes.contains(&sll.sll_ifindex) {
            continue;
        }
        if let Some((ip, mac)) = parse_held_mac_reply_packet(&buf[..n as usize]) {
            let _ = dynamic_neighbors.observe_held_mac_reply(&(sll.sll_ifindex, ip), mac, now_ns);
        }
    }
    let mut stats = TpacketStats {
        tp_packets: 0,
        tp_drops: 0,
    };
    let mut stats_len = core::mem::size_of::<TpacketStats>() as libc::socklen_t;
    let kernel_dropped = unsafe {
        libc::getsockopt(
            rx_fd,
            libc::SOL_PACKET,
            PACKET_STATISTICS,
            &mut stats as *mut TpacketStats as *mut libc::c_void,
            &mut stats_len,
        )
    } == 0
        && stats_len as usize >= core::mem::size_of::<TpacketStats>()
        && stats.tp_drops > 0;
    drained >= HELD_MAC_REPLY_MAX_DRAIN_PER_TICK || kernel_dropped
}

/// #19231: build a 42-byte Ethernet + IPv4 unicast ARP Request addressed
/// directly to `target_mac` (`held_mac`). Matches Linux `arp_solicit()` wire
/// layout (unicast Ethernet destination = `held_mac`, ARP THA = zeroed,
/// TPA = `target_ip`, SHA = `src_mac`, SPA = `src_ip`).
pub(super) fn build_unicast_arp_request_packet(
    src_mac: [u8; 6],
    src_ip: Ipv4Addr,
    target_mac: [u8; 6],
    target_ip: Ipv4Addr,
) -> [u8; 42] {
    let mut pkt = [0u8; 42];
    // Ethernet header: dst = held_mac (unicast!), src = our iface MAC, type = ARP
    pkt[0..6].copy_from_slice(&target_mac);
    pkt[6..12].copy_from_slice(&src_mac);
    pkt[12..14].copy_from_slice(&(libc::ETH_P_ARP as u16).to_be_bytes());
    // ARP payload: Ethernet (1), IPv4 (0x0800), hlen=6, plen=4, op=REQUEST(1)
    pkt[14..16].copy_from_slice(&1u16.to_be_bytes());
    pkt[16..18].copy_from_slice(&(libc::ETH_P_IP as u16).to_be_bytes());
    pkt[18] = 6;
    pkt[19] = 4;
    pkt[20..22].copy_from_slice(&1u16.to_be_bytes());
    pkt[22..28].copy_from_slice(&src_mac);
    pkt[28..32].copy_from_slice(&src_ip.octets());
    // THA left zeroed (RFC 826 / Linux arp_solicit unicast probe)
    pkt[38..42].copy_from_slice(&target_ip.octets());
    pkt
}

/// #19231: RFC 8200 §8.1 / RFC 4443 §2.3 ICMPv6 one's-complement sum over the
/// IPv6 pseudo-header and ICMPv6 payload.
pub(super) fn icmpv6_solicited_cksum(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut add_bytes = |bytes: &[u8]| {
        let mut chunks = bytes.chunks_exact(2);
        for chunk in &mut chunks {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        if let Some(&rem) = chunks.remainder().first() {
            sum += ((rem as u16) << 8) as u32;
        }
    };
    add_bytes(&src.octets());
    add_bytes(&dst.octets());
    add_bytes(&(payload.len() as u32).to_be_bytes());
    add_bytes(&[0, 0, 0, libc::IPPROTO_ICMPV6 as u8]);
    add_bytes(payload);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// #19231: RFC 4291 §2.7.1 solicited-node multicast address (`ff02::1:ffXX:XXXX`)
/// for `target_ip`. Used as the IPv6 destination of our L2-unicast held-MAC
/// Neighbor Solicitation so RFC 4861 §7.2.4 (and Linux `ndisc_recv_ns`) is
/// REQUIRED to include the Target Link-Layer Address Option (TLLAO = `held_mac`)
/// in its solicited NA reply — a unicast IPv6 dst causes Linux to omit TLLAO,
/// which would confirm the poisoned kernel entry instead of healing it to `G`.
pub(super) fn solicited_node_multicast(target: Ipv6Addr) -> Ipv6Addr {
    let o = target.octets();
    Ipv6Addr::from([
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, o[13], o[14], o[15],
    ])
}

/// #19231: build an 86-byte Ethernet + IPv6 + ICMPv6 Neighbor Solicitation
/// addressed at L2 directly to unicast `target_mac` (`held_mac`) with Hop
/// Limit = 255, SLLAO = `src_mac`, ICMPv6 Target = `target_ip`, and IPv6
/// destination = `solicited_node_multicast(target_ip)` so RFC 4861 §7.2.4
/// mandates TLLAO in the peer's solicited NA reply.
pub(super) fn build_unicast_ndp_ns_packet(
    src_mac: [u8; 6],
    src_ip: Ipv6Addr,
    target_mac: [u8; 6],
    target_ip: Ipv6Addr,
) -> [u8; 86] {
    let dst_ip = solicited_node_multicast(target_ip);
    let mut pkt = [0u8; 86];
    // Ethernet header: dst = held_mac (unicast L2!), src = our iface MAC, type = IPv6
    pkt[0..6].copy_from_slice(&target_mac);
    pkt[6..12].copy_from_slice(&src_mac);
    pkt[12..14].copy_from_slice(&(libc::ETH_P_IPV6 as u16).to_be_bytes());
    // IPv6 header (40 bytes at [14..54])
    pkt[14] = 0x60; // version=6, traffic class=0
    pkt[18..20].copy_from_slice(&32u16.to_be_bytes()); // payload len: 24 NS + 8 SLLAO
    pkt[20] = libc::IPPROTO_ICMPV6 as u8;
    pkt[21] = 255; // RFC 4861 §7.1.1: Hop Limit MUST be 255
    pkt[22..38].copy_from_slice(&src_ip.octets());
    pkt[38..54].copy_from_slice(&dst_ip.octets());
    // ICMPv6 Neighbor Solicitation (24 bytes at [54..78])
    pkt[54] = 135; // ND_NEIGHBOR_SOLICIT
    pkt[55] = 0; // code
    // [56..58]: checksum filled below; [58..62]: reserved = 0
    pkt[62..78].copy_from_slice(&target_ip.octets());
    // Source Link-Layer Address Option (8 bytes at [78..86])
    pkt[78] = 1; // option type = Source Link-Layer Address
    pkt[79] = 1; // length = 1 (8 bytes)
    pkt[80..86].copy_from_slice(&src_mac);
    let cksum = icmpv6_solicited_cksum(src_ip, dst_ip, &pkt[54..86]);
    pkt[56..58].copy_from_slice(&cksum.to_be_bytes());
    pkt
}

fn interface_hwaddr(iface_name: &str) -> Option<[u8; 6]> {
    if iface_name.is_empty() || iface_name.len() >= libc::IFNAMSIZ {
        return None;
    }
    let fd = unsafe {
        let s = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if s >= 0 {
            s
        } else {
            libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
        }
    };
    if fd < 0 {
        return None;
    }
    let mut ifr: libc::ifreq = unsafe { core::mem::zeroed() };
    for (dst, &src) in ifr.ifr_name.iter_mut().zip(iface_name.as_bytes().iter()) {
        *dst = src as libc::c_char;
    }
    let rc = unsafe { libc::ioctl(fd, libc::SIOCGIFHWADDR as _, &mut ifr) };
    unsafe {
        libc::close(fd);
    }
    if rc < 0 {
        return None;
    }
    let sa = unsafe { ifr.ifr_ifru.ifru_hwaddr };
    if sa.sa_family != libc::ARPHRD_ETHER {
        return None;
    }
    let mac = [
        sa.sa_data[0] as u8,
        sa.sa_data[1] as u8,
        sa.sa_data[2] as u8,
        sa.sa_data[3] as u8,
        sa.sa_data[4] as u8,
        sa.sa_data[5] as u8,
    ];
    crate::afxdp::frame::neighbor_mac_is_learnable(mac).then_some(mac)
}

fn interface_v4_addrs(iface_name: &str) -> Vec<(Ipv4Addr, u32)> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = core::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let matches_name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                .to_str()
                .is_ok_and(|n| n == iface_name);
            let sa = unsafe { &*ifa.ifa_addr };
            if matches_name && sa.sa_family as i32 == libc::AF_INET {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                if crate::afxdp::frame::neighbor_ip_is_learnable(IpAddr::V4(ip)) {
                    let mask = if !ifa.ifa_netmask.is_null() {
                        let mask_sin = unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) };
                        u32::from(Ipv4Addr::from(mask_sin.sin_addr.s_addr.to_ne_bytes()))
                    } else {
                        0
                    };
                    out.push((ip, mask));
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe {
        libc::freeifaddrs(head);
    }
    out
}

/// #19231: select a local IPv4 address strictly assigned to `iface_name`.
/// Validates any kernel `connect()`/`getsockname()` selection against
/// `iface_name`'s own addresses so Linux Weak-Host selection can never leak
/// an IP from another interface/zone.
fn select_interface_source_v4(iface_name: &str, target: Ipv4Addr) -> Option<Ipv4Addr> {
    let own_addrs = interface_v4_addrs(iface_name);
    if own_addrs.is_empty() {
        return None;
    }
    if let Ok(name_c) = std::ffi::CString::new(iface_name) {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd >= 0 {
            let bound = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    name_c.as_ptr() as *const libc::c_void,
                    name_c.to_bytes_with_nul().len() as libc::socklen_t,
                )
            };
            if bound == 0 {
                let mut dst: libc::sockaddr_in = unsafe { core::mem::zeroed() };
                dst.sin_family = libc::AF_INET as u16;
                dst.sin_port = 9u16.to_be();
                dst.sin_addr.s_addr = u32::from_ne_bytes(target.octets());
                let connected = unsafe {
                    libc::connect(
                        fd,
                        &dst as *const libc::sockaddr_in as *const libc::sockaddr,
                        core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                };
                if connected == 0 {
                    let mut local: libc::sockaddr_in = unsafe { core::mem::zeroed() };
                    let mut len = core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                    let got = unsafe {
                        libc::getsockname(
                            fd,
                            &mut local as *mut libc::sockaddr_in as *mut libc::sockaddr,
                            &mut len,
                        )
                    };
                    if got == 0 {
                        let ip = Ipv4Addr::from(local.sin_addr.s_addr.to_ne_bytes());
                        if own_addrs.iter().any(|(own, _)| *own == ip) {
                            unsafe {
                                libc::close(fd);
                            }
                            return Some(ip);
                        }
                    }
                }
            }
            unsafe {
                libc::close(fd);
            }
        }
    }
    let target_u32 = u32::from(target);
    let mut best_match: Option<(u32, Ipv4Addr)> = None;
    for &(ip, mask) in &own_addrs {
        if mask != 0 && (u32::from(ip) & mask) == (target_u32 & mask) {
            let prefix_bits = mask.count_ones();
            if best_match.is_none_or(|(best, _)| prefix_bits > best) {
                best_match = Some((prefix_bits, ip));
            }
        }
    }
    best_match
        .map(|(_, ip)| ip)
        .or_else(|| Some(own_addrs[0].0))
}

/// #19231: parse one netlink `RTM_NEWADDR` body (`struct ifaddrmsg` + `rtattr`
/// list) for `AF_INET6` on `want_ifindex`, rejecting `IFA_F_TENTATIVE` and
/// `IFA_F_DADFAILED` (honoring both `ifa_flags` and the 32-bit `IFA_FLAGS`
/// attribute). Pure helper so DAD/interface filtering is unit-testable.
pub(super) fn parse_rtm_newaddr_v6_body(body: &[u8], want_ifindex: i32) -> Option<Ipv6Addr> {
    if body.len() < 8 || want_ifindex <= 0 {
        return None;
    }
    let family = body[0];
    if family != libc::AF_INET6 as u8 {
        return None;
    }
    let ifa_flags_u8 = body[2] as u32;
    let ifa_index = u32::from_ne_bytes([body[4], body[5], body[6], body[7]]);
    if ifa_index != want_ifindex as u32 {
        return None;
    }
    let mut flags = ifa_flags_u8;
    let mut addr: Option<Ipv6Addr> = None;
    let mut local: Option<Ipv6Addr> = None;
    let mut off = 8usize;
    while off + 4 <= body.len() {
        let rta_len = u16::from_ne_bytes([body[off], body[off + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([body[off + 2], body[off + 3]]);
        if rta_len < 4 || off + rta_len > body.len() {
            break;
        }
        let payload = &body[off + 4..off + rta_len];
        match rta_type {
            libc::IFA_LOCAL if payload.len() >= 16 => {
                local = Some(Ipv6Addr::from(<[u8; 16]>::try_from(&payload[..16]).ok()?));
            }
            libc::IFA_ADDRESS if payload.len() >= 16 => {
                addr = Some(Ipv6Addr::from(<[u8; 16]>::try_from(&payload[..16]).ok()?));
            }
            libc::IFA_FLAGS if payload.len() >= 4 => {
                flags = u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
            }
            _ => {}
        }
        off += (rta_len + 3) & !3;
    }
    if (flags & (libc::IFA_F_TENTATIVE | libc::IFA_F_DADFAILED)) != 0 {
        return None;
    }
    let ip = local.or(addr)?;
    crate::afxdp::frame::neighbor_ip_is_learnable(IpAddr::V6(ip)).then_some(ip)
}

/// #19231: query the Linux kernel via `NETLINK_ROUTE` `RTM_GETADDR` for all
/// non-tentative, non-DAD-failed IPv6 addresses assigned strictly to `ifindex`.
fn interface_eligible_v6_addrs(ifindex: i32) -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    if ifindex <= 0 {
        return out;
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return out;
    }
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 100_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            core::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    const NLM_F_ROOT: u16 = libc::NLM_F_ROOT as u16;
    const NLM_F_MATCH: u16 = libc::NLM_F_MATCH as u16;
    let mut req = [0u8; 24];
    req[0..4].copy_from_slice(&(24u32).to_ne_bytes());
    req[4..6].copy_from_slice(&libc::RTM_GETADDR.to_ne_bytes());
    req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ROOT | NLM_F_MATCH).to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    req[16] = libc::AF_INET6 as u8;
    let mut sa: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            fd,
            req.as_ptr() as *const libc::c_void,
            req.len(),
            0,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        unsafe {
            libc::close(fd);
        }
        return out;
    }
    let mut buf = [0u8; 8192];
    'dump: for _ in 0..32 {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n <= 0 {
            break;
        }
        let mut off = 0usize;
        while off + 16 <= n as usize {
            let nlmsg_len =
                u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
            let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            if nlmsg_len < 16 || off + nlmsg_len > n as usize {
                break;
            }
            match nlmsg_type {
                NLMSG_DONE | NLMSG_ERROR => break 'dump,
                libc::RTM_NEWADDR => {
                    if let Some(ip) =
                        parse_rtm_newaddr_v6_body(&buf[off + 16..off + nlmsg_len], ifindex)
                    {
                        out.push(ip);
                    }
                }
                _ => {}
            }
            off += (nlmsg_len + 3) & !3;
        }
    }
    unsafe {
        libc::close(fd);
    }
    out
}

/// #19231: select a non-tentative, non-DAD-failed local IPv6 address strictly
/// assigned to `ifindex`. Validates any `connect()`/`getsockname()` result
/// against the netlink `RTM_GETADDR` eligible list so neither cross-interface
/// Weak-Host addresses nor tentative/DAD-failed addresses can ever be emitted.
fn select_interface_source_v6(
    iface_name: &str,
    ifindex: i32,
    target: Ipv6Addr,
) -> Option<Ipv6Addr> {
    let eligible = interface_eligible_v6_addrs(ifindex);
    if eligible.is_empty() {
        return None;
    }
    if let Ok(name_c) = std::ffi::CString::new(iface_name) {
        let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd >= 0 {
            let bound = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    name_c.as_ptr() as *const libc::c_void,
                    name_c.to_bytes_with_nul().len() as libc::socklen_t,
                )
            };
            if bound == 0 {
                let mut dst = build_solicit_sockaddr_in6(target, ifindex);
                dst.sin6_port = 9u16.to_be();
                let connected = unsafe {
                    libc::connect(
                        fd,
                        &dst as *const libc::sockaddr_in6 as *const libc::sockaddr,
                        core::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                };
                if connected == 0 {
                    let mut local: libc::sockaddr_in6 = unsafe { core::mem::zeroed() };
                    let mut len = core::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
                    let got = unsafe {
                        libc::getsockname(
                            fd,
                            &mut local as *mut libc::sockaddr_in6 as *mut libc::sockaddr,
                            &mut len,
                        )
                    };
                    if got == 0 {
                        let ip = Ipv6Addr::from(local.sin6_addr.s6_addr);
                        if eligible.contains(&ip) {
                            unsafe {
                                libc::close(fd);
                            }
                            return Some(ip);
                        }
                    }
                }
            }
            unsafe {
                libc::close(fd);
            }
        }
    }
    let want_ll = target.is_unicast_link_local();
    let target_u128 = u128::from(target);
    let mut best: Option<(u32, Ipv6Addr)> = None;
    for &ip in &eligible {
        let is_ll = ip.is_unicast_link_local();
        let scope_score = if is_ll == want_ll { 1024u32 } else { 0u32 };
        let common_prefix = (u128::from(ip) ^ target_u128).leading_zeros();
        let score = scope_score + common_prefix;
        if best.is_none_or(|(s, _)| score > s) {
            best = Some((score, ip));
        }
    }
    best.map(|(_, ip)| ip)
}

fn log_held_mac_solicit_error_rate_limited(
    iface_name: &str,
    target: IpAddr,
    held_mac: [u8; 6],
    err: io::Error,
) {
    let now_ns = monotonic_nanos();
    let mut previous = LAST_HELD_MAC_SOLICIT_ERR_NS.load(Ordering::Relaxed);
    loop {
        if previous != 0 && now_ns.saturating_sub(previous) < HELD_MAC_SOLICIT_ERR_LOG_INTERVAL_NS {
            return;
        }
        match LAST_HELD_MAC_SOLICIT_ERR_NS.compare_exchange_weak(
            previous,
            now_ns.max(1),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                eprintln!(
                    "xpf-userspace-dp: held-MAC solicitation sendto({iface_name}, {target}, \
                     {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}) failed: {err}",
                    held_mac[0], held_mac[1], held_mac[2], held_mac[3], held_mac[4], held_mac[5],
                );
                return;
            }
            Err(observed) => previous = observed,
        }
    }
}

/// #19231: transmit a wire-level unicast ARP Request (IPv4) or L2-unicast
/// ICMPv6 Neighbor Solicitation (IPv6) addressed directly to `held_mac` on
/// `ifindex`, reusing an already-open TX-only `AF_PACKET` fd when provided.
pub(super) fn send_held_mac_solicitation_on_fd(
    shared_tx_fd: Option<c_int>,
    ifindex: i32,
    target: IpAddr,
    held_mac: [u8; 6],
) -> bool {
    if ifindex <= 0
        || !crate::afxdp::frame::neighbor_mac_is_learnable(held_mac)
        || !crate::afxdp::frame::neighbor_ip_is_learnable(target)
    {
        return false;
    }
    let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let name_ptr = unsafe { libc::if_indextoname(ifindex as u32, name_buf.as_mut_ptr()) };
    if name_ptr.is_null() {
        return false;
    }
    let Ok(iface_name) = unsafe { std::ffi::CStr::from_ptr(name_buf.as_ptr()) }.to_str() else {
        return false;
    };
    let Some(src_mac) = interface_hwaddr(iface_name) else {
        return false;
    };
    let v4_buf: [u8; 42];
    let v6_buf: [u8; 86];
    let (frame, ethertype): (&[u8], u16) = match target {
        IpAddr::V4(target_v4) => {
            let Some(src_v4) = select_interface_source_v4(iface_name, target_v4) else {
                return false;
            };
            v4_buf = build_unicast_arp_request_packet(src_mac, src_v4, held_mac, target_v4);
            (&v4_buf, libc::ETH_P_ARP as u16)
        }
        IpAddr::V6(target_v6) => {
            let Some(src_v6) = select_interface_source_v6(iface_name, ifindex, target_v6) else {
                return false;
            };
            v6_buf = build_unicast_ndp_ns_packet(src_mac, src_v6, held_mac, target_v6);
            (&v6_buf, libc::ETH_P_IPV6 as u16)
        }
    };
    let (fd, owns_fd) = match shared_tx_fd {
        Some(fd) if fd >= 0 => (fd, false),
        _ => {
            // protocol = 0: TX-only AF_PACKET socket; registers no RX prot_hook.
            let fd =
                unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
            if fd < 0 {
                return false;
            }
            (fd, true)
        }
    };
    let mut sll: libc::sockaddr_ll = unsafe { core::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = ethertype.to_be();
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    sll.sll_addr[..6].copy_from_slice(&held_mac);
    let sent = unsafe {
        libc::sendto(
            fd,
            frame.as_ptr() as *const libc::c_void,
            frame.len(),
            libc::MSG_DONTWAIT,
            &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
            core::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        log_held_mac_solicit_error_rate_limited(
            iface_name,
            target,
            held_mac,
            io::Error::last_os_error(),
        );
    }
    if owns_fd {
        unsafe {
            libc::close(fd);
        }
    }
    sent >= 0 && (sent as usize) == frame.len()
}

/// #19231: standalone TX-only `AF_PACKET` held-MAC solicitation wrapper.
pub(super) fn send_held_mac_solicitation(ifindex: i32, target: IpAddr, held_mac: [u8; 6]) -> bool {
    send_held_mac_solicitation_on_fd(None, ifindex, target, held_mac)
}

/// #19231: issue a single-key non-dump `RTM_GETNEIGH` on `fd` so after a dead
/// held MAC `G` is dropped, the kernel's already-`REACHABLE` successor `G2`
/// immediately lands in `dynamic_neighbors` and converges Go-managed rows
/// (`#16505` / `fenced_neighbor_mac`).
pub(super) fn send_single_get_neigh(fd: c_int, ifindex: i32, target: IpAddr, seq: u32) -> bool {
    let (family, ip_len) = match target {
        IpAddr::V4(_) => (libc::AF_INET as u8, 4usize),
        IpAddr::V6(_) => (libc::AF_INET6 as u8, 16usize),
    };
    let ip_attr_len = 4 + ip_len;
    let ip_attr_padded = (ip_attr_len + 3) & !3;
    let total_len = 16 + 12 + ip_attr_padded;
    let mut buf = [0u8; 48];
    buf[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&libc::RTM_GETNEIGH.to_ne_bytes());
    buf[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[16] = family;
    buf[20..24].copy_from_slice(&ifindex.to_ne_bytes());
    let off = 28;
    buf[off..off + 2].copy_from_slice(&(ip_attr_len as u16).to_ne_bytes());
    buf[off + 2..off + 4].copy_from_slice(&libc::NDA_DST.to_ne_bytes());
    match target {
        IpAddr::V4(v4) => buf[off + 4..off + 8].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => buf[off + 4..off + 20].copy_from_slice(&v6.octets()),
    }
    let mut sa: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    let rc = unsafe {
        libc::sendto(
            fd,
            buf.as_ptr() as *const libc::c_void,
            total_len,
            libc::MSG_DONTWAIT,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    rc >= 0
}

fn trigger_post_drop_resolution(
    netlink_fd: Option<c_int>,
    dynamic_neighbors: &ShardedNeighborMap,
    key: (i32, IpAddr),
    now_ns: u64,
    seq: u32,
) {
    // Prefer a single-key RTM_GETNEIGH on the monitor socket so an already-
    // resolved kernel successor lands without minting a 5 s wildcard probe
    // token; only fall back to kernel probe + token if GETNEIGH could not send.
    if let Some(fd) = netlink_fd
        && send_single_get_neigh(fd, key.0, key.1, seq.max(1))
    {
        return;
    }
    let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let name_ptr = unsafe { libc::if_indextoname(key.0 as u32, name_buf.as_mut_ptr()) };
    if !name_ptr.is_null()
        && let Ok(name) = unsafe { std::ffi::CStr::from_ptr(name_buf.as_ptr()) }.to_str()
        && trigger_kernel_arp_probe(name, key.0, key.1)
    {
        dynamic_neighbors.record_neighbor_probe(key, now_ns);
    }
}

/// #19232/#20299: shared GC-aware held-MAC solicitation helper used by ALL
/// three production verification paths (startup dump, steady-state monitor, and
/// periodic verification sweep). When kernel GC evicted a live non-diverged
/// entry, also nudge the kernel to recreate NUD_REACHABLE so kernel and
/// dataplane re-sync instead of aging out at the 30 s GC grace window. The
/// probe token remains MAC-bound to `Some(held_mac)` (never wildcard).
pub(super) fn solicit_with_gc_reprobe_hooks(
    dynamic_neighbors: &ShardedNeighborMap,
    key: (i32, IpAddr),
    held_mac: [u8; 6],
    af_packet_solicit: impl FnOnce(i32, IpAddr, [u8; 6]) -> bool,
    kernel_reprobe: impl FnOnce(i32, IpAddr),
) -> bool {
    let reprobe_kernel_if_gc = dynamic_neighbors.is_kernel_gc_evicted_for_held(&key, held_mac)
        && !dynamic_neighbors.is_kernel_diverged_for_held(&key, held_mac);
    let ok = af_packet_solicit(key.0, key.1, held_mac);
    if reprobe_kernel_if_gc {
        kernel_reprobe(key.0, key.1);
    }
    ok
}

fn trigger_kernel_arp_probe_by_ifindex(ifindex: i32, target: IpAddr) {
    let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let name_ptr = unsafe { libc::if_indextoname(ifindex as u32, name_buf.as_mut_ptr()) };
    if !name_ptr.is_null()
        && let Ok(name) = unsafe { std::ffi::CStr::from_ptr(name_buf.as_ptr()) }.to_str()
    {
        let _ = trigger_kernel_arp_probe(name, ifindex, target);
    }
}

/// #16505 / #19231 / #20299: production side effects for a refused probe (or
/// diverged `NUD_FAILED`/`RTM_DELNEIGH`). Delegates to
/// [`handle_refused_probe_with_solicit`] with the shared GC-aware solicitor.
pub(super) fn handle_refused_probe(
    dynamic_neighbors: &ShardedNeighborMap,
    key: (i32, IpAddr),
    held_mac: [u8; 6],
    now_ns: u64,
) {
    let solicit = |ifindex: i32, target: IpAddr, mac: [u8; 6]| -> bool {
        solicit_with_gc_reprobe_hooks(
            dynamic_neighbors,
            (ifindex, target),
            mac,
            send_held_mac_solicitation,
            trigger_kernel_arp_probe_by_ifindex,
        )
    };
    let _ = handle_refused_probe_with_solicit(
        dynamic_neighbors,
        key,
        held_mac,
        now_ns,
        false,
        &solicit,
    );
}

/// #19231: injectable-solicitor implementation of held-MAC verification.
/// - On `VerifyStarted` / `VerifyRestarted`: records a MAC-bound probe token
///   for `held_mac` and transmits a unicast solicitation addressed directly to
///   `held_mac` (honoring the 1.5 s cooldown from `last_attempt_ns` so failed
///   TX cannot spin). Records `last_attempt_ns` on every attempt and increments
///   `solicits_sent` ONLY when TX succeeded (fail-closed).
/// - On `DropHeld`: if `observer_overflowed` is true, fails closed (defers
///   eviction because a flood may have blinded the RX observer). Otherwise
///   atomically removes `key` only if it still maps to `held_mac` AND was not
///   seen alive (`last_seen_ns`) after `verify_started_ns`, and clears the
///   verification entry ONLY after that shard-locked decision completes
///   (preserving `NeighborRecord::kernel_diverged` if concurrent RX liveness
///   prevented the drop). Returns `true` iff `key` was dropped.
/// - NEVER re-asserts `held_mac` into the kernel (#16505).
pub(super) fn handle_refused_probe_with_solicit(
    dynamic_neighbors: &ShardedNeighborMap,
    key: (i32, IpAddr),
    held_mac: [u8; 6],
    now_ns: u64,
    observer_overflowed: bool,
    solicit: &HeldMacSolicit<'_>,
) -> bool {
    let last_seen_ns = dynamic_neighbors
        .last_seen_ns_for_mac(&key, held_mac)
        .unwrap_or(0);
    let (action, verify_started_ns, last_attempt_ns) =
        dynamic_neighbors.refused_probe_action_inner(key, held_mac, now_ns, last_seen_ns);
    match action {
        RefusedProbeAction::DropHeld => {
            if observer_overflowed {
                return false;
            }
            let dropped = dynamic_neighbors.remove_if_mac_matches_unseen_since(
                &key,
                held_mac,
                verify_started_ns,
            );
            // Remove the active verification AFTER the atomic drop check:
            // if dropped, the key is gone; if concurrent RX liveness won,
            // the active verification disarms while `NeighborRecord::kernel_diverged`
            // remains true to guard subsequent `NUD_FAILED`/`DELNEIGH`.
            dynamic_neighbors.remove_refused_probe_verification_if_same(
                &key,
                held_mac,
                verify_started_ns,
            );
            if dropped {
                dynamic_neighbors.record_verified_dropped_mac(key, held_mac);
            }
            dropped
        }
        RefusedProbeAction::VerifyStarted | RefusedProbeAction::VerifyRestarted => {
            dynamic_neighbors.record_neighbor_probe_for_mac(key, Some(held_mac), now_ns);
            if last_attempt_ns == 0
                || now_ns.saturating_sub(last_attempt_ns) >= REFUSED_PROBE_RESOLICIT_INTERVAL_NS
            {
                let ok = solicit(key.0, key.1, held_mac);
                dynamic_neighbors.mark_refused_probe_attempt(&key, held_mac, now_ns, ok);
            }
            false
        }
        RefusedProbeAction::VerifyPending => false,
    }
}

/// #19231: periodic held-MAC verification sweep invoked on a 500 ms monotonic
/// interval in `neigh_monitor_steady_state`.
/// - Fast-path early exit (one acquire atomic load) when no active
///   verifications exist.
/// - Disarms verification if RX/XSK/`AF_PACKET`/monitor liveness (`last_seen_ns`)
///   arrived after `verify_started_ns` (preserving `NeighborRecord::kernel_diverged`).
/// - Prunes stale verifications (`age >= 60 s`) BEFORE checking `>= 5 s`
///   `DropHeld` so a VM pause / stall fails closed instead of evicting `held_mac`.
/// - Retransmits unicast `AF_PACKET` solicitations to `held_mac` on a 1.5 s
///   cadence (honored even on failed TX via `last_attempt_ns`, up to 3
///   transmitted probes and bounded to `REFUSED_PROBE_SWEEP_MAX_SOLICITS_PER_TICK`
///   per tick).
/// - Drops a genuinely silent/dead `held_mac` at the 5 s window boundary ONLY
///   when `solicits_sent > 0`, `!observer_overflowed`, and
///   `last_seen_ns <= verify_started_ns`, bumping `neighbor_generation`
///   (`Release`, bump-first invariant) before the atomic removal and invoking
///   `on_drop` to converge fresh resolution.
pub(super) fn sweep_refused_probe_verifications(
    dynamic_neighbors: &ShardedNeighborMap,
    neighbor_generation: &AtomicU64,
    now_ns: u64,
    observer_overflowed: bool,
    solicit: &HeldMacSolicit<'_>,
    on_drop: &HeldMacOnDrop<'_>,
) {
    if !dynamic_neighbors.has_refused_probe_verifications() {
        return;
    }
    let snapshot = dynamic_neighbors.snapshot_refused_probe_verifications();
    let mut solicits_this_tick = 0usize;
    for (key, v) in snapshot {
        let Some((entry, last_seen_ns)) = dynamic_neighbors.get_with_last_seen(&key) else {
            dynamic_neighbors.remove_refused_probe_verification_if_same(
                &key,
                v.held_mac,
                v.verify_started_ns,
            );
            continue;
        };
        if entry.mac != v.held_mac {
            dynamic_neighbors.remove_refused_probe_verification_if_same(
                &key,
                v.held_mac,
                v.verify_started_ns,
            );
            continue;
        }
        if last_seen_ns > v.verify_started_ns {
            dynamic_neighbors.remove_refused_probe_verification_if_same(
                &key,
                v.held_mac,
                v.verify_started_ns,
            );
            continue;
        }
        let age_ns = now_ns.saturating_sub(v.verify_started_ns);
        // Fail closed on stale verifications (>= 60 s, e.g. VM pause / clock
        // jump): MUST precede the >= 5 s DropHeld arm.
        if age_ns >= super::sharded_neighbor::REFUSED_PROBE_VERIFY_MAX_AGE_NS {
            dynamic_neighbors.remove_refused_probe_verification_if_same(
                &key,
                v.held_mac,
                v.verify_started_ns,
            );
            continue;
        }
        if age_ns >= REFUSED_PROBE_VERIFY_WINDOW_NS {
            if v.solicits_sent > 0 && !observer_overflowed {
                // #1769 bump-first invariant: advance neighbor_generation
                // BEFORE mutating dynamic_neighbors so a concurrent resolver
                // GET cannot resurrect the dropped MAC.
                neighbor_generation.fetch_add(1, Ordering::Release);
                let dropped = dynamic_neighbors.remove_if_mac_matches_unseen_since(
                    &key,
                    v.held_mac,
                    v.verify_started_ns,
                );
                dynamic_neighbors.remove_refused_probe_verification_if_same(
                    &key,
                    v.held_mac,
                    v.verify_started_ns,
                );
                if dropped {
                    dynamic_neighbors.record_verified_dropped_mac(key, v.held_mac);
                    on_drop(key, now_ns);
                }
            }
            continue;
        }
        if solicits_this_tick < REFUSED_PROBE_SWEEP_MAX_SOLICITS_PER_TICK
            && v.solicits_sent < REFUSED_PROBE_MAX_SOLICITS
            && (v.last_attempt_ns == 0
                || now_ns.saturating_sub(v.last_attempt_ns) >= REFUSED_PROBE_RESOLICIT_INTERVAL_NS)
        {
            solicits_this_tick += 1;
            dynamic_neighbors.record_neighbor_probe_for_mac(key, Some(v.held_mac), now_ns);
            let ok = solicit(key.0, key.1, v.held_mac);
            dynamic_neighbors.mark_refused_probe_attempt(&key, v.held_mac, now_ns, ok);
        }
    }
}

pub(super) fn monotonic_timestamp_to_datetime(
    last_nanos: u64,
    now_mono: u64,
    now_wall: chrono::DateTime<Utc>,
) -> Option<chrono::DateTime<Utc>> {
    if last_nanos == 0 {
        return None;
    }
    let age_ns = now_mono.saturating_sub(last_nanos).min(i64::MAX as u64) as i64;
    now_wall.checked_sub_signed(chrono::TimeDelta::nanoseconds(age_ns))
}

/// Send a raw Ethernet frame via AF_PACKET on the given interface.
/// Used for ARP/NDP solicitations that must bypass XSK (because the
/// XSK fill ring may not be bootstrapped on the egress interface).
/// Which kind of probe socket was opened. The two paths differ in how
/// the kernel treats the ICMP header we hand it, so the send-buffer
/// construction is keyed off this (see [`build_icmp4_echo`] /
/// [`build_icmp6_echo`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ProbeSockKind {
    /// `SOCK_RAW` (primary; needs CAP_NET_RAW). The kernel does NOT touch
    /// the ICMP header — the application owns id + checksum.
    Raw,
    /// `SOCK_DGRAM` unprivileged "ping" socket (fallback; gated by
    /// `net.ipv4.ping_group_range`, no CAP_NET_RAW). The kernel REWRITES
    /// the ICMP Echo `id` to the socket's bound port and RECOMPUTES the
    /// checksum — the ping-socket contract.
    Dgram,
}

/// Select a probe socket for one address family: try `SOCK_RAW` first
/// (the privileged primary path), and on creation failure fall back to a
/// `SOCK_DGRAM` unprivileged ICMP "ping" socket. Returns the open fd and
/// the chosen kind, or `None` when BOTH fail.
///
/// The raw socket needs CAP_NET_RAW; under a rootless / unprivileged-
/// container / dropped-privilege runtime (the #1958 substrate) that
/// capability is absent and `socket(SOCK_RAW)` fails with EPERM/EACCES.
/// The DGRAM ping socket is creatable without CAP_NET_RAW when the
/// process GID is inside `net.ipv4.ping_group_range`, so it recovers
/// neighbor probing in those runtimes. Root deployments always take the
/// raw path, unchanged.
///
/// `mk(sock_type)` creates a socket of the given type for the family the
/// caller has already fixed (`AF_INET`/`AF_INET6`), returning the fd or a
/// negative value on failure. Injected so the fallback selection is
/// unit-testable without manipulating process capabilities.
///
/// `SOCK_CLOEXEC` is OR'd into the type arg so the probe fd is closed
/// atomically across any `exec` (no fd leak into exec'd children — same
/// hardening as the VRRP AF_PACKET socket in #2476 and the netlink
/// sockets already in this file).
pub(super) fn select_probe_socket(mk: impl Fn(c_int) -> c_int) -> Option<(c_int, ProbeSockKind)> {
    let raw = mk(libc::SOCK_RAW | libc::SOCK_CLOEXEC);
    if raw >= 0 {
        return Some((raw, ProbeSockKind::Raw));
    }
    let dgram = mk(libc::SOCK_DGRAM | libc::SOCK_CLOEXEC);
    if dgram >= 0 {
        return Some((dgram, ProbeSockKind::Dgram));
    }
    None
}

/// Build the 8-byte ICMPv4 Echo-Request message for a probe send.
///
/// The buffer is the ICMP message ONLY — never an IP header. (Sending a
/// raw-style buffer that began with an IP header through a DGRAM ping
/// socket was the original EINVAL: the kernel read the IP version nibble
/// `0x45` as the ICMP type and rejected it via `ping_supported()`.)
///
/// - `Raw`: the kernel does not compute the ICMP checksum for a raw
///   `IPPROTO_ICMP` socket, so embed the precomputed checksum `0xf7ff`
///   for {type=8, code=0, id=0, seq=0}.
/// - `Dgram`: the ping socket overwrites `id` with the bound port and
///   recomputes the checksum, so leave both zero. This makes the DGRAM
///   buffer byte-distinct from the raw buffer, reflecting the real
///   semantic difference.
fn build_icmp4_echo(kind: ProbeSockKind) -> [u8; 8] {
    match kind {
        // type=8, code=0, checksum=0xf7ff, id=0, seq=0
        ProbeSockKind::Raw => [8, 0, 0xf7, 0xff, 0, 0, 0, 0],
        // type=8, code=0, checksum=0 (kernel fills), id=0 (kernel fills)
        ProbeSockKind::Dgram => [8, 0, 0, 0, 0, 0, 0, 0],
    }
}

/// Build the 8-byte ICMPv6 Echo-Request message. ICMPv6 checksum is always
/// kernel-computed (raw via the `IPV6_CHECKSUM` offset sockopt; DGRAM ping
/// sockets intrinsically), so the body is identical for both kinds: type=128,
/// code=0, and a zero checksum the kernel overwrites.
fn build_icmp6_echo(_kind: ProbeSockKind) -> [u8; 8] {
    [128, 0, 0, 0, 0, 0, 0, 0]
}

/// Build the `sockaddr_in6` for an NDP-solicit probe send to `v6` egressing
/// `ifindex` (#2969).
///
/// `sin6_scope_id` MUST carry the outgoing interface's ifindex for a
/// LINK-LOCAL destination (`fe80::/10`): Linux cannot route a link-local
/// datagram without the interface scope, so a zero `sin6_scope_id` made the
/// kernel reject the `sendto` (EINVAL/ENETUNREACH) and the NDP solicit was
/// never emitted — the next-hop never resolved and IPv6 forwarding blackholed
/// to that link-local hop. `SO_BINDTODEVICE` alone is insufficient (and on the
/// DGRAM fallback it is a no-op without CAP_NET_RAW).
///
/// For a GLOBAL/ULA destination the kernel ignores `sin6_scope_id`, so setting
/// it unconditionally is harmless and keeps the construction uniform — the
/// caller does not have to special-case link-local detection. Kept as a pure
/// builder so the scope_id contract is unit-testable without a live socket.
pub(super) fn build_solicit_sockaddr_in6(v6: Ipv6Addr, ifindex: i32) -> libc::sockaddr_in6 {
    let mut sa6: libc::sockaddr_in6 = unsafe { core::mem::zeroed() };
    sa6.sin6_family = libc::AF_INET6 as u16;
    sa6.sin6_addr.s6_addr = v6.octets();
    // ifindex is a non-negative kernel interface index; clamp a
    // pathological negative to 0 rather than wrap into a huge scope id.
    sa6.sin6_scope_id = ifindex.max(0) as u32;
    sa6
}

// Trigger kernel ARP/NDP resolution by sending an ICMP echo via a
// kernel socket bound to the egress interface. The kernel's own ARP
// stack handles VLAN tagging correctly. No fork/exec overhead.
//
// Primary path: `SOCK_RAW` (needs CAP_NET_RAW — held when xpfd runs as
// root, the default). Fallback: an unprivileged `SOCK_DGRAM` ICMP ping
// socket (no CAP_NET_RAW, gated by `net.ipv4.ping_group_range`) so
// neighbor probing still works under the rootless/container substrate
// (#1958, #2482). Either way the egress packet drives the kernel to
// ARP/NDP-resolve the next-hop — the echo's reply is irrelevant.
//
// `ifindex` is the egress interface index (available at every call site).
// It is threaded into the IPv6 `sockaddr_in6.sin6_scope_id` so a LINK-LOCAL
// (`fe80::/10`) next-hop solicit can actually be routed by the kernel
// (#2969); a zero scope id silently dropped link-local NDP solicits and
// blackholed IPv6 forwarding to those hops. The `sendto` return is checked
// in both families and a failure is logged (it fires rarely — only on a
// probe send error — so this does not violate the per-tick logging rules)
// instead of being swallowed, which previously hid a never-sent solicit.
#[cfg(test)]
thread_local! {
    static KERNEL_ARP_PROBE_TEST_CAPTURE: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn start_kernel_arp_probe_test_capture() {
    KERNEL_ARP_PROBE_TEST_CAPTURE.with(|capture| capture.set(Some(0)));
}

#[cfg(test)]
pub(crate) fn kernel_arp_probe_test_capture_count() -> usize {
    KERNEL_ARP_PROBE_TEST_CAPTURE.with(|capture| capture.get().unwrap_or(0))
}

#[cfg(test)]
pub(crate) fn stop_kernel_arp_probe_test_capture() {
    KERNEL_ARP_PROBE_TEST_CAPTURE.with(|capture| capture.set(None));
}

pub(super) fn trigger_kernel_arp_probe(iface_name: &str, ifindex: i32, target: IpAddr) -> bool {
    #[cfg(test)]
    if KERNEL_ARP_PROBE_TEST_CAPTURE.with(|capture| {
        capture.get().is_some_and(|count| {
            capture.set(Some(count.saturating_add(1)));
            true
        })
    }) {
        return true;
    }
    let name_c = std::ffi::CString::new(iface_name).unwrap_or_default();
    match target {
        IpAddr::V4(v4) => {
            let Some((fd, kind)) = select_probe_socket(|sock_type| unsafe {
                libc::socket(libc::AF_INET, sock_type, libc::IPPROTO_ICMP)
            }) else {
                return false;
            };
            // Best-effort: SO_BINDTODEVICE itself needs CAP_NET_RAW, so on
            // the DGRAM fallback it is typically a no-op (EPERM, ignored).
            // The destination route still selects the correct egress
            // interface for a directly-connected next-hop, so resolution
            // proceeds regardless.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    name_c.as_ptr() as *const libc::c_void,
                    name_c.to_bytes_with_nul().len() as libc::socklen_t,
                );
            }
            let icmp = build_icmp4_echo(kind);
            let mut sa: libc::sockaddr_in = unsafe { core::mem::zeroed() };
            sa.sin_family = libc::AF_INET as u16;
            sa.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
            let sent = unsafe {
                libc::sendto(
                    fd,
                    icmp.as_ptr() as *const libc::c_void,
                    icmp.len(),
                    libc::MSG_DONTWAIT,
                    &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                    core::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                eprintln!(
                    "xpf-userspace-dp: ARP probe sendto({iface_name}, {v4}) failed: {}",
                    io::Error::last_os_error()
                );
            }
            unsafe {
                libc::close(fd);
            }
            sent >= 0
        }
        IpAddr::V6(v6) => {
            let Some((fd, kind)) = select_probe_socket(|sock_type| unsafe {
                libc::socket(libc::AF_INET6, sock_type, libc::IPPROTO_ICMPV6)
            }) else {
                return false;
            };
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    name_c.as_ptr() as *const libc::c_void,
                    name_c.to_bytes_with_nul().len() as libc::socklen_t,
                );
            }
            // IPV6_CHECKSUM (auto-compute the ICMPv6 checksum at offset 2)
            // applies to RAW sockets only; a DGRAM ping6 socket computes
            // the checksum intrinsically and rejects this sockopt, so set
            // it only on the raw path.
            if kind == ProbeSockKind::Raw {
                let offset: c_int = 2;
                unsafe {
                    libc::setsockopt(
                        fd,
                        libc::IPPROTO_ICMPV6,
                        libc::IPV6_CHECKSUM,
                        &offset as *const c_int as *const libc::c_void,
                        core::mem::size_of::<c_int>() as libc::socklen_t,
                    );
                }
            }
            let icmp6 = build_icmp6_echo(kind);
            // #2969: carry the egress ifindex in sin6_scope_id so a
            // link-local (fe80::/10) solicit can actually be routed.
            let sa6 = build_solicit_sockaddr_in6(v6, ifindex);
            let sent = unsafe {
                libc::sendto(
                    fd,
                    icmp6.as_ptr() as *const libc::c_void,
                    icmp6.len(),
                    libc::MSG_DONTWAIT,
                    &sa6 as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    core::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                eprintln!(
                    "xpf-userspace-dp: NDP probe sendto({iface_name}, {v6}%{ifindex}) failed: {}",
                    io::Error::last_os_error()
                );
            }
            unsafe {
                libc::close(fd);
            }
            sent >= 0
        }
    }
}

/// Long-lived neighbor-warmer worker loop (#1636 option C). Spawned
/// once at coordinator bring-up and fed `WarmItem`s via a bounded MPSC
/// queue from `Coordinator::queue_warm_pass`. For each item it:
///
///   1. GCs `last_probed` once per `WARM_GC_INTERVAL_NS` (runs on EVERY
///      loop iteration — idle timeout OR dequeue — so the prune is not
///      bypassed under continuous load).
///   2. Re-checks the item's owning RG is still forwarding-active on
///      this node immediately before firing (per-RG HA gate; an item
///      queued under an active RG but dequeued after demotion must NOT
///      fire).
///   3. Drops items tagged with a stale `warm_generation` (generation
///      collapse — only the latest snapshot's keys are warmed).
///   4. Skips keys probed within `WARM_PER_KEY_RATE_LIMIT_NS`.
///   5. Fires exactly ONE `trigger_kernel_arp_probe()` per (key, gen);
///      the kernel then runs its own retransmit schedule. No userspace
///      retry loop.
///
/// `last_probed.lock().expect(...)` panics on a poisoned mutex: silently
/// skipping forever would leave warming "alive but disabled" and
/// invisible. Panicking kills the worker, breaking the MPSC channel; the
/// next producer `try_send` hits `Disconnected`, increments
/// `warm_disconnected`, and emits the once-only operator warning.
pub(super) fn neighbor_warmer_loop(
    rx: Receiver<WarmItem>,
    last_probed: Arc<Mutex<FastMap<(i32, IpAddr), u64>>>,
    dynamic_neighbors: Arc<super::sharded_neighbor::ShardedNeighborMap>,
    warm_generation: Arc<AtomicU64>,
    rg_runtime: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
    stop: Arc<AtomicBool>,
) {
    let mut last_gc_ns = monotonic_nanos();
    while !stop.load(Ordering::Relaxed) {
        // GC at the top of every iteration (idle OR dequeue path).
        let now = monotonic_nanos();
        if now.saturating_sub(last_gc_ns) >= WARM_GC_INTERVAL_NS {
            if let Ok(mut map) = last_probed.lock() {
                map.retain(|_k, &mut t| now.saturating_sub(t) < WARM_GC_MAX_AGE_NS);
            }
            last_gc_ns = now;
        }
        let item = match rx.recv_timeout(std::time::Duration::from_millis(500)) {
            Ok(item) => item,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                eprintln!(
                    "xpf-userspace-dp: neighbor warmer worker: channel disconnected; exiting"
                );
                return;
            }
        };
        // Re-check stop after dequeue: stop_inner sets `stop` and drops
        // the sender, but an item already in the channel would otherwise
        // be processed and fire one stray probe on a tearing-down
        // dataplane (Codex r1 Medium). Bail before any side effect.
        if stop.load(Ordering::Relaxed) {
            return;
        }
        // Per-RG HA gate, re-checked immediately before firing.
        let now_secs = monotonic_nanos() / 1_000_000_000;
        let rg_active = rg_runtime
            .load()
            .get(&item.rg_id)
            .map(|group| group.is_forwarding_active(now_secs))
            .unwrap_or(false);
        if !rg_active {
            continue;
        }
        // Generation collapse: drop items from a superseded snapshot.
        if item.generation != warm_generation.load(Ordering::Acquire) {
            continue;
        }
        let key = (item.ifindex, item.hop);
        let now = monotonic_nanos();
        let skip = {
            let mut map = last_probed
                .lock()
                .expect("last_probed mutex poisoned — neighbor warming forcibly disabled");
            match map.get(&key) {
                Some(&t) if now.saturating_sub(t) < WARM_PER_KEY_RATE_LIMIT_NS => true,
                _ => {
                    map.insert(key, now);
                    false
                }
            }
        };
        if !skip && trigger_kernel_arp_probe(&item.iface_name, item.ifindex, item.hop) {
            dynamic_neighbors.record_neighbor_probe(key, monotonic_nanos());
        }
    }
}

use super::neigh_wire::{
    NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, NudClass, classify_nud_bits, decode_ndmsg,
};

const NLM_F_CREATE: u16 = libc::NLM_F_CREATE as u16;
const NLM_F_REPLACE: u16 = libc::NLM_F_REPLACE as u16;

/// NUD state installed when userspace programs an accepted ARP reply or NDP
/// Neighbor Advertisement into the kernel's neighbor table.
///
/// #4475 (opus-172 H-2): use `NUD_STALE`, never `NUD_REACHABLE`. The kernel
/// may immediately use a learned MAC while forwarding, but it must validate
/// reachability before promoting the entry. #10704 separately gates
/// differing-MAC ARP learns in both the XSK parser arm and the production
/// RTM_NEWNEIGH monitor; only a recent userspace probe or kernel NUD_PROBE
/// event authorizes replacement of a live userspace-cache entry.
///
/// Keeping the installed state stale preserves #3048 failover propagation
/// while avoiding a forced reachable-time trust window.
pub(super) const DATA_PATH_NEIGH_STATE: u16 = libc::NUD_STALE;

/// Serialize an `RTM_NEWNEIGH` netlink request installing
/// `(ifindex, ip) -> mac` with the given NUD `state`. Split out of
/// `add_kernel_neighbor` (#4475) so the wire encoding — in particular the
/// NUD state byte — is unit-testable without a privileged netlink socket.
///
/// `NLM_F_CREATE | NLM_F_REPLACE` semantics are unchanged: callers reach this
/// helper only after the ARP solicited-preference gate or NDP Override gate
/// has admitted the update. The installed state is `NUD_STALE`, so the kernel
/// validates reachability while #3048 MAC-change epoch handling invalidates
/// cached forwarding descriptors.
const NEWNEIGH_MAX_LEN: usize = 60;

fn build_newneigh_request_into(
    buf: &mut [u8],
    ifindex: i32,
    ip: IpAddr,
    mac: [u8; 6],
    state: u16,
) -> Option<usize> {
    let (family, ip_len) = match ip {
        IpAddr::V4(_) => (libc::AF_INET as u8, 4),
        IpAddr::V6(_) => (libc::AF_INET6 as u8, 16),
    };
    let ip_attr_len = 4 + ip_len;
    let ip_attr_padded = (ip_attr_len + 3) & !3;
    let mac_attr_len = 10;
    let mac_attr_padded = 12;
    let total_len = 16 + 12 + ip_attr_padded + mac_attr_padded;
    if buf.len() < total_len {
        return None;
    }
    buf[..total_len].fill(0);
    buf[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&libc::RTM_NEWNEIGH.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE).to_ne_bytes());
    buf[8..12].copy_from_slice(&1u32.to_ne_bytes());
    buf[16] = family;
    buf[20..24].copy_from_slice(&ifindex.to_ne_bytes());
    buf[24..26].copy_from_slice(&state.to_ne_bytes());
    let off = 28;
    buf[off..off + 2].copy_from_slice(&(ip_attr_len as u16).to_ne_bytes());
    buf[off + 2..off + 4].copy_from_slice(&libc::NDA_DST.to_ne_bytes());
    match ip {
        IpAddr::V4(v4) => buf[off + 4..off + 8].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => buf[off + 4..off + 20].copy_from_slice(&v6.octets()),
    }
    let off2 = off + ip_attr_padded;
    buf[off2..off2 + 2].copy_from_slice(&(mac_attr_len as u16).to_ne_bytes());
    buf[off2 + 2..off2 + 4].copy_from_slice(&libc::NDA_LLADDR.to_ne_bytes());
    buf[off2 + 4..off2 + 10].copy_from_slice(&mac);
    Some(total_len)
}

#[cfg(test)]
pub(super) fn build_newneigh_request(
    ifindex: i32,
    ip: IpAddr,
    mac: [u8; 6],
    state: u16,
) -> Vec<u8> {
    let mut buf = [0u8; NEWNEIGH_MAX_LEN];
    let len = build_newneigh_request_into(&mut buf, ifindex, ip, mac, state).unwrap();
    buf[..len].to_vec()
}
/// Add a neighbor entry to the kernel's neighbor table via raw netlink.
/// This ensures the kernel can forward IPv6 (and IPv4) traffic to hosts
/// whose ARP/NDP replies were captured by XSK instead of reaching the kernel.
///
/// The entry is installed `NUD_STALE`, not `NUD_REACHABLE` (#4475) — see
/// [`DATA_PATH_NEIGH_STATE`] for the anti-poisoning rationale.
pub(super) fn add_kernel_neighbor(ifindex: i32, ip: IpAddr, mac: [u8; 6]) {
    // No persistent asynchronous RTM_NEWNEIGH path exists; keep socket behavior unchanged.
    let mut buf = [0u8; NEWNEIGH_MAX_LEN];
    let Some(len) = build_newneigh_request_into(&mut buf, ifindex, ip, mac, DATA_PATH_NEIGH_STATE)
    else {
        return;
    };
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return;
    }
    let mut sa: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    unsafe {
        libc::sendto(
            fd,
            buf.as_ptr() as *const libc::c_void,
            len,
            libc::MSG_DONTWAIT,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        );
        libc::close(fd);
    }
}

#[cfg(test)]
mod newneigh_request_tests {
    use super::{
        DATA_PATH_NEIGH_STATE, NEWNEIGH_MAX_LEN, NLM_F_CREATE, NLM_F_REPLACE, NLM_F_REQUEST,
        build_newneigh_request, build_newneigh_request_into,
    };
    use libc::{NUD_REACHABLE, NUD_STALE, RTM_NEWNEIGH};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    // ndmsg NUD state is at byte offset 24..26 of the RTM_NEWNEIGH buffer
    // (nlmsghdr(16) + family(1) + pad(3) + ifindex(4) = 24).
    fn state_of(buf: &[u8]) -> u16 {
        u16::from_ne_bytes([buf[24], buf[25]])
    }
    fn nlmsg_flags_of(buf: &[u8]) -> u16 {
        u16::from_ne_bytes([buf[6], buf[7]])
    }

    /// #4475 FAIL-ON-REVERT (the core of the hardening). A data-path
    /// neighbor learn MUST install `NUD_STALE`, never `NUD_REACHABLE`, so
    /// the kernel revalidates a learned `(ifindex, ip) -> mac` binding
    /// instead of trusting an unsolicited ARP/NA for the full reachable-
    /// time window (on-link neighbor-cache poisoning / MITM). Reverting
    /// `DATA_PATH_NEIGH_STATE` to `NUD_REACHABLE` makes `state_of == 0x02`,
    /// failing both asserts RED.
    #[test]
    fn data_path_learn_installs_stale_not_reachable_4475() {
        assert_eq!(NUD_STALE, 0x04);
        assert_eq!(NUD_REACHABLE, 0x02);
        // The constant the data path actually passes to add_kernel_neighbor.
        assert_eq!(
            DATA_PATH_NEIGH_STATE, NUD_STALE,
            "data-path neighbor learns must install NUD_STALE (#4475), not \
             NUD_REACHABLE — the forced-reachable window is the poison"
        );
        for ip in [
            IpAddr::V4(Ipv4Addr::new(10, 0, 61, 50)),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0xabcd, 0xef01, 0, 0x42)),
        ] {
            let buf = build_newneigh_request(
                24,
                ip,
                [0xde, 0xad, 0xbe, 0xef, 0x00, 0x18],
                DATA_PATH_NEIGH_STATE,
            );
            assert_eq!(
                state_of(&buf),
                NUD_STALE,
                "the encoded ndmsg state for a data-path learn ({ip}) must be NUD_STALE"
            );
            assert_ne!(
                state_of(&buf),
                NUD_REACHABLE,
                "a data-path learn ({ip}) must NOT install NUD_REACHABLE"
            );
            // The message stays a create-or-replace RTM_NEWNEIGH — only the
            // NUD state changed (the anti-hijack no-overwrite decision is
            // enforced upstream at the learn site, not by dropping REPLACE).
            assert_eq!(u16::from_ne_bytes([buf[4], buf[5]]), RTM_NEWNEIGH);
            assert_eq!(
                nlmsg_flags_of(&buf),
                NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE
            );
        }
    }

    /// The builder faithfully encodes whatever NUD state it is handed, so
    /// the STALE guarantee above is a property of `DATA_PATH_NEIGH_STATE`,
    /// not of a hard-coded builder constant.
    #[test]
    fn build_newneigh_request_encodes_requested_state() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        assert_eq!(
            state_of(&build_newneigh_request(
                3,
                ip,
                [1, 2, 3, 4, 5, 6],
                NUD_REACHABLE
            )),
            NUD_REACHABLE
        );
        assert_eq!(
            state_of(&build_newneigh_request(
                3,
                ip,
                [1, 2, 3, 4, 5, 6],
                NUD_STALE
            )),
            NUD_STALE
        );
    }

    #[test]
    fn newneigh_encoder_reuses_fixed_scratch_for_ipv4_and_ipv6_13074() {
        let mut scratch = [0u8; NEWNEIGH_MAX_LEN];
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let len4 = build_newneigh_request_into(
            &mut scratch,
            2,
            v4,
            [1, 2, 3, 4, 5, 6],
            DATA_PATH_NEIGH_STATE,
        )
        .unwrap();
        assert_eq!(len4, 48);
        assert_eq!(
            u32::from_ne_bytes(scratch[0..4].try_into().unwrap()),
            len4 as u32
        );
        assert_eq!(u16::from_ne_bytes([scratch[28], scratch[29]]), 8);
        assert_eq!(&scratch[32..36], &[10, 0, 0, 1]);
        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let len6 = build_newneigh_request_into(
            &mut scratch,
            2,
            IpAddr::V6(v6),
            [1, 2, 3, 4, 5, 6],
            DATA_PATH_NEIGH_STATE,
        )
        .unwrap();
        assert_eq!(len6, NEWNEIGH_MAX_LEN);
        assert_eq!(&scratch[32..48], &v6.octets());
        let mut tiny = [0u8; 8];
        assert!(build_newneigh_request_into(
            &mut tiny,
            2,
            v4,
            [1, 2, 3, 4, 5, 6],
            DATA_PATH_NEIGH_STATE,
        )
        .is_none());
    }
}

pub(super) fn remove_dynamic_neighbor(
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    ifindex: i32,
    ip: IpAddr,
) -> bool {
    dynamic_neighbors.remove_if_present(&(ifindex, ip))
}

/// Map mutation performed by [`parse_neighbor_msg`] for one netlink
/// neighbor message. Split from the former plain `bool` (#1771 §2.6) so
/// the monitor loop can count re-dump UPSERTS (`Upserted`) for
/// `netlink_redump_upserts` without conflating them with the
/// FAILED/INCOMPLETE/DELNEIGH removal path (which also "changes" the map
/// but re-adds nothing).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum NeighborMsgEffect {
    /// No map mutation (unparseable body, no IP/MAC, redundant update, or an
    /// unsolicited IPv4 MAC replacement refused by the #10704 guard).
    None,
    /// A usable RTM_NEWNEIGH inserted or updated the entry.
    Upserted,
    /// An RTM_DELNEIGH, or an RTM_NEWNEIGH in FAILED/INCOMPLETE,
    /// removed a present entry.
    Removed,
}

/// #16505: seam for refused-probe held-MAC verification. Production
/// wires this to `handle_refused_probe` (verification state + unicast
/// solicitation + conditional drop); tests substitute a recorder so
/// the verification decision is observable without a socket. The
/// handler receives the map so a production `DropHeld` can remove
/// the binding; test recorders ignore it.
pub(super) type RefusedProbeVerify<'a> =
    dyn Fn(&ShardedNeighborMap, (i32, IpAddr), [u8; 6], u64) + Sync + 'a;

/// Parse one kernel RTM_{NEW,DEL}NEIGH message for the configured interface
/// keyspace. IPv4 upserts are the production ARP learn path because the XDP
/// shim passes ARP to the kernel; differing MACs therefore use the same
/// solicited-preference CAS as the XSK ARP arm.
pub(super) fn parse_neighbor_msg(
    nlmsg_type: u16,
    body: &[u8],
    monitored_ifindexes: &FastSet<i32>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) -> NeighborMsgEffect {
    parse_neighbor_msg_with_verify(
        nlmsg_type,
        body,
        monitored_ifindexes,
        dynamic_neighbors,
        &handle_refused_probe,
    )
}

pub(super) fn parse_neighbor_msg_with_verify(
    nlmsg_type: u16,
    body: &[u8],
    monitored_ifindexes: &FastSet<i32>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    verify: &RefusedProbeVerify<'_>,
) -> NeighborMsgEffect {
    parse_neighbor_msg_with_verify_at(
        nlmsg_type,
        body,
        monitored_ifindexes,
        dynamic_neighbors,
        verify,
        monotonic_nanos(),
    )
}

pub(super) fn parse_neighbor_msg_with_verify_at(
    nlmsg_type: u16,
    body: &[u8],
    monitored_ifindexes: &FastSet<i32>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    verify: &RefusedProbeVerify<'_>,
    now_ns: u64,
) -> NeighborMsgEffect {
    fn removal(removed: bool) -> NeighborMsgEffect {
        if removed {
            NeighborMsgEffect::Removed
        } else {
            NeighborMsgEffect::None
        }
    }
    let Some(msg) = decode_ndmsg(body) else {
        return NeighborMsgEffect::None;
    };
    if !monitored_ifindexes.contains(&msg.ifindex) {
        return NeighborMsgEffect::None;
    }
    let family = msg.family;
    let ifindex = msg.ifindex;
    let state = msg.state;
    let ip = msg.ip;
    let mac = msg.lladdr;
    let key = (ifindex, ip);
    match nlmsg_type {
        libc::RTM_NEWNEIGH => {
            // INCOMPLETE, FAILED, and NOARP are unusable resolved neighbors.
            // #19231: before removing the held dynamic binding `G`, check
            // whether the kernel failure belongs to a refused differing MAC
            // (`msg.lladdr == Some(A) != G`, or Linux's lladdr-less
            // `NUD_FAILED`/`NUD_INCOMPLETE` emitted after the kernel diverged
            // to refused `A`). If so, verify `G` directly instead of silently
            // deleting `G` and letting `A` first-learn on its next reply.
            match classify_nud_bits(state) {
                NudClass::Unusable => {
                    // #10690: NUD_NOARP is an authoritative kernel address/link
                    // property (broadcast/multicast/ptp), never an ARP/NDP
                    // probe failure of a refused MAC — always remove.
                    // #18621: peer-synced standby hints are unpinned and never
                    // trigger #19231 divergence verification. Single-lock read
                    // eliminates any is_peer_synced + get TOCTOU.
                    if (state & libc::NUD_NOARP) == 0
                        && let Some(held_mac) = dynamic_neighbors
                            .get_locally_confirmed(&key)
                            .map(|e| e.mac)
                    {
                        let differs_from_held = match mac {
                            Some(msg_mac) => msg_mac != held_mac,
                            None => dynamic_neighbors.is_kernel_diverged_for_held(&key, held_mac),
                        };
                        if differs_from_held {
                            dynamic_neighbors.note_kernel_neighbor_divergence(key, held_mac);
                            dynamic_neighbors.clear_mac_bound_neighbor_probe(&key);
                            verify(dynamic_neighbors.as_ref(), key, held_mac, now_ns);
                            if dynamic_neighbors.get(&key).is_none() {
                                return NeighborMsgEffect::Removed;
                            }
                            return NeighborMsgEffect::None;
                        }
                    }
                    clear_refused_probe_verification(dynamic_neighbors.as_ref(), &key);
                    // #18621: during takeover warm-pass solicitation, Linux
                    // emits a transient RTM_NEWNEIGH(NUD_INCOMPLETE) while the
                    // ARP/ND probe is in flight. Preserve PEER_SYNCED hints
                    // across pure NUD_INCOMPLETE so first packets keep hitting
                    // with 0 misses until ARP Reply / NDP NA confirms or
                    // NUD_FAILED / NUD_NOARP / RTM_DELNEIGH fires.
                    let in_flight_incomplete = (state & libc::NUD_INCOMPLETE) != 0
                        && (state & (libc::NUD_FAILED | libc::NUD_NOARP)) == 0;
                    if in_flight_incomplete {
                        return removal(
                            dynamic_neighbors.remove_if_not_peer_synced(&key).is_some(),
                        );
                    }
                    return removal(remove_dynamic_neighbor(dynamic_neighbors, ifindex, ip));
                }
                NudClass::Unknown => {
                    return NeighborMsgEffect::None;
                }
                NudClass::Confirmed | NudClass::Unconfirmed => {}
            }
            let Some(mac) = mac else {
                return NeighborMsgEffect::None;
            };
            // #15769: `NUD_STALE` alone is not independent kernel
            // confirmation for an already-leased entry — the dataplane
            // itself installs STALE (`add_kernel_neighbor`, #4475) and
            // this monitor socket (RTNLGRP_NEIGH) receives that install
            // back, so a STALE echo of an unsolicited XSK learn must not
            // clear its RX lease. REACHABLE / DELAY / PROBE / PERMANENT
            // prove the kernel validated or owns the binding.
            let kernel_confirmed = (state & !libc::NUD_STALE) != 0;
            let changed = if family == libc::AF_INET as u8 {
                // ARP itself reaches the kernel via the XDP shim's
                // pass_non_ip_l2_direct arm; this RTM_NEWNEIGH monitor is the
                // production path into dynamic_neighbors. Apply the same
                // solicited-preference CAS as the XSK ARP arm, rather than
                // blindly trusting a kernel-accepted gratuitous reply.
                // #13661: leave probe evidence available through no-op
                // refreshes and first learns. Peek before the insert, then
                // consume only when this update actually replaces a different
                // existing MAC.
                // #15097: the peek is MAC-aware — a token bound to MAC `G`
                // does not authorize a differing update to `A != G`.
                let solicited =
                    dynamic_neighbors.peek_arp_reply_solicited_for_mac(&key, Some(mac), now_ns)
                        || (state & libc::NUD_PERMANENT) != 0;
                let result = dynamic_neighbors.insert_arp_reply_if_solicited_allows(
                    key,
                    NeighborEntry { mac },
                    solicited,
                );
                if matches!(result, Some(true)) {
                    dynamic_neighbors.take_arp_reply_solicited(&key, now_ns);
                }
                // #15097/#16505/#19231: a kernel NUD_PROBE notification is
                // evidence of a probe ONLY for the MAC it carries, and
                // only when that MAC is the one the dataplane holds.
                // If the kernel is probing a MAC the dataplane refused
                // (kernel entry at attacker MAC `A`, dataplane at
                // genuine `G`), mint NO token for `A`, preserve any
                // key-only local-probe token, and verify `G` directly via
                // unicast `AF_PACKET` ARP/NS solicitation.
                if (state & libc::NUD_PROBE) != 0 {
                    let held = dynamic_neighbors.get(&key).map(|e| e.mac);
                    match held {
                        Some(held_mac) if held_mac == mac => {
                            clear_refused_probe_verification(dynamic_neighbors.as_ref(), &key);
                            dynamic_neighbors.record_neighbor_probe_for_mac(key, Some(mac), now_ns);
                        }
                        Some(held_mac) => {
                            dynamic_neighbors.note_kernel_neighbor_divergence(key, held_mac);
                            dynamic_neighbors.clear_mac_bound_neighbor_probe(&key);
                            verify(dynamic_neighbors.as_ref(), key, held_mac, now_ns);
                            // Re-read: verification may have dropped
                            // the held binding (window elapsed).
                            if dynamic_neighbors.get(&key).is_none() {
                                return NeighborMsgEffect::Removed;
                            }
                        }
                        None => {
                            dynamic_neighbors.record_neighbor_probe_for_mac(key, Some(mac), now_ns);
                        }
                    }
                }
                match result {
                    Some(changed) => {
                        dynamic_neighbors.mark_kernel_backed_if_confirmed_at(
                            &key,
                            mac,
                            kernel_confirmed,
                            now_ns,
                        );
                        // #19231: any usable kernel event matching the held MAC
                        // (including same-MAC REACHABLE/STALE/DELAY/PROBE/PERMANENT,
                        // where `changed == false`) confirms the kernel table is
                        // aligned with the held MAC and clears any pending
                        // verification / kernel-divergence state.
                        clear_refused_probe_verification(dynamic_neighbors.as_ref(), &key);
                        dynamic_neighbors.clear_verified_dropped_mac_if_matching(&key, mac);
                        changed
                    }
                    None => {
                        if let Some(held_mac) = dynamic_neighbors.get(&key).map(|e| e.mac) {
                            dynamic_neighbors.note_kernel_neighbor_divergence(key, held_mac);
                        }
                        report_arp_overwrite_refusal(
                            dynamic_neighbors.as_ref(),
                            key,
                            mac,
                            now_ns,
                            "unsolicited kernel-neighbor",
                        );
                        return NeighborMsgEffect::None;
                    }
                }
            } else {
                // #13660 (D9-01): apply the identical solicited-preference CAS
                // to the IPv6 RTM_NEWNEIGH arm.
                let solicited =
                    dynamic_neighbors.peek_arp_reply_solicited_for_mac(&key, Some(mac), now_ns)
                        || (state & libc::NUD_PERMANENT) != 0;
                let result = dynamic_neighbors.insert_arp_reply_if_solicited_allows(
                    key,
                    NeighborEntry { mac },
                    solicited,
                );
                if matches!(result, Some(true)) {
                    dynamic_neighbors.take_arp_reply_solicited(&key, now_ns);
                }
                if (state & libc::NUD_PROBE) != 0 {
                    let held = dynamic_neighbors.get(&key).map(|e| e.mac);
                    match held {
                        Some(held_mac) if held_mac == mac => {
                            clear_refused_probe_verification(dynamic_neighbors.as_ref(), &key);
                            dynamic_neighbors.record_neighbor_probe_for_mac(key, Some(mac), now_ns);
                        }
                        Some(held_mac) => {
                            dynamic_neighbors.note_kernel_neighbor_divergence(key, held_mac);
                            dynamic_neighbors.clear_mac_bound_neighbor_probe(&key);
                            verify(dynamic_neighbors.as_ref(), key, held_mac, now_ns);
                            if dynamic_neighbors.get(&key).is_none() {
                                return NeighborMsgEffect::Removed;
                            }
                        }
                        None => {
                            dynamic_neighbors.record_neighbor_probe_for_mac(key, Some(mac), now_ns);
                        }
                    }
                }
                match result {
                    Some(changed) => {
                        dynamic_neighbors.mark_kernel_backed_if_confirmed_at(
                            &key,
                            mac,
                            kernel_confirmed,
                            now_ns,
                        );
                        // #19231: same-MAC kernel confirmation (changed == false)
                        // and accepted MAC change (changed == true) both clear
                        // pending verification / kernel-divergence state.
                        clear_refused_probe_verification(dynamic_neighbors.as_ref(), &key);
                        dynamic_neighbors.clear_verified_dropped_mac_if_matching(&key, mac);
                        changed
                    }
                    None => {
                        if let Some(held_mac) = dynamic_neighbors.get(&key).map(|e| e.mac) {
                            dynamic_neighbors.note_kernel_neighbor_divergence(key, held_mac);
                            // #20079: on a genuine IPv6 MAC move the daemon's
                            // interface-sourced NS can drive the kernel entry
                            // directly to REACHABLE/STALE without NUD_PROBE.
                            // Arm bounded held-MAC verification on any refused
                            // usable-state IPv6 update while keeping the
                            // solicited-preference CAS intact.
                            if (state & libc::NUD_PROBE) == 0
                                && !dynamic_neighbors.is_permanent(&key)
                            {
                                dynamic_neighbors.clear_mac_bound_neighbor_probe(&key);
                                verify(dynamic_neighbors.as_ref(), key, held_mac, now_ns);
                                if dynamic_neighbors.get(&key).is_none() {
                                    report_na_unsolicited_override_refusal(
                                        dynamic_neighbors.as_ref(),
                                        key,
                                        mac,
                                        now_ns,
                                    );
                                    return NeighborMsgEffect::Removed;
                                }
                            }
                        }
                        report_na_unsolicited_override_refusal(
                            dynamic_neighbors.as_ref(),
                            key,
                            mac,
                            now_ns,
                        );
                        return NeighborMsgEffect::None;
                    }
                }
            };
            if changed {
                NeighborMsgEffect::Upserted
            } else {
                NeighborMsgEffect::None
            }
        }
        libc::RTM_DELNEIGH => {
            // #18621: peer-synced standby hints are unpinned — never defend
            // them via #19231 divergence or #19232 GC-eviction grace.
            // Single-lock read eliminates any is_peer_synced + get TOCTOU.
            if let Some(held_mac) = dynamic_neighbors
                .get_locally_confirmed(&key)
                .map(|e| e.mac)
            {
                // #19231: if the kernel deleted a refused differing MAC (or GC'd
                // a diverged failed entry with no lladdr), verify the held MAC
                // instead of silently evicting it.
                let differs_from_held = match mac {
                    Some(msg_mac) => msg_mac != held_mac,
                    None => dynamic_neighbors.is_kernel_diverged_for_held(&key, held_mac),
                };
                if differs_from_held {
                    dynamic_neighbors.note_kernel_neighbor_divergence(key, held_mac);
                    dynamic_neighbors.clear_mac_bound_neighbor_probe(&key);
                    verify(dynamic_neighbors.as_ref(), key, held_mac, now_ns);
                    if dynamic_neighbors.get(&key).is_none() {
                        return NeighborMsgEffect::Removed;
                    }
                    return NeighborMsgEffect::None;
                }
                // #19232: Linux kernel GC (`neigh_forced_gc` / `neigh_periodic_work`)
                // evicts idle usable entries (`STALE`/`REACHABLE`/`DELAY`/`PROBE`/
                // `PERMANENT`) carrying the held MAC because AF_XDP transit bypasses
                // kernel TX timestamps. Retain under bounded active held-MAC
                // verification instead of blindly mirroring GC eviction as an
                // authoritative removal; explicit deletes (`NUD_FAILED`/`NUD_NONE`)
                // and probe failures still remove immediately.
                let gc_evicted_usable = matches!(
                    classify_nud_bits(state),
                    NudClass::Confirmed | NudClass::Unconfirmed
                ) && mac == Some(held_mac);
                if gc_evicted_usable {
                    dynamic_neighbors.note_kernel_gc_eviction(key, held_mac);
                    verify(dynamic_neighbors.as_ref(), key, held_mac, now_ns);
                    if dynamic_neighbors.get(&key).is_none() {
                        return NeighborMsgEffect::Removed;
                    }
                    return NeighborMsgEffect::None;
                }
            }
            clear_refused_probe_verification(dynamic_neighbors.as_ref(), &key);
            removal(remove_dynamic_neighbor(dynamic_neighbors, ifindex, ip))
        }
        _ => NeighborMsgEffect::None,
    }
}

pub(super) fn request_neighbor_dump(fd: c_int, family: u8, seq: u32) -> io::Result<()> {
    const NLM_F_ROOT: u16 = libc::NLM_F_ROOT as u16;
    const NLM_F_MATCH: u16 = libc::NLM_F_MATCH as u16;
    let mut buf = [0u8; 28];
    buf[0..4].copy_from_slice(&(28u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&libc::RTM_GETNEIGH.to_ne_bytes());
    buf[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ROOT | NLM_F_MATCH).to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[12..16].copy_from_slice(&0u32.to_ne_bytes());
    buf[16] = family;
    let mut sa: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    let rc = unsafe {
        libc::sendto(
            fd,
            buf.as_ptr() as *const libc::c_void,
            buf.len(),
            0,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Outcome of parsing one `recv()` batch during the initial dump.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DumpBatchOutcome {
    /// Batch parsed; `changed` is true if any message mutated the map and
    /// `dump_done` is true if this batch carried the dump's `NLMSG_DONE`.
    Parsed { changed: bool, dump_done: bool },
    /// The dump request itself failed (`NLMSG_ERROR` carrying `next_seq`).
    Error,
}

/// Parse one netlink `recv()` batch during the startup neighbor dump.
///
/// The dump runs on a socket already subscribed to `RTMGRP_NEIGH` (the same
/// fd backs the steady-state monitor), so async multicast
/// `RTM_NEWNEIGH`/`RTM_DELNEIGH` notifications — which carry `nlmsg_seq == 0`
/// (#1771 §2.6) — can interleave with the dump reply. The previous code
/// skipped every message whose `nlmsg_seq != next_seq`, which silently
/// dropped those seq-0 events: they had already been consumed off the
/// socket and would never be re-delivered, leaving the dynamic neighbor map
/// stale until an unrelated later event or re-dump (#2918). Startup and HA
/// failover are exactly when neighbor churn is highest, so a dropped event
/// could leave a first-packet blackhole.
///
/// Fix: route a seq-0 RTM_NEWNEIGH/RTM_DELNEIGH through the same
/// `parse_neighbor_msg` path the steady-state monitor uses, absorbing it
/// into the cache instead of discarding it. The dump's own seq-matching is
/// preserved for `NLMSG_DONE`/`NLMSG_ERROR` (completion + failure
/// detection): a non-matching, non-multicast control message is still
/// skipped, and a control message that DOES match `next_seq` drives
/// completion/error exactly as before.
pub(super) fn process_dump_batch(
    buf: &[u8],
    n: usize,
    next_seq: u32,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    monitored_ifindexes: &FastSet<i32>,
) -> DumpBatchOutcome {
    let mut changed = false;
    let mut dump_done = false;
    let mut offset = 0usize;
    while offset + 16 <= n {
        let nlmsg_len = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
        let nlmsg_seq = u32::from_ne_bytes([
            buf[offset + 8],
            buf[offset + 9],
            buf[offset + 10],
            buf[offset + 11],
        ]);
        if nlmsg_len < 16 || offset + nlmsg_len > n {
            break;
        }
        if nlmsg_seq != next_seq {
            // A message that is not part of this dump request. An async
            // multicast neighbor notification (seq 0, type 28/29) MUST be
            // absorbed — it was already pulled off the socket and will not
            // be redelivered (#2918). Any other off-sequence control
            // message is unrelated to this dump and is skipped (its own
            // dump, if any, tracks completion via its own next_seq).
            if nlmsg_seq == 0 && (nlmsg_type == 28 || nlmsg_type == 29) {
                changed |= parse_neighbor_msg(
                    nlmsg_type,
                    &buf[offset + 16..offset + nlmsg_len],
                    monitored_ifindexes,
                    dynamic_neighbors,
                ) != NeighborMsgEffect::None;
            }
            offset += (nlmsg_len + 3) & !3;
            continue;
        }
        match nlmsg_type {
            NLMSG_DONE => {
                dump_done = true;
            }
            NLMSG_ERROR => {
                return DumpBatchOutcome::Error;
            }
            28 | 29 => {
                changed |= parse_neighbor_msg(
                    nlmsg_type,
                    &buf[offset + 16..offset + nlmsg_len],
                    monitored_ifindexes,
                    dynamic_neighbors,
                ) != NeighborMsgEffect::None;
            }
            _ => {}
        }
        offset += (nlmsg_len + 3) & !3;
    }
    DumpBatchOutcome::Parsed { changed, dump_done }
}

pub(super) fn initial_neighbor_dump(
    fd: c_int,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    monitored_ifindexes: &Arc<ArcSwap<FastSet<i32>>>,
) -> io::Result<u64> {
    let mut next_seq = 1u32;
    let mut changed = false;
    let mut buf = vec![0u8; 8192];
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        request_neighbor_dump(fd, family, next_seq)?;
        loop {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                let kind = err.kind();
                if kind == io::ErrorKind::WouldBlock || kind == io::ErrorKind::TimedOut {
                    return Err(err);
                }
                continue;
            }
            let monitored = monitored_ifindexes.load();
            match process_dump_batch(&buf, n as usize, next_seq, dynamic_neighbors, &monitored) {
                DumpBatchOutcome::Error => {
                    return Err(io::Error::other("netlink neighbor dump failed"));
                }
                DumpBatchOutcome::Parsed {
                    changed: batch_changed,
                    dump_done,
                } => {
                    changed |= batch_changed;
                    if dump_done {
                        break;
                    }
                }
            }
        }
        next_seq += 1;
    }
    Ok(if changed { 1 } else { 0 })
}

/// Bounded backoff schedule (milliseconds) for retrying a FAILED initial
/// neighbor dump (#2919). The dump runs once at monitor startup and
/// publishes `neighbor_generation = 1` as the "baseline acquired"
/// sentinel the resolver epoch logic relies on. A dump that returns
/// `Err` (timeout / `WouldBlock` / `NLMSG_ERROR`) acquired NO baseline,
/// so publishing generation 1 anyway would falsely advertise a complete
/// neighbor population — quiet existing neighbors missed by the failed
/// dump would never be loaded until an unrelated later event, an
/// avoidable first-packet blackhole after helper startup or HA failover.
///
/// Instead we retry the full v4/v6 dump on this schedule until one full
/// pass completes, and publish generation 1 ONLY then. The `stop` flag
/// is honored between attempts so shutdown is not delayed. If every
/// attempt fails the generation stays 0 (an explicit "baseline
/// incomplete" state); the steady-state loop's per-batch `fetch_add` and
/// the ENOBUFS re-dump path then recover the population from 0 rather
/// than from a bogus 1.
const INITIAL_DUMP_RETRY_BACKOFF_MS: &[u64] = &[200, 500, 1000, 2000, 5000];

/// Decide whether an `initial_neighbor_dump` result may be published as
/// the `neighbor_generation = 1` baseline (#2919).
///
/// Only `Ok` — a fully completed v4+v6 dump — establishes the baseline.
/// An `Err` (timeout, `WouldBlock`, or netlink `NLMSG_ERROR`) means no
/// complete baseline was acquired and MUST NOT be published as
/// generation 1; the caller retries instead. Kept as a tiny pure
/// predicate so the publish/skip contract is unit-testable without a
/// live netlink socket (a regression that re-publishes the failure as
/// generation 1 is caught here).
pub(super) fn dump_establishes_baseline(result: &io::Result<u64>) -> bool {
    result.is_ok()
}

/// Requested receive-buffer size for the neighbor-monitor netlink socket
/// (#1658). Under an RTM_NEWNEIGH/DELNEIGH multicast burst (HA failover,
/// large neighbor churn) the default rcvbuf can overflow and the kernel
/// drops notifications + returns ENOBUFS; the steady-state loop swallows
/// `recv() <= 0` so the loss is silent and `dynamic_neighbors` can
/// permanently desync (the full dump is startup-only). 4 MiB holds many
/// thousands of small (~80-200 B wire, larger skb truesize) events —
/// enough headroom to absorb a full large-L2-domain neighbor flush while
/// the thread is stalled up to one 500 ms SO_RCVTIMEO tick.
const NEIGH_RCVBUF_BYTES: libc::c_int = 4 * 1024 * 1024; // 4 MiB

// Compile-time floor: a future edit must not silently shrink the monitor
// buffer below the burst-absorbing target.
const _: () = assert!(NEIGH_RCVBUF_BYTES >= (1 << 20));

/// Enlarge the netlink monitor receive buffer to `request` bytes.
///
/// Best-effort: tries `SO_RCVBUFFORCE` first (bypasses
/// `net.core.rmem_max`, requires CAP_NET_ADMIN — held because the helper
/// runs as root for AF_XDP/BPF), falling back to plain `SO_RCVBUF`
/// (clamped to `rmem_max`). FORCE makes the buffer guarantee
/// self-contained instead of depending on the Go-side `tuneSocketBuffers`
/// `rmem_max` bump (a cross-process side effect that is silently
/// swallowed on failure).
///
/// Returns the effective buffer size read back via `getsockopt`. The
/// kernel doubles the request for bookkeeping and may clamp the plain
/// `SO_RCVBUF` path to `rmem_max`, so the `setsockopt` return alone hides
/// a silent clamp — the readback is the ground truth and is logged. A
/// tuning failure is logged and tolerated (the monitor still works with
/// the default buffer); crashing the thread over a socket-buffer knob
/// would be a worse outcome.
fn set_neigh_monitor_rcvbuf(fd: libc::c_int, request: libc::c_int) -> libc::c_int {
    // Stack local so &-of-value is well-defined for the FFI pointer.
    let want: libc::c_int = request;
    let optlen = core::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let forced = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            &want as *const libc::c_int as *const libc::c_void,
            optlen,
        )
    };
    let mut via = "SO_RCVBUFFORCE";
    if forced < 0 {
        let force_err = std::io::Error::last_os_error();
        let set = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &want as *const libc::c_int as *const libc::c_void,
                optlen,
            )
        };
        via = "SO_RCVBUF";
        if set < 0 {
            eprintln!(
                "neigh_monitor: SO_RCVBUFFORCE({want}) and SO_RCVBUF({want}) \
                 both failed (force: {force_err}, set: {}); using kernel \
                 default receive buffer",
                std::io::Error::last_os_error()
            );
            via = "default";
        }
    }
    // Read back the effective size: a plain SO_RCVBUF set can succeed
    // while silently clamping to rmem_max, so the setsockopt return is
    // not enough to confirm the preventive buffer is active.
    let mut eff: libc::c_int = 0;
    let mut len = core::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &mut eff as *mut libc::c_int as *mut libc::c_void,
            &mut len,
        )
    };
    if rc == 0 {
        eprintln!(
            "neigh_monitor: rcvbuf set via {via}: requested {want}, \
             effective {eff} bytes"
        );
    } else {
        eprintln!(
            "neigh_monitor: rcvbuf set via {via}: requested {want}, \
             getsockopt readback failed: {}",
            std::io::Error::last_os_error()
        );
    }
    eff
}

/// Monitor kernel neighbor table changes via netlink RTM_NEWNEIGH events.
/// When the kernel resolves ARP/NDP (from our send_raw_frame solicitations
/// or from slow-path reinject), it sends a netlink notification. This thread
/// receives it and updates the helper's dynamic_neighbors cache instantly,
/// so the next packet for that destination finds the neighbor and forwards
/// directly through XSK — no waiting for the Go-side snapshot refresh.
pub(super) fn neigh_monitor_thread(
    stop: Arc<AtomicBool>,
    dynamic_neighbors: Arc<ShardedNeighborMap>,
    neighbor_generation: Arc<AtomicU64>,
    // #1771 §2.6: ENOBUFS/re-dump telemetry. Counted here on the monitor
    // thread but carried on the shared resolver-counter block so it
    // rides the existing status wire path (netlink_enobufs,
    // netlink_redumps, netlink_redump_upserts).
    counters: Arc<super::neighbor_resolver::ResolverCounters>,
    manager_keys: Arc<Mutex<FastSet<(i32, IpAddr)>>>,
    monitored_ifindexes: Arc<ArcSwap<FastSet<i32>>>,
) {
    // Create NETLINK_ROUTE socket and subscribe to neighbor events
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        eprintln!("neigh_monitor: failed to create netlink socket");
        return;
    }
    // Bind to RTMGRP_NEIGH group to receive neighbor notifications
    let mut sa: libc::sockaddr_nl = unsafe { core::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    sa.nl_groups = 1 << (libc::RTNLGRP_NEIGH - 1) as u32; // RTMGRP_NEIGH
    let rc = unsafe {
        libc::bind(
            fd,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            core::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        eprintln!("neigh_monitor: bind failed");
        unsafe { libc::close(fd) };
        return;
    }
    // Enlarge the receive buffer before the dump + steady-state loop so a
    // burst of RTM_NEWNEIGH/DELNEIGH multicast notifications does not
    // overflow the default rcvbuf and silently drop adverts (#1658). Same
    // fd used by initial_neighbor_dump() and the recv() loop below.
    set_neigh_monitor_rcvbuf(fd, NEIGH_RCVBUF_BYTES);
    // Set 500ms receive timeout for periodic stop check.
    // Neighbor events arrive instantly via the multicast group —
    // recv() returns immediately when the kernel pushes an update.
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 500_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            core::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    // #2919: publish generation 1 ONLY once a full v4+v6 dump completes.
    // A failed dump (timeout / WouldBlock / NLMSG_ERROR) acquired no
    // baseline; publishing it as generation 1 would falsely advertise a
    // complete neighbor population and there was previously no retry,
    // stranding quiet neighbors until an unrelated later event. Retry the
    // full dump on a bounded backoff, honoring `stop` between attempts;
    // if every attempt fails the generation stays 0 ("baseline
    // incomplete") and the steady-state / ENOBUFS re-dump paths recover.
    let mut attempt = 0usize;
    loop {
        let result = initial_neighbor_dump(fd, &dynamic_neighbors, &monitored_ifindexes);
        if dump_establishes_baseline(&result) {
            neighbor_generation.store(1, Ordering::Relaxed);
            if attempt == 0 {
                eprintln!("neigh_monitor: initial kernel neighbor dump complete");
            } else {
                eprintln!(
                    "neigh_monitor: initial kernel neighbor dump complete \
                     (after {attempt} retr{})",
                    if attempt == 1 { "y" } else { "ies" }
                );
            }
            break;
        }
        let err = result.expect_err("dump_establishes_baseline rejected an Ok result");
        if attempt >= INITIAL_DUMP_RETRY_BACKOFF_MS.len() {
            eprintln!(
                "neigh_monitor: initial dump failed after {attempt} retries \
                 ({err}); neighbor baseline incomplete (generation stays 0), \
                 relying on steady-state events / ENOBUFS re-dump to recover"
            );
            break;
        }
        let backoff_ms = INITIAL_DUMP_RETRY_BACKOFF_MS[attempt];
        eprintln!(
            "neigh_monitor: initial dump failed ({err}); retrying in \
             {backoff_ms}ms (attempt {})",
            attempt + 1
        );
        // Sleep in short slices so a stop request aborts the backoff
        // promptly instead of blocking shutdown for up to 5s.
        let mut slept = 0u64;
        while slept < backoff_ms {
            if stop.load(Ordering::Relaxed) {
                eprintln!("neigh_monitor: stop requested during initial-dump backoff");
                unsafe { libc::close(fd) };
                return;
            }
            let slice = (backoff_ms - slept).min(100);
            std::thread::sleep(std::time::Duration::from_millis(slice));
            slept += slice;
        }
        attempt += 1;
    }
    eprintln!("neigh_monitor: listening for kernel neighbor events");
    neigh_monitor_steady_state(
        fd,
        &stop,
        &dynamic_neighbors,
        &neighbor_generation,
        &counters,
        &manager_keys,
        &monitored_ifindexes,
    );
    unsafe { libc::close(fd) };
    eprintln!("neigh_monitor: stopped");
}

/// #5165: the steady-state neighbor-monitor loop, split out of
/// [`neigh_monitor_thread`] so it can be driven DETERMINISTICALLY over an
/// AF_UNIX `SOCK_DGRAM` socketpair in tests — no privileged AF_NETLINK socket
/// and no reliance on real kernel neighbor churn (the team-requested
/// "factor for deterministic unit-testing" seam). The caller supplies the
/// already-bound, already-dumped netlink `fd` and closes it after this
/// returns. The PRODUCTION caller sets a 500ms `SO_RCVTIMEO` on it
/// (`neigh_monitor_thread`), which is what bounds stop-latency in the field —
/// but this loop does not depend on that value, and the #5165 tests
/// deliberately supply a much longer one so the loop stays parked in `recv`
/// across a stop and the post-recv re-check is actually reached. Do not read
/// the 500ms as a precondition of this function.
///
/// Each `recv()` batch bumps the neighbor generation (`Release`, before any
/// mutation) and applies every RTM_{NEW,DEL}NEIGH message to
/// `dynamic_neighbors`. The #5165 addition is the post-recv `stop` re-check
/// below: a stop signalled while blocked in recv() retires this thread, so it
/// must NOT apply the just-received (old-generation) batch to a map that
/// `stop_inner` is about to clear / a fresh baseline is about to repopulate.
/// A monotonic sweep between receives also expires idle RX-only source-learned
/// entries; manager-owned keys and entries confirmed by the kernel are retained.
fn neigh_monitor_steady_state(
    fd: i32,
    stop: &AtomicBool,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    neighbor_generation: &AtomicU64,
    counters: &super::neighbor_resolver::ResolverCounters,
    manager_keys: &Mutex<FastSet<(i32, IpAddr)>>,
    monitored_ifindexes: &Arc<ArcSwap<FastSet<i32>>>,
) {
    let mut buf = vec![0u8; 8192];
    // #1771 §2.5: throttle state for the ENOBUFS-triggered upsert re-dump.
    let mut last_redump_ns: u64 = 0;
    let mut redump_seq: u32 = 1000;
    // #1771 §2.6: nlmsg_seq values of the in-flight v4/v6 re-dump
    // requests (0 = none). Dump replies are unicast on this same fd and
    // carry the request seq, while multicast RTM_{NEW,DEL}NEIGH events
    // carry seq 0 — so a seq match identifies a re-dump reply and lets
    // the parse loop below count `netlink_redump_upserts` precisely.
    let mut redump_pending: [u32; 2] = [0, 0];
    let mut last_rx_age_sweep_ns = monotonic_nanos();
    let mut last_verify_sweep_ns = last_rx_age_sweep_ns;
    // #19231: monitor-owned TX-only AF_PACKET fd (reused across solicitations)
    // and active-verification-only cBPF-filtered AF_PACKET RX observer (opened
    // ONLY while `has_refused_probe_verifications()` is true and closed
    // immediately once active verifications drain to 0).
    let tx_pkt_fd = MonitorPacketFd::none();
    let reply_rx_fd = MonitorPacketFd::none();
    // #19231: latch RX observer overflow across one full verification window so
    // a pulsed spoofed ARP/NA burst that blinds probes #1-#3 cannot reset
    // `PACKET_STATISTICS.tp_drops` to 0 right before the 5 s DropHeld tick.
    let mut reply_rx_overflow_until_ns: u64 = 0;
    let getneigh_seq = std::sync::atomic::AtomicU32::new(500_000);
    while !stop.load(Ordering::Relaxed) {
        let now = monotonic_nanos();
        if now.saturating_sub(last_rx_age_sweep_ns)
            >= super::sharded_neighbor::RX_LEARNED_NEIGHBOR_SWEEP_INTERVAL_NS
        {
            let manager_keys = manager_keys
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            dynamic_neighbors.age_rx_learned_neighbors(
                now,
                super::sharded_neighbor::RX_LEARNED_NEIGHBOR_MAX_AGE_NS,
                &manager_keys,
            );
            drop(manager_keys);
            // #19232: expire GC-evicted entries that outlived the bounded grace
            // window without kernel re-confirmation or an active verification.
            dynamic_neighbors.age_expired_gc_evicted_neighbors(now);
            // #18621: expire peer-synced standby neighbor hints past their
            // 90 s TTL or 30 s post-promotion grace window.
            dynamic_neighbors.age_expired_peer_synced_neighbors(now);
            last_rx_age_sweep_ns = now;
        }
        if dynamic_neighbors.has_refused_probe_verifications() {
            reply_rx_fd.ensure_reply_rx_open();
            let mut overflowed_now = false;
            if let Some(rfd) = reply_rx_fd.get() {
                let monitored = monitored_ifindexes.load();
                overflowed_now =
                    drain_held_mac_reply_socket(rfd, dynamic_neighbors.as_ref(), &monitored, now);
                if overflowed_now {
                    reply_rx_overflow_until_ns = now.saturating_add(REFUSED_PROBE_VERIFY_WINDOW_NS);
                }
            }
            let sweep_overflowed = overflowed_now || now < reply_rx_overflow_until_ns;
            if dynamic_neighbors.has_refused_probe_verifications()
                && now.saturating_sub(last_verify_sweep_ns) >= REFUSED_PROBE_SWEEP_INTERVAL_NS
            {
                last_verify_sweep_ns = now;
                let tx_fd = tx_pkt_fd.ensure_tx_open();
                let solicit = |ifindex: i32, target: IpAddr, held_mac: [u8; 6]| {
                    solicit_with_gc_reprobe_hooks(
                        dynamic_neighbors.as_ref(),
                        (ifindex, target),
                        held_mac,
                        |i, t, m| send_held_mac_solicitation_on_fd(tx_fd, i, t, m),
                        trigger_kernel_arp_probe_by_ifindex,
                    )
                };
                let on_drop = |key: (i32, IpAddr), drop_now_ns: u64| {
                    let seq = getneigh_seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                    trigger_post_drop_resolution(
                        Some(fd),
                        dynamic_neighbors.as_ref(),
                        key,
                        drop_now_ns,
                        seq,
                    );
                };
                sweep_refused_probe_verifications(
                    dynamic_neighbors.as_ref(),
                    neighbor_generation,
                    now,
                    sweep_overflowed,
                    &solicit,
                    &on_drop,
                );
            }
        }
        if !dynamic_neighbors.has_refused_probe_verifications() {
            reply_rx_fd.close();
            reply_rx_overflow_until_ns = 0;
        }
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            // #1771 §2.5: distinguish ENOBUFS (the kernel dropped neighbor
            // multicast notifications on rcvbuf overflow — the silent
            // desync this fixes) from the benign SO_RCVTIMEO timeout.
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::ENOBUFS) => {
                    // #1771 §2.6: every ENOBUFS recv is a kernel-reported
                    // notification loss — count it even when the re-dump
                    // below is throttled away.
                    counters.netlink_enobufs.fetch_add(1, Ordering::Relaxed);
                    // Lost RTM_{NEW,DEL}NEIGH leave dynamic_neighbors
                    // desynced (a dropped good NEWNEIGH blackholes a dst
                    // until its next per-key event). Recover with a THROTTLED
                    // family re-dump whose GETNEIGH replies flow through the
                    // same parse path below: RTM_NEWNEIGH → insert, and a
                    // kernel-reported NUD_FAILED/INCOMPLETE → the existing
                    // #1769 immediate-revocation (correct — a dead neighbor
                    // SHOULD be removed). Crucially this is NOT a
                    // replacement/reconciling dump: it NEVER deletes an entry
                    // merely because it is ABSENT from the dump, so the
                    // RX-learned + manager-populated entries that also feed
                    // dynamic_neighbors survive (the Codex r2 "no absent-key
                    // eviction" requirement). The 5s throttle bounds RTNL
                    // contention if ENOBUFS recurs (AGY F2). The single-key
                    // on-demand GET path is NOT this dump path.
                    let now = monotonic_nanos();
                    if now.saturating_sub(last_redump_ns) > 5_000_000_000 {
                        last_redump_ns = now;
                        redump_seq = redump_seq.wrapping_add(1);
                        let seq_v4 = redump_seq;
                        let v4 = request_neighbor_dump(fd, libc::AF_INET as u8, seq_v4);
                        redump_seq = redump_seq.wrapping_add(1);
                        let seq_v6 = redump_seq;
                        let v6 = request_neighbor_dump(fd, libc::AF_INET6 as u8, seq_v6);
                        // #1771 §2.6: a re-dump counts as ISSUED when at
                        // least one family request was sent; the pending
                        // seqs let the parse loop attribute the unicast
                        // dump replies to this re-dump for the upsert
                        // counter. A failed family keeps seq 0 (no match).
                        redump_pending = [
                            if v4.is_ok() { seq_v4 } else { 0 },
                            if v6.is_ok() { seq_v6 } else { 0 },
                        ];
                        if v4.is_ok() || v6.is_ok() {
                            counters.netlink_redumps.fetch_add(1, Ordering::Relaxed);
                        }
                        match (&v4, &v6) {
                            (Ok(_), Ok(_)) => eprintln!(
                                "neigh_monitor: ENOBUFS — throttled re-dump (v4+v6) issued"
                            ),
                            _ => eprintln!(
                                "neigh_monitor: ENOBUFS — re-dump request failed (v4={v4:?} v6={v6:?})"
                            ),
                        }
                    }
                }
                // SO_RCVTIMEO periodic stop-check timeout — normal, not an
                // error. (EAGAIN == EWOULDBLOCK on Linux; the catch-all below
                // covers the alias without an unreachable-pattern warning.)
                Some(libc::EAGAIN) => {}
                // Any other recv error: skip this read and keep listening.
                _ => {}
            }
            continue;
        }
        if n == 0 {
            // EOF on a netlink socket shouldn't happen; treat as a skip.
            continue;
        }
        // #5165: re-check `stop` AFTER the blocking recv, BEFORE mutating the
        // shared neighbor map. The top-of-loop check only gates ENTRY to
        // recv(); a stop signalled while this thread was blocked in recv() (or
        // arriving with the batch) RETIRES it. Applying this now-stale batch
        // would let an old-generation consumer mutate a map that `stop_inner`
        // is about to clear / a fresh baseline is about to repopulate — the
        // exact no-mutation-after-stop violation #5165 fixes. Break so the
        // batch is dropped; `stop_inner`'s JOIN is the outer guarantee that
        // this thread is gone before the map is rebuilt.
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // #1769 epoch-guard ordering: bump the generation with `Release`
        // BEFORE mutating dynamic_neighbors. The socket is bound to
        // RTMGRP_NEIGH only, so every recv carries neighbor events; a
        // bump-first per batch guarantees the on-demand resolver's in-lock
        // `Acquire` read (`insert_confirmed_if_unchanged`) observes the
        // advance if ANY mutation in this batch could invalidate its
        // GET-derived MAC — including a DELNEIGH for an already-absent key
        // (which the old `if changed` post-bump missed entirely). The
        // resolver's worst case is a conservative reject, never a stale
        // insert. `store(1)` on dump completion stays the startup
        // sentinel; here we always advance.
        neighbor_generation.fetch_add(1, Ordering::Release);
        let monitored = monitored_ifindexes.load();
        // #19231: drain the active-verification RX observer ONCE per netlink
        // batch (bounding drain work to 256 frames per batch instead of 256*N)
        // before evaluating any DropHeld inside the batch.
        let batch_now = monotonic_nanos();
        let batch_overflowed_now = if let Some(rfd) = reply_rx_fd.get() {
            drain_held_mac_reply_socket(rfd, dynamic_neighbors.as_ref(), &monitored, batch_now)
        } else {
            false
        };
        if batch_overflowed_now {
            reply_rx_overflow_until_ns = batch_now.saturating_add(REFUSED_PROBE_VERIFY_WINDOW_NS);
        }
        let batch_overflowed = batch_overflowed_now || batch_now < reply_rx_overflow_until_ns;
        let verify =
            |map: &ShardedNeighborMap, key: (i32, IpAddr), held_mac: [u8; 6], now_ns: u64| {
                // Ensure the active-verification RX observer is bound BEFORE
                // probe #1 hits the wire (preventing a sub-millisecond reply race).
                reply_rx_fd.ensure_reply_rx_open();
                let tx_fd = tx_pkt_fd.ensure_tx_open();
                let solicit = |ifindex: i32, target: IpAddr, mac: [u8; 6]| {
                    solicit_with_gc_reprobe_hooks(
                        map,
                        (ifindex, target),
                        mac,
                        |i, t, m| send_held_mac_solicitation_on_fd(tx_fd, i, t, m),
                        trigger_kernel_arp_probe_by_ifindex,
                    )
                };
                if handle_refused_probe_with_solicit(
                    map,
                    key,
                    held_mac,
                    now_ns,
                    batch_overflowed,
                    &solicit,
                ) {
                    let seq = getneigh_seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
                    trigger_post_drop_resolution(Some(fd), map, key, now_ns, seq);
                }
            };
        let mut offset = 0usize;
        while offset + 16 <= n as usize {
            let nlmsg_len = u32::from_ne_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ]) as usize;
            let nlmsg_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);
            if nlmsg_len < 16 || offset + nlmsg_len > n as usize {
                break;
            }
            // #1771 §2.6: nlmsg_seq (header bytes 8..12) attributes a
            // message to an in-flight re-dump (multicast events carry 0).
            let nlmsg_seq = u32::from_ne_bytes([
                buf[offset + 8],
                buf[offset + 9],
                buf[offset + 10],
                buf[offset + 11],
            ]);
            let from_redump = nlmsg_seq != 0
                && (nlmsg_seq == redump_pending[0] || nlmsg_seq == redump_pending[1]);
            if nlmsg_type == 28 || nlmsg_type == 29 {
                let effect = parse_neighbor_msg_with_verify(
                    nlmsg_type,
                    &buf[offset + 16..offset + nlmsg_len],
                    &monitored,
                    &dynamic_neighbors,
                    &verify,
                );
                // Count only genuine re-adds from a re-dump reply: an
                // RTM_NEWNEIGH whose insert CHANGED the map. Removals
                // (FAILED/INCOMPLETE) and no-op updates do not prove a
                // lost-NEWNEIGH was healed.
                if from_redump && effect == NeighborMsgEffect::Upserted {
                    counters
                        .netlink_redump_upserts
                        .fetch_add(1, Ordering::Relaxed);
                }
            } else if nlmsg_type == NLMSG_DONE && from_redump {
                // Re-dump for this family completed — retire its seq so a
                // stale slot can never match a future message.
                if nlmsg_seq == redump_pending[0] {
                    redump_pending[0] = 0;
                }
                if nlmsg_seq == redump_pending[1] {
                    redump_pending[1] = 0;
                }
            }
            offset += (nlmsg_len + 3) & !3; // align to 4
        }
        if !dynamic_neighbors.has_refused_probe_verifications() {
            reply_rx_fd.close();
            reply_rx_overflow_until_ns = 0;
        }
    }
}

/// Enumerate the allowed CPUs described by `is_set` into the caller-provided
/// `buf`, then pick the `worker_id % count`-th entry. Pure helper — no
/// syscalls, no allocations — so behaviour can be regression-tested without
/// mutating the process affinity mask.
///
/// `is_set(cpu)` returns true if CPU index `cpu` is in the allowed mask.
/// `buf.len()` bounds the scan range (caller passes a `[u16; CPU_SETSIZE]`
/// in production; tests pass smaller arrays).
///
/// Returns `None` when the allowed set is empty.
#[cfg(target_os = "linux")]
fn nth_allowed_cpu(
    worker_id: u32,
    is_set: impl Fn(usize) -> bool,
    buf: &mut [u16],
) -> Option<usize> {
    let mut count: usize = 0;
    for cpu in 0..buf.len() {
        if is_set(cpu) {
            // CPU index is <= buf.len() <= u16::MAX in practice
            // (libc::CPU_SETSIZE = 1024). Saturating guard is cheap
            // insurance against a pathological caller.
            buf[count] = cpu.min(u16::MAX as usize) as u16;
            count += 1;
        }
    }
    if count == 0 {
        return None;
    }
    let idx = (worker_id as usize) % count;
    Some(buf[idx] as usize)
}

/// Pin the current thread to one CPU from the inherited affinity mask.
///
/// The previous implementation used `available_parallelism() % cpus`, which
/// picked an **absolute** CPU index — so under systemd `CPUAffinity=2 3 4 5`
/// the workers pinned to CPUs 0/1/2/3, **outside** the unit-level mask.
/// `sched_setaffinity` silently succeeded because `CPUAffinity=` is plain
/// task affinity (not a cgroup cpuset), so the violation was invisible
/// until it showed up in `/proc/<tid>/status`.
///
/// Fix: read the inherited mask with `sched_getaffinity`, enumerate the
/// allowed CPUs, and pick the `worker_id % allowed_count`-th entry. With
/// no `CPUAffinity=` the allowed set is `0..N-1` and behaviour is
/// unchanged; with `CPUAffinity=2 3 4 5` worker 0→CPU 2, worker 1→CPU 3,
/// worker 2→CPU 4, worker 3→CPU 5.
///
/// Best-effort: returns silently on `sched_getaffinity` failure or an
/// empty mask. Pinning is a tuning hint, not a correctness requirement.
pub(super) fn pin_current_thread(worker_id: u32) {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut inherited: libc::cpu_set_t = core::mem::zeroed();
        libc::CPU_ZERO(&mut inherited);
        if libc::sched_getaffinity(0, core::mem::size_of_val(&inherited), &mut inherited) != 0 {
            return;
        }
        // Fixed-size stack buffer sized to CPU_SETSIZE (1024 on Linux
        // glibc). u16 entries keep the footprint at 2 KB — well under
        // the 8 MB Rust default thread stack — and cover the full range
        // of CPU indices the kernel allows (nr_cpu_ids ≤ CONFIG_NR_CPUS,
        // currently 8192 max but CPU_SETSIZE bounds what this codepath
        // sees via cpu_set_t). Called once per worker at thread-start;
        // no hot-path cost.
        let mut allowed = [0u16; libc::CPU_SETSIZE as usize];
        let Some(target) = nth_allowed_cpu(
            worker_id,
            |cpu| libc::CPU_ISSET(cpu, &inherited),
            &mut allowed,
        ) else {
            return;
        };
        let mut set: libc::cpu_set_t = core::mem::zeroed();
        libc::CPU_ZERO(&mut set);
        libc::CPU_SET(target, &mut set);
        let _ = libc::sched_setaffinity(0, core::mem::size_of::<libc::cpu_set_t>(), &set);
    }
}

pub fn neighbor_state_usable_str(state: &str) -> bool {
    neighbor_state_usable(state)
}

pub fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    parse_mac(s)
}

pub(super) fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = s.split(':');
    for byte in &mut out {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

pub(super) fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

#[cfg(test)]
mod dump_batch_tests {
    use super::*;
    use libc::{NDA_DST, NDA_LLADDR, NUD_REACHABLE, RTM_NEWNEIGH};
    use std::net::{IpAddr, Ipv4Addr};

    /// Serialize one RTM_NEWNEIGH netlink message (header + ndmsg + NDA_DST
    /// + NDA_LLADDR) into `out`, mirroring the kernel wire layout that
    /// `process_dump_batch`/`parse_neighbor_msg` decode. `seq` is the
    /// nlmsghdr sequence: the dump reply uses the request seq, a multicast
    /// notification uses 0.
    fn push_newneigh_v4(out: &mut Vec<u8>, seq: u32, ifindex: i32, ip: Ipv4Addr, mac: [u8; 6]) {
        let ip_bytes = ip.octets();
        let ip_attr_len = 4 + ip_bytes.len(); // NLA header + payload
        let ip_attr_padded = (ip_attr_len + 3) & !3;
        let mac_attr_len = 4 + 6;
        let mac_attr_padded = (mac_attr_len + 3) & !3;
        let ndmsg_len = 12;
        let total_len = 16 + ndmsg_len + ip_attr_padded + mac_attr_padded;
        let start = out.len();
        out.resize(start + total_len, 0);
        let buf = &mut out[start..];
        buf[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
        buf[4..6].copy_from_slice(&RTM_NEWNEIGH.to_ne_bytes());
        buf[6..8].copy_from_slice(&0u16.to_ne_bytes()); // flags
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        buf[12..16].copy_from_slice(&0u32.to_ne_bytes()); // pid
                                                          // ndmsg
        buf[16] = libc::AF_INET as u8;
        buf[20..24].copy_from_slice(&ifindex.to_ne_bytes());
        buf[24..26].copy_from_slice(&NUD_REACHABLE.to_ne_bytes());
        // NDA_DST
        let off = 16 + ndmsg_len;
        buf[off..off + 2].copy_from_slice(&(ip_attr_len as u16).to_ne_bytes());
        buf[off + 2..off + 4].copy_from_slice(&NDA_DST.to_ne_bytes());
        buf[off + 4..off + 4 + ip_bytes.len()].copy_from_slice(&ip_bytes);
        // NDA_LLADDR
        let off2 = off + ip_attr_padded;
        buf[off2..off2 + 2].copy_from_slice(&(mac_attr_len as u16).to_ne_bytes());
        buf[off2 + 2..off2 + 4].copy_from_slice(&NDA_LLADDR.to_ne_bytes());
        buf[off2 + 4..off2 + 10].copy_from_slice(&mac);
    }

    /// Serialize an NLMSG_DONE (type 3) control message carrying `seq`.
    fn push_done(out: &mut Vec<u8>, seq: u32) {
        let total_len = 16usize;
        let start = out.len();
        out.resize(start + total_len, 0);
        let buf = &mut out[start..];
        buf[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
        buf[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    }

    /// #2918 fail-on-revert: a seq-0 (unsolicited multicast)
    /// RTM_NEWNEIGH that interleaves with the dump reply must be ABSORBED
    /// into the dynamic neighbor map, not consumed-and-dropped. The dump
    /// runs on a socket already joined to RTMGRP_NEIGH, so such an event
    /// can arrive in the same recv() batch as the dump entries; the old
    /// `if nlmsg_seq != next_seq { continue }` skip silently lost it.
    ///
    /// This test feeds `process_dump_batch` a single batch holding the
    /// dump's own entry (seq 1), an interleaved multicast entry (seq 0),
    /// and the dump's NLMSG_DONE (seq 1). Reverting the fix to the bare
    /// skip drops the seq-0 entry and the second `get` assertion FAILS.
    #[test]
    fn dump_batch_absorbs_interleaved_seq0_multicast_newneigh() {
        let dynamic = Arc::new(ShardedNeighborMap::new());
        let next_seq = 1u32;
        let ifindex = 7;
        let dump_ip = Ipv4Addr::new(10, 0, 0, 1);
        let dump_mac = [0x02, 0, 0, 0, 0, 0x01];
        let mcast_ip = Ipv4Addr::new(10, 0, 0, 2);
        let mcast_mac = [0x02, 0, 0, 0, 0, 0x02];
        let monitored = FastSet::from_iter([ifindex]);

        let mut buf = Vec::new();
        // Dump reply entry (carries the request seq).
        push_newneigh_v4(&mut buf, next_seq, ifindex, dump_ip, dump_mac);
        // Unsolicited multicast notification (seq 0) interleaved BEFORE
        // the dump completes — the bug case.
        push_newneigh_v4(&mut buf, 0, ifindex, mcast_ip, mcast_mac);
        // Dump completion for this family.
        push_done(&mut buf, next_seq);

        let n = buf.len();
        let outcome = process_dump_batch(&buf, n, next_seq, &dynamic, &monitored);

        match outcome {
            DumpBatchOutcome::Parsed { changed, dump_done } => {
                assert!(changed, "batch mutated the map, so changed must be true");
                assert!(dump_done, "NLMSG_DONE for next_seq must end the dump");
            }
            DumpBatchOutcome::Error => panic!("unexpected NLMSG_ERROR outcome"),
        }

        // The dump's own entry is absorbed (baseline).
        assert_eq!(
            dynamic.get(&(ifindex, IpAddr::V4(dump_ip))).map(|e| e.mac),
            Some(dump_mac),
            "dump entry must be in the cache",
        );
        // FAIL-ON-REVERT: the interleaved seq-0 multicast entry must also be
        // absorbed. With the old `nlmsg_seq != next_seq` skip this is None.
        assert_eq!(
            dynamic.get(&(ifindex, IpAddr::V4(mcast_ip))).map(|e| e.mac),
            Some(mcast_mac),
            "seq-0 multicast RTM_NEWNEIGH interleaved during the dump must \
             be absorbed, not dropped (#2918)",
        );
    }

    /// Guard the completion path: NLMSG_DONE detection still keys off the
    /// dump's own seq. A seq-0 multicast event must NOT be mistaken for a
    /// dump-completion control message, and an unrelated off-seq control
    /// message must still be skipped without ending the dump early.
    #[test]
    fn dump_batch_completion_keys_off_request_seq() {
        let dynamic = Arc::new(ShardedNeighborMap::new());
        let next_seq = 2u32;
        let monitored = FastSet::from_iter([3]);

        let mut buf = Vec::new();
        // An NLMSG_DONE for an UNRELATED seq must not complete this dump.
        push_done(&mut buf, 99);
        // Dump entry + the matching completion.
        push_newneigh_v4(
            &mut buf,
            next_seq,
            3,
            Ipv4Addr::new(192, 0, 2, 9),
            [0x02, 0, 0, 0, 0, 0x09],
        );
        push_done(&mut buf, next_seq);

        let n = buf.len();
        let outcome = process_dump_batch(&buf, n, next_seq, &dynamic, &monitored);
        assert_eq!(
            outcome,
            DumpBatchOutcome::Parsed {
                changed: true,
                dump_done: true,
            },
            "only the matching-seq NLMSG_DONE ends the dump",
        );
    }

    /// #2919 fail-on-revert: a FAILED initial neighbor dump must NOT be
    /// published as the `neighbor_generation = 1` baseline.
    ///
    /// `dump_establishes_baseline` is the predicate the monitor uses to
    /// gate the `store(1)` publish: it returns `true` ONLY for `Ok`
    /// (a fully completed v4+v6 dump). The pre-#2919 bug stored
    /// generation 1 on BOTH the Ok and Err arms, so a timeout /
    /// WouldBlock / NLMSG_ERROR dump looked like a successful empty
    /// baseline and was never retried.
    ///
    /// Reverting the predicate to "always publish" (e.g. `true` for both
    /// arms, mirroring the old `Err => store(1)`) makes the Err
    /// assertion below FAIL. This is the load-bearing invariant:
    /// generation 1 means a complete baseline was acquired.
    #[test]
    fn failed_initial_dump_does_not_establish_generation1_baseline() {
        // A completed dump (Ok) — empty or populated — establishes the
        // baseline and may publish generation 1.
        let ok_empty: io::Result<u64> = Ok(0);
        let ok_changed: io::Result<u64> = Ok(1);
        assert!(
            dump_establishes_baseline(&ok_empty),
            "a completed (empty) dump establishes the baseline",
        );
        assert!(
            dump_establishes_baseline(&ok_changed),
            "a completed (populated) dump establishes the baseline",
        );

        // Every failure mode that initial_neighbor_dump can return —
        // timeout, WouldBlock, and an NLMSG_ERROR-derived io::Error —
        // acquired NO baseline and MUST NOT be published as generation 1.
        for err in [
            io::Error::from(io::ErrorKind::TimedOut),
            io::Error::from(io::ErrorKind::WouldBlock),
            io::Error::other("netlink neighbor dump failed"),
        ] {
            let failed: io::Result<u64> = Err(err);
            assert!(
                !dump_establishes_baseline(&failed),
                "a failed dump must NOT publish generation 1 (it acquired no baseline)",
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod pin_tests {
    use super::nth_allowed_cpu;

    /// Build an `is_set` closure that returns true iff `cpu` is in `allowed`.
    fn mask_from<const N: usize>(allowed: [usize; N]) -> impl Fn(usize) -> bool {
        move |cpu| allowed.contains(&cpu)
    }

    #[test]
    fn nth_allowed_cpu_picks_nth_of_allowed_cpus() {
        let is_set = mask_from([2usize, 3, 4, 5]);
        let mut buf = [0u16; 16];
        assert_eq!(nth_allowed_cpu(0, &is_set, &mut buf), Some(2));
        assert_eq!(nth_allowed_cpu(1, &is_set, &mut buf), Some(3));
        assert_eq!(nth_allowed_cpu(2, &is_set, &mut buf), Some(4));
        assert_eq!(nth_allowed_cpu(3, &is_set, &mut buf), Some(5));
        // worker_id 4 wraps around via `worker_id % count`
        assert_eq!(nth_allowed_cpu(4, &is_set, &mut buf), Some(2));
    }

    #[test]
    fn nth_allowed_cpu_returns_none_when_mask_is_empty() {
        let is_set = |_cpu: usize| false;
        let mut buf = [0u16; 16];
        assert_eq!(nth_allowed_cpu(0, is_set, &mut buf), None);
        assert_eq!(nth_allowed_cpu(7, is_set, &mut buf), None);
    }

    /// #1658: setting SO_RCVBUF[FORCE] on a NETLINK_ROUTE socket must
    /// actually enlarge the effective receive buffer, and the helper must
    /// return the read-back size (the surrounding production recv() loop
    /// ignores its return; this knob must not). Uses a deliberately small
    /// request (256 KiB) so the test does not depend on running as root:
    /// the kernel sets buf = 2 * min(request, rmem_max). On a typical host
    /// rmem_max far exceeds 256 KiB, so the effective size is ~512 KiB; the
    /// assertion below uses a conservative floor (min(2*req, rmem_max),
    /// which is always <= the kernel value) so it stays flake-proof across
    /// privilege levels and any host rmem_max.
    #[test]
    fn neigh_monitor_rcvbuf_enlarges_effective_buffer() {
        const TEST_REQ: libc::c_int = 256 * 1024; // well below typical rmem_max
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        assert!(fd >= 0, "failed to create NETLINK_ROUTE socket for test");

        let effective = super::set_neigh_monitor_rcvbuf(fd, TEST_REQ);

        // Conservative floor: the kernel sets buf = 2 * min(request,
        // rmem_max) (the non-root SO_RCVBUF fallback clamps to rmem_max,
        // NOT 2*rmem_max). min(2*req, rmem_max) is always <= that value,
        // so asserting >= it never false-fails. Fall back to the weaker
        // "grew to at least the request" check if rmem_max is unreadable.
        let rmem_max = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok());
        match rmem_max {
            Some(max) => {
                let doubled = 2i64 * TEST_REQ as i64;
                let expected_floor = doubled.min(max);
                assert!(
                    effective as i64 >= expected_floor,
                    "effective {effective} < expected floor {expected_floor} \
                     (request {TEST_REQ}, rmem_max {max})"
                );
                // Confirm the buffer actually grew past the ~208 KB default
                // (unless this host's rmem_max is pathologically small).
                assert!(
                    effective > 212992 || max <= TEST_REQ as i64,
                    "effective {effective} did not exceed the 208 KB default \
                     (rmem_max {max})"
                );
            }
            None => {
                assert!(
                    effective >= TEST_REQ,
                    "effective {effective} < requested {TEST_REQ}"
                );
            }
        }

        unsafe { libc::close(fd) };
    }

    #[test]
    fn nth_allowed_cpu_handles_sparse_masks() {
        let is_set = mask_from([0usize, 7, 15]);
        let mut buf = [0u16; 16];
        assert_eq!(nth_allowed_cpu(0, &is_set, &mut buf), Some(0));
        assert_eq!(nth_allowed_cpu(1, &is_set, &mut buf), Some(7));
        assert_eq!(nth_allowed_cpu(2, &is_set, &mut buf), Some(15));
        // wrap-around: 3 % 3 == 0 -> first entry
        assert_eq!(nth_allowed_cpu(3, &is_set, &mut buf), Some(0));
    }

    /// Counter-factual regression guard for the systemd `CPUAffinity=2 3 4 5`
    /// scenario from #738. Reconstructs the OLD behaviour
    /// (`CPU_SET(worker_id % available_parallelism())`, which pins to an
    /// *absolute* CPU index regardless of the inherited mask) and asserts
    /// that the NEW behaviour picks the `worker_id`-th entry of the allowed
    /// set instead. Without this test a future refactor could silently
    /// revert to `CPU_SET(worker_id % n)` and no other test would catch
    /// it — the other `nth_allowed_cpu_*` tests would still pass because
    /// they exercise the pure helper, not the overall pinning contract.
    #[test]
    fn nth_allowed_cpu_regression_for_systemd_cpuaffinity_2_3_4_5() {
        let allowed_cpus = [2usize, 3, 4, 5];
        let is_set = mask_from(allowed_cpus);
        let mut buf = [0u16; 16];

        // Under the old code, `available_parallelism()` honours the
        // inherited mask and returns 4, so `worker_id % 4` maps to
        // absolute CPUs 0/1/2/3. The NEW code maps the same worker_ids
        // to allowed[0..3] = 2/3/4/5. The issue body verified this live
        // via /proc/<tid>/status:
        //
        //     xpf-userspace-w cpus_allowed=0   <-- old worker 0
        //     xpf-userspace-w cpus_allowed=1   <-- old worker 1
        //     xpf-userspace-w cpus_allowed=2   <-- old worker 2
        //     xpf-userspace-w cpus_allowed=3   <-- old worker 3
        //
        // Expected NEW behaviour: workers pin to cpus_allowed=2/3/4/5.
        for (worker_id, old_absolute_cpu, new_allowed_cpu) in
            [(0u32, 0usize, 2usize), (1, 1, 3), (2, 2, 4), (3, 3, 5)]
        {
            // Reconstruct the old formula verbatim. Uses the allowed-set
            // *size* (what `available_parallelism()` returned under the
            // systemd mask), not the allowed-set members.
            let reconstructed_old = (worker_id as usize) % allowed_cpus.len();
            assert_eq!(
                reconstructed_old, old_absolute_cpu,
                "old formula reconstruction drifted",
            );

            let picked =
                nth_allowed_cpu(worker_id, &is_set, &mut buf).expect("allowed mask is non-empty");
            assert_eq!(
                picked, new_allowed_cpu,
                "worker {worker_id} should pin to allowed CPU {new_allowed_cpu}, got {picked}",
            );
            assert!(
                allowed_cpus.contains(&picked),
                "picked CPU {picked} must be inside the systemd CPUAffinity={{2,3,4,5}} mask",
            );
        }

        // The core regression: for workers 0 and 1, the old absolute CPU
        // (0, 1) is strictly outside the systemd mask {2,3,4,5}, while
        // the new picks (2, 3) are strictly inside. This pair alone is
        // enough to refute any revert to `CPU_SET(worker_id % n)` — a
        // revert would pick 0/1 and fall outside the allowed set.
        let old_worker_0 = 0usize; // (0u32 as usize) % 4
        let old_worker_1 = 1usize; // (1u32 as usize) % 4
        assert!(!allowed_cpus.contains(&old_worker_0));
        assert!(!allowed_cpus.contains(&old_worker_1));
        let new_worker_0 =
            nth_allowed_cpu(0, &is_set, &mut buf).expect("allowed mask is non-empty");
        let new_worker_1 =
            nth_allowed_cpu(1, &is_set, &mut buf).expect("allowed mask is non-empty");
        assert!(allowed_cpus.contains(&new_worker_0));
        assert!(allowed_cpus.contains(&new_worker_1));
        assert_ne!(old_worker_0, new_worker_0);
        assert_ne!(old_worker_1, new_worker_1);
    }
}

#[cfg(test)]
mod probe_socket_tests {
    use super::{
        build_icmp4_echo, build_icmp6_echo, build_solicit_sockaddr_in6, select_probe_socket,
        ProbeSockKind,
    };
    use std::cell::RefCell;
    use std::net::Ipv6Addr;

    /// Base socket type with the `SOCK_CLOEXEC` (and any future flag) bits
    /// masked off — `SOCK_CLOEXEC` is OR'd into the type arg at creation.
    fn base_type(sock_type: libc::c_int) -> libc::c_int {
        sock_type & !libc::SOCK_CLOEXEC
    }

    /// The raw socket is the primary path: when raw creation succeeds the
    /// DGRAM fallback must NEVER be attempted. Also pins that
    /// `SOCK_CLOEXEC` is OR'd into the type arg (#2476 consistency: no fd
    /// leak into exec'd children).
    #[test]
    fn prefers_raw_and_never_tries_dgram_when_raw_succeeds() {
        let attempts = RefCell::new(Vec::new());
        let sel = select_probe_socket(|sock_type| {
            attempts.borrow_mut().push(sock_type);
            42 // pretend raw fd
        });
        assert_eq!(sel, Some((42, ProbeSockKind::Raw)));
        let attempts = attempts.borrow();
        assert_eq!(
            attempts.len(),
            1,
            "DGRAM must not be attempted once raw succeeds"
        );
        assert_eq!(base_type(attempts[0]), libc::SOCK_RAW);
        assert_ne!(
            attempts[0] & libc::SOCK_CLOEXEC,
            0,
            "raw probe socket must be created with SOCK_CLOEXEC",
        );
    }

    /// FAIL-ON-REVERT: this is the core of the #2482 fix. On raw-creation
    /// failure the selector MUST try `SOCK_DGRAM` and return the DGRAM fd.
    /// Pre-fix (master) `trigger_kernel_arp_probe` returned immediately on
    /// `fd < 0` with no fallback — there is no `select_probe_socket` and no
    /// DGRAM attempt, so this assertion (and the recorded
    /// `[SOCK_RAW, SOCK_DGRAM]` attempt order) cannot hold. Deleting the
    /// fallback arm regresses this test. Both attempts must carry
    /// `SOCK_CLOEXEC`.
    #[test]
    fn falls_back_to_dgram_when_raw_creation_fails() {
        let attempts = RefCell::new(Vec::new());
        let sel = select_probe_socket(|sock_type| {
            attempts.borrow_mut().push(sock_type);
            if base_type(sock_type) == libc::SOCK_RAW {
                -1 // EPERM/EACCES: no CAP_NET_RAW
            } else {
                7 // DGRAM ping socket fd
            }
        });
        assert_eq!(sel, Some((7, ProbeSockKind::Dgram)));
        let attempts = attempts.borrow();
        assert_eq!(attempts.len(), 2, "raw must be tried first, then DGRAM");
        assert_eq!(base_type(attempts[0]), libc::SOCK_RAW);
        assert_eq!(base_type(attempts[1]), libc::SOCK_DGRAM);
        for (i, t) in attempts.iter().enumerate() {
            assert_ne!(
                t & libc::SOCK_CLOEXEC,
                0,
                "probe socket attempt {i} must be created with SOCK_CLOEXEC",
            );
        }
    }

    /// Both creation attempts failing yields `None` (probe is skipped, as
    /// the pre-fix code did on raw failure).
    #[test]
    fn returns_none_when_both_socket_types_fail() {
        let attempts = RefCell::new(Vec::new());
        let sel = select_probe_socket(|sock_type| {
            attempts.borrow_mut().push(sock_type);
            -1
        });
        assert_eq!(sel, None);
        let attempts = attempts.borrow();
        assert_eq!(attempts.len(), 2);
        assert_eq!(base_type(attempts[0]), libc::SOCK_RAW);
        assert_eq!(base_type(attempts[1]), libc::SOCK_DGRAM);
    }

    /// The DGRAM send buffer is the ICMP message ONLY (8 bytes, no 20-byte
    /// IP header) with a valid Echo-Request type/code, and is byte-distinct
    /// from the raw buffer (raw carries the precomputed checksum; the DGRAM
    /// ping socket has the kernel recompute it, so checksum bytes are zero).
    /// Sending a raw-style buffer (leading IP header) through a DGRAM ping
    /// socket was the original EINVAL.
    #[test]
    fn dgram_v4_buffer_is_icmp_only_and_distinct_from_raw() {
        let raw = build_icmp4_echo(ProbeSockKind::Raw);
        let dgram = build_icmp4_echo(ProbeSockKind::Dgram);
        // ICMP-only: exactly 8 bytes, no IP header prepended.
        assert_eq!(dgram.len(), 8);
        // Echo Request type=8, code=0.
        assert_eq!(dgram[0], 8, "ICMP type must be Echo Request (8)");
        assert_eq!(dgram[1], 0, "ICMP code must be 0");
        // First byte is NOT an IPv4 version/IHL nibble (0x45) — proves no
        // IP header, the prior-EINVAL trap.
        assert_ne!(dgram[0], 0x45);
        // DGRAM leaves the checksum for the kernel; raw carries 0xf7ff.
        assert_eq!(
            &dgram[2..4],
            &[0, 0],
            "kernel recomputes csum for ping socket"
        );
        assert_eq!(&raw[2..4], &[0xf7, 0xff], "raw must carry a valid csum");
        assert_ne!(raw, dgram, "DGRAM buffer must be distinct from raw");
    }

    /// ICMPv6 Echo Request is type=128, code=0; checksum is always kernel-
    /// computed so the body is the same for both kinds.
    #[test]
    fn v6_buffer_is_icmpv6_echo_request() {
        let raw = build_icmp6_echo(ProbeSockKind::Raw);
        let dgram = build_icmp6_echo(ProbeSockKind::Dgram);
        assert_eq!(dgram.len(), 8);
        assert_eq!(dgram[0], 128, "ICMPv6 type must be Echo Request (128)");
        assert_eq!(dgram[1], 0, "ICMPv6 code must be 0");
        assert_eq!(raw, dgram);
    }

    /// FAIL-ON-REVERT (#2969): the NDP-solicit `sockaddr_in6` MUST carry the
    /// egress ifindex in `sin6_scope_id` for a LINK-LOCAL target. Linux
    /// cannot route a link-local datagram with `sin6_scope_id == 0`, so the
    /// pre-fix code (which left scope_id at the `mem::zeroed()` default 0)
    /// silently dropped every link-local NDP solicit and blackholed IPv6
    /// forwarding to those next-hops. Reverting to `sin6_scope_id = 0`
    /// regresses this assertion.
    #[test]
    fn ndp_solicit_sockaddr_carries_ifindex_scope_for_link_local() {
        let ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let ifindex = 7;
        let sa6 = build_solicit_sockaddr_in6(ll, ifindex);
        assert_eq!(sa6.sin6_family, libc::AF_INET6 as u16);
        assert_eq!(
            sa6.sin6_scope_id, ifindex as u32,
            "link-local NDP solicit must scope to the egress ifindex (#2969); \
             a zero scope_id makes the kernel drop the solicit",
        );
        assert_ne!(
            sa6.sin6_scope_id, 0,
            "sin6_scope_id reverted to 0 — link-local solicit would be dropped",
        );
        assert_eq!(sa6.sin6_addr.s6_addr, ll.octets());
    }

    /// The scope id is set uniformly (harmless for a global/ULA target the
    /// kernel ignores it for), so the builder does not have to special-case
    /// link-local detection — the contract is "scope_id == ifindex always".
    #[test]
    fn ndp_solicit_sockaddr_carries_ifindex_scope_for_global() {
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x200);
        let ifindex = 12;
        let sa6 = build_solicit_sockaddr_in6(global, ifindex);
        assert_eq!(sa6.sin6_scope_id, ifindex as u32);
        assert_eq!(sa6.sin6_addr.s6_addr, global.octets());
    }

    /// A pathological negative ifindex clamps to 0 rather than wrapping into
    /// a huge scope id via an `as u32` sign-extension.
    #[test]
    fn ndp_solicit_sockaddr_clamps_negative_ifindex() {
        let ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let sa6 = build_solicit_sockaddr_in6(ll, -1);
        assert_eq!(sa6.sin6_scope_id, 0, "negative ifindex must clamp to 0");
    }
}

#[cfg(test)]
mod warmer_tests {
    use super::*;
    use std::time::Duration;

    fn active_rg(rg_id: i32) -> Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>> {
        let now_secs = monotonic_nanos() / 1_000_000_000;
        Arc::new(EpochArcSwap::from_pointee(BTreeMap::from([(
            rg_id,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: now_secs,
                lease: HAGroupRuntime::active_lease_until(now_secs, now_secs),
            },
        )])))
    }

    fn warm_item(generation: u64, rg_id: i32) -> WarmItem {
        WarmItem {
            // Use an interface name that will not resolve so
            // trigger_kernel_arp_probe is a cheap no-op even without
            // CAP_NET_RAW; the observable effect we assert is the
            // last_probed_at insertion.
            ifindex: 999,
            hop: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
            iface_name: "xpf-test-nodev".to_string(),
            generation,
            rg_id,
        }
    }

    fn spawn_loop(
        rx: Receiver<WarmItem>,
        last_probed: Arc<Mutex<FastMap<(i32, IpAddr), u64>>>,
        warm_generation: Arc<AtomicU64>,
        rg_runtime: Arc<EpochArcSwap<BTreeMap<i32, HAGroupRuntime>>>,
        stop: Arc<AtomicBool>,
    ) -> std::thread::JoinHandle<()> {
        let dynamic_neighbors = Arc::new(super::sharded_neighbor::ShardedNeighborMap::default());
        std::thread::spawn(move || {
            neighbor_warmer_loop(
                rx,
                last_probed,
                dynamic_neighbors,
                warm_generation,
                rg_runtime,
                stop,
            )
        })
    }

    fn wait_for<F: Fn() -> bool>(pred: F) -> bool {
        for _ in 0..200 {
            if pred() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        false
    }

    #[test]
    fn warmer_processes_message_and_records_probe() {
        let (tx, rx) = mpsc::sync_channel::<WarmItem>(8);
        let last_probed = Arc::new(Mutex::new(FastMap::default()));
        let warm_generation = Arc::new(AtomicU64::new(7));
        let rg = active_rg(0);
        let stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_loop(
            rx,
            last_probed.clone(),
            warm_generation.clone(),
            rg,
            stop.clone(),
        );

        tx.try_send(warm_item(7, 0)).expect("send");
        let key = (999, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
        assert!(
            wait_for(|| last_probed.lock().unwrap().contains_key(&key)),
            "warmer must record the probed key in last_probed_at",
        );
        stop.store(true, Ordering::Relaxed);
        drop(tx);
        handle.join().expect("warmer join");
    }

    #[test]
    fn warmer_drops_stale_generation_items() {
        let (tx, rx) = mpsc::sync_channel::<WarmItem>(8);
        let last_probed = Arc::new(Mutex::new(FastMap::default()));
        let warm_generation = Arc::new(AtomicU64::new(10));
        let rg = active_rg(0);
        let stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_loop(
            rx,
            last_probed.clone(),
            warm_generation.clone(),
            rg,
            stop.clone(),
        );

        // Item tagged with an OLD generation (current is 10).
        tx.try_send(warm_item(3, 0)).expect("send stale");
        // Then a current-gen item to act as a barrier we CAN observe.
        tx.try_send(warm_item(10, 0)).expect("send current");
        let key = (999, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
        assert!(
            wait_for(|| last_probed.lock().unwrap().contains_key(&key)),
            "current-gen item must be processed",
        );
        // Exactly one insertion total (stale dropped, current recorded);
        // the per-key 5s rate-limit also coalesces, so len stays 1.
        assert_eq!(last_probed.lock().unwrap().len(), 1);
        stop.store(true, Ordering::Relaxed);
        drop(tx);
        handle.join().expect("warmer join");
    }

    #[test]
    fn warmer_skips_inactive_rg_items() {
        let (tx, rx) = mpsc::sync_channel::<WarmItem>(8);
        let last_probed = Arc::new(Mutex::new(FastMap::default()));
        let warm_generation = Arc::new(AtomicU64::new(1));
        // RG runtime has RG 0 active, but the item targets RG 5 (absent).
        let rg = active_rg(0);
        let stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_loop(
            rx,
            last_probed.clone(),
            warm_generation.clone(),
            rg,
            stop.clone(),
        );

        tx.try_send(warm_item(1, 5)).expect("send inactive-rg");
        // Give the worker time to process and discard it.
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            last_probed.lock().unwrap().is_empty(),
            "item for a non-forwarding-active RG must not be probed",
        );
        stop.store(true, Ordering::Relaxed);
        drop(tx);
        handle.join().expect("warmer join");
    }

    #[test]
    fn warmer_exits_on_disconnect() {
        let (tx, rx) = mpsc::sync_channel::<WarmItem>(8);
        let last_probed = Arc::new(Mutex::new(FastMap::default()));
        let warm_generation = Arc::new(AtomicU64::new(0));
        let rg = active_rg(0);
        let stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_loop(rx, last_probed, warm_generation, rg, stop);
        // Drop the sender WITHOUT setting stop: the recv_timeout must see
        // Disconnected and the loop must exit on its own.
        drop(tx);
        handle
            .join()
            .expect("warmer must exit cleanly on channel disconnect");
    }

    #[test]
    fn warmer_per_key_rate_limit_coalesces() {
        let (tx, rx) = mpsc::sync_channel::<WarmItem>(8);
        let last_probed = Arc::new(Mutex::new(FastMap::default()));
        let warm_generation = Arc::new(AtomicU64::new(1));
        let rg = active_rg(0);
        let stop = Arc::new(AtomicBool::new(false));
        let handle = spawn_loop(
            rx,
            last_probed.clone(),
            warm_generation.clone(),
            rg,
            stop.clone(),
        );

        // Same key sent twice within the 5s window → one recorded probe.
        tx.try_send(warm_item(1, 0)).expect("send 1");
        tx.try_send(warm_item(1, 0)).expect("send 2");
        let key = (999, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)));
        assert!(wait_for(|| last_probed.lock().unwrap().contains_key(&key)));
        // The recorded timestamp must not change on the second (rate-
        // limited) item — assert the map stays at one entry.
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(last_probed.lock().unwrap().len(), 1);
        stop.store(true, Ordering::Relaxed);
        drop(tx);
        handle.join().expect("warmer join");
    }
}

#[cfg(test)]
mod monitor_lifecycle_tests_5165 {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    fn set_rcvtimeo(fd: i32, ms: i64) {
        let tv = libc::timeval {
            tv_sec: ms / 1000,
            tv_usec: (ms % 1000) * 1000,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                core::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
    }

    /// Push one RTM_NEWNEIGH datagram into the socketpair.
    ///
    /// #6621: this uses `write(2)`, NOT `send(2)`. On a CONNECTED
    /// `SOCK_DGRAM` socket the two are equivalent — POSIX defines
    /// `write` as `send` with `flags == 0`, and a socketpair is
    /// connected by construction — but `libc::send` compiles to the
    /// `sendto` syscall, and a seccomp network-egress filter can deny
    /// `sendto` (`EPERM`) while leaving `write` and `recvfrom`
    /// permitted on that same socket. Measured in the sandbox that
    /// reported #6621: `socketpair` ok, `send` -> `-1 EPERM`,
    /// `write` -> 48 bytes delivered, `recv` -> 48 bytes read. Under
    /// `send` this helper's assert therefore fired with an opaque
    /// `n == -1` before the loop under test ever saw a byte — a
    /// permanently-red test that said nothing about the dataplane.
    /// Do NOT switch this back to `send`.
    fn write_newneigh(fd: i32, ifindex: i32, ip: IpAddr, mac: [u8; 6]) {
        let buf = build_newneigh_request(ifindex, ip, mac, libc::NUD_REACHABLE);
        let n = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        assert_eq!(
            n,
            buf.len() as isize,
            "socketpair write must deliver the whole RTM_NEWNEIGH datagram \
             (errno: {})",
            io::Error::last_os_error(),
        );
    }

    /// #5165 FAIL-ON-REVERT (post-recv re-check): the steady-state monitor loop
    /// applies a kernel neighbor event received BEFORE stop, but MUST NOT apply
    /// one received AFTER stop is signalled — a retired old-generation consumer
    /// may not mutate a map that teardown is about to clear / a fresh baseline
    /// is about to repopulate. Driven over an AF_UNIX SOCK_DGRAM socketpair so
    /// the loop runs deterministically with no real AF_NETLINK socket.
    ///
    /// Sequencing makes the post-recv re-check the gate under test: event 1 is
    /// applied and confirmed, then a 30ms settle guarantees the loop is BLOCKED
    /// in recv() (past its top-of-loop stop check); only THEN is stop set and
    /// event 2 injected to unblock recv(). Reverting the post-recv
    /// `if stop { break }` makes the loop apply event 2 -> `key2` appears -> RED.
    ///
    /// #6621: that sequencing is only a real gate if the loop actually RECEIVES
    /// event 2, so the run is now self-verifying — a long harness recv timeout
    /// keeps the loop parked in recv() across the stop, and a post-join drain
    /// asserts the datagram was consumed rather than left queued.
    #[test]
    fn steady_state_drops_batch_received_after_stop_5165() {
        let mut fds = [0i32; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair failed");
        let (write_fd, read_fd) = (fds[0], fds[1]);
        // #6621: a LONG harness receive timeout, deliberately not the
        // production 500ms. The sequence below signals stop while the loop is
        // BLOCKED in recv() so the POST-recv re-check is the gate under test.
        // If the timeout could expire in that window the loop would instead
        // exit on its TOP-of-loop check, never receive event 2, and the `key2`
        // assertion would hold VACUOUSLY — green while proving nothing. 10s is
        // far longer than the 30ms settle and costs nothing at runtime: the
        // loop returns the moment event 2 unblocks recv (or, on a revert,
        // immediately after applying it).
        set_rcvtimeo(read_fd, 10_000);

        let map = Arc::new(ShardedNeighborMap::new());
        let generation = Arc::new(AtomicU64::new(1));
        let counters = Arc::new(super::super::neighbor_resolver::ResolverCounters::default());
        let stop = Arc::new(AtomicBool::new(false));
        let manager_keys = Arc::new(Mutex::new(FastSet::default()));
        let monitored_ifindexes = Arc::new(ArcSwap::from_pointee(FastSet::from_iter([101, 202])));

        let handle = {
            let (m, g, c, s, k, i) = (
                map.clone(),
                generation.clone(),
                counters.clone(),
                stop.clone(),
                manager_keys.clone(),
                monitored_ifindexes.clone(),
            );
            std::thread::spawn(move || neigh_monitor_steady_state(read_fd, &s, &m, &g, &c, &k, &i))
        };

        let if1 = 101;
        let ip1 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1));
        let key1 = (if1, ip1);
        write_newneigh(write_fd, if1, ip1, [0x02, 0, 0, 0, 0, 1]);

        let mut applied = false;
        for _ in 0..400 {
            if map.get(&key1).is_some() {
                applied = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            applied,
            "steady-state loop must apply a pre-stop RTM_NEWNEIGH"
        );

        // The loop has processed event 1, looped back, and is now blocked in
        // recv() on the empty socket. Signal stop while it is blocked so the
        // post-recv re-check (not the top-of-loop check) governs event 2.
        std::thread::sleep(Duration::from_millis(30));
        stop.store(true, Ordering::Relaxed);

        let if2 = 202;
        let ip2 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2));
        let key2 = (if2, ip2);
        write_newneigh(write_fd, if2, ip2, [0x02, 0, 0, 0, 0, 2]);

        // The loop's recv() returns event 2, the post-recv re-check observes
        // stop, and it breaks WITHOUT applying it. join() returns once broken.
        handle.join().expect("monitor steady-state join");

        // #6621: PROVE the loop consumed event 2 before asserting on it. A
        // recv() dequeues the datagram, so a loop that reached the post-recv
        // re-check leaves the socket EMPTY (EAGAIN). A loop that exited on the
        // top-of-loop check instead never read it, and the datagram is still
        // queued — in which case `key2` being absent says nothing about the
        // re-check and this run must NOT be reported as a pass.
        let mut drained = [0u8; 128];
        // EINTR is a legitimate recv() outcome and says nothing about whether
        // the queue is empty, so retry it rather than reporting it as a
        // failure. Bounded so a pathological signal storm cannot spin here.
        let (leftover, drain_errno) = {
            let mut last = (0isize, None);
            for _ in 0..16 {
                let n = unsafe {
                    libc::recv(
                        read_fd,
                        drained.as_mut_ptr() as *mut libc::c_void,
                        drained.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                let e = std::io::Error::last_os_error().raw_os_error();
                last = (n, e);
                if !(n < 0 && e == Some(libc::EINTR)) {
                    break;
                }
            }
            last
        };
        // `leftover < 0` alone would accept ANY error as "drained" — an EBADF
        // from a future refactor would read as success. Only EAGAIN means the
        // queue is genuinely empty. (EWOULDBLOCK is not matched separately:
        // Linux defines it as the same value as EAGAIN, so a second arm is an
        // unreachable pattern; this file is Linux-only.)
        assert!(
            leftover < 0,
            "the post-stop batch must have been RECEIVED by the loop, but \
             {leftover} bytes are still queued — the loop exited on its \
             top-of-loop check, so the post-recv re-check was never exercised",
        );
        assert!(
            drain_errno == Some(libc::EAGAIN),
            "drain recv failed with errno {drain_errno:?}, not EAGAIN. The queue \
             being empty is the ONLY acceptable reason this returns <0; any other \
             error means the fd is unusable and this assertion would otherwise \
             have passed for the wrong reason",
        );

        assert!(
            map.get(&key2).is_none(),
            "a batch received AFTER stop must NOT mutate the map (post-recv re-check)",
        );
        assert!(map.get(&key1).is_some(), "the pre-stop entry must remain",);

        // Both ends are ours and the loop is joined, so close both — the
        // read end used to leak for the lifetime of the test binary.
        unsafe {
            libc::close(write_fd);
            libc::close(read_fd);
        }
    }

    /// #5165: the steady-state loop honors stop and returns promptly so it can
    /// be joined (bounded by the 500ms SO_RCVTIMEO). With no events pending it
    /// exits within the timeout window once stop is set — the property that
    /// makes `stop_inner`'s JOIN latency bounded.
    #[test]
    fn steady_state_exits_on_stop_when_idle_5165() {
        let mut fds = [0i32; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair failed");
        let (write_fd, read_fd) = (fds[0], fds[1]);
        set_rcvtimeo(read_fd, 500);

        let map = Arc::new(ShardedNeighborMap::new());
        let generation = Arc::new(AtomicU64::new(1));
        let counters = Arc::new(super::super::neighbor_resolver::ResolverCounters::default());
        let stop = Arc::new(AtomicBool::new(false));
        let manager_keys = Arc::new(Mutex::new(FastSet::default()));
        let monitored_ifindexes = Arc::new(ArcSwap::from_pointee(FastSet::default()));

        let handle = {
            let (m, g, c, s, k, i) = (
                map.clone(),
                generation.clone(),
                counters.clone(),
                stop.clone(),
                manager_keys.clone(),
                monitored_ifindexes.clone(),
            );
            std::thread::spawn(move || neigh_monitor_steady_state(read_fd, &s, &m, &g, &c, &k, &i))
        };
        // Idle (no events); set stop and confirm the loop exits within a couple
        // of recv-timeout windows.
        std::thread::sleep(Duration::from_millis(20));
        stop.store(true, Ordering::Relaxed);
        handle.join().expect("idle monitor must exit on stop");

        unsafe {
            libc::close(write_fd);
            libc::close(read_fd);
        }
    }
}
#[cfg(test)]
mod noarp_listener_10690_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    fn newneigh_body(ifindex: i32, ip: Ipv4Addr, mac: [u8; 6], state: u16) -> Vec<u8> {
        let mut body = vec![0u8; 12];
        body[0] = libc::AF_INET as u8;
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body[8..10].copy_from_slice(&state.to_ne_bytes());

        body.extend_from_slice(&8u16.to_ne_bytes());
        body.extend_from_slice(&1u16.to_ne_bytes());
        body.extend_from_slice(&ip.octets());
        body.extend_from_slice(&10u16.to_ne_bytes());
        body.extend_from_slice(&2u16.to_ne_bytes());
        body.extend_from_slice(&mac);
        body.extend_from_slice(&[0u8; 2]);
        body
    }

    #[test]
    fn noarp_neighbor_event_never_becomes_a_resolved_neighbor_10690() {
        const NUD_REACHABLE: u16 = 0x02;
        const NUD_NOARP: u16 = 0x40;
        let ip = Ipv4Addr::new(10, 0, 61, 255);
        let monitored = FastSet::from_iter([7]);
        for state in [NUD_NOARP, NUD_NOARP | NUD_REACHABLE] {
            for had_prior_row in [false, true] {
                let neighbors = Arc::new(ShardedNeighborMap::new());
                let key = (7, IpAddr::V4(ip));
                if had_prior_row {
                    neighbors.insert_if_changed(
                        key,
                        NeighborEntry {
                            mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
                        },
                    );
                }
                let effect = parse_neighbor_msg(
                    28,
                    &newneigh_body(7, ip, [0xff; 6], state),
                    &monitored,
                    &neighbors,
                );
                assert_eq!(
                    effect,
                    if had_prior_row {
                        NeighborMsgEffect::Removed
                    } else {
                        NeighborMsgEffect::None
                    },
                    "NOARP must remove, not install, the neighbor row"
                );
                assert!(
                    neighbors.get(&key).is_none(),
                    "NOARP row must not survive in dynamic resolution"
                );
            }
        }
    }

    /// #10704 fail-on-revert: the production ARP path is the kernel's
    /// RTM_NEWNEIGH monitor (the XDP shim passes ARP to the kernel). An
    /// unsolicited differing MAC must not replace a live binding; a
    /// successful userspace or kernel NUD probe still permits failover.
    #[test]
    fn unsolicited_kernel_arp_update_preserves_live_binding_10704() {
        const NUD_REACHABLE: u16 = 0x02;
        const NUD_STALE: u16 = 0x04;
        const NUD_PROBE: u16 = 0x10;
        let ip = Ipv4Addr::new(10, 0, 61, 50);
        let monitored = FastSet::from_iter([7]);
        let key = (7, IpAddr::V4(ip));
        let live_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let spoofed_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let failover_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: live_mac }));
        let epoch = neighbors.mac_change_epoch_for(&key);
        let refusals = neighbors.arp_overwrite_refusals();

        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_body(7, ip, spoofed_mac, NUD_STALE),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::None,
            "an unsolicited kernel ARP update must be refused"
        );
        assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(live_mac));
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch);
        assert_eq!(neighbors.arp_overwrite_refusals(), refusals + 1);

        // NUD_PROBE is the kernel's explicit request to revalidate this
        // neighbor. The probe notification itself cannot replace the MAC.
        // #15097: the token it mints is bound to the probed MAC (the held
        // `live_mac`), so it authorizes only a same-MAC confirmation —
        // a differing failover MAC needs a fresh locally-issued probe or
        // the FAILED/fresh-resolution cycle (pinned in the #15097 cells).
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_body(7, ip, live_mac, NUD_PROBE),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::None,
        );
        assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(live_mac));
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_body(7, ip, failover_mac, NUD_REACHABLE),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::None,
            "a MAC-bound probe token for the held MAC must not authorize \
             a differing MAC (#15097)"
        );
        assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(live_mac));
        neighbors.record_neighbor_probe(key, monotonic_nanos());
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_body(7, ip, failover_mac, NUD_REACHABLE),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::Upserted,
            "a differing MAC confirmed after a local probe must converge"
        );
        assert_eq!(
            neighbors.get(&key).map(|entry| entry.mac),
            Some(failover_mac)
        );
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch + 1);
        assert_eq!(neighbors.arp_overwrite_refusals(), refusals + 2);
    }
    /// #13661 fail-on-revert: a same-MAC NUD state refresh inside the
    /// solicitation window must NOT consume the one-shot probe token.
    /// The intermediate kernel notification needs no authorization (it
    /// changes nothing), so the token must survive for the genuine
    /// MAC move that follows; consuming it makes that move look
    /// unsolicited and blackholes the failover until the next probe.
    #[test]
    fn same_mac_nud_delay_refresh_preserves_solicitation_token_13661() {
        const NUD_REACHABLE: u16 = 0x02;
        const NUD_DELAY: u16 = 0x08;
        let ip = Ipv4Addr::new(10, 0, 61, 50);
        let monitored = FastSet::from_iter([7]);
        let key = (7, IpAddr::V4(ip));
        let live_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let failover_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: live_mac }));
        let epoch = neighbors.mac_change_epoch_for(&key);
        let refusals = neighbors.arp_overwrite_refusals();
        neighbors.record_neighbor_probe(key, monotonic_nanos());

        // Intermediate kernel state refresh carrying the SAME MAC.
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_body(7, ip, live_mac, NUD_DELAY),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::None,
            "a same-MAC NUD_DELAY refresh changes nothing"
        );
        assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(live_mac));
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch);
        assert_eq!(neighbors.arp_overwrite_refusals(), refusals);

        // The genuine MAC move inside the same window must still be
        // authorized by the surviving probe token.
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_body(7, ip, failover_mac, NUD_REACHABLE),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::Upserted,
            "the token surviving the same-MAC refresh must authorize the failover"
        );
        assert_eq!(
            neighbors.get(&key).map(|entry| entry.mac),
            Some(failover_mac)
        );
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch + 1);
        assert_eq!(
            neighbors.arp_overwrite_refusals(),
            refusals,
            "a solicited failover must not count as an unsolicited refusal"
        );
    }

    /// #15097 (A66-05) fail-on-revert — v4 cell, updated for #16505.
    /// One spoofed ARP reply the kernel accepted installs attacker
    /// MAC `A` in the KERNEL table while the dataplane refuses it and
    /// holds genuine `G`. The kernel then unicast re-probes `A` and
    /// notifies `NUD_PROBE(A)`. Pre-#15097 that minted a key-only
    /// token authorizing `A`. #15097 re-asserted `G` into the kernel
    /// — which #16505 showed overwrites a genuine move's correct
    /// kernel entry. Post-#16505: `NUD_PROBE(A)` mints nothing for
    /// `A`, starts held-MAC verification (recorded, kernel untouched),
    /// and the `REACHABLE(A)` follow-up is refused while `G` survives.
    #[test]
    fn refused_kernel_probe_mints_no_token_and_reasserts_held_mac_15097() {
        const NUD_REACHABLE: u16 = 0x02;
        const NUD_PROBE: u16 = 0x10;
        let ip = Ipv4Addr::new(10, 0, 61, 50);
        let monitored = FastSet::from_iter([7]);
        let key = (7, IpAddr::V4(ip));
        let genuine_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let attack_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: genuine_mac }));
        let epoch = neighbors.mac_change_epoch_for(&key);
        clear_refused_probe_verification(&neighbors, &key);

        let verifies: std::sync::Mutex<Vec<((i32, IpAddr), [u8; 6])>> =
            std::sync::Mutex::new(Vec::new());
        let verify = |_: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], _: u64| {
            verifies.lock().unwrap().push((k, m));
        };

        // Step 1: spoofed reply reaches the kernel; refused.
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_body(7, ip, attack_mac, NUD_REACHABLE),
                &monitored,
                &neighbors,
                &verify,
            ),
            NeighborMsgEffect::None,
            "step 1: unsolicited attacker MAC must be refused"
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(genuine_mac));
        assert_eq!(neighbors.arp_overwrite_refusals(), 1);
        assert!(verifies.lock().unwrap().is_empty());

        // Step 2: kernel re-probes A; verification of G starts, NO
        // kernel REPLACE (the recorder IS the verify seam — production
        // handle_refused_probe never calls add_kernel_neighbor).
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_body(7, ip, attack_mac, NUD_PROBE),
                &monitored,
                &neighbors,
                &verify,
            ),
            NeighborMsgEffect::None,
            "step 2: the refused-MAC probe notification itself changes nothing"
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(genuine_mac));
        assert_eq!(
            *verifies.lock().unwrap(),
            vec![(key, genuine_mac)],
            "step 2: held-MAC verification must start for G, not a kernel re-assert"
        );
        assert!(
            !neighbors.peek_arp_reply_solicited_for_mac(&key, Some(attack_mac), monotonic_nanos()),
            "step 2: no token may authorize the refused MAC"
        );

        // Step 3: attacker answers its own probe; refused, G survives.
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_body(7, ip, attack_mac, NUD_REACHABLE),
                &monitored,
                &neighbors,
                &verify,
            ),
            NeighborMsgEffect::None,
            "step 3: the probe-of-refused-MAC answer must not authorize A"
        );
        assert_eq!(
            neighbors.get(&key).map(|e| e.mac),
            Some(genuine_mac),
            "step 3: the dataplane must keep G"
        );
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch);
        assert_eq!(neighbors.arp_overwrite_refusals(), 3);
        assert!(
            !neighbors.peek_arp_reply_solicited_for_mac(&key, Some(attack_mac), monotonic_nanos()),
            "the refused MAC must stay unauthorized"
        );
        clear_refused_probe_verification(&neighbors, &key);
    }

    /// #16505 / #19231 acceptance cell (v4): genuine MAC move. Dataplane
    /// holds old `G`; kernel already holds correct new `G2` (GARP) and
    /// probes it: STALE(G2) refused, PROBE(G2) starts verification of `G`
    /// WITHOUT touching the kernel and solicits `G` directly, `G` stays
    /// silent, and after the verification window the held binding is
    /// dropped so the following REACHABLE(G2) first-learns. With a
    /// key-only local probe token present, PROBE(G2) must NOT erase it,
    /// and the REACHABLE(G2) converges directly through it.
    #[test]
    fn genuine_move_converges_without_kernel_reassert_16505() {
        const NUD_REACHABLE: u16 = 0x02;
        const NUD_STALE: u16 = 0x04;
        const NUD_PROBE: u16 = 0x10;
        let ip = Ipv4Addr::new(10, 0, 61, 51);
        let monitored = FastSet::from_iter([7]);
        let key = (7, IpAddr::V4(ip));
        let old_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let new_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];

        // Production-shaped verify with deterministic wire solicitation
        // recorder (avoids real AF_PACKET on non-existent ifindex 7 while
        // proving `old_mac` is actually solicited on the wire).
        let solicited: std::sync::Mutex<Vec<(i32, IpAddr, [u8; 6])>> =
            std::sync::Mutex::new(Vec::new());
        let solicit = |ifx: i32, target: IpAddr, mac: [u8; 6]| -> bool {
            solicited.lock().unwrap().push((ifx, target, mac));
            true
        };
        let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], now: u64| {
            handle_refused_probe_with_solicit(map, k, m, now, false, &solicit);
        };

        // Phase 1: no key-only token. STALE(G2) refused, PROBE(G2)
        // verifies G (kernel untouched — no re-assert seam exists),
        // REACHABLE(G2) still refused while G is held.
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: old_mac }));
        let t0 = 10_000_000_000u64;
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_body(7, ip, new_mac, NUD_STALE),
                &monitored,
                &neighbors,
                &verify,
                t0,
            ),
            NeighborMsgEffect::None,
            "STALE(G2) differing-MAC update must be refused while G is held"
        );
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_body(7, ip, new_mac, NUD_PROBE),
                &monitored,
                &neighbors,
                &verify,
                t0 + 1_000_000,
            ),
            NeighborMsgEffect::None,
        );
        assert_eq!(
            neighbors.get(&key).map(|e| e.mac),
            Some(old_mac),
            "G held during verification"
        );
        assert!(refused_probe_verification_pending(
            &neighbors, &key, old_mac
        ));
        assert_eq!(
            *solicited.lock().unwrap(),
            vec![(7, IpAddr::V4(ip), old_mac)],
            "held-MAC verification must solicit G directly"
        );
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_body(7, ip, new_mac, NUD_REACHABLE),
                &monitored,
                &neighbors,
                &verify,
                t0 + 2_000_000,
            ),
            NeighborMsgEffect::None,
            "REACHABLE(G2) must stay refused until G is verified dead or a local probe solicits it"
        );
        // G was solicited and never answers: after the window, the next
        // refused probe drops G, and fresh REACHABLE(G2) first-learns.
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_body(7, ip, new_mac, NUD_PROBE),
                &monitored,
                &neighbors,
                &verify,
                t0 + 1_000_000 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1,
            ),
            NeighborMsgEffect::Removed,
            "after G stays silent past the window following solicitation, G must drop"
        );
        assert!(neighbors.get(&key).is_none());
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_body(7, ip, new_mac, NUD_REACHABLE),
                &monitored,
                &neighbors,
                &verify,
                t0 + 1_000_000 + REFUSED_PROBE_VERIFY_WINDOW_NS + 2,
            ),
            NeighborMsgEffect::Upserted,
            "after G is dropped, REACHABLE(G2) must first-learn (genuine move converges)"
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(new_mac));
        clear_refused_probe_verification(&neighbors, &key);

        // Phase 2: key-only local-probe token survives PROBE(G2) and
        // REACHABLE(G2) converges directly (positive control twin).
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: old_mac }));
        neighbors.record_neighbor_probe(key, t0);
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_body(7, ip, new_mac, NUD_PROBE),
                &monitored,
                &neighbors,
                &verify,
                t0 + 1,
            ),
            NeighborMsgEffect::Upserted,
            "key-only token must authorize G2 on the PROBE(G2) event itself"
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(new_mac));
        clear_refused_probe_verification(&neighbors, &key);
    }

    /// #16505 / #19231: verification decision — window, solicitation gate,
    /// per-MAC restart, and per-key isolation.
    #[test]
    fn refused_probe_verification_window_16505() {
        let neighbors = ShardedNeighborMap::new();
        let key = (16505, IpAddr::V4(Ipv4Addr::new(10, 165, 5, 1)));
        let other = (16505, IpAddr::V4(Ipv4Addr::new(10, 165, 5, 2)));
        let g = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let g2 = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
        let t0 = 1_000_000_000_000u64;
        assert_eq!(
            refused_probe_action(&neighbors, key, g, t0),
            RefusedProbeAction::VerifyStarted
        );
        // Mark the wire solicitation transmitted so DropHeld is permitted
        // once the silence window elapses (#19231).
        neighbors.mark_refused_probe_solicited(&key, g, t0);
        assert_eq!(
            refused_probe_action(&neighbors, key, g, t0 + 1),
            RefusedProbeAction::VerifyPending
        );
        assert_eq!(
            refused_probe_action(&neighbors, key, g, t0 + REFUSED_PROBE_VERIFY_WINDOW_NS - 1),
            RefusedProbeAction::VerifyPending,
        );
        assert_eq!(
            refused_probe_action(&neighbors, key, g, t0 + REFUSED_PROBE_VERIFY_WINDOW_NS),
            RefusedProbeAction::DropHeld,
            "unanswered solicited held MAC must be droppable at the window boundary"
        );
        // Caller clears the verification entry only after atomic drop succeeds (#19231).
        clear_refused_probe_verification(&neighbors, &key);
        // After a drop, a fresh refused probe starts a new verification.
        assert_eq!(
            refused_probe_action(&neighbors, key, g, t0),
            RefusedProbeAction::VerifyStarted
        );
        // A different held MAC restarts verification for that MAC.
        assert_eq!(
            refused_probe_action(&neighbors, key, g2, t0 + 1),
            RefusedProbeAction::VerifyRestarted
        );
        assert!(refused_probe_verification_pending(&neighbors, &key, g2));
        // Per-key isolation.
        assert_eq!(
            refused_probe_action(&neighbors, other, g, t0),
            RefusedProbeAction::VerifyStarted
        );
        clear_refused_probe_verification(&neighbors, &key);
        clear_refused_probe_verification(&neighbors, &other);
        assert!(!refused_probe_verification_pending(&neighbors, &key, g2));
    }

    /// #15097 positive controls (updated #16505): kernel probe of the
    /// held MAC + local-probe convergence, and FAILED recovery.
    #[test]
    fn held_mac_probe_still_converges_and_failed_recovers_15097() {
        const NUD_REACHABLE: u16 = 0x02;
        const NUD_PROBE: u16 = 0x10;
        const NUD_FAILED: u16 = 0x20;
        let ip = Ipv4Addr::new(10, 0, 61, 50);
        let monitored = FastSet::from_iter([7]);
        let key = (7, IpAddr::V4(ip));
        let genuine_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let failover_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
        let noop_verify = |_: &ShardedNeighborMap, _: (i32, IpAddr), _: [u8; 6], _: u64| {};

        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: genuine_mac }));
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_body(7, ip, genuine_mac, NUD_PROBE),
                &monitored,
                &neighbors,
                &noop_verify,
            ),
            NeighborMsgEffect::None,
        );
        assert!(neighbors.peek_arp_reply_solicited_for_mac(
            &key,
            Some(genuine_mac),
            monotonic_nanos()
        ));
        assert!(!neighbors.peek_arp_reply_solicited_for_mac(
            &key,
            Some(failover_mac),
            monotonic_nanos()
        ));
        neighbors.record_neighbor_probe(key, monotonic_nanos());
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_body(7, ip, failover_mac, NUD_REACHABLE),
                &monitored,
                &neighbors,
                &noop_verify,
            ),
            NeighborMsgEffect::Upserted,
            "a locally-probed genuine MAC move must still converge"
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(failover_mac));

        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: genuine_mac }));
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_body(7, ip, genuine_mac, NUD_FAILED),
                &monitored,
                &neighbors,
                &noop_verify,
            ),
            NeighborMsgEffect::Removed,
            "NUD_FAILED for the held MAC must still remove the held binding"
        );
        assert!(neighbors.get(&key).is_none());
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_body(7, ip, failover_mac, NUD_REACHABLE),
                &monitored,
                &neighbors,
                &noop_verify,
            ),
            NeighborMsgEffect::Upserted,
            "fresh resolution after FAILED must first-learn the new MAC"
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(failover_mac));
        clear_refused_probe_verification(&neighbors, &key);
    }
}
#[cfg(test)]
mod monitored_neighbor_import_tests_11457 {
    use super::*;

    fn parse_state(neighbors: &Arc<ShardedNeighborMap>, ifindex: i32, ip: Ipv4Addr, state: u16) {
        let message = build_newneigh_request(
            ifindex,
            IpAddr::V4(ip),
            [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            state,
        );
        let monitored = FastSet::from_iter([2]);
        parse_neighbor_msg(28, &message[16..], &monitored, neighbors);
    }

    #[test]
    fn unmonitored_ifindex_reachable_leaves_map_unchanged_11457() {
        let neighbors = Arc::new(ShardedNeighborMap::new());
        let existing_ip = Ipv4Addr::new(192, 0, 2, 1);
        let existing_key = (1, IpAddr::V4(existing_ip));
        let existing_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 1];
        neighbors.insert_if_changed(existing_key, NeighborEntry { mac: existing_mac });
        let rejected_ip = Ipv4Addr::new(192, 0, 2, 99);
        parse_state(&neighbors, 99, rejected_ip, libc::NUD_REACHABLE);
        assert_eq!(
            neighbors.get(&existing_key).map(|entry| entry.mac),
            Some(existing_mac),
            "unmonitored event must leave the existing map entry unchanged",
        );
        assert!(
            neighbors.get(&(99, IpAddr::V4(rejected_ip))).is_none(),
            "unmonitored ifindex must not be imported",
        );
    }

    #[test]
    fn monitored_ifindex_state_none_leaves_map_unchanged_11457() {
        let neighbors = Arc::new(ShardedNeighborMap::new());
        let existing_ip = Ipv4Addr::new(192, 0, 2, 1);
        let existing_key = (1, IpAddr::V4(existing_ip));
        let existing_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 1];
        neighbors.insert_if_changed(existing_key, NeighborEntry { mac: existing_mac });
        let rejected_ip = Ipv4Addr::new(192, 0, 2, 2);
        parse_state(&neighbors, 2, rejected_ip, 0);
        assert_eq!(
            neighbors.get(&existing_key).map(|entry| entry.mac),
            Some(existing_mac),
            "NUD_NONE must leave the existing map entry unchanged",
        );
        assert!(
            neighbors.get(&(2, IpAddr::V4(rejected_ip))).is_none(),
            "NUD_NONE must not be imported",
        );
    }

    #[test]
    fn monitored_ifindex_reachable_imports_11457() {
        let neighbors = Arc::new(ShardedNeighborMap::new());
        let ip = Ipv4Addr::new(192, 0, 2, 2);
        parse_state(&neighbors, 2, ip, libc::NUD_REACHABLE);
        assert_eq!(
            neighbors.get(&(2, IpAddr::V4(ip))).map(|entry| entry.mac),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
        );
    }

    #[test]
    fn monitored_ifindex_stale_imports_11457() {
        let neighbors = Arc::new(ShardedNeighborMap::new());
        let ip = Ipv4Addr::new(192, 0, 2, 2);
        parse_state(&neighbors, 2, ip, libc::NUD_STALE);
        assert_eq!(
            neighbors.get(&(2, IpAddr::V4(ip))).map(|entry| entry.mac),
            Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
        );
    }
}

#[cfg(test)]
mod neighbor_lease_promotion_15769_tests {
    use super::*;
    use libc::{NUD_PERMANENT, NUD_REACHABLE, NUD_STALE};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn newneigh_body(ifindex: i32, ip: Ipv4Addr, mac: [u8; 6], state: u16) -> Vec<u8> {
        let mut body = vec![0u8; 12];
        body[0] = libc::AF_INET as u8;
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body[8..10].copy_from_slice(&state.to_ne_bytes());
        body.extend_from_slice(&8u16.to_ne_bytes());
        body.extend_from_slice(&1u16.to_ne_bytes());
        body.extend_from_slice(&ip.octets());
        body.extend_from_slice(&10u16.to_ne_bytes());
        body.extend_from_slice(&2u16.to_ne_bytes());
        body.extend_from_slice(&mac);
        body.extend_from_slice(&[0u8; 2]);
        body
    }

    fn newneigh_v6_body(ifindex: i32, ip: Ipv6Addr, mac: [u8; 6], state: u16) -> Vec<u8> {
        let mut body = vec![0u8; 12];
        body[0] = libc::AF_INET6 as u8;
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body[8..10].copy_from_slice(&state.to_ne_bytes());
        body.extend_from_slice(&20u16.to_ne_bytes());
        body.extend_from_slice(&1u16.to_ne_bytes());
        body.extend_from_slice(&ip.octets());
        body.extend_from_slice(&10u16.to_ne_bytes());
        body.extend_from_slice(&2u16.to_ne_bytes());
        body.extend_from_slice(&mac);
        body.extend_from_slice(&[0u8; 2]);
        body
    }

    fn age_all(map: &ShardedNeighborMap, now_ns: u64) -> usize {
        map.age_rx_learned_neighbors(
            now_ns,
            crate::afxdp::sharded_neighbor::RX_LEARNED_NEIGHBOR_MAX_AGE_NS,
            &FastSet::default(),
        )
    }

    fn leased_expiry(learn_ns: u64) -> u64 {
        learn_ns
            + crate::afxdp::sharded_neighbor::RX_LEARNED_NEIGHBOR_MAX_AGE_NS
            + crate::afxdp::sharded_neighbor::RX_LEARNED_NEIGHBOR_COALESCE_GRACE_NS
    }

    /// #15769 fail-on-revert (self-promotion half): an unsolicited XSK
    /// learn installs `NUD_STALE` into the kernel via
    /// `add_kernel_neighbor`; the monitor (bound to RTNLGRP_NEIGH)
    /// receives that install back as an RTM_NEWNEIGH notification.
    /// Pre-fix, the echoed STALE same-MAC event ran
    /// `mark_kernel_backed_if_same` and cleared the RX lease, so the
    /// unsolicited learn became permanent. It must stay leased and age
    /// out, while a state proving independent kernel reachability
    /// (REACHABLE) still promotes. IPv4 and IPv6 arms.
    #[test]
    fn stale_echo_does_not_promote_xsk_learn_but_reachable_does_15769() {
        let monitored = FastSet::from_iter([7]);
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x42];

        // IPv4: unsolicited XSK ARP learn at t=100, echoed as STALE.
        let ip4 = Ipv4Addr::new(10, 0, 157, 1);
        let key4 = (7, IpAddr::V4(ip4));
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert_eq!(
            neighbors.insert_arp_reply_if_solicited_allows_at(
                key4,
                NeighborEntry { mac },
                false,
                100,
            ),
            Some(true)
        );
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_body(7, ip4, mac, NUD_STALE),
                &monitored,
                &neighbors
            ),
            NeighborMsgEffect::None,
            "the STALE echo itself is a same-MAC no-change"
        );
        assert_eq!(
            age_all(&neighbors, leased_expiry(100)),
            1,
            "a self-installed NUD_STALE echo must not clear the XSK lease"
        );
        assert!(neighbors.get(&key4).is_none());

        // IPv4 positive control: REACHABLE is independent confirmation.
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert_eq!(
            neighbors.insert_arp_reply_if_solicited_allows_at(
                key4,
                NeighborEntry { mac },
                false,
                100,
            ),
            Some(true)
        );
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_body(7, ip4, mac, NUD_REACHABLE),
                &monitored,
                &neighbors
            ),
            NeighborMsgEffect::None,
        );
        assert_eq!(age_all(&neighbors, leased_expiry(100)), 0);
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(mac));

        // IPv6: unsolicited XSK NA learn at t=100, echoed as STALE.
        let ip6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x42);
        let key6 = (7, IpAddr::V6(ip6));
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert_eq!(
            neighbors.insert_ndp_na_if_override_allows_at(
                key6,
                NeighborEntry { mac },
                true,
                false,
                None,
                100,
            ),
            Some(true)
        );
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(7, ip6, mac, NUD_STALE),
                &monitored,
                &neighbors
            ),
            NeighborMsgEffect::None,
        );
        assert_eq!(
            age_all(&neighbors, leased_expiry(100)),
            1,
            "a self-installed NUD_STALE echo must not clear the XSK NA lease"
        );
        assert!(neighbors.get(&key6).is_none());

        // IPv6 positive control: PERMANENT promotes.
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert_eq!(
            neighbors.insert_ndp_na_if_override_allows_at(
                key6,
                NeighborEntry { mac },
                true,
                false,
                None,
                100,
            ),
            Some(true)
        );
        parse_neighbor_msg(
            28,
            &newneigh_v6_body(7, ip6, mac, NUD_PERMANENT),
            &monitored,
            &neighbors,
        );
        assert_eq!(age_all(&neighbors, leased_expiry(100)), 0);
        assert_eq!(neighbors.get(&key6).map(|e| e.mac), Some(mac));
    }

    /// #15769: a kernel-originated STALE first-learn (no prior leased
    /// entry — e.g. a fresh dump/re-dump row) is kernel-backed at birth:
    /// it must NOT acquire an RX lease, or quiet genuine neighbors would
    /// age out. Pins that the STALE gate only suppresses promotion of
    /// an already-leased entry, not the kernel first-insert itself.
    #[test]
    fn kernel_stale_first_learn_stays_kernel_backed_15769() {
        let monitored = FastSet::from_iter([7]);
        let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x43];
        let now = monotonic_nanos();
        let ip4 = Ipv4Addr::new(10, 0, 157, 2);
        let key4 = (7, IpAddr::V4(ip4));
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_body(7, ip4, mac, NUD_STALE),
                &monitored,
                &neighbors
            ),
            NeighborMsgEffect::Upserted,
        );
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(mac));
        assert_eq!(
            age_all(&neighbors, leased_expiry(now)),
            0,
            "a kernel-originated STALE first-learn must not age out"
        );
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(mac));
    }
}

#[cfg(test)]
mod kernel_neighbor_v6_unsolicited_13660_tests {
    use super::*;
    use std::net::Ipv6Addr;

    /// Build the ndmsg body `parse_neighbor_msg` consumes for an IPv6
    /// RTM_NEWNEIGH notification (same shape as the v4
    /// `newneigh_body`; `build_newneigh_request` for v6 encodes an
    /// OR'd NUD state, so state/flags combinations need this builder).
    /// `flags` is the ndm_flags byte (body[10]); attr order follows the
    /// kernel: NDA_DST first, then NDA_LLADDR.
    fn newneigh_v6_body(
        ifindex: i32,
        ip: Ipv6Addr,
        mac: Option<[u8; 6]>,
        state: u16,
        flags: u8,
    ) -> Vec<u8> {
        let mut body = vec![0u8; 12];
        body[0] = libc::AF_INET6 as u8;
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body[8..10].copy_from_slice(&state.to_ne_bytes());
        body[10] = flags;
        body.extend_from_slice(&20u16.to_ne_bytes());
        body.extend_from_slice(&1u16.to_ne_bytes());
        body.extend_from_slice(&ip.octets());
        if let Some(mac) = mac {
            body.extend_from_slice(&10u16.to_ne_bytes());
            body.extend_from_slice(&2u16.to_ne_bytes());
            body.extend_from_slice(&mac);
            body.extend_from_slice(&[0u8; 2]);
        }
        body
    }

    const IFINDEX: i32 = 7;
    const LIVE_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    const ATTACK_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    const FAILOVER_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];

    fn v6_target() -> (IpAddr, Ipv6Addr) {
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x50);
        (IpAddr::V6(ip), ip)
    }

    fn seeded() -> (Arc<ShardedNeighborMap>, (i32, IpAddr), Ipv6Addr) {
        let (ip, ip6) = v6_target();
        let neighbors = Arc::new(ShardedNeighborMap::new());
        let key = (IFINDEX, ip);
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: LIVE_MAC }));
        (neighbors, key, ip6)
    }

    fn monitored_ifindexes() -> FastSet<i32> {
        FastSet::from_iter([IFINDEX])
    }

    /// #13660 (D9-01): the IPv6 RTM_NEWNEIGH monitor arm bypassed the
    /// #10704 (ARP) / #11069 (direct XSK NA) solicitation gates — any
    /// usable-state kernel event rewrote the dataplane's IPv6 binding
    /// via the unconditional `insert_if_changed`, so an unsolicited NA
    /// accepted by the kernel (spoofed NA processed by the kernel NDP
    /// stack) rewrote the gateway's MAC despite the direct-packet path
    /// being gated. On a live binding an unsolicited differing MAC must
    /// be refused exactly as the twin arms refuse it; a probe-solicited
    /// or NUD_PROBE-authorized update must still converge failover.
    /// RED on pristine master: the unsolicited arms return `Upserted`
    /// and rewrite the map.
    #[test]
    fn unsolicited_kernel_ipv6_update_preserves_live_binding_13660() {
        const NUD_REACHABLE: u16 = 0x02;
        const NUD_STALE: u16 = 0x04;
        const NUD_PROBE: u16 = 0x10;
        const NUD_PERMANENT: u16 = 0x80;
        const NTF_ROUTER: u8 = 0x80;
        let monitored = monitored_ifindexes();

        // Attack wave: an unsolicited differing MAC under every usable
        // NUD state the kernel reports must never displace the live
        // binding, bump its epoch, or report an effect.
        for state in [NUD_REACHABLE, NUD_STALE] {
            let (neighbors, key, ip6) = seeded();
            let epoch = neighbors.mac_change_epoch_for(&key);
            assert_eq!(
                parse_neighbor_msg(
                    28,
                    &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), state, 0),
                    &monitored,
                    &neighbors,
                ),
                NeighborMsgEffect::None,
                "unsolicited v6 kernel update (state {state:#04x}) must be refused"
            );
            // Kernel-side flags the attacker can also observe (NTF_ROUTER
            // is a role flag, not solicitation evidence) must not bypass.
            assert_eq!(
                parse_neighbor_msg(
                    28,
                    &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), state, NTF_ROUTER),
                    &monitored,
                    &neighbors,
                ),
                NeighborMsgEffect::None,
                "NTF_ROUTER must not authorize a v6 replacement (state {state:#04x})"
            );
            assert_eq!(
                neighbors.get(&key).map(|entry| entry.mac),
                Some(LIVE_MAC),
                "live v6 binding must survive the unsolicited wave (state {state:#04x})"
            );
            assert_eq!(neighbors.mac_change_epoch_for(&key), epoch);
            assert_eq!(
                neighbors.na_unsolicited_override_refusals(),
                2,
                "each refused v6 replacement is counted once (state {state:#04x})"
            );
        }

        // Duplicate unsolicited repeats never accumulate authorization.
        let (neighbors, key, ip6) = seeded();
        for _ in 0..3 {
            assert_eq!(
                parse_neighbor_msg(
                    28,
                    &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_REACHABLE, 0),
                    &monitored,
                    &neighbors,
                ),
                NeighborMsgEffect::None,
            );
        }
        assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(LIVE_MAC));
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 3);

        // Same-MAC refresh needs no solicitation and is a no-change.
        let (neighbors, key, ip6) = seeded();
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(LIVE_MAC), NUD_STALE, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::None,
            "same-MAC refresh is a no-change, not an upsert"
        );
        assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(LIVE_MAC));
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 0);

        // First sighting (no live binding) admits: gate narrows
        // replacement only, exactly like the twin arms.
        {
            let (ip, ip6) = v6_target();
            let neighbors = Arc::new(ShardedNeighborMap::new());
            let key = (IFINDEX, ip);
            assert_eq!(
                parse_neighbor_msg(
                    28,
                    &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_REACHABLE, 0),
                    &monitored,
                    &neighbors,
                ),
                NeighborMsgEffect::Upserted,
                "a first v6 binding must admit (no live entry to protect)"
            );
            assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(ATTACK_MAC));
            assert_eq!(neighbors.na_unsolicited_override_refusals(), 0);
        }

        // #15097: a kernel NUD_PROBE of the held MAC mints a token bound
        // to that MAC only — it no longer authorizes a differing MAC.
        // Genuine convergence runs through a local probe (next block) or
        // FAILED + fresh resolution.
        let (neighbors, key, ip6) = seeded();
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(LIVE_MAC), NUD_PROBE, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::None,
            "the NUD_PROBE notification itself must not replace the MAC"
        );
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(FAILOVER_MAC), NUD_REACHABLE, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::None,
            "a MAC-bound probe token for the held MAC must not authorize \
             a differing MAC (#15097)"
        );
        assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(LIVE_MAC));
        neighbors.record_neighbor_probe(key, monotonic_nanos());
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(FAILOVER_MAC), NUD_REACHABLE, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::Upserted,
            "a differing MAC confirmed after a local probe must converge"
        );
        assert_eq!(
            neighbors.get(&key).map(|entry| entry.mac),
            Some(FAILOVER_MAC)
        );

        // A recent local probe (warmer/resolver/dispatch) authorizes
        // exactly one replacement, mirroring the ARP one-shot rule.
        let (neighbors, key, ip6) = seeded();
        neighbors.record_neighbor_probe(key, monotonic_nanos());
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(FAILOVER_MAC), NUD_REACHABLE, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::Upserted,
            "a probe-solicited v6 update must converge failover"
        );
        assert_eq!(
            neighbors.get(&key).map(|entry| entry.mac),
            Some(FAILOVER_MAC)
        );
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_REACHABLE, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::None,
            "one probe must not authorize a second, attacker replacement"
        );
        assert_eq!(
            neighbors.get(&key).map(|entry| entry.mac),
            Some(FAILOVER_MAC)
        );
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 1);

        // Expired solicitation evidence (older than the 5s window)
        // authorizes nothing, on a fresh map so no live evidence
        // intervenes.
        {
            let (ip, ip6) = v6_target();
            let neighbors = Arc::new(ShardedNeighborMap::new());
            let key = (IFINDEX, ip);
            neighbors.insert_if_changed(key, NeighborEntry { mac: LIVE_MAC });
            let now_ns = monotonic_nanos();
            // Backdate the evidence well past the window; entries are
            // keyed by insertion and `take` compares against now.
            neighbors.record_neighbor_probe(
                key,
                now_ns.saturating_sub(crate::afxdp::sharded_neighbor::ARP_SOLICITED_WINDOW_NS + 1),
            );
            assert_eq!(
                parse_neighbor_msg(
                    28,
                    &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_REACHABLE, 0),
                    &monitored,
                    &neighbors,
                ),
                NeighborMsgEffect::None,
                "expired solicitation must not authorize a v6 replacement"
            );
            assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(LIVE_MAC));
        }

        // Authoritative NUD_PERMANENT entries replace (v4 arm parity).
        let (neighbors, key, ip6) = seeded();
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(FAILOVER_MAC), NUD_PERMANENT, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::Upserted,
            "an authoritative NUD_PERMANENT entry must replace"
        );
        assert_eq!(
            neighbors.get(&key).map(|entry| entry.mac),
            Some(FAILOVER_MAC)
        );

        // Unusable-state removal and DELNEIGH stay ungated for the held MAC
        // (matching lladdr or non-diverged lladdr-less FAILED/DELNEIGH).
        // #19231: a NUD_FAILED carrying a differing refused MAC must NOT
        // silently delete the held binding (pinned in the #19231 cells).
        let (neighbors, key, ip6) = seeded();
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(LIVE_MAC), 0x20, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::Removed,
            "NUD_FAILED for the held MAC must still remove the binding"
        );
        assert!(neighbors.get(&key).is_none());
        let (neighbors, key, ip6) = seeded();
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, None, 0x20, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::Removed,
            "non-diverged lladdr-less NUD_FAILED must still remove the binding"
        );
        assert!(neighbors.get(&key).is_none());
        let (neighbors, key, ip6) = seeded();
        assert_eq!(
            parse_neighbor_msg(
                29,
                &newneigh_v6_body(IFINDEX, ip6, None, 0, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::Removed,
            "non-diverged RTM_DELNEIGH must still remove the binding"
        );
        assert!(neighbors.get(&key).is_none());

        // Malformed / unusable payloads neither panic nor admit.
        let (neighbors, key, ip6) = seeded();
        for body in [
            vec![0u8; 4],
            newneigh_v6_body(IFINDEX, ip6, None, NUD_REACHABLE, 0),
            newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), 0, 0),
        ] {
            assert_eq!(
                parse_neighbor_msg(28, &body, &monitored, &neighbors),
                NeighborMsgEffect::None,
            );
        }
        assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(LIVE_MAC));
    }
    /// #13898 fail-on-revert: a same-MAC NUD state refresh inside the
    /// solicitation window must NOT consume the one-shot probe token,
    /// mirroring the IPv4 #13661 fix. The intermediate kernel
    /// notification needs no authorization (it changes nothing), so
    /// the token must survive for the genuine MAC move that follows;
    /// consuming it makes that move look unsolicited and blackholes
    /// the IPv6 failover until the next probe.
    #[test]
    fn same_mac_nud_delay_refresh_preserves_solicitation_token_13898() {
        const NUD_REACHABLE: u16 = 0x02;
        const NUD_DELAY: u16 = 0x08;
        let monitored = monitored_ifindexes();
        let (neighbors, key, ip6) = seeded();
        let epoch = neighbors.mac_change_epoch_for(&key);
        let refusals = neighbors.na_unsolicited_override_refusals();
        neighbors.record_neighbor_probe(key, monotonic_nanos());

        // Intermediate kernel state refresh carrying the SAME MAC.
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(LIVE_MAC), NUD_DELAY, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::None,
            "a same-MAC NUD_DELAY refresh changes nothing"
        );
        assert_eq!(neighbors.get(&key).map(|entry| entry.mac), Some(LIVE_MAC));
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch);
        assert_eq!(neighbors.na_unsolicited_override_refusals(), refusals);

        // The genuine MAC move inside the same window must still be
        // authorized by the surviving probe token.
        assert_eq!(
            parse_neighbor_msg(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(FAILOVER_MAC), NUD_REACHABLE, 0),
                &monitored,
                &neighbors,
            ),
            NeighborMsgEffect::Upserted,
            "the token surviving the same-MAC refresh must authorize the failover"
        );
        assert_eq!(
            neighbors.get(&key).map(|entry| entry.mac),
            Some(FAILOVER_MAC)
        );
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch + 1);
        assert_eq!(
            neighbors.na_unsolicited_override_refusals(),
            refusals,
            "a solicited failover must not count as an unsolicited refusal"
        );
    }

    /// #15097 (A66-05) fail-on-revert — v6 cell, twin of the v4 cell,
    /// updated for #16505. One spoofed NA the kernel accepted installs
    /// attacker MAC `A` in the KERNEL table while the dataplane holds
    /// genuine `G`; the kernel's probe of `A` must mint no token for
    /// `A`, must start held-MAC verification (NOT a kernel re-assert),
    /// and the attacker's `REACHABLE(A)` must be refused.
    #[test]
    fn refused_kernel_probe_mints_no_token_and_reasserts_held_mac_v6_15097() {
        const NUD_REACHABLE: u16 = 0x02;
        const NUD_PROBE: u16 = 0x10;
        let monitored = monitored_ifindexes();
        let (neighbors, key, ip6) = seeded();
        let epoch = neighbors.mac_change_epoch_for(&key);
        clear_refused_probe_verification(&neighbors, &key);
        let verifies: std::sync::Mutex<Vec<((i32, IpAddr), [u8; 6])>> =
            std::sync::Mutex::new(Vec::new());
        let verify = |_: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], _: u64| {
            verifies.lock().unwrap().push((k, m));
        };

        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_REACHABLE, 0),
                &monitored,
                &neighbors,
                &verify,
            ),
            NeighborMsgEffect::None,
            "step 1: unsolicited attacker NA must be refused"
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(LIVE_MAC));
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 1);

        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_PROBE, 0),
                &monitored,
                &neighbors,
                &verify,
            ),
            NeighborMsgEffect::None,
            "step 2: the refused-MAC probe notification itself changes nothing"
        );
        assert_eq!(
            *verifies.lock().unwrap(),
            vec![(key, LIVE_MAC), (key, LIVE_MAC)],
            "step 1 (#20079 refused REACHABLE) and step 2 (refused PROBE) must both verify G, never mint a token for A"
        );
        assert!(!neighbors.peek_arp_reply_solicited_for_mac(
            &key,
            Some(ATTACK_MAC),
            monotonic_nanos()
        ));

        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_REACHABLE, 0),
                &monitored,
                &neighbors,
                &verify,
            ),
            NeighborMsgEffect::None,
            "step 3: the probe-of-refused-MAC answer must not authorize A"
        );
        assert_eq!(
            neighbors.get(&key).map(|e| e.mac),
            Some(LIVE_MAC),
            "step 3: the dataplane must keep G"
        );
        assert_eq!(neighbors.mac_change_epoch_for(&key), epoch);
        assert_eq!(neighbors.na_unsolicited_override_refusals(), 3);
        clear_refused_probe_verification(&neighbors, &key);
    }

    /// #16505 acceptance cell (v6 twin): genuine move STALE(G2) →
    /// PROBE(G2) → REACHABLE(G2) with key-only token converges to G2;
    /// without it, G is held during verification.
    #[test]
    fn genuine_move_converges_without_kernel_reassert_v6_16505() {
        const NUD_REACHABLE: u16 = 0x02;
        const NUD_STALE: u16 = 0x04;
        const NUD_PROBE: u16 = 0x10;
        let monitored = monitored_ifindexes();
        let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], now: u64| {
            handle_refused_probe_with_solicit(map, k, m, now, false, &|_, _, _| true);
        };
        // With key-only token: converges on PROBE(G2).
        let (neighbors, key, ip6) = seeded();
        clear_refused_probe_verification(&neighbors, &key);
        neighbors.record_neighbor_probe(key, monotonic_nanos());
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(FAILOVER_MAC), NUD_PROBE, 0),
                &monitored,
                &neighbors,
                &verify,
            ),
            NeighborMsgEffect::Upserted,
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(FAILOVER_MAC));
        clear_refused_probe_verification(&neighbors, &key);
        // Without: STALE+PROBE hold G, verification pending.
        let (neighbors, key, ip6) = seeded();
        clear_refused_probe_verification(&neighbors, &key);
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(FAILOVER_MAC), NUD_STALE, 0),
                &monitored,
                &neighbors,
                &verify,
            ),
            NeighborMsgEffect::None,
        );
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(FAILOVER_MAC), NUD_PROBE, 0),
                &monitored,
                &neighbors,
                &verify,
            ),
            NeighborMsgEffect::None,
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(LIVE_MAC));
        assert!(refused_probe_verification_pending(
            &neighbors, &key, LIVE_MAC
        ));
        assert_eq!(
            parse_neighbor_msg_with_verify(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(FAILOVER_MAC), NUD_REACHABLE, 0),
                &monitored,
                &neighbors,
                &verify,
            ),
            NeighborMsgEffect::None,
            "REACHABLE(G2) stays refused until G verified dead or locally solicited"
        );
        clear_refused_probe_verification(&neighbors, &key);
    }
}

#[cfg(test)]
mod held_mac_verification_19231_tests {
    use super::*;
    use libc::{NUD_FAILED, NUD_INCOMPLETE, NUD_PROBE, NUD_REACHABLE, NUD_STALE};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    const IFINDEX: i32 = 19;
    const GENUINE_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    const ATTACK_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    const FAILOVER_MAC: [u8; 6] = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
    const LOCAL_MAC: [u8; 6] = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn newneigh_v4_body(ifindex: i32, ip: Ipv4Addr, mac: Option<[u8; 6]>, state: u16) -> Vec<u8> {
        let mut body = vec![0u8; 12];
        body[0] = libc::AF_INET as u8;
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body[8..10].copy_from_slice(&state.to_ne_bytes());
        body.extend_from_slice(&8u16.to_ne_bytes());
        body.extend_from_slice(&1u16.to_ne_bytes());
        body.extend_from_slice(&ip.octets());
        if let Some(m) = mac {
            body.extend_from_slice(&10u16.to_ne_bytes());
            body.extend_from_slice(&2u16.to_ne_bytes());
            body.extend_from_slice(&m);
            body.extend_from_slice(&[0u8; 2]);
        }
        body
    }

    fn newneigh_v6_body(ifindex: i32, ip: Ipv6Addr, mac: Option<[u8; 6]>, state: u16) -> Vec<u8> {
        let mut body = vec![0u8; 12];
        body[0] = libc::AF_INET6 as u8;
        body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        body[8..10].copy_from_slice(&state.to_ne_bytes());
        body.extend_from_slice(&20u16.to_ne_bytes());
        body.extend_from_slice(&1u16.to_ne_bytes());
        body.extend_from_slice(&ip.octets());
        if let Some(m) = mac {
            body.extend_from_slice(&10u16.to_ne_bytes());
            body.extend_from_slice(&2u16.to_ne_bytes());
            body.extend_from_slice(&m);
            body.extend_from_slice(&[0u8; 2]);
        }
        body
    }

    #[test]
    fn unicast_arp_request_targets_held_mac_19231() {
        let src_ip = Ipv4Addr::new(10, 99, 0, 1);
        let dst_ip = Ipv4Addr::new(10, 99, 0, 10);
        let pkt = build_unicast_arp_request_packet(LOCAL_MAC, src_ip, GENUINE_MAC, dst_ip);
        assert_eq!(
            &pkt[0..6],
            &GENUINE_MAC,
            "Ethernet dst must be unicast held MAC"
        );
        assert_eq!(
            &pkt[6..12],
            &LOCAL_MAC,
            "Ethernet src must be local iface MAC"
        );
        assert_eq!(
            u16::from_be_bytes([pkt[12], pkt[13]]),
            libc::ETH_P_ARP as u16
        );
        assert_eq!(u16::from_be_bytes([pkt[14], pkt[15]]), 1);
        assert_eq!(
            u16::from_be_bytes([pkt[16], pkt[17]]),
            libc::ETH_P_IP as u16
        );
        assert_eq!(pkt[18], 6);
        assert_eq!(pkt[19], 4);
        assert_eq!(
            u16::from_be_bytes([pkt[20], pkt[21]]),
            1,
            "ARP opcode must be REQUEST"
        );
        assert_eq!(&pkt[22..28], &LOCAL_MAC);
        assert_eq!(&pkt[28..32], &src_ip.octets());
        assert_eq!(&pkt[32..38], &[0u8; 6]);
        assert_eq!(&pkt[38..42], &dst_ip.octets());
    }

    #[test]
    fn unicast_ndp_ns_targets_held_mac_19231() {
        let src_ip = Ipv6Addr::new(0x2001, 0xdb8, 0x99, 0, 0, 0, 0, 1);
        let target_ip = Ipv6Addr::new(0x2001, 0xdb8, 0x99, 0, 0, 0, 0, 0x10);
        let sn_mcast = solicited_node_multicast(target_ip);
        assert_eq!(sn_mcast, Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00, 0x10));
        let pkt = build_unicast_ndp_ns_packet(LOCAL_MAC, src_ip, GENUINE_MAC, target_ip);
        assert_eq!(
            &pkt[0..6],
            &GENUINE_MAC,
            "Ethernet dst must be unicast held MAC"
        );
        assert_eq!(
            &pkt[6..12],
            &LOCAL_MAC,
            "Ethernet src must be local iface MAC"
        );
        assert_eq!(
            u16::from_be_bytes([pkt[12], pkt[13]]),
            libc::ETH_P_IPV6 as u16
        );
        assert_eq!(pkt[14] >> 4, 6);
        assert_eq!(u16::from_be_bytes([pkt[18], pkt[19]]), 32);
        assert_eq!(pkt[20], libc::IPPROTO_ICMPV6 as u8);
        assert_eq!(pkt[21], 255, "RFC 4861 requires Hop Limit == 255");
        assert_eq!(&pkt[22..38], &src_ip.octets());
        assert_eq!(
            &pkt[38..54],
            &sn_mcast.octets(),
            "IPv6 dst must be solicited-node multicast so RFC 4861 §7.2.4 mandates TLLAO"
        );
        assert_eq!(
            pkt[54], 135,
            "ICMPv6 type must be Neighbor Solicitation (135)"
        );
        assert_eq!(pkt[55], 0);
        assert_eq!(&pkt[62..78], &target_ip.octets());
        assert_eq!(pkt[78], 1, "SLLAO type must be 1");
        assert_eq!(pkt[79], 1, "SLLAO length must be 1 (8 bytes)");
        assert_eq!(&pkt[80..86], &LOCAL_MAC);
        // Independently computed RFC 8200 §8.1 / RFC 4443 §2.3 ICMPv6 checksum
        // over pseudo-header (2001:db8:99::1 -> ff02::1:ff00:10, len=32, nh=58)
        // + NS payload + SLLAO(02:11:22:33:44:55).
        assert_eq!(
            u16::from_be_bytes([pkt[56], pkt[57]]),
            0xb440,
            "ICMPv6 NS header must carry exact RFC 8200/4443 golden value"
        );
        // Re-running one's-complement sum over payload containing the embedded
        // sum must yield 0x0000.
        assert_eq!(icmpv6_solicited_cksum(src_ip, sn_mcast, &pkt[54..86]), 0);
    }

    /// #19231 RED-on-revert (v4 + v6): extending the #15097 spoof cell across
    /// two refused `NUD_PROBE(A)` events >= 5 s apart while genuine `G` stays
    /// alive and answers our held-MAC solicitation (`REACHABLE(G)` / `STALE(G)`).
    /// Pre-fix: same-MAC `REACHABLE(G)`/`STALE(G)` returned `changed == false`
    /// and never cleared `REFUSED_PROBE_VERIFICATIONS`, so the 2nd `PROBE(A)`
    /// >= 5 s later immediately hit `DropHeld`, deleted `G`, and let
    /// `REACHABLE(A)` first-learn `A`.
    #[test]
    fn two_refused_probes_past_window_keep_live_held_mac_on_kernel_reply_19231() {
        let monitored = FastSet::from_iter([IFINDEX]);
        let ip4 = Ipv4Addr::new(10, 0, 192, 31);
        let ip6 = Ipv6Addr::new(0x2001, 0xdb8, 0x192, 0, 0, 0, 0, 0x31);
        let t0 = 50_000_000_000u64;

        for reply_state in [NUD_REACHABLE, NUD_STALE] {
            // IPv4 cell
            let neighbors = Arc::new(ShardedNeighborMap::new());
            let key4 = (IFINDEX, IpAddr::V4(ip4));
            assert!(neighbors.insert_if_changed(key4, NeighborEntry { mac: GENUINE_MAC }));
            let epoch4 = neighbors.mac_change_epoch_for(&key4);
            let solicited: std::sync::Mutex<Vec<(i32, IpAddr, [u8; 6])>> =
                std::sync::Mutex::new(Vec::new());
            let solicit = |ifx: i32, target: IpAddr, mac: [u8; 6]| -> bool {
                solicited.lock().unwrap().push((ifx, target, mac));
                true
            };
            let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], now: u64| {
                handle_refused_probe_with_solicit(map, k, m, now, false, &solicit);
            };

            // Probe #1 for attacker MAC A starts verification and solicits G.
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_PROBE),
                    &monitored,
                    &neighbors,
                    &verify,
                    t0,
                ),
                NeighborMsgEffect::None
            );
            assert_eq!(solicited.lock().unwrap().len(), 1);
            assert_eq!(
                solicited.lock().unwrap()[0],
                (IFINDEX, IpAddr::V4(ip4), GENUINE_MAC)
            );

            // Live G answers -> kernel reports REACHABLE(G) / STALE(G).
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v4_body(IFINDEX, ip4, Some(GENUINE_MAC), reply_state),
                    &monitored,
                    &neighbors,
                    &verify,
                    t0 + 1_000_000_000,
                ),
                NeighborMsgEffect::None
            );
            assert!(
                !refused_probe_verification_pending(&neighbors, &key4, GENUINE_MAC),
                "same-MAC kernel reply (state {reply_state:#x}) must clear pending verification"
            );

            // Second refused PROBE(A) >= 5 s later MUST NOT drop G; it starts
            // a fresh verification and solicits G again.
            let t2 = t0 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1_000_000_000;
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_PROBE),
                    &monitored,
                    &neighbors,
                    &verify,
                    t2,
                ),
                NeighborMsgEffect::None,
                "second PROBE(A) after live G replied must NOT drop G"
            );
            assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
            assert_eq!(solicited.lock().unwrap().len(), 2);

            // Attacker REACHABLE(A) must still be refused (no first-learn hijack!).
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_REACHABLE),
                    &monitored,
                    &neighbors,
                    &verify,
                    t2 + 1_000_000,
                ),
                NeighborMsgEffect::None
            );
            assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
            assert_eq!(neighbors.mac_change_epoch_for(&key4), epoch4);

            // IPv6 twin
            let neighbors = Arc::new(ShardedNeighborMap::new());
            let key6 = (IFINDEX, IpAddr::V6(ip6));
            assert!(neighbors.insert_if_changed(key6, NeighborEntry { mac: GENUINE_MAC }));
            let epoch6 = neighbors.mac_change_epoch_for(&key6);
            solicited.lock().unwrap().clear();

            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_PROBE),
                    &monitored,
                    &neighbors,
                    &verify,
                    t0,
                ),
                NeighborMsgEffect::None
            );
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v6_body(IFINDEX, ip6, Some(GENUINE_MAC), reply_state),
                    &monitored,
                    &neighbors,
                    &verify,
                    t0 + 1_000_000_000,
                ),
                NeighborMsgEffect::None
            );
            assert!(!refused_probe_verification_pending(
                &neighbors,
                &key6,
                GENUINE_MAC
            ));
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_PROBE),
                    &monitored,
                    &neighbors,
                    &verify,
                    t2,
                ),
                NeighborMsgEffect::None,
                "v6: second PROBE(A) after live G replied must NOT drop G"
            );
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_REACHABLE),
                    &monitored,
                    &neighbors,
                    &verify,
                    t2 + 1_000_000,
                ),
                NeighborMsgEffect::None
            );
            assert_eq!(neighbors.get(&key6).map(|e| e.mac), Some(GENUINE_MAC));
            assert_eq!(neighbors.mac_change_epoch_for(&key6), epoch6);
        }
    }

    /// #19231 RED-on-revert: two refused `NUD_PROBE(A)` events >= 5 s apart
    /// while `G` remains actively sending RX traffic (`refresh_rx_learned_pair`
    /// / `get_with_capacity_for_rx_learn`), even with NO kernel `REACHABLE(G)`
    /// notification. `last_seen_ns > verify_started_ns` proves `G` is live,
    /// so `G` must NEVER be dropped and `REACHABLE(A)` must stay refused.
    #[test]
    fn two_refused_probes_past_window_keep_live_held_mac_on_rx_liveness_19231() {
        let monitored = FastSet::from_iter([IFINDEX]);
        let ip4 = Ipv4Addr::new(10, 0, 192, 32);
        let key4 = (IFINDEX, IpAddr::V4(ip4));
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key4, NeighborEntry { mac: GENUINE_MAC }));
        let t0 = 80_000_000_000u64;
        let solicit_count = std::sync::atomic::AtomicUsize::new(0);
        let solicit = |_: i32, _: IpAddr, _: [u8; 6]| -> bool {
            solicit_count.fetch_add(1, Ordering::Relaxed);
            true
        };
        let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], now: u64| {
            handle_refused_probe_with_solicit(map, k, m, now, false, &solicit);
        };

        // First refused PROBE(A) at t0.
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_PROBE),
                &monitored,
                &neighbors,
                &verify,
                t0,
            ),
            NeighborMsgEffect::None
        );
        assert_eq!(solicit_count.load(Ordering::Relaxed), 1);

        // Live G sends transit RX traffic at t0 + 2 s -> refreshes last_seen_ns
        // on the kernel-backed entry without arming an RX lease.
        assert!(neighbors.refresh_rx_learned_pair(&[key4], GENUINE_MAC, t0 + 2_000_000_000));

        // Second refused PROBE(A) at t0 + 6 s (>= 5 s window): MUST restart
        // verification instead of dropping live G.
        let t2 = t0 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1_000_000_000;
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_PROBE),
                &monitored,
                &neighbors,
                &verify,
                t2,
            ),
            NeighborMsgEffect::None,
            "RX-live G must not be dropped by a second refused PROBE(A)"
        );
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
        assert_eq!(solicit_count.load(Ordering::Relaxed), 2);
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_REACHABLE),
                &monitored,
                &neighbors,
                &verify,
                t2 + 1_000_000,
            ),
            NeighborMsgEffect::None
        );
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
    }

    /// #19231 fail-closed: if the wire solicitation cannot be transmitted
    /// (`solicit` returns `false`), held-MAC verification must NEVER evict `G`
    /// even after >= 5 s.
    #[test]
    fn failed_wire_solicitation_fails_closed_and_keeps_held_mac_19231() {
        let monitored = FastSet::from_iter([IFINDEX]);
        let ip4 = Ipv4Addr::new(10, 0, 192, 33);
        let key4 = (IFINDEX, IpAddr::V4(ip4));
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key4, NeighborEntry { mac: GENUINE_MAC }));
        let t0 = 90_000_000_000u64;
        let fail_solicit = |_: i32, _: IpAddr, _: [u8; 6]| -> bool { false };
        let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], now: u64| {
            handle_refused_probe_with_solicit(map, k, m, now, false, &fail_solicit);
        };

        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_PROBE),
                &monitored,
                &neighbors,
                &verify,
                t0,
            ),
            NeighborMsgEffect::None
        );
        assert_eq!(
            neighbors.refused_probe_solicits_sent(&key4, GENUINE_MAC),
            Some(0)
        );

        // 6 s later: zero solicitations left the wire -> fail closed, keep G.
        let t2 = t0 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1_000_000_000;
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_PROBE),
                &monitored,
                &neighbors,
                &verify,
                t2,
            ),
            NeighborMsgEffect::None
        );
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
        // Sweep at t2 + 6 s also fails closed.
        let epoch_gen = AtomicU64::new(1);
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t2 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1,
            false,
            &fail_solicit,
            &|_, _| {},
        );
        assert_eq!(epoch_gen.load(Ordering::Relaxed), 1);
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
    }

    /// #19231: an ancient verification record (>= 60 s old) from an unrelated
    /// earlier episode must restart verification rather than immediately
    /// dropping `G` on the first probe of a new episode.
    #[test]
    fn stale_verification_ages_out_and_restarts_instead_of_dropping_19231() {
        let neighbors = ShardedNeighborMap::new();
        let key = (IFINDEX, IpAddr::V4(Ipv4Addr::new(10, 0, 192, 34)));
        let t0 = 100_000_000_000u64;
        assert_eq!(
            refused_probe_action(&neighbors, key, GENUINE_MAC, t0),
            RefusedProbeAction::VerifyStarted
        );
        neighbors.mark_refused_probe_solicited(&key, GENUINE_MAC, t0);
        // 60 s later: ancient episode must restart instead of dropping G.
        assert_eq!(
            refused_probe_action(
                &neighbors,
                key,
                GENUINE_MAC,
                t0 + super::super::sharded_neighbor::REFUSED_PROBE_VERIFY_MAX_AGE_NS,
            ),
            RefusedProbeAction::VerifyRestarted
        );
    }

    /// #19231 RED-on-revert (FAILED/DELNEIGH bypass, v4 + v6):
    /// 1. `NUD_FAILED(Some(A))` while holding `G` must NOT delete `G` and must
    ///    verify `G` instead.
    /// 2. Real Linux wire format: `STALE(A)` (kernel diverged) followed by
    ///    lladdr-less `NUD_FAILED(None)` or `NUD_INCOMPLETE(None)` or
    ///    `RTM_DELNEIGH(None)` must NOT delete `G`.
    /// 3. Positive controls: non-diverged `NUD_FAILED(Some(G))` and
    ///    non-diverged `NUD_FAILED(None)` still immediately remove `G`.
    #[test]
    fn failed_and_delneigh_for_refused_mac_keep_held_mac_19231() {
        let monitored = FastSet::from_iter([IFINDEX]);
        let ip4 = Ipv4Addr::new(10, 0, 192, 35);
        let ip6 = Ipv6Addr::new(0x2001, 0xdb8, 0x192, 0, 0, 0, 0, 0x35);
        let t0 = 200_000_000_000u64;
        let solicited: std::sync::Mutex<Vec<(i32, IpAddr, [u8; 6])>> =
            std::sync::Mutex::new(Vec::new());
        let solicit = |ifx: i32, target: IpAddr, mac: [u8; 6]| -> bool {
            solicited.lock().unwrap().push((ifx, target, mac));
            true
        };
        let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], now: u64| {
            handle_refused_probe_with_solicit(map, k, m, now, false, &solicit);
        };

        // 1. Explicit differing lladdr on NUD_FAILED (v4 + v6).
        let neighbors = Arc::new(ShardedNeighborMap::new());
        let key4 = (IFINDEX, IpAddr::V4(ip4));
        assert!(neighbors.insert_if_changed(key4, NeighborEntry { mac: GENUINE_MAC }));
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_FAILED),
                &monitored,
                &neighbors,
                &verify,
                t0,
            ),
            NeighborMsgEffect::None,
            "v4 NUD_FAILED(A) must not delete held G"
        );
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
        assert_eq!(solicited.lock().unwrap().len(), 1);
        assert_eq!(
            solicited.lock().unwrap()[0],
            (IFINDEX, IpAddr::V4(ip4), GENUINE_MAC)
        );

        let neighbors = Arc::new(ShardedNeighborMap::new());
        let key6 = (IFINDEX, IpAddr::V6(ip6));
        assert!(neighbors.insert_if_changed(key6, NeighborEntry { mac: GENUINE_MAC }));
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v6_body(IFINDEX, ip6, Some(ATTACK_MAC), NUD_FAILED),
                &monitored,
                &neighbors,
                &verify,
                t0,
            ),
            NeighborMsgEffect::None,
            "v6 NUD_FAILED(A) must not delete held G"
        );
        assert_eq!(neighbors.get(&key6).map(|e| e.mac), Some(GENUINE_MAC));

        // 2. Real Linux lladdr-less NUD_FAILED / NUD_INCOMPLETE / RTM_DELNEIGH
        //    after kernel diverged to refused A.
        for (nltype, state) in [(28u16, NUD_FAILED), (28u16, NUD_INCOMPLETE), (29u16, 0u16)] {
            let neighbors = Arc::new(ShardedNeighborMap::new());
            assert!(neighbors.insert_if_changed(key4, NeighborEntry { mac: GENUINE_MAC }));
            // Attacker poisons kernel -> STALE(A) refused, divergence noted.
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_STALE),
                    &monitored,
                    &neighbors,
                    &verify,
                    t0,
                ),
                NeighborMsgEffect::None
            );
            // Attacker stays silent -> kernel emits lladdr-less FAILED/INCOMPLETE/DELNEIGH.
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    nltype,
                    &newneigh_v4_body(IFINDEX, ip4, None, state),
                    &monitored,
                    &neighbors,
                    &verify,
                    t0 + 1_000_000_000,
                ),
                NeighborMsgEffect::None,
                "diverged lladdr-less event (nltype={nltype}, state={state:#x}) must not delete G"
            );
            assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
            // Subsequent REACHABLE(A) must NOT first-learn!
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_REACHABLE),
                    &monitored,
                    &neighbors,
                    &verify,
                    t0 + 2_000_000_000,
                ),
                NeighborMsgEffect::None
            );
            assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
        }

        // 3. Positive controls: non-diverged FAILED(G) and FAILED(None) still remove G.
        for lladdr in [Some(GENUINE_MAC), None] {
            let neighbors = Arc::new(ShardedNeighborMap::new());
            assert!(neighbors.insert_if_changed(key4, NeighborEntry { mac: GENUINE_MAC }));
            assert_eq!(
                parse_neighbor_msg_with_verify_at(
                    28,
                    &newneigh_v4_body(IFINDEX, ip4, lladdr, NUD_FAILED),
                    &monitored,
                    &neighbors,
                    &verify,
                    t0,
                ),
                NeighborMsgEffect::Removed,
                "non-diverged NUD_FAILED({lladdr:?}) must still remove G"
            );
            assert!(neighbors.get(&key4).is_none());
        }
    }

    /// #19231: periodic monitor sweep retransmits unicast held-MAC
    /// solicitations on a 1.5 s cadence (past Linux's 1.0 s `locktime`, up to
    /// 3 probes) and drops a genuinely silent/dead `G` at 5 s so a real MAC
    /// failover (`G -> G2`) converges cleanly without needing a second kernel
    /// `NUD_PROBE`; whereas if `G` shows RX liveness inside the window, the
    /// sweep disarms and preserves `G`.
    #[test]
    fn sweep_resolicits_past_locktime_and_drops_silent_dead_held_mac_19231() {
        let monitored = FastSet::from_iter([IFINDEX]);
        let ip4 = Ipv4Addr::new(10, 0, 192, 36);
        let key4 = (IFINDEX, IpAddr::V4(ip4));
        let t0 = 300_000_000_000u64;

        // Part A: Genuine move G -> G2 (G is dead, zero replies, zero RX).
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key4, NeighborEntry { mac: GENUINE_MAC }));
        let probes = std::sync::Mutex::new(Vec::<[u8; 6]>::new());
        let solicit = |_: i32, _: IpAddr, mac: [u8; 6]| -> bool {
            probes.lock().unwrap().push(mac);
            true
        };
        let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], now: u64| {
            handle_refused_probe_with_solicit(map, k, m, now, false, &solicit);
        };

        // t=0: kernel probes G2 -> verification starts, probe #1 sent to G.
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, ip4, Some(FAILOVER_MAC), NUD_PROBE),
                &monitored,
                &neighbors,
                &verify,
                t0,
            ),
            NeighborMsgEffect::None
        );
        assert_eq!(probes.lock().unwrap().len(), 1);

        let epoch_gen = AtomicU64::new(10);
        let dropped_keys = std::sync::Mutex::new(Vec::<(i32, IpAddr)>::new());
        let on_drop = |k: (i32, IpAddr), _: u64| {
            dropped_keys.lock().unwrap().push(k);
        };

        // t=1.0s: < 1.5s interval -> no re-solicit yet.
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t0 + 1_000_000_000,
            false,
            &solicit,
            &on_drop,
        );
        assert_eq!(probes.lock().unwrap().len(), 1);
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));

        // t=1.5s: retry #2 sent to G (past Linux 1.0s locktime).
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t0 + 1_500_000_000,
            false,
            &solicit,
            &on_drop,
        );
        assert_eq!(probes.lock().unwrap().len(), 2);

        // t=3.0s: retry #3 sent to G (cap = 3).
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t0 + 3_000_000_000,
            false,
            &solicit,
            &on_drop,
        );
        assert_eq!(probes.lock().unwrap().len(), 3);

        // t=4.5s: already at max 3 probes, still inside 5s window -> G still held.
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t0 + 4_500_000_000,
            false,
            &solicit,
            &on_drop,
        );
        assert_eq!(probes.lock().unwrap().len(), 3);
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
        assert!(probes.lock().unwrap().iter().all(|m| *m == GENUINE_MAC));
        assert_eq!(epoch_gen.load(Ordering::Relaxed), 10);

        // t=5.0s: G stayed completely silent -> sweep bumps generation, drops G,
        // and invokes on_drop to trigger fresh resolution!
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t0 + REFUSED_PROBE_VERIFY_WINDOW_NS,
            false,
            &solicit,
            &on_drop,
        );
        assert_eq!(
            epoch_gen.load(Ordering::Relaxed),
            11,
            "dropping dead held MAC must bump neighbor_generation"
        );
        assert_eq!(*dropped_keys.lock().unwrap(), vec![key4]);
        assert!(
            neighbors.get(&key4).is_none(),
            "dead held MAC G must drop after 5s silence following 3 wire solicitations"
        );
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, ip4, Some(FAILOVER_MAC), NUD_REACHABLE),
                &monitored,
                &neighbors,
                &verify,
                t0 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1_000_000,
            ),
            NeighborMsgEffect::Upserted,
            "after dead G drops, REACHABLE(G2) must converge cleanly"
        );
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(FAILOVER_MAC));

        // Part B: RX-live G disarms the sweep and survives past 5s.
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(key4, NeighborEntry { mac: GENUINE_MAC }));
        probes.lock().unwrap().clear();
        dropped_keys.lock().unwrap().clear();
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, ip4, Some(ATTACK_MAC), NUD_PROBE),
                &monitored,
                &neighbors,
                &verify,
                t0,
            ),
            NeighborMsgEffect::None
        );
        assert!(neighbors.refresh_rx_learned_pair(&[key4], GENUINE_MAC, t0 + 2_000_000_000));
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t0 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1_000_000_000,
            false,
            &solicit,
            &on_drop,
        );
        assert_eq!(
            neighbors.get(&key4).map(|e| e.mac),
            Some(GENUINE_MAC),
            "RX-live G must survive the 5s verification sweep"
        );
        assert!(dropped_keys.lock().unwrap().is_empty());
    }

    /// #19231 (variant 4b): when the kernel neighbor table diverged to a
    /// refused differing MAC `A` and then went `NUD_FAILED`, Go's
    /// `apply_manager_neighbors` (`replace = true`) omits the key. The
    /// coordinator must retain the defended held MAC `G` while kernel
    /// divergence / verification is active, rather than withdrawing `G` and
    /// letting `A` first-learn; once `G` genuinely fails verification and
    /// drops, `replace = true` withdraws cleanly.
    #[test]
    fn go_replace_omitting_diverged_failed_neighbor_keeps_held_mac_19231() {
        let mut coord = super::super::Coordinator::new();
        let ifindex = 80;
        let ip = IpAddr::V4(Ipv4Addr::new(10, 99, 192, 31));
        let key = (ifindex, ip);

        // Step 1: Go manager installs genuine V -> G.
        assert!(coord.apply_manager_neighbors(
            true,
            1,
            &[(ifindex, ip, NeighborEntry { mac: GENUINE_MAC })],
        ));
        assert_eq!(
            coord.forwarding.neighbors.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC)
        );
        assert_eq!(
            coord.neighbors.dynamic.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC)
        );

        // Step 2: Kernel diverges to refused attacker MAC A (e.g. STALE(A) refused).
        coord
            .neighbors
            .dynamic
            .note_kernel_neighbor_divergence(key, GENUINE_MAC);

        // Step 3: Attacker stays silent -> kernel goes NUD_FAILED -> Go sends a
        // `replace = true` snapshot omitting `key`. Genuine `G` MUST survive in
        // BOTH `forwarding.neighbors` and `neighbors.dynamic`.
        assert!(coord.apply_manager_neighbors(true, 2, &[]));
        assert_eq!(
            coord.forwarding.neighbors.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC),
            "replace=true omitting a kernel-diverged failed key must keep static G"
        );
        assert_eq!(
            coord.neighbors.dynamic.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC),
            "replace=true omitting a kernel-diverged failed key must keep dynamic G"
        );

        // Step 4: Positive control — once divergence clears (or G drops),
        // Go `replace = true` omitting `key` withdraws cleanly, and a subsequent
        // push adopts the new MAC.
        coord
            .neighbors
            .dynamic
            .clear_kernel_neighbor_divergence(&key);
        assert!(coord.apply_manager_neighbors(true, 3, &[]));
        assert!(coord.forwarding.neighbors.get(&key).is_none());
        assert!(coord.neighbors.dynamic.get(&key).is_none());
        assert!(coord.apply_manager_neighbors(
            true,
            4,
            &[(ifindex, ip, NeighborEntry { mac: ATTACK_MAC })],
        ));
        assert_eq!(
            coord.forwarding.neighbors.get(&key).map(|e| e.mac),
            Some(ATTACK_MAC)
        );
    }

    /// #19231: verify wire-level ARP Reply / IPv6 solicited NA parser and
    /// `observe_held_mac_reply` used by the active-verification-only `AF_PACKET`
    /// RX observer that defeats IPv4 `locktime` pinning on gateways.
    #[test]
    fn parse_held_mac_reply_v4_v6_and_observe_liveness_19231() {
        let ip4 = Ipv4Addr::new(10, 99, 192, 41);
        let mut arp_reply = [0u8; 42];
        arp_reply[0..6].copy_from_slice(&LOCAL_MAC);
        arp_reply[6..12].copy_from_slice(&GENUINE_MAC);
        arp_reply[12..14].copy_from_slice(&(libc::ETH_P_ARP as u16).to_be_bytes());
        arp_reply[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp_reply[16..18].copy_from_slice(&(libc::ETH_P_IP as u16).to_be_bytes());
        arp_reply[18] = 6;
        arp_reply[19] = 4;
        arp_reply[20..22].copy_from_slice(&2u16.to_be_bytes()); // ARPOP_REPLY
        arp_reply[22..28].copy_from_slice(&GENUINE_MAC);
        arp_reply[28..32].copy_from_slice(&ip4.octets());
        arp_reply[32..38].copy_from_slice(&LOCAL_MAC);
        arp_reply[38..42].copy_from_slice(&[10, 99, 192, 1]);
        assert_eq!(
            parse_held_mac_reply_packet(&arp_reply),
            Some((IpAddr::V4(ip4), GENUINE_MAC))
        );

        // Spoofed eth_src != SHA must be rejected.
        let mut spoofed_arp = arp_reply;
        spoofed_arp[6..12].copy_from_slice(&ATTACK_MAC);
        assert_eq!(parse_held_mac_reply_packet(&spoofed_arp), None);

        // ARP Request (opcode 1) must be rejected.
        let mut arp_req = arp_reply;
        arp_req[20..22].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(parse_held_mac_reply_packet(&arp_req), None);

        // Valid IPv6 solicited NA (S=1, HopLimit=255, TLLAO=GENUINE_MAC).
        let src_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0x192, 0, 0, 0, 0, 0x41);
        let dst_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0x192, 0, 0, 0, 0, 0x01);
        let build_na = |eth_src: [u8; 6], hop: u8, flags: u8, corrupt_sum: bool| -> [u8; 86] {
            let mut pkt = [0u8; 86];
            pkt[0..6].copy_from_slice(&LOCAL_MAC);
            pkt[6..12].copy_from_slice(&eth_src);
            pkt[12..14].copy_from_slice(&(libc::ETH_P_IPV6 as u16).to_be_bytes());
            pkt[14] = 0x60;
            pkt[18..20].copy_from_slice(&32u16.to_be_bytes());
            pkt[20] = libc::IPPROTO_ICMPV6 as u8;
            pkt[21] = hop;
            pkt[22..38].copy_from_slice(&src_v6.octets());
            pkt[38..54].copy_from_slice(&dst_v6.octets());
            pkt[54] = 136; // ND_NEIGHBOR_ADVERT
            pkt[55] = 0;
            pkt[58] = flags;
            pkt[62..78].copy_from_slice(&src_v6.octets());
            pkt[78] = 2; // TLLAO
            pkt[79] = 1;
            pkt[80..86].copy_from_slice(&GENUINE_MAC);
            let mut sum = icmpv6_solicited_cksum(src_v6, dst_v6, &pkt[54..86]);
            if corrupt_sum {
                sum ^= 0x0001;
            }
            pkt[56..58].copy_from_slice(&sum.to_be_bytes());
            pkt
        };
        assert_eq!(
            parse_held_mac_reply_packet(&build_na(GENUINE_MAC, 255, 0x60, false)),
            Some((IpAddr::V6(src_v6), GENUINE_MAC))
        );
        // Reject unsolicited (S=0), bad Hop Limit, bad sum, and eth_src != TLLAO.
        assert_eq!(
            parse_held_mac_reply_packet(&build_na(GENUINE_MAC, 255, 0x20, false)),
            None
        );
        assert_eq!(
            parse_held_mac_reply_packet(&build_na(GENUINE_MAC, 64, 0x60, false)),
            None
        );
        assert_eq!(
            parse_held_mac_reply_packet(&build_na(GENUINE_MAC, 255, 0x60, true)),
            None
        );
        assert_eq!(
            parse_held_mac_reply_packet(&build_na(ATTACK_MAC, 255, 0x60, false)),
            None
        );

        // `observe_held_mac_reply` advances last_seen_ns, disarms active
        // verification, and preserves `kernel_diverged`.
        let neighbors = ShardedNeighborMap::new();
        let key = (IFINDEX, IpAddr::V4(ip4));
        let t0 = 400_000_000_000u64;
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: GENUINE_MAC }));
        neighbors.note_kernel_neighbor_divergence(key, GENUINE_MAC);
        assert_eq!(
            refused_probe_action(&neighbors, key, GENUINE_MAC, t0),
            RefusedProbeAction::VerifyStarted
        );
        neighbors.mark_refused_probe_attempt(&key, GENUINE_MAC, t0, true);
        assert!(neighbors.has_refused_probe_verifications());
        // Attacker MAC reply must not disarm or advance liveness.
        assert!(!neighbors.observe_held_mac_reply(&key, ATTACK_MAC, t0 + 100));
        assert!(neighbors.has_refused_probe_verifications());
        // Genuine MAC reply disarms active verification while preserving kernel_diverged.
        assert!(neighbors.observe_held_mac_reply(&key, GENUINE_MAC, t0 + 200));
        assert!(!neighbors.has_refused_probe_verifications());
        assert_eq!(
            neighbors.last_seen_ns_for_mac(&key, GENUINE_MAC),
            Some(t0 + 200)
        );
        assert!(
            neighbors.is_kernel_diverged_for_held(&key, GENUINE_MAC),
            "wire reply must preserve kernel_diverged until the kernel itself confirms G"
        );
    }

    /// #19231: netlink `RTM_NEWADDR` parser for IPv6 source selection must
    /// enforce exact `ifindex` ownership and reject tentative / DAD-failed
    /// addresses in both `ifa_flags` and `IFA_FLAGS` u32 attributes.
    #[test]
    fn parse_rtm_newaddr_v6_filters_ifindex_and_tentative_dadfailed_19231() {
        let ip = Ipv6Addr::new(0x2001, 0xdb8, 0x192, 0, 0, 0, 0, 0x50);
        let build_body = |ifindex: i32, flags_u8: u8, flags_u32: Option<u32>, addr: Ipv6Addr| {
            let mut body = vec![0u8; 8];
            body[0] = libc::AF_INET6 as u8;
            body[2] = flags_u8;
            body[4..8].copy_from_slice(&ifindex.to_ne_bytes());
            // IFA_ADDRESS (1)
            body.extend_from_slice(&20u16.to_ne_bytes());
            body.extend_from_slice(&(libc::IFA_ADDRESS as u16).to_ne_bytes());
            body.extend_from_slice(&addr.octets());
            if let Some(f32) = flags_u32 {
                body.extend_from_slice(&8u16.to_ne_bytes());
                body.extend_from_slice(&(libc::IFA_FLAGS as u16).to_ne_bytes());
                body.extend_from_slice(&f32.to_ne_bytes());
            }
            body
        };

        assert_eq!(
            parse_rtm_newaddr_v6_body(&build_body(IFINDEX, 0, Some(0), ip), IFINDEX),
            Some(ip)
        );
        assert_eq!(
            parse_rtm_newaddr_v6_body(&build_body(IFINDEX + 1, 0, Some(0), ip), IFINDEX),
            None,
            "wrong ifindex must be filtered out"
        );
        assert_eq!(
            parse_rtm_newaddr_v6_body(
                &build_body(IFINDEX, libc::IFA_F_TENTATIVE as u8, None, ip),
                IFINDEX
            ),
            None,
            "IFA_F_TENTATIVE in header byte must be excluded"
        );
        assert_eq!(
            parse_rtm_newaddr_v6_body(
                &build_body(IFINDEX, 0, Some(libc::IFA_F_TENTATIVE), ip),
                IFINDEX
            ),
            None,
            "IFA_F_TENTATIVE in IFA_FLAGS u32 must be excluded"
        );
        assert_eq!(
            parse_rtm_newaddr_v6_body(
                &build_body(IFINDEX, 0, Some(libc::IFA_F_DADFAILED), ip),
                IFINDEX
            ),
            None,
            "IFA_F_DADFAILED must be excluded"
        );
        assert_eq!(
            parse_rtm_newaddr_v6_body(
                &build_body(IFINDEX, 0, Some(0), Ipv6Addr::UNSPECIFIED),
                IFINDEX
            ),
            None
        );
    }

    /// #19231: `NeighborRecord::kernel_diverged` must NEVER expire at 60 s
    /// (Linux base_reachable_time + gc_stale_time keeps poisoned `A` silent
    /// for 75-105 s) and must NEVER fail open when an attacker floods the
    /// 4,096-key active verification cap.
    #[test]
    fn divergence_survives_past_60s_and_4096_verification_cap_19231() {
        let monitored = FastSet::from_iter([IFINDEX]);
        let gw_ip = Ipv4Addr::new(10, 99, 192, 1);
        let gw_key = (IFINDEX, IpAddr::V4(gw_ip));
        let neighbors = Arc::new(ShardedNeighborMap::new());
        assert!(neighbors.insert_if_changed(gw_key, NeighborEntry { mac: GENUINE_MAC }));
        let t0 = 500_000_000_000u64;
        let solicit = |_: i32, _: IpAddr, _: [u8; 6]| -> bool { true };
        let verify = |map: &ShardedNeighborMap, k: (i32, IpAddr), m: [u8; 6], now: u64| {
            let _ = handle_refused_probe_with_solicit(map, k, m, now, false, &solicit);
        };

        // Step 1: Attacker poisons gateway entry in kernel -> STALE(A) refused.
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, gw_ip, Some(ATTACK_MAC), NUD_STALE),
                &monitored,
                &neighbors,
                &verify,
                t0,
            ),
            NeighborMsgEffect::None
        );
        assert!(neighbors.is_kernel_diverged_for_held(&gw_key, GENUINE_MAC));

        // Step 2: 119 s later (well past 60 s!), attacker saturates the 4,096-key
        // active verification map with fresh unrelated keys so none can be
        // pruned when the gateway's delayed NUD_FAILED arrives at t0 + 120 s.
        let t_late = t0 + 120_000_000_000;
        for i in 0..4096u32 {
            let flood_ip = Ipv4Addr::new(10, 200, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
            let flood_key = (IFINDEX, IpAddr::V4(flood_ip));
            let _ =
                refused_probe_action(&neighbors, flood_key, GENUINE_MAC, t_late - 1_000_000_000);
        }
        assert!(
            neighbors.is_kernel_diverged_for_held(&gw_key, GENUINE_MAC),
            "4,096-key verification flood must NOT evict gateway kernel_diverged"
        );

        // Step 3: 120 s after divergence (> 60 s!), kernel transitions poisoned
        // A to lladdr-less NUD_FAILED(None) and RTM_DELNEIGH(None). Gateway G
        // MUST survive (fail closed even while verification table is saturated).
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, gw_ip, None, NUD_FAILED),
                &monitored,
                &neighbors,
                &verify,
                t_late,
            ),
            NeighborMsgEffect::None,
            "120s-old diverged gateway must survive lladdr-less NUD_FAILED under cap flood"
        );
        assert_eq!(neighbors.get(&gw_key).map(|e| e.mac), Some(GENUINE_MAC));
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                29,
                &newneigh_v4_body(IFINDEX, gw_ip, None, 0),
                &monitored,
                &neighbors,
                &verify,
                t_late + 10_000_000_000,
            ),
            NeighborMsgEffect::None,
            "diverged gateway must survive lladdr-less RTM_DELNEIGH under cap flood"
        );
        assert_eq!(neighbors.get(&gw_key).map(|e| e.mac), Some(GENUINE_MAC));
    }

    /// #19231: `populate_neighbors` + `refresh_runtime_snapshot_disarmed` +
    /// `fence_snapshot_neighbors` + `fenced_neighbor_snapshots` must retain a
    /// kernel-diverged held binding `G` across `forwarding.neighbors`,
    /// `neighbors.dynamic` (`next_manager_keys`), AND stored `snapshot.neighbors`
    /// when a Go snapshot marks `G` failed or omits it.
    #[test]
    fn populate_neighbors_and_snapshot_refresh_retain_diverged_row_19231() {
        let mut coord = super::super::Coordinator::new();
        let ifindex = 81;
        let ip_str = "10.99.192.81";
        let ip: IpAddr = ip_str.parse().unwrap();
        let key = (ifindex, ip);
        let genuine_mac_str = "02:aa:bb:cc:dd:01";

        let base_snapshot = |neighbors: Vec<crate::NeighborSnapshot>| crate::ConfigSnapshot {
            generation: 1,
            zones: vec![crate::ZoneSnapshot {
                name: "trust".to_string(),
                id: 1,
                ..Default::default()
            }],
            interfaces: vec![crate::InterfaceSnapshot {
                name: "ge-0-0-1".to_string(),
                zone: "trust".to_string(),
                linux_name: "ge-0-0-1".to_string(),
                ifindex,
                parent_ifindex: ifindex,
                vlan_id: 0,
                mtu: 1500,
                hardware_addr: "02:11:22:33:44:55".to_string(),
                addresses: vec![crate::InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "10.99.192.1/24".to_string(),
                    scope: 0,
                    primary: true,
                }],
                ..Default::default()
            }],
            neighbors,
            ..Default::default()
        };

        let row_ok = crate::NeighborSnapshot {
            interface: "ge-0-0-1".to_string(),
            ifindex,
            family: "inet".to_string(),
            ip: ip_str.to_string(),
            mac: genuine_mac_str.to_string(),
            state: "reachable".to_string(),
            router: false,
            link_local: false,
        };
        let snap1 = base_snapshot(vec![row_ok.clone()]);
        coord.refresh_runtime_snapshot_disarmed(&snap1).unwrap();
        assert_eq!(
            coord.forwarding.neighbors.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC)
        );
        // Monitor / manager sync also holds G in `dynamic_neighbors` while
        // `manager_keys` tracks `key` from `snap1`.
        assert!(
            coord
                .neighbors
                .dynamic
                .insert_if_changed(key, NeighborEntry { mac: GENUINE_MAC })
        );
        assert_eq!(
            coord.neighbors.dynamic.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC)
        );

        // Kernel diverges to refused A while userspace holds G.
        coord
            .neighbors
            .dynamic
            .note_kernel_neighbor_divergence(key, GENUINE_MAC);

        // Case A: Go snapshot carries `key` in unusable `failed` state with no MAC.
        let mut snap_failed = base_snapshot(vec![crate::NeighborSnapshot {
            interface: "ge-0-0-1".to_string(),
            ifindex,
            family: "inet".to_string(),
            ip: ip_str.to_string(),
            mac: String::new(),
            state: "failed".to_string(),
            router: false,
            link_local: false,
        }]);
        assert!(coord.fence_snapshot_neighbors(&mut snap_failed, Some(&snap1.neighbors)));
        assert_eq!(snap_failed.neighbors.len(), 1);
        assert_eq!(snap_failed.neighbors[0].mac, genuine_mac_str);
        assert_eq!(snap_failed.neighbors[0].state, "reachable");
        coord
            .refresh_runtime_snapshot_disarmed(&snap_failed)
            .unwrap();
        assert_eq!(
            coord.forwarding.neighbors.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC)
        );
        assert_eq!(
            coord.neighbors.dynamic.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC),
            "snapshot refresh must NOT delete diverged key from dynamic_neighbors"
        );

        // Case B: Go snapshot omits `key` completely (`raw = []`).
        let mut snap_omitted = base_snapshot(vec![]);
        assert!(coord.fence_snapshot_neighbors(&mut snap_omitted, Some(&snap1.neighbors)));
        assert_eq!(
            snap_omitted.neighbors.len(),
            1,
            "fence_snapshot_neighbors must carry forward omitted diverged row"
        );
        assert_eq!(snap_omitted.neighbors[0].mac, genuine_mac_str);

        // Even if refresh_runtime_snapshot_disarmed is called with an omitted
        // raw snapshot directly, BOTH forwarding.neighbors AND dynamic_neighbors
        // must retain G (catches snapshot_refresh.rs next_manager_keys bug).
        let raw_omitted = base_snapshot(vec![]);
        coord
            .refresh_runtime_snapshot_disarmed(&raw_omitted)
            .unwrap();
        assert_eq!(
            coord.forwarding.neighbors.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC)
        );
        assert_eq!(
            coord.neighbors.dynamic.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC),
            "next_manager_keys must include diverged keys retained by populate_neighbors"
        );

        // `fenced_neighbor_snapshots` also carries forward omitted diverged rows.
        let carried = coord.fenced_neighbor_snapshots(&[], &snap1.neighbors);
        assert_eq!(carried.len(), 1);
        assert_eq!(carried[0].mac, genuine_mac_str);
    }

    /// #19231: `neighbor_resolver::apply_resolver_action` must NEVER revoke
    /// held `G` AND must NEVER mint a wildcard (`mac: None`) probe token across
    /// `RevokeAndProbe`, `ProbeOnStale`, and `ProbeOnly` while `key` is
    /// kernel-diverged.
    #[test]
    fn neighbor_resolver_diverged_arms_never_revoke_or_mint_wildcard_token_19231() {
        use super::super::neighbor_resolver::{
            ResolveAction, ResolveItem, ResolverCounters, apply_resolver_action,
        };

        let ip = IpAddr::V4(Ipv4Addr::new(10, 99, 192, 60));
        let key = (IFINDEX, ip);
        let item = ResolveItem {
            ifindex: IFINDEX,
            hop: ip,
            iface_name: "ge-0-0-0".to_string(),
            epoch: 1,
            priority: false,
        };

        for action in [
            ResolveAction::RevokeAndProbe,
            ResolveAction::ProbeOnStale,
            ResolveAction::ProbeOnly,
        ] {
            let neighbors = ShardedNeighborMap::new();
            let epoch_gen = AtomicU64::new(1);
            let counters = ResolverCounters::default();
            assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: GENUINE_MAC }));
            neighbors.note_kernel_neighbor_divergence(key, GENUINE_MAC);
            let now_ns = monotonic_nanos();
            // Existing MAC-bound token for G must NOT be upgraded to wildcard.
            neighbors.record_neighbor_probe_for_mac(key, Some(GENUINE_MAC), now_ns);

            let probe_calls = std::sync::atomic::AtomicUsize::new(0);
            let probe = |_: &str, _: i32, _: IpAddr| -> bool {
                probe_calls.fetch_add(1, Ordering::Relaxed);
                true
            };
            apply_resolver_action(&neighbors, &epoch_gen, &counters, &item, action, 1, &probe);
            assert_eq!(
                neighbors.get(&key).map(|e| e.mac),
                Some(GENUINE_MAC),
                "diverged {action:?} must keep held G"
            );
            assert_eq!(
                probe_calls.load(Ordering::Relaxed),
                0,
                "diverged {action:?} must not trigger kernel ARP probe"
            );
            assert!(
                !neighbors.peek_arp_reply_solicited_for_mac(&key, Some(ATTACK_MAC), now_ns),
                "diverged {action:?} must NEVER mint wildcard token authorizing attacker A"
            );
        }

        // Positive control: non-diverged RevokeAndProbe still revokes + probes.
        let neighbors = ShardedNeighborMap::new();
        let epoch_gen = AtomicU64::new(1);
        let counters = ResolverCounters::default();
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: GENUINE_MAC }));
        let probe_calls = std::sync::atomic::AtomicUsize::new(0);
        let probe = |_: &str, _: i32, _: IpAddr| -> bool {
            probe_calls.fetch_add(1, Ordering::Relaxed);
            true
        };
        apply_resolver_action(
            &neighbors,
            &epoch_gen,
            &counters,
            &item,
            ResolveAction::RevokeAndProbe,
            1,
            &probe,
        );
        assert!(neighbors.get(&key).is_none());
        assert_eq!(probe_calls.load(Ordering::Relaxed), 1);
    }

    /// #19231: verify `last_seen_ns` advancement/preservation across RX fast
    /// learn, XSK NDP NA, `bulk_replace_neighbors`, `insert_confirmed_if_unchanged`,
    /// atomic `remove_if_mac_matches_unseen_since` TOCTOU defense, and
    /// `handle_refused_probe_with_solicit` post-drop verification clearing.
    #[test]
    fn liveness_preserved_across_rx_xsk_bulk_replace_and_confirmed_insert_19231() {
        let neighbors = ShardedNeighborMap::new();
        let ip4 = IpAddr::V4(Ipv4Addr::new(10, 99, 192, 70));
        let key4 = (IFINDEX, ip4);
        let t0 = 600_000_000_000u64;

        assert!(neighbors.insert_if_changed(key4, NeighborEntry { mac: GENUINE_MAC }));
        neighbors.note_kernel_neighbor_divergence(key4, GENUINE_MAC);

        // 1. `get_with_capacity_for_rx_learn`: matching MAC advances last_seen_ns;
        //    differing MAC does NOT advance last_seen_ns.
        let _ = neighbors.get_with_capacity_for_rx_learn(&key4, ATTACK_MAC, t0 + 50);
        assert_eq!(neighbors.last_seen_ns_for_mac(&key4, GENUINE_MAC), Some(0));
        let _ = neighbors.get_with_capacity_for_rx_learn(&key4, GENUINE_MAC, t0 + 100);
        assert_eq!(
            neighbors.last_seen_ns_for_mac(&key4, GENUINE_MAC),
            Some(t0 + 100)
        );

        // 2. `insert_ndp_na_if_override_allows_at`: same-MAC refresh advances last_seen_ns.
        assert_eq!(
            neighbors.insert_ndp_na_if_override_allows_at(
                key4,
                NeighborEntry { mac: GENUINE_MAC },
                false,
                false,
                None,
                t0 + 200,
            ),
            Some(false)
        );
        assert_eq!(
            neighbors.last_seen_ns_for_mac(&key4, GENUINE_MAC),
            Some(t0 + 200)
        );

        // 3. `bulk_replace_neighbors`: same-MAC replace preserves last_seen_ns
        //    AND kernel_diverged.
        neighbors.bulk_replace_neighbors(
            &[key4],
            &[(IFINDEX, ip4, NeighborEntry { mac: GENUINE_MAC })],
        );
        assert_eq!(
            neighbors.last_seen_ns_for_mac(&key4, GENUINE_MAC),
            Some(t0 + 200)
        );
        assert!(neighbors.is_kernel_diverged_for_held(&key4, GENUINE_MAC));

        // 4. `insert_confirmed_if_unchanged`: same-MAC refresh preserves/advances
        //    last_seen_ns (never zeroes it!) and clears kernel_diverged.
        let epoch_gen = AtomicU64::new(7);
        assert!(neighbors.insert_confirmed_if_unchanged(
            key4,
            NeighborEntry { mac: GENUINE_MAC },
            &epoch_gen,
            7,
        ));
        let seen_after = neighbors
            .last_seen_ns_for_mac(&key4, GENUINE_MAC)
            .expect("entry present");
        assert!(
            seen_after >= t0 + 200,
            "insert_confirmed_if_unchanged must preserve/advance last_seen_ns rather than zeroing it"
        );
        assert!(!neighbors.is_kernel_diverged_for_held(&key4, GENUINE_MAC));

        // 5. Atomic TOCTOU guard: `remove_if_mac_matches_unseen_since` refuses
        //    removal when last_seen_ns > unseen_since_ns, and removes when <=.
        assert!(
            !neighbors.remove_if_mac_matches_unseen_since(
                &key4,
                GENUINE_MAC,
                seen_after.saturating_sub(1),
            ),
            "liveness strictly newer than unseen_since_ns must block drop"
        );
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
        assert!(neighbors.remove_if_mac_matches_unseen_since(&key4, GENUINE_MAC, seen_after));
        assert!(neighbors.get(&key4).is_none());

        // 6. Concurrent RX liveness during `handle_refused_probe_with_solicit`
        //    disarms active verification while preserving `kernel_diverged`.
        assert!(neighbors.insert_if_changed(key4, NeighborEntry { mac: GENUINE_MAC }));
        neighbors.note_kernel_neighbor_divergence(key4, GENUINE_MAC);
        let solicit = |_: i32, _: IpAddr, _: [u8; 6]| -> bool { true };
        assert!(!handle_refused_probe_with_solicit(
            &neighbors,
            key4,
            GENUINE_MAC,
            t0,
            false,
            &solicit,
        ));
        assert!(neighbors.refresh_rx_learned_pair(&[key4], GENUINE_MAC, t0 + 1_000_000));
        assert!(!handle_refused_probe_with_solicit(
            &neighbors,
            key4,
            GENUINE_MAC,
            t0 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1_000_000,
            false,
            &solicit,
        ));
        assert_eq!(neighbors.get(&key4).map(|e| e.mac), Some(GENUINE_MAC));
        assert!(neighbors.is_kernel_diverged_for_held(&key4, GENUINE_MAC));
    }

    /// #19231: `sweep_refused_probe_verifications` must:
    ///   (a) prune stale verifications >= 60 s fail-closed BEFORE the >= 5 s
    ///       `DropHeld` branch (VM pause / clock jump keeps `G`),
    ///   (b) honor the 1.5 s backoff on failed TX (`last_attempt_ns`) so a
    ///       failing socket cannot spin, and
    ///   (c) let a Go-managed neighbor converge cleanly `G -> G2` once dead `G`
    ///       drops and post-drop resolution learns `G2` (`fenced_neighbor_mac`
    ///       does NOT resurrect dead `G`).
    #[test]
    fn sweep_60s_prune_failed_backoff_gen_bump_and_go_failover_19231() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 99, 192, 90));
        let key = (IFINDEX, ip);
        let t0 = 700_000_000_000u64;

        // (a) >= 60 s VM pause: fail closed, prune verification, keep G, no gen bump.
        let neighbors = ShardedNeighborMap::new();
        let epoch_gen = AtomicU64::new(5);
        let drops = std::sync::atomic::AtomicUsize::new(0);
        let on_drop = |_: (i32, IpAddr), _: u64| {
            drops.fetch_add(1, Ordering::Relaxed);
        };
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: GENUINE_MAC }));
        assert!(!handle_refused_probe_with_solicit(
            &neighbors,
            key,
            GENUINE_MAC,
            t0,
            false,
            &|_, _, _| true,
        ));
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t0 + super::super::sharded_neighbor::REFUSED_PROBE_VERIFY_MAX_AGE_NS,
            false,
            &|_, _, _| true,
            &on_drop,
        );
        assert_eq!(
            neighbors.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC),
            "60s VM pause must prune verification fail-closed instead of dropping G"
        );
        assert!(!neighbors.has_refused_probe_verifications());
        assert_eq!(epoch_gen.load(Ordering::Relaxed), 5);
        assert_eq!(drops.load(Ordering::Relaxed), 0);

        // (b) Failed TX honors 1.5 s backoff via `last_attempt_ns` (no spin).
        let neighbors = ShardedNeighborMap::new();
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let fail_solicit = |_: i32, _: IpAddr, _: [u8; 6]| -> bool {
            attempts.fetch_add(1, Ordering::Relaxed);
            false
        };
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: GENUINE_MAC }));
        assert!(!handle_refused_probe_with_solicit(
            &neighbors,
            key,
            GENUINE_MAC,
            t0,
            false,
            &fail_solicit,
        ));
        assert_eq!(attempts.load(Ordering::Relaxed), 1);
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t0 + 500_000_000,
            false,
            &fail_solicit,
            &on_drop,
        );
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t0 + 1_499_999_999,
            false,
            &fail_solicit,
            &on_drop,
        );
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            1,
            "failed TX must honor 1.5s backoff instead of spinning every tick"
        );
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t0 + 1_500_000_000,
            false,
            &fail_solicit,
            &on_drop,
        );
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
        assert_eq!(
            neighbors.refused_probe_solicits_sent(&key, GENUINE_MAC),
            Some(0)
        );

        // (c) Go-managed genuine failover G -> G2 converges at 5 s without
        //     `fenced_neighbor_mac` resurrecting dead G.
        let mut coord = super::super::Coordinator::new();
        assert!(coord.apply_manager_neighbors(
            true,
            1,
            &[(IFINDEX, ip, NeighborEntry { mac: GENUINE_MAC })],
        ));
        coord
            .neighbors
            .dynamic
            .note_kernel_neighbor_divergence(key, GENUINE_MAC);
        assert!(!handle_refused_probe_with_solicit(
            coord.neighbors.dynamic.as_ref(),
            key,
            GENUINE_MAC,
            t0,
            false,
            &|_, _, _| true,
        ));
        let gen_before = coord.neighbors.generation.load(Ordering::Relaxed);
        let dropped = std::sync::atomic::AtomicBool::new(false);
        sweep_refused_probe_verifications(
            coord.neighbors.dynamic.as_ref(),
            coord.neighbors.generation.as_ref(),
            t0 + REFUSED_PROBE_VERIFY_WINDOW_NS,
            false,
            &|_, _, _| true,
            &|k, _| {
                if k == key {
                    dropped.store(true, Ordering::Relaxed);
                }
            },
        );
        assert!(dropped.load(Ordering::Relaxed));
        assert_eq!(
            coord.neighbors.generation.load(Ordering::Relaxed),
            gen_before + 1
        );
        assert!(coord.neighbors.dynamic.get(&key).is_none());

        // Simulate post-drop resolution learning G2 into dynamic_neighbors.
        let monitored = FastSet::from_iter([IFINDEX]);
        let ip4 = match ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => unreachable!(),
        };
        assert_eq!(
            parse_neighbor_msg_with_verify_at(
                28,
                &newneigh_v4_body(IFINDEX, ip4, Some(FAILOVER_MAC), NUD_REACHABLE),
                &monitored,
                &coord.neighbors.dynamic,
                &|_, _, _, _| {},
                t0 + REFUSED_PROBE_VERIFY_WINDOW_NS + 1_000_000,
            ),
            NeighborMsgEffect::Upserted
        );
        // `fenced_neighbor_mac` adopts post-drop G2 rather than resurrecting
        // dead G, and Go's next replace=true push converges both tables to G2.
        assert_eq!(
            super::super::forwarding_build::fenced_neighbor_mac(
                Some(&coord.forwarding),
                Some(coord.neighbors.dynamic.as_ref()),
                key,
                FAILOVER_MAC,
                false,
            ),
            FAILOVER_MAC,
            "fenced_neighbor_mac must adopt post-drop G2 instead of resurrecting dead G"
        );
        assert!(coord.apply_manager_neighbors(
            true,
            2,
            &[(IFINDEX, ip, NeighborEntry { mac: FAILOVER_MAC })],
        ));
        assert_eq!(
            coord.forwarding.neighbors.get(&key).map(|e| e.mac),
            Some(FAILOVER_MAC)
        );
        assert_eq!(
            coord.neighbors.dynamic.get(&key).map(|e| e.mac),
            Some(FAILOVER_MAC)
        );
    }

    /// #19231: `insert_confirmed_if_unchanged` must enforce MAC-aware probe
    /// token matching so a MAC-bound `Some(G)` verification token can NEVER
    /// authorize overwriting `G` with attacker MAC `A` via the resolver path,
    /// while a key-only (`None`) token still authorizes a genuine move.
    #[test]
    fn confirmed_insert_rejects_mac_bound_token_for_differing_mac_19231() {
        let neighbors = ShardedNeighborMap::new();
        let key = (IFINDEX, IpAddr::V4(Ipv4Addr::new(10, 99, 192, 95)));
        let epoch_gen = AtomicU64::new(3);
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: GENUINE_MAC }));

        // Mint a MAC-bound verification token for G (as held-MAC verification does).
        let now_ns = monotonic_nanos();
        neighbors.record_neighbor_probe_for_mac(key, Some(GENUINE_MAC), now_ns);
        assert!(
            !neighbors.insert_confirmed_if_unchanged(
                key,
                NeighborEntry { mac: ATTACK_MAC },
                &epoch_gen,
                3,
            ),
            "MAC-bound Some(G) token must NOT authorize overwriting G with differing MAC A"
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(GENUINE_MAC));

        // Positive control: a key-only (None) token still authorizes a genuine move.
        neighbors.record_neighbor_probe(key, monotonic_nanos());
        assert!(
            neighbors.insert_confirmed_if_unchanged(
                key,
                NeighborEntry { mac: FAILOVER_MAC },
                &epoch_gen,
                3,
            ),
            "key-only probe token must still authorize genuine MAC failover"
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(FAILOVER_MAC));
    }

    /// #19231: when the active-verification `AF_PACKET` RX observer overflows
    /// (`tp_drops > 0` or `drained == HELD_MAC_REPLY_MAX_DRAIN_PER_TICK`),
    /// both `handle_refused_probe_with_solicit` and
    /// `sweep_refused_probe_verifications` must fail closed (defer `DropHeld`)
    /// so a spoofed ARP/NA flood blinding the observer cannot evict live `G`;
    /// once overflow clears (`false`), dead `G` drops normally.
    #[test]
    fn observer_overflow_defers_drop_held_fail_closed_19231() {
        let key = (IFINDEX, IpAddr::V4(Ipv4Addr::new(10, 99, 192, 96)));
        let t0 = 800_000_000_000u64;
        let solicit = |_: i32, _: IpAddr, _: [u8; 6]| -> bool { true };

        // Part A: sweep defers DropHeld on overflow, then drops cleanly when clear.
        let neighbors = ShardedNeighborMap::new();
        let epoch_gen = AtomicU64::new(20);
        let drops = std::sync::atomic::AtomicUsize::new(0);
        let on_drop = |_: (i32, IpAddr), _: u64| {
            drops.fetch_add(1, Ordering::Relaxed);
        };
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: GENUINE_MAC }));
        assert!(!handle_refused_probe_with_solicit(
            &neighbors,
            key,
            GENUINE_MAC,
            t0,
            false,
            &solicit,
        ));
        let t_drop = t0 + REFUSED_PROBE_VERIFY_WINDOW_NS;
        // Overflowed handle_refused_probe_with_solicit defers DropHeld.
        assert!(
            !handle_refused_probe_with_solicit(
                &neighbors,
                key,
                GENUINE_MAC,
                t_drop,
                true,
                &solicit
            ),
            "observer_overflowed=true must defer DropHeld in handle_refused_probe_with_solicit"
        );
        assert_eq!(neighbors.get(&key).map(|e| e.mac), Some(GENUINE_MAC));
        assert!(refused_probe_verification_pending(
            &neighbors,
            &key,
            GENUINE_MAC
        ));

        // Overflowed sweep defers DropHeld, does not bump gen, does not invoke on_drop.
        sweep_refused_probe_verifications(&neighbors, &epoch_gen, t_drop, true, &solicit, &on_drop);
        assert_eq!(
            neighbors.get(&key).map(|e| e.mac),
            Some(GENUINE_MAC),
            "observer_overflowed=true must defer DropHeld in sweep"
        );
        assert_eq!(epoch_gen.load(Ordering::Relaxed), 20);
        assert_eq!(drops.load(Ordering::Relaxed), 0);

        // Once overflow clears (observer_overflowed=false), sweep drops dead G normally.
        sweep_refused_probe_verifications(
            &neighbors,
            &epoch_gen,
            t_drop + 500_000_000,
            false,
            &solicit,
            &on_drop,
        );
        assert!(neighbors.get(&key).is_none());
        assert_eq!(epoch_gen.load(Ordering::Relaxed), 21);
        assert_eq!(drops.load(Ordering::Relaxed), 1);

        // Part B: handle_refused_probe_with_solicit proceeds normally when false.
        let neighbors = ShardedNeighborMap::new();
        assert!(neighbors.insert_if_changed(key, NeighborEntry { mac: GENUINE_MAC }));
        assert!(!handle_refused_probe_with_solicit(
            &neighbors,
            key,
            GENUINE_MAC,
            t0,
            false,
            &solicit,
        ));
        assert!(handle_refused_probe_with_solicit(
            &neighbors,
            key,
            GENUINE_MAC,
            t_drop,
            false,
            &solicit,
        ));
        assert!(neighbors.get(&key).is_none());
    }
}
