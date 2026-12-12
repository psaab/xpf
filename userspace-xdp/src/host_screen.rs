//! Host-bound stateless malformed-packet screen predicates for the XDP shim.
//!
//! #16009: every terminal kernel-PASS arm in `userspace-xdp/src/lib.rs` hands
//! the packet directly to the host kernel stack, bypassing worker screen stage
//! 10 (`userspace-dp/src/screen/`). This `core`-only module implements the
//! 1-for-1 stateless malformed-packet parity predicates and pure disposition
//! logic shared between the BPF shim (`host_screen_gate` /
//! `xpf_global_host_screen_policy` and its bounded L3/extension scanners) and
//! the host-compiled Rust parity suite
//! (`userspace-dp/src/afxdp/frame/tests_shim_host_screen_16009.rs`).
//!
//! Nothing in here may depend on `aya`, on BPF maps, or on `std` so the exact
//! code executed in the kernel is directly executable on the host.
//!
//! Bit-layout contract (mirrored in `pkg/dataplane/userspace/host_screen.go`):
//! - bit 0: `HOST_SCREEN_PING_DEATH`
//! - bit 1: `HOST_SCREEN_TEARDROP`
//! - bit 2: `HOST_SCREEN_ICMP_FRAG`
//! - bit 3: `HOST_SCREEN_SYN_FRAG`
//! - bit 4: `HOST_SCREEN_SOURCE_ROUTE`
//! - bit 5: `HOST_SCREEN_SYN_FIN`
//! - bit 6: `HOST_SCREEN_NO_FLAG`
//! - bit 7: `HOST_SCREEN_FIN_NO_ACK`
//! - bit 8: `HOST_SCREEN_WINNUKE`
//! - bit 9: `HOST_SCREEN_ALARM_ONLY` (profile-wide `alarm-without-drop`)

/// Per-zone bitmask bits published in `userspace_host_screen` (`HashMap<u32, u16>`).
pub const HOST_SCREEN_PING_DEATH: u16 = 1 << 0;
pub const HOST_SCREEN_TEARDROP: u16 = 1 << 1;
pub const HOST_SCREEN_ICMP_FRAG: u16 = 1 << 2;
pub const HOST_SCREEN_SYN_FRAG: u16 = 1 << 3;
pub const HOST_SCREEN_SOURCE_ROUTE: u16 = 1 << 4;
pub const HOST_SCREEN_SYN_FIN: u16 = 1 << 5;
pub const HOST_SCREEN_NO_FLAG: u16 = 1 << 6;
pub const HOST_SCREEN_FIN_NO_ACK: u16 = 1 << 7;
pub const HOST_SCREEN_WINNUKE: u16 = 1 << 8;
pub const HOST_SCREEN_ALARM_ONLY: u16 = 1 << 9;

/// Mask of all 9 independent malformed-packet check bits (bits 0..=8).
pub const HOST_SCREEN_ALL_CHECKS: u16 = 0x01FF;

/// Substituted default for missing/inert screen profiles, unresolved zones,
/// and unpopulated-map attach windows, matching
/// `ScreenProfile::conservative_default()` in `userspace-dp/src/screen/packet.rs`:
/// all threshold-free malformed checks enabled EXCEPT `icmp-fragment`.
pub const HOST_SCREEN_CONSERVATIVE_DEFAULT: u16 =
    HOST_SCREEN_ALL_CHECKS & !HOST_SCREEN_ICMP_FRAG;

/// Populated-map sentinel key (`0`, never returned by `config.StableZoneID`)
/// written by Go after publishing all desired zone rows into
/// `userspace_host_screen`. When a resolved zone misses `userspace_host_screen`:
/// - sentinel `0` absent (attach-to-first-sync window or aborted bootstrap):
///   enforce `HOST_SCREEN_CONSERVATIVE_DEFAULT` + fail-closed `parse_err` drop;
/// - sentinel `0` present (`!= 0`): map is populated, so the missing zone is
///   genuinely unscreened (`Pass`).
pub const HOST_SCREEN_POPULATED_SENTINEL_KEY: u32 = 0;
#[allow(dead_code)]
pub const HOST_SCREEN_POPULATED_SENTINEL_VAL: u16 = 1;

/// Return bit flags for `scan_ipv4_options_raw` / `scan_ipv4_opts`.
pub const IPV4_OPT_SCAN_SOURCE_ROUTE: u32 = 1 << 0;
pub const IPV4_OPT_SCAN_MALFORMED: u32 = 1 << 1;

/// Packed `u64` return bit flags for `scan_ipv6_ext_chain_raw` /
/// `scan_ipv6_screen`.
///
/// Layout:
/// - bit  0: `V6_SCAN_IS_FRAGMENT`
/// - bit  1: `V6_SCAN_IS_FIRST_FRAGMENT`
/// - bit  2: `V6_SCAN_MORE_FRAGMENTS`
/// - bit  3: `V6_SCAN_SAW_SOURCE_ROUTE`
/// - bit  4: `V6_SCAN_AH_PRESENT`
/// - bit  5: `V6_SCAN_MULTIPLE_NON_ATOMIC`
/// - bits  8..16: effective wire protocol (`u8`)
/// - bits 16..32: governing fragment byte offset (`u16`, `word & 0xFFF8`)
/// - bits 32..48: governing fragment data length (`u16`, saturating `payload_len - frag_data_off`)
pub const V6_SCAN_IS_FRAGMENT: u64 = 1 << 0;
pub const V6_SCAN_IS_FIRST_FRAGMENT: u64 = 1 << 1;
pub const V6_SCAN_MORE_FRAGMENTS: u64 = 1 << 2;
pub const V6_SCAN_SAW_SOURCE_ROUTE: u64 = 1 << 3;
pub const V6_SCAN_AH_PRESENT: u64 = 1 << 4;
pub const V6_SCAN_MULTIPLE_NON_ATOMIC: u64 = 1 << 5;

const PROTO_ICMP: u8 = 1;
const PROTO_AH: u8 = 51;
const PROTO_ICMPV6: u8 = 58;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;
const TCP_URG: u8 = 0x20;
// #19471: 6 RFC 9293 control bits (FIN..URG), excluding ECN (ECE 0x40, CWR 0x80).
const TCP_CTRL_FLAGS_MASK: u8 = 0x3F;
const WINNUKE_DST_PORT: u16 = 139;

const IPOPT_EOOL: u8 = 0;
const IPOPT_NOP: u8 = 1;
const IPOPT_LSRR: u8 = 131;
const IPOPT_SSRR: u8 = 137;

const MAX_IPV6_EXT_HDRS: usize = 7;
const NEXTHDR_HOP: u8 = 0;
const NEXTHDR_ROUTING: u8 = 43;
const NEXTHDR_FRAGMENT: u8 = 44;
const NEXTHDR_AUTH: u8 = 51;
const NEXTHDR_NONE: u8 = 59;
const NEXTHDR_DEST: u8 = 60;
const NEXTHDR_MOBILITY: u8 = 135;
const NEXTHDR_HIP: u8 = 139;
const NEXTHDR_SHIM6: u8 = 140;
const NEXTHDR_EXP1: u8 = 253;
const NEXTHDR_EXP2: u8 = 254;

/// Decoded per-packet stateless screen inputs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostScreenFacts {
    pub is_fragment: bool,
    pub is_first_fragment: bool,
    pub more_fragments: bool,
    pub frag_offset_bytes: u32,
    pub frag_data_len: u32,
    pub pod_extent: u32,
    pub wire_protocol: u8,
    pub saw_source_route: bool,
    pub tcp_flags_known: bool,
    pub tcp_flags: u8,
    pub dst_port: u16,
    pub malformed_ipv4_options: bool,
    pub multiple_ipv6_non_atomic: bool,
    pub tiny_declared_unknown: bool,
}

impl HostScreenFacts {
    /// Whether this packet tripped a fail-closed extractor error
    /// (`TruncatedIpv4Header` malformed options, `MultipleIpv6FragmentHeaders`,
    /// or `TinyFirstFragmentFlagsUnknown`).
    #[inline(always)]
    pub const fn has_parse_error(&self) -> bool {
        self.malformed_ipv4_options
            || self.multiple_ipv6_non_atomic
            || (self.tiny_declared_unknown && self.is_first_fragment)
    }
}

/// Disposition decided by the shim's host-bound malformed screen gate.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HostScreenDisposition {
    Pass,
    Alarm,
    Drop,
}

/// Compute the bitmask of ordinary stateless screen checks tripped by `facts`.
///
/// Matches worker stage-10 stateless predicates in `userspace-dp/src/screen/stateless.rs`
/// (`check_ping_of_death`, `check_teardrop`, `check_icmp_fragment`,
/// `check_source_route`, `check_tcp_flag_screens`).
#[inline(always)]
pub fn host_malformed_verdict(facts: &HostScreenFacts) -> u16 {
    let mut trips: u16 = 0;

    if facts.is_fragment {
        if facts.frag_offset_bytes.saturating_add(facts.pod_extent) > 65_535 {
            trips |= HOST_SCREEN_PING_DEATH;
        }
        if facts.frag_data_len == 0 || (facts.more_fragments && (facts.frag_data_len & 7) != 0) {
            trips |= HOST_SCREEN_TEARDROP;
        }
        if facts.wire_protocol == PROTO_ICMP || facts.wire_protocol == PROTO_ICMPV6 {
            trips |= HOST_SCREEN_ICMP_FRAG;
        }
    }

    if facts.saw_source_route && !facts.malformed_ipv4_options {
        trips |= HOST_SCREEN_SOURCE_ROUTE;
    }

    if facts.tcp_flags_known {
        let tf = facts.tcp_flags;
        let fin = (tf & TCP_FIN) as u16;
        let syn = ((tf & TCP_SYN) >> 1) as u16;
        let ack = ((tf & TCP_ACK) >> 4) as u16;
        let urg = ((tf & TCP_URG) >> 5) as u16;

        trips |= ((facts.is_first_fragment as u16) & syn) * HOST_SCREEN_SYN_FRAG;
        trips |= (syn & fin) * HOST_SCREEN_SYN_FIN;
        trips |= (((tf & TCP_CTRL_FLAGS_MASK) == 0) as u16) * HOST_SCREEN_NO_FLAG;
        trips |= (fin & (ack ^ 1)) * HOST_SCREEN_FIN_NO_ACK;
        trips |= (urg & ((facts.dst_port == WINNUKE_DST_PORT) as u16)) * HOST_SCREEN_WINNUKE;
    }

    trips
}

/// Resolve the shim disposition for
/// `(zone_known, map_populated, row_present, zone_mask, trips, parse_err)`.
///
/// Semantics match worker stage 10 + fail-closed conservative default when the
/// ingress zone is unresolved or `userspace_host_screen` has not yet been
/// populated by Go (attach-to-first-sync / aborted bootstrap):
/// 1. Resolved zone with an explicit row (`zone_known && row_present`):
///    - fail-closed extractor errors (`parse_err`) Drop unconditionally
///      (ignoring ordinary mask bits and `HOST_SCREEN_ALARM_ONLY`);
///    - `(trips & zone_mask & HOST_SCREEN_ALL_CHECKS) == 0`: Pass;
///    - `(zone_mask & HOST_SCREEN_ALARM_ONLY) != 0`: Alarm (count + Pass);
///    - otherwise: Drop.
/// 2. Unresolved zone (`!zone_known`, e.g., fabric parent, 802.1Q VID-0 on an
///    untagged interface, or `!ZoneSetValidated`) OR unpopulated map
///    (`zone_known && !row_present && !map_populated`):
///    - `parse_err || (trips & HOST_SCREEN_CONSERVATIVE_DEFAULT) != 0`: Drop
///      (closes fail-open on malformed IPv4 opts / duplicate IPv6 non-atomic
///      frags / tiny TCP first frags while preserving legitimate fragmented
///      ICMP excluded from `HOST_SCREEN_CONSERVATIVE_DEFAULT`);
///    - otherwise: Pass.
/// 3. Resolved zone with populated map and no row (`zone_known && map_populated && !row_present`):
///    - Pass (genuinely unscreened zone).
///
/// Takes explicit booleans + `u16` instead of `Option<u16>` so LLVM's BPF
/// backend never lowers `None` with an `undef` payload register across a
/// `bpf_map_lookup_elem` merge (`R1 !read_ok`).
#[inline(always)]
pub fn host_malformed_disposition(
    zone_known: bool,
    map_populated: bool,
    row_present: bool,
    zone_mask: u16,
    trips: u16,
    parse_err: bool,
) -> HostScreenDisposition {
    let ordinary_trips = trips & HOST_SCREEN_ALL_CHECKS;
    if zone_known && row_present {
        if parse_err {
            return HostScreenDisposition::Drop;
        }
        if (ordinary_trips & zone_mask & HOST_SCREEN_ALL_CHECKS) == 0 {
            return HostScreenDisposition::Pass;
        }
        if (zone_mask & HOST_SCREEN_ALARM_ONLY) != 0 {
            return HostScreenDisposition::Alarm;
        }
        return HostScreenDisposition::Drop;
    }
    if !zone_known || !map_populated {
        if parse_err || (ordinary_trips & HOST_SCREEN_CONSERVATIVE_DEFAULT) != 0 {
            return HostScreenDisposition::Drop;
        }
        return HostScreenDisposition::Pass;
    }
    HostScreenDisposition::Pass
}

/// Bounded IPv4 options TLV walk over a copied 40-byte stack buffer
/// (`opt_len_total` in `1..=40`, `opt_avail` = captured option bytes available
/// in `opts[..opt_avail]`), matching `userspace-dp/src/screen/extract.rs:242-300`
/// (#2973/#4543/#15947).
///
/// Operating on a stack `[u8; 40]` buffer lets the BPF shim verify the 40-step
/// TLV walk ONCE inside `BTF_FUNC_GLOBAL` `xpf_global_scan_ipv4_opts_buf` with
/// zero `xdp_md` context argument (compatible with non-BTF kernels) and zero
/// `BPF_JGE` packet-pointer bounds checks (compatible with Linux 7.0).
///
/// Returns:
/// - `0`: benign well-formed options
/// - `IPV4_OPT_SCAN_SOURCE_ROUTE`: well-formed options containing LSRR (131) or SSRR (137)
/// - `IPV4_OPT_SCAN_MALFORMED`: malformed TLV (missing length byte, length < 2,
///   LSRR/SSRR length < 3, or length overrunning the options region), even if a
///   valid LSRR/SSRR appeared earlier in the option list (#15947).
#[inline(always)]
pub fn scan_ipv4_options_buf(opts: &[u8; 40], opt_avail: usize, opt_len_total: usize) -> u32 {
    if opt_len_total == 0 || opt_len_total > 40 {
        return 0;
    }
    let avail = if opt_avail > 40 { 40 } else { opt_avail };
    let mut pos: usize = 0;
    let mut saw_sr: u32 = 0;
    while pos < opt_len_total && pos < 40 {
        if pos >= avail {
            return IPV4_OPT_SCAN_MALFORMED;
        }
        let kind = opts[pos];
        if kind == IPOPT_EOOL {
            break;
        }
        if kind == IPOPT_NOP {
            pos += 1;
            continue;
        }
        if pos + 1 >= opt_len_total || pos + 1 >= avail {
            return IPV4_OPT_SCAN_MALFORMED;
        }
        let opt_len = opts[pos + 1] as usize;
        let is_sr = (kind == IPOPT_LSRR || kind == IPOPT_SSRR) as usize;
        let min_len = 2 + is_sr;
        if opt_len < min_len || pos + opt_len > opt_len_total {
            return IPV4_OPT_SCAN_MALFORMED;
        }
        saw_sr |= is_sr as u32;
        pos += opt_len;
    }
    saw_sr
}

/// Bounded IPv4 options TLV walk over a raw packet window (`opt_len_total` in
/// `1..=40`), delegating to `scan_ipv4_options_buf` so host parity tests run
/// the exact same TLV logic executed inside `xpf_global_scan_ipv4_opts_buf`.
///
/// # Safety
/// `data..data_end` must be a valid readable memory window.
#[allow(dead_code)]
#[inline(always)]
pub unsafe fn scan_ipv4_options_raw(
    data: usize,
    data_end: usize,
    opt_start: usize,
    opt_len_total: usize,
) -> u32 {
    if opt_start > 128 || opt_len_total == 0 || opt_len_total > 40 {
        return 0;
    }
    let pkt_len = data_end.saturating_sub(data);
    let avail = pkt_len.saturating_sub(opt_start).min(opt_len_total);
    let mut buf = [0u8; 40];
    let mut i = 0;
    while i < avail {
        buf[i] = unsafe { *((data + opt_start + i) as *const u8) };
        i += 1;
    }
    scan_ipv4_options_buf(&buf, avail, opt_len_total)
}

/// Fixed-size, padding-free state passed across `xpf_global_scan_ipv6_step_buf`
/// so each IPv6 extension-header iteration is verified once independently
/// without taking `xdp_md`.
///
/// `packed` carries the `V6_SCAN_*` bits in `0..48` plus the current
/// next-header protocol byte in bits `56..64`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct V6ScanState {
    pub packed: u64,
    pub offset: u32,
    pub l3_offset: u16,
    pub payload_len: u16,
}

const _: [(); 16] = [(); core::mem::size_of::<V6ScanState>()];

impl V6ScanState {
    #[inline(always)]
    pub const fn new(l3_offset: u16, payload_len: u16, first_nh: u8) -> Self {
        Self {
            packed: (first_nh as u64) << 56,
            offset: (l3_offset as u32) + 40,
            l3_offset,
            payload_len,
        }
    }

    /// Finalize `packed` after the walk terminates: resolves the effective
    /// wire protocol into bits `8..16` (AH overrides to 51, governing non-first
    /// fragment keeps its NextHdr, otherwise the resolved terminal protocol)
    /// and clears the working protocol byte in bits `56..64`.
    #[inline(always)]
    pub const fn finalize(self) -> u64 {
        let mut packed = self.packed;
        let protocol = ((packed >> 56) & 0xff) as u8;
        packed &= !(0xffu64 << 56);
        let ah_present = (packed & V6_SCAN_AH_PRESENT) != 0;
        let gov_non_first =
            (packed & V6_SCAN_IS_FRAGMENT) != 0 && ((packed >> 16) & 0xffff) != 0;
        if ah_present {
            packed = (packed & !(0xffu64 << 8)) | ((PROTO_AH as u64) << 8);
        } else if !gov_non_first {
            packed = (packed & !(0xffu64 << 8)) | ((protocol as u64) << 8);
        }
        packed
    }
}

/// Execute ONE step of the IPv6 extension-header screen walk over an 8-byte
/// header window `hdr[..avail]` copied from `st.offset` in a packet of length
/// `pkt_cap_len`. Returns `1` if walking should continue, `0` if terminated.
#[inline(always)]
pub fn scan_ipv6_ext_step_hdr(
    hdr: &[u8; 8],
    avail: usize,
    pkt_cap_len: usize,
    st: &mut V6ScanState,
) -> u32 {
    let l3_offset = st.l3_offset as usize;
    let offset = st.offset as usize;
    if l3_offset > 64 || offset > 32_768 {
        return 0;
    }
    let protocol = ((st.packed >> 56) & 0xff) as u8;
    let set_proto = |packed: u64, next_proto: u8| -> u64 {
        (packed & !(0xffu64 << 56)) | ((next_proto as u64) << 56)
    };

    match protocol {
        NEXTHDR_HOP
        | NEXTHDR_ROUTING
        | NEXTHDR_DEST
        | NEXTHDR_MOBILITY
        | NEXTHDR_HIP
        | NEXTHDR_SHIM6
        | NEXTHDR_EXP1
        | NEXTHDR_EXP2 => {
            if avail < 4 {
                return 0;
            }
            let next_proto = hdr[0];
            let hdr_ext_len = hdr[1];
            let routing_type = hdr[2];
            let is_rh_sr =
                ((protocol == NEXTHDR_ROUTING) & ((routing_type == 0) | (routing_type == 1)))
                    as u64;
            let next_off = offset + (((hdr_ext_len as usize) + 1) * 8);
            if next_off > pkt_cap_len {
                return 0;
            }
            st.packed = set_proto(st.packed | (is_rh_sr * V6_SCAN_SAW_SOURCE_ROUTE), next_proto);
            st.offset = next_off as u32;
            1
        }
        NEXTHDR_AUTH => {
            if avail < 2 {
                return 0;
            }
            let next_proto = hdr[0];
            let ah_len = hdr[1];
            let next_off = offset + (((ah_len as usize) + 2) * 4);
            if next_off > pkt_cap_len {
                return 0;
            }
            st.packed = set_proto(st.packed | V6_SCAN_AH_PRESENT, next_proto);
            st.offset = next_off as u32;
            1
        }
        NEXTHDR_FRAGMENT => {
            if avail < 8 {
                return 0;
            }
            let next_proto = hdr[0];
            let word = u16::from_be_bytes([hdr[2], hdr[3]]);
            let frag_off_bytes = word & 0xFFF8;
            let more = (word & 0x0001) != 0;
            let non_atomic = (frag_off_bytes != 0) | more;
            let frag_end = offset + 8;

            let mut packed = st.packed;
            if non_atomic {
                if (packed & V6_SCAN_IS_FRAGMENT) == 0 {
                    let frag_data_off = frag_end.saturating_sub(l3_offset + 40);
                    let data_len =
                        (st.payload_len as usize).saturating_sub(frag_data_off) as u64;
                    let is_first = ((frag_off_bytes == 0) & more) as u64;
                    packed |= V6_SCAN_IS_FRAGMENT
                        | (is_first * V6_SCAN_IS_FIRST_FRAGMENT)
                        | ((more as u64) * V6_SCAN_MORE_FRAGMENTS)
                        | ((next_proto as u64) << 8)
                        | ((frag_off_bytes as u64) << 16)
                        | ((data_len & 0xffff) << 32);
                } else {
                    packed |= V6_SCAN_MULTIPLE_NON_ATOMIC;
                }
            }
            st.packed = set_proto(packed, next_proto);
            st.offset = frag_end as u32;
            if frag_off_bytes != 0 { 0 } else { 1 }
        }
        NEXTHDR_NONE => 0,
        _ => 0,
    }
}

/// Execute ONE step of the IPv6 extension-header screen walk over a raw packet
/// window, delegating to `scan_ipv6_ext_step_hdr` so host parity tests execute
/// the exact same step logic as `xpf_global_scan_ipv6_step_buf`.
///
/// # Safety
/// `data..data_end` must be a valid readable memory window.
#[allow(dead_code)]
#[inline(always)]
pub unsafe fn scan_ipv6_ext_step_raw(data: usize, data_end: usize, st: &mut V6ScanState) -> u32 {
    let pkt_cap_len = data_end.saturating_sub(data);
    let offset = st.offset as usize;
    let avail = pkt_cap_len.saturating_sub(offset).min(8);
    let mut hdr = [0u8; 8];
    let mut i = 0;
    while i < avail {
        hdr[i] = unsafe { *((data + offset + i) as *const u8) };
        i += 1;
    }
    scan_ipv6_ext_step_hdr(&hdr, avail, pkt_cap_len, st)
}

/// Bounded IPv6 extension-header screen scan (at most `MAX_IPV6_EXT_HDRS = 7`
/// headers), matching `userspace-dp/src/screen/extract.rs:333-410`.
/// Host tests execute this wrapper directly over the same `scan_ipv6_ext_step_raw`
/// step function that `scan_ipv6_step` invokes in the kernel.
///
/// # Safety
/// `data..data_end` must be a valid readable memory window.
#[allow(dead_code)]
#[inline(always)]
pub unsafe fn scan_ipv6_ext_chain_raw(
    data: usize,
    data_end: usize,
    l3_offset: usize,
    payload_len: u16,
    first_nh: u8,
) -> u64 {
    if l3_offset > 64 {
        return 0;
    }
    let mut st = V6ScanState::new(l3_offset as u16, payload_len, first_nh);
    for _ in 0..MAX_IPV6_EXT_HDRS {
        if unsafe { scan_ipv6_ext_step_raw(data, data_end, &mut st) } == 0 {
            break;
        }
    }
    st.finalize()
}

/// Build `HostScreenFacts` for an IPv4 packet from its base header scalars,
/// bounded options-scan result, and `ParsedPacket` L4 fields.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn ipv4_facts_from_hdr(
    ihl: u32,
    total_len: u32,
    frag_field: u16,
    wire_protocol: u8,
    opt_scan: u32,
    parsed_protocol: u8,
    tcp_flags: u8,
    tcp_flags_unknown: bool,
    v4_flags_in_capture: bool,
    dst_port: u16,
) -> HostScreenFacts {
    let more_fragments = (frag_field & 0x2000) != 0;
    let off_units = (frag_field & 0x1FFF) as u32;
    let is_fragment = more_fragments || off_units != 0;
    let is_first_fragment = more_fragments && off_units == 0;
    let frag_offset_bytes = off_units << 3;
    let frag_data_len = total_len.saturating_sub(ihl);
    let saw_source_route = (opt_scan & IPV4_OPT_SCAN_SOURCE_ROUTE) != 0;
    let malformed_ipv4_options = (opt_scan & IPV4_OPT_SCAN_MALFORMED) != 0;
    let tiny_declared_unknown =
        is_first_fragment && wire_protocol == 6 && total_len < ihl.saturating_add(14);
    let tcp_flags_known = (!is_fragment || is_first_fragment)
        && parsed_protocol == 6
        && !tcp_flags_unknown
        && !tiny_declared_unknown
        && v4_flags_in_capture;

    HostScreenFacts {
        is_fragment,
        is_first_fragment,
        more_fragments,
        frag_offset_bytes,
        frag_data_len,
        pod_extent: total_len,
        wire_protocol,
        saw_source_route,
        tcp_flags_known,
        tcp_flags,
        dst_port,
        malformed_ipv4_options,
        multiple_ipv6_non_atomic: false,
        tiny_declared_unknown,
    }
}

/// Unpack a `scan_ipv6_ext_chain_raw` result into `HostScreenFacts` for IPv6.
#[inline(always)]
pub fn ipv6_facts_from_scan(
    scan: u64,
    first_nh: u8,
    has_ext_chain: bool,
    parsed_protocol: u8,
    tcp_flags: u8,
    tcp_flags_unknown: bool,
    dst_port: u16,
) -> HostScreenFacts {
    let is_fragment = has_ext_chain && (scan & V6_SCAN_IS_FRAGMENT) != 0;
    let is_first_fragment = has_ext_chain && (scan & V6_SCAN_IS_FIRST_FRAGMENT) != 0;
    let more_fragments = has_ext_chain && (scan & V6_SCAN_MORE_FRAGMENTS) != 0;
    let saw_source_route = has_ext_chain && (scan & V6_SCAN_SAW_SOURCE_ROUTE) != 0;
    let ah_present = has_ext_chain && (scan & V6_SCAN_AH_PRESENT) != 0;
    let multiple_ipv6_non_atomic = has_ext_chain && (scan & V6_SCAN_MULTIPLE_NON_ATOMIC) != 0;
    let wire_protocol = if has_ext_chain {
        ((scan >> 8) & 0xff) as u8
    } else {
        first_nh
    };
    let frag_offset_bytes = if has_ext_chain {
        ((scan >> 16) & 0xffff) as u32
    } else {
        0
    };
    let frag_data_len = if has_ext_chain {
        ((scan >> 32) & 0xffff) as u32
    } else {
        0
    };
    let tcp_flags_known = (!is_fragment || is_first_fragment)
        && parsed_protocol == 6
        && !tcp_flags_unknown
        && !ah_present;

    HostScreenFacts {
        is_fragment,
        is_first_fragment,
        more_fragments,
        frag_offset_bytes,
        frag_data_len,
        pod_extent: frag_data_len,
        wire_protocol,
        saw_source_route,
        tcp_flags_known,
        tcp_flags,
        dst_port,
        malformed_ipv4_options: false,
        multiple_ipv6_non_atomic,
        tiny_declared_unknown: false,
    }
}
