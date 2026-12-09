//! Shared per-packet types and protocol/flag constants used by the
//! screen submodules. Hosting these in a dedicated sibling avoids
//! cross-module re-export hops between `stateless.rs`, `extract.rs`,
//! `syncookie.rs`, and `mod.rs`.
//!
//! No runtime behavior lives here — only data definitions.

use std::net::IpAddr;

use super::syncookie::SynCookieChallenge;

pub(super) use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};

// TCP flag bits (#2151/#19471: re-exported from the shared crate::tcp_flags
// SSOT; values match the wire layout FIN=0x01 SYN=0x02 RST=0x04 PSH=0x08
// ACK=0x10 URG=0x20, with TCP_CTRL_FLAGS_MASK=0x3F excluding ECE/CWR).
// Re-exported at `pub(super)` so the screen submodules keep importing them
// via `packet::TCP_*`.
pub(super) use crate::tcp_flags::{TCP_ACK, TCP_CTRL_FLAGS_MASK, TCP_FIN, TCP_SYN, TCP_URG};

/// #17109: family-agnostic decoded view of a fragment, computed ONCE in
/// `extract.rs` from the family-overloaded raw fragment word. `offset_bytes`
/// is the fragment's byte offset in the reassembled datagram, `more` is the
/// More-Fragments / M bit, `data_len` is this fragment's data contribution
/// (IPv4: `ip_total_len - ip_ihl*4`, saturating at 0; IPv6:
/// `ip_payload_len - frag_data_off`, saturating at 0), and `pod_extent` is
/// the quantity the ping-of-death screen compares against 65535 (IPv4:
/// `ip_total_len`; IPv6: `data_len`). `None` on `ScreenPacketInfo::frag`
/// means "not a fragment" — including the IPv6 ATOMIC header (offset 0,
/// M=0), which RFC 8200 §4.5 defines as a no-op. Screens consume this view
/// only; they never re-decode the raw word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FragView {
    pub offset_bytes: u32,
    pub more: bool,
    pub data_len: u32,
    pub pod_extent: u32,
}

/// #17109: the single source for the family-overloaded fragment-word
/// layouts. IPv4 (RFC 791 §3.1): flags+offset word, MF is bit 0x2000 and
/// the offset field (0x1FFF) counts 8-byte units. IPv6 (RFC 8200 §4.5):
/// Fragment-header word, the offset field (0xFFF8) already IS the byte
/// offset (upper 13 bits in 8-byte units, low 3 bits masked off) and M is
/// the low bit 0x1. Every production SCREEN decode of either layout goes
/// through `frag_view_v4` / `frag_view_v6`; no other production SCREEN
/// decode site names these masks.
pub(crate) mod ip_frag {
    pub(crate) const IPV4_MF: u16 = 0x2000;
    pub(crate) const IPV4_OFFSET_MASK: u16 = 0x1FFF;
    pub(crate) const IPV6_FRAG_OFFSET_MASK: u16 = 0xFFF8;
    pub(crate) const IPV6_FRAG_M: u16 = 0x1;

    use super::FragView;

    /// Decode an IPv4 flags+offset word. Returns `None` when the packet is
    /// not a fragment (MF clear and offset 0). `data_len` saturates at 0
    /// so an under-length `ip_total_len <= ihl*4` reads as the malformed
    /// zero-payload case (#3027) instead of underflowing.
    #[inline]
    pub(crate) fn frag_view_v4(raw: u16, ip_total_len: u16, ip_ihl: u8) -> Option<FragView> {
        let more = (raw & IPV4_MF) != 0;
        let offset_units = raw & IPV4_OFFSET_MASK;
        if !more && offset_units == 0 {
            return None;
        }
        let data_len = (ip_total_len as u32).saturating_sub((ip_ihl as u32) * 4);
        Some(FragView {
            offset_bytes: (offset_units as u32) << 3,
            more,
            data_len,
            pod_extent: ip_total_len as u32,
        })
    }

    /// Decode an IPv6 Fragment-header word. The caller only invokes this
    /// for a governing non-ATOMIC sighting (offset/M not both zero in
    /// effect); `data_len` is `ip_payload_len - frag_data_off`, saturating
    /// at 0 for a hostile under-length (#3119's IPv6 #3027 analogue).
    #[inline]
    pub(crate) fn frag_view_v6(raw: u16, ip_payload_len: u16, frag_data_off: u16) -> FragView {
        let data_len = ip_payload_len.saturating_sub(frag_data_off) as u32;
        FragView {
            offset_bytes: (raw & IPV6_FRAG_OFFSET_MASK) as u32,
            more: (raw & IPV6_FRAG_M) != 0,
            data_len,
            pod_extent: data_len,
        }
    }
}

/// Parsed packet fields needed for screen checks.
/// Extracted from raw packet bytes for speed — no allocations.
#[derive(Debug, Clone)]
pub(crate) struct ScreenPacketInfo {
    pub addr_family: u8, // AF_INET=2, AF_INET6=10
    pub protocol: u8,    // IPPROTO_*
    pub tcp_flags: u8,   // TCP flags byte
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16, // host byte order
    pub dst_port: u16, // host byte order
    /// #16007: the TCP flags byte lies outside this packet's declared
    /// datagram (tiny first fragment), so `tcp_flags == 0` is UNKNOWN.
    /// Flag screens and SYN-flood/cookie logic must fail closed, never
    /// read the zero as "no flags set" (which would also false-fire
    /// `no-flag` on a packet whose flags were never seen).
    pub tcp_flags_unknown: bool,
    pub tcp_seq: u32,
    pub tcp_ack: u32,
    pub tcp_mss: u16,
    pub pkt_len: u16, // total packet length from meta
    pub is_fragment: bool,
    /// #1137: 1 = first fragment of a fragmented datagram (IPv4: MF=1
    /// && offset==0; IPv6: MF=1 && offset==0). Mirrors the BPF
    /// `is_first_fragment` flag in pkt_meta. `is_fragment=1 &&
    /// is_first_fragment=0` indicates a subsequent fragment.
    pub is_first_fragment: bool,
    pub ip_ihl: u8, // IPv4 IHL field (header length in 32-bit words)
    /// #17109: the decoded fragment view, filled by `extract.rs` via
    /// `ip_frag::frag_view_v4` / `frag_view_v6`. `None` when this packet
    /// is not a fragment. This REPLACES the former family-overloaded raw
    /// fields (`ip_frag_off`, `ip_total_len`, `ip_payload_len`,
    /// `frag_data_off`): consumers must not re-derive offset/MF/data
    /// length per family. `ip_total_len` / `ip_payload_len` survive only
    /// as the #16007 declared-datagram bounds in `extract.rs`.
    pub frag: Option<FragView>,
    pub ip_total_len: u16, // IPv4 total length
    /// #2293: IPv6 payload-length field (bytes 4-5 of the base header),
    /// i.e. the length of everything after the 40-byte fixed header
    /// (extension headers + L4 + data). 0 for IPv4 / when not parsed.
    pub ip_payload_len: u16,
    /// #2973: an actual IPv4 source-route option (LSRR=131 or SSRR=137)
    /// was found in the IPv4 options region. The `source-route` screen
    /// drops ONLY when this is set, not on every IHL>5 packet — benign
    /// options (router-alert, record-route, timestamp, security) no
    /// longer trigger a false `ip-source-route` drop.
    pub saw_ipv4_source_route: bool,
    /// #2973: an IPv6 Routing Header (next-header 43) carrying a
    /// source-route routing type was found in the extension-header
    /// chain. The `source-route` screen drops on this for IPv6 parity
    /// with the IPv4 LSRR/SSRR detection. Type-0 (RH0, the deprecated
    /// source-route routing type) and the legacy/experimental type-1
    /// are treated as source routing; type-2 (Mobile IPv6) and other
    /// non-source-route types do not set this.
    pub saw_ipv6_routing_header: bool,
}

/// Screen profile configuration for a zone. Mirrors the BPF `screen_config`.
#[derive(Clone, Debug, Default)]
pub(crate) struct ScreenProfile {
    pub land: bool,
    pub syn_fin: bool,
    pub no_flag: bool,
    pub fin_no_ack: bool,
    pub winnuke: bool,
    pub ping_death: bool,
    pub teardrop: bool,
    pub icmp_fragment: bool,
    /// #1137: TCP SYN on a first-fragment is the fragmentation-based
    /// attack pattern. Mirrors the BPF SCREEN_SYN_FRAG (#866) on the
    /// userspace dataplane path.
    pub syn_frag: bool,
    pub source_route: bool,
    pub icmp_flood_threshold: u32, // packets per second, 0 = disabled
    pub udp_flood_threshold: u32,  // packets per second, 0 = disabled
    pub syn_flood_threshold: u32, // SYN packets per second per (dst_ip,dst_port), 0 = disabled (#14635; secondary zone ceiling 8x)
    /// Enable SYN-cookie challenge/validation behavior for SYN flood threshold
    /// crossings. Defaults false so rate-based SYN flood behavior remains a
    /// plain drop until the control plane explicitly enables cookie mode.
    pub syn_cookie: bool,
    /// #3315: SYN-flood sub-thresholds (SYN/s; 0 = disabled). `syn_flood_alarm`
    /// is the log-only rate (below attack-threshold) that raises an out-of-band
    /// alarm event without dropping. `syn_flood_dst`/`syn_flood_src` are the
    /// per-destination-IP / per-source-IP caps enforced by the per-zone
    /// `SynRateSketch` count-min sketch (per-dest primary/spoof-resistant,
    /// per-source secondary and gated to the non-cookie-active regime).
    pub syn_flood_alarm_threshold: u32,
    pub syn_flood_dst_threshold: u32,
    pub syn_flood_src_threshold: u32,
    pub session_limit_src: u32, // max sessions per source IP, 0 = inherit global default per-source quota
    pub session_limit_src_unlimited: bool, // #19317: explicit per-profile opt-out from default per-source quota
    pub session_limit_dst: u32, // max sessions per destination IP, 0 = disabled
    pub port_scan_threshold: u32, // #4114 Junos: detection WINDOW in microseconds (fixed count 10), 0 = disabled
    pub ip_sweep_threshold: u32, // #4114 Junos: detection WINDOW in microseconds (fixed count 10), 0 = disabled
    /// Junos profile-wide `alarm-without-drop` audit/log-only mode. When true,
    /// the consumer of a `ScreenVerdict::Drop` (and the flow-path
    /// `SynCookieChallenge`) for this zone raises a log-only ALARM event
    /// (carrying the tripped drop reason) and FORWARDS the packet instead of
    /// dropping it. The check still RUNS, COUNTS (its sketch/tracker state is
    /// unchanged), and LOGS — only the packet drop is suppressed. Applies
    /// profile-wide to every check, including the rate-based flood / SYN-cookie
    /// paths. Default false = drop-on-trip.
    pub alarm_without_drop: bool,
}

impl ScreenProfile {
    /// #7168: the profile substituted for a zone whose configured screen
    /// reference does NOT resolve (a tolerant load of an older/externally
    /// modified `active.json`, an HA config-sync from a schema-skewed peer, a
    /// rolling-upgrade interval).
    ///
    /// Before this, such a zone got `ScreenVerdict::Pass` — the active config
    /// said a screen was attached and ZERO checks ran for it, a configured
    /// security control silently disappearing. Failing CLOSED instead is not
    /// the answer either: it turns a config-reference typo into a per-zone
    /// outage on the very path whose reason to exist is #1960 no-brick,
    /// converting a security gap into an availability incident at exactly the
    /// moment the tolerant path is load-bearing.
    ///
    /// So: enforce the THRESHOLD-FREE malformed-packet subset and synthesise
    /// none of the rate checks. The line is drawn by whether a value has to be
    /// GUESSED. The checks enabled here take no operator-supplied threshold and
    /// drop only packets that are invalid on their face, so they cannot
    /// black-hole legitimate traffic. The rate checks (`syn_flood`,
    /// `icmp_flood`, `udp_flood`, `ip_sweep`, `port_scan`, `limit_session`) are
    /// precisely the ones whose safe value is site-specific — a guessed
    /// threshold there IS an outage risk — so every threshold stays 0
    /// (disabled) via `Default`.
    ///
    /// `icmp_fragment` is deliberately NOT enabled, even though it is a
    /// threshold-free bool and would otherwise fit the rule. A fragmented ICMP
    /// packet is unusual but not malformed — a large ping legitimately
    /// fragments — so enabling it could black-hole traffic that is merely
    /// atypical, which is the property that disqualifies the rate checks.
    ///
    /// Expressed as a DELTA from `Default` rather than a full literal so the
    /// fields it does not name stay visibly disabled: a field added to
    /// `ScreenProfile` later is off here unless someone deliberately turns it
    /// on, which is the safe direction for a substituted profile.
    pub(crate) fn conservative_default() -> Self {
        Self {
            land: true,
            syn_fin: true,
            no_flag: true,
            fin_no_ack: true,
            winnuke: true,
            ping_death: true,
            teardrop: true,
            syn_frag: true,
            source_route: true,
            ..Self::default()
        }
    }
}

/// Result of a screen check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScreenVerdict {
    Pass,
    SynCookieBypass,
    Drop(&'static str),
    SynCookieChallenge(SynCookieChallenge),
}

/// Reason an L3 header could not be parsed far enough to evaluate the
/// screen checks. Any variant means the extractor could NOT prove the
/// packet is benign for the fragment/TCP screens, so the caller MUST
/// fail CLOSED (drop) rather than admit a frame whose fragmentation or
/// L4 flags it was unable to read (#2146).
///
/// The legacy BPF `parse_ipv6hdr` returned `-1` on the same condition,
/// which dropped the frame earlier in the (now-retired #1373/#1476)
/// pipeline. With no upstream BPF screen path left, the extractor is
/// the only place that can enforce the defense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScreenParseError {
    /// The IPv6 extension-header chain was truncated before the walk
    /// could reach the upper-layer (or FRAGMENT) header — the frame is
    /// too short to contain the headers its own chaining claims. A
    /// SYN-bearing frame with a truncated FRAGMENT header would
    /// otherwise leave `is_first_fragment=false` and silently bypass
    /// the `syn-frag` screen.
    TruncatedIpv6ExtChain,
    /// The IPv4 L3 header was truncated: fewer than the fixed 20 base
    /// bytes were captured at `l3_offset`, or the header's own IHL field
    /// claims a header (`ihl*4`) longer than the captured frame. The
    /// symmetric IPv4 counterpart to `TruncatedIpv6ExtChain` (#4167 /
    /// fable-review-164 L-11): before this, a too-short IPv4 header fell
    /// through to `Ok(defaults)` (`is_fragment=false`, `ip_ihl=5`, no
    /// source-route), so `check_ping_of_death`/`check_teardrop`/
    /// `check_icmp_fragment`/`check_source_route` all early-returned and
    /// the malformed frame passed unscreened — a fail-open asymmetry vs
    /// the IPv6 #2146 fail-closed contract.
    TruncatedIpv4Header,
    /// #14325: the IPv6 extension-header chain sighted a SECOND Fragment
    /// header. RFC 8200 allows each extension-header type at most once,
    /// and -- unlike the other headers -- there is no defined reassembly
    /// or screening meaning for a duplicated Fragment header: receivers
    /// key on the FIRST fragment header and treat the second as payload
    /// bytes, so the screens cannot meaningfully pick between the two
    /// headers' offset/M bits (#14129's sticky-first governing header
    /// plus a later `is_first_fragment` downgrade left
    /// `is_first_fragment == false` while the decoded fragment view
    /// still reported the first header's offset 0, splitting the TCP-flag
    /// screens (`!is_first_fragment`, so they skipped) from the sizing
    /// screens (offset-keyed, so they skipped too) and letting a
    /// `[Frag(off=0,M=1), Frag(off>0)]` packet evade BOTH families).
    /// The malformed chain is rejected outright -- the same fail-closed
    /// posture as a truncated chain -- rather than resolved by
    /// special-casing which later header wins. Only reachable when the
    /// second header's own 8 bytes are readable (a truncated second
    /// header returns `TruncatedIpv6ExtChain` first, matching the
    /// #10661 truncated-header wording). Screen scope only: the shared
    /// forwarding walk's every-sighting verdicts (tracker, L4-refusal,
    /// NAT64) are unchanged -- a chained-fragment packet that a
    /// no-screen zone would forward still forwards, but on a screened
    /// zone it drops as `ip-malformed` before reaching the session /
    /// policy path, so the forward is never on the screened path.
    MultipleIpv6FragmentHeaders,
    /// #16007: a TCP FIRST fragment whose declared datagram ends before
    /// the TCP flags byte (L4+14) — e.g. the minimum legal 8-byte first
    /// fragment. Its flags are UNKNOWN, so `syn-frag` cannot be judged
    /// and neither can the SYN-flood / SYN-cookie gates keyed on the
    /// same byte. Fail closed like the other unparseable shapes; the
    /// reason is `syn-frag` because a first fragment with unseen flags
    /// is exactly the fragmentation shape that screen exists for, and
    /// operators counting it must not see it folded into `ip-malformed`.
    TinyFirstFragmentFlagsUnknown,
}

impl ScreenParseError {
    /// Stable screen-drop reason string for the fail-closed verdict.
    /// Mapped to `SCREEN_IP_MALFORMED` (1<<18) in the event-emit reason
    /// table (`screen_reason_id`). The Go ring-buffer decoder has no
    /// dedicated name for this flag, so it decodes via the generic
    /// `screen(0x%x)` fallback in `pkg/logging/ringbuf.go` — same as the
    /// unmapped `icmp-fragment` (1<<17) flag.
    #[inline]
    pub(crate) fn screen_reason(self) -> &'static str {
        match self {
            ScreenParseError::TruncatedIpv6ExtChain => "ip-malformed",
            ScreenParseError::TruncatedIpv4Header => "ip-malformed",
            ScreenParseError::MultipleIpv6FragmentHeaders => "ip-malformed",
            ScreenParseError::TinyFirstFragmentFlagsUnknown => "syn-frag",
        }
    }
}
