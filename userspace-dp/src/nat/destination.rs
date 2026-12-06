// Destination NAT (DNAT) table — O(1) lookup by (protocol, dst_ip, dst_port).

use super::{NatCounterStore, NatDecision, NatRuleCounter};
use crate::DestinationNATRuleSnapshot;
use crate::prefix::{PrefixV4, PrefixV6};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use rustc_hash::FxHashMap;
use std::net::IpAddr;
use std::sync::Arc;

pub(super) use crate::ip_proto::PROTO_TCP;
#[cfg(test)]
pub(super) use crate::ip_proto::PROTO_UDP;

/// #2396: protocol-wildcard sentinel for an IP-only / any-protocol DNAT rule
/// (Junos `match destination-address <ip>` with no application and no port).
/// Such a rule translates traffic to the destination REGARDLESS of L4
/// protocol, including ICMP/ICMPv6/GRE. The IP-only case keys under this
/// sentinel and `lookup_with_counter` falls back to it after the
/// concrete-protocol and wildcard-port lookups miss.
///
/// #2396 (Copilot fold): the sentinel is `256`, OUTSIDE the 0-255 IANA
/// protocol range, so it is DISTINCT from every real protocol — including
/// protocol 0 (HOPOPT), which is a legitimate value in the SSOT
/// (`appid.ProtocolNumber`/`proto_number`). The earlier `PROTO_ANY = 0`
/// collided with HOPOPT: a DNAT rule with `protocol 0` would have keyed under
/// the wildcard and broadened to match ALL protocols. `DnatKey.protocol` is
/// therefore a `u16`: real protocol bytes widen losslessly to 0..=255 and the
/// wildcard is the unreachable 256th value.
pub(crate) const PROTO_ANY: u16 = 256;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) struct DnatKey {
    /// IANA protocol number widened to u16 (0..=255), or `PROTO_ANY` (256) for
    /// the IP-only / any-protocol wildcard entry. u16 so the wildcard is
    /// distinct from protocol 0 (HOPOPT) — see `PROTO_ANY`.
    pub protocol: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct DnatValue {
    pub new_dst_ip: IpAddr,
    pub new_dst_port: u16,
}

impl DnatValue {
    /// #4074: gate the destination-port translation on the protocol actually
    /// carrying an L4 port. A port-less protocol (ICMP/ICMPv6/GRE/...) keeps
    /// `None` — address-only DNAT — so a pooled-port DNAT rule can never
    /// smuggle a spurious L4 port onto an ICMP flow (which would otherwise
    /// drive the ICMP-identifier rewriter to corrupt the Query Identifier).
    /// `protocol` is the original u8 (not the widened u16 key) so
    /// `has_l4_ports` is evaluated against the real protocol.
    #[inline]
    pub(crate) fn rewritten_dst_port(&self, protocol: u8, dst_port: u16) -> Option<u16> {
        if crate::ip_proto::has_l4_ports(protocol)
            && self.new_dst_port != 0
            && self.new_dst_port != dst_port
        {
            Some(self.new_dst_port)
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn decision(
        &self,
        protocol: u8,
        dst_port: u16,
    ) -> NatDecision {
        let rewrite_dst_port = self.rewritten_dst_port(protocol, dst_port);
        NatDecision {
            rewrite_src: None,
            rewrite_dst: Some(self.new_dst_ip),
            rewrite_src_port: None,
            rewrite_dst_port,
            source_nat_icmp: None,
            nat64: false,
            nptv6: false,
        }
    }
}

/// #14947: tri-state DNAT lookup result. `Poisoned` means a poisoned rule
/// claimed the flow: the caller must drop it (fail closed) rather than
/// forwarding it untranslated. `NoMatch` (including a healthy `off`
/// exemption) forwards untranslated as before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DnatLookup {
    NoMatch,
    Matched(NatDecision),
    Poisoned,
}

/// #3844: outcome of matching a DNAT entry within one proto/port tier.
///
/// The lookup probes tiers with `.or_else` (exact `(proto, dst, port)` →
/// wildcard port → `PROTO_ANY` → prefix LPM). A `None` from a tier means "no
/// rule matched" and `.or_else` continues to the next tier. `Some(Exempt)`,
/// `Some(Translate)` and `Some(Poisoned)` are ALL matches, so any one halts
/// the `.or_else` chain — this is what gives a matched `then destination-nat
/// off` rule the Junos "stop evaluation" semantic: it short-circuits the
/// broader tiers and the caller then maps `Exempt` to no-DNAT.
enum DnatOutcome {
    /// A translate rule matched — apply the pool translation (and its
    /// counter), plus its #16045 scope tier (see
    /// [`DnatOutcome::is_scope_constrained`]).
    Translate {
        value: DnatValue,
        counter: Option<Arc<NatRuleCounter>>,
        constrained: bool,
    },
    /// A `then destination-nat off` exemption matched — no translation, and the
    /// remaining tiers are short-circuited (they are never probed because this
    /// is a non-`None` `.or_else` result).
    Exempt,
    /// #14947: a poisoned rule matched — drop (see `DnatLookup::Poisoned`).
    Poisoned(Option<Arc<NatRuleCounter>>),
}

impl DnatOutcome {
    /// #16045: the matched translate rule is scoped on an ingress axis
    /// (zone / interface / routing-instance). Poisoned claims are
    /// always scope-sensitive (they drop), so they report constrained.
    /// Exempt carries no translation, so it reports unconstrained.
    fn is_scope_constrained(&self) -> bool {
        match self {
            DnatOutcome::Translate { constrained, .. } => *constrained,
            DnatOutcome::Poisoned(_) => true,
            DnatOutcome::Exempt => false,
        }
    }
}

#[derive(Clone, Debug)]
struct DnatEntry {
    from_zone: Box<str>,
    /// #3096: interface-/routing-instance scope. DNAT translates on inbound,
    /// so these gate the entry against the packet's INGRESS interface
    /// config-name / routing-instance. Empty = unscoped on that axis (a
    /// zone-only or global DNAT rule is unaffected).
    from_interface: Box<str>,
    from_routing_instance: Box<str>,
    /// #2394: whether the DNAT rule was scoped to a `match source-address` at
    /// all (snapshot list non-empty). This is independent of how many entries
    /// PARSED: it stays true even when every source entry was unparseable, so
    /// `source_matches` can fail closed (match nothing) for a scoped rule whose
    /// entries all failed rather than silently reverting to match-any (the
    /// #2394 fail-open). `false` = unscoped rule -> match any source (unchanged
    /// behavior).
    source_constrained: bool,
    /// #2394: parsed source-address prefixes (CIDR or bare-host /32 /128). A
    /// packet source must fall in one of these for the entry to fire.
    source_v4: Vec<PrefixV4>,
    source_v6: Vec<PrefixV6>,
    /// #3437 (H10): the source-port constraint of the DNAT rule's `match
    /// application` term as inclusive (low, high) ranges. Empty =
    /// source-port-unconstrained (match any source port, the pre-#3437
    /// behavior). Non-empty = the flow's source port MUST fall in one range or
    /// the entry does not fire — so an application-scoped DNAT no longer
    /// translates every source port. A low>high range never matches (the
    /// fail-CLOSED never-match sentinel) and is preserved verbatim.
    match_src_ports: Vec<(u16, u16)>,
    /// #3449: a MULTI-port `match destination-port` range as inclusive
    /// (low, high) ranges. Empty = no range constraint — the entry's exact
    /// `DnatKey.dst_port` (or the wildcard-port=0 catch-all) governs, unchanged.
    /// Non-empty: the entry is keyed under the wildcard port (dst_port=0) and
    /// the flow's destination port MUST fall in one of these ranges, otherwise
    /// the entry does not fire. This lets `destination-port 20000 to 30000`
    /// install ONE wildcard-port entry with a [20000,30000] range instead of
    /// 10 001 exact-port entries (the control-plane amplification #3449 closes).
    /// A low>high range never matches (preserved verbatim), like the source-port
    /// never-match sentinel. AND-ed with `match_src_ports` and the ICMP
    /// type/code constraint in `l4_extra_matches`.
    match_dst_ports: Vec<(u16, u16)>,
    /// #3437 (H11): the ICMP/ICMPv6 type[,code] constraint of the DNAT rule's
    /// `match application` term. `None` = unconstrained (match every type/code
    /// of the protocol). `Some(type)` requires the packet's ICMP type to equal
    /// it; when `match_icmp_code` is also `Some` the code must equal it too. A
    /// non-ICMP packet (no `(type, code)` supplied) never satisfies an
    /// ICMP-type-constrained entry (fail closed).
    match_icmp_type: Option<u8>,
    match_icmp_code: Option<u8>,
    /// #3844: a `then destination-nat off` no-translate EXEMPTION. When true a
    /// match on this entry means "do NOT translate" — the lookup returns no
    /// DNAT decision AND short-circuits the remaining proto/port/prefix tiers
    /// (the Junos ordered "matched rule wins, stop" semantic), so a later DNAT
    /// rule cannot re-translate the exempted flow. `value` is a placeholder for
    /// an off entry (never read; the exemption returns before any translation).
    /// An off entry is also excluded from `destination_ips` local-address
    /// registration — the exempted destination is a real routed host, not a
    /// VIP the firewall should proxy-ARP/ND for.
    off: bool,
    /// #14947: poisoned address-name closure / unready feed. A match drops.
    lenient_match_dropped: bool,
    value: DnatValue,
    /// #2218: per-rule translation hit counter (None for counter_id 0).
    hit_counter: Option<Arc<NatRuleCounter>>,
}

impl DnatEntry {
    /// #3096: does the packet's ingress interface / routing-instance satisfy
    /// this entry's `from interface` / `from routing-instance` scope? Empty
    /// fields are wildcards; present fields are AND-ed.
    fn scope_ok(&self, ingress_ifname: &str, ingress_routing_instance: &str) -> bool {
        (self.from_interface.is_empty() || self.from_interface.as_ref() == ingress_ifname)
            && crate::nat::nat_ri_matches(&self.from_routing_instance, ingress_routing_instance)
    }
    /// Scope tier within the eligible candidates. Eligibility still ANDs all
    /// populated context axes; precedence uses the most-specific one.
    #[inline]
    fn scope_tier(&self) -> u8 {
        super::nat_scope_tier(
            &self.from_interface,
            &self.from_zone,
            &self.from_routing_instance,
        )
    }

    /// #2394: does the packet source IP satisfy this entry's source-address
    /// constraint?
    ///
    /// - Unscoped rule (`source_constrained == false`): match any source.
    /// - Scoped rule whose entries ALL failed to parse (constrained but both
    ///   prefix vecs empty): match NOTHING — fail closed, never fall back to
    ///   match-any (the #2394 fail-open). This is the DNAT sibling of #2398.
    /// - Otherwise: the packet source must fall in one of the parsed prefixes
    ///   of its own address family.
    fn source_matches(&self, src_ip: IpAddr) -> bool {
        if !self.source_constrained {
            return true;
        }
        if self.source_v4.is_empty() && self.source_v6.is_empty() {
            // Scoped but no entry parsed -> fail closed.
            return false;
        }
        match src_ip {
            IpAddr::V4(v4) => self.source_v4.iter().any(|net| net.contains(v4)),
            IpAddr::V6(v6) => self.source_v6.iter().any(|net| net.contains(v6)),
        }
    }

    /// #3437: does the flow satisfy this entry's application-derived L4 match
    /// constraints — `source-port` (H10) and ICMP `type[,code]` (H11)?
    ///
    /// - An empty `match_src_ports` is a source-port wildcard (unchanged
    ///   behavior); a non-empty set requires `src_port` to fall in one range.
    /// - `match_icmp_type == None` is an ICMP-type wildcard; `Some(t)` requires
    ///   the packet's ICMP type to equal `t` (and, if `match_icmp_code` is also
    ///   `Some`, its code to equal that). `packet_icmp == None` (a non-ICMP
    ///   packet) can never satisfy an ICMP-type-constrained entry — fail closed.
    ///
    /// #3449: a non-empty `match_dst_ports` requires `dst_port` to fall in one
    /// range (the wide-range DNAT representation); empty is a wildcard.
    ///
    /// All axes are AND-ed (mirroring Junos and the source-NAT path #3429).
    fn l4_extra_matches(
        &self,
        src_port: u16,
        dst_port: u16,
        packet_icmp: Option<(u8, u8)>,
    ) -> bool {
        self.l4_extra_matches_mode(src_port, dst_port, packet_icmp, false)
    }

    /// #15934: as `l4_extra_matches`, with `ignore_icmp_selector` waiving
    /// ONLY the ICMP type/code constraint (ports still apply). Used by
    /// revalidation for reverse hits with no stored forward selector,
    /// where no packet can supply the original request's type: matching
    /// then decides on destination geometry, never on a guessed type.
    fn l4_extra_matches_mode(
        &self,
        src_port: u16,
        dst_port: u16,
        packet_icmp: Option<(u8, u8)>,
        ignore_icmp_selector: bool,
    ) -> bool {
        if !self.match_dst_ports.is_empty() && !port_in_ranges(dst_port, &self.match_dst_ports) {
            return false;
        }
        if !self.match_src_ports.is_empty() && !port_in_ranges(src_port, &self.match_src_ports) {
            return false;
        }
        if ignore_icmp_selector {
            return true;
        }
        if let Some(want_type) = self.match_icmp_type {
            match packet_icmp {
                Some((typ, code)) => {
                    if typ != want_type {
                        return false;
                    }
                    if let Some(want_code) = self.match_icmp_code {
                        if code != want_code {
                            return false;
                        }
                    }
                }
                None => return false,
            }
        }
        true
    }

    /// #3844/#14947: map a matched entry to its lookup outcome. Poison wins
    /// over `off`: a poisoned exemption drops instead of exempting.
    /// #16045: is this entry's `from` scope constrained on ANY ingress
    /// axis (zone / interface / routing-instance)? An unscoped entry
    /// fires under every ingress identity, so a match under one
    /// identity is valid provenance under any other; a constrained
    /// entry's match is keyed to the identity that selected it.
    fn scope_constrained(&self) -> bool {
        !self.from_zone.is_empty()
            || !self.from_interface.is_empty()
            || !self.from_routing_instance.is_empty()
    }

    fn to_outcome(&self) -> DnatOutcome {
        if self.lenient_match_dropped {
            DnatOutcome::Poisoned(self.hit_counter.clone())
        } else if self.off {
            DnatOutcome::Exempt
        } else {
            DnatOutcome::Translate {
                value: self.value,
                counter: self.hit_counter.clone(),
                constrained: self.scope_constrained(),
            }
        }
    }
}

/// #3164: protocol+port key for the prefix (longest-prefix-match) DNAT entries.
/// Mirrors `DnatKey` minus the destination IP — the IP is matched by prefix
/// containment, not hashed.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) struct DnatProtoPortKey {
    pub protocol: u16,
    pub dst_port: u16,
}

/// #3164: one non-host DNAT destination prefix and its translation entry. The
/// prefix is stored in its address family (exactly one of `v4`/`v6` is set);
/// `contains`/`prefix_len` dispatch on the family.
#[derive(Clone, Debug)]
struct DnatPrefixSlot {
    v4: Option<PrefixV4>,
    v6: Option<PrefixV6>,
    entry: DnatEntry,
}

impl DnatPrefixSlot {
    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4.is_some_and(|p| p.contains(v4)),
            IpAddr::V6(v6) => self.v6.is_some_and(|p| p.contains(v6)),
        }
    }

    fn prefix_len(&self) -> u8 {
        self.v4
            .map(|p| p.prefix_len())
            .or_else(|| self.v6.map(|p| p.prefix_len()))
            .unwrap_or(0)
    }

    /// The prefix network address, for local-address registration.
    fn network(&self) -> Option<IpAddr> {
        self.v4
            .map(|p| IpAddr::V4(p.addr()))
            .or_else(|| self.v6.map(|p| IpAddr::V6(p.addr())))
    }
}

#[inline(always)]
const fn prefix_mask_v4(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

#[inline(always)]
const fn prefix_mask_v6(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Destination NAT lookup table.
///
/// Host destinations (a bare IP, /32, or /128) are keyed by
/// `(protocol, dst_ip, dst_port)` in the exact `entries` map — the O(1) fast
/// path. A wildcard port entry (`dst_port = 0`) matches any destination port
/// when no exact-port entry exists.
///
/// #3164: non-host destination PREFIXES (`198.51.100.0/24`) live in
/// `prefix_entries`, keyed by `(protocol, dst_port)` only, and are matched by
/// longest-prefix containment. A host (/32, /128) is the longest possible
/// prefix, so the exact map is always probed first and wins; the prefix scan is
/// the fallback when no host entry matches.
#[derive(Clone, Debug, Default)]
pub(crate) struct DnatTable {
    entries: FxHashMap<DnatKey, Vec<DnatEntry>>,
    /// #3164: non-host prefix entries, keyed by protocol+port; the destination
    /// IP is matched by prefix containment (longest-prefix-match) within each
    /// slot vec.
    prefix_entries: FxHashMap<DnatProtoPortKey, Vec<DnatPrefixSlot>>,
    /// #15116 (A77-01): per-destination secondary index over `entries` for
    /// the flowless possibility probes: `(protocol, dst_port, index-within-
    /// entries-vec)` per destination, rebuilt wholesale at the end of
    /// `from_snapshots` (the only constructor) so it cannot drift.
    entries_by_dst: FxHashMap<IpAddr, Vec<(u16, u16, usize)>>,
    /// #19246: active IPv4 non-host prefix-length bitmask (bits 0..32; /32 is
    /// normalized to `entries`) and `(prefix_len, masked_network)` bucket
    /// index into `prefix_entries`. Probes iterate only set bits via
    /// `trailing_zeros` (`O(active_prefix_lengths)`), never scanning unrelated
    /// prefix rules.
    prefix_v4_lens: u32,
    prefix_v4_by_net: FxHashMap<(u8, u32), Vec<(DnatProtoPortKey, usize)>>,
    /// #19246: IPv6 twin of `prefix_v4_lens` / `prefix_v4_by_net` (bits 0..128;
    /// /128 is normalized to `entries`).
    prefix_v6_lens: u128,
    prefix_v6_by_net: FxHashMap<(u8, u128), Vec<(DnatProtoPortKey, usize)>>,
    /// #19246: per-family (false=v4, true=v6) poison presence split across
    /// exact-host and prefix tables, computed once in `from_snapshots` over
    /// finished maps so non-poisoned families/tables short-circuit in O(1).
    has_poisoned_exact: [bool; 2],
    has_poisoned_prefix: [bool; 2],
}

/// #3164: a classified DNAT destination — a host (exact-map key) or a non-host
/// prefix (longest-prefix-match). Exactly one of `v4`/`v6` is set in `Prefix`.
enum DnatDest {
    Host(IpAddr),
    Prefix {
        v4: Option<PrefixV4>,
        v6: Option<PrefixV6>,
    },
}

/// #3164 winner selection over prefix slots (scope tier, then
/// longest prefix, first wins ties), shared by the single-winner
/// lookup and the #15934 selector-optional collector.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn match_prefix_slots_winner_slot<'a>(
    slots: &'a [DnatPrefixSlot],
    dst_ip: IpAddr,
    src_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    ingress_zone: &str,
    ingress_ifname: &str,
    ingress_routing_instance: &str,
    packet_icmp: Option<(u8, u8)>,
    ignore_icmp_selector: bool,
) -> Option<&'a DnatPrefixSlot> {
    let mut best: Option<&DnatPrefixSlot> = None;
    let mut best_scope_tier = u8::MAX;
    for slot in slots {
        if (!slot.entry.from_zone.is_empty() && slot.entry.from_zone.as_ref() != ingress_zone)
            || !slot.entry.scope_ok(ingress_ifname, ingress_routing_instance)
            || !slot.contains(dst_ip)
            || !slot.entry.source_matches(src_ip)
            || !slot.entry.l4_extra_matches_mode(src_port, dst_port, packet_icmp, ignore_icmp_selector)
        {
            continue;
        }
        let tier = slot.entry.scope_tier();
        if tier < best_scope_tier
            || (tier == best_scope_tier
                && best.is_none_or(|current| slot.prefix_len() > current.prefix_len()))
        {
            best = Some(slot);
            best_scope_tier = tier;
        }
    }
    best
}

impl DnatTable {
    /// #6899 test-only: total installed entries across BOTH the exact-host map
    /// and the prefix map.
    ///
    /// It exists because "the rule was dropped" is NOT observable through
    /// `lookup`: a dropped rule and a rule installed under a DIFFERENT key both
    /// answer `None` for any address the test happens to probe. A cell asserting
    /// the #4718 both-unparseable DROP therefore passes for the wrong reason
    /// unless it can see that nothing was installed AT ALL — which is what this
    /// reports, without the cell needing to guess which key a broken
    /// implementation would have chosen.
    #[cfg(test)]
    pub(crate) fn installed_entry_count(&self) -> usize {
        self.entries.values().map(|v| v.len()).sum::<usize>()
            + self.prefix_entries.values().map(|v| v.len()).sum::<usize>()
    }
    /// Can a flowless packet match an L4-scoped DNAT translation?
    /// Protocol 255 is the non-first-fragment unknown sentinel; it is treated
    /// as possible without recovering protocol or ports from bytes. A readable
    /// ICMP type/code can rule out a typed application term.
    pub(crate) fn flowless_l4_translation_possible(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> bool {
        self.flowless_l4_rule_possible(
            protocol,
            src_ip,
            dst_ip,
            zone,
            ingress_ifname,
            ingress_routing_instance,
            packet_icmp,
            false,
        )
    }

    /// Could an unavailable-L4 DNAT rule, including an explicit `off`
    /// exemption, take precedence over an address-only match?
    pub(crate) fn flowless_l4_precedence_possible(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> bool {
        self.flowless_l4_rule_possible(
            protocol,
            src_ip,
            dst_ip,
            zone,
            ingress_ifname,
            ingress_routing_instance,
            packet_icmp,
            true,
        )
    }

    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn flowless_l4_rule_possible(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
        include_off: bool,
    ) -> bool {
        let protocol_unknown = protocol == u8::MAX;
        let carries_ports = protocol_unknown || crate::ip_proto::has_l4_ports(protocol);
        let entry_possible = |entry: &DnatEntry, entry_protocol: u16, entry_port: u16| {
            if (entry.off && !include_off)
                || (!entry.from_zone.is_empty() && entry.from_zone.as_ref() != zone)
                || !entry.scope_ok(ingress_ifname, ingress_routing_instance)
                || !entry.source_matches(src_ip)
                || (entry_protocol != PROTO_ANY
                    && !protocol_unknown
                    && entry_protocol != u16::from(protocol))
            {
                return false;
            }
            let has_l4_selector = entry_protocol != PROTO_ANY
                || entry_port != 0
                || !entry.match_src_ports.is_empty()
                || !entry.match_dst_ports.is_empty()
                || entry.match_icmp_type.is_some()
                || entry.match_icmp_code.is_some();
            if !has_l4_selector {
                return false;
            }
            if (!entry.match_src_ports.is_empty()
                || !entry.match_dst_ports.is_empty()
                || entry_port != 0)
                && !carries_ports
            {
                return false;
            }
            if (entry.match_icmp_type.is_some() || entry.match_icmp_code.is_some())
                && !protocol_unknown
                && !matches!(
                    protocol,
                    crate::ip_proto::PROTO_ICMP | crate::ip_proto::PROTO_ICMPV6
                )
            {
                return false;
            }
            if (!entry.match_src_ports.is_empty()
                && !entry.match_src_ports.iter().any(|(low, high)| low <= high))
                || (!entry.match_dst_ports.is_empty()
                    && !entry.match_dst_ports.iter().any(|(low, high)| low <= high))
            {
                return false;
            }
            let icmp_possible = match (entry.match_icmp_type, packet_icmp) {
                (None, _) => true,
                (Some(want_type), Some((got_type, got_code))) => {
                    got_type == want_type
                        && entry
                            .match_icmp_code
                            .is_none_or(|want_code| want_code == got_code)
                }
                (Some(_), None) => {
                    protocol_unknown
                        || matches!(
                            protocol,
                            crate::ip_proto::PROTO_ICMP | crate::ip_proto::PROTO_ICMPV6
                        )
                }
            };
            icmp_possible
                && (entry.match_dst_ports.is_empty()
                    || entry_port == 0
                    || entry.match_dst_ports.iter().any(|(low, high)| {
                        low <= high && *low <= entry_port && entry_port <= *high
                    }))
        };

        // #15116/#19246: probe only this destination's indexed exact entries
        // and its matching `(prefix_len, masked_net)` prefix buckets.
        self.entries_by_dst.get(&dst_ip).is_some_and(|indexed| {
            indexed.iter().any(|(proto, port, idx)| {
                self.entries
                    .get(&DnatKey {
                        protocol: *proto,
                        dst_ip,
                        dst_port: *port,
                    })
                    .and_then(|entries| entries.get(*idx))
                    .is_some_and(|entry| entry_possible(entry, *proto, *port))
            })
        }) || self
            .visit_matching_prefix_slots(dst_ip, |key, slot| {
                if entry_possible(&slot.entry, key.protocol, key.dst_port) {
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            })
            .is_some()
    }
    /// #15118: could any non-`off`, non-poisoned DNAT rule translate this exact
    /// packet? This is the local-delivery claim predicate: it reuses the real
    /// match tiers (exact, wildcard-port, protocol-any, prefix LPM) with the
    /// packet's zone/interface/routing-instance, source and L4 constraints, so
    /// a rule scoped to another zone, source, protocol or port does not claim
    /// the address. An `off` exemption or poisoned claim never claims local
    /// delivery (poisoned packets are dropped by the NAT stage itself).
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(crate) fn nat_local_match_possible(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> bool {
        let protocol_u16 = u16::from(protocol);
        let outcome = self
            .match_entries(
                self.entries.get(&DnatKey {
                    protocol: protocol_u16,
                    dst_ip,
                    dst_port,
                }),
                src_ip,
                src_port,
                dst_port,
                ingress_zone,
                ingress_ifname,
                ingress_routing_instance,
                packet_icmp,
            )
            .or_else(|| {
                self.match_entries(
                    self.entries.get(&DnatKey {
                        protocol: protocol_u16,
                        dst_ip,
                        dst_port: 0,
                    }),
                    src_ip,
                    src_port,
                    dst_port,
                    ingress_zone,
                    ingress_ifname,
                    ingress_routing_instance,
                    packet_icmp,
                )
            })
            .or_else(|| {
                self.match_entries(
                    self.entries.get(&DnatKey {
                        protocol: PROTO_ANY,
                        dst_ip,
                        dst_port: 0,
                    }),
                    src_ip,
                    src_port,
                    dst_port,
                    ingress_zone,
                    ingress_ifname,
                    ingress_routing_instance,
                    packet_icmp,
                )
            })
            .or_else(|| {
                self.match_prefix_lpm(
                    protocol_u16,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    ingress_zone,
                    ingress_ifname,
                    ingress_routing_instance,
                    packet_icmp,
                )
            });
        matches!(outcome, Some(DnatOutcome::Translate { .. }))
    }

    /// Whether a non-TCP/UDP DNAT candidate would rewrite a destination port
    /// that the flowless address-only path cannot honor. `None` means the wire
    /// protocol was not recoverable, so all protocol tiers remain possible.
    pub(crate) fn flowless_non_tcp_udp_port_map_possible(
        &self,
        protocol: Option<u8>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
    ) -> bool {
        if protocol.is_some_and(crate::ip_proto::has_l4_ports) {
            return false;
        }
        let entry_possible = |entry: &DnatEntry, entry_protocol: u16| {
            if entry.off
                || entry.value.new_dst_port == 0
                || (!entry.from_zone.is_empty() && entry.from_zone.as_ref() != zone)
                || !entry.scope_ok(ingress_ifname, ingress_routing_instance)
                || !entry.source_matches(src_ip)
                || protocol.is_some_and(|protocol| {
                    entry_protocol != PROTO_ANY && entry_protocol != u16::from(protocol)
                })
                || (!entry.match_src_ports.is_empty()
                    && !entry.match_src_ports.iter().any(|(low, high)| low <= high))
                || (!entry.match_dst_ports.is_empty()
                    && !entry.match_dst_ports.iter().any(|(low, high)| low <= high))
                || ((entry.match_icmp_type.is_some() || entry.match_icmp_code.is_some())
                    && protocol.is_some_and(|protocol| {
                        !matches!(
                            protocol,
                            crate::ip_proto::PROTO_ICMP | crate::ip_proto::PROTO_ICMPV6
                        )
                    }))
            {
                return false;
            }
            true
        };

        // #15116/#19246: as in flowless_l4_rule_possible — indexed exact
        // entries plus matching `(prefix_len, masked_net)` buckets only.
        self.entries_by_dst.get(&dst_ip).is_some_and(|indexed| {
            indexed.iter().any(|(proto, port, idx)| {
                self.entries
                    .get(&DnatKey {
                        protocol: *proto,
                        dst_ip,
                        dst_port: *port,
                    })
                    .and_then(|entries| entries.get(*idx))
                    .is_some_and(|entry| entry_possible(entry, *proto))
            })
        }) || self
            .visit_matching_prefix_slots(dst_ip, |key, slot| {
                if entry_possible(&slot.entry, key.protocol) {
                    std::ops::ControlFlow::Break(())
                } else {
                    std::ops::ControlFlow::Continue(())
                }
            })
            .is_some()
    }

    pub(crate) fn from_snapshots(
        snaps: &[DestinationNATRuleSnapshot],
        nat_counters: &NatCounterStore,
    ) -> Self {
        let mut table = DnatTable::default();
        for snap in snaps {
            // #3164: classify the destination as a HOST (exact-map fast path) or
            // a non-host PREFIX (longest-prefix-match). `destination_prefix` is
            // the additive wire signal: non-empty => a non-host CIDR. A host
            // destination, or an older helper that never sets the field, leaves
            // it empty and we key the exact `destination_address`. A /32 or /128
            // prefix is itself a host and collapses back to the exact map.
            let dest: DnatDest = if !snap.destination_prefix.is_empty() {
                // #13530: normalize prefix-length spelling before `ipnet` parsing.
                let normalized_prefix =
                    crate::nat::normalize_nat_prefix_len(&snap.destination_prefix);
                match normalized_prefix.parse::<IpNet>() {
                    Ok(IpNet::V4(net)) => {
                        if net.prefix_len() == 32 {
                            DnatDest::Host(IpAddr::V4(net.addr()))
                        } else {
                            DnatDest::Prefix {
                                v4: Some(PrefixV4::from_net(net)),
                                v6: None,
                            }
                        }
                    }
                    Ok(IpNet::V6(net)) => {
                        if net.prefix_len() == 128 {
                            DnatDest::Host(IpAddr::V6(net.addr()))
                        } else {
                            DnatDest::Prefix {
                                v4: None,
                                v6: Some(PrefixV6::from_net(net)),
                            }
                        }
                    }
                    // Unparseable prefix: fall back to the host
                    // `destination_address` if it parses, else drop the entry
                    // (fail-closed, like an unparseable host destination).
                    // #4718: surface the drop loudly instead of a silent skip.
                    Err(_) => match snap.destination_address.parse::<IpAddr>() {
                        Ok(ip) => {
                            // #6899 (C180-023): the FALLBACK was silent. #4718
                            // surfaced the both-unparseable DROP three lines
                            // below, and that neighbouring `record_parse_error`
                            // is a decoy: it fires only when the prefix AND the
                            // address both fail. With a VALID base address the
                            // rule installed against it and the malformed prefix
                            // vanished — DNAT quietly targeting one host where
                            // the operator wrote a block, with nothing in the
                            // counters to look at.
                            //
                            // The fallback itself is DELIBERATE and is kept: the
                            // comment above states it, and #4718 chose to
                            // surface the drop, not to remove the fallback. The
                            // defect is the silence, so this records and
                            // continues rather than dropping a rule that is
                            // currently forwarding.
                            //
                            // Reachability, stated honestly: the Go snapshot
                            // builder already SKIPS a token that parses as
                            // neither IP nor CIDR (nat_destination.go), so a
                            // normal commit cannot get here. This is the
                            // last-line arm for config drift across a
                            // mixed-version pair or a direct control-socket
                            // write — the same class of caller #4718's own arms
                            // exist for.
                            nat_counters.record_destination_parse_error(&format!(
                                "DNAT rule {:?}: unparseable destination prefix {:?}; \
                                 falling back to the host destination address {:?} — \
                                 the configured block is NOT being translated",
                                snap.name, snap.destination_prefix, snap.destination_address
                            ));
                            DnatDest::Host(ip)
                        }
                        Err(_) => {
                            nat_counters.record_destination_parse_error(&format!(
                                "DNAT rule {:?}: unparseable destination prefix {:?} and address {:?}",
                                snap.name, snap.destination_prefix, snap.destination_address
                            ));
                            continue;
                        }
                    },
                }
            } else {
                match snap.destination_address.parse::<IpAddr>() {
                    Ok(ip) => DnatDest::Host(ip),
                    // #4718: surface the drop loudly instead of a silent skip.
                    Err(_) => {
                        nat_counters.record_destination_parse_error(&format!(
                            "DNAT rule {:?}: unparseable destination address {:?}",
                            snap.name, snap.destination_address
                        ));
                        continue;
                    }
                }
            };
            // #3844: an off (exemption) entry carries no pool. Parse the pool
            // address only for a translate entry; for an off entry the value is
            // a placeholder that is never read (the exemption short-circuits
            // before any translation), so a missing/empty pool_address must NOT
            // drop the entry the way it does for a translate rule.
            //
            // #6823: an ACTIONLESS entry (`off` clear AND no pool at all) is
            // the third shape, and it lands here too — the empty string does
            // not parse, so the entry is dropped and the traffic falls
            // through, which IS the decided contract (see the ZERO-actions
            // bullet in pkg/config/compiler_validate_strict_nat.go). Only the
            // DIAGNOSTIC was wrong: "unparseable pool address" sends an
            // operator hunting a serialization bug, when the cause is a
            // malformed CONFIG rule that named no translation action —
            // precisely the shape `xpf_nat_rules_lenient_terminal_action`
            // (#7640) reports on the control-plane side. The Go builder never
            // emits this entry (`nat_destination.go` skips it), so reaching it
            // means a hand-built snapshot or a mixed-version xpfd/helper pair;
            // the drop, the counter and the loud log are all unchanged, and
            // the message now names the actual cause so the two surfaces can
            // be connected.
            //
            // NOTE this branch is load-bearing beyond its wording: widening the
            // `snap.off` placeholder above to cover any pool-less entry would
            // install this rule with a 0.0.0.0 pool, and `to_outcome` — which
            // branches on `off` alone — would then TRANSLATE every matching
            // flow into a blackhole. actionless_dnat_entry_falls_through_6823
            // pins that.
            let pool_ip: IpAddr = if snap.off {
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            } else if snap.pool_address.is_empty() {
                nat_counters.record_destination_parse_error(&format!(
                    "DNAT rule {:?}: no translation action (neither a pool nor \
                     `off`) — a malformed rule admitted by a tolerant load; the \
                     rule is dropped and matching traffic falls through",
                    snap.name
                ));
                continue;
            } else {
                match snap.pool_address.parse() {
                    Ok(ip) => ip,
                    // #4718: surface the drop loudly instead of a silent skip.
                    Err(_) => {
                        nat_counters.record_destination_parse_error(&format!(
                            "DNAT rule {:?}: unparseable pool address {:?}",
                            snap.name, snap.pool_address
                        ));
                        continue;
                    }
                }
            };
            // Determine the protocol key to insert this entry under.
            //
            // #2396: previously only `"tcp"`/`"udp"`/`""` were recognized and
            // everything else hit `_ => continue` — a GRE/ICMP/ICMPv6 DNAT
            // rule compiled and committed but was SILENTLY DROPPED here, never
            // reaching the dataplane (fail-open: configured translation
            // absent). And an IP-only rule (`""` + no port) expanded to
            // TCP+UDP only, so an IP-only DNAT did NOT cover ICMP/GRE despite
            // the closeout doc claiming "IP-only DNAT works for ICMP via
            // wildcard lookup".
            //
            // Now:
            //  - a concrete protocol token resolves through the shared SSOT
            //    (`proto_number`, mirrors Go's `appid.ProtocolNumber`) to its
            //    IANA number (widened to u16) — a single keyed entry covering
            //    exactly that protocol. This INCLUDES `"0"` (HOPOPT), which is
            //    a real, exact protocol — NOT the wildcard.
            //  - `""` + a destination port is still a port-based rule and
            //    defaults to TCP (the Go builder already rewrites `""`->`"tcp"`
            //    for a non-zero port; we keep the fallback for robustness).
            //  - `""` + NO port is a true IP-only / any-protocol DNAT: it is
            //    keyed under the protocol WILDCARD (`PROTO_ANY = 256`, distinct
            //    from every real protocol incl. HOPOPT), and the lookup falls
            //    back to that wildcard so it covers ALL protocols INCLUDING
            //    ICMP/ICMPv6/GRE — honoring the doc.
            //
            // An unresolvable token still drops the entry, but the Go commit
            // gate (validateDestinationNATProtocolStrict) rejects an
            // unresolvable DNAT protocol before it can reach the wire on the
            // commit path (#2396); a tolerant load downgrades to a warning, so
            // this `continue` is the dataplane backstop for a leniently-loaded
            // bad config, not the operator-facing failure mode.
            let proto: u16 = match snap.protocol.as_str() {
                "" => {
                    if snap.destination_port != 0 {
                        u16::from(PROTO_TCP)
                    } else {
                        PROTO_ANY
                    }
                }
                token => match crate::ip_proto::proto_number(token) {
                    Some(p) => u16::from(p),
                    None => {
                        nat_counters.record_destination_parse_error(&format!(
                            "DNAT rule {:?}: unknown protocol token {:?}",
                            snap.name, token
                        ));
                        continue;
                    }
                },
            };
            let hit_counter = nat_counters.rule_counter(snap.counter_id);
            // #2394 (Copilot fold): parse the source-address constraint once per
            // rule. Each entry may be a CIDR prefix (`198.51.100.0/24`) OR a bare
            // host IP (`198.51.100.42`) — Junos carries source-address verbatim
            // and the Go compiler does NOT normalize it, so a bare host reaches
            // the wire with no `/prefix`. `IpNet::from_str` REQUIRES `addr/prefix`
            // form and rejects a bare IP, so we fall back to parsing a bare
            // `IpAddr` -> /32 (v4) or /128 (v6). Without this fallback a bare-host
            // source-scoped DNAT would skip its only entry, leave the source
            // lists empty, and silently match ANY source — the exact #2394
            // fail-open reintroduced for bare-IP sources.
            //
            // `source_constrained` records whether the rule HAD a source
            // constraint at all (snapshot list non-empty), independent of how
            // many entries parsed. It drives the fail-closed distinction in
            // `source_matches`: a rule that WAS scoped but whose entries ALL
            // failed to parse must match NOTHING, not everything.
            let source_constrained = !snap.source_addresses.is_empty();
            let mut source_v4: Vec<PrefixV4> = Vec::new();
            let mut source_v6: Vec<PrefixV6> = Vec::new();
            for prefix in &snap.source_addresses {
                // #13530: normalize prefix-length spelling before `ipnet` parsing.
                let normalized_prefix = crate::nat::normalize_nat_prefix_len(prefix);
                let prefix: &str = &normalized_prefix;
                match prefix.parse::<IpNet>() {
                    Ok(IpNet::V4(net)) => source_v4.push(PrefixV4::from_net(net)),
                    Ok(IpNet::V6(net)) => source_v6.push(PrefixV6::from_net(net)),
                    // Bare host IP fallback -> /32 or /128.
                    Err(_) => match prefix.parse::<IpAddr>() {
                        Ok(IpAddr::V4(v4)) => {
                            if let Ok(net) = Ipv4Net::new(v4, 32) {
                                source_v4.push(PrefixV4::from_net(net));
                            }
                        }
                        Ok(IpAddr::V6(v6)) => {
                            if let Ok(net) = Ipv6Net::new(v6, 128) {
                                source_v6.push(PrefixV6::from_net(net));
                            }
                        }
                        // #5190: an entry that is neither a CIDR prefix nor a
                        // bare host IP is DROPPED from the parsed list. The
                        // rule keeps `source_constrained`, so `source_matches`
                        // still fails CLOSED (#2394) — but before #5190 the
                        // drop was also SILENT, so an operator whose DNAT rule
                        // stopped matching had no signal that its only source
                        // entry never reached the dataplane. Fail-closed is
                        // the right behaviour; being quiet about it is not.
                        Err(_) => nat_counters.record_destination_parse_error(&format!(
                            "DNAT rule {:?}: unparseable match source-address {:?} \
                             (entry dropped; rule stays source-scoped and fails closed)",
                            snap.name, prefix
                        )),
                    },
                }
            }
            // #3437: parse the application-derived L4 match constraints. A
            // source-port range with low > high is the never-match sentinel and
            // is preserved verbatim (it can never satisfy `port_in_ranges`).
            let mut match_src_ports: Vec<(u16, u16)> =
                Vec::with_capacity(snap.match_source_ports.len());
            for r in &snap.match_source_ports {
                match_src_ports.push((r.low, r.high));
            }
            // #3449: the multi-port destination-port range constraint. A low>high
            // range is the impossible never-match form and is preserved verbatim
            // (it can never satisfy `port_in_ranges`). Empty = no range
            // constraint — the entry's exact/wildcard `destination_port` governs.
            let mut match_dst_ports: Vec<(u16, u16)> =
                Vec::with_capacity(snap.match_destination_ports.len());
            for r in &snap.match_destination_ports {
                match_dst_ports.push((r.low, r.high));
            }
            let entry = DnatEntry {
                from_zone: snap.from_zone.clone().into_boxed_str(),
                from_interface: snap.from_interface.clone().into_boxed_str(),
                from_routing_instance: snap.from_routing_instance.clone().into_boxed_str(),
                source_constrained,
                source_v4,
                source_v6,
                match_src_ports,
                match_dst_ports,
                match_icmp_type: snap.match_icmp_type,
                match_icmp_code: snap.match_icmp_code,
                off: snap.off,
                lenient_match_dropped: snap.lenient_match_dropped,
                value: DnatValue {
                    new_dst_ip: pool_ip,
                    new_dst_port: if snap.pool_port != 0 {
                        snap.pool_port
                    } else {
                        snap.destination_port
                    },
                },
                hit_counter,
            };
            // #3164: route a host to the O(1) exact map and a non-host prefix to
            // the longest-prefix-match table. Both translate to the same pool
            // (many:1 for a prefix) — block-mapping (1:1 offset) is out of scope.
            match dest {
                DnatDest::Host(dst_ip) => {
                    Self::insert_entry(
                        table.entries.entry(DnatKey {
                            protocol: proto,
                            dst_ip,
                            dst_port: snap.destination_port,
                        }),
                        entry,
                    );
                }
                DnatDest::Prefix { v4, v6 } => {
                    Self::insert_prefix_slot(
                        table.prefix_entries.entry(DnatProtoPortKey {
                            protocol: proto,
                            dst_port: snap.destination_port,
                        }),
                        DnatPrefixSlot { v4, v6, entry },
                    );
                }
            }
        }
        // #15116/#19246: build the secondary indexes and per-family poison
        // summaries once, from the finished maps (after insert_entry /
        // insert_prefix_slot dedup-replacement), so they cannot drift from the
        // entries they index.
        for (key, entries) in &table.entries {
            let fam = usize::from(key.dst_ip.is_ipv6());
            if !table.has_poisoned_exact[fam] && entries.iter().any(|e| e.lenient_match_dropped) {
                table.has_poisoned_exact[fam] = true;
            }
            // #15534: multiple (proto,port) keys share one destination;
            // insert() would keep only the last key's entries and hide
            // the rest from every indexed probe.
            table
                .entries_by_dst
                .entry(key.dst_ip)
                .or_default()
                .extend((0..entries.len()).map(|i| (key.protocol, key.dst_port, i)));
        }
        for (key, slots) in &table.prefix_entries {
            for (i, slot) in slots.iter().enumerate() {
                if let Some(p) = slot.v4 {
                    let len = p.prefix_len();
                    debug_assert!(len < 32);
                    if len < 32 {
                        if slot.entry.lenient_match_dropped {
                            table.has_poisoned_prefix[0] = true;
                        }
                        table.prefix_v4_lens |= 1u32 << len;
                        table
                            .prefix_v4_by_net
                            .entry((len, u32::from(p.addr())))
                            .or_default()
                            .push((*key, i));
                    }
                } else if let Some(p) = slot.v6 {
                    let len = p.prefix_len();
                    debug_assert!(len < 128);
                    if len < 128 {
                        if slot.entry.lenient_match_dropped {
                            table.has_poisoned_prefix[1] = true;
                        }
                        table.prefix_v6_lens |= 1u128 << len;
                        table
                            .prefix_v6_by_net
                            .entry((len, u128::from(p.addr())))
                            .or_default()
                            .push((*key, i));
                    }
                }
            }
        }
        table
    }

    /// Look up a DNAT entry for the given packet fields.
    ///
    /// 1. Exact match: `(protocol, dst_ip, dst_port)`
    /// 2. Wildcard port fallback: `(protocol, dst_ip, 0)`
    /// 3. #2396 protocol-wildcard fallback: `(PROTO_ANY, dst_ip, 0)` — an
    ///    IP-only / any-protocol DNAT rule that covers ALL L4 protocols
    ///    (incl. ICMP/ICMPv6/GRE). Tried last so a concrete-protocol or
    ///    concrete-port rule always wins over the catch-all.
    ///
    /// Returns just the decision; existing callers/tests keep their
    /// `Option<NatDecision>` shape. The cold path uses
    /// [`lookup_with_counter`] (#2218) to also obtain the matched rule's
    /// per-rule hit counter — `NatDecision` (wire-frozen over HA) does NOT
    /// grow a field.
    /// Test/back-compat convenience wrapper: the original
    /// `(protocol, src_ip, dst_ip, dst_port, ingress_zone)` shape with no
    /// source-port and no ICMP type/code awareness (#3437). It supplies
    /// `src_port = 0` and `packet_icmp = None`, so a rule carrying an
    /// application source-port (H10) or ICMP type/code (H11) constraint fails
    /// closed here — exercise those via [`lookup_with_counter`]. Production
    /// uses [`lookup_with_counter_scoped`] with the real flow fields.
    #[cfg(test)]
    pub(crate) fn lookup(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        ingress_zone: &str,
    ) -> Option<NatDecision> {
        self.lookup_with_counter(protocol, src_ip, dst_ip, 0, dst_port, ingress_zone, None)
            .map(|(decision, _)| decision)
    }

    /// #2218: as [`lookup`] but also returns the matched entry's per-rule
    /// hit counter (if any), for the cold-path commit site.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(crate) fn lookup_with_counter(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> Option<(NatDecision, Option<Arc<NatRuleCounter>>)> {
        // Unscoped wrapper: empty interface/RI scope = wildcard (pre-#3096).
        self.lookup_with_counter_scoped(
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            ingress_zone,
            "",
            "",
            packet_icmp,
        )
    }

    /// #3096: as [`lookup_with_counter`] but additionally gates each candidate
    /// on the DNAT rule's `from interface` / `from routing-instance` scope
    /// against the packet's INGRESS interface config-name and routing-instance.
    /// Empty scope fields are wildcards. Candidate eligibility still ANDs the
    /// zone, interface, and routing-instance scopes; eligible candidates use
    /// interface > zone > routing-instance > unscoped precedence. Prefixes
    /// then use longest-prefix matching within a context tier.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(crate) fn lookup_with_counter_scoped(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> Option<(NatDecision, Option<Arc<NatRuleCounter>>)> {
        // #4074 gate lives in `DnatValue::rewritten_dst_port`; keep the
        // original u8 so it is evaluated before widening to the u16 key.
        let protocol_u8 = protocol;
        // The inbound packet protocol is a real IANA byte; widen it to the
        // u16 key space. The wildcard sentinel (PROTO_ANY = 256) is OUTSIDE
        // this range, so a real packet — even one carrying protocol 0 (HOPOPT)
        // — can never alias the wildcard entry on the exact/port-wildcard
        // probes; the wildcard is only reached via the explicit final fallback.
        let protocol = u16::from(protocol);
        let outcome = self
            .match_entries(
                self.entries.get(&DnatKey {
                    protocol,
                    dst_ip,
                    dst_port,
                }),
                src_ip,
                src_port,
                dst_port,
                ingress_zone,
                ingress_ifname,
                ingress_routing_instance,
                packet_icmp,
            )
            .or_else(|| {
                self.match_entries(
                    self.entries.get(&DnatKey {
                        protocol,
                        dst_ip,
                        dst_port: 0,
                    }),
                    src_ip,
                    src_port,
                    dst_port,
                    ingress_zone,
                    ingress_ifname,
                    ingress_routing_instance,
                    packet_icmp,
                )
            })
            .or_else(|| {
                // #2396: protocol-wildcard, IP-only DNAT — matches any L4
                // protocol (ICMP/ICMPv6/GRE/...) to this destination. Only
                // reached when no concrete (protocol, port) entry matched, so
                // a specific rule always wins. PROTO_ANY (256) is distinct
                // from every real protocol, so this probe targets exactly the
                // IP-only entries and a `protocol 0`/HOPOPT exact rule is never
                // conflated with the catch-all.
                self.match_entries(
                    self.entries.get(&DnatKey {
                        protocol: PROTO_ANY,
                        dst_ip,
                        dst_port: 0,
                    }),
                    src_ip,
                    src_port,
                    dst_port,
                    ingress_zone,
                    ingress_ifname,
                    ingress_routing_instance,
                    packet_icmp,
                )
            })
            .or_else(|| {
                // #3164: longest-prefix-match fallback. Reached only when no
                // exact-host entry matched — a host (/32, /128) is the longest
                // possible prefix, so the exact map always wins. Within the
                // prefix table the same three proto/port tiers apply (exact
                // proto+port, then wildcard port, then PROTO_ANY), and within a
                // tier the LONGEST matching prefix wins.
                self.match_prefix_lpm(
                    protocol,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    ingress_zone,
                    ingress_ifname,
                    ingress_routing_instance,
                    packet_icmp,
                )
            });
        // #3844: map the winning tier's outcome to a decision. A `then
        // destination-nat off` exemption (Exempt) — or no matching rule (None)
        // — produces NO DNAT decision. The `.or_else` chain already
        // short-circuited at the tier where an Exempt matched (Exempt is a
        // non-None value, so a broader tier was never probed), giving the Junos
        // "matched rule wins, stop evaluation" semantic: a later/broader DNAT
        // rule cannot re-translate the exempted flow.
        let (value, hit_counter) = match outcome {
            Some(DnatOutcome::Translate {
                value,
                counter,
                ..
            }) => (value, counter),
            Some(DnatOutcome::Exempt) | Some(DnatOutcome::Poisoned(_)) | None => return None,
        };
        Some((value.decision(protocol_u8, dst_port), hit_counter))
    }

    /// #15934: the selector-RELAXED tier-walk outcome for revalidation:
    /// tiers in normal order (exact -> wildcard-port -> PROTO_ANY ->
    /// prefix-LPM); the first tier with any eligible entry decides.
    /// Within the deciding group, entries scan in config order:
    /// Translate entries co-win until the first non-Translate
    /// (off/Exempt/Poisoned ends the scan), and a non-Translate group
    /// WINNER revokes outright. Returns Some(true) iff a Translate
    /// before any non-Translate reproduces `want_dst`/`want_dst_port`,
    /// Some(false) when the deciding tier does not, None when no tier
    /// decides. Streaming: no allocation.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(crate) fn tier_walk_reproduces_ignoring_icmp_selector_scoped(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        want_dst: IpAddr,
        want_dst_port: Option<u16>,
    ) -> Option<bool> {
        let protocol_key = u16::from(protocol);
        // The deciding tier is chosen by the NORMAL (selector-applied)
        // winner per key: relaxation lets typed rules compete, it does
        // not demote a winning off/typed rule below an untyped one in
        // the same key. Within the deciding key, relaxed eligibility
        // decides geometry. Two keys are distinct tiers only across
        // proto/port buckets; entries sharing a key are co-deciders.
        let reproduces = |entry: &DnatEntry| {
            entry.value.new_dst_ip == want_dst
                && entry.value.rewritten_dst_port(protocol, dst_port) == want_dst_port
        };
        let eligible = |entry: &DnatEntry| {
            (entry.from_zone.is_empty() || entry.from_zone.as_ref() == ingress_zone)
                && entry.scope_ok(ingress_ifname, ingress_routing_instance)
                && entry.source_matches(src_ip)
                && entry.l4_extra_matches_mode(src_port, dst_port, None, true)
        };
        for entries in [
            self.entries.get(&DnatKey { protocol: protocol_key, dst_ip, dst_port }),
            self.entries.get(&DnatKey { protocol: protocol_key, dst_ip, dst_port: 0 }),
            self.entries.get(&DnatKey { protocol: PROTO_ANY, dst_ip, dst_port: 0 }),
        ] {
            if let Some(entries) = entries {
                // Deciding group = best scope tier among eligible
                // entries (mirrors match_entries winner selection);
                // only that group's outcomes decide.
                let mut best_tier = u8::MAX;
                for entry in entries {
                    if eligible(entry) {
                        best_tier = best_tier.min(entry.scope_tier());
                    }
                }
                if best_tier == u8::MAX {
                    continue;
                }
                // Within the deciding group, a non-Translate winner
                // (off/poisoned) at config-order precedence claims the
                // tuple: Junos matched-rule-wins means the FIRST
                // eligible entry of the best tier decides whether the
                // group translates at all. Only if that winner is a
                // Translate do co-winners' geometries decide.
                // Config-order first-match ordering (Codex7): scan
                // the deciding group in config order. A non-Translate
                // entry owns/revokes the group outright (later
                // translates do NOT co-win past it). Translates
                // co-win until the first non-Translate: validate iff
                // some Translate before any off/Exempt reproduces
                // the stored geometry.
                let mut reproduces_any = false;
                for entry in entries {
                    if !eligible(entry) || entry.scope_tier() != best_tier {
                        continue;
                    }
                    match entry.to_outcome() {
                        DnatOutcome::Translate { .. } => {
                            if reproduces(entry) {
                                reproduces_any = true;
                            }
                        }
                        DnatOutcome::Exempt | DnatOutcome::Poisoned(_) => break,
                    }
                }
                return Some(reproduces_any);
            }
        }
        // Prefix-LPM: deciding (tier, prefix-length) group.
        self.match_prefix_lpm_tier_walk(
            protocol_key,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            ingress_zone,
            ingress_ifname,
            ingress_routing_instance,
            want_dst,
            want_dst_port,
            protocol,
        )
    }

    /// Prefix-LPM leg of the tier walk: first non-empty proto/port
    /// tier, winner's (scope-tier, prefix-length) group decides.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn match_prefix_lpm_tier_walk(
        &self,
        protocol_key: u16,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        want_dst: IpAddr,
        want_dst_port: Option<u16>,
        protocol: u8,
    ) -> Option<bool> {
        for slots in [
            self.prefix_entries.get(&DnatProtoPortKey { protocol: protocol_key, dst_port }),
            self.prefix_entries.get(&DnatProtoPortKey { protocol: protocol_key, dst_port: 0 }),
            self.prefix_entries.get(&DnatProtoPortKey { protocol: PROTO_ANY, dst_port: 0 }),
        ] {
            let Some(slots) = slots else { continue };
            let Some(winner) = match_prefix_slots_winner_slot(
                slots, dst_ip, src_ip, src_port, dst_port, ingress_zone, ingress_ifname, ingress_routing_instance, None, true,
            ) else {
                continue;
            };
            // GLM7: mirror the exact leg — a non-Translate WINNER
            // claims the group outright; later Translate slots at
            // the same (tier, length) do not co-win past it.
            if !matches!(winner.entry.to_outcome(), DnatOutcome::Translate { .. }) {
                return Some(false);
            }
            let winner_tier = winner.entry.scope_tier();
            let winner_len = winner.prefix_len();
            // Config-order first-match ordering within the group:
            // a non-Translate slot ends the scan (revokes); Translate
            // slots co-win until it.
            let mut any_translate_reproduces = false;
            for slot in slots {
                if (!slot.entry.from_zone.is_empty() && slot.entry.from_zone.as_ref() != ingress_zone)
                    || !slot.entry.scope_ok(ingress_ifname, ingress_routing_instance)
                    || !slot.contains(dst_ip)
                    || !slot.entry.source_matches(src_ip)
                    || !slot.entry.l4_extra_matches_mode(src_port, dst_port, None, true)
                    || slot.entry.scope_tier() != winner_tier
                    || slot.prefix_len() != winner_len
                {
                    continue;
                }
                match slot.entry.to_outcome() {
                    DnatOutcome::Translate { .. } => {
                        if slot.entry.value.new_dst_ip == want_dst
                            && slot.entry.value.rewritten_dst_port(protocol, dst_port)
                                == want_dst_port
                        {
                            any_translate_reproduces = true;
                        }
                    }
                    DnatOutcome::Exempt | DnatOutcome::Poisoned(_) => break,
                }
            }
            return Some(any_translate_reproduces);
        }
        None
    }

        /// #15534: single-pass outcome over the same tier chain
    /// `lookup_with_counter_scoped` probes (exact -> wildcard-port ->
    /// PROTO_ANY -> prefix LPM). That wrapper collapses `Exempt`/`Poisoned`
    /// to `None`; callers that must distinguish them re-run the chain here
    /// once instead of paying a second full lookup on every non-match.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn outcome_with_counter_scoped(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> Option<DnatOutcome> {
        let protocol_u16 = u16::from(protocol);
        self.match_entries(
            self.entries.get(&DnatKey {
                protocol: protocol_u16,
                dst_ip,
                dst_port,
            }),
            src_ip,
            src_port,
            dst_port,
            ingress_zone,
            ingress_ifname,
            ingress_routing_instance,
            packet_icmp,
        )
        .or_else(|| {
            self.match_entries(
                self.entries.get(&DnatKey {
                    protocol: protocol_u16,
                    dst_ip,
                    dst_port: 0,
                }),
                src_ip,
                src_port,
                dst_port,
                ingress_zone,
                ingress_ifname,
                ingress_routing_instance,
                packet_icmp,
            )
        })
        .or_else(|| {
            self.match_entries(
                self.entries.get(&DnatKey {
                    protocol: PROTO_ANY,
                    dst_ip,
                    dst_port: 0,
                }),
                src_ip,
                src_port,
                dst_port,
                ingress_zone,
                ingress_ifname,
                ingress_routing_instance,
                packet_icmp,
            )
        })
        .or_else(|| {
            self.match_prefix_lpm(
                protocol_u16,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ingress_zone,
                ingress_ifname,
                ingress_routing_instance,
                packet_icmp,
            )
        })
    }

    /// #14947/#15534: tri-state variant of `lookup_with_counter_scoped`. A
    /// poisoned match returns `Poisoned` (drop) together with the poisoned
    /// rule's hit counter; a healthy `off` exemption and no match both
    /// return `NoMatch` (forward untranslated).
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(crate) fn lookup_result_with_counter_scoped(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> (DnatLookup, Option<Arc<NatRuleCounter>>) {
        match self.outcome_with_counter_scoped(
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            ingress_zone,
            ingress_ifname,
            ingress_routing_instance,
            packet_icmp,
        ) {
            Some(DnatOutcome::Translate {
                value,
                counter,
                ..
            }) => (DnatLookup::Matched(value.decision(protocol, dst_port)), counter),
            Some(DnatOutcome::Poisoned(counter)) => (DnatLookup::Poisoned, counter),
            Some(DnatOutcome::Exempt) | None => (DnatLookup::NoMatch, None),
        }
    }

    /// #16045: like [`lookup_result_with_counter_scoped`], but for an
    /// ambiguous-provenance scope: whenever the deciding outcome is a
    /// SCOPE-CONSTRAINED translate or poison match under the caller's
    /// (withheld-provenance) identity, the result is `Poisoned` —
    /// fail closed, because the later policy may promote a different
    /// zone and a translation keyed to this identity would escape its
    /// adjudication. An UNSCOPED translate keeps its ordinary
    /// `Matched` result (it fires under every identity); a healthy
    /// `off` exemption carries no translation and keeps `NoMatch`.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(crate) fn lookup_result_ambiguous_provenance_scoped(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> (DnatLookup, Option<Arc<NatRuleCounter>>) {
        let outcome = self.outcome_with_counter_scoped(
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            ingress_zone,
            ingress_ifname,
            ingress_routing_instance,
            packet_icmp,
        );
        if let Some(outcome) = &outcome {
            if outcome.is_scope_constrained() {
                let counter = match outcome {
                    DnatOutcome::Translate { counter, .. } => counter.clone(),
                    DnatOutcome::Poisoned(counter) => counter.clone(),
                    DnatOutcome::Exempt => None,
                };
                return (DnatLookup::Poisoned, counter);
            }
        }
        match outcome {
            Some(DnatOutcome::Translate {
                value,
                counter,
                ..
            }) => (DnatLookup::Matched(value.decision(protocol, dst_port)), counter),
            Some(DnatOutcome::Poisoned(counter)) => (DnatLookup::Poisoned, counter),
            Some(DnatOutcome::Exempt) | None => (DnatLookup::NoMatch, None),
        }
    }

    /// #19246: O(active_prefix_lengths) check — does any installed prefix in
    /// `dst_ip`'s address family cover `dst_ip`?
    #[inline]
    fn has_matching_prefix(&self, dst_ip: IpAddr) -> bool {
        match dst_ip {
            IpAddr::V4(v4) => {
                let mut lens = self.prefix_v4_lens;
                if lens == 0 {
                    return false;
                }
                let addr = u32::from(v4);
                while lens != 0 {
                    let len = lens.trailing_zeros() as u8;
                    lens &= lens - 1;
                    if self
                        .prefix_v4_by_net
                        .contains_key(&(len, addr & prefix_mask_v4(len)))
                    {
                        return true;
                    }
                }
                false
            }
            IpAddr::V6(v6) => {
                let mut lens = self.prefix_v6_lens;
                if lens == 0 {
                    return false;
                }
                let addr = u128::from(v6);
                while lens != 0 {
                    let len = lens.trailing_zeros() as u8;
                    lens &= lens - 1;
                    if self
                        .prefix_v6_by_net
                        .contains_key(&(len, addr & prefix_mask_v6(len)))
                    {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// #19246: visit every prefix slot covering `dst_ip` by probing only active
    /// prefix lengths in `dst_ip`'s address family (`O(active_prefix_lengths)`
    /// hash lookups + `O(matching_slots)`), with zero heap allocation.
    #[inline]
    fn visit_matching_prefix_slots<B>(
        &self,
        dst_ip: IpAddr,
        mut f: impl FnMut(&DnatProtoPortKey, &DnatPrefixSlot) -> std::ops::ControlFlow<B>,
    ) -> Option<B> {
        match dst_ip {
            IpAddr::V4(v4) => {
                let mut lens = self.prefix_v4_lens;
                if lens == 0 {
                    return None;
                }
                let addr = u32::from(v4);
                while lens != 0 {
                    let len = lens.trailing_zeros() as u8;
                    lens &= lens - 1;
                    let net = addr & prefix_mask_v4(len);
                    if let Some(indexed) = self.prefix_v4_by_net.get(&(len, net)) {
                        for (key, idx) in indexed {
                            let Some(slot) = self.prefix_entries.get(key).and_then(|s| s.get(*idx))
                            else {
                                continue;
                            };
                            if let std::ops::ControlFlow::Break(val) = f(key, slot) {
                                return Some(val);
                            }
                        }
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                let mut lens = self.prefix_v6_lens;
                if lens == 0 {
                    return None;
                }
                let addr = u128::from(v6);
                while lens != 0 {
                    let len = lens.trailing_zeros() as u8;
                    lens &= lens - 1;
                    let net = addr & prefix_mask_v6(len);
                    if let Some(indexed) = self.prefix_v6_by_net.get(&(len, net)) {
                        for (key, idx) in indexed {
                            let Some(slot) = self.prefix_entries.get(key).and_then(|s| s.get(*idx))
                            else {
                                continue;
                            };
                            if let std::ops::ControlFlow::Break(val) = f(key, slot) {
                                return Some(val);
                            }
                        }
                    }
                }
                None
            }
        }
    }

    /// #19246: O(1) exact + O(active_prefix_lengths) pre-check — can any
    /// exact-host entry or same-family prefix bucket in this table match
    /// `dst_ip`?
    #[inline]
    pub(crate) fn may_match_destination(&self, dst_ip: IpAddr) -> bool {
        (!self.entries_by_dst.is_empty() && self.entries_by_dst.contains_key(&dst_ip))
            || self.has_matching_prefix(dst_ip)
    }

    /// #15534: does a poisoned DNAT entry claim this flowless packet?
    ///
    /// A flowless packet (GRE/fragment/ICMP, or the fragment-unknown
    /// sentinel 255) has no reliable L4 ports, so the address-only
    /// `lookup_with_counter_scoped(.., 0, 0)` the flowless path runs
    /// mis-keys port-scoped poisoned entries (they sit under their real
    /// destination port) and maps both `Exempt` and `Poisoned` to `None`.
    /// This bounded variant decides only the poison question:
    ///
    /// * A winning address-only/PROTO_ANY poison (the ordinary tier chain
    ///   at ports 0/0) claims directly.
    /// * Otherwise any poisoned entry in this destination's tiers whose
    ///   known scope/address/protocol/ICMP attributes could match claims,
    ///   even when its L4 selector (destination port, port ranges, source
    ///   ports) cannot be evaluated without ports. A healthy
    ///   same-or-more-specific translate/`off` that ALSO matches
    ///   address-only suppresses the possible claim (the packet then
    ///   takes the ordinary precedence path, exactly as the flow-backed
    ///   tri-state lookup would order it for a port-bearing flow whose
    ///   port missed the poisoned rule); a poisoned entry suppressed
    ///   this way is shadowed, not claimed.
    /// * An address-only healthy `off` winner exempts: broader poison
    ///   tiers never win over it.
    ///
    /// The unknown-protocol sentinel (255) is treated as possibly any
    /// protocol, mirroring `flowless_l4_rule_possible`.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(crate) fn flowless_poisoned_claim(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> (bool, Option<Arc<NatRuleCounter>>) {
        let fam = usize::from(dst_ip.is_ipv6());
        let has_exact_poison = self.has_poisoned_exact[fam];
        let has_prefix_poison = self.has_poisoned_prefix[fam];
        if !has_exact_poison && !has_prefix_poison {
            return (false, None);
        }
        if !has_prefix_poison
            && (self.entries_by_dst.is_empty() || !self.entries_by_dst.contains_key(&dst_ip))
        {
            return (false, None);
        }
        if !has_exact_poison && !self.has_matching_prefix(dst_ip) {
            return (false, None);
        }
        if has_exact_poison && has_prefix_poison && !self.may_match_destination(dst_ip) {
            return (false, None);
        }
        match self.outcome_with_counter_scoped(
            protocol,
            src_ip,
            dst_ip,
            0,
            0,
            ingress_zone,
            ingress_ifname,
            ingress_routing_instance,
            packet_icmp,
        ) {
            Some(DnatOutcome::Poisoned(counter)) => return (true, counter),
            Some(DnatOutcome::Translate { .. }) | Some(DnatOutcome::Exempt) => {
                return (false, None);
            }
            None => {}
        }
        if protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4
            && let Some(counter) = self.unknown_protocol_poisoned_match_scoped(
                src_ip,
                dst_ip,
                ingress_zone,
                ingress_ifname,
                ingress_routing_instance,
                packet_icmp,
            )
        {
            return (true, counter);
        }
        match self.flowless_poisoned_counter(
            protocol,
            src_ip,
            dst_ip,
            ingress_zone,
            ingress_ifname,
            ingress_routing_instance,
            packet_icmp,
        ) {
            Some(counter) => (true, counter),
            None => (false, None),
        }
    }

    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn flowless_poisoned_counter(
        &self,
        protocol: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> Option<Option<Arc<NatRuleCounter>>> {
        let protocol_unknown =
            protocol == u8::MAX || protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4;
        let protocol_u16 = u16::from(protocol);
        let scope_matches = |entry: &DnatEntry| {
            (entry.from_zone.is_empty() || entry.from_zone.as_ref() == ingress_zone)
                && entry.scope_ok(ingress_ifname, ingress_routing_instance)
                && entry.source_matches(src_ip)
        };
        let icmp_possible = |entry: &DnatEntry| match (entry.match_icmp_type, packet_icmp) {
            (None, _) => true,
            (Some(want), Some((got, code))) => {
                want == got && entry.match_icmp_code.is_none_or(|c| c == code)
            }
            (Some(_), None) => {
                protocol_unknown
                    || matches!(
                        protocol,
                        crate::ip_proto::PROTO_ICMP | crate::ip_proto::PROTO_ICMPV6
                    )
            }
        };
        let entry_claims = |entry: &DnatEntry, entry_protocol: u16| {
            // #15534: the flowless packet's protocol is NOT the rule's
            // match protocol — a GRE/fragment packet claiming a tcp/80
            // DNAT destination is exactly the defect case (it has no
            // ports to key the rule with). Protocol is therefore not a
            // discriminator here; scope/source/ICMP still are.
            let _ = entry_protocol;
            entry.lenient_match_dropped && scope_matches(entry) && icmp_possible(entry)
        };
        let healthy_shadows = |entry: &DnatEntry, entry_protocol: u16, key_port: u16| {
            !entry.lenient_match_dropped
                && scope_matches(entry)
                && icmp_possible(entry)
                && (protocol_unknown
                    || entry_protocol == PROTO_ANY
                    || entry_protocol == protocol_u16)
                && (entry_protocol == PROTO_ANY
                    || key_port == 0
                        && entry.match_src_ports.is_empty()
                        && entry.match_dst_ports.is_empty())
        };
        let fam = usize::from(dst_ip.is_ipv6());
        // Exact-host tiers in precedence order (wildcard-port, then
        // PROTO_ANY). The exact-port tier was already decided by the
        // address-only outcome above (ports 0/0 only reach key_port 0,
        // so a poisoned exact-port entry can only hide under its real
        // port — scanned via the destination index below).
        // #19246: `entries_by_dst` indexes 100% of `self.entries` (rebuilt
        // wholesale in `from_snapshots`, the sole constructor). Skip exact
        // probes completely when this address family has no poisoned exact
        // entries, and never fall back to a whole-table `self.entries` walk.
        if self.has_poisoned_exact[fam] {
            let mut poisoned: Option<Option<Arc<NatRuleCounter>>> = None;
            let mut shadowed = false;
            if let Some(indexed) = self.entries_by_dst.get(&dst_ip) {
                for (proto, port, idx) in indexed {
                    let Some(entry) = self
                        .entries
                        .get(&DnatKey {
                            protocol: *proto,
                            dst_ip,
                            dst_port: *port,
                        })
                        .and_then(|entries| entries.get(*idx))
                    else {
                        continue;
                    };
                    if healthy_shadows(entry, *proto, *port) {
                        shadowed = true;
                    }
                    if poisoned.is_none() && entry_claims(entry, *proto) {
                        poisoned = Some(entry.hit_counter.clone());
                    }
                }
            }
            if poisoned.is_some() {
                return if shadowed { None } else { poisoned };
            }
        }
        if !self.has_poisoned_prefix[fam] {
            return None;
        }
        // Prefix tiers: visit only matching `(prefix_len, masked_net)` buckets.
        let mut prefix_poisoned: Option<Option<Arc<NatRuleCounter>>> = None;
        let mut prefix_shadowed = false;
        self.visit_matching_prefix_slots(dst_ip, |key, slot| {
            if healthy_shadows(&slot.entry, key.protocol, key.dst_port) {
                prefix_shadowed = true;
            }
            if prefix_poisoned.is_none() && entry_claims(&slot.entry, key.protocol) {
                prefix_poisoned = Some(slot.entry.hit_counter.clone());
            }
            std::ops::ControlFlow::<()>::Continue(())
        });
        if prefix_poisoned.is_some() && !prefix_shadowed {
            return prefix_poisoned;
        }
        None
    }

    /// #19246: collect concrete protocols (`< SHIM_PROTO_FRAGMENT_NO_L4`) and
    /// whether a `PROTO_ANY` entry exists for `dst_ip` at `dst_port` (or
    /// wildcard port 0), using only `entries_by_dst` and matching
    /// `(prefix_len, masked_net)` prefix buckets.
    fn indexed_protocols_for_dst_filtered(
        &self,
        dst_ip: IpAddr,
        dst_port: u16,
        include_exact: bool,
        include_prefix: bool,
    ) -> ([u64; 4], bool) {
        let fragment_sentinel = u16::from(crate::session::SHIM_PROTO_FRAGMENT_NO_L4);
        let mut configured_protocols = [0u64; 4];
        let mut has_proto_any = false;
        if include_exact && let Some(indexed) = self.entries_by_dst.get(&dst_ip) {
            for &(proto, port, _) in indexed {
                if port != dst_port && port != 0 {
                    continue;
                }
                if proto == PROTO_ANY {
                    if port == 0 {
                        has_proto_any = true;
                    }
                } else if proto < fragment_sentinel {
                    let protocol = proto as usize;
                    configured_protocols[protocol / 64] |= 1u64 << (protocol % 64);
                }
            }
        }
        if include_prefix {
            self.visit_matching_prefix_slots(dst_ip, |key, _slot| {
                if key.dst_port == dst_port || key.dst_port == 0 {
                    if key.protocol == PROTO_ANY {
                        if key.dst_port == 0 {
                            has_proto_any = true;
                        }
                    } else if key.protocol < fragment_sentinel {
                        let protocol = key.protocol as usize;
                        configured_protocols[protocol / 64] |= 1u64 << (protocol % 64);
                    }
                }
                std::ops::ControlFlow::<()>::Continue(())
            });
        }
        (configured_protocols, has_proto_any)
    }

    #[inline]
    fn first_unrepresented_protocol(configured_protocols: &[u64; 4]) -> Option<u8> {
        let fragment_sentinel = usize::from(crate::session::SHIM_PROTO_FRAGMENT_NO_L4);
        for (word_idx, &word) in configured_protocols.iter().enumerate() {
            let inverted = !word;
            if inverted != 0 {
                let protocol = word_idx * 64 + inverted.trailing_zeros() as usize;
                if protocol < fragment_sentinel {
                    return Some(protocol as u8);
                }
            }
        }
        None
    }

    fn unknown_protocol_poisoned_match_scoped(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> Option<Option<Arc<NatRuleCounter>>> {
        let fam = usize::from(dst_ip.is_ipv6());
        let (configured_protocols, has_proto_any) = self.indexed_protocols_for_dst_filtered(
            dst_ip,
            0,
            self.has_poisoned_exact[fam],
            self.has_poisoned_prefix[fam],
        );
        let poisoned_for_protocol = |protocol| match self.outcome_with_counter_scoped(
            protocol,
            src_ip,
            dst_ip,
            0,
            0,
            ingress_zone,
            ingress_ifname,
            ingress_routing_instance,
            packet_icmp,
        ) {
            Some(DnatOutcome::Poisoned(counter)) => Some(counter),
            _ => None,
        };
        for (word_idx, &word) in configured_protocols.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let protocol = (word_idx * 64 + bits.trailing_zeros() as usize) as u8;
                bits &= bits - 1;
                if let Some(counter) = poisoned_for_protocol(protocol) {
                    return Some(counter);
                }
            }
        }
        if has_proto_any
            && let Some(protocol) = Self::first_unrepresented_protocol(&configured_protocols)
            && let Some(counter) = poisoned_for_protocol(protocol)
        {
            return Some(counter);
        }
        None
    }
    /// Whether a fragment whose shim metadata carries the protocol-unknown
    /// sentinel would match any same-family DNAT translation. Probe concrete
    /// protocols represented by this destination's indexed host entries and
    /// matching prefix buckets, plus at most one unrepresented protocol when a
    /// protocol-agnostic (`PROTO_ANY`) rule exists. This preserves exact rule
    /// matching without recovering the fragment's real protocol, scanning
    /// unrelated host/prefix entries, or performing 255 table lookups.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    pub(crate) fn has_unknown_protocol_translation_match_scoped(
        &self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> bool {
        if !self.may_match_destination(dst_ip) {
            return false;
        }
        let (configured_protocols, has_proto_any) =
            self.indexed_protocols_for_dst_filtered(dst_ip, dst_port, true, true);
        let matches_protocol = |protocol| {
            self.lookup_with_counter_scoped(
                protocol,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ingress_zone,
                ingress_ifname,
                ingress_routing_instance,
                packet_icmp,
            )
            .is_some()
        };
        for (word_idx, &word) in configured_protocols.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let protocol = (word_idx * 64 + bits.trailing_zeros() as usize) as u8;
                bits &= bits - 1;
                if matches_protocol(protocol) {
                    return true;
                }
            }
        }
        if has_proto_any
            && let Some(protocol) = Self::first_unrepresented_protocol(&configured_protocols)
            && matches_protocol(protocol)
        {
            return true;
        }
        false
    }

    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn match_entries(
        &self,
        entries: Option<&Vec<DnatEntry>>,
        src_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> Option<DnatOutcome> {
        self.match_entries_mode(entries, src_ip, src_port, dst_port, ingress_zone, ingress_ifname, ingress_routing_instance, packet_icmp, false)
    }

    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn match_entries_mode(
        &self,
        entries: Option<&Vec<DnatEntry>>,
        src_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
        ignore_icmp_selector: bool,
    ) -> Option<DnatOutcome> {
        let entries = entries?;
        // #2394: an entry only fires when its zone, source-address, AND #3096
        // interface/routing-instance scope all match. #3437: the application's
        // source-port (H10) and ICMP type/code (H11) constraints are AND-ed in
        // too. Of those eligible entries, Junos context precedence is
        // interface > zone > routing-instance > unscoped; the first entry in a
        // tier retains config order (including `then destination-nat off`
        // short-circuit behavior).
        //
        // #3844: a matching `off` entry yields Exempt (no translation) and
        // halts the cross-tier `.or_else` chain. Across match keys the existing
        // precedence remains exact (proto,dst,port) > wildcard-port >
        // proto-any > prefix-LPM. A more-specific later translate rule can
        // still beat a broader earlier off rule; exempt traffic with the same
        // match key using an off rule of at least equal context specificity.
        let mut best: Option<&DnatEntry> = None;
        let mut best_tier = u8::MAX;
        for entry in entries {
            if (!entry.from_zone.is_empty() && entry.from_zone.as_ref() != ingress_zone)
                || !entry.scope_ok(ingress_ifname, ingress_routing_instance)
                || !entry.source_matches(src_ip)
                || !entry.l4_extra_matches_mode(src_port, dst_port, packet_icmp, ignore_icmp_selector)
            {
                continue;
            }
            let tier = entry.scope_tier();
            if tier < best_tier {
                best = Some(entry);
                best_tier = tier;
                if tier == super::NAT_SCOPE_TIER_INTERFACE {
                    break;
                }
            }
        }
        best.map(DnatEntry::to_outcome)
    }

    /// #3164: longest-prefix-match over the non-host prefix table. Mirrors the
    /// exact-host probe order — exact `(protocol, dst_port)`, then wildcard port
    /// `(protocol, 0)`, then `(PROTO_ANY, 0)` — so proto/port specificity is
    /// honored the same way for prefixes; within each tier the LONGEST matching
    /// prefix wins. Returns the first tier that yields a match.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn match_prefix_lpm(
        &self,
        protocol: u16,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> Option<DnatOutcome> {
        self.match_prefix_lpm_mode(protocol, src_ip, dst_ip, src_port, dst_port, ingress_zone, ingress_ifname, ingress_routing_instance, packet_icmp, false)
    }

    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn match_prefix_lpm_mode(
        &self,
        protocol: u16,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
        ignore_icmp_selector: bool,
    ) -> Option<DnatOutcome> {
        if !self.has_matching_prefix(dst_ip) {
            return None;
        }
        for slots in [
            self.prefix_entries.get(&DnatProtoPortKey { protocol, dst_port }),
            self.prefix_entries.get(&DnatProtoPortKey { protocol, dst_port: 0 }),
            self.prefix_entries.get(&DnatProtoPortKey { protocol: PROTO_ANY, dst_port: 0 }),
        ] {
            if let Some(winner) = self.match_prefix_slots_mode(
                slots, dst_ip, src_ip, src_port, dst_port, ingress_zone, ingress_ifname, ingress_routing_instance, packet_icmp, ignore_icmp_selector,
            ) {
                return Some(winner);
            }
        }
        None
    }

    /// #3164: pick the best prefix slot within one proto/port bucket. Context
    /// specificity is ranked first (interface > zone > routing-instance >
    /// unscoped), then the LONGEST matching prefix whose source-address
    /// constraint holds. The first slot breaks equal-tier/equal-length ties.
    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn match_prefix_slots(
        &self,
        slots: Option<&Vec<DnatPrefixSlot>>,
        dst_ip: IpAddr,
        src_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
    ) -> Option<DnatOutcome> {
        self.match_prefix_slots_mode(slots, dst_ip, src_ip, src_port, dst_port, ingress_zone, ingress_ifname, ingress_routing_instance, packet_icmp, false)
    }

    #[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
    fn match_prefix_slots_mode(
        &self,
        slots: Option<&Vec<DnatPrefixSlot>>,
        dst_ip: IpAddr,
        src_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ingress_zone: &str,
        ingress_ifname: &str,
        ingress_routing_instance: &str,
        packet_icmp: Option<(u8, u8)>,
        ignore_icmp_selector: bool,
    ) -> Option<DnatOutcome> {
        let slots = slots?;
        match_prefix_slots_winner_slot(slots, dst_ip, src_ip, src_port, dst_port, ingress_zone, ingress_ifname, ingress_routing_instance, packet_icmp, ignore_icmp_selector)
            .map(|slot| slot.entry.to_outcome())
    }

    
    /// #3164: dedup-insert a prefix slot. Like `insert_entry`, two slots with the
    /// same (from_zone, source constraint) AND the same prefix are the same rule
    /// and the later one replaces the earlier; distinct prefixes or distinct
    /// source scopes are retained.
    fn insert_prefix_slot(
        slot: std::collections::hash_map::Entry<'_, DnatProtoPortKey, Vec<DnatPrefixSlot>>,
        new_slot: DnatPrefixSlot,
    ) {
        let slots = slot.or_default();
        if let Some(existing) = slots.iter_mut().find(|existing| {
            existing.v4 == new_slot.v4
                && existing.v6 == new_slot.v6
                && existing.entry.from_zone == new_slot.entry.from_zone
                // #3096: scope-distinct rules (same zone/prefix/source but a
                // different interface/RI scope) are distinct entries.
                && existing.entry.from_interface == new_slot.entry.from_interface
                && existing.entry.from_routing_instance == new_slot.entry.from_routing_instance
                && existing.entry.source_constrained == new_slot.entry.source_constrained
                && existing.entry.source_v4 == new_slot.entry.source_v4
                && existing.entry.source_v6 == new_slot.entry.source_v6
                // #3437: the application-derived L4 match (source-port, ICMP
                // type/code) is part of the rule identity. Two terms of one
                // application-set can share (zone, prefix, source, proto, port)
                // yet differ only in ICMP type (e.g. echo-request vs reply) —
                // both must be retained, not deduped onto each other.
                && existing.entry.match_src_ports == new_slot.entry.match_src_ports
                // #3449: destination-port range is part of the rule identity.
                && existing.entry.match_dst_ports == new_slot.entry.match_dst_ports
                && existing.entry.match_icmp_type == new_slot.entry.match_icmp_type
                && existing.entry.match_icmp_code == new_slot.entry.match_icmp_code
                // #3844: an off (exemption) rule and a translate rule that share
                // an otherwise-identical match are DISTINCT — both must be
                // retained so the exemption can win by insertion (config) order.
                // Deduping them would collapse one onto the other and either
                // drop the exemption (fail-open) or drop the translation.
                && existing.entry.off == new_slot.entry.off
                && existing.entry.lenient_match_dropped == new_slot.entry.lenient_match_dropped
        }) {
            *existing = new_slot;
            return;
        }
        slots.push(new_slot);
    }

    fn insert_entry(
        slot: std::collections::hash_map::Entry<'_, DnatKey, Vec<DnatEntry>>,
        entry: DnatEntry,
    ) {
        let entries = slot.or_default();
        // #2394: dedup on (from_zone, source constraint). Two distinct
        // source-scoped DNAT rules in the same from-zone with the same
        // (proto, dst, port) are NOT the same entry — both must be retained so
        // each fires only for its configured source. Keying dedup on zone alone
        // would drop one and silently broaden/narrow the other. `source_constrained`
        // is part of the key so an UNSCOPED rule (match-any) and a fully-malformed
        // SCOPED rule (fail-closed) — both with empty prefix vecs — never collapse
        // onto each other.
        if let Some(existing) = entries.iter_mut().find(|existing| {
            existing.from_zone == entry.from_zone
                // #3096: interface/RI scope is part of the rule identity.
                && existing.from_interface == entry.from_interface
                && existing.from_routing_instance == entry.from_routing_instance
                && existing.source_constrained == entry.source_constrained
                && existing.source_v4 == entry.source_v4
                && existing.source_v6 == entry.source_v6
                // #3437: application-derived L4 match (source-port, ICMP
                // type/code) is part of the rule identity — see
                // insert_prefix_slot.
                && existing.match_src_ports == entry.match_src_ports
                // #3449: the destination-port range is part of the rule
                // identity — two range rules sharing (zone, dst, proto) but a
                // different range are distinct entries, both retained.
                && existing.match_dst_ports == entry.match_dst_ports
                && existing.match_icmp_type == entry.match_icmp_type
                && existing.match_icmp_code == entry.match_icmp_code
                // #3844: an off (exemption) rule and a translate rule sharing an
                // otherwise-identical match are DISTINCT entries — see
                // insert_prefix_slot. Both are retained; the earlier-inserted
                // (config-order-first) entry wins in match_entries' `.find()`.
                && existing.off == entry.off
                && existing.lenient_match_dropped == entry.lenient_match_dropped
        }) {
            *existing = entry;
            return;
        }
        entries.push(entry);
    }

    /// Returns true if the table has any entries (exact-host or prefix).
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.prefix_entries.is_empty()
    }

    /// #3164: cold-path cap on whole-block proxy-ARP/ND expansion. A DNAT
    /// destination prefix whose usable-host count is at or below this bound is
    /// expanded host-by-host into the local-address set so the firewall answers
    /// for the entire block on a directly-connected segment; a larger block
    /// registers only its network base and relies on the block being ROUTED to
    /// the firewall (no proxy-ARP), which is the usual deployment. The bound
    /// keeps a fat /16-or-shorter from exploding `local_v4`/`local_v6` (a /20 is
    /// the smallest v4 prefix that still expands).
    pub(crate) const MAX_LOCAL_PREFIX_HOSTS: u32 = 4096;

    /// Returns all destination IPs (the external/public IPs that DNAT rules match on).
    /// These must be registered as local addresses so traffic to them is recognized.
    ///
    /// #3164: exact-host destinations contribute their IP. A non-host prefix
    /// contributes its usable hosts when the block is small enough
    /// (`MAX_LOCAL_PREFIX_HOSTS`) so proxy-ARP/ND works for a directly-connected
    /// DNAT block; a larger block contributes only its network base (it must be
    /// routed to the firewall). The DNAT MATCH itself is independent of this set
    /// (the pre-routing lookup keys on the packet destination directly), so a
    /// large block is still fully translated — only on-segment proxy-ARP is
    /// bounded.
    pub(crate) fn destination_ips(&self) -> impl Iterator<Item = IpAddr> {
        // Deduplicate by collecting unique dst_ip values. #3769: implemented
        // on top of `destination_ips_scoped` so the set of registered local
        // IPs (and the block-expansion bound) can never drift between the two
        // views.
        let mut seen: FxHashMap<IpAddr, ()> = FxHashMap::default();
        for (ip, _instance, _translated_ip) in self.destination_ips_scoped() {
            seen.entry(ip).or_insert(());
        }
        seen.into_keys()
    }

    /// #3769/#11439: like [`destination_ips`], but pairs each destination IP
    /// with the `from routing-instance` scope of its DNAT rule and translated
    /// target. The forwarding-state builder records table attribution and
    /// whether the target is a configured interface address, so proxy-ARP
    /// ownership alone is not mistaken for a local XFRM destination. Not
    /// deduplicated: an external IP may have multiple scoped translation
    /// targets, and the builder treats it as nat-to-self only when all targets
    /// are firewall-owned. The same bounded prefix expansion as
    /// `destination_ips` preserves on-segment proxy-ARP/ND behavior.
    pub(crate) fn destination_ips_scoped(&self) -> Vec<(IpAddr, &str, IpAddr)> {
        let mut out: Vec<(IpAddr, &str, IpAddr)> = Vec::new();
        for (key, entries) in &self.entries {
            for entry in entries {
                // #3844: a `then destination-nat off` exemption must NOT
                // register its destination as a firewall-local address — the
                // exempted destination is a real host reachable via routing,
                // not a VIP the firewall owns, so proxy-ARP/ND for it would
                // hijack that host's traffic on a directly-connected segment.
                if entry.off || entry.lenient_match_dropped {
                    continue;
                }
                out.push((
                    key.dst_ip,
                    entry.from_routing_instance.as_ref(),
                    entry.value.new_dst_ip,
                ));
            }
        }
        // #6025: exact-host `off` exemptions that can shadow a translate prefix.
        // An exact-host entry is probed before ANY prefix in the DNAT lookup
        // (see `lookup_with_counter_scoped`), so a specific `/32 destination-nat
        // off` whose match scope is a SUPERSET of a broader translate prefix
        // ALWAYS wins the match for that host — it is never translated. The
        // bounded prefix expansion below would otherwise still register the
        // exempt host as a firewall-local proxy-ARP/ND target and LocalDeliver
        // its inbound traffic instead of routing it to the real host (the #6025
        // silent blackhole). Collected once; empty (the common case, no
        // exemptions) makes the per-host `shadowed` check a cheap no-op.
        let exact_off: Vec<(&DnatKey, &DnatEntry)> = self
            .entries
            .iter()
            .flat_map(|(key, entries)| entries.iter().filter(|e| e.off).map(move |e| (key, e)))
            .collect();
        // #9159: PREFIX-scoped `off` exemptions that can shadow a BROADER
        // translate prefix. The loop below already declines to register an `off`
        // slot's OWN addresses (`continue`), but that withdraws nothing from an
        // enclosing translate prefix whose expansion covers the same hosts - so a
        // `/26 destination-nat off` inside a `/24` translate rule left all 62
        // exempt hosts registered firewall-local while the DNAT match correctly
        // selected `off` for them. The two views disagreed and the exception
        // became a blackhole. #6025 fixed this for exact hosts; all four of its
        // tests use `/32`, which is why the prefix arm was never exercised.
        let prefix_off: Vec<(&DnatProtoPortKey, &DnatPrefixSlot)> = self
            .prefix_entries
            .iter()
            .flat_map(|(key, slots)| slots.iter().filter(|s| s.entry.off).map(move |s| (key, s)))
            .collect();
        for (proto_port, slots) in &self.prefix_entries {
            for slot in slots {
                if slot.entry.off || slot.entry.lenient_match_dropped {
                    continue;
                }
                let instance = slot.entry.from_routing_instance.as_ref();
                // #6025: a prefix-registered address is withdrawn when a
                // superset exact-host `off` exemption (see `exact_off`) shadows
                // it for THIS translate slot — the off wins the DNAT match for
                // that host, so registering it firewall-local would blackhole
                // the exempt host via LocalDelivery. A non-superset (partially
                // scoped) off never suppresses, so a genuinely-translated
                // address is preserved.
                let shadowed = |addr: IpAddr| -> bool {
                    exact_off.iter().any(|(off_key, off)| {
                        off_key.dst_ip == addr
                            && off_scope_superset(off_key, off, proto_port, &slot.entry)
                    })
                        // #9159: or a PREFIX-scoped `off` that CONTAINS this
                        // address and wins the match against this slot. Winning
                        // is the load-bearing half: an `off` that loses leaves
                        // the address genuinely translated, and withdrawing it
                        // would break the DNAT it was configured for. See
                        // `off_prefix_scope_superset` for the two match rules
                        // (same context tier, strictly longer prefix).
                        || prefix_off.iter().any(|(off_key, off_slot)| {
                            off_slot.contains(addr)
                                && off_prefix_scope_superset(
                                    off_key, off_slot, proto_port, slot,
                                )
                        })
                };
                if let Some(net) = slot.network() {
                    // #5658: never register the UNSPECIFIED address (0.0.0.0 / ::)
                    // as a firewall-local / proxy-ARP / ND-owned target. A `/0`
                    // DNAT match prefix is a legitimate "all routed destinations"
                    // rule and is preserved — the pre-routing packet-path lookup
                    // keys on the destination directly and is INDEPENDENT of this
                    // local set, so translation for routed traffic still works.
                    // But its network base is the unspecified address, which is
                    // not an owned unicast VIP; registering it perturbs
                    // local-delivery classification and would proxy-ARP for
                    // 0.0.0.0. (Any prefix whose canonical base is unspecified —
                    // e.g. a `/0`, or the reserved 0.0.0.0/8 — is skipped; such a
                    // base is never a valid on-segment VIP.) Host expansion for a
                    // `/0` is already skipped by the MAX_LOCAL_PREFIX_HOSTS bound
                    // below (host_count is u32::MAX / None), so only the base push
                    // needed this guard.
                    if !net.is_unspecified() && !shadowed(net) {
                        out.push((net, instance, slot.entry.value.new_dst_ip));
                    }
                }
                match (slot.v4, slot.v6) {
                    (Some(p), _) => {
                        let count = host_count_v4(p.prefix_len());
                        if count <= Self::MAX_LOCAL_PREFIX_HOSTS {
                            let base = u32::from(p.addr());
                            // The base is handled above for both bounded and
                            // unbounded prefixes; begin at offset one to avoid
                            // duplicating it for v4 /31-/32 and every v6 prefix.
                            for offset in 1..count {
                                let ip = IpAddr::V4(std::net::Ipv4Addr::from(base + offset));
                                if !shadowed(ip) {
                                    out.push((ip, instance, slot.entry.value.new_dst_ip));
                                }
                            }
                        }
                    }
                    (_, Some(p)) => {
                        // Only expand a v6 block that is itself host-scale;
                        // anything shorter is astronomically large.
                        let count = host_count_v6(p.prefix_len());
                        if let Some(count) =
                            count.filter(|h| *h <= u128::from(Self::MAX_LOCAL_PREFIX_HOSTS))
                        {
                            let base = u128::from(p.addr());
                            // As above, the network base was already considered.
                            for offset in 1..count {
                                let ip = IpAddr::V6(std::net::Ipv6Addr::from(base + offset));
                                if !shadowed(ip) {
                                    out.push((ip, instance, slot.entry.value.new_dst_ip));
                                }
                            }
                        }
                    }
                    (None, None) => {}
                }
            }
        }
        out
    }
}

/// #3437: is `port` within any inclusive (low, high) range in `ranges`? A range
/// with low > high (the never-match sentinel) is never satisfied. Mirrors the
/// source-NAT `port_in_ranges` in `nat/source.rs`.
fn port_in_ranges(port: u16, ranges: &[(u16, u16)]) -> bool {
    ranges.iter().any(|&(lo, hi)| port >= lo && port <= hi)
}

/// #3164: usable host count of an IPv4 prefix (saturating; /0 -> u32::MAX).
fn host_count_v4(prefix_len: u8) -> u32 {
    match 32u32.checked_sub(u32::from(prefix_len)) {
        Some(host_bits) if host_bits < 32 => 1u32 << host_bits,
        _ => u32::MAX,
    }
}

/// #3164: usable host count of an IPv6 prefix; `None` if it overflows u128
/// (anything shorter than /1), which is always far above any local bound.
fn host_count_v6(prefix_len: u8) -> Option<u128> {
    match 128u32.checked_sub(u32::from(prefix_len)) {
        Some(host_bits) if host_bits < 128 => Some(1u128 << host_bits),
        _ => None,
    }
}

/// #6025: is the exact-host `off` exemption `off` (keyed `off_key`) a match-scope
/// SUPERSET of the translate prefix slot (`slot`, keyed `slot_key`)? That is,
/// does the exemption catch every packet the translate slot would? An exact-host
/// entry is probed before ANY prefix in the DNAT lookup, so when the exemption's
/// scope is a superset it is GUARANTEED to win the match for the shared
/// destination — the address is never translated by that slot and can be safely
/// withdrawn from the firewall-local set (it must be routed to the real host,
/// not LocalDelivered).
///
/// The test is deliberately conservative — each axis is a wildcard-or-equal
/// check, and the source and L4-application axes require the exemption to be
/// UNCONSTRAINED. A partially-scoped exemption (a specific source, port range,
/// ICMP type, protocol, or port that the translate does not fully share) leaves
/// some traffic to the address translated, so the address stays firewall-local.
/// This never over-suppresses, so a genuine DNAT-to-firewall VIP is never
/// blackholed.
fn off_scope_superset(
    off_key: &DnatKey,
    off: &DnatEntry,
    slot_key: &DnatProtoPortKey,
    slot: &DnatEntry,
) -> bool {
    // Zone: the exemption is zone-wildcard or shares the slot's from-zone.
    //
    // #9159: this clause is sound for an EXACT-HOST exemption and is NOT sound
    // for a prefix-scoped one, which is why the prefix arm uses
    // `off_prefix_scope_superset` rather than this function. An exact-host entry
    // is probed before ANY prefix (`lookup_with_counter_scoped`), so it wins the
    // match whatever context tier the translate slot is in. Prefix-vs-prefix
    // is decided by `match_prefix_slots`: context tier first (interface > zone
    // > routing-instance > unscoped), then longest prefix within that tier.
    (off.from_zone.is_empty() || off.from_zone == slot.from_zone)
        && off_scope_superset_common(off_key.protocol, off_key.dst_port, off, slot_key, slot)
}

/// #9159: the protocol / port / interface / routing-instance / source / L4
/// clauses shared by the exact-host and prefix-scoped `off` predicates.
///
/// Factored rather than duplicated on purpose. A hand-copied second list is a
/// third artifact that can drift from both, and this predicate is the one that
/// decides whether an address is withdrawn from firewall-local registration --
/// a clause missing on one side is either a blackhole (#9159) or a broken DNAT
/// (over-withdrawal), depending on which side lost it.
fn off_scope_superset_common(
    off_protocol: u16,
    off_dst_port: u16,
    off: &DnatEntry,
    slot_key: &DnatProtoPortKey,
    slot: &DnatEntry,
) -> bool {
    // Protocol: the exemption is keyed on the protocol wildcard (PROTO_ANY) or
    // exactly the slot's protocol.
    (off_protocol == PROTO_ANY || off_protocol == slot_key.protocol)
        // Port: the exemption is keyed on the wildcard port (0) or exactly the
        // slot's port.
        && (off_dst_port == 0 || off_dst_port == slot_key.dst_port)
        // Interface: interface-wildcard or the same from-interface (#3096).
        && (off.from_interface.is_empty() || off.from_interface == slot.from_interface)
        // Routing-instance: RI-wildcard or the same from-routing-instance.
        && (off.from_routing_instance.is_empty()
            || crate::nat::nat_ri_key(&off.from_routing_instance)
                == crate::nat::nat_ri_key(&slot.from_routing_instance))
        // Source: the exemption must match ANY source — a source-scoped off
        // leaves other sources translated.
        && !off.source_constrained
        // L4 application constraints (#3437/#3449): the exemption must carry
        // none — a src-port / dst-port range or ICMP type/code constraint leaves
        // the complementary L4 traffic translated.
        && off.match_src_ports.is_empty()
        && off.match_dst_ports.is_empty()
        && off.match_icmp_type.is_none()
}

/// #9159: does a PREFIX-scoped `destination-nat off` slot win the DNAT match for
/// the addresses it covers, against this translate slot?
///
/// Only an `off` that WINS may withdraw an address from firewall-local
/// registration. Withdrawing one it loses is the opposite defect: the address is
/// genuinely translated, and dropping its proxy-ARP/ND registration breaks the
/// DNAT it was configured for. The lookup probes protocol/port buckets before
/// comparing prefix scope and length; an entry in a wildcard bucket cannot win
/// against a matching slot in an earlier, more-specific bucket. This predicate
/// mirrors the packet lookup and withdraws only on a proven win.
///
///   * SAME BUCKET AND CONTEXT TIER. Protocol/port buckets are probed in order,
///     so the `off` and translate must share the same key before prefix
///     precedence applies. The scope checks then require the `off` to cover
///     every context eligible for the translate.
///   * STRICTLY LONGER. Within the same tier, longest prefix wins and
///     `match_prefix_slots` keeps the FIRST slot among equal lengths. An `off`
///     of equal length therefore may or may not win, depending on insertion
///     order, so it is not withdrawn. That under-withdrawal leaves the #9159
///     blackhole standing only for an ambiguous overlap, which is the safe
///     direction: over-withdrawal breaks working DNAT for every host in the
///     range.
fn off_prefix_scope_superset(
    off_key: &DnatProtoPortKey,
    off_slot: &DnatPrefixSlot,
    slot_key: &DnatProtoPortKey,
    slot: &DnatPrefixSlot,
) -> bool {
    // #13686: exact protocol/port buckets are probed before wildcard buckets.
    // A wildcard `off` may match the translate's traffic, but cannot override
    // the earlier translate bucket; it must not withdraw that address.
    off_key.protocol == slot_key.protocol
        && off_key.dst_port == slot_key.dst_port
        && off_slot.entry.from_zone == slot.entry.from_zone
        && off_slot.entry.scope_tier() == slot.entry.scope_tier()
        && off_slot.prefix_len() > slot.prefix_len()
        && off_scope_superset_common(
            off_key.protocol,
            off_key.dst_port,
            &off_slot.entry,
            slot_key,
            &slot.entry,
        )
}
