// SessionKey + key-transform helpers extracted from session.rs (#1047 P2).
// Pure relocation — bodies are byte-for-byte identical except
// `reverse_wire_key` widened from `fn` (file-private) to
// `pub(super) fn` so session/mod.rs's SessionTable impl can still
// call it across the new module boundary.

use super::*;

/// #8103: the discriminator a REVERSE-direction key carries.
///
/// **Exhaustive with no `_` arm, on purpose.** A new [`TunnelDiscriminator`]
/// class cannot be added without deciding what happens to it under direction
/// reversal — the same way `count_decap_err`'s exhaustive match forces a
/// decision about counting (`wg/counters.rs`). A `_` arm would carry a new
/// class through unchanged, which is right for every class that exists and
/// wrong for the one that is coming.
///
/// Every class today is direction-SYMMETRIC, so every arm returns its input:
///
///   * `None` and `Unkeyed` trivially — there is no per-direction value.
///   * `Keyed(k)` because RFC 2890's Key identifies the **tunnel**, and both
///     directions of one tunnel carry the same value. That is what makes a
///     reverse companion findable at all.
///   * `Unparseable` because an unreadable header is unreadable in either
///     direction. (It does not SEPARATE two unreadable tunnels — see #8380 —
///     but it does not lose anything under reversal either.)
///
/// **The class that will break this is already designed.** RFC 2637 PPTP GRE
/// carries the Call ID *of the peer the packet is sent to*, so the two
/// directions of one call carry DIFFERENT values (#8382). Copying it unchanged
/// would build a reverse key holding the wrong call ID, and the reply would
/// never match — turning a shared reverse companion into no reverse companion,
/// which is worse than the bug this function fixes. When that class lands, this
/// match stops compiling and the decision has to be made here.
#[cfg(test)]
pub(crate) fn reverse_direction_discriminator_for_test(
    d: TunnelDiscriminator,
) -> TunnelDiscriminator {
    reverse_direction_discriminator(d)
}

fn reverse_direction_discriminator(d: TunnelDiscriminator) -> TunnelDiscriminator {
    match d {
        TunnelDiscriminator::None => TunnelDiscriminator::None,
        TunnelDiscriminator::Unkeyed => TunnelDiscriminator::Unkeyed,
        TunnelDiscriminator::Keyed(key) => TunnelDiscriminator::Keyed(key),
        // #7699: identity, and this arm is the one this match was built for.
        //
        // The doc above warns that copying the forward value is wrong for PPTP.
        // It is — for the CALL ID off the packet, which differs per direction.
        // `Pptp` does not carry that. It carries a handle derived from the
        // LEARNED `(call-id A, call-id B)` pair, so both directions of one call
        // already resolve to the same value before they reach here. The
        // asymmetry is dissolved at parse time, where the association exists,
        // rather than papered over here, where it does not.
        //
        // So the guard did its job precisely: it refused the obvious answer
        // until the representation was changed to one for which the obvious
        // answer is correct.
        TunnelDiscriminator::Pptp(handle) => TunnelDiscriminator::Pptp(handle),
        // An XFRM `if_id` is symmetric: both directions remain scoped to the
        // same immutable tunnel identity.
        TunnelDiscriminator::Ipsec(if_id) => TunnelDiscriminator::Ipsec(if_id),
        TunnelDiscriminator::Unparseable => TunnelDiscriminator::Unparseable,
    }
}

/// Perf #14300: manual `Hash` (not derived) so the common case pays ONE
/// `write` over a fixed 42-byte (v4) / 66-byte (v6) stack image instead of
/// the derived sequence of ~12 typed `write_*` calls — each of which, under
/// `KeyedFxHasher`, is a full splitmix64 fold (~9 multiplies). The image
/// layout is FIXED (family-tagged, zero-padded) so distinct keys never
/// share an image: `src_ip`/`dst_ip` are encoded as (family, 16-byte
/// v6-form) pairs, ports/domain as fixed-width LE, and the discriminator
/// as (tag, value). Equality is unchanged (derived `PartialEq` on the
/// same fields), and hash/Eq consistency holds because equal keys build
/// byte-identical images. The hasher itself (keyed, per-process seed) is
/// unchanged — only the number of folds per key drops (~12 → 6/9).
#[cfg_attr(not(test), derive(PartialEq, Eq))]
#[cfg_attr(test, derive(Eq))]
#[derive(Clone, Debug, PartialOrd, Ord)]
pub(crate) struct SessionKey {
    pub addr_family: u8,
    pub protocol: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    /// #7188: the tunnel discriminator that participates in session identity
    /// for protocols with no L4 ports. `None` for every protocol that has no
    /// discriminator concept, which is everything but GRE — so this field
    /// leaves every existing protocol's identity byte-for-byte unchanged, and
    /// the `Hash`/`Eq` derives above keep doing the right thing for free.
    ///
    /// It is NOT a port: it is never matchable, never rendered in a port field,
    /// and never encoded onto a wire that carries ports (#7188 decision 5).
    pub discriminator: TunnelDiscriminator,
    /// #7160 (#2387): the ROUTING DOMAIN this flow belongs to — the
    /// discriminator that makes two tenants' identical 5-tuples two distinct
    /// sessions instead of one colliding entry.
    ///
    /// `0` is the default routing instance, so every single-VRF deployment
    /// keeps byte-identical session identity and the `Hash`/`Eq` derives above
    /// continue to do the right thing unchanged.
    ///
    /// Two properties make this field safe, and both are load-bearing:
    ///
    /// **It is CONFIG-DERIVED, never a kernel ifindex.** The value is
    /// `StableRoutingInstanceTableID(name)` — a pure FNV-1a function of the
    /// routing-instance NAME, gated at commit against collisions. Because it
    /// depends only on config, both HA nodes compute the SAME number for the
    /// same instance by construction, which is what makes it legal to put on
    /// the session-sync wire. #6928 settled the precedent in the other
    /// direction when it declined to sync `ingress_ifindex`: a node-local
    /// number names a different NIC on the peer, so carrying it across the
    /// cluster would produce a confidently wrong answer.
    ///
    /// **It is SAME-DIRECTION SYMMETRIC.** Every packet of a flow that
    /// arrives at the firewall the way the FORWARD packets did resolves the
    /// same domain, because it is a property of the ingress interface and
    /// nothing else (`forwarding::ingress_routing_domain`). Contrast
    /// `discriminator` above and #6928's `ingress_ifindex`/`ingress_vlan_id`,
    /// which sit on the session VALUE.
    ///
    /// **It is NOT reply-direction symmetric, and phase 2 (#7160) does not
    /// pretend otherwise.** A reply ingresses on the forward flow's EGRESS
    /// interface. Under #10312, that interface's native routing-instance
    /// selects the reply's transit table when no explicit PBR
    /// `then routing-instance` term matches; a matching PBR override still wins.
    /// Thus, absent PBR, a flow that ingresses on a routing-instance member
    /// and egresses through the default instance can resolve the forward and
    /// reply packets in DIFFERENT domains. A per-VRF default FIB remains Track
    /// B-ext and is not required for native per-instance transit lookups.
    ///
    /// That is why the transforms in this file split into two groups, and the
    /// split is load-bearing in both directions:
    ///
    ///   * `forward_wire_key`, `translated_session_key` and
    ///     `reverse_session_key` PRESERVE it. They name another key of the
    ///     SAME direction (the post-NAT forward tuple, a reverse entry's
    ///     translated alias) or navigate between the two halves of one flow,
    ///     so they must not lose the discriminator.
    ///   * `reverse_wire_key` and `reverse_canonical_key` deliberately ZERO
    ///     it. Those keys build the REVERSE-MATCH index. Ordinary reverse
    ///     session admission compares each candidate's forward egress-interface
    ///     domain with the arriving reply domain. This preserves legitimate
    ///     asymmetric routes without treating mixed-zero domains as wildcards.
    ///
    /// Zeroing the reverse-match keys does NOT give the cross-tenant collision
    /// back. Forward lookups go through `key_to_handle` on the full key, domain
    /// included, so two tenants hold separate entries. Reverse lookup keeps its
    /// bucket domain-agnostic, then validates each candidate against the
    /// routing domain of `decision.resolution.egress_ifindex`:
    ///
    ///   * A reverse session is admitted only when its reply's arrival domain
    ///     matches that forward egress domain. The forward key's ingress domain
    ///     and PBR install-table domain are not substitutes.
    ///   * Domain 0 is strict, not a wildcard. Mixed-zero replies work only when
    ///     the forward egress actually resolves to the reply's domain.
    ///   * Asymmetric A-ingress/B-egress flows therefore match a B-domain reply,
    ///     while replies from a different egress domain cannot borrow the
    ///     overlapping candidate. Quarantined fabric identities retain their
    ///     exact-key-only rule.
    ///
    /// Same-family embedded ICMP quotes use a tuple-only lookup as an explicit
    /// exception: they rewrite quoted packets but install no session, and an
    /// off-path router may send an error from another domain.
    ///
    /// Do not "optimise" the PRESERVING three to `Default::default()`, and do
    /// not restore a domain-preserving reverse index without changing the
    /// candidate check in `session/lookup.rs` — the index and egress-domain
    /// admission work together, and every single-instance test passes either
    /// way.
    pub routing_domain: u32,
}
/// The five-tuple used by delayed-close identity checks. Routing domain and
/// tunnel discriminator are deliberately excluded: a Close must detect a live
/// replacement in any scope that shares the same wire tuple.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) struct BareSessionTuple {
    pub addr_family: u8,
    pub protocol: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
}

impl BareSessionTuple {
    /// Reconstruct the exact scoped `SessionKey` for `(self, scope)` on the
    /// stack with zero allocation.
    #[inline]
    pub(crate) fn with_scope(self, scope: SessionScope) -> SessionKey {
        SessionKey {
            addr_family: self.addr_family,
            protocol: self.protocol,
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            src_port: self.src_port,
            dst_port: self.dst_port,
            discriminator: scope.discriminator,
            routing_domain: scope.routing_domain,
        }
    }
}

/// The two scope fields omitted from `BareSessionTuple`.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) struct SessionScope {
    pub routing_domain: u32,
    pub discriminator: TunnelDiscriminator,
}

#[cfg(test)]
thread_local! {
    /// #18520 test instrument: `SessionKey` hashes performed on this thread,
    /// so a cell can count the per-packet key-index lookups a hit path pays.
    /// Test builds only; the production `Hash` is unchanged.
    pub(crate) static SESSION_KEY_HASHES_FOR_TEST: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
    /// #19405 test instrument: `SessionKey::eq` comparisons performed on this
    /// thread so collision-resistance tests assert deterministic probe work
    /// (O(1) vs O(N)) instead of wall-clock durations (#8218 Clause 1). Test
    /// builds only; non-test builds keep derived `PartialEq` unchanged.
    pub(crate) static SESSION_KEY_EQ_COMPARISONS_FOR_TEST: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
impl PartialEq for SessionKey {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        SESSION_KEY_EQ_COMPARISONS_FOR_TEST.with(|count| count.set(count.get() + 1));
        let Self {
            addr_family,
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            discriminator,
            routing_domain,
        } = self;
        *addr_family == other.addr_family
            && *protocol == other.protocol
            && *src_ip == other.src_ip
            && *dst_ip == other.dst_ip
            && *src_port == other.src_port
            && *dst_port == other.dst_port
            && *discriminator == other.discriminator
            && *routing_domain == other.routing_domain
    }
}

impl std::hash::Hash for SessionKey {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        #[cfg(test)]
        SESSION_KEY_HASHES_FOR_TEST.with(|count| count.set(count.get() + 1));
        let (disc_tag, disc_val) = match self.discriminator {
            TunnelDiscriminator::None => (0u8, 0u32),
            TunnelDiscriminator::Unkeyed => (1, 0),
            TunnelDiscriminator::Keyed(k) => (2, k),
            TunnelDiscriminator::Pptp(h) => (3, h),
            TunnelDiscriminator::Ipsec(id) => (4, id),
            TunnelDiscriminator::Unparseable => (5, 0),
        };
        let ports_domain = (self.src_port as u64)
            | ((self.dst_port as u64) << 16)
            | ((self.routing_domain as u64) << 32);
        let meta_base = (self.addr_family as u64)
            | ((self.protocol as u64) << 8)
            | ((disc_tag as u64) << 16)
            | ((disc_val as u64) << 32);
        match (self.src_ip, self.dst_ip) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                // Compact 3-word IPv4 hash (no 49-byte zeroed stack buffer).
                let w0 = (u32::from_ne_bytes(src.octets()) as u64)
                    | ((u32::from_ne_bytes(dst.octets()) as u64) << 32);
                state.write_u64(w0);
                state.write_u64(ports_domain);
                state.write_u64(meta_base | (0x44u64 << 24));
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let s = src.octets();
                let d = dst.octets();
                state.write_u64(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]));
                state.write_u64(u64::from_le_bytes([
                    s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15],
                ]));
                state.write_u64(u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]));
                state.write_u64(u64::from_le_bytes([
                    d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15],
                ]));
                state.write_u64(ports_domain);
                state.write_u64(meta_base | (0x66u64 << 24));
            }
            (IpAddr::V4(src), IpAddr::V6(dst)) => {
                let d = dst.octets();
                state.write_u64(u32::from_ne_bytes(src.octets()) as u64);
                state.write_u64(u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]));
                state.write_u64(u64::from_le_bytes([
                    d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15],
                ]));
                state.write_u64(ports_domain);
                state.write_u64(meta_base | (0x46u64 << 24));
            }
            (IpAddr::V6(src), IpAddr::V4(dst)) => {
                let s = src.octets();
                state.write_u64(u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]));
                state.write_u64(u64::from_le_bytes([
                    s[8], s[9], s[10], s[11], s[12], s[13], s[14], s[15],
                ]));
                state.write_u64(u32::from_ne_bytes(dst.octets()) as u64);
                state.write_u64(ports_domain);
                state.write_u64(meta_base | (0x64u64 << 24));
            }
        }
    }
}

impl SessionKey {
    pub(crate) fn bare_tuple(&self) -> BareSessionTuple {
        BareSessionTuple {
            addr_family: self.addr_family,
            protocol: self.protocol,
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            src_port: self.src_port,
            dst_port: self.dst_port,
        }
    }

    pub(crate) fn scope(&self) -> SessionScope {
        SessionScope {
            routing_domain: self.routing_domain,
            discriminator: self.discriminator,
        }
    }
}

#[cfg(test)]
mod session_key_hash_14300_tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    fn h(k: &SessionKey) -> u64 {
        let mut s = DefaultHasher::new();
        k.hash(&mut s);
        s.finish()
    }
    fn key() -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            src_port: 1234,
            dst_port: 80,
            discriminator: TunnelDiscriminator::None,
            routing_domain: 0,
        }
    }
    #[test]
    fn equal_keys_hash_equal_and_every_field_splits_14300() {
        let a = key();
        assert_eq!(
            h(&a),
            h(&a.clone()),
            "equal keys MUST hash equal (Hash/Eq contract)"
        );
        let mut variants: Vec<SessionKey> = Vec::new();
        let mut v = key();
        v.addr_family = libc::AF_INET6 as u8;
        variants.push(v);
        let mut v = key();
        v.protocol = 17;
        variants.push(v);
        let mut v = key();
        v.src_ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 9));
        variants.push(v);
        let mut v = key();
        v.dst_ip = IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 9));
        variants.push(v);
        let mut v = key();
        v.src_port = 9999;
        variants.push(v);
        let mut v = key();
        v.dst_port = 9999;
        variants.push(v);
        let mut v = key();
        v.routing_domain = 7;
        variants.push(v);
        let mut v = key();
        v.discriminator = TunnelDiscriminator::Unkeyed;
        variants.push(v);
        let mut v = key();
        v.discriminator = TunnelDiscriminator::Keyed(0);
        variants.push(v);
        let mut v = key();
        v.discriminator = TunnelDiscriminator::Keyed(1);
        variants.push(v);
        let mut v = key();
        v.discriminator = TunnelDiscriminator::Pptp(1);
        variants.push(v);
        let mut v = key();
        v.discriminator = TunnelDiscriminator::Ipsec(1);
        variants.push(v);
        let mut v = key();
        v.discriminator = TunnelDiscriminator::Unparseable;
        variants.push(v);
        // v4 addr must never alias the v6 addr carrying the same low bytes.
        let mut v = key();
        v.src_ip = IpAddr::V6(std::net::Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1,
        ]));
        variants.push(v);
        for (i, var) in variants.iter().enumerate() {
            assert_ne!(h(&a), h(var), "variant {i} must hash differently: {var:?}");
            assert_ne!(a, *var, "variant {i} fixture must actually differ");
        }
        // Keyed(0) vs Unkeyed vs None are distinct classes (#7188) and
        // must stay distinct in the image (tags 2/1/0 above).
        let mut k0 = key();
        k0.discriminator = TunnelDiscriminator::Keyed(0);
        let mut un = key();
        un.discriminator = TunnelDiscriminator::Unkeyed;
        assert_ne!(h(&k0), h(&un));
        assert_ne!(h(&k0), h(&a));
    }
}

pub(crate) fn reply_matches_forward_session(
    forward_key: &SessionKey,
    nat: NatDecision,
    reply_key: &SessionKey,
) -> bool {
    reverse_wire_key(forward_key, nat) == *reply_key
        || reverse_canonical_key(forward_key, nat) == *reply_key
}

/// #17088: direction of a [`nat_applied_key`] transform relative to the
/// key it is applied to. `Same` keeps `(src, dst)` order; `Reversed`
/// swaps the two ends (addresses and ports together).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Dir {
    Same,
    Reversed,
}

/// #17088: tunnel-discriminator handling of a [`nat_applied_key`]
/// transform. `Keep` carries the input discriminator unchanged
/// (SAME-direction keys, #8103); `Reverse` derives it through the
/// exhaustive `reverse_direction_discriminator` helper so a new
/// discriminator class must decide its reverse form.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Disc {
    Keep,
    Reverse,
}

/// #17088: routing-domain handling of a [`nat_applied_key`] transform.
/// `Keep` preserves the input key's domain; `Zero` builds a
/// domain-agnostic REVERSE-MATCH key (#7160/#11298 — see the
/// `routing_domain` field doc).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Domain {
    Keep,
    Zero,
}

/// #17088: the one NAT64 address-family / ICMP-protocol remap. The AF is
/// taken from the (already NAT-rewritten) source address; an ICMP flow
/// crossing families also crosses ICMP <-> ICMPv6. Returns
/// `(addr_family, protocol)`.
#[inline]
fn nat64_family_protocol(
    nat64: bool,
    wire_src: IpAddr,
    protocol: u8,
    fallback_family: u8,
) -> (u8, u8) {
    if !nat64 {
        return (fallback_family, protocol);
    }
    let af = match wire_src {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    };
    let proto = if af == libc::AF_INET as u8 && protocol == PROTO_ICMPV6 {
        PROTO_ICMP
    } else if af == libc::AF_INET6 as u8 && protocol == PROTO_ICMP {
        PROTO_ICMPV6
    } else {
        protocol
    };
    (af, proto)
}

/// #17088: the single NAT key transform behind `forward_wire_key`,
/// `translated_session_key`, `reverse_wire_key` and
/// `reverse_session_key`. The four public names are one-line wrappers
/// over this helper; they MUST NOT grow their own copies of the
/// port/family logic again (the pre-#17088 copies drifted: the
/// translated alias kept the translated ICMP id under a reverse SNAT
/// decision and never applied the NAT64 remap, so the alias index held
/// mixed-family keys no packet carries).
///
/// Port/address selection, per direction:
///   * `Same`: src end takes `rewrite_src*`, dst end takes
///     `rewrite_dst*` (each falling back to the key's own value).
///   * `Reversed`: src end takes `rewrite_dst*` (fallback: key dst),
///     dst end takes `rewrite_src*` (fallback: key src).
///
/// ICMP/ICMPv6: the Query Identifier lives in `src_port` (`dst_port`
/// is always 0) and is a single symmetric field (#4074), so it is
/// never swapped. Its translated value is direction-agnostic:
/// `rewrite_src_port.or(rewrite_dst_port)` — a forward decision
/// carries it in `rewrite_src_port`, while `NatDecision::reverse`
/// moved it into `rewrite_dst_port`. At most one of the two is ever
/// set for an ICMP flow (forward SNAT sets only `rewrite_src_port`;
/// its `.reverse()` sets only `rewrite_dst_port`; ICMP DNAT is gated
/// to no L4 port), so `.or()` picks the right id in each direction.
/// TCP/UDP under `Reversed` swap the port pair; under `Same` they do
/// not.
///
/// Discriminator/domain, independently: `Same` keys keep both;
/// `reverse_wire_key` reverses the discriminator and zeroes the
/// domain; `reverse_session_key` reverses the discriminator but keeps
/// the domain (it names the companion entry itself).
#[inline]
fn nat_applied_key(
    key: &SessionKey,
    nat: NatDecision,
    dir: Dir,
    disc: Disc,
    domain: Domain,
) -> SessionKey {
    let is_icmp = matches!(key.protocol, PROTO_ICMP | PROTO_ICMPV6);
    let (src_port, dst_port) = if is_icmp {
        (
            nat.rewrite_src_port
                .or(nat.rewrite_dst_port)
                .unwrap_or(key.src_port),
            key.dst_port,
        )
    } else {
        match dir {
            Dir::Same => (
                nat.rewrite_src_port.unwrap_or(key.src_port),
                nat.rewrite_dst_port.unwrap_or(key.dst_port),
            ),
            Dir::Reversed => (
                nat.rewrite_dst_port.unwrap_or(key.dst_port),
                nat.rewrite_src_port.unwrap_or(key.src_port),
            ),
        }
    };
    let (wire_src, wire_dst) = match dir {
        Dir::Same => (
            nat.rewrite_src.unwrap_or(key.src_ip),
            nat.rewrite_dst.unwrap_or(key.dst_ip),
        ),
        Dir::Reversed => (
            nat.rewrite_dst.unwrap_or(key.dst_ip),
            nat.rewrite_src.unwrap_or(key.src_ip),
        ),
    };
    let (addr_family, protocol) =
        nat64_family_protocol(nat.nat64, wire_src, key.protocol, key.addr_family);
    SessionKey {
        addr_family,
        protocol,
        src_ip: wire_src,
        dst_ip: wire_dst,
        src_port,
        dst_port,
        discriminator: match disc {
            // #8103: SAME-direction key — carry the tunnel discriminator
            // through. Provably a no-op for every non-GRE session, whose
            // discriminator is already `None`.
            Disc::Keep => key.discriminator,
            // #8103: REVERSE-direction key — derive the discriminator
            // through the exhaustive helper, so a new class must decide
            // rather than defaulting.
            Disc::Reverse => reverse_direction_discriminator(key.discriminator),
        },
        routing_domain: match domain {
            Domain::Keep => key.routing_domain,
            // #7160/#11298: REVERSE-MATCH key — deliberately
            // domain-agnostic; see the `routing_domain` field doc.
            Domain::Zero => 0,
        },
    }
}

/// The post-NAT forward (wire) tuple of `forward_key` under `nat`:
/// same direction, NAT rewrites applied, tunnel discriminator and
/// routing domain preserved (#8103/#7160).
pub(crate) fn forward_wire_key(forward_key: &SessionKey, nat: NatDecision) -> SessionKey {
    nat_applied_key(forward_key, nat, Dir::Same, Disc::Keep, Domain::Keep)
}

/// #18531: is a FORWARD row keyed `key` with decision `nat` a forward-wire
/// alias, i.e. keyed by its own already-translated tuple? The daemon
/// synthesizes one for every fabric-redirect delta, beside the canonical
/// (original-tuple) row. A translating decision whose wire tuple is the key
/// itself has nothing left to translate. Callers check `!is_reverse`.
pub(crate) fn is_forward_wire_alias(key: &SessionKey, nat: NatDecision) -> bool {
    (nat.rewrite_src.is_some() || nat.rewrite_dst.is_some()) && forward_wire_key(key, nat) == *key
}

/// A reverse entry's translated alias (#17088: also called with
/// REVERSE decisions — `NatDecision::reverse` moved the forward
/// `rewrite_src_port` into `rewrite_dst_port`, and the shared
/// direction-agnostic ICMP-id rule in `nat_applied_key` recovers the
/// original id; the NAT64 remap keeps the alias as the
/// pre-translation tuple in the forward family, NOT the family the
/// post-translation reply carries — see the twin matrix).
pub(crate) fn translated_session_key(key: &SessionKey, nat: NatDecision) -> SessionKey {
    nat_applied_key(key, nat, Dir::Same, Disc::Keep, Domain::Keep)
}

/// The reverse (reply) wire tuple of `forward_key` under `nat`: ends
/// swapped, NAT rewrites applied to the swapped ends, NAT64 family /
/// ICMP-protocol remapped, and the routing domain deliberately zeroed
/// — this is a REVERSE-MATCH key (#7160/#11298; `find_forward_nat_match`
/// compares the arriving reply's domain with each forward decision's
/// egress-interface domain after probing this bucket).
pub(super) fn reverse_wire_key(forward_key: &SessionKey, nat: NatDecision) -> SessionKey {
    nat_applied_key(forward_key, nat, Dir::Reversed, Disc::Reverse, Domain::Zero)
}

pub(crate) fn reverse_canonical_key(forward_key: &SessionKey, _nat: NatDecision) -> SessionKey {
    let (src_port, dst_port) = if matches!(forward_key.protocol, PROTO_ICMP | PROTO_ICMPV6) {
        (forward_key.src_port, forward_key.dst_port)
    } else {
        (forward_key.dst_port, forward_key.src_port)
    };
    SessionKey {
        addr_family: forward_key.addr_family,
        protocol: forward_key.protocol,
        src_ip: forward_key.dst_ip,
        dst_ip: forward_key.src_ip,
        src_port,
        dst_port,
        // #8103: REVERSE-direction key — derive the discriminator through the
        // exhaustive helper, so a new class must decide rather than defaulting.
        discriminator: reverse_direction_discriminator(forward_key.discriminator),
        // #7160/#11298: REVERSE-MATCH key — deliberately domain-agnostic;
        // see `reverse_wire_key` for the egress-domain admission contract.
        routing_domain: 0,
    }
}

/// #7160/#11298: the domain-agnostic form of a key, for looking one up in a
/// REVERSE-MATCH index.
///
/// `reverse_wire_key` / `reverse_canonical_key` build those index keys with
/// `routing_domain: 0`, so the arriving reply must be zeroed the same way
/// before it is used as a probe. Ordinary reverse-session admission retains the
/// reply's domain and compares it with each candidate's forward egress-interface
/// domain; domain 0 is not a wildcard. Embedded quote-only lookup is the
/// intentional tuple-recovery exception because it installs no reverse session.
pub(crate) fn reverse_match_key(key: &SessionKey) -> SessionKey {
    if key.routing_domain == 0 {
        return key.clone();
    }
    SessionKey {
        routing_domain: 0,
        ..key.clone()
    }
}

// Issue 70 / #994: `reverse_session_key` extracted from
// afxdp/session_glue (the audit's "abstraction-leak" junk drawer).
// Pure SessionKey + NatDecision → SessionKey transformation, fits
// alongside forward_wire_key / translated_session_key /
// reverse_canonical_key already in this file. Visibility widened
// from `pub(super)` (afxdp-internal) to `pub(crate)` so existing
// callers in afxdp/{ha,session_delta,session_glue}.rs continue to
// resolve through the session::* re-export.
//
// Note: the audit also called out resolution_target_for_session as
// a candidate to move here, but it takes &SessionFlow and SessionFlow
// lives in afxdp/types (46 references inside afxdp/ — moving it
// would be a much larger refactor). Left in session_glue for now.

/// The companion key in the opposite direction of `key` under `nat`.
/// Called in BOTH directions (#4074): forward→reverse (build the
/// reverse companion from the FORWARD entry + its FORWARD decision —
/// the translated ICMP id lives in `rewrite_src_port`) and
/// reverse→forward (recover the FORWARD entry from the REVERSE entry +
/// its REVERSE decision — `NatDecision::reverse` moved the original id
/// into `rewrite_dst_port`). The direction-agnostic
/// `rewrite_src_port.or(rewrite_dst_port)` ICMP rule in
/// `nat_applied_key` picks the right id in each direction. Unlike
/// `reverse_wire_key` this PRESERVES the routing domain (it names the
/// companion entry itself, not a domain-agnostic match bucket), while
/// the discriminator goes through the same exhaustive
/// `reverse_direction_discriminator` helper (`Disc::Reverse`).
pub(crate) fn reverse_session_key(key: &SessionKey, nat: NatDecision) -> SessionKey {
    nat_applied_key(key, nat, Dir::Reversed, Disc::Reverse, Domain::Keep)
}
/// #10674: the shim's non-first-fragment protocol sentinel, mirrored here.
/// `userspace-xdp` substitutes `PROTO_FRAGMENT_NO_L4` (255) for a native
/// non-first fragment's protocol before `parse_l4`, and that value rides
/// `meta.protocol` unchanged into every downstream reader. 255 is IANA
/// "Reserved", so it can never collide with a real protocol number.
///
/// KEEP IN SYNC with `userspace-xdp/src/ipv6_ext_walk.rs`'s
/// `PROTO_FRAGMENT_NO_L4` and `screen/extract.rs`'s
/// `SHIM_PROTO_FRAGMENT_NO_L4`. The XDP shim is a separate crate and the screen
/// reader independently mirrors this protocol sentinel.
/// A 255 probe means "protocol unknown: this is a fragment tail". Readers
/// MUST treat it as matching any real protocol (fail closed), never as a
/// distinct protocol that matches nothing (fail open). See the #10674 design
/// note on `reverse_nat_fragment_requires_translation`.
pub(crate) const SHIM_PROTO_FRAGMENT_NO_L4: u8 = 255;

/// #10130: L3-only reverse identity for the session-gated reply-fragment discriminator.
///
/// A non-first fragment carries no L4 ports, so the full 5-tuple `nat_reverse_index`
/// (keyed by `reverse_wire_key` with ports) cannot resolve it. This key is the
/// L3 projection of that reverse wire tuple: `(family, proto, wire_src, wire_dst)`
/// where `wire_src = rewrite_dst.unwrap_or(forward.dst)` and
/// `wire_dst = rewrite_src.unwrap_or(forward.src)`. Domain-agnostic by design
/// (mirrors `reverse_wire_key` zeroing `routing_domain`): a reply may legitimately
/// arrive in a different routing domain than the forward resolved, and a
/// cross-tenant L3 collision here fails CLOSED (drop) rather than leaking.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub(crate) struct L3ReverseKey {
    pub addr_family: u8,
    pub protocol: u8,
    pub src: IpAddr,
    pub dst: IpAddr,
}

/// Normalize the L3 reverse-index key to the address identity shared by all
/// protocols. The candidate's real protocol is checked at lookup: exact probes
/// must match it, while the shim's 255 sentinel intentionally accepts any
/// real protocol for a native non-first fragment.
pub(crate) fn l3_reverse_fragment_index_key(key: L3ReverseKey) -> L3ReverseKey {
    L3ReverseKey { protocol: 0, ..key }
}

/// #10130: compute the L3 reverse key for a FORWARD session. Plain forwarding
/// has no translated reply identity and returns `None`, while same-family
/// address NAT and cross-family NAT64 project the full reverse wire key
/// (including family/protocol mapping) down to the `(family, proto, src, dst)`
/// identity used by flowless reply fragments.
pub(crate) fn l3_reverse_key_for_forward(
    forward_key: &SessionKey,
    nat: NatDecision,
) -> Option<L3ReverseKey> {
    let reverse = if nat.nat64 {
        reverse_session_key(forward_key, nat)
    } else {
        if nat.rewrite_src.is_none() && nat.rewrite_dst.is_none() {
            return None;
        }
        reverse_session_key(forward_key, nat)
    };
    Some(L3ReverseKey {
        addr_family: reverse.addr_family,
        protocol: reverse.protocol,
        src: reverse.src_ip,
        dst: reverse.dst_ip,
    })
}

/// #10130: probe key for a flowless reply fragment's L3 identity.
pub(crate) fn l3_reverse_probe(
    reply_src: IpAddr,
    reply_dst: IpAddr,
    protocol: u8,
    addr_family: u8,
) -> L3ReverseKey {
    L3ReverseKey {
        addr_family,
        protocol,
        src: reply_src,
        dst: reply_dst,
    }
}

#[cfg(test)]
mod discriminator_carry_tests_8103 {
    use super::*;
    use crate::session::TunnelDiscriminator;

    fn gre_key(disc: TunnelDiscriminator) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 47, // GRE
            src_ip: "198.51.100.7".parse().unwrap(),
            dst_ip: "203.0.113.9".parse().unwrap(),
            src_port: 0,
            dst_port: 0,
            discriminator: disc,
            routing_domain: 0,
        }
    }

    /// All FIVE transforms must carry the tunnel discriminator (#8103).
    ///
    /// Asserted as a set over every transform AND every class rather than one
    /// call each: the defect was that all five defaulted the field, so a cell
    /// covering one transform would have passed while four stayed broken. A
    /// future sixth transform is not covered here — that is what the exhaustive
    /// `reverse_direction_discriminator` match is for on the reverse side.
    #[test]
    fn every_transform_carries_the_tunnel_discriminator_8103() {
        let nat = NatDecision::default();
        for disc in [
            TunnelDiscriminator::Unkeyed,
            TunnelDiscriminator::Keyed(0),
            TunnelDiscriminator::Keyed(100),
            TunnelDiscriminator::Keyed(u32::MAX),
            TunnelDiscriminator::Unparseable,
            TunnelDiscriminator::Ipsec(1),
            TunnelDiscriminator::Ipsec(u32::MAX),
        ] {
            let k = gre_key(disc);
            for (name, got) in [
                ("forward_wire_key", forward_wire_key(&k, nat).discriminator),
                (
                    "translated_session_key",
                    translated_session_key(&k, nat).discriminator,
                ),
                ("reverse_wire_key", reverse_wire_key(&k, nat).discriminator),
                (
                    "reverse_canonical_key",
                    reverse_canonical_key(&k, nat).discriminator,
                ),
                (
                    "reverse_session_key",
                    reverse_session_key(&k, nat).discriminator,
                ),
            ] {
                assert_eq!(
                    got, disc,
                    "{name} dropped the tunnel discriminator {disc:?}. Two keyed \
                     tunnels between one pair of outer endpoints then share a key \
                     — protocol 47 has no L4 ports, so the discriminator is the \
                     ONLY thing separating them (#8103)"
                );
            }
        }
    }

    /// The no-op half, and it is what makes this change safe to land.
    ///
    /// For every session that is not keyed GRE the source discriminator is
    /// already `None`, which is exactly what `Default::default()` produced — so
    /// preserving the field cannot change any non-GRE key. Asserted rather than
    /// argued, because "provably a no-op" is the kind of claim that stops people
    /// checking.
    #[test]
    fn carrying_the_discriminator_is_a_no_op_for_non_tunnel_sessions_8103() {
        let nat = NatDecision::default();
        let mut tcp = gre_key(TunnelDiscriminator::None);
        tcp.protocol = 6;
        tcp.src_port = 51000;
        tcp.dst_port = 443;
        for (name, got) in [
            (
                "forward_wire_key",
                forward_wire_key(&tcp, nat).discriminator,
            ),
            (
                "translated_session_key",
                translated_session_key(&tcp, nat).discriminator,
            ),
            (
                "reverse_wire_key",
                reverse_wire_key(&tcp, nat).discriminator,
            ),
            (
                "reverse_canonical_key",
                reverse_canonical_key(&tcp, nat).discriminator,
            ),
            (
                "reverse_session_key",
                reverse_session_key(&tcp, nat).discriminator,
            ),
        ] {
            assert_eq!(
                got,
                TunnelDiscriminator::None,
                "{name} must leave a non-tunnel session in the None class"
            );
        }
    }

    /// Two keyed tunnels between one pair of outer endpoints must produce
    /// DISTINCT reverse-match keys.
    ///
    /// This is the property the issue is actually about, stated at the key
    /// level: with both reverse keys in the `None` class they were equal, so
    /// the second publish evicted the first. Equality is asserted on the whole
    /// key, not just the discriminator, because it is the whole key a session
    /// map keys on.
    #[test]
    fn two_keyed_tunnels_get_distinct_reverse_keys_8103() {
        let nat = NatDecision::default();
        let a = gre_key(TunnelDiscriminator::Keyed(100));
        let b = gre_key(TunnelDiscriminator::Keyed(200));
        assert_ne!(
            reverse_canonical_key(&a, nat),
            reverse_canonical_key(&b, nat),
            "two tunnels shared one reverse companion; the second publish evicts \
             the first and a reply resolves whichever tunnel published last"
        );
        assert_ne!(reverse_wire_key(&a, nat), reverse_wire_key(&b, nat));
        assert_ne!(reverse_session_key(&a, nat), reverse_session_key(&b, nat));
    }

    /// The reverse-direction helper is IDENTITY for every class that exists —
    /// pinned so the day it stops being identity is a deliberate edit.
    ///
    /// Its value is not this assertion, it is the missing `_` arm: a new class
    /// cannot be added without deciding, and #8382's PPTP call-ID class is
    /// asymmetric by RFC 2637 §4.1, so copying it unchanged would build a
    /// reverse key holding the wrong call ID.
    #[test]
    fn reverse_direction_discriminator_is_identity_for_todays_classes_8103() {
        for disc in [
            TunnelDiscriminator::None,
            TunnelDiscriminator::Unkeyed,
            TunnelDiscriminator::Keyed(0),
            TunnelDiscriminator::Keyed(7),
            TunnelDiscriminator::Unparseable,
            TunnelDiscriminator::Ipsec(1),
            TunnelDiscriminator::Ipsec(u32::MAX),
        ] {
            assert_eq!(reverse_direction_discriminator(disc), disc);
        }
    }
}
