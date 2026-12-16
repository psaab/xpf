package daemon

import (
	"log/slog"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// Junos filter TERM -> nft lowering, split out of daemon_nft.go (#7714).
//
// The seam is the UNRESOLVABLE-INPUT DISPOSITION CONTRACT stated below, not a
// line count. Four dispositions were interleaved across a 423-line function and
// inferable only by reading all of it, which is how #6806 shipped one of them
// wrong. Naming each lowering step after the disposition it implements is the
// change; the file boundary just follows it.

// UNRESOLVABLE-INPUT DISPOSITIONS in the lo0 text oracle (#7714).
//
// `nftRulesFromTerm` lowers one Junos filter term to nft. When an input cannot
// be rendered faithfully it has FOUR distinct dispositions, chosen per match
// kind for stated reasons. They were only inferable by reading the whole
// function, which is how #6806 shipped one of them wrong — its own comment
// records that the code "previously said the token was dropped with a warning"
// when it does not, and that dropping a narrowing token is never the safe
// direction. Stating them as a SET is the point of the split:
//
//	A. EMIT NO RULE — an address direction that is constrained but resolves to
//	   no prefix of this family with a positive scope. The term cannot match
//	   anything, so a rule would be dead. `nftTermAddrPredicates` returns
//	   emitNoRule.
//	B. EMIT INVALID NFT — an unresolvable protocol / ICMP type / ICMP code
//	   (#6806), or a whole `from` leaf the dataplane does not enforce
//	   (#9875). Invalid nft is the POINT: `nft -f -` loads atomically, so the
//	   whole ruleset is REJECTED and the prior generation stays installed
//	   (#6806, matching #6405 ports/DSCP and #6512 addresses).
//	   `nftTermProtocolPredicates`, `nftTermICMPPredicates`,
//	   the `__xpf_refuse_unrepresentable_from__` rule in `nftRulesFromTerm`.
//	C. FAIL THE TERM CLOSED WITH A SCOPED DROP — an unrepresentable tcp-flags
//	   expression (#5512). Rendering the term without its flag narrowing would
//	   widen it, so the term becomes a drop scoped to TCP. Still inline, in the
//	   disposition section below.
//	D. MAKE THE TERM MATCH NOTHING — an unrepresentable flexible-match-range
//	   (#6804), mirroring userspace, which poisons it to
//	   `FlexMatchStart::Unsupported`. Deliberately NOT C: a flex-match
//	   constraint is not necessarily protocol-scoped. Still inline below.
//
// C and D are NOT interchangeable with each other or with A, and none of them
// is "drop the predicate and carry on" — that is the fail-open #6405/#6512
// removed from this very function.

// nftTermAddrPredicates lowers source/destination address + prefix-list matches
// (#3433). DISPOSITION A: when a constrained direction resolves to an empty
// positive set for this family the term matches NOTHING, and the caller must
// emit no rule at all rather than a rule with the constraint dropped.
func nftTermAddrPredicates(term *config.FirewallFilterTerm, family string, prefixLists map[string]*config.PrefixList) (parts []string, emitNoRule bool) {
	// Source / destination address + prefix-list lowering (#3433). Route both
	// directions through the SHARED userspace resolver
	// (dpuserspace.ResolveFilterPrefixListAddrs) so the kernel lo0 mirror uses the
	// SAME empty-set / except / positive-wins / `any`-no-constraint semantics as
	// the userspace matcher (pkg/dataplane/userspace/filters.go +
	// userspace-dp/src/filter/engine/matching.rs nets_match_v4/v6) — the raw
	// string concatenation this replaced diverged on every one of those shapes
	// (over-matched in the kernel mirror, or emitted invalid nft that failed the
	// atomic load). nftAddrPredicate then family-filters the resolved set for THIS
	// chain's family and renders the matching nft predicate. When a direction is
	// constrained but resolves to no prefix of this family with a positive scope,
	// the term matches NOTHING (Junos empty-positive set) — skip the whole rule so
	// the kernel mirror neither over-matches (fail-open) nor emits unloadable nft.
	srcAddrs, srcExcept, srcConstrained := dpuserspace.ResolveFilterPrefixListAddrs(
		term.SourceAddresses, term.SourcePrefixLists, prefixLists, "", term.Name, "source", string(term.Action))
	srcPred, srcMatchesNothing := nftAddrPredicate("saddr", family, srcAddrs, srcExcept, srcConstrained)
	if srcMatchesNothing {
		return nil, true
	}
	if srcPred != "" {
		parts = append(parts, srcPred)
	}

	dstAddrs, dstExcept, dstConstrained := dpuserspace.ResolveFilterPrefixListAddrs(
		term.DestAddresses, term.DestPrefixLists, prefixLists, "", term.Name, "destination", string(term.Action))
	dstPred, dstMatchesNothing := nftAddrPredicate("daddr", family, dstAddrs, dstExcept, dstConstrained)
	if dstMatchesNothing {
		return nil, true
	}
	if dstPred != "" {
		parts = append(parts, dstPred)
	}
	return parts, false
}

// nftTermProtocolPredicates lowers `from protocol` (#2545 multi-value, #3436
// numeric SSOT). DISPOSITION B: an unresolvable token is kept VERBATIM so the
// atomic nft load is REJECTED and the prior generation is retained (#6806).
func nftTermProtocolPredicates(term *config.FirewallFilterTerm) (parts []string) {
	// Protocol matching (#2545: multi-value — emit an nft set on >1).
	//
	// #3436: resolve every `from protocol` token through the shared
	// appid.ProtocolNumber SSOT and emit NUMERIC protocol numbers. The commit
	// gate (filterProtocolResolvable) and the userspace matcher (ip_proto.rs)
	// accept Junos predefined-protocol aliases — junos-gre, junos-tcp-any,
	// junos-icmp-all, ipip/junos-ip-in-ip, ... — that nft does NOT understand.
	// Emitting them raw (`meta l4proto junos-gre`) is an nft parse error that
	// rejects the WHOLE atomic lo0 table (legitimate commit broken) or, on the
	// lenient/peer-sync path, mirrors a DIFFERENT protocol than userspace. The
	// numeric form is unconditionally nft-safe and resolves to the SAME protocol
	// number the Rust matcher uses. A token outside the SSOT cannot reach a
	// committed config (the gate rejects it); a leniently-loaded one is kept
	// VERBATIM so the nft load fails CLOSED (#6806).
	//
	// It previously said the token was "dropped with a warning ... mirroring the
	// tcp-flags lowering below". Both halves of that were wrong. The tcp-flags
	// lowering does NOT drop its predicate — #5512 made it fail the TERM closed
	// with a scoped drop — and dropping a protocol predicate is the fail-open
	// that #6405/#6512 removed from the port, DSCP and address paths in this very
	// function. A dropped narrowing token is never the safe direction.
	if len(term.Protocols) > 0 {
		protos := make([]string, 0, len(term.Protocols))
		for _, p := range term.Protocols {
			if n, ok := appid.ProtocolNumber(p); ok {
				protos = append(protos, strconv.Itoa(int(n)))
			} else {
				// #6806: keep the raw token VERBATIM so `nft -f -` REJECTS the
				// whole ruleset and the prior generation is retained — the same
				// fail-closed posture this oracle already has for an
				// unresolvable port / DSCP token (#6405) and a malformed address
				// (#6512), and what keeps it in agreement with lo0Protocols in
				// pkg/nftables/netlink_lo0.go, the production builder, which
				// errors on the same token.
				//
				// It used to be DROPPED with a warning. That was fail-OPEN in
				// both directions: an all-unresolvable list emitted NO l4proto
				// predicate (the term matched every protocol in its scope), and
				// a partially-unresolvable one built the rule from a NARROWED
				// subset, so a discard/reject term stopped denying the protocol
				// it could not resolve.
				slog.Warn("lo0 kernel nftables mirror: unresolvable protocol kept "+
					"VERBATIM so the nft load fails closed rather than widening the term",
					"term", term.Name, "protocol", p)
				protos = append(protos, p)
			}
		}
		if len(protos) == 1 {
			parts = append(parts, "meta l4proto "+protos[0])
		} else if len(protos) > 1 {
			parts = append(parts, "meta l4proto { "+strings.Join(protos, ", ")+" }")
		}
	}
	return parts
}

// nftTermICMPPredicates lowers ICMP/ICMPv6 type and code (#2545 multi-value,
// #3483 independent predicates). DISPOSITION B: a token the compiler could not
// resolve to a byte is rendered alongside the resolved ones by
// nftIntSetWithRaw, so the load fails CLOSED instead of silently widening the
// term (#6806).
func nftTermICMPPredicates(term *config.FirewallFilterTerm, family string) (parts []string) {
	// ICMP type/code matching (#2545: multi-value).
	//
	// #3483: emit the `icmp code` predicate WHENEVER a code is configured,
	// independent of whether a type is also set. The userspace projections
	// enforce the code criterion on its own — pkg/dataplane/userspace/filters.go
	// emits ICMPCodes gated only on len(term.ICMPCodes) > 0, and the Rust matcher
	// (userspace-dp/src/filter/engine/matching.rs) tests icmp_code_match_enabled
	// in a block separate from icmp_type_match_enabled. The pre-fix nft mirror
	// nested the code predicate under `if len(term.ICMPTypes) > 0`, so a
	// code-only term (`from protocol icmp icmp-code 4 then discard`, no
	// icmp-type) dropped the code match entirely on the kernel lo0 path. That
	// made the kernel mirror match BROADER than userspace: a `discard` term
	// dropped ALL ICMP (fail-closed over-broad), an `accept` term admitted ALL
	// ICMP (fail-open). Render type and code as independent predicates so a
	// code-only term matches the same packets in nft as in userspace.
	//
	// #6806: a token the compiler could NOT resolve to a byte lives on
	// term.UnknownICMPTypes / UnknownICMPCodes, not in the int slices above, so
	// rendering only the resolved bytes dropped it. An all-unresolvable list left
	// both int slices empty and emitted no ICMP predicate at all, so the term
	// matched EVERY ICMP type in its scope — an `accept` term admitting all ICMP
	// (fail-open), a `discard` term dropping all ICMP (over-broad). Render the
	// raw tokens alongside the resolved bytes so `nft -f -` REJECTS the whole
	// ruleset and the prior generation is retained, matching the port / DSCP /
	// address posture and the netlink builder's ICMPTypeUnrepresentable /
	// ICMPCodeUnrepresentable fail-closed.
	if len(term.ICMPTypes) > 0 || len(term.ICMPCodes) > 0 ||
		len(term.UnknownICMPTypes) > 0 || len(term.UnknownICMPCodes) > 0 {
		icmpFamily := "icmp"
		if family == "ip6" {
			icmpFamily = "icmpv6"
		}
		if len(term.ICMPTypes) > 0 || len(term.UnknownICMPTypes) > 0 {
			parts = append(parts, icmpFamily+" type "+
				nftIntSetWithRaw(term.ICMPTypes, term.UnknownICMPTypes))
		}
		if len(term.ICMPCodes) > 0 || len(term.UnknownICMPCodes) > 0 {
			parts = append(parts, icmpFamily+" code "+
				nftIntSetWithRaw(term.ICMPCodes, term.UnknownICMPCodes))
		}
	}
	return parts
}

// unrepresentableFromLeaves names the whole-`from` leaves the dataplane does
// not enforce (#9875): the unknown leaves on term.UnknownFrom (#3307) plus
// the value-bearing-but-empty leaves on term.ValuelessFrom (#8480). Names
// feed the refusal diagnostic (slog) ONLY — never the nft payload, whose
// refusal statement is constant (see below).
func unrepresentableFromLeaves(term *config.FirewallFilterTerm) []string {
	if term == nil {
		return nil
	}
	unsup := config.Lo0KernelUnsupportedMatchDimensions(term)
	if len(term.UnknownFrom) == 0 && len(term.ValuelessFrom) == 0 && len(unsup) == 0 {
		return nil
	}
	leaves := make([]string, 0, len(term.UnknownFrom)+len(term.ValuelessFrom)+len(unsup))
	leaves = append(leaves, term.UnknownFrom...)
	leaves = append(leaves, term.ValuelessFrom...)
	leaves = append(leaves, unsup...)
	return leaves
}
func lo0HasUnresolvedPrefixListRef(
	term *config.FirewallFilterTerm,
	prefixLists map[string]*config.PrefixList,
) bool {
	if term == nil {
		return false
	}
	for _, ref := range term.SourcePrefixLists {
		if prefixLists[ref.Name] == nil {
			return true
		}
	}
	for _, ref := range term.DestPrefixLists {
		if prefixLists[ref.Name] == nil {
			return true
		}
	}
	return false
}

// nftRefuseUnrepresentableFrom is the #9875/#11451/#11896/#14132 refusal
// rule, CONSTANT by design: no term-controlled text is interpolated into it.
// UnknownFrom holds raw node names and the lexer permits embedded quotes, so
// a refusal that quoted leaf names would make rejection isolation depend on
// diagnostic contents — a crafted name could break out of the comment.
// Conflicting terminal actions and unresolved prefix-lists (except #11451,
// positive #14132) also use this whole-plan refusal rather than installing a
// partial or narrowed term. The nft-invalid bareword rejects the atomic load
// and prior generation is retained; offending leaves/actions are reported via
// slog at the emit site instead.
const nftRefuseUnrepresentableFrom = `comment "unrepresentable from" __xpf_refuse_unrepresentable_from__`

// nftRefuseIPv4Lo0Fragment is emitted when an IPv4 lo0 filter requests
// `is-fragment`. The lo0 input hook runs after IPv4 defragmentation, so that
// predicate is guaranteed false there; reject the atomic table update rather
// than silently widening the rule (#13955).
const nftRefuseIPv4Lo0Fragment = `comment "IPv4 lo0 fragment match unavailable after defragmentation" __xpf_refuse_ipv4_lo0_fragment__`

// nftRefuseIPv6Lo0Fragment is emitted when an IPv6 lo0 filter requests
// `is-fragment`. xpf's inet-table conntrack rules enable nf_defrag_ipv6 at
// PREROUTING priority -400, stripping extension header 44 from reassembled
// multi-fragment datagrams before the lo0 input hook (priority 0), and
// presence-only `exthdr frag exists` would spuriously match offset-0
// first/atomic fragments in violation of #14631. Reject the atomic table
// update rather than installing an ineffective or contract-violating rule
// (#19334).
const nftRefuseIPv6Lo0Fragment = `comment "IPv6 lo0 fragment match unavailable after nf_defrag_ipv6" __xpf_refuse_ipv6_lo0_fragment__`

// lo0LogLimitExpr is the per-term nft rate limit guarding lo0 `then log` /
// `then syslog` statements on the kernel-primary host path (#19482),
// independent of pkg/nftables so T1 parity verifies both sides.
const lo0LogLimitExpr = "limit rate 10/second burst 20 packets"

// nftRulesFromTerm converts a firewall filter term to the nftables rule lines
// that mirror it onto the kernel lo0 input chain. It returns a slice because a
// single term can lower to ZERO rules (a match-nothing or a pure fall-through
// with no honored modifier), ONE rule (the common unlogged accept/discard/
// modifier-only case, or a log-only fall-through), TWO rules (a logged
// terminating/counted term, or an unlogged faithful `reject` — a TCP RST plus
// an ICMP/ICMPv6 admin-prohibited reply, #3445 H10), or THREE rules (a logged
// faithful `reject`: one shared rate-limited log rule ahead of the two reject
// legs, #19482). prefixLists expands source-prefix-list and
// destination-prefix-list references.
//
// #3445/#19482 modifier policy: the `then` modifiers nft CAN honor on a
// `hook input` chain are emitted (`then log`/`then syslog` -> a dedicated
// non-terminating rate-limited nft `limit rate ... log prefix "..."` rule ahead
// of the counter/verdict rule(s); `then count <name>` -> a named nft
// `counter`). The modifiers nft CANNOT faithfully honor on the host-inbound
// mirror (policer rate-limit, dscp-rewrite, forwarding-class, loss-priority CoS
// marking) are NOT silently dropped here — a commit-time WARNING names each
// such term+modifier (config.validateLo0FilterKernelMirrorWarnings for
// policer/dscp-rewrite/forwarding-class, and the pre-existing #2507
// loss-priority warning), so the operator knows the kernel path will not enforce
// them. See pkg/daemon/README.md "lo0 input filter".
func nftRulesFromTerm(term *config.FirewallFilterTerm, family string, prefixLists map[string]*config.PrefixList) []string {
	var parts []string

	// IPv4 packets are reassembled before the kernel input hook, where the
	// lo0 mirror runs. Do not emit the now-unmatchable predicate as though it
	// enforced the authored filter. The nft-invalid sentinel rejects the
	// atomic replacement and leaves the prior ruleset in place (#13955).
	if family == "ip" && term != nil && term.IsFragment {
		slog.Warn("lo0 kernel nftables mirror: refusing IPv4 is-fragment term because input follows defragmentation",
			"term", term.Name)
		return []string{nftRefuseIPv4Lo0Fragment}
	}
	// IPv6 packets are likewise reassembled before the kernel input hook:
	// xpf's inet-table conntrack rules enable nf_defrag_ipv6 at PREROUTING
	// priority -400, stripping extension header 44 from reassembled
	// multi-fragment datagrams before xpf_lo0 input priority 0, and
	// presence-only `exthdr frag exists` would spuriously match offset-0
	// first/atomic fragments (#14631). Refuse atomically (#19334).
	if family == "ip6" && term != nil && term.IsFragment {
		slog.Warn("lo0 kernel nftables mirror: refusing IPv6 is-fragment term because input follows nf_defrag_ipv6 reassembly",
			"term", term.Name)
		return []string{nftRefuseIPv6Lo0Fragment}
	}

	if lo0HasUnresolvedPrefixListRef(term, prefixLists) {
		slog.Warn("lo0 kernel nftables mirror: refusing load over unresolved prefix-list",
			"term", term.Name)
		return []string{nftRefuseUnrepresentableFrom}
	}

	// #9875, DISPOSITION B: a whole `from` leaf the dataplane does not
	// enforce (term.UnknownFrom, #3307) or a value-bearing leaf written
	// with NO operand (term.ValuelessFrom, #8480). This preflight runs
	// FIRST, ahead of the address elimination below: a marked term refuses
	// the whole load even when it is also match-nothing. Letting a marked
	// match-nothing term skip would install the remaining ruleset while
	// the Rust filter compiler rejects the same snapshot. Refuse the load
	// with the CONSTANT rule above so `nft -f -` REJECTS the whole ruleset
	// and the prior generation is retained — the #6806 posture, matching
	// the netlink builder's FromUnrepresentable fail-closed. Deliberately
	// NOT the #5512 per-term drop: a dropped constraint of unknown
	// direction cannot be scoped, and a bare drop would deny ALL
	// host-inbound traffic.
	if leaves := unrepresentableFromLeaves(term); len(leaves) > 0 {
		slog.Warn("lo0 kernel nftables mirror: refusing load over unrepresentable from leaves",
			"term", term.Name, "leaves", strings.Join(leaves, ", "))
		return []string{nftRefuseUnrepresentableFrom}
	}
	// #11896: a conflicting terminal action is not made safe by retaining
	// the lenient compiler's conservative Action="discard". Installing that
	// value would create a fresh drop, so refuse the whole nft transaction just
	// like the userspace snapshot marker does. This preflight also precedes
	// family/address elimination so the plan cannot install a partial filter.
	if config.FilterHasConflictingTerminalActions(term.TerminalActions) {
		slog.Warn("lo0 kernel nftables mirror: refusing load over conflicting terminal actions",
			"term", term.Name)
		return []string{nftRefuseUnrepresentableFrom}
	}
	// #16001: a sole-`except` prefix-list scope covering no address of this
	// chain's family would render no predicate (empty except = match ALL)
	// and install the term's action for every host-bound packet of the
	// family. Refuse the whole load, retaining the prior generation.
	if term.UncoveredFamilyExcept16001 {
		slog.Warn("lo0 kernel nftables mirror: refusing load over uncovered-family except prefix-list",
			"term", term.Name, "family", family)
		return []string{nftRefuseUnrepresentableFrom}
	}
	// #16849: an invalid flexible-match-range (value-less or out-of-width,
	// FlexMatchValid false) must refuse the whole load — the per-term
	// match-nothing disposition below would let a discard/reject term's
	// traffic fall through to later terms or the implicit accept.
	if term.FlexMatch != nil && !config.FlexMatchValid(term.FlexMatch) {
		slog.Warn("lo0 kernel nftables mirror: refusing load over invalid flexible-match-range",
			"term", term.Name)
		return []string{nftRefuseUnrepresentableFrom}
	}

	addrParts, emitNoRule := nftTermAddrPredicates(term, family, prefixLists)
	if emitNoRule {
		return nil
	}
	// #18747: family inet and family inet6 lo0 filters share one `inet xpf_lo0`
	// input chain, so every authored rule carries its family's `meta nfproto`
	// guard. Placed first to match buildLo0TermNetlink's `a.needNfproto(f)` so
	// nft reuses this dependency for any later ip/ip6/icmp/dscp/frag match and
	// never leaks an inet term onto IPv6 (or an inet6 term onto IPv4).
	if family == "ip6" {
		parts = append(parts, "meta nfproto ipv6")
	} else {
		parts = append(parts, "meta nfproto ipv4")
	}
	parts = append(parts, addrParts...)

	protoParts := nftTermProtocolPredicates(term)
	parts = append(parts, protoParts...)

	// #9953: a port comparison with no protocol predicate reads two bytes out of
	// whatever header follows the IP header. On the lo0 input chain that includes
	// SCTP, GRE and ICMP reaching a firewall-local address by the ordinary
	// host-bound path, so `destination-port 22` is evaluated against packets that
	// have no ports at all — fail-OPEN for an accept term, an unasked-for drop for
	// a discard term.
	//
	// The condition is asked of the SAME predicate the netlink builder uses
	// (pkg/nftables), so the two render paths agree by construction rather than by
	// the parity test noticing afterwards. Note it keys on protoParts being EMPTY,
	// not on len(term.Protocols): an unresolvable protocol token is kept verbatim
	// by the lowering above precisely so `nft -f -` rejects the ruleset, and such a
	// term HAS a protocol predicate — supplying a fallback there would replace a
	// deliberate fail-closed with a silently widened rule.
	if xnft.Lo0NeedsPortProtocolFallback(
		len(protoParts) > 0,
		len(term.ICMPTypes) > 0 || len(term.ICMPCodes) > 0,
		xnft.Lo0TermComparesPort(term.SourcePorts, term.DestinationPorts,
			term.SourcePortsExcept, term.DestPortsExcept),
	) {
		if expr := lo0PortFallbackL4ProtoExpr(); expr != "" {
			parts = append(parts, expr)
		}
	}

	// Source port matching
	if len(term.SourcePorts) == 1 {
		parts = append(parts, "th sport "+term.SourcePorts[0])
	} else if len(term.SourcePorts) > 1 {
		parts = append(parts, "th sport { "+strings.Join(term.SourcePorts, ", ")+" }")
	}

	// Destination port matching
	if len(term.DestinationPorts) == 1 {
		parts = append(parts, "th dport "+term.DestinationPorts[0])
	} else if len(term.DestinationPorts) > 1 {
		parts = append(parts, "th dport { "+strings.Join(term.DestinationPorts, ", ")+" }")
	}

	// Negated (except) port matching (#3231). `source-port-except` /
	// `destination-port-except` (parsed since #2622/#3205) were dropped here,
	// so a `discard` term blocked the ports it should have exempted and an
	// accept-all-except-SSH term silently permitted SSH — a control-plane
	// bypass on the lo0 input filter. Emit the nft negated form mirroring the
	// positive port emission above (`th sport != ...` / `th dport != ...`).
	if len(term.SourcePortsExcept) == 1 {
		parts = append(parts, "th sport != "+term.SourcePortsExcept[0])
	} else if len(term.SourcePortsExcept) > 1 {
		parts = append(parts, "th sport != { "+strings.Join(term.SourcePortsExcept, ", ")+" }")
	}
	if len(term.DestPortsExcept) == 1 {
		parts = append(parts, "th dport != "+term.DestPortsExcept[0])
	} else if len(term.DestPortsExcept) > 1 {
		parts = append(parts, "th dport != { "+strings.Join(term.DestPortsExcept, ", ")+" }")
	}

	// DSCP / traffic-class matching (#2545: multi-value).
	if len(term.DSCPs) > 0 {
		dscpKey := "ip dscp "
		if family == "ip6" {
			dscpKey = "ip6 dscp "
		}
		dscps := make([]string, 0, len(term.DSCPs))
		for _, d := range term.DSCPs {
			dscps = append(dscps, nftDSCPValue(d))
		}
		if len(dscps) == 1 {
			parts = append(parts, dscpKey+dscps[0])
		} else {
			parts = append(parts, dscpKey+"{ "+strings.Join(dscps, ", ")+" }")
		}
	}

	parts = append(parts, nftTermICMPPredicates(term, family)...)

	// TCP flags matching (#3231). The Junos `tcp-flags` value is an
	// AND-conjunction with optional negation (`syn & !ack` = SYN required,
	// ACK forbidden). The pre-fix code joined the RAW tokens with commas
	// (`tcp flags syn,&,!ack`), which is invalid nft — and because nft loads
	// the lo0 ruleset atomically, that single syntax error rejected the WHOLE
	// ruleset and left the host control-plane filter fail-OPEN. Even a plain
	// list (`tcp flags syn,ack`) is wrong: nft reads a comma list as a
	// disjunctive set, not the Junos conjunction, and forbidden flags are not
	// representable that way at all. Reuse the commit-validated parser to get
	// the required/forbidden masks and emit the canonical
	// `tcp flags & (mentioned-mask) == required` form.
	//
	// #5512: an UNREPRESENTABLE expression (a `|` disjunction, a De-Morgan
	// negated group, an unknown flag, a dangling `!`, a `&` with no operand)
	// cannot reach here from a normal commit — compileFirewall plus the #5455
	// strict gate reject it. It CAN reach here from the LENIENT load path (peer
	// session-sync, a #1960 fail-closed load-downgrade, a mixed-version
	// snapshot), which admits the term with only a warning. The pre-#5512 code
	// then DROPPED the tcp-flags predicate with a warning and emitted the term's
	// configured verdict — WIDENING it: an `accept` term meant to admit only a
	// specific flag combination (`syn & !ack`) now admitted EVERY TCP segment it
	// scoped. On the PRIMARY host-inbound path (the XDP shim shunts host traffic
	// to the kernel before userspace-dp, so this nft chain is the enforcement
	// point — see the Disposition comment below) that is a control-plane
	// fail-OPEN.
	//
	// The userspace lo0 evaluator fails the SAME input CLOSED: the snapshot
	// builder sets TCPFlagsUnparseable (pkg/dataplane/userspace/filters.go) and
	// the Rust filter compiler raises SnapshotIntegrityError::
	// UnrepresentableFilterTCPFlags (userspace-dp/src/filter/compiler.rs),
	// refusing the term rather than admitting it permissively. Mirror that
	// direction here — but per-TERM: we must NOT reject the whole ruleset, since
	// nft loads the lo0 table atomically and a rejected table leaves NO host
	// filter = fail-OPEN (the exact trap the comma-join syntax error hit before
	// this file was hardened). Record the unrepresentable expression and fail
	// THIS term closed below (drop its scoped traffic) instead of appending a
	// flag predicate.
	// #6804/#16849: an unrepresentable flexible-match-range. A
	// FlexMatchValid failure was already refused whole above (#16849);
	// this arm covers the remaining causes (multi-range, UnknownFlexMatch,
	// bad match-start/width) and makes the term match NOTHING — retained
	// as the kernel equivalent of the userspace sentinel. Returning nil
	// makes buildLo0FilterPayload skip the rule.
	//
	// Deliberately NOT the #5512 tcp-flags drop: a tcp-flags constraint only
	// ever matches TCP, so that drop can be scoped with `meta l4proto 6`. A
	// flexible-match-range has no such natural narrowing, so a term whose ONLY
	// predicate was the flex-match would render a bare `drop` and deny ALL
	// host-inbound traffic — turning a fail-open into a lockout.
	if lo0FlexMatchUnrepresentable(term) {
		slog.Warn("lo0 kernel nftables mirror: unrepresentable flexible-match-range; "+
			"the term matches NOTHING so its narrowing is never silently dropped", "term", term.Name)
		return nil
	}

	tcpFlagsFailClosed := false
	if len(term.TCPFlags) > 0 {
		if required, forbidden, ok, err := config.ParseTCPFlagsExpression(term.TCPFlags); err != nil {
			slog.Warn("lo0 kernel nftables mirror: unrepresentable tcp-flags expression, failing term CLOSED (drop) to match userspace (snapshot/version drift)",
				"term", term.Name, "tcp_flags", term.TCPFlags, "error", err)
			tcpFlagsFailClosed = true
		} else if ok {
			parts = append(parts, nftTCPFlagsMatch(required, forbidden))
		}
	}

	// IP fragment matching: both IPv4 (#13955) and IPv6 (#19334) lo0
	// `is-fragment` terms are refused atomically above because kernel
	// defragmentation (ip_defrag / nf_defrag_ipv6) runs at PREROUTING before
	// xpf_lo0's input hook (and IPv6 `exthdr frag exists` also violates
	// #14631 trailing-only semantics on atomic/first fragments).

	// #6804: flexible-match-range. Before this the oracle had no case for it at
	// all, so the predicate was silently DROPPED and the term rendered WIDER
	// than configured — an accept-term admitted every packet it scoped instead
	// of only those whose header bytes matched. This chain is the PRIMARY
	// enforcement for host traffic (the XDP shim shunts host-bound packets to
	// the kernel before userspace-dp), so that is a control-plane fail-OPEN.
	//
	// nft's raw payload syntax takes BIT offset and BIT length from the base:
	// `@nh,<off>,<len>` for match-start layer-3 (network header) and
	// `@th,<off>,<len>` for layer-4 (transport header, #14394).
	// The `!lo0FlexMatchUnrepresentable` conjunct is a BELT and is currently
	// UNREACHABLE: the early return above already left the function for every
	// unrepresentable term, so by here the predicate is always false. It is kept
	// because it is the guard that would matter if the early return were ever
	// moved or narrowed — but a mutation that deletes it CANNOT red, and #7722
	// was filed on exactly that green. Recorded here so the next mutation sweep
	// reads it as dominated rather than as an unguarded fail-open. The
	// disposition itself is bound by
	// TestNftRuleFromTermFlexMatchUnrepresentableMatchesNothing7722.
	if fm := term.FlexMatch; fm != nil && !lo0FlexMatchUnrepresentable(term) {
		parts = append(parts, nftFlexMatchExpr(*fm))
	}

	// Disposition. Mirror the Rust userspace-dp lo0 evaluator (`continue_term`
	// in userspace-dp/src/filter/compiler.rs) so the kernel lo0 chain enforces the
	// SAME term semantics. The XDP shim shunts ordinary host-bound traffic to the
	// Linux kernel before it reaches userspace-dp, so this chain is the PRIMARY
	// enforcement for host traffic — a wrong terminating verdict here is a real
	// control-plane mis-enforcement, not a cosmetic shadow.
	//
	// #14632: fall-through is ONLY the authored `then next term`. Junos
	// nonterminating actions (count/log/forwarding-class/policer/dscp with
	// no terminating action) carry an implicit accept: a modifier-only term
	// applies its modifiers and TERMINATES as `accept`, so it SHADOWS later
	// discard/reject terms exactly as the Rust evaluator does (e.g. `then
	// count bgp;` ahead of a final discard accepts tcp/179). An authored
	// `then next term` term applies its modifiers and continues: with no
	// honored modifier it contributes no rule; with log/count the rule
	// carries only those non-terminating statements, so later terms remain
	// reachable. A contradictory real-action + `NextTerm` term terminates
	// per the Rust evaluator (#10253). A routing-instance (PBR) term is
	// explicitly NOT a fall-through: userspace sets continue_term=false
	// when routing_instance is non-empty and the evaluator TERMINATES the
	// matched term, returning its action — the empty-action placeholder
	// Accept — so the packet is ACCEPTED. The kernel lo0 input chain
	// cannot perform route-selection, but the filter VERDICT is accept, so
	// it must emit a TERMINATING accept (not skip): skipping would let a
	// later deny term match and OVER-DROP legitimate host traffic on the
	// kernel-primary lo0 chain. Userspace remains authoritative for the
	// actual route-selection. Falls through to the verdict emission below
	// (empty action -> default accept).

	// #3445/#19482: build the NON-TERMINATING modifier statements the kernel lo0
	// mirror can honor natively:
	//   - then log / then syslog (both set term.Log) -> a DEDICATED
	//     non-terminating rate-limited nft rule
	//     `<matches> limit rate 10/second burst 20 packets log prefix "..."`
	//     emitted strictly AHEAD of the term's counter/verdict rule(s). Because
	//     nft evaluates rule expressions left-to-right and stops the rule when
	//     `limit` fails, placing `limit` inline ahead of `counter` or `<verdict>`
	//     would skip accounting and enforcement on over-limit packets (fail-open).
	//     Splitting keeps kernel printk/kmsg/journald bounded under floods while
	//     counters and verdicts execute unconditionally.
	//   - then count <name> -> a NAMED nft counter (`counter name "<n>"`) on the
	//     unconditional counter/verdict rule so the kernel per-term match count
	//     is observable (`nft list table inet xpf_lo0`). The object is declared
	//     in the table body by buildLo0FilterPayload (nft requires the
	//     declaration before the chain references it); the reference is quoted.
	// policer / dscp-rewrite / forwarding-class / loss-priority are deliberately
	// NOT emitted (they cannot be faithfully expressed on a host-inbound chain);
	// they are surfaced as commit-time warnings instead (see the doc comment).
	logStmt := ""
	if term.Log {
		logStmt = lo0LogLimitExpr + ` log prefix "` + nftLo0LogPrefix(term.Name) + `"`
	}
	countMod := ""
	if term.Count != "" {
		countMod = `counter name "` + xnft.Lo0CounterName(term.Count) + `"`
	}
	match := strings.Join(parts, " ")

	// #5512: fail-closed override for an unrepresentable tcp-flags expression.
	// We could not render the flag narrowing, so emitting the term's normal
	// verdict would WIDEN it (an accept-term would admit every TCP segment it
	// scoped). Deny the term's scoped traffic instead — a per-term terminating
	// `drop` that mirrors the userspace fail-closed direction (see the tcp-flags
	// comment above) without failing the whole ruleset. This overrides the
	// term's configured action for ALL dispositions: an accept-term's traffic is
	// denied; a discard-term already drops; a reject-term's deny becomes a silent
	// drop; a fall-through / routing-instance (PBR) term terminates as a drop
	// rather than continuing (or accepting) permissively.
	//
	// Scope the drop to TCP with `meta l4proto 6`. A tcp-flags constraint only
	// ever matches TCP in the userspace matcher (per_packet_l4_matches returns
	// false for a non-TCP protocol, userspace-dp/src/filter/engine/matching.rs),
	// so "everything the term would have matched" is a subset of TCP; the guard
	// makes the drop a precise mirror instead of an over-broad one, and — when
	// the term carried no other predicate (tcp-flags was its only match) —
	// prevents a bare `drop` from denying ALL host-inbound traffic. The guard is
	// redundant-but-valid nft when the term already constrains l4proto to TCP,
	// and family-agnostic (`meta l4proto` works in both the ip and ip6 pass, like
	// the reject lowering below). When logged, the rate-limited non-terminating
	// log rule carries the same `meta l4proto 6` scope ahead of the unconditional
	// counter+drop rule (#19482) so fail-closed drops stay observable without
	// failing open over the log rate limit.
	if tcpFlagsFailClosed {
		var out []string
		if logStmt != "" {
			out = append(out, joinNftFields(match, "meta l4proto 6", logStmt))
		}
		out = append(out, joinNftFields(match, "meta l4proto 6", countMod, "drop"))
		return out
	}

	// Fall-through (#14632): ONLY an authored `then next term` (NextTerm set,
	// no terminating action, no routing-instance) applies its modifiers and
	// continues to the next term. A modifier-only term (empty action, no
	// authored bit — Junos nonterminating actions) terminates below as the
	// implicit `accept`, with its honored modifiers applied unconditionally. An
	// explicit `then next term` paired with a real action is contradictory
	// input; Rust `continue_term` is false for that shape, so it must reach
	// the terminating verdict below.
	if term.NextTerm && term.Action == config.FilterActionUnset && term.RoutingInstance == "" {
		var out []string
		if logStmt != "" {
			out = append(out, joinNftFields(match, logStmt))
		}
		if countMod != "" {
			out = append(out, joinNftFields(match, countMod))
		}
		if len(out) == 0 {
			return nil
		}
		return out
	}

	// reject (#3445 H10): faithfully mirror the userspace reject-reply synthesis
	// (userspace-dp poll_descriptor/reject_reply.rs) — a TCP RST for TCP and an
	// ICMP/ICMPv6 "administratively prohibited" Destination Unreachable for every
	// other protocol. nft cannot select the reply protocol within ONE rule, so
	// emit two: a TCP-only `reject with tcp reset`, then a family-agnostic
	// `reject with icmpx type admin-prohibited` (icmpx selects ICMP vs ICMPv6
	// from the actual packet, so the SAME pair is correct in both the ip and ip6
	// rendering passes and needs no L3 qualifier). The pre-fix bare `reject` sent
	// ICMP port-unreachable for ALL protocols (including TCP) — a different wire
	// response than userspace. When logged, ONE shared per-term rate-limited
	// non-terminating log rule precedes both reject legs (#19482) so a mixed
	// TCP+UDP flood shares one log budget; the counter rides both mutually-
	// exclusive reject rules so each matched packet is counted unconditionally
	// exactly once.
	if term.Action == config.FilterActionReject {
		var out []string
		if logStmt != "" {
			out = append(out, joinNftFields(match, logStmt))
		}
		out = append(out,
			joinNftFields(match, "meta l4proto 6", countMod, "reject with tcp reset"),
			joinNftFields(match, countMod, "reject with icmpx type admin-prohibited"),
		)
		return out
	}

	// Terminating verdict. Mirror the Rust filter compiler's action mapping
	// (userspace-dp/src/filter/compiler.rs) EXACTLY so the kernel-PRIMARY lo0
	// input chain can never diverge from the userspace evaluator on a matched
	// terminating term:
	//   - discard             -> drop   (silent)
	//   - accept              -> accept
	//   - ""  (routing-instance PBR terminate-as-accept, #3427) -> accept
	//   - any OTHER non-empty -> drop   (FAIL CLOSED, #3724 M08)
	//
	// An unknown / unhandled NON-EMPTY action can reach here from a tolerant
	// load, a peer sync, or a mixed-version snapshot. The Go compiler maps a
	// term with UnknownActions to Action=="discard" on the tolerant path, so
	// that term takes the known drop arm below; the Rust filter compiler also
	// maps non-empty unknown actions to Discard. This fallback still fails
	// closed for a future action string carried directly by a mixed-version
	// snapshot. The pre-#3724 code defaulted the unknown case to nft `accept`,
	// which admitted host-bound traffic the userspace dataplane drops.
	var action string
	switch term.Action {
	case config.FilterActionDiscard:
		action = "drop"
	case config.FilterActionAccept, config.FilterActionUnset:
		// "" reaches here only for the routing-instance (PBR) term — a plain
		// empty-action fall-through returned above. Its filter verdict is accept
		// (userspace terminates-as-accept; route selection stays userspace-only).
		action = "accept"
	default:
		slog.Warn("lo0 kernel nftables mirror: unknown terminating action, failing closed to drop (snapshot/version drift)",
			"term", term.Name, "action", term.Action)
		action = "drop"
	}
	var out []string
	if logStmt != "" {
		out = append(out, joinNftFields(match, logStmt))
	}
	out = append(out, joinNftFields(match, countMod, action))
	return out
}

// lo0PortFallbackL4ProtoExpr renders the nft TEXT form of the #9953 port
// protocol fallback guard in numeric spelling (#3436). It lives beside its
// sole (text-oracle) consumer rather than in pkg/nftables (#17324) so the
// production netlink package never emits nft text syntax.
func lo0PortFallbackL4ProtoExpr() string {
	nums := xnft.Lo0PortFallbackProtocols()
	if len(nums) == 0 {
		return ""
	}
	if len(nums) == 1 {
		return "meta l4proto " + strconv.Itoa(int(nums[0]))
	}
	parts := make([]string, 0, len(nums))
	for _, n := range nums {
		parts = append(parts, strconv.Itoa(int(n)))
	}
	return "meta l4proto { " + strings.Join(parts, ", ") + " }"
}
