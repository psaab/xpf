package nftables

// netlink_lo0.go builds the `inet xpf_lo0` loopback input-filter chain via
// netlink, mirroring buildLo0FilterPayload / nftRulesFromTerm in
// pkg/daemon/daemon_nft.go (the parity ORACLE). Source/destination scopes arrive
// pre-resolved (prefix-lists already expanded by the daemon converter); this
// builder re-applies the family-filter / empty-set / match-nothing semantics
// (mirroring nftFamilyAddrs / nftAddrPredicate) and the term disposition
// (fall-through, reject pair, tcp-flags fail-closed, verdict mapping) that
// nftRulesFromTerm encodes, so a term lowers to the SAME kernel rules (0..3,
// including a dedicated rate-limited non-terminating log rule when `then log` /
// `then syslog` is set, #19482).

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"

	"github.com/google/nftables/expr"
	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// Lo0VRFLocalMarkBit is the reserved skb-mark bit set by the `inet xpf_lo0`
// output chain on unmarked locally generated IPv6 packets exiting a VRF master
// (`meta nfproto ipv6 oifname {VRF masters} meta mark 0x00000000 meta mark set
// 0x80000000`) and matched ahead of all operator lo0 terms in the `input`
// chain (`meta nfproto ipv6 iifname {VRF masters} meta mark & 0x80000000 ==
// 0x80000000 accept`) (#18786, #18729).
//
// Guarding with `meta mark 0x00000000` ensures any socket that already carries
// a non-zero SO_MARK (specifically RPM next-hop probe pins 0x1000..0x1031 with
// exact-match `0xffffffff` `ip -6 rule fwmark` lookups) is NEVER mutated on
// `vrf_process_v6_outbound`. Note: `fib daddr [. oif] type { local, anycast }`
// cannot be used on VRF OUTPUT in Linux — measured on a real kernel,
// `fib daddr type` queries the default VRF (misses table 999) and
// `fib daddr . oif type` resolves `oif=vrf-mgmt` to the VRF stub route
// (`unicast`, not `local`), missing slave-owned local addresses like `fxp0`.
//
// Repo-wide skb-mark / fwmark / ct-mark census (docs/log/18786.md):
//   - RPM next-hop probe pins (pkg/config/types_system.go ProbeFwmarkBase,
//     pkg/routing/probe_pin.go, pkg/rpm/icmp.go SO_MARK): exact values
//     0x1000..0x1031 (bits 12 and 5..0; full-mask ip rules).
//   - Adjudicated transit barrier (pkg/nftables/transit_barrier.go
//     AdjudicatedTransitMark, userspace-dp/src/slowpath.rs TC clsact on
//     xpf-usp1 ingress): exact value 0x58465001 (bit 31 is 0; forward hook).
//   - Host-inbound screen flood aggregate meter set (netlink_hostinbound.go):
//     uses nftables.TypeMark only as a 32-bit key type for a constant-0 key;
//     never reads or writes skb->mark.
//   - Conntrack mark (`ct mark` / CtKeyMARK): zero uses in the repository.
//   - XFRM marks (`XFRMA_MARK` / swanctl `mark_*`): zero uses (IPsec uses if_id).
//   - PBR / route-leak ip rules (pkg/routing/rules.go): never emit fwmark.
//   - eBPF programs (bpf/): zero reads or writes of skb->mark.
//
// Bit 31 (0x80000000) is unused by every subsystem above and is OR'd into
// `meta mark` rather than overwriting it so any existing lower bits are
// preserved. No packet arriving from a wire interface can carry an skb mark,
// and the bit survives `vrf_local_xmit` to the input hook.
const Lo0VRFLocalMarkBit uint32 = 0x80000000

const (
	// lo0LogRatePerSec and lo0LogBurstPackets cap kernel nft_log printk/kmsg
	// emissions per logged lo0 filter term (#19482). Linux nft_log calls
	// nf_log_packet -> printk synchronously in NET_RX softirq without
	// net_ratelimit(), and `inet xpf_lo0` runs at hook input priority 0 ahead
	// of `xpf_hostinbound`, so an unthrottled lo0 `then log` / `then syslog`
	// term is remotely triggerable per packet into kmsg/journald. Emitting the
	// limit+log in a dedicated non-terminating rule ahead of the term's
	// unconditional counter/verdict rule(s) bounds softirq/journald load while
	// ensuring over-limit packets are still counted and enforced (a failing
	// nft limit stops evaluation of remaining expressions in the same rule and
	// would otherwise fail open).
	lo0LogRatePerSec   uint64 = 10
	lo0LogBurstPackets uint32 = 20
)

// buildLo0FilterNetlink queues the lo0 filter table (counters + chain + rules)
// into the plan, mirroring buildLo0FilterPayload. The caller has created the
// table + `input` chain (priority nftLo0FilterPriority, policy accept).
func buildLo0FilterNetlink(p *nlPlan, spec Lo0FilterSpec) {
	EmitZeroHopLimitLocalDrop(p, spec.NoIPv6RejectZeroHopLimit)
	// IPv4 is reassembled by the kernel at prerouting before packets reach
	// the input hook. Therefore the fragment offset/MF field that the lo0
	// input filter would inspect has already been cleared. Refuse the whole
	// candidate atomically rather than installing a filter whose authored
	// is-fragment term can never match (#13955).
	for _, term := range spec.V4Terms {
		if term.IsFragment {
			p.fail(fmt.Errorf("lo0 filter term %q: IPv4 is-fragment cannot be enforced after kernel defragmentation at the input hook (#13955)",
				term.Name))
			return
		}
	}
	// IPv6 is likewise defragmented before NF_INET_LOCAL_IN: xpf
	// unconditionally installs inet-table `ct state` expressions
	// (xpf_hostinbound, fences, xpf_input_barrier), which register
	// nf_defrag_ipv6 at NF_INET_PRE_ROUTING priority -400 and strip extension
	// header 44 from reassembled multi-fragment datagrams before xpf_lo0 input
	// priority 0. Presence-only `exthdr frag exists` would also spuriously
	// match offset-0 first/atomic fragments in violation of the #14631
	// trailing-only contract. Refuse the whole candidate atomically rather
	// than installing an ineffective or contract-violating rule (#19334).
	for _, term := range spec.V6Terms {
		if term.IsFragment {
			p.fail(fmt.Errorf("lo0 filter term %q: IPv6 is-fragment cannot be enforced after kernel nf_defrag_ipv6 reassembly at the input hook (#19334)",
				term.Name))
			return
		}
	}
	seen := map[string]bool{}
	declareCounters := func(terms []Lo0FilterTerm) {
		for _, t := range terms {
			if t.Count == "" {
				continue
			}
			cn := Lo0CounterName(t.Count)
			if !seen[cn] {
				seen[cn] = true
				p.counterObj(cn)
			}
		}
	}
	declareCounters(spec.V4Terms)
	declareCounters(spec.V6Terms)
	// #18728: the implicit-discard counters, after the authored ones (the
	// oracle's declaration order).
	if spec.ImplicitDiscardV4 {
		p.counterObj(Lo0ImplicitDiscardCounterName("inet"))
	}
	if spec.ImplicitDiscardV6 {
		p.counterObj(Lo0ImplicitDiscardCounterName("inet6"))
	}

	// #18729: ordered internal-traffic exemption (iif lo, cluster control link,
	// fabric — VRF-aware for slaves and #16861 NDISC) right after the #16841
	// zero-hop-limit drop and strictly BEFORE the first operator term.
	buildLo0InternalExemptNetlink(p, spec)
	if p.err != nil {
		return
	}

	for _, t := range spec.V4Terms {
		buildLo0TermNetlink(p, t, famV4)
	}
	if spec.ImplicitDiscardV4 || spec.ImplicitDiscardV6 {
		if err := config.ValidateLo0ImplicitDiscardExempt(spec.ImplicitDiscardExemptNetdevs,
			spec.ImplicitDiscardRequiredNetdevs); err != nil {
			p.fail(err)
			return
		}
	}
	if spec.ImplicitDiscardV4 {
		buildLo0ImplicitDiscardNetlink(p, famV4, "inet", spec.ImplicitDiscardExemptNetdevs)
	}
	for _, t := range spec.V6Terms {
		buildLo0TermNetlink(p, t, famV6)
	}
	if spec.ImplicitDiscardV6 {
		buildLo0ImplicitDiscardNetlink(p, famV6, "inet6", spec.ImplicitDiscardExemptNetdevs)
	}
	// #18786 + #18729: emit the IPv6 VRF-local output-hook mark rule whenever
	// an IPv6 lo0 filter (explicit or implicit-discard) is installed with VRF
	// masters, so locally generated IPv6 self-traffic inside a VRF carries
	// Lo0VRFLocalMarkBit ahead of both explicit deny-all and implicit discard.
	if (len(spec.V6Terms) > 0 || spec.ImplicitDiscardV6) && len(lo0VRFMasters(spec)) > 0 {
		buildLo0VRFLocalMarkOutputV6(p, lo0VRFMasters(spec))
	}
}

func lo0VRFMasters(spec Lo0FilterSpec) []string {
	if len(spec.InternalVRFMasters) > 0 {
		return spec.InternalVRFMasters
	}
	return spec.ImplicitDiscardVRFMasters
}

// lo0ClusterExemptNetdevs returns the non-loopback (cluster control/fabric)
// entries of exempt in deterministic order. Loopback ("lo") is never enslaved
// to a VRF, so only non-"lo" entries need the VRF-slave `meta sdifname` leg.
func lo0ClusterExemptNetdevs(exempt []string) []string {
	var out []string
	for _, n := range exempt {
		if n != "lo" {
			out = append(out, n)
		}
	}
	return out
}

// buildLo0InternalExemptNetlink queues the #18729/#18786 ordered internal- and
// VRF-local self-traffic exemptions ahead of all operator lo0 terms (mirroring
// buildLo0FilterPayload in pkg/daemon/daemon_nft.go):
//
//  1. `iifname { lo, <control>, <fabric> } accept` — admits local loopback
//     IPC (gRPC/REST/FRR), non-VRF cluster links, and #16861 IPv6 NDISC on
//     VRF-enslaved cluster links (which arrive with the slave as iifname and
//     sdif 0).
//  2. When cluster links exist: `iifname {VRF masters} meta sdifname {
//     <control>, <fabric> } accept` (or `meta sdifname { ... } accept` if no
//     VRF masters are specified) — admits IPv4/IPv6 traffic arriving on
//     VRF-enslaved control/fabric links while leaving co-slaved fxp0 subject
//     to all operator lo0 terms.
//  3. When a V4 lo0 filter is active and VRF masters exist: `meta nfproto ipv4
//     iifname {VRF masters} meta sdifname {VRF masters} accept` (IPv4 VRF-local
//     self-traffic, ahead of explicit deny-all and implicit discard).
//  4. When a V6 lo0 filter is active and VRF masters exist: `meta nfproto ipv6
//     iifname {VRF masters} meta mark & 0x80000000 == 0x80000000 accept` (IPv6
//     VRF-local self-traffic marked in `chain output`, ahead of explicit
//     deny-all and implicit discard).
//
// Fails the plan closed if the exemption fails
// config.ValidateLo0ImplicitDiscardExempt. All built-in exemption rules are
// excluded from p.operatorRules() so an accept-only shell never masks a
// match-nothing zero-rule operator render (#6529/#18746).
func buildLo0InternalExemptNetlink(p *nlPlan, spec Lo0FilterSpec) {
	vrfMasters := lo0VRFMasters(spec)
	if len(spec.InternalExemptNetdevs) > 0 || len(spec.InternalRequiredNetdevs) > 0 {
		if err := config.ValidateLo0ImplicitDiscardExempt(spec.InternalExemptNetdevs, spec.InternalRequiredNetdevs); err != nil {
			p.fail(err)
			return
		}
		if len(spec.InternalExemptNetdevs) == 0 {
			p.fail(fmt.Errorf("lo0 internal exemption: empty iifname exemption list"))
			return
		}
		before := len(p.rules)
		a := p.rule()
		a.iifname(spec.InternalExemptNetdevs)
		a.emit(verdictAccept()...)
		if len(p.rules) > before {
			p.internalExemptRules++
		}
		if clusterDevs := lo0ClusterExemptNetdevs(spec.InternalExemptNetdevs); len(clusterDevs) > 0 {
			before = len(p.rules)
			b := p.rule()
			if len(spec.InternalVRFMasters) > 0 {
				b.iifname(spec.InternalVRFMasters)
			}
			b.sdifname(clusterDevs)
			b.emit(verdictAccept()...)
			if len(p.rules) > before {
				p.internalExemptRules++
			}
		}
	}
	if len(vrfMasters) > 0 {
		if len(spec.V4Terms) > 0 || spec.ImplicitDiscardV4 {
			before := len(p.rules)
			buildLo0VRFLocalAccept(p, famV4, vrfMasters)
			if len(p.rules) > before {
				p.internalExemptRules++
			}
		}
		if len(spec.V6Terms) > 0 || spec.ImplicitDiscardV6 {
			before := len(p.rules)
			buildLo0VRFLocalAcceptV6(p, vrfMasters)
			if len(p.rules) > before {
				p.internalExemptRules++
			}
		}
	}
}

// buildLo0VRFLocalAccept queues `meta nfproto ipv4 iifname {VRF masters} meta
// sdifname {VRF masters} accept` ahead of all operator lo0 terms (#18728,
// #18729), mirroring the oracle's lo0VRFLocalAcceptRule: IPv4 traffic the box
// generates inside a VRF loops through the VRF master, and the input hook
// then reports the MASTER as both iifname and sdifname (measured in a netns:
// `ping -I vrf-mgmt <own fxp0 address>` matches iifname "vrf-mgmt" and
// sdifname "vrf-mgmt"; sdif is not 0). It is the VRF analogue of `lo`. The
// sdifname guard is load-bearing: a packet RECEIVED on a VRF slave (fxp0 in
// vrf-mgmt) shows the same master as iifname but carries the SLAVE as
// sdifname, and stays subject to all operator terms and the implicit discard.
// IPv6 uses the sibling output-hook mark discriminator
// (buildLo0VRFLocalAcceptV6 / buildLo0VRFLocalMarkOutputV6, #18786) because
// IPv6 VRF-local traffic carries the address-owning slave as sdifname.
// Invariant: only a frame transmitted INTO the VRF device (local transmit, a
// raw AF_PACKET send on the master, a tc/XDP redirect to it, a VRF as a bridge
// port) shows iif = sdif = the master; xpf builds none but the first, and the
// helper reinjects through a TUN.
func buildLo0VRFLocalAccept(p *nlPlan, f nlFamily, masters []string) {
	if len(masters) == 0 {
		return
	}
	a := p.rule()
	a.needNfproto(f)
	a.iifname(masters)
	a.sdifname(masters)
	a.emit(verdictAccept()...)
}

// buildLo0VRFLocalAcceptV6 queues `meta nfproto ipv6 iifname {VRF masters} meta
// mark & 0x80000000 == 0x80000000 accept` ahead of all operator lo0 terms,
// mirroring lo0VRFLocalAcceptV6Rule (#18786, #18729). Unlike IPv4, IPv6
// VRF-local traffic reaches the input hook with the address-owning slave as
// sdifname, indistinguishable by interface selectors from an own-source spoofed
// packet arriving on that slave. The reserved mark bit set by
// buildLo0VRFLocalMarkOutputV6 in the output hook survives vrf_local_xmit and
// cannot arrive from the wire, so only locally generated traffic matches here.
func buildLo0VRFLocalAcceptV6(p *nlPlan, masters []string) {
	if len(masters) == 0 {
		return
	}
	a := p.rule()
	a.needNfproto(famV6)
	a.iifname(masters)
	a.mark(Lo0VRFLocalMarkBit, Lo0VRFLocalMarkBit)
	a.emit(verdictAccept()...)
}

// buildLo0VRFLocalMarkOutputV6 declares the `output` chain in `inet xpf_lo0`
// and marks unmarked locally generated IPv6 packets exiting any configured VRF
// master with Lo0VRFLocalMarkBit (`meta nfproto ipv6 oifname {VRF masters}
// meta mark 0x00000000 meta mark set 0x80000000`), mirroring
// lo0VRFLocalMarkOutputV6Rule (#18786). Uses type filter (never type route) so
// setting the mark does not trigger a reroute lookup, and requires `meta mark
// 0x00000000` so pre-marked sockets (e.g. RPM next-hop probe pins with
// SO_MARK 0x1000..0x1031 and exact-match `0xffffffff` ip rules) are never
// mutated on `vrf_process_v6_outbound`. Excluded from p.operatorRules() as a
// built-in exemption rule.
func buildLo0VRFLocalMarkOutputV6(p *nlPlan, masters []string) {
	if len(masters) == 0 {
		return
	}
	outChain := p.outputChain("output", lo0FilterPriority)
	p.inChain(outChain, func() {
		before := len(p.rules)
		a := p.rule()
		a.needNfproto(famV6)
		a.oifname(masters)
		a.markSetIfZero(Lo0VRFLocalMarkBit)
		a.emit()
		if len(p.rules) > before {
			p.internalExemptRules++
		}
	})
}

// buildLo0ImplicitDiscardNetlink queues the Junos implicit final discard for
// one family's lo0 filter (#18728), mirroring lo0ImplicitDiscardRule in the
// oracle: `meta nfproto <f> iifname != { X } meta sdifname != { X } counter
// name "<n>" drop`. It follows that family's authored rules, so only a packet
// no authored term terminated reaches it. The nfproto guard keeps it to its
// own family (the chain is inet).
//
// The exemption is matched on BOTH iifname and sdifname. For an l3mdev
// (VRF) slave the input hook's iifname is the VRF MASTER, and the slave is
// only visible as sdifname; xpfd enslaves fxp/em/fab to vrf-mgmt, so an
// iifname-only exemption never matched the control link or the fabric and
// the implicit drop cut them (#18728 loss incident). sdifname is empty for
// non-VRF ingress, so the second compare is a no-op there. The iifname leg
// still matters for VRF slaves: IPv6 neighbor discovery on a slave reaches
// the input hook with the SLAVE as iifname and sdif 0 (the VRF code keeps
// the ingress device for NDISC), so only `iifname != X` exempts the control
// link's and fabric's ND. The VRF master is
// deliberately NOT exempted: fxp0 is a slave of the same VRF and must stay
// subject to the drop. A nil/empty list, an empty name, or a missing required
// role netdev refuses the plan (checked by the caller).
func buildLo0ImplicitDiscardNetlink(p *nlPlan, f nlFamily, family string, exempt []string) {
	if len(exempt) == 0 {
		p.fail(fmt.Errorf("lo0 implicit discard (%s): empty iifname exemption (refusing an unscoped drop that would include loopback)", family))
		return
	}
	a := p.rule()
	a.needNfproto(f)
	a.iifnameExcept(exempt)
	a.sdifnameExcept(exempt)
	a.counterRef(Lo0ImplicitDiscardCounterName(family))
	a.emit(verdictDrop()...)
}

// buildLo0TermNetlink lowers one filter term to 0..3 kernel rules, mirroring
// nftRulesFromTerm (including the #19482 dedicated rate-limited non-terminating
// log rule when `then log` / `then syslog` is configured).
func buildLo0TermNetlink(p *nlPlan, t Lo0FilterTerm, f nlFamily) {
	// #9875/#11896/#14132: a `from` leaf the dataplane does not enforce
	// (term.UnknownFrom, #3307, or term.ValuelessFrom, #8480), conflicting
	// terminal actions (#11896), or ANY unresolved prefix-list reference
	// (except #11451, positive #14132), carried here as
	// FromUnrepresentable by toNftLo0Term. This preflight runs FIRST,
	// ahead of address elimination: a marked match-nothing term still
	// refuses the whole plan, matching the Rust snapshot rejection so the
	// two dataplanes cannot install different policy. A conflict's
	// conservative Action="discard" is not installed as a fresh drop; an
	// unenforced match is not silently widened. Fail the whole plan
	// CLOSED (refuse-all, NOT term-skip: skipping would let traffic fall
	// through to later terms and implicit accept, while a per-term drop
	// cannot be scoped to unknown constraints). The install aborts and
	// prior ruleset stands.
	if t.FromUnrepresentable {
		p.fail(fmt.Errorf("lo0 filter term %q: unrepresentable from leaf or conflicting terminal actions", t.Name))
		return
	}
	// Resolve the address predicates first: a positive scope that resolves to no
	// prefix of this family is a Junos match-nothing term (skip entirely).
	// #6512: a malformed token in either direction fails the plan CLOSED. Never
	// install a rule built from a narrowed (or, on an except list, widened)
	// subset of what the operator authored.
	srcAddrs, srcSkip, srcErr := lo0AddrScope(f, t.SrcAddrs, t.SrcExcept, t.SrcConstrained)
	if srcErr != nil {
		p.fail(fmt.Errorf("lo0 filter term %q source-address (except=%t): %w", t.Name, t.SrcExcept, srcErr))
		return
	}
	if srcSkip {
		return
	}
	dstAddrs, dstSkip, dstErr := lo0AddrScope(f, t.DstAddrs, t.DstExcept, t.DstConstrained)
	if dstErr != nil {
		p.fail(fmt.Errorf("lo0 filter term %q destination-address (except=%t): %w", t.Name, t.DstExcept, dstErr))
		return
	}
	if dstSkip {
		return
	}

	// #6806: an `icmp-type` / `icmp-code` token the compiler could not resolve to
	// a byte is recorded on config.FirewallFilterTerm.UnknownICMPTypes /
	// UnknownICMPCodes and carried here as these markers. Unlike an unresolvable
	// protocol or address the raw token does NOT reach this builder — ICMPTypes /
	// ICMPCodes carry only the RESOLVED bytes — so the marker is the only way the
	// mirror can see it, exactly like the #6463 AddressUnrepresentable channel.
	//
	// Without it, an all-unresolvable list left the resolved slice empty, the
	// `len(t.ICMPTypes) > 0` guard in applyMatches emitted no predicate, and the
	// term matched EVERY ICMP type in its scope. The userspace mirror sets the
	// identically-named ICMPTypeUnrepresentable / ICMPCodeUnrepresentable
	// (pkg/dataplane/userspace/filters.go) and the Rust filter compiler fails the
	// whole snapshot closed, so failing the plan here is what keeps the two
	// dataplanes from enforcing different policy on the same config (#3406).
	if t.ICMPTypeUnrepresentable || t.ICMPCodeUnrepresentable {
		p.fail(fmt.Errorf("lo0 filter term %q: unrepresentable icmp-type/icmp-code "+
			"(type_unrepresentable=%t code_unrepresentable=%t)",
			t.Name, t.ICMPTypeUnrepresentable, t.ICMPCodeUnrepresentable))
		return
	}

	// applyMatches appends every match predicate (in oracle order) to a rule
	// assembler; it does NOT append the tcp-flags predicate when fail-closed.
	tcpFailClosed := false
	if len(t.TCPFlags) > 0 {
		if _, _, _, err := config.ParseTCPFlagsExpression(t.TCPFlags); err != nil {
			slog.Warn("lo0 netlink mirror: unrepresentable tcp-flags expression, failing term CLOSED (drop) to match userspace",
				"term", t.Name, "tcp_flags", strings.Join(t.TCPFlags, " "), "error", err)
			tcpFailClosed = true
		}
	}
	// #6804/#16849: fail-closed for an unrepresentable flexible-match-range.
	// A FlexMatchValid failure already refused the whole plan above via
	// FromUnrepresentable (#16849); this arm covers the remaining causes
	// (multi-range, UnknownFlexMatch, bad match-start/width) and emits NO
	// RULE for the term — the kernel equivalent of match-nothing.
	//
	// A drop would be wrong here in a way it is not for tcp-flags: a tcp-flags
	// constraint only ever matches TCP, so #5512 can scope its drop with
	// `meta l4proto 6`. A flexible-match-range has no such natural narrowing, so
	// a term whose ONLY predicate was the flex-match would render a bare `drop`
	// and deny ALL host-inbound traffic — turning a fail-open into a lockout.
	if t.FlexMatchUnrepresentable || (t.FlexMatch != nil && !flexMatchRepresentable(*t.FlexMatch)) {
		slog.Warn("lo0 netlink mirror: unrepresentable flexible-match-range; the "+
			"term matches NOTHING so its narrowing is never silently dropped", "term", t.Name)
		return
	}
	// addPorts resolves one port-token list and appends its transport-port match.
	// An unrepresentable token FAILS the plan CLOSED (a.p.fail), exactly as the
	// nft oracle does: the oracle emits the raw token and `nft -f -` REJECTS it,
	// retaining the prior ruleset — so the netlink build must abort the install
	// rather than DROP the predicate and widen a port-constrained rule to
	// match-all (the #6405 fail-open).
	addPorts := func(a *ruleAsm, tokens []string, dir string, except bool) {
		ports, err := parsePortTokens(tokens)
		if err != nil {
			a.p.fail(fmt.Errorf("lo0 filter term %q %s (except=%t): %w", t.Name, dir, except, err))
			return
		}
		if len(ports) > 0 {
			a.thPort(dir, ports, except)
		}
	}
	applyMatches := func(a *ruleAsm) {
		// #18747: family inet and family inet6 lo0 filters share one `inet
		// xpf_lo0` input chain, so every authored rule establishes its family's
		// nfproto first. Subsequent L3/ICMP/DSCP/frag helpers call
		// needNfproto(f), which deduplicates against this guard so only one
		// meta nfproto expression is emitted.
		a.needNfproto(f)
		if len(srcAddrs) > 0 {
			a.saddr(f, srcAddrs, t.SrcExcept)
		}
		if len(dstAddrs) > 0 {
			a.daddr(f, dstAddrs, t.DstExcept)
		}
		if len(t.Protocols) > 0 {
			// #6806: an unresolvable protocol token fails the plan CLOSED, the
			// same posture as ports (#6405), DSCP (#6405) and addresses (#6512)
			// immediately around it. Dropping the predicate widened the term.
			protos, err := lo0Protocols(t.Protocols)
			if err != nil {
				a.p.fail(fmt.Errorf("lo0 filter term %q protocol: %w", t.Name, err))
			} else if len(protos) > 0 {
				a.l4protoSet(protos)
			}
		} else if Lo0NeedsPortProtocolFallback(
			len(t.Protocols) > 0,
			len(t.ICMPTypes) > 0 || len(t.ICMPCodes) > 0,
			Lo0TermComparesPort(t.SourcePorts, t.DestinationPorts, t.SourcePortsExcept, t.DestPortsExcept),
		) {
			// #9953: this term compares a transport PORT but names no protocol, so
			// without a guard the two bytes it reads come out of whatever header
			// follows the IP header — including SCTP, GRE and ICMP, which reach
			// this chain by the ordinary host-bound path. See
			// lo0_port_fallback_9953.go for why that set is not hypothetical.
			//
			// Emitted BEFORE addPorts below so the protocol comparison short-circuits
			// ahead of the payload load, which is both correct and the order the nft
			// text oracle produces.
			a.l4protoSet(Lo0PortFallbackProtocols())
		}
		addPorts(a, t.SourcePorts, "sport", false)
		addPorts(a, t.DestinationPorts, "dport", false)
		addPorts(a, t.SourcePortsExcept, "sport", true)
		addPorts(a, t.DestPortsExcept, "dport", true)
		if len(t.DSCPs) > 0 {
			// DSCP mirrors the port path: nftDSCPValue emits the raw token on an
			// unresolvable name (nft then rejects -> fail closed), so dropping the
			// predicate here would widen the match. Fail the plan closed instead.
			dscps, err := lo0DSCPs(t.DSCPs)
			if err != nil {
				a.p.fail(fmt.Errorf("lo0 filter term %q dscp: %w", t.Name, err))
			} else if len(dscps) > 0 {
				a.dscp(f, dscps)
			}
		}
		if len(t.ICMPTypes) > 0 {
			a.icmpType(f, intsToU8(t.ICMPTypes))
		}
		if len(t.ICMPCodes) > 0 {
			a.icmpCode(f, intsToU8(t.ICMPCodes))
		}
		if !tcpFailClosed && len(t.TCPFlags) > 0 {
			if required, forbidden, ok, _ := config.ParseTCPFlagsExpression(t.TCPFlags); ok {
				a.tcpFlags(required, forbidden)
			}
		}
		if t.IsFragment {
			if f.v6 {
				a.exthdrFragV6()
			} else {
				a.fragV4()
			}
		}
		// #6804: emit the flexible-match-range narrowing. Skipped when failing
		// closed, exactly like tcp-flags — the drop below covers the term.
		if !tcpFailClosed && t.FlexMatch != nil {
			a.flexMatch(*t.FlexMatch)
		}
	}
	// #19482: emit `then log` / `then syslog` as a dedicated non-terminating
	// rate-limited rule strictly ahead of the term's unconditional
	// counter/verdict rule(s). Never place `expr.Limit` inline ahead of
	// counter/verdict in the same rule: when `limit` fails, nft stops
	// evaluating the remaining expressions in that rule, which would skip
	// accounting and fail open on over-limit packets.
	emitLogRule := func(extraMatch func(*ruleAsm)) {
		if !t.Log {
			return
		}
		al := p.rule()
		applyMatches(al)
		if extraMatch != nil {
			extraMatch(al)
		}
		al.limitRatePktsPerSec(lo0LogRatePerSec, lo0LogBurstPackets)
		al.logPrefix(nftLo0LogPrefix(t.Name))
		al.emit()
	}
	applyCount := func(a *ruleAsm) {
		if t.Count != "" {
			a.counterRef(Lo0CounterName(t.Count))
		}
	}

	// #5512: fail-closed override for an unrepresentable tcp-flags expression —
	// a TCP-scoped drop instead of the term's widened verdict.
	if tcpFailClosed {
		emitLogRule(func(a *ruleAsm) { a.needL4proto(protoTCP) })
		a := p.rule()
		applyMatches(a)
		a.needL4proto(protoTCP) // literal `meta l4proto 6` guard
		applyCount(a)
		a.emit(verdictDrop()...)
		return
	}

	// Fall-through (#14632): ONLY an authored `then next term` (NextTerm set,
	// no terminating action, no routing-instance) applies its honored
	// modifiers and continues. Emit non-terminating rule(s) (no verdict) only
	// when there is a modifier to honor; otherwise emit no rule. A
	// modifier-only term (empty action, no authored bit) terminates below as
	// the implicit accept verdict — Junos nonterminating actions carry an
	// implicit accept.
	if t.NextTerm && t.Action == "" && t.RoutingInstance == "" {
		if !t.Log && t.Count == "" {
			return
		}
		emitLogRule(nil)
		if t.Count != "" {
			a := p.rule()
			applyMatches(a)
			applyCount(a)
			a.emit()
		}
		return
	}

	// reject (#3445 H10): a TCP RST plus a family-agnostic ICMP/ICMPv6
	// admin-prohibited reply — two mutually-exclusive rules.
	//
	// #9072: emit only the rules the term's PROTOCOL can actually reach.
	//
	// `applyMatches` latches `l4Val` from the term's own protocol, so
	// `needL4proto(protoTCP)` on a non-TCP term saw `l4Val != 6` and appended a
	// SECOND, contradictory `meta l4proto` compare — `l4proto==11 &&
	// l4proto==06`. Dead by construction, and operator-visible in
	// `nft list ruleset`, where a self-contradictory rule invites misdiagnosis.
	//
	// ENFORCEMENT WAS NEVER AFFECTED and this does not claim otherwise: the
	// icmpx rule always carried the correct family-agnostic reject for the
	// specified protocols in every case, including the mixed `[tcp udp]` one.
	// The change is which rules are EMITTED, never which packets are rejected —
	// asserted by the cells rather than argued here.
	if t.Action == "reject" {
		tcpReachable, tcpOnly := lo0RejectTCPReach(t)

		// One shared per-term rate-limited log rule ahead of the reject leg(s),
		// so a mixed TCP+UDP flood shares one log budget and every over-limit
		// packet still reaches its unconditional counter + reject rule (#19482).
		emitLogRule(nil)

		// The TCP-RST rule is reachable only if TCP is among the term's
		// protocols (or the term names none, matching every protocol).
		if tcpReachable {
			a1 := p.rule()
			applyMatches(a1)
			a1.needL4proto(protoTCP)
			applyCount(a1)
			a1.emit(rejectTCPReset()...)
		}

		// The icmpx rule is DEAD for a TCP-ONLY term: the rule above already
		// matches every packet this one could, and rejects it. Symmetric with
		// the arm above rather than an afterthought — the table in #9072 shows
		// the dead rule moving between r00 and r01 depending on the protocol,
		// so fixing one end only would leave the other.
		if !tcpOnly {
			a2 := p.rule()
			applyMatches(a2)
			applyCount(a2)
			a2.emit(rejectICMPXAdminProhibited()...)
		}
		return
	}

	// Terminating verdict (mirrors the Rust compiler's action mapping).
	var verdict []expr.Any
	switch t.Action {
	case "discard":
		verdict = verdictDrop()
	case "accept", "":
		verdict = verdictAccept()
	default:
		slog.Warn("lo0 netlink mirror: unknown terminating action, failing closed to drop",
			"term", t.Name, "action", t.Action)
		verdict = verdictDrop()
	}
	emitLogRule(nil)
	a := p.rule()
	applyMatches(a)
	applyCount(a)
	a.emit(verdict...)
}

// lo0AddrScope mirrors nftFamilyAddrs + nftAddrPredicate's family-filter and
// match-nothing decision. It returns the family-filtered address list to feed
// the address match, skip==true when the term matches nothing (a positive scope
// constrained to no prefix of this family) — the caller drops the rule — and a
// non-nil error when any token was MALFORMED, which fails the plan closed.
func lo0AddrScope(f nlFamily, addrs []string, except, constrained bool) (out []string, skip bool, err error) {
	if !constrained {
		return nil, false, nil
	}
	fam, err := filterFamilyAddrs(f, addrs)
	if err != nil {
		return nil, false, err
	}
	if familyAddrsIncludeAny(f, addrs) {
		if except {
			// Excluding the whole family leaves no matching address.
			return nil, true, nil
		}
		// A positive match on the whole family needs no predicate.
		return nil, false, nil
	}
	if len(fam) == 0 {
		if except {
			// Empty except set -> match ALL -> no predicate.
			return nil, false, nil
		}
		// Empty positive set -> match NOTHING -> skip the rule.
		return nil, true, nil
	}
	return fam, false, nil
}

// familyAddrsIncludeAny reports whether a valid address token denotes the
// entire requested family. filterFamilyAddrs has already rejected malformed
// tokens before this helper is called.
func familyAddrsIncludeAny(f nlFamily, addrs []string) bool {
	for _, a := range addrs {
		if a == "any" {
			return true
		}
		if pfx, err := netip.ParsePrefix(a); err == nil && pfx.Addr().Is6() == f.v6 {
			if pfx.Bits() == 0 {
				return true
			}
		}
	}
	return false
}

// filterFamilyAddrs keeps only this family's literals, dropping empty/"any" and
// WRONG-FAMILY tokens and canonicalizing each. A MALFORMED token — one that is
// neither a valid address nor a valid prefix — returns an error so the caller
// FAILS THE PLAN CLOSED (#6512).
//
// Dropping a malformed token per-token and installing the surviving subset is
// the fail-open this closes. It is wrong in BOTH directions and the direction
// depends on data the lowering cannot see:
//
//   - a POSITIVE list narrows — a `discard`/`reject` term then enforces a
//     smaller address set than the operator wrote, and a host in the dropped
//     range is accepted by fall-through;
//   - an EXCEPT list WIDENS, and if every token is malformed the list empties
//     and lo0AddrScope's empty-except arm drops the predicate entirely, so the
//     direction becomes UNCONSTRAINED and the rule matches every address. That
//     is the "empty means match everything" shape, so skipping a bad entry can
//     never be the fix here.
//
// Failing closed instead is the same posture parsePortTokens / lo0DSCPs take in
// this file for an unrepresentable port / DSCP token (#6405), and it is what
// the exec-`nft` oracle does for those: emit the raw token, `nft -f -` rejects
// the whole ruleset, the prior ruleset is retained. nftFamilyAddrs in
// pkg/daemon/daemon_nft.go now keeps a malformed address token verbatim for the
// same reason, so the two builders still agree.
//
// Fail-closed here does NOT mean fail-to-boot (#1960). The install error makes
// applyLo0Filter warn and, with no real filter loaded, install the cold-boot
// fail-closed fence — which admits the mandatory L3 / return traffic and never
// touches a lifeline interface — and the boot apply logs and discards the
// error. A config that used to load still loads; it just does not get a kernel
// filter that differs from what the operator wrote.
//
// Malformedness is detected HERE rather than read off the #6463
// AddressUnrepresentable marker because that marker is derived from
// term.UnknownAddresses, which records only malformed LITERAL `from
// source-address` / `destination-address` tokens. A malformed entry inside a
// referenced `policy-options prefix-list` reaches this builder through
// ResolveFilterPrefixListAddrs with the marker unset — and, unlike a bad
// literal, it is not rejected by the strict commit gate either (see
// validateFirewallPrefixListReferencesStrict, which validates the reference,
// not the entries). Detecting the token itself covers both provenances.
func filterFamilyAddrs(f nlFamily, addrs []string) ([]string, error) {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if a == "" || a == "any" {
			continue
		}
		if pfx, err := netip.ParsePrefix(a); err == nil {
			if pfx.Addr().Is6() == f.v6 {
				out = append(out, pfx.String())
			}
			continue
		}
		if ip, err := netip.ParseAddr(a); err == nil {
			if ip.Is6() == f.v6 {
				out = append(out, ip.String())
			}
			continue
		}
		return nil, fmt.Errorf("malformed address %q (neither an IP nor a CIDR prefix)", a)
	}
	return out, nil
}

// lo0RejectTCPReach reports, for a reject term, whether the TCP-RST rule is
// REACHABLE and whether the term is TCP-ONLY (#9072).
//
// A term naming no protocol matches every protocol, so TCP is reachable and the
// term is not TCP-only — that is the pre-#9072 shape and both rules are emitted,
// unchanged.
//
// An UNRESOLVABLE protocol token is deliberately treated as "reachable, not
// TCP-only", i.e. emit both rules exactly as before. `applyMatches` fails the
// plan CLOSED on that token (#6806), so the rules are never installed; deciding
// emission on a set this function could not resolve would be reasoning from a
// value the caller is about to reject anyway, and the failure must come from
// there rather than from a silently narrower ruleset here.
func lo0RejectTCPReach(t Lo0FilterTerm) (tcpReachable, tcpOnly bool) {
	if len(t.Protocols) == 0 {
		return true, false
	}
	protos, err := lo0Protocols(t.Protocols)
	// The `len(protos) == 0` arm is DEFENSIVE and unreachable today:
	// lo0Protocols returns one entry per token or a non-nil error, and
	// len(t.Protocols) > 0 is already established above. It is kept so a future
	// lo0Protocols that can legitimately resolve to nothing degrades to the
	// pre-#9072 both-rules shape rather than silently narrowing the ruleset —
	// and it is labelled rather than left to look load-bearing, because a
	// mutant that flips it SURVIVES and that survival is correct.
	if err != nil || len(protos) == 0 {
		return true, false
	}
	hasTCP := false
	other := false
	for _, pr := range protos {
		if pr == protoTCP {
			hasTCP = true
		} else {
			other = true
		}
	}
	return hasTCP, hasTCP && !other
}

// lo0Protocols mirrors the #3436 numeric protocol lowering: resolve each Junos
// protocol token through appid.ProtocolNumber.
//
// #6801-sibling / #6806: an unresolvable token returns a non-nil error so the
// caller FAILS THE PLAN CLOSED, exactly like lo0DSCPs and parsePortTokens.
// It used to be DROPPED with a warning, which is the fail-open this closes:
//
//   - ALL tokens unresolvable -> the resolved slice is empty -> the caller's
//     `len(protos) > 0` guard emits NO l4proto predicate at all, so a term
//     written to admit one protocol admits EVERY protocol in its scope.
//   - SOME tokens unresolvable -> the rule is built from a NARROWED subset of
//     what the operator authored, which is wrong in the other direction for a
//     discard/reject term (traffic on the dropped protocol is no longer denied
//     and falls through).
//
// A token outside the SSOT cannot reach a committed config — the strict gate
// (validateFilterMatchValuesStrict) rejects it — but it reaches here from the
// tolerant load / peer-sync / mixed-version paths (#1960), which is exactly
// where the two dataplanes must not diverge: the userspace mirror hands the
// RAW token to the Rust filter compiler, which rejects the whole snapshot and
// keeps its last-good policy (pkg/dataplane/userspace/filters.go). Silently
// widening the kernel term while userspace refuses the same filter is the
// mode-dependent fail-open this issue is about.
func lo0Protocols(tokens []string) ([]uint8, error) {
	out := make([]uint8, 0, len(tokens))
	for _, tok := range tokens {
		n, ok := appid.ProtocolNumber(tok)
		if !ok {
			return nil, fmt.Errorf("unresolvable protocol %q", tok)
		}
		out = append(out, n)
	}
	return out, nil
}

// lo0DSCPs mirrors nftDSCPValue: resolve each DSCP token to a numeric codepoint
// via the shared dataplane.DSCPValues SSOT, or a bare numeric 0..63. An
// unresolvable token returns a non-nil error so the caller FAILS CLOSED — the
// oracle's nftDSCPValue emits the raw token, which `nft -f -` then rejects
// (prior ruleset retained), so silently dropping the predicate here would widen
// the match (a fail-open, the same class as the #6405 port bug).
func lo0DSCPs(tokens []string) ([]uint8, error) {
	out := make([]uint8, 0, len(tokens))
	for _, tok := range tokens {
		key := strings.ToLower(strings.TrimSpace(tok))
		if v, ok := dataplane.DSCPValues[key]; ok {
			out = append(out, v)
			continue
		}
		if v, err := strconv.Atoi(key); err == nil && v >= 0 && v <= 63 {
			out = append(out, uint8(v))
			continue
		}
		return nil, fmt.Errorf("unrepresentable dscp token %q (fail closed to match the nft oracle, which rejects it)", tok)
	}
	return out, nil
}

// parsePortTokens resolves lo0 filter port tokens ("22", "ssh", "1024-2048")
// into numeric [lo,hi] ranges via config.ResolveFilterPortRange — the SAME SSOT
// the compile path and the kernel filter-based-forwarding mirror use, and the
// same numeric resolution nft applies to the raw token the oracle emits (a
// /etc/services-style name like `ssh` -> 22).
//
// A token that cannot be represented numerically (an unknown service name, a
// malformed range) returns a non-nil error so the caller FAILS CLOSED: the
// oracle emits the raw token and `nft -f -` REJECTS it, so the prior ruleset is
// retained. The netlink build MUST likewise abort the install rather than DROP
// the whole port predicate and widen a port-constrained rule to match ALL ports
// (the #6405 host-inbound fail-open). An empty token list yields no predicate.
func parsePortTokens(tokens []string) ([]nlPort, error) {
	if len(tokens) == 0 {
		return nil, nil
	}
	out := make([]nlPort, 0, len(tokens))
	for _, tok := range tokens {
		lo, hi, ok := config.ResolveFilterPortRange(strings.TrimSpace(tok))
		if !ok {
			return nil, fmt.Errorf("unrepresentable port token %q (fail closed to match the nft oracle, which rejects it)", tok)
		}
		out = append(out, nlPort{lo: lo, hi: hi})
	}
	return out, nil
}

// nftLo0LogPrefix mirrors nftLo0LogPrefix in the oracle: `xpf-lo0 <term>: `,
// quote/backslash stripped, bounded to 64 bytes.
func nftLo0LogPrefix(term string) string {
	const maxLen = 64
	safe := strings.NewReplacer(`"`, "", `\`, "").Replace(term)
	p := "xpf-lo0 " + safe + ": "
	if len(p) > maxLen {
		p = p[:maxLen]
	}
	return p
}

// intsToU8 narrows resolved ICMP type/code values to the bytes nftables
// matches on.
//
// #8597 K54, REFUTED — recorded here so the next reader does not add the guard
// that is not needed. The finding was that `uint8(v)` truncates silently, so a
// configured icmp-type of 999 would match type 231 instead of being rejected.
// It does not, and the reason is WHERE the bound lives.
//
// The only callers are the two icmpType/icmpCode sites above, whose values come
// from FilterTerm.ICMPTypes / .ICMPCodes. Those slices are populated solely by
// resolveICMPTypeToken / resolveICMPCodeToken (pkg/config/filter_match_resolve.go),
// which accept a numeric token only when `n >= 0 && n <= 255` and otherwise
// return ok=false, sending the token to UnknownICMPTypes / UnknownICMPCodes
// instead (#3205/#6806). An out-of-range value can therefore never enter the
// int slices this function reads.
//
// The load-bearing detail is that this bound is in the COMPILER, not in
// setSchema. A schema `validator` gates only the strict commit path:
// Store.Load and Store.SyncApply compile through compileTreeLenient, which
// downgrades a typed-leaf violation to a warning (#1319), so a schema range is
// not an invariant a downstream consumer may rely on. This one runs on every
// ingress path, strict and tolerant alike. Measured: a tree carrying
// `from icmp-type 999` compiled leniently yields ICMPTypes=[] and
// UnknownICMPTypes=[999].
//
// Contrast #8597 K51 (pkg/dhcp/dhcpv6.go, pdHintPrefixLength), which was the
// same shape but REAL precisely because its only bound was a schema validator.
// If a future change resolves ICMP tokens without that 0..255 check — or adds a
// third caller reading ints from somewhere else — this conversion becomes
// unsound and the guard belongs at that new source, not here.
func intsToU8(vals []int) []uint8 {
	out := make([]uint8, 0, len(vals))
	for _, v := range vals {
		out = append(out, uint8(v))
	}
	return out
}
