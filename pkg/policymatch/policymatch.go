// Package policymatch is the single operator-side security-policy simulator
// shared by the REST `match-policies` handler, the gRPC `MatchPolicies` RPC,
// and the CLI `show security match-policies` command.
//
// Before #3042 each of those three surfaces carried its own hand-written
// shadow matcher, and all three diverged from the runtime policy evaluator in
// userspace-dp/src/policy.rs in ways that made the diagnostic return the
// OPPOSITE of what the dataplane actually does:
//
//   - they looped only cfg.Security.Policies (the zone-pair sets) and never
//     consulted cfg.Security.GlobalPolicies, so a flow admitted/denied by a
//     `policy global` rule was reported as the default action;
//   - they hard-coded "deny (default)" on a miss even when
//     `default-policy permit-all` was active;
//   - their address matcher handled only `any` plus address-book names/sets —
//     no literal CIDRs, no `any-ipv4`/`any-ipv6`, no source/destination
//     `*-address-excluded` exclusion flags, and no dynamic-address feed
//     overlay;
//   - their application matcher read only cfg.Applications.Applications, so a
//     predefined Junos application (junos-http, ...) never matched, only one
//     application-set level was expanded, and source-port terms were ignored.
//
// This package replicates the runtime policy precedence and matching semantics
// for the supplied policy-stage tuple. It does not execute inbound destination
// NAT: when that is configured, callers must supply the post-translation
// destination address/port, and to-zone must be the zone of the translated
// (real-server) destination. The shared usage text and Result note make this
// input contract explicit on operator-facing surfaces. The ground truth for
// policy matching is userspace-dp/src/policy.rs (evaluate_policy_result_with_len
// + try_match_rule + parse_v3_literal_set + CompiledApplications) fed by the
// Go snapshot builder (pkg/dataplane/userspace/policies.go). Where the runtime
// and the old per-surface matchers disagreed, the runtime wins.
//
// Note on scheduler state (#3104/#17837): the runtime honors a policy's
// scheduler-driven `inactive` flag — policy.rs try_match_rule returns None for
// an inactive rule BEFORE app/address matching, and the snapshot builder stamps
// that flag from the applied scheduler state plus the fail-closed latch. Live
// daemon-local surfaces (REST/gRPC/CLI match-policies) ALWAYS thread a non-nil
// action-aware predicate from `PolicyInactiveFnWithLatch`, using the last
// helper-accepted state/latch pair. It skips an ordinary inactive policy but
// keeps a fail-closed-latched scheduled DENY/REJECT eligible, preventing a
// false permit from a later rule. When that state is unavailable, the nil map
// preserves the builder's unavailable-state behavior. A nil predicate is
// reserved for a purely offline simulator without a runtime verdict to agree
// with; a NON-scheduled policy is unaffected either way.
package policymatch

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// MaxPort is the largest valid TCP/UDP port number.
const MaxPort = 65535

const policyQuerySnapshotCacheCapacity = 16

// policyQuerySnapshot contains immutable config-derived data used before each
// query walks a tuple. A compiled *config.Config is immutable after publication,
// so its pointer is the config-generation identity; dynamic feed prefixes are
// separately keyed by their content digest. #16687: the runtime DNS answers
// inside the config are ALSO keyed by content digest (config.DNSAnswersDigest),
// because a published config's DNSAddresses must never be written in place —
// if a future writer bug reintroduces such a write, the digest changes and
// the stale rejection verdict is rebuilt instead of served forever.
type policyQuerySnapshot struct {
	rejectionReasons []string
	policyIDs        map[[2]uint32]uint32
	dnsQuarantine    map[uint32]dpuserspace.PolicyDNSQuarantine
	tokenCache       sync.Map // string -> resolvedAddressToken (#19292)
}

type policyQuerySnapshotEntry struct {
	cfg        *config.Config
	feedDigest [sha256.Size]byte
	dnsDigest  [sha256.Size]byte
	snapshot   *policyQuerySnapshot
}

var policyQuerySnapshotCache struct {
	sync.Mutex
	entries []policyQuerySnapshotEntry
}

func feedOverlayDigest(overlay map[string][]string) [sha256.Size]byte {
	if len(overlay) == 0 {
		return sha256.Sum256(nil)
	}
	h := sha256.New()
	names := make([]string, 0, len(overlay))
	for name := range overlay {
		names = append(names, name)
	}
	sort.Strings(names)
	var length [8]byte
	writeCount := func(count int) {
		binary.BigEndian.PutUint64(length[:], uint64(count))
		_, _ = h.Write(length[:])
	}
	write := func(value string) {
		binary.BigEndian.PutUint64(length[:], uint64(len(value)))
		_, _ = h.Write(length[:])
		_, _ = h.Write([]byte(value))
	}
	writeCount(len(names))
	for _, name := range names {
		write(name)
		prefixes := overlay[name]
		writeCount(len(prefixes))
		for _, prefix := range prefixes {
			write(prefix)
		}
	}
	var digest [sha256.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func querySnapshotFor(cfg *config.Config, overlay map[string][]string) (*policyQuerySnapshot, bool) {
	digest := feedOverlayDigest(overlay)
	dnsDigest := config.DNSAnswersDigest(cfg)
	policyQuerySnapshotCache.Lock()
	for i, entry := range policyQuerySnapshotCache.entries {
		if entry.cfg != cfg || entry.feedDigest != digest || entry.dnsDigest != dnsDigest {
			continue
		}
		// Keep recently used config generations resident in the bounded cache.
		copy(policyQuerySnapshotCache.entries[1:i+1], policyQuerySnapshotCache.entries[0:i])
		policyQuerySnapshotCache.entries[0] = entry
		snapshot := entry.snapshot
		policyQuerySnapshotCache.Unlock()
		return snapshot, true
	}
	policyQuerySnapshotCache.Unlock()

	rejectionReasons, dnsQuarantine := dpuserspace.PolicyContentValidation(cfg, overlay)
	snapshot := &policyQuerySnapshot{
		rejectionReasons: rejectionReasons,
		policyIDs:        dpuserspace.RuntimePolicyIDs(cfg),
		dnsQuarantine:    dnsQuarantine,
	}
	policyQuerySnapshotCache.Lock()
	// Another concurrent query may have built this exact generation while the
	// lock was released; use the already-published immutable result in that case.
	for i, entry := range policyQuerySnapshotCache.entries {
		if entry.cfg == cfg && entry.feedDigest == digest && entry.dnsDigest == dnsDigest {
			copy(policyQuerySnapshotCache.entries[1:i+1], policyQuerySnapshotCache.entries[0:i])
			policyQuerySnapshotCache.entries[0] = entry
			cached := entry.snapshot
			policyQuerySnapshotCache.Unlock()
			return cached, true
		}
	}
	policyQuerySnapshotCache.entries = append(policyQuerySnapshotCache.entries, policyQuerySnapshotEntry{})
	copy(policyQuerySnapshotCache.entries[1:], policyQuerySnapshotCache.entries[:len(policyQuerySnapshotCache.entries)-1])
	policyQuerySnapshotCache.entries[0] = policyQuerySnapshotEntry{cfg: cfg, feedDigest: digest, dnsDigest: dnsDigest, snapshot: snapshot}
	if len(policyQuerySnapshotCache.entries) > policyQuerySnapshotCacheCapacity {
		policyQuerySnapshotCache.entries = policyQuerySnapshotCache.entries[:policyQuerySnapshotCacheCapacity]
	}
	policyQuerySnapshotCache.Unlock()
	return snapshot, false
}

// icmpProtoNum / icmpv6ProtoNum are the IANA protocol numbers for ICMP and
// ICMPv6. They gate an ICMP-type-constrained application term (#3284) so it can
// only match an ICMP-family flow, mirroring the dataplane keying its
// icmp_constraints under the ICMP protocol (policy.rs CompiledApplications).
const (
	icmpProtoNum   uint8 = 1
	icmpv6ProtoNum uint8 = 58
)

// JunosHostZone is the reserved self-traffic zone name. A query whose ToZone is
// this name is host-bound (LocalDelivery) traffic; it is evaluated by the
// dataplane's separate host gate (evaluate_junos_host_policy), not the transit
// precedence chain. See matchJunosHost / Result.HostInboundUnmatched (#3285).
const JunosHostZone = "junos-host"

// PortPtr returns a present port value for Query/SelectorArgs (#17081).
// A nil *uint16 means the operator omitted the port; PortPtr(0) is a
// literal L4 port 0, which a `0-N` application term matches when L4 is
// present (Rust `zero_port_range_denies_literal_zero_when_l4_present_13920`).
// (A value helper is kept because go.mod pins go 1.24; `new(expr)` needs 1.26.)
func PortPtr(port uint16) *uint16 { return &port }

func portValue(port *uint16) int {
	if port == nil {
		return -1
	}
	return int(*port)
}

// ValidatePort checks an already-parsed present simulator port value (the
// optional gRPC field and the present REST query value). 0 is a valid
// literal port; negative or >MaxPort cannot describe a real packet and is
// REJECTED rather than coerced to omitted (#3116, #17081).
func ValidatePort(port int) error {
	if port < 0 || port > MaxPort {
		return fmt.Errorf("port %d out of range (0-%d)", port, MaxPort)
	}
	return nil
}

// ParsePort parses a simulator port token supplied as an operator string.
// An empty/whitespace token means "unspecified" and returns (nil, nil).
// A non-empty token, including explicit "0", is a PRESENT port: "0" is
// literal port 0 (#17081), not omitted. Malformed, signed, or >MaxPort
// tokens are REJECTED so they never degrade to omitted (#3116). #3679:
// parsing routes through config.ParseCanonicalUint, the same primitive
// the commit-time and dataplane parsers use.
func ParsePort(s string) (*uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	n, err := config.ParseCanonicalUint(s)
	if err != nil {
		return nil, fmt.Errorf("invalid port %q", s)
	}
	if err := ValidatePort(n); err != nil {
		return nil, err
	}
	return PortPtr(uint16(n)), nil
}

// ParseICMPValue parses an operator-supplied ICMP type or code token (#3284)
// into a *uint8 the simulator threads into Query.ICMPType / Query.ICMPCode. An
// empty/whitespace token means "unspecified" and returns (nil, nil). A
// type/code-constrained term never matches without that value; unconstrained
// terms may still match. A non-empty token must be a canonical unsigned decimal
// in [0, 255] (the 8-bit ICMP type/code space); a malformed, signed
// ("+8"/"-8", #3679), or >255 token is REJECTED with an error so it can never
// silently degrade to the nil unspecified value. The pointer return
// distinguishes "unspecified" from a valid 0 (ICMP type 0 = echo-reply; code
// 0 is common).
//
// #3679: like ParsePort, this diagnostic parser routes through
// config.ParseCanonicalUint so a signed spelling (Atoi accepted "+8" as
// echo-request) is rejected, matching the canonical rule the commit-time and
// dataplane parsers enforce.
func ParseICMPValue(s string) (*uint8, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	n, err := config.ParseCanonicalUint(s)
	if err != nil {
		return nil, fmt.Errorf("invalid icmp type/code %q", s)
	}
	if n < 0 || n > 255 {
		return nil, fmt.Errorf("icmp type/code %d out of range (0-255)", n)
	}
	v := uint8(n)
	return &v, nil
}

// ValidateProtocol checks an explicitly-supplied simulator protocol token. An
// empty/whitespace token means "unspecified" and is accepted. It leaves the
// query protocol unpinned, but does not make every application term match: a
// protocol-constrained term never matches without a query protocol, while a
// genuinely unconstrained term (including `application any`) may match.
// A non-empty token must resolve to an IANA protocol number via
// appid.ProtocolNumber: a known name/alias ("tcp", "udp", "icmp", "ospf", ...)
// or a numeric value in 0-255. An unknown name ("notaproto") or an
// out-of-range / non-numeric value ("999", "tcpp") is REJECTED with an error
// rather than silently treated as "any protocol" (#3108).
//
// This is the protocol analogue of ValidatePort/ParsePort (#3116). Validation
// keeps invalid tokens from becoming a misleading verdict for an
// `application any` policy. There is no "any" protocol keyword: omit the token
// to leave the query protocol unpinned; each application term's own constraints
// determine whether the incomplete query can match.
//
// A single string validator covers every simulator surface (REST query, gRPC
// field, CLI/remote-cli token, gRPC test-policy), since each accepts the
// protocol as a string that matchApp resolves identically by name or number.
func ValidateProtocol(proto string) error {
	if strings.TrimSpace(proto) == "" {
		return nil
	}
	if _, ok := appid.ProtocolNumber(proto); !ok {
		return fmt.Errorf("invalid protocol %q", proto)
	}
	return nil
}

// matchPoliciesUsageTail is the SINGLE source of truth for the selector list
// advertised by the match-policies / test-policy simulators (#3628). It is the
// text printed after the command-specific "usage: ..." prefix and is shared by
// all four surfaces: the local CLI (pkg/cli) `show security match-policies` +
// `test policy`, and the remote CLI (cmd/cli) equivalents.
//
// Before #3628 each surface printed its own hard-coded copy. Those copies had
// already drifted (the local `show security match-policies` advertised only
// `source-ip destination-ip destination-port protocol <tcp|udp>` while the
// remote surface also listed `source-port`) and, more importantly, ALL FOUR
// hid the icmp-type/icmp-code and non-TCP/UDP protocol selectors that every
// surface actually parses (ParsePort, ParseICMPValue, ValidateProtocol). An
// operator debugging an ICMP, source-port-constrained, or gre/esp/ospf policy
// would omit the required selector and read a false no-match / wrong verdict
// from a firewall debug tool that hid valid inputs.
//
// The block lists every selector the parsers accept, with concrete TCP / UDP /
// ICMP / ICMPv6 examples, and notes that protocol takes a name or a 0-255
// number. from-zone and to-zone are the only required selectors.
const matchPoliciesUsageTail = ` from-zone <zone> to-zone <zone>
       [source-ip <ip>] [destination-ip <ip>]
       [source-port <0-65535>] [destination-port <0-65535>]
       [protocol <name|number>]   tcp, udp, icmp, icmp6, gre, esp, ospf, ... or 0-255
       [icmp-type <0-255>] [icmp-code <0-255>]
       [dynamic-application <app>] [application-category <cat>]
       [ingress-interface <if>]   scope host-inbound (to-zone junos-host) to one
                                  interface's effective host-inbound view
       [non-first-fragment]       simulate a non-first IP fragment (no L4 header)
       from-zone and to-zone are required; omitted source/destination IP matches
       any address. An omitted protocol, port, or icmp-type/code never matches
       a term constrained on that dimension; unconstrained terms may match.
       A verdict for a partly specified query is not exhaustive — a skipped
       deny can let a later permit match.
       an unknown selector, or a selector given without a value, is an error
       (it is not silently dropped and treated as a partly specified query).
       non-first-fragment is the only valueless selector; it makes the simulator
       reproduce the dataplane's fragment-associated deny (a port-bearing deny the
       first fragment would hit denies the fragment too).
       examples:
         ... protocol tcp destination-port 443
         ... protocol udp source-port 53 destination-port 53
         ... protocol icmp icmp-type 8 icmp-code 0    (IPv4 echo request)
         ... protocol icmp6 icmp-type 128             (IPv6 echo request)
         ... protocol tcp non-first-fragment          (non-first TCP fragment)
       when inbound destination NAT is configured, destination-ip and
       destination-port must be the post-DNAT/post-translation (real-server)
       tuple, and to-zone must be the zone of the translated (real-server)
       destination; this simulator does not perform NAT.`

// MatchPoliciesUsage is the full usage/help block printed by `show security
// match-policies` when the required from-zone/to-zone selectors are missing
// (#3628).
const MatchPoliciesUsage = "usage: show security match-policies" + matchPoliciesUsageTail

// TestPolicyUsage is the full usage/help block printed by `test policy` when
// the required from-zone/to-zone selectors are missing (#3628).
const TestPolicyUsage = "usage: test policy" + matchPoliciesUsageTail

// PostNATInputRequirementNote describes the policy-only simulator's tuple-stage
// contract when inbound destination translation is configured.
const PostNATInputRequirementNote = "Inbound destination NAT is not simulated. Supply the post-DNAT/post-translation (real-server) tuple, not the pre-NAT VIP: use CLI destination-ip/destination-port or REST dst_ip/dst_port. The to-zone must be the zone of the translated (real-server) destination."

func postNATInputNote(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	nat := cfg.Security.NAT
	if (nat.Destination != nil && len(nat.Destination.RuleSets) > 0) ||
		len(nat.Static) > 0 || len(nat.NAT64) > 0 {
		return PostNATInputRequirementNote
	}
	return ""
}

// Query is a 5-tuple policy-simulation request. The destination address and
// port are expected to already reflect inbound destination NAT, and ToZone
// must be the zone of the translated (real-server) destination; Match does not
// execute DNAT, static NAT, NPTv6, or NAT64. A nil SrcIP/DstIP, an empty
// Protocol, or a nil SrcPort/DstPort (*uint16, #17081) means that query
// dimension is unspecified — nil distinguishes omitted from literal port 0,
// mirroring ICMPType/ICMPCode. Omitted address selectors match any address;
// a term constrained on protocol, port, or ICMP type/code never matches when
// that query value is absent, while unconstrained terms may still match.
type Query struct {
	FromZone string
	ToZone   string
	SrcIP    net.IP
	DstIP    net.IP
	Protocol string  // "tcp", "udp", "89", "ospf", ... ("" = unspecified)
	SrcPort  *uint16 // nil = unspecified; PortPtr(0) = literal port 0 (#17081)
	DstPort  *uint16 // nil = unspecified; PortPtr(0) = literal port 0 (#17081)

	// IngressInterface scopes a `to-zone junos-host` query's host-inbound
	// admission to ONE ingress interface's effective host-inbound view (#5579).
	// A zone can carry multiple per-interface host-inbound effective views
	// (#3362); without this selector the classifier reports HostInboundAmbiguous
	// when they disagree. With it, the classifier evaluates ONLY this interface's
	// effective view (its per-interface override where declared, which REPLACES
	// the zone-level set — #6515 — else the zone-level set), so an operator can
	// certify one interface's TRUE host-inbound posture (admit vs deny) instead of
	// a zone-wide fold. The ref must name an interface assigned to FromZone; a
	// caller validates it via dataplane/userspace.ResolveHostInboundIngressInterface
	// before building the Query, so an invalid ref never reaches here. "" =
	// unspecified (zone-scoped classification, unchanged for every existing
	// caller). It affects ONLY the host-inbound classifier annotation, never the
	// transit/host policy match verdict.
	IngressInterface string

	// ICMPType / ICMPCode carry the query packet's ICMP/ICMPv6 type and code
	// (#3284). They mirror the dataplane's per-packet `packet_icmp` tuple
	// (policy.rs evaluate_policy_result_with_icmp): a type-constrained
	// application term (for example, junos-icmp-ping = ICMP type 8) matches
	// ONLY when the query's type is known and equal (and the code too, when the
	// term constrains a code). A nil ICMPType means the query did not specify a
	// type: a type-constrained term then fails closed (does NOT match), exactly
	// like the runtime passing `packet_icmp = None`. An UNCONSTRAINED ICMP
	// application (junos-ping or junos-icmp-all) is unaffected by these fields
	// — it matches every ICMP packet on protocol alone. Pointers distinguish
	// "unspecified" from a valid type/code 0 (ICMP type 0 is echo-reply, code 0
	// is common), which a plain int could not.
	ICMPType *uint8
	ICMPCode *uint8

	// NonFirstFragment marks the query as a NON-FIRST IP fragment (#5572), the
	// flowless / no-L4 packet shape the dataplane calls `l4_present == false`
	// (policy.rs evaluate_policy_result_l3_aware, #3291/#4569). A non-first
	// TCP/UDP fragment carries the datagram's post-IP bytes as PAYLOAD, not an L4
	// header, so it has no readable ports (SrcPort/DstPort are meaningless — they
	// are ignored) and no readable ICMP type/code. The default false is a normal
	// L4-present packet, so every existing caller is byte-identical.
	//
	// When true the simulator reproduces the dataplane's #4569
	// fragment-associated deny EXACTLY:
	//
	//   - a PORT-BEARING or ICMP-type-constrained application term fails closed
	//     (matchApp with l4Present == false), regardless of any port value the
	//     caller left in SrcPort/DstPort — a fragment cannot be classified into an
	//     exact port, a port range (including a `0-1023` range that a naive port-0
	//     query would spuriously match), or an ICMP type;
	//   - a PROTOCOL-ONLY / `application any` term STILL matches on the L3 identity
	//     + known IP protocol the fragment does carry;
	//   - while walking rules in first-match precedence order, the FIRST
	//     port-bearing DENY/REJECT whose L3 (zone fixed by the tier + src/dst
	//     address) OVERLAPS the fragment but was SKIPPED only because its
	//     L4-constrained term is inapplicable is remembered; if the walk then lands
	//     on a PERMIT (a matched permit OR a default-permit) it is OVERRIDDEN to
	//     that DENY (Result.FragmentAssociatedDeny), so the simulator reports the
	//     same DROP + enforcing policy the dataplane applies rather than a
	//     fabricated port-0 permit.
	//
	// BOTH walks apply the override. The transit walk (Match) has since #5572;
	// the host walk (matchJunosHost) since #6576, mirroring #6465 in policy.rs.
	// They share one fragDenyTracker so the two cannot drift again — this
	// comment previously asserted the host gate had NO override, which stopped
	// being true the moment #6505 shipped and made the simulator report PERMIT
	// for a host-bound fragment the dataplane DROPS.
	//
	// On the host path the fall-through itself is permit-like (an unmatched
	// host-bound flow is DELIVERED — the management lifeline), so a skipped
	// overlapping port-bearing DENY fails the fragment closed there too.
	NonFirstFragment bool

	// DynamicApplication / ApplicationCategory supply optional L7 DPI
	// classification evidence (#19638 / PM01). When empty, any L3/L4-matching
	// policy carrying dynamic-application or application-category constraints
	// yields an indeterminate result rather than a fabricated terminal verdict.
	DynamicApplication  string
	ApplicationCategory string

	// GeoIP is an optional immutable, generation-identified GeoIP snapshot
	// (#19639 / PM02). When nil (or missing the required country/ASN family),
	// any L3/L4-matching policy with country or ASN criteria yields
	// GeoIPUnresolved instead of a definite verdict.
	GeoIP *GeoIPSnapshot

	// FeedOverlay is the dynamic-address feed-prefix overlay (#2049): an
	// address-name -> union-of-live-feed-CIDR-strings map, the same shape the
	// snapshot builder consumes. The simulator evaluates installed content but
	// separately reports publication debt when that content was not confirmed
	// applied, so callers never present this verdict as definitely enforced.
	FeedOverlay map[string][]string
	// FeedPublicationDebt identifies installed feed names not confirmed applied
	// to the dataplane. Live operator simulators populate this alongside
	// FeedOverlay. The result is marked indeterminate only when a rule that
	// could decide the query consulted one of these names (#10974), including
	// through a nested address-set member; debt from a rule eliminated on a
	// static dimension (application, scheduler, or the other address side)
	// does not taint the query (#14337).
	FeedPublicationDebt map[string]bool

	// PolicyInactiveFn, when non-nil, reports whether a policy bound to the
	// given scheduler name is currently runtime-inactive (#3104). It mirrors
	// the runtime's per-rule scheduler gate (policy.rs try_match_rule, which
	// drops an inactive rule before app/address matching). A policy for which
	// this returns true is SKIPPED, so the simulator falls through to the next
	// active rule / configured default-policy — agreeing with the dataplane.
	//
	// Callers may build this name-only predicate from the live daemon-local
	// active-state map via dataplane/userspace.PolicyInactiveFn. It cannot
	// express the fail-closed latch's action-aware disposition; live
	// match-policies surfaces use PolicyInactiveForFn below. An empty scheduler
	// name reports active, so a NON-scheduled policy is never skipped.
	//
	// nil is valid and means "scheduler-unaware": the simulator evaluates
	// scheduled policies as-if-active. This is reserved for a purely offline,
	// dataplane-less config simulator that has no runtime verdict to agree with.
	PolicyInactiveFn func(schedulerName string) bool

	// PolicyInactiveForFn, when non-nil, is the action-aware scheduler
	// predicate (#16723): it receives the whole policy, so the fail-closed
	// latch and #16010 Unresolvable dispositions (a scheduled DENY/REJECT
	// stays eligible while permits fail closed) match snapshot lowering.
	// It takes precedence over PolicyInactiveFn, which sees only the scheduler
	// name and cannot express those dispositions. Live surfaces build it via
	// dataplane/userspace.PolicyInactiveFnWithLatch from the applied scheduler
	// state + latch, so failed publications do not expose staged state.
	PolicyInactiveForFn func(pol *config.Policy) bool

	// SrcFamily / DstFamily carry the COLON-STRICT address family ("v4"/"v6"/"")
	// of the source/destination, derived by the caller from the RAW operator
	// text before net.ParseIP folded it (#6377). net.ParseIP renders `192.0.2.1`
	// and the IPv4-mapped literal `::ffff:192.0.2.1` as byte-identical 16-byte
	// values whose .To4() is non-nil, so by the time Match sees q.SrcIP/q.DstIP
	// the ':' that distinguishes a real IPv4 from a mapped IPv6 is gone. A caller
	// populates these from config.NATAddrFamily on the original string (the SSOT
	// colon-strict classifier that reproduces the Rust parsers,
	// pkg/config/compiler_nat_helpers.go), so a source authored as
	// `::ffff:192.0.2.1` yields "v6".
	//
	// The hint is consumed EVERYWHERE the family matters, so the simulator agrees
	// with the colon-strict runtime (userspace-dp/src/policy.rs):
	//
	//   - the (V4 src, V6 dst) unsupported-tuple gate in Match (queryTupleFamily);
	//   - the per-side address matcher matchAddr (its isV4 branch) — without the
	//     hint a mapped-v6 source would fold to v4 and match the V4 address rules,
	//     fabricating a permit the runtime never produces;
	//   - the host-inbound classifier hostInboundAdmission (ipFamilyStrict), so a
	//     mapped-v6 host-bound destination is classified ip6, not ip.
	//
	// Empty ("") means the caller supplied no hint — the net.IP-only callers,
	// e.g. tests. Every consumer then falls back to the folding To4() heuristic
	// for that side, preserving the pre-#6377 behavior. The hint never overrides
	// the actual address bytes: address CONTAINMENT still uses q.SrcIP/q.DstIP;
	// the family only selects which family's rules/tokens the side is tested
	// against.
	SrcFamily string
	DstFamily string
}

// SelectorArgs is the parsed, VALIDATED result of a policy-simulator selector
// token vector — the space-separated `from-zone <z> to-zone <z> [source-ip
// <ip>] [destination-ip <ip>] [source-port <p>] [destination-port <p>]
// [protocol <name|number>] [icmp-type <n>] [icmp-code <n>]` grammar that all
// four operator surfaces accept: the local CLI `show security match-policies`
// and `test policy` (pkg/cli), and the remote CLI equivalents (cmd/cli).
//
// A "" SrcIP/DstIP/Protocol or a nil SrcPort/DstPort means the operator OMITTED
// that selector and left the corresponding query dimension unspecified. An
// omitted address acts as a wildcard; a term constrained on an omitted
// protocol, port, or ICMP type/code never matches, while unconstrained terms may
// still match. A nil ICMPType/ICMPCode is likewise unspecified. These are the
// ONLY signals for omission: a selector that is PRESENT always carries a
// validated value (ParseSelectorArgs rejects a present-but-valueless selector),
// so a nil field never means silently dropped input (#17081).
type SelectorArgs struct {
	FromZone string
	ToZone   string
	SrcIP    string  // "" = unspecified; non-empty is a net.ParseIP-validated literal
	DstIP    string  // "" = unspecified; non-empty is a net.ParseIP-validated literal
	Protocol string  // "" = unspecified; non-empty resolves via appid.ProtocolNumber
	SrcPort  *uint16 // nil = unspecified; PortPtr(0) = literal port 0
	DstPort  *uint16 // nil = unspecified; PortPtr(0) = literal port 0
	ICMPType *uint8  // nil = unspecified
	ICMPCode *uint8  // nil = unspecified

	// IngressInterface scopes a `to-zone junos-host` host-inbound query to one
	// ingress interface's effective host-inbound view (#5579). "" = unspecified
	// (zone-scoped classification). The parser accepts any non-empty token; the
	// ref is validated against the live config (zone membership, lifeline reject)
	// at the surface that has cfg, not here.
	IngressInterface string

	// DynamicApplication / ApplicationCategory carry optional L7 DPI evidence
	// for policies carrying dynamic-application / application-category rules
	// (#19638 / PM01).
	DynamicApplication  string
	ApplicationCategory string

	// NonFirstFragment is the #5572 non-first-fragment / no-L4 discriminator.
	// false (default) = a normal L4-present packet, unchanged for every existing
	// query. true = the operator supplied the valueless `non-first-fragment`
	// selector, so the simulator evaluates the flowless fragment path
	// (l4_present == false) and reproduces the dataplane's #4569
	// fragment-associated deny. It is the ONLY non-value-taking selector; it is
	// still duplicate-checked like every other selector.
	NonFirstFragment bool
}

// ParseSelectorArgs is the SINGLE strict grammar for the policy-simulator
// selector token vector (#3696). Before it, each of the four CLI surfaces
// hand-maintained its own `for i := range args { switch args[i] {...} }` loop,
// and all four shared the SAME two fail-OPEN defects the session-filter parser
// hit and #3439 (H5) fixed strictly:
//
//   - a value-taking selector present WITHOUT a following value was guarded by
//     `if i+1 < len(args)` with no else, so a trailing selector left the field
//     at its zero/empty (omitted) value — `... destination-port` (no value)
//     left the query without a destination port. A constrained term never
//     matches; an unconstrained term may still match;
//   - the switch had no `default:` arm, so an UNKNOWN/misspelled selector token
//     (and its value) were both silently skipped — `... protcol tcp` left the
//     query protocol unspecified. A skipped deny could let a later permit match.
//
// Because the shared matcher interprets zero port / empty protocol / nil
// icmp-type as omitted, either defect silently changes the typed query into a
// partly specified one: constrained terms for that dimension never match, while
// unconstrained terms may still match. A verdict for that query is not
// exhaustive — a skipped deny can let a later permit match.
//
// ParseSelectorArgs fails CLOSED, mirroring cmd/cli parseFlowSessionArgs
// (#3439): a value-taking selector without a value is an error; an empty value
// (e.g. an explicit `""` token) is an error (a present selector must carry a
// concrete value — M01); an unknown token is an error; and every value routes
// through the existing ParsePort / ParseICMPValue / ValidateProtocol / net.IP
// validators, so malformed port / icmp / protocol / IP input errors instead of
// silently becoming an omitted selector. A field left at its zero value in the
// returned SelectorArgs therefore means the operator OMITTED it, never
// "present but dropped". from-zone and to-zone are the only REQUIRED selectors;
// they may be absent (the caller prints usage), but if present must carry a
// value like any other selector.
func ParseSelectorArgs(args []string) (SelectorArgs, error) {
	var s SelectorArgs
	// seen tracks which selector keywords have already been consumed so a
	// DUPLICATE selector is rejected (#3709). Every simulator selector is
	// value-taking and routes through takeValue exactly once per occurrence,
	// so a keyword already in seen is an unambiguous duplicate.
	seen := make(map[string]bool)
	// takeValue consumes the token following a value-taking selector, erroring
	// when the selector is REPEATED (#3709), when its value is missing (trailing
	// selector), or when its value is empty (present-but-valueless). Mirrors
	// cmd/cli/show.go parseFlowSessionArgs (#3439 H5).
	takeValue := func(i *int, kw string) (string, error) {
		// #3709: fail CLOSED on a duplicate selector (e.g. `source-port 80
		// source-port 443` or `from-zone trust from-zone dmz`). Before this the
		// switch below re-assigned the field on the second occurrence, silently
		// LAST-WINning: the simulator returned an allow/deny verdict for a
		// DIFFERENT packet than the operator typed. The gRPC text topic also
		// last-won while REST first-won, so the three surfaces even disagreed on
		// WHICH value survived. There is no correct silent pick for a duplicate,
		// so the ambiguity is an error — the fail-closed posture #3696 set for
		// the rest of this grammar.
		if seen[kw] {
			return "", fmt.Errorf("selector %q specified more than once", kw)
		}
		seen[kw] = true
		if *i+1 >= len(args) {
			return "", fmt.Errorf("selector %q requires a value", kw)
		}
		*i++
		v := strings.TrimSpace(args[*i])
		if v == "" {
			return "", fmt.Errorf("selector %q requires a value", kw)
		}
		return v, nil
	}
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "from-zone":
			v, err := takeValue(&i, "from-zone")
			if err != nil {
				return SelectorArgs{}, err
			}
			s.FromZone = v
		case "to-zone":
			v, err := takeValue(&i, "to-zone")
			if err != nil {
				return SelectorArgs{}, err
			}
			s.ToZone = v
		case "source-ip":
			v, err := takeValue(&i, "source-ip")
			if err != nil {
				return SelectorArgs{}, err
			}
			// A non-empty but malformed IP would parse to nil and be treated as
			// a wildcard by the matcher, yielding a false-positive verdict
			// (#1711). Reject it here so every surface fails closed identically.
			if net.ParseIP(v) == nil {
				return SelectorArgs{}, fmt.Errorf("invalid source-ip %q", v)
			}
			s.SrcIP = v
		case "destination-ip":
			v, err := takeValue(&i, "destination-ip")
			if err != nil {
				return SelectorArgs{}, err
			}
			if net.ParseIP(v) == nil {
				return SelectorArgs{}, fmt.Errorf("invalid destination-ip %q", v)
			}
			s.DstIP = v
		case "source-port":
			v, err := takeValue(&i, "source-port")
			if err != nil {
				return SelectorArgs{}, err
			}
			p, err := ParsePort(v)
			if err != nil {
				return SelectorArgs{}, fmt.Errorf("invalid source-port: %w", err)
			}
			s.SrcPort = p
		case "destination-port":
			v, err := takeValue(&i, "destination-port")
			if err != nil {
				return SelectorArgs{}, err
			}
			p, err := ParsePort(v)
			if err != nil {
				return SelectorArgs{}, fmt.Errorf("invalid destination-port: %w", err)
			}
			s.DstPort = p
		case "protocol":
			v, err := takeValue(&i, "protocol")
			if err != nil {
				return SelectorArgs{}, err
			}
			if err := ValidateProtocol(v); err != nil {
				return SelectorArgs{}, err
			}
			s.Protocol = v
		case "ingress-interface":
			// #5579: the ingress interface whose EFFECTIVE host-inbound view a
			// `to-zone junos-host` query is classified against. Value-taking and
			// duplicate-checked like every other selector; the token is a free-form
			// interface ref (e.g. `ge-0/0/0.0`) validated against the live config at
			// the surface that has cfg (zone membership + lifeline reject), so no
			// per-value validation happens here beyond the shared present-but-empty
			// / duplicate guards in takeValue.
			v, err := takeValue(&i, "ingress-interface")
			if err != nil {
				return SelectorArgs{}, err
			}
			s.IngressInterface = v
		case "icmp-type":
			v, err := takeValue(&i, "icmp-type")
			if err != nil {
				return SelectorArgs{}, err
			}
			t, err := ParseICMPValue(v)
			if err != nil {
				return SelectorArgs{}, fmt.Errorf("invalid icmp-type: %w", err)
			}
			s.ICMPType = t
		case "icmp-code":
			v, err := takeValue(&i, "icmp-code")
			if err != nil {
				return SelectorArgs{}, err
			}
			cc, err := ParseICMPValue(v)
			if err != nil {
				return SelectorArgs{}, fmt.Errorf("invalid icmp-code: %w", err)
			}
			s.ICMPCode = cc
		case "dynamic-application":
			v, err := takeValue(&i, "dynamic-application")
			if err != nil {
				return SelectorArgs{}, err
			}
			s.DynamicApplication = v
		case "application-category":
			v, err := takeValue(&i, "application-category")
			if err != nil {
				return SelectorArgs{}, err
			}
			s.ApplicationCategory = v
		case "non-first-fragment":
			// #5572: the ONLY valueless selector — a non-first IP fragment
			// (l4_present == false) is a packet SHAPE, not a value dimension, so
			// it takes no following token. It is still duplicate-checked (a
			// repeated `non-first-fragment non-first-fragment` is an error, the
			// same fail-closed posture as every value-taking selector, #3709). It
			// does NOT consume a value, so it must NOT route through takeValue.
			if seen["non-first-fragment"] {
				return SelectorArgs{}, fmt.Errorf("selector %q specified more than once", "non-first-fragment")
			}
			seen["non-first-fragment"] = true
			s.NonFirstFragment = true
		default:
			return SelectorArgs{}, fmt.Errorf("unknown selector %q", args[i])
		}
	}
	return s, nil
}

// Request converts parsed selectors to the shared Request (#17198).
// FeedOverlay / scheduler inputs are supplied via Live at Assemble/Evaluate.
func (s SelectorArgs) Request() Request {
	return Request{
		FromZone:            s.FromZone,
		ToZone:              s.ToZone,
		SrcIP:               s.SrcIP,
		DstIP:               s.DstIP,
		Protocol:            s.Protocol,
		SrcPort:             s.SrcPort,
		DstPort:             s.DstPort,
		ICMPType:            s.ICMPType,
		ICMPCode:            s.ICMPCode,
		NonFirstFragment:    s.NonFirstFragment,
		IngressInterface:    s.IngressInterface,
		DynamicApplication:  s.DynamicApplication,
		ApplicationCategory: s.ApplicationCategory,
	}
}

// Query assembles via the shared Assemble path (#17198); kept for tests /
// offline callers with no live feed/scheduler inputs.
func (s SelectorArgs) Query() Query {
	return Assemble(nil, s.Request(), Live{})
}

// Result is the simulator verdict.
type Result struct {
	// Matched is true when a concrete zone-pair or global policy matched. When
	// false the verdict is the configured default-policy (see DefaultUsed).
	Matched bool
	// Global is true when the match came from a `policy global` rule rather
	// than a zone-pair rule.
	Global bool
	// DefaultUsed is true when no policy matched and Action is the configured
	// default-policy.
	DefaultUsed bool

	// PostNATInputNote is non-empty when the config contains inbound destination
	// translation. MatchPolicies is policy-only: callers must provide the
	// translated destination address/port, not the pre-NAT VIP, and ToZone
	// must be the zone of the translated (real-server) destination. The note
	// is repeated on every result so a verdict is not mistaken for a pre-NAT
	// dataplane simulation.
	PostNATInputNote string

	// FunctionalZoneTransit is true when a transit query names a Junos
	// functional zone (`security zones functional-zone management`,
	// ZoneConfig.Functional == true) on either side (#16831/#19294). The
	// dataplane denies functional transit unconditionally BEFORE exact,
	// wildcard, global, default-policy, and unzoned gates; Matched and
	// DefaultUsed are false, Action is PolicyDeny, and DisplayAction renders
	// FunctionalZoneTransitActionString.
	FunctionalZoneTransit bool

	// UnzonedIngress is true when the query's FROM zone is not a known zone, so
	// the runtime denies it unconditionally (#6682) rather than falling through
	// to default-policy (#8318).
	UnzonedIngress bool

	// HostOriginated is true when the query's FROM zone is the reserved
	// junos-host self-traffic zone (#16805): the query asks about
	// host-ORIGINATED (locally-generated) traffic, which is never evaluated
	// by the security-policy RX gate — it egresses via the kernel TX path
	// (#3611 Piece A / #4230), and both `from-zone junos-host` policy forms
	// are rejected at strict commit for exactly that reason. Before #16805
	// this fell into UnzonedIngress (junos-host is not in cfg.Security.Zones),
	// falsely telling the operator an unknown-ingress-zone unconditional deny
	// blocks traffic no policy ever sees. When set, Matched / DefaultUsed /
	// HostInboundUnmatched / UnzonedIngress / UnzonedEgress are all false and
	// Action is the conservative PolicyDeny for a raw reader (it carries no
	// enforced meaning; DisplayAction renders HostOriginatedActionString).
	// It applies to EVERY to-zone, including junos-host itself: a
	// junos-host -> junos-host query is still host-originated, not host-bound.
	HostOriginated bool

	// UnzonedEgress is true when the query's TO zone is not a known zone, so a
	// resolved transit egress is denied rather than falling through to
	// default-policy (#11067). Match has no FIB input and cannot distinguish a
	// zero-identity NoRoute (which preserves the default in the dataplane);
	// callers use this result as the conservative resolved-egress verdict.
	UnzonedEgress bool

	// ContentRejected is true when the simulated config references policy
	// content the userspace snapshot builder fails the WHOLE snapshot closed on
	// (#3727) — today, an application-set a policy names that cannot be expanded
	// (ExpandApplicationSet error, or an application-set that resolves to zero
	// members). The runtime treats it the way pkg/dataplane/userspace
	// expandUserspacePolicyApplications -> resolveUserspaceApplicationNames do:
	// the rule is poisoned with the reserved __unsupported__ sentinel term, the
	// helper integrity preflight raises SnapshotIntegrityError, and the dataplane
	// retains its previous-good snapshot (or fresh-boots default-deny) — it
	// enforces NONE of this config's verdicts. matchApp used to SILENTLY SKIP the
	// malformed set (its old `continue`) and fall through to a later rule /
	// default-policy, so the simulator reported a permit/deny/default verdict the
	// dataplane never certifies; under a default-permit it under-reported a
	// fail-closed config as PERMIT (the exact operator lie #3727 removes). When
	// ContentRejected is set the verdict reports that fail-closed retention
	// instead of a fabricated answer: Matched, DefaultUsed and
	// HostInboundUnmatched are all false, Action carries no enforced meaning
	// (set to the conservative PolicyDeny for a raw reader, but DisplayAction
	// renders the dedicated ContentRejectedActionString), and
	// ContentRejectionReasons names the offending policy + application-set so the
	// operator sees WHY. This is a config-level property (the runtime rejects the
	// ENTIRE snapshot on the first unrepresentable rule), so it is reported for
	// EVERY query against the config, not only a query that would hit the bad
	// rule.
	ContentRejected         bool
	ContentRejectionReasons []string

	// UnsupportedTupleFamily is true when the query carries an
	// IPv4-source / IPv6-destination tuple (codex-182 A10-b02-C1). The
	// forwarding path never produces that tuple — NAT46 is not supported, so
	// no inbound translation yields a v4 source with a v6 destination — and the
	// runtime matcher fails it closed (userspace-dp/src/policy.rs try_match_rule
	// rejects the (V4 src, V6 dst) arm). The reverse V6-source / V4-destination
	// tuple IS valid (it is the NAT64 arm) and is evaluated normally. Before
	// this gate the simulator evaluated the two address sides independently and
	// could return a concrete permit/deny/default verdict for a packet shape
	// the runtime can never see. When set, Matched / DefaultUsed /
	// HostInboundUnmatched are false and Action is the conservative PolicyDeny
	// for a raw reader. On a healthy config DisplayAction renders the dedicated
	// UnsupportedTupleFamilyActionString; if the config is also snapshot-
	// rejected, ContentRejected and its reasons are stamped onto this result
	// (#9993) and DisplayAction instead prioritizes the retention posture.
	UnsupportedTupleFamily bool

	// V4MappedCompatIngressDrop is true when either side of the query is an
	// IPv6 address in ::ffff:0:0/96 (IPv4-mapped) or ::/96
	// (IPv4-compatible), excluding :: and ::1 (#16803, mirroring #10686).
	// The userspace helper drops such frames at ingress BEFORE zone,
	// session, NAT and policy evaluation
	// (userspace-dp/src/afxdp/frame/inspect.rs
	// ipv6_addr_is_v4_mapped_or_compat, gated in poll_descriptor/mod.rs),
	// Match applies this verdict to transit AND host-bound queries, while
	// excluding FromZone == JunosHostZone: locally-generated traffic uses
	// kernel TX and never traverses RX. When set, Matched / DefaultUsed /
	// HostInboundUnmatched are false and Action is the conservative
	// PolicyDeny for a raw reader; DisplayAction renders the dedicated
	// V4MappedCompatIngressDropActionString. Like the
	// UnsupportedTupleFamily gate (#9993), a config-wide ContentRejected
	// advisory still rides the result and wins DisplayAction precedence.
	// Detection is colon-strict via Query.SrcFamily/DstFamily where the
	// caller supplies it; a net.IP-only caller falls back to the 16-byte
	// form of the parsed address (see queryHasV4MappedOrCompatSide).
	V4MappedCompatIngressDrop bool

	// HostInboundUnmatched is true ONLY for a `to-zone junos-host` query that
	// matched no host-bound policy (#3285). The dataplane host gate
	// (evaluate_junos_host_policy) returns None here — no security *policy*
	// governs the flow: there is no implicit host default-deny at the policy
	// layer and NO transit global/default fallback. Local delivery is instead
	// gated by host-inbound-traffic service admission, which post-#3405
	// DEFAULT-DENIES a zone that has no host-inbound-traffic stanza — so
	// "unmatched" does NOT mean the packet is delivered (#3627).
	//
	// #6576 NARROWED this flag: an unmatched host walk that recorded a SKIPPED
	// overlapping port-bearing frag-deny candidate returns that deny
	// (FragmentAssociatedDeny) instead of setting this — the host fall-through
	// is permit-like, so the fragment fails closed against the rule it skipped,
	// mirroring the post-walk arm in evaluate_junos_host_policy. The flag now
	// means "unmatched AND no frag candidate", which for every ordinary L4
	// query (which never records a candidate) is the unchanged pre-#6576
	// contract — the management lifeline is untouched.
	//
	// Matched is false and DefaultUsed is false; callers must render this as
	// "host-inbound, subject to host-inbound-traffic service admission (no
	// stanza => default deny), not governed by transit/global/default
	// policy", NOT as the
	// default-policy verdict. Action is unset (PolicyPermit zero value) and
	// carries no meaning in this case.
	HostInboundUnmatched bool

	// FromZone and ToZone identify the SCOPE of the matched policy (#3331), so
	// a caller can disambiguate a verdict when the same policy name repeats
	// across zone pairs / global scope (legal in Junos). For a zone-pair policy
	// these are the surrounding `from-zone`/`to-zone` stanza. For a GLOBAL
	// policy they are the optional `match from-zone`/`match to-zone` scope
	// (#3148/#3288); an empty value means the global policy is unconstrained and
	// applies to every zone (callers render "" as "any" when Global is true).
	// Both are empty when no policy matched (DefaultUsed / HostInboundUnmatched).
	FromZone string
	ToZone   string

	// PolicyID is the stable runtime/RT_FLOW/session-table policy ID of the
	// matched policy (#3331), computed by the SSOT
	// dataplane/userspace.RuntimePolicyIDs (the same span-accumulated namespace
	// the dataplane write side and the `show policies` Index column use, #3063).
	// It lets a match-policies verdict be cross-referenced against the session
	// table and the policy-deny/permit audit log even when policy names collide
	// across scopes. Meaningful only when Matched is true; 0 for the
	// default-policy / host-inbound verdicts (and for a config that overflows
	// the total/set bounds, which cannot be applied anyway — see RuntimePolicyIDs).
	PolicyID uint32

	PolicyName  string
	Description string
	Action      config.PolicyAction

	// SchedulerName is the `scheduler-name` binding of the matched policy
	// (#3685 M06), the same value the inventory (REST/gRPC GetPolicies,
	// #3624) carries. A matched policy is eligible in the helper-accepted
	// snapshot: the live action-aware scheduler predicate may keep a scheduled
	// DENY/REJECT eligible under the fail-closed latch even when its scheduler
	// map entry is inactive (#17837). Empty for a non-scheduled (always-on)
	// policy and for default-policy / host-inbound verdicts. Populated from
	// pol.SchedulerName in matchedResult; an offline simulator with no predicate
	// may report a scheduler-bound policy that is not currently eligible.
	SchedulerName string

	// RuleID is the stable "<from>-><to>/<name>" rule identity the inventory
	// (REST/gRPC GetPolicies) and the snapshot/event path carry, computed by the
	// shared dpuserspace.StablePolicyRuleID (#3668). PolicyID above is the
	// runtime/reorder-fragile numeric id; RuleID lets a match-policies verdict be
	// joined to the stable identifier used by inventory, logs, and tests even
	// after a policy reorder. For a matched GLOBAL policy it uses the
	// "junos-global->junos-global/<name>" form exactly like the inventory global
	// rows. Meaningful only when Matched is true; empty for the default-policy /
	// host-inbound verdicts.
	RuleID string

	SrcAddresses []string
	DstAddresses []string
	// SourceAddressExcluded / DestinationAddressExcluded report whether the
	// matched policy carries Junos `source-address-excluded` /
	// `destination-address-excluded` (#3668): the rule matches every address
	// EXCEPT those in SrcAddresses/DstAddresses. The shared matcher (ruleMatches
	// -> matchAddr) already INVERTS the address test correctly for an excluded
	// side; these flags exist so a positive verdict does not read backwards —
	// without them a match against a source OUTSIDE an excluded set prints the
	// excluded list as if it were the reason for the match. DISPLAY-ONLY, like
	// SrcAddresses/DstAddresses; every re-match path reads pol.Match directly.
	// Meaningful only when Matched is true; false for the default-policy /
	// host-inbound verdicts.
	SourceAddressExcluded      bool
	DestinationAddressExcluded bool
	Applications               []string

	// HostInbound reports how the ingress zone's host-inbound-traffic admission
	// gate treats a host-bound (to-zone junos-host) query tuple (#3627 B1a): the
	// admitting system-service / protocol token, a global accept (ICMP error/ND,
	// ESP/AH), a default-deny, or indeterminate. It is set ONLY on the host path
	// (ToZone == junos-host); nil for every transit / default / content-rejected
	// verdict. It is ADDITIONAL context, not a verdict tier — the host gate has
	// no transit fallback (#3285), and this does not change Matched /
	// HostInboundUnmatched. The classifier reads the SAME structured host-inbound
	// SSOT the kernel-nft builder renders from (config.HostInboundServiceMatch /
	// HostInboundProtocolMatch), so the reported token cannot drift from the port
	// the kernel actually opens.
	HostInbound *dpuserspace.HostInboundAdmission

	// RouteDropBeforePolicy is true when a transit Result carries the
	// route-drop / martian / neighbor-delivery advisory. For #4373 classes,
	// forwarding drops at route lookup before policy: multicast, limited
	// broadcast, unspecified, and loopback. #15238 A55-02 extends the stamp
	// to the full Rust transit martian sets (addr_class.rs
	// transit_src_is_martian / transit_dst_is_martian, gated in
	// poll_descriptor before policy) on BOTH sides: source and destination
	// this-network, loopback, link-local, multicast, and reserved classes,
	// plus connected directed broadcasts. Directed-broadcast
	// (#11004/#11033) is different: when its connected route wins, policy
	// is evaluated on that egress before neighbor resolution. The
	// dataplane now refuses to resolve this connected broadcast
	// destination even if snapshot or runtime neighbor state contains a
	// usable-looking entry, so a permit is not forwarded.
	// This flag is advisory only; it does not change Matched / Action /
	// DefaultUsed. Every surface must render RouteDropNote. Host-bound
	// (junos-host) queries take the local-delivery gate and are never stamped.
	// The route / neighbor behavior is enforced in userspace-dp; a route-drop
	// counter remains the deferred Rust half of #4373.
	RouteDropBeforePolicy bool
	// RouteDropClass names the martian class ("multicast", "broadcast",
	// "directed-broadcast", "unspecified", "loopback", "this-network",
	// "link-local", or "reserved") when the advisory flag is set; empty
	// otherwise. A source-side class wins over a destination-side class
	// (the source gate precedes the destination gate in the helper).
	// RouteDropNote describes the class-specific behavior.
	RouteDropClass string
	// FragmentAssociatedDeny is true when this verdict is a #5572 non-first
	// fragment whose PERMIT (matched or default) was OVERRIDDEN to the DENY or
	// REJECT it skipped, reproducing the dataplane's #4569 fragment-associated
	// drop. The Result is attributed to the enforcing policy's IDENTITY
	// (PolicyName / PolicyID / RuleID name the shadowing rule) and Matched is
	// true; Action preserves the skipped rule's configured action, matching the
	// Rust PolicyEvaluationResult. This verdict label does not imply a reject
	// reply: a non-first fragment has no L4 header and drops silently. It is set
	// ONLY for a Query with NonFirstFragment == true whose walk would otherwise
	// have permitted — the TRANSIT walk, or (since #6576, mirroring #6465/#6505)
	// the junos-host walk, whose permit-like unmatched fall-through counts as a
	// permit here; a fragment that a real (protocol-only / `any`) deny matched
	// directly, or that permits with no overlapping skipped deny, does not carry
	// it. Callers surface FragmentDenyNote so an operator reads WHY the fragment
	// is denied (the security-over-availability over-drop) rather than mistaking
	// it for a first-fragment deny.
	FragmentAssociatedDeny bool
	// FeedPublicationDebt means evaluation consulted installed feed content
	// which the dataplane did not confirm applying. Matched/default fields are
	// cleared in Match's deferred stamp so callers cannot treat the simulation
	// as an enforced verdict. Names identify each feed that made it uncertain.
	FeedPublicationDebt      bool
	FeedPublicationDebtNames []string
	// #19638 (PM01): DynamicAppIndeterminate marks a result indeterminate when
	// one or more L3/L4-matching policies constrain L7 dynamic-application or
	// application-category and the query omitted the L7 evidence needed to
	// decide them. Matched and DefaultUsed stay false so callers never present
	// a definite terminal rule or verdict.
	DynamicAppIndeterminate     bool
	DynamicAppCandidatePolicies []string
	// #19639 (PM02): GeoIPUnresolved marks a result unresolved when one or more
	// L3/L4-matching policies constrain GeoIP country or ASN and the required
	// database snapshot or query IP was unavailable. GeoIPGeneration records
	// the immutable GeoIP snapshot generation whenever GeoIP was consulted.
	GeoIPUnresolved         bool
	GeoIPUnresolvedPolicies []string
	GeoIPUnresolvedReason   string
	GeoIPGeneration         uint64
}

// GeoIPUnresolvedNotePrefix is the stable operator-facing marker for an
// unresolved simulator answer caused by unavailable GeoIP/ASN data.
const GeoIPUnresolvedNotePrefix = "unresolved (GeoIP/ASN data required):"

// GeoIPUnresolvedNote explains why a GeoIP/ASN-constrained policy query could
// not be resolved to a definite verdict (#19639).
func (r Result) GeoIPUnresolvedNote() string {
	if !r.GeoIPUnresolved {
		return ""
	}
	note := GeoIPUnresolvedNotePrefix + " rule(s)"
	if len(r.GeoIPUnresolvedPolicies) > 0 {
		note += " " + strings.Join(r.GeoIPUnresolvedPolicies, ", ")
	}
	if r.GeoIPUnresolvedReason != "" {
		note += " could not be evaluated (" + r.GeoIPUnresolvedReason + ")"
	} else {
		note += " could not be evaluated without a GeoIP/ASN database snapshot"
	}
	return note
}

// DynamicAppNotePrefix is the stable operator-facing marker for an
// indeterminate simulator answer caused by missing L7 DPI classification.
const DynamicAppNotePrefix = "indeterminate (L7 dynamic-application/category required):"

// DynamicAppNote explains that L7 DPI classification is required to select
// among the candidate policies matching this tuple's L3/L4 criteria (#19638).
func (r Result) DynamicAppNote() string {
	if !r.DynamicAppIndeterminate {
		return ""
	}
	note := DynamicAppNotePrefix + " rule(s)"
	if len(r.DynamicAppCandidatePolicies) > 0 {
		note += " " + strings.Join(r.DynamicAppCandidatePolicies, ", ")
	}
	return note + " match L3/L4 but require DPI classification; supply dynamic-application and/or application-category to resolve"
}

// FeedPublicationDebtNotePrefix is the stable operator-facing marker for an
// indeterminate simulator answer caused by unpublished feed content.
const FeedPublicationDebtNotePrefix = "feed publication debt:"

// FeedPublicationDebtNote explains that an affected simulator result is
// indeterminate until the pending feed snapshot is accepted by the dataplane.
func (r Result) FeedPublicationDebtNote() string {
	if !r.FeedPublicationDebt {
		return ""
	}
	note := FeedPublicationDebtNotePrefix + " installed content was not confirmed applied"
	if len(r.FeedPublicationDebtNames) > 0 {
		note += " for feed(s) " + strings.Join(r.FeedPublicationDebtNames, ", ")
	}
	return note + "; dataplane may still enforce the previous-good snapshot"
}

// FragmentDenyNotePrefix is the stable leading token of the fragment-associated
// deny advisory (#5572), an SSOT so every match-policies surface shares one
// wording and cannot drift. A caller renders FragmentDenyNote(), never a
// hand-built string. Mirrors the RouteDropNotePrefix pattern.
const FragmentDenyNotePrefix = "fragment-associated deny advisory:"

// FragmentDenyNote returns the operator-facing advisory for a Result whose
// PERMIT was overridden to a #4569 fragment-associated deny (#5572), or "" when
// the Result carries no such override. It states plainly that the verdict is a
// non-first fragment inheriting an overlapping port-bearing deny — the Junos
// security-over-availability default — so an operator does not read the deny as a
// first-fragment / exact-port match, and understands a plain L4 packet on the
// same tuple may instead permit. Like RouteDropNote it is ADVISORY (it does not
// alter the verdict) and mirrors that SSOT pattern so the surfaces stay in
// lock-step.
func (r Result) FragmentDenyNote() string {
	if !r.FragmentAssociatedDeny {
		return ""
	}
	return fmt.Sprintf("%s this is a NON-FIRST IP fragment (no L4 header, no ports); "+
		"it is denied because it overlaps port-bearing deny policy %q, which the first "+
		"fragment's real ports WOULD hit — Junos associates a non-first fragment with the "+
		"first fragment's deny (a security-over-availability over-drop). A plain L4 packet "+
		"on the same addresses/protocol may instead be permitted by a later rule.",
		FragmentDenyNotePrefix, r.PolicyName)
}

// RouteDropNotePrefix is the stable leading token of the route-drop advisory
// (#4373), kept as an SSOT so every match-policies surface (CLI show, `test
// policy`, REST) and its tests share one wording and cannot drift. A caller
// renders RouteDropNote(), never a hand-built string.
const RouteDropNotePrefix = "route-drop advisory:"

// RouteDropNote returns the operator-facing advisory line for a transit Result
// carrying a route-drop or neighbor-delivery caveat, or "" when it carries no
// such advisory. For the #4373 classes it preserves the existing pre-policy
// route-drop wording. For "directed-broadcast", it states that the connected
// egress policy is evaluated before neighbor resolution, and that the
// dataplane refuses to use any neighbor entry for the connected broadcast
// destination. The advisory does not alter the verdict and mirrors the
// HostInboundShowLine / ContentRejectedShowLine SSOT pattern so surfaces stay
// in lock-step.
func (r Result) RouteDropNote() string {
	if !r.RouteDropBeforePolicy {
		return ""
	}
	class := r.RouteDropClass
	if class == "" {
		class = "non-routable"
	}
	if class == "directed-broadcast" {
		return fmt.Sprintf("%s address is %s — when the connected prefix wins, "+
			"policy is evaluated on its egress before neighbor resolution; the "+
			"dataplane refuses to resolve this destination even if snapshot or runtime "+
			"neighbor state contains a usable-looking entry, so the packet is not "+
			"forwarded. A policy DENY remains effective, and permitted traffic still "+
			"cannot be forwarded without the not-yet-implemented `family inet "+
			"targeted-broadcast` (#4308). This is a neighbor-resolution drop, not a "+
			"pre-policy route drop.", RouteDropNotePrefix, class)
	}
	return fmt.Sprintf("%s address is %s — transit traffic with this address is "+
		"dropped at route lookup BEFORE security-policy evaluation, so this verdict "+
		"does not describe real forwarding (the packet is dropped at route regardless "+
		"of the matching policy / filter-accept log)", RouteDropNotePrefix, class)
}

// transitMartianClass is the #15238 A55-02 shared classifier: it mirrors
// the Rust transit martian sets (userspace-dp/src/afxdp/frame/
// addr_class.rs transit_src_is_martian / transit_dst_is_martian, gated
// pre-policy for transit dispositions in poll_descriptor/mod.rs) so
// `show security match-policies` flags a flow the helper drops before
// policy instead of reporting a plain permit. One classifier serves both
// sides. It returns "" for ordinary unicast. A nil IP (the operator
// omitted that side) is NOT classified: omitted != 0.0.0.0. The
// simulator has no routing domain, so the connected directed-broadcast
// test is the domain-free static-prefix scan
// (isDirectedBroadcastOfConnected, #11004: IPv4-only, prefix length
// 1..30 — /31 has no broadcast per RFC 3021; /32's all-ones host is the
// host itself; a nil cfg carries no connected prefixes).
//
// Class spellings are shared with the old dst-only list where the sets
// overlap; "this-network" (0.0.0.0/8), "reserved" (240.0.0.0/4), and
// "link-local" (169.254.0.0/16, fe80::/10) are the classes it missed.
func transitMartianClass(cfg *config.Config, ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0:
			return "this-network"
		case ip.IsMulticast():
			return "multicast"
		case ip.Equal(net.IPv4bcast):
			return "broadcast"
		case ip.IsLoopback():
			return "loopback"
		case ip.IsLinkLocalUnicast():
			return "link-local"
		case v4[0] >= 240:
			return "reserved"
		case isDirectedBroadcastOfConnected(cfg, ip):
			return "directed-broadcast"
		default:
			return ""
		}
	}
	switch {
	case ip.IsUnspecified():
		return "unspecified"
	case ip.IsLoopback():
		return "loopback"
	case ip.IsMulticast():
		return "multicast"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	default:
		return ""
	}
}

// routeDropClassForQuery stamps the transit martian advisory for a
// query: the source side is tested first (the helper's source gate
// precedes the destination gate on the new-flow path), then the
// destination. An unspecified destination (0.0.0.0 / ::) keeps its
// established #4373 "unspecified" spelling rather than the v4
// this-network arm, which 0.0.0.0 also satisfies.
func routeDropClassForQuery(cfg *config.Config, q Query) string {
	if class := transitMartianClass(cfg, q.SrcIP); class != "" {
		return class
	}
	if q.DstIP != nil && q.DstIP.IsUnspecified() {
		return "unspecified"
	}
	return transitMartianClass(cfg, q.DstIP)
}

// isDirectedBroadcastOfConnected reports whether dst is the all-ones host
// (subnet-directed broadcast) of any static connected prefix in cfg (#11004).
// It is the Go-simulator sibling of the Rust v4_addr_is_directed_broadcast
// helper (userspace-dp/src/afxdp/frame/addr_class.rs): broadcast equality
// (network | !mask == dst) already implies containment, so only the
// broadcast-equality and prefix-length guards remain. DHCP-learned addresses
// are runtime-only and invisible to the simulator, so only static
// unit.Addresses are scanned.
func isDirectedBroadcastOfConnected(cfg *config.Config, dst net.IP) bool {
	if cfg == nil {
		return false
	}
	dstV4 := dst.To4()
	if dstV4 == nil {
		return false
	}
	for _, ifc := range cfg.Interfaces.Interfaces {
		if ifc == nil {
			continue
		}
		for _, unit := range ifc.Units {
			if unit == nil {
				continue
			}
			for _, addr := range unit.Addresses {
				_, ipnet, err := net.ParseCIDR(strings.TrimSpace(addr))
				if err != nil || ipnet == nil {
					continue
				}
				if ipnet.IP.To4() == nil {
					continue
				}
				ones, bits := ipnet.Mask.Size()
				if bits != 32 || ones < 1 || ones >= 31 {
					continue
				}
				network := ipnet.IP.To4()
				mask := net.IP(ipnet.Mask).To4()
				if network == nil || mask == nil {
					continue
				}
				isBroadcast := true
				for i := range dstV4 {
					if dstV4[i] != network[i]|^mask[i] {
						isBroadcast = false
						break
					}
				}
				if isBroadcast {
					return true
				}
			}
		}
	}
	return false
}

// HostInboundActionString is the operator-facing verdict rendered for a
// HostInboundUnmatched result (#3285/#3375/#3627). The dataplane host gate
// returns None for an unmatched `to-zone junos-host` flow — no security policy
// governs it. Local delivery is instead gated by host-inbound-traffic
// system-services/protocols, which post-#3405 DEFAULT-DENIES a zone with no
// host-inbound-traffic stanza; the verdict must therefore NOT claim that
// delivery unconditionally proceeds (the pre-#3627 "local delivery proceeds"
// wording read as an admit even for a no-stanza default-deny zone). Both the
// REST and gRPC match-policies surfaces render this exact string (via
// DisplayAction) so a remote client never sees a blank verdict for the host
// path and the two transports never diverge.
const HostInboundActionString = "host-inbound (local delivery subject to host-inbound-traffic service admission — a zone with no host-inbound-traffic stanza denies by default; transit/global/default policy NOT applied)"

// HostInboundShowLine is the human-readable one-line explanation the CLI /
// `show` / `request` match-policies surfaces print (after a "No matching
// to-zone junos-host policy ..." header) for a HostInboundUnmatched result.
// Kept here as the SSOT so the three CLI/gRPC-show call sites cannot drift from
// each other or from HostInboundActionString (#3627). Like the action string it
// states that local delivery is gated by host-inbound-traffic admission
// (default-deny for a no-stanza zone), not that it unconditionally proceeds.
// UnzonedIngressActionString is the operator-facing verdict rendered for a
// query whose FROM zone is not a known zone (#8318). The runtime denies such a
// flow unconditionally (#6682) instead of consulting default-policy, so this
// must NOT render as "deny (default)" — on a permit-all box that would name the
// operator's default as the cause of a deny it did not produce.
const UnzonedIngressActionString = "deny (ingress zone unknown — transit on an interface in no zone is denied unconditionally; default-policy NOT applied)"

// UnzonedIngressShowLine is the human-readable one-line explanation the CLI /
// `show` / `request` match-policies surfaces print after an "Ingress zone
// unknown ..." header, kept here as the SSOT for the same reason
// HostInboundShowLine is.
const UnzonedIngressShowLine = "unzoned ingress: an interface in no zone resolves to the reserved zone id 0, which is ineligible for zone-pair, wildcard and junos-global policies; the dataplane denies rather than falling through to default-policy (#6682)"

// HostOriginatedActionString is the operator-facing verdict rendered for a
// `from-zone junos-host` (host-originated) query (#16805). Locally-generated
// traffic egresses via the kernel TX path and never traverses the AF_XDP RX
// policy gate (#3611 Piece A / #4230), so no security policy — transit,
// global, or default — is consulted for it; strict commit rejects both
// `from-zone junos-host` policy forms for exactly that reason. This must NOT
// render as the UnzonedIngress deny: junos-host is a reserved, KNOWN
// self-traffic context, not an unknown zone, and there is no enforcement
// effect to deny. Rendered by DisplayAction so REST and gRPC cannot diverge.
const HostOriginatedActionString = "not evaluated by security policy (host-originated: locally-generated traffic egresses via the kernel TX path, not the AF_XDP RX policy gate; transit/global/default policy NOT applied)"

// HostOriginatedShowLine is the human-readable one-line explanation the CLI /
// `show` / `request` match-policies surfaces print after a "Host-originated
// (from-zone junos-host) ..." header, kept here as the SSOT for the same
// reason HostInboundShowLine is (#16805).
const HostOriginatedShowLine = "host-originated: from-zone junos-host traffic is locally generated and egresses via the kernel TX path; it never traverses the RX policy gate, so no security policy is consulted (#3611/#4230)"

// UnzonedEgressActionString is the operator-facing verdict for a query whose
// TO zone is unknown. A resolved zone-0 egress is denied before the configured
// default-policy (#11067). The Match query has no FIB identity, so this string
// describes the resolved-egress verdict, not zero-identity NoRoute handling.
const UnzonedEgressActionString = "deny (egress zone unknown — resolved transit to an interface in no zone is denied unconditionally; default-policy NOT applied)"

// UnzonedEgressShowLine is the human-readable one-line explanation shared by
// CLI surfaces for an unknown TO zone. Match cannot distinguish a resolved
// egress from zero-identity NoRoute without a FIB input.
const UnzonedEgressShowLine = "unzoned egress: a resolved transit egress in no security zone is denied before default-policy (#11067); a NoRoute with no logical egress identity is not modeled by this simulator"

const HostInboundShowLine = "host-inbound: local delivery subject to host-inbound-traffic service admission (a zone with no host-inbound-traffic stanza denies by default; transit global/default-policy NOT applied)"

// ContentRejectedActionString is the operator-facing verdict rendered for a
// ContentRejected result (#3727) — the simulated config names application
// content (an unexpandable application-set) the userspace snapshot builder fails
// the WHOLE snapshot closed on. The runtime raises SnapshotIntegrityError and
// retains its previous-good snapshot (or fresh-boots default-deny), so no
// permit/deny/default verdict this config's policies would produce is actually
// enforced. The string must report that fail-closed retention rather than a
// fabricated answer. Rendered by DisplayAction so the REST and gRPC transports
// (which route the verdict through DisplayAction) cannot diverge or emit a
// misleading permit/deny for a config the dataplane never applies.
const ContentRejectedActionString = "policy content rejected by dataplane (fail-closed): the userspace helper cannot represent this config (see reasons), so it retains its previous-good snapshot or fresh-boots default-deny — no simulated permit/deny/default verdict is enforced"

// ContentRejectedShowLine is the human-readable one-line explanation the CLI /
// `show` / `request` match-policies surfaces print for a ContentRejected result
// (#3727), kept here as the SSOT so the CLI/gRPC-show call sites cannot drift
// from each other or from ContentRejectedActionString (mirrors HostInboundShowLine).
const ContentRejectedShowLine = "policy content rejected: the dataplane fails this config closed (retains previous-good snapshot / fresh-boots default-deny) and enforces none of its policies — the offending application content is listed below"

// DisplayAction renders the single operator-facing verdict string for a Result,
// shared by every match-policies surface (#3375) so the REST and gRPC
// transports cannot diverge. Before #3375 gRPC returned a BLANK action for the
// host-inbound and default-deny verdicts while REST returned explicit strings;
// routing both surfaces through this method keeps them in lockstep.
//
//   - ContentRejected -> ContentRejectedActionString (#3727), including when
//     an impossible tuple also carries the config-wide retention advisory
//     (#9993); this is the primary operator posture on every surface.
//   - UnsupportedTupleFamily -> UnsupportedTupleFamilyActionString
//   - HostInboundUnmatched -> HostInboundActionString
//   - HostOriginated -> HostOriginatedActionString (#16805)
//   - FunctionalZoneTransit -> FunctionalZoneTransitActionString (#19294)
//   - UnzonedIngress / UnzonedEgress -> their direction-specific deny strings
//   - no match (default-policy verdict) -> "<action> (default)"
//   - concrete policy match -> "<action>"
func (r Result) DisplayAction() string {
	switch {
	case r.FeedPublicationDebt:
		return r.FeedPublicationDebtNote()
	case r.GeoIPUnresolved:
		return r.GeoIPUnresolvedNote()
	case r.DynamicAppIndeterminate:
		return r.DynamicAppNote()
	case r.ContentRejected:
		return ContentRejectedActionString
	case r.UnsupportedTupleFamily:
		return UnsupportedTupleFamilyActionString
	case r.V4MappedCompatIngressDrop:
		return V4MappedCompatIngressDropActionString
	case r.HostInboundUnmatched:
		return HostInboundActionString
	case r.HostOriginated:
		return HostOriginatedActionString
	case r.FunctionalZoneTransit:
		return FunctionalZoneTransitActionString
	case r.UnzonedIngress:
		return UnzonedIngressActionString
	case r.UnzonedEgress:
		return UnzonedEgressActionString
	case !r.Matched:
		return ActionString(r.Action) + " (default)"
	default:
		return ActionString(r.Action)
	}
}

// UnsupportedTupleFamilyActionString is the operator-facing verdict rendered
// for a query whose source is IPv4 and destination is IPv6 (codex-182
// A10-b02-C1). NAT46 is not supported, so no forwarding path ever produces this
// tuple and the runtime matcher fails it closed; the simulator reports that
// rather than a fabricated per-side verdict.
const UnsupportedTupleFamilyActionString = "unsupported tuple: an IPv4 source with an IPv6 destination has no supported translation (NAT46 is not implemented), so the forwarding path never produces it and the runtime matcher fails closed — no simulated permit/deny/default verdict applies"

// V4MappedCompatIngressDropActionString is the operator-facing verdict
// rendered for a query carrying an IPv4-mapped (::ffff:0:0/96) or
// IPv4-compatible (::/96, excluding :: and ::1) IPv6 source or destination
// (#16803). The userspace helper drops such frames at ingress before any
// policy evaluation (#10686/#11669), so no simulated permit/deny/default
// verdict describes real forwarding for this tuple.
const V4MappedCompatIngressDropActionString = "dropped at ingress (v4-mapped/compatible IPv6, #10686): an IPv4-mapped (::ffff:0:0/96) or IPv4-compatible (::/96) IPv6 source or destination is dropped by the dataplane before security-policy evaluation — no simulated permit/deny/default verdict applies"

// V4MappedCompatIngressDropShowLine is the human-readable one-line
// explanation the CLI / `show` / `request` match-policies surfaces print
// for a V4MappedCompatIngressDrop result (#16803), kept here as the SSOT
// so the text call sites cannot drift from each other or from
// V4MappedCompatIngressDropActionString.
const V4MappedCompatIngressDropShowLine = "dropped at ingress: an IPv4-mapped (::ffff:0:0/96) or IPv4-compatible (::/96) IPv6 address is dropped before security-policy evaluation (#10686)"

// ipv6IsV4MappedOrCompat mirrors the Rust predicate
// ipv6_addr_is_v4_mapped_or_compat
// (userspace-dp/src/afxdp/frame/inspect.rs, #10686): true iff the 16-byte
// form is ::ffff:a.b.c.d (IPv4-mapped, ::ffff:0:0/96) or ::a.b.c.d with a
// zero first 96 bits (IPv4-compatible, ::/96), excluding :: (unspecified)
// and ::1 (loopback), which fall inside ::/96 numerically but are
// legitimate local addresses with their own handling.
func ipv6IsV4MappedOrCompat(ip net.IP) bool {
	b := ip.To16()
	if b == nil || len(b) != 16 {
		return false
	}
	// :: and ::1 exclusion (Rust is_unspecified / is_loopback).
	if b[15] <= 1 {
		allZero := true
		for _, o := range b[:15] {
			if o != 0 {
				allZero = false
				break
			}
		}
		if allZero {
			return false
		}
	}
	for _, o := range b[:10] {
		if o != 0 {
			return false
		}
	}
	// Mapped: bytes 10-11 are 0xff 0xff. Compatible: bytes 10-11 are zero.
	return (b[10] == 0xff && b[11] == 0xff) || (b[10] == 0 && b[11] == 0)
}

// querySideIsV4MappedOrCompat reports whether one query side is a
// v4-mapped/compatible IPv6 address for the #16803 ingress-drop gate. The
// family is colon-strict where the caller supplied it: a side hinted "v4"
// is never gated, and an UNHINTED side whose address folds via To4()
// (a genuine dotted-quad, or a net.IP-only caller's folded mapped
// literal) keeps the documented #6377 fallback and is never gated either
// — net.ParseIP renders both as the same ::ffff: 16-byte form, so bytes
// alone cannot separate them without the hint. A side hinted "v6", or an
// unhinted side that does not fold (ordinary v6, including the
// IPv4-compatible ::/96 form, whose To4() is nil), is tested on its
// 16-byte bytes. A nil side is an omitted wildcard, never gated.
func querySideIsV4MappedOrCompat(ip net.IP, fam string) bool {
	if ip == nil {
		return false
	}
	if fam == "v4" {
		return false
	}
	if fam == "" && ip.To4() != nil {
		return false
	}
	return ipv6IsV4MappedOrCompat(ip)
}

// queryHasV4MappedOrCompatSide is the #16803 gate predicate: any
// v6-family side (source OR destination, mirroring the Rust
// ipv6_frame_has_v4_mapped_or_compat SRC-OR-DST check) is v4-mapped or
// v4-compatible.
func queryHasV4MappedOrCompatSide(q Query) bool {
	return querySideIsV4MappedOrCompat(q.SrcIP, q.SrcFamily) ||
		querySideIsV4MappedOrCompat(q.DstIP, q.DstFamily)
}

// queryTupleFamily resolves the address family ("v4"/"v6"/"") of one side of a
// query for the unsupported-tuple gate. It prefers the colon-strict text hint
// (fam), which the caller derived from the RAW operator string via
// config.NATAddrFamily before net.ParseIP folded an IPv4-mapped IPv6 literal
// (#6377). When no hint is supplied (fam == "" — the net.IP-only callers, e.g.
// tests), it falls back to the To4() heuristic, which FOLDS a mapped literal to
// v4 (the pre-#6377 behavior). A nil ip with no hint is "" (unspecified). The
// gate only fires on a resolved ("v4","v6"), so a "" from either source is
// simply never the (v4,v6) shape.
func queryTupleFamily(ip net.IP, fam string) string {
	switch fam {
	case "v4", "v6":
		return fam
	}
	if ip == nil {
		return ""
	}
	if ip.To4() != nil {
		return "v4"
	}
	return "v6"
}

// Match runs the simulator against the active config and returns the verdict
// with the SAME precedence the runtime enforces (userspace-dp/src/policy.rs
// evaluate_policy_result_with_icmp / try_match_rule), first-match terminating:
//
//  1. exact zone-pair (both zones concrete)
//  2. single-wildcard tier — `from-zone any to-zone <X>` and
//     `from-zone <X> to-zone any`, MERGED in config order (#3090)
//  3. both-any — `from-zone any to-zone any` (#3090)
//  4. global (`junos-global`), gated by the optional `match from-zone` /
//     `match to-zone` scope (#3148); an empty/`any` scope applies to every
//     zone, an undefined-zone scope fails closed (matches nothing)
//  5. configured default-policy
//
// A `to-zone junos-host` query is host-bound and takes the separate host-gate
// path (matchJunosHost, #3285): exact ingress->junos-host then
// `from-zone any`->junos-host, with NO global/default transit fallback.
func Match(cfg *config.Config, q Query) (res Result) {
	if note := postNATInputNote(cfg); note != "" {
		defer func() {
			res.PostNATInputNote = note
		}()
	}
	// codex-182 A10-b02-C1: an IPv4 source with an IPv6 destination is a tuple
	// the forwarding path never produces — NAT46 is unsupported, so no inbound
	// translation yields a v4 source with a v6 destination — and the runtime
	// matcher fails it closed (userspace-dp/src/policy.rs try_match_rule rejects
	// the (V4 src, V6 dst) arm). matchAddr evaluates the two address sides
	// INDEPENDENTLY below, so without this gate the simulator could return a
	// concrete permit/deny/default verdict for a packet shape the runtime can
	// never see. Reject it up front — this single shared entry point serves
	// every transport (CLI, REST, gRPC MatchPolicies), so the fix covers all
	// three. Both sides must be specified; the reverse (V6 src, V4 dst) NAT64
	// arm and every same-family tuple fall through unchanged.
	//
	// Family is COLON-STRICT (#6377): each side is resolved by queryTupleFamily,
	// which prefers the caller's q.SrcFamily/q.DstFamily text hint (derived from
	// the RAW operator string via config.NATAddrFamily before net.ParseIP folded
	// it) and falls back to To4() only when no hint is supplied. This closes the
	// #5720 fold: net.ParseIP("::ffff:192.0.2.1").To4() is NON-nil, so before
	// #6377 a source authored as the IPv4-mapped literal `::ffff:192.0.2.1` was
	// classified V4 here and `::ffff:192.0.2.1 -> 2001:db8::1` was FALSELY flagged
	// an unsupported (V4 src, V6 dst) tuple, diverging from the colon-strict
	// runtime matcher (userspace-dp/src/policy.rs) that sees a same-family V6/V6
	// tuple. All FIVE Query builders (cli_request_testcmd.go, cli_show_
	// security.go, server_show_firewall.go, server_cluster.go, api/security.go)
	// now thread the text family, so the mapped source yields "v6" and falls
	// through to normal evaluation. This is the same Go/Rust family-parity
	// convention the NAT compile gate uses (config.NATAddrFamily / natAddrFamily
	// in pkg/config/compiler_nat_helpers.go: family keyed on the presence of a
	// ':' in the ORIGINAL text). A net.IP-only caller that supplies no hint keeps
	// the pre-#6377 To4() behavior for that side.
	if q.SrcIP != nil && q.DstIP != nil &&
		queryTupleFamily(q.SrcIP, q.SrcFamily) == "v4" &&
		queryTupleFamily(q.DstIP, q.DstFamily) == "v6" {
		// #9993: ContentRejected is a CONFIG-WIDE retention advisory, so it
		// must still ride an UnsupportedTuple result. The tuple gate has to
		// remain first — the tuple verdict is conservative and independent of
		// policy evaluation — but the runtime's snapshot-retention state must
		// not disappear merely because this query is impossible. Mirror the
		// #4373 defer-stamp pattern so the advisory is additive; when both
		// flags are present, ContentRejected wins DisplayAction precedence
		// while UnsupportedTupleFamily and conservative Action remain intact.
		if cfg != nil {
			snapshot, _ := querySnapshotFor(cfg, q.FeedOverlay)
			if len(snapshot.rejectionReasons) > 0 {
				defer func() {
					res.ContentRejected = true
					res.ContentRejectionReasons = slices.Clone(snapshot.rejectionReasons)
				}()
			}
		}
		return Result{UnsupportedTupleFamily: true, Action: config.PolicyDeny}
	}
	// #16803 (#10686/#11669): an IPv4-mapped (::ffff:0:0/96) or
	// IPv4-compatible (::/96, excluding :: and ::1) IPv6 source OR
	// destination is dropped by the userspace helper at ingress BEFORE
	// VLAN/zone/session/NAT/policy evaluation
	// (ipv6_frame_has_v4_mapped_or_compat in poll_descriptor/mod.rs; the
	// decapsulated/injected path re-checks after decapsulation). The gate
	// precedes the host-bound/transit disposition split, so it applies to
	// host-bound (junos-host) queries too. Host-originated queries are
	// exempt: locally-generated traffic egresses via the kernel TX path
	// (#16805) and never traverses the RX gate, so assigning that verdict
	// would fabricate a forwarding stage that does not run.
	// Return the first-class ingress-drop verdict instead of certifying a
	// policy verdict the runtime never reaches. This runs after the
	// (V4 src, V6 dst) unsupported-tuple gate: the two are disjoint by
	// family resolution (a mapped side hinted colon-strict "v6" never
	// resolves "v4" for that gate, and a genuine v4 side is never
	// mapped/compat), so ordering between them cannot mask either.
	// ContentRejected rides additively exactly as on the tuple gate
	// (#9993). The WireGuard-underlay exemption in the Rust gate (a UDP
	// datagram to a locally-owned WG listen port is kernel/control-socket
	// traffic, not policy-evaluated inner traffic) has no Query input and
	// cannot be modelled here; an operator querying that exact underlay
	// tuple still reads this ingress-drop verdict, which is the correct
	// policy-stage answer — the underlay datagram itself is never
	// policy-evaluated either.
	if q.FromZone != JunosHostZone && queryHasV4MappedOrCompatSide(q) {
		if cfg != nil {
			snapshot, _ := querySnapshotFor(cfg, q.FeedOverlay)
			if len(snapshot.rejectionReasons) > 0 {
				defer func() {
					res.ContentRejected = true
					res.ContentRejectionReasons = slices.Clone(snapshot.rejectionReasons)
				}()
			}
		}
		return Result{V4MappedCompatIngressDrop: true, Action: config.PolicyDeny}
	}
	// #4373 (E4/H2/H7): multicast / broadcast / unspecified / loopback transit
	// destinations are dropped at ROUTE LOOKUP before policy. #11004 adds a
	// directed-broadcast neighbor-delivery caveat: when the connected route wins,
	// policy is evaluated on its egress before neighbor resolution fails.
	// #15238 A55-02: the stamp now covers the full Rust transit martian sets
	// on BOTH sides (source and destination) via transitMartianClass, matching
	// the helper's pre-policy src/dst gates. Stamp the advisory onto every
	// Result via defer, without threading it through each construction.
	// Host-bound (junos-host) queries use the local-delivery gate rather
	// than transit routing and are exempt. Host-ORIGINATED queries
	// (from-zone junos-host, #16805) are exempt too: locally-generated
	// traffic egresses via the kernel TX path and is never routed at the
	// RX gate, so stamping a route-drop advisory on its verdict would
	// fabricate a forwarding stage that never runs.
	if q.ToZone != JunosHostZone && q.FromZone != JunosHostZone {
		if class := routeDropClassForQuery(cfg, q); class != "" {
			defer func() {
				res.RouteDropBeforePolicy = true
				res.RouteDropClass = class
			}()
		}
	}
	if cfg == nil {
		return Result{DefaultUsed: true, Action: config.PolicyDeny}
	}

	// #3727/#4394: the runtime snapshot builder fails the WHOLE snapshot closed
	// when any policy references content the userspace matcher cannot represent —
	// an unexpandable application-set (#3727), a protocol-less application, an
	// unrepresentable protocol/port, an undefined application reference, or an
	// unresolvable address (#4394). In every such case the builder poisons the
	// rule with the reserved __unsupported__ / __unsupported_address__ sentinel
	// (or the app-catalog build errors), which the helper integrity preflight
	// rejects (SnapshotIntegrityError), so the dataplane retains its
	// previous-good snapshot or fresh-boots default-deny and enforces NONE of
	// this config. matchApp/matchAddr used to SILENTLY SKIP the unrepresentable
	// term (a per-term no-match) and fall through to a later rule / default-policy,
	// so the simulator reported a permit/deny/default verdict the dataplane never
	// certifies — under a default-permit it under-reported a fail-closed config as
	// PERMIT. Detect the same fail-closed set up front, config-wide (the shared
	// dpuserspace.PolicyContentRejectionReasons SSOT, feed-aware via q.FeedOverlay),
	// BEFORE any per-tier / host-gate evaluation, so every query for the config
	// reports the runtime's retention rather than a fabricated answer.
	snapshot, _ := querySnapshotFor(cfg, q.FeedOverlay)
	if len(snapshot.rejectionReasons) > 0 {
		return Result{
			ContentRejected:         true,
			ContentRejectionReasons: slices.Clone(snapshot.rejectionReasons),
			Action:                  config.PolicyDeny,
		}
	}

	// #3331: resolve the stable runtime policy-ID namespace once, up front. It
	// is part of the cached query snapshot and matches the dataplane's ID walk.
	ids := snapshot.policyIDs
	addressMemo := addressExpansionMemo{snapshot: snapshot}
	if q.GeoIP != nil {
		defer func() {
			if addressMemo.geoConsulted {
				res.GeoIPGeneration = q.GeoIP.Generation
			}
		}()
	}
	if len(q.FeedPublicationDebt) > 0 {
		addressMemo.publicationDebt = q.FeedPublicationDebt
		defer func() {
			if len(addressMemo.consultedPublicationDebt) == 0 {
				return
			}
			names := make([]string, 0, len(addressMemo.consultedPublicationDebt))
			for name := range addressMemo.consultedPublicationDebt {
				names = append(names, name)
			}
			sort.Strings(names)
			res = Result{
				FeedPublicationDebt:      true,
				FeedPublicationDebtNames: names,
				Action:                   config.PolicyDeny,
			}
		}()
	}
	addressMemoPtr := &addressMemo

	// #16805: host-ORIGINATED traffic (from-zone junos-host) is never
	// evaluated by the security-policy RX gate — it egresses via the kernel
	// TX path (#3611 Piece A / #4230), and strict commit rejects both
	// `from-zone junos-host` policy forms. This must be checked BEFORE the
	// host-bound branch: a junos-host -> junos-host query is still
	// host-originated (the from-axis governs), not an inbound host-gate
	// query. It must also precede the zoneKnown gates below: junos-host is
	// not in cfg.Security.Zones, so without this arm the query falls into
	// UnzonedIngress and falsely reports an unknown-ingress-zone deny for
	// traffic no policy ever sees. Only the config-wide retention posture
	// (ContentRejected, stamped above) outranks it, as for every verdict.
	if q.FromZone == JunosHostZone {
		return Result{HostOriginated: true, Action: config.PolicyDeny}
	}

	// #3285: host-bound (LocalDelivery) traffic is governed by the dataplane's
	// host gate, which does NOT apply transit global/default fallback. Branch
	// before the transit tiers so that invariant cannot regress.
	if q.ToZone == JunosHostZone {
		return matchJunosHostWithMemo(cfg, q, snapshot, addressMemoPtr)
	}

	// #16831/#19294: a functional zone (`security zones functional-zone
	// management`) is host-only — traffic entering or leaving it does not match
	// policies and cannot transit. Mirrors evaluate_policy_result_counted and
	// count_policy_evaluation_result (policy.rs): deny BEFORE exact zone-pair,
	// wildcard, global, default-policy, and unzoned gates.
	if isFunctionalZone(cfg, q.FromZone) || isFunctionalZone(cfg, q.ToZone) {
		return Result{FunctionalZoneTransit: true, Action: config.PolicyDeny}
	}

	// #3355: zone id 0 makes a query ineligible for every transit tier, on
	// either side. An undefined query zone is the simulator analogue of id 0.
	// #8318/#11067: after that shared eligibility gate, BOTH unzoned directions
	// are terminal denies in the dataplane: #6682 denies an unknown ingress,
	// and #11067 denies a resolved egress. The Go query has no FIB or logical
	// egress identity, so it cannot recognize the narrower zero-identity NoRoute
	// case that preserves the dataplane's default-policy decision.
	if !zoneKnown(cfg, q.FromZone) {
		return Result{UnzonedIngress: true, Action: config.PolicyDeny}
	}
	if !zoneKnown(cfg, q.ToZone) {
		return Result{UnzonedEgress: true, Action: config.PolicyDeny}
	}

	// #5572: while walking the transit tiers in first-match precedence order,
	// remember the FIRST port-bearing DENY/REJECT a non-first fragment SKIPPED
	// (overlapping L3, L4-constrained term inapplicable), mirroring the
	// dataplane's #4569 note_skipped_frag_deny. `matchOr` then reproduces
	// apply_frag_deny_override: a matched PERMIT with an earlier skipped
	// overlapping deny is OVERRIDDEN to that deny. For a normal (L4-present)
	// query q.NonFirstFragment is false, so both are inert and the walk is
	// byte-identical to before.
	//
	// #6576: the machinery now lives on the shared fragDenyTracker so the host
	// walk (matchJunosHost) uses the SAME implementation instead of silently
	// lacking one.
	frag := newFragDenyTrackerWithMemo(cfg, q, snapshot, addressMemoPtr)
	noteFrag := frag.note
	matchOr := frag.override

	var dynCandidates []string
	dynCandidateSeen := map[string]struct{}{}
	recordDynCandidate := func(name string) {
		if _, ok := dynCandidateSeen[name]; !ok {
			dynCandidateSeen[name] = struct{}{}
			dynCandidates = append(dynCandidates, name)
		}
	}
	var geoUnresolved []string
	geoUnresolvedSeen := map[string]struct{}{}
	recordGeoUnresolved := func(name string) {
		if _, ok := geoUnresolvedSeen[name]; !ok {
			geoUnresolvedSeen[name] = struct{}{}
			geoUnresolved = append(geoUnresolved, name)
		}
	}
	unresolvedResult := func() (Result, bool) {
		if len(geoUnresolved) > 0 {
			return Result{
				GeoIPUnresolved:         true,
				GeoIPUnresolvedPolicies: geoUnresolved,
				GeoIPUnresolvedReason:   addressMemoPtr.geoUnresolvedReason,
				Action:                  config.PolicyDeny,
			}, true
		}
		if len(dynCandidates) > 0 {
			return Result{
				DynamicAppIndeterminate:     true,
				DynamicAppCandidatePolicies: dynCandidates,
				Action:                      config.PolicyDeny,
			}, true
		}
		return Result{}, false
	}

	// Transit zone-pair tiers (#17075): ONE stream walk replaces the three
	// hand-written tier loops. ZonePairStream yields exact, then
	// single-wildcard (both shapes merged in config order, #3090 — the
	// dataplane two-pointer-merges its from_any/to_any index buckets by
	// global rule index and the snapshot builder emits sets in slice order,
	// so config order within the tier reproduces that merge exactly), then
	// both-any, first match wins.
	for ref := range ZonePairStream(ConfigZonePairStanzas(cfg), q.FromZone, q.ToZone, StreamTransit) {
		dq := snapshot.dnsQuarantineFor(ref.SetIdx, ref.SliceIdx)
		switch ruleMatchOutcomeWithMemo(cfg, q, ref.Policy, dq, addressMemoPtr) {
		case ruleMatchYes:
			if r, ok := unresolvedResult(); ok {
				return r
			}
			return matchOr(matchedResult(ids, ref.Policy, dq, false, ref.From, ref.To, ref.SetIdx, ref.SliceIdx))
		case ruleMatchGeoUnresolved:
			recordGeoUnresolved(ref.Policy.Name)
		case ruleMatchDynamicIndeterminate:
			recordDynCandidate(ref.Policy.Name)
		default:
			if len(dynCandidates) == 0 && len(geoUnresolved) == 0 {
				noteFrag(ref.Policy, dq, false, ref.From, ref.To, ref.SetIdx, ref.SliceIdx)
			}
		}
	}

	// Tier 4: global policies (junos-global), in config order, gated by the
	// optional #3148 from-zone/to-zone match scope. The runtime policy-ID
	// namespace places global policies in the policy set that immediately
	// follows the last zone-pair set (walkPolicyRuleSlots), i.e. policySetID ==
	// len(cfg.Security.Policies); use that as the RuntimePolicyIDs lookup key.
	globalSetIdx := len(cfg.Security.Policies)
	for sliceIdx, pol := range cfg.Security.GlobalPolicies {
		if pol == nil {
			continue
		}
		if !globalScopeSetMatches(cfg, pol.Match.FromZones, q.FromZone) ||
			!globalScopeSetMatches(cfg, pol.Match.ToZones, q.ToZone) {
			continue
		}
		// A global policy's scope is its `match from-zone`/`match to-zone` SET
		// (empty = all zones), NOT the surrounding stanza. Report the CONCRETE
		// flow zone the packet traversed (or "" for a wildcard side, rendered
		// "any") so a multi-zone scope keeps a single concrete zone per column —
		// never a joined label (#3331/#3148/#4626 A10).
		gFrom := reportedScopeZone(pol.Match.FromZones, q.FromZone)
		gTo := reportedScopeZone(pol.Match.ToZones, q.ToZone)
		dq := snapshot.dnsQuarantineFor(globalSetIdx, sliceIdx)
		switch ruleMatchOutcomeWithMemo(cfg, q, pol, dq, addressMemoPtr) {
		case ruleMatchYes:
			if r, ok := unresolvedResult(); ok {
				return r
			}
			return matchOr(matchedResult(ids, pol, dq, true, gFrom, gTo, globalSetIdx, sliceIdx))
		case ruleMatchGeoUnresolved:
			recordGeoUnresolved(pol.Name)
		case ruleMatchDynamicIndeterminate:
			recordDynCandidate(pol.Name)
		default:
			if len(dynCandidates) == 0 && len(geoUnresolved) == 0 {
				noteFrag(pol, dq, true, gFrom, gTo, globalSetIdx, sliceIdx)
			}
		}
	}
	if r, ok := unresolvedResult(); ok {
		return r
	}

	// Tier 5: configured default-policy (NOT a hard-coded deny).
	//
	// #5572: a flowless fragment that reaches the implicit default still fails
	// closed against an overlapping port-bearing DENY it skipped when the default
	// is PERMIT — mirroring the dataplane's post-walk #4569 override. A
	// default-DENY/REJECT already drops, so the override only matters for
	// default-permit; when no deny was skipped this is inert.
	if cfg.Security.DefaultPolicy == config.PolicyPermit {
		return frag.overridePermissiveTerminal(Result{DefaultUsed: true, Action: cfg.Security.DefaultPolicy})
	}
	return Result{DefaultUsed: true, Action: cfg.Security.DefaultPolicy}
}

// matchJunosHost mirrors the dataplane host gate evaluate_junos_host_policy
// (policy.rs) for a `to-zone junos-host` query (#3285). It consults, in Junos
// most-specific-first order: exact `from-zone <ingress> to-zone junos-host`
// rules for a defined ingress zone, then the `from-zone any to-zone junos-host`
// wildcard, then a GLOBAL policy `match to-zone junos-host` (#3639 / #3611
// Piece B). Zone 0 skips only the exact-pair tier; from-any and unscoped global
// host policies can still explicitly govern unknown ingress (#10644). There is
// NO implicit host default-deny and NO transit-default fallback: an unmatched
// host-bound flow falls through to local delivery (the management lifeline
// guarantee), so the simulator returns HostInboundUnmatched rather than
// inheriting the transit default verdict. `to-zone any` and `from-zone any
// to-zone any` transit wildcards are deliberately NOT pulled onto the host
// path, matching the runtime gate — only a global explicitly scoped to
// `to-zone junos-host` is consulted.
func matchJunosHostWithMemo(
	cfg *config.Config,
	q Query,
	snapshot *policyQuerySnapshot,
	addressMemo *addressExpansionMemo,
) Result {
	ids := snapshot.policyIDs
	// #3627 B1a: classify the ingress zone's host-inbound-traffic admission for
	// this tuple ONCE and attach it to every Result this host path returns, so a
	// host-inbound verdict names the admitting service/protocol token (or reports
	// deny / global-accept / indeterminate) rather than the fixed
	// "subject to host-inbound-traffic" string. This is additional context, not a
	// verdict tier — it never changes the match outcome (#3285 host gate has no
	// transit fallback).
	hi := hostInboundAdmission(cfg, q)
	withHI := func(r Result) Result {
		r.HostInbound = hi
		return r
	}

	// #16831/#19240/#19294: a Junos functional zone is host-only and
	// policy-exempt on the host-bound path too, mirroring
	// evaluate_junos_host_policy_l3_aware_at_with_hit_count (policy.rs).
	// Short-circuit before exact, from-any, host-global, and fragment tiers so
	// host-bound management traffic is governed solely by host-inbound-traffic
	// + lo0 filter and cannot match a device-wide `to-zone junos-host` DENY.
	if isFunctionalZone(cfg, q.FromZone) {
		return withHI(Result{HostInboundUnmatched: true})
	}

	// An unknown/undefined ingress resolves to runtime zone id 0. It cannot
	// match an exact zone-pair, but the runtime still evaluates from-any and
	// unscoped global junos-host rules for that id (#10644). Keep the exact tier
	// guarded below and allow the remaining tiers to run; local delivery is
	// still the no-match fallback.

	// #6576: track a port-bearing DENY/REJECT this walk SKIPS because a
	// non-first fragment carries no L4 header, exactly as the transit walk
	// does — the host gate learned this in #6465 (policy.rs) and the Go mirror
	// did not follow.
	frag := newFragDenyTrackerWithMemo(cfg, q, snapshot, addressMemo)

	var dynCandidates []string
	dynCandidateSeen := map[string]struct{}{}
	recordDynCandidate := func(name string) {
		if _, ok := dynCandidateSeen[name]; !ok {
			dynCandidateSeen[name] = struct{}{}
			dynCandidates = append(dynCandidates, name)
		}
	}
	var geoUnresolved []string
	geoUnresolvedSeen := map[string]struct{}{}
	recordGeoUnresolved := func(name string) {
		if _, ok := geoUnresolvedSeen[name]; !ok {
			geoUnresolvedSeen[name] = struct{}{}
			geoUnresolved = append(geoUnresolved, name)
		}
	}
	unresolvedResult := func() (Result, bool) {
		if len(geoUnresolved) > 0 {
			return Result{
				GeoIPUnresolved:         true,
				GeoIPUnresolvedPolicies: geoUnresolved,
				GeoIPUnresolvedReason:   addressMemo.geoUnresolvedReason,
				Action:                  config.PolicyDeny,
			}, true
		}
		if len(dynCandidates) > 0 {
			return Result{
				DynamicAppIndeterminate:     true,
				DynamicAppCandidatePolicies: dynCandidates,
				Action:                      config.PolicyDeny,
			}, true
		}
		return Result{}, false
	}

	// Host zone-pair tiers (#17075): ONE stream walk. The stream yields the
	// exact ingress -> junos-host tier (tier 0) then any -> junos-host
	// (tier 1). Runtime zone id 0 is not eligible for the exact tier, even if
	// a malformed or leniently loaded config contains a policy named for the
	// query's unknown zone, so exact refs are skipped for unknown ingress;
	// the from-any tier still runs (#10644).
	ingressKnown := zoneKnown(cfg, q.FromZone)
	for ref := range ZonePairStream(ConfigZonePairStanzas(cfg), q.FromZone, q.ToZone, StreamHost) {
		if ref.Tier == 0 && !ingressKnown {
			continue
		}
		dq := snapshot.dnsQuarantineFor(ref.SetIdx, ref.SliceIdx)
		switch ruleMatchOutcomeWithMemo(cfg, q, ref.Policy, dq, addressMemo) {
		case ruleMatchYes:
			if r, ok := unresolvedResult(); ok {
				return withHI(r)
			}
			return withHI(frag.override(matchedResult(ids, ref.Policy, dq, false, ref.From, ref.To, ref.SetIdx, ref.SliceIdx)))
		case ruleMatchGeoUnresolved:
			recordGeoUnresolved(ref.Policy.Name)
		case ruleMatchDynamicIndeterminate:
			recordDynCandidate(ref.Policy.Name)
		default:
			if len(dynCandidates) == 0 && len(geoUnresolved) == 0 {
				frag.note(ref.Policy, dq, false, ref.From, ref.To, ref.SetIdx, ref.SliceIdx)
			}
		}
	}
	// #3639 / #3611 Piece B: a GLOBAL policy `match to-zone junos-host`
	// (host-INBOUND) governs host-bound traffic in the GLOBAL tier — consulted
	// LAST, after the exact `from-zone <ingress> to-zone junos-host` pair and
	// the `from-zone any to-zone junos-host` wildcard, mirroring the dataplane
	// (evaluate_junos_host_policy_l3_aware) and transit-policy precedence (a
	// global policy is least-specific and never jumps ahead of a zone-pair
	// rule). The optional `match from-zone` scope still restricts by ingress
	// zone (empty / "any" = every zone). We select on IsHostToZoneScope
	// (ToZones == ["junos-host"]) directly rather than globalScopeSetMatches
	// because junos-host is not a defined zone in cfg.Security.Zones
	// (globalScopeSetMatches would fail it closed). A `match
	// from-zone junos-host` global (host-ORIGINATED) is rejected at commit and
	// never reaches this host-inbound path (#3611 Piece A).
	globalSetIdx := len(cfg.Security.Policies)
	for sliceIdx, pol := range cfg.Security.GlobalPolicies {
		if pol == nil || !config.IsHostToZoneScope(pol.Match.ToZones) {
			continue
		}
		if !globalScopeSetMatches(cfg, pol.Match.FromZones, q.FromZone) {
			continue
		}
		gFrom := reportedScopeZone(pol.Match.FromZones, q.FromZone)
		gTo := reportedScopeZone(pol.Match.ToZones, q.ToZone)
		dq := snapshot.dnsQuarantineFor(globalSetIdx, sliceIdx)
		switch ruleMatchOutcomeWithMemo(cfg, q, pol, dq, addressMemo) {
		case ruleMatchYes:
			if r, ok := unresolvedResult(); ok {
				return withHI(r)
			}
			return withHI(frag.override(matchedResult(ids, pol, dq, true, gFrom, gTo, globalSetIdx, sliceIdx)))
		case ruleMatchGeoUnresolved:
			recordGeoUnresolved(pol.Name)
		case ruleMatchDynamicIndeterminate:
			recordDynCandidate(pol.Name)
		default:
			if len(dynCandidates) == 0 && len(geoUnresolved) == 0 {
				frag.note(pol, dq, true, gFrom, gTo, globalSetIdx, sliceIdx)
			}
		}
	}
	if r, ok := unresolvedResult(); ok {
		return withHI(r)
	}
	// No host-bound rule matched: local delivery proceeds. Do NOT fall through
	// to the transit default — the dataplane host gate returns None here.
	//
	// #6576: that delivery is PERMIT-LIKE, so a non-first fragment that skipped
	// an overlapping port-bearing DENY fails closed against it instead —
	// mirroring the #6465 post-walk arm in evaluate_junos_host_policy. Inert
	// for an ordinary L4 query, which never records a candidate, so the
	// management lifeline is unchanged.
	return withHI(frag.overridePermissiveTerminal(Result{HostInboundUnmatched: true}))
}

// hostInboundAdmission classifies the ingress zone's host-inbound-traffic
// admission for a host-bound query tuple (#3627 B1a). It resolves the query's
// protocol via appid.ProtocolNumber (empty = unspecified) and the address family
// from the destination (then source) IP, and delegates to the SSOT-backed
// dataplane/userspace classifier. Returns nil for a nil config.
//
// #6377: the family is COLON-STRICT — ipFamilyStrict prefers the caller's
// DstFamily/SrcFamily hint, so a mapped-v6 host-inbound destination (e.g. a
// DHCPv6 flow to the firewall authored as ::ffff:...) is classified ip6, not
// folded to ip by To4(). A family-scoped token (dhcpv6=ip6, dhcp=ip; ping's
// ICMP vs ICMPv6 type) would otherwise be mis-admitted in the simulator.
func hostInboundAdmission(cfg *config.Config, q Query) *dpuserspace.HostInboundAdmission {
	if cfg == nil {
		return nil
	}
	proto, hasProto := appid.ProtocolNumber(q.Protocol)
	family := ""
	switch {
	case q.DstIP != nil:
		family = ipFamilyStrict(q.DstIP, q.DstFamily)
	case q.SrcIP != nil:
		family = ipFamilyStrict(q.SrcIP, q.SrcFamily)
	}
	// #5579: when the query names an ingress interface, scope the host-inbound
	// classification to THAT interface's effective view (admit vs deny for the
	// interface, not a zone-wide first-admit fold). The ref is validated against
	// the config at the operator surface before the Query is built. Without the
	// selector, the zone-scoped classifier reports HostInboundAmbiguous if the
	// zone's per-interface views disagree.
	if q.IngressInterface != "" {
		adm := dpuserspace.ClassifyHostInboundForInterface(cfg, q.FromZone, q.IngressInterface, proto, hasProto, portValue(q.DstPort), q.DstPort != nil, q.ICMPType, family)
		return &adm
	}
	adm := dpuserspace.ClassifyHostInbound(cfg, q.FromZone, proto, hasProto, portValue(q.DstPort), q.DstPort != nil, q.ICMPType, family)
	return &adm
}

// ipFamily returns the nft-style family token ("ip" / "ip6") for an IP, matching
// the family spelling the host-inbound SSOT and views use.
func ipFamily(ip net.IP) string {
	if ip.To4() != nil {
		return "ip"
	}
	return "ip6"
}

// ipFamilyStrict returns the nft-style family token ("ip" / "ip6") but keys on
// the colon-strict family hint (fam, "v4"/"v6"/"") when present, so an
// IPv4-mapped IPv6 literal is classified ip6 rather than folded to ip by To4()
// (#6377). With no hint (fam == "" — net.IP-only callers) it is byte-identical
// to ipFamily. The caller invokes this only for a non-nil ip, so
// queryTupleFamily always resolves to "v4"/"v6" here.
func ipFamilyStrict(ip net.IP, fam string) string {
	if queryTupleFamily(ip, fam) == "v4" {
		return "ip"
	}
	return "ip6"
}

// ZonePairPolicyFilter holds a prepared zone-pair display selector. Resolve
// zone validity once per render so walking many policy sets does not recompute
// the quarantine projection for every stanza.
type ZonePairPolicyFilter struct {
	filterFrom, filterTo           string
	unknownFrom, unknownTo         bool
	quarantinedFrom, quarantinedTo bool
	functionalFrom, functionalTo   bool
	functionalZones                map[string]struct{}
	literalAny                     bool
}

// NewZonePairPolicyFilter prepares a selector using the configured zone
// inventory and its runtime quarantine projection.
func NewZonePairPolicyFilter(cfg *config.Config, filterFrom, filterTo string) ZonePairPolicyFilter {
	f := ZonePairPolicyFilter{
		filterFrom: filterFrom,
		filterTo:   filterTo,
		literalAny: filterFrom == "any" || filterTo == "any",
	}
	if filterFrom == "" && filterTo == "" {
		return f
	}
	var quarantined map[string]struct{}
	if cfg != nil {
		quarantined = quarantinedZoneNames(cfg)
		for name, z := range cfg.Security.Zones {
			if z == nil || !z.Functional {
				continue
			}
			if _, isQuarantined := quarantined[name]; isQuarantined {
				continue
			}
			if f.functionalZones == nil {
				f.functionalZones = make(map[string]struct{})
			}
			f.functionalZones[name] = struct{}{}
		}
	}
	filterZoneState := func(zone string) (known, defined bool) {
		if cfg == nil {
			return false, false
		}
		_, defined = cfg.Security.Zones[zone]
		if !defined {
			return false, false
		}
		_, isQuarantined := quarantined[zone]
		return !isQuarantined, true
	}
	if filterFrom != "" && filterFrom != "any" {
		known, defined := filterZoneState(filterFrom)
		f.unknownFrom = !known
		f.quarantinedFrom = f.unknownFrom && defined
		_, f.functionalFrom = f.functionalZones[filterFrom]
	}
	if filterTo != "" && filterTo != "any" && filterTo != JunosHostZone {
		known, defined := filterZoneState(filterTo)
		f.unknownTo = !known
		f.quarantinedTo = f.unknownTo && defined
		_, f.functionalTo = f.functionalZones[filterTo]
	}
	return f
}

// ZonePairPolicyAppliesToFilterPair reports whether a zone-pair policy stanza
// participates in a filtered view. A zone-pair wildcard is only the explicit
// "any" token; an empty configured zone is not a wildcard.
//
// #12094 F1: the host gate consults ONLY the exact `<from> -> junos-host` pair,
// then `any -> junos-host` — `to-zone any` and `any -> any` transit wildcards
// are deliberately NOT pulled onto the host path, which has no implicit
// default-deny. Exclude every stanza with toZone == "any" from a host-bound
// view, or transit denies appear to govern traffic the runtime delivers locally.
//
// #12094 F4: literal `any` filters and undefined/quarantined filters do not
// expand transit wildcard tiers. Literal `any` filters retain the base literal
// match for authored stanzas. A quarantined filter can still show its exact
// authored pair; gRPC hit-count/detail and local hit-count/detail mark it
// quarantined, while local brief/standard and remote views do not render
// quarantine state (a pre-existing gap). The host gate is separate: it can
// apply `from-zone any to-zone junos-host` to unknown ingress, but never pulls
// in a transit `to-zone any` stanza.
func ZonePairPolicyAppliesToFilterPair(filter ZonePairPolicyFilter, fromZone, toZone string) bool {
	if filter.functionalFrom || filter.functionalTo {
		return false
	}
	if (filter.filterFrom != "" || filter.filterTo != "") && !filter.quarantinedFrom && !filter.quarantinedTo {
		if _, dead := filter.functionalZones[fromZone]; dead {
			return false
		}
		if _, dead := filter.functionalZones[toZone]; dead {
			return false
		}
	}
	if filter.filterTo == JunosHostZone && toZone == "any" {
		return false
	}
	if filter.filterTo == JunosHostZone && filter.unknownFrom {
		if fromZone == "any" && toZone == JunosHostZone {
			return true
		}
		if !filter.quarantinedFrom {
			return false
		}
	}
	if (filter.unknownFrom && !filter.quarantinedFrom) ||
		(filter.unknownTo && !filter.quarantinedTo) {
		return false
	}
	if filter.quarantinedFrom || filter.quarantinedTo {
		if fromZone == "any" || toZone == "any" {
			return false
		}
		if filter.filterFrom != "" && fromZone != filter.filterFrom {
			return false
		}
		if filter.filterTo != "" && toZone != filter.filterTo {
			return false
		}
		return true
	}
	if filter.literalAny && filter.filterTo != JunosHostZone {
		return (filter.filterFrom == "" || fromZone == filter.filterFrom) &&
			(filter.filterTo == "" || toZone == filter.filterTo)
	}
	axisApplies := func(zone, selected string) bool {
		return selected == "" || zone == "any" || zone == selected
	}
	return axisApplies(fromZone, filter.filterFrom) && axisApplies(toZone, filter.filterTo)
}

// ZonePairPolicyFilterTier returns the precedence tier used to order applicable
// zone-pair stanzas in a filtered policy view: exact, one wildcard, both
// wildcards. The runtime and display treat only the explicit "any" zone-pair
// token as a wildcard.
func ZonePairPolicyFilterTier(fromZone, toZone string) int {
	fromAny := fromZone == "any"
	toAny := toZone == "any"
	switch {
	case fromAny && toAny:
		return 2
	case fromAny || toAny:
		return 1
	default:
		return 0
	}
}

// GlobalPolicyAppliesToZonePair reports whether a global policy (#3148) with the
// given match-scope zones is selected by a `from-zone X to-zone Y` display
// filter (#3357). It governs which scoped/unscoped globals a FILTERED policy
// view shows. An empty filter axis selects every global on that axis. A global
// whose match-scope zone is empty or "any" spans every transit zone, so it
// applies to transit pairs. The junos-host gate is separate: it consults only
// globals explicitly scoped to `to-zone junos-host`, so transit-wide globals
// must not appear in a host-bound filtered view (#12523).
func GlobalPolicyAppliesToZonePair(matchFrom, matchTo []string, filterFrom, filterTo string) bool {
	// #12523: Junos-host traffic uses a distinct policy gate. Unlike transit,
	// it does not evaluate unscoped or `to-zone any` globals; only a global
	// explicitly scoped to `to-zone junos-host` can apply.
	if filterTo == JunosHostZone && !config.IsHostToZoneScope(matchTo) {
		return false
	}
	axisApplies := func(scope []string, filter string) bool {
		if filter == "" || config.IsWildcardZoneSet(scope) {
			return true
		}
		return slices.Contains(scope, filter)
	}
	return axisApplies(matchFrom, filterFrom) && axisApplies(matchTo, filterTo)
}

// GlobalPolicyAppliesToZonePairInZones is GlobalPolicyAppliesToZonePair
// with zone-inventory awareness (#12684). A transit filter naming a zone
// that is not defined cannot be traversed (runtime UnzonedIngress /
// UnzonedEgress), so no global applies to it — including unscoped ones.
// A junos-host axis is exempt: host traffic resolves zone id 0, and a
// from-zone junos-host filter with a junos-host to-zone keeps the host
// semantics of #12523/#10644. from-zone junos-host with a transit
// to-zone selects nothing (host-originated traffic never traverses the
// RX policy gate; strict compile rejects such scopes).
func GlobalPolicyAppliesToZonePairInZones(matchFrom, matchTo []string, filterFrom, filterTo string, defined map[string]bool) bool {
	if filterFrom == JunosHostZone && filterTo != JunosHostZone {
		return false
	}
	for _, axis := range []string{filterFrom, filterTo} {
		if axis == "" || axis == JunosHostZone || axis == "any" || defined[axis] {
			continue
		}
		if axis == filterFrom && filterTo == JunosHostZone {
			// #12895: host-bound traffic from an unzoned/unknown ingress
			// still reaches from-any and unscoped-from host globals at
			// runtime (zone id 0); the transit inventory test must not
			// drop them from the host filtered view.
			continue
		}
		return false
	}
	return GlobalPolicyAppliesToZonePair(matchFrom, matchTo, filterFrom, filterTo)
}

// DefinedZoneNames returns the config's defined transit zone names for
// GlobalPolicyAppliesToZonePairInZones. Functional zones (#16831/#19294) are
// host-only and excluded from transit scope.
func DefinedZoneNames(cfg *config.Config) map[string]bool {
	if cfg == nil {
		return nil
	}
	out := make(map[string]bool, len(cfg.Security.Zones))
	for name, z := range cfg.Security.Zones {
		if z != nil && z.Functional {
			continue
		}
		out[name] = true
	}
	return out
}

// globalScopeSetMatches replicates GlobalZoneScope::matches + build_global_zone_scope
// (policy.rs, #3148/#4626) for a zone SET scope. An empty scope or one that
// contains "any" (config.IsWildcardZoneSet) applies to every zone. Otherwise the
// flow's zone must equal some DEFINED, surviving element of the set; an
// undefined element (typo'd, or reserved like junos-host) contributes nothing
// — it never silently widens the scope to all-zones, matching the runtime
// fail-closed backstop.
//
// #15238 A55-03: a QUARANTINED element (StableZoneID collision loser or
// reserved name, config.ZoneQuarantineExclusionsForConfig) contributes
// nothing either. The snapshot builder drops a global whose configured
// side is fully quarantined (walkPolicyRuleSlots
// globalScopeFullyQuarantined / scrubPoliciesForQuarantinedZones), so
// the published snapshot has zero such rules; testing raw
// cfg.Security.Zones membership matched the deny while the runtime
// applies none. A mixed scope still matches on its surviving members.
func globalScopeSetMatches(cfg *config.Config, scope []string, flowZone string) bool {
	if config.IsWildcardZoneSet(scope) {
		return true
	}
	quarantined := quarantinedZoneNames(cfg)
	for _, z := range scope {
		zc, ok := cfg.Security.Zones[z]
		if !ok {
			continue // Unresolved element → contributes nothing
		}
		if zc != nil && zc.Functional {
			continue // #16831/#19294: functional zone never matches policies
		}
		if _, drop := quarantined[z]; drop {
			continue // Quarantined element → rule dropped by the builder
		}
		if z == flowZone {
			return true
		}
	}
	return false
}

// reportedScopeZone returns the single zone token for a scoped-global match's
// Result From/To column (#4626 A10). To stay bit-identical with the pre-#4626
// single-string model it reports the scope token VERBATIM for the 0-or-1-token
// cases — "" for an unscoped side (rendered "any"), the literal token for a
// single-element scope (a concrete zone, or explicit "any" preserved as "any").
// Only a genuinely MULTI-zone scope (which the single-string model could never
// express) reports the CONCRETE flow zone the packet traversed, so the column
// stays a single concrete zone rather than a joined scope label.
func reportedScopeZone(scope []string, flowZone string) string {
	switch len(scope) {
	case 0:
		return ""
	case 1:
		return scope[0]
	default:
		return flowZone
	}
}

// zoneKnown reports whether a query zone is DEFINED for policy tiers that
// require a concrete configured zone (#3355). An unconfigured name resolves to
// runtime id 0, which cannot match transit tiers or exact zone-pair rules. The
// host-bound evaluator has a deliberate exception: from-any and unscoped global
// junos-host policies remain eligible for id 0 (#10644). A zone is "known" iff
// it is present in cfg.Security.Zones AND is not QUARANTINED (#5649, C181-C14/C20).
//
// This mirrors the runtime UNCONDITIONALLY — there is deliberately NO
// empty-Zones leniency. policy.rs applies the from_id/to_id != 0 gate for every
// evaluation; a config with no defined zones resolves every zone name to id 0,
// so the runtime matches NOTHING in the transit tiers. An earlier "offline
// tolerance" short-circuit (return true when Zones is empty) was simulator-vs-
// runtime DRIFT: a no-zones config matched transit tiers in the simulator that
// the runtime would never evaluate. A committed production config always
// populates Zones; a synthetic config without zones now faithfully matches
// nothing in transit.
//
// #5649: a lenient/HA-loaded config with a StableZoneID collision or a reserved
// zone name is quarantined at snapshot build and dropped from the dataplane.
// Its interfaces are unzoned and its zone-specific policies are omitted; the
// simulator must therefore treat it as unknown rather than claim a verdict for
// a zone the runtime never installed.
func zoneKnown(cfg *config.Config, zone string) bool {
	if _, ok := cfg.Security.Zones[zone]; !ok {
		return false
	}
	if _, quarantined := quarantinedZoneNames(cfg)[zone]; quarantined {
		return false
	}
	return true
}

// quarantinedZoneNames returns the runtime-exclusion set for the compiler's
// runtime zone-name set, including colliders from peer-only node groups.
func quarantinedZoneNames(cfg *config.Config) map[string]struct{} {
	return config.ZoneQuarantineExclusionsForConfig(cfg)
}

// matchedResult builds the verdict for a concrete policy hit, stamping its zone
// scope (#3331) and the stable runtime policy ID resolved from the shared
// RuntimePolicyIDs namespace. setIdx/sliceIdx are the [policySetID, sliceIndex]
// coordinates of the policy in the typed config — the exact key RuntimePolicyIDs
// uses (a global policy's setIdx is len(cfg.Security.Policies)). A missing key
// (a config that overflows the total/set bounds and so cannot be applied) yields
// PolicyID 0; the zone scope + name still disambiguate the verdict.
func matchedResult(ids map[[2]uint32]uint32, pol *config.Policy, dq dpuserspace.PolicyDNSQuarantine, global bool, fromZone, toZone string, setIdx, sliceIdx int) Result {
	// #3668: stamp the stable rule identity, mirroring the inventory EXACTLY. The
	// inventory keys a zone-pair rule under its surrounding stanza zones and a
	// GLOBAL rule under the reserved "junos-global"/"junos-global" pair
	// (pkg/api/security.go, pkg/grpcapi/server_show_zones.go). fromZone/toZone
	// here carry a global policy's optional match-SCOPE (empty = all zones), NOT
	// that reserved pair, so a global rule must use the junos-global identity to
	// join to the same inventory row.
	ridFrom, ridTo := fromZone, toZone
	if global {
		ridFrom, ridTo = "junos-global", "junos-global"
	}
	action := pol.Action
	// #17722/#19292: a DNS-quarantined rule is forced to Deny in policy.rs
	// regardless of its authored action (e.g. excluded permit or reject).
	if dq.NeutralizeSource || dq.NeutralizeDestination {
		action = config.PolicyDeny
	}
	return Result{
		Matched:     true,
		Global:      global,
		FromZone:    fromZone,
		ToZone:      toZone,
		PolicyID:    ids[[2]uint32{uint32(setIdx), uint32(sliceIdx)}],
		RuleID:      dpuserspace.StablePolicyRuleID(ridFrom, ridTo, pol.Name),
		PolicyName:  pol.Name,
		Description: pol.Description,
		Action:      action,
		// #3685 M06: carry the scheduler binding so a match-policies verdict
		// names the time-gate controlling the rule, mirroring the inventory.
		SchedulerName:              pol.SchedulerName,
		SourceAddressExcluded:      pol.Match.SourceAddressExcluded,
		DestinationAddressExcluded: pol.Match.DestinationAddressExcluded,
		// #3358: a zone-local address book (#3061) is folded into the global
		// book under the synthetic key zone-local/<zone>/<name>, and
		// resolveZoneLocalAddressBooks already rewrote pol.Match.* to those
		// qualified tokens. Result.Src/DstAddresses are DISPLAY-ONLY — every
		// re-match path (ruleMatches/matchAddr/classifyPolicyAddresses/nameToID)
		// reads pol.Match directly, never the Result — so unqualifying the
		// authored name here (the SSOT for all three match-policies transports:
		// CLI, gRPC MatchPolicies, REST MatchPoliciesResult) cannot affect
		// matching. The from/to-zone in the verdict keeps the bare name
		// unambiguous. DisplayAddressNames returns a NEW slice (never mutates
		// the compiled config) and preserves nil.
		SrcAddresses: config.DisplayAddressNames(pol.Match.SourceAddresses),
		DstAddresses: config.DisplayAddressNames(pol.Match.DestinationAddresses),
		Applications: pol.Match.Applications,
	}
}

// policyInactive reports whether pol is scheduler-inactive for this
// query, preferring the action-aware predicate (#16723).
func (q Query) policyInactive(pol *config.Policy) bool {
	if q.PolicyInactiveForFn != nil {
		return q.PolicyInactiveForFn(pol)
	}
	if q.PolicyInactiveFn != nil {
		return q.PolicyInactiveFn(pol.SchedulerName)
	}
	return false
}

func ruleMatchesWithMemo(cfg *config.Config, q Query, pol *config.Policy, dq dpuserspace.PolicyDNSQuarantine, addressMemo *addressExpansionMemo) bool {
	return ruleMatchOutcomeWithMemo(cfg, q, pol, dq, addressMemo) == ruleMatchYes
}

func ruleMatchOutcomeWithMemo(cfg *config.Config, q Query, pol *config.Policy, dq dpuserspace.PolicyDNSQuarantine, addressMemo *addressExpansionMemo) ruleMatchOutcome {
	// #3104: scheduler gate, FIRST — mirror policy.rs try_match_rule, which
	// returns None for a scheduler-inactive rule before any app/address
	// matching. Skipping here lets Match fall through to the next eligible rule
	// or the default-policy, exactly as the runtime does. PolicyInactiveForFn
	// takes precedence over the name-only PolicyInactiveFn; when both are nil
	// the caller intentionally runs scheduler-unaware (offline), and an empty
	// scheduler name is always active.
	if q.policyInactive(pol) {
		return ruleMatchNo
	}
	// #14337: feed-publication debt is scoped to THIS rule. Static dimensions
	// (application, scheduler above) are checked before any address token is
	// resolved, and debt noted while evaluating an address side is committed
	// to the query-global memo only when that side did not eliminate the rule
	// on a non-debt-bearing side: if the source side fails, the destination
	// tokens are never consulted; if the application fails, no address debt
	// is committed at all. Debt IS committed when the debt-bearing side
	// itself decides the rule's fate (it matched, or it was the side that
	// failed), because unpublished content on that side could change the
	// verdict. The resolved-prefix cache stays shared — only the debt
	// accounting is per-rule.
	//
	// #5572 note: matchApp here receives !q.NonFirstFragment as l4Present, so
	// a non-first fragment fails port-bearing terms closed while protocol-only
	// / `any` terms still match — identical semantics to the previous
	// address-first order, only the evaluation order changed.
	if !matchApp(cfg, pol.Match.Applications, q.Protocol, q.SrcPort, q.DstPort, q.ICMPType, q.ICMPCode, !q.NonFirstFragment) {
		return ruleMatchNo
	}
	var srcMemo *addressExpansionMemo
	if !dq.NeutralizeSource {
		srcMemo = addressMemo.ruleScope()
		if !matchPolicyAddrSideWithMemo(
			cfg, q.FeedOverlay, pol.Action, pol.Match.SourceAddresses, pol.Match.SourceAddressExcluded,
			q.SrcIP, q.SrcFamily, srcMemo,
		) {
			// The source side eliminated the rule: its own debt (if any) is
			// decisive — the feed content could have made this side match —
			// so commit it. The destination side was never consulted.
			srcMemo.commitTo(addressMemo)
			return ruleMatchNo
		}
	}
	var dstMemo *addressExpansionMemo
	if !dq.NeutralizeDestination {
		dstMemo = addressMemo.ruleScope()
		if !matchPolicyAddrSideWithMemo(
			cfg, q.FeedOverlay, pol.Action, pol.Match.DestinationAddresses, pol.Match.DestinationAddressExcluded,
			q.DstIP, q.DstFamily, dstMemo,
		) {
			// Destination eliminated the rule after the source side matched.
			// Only the destination side's debt is decisive: the source side
			// already passed, so its (resolved) content cannot change this
			// rule's fate — discard its debt, but keep its resolved cache.
			srcMemo.adoptCache()
			dstMemo.commitTo(addressMemo)
			return ruleMatchNo
		}
	}
	// #19639 (PM02): GeoIP country and ASN evaluation against the immutable
	// GeoIP snapshot (mirrors policy.rs:5185 before late-binding DPI).
	geoOutcome, geoConsulted, geoReason := evalGeoMatchWithMemo(pol, q, addressMemo)
	if addressMemo != nil {
		if geoConsulted {
			addressMemo.geoConsulted = true
		}
	}
	if geoOutcome == ruleMatchNo {
		srcMemo.adoptCache()
		dstMemo.adoptCache()
		return ruleMatchNo
	}
	// #19638 (PM01): L7 dynamic-application / application-category evaluation.
	// Evaluate L7 even when geoOutcome is unresolved so a definite L7 mismatch
	// on the same rule still eliminates it instead of returning GeoIPUnresolved.
	dynOutcome := evalDynamicAppMatchWithMemo(cfg, pol, q.DynamicApplication, q.ApplicationCategory, addressMemo)
	if dynOutcome == ruleMatchNo {
		srcMemo.adoptCache()
		dstMemo.adoptCache()
		return ruleMatchNo
	}
	if geoOutcome == ruleMatchGeoUnresolved {
		if addressMemo != nil && addressMemo.geoUnresolvedReason == "" {
			addressMemo.geoUnresolvedReason = geoReason
		}
		srcMemo.commitTo(addressMemo)
		dstMemo.commitTo(addressMemo)
		return ruleMatchGeoUnresolved
	}
	// The rule matched (or is L7-indeterminate): every consulted debt-bearing
	// token could have changed the verdict, so commit both sides.
	srcMemo.commitTo(addressMemo)
	dstMemo.commitTo(addressMemo)
	return dynOutcome
}

type resolvedAddressToken struct {
	v4nets    []*net.IPNet
	v6nets    []*net.IPNet
	anyV4     bool
	anyV6     bool
	debtNames []string
}

type addressExpansionMemo struct {
	snapshot                 *policyQuerySnapshot
	resolved                 map[string]resolvedAddressToken
	publicationDebt          map[string]bool
	consultedPublicationDebt map[string]struct{}
	// parent is set only on a per-rule scope (#14337); commitTo/adoptCache
	// write through it. Nil on the query-global memo.
	parent *addressExpansionMemo
	// #19639 (PM02): query-level GeoIP consultation & memoized src/dst lookups.
	geoConsulted        bool
	geoUnresolvedReason string
	srcGeo              cachedGeoLookup
	dstGeo              cachedGeoLookup
	// #20916: query-level lazy cache for custom L7 base protocol & categories.
	dynApp *dynamicAppQueryMemo
}

// ruleScope returns a per-rule child memo (#14337): it shares the parent's
// resolved-prefix cache and debt configuration, but accumulates consulted
// debt privately until commitTo merges it. A nil parent yields nil (debt
// tracking disabled, as before).
func (m *addressExpansionMemo) ruleScope() *addressExpansionMemo {
	if m == nil {
		return nil
	}
	return &addressExpansionMemo{snapshot: m.snapshot, resolved: m.resolved, publicationDebt: m.publicationDebt, parent: m}
}

// commitTo merges this scope's consulted debt into the query-global parent.
func (m *addressExpansionMemo) commitTo(parent *addressExpansionMemo) {
	if m == nil || parent == nil {
		return
	}
	m.adoptCache()
	for name := range m.consultedPublicationDebt {
		if parent.consultedPublicationDebt == nil {
			parent.consultedPublicationDebt = make(map[string]struct{})
		}
		parent.consultedPublicationDebt[name] = struct{}{}
	}
}

// adoptCache propagates the shared resolved-prefix cache to the parent.
// resolvePolicyAddressToken lazily allocates memo.resolved on the scope it
// is handed; a discarded scope must still adopt its cache or later rules
// would re-resolve every token.
func (m *addressExpansionMemo) adoptCache() {
	if m == nil || m.parent == nil {
		return
	}
	if m.parent.resolved == nil {
		m.parent.resolved = m.resolved
	}
}

func noteFeedPublicationDebt(cfg *config.Config, name string, memo *addressExpansionMemo) {
	if memo == nil || cfg == nil {
		return
	}
	mark := func(feed string) {
		if memo.publicationDebt[feed] {
			if memo.consultedPublicationDebt == nil {
				memo.consultedPublicationDebt = make(map[string]struct{})
			}
			memo.consultedPublicationDebt[feed] = struct{}{}
		}
	}
	// #14337: bindings and debt keys use the authored name; unqualify a
	// zone-local token first (snapshot builder's dynamicAddressLookupName).
	lookup := name
	if _, authored, ok := config.ZoneLocalUnqualify(name); ok {
		lookup = authored
	}
	mark(name)
	mark(lookup)
	if binding := cfg.Security.DynamicAddress.AddressBindings[lookup]; binding != nil {
		for _, feed := range binding.FeedNames {
			mark(feed)
		}
	}
}

// matchAddr replicates policy.rs try_match_rule's per-side address logic
// EXACTLY (#3356). A nil ip (unspecified) does not constrain the match —
// except that an EXCLUDED side still resolves its tokens (#14337): an
// excluded side empty across both families fails closed even with no IP,
// and resolving records any feed-publication debt the side consults.
//
// The runtime computes, per side:
//
//	excluded:     !(v4_empty && v6_empty) && !(ip is in the set)
//	not excluded:  match_any || (ip is in the set)
//
// Two faithfulness fixes over the pre-#3356 simulator:
//
//   - The empty-address-list "match any" short-circuit must NOT run before the
//     exclusion check. An empty-but-EXCLUDED set ([] with excluded=true) is the
//     genuine typo/parse-drop signal #2008 fails CLOSED on: the runtime sees
//     v4_empty && v6_empty and yields false. Returning match-any first made the
//     simulator fail OPEN — it reported a match no dataplane packet would get.
//     The "no constraint = match any" convenience now applies only to the
//     NON-excluded empty list.
//
//   - The excluded fail-closed gate keys on BOTH families being empty, not on
//     the packet's own family. The runtime fails closed only when
//     v4_empty && v6_empty (policy.rs ~2095-2106). A v6-only exclusion set on a
//     v4 packet (#3023 cross-family) leaves v4_empty true but v6_empty false:
//     the v4 address is then trivially NOT in the (v6-only) excluded set, so the
//     side MATCHES. The old per-packet-family `contributesFamily` gate failed
//     closed there and over-blocked legitimate cross-family traffic.
//
// The packet's family is COLON-STRICT (#6377): it is resolved by
// queryTupleFamily from the caller's family hint ("v4"/"v6"/"", derived from the
// RAW operator text via config.NATAddrFamily), falling back to ip.To4() only
// when no hint is supplied (net.IP-only callers, e.g. tests). This matters
// because net.ParseIP("::ffff:192.0.2.1").To4() FOLDS an IPv4-mapped IPv6 source
// to a v4-looking value: without the hint the mapped source would be matched
// against the V4 address rules and could fabricate a PERMIT the runtime never
// produces (the colon-strict Rust matcher, userspace-dp/src/policy.rs, sees a V6
// address and evaluates it against the V6 rules). With the hint a mapped source
// is classified v6 and takes the v6 branch, in parity with the dataplane.
//
// Only the isV4 branch selection (which family's nets the PACKET is tested
// against) uses the family. The v4Empty/v6Empty gates below key on the ADDRESS
// SETS, not the packet family, so the #3023 cross-family + #2008 excluded
// fail-closed semantics above are unchanged.
func matchAddr(cfg *config.Config, overlay map[string][]string, addrs []string, excluded bool, ip net.IP, family string) bool {
	return matchAddrWithMemo(cfg, overlay, addrs, excluded, ip, family, nil)
}

func matchAddrWithMemo(
	cfg *config.Config,
	overlay map[string][]string,
	addrs []string,
	excluded bool,
	ip net.IP,
	family string,
	memo *addressExpansionMemo,
) bool {
	if ip == nil {
		// #14337: an omitted IP does not constrain a NON-excluded side, but
		// the tokens must still be resolved so (a) feed-publication debt is
		// recorded for the side actually consulted, and (b) an EXCLUDED side
		// whose set is empty across both families fails closed exactly as
		// it does with a concrete IP — the dataplane drops every packet
		// for such a side, so certifying a match here failed OPEN.
		// Non-excluded sides keep the documented unspecified-tuple
		// semantics (no constraint) without resolving tokens.
		if !excluded {
			return true
		}
		v4Empty, v6Empty := true, true
		for _, tok := range addrs {
			resolved := resolvePolicyAddressToken(cfg, overlay, tok, memo)
			if resolved.anyV4 || len(resolved.v4nets) > 0 {
				v4Empty = false
			}
			if resolved.anyV6 || len(resolved.v6nets) > 0 {
				v6Empty = false
			}
		}
		if len(addrs) > 0 && v4Empty && v6Empty {
			return false
		}
		return true
	}

	isV4 := queryTupleFamily(ip, family) == "v4"

	rawMatched := false
	v4Empty := true
	v6Empty := true
	for _, tok := range addrs {
		resolved := resolvePolicyAddressToken(cfg, overlay, tok, memo)
		v4nets, v6nets := resolved.v4nets, resolved.v6nets
		anyV4, anyV6 := resolved.anyV4, resolved.anyV6
		if anyV4 || len(v4nets) > 0 {
			v4Empty = false
		}
		if anyV6 || len(v6nets) > 0 {
			v6Empty = false
		}
		if isV4 {
			if anyV4 || containsAny(v4nets, ip) {
				rawMatched = true
			}
		} else {
			if anyV6 || containsAnyV6(v6nets, ip) {
				rawMatched = true
			}
		}
	}

	if !excluded {
		if len(addrs) == 0 {
			// No address constraint configured: the runtime treats this as
			// match-any for both families (parse_legacy_address_set of an empty
			// list). Only the NON-excluded empty list is match-any.
			return true
		}
		return rawMatched
	}
	// Excluded: fail CLOSED only when the set is empty across BOTH families —
	// the #2008 typo/parse-drop signal (matches policy.rs's
	// `!(v4_empty && v6_empty)`). A populated other-family set means the
	// operator listed only one family; the packet's family is then trivially
	// NOT in the excluded set, so the side matches (#3023 cross-family).
	if v4Empty && v6Empty {
		return false
	}
	return !rawMatched
}

// containsAny reports whether ip falls inside any of the V4 nets. It keeps
// net.IPNet.Contains, whose leading `if x := ip.To4(); x != nil { ip = x }`
// narrowing is CORRECT here: net.ParseIP hands back a 16-byte 4-in-6 slice for
// a plain dotted quad, and addCIDRValue stores v4 prefixes 4-byte, so the fold
// is what makes the two widths meet.
//
// The fold is only safe because addCIDRValue routes a value into a v4 set on
// the COLON-STRICT text family (addrValueFamily), so every net here came from a
// colonless literal and is a genuine 4-byte IPv4 prefix. Before #6577 the
// routing used ipnet.IP.To4(), which filed a mapped `::ffff:0:0/96` here — and
// Contains then sliced its 16-byte mask to the trailing four ZERO bytes,
// degrading it to an IPv4 /0 that matched every IPv4 address.
func containsAny(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// containsAnyV6 is the v6 counterpart and deliberately does NOT use
// net.IPNet.Contains.
//
// #6577: Contains opens with the same `ip.To4()` narrowing, so an IPv4-MAPPED
// IPv6 address (`::ffff:a.b.c.d`) is folded to 4 bytes and then fails the
// `len(ip) != len(nn)` length guard against EVERY 16-byte v6 prefix — `::/0`
// included. The dataplane compares UNFOLDED 128-bit values
// (`userspace-dp/src/prefix.rs`: `(u128::from(ip) & self.mask) == self.network`),
// so a mapped destination matched a v6 DENY there while falling through to a
// later PERMIT here — the simulator reported PERMIT where the box DENIES, in
// the package whose contract is dataplane parity.
//
// This is the untested half of #6377: that issue fixed WHICH family's rules a
// mapped address is tested against (the unsupported-tuple gate); this is HOW
// containment is performed once the address lands in the v6 branch.
//
// Every net reaching a v6 set carries a 16-byte IP AND a 16-byte mask —
// addCIDRValue routes a value here on the COLON-STRICT text family
// (addrValueFamily), and net.ParseCIDR of a colon-bearing literal yields a
// 16-byte network plus a CIDRMask(n, 128), while the bare-IP branch stores
// To16() plus CIDRMask(128, 128). That holds for an IPv4-MAPPED prefix too
// (`::ffff:0:0/96` -> 16-byte `::ffff:0.0.0.0` + a 16-byte /96 mask), which is
// what lets the straight 16-byte masked compare below mirror the Rust
// `PrefixV6` mask exactly for the mapped forms #6577 is about. Written
// explicitly rather than through netip (the #6327 preference) because
// netip.Prefix.Contains keys family off Addr.BitLen(), and the 4-in-6 slice
// net.ParseIP returns for a dotted quad would make an implicit-family form
// silently stop matching v4.
//
// The caller supplies the PACKET family colon-strictly too (queryTupleFamily
// off config.NATAddrFamily on the raw operator text). That hint is the SOLE
// guard against a plain dotted quad reaching this branch: net.ParseIP("10.0.1.5")
// and net.ParseIP("::ffff:10.0.1.5") are BYTE-IDENTICAL, so containsAnyV6
// cannot itself tell them apart and would happily match a v4 address against
// `::/0`. Every production call site derives the family from the same raw
// string it parses the IP from, so the case is unreachable there.
func containsAnyV6(nets []*net.IPNet, ip net.IP) bool {
	ip16 := ip.To16()
	if ip16 == nil {
		return false
	}
	for _, n := range nets {
		nip := n.IP.To16()
		if nip == nil || len(n.Mask) != net.IPv6len {
			continue
		}
		matched := true
		for i := 0; i < net.IPv6len; i++ {
			if ip16[i]&n.Mask[i] != nip[i]&n.Mask[i] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

// resolveToken resolves a single policy address token to its v4/v6 CIDR sets
// plus per-family "match any" flags, mirroring the snapshot builder's
// classifyPolicyAddresses (book-name precedence) and policy.rs's
// parse_v3_literal_set / expandBookNameToCIDRs.
func resolveToken(cfg *config.Config, overlay map[string][]string, tok string) (v4nets, v6nets []*net.IPNet, anyV4, anyV6 bool) {
	return resolveTokenWithMemo(cfg, overlay, tok, nil)
}

func resolveTokenWithMemo(
	cfg *config.Config,
	overlay map[string][]string,
	tok string,
	memo *addressExpansionMemo,
) (v4nets, v6nets []*net.IPNet, anyV4, anyV6 bool) {
	if tok == "" {
		return nil, nil, false, false
	}

	// #9523: a match-all keyword is never a name, so it is tested BEFORE the
	// book lookup, exactly as classifyPolicyAddresses does. Before #9523 the
	// switch below ran after isBookName, and an address named `any` turned every
	// `match ... any` into a match on its prefixes here as in the dataplane.
	if v4, v6, ok := config.PolicyAddressWildcardFamilies(tok); ok {
		return nil, nil, v4, v6
	}

	// Book-name precedence (classifyPolicyAddresses): a token that names a
	// static address/address-set OR a feed-overlay address-name is resolved as
	// a book reference, never as a literal.
	if isBookName(cfg, overlay, tok) {
		// #3294: expandBookName is feed-aware — it merges the live feed
		// prefixes for the token AND for any feed-bound MEMBER nested inside an
		// address-set, mirroring the dataplane's expandBookNameRecursive. This
		// keeps the in-process simulator in parity with what the AF_XDP helper
		// enforces (a `deny <set-containing-a-feed>` denies the feed portion).
		values := expandBookNameWithMemo(cfg, overlay, tok, make(map[string]bool), memo)
		for _, val := range values {
			addCIDRValue(val, &v4nets, &v6nets, &anyV4, &anyV6)
		}
		return v4nets, v6nets, anyV4, anyV6
	}

	addCIDRValue(tok, &v4nets, &v6nets, &anyV4, &anyV6)
	return v4nets, v6nets, anyV4, anyV6
}

func resolvePolicyAddressToken(
	cfg *config.Config,
	overlay map[string][]string,
	tok string,
	memo *addressExpansionMemo,
) resolvedAddressToken {
	if tok == "" {
		return resolvedAddressToken{}
	}
	if v4, v6, ok := config.PolicyAddressWildcardFamilies(tok); ok {
		return resolvedAddressToken{anyV4: v4, anyV6: v6}
	}
	if !isBookName(cfg, overlay, tok) {
		v4nets, v6nets, anyV4, anyV6 := resolveTokenWithMemo(cfg, overlay, tok, memo)
		return resolvedAddressToken{v4nets: v4nets, v6nets: v6nets, anyV4: anyV4, anyV6: anyV6}
	}
	if memo != nil && memo.resolved != nil {
		if resolved, ok := memo.resolved[tok]; ok {
			noteResolvedDebt(cfg, resolved.debtNames, memo)
			return resolved
		}
	}
	if memo != nil && memo.snapshot != nil {
		if resolved, ok := memo.snapshot.loadToken(tok); ok {
			noteResolvedDebt(cfg, resolved.debtNames, memo)
			if memo.resolved == nil {
				memo.resolved = make(map[string]resolvedAddressToken)
			}
			memo.resolved[tok] = resolved
			return resolved
		}
	}
	resolved := resolveBookTokenClosure(cfg, overlay, tok)
	noteResolvedDebt(cfg, resolved.debtNames, memo)
	if memo != nil {
		if memo.snapshot != nil {
			memo.snapshot.storeToken(tok, resolved)
		}
		if memo.resolved == nil {
			memo.resolved = make(map[string]resolvedAddressToken)
		}
		memo.resolved[tok] = resolved
	}
	return resolved
}

// addCIDRValue parses one address value (CIDR, bare IP, "any", or a family
// wildcard) and appends it to the appropriate family set / wildcard flag.
//
// The family is classified COLON-STRICTLY from the value's TEXT
// (config.NATAddrFamily on config.NATCIDRIPPart), never from the parsed
// net.IP's To4() — see addrValueFamily.
func addCIDRValue(val string, v4nets, v6nets *[]*net.IPNet, anyV4, anyV6 *bool) {
	switch val {
	case "":
		// #3261: an address-book entry with no compiled prefix (a Junos
		// dns-name / wildcard-address / range-address that compiled to
		// Value=="") contributes NOTHING — it must NOT widen to match-any.
		// Mirrors the dataplane's expandBookNameToCIDRs, which now skips an
		// empty value instead of emitting 0.0.0.0/0 (the pre-#3261 fail-open).
		return
	case "any":
		*anyV4 = true
		*anyV6 = true
		return
	case "any-ipv4", "any4":
		*anyV4 = true
		return
	case "any-ipv6", "any6":
		*anyV6 = true
		return
	}
	if _, ipnet, err := net.ParseCIDR(val); err == nil {
		if addrValueFamily(val) == "v4" {
			*v4nets = append(*v4nets, ipnet)
		} else {
			*v6nets = append(*v6nets, ipnet)
		}
		return
	}
	if ip := net.ParseIP(val); ip != nil {
		if addrValueFamily(val) == "v4" {
			*v4nets = append(*v4nets, &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)})
		} else {
			*v6nets = append(*v6nets, &net.IPNet{IP: ip.To16(), Mask: net.CIDRMask(128, 128)})
		}
	}
}

// addrValueFamily classifies one address-book / policy address literal into
// "v4" or "v6" from its TEXT, mirroring the Rust `parse_address` /
// `parse_book_prefix_into` dispatch in userspace-dp/src/policy.rs
// (`prefix.parse::<IpNet>()` tries `Ipv4Net` first, and Rust's
// `Ipv4Addr::from_str` REJECTS anything containing a colon, so a colon-bearing
// literal is always `IpNet::V6`). config.NATAddrFamily is the colon-strict
// SSOT for exactly this Go/Rust divergence and config.NATCIDRIPPart strips the
// mask so the classification runs on the ORIGINAL text.
//
// #6577 (prefix half): the previous `ipnet.IP.To4() != nil` / `ip.To4() != nil`
// test FOLDS an IPv4-mapped literal, so `::ffff:0:0/96` and every mapped
// `/97`-`/128` prefix landed in the V4 set. That is not a cosmetic
// misfiling — once a mapped prefix is in the v4 set, net.IPNet.Contains folds
// the 16-byte network through To4() and slices the 16-byte mask down to its
// TRAILING four bytes (net.networkNumberAndMask), so `::ffff:0:0/96` degrades
// to an IPv4 /0 that matches EVERY IPv4 address, and a mapped `/120` aliases
// to the embedded IPv4 `/24`. On a DENY rule the simulator therefore reported
// the rule covering all of IPv4 while the dataplane holds it as a `PrefixV6`
// that no plain IPv4 packet is ever tested against — the opposite verdict, in
// the package whose contract is dataplane parity. The bare-IP branch had the
// identical defect: `::ffff:10.0.0.1` became a v4 /32 while Rust's `Err(_)`
// arm parses it as an `Ipv6Addr` and stores a v6 /128.
//
// This is the address-SET half of the same defect the containsAnyV6 fix closes
// on the query side. Ordinary literals are unaffected: a dotted quad / v4 CIDR
// has no colon ("v4") and a genuine v6 literal has one ("v6"), so both classify
// exactly as the To4() test did — only the mapped forms move, which is the fix.
// See README "Colon-strict family — containment and prefix classification
// (#6577)" for the address-BOOK path, which fails closed separately.
func addrValueFamily(val string) string {
	return config.NATAddrFamily(config.NATCIDRIPPart(val))
}

func isBookName(cfg *config.Config, overlay map[string][]string, tok string) bool {
	if _, ok := overlay[tok]; ok {
		return true
	}
	if cfg == nil {
		return false
	}
	// #14337: a declared dynamic-address binding is a book name even when
	// the token is absent from the overlay — the snapshot builder treats a
	// declared-but-unpublished binding as a name (its row is empty or the
	// snapshot is rejected), never as a free-form literal. Without this, an
	// excluded side naming such a binding resolved as a literal, stayed
	// "non-empty", and matched — failing open where the dataplane fails
	// closed. Unqualify zone-local tokens the same way the snapshot
	// builder's dynamicAddressLookupName does.
	lookup := tok
	if _, authored, ok := config.ZoneLocalUnqualify(tok); ok {
		lookup = authored
	}
	if cfg.Security.DynamicAddress.AddressBindings[lookup] != nil {
		return true
	}
	ab := cfg.Security.AddressBook
	if ab == nil {
		return false
	}
	if _, ok := ab.Addresses[tok]; ok {
		return true
	}
	if _, ok := ab.AddressSets[tok]; ok {
		return true
	}
	return false
}

// expandBookName resolves an address-book name to its raw address VALUE
// strings (CIDRs / bare IPs / "any"), recursing through address-sets with
// path-based cycle detection — a direct port of the snapshot builder's
// expandBookNameRecursive.
//
// #3294: feed-aware. A dynamic-address feed binding name contributes its live
// overlay prefixes at the top level AND when nested as an address-set member,
// matching expandBookNameRecursive so the simulator and the dataplane agree
// (closing the feed-portion under-deny in the simulator too). overlay may be
// nil; ab may be nil while overlay carries the name (a pure feed binding).
//
// #12965: a present-EMPTY overlay entry for a declared fail-mode drop binding
// is match-none — the same-named static closure must not resurrect, matching
// the #12961 policy address-book row the dataplane enforces.
func expandBookName(cfg *config.Config, overlay map[string][]string, name string, visited map[string]bool) []string {
	return expandBookNameWithMemo(cfg, overlay, name, visited, nil)
}

func expandBookNameWithMemo(
	cfg *config.Config,
	overlay map[string][]string,
	name string,
	_ map[string]bool,
	memo *addressExpansionMemo,
) []string {
	closure := expandBookClosure(cfg, overlay, name)
	noteResolvedDebt(cfg, closure.debtNames, memo)
	if closure.tainted {
		return nil
	}
	return closure.values
}

// matchApp replicates policy.rs CompiledApplications.matches fed by the
// snapshot builder's application expansion: predefined + user applications via
// ResolveApplication, recursive application-set expansion via
// ExpandApplicationSet, BOTH source-port and destination-port terms, and the
// ICMP/ICMPv6 type/code constraints enforced in matchSingleApp (#3284).
//
// An empty application list is the runtime match-any case.
//
// #3323: an OMITTED (or unresolvable) query protocol must NOT short-circuit to
// match-any for an application-constrained term — it must fail closed, mirroring
// the runtime. The runtime always carries a concrete protocol and keys its
// per-application terms under that protocol (policy.rs CompiledApplications.matches
// does `by_protocol.get(&protocol)?`, yielding None when no term exists for the
// packet's protocol). An omitted query protocol resolves to queryProtoOK=false
// (appid.ProtocolNumber("") is (0,false)), so every protocol-bearing app term —
// the predefined Junos apps and any custom app with a `protocol` — fails the
// matchSingleApp protocol gate and does NOT match. The old
// `if proto == "" { return true }` convenience reported a permit/deny by an
// app-constrained policy that no concrete ICMP/UDP/GRE/random-TCP packet would
// ever hit (the sibling of #3330's destination-port omission). Falling through
// here lets Match reach the configured default-policy, exactly as the dataplane
// would for a protocol that matches no term.
//
// An application that is genuinely UNCONSTRAINED on protocol (app.Protocol == ""
// with no port / ICMP-type constraint either) still matches regardless of the
// query protocol — it is a true match-any term, unchanged. Once a non-empty
// protocol IS supplied, matchSingleApp constrains by protocol (and ICMP
// type/code for a type-constrained term) exactly as before; a non-empty but
// UNRESOLVABLE protocol never matches a protocol-constrained app term.
//
// #5572: l4Present is false for a NON-FIRST fragment (the dataplane's
// evaluate_policy_result_l3_aware l4_present == false, #3291). It fails closed a
// PORT-BEARING or ICMP-type-constrained term (which a fragment cannot be
// classified into) while a protocol-only / `any` term still matches on the known
// IP protocol — a direct mirror of CompiledApplications::matches. Every ordinary
// (L4-present) caller passes true, so the L4 path is byte-identical.
func matchApp(cfg *config.Config, apps []string, proto string, srcPort, dstPort *uint16, icmpType, icmpCode *uint8, l4Present bool) bool {
	if len(apps) == 0 {
		return true
	}
	queryProto, queryProtoOK := appid.ProtocolNumber(proto)

	for _, a := range apps {
		if a == "any" {
			return true
		}
		// Application-set: expand recursively (multi-level) and test each
		// member application.
		// #5666: recognize a PREDEFINED application-set bundle (junos-ms-rpc,
		// junos-sun-rpc, junos-cifs, junos-routing-inbound), not just
		// user-defined sets — mirror the #5629 dataplane fix so this operator
		// simulator matches the fixed dataplane. Resolve an application FIRST so
		// a user application shadowing a predefined-set name keeps application
		// semantics (matches resolveUserspaceApplicationNames + #5629's
		// app-first precedence). config.ResolveApplicationSet consults user sets
		// then the #4102 predefined table.
		_, isApp := config.ResolveApplication(a, cfg.Applications.Applications)
		if _, isSet := config.ResolveApplicationSet(a, cfg.Applications.ApplicationSets); !isApp && isSet {
			members, err := config.ExpandApplicationSet(a, &cfg.Applications)
			if err != nil {
				// #3727: an unexpandable application-set is a whole-snapshot
				// fail-close in the runtime, not a silent skip. Match already
				// gates on policyContentRejectionReasons BEFORE any rule is
				// evaluated and returns a ContentRejected verdict, so this branch
				// is unreachable for a config that entered through Match; keep it
				// defensive (do not silently fall through to a later app / rule as
				// the pre-#3727 `continue` did — that fabricated the permit/deny
				// verdict the dataplane never certifies).
				continue
			}
			for _, m := range members {
				if matchSingleApp(cfg, m, queryProto, queryProtoOK, srcPort, dstPort, icmpType, icmpCode, l4Present) {
					return true
				}
			}
			continue
		}
		if matchSingleApp(cfg, a, queryProto, queryProtoOK, srcPort, dstPort, icmpType, icmpCode, l4Present) {
			return true
		}
	}
	return false
}

func matchSingleApp(cfg *config.Config, appName string, queryProto uint8, queryProtoOK bool, srcPort, dstPort *uint16, icmpType, icmpCode *uint8, l4Present bool) bool {
	app, ok := config.ResolveApplication(appName, cfg.Applications.Applications)
	if !ok {
		return false
	}
	// Protocol: a NAMED application MUST carry a resolvable protocol, and it must
	// equal the query protocol. Compare by IANA number so a named app protocol
	// ("89"/"ospf") and a named/numeric query protocol agree (the old EqualFold
	// string compare failed "89" vs "ospf").
	//
	// #3323/#4394: a protocol-less named app is NOT match-any — it fails closed.
	// The dataplane cannot represent such an app and never enforces it: the
	// snapshot builder fails closed (deriveUserspaceCapabilities,
	// pkg/dataplane/userspace/capabilities.go returns ok=false for proto=="" →
	// the reserved __unsupported__ sentinel → whole-snapshot reject, #3261) and
	// strict commit hard-rejects it (pkg/config/compiler_validate_strict.go:
	// "cannot represent a protocol-less application"). A protocol-less named app
	// can therefore only exist via a lenient/HA-loaded config, where the runtime
	// STILL never enforces it. #4394: Match now gates a protocol-less CONFIG app
	// as a config-wide ContentRejected (the whole-snapshot fail-close) BEFORE any
	// rule is evaluated, so this per-term guard is unreachable for a config with a
	// protocol-less app — it is kept defensive so that even if the config-wide
	// gate were bypassed, reporting the app as a concrete match-any (which the
	// dataplane never produces) can never happen. appid.ProtocolNumber("") is
	// (0,false), so an empty app.Protocol makes appOK false and the term fails
	// closed. The literal `application any` token never reaches matchSingleApp
	// (matchApp short-circuits a == "any"), so this does not affect the genuine
	// match-any case.
	appProto, appOK := appid.ProtocolNumber(app.Protocol)
	if !appOK || !queryProtoOK || appProto != queryProto {
		return false
	}
	// #3284: ICMP/ICMPv6 type[,code] constraint (for example, junos-icmp-ping =
	// type 8). Mirror policy.rs CompiledApplications.matches: a type-constrained
	// term matches ONLY when the query's ICMP type is known and equal — and the
	// code too, when the term constrains a code. A nil query type fails closed
	// for the term (the runtime's `packet_icmp == None` path). An application
	// with NO ICMP type constraint (junos-ping, junos-icmp-all, or any non-ICMP
	// app) is unaffected: it matches on protocol/ports alone, exactly as before.
	if app.ICMPType != nil {
		// #5572: a non-first fragment (l4Present == false) carries no readable
		// ICMP type/code — the dataplane's packet_icmp is None there — so an
		// ICMP-type-constrained term fails closed regardless of any type the
		// caller left in the query. Mirrors CompiledApplications::matches, which
		// only consults icmp_constraints when packet_icmp is Some.
		if !l4Present {
			return false
		}
		// The dataplane keys icmp_constraints under the app's ICMP protocol, so
		// the type constraint is only ever consulted for an ICMP-family packet.
		// A predefined ICMP app pins app.Protocol (handled by the check above),
		// but a custom app could carry an icmp-type without a pinned protocol;
		// require the query to be ICMP (1) / ICMPv6 (58) so a type-constrained
		// term can never match a TCP/UDP flow.
		if !queryProtoOK || (queryProto != icmpProtoNum && queryProto != icmpv6ProtoNum) {
			return false
		}
		if icmpType == nil || *icmpType != *app.ICMPType {
			return false
		}
		if app.ICMPCode != nil && (icmpCode == nil || *icmpCode != *app.ICMPCode) {
			return false
		}
	}
	// #3330/#17081: when the application term CONSTRAINS a port, an OMITTED
	// (nil) query port must NOT match-any — it must fail closed. A present
	// port, including literal 0, is evaluated against the spec: port 0
	// matches a `0-N` term when L4 is present, mirroring the dataplane.
	if app.DestinationPort != "" {
		// #5572: a non-first fragment has no L4 header, so a port term fails
		// closed even for `0-1023`.
		if !l4Present || dstPort == nil || !portMatches(app.DestinationPort, int(*dstPort)) {
			return false
		}
	}
	// #3415/#17081: source-port sibling of the destination gate above.
	if app.SourcePort != "" {
		if !l4Present || srcPort == nil || !portMatches(app.SourcePort, int(*srcPort)) {
			return false
		}
	}
	return true
}

// hasL4ConstrainedTerm reports whether the policy's application list carries at
// least one term FOR the query protocol whose match is GATED by L4 presence —
// an exact destination-port, a port RANGE, a source-port constraint, or an
// ICMP/ICMPv6 type constraint (#5572). It is the exact mirror of the dataplane's
// CompiledApplications::has_l4_constrained_term (policy.rs #4569): the
// discriminator that tells a DENY skipped for a flowless fragment ONLY because
// its L4-constrained term is inapplicable (→ fail the fragment closed) from a
// DENY that genuinely does not apply to this protocol at all (→ let the fragment
// proceed). An `application any` (match-any) or a protocol-only term is NOT
// gated, so those return false.
func hasL4ConstrainedTerm(cfg *config.Config, apps []string, proto string) bool {
	queryProto, ok := appid.ProtocolNumber(proto)
	if !ok {
		return false
	}
	for _, a := range apps {
		if a == "any" {
			// match-any covers this protocol with an ungated term.
			return false
		}
		// #5666: recognize a PREDEFINED application-set bundle (junos-ms-rpc,
		// junos-sun-rpc, junos-cifs, junos-routing-inbound), not just
		// user-defined sets — mirror the #5629 dataplane fix so this operator
		// simulator matches the fixed dataplane. Resolve an application FIRST so
		// a user application shadowing a predefined-set name keeps application
		// semantics (matches resolveUserspaceApplicationNames + #5629's
		// app-first precedence). config.ResolveApplicationSet consults user sets
		// then the #4102 predefined table.
		_, isApp := config.ResolveApplication(a, cfg.Applications.Applications)
		if _, isSet := config.ResolveApplicationSet(a, cfg.Applications.ApplicationSets); !isApp && isSet {
			members, err := config.ExpandApplicationSet(a, &cfg.Applications)
			if err != nil {
				continue
			}
			for _, m := range members {
				if appTermL4Constrained(cfg, m, queryProto) {
					return true
				}
			}
			continue
		}
		if appTermL4Constrained(cfg, a, queryProto) {
			return true
		}
	}
	return false
}

// appTermL4Constrained reports whether a single application resolves to a term
// FOR queryProto that is port- or ICMP-type-constrained (#5572). A term for a
// different protocol does not count (the dataplane keys terms by protocol, so a
// tcp-only deny is not "L4-constrained" for a udp fragment).
func appTermL4Constrained(cfg *config.Config, appName string, queryProto uint8) bool {
	app, ok := config.ResolveApplication(appName, cfg.Applications.Applications)
	if !ok {
		return false
	}
	appProto, appOK := appid.ProtocolNumber(app.Protocol)
	if !appOK || appProto != queryProto {
		return false
	}
	return app.DestinationPort != "" || app.SourcePort != "" || app.ICMPType != nil
}

// fragDenyCandidate remembers the FIRST port-bearing DENY/REJECT a non-first
// fragment skipped while walking the transit tiers (#5572), enough to rebuild the
// full matchedResult so the fragment-associated deny verdict names the ENFORCING
// policy (PolicyName / PolicyID / RuleID / scope), not just a bare drop. The
// dataplane's SkippedFragDeny carries only policy_id + counter (it attributes a
// wire PolicyDeny event); the simulator's operator-facing verdict must carry the
// full identity, so it stores the tier coordinates matchedResult keys on.
type fragDenyCandidate struct {
	pol      *config.Policy
	dq       dpuserspace.PolicyDNSQuarantine
	global   bool
	fromZone string
	toZone   string
	setIdx   int
	sliceIdx int
}

// fragDenyResult builds the #5572 fragment-associated verdict from a skipped
// candidate: the DENY/REJECT policy's full matchedResult (identity — PolicyName
// / PolicyID / RuleID / scope), flagged FragmentAssociatedDeny so callers render
// FragmentDenyNote. matchedResult preserves the skipped rule's configured
// action, matching Rust's SkippedFragDeny / frag_associated_deny_result.
//
// Action records the policy disposition, not whether a reply was generated.
// A non-first fragment has no L4 header and drops silently, so a Reject here
// does not imply a RST/ICMP reply; the dataplane's RT_FLOW event path separately
// reports DENY when no reject reply was enqueued. Both DENY and REJECT still
// drop the fragment, preserving the #5572 fail-closed behavior.
func fragDenyResult(ids map[[2]uint32]uint32, c fragDenyCandidate) Result {
	r := matchedResult(ids, c.pol, c.dq, c.global, c.fromZone, c.toZone, c.setIdx, c.sliceIdx)
	r.FragmentAssociatedDeny = true
	return r
}

// fragDenyTracker reproduces the dataplane's #4569 note_skipped_frag_deny /
// apply_frag_deny_override pair for ONE policy walk, and is shared by BOTH the
// transit walk (Match) and the host walk (matchJunosHost).
//
// #6576: sharing it is the point. #6505 taught policy.rs's junos-host gate to
// fail closed on a skipped fragment deny, but the Go host walk kept its
// pre-#6465 permissive terminal because the transit walk owned the machinery
// as local closures that matchJunosHost — which returns before they are even
// declared — could not reach. The simulator then reported PERMIT / "local
// delivery" for a fragment the box DROPS, in the package whose whole contract
// is dataplane parity. One tracker, two callers: a future host-gate change
// cannot silently diverge again.
//
// For an ordinary L4 query q.NonFirstFragment is false, so every method is
// inert and both walks are byte-identical to before.
type fragDenyTracker struct {
	cfg                 *config.Config
	q                   Query
	ids                 map[[2]uint32]uint32
	addressMemo         *addressExpansionMemo
	cand                *fragDenyCandidate
	unresolvedGeoPol    string
	unresolvedGeoReason string
}

func newFragDenyTrackerWithMemo(
	cfg *config.Config,
	q Query,
	snapshot *policyQuerySnapshot,
	addressMemo *addressExpansionMemo,
) *fragDenyTracker {
	return &fragDenyTracker{cfg: cfg, q: q, ids: snapshot.policyIDs, addressMemo: addressMemo}
}

// note remembers the FIRST port-bearing DENY/REJECT this walk SKIPPED because
// the fragment carries no L4 header (overlapping L3, L4-constrained term
// inapplicable) — the mirror of note_skipped_frag_deny.
func (f *fragDenyTracker) note(pol *config.Policy, dq dpuserspace.PolicyDNSQuarantine, global bool, fromZone, toZone string, setIdx, sliceIdx int) {
	if !f.q.NonFirstFragment || f.cand != nil || pol == nil {
		return
	}
	outcome, geoReason := skippedFragDenyOutcomeWithMemo(f.cfg, f.q, pol, dq, f.addressMemo)
	switch outcome {
	case ruleMatchYes:
		f.cand = &fragDenyCandidate{
			pol: pol, dq: dq, global: global, fromZone: fromZone, toZone: toZone,
			setIdx: setIdx, sliceIdx: sliceIdx,
		}
	case ruleMatchGeoUnresolved:
		if f.unresolvedGeoPol == "" {
			f.unresolvedGeoPol = pol.Name
			f.unresolvedGeoReason = geoReason
		}
	}
}

// override converts a matched PERMIT into the remembered deny —
// apply_frag_deny_override. If an earlier skipped port-bearing deny had
// unresolved GeoIP and no definite deny override was recorded, a permit
// verdict cannot be certified and returns GeoIPUnresolved instead (#19639).
func (f *fragDenyTracker) override(res Result) Result {
	if f.q.NonFirstFragment && res.Action == config.PolicyPermit {
		if f.cand != nil {
			return fragDenyResult(f.ids, *f.cand)
		}
		if f.unresolvedGeoPol != "" {
			return Result{
				GeoIPUnresolved:         true,
				GeoIPUnresolvedPolicies: []string{f.unresolvedGeoPol},
				GeoIPUnresolvedReason:   f.unresolvedGeoReason,
				Action:                  config.PolicyDeny,
			}
		}
	}
	return res
}

// overridePermissiveTerminal converts a PERMIT-LIKE fall-through into the
// remembered deny. The junos-host fall-through is "no implicit default-deny" —
// an unmatched host-bound flow is DELIVERED (the management lifeline), which is
// a permit-like posture, so a fragment that skipped an overlapping port-bearing
// DENY must fail closed exactly as it does against a transit default-PERMIT.
// This is the Go mirror of the #6465 post-walk arm in
// evaluate_junos_host_policy (`if let Some(deny) = skipped_frag_deny { return
// Some(frag_associated_deny_result(deny)) }`). Inert when no deny was skipped,
// and the L4 path never records one — so the lifeline is unchanged there.
func (f *fragDenyTracker) overridePermissiveTerminal(res Result) Result {
	if f.q.NonFirstFragment {
		if f.cand != nil {
			return fragDenyResult(f.ids, *f.cand)
		}
		if f.unresolvedGeoPol != "" {
			return Result{
				GeoIPUnresolved:         true,
				GeoIPUnresolvedPolicies: []string{f.unresolvedGeoPol},
				GeoIPUnresolvedReason:   f.unresolvedGeoReason,
				Action:                  config.PolicyDeny,
			}
		}
	}
	return res
}

// isSkippedFragDenyWithMemo mirrors the Rust #4569 outcome: `try_match_rule`
// returns `FragmentDenyOverlap` after an L4-constrained app miss and one L3
// overlap check, then `note_skipped_frag_deny` records the outcome. This
// simulator helper returns true iff ALL hold:
//   - the policy is scheduler-active (mirrors rule.inactive);
//   - its action is deny or reject (a permit is not a fail-open risk);
//   - it carries an L4-constrained term for the fragment's protocol
//     (hasL4ConstrainedTerm) — a term the fragment cannot be classified into,
//     not a rule for a different protocol;
//   - it does NOT already match this flowless fragment (a protocol-only / `any`
//     deny term matches directly and is a real deny, never "skipped");
//   - its source+destination address set overlaps the fragment.
//
// A non-overlapping deny, a different-protocol deny, or a permit therefore leaves
// the fragment on its normal (forward) path.
func skippedFragDenyOutcomeWithMemo(
	cfg *config.Config,
	q Query,
	pol *config.Policy,
	dq dpuserspace.PolicyDNSQuarantine,
	addressMemo *addressExpansionMemo,
) (ruleMatchOutcome, string) {
	if q.policyInactive(pol) {
		return ruleMatchNo, ""
	}
	quarantined := dq.NeutralizeSource || dq.NeutralizeDestination
	if !quarantined && pol.Action != config.PolicyDeny && pol.Action != config.PolicyReject {
		return ruleMatchNo, ""
	}
	if !hasL4ConstrainedTerm(cfg, pol.Match.Applications, q.Protocol) {
		return ruleMatchNo, ""
	}
	// A protocol-only / `any` term would match flowlessly → the rule is a real
	// deny handled directly by the tier walk, not a skip. Fail-closed ports pass
	// nil ports and l4Present == false so port/icmp terms cannot match.
	if matchApp(cfg, pol.Match.Applications, q.Protocol, nil, nil, nil, nil, false) {
		return ruleMatchNo, ""
	}
	// L3 overlap: the zone is fixed by the tier bucket, so only source +
	// destination address overlap is checked (the same matchAddr the runtime uses
	// via rule_l3_matches). #14337: evaluate in a per-rule scope — a deny
	// that does NOT overlap never consulted its feeds for this query, and a
	// deny that DOES overlap made both sides decisive (its skipped-deny
	// override is exactly a verdict the feed content could change).
	scope := addressMemo.ruleScope()
	if !dq.NeutralizeSource && !matchPolicyAddrSideWithMemo(cfg, q.FeedOverlay, pol.Action, pol.Match.SourceAddresses, pol.Match.SourceAddressExcluded, q.SrcIP, q.SrcFamily, scope) {
		scope.adoptCache()
		return ruleMatchNo, ""
	}
	if !dq.NeutralizeDestination && !matchPolicyAddrSideWithMemo(cfg, q.FeedOverlay, pol.Action, pol.Match.DestinationAddresses, pol.Match.DestinationAddressExcluded, q.DstIP, q.DstFamily, scope) {
		scope.adoptCache()
		return ruleMatchNo, ""
	}
	// #19639: consult GeoIP/ASN constraints so a non-first fragment whose IP
	// misses a GeoIP-constrained deny is not falsely overridden to
	// FragmentAssociatedDeny (and unresolved GeoIP does not fabricate a
	// definite fragment-deny override or permit).
	geoOutcome, geoConsulted, geoReason := evalGeoMatchWithMemo(pol, q, addressMemo)
	if addressMemo != nil && geoConsulted {
		addressMemo.geoConsulted = true
	}
	if geoOutcome == ruleMatchNo {
		scope.adoptCache()
		return ruleMatchNo, ""
	}
	scope.commitTo(addressMemo)
	if geoOutcome == ruleMatchGeoUnresolved {
		return ruleMatchGeoUnresolved, geoReason
	}
	return ruleMatchYes, ""
}

// portMatches reports whether port falls in the application port spec, which
// may be a named alias ("http"), a single port ("80"), or a range
// ("80-90") — mirroring policy.rs parse_port_spec.
func portMatches(spec string, port int) bool {
	spec = normalizePortAlias(spec)
	if lo, hi, ok := strings.Cut(spec, "-"); ok {
		l, errL := strconv.Atoi(strings.TrimSpace(lo))
		h, errH := strconv.Atoi(strings.TrimSpace(hi))
		if errL != nil || errH != nil {
			return false
		}
		return port >= l && port <= h
	}
	p, err := strconv.Atoi(strings.TrimSpace(spec))
	if err != nil {
		return false
	}
	return p == port
}

func normalizePortAlias(spec string) string {
	switch spec {
	case "http":
		return "80"
	case "https":
		return "443"
	case "ssh":
		return "22"
	case "telnet":
		return "23"
	case "ftp":
		return "21"
	case "ftp-data":
		return "20"
	case "smtp":
		return "25"
	case "dns":
		return "53"
	case "pop3":
		return "110"
	case "imap":
		return "143"
	case "snmp":
		return "161"
	case "ntp":
		return "123"
	case "bgp":
		return "179"
	case "ldap":
		return "389"
	case "syslog":
		return "514"
	default:
		return spec
	}
}

// ExceptSuffix returns " (except)" when a matched policy's address side carries
// Junos source-address-excluded / destination-address-excluded, and "" otherwise
// (#3668). It is the SSOT for the negated-address annotation shared by the local
// CLI (pkg/cli) and remote CLI (cmd/cli) match-policies renderers, so the label
// cannot drift between the two surfaces. The shared matcher already inverts the
// address test correctly; this suffix keeps the DISPLAY from reading backwards.
func ExceptSuffix(excluded bool) string {
	if excluded {
		return " (except)"
	}
	return ""
}

// ActionString renders a policy action token (permit/deny/reject).
func ActionString(a config.PolicyAction) string {
	switch a {
	case config.PolicyPermit:
		return "permit"
	case config.PolicyDeny:
		return "deny"
	case config.PolicyReject:
		return "reject"
	default:
		return "unknown"
	}
}
