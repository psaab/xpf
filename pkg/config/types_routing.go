package config

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
)

// Routing: routing-options, policy-options, dynamic protocols
// (OSPF/OSPFv3/BGP/RIP/IS-IS/LLDP), router advertisement, tunnels, and
// VRF routing instances.

// PolicyOptionsConfig holds prefix-lists, communities, as-paths, and policy-statements for routing control.
type PolicyOptionsConfig struct {
	PrefixLists      map[string]*PrefixList
	Communities      map[string]*CommunityDef
	ASPaths          map[string]*ASPathDef
	PolicyStatements map[string]*PolicyStatement
}

// ASPathDef defines a named AS-path regular expression for route matching.
type ASPathDef struct {
	Name  string
	Regex string // Junos AS-path regex pattern (e.g. "65000", "[65000-65999]", ".* 65000 .*"); translated to FRR at render (#15007)
	// RegexUnquotedBracket reports that a token of the span Regex was joined
	// from was authored inside an UNQUOTED `[ ... ]` list (#9881). The lexer
	// strips brackets as list sugar, so such a Regex is the JOIN of the
	// surviving tokens (`[0-9]+` becomes `0-9 +`) — a different pattern than
	// the one written, and one no validity check can catch, because the
	// mangled form is itself valid POSIX. The strict commit gate rejects it
	// with a quote-the-regex diagnostic; the FRR renderer omits it on the
	// lenient path. False means "not known to be bracketed", never "known
	// bare": provenance-less trees (legacy persisted configs, synthesized
	// nodes) compile exactly as before.
	RegexUnquotedBracket bool
}

// CommunityDef defines a named BGP community with member values.
type CommunityDef struct {
	Name    string
	Members []string // e.g. "65000:100", "no-export", "no-advertise"
}

// PrefixList defines a named list of IP prefixes.
type PrefixList struct {
	Name     string
	Prefixes []string // CIDR entries ("10.0.0.0/8", "2001:db8::/32")
}

// PolicyStatement defines a routing policy with terms.
type PolicyStatement struct {
	Name          string
	Terms         []*PolicyTerm
	DefaultAction string // "accept", "reject", or "" (implicit reject)
	// DefaultThen holds statement-level (termless or trailing) `then`
	// modifiers, flow-control actions (`next policy`/`next term`), and
	// compiler validation evidence (#19331), parsed by the same term-level
	// `then` readers, validated by the same strict gates, and rendered by
	// the same FRR `set`-clause emitter. Nil when the statement has no
	// statement-level `then` beyond a bare accept/reject (or none at all).
	DefaultThen *PolicyTerm `json:",omitempty"`
	// DefaultActionsSeen records every distinct statement-level default
	// authored across all `then` nodes of this statement (#14433), in
	// first-seen order. DefaultAction is single-valued last-wins, so a
	// merged accept+reject pair is invisible after compilation without
	// this channel. Compiler-only; not persisted.
	DefaultActionsSeen []string
	UnknownFrom        []string
	// UnknownTo records statement-level `to` match leaves (#16569): the
	// sibling of UnknownFrom for the `to` clause Junos treats like `from`
	// in BGP import (`to neighbor` ≡ `from neighbor`, and `to protocol` /
	// `to level` likewise scope the term). No typed matcher enforces them,
	// so strict compilation rejects them and tolerant compilation forces
	// the statement default and every term to reject.
	UnknownTo []string
}

// HasNonTerminatingDefaultThen reports whether ps carries a statement-level
// `then` body without an explicit `accept`/`reject` terminal action (#19331).
// Such a statement-level `then` renders as one non-terminating permit+set
// sequence (`on-match next`) before the protocol fallback or next chain member.
func (ps *PolicyStatement) HasNonTerminatingDefaultThen() bool {
	return ps != nil && ps.DefaultThen != nil &&
		ps.DefaultAction != "accept" && ps.DefaultAction != "reject"
}

// PolicyTerm is a single match+action clause within a policy-statement.
type PolicyTerm struct {
	Name string
	// nameless marks a term lowered from a one-key `term` container, whose
	// children have no authored term-name token.
	nameless bool
	// nestedContainer12521 marks an explicitly named term lowered from the
	// one-key `term { NAME { ... } }` spelling. Tolerant loads warn about its
	// newly active behavior; it is compile-only metadata.
	nestedContainer12521 bool
	FromProtocols        []string // "direct", "static", "bgp", "ospf" — Junos
	// "from protocol [ bgp ospf static ]" matches ANY listed protocol.
	// PrefixList / FromCommunity / FromASPath hold the term's `from
	// prefix-list`, `from community`, and `from as-path` match statements.
	// Junos permits MULTIPLE sibling match statements of the same type in
	// one term (e.g. `from { community c1; community c2; }`), which match
	// with OR ("any") semantics. They are slices so every repeated match is
	// kept; a single-string field silently dropped all but the last (#2642).
	PrefixList    []string // from prefix-list <name> (OR across entries)
	FromCommunity []string // from community <name> (match community-list; OR)
	FromASPath    []string // from as-path <name> (match as-path access-list; OR)
	// invalidFromSyntax11779 preserves a malformed bracketed from-list boundary.
	invalidFromSyntax11779 string
	// UnknownFrom records `from` leaves the routing-policy compiler does not
	// enforce (#11779). Preserving an unsupported match prevents it from
	// disappearing and widening the term; strict compilation rejects it, while
	// tolerant compilation warns and forces the term to reject. Mirrors
	// FirewallFilterTerm.UnknownFrom (#3307).
	UnknownFrom []string
	// UnknownTo records `to` match leaves (#16569), the `to`-clause sibling
	// of UnknownFrom. Junos allows most `from` match conditions under `to`
	// (for BGP import, `to neighbor X` is equivalent to `from neighbor X`);
	// xpf enforces none of them, so dropping one widens the term exactly as
	// dropping a `from` leaf does. Strict compilation rejects it; tolerant
	// compilation warns and forces the term to reject.
	UnknownTo []string
	// UnknownThen records `then` action keywords the routing-policy compiler
	// does not enforce (#16569), e.g. Junos `then preference` or `then tag`.
	// The child-path `then` reader silently skipped them (only the #10707
	// advisory named them) while the packed term-line spelling was already
	// rejected via #12517; dropping an action modifier can widen the term
	// (an accept that Junos would deprioritise keeps default preference).
	// Strict compilation rejects it; tolerant compilation warns and forces
	// the term to reject.
	UnknownThen  []string
	RouteFilters []*RouteFilter // prefix matching
	Action       string         // "accept", "reject"
	// TerminalActions records every accept/reject keyword the term's
	// `then` readers encountered, in order with duplicates (#14425).
	// Action is single-valued last-write-wins, so a merged term carrying
	// both accept and reject would silently keep only the last; this
	// slice is the mutual-exclusion channel for
	// validateRoutingTermTerminalConflictStrict. Same-action repeats are
	// a redundancy, not a conflict. Compiler-only, excluded from JSON
	// like the other provenance fields below.
	TerminalActions []string `json:"-"`
	NextHop         string   // then next-hop (e.g. "peer-address", "self", IP)
	LoadBalance     string   // then load-balance (e.g. "consistent-hash", "per-packet")
	LocalPreference int      // BGP local-preference value (valid when HasLocalPreference)
	// HasLocalPreference distinguishes an explicitly configured
	// local-preference (including the valid value 0, which maximally
	// deprioritizes a route within the AS) from "local-preference not
	// configured". A bare int could not tell local-preference-0 apart
	// from unset, so a `set local-preference 0` term silently rendered
	// no `set local-preference` clause (#2857). The renderer must gate
	// the FRR clause on HasLocalPreference, never on LocalPreference > 0.
	HasLocalPreference bool
	Metric             int // BGP MED/metric value (valid when HasMetric)
	// HasMetric distinguishes an explicitly configured metric (including the
	// valid traffic-engineering value 0, e.g. MED 0 = advertise a highly
	// preferred route) from "metric not configured". A bare int could not
	// tell metric-0 apart from unset, so a `set metric 0` term silently
	// rendered no `set metric` clause (#2847). The renderer must gate the
	// FRR clause on HasMetric, never on Metric > 0.
	HasMetric  bool
	MetricType int // OSPF metric type (1 or 2, 0 = not set)
	// Community is the compiled FRR literal to replace. The compiler resolves
	// a defined name once; on failure it preserves the authored operand and
	// marks CommunityResolutionFailed.
	Community string
	// CommunityOp distinguishes the Junos `then community (add|delete|set)`
	// operations from the legacy bare `then community <value>` (= replace).
	// Junos/vSRX supports append (additive), delete (by community-list), and
	// none (strip all) in addition to whole-attribute replace; emitting only
	// the replace clause (`set community <v>`) wiped any upstream-set
	// communities, a vSRX-parity gap (#2848). CommunityOp is one of "",
	// "set", "add", "none" for the value-carrying action. Both "" and "set"
	// mean replace using term.Community (the empty string preserves back-compat
	// with the bare `then community <v>` form). For "add" the value lives in
	// CommunityAdd (rendered `set community <v> additive`), and "none" carries
	// no argument (rendered `set community none`).
	// #15665: `then community delete` is DECOUPLED from CommunityOp — its
	// referenced community-list NAMES live in CommunityDelete and render
	// whenever non-empty, in addition to any set/add/none action, so a term
	// combining `delete` + `add`/`set` keeps both. Legacy persisted terms with
	// CommunityOp == "delete" carry their names in CommunityDelete too.
	CommunityOp string // "", "set", "add", "none" (legacy persisted: "delete")
	// CommunityAdd contains space-joined compiled FRR literals to append,
	// accumulated across repeated `community add` statements in authored
	// order (#15665). Failed resolution preserves the authored operands and
	// marks the matching *ResolutionFailed flag.
	CommunityAdd    string
	CommunityDelete []string // community-list name(s) whose members to strip (`then community delete <name> ...`)
	// CommunityResolutionFailed marks a failed one-time compiler lookup of an
	// authored `then community add|set|<value>` operand. Community and
	// CommunityAdd retain the authored spelling so strict diagnostics and
	// tolerant warnings can name it; the renderer omits the failed action.
	// This compiler-only state is excluded from JSON so it stays out of the
	// REST GET /api/v1/config response (pkg/api configHandler); the helper
	// treats the snapshot payload's config blob as opaque and reads none of
	// its fields. ConfigFingerprint still includes it (the walk ignores
	// JSON tags): a failed lookup omits the rendered `set community`
	// clause, so two configs differing only in this bit are not identical.
	CommunityResolutionFailed bool `json:"-"`
	// CommunityAddResolutionFailed is the add-action counterpart of
	// CommunityResolutionFailed (#15665): with delete decoupled, a term can
	// carry both a set/bare and an add action, so each needs its own flag —
	// otherwise a failed add would suppress a valid set (and vice versa).
	CommunityAddResolutionFailed bool   `json:"-"`
	Origin                       string // BGP origin: "igp", "egp", "incomplete"
	// ASPathPrepend holds the ordered list of ASNs to prepend to the BGP
	// AS_PATH attribute (`then as-path-prepend "<asn> <asn> ..."`), rendered
	// as the FRR route-map clause `set as-path prepend <asn> <asn> ...`
	// (#2892). AS-path prepending is a fundamental inbound traffic-engineering
	// knob — repeating the local ASN lengthens the advertised path so peers
	// prefer a shorter alternate path. Junos accepts quoted
	// space-separated ASNs ("65001 65001") or a bracketed list
	// ([ 65001 65001 ]); the compiler normalizes both to one slice element
	// per ASN, preserving order and repetition (the count of repeats is the
	// whole point). Empty = no prepend clause is rendered.
	ASPathPrepend []string
	// NextPolicy skips the remaining terms and the policy default, then resumes
	// at the next policy in the evaluated policy chain.
	NextPolicy bool
	// NextTerm is the explicit non-terminating marker `then next term`
	// (#16872): modifiers apply and evaluation continues at the next term
	// of the same policy. It renders exactly like a modifier-only term
	// (permit + on-match next, the existing fall-through), so it needs no
	// renderer state; the flag lets `show policy-options` display the
	// authored action. Junos skips any accept/reject in the same then, so
	// NextTerm beside a terminal action is contradictory and is judged by
	// the same #11780 conflict arm as NextPolicy.
	NextTerm bool
	// hasNextHopOperand12070 / hasASPathPrependOperand12070 preserve action
	// presence when an empty, whitespace-only, or keyword-valued operand would
	// otherwise be erased before the #12070 compiled-term gate. Those inputs
	// compile to an empty field/slice and otherwise look identical to an absent
	// clause, leaving display-set output that strict validation itself rejects.
	// Both child and inline parse paths set these flags; direct Config values
	// without provenance retain their existing behavior.
	hasNextHopOperand12070       bool `json:"-"`
	hasASPathPrependOperand12070 bool `json:"-"`
	// invalidNextHopExtra12070 preserves a compact/term-line `then next-hop`
	// trailing operand long enough for strict compilation to reject it. The
	// inline parser consumes exactly one next-hop operand; a following token
	// outside the then-action boundary set, including quoted values, would
	// otherwise be silently dropped or change tolerant boot/sync semantics.
	// Compiler-only state, excluded from JSON.
	invalidNextHopExtra12070      bool   `json:"-"`
	invalidNextHopExtraValue12070 string `json:"-"`
	// invalidASPathPrependExtra12070 preserves a from-match or quoted/
	// bracketed then-action word ending a compact/term-line prepend run.
	// Strict compilation rejects the tail; leaving it unconsumed lets tolerant
	// boot/sync retain the match or action interpreted by the main parser.
	// Compiler-only state, excluded from JSON.
	invalidASPathPrependExtra12070      bool   `json:"-"`
	invalidASPathPrependExtraValue12070 string `json:"-"`
	// invalidThenOperand12513 / invalidThenOperandValue12513 keep the first
	// compact/term-line operand of a value-carrying `then` action that its
	// typed field cannot hold: a missing operand, a policy keyword left for
	// the main parser, a non-integer, metric-type 0, or a keyword inside a
	// bracketed community list (#12513). The schema validates child
	// spellings; packed Keys tails bypass that walk, so strict compilation
	// rejects this evidence instead. Compiler-only state, excluded from JSON.
	invalidThenOperand12513      string `json:"-"`
	invalidThenOperandValue12513 string `json:"-"`
	// invalidPolicyThenTail12517 retains the first token beyond a recognized
	// `then` action's operands, an unknown packed action word, or a then-side
	// from-match word for validatePolicyThenTailsStrict12517. Action is the
	// statement the token followed, or "then" for an action-slot token.
	// Tolerant load/sync paths warn instead of silently dropping the tail.
	// Compiler-only provenance is excluded from JSON.
	invalidPolicyThenTail12517       bool   `json:"-"`
	invalidPolicyThenTailAction12517 string `json:"-"`
	invalidPolicyThenTailValue12517  string `json:"-"`
	// quotedThenNextHopReject12517 preserves a deny when quoted `then` inside
	// an as-path-prepend run diverts `next-hop reject` to the next-hop operand.
	quotedThenNextHopReject12517 bool `json:"-"`
	// invalidNextPolicy11780 preserves malformed packed `then next <value>`
	// tokens long enough for strict compilation to reject them. Tolerant
	// compilation also records Action=reject so the renderer fails closed.
	invalidNextPolicy11780      bool
	invalidNextPolicyValue11780 string
}

// RouteFilter matches a prefix with a match type.
type RouteFilter struct {
	Prefix    string // CIDR ("192.168.50.0/24")
	MatchType string // "exact", "longer", "orlonger", "upto", "prefix-length-range", "through"
	UptoLen   int    // for "upto" match type
	UptoToken string `json:"-"` // authored `upto` operand for strict diagnostics; not serialized
	// RangeLow / RangeHigh hold the two prefix-length bounds for the
	// "prefix-length-range /low-/high" match type (#2525). Both are 0
	// (unset) for every other match type; parseRouteFilterRange leaves them
	// 0 when the "/low-/high" token is malformed so the renderer/validator
	// can treat 0 unambiguously as "no parseable range".
	RangeLow  int
	RangeHigh int
	// ThroughPrefix holds the second (more-specific) CIDR of a Junos
	// "through <prefix2>" match (#2525). FRR has no lossless equivalent for
	// the two-prefix containment-path semantics of "through", so the strict
	// commit gate rejects it; on the tolerant load/peer-sync path the
	// renderer skips the entry (match-nothing, fail-closed). Empty for every
	// other match type.
	ThroughPrefix string
	inherited     bool // node came from apply-groups; used only for tolerant quarantine
}

// RoutingOptionsConfig holds static routing configuration.
type RoutingOptionsConfig struct {
	StaticRoutes      []*StaticRoute
	Inet6StaticRoutes []*StaticRoute // rib inet6.0 static routes
	// UnhandledRibs records every `routing-options rib <name>` whose static
	// routes this compiler does not implement, with how many routes were lost
	// (#7512). It exists so the drop can be REPORTED: before #7512 the rib loop
	// matched only the inet6 tables and every other name fell through with no
	// branch and no else, so `rib inet.0 { static { route ... } }` compiled to
	// nothing, committed clean, and emitted no warning.
	UnhandledRibs  []UnhandledRib
	GenerateRoutes []*GenerateRoute
	// ForwardingTableExport is the SELECTED `forwarding-table export` policy —
	// the value nodeVal takes from the first `export` leaf of the first
	// `forwarding-table` block, re-assigned per top-level `routing-options`
	// root so the LAST root wins. It is NOT ForwardingTableExports[0]; see
	// that field.
	ForwardingTableExport string
	// ForwardingTableExports is the FULL `forwarding-table export` list as
	// authored (#6659). The leaf is declared `multi: true`, but the compiler
	// read it with nodeVal and kept only the first policy — so a second policy
	// was neither rendered NOR reference-checked, and a DANGLING reference in
	// any slot but the first committed clean, defeating the very gate
	// (validatePolicyReferencesStrict) whose error text warns that "the
	// expected ECMP / consistent-hash load-balancing would be silently
	// disabled".
	//
	// ForwardingTableExport remains what the FRR renderer consumes (resolveECMP
	// derives ecmpMaxPaths from exactly one policy-statement).
	// validateForwardingTableExportSingleStrict rejects a multi-valued list
	// rather than letting it silently collapse.
	//
	// #6674 RATIFIED that rejection as the permanent contract rather than a
	// pending feature, and the reason is worth stating because "Junos takes a
	// chain here" is true and still does not make a chain implementable.
	// resolveECMP derives exactly TWO booleans from the ONE named policy: any
	// term with a load-balance action sets ecmpMaxPaths to 64, and any term
	// with `consistent-hash` sets fc.ConsistentHash. It evaluates no `from`
	// match, no term order, and no terminating action. Junos evaluates an
	// export chain PER ROUTE and stops at the first terminating action, so the
	// only cheap composition — OR the flags across the chain — is NOT Junos: a
	// route accepted by the first policy never reaches the second, yet the OR
	// would apply the second's load-balance to it. And the faithful reading
	// cannot be expressed at all, because the value being derived is FRR's
	// global `maximum-paths`, which has no per-route form. Supporting a chain
	// therefore needs a per-route forwarding-policy model xpf does not have —
	// a feature, tracked separately, not a bug in this read.
	//
	// #6673: the scalar is NOT element [0] of this list, and the list is read
	// with multiLeafAuthoredValues so empty values are KEPT. Two shapes make
	// the two differ, and both change which policy renders:
	//
	//   - an empty value in the first slot (`export [ "" p1 ];`, `export [ ];
	//     export p1;`, `export { ""; p1; }`, or the flat-set `export ""` +
	//     `export p1` pair). nodeVal selects "" — no export policy — which is
	//     what an operator blanking the export gets; an empty-FILTERED [0]
	//     promoted p1 into the selected slot instead.
	//   - two top-level `routing-options` roots. compiler_dispatch.go calls
	//     compileRoutingOptions once per root, so the scalar re-assigns (LAST
	//     wins) while this list appends — [0] names the FIRST root's policy.
	//
	// Keeping empty values guarantees the list always contains the selected
	// value, so the gates and diagnostics reading it describe the policy that
	// actually renders. An empty entry is a selection, not a second policy:
	// count with nonEmptyValues and skip empties when checking a reference.
	ForwardingTableExports []string
	AutonomousSystem       uint32 // autonomous-system <number>
	// routerID is the global `routing-options router-id` default. It is
	// compiler-only: resolveRoutingOptionsRouterID copies it into protocol
	// config before Config is serialized to the routing helper.
	routerID                  string
	RibGroups                 map[string]*RibGroup
	InterfaceRoutesRibGroup   string     // global interface-routes { rib-group inet <name>; }
	InterfaceRoutesRibGroupV6 string     // global interface-routes { rib-group inet6 <name>; }
	BMP                       *BMPConfig `json:"BMP,omitempty"`
}

// Static-route administrative distance bounds shared across strict-commit
// schema validation, FRR staticd rendering (#12060), and the userspace FIB
// wire coercion (#19464).
const (
	// DefaultStaticRoutePreference is the Junos default administrative distance
	// for static routes (5).
	DefaultStaticRoutePreference = 5
	// MinStaticRoutePreference is the minimum strict-commit static/generate
	// route preference accepted by FRR staticd (1).
	MinStaticRoutePreference = 1
	// MaxStaticRoutePreference is the maximum installable FRR static/generate
	// route preference (254; 255 is FRR zebra's DISTANCE_INFINITY sentinel).
	MaxStaticRoutePreference = 254
)

// DefaultGenerateRoutePreference is the Junos default administrative distance
// for `routing-options generate route` (and aggregate) routes (#19270).
// Keeping generate routes at 130 (instead of FRR staticd's omitted-distance
// default 1 / helper zero-value 0) preserves Junos protocol ranking:
// static (5) < OSPF internal (10) < IS-IS (15/18) < RIP (100) < generate (130)
// < OSPF external (150) < BGP (170) < DHCP default (200) < cluster Null0 (250).
const DefaultGenerateRoutePreference = 130

// EffectiveGenerateRoutePreference returns the installable FRR/helper
// administrative distance for a generate route (#19270). Non-positive values
// normalize to DefaultGenerateRoutePreference (130), and values above 254
// clamp to 254 (255 is FRR zebra's DISTANCE_INFINITY sentinel).
func EffectiveGenerateRoutePreference(preference int) int {
	if preference <= 0 {
		return DefaultGenerateRoutePreference
	}
	if preference > MaxStaticRoutePreference {
		return MaxStaticRoutePreference
	}
	return preference
}

// GenerateRoute defines a Junos generate (aggregate) route.
// In FRR, these become blackhole/reject static routes or BGP aggregate-address.
type GenerateRoute struct {
	Prefix  string // route prefix (e.g. "192.168.0.0/16")
	Policy  string // contributing route policy (optional; #11456: unevaluable — a policy-bearing aggregate is not installed anywhere)
	Discard bool   // discard traffic to this route (blackhole)
	// Preference is the route's administrative distance (1..254; default 130,
	// matching Junos generate/aggregate preference, #19270).
	Preference int
	// HasPreference distinguishes an explicitly configured preference --
	// including one equal to the default 130 -- from an absent one when
	// merging duplicate blocks for the same prefix (mirroring StaticRoute).
	HasPreference bool `json:"HasPreference"`
	// prefixAliases retains every authored spelling folded into Prefix by
	// the same-prefix merge (#15658), for helper-refused mask diagnostics.
	// Compiler-only, like StaticRoute.destinationAliases.
	prefixAliases []string `json:"-"`
}

// RibGroup defines a RIB group for route sharing between routing instances.
type RibGroup struct {
	Name       string
	ImportRibs []string // import-rib [ rib1 rib2 ... ]
}

// ConnectedNetworkPrefix converts an interface address in CIDR form
// (e.g. "10.0.1.1/24" or "2001:db8::1/64") to its masked network prefix
// ("10.0.1.0/24"), applying the connected-route skip rules shared by the
// userspace FIB connected-route builder (pkg/dataplane/userspace,
// connectedPrefixesForInterface) and the rib-group per-prefix leak
// (pkg/routing, #3876). Both callers derive the SAME prefix set from an
// address so the ip rules the leak installs match the connected routes the
// FIB actually carries in the source table.
//
// A host address (/32 IPv4, /128 IPv6), a default route (/0), and an IPv6
// link-local address carry no leakable connected network and return
// ok=false. family is "inet" or "inet6". Unparseable input returns ok=false.
func ConnectedNetworkPrefix(cidr string) (prefix, family string, ok bool) {
	ip, network, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || network == nil {
		return "", "", false
	}
	ones, bits := network.Mask.Size()
	if ones <= 0 || ones == bits {
		// Default route (/0) or a host route (/32, /128) — no connected
		// network prefix to leak.
		return "", "", false
	}
	if ip.To4() == nil {
		family = "inet6"
		if ip.IsLinkLocalUnicast() {
			return "", "inet6", false
		}
	} else {
		family = "inet"
	}
	network.IP = ip.Mask(network.Mask)
	return network.String(), family, true
}

// IPv6LinkCandidate reports whether cidr is a parseable IPv6 interface
// address — any prefix length, link-local included. It answers only "does
// this interface speak IPv6 on some link", unlike ConnectedNetworkPrefix,
// which derives the leakable connected network and rejects link-local (a
// link-local address carries no connected network to leak or to match a
// gateway against). forwardingGatewayInterface (#11420) uses this to scope
// a bare link-local gateway to the unique IPv6-capable interface; it must
// never feed rib-group leaks or connected routes.
func IPv6LinkCandidate(cidr string) bool {
	ip, _, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil || ip == nil {
		return false
	}
	return ip.To4() == nil
}

// NextHopEntry defines a single next-hop for a static route.
type NextHopEntry struct {
	Address   string // IP address (e.g. "10.0.1.1" or "fe80::1")
	Interface string // outgoing interface (for IPv6 link-local)
	// Preference is this next-hop's own administrative distance, carried from
	// a `qualified-next-hop <gw> { preference N; }` (#3871 — the Junos
	// FLOATING-static idiom: a primary next-hop plus a less-preferred backup).
	// Valid only when HasPreference. A plain `next-hop` leaves HasPreference
	// false and renders at the ROUTE-level distance (StaticRoute.Preference),
	// so plain `next-hop [ a b ]` stays equal-cost ECMP while a qualified
	// backup renders at its own higher distance and installs only when the
	// primary next-hop is down. Folding the qualified preference into the
	// single route-level Preference (the pre-#3871 behavior) rendered every
	// next-hop at equal cost, so the floating static load-balanced over the
	// backup instead of preferring the primary.
	Preference    int
	HasPreference bool
	// Metric is the qualified-next-hop metric (#3871). Userspace static
	// installs order metric tiers after effective preference, keeping equal
	// preference/metric paths in ECMP. The management-VRF installer encodes
	// tiers in Linux's single route-priority field; FRR 10.6 has no static
	// metric operand and keeps same-distance paths in ECMP. #11447 also carries
	// the metric into IGP redistribution route-maps. Valid only when HasMetric.
	Metric    int
	HasMetric bool
	// Weight is the optional static WCMP weight (1..255; 0 = default weight 1)
	// compiled into weighted ECMP bucket tables in userspace-dp (#19587).
	Weight int `json:"Weight,omitempty"`
	// qualified marks an entry compiled from a qualified-next-hop statement
	// while later statements for the same gateway can still fold into it
	// (#12308, compiler_static_qnh_merge_12308.go). Compile-only and transient:
	// finalizeQualifiedNextHops12308 clears it before any validator or consumer
	// reads the route, so a compiled Config never carries it and NextHopEntry
	// equality outside the compiler is unchanged. Unexported compiler
	// bookkeeping: JSON encoders never serialize unexported fields, so no
	// compiled-config rendering can carry it.
	qualified bool
}

// StaticRoute defines a single static route.
type StaticRoute struct {
	Destination string // CIDR: "10.0.0.0/8" or "::/0"
	// destinationAliases retains alternate authored CIDR spellings for
	// commit-time diagnostics after compileStaticRoutes folds them by masked
	// prefix. It is compiler-only diagnostics state; unexported (and tagged
	// `json:"-"`), so no compiled-config JSON rendering can carry it.
	destinationAliases []string `json:"-"`
	// competingNextTableTargets records competing targets found while folding
	// routes with the same masked destination. The tolerant compiler retains
	// one deterministic target after warning; strict validation rejects.
	competingNextTableTargets []string `json:"-"`
	noInstallConflict         bool     `json:"-"`
	// noDispositionAliases preserves #11327 diagnostics when an actionless
	// alias folds into an installable route.
	noDispositionAliases []string       `json:"-"`
	NextHops             []NextHopEntry // preference/metric tiers; equal tiers form ECMP
	Discard              bool           // null route (blackhole): silently drop matching traffic
	// Reject installs an unreachable route: matching traffic is dropped AND an
	// ICMP unreachable is returned to the source (Junos `route <p> reject` →
	// FRR `ip route <p> reject`). Distinct from Discard (Junos `discard` → FRR
	// Null0/blackhole, a silent drop). Both suppress a next-hop; Reject and
	// Discard are mutually exclusive per route (Junos allows only one action).
	Reject bool
	// NoInstall carries Junos `no-install` intent in the compiled config.
	// REST and helper config JSON include it so readers can distinguish an
	// excluded route; route installers omit routes for which it is set.
	NoInstall  bool `json:"NoInstall"`
	Preference int  // route preference (admin distance), default 5

	// HasPreference distinguishes an explicitly configured preference --
	// INCLUDING one equal to the default 5 -- from an absent one (#9125).
	//
	// Without it the merge of two hierarchical `route <p> { }` blocks tested
	// `route.Preference != 5` to decide whether the later block said anything,
	// so an operator who wrote `preference 5` was indistinguishable from one
	// who wrote nothing and their statement was silently dropped.
	// The field is semantic state and is part of compiled-config JSON; the
	// config tree remains the persistence source and the compiler recomputes
	// the bit on every load.
	HasPreference bool   `json:"HasPreference"`
	NextTable     string // routing instance name for inter-VRF route leaking (e.g. "Comcast.inet.0" → "Comcast")
	// NextTableRaw preserves the operator's original next-table token
	// (e.g. "Comcast.inet.0") before parseNextTableInstance strips the
	// family/index suffix. The commit-time definedness gate
	// (validateNextTableTargetReferencesStrict) reports this raw token so
	// the error names exactly what was typed, and the raw grammar is not
	// lost before validation runs (#5693). Empty when no next-table.
	NextTableRaw string
	// Labels carries outgoing MPLS labels to impose for labelled static routes (#19577).
	Labels []uint32 `json:"labels,omitempty"`
	// invalidLabels records malformed/reserved static-route label tokens for validateMPLSConfig.
	invalidLabels []string
}

// ProtocolsConfig holds dynamic routing protocol configuration.
type ProtocolsConfig struct {
	OSPF                *OSPFConfig
	OSPFv3              *OSPFv3Config
	BGP                 *BGPConfig
	RIP                 *RIPConfig
	ISIS                *ISISConfig
	RouterAdvertisement []*RAInterfaceConfig
	LLDP                *LLDPConfig
	MPLS                *MPLSConfig `json:",omitempty"`
	EVPN                *EVPNConfig `json:",omitempty"`
}

// LLDPConfig holds LLDP (Link Layer Discovery Protocol) configuration.
type LLDPConfig struct {
	Interfaces     []LLDPInterface // interfaces to enable LLDP on
	Interval       int             // transmit interval in seconds (0 = default 30)
	HoldMultiplier int             // hold multiplier (0 = default 4)
	Disable        bool            // globally disable LLDP
}

// LLDPInterface holds per-interface LLDP configuration.
type LLDPInterface struct {
	Name    string
	Disable bool // per-interface disable
}

// OSPFv3Config holds OSPFv3 (IPv6 OSPF) routing configuration.
type OSPFv3Config struct {
	RouterID string
	Areas    []*OSPFv3Area
	Export   []string
	// Disable (#16572): `protocols ospf3 disable` — the whole protocol
	// is shut. The compiler still records areas/interfaces so the
	// statement survives, but no consumer may activate OSPFv3.
	Disable bool
}

// OSPFv3Area defines an OSPFv3 area.
type OSPFv3Area struct {
	ID         string // "0.0.0.0" (backbone) or area number
	AreaType   string // "stub", "nssa", "" (normal)
	NoSummary  bool   // stub/nssa no-summary (totally stubby)
	Interfaces []*OSPFv3Interface
}

// OSPFv3Interface defines an interface participating in OSPFv3.
type OSPFv3Interface struct {
	Name    string
	Passive bool
	// Disable (#16572): `... interface <if> disable` excludes this
	// interface from OSPFv3; it must never be activated.
	Disable       bool
	NetworkType   string // "point-to-point", "broadcast", "point-to-multipoint" (#19365)
	Cost          int
	HelloInterval int  // hello-interval in seconds, 0 = ospf6d default (10)
	DeadInterval  int  // dead-interval in seconds, 0 = ospf6d default (40)
	RetransmitInt int  // retransmit-interval in seconds, 0 = ospf6d default (5)
	Priority      int  // DR-election priority (valid when HasPriority)
	HasPriority   bool // priority explicitly set; 0 is a valid value ("never DR")
	BFD           bool // enable BFD on this interface
	BFDInterval   int  // BFD minimum-interval in ms (0 = default)
	BFDMultiplier int  // BFD detect-multiplier (0 = default)
}

// RIPGroup is one `protocols rip group <name>` stanza (#16625).
// Junos groups share an export policy per neighbor set; the
// association must survive compilation or the renderer cannot
// enforce it per interface.
type RIPGroup struct {
	Name       string
	Interfaces []string // neighbor interfaces in this group
	Export     []string // per-group export chain (policy names / protocol tokens)
}

// RIPConfig holds RIP routing configuration.
type RIPConfig struct {
	Interfaces         []string // interfaces participating in RIP
	Passive            []string // passive interfaces, receive only
	Redistribute       []string // union of "connected", "static", "ospf" exports
	GlobalRedistribute []string // top-level export chain, excluding per-group exports (#17688)
	AuthKey            Secret   // authentication key/password; redacted on marshal (#2053)
	AuthType           string   // "md5" or "simple"
	// Groups (#16625): per-group neighbor/export association.
	// Redistribute remains the union for legacy consumers;
	// GlobalRedistribute retains the separate top-level chain (#17688).
	// Renderers MUST use Groups and GlobalRedistribute when Groups is non-empty.
	Groups []*RIPGroup
	// Disable (#16572): `protocols rip disable` shuts the protocol.
	Disable bool
}

// MaxISISMetric is the FRR wide-style IS-IS interface metric ceiling. FRR
// defaults to wide metric-style; the narrower style's alternate ceiling is
// not configured by xpf.
const MaxISISMetric = (1 << 24) - 1

// ISISConfig holds IS-IS routing configuration.
type ISISConfig struct {
	NET             string // ISO NET address (e.g. "49.0001.0100.0000.0001.00")
	Level           string // "level-1", "level-2", "level-1-2" (default "level-2")
	Interfaces      []*ISISInterface
	Export          []string // "connected", "static", etc.
	AuthKey         Secret   // area-level authentication key; redacted on marshal (#2053)
	AuthType        string   // "md5" or "simple" (plaintext)
	WideMetricsOnly bool     // use wide (32-bit) metrics
	Overload        bool     // set overload bit
	// Disable (#16572): `protocols isis disable` shuts the protocol.
	Disable bool
}

// ISISInterface defines an interface participating in IS-IS.
type ISISInterface struct {
	Name    string
	Level   string // override per-interface
	Passive bool
	// Disable (#16572): `... interface <if> disable` excludes this
	// interface from IS-IS; it must never be activated.
	Disable       bool
	PointToPoint  bool   // point-to-point circuit (`isis network point-to-point`, #19365)
	Metric        int    // 0 = default; negative marks a malformed parsed value
	AuthKey       Secret // per-interface authentication key; redacted on marshal (#2053)
	AuthType      string // "md5" or "simple"
	BFD           bool   // enable BFD on this interface
	BFDInterval   int    // BFD minimum-interval in ms (0 = default)
	BFDMultiplier int    // BFD detect-multiplier (0 = default)
}

// RAInterfaceConfig configures Router Advertisement on an interface.
type RAInterfaceConfig struct {
	Interface     string
	ManagedConfig bool   // managed-configuration (M flag)
	OtherStateful bool   // other-stateful-configuration (O flag)
	Preference    string // "high", "medium", "low" (default: medium)
	// DefaultLifetime is the RA header Router Lifetime in seconds (RFC 4861
	// §4.2). It is meaningful ONLY when DefaultLifetimeSet is true; an
	// EXPLICIT 0 means "not a default router" (RFC 4861 §6.2.1) and MUST be
	// preserved through to the wire. When DefaultLifetimeSet is false the
	// field is unset and readers derive min(3*effective max-adv, 9000)
	// via EffectiveRouterLifetime (#14605; 1800s at the default max 600s).
	DefaultLifetime    int
	DefaultLifetimeSet bool // true when default-lifetime was explicitly configured
	MaxAdvInterval     int  // seconds, 0 = default (600)
	MinAdvInterval     int  // seconds, 0 = default (200)
	Prefixes           []*RAPrefix
	DNSServers         []string // recursive DNS server addresses
	NAT64Prefix        string   // PREF64 prefix (e.g. "64:ff9b::/96")
	NAT64PrefixLife    int      // PREF64 lifetime in seconds (0 = default)
	LinkMTU            int      // advertised link MTU, 0 = omit
	SourceLinkLocal    string   // explicit link-local to use as RA source (overrides auto-selected)
	// ProtectedPrefixes is the box-wide set of CONFIGURED IPv6 prefixes
	// (interface addresses, static RA prefixes, NAT64 prefixes) that a
	// DELEGATED prefix must not overlap (#10856). It is set ONLY by the
	// daemon's buildRAConfigs, exactly like RAPrefix.Delegated: the compiler
	// leaves it nil, so an operator-authored prefix is never refused against
	// it. The sender consults it for delegated PIOs only — defense in depth
	// behind the DHCPv6 decoder, which refuses the same overlaps at
	// extraction time. #12533 pins are the scoped exception (see
	// PinnedPrefixes on this config and RAPrefix.Pinned).
	ProtectedPrefixes []string // configured prefixes a delegated prefix must not overlap
	// PinnedPrefixes is the scoped operator-pin set (#12533) for this
	// RA interface's delegated prefixes: masked CIDR strings stamped by
	// buildRAConfigs from the DHCP clients that target this interface.
	// A delegated PIO marked Pinned that is covered by one of these is
	// emitted despite the class/overlap refusals; everything else keeps
	// the #10856 refusal. Nil for hand-built configs.
	PinnedPrefixes []string
	// ReachableTime / RetransTimer are the RFC 4861 §4.2 RA header fields,
	// in milliseconds (#4307). 0 = "unspecified" (host uses its own
	// default), which is the pre-#4307 wire behavior.
	ReachableTime int // reachable-time (ms), 0 = unspecified
	RetransTimer  int // retransmit-timer (ms), 0 = unspecified
}

// RAMinAdvIntervalFloorSeconds is the RFC 4861 §6.2.1 minimum unsolicited
// periodic Router Advertisement interval (3 seconds).
const RAMinAdvIntervalFloorSeconds = 3

// EffectiveMaxAdvInterval returns the MaxRtrAdvInterval the RA sender
// uses: the configured value when positive, otherwise the RFC 4861
// §6.2.1 default (600s).
func (ra *RAInterfaceConfig) EffectiveMaxAdvInterval() int {
	if ra != nil && ra.MaxAdvInterval > 0 {
		return ra.MaxAdvInterval
	}
	return RADefaultMaxAdvIntervalSeconds
}

// defaultRAMinAdvInterval derives the default MinRtrAdvInterval for an
// effective max-advertisement-interval: max/3 floored at the RFC 4861 §6.2.1
// 3-second minimum (and capped at max for tolerant-loaded legacy maxima < 3s).
// For accepted maxima 4..8 this yields 3s, satisfying both min >= 3 and
// min <= 0.75*max; for >= 9 it yields max/3.
func defaultRAMinAdvInterval(maxI int) int {
	minI := maxI / 3
	if minI < RAMinAdvIntervalFloorSeconds {
		minI = RAMinAdvIntervalFloorSeconds
	}
	if minI > maxI {
		minI = maxI
	}
	if minI < 1 {
		minI = 1
	}
	return minI
}

// EffectiveAdvIntervals returns the effective (min, max) periodic unsolicited
// RA interval bounds in seconds, shared by the RA sender and operational
// status surfaces (#19905, #19906).
//
// Strict validation (crossCheckRAIntervals) rejects explicit minima that
// exceed 0.75*effectiveMax (including minimum-only configs against the 600s
// default max). If an out-of-ratio or sub-floor minimum reaches runtime via
// tolerant load or peer-sync, it falls back deterministically to
// defaultRAMinAdvInterval(maxI) so sender scheduling and status agree.
func (ra *RAInterfaceConfig) EffectiveAdvIntervals() (minInterval, maxInterval int) {
	maxI := ra.EffectiveMaxAdvInterval()
	if ra == nil || ra.MinAdvInterval <= 0 {
		return defaultRAMinAdvInterval(maxI), maxI
	}
	minI := ra.MinAdvInterval
	if minI < RAMinAdvIntervalFloorSeconds || int64(minI)*4 > int64(maxI)*3 || minI >= maxI {
		return defaultRAMinAdvInterval(maxI), maxI
	}
	return minI, maxI
}

// DefaultRouterLifetime returns the RFC 4861 §6.2.1 default Router
// Lifetime for an unset default-lifetime: 3 * effective
// MaxRtrAdvInterval, capped at 9000s. For the default max (600s) this
// is 1800s, preserving the historic default.
func (ra *RAInterfaceConfig) DefaultRouterLifetime() int {
	lifetime := 3 * ra.EffectiveMaxAdvInterval()
	if lifetime > RADefaultLifetimeMaxSeconds {
		lifetime = RADefaultLifetimeMaxSeconds
	}
	return lifetime
}

// EffectiveRouterLifetime returns the Router Lifetime buildRA should
// advertise before wire clamping: an explicit default-lifetime verbatim
// (including 0, "not a default router"), otherwise the derived default
// above.
func (ra *RAInterfaceConfig) EffectiveRouterLifetime() int {
	if ra != nil && ra.DefaultLifetimeSet {
		return ra.DefaultLifetime
	}
	return ra.DefaultRouterLifetime()
}

// RAPrefix defines a prefix advertised via RA.
type RAPrefix struct {
	Prefix        string // CIDR notation
	OnLink        bool   // on-link flag (default true)
	Autonomous    bool   // SLAAC autonomous flag (default true)
	ValidLifetime int    // seconds, 0 = default (2592000 = 30 days)
	PreferredLife int    // seconds, meaningful when PreferredLifeSet; otherwise 0 = default (604800 = 7 days)
	// PreferredLifeSet records that PreferredLife was explicitly supplied —
	// by the operator's preferred-lifetime leaf or, for a delegated prefix,
	// by the DHCPv6 IAPREFIX itself — so an explicit 0 is distinguishable
	// from unset. RFC 8415 §21.22 makes preferred 0 legal (deprecated) and
	// RFC 4862 §5.5.4 deprecates addresses from such a prefix; conflating it
	// with unset re-advertised a dying PD prefix at the 7-day default
	// (#14606), mirroring DefaultLifetimeSet (#4119) for the RA header.
	// The compiler sets it only when the leaf is present; buildRAConfigs
	// sets it always on the PD path (the delegation always carries a
	// preferred lifetime, including 0). Hand-built values with the flag
	// false keep the historical <=0 default substitution.
	PreferredLifeSet bool
	// Delegated marks a prefix DERIVED from a DHCPv6 IA_PD delegation rather
	// than authored by the operator (#6587).
	//
	// It exists because pkg/ra cannot otherwise tell the two apart, and the
	// right answer differs: a delegated /0 is upstream garbage and must never
	// be advertised on-link + autonomous to the LAN, while an operator-authored
	// `::/0` is a legitimate configuration a blanket floor would silently
	// break. #6581 fixed the same class at the DHCPv6 DECODER for exactly this
	// reason — by the time a prefix reaches pkg/ra the provenance was gone.
	//
	// Set ONLY by buildRAConfigs (pkg/daemon) on the PD path; the compiler
	// leaves it false for operator-authored prefixes by construction.
	Delegated bool
	// Pinned marks a DELEGATED prefix whose acceptance came from an
	// explicit operator pin (#12533) rather than the ordinary
	// global-unicast / no-overlap path. It is a SEPARATE provenance bit
	// from Delegated: Delegated says "came from a delegation", Pinned
	// says "accepted only because the operator pinned covering space".
	// Set ONLY by buildRAConfigs on the PD path from
	// DelegatedPrefix.Pinned; the compiler leaves it false. The RA
	// sender consults it (with the pin set on the RA config) to apply
	// the same scoped exception at emission, and configEqual treats a
	// change as wire-affecting.
	Pinned bool
	// ValidExpiresAtMonoSet and PreferredExpiresAtMonoSet record whether
	// ValidExpiresAtMono and PreferredExpiresAtMono carry valid monotonic
	// deadlines (needed because a valid monotonic offset relative to
	// raMonoOrigin may be zero or negative, #19523). Packed next to the
	// other bool flags to avoid tail padding.
	ValidExpiresAtMonoSet     bool `json:"-"`
	PreferredExpiresAtMonoSet bool `json:"-"`
	// ValidExpiresAt is the absolute wall-clock expiry of the valid
	// lifetime for a delegated prefix (#15057): Obtained+granted-valid.
	// Carrying the expiry rather than a decayed remaining value keeps the
	// desired set stable as wall time advances — buildRA computes the
	// remaining lifetime at send time, so the 2s cluster reconcile does
	// not see the desired set change every second and restart the sender.
	// Zero means no expiry (infinite, zero-obtained, or unset/operator
	// prefix). Unix-nano int64 is the on-wire/config JSON shape, so the
	// golden fixtures marshal it as a plain number.
	ValidExpiresAt int64
	// PreferredExpiresAt is the absolute wall-clock expiry of the
	// preferred lifetime for a delegated prefix (#15057), mirroring
	// ValidExpiresAt. Zero means no preferred expiry (infinite, zero
	// preferred, zero-obtained, or unset/operator prefix). Whether a zero
	// value means deprecated-0 is decided by PreferredLifeSet, not by
	// this field.
	PreferredExpiresAt int64
	// ValidExpiresAtMono and PreferredExpiresAtMono carry the monotonic-clock
	// expiry deadlines (nanoseconds relative to raMonoOrigin, gated by
	// ValidExpiresAtMonoSet / PreferredExpiresAtMonoSet) derived from
	// DelegatedPrefix.Obtained (#19523). Evaluating decay on the monotonic
	// clock keeps LAN RA lifetimes invariant across forward or backward
	// wall-clock steps (e.g. chrony/NTP makestep after WAN PD bring-up) and
	// consistent with pkg/dhcp's monotonic lease decay. Tagged json:"-" so
	// compiled-config JSON fixtures remain unchanged; when unset (legacy or
	// wall-only callers/tests), pkg/ra falls back to ValidExpiresAt /
	// PreferredExpiresAt.
	ValidExpiresAtMono     int64 `json:"-"`
	PreferredExpiresAtMono int64 `json:"-"`
}

// OSPFConfig holds OSPF routing configuration.
type OSPFConfig struct {
	RouterID string // e.g. "10.0.0.1"
	// #9408: MEGABITS PER SECOND — the unit FRR's `auto-cost
	// reference-bandwidth (1-4294967)` takes, NOT the bits/s the Junos leaf
	// is written in. The name carries the unit because the two differ by
	// 10^6 and the field is the boundary between them: the operator's token
	// is parsed and converted by ospfReferenceBandwidthMbps in
	// compileProtocols, and pkg/frr renders this field verbatim. 0 means
	// unset — no auto-cost line is emitted and FRR's own default (100 Mbps)
	// applies.
	ReferenceBandwidthMbps int
	PassiveDefault         bool // all interfaces passive by default
	Areas                  []*OSPFArea
	Export                 []string // export policy names (future)
	// Disable (#16572): `protocols ospf disable` — the whole protocol
	// is shut. Areas/interfaces are still recorded, but no consumer
	// may activate OSPF.
	Disable bool
}

// OSPFArea defines an OSPF area.
type OSPFArea struct {
	ID           string // "0.0.0.0" (backbone) or area number
	AreaType     string // "stub", "nssa", "" (normal)
	NoSummary    bool   // stub/nssa no-summary (totally stubby)
	Interfaces   []*OSPFInterface
	VirtualLinks []*OSPFVirtualLink
}

// OSPFVirtualLink defines a virtual link to the backbone through a transit area.
type OSPFVirtualLink struct {
	NeighborID  string // router-id of ABR at the other end
	TransitArea string // the area this virtual-link traverses (the area ID where it's configured)
}

// OSPFInterface defines an interface participating in OSPF.
type OSPFInterface struct {
	Name      string
	Passive   bool // passive interface (no hello)
	NoPassive bool // override passive-default (explicitly active)
	// Disable (#16572): `... interface <if> disable` excludes this
	// interface from OSPF; it must never be activated (unlike passive,
	// which still advertises the prefix and receives).
	Disable       bool
	Cost          int    // OSPF cost, 0 = default
	HelloInterval int    // hello-interval in seconds, 0 = FRR default (10)
	DeadInterval  int    // dead-interval (router-dead-interval) in seconds, 0 = FRR default (40)
	RetransmitInt int    // retransmit-interval in seconds, 0 = FRR default (5)
	Priority      int    // DR-election priority (valid when HasPriority)
	HasPriority   bool   // priority explicitly set; 0 is a valid value ("never DR"), so a bare int cannot distinguish it from unset
	NetworkType   string // "point-to-point", "broadcast", "" (default)
	AuthType      string // "md5", "simple", "" (none)
	AuthKey       Secret // authentication key/password; redacted on marshal (#2053)
	AuthKeyID     int    // key-id for MD5 (1-255); 0 means unset/invalid, never defaulted
	BFD           bool   // enable BFD on this interface
	BFDInterval   int    // BFD minimum-interval in ms (0 = default)
	BFDMultiplier int    // BFD detect-multiplier (0 = default)
	// AuthMD5Keys retains every configured key ID during rollover. AuthKey and
	// AuthKeyID remain the legacy single-key view for existing consumers.
	AuthMD5Keys []OSPFMD5Key12186
	// AuthMD5KeyConflictIDs (#15935) records key-ids restated with a
	// different non-empty key in another fragment (compiler-detected
	// conflicting duplicate). Strict compile rejects; lenient warns and
	// the first key wins. Not serialised: compile-time diagnostic only.
	AuthMD5KeyConflictIDs []int `json:"-"`
}

// BGPConfig holds BGP routing configuration.
type BGPConfig struct {
	LocalAS              uint32
	RouterID             string
	ClusterID            string // route reflector cluster ID
	GracefulRestart      bool   // enable graceful restart
	Multipath            int    // maximum equal-cost paths (0 = disabled)
	MultipathMultipleAS  bool   // allow multipath across different ASes
	MultipathIBGP        bool   // also enable iBGP multipath (FRR `maximum-paths ibgp`)
	LogNeighborChanges   bool   // log neighbor state transitions
	Dampening            bool   // enable route flap dampening
	DampeningHalfLife    int    // half-life in minutes (default 15)
	DampeningReuse       int    // reuse threshold (default 750)
	DampeningSuppress    int    // suppress threshold (default 2000)
	DampeningMaxSuppress int    // max suppress time in minutes (default 60)
	Neighbors            []*BGPNeighbor
	Export               []string // "connected", "static", "ospf", etc.
	Import               []string // inbound filter policy-statements (route-map in); #2490
	// Disable (#16572): `protocols bgp disable` shuts the protocol;
	// no `router bgp` stanza may be rendered.
	Disable bool
}

// BGPNeighbor defines a BGP peer.
type BGPNeighbor struct {
	Address              string // peer IP
	PeerAS               uint32
	GroupType            string `json:"-"` // authored group type for compiler validation; "" = undeclared
	LocalAS              uint32 // per-peering local-as (FRR `neighbor X local-as`); 0 = inherit router AS
	LocalAddress         string // BGP session source (FRR `neighbor X update-source`); "" = none
	HoldTime             int    // hold-time in seconds (FRR `neighbor X timers <keepalive> <hold>`); 0 = FRR default (180)
	Passive              bool   // do not initiate — wait for the peer (FRR `neighbor X passive`)
	Description          string
	MultihopTTL          int      // 0 = directly connected
	Export               []string // export policies (route-map out): group default + per-neighbor override; last wins (most-specific)
	Import               []string // import policies (route-map in): group default + per-neighbor override; last wins (most-specific); #2490
	FamilyInet           bool     // activate under address-family ipv4 unicast
	FamilyInet6          bool     // activate under address-family ipv6 unicast
	FamilyEVPN           bool     `json:",omitempty"` // activate under address-family l2vpn evpn (#19576)
	UnsupportedInetSAFI  bool     `json:"-"`          // unsupported inet SAFI; prevents unicast fallback activation
	UnsupportedInet6SAFI bool     `json:"-"`          // compiler-only SAFI evidence (#11815)
	UnsupportedEVPNSAFI  bool     `json:"-"`          // unsupported evpn SAFI; prevents unicast fallback activation (#19576)
	CrossFamilyInet      bool     `json:"-"`          // IPv6 peer's unrenderable inet family; suppresses default activation (#12185)
	GroupName            string   // BGP group name (for display)
	AuthPassword         Secret   // TCP MD5 password for BGP session; redacted on marshal (#2053)
	// AuthPasswordUnresolved is set when authentication-key-file was configured
	// for this neighbor but failed to load or validate on a tolerant compile
	// (#20004). FRR rendering fails closed by withholding the entire neighbor
	// rather than establishing an unauthenticated adjacency without TCP-MD5.
	AuthPasswordUnresolved bool   `json:",omitempty"`
	authPasswordFile       string // optional 0600 secretfile path resolved during compile (#19589)
	BFD                    bool   // enable BFD for this neighbor
	BFDInterval            int    // BFD minimum interval in ms (0 = default 300)
	BFDMultiplier          int    // BFD detect-multiplier (0 = default 3)
	RouteReflectorClient   bool   // mark as route-reflector client
	DefaultOriginate       bool   // advertise default route to this neighbor
	AllowASIn              int    // allow own AS in path N times (0 = disabled)
	RemovePrivateAS        bool   // strip private AS numbers from updates
	PrefixLimitInet        int    // max IPv4 prefixes (1..4294967295; 0 = unlimited only when unset)
	PrefixLimitInet6       int    // max IPv6 prefixes (1..4294967295; 0 = unlimited only when unset)
	// #15010: Junos prefix-limit teardown model. Without teardown the
	// limit is log-only (FRR warning-only). With teardown the session is
	// dropped on overflow; IdleTimeout minutes (0 = immediate re-establish
	// unless IdleForever) maps to FRR restart, Forever to no restart.
	PrefixLimitTeardownInet     bool // inet: teardown session on overflow
	PrefixLimitTeardownPctInet  int  // inet: warning threshold % (1..100; 0 = none)
	PrefixLimitIdleTimeoutInet  int  // inet: idle-timeout minutes (1..2400; 0 = none/forever per flag)
	PrefixLimitIdleForeverInet  bool // inet: idle-timeout forever (manual clear only)
	PrefixLimitTeardownInet6    bool
	PrefixLimitTeardownPctInet6 int
	PrefixLimitIdleTimeoutInet6 int
	PrefixLimitIdleForeverInet6 bool
	// Presence, not validity: never replace an authored invalid peer-as with
	// the internal-group default. The peer-as gate must still reject it.
	peerASConfigured bool
	// Disable (#16572): `... neighbor <ip> disable` (or an inherited
	// group `disable`) shuts this peering; it must not be declared,
	// activated, or given a BFD peer.
	Disable bool
}

// TunnelMode is a tunnel encapsulation mode (#16141). It is a
// string-underlying type so the JSON token is unchanged; only the
// Go type moves. The empty value is the unset default (GRE at the
// kernel/userspace renderers). TunnelModeNames in
// schema_validators.go is the schema-accepted subset
// {gre, ip6gre, wireguard}; TunnelModeIPIP is deliberately absent
// from it (the dataplane does not carry ipip, #4785/#6924) but the
// const exists because compiled/applied records and the kernel
// branch still name it. The TunnelConfig struct split was rejected:
// TunnelConfig is an applied record built by the daemon, not only
// operator input.
type TunnelMode string

const (
	// TunnelModeUnset is the zero value: no mode authored (GRE default).
	TunnelModeUnset TunnelMode = ""
	// TunnelModeGRE is `gre` encapsulation.
	TunnelModeGRE TunnelMode = "gre"
	// TunnelModeIPIP is `ipip` encapsulation (schema-rejected, #4785).
	TunnelModeIPIP TunnelMode = "ipip"
	// TunnelModeIP6GRE is `ip6gre` encapsulation.
	TunnelModeIP6GRE TunnelMode = "ip6gre"
	// TunnelModeWireGuard is `wireguard` encapsulation.
	TunnelModeWireGuard TunnelMode = "wireguard"
)

// TunnelConfig defines a GRE, IPIP, or other tunnel interface.
type TunnelConfig struct {
	Name            string     // Linux interface name (e.g. "gr-0-0-0", "ip-0-0-0")
	Mode            TunnelMode // gre, ipip, ip6gre, or wireguard ("" = unset/GRE default)
	Source          string     // local tunnel endpoint IP
	Destination     string     // remote tunnel endpoint IP
	Key             uint32     // GRE key 0..4294967295; 0 = unkeyed (K bit absent for native decap, #9899)
	TTL             int        // tunnel TTL 1..255, 0 = omitted = default 64 (explicit 0 rejects, #9899)
	Addresses       []string   // IPs to assign to tunnel interface (CIDR)
	RoutingInstance string     // destination routing-instance (VRF)
	Keepalive       int        // keepalive interval in seconds (0 = disabled)
	KeepaliveRetry  int        // number of missed keepalives before declaring down (0 = default 3)
	AnchorOnly      bool       // create a dummy anchor instead of a kernel tunnel device

	// MTU is the config-desired link MTU for the tunnel device (#1884):
	// the owning interface's `mtu` statement (unit-level overrides
	// interface-level for unit tunnels, mirroring compiler_iface
	// precedence). 0 means unconfigured — for a native-GRE AnchorOnly
	// anchor the tunnel manager then derives the MTU from the underlay
	// minus GRE overhead (#16517, see routing.anchorDesiredMTU); for
	// other anchors it writes MTU only as the one-time TUN-default
	// normalization when ADOPTING an anchor it did not create
	// (wireguard→gre same-name flip repair). Populated by
	// collectAppliedTunnels; the legacy standalone-CLI apply path
	// leaves it 0.
	MTU int
	// ClearDontFragmentBit clears DF in a native GRE IPv4 outer.
	// When false, GRE copies DF from an IPv4 inner (IPv6 inner => DF set).
	ClearDontFragmentBit bool
	// SequenceNumbers enables RFC 2890 GRE sequence number emission on encap
	// and ordering validation on decap (#19587).
	SequenceNumbers bool `json:"SequenceNumbers,omitempty"`

	// RIListMember is the routing-instance whose `interface` LIST names
	// this tunnel (after the daemon step-0a name normalization), or ""
	// (#1884). It is NOT a bind instruction — daemon_apply step 0a owns
	// list binds. The tunnel manager uses it as (a) an unbind VETO so a
	// stanza→list move never strips the 0a bind, and (b) the
	// observation-fallback claim target for later unbind-on-removal.
	// Populated by collectAppliedTunnels; the legacy CLI path leaves "".
	RIListMember string

	// WireGuard (#1432 S2a, multi-peer #1434). Populated only when
	// Mode == "wireguard". Minimal generic surface (the #1703 "generic
	// stanza") — not the full Junos wireguard grammar (S6).
	//
	// WgListenPort / WgLocalPrivkeyHex are TUNNEL-level (one kernel UDP
	// socket, one local identity per WG interface). WgPeers is the
	// ordered per-peer set (#1434): a WG interface may terminate N
	// peers, each with its own pubkey, AllowedIPs (cryptokey routing),
	// endpoint, keepalive, and optional preshared key. The compiler
	// sorts WgPeers by pubkey at the snapshot-builder boundary so both
	// HA nodes serialize byte-identical snapshots (compile determinism,
	// docs/research/1434-multitunnel-wg/plan.md §5.4).
	WgListenPort       uint16         // local UDP listen port for inbound WG
	WgLocalPrivkeyHex  Secret         // local static X25519 private key (hex, 64 chars); redacted on marshal (#2053)
	wgLocalPrivkeyFile string         // optional 0600 secretfile path resolved during compile (#19589)
	WgPeers            []WgPeerConfig // ordered per-peer set (#1434)
}

// WgPeerConfig is one WireGuard peer on a WG tunnel (#1434). A tunnel
// holds an ordered slice of these (TunnelConfig.WgPeers). The pubkey is
// the peer identity (the named-instance key in the schema); the compiler
// hard-rejects duplicate pubkeys at commit so the slice never carries
// two peers with one identity (the engine's reconcile_peers contract,
// userspace-dp wg/engine.rs).
type WgPeerConfig struct {
	PublicKeyHex     string   // peer static X25519 public key (hex, 64 chars)
	AllowedIPs       []string // this peer's AllowedIPs (CIDR) — cryptokey routing / decap inner-src gate
	Endpoint         string   // optional peer endpoint IP:port (initiator role)
	KeepaliveSecs    uint16   // optional persistent-keepalive seconds (0 = off)
	PresharedKeyHex  Secret   // optional per-peer PSK (hex, 64 chars); "" = zero PSK (#1434 B2); redacted on marshal
	presharedKeyFile string   // optional 0600 secretfile path resolved during compile (#19589)
}

// MarshalJSON redacts a credential embedded in a WireGuard peer ENDPOINT
// (#6733).
//
// A peer endpoint is a host:port, which RedactURL returns unchanged (measured,
// including bare IPv4/IPv6 literals), so this is defence in depth rather than a
// live leak: it costs nothing for every real configuration and removes the need
// to assert, in a census row nobody re-checks, that this field can never hold a
// credential. The #6733 census fails on any URL-shaped field that renders a
// planted credential verbatim, and an empty census is a stronger end state than
// a justified one.
//
// The alias type sheds this method to avoid recursion while preserving every
// field, so a field added to WgPeerConfig later is still marshalled.
func (w WgPeerConfig) MarshalJSON() ([]byte, error) {
	type alias WgPeerConfig
	v := alias(w)
	v.Endpoint = RedactURL(v.Endpoint)
	return json.Marshal(v)
}

// String redacts WgLocalPrivkeyHex AND every per-peer PresharedKeyHex so
// a `%v`/`%s`/slog format of a TunnelConfig never leaks WireGuard secret
// key material (#1432 S2a privkey hygiene + #1434 B2 PSK hygiene). The
// Rust side already zeroizes + redacts its copy; this closes the Go-side
// cleartext-log exposure.
func (tc *TunnelConfig) String() string {
	if tc == nil {
		return "<nil>"
	}
	priv := "<unset>"
	if tc.WgLocalPrivkeyHex.Reveal() != "" {
		priv = "<redacted>"
	}
	peers := make([]string, 0, len(tc.WgPeers))
	for _, p := range tc.WgPeers {
		psk := "<unset>"
		if p.PresharedKeyHex.Reveal() != "" {
			psk = "<redacted>"
		}
		peers = append(peers, fmt.Sprintf(
			"{PublicKeyHex:%s AllowedIPs:%v Endpoint:%s KeepaliveSecs:%d PresharedKeyHex:%s}",
			p.PublicKeyHex, p.AllowedIPs, p.Endpoint, p.KeepaliveSecs, psk))
	}
	return fmt.Sprintf("TunnelConfig{Name:%s Mode:%s Source:%s Destination:%s "+
		"WgListenPort:%d WgLocalPrivkeyHex:%s WgPeers:[%s]}",
		tc.Name, tc.Mode, tc.Source, tc.Destination,
		tc.WgListenPort, priv, strings.Join(peers, " "))
}

// cloneForUnit returns a deep copy of tc for a per-unit tunnel netdev,
// with Name overridden to linuxName. Every reference-typed field is
// given an INDEPENDENT backing array so a per-unit override on one unit
// (e.g. appending its own Addresses or WgPeers) never mutates a slice
// that a sibling unit inherited from the same interface-level tunnel
// (#3898). A plain `*tc = *ifc.Tunnel` struct copy only copies the
// slice headers (ptr+len+cap), so siblings would alias the parent's
// backing array and cross-contaminate each other's IPs / peers.
//
// Addresses is deliberately NOT copied (#16588). The interface-level
// tunnel has no address source of its own: its Addresses slice is only
// ever appended to by the compiler loop (compiler_interfaces.go) with
// the addresses of units that have NO per-unit tunnel, as those units
// are processed. A per-unit clone therefore seeded from it would
// inherit every earlier inheriting unit's addresses, installing the
// same IP/prefix on several GRE/IPIP netdevs with different remote
// endpoints depending on authored unit order. A per-unit tunnel's
// addresses are exactly its own unit's addresses, appended by the
// compiler after the clone, so the clone starts empty. Inheriting
// units (unit.Tunnel == nil) still share ifc.Tunnel and its collected
// addresses unchanged.
//
// Deep-copied / cleared fields (audit of TunnelConfig for reference
// types):
//   - Addresses      []string — cleared, see above (#16588)
//   - WgPeers         []WgPeerConfig, and each peer's nested AllowedIPs []string
//
// All other fields are value types (strings, ints, uint32, uint16,
// bool, Secret which is a string alias) and are safe to copy by value.
func (tc *TunnelConfig) cloneForUnit(linuxName string) *TunnelConfig {
	cp := *tc
	cp.Name = linuxName
	cp.Addresses = nil
	if tc.WgPeers != nil {
		cp.WgPeers = make([]WgPeerConfig, len(tc.WgPeers))
		for i, p := range tc.WgPeers {
			cp.WgPeers[i] = p
			if p.AllowedIPs != nil {
				cp.WgPeers[i].AllowedIPs = append([]string(nil), p.AllowedIPs...)
			}
		}
	}
	return &cp
}

// WgOuterFamilyV6 reports whether the tunnel's outer transport family is
// IPv6 (#1434). A WG interface binds ONE kernel UDP socket, so it has a
// single outer family. The family is derived from the peer(s) that
// declare an endpoint; the commit-time validator
// (validateWireguardPeers) rejects a config where endpoint-bearing peers
// disagree on family, so reading the FIRST endpoint-bearing peer here is
// safe. Returns false (IPv4 default) when no peer declares an endpoint
// (responder-only / roaming — the Rust control thread may still LEARN a
// v6 endpoint, which the larger v6 MTU overhead and dual-stack socket
// accommodate; the conservative v4 default here is the outer-family
// SNIFF, distinct from the MTU overhead, which defaults to the larger v6
// value — see wgTunMTUForEndpoint).
func (tc *TunnelConfig) WgOuterFamilyV6() bool {
	for _, p := range tc.WgPeers {
		if p.Endpoint == "" {
			continue
		}
		// The strict commit gate (endpointFamily) requires a concrete
		// `host:port` (IPv6 as `[addr]:port`), and the lexer preserves the
		// bracketed literal whole (#5182), so SplitHostPort recovers the
		// host for classification. The bare-IP fallback is retained as
		// defense-in-depth for a leniently-loaded config that never went
		// through the strict gate.
		//
		// #7158: the host may now be a DNS HOSTNAME as well as a literal, so
		// a failed ParseIP below is no longer evidence of a malformed
		// endpoint.
		if host, _, err := net.SplitHostPort(p.Endpoint); err == nil {
			if ip := net.ParseIP(host); ip != nil {
				return ip.To4() == nil
			}
		}
		if ip := net.ParseIP(p.Endpoint); ip != nil {
			return ip.To4() == nil
		}
	}
	return false
}

// WgHasEndpoint reports whether any peer on the tunnel declares an
// endpoint (#1434). A tunnel with no endpoint-bearing peer is
// responder-only/roaming; callers (e.g. the MTU overhead pick) treat
// that as the conservative v6 case.
func (tc *TunnelConfig) WgHasEndpoint() bool {
	for _, p := range tc.WgPeers {
		if p.Endpoint != "" {
			return true
		}
	}
	return false
}

// RoutingInstanceConfig represents a VRF-based routing instance.
type RoutingInstanceConfig struct {
	Name         string
	Description  string
	InstanceType string // instance-type: "forwarding" (no VRF device, statics-only FBF table), "virtual-router" or "vrf" (VRF); "" (omitted) means VRF — every consumer treats non-"forwarding" as a VRF (#9814)
	// instanceTypeExplicit9814 records whether `instance-type` was AUTHORED
	// for this instance (#9814 round 2). The compiler sets it in
	// `case "instance-type"` alongside the value — including when the value
	// is empty — so the strict gate can distinguish a genuinely OMITTED type
	// (silent VRF default) from an explicitly-EMPTY one (malformed: an
	// `instance-type "";` spelling, a valueless `instance-type;`, or a stray
	// nested under an untyped leaf and hoisted by #9792, any of which would
	// otherwise overwrite a valid value with "" and skip the gate). Unexported:
	// same-package use only, invisible to encoding/json (golden-safe).
	instanceTypeExplicit9814 bool
	Interfaces               []string       // interfaces belonging to this instance
	StaticRoutes             []*StaticRoute // per-instance static routes
	Inet6StaticRoutes        []*StaticRoute // per-instance rib inet6.0 static routes
	// UnhandledRibs mirrors RoutingOptionsConfig.UnhandledRibs for this
	// instance (#7512). compileRoutingInstances copies the fields it wants off
	// the per-instance RoutingOptionsConfig one by one, so this must be carried
	// across explicitly or a VRF's dropped ribs go unreported.
	UnhandledRibs []UnhandledRib
	OSPF          *OSPFConfig   // per-instance OSPF (optional)
	OSPFv3        *OSPFv3Config // per-instance OSPFv3 (optional)
	BGP           *BGPConfig    // per-instance BGP (optional)
	RIP           *RIPConfig    // per-instance RIP (optional)
	ISIS          *ISISConfig   // per-instance IS-IS (optional)
	// AutonomousSystem is this instance's `routing-options autonomous-system`
	// (#3870). When the instance's BGP omits `local-as`, the BGP AS is
	// resolved from this instance-level AS if set, else the GLOBAL
	// routing-options autonomous-system (Junos inheritance). 0 = unset.
	AutonomousSystem uint32
	// GenerateRoutes carries this instance's `routing-options generate`
	// aggregates (#11782). compileRoutingInstances copies fields off the
	// per-instance RoutingOptionsConfig one by one; without this slot, parsed
	// routes went out of scope with the local and `show` still rendered them.
	GenerateRoutes []*GenerateRoute
	// RibGroups carries this instance's `routing-options rib-groups`
	// definitions (#11782), mirroring RoutingOptionsConfig.RibGroups. Without
	// this slot those parsed definitions were dropped by the field-by-field copy.
	RibGroups map[string]*RibGroup
	// ForwardingTableExport and ForwardingTableExports carry the instance's
	// selected `forwarding-table export` policy and all authored values (#11782),
	// preserving the global scalar-vs-list contract documented above.
	ForwardingTableExport     string
	ForwardingTableExports    []string
	TableID                   int    // Linux kernel routing table number (auto-assigned)
	InterfaceRoutesRibGroup   string // interface-routes { rib-group inet <name>; }
	InterfaceRoutesRibGroupV6 string // interface-routes { rib-group inet6 <name>; }
}

// UnhandledRib names a `routing-options rib <name>` whose static routes the
// compiler does not implement, and how many routes were discarded with it
// (#7512). Only ribs that actually CARRIED routes are recorded: an empty or
// route-less `rib` stanza loses nothing, and warning about it would be noise
// that trains operators to ignore the warning that matters.
type UnhandledRib struct {
	Name   string
	Routes int
}
