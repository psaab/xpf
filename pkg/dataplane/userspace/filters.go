package userspace

import (
	"log/slog"
	"net"
	"sort"
	"strings"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// flexMatchStartUnrepresentable is the sentinel match-start emitted for a term
// whose flexible-match-range is UNREPRESENTABLE on the wire. It is deliberately
// NOT "layer-3" / "layer-4", so the Rust filter compiler lowers it to
// FlexMatchStart::Unsupported and flex_matches() returns false — retained as
// defense-in-depth for hand-built snapshots. For compiled configs the
// builder ALSO sets FromUnrepresentable on any FlexMatchValid failure
// (#16849), so the Rust preflight refuses the whole candidate snapshot and
// prior-good state is retained — poisoning a discard/reject term to
// match-nothing would let its traffic fall through to later terms or the
// implicit accept.
//
// CAUSES THAT REACH THE SENTINEL:
//   - #5823: more than one range named for a single term.
//   - #9020: parameters the compiler could not represent (UnknownFlexMatch) —
//     a bad byte-offset, an unparseable match-value, a match-start outside
//     {layer-3, layer-4}, and (#16849) a value-less or out-of-width range.
//
// The value was "unrepresentable-multi-range" while #5823 was the only cause.
// It is renamed because it reaches `show firewall ... effective`, and telling
// an operator with ONE range that their term has multiple is the
// misdirecting-diagnostic shape this tree has been repeatedly bitten by. The
// exact string carries no wire contract: the Rust side matches "layer-3" and
// "layer-4" and treats everything else as Unsupported.
const flexMatchStartUnrepresentable = "unrepresentable"

// BuildFirewallFilterSnapshots returns the effective (compiled) firewall-filter
// snapshots the userspace dataplane actually receives for cfg — the same value
// buildSnapshot threads into ConfigSnapshot.Filters. It is exported so the
// `show firewall [filter <name>] effective` CLI surface (#4422) can render
// exactly what the matcher enforces: post prefix-list resolution, address/port
// `except` folding (positive-wins on a mixed term), DSCP code-point resolution,
// TCP-flags mask lowering, fall-through (NextTerm) computation, flex-match
// lowering, and fail-closed (unrepresentable) marker assignment. It is
// read-only and derives entirely from cfg — it touches no dataplane state.
func BuildFirewallFilterSnapshots(cfg *config.Config) []FirewallFilterSnapshot {
	return buildFirewallFilterSnapshots(cfg)
}

func buildFirewallFilterSnapshots(cfg *config.Config) []FirewallFilterSnapshot {
	if cfg == nil {
		return nil
	}
	var out []FirewallFilterSnapshot
	// inet filters
	inetNames := make([]string, 0, len(cfg.Firewall.FiltersInet))
	for name := range cfg.Firewall.FiltersInet {
		inetNames = append(inetNames, name)
	}
	sort.Strings(inetNames)
	for _, name := range inetNames {
		filter := cfg.Firewall.FiltersInet[name]
		if filter == nil {
			continue
		}
		snap := FirewallFilterSnapshot{
			Name:         name,
			Family:       "inet",
			OriginFamily: filter.OriginFamily,
			Terms:        buildFilterTermSnapshots(name, filter, cfg),
		}
		appendImplicitDiscard(&snap, filter)
		out = append(out, snap)
	}
	// inet6 filters
	inet6Names := make([]string, 0, len(cfg.Firewall.FiltersInet6))
	for name := range cfg.Firewall.FiltersInet6 {
		inet6Names = append(inet6Names, name)
	}
	sort.Strings(inet6Names)
	for _, name := range inet6Names {
		filter := cfg.Firewall.FiltersInet6[name]
		if filter == nil {
			continue
		}
		snap := FirewallFilterSnapshot{
			Name:         name,
			Family:       "inet6",
			OriginFamily: filter.OriginFamily,
			Terms:        buildFilterTermSnapshots(name, filter, cfg),
		}
		appendImplicitDiscard(&snap, filter)
		out = append(out, snap)
	}
	return out
}

// appendImplicitDiscard ends a filter with no terminal catch-all term in the
// Junos implicit final discard (#18728). A packet that matches no authored
// term is dropped, as if the filter ended with `term t { then discard; }`, and
// counted under ImplicitDiscardTermName. The decision is
// config.FirewallFilterHasCatchAll, the predicate of the commit warning, so
// `commit check` names exactly the filters that get this term. It is
// materialized here as an ordinary term, so every helper evaluator (input,
// output TX selection live and cached, lo0, the #7212 static verdict, the
// #2620 count replay) treats it like an authored final discard, and the #6835
// routing-instance defer returns before reaching it.
func appendImplicitDiscard(snap *FirewallFilterSnapshot, filter *config.FirewallFilter) {
	if config.FirewallFilterHasCatchAll(filter) {
		return
	}
	snap.ImplicitDiscard = true
	snap.Terms = append(snap.Terms, implicitDiscardTermSnapshot())
}

func buildFilterTermSnapshots(filterName string, filter *config.FirewallFilter, cfg *config.Config) []FirewallTermSnapshot {
	// #2214: return a non-nil empty slice (never nil) so the enclosing
	// FirewallFilterSnapshot.Terms marshals as `[]`, never JSON `null`. The
	// Terms field has no `,omitempty` (the compiler can store a filter with
	// zero terms — see compileFirewall) and the Rust `Vec<FirewallTermSnapshot>`
	// rejects an explicit null, which aborts the whole snapshot decode and
	// kills ALL transit (#1961 no-transit signature).
	if filter == nil || len(filter.Terms) == 0 {
		return []FirewallTermSnapshot{}
	}
	terms := make([]FirewallTermSnapshot, 0, len(filter.Terms))
	for _, term := range filter.Terms {
		if term == nil {
			continue
		}
		snap := FirewallTermSnapshot{
			Name:                  term.Name,
			Action:                string(term.Action),
			Count:                 term.Count,
			Log:                   term.Log,
			RejectMessageType:     term.RejectMessageType,
			Syslog:                term.Syslog,
			PolicerName:           term.Policer,
			RoutingInstance:       term.RoutingInstance,
			ForwardingClass:       term.ForwardingClass,
			DynamicApplications:   append([]string(nil), term.DynamicApplications...),
			ApplicationCategories: append([]string(nil), term.ApplicationCategories...),
			// #14632: fall-through is ONLY the authored `then next term`.
			// Junos nonterminating actions (count/log/forwarding-class/
			// policer/dscp on a term with no terminating action) "carry with
			// them an implicit accept action": a modifier-only term applies
			// its modifiers and TERMINATES as Accept — it does NOT fall
			// through to a later discard. Only `next term` is the explicit
			// continuation. The AUTHORED term.NextTerm bit is preserved
			// verbatim (#10514): the strict gate rejects RI+next-term but
			// the tolerant path downgrades it to a warning, and clearing the
			// bit here would hide the contradiction from the renderer's
			// ignored-next-term disclosure. A routing-instance (PBR) term
			// terminates on its own decision regardless of this bit.
			// Mixed-version note: an older Go peer synthesizes next_term=true
			// for modifier-only terms; a new Rust helper honors that authored
			// bit on empty-action terms, so such a peer's modifier-only terms
			// keep falling through until the peer upgrades. The reverse
			// (new Go, old Rust) also keeps falling through — not safe/new:
			// the old Rust ignores next_term and treats every empty action
			// as fall-through, so implicit accept requires BOTH the new Go
			// (next_term=false) AND the new Rust; upgrade them together.
			NextTerm: term.NextTerm,
		}
		// Source / destination addresses: literal CIDRs PLUS the prefixes
		// resolved from any `from source-prefix-list` / `destination-prefix-list`
		// reference (#2506). The legacy eBPF compiler expanded these
		// (pkg/dataplane/compiler_filter.go); the userspace snapshot builder
		// dropped them entirely, so a term scoped by a prefix-list reached the
		// dataplane with NO address constraint (fail-open for accept/PBR,
		// fail-closed for discard/reject — either way wrong).
		srcAddrs, srcExcept, srcConstrained := resolvePrefixListAddrs(
			term.SourceAddresses, term.SourcePrefixLists, cfg, filterName, term.Name, "source", string(term.Action))
		dstAddrs, dstExcept, dstConstrained := resolvePrefixListAddrs(
			term.DestAddresses, term.DestPrefixLists, cfg, filterName, term.Name, "destination", string(term.Action))
		snap.SourceAddresses = srcAddrs
		snap.DestAddresses = dstAddrs
		snap.SourceExcept = srcExcept
		snap.DestExcept = dstExcept
		snap.SourceConstrained = srcConstrained
		snap.DestConstrained = dstConstrained
		// Protocols (#2545: a term may carry several `from protocol` values;
		// emit ALL of them into the wire vector — the Rust matcher does set
		// membership).
		for _, p := range term.Protocols {
			if p != "" {
				snap.Protocols = append(snap.Protocols, p)
			}
		}
		// Source ports
		snap.SourcePorts = append(snap.SourcePorts, term.SourcePorts...)
		// Destination ports
		snap.DestPorts = append(snap.DestPorts, term.DestinationPorts...)
		// Negated port sets (#2622): match all ports EXCEPT these. Emitted as
		// separate wire fields; the Rust matcher inverts membership.
		snap.SourcePortsExcept = append(snap.SourcePortsExcept, term.SourcePortsExcept...)
		snap.DestPortsExcept = append(snap.DestPortsExcept, term.DestPortsExcept...)
		snap.SourceCountries = append(snap.SourceCountries, term.SourceCountries...)
		snap.DestCountries = append(snap.DestCountries, term.DestCountries...)
		snap.SourceCountriesExcept = append(snap.SourceCountriesExcept, term.SourceCountriesExcept...)
		snap.DestCountriesExcept = append(snap.DestCountriesExcept, term.DestCountriesExcept...)
		snap.SourceASNs = append(snap.SourceASNs, term.SourceASNs...)
		snap.DestASNs = append(snap.DestASNs, term.DestASNs...)
		snap.SourceASNsExcept = append(snap.SourceASNsExcept, term.SourceASNsExcept...)
		snap.DestASNsExcept = append(snap.DestASNsExcept, term.DestASNsExcept...)
		// #6459: a `from {source,destination}-port[-except]` token the compiler
		// could not resolve to a number is recorded on term.UnknownPorts by
		// compileFilterFrom (resolveFilterPortTokens) and kept VERBATIM in the
		// port lists above. The strict commit gate
		// (validateFilterMatchValuesStrict, #3205) rejects it; on the lenient /
		// peer-sync path it reaches here. The pre-#6459 Rust filter compiler
		// dropped the unresolvable token PER-TOKEN
		// (`filter_map(parse_port_spec)`): a PARTIALLY-unresolvable list built
		// a matcher over only the surviving subset — a discard/reject term then
		// silently enforced a NARROWER port set than the operator wrote, and
		// the traffic meant for the dropped ports fell through to the implicit
		// accept (fail-OPEN). (An ALL-unresolvable list already failed closed
		// at match-time via `constrained && PortMatcher::Any`, #2400/#3205.)
		// Mark the term so the Rust filter compiler fails the snapshot CLOSED
		// rather than enforcing the narrowed subset — mirroring the
		// ICMP/DSCP/tcp-flags/flex #3406 family.
		if len(term.UnknownPorts) > 0 {
			snap.PortsUnrepresentable = true
		}
		// #19585: IP packet-length single values / ranges and fail-closed marker.
		snap.PacketLengths = append(snap.PacketLengths, term.PacketLengths...)
		if len(term.UnknownPacketLengths) > 0 {
			snap.PacketLengthUnrepresentable = true
		}
		// #6463/#10011: a literal `from source-address` /
		// `destination-address` token that the shared classifier cannot represent
		// (malformed IP/CIDR text or a zone-scoped `%zone` literal) is recorded
		// on term.UnknownAddresses by compileFilterFrom (recordFilterAddrTokens).
		// The strict commit gate (validateFilterAddressLiteralsStrict, #3433)
		// rejects it; on the lenient / peer-sync path it reaches here. The
		// pre-#6463 Rust parse_address dropped such a token PER-TOKEN (its
		// `Err(_)` arm pushed nothing): a PARTIALLY-malformed list matched only
		// the surviving prefixes — a discard/reject term then silently enforced
		// a NARROWER address set than the operator wrote, and a host in the
		// dropped range was accepted by fall-through (fail-OPEN). (An
		// ALL-malformed direction already failed closed at match-time via
		// `constrained && empty`, #2400.) Mark the term so the Rust filter
		// compiler fails the snapshot CLOSED rather than enforcing the narrowed
		// subset. #14946 (D7-01): the same per-token drop applied to a malformed
		// ENTRY inside a referenced prefix-list — the strict gate rejects it
		// (#7273) but the tolerant path only warns, and the entry reaches here
		// verbatim via ResolveFilterPrefixListAddrs with no UnknownAddresses
		// record (that channel is literals-only). A positive term narrowed to
		// the surviving entries (fall-through fail-open); a sole-`except` term
		// matched the dropped range it was written to exclude. Detect it here
		// with the same shared classifier so the marker covers both spellings.
		if len(term.UnknownAddresses) > 0 || referencedPrefixListHasMalformedEntry(term, cfg) {
			snap.AddressUnrepresentable = true
		}
		// #9875/#11334/#11451/#11896/#14132/#16001: refuse the whole snapshot when a
		// `from` predicate is unenforced — either an unrecognized leaf
		// (term.UnknownFrom, #3307), the recognized-but-unsupported
		// literal-address `except` construct (#11334), ANY unresolved
		// prefix-list reference (#11451 except; #14132 positive), a
		// value-bearing leaf written with NO operand (#8480), a sole-`except`
		// prefix-list scope covering no address of this pool's family
		// (#16001) — OR the term has conflicting terminal actions (#11896).
		// The strict commit gates reject each shape; on lenient load /
		// peer-sync the marker makes the Rust filter compiler reject this
		// candidate snapshot, so reconcile retains the previous good state.
		// Action-agnostic whole-snapshot refusal is required here: changing
		// a conflicting terminal to discard would install a new drop, while
		// poisoning a discard/reject term to match-nothing would let its
		// traffic fall through to implicit accept. A positive unresolved
		// reference is the same hazard in single-list form (the deny
		// matches nothing and falls through) and in OR-list form (the deny
		// silently narrows to the resolved members only).
		if len(term.UnknownFrom) > 0 || len(term.ValuelessFrom) > 0 ||
			len(term.UnknownCountries) > 0 || len(term.UnknownASNs) > 0 ||
			hasUnresolvedPrefixListRef(term.SourcePrefixLists, cfg) ||
			hasUnresolvedPrefixListRef(term.DestPrefixLists, cfg) ||
			term.UncoveredFamilyExcept16001 ||
			(term.FlexMatch != nil && !config.FlexMatchValid(term.FlexMatch)) ||
			config.FilterHasConflictingTerminalActions(term.TerminalActions) {
			snap.FromUnrepresentable = true
		}
		// #3406: a single direction carrying BOTH a positive port list and a
		// `*-port-except` list has no single-inversion representation, so the Rust
		// filter compiler resolves it POSITIVE-WINS (the except list is ignored —
		// `source_port_except`/`dest_port_except` only fire when the positive list is
		// empty, see parse_term in userspace-dp/src/filter/compiler.rs). That is the
		// fail-safe resolution (it narrows to the positive scope, never widens), but
		// the pre-#3406 path dropped the except side SILENTLY. This shape is
		// hard-rejected at commit (validateFilterPortExceptStrict, #2622/#3297/#3302);
		// it reaches here only on the lenient / peer-sync path. Surface the dropped
		// except set with a warning so it is operator-visible — symmetric with the
		// mixed address-except warning in resolvePrefixListAddrs (#3359). Warn (not
		// fail-closed) because positive-wins narrows rather than widens, so unlike the
		// ICMP/DSCP/flex cases there is no silent fail-open to backstop.
		if portsHaveReal(term.SourcePorts) && portsHaveReal(term.SourcePortsExcept) {
			slog.Warn("firewall filter term mixes a positive source-port list with a "+
				"source-port-except list; the except list is ignored (positive-wins). "+
				"Split into separate terms (commit rejects this shape, #2622).",
				"filter", filterName, "term", term.Name)
		}
		if portsHaveReal(term.DestinationPorts) && portsHaveReal(term.DestPortsExcept) {
			slog.Warn("firewall filter term mixes a positive destination-port list with a "+
				"destination-port-except list; the except list is ignored (positive-wins). "+
				"Split into separate terms (commit rejects this shape, #2622).",
				"filter", filterName, "term", term.Name)
		}
		// DSCP (#2545: multi-value — emit every resolved code point).
		// #3406: a `from dscp` / `from traffic-class` MATCH token that resolves to
		// neither a known code-point name nor an integer 0..63 is UNREPRESENTABLE.
		// The strict commit gate (validateFilterDSCPStrict, #3309) rejects it; on
		// the lenient / peer-sync path it reaches here. The pre-#3406 builder
		// silently dropped the bad token — when EVERY token was unresolvable the
		// emitted vector was empty, which the Rust matcher reads as "no DSCP
		// constraint" → the DSCP dimension is dropped and the term WIDENS
		// (fail-OPEN). Mark the term so the Rust filter compiler fails the snapshot
		// CLOSED instead of dropping the constraint.
		for _, d := range term.DSCPs {
			if d == "" {
				continue
			}
			// #7422: the SAME resolver `show firewall` renders from, so the
			// builder's emit condition and the renderer's installed-or-not
			// verdict cannot drift (dataplane.ResolveFilterDSCP).
			if val, ok := dataplane.ResolveFilterDSCP(d); ok {
				snap.DSCPValues = append(snap.DSCPValues, val)
			} else {
				snap.DSCPMatchUnrepresentable = true
			}
		}
		// DSCP rewrite. #3406: an unrepresentable `then dscp` / `then traffic-class`
		// REWRITE token is CoS-only — it changes no match/action semantics, only a
		// marking side effect — so it does NOT fail the snapshot closed (that would
		// brick forwarding over a cosmetic marking). The strict commit gate
		// (validateFilterDSCPStrict) rejects it for fresh configs; on the lenient /
		// peer-sync path it reaches here. Surface the silent drop with a warning
		// (the pre-#3406 builder emitted NO rewrite and NO signal) so the lost CoS
		// marking is operator-visible.
		if term.DSCPRewrite != "" {
			if val, ok := dataplane.ResolveFilterDSCP(term.DSCPRewrite); ok {
				rewrite := val
				snap.DSCPRewrite = &rewrite
			} else {
				slog.Warn("dropping unresolvable filter term dscp/traffic-class rewrite "+
					"(CoS marking lost — the term still matches and acts)",
					"filter", filterName, "term", term.Name, "dscp_rewrite", term.DSCPRewrite)
			}
		}
		// Per-packet L4 match conditions (#2362). Previously parsed but
		// dropped on the wire — wire them through so the dataplane matches
		// exactly what the operator authored.
		// #3076: parse the full Junos tcp-flags expression (`syn & !ack`,
		// `(syn & !ack)`, plain lists) into a required-bits mask AND a
		// forbidden-bits mask. A TCP segment matches when
		// (flags & required) == required && (flags & forbidden) == 0.
		// Unrepresentable expressions (disjunction, negated groups, unknown
		// flags) are rejected at commit by compileFirewall, so a parse error
		// here is unreachable for a committed config; if one slips through
		// (e.g. a hand-built snapshot) #3367 marks the term unparseable on the
		// wire so the Rust filter compiler fails the snapshot CLOSED
		// (SnapshotIntegrityError::UnrepresentableFilterTCPFlags). Leaving the
		// masks nil silently widened the term to match every TCP segment (the
		// pre-#3076/#3367 fail-open), since the Rust matcher treats absent masks
		// as "no tcp-flags constraint".
		if required, forbidden, ok, err := config.ParseTCPFlagsExpression(term.TCPFlags); err != nil {
			slog.Warn("rejecting filter term with unparseable tcp-flags expression",
				"filter", filterName, "term", term.Name, "tcp_flags", term.TCPFlags, "error", err)
			snap.TCPFlagsUnparseable = true
		} else if ok {
			if required != 0 {
				r := required
				snap.TCPFlags = &r
			}
			if forbidden != 0 {
				f := forbidden
				snap.TCPFlagsForbidden = &f
			}
		}
		snap.IsFragment = term.IsFragment
		// icmp-type / icmp-code are multi-value (#2545): emit every in-range
		// byte into the wire vector. Junos icmp-type/icmp-code are 0..255; an
		// empty vector means the criterion is unconstrained. The Rust matcher
		// does set membership (match-ANY within the field).
		for _, t := range term.ICMPTypes {
			if t >= 0 && t <= 255 {
				snap.ICMPTypes = append(snap.ICMPTypes, uint8(t))
			}
		}
		for _, c := range term.ICMPCodes {
			if c >= 0 && c <= 255 {
				snap.ICMPCodes = append(snap.ICMPCodes, uint8(c))
			}
		}
		// #3406: a `from icmp-type` / `from icmp-code` token the compiler could not
		// resolve to a byte in 0..255 (a symbolic name with no mapping, or a
		// numeric value out of range) is recorded on term.UnknownICMPTypes /
		// term.UnknownICMPCodes by compileFilterFrom. The strict commit gate
		// (validateFilterMatchValuesStrict) rejects it; on the lenient / peer-sync
		// path it reaches here. The loops above emit only the RESOLVED bytes — when
		// every token was unresolvable the emitted vector is empty, which the Rust
		// matcher reads as "no ICMP constraint" → the dimension is dropped and the
		// term WIDENS (fail-OPEN). Mark the term so the Rust filter compiler fails
		// the snapshot CLOSED rather than silently widening it.
		if len(term.UnknownICMPTypes) > 0 {
			snap.ICMPTypeUnrepresentable = true
		}
		if len(term.UnknownICMPCodes) > 0 {
			snap.ICMPCodeUnrepresentable = true
		}
		// Flexible-match-range (#3077). Previously parsed + compiled for the
		// retired legacy dataplane (pkg/dataplane/compiler_filter.go) but
		// silently dropped here, so the byte-offset constraint never reached the
		// sole runtime dataplane and the term matched too broadly (fail-open).
		// Mirror the legacy lowering: FlexLength is the match width in BYTES
		// (BitLength/8, defaulted to 4 == 32-bit when unset, capped at 4 since
		// the wire value is a u32), and the compared value is pre-masked. The
		// byte offset is L3-relative (match-start layer-3, the only start point
		// the compiler emits). A zero effective length is dropped (no
		// constraint) rather than emitted as a degenerate always-fail match.
		if len(term.FlexMatchRangeNames) > 1 || len(term.UnknownFlexMatch) > 0 || !config.FlexMatchValid(term.FlexMatch) {
			// #5823/#9020/#16849: an unrepresentable flexible-match-range.
			// The strict commit gate already rejects these shapes, so a
			// compiled term reaches here ONLY on the tolerant load /
			// peer-sync path (#1960). The builder ALSO sets
			// FromUnrepresentable above for any FlexMatchValid failure, so
			// the Rust preflight refuses the WHOLE candidate snapshot and
			// prior-good state is retained — poisoning alone would let a
			// discard/reject term's traffic fall through to later terms
			// or the implicit accept (#16849). The sentinel below is
			// retained as defense-in-depth: Length stays 1..=4 so
			// flex_enabled is true and an older helper that ignores
			// FromUnrepresentable still fails the term closed via
			// FlexMatchStart::Unsupported.
			slog.Warn("firewall filter term has an unrepresentable flexible-match-range; "+
				"refusing the candidate snapshot (prior-good retained) until the config is corrected",
				"filter_term", term.Name,
				"ranges", strings.Join(term.FlexMatchRangeNames, ","),
				"unrepresentable", strings.Join(term.UnknownFlexMatch, ","),
				"issue", "#5823/#9020/#16849")
			snap.FlexMatch = &FlexMatchSnapshot{
				Offset:     0,
				Length:     1,
				Value:      0,
				Mask:       0,
				MatchStart: flexMatchStartUnrepresentable,
			}
		} else if fm := term.FlexMatch; fm != nil {
			// #3203: round UP to whole bytes so a non-multiple-of-8 bit length
			// (e.g. 12 bits -> 2 bytes) reads enough bytes to cover the field.
			// Integer truncation (BitLength/8) gave 1 byte for 12 bits, dropping
			// the partial trailing byte so the match always failed closed.
			//
			// #14634: the field starts at the byte-offset (bit-offset 0,
			// MSB-first per Junos), so within the ceil-byte window it occupies
			// the TOP BitLength bits, not the low bits. The compiler stores the
			// field pair (Value field-aligned, Mask over the field bits; the
			// default mask is the low BitLength bits). Left-shifting both by
			// (windowBits - BitLength) aligns them to the window the Rust
			// matcher reads big-endian, so (read & mask) == value compares the
			// authored field. Pre-fix the pair went on the wire right-aligned
			// and the matcher compared the LOW bits of the last window byte:
			// `bit-length 4 range 0x4` on first byte 0x45 matched the IHL
			// nibble (5) instead of the version nibble (4). Byte-aligned
			// lengths shift by 0 and stay byte-identical. Mask==0 (hand-built
			// config that skipped the compiler default) stays 0: shifting a
			// zero mask is a no-op and the value pre-mask stays 0.
			length := (int(fm.BitLength) + 7) / 8
			if length == 0 {
				length = 4 // default 32-bit, matching compiler_filter.go
			}
			bits := int(fm.BitLength)
			if bits == 0 {
				bits = 32
			}
			shift := uint(length*8 - bits)
			if shift >= 32 {
				// Only reachable via a corrupt / hand-built BitLength whose
				// ceil width exceeds the u32 window (e.g. 40 bits -> shift
				// would still be small; a BitLength above the window cannot
				// occur because length is derived from it). Guard anyway so
				// the shift never wraps: carry the unaligned pair and let the
				// Rust length guard reject the snapshot (#3406).
				shift = 0
			}
			alignedMask := fm.Mask << shift
			alignedValue := (fm.Value & fm.Mask) << shift
			// #3406: do NOT cap an oversized width to 4. The commit gate bounds
			// bit-length to 1..32 (validateFilterFlexMatchStrict), so ceil(bits/8) is
			// always 1..4 for a committed config; a length > 4 can only arrive via a
			// corrupt / hand-built / version-drifted snapshot (BitLength is a u8, so
			// the max possible is ceil(255/8) = 32 — no uint8 overflow below).
			// Capping it to 4 and still emitting the term compared only the truncated
			// 4-byte window, BROADENING the match (fail-open). Carry the real width so
			// the Rust filter compiler raises
			// SnapshotIntegrityError::UnrepresentableFilterFlexMatch and rejects the
			// whole snapshot instead.
			// #3232: carry the match-start base. layer-3 (default) maps to ""
			// so the wire stays byte-identical for every pre-#3232 term
			// (omitempty); only an explicit layer-4 emits a value. The compiler
			// has already rejected payload/unknown at commit, so MatchStart is
			// only ever "layer-3" or "layer-4" here.
			matchStart := ""
			if fm.MatchStart == "layer-4" {
				matchStart = "layer-4"
			}
			snap.FlexMatch = &FlexMatchSnapshot{
				Offset:     fm.ByteOffset,
				Length:     uint8(length),
				Value:      alignedValue,
				Mask:       alignedMask,
				MatchStart: matchStart,
			}
		}
		terms = append(terms, snap)
	}
	return terms
}

// resolvePrefixListAddrs merges a firewall-filter term's literal source/dest
// address CIDRs with the prefixes resolved from its source/destination
// prefix-list references (#2506). It returns the combined CIDR list, a
// per-direction `except` (inversion) flag, and a `constrained` flag.
//
// `constrained` is TRUE whenever the term SPECIFIED any scope for this
// direction — at least one literal address OR at least one prefix-list
// reference — INDEPENDENT of whether resolution yielded any prefixes. This is
// the load-bearing signal for the empty-resolution case (Copilot, this PR): a
// `source-prefix-list X` whose X is defined-but-empty (passes the strict gate)
// OR unresolved on the lenient/peer-sync path resolves to ZERO prefixes. If the
// matcher derived "constrained" from the list length alone, an empty list would
// collapse to match-ANY and silently drop the operator's scope (fail-open for
// `accept`/PBR, wrong scope for `discard`). Carrying `constrained` explicitly
// lets the matcher distinguish "no scope specified -> match any" from "scope
// specified but resolved empty -> match per Junos empty-set semantics".
//
// Semantics (Junos), realized in the Rust matcher (nets_match_v4/v6):
//   - A plain `source-prefix-list NAME` reference contributes NAME's prefixes
//     to the term's positive match set, OR'd with any literal source-address
//     entries — a packet matches the direction if its address falls in ANY of
//     them. NAME empty -> "match sources in {}" = match NOTHING (fail-closed).
//   - `source-prefix-list NAME except` means "match every source EXCEPT those
//     in NAME". Represented as the expanded prefixes plus `except=true`; the
//     matcher evaluates `(addr ∈ prefixes) XOR except`. A DEFINED-empty NAME
//     matches all, while an unresolved NAME is lowered fail-closed by action.
//
// Scope (this PR): the two clean, common cases are wired through —
//  1. positive prefix-lists (with or without literal addresses), and
//  2. an `except` prefix-list as the SOLE address source for the direction.
//
// The MIXED case — literal/positive addresses AND an `except` prefix-list in
// the SAME direction of ONE term — has no single boolean-inversion
// representation (one direction would need both a positive set and a negated
// set). This shape is hard-rejected at commit by
// config.validateFilterAddressExceptStrict (#3359); it reaches here only on the
// tolerant load / peer-sync path (an already-persisted or peer-synced config —
// #1960 no-brick). When every reference resolves, the resolution is
// POSITIVE-WINS: the except prefixes are IGNORED (never folded into the positive
// set) and a warning is emitted. An unresolved except is different: #11451
// lowers it fail-closed by action instead of applying positive-wins or treating
// the unknown set as defined-empty. The earlier behavior folded resolved except
// prefixes INTO the positive set, which was fail-OPEN. Sibling of the #3297
// port-except positive-wins fallback. The faithful structured representation (a
// positive set AND a negated set per direction) is a documented follow-up.
//
// An undefined prefix-list reference is NOT silently dropped here — it is a
// strict commit-time error (validateFirewallPrefixListReferencesStrict, #1960
// strict/lenient pattern). On the tolerant load / peer-sync path it contributes
// no prefixes, but the explicit `constrained` bit prevents it collapsing to
// match-any. An unresolved positive reference matches nothing. An unresolved
// except reference is distinguished from a defined-empty one and lowered
// fail-closed by action (non-deny matches nothing; deny matches all); the
// snapshot builder also marks the candidate unrepresentable for ANY
// unresolved reference — positive (#14132) as well as except (#11451) — so
// the dataplane keeps its previous good snapshot instead of installing a
// deny that matches nothing (or only the resolved OR members) and falls
// through to implicit accept.
//
// `action` is the term's terminating action ("accept"/"discard"/"reject"/"").
// It controls unresolved-reference lowering and the #5225 action-aware handling
// of unresolved positive+resolved-except composition (see
// ResolveFilterPrefixListAddrs).
func resolvePrefixListAddrs(
	literal []string,
	refs []config.PrefixListRef,
	cfg *config.Config,
	filterName, termName, direction, action string,
) (addrs []string, except bool, constrained bool) {
	var prefixLists map[string]*config.PrefixList
	if cfg != nil {
		prefixLists = cfg.PolicyOptions.PrefixLists
	}
	return ResolveFilterPrefixListAddrs(literal, refs, prefixLists, filterName, termName, direction, action)
}

func hasUnresolvedPrefixListRef(refs []config.PrefixListRef, cfg *config.Config) bool {
	var prefixLists map[string]*config.PrefixList
	if cfg != nil {
		prefixLists = cfg.PolicyOptions.PrefixLists
	}
	for _, ref := range refs {
		if prefixLists[ref.Name] == nil {
			return true
		}
	}
	return false
}

// referencedPrefixListHasMalformedEntry reports whether any prefix-list a
// term references (source or destination, positive or `except`) carries an
// entry the shared address classifier cannot represent (#14946). Unresolved
// references contribute no entries here — they are refused separately via
// FromUnrepresentable (#11451/#14132). Empty entries are skipped, mirroring
// the #7273 strict gate.
func referencedPrefixListHasMalformedEntry(term *config.FirewallFilterTerm, cfg *config.Config) bool {
	if term == nil || cfg == nil {
		return false
	}
	for _, refs := range [][]config.PrefixListRef{term.SourcePrefixLists, term.DestPrefixLists} {
		for _, ref := range refs {
			pl := cfg.PolicyOptions.PrefixLists[ref.Name]
			if pl == nil {
				continue
			}
			for _, entry := range pl.Prefixes {
				if entry == "" {
					continue
				}
				if !config.FilterAddressRepresentable(entry) {
					return true
				}
			}
		}
	}
	return false
}

// filterAddrIsReal mirrors the Rust matcher's addr_is_real (userspace-dp
// filter/compiler.rs): the empty string and the literal "any" are NO-CONSTRAINT
// placeholders that parse_address drops, so they must NOT make a direction
// address-constrained. Otherwise a `from source-address any` would fail closed
// (constrained + empty-positive = match NOTHING) instead of the Junos match-ALL,
// a control-plane lockout risk on the lo0 host filter (#3433 H01).
func filterAddrIsReal(a string) bool { return a != "" && a != "any" }

// addrsAllMatchAny reports whether EVERY entry of a positive address list is the
// match-any universe — an empty list, or only `0.0.0.0/0` / `::/0` CIDRs. It
// backs the #4338 "any except X" compose in ResolveFilterPrefixListAddrs: a
// positive set that is nothing but the universe, alongside an `except`
// prefix-list, reduces to the sole-`except` representation ("any addr not in X").
// A single SPECIFIC positive entry makes it false, so the mixed
// specific-positive + except term falls through to the fail-safe positive-wins
// path instead. An unparseable entry makes it false too (treated as specific) so
// a malformed literal never widens the term to match-all.
func addrsAllMatchAny(addrs []string) bool {
	for _, a := range addrs {
		if a == "" || a == "any" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(a)
		if err != nil {
			return false
		}
		if ones, _ := ipnet.Mask.Size(); ones != 0 {
			return false
		}
	}
	return true
}

// portsHaveReal reports whether a port-match list carries at least one real
// (non-empty) entry, mirroring the Rust matcher's port_is_real
// (userspace-dp/src/filter/compiler.rs). It backs the #3406 mixed positive +
// `*-port-except` warning: the Rust compiler resolves a mixed direction
// positive-wins (the except side is dropped), so the Go builder surfaces the
// drop only when BOTH sides actually carry a real port.
func portsHaveReal(ports []string) bool {
	for _, p := range ports {
		if p != "" {
			return true
		}
	}
	return false
}

// firewallFilterActionDenies reports whether a firewall-filter term's terminating
// action DROPS the packet — Junos `discard` (silent drop) or `reject` (drop with
// an ICMP/TCP-RST notification). It gates action-aware fail-closed lowering in
// ResolveFilterPrefixListAddrs: unresolved positive / except scopes match NOTHING
// for every non-deny action, preventing admission or PBR steering of traffic
// whose scope cannot be resolved; a deny matches ALL so it cannot fall through
// to a later permit. The action strings match string(FirewallFilterTerm.Action) /
// FirewallTermSnapshot.Action ("accept"/"discard"/"reject"/"").
func firewallFilterActionDenies(action string) bool {
	return action == "discard" || action == "reject"
}

// ResolveFilterPrefixListAddrs is the SHARED single source of truth for lowering
// a firewall-filter term's source/destination address + prefix-list scope into
// the (addrs, except, constrained) triple the matcher consumes. It is exported so
// the daemon lo0 kernel-nft mirror (pkg/daemon/daemon_nft.go) lowers addresses
// with EXACTLY these semantics — empty-positive, empty-except, positive-wins on a
// mixed term, and `any`-as-no-constraint — instead of a divergent raw string
// concatenation (#3433). resolvePrefixListAddrs delegates here; see the doc on
// resolvePrefixListAddrs for the full empty-set / except / mixed semantics.
// `action` is the term's terminating action ("accept"/"discard"/"reject"/"").
// It gates the fail-closed lowering of unresolved references; callers that do not
// care (or lack an action) may pass "".
func ResolveFilterPrefixListAddrs(
	literal []string,
	refs []config.PrefixListRef,
	prefixLists map[string]*config.PrefixList,
	filterName, termName, direction, action string,
) (addrs []string, except bool, constrained bool) {
	// Drop the no-constraint placeholders ("any" / empty) from the literal list
	// BEFORE deciding `constrained` so a bare `from source-address any` is
	// unconstrained (match-ALL), matching the Rust matcher (addr_is_real /
	// parse_address) and Junos. A real literal alongside `any` keeps its scope —
	// `[ any 10/8 ]` matches 10/8 (the `any` is ignored), unchanged from the Rust
	// behavior where parse_address drops only the `any` token.
	realLiteral := make([]string, 0, len(literal))
	for _, a := range literal {
		if filterAddrIsReal(a) {
			realLiteral = append(realLiteral, a)
		}
	}

	// The direction is constrained iff the operator wrote ANY real scope for it —
	// a real literal address or a prefix-list reference — regardless of
	// resolution. A prefix-list reference ALWAYS constrains (even when it resolves
	// empty / is unresolved on the lenient path), so the matcher fails closed.
	constrained = len(realLiteral) > 0 || len(refs) > 0

	if len(refs) == 0 {
		// No prefix-lists: copy the real literal addresses verbatim (never share
		// the term's backing slice).
		if len(realLiteral) == 0 {
			return nil, false, false
		}
		out := make([]string, len(realLiteral))
		copy(out, realLiteral)
		return out, false, true
	}

	var positive []string
	positive = append(positive, realLiteral...)
	var exceptPrefixes []string
	hasExcept := false
	hasPositiveRef := false
	hasUnresolvedExceptRef := false
	// hasUnresolvedPositiveRef records that a PLAIN (non-except) prefix-list ref
	// failed to resolve (pl == nil) on the tolerant path. It is distinct from
	// hasPositiveRef (a RESOLVED positive ref): an unresolved positive ref
	// contributes no prefixes to `positive`, so the direction can LOOK match-any
	// (empty positive) while the operator actually scoped it to a specific,
	// now-unresolvable set. The #5225 compose gate uses this to refuse the
	// "any except X" widening for that direction. (#5225)
	hasUnresolvedPositiveRef := false

	for _, ref := range refs {
		pl := prefixLists[ref.Name]
		if pl == nil {
			// Undefined reference. The strict gate rejects this at commit; on
			// the tolerant path it is a warning and contributes no prefixes,
			// while the direction remains constrained (set above).
			//
			// Record reference polarity before skipping. An unresolved except is
			// NOT treated like a defined-empty except (#11451): it is lowered
			// fail-closed by action after all refs have been examined. An
			// unresolved positive ref is tracked separately so the #5225 compose
			// gate does not confuse a missing positive set with a genuine match-any
			// literal.
			slog.Warn("firewall filter prefix-list reference unresolved",
				"filter", filterName, "term", termName, "direction", direction,
				"prefix-list", ref.Name)
			if ref.Except {
				hasExcept = true
				hasUnresolvedExceptRef = true
			} else {
				hasUnresolvedPositiveRef = true
			}
			continue
		}
		if ref.Except {
			hasExcept = true
			exceptPrefixes = append(exceptPrefixes, pl.Prefixes...)
		} else {
			hasPositiveRef = true
			positive = append(positive, pl.Prefixes...)
		}
	}
	if hasUnresolvedExceptRef {
		// An unresolved negative set is NOT a defined-empty negative set: an
		// empty except would match everything, potentially admitting or
		// redirecting traffic the missing list intended to exclude. Keep the
		// action-specific fail-closed direction: denies match all to prevent
		// fall-through to a later permit; every non-deny action matches nothing.
		// BuildFirewallFilterSnapshots also marks the candidate snapshot
		// unrepresentable (#11451), so the fast-path keeps its prior good state.
		if firewallFilterActionDenies(action) {
			return nil, true, true
		}
		return nil, false, true
	}

	// Clean except case: an `except` prefix-list is the sole address source for
	// this direction (no literal addresses, no positive prefix-lists). Note this
	// holds even when the except list resolved EMPTY — the direction is
	// constrained and except is set, so the matcher's empty guard returns
	// `except` (= match ALL), the Junos "not in {}" semantic.
	//
	// #4338: a match-any positive literal (`0.0.0.0/0` / `::/0`) alongside an
	// `except` prefix-list (and NO positive prefix-list) is the canonical Junos
	// "match any EXCEPT the listed prefixes" lockdown idiom. The match-any is the
	// universe, so `any AND NOT X` reduces to the sole-`except` case: DROP the
	// redundant match-any from the positive set and emit the term as `except`
	// over X. Without this the term below folds positive-wins (match-any wins →
	// the term matches ALL, never excluding X) — a fail-OPEN that defeats the
	// lockdown. config.validateFilterAddressExceptStrict accepts this exact shape
	// (#4338); a SPECIFIC positive literal + except is still rejected at commit
	// and only reaches here on the lenient path, where positive-wins keeps it
	// fail-safe.
	if hasExcept && !hasPositiveRef && addrsAllMatchAny(positive) {
		// #5225: an UNRESOLVED positive prefix-list ref makes `positive` empty
		// WITHOUT the operator having written the match-any universe — the empty
		// set here is "a specific scope that did not resolve", NOT "any". The
		// #4338 "any except X" compose (invert the empty positive to match-ALL)
		// must NOT apply to it. Fail closed BY ACTION so the term never widens
		// past the operator's (now unresolvable) intent:
		//   - accept (and every non-deny terminating / fall-through / PBR action):
		//     match NOTHING. Admitting, redirecting, or counting an unresolvable
		//     positive set is fail-OPEN. Pre-#5225 this composed to match-ALL =
		//     ADMIT every packet — the reported defect.
		//   - discard/reject: match ALL (the sole-`except` complement, unchanged
		//     from the #4338/#5097 path) so the deny still drops broadly; a deny
		//     that matched nothing would fall through to a later permit term =
		//     fail-OPEN for the deny it was written to enforce (the #5097 concern).
		// Only the unresolved-positive-ref case is action-gated; a genuine
		// match-any positive (no unresolved positive ref) keeps the #4338/#5097
		// match-ALL compose verbatim for all actions.
		if hasUnresolvedPositiveRef && !firewallFilterActionDenies(action) {
			return nil, false, true
		}
		return exceptPrefixes, true, true
	}

	if hasExcept {
		// Mixed positive + except in one direction — out of scope for the
		// boolean-inversion model (one direction would need both a positive set
		// and a negated set). This shape is hard-rejected at commit by
		// validateFilterAddressExceptStrict (#3359); it only reaches here on the
		// tolerant load / peer-sync path (an already-persisted or peer-synced
		// config — #1960 no-brick). POSITIVE-WINS: ignore the except prefixes
		// entirely (do NOT fold them in) and warn so the operator splits the
		// term. The earlier fold (`positive = append(positive, exceptPrefixes)`)
		// was fail-OPEN: it widened the match by treating the excepted prefixes
		// as a positive match, so a `discard`/`reject` term no longer dropped
		// the traffic the operator carved out via `except`, and an `accept` term
		// ADMITTED the prefixes the operator wrote to exclude. Dropping the
		// except side instead keeps an `accept` term's admit set no wider than
		// the operator's positive scope and keeps a `discard`/`reject` term
		// dropping at least the positive set — fail-safe in both directions.
		// Sibling of the #3297 port-except positive-wins fallback.
		slog.Warn("firewall filter term mixes literal/positive addresses with an "+
			"except prefix-list in one direction; the except modifier is ignored "+
			"(positive-wins — the except prefixes are NOT matched). Split into "+
			"separate terms (commit rejects this shape, #3359).",
			"filter", filterName, "term", termName, "direction", direction)
	}

	// `positive` may be empty here (e.g. a positive prefix-list that resolved to
	// no prefixes, or an unresolved positive ref). The direction is still
	// constrained, so the matcher fails closed (matches nothing) rather than
	// matching any.
	return positive, false, true
}

func buildPolicerSnapshots(cfg *config.Config) []PolicerSnapshot {
	if cfg == nil || len(cfg.Firewall.Policers) == 0 {
		return nil
	}
	names := make([]string, 0, len(cfg.Firewall.Policers))
	for name := range cfg.Firewall.Policers {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]PolicerSnapshot, 0, len(names))
	for _, name := range names {
		pol := cfg.Firewall.Policers[name]
		if pol == nil {
			continue
		}
		snap := PolicerSnapshot{
			Name:                    name,
			LogicalInterfacePolicer: pol.LogicalInterfacePolicer,
			// #8429: pol.BandwidthLimit is BYTES per second —
			// parseBandwidthLimit is literally `parseScaledDecimalUnit(s) / 8`.
			// The wire field is bits per second and the helper divides by 8
			// again (`filter/compiler.rs`, committed_rate_bytes_per_sec), so
			// shipping the byte value straight across enforced ONE EIGHTH of
			// the configured rate: `bandwidth-limit 8m` metered at 1 Mbit/s.
			//
			// With `then discard` that drops conforming customer traffic and
			// the policer counters attribute it to the customer, so the surface
			// an operator checks confirms the wrong story.
			//
			// Converted HERE rather than by removing the helper's divisor,
			// because this is the only leg that crosses units. The three-color
			// leg below parses through the SAME function and is correct — it
			// emits into `committed_rate_bytes_per_sec`, a byte-NAMED field the
			// helper does not re-divide — and the eBPF leg
			// (`dataplane/compiler_filter.go`, RateBytesSec) is byte-named too.
			// Changing parseBandwidthLimit would break both.
			//
			// Cannot overflow: the value is `scaled/8` for a `scaled` that
			// already fit a uint64, so multiplying back is bounded by it.
			BandwidthBps: pol.BandwidthLimit * 8,
			BurstBytes:   pol.BurstSizeLimit,
			PpsLimit:     pol.PpsLimit,
			BurstPackets: pol.BurstPackets,
		}
		if pol.ThenAction == "discard" {
			snap.DiscardExcess = true
		} else {
			// DiscardExcess already carries the terminal action. Preserve only
			// marking actions in this optional extension to keep existing
			// discard-policer snapshots byte-compatible.
			snap.ThenAction = pol.ThenAction
		}
		out = append(out, snap)
	}
	return out
}

func buildThreeColorPolicerSnapshots(cfg *config.Config) []ThreeColorPolicerSnapshot {
	if cfg == nil || len(cfg.Firewall.ThreeColorPolicers) == 0 {
		return nil
	}
	names := make([]string, 0, len(cfg.Firewall.ThreeColorPolicers))
	for name := range cfg.Firewall.ThreeColorPolicers {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]ThreeColorPolicerSnapshot, 0, len(names))
	for _, name := range names {
		pol := cfg.Firewall.ThreeColorPolicers[name]
		if pol == nil {
			continue
		}
		mode := "single-rate"
		peakOrExcessRate := uint64(0)
		if pol.TwoRate {
			mode = "two-rate"
			peakOrExcessRate = pol.PIR
		}
		out = append(out, ThreeColorPolicerSnapshot{
			Name:                   name,
			Mode:                   mode,
			ColorBlind:             pol.ColorBlind,
			CommittedRateBytes:     pol.CIR,
			CommittedBurstBytes:    pol.CBS,
			PeakOrExcessRateBytes:  peakOrExcessRate,
			PeakOrExcessBurstBytes: pol.PBS,
			ThenAction:             pol.ThenAction,
		})
	}
	return out
}
