package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// A bare protocol keyword an OSPF/OSPFv3/BGP/IS-IS `export` (or a RIP
// `redistribute`) accepts in lieu of a named policy-statement is exactly what
// FRRRoutingProtocolKeyword admits, the same domain pkg/frr renders, spelled in
// lower case (the renderer writes the token through). This used to be a
// separate, shorter list that lacked ospf6 and ripng, so `protocols ospf3
// export ripng` was refused as an unknown protocol (#9667).
func bareRedistKeyword(token string) (string, bool) {
	kw, ok := FRRRoutingProtocolKeyword(token)
	if !ok || (token != kw && !(token == "direct" && kw == "connected")) {
		return "", false
	}
	return kw, true
}

// validateRoutingExportReferencesStrict hard-rejects a dynamic-protocol
// `export` (OSPF / OSPFv3 / BGP / IS-IS), a RIP `redistribute`, a BGP
// group/neighbor `export`, or a `routing-options forwarding-table export`
// whose token resolves to neither a known redistribution protocol nor a
// defined policy-statement (#2144).
//
// Without this gate a typo passes commit and reaches FRR render-time, where
// it fails OPEN in three distinct ways:
//
//   - resolveRedistribute's fallback (policy_render.go) emits
//     `redistribute <typo>` for any unknown token. FRR either rejects the
//     line — failing the whole frr-reload (a single vtysh -f add-batch
//     exits non-zero on any CMD_WARNING_CONFIG_FAILED) — or silently
//     no-ops, so the intended redistribution never happens.
//   - a BGP group/neighbor `export` renders `neighbor <addr> route-map
//     <typo> out`. FRR resolves a route-map name with no definition to
//     NULL, which it treats as permit-all — the outbound filter the
//     operator wrote silently advertises EVERYTHING.
//   - `forwarding-table export <typo>` is read by resolveECMP
//     (config_render.go), which returns 0 max-paths when the policy is
//     missing — silently DISABLING the expected ECMP / consistent-hash
//     load balancing instead of rejecting the config.
//
// Protocol-token acceptance differs by site. A redistribute-backed export
// (OSPF/OSPFv3/BGP/IS-IS export, RIP redistribute) legitimately names a
// bare protocol (`export static`) OR a policy-statement, matching
// resolveRedistribute. A BGP group/neighbor export and a forwarding-table
// export render directly as a route-map / ECMP policy name, so only a
// defined policy-statement is valid there — a protocol token would be a
// dangling route-map / missing-policy reference, not a redistribute verb.
//
// On the tolerant load / peer-sync paths the call site downgrades this to a
// warning (opts.lenientRoutingExportRef) so an already-persisted or
// peer-synced config carrying the typo still boots (#1960
// fail-closed-on-load class); the render-path fallbacks above keep it inert
// or fail-open-on-an-already-committed-config exactly as before. Commit /
// commit-check stay strict. Mirrors validateLogProfileStreamReferencesStrict.
func validateRoutingExportReferencesStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	defined := func(name string) bool {
		if cfg.PolicyOptions.PolicyStatements == nil {
			return false
		}
		_, ok := cfg.PolicyOptions.PolicyStatements[name]
		return ok
	}

	// checkRedist validates a redistribute-backed export list: each token
	// must be a known protocol OR a defined policy-statement.
	checkRedist := func(scope, proto string, exports []string) error {
		for _, e := range exports {
			if e == "" || defined(e) {
				continue
			}
			kw, ok := bareRedistKeyword(e)
			if !ok {
				return fmt.Errorf("%s%s export %q references neither a known "+
					"redistribution protocol (connected/direct/static/kernel/"+
					"ospf/ospf6/bgp/rip/ripng/isis) nor a defined policy-statement — the "+
					"FRR redistribute line would be rejected or silently no-op; "+
					"define the policy-statement or fix the export name",
					scope, proto, e)
			}
			// #9667: a bare token is bound to its use site, so a family the use
			// site cannot carry can be refused here. (A policy-statement's
			// `from protocol` cannot: the same policy is valid under another
			// router, so pkg/frr filters those per term at render, #9510.)
			src, sok := RedistributionSourceFamilies(kw)
			use, uok := exportUseSiteFamilies[proto]
			if sok && uok && src&use == 0 {
				return fmt.Errorf("%s%s export %q redistributes %s routes, which %s "+
					"cannot carry (it redistributes %s only), so the line would never "+
					"render; export it under a protocol that carries %s routes (#9667)",
					scope, proto, e, src, proto, use, src)
			}
		}
		return nil
	}

	// checkPolicyRef validates a reference that renders directly as a
	// route-map / ECMP policy name: only a defined policy-statement is valid.
	// hint is the trailing remediation text — direction-aware so an import
	// failure does not say "fix the export name" (Copilot review, #2490).
	checkPolicyRef := func(detail, name, hint string) error {
		if name == "" || defined(name) {
			return nil
		}
		return fmt.Errorf("%s references undefined policy-statement %q; %s",
			detail, name, hint)
	}
	const (
		hintExport = "define the policy-statement or fix the export name"
		hintImport = "define the policy-statement or fix the import name"
	)

	checkProtocols := func(scope string, ospf *OSPFConfig, ospfv3 *OSPFv3Config, bgp *BGPConfig, rip *RIPConfig, isis *ISISConfig) error {
		if ospf != nil {
			if err := checkRedist(scope, "protocols ospf", ospf.Export); err != nil {
				return err
			}
		}
		if ospfv3 != nil {
			if err := checkRedist(scope, "protocols ospf3", ospfv3.Export); err != nil {
				return err
			}
		}
		if rip != nil {
			if err := checkRedist(scope, "protocols rip", rip.Redistribute); err != nil {
				return err
			}
		}
		if isis != nil {
			if err := checkRedist(scope, "protocols isis", isis.Export); err != nil {
				return err
			}
		}
		if bgp != nil {
			if err := checkRedist(scope, "protocols bgp", bgp.Export); err != nil {
				return err
			}
			// A global `protocols bgp import` renders `route-map <name> in`.
			// Unlike export, import has NO redistribute equivalent — inbound
			// filtering is route-map-only — so it must name a DEFINED
			// policy-statement (no protocol-token fallback). An undefined ref
			// would render a dangling `route-map in` that FRR resolves to
			// PERMIT-ALL, accepting every inbound advertisement and defeating
			// the operator's filter (#2490, the #2473 lesson on the inbound
			// direction). #2490.
			for _, e := range bgp.Import {
				detail := fmt.Sprintf("%sprotocols bgp import", scope)
				if err := checkPolicyRef(detail, e, hintImport); err != nil {
					return err
				}
			}
			// A BGP group/neighbor export renders `route-map <name> out`,
			// and a group/neighbor import renders `route-map <name> in`, so
			// both must be defined policy-statements (no protocol-token
			// fallback). Sort neighbor addresses for a deterministic
			// first-error message.
			neighbors := append([]*BGPNeighbor(nil), bgp.Neighbors...)
			sort.SliceStable(neighbors, func(i, j int) bool {
				return neighbors[i].Address < neighbors[j].Address
			})
			for _, n := range neighbors {
				if n == nil {
					continue
				}
				for _, e := range n.Export {
					detail := fmt.Sprintf("%sprotocols bgp neighbor %s export", scope, n.Address)
					if n.GroupName != "" {
						detail = fmt.Sprintf("%sprotocols bgp group %s neighbor %s export", scope, n.GroupName, n.Address)
					}
					if err := checkPolicyRef(detail, e, hintExport); err != nil {
						return err
					}
				}
				for _, e := range n.Import {
					detail := fmt.Sprintf("%sprotocols bgp neighbor %s import", scope, n.Address)
					if n.GroupName != "" {
						detail = fmt.Sprintf("%sprotocols bgp group %s neighbor %s import", scope, n.GroupName, n.Address)
					}
					if err := checkPolicyRef(detail, e, hintImport); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}

	// Top-level protocols.
	if err := checkProtocols("", cfg.Protocols.OSPF, cfg.Protocols.OSPFv3, cfg.Protocols.BGP, cfg.Protocols.RIP, cfg.Protocols.ISIS); err != nil {
		return err
	}

	// Per routing-instance protocols.
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instance %s ", ri.Name)
		if err := checkProtocols(scope, ri.OSPF, ri.OSPFv3, ri.BGP, ri.RIP, ri.ISIS); err != nil {
			return err
		}
	}

	// forwarding-table export → resolveECMP (config_render.go). Renders
	// directly as an ECMP policy lookup, so it must be a defined
	// policy-statement; a missing one silently disables ECMP/consistent-hash.
	//
	// #6659: check EVERY authored policy, not just the first. This gate used to
	// read the scalar ForwardingTableExport, which the compiler filled with
	// nodeVal — so `export [ p1 p2 ]` validated only p1 and a DANGLING p2
	// committed clean, defeating the gate on exactly the silent-ECMP-loss
	// scenario its own error text describes. Fall back to the scalar when the
	// list is empty so a typed config produced by an older binary (peer sync /
	// a restored DB) is still checked.
	refs := cfg.RoutingOptions.ForwardingTableExports
	if len(refs) == 0 && cfg.RoutingOptions.ForwardingTableExport != "" {
		refs = []string{cfg.RoutingOptions.ForwardingTableExport}
	}
	// #6715: the consequence is per VALUE, exactly as on the static-NAT side
	// (emitMatchAddr, compiler_validate_strict_nat.go). Widening this gate to
	// every authored value let a NON-rendering token reach a message that only
	// the RENDERING one earns: resolveECMP looks up
	// cfg.RoutingOptions.ForwardingTableExport, so with `export [ p1 nosuch ]`
	// the dangling `nosuch` is inert while `p1` renders and ECMP resolves —
	// "load-balancing would be silently disabled" is simply false there. Master
	// could not hit this because it only ever passed the scalar. Decide which
	// value the reference is before naming the consequence.
	selected := cfg.RoutingOptions.ForwardingTableExport
	for _, ref := range refs {
		err := checkPolicyRef(
			"routing-options forwarding-table export",
			ref,
			hintExport,
		)
		if err == nil {
			continue
		}
		switch {
		case ref == selected:
			return fmt.Errorf("%s (the expected ECMP / consistent-hash "+
				"load-balancing would be silently disabled)", err)
		case selected == "":
			// The selected slot is an authored blank (`export [ "" nosuch ]`),
			// so nothing renders and there is no surviving policy to name —
			// the same empty-selection case emitMatchAddr handles.
			return fmt.Errorf("%s (this value is not the one the forwarding "+
				"table renders — the selected forwarding-table export is EMPTY, "+
				"so no ECMP policy is configured at all; correct or remove the "+
				"undefined policy)", err)
		case checkPolicyRef("routing-options forwarding-table export",
			selected, hintExport) != nil:
			// #6673: "%q is, and it still resolves" ASSUMED the selected policy
			// resolves without ever checking it. The loop reaches a
			// non-selected undefined policy FIRST and reassured the operator
			// that the selected one "still resolves" when it is undefined too
			// and ECMP is disabled. The verdict was right (strict rejects,
			// tolerant warns) and the stated consequence was backwards, which
			// on the tolerant path is the only thing the operator gets.
			//
			// Reaching this branch needs the SELECTED value to be a LATER
			// authored one, which takes two top-level `routing-options` roots:
			//
			//   routing-options { forwarding-table { export missing-old; } }
			//   routing-options { forwarding-table { export missing-selected; } }
			//
			// → list [missing-old missing-selected], scalar "missing-selected".
			// Both single-block spellings — two `export` leaves in one
			// forwarding-table, and `export [ missing-old missing-selected ]` —
			// select the FIRST value instead (FindChild takes the first leaf;
			// measured scalar "missing-old"), so the loop hits `ref == selected`
			// on iteration 1 and returns there. Do not use them as a repro for
			// this branch; they exercise the case above it.
			return fmt.Errorf("%s (this value is not the one the forwarding "+
				"table renders — %q is, but that policy is UNDEFINED as well, "+
				"so the expected ECMP / consistent-hash load-balancing is "+
				"silently disabled; define or correct it)", err, selected)
		default:
			return fmt.Errorf("%s (this value is not the one the forwarding "+
				"table renders — %q is, and it still resolves; correct or "+
				"remove the undefined policy)", err, selected)
		}
	}

	return nil
}

// validateForwardingTableExportSingleStrict (#6659) hard-rejects a
// `routing-options forwarding-table export` list carrying MORE THAN ONE policy.
//
// Junos accepts an export policy CHAIN here and the schema declares the leaf
// `multi: true`, but the FRR renderer honours exactly ONE: resolveECMP
// (frr/config_render.go) looks up a single policy-statement to derive
// ecmpMaxPaths. Before #6659 the compiler read the leaf with nodeVal, so a
// multi-policy chain silently collapsed to the first — the operator's remaining
// policies had no effect on load-balancing and nothing said so.
//
// Rejecting makes that collapse loud and fails CLOSED, and #6674 RATIFIED it as
// the permanent contract rather than a pending renderer change.
//
// The reason, stated because "Junos takes a chain here" is true and still does
// not make a chain implementable: resolveECMP (pkg/frr/config_render.go) derives
// exactly TWO booleans from the ONE named policy — any term with a load-balance
// action sets ecmpMaxPaths to 64, any term with `consistent-hash` sets
// fc.ConsistentHash — and evaluates no `from` match, no term order, and no
// terminating action. Junos evaluates an export chain PER ROUTE and stops at the
// first terminating action, so the only cheap composition (OR the flags across
// the chain) is NOT Junos: a route accepted by the first policy never reaches
// the second, yet the OR would apply the second's load-balance to it. Measured,
// not assumed — the two readings differ whenever the first policy carries no
// load-balance term and a later one does, which is pinned by
// TestForwardingTableExportIsAGlobalToggleNotAChain_6674. The faithful reading
// cannot be expressed at all: the value being derived is FRR's GLOBAL
// `maximum-paths`, which has no per-route form. A chain therefore needs a
// per-route forwarding-policy model xpf does not have — a feature, tracked
// separately, not a defect in this gate.
//
// Strict on commit / commit-check (hard reject); the call site downgrades to a
// warning on the tolerant load / peer-sync path (#1960 no-brick), where
// ForwardingTableExport still carries the SELECTED policy so rendering is
// exactly pre-#6659. "Selected", not "first": across two top-level
// `routing-options` roots the last root wins (#6673), which is why the error
// below quotes cfg.RoutingOptions.ForwardingTableExport rather than exports[0].
func validateForwardingTableExportSingleStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	// #6673: count only NON-EMPTY values, and name the policy that actually
	// renders. ForwardingTableExports records every authored value slot
	// including empty ones so the list always contains what the scalar selected
	// (see multiLeafAuthoredValues); an empty slot blanks the export rather than
	// adding a policy, and `export [ "" p1 ];` must stay acceptable exactly as
	// it was before #6659. The selected policy is the scalar, NOT element [0]:
	// with two top-level `routing-options` roots the last root wins, so [0]
	// named a policy that does not render.
	//
	// #6673 fold: count only DISTINCT ones too, for the same reason. `export
	// [ p1 p1 ];` (or `export p1;` twice) names ONE policy; master accepted it
	// and rendered the identical ECMP lookup, and the raw count rejected it at
	// commit while claiming "the rest would be silently ignored" about the very
	// policy that renders. Exact-text identity is the right one here — an export
	// value is an opaque POLICY NAME with no canonical form, so two spellings
	// are two different references and only an exact repeat may be collapsed
	// (dedupeValues). The #6659 rejection for a genuine multi-policy chain,
	// where the tail really does not render, is untouched.
	exports := dedupeValues(nonEmptyValues(cfg.RoutingOptions.ForwardingTableExports))
	if n := len(exports); n > 1 {
		// #6673: the selected slot can itself be an authored BLANK —
		// `export [ "" p1 p2 ];` counts two policies but nodeVal selects the
		// empty slot, so resolveECMP looks nothing up and NO policy renders.
		// "only %q would take effect" then printed `only "" would take effect`,
		// naming a policy that does not exist and implying one of the two is
		// still honoured.
		if cfg.RoutingOptions.ForwardingTableExport == "" {
			return fmt.Errorf(
				"routing-options forwarding-table export declares %d policies (%v); "+
					"the forwarding-table export renders as a SINGLE ECMP policy "+
					"lookup and the selected value is EMPTY, so NONE of them takes "+
					"effect and no ECMP policy is configured at all — configure one "+
					"export policy (#6659)",
				n, exports)
		}
		return fmt.Errorf(
			"routing-options forwarding-table export declares %d policies (%v); "+
				"the forwarding-table export renders as a SINGLE ECMP policy "+
				"lookup, so only %q would take effect and the rest would be "+
				"silently ignored — configure one export policy (#6659)",
			n, exports, cfg.RoutingOptions.ForwardingTableExport)
	}
	return nil
}

// validatePolicyCommunityReferencesStrict hard-rejects a policy-statement term
// whose `from community <name>` or `then community delete <name>` references a
// community the config never defines under `policy-options community <name>`
// (#2881).
//
// xpf renders `from community <name>` as the FRR route-map clause
// `match community <name>` and `then community delete <name>` (added in #2848)
// as `set comm-list <name> delete`. Both clauses reference an FRR
// `bgp community-list <name>`, which xpf emits ONLY for a defined
// `policy-options community <name>` (policy_render.go). With no validation an
// undefined name passes commit and breaks at FRR render time: a dangling
// `match community` / `set comm-list ... delete` line is rejected by
// frr-reload, and because a single vtysh -f add-batch exits non-zero on any
// CMD_WARNING_CONFIG_FAILED, the WHOLE reload fails — leaving dynamic routing
// stale, a commit-accepted config the routing daemon cannot load.
//
// `then community (set|add) <value>` and bare `then community <value>` accept
// either an FRR community literal (e.g. `65000:100` / `no-export`) or a defined
// community name whose members are all literals; names are resolved to those
// members before rendering. Undefined names, empty definitions, and definitions
// with non-literal members are rejected. `then community none` carries no
// argument. Multiple `from community` siblings (FromCommunity slice) and a
// multi-list `then community delete [ a b ]` (CommunityDelete slice) are each
// fully walked.
//
// On the tolerant load / peer-sync paths the call site downgrades this to a
// warning (opts.lenientPolicyCommunityRef) so an already-persisted or
// peer-synced config carrying the typo still boots (#1960 fail-closed-on-load
// class). Commit / commit-check stay strict. Runs on the fully-compiled
// *Config so the community map is populated regardless of authoring order.
// Mirrors validateRoutingExportReferencesStrict.
func validatePolicyCommunityReferencesStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	defined := func(name string) bool {
		if cfg.PolicyOptions.Communities == nil {
			return false
		}
		_, ok := cfg.PolicyOptions.Communities[name]
		return ok
	}

	// Sort policy-statement names for a deterministic first-error message
	// (the typed-config map iteration order is otherwise random).
	names := make([]string, 0, len(cfg.PolicyOptions.PolicyStatements))
	for name := range cfg.PolicyOptions.PolicyStatements {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, psName := range names {
		ps := cfg.PolicyOptions.PolicyStatements[psName]
		if ps == nil {
			continue
		}
		for _, term := range ps.Terms {
			if err := validatePolicyTermCommunityStrict(psName, fmt.Sprintf("term %s", termNameOrEmpty(term)), term, defined); err != nil {
				return err
			}
		}
		if ps.DefaultThen != nil {
			if err := validatePolicyTermCommunityStrict(psName, "", ps.DefaultThen, defined); err != nil {
				return err
			}
		}
	}
	return nil
}

func termNameOrEmpty(term *PolicyTerm) string {
	if term == nil {
		return ""
	}
	return term.Name
}

func validatePolicyTermCommunityStrict(psName, scopeLabel string, term *PolicyTerm, defined func(string) bool) error {
	if term == nil {
		return nil
	}
	subject := fmt.Sprintf("policy-statement %s", psName)
	if scopeLabel != "" {
		subject = fmt.Sprintf("policy-statement %s %s", psName, scopeLabel)
	}
	for _, c := range term.FromCommunity {
		if c == "" || defined(c) {
			continue
		}
		return fmt.Errorf("%s `from community %s` "+
			"references undefined community %q — xpf renders no "+
			"`bgp community-list %s`, so the `match community` line would "+
			"fail frr-reload (failing the entire FRR config load); define "+
			"`policy-options community %s` or fix the name",
			subject, c, c, c, c)
	}
	for _, c := range term.CommunityDelete {
		if c == "" || defined(c) {
			continue
		}
		return fmt.Errorf("%s `then community delete %s` "+
			"references undefined community %q — xpf renders no "+
			"`bgp community-list %s`, so the `set comm-list %s delete` line "+
			"would fail frr-reload (failing the entire FRR config load); "+
			"define `policy-options community %s` or fix the name",
			subject, c, c, c, c, c)
	}

	// #12069: the compiler post-pass expands an authored community
	// name once. This strict gate then accepts only the resulting
	// FRR literal and must not look it up as a name again.
	// #15665: check EVERY value-carrying action present (set/bare
	// and add can coexist with each other and with delete), each
	// against its own resolution flag, so a combined term cannot
	// hide an unresolvable add behind a valid set or vice versa.
	type communityCheck struct {
		verb, value string
		failed      bool
	}
	var checks []communityCheck
	if term.CommunityAdd != "" {
		checks = append(checks, communityCheck{"add", term.CommunityAdd, term.CommunityAddResolutionFailed})
	}
	if term.Community != "" {
		verb := ""
		if term.CommunityOp == "set" {
			verb = "set"
		}
		checks = append(checks, communityCheck{verb, term.Community, term.CommunityResolutionFailed})
	}
	for _, chk := range checks {
		if chk.failed || !ValidCommunityValueLiteral(chk.value) {
			clause := fmt.Sprintf("`then community %s`", chk.value)
			if chk.verb != "" {
				clause = fmt.Sprintf("`then community %s %s`", chk.verb, chk.value)
			}
			return fmt.Errorf("%s %s uses %q, "+
				"which is neither an FRR community literal nor a defined "+
				"community whose members are all literals; the rendered "+
				"`set community` line would be invalid — use a valid literal "+
				"or define `policy-options community %s` with literal members",
				subject, clause, chk.value, chk.value)
		}
	}
	return nil
}

// frrTokenUnsafeIndex returns the byte index of the first character in s
// that FRR's command lexer cannot carry inside a single config token, or
// -1 if every character is safe.
//
// FRR's CLI lexer (lib/command_lex.l) tokenizes a vtysh / frr.conf line on
// ASCII whitespace and has NO quoted-string rule and NO rest-of-line
// ("LINE") token — a double-quoted value is NOT grouped, the quotes are
// taken literally. So any whitespace inside a rendered value splits it into
// multiple arguments: a password / auth key is truncated at the first space,
// or trailing words become spurious vtysh arguments. We therefore reject
// only the characters that actually break tokenization: ASCII space, tab,
// and the C0 / DEL control set (which sanitizeFRRValue would otherwise turn
// into spaces at render time, re-introducing the same split). Other
// punctuation (`.`, `@`, `!`, `#`, …) is matched by the lexer's single-char
// catch-all rule and stays adjacent with no whitespace, so it is safe.
func frrTokenUnsafeIndex(s string) int {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' || c < 0x20 || c == 0x7f {
			return i
		}
	}
	return -1
}

// validateFRRAuthValuesStrict hard-rejects a dynamic-routing authentication
// secret that cannot be rendered verbatim through FRR/vtysh and
// frr-reload.py (#2889, #19496):
//
//   - a BGP neighbor TCP-MD5 password (`neighbor <addr> password ...`)
//   - an OSPF interface authentication key (`ip ospf message-digest-key`
//     md5 / `ip ospf authentication-key`)
//   - a RIP authentication key (`ip rip authentication string`)
//   - an IS-IS area/domain or per-interface authentication key
//     (`area-password` / `domain-password` / `isis password`)
//
// All of these render the secret directly into a frr.conf line. FRR's
// command lexer (lib/command_lex.l) splits on whitespace and supports
// neither a quoted string nor a rest-of-line token, so a secret containing
// a space or tab is parsed as multiple arguments at config load: the secret
// is truncated at the first space, or — worse — the trailing words are
// interpreted as additional vtysh arguments (a malformed-line / injection
// risk). The render-side belt (sanitizeFRRValue, #1798) already collapses
// embedded control characters to spaces, so it cannot rescue this; it would
// only widen the split. Quoting is not an option here, so the safe contract
// is to reject the value at commit, naming the field.
//
// #19496: FRR's frr-reload.py additionally passes every ":"-bearing line
// through get_normalized_ipv6_line(), rewriting any word that parses as an
// IPv6Address or non-strict ip_network (lowercasing, zero-compressing,
// masking host bits) before sending to vtysh, while frr.conf retains the
// original value. Reject IPv6-parsable secrets here too (using the same
// FRRReloadParsesAsIPv6 SSOT predicate shared with the schema validators and
// pkg/frr's fail-closed authTokenOrOmit render belt).
//
// On the tolerant load / peer-sync paths the call site downgrades this to a
// warning (opts.lenientFRRAuthValues) so an already-persisted or peer-synced
// config carrying such a value still BOOTS (#1960 fail-closed-on-load
// class); the render path withholds unrenderable secrets fail-closed
// (authTokenOrOmit, #9050/#14977). Commit / commit-check stay strict.
// Mirrors validateRoutingExportReferencesStrict.
func validateFRRAuthValuesStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}

	const why = "FRR's vtysh config lexer splits on whitespace and supports " +
		"no quoting, so the secret would be truncated at the first space or " +
		"inject trailing words as extra arguments at frr.conf load — remove " +
		"the whitespace/control characters from the value"

	checkKey := func(scope, field string, s Secret) error {
		raw := s.Reveal()
		if raw == "" {
			return nil
		}
		val := raw
		if s.Provenance() == Junos9Unprocessed {
			if decoded, err := DecodeJunos9Secret(raw); err == nil {
				val = decoded
			}
		}
		if i := frrTokenUnsafeIndex(val); i >= 0 {
			return fmt.Errorf("%s%s contains whitespace or a control "+
				"character (at byte offset %d) that cannot be represented "+
				"in FRR config — %s", scope, field, i, why)
		}
		if s.Provenance() != Junos9Undecodable && FRRReloadParsesAsIPv6(val) {
			return fmt.Errorf("%s%s parses as an IPv6 address or prefix, which "+
				"FRR's frr-reload.py rewrites (lowercasing, zero-compressing, or "+
				"masking host bits) before sending to vtysh — choose a key that "+
				"does not parse as an IPv6 literal (#19496)", scope, field)
		}
		return nil
	}

	checkProtocols := func(scope string, ospf *OSPFConfig, bgp *BGPConfig, rip *RIPConfig, isis *ISISConfig) error {
		if ospf != nil {
			for _, area := range ospf.Areas {
				if area == nil {
					continue
				}
				for _, iface := range area.Interfaces {
					if iface == nil {
						continue
					}
					// #15715: AuthKey is only the legacy single-key view
					// (overwritten by the last keyPresent md5 entry), so a
					// rollover key carrying whitespace was never checked
					// when a later valid key overwrote it. Check every
					// configured MD5 key by key-id first; the renderer
					// renders AuthMD5Keys, so every entry must be
					// renderable. AuthKey (simple / legacy view) follows.
					for _, k := range iface.AuthMD5Keys {
						kfld := fmt.Sprintf("protocols ospf area %s interface %s md5 %d key", area.ID, iface.Name, k.ID)
						if err := checkKey(scope, kfld, k.Key); err != nil {
							return err
						}
					}
					fld := fmt.Sprintf("protocols ospf area %s interface %s authentication-key", area.ID, iface.Name)
					if err := checkKey(scope, fld, iface.AuthKey); err != nil {
						return err
					}
				}
			}
		}
		if rip != nil {
			if err := checkKey(scope, "protocols rip authentication-key", rip.AuthKey); err != nil {
				return err
			}
		}
		if isis != nil {
			if err := checkKey(scope, "protocols isis authentication-key", isis.AuthKey); err != nil {
				return err
			}
			for _, iface := range isis.Interfaces {
				if iface == nil {
					continue
				}
				fld := fmt.Sprintf("protocols isis interface %s authentication-key", iface.Name)
				if err := checkKey(scope, fld, iface.AuthKey); err != nil {
					return err
				}
			}
		}
		if bgp != nil {
			// Sort neighbor addresses for a deterministic first-error
			// message (Go map / slice authoring order is not stable across
			// the parse paths).
			neighbors := append([]*BGPNeighbor(nil), bgp.Neighbors...)
			sort.SliceStable(neighbors, func(i, j int) bool {
				return neighbors[i].Address < neighbors[j].Address
			})
			for _, n := range neighbors {
				if n == nil {
					continue
				}
				fld := fmt.Sprintf("protocols bgp neighbor %s authentication-key", n.Address)
				if n.GroupName != "" {
					fld = fmt.Sprintf("protocols bgp group %s neighbor %s authentication-key", n.GroupName, n.Address)
				}
				if err := checkKey(scope, fld, n.AuthPassword); err != nil {
					return err
				}
			}
		}
		return nil
	}

	// Top-level protocols.
	if err := checkProtocols("", cfg.Protocols.OSPF, cfg.Protocols.BGP, cfg.Protocols.RIP, cfg.Protocols.ISIS); err != nil {
		return err
	}

	// Per routing-instance protocols.
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instance %s ", ri.Name)
		if err := checkProtocols(scope, ri.OSPF, ri.BGP, ri.RIP, ri.ISIS); err != nil {
			return err
		}
	}

	return nil
}

// validateBGPNeighborAddressStrict hard-rejects a BGP neighbor identity that
// is not a bare IP address (#6796 multi-token injection + #15184 non-address
// single token).
//
// #6796: the address is rendered RAW into frr.conf at 24 sites, so a value
// carrying whitespace SPANS MULTIPLE FRR TOKENS and injects configuration.
// #15184: even a single token that is not an IP (10.0.0.256, 192.0.2.0/24,
// peer-a, a hostname, fe80::1%ge-0-0-1) renders verbatim and bgpd refuses
// it ("Create the peer-group or interface first"), so frr-reload exits 1
// on every reload and the box stays permanently unconverged.
//
// The predicate is netip.ParseAddr with no zone and no prefix, mirrored in
// frr.validBGPNeighborAddress so the lenient load/HA-sync path omits the
// neighbor instead of breaking the reload. A scoped link-local gets an
// explicit "unsupported" message via ValidateBGPNeighborAddress.
//
// Strict on commit / commit-check (hard reject naming the neighbor, and the
// group when there is one); lenient on load / peer-sync so an already-persisted
// or peer-synced config still BOOTS (#1960) — the render path skips a neighbor
// whose address is not a bare IP, so an invalid one never reaches frr.conf.
// Hostname / peer-group neighbors previously accepted are now rejected at
// commit; on the tolerant path they are warned and omitted at render.

// isSingleFRRToken reports whether s is one unbroken FRR token: non-empty, and
// free of every byte FRR's lexer treats as a separator. Retained for other
// callers; the BGP neighbor gate now additionally requires a bare IP (#15184).
func isSingleFRRToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}
func validateBGPNeighborAddressStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}

	checkBGP := func(scope string, bgp *BGPConfig) error {
		// #16572: a disabled BGP process renders nothing, so its
		// neighbors need no renderable address.
		if bgp == nil || bgp.Disable {
			return nil
		}
		neighbors := append([]*BGPNeighbor(nil), bgp.Neighbors...)
		sort.SliceStable(neighbors, func(i, j int) bool {
			return neighbors[i].Address < neighbors[j].Address
		})
		for _, n := range neighbors {
			if n == nil || n.Disable {
				continue
			}
			if err := ValidateBGPNeighborAddress(n.Address); err != nil {
				detail := fmt.Sprintf("%sprotocols bgp neighbor %q", scope, n.Address)
				if n.GroupName != "" {
					detail = fmt.Sprintf("%sprotocols bgp group %s neighbor %q", scope, n.GroupName, n.Address)
				}
				// Preserve the #6796 multi-token diagnostic.
				if !isSingleFRRToken(n.Address) {
					return fmt.Errorf("%s: not a single token — FRR's command lexer "+
						"splits on whitespace and has no quoted-string token, so a "+
						"neighbor identity carrying spaces or newlines renders as "+
						"MULTIPLE frr.conf statements and injects configuration the "+
						"operator did not write; use one unbroken address",
						detail)
				}
				return fmt.Errorf("%s: %v", detail, err)
			}
		}
		return nil
	}

	if err := checkBGP("", cfg.Protocols.BGP); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instance %s ", ri.Name)
		if err := checkBGP(scope, ri.BGP); err != nil {
			return err
		}
	}
	return nil
}

// validateBGPNeighborPeerASStrict hard-rejects a BGP neighbor whose effective
// peer-as (remote-as) is missing/0 or out of the valid AS range (#2963).
//
// PeerAS comes from an explicit/inherited peer-as, or from the effective
// local AS when type internal omits peer-as (#16567). Without either source
// it stays zero. An unguarded FRR renderer would emit `remote-as 0`, which
// FRR rejects (AS 0 is reserved, RFC 7607), failing the whole frr-reload.
//
// The valid 4-byte AS space is 1..4294967295 (uint32 max); 0 is reserved
// (RFC 7607) and 23456 (AS_TRANS) is reserved for 4-byte transition but is a
// legal configured remote-as, so only 0 is rejected here. (PeerAS is a uint32
// so the upper bound cannot be exceeded by the typed value — the range check
// documents intent and is robust to a future wider type.)
//
// Both the global `protocols bgp` and per-routing-instance scopes are checked.
// Neighbor addresses are sorted for a deterministic first-error message.
//
// On the tolerant load / peer-sync paths the call site downgrades this to a
// warning (opts.lenientBGPNeighborPeerAS) so an already-persisted or
// peer-synced config carrying such a neighbor still BOOTS (#1960
// fail-closed-on-load class); the render path now skips a remote-as-0 neighbor
// (defense-in-depth) so AS 0 never reaches frr.conf and a leniently-loaded bad
// neighbor is inert. Commit / commit-check stay strict. Mirrors
// validateRoutingExportReferencesStrict.
func validateBGPNeighborPeerASStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}

	checkBGP := func(scope string, bgp *BGPConfig) error {
		if bgp == nil {
			return nil
		}
		neighbors := append([]*BGPNeighbor(nil), bgp.Neighbors...)
		sort.SliceStable(neighbors, func(i, j int) bool {
			return neighbors[i].Address < neighbors[j].Address
		})
		for _, n := range neighbors {
			if n == nil || n.Disable {
				continue
			}
			if n.PeerAS == 0 {
				detail := fmt.Sprintf("%sprotocols bgp neighbor %s", scope, n.Address)
				if n.GroupName != "" {
					detail = fmt.Sprintf("%sprotocols bgp group %s neighbor %s", scope, n.GroupName, n.Address)
				}
				return fmt.Errorf("%s: missing/invalid peer-as — a BGP neighbor "+
					"requires a peer-as (remote-as) in 1..4294967295; AS 0 is "+
					"reserved (RFC 7607) and FRR/vtysh rejects `remote-as 0`, "+
					"failing the frr-reload — set the neighbor (or its group) "+
					"peer-as", detail)
			}
		}
		return nil
	}

	if err := checkBGP("", cfg.Protocols.BGP); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instance %s ", ri.Name)
		if err := checkBGP(scope, ri.BGP); err != nil {
			return err
		}
	}
	return nil
}

// validateBGPGroupTypeStrict checks group intent against each peer's
// effective ASes after inheritance and internal-group derivation (#16567).
// Missing ASes remain the responsibility of the existing AS gates.
// Tolerant loads warn but retain the pre-existing peer-as-driven session;
// the group type itself is never sent to FRR.
func validateBGPGroupTypeStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	checkBGP := func(scope string, bgp *BGPConfig) error {
		if bgp == nil {
			return nil
		}
		for _, n := range bgp.Neighbors {
			if n == nil || n.GroupType == "" {
				continue
			}
			detail := fmt.Sprintf("%sprotocols bgp neighbor %s", scope, n.Address)
			if n.GroupName != "" {
				detail = fmt.Sprintf("%sprotocols bgp group %s neighbor %s", scope, n.GroupName, n.Address)
			}
			if err := ValidateBGPGroupType(n.GroupType); err != nil {
				return fmt.Errorf("%s: %w", detail, err)
			}
			if n.PeerAS == 0 {
				continue
			}
			eff := BGPNeighborEffectiveLocalAS15663(bgp.LocalAS, n)
			if eff == 0 {
				continue
			}
			if n.GroupType == "internal" && n.PeerAS != eff {
				return fmt.Errorf("%s: type internal contradicts peer-as %d (effective local AS %d) — all peers in an internal (iBGP) group are in the same AS; set peer-as %d or change the group type to external", detail, n.PeerAS, eff, eff)
			}
			if n.GroupType == "external" && n.PeerAS == eff {
				return fmt.Errorf("%s: type external contradicts peer-as %d (effective local AS %d) — an external (eBGP) peer is in a different AS; set a foreign peer-as or change the group type to internal", detail, n.PeerAS, eff)
			}
		}
		return nil
	}
	if err := checkBGP("", cfg.Protocols.BGP); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instance %s ", ri.Name)
		if err := checkBGP(scope, ri.BGP); err != nil {
			return err
		}
	}
	return nil
}

// validateBGPRouterASStrict rejects a compiled BGP process with no effective
// router AS (#11313). Per-peer group/neighbor local-as and peer-as values do
// not initialize BGPConfig.LocalAS. This runs after
// resolveBGPAutonomousSystem, so only genuinely missing process ASes remain 0.
//
// Both the global `protocols bgp` and per-routing-instance scopes are checked.
func validateBGPRouterASStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}

	checkBGP := func(scope string, bgp *BGPConfig) error {
		// #16572: a disabled BGP process renders nothing, so it needs
		// no router AS.
		if bgp == nil || bgp.Disable || bgp.LocalAS != 0 {
			return nil
		}
		return fmt.Errorf("%sprotocols bgp: missing router AS — set local-as or "+
			"routing-options autonomous-system", scope)
	}

	if err := checkBGP("", cfg.Protocols.BGP); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instance %s ", ri.Name)
		if err := checkBGP(scope, ri.BGP); err != nil {
			return err
		}
	}
	return nil
}

// validateRouterIDStrict hard-rejects an OSPF / OSPFv3 / BGP router-id that is
// not a valid 32-bit IPv4 dotted-quad (#2980).
//
// router-id is parsed as a raw string and stored verbatim
// (compiler_protocols.go assigns OSPF/OSPFv3/BGP RouterID = child.Keys[1] with
// no validation). The FRR renderer (pkg/frr/policy_render.go) emits
// `ospf router-id <v>` / `ospf6 router-id <v>` / `bgp router-id <v>` whenever
// the field is non-empty. FRR/vtysh requires a 32-bit dotted-quad router-id
// for ALL of these protocols — including the IPv6 protocols OSPFv3 (ospf6) and
// BGP — and rejects anything else (e.g. `foo`, `300.1.2.3`, or an IPv6
// address): the whole frr-reload fails (a single vtysh -f add-batch exits
// non-zero on any CMD_WARNING_CONFIG_FAILED), leaving dynamic routing in a
// broken/stale state. That is a commit-accepted config the routing daemon
// cannot load — exactly the fail-class this gate closes.
//
// A router-id is the 32-bit dotted-quad form even for IPv6 protocols, so the
// check is ValidFRRRouterID (netip.ParseAddr + Is4, #19444), rejecting
// IPv4-mapped IPv6 literals (::ffff:a.b.c.d) that Go's net.ParseIP + To4()
// falsely accepts but FRR's A.B.C.D grammar refuses. Empty is allowed at every
// scope — an unset router-id is omitted by the renderer and FRR auto-derives
// one, which is the documented Junos/FRR default.
//
// Both the global `protocols {}` and per-routing-instance scopes are checked,
// covering OSPF, OSPFv3, and BGP. Routing instances are walked in declaration
// order for a deterministic first-error message.
//
// On the tolerant load / peer-sync paths the call site downgrades this to a
// warning (opts.lenientRouterID) so an already-persisted or peer-synced config
// carrying a bad router-id still BOOTS (#1960 fail-closed-on-load class); the
// render path now skips an invalid router-id (defense-in-depth) so a malformed
// value never reaches frr.conf and a leniently-loaded bad router-id is inert.
// Commit / commit-check stay strict. Mirrors validateBGPNeighborPeerASStrict.
func validateRouterIDStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}

	check := func(scope, proto, routerID string) error {
		if routerID == "" {
			return nil
		}
		if !ValidFRRRouterID(routerID) {
			if FRRAddrIsMapped(routerID) {
				return fmt.Errorf("%s%s router-id %q is an IPv4-mapped IPv6 literal, "+
					"not a valid IPv4 dotted-quad address — FRR/vtysh requires a 32-bit "+
					"IPv4 router-id for all routing protocols (including OSPFv3 and "+
					"BGP) and rejects mapped literals, failing the frr-reload",
					scope, proto, routerID)
			}
			return fmt.Errorf("%s%s router-id %q is not a valid IPv4 "+
				"dotted-quad address — FRR/vtysh requires a 32-bit IPv4 "+
				"router-id for all routing protocols (including OSPFv3 and "+
				"BGP) and rejects anything else, failing the frr-reload",
				scope, proto, routerID)
		}
		return nil
	}
	if err := check("", "routing-options", cfg.RoutingOptions.routerID); err != nil {
		return err
	}

	checkScope := func(scope string, ospf *OSPFConfig, ospfv3 *OSPFv3Config, bgp *BGPConfig) error {
		if ospf != nil {
			if err := check(scope, "protocols ospf", ospf.RouterID); err != nil {
				return err
			}
		}
		if ospfv3 != nil {
			if err := check(scope, "protocols ospf3", ospfv3.RouterID); err != nil {
				return err
			}
		}
		if bgp != nil {
			if err := check(scope, "protocols bgp", bgp.RouterID); err != nil {
				return err
			}
		}
		return nil
	}

	if err := checkScope("", cfg.Protocols.OSPF, cfg.Protocols.OSPFv3, cfg.Protocols.BGP); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instance %s ", ri.Name)
		if err := checkScope(scope, ri.OSPF, ri.OSPFv3, ri.BGP); err != nil {
			return err
		}
	}
	return nil
}

// validateRibGroupImportRibReferencesStrict hard-rejects a
// `routing-options rib-groups <group> import-rib <rib>` entry whose rib
// name resolves to no real routing table (#2226).
//
// A valid import-rib names one of:
//   - inet.0 / inet6.0 (the main table), OR
//   - "<instance>.inet.0" / "<instance>.inet6.0" where <instance> is a
//     defined routing-instance.
//
// Any other name — a typo, a non-existent instance, or unparseable
// garbage — is undefined. ValidateConfig only ever emitted an over-limit
// WARNING for rib-groups; it never validated that an import-rib names a
// real rib. The applier's resolveRibTable previously mapped any
// unresolvable name to a bare table 0 (see pkg/routing/rules.go). Because
// a routing-instance's source table is always >= 100, an unresolvable
// import-rib yielded targetTable(0) != sourceTable, which set needsLeak
// and installed an `ip rule from all lookup <sourceTable> pref 33000` for
// a rib that does not exist — a silent mis-leak of the source table into
// the main lookup, with no diagnostic. This gate makes the dangling
// reference an operator-visible commit error; resolveRibTable's ok=false
// path is the defense-in-depth backstop for any reference that still
// reaches apply via the tolerant load / peer-sync path.
//
// Rib-group names are iterated in sorted order, and each group's
// import-rib list is walked in declaration order, so the first-reported
// error is deterministic (Go map order is randomized). Every defined
// rib-group is validated (not only ones referenced by an instance's
// interface-routes rib-group), mirroring Junos, which rejects an
// undefined rib regardless of whether the group is in use.
//
// On the tolerant load / peer-sync paths the call site downgrades this to
// a warning (opts.lenientRibGroupRefs) so an already-persisted or peer-
// synced config carrying a dangling import-rib still BOOTS (#1960
// fail-closed-on-load class); the applier's ok=false guard keeps it inert
// (the phantom rib is skipped, no rule is installed), exactly matching the
// post-fix runtime behaviour. Commit / commit-check stay strict. Mirrors
// validateRoutingExportReferencesStrict.
func validateRibGroupImportRibReferencesStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	ribGroups := cfg.RoutingOptions.RibGroups
	if len(ribGroups) == 0 {
		return nil
	}
	definedInstance := make(map[string]bool, len(cfg.RoutingInstances))
	for _, ri := range cfg.RoutingInstances {
		if ri != nil && ri.Name != "" {
			definedInstance[ri.Name] = true
		}
	}
	// resolvable mirrors pkg/routing.resolveRibTable's definedness view:
	// inet.0 / inet6.0, or "<defined-instance>.inet[6].0". The instance form
	// requires an EXACT family suffix (see RibInstanceFromName) — a loose
	// ".inet" substring match would accept malformed names like
	// "<instance>.inetX.0" and "<instance>.inet.0.garbage" (#2253). The
	// commit-time gate and pkg/routing's runtime applier MUST agree on what
	// resolves, so both call the same exact-suffix matcher (#2226).
	resolvable := func(ribName string) bool {
		if ribName == "inet.0" || ribName == "inet6.0" {
			return true
		}
		if instance, ok := RibInstanceFromName(ribName); ok {
			return definedInstance[instance]
		}
		return false
	}
	names := make([]string, 0, len(ribGroups))
	for name := range ribGroups {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		rg := ribGroups[name]
		if rg == nil {
			continue
		}
		for _, ribName := range rg.ImportRibs {
			if ribName == "" || resolvable(ribName) {
				continue
			}
			return fmt.Errorf(
				"routing-options rib-groups %q import-rib %q references an "+
					"undefined rib (name a defined routing-instance as "+
					"\"<instance>.inet.0\" / \"<instance>.inet6.0\", or use "+
					"inet.0 / inet6.0 for the main table — an undefined rib "+
					"would otherwise silently leak this table's routes into "+
					"the main lookup)",
				name, ribName)
		}
	}
	return nil
}

// ribGroupImportPolicySchema15661 returns the schema of one rib-group
// instance (`routing-options rib-groups <name>`), shared by pointer with
// the per-instance grammar (#15065), for expanding packed bodies.
func ribGroupImportPolicySchema15661() *schemaNode {
	return refRibGroupsInstance.resolve()
}

// ribGroupHasImportPolicy15661 reports whether one compiled-form rib-group
// instance carries `import-policy`, in every AST shape the compiler
// accepts: a child statement (`leak { import-policy P; }`), a value tail
// packed onto the instance keys (`leak import-policy P`), and a packed
// flat run expanded under the rib-group schema (`leak` whose children pack
// `import-rib inet.0 import-policy P` onto one node's keys, which the
// pre-existing undefined-import-rib reference gate also rejects — both
// diagnostics name the same defect, and this gate keeps the targeted
// import-policy message when it runs first on a shape the reference gate
// does not see).
func ribGroupHasImportPolicy15661(inst struct {
	name string
	node *Node
}, schema *schemaNode) bool {
	if inst.node == nil {
		return false
	}
	if tail := instanceValueTail(inst.node, inst.name); slices.Contains(tail, "import-policy") {
		return true
	}
	for _, child := range expandFlatRun(inst.node.Children, schema) {
		if child != nil && child.Name() == "import-policy" {
			return true
		}
	}
	// Packed flat run the schema expansion above does not split because the
	// first leaf (`import-rib`) carries the run as its child: its value
	// node's keys pack `import-policy` after the rib names.
	for _, child := range inst.node.Children {
		if child == nil {
			continue
		}
		for _, sub := range child.Children {
			if sub != nil && slices.Contains(sub.Keys, "import-policy") {
				return true
			}
		}
	}
	return false
}

// validateRibGroupImportPolicyStrict rejects a RIB-group import-policy
// that the route-leak applier cannot evaluate, wherever it is defined:
// under the global `routing-options`, or under a routing instance's
// `routing-options` (`routing-instances <name> routing-options
// rib-groups ...`). Ignoring the filter would leak routes more broadly
// than the authored policy permits. Per-instance definitions are retained
// in the compiled instance (#11782) and named by later route-sharing
// consumers exactly like global ones, so the gate walks both roots
// through namedInstances — the same dual-shape reader compileRoutingOptions
// uses — rather than only the raw children of a global `rib-groups`
// container, which missed the named-instance spelling
// (`rib-groups leak { ... }`, no braces around the container) and every
// per-instance definition (#15661).
func validateRibGroupImportPolicyStrict(tree *ConfigTree) error {
	if tree == nil {
		return nil
	}
	schema := ribGroupImportPolicySchema15661()
	// checkRoutingOptions scans every `routing-options` node in scope.
	checkRoutingOptions := func(scope string, ros []*Node) error {
		for _, ro := range ros {
			if ro == nil {
				continue
			}
			for _, rgNode := range ro.FindChildren("rib-groups") {
				for _, inst := range namedInstances([]*Node{rgNode}) {
					if inst.name == "" || !ribGroupHasImportPolicy15661(inst, schema) {
						continue
					}
					return fmt.Errorf(
						"%srib-groups %q import-policy is not implemented: "+
							"xpf cannot apply this filter to imported routes, so the route leak "+
							"would include routes the policy excludes",
						scope, inst.name)
				}
			}
		}
		return nil
	}
	for _, top := range tree.Children {
		if top == nil {
			continue
		}
		switch top.Name() {
		case "routing-options":
			if err := checkRoutingOptions("routing-options ", []*Node{top}); err != nil {
				return err
			}
		case "routing-instances":
			// Dual shape: flat-set nests instance nodes as children of the
			// `routing-instances` root keyed by name; hierarchical nests
			// them the same way. namedInstances over the root itself
			// resolves both.
			for _, inst := range namedInstances([]*Node{top}) {
				if err := checkRoutingOptions(
					fmt.Sprintf("routing-instances %q routing-options ", inst.name),
					inst.node.FindChildren("routing-options")); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// validateGlobalInterfaceRoutesRibGroupStrict rejects the global
// main-to-instance import shape. The runtime rib-group path only supports
// per-instance connected-prefix imports into main; silently accepting this
// global selector can leave FBF traffic following the instance default route
// instead of being delivered to a directly connected destination.
func validateGlobalInterfaceRoutesRibGroupStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	selectors := make([]string, 0, 2)
	if group := cfg.RoutingOptions.InterfaceRoutesRibGroup; group != "" {
		selectors = append(selectors, fmt.Sprintf("inet %q", group))
	}
	if group := cfg.RoutingOptions.InterfaceRoutesRibGroupV6; group != "" {
		selectors = append(selectors, fmt.Sprintf("inet6 %q", group))
	}
	if len(selectors) == 0 {
		return nil
	}
	return fmt.Errorf(
		"global routing-options interface-routes rib-group %s is not implemented: "+
			"global connected-route imports into routing instances are not applied "+
			"to the kernel or userspace forwarding table; remove the selector or "+
			"configure the required routes explicitly",
		strings.Join(selectors, ", "))
}

// validatePerInstanceInterfaceRoutesRibGroupStrict rejects a selector whose
// rib-group name has no definition in routing-options. A dangling selector
// never enters the route-leak applier, so accepting it silently discards the
// operator's requested interface-route leak.
func validatePerInstanceInterfaceRoutesRibGroupStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	ribGroups := cfg.RoutingOptions.RibGroups
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" {
			continue
		}
		for _, selector := range []struct{ family, name string }{
			{"inet", ri.InterfaceRoutesRibGroup},
			{"inet6", ri.InterfaceRoutesRibGroupV6},
		} {
			if selector.name == "" {
				continue
			}
			if group, ok := ribGroups[selector.name]; ok && group != nil {
				continue
			}
			return fmt.Errorf(
				"routing-instance %q: interface-routes rib-group %s %q references undefined rib-group",
				ri.Name, selector.family, selector.name)
		}
	}
	return nil
}

// validateNextTableTargetReferencesStrict hard-rejects a static route whose
// `next-table <target>` names a routing-instance that is NOT defined in the
// config (a typo, a deleted instance, or an unparseable target). next-table
// implements inter-VRF route leaking: the applier (pkg/routing.nextTableManager
// Apply) resolves the target to a kernel table id via a map keyed by
// routing-instance NAME. An unresolvable target had `tableIDs[...] == !ok`,
// so the applier logged a `slog.Warn("next-table references unknown routing
// instance")` and SKIPPED the rule — the leak silently never happened, with no
// commit-time diagnostic. Traffic that the operator intended to leak into
// another VRF instead followed the ingress table's own default (often the WAN
// default route), a silent mis-forward.
//
// The gate resolves the target with the SAME parseNextTableInstance the
// compiler and applier use (strip the trailing .inet[6].N suffix → instance
// name), then requires that name to be a defined routing-instance. This keeps
// the commit-time gate and the runtime applier in lockstep on what resolves
// (the #2226 rib-group doctrine). The error names the RAW next-table token the
// operator typed (route.NextTableRaw, preserved before the suffix strip, #5693)
// so a "Comcst.inet.0" typo is quoted verbatim rather than as the stripped
// "Comcst".
//
// #15201 (A10-03): the suffix itself is also validated. parseNextTableInstance
// discarded ".inet[6].N" entirely, so `blue.inet6.0` on an IPv4 route,
// `blue.inet.2` (Junos inet.2 is the RPF table), and an IPv6 route to
// `blue.inet.0` all committed and leaked into blue's unicast table. The
// gate now requires a suffixed target to be exactly the unicast suffix of
// the route destination's family (".inet.0" / ".inet6.0" via FRRAddrFamily;
// a v6 destination under bare `static` stays in the inet list, so the list
// is not a family tag). A bare instance name (no
// ".inet" suffix) carries no family/index claim and is left to the
// definedness check, preserving the historically accepted shorthand.
//
// The GLOBAL inet.0 + inet6.0 static routes are validated for target
// DEFINEDNESS — those are exactly the routes daemon_apply feeds to
// ApplyNextTableRules (daemon_apply.go). A next-table authored UNDER a
// routing-instance is a different case (#5830): it is not programmed on the
// kernel/FRR plane AT ALL (daemon_apply passes only the global statics; the
// FRR renderer emits nothing for a NextTable route) yet the userspace FIB used
// to publish it as a live route — a split-brain that leaked traffic in the
// userspace dataplane with no kernel/FRR equivalent and, for an undefined
// target, bypassed the definedness gate above. So the second loop rejects ANY
// per-instance next-table as an unsupported forwarding disposition (defined or
// undefined target); the userspace snapshot no longer publishes it
// (pkg/dataplane/userspace/routes.go). Supporting per-instance next-table for
// real needs source-table-scoped (iif/fwmark) ip rules — a feature deferred
// alongside the rib-group VRF->VRF Phase-2 work, not a bug fix. Routes are
// walked inet.0 then inet6.0 in declaration order so the first-reported error
// is deterministic.
//
// Strict on commit / commit-check (hard reject so the typo is operator-
// visible); the call site downgrades this to a warning on the tolerant load /
// peer-sync paths (opts.lenientNextTableRefs) so an already-persisted or peer-
// synced config carrying a dangling next-table still BOOTS (#1960
// fail-closed-on-load class) — the applier's tableIDs !ok guard keeps it inert.
// Mirrors validateRibGroupImportRibReferencesStrict.
func validateNextTableTargetReferencesStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	definedInstance := make(map[string]bool, len(cfg.RoutingInstances))
	for _, ri := range cfg.RoutingInstances {
		if ri != nil && ri.Name != "" {
			definedInstance[ri.Name] = true
		}
	}
	routeSets := [][]*StaticRoute{
		cfg.RoutingOptions.StaticRoutes,
		cfg.RoutingOptions.Inet6StaticRoutes,
	}
	for _, routes := range routeSets {
		for _, sr := range routes {
			if sr == nil || sr.NextTable == "" {
				continue
			}
			raw := sr.NextTableRaw
			if raw == "" {
				raw = sr.NextTable
			}
			// #15201 (A10-03): the raw token's ".inet[6].N" suffix was
			// discarded by parseNextTableInstance, so a wrong-family or
			// nonzero-index target committed and leaked into the named
			// instance's unicast table. Validate it against the route
			// destination's family (FRRAddrFamily, the #9820 predicate —
			// a v6 destination under bare `static` legitimately stays in
			// the inet list, so the list is not a family tag) and require
			// index 0. A bare instance name carries no suffix claim and
			// stays accepted (internal consumers construct it). An
			// unparseable destination is left to the other gates.
			if fam := FRRAddrFamily(sr.Destination); fam != "" {
				if _, suffix, hasSuffix := parseNextTableSuffix(raw); hasSuffix {
					want := ".inet.0"
					familyName := "IPv4 (inet.0)"
					if fam == "v6" {
						want = ".inet6.0"
						familyName = "IPv6 (inet6.0)"
					}
					if suffix != want {
						return fmt.Errorf(
							"routing-options static route %q next-table %q has an "+
								"invalid table suffix %q: a %s route must use "+
								"next-table <instance>%s (only the unicast table "+
								"index 0 of the matching family is a forwarding "+
								"target); the suffix is otherwise discarded and "+
								"the route leaks into instance %q's unicast table",
							sr.Destination, raw, suffix, familyName, want, sr.NextTable)
					}
				}
			}
			if definedInstance[sr.NextTable] {
				continue
			}
			return fmt.Errorf(
				"routing-options static route %q next-table %q references an "+
					"undefined routing-instance %q; define `set routing-instances "+
					"%s instance-type ...` in the same commit or the next-table "+
					"leak is silently dropped at apply time and matching traffic "+
					"follows the ingress table's own routes",
				sr.Destination, raw, sr.NextTable, sr.NextTable)
		}
	}

	// #19587: validate per-instance next-table static routes with the same
	// suffix and target-definedness rules as global routes (allowing `inet.0` /
	// `inet6.0` as the default table target), then enforce commit-time cycle
	// detection across the combined global + per-instance next-table graph.
	for _, ri := range cfg.RoutingInstances {
		if ri == nil || ri.Name == "" {
			continue
		}
		for _, routes := range [][]*StaticRoute{ri.StaticRoutes, ri.Inet6StaticRoutes} {
			for _, sr := range routes {
				if sr == nil || sr.NextTable == "" {
					continue
				}
				raw := sr.NextTableRaw
				if raw == "" {
					raw = sr.NextTable
				}
				fam := FRRAddrFamily(sr.Destination)
				if fam != "" {
					if isDefaultNextTableTarget(raw, sr.NextTable, fam) {
						continue
					}
					if raw == "inet.0" || raw == "inet6.0" {
						want := "inet.0"
						familyName := "IPv4 (inet.0)"
						if fam == "v6" {
							want = "inet6.0"
							familyName = "IPv6 (inet6.0)"
						}
						return fmt.Errorf(
							"routing-instances %s static route %q next-table %q has an "+
								"invalid table family: a %s route targeting the default table "+
								"must use next-table %s",
							ri.Name, sr.Destination, raw, familyName, want)
					}
					if _, suffix, hasSuffix := parseNextTableSuffix(raw); hasSuffix {
						want := ".inet.0"
						familyName := "IPv4 (inet.0)"
						if fam == "v6" {
							want = ".inet6.0"
							familyName = "IPv6 (inet6.0)"
						}
						if suffix != want {
							return fmt.Errorf(
								"routing-instances %s static route %q next-table %q has an "+
									"invalid table suffix %q: a %s route must use "+
									"next-table <instance>%s (only the unicast table "+
									"index 0 of the matching family is a forwarding "+
									"target)",
								ri.Name, sr.Destination, raw, suffix, familyName, want)
						}
					}
				}
				if definedInstance[sr.NextTable] {
					continue
				}
				return fmt.Errorf(
					"routing-instances %s static route %q next-table %q references an "+
						"undefined routing-instance %q; define `set routing-instances "+
						"%s instance-type ...` in the same commit",
					ri.Name, sr.Destination, raw, sr.NextTable, sr.NextTable)
			}
		}
	}
	return validateNextTableCyclesStrict(cfg)
}

// staticRouteDispositionConflict names the mutually-exclusive dispositions a
// single compiled StaticRoute carries. A well-formed static route has exactly
// ONE of: forwarding next-hop(s), a next-table VRF leak, discard, or reject.
// Multiple next-hops for one destination are legitimate ECMP / qualified-
// next-hop (all the single "next-hop" disposition) and are NOT a conflict. The
// helper returns "" when at most one disposition is present, otherwise a
// human-readable `a + b`-style list of the ≥2 distinct dispositions found.
func staticRouteDispositionConflict(sr *StaticRoute) string {
	if sr == nil {
		return ""
	}
	var found []string
	if len(sr.NextHops) > 0 {
		found = append(found, "next-hop")
	}
	if sr.NextTable != "" {
		found = append(found, "next-table")
	}
	if sr.Discard {
		found = append(found, "discard")
	}
	if sr.Reject {
		found = append(found, "reject")
	}
	if len(found) < 2 {
		return ""
	}
	return strings.Join(found, " + ")
}

func staticRouteDestinationNames(sr *StaticRoute) string {
	if sr == nil {
		return `""`
	}
	destinationNames := fmt.Sprintf("%q", sr.Destination)
	for _, alias := range sr.destinationAliases {
		destinationNames += fmt.Sprintf(" (also authored as %q)", alias)
	}
	return destinationNames
}

// validateStaticRouteDispositionConflictStrict rejects ambiguous static-route
// merges before they can silently change forwarding. Besides mutually exclusive
// actions (next-hop, next-table, discard, reject), it checks compiler metadata
// for competing next-table targets and install/no-install disagreement.
//
// Same-spelling route blocks use Junos block semantics: they merge next-hops,
// latch discard/reject, keep NoInstall sticky, and apply the last explicit
// route preference. Distinct masked aliases and collections are folded later
// as independent sources; differing route preferences stamp unqualified
// next-hops into separate tiers. Competing next-table targets and
// install/no-install disagreement are retained as metadata and rejected on
// strict validation.
//
// Junos permits exactly one action per static route. Rejecting ambiguous
// dispositions at commit keeps the compiled route unambiguous and operator-
// visible; multiple next-hops for one destination remain legitimate ECMP.
// The call site downgrades strict errors to warnings on tolerant load/peer-sync
// paths so persisted configurations still boot with deterministic precedence.
// Global inet.0/inet6.0 collections are checked as one effective-table scope,
// then each routing-instance's collections together in RoutingInstances order.
// Merged aliases retain authored destination spellings for diagnostics.
func validateStaticRouteDispositionConflictStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	check := func(scope string, routeSets ...[]*StaticRoute) error {
		for _, routes := range routeSets {
			for _, sr := range routes {
				if sr == nil {
					continue
				}
				if len(sr.competingNextTableTargets) > 1 {
					targets := make([]string, len(sr.competingNextTableTargets))
					for i, target := range sr.competingNextTableTargets {
						targets[i] = fmt.Sprintf("%q", target)
					}
					return fmt.Errorf(
						"%s %s has competing next-table targets %s for one masked "+
							"destination prefix",
						scope, staticRouteDestinationNames(sr),
						strings.Join(targets, " and "))
				}
				if sr.noInstallConflict {
					return fmt.Errorf(
						"%s %s has conflicting install and no-install declarations "+
							"for one masked destination prefix",
						scope, staticRouteDestinationNames(sr))
				}

				conflict := staticRouteDispositionConflict(sr)
				if conflict == "" {
					continue
				}
				return fmt.Errorf(
					"%s %s defines contradictory dispositions (%s) for one "+
						"destination prefix; a static route may carry only ONE of "+
						"next-hop, next-table, discard, or reject (repeated "+
						"same-prefix `set` lines merge into a single route). Split "+
						"the destinations or keep one disposition — otherwise the "+
						"dataplane silently resolves the terminal/leak action and "+
						"ignores the forwarding next-hop",
					scope, staticRouteDestinationNames(sr), conflict)
			}
		}
		return nil
	}
	if err := check("routing-options static route",
		cfg.RoutingOptions.StaticRoutes, cfg.RoutingOptions.Inet6StaticRoutes); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instances %s static route", ri.Name)
		if err := check(scope, ri.StaticRoutes, ri.Inet6StaticRoutes); err != nil {
			return err
		}
	}
	return nil
}

// validateStaticNextHopFamilyStrict hard-rejects a static route whose
// destination and IP next-hop have different address families (#9820, #11421).
//
// IPv6-destination/IPv4-next-hop is not usable by FRR's `ipv6 route`
// grammar: an IPv4 literal cannot occupy the IPv6 gateway slot. Conversely,
// IPv4-destination/IPv6-next-hop is valid FRR/Linux RFC5549 syntax, but the
// userspace FIB parses IPv4 next-hops only for IPv4 routes. Accepting it would
// silently make the route `NoRoute` on the helper dataplane.
// Both directions share one family predicate across strict validation, helper
// exclusion and FRR rendering. It classifies mapped IPv6 consistently with the
// Rust address parser and does not mistake interface-only or non-IP operands
// for gateways.
//
// Strict commit rejects either opposite-family direction. The tolerant
// load/peer-sync path downgrades this to a warning (#1960), and the shared
// exclusion drops the entire static route from the helper snapshot and FRR;
// show surfaces annotate that same route as not installed. Rust independently
// refuses mismatched literals in hand-built or corrupt snapshots.
//
// Global inet.0 / inet6.0 are walked first, then each routing-instance's
// routes in RoutingInstances order, so the first-reported error is
// deterministic. Mirrors validateStaticRouteDispositionConflictStrict.
func validateStaticNextHopFamilyStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	check := func(scope string, routes []*StaticRoute) error {
		for _, sr := range routes {
			if reason := StaticRouteNextHopFamilyMismatchReason(sr); reason != "" {
				return fmt.Errorf("%s %q: %s", scope, sr.Destination, reason)
			}
		}
		return nil
	}
	if err := check("routing-options static route", cfg.RoutingOptions.StaticRoutes); err != nil {
		return err
	}
	if err := check("routing-options static route", cfg.RoutingOptions.Inet6StaticRoutes); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		scope := fmt.Sprintf("routing-instances %s static route", ri.Name)
		if err := check(scope, ri.StaticRoutes); err != nil {
			return err
		}
		if err := check(scope, ri.Inet6StaticRoutes); err != nil {
			return err
		}
	}
	return nil
}

// validateRouteFilterMatchTypesStrict gates route-filter match-types and
// operands that the FRR prefix-list backend cannot render losslessly (#2525,
// #12067, #12538):
//
//   - "through <prefix2>" has NO FRR equivalent. Junos "through" matches the
//     base prefix, prefix2, and only the prefixes on the direct radix-tree
//     path between them — not every prefix of intermediate length. FRR
//     prefix-lists express only length ranges (ge/le), so any rendering would
//     change the match set. Reject it loudly rather than silently degrade.
//
//   - "prefix-length-range /low-/high" maps to FRR "ge low le high", but only
//     when the bounds are well-formed. Reject a malformed, inverted, out-of-
//     family-range, or below-base range so the operator fixes it instead of
//     getting the pre-#2525 silent open-ended "le maxLen" fall-through.
//
//   - "upto" requires a parsed length. A missing or malformed value leaves
//     UptoLen at zero, which the renderer treats as the open-ended "le maxLen"
//     fallback; reject it at strict commit rather than widening the authored
//     prefix constraint.
//
//   - Any other match-type is unknown: a misspelling such as "orlongerr", an
//     uppercase "EXACT", an empty quoted "", or an unsupported Junos keyword
//     such as "address-mask". The renderer skips such an entry, so the term
//     silently matches nothing for that prefix (#12538). The schema walk
//     rejects it in flat, hierarchical, and compact spellings
//     (ValidateRouteFilterArgPositional,
//     validatePackedPolicyRouteFilterTailStrict12067), but a term-line tail
//     never reaches the schema walk, so this compiled check is the gate
//     there. "exact", "longer", and "orlonger" render directly.
//
// Strict on commit / commit-check. The compiler downgrades this to a warning on
// the tolerant load / peer-sync path (#1960), whose existing rendering behavior
// remains unchanged. Runs on the fully-compiled *Config.
func validateRouteFilterMatchTypesStrict(cfg *Config) error {
	if cfg == nil || cfg.PolicyOptions.PolicyStatements == nil {
		return nil
	}
	// Deterministic first-error: iterate policy-statements by sorted name.
	names := make([]string, 0, len(cfg.PolicyOptions.PolicyStatements))
	for name := range cfg.PolicyOptions.PolicyStatements {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ps := cfg.PolicyOptions.PolicyStatements[name]
		if ps == nil {
			continue
		}
		for _, term := range ps.Terms {
			if term == nil {
				continue
			}
			for _, rf := range term.RouteFilters {
				if rf == nil {
					continue
				}
				if rf.Prefix != strings.TrimSpace(rf.Prefix) {
					return fmt.Errorf(
						"policy-statement %q term %q route-filter prefix %q: not a valid CIDR: whitespace-padded prefix",
						name, term.Name, rf.Prefix)
				}
				if err := ValidateRouteFilterArgPositional(0, rf.Prefix); err != nil {
					return fmt.Errorf(
						"policy-statement %q term %q route-filter prefix %q: not a valid CIDR: %v",
						name, term.Name, rf.Prefix, err)
				}
				switch rf.MatchType {
				case "through":
					return fmt.Errorf(
						"policy-statement %q term %q route-filter %q through %q: the "+
							"`through` match-type is not supported by the FRR routing "+
							"backend — it matches a two-prefix containment path that has "+
							"no lossless prefix-list (ge/le) equivalent. Use "+
							"`prefix-length-range /<low>-/<high>`, `upto /<n>`, or "+
							"`orlonger` instead",
						name, term.Name, rf.Prefix, rf.ThroughPrefix)
				case "prefix-length-range":
					if err := validatePrefixLengthRange(rf); err != nil {
						return fmt.Errorf(
							"policy-statement %q term %q route-filter %q prefix-length-range: %v",
							name, term.Name, rf.Prefix, err)
					}
				case "upto":
					// #12067: a missing or malformed `upto` length parses to
					// UptoLen 0 and the renderer degrades to the open-ended
					// `le maxLen` — an orlonger-style fail-open widening of
					// the authored constraint. The schema gate rejects this
					// for flat/hierarchical/compact spellings, but the
					// term-line spelling (`term T from route-filter ...;`)
					// packs its tail onto the term node where the schema
					// walk never looks. Gate the compiled field so every
					// spelling is covered. UptoLen 0 is unambiguous here:
					// parseRouteFilterLen rejects /0 on purpose (#2102), so
					// 0 always means "no parseable length", never an
					// explicit length.
					if rf.UptoLen == 0 {
						if rf.UptoToken != "" {
							return fmt.Errorf(
								"policy-statement %q term %q route-filter %q `upto` has invalid or out-of-range prefix length %q",
								name, term.Name, rf.Prefix, rf.UptoToken)
						}
						return fmt.Errorf(
							"policy-statement %q term %q route-filter %q `upto` requires a prefix length such as /24",
							name, term.Name, rf.Prefix)
					}
				case "exact", "longer", "orlonger":
					// Handled directly by FRR prefix-list rendering.
				default:
					return fmt.Errorf(
						"policy-statement %q term %q route-filter %q: not a valid route-filter match-type %q (expected one of: exact, longer, orlonger, upto, prefix-length-range, through)",
						name, term.Name, rf.Prefix, rf.MatchType)
				}
			}
		}
	}
	return nil
}

// failClosedInheritedInvalidRouteFilters12687 quarantines malformed route
// filters inherited through apply-groups on tolerant load/sync. Strict commits
// already reject these forms; without this, the tolerant warning path can
// publish an inherited `upto` as an open-ended match.
func failClosedInheritedInvalidRouteFilters12687(cfg *Config) {
	if cfg == nil {
		return
	}
	for _, policy := range cfg.PolicyOptions.PolicyStatements {
		if policy == nil {
			continue
		}
		for _, term := range policy.Terms {
			if term == nil {
				continue
			}
			for _, rf := range term.RouteFilters {
				if rf == nil || !rf.inherited {
					continue
				}
				// The quarantine narrows `through` to a malformed
				// operand only: a valid through is unrenderable but
				// historically tolerated (#12687), and RouteFilter-
				// EntrySkipped flags every through — so test the
				// operand here and the shared predicate otherwise.
				invalid := false
				if rf.MatchType == "through" {
					_, err := parseCIDRStrict(rf.ThroughPrefix, "10.0.0.0/24")
					invalid = err != nil
				} else {
					invalid = RouteFilterEntrySkipped(rf)
				}
				if invalid {
					term.NextPolicy = false
					term.Action = "reject"
					break
				}
			}
		}
	}
}

// RouteFilterEntrySkipped reports whether the FRR renderer would skip rf
// as INVALID: a malformed prefix, an unknown or `through` match-type, a
// malformed / out-of-range / at-or-below-base prefix-length-range, or an
// invalid upto. It is the single source of truth for "this entry's match
// set is unknowable", shared by the tolerant quarantine above and the
// FRR route-filter term rule (#14137) so the two cannot drift. A
// max-length `longer` is NOT skipped: that entry is valid with an
// honestly empty match set, so no consumer may broaden it to deny-all.
func RouteFilterEntrySkipped(rf *RouteFilter) bool {
	if rf == nil {
		return true
	}
	if _, _, err := net.ParseCIDR(rf.Prefix); err != nil {
		return true
	}
	switch rf.MatchType {
	case "exact", "orlonger", "longer":
		return false
	case "upto":
		// Mirror renderRouteFilterEntry's upto arm: UptoLen==0 with
		// plen<maxLen degrades to the open-ended `le maxLen`, but the
		// strict gate rejects it as unparseable (#12067) — unknowable,
		// not empty. An explicit length below the base or above the
		// family max is likewise invalid; the boundary equal cases
		// render an exact-equivalent bare permit and stay valid.
		parts := strings.SplitN(rf.Prefix, "/", 2)
		if len(parts) != 2 {
			return true
		}
		plen, err := strconv.Atoi(parts[1])
		if err != nil {
			return true
		}
		maxLen := 32
		if strings.Contains(rf.Prefix, ":") {
			maxLen = 128
		}
		if rf.UptoLen <= 0 {
			// Renderable only on a max-length base, where the
			// renderer emits the bare exact prefix; below max it
			// degrades to the open-ended `le maxLen`, which the
			// strict gate rejects as unparseable (#12067).
			return plen < maxLen
		}
		if plen >= maxLen {
			// Any explicit length on a max-length base renders the
			// bare exact prefix (#2102) — valid, not skipped.
			return false
		}
		return rf.UptoLen < plen || rf.UptoLen > maxLen
	case "prefix-length-range":
		return validatePrefixLengthRange(rf) != nil
	case "through":
		// FRR has no lossless equivalent regardless of whether the
		// through operand parses (#2525); the match set is unknowable.
		return true
	default:
		return true
	}
}

// validatePrefixLengthRange enforces the semantic constraints on a
// prefix-length-range route-filter (#2525): both bounds parsed (non-zero), the
// per-family max not exceeded, low<=high, and low at least the base prefix
// length (Junos requires the range to be no less specific than the base).
func validatePrefixLengthRange(rf *RouteFilter) error {
	maxLen := 32
	if strings.Contains(rf.Prefix, ":") {
		maxLen = 128
	}
	if rf.RangeLow == 0 || rf.RangeHigh == 0 {
		return fmt.Errorf(
			"malformed range (expected /<low>-/<high> with both lengths in 1..%d, e.g. /16-/24)",
			maxLen)
	}
	if rf.RangeLow > maxLen || rf.RangeHigh > maxLen {
		return fmt.Errorf(
			"range /%d-/%d exceeds the address-family maximum /%d",
			rf.RangeLow, rf.RangeHigh, maxLen)
	}
	if rf.RangeLow > rf.RangeHigh {
		return fmt.Errorf(
			"inverted range /%d-/%d (low must be <= high)",
			rf.RangeLow, rf.RangeHigh)
	}
	// The base prefix length floors the range: the range low bound must be
	// STRICTLY more specific than the base prefix. Junos requires this, and FRR
	// rejects a prefix-list whose `ge` value is not strictly greater than the
	// prefix length ("len < ge-value"). Accepting RangeLow == baseLen would emit
	// `ge baseLen le high` → FRR rejects the line → frr-reload exits non-zero on
	// the whole managed batch → FRR brick (#1880-class). The renderer carries
	// the same guard for the lenient (downgraded-to-warning) path.
	if _, ipnet, err := net.ParseCIDR(rf.Prefix); err == nil {
		baseLen, _ := ipnet.Mask.Size()
		if rf.RangeLow <= baseLen {
			return fmt.Errorf(
				"range low /%d must be more specific than the base prefix /%d "+
					"(low > base; FRR rejects a ge value not strictly greater "+
					"than the prefix length)",
				rf.RangeLow, baseLen)
		}
	}
	return nil
}

// ReservedRedistSuffix is the route-map name suffix xpf reserves for
// source-protocol-specific redistribute maps and QNH-integrated static maps.
// FRR keys route-maps by NAME in one global namespace, so an operator policy-
// statement ending in this suffix could collide with a generated map and merge
// its sequences, changing routing policy (#12065). The renderer and strict
// validator share this exact string so generated names and the reservation
// cannot drift.
const ReservedRedistSuffix = "-xpf-redist"

// validatePolicyReservedRedistNameStrict hard-rejects an operator
// policy-statement whose name ends in ReservedRedistSuffix. The suffix is owned
// by generated redistribute route-maps; an operator name in that namespace
// could collide in FRR's global name-keyed route-map table and silently alter
// policy. Reserving the suffix at commit makes generated-map names unavailable
// to operator policy statements.
//
// Strict on commit / commit-check (hard reject so the reserved name is
// operator-visible); lenient on load / peer-sync (warn so an already-persisted
// or peer-synced config an older binary accepted still boots — #1960
// fail-closed-on-load class). The render-side `redistProtocolMapCollision` and
// QNH collision guards fail the managed-section apply CLOSED on the tolerant
// path if a generated name still collides. Runs on the fully-compiled *Config
// so the policy-statement map is populated regardless of authoring order.
// Mirrors validateRoutingExportReferencesStrict.
func validatePolicyReservedRedistNameStrict(cfg *Config) error {
	if cfg == nil || cfg.PolicyOptions.PolicyStatements == nil {
		return nil
	}
	// Deterministic first-error: iterate policy-statement names in sorted order.
	names := make([]string, 0, len(cfg.PolicyOptions.PolicyStatements))
	for name := range cfg.PolicyOptions.PolicyStatements {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if strings.HasSuffix(name, ReservedRedistSuffix) {
			return fmt.Errorf(
				"policy-statement %q ends in reserved %q suffix; xpf owns that suffix "+
					"for generated redistribute route-map names (#12065), and an "+
					"operator name in that namespace can collide with a generated "+
					"map in FRR's global route-map object — rename the policy-statement "+
					"off the reserved suffix",
				name, ReservedRedistSuffix)
		}
	}
	return nil
}

// ReservedChainSuffix is the route-map name suffix xpf RESERVES for the composed
// BGP policy-chain route-maps the FRR renderer derives for an ordered
// import/export policy list of length >= 2 (composedChainName in pkg/frr joins
// the member policy names and appends this suffix). FRR keys route-maps by NAME
// in a single GLOBAL namespace, so an operator policy-statement whose name ends
// in this suffix would collide with a generated composed route-map in that
// shared object and FRR would MERGE the two same-named definitions, silently
// altering the operator's BGP filtering (#5277/#5442). The composed-name
// derivation (pkg/frr) and the strict validator below MUST agree on this exact
// string; pkg/frr re-exports this constant (frr.ReservedChainSuffix =
// config.ReservedChainSuffix) so the two never drift.
const ReservedChainSuffix = "-xpf-chain"

// ReservedOrPrefix16868 is the prefix xpf reserves for generated
// cross-chain OR redistribute route-maps (#16868): readable OR
// names start with a length-prefixed structural encoding and hash
// names start with this literal prefix. An operator policy named
// to spell a generated OR name (e.g. an ordered chain
// [xpf-or-<digest>-xpf or] reproducing the hash form) would merge
// with it in FRR's global namespace, so the prefix namespace is
// reserved exactly like the suffixes above. Policy names carrying
// the structural separators of the readable form (leading digit,
// ":" ";" ",") cannot be admitted either; the validator below
// covers the spellable shapes (prefix + marker infix).
const ReservedOrPrefix16868 = "xpf-or-"

// ReservedOrMarker16868 is the infix every OR name carries.
const ReservedOrMarker16868 = "-xpf-or"

// validatePolicyReservedOrNameStrict16868 hard-rejects operator
// policy-statements that can spell a generated OR route-map name:
// names starting with ReservedOrPrefix16868, or containing the
// ReservedOrMarker16868 infix (an ordered chain [A or] can join
// into "<A>-xpf-or..."). Mirrors validatePolicyReservedChainNameStrict.
func validatePolicyReservedOrNameStrict16868(cfg *Config) error {
	if cfg == nil || cfg.PolicyOptions.PolicyStatements == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.PolicyOptions.PolicyStatements))
	for name := range cfg.PolicyOptions.PolicyStatements {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if strings.HasPrefix(name, ReservedOrPrefix16868) || strings.Contains(name, ReservedOrMarker16868) {
			return fmt.Errorf(
				"policy-statement %q intrudes on the reserved %q/%q namespace; xpf owns it "+
					"for generated cross-chain OR redistribute route-maps (#16868), and an "+
					"operator name there can spell a generated map in FRR's global route-map "+
					"object — rename the policy-statement out of that namespace",
				name, ReservedOrPrefix16868, ReservedOrMarker16868)
		}
	}
	// Joined-name check: markers can also form ACROSS member
	// boundaries of an ordered chain ([xpf or-... or] joins to
	// xpf-or-...-xpf-or...). Judge every authored BGP/OSPF/RIP/
	// IS-IS export chain's joined composed-name core against the
	// same namespace, not just individual member names.
	for _, joined := range composedChainCores16868(cfg) {
		if strings.HasPrefix(joined, ReservedOrPrefix16868) || strings.Contains(joined, ReservedOrMarker16868) {
			return fmt.Errorf(
				"export chain composing to %q intrudes on the reserved %q/%q namespace; xpf owns it "+
					"for generated cross-chain OR redistribute route-maps (#16868) — rename a member "+
					"policy-statement so the joined chain name leaves that namespace",
				joined, ReservedOrPrefix16868, ReservedOrMarker16868)
		}
	}
	return nil
}

// composedChainCores16868 returns the joined (hyphen-joined,
// suffix-free) cores of every ordered export chain of length >= 2
// in the compiled config — the names an ordered composition would
// spell before its reserved suffixes attach.
func composedChainCores16868(cfg *Config) []string {
	var out []string
	add := func(chain []string) {
		var def []string
		for _, n := range chain {
			if _, ok := cfg.PolicyOptions.PolicyStatements[n]; ok {
				def = append(def, n)
			}
		}
		if len(def) >= 2 {
			out = append(out, strings.Join(def, "-"))
		}
	}
	{
		if cfg.Protocols.BGP != nil {
			add(cfg.Protocols.BGP.Export)
			for _, n := range cfg.Protocols.BGP.Neighbors {
				if n != nil {
					add(n.Export)
				}
			}
		}
		if cfg.Protocols.OSPF != nil {
			add(cfg.Protocols.OSPF.Export)
		}
		if cfg.Protocols.OSPFv3 != nil {
			add(cfg.Protocols.OSPFv3.Export)
		}
		if cfg.Protocols.RIP != nil {
			add(cfg.Protocols.RIP.Redistribute)
		}
		if cfg.Protocols.ISIS != nil {
			add(cfg.Protocols.ISIS.Export)
		}
	}
	for _, inst := range cfg.RoutingInstances {
		if inst == nil {
			continue
		}
		if inst.BGP != nil {
			add(inst.BGP.Export)
			for _, n := range inst.BGP.Neighbors {
				if n != nil {
					add(n.Export)
				}
			}
		}
		if inst.OSPF != nil {
			add(inst.OSPF.Export)
		}
		if inst.OSPFv3 != nil {
			add(inst.OSPFv3.Export)
		}
		if inst.RIP != nil {
			add(inst.RIP.Redistribute)
		}
		if inst.ISIS != nil {
			add(inst.ISIS.Export)
		}
	}
	return out
}

// validatePolicyReservedChainNameStrict hard-rejects an operator
// policy-statement whose name ends in the reserved ReservedChainSuffix. That
// suffix is owned by the FRR renderer's generated composed BGP policy-chain
// route-maps (#5277): an ordered import/export chain of length >= 2 is joined
// and suffixed with ReservedChainSuffix (composedChainName in pkg/frr). An
// operator name in that suffix namespace can collide with a generated composed
// route-map in FRR's global name-keyed route-map object; FRR MERGES two
// same-named route-map definitions, silently altering the operator's BGP
// filtering (#5442). Reserving the suffix at commit makes the composed-name
// namespace injective against operator policy-statements BY CONSTRUCTION — no
// legal config can name a policy-statement into the generated slot.
//
// Strict on commit / commit-check (hard reject so the reserved name is
// operator-visible); lenient on load / peer-sync (warn so an already-persisted
// or peer-synced config an older binary accepted still boots — #1960
// fail-closed-on-load class). The render-side defense-in-depth
// (bgpComposedChainCollision in pkg/frr) fails the whole managed-section apply
// CLOSED on the tolerant path, so a leniently-loaded collision cannot leak. Runs
// on the fully-compiled *Config so the policy-statement map is populated
// regardless of authoring order. Mirrors validatePolicyReservedRedistNameStrict.
func validatePolicyReservedChainNameStrict(cfg *Config) error {
	if cfg == nil || cfg.PolicyOptions.PolicyStatements == nil {
		return nil
	}
	// Deterministic first-error: iterate policy-statement names in sorted order.
	names := make([]string, 0, len(cfg.PolicyOptions.PolicyStatements))
	for name := range cfg.PolicyOptions.PolicyStatements {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if strings.HasSuffix(name, ReservedChainSuffix) {
			return fmt.Errorf(
				"policy-statement %q ends in the reserved %q suffix; xpf owns "+
					"that suffix for generated composed BGP policy-chain "+
					"route-maps (#5277/#5442) and an operator name in that "+
					"namespace can collide with a generated composed route-map "+
					"in FRR's global route-map object, which FRR would merge — "+
					"silently altering BGP route filtering — rename the "+
					"policy-statement off the reserved suffix",
				name, ReservedChainSuffix)
		}
	}
	return nil
}

// Reserved generated route-map names (#16871). pkg/frr generates the
// fixed route-maps named by ReservedGeneratedRouteMaps16871 below into
// FRR's global name-keyed namespace — currently:
//
//   - EmptiedChainDenyName — the #7625 bounded deny an emptied chain attaches;
//   - BGPDefaultExportName — the #15157 Junos default export.
//
// Both end in ReservedChainSuffix, so validatePolicyReservedChainNameStrict
// already forbids an operator policy-statement from being NAMED either. What
// that suffix gate cannot see is a COMPOSED chain: several legally named
// policies join with "-" + ReservedChainSuffix, and
// composedChainName(["xpf","default-export"]) is byte-identical to
// BGPDefaultExportName exactly as (["xpf","emptied","chain"]) is to
// EmptiedChainDenyName. FRR merges the composed map with the generated map,
// corrupting both filters with a clean commit and a clean apply.
//
// ReservedGeneratedRouteMaps16871 is the single enumeration of these names:
// pkg/frr imports pkg/config (never the reverse), so the render-side
// constants there alias these values and its registry is DERIVED from this
// list (see reservedMeta16871 in pkg/frr) instead of re-enumerating it.
// Adding a future fixed generated name means one new constant + one entry
// here; the frr derivation then picks it up structurally.
const (
	EmptiedChainDenyName = "xpf-emptied-chain" + ReservedChainSuffix
	BGPDefaultExportName = "xpf-default-export" + ReservedChainSuffix
)

// ReservedGeneratedRouteMaps16871 is the single enumeration of the fixed
// generated route-map names a composed BGP chain must never derive.
// Consulted by validateBGPComposedChainReservedNameStrict below; pkg/frr
// derives its render-side registry from this same list.
var ReservedGeneratedRouteMaps16871 = []string{
	EmptiedChainDenyName,
	BGPDefaultExportName,
}

// validateBGPComposedChainReservedNameStrict hard-rejects a referenced BGP
// import/export chain (length >= 2, resolved exactly as the renderer resolves
// it via bgpComposedChains) whose composed name IS one of the reserved
// generated route-maps. The members are individually legal — neither ends in
// the reserved suffix — so the suffix gate above passes them; only their
// JOIN is reserved. Strict on commit / commit-check; the call site downgrades
// to a warning on the tolerant load / peer-sync path (#1960), where
// pkg/frr's bgpComposedChainCollision fails the apply CLOSED instead.
func validateBGPComposedChainReservedNameStrict(cfg *Config) error {
	if cfg == nil || len(cfg.PolicyOptions.PolicyStatements) == 0 {
		return nil
	}
	pss := cfg.PolicyOptions.PolicyStatements
	chains := make(map[string][]string)
	bgpComposedChains(cfg.Protocols.BGP, pss, chains)
	for _, ri := range cfg.RoutingInstances {
		if ri != nil {
			bgpComposedChains(ri.BGP, pss, chains)
		}
	}
	if len(chains) == 0 {
		return nil
	}
	reserved := make(map[string]bool, len(ReservedGeneratedRouteMaps16871))
	for _, name := range ReservedGeneratedRouteMaps16871 {
		reserved[name] = true
	}
	names := make([]string, 0, len(chains))
	for name := range chains {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !reserved[name] {
			continue
		}
		return fmt.Errorf(
			"BGP policy chain [ %s ] composes into the reserved generated "+
				"route-map %q; xpf owns that exact name for a generated map "+
				"(#16871) and FRR merges same-named route-maps in its global "+
				"namespace, which would fuse the chain with the generated map "+
				"and corrupt both filters — rename a chain member",
			strings.Join(chains[name], " "), name)
	}
	return nil
}

// ReservedRIPGatePrefix is the prefix-list name prefix xpf
// RESERVES for the generated RIP per-interface distribute-list
// gates (#16866 gate5 R1): pkg/frr names them
// `xpf-rip-<instance>-grp-<chain>[-v6]` in FRR's flat
// prefix-list namespace. An operator prefix-list in that
// namespace merges with a generated gate in one FRR object —
// surviving foreign permits leak outside the export policy and
// a deny-all gate overwrites an unrelated policy's entries.
// The renderer and this validator share the exact string.
const ReservedRIPGatePrefix = "xpf-rip-"

// validatePrefixListReservedRIPGateStrict hard-rejects an
// operator prefix-list whose name intrudes on
// ReservedRIPGatePrefix. Strict on commit / commit-check;
// lenient warns on load / peer-sync (#1960) and the pkg/frr
// apply guard (ripGateNameCollision16866) fails the
// managed-section apply closed. Mirrors
// validatePolicyReservedRedistNameStrict.
func validatePrefixListReservedRIPGateStrict(cfg *Config) error {
	if cfg == nil || cfg.PolicyOptions.PrefixLists == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.PolicyOptions.PrefixLists))
	for name := range cfg.PolicyOptions.PrefixLists {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if strings.HasPrefix(name, ReservedRIPGatePrefix) {
			return fmt.Errorf(
				"prefix-list %q uses the reserved %q namespace xpf reserves for "+
					"generated RIP distribute-list gates (#16866); FRR merges "+
					"same-named prefix-lists, so an operator name in this namespace "+
					"could merge with a generated gate and silently alter RIP "+
					"advertisement — rename the prefix-list off the reserved prefix",
				name, ReservedRIPGatePrefix)
		}
	}
	return nil
}

// validatePolicyCommunityRegexStrict hard-rejects a `policy-options community`
// member that xpf cannot render into a loadable frr.conf line — the sibling of
// validatePolicyASPathRegexStrict that #6686 never got (#8449).
//
// A member carrying a regex metacharacter renders into an FRR `expanded`
// community-list, where FRR runs it through regcomp. One that does not compile
// is a CMD_WARNING_CONFIG_FAILED, and a single such failure exits the whole
// vtysh add-batch non-zero — failing the ENTIRE frr-reload, not just this list,
// and leaving every dynamic routing change stale.
//
// Note which malformed members reached this gate before it existed and which
// did not: `65000:(`, `65000:a{3,1}` and `65000:\` are rejected by the LEXER as
// `unexpected character`, an accident of tokenization rather than a gate, while
// `65000:[` and `*65000` committed clean and were rendered verbatim. That
// partial coverage is why the hole was easy to miss — a spot check of malformed
// members mostly returns "rejected".
//
// Pairs with the render-side belt in pkg/frr (generatePolicyOptions), which
// shares ValidCommunityMember so the two cannot drift.
func validatePolicyCommunityRegexStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	// Sort for a deterministic first-error message (map order is random).
	names := make([]string, 0, len(cfg.PolicyOptions.Communities))
	for name := range cfg.PolicyOptions.Communities {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		cd := cfg.PolicyOptions.Communities[name]
		if cd == nil {
			continue
		}
		for _, member := range cd.Members {
			if err := ValidCommunityMember(member); err != nil {
				return fmt.Errorf("policy-options community %s members %q: %v — xpf "+
					"renders `bgp community-list <standard|expanded> %s permit %s`, which "+
					"frr-reload rejects, failing the entire FRR config load; "+
					"write the member as a QUOTED value if it is meant as a "+
					"literal, e.g. `set policy-options community %s members "+
					"\"65000:100\"`",
					name, member, err, name, member, name)
			}
			// #16776: a member whose "| " space is a pattern atom
			// cannot be rendered pipe-safe without changing meaning.
			if err := ValidCommunityMemberPipe16776(member); err != nil {
				return fmt.Errorf("policy-options community %s members %q: %v", name, member, err)
			}
		}
	}
	return nil
}

// validateBGPNeighborDescriptionPipeStrict16776 hard-rejects a BGP
// neighbor description carrying "| " (#16776). The description is a
// literal rest-of-line operand with no regex grouping, so the pipe
// hook would refuse the whole `neighbor ... description` line while
// frr-reload.py exits 0. Strict on commit; the tolerant path warns
// (lenientBGPNeighborDescriptionPipe16776) and the render belt omits
// the description line.
func validateBGPNeighborDescriptionPipeStrict16776(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	checkBGP := func(scope string, bgp *BGPConfig) error {
		if bgp == nil || bgp.Disable {
			return nil
		}
		neighbors := append([]*BGPNeighbor(nil), bgp.Neighbors...)
		sort.SliceStable(neighbors, func(i, j int) bool {
			return neighbors[i].Address < neighbors[j].Address
		})
		for _, n := range neighbors {
			if n == nil || n.Disable || n.Description == "" {
				continue
			}
			if !FRRDescriptionPipeSafe16776(n.Description) {
				detail := fmt.Sprintf("%sprotocols bgp neighbor %q description %q", scope, n.Address, n.Description)
				if n.GroupName != "" {
					detail = fmt.Sprintf("%sprotocols bgp group %s neighbor %q description %q", scope, n.GroupName, n.Address, n.Description)
				}
				return fmt.Errorf("%s: contains \"| \" — FRR's vty pipe hook refuses the "+
					"rendered `neighbor %s description ...` line with \"%% Unknown action\" "+
					"while frr-reload.py exits 0, so the description would silently never "+
					"install (#16776); remove the \"| \" (write \"|\" without the space, "+
					"or reword the description)", detail, n.Address)
			}
		}
		return nil
	}
	if err := checkBGP("", cfg.Protocols.BGP); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		if err := checkBGP(fmt.Sprintf("routing-instance %s ", ri.Name), ri.BGP); err != nil {
			return err
		}
	}
	return nil
}

// validateFRRNameAliasCollisionStrict hard-rejects a policy-options
// config in which two distinct operator names in the same FRR object
// class render to the SAME final FRR name (#16867). The renderer's
// frrName is deliberately lossy: it aliases whitespace/control-bearing
// names and single-token names over FRR's 128-byte YANG list-name bound
// to "<fragment>-xpfesc-<hash>". A literal alias A = alias(L) therefore
// renders byte-identically to its raw source L; FRR keys each object
// class by name and MERGES same-named objects, so the pair would
// silently fuse two distinct policies. The per-name half is closed at
// the leaf: ValidateFRRObjectName rejects any name carrying the
// reserved alias marker, so a literal alias can never be authored.
// This gate is the pair-level backstop over the fully-compiled
// *Config (authoring order cannot hide a pair), evaluating each class
// with the SAME frrName function the renderer uses. Strict on commit /
// commit-check; lenient on load / peer-sync (warn — #1960; the
// render-side frrNameAliasCollision fails the apply CLOSED). Mirrors
// validatePolicyReservedChainNameStrict.
func validateFRRNameAliasCollisionStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	po := cfg.PolicyOptions
	classes := []struct {
		kind  string
		names []string
	}{
		{"prefix-list", sortedPolicyNames16867(po.PrefixLists)},
		{"community", sortedPolicyNames16867(po.Communities)},
		{"as-path", sortedPolicyNames16867(po.ASPaths)},
		{"policy-statement", sortedPolicyNames16867(po.PolicyStatements)},
	}
	for _, class := range classes {
		seen := make(map[string]string, len(class.names))
		for _, name := range class.names {
			final := frrNameAlias16867(name)
			if prev, ok := seen[final]; ok && prev != name {
				return fmt.Errorf(
					"%s names %q and %q render as the same FRR name %q; "+
						"FRR merges same-named objects and would silently fuse "+
						"two distinct policies (#16867) — rename one of them",
					class.kind, prev, name, final)
			}
			seen[final] = name
		}
	}
	return nil
}

// sortedPolicyNames16867 returns the keys of a PolicyOptions name map in
// sorted order (deterministic first-error reporting).
func sortedPolicyNames16867[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// FRRNameAlias16867ForTest exposes frrNameAlias16867 to the pkg/frr
// parity test (TestFRRNameAliasParity16867). Test seam only; production
// callers use validateFRRNameAliasCollisionStrict.
func FRRNameAlias16867ForTest(name string) string { return frrNameAlias16867(name) }

// frrNameAlias16867 mirrors pkg/frr's frrName EXACTLY: a single-token name
// within FRRNameMaxLen renders unchanged; anything else renders as the
// sanitized fragment plus "-xpfesc-" plus 8 hex chars of the SHA-256 of
// the FULL raw name (fragment truncated so the alias stays within
// FRRNameMaxLen). pkg/config cannot import pkg/frr (the renderer imports
// config), so the derivation is duplicated here and pinned to the
// renderer by TestFRRNameAliasParity16867 in pkg/frr, which asserts both
// implementations agree on every fixture name.
func frrNameAlias16867(name string) string {
	if FRRSingleToken(name) && len(name) <= FRRNameMaxLen {
		return name
	}
	frag := sanitizeFRRIdent16867(name)
	if max := FRRNameMaxLen - len(FRRNameEscapeMarker) - 8; len(frag) > max {
		frag = frag[:max]
	}
	sum := sha256.Sum256([]byte(name))
	return frag + FRRNameEscapeMarker + hex.EncodeToString(sum[:4])
}

// sanitizeFRRIdent16867 mirrors pkg/frr's sanitizeFRRIdent: every rune
// outside [A-Za-z0-9_] becomes '_', so the output is pure ASCII and a
// later byte-length truncation can never split a multi-byte rune.
func sanitizeFRRIdent16867(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// validatePolicyASPathRegexStrict hard-rejects a `policy-options as-path
// <name>` whose Junos regular expression cannot be translated to FRR —
// an EMPTY regex, a malformed one, or one outside the Junos AS-path
// grammar (#6686, #15007) — or whose tokens were authored inside an
// UNQUOTED `[ ... ]` list, which the lexer strips as list sugar so the
// compiled pattern differs from the written one (#9881).
//
// xpf renders one `bgp as-path access-list <name> permit <regex>` line per
// definition (pkg/frr/policy_render.go), carrying the TRANSLATED pattern
// (TranslateJunosASPathRegex): Junos matches whole AS numbers under an
// implicit ^...$ anchor, FRR matches an unanchored character regex, so a
// verbatim render loads fine yet matches the wrong paths (#15007). An
// untranslatable pattern must never reach that line: the renderer omits
// it, and this gate rejects it at commit so the operator learns why
// instead of silently losing the filter. An absent regex would also be
// an incomplete FRR command, and any malformed rendered line is a
// CMD_WARNING_CONFIG_FAILED that fails the ENTIRE frr-reload.
//
// An unquoted leading bracket was reachable silently: `set
// policy-options as-path AP1 [0-9]+` lexes `[`/`]` as list sugar and joins
// the surviving tokens to `0-9 +`. The signal is bracket PROVENANCE
// (ASPathDef.RegexUnquotedBracket), checked first, never the regex text:
// the mangled form can be byte-identical to authored text, and faithful
// reconstruction is impossible post-lex, so this rejects with a
// quote-the-regex diagnostic instead of guessing.
//
// On the tolerant load / peer-sync paths the call site downgrades this to
// a warning (opts.lenientPolicyASPathRegex) so an already-persisted or
// peer-synced config still boots (#1960 fail-closed-on-load class);
// pkg/frr's translation belt then keeps the unrenderable definition
// out of frr.conf on that path, so the reload survives. Commit /
// commit-check stay strict. Runs on the fully-compiled *Config so the
// as-path map is populated regardless of authoring order. Mirrors
// validatePolicyCommunityReferencesStrict.
func validatePolicyASPathRegexStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	// Sort for a deterministic first-error message (the typed-config map
	// iteration order is otherwise random).
	names := make([]string, 0, len(cfg.PolicyOptions.ASPaths))
	for name := range cfg.PolicyOptions.ASPaths {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		ap := cfg.PolicyOptions.ASPaths[name]
		if ap == nil {
			continue
		}
		// #9881, checked FIRST: the mangled join is valid POSIX (and loads
		// fine in FRR), so the validity check below cannot see it — and its
		// "frr-reload rejects" message would be factually wrong here. The
		// compiled pattern differs from the authored text; quote the regex
		// (or drop the brackets if they were grouping, not pattern text).
		// The diagnostic never reconstructs the authored spelling — `[0-9]+`
		// and `[0-9] +` are indistinguishable post-lex — the example is an
		// example, not a guess.
		if ap.RegexUnquotedBracket {
			return fmt.Errorf("policy-options as-path %s: compiled regular expression "+
				"%q came from an UNQUOTED '[' — the lexer strips brackets as list "+
				"sugar, so the committed pattern differs from the text written "+
				"(e.g. `[123-125]` becomes `123-125` only when quoted; unquoted "+
				"it joins differently); write the regular expression "+
				"as a QUOTED value, e.g. `set policy-options as-path %s \"[123-125]\"`, "+
				"or drop the brackets if they were grouping rather than pattern text",
				name, ap.Regex, name)
		}
		if err := ValidJunosASPathRegex(ap.Regex); err != nil {
			return fmt.Errorf("policy-options as-path %s: %v — Junos AS-path "+
				"regular expressions match whole AS numbers with an implicit "+
				"^...$ anchor (\".\" is one AS number, \"()\" is the null path); "+
				"xpf translates the pattern to FRR at render and cannot do so "+
				"for this one, so it would be omitted from frr.conf and its "+
				"terms would not fire as written; write the pattern in Junos "+
				"AS-path syntax, e.g. `set policy-options as-path %s \".* 65000 .*\"` "+
				"(character classes inside an AS number, e.g. \"65[0-9]+\", have "+
				"no Junos AS-path meaning — use a range like \"65000-65999\")",
				name, err, name)
		}
	}
	return nil
}

// validateBGPDuplicateNeighborStrict hard-rejects one BGP neighbor address
// appearing in TWO DIFFERENT `protocols bgp group` blocks within a single BGP
// instance (#9007).
//
// Junos rejects this at commit; xpf accepted it with zero warnings. The typed
// config keeps a *BGPNeighbor per authored (group, neighbor) pair, and
// pkg/frr/protocols_render.go builds its `validNeighbors` set by filtering
// only on PeerAS and address shape -- there is no dedup on Address. Every
// downstream loop (the neighbor declaration, the address-family activation,
// and the BFD peer accumulator) then iterates that slice PER ENTRY, so the
// address renders once per group: two `remote-as`, two `timers`, two
// `password` lines and two `bfd` peer blocks for one peer.
//
// The password line is the sharp edge. The other divergences are
// misconfigurations an operator can eventually observe; the authentication
// key is not. One of two secrets is selected by render order, silently, while
// `show` keeps reporting both groups exactly as authored -- so the operator's
// view and FRR's behaviour disagree with nothing in the product signalling
// that they do.
//
// DIFFERENT groups is the whole condition, and the narrowness is load-bearing.
// The compiler emits one *BGPNeighbor PER AST NODE, and a single authored
// neighbor can occupy several nodes: `set protocols bgp group G neighbor X`
// followed by `set protocols bgp group G neighbor X import PS` -- ordinary
// flat-set authoring, and the shape the slot-escape fixtures use -- yields TWO
// entries for one peer, both in group G, one carrying the import policy. Those
// are not an operator error and must not be rejected: they render redundantly
// (a repeated `remote-as` line, which FRR accepts) but CORRECTLY, because the
// second entry is what carries `activate` and the route-map. A gate keyed on
// the address alone would blame the operator for a compiler artifact, and a
// render-side first-wins dedup would silently DROP the policy-bearing entry.
// Tracked separately; this gate deliberately says nothing about it.
//
// Scope: the check partitions by BGP INSTANCE. The same neighbor address in
// two different routing instances is legitimate (separate VRFs peering with
// one address is ordinary), so duplicates are sought only WITHIN one
// BGPConfig, never across them.
//
// On the tolerant load / peer-sync paths the call site downgrades this to a
// warning (opts.lenientBGPDuplicateNeighbor) so an already-persisted or
// peer-synced config still BOOTS (#1960 fail-closed-on-load class). Commit /
// commit-check stay strict. Mirrors validateBGPNeighborPeerASStrict.
func validateBGPDuplicateNeighborStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}

	checkBGP := func(scope string, bgp *BGPConfig) error {
		if bgp == nil {
			return nil
		}
		// first[canonicalAddr] is the group (and authored spelling) that
		// claimed the peer earliest in authoring order. Keying on
		// CanonicalBGPNeighborIdentity (#19444) catches distinct IPv6
		// spellings of one peer (e.g. 2001:db8::1 vs 2001:DB8::1 or
		// 2001:0db8::0001). A later entry for that address matters only when
		// it names a DIFFERENT group; repeats within one group are the
		// per-AST-node artifact described above.
		type seenNeighbor struct {
			group string
			raw   string
		}
		first := make(map[string]seenNeighbor, len(bgp.Neighbors))
		var dups []string
		for _, n := range bgp.Neighbors {
			if n == nil {
				continue
			}
			key := CanonicalBGPNeighborIdentity(n.Address)
			prev, seen := first[key]
			if !seen {
				first[key] = seenNeighbor{group: n.GroupName, raw: n.Address}
				continue
			}
			if prev.group == n.GroupName {
				continue
			}
			if prev.raw != n.Address {
				dups = append(dups, fmt.Sprintf("%sprotocols bgp neighbor %q (same IP %s as %q) is configured in "+
					"more than one group (%s and %s)", scope, n.Address, key, prev.raw, prev.group, n.GroupName))
			} else {
				dups = append(dups, fmt.Sprintf("%sprotocols bgp neighbor %q is configured in "+
					"more than one group (%s and %s)", scope, n.Address, prev.group, n.GroupName))
			}
		}
		if len(dups) == 0 {
			return nil
		}
		sort.Strings(dups)
		return fmt.Errorf("%s: one neighbor address renders once per group that "+
			"names it, so FRR receives two divergent definitions (including two "+
			"`password` lines) for one peer and resolves them by render order; "+
			"give the peer a single group", dups[0])
	}

	if err := checkBGP("", cfg.Protocols.BGP); err != nil {
		return err
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		if err := checkBGP(fmt.Sprintf("routing-instance %s ", ri.Name), ri.BGP); err != nil {
			return err
		}
	}
	return nil
}

// validateGenerateRoutePolicyStrict hard-rejects a `routing-options generate
// route` carrying a contributing-route policy (#11456).
//
// The policy selects which active routes generate the aggregate; xpf has no
// policy evaluator and no full contributor feed at render time (the FRR
// RIBRoutes feed is DHCP-classless-scoped), so a policy-bearing aggregate has
// zero VERIFIED contributors. Rendering it unconditionally (the pre-fix
// behavior) installed an aggregate no contributor supports, which
// redistribution could then advertise. Both renderers fail closed instead:
// renderGenerateRoutes (pkg/frr/config_render.go) emits nothing for a
// policy-bearing aggregate and buildRouteSnapshots
// (pkg/dataplane/userspace/routes.go) installs no Discard for it. A
// policy-less generate route keeps its established unconditional-blackhole
// meaning.
//
// Strict on commit / commit-check (hard reject so the unsupported shape is
// operator-visible); the call site downgrades this to a warning on the
// tolerant load / peer-sync path (opts.lenientGenerateRoutePolicy, #1960) so
// an already-persisted or peer-synced config still BOOTS — the renderers
// then omit the aggregate (fail-closed). Global generate routes are the only
// site; per-instance `generate` is parsed but never applied (#11314).
func validateGenerateRoutePolicyStrict(cfg *Config) error {
	if cfg == nil {
		return nil
	}
	for _, gr := range cfg.RoutingOptions.GenerateRoutes {
		if gr == nil || gr.Policy == "" {
			continue
		}
		return fmt.Errorf(
			"routing-options generate route %q policy %q is unsupported: xpf cannot "+
				"evaluate contributing-route policies, so this aggregate has no verified "+
				"contributor and is NOT INSTALLED anywhere (neither FRR nor the "+
				"forwarding plane); remove the policy for the established "+
				"unconditional-blackhole meaning",
			gr.Prefix, gr.Policy)
	}
	return nil
}

// validatePolicyThenOperandsStrict hard-rejects compiled policy terms whose
// `then next-hop` or `then as-path-prepend` operands are outside the
// FRR-renderable subset (#12070), or whose local-preference, metric,
// metric-type, or origin values fail their schema validators (#12513).
//
// Schema validation expands child-based action chains, but compact
// `then accept ...;` and term-line `term t then accept ...;` spellings pack
// operands onto a Keys tail the schema walker ignores. The compiler's
// parsePolicyTermInlineKeys reads those tails into the same PolicyTerm fields
// as the expanded forms. Empty next-hop and prepend clauses, whitespace-only
// or keyword-valued prepend operands, and #12513 operands a typed field cannot
// hold (missing, keyword, non-integer) can otherwise disappear before this
// gate; compiler-only presence state preserves those cases for rejection.
// Checking every compiled term validates all spellings after parsing while
// schema validation continues to cover child-based operands. It reuses the
// exact predicates and errors name the policy, term, leaf, and value.
//
// Strict on commit / commit-check; the call site downgrades to a warning on
// the tolerant load / peer-sync path (opts.lenientPolicyThenOperands, #1960)
// so an existing config still boots. The FRR render belts omit invalid
// next-hop, prepend, local-preference, metric, metric-type, and origin
// clauses on that path. Runs on the fully-compiled *Config.
// Mirrors validateRouteFilterMatchTypesStrict.
func validatePolicyThenOperandsStrict(cfg *Config) error {
	if cfg == nil || cfg.PolicyOptions.PolicyStatements == nil {
		return nil
	}
	// Deterministic first-error: iterate policy-statements by sorted name.
	names := make([]string, 0, len(cfg.PolicyOptions.PolicyStatements))
	for name := range cfg.PolicyOptions.PolicyStatements {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ps := cfg.PolicyOptions.PolicyStatements[name]
		if ps == nil {
			continue
		}
		for _, term := range ps.Terms {
			if err := validatePolicyTermThenOperandsStrict(cfg, name, term, true); err != nil {
				return err
			}
		}
		if ps.DefaultThen != nil {
			if err := validatePolicyTermThenOperandsStrict(cfg, name, ps.DefaultThen, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func policyThenErrorPrefix19331(policy string, term *PolicyTerm, isTerm bool) string {
	if isTerm && term != nil {
		return fmt.Sprintf("policy-options policy-statement %q term %q", policy, term.Name)
	}
	return fmt.Sprintf("policy-options policy-statement %q", policy)
}

func validatePolicyTermThenOperandsStrict(cfg *Config, name string, term *PolicyTerm, isTerm bool) error {
	if term == nil {
		return nil
	}
	prefix := policyThenErrorPrefix19331(name, term, isTerm)
	if (term.NextHop != "" && !ValidPolicyThenNextHop(term.NextHop)) ||
		(term.hasNextHopOperand12070 && term.NextHop == "") {
		return fmt.Errorf(
			"%s then next-hop: invalid value %q: unsupported next-hop %q: %s",
			prefix, term.NextHop, term.NextHop, policyThenNextHopUnsupportedReason(term.NextHop))
	}
	if term.invalidNextHopExtra12070 {
		return fmt.Errorf(
			"%s then next-hop: unknown modifier %q",
			prefix, term.invalidNextHopExtraValue12070)
	}
	prependOperands := SplitPolicyASPathPrependOperands(term.ASPathPrepend)
	for _, asn := range prependOperands {
		if !ValidPolicyASPathPrependASN(asn) {
			return fmt.Errorf(
				"%s then as-path-prepend: invalid value %q: AS path prepend value %q is not an ASN in 1..4294967295 (canonical decimal digits only)",
				prefix, asn, asn)
		}
	}
	if term.invalidASPathPrependExtra12070 {
		return fmt.Errorf(
			"%s then as-path-prepend: unknown modifier %q",
			prefix, term.invalidASPathPrependExtraValue12070)
	}
	if term.hasASPathPrependOperand12070 && len(prependOperands) == 0 {
		return fmt.Errorf(
			"%s then as-path-prepend: invalid value %q: AS path prepend value %q contains no ASN operands",
			prefix, "", "")
	}
	if err := validatePolicyThenValueOperands12513(cfg, name, term, isTerm); err != nil {
		return err
	}
	return nil
}

// validatePolicyThenTailsStrict12517 hard-rejects a compiled policy term (or
// statement-level DefaultThen, #19331) whose `then` readers kept #12517 tail
// evidence: a token past a recognized action's operands, an unknown packed
// action word, or a then-side from-match word the inline reader would turn
// into a match or drop. Both readers record only the first such token per term.
//
// It runs after the #11780 next-policy and #11779 from-match gates, so their
// more specific diagnostics win when one input trips both (a bare
// `route-filter` marker after `then accept` is an #11779 from-match marker).
// Strict on commit / commit-check; the call site downgrades to a warning on
// the tolerant load / peer-sync path (opts.lenientPolicyThenOperands, #1960).
// Unknown statements in a braced or set-path `then` block are not evidence:
// #10707 keeps policy-options open-world and only warns about them.
func validatePolicyThenTailsStrict12517(cfg *Config) error {
	if cfg == nil || cfg.PolicyOptions.PolicyStatements == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.PolicyOptions.PolicyStatements))
	for name := range cfg.PolicyOptions.PolicyStatements {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ps := cfg.PolicyOptions.PolicyStatements[name]
		if ps == nil {
			continue
		}
		for _, term := range ps.Terms {
			if term == nil || !term.invalidPolicyThenTail12517 {
				continue
			}
			return policyThenTailError12517(name, term, true)
		}
		if ps.DefaultThen != nil && ps.DefaultThen.invalidPolicyThenTail12517 {
			return policyThenTailError12517(name, ps.DefaultThen, false)
		}
	}
	return nil
}

// policyThenTailError12517 words the kept evidence for the operator. Action
// "then" means the token sat where an action belongs; any other action names
// the statement whose operands the token followed.
func policyThenTailError12517(policy string, term *PolicyTerm, isTerm bool) error {
	prefix := policyThenErrorPrefix19331(policy, term, isTerm)
	action, value := term.invalidPolicyThenTailAction12517, term.invalidPolicyThenTailValue12517
	switch {
	case action == "then" && isPolicyThenFromWord12517(value):
		return fmt.Errorf(
			"%s then: %q is a from-match keyword, not a then action",
			prefix, value)
	case action == "then":
		return fmt.Errorf(
			"%s then: unknown action %q",
			prefix, value)
	case policyTermClauseKeyword11779(value):
		// A set-path replay nests a then-first term's `from` clause under
		// the action (#12516); the reader never compiles it as a match.
		return fmt.Errorf(
			"%s then %s: unexpected %q clause after the action (not compiled as a match)",
			prefix, action, value)
	default:
		return fmt.Errorf(
			"%s then %s: unknown modifier %q",
			prefix, action, value)
	}
}

// validateRoutingTermTerminalConflictStrict hard-rejects a routing
// policy-statement term carrying more than one DISTINCT terminal action
// (accept + reject) — #14425 (DR16-H3), mirroring #4375 (firewall) and
// #3043 (security policy).
//
// Group expansion merges a group term into its same-name inline peer:
// the merged `then` container carries both distinct-keyed leaves, and
// the compiler's single Action field resolved last-write-wins (group
// children sort after inline, so the group's action won). By render
// time only the winner existed. TerminalActions retains every authored
// accept/reject so this gate sees the conflict. Repeating the SAME
// action is a redundancy, not a conflict. Non-terminal modifiers
// (next-hop, local-preference, metric, community, ...) are not recorded
// and coexist with a terminal.
func validateRoutingTermTerminalConflictStrict(cfg *Config) error {
	if cfg == nil || cfg.PolicyOptions.PolicyStatements == nil {
		return nil
	}
	names := make([]string, 0, len(cfg.PolicyOptions.PolicyStatements))
	for name := range cfg.PolicyOptions.PolicyStatements {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ps := cfg.PolicyOptions.PolicyStatements[name]
		if ps == nil {
			continue
		}
		for _, term := range ps.Terms {
			if term == nil || !routingTermHasConflictingActions(term.TerminalActions) {
				continue
			}
			seen := make(map[string]bool, len(term.TerminalActions))
			distinct := make([]string, 0, len(term.TerminalActions))
			for _, a := range term.TerminalActions {
				if !seen[a] {
					seen[a] = true
					distinct = append(distinct, a)
				}
			}
			return fmt.Errorf(
				"policy-options policy-statement %q term %q: conflicting terminal actions %s — a term may have at most one terminal action (accept/reject are mutually exclusive) (#14425)",
				name, term.Name, strings.Join(distinct, " and "))
		}
	}
	return nil
}

func routingTermHasConflictingActions(actions []string) bool {
	if len(actions) < 2 {
		return false
	}
	first := actions[0]
	for _, a := range actions[1:] {
		if a != first {
			return true
		}
	}
	return false
}

// failClosedRoutingTermTerminalConflicts forces conflicting terms to
// reject on the tolerant path, so neither authored action can win.
func failClosedRoutingTermTerminalConflicts(cfg *Config) {
	if cfg == nil {
		return
	}
	for _, ps := range cfg.PolicyOptions.PolicyStatements {
		if ps == nil {
			continue
		}
		for _, term := range ps.Terms {
			if term != nil && routingTermHasConflictingActions(term.TerminalActions) {
				term.Action = "reject"
				term.NextPolicy = false
			}
		}
	}
}
