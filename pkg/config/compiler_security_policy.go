package config

import (
	"fmt"
	"strings"

	"github.com/psaab/xpf/pkg/geoip"
)

// containerBracketedZoneList14342 reports a bracketed multi-member zone
// list in the container-form zone-pair branches of compilePolicies
// (#14342), or "" when every zone token is a single scalar.
//
// The container shapes carry the list on the SOURCE child
// (`from-zone { [ trust dmz ] { ... } }` -> fzSub.Keys=[trust dmz]), on
// the KEYED destination (`to-zone [ untrust dmz ]` ->
// tzNode.Keys=[to-zone untrust dmz]), or on a CHILD of a keyless
// destination (`to-zone { [ untrust dmz ] { ... } }` ->
// tzSub.Keys=[untrust dmz]). The pair builder reads only the first token
// of each (fzSub.Name(), Keys[1], tzSub.Name()), so the remaining members
// and their zone pairs vanished with a clean strict commit. Junos has no
// bracketed zone-list semantics for a policy context (one context = one
// pair, #9246), so — like malformedZonePairShape9246 for the inline form
// — this rejects strict and poisons tolerant via MalformedZonePairs,
// rather than expanding the list into invented pairs.
//
// The count check is deliberately broader than "was it bracketed": a
// multi-token tail has no policy-context meaning however it was produced.
// Single-member brackets ([ trust ]) carry no dropped pair and stay
// valid, matching the #12680 single-member precedent.
func containerBracketedZoneList14342(fzSub, tzNode *Node) string {
	// A `to-zone` token past Keys[0] means the #11346 mixed spelling
	// (`A to-zone B { ... }` as one node); its shared diagnostic owns
	// that node, so do not re-label it a bracketed list.
	_, mixed11346 := keysCarryToZone12231(fzSub)
	if len(fzSub.Keys) > 1 && !mixed11346 {
		return "from-zone [ " + strings.Join(fzSub.Keys, " ") + " ]" +
			": a bracketed [ ... ] zone list is not valid on from-zone — a policy context is ONE " +
			"zone pair. The malformed context is not enforced on tolerant loads; write one " +
			"`from-zone <zone> to-zone <zone>` context per pair"
	}
	if len(tzNode.Keys) == 2 {
		// Keyed destination on the keyed from-zone context
		// (`from-zone trust { to-zone [ untrust dmz ] }` re-parsed with
		// the `trust` container peeled, #14342): to-zone carries Keys[1]
		// and folds the remaining list members into its children as
		// further `to-zone <zone> { ... }` blocks carrying the rule.
		// Only the first such child becomes a pair; the rest — and any
		// policy-bearing grandchild, whose policy is never compiled —
		// would be silently dropped.
		for _, gc := range tzNode.Children {
			if gc.Name() == "to-zone" && len(gc.Keys) >= 2 {
				return "from-zone " + fzSub.Name() + " to-zone [ " + tzNode.Keys[1] + " " + gc.Keys[1] + " ]" +
					": a bracketed [ ... ] zone list is not valid on to-zone — a policy context is ONE " +
					"zone pair. The malformed context is not enforced on tolerant loads; write one " +
					"`from-zone <zone> to-zone <zone>` context per pair"
			}
			if len(gc.FindChildren("policy")) > 0 {
				return "from-zone " + fzSub.Name() + " to-zone [ " + tzNode.Keys[1] + " " + gc.Name() + " ]" +
					": a bracketed [ ... ] zone list is not valid on to-zone — a policy context is ONE " +
					"zone pair. The malformed context is not enforced on tolerant loads; write one " +
					"`from-zone <zone> to-zone <zone>` context per pair"
			}
		}
	}
	if len(tzNode.Keys) > 2 {
		return "from-zone " + fzSub.Name() + " to-zone [ " + strings.Join(tzNode.Keys[1:], " ") + " ]" +
			": a bracketed [ ... ] zone list is not valid on to-zone — a policy context is ONE " +
			"zone pair. The malformed context is not enforced on tolerant loads; write one " +
			"`from-zone <zone> to-zone <zone>` context per pair"
	}
	// Only a keyless to-zone carries destination zones as children; a
	// keyed to-zone's children are policies (Keys=[policy <name>]).
	if len(tzNode.Keys) < 2 {
		for _, tzSub := range tzNode.Children {
			if len(tzSub.Keys) > 1 {
				return "from-zone " + fzSub.Name() + " to-zone [ " + strings.Join(tzSub.Keys, " ") + " ]" +
					": a bracketed [ ... ] zone list is not valid on to-zone — a policy context is ONE " +
					"zone pair. The malformed context is not enforced on tolerant loads; write one " +
					"`from-zone <zone> to-zone <zone>` context per pair"
			}
		}
	}
	return ""
}

func compilePolicies(node *Node, sec *SecurityConfig) error {
	ambiguousDefaultPolicy := false
	for _, child := range node.Children {
		if child.Name() == "default-policy" {
			// #11367: strict compilation rejects this in the prewalk; tolerant
			// compilation records a warning and uses PolicyDeny below.
			if len(child.Children) > 1 {
				ambiguousDefaultPolicy = true
				continue
			}
			// Keep the flat and hierarchical value extraction shared with the
			// strict/lenient duplicate-stanza prewalk.
			policyStr := defaultPolicyAction11821(child)
			switch policyStr {
			case "permit-all":
				sec.DefaultPolicy = PolicyPermit
			case "deny-all":
				sec.DefaultPolicy = PolicyDeny
			case "reject-all":
				// #3065: reject-all is valid Junos; previously it fell
				// through this switch and left the (now deny) default
				// untouched. Map it to PolicyReject so the dataplane
				// no-match verdict sends an ICMP/RST reject instead of a
				// silent drop.
				sec.DefaultPolicy = PolicyReject
			default:
				// #15998: an invalid value must not leave an earlier
				// permit-all standing. Force deny here as well as in the
				// post-dispatch reset (which covers group-expanded trees).
				if policyStr != "" {
					sec.DefaultPolicy = PolicyDeny
				}
			}
			continue
		}
		// #3534 (split from #3363 Part 2): `default-policy-log
		// session-init|session-close` requests RT_FLOW session logging for the
		// implicit default-policy verdict. Mirrors the per-policy `then log`
		// selection (#2508) — the flags are stamped onto the Rust default-verdict
		// result and, for a default-PERMIT verdict, onto the installed session so
		// it emits RT_FLOW_SESSION_CREATE/CLOSE like a named policy. The flag
		// lives in a sibling container because the `default-policy` enum leaf
		// cannot carry `then` children (schema.go typed-leaf invariant).
		if child.Name() == "default-policy-log" {
			// #3703: multi-value session-log list leaf. Read every mode via the
			// firewallMatchValues SSOT (Keys[1:] AND/OR one-per-child) so a
			// bracket / single-line `default-policy-log [ session-init
			// session-close ]` keeps BOTH flags; the prior FindChild lookups
			// missed session-close when the bracket tail mis-nested it under
			// session-init (the #2419 collapse bug). Unknown tokens are rejected
			// at commit by SchemaValidate (the enum leaf validator).
			for _, mode := range firewallMatchValues(child) {
				switch mode {
				case "session-init":
					sec.DefaultPolicyLogSessionInit = true
				case "session-close":
					sec.DefaultPolicyLogSessionClose = true
				}
			}
			continue
		}
		// #4233: `security policies policy-rematch [extensive]`. In Junos this
		// re-evaluates in-progress sessions against the changed policy set on
		// commit (and, WITHOUT the knob, Junos still drops the sessions of a
		// DELETED policy). xpf performs no session invalidation on commit yet
		// (enforcement tracked as #4234), so the knob is recorded here only so
		// it is no longer silently dropped, and ValidateConfig emits an
		// accepted-only advisory. `extensive` may arrive as a flat trailing
		// key (Keys=["policy-rematch","extensive"]) or a hierarchical child.
		if child.Name() == "policy-rematch" {
			sec.PolicyRematch = true
			if len(child.Keys) >= 2 && child.Keys[1] == "extensive" {
				sec.PolicyRematchExtensive = true
			}
			for _, sub := range child.Children {
				if sub.Name() == "extensive" {
					sec.PolicyRematchExtensive = true
				}
			}
			continue
		}
		// "global { policy ... }" - global policies applied to all zone pairs
		if child.Name() == "global" {
			recordMisnestedPolicyChildren12629(sec, child, "policy", "global policies")
			for _, polInst := range namedInstances(child.FindChildren("policy")) {
				pol := compilePolicy(polInst, true)
				sec.GlobalPolicies = append(sec.GlobalPolicies, pol)
			}
			continue
		}
		// "from-zone trust to-zone untrust { ... }"
		if child.Name() == "from-zone" {
			type zonePair struct {
				from, to   string
				policyNode *Node
			}
			var pairs []zonePair

			if len(child.Keys) >= 4 && child.Keys[2] == "policy" {
				// #12633 SET1: `from-zone A policy p1 ...` occupies the
				// destination slot with the policy keyword/name and otherwise
				// compiles as a phantom A->p1 pair with no policy.
				sec.MalformedZonePairs = append(sec.MalformedZonePairs,
					policyAsDestinationZone12633(child.Keys[1], child.Keys[3]))
				continue
			}
			if len(child.Keys) >= 4 {
				// Hierarchical: Keys=["from-zone", "trust", "to-zone", "untrust"]
				//
				// The #9246 ungrouped test helper builds the legacy 4-key
				// residue shape:
				//
				//	[from-zone trust to-zone untrust]
				//	  [dmz policy p1 then permit]
				//
				// That child is not named `policy`, so the authored rule is
				// lost. Production grouped setters and hierarchical text
				// instead preserve the list on the context node:
				//
				//	[from-zone trust to-zone untrust dmz]
				//	  [policy p1 ...]
				//
				// This branch would compile only trust->untrust by reading
				// Keys[1] and Keys[3]. malformedZonePairShape9246 rejects the
				// extra key before it is discarded.
				//
				// `from-zone [ trust dmz ]` shifts the keys instead:
				//
				//	[from-zone trust dmz to-zone]
				//	  [untrust policy p1 then permit]
				//
				// Keys[3] is the literal "to-zone". malformedZonePairShape9246
				// records and skips this context before pair construction, so
				// tolerant loads reach the existing synthetic-global poison
				// path rather than building a phantom trust->to-zone pair with
				// zero policies.
				//
				// Junos accepts no bracketed list on from-zone/to-zone -- a
				// policy context is ONE zone pair -- so this is refused rather
				// than expanded. Expanding would invent a semantics the
				// platform does not have and would owe an answer about what a
				// single policy NAME means once it exists in several contexts.
				if bad := malformedZonePairShape9246(child); bad != "" {
					sec.MalformedZonePairs = append(sec.MalformedZonePairs, bad)
					continue
				}
				recordMisnestedPolicyChildren12629(sec, child, "policy",
					fmt.Sprintf("from-zone %q to-zone %q", child.Keys[1], child.Keys[3]))
				pairs = append(pairs, zonePair{child.Keys[1], child.Keys[3], child})
			} else {
				// #12633: these nested/list forms drop their authored rules
				// or compile a phantom destination. The existing strict tree
				// gate owns the specific rejection; recording here makes the
				// tolerant path attach the established snapshot poison.
				// Strict #7523 rejects direct nested `to-zone` forms.
				// Tolerant compilation must poison every policy-bearing
				// destination child, including keyless/nested shapes whose
				// policy is below the destination node rather than its direct child.
				if len(child.Keys) == 2 || len(child.Keys) == 3 {
					for _, tz := range child.FindChildren("to-zone") {
						for _, message := range nestedZonePolicyErrors12633(child.Keys[1], tz) {
							sec.MalformedZonePairs = append(sec.MalformedZonePairs, message)
						}
					}
				}
				if len(child.Keys) >= 2 && bodyHasToZoneLessPolicy12231(child) {
					// Keyed context: the children are the body, so the source
					// zone is Keys[1], not a child name.
					sec.MalformedZonePairs = append(sec.MalformedZonePairs, toZoneLess12231(child.Keys[1]))
				}
				for _, fzSub := range child.Children {
					if len(child.Keys) == 1 {
						if to, mixed := keysCarryToZone12231(fzSub); mixed {
							if len(fzSub.FindChildren("policy")) > 0 {
								sec.MalformedZonePairs = append(sec.MalformedZonePairs,
									mixedKeyedZonePairError11346(fzSub.Name(), to).Error())
							}
						} else if bodyHasToZoneLessPolicy12231(fzSub) {
							sec.MalformedZonePairs = append(sec.MalformedZonePairs, containerToZoneLess12231(fzSub.Name()))
						}
						// #12633 S18 (container arm): `from-zone { A {
						// to-zone { policy ... } } }` puts a `policy` where
						// the destination zone belongs; the pair builder
						// reads it as the phantom zone `policy`. A KEYED
						// `to-zone B { policy ... }` is supported since
						// #12782 and compiles a real A->B pair, so only
						// the keyless form is recorded here.
						for _, tzNode := range fzSub.FindChildren("to-zone") {
							if len(tzNode.Keys) == 1 && len(tzNode.FindChildren("policy")) > 0 {
								sec.MalformedZonePairs = append(sec.MalformedZonePairs,
									policyAsDestinationZone12633(fzSub.Name(), "policy"))
								break
							}
						}
						recordMisnestedPolicyChildren12629(sec, fzSub, "to-zone",
							fmt.Sprintf("from-zone %q", fzSub.Name()))
					}
					if len(child.Keys) == 2 || len(child.Keys) == 3 {
						recordMisnestedPolicyChildren12629(sec, child, "to-zone",
							fmt.Sprintf("from-zone %q", child.Keys[1]))
					}
					// The keyed destination carries the pair body itself.
					// Its child names are policy keywords, not destination
					// zones; use the key just as the combined spelling does.
					for _, tzNode := range fzSub.FindChildren("to-zone") {
						if bad := containerBracketedZoneList14342(fzSub, tzNode); bad != "" {
							sec.MalformedZonePairs = append(sec.MalformedZonePairs, bad)
							continue
						}
						if len(tzNode.Keys) >= 2 {
							pairs = append(pairs, zonePair{fzSub.Name(), tzNode.Keys[1], tzNode})
							continue
						}
						for _, tzSub := range tzNode.Children {
							pairs = append(pairs, zonePair{fzSub.Name(), tzSub.Name(), tzSub})
						}
					}
				}
			}

			for _, zp := range pairs {
				zpp := &ZonePairPolicies{
					FromZone: zp.from,
					ToZone:   zp.to,
				}

				recordMisnestedPolicyChildren12629(sec, zp.policyNode, "policy",
					fmt.Sprintf("from-zone %q to-zone %q", zp.from, zp.to))
				for _, polInst := range namedInstances(zp.policyNode.FindChildren("policy")) {
					zpp.Policies = append(zpp.Policies, compilePolicy(polInst, false))
				}

				sec.Policies = append(sec.Policies, zpp)
			}
		} else {
			// The schema rejects unknown direct children at strict commit.
			// Tolerant compilation skips their subtree, so distinguish the
			// known benign grammar from fused/unknown enforcement content.
			recordUnknownSecurityPoliciesChild12217(sec, child.Name())
			if !nonEnforcementSecurityPoliciesChild12628(child) && !isApplyStatementKeyword(child.Name()) {
				recordEnforcementSecurityPoliciesChild12819(sec, child.Name(),
					securityPoliciesChildContentShape12819(child))
			}
		}
	}
	if ambiguousDefaultPolicy {
		sec.DefaultPolicy = PolicyDeny
	}
	return nil
}

// #9574: the `any-ipv4` / `any-ipv6` -> `0.0.0.0/0` / `::/0` rewrite
// (normalizePolicyAddrToken, #2008 H11) used to run here, while the policy was
// compiled and BEFORE any address-book resolution, so an address-book object
// named `0.0.0.0/0` captured the keyword. The compiled config now keeps the
// keyword, and the userspace snapshot builder writes the CIDR the dataplane
// parses (config.PolicyAddressKeywordLiteral) after it has classified the token
// as a keyword.

// policyMatchChildren returns the children of EVERY `match {}` block under a
// security-policy term, flattened in declaration order. #3842: a policy
// loaded via `load merge` / `load override` (or a hierarchical config that
// authors two blocks) carries DUPLICATE inner `match {}` blocks as SEPARATE
// children — parseStatements APPENDS a repeated block, it does not merge it
// (parser.go) — and Junos merges duplicate match blocks. Reading only the
// first via FindChild("match") silently DROPS the second block's constraints,
// WIDENING the policy with a clean commit (a security fail-open) AND hiding
// the second block from the strict match gates. The compiler (compilePolicy)
// and the strict match gates (validatePolicyMatchLeavesStrict #3113/#3142/
// #3673, validatePolicyRequiredMatchStrict #3044) all accumulate over this
// helper so every match block is both enforced and validated. #3562/#3377
// closed the top-level duplicate-`security`/`policies` and duplicate-action-
// node cases; this closes the duplicate inner match/then blocks under one
// term.
func policyMatchChildren(polNode *Node) []*Node {
	var out []*Node
	for _, mn := range polNode.FindChildren("match") {
		out = append(out, mn.Children...)
	}
	return out
}

// policyThenChildren is the `then {}` sibling of policyMatchChildren (#3842):
// the children of EVERY `then {}` block under a policy term, flattened in
// order. compilePolicy accumulates the terminal action / log / count over all
// then blocks, so a second `then { reject; }` after a first `then { permit; }`
// contributes a SECOND terminal action that the #3043 conflicting-terminal-
// action gate rejects at commit (the fail-closed floor) instead of being
// silently dropped into a fail-open permit.
func policyThenChildren(polNode *Node) []*Node {
	var out []*Node
	for _, tn := range polNode.FindChildren("then") {
		out = append(out, tn.Children...)
	}
	return out
}

// conflictingPolicyTerminalActions reports whether a terminal-action list
// contains more than one distinct action without allocating. Identical repeated
// actions are legal (#3850); any different pair is a conflict.
func conflictingPolicyTerminalActions(actions []PolicyAction) bool {
	if len(actions) < 2 {
		return false
	}
	first := actions[0]
	for _, action := range actions[1:] {
		if action != first {
			return true
		}
	}
	return false
}

// policyThenActionNodes returns every `then` action node named `action`
// (permit / deny / reject / count) across ALL `then {}` blocks under a policy
// term. The then-action gates use it so children carried by a DUPLICATE
// `then {}` block are inspected, not only the first block's action nodes
// (#3842). It composes with the existing per-then-block FindChildren(action)
// two-node handling (#3377).
func policyThenActionNodes(polNode *Node, action string) []*Node {
	var out []*Node
	for _, tn := range polNode.FindChildren("then") {
		out = append(out, tn.FindChildren(action)...)
	}
	return out
}

// compilePolicy extracts a Policy from a named policy instance. isGlobal marks
// a `security policies global` policy (vs a zone-pair policy) so the #5575
// unsupported-match-leaf detection honors the global-only from-zone/to-zone
// match context (#3148) exactly as validatePolicyMatchLeavesStrict does.
func compilePolicy(polInst struct {
	name string
	node *Node
}, isGlobal bool) *Policy {
	pol := &Policy{Name: polInst.name}

	// #3842: accumulate across ALL `match {}` blocks (policyMatchChildren) —
	// a duplicate inner match block must contribute its constraints, never be
	// silently dropped by a FindChild-first read (a fail-open widening).
	matchChildren := policyMatchChildren(polInst.node)
	if len(matchChildren) > 0 {
		for _, m := range matchChildren {
			switch m.Name() {
			case "source-address":
				// #4121: read BOTH Keys[1:] AND Children via the
				// firewallMatchValues SSOT — the SAME reader the strict match
				// gates (validatePolicyMatchLeavesStrict) use — so the compiler
				// and gates can never diverge on a dual-AST shape (the #2419
				// bracketed-list class). The prior either/or read
				// (`if len(Keys)>=2 { Keys[1:] } else { Children }`) was correct
				// for every shape the parser actually produces (bracket/inline →
				// Keys, block → Children, repeated → sibling nodes, all mutually
				// exclusive), but a `source-address a1 { a2; }` node carrying
				// members in BOTH slots dropped the child members. Reading both
				// removes that divergence and shares one reader with the gates.
				pol.Match.SourceAddresses = append(pol.Match.SourceAddresses, firewallMatchValues(m)...)
			case "destination-address":
				// #4121: read BOTH slots via the firewallMatchValues SSOT (see
				// the source-address arm).
				pol.Match.DestinationAddresses = append(pol.Match.DestinationAddresses, firewallMatchValues(m)...)
			case "source-address-excluded":
				pol.Match.SourceAddressExcluded = true
			case "destination-address-excluded":
				pol.Match.DestinationAddressExcluded = true
			case "from-zone":
				// #3148/#4626 M03: global-policy from-zone match SCOPE. The
				// schema exposes this leaf only under `security policies
				// global policy <p> match`; for zone-pair policies the zones
				// come from the surrounding from-zone/to-zone stanza so this
				// case is never reached. Junos accepts a zone LIST here, so
				// read BOTH Keys[1:] AND Children via the firewallMatchValues
				// SSOT — the #2419 lexer collapses `[ trust dmz ]` onto one
				// leaf's Keys (["from-zone","trust","dmz"]) and repeated `set`
				// lines land as sibling children. Accumulate every value;
				// reading only Keys[1] was the #4626 miscompile that dropped
				// all zones past the first. Empty stays "all zones".
				pol.Match.FromZones = append(pol.Match.FromZones, firewallMatchValues(m)...)
			case "to-zone":
				// #3148/#4626 M03: global-policy to-zone match SCOPE — accumulate
				// every value via firewallMatchValues (see from-zone).
				pol.Match.ToZones = append(pol.Match.ToZones, firewallMatchValues(m)...)
			case "application":
				// #4121: read BOTH slots via the firewallMatchValues SSOT (see
				// the source-address arm).
				pol.Match.Applications = append(pol.Match.Applications, firewallMatchValues(m)...)
			case "source-country":
				for _, v := range firewallMatchValues(m) {
					if canon, err := geoip.NormalizeCountry(v); err == nil {
						pol.Match.SourceCountries = append(pol.Match.SourceCountries, canon)
					} else {
						pol.Match.UnknownCountries = append(pol.Match.UnknownCountries, v)
					}
				}
			case "destination-country":
				for _, v := range firewallMatchValues(m) {
					if canon, err := geoip.NormalizeCountry(v); err == nil {
						pol.Match.DestinationCountries = append(pol.Match.DestinationCountries, canon)
					} else {
						pol.Match.UnknownCountries = append(pol.Match.UnknownCountries, v)
					}
				}
			case "source-country-excluded":
				pol.Match.SourceCountryExcluded = true
			case "destination-country-excluded":
				pol.Match.DestinationCountryExcluded = true
			case "source-asn":
				for _, v := range firewallMatchValues(m) {
					if asn, err := geoip.ParseASN(v); err == nil {
						pol.Match.SourceASNs = append(pol.Match.SourceASNs, asn)
					} else {
						pol.Match.UnknownASNs = append(pol.Match.UnknownASNs, v)
					}
				}
			case "destination-asn":
				for _, v := range firewallMatchValues(m) {
					if asn, err := geoip.ParseASN(v); err == nil {
						pol.Match.DestinationASNs = append(pol.Match.DestinationASNs, asn)
					} else {
						pol.Match.UnknownASNs = append(pol.Match.UnknownASNs, v)
					}
				}
			case "source-asn-excluded":
				pol.Match.SourceASNExcluded = true
			case "destination-asn-excluded":
				pol.Match.DestinationASNExcluded = true
			case "dynamic-application":
				pol.Match.DynamicApplications = append(pol.Match.DynamicApplications, firewallMatchValues(m)...)
			case "application-category":
				pol.Match.ApplicationCategories = append(pol.Match.ApplicationCategories, firewallMatchValues(m)...)
			}
		}
	}

	// #3842: accumulate across ALL `then {}` blocks (policyThenChildren) so a
	// duplicate inner then block's terminal action / log / count is enforced.
	// Two terminal actions from two then blocks feed pol.terminalActions and
	// are rejected by the #3043 conflicting-terminal-action gate at commit
	// (fail-closed) rather than the second being silently dropped (fail-open).
	thenChildren := policyThenChildren(polInst.node)
	if len(thenChildren) > 0 {
		for _, t := range thenChildren {
			switch t.Name() {
			case "permit":
				pol.Action = PolicyPermit
				pol.terminalActions = append(pol.terminalActions, PolicyPermit)
			case "deny":
				pol.Action = PolicyDeny
				pol.terminalActions = append(pol.terminalActions, PolicyDeny)
				// #3141: a flat-set `then deny log session-init` collapses the
				// log/count modifier onto the deny node
				// (Keys=["deny","log","session-init",...], no children) instead
				// of nesting it as a sibling `then log` node. The deny arm used
				// to read only t.Name() and silently dropped the collapsed
				// modifier, so deny-with-logging committed but never logged.
				// Wire the collapsed log/count modifier here so deny+log works
				// in BOTH the flat-collapsed and the separate-node
				// (`then { deny; log session-init; }`, handled by the `log` arm)
				// forms — matching the standalone `then log`/`then count` arms.
				// validatePolicyThenDenyStrict rejects any OTHER (non-log,
				// non-count) collapsed deny modifier at commit (#3141).
				applyCollapsedDenyModifiers(pol, t)
			case "reject":
				pol.Action = PolicyReject
				pol.terminalActions = append(pol.terminalActions, PolicyReject)
			case "log":
				// #3703: `then log` is a multi-value session-log list leaf. A
				// bracket / single-line list (`then log [ session-init
				// session-close ]`) carries the modes as Keys[1:] AND/OR
				// one-per-child; read BOTH via the firewallMatchValues SSOT so
				// session-close is not dropped when it trails session-init in a
				// bracket list (the #2419 collapse bug). Unknown tokens are
				// rejected at commit by SchemaValidate (the enum leaf validator);
				// a bare `then log` (no mode) is rejected by
				// validatePolicyLogActionStrict (#3060). ACCUMULATE (create once,
				// never reset): a multi-value leaf whose values arrive on SEPARATE
				// flat-set lines (`then log session-init` + `then log
				// session-close`) produces TWO sibling `log` leaves, so resetting
				// pol.Log per node would drop the earlier flag.
				if pol.Log == nil {
					pol.Log = &PolicyLog{}
				}
				for _, mode := range firewallMatchValues(t) {
					switch mode {
					case "session-init":
						pol.Log.SessionInit = true
					case "session-close":
						pol.Log.SessionClose = true
					}
				}
			case "count":
				pol.Count = true
			case "forwarding-class", "routing-instance":
				// Handle separate leaves, single-line packed keys, and nested
				// flat-set chains (`then forwarding-class ef routing-instance wan-alt`, #9156).
				var visitThenSteer func(n *Node)
				visitThenSteer = func(n *Node) {
					if n == nil {
						return
					}
					if len(n.Keys) > 2 {
						for i := 0; i < len(n.Keys); {
							switch n.Keys[i] {
							case "forwarding-class":
								if i+1 < len(n.Keys) {
									pol.CoSForwardingClass = n.Keys[i+1]
									i += 2
								} else {
									i++
								}
							case "routing-instance":
								if i+1 < len(n.Keys) {
									pol.PBRRoutingInstance = n.Keys[i+1]
									i += 2
								} else {
									i++
								}
							default:
								i++
							}
						}
					} else if val := nodeVal(n); val != "" {
						switch n.Name() {
						case "forwarding-class":
							pol.CoSForwardingClass = val
						case "routing-instance":
							pol.PBRRoutingInstance = val
						}
					}
					for _, ch := range n.Children {
						visitThenSteer(ch)
					}
				}
				visitThenSteer(t)
			}
		}
	}

	// #3043 fail-closed default: a policy with NO explicit terminal action
	// (a log-only / count-only stanza, or a typo'd `then`) must NOT inherit
	// PolicyPermit (the PolicyAction zero value) — that was a silent fail-OPEN.
	// Default the runtime action to DENY so the tolerant load / HA-sync path
	// (which only WARNS, see validatePolicyTerminalActionStrict +
	// lenientPolicyTerminalAction) fails closed; the strict commit path rejects
	// the actionless policy outright (terminalActions is empty). Conflicting
	// actions still accumulate with last-wins runtime semantics. Lenient
	// compilation captures direct conflicts before duplicate-name folding and
	// marks the compiled policy afterward (#11063); for folds that turn an
	// earlier deny into a permit, see #9571 / markFoldWidenedPolicies9571.
	if len(pol.terminalActions) == 0 {
		pol.Action = PolicyDeny
	}

	// #9792: `description <d> scheduler-name <s>` on one line reaches here as a
	// chain on the lenient path (Store.Load / Store.SyncApply), and FindChild
	// on the raw node saw only the description. Expand it as #9235 does.
	// #14449: a duplicate `scheduler-name` is a singleton scalar written
	// twice. Collect every value in author order: the compiled name is
	// the LAST one (author-order last-wins, matching the other scalar
	// readers), the full ordered list is kept on schedulerNames so
	// validateDuplicatePolicySchedulerName14449 can reject conflicting
	// values at strict commit instead of silently installing the FIRST
	// (which could be the wide 00:00-23:59 window while the operator's
	// last-authored value selected the narrow one). Identical repeats
	// stay legal, like identical terminal actions (#3850).
	policyLeaves := expandResolvingRun9792(polInst.node, policySchema9792(isGlobal))
	if descNode := policyLeaves.FindChild("description"); descNode != nil {
		pol.Description = nodeVal(descNode)
	}
	for _, snNode := range policyLeaves.FindChildren("scheduler-name") {
		pol.schedulerNames = append(pol.schedulerNames, nodeVal(snNode))
	}
	if len(pol.schedulerNames) > 0 {
		pol.SchedulerName = pol.schedulerNames[len(pol.schedulerNames)-1]
	}

	// #4232 (fable-167 P-4b): record any DIRECT policy child whose keyword the
	// compiler does not read. The advisory reports unknown children; every
	// unknown child poisons the tolerant snapshot except a scalar one-edit
	// `description` typo with at most one value token and no children, plus
	// Junos apply statements (#12234). Iterate in config order for deterministic
	// warnings.
	for _, child := range polInst.node.Children {
		switch child.Name() {
		case "match", "then", "description", "scheduler-name":
			// recognized above
		default:
			pol.UnknownChildren = append(pol.UnknownChildren, child.Name())
		}
	}

	// #11014: directly dropped term or session-options children can carry
	// enforcement constraints; dropping them must poison any direct policy action.
	droppedEnforcementSubtrees := policyDroppedEnforcementSubtrees(polInst.node)
	// #12234: unknown direct policy children are quarantined except scalar
	// one-edit `description` typos with at most one value token and no children,
	// plus Junos apply statements. Nested unknown subtrees and packed description
	// typos are poisoned.
	unknownEnforcementChildren := policyUnknownEnforcementChildren(polInst.node)
	// #4626 M03: canonicalize the accumulated scoped-global zone sets to a
	// sorted, de-duplicated form so display is stable, HA expansion is
	// order-symmetric, and `[ dmz trust ]` == `[ trust dmz ]`. A single-zone
	// scope is a no-op (a 1-element sorted slice), keeping the pre-#4626
	// single-string behaviour bit-identical; a zone-pair policy leaves both
	// nil (never populated).
	pol.Match.FromZones = sortDedupZones(pol.Match.FromZones)
	pol.Match.ToZones = sortDedupZones(pol.Match.ToZones)

	// #5575 / #11013 / #11014 / #11023 / #11063 / #12234: fail-CLOSED on
	// tolerant load / peer-sync. A policy the strict gates reject for dropped
	// match/then enforcement, unsupported then-log mode, or unknown direct
	// policy content is downgraded to a warning, but the compiler silently
	// discards that content. Empty match dimensions become match-ANY; a dropped
	// then sibling can leave an earlier permit active; an unknown log mode drops
	// configured session logging; and an unknown policy child can carry
	// constraints the direct policy compiler ignores. Record those invalidations
	// so the userspace snapshot builder poisons the rule with the __unsupported__
	// sentinel instead of publishing incomplete policy content. Direct terminal-
	// action conflicts are captured from each source policy before duplicate-
	// name folding; lenient grouped policies are checked again on an expanded
	// pre-fold clone.
	//
	// These per-policy predicates share their definitions with strict gates
	// where available. The unknown-child predicate exempts only scalar one-edit
	// `description` typos with at most one value token and no children, plus
	// Junos apply statements explicitly skipped by this gate; all other unknown
	// direct children are quarantined. The separate #12634 predicate detects
	// unresolved tails that remain attached to recognized scalar policy leaves.
	// Explicit `any` remains distinguishable from omitted or valueless match
	// content; the AST predicates below preserve that distinction.
	//
	// #6526: policyValuelessMatchDimensions is the third predicate because a
	// dimension written with NO OPERAND (`source-address;`) compiles to the
	// BYTE-IDENTICAL empty slice the omitted form produces — it read as
	// "present" to the name-based predicate above and therefore slipped past
	// this poison as well as past the strict gate, so a leniently-loaded
	// valueless permit was published to the dataplane fully widened. It
	// covers all five value-bearing dimensions, including the scoped-global
	// from-zone/to-zone whose empty set means "all zones".
	if len(policyMissingRequiredMatchDimensions(polInst.node)) > 0 ||
		len(policyValuelessMatchDimensions(polInst.node, isGlobal)) > 0 ||
		len(policyUnsupportedMatchLeafFindings(polInst.node, isGlobal)) > 0 ||
		len(policyUnsupportedThenPermitModifiers(polInst.node)) > 0 ||
		len(policyUnsupportedThenSiblings(polInst.node)) > 0 ||
		len(policyUnsupportedThenLogTokens(polInst.node)) > 0 ||
		len(droppedEnforcementSubtrees) > 0 ||
		len(policyUnresolvedScalarLeafTails(policyLeaves)) > 0 ||
		len(unknownEnforcementChildren) > 0 {
		pol.LenientContentDropped = true
	}

	return pol
}

// policyUnsupportedThenSiblings returns then-sibling tokens the policy
// compiler does not implement. It checks direct `then` children and compact
// `then` tails (`then next term;`), keeping its supported set aligned with
// compilePolicy's `then` switch. Unknown siblings are silently dropped there
// and must be diagnosed and poison a leniently compiled policy.
func policyUnsupportedThenSiblings(polNode *Node) []string {
	var unsupported []string
	if polNode == nil {
		return unsupported
	}
	for _, then := range polNode.Children {
		if then.Name() != "then" {
			continue
		}
		if len(then.Keys) > 1 {
			action := ""
			for i := 1; i < len(then.Keys); i++ {
				label := then.Keys[i]
				if label == "next" && i+1 < len(then.Keys) && then.Keys[i+1] == "term" {
					label = "next term"
					i++
				}
				// In a compact tail, tokens following `log` are its list
				// values (or the explicit `next term` sibling). The dedicated
				// log-mode predicate diagnoses the values.
				if action == "log" && label != "next term" {
					continue
				}
				if action == "forwarding-class" || action == "routing-instance" {
					action = ""
					continue
				}
				switch label {
				case "permit", "deny", "reject", "log", "count", "forwarding-class", "routing-instance":
					action = label
					continue
				case "session-init", "session-close":
					if action == "log" {
						continue
					}
				}
				unsupported = append(unsupported, label)
			}
		}
		for _, child := range then.Children {
			switch child.Name() {
			case "permit", "deny", "reject", "log", "count", "forwarding-class", "routing-instance":
				continue
			}
			label := child.Name()
			if label == "next" && len(child.Keys) > 1 && child.Keys[1] == "term" {
				label = "next term"
			}
			unsupported = append(unsupported, label)
		}
	}
	return unsupported
}

// policyUnsupportedThenLogTokens reports session-log values the compiler does
// not implement. #11023: policyUnsupportedThenSiblings intentionally skips the
// recognized `log` action node, while compilePolicy only wires the two values
// in securitySessionLogModes; an unknown value is therefore otherwise dropped.
func policyUnsupportedThenLogTokens(polNode *Node) []string {
	var unsupported []string
	if polNode == nil {
		return unsupported
	}
	recordMode := func(mode string) {
		if mode == "" {
			return
		}
		for _, known := range securitySessionLogModes {
			if mode == known {
				return
			}
		}
		unsupported = append(unsupported, mode)
	}
	for _, then := range polNode.FindChildren("then") {
		logActions := then.FindChildren("log")
		for _, action := range logActions {
			// Read the leaf tail directly instead of firewallMatchValues:
			// that helper treats a repeated self-token as another keyword,
			// but `log` itself is not a valid session-log mode (#11023).
			for _, mode := range action.Keys[1:] {
				recordMode(mode)
			}
			for _, child := range action.Children {
				for _, mode := range child.Keys {
					recordMode(mode)
				}
			}
		}

		// A compact `then` tail can keep its tokens on the `then` node rather
		// than create a child log leaf. Treat values after `log` as modes here;
		// the sibling predicate handles `next term` and other tokens outside
		// the log-value position.
		if len(logActions) == 0 && len(then.Keys) > 1 {
			action := ""
			for i := 1; i < len(then.Keys); i++ {
				label := then.Keys[i]
				if label == "next" && i+1 < len(then.Keys) && then.Keys[i+1] == "term" {
					label = "next term"
					i++
				}
				if action == "log" && label != "next term" {
					switch label {
					case "session-init", "session-close":
						continue
					default:
						recordMode(label)
						continue
					}
				}
				switch label {
				case "permit", "deny", "reject", "count":
					action = label
				case "log":
					action = "log"
				}
			}
		}
	}
	return unsupported
}

// policyDroppedEnforcementSubtrees returns direct `term` and `session-options`
// children whose enforcement constraints the compiler would discard.
func policyDroppedEnforcementSubtrees(polNode *Node) []string {
	var dropped []string
	if polNode == nil {
		return dropped
	}
	for _, child := range polNode.Children {
		switch child.Name() {
		case "term", "session-options":
			dropped = append(dropped, child.Name())
		}
	}
	return dropped
}

// policyUnknownEnforcementChildren identifies unknown direct policy children
// the compiler drops, except for scalar one-edit typos of `description`
// with at most one value token and no children, and Junos apply
// statements skipped by this predicate. Every other unknown child may carry
// enforcement or scheduler intent; nested unknown subtrees are quarantined
// regardless of their name, as are description typos carrying more than one
// value token (a packed `descripton x scheduler-name <s>` line drops the
// scheduler binding).
func policyUnknownEnforcementChildren(polNode *Node) []string {
	var unknown []string
	if polNode == nil {
		return unknown
	}
	for _, child := range polNode.Children {
		switch child.Name() {
		case "match", "then", "description", "scheduler-name", "term", "session-options":
			continue
		}
		// #7029/#12217: group expansion honors apply-groups-except, while
		// apply-macro is not compiled. Neither is dropped content to quarantine.
		if isApplyStatementKeyword(child.Name()) {
			continue
		}
		if len(child.Children) > 0 || len(child.Keys) > 2 ||
			!policyKeywordDiffersByOneEdit(child.Name(), "description") {
			unknown = append(unknown, child.Name())
		}
	}
	return unknown
}

// policyUnresolvedScalarLeafTails finds recognized scalar leaves whose
// trailing run was not fully resolved by the tolerant expander. The input
// is the already-expanded policyLeaves (callers expand once with the
// scope-correct schema, #12634 review fold).
func policyUnresolvedScalarLeafTails(expanded *Node) []string {
	if expanded == nil {
		return nil
	}
	var bad []string
	for _, child := range expanded.Children {
		if child == nil || len(child.Keys) == 0 {
			continue
		}
		if child.Keys[0] != "description" && child.Keys[0] != "scheduler-name" {
			continue
		}
		if len(child.Keys) > 2 || len(child.Children) > 0 {
			bad = append(bad, child.Keys[0])
		}
	}
	return bad
}

// policyKeywordDiffersByOneEdit recognizes a single insertion, deletion,
// substitution, or adjacent transposition between two policy child keywords.
func policyKeywordDiffersByOneEdit(candidate, known string) bool {
	if candidate == known || len(candidate) > len(known)+1 || len(known) > len(candidate)+1 {
		return false
	}
	i, j, edits := 0, 0, 0
	for i < len(candidate) && j < len(known) {
		if candidate[i] == known[j] {
			i++
			j++
			continue
		}
		edits++
		if edits > 1 {
			return false
		}
		if len(candidate) == len(known) && i+1 < len(candidate) && j+1 < len(known) &&
			candidate[i] == known[j+1] && candidate[i+1] == known[j] {
			i += 2
			j += 2
			continue
		}
		switch {
		case len(candidate) > len(known):
			i++
		case len(candidate) < len(known):
			j++
		default:
			i++
			j++
		}
	}
	if i < len(candidate) || j < len(known) {
		edits++
	}
	return edits == 1
}

// recognizedCollapsedDenyToken reports whether tok is a token that
// applyCollapsedDenyModifiers acts on inside a FLAT-collapsed `then deny`
// sequence — the `log`/`count` modifiers plus log's session-init/
// session-close sub-tokens. On the flat path the lexer flattens a modifier
// and its sub-tokens into a single Keys slice (e.g.
// Keys=["deny","log","session-init","count"]), so the validator cannot tell
// a modifier from a sub-token positionally; it accepts exactly the tokens
// the wiring consumes and rejects anything else. This is the single source
// of truth shared by applyCollapsedDenyModifiers (the wiring) and
// validatePolicyThenDenyStrict (the reject gate) so they never disagree on
// what is a supported token vs an unsupported modifier that would be
// silently dropped (#3141).
func recognizedCollapsedDenyToken(tok string) bool {
	switch tok {
	case "log", "session-init", "session-close", "count":
		return true
	default:
		return false
	}
}

// applyCollapsedDenyModifiers wires a `log`/`count` action modifier that a
// flat-set `then deny <modifier>` collapsed onto the deny node, so deny+log
// (and deny+count) work in the flat form exactly as they do as separate
// `then` siblings (#3141). The modifier appears in TWO AST shapes:
//   - Flat set `then deny log session-init` collapses the whole tail onto
//     the deny node: Keys=["deny","log","session-init"] (no children).
//     Keys[0] is "deny"; Keys[1:] carry the modifier and its sub-tokens.
//   - A hierarchical `then { deny { log { session-init; } } }` (non-canonical
//     but parseable) nests the modifier as a child node of deny.
//
// Only `log` (with session-init/session-close sub-tokens) and `count` are
// recognized — the exact set the standalone `then log`/`then count` arms
// support. Any OTHER collapsed deny modifier is left untouched here and
// rejected at commit by validatePolicyThenDenyStrict, mirroring the #3114/
// #3115 then-permit/then-reject reject-at-commit gates.
func applyCollapsedDenyModifiers(pol *Policy, denyNode *Node) {
	apply := func(tok string) {
		switch tok {
		case "log":
			if pol.Log == nil {
				pol.Log = &PolicyLog{}
			}
		case "session-init":
			if pol.Log == nil {
				pol.Log = &PolicyLog{}
			}
			pol.Log.SessionInit = true
		case "session-close":
			if pol.Log == nil {
				pol.Log = &PolicyLog{}
			}
			pol.Log.SessionClose = true
		case "count":
			pol.Count = true
		}
	}
	// Flat-collapsed tail: Keys[1:] (Keys[0] == "deny").
	if len(denyNode.Keys) >= 2 {
		for _, k := range denyNode.Keys[1:] {
			apply(k)
		}
	}
	// Hierarchical children (non-canonical shape).
	var walk func(n *Node)
	walk = func(n *Node) {
		for _, k := range n.Keys {
			apply(k)
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	for _, c := range denyNode.Children {
		walk(c)
	}
}

// LenientDroppedPolicyLocator names the first policy in cfg flagged for
// dropped enforcement/audit content (#5575/#11013/#11014/#11023) or as a
// #12039/#12217 synthetic global carrier for skipped security-policy content,
// or "" when none is flagged.
//
// The flag is the compiler's fail-closed poison: policies_lower.go stamps such
// a rule with the __unsupported__ application sentinel so the Rust integrity
// preflight REJECTS THE WHOLE SNAPSHOT rather than arming a permit broader than
// the operator configured. So a config carrying this flag is one the dataplane
// is GUARANTEED to refuse — which makes it a usable local predicate for "this
// config cannot become the running snapshot" without a round trip to the
// helper.
//
// It walks BOTH policy shapes. A zone-pair rule and a global rule reach the
// poison through the same lowerer, so a walker that checked only
// `Security.Policies` would miss poisoned global policies — the exact miss that
// would let an unappliable rollback target through the #6707 gate. Returning
// the locator rather than a bare bool lets the caller name the offending rule
// to the operator; a rule with no zone context is labelled global.
func LenientDroppedPolicyLocator(cfg *Config) string {
	if cfg == nil {
		return ""
	}
	for _, zpp := range cfg.Security.Policies {
		if zpp == nil {
			continue
		}
		for _, pol := range zpp.Policies {
			if pol != nil && pol.LenientContentDropped {
				return fmt.Sprintf("from-zone %s to-zone %s policy %q",
					zpp.FromZone, zpp.ToZone, pol.Name)
			}
		}
	}
	for _, pol := range cfg.Security.GlobalPolicies {
		if pol != nil && pol.LenientContentDropped {
			return fmt.Sprintf("global policy %q", pol.Name)
		}
	}
	return ""
}

func toZoneLess12231(from string) string {
	return fmt.Sprintf("from-zone %q has no to-zone context; the policy context is skipped and not enforced (#12231)", from)
}

func nestedZonePolicyErrors12633(from string, toZone *Node) []string {
	if toZone == nil || !hasPolicyIntent12629(toZone) {
		return nil
	}
	if len(toZone.Keys) >= 2 {
		return []string{nestedZonePolicyError12633(from, toZone)}
	}
	var messages []string
	for _, child := range toZone.Children {
		if child.Name() == "policy" || !hasPolicyIntent12629(child) {
			continue
		}
		messages = append(messages, nestedZonePolicyErrorForDestination12633(from, child.Name()))
	}
	if len(messages) > 0 {
		return messages
	}
	return []string{nestedZonePolicyError12633(from, toZone)}
}

func nestedZonePolicyError12633(from string, toZone *Node) string {
	to := ""
	if toZone != nil && len(toZone.Keys) >= 2 {
		to = toZone.Keys[1]
	} else if toZone != nil {
		// `to-zone { B { policy ... } }` carries its destination as a
		// child name rather than a key; name the POLICY-BEARING child,
		// not merely the first (`to-zone { X; B { policy } }` denies under B).
		for _, child := range toZone.Children {
			if child.Name() != "policy" && hasPolicyIntent12629(child) {
				to = child.Name()
				break
			}
		}
		if to == "" && len(toZone.Children) > 0 && toZone.Children[0].Name() != "policy" {
			to = toZone.Children[0].Name()
		}
	}
	if to == "" {
		return policyAsDestinationZone12633(from, "policy")
	}
	return nestedZonePolicyErrorForDestination12633(from, to)
}

func nestedZonePolicyErrorForDestination12633(from, to string) string {
	return fmt.Sprintf(
		"security policies from-zone %q contains a NESTED `to-zone %s { ... }` block. "+
			"Junos models one COMBINED hierarchy, so this spelling is not implemented: it "+
			"compiles to zero zone-pairs and zero policies, and the pair falls through to "+
			"the default policy with nothing said. Write it as "+
			"`set security policies from-zone %s to-zone %s policy <name> ...` "+
			"(or the block form `from-zone %s to-zone %s { ... }`) (#7523)",
		from, to, from, to, from, to)
}

func policyAsDestinationZone12633(from, phantom string) string {
	return fmt.Sprintf("from-zone %q has `policy %s` where the to-zone destination belongs; the context is skipped and not enforced (#12633)", from, phantom)
}

// containerToZoneLess12231 describes a to-zone-less child of the from-zone
// container. A child spelled `to-zone` is the destination keyword written
// without a source zone (`from-zone { to-zone { B { ... } } }`), not a source
// zone named "to-zone".
func containerToZoneLess12231(from string) string {
	if from == "to-zone" {
		return "from-zone container has no source zone before to-zone; the policy context is skipped and not enforced (#12231)"
	}
	return toZoneLess12231(from)
}

// bodyHasToZoneLessPolicy12231 reports whether ctx carries a policy without a
// destination: a direct policy or one nested under a child other than to-zone.
func bodyHasToZoneLessPolicy12231(ctx *Node) bool {
	for _, c := range ctx.Children {
		switch c.Name() {
		case "policy":
			return true
		case "to-zone":
			continue
		}
		if len(c.FindChildren("policy")) > 0 {
			return true
		}
	}
	return false
}

// keysCarryToZone12231 detects #11346's mixed container/keyed spelling.
func keysCarryToZone12231(n *Node) (string, bool) {
	for i := 1; i+1 < len(n.Keys); i++ {
		if n.Keys[i] == "to-zone" {
			return n.Keys[i+1], true
		}
	}
	return "", false
}
