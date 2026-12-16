package config

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/psaab/xpf/pkg/geoip"
)

// policerMissingValueSuffix9882 marks an UnknownActions entry that is not an
// unrecognized token but a RECOGNIZED marking action without its value
// (`then { forwarding-class; }`). The entry reads "<action> (missing value)"
// and validateFirewallPolicerUnknownActionsStrict renders it with the
// requires-a-value message instead of the unknown-action one. One channel,
// two presentations: the strict/lenient doctrine and the gate ordering are
// identical either way (malformed `then` input is loud on both paths).
const policerMissingValueSuffix9882 = " (missing value)"

// policerThenExtras9882 returns the tokens a policer `then` action carries
// beyond its declared arity — mirroring thenActionExtras8971 for filter
// terms, including its bounds. Runs on the hoisted siblings, so a token
// naming a DECLARED action was already split into its own statement; what
// remains past the arity is either an unknown token or a value in a slot
// the action does not declare, and both must be loud rather than swallowed.
func policerThenExtras9882(child *Node, container *schemaNode) []string {
	if child == nil || len(child.Keys) < 2 {
		return nil
	}
	if container == nil {
		return nil
	}
	action := resolveSchemaChild(container, child.Keys[0])
	if action == nil || action.multi || len(action.children) > 0 || action.wildcard != nil {
		// Unknown keyword, a value list, or a container: not this reader's
		// business — the loop's own default arm reports an unknown head,
		// and reporting it twice would name the same token in two messages
		// (the #8971 rule, bound for bound).
		return nil
	}
	start := 1 + action.args
	if start >= len(child.Keys) {
		return nil
	}
	return append([]string(nil), child.Keys[start:]...)
}

// policerThenSawDiscard9882 reports whether `discard` was already authored in
// this policer's `then` (the ThenActions accumulated so far, across blocks and
// across firewall roots). The marking arms (loss-priority / forwarding-class)
// are LONE-ONLY: they must not overwrite an authored discard, or a
// discard+marking conflict downgraded to a warning on the lenient path stops
// dropping (base compiled discard+FC to discard in both orders, both families
// — measured on 92bf892c2 — while an unconditional arm meters when the marking
// is last). ThenActions still records the marking so the #8445 gate fires;
// only the ThenAction survivor is fenced. The gate-level poison
// (failClosedPolicerThenConflicts, #14443) covers the reverse order where the
// marking was authored before discard is seen.
func policerThenSawDiscard9882(actions []string) bool {
	for _, a := range actions {
		if a == "discard" {
			return true
		}
	}
	return false
}

// shieldThenActionValues9882 folds block-form values back into their head's
// Keys before hoistAndSplitRun8939 runs. A leaf whose declared arity is
// UNSATISFIED by its own Keys carries its values as children — the nodeVal
// contract (`loss-priority { high; }` reads "high" from Children[0]) — and
// the hoist would otherwise lift the value out as a sibling statement. That
// turned a marking into an unknown token (strict rejects a spelling the base
// accepted) while ThenAction fell back to the discard default (lenient flips
// meter-only traffic into dropped excess).
//
// Consumption is POSITIONAL (#9124: declared slots win even when the value
// spells a sibling): leading children fill unsatisfied value slots first,
// each folded key carrying its quote/bracket provenance with it (#8921:
// masks move with keys). Anything a consumed value itself carries — tail
// keys, subtree — is promoted to sibling position behind the head for the
// hoist to expand, so `loss-priority { high; low; }` keeps high as the value
// and flags low rather than losing either silently. Children beyond the
// satisfied arity are never values and stay nested for the hoist.
//
// Copy-on-write: heads that consume are rebuilt; every other node is shared
// with the input tree. Idempotent: a second pass finds every arity satisfied
// and returns the list unchanged.
//
// Applied to filter, policer, and three-color-policer `then` blocks, whose
// value readers all use nodeVal and declare the corresponding action arities.
// Other hoister call sites deliberately remain unchanged unless they gain an
// explicit reader for those block-form values.
func shieldThenActionValues9882(children []*Node, container *schemaNode) []*Node {
	if container == nil || len(children) == 0 {
		return children
	}
	out := make([]*Node, 0, len(children))
	for _, n := range children {
		if n == nil || len(n.Keys) == 0 || len(n.Children) == 0 {
			out = append(out, n)
			continue
		}
		head := resolveSchemaChild(container, n.Keys[0])
		if head == nil || head.args <= 0 {
			out = append(out, n)
			continue
		}
		need := head.args - (len(n.Keys) - 1)
		if need <= 0 {
			out = append(out, n)
			continue
		}
		// Fold leading key-carrying children into Keys until the arity is
		// satisfied; keyless children are degenerate (the parser never
		// emits them — #4827) and pass through nested for the hoist, which
		// keeps them as-is for the loop's default arm to report. What a
		// consumed value carried (tail keys, subtree) is promoted to
		// sibling position behind the head, so consumption never drops.
		newKeys := append([]string(nil), n.Keys...)
		var newQuoted, newBracketed []bool
		if n.KeysHaveQuoteProvenance() {
			newQuoted = append([]bool(nil), n.KeysQuoted...)
		}
		if len(n.KeysBracketed) == len(n.Keys) && len(n.Keys) > 0 {
			newBracketed = append([]bool(nil), n.KeysBracketed...)
		}
		var promoted, nested []*Node
		needLeft := need
		for _, c := range n.Children {
			if needLeft == 0 || c == nil || len(c.Keys) == 0 {
				nested = append(nested, c)
				continue
			}
			needLeft--
			newKeys = append(newKeys, c.Keys[0])
			if newQuoted != nil || c.KeysHaveQuoteProvenance() {
				for len(newQuoted) < len(newKeys)-1 {
					newQuoted = append(newQuoted, false)
				}
				newQuoted = append(newQuoted, c.KeyQuoted(0))
			}
			if newBracketed != nil || len(c.KeysBracketed) > 0 {
				for len(newBracketed) < len(newKeys)-1 {
					newBracketed = append(newBracketed, false)
				}
				newBracketed = append(newBracketed, c.KeyBracketed(0))
			}
			if len(c.Keys) > 1 {
				tail := &Node{Keys: append([]string(nil), c.Keys[1:]...), IsLeaf: true, Line: c.Line, Column: c.Column}
				tq := make([]bool, len(tail.Keys))
				tb := make([]bool, len(tail.Keys))
				for i := range tail.Keys {
					tq[i] = c.KeyQuoted(i + 1)
					tb[i] = c.KeyBracketed(i + 1)
				}
				tail.setKeysQuoted(tq)
				tail.setKeysBracketed(tb)
				promoted = append(promoted, tail)
			}
			promoted = append(promoted, c.Children...)
		}
		// Rebuild only if something was consumed; otherwise share the node.
		if needLeft == need {
			out = append(out, n)
			continue
		}
		rebuilt := &Node{
			Keys:       newKeys,
			IsLeaf:     len(nested) == 0,
			Annotation: n.Annotation,
			Inactive:   n.Inactive,
			Line:       n.Line,
			Column:     n.Column,
			Children:   nested,
		}
		rebuilt.setKeysQuoted(newQuoted)
		rebuilt.setKeysBracketed(newBracketed)
		out = append(out, rebuilt)
		out = append(out, promoted...)
	}
	return out
}

func compileFirewall(node *Node, fw *FirewallConfig) error {
	if fw.FiltersInet == nil {
		fw.FiltersInet = make(map[string]*FirewallFilter)
	}
	if fw.FiltersInet6 == nil {
		fw.FiltersInet6 = make(map[string]*FirewallFilter)
	}
	if fw.Policers == nil {
		fw.Policers = make(map[string]*PolicerConfig)
	}

	// Compile policer definitions. Reuses the existing entry when the same
	// policer is defined across two `firewall` roots (GPT-2): parseStatements
	// APPENDS a repeated top-level block rather than merging it, and
	// compileSections dispatches every root into this same map, so a fresh
	// struct per root would overwrite the first root's ThenActions/UnknownActions
	// and erase the conflict/unknown evidence before the gates run. The
	// three-color loop below already reuses; this mirrors it. Rates overwrite
	// per-field when present (Junos merge), the flag ORs, actions accumulate,
	// and ThenAction resolves last-wins in author order (with the lone-only FC
	// fence).
	for _, polInst := range namedInstances(node.FindChildren("policer")) {
		pol := fw.Policers[polInst.name]
		if pol == nil {
			pol = &PolicerConfig{
				Name:       polInst.name,
				ThenAction: "discard", // default action
			}
			fw.Policers[polInst.name] = pol
		}

		ifExceedingSchema := policerIfExceedingSchema9235()
		for _, ifExceeding := range polInst.node.FindChildren("if-exceeding") {
			if ifExceeding == nil {
				continue
			}
			// Expand chained leaves on the tolerant load/sync path.
			for _, child := range expandRunChildren9235(
				packedBody(ifExceeding, ifExceedingSchema).Children, ifExceedingSchema,
			) {
				switch child.Name() {
				case "bandwidth-limit":
					if v := nodeVal(child); v != "" {
						pol.BandwidthLimit = parseBandwidthLimit(v)
					}
				case "burst-size-limit":
					if v := nodeVal(child); v != "" {
						pol.BurstSizeLimit = parseBurstSizeLimit(v)
					}
				case "pps-limit":
					if v := nodeVal(child); v != "" {
						pol.PpsLimit = parseBurstSizeLimit(v)
					}
				case "burst-packets":
					if v := nodeVal(child); v != "" {
						pol.BurstPackets = parseBurstSizeLimit(v)
					}
				}
			}
		}

		// M2 (#3850 mirror): read EVERY `then` block. FindChild-first
		// silently dropped the second block (`then {discard;}
		// then {foo;}` committed clean), exactly the duplicate-block hole
		// #3842 closed for filter terms. Actions accumulate across blocks;
		// a terminal resolves last-wins in block order (Junos merges
		// duplicate stanzas).
		for _, thenNode := range polInst.node.FindChildren("then") {
			// #9882: leaf form. `then foo;` (packed single) never folds — the
			// fold only fires when the head names a DECLARED child
			// (normalizeCompactNodes) — so the node stays Keys=["then","foo"]
			// with no children and a children-only walk sees nothing: the
			// typo would bypass UnknownActions exactly as before the fix.
			// Walk the Keys tail like compileFilterThen's leaf path does
			// (#2399), with the same arg consumption and the same default
			// arm. GPT-3: read the tail EVEN WHEN the node carries children
			// (`then foo { discard; }` is Keys=["then","foo"] with a child —
			// IsLeaf false — and skipping it lets foo bypass while the child
			// processes discard). A merged tail-with-children is read by BOTH
			// halves, which is correct — both are authored intent (the #3842
			// accumulate-everything philosophy). Legitimate elided shapes
			// (`then loss-priority { high; }`) are folded by the normalizer
			// before this runs, so a surviving tail+children is malformed.
			if len(thenNode.Keys) >= 2 {
				keys := thenNode.Keys[1:]
				for i := 0; i < len(keys); i++ {
					k := keys[i]
					arg := func() string {
						if i+1 < len(keys) {
							i++
							return keys[i]
						}
						return ""
					}
					switch k {
					case "discard":
						pol.ThenActions = append(pol.ThenActions, "discard")
						pol.ThenAction = "discard"
					case "loss-priority":
						pol.ThenActions = append(pol.ThenActions, "loss-priority")
						if v := arg(); v != "" {
							if !policerThenSawDiscard9882(pol.ThenActions) {
								pol.ThenAction = "loss-priority " + v
							}
						} else {
							pol.UnknownActions = append(pol.UnknownActions, "loss-priority"+policerMissingValueSuffix9882)
						}
					case "forwarding-class":
						pol.ThenActions = append(pol.ThenActions, "forwarding-class")
						if v := arg(); v != "" {
							// LONE-ONLY (GPT-1): never overwrite an authored discard —
							// see policerThenSawDiscard9882.
							if !policerThenSawDiscard9882(pol.ThenActions) {
								pol.ThenAction = "forwarding-class " + v
							}
						} else {
							pol.UnknownActions = append(pol.UnknownActions, "forwarding-class"+policerMissingValueSuffix9882)
						}
					case "dscp":
						pol.ThenActions = append(pol.ThenActions, "dscp")
						if v := arg(); v != "" {
							if !policerThenSawDiscard9882(pol.ThenActions) {
								pol.ThenAction = "dscp " + v
							}
						} else {
							pol.UnknownActions = append(pol.UnknownActions, "dscp"+policerMissingValueSuffix9882)
						}
					default:
						pol.UnknownActions = append(pol.UnknownActions, k)
					}
				}
			}
			// #9882: expand a one-line run before walking. `then
			// forwarding-class af11 loss-priority high;` (and the flat-set
			// single command) nests or packs the later statements where a
			// children-only walk keeps just the head — a silent loss on the
			// lenient path and, for the flat-set shape, on strict too. The
			// hoist is a no-op for the canonical separate-statement shapes.
			thenSchema := policerThenSchema9882()
			// Shield block-form values BEFORE the hoist lifts nested runs:
			// `loss-priority { high; }` carries its value as a child and
			// the hoist would otherwise promote it to a sibling unknown.
			children := shieldThenActionValues9882(thenNode.Children, thenSchema)
			for _, child := range hoistAndSplitRun8939(children, thenSchema) {
				// #8445: record what was AUTHORED before applying last-wins.
				// The gate's question is which actions were written, not which
				// one survived.
				switch child.Name() {
				case "discard", "loss-priority", "forwarding-class", "dscp":
					pol.ThenActions = append(pol.ThenActions, child.Name())
				default:
					// #9882: record the unknown `then` token for the strict commit
					// gate instead of dropping it — the policer path never got the
					// UnknownActions channel filter terms got in #2399, so a typo
					// kept the "discard" default with zero diagnostic. Kept OUT of
					// ThenActions, which feeds the #8445 terminal-vs-marking gate
					// and classifies known actions only.
					pol.UnknownActions = append(pol.UnknownActions, child.Name())
				}
				switch child.Name() {
				case "discard":
					pol.ThenAction = "discard"
				case "loss-priority":
					if v := nodeVal(child); v != "" {
						if !policerThenSawDiscard9882(pol.ThenActions) {
							pol.ThenAction = "loss-priority " + v
						}
					} else {
						// M1: a marking without a value is malformed, not a
						// silent discard — flag it for the gate. (Hierarchical
						// strict rejects first at SchemaValidate arity; this
						// covers flat-set and the lenient path.)
						pol.UnknownActions = append(pol.UnknownActions, "loss-priority"+policerMissingValueSuffix9882)
					}
				case "forwarding-class":
					// #9882: Junos mark-and-forward. The dataplane does not act on
					// the marking, so this compiles to meter-only (DiscardExcess
					// stays false) — exactly what the #8445 message promises for
					// the lone-forwarding-class spelling. Before this arm the
					// statement was recorded but never acted on, so ThenAction
					// kept the "discard" default and the policer dropped traffic
					// the operator asked to be marked and forwarded.
					// LONE-ONLY (GPT-1): never overwrite an authored discard —
					// see policerThenSawDiscard9882.
					if v := nodeVal(child); v != "" {
						if !policerThenSawDiscard9882(pol.ThenActions) {
							pol.ThenAction = "forwarding-class " + v
						}
					} else {
						// M1: see loss-priority above.
						pol.UnknownActions = append(pol.UnknownActions, "forwarding-class"+policerMissingValueSuffix9882)
					}
				case "dscp":
					if v := nodeVal(child); v != "" {
						if !policerThenSawDiscard9882(pol.ThenActions) {
							pol.ThenAction = "dscp " + v
						}
					} else {
						pol.UnknownActions = append(pol.UnknownActions, "dscp"+policerMissingValueSuffix9882)
					}
				}
				// #9882: tokens fused past the action's declared arity are
				// unknown, not values — `then { discard foo; }` must not
				// swallow `foo` any more than `then { foo; }` does. Runs on
				// the hoisted siblings, so a DECLARED trailing action was
				// already split into its own statement and only the
				// genuinely extra tokens land here (the #8971 shape).
				if extras := policerThenExtras9882(child, thenSchema); len(extras) > 0 {
					pol.UnknownActions = append(pol.UnknownActions, extras...)
				}
			}
		}

		// Check for logical-interface-policer flag (ORs across roots — see above).
		if polInst.node.FindChild("logical-interface-policer") != nil {
			pol.LogicalInterfacePolicer = true
		}
		// Already in fw.Policers (set at creation above); no trailing write —
		// the three-color shape. A name-keyed overwrite here is what erased
		// cross-root evidence before the gates (GPT-2).
	}

	// Compile three-color policer definitions
	if fw.ThreeColorPolicers == nil {
		fw.ThreeColorPolicers = make(map[string]*ThreeColorPolicerConfig)
	}
	for _, tcpInst := range namedInstances(node.FindChildren("three-color-policer")) {
		tcp := fw.ThreeColorPolicers[tcpInst.name]
		if tcp == nil {
			tcp = &ThreeColorPolicerConfig{
				Name:       tcpInst.name,
				ThenAction: "discard",
			}
			fw.ThreeColorPolicers[tcpInst.name] = tcp
		}

		singleRateSchema := refThreeColorSingleRate.resolve()
		singleRates := tcpInst.node.FindChildren("single-rate")
		if len(singleRates) > 0 {
			tcp.SingleRateConfigured = true
			tcp.TwoRate = false
		}
		for _, sr := range singleRates {
			for _, child := range expandRunChildren9235(
				packedBody(sr, singleRateSchema).Children, singleRateSchema,
			) {
				switch child.Name() {
				case "color-blind":
					tcp.ColorBlind = true
					tcp.ColorBlindConfigured = true
				case "color-aware":
					tcp.ColorAwareConfigured = true
				case "committed-information-rate":
					if v := nodeVal(child); v != "" {
						tcp.CIR = parseBandwidthLimit(v)
					}
				case "committed-burst-size":
					if v := nodeVal(child); v != "" {
						tcp.CBS = parseBurstSizeLimit(v)
					}
				case "excess-burst-size":
					if v := nodeVal(child); v != "" {
						tcp.PBS = parseBurstSizeLimit(v)
					}
				}
			}
		}

		twoRateSchema := refThreeColorTwoRate.resolve()
		twoRates := tcpInst.node.FindChildren("two-rate")
		if len(twoRates) > 0 {
			tcp.TwoRateConfigured = true
			tcp.TwoRate = true
		}
		for _, tr := range twoRates {
			for _, child := range expandRunChildren9235(
				packedBody(tr, twoRateSchema).Children, twoRateSchema,
			) {
				switch child.Name() {
				case "color-blind":
					tcp.ColorBlind = true
					tcp.ColorBlindConfigured = true
				case "color-aware":
					tcp.ColorAwareConfigured = true
				case "committed-information-rate":
					if v := nodeVal(child); v != "" {
						tcp.CIR = parseBandwidthLimit(v)
					}
				case "committed-burst-size":
					if v := nodeVal(child); v != "" {
						tcp.CBS = parseBurstSizeLimit(v)
					}
				case "peak-information-rate":
					if v := nodeVal(child); v != "" {
						tcp.PIR = parseBandwidthLimit(v)
					}
				case "peak-burst-size":
					if v := nodeVal(child); v != "" {
						tcp.PBS = parseBurstSizeLimit(v)
					}
				}
			}
		}

		// M2 (#3850 mirror): read EVERY `then` block — see the policer loop.
		for _, thenNode := range tcpInst.node.FindChildren("then") {
			// #9882: leaf form — see the policer loop above. `then foo;` never
			// folds, so without this walk the typo bypasses UnknownActions.
			// GPT-3: tail read even when non-leaf — see the policer loop above.
			if len(thenNode.Keys) >= 2 {
				keys := thenNode.Keys[1:]
				for i := 0; i < len(keys); i++ {
					k := keys[i]
					arg := func() string {
						if i+1 < len(keys) {
							i++
							return keys[i]
						}
						return ""
					}
					switch k {
					case "discard":
						tcp.ThenActions = append(tcp.ThenActions, "discard")
						tcp.ThenAction = "discard"
					case "loss-priority":
						tcp.ThenActions = append(tcp.ThenActions, "loss-priority")
						if v := arg(); v != "" {
							if !policerThenSawDiscard9882(tcp.ThenActions) {
								tcp.ThenAction = "loss-priority " + v
							}
						} else {
							tcp.UnknownActions = append(tcp.UnknownActions, "loss-priority"+policerMissingValueSuffix9882)
						}
					case "forwarding-class":
						tcp.ThenActions = append(tcp.ThenActions, "forwarding-class")
						if v := arg(); v != "" {
							// LONE-ONLY (GPT-1): see the policer loop above.
							if !policerThenSawDiscard9882(tcp.ThenActions) {
								tcp.ThenAction = "forwarding-class " + v
							}
						} else {
							tcp.UnknownActions = append(tcp.UnknownActions, "forwarding-class"+policerMissingValueSuffix9882)
						}
					default:
						tcp.UnknownActions = append(tcp.UnknownActions, k)
					}
				}
			}
			// #9882: expand a one-line run — see the policer loop above.
			thenSchema := threeColorPolicerThenSchema9882()
			children := shieldThenActionValues9882(thenNode.Children, thenSchema)
			for _, child := range hoistAndSplitRun8939(children, thenSchema) {
				// #8445: see the policer loop above — identical last-wins switch,
				// identical authored set. #9882: identical UnknownActions channel
				// and identical forwarding-class arm.
				switch child.Name() {
				case "discard", "loss-priority", "forwarding-class":
					tcp.ThenActions = append(tcp.ThenActions, child.Name())
				default:
					// #9882: see the policer loop above.
					tcp.UnknownActions = append(tcp.UnknownActions, child.Name())
				}
				switch child.Name() {
				case "discard":
					tcp.ThenAction = "discard"
				case "loss-priority":
					if v := nodeVal(child); v != "" {
						if !policerThenSawDiscard9882(tcp.ThenActions) {
							tcp.ThenAction = "loss-priority " + v
						}
					} else {
						// M1: see the policer loop above.
						tcp.UnknownActions = append(tcp.UnknownActions, "loss-priority"+policerMissingValueSuffix9882)
					}
				case "forwarding-class":
					// #9882: see the policer loop above — Junos mark-and-forward,
					// meter-only on this dataplane. The Go capability gate and
					// the Rust shape check both admit the marking (the #9503
					// pattern), and the #9503 advisory already warns it is inert.
					// LONE-ONLY (GPT-1): see the policer loop above.
					if v := nodeVal(child); v != "" {
						if !policerThenSawDiscard9882(tcp.ThenActions) {
							tcp.ThenAction = "forwarding-class " + v
						}
					} else {
						// M1: see the policer loop above.
						tcp.UnknownActions = append(tcp.UnknownActions, "forwarding-class"+policerMissingValueSuffix9882)
					}
				}
				// #9882: fused tokens past the arity — see the policer loop.
				if extras := policerThenExtras9882(child, thenSchema); len(extras) > 0 {
					tcp.UnknownActions = append(tcp.UnknownActions, extras...)
				}
			}
		}
	}

	// #4535: a three-color policer with NEITHER `color-blind` nor
	// `color-aware` configured defaults to COLOR-BLIND mode, matching
	// Junos (which accepts and enforces such a policer). Without this
	// default the snapshot carries color_blind=false, which the userspace
	// capability gate (userspaceSupportsThreeColorPolicers) treats as
	// unsupported color-aware mode and disarms the WHOLE dataplane
	// (ForwardingSupported=false) — refusing a valid Junos config outright.
	// Applied after all instances merge so a color statement split across
	// set-lines / firewall blocks is fully observed first. Only the
	// UNSPECIFIED case changes: explicit `color-aware` keeps ColorBlind
	// false (its documented unsupported-mode disarm is unchanged),
	// explicit `color-blind` keeps it true.
	for _, tcp := range fw.ThreeColorPolicers {
		if tcp == nil {
			continue
		}
		if !tcp.ColorBlindConfigured && !tcp.ColorAwareConfigured {
			tcp.ColorBlind = true
		}
	}
	// #9883: the schema-declared `firewall family` set — the SAME
	// firewallFamilyPermitted9017 source the #9017 token gate reads, built once
	// here so the af loop below consults it without re-allocating. Declaring a
	// fourth family permits it in the #9017/#3884/#4296 gates automatically; a
	// hardcoded list would be a second place to remember. The dest switch below
	// still needs an explicit arm for the new family (SPARK-F2) — until then it
	// inherits the IPv4 default, which TestDeclaredFamilyDestArms9883 forbids.
	firewallPermitted := firewallFamilyPermitted9017()

	for _, familyNode := range node.FindChildren("family") {
		// The shared extractor: the token installed under is always a token
		// the #9017 gate judged (effective token plus trailing tokens on
		// structured nodes), so gate and compiler cannot disagree on any
		// shape — including a malformed multi-key child, whose residue the
		// quarantine below also consults.
		for _, m := range familyMembers(familyNode) {
			afNode, af := m.AfNode, m.Af
			// #9883 QUARANTINE: an address-family token the schema does not
			// declare (a typo like `inett`, or a not-yet-modelled family)
			// compiles to NOTHING — out of BOTH pools — as does a
			// structured member carrying an undeclared trailing token. The
			// old default-fold installed the braced spelling into the IPv4
			// pool on the tolerant path while the #9017 warning told the
			// operator it enforces no rule at all — an inverted diagnostic.
			// Skipping makes the message true on every route. An interface
			// hook naming the quarantined filter dangles: strict already
			// rejects the token, and on the tolerant path the #3296 reference
			// gate warns. Per #3296, the userspace snapshot-integrity backstop
			// then refuses to publish such a broken snapshot (fail-closed, prior
			// state kept — proven in #3296, not re-proven here; this PR pins the
			// backstop INPUT: pools empty + hook dangling + both warnings) — the
			// hook never degrades to Accept on the userspace path. The kernel lo0
			// path fails closed separately via the dangling pre-check in
			// applyLo0Filter (fence on cold-start, retain on existing-state).
			if firewallFamilyQuarantined9883(m, firewallPermitted) {
				continue
			}
			// #4287: a Junos `family any` filter is protocol-independent —
			// it matches BOTH IPv4 and IPv6. Folding it into FiltersInet
			// only (the pre-#4287 behavior for every non-inet6 family) lost
			// its IPv6 arm: a `family any` discard/deny filter enforced on
			// v4 only silently let v6 through (a security fail-open). Compile
			// it into BOTH pools so the deny applies to both families. The
			// #3884 cross-family same-name collision gate
			// (validateFirewallFilterFamilyCollisionsAST) now also treats an
			// `any`+`inet6` same-name reuse as a collision, since `any` folds
			// into FiltersInet6 too — a name shared with a distinct inet6
			// filter would otherwise silently overwrite in FiltersInet6.
			// #9883 SPARK-F2: the IPv4 default is for "inet" ONLY. A 4th DECLARED
			// family MUST add an explicit dest arm here — it must NOT silently
			// inherit the IPv4 fold (that would reintroduce the pre-#9883
			// wrong-pool compile for the new family). TestDeclaredFamilyDestArms9883
			// fails if a declared family lacks an explicit arm.
			var dests []map[string]*FirewallFilter
			switch af {
			case "inet":
				dests = []map[string]*FirewallFilter{fw.FiltersInet}
			case "inet6":
				dests = []map[string]*FirewallFilter{fw.FiltersInet6}
			case "any":
				dests = []map[string]*FirewallFilter{fw.FiltersInet, fw.FiltersInet6}
			case "bridge", "ethernet-switching":
				if fw.FiltersBridge == nil {
					fw.FiltersBridge = make(map[string]*FirewallFilter)
				}
				dests = []map[string]*FirewallFilter{fw.FiltersBridge}
			default:
				// Unreachable today: the quarantine above skips every undeclared
				// token, and the declared families are inet/inet6/any/bridge/
				// ethernet-switching. Any future declared family lands here until
				// it gets its own arm — fold into IPv4 (the pre-quarantine
				// default) so the filter still installs somewhere rather than
				// voiding silently; the dest-arms test forces the explicit arm
				// at dev time.
				dests = []map[string]*FirewallFilter{fw.FiltersInet}
			}

			for _, filterInst := range namedInstances(afNode.FindChildren("filter")) {
				filter := &FirewallFilter{Name: filterInst.name}
				// #19447: preserve the authored `family any` origin across the
				// dual-compile into FiltersInet and FiltersInet6 (and across
				// cloneFirewallFilter16001) so downstream policer compilers
				// bind both arms to one shared bucket instead of 2x aggregate.
				if af == "any" {
					filter.OriginFamily = "any"
				}

				// #4316 (fable-167 F-3a): record interface-specific so the
				// commit advisory can flag the single-shared-counter divergence.
				if filterInst.node.FindChild("interface-specific") != nil {
					filter.InterfaceSpecific = true
				}

				termNodes := filterInst.node.FindChildren("term")
				// A child block with one key (for example `T { ... }`) carries an
				// explicit nested term name. Multi-key children under a one-key
				// `term` container are instead nameless statements whose leading
				// value tokens could be consumed as a term name by lowering.
				namelessTermNodes := firewallNamelessTermNodes(termNodes)
				for _, termInst := range namedInstances(termNodes) {
					term := &FirewallFilterTerm{
						Name: termInst.name,
					}
					// #10294: inspect the instance's value tail, not a fixed
					// Keys[2] offset. Named terms use [term, NAME, ...]; children
					// of a one-key `term` container with multiple keys are marked
					// nameless above before lowering. Any remaining term-level
					// compact tail other than `from` or `then` is never read.
					tail := instanceValueTail(termInst.node, termInst.name)
					if len(tail) > 0 {
						switch tail[0] {
						case "from", "then":
						default:
							term.unknownChildren = append(term.unknownChildren, tail[0])
						}
					}
					for _, child := range termInst.node.Children {
						switch child.Name() {
						case "from", "then":
						default:
							term.unknownChildren = append(term.unknownChildren, child.Name())
						}
					}
					// A one-key `term` container has no term name. Its children
					// are misread by namedInstances as terms named after their
					// first token (for example `term { foo; }` becomes term
					// "foo"). Mark those instances so strict/tolerant validation
					// rejects the nameless container, including when it has no
					// tail or its child is a multi-key block.
					if _, nameless := namelessTermNodes[termInst.node]; nameless {
						term.nameless = true
					}
					// #3850: apply EVERY `from {}` block, not just the first via
					// FindChild — a duplicate block (a `load merge`/`load
					// override` that splits its conditions, or a hierarchical
					// config authored twice) must AND-combine every condition,
					// never be dropped (a fail-open widening of the term match).
					// compileFilterFrom accumulates into term. Flat-set is
					// unaffected: SetPath merges duplicate containers into one
					// node (ast_edit.go), so this only changes the hierarchical
					// (parser / load merge) shape.
					// #6685: `term t1 then discard;` packs the term body onto the
					// term node's Keys, leaving Children empty — the term compiled
					// with an EMPTY Action, so a discard did not discard while the
					// term still existed and still matched.
					termSchema := schemaForPath("firewall", "family", af, "filter", "term")
					termBody := packedBody(termInst.node, termSchema)

					fromSchema := schemaForPath("firewall", "family", af, "filter", "term", "from")
					var rangeNames map[string]bool
					fromNodes, _ := firewallTermFromNodes(termInst.node, termSchema)
					for _, fromNode := range fromNodes {
						// A `from` written as a one-line STATEMENT inside the term
						// block — `term t1 { from protocol tcp; }` — packs the
						// condition onto the from node's own Keys, exactly as the
						// term-level packing does one level up. compileFilterFrom
						// reads children, so the condition was dropped and the term
						// matched EVERYTHING. Found by comparing the two spellings
						// for #6685, where this is the NESTED side.
						rangeNames = compileFilterFrom(packedBody(fromNode, fromSchema),
							term, af, rangeNames)
					}
					// Finalize only after all same-name range fragments have
					// merged, including fragments in later `from` blocks (#9899).
					if fm := term.FlexMatch; fm != nil {
						if fm.BitLength == 0 {
							fm.BitLength = 32
						}
						// #15943 (H12-01): only an UNSET mask gets the default;
						// an explicit match-mask 0x0 must survive.
						if !fm.MaskSet && fm.Mask == 0 {
							// #3203/#14634: default mask covers the field's
							// BitLength bits. Stored field-aligned (low bits);
							// each matcher boundary MSB-aligns the pair into
							// the ceil-byte window (#14634).
							if fm.BitLength >= 32 {
								fm.Mask = 0xFFFFFFFF
							} else {
								fm.Mask = uint32(1)<<fm.BitLength - 1
							}
						}
					}
					// #9875: record the value-bearing `from` leaves this term
					// WROTE but left EMPTY (`from protocol;`, #8480) — the
					// F-005 half of the tolerant-path widening. Post-compile a
					// valueless leaf and an omitted one are byte-identical
					// empty slices, so the marker must be captured from the AST
					// here, before the node is out of scope. This calls the SAME
					// firewallTermValuelessFromLeaves helper on the SAME raw
					// term node (termInst.node, NOT the packed termBody) the
					// #8480 pre-walk gate walks, with the SAME from-schema
					// compileFilterFrom is lowered with two statements above —
					// packing copies and never mutates, so gate and marker see
					// identical input (including packed tails, which the helper
					// expands via packedBody rather than relying on the
					// compact normalizer's scope admitting the pair) and the
					// recorded set can never drift from the strict-reject set.
					// Before #10071/#10072, term-level packed valueless and
					// unknown leaves escaped BOTH the gate and this recording
					// identically (strict-path packing defects, not a
					// marker/gate divergence). Their fixes now surface the
					// packed leaves to the strict gate and marker view. The
					// snapshot builder, the lo0 mirror and the PBR classifier
					// fail the term closed on this field; the strict path
					// rejects it in pre-walk before compilation, so a committed
					// config never carries it.
					term.ValuelessFrom = firewallTermValuelessFromLeaves(termInst.node,
						schemaForPath("firewall", "family", af, "filter", "term", "from"))

					// #3850: apply EVERY `then {}` block. compileFilterThen
					// accumulates modifiers (count/log/forwarding-class/...); a
					// terminal action (accept/discard/reject) resolves last-wins
					// across blocks (Junos merges duplicate stanzas), so the
					// second block's action is applied, never silently dropped.
					// Each routing-instance target is recorded separately so the
					// validator can reject distinct FBF destinations.
					for _, thenNode := range termBody.FindChildren("then") {
						compileFilterThen(thenNode, term)
					}
					// #16533: when packedBody declined the term tail (an
					// unmodelled `then` token such as a `dicsard` typo or
					// `sample`), termBody carries no `then` child at all, so
					// the loop above never ran and the term compiled with
					// Action "" — terminating Accept in Rust. Re-scan the raw
					// packed `then` segment(s) exactly as the #10071 `from`
					// re-scan does, so every unrecognised token lands in
					// UnknownActions (strict rejects naming it; tolerant
					// failClosedUnknownFilterAction forces discard). Only
					// when the packed expansion declined: if it succeeded,
					// the `then` nodes above already own the tail.
					if termBody == termInst.node {
						for _, thenNode := range firewallPackedTermThenNodes(termInst.node, termSchema) {
							compileFilterThen(thenNode, term)
						}
					}
					// An unknown action must dominate a recognized terminal action
					// in any later duplicate then block, so fail closed only after
					// all blocks have contributed their tokens and actions.
					failClosedUnknownFilterAction(term)

					// #3076: a tcp-flags expression the dataplane cannot enforce
					// (disjunction, a negated group, an unknown flag, or a
					// self-contradictory required/forbidden pair) is rejected —
					// without a reject such an expression committed cleanly and
					// the constraint was silently dropped on the wire (fail-open).
					// #4953: the reject moved OUT of the section compiler and into
					// the strict/tolerant gate validateFirewallTCPFlagsStrict
					// (runUniformGates) so the commit / commit-check path still
					// hard-rejects but the load / peer-sync path downgrades to a
					// warning — an already-persisted or peer-synced config an
					// older binary accepted still BOOTS (#1960 no-brick). The term
					// keeps its raw (unparseable) TCPFlags, which the userspace
					// snapshot builder detects and marks TCPFlagsUnparseable so the
					// Rust filter compiler fails the term CLOSED (#3367) — the raw
					// value IS the deny sentinel, never widening to match-all.

					filter.Terms = append(filter.Terms, term)
				}

				// #15997: a name recorded as colliding on the tolerant path
				// is quarantined out of BOTH pools — neither the discard nor
				// the accept winner stays enforceable. A referencing hook
				// then dangles and the #3296 snapshot-integrity backstop
				// refuses it fail-closed.
				if _, colliding := fw.CollidingNames[filter.Name]; colliding {
					continue
				}
				for i, dest := range dests {
					if i == 0 {
						dest[filter.Name] = filter
					} else {
						// #16001: a dual-compiled (`family any`) filter is
						// ONE object in both pools today, so a per-pool
						// marker would leak to the covered arm. Give each
						// later pool its own copy (terms included) so
						// per-pool state can diverge; field values are
						// identical at this point.
						dest[filter.Name] = cloneFirewallFilter16001(filter)
					}
				}
			}
		}
	}
	return nil
}

// validateFirewallFilterFamilyCollisionsAST walks every top-level `firewall`
// node and rejects a firewall-filter NAME reused across two DIFFERENT non-inet6
// families (#3884, fable-review-161 F-030).
//
// compileFirewall selects the destination map with `dest := fw.FiltersInet`
// (compiler_firewall.go) and only switches to fw.FiltersInet6 when the family
// is literally "inet6" — so every DECLARED non-inet6 family (inet, any) folds
// into the single fw.FiltersInet pool, then writes `dest[filter.Name] =
// filter` unconditionally. An UNDECLARED token (a typo like `inett`, or a
// not-yet-modelled family) is QUARANTINED by compileFirewall (#9883): it
// compiles to NOTHING, out of both pools, so it neither folds nor collides
// and this gate ignores it. A same-name filter authored under a second
// DECLARED family therefore silently OVERWRITES the first (last-write-wins).
// If `family inet filter blockX { ... then discard; }` is
// followed by `family any filter blockX { ... then accept; }`, the effective
// IPv4 filter becomes accept-all — a deny silently downgraded to an accept
// (a security fail-open).
//
// Downstream consumers reference filters by NAME within the inet (V4) / inet6
// (V6) buckets only — an interface unit's FilterInputV4 resolves against
// fw.FiltersInet, FilterInputV6 against fw.FiltersInet6 (compiler_validate_warn.go,
// routing/rules.go, dataplane/userspace/filters.go). There is no family
// dimension in the reference, so once two DECLARED non-inet6 families share a
// name the map cannot disambiguate them — the reuse is genuinely ambiguous.
// Junos namespaces firewall filters per family; xpf folds them, so it rejects
// the reuse fail-closed instead of resolving it by arbitrary map-write order.
//
// FiltersInet6 holds `family inet6` filters AND the v6 arm of `family any`
// filters (#4287 dual-compiles `any` into BOTH pools), so a name shared
// between family inet and family inet6 still lands in two DIFFERENT maps per
// arm and does NOT collide — that legitimate dual-stack case (the same filter
// name for the V4 and V6 path) is preserved. Flagged: a name under >= 2
// distinct DECLARED non-inet6 families (inet/any overwrite in FiltersInet),
// and a name under BOTH any and inet6 (overwrite in FiltersInet6 via the
// dual-compile — the any+inet6 cross-check below).
//
// Strict path (commit / commit-check, lenient=false): the first collision is a
// hard compile error naming the offending filter and its families. Lenient path
// (load / peer-sync, lenient=true): every collision is returned as a warning
// plus the colliding-name set, which the caller returns in
// preWalkResult; compileExpanded stamps it on
// Firewall.CollidingNames and compileFirewall omits those names from both
// pools (#15997), so no last-write-wins winner stays enforceable. Duplicates
// with identical family-resolved effective compiled form are excluded by
// the caller-side prune. Compilation still
// succeeds so an already-persisted config BOOTS (#1960 / #3261).
//
// The traversal mirrors compileFirewall's family/filter walk exactly (BOTH AST
// shapes: hierarchical `family inet { filter ... }` and the set-command
// `family { inet { filter ... } }`), and aggregates across every top-level
// `firewall {}` block because compileFirewall compiles each into the same
// fw.FiltersInet map — a collision split across two blocks is just as real.
func validateFirewallFilterFamilyCollisionsAST(nodes []*Node, lenient bool) ([]string, map[string]struct{}, error) {
	colliding := map[string]struct{}{}
	// filterFamilies[name] = the ordered set of DISTINCT non-inet6 families that
	// define a filter of this name (all folding into the shared FiltersInet pool).
	filterFamilies := map[string][]string{}
	// order preserves first-seen filter-name order for a deterministic error.
	order := []string{}
	// inet6Names records filter names defined under `family inet6` (their own
	// FiltersInet6 pool). #4287 compiles a `family any` filter into BOTH pools,
	// so an `any` name that ALSO names a distinct inet6 filter now collides in
	// FiltersInet6 — tracked here and flagged below.
	inet6Names := map[string]bool{}
	// #19575: `family bridge` and `family ethernet-switching` compile into their
	// own `FiltersBridge` pool — track cross-family collisions ONLY between those
	// two L2 aliases, never against `family inet` or `family inet6`.
	bridgeFamilies := map[string][]string{}
	bridgeOrder := []string{}
	recordBridge := func(name, fam string) {
		for _, f := range bridgeFamilies[name] {
			if f == fam {
				return
			}
		}
		if len(bridgeFamilies[name]) == 0 {
			bridgeOrder = append(bridgeOrder, name)
		}
		bridgeFamilies[name] = append(bridgeFamilies[name], fam)
	}
	// #9883: undeclared families are quarantined out of both pools by
	// compileFirewall, so they can neither overwrite nor duplicate — this gate
	// ignores them (the #9017 token gate names the typo instead). Without the
	// skip, `inett/X` + `inet/X` would warn here about a silent overwrite that
	// no longer happens, contradicting the token warning on the same config.
	firewallPermitted := firewallFamilyPermitted9017()

	// #8426: definitions per (family, name). `filterFamilies` above is a set of
	// DISTINCT families and therefore CANNOT see a second definition inside one
	// family — the `return` below is what discards it, deliberately, because the
	// #3884 gate it feeds is about cross-family reuse. That leaves the
	// same-family duplicate unguarded, and it reaches the same unconditional
	// `dest[filter.Name] = filter` with the same consequence the #3884 message
	// describes: the later block replaces the earlier WHOLE, so a `then discard`
	// can silently become accept-all.
	//
	// Tracked for inet6 too. inet6 filters live in their own FiltersInet6 pool
	// so they cannot collide cross-family — but the write into that pool is the
	// same last-writer-wins, and `inet6Names` is a bool set that cannot count.
	seenInFamily := map[string]map[string]bool{}
	dupFamilies := map[string][]string{}
	dupOrder := []string{}
	noteDup := func(name, fam string) {
		if seenInFamily[fam] == nil {
			seenInFamily[fam] = map[string]bool{}
		}
		if !seenInFamily[fam][name] {
			seenInFamily[fam][name] = true
			return
		}
		for _, f := range dupFamilies[name] {
			if f == fam {
				return // this (name, family) duplicate already recorded
			}
		}
		if len(dupFamilies[name]) == 0 {
			dupOrder = append(dupOrder, name)
		}
		dupFamilies[name] = append(dupFamilies[name], fam)
	}

	record := func(name, fam string) {
		for _, f := range filterFamilies[name] {
			if f == fam {
				return // same family already recorded — not a cross-family reuse
			}
		}
		if len(filterFamilies[name]) == 0 {
			order = append(order, name)
		}
		filterFamilies[name] = append(filterFamilies[name], fam)
	}

	for _, fwNode := range nodes {
		if fwNode.Name() != "firewall" {
			continue
		}
		for _, familyNode := range fwNode.FindChildren("family") {
			// The shared extractor (see compileFirewall): same members, same
			// tokens, same quarantine verdict — this gate cannot see a
			// family the compiler installs differently.
			for _, m := range familyMembers(familyNode) {
				afNode, af := m.AfNode, m.Af
				if firewallFamilyQuarantined9883(m, firewallPermitted) {
					continue // #9883: compiles to NOTHING, cannot collide
				}
				if af == "inet6" {
					// Its own dest map (FiltersInet6). It cannot collide with
					// the FiltersInet pool, but #4287 dual-applies `family any`
					// into FiltersInet6 too, so record inet6 names for the
					// any+inet6 cross-check below.
					for _, filterInst := range namedInstances(afNode.FindChildren("filter")) {
						if filterInst.name != "" {
							noteDup(filterInst.name, "inet6")
							inet6Names[filterInst.name] = true
						}
					}
					continue
				}
				if isBridgeFirewallFamily19575(af) {
					for _, filterInst := range namedInstances(afNode.FindChildren("filter")) {
						if filterInst.name != "" {
							noteDup(filterInst.name, af)
							recordBridge(filterInst.name, af)
						}
					}
					continue
				}
				for _, filterInst := range namedInstances(afNode.FindChildren("filter")) {
					if filterInst.name == "" {
						continue
					}
					noteDup(filterInst.name, af)
					record(filterInst.name, af)
				}
			}
		}
	}

	var warnings []string
	// #8426: same-family duplicates first — a name defined twice under ONE
	// family is a strictly more local error than a cross-family reuse, and
	// reporting it first gives the operator the smaller edit.
	for _, name := range dupOrder {
		fams := dupFamilies[name]
		msg := fmt.Sprintf(
			"firewall filter %q is defined more than once under the same family "+
				"(%s) — the later block REPLACES the earlier one whole (its terms, "+
				"its `then discard`), because compileFirewall writes "+
				"`dest[filter.Name] = filter` unconditionally; Junos merges "+
				"same-name blocks, xpf does not, so combine them into one filter "+
				"(#8426)",
			name, strings.Join(fams, ", "))
		if !lenient {
			return nil, nil, fmt.Errorf("%s", msg)
		}
		colliding[name] = struct{}{}
		warnings = append(warnings, msg)
	}
	for _, name := range order {
		fams := filterFamilies[name]
		if len(fams) < 2 {
			continue
		}
		msg := fmt.Sprintf(
			"firewall filter %q is defined under multiple non-inet6 families "+
				"(%s) — xpf folds every family except inet6 into one name-keyed "+
				"filter map, so the later definition silently overwrites the "+
				"earlier (a discard filter can become accept-all — fail-open); "+
				"Junos namespaces filters per family, so rename one of them (#3884)",
			name, strings.Join(fams, ", "))
		if !lenient {
			return nil, nil, fmt.Errorf("%s", msg)
		}
		colliding[name] = struct{}{}
		warnings = append(warnings, msg)
	}
	for _, name := range bridgeOrder {
		fams := bridgeFamilies[name]
		if len(fams) < 2 {
			continue
		}
		msg := fmt.Sprintf(
			"firewall filter %q is defined under both %s — both L2 families compile "+
				"into the same bridge filter pool, so the later definition silently "+
				"overwrites the earlier; rename one of them (#3884/#19575)",
			name, strings.Join(fams, ", "))
		if !lenient {
			return nil, nil, fmt.Errorf("%s", msg)
		}
		colliding[name] = struct{}{}
		warnings = append(warnings, msg)
	}
	// #4287 any+inet6 cross-check: a `family any` filter now folds into the
	// FiltersInet6 pool as well, so a name shared with a distinct `family inet6`
	// filter silently overwrites in FiltersInet6 (the same fail-open the pool
	// gate above defends against, but on the v6 side). `any` names are recorded
	// in filterFamilies (and thus `order`), so iterating order catches them.
	for _, name := range order {
		if !inet6Names[name] {
			continue
		}
		hasAny := false
		for _, f := range filterFamilies[name] {
			if f == "any" {
				hasAny = true
				break
			}
		}
		if !hasAny {
			continue
		}
		msg := fmt.Sprintf(
			"firewall filter %q is defined under both family any and family "+
				"inet6 — xpf compiles a family any filter into BOTH the inet and "+
				"inet6 pools (#4287), so the any definition and the inet6 "+
				"definition collide in the inet6 pool and one silently overwrites "+
				"the other (fail-open); rename one of them",
			name)
		if !lenient {
			return nil, nil, fmt.Errorf("%s", msg)
		}
		colliding[name] = struct{}{}
		warnings = append(warnings, msg)
	}
	if len(colliding) == 0 {
		colliding = nil
	}
	return warnings, colliding, nil
}

// effectiveFirewallInstances15997 compiles every definition of the colliding
// names through compileFirewall itself (family-resolved: `family any`
// dual-compiles into both pools, icmp-type echo-request resolves 128 under
// inet6 vs 8 under any/inet) and returns, per name, the distinct effective
// forms as (pool, filter) pairs. This is the dedupe key for the identical-
// body exception — rendered text excludes the containing family, so two
// text-identical bodies can be different effective filters (#16091 fold).
func effectiveFirewallInstances15997(tree *ConfigTree, colliding map[string]struct{}) map[string]map[string]struct{} {
	forms := map[string]map[string]struct{}{}
	if tree == nil {
		return forms
	}
	permitted := firewallFamilyPermitted9017()
	for _, fwNode := range tree.Children {
		if fwNode.Name() != "firewall" {
			continue
		}
		for _, familyNode := range fwNode.FindChildren("family") {
			for _, m := range familyMembers(familyNode) {
				if firewallFamilyQuarantined9883(m, permitted) {
					continue
				}
				for _, inst := range namedInstances(m.AfNode.FindChildren("filter")) {
					if _, want := colliding[inst.name]; !want {
						continue
					}
					// Synthesise a one-filter firewall root under the same
					// family and compile it, so family-resolved values
					// (icmp-type etc.) are baked into the compared form.
					famNode := &Node{Keys: []string{"family", m.Af}, Children: []*Node{
						{Keys: []string{"filter", inst.name}, Children: inst.node.Children, IsLeaf: inst.node.IsLeaf},
					}}
					root := &Node{Keys: []string{"firewall"}, Children: []*Node{famNode}}
					fw := &FirewallConfig{}
					if err := compileFirewall(root, fw); err != nil {
						continue
					}
					for pool, filters := range map[string]map[string]*FirewallFilter{"inet": fw.FiltersInet, "inet6": fw.FiltersInet6} {
						f := filters[inst.name]
						if f == nil {
							continue
						}
						key := pool + "|" + firewallFilterEffectiveKey15997(f)
						if forms[inst.name] == nil {
							forms[inst.name] = map[string]struct{}{}
						}
						forms[inst.name][key] = struct{}{}
					}
				}
			}
		}
	}
	return forms
}

// effectiveTermProjection15997 lists EVERY semantic field of a compiled
// term, including the unexported ones encoding/json drops and fmt %#v
// mishandles (unknownChildren, nameless, routingInstanceTargetFirst /
// routingInstanceTargetConflict). It is the canonical compared form:
// pointers are dereferenced by value (FlexMatch), slices keep authored
// order, no addresses appear. Any new semantic term field MUST be added
// here — the projection test pins the field count.
type effectiveTermProjection15997 struct {
	Name                          string
	UnknownChildren               []string
	Nameless                      bool
	SourceAddresses               []string
	DestAddresses                 []string
	SourcePrefixLists             []PrefixListRef
	DestPrefixLists               []PrefixListRef
	DSCPs                         []string
	Protocols                     []string
	DestinationPorts              []string
	SourcePorts                   []string
	SourcePortsExcept             []string
	DestPortsExcept               []string
	ICMPTypes                     []int
	ICMPCodes                     []int
	DynamicApplications           []string
	ApplicationCategories         []string
	UnknownICMPTypes              []string
	UnknownICMPCodes              []string
	UnknownPorts                  []string
	UnknownAddresses              []string
	PacketLengths                 []string
	UnknownPacketLengths          []string
	TCPFlags                      []string
	IsFragment                    bool
	Action                        FilterAction
	TerminalActions               []FilterAction
	RoutingInstanceTargetFirst    string
	RoutingInstanceTargetConflict string
	UnknownActions                []string
	RejectMessageType             string
	NextTerm                      bool
	RoutingInstance               string
	Log                           bool
	Syslog                        bool
	Count                         string
	ForwardingClass               string
	LossPriority                  string
	DSCPRewrite                   string
	Policer                       string
	FlexMatch                     FlexMatchConfig // value copy; HasFlexMatch distinguishes nil
	HasFlexMatch                  bool
	UnknownFlexMatch              []string
	FlexMatchRangeNames           []string
	UnknownFrom                   []string
	ValuelessFrom                 []string
	CrossFamilyMatchSpellings     []string
	UncoveredFamilyExcept16001    bool
	SourceCountries               []string
	DestCountries                 []string
	SourceCountriesExcept         []string
	DestCountriesExcept           []string
	SourceASNs                    []uint32
	DestASNs                      []uint32
	SourceASNsExcept              []uint32
	DestASNsExcept                []uint32
	UnknownCountries              []string
	UnknownASNs                   []string
	SourceMACs                    []string
	DestMACs                      []string
	EtherTypes                    []string
	VlanIDs                       []int
	InnerVlanIDs                  []int
	VlanPCPs                      []int
}

func projectTerm15997(t *FirewallFilterTerm) effectiveTermProjection15997 {
	var flex FlexMatchConfig
	hasFlex := t.FlexMatch != nil
	if hasFlex {
		flex = *t.FlexMatch // deref: compare values, never addresses
	}
	return effectiveTermProjection15997{
		Name: t.Name, UnknownChildren: t.unknownChildren, Nameless: t.nameless,
		SourceAddresses: t.SourceAddresses, DestAddresses: t.DestAddresses,
		SourcePrefixLists: t.SourcePrefixLists, DestPrefixLists: t.DestPrefixLists,
		DSCPs: t.DSCPs, Protocols: t.Protocols, DestinationPorts: t.DestinationPorts,
		SourcePorts: t.SourcePorts, SourcePortsExcept: t.SourcePortsExcept, DestPortsExcept: t.DestPortsExcept,
		ICMPTypes: t.ICMPTypes, ICMPCodes: t.ICMPCodes,
		DynamicApplications: t.DynamicApplications, ApplicationCategories: t.ApplicationCategories,
		UnknownICMPTypes: t.UnknownICMPTypes, UnknownICMPCodes: t.UnknownICMPCodes, UnknownPorts: t.UnknownPorts,
		UnknownAddresses: t.UnknownAddresses, PacketLengths: t.PacketLengths, UnknownPacketLengths: t.UnknownPacketLengths,
		TCPFlags: t.TCPFlags, IsFragment: t.IsFragment,
		Action: t.Action, TerminalActions: t.TerminalActions,
		RoutingInstanceTargetFirst: t.routingInstanceTargetFirst, RoutingInstanceTargetConflict: t.routingInstanceTargetConflict,
		UnknownActions: t.UnknownActions, RejectMessageType: t.RejectMessageType,
		NextTerm: t.NextTerm, RoutingInstance: t.RoutingInstance,
		Log: t.Log, Syslog: t.Syslog, Count: t.Count, ForwardingClass: t.ForwardingClass,
		LossPriority: string(t.LossPriority), DSCPRewrite: t.DSCPRewrite, Policer: t.Policer,
		FlexMatch: flex, HasFlexMatch: hasFlex, UnknownFlexMatch: t.UnknownFlexMatch, FlexMatchRangeNames: t.FlexMatchRangeNames,
		UnknownFrom: t.UnknownFrom, ValuelessFrom: t.ValuelessFrom, CrossFamilyMatchSpellings: t.CrossFamilyMatchSpellings,
		UncoveredFamilyExcept16001: t.UncoveredFamilyExcept16001,
		SourceCountries:            t.SourceCountries, DestCountries: t.DestCountries,
		SourceCountriesExcept: t.SourceCountriesExcept, DestCountriesExcept: t.DestCountriesExcept,
		SourceASNs: t.SourceASNs, DestASNs: t.DestASNs,
		SourceASNsExcept: t.SourceASNsExcept, DestASNsExcept: t.DestASNsExcept,
		UnknownCountries: t.UnknownCountries, UnknownASNs: t.UnknownASNs,
		SourceMACs: t.SourceMACs, DestMACs: t.DestMACs, EtherTypes: t.EtherTypes,
		VlanIDs: t.VlanIDs, InnerVlanIDs: t.InnerVlanIDs, VlanPCPs: t.VlanPCPs,
	}
}

// firewallFilterEffectiveKey15997 is a deterministic canonical key over the
// FULL compiled filter semantics. The projection contains no pointers, no
// maps, and no addresses (FlexMatch is value-copied), so fmt %#v of it is
// deterministic and address-free; identical effective duplicates — nested
// pointers included — produce the same key at different addresses.
func firewallFilterEffectiveKey15997(f *FirewallFilter) string {
	if f == nil {
		return "<nil>"
	}
	var b strings.Builder
	hasPolicer := false
	for _, t := range f.Terms {
		if t != nil && t.Policer != "" {
			hasPolicer = true
			break
		}
	}
	policerOrigin := ""
	if hasPolicer {
		policerOrigin = f.OriginFamily
	}
	fmt.Fprintf(&b, "name=%q ifaceSpecific=%v policerOrigin=%q terms=%d;", f.Name, f.InterfaceSpecific, policerOrigin, len(f.Terms))
	for _, t := range f.Terms {
		if t == nil {
			b.WriteString("term=nil;")
			continue
		}
		fmt.Fprintf(&b, "term=%#v;", projectTerm15997(t))
	}
	return b.String()
}

// pruneIdenticalFirewallCollisions15997 drops colliding names whose every
// definition has the SAME effective compiled form in the SAME pool: such a
// duplicate has one unambiguous meaning, so last-write-wins is harmless and
// the name stays enforceable (#15997 decisive check). The key is the
// family-resolved compiled filter, NOT rendered text — inet6 vs any bodies
// with identical text resolve icmp-type echo-request to 128 vs 8.
func pruneIdenticalFirewallCollisions15997(tree *ConfigTree, colliding map[string]struct{}) map[string]struct{} {
	if len(colliding) == 0 || tree == nil {
		return colliding
	}
	forms := effectiveFirewallInstances15997(tree, colliding)
	out := map[string]struct{}{}
	for name := range colliding {
		// Identical effective duplicate iff every pool sees exactly one
		// distinct form and at least one form was compiled. Pool keys are
		// part of the form key, so group by pool prefix.
		byPool := map[string]map[string]struct{}{}
		for key := range forms[name] {
			pool, _, _ := strings.Cut(key, "|")
			if byPool[pool] == nil {
				byPool[pool] = map[string]struct{}{}
			}
			byPool[pool][key] = struct{}{}
		}
		identical := len(byPool) > 0
		for _, set := range byPool {
			if len(set) != 1 {
				identical = false
			}
		}
		if identical {
			continue
		}
		out[name] = struct{}{}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// validateFirewallFilterDuplicateTermsAST rejects a repeated term name
// inside ONE firewall filter (#15192, D07-01).
//
// compileFirewall appends one FirewallFilterTerm per hierarchical `term`
// stanza with no name check and no merge, so
//
//	firewall { family inet { filter F {
//	    term T { from { protocol tcp; } then accept; }
//	    term T { from { destination-port 80; } then discard; } } } }
//
// strict-committed with zero warnings as TWO terms named T. Flat-set and
// `load merge` produce ONE merged term instead, so the installed filter
// differs from what was authored: a first stanza carrying the action plus
// a second carrying another match widens the filter in either direction.
// The duplicate (filter,family,term) key also produced two identical
// xpf_filter_hits_total series, failing every Prometheus scrape.
//
// Junos requires a term name to be unique within a filter. Strict
// (commit / commit-check, lenient=false) rejects the first duplicate
// naming the filter, family and term. Lenient (load / peer-sync,
// lenient=true) warns and compilation keeps both terms, so an
// already-persisted config an older binary accepted still BOOTS (#1960);
// the metrics collector aggregates the duplicated key into one series.
//
// The walk mirrors compileFirewall exactly: every top-level `firewall`
// node, familyMembers for both AST shapes (including the
// implicit-inet `firewall { filter F { ... } }` spelling, whose terms
// compileFirewall's family loop never installs today but which is still
// an authored duplicate), quarantined families skipped, and
// namedInstances for filter/term instances. Scope is the immediate
// filter: the same term name in two different filters, or in the same
// filter name under two families, is legitimate and not reported.
func validateFirewallFilterDuplicateTermsAST(nodes []*Node, lenient bool) ([]string, error) {
	firewallPermitted := firewallFamilyPermitted9017()
	var warnings []string
	var firstErr string
	type dupKey struct {
		family, filter, term string
	}
	reported := map[dupKey]bool{}
	checkFilter := func(family string, filterName string, filterNode *Node) {
		if filterName == "" || filterNode == nil {
			return
		}
		seen := map[string]bool{}
		for _, termInst := range namedInstances(filterNode.FindChildren("term")) {
			if termInst.name == "" {
				continue
			}
			if !seen[termInst.name] {
				seen[termInst.name] = true
				continue
			}
			key := dupKey{family, filterName, termInst.name}
			if reported[key] {
				continue
			}
			reported[key] = true
			msg := fmt.Sprintf(
				"firewall family %s filter %q has duplicate term %q — a term name must be unique within a filter; "+
					"combine the repeated term stanzas into one term (flat `set` and `load merge` merge them, "+
					"the hierarchical spelling installed both) (#15192)",
				family, filterName, termInst.name)
			if !lenient {
				if firstErr == "" {
					firstErr = msg
				}
				return
			}
			warnings = append(warnings, msg)
		}
	}
	for _, fwNode := range nodes {
		if fwNode == nil || fwNode.Name() != "firewall" {
			continue
		}
		// Explicit families (both AST shapes, shared extractor).
		for _, familyNode := range fwNode.FindChildren("family") {
			for _, m := range familyMembers(familyNode) {
				if firewallFamilyQuarantined9883(m, firewallPermitted) {
					continue
				}
				for _, filterInst := range namedInstances(m.AfNode.FindChildren("filter")) {
					checkFilter(m.Af, filterInst.name, filterInst.node)
				}
			}
		}
		// Implicit-inet filters directly under `firewall`.
		for _, filterInst := range namedInstances(fwNode.FindChildren("filter")) {
			checkFilter("inet", filterInst.name, filterInst.node)
		}
	}
	if !lenient && firstErr != "" {
		return nil, fmt.Errorf("%s", firstErr)
	}
	return warnings, nil
}

// familyAnySpecificMatches is the set of firewall-filter `from` match leaves
// that only make sense for ONE address family and must not appear under a
// `family any` filter (#4296):
//
//   - source-address / destination-address: a firewall-filter address match is
//     always an IP prefix LITERAL (v4 or v6), which binds to exactly one family.
//   - icmp-type / icmp-code: ICMPv4 and ICMPv6 use DIFFERENT numeric type/code
//     tables (echo-request is 8 for v4, 128 for v6); compileFilterFrom resolves
//     the symbolic name via the ICMPv4 table for af=="any" (filter_match_resolve.go),
//     so the resulting numeric is correct for at most one family.
//
// (next-header is the inet6 spelling of `protocol` and matches family-agnostic
// L4 protocol NUMBERS, so it is NOT family-specific and is deliberately absent.
// source-prefix-list / destination-prefix-list reference NAMED prefix-lists that
// may legitimately mix v4 and v6 prefixes, so they are NOT in this static set —
// their family content is not knowable from the leaf keyword alone. A prefix-list
// whose RESOLVED prefixes cover only ONE family is caught separately by the
// content-aware check in validateFirewallFilterFamilyAnyMatchesAST — see #4426.)
var familyAnySpecificMatches = map[string]bool{
	"source-address":      true,
	"destination-address": true,
	"icmp-type":           true,
	"icmp-code":           true,
}

// plFamily records which address families a prefix-list's resolved prefixes
// cover. Both false means empty or all-unclassifiable; both true means a
// legitimately mixed v4+v6 list; exactly one true is a single-family list.
type plFamily struct {
	hasV4 bool
	hasV6 bool
}

// prefixFamily classifies a single prefix-list entry as IPv4 or IPv6 by the
// only discriminator that cannot collide: a v6 literal always contains a colon
// and a v4 dotted-quad always contains a dot but never a colon. The optional
// `/len` mask is stripped first. A token that is neither (garbage — caught
// elsewhere by the prefix-list validators) sets neither flag so it never drives
// a false single-family verdict.
func prefixFamily(p string) (v4, v6 bool) {
	host := p
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	if strings.Contains(host, ":") {
		return false, true
	}
	if strings.Contains(host, ".") {
		return true, false
	}
	return false, false
}

// firewallPrefixListFamilies collects, for every `policy-options prefix-list
// NAME`, the address families its resolved prefixes cover. It mirrors
// compilePolicyOptions' prefix reading exactly (namedInstances +
// instanceValueTail plus each child's full Keys slice — the #3996 dual-shape
// read), so the family verdict matches what the compiler actually loads. The
// tree passed here is already apply-groups-expanded, so applied group
// prefix-lists are inlined at top level; an un-applied group's prefix-list is
// absent, matching the compiler (which ignores both it and any reference to
// it). Used by the #4426 family-any single-family prefix-list gate.
func firewallPrefixListFamilies(nodes []*Node) map[string]plFamily {
	out := map[string]plFamily{}
	for _, top := range nodes {
		if top == nil || top.Name() != "policy-options" {
			continue
		}
		for _, inst := range namedInstances(top.FindChildren("prefix-list")) {
			if inst.name == "" {
				continue
			}
			fam := out[inst.name]
			// Match compilePolicyOptions: compact and bracketed prefix values
			// live in the instance's trailing keys rather than its children.
			for _, p := range instanceValueTail(inst.node, inst.name) {
				if p == "" {
					continue
				}
				if v4, v6 := prefixFamily(p); v4 {
					fam.hasV4 = true
				} else if v6 {
					fam.hasV6 = true
				}
			}
			for _, entry := range inst.node.Children {
				for _, p := range entry.Keys {
					if p == "" {
						continue
					}
					if v4, v6 := prefixFamily(p); v4 {
						fam.hasV4 = true
					} else if v6 {
						fam.hasV6 = true
					}
				}
			}
			out[inst.name] = fam
		}
	}
	return out
}

// validateFirewallFilterFamilyAnyMatchesAST walks every top-level `firewall`
// node and rejects a `family any` filter term whose `from` block carries a
// FAMILY-SPECIFIC match leaf (#4296, fable-review-167 F-1 residual).
//
// #4287 fixed the original fail-open (a `family any` deny compiled into the
// IPv4 pool only, silently letting IPv6 through) by dual-compiling a `family
// any` filter into BOTH FiltersInet and FiltersInet6. But a family-specific
// match under `family any` is dual-compiled VERBATIM: a v4 `source-address` (or
// a symbolic icmp-type that resolves via the ICMPv4 table for af=="any") lands
// in the FiltersInet6 pool as a predicate that can NEVER match a v6 packet, so
// the v6 term falls through to the implicit ACCEPT — an imperfect v6 UNDER-block
// (it degrades to the pre-#4287 state for that term; never an over-block, so no
// legitimate v6 traffic is broken). These configs are also non-Junos (Junos
// disallows family-specific matches under `family any`) and only reachable via a
// hierarchical config-file / peer-synced AST, since the flat `set` schema does
// not model `family any`.
//
// Rather than silently dual-compile a match that cannot work for one family,
// this gate REJECTS it at commit with a message pointing the operator at
// `family inet` / `family inet6`. Strict path (commit / commit-check,
// lenient=false): the first offending match is a hard compile error. Lenient
// path (load / peer-sync, lenient=true): every offending match is returned as a
// warning and compilation continues with the existing dual-compile behavior, so
// an already-persisted or peer-synced config that an older binary silently
// accepted still BOOTS (#1960 / #3261 fail-closed-on-load doctrine).
//
// #4426 residual: a `source-prefix-list` / `destination-prefix-list` reference
// is not a static family-specific keyword (a named prefix-list MAY mix families),
// so it is deliberately NOT in familyAnySpecificMatches. But a reference whose
// RESOLVED prefixes cover only ONE family reproduces the SAME v6 (or v4)
// under-block: `from source-prefix-list v4-only then discard` under `family any`
// dual-compiles the v4-only list into the inet6 pool, where the v6 arm has zero
// v6 prefixes, matches nothing, and falls through to the implicit ACCEPT. This
// gate therefore also resolves each prefix-list reference against the candidate
// tree's `policy-options prefix-list` definitions and rejects (strict) / warns
// (lenient) when a DIRECTION's referenced prefix-lists collectively cover a
// single family only. A mixed-family list, or two lists that together cover both
// families in one direction, is accepted — that is the legitimate `family any`
// shape #4287 enables. An empty or undefined reference is left to the empty-set
// semantics and validateFirewallPrefixListReferencesStrict respectively.
//
// #16001 (EX-4): the lenient arm of THIS gate used to warn and then install
// the dual-compiled term verbatim, so a v4-only `except` list under `family
// any` (or under `family inet6`, and the v6-only mirror) evaluated `except`
// over an empty per-family set in the uncovered pool and matched EVERY
// packet of that family — a fail-open over-accept on `then accept`. The
// gate now also returns the uncovered (pool, filter, term) sites it found;
// compileExpanded marks those compiled terms
// UncoveredFamilyExcept16001 and every dataplane builder refuses the
// candidate whole (prior-good retained). Only the sole-`except`
// uncovered case is poisoned: a single-family POSITIVE list merely
// under-blocks (its arm matches nothing and falls through, the pre-#4287
// posture the committing binary already had), so warn-but-apply stays
// correct there. See markUncoveredFamilyExcept16001.
//
// Fold (PR #16342): a direction carrying a SPECIFIC positive literal
// alongside the except list is exempt — the resolver is positive-wins
// there (#3359), the literal is preserved as the scope, and no
// empty-except match-all forms. A match-any literal (0.0.0.0/0, ::/0,
// any) composes INTO the sole-except form (#4338) and stays poisoned.
//
// The traversal mirrors compileFirewall's family/filter/term/from walk:
// `from` statements are found with firewallTermFromNodes and each is
// lowered with packedBody under the from-schema (#14682) — the SAME
// readers compileFirewall, the #8480 gate and the #12528 gate use.
// Walking the raw `FindChildren("from")` + `Children` here presented
// ZERO children for the compact spellings the compact normalizer
// deliberately leaves packed (`term t from icmp-type … then …;`,
// `from source-prefix-list X;`), so #4296/#4426 never fired for them
// under `family any` while dual-compilation installed them into both
// pools. Aggregates across every top-level `firewall {}` block.
// uncoveredFamilyExceptSite16001 identifies one compiled term (by pool,
// filter name, term name) whose sole-`except` prefix-list scope covers no
// address of that pool's family (#16001). Pool is "inet" or "inet6" — the
// FiltersInet / FiltersInet6 key space compileFirewall installs into.
type uncoveredFamilyExceptSite16001 struct {
	pool   string
	filter string
	term   string
}

func validateFirewallFilterFamilyAnyMatchesAST(nodes []*Node, lenient bool) ([]string, []uncoveredFamilyExceptSite16001, error) {
	var warnings []string
	var uncovered []uncoveredFamilyExceptSite16001
	plFamilies := firewallPrefixListFamilies(nodes)
	// #9883: skip quarantined members — a filter that compiles to NOTHING
	// cannot under-block any family, and flagging its matches would
	// contradict the token gate's warning on the same config.
	firewallPermitted := firewallFamilyPermitted9017()
	for _, fwNode := range nodes {
		if fwNode.Name() != "firewall" {
			continue
		}
		for _, familyNode := range fwNode.FindChildren("family") {
			// The shared extractor (see compileFirewall): same members, same
			// tokens — this gate cannot see a family the compiler installs
			// differently.
			for _, m := range familyMembers(familyNode) {
				afNode, af := m.AfNode, m.Af
				if firewallFamilyQuarantined9883(m, firewallPermitted) {
					continue
				}
				if af != "any" && af != "inet" && af != "inet6" {
					continue
				}
				for _, filterInst := range namedInstances(afNode.FindChildren("filter")) {
					if filterInst.name == "" {
						continue
					}
					for _, termInst := range namedInstances(filterInst.node.FindChildren("term")) {
						// #14682: resolve schemas exactly as compileFirewall
						// does, with the inet fallback the sibling gates use
						// when af has no declared subtree (e.g. `any` before
						// its deep copy, or an unresolvable family).
						termSchema := schemaForPath("firewall", "family", af, "filter", "term")
						fromSchema := schemaForPath("firewall", "family", af, "filter", "term", "from")
						if termSchema == nil || fromSchema == nil {
							termSchema = refFirewallFamilyInetFilterTerm.resolve()
							fromSchema = refFirewallFamilyInetFilterTermFrom.resolve()
						}
						// Per-direction prefix-list coverage, accumulated across
						// every `from` block of the term (#4426). Index 0 = source,
						// 1 = destination. POSITIVE (`source-prefix-list X`) and
						// EXCEPT (`source-prefix-list X except`) refs are tracked
						// SEPARATELY because they fail differently under `family
						// any`: a single-family POSITIVE list under-blocks the
						// missing family (its arm matches nothing), while a
						// single-family EXCEPT list OVER-matches the missing family
						// (that arm is `except` over an empty set = match ALL — the
						// clean-except branch of resolvePrefixListAddrs, #4338).
						var posFam, excFam [2]plFamily
						var hasPos, hasExc [2]bool
						var dirNames [2][]string
						// #16001 fold: a SPECIFIC positive literal in a
						// direction makes the resolver positive-wins
						// (ResolveFilterPrefixListAddrs, #3359): the
						// `except` list is dropped and the literal is the
						// scope, so there is no empty-except match-all to
						// poison. A match-any literal (0.0.0.0/0, ::/0,
						// any) composes INTO the sole-except form (#4338)
						// and does NOT exempt. Index 0=source, 1=dest.
						var hasSpecificLiteral [2]bool
						fromNodes, _ := firewallTermFromNodes(termInst.node, termSchema)
						for _, fromNode := range fromNodes {
							for _, child := range packedBody(fromNode, fromSchema).Children {
								mname := child.Name()
								// #4426: accumulate the resolved family coverage of
								// every source/destination-prefix-list reference so a
								// single-family list under `family any` is caught below.
								dir := -1
								switch mname {
								case "source-prefix-list":
									dir = 0
								case "destination-prefix-list":
									dir = 1
								}
								if dir >= 0 {
									for _, ref := range firewallPrefixListRefs(child) {
										fam, ok := plFamilies[ref.Name]
										if !ok {
											// Undefined reference — left to
											// validateFirewallPrefixListReferencesStrict.
											continue
										}
										dirNames[dir] = append(dirNames[dir], ref.Name)
										if ref.Except {
											hasExc[dir] = true
											if fam.hasV4 {
												excFam[dir].hasV4 = true
											}
											if fam.hasV6 {
												excFam[dir].hasV6 = true
											}
										} else {
											hasPos[dir] = true
											if fam.hasV4 {
												posFam[dir].hasV4 = true
											}
											if fam.hasV6 {
												posFam[dir].hasV6 = true
											}
										}
									}
									continue
								}
								// #16001 fold: record a SPECIFIC positive
								// literal in this direction (see
								// hasSpecificLiteral). Read with the same
								// reader compileFilterFrom uses
								// (firewallAddressValues strips a literal
								// `except` modifier, whose shape is owned
								// by #11334, so it never counts here).
								if mname == "source-address" || mname == "destination-address" {
									ldir := 0
									if mname == "destination-address" {
										ldir = 1
									}
									vals, _ := firewallAddressValues(child)
									for _, v := range vals {
										if filterLiteralSpecific16001(v) {
											hasSpecificLiteral[ldir] = true
										}
									}
								}
								if af != "any" || !familyAnySpecificMatches[mname] {
									continue
								}
								detail := mname
								if vals := firewallMatchValues(child); len(vals) > 0 {
									detail = mname + " " + vals[0]
								}
								msg := fmt.Sprintf(
									"firewall filter %q term %q: `from %s` is a family-specific match not allowed under `family any` — a family any filter compiles into BOTH the inet (v4) and inet6 (v6) pools (#4287), and a single-family match (a v4/v6 address literal or a per-family icmp type/code) can never match the other family, silently under-blocking it; use `family inet` or `family inet6` (#4296)",
									filterInst.name, termInst.name, detail)
								if !lenient {
									return nil, nil, fmt.Errorf("%s", msg)
								}
								warnings = append(warnings, msg)
							}
						}
						// #4426: a direction whose referenced prefix-lists cover
						// exactly ONE family under `family any` is a commit-time
						// surprise — but the failure mode (and so the message) differs
						// by whether the coverage is POSITIVE or EXCEPT. Reject strict /
						// warn lenient in both cases, mirroring the #4296 remedy.
						// Both-families and empty coverage are fine.
						for dir, keyword := range [2]string{"source-prefix-list", "destination-prefix-list"} {
							// Effective match semantics for this direction, mirroring
							// resolvePrefixListAddrs (#4338): a DEFINED positive ref
							// makes the direction positive-wins (any `except` ref is
							// dropped, warned separately); only a SOLE `except` (no
							// positive ref) uses the clean-except match-ALL semantics.
							var fam plFamily
							except := false
							switch {
							case hasPos[dir]:
								fam = posFam[dir] // positive-wins; except refs ignored
							case hasExc[dir]:
								fam = excFam[dir]
								except = true
							default:
								continue // no defined refs in this direction
							}
							if af == "any" {
								if fam.hasV4 == fam.hasV6 {
									continue
								}
							} else {
								// #14446: single-family filter — reject only the
								// wrong-family-only case; matched and mixed pass.
								mismatch := (af == "inet" && !fam.hasV4 && fam.hasV6) || (af == "inet6" && fam.hasV4 && !fam.hasV6)
								if !mismatch {
									continue
								}
							}
							names := strings.Join(dirNames[dir], " ")
							var msg string
							if af != "any" {
								listFam := "inet (v4)"
								if fam.hasV6 && !fam.hasV4 {
									listFam = "inet6 (v6)"
								}
								if except {
									msg = fmt.Sprintf(
										"firewall family %s filter %q term %q: `from %s %s except` references only %s prefixes under `family %s` — the %s matcher evaluates `except` over an empty %s prefix set and matches EVERY %s packet (an over-block on `then discard`, a fail-open over-accept on `then accept`); use a prefix-list covering the filter family (#4426, extended to single-family filters #14446)",
										af, filterInst.name, termInst.name, keyword, names, listFam, af, af, af, af)
								} else {
									msg = fmt.Sprintf(
										"firewall family %s filter %q term %q: `from %s %s` references only %s prefixes under `family %s` — the %s matcher has no %s prefixes and matches nothing, so the term silently under-blocks and falls through to the implicit accept; use a prefix-list covering the filter family (#4426, extended to single-family filters #14446)",
										af, filterInst.name, termInst.name, keyword, names, listFam, af, af, af)
								}
								if !lenient {
									return nil, nil, fmt.Errorf("%s", msg)
								}
								warnings = append(warnings, msg)
								if except && !hasSpecificLiteral[dir] {
									// #16001: this pool's matcher evaluates
									// `except` over an empty family set. A
									// specific literal in the direction is
									// positive-wins at the resolver (#3359),
									// so it is exempt — no match-all forms.
									uncovered = append(uncovered, uncoveredFamilyExceptSite16001{pool: af, filter: filterInst.name, term: termInst.name})
								}
								continue
							}
							if except {
								// Single-family `except` list: the arm for the family
								// the list does NOT cover evaluates `except` over an
								// empty set = MATCH ALL — an over-block on `then
								// discard`, a fail-OPEN over-accept on `then accept`.
								// This is the OPPOSITE of an under-block, so it needs
								// its own message (#4426, coordinator review).
								haveFam, overFam := "inet (v4)", "inet6 (v6)"
								if fam.hasV6 {
									haveFam, overFam = "inet6 (v6)", "inet (v4)"
								}
								msg = fmt.Sprintf(
									"firewall filter %q term %q: `from %s %s except` references only %s prefixes under `family any` — a family any filter compiles into BOTH the inet (v4) and inet6 (v6) pools (#4287), and an `except` over a prefix set with no %s entries matches EVERY %s packet (an over-block on `then discard`, a fail-open over-accept on `then accept`); use `family inet` / `family inet6`, or an except prefix-list covering both families (#4426)",
									filterInst.name, termInst.name, keyword, names, haveFam, overFam, overFam)
							} else {
								// Single-family POSITIVE list: the arm for the missing
								// family has no matching prefixes → matches nothing →
								// falls through to the implicit ACCEPT (silent
								// under-block).
								haveFam, missFam := "inet (v4)", "inet6 (v6)"
								if fam.hasV6 {
									haveFam, missFam = "inet6 (v6)", "inet (v4)"
								}
								msg = fmt.Sprintf(
									"firewall filter %q term %q: `from %s %s` references only %s prefixes under `family any` — a family any filter compiles into BOTH the inet (v4) and inet6 (v6) pools (#4287), so the %s arm has no matching prefixes and silently under-blocks that family; use `family inet` / `family inet6`, or a prefix-list covering both families (#4426)",
									filterInst.name, termInst.name, keyword, names, haveFam, missFam)
							}
							if !lenient {
								return nil, nil, fmt.Errorf("%s", msg)
							}
							warnings = append(warnings, msg)
							if except && !hasSpecificLiteral[dir] {
								// #16001: the uncovered arm of the
								// dual-compile (specific-literal directions
								// are positive-wins and exempt, see above).
								pool := "inet6"
								if fam.hasV6 {
									pool = "inet"
								}
								uncovered = append(uncovered, uncoveredFamilyExceptSite16001{pool: pool, filter: filterInst.name, term: termInst.name})
							}
						}
					}
				}
			}
		}
	}
	return warnings, uncovered, nil
}

// filterLiteralSpecific16001 reports whether a literal `from
// source-address` / `destination-address` value is a SPECIFIC (constraining)
// positive match, mirroring hasSpecificAddr in
// validateFilterAddressExceptStrict (#3359/#4338) and addrsAllMatchAny in
// the userspace resolver: the empty string and `any` are no-constraint
// placeholders, a /0 CIDR of either family is the match-any universe, and
// anything else — a bare host or a malformed token the address-literal
// gate owns — constrains the direction.
func filterLiteralSpecific16001(v string) bool {
	if v == "" || v == "any" {
		return false
	}
	_, ipnet, err := net.ParseCIDR(v)
	if err != nil {
		return true
	}
	ones, _ := ipnet.Mask.Size()
	return ones != 0
}

// firewallMatchValues extracts every value carried by a `from` match-criterion
// node, across BOTH parser AST shapes (#2545):
//
//   - hierarchical leaf  `protocol tcp;`            → Keys=["protocol","tcp"]
//   - bracket list       `protocol [ tcp udp ];`    → Keys=["protocol","tcp","udp"]
//   - flat set command   `... protocol tcp` (one    → Keys=["protocol"] with a
//     line per value, merged under one node)          child node per value
//
// Returning the full slice lets the caller ACCUMULATE repeated occurrences into
// a match-ANY set instead of overwriting (the prior scalar last-write-wins bug).
// Empty / blank tokens are skipped so an empty result means "criterion absent".
//
// #6714: EVERY key of each child, not Keys[0]. The node's own tail was already
// read in full (Keys[1:]), so taking one key per child made the identical token
// sequence read differently depending on which side of the AST the parser put
// it on — `flag basic-datapath session;` kept both and
// `flag { basic-datapath session; }` kept one. That shape comes from a
// hand-authored or `load merge`d file (a value tail packed onto a statement
// inside a value block, or a bracket list nested in one); the canonical Junos
// spellings put one token per child, which is why it survived every
// brace-authored fixture in this package.
//
// Two things it is deliberately NOT:
//
//   - It does NOT descend. A child with a sub-block (`neighbor 10.0.0.1
//     { metric 2; }`) contributes its NAME only; descending would promote
//     `metric` and `2` into the value list. That is the line between this and
//     plainListValues (ast.go), which descends and must only ever be pointed at
//     a leaf whose subtree is entirely values.
//   - It does NOT become safe for a leaf with per-value option KEYWORDS. It
//     already promoted every token of the node's own tail, so a leaf like
//     `ntp server <ip> prefer` was never eligible and still keeps its own
//     reader (ntpServerValues). This change did not widen that exposure; it
//     made the two sides of one node agree.
func firewallMatchValues(child *Node) []string {
	var vals []string
	self := child.Keys[0]
	for i, k := range child.Keys[1:] {
		if k == self && !child.KeyQuoted(i+1) {
			// Only bare self-repeats are keywords; quoted tokens are values.
			continue
		}
		if k != "" {
			vals = append(vals, k)
		}
	}
	for _, vn := range child.Children {
		for _, k := range vn.Keys {
			if k != "" {
				vals = append(vals, k)
			}
		}
	}
	return vals
}

// firewallAddressValues reads an address leaf's literal values from both AST
// slots, while recognizing Junos's post-value `except` modifier separately.
// Literal-address except is currently unsupported; keeping its modifier out of
// the address list prevents the strict gate from misdiagnosing it as malformed.
func firewallAddressValues(child *Node) (values []string, hasExcept bool) {
	if child == nil || len(child.Keys) == 0 {
		return nil, false
	}
	self := child.Keys[0]
	for i, key := range child.Keys[1:] {
		keyIndex := i + 1
		if key == self && !child.KeyQuoted(keyIndex) {
			continue
		}
		if key == "except" && !child.KeyQuoted(keyIndex) {
			hasExcept = true
			continue
		}
		if key != "" {
			values = append(values, key)
		}
	}
	for _, valueNode := range child.Children {
		for i, key := range valueNode.Keys {
			if key == "except" && !valueNode.KeyQuoted(i) {
				hasExcept = true
				continue
			}
			if key != "" {
				values = append(values, key)
			}
		}
	}
	return values, hasExcept
}

func unsupportedLiteralAddressExcept(leaf string, values []string) string {
	construct := leaf
	if len(values) > 0 {
		construct += " " + strings.Join(values, " ")
	}
	return construct + " except (unsupported literal-address except construct)"
}

// firewallPrefixListRefs extracts every prefix-list reference carried by a
// firewall-filter `from source-prefix-list` / `destination-prefix-list` match
// node, across BOTH parser AST shapes (#3843 — the prefix-list-ref instance of
// the #2419 dual-shape class):
//
//   - hierarchical single-name leaf  `source-prefix-list plX;`
//     → Keys=["source-prefix-list","plX"], no children
//     hierarchical single-name+except `source-prefix-list plX except;`
//     → Keys=["source-prefix-list","plX","except"], no children
//   - hierarchical block             `source-prefix-list { pl1; pl2 except; }`
//     → one child node per name (child.Keys=["pl1"] / ["pl2","except"])
//   - flat set command               `set ... source-prefix-list plX except`
//     → one child node (child.Keys=["plX"] / ["plX","except"])
//
// The single-name leaf shape was SILENTLY DROPPED before #3843: the caller only
// iterated child.Children and never read child.Keys[1], so a `load merge`/config-
// file term compiled with NO prefix-list scope (implicit match-all) yet passed
// strict commit cleanly — a fail-open. Reading BOTH child.Keys[1:] AND
// child.Children guarantees the scope survives every shape; an unresolvable name
// is still hard-rejected by validateFirewallPrefixListReferencesStrict, so a
// dropped scope is impossible (fail-closed).
func firewallPrefixListRefs(child *Node) []PrefixListRef {
	var refs []PrefixListRef
	// A token slice is a sequence of `<name> [except]` groups: an `except`
	// modifier attaches to the prefix-list name immediately preceding it.
	appendTokens := func(tokens []string) {
		for i := 0; i < len(tokens); {
			name := tokens[i]
			i++
			if name == "" {
				continue
			}
			ref := PrefixListRef{Name: name}
			if i < len(tokens) && tokens[i] == "except" {
				ref.Except = true
				i++
			}
			refs = append(refs, ref)
		}
	}
	// Single-name / flat leaf shape: the name(s) ride on this node's own Keys.
	appendTokens(child.Keys[1:])
	// Block / flat-set shape: one child node per referenced prefix-list.
	for _, plNode := range child.Children {
		appendTokens(plNode.Keys)
	}
	return refs
}

// packedRouteFilterWidth returns the consumed width of a packed routing-policy
// route-filter leaf starting at keys[i]: the schema's three-token span plus
// the match-type trailer when one follows and validates. The scanner and the
// typed fallback must agree on this boundary.
func packedRouteFilterWidth(keys []string, i, n int) int {
	if n != 3 || i+n >= len(keys) {
		return n
	}
	switch keys[i+2] {
	case "upto":
		if _, ok := parseRouteFilterLen(keys[i+n]); ok {
			return n + 1
		}
	case "prefix-length-range":
		if _, _, ok := parseRouteFilterRange(keys[i+n]); ok {
			return n + 1
		}
	case "through":
		if _, err := parseCIDRStrict(keys[i+n], "10.0.0.0/24"); err == nil {
			return n + 1
		}
	}
	return n
}

// packedUnknownFromLeaves returns schema-unknown leaves carried on a packed
// `from` node. The generic packed-body expander cannot safely synthesize an
// unknown leaf because its operand arity is not in the schema; firewall and
// routing-policy callers preserve these leaves through their UnknownFrom
// markers. Consume the unknown leaf's opaque tail until the next unquoted
// schema-known `from` head; this preserves the first leaf name without
// mistaking its value for another leaf.
func packedUnknownFromLeaves(node *Node, schema *schemaNode) []string {
	if node == nil || schema == nil || len(node.Keys) == 0 {
		return nil
	}
	// If the generic expander recognized the whole packed tail, all keys are
	// represented by synthesized children (including nested chains such as
	// `flexible-match-range range r`). Only inspect the raw tail when expansion
	// declined it, which is the opaque-unknown case this fallback owns.
	if packedBody(node, schema) != node {
		return nil
	}
	consumed, current := consumeNodeKeys(node.Keys, schema)
	if consumed >= len(node.Keys) || current == nil {
		return nil
	}

	// Keep the same open-schema stack as packedBodyChildren. A fallback scan
	// must recognize a known descendant (`range` under `flexible-match-range`)
	// before deciding that the token is an unknown root leaf; otherwise a
	// mixed known/unknown tail reports the descendant instead of the authored
	// unknown leaf.
	levels := []*schemaNode{current}
	var out []string
	for i := consumed; i < len(node.Keys); {
		at := -1
		var childSchema *schemaNode
		if !node.KeyQuoted(i) {
			for level := len(levels) - 1; level >= 0; level-- {
				if candidate := resolveSchemaChild(levels[level], node.Keys[i]); candidate != nil {
					at = level
					childSchema = candidate
					break
				}
			}
		}

		if childSchema != nil {
			n, refined := consumeNodeKeys(node.Keys[i:], childSchema)
			if childSchema == resolveSchemaChild(schema, "route-filter") {
				// Keep this scan in lockstep with the typed policy-term
				// fallback; otherwise the trailer becomes a false unknown.
				n = packedRouteFilterWidth(node.Keys, i, n)
			}
			if childSchema.multi && childSchema.children == nil && n > 1 &&
				node.KeyBracketed(i+n-1) {
				for n < len(node.Keys)-i && node.KeyBracketed(i+n) {
					n++
				}
			}
			if n <= 0 {
				n = 1
			}
			levels = append(levels[:at+1], refined)
			i += n
			continue
		}

		if node.Keys[i] != "" {
			out = append(out, node.Keys[i])
		}
		i++
		for i < len(node.Keys) {
			if !node.KeyQuoted(i) {
				known := false
				for level := len(levels) - 1; level >= 0; level-- {
					if resolveSchemaChild(levels[level], node.Keys[i]) != nil {
						known = true
						break
					}
				}
				if known {
					break
				}
			}
			i++
		}
	}
	return out
}

// firewallNamelessTermNodes returns the instance nodes namedInstances would
// misread as terms: children of a one-key `term` container that are leaves or
// carry more than one key. A one-key child block (`term { T { ... } }`) is an
// explicitly named nested term. compileFirewall marks these instances for the
// #10294 gate; the #12528 gate leaves them to it.
func firewallNamelessTermNodes(termNodes []*Node) map[*Node]struct{} {
	var nameless map[*Node]struct{}
	for _, termNode := range termNodes {
		if len(termNode.Keys) != 1 {
			continue
		}
		for _, child := range termNode.Children {
			if !child.IsLeaf && len(child.Keys) == 1 {
				continue
			}
			if nameless == nil {
				nameless = make(map[*Node]struct{})
			}
			nameless[child] = struct{}{}
		}
	}
	return nameless
}

// firewallPackedTermFromNodes extracts every packed `from` statement from a
// firewall term when the generic expander bails out on a schema-unknown leaf.
// `then` is a term-level sibling, so it bounds each from tail. The returned
// nodes are fresh and carry quote and bracket provenance for every operand.
func firewallPackedTermFromNodes(termNode *Node, termSchema *schemaNode) []*Node {
	froms, _ := firewallPackedTermFromStatements(termNode, termSchema, false)
	return froms
}

// firewallPackedTermFromStatements is firewallPackedTermFromNodes that, when
// wantNext is set, also returns the unquoted token ending each statement:
// "then", "from", or "" at the end of the term keys (#12528).
func firewallPackedTermFromStatements(termNode *Node, termSchema *schemaNode, wantNext bool) (froms []*Node, next []string) {
	if termNode == nil || termSchema == nil || len(termNode.Keys) == 0 {
		return nil, nil
	}
	consumed, _ := consumeNodeKeys(termNode.Keys, termSchema)
	for i := consumed; i < len(termNode.Keys); i++ {
		if termNode.KeyQuoted(i) || termNode.KeyBracketed(i) || termNode.Keys[i] != "from" {
			continue
		}
		end := i + 1
		for end < len(termNode.Keys) {
			if !termNode.KeyQuoted(end) && !termNode.KeyBracketed(end) &&
				(termNode.Keys[end] == "from" || termNode.Keys[end] == "then") {
				break
			}
			end++
		}
		keys := append([]string{"from"}, termNode.Keys[i+1:end]...)
		from := &Node{Keys: keys}
		quoted := make([]bool, len(keys))
		bracketed := make([]bool, len(keys))
		for j := i + 1; j < end; j++ {
			quoted[j-i] = termNode.KeyQuoted(j)
			bracketed[j-i] = termNode.KeyBracketed(j)
		}
		from.setKeysQuoted(quoted)
		from.setKeysBracketed(bracketed)
		froms = append(froms, from)
		if wantNext {
			terminator := ""
			if end < len(termNode.Keys) {
				terminator = termNode.Keys[end]
			}
			next = append(next, terminator)
		}
	}
	return froms, next
}

// firewallPackedTermThenNodes extracts every packed `then` statement from a
// firewall term whose packed tail the generic expander declined (#16533).
// It mirrors firewallPackedTermFromStatements: `from` is a term-level
// sibling, so it bounds each then tail (and a later `then` starts a new
// segment). The returned nodes are fresh, carry quote/bracket provenance,
// and are shaped exactly like a packed `then` leaf (`Keys=["then", ...]`)
// so compileFilterThen's leaf arm — including its UnknownActions default —
// reads them with no second parser. Quoted/bracketed tokens are values,
// never segment boundaries.
func firewallPackedTermThenNodes(termNode *Node, termSchema *schemaNode) []*Node {
	if termNode == nil || termSchema == nil || len(termNode.Keys) == 0 {
		return nil
	}
	consumed, _ := consumeNodeKeys(termNode.Keys, termSchema)
	var thens []*Node
	for i := consumed; i < len(termNode.Keys); i++ {
		if termNode.KeyQuoted(i) || termNode.KeyBracketed(i) || termNode.Keys[i] != "then" {
			continue
		}
		end := i + 1
		for end < len(termNode.Keys) {
			if !termNode.KeyQuoted(end) && !termNode.KeyBracketed(end) &&
				(termNode.Keys[end] == "from" || termNode.Keys[end] == "then") {
				break
			}
			end++
		}
		keys := append([]string{"then"}, termNode.Keys[i+1:end]...)
		then := &Node{Keys: keys, IsLeaf: true, InheritedFrom: termNode.InheritedFrom}
		quoted := make([]bool, len(keys))
		bracketed := make([]bool, len(keys))
		for j := i + 1; j < end; j++ {
			quoted[j-i] = termNode.KeyQuoted(j)
			bracketed[j-i] = termNode.KeyBracketed(j)
		}
		then.setKeysQuoted(quoted)
		then.setKeysBracketed(bracketed)
		thens = append(thens, then)
		i = end - 1
	}
	return thens
}

// firewallTermFromNodes lowers every `from` statement carried by a term. A
// leaf term can have several packed segments; packedBody may absorb a later
// `from` marker as the preceding leaf's operand, so the raw segment view must
// replace that normalized body rather than be appended to it.
func firewallTermFromNodes(termNode *Node, termSchema *schemaNode) (fromNodes, packedFroms []*Node) {
	if termNode == nil || termSchema == nil {
		return nil, nil
	}
	termBody := packedBody(termNode, termSchema)
	fromNodes = termBody.FindChildren("from")
	packedFroms = firewallPackedTermFromNodes(termNode, termSchema)
	if len(packedFroms) == 0 {
		return fromNodes, nil
	}
	if termNode.IsLeaf && len(termNode.Children) == 0 {
		return packedFroms, packedFroms
	}
	if termBody == termNode {
		fromNodes = append(fromNodes, packedFroms...)
	}
	return fromNodes, packedFroms
}

// compileFilterFrom compiles a firewall-filter term's `from` match block. The
// family ("inet" / "inet6") selects the ICMPv4 vs ICMPv6 icmp-type name table
// when resolving symbolic icmp-type values (#3205).
func compileFilterFrom(node *Node, term *FirewallFilterTerm, family string, rangeNames map[string]bool) map[string]bool {
	fromSchema := schemaForPath("firewall", "family", family, "filter", "term", "from")
	if fromSchema == nil {
		// Family-independent fallback for family-less / unknown AST shapes.
		fromSchema = refFirewallFamilyInetFilterTermFrom.resolve()
	}
	for _, unknown := range packedUnknownFromLeaves(node, fromSchema) {
		// The packed scanner emits each opaque leaf once; retaining the
		// existing append semantics for ordinary child nodes keeps duplicate
		// authored leaves observable to the existing strict gate.
		term.UnknownFrom = append(term.UnknownFrom, unknown)
	}
	for _, child := range node.Children {
		if isBridgeFirewallFamily19575(family) {
			if !compileFilterFromL2_19575(child, term, family) {
				term.UnknownFrom = append(term.UnknownFrom, child.Name())
			}
			continue
		}
		switch child.Name() {
		case "dscp", "traffic-class":
			// Multi-value (#2545): ACCUMULATE every value rather than
			// overwrite. Handle BOTH AST shapes — a bracket/flat-set list
			// carries values as child.Keys[1:] and/or child nodes, while a
			// hierarchical leaf carries a single value via nodeVal.
			term.DSCPs = append(term.DSCPs, firewallMatchValues(child)...)
			// #8773: Junos spells this field `dscp` under family inet and
			// `traffic-class` under family inet6. This arm is deliberately
			// family-blind — the two name the same six bits — but the
			// cross-family spelling is recorded so the commit can say so
			// instead of accepting it silently.
			if (family == "inet" && child.Name() == "traffic-class") ||
				(family == "inet6" && child.Name() == "dscp") {
				term.CrossFamilyMatchSpellings = append(term.CrossFamilyMatchSpellings, child.Name())
			}
		case "protocol", "next-header":
			// `next-header` is the IPv6 spelling of `protocol` (Junos family
			// inet6). It matches the IPv6 Next Header / L4 protocol number, which
			// the dataplane already enforces via term.Protocols — so it is an
			// ALIAS for the existing protocol matcher, not new matching. Before
			// #3307 it had no switch case and was silently dropped (the term lost
			// its protocol constraint); routing it to Protocols enforces it.
			term.Protocols = append(term.Protocols, firewallMatchValues(child)...)
			// #8781: Junos spells this `protocol` under family inet and
			// `next-header` under family inet6. Like the dscp/traffic-class arm
			// above, this one is deliberately family-blind — they select the
			// same L4 protocol — but the cross-family spelling is recorded so
			// the commit names it instead of accepting it silently.
			if (family == "inet" && child.Name() == "next-header") ||
				(family == "inet6" && child.Name() == "protocol") {
				term.CrossFamilyMatchSpellings = append(term.CrossFamilyMatchSpellings, child.Name())
			}
		case "dynamic-application":
			term.DynamicApplications = append(term.DynamicApplications, firewallMatchValues(child)...)
		case "application-category":
			term.ApplicationCategories = append(term.ApplicationCategories, firewallMatchValues(child)...)
		case "source-address":
			// Multi-value (#2419/#2545): read the bracket/flat-set and
			// hierarchical-block shapes. #11334: literal-address `except` is
			// not supported by the matcher; remove the modifier from the
			// address tokens and record the exact unsupported construct on
			// UnknownFrom, so strict commit names it and the tolerant snapshot
			// fails closed via FromUnrepresentable instead of calling it a
			// malformed address.
			srcValues, srcExcept := firewallAddressValues(child)
			recordFilterAddrTokens(term, srcValues)
			term.SourceAddresses = append(term.SourceAddresses, srcValues...)
			if srcExcept {
				term.UnknownFrom = append(term.UnknownFrom,
					unsupportedLiteralAddressExcept(child.Name(), srcValues))
			}
		case "destination-address":
			dstValues, dstExcept := firewallAddressValues(child)
			recordFilterAddrTokens(term, dstValues)
			term.DestAddresses = append(term.DestAddresses, dstValues...)
			if dstExcept {
				term.UnknownFrom = append(term.UnknownFrom,
					unsupportedLiteralAddressExcept(child.Name(), dstValues))
			}
		case "destination-port":
			// #3205: resolve named/service ports to numerics and record any
			// unresolved token for the strict commit gate (fail closed).
			term.DestinationPorts = append(term.DestinationPorts, resolveFilterPortTokens(firewallMatchValues(child), term)...)
		case "source-prefix-list":
			// #3843: read BOTH the single-name leaf shape
			// (`source-prefix-list plX;` → child.Keys[1:]) AND the block /
			// flat-set shape (`source-prefix-list { plX except; }` /
			// `set ... source-prefix-list plX` → child.Children). Iterating
			// only child.Children silently dropped the leaf-shape scope.
			term.SourcePrefixLists = append(term.SourcePrefixLists, firewallPrefixListRefs(child)...)
		case "destination-prefix-list":
			term.DestPrefixLists = append(term.DestPrefixLists, firewallPrefixListRefs(child)...)
		case "source-port":
			term.SourcePorts = append(term.SourcePorts, resolveFilterPortTokens(firewallMatchValues(child), term)...)
		case "destination-port-except":
			// #2622 negated port match: match all destination ports EXCEPT
			// these. Multi-value/bracket-list, same accumulation as the
			// positive destination-port case. #3205: resolve named ports and
			// record unresolved tokens. An unresolved except port is
			// hard-rejected at commit by validateFilterMatchValuesStrict, so an
			// operator never reaches the dataplane with one. If a leniently
			// loaded / peer-synced snapshot still carries an unresolved token,
			// the Rust dataplane now fails CLOSED: port_match returns false for
			// a constrained term with an empty PortMatcher::Any in BOTH
			// directions, so the except term matches NOTHING (not all ports).
			// Pre-#3205 this except case failed OPEN — an unresolved except port
			// matched every port, including the one it was meant to exclude.
			term.DestPortsExcept = append(term.DestPortsExcept, resolveFilterPortTokens(firewallMatchValues(child), term)...)
		case "source-port-except":
			term.SourcePortsExcept = append(term.SourcePortsExcept, resolveFilterPortTokens(firewallMatchValues(child), term)...)
		case "source-country":
			for _, v := range firewallMatchValues(child) {
				if canon, err := geoip.NormalizeCountry(v); err == nil {
					term.SourceCountries = append(term.SourceCountries, canon)
				} else {
					term.UnknownCountries = append(term.UnknownCountries, v)
				}
			}
		case "destination-country":
			for _, v := range firewallMatchValues(child) {
				if canon, err := geoip.NormalizeCountry(v); err == nil {
					term.DestCountries = append(term.DestCountries, canon)
				} else {
					term.UnknownCountries = append(term.UnknownCountries, v)
				}
			}
		case "source-country-except":
			for _, v := range firewallMatchValues(child) {
				if canon, err := geoip.NormalizeCountry(v); err == nil {
					term.SourceCountriesExcept = append(term.SourceCountriesExcept, canon)
				} else {
					term.UnknownCountries = append(term.UnknownCountries, v)
				}
			}
		case "destination-country-except":
			for _, v := range firewallMatchValues(child) {
				if canon, err := geoip.NormalizeCountry(v); err == nil {
					term.DestCountriesExcept = append(term.DestCountriesExcept, canon)
				} else {
					term.UnknownCountries = append(term.UnknownCountries, v)
				}
			}
		case "source-asn":
			for _, v := range firewallMatchValues(child) {
				if asn, err := geoip.ParseASN(v); err == nil {
					term.SourceASNs = append(term.SourceASNs, asn)
				} else {
					term.UnknownASNs = append(term.UnknownASNs, v)
				}
			}
		case "destination-asn":
			for _, v := range firewallMatchValues(child) {
				if asn, err := geoip.ParseASN(v); err == nil {
					term.DestASNs = append(term.DestASNs, asn)
				} else {
					term.UnknownASNs = append(term.UnknownASNs, v)
				}
			}
		case "source-asn-except":
			for _, v := range firewallMatchValues(child) {
				if asn, err := geoip.ParseASN(v); err == nil {
					term.SourceASNsExcept = append(term.SourceASNsExcept, asn)
				} else {
					term.UnknownASNs = append(term.UnknownASNs, v)
				}
			}
		case "destination-asn-except":
			for _, v := range firewallMatchValues(child) {
				if asn, err := geoip.ParseASN(v); err == nil {
					term.DestASNsExcept = append(term.DestASNsExcept, asn)
				} else {
					term.UnknownASNs = append(term.UnknownASNs, v)
				}
			}
		case "icmp-type":
			// #3205: resolve symbolic icmp-type names (echo-request, ...) to
			// their numeric value using the family-appropriate Junos table.
			// strconv.Atoi alone silently dropped every name, leaving the type
			// set empty (matches ALL ICMP — a policy bypass). An unresolved
			// token is recorded for the strict commit gate (fail closed).
			for _, v := range firewallMatchValues(child) {
				if n, ok := resolveICMPTypeToken(v, family); ok {
					term.ICMPTypes = append(term.ICMPTypes, n)
				} else {
					term.UnknownICMPTypes = append(term.UnknownICMPTypes, v)
				}
			}
		case "icmp-code":
			for _, v := range firewallMatchValues(child) {
				if n, ok := resolveICMPCodeToken(v); ok {
					term.ICMPCodes = append(term.ICMPCodes, n)
				} else {
					term.UnknownICMPCodes = append(term.UnknownICMPCodes, v)
				}
			}
		case "tcp-flags":
			// Can be bracket list or single value: tcp-flags "syn ack" or [ syn ack ]
			term.TCPFlags = append(term.TCPFlags, firewallMatchValues(child)...)
		case "packet-length":
			// #19585: single IP packet length or min-max range (multi-value).
			term.PacketLengths = append(term.PacketLengths, resolveFilterPacketLengthTokens(firewallMatchValues(child), term)...)
		case "is-fragment":
			term.IsFragment = true
		case "flexible-match-range":
			// #14347: inspect every child of flexible-match-range, not only
			// named range instances. Direct field leaves, unknown children,
			// nameless/bare range nodes and packed tails on this node were
			// silently dropped (entire predicate lost). Record them on
			// UnknownFlexMatch so strict rejects and tolerant warns+poisons.
			// Packed tails: if child.Keys carries a tail beyond the keyword,
			// packedBody with the flex schema can synthesize range/field
			// nodes; otherwise the tail itself is unread.
			flexSchema := refFirewallFlexMatch.resolve()
			flexBody := child
			if len(child.Keys) > 1 {
				if exp := packedBody(child, flexSchema); exp != child {
					flexBody = exp
				} else {
					// Unresolvable packed tail (e.g. direct leaf run the
					// schema walk declines): record first unread token.
					term.UnknownFlexMatch = append(term.UnknownFlexMatch, "flexible-match-range "+child.Keys[1])
				}
			}
			for _, fc := range flexBody.Children {
				switch fc.Name() {
				case "range":
				case "match-start", "byte-offset", "bit-length", "match-value", "match-mask":
					// Direct leaf under flexible-match-range (no range name):
					// outside schema grammar (only range children declared).
					term.UnknownFlexMatch = append(term.UnknownFlexMatch, "flexible-match-range "+fc.Name())
				case "":
					term.UnknownFlexMatch = append(term.UnknownFlexMatch, "flexible-match-range")
				default:
					// Unknown child beside ranges. Fused `then` is owned by
					// the #12528 pre-walk, so do not double-record it.
					if fc.Name() != "then" {
						term.UnknownFlexMatch = append(term.UnknownFlexMatch, fc.Name())
					}
				}
			}
			// Nameless/bare range nodes: a faithful named range is either
			// Keys=["range",name,...] or Keys=["range"] with a first child
			// that is the instance name (not a field). `range;` has neither;
			// `range { match-value ...; }` has a field as first child, which
			// namedInstances would fabricate into a range name.
			for _, rcNode := range flexBody.FindChildren("range") {
				if len(rcNode.Keys) >= 2 {
					continue
				}
				if len(rcNode.Children) == 0 {
					term.UnknownFlexMatch = append(term.UnknownFlexMatch, "range")
					continue
				}
				switch rcNode.Children[0].Name() {
				case "match-start", "byte-offset", "bit-length", "match-value", "match-mask", "range":
					term.UnknownFlexMatch = append(term.UnknownFlexMatch, "range")
				}
			}
			rangeInsts := namedInstances(flexBody.FindChildren("range"))
			for _, rangeInst := range rangeInsts {
				// Count distinct range names for #5823. Repeated blocks for
				// the same name are fragments of one object, just as in flat
				// set syntax; merge their fields in authored order (#9899).
				if rangeNames == nil {
					rangeNames = make(map[string]bool)
				}
				if !rangeNames[rangeInst.name] {
					rangeNames[rangeInst.name] = true
					term.FlexMatchRangeNames = append(term.FlexMatchRangeNames, rangeInst.name)
				}
				if term.FlexMatch != nil && rangeInst.name != term.FlexMatchRangeNames[0] {
					// Distinct later ranges remain fail-closed, but their
					// bodies must still be recorded if malformed (#14347):
					// fall through to body inspection without merging.
					rangeSchema0 := refFirewallFlexMatchRange.resolve()
					body0 := expandResolvingRuns9792(packedBody(rangeInst.node, rangeSchema0).Children, rangeSchema0)
					if len(body0) == 0 && len(packedBody(rangeInst.node, rangeSchema0).Children) == 0 {
						// Empty later range: still malformed, but cardinality
						// gate already rejects; record for completeness.
						term.UnknownFlexMatch = append(term.UnknownFlexMatch, "range "+rangeInst.name)
					} else {
						for _, rc := range body0 {
							recordFlexRangeChild14347(term, rc)
						}
					}
					continue
				}
				fm := term.FlexMatch
				if fm == nil {
					fm = &FlexMatchConfig{MatchStart: "layer-3"}
				}
				rangeSchema := refFirewallFlexMatchRange.resolve()
				expanded := expandResolvingRuns9792(packedBody(rangeInst.node, rangeSchema).Children, rangeSchema)
				if len(expanded) == 0 {
					term.UnknownFlexMatch = append(term.UnknownFlexMatch, "range "+rangeInst.name)
				}
				for _, rc := range expanded {
					if recordFlexRangeChild14347(term, rc) {
						continue
					}
					switch rc.Name() {
					case "match-start":
						if v := nodeVal(rc); v != "" {
							// #3232: only layer-3 (the default) and layer-4 are
							// implemented in the userspace matcher. `payload` (and
							// any other token) would previously be stored but
							// silently evaluated at the L3 base by the wire builder
							// and Rust matcher — a wrong-offset match (security
							// evasion). layer-3/layer-4 carry through to the wire;
							// everything else is recorded so
							// validateFilterFlexMatchStrict fails the commit closed.
							switch v {
							case "layer-3", "layer-4":
								fm.MatchStart = v
							default:
								term.UnknownFlexMatch = append(term.UnknownFlexMatch, "match-start "+v)
							}
						}
					case "byte-offset":
						if v := nodeVal(rc); v != "" {
							// #3203: a parse error (or a value outside 0..255,
							// the wire field width) must FAIL CLOSED at commit,
							// not silently coerce the offset to 0. Record the
							// token for validateFilterFlexMatchStrict.
							if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 255 {
								fm.ByteOffset = uint8(n)
							} else {
								term.UnknownFlexMatch = append(term.UnknownFlexMatch, "byte-offset "+v)
							}
						}
					case "bit-length":
						if v := nodeVal(rc); v != "" {
							// #3203: bit-length must be 1..32 (the wire value is a
							// u32 read of ceil(bits/8) bytes). strconv.Atoi
							// followed by an unchecked uint8() cast previously
							// truncated an out-of-range value (e.g. 999 -> 231)
							// silently; a non-numeric token was ignored, leaving
							// bit-length 0 (later defaulted to 32). Fail closed on
							// either by recording the token.
							if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 32 {
								fm.BitLength = uint8(n)
							} else {
								term.UnknownFlexMatch = append(term.UnknownFlexMatch, "bit-length "+v)
							}
						}
					case "range", "match-value":
						if v := nodeVal(rc); v != "" {
							// Format: "0xVALUE/0xMASK" or just "0xVALUE".
							// #3203: a ParseUint error (malformed hex or a value
							// wider than 32 bits) previously left fm.Value/fm.Mask
							// at the zero default — the rule then matched value 0
							// instead of the intended pattern, with a clean
							// commit. Fail closed: record the unparseable token.
							parts := strings.SplitN(v, "/", 2)
							if val, err := strconv.ParseUint(strings.TrimPrefix(parts[0], "0x"), 16, 32); err == nil {
								fm.Value = uint32(val)
								fm.ValueSet = true
							} else {
								term.UnknownFlexMatch = append(term.UnknownFlexMatch, "match-value "+parts[0])
							}
							if len(parts) == 2 {
								if mask, err := strconv.ParseUint(strings.TrimPrefix(parts[1], "0x"), 16, 32); err == nil {
									fm.Mask = uint32(mask)
									fm.MaskSet = true
								} else {
									term.UnknownFlexMatch = append(term.UnknownFlexMatch, "match-mask "+parts[1])
								}
							}
						}
					case "match-mask":
						if v := nodeVal(rc); v != "" {
							if mask, err := strconv.ParseUint(strings.TrimPrefix(v, "0x"), 16, 32); err == nil {
								fm.Mask = uint32(mask)
								fm.MaskSet = true
							} else {
								term.UnknownFlexMatch = append(term.UnknownFlexMatch, "match-mask "+v)
							}
						}
					}
				}
				fm.ValueMissing = !fm.ValueSet
				term.FlexMatch = fm
				// Continue counting distinct names: multiple ranges retain
				// the existing strict refusal and tolerant fail-closed marker.
			}
		default:
			// #3307: a `from` match leaf the dataplane does NOT enforce. The
			// schema gate is opt-in, so an unknown leaf (ttl, source-mac-address,
			// ip-options, fragment-offset, hop-limit, ...) passes commit and was
			// previously dropped silently here — the term then enforced a BROADER
			// match than authored (an accept over-permits, a discard/reject
			// over-drops). Record it so validateFilterFromMatchStrict can reject
			// the commit fail-closed instead of silently dropping the constraint.
			// The enforced set is exactly the cases above; every one maps to a
			// wire field the snapshot builder emits and the Rust matcher reads.
			term.UnknownFrom = append(term.UnknownFrom, child.Name())
		}
	}
	return rangeNames
}

// recordFlexRangeChild14347 records a malformed range child on
// term.UnknownFlexMatch and reports whether it was recorded (so the caller
// must not also apply it). Malformed means: unknown leaf name, a known leaf
// with no value (nodeVal==""), a known leaf with trailing tokens beyond its
// single declared value (len(Keys)>2, or a value plus a child statement), or
// a leaf carrying children the compiler never reads. #14347.
func recordFlexRangeChild14347(term *FirewallFilterTerm, rc *Node) bool {
	switch rc.Name() {
	case "match-start", "byte-offset", "bit-length", "range", "match-value", "match-mask":
	default:
		if rc.Name() == "then" {
			return true // #12528 pre-walk owns fused `then`; do not apply it as a field
		}
		name := rc.Name()
		if name == "" {
			name = "flexible-match-range"
		}
		term.UnknownFlexMatch = append(term.UnknownFlexMatch, name)
		return true
	}
	if nodeVal(rc) == "" || len(rc.Keys) > 2 || len(rc.Children) > 0 {
		// Children-carried value (`byte-offset { 9; }`): nodeVal reads
		// Children[0], so it is non-empty but still unread structurally —
		// len(Children)>0 catches it. Flat nested extra (`match-start
		// layer-4` + child `extra`) likewise.
		term.UnknownFlexMatch = append(term.UnknownFlexMatch, rc.Name())
		return true
	}
	return false
}

// rejectMessageTypes is the set of message-types Junos accepts after
// `then reject <type>` (RFC 792 ICMP-unreachable codes plus tcp-reset). A term
// with one of these still acts as a plain reject — the dataplane does not act
// on the message-type today (#2399 fold) — but the type is recognized so a real
// Juniper config import (`then reject tcp-reset`) commits cleanly instead of
// being flagged as an unknown action. A token NOT in this set after `reject` is
// a typo and is still flagged.
var rejectMessageTypes = map[string]bool{
	"administratively-prohibited": true,
	"bad-host-tos":                true,
	"bad-network-tos":             true,
	"host-prohibited":             true,
	"host-unreachable":            true,
	"network-prohibited":          true,
	"network-unreachable":         true,
	"port-unreachable":            true,
	"precedence-cutoff":           true,
	"precedence-violation":        true,
	"protocol-unreachable":        true,
	"source-host-isolated":        true,
	"source-route-failed":         true,
	"tcp-reset":                   true,
}

// compileFilterThenTail11355 preserves recognized actions nested beneath
// `next [term]` or `reject [message-type]`, including a bare reject.
// SetPath can make those tails children of an otherwise valid action, so the
// ordinary direct-child walk would miss them.
func compileFilterThenTail11355(action *Node, term *FirewallFilterTerm) {
	if action == nil || term == nil {
		return
	}
	var keys []string
	var children []*Node
	switch action.Name() {
	case "next":
		i := 1
		if i < len(action.Keys) && action.Keys[i] == "term" {
			i++
		}
		keys = append(keys, action.Keys[i:]...)
		for _, child := range action.Children {
			if child == nil {
				continue
			}
			if child.Name() == "term" {
				if len(child.Keys) > 1 {
					keys = append(keys, child.Keys[1:]...)
				}
				children = append(children, child.Children...)
				continue
			}
			children = append(children, child)
		}
	case "reject":
		i := 1
		hasKeyedMessageType := false
		if i < len(action.Keys) {
			if !rejectMessageTypes[action.Keys[i]] {
				return
			}
			i++
			hasKeyedMessageType = true
		}
		keys = append(keys, action.Keys[i:]...)
		tailSchema := filterThenSchema8971()
		for _, child := range action.Children {
			if child == nil {
				continue
			}
			if rejectMessageTypes[child.Name()] {
				if len(child.Keys) > 1 {
					keys = append(keys, child.Keys[1:]...)
				}
				children = append(children, child.Children...)
				continue
			}
			// With an unkeyed reject, preserve recognized `then` actions as
			// tails; the main walk keeps unrecognized children on UnknownActions.
			if hasKeyedMessageType ||
				(tailSchema != nil && resolveSchemaChild(tailSchema, child.Name()) != nil) {
				children = append(children, child)
			}
		}
	default:
		return
	}
	if len(keys) > 0 {
		// Reuse the leaf-form action parser so arguments and unknown tails
		// follow the same arity rules as an ordinary packed `then` run.
		compileFilterThen(&Node{Keys: append([]string{"then"}, keys...), IsLeaf: true}, term)
	}
	if len(children) > 0 {
		compileFilterThen(&Node{Children: children}, term)
	}
}

// failClosedUnknownFilterAction turns any term with an unrecognized `then`
// token into an explicit discard after parsing the complete statement. The
// token remains in UnknownActions for the strict rejection / tolerant warning,
// while the tolerant runtime can no longer interpret an empty action as
// fall-through to the implicit accept. Run after the walk so a recognized
// action earlier or later in the same statement cannot override the failure.
func failClosedUnknownFilterAction(term *FirewallFilterTerm) {
	if len(term.UnknownActions) > 0 {
		term.Action = FilterActionDiscard
	}
}

// FilterHasConflictingTerminalActions reports whether a term contains more
// than one distinct explicit terminal. The slice deliberately retains
// duplicates, so identical repeated actions remain valid. Shared by the
// strict gate and both dataplane renderers' tolerant-path refusal markers.
func FilterHasConflictingTerminalActions(actions []FilterAction) bool {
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

// joinFilterActions renders distinct terminating actions for diagnostics
// in first-seen order (e.g. "accept and discard").
func joinFilterActions(actions []FilterAction) string {
	parts := make([]string, len(actions))
	for i, a := range actions {
		parts[i] = string(a)
	}
	return strings.Join(parts, " and ")
}

func recordFilterRoutingInstanceTarget(term *FirewallFilterTerm, target string) {
	if term.routingInstanceTargetFirst == "" {
		term.routingInstanceTargetFirst = target
		return
	}
	if term.routingInstanceTargetConflict == "" && target != term.routingInstanceTargetFirst {
		term.routingInstanceTargetConflict = target
	}
}

// markUncoveredFamilyExcept16001 stamps UncoveredFamilyExcept16001 on the
// compiled terms the #4426 AST gate identified as sole-`except` scopes
// covering no address of their pool's family (#16001). It runs after
// compileSections so both pools exist; a site whose filter was quarantined
// out of its pool (#15997) or never installed simply finds no term and is
// dropped — that filter already refuses via its own channel. The marker is
// per-pool: the covered arm of a `family any` dual-compile (the family the
// list DOES cover) is never marked, so its authored `except` semantics
// survive on the one family where they are meaningful.
func markUncoveredFamilyExcept16001(cfg *Config, sites []uncoveredFamilyExceptSite16001) {
	if cfg == nil || len(sites) == 0 {
		return
	}
	for _, site := range sites {
		var filters map[string]*FirewallFilter
		switch site.pool {
		case "inet":
			filters = cfg.Firewall.FiltersInet
		case "inet6":
			filters = cfg.Firewall.FiltersInet6
		default:
			continue
		}
		filter := filters[site.filter]
		if filter == nil {
			continue
		}
		for _, term := range filter.Terms {
			if term != nil && term.Name == site.term {
				term.UncoveredFamilyExcept16001 = true
			}
		}
	}
}

// cloneFirewallFilter16001 deep-copies a compiled filter (terms included,
// slices copied) for the second pool of a `family any` dual-compile, so
// per-pool markers (#16001) never leak between arms. Term structs are
// copied by value; their slice fields are re-sliced so later appends on
// one arm cannot alias the other.
func cloneFirewallFilter16001(f *FirewallFilter) *FirewallFilter {
	if f == nil {
		return nil
	}
	out := *f
	if f.Terms != nil {
		out.Terms = make([]*FirewallFilterTerm, len(f.Terms))
		for i, t := range f.Terms {
			if t == nil {
				continue
			}
			ct := *t
			ct.SourceAddresses = append([]string(nil), t.SourceAddresses...)
			ct.DestAddresses = append([]string(nil), t.DestAddresses...)
			ct.SourcePrefixLists = append([]PrefixListRef(nil), t.SourcePrefixLists...)
			ct.DestPrefixLists = append([]PrefixListRef(nil), t.DestPrefixLists...)
			ct.DSCPs = append([]string(nil), t.DSCPs...)
			ct.Protocols = append([]string(nil), t.Protocols...)
			ct.DestinationPorts = append([]string(nil), t.DestinationPorts...)
			ct.SourcePorts = append([]string(nil), t.SourcePorts...)
			ct.SourcePortsExcept = append([]string(nil), t.SourcePortsExcept...)
			ct.DestPortsExcept = append([]string(nil), t.DestPortsExcept...)
			ct.ICMPTypes = append([]int(nil), t.ICMPTypes...)
			ct.ICMPCodes = append([]int(nil), t.ICMPCodes...)
			ct.DynamicApplications = append([]string(nil), t.DynamicApplications...)
			ct.ApplicationCategories = append([]string(nil), t.ApplicationCategories...)
			ct.UnknownICMPTypes = append([]string(nil), t.UnknownICMPTypes...)
			ct.UnknownICMPCodes = append([]string(nil), t.UnknownICMPCodes...)
			ct.UnknownPorts = append([]string(nil), t.UnknownPorts...)
			ct.SourceMACs = append([]string(nil), t.SourceMACs...)
			ct.DestMACs = append([]string(nil), t.DestMACs...)
			ct.EtherTypes = append([]string(nil), t.EtherTypes...)
			ct.VlanIDs = append([]int(nil), t.VlanIDs...)
			ct.InnerVlanIDs = append([]int(nil), t.InnerVlanIDs...)
			ct.VlanPCPs = append([]int(nil), t.VlanPCPs...)
			ct.UnknownAddresses = append([]string(nil), t.UnknownAddresses...)
			ct.PacketLengths = append([]string(nil), t.PacketLengths...)
			ct.UnknownPacketLengths = append([]string(nil), t.UnknownPacketLengths...)
			ct.TCPFlags = append([]string(nil), t.TCPFlags...)
			ct.TerminalActions = append([]FilterAction(nil), t.TerminalActions...)
			ct.UnknownActions = append([]string(nil), t.UnknownActions...)
			ct.UnknownFlexMatch = append([]string(nil), t.UnknownFlexMatch...)
			ct.FlexMatchRangeNames = append([]string(nil), t.FlexMatchRangeNames...)
			ct.UnknownFrom = append([]string(nil), t.UnknownFrom...)
			ct.ValuelessFrom = append([]string(nil), t.ValuelessFrom...)
			ct.CrossFamilyMatchSpellings = append([]string(nil), t.CrossFamilyMatchSpellings...)
			ct.SourceCountries = append([]string(nil), t.SourceCountries...)
			ct.DestCountries = append([]string(nil), t.DestCountries...)
			ct.SourceCountriesExcept = append([]string(nil), t.SourceCountriesExcept...)
			ct.DestCountriesExcept = append([]string(nil), t.DestCountriesExcept...)
			ct.SourceASNs = append([]uint32(nil), t.SourceASNs...)
			ct.DestASNs = append([]uint32(nil), t.DestASNs...)
			ct.SourceASNsExcept = append([]uint32(nil), t.SourceASNsExcept...)
			ct.DestASNsExcept = append([]uint32(nil), t.DestASNsExcept...)
			ct.UnknownCountries = append([]string(nil), t.UnknownCountries...)
			ct.UnknownASNs = append([]string(nil), t.UnknownASNs...)
			ct.unknownChildren = append([]string(nil), t.unknownChildren...)
			if t.FlexMatch != nil {
				fm := *t.FlexMatch
				ct.FlexMatch = &fm
			}
			out.Terms[i] = &ct
		}
	}
	return &out
}

// failClosedFilterTerminalConflicts makes a leniently compiled conflicting
// term deny traffic rather than letting its last-written terminal become an
// accidental accept. The strict gate still rejects the same authored conflict;
// this is only the boot / peer-sync fallback.
func failClosedFilterTerminalConflicts(cfg *Config) {
	if cfg == nil {
		return
	}
	poison := func(filters map[string]*FirewallFilter) {
		for _, filter := range filters {
			if filter == nil {
				continue
			}
			for _, term := range filter.Terms {
				if term != nil && FilterHasConflictingTerminalActions(term.TerminalActions) {
					// Keep discard as the conservative compiled action for any
					// consumer that cannot refuse a snapshot, but userspace and
					// lo0 mirrors also carry the conflict as FromUnrepresentable
					// and refuse this generation whole.
					term.Action = FilterActionDiscard
				}
			}
		}
	}
	poison(cfg.Firewall.FiltersInet)
	poison(cfg.Firewall.FiltersInet6)
	poison(cfg.Firewall.FiltersBridge)
}

// policerThenHasConflict14443 reports whether the authored set carries both
// the terminal `discard` and a marking action — the #8445 predicate.
func policerThenHasConflict14443(actions []string) bool {
	seen := map[string]bool{}
	var terminal, marking bool
	for _, a := range actions {
		if seen[a] {
			continue
		}
		seen[a] = true
		switch a {
		case "discard":
			terminal = true
		case "loss-priority", "forwarding-class", "dscp":
			marking = true
		}
	}
	return terminal && marking
}

// failClosedPolicerThenConflicts forces every conflicting policer /
// three-color-policer to `discard` on the lenient path (#14443), mirroring
// failClosedFilterTerminalConflicts (#4375). The authored set (ThenActions)
// is preserved so the gate and later diagnostics still see the conflict;
// single-action policers are untouched. This covers all authored orders and
// producers (merged group then, duplicate roots) even where the compiler
// fence could not see discard before the marking.
func failClosedPolicerThenConflicts(cfg *Config) {
	if cfg == nil {
		return
	}
	for _, pol := range cfg.Firewall.Policers {
		if pol != nil && policerThenHasConflict14443(pol.ThenActions) {
			pol.ThenAction = "discard"
		}
	}
	for _, tcp := range cfg.Firewall.ThreeColorPolicers {
		if tcp != nil && policerThenHasConflict14443(tcp.ThenActions) {
			tcp.ThenAction = "discard"
		}
	}
}

func compileFilterThen(node *Node, term *FirewallFilterTerm) {
	// Handle leaf form: "then discard;" or "then accept;" produces
	// Keys=["then", "discard"] with IsLeaf=true and no children. A leaf can
	// also carry an argument-bearing modifier, e.g. "then forwarding-class be"
	// → Keys=["then","forwarding-class","be"], so the keyword consumes its
	// following token rather than treating it as a separate action.
	if len(node.Keys) >= 2 {
		keys := node.Keys[1:]
		for i := 0; i < len(keys); i++ {
			k := keys[i]
			arg := func() string {
				// Consume the modifier's argument if present.
				if i+1 < len(keys) {
					i++
					return keys[i]
				}
				return ""
			}
			switch k {
			case "accept":
				term.Action = FilterActionAccept
				term.TerminalActions = append(term.TerminalActions, FilterActionAccept)
			case "reject":
				term.Action = FilterActionReject
				term.TerminalActions = append(term.TerminalActions, FilterActionReject)
				// Junos `then reject <message-type>`: the term is a plain
				// reject; capture a KNOWN message-type for fidelity. Only
				// consume the following token if it is a recognized type — a
				// typo (e.g. `reject blorp`) must fall through to the default
				// arm and be flagged, not silently swallowed as the reject arg.
				if i+1 < len(keys) && rejectMessageTypes[keys[i+1]] {
					i++
					term.RejectMessageType = keys[i]
				}
			case "discard":
				term.Action = FilterActionDiscard
				term.TerminalActions = append(term.TerminalActions, FilterActionDiscard)
			case "next":
				// `then next term` / bare `then next` — explicit fall-through
				// to the next term (a no-op terminating-wise). Consume an
				// optional "term" token.
				term.NextTerm = true
				if i+1 < len(keys) && keys[i+1] == "term" {
					i++
				}
			case "log":
				term.Log = true
			case "syslog":
				// #6853: record the distinct action, and keep Log set so the
				// dataplane still emits the event. Behaviour-preserving.
				term.Log = true
				term.Syslog = true
			case "routing-instance":
				if v := arg(); v != "" {
					term.RoutingInstance = v
					recordFilterRoutingInstanceTarget(term, v)
				} else {
					term.UnknownActions = append(term.UnknownActions, "routing-instance (missing value)")
				}
			case "count":
				if v := arg(); v != "" {
					term.Count = v
				} else {
					term.UnknownActions = append(term.UnknownActions, "count (missing value)")
				}
			case "forwarding-class":
				if v := arg(); v != "" {
					term.ForwardingClass = v
				} else {
					term.UnknownActions = append(term.UnknownActions, "forwarding-class (missing value)")
				}
			case "loss-priority":
				if v := arg(); v != "" {
					term.LossPriority = LossPriority(v)
				} else {
					term.UnknownActions = append(term.UnknownActions, "loss-priority (missing value)")
				}
			case "dscp", "traffic-class":
				if v := arg(); v != "" {
					term.DSCPRewrite = v
				} else {
					term.UnknownActions = append(term.UnknownActions, k+" (missing value)")
				}
			case "policer":
				if v := arg(); v != "" {
					term.Policer = v
				} else {
					term.UnknownActions = append(term.UnknownActions, "policer (missing value)")
				}
			default:
				// Record unknown tokens for the strict gate. compileFirewall keeps
				// tolerant loads bootable and maps the accumulated term to discard
				// after all duplicate `then` blocks, so later recognized actions
				// cannot override the failure or permit implicit-accept fall-through.
				term.UnknownActions = append(term.UnknownActions, k)
			}
		}
		// Continue into the children walk too: a parser node can carry both a
		// packed action tail and a braced body.
	}

	// issue 8939: FLATTEN A CHAIN BEFORE WALKING. The flat-set spelling
	// `set … then count c1 dscp af11` is ONE command, and SetPath nests the
	// leaves rather than making them siblings:
	//
	//	[then]
	//	  [count c1]
	//	    [dscp af11]
	//
	// so this loop -- which walks DIRECT children -- sees `count` and nothing
	// else. The braced and packed-tail spellings are handled above and by
	// packedStatements; this is the third shape.
	//
	// Same remedy as #6524's applicationDirectLeaves, and for the reason that
	// issue recorded: the chain is a SUPPORTED spelling, so the reader learns
	// to walk it rather than the schema learning to reject it -- a reject would
	// leave the LENIENT path (boot load, HA SyncApply) untouched, which is
	// exactly where already-stored configs are.
	thenSchema := filterThenSchema8971()
	children := shieldThenActionValues9882(node.Children, thenSchema)
	for _, child := range flattenThenChain8939(children) {
		// #8971: A TRAILING TOKEN ON A `then` ACTION WAS SILENTLY DISCARDED.
		//
		//	then { count c1 c2; }      count="c1"       c2 DISCARDED, warnings=0
		//	then { dscp af11 af21; }   dscp="af11"      af21 DISCARDED
		//	then { accept extra1; }    action="accept"  extra1 DISCARDED
		//
		// Each arm below reads child.Keys[1] and ignores Keys[2:], so a token
		// the operator typed vanished with no rejection and no warning. The
		// LEAF path already recorded an unrecognised token in UnknownActions
		// (#2399) precisely so the strict gate could refuse the typo; the
		// CHILDREN path did not, so which of the two you got depended on the
		// spelling.
		//
		// Recorded here rather than rejected inline: validateFilterActionsStrict
		// already turns UnknownActions into a commit refusal with a message
		// naming the token, and the tolerant path already warns. Reusing that
		// keeps ONE answer for "the operator typed something we do not know"
		// instead of a second one that only this spelling reaches.
		if extras := thenActionExtras8971(child); len(extras) > 0 {
			term.UnknownActions = append(term.UnknownActions, extras...)
		}
		switch child.Name() {
		case "accept":
			term.Action = FilterActionAccept
			term.TerminalActions = append(term.TerminalActions, FilterActionAccept)
		case "reject":
			term.Action = FilterActionReject
			term.TerminalActions = append(term.TerminalActions, FilterActionReject)
			// `then reject <message-type>` — capture a KNOWN type for fidelity;
			// a typo after reject is flagged (see leaf-form note above). The
			// message-type is the second key (block form) or a single child.
			if len(child.Keys) >= 2 && rejectMessageTypes[child.Keys[1]] {
				term.RejectMessageType = child.Keys[1]
			} else if len(child.Keys) >= 2 {
				// Unknown token after reject — a typo. Flag it.
				term.UnknownActions = append(term.UnknownActions, "reject "+child.Keys[1])
			} else {
				thenActionSchema := filterThenSchema8971()
				for _, mt := range child.Children {
					if len(mt.Keys) >= 1 {
						if rejectMessageTypes[mt.Keys[0]] {
							term.RejectMessageType = mt.Keys[0]
						} else if thenActionSchema == nil ||
							resolveSchemaChild(thenActionSchema, mt.Keys[0]) == nil {
							term.UnknownActions = append(term.UnknownActions, "reject "+mt.Keys[0])
						}
					}
				}
			}
		case "discard":
			term.Action = FilterActionDiscard
			term.TerminalActions = append(term.TerminalActions, FilterActionDiscard)
		case "next":
			// `then next term` / bare `then next` — explicit fall-through.
			term.NextTerm = true
			// #16533: a fused token past `next` other than the `term`
			// qualifier (`[next term]`, or `next { term; }` lowered to a
			// fused key) is not the qualifier — record it unknown rather
			// than silently treating the term as a clean fall-through.
			// The `term` child form is consumed by
			// compileFilterThenTail11355 below.
			for _, extra := range child.Keys[1:] {
				if extra != "term" {
					term.UnknownActions = append(term.UnknownActions, extra)
				}
			}
		case "log":
			term.Log = true
		case "syslog":
			// #6853: record the distinct action, and keep Log set so the
			// dataplane still emits the event. Behaviour-preserving.
			term.Log = true
			term.Syslog = true
		case "routing-instance":
			if target := nodeVal(child); target != "" {
				term.RoutingInstance = target
				recordFilterRoutingInstanceTarget(term, target)
			} else {
				term.UnknownActions = append(term.UnknownActions, "routing-instance (missing value)")
			}
		case "count":
			if value := nodeVal(child); value != "" {
				term.Count = value
			} else {
				term.UnknownActions = append(term.UnknownActions, "count (missing value)")
			}
		case "forwarding-class":
			if value := nodeVal(child); value != "" {
				term.ForwardingClass = value
			} else {
				term.UnknownActions = append(term.UnknownActions, "forwarding-class (missing value)")
			}
		case "loss-priority":
			if value := nodeVal(child); value != "" {
				term.LossPriority = LossPriority(value)
			} else {
				term.UnknownActions = append(term.UnknownActions, "loss-priority (missing value)")
			}
		case "dscp", "traffic-class":
			if value := nodeVal(child); value != "" {
				term.DSCPRewrite = value
			} else {
				term.UnknownActions = append(term.UnknownActions, child.Name()+" (missing value)")
			}
		case "policer":
			if value := nodeVal(child); value != "" {
				term.Policer = value
			} else {
				term.UnknownActions = append(term.UnknownActions, "policer (missing value)")
			}
		default:
			// #2399 (032-16): see leaf-form note above — record the unknown
			// `then` token for the strict commit gate instead of dropping it.
			term.UnknownActions = append(term.UnknownActions, child.Name())
		}
		// #11355: preserve action tails nested under `next` or a reject
		// message-type. The regular compiler and strict gates then see the
		// same fields as when those actions are direct siblings.
		compileFilterThenTail11355(child, term)
	}
}

// flattenThenChain8939 hoists actions that SetPath nested beneath a terminating
// `then` action into siblings. Recursive: one `set` command can chain several.
//
// GATED ON THE SCHEMA, not applied blanket. `then reject <message-type>`
// legitimately carries a body -- `reject` declares fourteen message-type
// children -- and hoisting that would turn the message type into a sibling
// action. Only an action the schema says holds NOTHING can have something
// nested under it by the chain, and that is the discriminator.
func flattenThenChain8939(children []*Node) []*Node {
	var thenSchema *schemaNode
	if fam := resolveSchemaChild(setSchema, "firewall"); fam != nil {
		if f := resolveSchemaChild(fam, "family"); f != nil {
			if inet := resolveSchemaChild(f, "inet"); inet != nil {
				if filt := resolveSchemaChild(inet, "filter"); filt != nil {
					if filt.wildcard != nil {
						filt = filt.wildcard
					}
					if tm := resolveSchemaChild(filt, "term"); tm != nil {
						if tm.wildcard != nil {
							tm = tm.wildcard
						}
						thenSchema = resolveSchemaChild(tm, "then")
					}
				}
			}
		}
	}
	if thenSchema == nil {
		return children
	}
	var out []*Node
	changed := false
	var visit func(n *Node)
	visit = func(n *Node) {
		if n == nil {
			return
		}
		act := resolveSchemaChild(thenSchema, n.Name())
		if act == nil || len(act.children) > 0 || act.wildcard != nil || len(n.Children) == 0 {
			out = append(out, n)
			return
		}
		// A terminating action carrying children: the chain. Keep the action,
		// hoist what was nested under it.
		changed = true
		head := &Node{
			Keys:       append([]string(nil), n.Keys...),
			IsLeaf:     true,
			Annotation: n.Annotation,
			Inactive:   n.Inactive,
			Line:       n.Line,
			Column:     n.Column,
		}
		head.copyKeyProvenance(n)
		out = append(out, head)
		for _, c := range n.Children {
			visit(c)
		}
	}
	for _, c := range children {
		visit(c)
	}
	if !changed {
		// #9153: even with no CHAIN to hoist, a single node can carry a packed
		// RUN of actions on its own Keys.
		return expandFlatRun(children, thenSchema)
	}
	// #9153: HOISTING THE CHAIN IS NOT ENOUGH -- THE LAST LINK CARRIES A RUN.
	//
	//	set ... term t1 then count c1 log discard
	//	  then > [count c1] > [log discard]        <- one node, TWO actions
	//
	// flattenThenChain8939 lifts each nested node out of the chain, but a node
	// whose Keys are `[log discard]` is still one node, and compileFilterThen
	// reads its first key and drops the rest. The terminating `discard` was
	// therefore LOST while `count` and `log` survived, so the term fell through
	// to whatever followed -- a FAIL-OPEN, on a clean commit with no warnings.
	//
	// expandFlatRun splits a node's Keys at every token the container declares
	// as another leaf, which is exactly this. It is arity-aware since #9124, so
	// `count c1` is not cut at its VALUE.
	return expandFlatRun(out, thenSchema)
}

// thenActionExtras8971 returns the tokens a `then` action carries beyond its
// declared arity — the ones every arm of the children walk reads past.
//
// #8971: the arity comes from the SCHEMA rather than a hand-kept list, so a new
// `then` action is covered the day it is declared. A keyword the schema does not
// know is left alone: the switch's own default arm reports that, and reporting
// it twice would name the same token in two messages.
func thenActionExtras8971(child *Node) []string {
	if child == nil || len(child.Keys) < 2 {
		return nil
	}
	thenSchema := filterThenSchema8971()
	if thenSchema == nil {
		return nil
	}
	act := resolveSchemaChild(thenSchema, child.Keys[0])
	if act == nil || act.multi || len(act.children) > 0 || act.wildcard != nil {
		// Unknown keyword, a value list, or a container: not this gate's
		// business.
		return nil
	}
	start := 1 + act.args
	if start >= len(child.Keys) {
		return nil
	}
	return append([]string(nil), child.Keys[start:]...)
}

// filterThenSchema8971 resolves the firewall filter term `then` container.
func filterThenSchema8971() *schemaNode {
	return refFilterThen.resolve()
}
