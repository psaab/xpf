package config

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"

	fairnesscontract "github.com/psaab/xpf/pkg/fairness"
)

// numericCodePointRangeError marks a numeric DSCP/PCP code-point token that
// fell outside its valid domain (DSCP 0..63, PCP 0..7). It is a distinct error
// type so the tolerant load / peer-sync path (opts.lenientCoSNumericCodePoint)
// can downgrade JUST this class of finding to a warning while every other
// class-of-service compile error stays a hard reject.
//
// #2447 made an out-of-range numeric code-point a hard commit reject (before
// that it was silently dropped at the Go layer and the dataplane masked it —
// dscp&0x3f / pcp.min(7) — onto a DIFFERENT traffic class). #4953 keeps that
// reject STRICT at commit / commit-check but LENIENT on load / peer-sync so a
// config an older binary persisted (or a peer authored) still BOOTS (#1960
// no-brick): the leniently-loaded entry is dropped, exactly the pre-#2447
// fail-safe, and the operator's next strict commit rejects it loudly.
type numericCodePointRangeError struct{ msg string }

func (e *numericCodePointRangeError) Error() string { return e.msg }

// newCodePointRangeError builds a numericCodePointRangeError with a formatted,
// operator-facing message (the message text is unchanged from the #2447 gate;
// only the concrete error type is now distinguishable via errors.As).
func newCodePointRangeError(format string, args ...any) error {
	return &numericCodePointRangeError{msg: fmt.Sprintf(format, args...)}
}

// isNumericCodePointRangeError reports whether err (or anything it wraps) is a
// numericCodePointRangeError — the tolerant-path downgrade predicate.
func isNumericCodePointRangeError(err error) bool {
	var e *numericCodePointRangeError
	return errors.As(err, &e)
}

// unknownCodePointTokenError marks a class-of-service code-point token that is
// neither numeric nor a known symbolic DSCP alias — a typo such as `af99` or
// `foo`, or any non-numeric spelling on the PCP side (802.1p has no aliases)
// (#5194 A3-b2-F12). Before #5194 such a token was silently dropped in BOTH the
// strict and tolerant paths, inconsistent with the numeric out-of-range path
// (#2447) which rejects at commit and warns on tolerant load. This type gives
// the typo the SAME treatment: STRICT-reject at commit / commit-check, LENIENT
// warn-and-drop on load / peer-sync (opts.lenientCoSNumericCodePoint) so a
// config an older/looser binary persisted still boots and the operator's next
// strict commit rejects the typo loudly.
type unknownCodePointTokenError struct{ msg string }

func (e *unknownCodePointTokenError) Error() string { return e.msg }

func newUnknownCodePointTokenError(format string, args ...any) error {
	return &unknownCodePointTokenError{msg: fmt.Sprintf(format, args...)}
}

// isDowngradableCoSCodePointError reports whether err is one of the
// class-of-service code-point findings the tolerant path downgrades to a
// warning: a numeric out-of-range value (#2447) OR an unknown/typo symbolic
// token (#5194 A3-b2-F12). Every other compile error stays a hard reject.
func isDowngradableCoSCodePointError(err error) bool {
	if isNumericCodePointRangeError(err) {
		return true
	}
	var e *unknownCodePointTokenError
	return errors.As(err, &e)
}

// cosPackedInstanceBody returns the body a CoS named-instance reader
// should descend for one instance (#15064, A01-03).
//
// The parser does NOT normalise the two Junos spellings of an instance
// body. Braced (`schedulers { be { priority high; } }`) gives the
// instance node `[be]` with the leaf as a child; packed
// (`schedulers { be priority high; }`) packs the whole body onto the
// instance node's own Keys (`[be priority high]`) with NO children.
// Every CoS loop below resolved instances via namedInstances and then
// read only `inst.node.Children`, so the packed spelling compiled to
// an instance with an empty body: the name survived (and
// `show configuration` displayed the line) while scheduler
// priority/transmit-rate, TCP shaping-rate, scheduler-map entries,
// classifier/rewrite entries, and interface bindings silently
// vanished on a clean commit.
//
// The expansion is the schema-driven one packedBodyChildren already
// provides (#6683/#6821). That helper expects the node's OWN keyword
// at Keys[0] (`[schedulers be priority high]`), but a hierarchical
// CoS instance node carries only its name there (`[be priority
// high]`) — and a flat-set instance carries the keyword instead
// (`[schedulers be priority high]`). So the tail is taken via
// instanceValueTail (which anchors on the instance NAME and covers
// both shapes, #7568), re-anchored behind the container keyword, and
// expanded against the container's schema. A tail that leaves the
// modelled grammar makes packedBodyChildren decline (it returns the
// wrapper's real children — none), so the caller falls back to the
// authored children unchanged rather than guessing. Synthesized nodes
// are fresh; the authored node is never mutated.
//
// The `packedTail: true` pairing on the same container schemas in
// schema_cos.go makes SchemaValidate validate this same expansion, so
// a bogus packed value rejects at the gate exactly as its braced twin
// does instead of compiling unvalidated (#6821).
func cosPackedInstanceBody(instNode *Node, name string, keyword string, container *schemaNode) []*Node {
	if instNode == nil || container == nil {
		return nodeChildren(instNode)
	}
	tail := instanceValueTail(instNode, name)
	if len(tail) == 0 {
		return instNode.Children
	}
	wrapper := &Node{
		Keys:          append(append([]string(nil), keyword, name), tail...),
		Children:      instNode.Children,
		InheritedFrom: instNode.InheritedFrom,
	}
	if len(instNode.KeysQuoted) == len(instNode.Keys) {
		// instanceValueTail anchors on the name; rebuild the mask in
		// wrapper coordinates (keyword slot is bare by construction).
		off := 0
		if len(instNode.Keys) >= 2 && instNode.Keys[1] == name {
			off = 2
		} else if len(instNode.Keys) >= 1 && instNode.Keys[0] == name {
			off = 1
		}
		mask := make([]bool, len(wrapper.Keys))
		copy(mask[2:], instNode.KeysQuoted[off:])
		wrapper.setKeysQuoted(mask)
	}
	if len(instNode.KeysBracketed) == len(instNode.Keys) {
		off := 0
		if len(instNode.Keys) >= 2 && instNode.Keys[1] == name {
			off = 2
		} else if len(instNode.Keys) >= 1 && instNode.Keys[0] == name {
			off = 1
		}
		mask := make([]bool, len(wrapper.Keys))
		copy(mask[2:], instNode.KeysBracketed[off:])
		wrapper.setKeysBracketed(mask, instNode.BracketedClosed)
	}
	expanded := packedBodyChildren(wrapper, container)
	if len(expanded) == 0 {
		return instNode.Children
	}
	return expanded
}

// cosPackedInstanceNode is cosPackedInstanceBody for readers that use
// FindChild/FindChildren: the original node when nothing was packed,
// otherwise a shallow copy carrying the synthesized body.
func cosPackedInstanceNode(instNode *Node, name string, keyword string, container *schemaNode) *Node {
	if instNode == nil {
		return nil
	}
	body := cosPackedInstanceBody(instNode, name, keyword, container)
	if len(body) == len(instNode.Children) {
		if len(body) == 0 || &body[0] == &instNode.Children[0] {
			return instNode
		}
	}
	clone := *instNode
	clone.Children = body
	return &clone
}

func cosClassifiersSchema15064(kind string) *schemaNode {
	return schemaForPath("class-of-service", "classifiers", kind)
}

func cosRewriteRulesSchema15064(kind string) *schemaNode {
	return schemaForPath("class-of-service", "rewrite-rules", kind)
}

// cosCodePointKindBy returns the kind for a section/keyword pair.
func cosCodePointKindBy(section, keyword string) (cosCodePointKind, bool) {
	for _, k := range cosCodePointKinds {
		if k.section == section && k.keyword == keyword {
			return k, true
		}
	}
	return cosCodePointKind{}, false
}

// cosCodePointKind is the one descriptor for a CoS code-point kind (#17183).
// The seven kinds -- classifiers dscp / ieee-802.1 / inet-precedence and
// rewrite-rules inet-precedence / exp / dscp / ieee-802.1 -- were seven
// hand-copied loops that recorded definedness three different ways, so the
// #15681 fix (an entryless-but-defined name still resolves) landed in one
// copy and the four map-backed kinds kept rejecting an entryless binding as
// "undefined" at strict commit. Now definedness lives in exactly one place:
// every kind records its name unconditionally (names list for the three
// name-only kinds, Defs/store map for the rest), and both binding consumers
// -- cosUnitRefsResolve and the ValidateConfig warn path -- ask the one
// isDefined predicate. The entries filter remains where it belongs: consumers
// that publish runtime state (dataplane snapshot, show, queue warnings)
// simply see a defined rule with zero entries.
//
// collect reads one loss-priority node into the kind's raw code points
// (rewrite kinds collect a one-element slice). addEntry appends the typed
// entry to the typed def object held in def.
type cosCodePointKind struct {
	section string // "classifiers" or "rewrite-rules"
	keyword string // "dscp", "ieee-802.1", "inet-precedence", "exp"
	label   string // operator-facing phrase, e.g. "dscp classifier"
	schema  func(string) *schemaNode
	// names, when non-nil, is the kind's name-only list on cos: membership
	// is definedness for the three kinds whose compiled Defs stay Go-only.
	names func(*ClassOfServiceConfig) *[]string
	// def find-or-creates the typed def for name in its map (initialising
	// the map on store).
	def      func(cos *ClassOfServiceConfig, name string) (def any)
	collect  func(*Node) ([]uint8, error)
	addEntry func(def any, class string, lp LossPriority, cps []uint8)
	// store records the def in its map. Map-backed kinds store entryless
	// defs so definedness and runtime agree on presence; the two inert
	// rewrite kinds store only when entries exist, matching the Defs
	// contract those Go-only maps already had (their name list carries
	// definedness instead).
	store func(cos *ClassOfServiceConfig, def any)
	// bound reports a unit binding for this kind, when Junos allows one.
	bound func(u *CoSInterfaceUnit) (string, bool)
}

func (k cosCodePointKind) prefix() string {
	return "class-of-service " + k.section + " " + k.keyword
}

// isDefined reports whether name was defined for this kind, independent of
// whether the definition carries any entries (#17183). This is the single
// definedness predicate for both strict and warn binding checks.
func (k cosCodePointKind) isDefined(cos *ClassOfServiceConfig, name string) bool {
	if cos == nil || name == "" {
		return false
	}
	if k.names != nil {
		return slices.Contains(*k.names(cos), name)
	}
	return k.defExists(cos, name)
}

// defExists reports map presence without creating the def.
func (k cosCodePointKind) defExists(cos *ClassOfServiceConfig, name string) bool {
	switch k.section + "/" + k.keyword {
	case "classifiers/dscp":
		_, ok := cos.DSCPClassifiers[name]
		return ok
	case "classifiers/ieee-802.1":
		_, ok := cos.IEEE8021Classifiers[name]
		return ok
	case "classifiers/inet-precedence":
		_, ok := cos.INetPrecedenceClassifierDefs[name]
		return ok
	case "rewrite-rules/dscp":
		_, ok := cos.DSCPRewriteRules[name]
		return ok
	case "rewrite-rules/ieee-802.1":
		_, ok := cos.IEEE8021RewriteRules[name]
		return ok
	case "rewrite-rules/inet-precedence":
		_, ok := cos.INetPrecedenceRewriteRuleDefs[name]
		return ok
	case "rewrite-rules/exp":
		_, ok := cos.EXPRewriteRuleDefs[name]
		return ok
	}
	return false
}

// cosCodePointKinds is the registry of all seven kinds, in the historical
// compile order (classifiers before rewrite-rules).
var cosCodePointKinds = []cosCodePointKind{
	{
		section: "classifiers", keyword: "dscp", label: "dscp classifier",
		schema: cosClassifiersSchema15064,
		def: func(cos *ClassOfServiceConfig, name string) any {
			d := cos.DSCPClassifiers[name]
			if d == nil {
				d = &CoSDSCPClassifier{Name: name}
			}
			return d
		},
		collect: collectCoSDSCPCodePoints,
		addEntry: func(def any, class string, lp LossPriority, cps []uint8) {
			d := def.(*CoSDSCPClassifier)
			d.Entries = append(d.Entries, &CoSDSCPClassifierEntry{ForwardingClass: class, LossPriority: lp, DSCPValues: cps})
		},
		store: func(cos *ClassOfServiceConfig, def any) {
			d := def.(*CoSDSCPClassifier)
			cos.DSCPClassifiers[d.Name] = d
		},
		bound: func(u *CoSInterfaceUnit) (string, bool) { return u.DSCPClassifier, u.DSCPClassifier != "" },
	},
	{
		section: "classifiers", keyword: "ieee-802.1", label: "ieee-802.1 classifier",
		schema: cosClassifiersSchema15064,
		def: func(cos *ClassOfServiceConfig, name string) any {
			d := cos.IEEE8021Classifiers[name]
			if d == nil {
				d = &CoSIEEE8021Classifier{Name: name}
			}
			return d
		},
		collect: collectCoS8021CodePoints,
		addEntry: func(def any, class string, lp LossPriority, cps []uint8) {
			d := def.(*CoSIEEE8021Classifier)
			d.Entries = append(d.Entries, &CoSIEEE8021ClassifierEntry{ForwardingClass: class, LossPriority: lp, CodePoints: cps})
		},
		store: func(cos *ClassOfServiceConfig, def any) {
			d := def.(*CoSIEEE8021Classifier)
			cos.IEEE8021Classifiers[d.Name] = d
		},
		bound: func(u *CoSInterfaceUnit) (string, bool) { return u.IEEE8021Classifier, u.IEEE8021Classifier != "" },
	},
	{
		section: "classifiers", keyword: "inet-precedence", label: "inet-precedence classifier",
		schema: cosClassifiersSchema15064,
		names:  func(cos *ClassOfServiceConfig) *[]string { return &cos.INetPrecedenceClassifiers },
		def: func(cos *ClassOfServiceConfig, name string) any {
			var d *CoSINetPrecedenceClassifier
			if cos.INetPrecedenceClassifierDefs != nil {
				d = cos.INetPrecedenceClassifierDefs[name]
			}
			if d == nil {
				d = &CoSINetPrecedenceClassifier{Name: name}
			}
			return d
		},
		collect: collectCoSINetPrecedenceCodePoints,
		addEntry: func(def any, class string, lp LossPriority, cps []uint8) {
			d := def.(*CoSINetPrecedenceClassifier)
			d.Entries = append(d.Entries, &CoSINetPrecedenceClassifierEntry{ForwardingClass: class, LossPriority: lp, Precedences: cps})
		},
		store: func(cos *ClassOfServiceConfig, def any) {
			// #15681: populate Defs unconditionally (even with no entries),
			// mirroring how the name list records definedness.
			d := def.(*CoSINetPrecedenceClassifier)
			if cos.INetPrecedenceClassifierDefs == nil {
				cos.INetPrecedenceClassifierDefs = make(map[string]*CoSINetPrecedenceClassifier)
			}
			cos.INetPrecedenceClassifierDefs[d.Name] = d
		},
		bound: func(u *CoSInterfaceUnit) (string, bool) {
			return u.INetPrecedenceClassifier, u.INetPrecedenceClassifier != ""
		},
	},
	{
		section: "rewrite-rules", keyword: "inet-precedence", label: "inet-precedence rewrite-rule",
		schema: cosRewriteRulesSchema15064,
		names:  func(cos *ClassOfServiceConfig) *[]string { return &cos.INetPrecedenceRewriteRules },
		def: func(cos *ClassOfServiceConfig, name string) any {
			d := cos.INetPrecedenceRewriteRuleDefs[name]
			if d == nil {
				d = &CoSINetPrecedenceRewriteRule{Name: name}
			}
			return d
		},
		collect: func(n *Node) ([]uint8, error) {
			cp, ok, err := collectCoS3BitRewriteCodePoint(n, "inet-precedence")
			if err != nil || !ok {
				return nil, err
			}
			return []uint8{cp}, nil
		},
		addEntry: func(def any, class string, lp LossPriority, cps []uint8) {
			d := def.(*CoSINetPrecedenceRewriteRule)
			d.Entries = append(d.Entries, &CoSInertRewriteRuleEntry{ForwardingClass: class, LossPriority: lp, CodePoint: cps[0]})
		},
		store: func(cos *ClassOfServiceConfig, def any) {
			d := def.(*CoSINetPrecedenceRewriteRule)
			if len(d.Entries) > 0 {
				if cos.INetPrecedenceRewriteRuleDefs == nil {
					cos.INetPrecedenceRewriteRuleDefs = make(map[string]*CoSINetPrecedenceRewriteRule)
				}
				cos.INetPrecedenceRewriteRuleDefs[d.Name] = d
			}
		},
	},
	{
		section: "rewrite-rules", keyword: "exp", label: "exp rewrite-rule",
		schema: cosRewriteRulesSchema15064,
		names:  func(cos *ClassOfServiceConfig) *[]string { return &cos.EXPRewriteRules },
		def: func(cos *ClassOfServiceConfig, name string) any {
			d := cos.EXPRewriteRuleDefs[name]
			if d == nil {
				d = &CoSEXPRewriteRule{Name: name}
			}
			return d
		},
		collect: func(n *Node) ([]uint8, error) {
			cp, ok, err := collectCoS3BitRewriteCodePoint(n, "exp")
			if err != nil || !ok {
				return nil, err
			}
			return []uint8{cp}, nil
		},
		addEntry: func(def any, class string, lp LossPriority, cps []uint8) {
			d := def.(*CoSEXPRewriteRule)
			d.Entries = append(d.Entries, &CoSInertRewriteRuleEntry{ForwardingClass: class, LossPriority: lp, CodePoint: cps[0]})
		},
		store: func(cos *ClassOfServiceConfig, def any) {
			d := def.(*CoSEXPRewriteRule)
			if len(d.Entries) > 0 {
				if cos.EXPRewriteRuleDefs == nil {
					cos.EXPRewriteRuleDefs = make(map[string]*CoSEXPRewriteRule)
				}
				cos.EXPRewriteRuleDefs[d.Name] = d
			}
		},
	},
	{
		section: "rewrite-rules", keyword: "dscp", label: "dscp rewrite-rule",
		schema: cosRewriteRulesSchema15064,
		def: func(cos *ClassOfServiceConfig, name string) any {
			d := cos.DSCPRewriteRules[name]
			if d == nil {
				d = &CoSDSCPRewriteRule{Name: name}
			}
			return d
		},
		collect: func(n *Node) ([]uint8, error) {
			cp, ok, err := collectCoSDSCPRewriteCodePoint(n)
			if err != nil || !ok {
				return nil, err
			}
			return []uint8{cp}, nil
		},
		addEntry: func(def any, class string, lp LossPriority, cps []uint8) {
			d := def.(*CoSDSCPRewriteRule)
			d.Entries = append(d.Entries, &CoSDSCPRewriteRuleEntry{ForwardingClass: class, LossPriority: lp, DSCPValue: cps[0]})
		},
		store: func(cos *ClassOfServiceConfig, def any) {
			d := def.(*CoSDSCPRewriteRule)
			cos.DSCPRewriteRules[d.Name] = d
		},
		bound: func(u *CoSInterfaceUnit) (string, bool) { return u.DSCPRewriteRule, u.DSCPRewriteRule != "" },
	},
	{
		section: "rewrite-rules", keyword: "ieee-802.1", label: "ieee-802.1 rewrite-rule",
		schema: cosRewriteRulesSchema15064,
		def: func(cos *ClassOfServiceConfig, name string) any {
			d := cos.IEEE8021RewriteRules[name]
			if d == nil {
				d = &CoSIEEE8021RewriteRule{Name: name}
			}
			return d
		},
		collect: func(n *Node) ([]uint8, error) {
			cp, ok, err := collectCoS8021RewriteCodePoint(n)
			if err != nil || !ok {
				return nil, err
			}
			return []uint8{cp}, nil
		},
		addEntry: func(def any, class string, lp LossPriority, cps []uint8) {
			d := def.(*CoSIEEE8021RewriteRule)
			d.Entries = append(d.Entries, &CoSIEEE8021RewriteRuleEntry{ForwardingClass: class, LossPriority: lp, PCPValue: cps[0]})
		},
		store: func(cos *ClassOfServiceConfig, def any) {
			d := def.(*CoSIEEE8021RewriteRule)
			cos.IEEE8021RewriteRules[d.Name] = d
		},
		bound: func(u *CoSInterfaceUnit) (string, bool) {
			return u.IEEE8021RewriteRule, u.IEEE8021RewriteRule != ""
		},
	},
}

// compileCoSCodePointKind is the single compile loop for all seven kinds
// (#17183). Definedness is recorded unconditionally: the name is appended
// to the kind's name list (when it has one) and the def is stored via the
// kind's store before any entry filtering. An entry whose code points all
// drop (empty list, or a rewrite with no code-point) contributes nothing,
// exactly as the per-kind loops behaved; only the definedness recording
// moved ahead of that filter.
func compileCoSCodePointKind(kind cosCodePointKind, insts []struct {
	name string
	node *Node
}, cos *ClassOfServiceConfig, opts compileOpts, warnings *[]string) error {
	for _, inst := range insts {
		if kind.names != nil {
			names := kind.names(cos)
			if !slices.Contains(*names, inst.name) {
				*names = append(*names, inst.name)
			}
		}
		def := kind.def(cos, inst.name)
		name := inst.name
		for _, fcNode := range cosPackedInstanceNode(inst.node, inst.name, kind.keyword, kind.schema(kind.keyword)).FindChildren("forwarding-class") {
			className := ""
			if len(fcNode.Keys) >= 2 {
				className = fcNode.Keys[1]
			}
			if className == "" {
				continue
			}
			for _, lpNode := range fcNode.FindChildren("loss-priority") {
				lossPriority := ""
				if len(lpNode.Keys) >= 2 {
					lossPriority = lpNode.Keys[1]
				}
				if lossPriority == "" {
					lossPriority = nodeVal(lpNode)
				}
				codePoints, err := kind.collect(lpNode)
				if err != nil {
					if opts.lenientCoSNumericCodePoint && isDowngradableCoSCodePointError(err) {
						if warnings != nil {
							*warnings = append(*warnings, fmt.Sprintf(
								"%s %q (downgraded to warning on tolerant path): %v",
								kind.prefix(), name, err))
						}
						continue
					}
					return fmt.Errorf("%s %q: %w", kind.prefix(), name, err)
				}
				if len(codePoints) == 0 {
					continue
				}
				kind.addEntry(def, className, LossPriority(lossPriority), codePoints)
			}
		}
		kind.store(cos, def)
	}
	return nil
}

// cosBoundKinds returns the kinds a unit can bind, in gate order.
func cosBoundKinds() []cosCodePointKind {
	var out []cosCodePointKind
	for _, k := range cosCodePointKinds {
		if k.bound != nil {
			out = append(out, k)
		}
	}
	return out
}
func compileClassOfService(node *Node, cos *ClassOfServiceConfig, opts compileOpts, warnings *[]string) error {

	if cos == nil {
		return nil
	}
	if cos.ForwardingClasses == nil {
		cos.ForwardingClasses = make(map[string]*CoSForwardingClass)
	}
	if cos.DSCPClassifiers == nil {
		cos.DSCPClassifiers = make(map[string]*CoSDSCPClassifier)
	}
	if cos.IEEE8021Classifiers == nil {
		cos.IEEE8021Classifiers = make(map[string]*CoSIEEE8021Classifier)
	}
	if cos.DSCPRewriteRules == nil {
		cos.DSCPRewriteRules = make(map[string]*CoSDSCPRewriteRule)
	}
	if cos.IEEE8021RewriteRules == nil {
		cos.IEEE8021RewriteRules = make(map[string]*CoSIEEE8021RewriteRule)
	}
	if cos.Schedulers == nil {
		cos.Schedulers = make(map[string]*CoSScheduler)
	}
	if cos.SchedulerMaps == nil {
		cos.SchedulerMaps = make(map[string]*CoSSchedulerMap)
	}
	if cos.Interfaces == nil {
		cos.Interfaces = make(map[string]*CoSInterface)
	}
	if cos.TrafficControlProfiles == nil {
		cos.TrafficControlProfiles = make(map[string]*CoSTrafficControlProfile)
	}
	// #16424: iterate EVERY forwarding-classes container under this root,
	// not just the first. A second container (hierarchical / load override)
	// was silently dropped while `show` still listed it. The bijection
	// indexes are seeded once from earlier roots and shared across all
	// containers below, so cross-container conflicts reject exactly as
	// cross-root conflicts do and flat-set union semantics hold.
	for _, fcNode := range node.FindChildren("forwarding-classes") {
		// Enforce the FC ↔ queue bijection. Junos semantics give
		// each queue ID one forwarding class, and each FC one
		// queue — schedulers attach to an FC, so two FCs on one
		// queue give the queue two conflicting rate targets, and
		// one FC on two queues leaves classifier / scheduler-map
		// references ambiguous.
		//
		// The userspace dataplane's compile path
		// (`forwarding_build.rs`) iterates the scheduler-map and
		// creates ONE `CoSQueueConfig` per FC. Without this guard
		// either direction of a bijection violation produces
		// inconsistent runtime state that downstream code
		// silently disambiguates three different ways:
		//
		//   * `resolve_cos_queue_idx` returns the first match by
		//     queue_id, so packets for an ambiguous queue go to
		//     whichever duplicate the scheduler-map produced
		//     first.
		//   * The shared-queue lease derives its rate from a
		//     separate path, which can land on yet another value.
		//   * `show class-of-service interface` displays one
		//     entry's FC name alongside a different entry's rate
		//     — a debugger-hostile mismatch on live output.
		//
		// Both directions are rejected:
		//
		//   * queue N → two different FCs (`queue 5 iperf-b`
		//     followed by `queue 5 iperf-c`) surfaced during the
		//     #785 investigation; the scheduler-map would attach
		//     both schedulers to queue 5 at conflicting rates.
		//   * FC X → two different queue numbers (`queue 4 iperf-a`
		//     followed by `queue 5 iperf-a`) — the second silently
		//     overwrote `ForwardingClasses[X].Queue`, leaving any
		//     `classifier`/`scheduler-map` reference to FC X
		//     resolving to the wrong queue at runtime.
		//     (Flagged by Codex review of PR #787; can arise from
		//     `apply-groups` / `${node}` expansion producing
		//     unintended duplicate entries in a user's config.)
		//
		// Idempotent reassignment of the SAME FC to the SAME
		// queue is explicitly allowed so `load merge` /
		// `load override` paths that re-apply the same line
		// remain clean.
		queueOwner := make(map[int]string, len(cos.ForwardingClasses)) // queue_id → FC name
		fcQueue := make(map[string]int, len(cos.ForwardingClasses))    // FC name → queue_id
		// Seed the indexes from earlier roots so the checks below enforce the
		// same bijection across all class-of-service blocks.
		for name, fc := range cos.ForwardingClasses {
			if fc != nil {
				queueOwner[fc.Queue] = name
				fcQueue[name] = fc.Queue
			}
		}
		for _, queueNode := range fcNode.FindChildren("queue") {
			if len(queueNode.Keys) < 3 {
				continue
			}
			name := queueNode.Keys[2]
			rawQueue := queueNode.Keys[1]
			queue, err := strconv.Atoi(rawQueue)
			if err != nil {
				// #5973: a non-numeric or integer-overflowing
				// forwarding-class queue token was previously
				// SILENTLY DROPPED here (strconv.Atoi -> continue):
				// the forwarding-class -> queue mapping never bound
				// and CompileConfig accepted the stanza with no
				// effect — the same mis-bind / fail-open class
				// #5963/#5933 closed on adjacent CoS slots, and
				// inconsistent with the sibling fairness
				// rss-expectation queue parse (which hard-rejects
				// `err != nil || queue < 0 || queue > 255`). This is
				// the ONE malformed case the downstream #4594
				// forwarding-class queue-range gate
				// (validateClassOfServiceForwardingClassQueueStrict)
				// can never see: a strconv error means the FC never
				// binds, so there is no Queue int left for the range
				// gate to check. A PARSEABLE but out-of-range value
				// (e.g. 999) or a negative one still flows through to
				// that downstream gate, which already rejects it
				// (strict) / warns (lenient). Reject at commit here;
				// downgrade to a warning on the tolerant load /
				// peer-sync path (opts.lenientCoSForwardingClassQueue,
				// the SAME #4594 flag that downstream gate uses) so an
				// already-persisted or peer-synced config an older
				// binary accepted still boots — #1960 no-brick; the
				// malformed queue was inert then too (the FC never
				// bound).
				detail := fmt.Errorf(
					"class-of-service forwarding-classes forwarding-class %q queue %q: expected queue 0..255: %w",
					name, rawQueue, err)
				if opts.lenientCoSForwardingClassQueue {
					if warnings != nil {
						*warnings = append(*warnings, fmt.Sprintf(
							"class-of-service forwarding-class queue (downgraded to warning on tolerant path): %v", detail))
					}
					continue
				}
				return detail
			}
			if existing, claimed := queueOwner[queue]; claimed && existing != name {
				return fmt.Errorf(
					"class-of-service forwarding-classes queue %d: "+
						"forwarding-class %q conflicts with %q "+
						"(a queue can only be owned by one "+
						"forwarding-class; schedulers attach to an "+
						"FC, so two FCs on one queue give the queue "+
						"two conflicting scheduler rates)",
					queue, name, existing,
				)
			}
			if existingQueue, claimed := fcQueue[name]; claimed && existingQueue != queue {
				return fmt.Errorf(
					"class-of-service forwarding-classes "+
						"forwarding-class %q: queue %d conflicts with "+
						"queue %d (an FC can only be assigned to one "+
						"queue; classifier and scheduler-map "+
						"references to %q would otherwise resolve to "+
						"different queues depending on evaluation order)",
					name, queue, existingQueue, name,
				)
			}
			queueOwner[queue] = name
			fcQueue[name] = queue
			cos.ForwardingClasses[name] = &CoSForwardingClass{
				Name:  name,
				Queue: queue,
			}
		}
	}

	// #16424: iterate EVERY classifiers container under this root (see
	// forwarding-classes above). Find-or-create inside merges same-named
	// instances across containers; different names stay distinct.
	for _, classifiersNode := range node.FindChildren("classifiers") {
		// #15006 (A09-03) find-or-create — see the schedulers loop below for
		// the shared rule. A fresh classifier per instance overwrote the
		// same-named earlier hierarchical block (second class-of-service
		// root or second classifiers container), losing its code points.
		// #17183: all three classifier kinds compile through the one
		// generic loop; definedness is recorded unconditionally.
		for _, kind := range cosCodePointKinds[:3] {
			if err := compileCoSCodePointKind(kind, namedInstances(classifiersNode.FindChildren(kind.keyword)), cos, opts, warnings); err != nil {
				return err
			}
		}
	}

	// #16424: iterate EVERY rewrite-rules container under this root (see
	// forwarding-classes above).
	for _, rewriteRulesNode := range node.FindChildren("rewrite-rules") {
		// #4316 (fable-167 F-3b): inet-precedence and exp rewrite-rules are
		// accepted but inert. Keep their configured names for the advisory and
		// name-only show surface, but compile their inner entries into Go-only
		// validation models so malformed code-points and loss-priorities are
		// still rejected at strict commit (#11811). #17183: all four rewrite
		// kinds compile through the one generic loop.
		for _, kind := range cosCodePointKinds[3:] {
			if err := compileCoSCodePointKind(kind, namedInstances(rewriteRulesNode.FindChildren(kind.keyword)), cos, opts, warnings); err != nil {
				return err
			}
		}
	}

	// #8436 FIND-OR-CREATE, the shared rule for the three class-of-service
	// containers below. A second hierarchical block used to construct a fresh
	// object and overwrite the first under the same map key, so everything the
	// first block set was silently discarded — while the flat-set spelling
	// merged, which is the conservation property the census exists for.
	//
	// THE DIFFERENT-NAMES CASE IS PRESERVED BY CONSTRUCTION: the lookup is
	// keyed on the authored name, so two blocks naming different objects occupy
	// different keys and both survive. Only two blocks naming the SAME one
	// merge — the case the census builds, and the only one that was ever wrong.
	// Each container has a paired different-names control in
	// cos_isis_block_conservation_8436_test.go; without it an over-broad merge
	// would pass every merge cell.
	for _, inst := range namedInstances(node.FindChildren("schedulers")) {
		sched := cos.Schedulers[inst.name]
		if sched == nil {
			sched = &CoSScheduler{Name: inst.name}
		}
		for _, child := range cosPackedInstanceBody(inst.node, inst.name, "schedulers", refCoSSchedulers.resolve()) {
			switch child.Name() {
			case "transmit-rate":
				rate, percent, remainder, exact := parseCoSTransmitRate(child)
				if rate > 0 {
					sched.TransmitRateBytes = rate
				}
				if percent > 0 {
					sched.TransmitRatePercent = percent
				}
				if remainder {
					sched.TransmitRateRemainder = true
				}
				sched.TransmitRateExact = sched.TransmitRateExact || exact
			case "priority":
				sched.Priority = SchedulerPriority(nodeVal(child))
			case "buffer-size":
				// #4228 Gap 2 follow-up: `buffer-size temporal <us>` groups the
				// keyword + value onto the tail (gatherLeafTailTokens flattens the
				// flat-set container+child), so detect it before the byte/percent
				// path. temporal is accepted-but-inert — the microsecond value is
				// stored but not yet resolved to bytes (commit advisory).
				toks := gatherLeafTailTokens(child)
				if len(toks) >= 1 && toks[0] == "temporal" {
					if len(toks) >= 2 {
						if us, err := strconv.ParseUint(toks[1], 10, 64); err == nil && us > 0 {
							sched.BufferSizeTemporalUS = us
							sched.BufferSizeBytes = 0
							sched.BufferSizePercent = 0
						}
					}
				} else if v := nodeVal(child); v != "" {
					if percent, err := parsePercentWithSuffixStrict(v); err == nil {
						sched.BufferSizeBytes = 0
						sched.BufferSizePercent = percent
						sched.BufferSizeTemporalUS = 0
					} else {
						sched.BufferSizeBytes = parseBurstSizeLimit(v)
						sched.BufferSizePercent = 0
						sched.BufferSizeTemporalUS = 0
					}
				}
			case "surplus-sharing":
				// #915: leaf with no value; presence = true.
				sched.SurplusSharing = true
			case "equal-flow-enforcement":
				sched.EqualFlowEnforcement = true
			case "equal-flow-target-policy":
				// #1746: enum validated by the schema (set time) and
				// validateClassOfServiceStrict (commit time).
				sched.EqualFlowTargetPolicy = nodeVal(child)
			case "codel-target":
				// #11825: never silently turn an unparseable value into zero,
				// and bound milliseconds before conversion to uint64 nanoseconds.
				v := nodeVal(child)
				if v == "" {
					msg := fmt.Sprintf("class-of-service schedulers %s codel-target is missing an integer value", sched.Name)
					if !opts.lenientCodelTarget11825 {
						return fmt.Errorf("%s", msg)
					}
					*warnings = append(*warnings, msg+"; ignored on tolerant load (#11825)")
					continue
				}
				ms, err := strconv.ParseUint(v, 10, 64)
				if err != nil {
					msg := fmt.Sprintf("class-of-service schedulers %s codel-target %q is not an unsigned integer", sched.Name, v)
					if !opts.lenientCodelTarget11825 {
						return fmt.Errorf("%s", msg)
					}
					*warnings = append(*warnings, msg+"; ignored on tolerant load (#11825)")
					continue
				}
				if ms > uint64(MaxCodelTargetMillis) {
					msg := fmt.Sprintf("class-of-service schedulers %s codel-target %d ms exceeds the maximum %d ms safe for uint64 nanoseconds", sched.Name, ms, MaxCodelTargetMillis)
					if !opts.lenientCodelTarget11825 {
						return fmt.Errorf("%s", msg)
					}
					*warnings = append(*warnings, msg+"; clamped on tolerant load (#11825)")
					ms = uint64(MaxCodelTargetMillis)
				}
				sched.CodelTargetNS = ms * 1_000_000
			}
		}
		cos.Schedulers[sched.Name] = sched
	}

	// #4315 (fable-167 F-2): traffic-control-profiles. Each profile carries
	// the Junos hierarchical shaping knobs. The bounded ones (shaping-rate,
	// scheduler-map) are folded into the referencing interface unit by
	// resolveCoSTrafficControlProfiles; guaranteed-rate / delay-buffer-rate
	// are captured but currently inert (see CoSTrafficControlProfile).
	// #8436 find-or-create — see the schedulers loop above for the rule and for
	// why the different-names case is preserved.
	for _, inst := range namedInstances(node.FindChildren("traffic-control-profiles")) {
		// #15064: expand a packed instance tail (`TCP shaping-rate 10m;`)
		// into children first; the #8939 flat-run split below then sees
		// the same child shape as the braced spelling.
		inst.node = cosPackedInstanceNode(inst.node, inst.name, "traffic-control-profiles", refCoSTrafficControlProfiles.resolve())
		// #8939: split a packed run before any lookup. This block asks
		// inst.node.FindChild(...) once per option, and `traffic-control-profiles
		// TCP delay-buffer-rate 100000 guaranteed-rate 200000 scheduler-map M`
		// is ONE child node carrying all three on its Keys — so the first
		// matched and the rest were dropped. A shaper missing its
		// guaranteed-rate or its scheduler-map does not fail; it shapes
		// differently from what the operator wrote.
		if expanded := expandFlatRun(inst.node.Children, cosTrafficControlProfileSchema8939()); len(expanded) != len(inst.node.Children) {
			clone := *inst.node
			clone.Children = expanded
			inst.node = &clone
		}
		tcp := cos.TrafficControlProfiles[inst.name]
		if tcp == nil {
			tcp = &CoSTrafficControlProfile{Name: inst.name}
		}
		// #4228 Gap 2: shaping-rate is an absolute bandwidth OR `percent <n>`.
		// Iterate ALL shaping-rate statements (not just FindChild's first): the
		// flat-set percent form (`shaping-rate percent 90`) lands as a SEPARATE
		// sibling node from an absolute `shaping-rate 1g`, so reading only the
		// first would be order-dependent AND would silently ignore a conflicting
		// second statement. Accumulating both fields lets
		// validateClassOfServiceStrict catch the bytes+percent conflict (mirrors
		// the transmit-rate per-child accumulation). Copilot #4320.
		for _, shapingNode := range inst.node.FindChildren("shaping-rate") {
			rate, percent := parseCoSShapingRate(shapingNode)
			if rate > 0 {
				tcp.ShapingRateBytes = rate
			}
			if percent > 0 {
				tcp.ShapingRatePercent = percent
			}
		}
		if grNode := inst.node.FindChild("guaranteed-rate"); grNode != nil {
			if v := nodeVal(grNode); v != "" {
				tcp.GuaranteedRateBytes = parseBandwidthLimit(v)
			}
		}
		if dbNode := inst.node.FindChild("delay-buffer-rate"); dbNode != nil {
			if v := nodeVal(dbNode); v != "" {
				tcp.DelayBufferRateBytes = parseBandwidthLimit(v)
			}
		}
		if smNode := inst.node.FindChild("scheduler-map"); smNode != nil {
			tcp.SchedulerMap = nodeVal(smNode)
		}
		cos.TrafficControlProfiles[tcp.Name] = tcp
	}

	for _, inst := range namedInstances(node.FindChildren("scheduler-maps")) {
		schedMap := cos.SchedulerMaps[inst.name]
		if schedMap == nil {
			schedMap = &CoSSchedulerMap{
				Name:    inst.name,
				Entries: make(map[string]*CoSSchedulerMapEntry),
			}
		}
		if schedMap.Entries == nil {
			schedMap.Entries = make(map[string]*CoSSchedulerMapEntry)
		}
		for _, child := range cosPackedInstanceBody(inst.node, inst.name, "scheduler-maps", refCoSSchedulerMaps.resolve()) {
			// #15064: a forwarding-class packed at its own level inside a
			// braced map (`M { be scheduler S; }`) arrives as a name-first
			// child ([be scheduler S]); expand it behind its keyword so
			// the entry reads identically to the braced form.
			if child.Name() != "forwarding-class" {
				if len(child.Keys) == 0 {
					continue
				}
				body := cosPackedInstanceBody(child, child.Keys[0], "forwarding-class", refCoSSchedulerMapsFC.resolve())
				child = &Node{Keys: []string{"forwarding-class", child.Keys[0]}, Children: body, InheritedFrom: child.InheritedFrom}
			}
			// #15064: a class packed at its own level inside a braced
			// forwarding-class (`forwarding-class { be scheduler S; }`)
			// arrives as a name-first grandchild; expand it the same way.
			if len(child.Children) == 1 && len(child.Children[0].Keys) > 0 && child.Children[0].Name() != "scheduler" {
				sub := child.Children[0]
				body := cosPackedInstanceBody(sub, sub.Keys[0], "forwarding-class", refCoSSchedulerMapsFC.resolve())
				child = &Node{Keys: []string{"forwarding-class", sub.Keys[0]}, Children: body, InheritedFrom: child.InheritedFrom}
			}
			if child.Name() != "forwarding-class" || len(child.Keys) < 2 {
				continue
			}
			className := child.Keys[1]
			scheduler := ""
			if len(child.Keys) >= 4 && child.Keys[2] == "scheduler" {
				scheduler = child.Keys[3]
			} else if schedNode := child.FindChild("scheduler"); schedNode != nil {
				scheduler = nodeVal(schedNode)
			}
			schedMap.Entries[className] = &CoSSchedulerMapEntry{
				ForwardingClass: className,
				Scheduler:       scheduler,
			}
		}
		cos.SchedulerMaps[schedMap.Name] = schedMap
	}

	// #8436 find-or-create — see the schedulers loop above for the rule and for
	// why the different-names case is preserved.
	//
	// The per-unit map is reused too, not rebuilt: `unit 0` in the first
	// block and `unit 1` in the second are different keys and both stay,
	// and a repeated `unit N` takes the second block's body — the same
	// last-write-wins a single block already has for a repeated unit.
	for _, inst := range namedInstances(node.FindChildren("interfaces")) {
		// #15064: expand a packed interface tail (`ge-0/0/0 scheduler-map M;`
		// or `ge-0/0/0 unit 0 scheduler-map M;` packed at the unit level is
		// handled by parseCoSInterfaceUnitBody's own expansion) into
		// children so the level body and the `unit` enumeration below see
		// the braced shape.
		inst.node = cosPackedInstanceNode(inst.node, inst.name, "interfaces", refCoSInterfaces.resolve())
		iface := cos.Interfaces[inst.name]
		if iface == nil {
			iface = &CoSInterface{
				Name:  inst.name,
				Units: make(map[int]*CoSInterfaceUnit),
			}
		}
		// Interface-level (physical, no `unit`) binding. In Junos a
		// scheduler-map / shaping-rate / classifier / rewrite-rule bound
		// directly under `interfaces geX` applies to every logical unit on
		// the port. Read the same knobs from the interface node itself; the
		// per-unit `unit` children are separate nodes and are unaffected.
		// applyCoSInterfaceLevelBindings folds this into each configured
		// logical unit once the interface stanza is known (#4021).
		//
		// #8436: parse into the EXISTING interface-level unit, not a fresh one.
		// A fresh object carries only the SECOND block's leaves, so assigning it
		// wipes a `scheduler-map` the first block bound while the second bound
		// only a `shaping-rate` — the #8433 per-field wipe reached through a
		// container fix. Reuse is safe by construction:
		// parseCoSInterfaceUnitBody assigns only inside
		// `if node.FindChild(...) != nil` guards, so a block that never mentions
		// a leaf cannot reset it.
		level := iface.Level
		if level == nil {
			level = &CoSInterfaceUnit{Unit: -1}
		}
		parseCoSInterfaceUnitBody(inst.node, level)
		if coSInterfaceUnitHasBinding(level) {
			iface.Level = level
		}
		// #15064: collect `unit` children plus a unit packed at its own
		// level inside a braced interface (`ge { 0 scheduler-map M; }`),
		// which arrives as a name-first child ([0 scheduler-map M]) that
		// FindChildren("unit") cannot see. Re-anchor it behind `unit`.
		unitNodes := inst.node.FindChildren("unit")
		for _, ch := range inst.node.Children {
			if ch == nil || len(ch.Keys) == 0 || ch.Name() == "unit" {
				continue
			}
			// A sub-unit body (`ge { unit 0 scheduler-map M; }` packed at
			// the unit level) is handled by the unit expansion below; only
			// a child whose head resolves as a unit number is a unit
			// packed at ITS level ([0 scheduler-map M]). Other children
			// (scheduler-map, shaping-rate, ...) are interface-level
			// knobs for parseCoSInterfaceUnitBody, never units.
			if _, _, err := CanonicalLogicalUnit(ch.Keys[0]); err != nil {
				continue
			}
			unitNodes = append(unitNodes, &Node{Keys: append([]string{"unit"}, ch.Keys...), Children: ch.Children, InheritedFrom: ch.InheritedFrom})
		}
		for _, unitNode := range unitNodes {
			if len(unitNode.Keys) < 2 {
				continue
			}
			// #5963: the NESTED `class-of-service interfaces <if> unit <n>`
			// form (unit as a child node, distinct from the `.unit` suffix
			// references #5933 gated) previously SILENTLY DROPPED a malformed
			// unit here (strconv.Atoi -> continue): the shaper/classifier
			// never bound and CompileConfig accepted the stanza with no
			// effect — the same mis-bind / fail-open class #5829/#5933
			// closed. Route the identity through the canonical
			// CanonicalLogicalUnit normalizer (#5878) so a non-numeric /
			// negative / out-of-range unit is REJECTED at commit instead of
			// dropped. Strict on commit / commit-check (hard-reject); on the
			// tolerant load / peer-sync path (lenientInterfaceUnitRef, the
			// same flag the #5933 gate uses) downgrade to a cfg.Warnings
			// entry so an already-persisted or peer-synced config an older
			// binary accepted still boots — #1960 no-brick; the malformed
			// unit was inert then too (the shaper simply did not bind).
			unitID, _, err := CanonicalLogicalUnit(unitNode.Keys[1])
			if err != nil {
				if opts.lenientInterfaceUnitRef {
					if warnings != nil {
						*warnings = append(*warnings, fmt.Sprintf(
							"class-of-service interfaces %s unit %q (downgraded to warning on tolerant path): %v",
							iface.Name, unitNode.Keys[1], err))
					}
					continue
				}
				return fmt.Errorf("class-of-service interfaces %s unit %q: %w",
					iface.Name, unitNode.Keys[1], err)
			}
			// #8436: same find-or-create one level down — two blocks naming
			// `unit 0` merge their leaves instead of the second wiping the
			// first's; different units are different keys and both survive.
			unit := iface.Units[unitID]
			if unit == nil {
				unit = &CoSInterfaceUnit{Unit: unitID}
			}
			// #15064: a packed unit tail (`unit 0 scheduler-map M;`)
			// packs onto the unit node's own Keys; expand it into
			// children so parseCoSInterfaceUnitBody sees the braced
			// shape. Its existing #9792 expansion only rewrites
			// CHILD runs and cannot synthesize children from Keys.
			unitNode = cosPackedInstanceNode(unitNode, unitNode.Keys[1], "unit", refCoSInterfacesUnit.resolve())
			parseCoSInterfaceUnitBody(unitNode, unit)
			if coSInterfaceUnitHasBinding(unit) {
				iface.Units[unitID] = unit
			}
		}
		if len(iface.Units) > 0 || iface.Level != nil {
			cos.Interfaces[iface.Name] = iface
		}
	}

	if fairnessNode := node.FindChild("fairness"); fairnessNode != nil {
		if rssNode := fairnessNode.FindChild("rss-expectation"); rssNode != nil {
			seen := make(map[string]string)
			// #9156: expand only schema-resolving chained leaf runs before
			// collecting an expectation. A flat `active-workers 2
			// at-least-active-workers 3` chain otherwise exposes only the head
			// and silently installs the incomplete expectation.
			queueSchema := refCoSFairnessQueue.resolve()
			warnRSS := func(detail error) {
				if warnings != nil {
					*warnings = append(*warnings, fmt.Sprintf(
						"class-of-service fairness rss-expectation (downgraded to warning on tolerant path; malformed row omitted): %v",
						detail))
				}
			}
			// #hb166 G-9: rss-expectation is keyed by the STABLE xpf
			// interface name (e.g. ge-0-0-2), not the transient kernel
			// ifindex. The name is resolved to the current ifindex at
			// evaluate time from the live status snapshot, so the
			// expectation survives NIC re-enumeration.
			for _, ifaceNode := range rssNode.FindChildren("interface") {
				if len(ifaceNode.Keys) < 2 {
					continue
				}
				ifaceName := ifaceNode.Keys[1]
				if ifaceName == "" {
					detail := fmt.Errorf("class-of-service fairness rss-expectation interface: expected non-empty interface name")
					if opts.lenientCoSFairnessRSSExpectation {
						warnRSS(detail)
						continue
					}
					return detail
				}
				for _, queueNode := range ifaceNode.FindChildren("queue") {
					queueNode = expandResolvingRun9792(queueNode, queueSchema)
					if len(queueNode.Keys) < 2 {
						continue
					}
					queue, err := strconv.Atoi(queueNode.Keys[1])
					if err != nil || queue < 0 || queue > 255 {
						detail := fmt.Errorf("class-of-service fairness rss-expectation interface %s queue %q: expected queue 0..255", ifaceName, queueNode.Keys[1])
						if opts.lenientCoSFairnessRSSExpectation {
							warnRSS(detail)
							continue
						}
						return detail
					}
					expr, err := collectCoSFairnessRSSExpectation(queueNode)
					if err != nil {
						detail := fmt.Errorf("class-of-service fairness rss-expectation interface %s queue %d: %w", ifaceName, queue, err)
						if opts.lenientCoSFairnessRSSExpectation {
							warnRSS(detail)
							continue
						}
						return detail
					}
					parsed, err := fairnesscontract.ParseRSSExpectation(expr)
					if err != nil {
						detail := fmt.Errorf("class-of-service fairness rss-expectation interface %s queue %d: %w", ifaceName, queue, err)
						if opts.lenientCoSFairnessRSSExpectation {
							warnRSS(detail)
							continue
						}
						return detail
					}
					key := fmt.Sprintf("%s/%d", ifaceName, queue)
					canonical := parsed.Canonical()
					if existing, ok := seen[key]; ok {
						if existing == canonical {
							continue
						}
						detail := fmt.Errorf("class-of-service fairness rss-expectation interface %s queue %d: duplicate expectation %q conflicts with %q", ifaceName, queue, canonical, existing)
						if opts.lenientCoSFairnessRSSExpectation {
							warnRSS(detail)
							continue
						}
						return detail
					}
					seen[key] = canonical
					cos.FairnessExpectations = append(cos.FairnessExpectations, &CoSFairnessExpectation{
						Interface:      ifaceName,
						QueueID:        uint8(queue),
						RSSExpectation: canonical,
					})
				}
			}
		}
	}

	return nil
}

// parseCoSInterfaceUnitBody reads the CoS binding knobs (shaping-rate +
// burst-size, scheduler-map, classifiers, rewrite-rules, and the #1614
// oversubscription / priority-low-min-share scheduler knobs) from the
// direct children of node into unit. node may be a `unit N` node or, for
// an interface-level binding, the `interfaces geX` node itself (#4021) —
// both expose the same knob children, and the interface node's `unit`
// children are separate nodes that are not read here.
func parseCoSInterfaceUnitBody(node *Node, unit *CoSInterfaceUnit) {
	node = expandResolvingRun9792(node, cosInterfaceSchema9792()) // #9792: expand a lenient-path packed run (#9235).
	if shapingNode := node.FindChild("shaping-rate"); shapingNode != nil {
		if v := nodeVal(shapingNode); v != "" {
			unit.ShapingRateBytes = parseBandwidthLimit(v)
		}
		if burstNode := shapingNode.FindChild("burst-size"); burstNode != nil {
			if v := nodeVal(burstNode); v != "" {
				unit.BurstSizeBytes = parseBurstSizeLimit(v)
			}
		}
	}
	if schedMapNode := node.FindChild("scheduler-map"); schedMapNode != nil {
		unit.SchedulerMap = nodeVal(schedMapNode)
	}
	if tcpNode := node.FindChild("output-traffic-control-profile"); tcpNode != nil {
		unit.OutputTrafficControlProfile = nodeVal(tcpNode)
	}
	// #16424: iterate EVERY classifiers container under this unit/interface
	// node, not just the first; later containers assign their bindings in
	// author order (last-write-wins per knob, as a merged container does).
	for _, classifiersNode := range node.FindChildren("classifiers") {
		// issue 8939: the flat-set spelling nests the bindings into a chain, so
		// FindChild sees only the first. Flatten before reading.
		classifiersNode = flattenChainedNode(classifiersNode, cosBindingSchema8939("classifiers"))
		if dscpNode := classifiersNode.FindChild("dscp"); dscpNode != nil {
			unit.DSCPClassifier = nodeVal(dscpNode)
		}
		if ieeeNode := classifiersNode.FindChild("ieee-802.1"); ieeeNode != nil {
			unit.IEEE8021Classifier = nodeVal(ieeeNode)
		}
		// #6847: the inet-precedence unit binding — before this there was no
		// binding site at all, so the classifier was definable but not
		// bindable. A conflict with `dscp` on the same unit is rejected by
		// validateCoSUnitClassifierConflict rather than resolved here; the
		// compiler records what the operator wrote.
		if precNode := classifiersNode.FindChild("inet-precedence"); precNode != nil {
			unit.INetPrecedenceClassifier = nodeVal(precNode)
		}
	}
	// #16424: iterate EVERY rewrite-rules container (see classifiers above).
	for _, rewriteRulesNode := range node.FindChildren("rewrite-rules") {
		rewriteRulesNode = flattenChainedNode(rewriteRulesNode, cosBindingSchema8939("rewrite-rules"))
		if dscpNode := rewriteRulesNode.FindChild("dscp"); dscpNode != nil {
			unit.DSCPRewriteRule = nodeVal(dscpNode)
		}
		if ieeeNode := rewriteRulesNode.FindChild("ieee-802.1"); ieeeNode != nil {
			unit.IEEE8021RewriteRule = nodeVal(ieeeNode)
		}
	}
	// #1614 A1: oversubscription-policy { guarantee-rate <X> | proportional }
	//
	// Junos set syntax `set ... oversubscription-policy guarantee-rate 0.7`
	// produces a flat-keys leaf node whose Keys are
	// ["oversubscription-policy", "guarantee-rate", "0.7"]. The
	// hierarchical text shape produces a parent node with a
	// child sub-node for "guarantee-rate" carrying "0.7" as a
	// trailing key or leaf value. Handle both forms.
	if oversubNode := node.FindChild("oversubscription-policy"); oversubNode != nil {
		// Flat-keys path: Keys = [policy_name, value, ...] all on
		// the parent node.
		if len(oversubNode.Keys) >= 2 && oversubNode.Keys[1] == "guarantee-rate" {
			unit.OversubscriptionPolicy = "guarantee-rate"
			if len(oversubNode.Keys) >= 3 {
				if f, err := strconv.ParseFloat(oversubNode.Keys[2], 64); err == nil {
					if f < 0 {
						f = 0
					} else if f > 1 {
						f = 1
					}
					unit.OversubscriptionGuaranteeFraction = f
				}
			}
		} else if len(oversubNode.Keys) >= 2 && oversubNode.Keys[1] == "proportional" {
			unit.OversubscriptionPolicy = "proportional"
		} else if grNode := oversubNode.FindChild("guarantee-rate"); grNode != nil {
			// Hierarchical child-node path.
			unit.OversubscriptionPolicy = "guarantee-rate"
			var raw string
			if v := nodeVal(grNode); v != "" {
				raw = v
			} else if len(grNode.Keys) >= 2 {
				raw = grNode.Keys[len(grNode.Keys)-1]
			}
			if raw != "" {
				if f, err := strconv.ParseFloat(raw, 64); err == nil {
					if f < 0 {
						f = 0
					} else if f > 1 {
						f = 1
					}
					unit.OversubscriptionGuaranteeFraction = f
				}
			}
		} else if oversubNode.FindChild("proportional") != nil {
			unit.OversubscriptionPolicy = "proportional"
		} else if v := nodeVal(oversubNode); v != "" {
			unit.OversubscriptionPolicy = v
		}
	}
	// #1614 A2: priority-low-min-share <bps>
	if minShareNode := node.FindChild("priority-low-min-share"); minShareNode != nil {
		if v := nodeVal(minShareNode); v != "" {
			unit.PriorityLowMinShareBytes = parseBandwidthLimit(v)
		}
	}
}

// coSInterfaceUnitHasBinding reports whether any CoS knob is set on unit.
// An all-zero unit carries no binding and is dropped so it never reaches
// the dataplane snapshot.
func coSInterfaceUnitHasBinding(unit *CoSInterfaceUnit) bool {
	if unit == nil {
		return false
	}
	// #6847: INetPrecedenceClassifier belongs in this set. A unit that binds
	// ONLY an inet-precedence classifier has a real binding; omitting it here
	// made parseCoSInterfaceUnitBody record the binding and then DISCARD the
	// whole unit (and, if it was the interface's only unit, the CoS interface
	// with it), so nothing reached the snapshot and the dataplane arm was
	// unreachable for the plain single-classifier config.
	return unit.ShapingRateBytes > 0 || unit.BurstSizeBytes > 0 || unit.SchedulerMap != "" ||
		unit.DSCPClassifier != "" || unit.IEEE8021Classifier != "" ||
		unit.INetPrecedenceClassifier != "" ||
		unit.DSCPRewriteRule != "" || unit.IEEE8021RewriteRule != "" ||
		unit.OversubscriptionPolicy != "" ||
		unit.PriorityLowMinShareBytes > 0 || unit.OutputTrafficControlProfile != ""
}

// applyCoSInterfaceLevelBindings folds each interface-level CoS binding
// (CoSInterface.Level, parsed from `class-of-service interfaces geX` with
// no `unit`, with any interface-level output-traffic-control-profile already
// resolved by resolveCoSTrafficControlProfiles) into the configured logical
// units of that interface (#4021, #19256).
//
// Junos precedence: an interface-level binding applies to every logical
// unit on the port, and a unit-level binding (direct or from the unit's own
// output-traffic-control-profile) overrides it PER KNOB:
//
//	unit direct > unit profile > interface-level direct > interface-level profile
//
// This runs as a post-compile pass after resolveCoSTrafficControlProfiles
// because the CoS compiler walks only the class-of-service subtree and does
// not know which logical units the interface stanza declares; here
// cfg.Interfaces is fully populated.
//
// After the fold, cos.Interfaces[name].Units carries the EFFECTIVE
// per-unit binding, so the dataplane snapshot and `show class-of-service`
// — which both iterate Units — apply interface-level CoS without any
// interface-level awareness of their own. An interface with an
// interface-level binding but no configured logical unit contributes no
// unit here (a CoS binding needs a logical interface to attach to); Level
// is retained for `show configuration` fidelity.
func applyCoSInterfaceLevelBindings(cfg *Config) {
	if cfg == nil || cfg.ClassOfService == nil {
		return
	}
	cos := cfg.ClassOfService
	for name, cosIface := range cos.Interfaces {
		if cosIface == nil || cosIface.Level == nil {
			continue
		}
		ifCfg := cfg.Interfaces.Interfaces[name]
		if ifCfg == nil {
			continue
		}
		for unitNum := range ifCfg.Units {
			unit := cosIface.Units[unitNum]
			if unit == nil {
				unit = &CoSInterfaceUnit{Unit: unitNum}
				cosIface.Units[unitNum] = unit
			}
			mergeCoSInterfaceLevelInto(unit, cosIface.Level, cos.TrafficControlProfiles)
		}
	}
}

// coSInterfaceCoveredByZoneSecureTunnelUnits reports whether a stanza-less
// CoS interface consists only of non-nil unit bindings backed by matching
// zone-authored secure-tunnel unit refs. Interface-level bindings are
// excluded: that compiler fold requires an [interfaces] stanza and is not
// represented by the synthesized unit row.
func coSInterfaceCoveredByZoneSecureTunnelUnits(
	cfg *Config,
	iface *CoSInterface,
	zoneTunnelRefs map[string]struct{},
) bool {
	if cfg == nil || iface == nil || iface.Level != nil || len(iface.Units) == 0 {
		return false
	}
	for unitNum, unit := range iface.Units {
		if unit == nil {
			return false
		}
		ref := cfg.SplitInterfaceUnitRef(fmt.Sprintf("%s.%d", iface.Name, unitNum))
		if !ref.HasUnit || ref.UnitTok == "" {
			return false
		}
		if _, ok := zoneTunnelRefs[ref.Literal]; !ok {
			return false
		}
	}
	return true
}

// mergeCoSInterfaceLevelInto fills any knob unset on unit from the
// interface-level binding level. The unit-level value (direct or already
// folded from the unit's own output-traffic-control-profile by
// resolveCoSTrafficControlProfiles) wins whenever it is set (#19256).
func mergeCoSInterfaceLevelInto(unit, level *CoSInterfaceUnit, tcps map[string]*CoSTrafficControlProfile) {
	if unit == nil || level == nil {
		return
	}
	// #19256: if the unit binds its own traffic-control-profile that declares a
	// shaping-rate (absolute or percent), that profile claims the shaping-rate
	// knob at higher precedence than interface-level bindings. A resolvable
	// profile rate is already in unit.ShapingRateBytes from
	// resolveCoSTrafficControlProfiles; checking tcp.ShapingRatePercent > 0
	// preserves precedence even when the interface has no configured
	// speed/bandwidth (so the percent stayed 0), preventing interface-level
	// (rate, burst) from silently overriding the unit profile and silencing
	// warnShapingPercentInert.
	unitProfileSetsRate := false
	if unit.OutputTrafficControlProfile != "" && tcps != nil {
		if tcp := tcps[unit.OutputTrafficControlProfile]; tcp != nil &&
			(tcp.ShapingRateBytes > 0 || tcp.ShapingRatePercent > 0) {
			unitProfileSetsRate = true
		}
	}
	if unit.ShapingRateBytes == 0 && !unitProfileSetsRate {
		unit.ShapingRateBytes = level.ShapingRateBytes
		// #hb166 G-10: burst-size is grammatically a child of
		// shaping-rate (see parseCoSInterfaceUnitBody), so a shaper is a
		// coupled (rate, burst) pair. Inherit the level burst-size ONLY
		// when the unit is also inheriting the level's rate. A unit that
		// overrides shaping-rate (directly or via its own profile, #19256)
		// defines its own shaper; pairing the level burst with the unit rate
		// would mismatch them (a level burst sized for a level rate applied
		// to a different unit rate). When the override unit leaves burst
		// unset it stays 0 and the dataplane applies its rate-independent
		// COS_MIN_BURST_BYTES floor, consistent with a fresh unit that sets
		// shaping-rate alone.
		if unit.BurstSizeBytes == 0 {
			unit.BurstSizeBytes = level.BurstSizeBytes
		}
	}
	if unit.SchedulerMap == "" {
		unit.SchedulerMap = level.SchedulerMap
	}
	if unit.OutputTrafficControlProfile == "" {
		unit.OutputTrafficControlProfile = level.OutputTrafficControlProfile
	}
	if unit.DSCPClassifier == "" {
		unit.DSCPClassifier = level.DSCPClassifier
	}
	if unit.IEEE8021Classifier == "" {
		unit.IEEE8021Classifier = level.IEEE8021Classifier
	}
	// #6847: inherit the interface-level inet-precedence binding, mirroring the
	// dscp / 802.1p fallbacks above.
	if unit.INetPrecedenceClassifier == "" {
		unit.INetPrecedenceClassifier = level.INetPrecedenceClassifier
	}
	if unit.DSCPRewriteRule == "" {
		unit.DSCPRewriteRule = level.DSCPRewriteRule
	}
	if unit.IEEE8021RewriteRule == "" {
		unit.IEEE8021RewriteRule = level.IEEE8021RewriteRule
	}
	if unit.OversubscriptionPolicy == "" {
		unit.OversubscriptionPolicy = level.OversubscriptionPolicy
		unit.OversubscriptionGuaranteeFraction = level.OversubscriptionGuaranteeFraction
	}
	if unit.PriorityLowMinShareBytes == 0 {
		unit.PriorityLowMinShareBytes = level.PriorityLowMinShareBytes
	}
}

// resolveCoSTrafficControlProfiles folds each interface unit's
// output-traffic-control-profile binding (fable-167 F-2, #4315) into the
// unit's existing per-unit shaper. For every CoSInterfaceUnit that names a
// profile, the referenced profile's shaping-rate and scheduler-map fill the
// unit's ShapingRateBytes / SchedulerMap when those are not already set
// directly on the unit — a DIRECT unit-level knob wins (Junos gives an
// explicit unit binding precedence over a profile). After this pass the
// dataplane snapshot and `show class-of-service`, which iterate Units and
// read ShapingRateBytes / SchedulerMap, enforce the profile's shaping with no
// awareness of traffic-control-profiles. This is what stops the silent
// zero-shaping: before modeling, output-traffic-control-profile was dropped
// and the shaper never materialized.
//
// A dangling reference (no such profile) leaves the unit's shaper knobs
// unset; ValidateConfig warns so the operator sees the inert binding.
// guaranteed-rate / delay-buffer-rate are NOT folded — the userspace shaper
// has no per-unit consumer for them (accepted-but-inert; warned separately).
//
// Runs BEFORE applyCoSInterfaceLevelBindings (#19256) so each unit's own
// profile and each interface-level's own profile resolve independently first:
// direct unit knobs beat unit profiles, direct interface-level knobs beat
// interface-level profiles, and applyCoSInterfaceLevelBindings then folds the
// resolved interface-level binding into each configured logical unit only for
// knobs still unset on the unit.
func resolveCoSTrafficControlProfiles(cfg *Config) {
	if cfg == nil || cfg.ClassOfService == nil {
		return
	}
	cos := cfg.ClassOfService
	resolve := func(unit *CoSInterfaceUnit, ifaceLineRateBytes uint64) {
		if unit == nil || unit.OutputTrafficControlProfile == "" {
			return
		}
		tcp := cos.TrafficControlProfiles[unit.OutputTrafficControlProfile]
		if tcp == nil {
			return
		}
		if unit.ShapingRateBytes == 0 {
			// #4228 Gap 2: fold the profile shaping-rate into the unit root
			// shaper. An absolute profile rate carries directly; a `percent
			// <n>` form resolves against the bound interface's configured line
			// rate (Junos resolves shaping-rate percent against the interface
			// speed). Resolution is per-BINDING — the same profile bound to
			// interfaces of different speeds folds a different absolute rate
			// onto each unit. When the interface has no configured speed we
			// cannot resolve the percent, so the unit is left unshaped and the
			// ValidateConfig advisory (compiler_validate_warn.go) surfaces it.
			if tcp.ShapingRateBytes > 0 {
				unit.ShapingRateBytes = tcp.ShapingRateBytes
			} else if resolved := resolveCoSPercentRateBytes(ifaceLineRateBytes, tcp.ShapingRatePercent); resolved > 0 {
				unit.ShapingRateBytes = resolved
			}
		}
		if unit.SchedulerMap == "" {
			unit.SchedulerMap = tcp.SchedulerMap
		}
	}
	for _, iface := range cos.Interfaces {
		if iface == nil {
			continue
		}
		lineRate := coSInterfaceLineRateBytes(cfg, iface.Name)
		resolve(iface.Level, lineRate)
		for _, unit := range iface.Units {
			resolve(unit, lineRate)
		}
	}
}

// coSInterfaceLineRateBytes returns the configured line rate of a physical
// interface in bytes/sec, or 0 when unknown. It is the base against which a
// `shaping-rate percent <n>` traffic-control-profile resolves (Junos resolves
// shaping-rate percent against interface speed). An explicit `bandwidth`
// (already bits/sec) wins over the typed speed value; `auto` yields 0, leaving
// the percent inert with a commit advisory rather than fabricating a rate.
func coSInterfaceLineRateBytes(cfg *Config, ifaceName string) uint64 {
	if cfg == nil || ifaceName == "" {
		return 0
	}
	iface := cfg.Interfaces.Interfaces[ifaceName]
	if iface == nil {
		return 0
	}
	if iface.Bandwidth > 0 {
		return iface.Bandwidth / 8
	}
	mbps, ok := InterfaceSpeedMbps(iface.Speed)
	if !ok {
		return 0
	}
	return mbps * 1_000_000 / 8
}

// resolveCoSPercentRateBytes resolves a Junos CoS `percent <n>` rate against a
// base rate in bytes/sec. It mirrors the Rust `cos_percent_buffer_bytes` /
// `cos_percent_rate_bytes` resolution EXACTLY — same (0,100] domain guard,
// same `math.Ceil` rounding, same clamp to [1, MaxUint64] — so a
// shaping-rate/transmit-rate percent rounds identically on the Go and Rust
// sides. Returns 0 when the base is unknown (0) or the percent is out of
// range; the caller then leaves the knob inert.
//
// THE ROUNDING IS PART OF THE CONTRACT, not an implementation detail, and this
// is the package's ONE statement of it — every Go site that needs a CoS percent
// resolves through here. #6846 F6 is why that is written as a rule: the
// remainder advisory grew its own inline `uint64(float64(base) * pct / 100.0)`,
// which TRUNCATES. Truncating makes the control plane's claim lower, its
// leftover larger, so it answered "resolves" for a shape the dataplane rounds
// away — silent at commit and inert at runtime, on a config that compiles.
// `percent 33.3333333` + `percent 66.6666667` on a 1 Gbps shape reaches it:
// 124_999_999 truncated against 125_000_001 ceiled, over a 125_000_000 base.
//
// A second Go implementation of this rule would always be a bug rather than a
// legitimate divergence, so the answer is one function, not two bound by a
// test.
func resolveCoSPercentRateBytes(baseBytesPerSec uint64, percent float64) uint64 {
	if baseBytesPerSec == 0 || math.IsNaN(percent) || math.IsInf(percent, 0) ||
		percent <= 0 || percent > 100 {
		return 0
	}
	scaled := math.Ceil(float64(baseBytesPerSec) * percent / 100.0)
	if scaled < 1 {
		return 1
	}
	// float64(^uint64(0)) rounds UP to 2^64 (MaxUint64 is not float64-exact),
	// so a `scaled` of exactly 2^64 would slip past a `>` compare and then
	// overflow the float->uint64 conversion (out-of-range is implementation-
	// defined in Go, unlike Rust's saturating `as`). Use `>=` to clamp the
	// exact-boundary case deterministically to MaxUint64.
	if scaled >= float64(^uint64(0)) {
		return ^uint64(0)
	}
	return uint64(scaled)
}

func collectCoSFairnessRSSExpectation(queueNode *Node) (string, error) {
	var expr string
	set := func(kind string, nodes []*Node, next func(*Node) string) error {
		if len(nodes) == 0 {
			return nil
		}
		if len(nodes) > 1 {
			return fmt.Errorf("duplicate %s expectation leaf", kind)
		}
		value := next(nodes[0])
		if expr != "" && expr != value {
			return fmt.Errorf("multiple expectations configured: %q and %q", expr, value)
		}
		expr = value
		return nil
	}
	setFlag := func(kind string) error {
		return set(kind, queueNode.FindChildren(kind), func(*Node) string { return kind })
	}
	setValue := func(kind string, names ...string) error {
		var nodes []*Node
		for _, name := range names {
			nodes = append(nodes, queueNode.FindChildren(name)...)
		}
		return set(kind, nodes, func(n *Node) string { return kind + ":" + nodeVal(n) })
	}
	if err := setFlag("any"); err != nil {
		return "", err
	}
	if err := setFlag("balanced"); err != nil {
		return "", err
	}
	if err := setValue("at-least-active-workers", "active-workers", "at-least-active-workers"); err != nil {
		return "", err
	}
	if err := setValue("max-worker-flow-share", "max-worker-flow-share"); err != nil {
		return "", err
	}
	if err := setValue("cstruct-max", "cstruct", "cstruct-max"); err != nil {
		return "", err
	}
	if expr == "" {
		return "", fmt.Errorf("missing expectation; expected any, balanced, at-least-active-workers, max-worker-flow-share, or cstruct-max")
	}
	return expr, nil
}

// parseCoSTransmitRate reads a scheduler `transmit-rate` leaf. It returns the
// absolute byte/sec rate (0 when the operator used percent/remainder or no
// rate), the Junos `percent <n>` share (0 when unused), the `remainder` flag,
// and the `exact` modifier. #4228 Gap 2 added percent/remainder; the tail
// tokens are gathered identically to the schema tailValidator
// (gatherLeafTailTokens) so validation and compilation never drift.
func parseCoSTransmitRate(node *Node) (rateBytes uint64, percent float64, remainder bool, exact bool) {
	toks := gatherLeafTailTokens(node)
	for i := 0; i < len(toks); i++ {
		switch toks[i] {
		case "exact":
			exact = true
		case "remainder":
			remainder = true
		case "percent":
			if i+1 < len(toks) {
				if v, err := strconv.ParseFloat(toks[i+1], 64); err == nil {
					percent = v
				}
				i++
			}
		default:
			if parsed := parseBandwidthLimit(toks[i]); parsed > 0 {
				rateBytes = parsed
			}
		}
	}
	return rateBytes, percent, remainder, exact
}

// parseCoSShapingRate reads a `shaping-rate` leaf (traffic-control-profiles),
// returning the absolute byte/sec rate (0 when percent/no-rate) and the Junos
// `percent <n>` share (0 when unused). #4228 Gap 2.
func parseCoSShapingRate(node *Node) (rateBytes uint64, percent float64) {
	toks := gatherLeafTailTokens(node)
	for i := 0; i < len(toks); i++ {
		if toks[i] == "percent" {
			if i+1 < len(toks) {
				if v, err := strconv.ParseFloat(toks[i+1], 64); err == nil {
					percent = v
				}
				i++
			}
			continue
		}
		if parsed := parseBandwidthLimit(toks[i]); parsed > 0 {
			rateBytes = parsed
		}
	}
	return rateBytes, percent
}

// cosBindingSchema8939 resolves the class-of-service unit-level binding
// container (`classifiers` or `rewrite-rules`) so flattenChainedNode can tell a
// terminating binding from one that owns a body.
func cosBindingSchema8939(which string) *schemaNode {
	cos := resolveSchemaChild(setSchema, "class-of-service")
	ifs := resolveSchemaChild(cos, "interfaces")
	if ifs == nil {
		return nil
	}
	if ifs.wildcard != nil {
		ifs = ifs.wildcard
	}
	unit := resolveSchemaChild(ifs, "unit")
	if unit == nil {
		return nil
	}
	if unit.wildcard != nil {
		unit = unit.wildcard
	}
	return resolveSchemaChild(unit, which)
}
