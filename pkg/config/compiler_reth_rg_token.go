package config

import (
	"fmt"
	"sort"
	"strconv"
)

// MinRethRedundancyGroupID is the smallest redundancy-group id a RETH
// interface may carry. Group 0 is the chassis-cluster CONTROL-PLANE group in
// Junos (the Routing Engine group); data-plane RETH interfaces are assigned to
// group 1 and up. A reth carrying group 0 is therefore not "RG 0" — it is a
// reth with no usable data-plane group, and every downstream consumer reads it
// as "not RG-scoped" (see validateRethRedundancyGroupTokensAST).
const MinRethRedundancyGroupID = 1

// MaxRethRedundancyGroupOctet is the largest redundancy-group id accepted
// by the one-byte chassis-cluster heartbeat group-id field.
// pkg/dataplane/compiler_iface.go replaces configured RETH addresses in the
// existing isVRRPReth path with a cluster-scoped placeholder
// `169.254.<cluster-id>.<rg*2+node+1>/32` (#18628); the redundancy-group id
// is no longer copied directly into an IPv4 octet. The independent 0..255
// group-id bound remains necessary because the heartbeat's GroupID field is
// one byte; the chassis declaration gate must not admit a value the wire
// representation truncates.
//
// This is a DIFFERENT and looser bound than MaxRethRedundancyGroupID (155),
// which exists for the RFC 5798 VRID range and is enforced by
// validateRethVRRPGroupIDStrict ONLY when a reth-derived VRRP instance is
// actually synthesized. That gate deliberately returns early under
// `no-reth-vrrp` / `private-rg-election` (the DEFAULT), where no VRID is
// derived — but the placeholder substitution above is NOT mode-gated. The
// heartbeat-id ceiling is independently enforced regardless of VRRP mode; in
// VRRP mode the stricter 155 VRID bound also applies.
const MaxRethRedundancyGroupOctet = MaxHeartbeatRedundancyGroupID

// validateRethRedundancyGroupTokensAST rejects, at commit / commit-check, an
// `interfaces <name> redundant-ether-options redundancy-group <id>` whose raw
// token is PRESENT but does not denote a usable data-plane redundancy group
// (#6782).
//
// The fail-open this closes: compileInterfaces reads the token with
// `if v, err := strconv.Atoi(...); err == nil { ifc.RedundancyGroup = v }`, so a
// non-numeric token leaves the field at its 0 default and a NEGATIVE token is
// stored verbatim. Every downstream consumer decides "is this a RETH?" with
// `RedundancyGroup > 0` — pkg/dataplane compiler_iface.go sets both `isReth`
// and `isVRRPReth` that way. With a non-positive group the interface is
// therefore treated as an ORDINARY interface: the RETH placeholder
// substitution does not fire, and the reth's real service address is
// written onto the physical device with `KeepAddresses:false`. Both nodes run
// the same synced config, so BOTH nodes configure that address — a
// duplicate-address / split-brain condition on the data path, from a config
// that commits without a word of complaint.
//
// Why the AST and not the compiled *Config: by the time the typed
// InterfaceConfig exists, a malformed token has already collapsed to 0 and is
// indistinguishable from a reth that simply has no redundant-ether-options
// stanza at all. Only the raw AST can tell "the operator wrote something and we
// could not use it" from "the operator wrote nothing". This is the same
// raw-AST pre-walk principle used by validateChassisClusterIdentitiesAST
// (#5694), although the chassis identity compiler now drops non-numeric
// identities instead of retaining its old zero coercion.
//
// Scope — deliberately NOT extended, each measured rather than assumed:
//
//   - A reth with NO redundant-ether-options stanza is not flagged. That is an
//     ABSENT token, not an invalid one, and several in-tree configs legitimately
//     touch a reth without redeclaring its group as a partial/overlay fragment
//     (test/incus/sqm-cookbook-config.set even sets an address that way).
//     Requiring presence is a separate policy question with a real
//     over-rejection surface.
//   - A positive id that names no DECLARED `chassis cluster redundancy-group`
//     is not flagged BY THIS GATE. It does not trigger the #6782 fail-open —
//     it still reads as RG-scoped and still takes the link-local substitution.
//     #15199 (A05-03) separately strict-rejects that shape in
//     validateRethRedundancyGroupStrict, because an undefined data group has
//     no election on either node.
//   - The 1..155 VRID ceiling stays owned by validateRethVRRPGroupIDStrict,
//     which is correctly scoped to the modes that actually derive a VRID.
//
// Strict (commit / commit-check): the first offending token hard-rejects, naming
// the interface and the token. Lenient (load / peer-sync): warn, so an
// already-persisted or peer-synced config an older binary silently accepted
// still BOOTS (#1960) — compileInterfaces then SUPPRESSES that reth's unit
// addresses so the tolerant path cannot do the very thing this gate exists to
// prevent, namely configure the address on both nodes.
func validateRethRedundancyGroupTokensAST(nodes []*Node, lenient bool) ([]string, error) {
	var warnings []string
	// Deterministic order so the first-error commit message is stable across
	// map-ordered runs, matching the sibling AST gates.
	type offence struct{ iface, token, why string }
	var found []offence
	// The descent mirrors compileInterfaces EXACTLY — the "interfaces" section
	// node, its interface children, then FindChild + nodeVal for the two levels
	// below. Binding to the same reads is what keeps the gate and the compiler
	// from disagreeing about which token is in play across the dual
	// hierarchical / flat-set AST shapes.
	interfaceSchema := interfaceSchema9792()
	err := forEachChild(nodes, "interfaces", func(ifacesNode *Node) error {
		for _, ifNode := range ifacesNode.Children {
			name := ifNode.Name()
			if name == "" {
				continue
			}
			// #20203: expand an interface-line packed tail (for example
			// `reth0 redundant-ether-options redundancy-group 0 { unit 0 {...} }`)
			// using the exact same expansion compileInterfaces applies, so
			// packed REO tokens cannot bypass the strict #6782 gate.
			ifBody := expandInterfaceBody20203(ifNode, interfaceSchema)
			reo := ifBody.FindChild("redundant-ether-options")
			if reo == nil {
				continue
			}
			// #14441: mirror the compiler's elided-spelling expansion so
			// `redundant-ether-options redundancy-group <tok>;` (tail on
			// the reo node's Keys, no Children) is seen here too; otherwise
			// an unusable elided token would escape the strict reject and
			// the lenient suppression alike.
			reo = expandResolvingRun9792(reo, redundantEtherOptionsSchema9792())
			reo = packedBody(reo, redundantEtherOptionsSchema9792())
			rg := reo.FindChild("redundancy-group")
			if rg == nil {
				// #14729: an EMPTY redundant-ether-options stanza
				// (`redundant-ether-options { }`, or the bare leaf
				// `redundant-ether-options;`) carries NO redundancy-group
				// token at all. That is the ABSENT-token case scoped out
				// above — not flagged, exactly as a reth with no reo
				// stanza — not a present-but-empty token. nodeVal(nil)
				// panicked here: FindChild returns nil for it and
				// nodeVal dereferences its argument, so any config (or
				// census fixture) with an empty reo stanza crashed the
				// pre-walk. A PRESENT leaf with no value
				// (`redundancy-group;`) still reaches nodeVal below and
				// is classified unusable.
				continue
			}
			tok := nodeVal(rg)
			if why, bad := rethRGTokenProblem(tok); bad {
				found = append(found, offence{iface: name, token: tok, why: why})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(found, func(i, j int) bool { return found[i].iface < found[j].iface })
	for _, o := range found {
		msg := fmt.Sprintf(
			"interface %s redundant-ether-options redundancy-group %q %s; a "+
				"redundancy-group that is not a usable data-plane group leaves the "+
				"interface reading as NON-redundant everywhere downstream "+
				"(isReth/isVRRPReth are both `redundancy-group > 0`), so its "+
				"service address is written as an ordinary static address — and "+
				"because both nodes share the synced configuration, BOTH nodes "+
				"configure it. Use a group in %d..%d (#6782)",
			o.iface, o.token, o.why,
			MinRethRedundancyGroupID, MaxRethRedundancyGroupOctet)
		if !lenient {
			return nil, fmt.Errorf("%s", msg)
		}
		warnings = append(warnings, msg)
	}
	return warnings, nil
}

// rethRGTokenProblem classifies a raw redundancy-group token, returning a
// human-readable reason and whether it is unusable. It mirrors
// compileInterfaces' Atoi-then-default read exactly: whatever Atoi accepts is
// what the compiler stores, so anything Atoi rejects has silently become 0.
func rethRGTokenProblem(tok string) (string, bool) {
	if tok == "" {
		return "is empty", true
	}
	n, err := strconv.Atoi(tok)
	if err != nil {
		// Non-numeric, fractional, or out of int range. compileInterfaces
		// discards this error and leaves the group at its 0 default.
		return "is not an integer (the compiler discards the parse error and " +
			"silently leaves the group at 0)", true
	}
	if n < MinRethRedundancyGroupID {
		if n == 0 {
			return "is 0, which is the chassis-cluster control-plane group, not a " +
				"data-plane group", true
		}
		return "is negative", true
	}
	if n > MaxRethRedundancyGroupOctet {
		return fmt.Sprintf("exceeds %d, the maximum supported one-byte chassis "+
			"cluster redundancy-group id",
			MaxRethRedundancyGroupOctet), true
	}
	return "", false
}

// expandInterfaceBody20203 mirrors compileInterfaces' interface-node expansion
// (expandResolvingRun9792 + packedBody + raw-tail merge) so AST pre-walk gates
// see the exact interface-level children compileInterfaces reads (#20203).
func expandInterfaceBody20203(child *Node, interfaceSchema *schemaNode) *Node {
	ifLeaves := expandResolvingRun9792(child, interfaceSchema)
	ifBody := packedBody(ifLeaves, interfaceSchema)
	if ifRaw := packedBody(child, interfaceSchema); ifRaw != nil && ifRaw != child {
		have := make(map[string]bool, len(ifBody.Children))
		for _, c := range ifBody.Children {
			have[c.KeyPath()] = true
		}
		merged := append([]*Node(nil), ifBody.Children...)
		for _, c := range ifRaw.Children {
			if !have[c.KeyPath()] {
				merged = append(merged, c)
			}
		}
		if len(merged) != len(ifBody.Children) {
			clone := *ifBody
			clone.Children = merged
			ifBody = &clone
		}
	}
	return ifBody
}
